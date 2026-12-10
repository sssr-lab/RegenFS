"""Boundary storage accounting without treating inode blocks as exclusive extents."""
from __future__ import annotations

import collections
import copy
import hashlib
import json
import math
import fnmatch
import os
import re
from pathlib import Path
import stat
import subprocess
import time

try:
    from .resource_metrics import metric
except ImportError:
    from resource_metrics import metric


ZFS_PROPERTIES = ("used", "referenced", "logicalused", "logicalreferenced",
                  "usedbysnapshots", "usedbydataset", "usedbychildren", "usedbyrefreservation")
# The configuration that decides how CRAB's bytes are stored, read once at the
# begin boundary (storage_configuration): the space counters above are only
# comparable with the ext4 methods' when these match the ext4 basis (no
# compression or dedup, 4 KiB allocation, relatime). ashift is a pool property.
ZFS_CONFIGURATION_PROPERTIES = ("compression", "compressratio", "dedup", "recordsize", "atime", "relatime",
                                "sync", "xattr", "primarycache")
ZPOOL_CONFIGURATION_PROPERTIES = ("ashift",)


def _absolute(path):
    # Do not resolve links: measuring a symlink must never traverse its target.
    return Path(os.path.abspath(path))


def _active_upper(declaration):
    """Read only the registered backend pointer, never arbitrary workspace data."""
    try:
        pointer = _absolute(declaration["active_upper_pointer"])
        bases = tuple(_absolute(root) for root in declaration["roots"]["base"])
        if pointer.name != ".agentfs-state" or pointer.parent not in bases:
            raise ValueError("active pointer is not owned by the declared native base")
        fd = os.open(pointer, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
                raise ValueError("active pointer is not bounded regular metadata")
            raw = stream.read(4097)
        text = raw.decode("utf-8")
        if not text.endswith("\n") or "\n" in text[:-1]:
            raise ValueError("active pointer is not one canonical metadata line")
        active = Path(text[:-1])
        if (not active.is_absolute() or active.parent != pointer.parent
                or not (active.name == "upper" or re.fullmatch(r"u[0-9]+", active.name))):
            raise ValueError("active upper is outside the native layer namespace")
        layer = active.lstat()
        if not stat.S_ISDIR(layer.st_mode):
            raise ValueError("active upper is not a real native directory")
        return {"status": "ok", "path": str(active), "pointer": str(pointer),
                "pointer_identity": [info.st_dev, info.st_ino], "pointer_sha256": hashlib.sha256(raw).hexdigest(),
                "layer_identity": [layer.st_dev, layer.st_ino]}
    except (OSError, ValueError, UnicodeError, KeyError, TypeError) as exc:
        return {"status": "unavailable", "reason": str(exc)}


INODE_CHANGE_DETAIL_LIMIT = 32
_FILE_TYPES = {stat.S_IFREG: 'regular', stat.S_IFDIR: 'directory', stat.S_IFLNK: 'symlink', stat.S_IFIFO: 'fifo',
               stat.S_IFSOCK: 'socket', stat.S_IFCHR: 'character-device', stat.S_IFBLK: 'block-device'}


def _inode_change_detail(roots, total, changes):
    """lstat metadata of the sightings that contradicted an inode's first
    sighting in one walk: the first ``INODE_CHANGE_DETAIL_LIMIT`` of ``total``.
    Each path is relative to the deepest declared root containing it; bytes
    that are not UTF-8 are backslash-escaped so the receipt stays writable."""
    def sighting(path, size, blocks, mode, links):
        root = max((root for root in roots if root == path or root in path.parents), key=lambda root: len(root.parts), default=None)
        name = os.fsencode(path.relative_to(root) if root is not None else path).decode('utf-8', 'backslashreplace')
        return dict(root=str(root) if root is not None else None, path=name,
                    type=_FILE_TYPES.get(stat.S_IFMT(mode), 'unknown'), st_size=size, st_blocks=blocks, st_nlink=links)
    return dict(total=total, recorded=len(changes), limit=INODE_CHANGE_DETAIL_LIMIT,
                changes=[dict(device=key[0], inode=key[1],
                              before=sighting(first[0], first[1], allocated // 512, first[2], first[3]),
                              after=sighting(*later)) for key, first, allocated, later in changes],
                accounting='lstat metadata only (no file content): each later sighting whose st_blocks differs from '
                           "the inode's first sighting in this walk; the first sighting set the inode's allocation")


def collect_tree(roots, *, exclude_paths=(), root_excludes=(), storage_partitions=None, reference_groups=None, excluded_devices=(), mount_roots=None, excluded_mount_sources=(), reference_excludes=None, prune_paths=(), contribution_groups=None, include_inode_membership=True):
    """Logical regular-file bytes per pathname and inode-dedup st_blocks*512.

    No symlink following or application-content reads, no ``du`` invocation. Only
    explicitly registered native pointer metadata is read for layer classification.
    Contribution groups default to all references; callers sharing a walk with
    classification labels can select only the original contribution cohort. Errors
    invalidate the totals instead of exposing partial totals as complete ones.
    """
    roots = sorted({_absolute(p) for p in roots}, key=str)
    excludes = {_absolute(p) for p in exclude_paths}
    pruned = {_absolute(p) for p in prune_paths}
    paths, inodes = set(), {}
    # Each inode's first sighting (path, st_size, st_mode, st_nlink), read only
    # to describe a later contradicting sighting; never part of any total.
    first_sightings, allocation_changes, allocation_change_count = {}, [], 0
    observed_paths = set()
    logical = allocated = 0
    errors = []
    partitions = None
    inode_ledger = {}
    partition_logical = {}
    active_before = None
    # Checkpoints share most references (a CAS object per file per commit):
    # build each distinct path once.
    absolute = {}
    def reference_path(path):
        key = os.fspath(path)
        if key not in absolute:
            absolute[key] = _absolute(key)
        return absolute[key]
    groups = {str(name):tuple(map(reference_path, references))
              for name,references in (reference_groups or {}).items()}
    contribution_names=set(groups) if contribution_groups is None else set(map(str,contribution_groups))
    if not contribution_names <= groups.keys():
        raise ValueError('contribution groups must be declared reference groups')
    excluded_devices = set(excluded_devices)
    mount_rows=_mount_table() if mount_roots is not None else []
    mount_index=_mount_index(mount_rows)
    mount_paths=tuple(_absolute(root) for root in (mount_roots or ()))
    root_mounts={root:_mount_lookup((root,*root.parents),mount_index) for root in mount_paths}
    root_devices={root:_device(root) for root in mount_paths}
    reference_memberships = {}
    reference_identities = {}
    for name,references in groups.items():
        for reference in references:
            reference_memberships.setdefault(reference,set()).add(name)
    excluded_at = {}
    for name,excluded in (reference_excludes or {}).items():
        for path in excluded:
            excluded_at.setdefault(_absolute(path),set()).add(name)
    group_inodes = {name:set() for name in groups}
    group_logical = {name:0 for name in groups}
    group_sizes = inodes
    if storage_partitions is not None:
        declared_roots = storage_partitions.get("roots") if isinstance(storage_partitions, dict) else None
        if (not isinstance(declared_roots, dict) or set(declared_roots) != {"base", "controller", "scope_control"}
                or any(not isinstance(value, (list, tuple)) or not value for value in declared_roots.values())):
            raise ValueError("native storage partitions require explicit base/controller/scope_control roots")
        partitions = {name: tuple(_absolute(root) for root in value) for name, value in declared_roots.items()}
        partition_logical = {name: 0 for name in partitions}
        active_before = _active_upper(storage_partitions)
    def labels(path):
        if partitions is None:
            return 0, 0
        components = 0
        for index, (_, roots) in enumerate(partitions.items()):
            if any(path == root or root in path.parents for root in roots):
                components |= 1 << index
        subsets = 0
        for base in partitions["base"]:
            if base in path.parents:
                name = path.relative_to(base).parts[0]
                if name == "lower": subsets |= 1
                if name == "sidecar": subsets |= 2
                if name == "upper" or re.fullmatch(r"u[0-9]+", name): subsets |= 4
                layer = base / name
                if (name == "upper" or re.fullmatch(r"u[0-9]+", name)) and str(layer) != active_before.get("path"):
                    subsets |= 8
        return components, subsets
    def visit(path, root=False, members=frozenset(), dropped=frozenset()):
        # A child is visited only below a visited directory, so only a root
        # needs its ancestors checked; group membership and reference
        # exclusions likewise come down from the parent.
        nonlocal logical, allocated, allocation_change_count
        if ((not root and path in pruned) or path in paths or
                (excludes and (path in excludes or (root and any(parent in excludes for parent in path.parents))))):
            return
        paths.add(path)
        try:
            info = path.lstat()
            if info.st_dev in excluded_devices:
                return
            ancestors=None
            if mount_roots is not None:
                ancestors=(path,*path.parents)
                owners=[root_mounts[ancestor] for ancestor in ancestors if ancestor in root_mounts]
                observed_mount=_mount_lookup(ancestors,mount_index)
                if observed_mount and observed_mount.get('source') in excluded_mount_sources:
                    return
                if not owners or observed_mount is None or not any(
                        owner is not None and owner["mount_id"] == observed_mount["mount_id"] for owner in owners) or not any(
                            info.st_dev == root_devices[ancestor] for ancestor in ancestors if ancestor in root_devices):
                    raise ValueError("unrecognized nested mount in external native domain")
            if not hasattr(info, "st_blocks"):
                raise ValueError("filesystem does not expose st_blocks")
            if info.st_blocks < 0 or info.st_size < 0:
                raise ValueError("negative inode counters")
            observed_paths.add(path)
            if path in reference_memberships:
                reference_identities[str(path)]=dict(device=info.st_dev,inode=info.st_ino,
                    directory=stat.S_ISDIR(info.st_mode))
            key = (info.st_dev, info.st_ino)
            size = info.st_blocks * 512
            if key in inodes:
                if inodes[key] != size:
                    errors.append('inode allocation changed within boundary snapshot')
                    allocation_change_count += 1
                    if len(allocation_changes) < INODE_CHANGE_DETAIL_LIMIT:
                        allocation_changes.append((key, first_sightings[key], inodes[key],
                            (path, info.st_size, info.st_blocks, info.st_mode, getattr(info, 'st_nlink', None))))
            else:
                allocated += size
                inodes[key] = size
                first_sightings[key] = (path, info.st_size, info.st_mode, getattr(info, 'st_nlink', None))
            if groups:
                members = members | reference_memberships.get(path, frozenset())
                dropped = dropped | excluded_at.get(path, frozenset())
                for name in members - dropped:
                    group_inodes[name].add(key)
                    if stat.S_ISREG(info.st_mode):
                        group_logical[name] += info.st_size
            components, subsets = labels(path)
            if partitions is not None:
                previous = inode_ledger.get(key)
                inode_ledger[key] = (inodes[key],
                                     components | (previous[1] if previous else 0),
                                     subsets | (previous[2] if previous else 0))
            if stat.S_ISREG(info.st_mode):
                logical += info.st_size
                if partitions is not None:
                    for index, name in enumerate(partitions):
                        if components & (1 << index): partition_logical[name] += info.st_size
            elif stat.S_ISDIR(info.st_mode):
                with os.scandir(path) as entries:
                    for entry in entries:
                        if root and any(fnmatch.fnmatchcase(entry.name, pattern) for pattern in root_excludes):
                            continue
                        visit(path / entry.name, members=members, dropped=dropped)
        except (OSError, ValueError, RecursionError) as exc:
            errors.append(f"{path}: {exc}")
    for root in roots:
        members = dropped = frozenset()
        if reference_memberships or excluded_at:
            above = root.parents
            members = frozenset(name for parent in above for name in reference_memberships.get(parent, ()))
            dropped = frozenset(name for parent in above for name in excluded_at.get(parent, ()))
        visit(root, root=True, members=members, dropped=dropped)
    if mount_roots is not None:
        def relevant(rows):
            return [row for row in rows if any(Path(row['mountpoint']) == root
                or root in Path(row['mountpoint']).parents or Path(row['mountpoint']) in root.parents
                for root in mount_paths)]
        if relevant(mount_rows) != relevant(_mount_table()):
            errors.append('external native mount membership changed during boundary walk')
    reason = "; ".join(errors) if errors else ("no roots declared" if not roots else None)
    result = {"logical_content_bytes": metric(logical, reason=reason),
            "inode_allocated_bytes": metric(allocated, reason=reason),
            "unique_inodes": metric(len(inodes), "inodes", reason),
            "roots": [str(p) for p in roots], "root_namespace_excludes": list(root_excludes), "errors": errors,
            "accounting": "logical regular-file st_size per pathname; allocated st_blocks*512 deduplicated by device/inode",
            "exclusive_physical_bytes": metric(reason="st_blocks cannot identify shared extents, compression or exclusive physical ownership")}
    if allocation_change_count:
        result['inode_allocation_changes'] = _inode_change_detail(roots, allocation_change_count, allocation_changes)
    if groups:
        accumulated = set()
        # How many contribution groups hold each inode, counted once.
        holders = collections.Counter(key for name in groups if name in contribution_names for key in group_inodes[name])
        referenced = {}
        for name,references in groups.items():
            selected = group_inodes[name]
            missing = [str(path) for path in references if path not in observed_paths]
            group_reason = reason or ('required reference roots not observed: '+', '.join(missing) if missing else
                'no retained backing references available' if not references else None)
            contribution_reason=group_reason or ('classification-only membership; outside contribution cohort'
                                                if name not in contribution_names else None)
            referenced[name] = dict(roots=list(map(str,references)),
                contribution_reference=name in contribution_names,
                root_identities={str(path):reference_identities.get(str(path)) for path in references},
                logical_content_bytes=metric(group_logical[name],reason=group_reason),
                inode_allocated_bytes=metric(sum(group_sizes[key] for key in selected),reason=group_reason),
                shared_inode_bytes=metric(sum(group_sizes[key] for key in selected if holders[key] > 1),reason=contribution_reason),
                shared_with_earlier_inode_bytes=metric(sum(group_sizes[key] for key in selected & accumulated),reason=contribution_reason),
                newly_referenced_inode_bytes=metric(sum(group_sizes[key] for key in selected - accumulated),reason=contribution_reason))
            if name in contribution_names:
                accumulated.update(selected)
            referenced[name]['cumulative_referenced_inode_bytes'] = metric(sum(group_sizes[key] for key in accumulated),reason=contribution_reason)
            referenced[name]['accounting'] = 'same final inode ledger; first-reference contribution depends on inventory order; not causal save traffic or exclusive COW extents; logical native pathname bytes remain separate'
        result['reference_groups'] = referenced
        result['contribution_reference_groups']=[name for name in groups if name in contribution_names]
        result['reference_subtotals_additive_safe']=all(count <= 1 for count in holders.values())
        if include_inode_membership:
            result['inode_membership'] = [dict(device=key[0],inode=key[1],allocated_bytes=size,
                references=[name for name,values in group_inodes.items() if key in values])
                for key,size in group_sizes.items()]
    if partitions is not None:
        shared = sum(mask != 0 and mask & (mask - 1) != 0 for _, mask, _ in inode_ledger.values())
        unassigned = sum(mask == 0 for _, mask, _ in inode_ledger.values())
        qualification_reason = reason
        additive_reason = qualification_reason or ("cross-partition inode ownership overlap" if shared else
                                                   "allocated inode outside declared partitions" if unassigned else None)
        values = {}
        for index, name in enumerate(partitions):
            selected = [size for size, mask, _ in inode_ledger.values() if mask & (1 << index)]
            overlap = any(mask & (1 << index) and mask & (mask - 1) for _, mask, _ in inode_ledger.values())
            component_reason = qualification_reason or ("cross-partition hardlink/root overlap; component attribution unavailable" if overlap else None)
            values[name] = {"roots": list(map(str, partitions[name])),
                            "logical_content_bytes": metric(partition_logical[name], reason=qualification_reason),
                            "inode_allocated_bytes": metric(sum(selected), reason=component_reason)}
        subsets = {name: metric(sum(size for size, _, mask in inode_ledger.values() if mask & bit), reason=qualification_reason)
                   for name, bit in (("baseline_lower_bytes", 1), ("sidecar_bytes", 2),
                                     ("persistent_layers_bytes", 4), ("frozen_layers_bytes", 8))}
        active_after = _active_upper(storage_partitions)
        active_reason = None
        if active_before.get("status") != "ok" or active_after != active_before:
            active_reason = "active upper pointer missing, invalid or changed during boundary snapshot"
        elif tuple(active_before["layer_identity"]) not in inode_ledger:
            active_reason = "active upper identity not observed in the same allocated-domain pass"
        if active_reason:
            subsets["frozen_layers_bytes"] = metric(reason=active_reason)
        result["native_partitions"] = {"schema": "native-inode-partitions-v1", "components": values,
            "active_upper_proof": {**active_before, "qualified": active_reason is None, "reason": active_reason},
            "subsets": subsets, "shared_inode_count": metric(shared, "inodes", qualification_reason),
            "unassigned_inode_count": metric(unassigned, "inodes", qualification_reason),
            "additive_safe": additive_reason is None, "qualification_reason": additive_reason,
            "union_inode_allocated_bytes": metric(allocated, reason=qualification_reason),
            "accounting": "same allocated-domain walk/inode ledger; additive base+controller+scope only when disjoint; base subsets are not additive; not exclusive extents"}
    for observation in [result,*result.get('reference_groups',{}).values()]:
        observation['logical_content_bytes']['basis']='regular_file_pathname_bytes'
        observation['inode_allocated_bytes']['basis']='filesystem_reported_st_blocks_512_inode_union'
    return result


def collect_zfs(dataset, *, runner=subprocess.run, sync_pool=False, sync_timeout_s=None):
    """Native ZFS byte properties of one dataset or snapshot.

    ZFS updates a dataset's space properties only when a transaction group
    syncs (up to zfs_txg_timeout later, or earlier past the dirty-data
    threshold). With sync_pool a boundary first waits for that (`zpool sync`),
    so it counts every write made before it: CRAB copies the image rootfs into
    a fresh leaf dataset seconds before begin, and an unsynced begin read it as
    absent (w2f, W2 row 43: begin used 24576, the first
    snapshot, before any tool, 181549568 written since creation).

    The sync writes back everything still dirty in the pool, so it is as slow
    as the disk: at begin that is what preparation left behind (CRAB's copied
    rootfs), on a slow disk at about 12 MB/s. It runs outside the measured
    window, and the caller bounds it with the harness's preparation bound
    (sync_timeout_s): a fixed 120 s timed out on W4a timing row 14 (CRAB
    x ripgrep, slow disk), whose begin then lost per_run_growth, while the same
    row synced in 13.7 s on. A sync without a declared
    bound, or one that fails or runs past it, leaves the properties
    unavailable rather than possibly stale."""
    result = {p: metric(reason="no ZFS dataset declared") for p in ZFS_PROPERTIES}
    if dataset is None:
        return {"dataset": None, "properties": result}
    if not isinstance(dataset, str) or not dataset or dataset.startswith("-") or any(c.isspace() for c in dataset):
        raise ValueError("invalid dataset identifier")
    # The sync's own outcome and duration, recorded beside the properties like
    # every other method's begin flush (StorageSampler storage_flush), so the
    # time CRAB's boundary spent writing back is visible, not only its effect.
    pool_sync = None
    try:
        if sync_pool:
            pool_sync = dict(command="zpool sync", pool=dataset.split("/", 1)[0].split("@", 1)[0],
                             bound_s=sync_timeout_s, status="unavailable", wall_ns=None)
            if isinstance(sync_timeout_s, bool) or not isinstance(sync_timeout_s, (int, float)) or sync_timeout_s <= 0:
                raise ValueError("boundary zpool sync bound not declared")
            sync_started = time.monotonic_ns()
            try:
                runner(["zpool", "sync", pool_sync["pool"]],
                       check=True, capture_output=True, text=True, timeout=sync_timeout_s)
            finally:
                pool_sync["wall_ns"] = time.monotonic_ns() - sync_started
            pool_sync["status"] = "ok"
        completed = runner(["zfs", "get", "-Hp", "-o", "property,value", ",".join(ZFS_PROPERTIES), dataset],
                           check=True, capture_output=True, text=True, timeout=10)
        observed = {}
        for line in completed.stdout.splitlines():
            prop, value = line.split("\t")
            if prop not in ZFS_PROPERTIES or prop in observed:
                raise ValueError("unexpected or duplicate ZFS property")
            observed[prop] = value
        for prop in ZFS_PROPERTIES:
            try:
                value = int(observed[prop])
                if value < 0:
                    raise ValueError("negative native counter")
                result[prop] = metric(value)
            except (KeyError, ValueError) as exc:
                result[prop] = metric(reason=f"ZFS {prop} unavailable: {exc}")
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        result = {p: metric(reason=f"ZFS native query unavailable: {exc}") for p in ZFS_PROPERTIES}
        if pool_sync is not None and pool_sync["status"] != "ok":
            pool_sync["reason"] = str(exc)
    observation = {"dataset": dataset, "properties": result,
            "accounting": "native ZFS byte properties; used includes dataset/snapshots/children/reservations; not inode st_blocks",
            "exclusive_physical_bytes": metric(reason="native ZFS used is dataset accounting, not exclusive device-sector ownership")}
    if pool_sync is not None:
        observation["pool_sync"] = pool_sync
    return observation


def _filesystems(roots, mounts):
    """Distinct filesystems (st_dev) holding ``roots``, first root first, with
    the mount row each belongs to; a root that cannot be stat'ed is listed."""
    index, seen, rows = _mount_index(mounts), set(), []
    for root in roots:
        path = _absolute(root)
        try:
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                # Never traverse a link: it lives on its directory's filesystem.
                path = path.parent
                info = os.lstat(path)
            device = info.st_dev
        except OSError as exc:
            rows.append(dict(path=str(path), device=None, mount=None, error=str(exc)))
            continue
        if device in seen:
            continue
        seen.add(device)
        rows.append(dict(path=str(path), device=device, mount=_mount_lookup((path, *path.parents), index)))
    return rows


def flush_filesystems(roots, *, timeout_s, runner=subprocess.run, mounts=None, zpool_synced=False):
    """syncfs(2) every filesystem holding ``roots`` before a measured window.

    The begin storage boundary of a ZFS method waits for `zpool sync`
    (collect_zfs), which writes back what preparation left dirty: CRAB's copied
    rootfs. Every other method's preparation also copies the task tree into its
    own store (NoCP's workspace copy, the BranchFS/DeltaFS-core/RegenFS-Base,
    ContextFS's source and CAS store) on the ext4 row disk, but nothing flushed
    it, so its writeback ran inside the agent's measured tools, competing with
    their I/O, while CRAB's did not. This gives every method the same flush, of
    its own storage, outside the measured window: one `sync --file-system`
    (syncfs) per distinct filesystem (one superblock each), under the caller's
    declared bound, shared by all of them, the same bound as the zpool sync.

    A ZFS filesystem is left to its pool's `zpool sync` when ``zpool_synced``
    (CRAB keeps exactly its former flush; syncfs on ZFS would also commit the
    intent log). A FUSE view is not synced: its daemon's backing files are the
    roots on the real filesystem. A failed or timed-out flush is recorded and
    never fails the row: unlike ZFS counters, ext4 st_blocks already include
    delayed allocations, so no space value depends on it."""
    started = time.monotonic_ns()
    record = dict(method="syncfs(2) per distinct filesystem (sync --file-system)", bound_s=timeout_s,
                  filesystems=[], scope="every filesystem holding the declared retained roots (writable state and "
                  "checkpoint store), at the begin boundary before the measured window; a ZFS pool is flushed by its "
                  "zpool sync (zfs.pool_sync)")
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or timeout_s <= 0:
        record.update(status="unavailable", reason="boundary flush bound not declared", wall_ns=0)
        return record
    deadline = started + int(timeout_s * 1e9)
    for row in _filesystems(roots, _mount_table() if mounts is None else mounts):
        mount = row.pop("mount") or {}
        entry = dict(row, mountpoint=mount.get("mountpoint"), filesystem=mount.get("filesystem"), source=mount.get("source"))
        record["filesystems"].append(entry)
        if entry["device"] is None:
            entry.update(status="unavailable", reason="root unavailable: " + entry.pop("error"))
            continue
        filesystem = entry["filesystem"] or ""
        if zpool_synced and filesystem == "zfs":
            entry["status"] = "covered_by_zpool_sync"
            continue
        if filesystem == "fuse" or filesystem.startswith("fuse."):
            entry["status"] = "not_flushed_fuse_view"
            continue
        remaining = (deadline - time.monotonic_ns()) / 1e9
        if remaining <= 0:
            entry.update(status="unavailable", reason="boundary flush bound exhausted by earlier filesystems")
            continue
        flush_started = time.monotonic_ns()
        try:
            runner(["sync", "--file-system", entry["path"]], check=True, capture_output=True, text=True, timeout=remaining)
            entry["status"] = "ok"
        except (OSError, subprocess.SubprocessError) as exc:
            entry.update(status="unavailable", reason=str(exc))
        entry["wall_ns"] = time.monotonic_ns() - flush_started
    states = {entry["status"] for entry in record["filesystems"]}
    record["status"] = ("unavailable" if not states or states == {"unavailable"} else
                        "partial" if "unavailable" in states else "ok")
    record["wall_ns"] = time.monotonic_ns() - started
    return record


def _zfs_configuration(arguments, names, runner):
    """One read-only `zfs get`/`zpool get` of named properties: their values and
    where each comes from (local, inherited, default). Kept as two plain maps so
    no report flattens a setting such as compression=off into a metric value."""
    try:
        completed = runner(arguments, check=True, capture_output=True, text=True, timeout=10)
        values, sources = {}, {}
        for line in completed.stdout.splitlines():
            prop, value, source = line.split("\t")
            if prop not in names or prop in values:
                raise ValueError("unexpected or duplicate ZFS property " + repr(prop))
            values[prop], sources[prop] = value, source
        missing = [name for name in names if name not in values]
        if missing:
            raise ValueError("ZFS properties missing: " + ",".join(missing))
        return dict(status="ok", values=values, sources=sources)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return dict(status="unavailable", reason=str(exc))


def storage_configuration(roots, *, zfs_dataset=None, runner=subprocess.run, mounts=None):
    """How the method's storage is configured, from read-only sources only.

    The mount table row (filesystem, source, mount and superblock options) of
    every distinct filesystem holding ``roots`` (the ext4 row disk for every
    method, a FUSE view or a ZFS dataset where a method has one) and, with a
    ZFS dataset, its storage properties and its pool's ashift (`zfs get`,
    `zpool get`). Reports used to carry only space counters, so a pool
    compressing or deduplicating CRAB's bytes was invisible beside them."""
    rows = []
    for row in _filesystems(roots, _mount_table() if mounts is None else mounts):
        mount = row.pop("mount") or {}
        rows.append(dict(row, **{key: mount.get(key) for key in
                                 ("mountpoint", "filesystem", "source", "mount_options", "super_options")}))
    result = dict(filesystems=rows, scope="read-only mount table rows of the filesystems holding the declared roots; "
                  "ZFS dataset and pool properties when the method has a dataset")
    if zfs_dataset is not None:
        if not isinstance(zfs_dataset, str) or not zfs_dataset or zfs_dataset.startswith("-") or any(c.isspace() for c in zfs_dataset):
            result["zfs"] = dict(status="unavailable", reason="invalid dataset identifier")
            return result
        pool = zfs_dataset.split("/", 1)[0].split("@", 1)[0]
        dataset = _zfs_configuration(["zfs", "get", "-Hp", "-o", "property,value,source",
                                      ",".join(ZFS_CONFIGURATION_PROPERTIES), zfs_dataset],
                                     ZFS_CONFIGURATION_PROPERTIES, runner)
        pooled = _zfs_configuration(["zpool", "get", "-Hp", "-o", "property,value,source",
                                     ",".join(ZPOOL_CONFIGURATION_PROPERTIES), pool],
                                    ZPOOL_CONFIGURATION_PROPERTIES, runner)
        result["zfs"] = dict(dataset=zfs_dataset, pool=pool, dataset_properties=dataset, pool_properties=pooled,
                             status="ok" if dataset["status"] == pooled["status"] == "ok" else "unavailable")
    return result


def zfs_written(snapshot, *, runner=subprocess.run):
    """A snapshot's native `written`: referenced bytes new since the previous snapshot."""
    if not isinstance(snapshot, str) or '@' not in snapshot or snapshot.startswith('-') or any(c.isspace() for c in snapshot):
        return metric(reason='invalid ZFS snapshot identifier')
    try:
        completed = runner(['zfs', 'get', '-Hp', '-o', 'value', 'written', snapshot],
                           check=True, capture_output=True, text=True, timeout=10)
        value = int(completed.stdout.strip())
        if value < 0:
            raise ValueError('negative native counter')
        return metric(value)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return metric(reason=f'ZFS snapshot written unavailable: {exc}')


def checkpoint_growth(roots, checkpoints, *, exclude_paths=(), native_increments=None):
    """Extra retained bytes per checkpoint, reconstructed after settlement.

    Every checkpoint is retained (no GC), so one final walk of the retained
    roots credits each inode once, to the first checkpoint in native creation
    order whose backing references contain it. native_increments adds counters
    a walk cannot see (a CRAB snapshot's ZFS `written`). An unobservable
    increment leaves that checkpoint and every later cumulative value unavailable.
    """
    groups = {str(row['checkpoint_id']): list(row['references']) for row in checkpoints}
    tree = (collect_tree(roots, exclude_paths=exclude_paths, reference_groups=groups,
                         contribution_groups=tuple(groups), include_inode_membership=False) if groups else None)
    series, cumulative, unavailable = [], 0, []
    for index, row in enumerate(checkpoints, 1):
        key = str(row['checkpoint_id'])
        parts = [tree['reference_groups'][key]['newly_referenced_inode_bytes'], *(native_increments or {}).get(key, [])]
        reason = next((part['reason'] for part in parts if part['status'] != 'ok'), None)
        if reason is None:
            new = metric(sum(part['value'] for part in parts))
        else:
            new = metric(reason=reason)
            unavailable.append(dict(checkpoint_id=row['checkpoint_id'], reason=reason))
        cumulative = cumulative + new['value'] if cumulative is not None and reason is None else None
        series.append(dict(index=index, checkpoint_id=row['checkpoint_id'], new_bytes=new,
                           cumulative_bytes=metric(cumulative) if cumulative is not None else
                           metric(reason='an increment at or before this checkpoint is unavailable')))
    return dict(status='complete' if not unavailable else 'partial', checkpoints=len(checkpoints), series=series,
                unavailable=unavailable, walk_errors=tree['errors'] if tree else [],
                inode_allocated_bytes=tree['inode_allocated_bytes'] if tree else metric(0),
                accounting='final st_blocks*512 per inode, first referencing checkpoint only; plus native per-checkpoint counters; '
                           'data never captured by a checkpoint (current state, initial base, shared sidecar) is not in the series')


REFERENCE_LIST_LIMIT = 256


def summarize_references(point, limit=REFERENCE_LIST_LIMIT):
    """A checkpoint row whose reference lists longer than ``limit`` (ContextFS
    lists every CAS object of every commit) are replaced by their count and
    the SHA-256 of their newline-joined paths. Directory-level references of
    the other methods stay listed."""
    def summary(paths):
        paths = list(map(os.fspath, paths))
        if len(paths) <= limit:
            return paths
        return dict(count=len(paths), sha256=hashlib.sha256('\n'.join(paths).encode('utf-8', 'surrogateescape')).hexdigest(),
                    accounting='paths not listed; SHA-256 of the newline-joined paths in inventory order')
    result = dict(point)
    if isinstance(point.get('backing_references'), list):
        result['backing_references'] = summary(point['backing_references'])
    if isinstance(point.get('purpose_references'), dict):
        result['purpose_references'] = {name: summary(paths) if isinstance(paths, list) else paths
                                         for name, paths in point['purpose_references'].items()}
    return result


def _delta(before, after, reason=None):
    if reason or before["status"] != "ok" or after["status"] != "ok":
        return metric(reason=reason or before["reason"] or after["reason"])
    return metric(after["value"] - before["value"])


def _state(state):
    state = copy.deepcopy(state or {})
    return {key: metric(state[key], "state") if key in state and state[key] is not None else metric(unit="state", reason=f"{key} not supplied by backend")
            for key in ("retention", "depth", "gc")}


def _observation(value, *, basis, scope, sample, method, reason=None):
    result = copy.deepcopy(value)
    if reason:
        result = metric(reason=reason)
    result.update(basis=basis, scope=scope, sampled_monotonic_ns=sample,
                  measurement_method=method, exact_physical=False)
    return result


ACCOUNTING_REVISION = 'storage-direct-v3'
COMPARISON_KINDS = ('native-accounted-current', 'retained-vs-current-view-reference')


def _pair(total, current, *, comparable=False, comparison_kind=None, qualified=False, accounting_revision=ACCOUNTING_REVISION):
    reason = None
    if total['status'] != 'ok' or current['status'] != 'ok':
        reason = total.get('reason') or current.get('reason') or 'incomplete measurement'
    elif total.get('state_identity') != current.get('state_identity') or (comparison_kind is not None and not total.get('state_identity')):
        reason = 'retained/current run or state identities differ'
    elif comparison_kind is not None:
        if comparison_kind not in COMPARISON_KINDS or not qualified:
            reason = 'declared comparison scope or boundary qualification unavailable'
    elif not comparable or (total.get('basis'), total.get('scope')) != (current.get('basis'), current.get('scope')):
        reason = 'native retained and current state attribution is not qualified for comparison'
    if not reason and (not isinstance(total['value'], (int,float)) or not isinstance(current['value'], (int,float))
                       or total['value'] < 0 or current['value'] < 0):
        reason = 'invalid storage byte operand'
    overhead = metric(reason=reason) if reason else metric(total['value'] - current['value'])
    ratio_reason = reason or ('zero current-state denominator' if current['value'] == 0 else None)
    ratio = metric(unit='ratio', reason=ratio_reason) if ratio_reason else metric(total['value'] / current['value'], 'ratio')
    for item in (overhead,ratio):
        item.update(comparison_kind=comparison_kind,accounting_revision=accounting_revision,
                    exact_physical=False,operand_provenance=dict(total=copy.deepcopy(total),current=copy.deepcopy(current)))
    return overhead, ratio


def _device(path):
    try:
        return path.stat().st_dev
    except OSError:
        return None


def _mount_table():
    try:
        rows=[]
        for line in Path('/proc/self/mountinfo').read_text().splitlines():
            first,_,last=line.partition(' - ')
            fields,kind=first.split(),last.split()
            decode=lambda value:re.sub(r'\\([0-7]{3})',lambda match:chr(int(match[1],8)),value)
            rows.append(dict(mount_id=fields[0],device=fields[2],root=decode(fields[3]),
                mountpoint=decode(fields[4]),filesystem=kind[0],source=decode(kind[1]),
                mount_options=fields[5].split(','),super_options=kind[2].split(',')))
        return rows
    except (OSError,ValueError,IndexError):
        return []


def _mount_index(rows):
    # One captured table per boundary. setdefault preserves the old first-row
    # selection when equal-depth mountpoints normalize to the same Path.
    index={}
    for row in rows:
        index.setdefault(Path(row['mountpoint']),row)
    return index


def _mount_lookup(ancestors,index):
    for ancestor in ancestors:
        if ancestor in index:
            return index[ancestor]
    return None


def mount_identity(path, *, mounts=None):
    """Observed Linux mount membership, including bind aliases and nested mounts."""
    path = _absolute(path)
    return _mount_lookup((path,*path.parents),_mount_index(_mount_table() if mounts is None else mounts))


def collect_zfs_identity(dataset, *, runner=subprocess.run):
    started=time.monotonic_ns()
    try:
        if not isinstance(dataset,str) or not dataset or dataset.startswith('-') or any(c.isspace() for c in dataset):
            raise ValueError('owned dataset identifier unavailable')
        result=runner(['zfs','get','-Hp','-o','property,value','guid,mountpoint,origin',dataset],
            check=True,capture_output=True,text=True,timeout=10)
        values=dict(line.split('\t') for line in result.stdout.splitlines())
        if not values.get('guid','').isdigit() or not values.get('mountpoint','').startswith('/') or 'origin' not in values:
            raise ValueError('missing dataset identity properties')
        return dict(status='ok',dataset=dataset,**values,sampled_monotonic_ns=started)
    except (OSError,ValueError,subprocess.SubprocessError) as error:
        return dict(status='unavailable',dataset=dataset,reason=str(error),sampled_monotonic_ns=started)


def native_domain_pair(zfs, external, *, qualified, reason=None):
    """Leaf ZFS occupied bytes plus disjoint owned external inode allocation."""
    props=zfs.get('properties',{})
    def prop(name):return props.get(name,metric(reason='native '+name+' missing'))
    groups=external.get('reference_groups',{})
    components={name:prop(propname) for name,propname in
        (('z_current','usedbydataset'),('z_history','usedbysnapshots'),('reservation_bytes','usedbyrefreservation'))}
    components.update(e_retained=external['inode_allocated_bytes'],**{name:groups.get(group,{}).get(
        'inode_allocated_bytes',metric(reason='external '+group+' unavailable')) for name,group in
        (('e_process','process'),('e_history_metadata','history_metadata'),('e_current','current_metadata'))})
    native_reason=None if qualified else 'native domain ownership/identity not proven'
    required=[prop(name) for name in ('used','usedbydataset','usedbysnapshots','usedbychildren','usedbyrefreservation')]
    missing=[value for value in required if value['status'] != 'ok']
    if missing:
        # Name the cause (a boundary whose zpool sync failed or timed out says so).
        native_reason=native_reason or 'native property decomposition incomplete: '+str(missing[0].get('reason'))
    elif prop('usedbychildren')['value'] != 0:
        native_reason=native_reason or 'non-leaf native dataset is unsupported'
    elif prop('used')['value'] != sum(prop(name)['value'] for name in ('usedbydataset','usedbysnapshots','usedbyrefreservation')):
        native_reason=native_reason or 'native used decomposition inconsistent at boundary; accounting lag possible'
    reason=reason or native_reason
    if components['e_retained']['status'] != 'ok':
        reason=reason or 'external native ledger incomplete'
    # Purpose references may overlap and are optional subdivisions of the union.
    # Missing process/history detail must not invalidate an otherwise valid T.
    current_reason=reason
    if components['e_current']['status'] != 'ok':
        current_reason=current_reason or 'current external metadata membership unavailable'
    elif components['e_retained']['status'] == 'ok' and components['e_current']['value'] > components['e_retained']['value']:
        current_reason=current_reason or 'current external metadata is not a retained membership subset'
    def value(names,unavailable_reason):
        return metric(reason=unavailable_reason) if unavailable_reason else metric(sum(components[name]['value'] for name in names))
    return dict(components=components,total_retained_bytes=value(('z_current','z_history','e_retained'),reason),
        current_state_only_bytes=value(('z_current','e_current'),current_reason),qualified=current_reason is None,reason=current_reason,
        filesystem_only=dict(total_retained_bytes=value(('z_current','z_history'),native_reason),
            current_state_only_bytes=value(('z_current',),native_reason),qualified=native_reason is None,reason=native_reason,
            scope='owned leaf dataset filesystem only; external process recovery and metadata excluded'),
        accounting='occupied native leaf dataset plus disjoint external inode union; reservations excluded; purpose references may overlap')


class StorageSampler:
    """Single-use begin/event/end sampler; timing events never walk file trees.

    ``isolated_domain`` asserts all allocated_roots and the optional ZFS dataset
    are dedicated to this run. It does not turn allocated inode bytes into
    exclusive extent bytes. Caller must exclude trace logs and instrumentation.
    """
    def __init__(self, logical_roots, allocated_roots, *, zfs_dataset=None,
                 isolated_domain=False, exclude_paths=(), zfs_runner=subprocess.run, logical_root_excludes=(), storage_partitions=None,
                 no_history=False, identity=None, coverage_reason=None,
                 retained_scope='owned run persistent state',current_scope='owned run persistent state',current_native_roots=None,
                 comparison_kind=None, native_accounting=None, purpose_groups=None, logical_current_scope=None,
                 current_view_allocation_basis="filesystem_reported_st_blocks", current_view_allocation_real=True,
                 task_roots=(), aggregate_only=False, zfs_sync_timeout_s=None,
                 boundary_flush_timeout_s=None, record_configuration=False, storage_runner=subprocess.run):
        self.logical_current_scope=logical_current_scope or current_scope
        # The bound for each boundary's `zpool sync` (collect_zfs), from the caller.
        self.zfs_sync_timeout_s = zfs_sync_timeout_s
        # The begin boundary's syncfs of the method's own filesystems
        # (flush_filesystems) and its read-only storage configuration
        # (storage_configuration). The collector requests neither unless the
        # caller declares them; storage_runner runs their commands.
        self.boundary_flush_timeout_s = boundary_flush_timeout_s
        self.record_configuration = record_configuration
        self.storage_runner = storage_runner
        # Every method reports its task workspace and the agent's session state
        # apart from the current-state union; the collector adds agent roots.
        self.task_roots, self.agent_roots = tuple(task_roots), ()
        self.current_view_allocation_real = current_view_allocation_real
        self.comparison_kind = comparison_kind
        self.native_accounting = copy.deepcopy(native_accounting)
        self.aggregate_only = aggregate_only
        self.accounting_revision = 'storage-boundary-v1' if aggregate_only else ACCOUNTING_REVISION
        self.purpose_groups = {} if aggregate_only else copy.deepcopy(purpose_groups or {})
        self.logical_roots = tuple(logical_roots)
        self.allocated_roots = tuple(allocated_roots)
        self.zfs_dataset, self.isolated_domain = zfs_dataset, isolated_domain is True
        self.exclude_paths, self.zfs_runner = tuple(exclude_paths), zfs_runner
        self.logical_root_excludes = tuple(logical_root_excludes)
        self.storage_partitions = None if aggregate_only else copy.deepcopy(storage_partitions)
        self.no_history = no_history
        self.current_view_allocation_basis = current_view_allocation_basis
        self.identity, self.coverage_reason = copy.deepcopy(identity or {}), coverage_reason
        self.retained_scope, self.current_scope = retained_scope, current_scope
        self.current_native_roots = tuple(current_native_roots) if current_native_roots is not None else None
        if self.current_native_roots is not None and any(
                not any(_absolute(root) == _absolute(retained) or _absolute(retained) in _absolute(root).parents
                        for retained in self.allocated_roots) for root in self.current_native_roots):
            raise ValueError('proven current native references must belong to the declared retained domain')
        self.checkpoints = {}
        self.reference_groups = None
        self.events, self.initial, self.final = [], None, None
        self._ended = False

    def _snapshot(self, label, state, scan, *, begin=False):
        started = time.monotonic_ns()
        row = {"label": str(label), "monotonic_ns": started, "backend_state": _state(state), "tree_scan_performed": scan}
        if begin:
            # Before the walk, like CRAB's begin `zpool sync` below: every method
            # writes back its own preparation outside the measured window. It is
            # part of this boundary's collection_wall_ns, as the zpool sync is.
            row["storage_flush"] = (flush_filesystems(self.allocated_roots, timeout_s=self.boundary_flush_timeout_s,
                                                      runner=self.storage_runner, zpool_synced=self.zfs_dataset is not None)
                                    if self.boundary_flush_timeout_s is not None else
                                    dict(status="not_requested", reason="the caller declared no boundary flush bound"))
        if scan:
            native_before = None
            if self.native_accounting:
                rootfs = _absolute(self.native_accounting['rootfs'])
                native_before = dict(dataset=collect_zfs_identity(self.zfs_dataset,runner=self.zfs_runner),
                    mount=mount_identity(rootfs),device=_device(rootfs))
            groups = {} if self.aggregate_only else dict(self.reference_groups or {})
            checkpoint_contributions=tuple(key for key in groups if key in self.checkpoints)
            if self.current_native_roots is not None and not (self.aggregate_only and self.no_history and
                    self.logical_roots == self.allocated_roots and not self.logical_root_excludes):
                groups['__current_native_state__'] = self.current_native_roots
            logical_groups, reference_excludes, purpose_sources = {}, {}, {}
            for name,declaration in self.purpose_groups.items():
                for membership in ('current','retained'):
                    references=declaration.get(membership,[])
                    if not references:
                        continue
                    key='__purpose_'+membership+'__:'+name
                    task_excludes=self.logical_root_excludes if name.startswith('task_state') else ()
                    # A reference group can share a walk only with the same
                    # mounted/backing view and root-exclusion semantics.
                    domains=[('logical',self.logical_roots,self.logical_root_excludes),
                             ('allocated',self.allocated_roots,())]
                    for domain,roots,excludes in (domains if membership == 'current' else reversed(domains)):
                        if task_excludes != excludes:
                            continue
                        if task_excludes and any(_absolute(path) not in tuple(map(_absolute,roots)) for path in references):
                            continue  # root-name exclusions apply separately at each declared purpose root
                        if self.native_accounting and domain == 'allocated':
                            continue  # external native views require mount/device checks below
                        if all(any(_absolute(path) == _absolute(root) or _absolute(root) in _absolute(path).parents
                                   for root in roots) for path in references):
                            (logical_groups if domain == 'logical' else groups)[key]=references
                            reference_excludes[key]=declaration.get('exclude_paths',[])
                            purpose_sources[(name,membership)]=(domain,key)
                            break
            for key, roots in (('__task_state__', self.task_roots), ('__agent_state__', self.agent_roots)):
                if roots:
                    logical_groups[key] = roots
            same_view=(self.logical_roots == self.allocated_roots and not self.logical_root_excludes
                       and self.storage_partitions is None and not self.native_accounting)
            if same_view:
                groups.update(logical_groups)
                row['allocated_domain']=collect_tree(self.allocated_roots,exclude_paths=self.exclude_paths,
                    reference_groups=groups,reference_excludes=reference_excludes,contribution_groups=checkpoint_contributions,
                    include_inode_membership=not self.aggregate_only)
                row['logical_tree']=copy.deepcopy(row['allocated_domain'])
            else:
                row['logical_tree']=collect_tree(self.logical_roots,exclude_paths=self.exclude_paths,
                    root_excludes=self.logical_root_excludes,reference_groups=logical_groups,reference_excludes=reference_excludes,
                    contribution_groups=(),include_inode_membership=not self.aggregate_only)
                if self.aggregate_only and self.native_accounting:
                    reason='aggregate native totals use canonical ZFS counters plus the external union; diagnostic pathname union not collected'
                    row['allocated_domain']=dict(status='not-collected',reason=reason,
                        roots=list(map(str,self.allocated_roots)),logical_content_bytes=metric(reason=reason),
                        inode_allocated_bytes=metric(reason=reason),exclusive_physical_bytes=metric(reason=reason))
                else:
                    row['allocated_domain']=collect_tree(self.allocated_roots,exclude_paths=self.exclude_paths,
                        storage_partitions=self.storage_partitions,reference_groups=groups,reference_excludes=reference_excludes,
                        contribution_groups=checkpoint_contributions,
                        prune_paths=[rootfs] if self.native_accounting else [],include_inode_membership=not self.aggregate_only)
            row["zfs"] = collect_zfs(self.zfs_dataset, runner=self.zfs_runner, sync_pool=True,
                                     sync_timeout_s=self.zfs_sync_timeout_s)
            row['zfs']['sampled_monotonic_ns'] = time.monotonic_ns()
            if begin and self.record_configuration:
                # After the zpool sync, so compressratio covers the synced begin state.
                row["storage_configuration"] = storage_configuration(
                    list(dict.fromkeys([*self.allocated_roots, *self.logical_roots])),
                    zfs_dataset=self.zfs_dataset, runner=self.storage_runner)
            native_pair = None
            if self.native_accounting:
                external_groups=self.native_accounting['external_groups']
                external_roots=list(dict.fromkeys(path for roots in external_groups.values() for path in roots))
                external_references=dict(external_groups)
                for name,declaration in self.purpose_groups.items():
                    for membership in ('current','retained'):
                        references=declaration.get(membership,[])
                        if not references or (name,membership) in purpose_sources:
                            continue
                        if self.logical_root_excludes and name.startswith('task_state'):
                            continue
                        if all(any(_absolute(path) == _absolute(root) or _absolute(root) in _absolute(path).parents
                                   for root in external_roots) for path in references):
                            key='__purpose_'+membership+'__:'+name
                            external_references[key]=references
                            reference_excludes[key]=declaration.get('exclude_paths',[])
                            purpose_sources[(name,membership)]=('external',key)
                external=collect_tree(external_roots,exclude_paths=self.exclude_paths,
                    reference_groups=external_references,reference_excludes=reference_excludes,
                    contribution_groups=tuple(external_groups),
                    excluded_devices=[native_before['device']],mount_roots=external_roots,
                    excluded_mount_sources=[self.zfs_dataset],include_inode_membership=not self.aggregate_only)
                for name,roots in external_groups.items():
                    if not roots and not external['errors']:
                        external['reference_groups'][name]['inode_allocated_bytes']=metric(0)
                        external['reference_groups'][name]['logical_content_bytes']=metric(0)
                native_after=dict(dataset=collect_zfs_identity(self.zfs_dataset,runner=self.zfs_runner),
                    mount=mount_identity(rootfs),device=_device(rootfs))
                before_identity={key:value for key,value in native_before['dataset'].items() if key != 'sampled_monotonic_ns'}
                after_identity={key:value for key,value in native_after['dataset'].items() if key != 'sampled_monotonic_ns'}
                mounted=native_before['mount'] or {}
                qualified=(self.isolated_domain and before_identity.get('status') == 'ok' and before_identity == after_identity
                    and native_before['device'] is not None and native_before['mount'] == native_after['mount'] and native_before['device'] == native_after['device']
                    and mounted.get('filesystem') == 'zfs' and mounted.get('source') == self.zfs_dataset
                    and _absolute(mounted.get('mountpoint','/')) == rootfs
                    and _absolute(before_identity.get('mountpoint','/')) == rootfs
                    and self.native_accounting.get('ownership_proven') is True)
                native_pair=native_domain_pair(row['zfs'],external,qualified=qualified,
                    reason=self.native_accounting.get('coverage_reason'))
                row['native_domains']=dict(**native_pair,external_ledger=external,identity_before=native_before,
                    identity_after=native_after,shared_base_policy=self.native_accounting.get('shared_base_policy'),
                    started_monotonic_ns=started,finished_monotonic_ns=time.monotonic_ns(),
                    canonical_properties='zfs',historical_purpose_attribution='unavailable inside compressed/shared ZFS history')
            total = row['allocated_domain']['inode_allocated_bytes']
            logical_current = row['logical_tree']['logical_content_bytes']
            direct_no_history = self.no_history and self.logical_roots == self.allocated_roots and not self.logical_root_excludes
            current_reason = None
            if native_pair is not None:
                total=native_pair['total_retained_bytes']
                current=native_pair['current_state_only_bytes']
                current_basis='native_accounted_domains'
                current_method='ZFS usedbydataset plus current external metadata membership subset'
            elif direct_no_history:
                current = total
                current_basis = 'inode_allocation'
                current_method = 'same-domain no-history union'
            elif self.current_native_roots is not None:
                current = row['allocated_domain']['reference_groups']['__current_native_state__']['inode_allocated_bytes']
                current_basis = 'inode_allocation'
                current_method = 'backend-proven current native reference subset in retained inode ledger'
            else:
                current = row['logical_tree']['inode_allocated_bytes']
                current_basis = 'current_view_reported_inode_allocation'
                current_method = 'current effective-view st_blocks*512; filesystem-reported reference allocation'
                if not self.current_view_allocation_real:
                    current_reason = 'current view allocation is synthesized, not physical; use logical bytes'
            scope = self.retained_scope
            pair = dict(total_retained_bytes=_observation(total, basis='native_accounted_domains' if native_pair is not None else 'inode_allocation', scope=scope,
                            sample=started, method='ZFS occupied leaf plus disjoint external inode union' if native_pair is not None else 'single retained-domain inode union', reason=self.coverage_reason),
                        current_state_only_bytes=_observation(current, basis=current_basis, scope=self.current_scope,
                            sample=started,method=current_method,reason=current_reason),
                        logical_total_retained_bytes=_observation(row['allocated_domain']['logical_content_bytes'],
                            basis='regular_file_pathname_bytes',scope='declared native pathname union; excludes invisible filesystem history' if native_pair is not None else scope,sample=started,method='retained native regular-file pathnames'),
                        logical_current_state_only_bytes=_observation(logical_current,basis='regular_file_pathname_bytes',
                            scope=self.logical_current_scope,sample=started,method='current effective-view regular-file pathnames'),
                        **{name: _observation((row['logical_tree'].get('reference_groups') or {}).get(key, {}).get(
                                'logical_content_bytes', metric(reason='roots not declared')), basis='regular_file_pathname_bytes',
                                scope=scope_name, sample=started, method='current effective-view regular-file pathnames')
                           for name, key, scope_name in (
                               ('logical_task_state_bytes', '__task_state__', 'agent-visible task workspace, same paths for every method'),
                               ('logical_agent_state_bytes', '__agent_state__', 'Pi session and worker configuration'))},
                        exact_physical_bytes=metric(reason='shared extents, compression and exclusive physical ownership are not proven'),
                        state_identity=copy.deepcopy(state or {}))
            if current_basis == 'current_view_reported_inode_allocation':
                pair['current_state_only_bytes']['reported_allocation_basis']=self.current_view_allocation_basis
            comparison_kind=('native-accounted-current' if native_pair is not None or direct_no_history or self.current_native_roots is not None
                             else (self.comparison_kind or 'retained-vs-current-view-reference'))
            comparison_qualified=(native_pair['qualified'] if native_pair is not None else self.isolated_domain)
            pair.update(comparison_kind=comparison_kind,accounting_revision=self.accounting_revision,
                state_scope=self.native_accounting.get('state_scope') if self.native_accounting else
                    dict(retained=self.retained_scope,current=self.current_scope),
                qualifications=dict(comparison_proven=comparison_qualified and (state or {}).get('settled') is not False,isolated_domain=self.isolated_domain,
                    reason=native_pair.get('reason') if native_pair else current_reason,
                    exact_physical=False, current_view_allocation_basis=self.current_view_allocation_basis,
                    metadata_equivalence='not assessed by storage byte collection'),
                difference_semantics='retained storage versus filesystem-reported current-view reference; includes representation and metadata costs' if
                    comparison_kind == 'retained-vs-current-view-reference' else 'extra retained accounted storage versus native current state')
            if native_pair is not None:
                filesystem_pair=copy.deepcopy(native_pair['filesystem_only'])
                for name in ('total_retained_bytes','current_state_only_bytes'):
                    filesystem_pair[name]=_observation(filesystem_pair[name],basis='native_zfs_occupied_bytes',
                        scope=filesystem_pair['scope'],sample=started,method='same canonical leaf ZFS property observation')
                    filesystem_pair[name]['state_identity']=dict(run=self.identity,state=copy.deepcopy(state or {}),boundary_monotonic_ns=started)
                    if (state or {}).get('settled') is False:
                        filesystem_pair[name].update(status='unavailable',value=None,reason='terminal tool/native settlement not proven')
                filesystem_pair['comparison_kind']='native-accounted-current'
                filesystem_pair['checkpoint_overhead_bytes'],filesystem_pair['storage_amplification']=_pair(
                    filesystem_pair['total_retained_bytes'],filesystem_pair['current_state_only_bytes'],
                    comparison_kind='native-accounted-current',qualified=filesystem_pair['qualified'],accounting_revision=self.accounting_revision)
                pair['filesystem_only']=filesystem_pair
            if self.coverage_reason:
                pair['total_retained_bytes']['observed_inode_component_bytes'] = total
                pair['total_retained_bytes']['component_observations'] = ['allocated_domain','zfs','native_components']
            for observation in pair.values():
                if isinstance(observation,dict) and 'basis' in observation:
                    observation.update(comparison_kind=comparison_kind,accounting_revision=self.accounting_revision)
                    observation['state_identity'] = dict(run=self.identity,state=copy.deepcopy(state or {}),boundary_monotonic_ns=started)
                    observation['coverage_status'] = 'partial' if (state or {}).get('settled') is False else 'observed'
                    if (state or {}).get('settled') is False:
                        observation['observed_value'] = observation.get('value')
                        observation.update(status='unavailable',value=None,reason='terminal tool/native settlement not proven')
            pair['checkpoint_overhead_bytes'], pair['storage_amplification'] = _pair(pair['total_retained_bytes'], pair['current_state_only_bytes'], comparison_kind=comparison_kind, qualified=comparison_qualified,accounting_revision=self.accounting_revision)
            pair['logical_checkpoint_overhead_bytes'], pair['logical_storage_amplification'] = _pair(
                pair['logical_total_retained_bytes'], pair['logical_current_state_only_bytes'],
                comparison_kind=('native-accounted-current' if direct_no_history else 'retained-vs-current-view-reference'),
                qualified=self.isolated_domain,accounting_revision=self.accounting_revision)
            row['purpose_groups']={}
            for name,declaration in self.purpose_groups.items():
                purpose=dict(purpose=name,scope=declaration.get('scope',name),additive_with_domain_total=False,
                    coverage_status=declaration.get('coverage_status','observed'),coverage_reason=declaration.get('coverage_reason'),
                    accounting='directory/path observations; shared inode memberships retained; nonadditive with native domain totals')
                for membership in ('current','retained'):
                    references=declaration.get(membership,[])
                    status=declaration.get(membership+'_status', 'observed' if references else 'not_applicable')
                    purpose[membership]=dict(status=status,roots=list(map(str,references)))
                    if references:
                        source=purpose_sources.get((name,membership))
                        if source:
                            domain,key=source
                            ledger=external if domain == 'external' else row[domain+'_tree' if domain == 'logical' else 'allocated_domain']
                            purpose[membership].update(copy.deepcopy(ledger['reference_groups'][key]))
                            purpose[membership]['accounting']='same-view boundary reference group; logical bytes per pathname, reported allocation per inode'
                        else:
                            purpose[membership].update(collect_tree(references,
                                exclude_paths=[*self.exclude_paths,*declaration.get('exclude_paths',[])],
                                root_excludes=self.logical_root_excludes if name.startswith('task_state') else ()))
                        purpose[membership]['status']=purpose[membership]['inode_allocated_bytes']['status']
                row['purpose_groups'][name]=purpose
            if self.aggregate_only:
                row['purpose_inode_ledger']=dict(status='not-collected',reason='aggregate boundary totals only')
            elif self.native_accounting:
                row['purpose_inode_ledger']=copy.deepcopy(row['native_domains']['external_ledger'])
                row['purpose_inode_ledger']['scope']='external native process/current/history metadata only; ZFS purpose directory views remain nonadditive with dataset counters'
            else:
                # Purpose observations already share the retained union pass.
                # Keep that ledger (including checkpoint references), avoiding a
                # separate purpose-only walk of the same backing files.
                row['purpose_inode_ledger']=copy.deepcopy(row['allocated_domain'])
                row['purpose_inode_ledger']['scope']='retained boundary union; purpose memberships use __purpose_retained__: keys; checkpoint/current references are nonadditive'
            row['per_run'] = pair
            previous = next((event for event in reversed(self.events) if 'per_run' in event), None)
            row['interval_delta_bytes'] = (_delta(previous['per_run']['total_retained_bytes'],pair['total_retained_bytes'])
                                           if previous else metric(reason='initial sample has no preceding sample'))
            row['interval_delta_semantics'] = 'signed occupied-storage interval change including task writes/deletes/GC; not save-attributed traffic'
        else:
            row["storage_status"] = metric(unit="state", reason="timing profile defers tree and ZFS collection to begin/end")
        row["collection_wall_ns"] = time.monotonic_ns() - started
        self.events.append(row)
        return copy.deepcopy(row)

    def begin(self, state=None):
        if self.initial is not None:
            raise RuntimeError("storage sampler is single-use")
        self.initial = self._snapshot("begin", state, True, begin=True)
        return copy.deepcopy(self.initial)

    def event(self, label, state=None):
        if self.initial is None or self._ended:
            raise RuntimeError("storage event requires an active sampler")
        # Intermediate events never walk the tree; storage is measured at begin/end.
        row = self._snapshot(label, state, False)
        state = state or {}
        identifier = state.get('checkpoint_id')
        if identifier is not None:
            key = str(identifier)
            previous = self.checkpoints.get(key, {})
            self.checkpoints[key] = dict(previous, checkpoint_id=identifier, parent_id=state.get('parent_id'),
                ancestry_coverage='native parent supplied' if state.get('parent_id') is not None else 'native parent not supplied; no ancestry inferred from numeric IDs',
                generation=state.get('generation'), completion_status=state.get('completion_status', 'unavailable'),
                completion_monotonic_ns=state.get('completion_monotonic_ns'), sampled_monotonic_ns=row['monotonic_ns'],
                receipt=copy.deepcopy(state.get('receipt')), backing_references=copy.deepcopy(state.get('backing_references', [])),
                retention_state=state.get('retention_state', 'unknown'),
                creation_observation=previous.get('creation_observation', dict(phase=state.get('observation_phase','native-completion'),
                    sampled_monotonic_ns=row['monotonic_ns'], tree_scan_performed=row['tree_scan_performed'],
                    native_counters=copy.deepcopy(state.get('native_counters', {})),
                    total_retained_bytes=row.get('per_run',{}).get('total_retained_bytes',metric(reason='timing event does not scan')),
                    interval_delta_bytes=row.get('interval_delta_bytes',metric(reason='no qualified interval sample')))),
                save_only_increment_bytes=metric(reason='safe save-exclusive allocation attribution not established'),
                logical_referenced_bytes=state.get('logical_referenced_bytes',metric(reason='native referenced bytes not supplied')),
                unique_allocated_bytes=state.get('unique_allocated_bytes',metric(reason='native exclusive/shared extent attribution unavailable')))
        return row

    def end(self, state=None):
        if self._ended:
            return copy.deepcopy(self.final)
        if self.initial is None:
            raise RuntimeError("call begin before end")
        last = self._snapshot("end", state, True)
        isolated_reason = None if self.isolated_domain else "storage domain isolation not asserted"
        self._ended = True
        self.final = {"schema": "storage-metrics-v1", "profile": "timing",
                      "collector_revision": self.accounting_revision, "accounting_revision": self.accounting_revision,
                      "collection_mode": 'aggregate-boundaries' if self.aggregate_only else 'detailed',
                      "detail_collection": dict(status='not-collected',reason='aggregate boundary totals only') if self.aggregate_only else dict(status='enabled'),
                      "isolated_domain": self.isolated_domain, "initial": self.initial, "final": last,
                      "events": self.events,
                      'identity': self.identity, 'checkpoint_inventory': list(self.checkpoints.values()),
                      'per_run_growth': {name: _delta(self.initial['per_run'][name],last['per_run'][name])
                          for name in ('total_retained_bytes','current_state_only_bytes','logical_total_retained_bytes','logical_current_state_only_bytes')},
                      "logical_content_delta_bytes": _delta(self.initial["logical_tree"]["logical_content_bytes"], last["logical_tree"]["logical_content_bytes"]),
                      "inode_allocated_delta_bytes": _delta(self.initial["allocated_domain"]["inode_allocated_bytes"], last["allocated_domain"]["inode_allocated_bytes"]),
                      "isolated_domain_inode_allocated_delta_bytes": _delta(self.initial["allocated_domain"]["inode_allocated_bytes"], last["allocated_domain"]["inode_allocated_bytes"], isolated_reason),
                      "isolated_domain_zfs_delta_bytes": {p: _delta(self.initial["zfs"]["properties"][p], last["zfs"]["properties"][p], isolated_reason) for p in ZFS_PROPERTIES},
                      "excluded_paths": [str(_absolute(p)) for p in self.exclude_paths],
                      "limitations": ["Current-view st_blocks is filesystem-reported reference allocation; FUSE may synthesize it from length. No content/xattr or restore equivalence is assessed.",
                                      "Inode allocation deduplicates hardlinks, not reflink/shared extents; never exclusive physical size.",
                                      "Add occupied native and external inode domains only with proved disjoint ownership; purpose views and checkpoint references remain nonadditive.",
                                      "Net initial/final deltas may be negative after deletion/GC and are not cumulative write traffic.",
                                      "Tree traversal warms caches and changes I/O; begin/end scans must be outside operation timing.",
                                      "Detailed verification scans at events perturb timing; aggregate mode scans only begin/end.",
                                      "Quiescence, durability and completed asynchronous GC are caller/backend obligations; collector never drains. "
                                      "It flushes only to make a boundary comparable: a ZFS boundary waits for zpool sync, and the begin boundary "
                                      "syncfs-flushes the declared filesystems when the caller declares a bound (storage_flush)."]}
        return copy.deepcopy(self.final)
