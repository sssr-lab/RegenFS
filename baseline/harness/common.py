"""Shared workspace oracle and storage collector (stdlib only)."""
import fnmatch
import hashlib
import os
from pathlib import Path
import stat


def oracle(root, excludes=()):
    """Content/type/mode oracle; exclusions are explicitly declared ROOT globs.

    Inode numbers vary across backends/generations. Record relationships between
    hardlinked paths instead. Timestamps and ownership are intentionally omitted:
    tool work can change timestamps and Docker/source extraction can remap IDs.
    Root UID/GID/mode are separately compared within one backend/observer.
    """
    root = Path(root)
    root_stat = root.lstat()
    if not stat.S_ISDIR(root_stat.st_mode):
        raise ValueError("workspace root must be a real directory")
    root_attrs = dict(uid=root_stat.st_uid, gid=root_stat.st_gid, mode=stat.S_IMODE(root_stat.st_mode))
    entries, identities = {}, {}
    def walk(directory, prefix=""):
        for child in sorted(os.scandir(directory), key=lambda x: x.name):
            if not prefix and any(fnmatch.fnmatchcase(child.name, pattern) for pattern in excludes):
                continue
            relative = f"{prefix}/{child.name}" if prefix else child.name
            st = child.stat(follow_symlinks=False)
            item = {"mode": stat.S_IMODE(st.st_mode)}
            if stat.S_ISREG(st.st_mode):
                item.update(type="file", size=st.st_size)
                digest = hashlib.sha256()
                with open(child.path, "rb") as source:
                    for block in iter(lambda: source.read(1024 * 1024), b""):
                        digest.update(block)
                item["sha256"] = digest.hexdigest()
                identities.setdefault((st.st_dev, st.st_ino), []).append(relative)
            elif stat.S_ISDIR(st.st_mode):
                item["type"] = "directory"
                walk(child.path, relative)
            elif stat.S_ISLNK(st.st_mode):
                item.update(type="symlink", target=os.readlink(child.path))
            else:
                item.update(type="special", file_type=stat.S_IFMT(st.st_mode), rdev=st.st_rdev)
            entries[relative] = item
    walk(root)
    for paths in identities.values():
        if len(paths) > 1:
            canonical = min(paths)
            for path in paths:
                entries[path]["hardlink_group"] = canonical
    return {"schema_version": 1, "root_excludes": list(excludes), "entries": entries, "root_metadata": root_attrs,
            "compared": ["existence", "type", "mode", "sha256", "symlink_target", "hardlink_relationship", "root_metadata"],
            "not_compared": ["timestamps", "child_uid", "child_gid", "xattrs", "sparse_extent_layout"]}


def compare_oracles(expected, actual):
    before, after = expected["entries"], actual["entries"]
    missing = sorted(set(before) - set(after))
    extra = sorted(set(after) - set(before))
    changed = [name for name in sorted(set(before) & set(after)) if before[name] != after[name]]
    roots = [expected.get('root_metadata'), actual.get('root_metadata')]
    qualified = all(isinstance(row, dict) and set(row) == {'uid', 'gid', 'mode'} and
                    all(type(value) is int and value >= 0 for value in row.values()) for row in roots)
    root_changed = roots[0] != roots[1]
    return {"passed": qualified and not (missing or extra or changed or root_changed), "missing": missing,
            "root_metadata_qualified": qualified, "root_metadata_changed": root_changed,
            "extra": extra, "changed": changed,
            "expected_entries": len(before), "actual_entries": len(after)}


def collect_storage(paths, *, exclude_paths=()):
    """Inode-dedup apparent/st_blocks allocation; NEVER exclusive physical bytes."""
    seen, apparent, allocated = set(), 0, 0
    excluded = {Path(os.path.abspath(path)) for path in exclude_paths}
    def visit(path):
        nonlocal apparent, allocated
        path = Path(os.path.abspath(path))
        if path in excluded or any(parent in excluded for parent in path.parents):
            return
        st = path.lstat()
        key = (st.st_dev, st.st_ino)
        if key in seen:
            return
        seen.add(key)
        apparent += st.st_size
        allocated += getattr(st, "st_blocks", 0) * 512
        if stat.S_ISDIR(st.st_mode):
            for entry in os.scandir(path):
                visit(Path(entry.path))
    for path in paths:
        if Path(path).exists():
            visit(Path(path))
    return {"paths": [str(p) for p in paths], "excluded_paths": sorted(str(p) for p in excluded),
            "apparent_bytes_inode_dedup": apparent,
            "allocated_bytes_inode_dedup": allocated, "exclusive_extent_bytes": None,
            "method": "lstat st_size and st_blocks, dedup (st_dev, st_ino); no shared-extent deduction"}
