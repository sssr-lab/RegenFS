#!/usr/bin/env python3
"""Evaluation-only DeltaFS core atop the existing quiescent OverlayFS ioctls.

Linux, CAP_SYS_ADMIN and the pinned hot-switch kernel patch are required.
No process snapshot, open-FD lazy switch, provenance, sidecar or crash recovery.
Each root is a fresh private experiment directory; workload access must be drained
before save/restore. Kernel rejection or interrupted publication fences the run.
"""

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import time
import uuid


LABEL = "DeltaFS-core"
# state.json holds the current state only; checkpoint records are appended to
# CHECKPOINT_LOG, whose first checkpoint_log_bytes bytes state.json publishes.
# A save or restore then writes a constant amount, where rewriting every
# checkpoint's lower chain made each one grow with the number of checkpoints.
STATE_SCHEMA = 2
CHECKPOINT_LOG = "checkpoints.jsonl"


def publish(root, state):
    temporary = root / "state.json.tmp"
    with temporary.open("w") as output:
        json.dump(state, output, indent=2)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, root / "state.json")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def append_checkpoint(root, state, record):
    """Write one record after the published prefix of the log and fsync it.

    The caller publishes the new length in state.json afterwards, so a crash
    before that publication leaves a tail that no published state covers:
    readers ignore it and the next append overwrites it."""
    data = (json.dumps(record, separators=(",", ":")) + "\n").encode()
    offset = state["checkpoint_log_bytes"]
    fd = os.open(root / CHECKPOINT_LOG, os.O_WRONLY)
    try:
        os.ftruncate(fd, offset)
        view = memoryview(data)
        while view:
            written = os.pwrite(fd, view, offset)
            view, offset = view[written:], offset + written
        os.fsync(fd)
    finally:
        os.close(fd)
    state["checkpoint_log_bytes"] = offset


def load(root):
    """Published state and its checkpoint records, in save order."""
    state = json.loads((root / "state.json").read_text())
    if state.get("schema_version") != STATE_SCHEMA:
        raise ValueError(f"state.json is not schema {STATE_SCHEMA}; use a fresh experiment root")
    size = state["checkpoint_log_bytes"]
    with (root / CHECKPOINT_LOG).open("rb") as log:
        data = log.read(size)
    if len(data) != size or (size and not data.endswith(b"\n")):
        raise ValueError("checkpoint log does not hold its published records")
    records = {}
    for line in data.splitlines():
        record = json.loads(line)
        records[record["id"]] = record
    return state, records


def lowers_of(state, records, checkpoint):
    """A checkpoint's lower chain: its frozen upper, then its parent's chain."""
    chain = []
    while checkpoint is not None:
        chain.append(records[checkpoint]["upper"])
        checkpoint = records[checkpoint]["parent"]
    return chain + state["base_lowers"]


def view_entry(state, records, checkpoint):
    """One checkpoint's entry of view()'s "checkpoints"."""
    record = records[checkpoint]
    return {"lowers": lowers_of(state, records, checkpoint), "generation": record["generation"],
            "root_metadata": record["root_metadata"]}


def view(state, records):
    """The published state as earlier schema-1 readers saw it."""
    points = {}
    for checkpoint, record in records.items():
        parent = record["parent"]
        base = points[parent]["lowers"] if parent is not None else state["base_lowers"]
        points[checkpoint] = {"lowers": [record["upper"], *base], "generation": record["generation"],
                              "root_metadata": record["root_metadata"]}
    head = state["head"]
    return {"schema_version": state["schema_version"], "label": state["label"], "durability": state["durability"],
            "root": state["root"], "mount": state["mount"], "upper": state["upper"], "work": state["work"],
            "lowers": list(points[head]["lowers"] if head is not None else state["base_lowers"]),
            "checkpoints": points, "pending": state["pending"], "kernel_release": state["kernel_release"]}


def root_metadata(path):
    value = Path(path).lstat()
    if not stat.S_ISDIR(value.st_mode):
        raise ValueError("layer root must be a real directory")
    return dict(uid=value.st_uid, gid=value.st_gid, mode=stat.S_IMODE(value.st_mode))


def fresh_layer(root, metadata):
    layer = root / "layers" / uuid.uuid4().hex
    upper, work = layer / "upper", layer / "work"
    upper.mkdir(parents=True)
    try:
        work.mkdir()
        os.chown(upper, metadata['uid'], metadata['gid'])
        os.chmod(upper, metadata['mode'])
    except BaseException:
        if work.exists():
            work.rmdir()
        upper.rmdir()
        layer.rmdir()
        raise
    return str(upper), str(work)


def invoke(mount, operation, upper, work, tail):
    paths = [os.fsencode(value) + b"\0" for value in (upper, work, tail)]
    lengths = list(map(len, paths))
    # Both fixed headers are 32 bytes. Flags are zero: no RegenFS routes.
    if operation == "save":
        header = struct.pack("=6IQ", 0, sum(lengths), *lengths, 0, 0)
        request, generation_offset = 2, 24
    else:
        header = struct.pack("=2Q4I", 0, 0, *lengths, sum(lengths))
        request, generation_offset = 1, 8
    data = bytearray(header + b"".join(paths))
    ioctl_number = (3 << 30) | (32 << 16) | (0xF5 << 8) | request
    fd = os.open(mount, os.O_RDONLY | os.O_DIRECTORY)
    try:
        start = time.monotonic_ns()
        fcntl.ioctl(fd, ioctl_number, data, True)
        elapsed = time.monotonic_ns() - start
    finally:
        os.close(fd)
    return struct.unpack_from("=Q", data, generation_offset)[0], elapsed


def initialize(root, source):
    # Never adopt an existing directory or an existing mounted workspace.
    root.mkdir(parents=True, exist_ok=False)
    (root / "lock").touch()
    lower, mount = root / "lower", root / "mnt"
    lower.mkdir()
    mount.mkdir()
    if source:
        source = Path(source).resolve(strict=True)
        if not source.is_dir() or source == root or source in root.parents or root in source.parents:
            raise ValueError("source must be a separate directory outside the experiment root")
        subprocess.run(["cp", "-a", str(source) + "/.", str(lower)], check=True)
    upper, work = fresh_layer(root, root_metadata(lower))
    # Published, with the directory fsync, by the first state below.
    (root / CHECKPOINT_LOG).touch(exist_ok=False)
    state = {"schema_version": STATE_SCHEMA, "label": LABEL, "durability": "online_only",
             "root": str(root), "mount": str(mount), "upper": upper, "work": work,
             "base_lowers": [str(lower)], "head": None, "checkpoint_log_bytes": 0, "pending": "init",
             "kernel_release": os.uname().release}
    publish(root, state)
    options = (f"lowerdir={lower},upperdir={upper},workdir={work},"
               "index=off,metacopy=off,nfs_export=off,redirect_dir=off")
    subprocess.run(["mount", "-t", "overlay", "overlay", "-o", options, str(mount)], check=True)
    state["pending"] = None
    publish(root, state)
    return {"label": LABEL, "mount": str(mount), "root": str(root)}


def measure_storage(root):
    # Inode dedup is not extent dedup. Do not report this as exclusive physical
    # bytes on XFS/ZFS/reflink storage; the unified collector must supply that.
    seen = set()
    logical = blocks = 0
    for base in (root / "lower", root / "layers"):
        for directory, dirs, files in os.walk(base, followlinks=False):
            for path in [Path(directory), *(Path(directory) / n for n in dirs + files)]:
                st = path.lstat()
                identity = (st.st_dev, st.st_ino)
                if identity not in seen:
                    seen.add(identity)
                    logical += st.st_size
                    blocks += st.st_blocks * 512
    return {"apparent_bytes_inode_dedup": logical,
            "allocated_bytes_inode_dedup": blocks,
            "exclusive_extent_bytes": None,
            "scope": "lower and all layer directories, including abandoned writable layers"}


def operate(root, command, checkpoint, *, measure=True):
    with (root / "lock").open("r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state, records = load(root)
        if state["root"] != str(root):
            raise ValueError("experiment root moved; absolute layer paths are no longer valid")
        if command == "inspect":
            return {**view(state, records), **({"storage": measure_storage(root)} if measure else {})}
        if command == "unmount":
            subprocess.run(["umount", state["mount"]], check=True)
            state["pending"] = "unmounted"
            publish(root, state)
            return {"unmounted": state["mount"], "data_retained": True}
        if state["pending"] is not None:
            raise ValueError(f"run fenced by {state['pending']!r}; inspect and use a fresh experiment root")
        if not os.path.ismount(state["mount"]):
            raise ValueError("workspace is not mounted; restart recovery is outside this prototype")
        if command == "save" and checkpoint in records:
            raise ValueError("checkpoint IDs are immutable and cannot be overwritten")
        if command == "restore" and checkpoint not in records:
            raise ValueError("unknown checkpoint ID")
        start = time.monotonic_ns()
        metadata = root_metadata(state['mount']) if command == 'save' else root_metadata(records[checkpoint]['upper'])
        if command == 'restore' and records[checkpoint]['root_metadata'] != metadata:
            raise ValueError('saved checkpoint root metadata changed')
        upper, work = fresh_layer(root, metadata)
        # Persist a fence BEFORE invoking the kernel; do not guess whether a
        # failed syscall/publication changed the mount, and never auto-retry it.
        state["pending"] = {"command": command, "checkpoint": checkpoint}
        publish(root, state)
        if command == "save":
            generation, ioctl_ns = invoke(state["mount"], command, upper, work, state["upper"])
            # The frozen upper on top of the current chain, which is the head's.
            record = {"id": checkpoint, "generation": generation, "root_metadata": metadata,
                      "upper": state["upper"], "parent": state["head"]}
            append_checkpoint(root, state, record)
            records[checkpoint] = record
        else:
            # SWITCH_STACK restores from saved layer paths, so visiting an old
            # point does not erase the ability to revisit a newer sibling.
            generation, ioctl_ns = invoke(state["mount"], command, upper, work,
                                          ":".join(lowers_of(state, records, checkpoint)))
        state.update(upper=upper, work=work, head=checkpoint, pending=None)
        publish(root, state)
        result = {"label": LABEL, "command": command, "checkpoint": checkpoint,
                  "kernel_generation": generation, "ioctl_ns": ioctl_ns,
                  "operation_ns": time.monotonic_ns() - start,
                  "durability": "online_only", "logical_points": len(records)}
        # The published state as inspect shows it, so a caller needs no inspect
        # after a save or restore: a save adds its log record and its entry of
        # inspect's "checkpoints", a restore the current upper and lowers.
        if command == "save":
            result.update(record=record, view=view_entry(state, records, checkpoint), pending=state["pending"])
        else:
            result.update(upper=state["upper"], lowers=lowers_of(state, records, checkpoint), pending=state["pending"])
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init")
    init.add_argument("--source", help="copy a separate initial tree before measurement")
    for name in ("save", "restore"):
        commands.add_parser(name).add_argument("checkpoint")
    inspect = commands.add_parser("inspect")
    inspect.add_argument("--metadata-only", action="store_true", help="inspect committed state without storage traversal")
    commands.add_parser("unmount")
    args = parser.parse_args()
    root = args.root.resolve()
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(root)):
        parser.error("root must use plain paths without OverlayFS option separators or whitespace")
    try:
        result = (initialize(root, args.source) if args.command == "init" else
                  operate(root, args.command, getattr(args, "checkpoint", None),
                          measure=not getattr(args, "metadata_only", False)))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"deltafs-core: {exc}\n")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
