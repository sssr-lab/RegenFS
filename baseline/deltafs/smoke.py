#!/usr/bin/env python3
"""Run a real mounted-filesystem oracle test on a private Linux test root."""

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


DRIVER = Path(__file__).with_name("deltafs_core.py")


def call(root, *args, success=True):
    result = subprocess.run([sys.executable, str(DRIVER), "--root", str(root), *args],
                            capture_output=True, text=True)
    if success:
        if result.returncode:
            raise RuntimeError(result.stderr)
        return json.loads(result.stdout)
    if not result.returncode:
        raise AssertionError(f"expected rejection: {args}")
    return result.stderr.strip()


def kernel_log():
    return subprocess.run(["dmesg"], capture_output=True, text=True, check=True).stdout.splitlines()


def tree(root):
    result, inodes = {}, {}
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in sorted(dirs + files):
            path = Path(directory) / name
            relative = str(path.relative_to(root))
            st = path.lstat()
            entry = {"mode": stat.S_IMODE(st.st_mode)}
            if path.is_symlink():
                entry.update(kind="symlink", target=os.readlink(path))
            elif path.is_dir():
                entry.update(kind="directory")
            else:
                entry.update(kind="file", digest=hashlib.sha256(path.read_bytes()).hexdigest())
                inodes.setdefault((st.st_dev, st.st_ino), []).append(relative)
            result[relative] = entry
    return {"entries": result, "hardlink_groups": sorted(sorted(v) for v in inodes.values() if len(v) > 1)}


def main():
    if os.geteuid() != 0:
        raise SystemExit("Run with sudo in the isolated test VM")
    parent = Path(tempfile.mkdtemp(prefix="deltafs-core-smoke-", dir="/var/tmp"))
    root = parent / "run"
    seed = parent / "seed"
    seed.mkdir()
    (seed / "delete.txt").write_text("initial\n")
    (seed / "rename.txt").write_text("rename me\n")
    events, checks = [], []
    mount = Path(call(root, "init", "--source", str(seed))["mount"])
    try:
        (mount / "source.txt").write_text("v1\n")
        (mount / "build").mkdir()
        (mount / "build/object.bin").write_bytes(b"A" * 8192)
        os.symlink("source.txt", mount / "source-link")
        os.link(mount / "build/object.bin", mount / "build/object-link")
        os.chmod(mount / "source.txt", 0o640)
        expected_a = tree(mount)
        events.append(call(root, "save", "a"))
        assert tree(mount) == expected_a
        checks.append("save preserves complete state including generated files and links")
        (mount / "source.txt").write_text("v2\n")
        (mount / "delete.txt").unlink()
        (mount / "rename.txt").rename(mount / "renamed.txt")
        (mount / "build/object.bin").write_bytes(b"B" * 8192)
        expected_b = tree(mount)
        events.append(call(root, "save", "b"))
        (mount / "future.txt").write_text("not in either checkpoint")
        events.append(call(root, "restore", "a"))
        assert tree(mount) == expected_a
        checks.append("restore a matches independent content/type/mode/link oracle")
        (mount / "fork.txt").write_text("alternate future")
        expected_c = tree(mount)
        events.append(call(root, "save", "c"))
        events.append(call(root, "restore", "b"))
        assert tree(mount) == expected_b
        checks.append("newer checkpoint b remains restorable after visiting a and saving c")
        events.append(call(root, "restore", "c"))
        assert tree(mount) == expected_c
        checks.append("alternate checkpoint c remains restorable")
        events.append(call(root, "restore", "a"))
        assert tree(mount) == expected_a
        checks.append("repeated restore does not pollute frozen layers")
        call(root, "save", "a", success=False)
        call(root, "restore", "missing", success=False)
        assert tree(mount) == expected_a
        checks.append("duplicate and unknown IDs reject without changing state")
        info = call(root, "inspect")
        assert len(info["checkpoints"]) == 3 and info["pending"] is None
        assert info["storage"]["allocated_bytes_inode_dedup"] > 0
        checks.append("all logical points retained and storage scope reported")
        # A file open for writing violates this prototype's boundary contract.
        # (Since RegenFS kernel patch 0003 a checkpoint keeps read-only
        # references across the pivot; only a writer makes it busy.) This
        # negative control must reject and fence, never report success, and
        # the kernel log names the open file.
        logged = len(kernel_log())
        with (mount / "source.txt").open("r+b") as held:
            assert held.read(1)
            rejection = call(root, "save", "busy", success=False)
        busy = [line for line in kernel_log()[logged:] if "is open for writing" in line]
        assert any("source.txt" in line for line in busy), busy
        assert call(root, "inspect")["pending"] is not None
        call(root, "restore", "a", success=False)
        checks.append("writable-FD checkpoint rejects with the path in the kernel log and fences subsequent operations")
    finally:
        call(root, "unmount")
    report = {"status": "passed", "label": "DeltaFS-core", "kernel": os.uname().release,
              "checks": checks, "events": events, "busy_rejection": rejection, "busy_kernel_log": busy,
              "root": str(root), "storage_before_negative_control": info["storage"],
              "scope": "mechanism smoke only; shared RegenFS kernel; no performance claim"}
    (parent / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
