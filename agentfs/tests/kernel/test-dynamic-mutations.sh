#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Real mutation surface coverage for reference-free evidence. Python and
# shell writers are intentionally foreign; native provenance is tested in the
# foundation suite. Run as root in the patched QEMU guest.
set -euo pipefail
BASE="${AGENTFS_MUTATION_TEST_BASE:-/tmp/agentfs-dynamic-mutations-$$}"
MNT="$BASE/mnt"
TOOLS=$(cd "$(dirname "$0")" && pwd)
PYTHON_BIN="${AGENTFS_PYTHON_BIN:-python3}"
AGENTFS_API="$TOOLS/agentfs-test-api.py"
cleanup() { umount "$MNT" 2>/dev/null || true; rm -rf "$BASE"; }
trap cleanup EXIT
[ "$(id -u)" = 0 ] || exit 77
"$PYTHON_BIN" "$TOOLS/test-rename-retry.py"
mkdir -p "$BASE/lower" "$BASE/upper" "$BASE/work" "$BASE/sidecar" \
	"$BASE/sidecar_work" "$MNT"
mount -t overlay overlay \
	-o "lowerdir+=${BASE}/lower,upperdir=${BASE}/upper,workdir=${BASE}/work,sidecar=${BASE}/sidecar,sidecar_workdir=${BASE}/sidecar_work" \
	"$MNT"

mkdir -p "$MNT/meta" "$MNT/hardlink" "$MNT/hardlink-tree" \
	"$MNT/hardlink-cross-a" "$MNT/hardlink-cross-b" \
	"$MNT/hardlink-out" "$MNT/hardlink-foreign"
: >"$MNT/meta/xattr"
: >"$MNT/meta/acl"
: >"$MNT/meta/mode"
: >"$MNT/meta/mmap"
: >"$MNT/meta/mmap-private"
truncate -s 4096 "$MNT/meta/mmap-private"
: >"$MNT/meta/fileattr"
: >"$MNT/hardlink/source"
: >"$MNT/hardlink-tree/source"
: >"$MNT/hardlink-cross-a/source"
: >"$MNT/hardlink-out/source"
: >"$MNT/hardlink-foreign/source"


cc -O2 -Wall -Wextra -Werror "$TOOLS/agentfs-test-writer.c" -o "$BASE/writer"
"$PYTHON_BIN" "$AGENTFS_API" enable "$MNT" >/dev/null
"$PYTHON_BIN" "$AGENTFS_API" manifest "$MNT" 1 "$BASE/writer" >/dev/null
SCOPE_ID=$$
"$PYTHON_BIN" "$AGENTFS_API" begin "$MNT" "$SCOPE_ID" >/dev/null

read_evidence() { "$PYTHON_BIN" "$AGENTFS_API" evidence "$MNT"; }
SUMMARY_JSON=$(read_evidence)
assert_mutation() {
    local label=$1 path=$2 after
    after=$(read_evidence)
    "$PYTHON_BIN" - "$label" "$path" "$SUMMARY_JSON" "$after" <<'ASSERT'
import json, sys
label, path = sys.argv[1:3]
before = {e['path']: e for e in json.loads(sys.argv[3])['entries']}
after = {e['path']: e for e in json.loads(sys.argv[4])['entries']}
expected = set(path.split(','))
changed = {name for name, e in after.items()
           if e['last_mutation_seq'] > before.get(name, {}).get('last_mutation_seq', 0)}
assert changed == expected, (label, changed, expected)
for name in expected:
    e = after[name]
    assert e['flags'] & 3 == 3 and e['first_foreign_seq'] > 0, (label, e)
print('PASS:', label)
ASSERT
    SUMMARY_JSON=$after
}
assert_no_mutation() {
    local after
    after=$(read_evidence)
    "$PYTHON_BIN" - "$1" "$SUMMARY_JSON" "$after" <<'ASSERT'
import json, sys
before = {e['root_id']: e['last_mutation_seq'] for e in json.loads(sys.argv[2])['entries']}
after = {e['root_id']: e['last_mutation_seq'] for e in json.loads(sys.argv[3])['entries']}
assert before == after, (sys.argv[1], before, after)
print('PASS:', sys.argv[1])
ASSERT
    SUMMARY_JSON=$after
}
run_python_operation() {
	local operation=$1
	"$PYTHON_BIN" - "$MNT" "$operation" <<'PY'
import array
import errno
import fcntl
import mmap
import os
import struct
import sys

root = sys.argv[1]
operation = sys.argv[2]

if operation == "create-file":
    open(os.path.join(root, "create-file"), "wb").close()
elif operation == "create-file-fail":
    try:
        open(os.path.join(root, "create-file"), "xb").close()
    except FileExistsError:
        pass
    else:
        raise AssertionError("duplicate create unexpectedly succeeded")
elif operation == "create-dir":
    os.mkdir(os.path.join(root, "create-dir"))
elif operation == "create-symlink":
    os.symlink("target", os.path.join(root, "create-symlink"))
elif operation == "create-fifo":
    os.mkfifo(os.path.join(root, "create-fifo"), 0o600)
elif operation == "xattr-set":
    os.setxattr(os.path.join(root, "meta/xattr"), "user.agentfs-test", b"1")
elif operation == "xattr-remove":
    os.removexattr(os.path.join(root, "meta/xattr"), "user.agentfs-test")
elif operation == "xattr-remove-fail":
    try:
        os.removexattr(os.path.join(root, "meta/xattr"), "user.agentfs-test")
    except OSError as error:
        if error.errno != errno.ENODATA:
            raise
    else:
        raise AssertionError("missing xattr removal unexpectedly succeeded")
elif operation == "acl-set":
    # Linux POSIX ACL xattr agentfs: user_obj, named user, group_obj, mask, other.
    entries = (
        (0x01, 0x06, 0xFFFFFFFF),
        (0x02, 0x04, 65534),
        (0x04, 0x04, 0xFFFFFFFF),
        (0x10, 0x04, 0xFFFFFFFF),
        (0x20, 0x04, 0xFFFFFFFF),
    )
    value = struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", tag, perm, ident) for tag, perm, ident in entries
    )
    os.setxattr(os.path.join(root, "meta/acl"), "system.posix_acl_access", value)
elif operation == "acl-remove":
    os.removexattr(os.path.join(root, "meta/acl"), "system.posix_acl_access")
elif operation == "chmod":
    os.chmod(os.path.join(root, "meta/mode"), 0o640)
elif operation == "mmap-write":
    path = os.path.join(root, "meta/mmap")
    with open(path, "w+b") as output:
        output.truncate(4096)
        with mmap.mmap(output.fileno(), 4096, access=mmap.ACCESS_WRITE) as view:
            view[:4] = b"mmap"
            view.flush()
elif operation == "mmap-private-write":
    path = os.path.join(root, "meta/mmap-private")
    with open(path, "r+b") as output:
        with mmap.mmap(output.fileno(), 0, access=mmap.ACCESS_COPY) as view:
            view[:4] = b"copy"
            view.flush()
elif operation in {"fileattr-set", "fileattr-restore"}:
    path = os.path.join(root, "meta/fileattr")
    fd = os.open(path, os.O_RDONLY)
    try:
        flags = array.array("L", [0])
        fcntl.ioctl(fd, 0x80086601, flags, True)  # FS_IOC_GETFLAGS
        desired = flags[0] | 0x40 if operation == "fileattr-set" else flags[0] & ~0x40
        flags[0] = desired  # FS_NODUMP_FL is safe to toggle in a smoke test.
        fcntl.ioctl(fd, 0x40086602, flags, True)  # FS_IOC_SETFLAGS
    finally:
        os.close(fd)
elif operation == "hardlink":
    os.link(os.path.join(root, "hardlink/source"),
            os.path.join(root, "hardlink/dest"))
elif operation == "hardlink-subtree":
    os.link(os.path.join(root, "hardlink-tree/source"),
            os.path.join(root, "hardlink-tree/dest"))
elif operation == "hardlink-subtree-write":
    with open(os.path.join(root, "hardlink-tree/dest"), "ab") as output:
        output.write(b"linked write\n")
elif operation == "hardlink-cross-subtrees":
    os.link(os.path.join(root, "hardlink-cross-a/source"),
            os.path.join(root, "hardlink-cross-b/dest"))
elif operation == "hardlink-out":
    os.link(os.path.join(root, "hardlink-out/source"),
            os.path.join(root, "hardlink-outside"))
elif operation == "hardlink-fail":
    try:
        os.link(os.path.join(root, "hardlink/source"),
                os.path.join(root, "hardlink/dest"))
    except FileExistsError:
        pass
    else:
        raise AssertionError("duplicate hardlink unexpectedly succeeded")
else:
    raise AssertionError(f"unknown operation: {operation}")
PY
}


run_python_operation create-file
assert_mutation empty-file-create create-file
run_python_operation create-file-fail
assert_no_mutation failed-file-create
run_python_operation create-dir
assert_mutation directory-create create-dir
run_python_operation create-symlink
assert_mutation symlink-create create-symlink
run_python_operation create-fifo
assert_mutation mknod-create create-fifo
for op in xattr-set xattr-remove; do
    run_python_operation "$op"
    assert_mutation "$op" meta/xattr
done
run_python_operation xattr-remove-fail
assert_no_mutation failed-user-xattr-remove
for op in acl-set acl-remove; do
    run_python_operation "$op"
    assert_mutation "$op" meta/acl
done
run_python_operation chmod
assert_mutation chmod meta/mode
for op in fileattr-set fileattr-restore; do
    run_python_operation "$op"
    assert_mutation "$op" meta/fileattr
done
run_python_operation hardlink-subtree
assert_mutation hardlink-subtree hardlink-tree/source,hardlink-tree/dest
run_python_operation hardlink-subtree-write
assert_mutation hardlink-alias-write hardlink-tree/dest
run_python_operation hardlink
assert_mutation hardlink-create hardlink/source,hardlink/dest
run_python_operation hardlink-fail
assert_no_mutation failed-hardlink-create
run_python_operation hardlink-cross-subtrees
assert_mutation hardlink-cross-subtrees hardlink-cross-a/source,hardlink-cross-b/dest
run_python_operation hardlink-out
assert_mutation hardlink-outside-parent hardlink-out/source,hardlink-outside
ln "$MNT/hardlink-foreign/source" "$MNT/hardlink-foreign/dest"
assert_mutation hardlink-foreign-writer hardlink-foreign/source,hardlink-foreign/dest

# The foreign creation earlier in this interval keeps the path negative
# through a foreign deletion and a producer recreation (a deletion alone
# would not; see agentfs-interval-test.py). Removal of an absent name
# contributes no event.
rm "$MNT/create-file"
assert_mutation successful-foreign-unlink create-file
"$BASE/writer" write "$MNT/create-file"
assert_mutation producer-recreate-keeps-foreign create-file
rm -f "$MNT/never-existed"
assert_no_mutation absent-rm-is-not-a-mutation
# Unsupported shared mappings disable future discovery task-wide. Exercise
# them after the remaining mutation surface, then verify the explicit health
# failure instead of expecting fresh optional records after that failure.
run_python_operation mmap-private-write
assert_no_mutation private-mmap-write
run_python_operation mmap-write
assert_mutation shared-mmap-write meta/mmap
"$PYTHON_BIN" "$AGENTFS_API" caps "$MNT" | "$PYTHON_BIN" -c '
import json,sys
caps=json.load(sys.stdin)
assert caps["status"] & 1 and caps["health_seq"] > 1, caps
'
"$PYTHON_BIN" "$AGENTFS_API" end "$MNT" "$SCOPE_ID" >/dev/null
"$PYTHON_BIN" "$AGENTFS_API" ack "$MNT" "$SCOPE_ID" >/dev/null
mkdir -p "$BASE/next-upper" "$BASE/next-work"
BEFORE_CAPS=$("$PYTHON_BIN" "$AGENTFS_API" caps "$MNT")
GENERATION=$(agentfs-checkpoint "$MNT" "$BASE/next-upper" "$BASE/next-work" "$BASE/upper")
"$PYTHON_BIN" - "$TOOLS" "$MNT" "$GENERATION" "$BEFORE_CAPS" "$BASE/descriptor" <<'BOUNDARY'
import importlib.util, json, subprocess, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location('agentfs', Path(sys.argv[1]) / 'agentfs-test-api.py')
agentfs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agentfs)
a = agentfs.API(sys.argv[2])
generation = int(sys.argv[3])
before = json.loads(sys.argv[4])
after = a.caps()
assert after.mutation_seq == before['mutation_seq'], 'checkpoint manufactured mutations'
assert after.status & 1, 'checkpoint cleared observation-health loss'
assert a.records(flags=1) == {}, 'checkpoint retained old optional evidence'
subprocess.run(['agentfs-policy', 'recovery-export', '--generation', str(generation),
                '--file', sys.argv[5], '--session', str(a.identity[0]),
                '--epoch', str(a.identity[1]), '--mount', sys.argv[2]], check=True)
a.boundary_ack(generation)
assert a.caps().status & 1, 'ACK cleared observation-health loss'
assert a.caps().nr_optional == 0 and a.caps().optional_allocated == 0
print('PASS: checkpoint expires optional history without mutations or health reset')
BOUNDARY
printf 'dynamic mutation surface: PASS\n'
