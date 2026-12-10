#!/bin/bash
# AgentFS checkpoint coverage for dynamic storage and real descriptor quiescence.
# Run as root in a patched QEMU guest.
set -euo pipefail

BASE="${AGENTFS_DYNAMIC_CHECKPOINT_BASE:-/tmp/agentfs-dynamic-checkpoint-$$}"
POLICY_BIN="${AGENTFS_POLICY_BIN:-agentfs-policy}"
CHECKPOINT_BIN="${AGENTFS_CHECKPOINT_BIN:-agentfs-checkpoint}"
RESTORE_BIN="${AGENTFS_RESTORE_BIN:-agentfs-restore}"
MNT="$BASE/mnt"
HOLDER_PID=
PASS=0

cleanup() {
	if [ -n "$HOLDER_PID" ]; then
		kill "$HOLDER_PID" 2>/dev/null || true
		wait "$HOLDER_PID" 2>/dev/null || true
	fi
	umount "$MNT" 2>/dev/null || true
	rm -rf "$BASE"
}
trap cleanup EXIT

pass() {
	PASS=$((PASS + 1))
	printf 'PASS: %s\n' "$1"
}

if [ "$(id -u)" -ne 0 ]; then
	echo "must run as root" >&2
	exit 77
fi
command -v "$POLICY_BIN" >/dev/null
command -v "$CHECKPOINT_BIN" >/dev/null
command -v "$RESTORE_BIN" >/dev/null

new_layout() {
	cleanup
	HOLDER_PID=
	mkdir -p "$BASE/lower" "$BASE/upper" "$BASE/work" "$MNT"
}

mount_dynamic() {
	mkdir -p "$BASE/sidecar" "$BASE/sidecar-work"
	mount -t overlay overlay \
		-o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" \
		"$MNT"
}

checkpoint() {
	local name=$1
	local current_upper=$2

	mkdir -p "$BASE/$name-upper" "$BASE/$name-work"
	"$CHECKPOINT_BIN" "$MNT" "$BASE/$name-upper" \
		"$BASE/$name-work" "$current_upper"
}

# The feature-off baseline has no sidecar and no dynamic state. It must keep
# rotating a fully persistent upper exactly as before dynamic policy existed.
new_layout
mount -t overlay overlay \
	-o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work" "$MNT"
printf '%s\n' baseline > "$MNT/persistent.txt"
BASELINE_GEN=$(checkpoint baseline "$BASE/upper")
test "$BASELINE_GEN" = 1
test "$(cat "$MNT/persistent.txt")" = baseline
test -f "$BASE/upper/persistent.txt"
printf '%s\n' next > "$MNT/next.txt"
test -f "$BASE/baseline-upper/next.txt"
pass "no-sidecar checkpoint remains fully persistent"

# Persistent checkpoint and real application-fd quiescence remain shared
# invariants. Reference-free evidence across pivots is covered by evidence tests.
new_layout
mount_dynamic
mkdir -p "$MNT/build"
printf '%s\n' persistent > "$MNT/build/a.o"
PERSISTENT_GEN=$(checkpoint watched "$BASE/upper")
test "$PERSISTENT_GEN" = 1
printf '%s\n' foreign > "$MNT/build/a.o"
test -f "$BASE/watched-upper/build/a.o"
pass "persistent exact object survives checkpoint"

# An open writable persistent descriptor must still reject checkpoint: its
# later writes would land in the frozen layer.
python3 -c 'import sys, time; f = open(sys.argv[1], "a"); time.sleep(60)' \
	"$MNT/build/a.o" &
HOLDER_PID=$!
sleep 0.3
mkdir -p "$BASE/busy-upper" "$BASE/busy-work"
if "$CHECKPOINT_BIN" "$MNT" "$BASE/busy-upper" "$BASE/busy-work" \
	"$BASE/watched-upper" >/dev/null 2>&1; then
	echo "checkpoint succeeded with a writable persistent descriptor open" >&2
	exit 1
fi
kill "$HOLDER_PID"
wait "$HOLDER_PID" 2>/dev/null || true
HOLDER_PID=
# A read-only reader outside the agent scope no longer refuses: the file is
# demoted into the frozen layer and the reader keeps its bytes.
tail -f "$MNT/build/a.o" > "$BASE/tail.out" 2>&1 &
HOLDER_PID=$!
sleep 0.2
BUSY_GEN=$("$CHECKPOINT_BIN" "$MNT" "$BASE/busy-upper" \
	"$BASE/busy-work" "$BASE/watched-upper")
test "$BUSY_GEN" = 2
test "$(cat "$MNT/build/a.o")" = foreign
kill "$HOLDER_PID"
wait "$HOLDER_PID" 2>/dev/null || true
HOLDER_PID=
grep -qx foreign "$BASE/tail.out"
pass "writable persistent fd remains busy; a read-only reader survives checkpoint"

# An exact sidecar object can share a persistent parent with siblings. The
# policy bookkeeping must not keep that persistent ancestor active during checkpoint.
new_layout
mount_dynamic
mkdir -p "$MNT/build"
printf '%s\n' object > "$MNT/build/a.o"
printf '%s\n' sibling > "$MNT/build/keep.txt"
"$POLICY_BIN" add --file build/a.o "$MNT" >/dev/null
test -f "$BASE/sidecar/build/a.o"
test -f "$BASE/upper/build/keep.txt"
SIDECAR_GEN=$(checkpoint exact "$BASE/upper")
test "$SIDECAR_GEN" = 1
test -f "$BASE/sidecar/build/a.o"
test -f "$BASE/upper/build/keep.txt"
test "$(cat "$MNT/build/a.o")" = object
test "$(cat "$MNT/build/keep.txt")" = sibling
pass "exact sidecar object coexists with persistent sibling at checkpoint"

# Admission preserves historical lowers. Keep a merged directory and files
# open while their layer array is replaced, then use the retained descriptors.
# Two populated lowers ensure readdir traverses more than one lowerstack slot.
new_layout
mkdir -p "$BASE/lower/build"
printf '%s\n' lower > "$BASE/lower/build/base.txt"
printf '%s\n' hidden > "$BASE/lower/build/hidden.txt"
mount_dynamic
printf '%s\n' frozen > "$MNT/build/frozen.txt"
test "$(checkpoint seed "$BASE/upper")" = 1
"$POLICY_BIN" add --subtree build "$MNT" >/dev/null
printf '%s\n' sidecar > "$MNT/build/sidecar.txt"
rm "$MNT/build/hidden.txt"
python3 - "$BASE" "$MNT" "$CHECKPOINT_BIN" "$RESTORE_BIN" <<'PY'
import os
from pathlib import Path
import subprocess
import sys

base, mnt = map(Path, sys.argv[1:3])
checkpoint_bin, restore_bin = sys.argv[3:5]
current_upper = base / "seed-upper"
expected = ["base.txt", "frozen.txt", "sidecar.txt"]
dirfd = os.open(mnt / "build", os.O_RDONLY | os.O_DIRECTORY)
lowerfd = os.open("base.txt", os.O_RDONLY, dir_fd=dirfd)
sidecarfd = os.open("sidecar.txt", os.O_RDONLY, dir_fd=dirfd)
try:
    for rotation in range(8):
        upper = base / f"held-{rotation}-upper"
        work = base / f"held-{rotation}-work"
        upper.mkdir()
        work.mkdir()
        generation = subprocess.check_output([
            checkpoint_bin, str(mnt), str(upper), str(work),
            str(current_upper)], text=True).strip()
        assert int(generation) == rotation + 2, generation
        current_upper = upper

        # No readdir before the first checkpoint: a populated merge cache
        # could hide stale layer pointers. Later mutations invalidate it.
        names = sorted(os.listdir(dirfd))
        assert names == sorted(expected), (rotation, names, expected)
        assert os.pread(lowerfd, 64, 0) == b"lower\n", rotation
        assert os.pread(sidecarfd, 64, 0) == b"sidecar\n", rotation
        with open(mnt / "build/frozen.txt") as frozen:
            assert frozen.read() == "frozen\n", rotation
        name = f"new-{rotation}.txt"
        with open(mnt / "build" / name, "w") as new:
            new.write(f"rotation {rotation}\n")
        expected.append(name)

    # Restore removes layers, so even sidecar descriptors must block it.
    restore_upper = base / "held-restore-upper"
    restore_work = base / "held-restore-work"
    restore_upper.mkdir()
    restore_work.mkdir()
    restore_args = [restore_bin, str(mnt), "1", str(restore_upper),
                    str(restore_work)]
    result = subprocess.run(restore_args, capture_output=True, text=True)
    assert result.returncode != 0, "restore accepted retained sidecar fds"
    assert sorted(os.listdir(dirfd)) == sorted(expected)
    assert os.pread(lowerfd, 64, 0) == b"lower\n"
finally:
    os.close(sidecarfd)
    os.close(lowerfd)
    os.close(dirfd)

# The same restore succeeds once all descriptors have been released.
assert subprocess.check_output(restore_args, text=True).strip() == "10"
# The admitted subtree is discarded as a range, including historical bytes.
# Lower-only PIN exceptions are covered by test-dynamic-restore-invalidation.
assert not (mnt / "build").exists()
assert "build" not in os.listdir(mnt)
PY
pass "retained sidecar directory and files survive repeated checkpoints"
pass "restore rejects retained sidecar fds and succeeds after close"

# Restore must reject a real persistent fd and succeed after it closes;
# successful restore drops the run-local routing table.
new_layout
mount_dynamic
mkdir -p "$MNT/build"
printf '%s\n' before > "$MNT/persistent.txt"
printf '%s\n' object > "$MNT/build/a.o"
"$POLICY_BIN" add --file build/a.o "$MNT" >/dev/null
RESTORE_TARGET=$(checkpoint restore-source "$BASE/upper")
test "$RESTORE_TARGET" = 1
printf '%s\n' after > "$MNT/persistent.txt"

tail -f "$MNT/persistent.txt" >/dev/null 2>&1 &
HOLDER_PID=$!
sleep 0.2
mkdir -p "$BASE/restore-upper" "$BASE/restore-work"
if "$RESTORE_BIN" "$MNT" "$RESTORE_TARGET" \
	"$BASE/restore-upper" "$BASE/restore-work" >/dev/null 2>&1; then
	echo "restore succeeded with a persistent file descriptor open" >&2
	exit 1
fi
kill "$HOLDER_PID"
wait "$HOLDER_PID" 2>/dev/null || true
HOLDER_PID=
printf '%s\n' foreign > "$MNT/build/a.o"
test "$(cat "$MNT/build/a.o")" = foreign
pass "failed restore preserves live sidecar bytes and quiescence"

RESTORE_GEN=$("$RESTORE_BIN" "$MNT" "$RESTORE_TARGET" \
	"$BASE/restore-upper" "$BASE/restore-work")
test "$RESTORE_GEN" = 2
test "$(cat "$MNT/persistent.txt")" = before
"$POLICY_BIN" status "$MNT" | python3 -c '
import json
import sys
status = json.load(sys.stdin)
assert status["nr_rules"] == 0, status
'
pass "successful restore drops run-local dynamic policy state"

printf 'dynamic checkpoint: PASS (%d checks)\n' "$PASS"
