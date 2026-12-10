#!/bin/bash
# AgentFS end-to-end test: full classification + checkpoint + restore lifecycle.
# Run inside the QEMU VM with the patched overlay module loaded.
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'
PASS=0
FAIL=0

pass() { echo -e "${GREEN}PASS${NC}: $1"; PASS=$((PASS+1)); }
fail() { echo -e "${RED}FAIL${NC}: $1"; FAIL=$((FAIL+1)); }

BASE=/tmp/agentfs_e2e
MNT=/mnt/overlay

cleanup() {
    umount "$MNT" 2>/dev/null || true
    rm -rf "$BASE"
}
trap cleanup EXIT
cleanup

mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar_work} "$MNT"

# Seed lower with base content
echo "base-src" > "$BASE/lower/main.c"
mkdir -p "$BASE/lower/node_modules"
echo "base-pkg" > "$BASE/lower/node_modules/left-pad.js"

echo "=== Phase A: Mount with sidecar + classification ==="
mount -t overlay overlay \
  -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work,classify=**/node_modules:reproducible;**/.cache:reproducible" \
  "$MNT"

# Verify mount
if mountpoint -q "$MNT"; then pass "mount succeeded"; else fail "mount failed"; fi

echo "=== Phase B: File creation routing ==="
# Persistent file → upper
echo "new-src" > "$MNT/app.js"
if [ -f "$BASE/upper/app.js" ]; then pass "persistent file in upper"; else fail "persistent file NOT in upper"; fi

# Reproducible file → sidecar
echo "new-pkg" > "$MNT/node_modules/express.js"
if [ -f "$BASE/sidecar/node_modules/express.js" ]; then
    pass "reproducible file in sidecar"
else
    fail "reproducible file NOT in sidecar"
fi

# .agentfs always persistent
mkdir -p "$MNT/.agentfs"
echo "meta" > "$MNT/.agentfs/state.json"
if [ -f "$BASE/upper/.agentfs/state.json" ]; then
    pass ".agentfs in upper (hardcoded persistent)"
else
    fail ".agentfs NOT in upper"
fi

echo "=== Phase C: Merged view correctness ==="
# Lower-only file visible
[ "$(cat $MNT/main.c)" = "base-src" ] && pass "lower file visible" || fail "lower file missing"
# Lower node_modules visible (from lower)
[ "$(cat $MNT/node_modules/left-pad.js)" = "base-pkg" ] && pass "lower sidecar-class file visible" || fail "lower sidecar-class file missing"
# Sidecar new file visible
[ "$(cat $MNT/node_modules/express.js)" = "new-pkg" ] && pass "sidecar new file visible" || fail "sidecar file not visible"

echo "=== Phase D: Cross-class rename blocked ==="
python3 -c "
import os, errno
try:
    os.rename('$MNT/node_modules/express.js', '$MNT/express_moved.js')
    print('FAIL')
except OSError as e:
    if e.errno == errno.EXDEV:
        print('PASS')
    else:
        print(f'FAIL:{e.errno}')
" | { read result; [ "$result" = "PASS" ] && pass "cross-class rename returns EXDEV" || fail "cross-class rename: $result"; }

echo "=== Phase E: Sidecar file deletion (whiteout) ==="
# Delete lower-origin file that's classified reproducible
rm "$MNT/node_modules/left-pad.js"
if [ ! -e "$MNT/node_modules/left-pad.js" ]; then
    pass "deleted lower reproducible file gone from merged"
else
    fail "deleted file still visible"
fi
# Whiteout should be in sidecar
if [ -c "$BASE/sidecar/node_modules/left-pad.js" ]; then
    pass "whiteout char device in sidecar"
else
    fail "whiteout NOT in sidecar"
fi

echo "=== Phase F: Checkpoint ==="
# Prepare checkpoint dirs
mv "$BASE/upper" "$BASE/frozen1"
mkdir -p "$BASE/upper2" "$BASE/work2"

GEN=$(agentfs-checkpoint "$MNT" "$BASE/upper2" "$BASE/work2" "$BASE/frozen1")
[ $? -eq 0 ] && pass "checkpoint succeeded (gen=$GEN)" || fail "checkpoint failed"

# Sidecar still has files after checkpoint
if [ -f "$BASE/sidecar/node_modules/express.js" ]; then
    pass "sidecar preserved after checkpoint"
else
    fail "sidecar lost after checkpoint"
fi

# Sidecar still writable
echo "post-ckpt" > "$MNT/node_modules/post.js"
if [ -f "$BASE/sidecar/node_modules/post.js" ]; then
    pass "sidecar writable after checkpoint"
else
    fail "sidecar NOT writable after checkpoint"
fi

# Create some post-checkpoint state in upper
echo "ephemeral" > "$MNT/temp.txt"

echo "=== Phase G: Restore ==="
mkdir -p "$BASE/upper3" "$BASE/work3"
NEW_GEN=$(agentfs-restore "$MNT" "$GEN" "$BASE/upper3" "$BASE/work3")
[ $? -eq 0 ] && pass "restore succeeded (new_epoch=$NEW_GEN)" || fail "restore failed"

# Post-checkpoint upper file should be gone
if [ ! -e "$MNT/temp.txt" ]; then
    pass "post-checkpoint file gone after restore"
else
    fail "post-checkpoint file still present"
fi

# Frozen content restored
if [ "$(cat $MNT/main.c)" = "base-src" ]; then
    pass "lower base file still present after restore"
else
    fail "lower base file lost"
fi

# Sidecar preserved through restore
if [ -f "$BASE/sidecar/node_modules/express.js" ]; then
    pass "sidecar preserved after restore"
else
    fail "sidecar lost after restore"
fi

# Sidecar still writable after restore
echo "post-restore" > "$MNT/node_modules/final.js"
if [ -f "$BASE/sidecar/node_modules/final.js" ]; then
    pass "sidecar writable after restore"
else
    fail "sidecar NOT writable after restore"
fi

echo ""
echo "=============================="
echo "Results: $PASS passed, $FAIL failed"
echo "=============================="
[ $FAIL -eq 0 ] && exit 0 || exit 1
