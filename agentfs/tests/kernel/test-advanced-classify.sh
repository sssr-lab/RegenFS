#!/bin/bash
# AgentFS advanced test: complex scenarios that the basic tests don't cover.
# Tests deep paths, concurrent ops, mmap, checkpoint with open fds, etc.
# Run inside the QEMU VM with the patched overlay module loaded.
#
# Key difference from stress tests: checkpoint/restore scenarios use real
# agentfs-checkpoint/agentfs-restore ioctls, not umount+remount simulation.
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'
PASS=0
FAIL=0

pass() { echo -e "${GREEN}PASS${NC}: $1"; PASS=$((PASS+1)); }
fail() { echo -e "${RED}FAIL${NC}: $1 — $2"; FAIL=$((FAIL+1)); }

BASE=/tmp/agentfs_advanced
MNT=/mnt/overlay
CP_COUNTER=0

cleanup() {
    # Kill any lingering background holders
    kill $(jobs -p) 2>/dev/null || true
    wait 2>/dev/null || true
    umount "$MNT" 2>/dev/null || true
    rm -rf "$BASE"
}
trap cleanup EXIT
cleanup

mount_overlay() {
    local classify="${1:-**/node_modules:reproducible}"
    rm -rf "$BASE"
    mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar_work} "$MNT"
    CP_COUNTER=0
    mount -t overlay overlay \
      -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work,classify=$classify" \
      "$MNT"
}

# Real ioctl checkpoint. Protocol: mv current upper to frozen path, then ioctl.
# Returns: sets LAST_GEN to the generation number.
LAST_GEN=0
real_checkpoint() {
    CP_COUNTER=$((CP_COUNTER+1))
    local frozen="$BASE/frozen${CP_COUNTER}"
    local new_upper="$BASE/upper${CP_COUNTER}"
    local new_work="$BASE/work${CP_COUNTER}"
    mv "$BASE/upper" "$frozen"
    mkdir -p "$new_upper" "$new_work"
    LAST_GEN=$(agentfs-checkpoint "$MNT" "$new_upper" "$new_work" "$frozen")
    # Update BASE/upper symlink for subsequent ops
    ln -sfn "$new_upper" "$BASE/upper"
    ln -sfn "$new_work" "$BASE/work"
}

# ============================================================
echo "=== Scenario 1: Deep paths (>16 components) ==="
# ============================================================
mount_overlay

# Create a path with 30 nested directories under node_modules
DEEP="node_modules"
for i in $(seq 1 30); do
    DEEP="$DEEP/level$i"
done
mkdir -p "$MNT/$DEEP"
echo "deep content" > "$MNT/$DEEP/package.json"

if [ -f "$MNT/$DEEP/package.json" ]; then
    pass "deep path: 30-level file readable"
else
    fail "deep path: 30-level file readable" "file not found"
fi

if [ -f "$BASE/sidecar/$DEEP/package.json" ]; then
    pass "deep path: stored in sidecar"
else
    fail "deep path: stored in sidecar" "not in sidecar backing dir"
fi

CHECK_DIR="node_modules/level1/level2/level3/level4/level5/level6/level7/level8/level9/level10/level11/level12/level13/level14/level15/level16/level17"
if [ -d "$BASE/sidecar/$CHECK_DIR" ]; then
    pass "deep path: skeleton dirs past 16 levels in sidecar"
else
    fail "deep path: skeleton dirs past 16 levels in sidecar" "missing"
fi

DEEP25="node_modules"
for i in $(seq 1 25); do DEEP25="$DEEP25/d$i"; done
mkdir -p "$MNT/$DEEP25"
echo "deep25" > "$MNT/$DEEP25/index.js"
if [ "$(cat "$MNT/$DEEP25/index.js")" = "deep25" ]; then
    pass "deep path: 25-level file content correct"
else
    fail "deep path: 25-level file content correct" "wrong content"
fi

cleanup

# ============================================================
echo "=== Scenario 2: Sidecar fd open during REAL ioctl checkpoint ==="
# ============================================================
mount_overlay

mkdir -p "$MNT/node_modules/pkg"
echo "sidecar-data" > "$MNT/node_modules/pkg/data.txt"
echo "upper-data" > "$MNT/src_file.txt"

# Hold a read fd open on a sidecar file via tail -f
tail -f "$MNT/node_modules/pkg/data.txt" >/dev/null 2>&1 &
HOLDER_PID=$!
sleep 0.3

# Real ioctl checkpoint — quiescence must skip the sidecar fd
mv "$BASE/upper" "$BASE/frozen_sc2"
mkdir -p "$BASE/upper_sc2" "$BASE/work_sc2"
CP_OUT=$(agentfs-checkpoint "$MNT" "$BASE/upper_sc2" "$BASE/work_sc2" "$BASE/frozen_sc2" 2>&1)
CP_RC=$?

kill $HOLDER_PID 2>/dev/null; wait $HOLDER_PID 2>/dev/null || true

if [ $CP_RC -eq 0 ]; then
    pass "ioctl+sidecar-fd: checkpoint succeeded with sidecar fd open"
else
    fail "ioctl+sidecar-fd: checkpoint succeeded with sidecar fd open" "rc=$CP_RC: $CP_OUT"
fi

# Sidecar file persists after checkpoint
if [ -f "$BASE/sidecar/node_modules/pkg/data.txt" ]; then
    pass "ioctl+sidecar-fd: sidecar file persisted"
else
    fail "ioctl+sidecar-fd: sidecar file persisted" "not found"
fi

# Sidecar is still writable post-checkpoint
echo "post-cp" > "$MNT/node_modules/pkg/new.txt"
if [ "$(cat "$MNT/node_modules/pkg/new.txt")" = "post-cp" ]; then
    pass "ioctl+sidecar-fd: sidecar writable after checkpoint"
else
    fail "ioctl+sidecar-fd: sidecar writable after checkpoint" "write failed"
fi

# A read-only upper fd (a reader outside the agent scope) no longer blocks
# checkpoint; the file is demoted into the frozen layer and stays readable.
cleanup
mount_overlay

mkdir -p "$MNT/src"
echo "upper-hold" > "$MNT/src/hold.txt"

# Use tail -f which genuinely holds an fd open on the overlay file
tail -f "$MNT/src/hold.txt" > "$BASE/hold.out" 2>&1 &
HOLDER_PID=$!
sleep 0.5

mv "$BASE/upper" "$BASE/frozen_neg"
mkdir -p "$BASE/upper_neg" "$BASE/work_neg"
NEG_RC=0
NEG_OUT=$(agentfs-checkpoint "$MNT" "$BASE/upper_neg" "$BASE/work_neg" "$BASE/frozen_neg" 2>&1) || NEG_RC=$?

kill $HOLDER_PID 2>/dev/null; wait $HOLDER_PID 2>/dev/null || true

if [ $NEG_RC -eq 0 ] && grep -qx upper-hold "$BASE/hold.out" &&
   [ "$(cat "$MNT/src/hold.txt")" = upper-hold ]; then
    pass "ioctl+upper-fd: read-only upper fd survives checkpoint"
else
    fail "ioctl+upper-fd: read-only upper fd survives checkpoint" "rc=$NEG_RC $NEG_OUT"
fi

# NEGATIVE: an open writable upper fd would write into the frozen layer.
python3 -c 'import sys, time; f = open(sys.argv[1], "a"); time.sleep(30)' "$MNT/src/hold.txt" &
HOLDER_PID=$!
sleep 0.5
mkdir -p "$BASE/upper_neg2" "$BASE/work_neg2"
NEG_RC=0
NEG_OUT=$(agentfs-checkpoint "$MNT" "$BASE/upper_neg2" "$BASE/work_neg2" "$BASE/upper_neg" 2>&1) || NEG_RC=$?
kill $HOLDER_PID 2>/dev/null; wait $HOLDER_PID 2>/dev/null || true
if [ $NEG_RC -ne 0 ]; then
    pass "ioctl+upper-fd: writable upper fd correctly rejected (EBUSY)"
else
    fail "ioctl+upper-fd: writable upper fd correctly rejected (EBUSY)" "unexpectedly succeeded"
fi

cleanup

# ============================================================
echo "=== Scenario 3: Concurrent writes (upper + sidecar) ==="
# ============================================================
mount_overlay
mkdir -p "$MNT/src" "$MNT/node_modules/concurrent"

for i in $(seq 1 10); do
    echo "upper-$i" > "$MNT/src/file$i.ts" &
    echo "sidecar-$i" > "$MNT/node_modules/concurrent/pkg$i.js" &
done
wait

UPPER_OK=0; SIDECAR_OK=0
for i in $(seq 1 10); do
    [ "$(cat "$MNT/src/file$i.ts" 2>/dev/null)" = "upper-$i" ] && UPPER_OK=$((UPPER_OK+1))
    [ "$(cat "$MNT/node_modules/concurrent/pkg$i.js" 2>/dev/null)" = "sidecar-$i" ] && SIDECAR_OK=$((SIDECAR_OK+1))
done

[ $UPPER_OK -eq 10 ] && pass "concurrent: all 10 upper files" || fail "concurrent: all 10 upper files" "$UPPER_OK/10"
[ $SIDECAR_OK -eq 10 ] && pass "concurrent: all 10 sidecar files" || fail "concurrent: all 10 sidecar files" "$SIDECAR_OK/10"

UPPER_ROUTED=$(find "$BASE/upper/src" -type f 2>/dev/null | wc -l)
SIDECAR_ROUTED=$(find "$BASE/sidecar/node_modules/concurrent" -type f 2>/dev/null | wc -l)
[ "$UPPER_ROUTED" -eq 10 ] && pass "concurrent: upper routing" || fail "concurrent: upper routing" "$UPPER_ROUTED"
[ "$SIDECAR_ROUTED" -eq 10 ] && pass "concurrent: sidecar routing" || fail "concurrent: sidecar routing" "$SIDECAR_ROUTED"

cleanup

# ============================================================
echo "=== Scenario 4: Copy-up race (two writers, same lower file) ==="
# ============================================================
rm -rf "$BASE"
mkdir -p "$BASE"/{upper,work,sidecar,sidecar_work,lower/node_modules/shared} "$MNT"
echo "lower-origin" > "$BASE/lower/node_modules/shared/config.json"
mount -t overlay overlay \
  -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work,classify=**/node_modules:reproducible" \
  "$MNT"

(echo "writer-A" > "$MNT/node_modules/shared/config.json") &
(echo "writer-B" > "$MNT/node_modules/shared/config.json") &
wait

CONTENT=$(cat "$MNT/node_modules/shared/config.json")
if [ "$CONTENT" = "writer-A" ] || [ "$CONTENT" = "writer-B" ]; then
    pass "copy-up race: one writer won"
else
    fail "copy-up race: one writer won" "got: $CONTENT"
fi
[ -f "$BASE/sidecar/node_modules/shared/config.json" ] && pass "copy-up race: in sidecar" || fail "copy-up race: in sidecar" "not found"
[ ! -f "$BASE/upper/node_modules/shared/config.json" ] && pass "copy-up race: not in upper" || fail "copy-up race: not in upper" "found"

cleanup

# ============================================================
echo "=== Scenario 5: Live mmap during REAL ioctl checkpoint ==="
# ============================================================
mount_overlay
mkdir -p "$MNT/node_modules/mmapped"
dd if=/dev/zero of="$MNT/node_modules/mmapped/data.bin" bs=4096 count=4 2>/dev/null

# Write via mmap and KEEP it open across checkpoint
python3 -c "
import mmap, os, time, sys
fd = os.open('$MNT/node_modules/mmapped/data.bin', os.O_RDWR)
mm = mmap.mmap(fd, 4096)
mm[0:5] = b'HELLO'
mm.flush()
# Signal readiness
open('/tmp/mmap_ready', 'w').close()
# Hold mmap open until signaled
while os.path.exists('/tmp/mmap_ready'):
    time.sleep(0.1)
mm.close()
os.close(fd)
" &
MMAP_PID=$!

# Wait for mmap to be ready
while [ ! -f /tmp/mmap_ready ]; do sleep 0.1; done

# Real ioctl checkpoint with live sidecar mmap
mv "$BASE/upper" "$BASE/frozen_mmap"
mkdir -p "$BASE/upper_mmap" "$BASE/work_mmap"
CP_OUT=$(agentfs-checkpoint "$MNT" "$BASE/upper_mmap" "$BASE/work_mmap" "$BASE/frozen_mmap" 2>&1)
CP_RC=$?

# Release the mmap holder
rm -f /tmp/mmap_ready
wait $MMAP_PID 2>/dev/null || true

if [ $CP_RC -eq 0 ]; then
    pass "mmap+ioctl: checkpoint succeeded with live sidecar mmap"
else
    fail "mmap+ioctl: checkpoint succeeded with live sidecar mmap" "rc=$CP_RC: $CP_OUT"
fi

# Verify content survived
HEADER=$(od -A n -t x1 -N 5 "$MNT/node_modules/mmapped/data.bin" | tr -d ' \n')
if [ "$HEADER" = "48454c4c4f" ]; then
    pass "mmap+ioctl: content correct after checkpoint"
else
    fail "mmap+ioctl: content correct after checkpoint" "got $HEADER"
fi

cleanup

# ============================================================
echo "=== Scenario 6: Large file copy-up atomicity ==="
# ============================================================
rm -rf "$BASE"
mkdir -p "$BASE"/{upper,work,sidecar,sidecar_work,lower/node_modules/big} "$MNT"
dd if=/dev/urandom of="$BASE/lower/node_modules/big/bundle.js" bs=1M count=2 2>/dev/null
ORIG_MD5=$(md5sum "$BASE/lower/node_modules/big/bundle.js" | cut -d' ' -f1)

mount -t overlay overlay \
  -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work,classify=**/node_modules:reproducible" \
  "$MNT"

echo "appended" >> "$MNT/node_modules/big/bundle.js"

[ -f "$BASE/sidecar/node_modules/big/bundle.js" ] && pass "large copy-up: in sidecar" || fail "large copy-up: in sidecar" "not found"

SIDECAR_SIZE=$(stat -c%s "$BASE/sidecar/node_modules/big/bundle.js")
EXPECTED_SIZE=$((2*1024*1024 + 9))
[ "$SIDECAR_SIZE" -eq "$EXPECTED_SIZE" ] && pass "large copy-up: size correct" || fail "large copy-up: size correct" "expected $EXPECTED_SIZE got $SIDECAR_SIZE"

HEAD_MD5=$(head -c $((2*1024*1024)) "$MNT/node_modules/big/bundle.js" | md5sum | cut -d' ' -f1)
[ "$HEAD_MD5" = "$ORIG_MD5" ] && pass "large copy-up: content preserved" || fail "large copy-up: content preserved" "md5 mismatch"
[ ! -f "$BASE/upper/node_modules/big/bundle.js" ] && pass "large copy-up: not in upper" || fail "large copy-up: not in upper" "found"

cleanup

# ============================================================
echo "=== Scenario 7: Lower-origin whiteout + recreate ==="
# ============================================================
rm -rf "$BASE"
mkdir -p "$BASE"/{upper,work,sidecar,sidecar_work,lower/node_modules/victim} "$MNT"
echo "original-lower" > "$BASE/lower/node_modules/victim/target.js"

mount -t overlay overlay \
  -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work,classify=**/node_modules:reproducible" \
  "$MNT"

[ "$(cat "$MNT/node_modules/victim/target.js")" = "original-lower" ] && pass "whiteout: lower file visible" || fail "whiteout: lower file visible" "not readable"

rm "$MNT/node_modules/victim/target.js"
[ ! -f "$MNT/node_modules/victim/target.js" ] && pass "whiteout: file deleted" || fail "whiteout: file deleted" "still visible"

# Verify readdir also hides the deleted file (sidecar whiteout must suppress lower)
if ! ls "$MNT/node_modules/victim/" 2>/dev/null | grep -q "target.js"; then
    pass "whiteout: readdir hides deleted file"
else
    fail "whiteout: readdir hides deleted file" "still listed"
fi

# This is the critical test: recreate same path after sidecar whiteout
RECREATE_OK=0
RECREATE_ERROR=$( (echo "recreated" > "$MNT/node_modules/victim/target.js") 2>&1) && RECREATE_OK=1 || true
if [ $RECREATE_OK -eq 1 ] && [ "$(cat "$MNT/node_modules/victim/target.js" 2>/dev/null)" = "recreated" ]; then
    pass "whiteout: lower-origin recreate works"
    [ -f "$BASE/sidecar/node_modules/victim/target.js" ] && pass "whiteout: recreated in sidecar" || fail "whiteout: recreated in sidecar" "not found"
else
    fail "whiteout: lower-origin recreate works" "$RECREATE_ERROR"
fi

# Sidecar-origin create-delete-create (must always work)
mkdir -p "$MNT/node_modules/fresh_pkg"
echo "v1" > "$MNT/node_modules/fresh_pkg/mod.js"
rm "$MNT/node_modules/fresh_pkg/mod.js"
echo "v2" > "$MNT/node_modules/fresh_pkg/mod.js"
[ "$(cat "$MNT/node_modules/fresh_pkg/mod.js")" = "v2" ] && pass "whiteout: sidecar-origin cycle" || fail "whiteout: sidecar-origin cycle" "wrong"
[ -f "$BASE/sidecar/node_modules/fresh_pkg/mod.js" ] && pass "whiteout: in sidecar" || fail "whiteout: in sidecar" "not found"

# Sidecar-over-lower precedence: lower has a file, sidecar copy-up creates a new version.
# readdir metadata (type/ino) must match sidecar, not lower.
umount "$MNT"
rm -rf "$BASE"
mkdir -p "$BASE"/{upper,work,sidecar,sidecar_work,lower/node_modules/pkg} "$MNT"
echo "lower-version" > "$BASE/lower/node_modules/pkg/lib.js"
mount -t overlay overlay \
  -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work,classify=**/node_modules:reproducible" \
  "$MNT"
# Write triggers copy-up to sidecar
echo "sidecar-version" > "$MNT/node_modules/pkg/lib.js"
# Verify readdir shows the file and cat returns sidecar content
if ls "$MNT/node_modules/pkg/" | grep -q "lib.js"; then
    pass "sidecar-over-lower: readdir shows file"
else
    fail "sidecar-over-lower: readdir shows file" "not listed"
fi
[ "$(cat "$MNT/node_modules/pkg/lib.js")" = "sidecar-version" ] && pass "sidecar-over-lower: content from sidecar" || fail "sidecar-over-lower: content from sidecar" "wrong content"
# Verify sidecar backing file exists and has sidecar content
[ -f "$BASE/sidecar/node_modules/pkg/lib.js" ] && pass "sidecar-over-lower: copy-up in sidecar" || fail "sidecar-over-lower: copy-up in sidecar" "not found"
[ "$(cat "$BASE/sidecar/node_modules/pkg/lib.js")" = "sidecar-version" ] && pass "sidecar-over-lower: sidecar backing content" || fail "sidecar-over-lower: sidecar backing content" "wrong"

cleanup

# ============================================================
echo "=== Scenario 8: Multi-gen checkpoint+restore via real ioctls ==="
# ============================================================
mount_overlay

# Gen 0: create state in upper and sidecar
mkdir -p "$MNT/src" "$MNT/node_modules/pkgA"
echo "gen0-src" > "$MNT/src/app.ts"
echo "gen0-dep" > "$MNT/node_modules/pkgA/index.js"

# Checkpoint #1 via real ioctl
mv "$BASE/upper" "$BASE/frozen1"
mkdir -p "$BASE/upper1" "$BASE/work1"
GEN1=$(agentfs-checkpoint "$MNT" "$BASE/upper1" "$BASE/work1" "$BASE/frozen1")
[ $? -eq 0 ] && pass "multi-gen: checkpoint #1 (gen=$GEN1)" || fail "multi-gen: checkpoint #1" "ioctl failed"

# Gen 1: modify both layers
echo "gen1-src" > "$MNT/src/app.ts"
echo "gen1-dep" > "$MNT/node_modules/pkgA/index.js"
mkdir -p "$MNT/node_modules/pkgB"
echo "gen1-new" > "$MNT/node_modules/pkgB/lib.js"

[ "$(cat "$MNT/src/app.ts")" = "gen1-src" ] && pass "multi-gen: gen1 content" || fail "multi-gen: gen1 content" "wrong"

# Checkpoint #2 via real ioctl
mv "$BASE/upper1" "$BASE/frozen2"
mkdir -p "$BASE/upper2" "$BASE/work2"
GEN2=$(agentfs-checkpoint "$MNT" "$BASE/upper2" "$BASE/work2" "$BASE/frozen2")
[ $? -eq 0 ] && pass "multi-gen: checkpoint #2 (gen=$GEN2)" || fail "multi-gen: checkpoint #2" "ioctl failed"

# Gen 2: more work
echo "gen2-src" > "$MNT/src/app.ts"
[ "$(cat "$MNT/src/app.ts")" = "gen2-src" ] && pass "multi-gen: gen2 content" || fail "multi-gen: gen2 content" "wrong"

# Sidecar accumulates across checkpoints
if [ -f "$BASE/sidecar/node_modules/pkgA/index.js" ] && [ -f "$BASE/sidecar/node_modules/pkgB/lib.js" ]; then
    pass "multi-gen: sidecar accumulated"
else
    fail "multi-gen: sidecar accumulated" "missing files"
fi

# Restore to gen1 via real ioctl
mkdir -p "$BASE/upper_restore" "$BASE/work_restore"
RESTORE_GEN=$(agentfs-restore "$MNT" "$GEN1" "$BASE/upper_restore" "$BASE/work_restore" 2>&1)
RESTORE_RC=$?

if [ $RESTORE_RC -eq 0 ]; then
    pass "multi-gen: restore to gen1 (epoch=$RESTORE_GEN)"
else
    fail "multi-gen: restore to gen1" "rc=$RESTORE_RC: $RESTORE_GEN"
fi

# After restore: gen2 upper state gone, gen0 frozen state visible
if [ "$(cat "$MNT/src/app.ts" 2>/dev/null)" = "gen0-src" ]; then
    pass "multi-gen: restored to gen0 upper state"
else
    fail "multi-gen: restored to gen0 upper state" "got: $(cat "$MNT/src/app.ts" 2>/dev/null)"
fi

# Sidecar preserved (kernel does not clear it)
if [ -f "$BASE/sidecar/node_modules/pkgA/index.js" ]; then
    pass "multi-gen: sidecar preserved after restore"
else
    fail "multi-gen: sidecar preserved after restore" "missing"
fi

# Upper is fresh and writable after restore
echo "post-restore" > "$MNT/src/new.ts"
[ "$(cat "$MNT/src/new.ts")" = "post-restore" ] && pass "multi-gen: upper writable" || fail "multi-gen: upper writable" "failed"

# Sidecar still writable after restore
echo "post-restore-dep" > "$MNT/node_modules/pkgA/new.js"
[ "$(cat "$MNT/node_modules/pkgA/new.js")" = "post-restore-dep" ] && pass "multi-gen: sidecar writable" || fail "multi-gen: sidecar writable" "failed"

cleanup

# ============================================================
echo "=== Scenario 9: Globstar pattern overlap ==="
# ============================================================
rm -rf "$BASE"
mkdir -p "$BASE"/{upper,work,sidecar,sidecar_work,lower} "$MNT"

mount -t overlay overlay \
  -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work,classify=**/node_modules:reproducible;frontend/node_modules:persistent" \
  "$MNT"

mkdir -p "$MNT/frontend/node_modules/pkg" "$MNT/backend/node_modules/pkg"
echo "upper" > "$MNT/frontend/node_modules/pkg/a.js"
echo "sidecar" > "$MNT/backend/node_modules/pkg/a.js"

[ -f "$BASE/upper/frontend/node_modules/pkg/a.js" ] && pass "overlap: frontend override in upper" || fail "overlap: frontend override in upper" "missing"
[ -f "$BASE/sidecar/backend/node_modules/pkg/a.js" ] && pass "overlap: backend node_modules in sidecar" || fail "overlap: backend node_modules in sidecar" "missing"

cleanup

# ============================================================
echo "=== Scenario 10: Persistent promotion inside sidecar subtree ==="
# ============================================================
rm -rf "$BASE"
mkdir -p "$BASE"/{upper,work,sidecar,sidecar_work,lower} "$MNT"

mount -t overlay overlay \
  -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work,classify=**/node_modules:reproducible;**/node_modules/.cache:persistent" \
  "$MNT"

mkdir -p "$MNT/frontend/node_modules/pkg" "$MNT/frontend/node_modules/.cache"
echo "sidecar" > "$MNT/frontend/node_modules/pkg/a.js"
echo "upper" > "$MNT/frontend/node_modules/.cache/state.json"

[ -f "$BASE/sidecar/frontend/node_modules/pkg/a.js" ] && pass "promotion: sibling package in sidecar" || fail "promotion: sibling package in sidecar" "missing"
[ -f "$BASE/upper/frontend/node_modules/.cache/state.json" ] && pass "promotion: persistent cache in upper" || fail "promotion: persistent cache in upper" "missing"
[ ! -e "$BASE/sidecar/frontend/node_modules/.cache/state.json" ] && pass "promotion: cache not in sidecar" || fail "promotion: cache not in sidecar" "unexpected sidecar file"
ls "$MNT/frontend/node_modules" | grep -qx "pkg" && pass "promotion: readdir shows sidecar sibling" || fail "promotion: readdir shows sidecar sibling" "pkg not listed"
ls -a "$MNT/frontend/node_modules" | grep -qx ".cache" && pass "promotion: readdir shows persistent child" || fail "promotion: readdir shows persistent child" ".cache not listed"

cleanup

# ============================================================
echo ""
echo "=============================="
echo "Results: $PASS passed, $FAIL failed"
echo "=============================="
[ $FAIL -eq 0 ] || exit 1
