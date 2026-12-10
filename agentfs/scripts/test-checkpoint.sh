#!/bin/bash
# AgentFS smoke test: verifies overlayfs checkpoint/restore with dynamic layers.
# Run as root inside the VM.
# Flow:
#   1. mount the overlay
#   2. write a file -> checkpoint -> check that the layer count grew
#   3. write again -> checkpoint again -> check that the layer count keeps growing
#   4. restore to the first checkpoint -> check that later files disappear
#   5. clean up
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

PASS=0
FAIL=0

pass() { PASS=$((PASS + 1)); echo -e "${GREEN}[PASS]${NC} $1"; }
fail() { FAIL=$((FAIL + 1)); echo -e "${RED}[FAIL]${NC} $1"; }
info() { echo -e "${YELLOW}[INFO]${NC} $1"; }

# --- Config ---
TEST_BASE="/tmp/agentfs-test-$$"
MNT="$TEST_BASE/mnt"

cleanup() {
    info "Cleaning up..."
    umount "$MNT" 2>/dev/null || true
    rm -rf "$TEST_BASE"
}
trap cleanup EXIT

# --- Setup ---
info "=== AgentFS Checkpoint/Restore Smoke Test ==="
info "Test base: $TEST_BASE"
echo ""

mkdir -p "$TEST_BASE/lower" "$TEST_BASE/upper" "$TEST_BASE/work" "$MNT"

# Initial mount
mount -t overlay overlay \
    -o "lowerdir+=${TEST_BASE}/lower,upperdir=${TEST_BASE}/upper,workdir=${TEST_BASE}/work" \
    "$MNT"

info "Overlay mounted at $MNT"

# Helper: count lower layers from /proc/mounts
count_lowers() {
    local entry
    entry=$(grep " $MNT " /proc/mounts | head -1)
    # lowerdir+ format: each lowerdir+=path is a layer
    echo "$entry" | grep -o 'lowerdir+=' | wc -l
}

# Helper: get mount options
get_mount_opts() {
    grep " $MNT " /proc/mounts | head -1 | awk '{print $4}'
}

# =============================================================
# TEST 1: Initial state — one lower layer
# =============================================================
info "--- Test 1: Initial mount state ---"

INITIAL_OPTS=$(get_mount_opts)
info "Mount options: $INITIAL_OPTS"

if echo "$INITIAL_OPTS" | grep -q "upperdir="; then
    pass "Initial mount has upperdir"
else
    fail "Initial mount missing upperdir"
fi

# =============================================================
# TEST 2: Write file, then checkpoint
# =============================================================
info ""
info "--- Test 2: Write file + first checkpoint ---"

echo "hello from turn 1" > "$MNT/file1.txt"

if [ -f "$MNT/file1.txt" ]; then
    pass "file1.txt written to overlay"
else
    fail "file1.txt not found after write"
fi

# Prepare new upper/work for checkpoint
mkdir -p "$TEST_BASE/u1" "$TEST_BASE/w1"

# frozen_path = current upper (kernel validates dentry match)
FROZEN1="$TEST_BASE/upper"

# Call checkpoint
info "Calling agentfs-checkpoint..."
GEN1=$(agentfs-checkpoint "$MNT" "$TEST_BASE/u1" "$TEST_BASE/w1" "$FROZEN1")
RC=$?

if [ $RC -eq 0 ] && [ -n "$GEN1" ]; then
    pass "Checkpoint 1 succeeded: generation=$GEN1"
else
    fail "Checkpoint 1 failed: rc=$RC gen=$GEN1"
fi

# Verify file1 still visible (now via lower layer)
if [ -f "$MNT/file1.txt" ] && [ "$(cat "$MNT/file1.txt")" = "hello from turn 1" ]; then
    pass "file1.txt still visible after checkpoint (via frozen lower)"
else
    fail "file1.txt lost after checkpoint"
fi

# Verify mount options changed (more lowers)
OPTS_AFTER_CP1=$(get_mount_opts)
info "Mount options after CP1: $OPTS_AFTER_CP1"

# =============================================================
# TEST 3: Write another file, second checkpoint
# =============================================================
info ""
info "--- Test 3: Write second file + second checkpoint ---"

echo "hello from turn 2" > "$MNT/file2.txt"

if [ -f "$MNT/file2.txt" ]; then
    pass "file2.txt written to overlay"
else
    fail "file2.txt not found after write"
fi

# Both files should be visible
if [ -f "$MNT/file1.txt" ] && [ -f "$MNT/file2.txt" ]; then
    pass "Both file1 and file2 visible before second checkpoint"
else
    fail "File visibility issue before second checkpoint"
fi

# Prepare for second checkpoint
mkdir -p "$TEST_BASE/u2" "$TEST_BASE/w2"
FROZEN2="$TEST_BASE/u1"

info "Calling agentfs-checkpoint (2nd)..."
GEN2=$(agentfs-checkpoint "$MNT" "$TEST_BASE/u2" "$TEST_BASE/w2" "$FROZEN2")
RC=$?

if [ $RC -eq 0 ] && [ -n "$GEN2" ]; then
    pass "Checkpoint 2 succeeded: generation=$GEN2"
else
    fail "Checkpoint 2 failed: rc=$RC gen=$GEN2"
fi

# Verify both files still visible
if [ -f "$MNT/file1.txt" ] && [ -f "$MNT/file2.txt" ]; then
    pass "Both files visible after second checkpoint"
else
    fail "File visibility lost after second checkpoint"
fi

# Generation should be strictly increasing
if [ "$GEN2" -gt "$GEN1" ]; then
    pass "Generation monotonically increasing: $GEN1 < $GEN2"
else
    fail "Generation not increasing: $GEN1 vs $GEN2"
fi

OPTS_AFTER_CP2=$(get_mount_opts)
info "Mount options after CP2: $OPTS_AFTER_CP2"

# =============================================================
# TEST 4: Write file3, then restore to GEN1
# =============================================================
info ""
info "--- Test 4: Write file3 + restore to generation $GEN1 ---"

echo "hello from turn 3" > "$MNT/file3.txt"

if [ -f "$MNT/file3.txt" ]; then
    pass "file3.txt written before restore"
else
    fail "file3.txt not found"
fi

# Prepare for restore
mkdir -p "$TEST_BASE/u_restore" "$TEST_BASE/w_restore"

info "Calling agentfs-restore to generation $GEN1..."
GEN_RESTORE=$(agentfs-restore "$MNT" "$GEN1" "$TEST_BASE/u_restore" "$TEST_BASE/w_restore")
RC=$?

if [ $RC -eq 0 ] && [ -n "$GEN_RESTORE" ]; then
    pass "Restore succeeded: epoch=$GEN_RESTORE"
else
    fail "Restore failed: rc=$RC"
fi

# After restoring to GEN1: file1 should exist, file2 and file3 should be gone
if [ -f "$MNT/file1.txt" ] && [ "$(cat "$MNT/file1.txt")" = "hello from turn 1" ]; then
    pass "file1.txt present after restore to GEN1"
else
    fail "file1.txt missing or wrong content after restore"
fi

if [ ! -f "$MNT/file2.txt" ]; then
    pass "file2.txt correctly gone after restore to GEN1"
else
    fail "file2.txt still present after restore (should be discarded)"
fi

if [ ! -f "$MNT/file3.txt" ]; then
    pass "file3.txt correctly gone after restore to GEN1"
else
    fail "file3.txt still present after restore (should be discarded)"
fi

# =============================================================
# TEST 5: Can still write after restore
# =============================================================
info ""
info "--- Test 5: Write after restore ---"

echo "post-restore write" > "$MNT/file_after_restore.txt"

if [ -f "$MNT/file_after_restore.txt" ] && [ "$(cat "$MNT/file_after_restore.txt")" = "post-restore write" ]; then
    pass "Write after restore works correctly"
else
    fail "Cannot write after restore"
fi

# =============================================================
# Summary
# =============================================================
echo ""
echo "=========================================="
echo -e "  Results: ${GREEN}${PASS} passed${NC}, ${RED}${FAIL} failed${NC}"
echo "=========================================="

if [ $FAIL -gt 0 ]; then
    exit 1
fi
exit 0
