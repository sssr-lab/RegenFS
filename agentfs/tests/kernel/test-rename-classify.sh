#!/bin/bash
# AgentFS rename test: same-class, cross-class, deep-path, copy-up scenarios.
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'
PASS=0
FAIL=0

pass() { echo -e "${GREEN}PASS${NC}: $1"; PASS=$((PASS+1)); }
fail() { echo -e "${RED}FAIL${NC}: $1"; FAIL=$((FAIL+1)); }

BASE=/tmp/test_rename_full
MNT=/mnt/overlay

cleanup() {
    umount "$MNT" 2>/dev/null || true
    rm -rf "$BASE"
}
trap cleanup EXIT
cleanup

mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar_work} "$MNT"

# Seed lower
mkdir -p "$BASE/lower/node_modules/pkg"
echo v1 > "$BASE/lower/node_modules/pkg/index.js"
mkdir -p "$BASE/lower/node_modules/other"
mkdir -p "$BASE/lower/.cache/build"

mount -t overlay overlay \
  -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work,classify=**/node_modules:reproducible;**/.cache:reproducible" \
  "$MNT"

echo "=== Rename Tests ==="

# 1. Same-dir rename (sidecar)
echo a > "$MNT/node_modules/a.js"
mv "$MNT/node_modules/a.js" "$MNT/node_modules/b.js"
[ -f "$MNT/node_modules/b.js" ] && pass "same-dir sidecar rename" || fail "same-dir sidecar rename"

# 2. Cross-subdir rename (both sidecar)
echo x > "$MNT/node_modules/pkg/move.js"
mv "$MNT/node_modules/pkg/move.js" "$MNT/node_modules/other/moved.js"
[ -f "$MNT/node_modules/other/moved.js" ] && pass "cross-subdir sidecar rename" || fail "cross-subdir sidecar rename"

# 3. Same-dir rename (upper/persistent)
echo p > "$MNT/foo.txt"
mv "$MNT/foo.txt" "$MNT/bar.txt"
[ -f "$MNT/bar.txt" ] && pass "same-dir upper rename" || fail "same-dir upper rename"

# 4. Cross-class rename returns EXDEV (sidecar → upper)
echo cc > "$MNT/node_modules/cross.js"
r=$(python3 -c "
import os, errno
try:
    os.rename('$MNT/node_modules/cross.js', '$MNT/cross_out.js')
    print('FAIL')
except OSError as e:
    print('PASS' if e.errno == errno.EXDEV else f'FAIL:{e.errno}')
")
if [ "$r" = "PASS" ]; then
    pass "cross-class EXDEV (sidecar->upper)"
else
    fail "cross-class EXDEV: $r"
fi

# 5. Cross-class other direction (upper → sidecar)
echo uu > "$MNT/upper_file.txt"
r=$(python3 -c "
import os, errno
try:
    os.rename('$MNT/upper_file.txt', '$MNT/node_modules/into_sidecar.js')
    print('FAIL')
except OSError as e:
    print('PASS' if e.errno == errno.EXDEV else f'FAIL:{e.errno}')
")
if [ "$r" = "PASS" ]; then
    pass "cross-class EXDEV (upper->sidecar)"
else
    fail "cross-class EXDEV reverse: $r"
fi

# 6. Rename between two different sidecar subtrees (.cache → node_modules)
echo cache1 > "$MNT/.cache/build/out.o"
mv "$MNT/.cache/build/out.o" "$MNT/node_modules/out.o"
[ -f "$MNT/node_modules/out.o" ] && pass "cross-sidecar-subtree rename" || fail "cross-sidecar-subtree rename"

# 7. Copy-up + rename of lower-origin sidecar file
echo v2 > "$MNT/node_modules/pkg/index.js"
mv "$MNT/node_modules/pkg/index.js" "$MNT/node_modules/pkg/index_new.js"
[ "$(cat "$MNT/node_modules/pkg/index_new.js")" = "v2" ] && pass "copy-up + rename" || fail "copy-up + rename"

# 8. Directory rename within sidecar
mkdir -p "$MNT/node_modules/newpkg"
echo inner > "$MNT/node_modules/newpkg/lib.js"
mv "$MNT/node_modules/newpkg" "$MNT/node_modules/renamedpkg"
[ -f "$MNT/node_modules/renamedpkg/lib.js" ] && pass "dir rename within sidecar" || fail "dir rename within sidecar"

echo ""
echo "=============================="
echo "Results: $PASS passed, $FAIL failed"
echo "=============================="
[ $FAIL -eq 0 ] && exit 0 || exit 1
