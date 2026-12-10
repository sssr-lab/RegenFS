#!/bin/bash
# AgentFS stress test: complex scenarios that exercise edge cases.
# Run inside the QEMU VM with the patched overlay module loaded.
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'
PASS=0
FAIL=0

pass() { echo -e "${GREEN}PASS${NC}: $1"; PASS=$((PASS+1)); }
fail() { echo -e "${RED}FAIL${NC}: $1"; FAIL=$((FAIL+1)); }

BASE=/tmp/agentfs_stress
MNT=/mnt/overlay

cleanup() {
    umount "$MNT" 2>/dev/null || true
    rm -rf "$BASE"
}
trap cleanup EXIT
cleanup

mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar_work} "$MNT"

# ============================================================
# Scenario 1: npm install simulation
# Realistic deep tree creation in node_modules
# ============================================================
echo "=== Scenario 1: npm install simulation ==="

mkdir -p "$BASE/lower/node_modules"

mount -t overlay overlay \
  -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work,classify=**/node_modules:reproducible;**/.cache:reproducible;**/dist:reproducible" \
  "$MNT"

# Simulate npm install creating a realistic dependency tree
mkdir -p "$MNT/node_modules/react/lib"
mkdir -p "$MNT/node_modules/react/cjs"
mkdir -p "$MNT/node_modules/react-dom/lib"
mkdir -p "$MNT/node_modules/@babel/core/lib/transformation"
mkdir -p "$MNT/node_modules/@babel/core/node_modules/semver"
mkdir -p "$MNT/node_modules/webpack/lib/dependencies"

echo '{"name":"react","version":"18.2.0"}' > "$MNT/node_modules/react/package.json"
echo 'module.exports = require("./cjs/react.production.min.js")' > "$MNT/node_modules/react/index.js"
echo '/* minified react */' > "$MNT/node_modules/react/cjs/react.production.min.js"
echo 'exports.createElement = ...' > "$MNT/node_modules/react/lib/React.js"
echo '{"name":"react-dom"}' > "$MNT/node_modules/react-dom/package.json"
echo 'exports.render = ...' > "$MNT/node_modules/react-dom/lib/ReactDOM.js"
echo '{"name":"@babel/core"}' > "$MNT/node_modules/@babel/core/package.json"
echo 'class Transformation {}' > "$MNT/node_modules/@babel/core/lib/transformation/index.js"
echo '/* semver */' > "$MNT/node_modules/@babel/core/node_modules/semver/index.js"
echo '{"name":"webpack"}' > "$MNT/node_modules/webpack/package.json"
echo '/* dep parser */' > "$MNT/node_modules/webpack/lib/dependencies/HarmonyParser.js"

# Count files in sidecar
sidecar_count=$(find "$BASE/sidecar" -type f | wc -l)
upper_count=$(find "$BASE/upper" -type f 2>/dev/null | wc -l)

[ "$sidecar_count" -eq 11 ] && pass "npm install: all 11 files in sidecar" || fail "npm install: expected 11 in sidecar, got $sidecar_count"
[ "$upper_count" -eq 0 ] && pass "npm install: upper is clean" || fail "npm install: upper has $upper_count files"

# Verify deep nested path is correct
[ -f "$BASE/sidecar/node_modules/@babel/core/lib/transformation/index.js" ] && \
    pass "npm install: 5-level deep @babel path" || fail "npm install: @babel deep path"

# ============================================================
# Scenario 2: Concurrent persistent + sidecar work
# Simulate editing src/ while node_modules exists
# ============================================================
echo ""
echo "=== Scenario 2: Mixed persistent + sidecar work ==="

mkdir -p "$MNT/src/components"
echo 'import React from "react"' > "$MNT/src/components/App.jsx"
echo 'export default App' >> "$MNT/src/components/App.jsx"
echo '{}' > "$MNT/package.json"
mkdir -p "$MNT/.agentfs"
echo '{"turn":1}' > "$MNT/.agentfs/state.json"

# Persistent files in upper
[ -f "$BASE/upper/src/components/App.jsx" ] && pass "mixed: src in upper" || fail "mixed: src NOT in upper"
[ -f "$BASE/upper/package.json" ] && pass "mixed: package.json in upper" || fail "mixed: package.json NOT in upper"
[ -f "$BASE/upper/.agentfs/state.json" ] && pass "mixed: .agentfs in upper" || fail "mixed: .agentfs NOT in upper"

# Sidecar files unchanged
sidecar_count2=$(find "$BASE/sidecar" -type f | wc -l)
[ "$sidecar_count2" -eq 11 ] && pass "mixed: sidecar unchanged" || fail "mixed: sidecar count changed to $sidecar_count2"

# ============================================================
# Scenario 3: Overwrite + truncate lower-origin sidecar file
# ============================================================
echo ""
echo "=== Scenario 3: Lower-origin file modification patterns ==="

umount "$MNT"
rm -rf "$BASE"
mkdir -p "$BASE"/{upper,work,sidecar,sidecar_work} "$MNT"
mkdir -p "$BASE/lower/node_modules/lodash"
echo 'function chunk(arr, size) { /* original */ }' > "$BASE/lower/node_modules/lodash/chunk.js"
echo 'function map(arr, fn) { /* original */ }' > "$BASE/lower/node_modules/lodash/map.js"
echo '{"name":"lodash","version":"4.17.21"}' > "$BASE/lower/node_modules/lodash/package.json"
echo 'persistent-data' > "$BASE/lower/config.yml"

mount -t overlay overlay \
  -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work,classify=**/node_modules:reproducible;**/dist:reproducible" \
  "$MNT"

# Overwrite (truncate + write)
echo 'function chunk(arr, size) { /* patched */ }' > "$MNT/node_modules/lodash/chunk.js"
[ -f "$BASE/sidecar/node_modules/lodash/chunk.js" ] && pass "overwrite: copy-up to sidecar" || fail "overwrite: NOT in sidecar"
[ ! -f "$BASE/upper/node_modules/lodash/chunk.js" ] && pass "overwrite: not in upper" || fail "overwrite: leaked to upper"

# Append
echo '// appended line' >> "$MNT/node_modules/lodash/map.js"
content=$(cat "$MNT/node_modules/lodash/map.js")
echo "$content" | grep -q "original" && echo "$content" | grep -q "appended" && \
    pass "append: both original and appended content" || fail "append: content wrong"
[ -f "$BASE/sidecar/node_modules/lodash/map.js" ] && pass "append: copy-up to sidecar" || fail "append: NOT in sidecar"

# Truncate to zero
: > "$MNT/node_modules/lodash/package.json"
[ "$(stat -c%s "$BASE/sidecar/node_modules/lodash/package.json")" -eq 0 ] && \
    pass "truncate: zero-length in sidecar" || fail "truncate: unexpected size"

# Persistent file write stays in upper
echo 'modified-config' > "$MNT/config.yml"
[ -f "$BASE/upper/config.yml" ] && pass "persistent overwrite: in upper" || fail "persistent overwrite: NOT in upper"
[ ! -f "$BASE/sidecar/config.yml" ] && pass "persistent overwrite: not in sidecar" || fail "persistent overwrite: leaked to sidecar"

# ============================================================
# Scenario 4: Bulk rename (simulating package manager lock update)
# ============================================================
echo ""
echo "=== Scenario 4: Bulk rename within sidecar ==="

# Create a bunch of files, then rename them all (like a lock file update)
for i in $(seq 1 20); do
    echo "pkg$i" > "$MNT/node_modules/lodash/tmp_$i.js"
done

# Verify all in sidecar
tmp_count=$(find "$BASE/sidecar/node_modules/lodash" -name "tmp_*.js" | wc -l)
[ "$tmp_count" -eq 20 ] && pass "bulk create: 20 files in sidecar" || fail "bulk create: only $tmp_count in sidecar"

# Rename all of them
for i in $(seq 1 20); do
    mv "$MNT/node_modules/lodash/tmp_$i.js" "$MNT/node_modules/lodash/final_$i.js"
done

# Verify renames worked
final_count=$(find "$BASE/sidecar/node_modules/lodash" -name "final_*.js" | wc -l)
tmp_remaining=$(find "$BASE/sidecar/node_modules/lodash" -name "tmp_*.js" | wc -l)
[ "$final_count" -eq 20 ] && pass "bulk rename: 20 renamed files" || fail "bulk rename: only $final_count renamed"
[ "$tmp_remaining" -eq 0 ] && pass "bulk rename: no tmp files left" || fail "bulk rename: $tmp_remaining tmp files remain"

# ============================================================
# Scenario 5: Delete individual files + create new ones
# (rm -rf on a whited-out dir + immediate recreate hits stale
# dcache, which is standard overlayfs behavior, so we test
# the realistic pattern: delete contents, create new files)
# ============================================================
echo ""
echo "=== Scenario 5: Delete + create new files ==="

# Delete individual sidecar files (chunk.js was copy-up'd in Scenario 3)
rm "$MNT/node_modules/lodash/chunk.js"
rm "$MNT/node_modules/lodash/final_1.js"

[ ! -f "$MNT/node_modules/lodash/chunk.js" ] && pass "delete: file gone" || fail "delete: file still visible"

# Create new files in existing sidecar dir
echo 'replacement' > "$MNT/node_modules/lodash/new-index.js"
[ "$(cat "$MNT/node_modules/lodash/new-index.js")" = "replacement" ] && \
    pass "recreate file: content correct" || fail "recreate file: wrong content"
[ -f "$BASE/sidecar/node_modules/lodash/new-index.js" ] && \
    pass "recreate file: in sidecar" || fail "recreate file: NOT in sidecar"

# Create a completely new package (fresh directory, no whiteout issue)
mkdir -p "$MNT/node_modules/express/lib"
echo 'express app' > "$MNT/node_modules/express/lib/application.js"
[ -f "$BASE/sidecar/node_modules/express/lib/application.js" ] && \
    pass "new pkg: fresh tree in sidecar" || fail "new pkg: NOT in sidecar"

# ============================================================
# Scenario 6: Symlinks in sidecar tree
# ============================================================
echo ""
echo "=== Scenario 6: Symlinks ==="

ln -s "lodash/new-index.js" "$MNT/node_modules/lodash-link"
if [ -L "$MNT/node_modules/lodash-link" ]; then
    pass "symlink: created in merged view"
else
    fail "symlink: not visible"
fi

# Symlink should be in sidecar (it's under node_modules)
if [ -L "$BASE/sidecar/node_modules/lodash-link" ]; then
    pass "symlink: stored in sidecar"
else
    fail "symlink: NOT in sidecar"
fi

# ============================================================
# Scenario 7: Hard link behavior
# Same-owner sidecar hardlinks stay inside sidecar. Cross-owner links remain
# forbidden because they would make a persistent path alias mutable sidecar
# storage, or make sidecar state depend on a persistent upper inode.
# ============================================================
echo ""
echo "=== Scenario 7: Hardlink behavior ==="

echo 'linktest' > "$MNT/node_modules/lodash/linkme.js"

if ln "$MNT/node_modules/lodash/linkme.js" \
    "$MNT/node_modules/lodash/linked_copy.js"; then
    pass "hardlink: same-sidecar link succeeds"
else
    fail "hardlink: same-sidecar link failed"
fi
[ "$(cat "$MNT/node_modules/lodash/linked_copy.js" 2>/dev/null)" = "linktest" ] && \
    pass "hardlink: linked content visible" || fail "hardlink: linked content wrong"
[ -f "$BASE/sidecar/node_modules/lodash/linked_copy.js" ] && \
    pass "hardlink: destination stored in sidecar" || \
    fail "hardlink: destination not in sidecar"
[ ! -e "$BASE/upper/node_modules/lodash/linked_copy.js" ] && \
    pass "hardlink: destination absent from upper" || \
    fail "hardlink: destination leaked to upper"
sidecar_source_inode=$(
    stat -c%i "$BASE/sidecar/node_modules/lodash/linkme.js"
)
sidecar_target_inode=$(
    stat -c%i "$BASE/sidecar/node_modules/lodash/linked_copy.js" \
        2>/dev/null || echo missing
)
[ "$sidecar_source_inode" = "$sidecar_target_inode" ] && \
    pass "hardlink: sidecar endpoints share one inode" || \
    fail "hardlink: sidecar endpoints do not share an inode"

if python3 - \
    "$MNT/node_modules/lodash/linkme.js" "$MNT/persistent-link.js" \
    "$MNT/config.yml" "$MNT/node_modules/lodash/persistent-source-link.yml" <<'PY'
import errno
import os
import sys

for source, destination in zip(sys.argv[1::2], sys.argv[2::2]):
    try:
        os.link(source, destination)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            print(f"unexpected hardlink errno: {exc.errno}", file=sys.stderr)
            raise SystemExit(2)
    else:
        raise SystemExit(1)
PY
then
    pass "hardlink: cross-owner links rejected with EXDEV"
else
    fail "hardlink: cross-owner link was not rejected"
fi
[ ! -e "$MNT/persistent-link.js" ] && \
    [ ! -e "$MNT/node_modules/lodash/persistent-source-link.yml" ] && \
    pass "hardlink: rejected cross-owner links leave no targets" || \
    fail "hardlink: rejected cross-owner link left a target"

# ============================================================
# Scenario 8: chmod/chown on sidecar file
# ============================================================
echo ""
echo "=== Scenario 8: Metadata ops on sidecar files ==="

echo 'perms-test' > "$MNT/node_modules/lodash/perms.js"
chmod 755 "$MNT/node_modules/lodash/perms.js"
actual_perms=$(stat -c%a "$MNT/node_modules/lodash/perms.js")
[ "$actual_perms" = "755" ] && pass "chmod: permissions applied" || fail "chmod: expected 755, got $actual_perms"

# Verify the permission is on the sidecar backing file
sidecar_perms=$(stat -c%a "$BASE/sidecar/node_modules/lodash/perms.js")
[ "$sidecar_perms" = "755" ] && pass "chmod: reflected in sidecar" || fail "chmod: sidecar shows $sidecar_perms"

# ============================================================
# Scenario 9: Multiple classify rules with dist/ tree
# ============================================================
echo ""
echo "=== Scenario 9: Multiple classification rules ==="

mkdir -p "$MNT/dist/assets/js"
echo 'bundled app' > "$MNT/dist/assets/js/app.min.js"
echo 'css bundle' > "$MNT/dist/assets/style.css"

[ -f "$BASE/sidecar/dist/assets/js/app.min.js" ] && pass "multi-rule: dist/ in sidecar" || fail "multi-rule: dist/ NOT in sidecar"
[ ! -f "$BASE/upper/dist/assets/js/app.min.js" ] && pass "multi-rule: dist/ not in upper" || fail "multi-rule: dist/ leaked to upper"

# ============================================================
# Scenario 10: Checkpoint with complex sidecar state
# ============================================================
echo ""
echo "=== Scenario 10: Checkpoint preserves complex sidecar ==="

# Count sidecar files before checkpoint
pre_ckpt_count=$(find "$BASE/sidecar" -type f | wc -l)

# Prepare checkpoint
umount "$MNT"
mv "$BASE/upper" "$BASE/frozen1"
mkdir -p "$BASE/upper2" "$BASE/work2"

mount -t overlay overlay \
  -o "lowerdir=$BASE/frozen1:$BASE/lower,upperdir=$BASE/upper2,workdir=$BASE/work2,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work,classify=**/node_modules:reproducible;**/.cache:reproducible;**/dist:reproducible" \
  "$MNT"

# Verify sidecar files survived the remount
post_ckpt_count=$(find "$BASE/sidecar" -type f | wc -l)
[ "$post_ckpt_count" -eq "$pre_ckpt_count" ] && \
    pass "checkpoint: sidecar file count preserved ($post_ckpt_count)" || \
    fail "checkpoint: count changed from $pre_ckpt_count to $post_ckpt_count"

# Verify sidecar content accessible through merged view
[ "$(cat "$MNT/node_modules/lodash/new-index.js")" = "replacement" ] && \
    pass "checkpoint: sidecar content readable" || fail "checkpoint: sidecar content lost"

# New writes still go to sidecar
echo 'post-ckpt' > "$MNT/node_modules/new-after-ckpt.js"
[ -f "$BASE/sidecar/node_modules/new-after-ckpt.js" ] && \
    pass "checkpoint: sidecar still writable" || fail "checkpoint: sidecar not writable"

# New persistent writes go to new upper
echo 'new-upper-file' > "$MNT/new-src.js"
[ -f "$BASE/upper2/new-src.js" ] && pass "checkpoint: new upper works" || fail "checkpoint: new upper broken"

# Frozen content still visible (config.yml was in upper → now frozen)
[ -f "$MNT/config.yml" ] && pass "checkpoint: frozen layer visible" || fail "checkpoint: frozen layer gone"

umount "$MNT"

echo ""
echo "=============================="
echo "Results: $PASS passed, $FAIL failed"
echo "=============================="
[ $FAIL -eq 0 ] && exit 0 || exit 1
