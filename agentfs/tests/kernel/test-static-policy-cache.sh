#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Regression test for static policy reconstruction on uncached lower paths.
set -u

PASS=0
FAIL=0
BASE=$(mktemp -d /tmp/agentfs-static-policy-cache.XXXXXX)
MNT="$BASE/mnt"

cleanup()
{
	umount "$MNT" 2>/dev/null || true
	rm -rf "$BASE"
}
trap cleanup EXIT

pass()
{
	echo "PASS: $1"
	PASS=$((PASS + 1))
}

fail()
{
	echo "FAIL: $1"
	FAIL=$((FAIL + 1))
}

run_case()
{
	local label="$1"
	local rule="$2"
	local lower_dir="$3"
	local target="$4"
	local opts

	umount "$MNT" 2>/dev/null || true
	rm -rf "$BASE/lower" "$BASE/upper" "$BASE/work" \
		"$BASE/sidecar" "$BASE/sidecar_work" "$MNT"
	mkdir -p "$BASE/lower" "$BASE/upper" "$BASE/work" \
		"$BASE/sidecar" "$BASE/sidecar_work" "$MNT"
	if [ -n "$lower_dir" ]; then
		mkdir -p "$BASE/lower/$lower_dir"
	fi

	opts="lowerdir=$BASE/lower,upperdir=$BASE/upper"
	opts="$opts,workdir=$BASE/work,sidecar=$BASE/sidecar"
	opts="$opts,sidecar_workdir=$BASE/sidecar_work,classify=$rule"
	if ! mount -t overlay agentfs-static-policy -o "$opts" "$MNT"; then
		fail "$label: mount"
		return
	fi

	mkdir -p "$MNT/$(dirname "$target")"
	printf x > "$MNT/$target"
	if [ -f "$BASE/sidecar/$target" ] &&
	   [ ! -e "$BASE/upper/$target" ]; then
		pass "$label"
	else
		fail "$label: expected sidecar ownership"
	fi
	umount "$MNT"
}

# The first three cases force classification to reconstruct an existing lower
# directory's path.  The final case is a control for the cached new-directory
# path and must retain identical ownership.
run_case "globstar matches a root lower directory" \
	'**/node_modules:reproducible' node_modules node_modules/root.js
run_case "globstar matches a nested lower directory" \
	'**/node_modules:reproducible' pkg/node_modules pkg/node_modules/nested.js
run_case "exact rule matches a root lower directory" \
	'node_modules:reproducible' node_modules node_modules/exact.js
run_case "globstar matches a newly created root directory" \
	'**/node_modules:reproducible' '' node_modules/fresh.js

echo "RESULT: $PASS passed, $FAIL failed"
test "$FAIL" -eq 0
