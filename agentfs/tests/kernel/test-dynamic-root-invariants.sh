#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Run as root on an ext4-backed patched guest. Each case owns a private mount.
set -euo pipefail

POLICY_BIN=${AGENTFS_POLICY_BIN:-agentfs-policy}
CHECKPOINT_BIN=${AGENTFS_CHECKPOINT_BIN:-agentfs-checkpoint}
TEST_PARENT=${AGENTFS_TEST_TMPDIR:-/mnt/fs}

if [ "$(id -u)" -ne 0 ]; then
	echo 'must run as root' >&2
	exit 77
fi
command -v "$POLICY_BIN" >/dev/null
command -v "$CHECKPOINT_BIN" >/dev/null

cleanup() {
	if mountpoint -q "$MNT"; then
		umount "$MNT" || return
	fi
	rm -rf -- "$BASE"
}

new_layout() {
	local options

	BASE=$(mktemp -d "$TEST_PARENT/agentfs-root-invariants.XXXXXXXX")
	MNT=$BASE/mnt
	trap cleanup EXIT
	mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar-work,mnt}
	options="lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work"
	options+=",sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work"
	mount -t overlay agentfs-root-invariants -o "$options" "$MNT"
}

assert_owner() {
	# Subtree queries select an exact rule; file queries also inherit roots.
	"$POLICY_BIN" query "${4:---subtree}" "$1" "$MNT" | python3 -c '
import json, sys
q = json.load(sys.stdin)
assert q["desired_owner"] == q["physical_owner"] == sys.argv[1], q
assert q["pinned"] == int(sys.argv[2]), q
' "$2" "$3"
}

expect_rejection() {
	if "$@" >"$BASE/rejected.log" 2>&1; then
		echo "unexpected success: $*" >&2
		cat "$BASE/rejected.log" >&2
		exit 1
	fi
	cat "$BASE/rejected.log"
}

suffix_route() {
	local root=$1
	new_layout
	mkdir -p "$MNT/$root" "$MNT/other/$root"
	printf 'owned\n' >"$MNT/$root/user-file"
	"$POLICY_BIN" add --subtree "$root" "$MNT"
	printf 'unrelated\n' >"$MNT/other/$root/generated"
	printf 'owned-next\n' >"$MNT/$root/user-file"
	assert_owner "$root/user-file" sidecar 0 --file
	assert_owner "other/$root/generated" upper 0 --file
	test "$(cat "$MNT/$root/user-file")" = owned-next
	test "$(cat "$MNT/other/$root/generated")" = unrelated
}

parent_add() {
	local child_op=$1 child_scope=$2
	new_layout
	mkdir -p "$MNT/build/keep"
	printf 'keep\n' >"$MNT/build/keep/user-file"
	local child=build/keep
	[ "$child_scope" != --file ] || child=$child/user-file
	"$POLICY_BIN" "$child_op" "$child_scope" "$child" "$MNT"
	"$POLICY_BIN" add --subtree build "$MNT"
	local owner=upper pinned=1
	if [ "$child_op" = add ]; then owner=sidecar; pinned=0; fi
	assert_owner "$child" "$owner" "$pinned" "$child_scope"
	test "$(cat "$BASE/$owner/build/keep/user-file")" = keep
	test "$(cat "$MNT/build/keep/user-file")" = keep
}

child_overlap() {
	local parent_op=$1 child_op=$2
	new_layout
	mkdir -p "$MNT/build/keep"
	printf 'keep\n' >"$MNT/build/keep/user-file"
	"$POLICY_BIN" "$parent_op" --subtree build "$MNT"
	if [ "$parent_op" = add ] && [ "$child_op" = add ]; then
		"$POLICY_BIN" "$child_op" --subtree build/keep "$MNT"
	else
		expect_rejection "$POLICY_BIN" "$child_op" --subtree build/keep "$MNT"
	fi
	local owner=upper pinned=1
	if [ "$parent_op" = add ]; then owner=sidecar; pinned=0; fi
	assert_owner build "$owner" "$pinned"
	test "$(cat "$BASE/$owner/build/keep/user-file")" = keep
	test "$(cat "$MNT/build/keep/user-file")" = keep
}

absent_overlap() {
	local parent_op=$1 child_op=$2
	new_layout
	"$POLICY_BIN" "$parent_op" --subtree build "$MNT"
	if [ "$parent_op" = add ] && [ "$child_op" = add ]; then
		"$POLICY_BIN" "$child_op" --subtree build/keep "$MNT"
	else
		expect_rejection "$POLICY_BIN" "$child_op" --subtree build/keep "$MNT"
	fi
	local owner=upper pinned=1
	if [ "$parent_op" = add ]; then owner=sidecar; pinned=0; fi
	mkdir -p "$MNT/build/keep"
	printf 'future\n' >"$MNT/build/keep/user-file"
	assert_owner build "$owner" "$pinned"
	assert_owner build/keep/user-file "$owner" "$pinned" --file
	test "$(cat "$BASE/$owner/build/keep/user-file")" = future
	test "$(cat "$MNT/build/keep/user-file")" = future
}

nested_pin() {
	local rotate=$1 pin_scope=$2
	new_layout
	mkdir -p "$MNT/project/deep/build/keep"
	chmod 0710 "$MNT/project/deep"
	printf 'keep\n' >"$MNT/project/deep/build/keep/user-file"
	printf 'sibling\n' >"$MNT/project/deep/build/sibling"
	"$POLICY_BIN" add --subtree project/deep/build "$MNT"
	local upper=$BASE/upper pin=project/deep/build
	if [ "$rotate" = yes ]; then
		upper=$BASE/next-upper
		mkdir -p "$upper" "$BASE/next-work"
		"$CHECKPOINT_BIN" "$MNT" "$upper" "$BASE/next-work" "$BASE/upper"
		test ! -e "$upper/project"
	fi
	printf 'edited\n' >"$MNT/project/deep/build/keep/user-file"
	case "$pin_scope" in
		subtree) pin=$pin/keep ;;
		file) pin=$pin/keep/user-file ;;
	esac
	local scope=--subtree
	[ "$pin_scope" != file ] || scope=--file
	"$POLICY_BIN" batch --entry pin "$scope" "$pin" 0 0 abc1 --mount "$MNT"
	"$POLICY_BIN" batch --entry pin "$scope" "$pin" 0 0 abc1 --mount "$MNT" | \
		python3 -c '
import json, sys
result = json.load(sys.stdin)
assert result["migrated"] == result["rejected"] == 0, result
assert result["results"][0]["result"] == 1, result
'
	if [ "$pin_scope" = root ]; then
		assert_owner project/deep/build upper 1
		test "$(cat "$upper/project/deep/build/sibling")" = sibling
		test ! -e "$BASE/sidecar/project/deep/build"
	else
		assert_owner project/deep/build sidecar 0
		assert_owner "$pin" upper 1 "$scope"
		test "$(cat "$BASE/sidecar/project/deep/build/sibling")" = sibling
	fi
	test "$(cat "$upper/project/deep/build/keep/user-file")" = edited
	test "$(cat "$MNT/project/deep/build/keep/user-file")" = edited
	test "$(stat -c %a "$upper/project/deep")" = 710
	printf 'new\n' >"$MNT/project/deep/build/new-file"
	if [ "$pin_scope" = root ]; then
		test "$(cat "$upper/project/deep/build/new-file")" = new
	else
		test "$(cat "$BASE/sidecar/project/deep/build/new-file")" = new
	fi
}

dual_presence_lookup() {
	new_layout
	printf 'sidecar payload\n' > "$MNT/artifact"
	"$POLICY_BIN" add --file artifact "$MNT"
	test "$(cat "$BASE/sidecar/artifact")" = 'sidecar payload'
	test ! -e "$BASE/upper/artifact"

	# Manufacture a conflicting upper directory while retaining the committed
	# sidecar file route. Unlike an ordinary upper file (which stops layer
	# lookup early), this reaches the sidecar double-presence conflict branch.
	mkdir "$BASE/upper/artifact"
	sync
	echo 2 > /proc/sys/vm/drop_caches
	python3 - "$MNT/artifact" <<'PY'
import errno
import os
import sys

for lookup in (os.stat, os.lstat):
    try:
        lookup(sys.argv[1])
    except OSError as exc:
        assert exc.errno == errno.EIO, (lookup.__name__, exc)
    else:
        raise AssertionError(f"{lookup.__name__}: dual-presence lookup succeeded")
PY
	# Failed lookups must release their backing references and leave the
	# original data readable once the injected conflict has been removed.
	rmdir "$BASE/upper/artifact"
	test "$(cat "$MNT/artifact")" = 'sidecar payload'
	assert_owner artifact sidecar 0 --file
}

# Launch cases as separate shells so errexit and cleanup remain effective even
# while the outer runner collects every failure in one regression run.
if [ "${1:-}" = --case ]; then
	shift
	"$@"
	exit
fi

failures=0
cases=(
	'dual_presence_lookup'
	'suffix_route build'
	'suffix_route project/build'
	'parent_add pin --subtree'
	'parent_add pin --file'
	'parent_add add --subtree'
	'child_overlap pin add'
	'child_overlap add add'
	'child_overlap add remove'
	'absent_overlap pin add'
	'absent_overlap add add'
	'absent_overlap add remove'
	'nested_pin no subtree'
	'nested_pin yes root'
	'nested_pin yes subtree'
	'nested_pin yes file'
)
for item in "${cases[@]}"; do
	read -r -a args <<<"$item"
	if bash "$0" --case "${args[@]}"; then
		printf 'PASS: %s\n' "$item"
	else
		printf 'FAIL: %s\n' "$item" >&2
		failures=$((failures + 1))
	fi
done
printf 'dynamic root invariants: %d/%d passed\n' \
	"$((${#cases[@]} - failures))" "${#cases[@]}"
test "$failures" = 0
