#!/bin/bash
# AgentFS shared dynamic routing/recovery smoke test. Run as root in a patched QEMU guest.
set -euo pipefail

BASE="${AGENTFS_DYNAMIC_TEST_BASE:-/tmp/agentfs-dynamic-policy-$$}"
MNT="$BASE/mnt"
BIND_MNT="$BASE/bind-mnt"
POLICY_BIN="${AGENTFS_POLICY_BIN:-agentfs-policy}"

cleanup() {
	umount "$BIND_MNT" 2>/dev/null || true
	umount "$MNT" 2>/dev/null || true
	rm -rf "$BASE"
}
trap cleanup EXIT

if [ "$(id -u)" -ne 0 ]; then
	echo "must run as root" >&2
	exit 77
fi
command -v "$POLICY_BIN" >/dev/null 2>&1 || {
	echo "policy CLI unavailable: $POLICY_BIN" >&2
	exit 1
}

# Raw stack replacement must not carry policy state into an unrelated stack.
# No application descriptors are held, isolating the stack replacement guard.
switch_stack_case() {
	local mode=$1 fixture="$BASE/switch-$1" options owner=sidecar
	mkdir -p "$fixture"/{lower,upper,work,sidecar,sidecar_work,new-lower,new-upper,new-work} "$MNT"
	printf 'old\n' > "$fixture/lower/old-stack"
	printf 'new\n' > "$fixture/new-lower/new-stack"
	options="lowerdir=$fixture/lower,upperdir=$fixture/upper,workdir=$fixture/work"
	if [ "$mode" = rules ] || [ "$mode" = sidecar ]; then
		options+=",sidecar=$fixture/sidecar,sidecar_workdir=$fixture/sidecar_work"
	fi
	mount -t overlay overlay -o "$options" "$MNT"
	if [ "$mode" = rules ] || [ "$mode" = plain-rules ]; then
		mkdir "$MNT/artifact"
		printf 'retained\n' > "$MNT/artifact/payload"
		if [ "$mode" = plain-rules ]; then
			owner=upper
			"$POLICY_BIN" pin --subtree artifact "$MNT" >/dev/null
		else
			"$POLICY_BIN" add --subtree artifact "$MNT" >/dev/null
		fi
	fi
	"$POLICY_BIN" status "$MNT" | python3 -c '
import json, sys
stats = json.load(sys.stdin)
assert stats["nr_rules"] == (1 if sys.argv[1] in ("rules", "plain-rules") else 0), stats
' "$mode"
	python3 - "$MNT" "$fixture" "$mode" <<'PY'
import errno
import fcntl
import os
import struct
import sys

mount, fixture, mode = sys.argv[1:]
paths = [os.fsencode(f"{fixture}/new-{part}") + b"\0"
         for part in ("upper", "work", "lower")]
header = struct.Struct("=QQIIII")
request = bytearray(header.pack(0, 0, *(len(p) for p in paths),
                                sum(map(len, paths))) + b"".join(paths))
# _IOWR(0xf5, 1, struct ovl_ioc_switch_stack), from linux/overlayfs.h.
command = (3 << 30) | (header.size << 16) | (0xf5 << 8) | 1
fd = os.open(mount, os.O_RDONLY | os.O_DIRECTORY)
try:
    try:
        fcntl.ioctl(fd, command, request)
    except OSError as exc:
        assert mode != "plain" and exc.errno == errno.EBUSY, (mode, exc)
    else:
        assert mode == "plain", f"switch-stack accepted {mode} mount"
        assert header.unpack_from(request)[1] > 0, "generation did not advance"
finally:
    os.close(fd)
PY
	if [ "$mode" = plain ]; then
		test "$(cat "$MNT/new-stack")" = new
		test ! -e "$MNT/old-stack"
		printf 'writable\n' > "$MNT/after-switch"
		test "$(cat "$fixture/new-upper/after-switch")" = writable
	else
		test "$(cat "$MNT/old-stack")" = old
		test ! -e "$MNT/new-stack"
		if [ "$mode" = rules ] || [ "$mode" = plain-rules ]; then
			test "$(cat "$MNT/artifact/payload")" = retained
			"$POLICY_BIN" query --subtree artifact "$MNT" | python3 -c '
import json, sys
rule = json.load(sys.stdin)
assert rule["physical_owner"] == rule["desired_owner"] == sys.argv[1], rule
assert rule["state"] == (2 if sys.argv[1] == "upper" else 1), rule
' "$owner"
		fi
	fi
	umount "$MNT"
	echo "switch-stack $mode: PASS"
}

switch_stack_case plain
switch_stack_case plain-rules
switch_stack_case rules
switch_stack_case sidecar

mkdir -p "$BASE/lower" "$BASE/upper" "$BASE/work" "$BASE/sidecar" \
	"$BASE/sidecar_work" "$MNT" "$BIND_MNT"
mkdir -p "$BASE/lower/mixed"
printf '%s\n' lower > "$BASE/lower/mixed/input.txt"
mount -t overlay overlay \
	-o "lowerdir+=${BASE}/lower,upperdir=${BASE}/upper,workdir=${BASE}/work,sidecar=${BASE}/sidecar,sidecar_workdir=${BASE}/sidecar_work" \
	"$MNT"
mount --bind "$MNT" "$BIND_MNT"

SESSION_ONE=$("$POLICY_BIN" status "$MNT" | python3 -c '
import json,sys
status=json.load(sys.stdin)
assert status["session_id"] > 0
print(status["session_id"])
')
# Privileged storage-control fixtures intentionally do not enable automatic
# provenance admission. Actual writer/scope evidence is tested separately by
# test-dynamic-evidence-foundation.sh with a native executable identity.
mkdir -p "$MNT/build"
printf '%s\n' object > "$MNT/build/app.o"
BUILD_SEQ=0
BUILD_ROOT=0
ADD_JSON=$("$POLICY_BIN" batch --expected-epoch 0 \
	--entry add --subtree build "$BUILD_SEQ" "$BUILD_ROOT" a1 \
	--mount "$MNT")
EPOCH_ONE=$(echo "$ADD_JSON" | python3 -c '
import json,sys
result=json.load(sys.stdin)
assert result["migrated"] == 1 and result["rejected"] == 0
assert result["results"][0]["result"] == 1
print(result["policy_epoch"])
')
test ! -e "$BASE/upper/build/app.o"
test -e "$BASE/sidecar/build/app.o"
test "$("$POLICY_BIN" query --subtree build "$MNT" | tr -d '\n' | sed -n 's/.*"state":\([0-9][0-9]*\).*/\1/p')" = 1

# Completed request replay preserves payload identity across policy epochs.
mkdir -p "$MNT/cache"
printf '%s\n' cached > "$MNT/cache/index"
CACHE_SEQ=0
CACHE_ROOT=0
CACHE_JSON=$("$POLICY_BIN" batch --expected-epoch "$EPOCH_ONE" \
	--entry add --subtree cache "$CACHE_SEQ" "$CACHE_ROOT" b2 \
	--mount "$MNT")
EPOCH_TWO=$(echo "$CACHE_JSON" | python3 -c '
import json,sys
result=json.load(sys.stdin)
assert result["results"][0]["result"] == 1
print(result["policy_epoch"])
')

# Hardlinks may stay inside one admitted subtree because whole-root migration
# preserves the inode relationship. They must not connect two independently
# pinnable sidecar roots, even though both currently use the sidecar layer.
printf '%s\n' linked > "$MNT/build/link-source"
ln "$MNT/build/link-source" "$MNT/build/link-destination"
test "$(stat -c%i "$BASE/sidecar/build/link-source")" = \
	"$(stat -c%i "$BASE/sidecar/build/link-destination")"
if ln "$MNT/build/link-source" "$MNT/cache/cross-root-link" \
	2>/dev/null; then
	echo "hardlink between independently pinnable sidecar roots succeeded" >&2
	exit 1
fi
test ! -e "$MNT/cache/cross-root-link"

REPLAY_JSON=$("$POLICY_BIN" batch --expected-epoch "$EPOCH_ONE" \
	--entry add --subtree build "$BUILD_SEQ" "$BUILD_ROOT" a1 \
	--mount "$MNT")
echo "$REPLAY_JSON" | python3 -c '
import json,sys
result=json.load(sys.stdin)
assert result["migrated"] == 0 and result["rejected"] == 0
assert result["results"][0]["result"] == 1
' >/dev/null
if "$POLICY_BIN" batch --expected-epoch "$EPOCH_TWO" \
	--entry add --subtree cache "$CACHE_SEQ" "$CACHE_ROOT" a1 \
	--mount "$MNT" >/dev/null 2>&1; then
	echo "request ID reuse with a different payload was accepted" >&2
	exit 1
fi

# Future bytes follow installed routes and whole-root PIN preserves them.
printf '%s\n' generated > "$MNT/build/future.o"
test -e "$BASE/sidecar/build/future.o"
printf '%s\n' edited > "$MNT/build/foreign.o"

# Explicit whole-root PIN preserves all current bytes and hardlink identity.
# Child PIN behavior is covered separately by the root/delta regressions.
PIN_JSON=$("$POLICY_BIN" batch --expected-epoch "$EPOCH_TWO" \
	--entry pin --subtree build 0 0 c3 --mount "$MNT")
EPOCH_THREE=$(echo "$PIN_JSON" | python3 -c '
import json,sys
result=json.load(sys.stdin)
assert result["results"][0]["result"] == 1
print(result["policy_epoch"])
')
PIN_REPLAY_JSON=$("$POLICY_BIN" batch --expected-epoch "$EPOCH_TWO" \
	--entry pin --subtree build 0 0 c3 --mount "$MNT")
echo "$PIN_REPLAY_JSON" | python3 -c '
import json,sys
result=json.load(sys.stdin)
assert result["migrated"] == 0 and result["rejected"] == 0
assert result["results"][0]["result"] == 1
' >/dev/null
test "$EPOCH_THREE" -gt "$EPOCH_TWO"
test -e "$BASE/upper/build/app.o"
test -e "$BASE/upper/build/future.o"
test -e "$BASE/upper/build/foreign.o"
test "$(stat -c%i "$BASE/upper/build/link-source")" = \
	"$(stat -c%i "$BASE/upper/build/link-destination")"
test ! -e "$BASE/sidecar/build/app.o"
test "$("$POLICY_BIN" query --subtree build "$MNT" | tr -d '\n' | sed -n 's/.*"state":\([0-9][0-9]*\).*/\1/p')" = 2

# Historical lower data remains immutable under a newly admitted delta root.
"$POLICY_BIN" add --subtree mixed "$MNT" >/dev/null
test "$(cat "$MNT/mixed/input.txt")" = lower
test "$(cat "$BASE/lower/mixed/input.txt")" = lower

# Drop both mount references before reconstructing cold-start state.
umount "$BIND_MNT"
umount "$MNT"

# Recovery must inspect only the manifest roots and reject ambiguous physical
# ownership without publishing a partial routing table.  Seed these backing
# conflicts while the overlay is unmounted so the recovery path sees the
# exact cold-start state left by a crash/remount.
mkdir -p "$BASE/upper/conflict-root" "$BASE/sidecar/conflict-root"
printf '%s\n' upper > "$BASE/upper/conflict-root/upper.txt"
printf '%s\n' sidecar > "$BASE/sidecar/conflict-root/sidecar.txt"
mkdir -p "$BASE/upper/wrong-owner"
printf '%s\n' upper > "$BASE/upper/wrong-owner/payload"

# A remount starts a distinct policy namespace.  Delayed work from the old
# controller session must not be able to prepare a policy update against the
# new in-memory routing table, even when its epoch happens to match.
REMOUNT_OPTIONS="lowerdir+=${BASE}/lower,upperdir=${BASE}/upper"
REMOUNT_OPTIONS+=",workdir=${BASE}/work,sidecar=${BASE}/sidecar"
REMOUNT_OPTIONS+=",sidecar_workdir=${BASE}/sidecar_work"
mount -t overlay none \
	-o "$REMOUNT_OPTIONS" \
	"$MNT"
SESSION_TWO=$("$POLICY_BIN" status "$MNT" | python3 -c '
import json,sys
status=json.load(sys.stdin)
assert status["session_id"] > 0
assert status["policy_epoch"] == 0
assert status["nr_rules"] == 0
print(status["session_id"])
')
test "$SESSION_ONE" != "$SESSION_TWO"

expect_stale_session() {
	local label=$1
	local output

	shift
	if output=$("$@" 2>&1); then
		echo "stale session was accepted by $label" >&2
		exit 1
	fi
	if ! grep -q "Stale file handle" <<<"$output"; then
		echo "$label failed for the wrong reason: $output" >&2
		exit 1
	fi
}

# Every session-bound entry point must reject delayed work from the old mount,
# not merely policy prepare.  Check the reported errno as well as failure so a
# malformed command or absent root cannot accidentally satisfy this test.
expect_stale_session query \
	"$POLICY_BIN" query --subtree stale-session \
	--session "$SESSION_ONE" "$MNT"
expect_stale_session policy-prepare \
	"$POLICY_BIN" batch --session "$SESSION_ONE" --expected-epoch 0 \
	--entry add --subtree stale-session 0 0 deadbeef --mount "$MNT"

# A sidecar object remains physically present across remount, but the new
# mount starts with no dynamic rules.  Recovery must publish routing before a
# future child write is allowed to select an owner.
COLD_QUERY=$("$POLICY_BIN" query --subtree cache \
	--session "$SESSION_TWO" "$MNT")
echo "$COLD_QUERY" | python3 -c \
	'import json,sys
d=json.load(sys.stdin)
assert d["state"] == 0 and d["desired_owner"] == "upper"
assert d["physical_owner"] == "none"' >/dev/null

cat >"$BASE/conflict-manifest.json" <<EOF
{
  "complete": true,
  "session_id": $SESSION_ONE,
  "epoch": $EPOCH_THREE,
  "committed_routes": [
    {"operation":"add", "owner":"sidecar", "path":"cache",
     "request_id":"00000000000000b2", "scope":"subtree"},
    {"operation":"add", "owner":"sidecar", "path":"conflict-root",
     "request_id":"00000000000000d4", "scope":"subtree"}
  ],
  "unresolved_intents": []
}
EOF
if "$POLICY_BIN" recover --manifest "$BASE/conflict-manifest.json" \
	--session "$SESSION_TWO" --mount "$MNT" >/dev/null 2>&1; then
	echo "double-presence recovery unexpectedly succeeded" >&2
	exit 1
fi
"$POLICY_BIN" status "$MNT" | python3 -c \
	'import json,sys
d=json.load(sys.stdin)
assert d["nr_rules"] == 0 and d["recovery_required"] == 1' \
	>/dev/null

cat >"$BASE/wrong-owner-manifest.json" <<EOF
{
  "complete": true,
  "session_id": $SESSION_ONE,
  "epoch": $EPOCH_THREE,
  "committed_routes": [
    {"operation":"add", "owner":"sidecar", "path":"cache",
     "request_id":"00000000000000b2", "scope":"subtree"},
    {"operation":"add", "owner":"sidecar", "path":"wrong-owner",
     "request_id":"00000000000000e5", "scope":"subtree"}
  ],
  "unresolved_intents": []
}
EOF
if "$POLICY_BIN" recover --manifest "$BASE/wrong-owner-manifest.json" \
	--session "$SESSION_TWO" --mount "$MNT" >/dev/null 2>&1; then
	echo "owner-mismatch recovery unexpectedly succeeded" >&2
	exit 1
fi
"$POLICY_BIN" status "$MNT" | python3 -c \
	'import json,sys
d=json.load(sys.stdin)
assert d["nr_rules"] == 0 and d["recovery_required"] == 1' \
	>/dev/null

cat >"$BASE/cache-manifest.json" <<EOF
{
  "complete": true,
  "session_id": $SESSION_ONE,
  "epoch": $EPOCH_THREE,
  "committed_routes": [
    {"operation":"pin", "owner":"upper", "path":"build",
     "request_id":"00000000000000c3", "scope":"subtree"},
    {"operation":"add", "owner":"sidecar", "path":"cache",
     "request_id":"00000000000000b2", "scope":"subtree"}
  ],
  "unresolved_intents": []
}
EOF
expect_stale_session policy-recover \
	"$POLICY_BIN" recover --manifest "$BASE/cache-manifest.json" \
	--session "$SESSION_ONE" --mount "$MNT"
RECOVER_JSON=$("$POLICY_BIN" recover --manifest "$BASE/cache-manifest.json" \
	--session "$SESSION_TWO" --mount "$MNT")
RECOVER_EPOCH=$(echo "$RECOVER_JSON" | python3 -c '
import json,sys
result=json.load(sys.stdin)
assert result["session_id"] == int(sys.argv[1])
assert result["nr_rules"] == 2
assert result["results"] == [
 {"path":"build","result":"installed","physical_owner":"upper"},
 {"path":"cache","result":"installed","physical_owner":"sidecar"},
]
print(result["policy_epoch"])
' "$SESSION_TWO")
test "$RECOVER_EPOCH" -gt "$EPOCH_THREE"
REPLAY_RECOVERY=$("$POLICY_BIN" recover --manifest "$BASE/cache-manifest.json" \
	--session "$SESSION_TWO" --mount "$MNT")
echo "$REPLAY_RECOVERY" | python3 -c \
	'import json,sys
d=json.load(sys.stdin)
assert d["policy_epoch"] == int(sys.argv[1]) and d["nr_rules"] == 2' \
	"$RECOVER_EPOCH" >/dev/null
RECOVERED_QUERY=$("$POLICY_BIN" query --subtree cache \
	--session "$SESSION_TWO" "$MNT")
echo "$RECOVERED_QUERY" | python3 -c \
	'import json,sys
d=json.load(sys.stdin)
assert d["state"] == 1 and d["desired_owner"] == "sidecar"
assert d["physical_owner"] == "sidecar"' >/dev/null
printf '%s\n' recovered-child > "$MNT/cache/after-remount.o"
test -e "$BASE/sidecar/cache/after-remount.o"
test ! -e "$BASE/upper/cache/after-remount.o"
"$POLICY_BIN" query --subtree build --session "$SESSION_TWO" "$MNT" | \
	python3 -c \
	'import json,sys
d=json.load(sys.stdin)
assert d["state"] == 2 and d["desired_owner"] == "upper"
assert d["physical_owner"] == "upper"' >/dev/null

# The shared transaction ABI must remain usable in the recovered session.
mkdir -p "$MNT/session-root"
printf '%s\n' session-object > "$MNT/session-root/app.o"
SESSION_SEQ=0
SESSION_ROOT=0
SESSION_ADD=$("$POLICY_BIN" batch --session "$SESSION_TWO" \
	--expected-epoch "$RECOVER_EPOCH" --entry add --subtree session-root \
	"$SESSION_SEQ" "$SESSION_ROOT" feedface --mount "$MNT")
echo "$SESSION_ADD" | python3 -c \
	'import json,sys
d=json.load(sys.stdin)
assert d["session_id"] == int(sys.argv[1])
assert d["policy_epoch"] == int(sys.argv[2]) + 1
assert d["migrated"] == 1 and d["rejected"] == 0' \
	"$SESSION_TWO" "$RECOVER_EPOCH" >/dev/null
SESSION_QUERY=$("$POLICY_BIN" query --subtree session-root \
	--session "$SESSION_TWO" "$MNT")
echo "$SESSION_QUERY" | python3 -c \
	'import json,sys
d=json.load(sys.stdin)
assert d["session_id"] == int(sys.argv[1])
assert d["state"] == 1 and d["physical_owner"] == "sidecar"' \
	"$SESSION_TWO" >/dev/null
"$POLICY_BIN" status "$MNT" | python3 -c \
	'import json,sys
d=json.load(sys.stdin)
assert d["session_id"] == int(sys.argv[1])
assert d["policy_epoch"] == int(sys.argv[2]) + 1 and d["nr_rules"] == 3' \
	"$SESSION_TWO" "$RECOVER_EPOCH" >/dev/null
LAST_EPOCH=$("$POLICY_BIN" status "$MNT" | python3 -c \
	'import json,sys; print(json.load(sys.stdin)["policy_epoch"])')
umount "$MNT"

# Reconcile both sides of an outcome-journal gap.  A source-only unresolved
# ADD retains default upper routing; a destination-only ADD installs the
# intended sidecar rule.  An unresolved required pin with neither copy blocks
# publication until the controller submits a reconciled manifest.
mkdir -p "$BASE/upper/unresolved-source" "$BASE/sidecar/unresolved-dest"
printf '%s\n' source > "$BASE/upper/unresolved-source/payload"
printf '%s\n' destination > "$BASE/sidecar/unresolved-dest/payload"
mount -t overlay none -o "$REMOUNT_OPTIONS" "$MNT"
SESSION_THREE=$("$POLICY_BIN" status "$MNT" | python3 -c \
	'import json,sys
d=json.load(sys.stdin)
assert d["nr_rules"] == 0
print(d["session_id"])')

cat >"$BASE/missing-pin-manifest.json" <<EOF
{
  "complete": false,
  "session_id": $SESSION_TWO,
  "epoch": $LAST_EPOCH,
  "committed_routes": [],
  "unresolved_intents": [
    {"operation":"pin", "scope":"subtree", "path":"missing-pin",
     "request_id":"00000000000000f6", "expected_summary_seq":0,
     "expected_root_id":0}
  ]
}
EOF
if "$POLICY_BIN" recover --manifest "$BASE/missing-pin-manifest.json" \
	--session "$SESSION_THREE" --mount "$MNT" >/dev/null 2>&1; then
	echo "an absent unresolved pin unexpectedly recovered" >&2
	exit 1
fi
"$POLICY_BIN" status "$MNT" | python3 -c \
	'import json,sys
d=json.load(sys.stdin)
assert d["nr_rules"] == 0 and d["recovery_required"] == 1' \
	>/dev/null

cat >"$BASE/unresolved-add-manifest.json" <<EOF
{
  "complete": false,
  "session_id": $SESSION_TWO,
  "epoch": $LAST_EPOCH,
  "committed_routes": [],
  "unresolved_intents": [
    {"operation":"add", "scope":"subtree", "path":"unresolved-dest",
     "request_id":"0000000000000017", "expected_summary_seq":0,
     "expected_root_id":0},
    {"operation":"add", "scope":"subtree", "path":"unresolved-source",
     "request_id":"0000000000000018", "expected_summary_seq":0,
     "expected_root_id":0}
  ]
}
EOF
UNRESOLVED_JSON=$("$POLICY_BIN" recover \
	--manifest "$BASE/unresolved-add-manifest.json" \
	--session "$SESSION_THREE" --mount "$MNT")
echo "$UNRESOLVED_JSON" | python3 -c \
	'import json,sys
d=json.load(sys.stdin)
assert d["session_id"] == int(sys.argv[1]) and d["nr_rules"] == 1
assert d["results"] == [
 {"path":"unresolved-dest","result":"destination_present","physical_owner":"sidecar"},
 {"path":"unresolved-source","result":"source_present","physical_owner":"upper"},
]' "$SESSION_THREE" >/dev/null
"$POLICY_BIN" query --subtree unresolved-dest \
	--session "$SESSION_THREE" "$MNT" | python3 -c \
	'import json,sys
d=json.load(sys.stdin)
assert d["state"] == 1 and d["physical_owner"] == "sidecar"' \
	>/dev/null
"$POLICY_BIN" query --subtree unresolved-source \
	--session "$SESSION_THREE" "$MNT" | python3 -c \
	'import json,sys
d=json.load(sys.stdin)
assert d["state"] == 0 and d["physical_owner"] == "upper"' \
	>/dev/null
printf '%s\n' future > "$MNT/unresolved-dest/future.o"
test -e "$BASE/sidecar/unresolved-dest/future.o"
test ! -e "$BASE/upper/unresolved-dest/future.o"
umount "$MNT"

# Exercise every durability boundary for both demotion and promotion.  The
# one-shot kernel fault makes POLICY_COMMIT lose its outcome at the named
# boundary; after remount, cold recovery must find exactly one backing owner
# and reconstruct the matching route without a workspace scan.
FAULT_PARAM=/sys/module/overlay/parameters/agentfs_policy_fault_after
if [ ! -w "$FAULT_PARAM" ]; then
	echo "dynamic policy fault injection is unavailable" >&2
	exit 1
fi

run_durability_fault_case() {
	local operation=$1
	local point_name=$2
	local point_value=$3
	local expected_owner prior_epoch old_session new_session recovery
	local fault_base="$BASE/fault-${operation}-${point_name}"
	local fault_mnt="$fault_base/mnt"
	local fault_options

	mkdir -p "$fault_base/lower" "$fault_base/upper" "$fault_base/work" \
		"$fault_base/sidecar" "$fault_base/sidecar_work" "$fault_mnt"
	fault_options="lowerdir+=${fault_base}/lower"
	fault_options+=",upperdir=${fault_base}/upper,workdir=${fault_base}/work"
	fault_options+=",sidecar=${fault_base}/sidecar"
	fault_options+=",sidecar_workdir=${fault_base}/sidecar_work"
	mount -t overlay none -o "$fault_options" "$fault_mnt"
	old_session=$("$POLICY_BIN" status "$fault_mnt" | python3 -c \
		'import json,sys; print(json.load(sys.stdin)["session_id"])')
	mkdir -p "$fault_mnt/artifact"
	printf '%s\n' "$operation-$point_name" > "$fault_mnt/artifact/payload"
	prior_epoch=0
	if [ "$operation" = pin ]; then
		prior_epoch=$("$POLICY_BIN" batch --session "$old_session" \
			--expected-epoch 0 --entry add --subtree artifact 0 0 \
			"10${point_value}" --mount "$fault_mnt" | python3 -c \
			'import json,sys; print(json.load(sys.stdin)["policy_epoch"])')
	fi
	# Match the checkpoint hook's pre-policy data flush.  The kernel barriers
	# under test are responsible for the migration inode and rename parents.
	sync
	echo "$point_value" > "$FAULT_PARAM"
	if "$POLICY_BIN" batch --session "$old_session" \
		--expected-epoch "$prior_epoch" --entry "$operation" \
		--subtree artifact 0 0 "20${point_value}" \
		--mount "$fault_mnt" >/dev/null 2>&1; then
		echo "$operation unexpectedly crossed $point_name fault" >&2
		exit 1
	fi
	if [ "$point_value" -gt 1 ]; then
		"$POLICY_BIN" status "$fault_mnt" | python3 -c \
			'import json,sys; assert json.load(sys.stdin)["recovery_required"] == 1'
	fi
	umount "$fault_mnt"

	if [ "$point_value" -eq 1 ]; then
		[ "$operation" = add ] && expected_owner=upper || expected_owner=sidecar
	else
		[ "$operation" = add ] && expected_owner=sidecar || expected_owner=upper
	fi
	if [ "$expected_owner" = upper ]; then
		test -e "$fault_base/upper/artifact/payload"
		test ! -e "$fault_base/sidecar/artifact"
	else
		test -e "$fault_base/sidecar/artifact/payload"
		test ! -e "$fault_base/upper/artifact"
	fi

	mount -t overlay none -o "$fault_options" "$fault_mnt"
	new_session=$("$POLICY_BIN" status "$fault_mnt" | python3 -c \
		'import json,sys; print(json.load(sys.stdin)["session_id"])')
	if [ "$operation" = pin ]; then
		cat >"$fault_base/manifest.json" <<EOF
{"complete":false,"session_id":$old_session,"epoch":$prior_epoch,
 "committed_routes":[{"operation":"add","owner":"sidecar",
 "path":"artifact","request_id":"000000000000010${point_value}","scope":"subtree"}],
 "unresolved_intents":[{"operation":"pin","scope":"subtree",
 "path":"artifact","request_id":"000000000000020${point_value}",
 "expected_summary_seq":0,"expected_root_id":0}]}
EOF
	else
		cat >"$fault_base/manifest.json" <<EOF
{"complete":false,"session_id":$old_session,"epoch":$prior_epoch,
 "committed_routes":[],
 "unresolved_intents":[{"operation":"add","scope":"subtree",
 "path":"artifact","request_id":"000000000000020${point_value}",
 "expected_summary_seq":0,"expected_root_id":0}]}
EOF
	fi
	recovery=$("$POLICY_BIN" recover --manifest "$fault_base/manifest.json" \
		--session "$new_session" --mount "$fault_mnt")
	echo "$recovery" | python3 -c \
		'import json,sys
d=json.load(sys.stdin)
assert len(d["results"]) == 1
assert d["results"][0]["physical_owner"] == sys.argv[1]
assert d["results"][0]["result"] == sys.argv[2]' \
		"$expected_owner" \
		"$([ "$point_value" -eq 1 ] && echo source_present || echo destination_present)"
	"$POLICY_BIN" query --subtree artifact --session "$new_session" \
		"$fault_mnt" | python3 -c \
		'import json,sys
d=json.load(sys.stdin)
assert d["physical_owner"] == sys.argv[1]
assert d["desired_owner"] == sys.argv[1]' "$expected_owner"
	test "$(cat "$fault_mnt/artifact/payload")" = "$operation-$point_name"
	umount "$fault_mnt"
}

for operation in add pin; do
	run_durability_fault_case "$operation" after-source-sync 1
	run_durability_fault_case "$operation" after-rename 2
	run_durability_fault_case "$operation" after-destination-sync 3
done

# A commit's exact-file migrations become durable together (kernel patch
# 0008): every source is made durable first, then the renames run, then one
# fsync per distinct parent directory. A lost outcome in the middle of the
# renames (point 2) or after all of them and before the parent syncs
# (point 4) leaves each path with exactly one backing owner, partly moved for
# point 2; cold recovery rebuilds every route from where the file is. Point 4
# does not exist before 0008: there the commit crosses it and this case fails.
BATCH_FILES="out/a.o out/b.o bin/c"
batch_entries() {
	local operation=$1 prefix=$2 index=1 name
	for name in $BATCH_FILES; do
		printf -- '--entry %s --file %s 0 0 %s%s ' "$operation" "$name" "$prefix" "$index"
		index=$((index + 1))
	done
}

run_batch_fault_case() {
	local operation=$1
	local point_name=$2
	local point_value=$3
	local prior_epoch old_session new_session recovery name index source dest
	local fault_base="$BASE/batch-${operation}-${point_name}"
	local fault_mnt="$fault_base/mnt"
	local fault_options

	mkdir -p "$fault_base/lower" "$fault_base/upper" "$fault_base/work" \
		"$fault_base/sidecar" "$fault_base/sidecar_work" "$fault_mnt"
	fault_options="lowerdir+=${fault_base}/lower"
	fault_options+=",upperdir=${fault_base}/upper,workdir=${fault_base}/work"
	fault_options+=",sidecar=${fault_base}/sidecar"
	fault_options+=",sidecar_workdir=${fault_base}/sidecar_work"
	mount -t overlay none -o "$fault_options" "$fault_mnt"
	old_session=$("$POLICY_BIN" status "$fault_mnt" | python3 -c \
		'import json,sys; print(json.load(sys.stdin)["session_id"])')
	mkdir -p "$fault_mnt/out" "$fault_mnt/bin"
	for name in $BATCH_FILES; do
		printf '%s\n' "$operation-$point_name-$name" > "$fault_mnt/$name"
	done
	prior_epoch=0
	if [ "$operation" = pin ]; then
		# shellcheck disable=SC2046
		prior_epoch=$("$POLICY_BIN" batch --session "$old_session" \
			--expected-epoch 0 $(batch_entries add "4${point_value}") \
			--mount "$fault_mnt" | python3 -c \
			'import json,sys; print(json.load(sys.stdin)["policy_epoch"])')
	fi
	sync
	echo "$point_value" > "$FAULT_PARAM"
	# shellcheck disable=SC2046
	if "$POLICY_BIN" batch --session "$old_session" \
		--expected-epoch "$prior_epoch" \
		$(batch_entries "$operation" "5${point_value}") \
		--mount "$fault_mnt" >/dev/null 2>&1; then
		echo "$operation batch unexpectedly crossed $point_name fault" >&2
		echo 0 > "$FAULT_PARAM"
		exit 1
	fi
	"$POLICY_BIN" status "$fault_mnt" | python3 -c \
		'import json,sys; assert json.load(sys.stdin)["recovery_required"] == 1'
	umount "$fault_mnt"

	[ "$operation" = add ] && source=upper dest=sidecar || source=sidecar dest=upper
	index=1
	for name in $BATCH_FILES; do
		# Point 2 stops after the first rename; point 4 after all of them.
		if [ "$point_value" -eq 4 ] || [ "$index" -eq 1 ]; then
			test -e "$fault_base/$dest/$name"
			test ! -e "$fault_base/$source/$name"
		else
			test -e "$fault_base/$source/$name"
			test ! -e "$fault_base/$dest/$name"
		fi
		index=$((index + 1))
	done

	mount -t overlay none -o "$fault_options" "$fault_mnt"
	new_session=$("$POLICY_BIN" status "$fault_mnt" | python3 -c \
		'import json,sys; print(json.load(sys.stdin)["session_id"])')
	python3 - "$fault_base/manifest.json" "$operation" "$point_value" \
		"$old_session" "$prior_epoch" $BATCH_FILES <<'PY'
import json, sys
out, operation, point, session, epoch, *names = sys.argv[1:]
routes, intents = [], []
for index, name in enumerate(names, 1):
    if operation == 'pin':
        routes.append(dict(operation='add', owner='sidecar', path=name,
                           request_id='%016d' % int(f'4{point}{index}'), scope='file'))
    intents.append(dict(operation=operation, scope='file', path=name,
                        request_id='%016d' % int(f'5{point}{index}'),
                        expected_summary_seq=0, expected_root_id=0))
json.dump(dict(complete=False, session_id=int(session), epoch=int(epoch),
               committed_routes=routes, unresolved_intents=intents), open(out, 'w'))
PY
	recovery=$("$POLICY_BIN" recover --manifest "$fault_base/manifest.json" \
		--session "$new_session" --mount "$fault_mnt")
	echo "$recovery" | python3 -c \
		'import json,sys
d=json.load(sys.stdin)
point, source, dest, names = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4:]
results = {r["path"]: r for r in d["results"]}
assert sorted(results) == sorted(names), d
for index, name in enumerate(names, 1):
    moved = point == 4 or index == 1
    assert results[name]["physical_owner"] == (dest if moved else source), (name, d)
    assert results[name]["result"] == ("destination_present" if moved else "source_present"), (name, d)' \
		"$point_value" "$source" "$dest" $BATCH_FILES
	index=1
	for name in $BATCH_FILES; do
		expected=$source
		if [ "$point_value" -eq 4 ] || [ "$index" -eq 1 ]; then expected=$dest; fi
		"$POLICY_BIN" query --file "$name" --session "$new_session" \
			"$fault_mnt" | python3 -c \
			'import json,sys
d=json.load(sys.stdin)
assert d["physical_owner"] == sys.argv[1] and d["desired_owner"] == sys.argv[1], d' "$expected"
		test "$(cat "$fault_mnt/$name")" = "$operation-$point_name-$name"
		index=$((index + 1))
	done
	umount "$fault_mnt"
}

for operation in add pin; do
	run_batch_fault_case "$operation" after-first-rename 2
	run_batch_fault_case "$operation" before-batch-sync 4
done

echo "dynamic sidecar policy smoke: PASS"
