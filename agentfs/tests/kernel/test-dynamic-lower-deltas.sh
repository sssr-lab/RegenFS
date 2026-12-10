#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Private ext4 fixtures for historical lower deltas and child PIN exceptions.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
BASE=""
cleanup() {
    [ -n "$BASE" ] || return 0
    if mountpoint -q "$BASE/mnt"; then umount "$BASE/mnt" || return 1; fi
    rm -rf -- "$BASE"
    BASE=""
}
trap cleanup EXIT
setup() {
    BASE=$(mktemp -d /mnt/fs/agentfs-lower-deltas.XXXXXXXX)
    mkdir -p "$BASE"/{lower/build,upper,work,sidecar,sidecar-work,mnt}
    printf 'old-a\n' > "$BASE/lower/build/a"
    printf 'old-b\n' > "$BASE/lower/build/b"
    mount -t overlay agentfs-delta -o \
        "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$BASE/mnt"
    MNT="$BASE/mnt"
    UPPER="$BASE/upper"
    LOWERS="$BASE/lower"
    WORK="$BASE/work"
}
rotate() {
    local next="$1"
    mkdir -p "$BASE/u$next" "$BASE/w$next"
    sync
    echo 3 > /proc/sys/vm/drop_caches
    agentfs-checkpoint "$MNT" "$BASE/u$next" "$BASE/w$next" "$UPPER"
    LOWERS="$UPPER:$LOWERS"
    UPPER="$BASE/u$next"
    WORK="$BASE/w$next"
}

recover_child_routes() {
    local session
    agentfs-policy status "$MNT" | python3 -c '
import json,sys
s=json.load(sys.stdin)
json.dump({"session_id":s["session_id"],"epoch":s["policy_epoch"],
 "committed_routes":[
 {"path":"build","scope":"subtree","operation":"add","owner":"sidecar","request_id":"0000000000000001"},
 {"path":"build/keep","scope":"subtree","operation":"pin","owner":"upper","request_id":"0000000000000002"}],
 "unresolved_intents":[]},open(sys.argv[1],"w"))
' "$BASE/routes.json"
    umount "$MNT"
    mount -t overlay agentfs-delta -o \
        "lowerdir=$LOWERS,upperdir=$UPPER,workdir=$WORK,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$MNT"
    session=$(agentfs-policy status "$MNT" | python3 -c 'import json,sys;print(json.load(sys.stdin)["session_id"])')
    agentfs-policy recover --manifest "$BASE/routes.json" --session "$session" --mount "$MNT"
}
owner() {
    agentfs-policy query --file "$1" "$MNT" | python3 -c '
import json,sys
q=json.load(sys.stdin)
assert q["desired_owner"] == sys.argv[1], q
assert q["pinned"] == int(sys.argv[2]), q
' "$2" "$3"
}

# Each invocation below is one PREPARE and one COMMIT, with the result
# vector kept in request order. ACCEPTED counts include logical no-op rules;
# migrated counts physical moves only.
batch_results() {
    python3 -c '
import json,sys
r=json.load(sys.stdin)
expected=json.loads(sys.argv[1])
assert [(e["operation"], e["path"], e["result"]) for e in r["results"]] == [tuple(e) for e in expected], r
assert len({e["request_id"] for e in r["results"]}) == len(expected), r
assert r["rejected"] == sum(e[2] == 2 for e in expected), r
assert r["migrated"] == int(sys.argv[2]), r
assert r["transaction_id"] > 0 and r["policy_epoch"] > 0, r
' "$1" "$2"
}

for order in pin-first add-first; do
    setup
    # Seed historical child bytes before remounting, never modify a live lower.
    umount "$MNT"
    mkdir -p "$BASE/lower/build/keep"
    printf 'lower-keep\n' > "$BASE/lower/build/keep/old"
    mount -t overlay agentfs-delta -o \
        "lowerdir=$LOWERS,upperdir=$UPPER,workdir=$WORK,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$MNT"
    printf 'keep\n' > "$MNT/build/keep/data"
    printf 'object\n' > "$MNT/build/new"
    if [ "$order" = pin-first ]; then
        agentfs-policy batch --entry pin --subtree build/keep 0 0 b1 \
            --entry add --subtree build 0 0 b2 --mount "$MNT" | \
            batch_results '[["pin","build/keep",1],["add","build",1]]' 1
    else
        agentfs-policy batch --entry add --subtree build 0 0 b2 \
            --entry pin --subtree build/keep 0 0 b1 --mount "$MNT" | \
            batch_results '[["add","build",1],["pin","build/keep",1]]' 1
    fi
    for name in a b new; do owner "build/$name" sidecar 0; done
    for name in old data; do owner "build/keep/$name" upper 1; done
    test "$(cat "$MNT/build/a")" = old-a
    test "$(cat "$MNT/build/keep/old")" = lower-keep
    test "$(cat "$BASE/sidecar/build/new")" = object
    test "$(cat "$UPPER/build/keep/data")" = keep
    printf 'updated-a\n' > "$MNT/build/a"
    printf 'new-sidecar\n' > "$MNT/build/after"
    printf 'updated-keep\n' > "$MNT/build/keep/old"
    printf 'new-keep\n' > "$MNT/build/keep/after"
    test "$(cat "$BASE/sidecar/build/a")" = updated-a
    test "$(cat "$BASE/sidecar/build/after")" = new-sidecar
    test "$(cat "$UPPER/build/keep/old")" = updated-keep
    test "$(cat "$UPPER/build/keep/after")" = new-keep
    rotate 1
    test "$(cat "$BASE/upper/build/keep/data")" = keep
    test "$(cat "$BASE/upper/build/keep/old")" = updated-keep
    test "$(cat "$BASE/upper/build/keep/after")" = new-keep
    test "$(find "$BASE/upper/build" -type f -printf '%P\n' | sort)" = "$(printf 'keep/after\nkeep/data\nkeep/old')"
    test ! -e "$BASE/sidecar/build/keep/data"
    test "$(cat "$MNT/build/a")" = updated-a
    test "$(cat "$MNT/build/keep/old")" = updated-keep
    test "$(cat "$BASE/lower/build/a")" = old-a
    test "$(cat "$BASE/lower/build/keep/old")" = lower-keep
    cleanup
    echo "PASS same-batch child PIN and lower-backed parent ADD ($order)"
done

setup
mkdir -p "$MNT/a/b"
printf 'parent\n' > "$MNT/a/data"
printf 'child\n' > "$MNT/a/b/data"
child_inode=$(stat -c %i "$UPPER/a/b/data")
agentfs-policy batch --entry add --subtree a 0 0 c1 \
    --entry add --subtree a/b 0 0 c2 --mount "$MNT" | \
    batch_results '[["add","a",1],["add","a/b",1]]' 1
owner a/data sidecar 0
owner a/b/data sidecar 0
test "$(stat -c %i "$BASE/sidecar/a/b/data")" = "$child_inode"
test "$(cat "$BASE/sidecar/a/data")" = parent
test "$(cat "$BASE/sidecar/a/b/data")" = child
test ! -e "$UPPER/a/data"
test ! -e "$UPPER/a/b/data"
printf 'nested-write\n' > "$MNT/a/b/after"
rotate 1
test "$(cat "$BASE/sidecar/a/b/after")" = nested-write
test ! -e "$BASE/upper/a/b/after"
cleanup
echo 'PASS same-batch nested ADD moves the subtree only once'

setup
agentfs-policy batch --entry pin --subtree build/future/keep 0 0 d1 \
    --entry add --subtree build 0 0 d2 --mount "$MNT" | \
    batch_results '[["pin","build/future/keep",1],["add","build",1]]' 1
mkdir -p "$MNT/build/future/keep"
printf 'future-pin\n' > "$MNT/build/future/keep/data"
printf 'derived\n' > "$MNT/build/after"
owner build/future/keep/data upper 1
owner build/after sidecar 0
rotate 1
test "$(cat "$BASE/upper/build/future/keep/data")" = future-pin
test "$(cat "$BASE/sidecar/build/after")" = derived
test ! -e "$BASE/upper/build/after"
cleanup
echo 'PASS same-batch never-admitted PIN is a persistent override'

setup
mkdir "$MNT/good"
printf 'good\n' > "$MNT/good/data"
printf 'not-a-directory\n' > "$MNT/bad"
# A stale evidence sequence rejects the complete transaction, including its
# otherwise valid sibling. A route supplies protected reference-free evidence.
agentfs-policy pin --subtree stale-evidence "$MNT" >/dev/null
bad_seq=18446744073709551615
if agentfs-policy batch --entry add --subtree stale-evidence "$bad_seq" 0 e1 \
    --entry add --subtree good 0 0 e2 --mount "$MNT" >"$BASE/stale.json" 2>"$BASE/stale.err"; then
    echo 'accepted a batch with a bad expected summary sequence' >&2
    exit 1
fi
grep -q 'policy batch prepare failed: Resource temporarily unavailable' "$BASE/stale.err"
test ! -s "$BASE/stale.json"
agentfs-policy status "$MNT" | python3 -c 'import json,sys;s=json.load(sys.stdin);assert s["policy_epoch"] == s["nr_rules"] == 1, s'
test "$(cat "$UPPER/good/data")" = good
test ! -e "$BASE/sidecar/good/data"
# A non-directory ancestor fails only its migration; the other root succeeds.
agentfs-policy batch --entry pin --subtree bad/child 0 0 e3 \
    --entry add --subtree good 0 0 e4 --mount "$MNT" | \
    batch_results '[["pin","bad/child",2],["add","good",1]]' 1
owner good/data sidecar 0
test "$(cat "$BASE/sidecar/good/data")" = good
test "$(cat "$UPPER/bad")" = not-a-directory
cleanup
echo 'PASS stale batch precondition and independent per-entry rejection vector'

setup
agentfs-policy add --subtree build "$MNT"
printf 'new-a\n' > "$MNT/build/a"
rm "$MNT/build/b"
printf 'new-c\n' > "$MNT/build/c"
rotate 1
test ! -e "$BASE/upper/build/a"
test "$(cat "$MNT/build/a")" = new-a
test ! -e "$MNT/build/b"
printf 'latest-a\n' > "$MNT/build/a"
rotate 2
test ! -e "$BASE/u1/build/a"
agentfs-policy pin --subtree build "$MNT"
rotate 3
test "$(cat "$BASE/u2/build/a")" = latest-a
test "$(cat "$MNT/build/c")" = new-c
test ! -e "$MNT/build/b"
test "$(cat "$BASE/lower/build/a")" = old-a
test "$(cat "$BASE/lower/build/b")" = old-b
cleanup
echo 'PASS historical lower delta, omitted middle layers and PIN tombstones'

setup
agentfs-policy add --subtree build "$MNT"
rm -rf "$MNT/build"
agentfs-policy pin --subtree build "$MNT"
rotate 1
test ! -e "$MNT/build"
test "$(cat "$BASE/lower/build/a")" = old-a
cleanup
echo 'PASS PIN of a deleted root preserves the whiteout'

setup
agentfs-policy pin --subtree future/deep/keep "$MNT"
mkdir -p "$MNT/future/deep/keep"
printf 'future-pin\n' > "$MNT/future/deep/keep/data"
owner future/deep/keep/data upper 1
printf 'not-a-directory\n' > "$MNT/not-a-directory"
if agentfs-policy pin --subtree not-a-directory/child "$MNT"; then
    echo 'accepted a policy below a non-directory ancestor' >&2
    exit 1
fi
test "$(cat "$MNT/not-a-directory")" = not-a-directory
cleanup
echo 'PASS absent ancestor PIN and non-directory ancestor rejection'

for order in add-first pin-first; do
    setup
    mkdir -p "$MNT/build/keep" "$MNT/build/obj"
    printf 'keep\n' > "$MNT/build/keep/data"
    printf 'object\n' > "$MNT/build/obj/data"
    if [ "$order" = add-first ]; then
        agentfs-policy add --subtree build "$MNT"
        agentfs-policy pin --subtree build/keep "$MNT"
    else
        agentfs-policy pin --subtree build/keep "$MNT"
        agentfs-policy add --subtree build "$MNT"
    fi
    test "$(ls -1 "$MNT/build" | sort | tr '\n' ' ')" = "a b keep obj "
    owner build/keep/data upper 1
    owner build/obj/data sidecar 0
    printf 'keep-new\n' > "$MNT/build/keep/data"
    printf 'object-new\n' > "$MNT/build/obj/data"
    rotate 1
    test "$(cat "$BASE/upper/build/keep/data")" = keep-new
    test ! -e "$BASE/upper/build/obj/data"
    test "$(cat "$MNT/build/obj/data")" = object-new
    test "$(cat "$MNT/build/keep/data")" = keep-new
    rm "$MNT/build/keep/data"
    rmdir "$MNT/build/keep"
    mkdir "$MNT/build/keep"
    printf 'recreated\n' > "$MNT/build/keep/data"
    owner build/keep/data upper 1
    # Both writable layers now contain new deltas when the parent is pinned.
    printf 'keep-final\n' > "$MNT/build/keep/data"
    printf 'object-final\n' > "$MNT/build/obj/data"
    recover_child_routes
    owner build/keep/data upper 1
    owner build/obj/data sidecar 0
    test "$(cat "$MNT/build/keep/data")" = keep-final
    test "$(cat "$MNT/build/obj/data")" = object-final
    agentfs-policy pin --subtree build "$MNT"
    rotate 2
    test "$(cat "$BASE/u1/build/keep/data")" = keep-final
    test "$(cat "$BASE/u1/build/obj/data")" = object-final
    owner build/obj/data upper 1
    cleanup
    echo "PASS child PIN exception ($order)"
done

setup
mkdir -p "$MNT/build/keep" "$MNT/build/obj"
printf 'linked\n' > "$MNT/build/keep/data"
ln "$MNT/build/keep/data" "$MNT/build/obj/alias"
agentfs-policy add --subtree build "$MNT"
if agentfs-policy pin --subtree build/keep "$MNT"; then
    echo 'scoped PIN split a hardlink across owners' >&2
    exit 1
fi
owner build/keep/data sidecar 0
agentfs-policy pin --subtree build "$MNT"
test "$(stat -c %i "$UPPER/build/keep/data")" = "$(stat -c %i "$UPPER/build/obj/alias")"
cleanup
echo 'PASS unsafe scoped hardlink PIN rejected; whole-root PIN keeps aliases'

setup
mkdir -p "$MNT/build/keep" "$MNT/build/obj"
printf 'pinned-before-add\n' > "$MNT/build/keep/data"
printf 'derived\n' > "$MNT/build/obj/data"
agentfs-policy pin --subtree build/keep "$MNT"
agentfs-policy status "$MNT" | python3 -c '
import json,sys
s=json.load(sys.stdin)
json.dump({"session_id":s["session_id"],"epoch":s["policy_epoch"],
 "committed_routes":[{"operation":"pin","scope":"subtree","path":"build/keep",
 "owner":"upper","request_id":"0000000000000011"}],
 "unresolved_intents":[{"operation":"add","scope":"subtree","path":"build",
 "request_id":"0000000000000012"}]},open(sys.argv[1],"w"))
' "$BASE/fault-routes.json"
sync
echo 2 > /sys/module/overlay/parameters/agentfs_policy_fault_after
if agentfs-policy add --subtree build "$MNT"; then
    echo 'ADD crossed the injected after-rename failure' >&2
    exit 1
fi
umount "$MNT"
mount -t overlay agentfs-delta -o \
    "lowerdir=$LOWERS,upperdir=$UPPER,workdir=$WORK,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$MNT"
session=$(agentfs-policy status "$MNT" | python3 -c 'import json,sys;print(json.load(sys.stdin)["session_id"])')
agentfs-policy recover --manifest "$BASE/fault-routes.json" --session "$session" --mount "$MNT"
owner build/keep/data upper 1
owner build/obj/data sidecar 0
test "$(cat "$MNT/build/keep/data")" = pinned-before-add
test "$(cat "$MNT/build/obj/data")" = derived
cleanup
echo 'PASS interrupted parent ADD restores its persistent child before publication'

setup
mkdir -p "$MNT/tree/build/keep" "$MNT/tree/build/obj"
printf 'keep\n' > "$MNT/tree/build/keep/data"
printf 'obj\n' > "$MNT/tree/build/obj/data"
agentfs-policy add --subtree tree "$MNT"
agentfs-policy pin --subtree tree/build/keep "$MNT"
python3 - "$MNT" <<'PY'
import errno, os, sys
from pathlib import Path
root = Path(sys.argv[1])
try:
    os.rename(root / "tree/build", root / "tree/moved")
except OSError as exc:
    assert exc.errno == errno.EXDEV, exc
else:
    raise AssertionError("renamed only one layer of a policy ancestor")
assert (root / "tree/build/keep/data").read_text() == "keep\n"
assert (root / "tree/build/obj/data").read_text() == "obj\n"
assert not (root / "tree/moved").exists()
PY
cleanup
echo 'PASS mixed-policy ancestor rename rejected before modification'

for placement in absent unexpected-sidecar; do
    setup
    if [ "$placement" = unexpected-sidecar ]; then
        umount "$MNT"
        mkdir -p "$BASE/sidecar/future-pin"
        printf 'must-survive\n' > "$BASE/sidecar/future-pin/data"
        mount -t overlay agentfs-delta -o \
            "lowerdir=$LOWERS,upperdir=$UPPER,workdir=$WORK,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$MNT"
    fi
    session=$(agentfs-policy status "$MNT" | python3 -c 'import json,sys;print(json.load(sys.stdin)["session_id"])')
    cat > "$BASE/logical-pin.json" <<EOF
{"session_id":$session,"epoch":0,"committed_routes":[],
 "unresolved_intents":[{"operation":"pin","scope":"subtree","path":"future-pin",
 "request_id":"0000000000000091","from_owner":"upper"}]}
EOF
    if [ "$placement" = absent ]; then
        agentfs-policy recover --manifest "$BASE/logical-pin.json" --session "$session" --mount "$MNT"
        mkdir "$MNT/future-pin"
        printf 'pinned\n' > "$MNT/future-pin/data"
        owner future-pin/data upper 1
    else
        if agentfs-policy recover --manifest "$BASE/logical-pin.json" --session "$session" --mount "$MNT"; then
            echo 'logical PIN recovery ignored unexpected sidecar data' >&2
            exit 1
        fi
        agentfs-policy status "$MNT" | python3 -c 'import json,sys;assert json.load(sys.stdin)["nr_rules"] == 0'
        test "$(cat "$BASE/sidecar/future-pin/data")" = must-survive
    fi
    cleanup
    echo "PASS logical PIN recovery ($placement)"
done
