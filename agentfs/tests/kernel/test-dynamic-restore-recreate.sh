#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Run as root in a patched guest with agentfs-{policy,checkpoint,restore}.
# An admitted path whose older version lives in a lower layer is hidden by a
# whiteout in the fresh upper after restore. A rebuild right after the restore,
# before any checkpoint, must create the path in the sidecar (plain create and
# unlink-then-create as GNU as/ld do, and mkdir for an admitted subtree),
# readdir must list it, and the older version must stay hidden across later
# checkpoints and restores. Sidecar bytes that a restore leaves behind, with
# the routes reset, stay hidden from lookup and readdir until userspace removes
# them. Before the fix the create failed with ESTALE (no whiteout in the
# sidecar).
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

# ROUTE is the admitted path: build/A (SCOPE file) or build (SCOPE subtree).
hidden() {  # what
    test ! -e "$MNT/$ROUTE" || { echo "FAIL restore-recreate ($SCOPE $HOW, $1): older version revived" >&2; exit 1; }
    python3 - "$MNT" "$ROUTE" "$SCOPE $HOW, $1" <<'PY'
import os, sys
root, route, what = sys.argv[1:]
parent, name = os.path.split(route)
assert name not in os.listdir(os.path.join(root, parent)), f'readdir lists the hidden name ({what})'
PY
}

# Restore as the managed restore does: target routes, cleared sidecar,
# recovered routing. Arguments: generation, restore upper, restore work, what.
restore_with_route() {
    agentfs-restore "$MNT" "$1" "$2" "$3" --routes-file "$BASE/routes" >/dev/null
    hidden "$4, sidecar not yet cleared"
    rm -rf -- "$BASE/sidecar/build"
    local session
    session=$(agentfs-policy status "$MNT" | python3 -c \
        'import json,sys; print(json.load(sys.stdin)["session_id"])')
    printf '{"session_id":%s,"epoch":1,"committed_routes":[{"path":"%s","operation":"add","scope":"%s","owner":"sidecar","request_id":"0000000000000001"}],"unresolved_intents":[]}\n' \
        "$session" "$ROUTE" "$SCOPE" > "$BASE/recover.json"
    agentfs-policy recover --manifest "$BASE/recover.json" --session "$session" \
        --mount "$MNT" >/dev/null
    hidden "$4"
}

rebuild() {  # how, content
    if [ "$1" = rm-create ]; then rm -rf -- "${MNT:?}/$ROUTE"; fi
    if [ ! -d "$MNT/build" ] && ! mkdir "$MNT/build"; then
        echo "FAIL restore-recreate ($SCOPE $1): cannot mkdir the hidden admitted subtree after restore" >&2
        exit 1
    fi
    if ! printf '%s\n' "$2" > "$MNT/build/A"; then
        echo "FAIL restore-recreate ($SCOPE $1): cannot create the hidden admitted path after restore" >&2
        exit 1
    fi
    test "$(cat "$MNT/build/A")" = "$2"
    test "$(cat "$BASE/sidecar/build/A")" = "$2"
    python3 - "$MNT" <<'PY'
import os, sys
assert 'build' in os.listdir(sys.argv[1]), 'readdir hides the rebuilt sidecar directory'
assert os.listdir(os.path.join(sys.argv[1], 'build')) == ['A'], 'readdir hides the rebuilt sidecar file'
PY
}

for SCOPE in file subtree; do
    if [ "$SCOPE" = file ]; then ROUTE=build/A; scope_id=1; else ROUTE=build; scope_id=2; fi
    for HOW in create rm-create checkpoint-first; do
        BASE=$(mktemp -d /mnt/fs/agentfs-restore-recreate.XXXXXXXX)
        mkdir -p "$BASE"/{lower/build,upper,work,sidecar,sidecar-work,mnt}
        for n in 0 1 2 3 4; do mkdir -p "$BASE/u$n" "$BASE/w$n" "$BASE/r$n" "$BASE/rw$n"; done
        printf 'A0\n' > "$BASE/lower/build/A"
        mount -t overlay agentfs-restore-recreate -o \
            "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$BASE/mnt"
        MNT="$BASE/mnt"
        python3 -c 'import struct,sys; p=sys.argv[2].encode(); open(sys.argv[1],"wb").write(struct.pack("=IIII256s",1,int(sys.argv[3]),len(p)+1,0,p+b"\0"))' \
            "$BASE/routes" "$ROUTE" "$scope_id"
        agentfs-checkpoint "$MNT" "$BASE/u0" "$BASE/w0" "$BASE/upper" >/dev/null
        printf 'A1\n' > "$MNT/build/A"
        agentfs-policy add --"$SCOPE" "$ROUTE" "$MNT" >/dev/null
        test "$(cat "$BASE/sidecar/build/A")" = A1
        G1=$(agentfs-checkpoint "$MNT" "$BASE/u1" "$BASE/w1" "$BASE/u0")
        restore_with_route "$G1" "$BASE/r1" "$BASE/rw1" "after restore"
        upper=$BASE/r1
        if [ "$HOW" = checkpoint-first ]; then
            # The mask moves into a frozen layer; restore again, then rebuild.
            G2=$(agentfs-checkpoint "$MNT" "$BASE/u2" "$BASE/w2" "$upper")
            restore_with_route "$G2" "$BASE/r2" "$BASE/rw2" "after a checkpoint and a second restore"
            upper=$BASE/r2
            rebuild create A2
        else
            rebuild "$HOW" A2
            # A second unlink and create replaces the sidecar's own whiteout.
            rebuild rm-create A3
        fi
        G3=$(agentfs-checkpoint "$MNT" "$BASE/u3" "$BASE/w3" "$upper")
        restore_with_route "$G3" "$BASE/r3" "$BASE/rw3" "after the rebuild, a checkpoint and a restore"
        G4=$(agentfs-checkpoint "$MNT" "$BASE/u4" "$BASE/w4" "$BASE/r3")
        restore_with_route "$G4" "$BASE/r4" "$BASE/rw4" "after another checkpoint and restore"
        cleanup
        echo "PASS restore-recreate $SCOPE $HOW"
    done
done
