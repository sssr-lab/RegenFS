#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Legacy and Evidence admission fixtures isolate restore from retained negatives.
# Evidence observation starts after G2, so x at G1 was never observed.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
BASE=""
cleanup() {
    [ -n "$BASE" ] || return 0
    if mountpoint -q "$BASE/mnt"; then umount "$BASE/mnt"; fi
    rm -rf -- "$BASE"
    BASE=""
}
trap cleanup EXIT
CONTROLLER=/mnt/project/benchmark/harness/vm-scripts/agentfs-sidecar-controller.py
MANAGED=/mnt/agentfs/scripts/agentfs-managed.py
TOOLS=$(cd "$(dirname "$0")" && pwd)
# The receipt `agentfs-managed checkpoint` writes after the same native call;
# `agentfs-managed restore` binds its target root to it.
receipt() {
    python3 - "$BASE" "$1" "$2" <<'PYRECEIPT'
import json, os, stat, sys
from pathlib import Path
base, generation, frozen = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
root = os.lstat(frozen)
path = base / '.agentfs/generations' / f'{generation}.json'
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps(dict(v=1, generation=generation, frozen_upper_path=frozen,
    root_metadata=dict(uid=root.st_uid, gid=root.st_gid, mode=stat.S_IMODE(root.st_mode)))))
PYRECEIPT
}
snapshot() {
    python3 - "$CONTROLLER" "$BASE" "$1" "$2" <<'PYMANIFEST'
import importlib.util, json, subprocess, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location('generation_controller', sys.argv[1])
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)
base = Path(sys.argv[2])
c = m.Controller(str(base / 'controller'))
status = json.loads(subprocess.check_output(['agentfs-policy', 'status', str(base / 'mnt')]))
c.session_id = status['session_id']
c.epoch = status['policy_epoch']
c._mount = str(base / 'mnt')
caps = json.loads(subprocess.check_output(['agentfs-policy', 'caps', c._mount]))
if caps['enabled']:
    c.observation_epoch = caps['observation_epoch']
c._committed_routes = ({'x': dict(operation='add', owner='sidecar', scope='file',
                               path='x', request_id='0000000000000001')}
                       if sys.argv[4] == '3' else {})
if sys.argv[4] in ('pin', 'nested'):
    c._committed_routes = {
        'build': dict(operation='add', owner='sidecar', scope='subtree',
                      path='build', request_id='0000000000000001'),
    }
    if sys.argv[4] == 'pin':
        c._committed_routes['build/keep'] = dict(operation='pin', owner='upper',
            scope='subtree', path='build/keep', request_id='0000000000000002')
    else:
        c._committed_routes['build/x'] = dict(operation='add', owner='sidecar',
            scope='file', path='build/x', request_id='0000000000000002')
c.acknowledge(c.epoch, [], 0, generation=int(sys.argv[3]))
PYMANIFEST
}
for mode in raw managed evidence-managed; do
for target in 1 2 3; do
    BASE=$(mktemp -d /mnt/fs/agentfs-restore-generation.XXXXXXXX)
    mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar-work,mnt,u1,w1,u2,w2,u3,w3,restored,restore-work}
    mount -t overlay generation-test -o \
        "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$BASE/mnt"
    MNT="$BASE/mnt"
    printf 'PRECIOUS\n' > "$MNT/x"
    G1=$(agentfs-checkpoint "$MNT" "$BASE/u1" "$BASE/w1" "$BASE/upper"); receipt "$G1" "$BASE/upper"
    snapshot "$G1" 1
    rm "$MNT/x"
    G2=$(agentfs-checkpoint "$MNT" "$BASE/u2" "$BASE/w2" "$BASE/u1"); receipt "$G2" "$BASE/u1"
    snapshot "$G2" 2
    disposable=DISPOSABLE
    if [ "$mode" = evidence-managed ]; then
        cc -O2 -Wall -Wextra -Werror "$TOOLS/agentfs-test-writer.c" -o "$BASE/writer"
        python3 - "$TOOLS" "$BASE" <<'PYNATIVE'
import importlib.util, subprocess, sys
from pathlib import Path
base = Path(sys.argv[2])
spec = importlib.util.spec_from_file_location('api', Path(sys.argv[1]) / 'agentfs-test-api.py')
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)
a = api.API(str(base / 'mnt'))
a.enable()
a.writer_manifest(1, [str(base / 'writer')])
a.writer_scope('begin', 1)
subprocess.run([str(base / 'writer'), 'write', str(base / 'mnt/x')], check=True)
a.writer_scope('end', 1)
r = a.records()['x']
assert r['flags'] & (api.BORN | api.COMPLETE) == api.BORN | api.COMPLETE
assert not r['flags'] & (api.FOREIGN | api.TAINTED | api.UNKNOWN | api.GAP)
PYNATIVE
        disposable=producer
    else
        printf 'DISPOSABLE\n' > "$MNT/x"
    fi
    agentfs-policy add --file x "$MNT" >/dev/null
    test "$(cat "$BASE/sidecar/x")" = "$disposable"
    G3=$(agentfs-checkpoint "$MNT" "$BASE/u3" "$BASE/w3" "$BASE/u2"); receipt "$G3" "$BASE/u2"
    snapshot "$G3" 3
    generations=(0 "$G1" "$G2" "$G3")
    # Binary ovl_ioc_restore_route records; G1/G2 have explicitly empty tables.
    python3 - "$BASE/routes" "$target" <<'PY'
import struct, sys
from pathlib import Path
Path(sys.argv[1]).write_bytes(struct.pack('=IIII256s', 1, 1, 2, 0, b'x\0')
                              if sys.argv[2] == '3' else b'')
PY
    route_args=()
    if [ "${AGENTFS_TEST_LEGACY_RESTORE:-0}" != 1 ]; then
        route_args=(--routes-file "$BASE/routes")
    fi
    if [ "$mode" != raw ]; then
        AGENTFS_DYNAMIC_POLICY=1 AGENTFS_SIDECAR_CONTROLLER="$CONTROLLER" \
            AGENTFS_SIDECAR_CONTROLLER_STATE="$BASE/controller" \
            python3 "$MANAGED" --base "$BASE" --mnt "$MNT" restore \
                --target-gen "${generations[$target]}" >/dev/null
    else
        agentfs-restore "$MNT" "${generations[$target]}" "$BASE/restored" "$BASE/restore-work" "${route_args[@]}" >/dev/null
    fi
    find "$BASE/sidecar" -mindepth 1 -delete
    python3 - "$MNT" "$target" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
if sys.argv[2] == '1':
    assert (root / 'x').exists(), 'G1 persistent x hidden by a later ADD route'
    assert (root / 'x').read_text() == 'PRECIOUS\n'
    assert 'x' in [p.name for p in root.iterdir()]
else:
    assert not (root / 'x').exists(), 'deleted/discarded x resurrected'
    assert 'x' not in [p.name for p in root.iterdir()]
PY
    test "$(cat "$BASE/upper/x")" = PRECIOUS
    cleanup
    echo "PASS $mode restore G$target uses target routes after persistent/delete/sidecar sequence"
done
done

# Target PIN exceptions must win over target ADD, while a newer broad PIN
# must not spare target sidecar ranges. Historical files remain in lower.
BASE=$(mktemp -d /mnt/fs/agentfs-restore-generation.XXXXXXXX)
mkdir -p "$BASE"/{lower/build/keep,upper,work,sidecar,sidecar-work,mnt,u1,w1,restored,restore-work}
printf 'old-object\n' > "$BASE/lower/build/object"
printf 'pinned\n' > "$BASE/lower/build/keep/data"
mount -t overlay generation-test -o \
    "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$BASE/mnt"
MNT="$BASE/mnt"
agentfs-policy pin --subtree build/keep "$MNT" >/dev/null
agentfs-policy add --subtree build "$MNT" >/dev/null
G1=$(agentfs-checkpoint "$MNT" "$BASE/u1" "$BASE/w1" "$BASE/upper"); receipt "$G1" "$BASE/upper"
snapshot "$G1" pin
agentfs-policy pin --subtree build "$MNT" >/dev/null
python3 - "$BASE" "$G1" <<'PY'
import errno, fcntl, json, os, struct, subprocess, sys
from pathlib import Path
base = Path(sys.argv[1])
generation = int(sys.argv[2])
route = lambda op, scope, path: struct.pack('=IIII256s', op, scope, len(path) + 1, 0, path + b'\0')
valid = route(1, 2, b'build') + route(3, 2, b'build/keep')
(base / 'routes').write_bytes(valid)
upper = os.fsencode(base / 'restored') + b'\0'
work = os.fsencode(base / 'restore-work') + b'\0'
status = lambda: subprocess.check_output(['agentfs-policy', 'status', str(base / 'mnt')])
before = status()
fd = os.open(base / 'mnt', os.O_RDONLY | os.O_DIRECTORY)
try:
    for label, flags, count, data, length in [
        ('unknown flag', 2, 0, b'', None),
        ('unflagged routes', 0, 1, valid[:272], None),
        ('oversized count', 1, 129, b'', None),
        ('truncated payload', 1, 2, valid[:272], None),
        ('invalid operation', 1, 1, route(2, 1, b'x'), None),
        ('invalid scope', 1, 1, route(1, 3, b'x'), None),
        ('traversal path', 1, 1, route(1, 1, b'../x'), None),
        ('duplicate routes', 1, 2, valid[:272] * 2, None),
        ('nonzero reserved', 1, 1, struct.pack('=IIII256s', 1, 1, 2, 1, b'x\0'), None),
        ('missing terminator', 1, 1, struct.pack('=IIII256s', 1, 1, 1, 0, b'x'), None),
        ('payload overflow', 1, 0, b'', 0xffffffff),
    ]:
        payload = upper + work + data
        hdr = struct.pack('=QQQIIII', flags, generation, 0, len(upper), len(work),
                          len(payload) if length is None else length, count)
        try:
            fcntl.ioctl(fd, 0xc028f503, bytearray(hdr + payload))
        except OSError as exc:
            assert exc.errno == errno.EINVAL, (label, exc)
        else:
            raise AssertionError(label + ' was accepted')
        assert status() == before, label + ' changed live policy'
        assert (base / 'mnt/build/object').read_text() == 'old-object\n'
        assert list((base / 'restored').iterdir()) == []
        print('PASS target routes reject', label, 'without changing live state')
finally:
    os.close(fd)
PY
AGENTFS_DYNAMIC_POLICY=1 AGENTFS_SIDECAR_CONTROLLER="$CONTROLLER" \
    AGENTFS_SIDECAR_CONTROLLER_STATE="$BASE/controller" \
    python3 "$MANAGED" --base "$BASE" --mnt "$MNT" restore --target-gen "$G1" >/dev/null
find "$BASE/sidecar" -mindepth 1 -delete
test ! -e "$MNT/build/object"
test "$(cat "$MNT/build/keep/data")" = pinned
test "$(ls -A "$MNT/build")" = keep
cleanup
echo 'PASS target PIN survives; newer broad PIN cannot override target ADD'

# A parent ADD can invalidate a whole historical directory with one whiteout.
# Recovery of a nested ADD must treat that ancestor marker as absence too.
BASE=$(mktemp -d /mnt/fs/agentfs-restore-generation.XXXXXXXX)
mkdir -p "$BASE"/{lower/build,upper,work,sidecar,sidecar-work,mnt,u1,w1}
printf 'old-object\n' > "$BASE/lower/build/x"
mount -t overlay generation-test -o \
    "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$BASE/mnt"
MNT="$BASE/mnt"
agentfs-policy add --subtree build "$MNT" >/dev/null
agentfs-policy add --file build/x "$MNT" >/dev/null
G1=$(agentfs-checkpoint "$MNT" "$BASE/u1" "$BASE/w1" "$BASE/upper"); receipt "$G1" "$BASE/upper"
snapshot "$G1" nested
AGENTFS_DYNAMIC_POLICY=1 AGENTFS_SIDECAR_CONTROLLER="$CONTROLLER" \
    AGENTFS_SIDECAR_CONTROLLER_STATE="$BASE/controller" \
    python3 "$MANAGED" --base "$BASE" --mnt "$MNT" restore --target-gen "$G1" >/dev/null
test ! -e "$MNT/build/x"
test ! -e "$MNT/build"
cleanup
echo 'PASS managed nested ADD recovery beneath an invalidation whiteout'
