#!/usr/bin/env python3
"""Route descriptors bind recovery; live restart preserves interval negatives."""
import importlib.util
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location('api', Path(__file__).with_name('agentfs-test-api.py'))
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)
base = Path(sys.argv[1])
mount = str(base / 'mnt')
a = api.API(mount)
assert a.caps().capabilities & 48 == 48, 'kernel lacks interval route-descriptor recovery'
print('PASS interval route-descriptor capabilities')

import ctypes as C
import errno
import fcntl
import json
import os
import shutil
import struct
import subprocess

RecoveryDescriptor = api.RecoveryDescriptor

policy = os.environ.get('AGENTFS_POLICY_BIN', 'agentfs-policy')

def command(*args):
    return subprocess.run([str(x) for x in args], check=True,
                          capture_output=True, text=True).stdout

def native(name, op='write'):
    command(base / 'writer', op, base / 'mnt' / name)

def export(generation=0):
    query = a.call(23, RecoveryDescriptor(generation=generation))
    data = C.create_string_buffer(query.data_size)
    response = a.call(23, RecoveryDescriptor(generation=generation, data_ptr=C.addressof(data), data_size=len(data)))
    export.metadata = (response.mutation_seq, response.health_seq, response.status)
    return bytes(data)

def load(data, generation=0):
    buf = C.create_string_buffer(data, len(data))
    return a.call(24, RecoveryDescriptor(generation=generation, data_ptr=C.addressof(buf), data_size=len(data)))

def reject(fn, codes, label):
    try:
        fn()
    except OSError as exc:
        assert exc.errno in codes, (label, exc)
    else:
        raise AssertionError(label + ': incorrectly accepted')
    print('PASS', label)

def records():
    out, cursor = {}, 0
    while True:
        page = a.call(20, api.Evidence(flags=1, cursor=cursor))
        for r in page.entries[:page.returned]:
            out[r.path.decode()] = api.as_dict(r)
        if not page.returned:
            return out
        cursor = page.next_cursor

def route(name, allowed):
    r = subprocess.run([policy, 'add', '--file', name, mount], capture_output=True, text=True)
    assert (r.returncode == 0) == allowed, (name, r.stdout, r.stderr)

upper = base / 'upper'

def checkpoint(number):
    global upper
    new_upper, work = base / f'upper-{number}', base / f'work-{number}'
    new_upper.mkdir(); work.mkdir()
    result = command('agentfs-checkpoint', mount,
                     new_upper, work, upper)
    upper = new_upper
    # The checkpoint CLI prints generation as an integer-labelled result.
    generation = int(result.strip())
    export(generation)
    a.boundary_ack(generation)
    return generation

def clear_sidecar():
    for path in (base / 'sidecar').iterdir():
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink()

def restore(generation, number, routes, materialized=None):
    global a, upper
    new_upper, work = base / f'restore-upper-{number}', base / f'restore-work-{number}'
    new_upper.mkdir(); work.mkdir()
    table = base / f'restore-routes-{number}'
    table.write_bytes(b''.join(struct.pack('=IIII256s', 1 if op == 'add' else 3,
                     1, len(name.encode()) + 1, 0, name.encode() + b'\0')
                     for name, op in (routes if materialized is None else materialized)))
    command('agentfs-restore', mount, generation, new_upper, work,
            '--routes-file', table)
    clear_sidecar()
    upper = new_upper
    a = api.API(mount)
    assert a.caps().status & 9 == 9, 'restore did not fence admission'
    assert records() == {}, 'post-target history survived before selected import'
    recover_routes(routes)

def recover_routes(routes):
    routing = base / 'routing.json'
    routing.write_text(json.dumps({'session_id': identity[0], 'epoch': 1,
        'committed_routes': [dict(operation=operation, scope='file', path=name,
                                  owner='sidecar' if operation == 'add' else 'upper',
                                  request_id=f'{index:016x}')
                             for index, (name, operation) in enumerate(routes, 1)],
        'unresolved_intents': []}))
    command(policy, 'recover', '--manifest', routing, '--session', a.identity[0], '--mount', mount)


# Live round trip retains a deleted foreign pathname and drops positive proof.
a.enable(); a.writer_manifest(1, [str(base / 'writer')]); a.writer_scope('begin', 1)
(base / 'mnt' / 'old-taint').write_text('foreign')
(base / 'mnt' / 'old-taint').unlink()
(base / 'mnt' / 'durable-deleted').write_text('foreign tombstone')
(base / 'mnt' / 'durable-deleted').unlink()
native('unadmitted')
a.writer_scope('end', 1)
blob = export()
old = records()['old-taint']
identity = a.identity
a.identity = (identity[0], identity[1] + 1)
reject(lambda: load(blob), {errno.ESTALE}, 'observation epoch mismatch')
a.identity = identity
reject(lambda: load(blob[:-1]), {errno.EINVAL}, 'truncated recovery descriptor')
corrupt = bytearray(blob); corrupt[-1] ^= 1
reject(lambda: load(bytes(corrupt)), {errno.EBADMSG}, 'digest corruption')
load(blob)
now = records()
assert now['old-taint']['presence'] == 2
assert now['old-taint']['first_foreign_seq'] == old['first_foreign_seq'] > 0
assert now['old-taint']['flags'] & (api.FOREIGN | api.TAINTED)
assert now['unadmitted']['last_producer_seq'] == 0
assert not now['unadmitted']['flags'] & (api.BORN | api.COMPLETE)
assert not a.caps().status & 1
print('PASS live round trip, tombstone and positive proof invalidation')
reject(lambda: load(blob), {errno.ESTALE}, 'stale live snapshot after import')

# Native recreation cannot erase the imported negative record; unrelated birth
# remains useful and can actually migrate to sidecar.
a.writer_scope('begin', 2)
native('old-taint'); native('fresh-add')
a.writer_scope('end', 2)
route('old-taint', False); route('fresh-add', True)
assert (base / 'sidecar' / 'fresh-add').read_bytes() == b'producer\n'
a.writer_scope('ack', 2)
print('PASS ADD resumes while tainted recreation stays rejected')

# Independent G1/G2 descriptors contain routes, never optional tombstones.
g1 = checkpoint(1); descriptor1 = export(g1)
g1_metadata = export.metadata
a.writer_scope('begin', 3)
(base / 'mnt' / 'newer-taint').write_text('new foreign')
(base / 'mnt' / 'newer-taint').unlink()
a.writer_scope('end', 3); a.writer_scope('ack', 3)
assert export(g1) == descriptor1
assert export.metadata == g1_metadata, 'frozen recovery descriptor metadata changed with live health/mutations'
print('PASS frozen generation bytes and metadata remain stable')
g2 = checkpoint(2); descriptor2 = export(g2)
assert g2 > g1
# Enabled observation must never silently select the legacy current-route path.
legacy_upper, legacy_work = base / 'legacy-upper', base / 'legacy-work'
legacy_upper.mkdir(); legacy_work.mkdir()
paths = [os.fsencode(path) + b'\0' for path in (legacy_upper, legacy_work)]
payload = b''.join(paths)
header = struct.pack('=QQQIIII', 0, g1, 0, len(paths[0]), len(paths[1]), len(payload), 0)
fd = os.open(mount, os.O_RDONLY | os.O_DIRECTORY)
try:
    reject(lambda: fcntl.ioctl(fd, 0xc028f503, bytearray(header + payload)),
           {errno.EINVAL}, 'enabled restore requires explicit target routes')
finally:
    os.close(fd)
assert not list(legacy_upper.iterdir()), 'legacy rejection prepared the target upper'
for label, materialized in [('count', []), ('path', [('different', 'add')]),
                            ('owner', [('fresh-add', 'pin')])]:
    restore(g1, 'mismatch-' + label, [('fresh-add', 'add')], materialized=materialized)
    reject(lambda: load(descriptor1, g1), {errno.ESTALE},
           'restore masks differ from descriptor route ' + label)
    assert a.caps().status & 8, 'mismatched routes lifted recovery fence'
restore(g1, 1, [('fresh-add', 'add')])
reject(lambda: load(descriptor2, g2), {errno.ESTALE}, 'newer generation on older restore')
reject(lambda: load(descriptor2, g1), {errno.ESTALE}, 'relabelled newer generation')
reject(lambda: load(export()), {errno.ESTALE}, 'missing selected recovery descriptor cannot use live import')
assert a.caps().status & 1
load(descriptor1, g1)
restored = records()
assert set(restored) == {'fresh-add'}, restored
assert restored['fresh-add']['flags'] == api.PROTECTED | api.COMPLETE
assert restored['fresh-add']['last_producer_seq'] == 0
assert not a.caps().status & 1
print('PASS selected older generation rebuilds only its route sentinels')
# Cold remount of the selected frozen layer, with routing recovery first.
command('umount', mount)
cold_upper, cold_work = base / 'cold-upper', base / 'cold-work'
cold_upper.mkdir(); cold_work.mkdir()
command('mount', '-t', 'overlay', 'overlay', '-o',
        f'lowerdir={base / "upper"}:{base / "lower"},upperdir={cold_upper},workdir={cold_work},'
        f'sidecar={base / "sidecar"},sidecar_workdir={base / "sidecar_work"}', mount)
a = api.API(mount)
upper = cold_upper
recover_routes([('fresh-add', 'add')])
a.enable()
assert a.caps().status & 9 == 9
# A remount with post-checkpoint upper data is not a restore to G1.
(cold_upper / 'post-checkpoint').write_text('unsaved old-session data')
reject(lambda: load(descriptor1, g1), {errno.ESTALE}, 'nonempty cold upper cannot rewind negative history')
(cold_upper / 'post-checkpoint').unlink()
reject(lambda: load(descriptor2, g2), {errno.ESTALE}, 'cold remount rejects wrong generation')
(base / 'sidecar/fresh-add').write_text('UNSAVED FOREIGN SIDECAR')
reject(lambda: load(descriptor1, g1), {errno.ESTALE}, 'cold import rejects surviving sidecar data')
assert a.caps().status & 1
clear_sidecar()
load(descriptor1, g1)
a.enable()  # CONFIG must not reassert the recovery fence.
assert not a.caps().status & 1
assert records()['fresh-add']['flags'] & api.PROTECTED
assert not records()['fresh-add']['flags'] & (api.UNKNOWN | api.TAINTED)
assert 'durable-deleted' not in records()
print('PASS cold routing recovery, selected import and CONFIG replay')
a.writer_manifest(1, [str(base / 'writer')]); a.writer_scope('begin', 1)
native('old-taint'); native('durable-deleted'); native('newer-taint'); native('fresh-after-restore')
a.writer_scope('end', 1)
route('old-taint', False); route('durable-deleted', True)
route('newer-taint', True); route('fresh-after-restore', True)
a.writer_scope('ack', 1)
print('PASS restored interval permits fresh births at historical rejected names')

# A valid import cannot clear an actual durable evidence-health loss.
a.writer_scope('begin', 2)
health_file = base / 'mnt' / 'health-loss'
health_file.write_bytes(b'x' * 4096)
import mmap
with health_file.open('r+b') as stream:
    mm = mmap.mmap(stream.fileno(), 4096, access=mmap.ACCESS_WRITE)
    mm[0] = 42
    mm.close()
a.writer_scope('end', 2)
health_blob = export()
assert a.caps().status & 1
load(health_blob)
assert a.caps().status & 1
print('PASS health admission-disabled survives valid import')
# Preserve the sidecar roots tainted by the health gap, then save and restore
# the global admission loss itself through a generation snapshot.
health_routes = ('fresh-add', 'durable-deleted', 'newer-taint', 'fresh-after-restore')
for name in health_routes:
    command(policy, 'pin', '--file', name, mount)
gap_generation = checkpoint('health')
gap_descriptor = export(gap_generation)
restore(gap_generation, 'health', [(name, 'pin') for name in health_routes])
load(gap_descriptor, gap_generation)
assert a.caps().status & 1 and not a.caps().status & 8
assert set(records()) == set(health_routes)
assert all(record['flags'] & api.PROTECTED for record in records().values())
print('PASS generation restore retains health loss without optional tombstones')
# Even route-free hot restore must validate the supplied upper before it can
# attest a safe preparation boundary for generation import.
# PIN is intentionally non-removable. A raw rewind resets routing; leave it
# fenced without importing a descriptor while testing upper validation.
restore(gap_generation, 'route-free', [])
assert a.caps().nr_protected == 0
bad_upper, bad_work = base / 'bad-hot-upper', base / 'bad-hot-work'
bad_upper.mkdir(); bad_work.mkdir()
(bad_upper / 'post-checkpoint').write_text('unsaved data')
result = subprocess.run(['agentfs-restore', mount, str(gap_generation),
                         str(bad_upper), str(bad_work)], capture_output=True, text=True)
assert result.returncode != 0, 'route-free restore accepted nonempty upper'
assert not (base / 'mnt/post-checkpoint').exists()
print('PASS route-free hot restore rejects a nonempty supplied upper')
print('recovery descriptor and live restart suite: PASS')
