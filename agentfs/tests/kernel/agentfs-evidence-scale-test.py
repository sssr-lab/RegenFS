#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Evidence cost at capacity, and exact evidence for repeated writes.

W4b wrote ~111k small files in one scope, filling optional evidence capacity;
every later write of an unrecorded path then swept all records under the
exclusive evidence lock, and parallel compiler writes serialized on it.

1. Identity: one deterministic single-threaded workload (producer and foreign
   writes, repeated writes, mid-scope exports, a checkpoint with retired
   matches, capacity exhaustion, writes after exhaustion). Its complete
   normalized evidence (records with all sequence numbers, health, telemetry,
   caps) is compared with the golden export recorded on the kernel before the
   fast path (agentfs-evidence-scale.golden.json).
2. Exactness under concurrency: parallel writers after exhaustion (gap notes)
   and on recorded files (update notes) change health, mutation sequence and
   telemetry by exactly the per-write amounts.
3. Cost: the parallel writers after exhaustion take at most 4x (or +2 s) the
   time of the same writers on an overlay without evidence.
"""
import hashlib
import importlib.util
import json
import multiprocessing
import os
from pathlib import Path
import subprocess
import sys
import time

TOOLS = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('agentfs', TOOLS / 'agentfs-test-api.py')
agentfs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agentfs)

base = Path(sys.argv[1])
writer = base / 'writer'
PARALLEL, WRITES, CHUNK = 8, 2000, b'w' * 4096


def command(*args):
    result = subprocess.run([str(x) for x in args], capture_output=True, text=True)
    assert result.returncode == 0, (args, result.stdout, result.stderr)
    return result.stdout


def mount(name, enable):
    directory = base / name
    for sub in ('lower', 'upper', 'work', 'sidecar', 'sidecar-work', 'mnt'):
        (directory / sub).mkdir(parents=True)
    options = (f'lowerdir={directory}/lower,upperdir={directory}/upper,'
               f'workdir={directory}/work,sidecar={directory}/sidecar,'
               f'sidecar_workdir={directory}/sidecar-work')
    command('mount', '-t', 'overlay', 'overlay', '-o', options, directory / 'mnt')
    api = agentfs.API(directory / 'mnt')
    if enable:
        api.enable()
        api.writer_manifest(1, [writer])
    return directory, api


def identities():
    known = {}
    for label, path in (('writer', writer), ('python', os.path.realpath(sys.executable))):
        st = os.stat(path)
        known[(os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)] = label
    return known


KNOWN = None


def normalize(record):
    record = dict(record)
    record.pop('hdr')
    w = record['first_foreign_writer']
    key = (w['dev_major'], w['dev_minor'], w['inode'])
    record['first_foreign_writer'] = 'none' if not any(key) else KNOWN.get(key, 'other')
    return record


def telemetry(api):
    pages, cursor = [], 0
    while True:
        page = api.call(22, agentfs.Telemetry(cursor=cursor))
        pages.extend(agentfs.as_dict(b) for b in page.buckets[:page.returned])
        if page.next_cursor >= page.nr_buckets:
            break
        cursor = page.next_cursor
    value = agentfs.as_dict(page)
    return {key: value[key] for key in ('scope_id', 'totals', 'root_files',
                                        'unrepresented', 'unresolved_paths',
                                        'nr_buckets', 'flags')} | {'buckets': pages}


def caps(api):
    value = agentfs.as_dict(api.caps())
    return {key: value[key] for key in ('status', 'optional_allocated', 'nr_optional',
                                        'nr_protected', 'mutation_seq', 'health_seq')}


def snapshot(api):
    by_id = [normalize(r) for r in api.records(flags=1).values()]
    by_id.sort(key=lambda r: r['root_id'])
    order = [r['root_id'] for r in sorted(by_id, key=lambda r: (r['last_mutation_seq'], r['root_id']))]
    result = {'caps': caps(api), 'records': len(by_id)}
    try:
        result['telemetry'] = telemetry(api)
    except OSError:
        result['telemetry'] = None
    if len(by_id) <= 400:
        result['entries'] = by_id
        result['mutation_order'] = order
    else:
        flags = {}
        for r in by_id:
            flags[str(r['flags'])] = flags.get(str(r['flags']), 0) + 1
        result['flags'] = flags
        result['digest'] = hashlib.sha256(json.dumps([by_id, order], sort_keys=True).encode()).hexdigest()
        result['protected'] = [r for r in by_id if r['flags'] & agentfs.PROTECTED]
        result['last'] = by_id[-20:]
    assert result['caps']['mutation_seq'] == max([0] + [r['last_mutation_seq'] for r in by_id]) or \
        not by_id, 'mutation high water differs from the record maximum'
    return result


def foreign(path, count, data=b'f'):
    with open(path, 'ab', buffering=0) as handle:
        for _ in range(count):
            handle.write(data)


def native(path, count=1):
    for _ in range(count):
        command(writer, 'write', path)


def identity_workload():
    directory, a = mount('identity', True)
    m = directory / 'mnt'
    upper = directory / 'upper'
    dump = {}
    a.writer_scope('begin', 1)
    command(writer, 'mkdir', m / 'build')
    native(m / 'build/a.o', 3)
    foreign(m / 'build/a.o', 50)
    (m / 'logs').mkdir()
    foreign(m / 'logs/l.txt', 200)
    foreign(m / 'root.txt', 20)
    dump['scope1-mid'] = snapshot(a)
    foreign(m / 'logs/l.txt', 30)
    native(m / 'build/b.o', 5)
    dump['scope1-repeat'] = snapshot(a)
    a.writer_scope('end', 1)
    dump['scope1-end'] = snapshot(a)
    new_upper, new_work = directory / 'upper-1', directory / 'work-1'
    new_upper.mkdir()
    new_work.mkdir()
    generation = int(command('agentfs-checkpoint', m, new_upper, new_work, upper).strip())
    descriptor = directory / 'descriptor-1'
    command(os.environ.get('AGENTFS_POLICY_BIN', 'agentfs-policy'), 'recovery-export',
            '--generation', generation, '--file', descriptor, '--session', a.identity[0],
            '--epoch', a.identity[1], '--mount', m)
    a.boundary_ack(generation)
    a.writer_scope('ack', 1)
    a.writer_scope('begin', 2)
    foreign(m / 'logs/l.txt', 40)
    native(m / 'build/a.o', 3)
    dump['scope2-retired'] = snapshot(a)
    (m / 'bulk').mkdir()
    limits = a.caps()
    count = limits.optional_max - limits.nr_optional + 50
    for index in range(count):
        with open(m / 'bulk' / ('f%06d' % index), 'wb', buffering=0) as handle:
            handle.write(b'x' * 64)
    (m / 'post').mkdir()
    foreign(m / 'post/big', 300, b'b' * 512)
    native(m / 'build/c.o', 3)
    foreign(m / 'build/a.o', 30)
    dump['exhausted'] = snapshot(a)
    return directory, a, dump


def spray(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o644)
    try:
        for _ in range(WRITES):
            os.write(fd, CHUNK)
    finally:
        os.close(fd)


def parallel(paths):
    started = time.monotonic()
    with multiprocessing.get_context('fork').Pool(len(paths)) as pool:
        pool.map(spray, paths)
    return time.monotonic() - started


def main():
    global KNOWN
    KNOWN = identities()
    directory, a, dump = identity_workload()
    out = os.environ.get('AGENTFS_SCALE_DUMP')
    if out:
        Path(out).write_text(json.dumps(dump, indent=1, sort_keys=True) + '\n')
    golden = Path(os.environ.get('AGENTFS_SCALE_GOLDEN', TOOLS / 'agentfs-evidence-scale.golden.json'))
    if golden.exists():
        expected = json.loads(golden.read_text())
        for phase in expected:
            assert dump.get(phase) == expected[phase], (
                'evidence export differs from the pre-fast-path golden', phase,
                [k for k in expected[phase] if dump[phase].get(k) != expected[phase][k]])
        print('PASS: deterministic evidence export equals the pre-fast-path golden', flush=True)
    else:
        print('SKIP: no golden export to compare', flush=True)

    # Gap notes: capacity is exhausted in scope 2 of the identity mount.
    m = directory / 'mnt'
    (m / 'par').mkdir()
    before, telemetry_before = a.caps(), telemetry(a)['totals']['total']
    evidence_seconds = parallel([m / 'par' / f'w{i}' for i in range(PARALLEL)])
    after, telemetry_after = a.caps(), telemetry(a)['totals']['total']
    notes = PARALLEL * (WRITES + 1)
    assert after.health_seq - before.health_seq == notes, (before.health_seq, after.health_seq, notes)
    assert after.mutation_seq == before.mutation_seq, 'unrecorded paths gained mutation records'
    assert telemetry_after - telemetry_before == notes, (telemetry_before, telemetry_after, notes)
    print(f'PASS: {notes} parallel notes after exhaustion: health and telemetry exact', flush=True)

    plain, plain_api = mount('plain', False)
    (plain / 'mnt/par').mkdir()
    plain_seconds = parallel([plain / 'mnt/par' / f'w{i}' for i in range(PARALLEL)])
    print(f'parallel writes after exhaustion: evidence {evidence_seconds:.3f}s, '
          f'no evidence {plain_seconds:.3f}s', flush=True)
    a.writer_scope('end', 2)
    command('umount', plain / 'mnt')

    # Update notes: recorded files, recorded parent subtree.
    upd, u = mount('update', True)
    um = upd / 'mnt'
    u.writer_scope('begin', 1)
    (um / 'upd').mkdir()
    paths = [um / 'upd' / f'w{i}' for i in range(PARALLEL)]
    for path in paths:
        path.write_bytes(b'')
    with open(paths[0], 'ab', buffering=0) as handle:
        start = u.caps().mutation_seq
        handle.write(b'k')
        per_write = u.caps().mutation_seq - start
    assert per_write >= 1, per_write
    before, telemetry_before = u.caps(), telemetry(u)['totals']['total']
    update_seconds = parallel(paths)
    after, telemetry_after = u.caps(), telemetry(u)['totals']['total']
    writes = PARALLEL * WRITES
    assert after.mutation_seq - before.mutation_seq == writes * per_write, (
        before.mutation_seq, after.mutation_seq, writes, per_write)
    assert telemetry_after - telemetry_before == writes, (telemetry_before, telemetry_after)
    records = u.records(flags=1)
    assert max(r['last_mutation_seq'] for r in records.values()) == after.mutation_seq
    ordered = u.records()  # mutation-cursor export must see every record once, in order
    assert set(ordered) == set(records), (sorted(set(records) - set(ordered)))
    print(f'PASS: {writes} parallel recorded writes: mutation sequence exact '
          f'({per_write}/write), cursor export complete ({update_seconds:.3f}s)', flush=True)
    u.writer_scope('end', 1)
    command('umount', um)
    command('umount', m)

    limit = max(4 * plain_seconds, plain_seconds + 2.0)
    assert evidence_seconds <= limit, (
        f'evidence writes after exhaustion took {evidence_seconds:.3f}s, '
        f'limit {limit:.3f}s (no evidence {plain_seconds:.3f}s)')
    print('PASS: writes after evidence exhaustion stay within the no-evidence bound')


if __name__ == '__main__':
    main()
