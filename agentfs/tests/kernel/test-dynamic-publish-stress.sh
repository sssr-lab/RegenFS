#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Concurrent producer publishes, as eight clang processes under make -j8 write
# x-%%%%%%%%.o.tmp and rename it onto an admitted, sidecar-owned x.o: alone,
# with checkpoints racing them, and rebuilding under a restore's masks.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
TOOLS=$(cd "$(dirname "$0")" && pwd)
BASE=$(mktemp -d /mnt/fs/agentfs-publish-stress.XXXXXXXX)
cleanup() {
    if mountpoint -q "$BASE/mnt"; then
        umount "$BASE/mnt" || return
    fi
    rm -rf -- "$BASE"
}
trap cleanup EXIT
cc -O2 -Wall -Wextra -Werror "$TOOLS/agentfs-test-writer.c" -o "$BASE/writer"
PYTHONDONTWRITEBYTECODE=1 python3 - "$BASE" "$TOOLS" <<'PY'
import concurrent.futures
import importlib.util
import json
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys
import threading
import time

base, tools = Path(sys.argv[1]), Path(sys.argv[2])
spec = importlib.util.spec_from_file_location('agentfs', tools / 'agentfs-test-api.py')
agentfs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agentfs)
BAD = agentfs.FOREIGN | agentfs.TAINTED | agentfs.UNKNOWN | agentfs.UNSUPPORTED | agentfs.AMBIGUOUS | agentfs.GAP
PUBLISHED = b'published\n'
TARGETS = [f'obj/o{k:02d}' for k in range(32)]
JOBS, ROUNDS = 8, 40
mount, sidecar = base / 'mnt', base / 'sidecar'
for part in ('lower', 'upper', 'work', 'sidecar', 'sidecar-work', 'mnt'):
    (base / part).mkdir()
(base / 'lower/obj').mkdir()
subprocess.run(['mount', '-t', 'overlay', 'overlay', '-o',
                f'lowerdir={base}/lower,upperdir={base}/upper,workdir={base}/work,'
                f'sidecar={base}/sidecar,sidecar_workdir={base}/sidecar-work', str(mount)], check=True)
api = agentfs.API(mount)
api.enable()
api.writer_manifest(1, [base / 'writer'])
state = {'upper': base / 'upper', 'serial': 0}


def run(*args, check=True):
    result = subprocess.run([str(x) for x in args], capture_output=True, text=True, timeout=120)
    if check:
        assert result.returncode == 0, (args, result.stdout, result.stderr)
    return result


def checkpoint(check=True):
    state['serial'] += 1
    upper, work = base / f'u{state["serial"]}', base / f'w{state["serial"]}'
    upper.mkdir()
    work.mkdir()
    result = run('agentfs-checkpoint', mount, upper, work, state['upper'], check=check)
    if result.returncode:
        return None, result.stderr
    state['upper'] = upper
    return int(result.stdout.strip()), ''


def ack(generation, scope=None):
    global api
    run('agentfs-policy', 'recovery-export', '--generation', generation,
        '--file', base / f'descriptor-{generation}', '--session', api.identity[0],
        '--epoch', api.identity[1], '--mount', mount)
    api.boundary_ack(generation)
    if scope is not None:
        api.writer_scope('ack', scope)


def restore(generation, routes):
    global api
    state['serial'] += 1
    upper, work = base / f'r{state["serial"]}', base / f'rw{state["serial"]}'
    upper.mkdir()
    work.mkdir()
    payload = base / 'target-routes'
    payload.write_bytes(b''.join(struct.pack('=IIII256s', 1, 1, len(name.encode()) + 1, 0,
                                             name.encode() + b'\0') for name in routes))
    run('agentfs-restore', mount, generation, upper, work, '--routes-file', payload)
    state['upper'] = upper
    for path in sidecar.iterdir():
        shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
    api = agentfs.API(mount)
    manifest = base / 'recover-routes.json'
    manifest.write_text(json.dumps({
        'session_id': api.identity[0], 'epoch': 1,
        'committed_routes': [dict(path=name, operation='add', scope='file', owner='sidecar',
                                  request_id=f'{index:016x}')
                             for index, name in enumerate(routes, 1)],
        'unresolved_intents': []}))
    run('agentfs-policy', 'recover', '--manifest', manifest, '--session', api.identity[0],
        '--mount', mount)
    run('agentfs-policy', 'recovery-import', '--generation', generation,
        '--file', base / f'descriptor-{generation}', '--session', api.identity[0],
        '--epoch', api.identity[1], '--mount', mount)
    api.writer_manifest(1, [base / 'writer'])


def publish(target, tag, mode=()):
    return run(base / 'writer', 'publish', mount / f'{target}.{tag}.tmp', mount / target, *mode,
               check=False)


def make_j8(jobs, tag, mode=(), idle=0.0):
    """Each job is one target: JOBS concurrent producers, like make -j8; idle
    is the longest random pause before each job (the time a make spends
    elsewhere), which leaves windows in which a checkpoint can quiesce."""
    def job(item):
        if idle:
            time.sleep(random.uniform(0, idle))
        return item[1], publish(item[1], f'{tag}{item[0]}', mode)
    with concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
        return list(pool.map(job, enumerate(jobs)))


def check_tree(allow_temporary=()):
    names = sorted(os.listdir(mount / 'obj'))
    expected = sorted({Path(t).name for t in TARGETS} | set(allow_temporary))
    assert names == expected, (names, expected)
    for target in TARGETS:
        assert (mount / target).read_bytes() == PUBLISHED, target
        assert not (state['upper'] / target).exists(), target


# First build: every output is a publish onto a new name, then admitted.
api.writer_scope('begin', 1)
for target, result in make_j8(TARGETS, 'first'):
    assert result.returncode == 0, (target, result.stderr)
api.writer_scope('end', 1)
records = api.records(flags=1)
for target in TARGETS:
    assert not records[target]['flags'] & BAD and records[target]['presence'] == 1, records[target]
    run('agentfs-policy', 'add', '--file', target, mount)
    assert (sidecar / target).read_bytes() == PUBLISHED
generation, _ = checkpoint()
ack(generation, 1)
admitted = generation

# Incremental builds: JOBS producers move new objects into the sidecar.
api.writer_scope('begin', 2)
jobs = [random.choice(TARGETS) for _ in range(JOBS * ROUNDS)]
results = make_j8(jobs, 'inc')
failed = [(t, r.stderr) for t, r in results if r.returncode]
assert not failed, failed[:4]
api.writer_scope('end', 2)
records = api.records(flags=1)
for target in TARGETS:
    assert not records[target]['flags'] & BAD, records[target]
check_tree()
generation, _ = checkpoint()
ack(generation, 2)
print(f'PASS concurrent publishes into the sidecar: {len(jobs)} renames by {JOBS} producers', flush=True)

# The same with checkpoints racing them. Publishers write, close, linger 20 ms
# and rename, pausing up to 300 ms between jobs, as a make -j8 does. Every
# checkpoint attempted while their scope is open is refused (busy: a
# checkpoint is an interval cut and needs the scope ended and drained), so no
# cut can fall between a temporary file's birth and its rename inside a tool;
# the publishes all succeed and the tree stays consistent. A cut between them
# needs a process that outlives its scope, which the deterministic interval
# test published-other-interval-rejected covers.
api.writer_scope('begin', 3)
stop = threading.Event()
outcomes = {'saved': [], 'refused': {}, 'errors': []}


def saver():
    try:
        while not stop.is_set():
            generation, error = checkpoint(check=False)
            if generation is None:
                key = error.strip().splitlines()[-1] if error.strip() else 'unknown'
                outcomes['refused'][key] = outcomes['refused'].get(key, 0) + 1
            else:
                outcomes['saved'].append(generation)
    except BaseException as exc:
        outcomes['errors'].append(repr(exc))


thread = threading.Thread(target=saver)
thread.start()
try:
    results = make_j8([random.choice(TARGETS) for _ in range(JOBS * ROUNDS)], 'race', ('linger',), 0.3)
finally:
    stop.set()
    thread.join(timeout=300)
assert not thread.is_alive(), 'checkpoint loop did not finish'
assert not outcomes['errors'], outcomes['errors']
assert not outcomes['saved'], ('checkpoint cut an open scope', outcomes)
assert outcomes['refused'] and all('busy' in key.lower() for key in outcomes['refused']), outcomes
failed = [r.stderr for _, r in results if r.returncode]
assert not failed, failed[:4]
api.writer_scope('end', 3)
records = api.records(flags=1)
for target in TARGETS:
    assert not records[target]['flags'] & BAD, records[target]
check_tree()
generation, error = checkpoint(check=False)
assert generation is not None, error
ack(generation, 3)
print(f'PASS publishes while checkpoints are refused in their open scope: {len(results)} renames, '
      f'refused {outcomes["refused"]}', flush=True)

# Rebuild everything after a restore to the admitting generation: each new
# object moves into the sidecar under the restore's mask.
restore(admitted, TARGETS)
for target in TARGETS:
    assert not (mount / target).exists(), target
api.writer_scope('begin', 4)
for target, result in make_j8(TARGETS, 'rebuild'):
    assert result.returncode == 0, (target, result.stderr)
api.writer_scope('end', 4)
records = api.records(flags=1)
for target in TARGETS:
    assert not records[target]['flags'] & BAD, records[target]
    assert (sidecar / target).read_bytes() == PUBLISHED
check_tree()
generation, error = checkpoint(check=False)
assert generation is not None, error
ack(generation, 4)
print('PASS concurrent rebuild into the sidecar after restore', flush=True)
PY
