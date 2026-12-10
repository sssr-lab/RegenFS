#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Review regressions: independent real mounts, native writer, direct evidence ABI.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
TOOLS=$(cd "$(dirname "$0")" && pwd)
BASE=$(mktemp -d /tmp/agentfs-agentfs-regressions.XXXXXX)
trap 'rm -rf "$BASE"' EXIT
cc -O2 -Wall -Wextra -Werror "$TOOLS/agentfs-test-writer.c" -o "$BASE/writer"
# Match source JSON/EXPORT_ALL support independently of the running kernel.
# AGENTFS_POLICY_BIN selects a separately deployed matched CLI when desired.
POLICY_BIN=${AGENTFS_POLICY_BIN:-$BASE/agentfs-policy}
if [ -z "${AGENTFS_POLICY_BIN:-}" ]; then
    cc -O2 -Wall -Wextra -Werror "$TOOLS/../../tools/agentfs-policy.c" -o "$POLICY_BIN"
fi
python3 - "$TOOLS" "$BASE" "$POLICY_BIN" <<'PY'
import contextlib
import importlib.util
import json
import mmap
import os
from pathlib import Path
import subprocess
import sys
import traceback

spec = importlib.util.spec_from_file_location('agentfs', Path(sys.argv[1]) / 'agentfs-test-api.py')
agentfs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agentfs)
base, policy = Path(sys.argv[2]), sys.argv[3]
writer = base / 'writer'
EXPORT_ALL = 1

@contextlib.contextmanager
def mount_case(name):
    directory = base / name
    for part in ('lower', 'upper', 'work', 'sidecar', 'sidecar-work', 'mnt'):
        (directory / part).mkdir(parents=True)
    options = ','.join(f'{key}={directory / path}' for key, path in (
        ('lowerdir', 'lower'), ('upperdir', 'upper'), ('workdir', 'work'),
        ('sidecar', 'sidecar'), ('sidecar_workdir', 'sidecar-work')))
    subprocess.run(['mount', '-t', 'overlay', 'overlay', '-o', options,
                    str(directory / 'mnt')], check=True)
    try:
        yield directory, agentfs.API(directory / 'mnt')
    finally:
        subprocess.run(['umount', str(directory / 'mnt')], check=True)

def cli(mount, *arguments, ok=True):
    result = subprocess.run([policy, *arguments, os.fspath(mount)], capture_output=True)
    if ok:
        assert result.returncode == 0, (arguments, result.returncode, result.stdout, result.stderr)
    return result

def native(mount, operation, path):
    subprocess.run([os.fsencode(writer), os.fsencode(operation),
                    os.fsencode(mount) + b'/' + os.fsencode(path)], check=True)

def enable(api):
    api.enable()
    api.writer_manifest(1, [writer])

def all_records(api):
    records, cursor = {}, 0
    while True:
        page = api.call(20, agentfs.Evidence(cursor=cursor, max_entries=16, flags=EXPORT_ALL))
        for record in page.entries[:page.returned]:
            assert record.root_id > cursor, (cursor, record.root_id)
            assert record.root_id not in records, record.root_id
            records[record.root_id] = record
        if not page.returned:
            return {bytes(r.path): r for r in records.values()}
        assert page.next_cursor > cursor, (cursor, page.next_cursor)
        cursor = page.next_cursor

def denied(mount, kind, path):
    result = cli(mount, 'add', kind, path, ok=False)
    assert result.returncode != 0, ('unsafe ADD accepted', kind, path, result.stdout)
    # A parser or missing-ioctl failure does not establish admission enforcement.
    assert b'Usage:' not in result.stderr and b'Inappropriate ioctl' not in result.stderr, result.stderr
    state = json.loads(cli(mount, 'query', kind, path).stdout)
    assert state['desired_owner'] == 'upper' and state['state'] != 1, state

def tombstone(directory, api, recreate):
    mount = directory / 'mnt'
    (mount / 'out').mkdir()
    (mount / 'out/a').write_text('old unobserved bytes')
    enable(api)
    api.writer_scope('begin', 1)
    (mount / 'out/a').unlink()  # Foreign mutation of an old unowned file.
    api.writer_scope('end', 1)
    api.writer_scope('ack', 1)
    (mount / 'out').rmdir()  # Outside scope: unowned parent is unobserved.
    api.writer_scope('begin', 2)
    native(mount, 'mkdir', 'out')
    if recreate:
        native(mount, 'write', 'out/a')
    api.writer_scope('end', 2)
    denied(mount, '--subtree', 'out')
    if recreate:
        assert (directory / 'upper/out/a').read_text() == 'producer\n'
    else:
        assert not (mount / 'out/a').exists()

def untouched_export(directory, api):
    mount = directory / 'mnt'
    (mount / 'unrelated').write_bytes(bytes(4096))
    assert api.caps().mutation_seq == 0
    cli(mount, 'add', '--file', 'untouched')
    before = api.caps()
    assert before.mutation_seq == 0, 'route reservation manufactured mutation freshness'
    r = all_records(api)[b'untouched']
    assert r.flags & agentfs.PROTECTED and r.last_mutation_seq == 0, (r.flags, r.last_mutation_seq)
    # Mapping setup loses future write provenance, but is not a successful
    # content mutation. Fence admission through H without tainting an unrelated route.
    with open(mount / 'unrelated', 'r+b') as file:
        with mmap.mmap(file.fileno(), 4096, access=mmap.ACCESS_WRITE):
            pass
    after = api.caps()
    assert after.health_seq > before.health_seq, (before.health_seq, after.health_seq)
    assert after.mutation_seq == before.mutation_seq, (before.mutation_seq, after.mutation_seq)
    r = all_records(api)[b'untouched']
    assert r.flags & agentfs.PROTECTED and not r.flags & agentfs.TAINTED, r.flags
    assert after.status & 1, 'path-local gap failed to fence new admission'
    # The affected route still must PIN before save, even for producer mmap.
    cli(mount, 'add', '--file', 'unrelated')
    with open(mount / 'unrelated', 'r+b') as file:
        with mmap.mmap(file.fileno(), 4096, access=mmap.ACCESS_WRITE):
            pass
    r = all_records(api)[b'unrelated']
    assert r.flags & agentfs.TAINTED, r.flags

def protected_reuse(directory, api):
    mount = directory / 'mnt'
    for i in range(300):
        path = f'absent-{i}'
        cli(mount, 'add', '--file', path)
        active = api.caps()
        assert active.nr_protected == 1, (i, active.nr_protected)
        cli(mount, 'remove', '--file', path)
        inactive = api.caps()
        assert inactive.nr_protected == 0, (i, inactive.nr_protected)
        assert inactive.mutation_seq == 0, (i, inactive.mutation_seq)
    cli(mount, 'add', '--file', 'still-available')
    assert api.caps().nr_protected == 1

def byte_paths(directory, api):
    mount = directory / 'mnt'
    enable(api)
    api.writer_scope('begin', 1)
    names = ['é'.encode('utf-8'), b'invalid-\xff']
    for name in names:
        native(mount, 'write', name)
    api.writer_scope('end', 1)
    # Decode the entire CLI output strictly: no invalid UTF-8 or malformed JSON.
    page = json.loads(cli(mount, 'evidence').stdout.decode('utf-8'))
    by_bytes = {bytes.fromhex(entry['path_hex']): entry for entry in page['entries']}
    for name in names:
        entry = by_bytes[name]
        assert bytes.fromhex(entry['path_hex']) == name
        if name == names[0]:
            assert entry['path'] == 'é', entry
        query = json.loads(cli(mount, 'query', '--file', name).stdout)
        assert query['desired_owner'] == 'upper', query
        cli(mount, 'pin', '--file', bytes.fromhex(entry['path_hex']))
        raw_path = os.fsencode(directory / 'upper') + b'/' + name
        with open(raw_path, 'rb') as file:
            assert file.read() == b'producer\n'
    assert set(os.listdir(os.fsencode(mount))) == set(names)

def narrow_pin_full(directory, api):
    mount = directory / 'mnt'
    for i in range(128):
        root = mount / f'route-{i}'
        (root / 'keep').mkdir(parents=True)
        (root / 'keep/note').write_text(f'keep {i}')
        (root / 'artifact').write_text(f'artifact {i}')
        cli(mount, 'add', '--subtree', root.name)
    cli(mount, 'pin', '--subtree', 'route-0/keep')
    status = json.loads(cli(mount, 'status').stdout)
    assert status['nr_rules'] == 128, status
    root = json.loads(cli(mount, 'query', '--subtree', 'route-0').stdout)
    assert root['pinned'] == 1 and root['desired_owner'] == 'upper', root
    assert (directory / 'upper/route-0/keep/note').read_text() == 'keep 0'
    assert (directory / 'upper/route-0/artifact').read_text() == 'artifact 0'
    assert not (directory / 'sidecar/route-0').exists()
    assert (directory / 'sidecar/route-1/artifact').read_text() == 'artifact 1'

def recovered_pin_only(directory, api):
    mount = directory / 'mnt'
    (directory / 'sidecar/recovered').write_text('preserve recovered bytes')
    manifest = directory / 'routes.json'
    manifest.write_text(json.dumps({
        'session_id': api.identity[0], 'epoch': 0,
        'committed_routes': [{'operation': 'add', 'scope': 'file',
            'path': 'recovered', 'owner': 'sidecar', 'request_id': '0000000000000010'}],
        'unresolved_intents': []}))
    subprocess.run([policy, 'recover', '--manifest', str(manifest), '--session',
        str(api.identity[0]), '--mount', str(mount)], check=True, stdout=subprocess.DEVNULL)
    # Fence is installed while CONFIG is still off, so an intervening restore
    # cannot erase it merely by resetting the run-local recovery_done bit.
    assert api.caps().status & 1, 'recovery failed to install persistent admission fence'
    r = all_records(api)[b'recovered']
    assert r.routing_state == 1 and r.last_mutation_seq == 0, r.routing_state
    enable(api); api.writer_scope('begin', 1)
    native(mount, 'write', 'fresh')
    api.writer_scope('end', 1)
    denied(mount, '--file', 'fresh')
    cli(mount, 'pin', '--file', 'recovered')
    assert (directory / 'upper/recovered').read_text() == 'preserve recovered bytes'

def foreign_copy_range(directory, api):
    mount = directory / 'mnt'
    (mount / 'source').write_bytes(b'copied foreign bytes')
    (mount / 'destination').write_bytes(b'x' * 20)
    enable(api)
    api.writer_scope('begin', 1)
    before = api.caps().mutation_seq
    with open(mount / 'source', 'rb') as source, open(mount / 'destination', 'r+b') as dest:
        assert os.copy_file_range(source.fileno(), dest.fileno(), 20) == 20
    record = api.records()['destination']
    assert record['last_mutation_seq'] > before and record['first_foreign_seq'] > before, record
    assert (record['flags'] & (agentfs.FOREIGN | agentfs.TAINTED) ==
            agentfs.FOREIGN | agentfs.TAINTED), record
    assert (mount / 'destination').read_bytes() == b'copied foreign bytes'
    api.writer_scope('end', 1)
    denied(mount, '--file', 'destination')


def namespace_replacement(directory, api, variant):
    mount = directory / 'mnt'
    enable(api)
    api.writer_scope('begin', 1)
    kind = '--file' if variant == 'file-rename-over' else '--subtree'
    native(mount, 'write' if kind == '--file' else 'mkdir', 'target')
    first = api.records()['target']
    if variant in ('producer-recreate', 'foreign-recreate'):
        native(mount, 'rmdir', 'target')
        native(mount, 'mkdir', 'target')
    else:
        native(mount, 'write' if kind == '--file' else 'mkdir', 'replacement')
        if kind == '--subtree':
            native(mount, 'write', 'replacement/child')
        subprocess.run([str(writer), 'rename', str(mount / 'replacement'),
                        str(mount / 'target')], check=True)
    replaced = api.records()['target']
    assert replaced['root_id'] == first['root_id'], replaced
    if variant == 'file-rename-over':
        # Another producer process renames a clean file of the scope's
        # producers over target (kernel 0009, the general rule): a producer
        # rebirth of the name over the deletion of its first incarnation.
        born = agentfs.BORN | agentfs.COMPLETE
        assert replaced['flags'] & born == born, replaced
        assert not replaced['flags'] & (agentfs.TAINTED | agentfs.AMBIGUOUS), replaced
        assert replaced['incarnation'] == first['incarnation'] + 1, replaced
        api.writer_scope('end', 1)
        cli(mount, 'add', kind, 'target')
        assert (directory / 'sidecar/target').read_bytes() == b'producer\n'
        return
    assert (replaced['flags'] & agentfs.TAINTED and
            not replaced['flags'] & agentfs.COMPLETE), replaced
    if variant == 'producer-recreate':
        native(mount, 'mkdir', 'target/new')
        native(mount, 'write', 'target/new/child')
    elif kind == '--subtree':
        # Existing-child write after directory rename tests pre-d_move handling;
        # no intervening create may repair an incorrectly retained old dentry.
        (mount / 'target/child').write_text('foreign descendant')
    after = api.records()['target']
    if kind == '--subtree':
        assert after['last_mutation_seq'] > replaced['last_mutation_seq'], after
        if variant != 'producer-recreate':
            assert after['first_foreign_seq'] > replaced['last_mutation_seq'], after
    api.writer_scope('end', 1)
    denied(mount, kind, 'target')


def absence_boundary(directory, api, boundary):
    mount = directory / 'mnt'
    enable(api)
    api.writer_scope('begin', 1)
    native(mount, 'mkdir', 'deleted')
    native(mount, 'rmdir', 'deleted')
    native(mount, 'write', 'clean')
    # PIN filtering no longer hides replacement: agentfs keeps path records without
    # park/rebind references, and retains the negative history across controls.
    (mount / 'tainted').write_text('foreign')
    (mount / 'tainted').unlink()
    before = api.records()
    api.writer_scope('end', 1)
    cli(mount, 'add', '--file', 'clean')
    if boundary == 'commit':
        cli(mount, 'pin', '--file', 'unrelated-pin')
    else:
        api.writer_scope('ack', 1)
        (directory / 'next-upper').mkdir()
        (directory / 'next-work').mkdir()
        generation = int(subprocess.check_output(
            ['agentfs-checkpoint', str(mount), str(directory / 'next-upper'),
             str(directory / 'next-work'), str(directory / 'upper')], text=True))
        cli(mount, 'recovery-export', '--generation', str(generation), '--file',
            str(directory / 'descriptor'), '--session', str(api.identity[0]),
            '--epoch', str(api.identity[1]), '--mount')
        api.boundary_ack(generation)
    # Boundary sentinels have M=0; full export includes their coverage state.
    after = api.records(flags=1)
    if boundary == 'commit':
        for path in before:
            assert after[path]['last_mutation_seq'] == before[path]['last_mutation_seq'], (path, after[path])
        assert after['deleted']['presence'] == after['tainted']['presence'] == 2
        assert after['tainted']['first_foreign_seq'] == before['tainted']['first_foreign_seq'] > 0
        api.writer_scope('ack', 1)
    else:
        assert 'deleted' not in after and 'tainted' not in after
        assert after['clean']['flags'] == agentfs.PROTECTED | agentfs.COMPLETE
    assert not after['clean']['flags'] & agentfs.TAINTED, after['clean']
    api.writer_scope('begin', 2)
    for path in ('never', 'deleted', 'tainted'):
        native(mount, 'mkdir', path)
        native(mount, 'write', path + '/child')
    api.writer_scope('end', 2)
    cli(mount, 'add', '--subtree', 'never')
    assert (directory / 'sidecar/never/child').read_bytes() == b'producer\n'
    # Only the durable checkpoint boundary relaxes historical path rejection.
    for path in ('deleted', 'tainted'):
        if boundary == 'commit':
            denied(mount, '--subtree', path)
        else:
            cli(mount, 'add', '--subtree', path)
            assert (directory / 'sidecar' / path / 'child').read_bytes() == b'producer\n'
    if boundary == 'commit':
        assert api.records()['tainted']['first_foreign_seq'] == before['tainted']['first_foreign_seq']


def stale_evidence_entrypoints(directory, api):
    import errno
    mount = directory / 'mnt'
    old_session, old_epoch = api.identity
    for field in ('session', 'epoch'):
        args = ['--session', str(old_session + (field == 'session')),
                '--epoch', str(old_epoch + (field == 'epoch'))]
        for command in (['caps'], ['enable'], ['manifest', '1'],
                        ['writer-scope-begin', '1', '1'], ['writer-scope-end', '1', '1'],
                        ['writer-scope-ack', '1', '1'], ['evidence'], ['telemetry']):
            result = cli(mount, *command, *args, ok=False)
            assert result.returncode == 1 and b'Stale file handle' in result.stderr, result
    # CLI probes CAPS first; test each actual ioctl's identity guard directly too.
    for index in (0, 1):
        api.identity = (old_session + (index == 0), old_epoch + (index == 1))
        for nr, request in ((15, agentfs.Caps()), (16, agentfs.Config(flags=1)),
                            (17, agentfs.WriterManifest(writer_policy_version=1)),
                            (18, agentfs.WriterScope(scope_id=1, writer_policy_version=1)),
                            (19, agentfs.WriterScope(scope_id=1, writer_policy_version=1)),
                            (20, agentfs.Evidence()),
                            (21, agentfs.WriterScope(scope_id=1, writer_policy_version=1)),
                            (22, agentfs.Telemetry())):
            try:
                api.call(nr, request)
            except OSError as exc:
                assert exc.errno == errno.ESTALE, (nr, exc)
            else:
                raise AssertionError(('stale evidence identity accepted', nr, index))
    api.identity = (old_session, old_epoch)


def recovery_after_scope(directory, api):
    mount = directory / 'mnt'
    manifest = directory / 'empty.json'
    manifest.write_text(json.dumps({'session_id': api.identity[0], 'epoch': 0,
                                   'committed_routes': [], 'unresolved_intents': []}))
    enable(api)
    api.writer_scope('begin', 1)
    for phase in ('active', 'sealed', 'acked'):
        result = cli(mount, 'recover', '--manifest', str(manifest),
                     '--session', str(api.identity[0]), '--mount', ok=False)
        assert result.returncode == 1 and b'Device or resource busy' in result.stderr, result
        if phase == 'active':
            api.writer_scope('end', 1)
        elif phase == 'sealed':
            api.writer_scope('ack', 1)


def native_aliases(directory, api, variant):
    mount = directory / 'mnt'
    enable(api)
    api.writer_scope('begin', 1)
    if variant in ('same-subtree', 'cross-subtrees', 'outside-subtree'):
        native(mount, 'mkdir', 'tree')
        source = 'tree/source'
        watched = ['tree']
        if variant == 'same-subtree':
            destination = 'tree/alias'
        elif variant == 'cross-subtrees':
            native(mount, 'mkdir', 'other')
            destination = 'other/alias'
            watched.append('other')
        else:
            destination = 'outside'
            watched.append(destination)
    else:
        source, destination, watched = 'source', 'alias', ['source', 'alias']
    native(mount, 'write', source)
    subprocess.run([str(writer), 'link', str(mount / source), str(mount / destination)], check=True)
    assert (mount / source).stat().st_ino == (mount / destination).stat().st_ino
    before = api.records()
    native(mount, 'write', destination)
    records = api.records()
    owner = destination.split('/')[0]
    assert records[owner]['last_mutation_seq'] > before[owner]['last_mutation_seq']
    if variant == 'same-subtree':
        # A producer's link inside one clean subtree range (kernel 0009):
        # the range moves as a whole, both names with it.
        api.writer_scope('end', 1)
        r = api.records()['tree']
        born = agentfs.BORN | agentfs.COMPLETE
        assert r['flags'] & born == born and not r['flags'] & (agentfs.UNSUPPORTED | agentfs.TAINTED), r
        cli(mount, 'add', '--subtree', 'tree')
        sidecar = directory / 'sidecar/tree'
        assert (sidecar / 'source').stat().st_ino == (sidecar / 'alias').stat().st_ino
        assert (sidecar / 'source').read_bytes() == b'producer\nproducer\n'
        return
    if variant == 'exact-files':
        # A producer's link of a clean object of the scope (kernel 0009):
        # both names are producer births of one object, admitted only
        # together, never one alone.
        api.writer_scope('end', 1)
        records = api.records()
        born = agentfs.BORN | agentfs.COMPLETE
        for path in watched:
            r = records[path]
            assert r['flags'] & born == born and not r['flags'] & (agentfs.UNSUPPORTED | agentfs.TAINTED), r
            denied(mount, '--file', path)
        assert (mount / source).read_bytes() == b'producer\nproducer\n'
        return
    for path in watched:
        r = records[path]
        assert (r['flags'] & (agentfs.UNSUPPORTED | agentfs.TAINTED) ==
                agentfs.UNSUPPORTED | agentfs.TAINTED), r
        assert not r['flags'] & (agentfs.COMPLETE | agentfs.FOREIGN), r
        assert r['first_foreign_seq'] == 0 and r['last_producer_scope'] == 1, r
    api.writer_scope('end', 1)
    for path in watched:
        denied(mount, '--subtree' if path in ('tree', 'other') else '--file', path)
    assert (mount / source).read_bytes() == b'producer\nproducer\n'


def initial_capacity(directory, api):
    before = api.caps()
    assert before.mutation_seq == before.nr_optional == before.nr_protected == before.status == 0
    assert before.optional_budget > 0 and before.protected_budget > 0
    assert before.optional_allocated <= before.optional_budget
    assert before.protected_allocated <= before.protected_budget
    enable(api)
    api.writer_scope('begin', 1)
    native(directory / 'mnt', 'write', 'one')
    after = api.caps()
    assert after.nr_optional == 1 and after.nr_protected == 0
    assert after.optional_allocated > before.optional_allocated
    assert after.optional_allocated <= after.optional_budget == before.optional_budget
    assert after.protected_budget == before.protected_budget
    api.writer_scope('end', 1)
    api.writer_scope('ack', 1)


def canonical_cli_lifecycle(directory, api):
    mount = directory / 'mnt'
    caps = json.loads(cli(mount, 'caps').stdout)
    assert caps['version'] == 2 and caps['enabled'] == 0, caps
    identity = ['--session', str(caps['session_id']),
                '--epoch', str(caps['observation_epoch'])]
    cli(mount, 'enable', *identity)
    st = writer.stat()
    writer_id = f'{os.major(st.st_dev)}:{os.minor(st.st_dev)}:{st.st_ino}'
    cli(mount, 'manifest', '1', '--writer', writer_id, *identity)
    scope = json.loads(cli(mount, 'writer-scope-begin', '1', '1', *identity).stdout)
    assert scope['scope_id'] == scope['writer_policy_version'] == 1
    native(mount, 'write', 'output')
    cli(mount, 'writer-scope-end', '1', '1', *identity)
    evidence = json.loads(cli(mount, 'evidence', '--all', *identity).stdout)
    r = next(r for r in evidence['entries'] if r['path'] == 'output')
    assert r['last_producer_scope'] == 1 and r['flags'] & agentfs.COMPLETE, r
    telemetry = json.loads(cli(mount, 'telemetry', *identity).stdout)
    assert telemetry['scope_id'] == 1 and telemetry['totals']['producer'] > 0, telemetry
    cli(mount, 'add', '--file', 'output')
    cli(mount, 'writer-scope-ack', '1', '1', *identity)
    assert (directory / 'sidecar/output').read_bytes() == b'producer\n'


cases = [
    ('canonical-cli-evidence-lifecycle', canonical_cli_lifecycle),
    ('initial-and-active-capacity-accounting', initial_capacity),
    ('foreign-copy-file-range', foreign_copy_range),
    ('stale-evidence-entrypoints', stale_evidence_entrypoints),
    ('recovery-after-scope-rejected', recovery_after_scope),
    ('absence-across-commit', lambda d, a: absence_boundary(d, a, 'commit')),
    ('absence-across-checkpoint', lambda d, a: absence_boundary(d, a, 'checkpoint')),

    ('child-tombstone-recreated', lambda d, a: tombstone(d, a, True)),
    ('child-tombstone-absent', lambda d, a: tombstone(d, a, False)),
    ('zero-mutation-full-export-health', untouched_export),
    ('recovered-evidence-is-pin-only', recovered_pin_only),
    ('protected-reservation-reuse-300', protected_reuse),
    ('unicode-byte-path-roundtrip', byte_paths),
    ('narrow-pin-at-128-routes', narrow_pin_full),
] + [('native-hardlink-' + variant, lambda d, a, variant=variant: native_aliases(d, a, variant))
     for variant in ('same-subtree', 'cross-subtrees', 'outside-subtree', 'exact-files')] + [('replacement-' + variant, lambda d, a, variant=variant: namespace_replacement(d, a, variant))
     for variant in ('producer-recreate', 'foreign-recreate', 'file-rename-over', 'directory-rename-over')]
failures = []
for name, test in cases:
    try:
        with mount_case(name) as (directory, api):
            test(directory, api)
        print('PASS:', name, flush=True)
    except Exception as exc:
        failures.append(name)
        print('FAIL:', name, repr(exc), flush=True)
        traceback.print_exc()
print(f'evidence regressions: {len(cases) - len(failures)}/{len(cases)} passed', flush=True)
if failures:
    print('Failed cases:', ', '.join(failures), flush=True)
    raise SystemExit(1)
PY
