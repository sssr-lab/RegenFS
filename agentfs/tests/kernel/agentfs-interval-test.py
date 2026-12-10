#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real-mount interval regressions, including the checkpoint-cut behavior."""
import contextlib
import ctypes as C
import errno
import importlib.util
import json
import mmap
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import traceback

spec = importlib.util.spec_from_file_location('agentfs', Path(__file__).with_name('agentfs-test-api.py'))
agentfs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agentfs)
base = Path(sys.argv[1])
policy = os.environ.get('AGENTFS_POLICY_BIN', 'agentfs-policy')
BAD = agentfs.FOREIGN | agentfs.TAINTED | agentfs.UNKNOWN | agentfs.UNSUPPORTED | agentfs.AMBIGUOUS | agentfs.GAP


def command(*args, ok=True):
    result = subprocess.run([str(x) for x in args], capture_output=True, text=True)
    if ok:
        assert result.returncode == 0, (args, result.stdout, result.stderr)
    return result


def rejected(fn, codes):
    try:
        fn()
    except OSError as exc:
        assert exc.errno in codes, exc
    else:
        raise AssertionError('operation unexpectedly accepted')


class Case:
    def __init__(self, directory):
        self.directory = directory
        self.mount = directory / 'mnt'
        self.upper = directory / 'upper'
        self.serial = 0
        self.api = agentfs.API(self.mount)
        self.api.enable()
        self.api.writer_manifest(1, [base / 'writer'])

    def records(self):
        return self.api.records(flags=1)

    def native(self, name, operation='write'):
        command(base / 'writer', operation, self.mount / name)

    def route(self, name, operation='add', kind='file', allowed=True):
        result = command(policy, operation, '--' + kind, name, self.mount, ok=allowed)
        if not allowed:
            assert result.returncode != 0, ('unsafe route accepted', name)
            assert 'Usage:' not in result.stderr and 'Inappropriate ioctl' not in result.stderr, result.stderr
            assert not (self.directory / 'sidecar' / name).exists(), name

    def checkpoint(self, allowed=True):
        self.serial += 1
        upper = self.directory / f'upper-{self.serial}'
        work = self.directory / f'work-{self.serial}'
        upper.mkdir()
        work.mkdir()
        result = command('agentfs-checkpoint', self.mount, upper, work, self.upper, ok=allowed)
        if not allowed:
            assert result.returncode != 0, 'unsafe checkpoint accepted'
            return
        self.upper = upper
        return int(result.stdout.strip())

    def ack(self, generation, scope=None):
        # Userspace durable export precedes the explicit generation-bound ACK.
        descriptor = self.directory / f'descriptor-{generation}'
        command(policy, 'recovery-export', '--generation', generation,
                '--file', descriptor, '--session', self.api.identity[0],
                '--epoch', self.api.identity[1], '--mount', self.mount)
        acknowledgement = self.api.boundary_ack(generation)
        if scope is not None:
            self.api.writer_scope('ack', scope)
        return acknowledgement

    def restore(self, generation, routes=(), import_descriptor=True, clean_sidecar=True):
        self.serial += 1
        upper = self.directory / f'restore-upper-{self.serial}'
        work = self.directory / f'restore-work-{self.serial}'
        upper.mkdir()
        work.mkdir()
        payload = self.directory / 'target-routes'
        payload.write_bytes(b''.join(
            struct.pack('=IIII256s', 1 if operation == 'add' else 3,
                        1 if kind == 'file' else 2, len(name.encode()) + 1,
                        0, name.encode() + b'\0')
            for name, operation, kind in routes))
        command('agentfs-restore', self.mount, generation, upper, work,
                '--routes-file', payload)
        self.upper = upper
        # Restore leaves unversioned sidecar cleanup to privileged userspace.
        if clean_sidecar:
            for path in (self.directory / 'sidecar').iterdir():
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)
                else:
                    path.unlink()
        self.api = agentfs.API(self.mount)
        manifest = self.directory / 'recover-routes.json'
        manifest.write_text(json.dumps({
            'session_id': self.api.identity[0], 'epoch': 1,
            'committed_routes': [dict(path=name, operation=operation, scope=kind,
                owner='sidecar' if operation == 'add' else 'upper',
                request_id=f'{index:016x}')
                for index, (name, operation, kind) in enumerate(routes, 1)],
            'unresolved_intents': []}))
        command(policy, 'recover', '--manifest', manifest,
                '--session', self.api.identity[0], '--mount', self.mount)
        if import_descriptor:
            command(policy, 'recovery-import', '--generation', generation,
                    '--file', self.directory / f'descriptor-{generation}',
                    '--session', self.api.identity[0], '--epoch', self.api.identity[1],
                    '--mount', self.mount)
            self.api.writer_manifest(1, [base / 'writer'])

    def admit(self, name='output', kind='file'):
        self.api.writer_scope('begin', 1)
        if kind == 'subtree':
            self.native(name, 'mkdir')
            self.native(name + '/child')
        else:
            self.native(name)
        self.api.writer_scope('end', 1)
        self.route(name, kind=kind)


@contextlib.contextmanager
def mount_case(name, extra_options=(), lower=None):
    directory = base / name
    for part in ('lower', 'upper', 'work', 'sidecar', 'sidecar-work', 'mnt'):
        (directory / part).mkdir(parents=True)
    for path, content in (lower or {}).items():
        (directory / 'lower' / path).parent.mkdir(parents=True, exist_ok=True)
        (directory / 'lower' / path).write_text(content)
    options = ','.join(f'{key}={directory / part}' for key, part in (
        ('lowerdir', 'lower'), ('upperdir', 'upper'), ('workdir', 'work'),
        ('sidecar', 'sidecar'), ('sidecar_workdir', 'sidecar-work')))
    options = ','.join((options, *extra_options))
    command('mount', '-t', 'overlay', 'overlay', '-o', options, directory / 'mnt')
    try:
        yield Case(directory)
    finally:
        command('umount', directory / 'mnt')


def rebirth(case):
    a = case.api
    a.writer_scope('begin', 1)
    (case.mount / 'x').write_text('foreign')
    (case.mount / 'x').unlink()
    a.writer_scope('end', 1)
    old = case.records()['x']
    generation = case.checkpoint()
    assert 'x' not in case.records(), 'published interval still exports old optional tombstone'
    case.ack(generation, 1)
    a.writer_scope('begin', 2)
    case.native('x')
    a.writer_scope('end', 2)
    new = case.records()['x']
    assert new['root_id'] != old['root_id']
    assert new['flags'] & (agentfs.BORN | agentfs.COMPLETE) == agentfs.BORN | agentfs.COMPLETE
    assert not new['flags'] & BAD
    case.route('x')
    assert (case.directory / 'sidecar/x').read_bytes() == b'producer\n'


def same_interval(case):
    a = case.api
    a.writer_scope('begin', 1)
    (case.mount / 'x').write_text('foreign')
    (case.mount / 'x').unlink()
    a.writer_scope('end', 1)
    a.writer_scope('ack', 1)
    assert case.records()['x']['flags'] & agentfs.TAINTED
    a.writer_scope('begin', 2)
    case.native('x')
    a.writer_scope('end', 2)
    case.route('x', allowed=False)
    assert (case.mount / 'x').read_bytes() == b'producer\n'


def existing_object(case, operation):
    a = case.api
    a.writer_scope('begin', 1)
    (case.mount / 'x').write_text('PRECIOUS\n')
    a.writer_scope('end', 1)
    generation = case.checkpoint()
    case.ack(generation, 1)
    a.writer_scope('begin', 2)
    case.native('x', operation)
    a.writer_scope('end', 2)
    case.route('x', allowed=False)
    assert case.records()['x']['flags'] & agentfs.UNKNOWN
    expected = {'write': b'PRECIOUS\nproducer\n', 'truncate': b'', 'partial': b'XRECIOUS\n'}
    assert (case.mount / 'x').read_bytes() == expected[operation]


LOWER_X = 'image-built incarnation\n'


def scoped_deletion(case, trusted, origin):
    # GNU as/ld unlink an existing output before writing it; makefiles run
    # "rm -f" before ar. Deletion of an earlier incarnation, by a producer or
    # a foreign process, then a producer birth is a fresh birth.
    if origin == 'upper':
        (case.mount / 'x').write_text(LOWER_X)
    assert (case.mount / 'x').read_text() == LOWER_X
    before = case.checkpoint()
    case.ack(before)
    case.api.writer_scope('begin', 1)
    if trusted:
        case.native('x', 'unlink')
    else:
        (case.mount / 'x').unlink()
    case.native('x')
    case.api.writer_scope('end', 1)
    record = case.records()['x']
    born = agentfs.BORN | agentfs.COMPLETE
    assert record['flags'] & born == born and not record['flags'] & BAD, record
    assert record['presence'] == 1 and record['last_producer_scope'] == 1, record
    # The foreign deletion stays on record for audit only.
    assert bool(record['first_foreign_seq']) != trusted, record
    case.route('x')
    assert (case.directory / 'sidecar/x').read_bytes() == b'producer\n'
    assert not (case.upper / 'x').exists()
    assert (case.mount / 'x').read_bytes() == b'producer\n'
    after = case.checkpoint()
    case.ack(after, 1)
    # Under the route the older version is hidden, not revived.
    case.restore(after, [('x', 'add', 'file')])
    assert not (case.mount / 'x').exists() and 'x' not in os.listdir(case.mount)
    # Before the admission the older version is that generation's content.
    case.restore(before, [])
    assert (case.mount / 'x').read_text() == LOWER_X


def lower_alias_rebirth(case):
    # Overlayfs breaks lower hardlinks on copy-up: another name of the deleted
    # object is its own file. It keeps the old bytes beside the new inode.
    os.link(case.mount / 'x', case.mount / 'alias')
    before = case.checkpoint()
    case.ack(before)
    case.api.writer_scope('begin', 1)
    case.native('x', 'unlink')
    case.native('x')
    case.api.writer_scope('end', 1)
    case.route('x')
    assert (case.mount / 'alias').read_text() == LOWER_X
    after = case.checkpoint()
    case.ack(after, 1)
    case.restore(after, [('x', 'add', 'file')])
    assert not (case.mount / 'x').exists()
    assert (case.mount / 'alias').read_text() == LOWER_X
    case.restore(before, [])
    assert (case.mount / 'x').read_text() == LOWER_X == (case.mount / 'alias').read_text()


def rebirth_rejected(case, variant):
    # Deletion is the only negative event a rebirth may follow or replace.
    generation = case.checkpoint()
    case.ack(generation)
    a = case.api
    a.writer_scope('begin', 1)
    if variant == 'link-before':
        command(base / 'writer', 'link', case.mount / 'x', case.mount / 'alias')
    if variant == 'foreign-write-first':
        with (case.mount / 'x').open('a') as stream:
            stream.write('foreign\n')
    if variant == 'rename-over':
        case.native('tmp')
        command(base / 'writer', 'rename', case.mount / 'tmp', case.mount / 'x')
    else:
        case.native('x', 'unlink')
        if variant == 'foreign-birth':
            (case.mount / 'x').write_text('foreign\n')
        else:
            case.native('x')
    if variant == 'foreign-write-after':
        with (case.mount / 'x').open('a') as stream:
            stream.write('foreign\n')
    elif variant == 'link-after':
        command(base / 'writer', 'link', case.mount / 'x', case.mount / 'alias')
    elif variant == 'deleted-after':
        case.native('x', 'unlink')
    a.writer_scope('end', 1)
    record = case.records()['x']
    if variant == 'deleted-after':
        assert record['presence'] == 2, record
    elif variant == 'link-after':
        # A producer's link of the reborn clean object (0009): x and alias
        # are one object with two names, admitted only together.
        k2_born(record)
        k2_born(case.records()['alias'])
    else:
        assert record['flags'] & agentfs.TAINTED and not record['flags'] & agentfs.COMPLETE, record
    case.route('x', allowed=False)


def unmatched_deletion(case):
    (case.mount / 'x').write_text('old persistent incarnation')
    generation = case.checkpoint()
    case.ack(generation)
    (case.mount / 'x').unlink()
    assert 'x' not in case.records(), 'unmatched deletion unexpectedly claimed observed'
    case.api.writer_scope('begin', 1)
    case.native('x')
    case.api.writer_scope('end', 1)
    case.route('x')


def sentinel(case, kind):
    case.admit(kind=kind)
    generation = case.checkpoint()
    r = case.records()['output']
    assert r['flags'] == agentfs.PROTECTED | agentfs.COMPLETE, r
    for key in ('birth_scope', 'last_mutation_seq', 'last_producer_seq',
                'last_producer_scope', 'first_foreign_seq'):
        assert r[key] == 0, (key, r)
    case.ack(generation, 1)
    generation = case.checkpoint()
    case.ack(generation)
    name = 'output/child' if kind == 'subtree' else 'output'
    (case.mount / name).write_text('FOREIGN\n')
    r = case.records()['output']
    if kind == 'subtree':
        assert r['flags'] & agentfs.COMPLETE and not r['flags'] & agentfs.TAINTED, r
        obligations = case.api.exception_records().values()
        assert any(item['path'] == name for item in obligations), obligations
    else:
        assert r['flags'] & agentfs.TAINTED and r['first_foreign_seq'] > 0, r
    case.checkpoint(allowed=False)
    case.route(name if kind == 'subtree' else 'output', operation='pin',
               kind='file' if kind == 'subtree' else kind)
    generation = case.checkpoint()
    case.ack(generation)
    assert (case.mount / name).read_bytes() == b'FOREIGN\n'


def late_event(case):
    a = case.api
    a.writer_scope('begin', 1)
    (case.mount / 'x').write_text('old foreign')
    a.writer_scope('end', 1)
    old = case.records()['x']
    allocated = a.caps().optional_allocated
    generation = case.checkpoint()
    cut = a.call(23, agentfs.RecoveryDescriptor(generation=generation))
    assert a.caps().optional_allocated == allocated > 0, 'retired bytes freed before durable ACK'
    (case.mount / 'x').write_text('new interval foreign')
    current = case.records()['x']
    assert current['root_id'] != old['root_id'], 'post-publication event reused retired identity'
    assert current['first_foreign_seq'] > old['last_mutation_seq']
    rejected(lambda: a.writer_scope('ack', 1), {errno.EBUSY, errno.EAGAIN})
    rejected(lambda: a.writer_scope('begin', 2), {errno.EBUSY, errno.EAGAIN})
    case.checkpoint(allowed=False)
    rejected(lambda: a.boundary_ack(0), {errno.EINVAL})
    rejected(lambda: a.boundary_ack(generation + 1), {errno.ESTALE})
    assert case.records()['x'] == current
    ack = case.ack(generation, 1)
    assert (ack.mutation_seq, ack.health_seq) == (cut.mutation_seq, cut.health_seq)
    after = case.records()['x']
    assert after['root_id'] == current['root_id']
    assert after['first_foreign_seq'] == current['first_foreign_seq']
    assert after['flags'] & agentfs.TAINTED
    assert a.caps().nr_optional == 1
    a.writer_scope('begin', 2)
    case.native('x', 'unlink')
    case.native('x')
    a.writer_scope('end', 2)
    case.route('x', allowed=False)


def late_route_event(case):
    case.admit()
    generation = case.checkpoint()
    (case.mount / 'output').write_text('late foreign')
    current = case.records()['output']
    assert current['first_foreign_seq'] > 0 and current['flags'] & agentfs.TAINTED
    case.ack(generation, 1)
    after = case.records()['output']
    assert after['first_foreign_seq'] == current['first_foreign_seq']
    assert after['flags'] & agentfs.TAINTED
    case.checkpoint(allowed=False)
    case.route('output', operation='pin')
    generation = case.checkpoint()
    case.ack(generation)
    assert (case.mount / 'output').read_text() == 'late foreign'


def duplicate_boundary_ack(case):
    case.admit()
    generation = case.checkpoint()
    first = case.ack(generation, 1)
    (case.mount / 'output').write_text('post-ack foreign mutation')
    before_record = case.records()['output']
    before_caps = case.api.caps()

    duplicate = case.api.boundary_ack(generation)
    after_record = case.records()['output']
    after_caps = case.api.caps()

    assert (duplicate.mutation_seq, duplicate.health_seq, duplicate.status) == (
        first.mutation_seq, first.health_seq, first.status)
    assert after_record == before_record, 'duplicate ACK consumed next-interval evidence'
    for field in ('mutation_seq', 'health_seq', 'nr_optional', 'nr_protected',
                  'optional_allocated', 'protected_allocated'):
        assert getattr(after_caps, field) == getattr(before_caps, field), field
    case.checkpoint(allowed=False)
    case.route('output', operation='pin')


def child_pin(case):
    a = case.api
    a.writer_scope('begin', 1)
    case.native('output', 'mkdir')
    case.native('output/keep')
    case.native('output/child')
    a.writer_scope('end', 1)
    case.route('output', kind='subtree')
    case.route('output/keep', operation='pin')
    generation = case.checkpoint()
    case.ack(generation, 1)
    (case.mount / 'output/keep').write_text('persistent child')
    assert not case.records()['output']['flags'] & agentfs.TAINTED
    generation = case.checkpoint()
    case.ack(generation)
    (case.mount / 'output/child').write_text('foreign sibling')
    assert not case.records()['output']['flags'] & agentfs.TAINTED
    obligations = case.api.exception_records().values()
    assert any(item['path'] == 'output/child' for item in obligations), obligations
    case.checkpoint(allowed=False)
    case.route('output/child', operation='pin', kind='file')
    generation = case.checkpoint()
    case.ack(generation)
    assert (case.mount / 'output/keep').read_text() == 'persistent child'
    assert (case.mount / 'output/child').read_text() == 'foreign sibling'


def deletion_pin(case):
    case.admit()
    generation = case.checkpoint()
    case.ack(generation, 1)
    (case.mount / 'output').unlink()
    assert case.records()['output']['presence'] == 2
    case.checkpoint(allowed=False)
    case.route('output', operation='pin')
    generation = case.checkpoint()
    case.ack(generation)
    assert not (case.mount / 'output').exists()
    case.api.writer_scope('begin', 2)
    case.native('output')
    case.api.writer_scope('end', 2)
    case.route('output', allowed=False)
    assert (case.mount / 'output').read_bytes() == b'producer\n'


def producer_deletion(case):
    case.admit()
    generation = case.checkpoint()
    case.ack(generation, 1)
    a = case.api
    a.writer_scope('begin', 2)
    case.native('output', 'unlink')
    a.writer_scope('end', 2)
    record = case.records()['output']
    assert record['presence'] == 2 and not record['flags'] & BAD, record
    assert record['last_producer_seq'] == 0, 'deletion manufactured producer content proof'
    assert record['first_foreign_seq'] == 0
    generation = case.checkpoint()
    case.ack(generation, 2)
    case.restore(generation, [('output', 'add', 'file')])
    assert not (case.mount / 'output').exists()
    assert 'output' not in os.listdir(case.mount)
    assert case.records()['output']['flags'] == agentfs.PROTECTED | agentfs.COMPLETE


def admitted_rebuild(case, variant):
    # GNU as/ld unlink an existing nonempty output before creating it again.
    case.admit()
    generation = case.checkpoint()
    case.ack(generation, 1)
    a = case.api
    a.writer_scope('begin', 2)
    if variant == 'foreign-unlink':
        (case.mount / 'output').unlink()
    else:
        case.native('output', 'unlink')
    if variant == 'foreign-birth':
        (case.mount / 'output').write_text('FOREIGN\n')
    else:
        case.native('output')
    a.writer_scope('end', 2)
    record = case.records()['output']
    if variant == 'foreign-birth':
        assert record['flags'] & agentfs.TAINTED, record
        case.checkpoint(allowed=False)
        return
    # A foreign deletion then a producer rebirth needs no PIN: every new byte
    # comes from this scope's producer and the deleted version is gone.
    assert record['flags'] & (agentfs.BORN | agentfs.COMPLETE) == agentfs.BORN | agentfs.COMPLETE, record
    assert not record['flags'] & BAD and record['presence'] == 1, record
    assert record['last_producer_scope'] == 2, record
    assert bool(record['first_foreign_seq']) == (variant == 'foreign-unlink'), record
    assert (case.directory / 'sidecar/output').read_bytes() == b'producer\n'
    assert not (case.upper / 'output').exists()
    generation = case.checkpoint()
    case.ack(generation, 2)
    assert case.records()['output']['flags'] == agentfs.PROTECTED | agentfs.COMPLETE


def foreign_lower_deletion(case):
    (case.mount / 'output').write_text('HISTORICAL LOWER\n')
    generation = case.checkpoint()
    case.ack(generation)
    historical = case.directory / 'upper/output'
    assert historical.read_text() == 'HISTORICAL LOWER\n'
    # Unmatched deletion then a fully observed birth is the explicit interval
    # policy difference; the older persistent version stays in the lower stack.
    (case.mount / 'output').unlink()
    case.admit()
    generation = case.checkpoint()
    case.ack(generation, 1)
    (case.mount / 'output').unlink()
    record = case.records()['output']
    assert record['presence'] == 2 and record['flags'] & agentfs.TAINTED
    whiteout = case.directory / 'sidecar/output'
    assert stat.S_ISCHR(whiteout.lstat().st_mode) and whiteout.lstat().st_rdev == 0
    case.checkpoint(allowed=False)
    case.route('output', operation='pin')
    persistent_whiteout = case.upper / 'output'
    assert stat.S_ISCHR(persistent_whiteout.lstat().st_mode)
    assert persistent_whiteout.lstat().st_rdev == 0
    generation = case.checkpoint()
    case.ack(generation)
    case.restore(generation, [('output', 'pin', 'file')])
    assert historical.read_text() == 'HISTORICAL LOWER\n'
    assert not (case.mount / 'output').exists()
    assert 'output' not in os.listdir(case.mount)


def continuation_restore_parity(case):
    def prepare_and_run(subject, restore):
        a = subject.api
        a.writer_scope('begin', 1)
        (subject.mount / 'absent').write_text('deleted foreign incarnation')
        (subject.mount / 'absent').unlink()
        (subject.mount / 'existing').write_text('PERSISTENT\n')
        a.writer_scope('end', 1)
        generation = subject.checkpoint()
        subject.ack(generation, 1)
        if restore:
            subject.restore(generation, [])
            a = subject.api
        assert subject.records() == {}
        a.writer_scope('begin', 2)
        subject.native('absent')
        subject.native('existing')
        a.writer_scope('end', 2)
        subject.route('absent')
        subject.route('existing', allowed=False)
        records = subject.records()
        assert not records['absent']['flags'] & BAD
        assert records['existing']['flags'] & agentfs.UNKNOWN
        outcome = ((subject.mount / 'absent').read_bytes(),
                   (subject.mount / 'existing').read_bytes(),
                   (subject.directory / 'sidecar/absent').read_bytes(),
                   bool(records['existing']['flags'] & agentfs.UNKNOWN))
        generation = subject.checkpoint()
        subject.ack(generation, 2)
        return outcome

    continued = prepare_and_run(case, False)
    with mount_case('parity-restored-branch') as restored:
        rewound = prepare_and_run(restored, True)
    assert continued == rewound == (b'producer\n', b'PERSISTENT\nproducer\n',
                                   b'producer\n', True)


def recovered_route_without_descriptor(case):
    case.admit()
    generation = case.checkpoint()
    case.ack(generation, 1)
    case.restore(generation, [('output', 'add', 'file')], import_descriptor=False)
    # Public recovery reserves UNKNOWN protection; it cannot expose a literal
    # installed-route-with-no-record state. Test the reachable incomplete state.
    assert case.records()['output']['flags'] & agentfs.UNKNOWN
    case.checkpoint(allowed=False)


def retired_child_rename(case):
    a = case.api
    (case.mount / 'a').mkdir()
    a.writer_scope('begin', 1)
    (case.mount / 'a/x').write_text('old foreign incarnation')
    a.writer_scope('end', 1)
    old = case.records()['a/x']
    generation = case.checkpoint()
    (case.mount / 'a').rename(case.mount / 'b')
    current = case.records()
    assert 'a/x' in current, 'ancestor rename lost retired child evidence'
    assert current['a/x']['root_id'] != old['root_id']
    assert current['a/x']['flags'] & agentfs.TAINTED
    case.ack(generation, 1)
    (case.mount / 'a').mkdir()
    a.writer_scope('begin', 2)
    case.native('a/x')
    a.writer_scope('end', 2)
    case.route('a/x', allowed=False)
    assert (case.mount / 'b/x').read_text() == 'old foreign incarnation'


def hot_import_surviving_sidecar(case):
    case.admit()
    generation = case.checkpoint()
    case.ack(generation, 1)
    (case.mount / 'output').write_text('UNSAVED FOREIGN BYTES')
    case.restore(generation, [('output', 'add', 'file')],
                 import_descriptor=False, clean_sidecar=False)
    blob = (case.directory / f'descriptor-{generation}').read_bytes()
    data = C.create_string_buffer(blob, len(blob))
    rejected(lambda: case.api.call(24, agentfs.RecoveryDescriptor(generation=generation,
             data_ptr=C.addressof(data), data_size=len(data))), {errno.ESTALE})
    assert case.api.caps().status & 1
    assert (case.directory / 'sidecar/output').read_text() == 'UNSAVED FOREIGN BYTES'


def cold_import_masks_stale_lower(case):
    (case.mount / 'output').write_text('HISTORICAL PERSISTENT VERSION')
    generation = case.checkpoint()
    case.ack(generation)
    (case.mount / 'output').unlink()
    case.admit()
    generation = case.checkpoint()
    case.ack(generation, 1)
    command('umount', case.mount)
    for path in (case.directory / 'sidecar').iterdir():
        path.unlink()
    upper, work = case.directory / 'cold-upper', case.directory / 'cold-work'
    upper.mkdir()
    work.mkdir()
    command('mount', '-t', 'overlay', 'overlay', '-o',
            f'lowerdir={case.directory / "upper-1"}:{case.directory / "upper"}:'
            f'{case.directory / "lower"},upperdir={upper},workdir={work},'
            f'sidecar={case.directory / "sidecar"},'
            f'sidecar_workdir={case.directory / "sidecar-work"}', case.mount)
    case.upper = upper
    case.api = agentfs.API(case.mount)
    manifest = case.directory / 'cold-routes.json'
    manifest.write_text(json.dumps({'session_id': case.api.identity[0], 'epoch': 1,
        'committed_routes': [dict(path='output', operation='add', scope='file',
            owner='sidecar', request_id='0000000000000001')], 'unresolved_intents': []}))
    command(policy, 'recover', '--manifest', manifest, '--session', case.api.identity[0],
            '--mount', case.mount)
    case.api.enable()
    command(policy, 'recovery-import', '--generation', generation,
            '--file', case.directory / f'descriptor-{generation}',
            '--session', case.api.identity[0], '--epoch', case.api.identity[1],
            '--mount', case.mount)
    assert (case.directory / 'upper/output').read_text() == 'HISTORICAL PERSISTENT VERSION'
    assert not (case.mount / 'output').exists(), 'cold import exposed stale omitted lower bytes'
    assert 'output' not in os.listdir(case.mount)
    assert case.records()['output']['flags'] == agentfs.PROTECTED | agentfs.COMPLETE


def health(case):
    case.admit()
    generation = case.checkpoint()
    path = case.mount / 'output'
    # No active scope: a protected sentinel must catch mapping incompleteness.
    with path.open('r+b') as stream:
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_WRITE) as mapping:
            mapping[0] = ord('X')
    before = case.api.caps()
    assert before.status & 1
    case.ack(generation, 1)
    assert case.api.caps().status & 1, 'boundary ACK cleared observation loss'
    assert case.api.caps().health_seq >= before.health_seq
    case.checkpoint(allowed=False)
    case.route('output', operation='pin')
    generation = case.checkpoint()
    case.ack(generation)
    assert case.api.caps().status & 1, 'successful preservation reset admission loss'
    assert (case.mount / 'output').read_bytes() == b'Xroducer\n'


@contextlib.contextmanager
def readonly_shared_mapping(path):
    """Keep MAYWRITE while initially PROT_READ; exercise a real later upgrade."""
    libc = C.CDLL(None, use_errno=True)
    libc.mmap.argtypes = [C.c_void_p, C.c_size_t, C.c_int, C.c_int, C.c_int, C.c_long]
    libc.mmap.restype = C.c_void_p
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.munmap.argtypes = [C.c_void_p, C.c_size_t]
    fd = os.open(path, os.O_RDWR)
    address = libc.mmap(None, 4096, mmap.PROT_READ, mmap.MAP_SHARED, fd, 0)
    try:
        assert address != C.c_void_p(-1).value, C.get_errno()
        def upgrade_write():
            assert libc.mprotect(address, 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0, C.get_errno()
            C.memmove(address, b'mapped', 6)
        yield upgrade_write
    finally:
        if address != C.c_void_p(-1).value:
            assert libc.munmap(address, 4096) == 0, C.get_errno()
        os.close(fd)


def pinned_mapping_setup(case, nested=False):
    path = case.mount / ('keep/subdir/data' if nested else 'keep/data')
    path.parent.mkdir(parents=True)
    path.write_bytes(bytes(4096))
    case.route('keep', operation='pin', kind='subtree')
    return path


def pinned_mmap_compile_restore(case):
    path = pinned_mapping_setup(case)
    compiler_path = shutil.which('cc')
    assert compiler_path, 'native fixture requires existing GNU cc; installs nothing'
    compiler = Path(compiler_path).resolve()
    writers = [base / 'writer', compiler]
    for program in ('cc1', 'as', 'collect2', 'ld'):
        located = command(compiler, '-print-prog-name=' + program).stdout.strip()
        executable_path = located if '/' in located else shutil.which(located)
        assert executable_path, ('GNU cc program unavailable', program, located)
        executable = Path(executable_path)
        assert executable.is_file(), (program, located)
        writers.append(executable.resolve())
    manifest = case.api.register_manifest(1, list(dict.fromkeys(writers)))
    case.api.manifest_scope('begin', 1, manifest.manifest_id, 1)
    child = os.fork()
    if child == 0:
        try:
            with readonly_shared_mapping(path) as upgrade_write:
                upgrade_write()
        except BaseException:
            traceback.print_exc()
            os._exit(1)
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0), 'mapping child did not drain cleanly'
    assert not case.api.caps().status & 1, 'persistent mmap disabled unrelated admission'
    protected = case.records()['keep']
    assert protected['flags'] & agentfs.PROTECTED and protected['flags'] & agentfs.UNKNOWN, protected
    assert not protected['flags'] & agentfs.COMPLETE, 'mmap was silently ignored'
    artifact = case.mount / 'compiled'
    result = subprocess.run([str(compiler), '-x', 'c', '-', '-o', str(artifact)],
                            input='int main(void) { return 0; }\n', text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    assert artifact.read_bytes().startswith(b'\x7fELF')
    case.api.manifest_scope('end', 1, manifest.manifest_id, 1)
    case.route('compiled')
    assert (case.directory / 'sidecar/compiled').read_bytes().startswith(b'\x7fELF')
    assert path.read_bytes().startswith(b'mapped')
    generation = case.checkpoint()
    case.ack(generation)
    case.api.manifest_scope('ack', 1, manifest.manifest_id, 1)
    path.write_bytes(b'changed after save')
    case.restore(generation, routes=(('keep', 'pin', 'subtree'), ('compiled', 'add', 'file')))
    assert (case.mount / 'keep/data').read_bytes() == b'mapped' + bytes(4090)
    assert not (case.mount / 'compiled').exists(), 'ADD output was not omitted on restore'


def pinned_mmap_escape(case, operation):
    source = pinned_mapping_setup(case, nested=operation == 'rename-directory')
    destination = case.mount / ('escaped/data' if operation == 'rename-directory' else 'escaped')
    case.api.writer_scope('begin', 1)
    with readonly_shared_mapping(source) as upgrade_write:
        assert not case.api.caps().status & 1
        if operation == 'link-unlink':
            command(base / 'writer', 'link', source, destination)
            command(base / 'writer', 'unlink', source)
            assert destination.stat().st_nlink == 1
        else:
            command(base / 'writer', 'rename', source.parent if operation == 'rename-directory' else source,
                    destination.parent if operation == 'rename-directory' else destination)
        upgrade_write()
        assert destination.read_bytes().startswith(b'mapped')
    case.api.writer_scope('end', 1)
    case.route(str(destination.relative_to(case.mount)), allowed=False)
    generation = case.checkpoint()
    case.ack(generation, 1)
    name = str(destination.relative_to(case.mount))
    case.api.writer_scope('begin', 2)
    case.native(name)
    case.api.writer_scope('end', 2)
    case.route(name, allowed=False)
    case.api.writer_scope('ack', 2)
    # Only an actual unlink, publication/ACK and new inode birth can qualify.
    case.api.writer_scope('begin', 3)
    case.native(name, 'unlink')
    case.api.writer_scope('end', 3)
    generation = case.checkpoint()
    case.ack(generation, 3)
    case.api.writer_scope('begin', 4)
    case.native(name)
    case.api.writer_scope('end', 4)
    case.route(name)


def pinned_mmap_fallback(case, variant):
    path = pinned_mapping_setup(case)
    if variant == 'outside-pin':
        path = case.mount / 'outside'
        path.write_bytes(bytes(4096))
    elif variant == 'hardlink':
        os.link(path, case.mount / 'alias')
    case.api.writer_scope('begin', 1)
    if variant == 'writable':
        with path.open('r+b') as stream, mmap.mmap(stream.fileno(), 4096, access=mmap.ACCESS_WRITE):
            pass
    else:
        with readonly_shared_mapping(path):
            pass
    assert case.api.caps().status & 1, (variant, 'unsafe mapping did not fence')
    if variant == 'hardlink':
        (case.mount / 'alias').unlink()
    with readonly_shared_mapping(case.mount / 'keep/data'):
        pass
    assert case.api.caps().status & 1, 'eligible mapping cleared old admission loss'
    case.api.writer_scope('end', 1)

PUBLISHED = b'published\n'


def publish(case, tmp, target, mode=None, between=None):
    """A producer that writes tmp and renames it to target in one process, as
    clang writes x-%%%%%%%%.o.tmp and renames it to x.o. between() runs while
    the writer holds the written file, before its rename."""
    args = [str(base / 'writer'), 'publish', str(case.mount / tmp), str(case.mount / target)]
    if between is None:
        command(*args, *([mode] if mode else []))
        return
    process = subprocess.Popen([*args, mode or 'hold'], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, text=True)
    try:
        assert process.stdout.readline() == 'ready\n'
        between()
    finally:
        process.stdin.write('go\n')
        process.stdin.close()
        returncode = process.wait(timeout=60)
    assert returncode == 0, returncode


def append(path, text='foreign\n'):
    with path.open('a') as stream:
        stream.write(text)


def published_birth(case, origin):
    # The new name gets a producer birth; over an earlier incarnation it is a
    # rebirth over that incarnation's deletion, as for P1a.
    if origin == 'upper':
        (case.mount / 'x').write_text(LOWER_X)
    before = case.checkpoint()
    case.ack(before)
    case.api.writer_scope('begin', 1)
    publish(case, 'x.tmp', 'x')
    case.api.writer_scope('end', 1)
    records = case.records()
    record, source = records['x'], records['x.tmp']
    born = agentfs.BORN | agentfs.COMPLETE
    assert record['flags'] & born == born and not record['flags'] & BAD, record
    assert record['presence'] == 1 and record['last_producer_scope'] == 1, record
    assert record['first_foreign_seq'] == 0, record
    assert source['presence'] == 2 and not source['flags'] & BAD, source
    case.route('x')
    assert (case.directory / 'sidecar/x').read_bytes() == PUBLISHED
    assert not (case.upper / 'x').exists() and not (case.mount / 'x.tmp').exists()
    assert (case.mount / 'x').read_bytes() == PUBLISHED
    after = case.checkpoint()
    case.ack(after, 1)
    # Under the route the omitted product is absent; before the admission the
    # generation shows its own content.
    case.restore(after, [('x', 'add', 'file')])
    assert not (case.mount / 'x').exists() and 'x' not in os.listdir(case.mount)
    case.restore(before, [])
    if origin == 'new':
        assert not (case.mount / 'x').exists()
    else:
        assert (case.mount / 'x').read_text() == LOWER_X


def published_into_sidecar(case):
    # Once the output is admitted, the next build renames a new temporary
    # file from the upper layer onto the sidecar-owned name. The object moves
    # into the sidecar: no EXDEV, so no copy and no temporary file is left.
    case.admit()
    first = case.checkpoint()
    case.ack(first, 1)
    a = case.api
    a.writer_scope('begin', 2)
    publish(case, 'output.tmp', 'output')
    a.writer_scope('end', 2)
    record = case.records()['output']
    born = agentfs.BORN | agentfs.COMPLETE
    assert record['flags'] & born == born and not record['flags'] & BAD, record
    assert record['presence'] == 1 and record['last_producer_scope'] == 2, record
    assert record['physical_owner'] == 2, record
    assert (case.directory / 'sidecar/output').read_bytes() == PUBLISHED
    assert (case.mount / 'output').read_bytes() == PUBLISHED
    assert sorted(os.listdir(case.mount)) == ['output']
    assert not any((case.upper / name).exists() for name in ('output', 'output.tmp'))
    second = case.checkpoint()
    case.ack(second, 2)
    assert case.records()['output']['flags'] == agentfs.PROTECTED | agentfs.COMPLETE
    # The rebuild after a restore moves the new file into the sidecar under
    # the restore's mask, and the next checkpoint keeps the route.
    case.restore(second, [('output', 'add', 'file')])
    a = case.api
    assert not (case.mount / 'output').exists()
    a.writer_scope('begin', 3)
    publish(case, 'output.tmp', 'output')
    a.writer_scope('end', 3)
    record = case.records()['output']
    assert not record['flags'] & BAD and record['presence'] == 1, record
    assert (case.mount / 'output').read_bytes() == PUBLISHED
    assert sorted(os.listdir(case.mount)) == ['output']
    third = case.checkpoint()
    case.ack(third, 3)
    case.restore(first, [('output', 'add', 'file')])
    assert not (case.mount / 'output').exists()


def published_rejected(case, variant):
    # Only the process that alone wrote a file born in this scope publishes
    # it; every other rename keeps both names ambiguous.
    (case.mount / 'x').write_text(LOWER_X)
    if variant == 'partial':
        (case.mount / 'x.tmp').write_text('EARLIER TEMPORARY\n')
    generation = case.checkpoint()
    case.ack(generation)
    a = case.api
    scope = 1
    a.writer_scope('begin', scope)
    if variant == 'two-processes':
        case.native('x.tmp')
        command(base / 'writer', 'rename', case.mount / 'x.tmp', case.mount / 'x')
    elif variant == 'foreign-rename':
        case.native('x.tmp')
        os.rename(case.mount / 'x.tmp', case.mount / 'x')
    elif variant == 'foreign-write-before':
        publish(case, 'x.tmp', 'x', between=lambda: append(case.mount / 'x.tmp'))
    elif variant == 'other-producer-before':
        publish(case, 'x.tmp', 'x', between=lambda: case.native('x.tmp'))
    elif variant == 'link-before':
        publish(case, 'x.tmp', 'x', between=lambda: command(
            base / 'writer', 'link', case.mount / 'x.tmp', case.mount / 'alias'))
    elif variant == 'other-scope':
        def next_scope():
            a.writer_scope('end', 1)
            a.writer_scope('ack', 1)
            a.writer_scope('begin', 2)
        publish(case, 'x.tmp', 'x', between=next_scope)
        scope = 2
    elif variant == 'other-interval':
        def next_interval():
            a.writer_scope('end', 1)
            case.ack(case.checkpoint(), 1)
            a.writer_scope('begin', 2)
        publish(case, 'x.tmp', 'x', 'hold-closed', between=next_interval)
        scope = 2
    elif variant in ('partial', 'exchange'):
        publish(case, 'x.tmp', 'x', 'reuse' if variant == 'partial' else 'exchange')
    else:
        publish(case, 'x.tmp', 'x')
    if variant == 'foreign-write-after':
        append(case.mount / 'x')
    elif variant == 'link-after':
        command(base / 'writer', 'link', case.mount / 'x', case.mount / 'alias')
    a.writer_scope('end', scope)
    record = case.records()['x']
    if variant in ('link-before', 'link-after'):
        # A producer's link of a clean object (0009): x and alias are one
        # object with two names, admitted only together.
        k2_born(record)
        k2_born(case.records()['alias'])
    else:
        assert record['flags'] & agentfs.TAINTED and not record['flags'] & agentfs.COMPLETE, record
    case.route('x', allowed=False)


def published_sidecar_refused(case, variant):
    # A foreign rename onto a sidecar-owned name moves the object into the
    # sidecar as the route says, and the route needs a PIN before the next
    # checkpoint; a producer's rename of a linked file onto it stays EXDEV
    # (its two names would span the layers) and leaves the route clean.
    case.admit()
    generation = case.checkpoint()
    case.ack(generation, 1)
    case.api.writer_scope('begin', 2)
    if variant == 'foreign':
        (case.mount / 'output.tmp').write_text('FOREIGN\n')
        os.rename(case.mount / 'output.tmp', case.mount / 'output')
        case.api.writer_scope('end', 2)
        assert (case.directory / 'sidecar/output').read_text() == 'FOREIGN\n'
        assert case.records()['output']['flags'] & BAD
        case.checkpoint(allowed=False)
        case.route('output', 'pin')
        assert (case.upper / 'output').read_text() == 'FOREIGN\n'
        case.ack(case.checkpoint(), 2)
        assert (case.mount / 'output').read_text() == 'FOREIGN\n'
        return
    else:
        case.native('output.tmp')
        command(base / 'writer', 'link', case.mount / 'output.tmp', case.mount / 'alias')
        result = command(base / 'writer', 'rename', case.mount / 'output.tmp',
                         case.mount / 'output', ok=False)
        assert result.returncode and 'cross-device' in result.stderr.lower(), result.stderr
    case.api.writer_scope('end', 2)
    assert (case.directory / 'sidecar/output').read_bytes() == b'producer\n'
    assert (case.mount / 'output').read_bytes() == b'producer\n'
    assert not case.records()['output']['flags'] & BAD


def published_sidecar_unproven(case, variant='foreign-written'):
    # A producer's rename onto an admitted exact-file route that cannot be
    # proven to publish (a foreign process wrote into the source) moves into
    # the sidecar all the same, so no temporary file stays; the route is then
    # ambiguous, and the checkpoint waits for the PIN that moves it back.
    # Written by another producer process alone, the source is a clean
    # object of the scope (0009): the rename publishes and the route stays.
    case.admit()
    generation = case.checkpoint()
    case.ack(generation, 1)
    case.api.writer_scope('begin', 2)
    case.native('output.tmp')
    content = b'producer\n'
    if variant == 'foreign-written':
        append(case.mount / 'output.tmp')
        content = b'producer\nforeign\n'
    command(base / 'writer', 'rename', case.mount / 'output.tmp', case.mount / 'output')
    case.api.writer_scope('end', 2)
    record = case.records()['output']
    assert sorted(os.listdir(case.mount)) == ['output']
    assert not (case.upper / 'output.tmp').exists() and not (case.upper / 'output').exists()
    assert (case.directory / 'sidecar/output').read_bytes() == content
    if variant == 'other-producer':
        born = agentfs.BORN | agentfs.COMPLETE
        assert record['flags'] & born == born and not record['flags'] & BAD, record
        generation = case.checkpoint()
        case.ack(generation, 2)
        assert (case.directory / 'sidecar/output').read_bytes() == content
        return
    assert record['flags'] & agentfs.AMBIGUOUS, record
    case.checkpoint(allowed=False)
    case.route('output', 'pin')
    assert (case.upper / 'output').read_bytes() == content
    assert not (case.directory / 'sidecar/output').exists()
    assert (case.mount / 'output').read_bytes() == content
    generation = case.checkpoint()
    case.ack(generation, 2)



# K1: REMOVE_CHECKED and EVICT (result codes of OVL_IOC_POLICY_COMMIT).
ACCEPTED, REJECTED, LIVE, UNDETERMINED, ALIASED, MASKED = 1, 2, 3, 4, 5, 7
NEXT_REQUEST = [0x1000]


def batch(case, *entries, ok=True):
    """entries: (operation, 'file' or 'subtree', path[, request id]). Returns
    the commit's JSON, or the failed process when ok is False."""
    args = [policy, 'batch']
    for entry in entries:
        operation, kind, path = entry[:3]
        if len(entry) > 3:
            request = entry[3]
        else:
            NEXT_REQUEST[0] += 1
            request = NEXT_REQUEST[0]
        args += ['--entry', operation, '--' + kind, path, '0', '0', f'{request:x}']
    result = command(*args, '--mount', case.mount, ok=ok)
    if not ok:
        assert result.returncode != 0, ('batch unexpectedly committed', entries)
        return result
    return json.loads(result.stdout)


def codes(outcome):
    return [entry['result'] for entry in outcome['results']]


def rules(case):
    return json.loads(command(policy, 'status', case.mount).stdout)['nr_rules']


def query(case, path, kind='file'):
    return json.loads(command(policy, 'query', '--' + kind, path, case.mount).stdout)


def evict_live(case, kind):
    # EVICT moves the live object back to the upper layer and drops the route
    # without a PIN; the next checkpoint keeps the object, an earlier one masks it.
    name = 'output' if kind == 'file' else 'out'
    case.admit(name, kind)
    first = case.checkpoint()
    case.ack(first, 1)
    leaf = name if kind == 'file' else name + '/child'
    assert (case.directory / 'sidecar' / leaf).read_bytes() == b'producer\n'
    outcome = batch(case, ('evict', kind, name))
    assert codes(outcome) == [ACCEPTED] and outcome['migrated'] == 1, outcome
    assert (case.upper / leaf).read_bytes() == b'producer\n'
    assert not (case.directory / 'sidecar' / name).exists()
    assert (case.mount / leaf).read_bytes() == b'producer\n'
    state = query(case, name, kind)
    assert not state['pinned'] and state['state'] == 0, state
    assert rules(case) == 0
    if kind == 'file':
        record = case.records()[name]
        assert record['routing_state'] == 0 and record['physical_owner'] == 1, record
    second = case.checkpoint()
    case.ack(second)
    case.restore(second, [])
    assert (case.mount / leaf).read_bytes() == b'producer\n'
    case.restore(first, [(name, 'add', kind)])
    assert not (case.mount / name).exists()


def evict_refused(case, variant):
    case.admit()
    first = case.checkpoint()
    case.ack(first, 1)
    if variant == 'pin':
        case.route('output', 'pin')
        batch(case, ('evict', 'file', 'output'), ok=False)
        assert query(case, 'output')['pinned'], query(case, 'output')
        return
    if variant == 'missing':
        batch(case, ('evict', 'file', 'nothing'), ok=False)
        batch(case, ('remove-checked', 'file', 'nothing'), ok=False)
        return
    if variant == 'duplicate':
        batch(case, ('evict', 'file', 'output'), ('add', 'file', 'output'), ok=False)
        assert rules(case) == 1
        return
    # An object with two links cannot leave the sidecar alone.
    os.link(case.directory / 'sidecar/output', case.directory / 'sidecar/alias')
    outcome = batch(case, ('evict', 'file', 'output'))
    assert codes(outcome) == [ALIASED] and outcome['migrated'] == 0, outcome
    assert rules(case) == 1 and (case.directory / 'sidecar/output').exists()
    os.unlink(case.directory / 'sidecar/alias')
    assert codes(batch(case, ('evict', 'file', 'output'))) == [ACCEPTED]
    assert rules(case) == 0


def remove_checked_new(case, operation):
    # A dead route whose name never reached a persistent layer: removed
    # without a whiteout; absent in every generation.
    case.admit()
    first = case.checkpoint()
    case.ack(first, 1)
    if operation == 'remove-checked':
        outcome = batch(case, ('remove-checked', 'file', 'output'))
        assert codes(outcome) == [LIVE], outcome
        assert rules(case) == 1
    case.api.writer_scope('begin', 2)
    command(base / 'writer', 'unlink', case.mount / 'output')
    case.api.writer_scope('end', 2)
    outcome = batch(case, (operation, 'file', 'output'))
    assert codes(outcome) == [ACCEPTED] and outcome['migrated'] == 0, outcome
    assert rules(case) == 0
    assert not os.path.lexists(case.upper / 'output')
    assert not os.path.lexists(case.directory / 'sidecar/output')
    assert not (case.mount / 'output').exists()
    second = case.checkpoint()
    case.ack(second, 2)
    case.restore(second, [])
    assert not (case.mount / 'output').exists()
    case.restore(first, [('output', 'add', 'file')])
    assert not (case.mount / 'output').exists()


def whiteout(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    return stat.S_ISCHR(st.st_mode) and st.st_rdev == 0


def remove_checked_masked(case, operation):
    # The admitted name covers an older version in the lower layer. Its
    # deletion leaves a whiteout in the sidecar; removing the dead route must
    # write one in the upper layer, or the image-built version comes back.
    before = case.checkpoint()
    case.ack(before)
    case.api.writer_scope('begin', 1)
    publish(case, 'x.tmp', 'x')
    case.api.writer_scope('end', 1)
    case.route('x')
    admitted = case.checkpoint()
    case.ack(admitted, 1)
    case.api.writer_scope('begin', 2)
    command(base / 'writer', 'unlink', case.mount / 'x')
    case.api.writer_scope('end', 2)
    assert whiteout(case.directory / 'sidecar/x') and not (case.mount / 'x').exists()
    outcome = batch(case, (operation, 'file', 'x'))
    assert codes(outcome) == [MASKED], outcome
    assert rules(case) == 0
    assert whiteout(case.upper / 'x') and not os.path.lexists(case.directory / 'sidecar/x')
    assert not (case.mount / 'x').exists()
    after = case.checkpoint()
    case.ack(after, 2)
    case.restore(after, [])
    assert not (case.mount / 'x').exists(), 'the lower version came back'
    case.restore(admitted, [('x', 'add', 'file')])
    assert not (case.mount / 'x').exists()
    case.restore(before, [])
    assert (case.mount / 'x').read_text() == LOWER_X


def remove_checked_after_restore(case):
    # Restore invalidation is a real upper whiteout. Reclaiming the route
    # afterwards must treat it as a stop, never as an absent entry: the path
    # stays absent before and after, and the lower version never returns.
    before = case.checkpoint()
    case.ack(before)
    case.api.writer_scope('begin', 1)
    publish(case, 'x.tmp', 'x')
    case.api.writer_scope('end', 1)
    case.route('x')
    admitted = case.checkpoint()
    case.ack(admitted, 1)
    case.restore(admitted, [('x', 'add', 'file')])
    assert not (case.mount / 'x').exists() and whiteout(case.upper / 'x')
    outcome = batch(case, ('remove-checked', 'file', 'x'))
    assert codes(outcome) == [ACCEPTED], outcome
    assert rules(case) == 0 and whiteout(case.upper / 'x')
    assert not (case.mount / 'x').exists()
    after = case.checkpoint()
    case.ack(after)
    case.restore(after, [])
    assert not (case.mount / 'x').exists(), 'the lower version came back'
    case.restore(admitted, [('x', 'add', 'file')])
    assert not (case.mount / 'x').exists()
    case.restore(before, [])
    assert (case.mount / 'x').read_text() == LOWER_X


def remove_checked_undetermined(case):
    # The image holds d/x; the admitted d/x is deleted after a checkpoint, so
    # the current upper layer has no d. Reclaiming the route would need a
    # whiteout under a parent that is not there: the route stays, nothing is
    # written, and d/x stays absent.
    case.api.writer_scope('begin', 1)
    publish(case, 'd/x.tmp', 'd/x')
    case.api.writer_scope('end', 1)
    case.route('d/x')
    first = case.checkpoint()
    case.ack(first, 1)
    case.api.writer_scope('begin', 2)
    command(base / 'writer', 'unlink', case.mount / 'd/x')
    case.api.writer_scope('end', 2)
    outcome = batch(case, ('remove-checked', 'file', 'd/x'))
    if (case.upper / 'd').is_dir():
        print('note: the deletion copied d up; the whiteout was possible', flush=True)
        assert codes(outcome) == [MASKED], outcome
    else:
        assert codes(outcome) == [UNDETERMINED], outcome
        assert rules(case) == 1 and not os.path.lexists(case.upper / 'd')
    assert not (case.mount / 'd/x').exists()


def replayed_batch(case):
    # A controller that crashed after the commit resends the same batch: the
    # recorded results come back and the epoch does not move.
    case.admit()
    first = case.checkpoint()
    case.ack(first, 1)
    case.api.writer_scope('begin', 2)
    case.native('second')
    command(base / 'writer', 'unlink', case.mount / 'output')
    case.api.writer_scope('end', 2)
    case.route('second')
    entries = (('remove-checked', 'file', 'output', 0xbeef01),
               ('evict', 'file', 'second', 0xbeef02))
    outcome = batch(case, *entries)
    assert codes(outcome) == [ACCEPTED, ACCEPTED], outcome
    again = batch(case, *entries)
    assert codes(again) == codes(outcome), again
    assert again['policy_epoch'] == outcome['policy_epoch'], (outcome, again)
    assert rules(case) == 0


def capacity_batches(case):
    # A full route table: deletions free their slots for the next batch, and
    # within one batch they run before the additions that need the slots.
    a = case.api
    a.writer_scope('begin', 1)
    command(base / 'writer', 'many', case.mount, '140')
    a.writer_scope('end', 1)
    names = [f'item-{i}' for i in range(140)]
    for start in range(0, 128, 16):
        outcome = batch(case, *[('add', 'file', name) for name in names[start:start + 16]])
        assert codes(outcome) == [ACCEPTED] * 16, outcome
    assert rules(case) == 128
    batch(case, ('add', 'file', names[128]), ok=False)
    # (a) the next batch sees the slots that the previous one freed.
    outcome = batch(case, *[('evict', 'file', name) for name in names[:8]])
    assert codes(outcome) == [ACCEPTED] * 8 and outcome['migrated'] == 8, outcome
    assert rules(case) == 120
    outcome = batch(case, *[('add', 'file', name) for name in names[128:136]])
    assert codes(outcome) == [ACCEPTED] * 8, outcome
    assert rules(case) == 128
    # (b) in one batch, deletions run before the additions placed before them.
    outcome = batch(case, ('add', 'file', names[136]), ('evict', 'file', names[8]))
    assert codes(outcome) == [ACCEPTED, ACCEPTED], outcome
    assert rules(case) == 128
    # (c) a refused deletion frees nothing: the addition that needed its slot
    # is refused, and nothing else changes.
    os.link(case.directory / 'sidecar/item-9', case.directory / 'sidecar/alias')
    outcome = batch(case, ('evict', 'file', names[9]), ('add', 'file', names[137]))
    assert codes(outcome) == [ALIASED, REJECTED], outcome
    assert rules(case) == 128
    assert query(case, names[9])['state'] == 1 and query(case, names[137])['state'] == 0
    os.unlink(case.directory / 'sidecar/alias')
    generation = case.checkpoint()
    case.ack(generation, 1)
    case.restore(generation, [(name, 'add', 'file')
                              for name in names[9:128] + names[128:137]])
    assert sorted(os.listdir(case.mount)) == sorted(names[:9] + names[137:])



CAP_EVICT = 1 << 8


def recover_pending_removal(case, variant):
    # The controller crashed after an EVICT's commit and before recording its
    # outcome. On the same mount POLICY_RECOVER is refused once a scope or a
    # transaction ran, so recovery happens on a new mount of the same layers
    # (or after a restore, which discards the interval). There the physical
    # state decides: an evicted live object lies in the upper layer and the
    # route stays out ("removed"); an object still in the sidecar keeps its
    # route ("source_present"); a dead route moves nothing, so its removal
    # cannot be told and the committed route comes back ("absent"), for the
    # controller to remove again.
    live, done = variant.startswith('live'), variant.endswith('done')
    assert case.api.caps().capabilities & CAP_EVICT, 'kernel lacks OVL_AGENTFS_CAP_EVICT'
    case.admit()
    first = case.checkpoint()
    case.ack(first, 1)
    if not live:
        case.api.writer_scope('begin', 2)
        command(base / 'writer', 'unlink', case.mount / 'output')
        case.api.writer_scope('end', 2)
    request = 0xe71c00 + len(variant)
    if done:
        assert codes(batch(case, ('evict', 'file', 'output', request))) == [ACCEPTED]
        assert rules(case) == 0

    def manifest():
        path = case.directory / 'recover-pending.json'
        path.write_text(json.dumps({
            'session_id': case.api.identity[0], 'epoch': 1,
            'committed_routes': [dict(path='output', operation='add', scope='file',
                                      owner='sidecar', request_id='0000000000000001')],
            'unresolved_intents': [dict(path='output', operation='evict', scope='file',
                                        request_id=f'{request:016x}')]}))
        return path
    refused = command(policy, 'recover', '--manifest', manifest(),
                      '--session', case.api.identity[0], '--mount', case.mount, ok=False)
    assert refused.returncode and 'busy' in refused.stderr.lower(), refused
    # A new mount of the same layers: the upper layer and the sidecar as the
    # crash left them.
    command('umount', case.mount)
    command('mount', '-t', 'overlay', 'overlay', '-o',
            f'lowerdir={case.directory / "upper"}:{case.directory / "lower"},'
            f'upperdir={case.upper},workdir={case.directory / "work-1"},'
            f'sidecar={case.directory / "sidecar"},'
            f'sidecar_workdir={case.directory / "sidecar-work"}', case.mount)
    case.api = agentfs.API(case.mount)
    recovered = json.loads(command(policy, 'recover', '--manifest', manifest(),
                                   '--session', case.api.identity[0],
                                   '--mount', case.mount).stdout)
    result = {r['path']: r for r in recovered['results']}['output']
    if live and done:
        assert result['result'] == 'removed' and result['physical_owner'] == 'upper', recovered
        assert recovered['nr_rules'] == 0 and rules(case) == 0, recovered
        assert (case.mount / 'output').read_bytes() == b'producer\n'
    elif live:
        assert result['result'] == 'source_present', recovered
        assert recovered['nr_rules'] == 1 and rules(case) == 1, recovered
        assert (case.directory / 'sidecar/output').read_bytes() == b'producer\n'
        assert (case.mount / 'output').read_bytes() == b'producer\n'
    else:
        assert result['result'] == 'absent', recovered
        assert recovered['nr_rules'] == 1 and rules(case) == 1, recovered
        assert not (case.mount / 'output').exists()
    if rules(case):
        # The reinstalled route removes as before. (A checkpoint waits for the
        # generation import that lifts the recovery fence.)
        case.api.enable()
        assert codes(batch(case, ('evict', 'file', 'output'))) == [ACCEPTED]
        assert rules(case) == 0

# K2 (kernel 0009): the general rule. A producer of the scope that renames a
# regular file with one link whose object a producer of this scope created
# and only producers of this scope changed since gives the new name a producer
# birth, whichever producer process wrote or renames it and wherever the
# object was created. The object's provenance lives in its overlay inode: a
# change through any name (another link, a name inside a fresh subtree) ends
# it, and so do a new scope, a checkpoint cut and the inode's eviction.
K2_BORN = agentfs.BORN | agentfs.COMPLETE


def k2_born(record):
    assert record['flags'] & K2_BORN == K2_BORN and not record['flags'] & BAD, record
    assert record['presence'] == 1, record


def drop_caches():
    """Evict every unused dentry and inode of the test mounts."""
    os.sync()
    Path('/proc/sys/vm/drop_caches').write_text('2\n')


def k2_rename_admitted(case, variant):
    before = case.checkpoint()
    case.ack(before)
    a = case.api
    a.writer_scope('begin', 1)
    rename = lambda old, new: command(base / 'writer', 'rename', case.mount / old,
                                      case.mount / new)
    content = b'producer\n'
    if variant == 'two-processes':
        case.native('x.tmp')
        rename('x.tmp', 'x')
    elif variant == 'three-processes':
        case.native('x.tmp')
        case.native('x.tmp')
        rename('x.tmp', 'x')
        content = b'producer\nproducer\n'
    elif variant == 'other-producer-before':
        publish(case, 'x.tmp', 'x', between=lambda: case.native('x.tmp'))
        content = b'published\nproducer\n'
    elif variant == 'fresh-subtree':
        # rustc: deps/rmetaXXXXXX/full.rmeta -> deps/lib*.rmeta, then rmdir.
        case.native('rmeta1', 'mkdir')
        case.native('rmeta1/full.rmeta')
        rename('rmeta1/full.rmeta', 'x')
        case.native('rmeta1', 'rmdir')
    elif variant == 'over-lower':
        case.native('tmp')
        rename('tmp', 'x')
    elif variant == 'linked-unlinked':
        # A producer's hard link keeps the object clean; once the alias is
        # gone the object has one link again.
        case.native('x.tmp')
        command(base / 'writer', 'link', case.mount / 'x.tmp', case.mount / 'alias')
        case.native('alias')
        case.native('alias', 'unlink')
        rename('x.tmp', 'x')
        content = b'producer\nproducer\n'
    elif variant == 'linked-relookup':
        # The alias is looked up again while the first name holds the
        # inode: the producer's write through it reaches the same inode.
        case.native('x.tmp')
        command(base / 'writer', 'link', case.mount / 'x.tmp', case.mount / 'alias')
        with (case.mount / 'x.tmp').open('rb'):
            drop_caches()
            case.native('alias')
        case.native('alias', 'unlink')
        rename('x.tmp', 'x')
        content = b'producer\nproducer\n'
    a.writer_scope('end', 1)
    records = case.records()
    k2_born(records['x'])
    assert records['x']['last_producer_scope'] == 1, records['x']
    if variant == 'fresh-subtree':
        # The temporary directory never becomes a route: absent, optional.
        directory = records['rmeta1']
        assert directory['presence'] == 2 and not directory['flags'] & BAD, directory
        assert not directory['flags'] & agentfs.PROTECTED and not directory['routing_state'], directory
    case.route('x')
    assert (case.directory / 'sidecar/x').read_bytes() == content
    assert (case.mount / 'x').read_bytes() == content
    assert not (case.upper / 'x').exists()
    after = case.checkpoint()
    case.ack(after, 1)
    case.restore(after, [('x', 'add', 'file')])
    assert not (case.mount / 'x').exists() and 'x' not in os.listdir(case.mount)
    case.restore(before, [])
    if variant == 'over-lower':
        assert (case.mount / 'x').read_text() == LOWER_X
    else:
        assert not (case.mount / 'x').exists()


def k2_rename_rejected(case, variant):
    a = case.api
    scope = 1
    a.writer_scope('begin', scope)
    case.native('d', 'mkdir')
    case.native('d/f')
    f, alias = case.mount / 'd/f', case.mount / 'alias'
    if variant == 'foreign-write':
        append(f)
    elif variant == 'foreign-truncate':
        os.truncate(f, 3)
    elif variant == 'foreign-chmod':
        os.chmod(f, 0o640)
    elif variant == 'foreign-link':
        os.link(f, alias)
        os.unlink(alias)
    elif variant == 'foreign-rename':
        os.rename(f, case.mount / 'd/g')
        command(base / 'writer', 'rename', case.mount / 'd/g', f)
    elif variant == 'foreign-mmap':
        with f.open('r+b') as stream:
            with mmap.mmap(stream.fileno(), 0) as mapping:
                mapping[0:1] = b'P'
    elif variant == 'foreign-write-alias':
        # Through a name that no record of f covers: the shared inode.
        command(base / 'writer', 'link', f, alias)
        append(alias)
        case.native('alias', 'unlink')
    elif variant == 'foreign-write-alias-relookup':
        # The alias is looked up again while f holds the overlay inode; a
        # foreign write through it must reach f's provenance.
        command(base / 'writer', 'link', f, alias)
        with f.open('rb'):
            drop_caches()
            append(alias)
        case.native('alias', 'unlink')
    elif variant == 'evicted':
        # Nothing holds the inode: it is read back without provenance.
        drop_caches()
    elif variant == 'other-scope':
        a.writer_scope('end', scope)
        a.writer_scope('ack', scope)
        scope = 2
        a.writer_scope('begin', scope)
    elif variant == 'checkpoint-between':
        a.writer_scope('end', scope)
        case.ack(case.checkpoint(), scope)
        scope = 2
        a.writer_scope('begin', scope)
    command(base / 'writer', 'rename', f, case.mount / 'out')
    a.writer_scope('end', scope)
    record = case.records().get('out')
    if variant == 'foreign-mmap':
        # A writable mapping disables admission: no record may be allocated.
        assert record is None or not record['flags'] & agentfs.COMPLETE, record
    else:
        assert record['flags'] & agentfs.TAINTED and not record['flags'] & agentfs.COMPLETE, record
    case.route('out', allowed=False)


# K2 step 2: a producer's hard link of a clean object of the scope binds the
# new name as a producer birth and seals both names; the scope end looks each
# sealed name up and keeps it complete only if its object is still clean (and,
# until whole-group migration, has one name). After the end, a foreign change
# through any sealed name ends the completeness of every sealed name.
def k2_link_admitted(case, variant):
    a = case.api
    a.writer_scope('begin', 1)
    link = lambda old, new: command(base / 'writer', 'link', case.mount / old,
                                    case.mount / new)
    content = b'producer\n'
    if variant == 'drop-old':
        case.native('a')
        link('a', 'b')
        # Overlayfs drops a new hard link's dentry; a lookup of the new name
        # (as a build's next step usually makes) holds the inode once the
        # old name is gone (see k2-link-drop-old-uncached-rejected).
        os.stat(case.mount / 'b')
        case.native('a', 'unlink')
        name = 'b'
    elif variant == 'drop-new':
        case.native('a')
        link('a', 'b')
        case.native('b', 'unlink')
        name = 'a'
    elif variant == 'write-through-alias':
        case.native('a')
        link('a', 'b')
        case.native('b')
        case.native('a', 'unlink')
        name, content = 'b', b'producer\nproducer\n'
    elif variant == 'rename-linked':
        case.native('a')
        link('a', 'b')
        command(base / 'writer', 'rename', case.mount / 'a', case.mount / 'c')
        case.native('b', 'unlink')
        name = 'c'
    a.writer_scope('end', 1)
    record = case.records()[name]
    k2_born(record)
    case.route(name)
    assert (case.directory / 'sidecar' / name).read_bytes() == content
    assert (case.mount / name).read_bytes() == content
    generation = case.checkpoint()
    case.ack(generation, 1)
    case.restore(generation, [(name, 'add', 'file')])
    assert not (case.mount / name).exists()


def k2_link_rejected(case, variant):
    a = case.api
    scope = 1
    a.writer_scope('begin', scope)
    link = lambda old, new: command(base / 'writer', 'link', case.mount / old,
                                    case.mount / new)
    case.native('a')
    names = ['a']
    if variant == 'group-until-migration':
        link('a', 'b')
        names = ['a', 'b']
    elif variant == 'foreign-write-alias':
        link('a', 'b')
        append(case.mount / 'b')
        case.native('b', 'unlink')
    elif variant == 'foreign-write-alias-relookup':
        link('a', 'b')
        with (case.mount / 'a').open('rb'):
            drop_caches()
            append(case.mount / 'b')
        case.native('b', 'unlink')
    elif variant == 'evicted':
        link('a', 'b')
        case.native('b', 'unlink')
        drop_caches()
    elif variant == 'drop-old-uncached':
        # The new name's dentry was dropped and the old name goes: no dentry
        # holds the overlay inode, which is evicted with its provenance.
        link('a', 'b')
        case.native('a', 'unlink')
        names = ['b']
    elif variant == 'foreign-link':
        os.link(case.mount / 'a', case.mount / 'b')
        names = ['a', 'b']
    elif variant == 'into-fresh-subtree':
        case.native('d', 'mkdir')
        link('a', 'd/b')
        case.native('a', 'unlink')
        names = ['d']
    elif variant == 'other-scope':
        a.writer_scope('end', scope)
        a.writer_scope('ack', scope)
        scope = 2
        a.writer_scope('begin', scope)
        link('a', 'b')
        case.native('a', 'unlink')
        names = ['b']
    a.writer_scope('end', scope)
    records = case.records()
    for name in names:
        record = records[name]
        assert not record['flags'] & agentfs.COMPLETE and record['flags'] & agentfs.TAINTED, record
        case.route(name, kind='subtree' if name == 'd' else 'file', allowed=False)


def k2_sealed_after_end(case):
    # Two objects, each linked and back to one name, both verified at the
    # scope end. A foreign write through one of them afterwards ends the
    # completeness of every sealed name: the other object's names cannot be
    # told apart from the first one's.
    a = case.api
    a.writer_scope('begin', 1)
    for name in ('x', 'y'):
        case.native(name)
        command(base / 'writer', 'link', case.mount / name, case.mount / (name + '.alias'))
        case.native(name + '.alias', 'unlink')
    a.writer_scope('end', 1)
    records = case.records()
    k2_born(records['x'])
    k2_born(records['y'])
    append(case.mount / 'y')
    records = case.records()
    for name in ('x', 'y'):
        assert not records[name]['flags'] & agentfs.COMPLETE, records[name]
        case.route(name, allowed=False)


# K2 step 3: a producer's rename or link with both names inside one clean
# subtree range keeps the range clean (the range moves as a whole, internal
# links with it), and a producer moves a fresh subtree root of the scope as a
# whole (rustc's "s-<id>-working" renamed to its final session name).
def k2_subtree_admitted(case, variant):
    if variant == 'rustc-session':
        # The crate's incremental directory exists from an earlier interval.
        (case.mount / 'inc').mkdir()
    before = case.checkpoint()
    case.ack(before)
    a = case.api
    a.writer_scope('begin', 1)
    writer = lambda *args: command(base / 'writer', *[case.mount / x if i else x
                                                       for i, x in enumerate(args)])
    root, files = 't', {}
    if variant == 'internal-rename-evicted':
        case.native('t', 'mkdir')
        case.native('t/a')
        drop_caches()
        writer('rename', 't/a', 't/b')
        files = {'t/b': b'producer\n'}
    elif variant == 'internal-directory-rename':
        case.native('t', 'mkdir')
        case.native('t/d', 'mkdir')
        case.native('t/d/f')
        writer('rename', 't/d', 't/e')
        files = {'t/e/f': b'producer\n'}
    elif variant == 'internal-link':
        case.native('t', 'mkdir')
        case.native('t/a')
        writer('link', 't/a', 't/b')
        case.native('t/b')
        files = {'t/a': b'producer\nproducer\n', 't/b': b'producer\nproducer\n'}
    elif variant == 'root-rename':
        case.native('w', 'mkdir')
        case.native('w/f')
        writer('rename', 'w', 't')
        files = {'t/f': b'producer\n'}
    elif variant == 'root-rename-into-range':
        case.native('t', 'mkdir')
        case.native('w', 'mkdir')
        case.native('w/f')
        writer('rename', 'w', 't/w')
        files = {'t/w/f': b'producer\n'}
    elif variant == 'rustc-session':
        root = 'inc/s-1-final'
        case.native('inc/s-1-working', 'mkdir')
        case.native('inc/s-1-working/query-cache.bin')
        case.native('inc/s-1-working/dep-graph.bin')
        writer('rename', 'inc/s-1-working', root)
        files = {root + '/query-cache.bin': b'producer\n',
                 root + '/dep-graph.bin': b'producer\n'}
    a.writer_scope('end', 1)
    records = case.records()
    k2_born(records[root])
    if variant.startswith('root-rename') or variant == 'rustc-session':
        old = 'inc/s-1-working' if variant == 'rustc-session' else 'w'
        assert records[old]['presence'] == 2 and not records[old]['flags'] & BAD, records[old]
    case.route(root, kind='subtree')
    for name, content in files.items():
        assert (case.mount / name).read_bytes() == content, name
        assert (case.directory / 'sidecar' / name).read_bytes() == content, name
    if variant == 'internal-link':
        sidecar = case.directory / 'sidecar/t'
        assert (sidecar / 'a').stat().st_ino == (sidecar / 'b').stat().st_ino
    after = case.checkpoint()
    case.ack(after, 1)
    case.restore(after, [(root, 'add', 'subtree')])
    assert not (case.mount / root).exists()
    case.restore(before, [])
    assert not (case.mount / root).exists()


def k2_subtree_rejected(case, variant):
    if variant == 'old-object-into-range':
        (case.mount / 'old').write_text('persistent\n')
    generation = case.checkpoint()
    case.ack(generation)
    a = case.api
    scope = 1
    a.writer_scope('begin', scope)
    writer = lambda *args: command(base / 'writer', *[case.mount / x if i else x
                                                       for i, x in enumerate(args)])
    root = 't'
    if variant == 'foreign-internal-rename':
        case.native('t', 'mkdir')
        case.native('t/a')
        os.rename(case.mount / 't/a', case.mount / 't/b')
    elif variant == 'old-object-into-range':
        case.native('t', 'mkdir')
        writer('rename', 'old', 't/old')
    elif variant == 'link-out-of-range':
        case.native('t', 'mkdir')
        case.native('t/a')
        writer('link', 't/a', 'out')
    elif variant == 'link-into-range':
        case.native('a')
        case.native('t', 'mkdir')
        writer('link', 'a', 't/a')
    elif variant == 'linked-renamed-out':
        # An internal alias stays behind: the range would share an object
        # with a name outside it.
        case.native('t', 'mkdir')
        case.native('t/a')
        writer('link', 't/a', 't/b')
        writer('rename', 't/a', 'out')
    elif variant == 'root-rename-foreign':
        case.native('w', 'mkdir')
        case.native('w/f')
        os.rename(case.mount / 'w', case.mount / 't')
    elif variant == 'root-rename-other-scope':
        case.native('w', 'mkdir')
        case.native('w/f')
        a.writer_scope('end', scope)
        a.writer_scope('ack', scope)
        scope = 2
        a.writer_scope('begin', scope)
        writer('rename', 'w', 't')
    elif variant == 'root-rename-foreign-child':
        case.native('w', 'mkdir')
        case.native('w/f')
        append(case.mount / 'w/f')
        writer('rename', 'w', 't')
    a.writer_scope('end', scope)
    record = case.records()[root]
    assert record['flags'] & agentfs.TAINTED and not record['flags'] & agentfs.COMPLETE, record
    case.route(root, kind='subtree', allowed=False)


# K2 step 4: an object with more than one name (a producer's hard link of a
# clean object) is admitted, evicted and pinned only as a whole, every one of
# its names an entry of the same operation in one commit; the names never
# span the upper layer and the sidecar.
CAP_ALIAS_GROUPS = 1 << 9
FAULT_PARAM = Path('/sys/module/overlay/parameters/agentfs_policy_fault_after')
GROUP = ('deps/rg-1', 'rg')


def k2_group_setup(case, names=GROUP):
    assert case.api.caps().capabilities & CAP_ALIAS_GROUPS, 'kernel lacks OVL_AGENTFS_CAP_ALIAS_GROUPS'
    # cargo's deps/ exists from an earlier build: its names get exact records.
    (case.mount / 'deps').mkdir()
    before = case.checkpoint()
    case.ack(before)
    case.api.writer_scope('begin', 1)
    case.native(names[0])
    for name in names[1:]:
        command(base / 'writer', 'link', case.mount / names[0], case.mount / name)
    case.api.writer_scope('end', 1)
    records = case.records()
    for name in names:
        k2_born(records[name])
    return before


def k2_same_object(*paths):
    stats = [path.stat() for path in paths]
    assert len({(s.st_dev, s.st_ino) for s in stats}) == 1, paths
    assert all(s.st_nlink == len(paths) for s in stats), [s.st_nlink for s in stats]


def k2_group(case, variant):
    before = k2_group_setup(case)
    sidecar, upper = case.directory / 'sidecar', case.upper
    if variant == 'incomplete':
        outcome = batch(case, ('add', 'file', GROUP[0]))
        assert codes(outcome) == [REJECTED] and outcome['migrated'] == 0, outcome
        assert rules(case) == 0
        k2_same_object(*(upper / name for name in GROUP))
        return
    outcome = batch(case, *[('add', 'file', name) for name in GROUP])
    assert codes(outcome) == [ACCEPTED, ACCEPTED] and outcome['migrated'] == 2, outcome
    assert rules(case) == 2
    k2_same_object(*(sidecar / name for name in GROUP))
    assert not any((upper / name).exists() for name in GROUP)
    for name in GROUP:
        assert (case.mount / name).read_bytes() == b'producer\n'
    k2_same_object(*(case.mount / name for name in GROUP))
    if variant == 'admitted':
        after = case.checkpoint()
        case.ack(after, 1)
        case.restore(after, [(name, 'add', 'file') for name in GROUP])
        assert not any((case.mount / name).exists() for name in GROUP)
        case.restore(before, [])
        assert not any((case.mount / name).exists() for name in GROUP)
    elif variant in ('evict', 'pin'):
        outcome = batch(case, (variant, 'file', GROUP[0]))
        assert codes(outcome) == [ALIASED if variant == 'evict' else REJECTED], outcome
        k2_same_object(*(sidecar / name for name in GROUP))
        outcome = batch(case, *[(variant, 'file', name) for name in GROUP])
        assert codes(outcome) == [ACCEPTED, ACCEPTED] and outcome['migrated'] == 2, outcome
        k2_same_object(*(upper / name for name in GROUP))
        assert not any((sidecar / name).exists() for name in GROUP)
        assert rules(case) == (0 if variant == 'evict' else 2)
        for name in GROUP:
            assert (case.mount / name).read_bytes() == b'producer\n'
            if variant == 'pin':
                assert query(case, name)['state'] == 2, query(case, name)
        generation = case.checkpoint()
        case.ack(generation, 1)
        case.restore(generation, [] if variant == 'evict' else
                     [(name, 'pin', 'file') for name in GROUP])
        for name in GROUP:
            assert (case.mount / name).read_bytes() == b'producer\n'


def k2_group_fault(case, point, after='recover'):
    # Point 5: the step after the first name's move fails and is undone, so
    # the commit refuses the group with both names where they were; as after
    # any refused commit, the reservations are reclaimed and the names need
    # a new birth. Point 6: the undo fails too: the names stay split across
    # the two layers, of one object, and recovery is required before any
    # checkpoint (the live view, as after any indeterminate move, waits for
    # recovery). A cold recovery on a new mount must then refuse (split_alias)
    # instead of installing the routes one by one; restoring the last
    # checkpoint (on the mount that knows it) leaves a consistent workspace.
    before = k2_group_setup(case)
    sidecar, upper = case.directory / 'sidecar', case.upper
    FAULT_PARAM.write_text(f'{point}\n')
    try:
        batch(case, *[('add', 'file', name) for name in GROUP], ok=False)
    finally:
        FAULT_PARAM.write_text('0\n')
    status = json.loads(command(policy, 'status', case.mount).stdout)
    assert rules(case) == 0, status
    if point == 5:
        assert not status['recovery_required'], status
        k2_same_object(*(upper / name for name in GROUP))
        assert not any((sidecar / name).exists() for name in GROUP)
        for name in GROUP:
            assert (case.mount / name).read_bytes() == b'producer\n'
        refused = batch(case, *[('add', 'file', name) for name in GROUP], ok=False)
        assert 'Permission denied' in refused.stderr, refused.stderr
        return
    assert status['recovery_required'], status
    k2_same_object(sidecar / GROUP[0], upper / GROUP[1])
    case.checkpoint(allowed=False)
    if after == 'restore':
        case.restore(before, [])
        assert not any((case.mount / name).exists() for name in GROUP)
        assert not any((case.directory / 'sidecar' / name).exists() for name in GROUP)
        assert not json.loads(command(policy, 'status', case.mount).stdout)['recovery_required']
        return
    # A new mount of the same layers, as after a controller crash.
    command('umount', case.mount)
    command('mount', '-t', 'overlay', 'overlay', '-o',
            f'lowerdir={case.directory / "upper"}:{case.directory / "lower"},'
            f'upperdir={case.upper},workdir={case.directory / "work-1"},'
            f'sidecar={case.directory / "sidecar"},'
            f'sidecar_workdir={case.directory / "sidecar-work"}', case.mount)
    case.api = agentfs.API(case.mount)
    manifest = case.directory / 'recover-split.json'
    manifest.write_text(json.dumps({
        'session_id': case.api.identity[0], 'epoch': 0, 'committed_routes': [],
        'unresolved_intents': [dict(path=name, operation='add', scope='file',
                                    request_id=f'{0x5600 + index:016x}')
                               for index, name in enumerate(GROUP, 1)]}))
    refused = command(policy, 'recover', '--manifest', manifest,
                      '--session', case.api.identity[0], '--mount', case.mount, ok=False)
    assert refused.returncode, refused
    assert f'policy recovery {GROUP[0]}: split_alias' in refused.stderr, refused.stderr
    assert rules(case) == 0
    assert json.loads(command(policy, 'status', case.mount).stdout)['recovery_required']


def k2_group_refused(case, variant):
    names = GROUP
    if variant == 'over-16':
        names = (GROUP[0], *[f'alias-{i}' for i in range(16)])
    k2_group_setup(case, names)
    if variant == 'over-16':
        outcome = batch(case, *[('add', 'file', name) for name in names[:16]])
        assert codes(outcome) == [REJECTED] * 16 and outcome['migrated'] == 0, outcome
    elif variant in ('foreign-after-end', 'foreign-alias-unlinked-after-end'):
        # After the scope's end a foreign change through a sealed name ends
        # every sealed name's completeness: the remaining name cannot be
        # admitted alone once the written alias is gone.
        append(case.mount / GROUP[1])
        if variant == 'foreign-alias-unlinked-after-end':
            os.unlink(case.mount / GROUP[1])
        records = case.records()
        assert not records[GROUP[0]]['flags'] & agentfs.COMPLETE, records[GROUP[0]]
        case.route(GROUP[0], allowed=False)
    assert rules(case) == 0



# D40: cargo rebuilds an admitted alias group. It removes the hashed name
# ("deps/rg-<hash>"), the linker writes it again, and cargo replaces the
# uplifted name ("target/debug/rg"), by a link or, when that fails, a copy.
# Deleting one name of a sidecar object does not poison the name: every name
# of a sidecar object is an admitted route, so nothing of it stays at a
# persistent name. Before the fix the hashed name was poisoned and pinned
# alone, and every later rebuild kept it in a checkpoint.
# The link variants (kernel 0012): the two routes are one alias group in the
# rule table, so the link between them stays in the sidecar (no EXDEV, no
# copy) and binds the names without the scope-end seal; "link-drop" evicts
# the objects' inodes before the link and before the scope's end, which the
# seal did not survive.
CAP_ALIAS_GROUP_IDS = 1 << 10


def group_numbers(case, names):
    numbers = [query(case, name)['group'] for name in names]
    return numbers


def d40_group_rebuild(case, variant):
    before = k2_group_setup(case)
    outcome = batch(case, *[('add', 'file', name) for name in GROUP])
    assert codes(outcome) == [ACCEPTED, ACCEPTED], outcome
    case.ack(case.checkpoint(), 1)
    a = case.api
    w = lambda *args: command(base / 'writer', *[case.mount / x if i else x
                                                  for i, x in enumerate(args)])
    a.writer_scope('begin', 2)
    if variant == 'foreign-write':
        append(case.mount / GROUP[0])
    if variant.startswith('link'):
        assert case.api.caps().capabilities & CAP_ALIAS_GROUP_IDS, 'kernel lacks OVL_AGENTFS_CAP_ALIAS_GROUP_IDS'
        numbers = group_numbers(case, GROUP)
        assert numbers[0] and len(set(numbers)) == 1, numbers
    w('unlink', GROUP[0])
    case.native(GROUP[0])
    if variant == 'link-drop':
        drop_caches()
    w('unlink', GROUP[1])
    if variant.startswith('link'):
        w('link', GROUP[0], GROUP[1])
    else:
        case.native(GROUP[1])
    if variant == 'link-drop':
        drop_caches()
    a.writer_scope('end', 2)
    records = case.records()
    if variant.startswith('link'):
        assert group_numbers(case, GROUP) == numbers, (group_numbers(case, GROUP), numbers)
    if variant == 'foreign-write':
        # The foreign write still poisons the name: the rebirth is rejected.
        assert records[GROUP[0]]['flags'] & BAD, records[GROUP[0]]
        assert not records[GROUP[0]]['flags'] & agentfs.COMPLETE, records[GROUP[0]]
        return
    for name in GROUP:
        k2_born(records[name])
    sidecar = case.directory / 'sidecar'
    if variant.startswith('link'):
        k2_same_object(*(sidecar / name for name in GROUP))
        k2_same_object(*(case.mount / name for name in GROUP))
    else:
        assert (sidecar / GROUP[0]).stat().st_ino != (sidecar / GROUP[1]).stat().st_ino
    for name in GROUP:
        assert (sidecar / name).read_bytes() == b'producer\n', name
        assert (case.mount / name).read_bytes() == b'producer\n', name
        assert not (case.upper / name).exists(), name
    after = case.checkpoint()
    case.ack(after, 2)
    if variant == 'link-pin':
        # The relinked names are one group again: pinned only whole.
        outcome = batch(case, ('pin', 'file', GROUP[0]))
        assert codes(outcome) == [REJECTED], outcome
        outcome = batch(case, *[('pin', 'file', name) for name in GROUP])
        assert codes(outcome) == [ACCEPTED, ACCEPTED] and outcome['migrated'] == 2, outcome
        k2_same_object(*(case.upper / name for name in GROUP))
        assert group_numbers(case, GROUP) == [0, 0]
        return
    case.restore(after, [(name, 'add', 'file') for name in GROUP])
    assert not any((case.mount / name).exists() for name in GROUP)
    if variant.startswith('link'):
        # The import of the generation's descriptor brings the group back.
        assert group_numbers(case, GROUP) == numbers, (group_numbers(case, GROUP), numbers)
    case.restore(before, [])
    assert not any((case.mount / name).exists() for name in GROUP)


def tree(root, skip=()):
    """Every name under root (a directory: None, a file: its bytes), but skip."""
    found = {}
    for path in sorted(root.rglob('*')):
        name = str(path.relative_to(root))
        if name in skip:
            continue
        found[name] = None if path.is_dir() else path.read_bytes()
    return found


def group_rebuild(case, scope, names=GROUP, drop=False, new=None):
    """cargo's rebuild of the uplifted pair in one scope: remove the hashed
    name (new: write another hashed name instead), write it, remove the
    uplifted name and link it to the hashed one."""
    w = lambda *args: command(base / 'writer', *[case.mount / x if i else x
                                                  for i, x in enumerate(args)])
    hashed = new or names[0]
    case.api.writer_scope('begin', scope)
    if not new and (case.mount / names[0]).exists():
        w('unlink', names[0])
    case.native(hashed)
    if drop:
        drop_caches()
    if (case.mount / names[1]).exists():
        w('unlink', names[1])
    w('link', hashed, names[1])
    if drop:
        drop_caches()
    case.api.writer_scope('end', scope)


def d40_group_lower(case, variant):
    # The two names are one object in a lower layer (cargo's output in the
    # image), are rebuilt and admitted, then rebuilt in the group: the link
    # between the routes works while the older lower version sits under both
    # names (kernel 0010 keeps it out of the sidecar files' stacks), with the
    # inodes cached or evicted ("drop": the rebuilds in the group need no
    # seal; the first binding of the unadmitted pair still does), and again
    # after a restore of the admitted generation.
    assert case.api.caps().capabilities & CAP_ALIAS_GROUP_IDS, 'kernel lacks OVL_AGENTFS_CAP_ALIAS_GROUP_IDS'
    drop = variant == 'drop'
    sidecar = case.directory / 'sidecar'
    (case.mount / 'deps').mkdir()
    case.ack(case.checkpoint())
    group_rebuild(case, 1)
    first = case.checkpoint()
    case.ack(first, 1)
    group_rebuild(case, 2)
    records = case.records()
    for name in GROUP:
        k2_born(records[name])
    outcome = batch(case, *[('add', 'file', name) for name in GROUP])
    assert codes(outcome) == [ACCEPTED, ACCEPTED] and outcome['migrated'] == 2, outcome
    numbers = group_numbers(case, GROUP)
    assert numbers[0] and len(set(numbers)) == 1, numbers
    second = case.checkpoint()
    case.ack(second, 2)
    group_rebuild(case, 3, drop=drop)
    records = case.records()
    for name in GROUP:
        k2_born(records[name])
    k2_same_object(*(sidecar / name for name in GROUP))
    k2_same_object(*(case.mount / name for name in GROUP))
    third = case.checkpoint()
    case.ack(third, 3)
    case.restore(third, [(name, 'add', 'file') for name in GROUP])
    assert not any((case.mount / name).exists() for name in GROUP)
    assert group_numbers(case, GROUP) == numbers, (group_numbers(case, GROUP), numbers)
    group_rebuild(case, 4, drop=drop)
    records = case.records()
    for name in GROUP:
        k2_born(records[name])
    k2_same_object(*(sidecar / name for name in GROUP))
    for name in GROUP:
        assert (case.mount / name).read_bytes() == b'producer\n', name


def d40_group_contagion(case, variant):
    # A change of the object through one name of an admitted group reaches
    # every name: a foreign append, or a writable shared mapping (a lost
    # event), through "rg" also costs "deps/rg-1" its completeness, and the
    # group is pinned only whole.
    k2_group_setup(case)
    outcome = batch(case, *[('add', 'file', name) for name in GROUP])
    assert codes(outcome) == [ACCEPTED, ACCEPTED], outcome
    case.ack(case.checkpoint(), 1)
    if variant == 'foreign-write':
        append(case.mount / GROUP[1])
    else:
        with open(case.mount / GROUP[1], 'r+b') as stream:
            mapping = mmap.mmap(stream.fileno(), 0)
            mapping[:1] = b'P'
            mapping.close()
    records = case.records()
    for name in GROUP:
        assert records[name]['flags'] & BAD, records[name]
    # The other name has lost its completeness (a lost event leaves COMPLETE
    # on the mapped name's own protected record, beside TAINTED|UNKNOWN).
    assert not records[GROUP[0]]['flags'] & agentfs.COMPLETE, records[GROUP[0]]
    outcome = batch(case, ('pin', 'file', GROUP[0]))
    assert codes(outcome) == [REJECTED], outcome
    outcome = batch(case, *[('pin', 'file', name) for name in GROUP])
    assert codes(outcome) == [ACCEPTED, ACCEPTED] and outcome['migrated'] == 2, outcome


def d40_group_numbers(case):
    # Group numbers stay unique among the rules, and small, over many rounds
    # of ADD, EVICT and PIN: each round admits a new two-name object; every
    # second round evicts the oldest admitted one and every eighth pins the
    # newest (a PIN stays). A restore of the last generation brings every
    # group back.
    assert case.api.caps().capabilities & CAP_ALIAS_GROUP_IDS, 'kernel lacks OVL_AGENTFS_CAP_ALIAS_GROUP_IDS'
    (case.mount / 'deps').mkdir()
    case.ack(case.checkpoint())
    live, pinned = {}, []

    def check():
        numbers = {}
        for key, names in live.items():
            values = group_numbers(case, names)
            assert values[0] and len(set(values)) == 1, (names, values)
            numbers[key] = values[0]
        assert len(set(numbers.values())) == len(numbers), numbers
        assert max(numbers.values(), default=0) <= rules(case) + 1, (numbers, rules(case))
        for names in pinned:
            assert group_numbers(case, names) == [0, 0], names
        return numbers
    generation = None
    for round in range(1, 49):
        names = (f'deps/o{round}-1', f'o{round}')
        case.api.writer_scope('begin', round)
        case.native(names[0])
        command(base / 'writer', 'link', case.mount / names[0], case.mount / names[1])
        case.api.writer_scope('end', round)
        outcome = batch(case, *[('add', 'file', name) for name in names])
        assert codes(outcome) == [ACCEPTED, ACCEPTED], (round, outcome)
        live[round] = names
        if round % 2 == 0:
            victim = live.pop(min(live))
            outcome = batch(case, *[('evict', 'file', name) for name in victim])
            assert codes(outcome) == [ACCEPTED, ACCEPTED], (round, outcome)
        if round % 8 == 0:
            chosen = live.pop(max(live))
            outcome = batch(case, *[('pin', 'file', name) for name in chosen])
            assert codes(outcome) == [ACCEPTED, ACCEPTED], (round, outcome)
            pinned.append(chosen)
        numbers = check()
        generation = case.checkpoint()
        case.ack(generation, round)
    routes = [(name, 'add', 'file') for names in live.values() for name in names]
    routes += [(name, 'pin', 'file') for names in pinned for name in names]
    case.restore(generation, routes)
    assert check() == numbers


# D40 (kernel 0013): after a hash change cargo removes the uplifted name "rg",
# a route of the group admitted with "deps/rg-1", writes "deps/rg-2" (an upper
# file, no route) and links it at "rg". The route holds no object, so the link
# releases it instead of crossing the layers (EXDEV, and a whole copy): the
# rule keeps "rg" in the upper layer (state RELEASED) and the link stays
# there. No checkpoint is taken until a commit settles the release: the
# controller admits the new pair as a group ("admit"), or evicts the released
# rule ("evict"). A drop of the inodes before the scope's end loses the
# ordinary seal of the new pair: it is not admitted, only evicted. A link
# while a policy transaction is prepared, and a link by a process that is
# not a producer, still get EXDEV. A restore while a route is released
# installs the target generation's table, with its groups, byte for byte,
# and the next rebuild links in the group again ("rollback"). A new mount
# (after a controller crash) reports the released route removed ("recover").
ADMITTED, RELEASED = 1, 3


def remount(case):
    """A new mount of the case's layers, as after a controller crash."""
    serial = int(case.upper.name.rsplit('-', 1)[1])
    lowers = [case.directory / f'upper-{n}' for n in range(serial - 1, 0, -1)]
    lowers += [case.directory / 'upper', case.directory / 'lower']
    command('umount', case.mount)
    command('mount', '-t', 'overlay', 'overlay', '-o',
            f'lowerdir={":".join(map(str, lowers))},'
            f'upperdir={case.upper},workdir={case.directory / f"work-{serial}"},'
            f'sidecar={case.directory / "sidecar"},'
            f'sidecar_workdir={case.directory / "sidecar-work"}', case.mount)
    case.api = agentfs.API(case.mount)


def d40_release(case, variant):
    k2_group_setup(case)
    sidecar = case.directory / 'sidecar'
    outcome = batch(case, *[('add', 'file', name) for name in GROUP])
    assert codes(outcome) == [ACCEPTED, ACCEPTED], outcome
    numbers = group_numbers(case, GROUP)
    first = case.checkpoint()
    case.ack(first, 1)
    persistent = tree(case.mount, skip=GROUP)
    new = 'deps/rg-2'
    w = lambda *args, ok=True: command(base / 'writer', *[case.mount / x if i else x
                                                          for i, x in enumerate(args)], ok=ok)
    case.api.writer_scope('begin', 2)
    w('unlink', GROUP[1])
    case.native(new)
    if variant == 'pending':
        pending = case.api.policy_prepare('unrelated')
        refused = w('link', new, GROUP[1], ok=False)
        assert refused.returncode and 'Invalid cross-device link' in refused.stderr, refused
        assert query(case, GROUP[1])['state'] == ADMITTED, query(case, GROUP[1])
        case.api.policy_abort(pending.transaction_id)
    elif variant == 'foreign':
        rejected(lambda: os.link(case.mount / new, case.mount / GROUP[1]), (errno.EXDEV,))
        assert query(case, GROUP[1])['state'] == ADMITTED, query(case, GROUP[1])
    w('link', new, GROUP[1])
    if variant == 'drop':
        drop_caches()
    case.api.writer_scope('end', 2)
    state = query(case, GROUP[1])
    assert state['state'] == RELEASED and state['desired_owner'] == 'upper', state
    assert state['group'] == 0 and group_numbers(case, GROUP[:1]) == numbers[:1], state
    records = case.records()
    assert records[GROUP[1]]['routing_state'] == RELEASED, records[GROUP[1]]
    k2_same_object(case.upper / new, case.upper / GROUP[1])
    assert (sidecar / GROUP[0]).stat().st_nlink == 1 and not (sidecar / GROUP[1]).exists()
    case.checkpoint(allowed=False)
    if variant == 'rollback':
        case.restore(first, [(name, 'add', 'file') for name in GROUP])
        for name in GROUP:
            state = query(case, name)
            assert state['state'] == ADMITTED and state['desired_owner'] == 'sidecar', state
        assert group_numbers(case, GROUP) == numbers
        assert tree(case.mount) == persistent, (tree(case.mount), persistent)
        group_rebuild(case, 3)
        records = case.records()
        for name in GROUP:
            k2_born(records[name])
        k2_same_object(*(sidecar / name for name in GROUP))
        case.ack(case.checkpoint(), 3)
        return
    if variant == 'recover':
        remount(case)
        manifest = case.directory / 'recover-released.json'
        manifest.write_text(json.dumps({
            'session_id': case.api.identity[0], 'epoch': 1,
            'committed_routes': [dict(path=name, operation='add', scope='file', owner='sidecar',
                                      request_id=f'{index:016x}')
                                 for index, name in enumerate(GROUP, 1)],
            'unresolved_intents': []}))
        recovered = json.loads(command(policy, 'recover', '--manifest', manifest,
                                       '--session', case.api.identity[0],
                                       '--mount', case.mount).stdout)
        results = {r['path']: r for r in recovered['results']}
        assert results[GROUP[0]]['result'] == 'installed', recovered
        assert results[GROUP[1]]['result'] == 'removed', recovered
        assert results[GROUP[1]]['physical_owner'] == 'upper', recovered
        assert recovered['nr_rules'] == 1 and rules(case) == 1, recovered
        assert query(case, GROUP[1])['state'] == 0
        for name in (GROUP[1], new):
            assert (case.mount / name).read_bytes() == b'producer\n', name
        return
    if variant in ('admit', 'pending', 'foreign'):
        for name in (new, GROUP[1]):
            k2_born(records[name])
        outcome = batch(case, *[('add', 'file', name) for name in (new, GROUP[1])])
        assert codes(outcome) == [ACCEPTED, ACCEPTED] and outcome['migrated'] == 2, outcome
        k2_same_object(sidecar / new, sidecar / GROUP[1])
        assert not (case.upper / new).exists() and not (case.upper / GROUP[1]).exists()
        pair = group_numbers(case, (new, GROUP[1]))
        assert pair[0] and len(set(pair)) == 1 and pair[0] != numbers[0], (pair, numbers)
        assert query(case, GROUP[1])['state'] == ADMITTED
        after = case.checkpoint()
        case.ack(after, 2)
        # The next rebuild links inside the new group.
        group_rebuild(case, 3, names=(new, GROUP[1]))
        records = case.records()
        for name in (new, GROUP[1]):
            k2_born(records[name])
        k2_same_object(sidecar / new, sidecar / GROUP[1])
        case.ack(case.checkpoint(), 3)
        case.restore(first, [(name, 'add', 'file') for name in GROUP])
        assert tree(case.mount) == persistent, (tree(case.mount), persistent)
        return
    if variant == 'drop':
        # The seal found the evicted inodes without provenance.
        records = case.records()
        assert not records[GROUP[1]]['flags'] & agentfs.COMPLETE, records[GROUP[1]]
        refused = batch(case, *[('add', 'file', name) for name in (new, GROUP[1])], ok=False)
        assert 'Permission denied' in refused.stderr, refused.stderr
    outcome = batch(case, ('evict', 'file', GROUP[1]))
    assert codes(outcome) == [ACCEPTED] and outcome['migrated'] == 0, outcome
    assert query(case, GROUP[1])['state'] == 0 and rules(case) == 1
    k2_same_object(case.upper / new, case.upper / GROUP[1])
    generation = case.checkpoint()
    case.ack(generation, 2)
    case.restore(generation, [(GROUP[0], 'add', 'file')])
    k2_same_object(case.mount / new, case.mount / GROUP[1])
    for name in (new, GROUP[1]):
        assert (case.mount / name).read_bytes() == b'producer\n', name
    assert not (case.mount / GROUP[0]).exists()


def sidecar_whiteouts(case):
    """The whiteouts (0/0 character devices) anywhere in the sidecar."""
    return sorted(str(p.relative_to(case.directory / 'sidecar'))
                  for p in (case.directory / 'sidecar').rglob('*')
                  if stat.S_ISCHR(p.lstat().st_mode) and p.lstat().st_rdev == 0)


def d40_release_lower(case, variant):
    # The image's lower layer holds an older version of the names (cargo's
    # output in the image): cargo's removal of the admitted "rg" leaves a
    # whiteout in the sidecar over it, the link of the new hashed name
    # releases the route and makes the link in the upper layer, over nothing
    # there. A name whose route is not a sidecar route never consults the
    # sidecar (ovl_lookup()), so its whiteout cannot hide the upper file.
    #   admit:   the pair admitted again moves over that whiteout; lookups,
    #            evicted inodes and both rollbacks see what they should;
    #   visible: the upper file through evicted inodes and a new mount;
    #   evict:   the released rule evicted: the name stays in the upper layer
    #            through checkpoints and rebuilds, the one whiteout stays the
    #            only one (no growth), the pair can be admitted again over it,
    #            and a restore shows the upper file.
    sidecar, upper_name = case.directory / 'sidecar', GROUP[1]
    w = lambda *args: command(base / 'writer', *[case.mount / x if i else x
                                                  for i, x in enumerate(args)])

    def rebuild(scope, hashed):
        case.api.writer_scope('begin', scope)
        if (case.mount / upper_name).exists():
            w('unlink', upper_name)
        case.native(hashed)
        w('link', hashed, upper_name)
        case.api.writer_scope('end', scope)

    def visible(hashed):
        assert (case.mount / upper_name).read_bytes() == b'producer\n'
        k2_same_object(case.mount / hashed, case.mount / upper_name)

    case.ack(case.checkpoint())
    rebuild(1, GROUP[0])
    records = case.records()
    for name in GROUP:
        k2_born(records[name])
    outcome = batch(case, *[('add', 'file', name) for name in GROUP])
    assert codes(outcome) == [ACCEPTED, ACCEPTED], outcome
    first = case.checkpoint()
    case.ack(first, 1)
    persistent = tree(case.mount, skip=GROUP)
    new = 'deps/rg-2'
    rebuild(2, new)
    state = query(case, upper_name)
    assert state['state'] == RELEASED and state['desired_owner'] == 'upper', state
    records = case.records()
    for name in (new, upper_name):
        k2_born(records[name])
    visible(new)
    k2_same_object(case.upper / new, case.upper / upper_name)
    assert sidecar_whiteouts(case) == [upper_name], sidecar_whiteouts(case)
    case.checkpoint(allowed=False)
    if variant == 'visible':
        drop_caches()
        visible(new)
        remount(case)
        visible(new)
        return
    if variant == 'admit':
        # The name with the whiteout first: its object moves by rename (the
        # next one by a link, as in "evict" below).
        outcome = batch(case, *[('add', 'file', name) for name in (upper_name, new)])
        assert codes(outcome) == [ACCEPTED, ACCEPTED] and outcome['migrated'] == 2, outcome
        k2_same_object(sidecar / new, sidecar / upper_name)
        assert sidecar_whiteouts(case) == [], sidecar_whiteouts(case)
        visible(new)
        drop_caches()
        visible(new)
        after = case.checkpoint()
        case.ack(after, 2)
        case.restore(after, [(name, 'add', 'file') for name in (*GROUP, new)])
        assert not (case.mount / upper_name).exists() and not (case.mount / new).exists()
        case.restore(first, [(name, 'add', 'file') for name in GROUP])
        assert tree(case.mount) == persistent, (tree(case.mount), persistent)
        return
    outcome = batch(case, ('evict', 'file', upper_name))
    assert codes(outcome) == [ACCEPTED] and outcome['migrated'] == 0, outcome
    assert query(case, upper_name)['state'] == 0
    visible(new)
    assert sidecar_whiteouts(case) == [upper_name], sidecar_whiteouts(case)
    generation = case.checkpoint()
    case.ack(generation, 2)
    # Rebuilds with the name unrouted: links in the upper layer, the whiteout
    # stays the only one.
    for scope, hashed in ((3, 'deps/rg-3'), (4, 'deps/rg-4')):
        rebuild(scope, hashed)
        visible(hashed)
        assert sidecar_whiteouts(case) == [upper_name], sidecar_whiteouts(case)
        generation = case.checkpoint()
        case.ack(generation, scope)
    # The pair is admitted again: the object moves over the whiteout.
    rebuild(5, 'deps/rg-5')
    records = case.records()
    for name in ('deps/rg-5', upper_name):
        k2_born(records[name])
    outcome = batch(case, *[('add', 'file', name) for name in ('deps/rg-5', upper_name)])
    assert codes(outcome) == [ACCEPTED, ACCEPTED] and outcome['migrated'] == 2, outcome
    k2_same_object(sidecar / 'deps/rg-5', sidecar / upper_name)
    assert sidecar_whiteouts(case) == [], sidecar_whiteouts(case)
    visible('deps/rg-5')
    case.ack(case.checkpoint(), 5)
    # A restore of the generation where the name was upper shows its file.
    case.restore(generation, [(GROUP[0], 'add', 'file')])
    visible('deps/rg-4')


def d40_group_recover(case):
    # A new mount of the same layers (after a controller crash) numbers the
    # complete groups again from the sidecar's inodes.
    k2_group_setup(case)
    outcome = batch(case, *[('add', 'file', name) for name in GROUP])
    assert codes(outcome) == [ACCEPTED, ACCEPTED], outcome
    command('umount', case.mount)
    command('mount', '-t', 'overlay', 'overlay', '-o',
            f'lowerdir={case.directory / "upper"}:{case.directory / "lower"},'
            f'upperdir={case.upper},workdir={case.directory / "work-1"},'
            f'sidecar={case.directory / "sidecar"},'
            f'sidecar_workdir={case.directory / "sidecar-work"}', case.mount)
    case.api = agentfs.API(case.mount)
    manifest = case.directory / 'recover-group.json'
    manifest.write_text(json.dumps({
        'session_id': case.api.identity[0], 'epoch': 1,
        'committed_routes': [dict(path=name, operation='add', scope='file', owner='sidecar',
                                  request_id=f'{index:016x}')
                             for index, name in enumerate(GROUP, 1)],
        'unresolved_intents': []}))
    recovered = json.loads(command(policy, 'recover', '--manifest', manifest,
                                   '--session', case.api.identity[0],
                                   '--mount', case.mount).stdout)
    assert [r['result'] for r in recovered['results']] == ['installed', 'installed'], recovered
    numbers = group_numbers(case, GROUP)
    assert numbers[0] and len(set(numbers)) == 1, numbers

def rename_into_route(case, variant):
    # A route decides where an object is kept, never whether a rename
    # succeeds. A rename of an upper object onto a sidecar-owned name moves
    # the object into the sidecar as the route says: a fresh producer subtree
    # root or a clean producer file keeps the route clean, anything else
    # leaves it ambiguous, and the next checkpoint waits for the PIN that
    # moves the object back to the upper layer. Before the fix the
    # restore-add, in-tool-subtree and foreign cases failed with EXDEV
    # (e3a-sidecar-rust: cargo creates target/ as a temporary directory
    # renamed into place). A file with two names still gets EXDEV.
    a = case.api
    w = lambda *args: command(base / 'writer', *[case.mount / x if i else x
                                                for i, x in enumerate(args)])
    side = case.directory / 'sidecar'
    def bad(path):
        return case.records()[path]['flags'] & (BAD | agentfs.PRESERVE_RANGE)
    if variant == 'restore-add-masked':
        # The image holds an older t, and the restore gets a route that admits
        # t: an upper whiteout masks the older t, the sidecar is empty. No
        # descriptor of this generation carries that route, so its evidence
        # stays fenced (no scope, no save); the rename itself must succeed.
        first = case.checkpoint()
        case.ack(first)
        case.restore(first, [('t', 'add', 'subtree')], import_descriptor=False)
        assert 't' not in os.listdir(case.mount), os.listdir(case.mount)
        (case.mount / 'tX').mkdir()
        (case.mount / 'tX/CACHEDIR.TAG').write_bytes(b'producer\n')
        os.rename(case.mount / 'tX', case.mount / 't')
        (case.mount / 't/a').mkdir()
        (case.mount / 't/a/f').write_bytes(b'producer\n')
        assert sorted(os.listdir(case.mount / 't')) == ['CACHEDIR.TAG', 'a']
        assert (side / 't/a/f').read_bytes() == b'producer\n'
        assert (side / 't/CACHEDIR.TAG').read_bytes() == b'producer\n'
        assert not (case.mount / 't/old').exists() and 'tX' not in os.listdir(case.mount)
        return
    elif variant.startswith('restore-add'):
        case.admit('t', 'subtree')
        first = case.checkpoint()
        case.ack(first, 1)
        a.writer_scope('begin', 2)
        case.native('t/second')
        a.writer_scope('end', 2)
        case.route('t', 'pin', kind='subtree')
        assert (case.upper / 't/second').read_bytes() == b'producer\n'
        second = case.checkpoint()
        case.ack(second, 2)
        if variant == 'restore-add-via-pin':
            case.restore(second, [('t', 'pin', 'subtree')])
            assert (case.mount / 't/second').read_bytes() == b'producer\n'
    if variant.startswith('restore-add'):
        case.restore(first, [('t', 'add', 'subtree')])
        assert 't' not in os.listdir(case.mount), os.listdir(case.mount)
        a = case.api
        a.writer_scope('begin', 3)
        w('mkdir', 'tX')
        case.native('tX/CACHEDIR.TAG')
        w('rename', 'tX', 't')
        w('mkdir', 't/a')
        case.native('t/a/f')
        a.writer_scope('end', 3)
        assert sorted(os.listdir(case.mount / 't')) == ['CACHEDIR.TAG', 'a']
        assert (side / 't/a/f').read_bytes() == b'producer\n'
        assert (side / 't/CACHEDIR.TAG').read_bytes() == b'producer\n'
        assert 'tX' not in os.listdir(case.mount) and not bad('t'), case.records()['t']
        third = case.checkpoint()
        case.ack(third, 3)
        return
    if variant.startswith('in-tool-subtree') or variant == 'foreign-subtree':
        case.admit('t', 'subtree')
    else:
        case.admit('o')
    first = case.checkpoint()
    case.ack(first, 1)
    a.writer_scope('begin', 2)
    if variant.startswith('in-tool-subtree'):
        # cargo clean && cargo build in one tool: the rebuilt root is renamed
        # into place, or (the reference) created in place.
        w('unlink', 't/child')
        w('rmdir', 't')
        if variant == 'in-tool-subtree':
            w('mkdir', 'tX')
            case.native('tX/CACHEDIR.TAG')
            w('rename', 'tX', 't')
        else:
            w('mkdir', 't')
            case.native('t/CACHEDIR.TAG')
        w('mkdir', 't/debug')
        case.native('t/debug/f')
        a.writer_scope('end', 2)
        assert (side / 't/debug/f').read_bytes() == b'producer\n'
        assert sorted(os.listdir(case.mount / 't')) == ['CACHEDIR.TAG', 'debug']
        # Either way the deletion of the admitted root ended its clean
        # history: the rebuilt range is kept, and saved after its PIN.
        assert bad('t'), case.records()['t']
        case.checkpoint(allowed=False)
        case.route('t', 'pin', kind='subtree')
        assert (case.upper / 't/debug/f').read_bytes() == b'producer\n'
        case.ack(case.checkpoint(), 2)
    elif variant == 'in-tool-file':
        w('unlink', 'o')
        w('mkdir', 'tmp')
        case.native('tmp/o.new')
        w('rename', 'tmp/o.new', 'o')
        a.writer_scope('end', 2)
        assert (side / 'o').read_bytes() == b'producer\n' and not bad('o')
        case.ack(case.checkpoint(), 2)
    elif variant in ('foreign-file', 'foreign-subtree'):
        root = 't' if variant == 'foreign-subtree' else 'o'
        if root == 't':
            w('unlink', 't/child')
            w('rmdir', 't')
        else:
            w('unlink', 'o')
        a.writer_scope('end', 2)
        case.ack(case.checkpoint(), 2)
        # Not a producer: the object lands in the sidecar, the route is
        # tainted, and no checkpoint passes before its PIN.
        if root == 't':
            (case.mount / 'd').mkdir()
            (case.mount / 'd/f').write_text('foreign\n')
            os.rename(case.mount / 'd', case.mount / 't')
            assert (side / 't/f').read_text() == 'foreign\n'
        else:
            (case.mount / 'x').write_text('foreign\n')
            os.rename(case.mount / 'x', case.mount / 'o')
            assert (side / 'o').read_text() == 'foreign\n'
        assert bad(root), case.records()[root]
        case.checkpoint(allowed=False)
        case.route(root, 'pin', kind='subtree' if root == 't' else 'file')
        name = 't/f' if root == 't' else 'o'
        assert (case.upper / name).read_text() == 'foreign\n'
        assert not (side / name).exists()
        case.ack(case.checkpoint(), None)
        assert (case.mount / name).read_text() == 'foreign\n'
    elif variant == 'nlink':
        # Two names of one upper object never span the layers: EXDEV stays.
        w('unlink', 'o')
        case.native('n')
        w('link', 'n', 'n2')
        rejected(lambda: os.rename(case.mount / 'n2', case.mount / 'o'), (errno.EXDEV,))
        result = command(base / 'writer', 'rename', case.mount / 'n2', case.mount / 'o', ok=False)
        assert result.returncode and 'cross-device' in result.stderr, result.stderr
        a.writer_scope('end', 2)


def rename_across(case, variant):
    # The core hook (agentfs_rename_decide()): an object with lower data or a
    # copy-up origin renamed onto a sidecar-owned name crosses as a complete
    # upper copy, the old name keeps its lower version hidden, and the route
    # needs a PIN before the next checkpoint; an object renamed out of the
    # sidecar becomes persistent, and a route it leaves becomes dead. Before
    # the hook both failed with EXDEV.
    a = case.api
    w = lambda *args: command(base / 'writer', *[case.mount / x if i else x
                                                for i, x in enumerate(args)])
    side = case.directory / 'sidecar'
    def bad(path):
        return case.records()[path]['flags'] & (BAD | agentfs.PRESERVE_RANGE)
    if variant in ('persistent-file', 'image-file'):
        case.admit('t', 'subtree')
        if variant == 'persistent-file':
            (case.mount / 'x').write_text('persistent\n')
        content = 'persistent\n' if variant == 'persistent-file' else LOWER_X
        first = case.checkpoint()
        case.ack(first, 1)
        before = os.stat(case.mount / 'x').st_ino
        a.writer_scope('begin', 2)
        w('rename', 'x', 't/x')
        a.writer_scope('end', 2)
        assert (side / 't/x').read_text() == content
        assert 'x' not in os.listdir(case.mount) and not (case.mount / 'x').exists()
        assert (case.mount / 't/x').read_text() == content
        # The sidecar parent is marked impure (the copy keeps its origin).
        listed = {e.name: e.inode() for e in os.scandir(case.mount / 't')}
        after = os.stat(case.mount / 't/x').st_ino
        print('INODES', variant, 'before', before, 'after', after, 'readdir', listed.get('x'),
              'impure', os.getxattr(side / 't', 'trusted.overlay.impure', follow_symlinks=False)
              if 'trusted.overlay.impure' in os.listxattr(side / 't') else None, flush=True)
        assert sorted(listed) == ['child', 'x'], listed
        assert bad('t'), case.records()['t']
        case.checkpoint(allowed=False)
        case.route('t', 'pin', kind='subtree')
        assert (case.upper / 't/x').read_text() == content
        second = case.checkpoint()
        case.ack(second, 2)
        case.restore(second, [('t', 'pin', 'subtree')])
        assert (case.mount / 't/x').read_text() == content
        assert not (case.mount / 'x').exists()
        return
    if variant in ('out-exact', 'out-exact-reborn'):
        case.admit('o')
    else:
        a.writer_scope('begin', 1)
        for d in ('t', 't/d'):
            case.native(d, 'mkdir')
        for f in ('t/child', 't/d/f', 't/keep'):
            case.native(f)
        a.writer_scope('end', 1)
        case.route('t', kind='subtree')
    first = case.checkpoint()
    case.ack(first, 1)
    a.writer_scope('begin', 2)
    if variant == 'out-dir':
        # A name inside may share its inode with a sidecar name outside:
        # EXDEV, and mv copies instead.
        rejected(lambda: os.rename(case.mount / 't/d', case.mount / 'd'), (errno.EXDEV,))
        a.writer_scope('end', 2)
        assert (side / 't/d/f').read_bytes() == b'producer\n'
        return
    if variant == 'out-exact-reborn':
        # A producer of this scope rebuilds the routed file, then renames it.
        w('unlink', 'o')
        case.native('o')
    elif variant == 'out-file-fresh':
        # A clean object of this scope's producers: the rename publishes it.
        case.native('t/new')
    source, target, files = {
        'out-file': ('t/child', 'child', ['child']),
        'out-file-fresh': ('t/new', 'new', ['new']),
        'out-exact': ('o', 'o2', ['o2']),
        'out-exact-reborn': ('o', 'o2', ['o2']),
    }[variant]
    w('rename', source, target)
    a.writer_scope('end', 2)
    for name in files:
        assert (case.upper / name).read_bytes() == b'producer\n', name
        assert not (side / name).exists()
    root = 'o' if variant.startswith('out-exact') else 't'
    assert not bad(root), case.records()[root]
    if variant.startswith('out-exact'):
        # The route left behind is dead (ABSENT); K1 removes it.
        assert case.records()['o']['presence'] == 2, case.records()['o']
        installed = rules(case)
        assert codes(batch(case, ('remove-checked', 'file', 'o')))[0] in (1, 7)
        assert rules(case) == installed - 1
    if root == 't':
        assert sorted(os.listdir(case.mount / 't')) == sorted({'child', 'd', 'keep'} - {source[2:]})
        # The published name is a producer birth in the upper layer.
        if variant == 'out-file-fresh':
            assert case.records()['new']['flags'] & agentfs.BORN, case.records()['new']
    second = case.checkpoint()
    case.ack(second, 2)
    routes = [] if variant.startswith('out-exact') else [('t', 'add', 'subtree')]
    case.restore(second, routes)
    for name in files:
        assert (case.mount / name).read_bytes() == b'producer\n', name
    assert not (case.mount / source).exists()


def dead_route_parent(case, variant):
    # rm -rf or mv of a directory with routes below it. Once those routes are
    # dead (their objects removed), the directory goes in the upper layer
    # alone and its empty sidecar skeleton is removed with it; below a live
    # route the rename stays EXDEV. Before the fix the dead cases failed with
    # EXDEV (rm: cannot remove 'build': Invalid cross-device link). build/ is
    # persistent (in a lower layer after the checkpoint), so the mv cases
    # mount with redirect_dir=on, without which plain overlayfs refuses too.
    a = case.api
    m = case.mount
    w = lambda *args: command(base / 'writer', *[m / x if i else x for i, x in enumerate(args)])
    (m / 'build/obj').mkdir(parents=True, exist_ok=True)
    if variant == 'mv-lower':
        # The image holds build/obj/x.o. A producer rebuilds it and the route
        # is admitted; deleting the routed name leaves a sidecar whiteout over
        # the image's version. With redirect_dir on, mv build build.old must
        # not show that version again (it refuses: EXDEV).
        a.writer_scope('begin', 1)
        w('unlink', 'build/obj/x.o')
        case.native('build/obj/x.o')
        a.writer_scope('end', 1)
        case.route('build/obj/x.o')
        case.ack(case.checkpoint(), 1)
        a.writer_scope('begin', 2)
        w('unlink', 'build/obj/x.o')
        assert not (m / 'build/obj/x.o').exists()
        result = command(base / 'writer', 'rename', m / 'build', m / 'build.old', ok=False)
        a.writer_scope('end', 2)
        if result.returncode == 0:
            assert not (m / 'build.old/obj/x.o').exists(), 'the image version came back'
        else:
            assert 'cross-device' in result.stderr, result.stderr
            assert not (m / 'build/obj/x.o').exists()
        return
    a.writer_scope('begin', 1)
    if variant.endswith('subtree'):
        w('mkdir', 'build/obj/out')
        case.native('build/obj/out/a.o')
        route, kind = 'build/obj/out', 'subtree'
    else:
        case.native('build/obj/x.o')
        route, kind = 'build/obj/x.o', 'file'
    a.writer_scope('end', 1)
    case.route(route, kind=kind)
    assert (case.directory / 'sidecar' / route).exists()
    case.ack(case.checkpoint(), 1)
    a.writer_scope('begin', 2)
    if variant == 'live-mv':
        rejected(lambda: os.rename(m / 'build', m / 'build.old'), (errno.EXDEV,))
        a.writer_scope('end', 2)
        return
    if kind == 'subtree':
        w('unlink', 'build/obj/out/a.o')
        w('rmdir', 'build/obj/out')
    else:
        w('unlink', 'build/obj/x.o')
    if variant.startswith('mv'):
        w('rename', 'build', 'build.old')
        assert os.listdir(m / 'build.old') == ['obj'] and os.listdir(m / 'build.old/obj') == []
    else:
        w('rmdir', 'build/obj')
        w('rmdir', 'build')
    a.writer_scope('end', 2)
    assert 'build' not in os.listdir(m) and not (m / 'build').exists(), os.listdir(m)
    assert not (case.directory / 'sidecar/build').exists()
    if variant.startswith('mv'):
        # Renaming an ancestor is a namespace change the evidence cannot
        # prove: the dead route is ambiguous, and the controller removes it.
        assert case.records()[route]['flags'] & BAD, case.records()[route]
        case.checkpoint(allowed=False)
        assert codes(batch(case, ('remove-checked', kind, route)))[0] in (1, 7)
        case.ack(case.checkpoint(), 2)
        return
    case.ack(case.checkpoint(), 2)
    # The route is dead, not lost: a rebuild under it is routed again.
    a.writer_scope('begin', 3)
    w('mkdir', 'build')
    w('mkdir', 'build/obj')
    if kind == 'subtree':
        w('mkdir', 'build/obj/out')
        case.native('build/obj/out/a.o')
    else:
        case.native('build/obj/x.o')
    a.writer_scope('end', 3)
    name = 'build/obj/out/a.o' if kind == 'subtree' else 'build/obj/x.o'
    assert (case.directory / 'sidecar' / name).read_bytes() == b'producer\n'


def moved_dir_in_use(case, variant):
    # A directory renamed onto a sidecar route while a process still uses a
    # descendant (an open directory, as a cwd, or an open file in it): files
    # created there afterwards land in the sidecar and are visible. Before
    # the fix the descendant kept the upper owner it had cached, and they
    # landed in an upper skeleton of the route, hidden in the merged view.
    a = case.api
    m = case.mount
    w = lambda *args: command(base / 'writer', *[m / x if i else x for i, x in enumerate(args)])
    case.admit('t', 'subtree')
    case.ack(case.checkpoint(), 1)
    a.writer_scope('begin', 2)
    w('unlink', 't/child')
    w('rmdir', 't')
    w('mkdir', 'tX')
    w('mkdir', 'tX/a')
    case.native('tX/a/f')
    if variant == 'cwd':
        held = os.open(m / 'tX/a', os.O_RDONLY | os.O_DIRECTORY)
    else:
        held = os.open(m / 'tX/a/f', os.O_RDONLY)
    try:
        w('rename', 'tX', 't')
        case.native('t/a/new')
        w('mkdir', 't/a/sub')
        case.native('t/a/sub/g')
        w('unlink', 't/a/f')
        if variant == 'cwd':
            fd = os.open('direct', os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=held)
            os.close(fd)
            expected = ['direct', 'new', 'sub']
            # The held directory itself is renamed inside the route.
            w('rename', 't/a', 't/b')
        else:
            assert os.read(held, 64) == b'producer\n'
            expected = ['new', 'sub']
    finally:
        os.close(held)
    a.writer_scope('end', 2)
    name = 't/b' if variant == 'cwd' else 't/a'
    assert sorted(os.listdir(m / name)) == expected, os.listdir(m / name)
    assert os.listdir(m / name / 'sub') == ['g']
    side = case.directory / 'sidecar' / name
    assert sorted(os.listdir(side)) == expected, os.listdir(side)
    assert not (case.upper / 't').exists(), list((case.upper / 't').rglob('*'))


def fresh_root_links(case, variant):
    # A fresh producer directory renamed onto a dead subtree route moves into
    # the sidecar with everything in it, so every name of an object inside it
    # must be inside it too: a file also linked from outside the directory
    # gets EXDEV (its names would span the layers, unchecked once the route is
    # clean); two names inside the directory move together and stay clean.
    a = case.api
    m = case.mount
    w = lambda *args: command(base / 'writer', *[m / x if i else x for i, x in enumerate(args)])
    case.admit('t', 'subtree')
    case.ack(case.checkpoint(), 1)
    a.writer_scope('begin', 2)
    w('unlink', 't/child')
    w('rmdir', 't')
    w('mkdir', 'tX')
    case.native('tX/f')
    if variant == 'outside':
        w('link', 'tX/f', 'out')
        result = command(base / 'writer', 'rename', m / 'tX', m / 't', ok=False)
        a.writer_scope('end', 2)
        if result.returncode == 0:
            # Acceptable only if the route can no longer pass a checkpoint.
            assert case.records()['t']['flags'] & BAD, case.records()['t']
            case.checkpoint(allowed=False)
        else:
            assert 'cross-device' in result.stderr, result.stderr
            assert (m / 'tX/f').stat().st_nlink == 2 and not (m / 't').exists()
        return
    w('link', 'tX/f', 'tX/g')
    w('rename', 'tX', 't')
    a.writer_scope('end', 2)
    side = case.directory / 'sidecar/t'
    assert (side / 'f').stat().st_ino == (side / 'g').stat().st_ino


def range_rename_alias(case, variant):
    # rustc renames new metadata over deps/x.rmeta, whose previous object
    # also has the incremental session's name: inside one clean range that is
    # the range's namespace change, and the range stays clean (before the fix
    # the publication's rule for a replaced aliased object made it
    # unsupported). Where the object has a name outside the range, the range
    # has an exception, or the name lies in a PIN, the old rule stays.
    a = case.api
    m = case.mount
    w = lambda *args: command(base / 'writer', *[m / x if i else x for i, x in enumerate(args)])
    def flags(path):
        return case.records()[path]['flags']
    a.writer_scope('begin', 1)
    for d in ('t', 't/deps', 't/inc', 't/inc/s1'):
        w('mkdir', d)
    case.native('t/deps/x.rmeta')
    if variant == 'outside-fresh':
        # A name outside the fresh range dirties it at once.
        w('link', 't/deps/x.rmeta', 'out')
        assert flags('t') & agentfs.UNSUPPORTED, case.records()['t']
        case.native('t/deps/tmp')
        w('rename', 't/deps/tmp', 't/deps/x.rmeta')
        a.writer_scope('end', 1)
        assert flags('t') & agentfs.UNSUPPORTED, case.records()['t']
        return
    if variant != 'pin':
        w('link', 't/deps/x.rmeta', 't/inc/s1/metadata.rmeta')
    if variant == 'exception':
        case.native('t/c')
    a.writer_scope('end', 1)
    case.route('t', kind='subtree')
    if variant == 'pin':
        # The renamed name lies in a PIN: no clean cover. A partial PIN refuses
        # an object with a second name, so the alias comes after the PIN.
        case.route('t/deps', 'pin', kind='subtree')
    case.ack(case.checkpoint(), 1)
    if variant == 'evicted':
        assert codes(batch(case, ('evict', 'subtree', 't')))[0] == 1
    if variant == 'exception':
        # A foreign write to an admitted file: an exception, no clean cover.
        with open(m / 't/c', 'a') as handle:
            handle.write('foreign\n')
    a.writer_scope('begin', 2)
    if variant == 'evicted':
        w('link', 't/deps/x.rmeta', 'out')
    if variant == 'pin':
        w('link', 't/deps/x.rmeta', 't/deps/x.alias')
    w('mkdir', 't/deps/rmetaX')
    case.native('t/deps/rmetaX/full.rmeta')
    w('rename', 't/deps/rmetaX/full.rmeta', 't/deps/x.rmeta')
    w('rmdir', 't/deps/rmetaX')
    a.writer_scope('end', 2)
    alias = 't/deps/x.alias' if variant == 'pin' else 't/inc/s1/metadata.rmeta'
    assert (m / alias).read_bytes() == b'producer\n'
    assert (m / 't/deps/x.rmeta').read_bytes() == b'producer\n'
    if variant == 'inside':
        assert not flags('t') & (BAD | agentfs.PRESERVE_RANGE), case.records()['t']
        case.ack(case.checkpoint(), 2)
    elif variant == 'pin':
        records = case.records()
        assert any(records[p]['flags'] & BAD
                   for p in ('t/deps', 't/deps/x.rmeta', 't/deps/x.alias')
                   if p in records), records
    else:
        assert flags('t') & agentfs.UNSUPPORTED, case.records()['t']


def precedence(case, cell):
    # The precedence matrix of the admission rules: range, alias group,
    # provenance, exact record, conservative (the table at the entry points of
    # agentfs_evidence.c). One case per cell, each asserting which rule decided:
    # a rule that takes a case before the one the table names breaks a cell.
    a = case.api
    m = case.mount
    w = lambda *args: command(base / 'writer', *[m / x if i else x for i, x in enumerate(args)])
    def rec(path):
        return case.records().get(path)
    def clean(path):
        r = rec(path)
        return r is not None and not r['flags'] & (BAD | agentfs.PRESERVE_RANGE)
    def born(path):
        r = rec(path)
        return r is not None and r['flags'] & agentfs.BORN and not r['flags'] & BAD
    in_range = cell.startswith(('range', 'birth-range', 'link-range'))
    if cell.startswith('rebirth') or cell == 'publish-over-alias':
        # x from an earlier interval, with a second name for the -alias cells.
        (m / 'x').write_text('persistent\n')
    if cell == 'provenance-onto-pin':
        a.writer_scope('begin', 1)
        case.native('q')
        a.writer_scope('end', 1)
        case.route('q', 'pin')
    if cell == 'provenance-into-pin':
        a.writer_scope('begin', 1)
        w('mkdir', 'p')
        case.native('p/f')
        a.writer_scope('end', 1)
        case.route('p', 'pin', kind='subtree')
    if in_range:
        a.writer_scope('begin', 1)
        w('mkdir', 't')
        case.native('t/a')
        if cell in ('range-alias', 'range-exception'):
            w('link', 't/a', 't/a2')
        if cell == 'range-exception':
            case.native('t/c')
        if cell == 'range-pin':
            w('mkdir', 't/p')
            case.native('t/p/f')
        a.writer_scope('end', 1)
        case.route('t', kind='subtree')
        if cell == 'range-pin':
            case.route('t/p', 'pin', kind='subtree')
    case.ack(case.checkpoint(),
             1 if in_range or cell in ('provenance-into-pin', 'provenance-onto-pin') else None)
    if cell in ('rebirth-alias', 'publish-over-alias'):
        # After the checkpoint: a hard link in the upper layer is one object.
        # A lower alias is its own file after copy-up, and a rebirth beside it
        # is admitted (lower-alias-rebirth-admitted).
        os.link(m / 'x', m / 'x2')
    if cell == 'range-exception':
        with open(m / 't/c', 'a') as handle:
            handle.write('foreign\n')
    a.writer_scope('begin', 2)
    if cell == 'range-rename':
        case.native('t/tmp')
        w('rename', 't/tmp', 't/b')
    elif cell == 'range-alias':
        case.native('t/tmp')
        w('rename', 't/tmp', 't/a')
    elif cell == 'range-exception':
        case.native('t/tmp')
        w('rename', 't/tmp', 't/a')
    elif cell == 'range-pin':
        case.native('t/p/tmp')
        w('rename', 't/p/tmp', 't/p/b')
    elif cell == 'link-range':
        case.native('t/n')
        w('link', 't/n', 't/n2')
    elif cell == 'birth-range':
        case.native('t/new')
    elif cell == 'link-alias':
        case.native('a')
        w('link', 'a', 'b')
    elif cell == 'publish':
        w('publish', 'tmp', 'x')
    elif cell == 'provenance':
        case.native('tmp')
        w('rename', 'tmp', 'x')
    elif cell == 'provenance-into-pin':
        case.native('tmp')
        w('rename', 'tmp', 'p/x')
    elif cell == 'provenance-onto-pin':
        case.native('tmp')
        w('rename', 'tmp', 'q')
    elif cell == 'publish-over-alias':
        w('publish', 'tmp', 'x')
    elif cell.startswith('rebirth'):
        w('unlink', 'x')
        case.native('x')
    a.writer_scope('end', 2)
    if cell in ('range-rename', 'range-alias', 'link-range', 'birth-range'):
        # 1. range: the range decides; the names get no record of their own.
        assert clean('t'), rec('t')
        names = {'range-rename': ('t/b',), 'range-alias': ('t/a',),
                 'link-range': ('t/n', 't/n2'), 'birth-range': ('t/new',)}[cell]
        assert all(rec(n) is None for n in names), [rec(n) for n in names]
        case.ack(case.checkpoint(), 2)
    elif cell == 'link-alias':
        # 2. alias group: both names bound to the clean object, both born.
        assert born('a') and born('b'), (rec('a'), rec('b'))
    elif cell in ('publish', 'provenance'):
        # 3/4. provenance or the writer's own publication: a producer birth
        # at the new name.
        assert born('x'), rec('x')
    elif cell == 'range-exception':
        # 4. no clean cover (an exception): publication, and the replaced
        # object's other name poisons it, so the range is unsupported.
        assert rec('t')['flags'] & agentfs.UNSUPPORTED, rec('t')
    elif cell == 'rebirth':
        # 4. exact record: a rebirth over the deletion of the old incarnation.
        assert born('x'), rec('x')
    elif cell in ('rebirth-alias', 'publish-over-alias'):
        # 4. exact record: the old object lives on as x2, so the name is poisoned.
        assert rec('x') is not None and rec('x')['flags'] & BAD, rec('x')
    elif cell == 'provenance-into-pin':
        # G8: below a subtree PIN the birth has a record of its own, stays in
        # the persistent layer, and the PIN refuses its admission.
        assert rec('p/x')['physical_owner'] == rec('p')['physical_owner'], rec('p/x')
        case.route('p/x', allowed=False)
    elif cell == 'provenance-onto-pin':
        # G8: a birth at the PIN route's own name is ambiguous.
        assert rec('q')['flags'] & agentfs.AMBIGUOUS, rec('q')
    elif cell == 'range-pin':
        # 5. conservative: a PIN keeps both names ambiguous.
        records = case.records()
        assert any(records[n]['flags'] & BAD for n in ('t/p', 't/p/b', 't/p/tmp') if n in records), records



def sidecar_shadow(case, variant):
    # A sidecar file is its name's only version: an older version of the name
    # in a lower layer stays out of its stack (kernel 0010). Before, it joined
    # as if the sidecar file were its copy-up: with a hard-linked lower the
    # lookup read the index nlink xattr and logged ENODATA (cargo's rebuilt
    # outputs), and with single-link lowers stat reported their st_ino, two
    # of them for one object with two names.
    m, a = case.mount, case.api
    w = lambda *args: command(base / 'writer', *[m / x if i else x for i, x in enumerate(args)])
    def warnings():
        return subprocess.run(['dmesg'], capture_output=True, text=True,
                              check=True).stdout.count('failed to get index nlink')
    a.writer_scope('begin', 1)
    w('mkdir', 't')
    case.native('t/a')
    if variant == 'linked':
        w('link', 't/a', 't/b')
    elif variant == 'pair':
        case.native('t/b')
    a.writer_scope('end', 1)
    frozen = case.upper
    case.ack(case.checkpoint(), 1)
    old = os.stat(frozen / 't/a')
    # The rebuild: a new t/a (and, for the pair, t/b linked to it) over the
    # versions now in the lower layer, then routed into the sidecar.
    a.writer_scope('begin', 2)
    case.native('t/a', 'unlink')
    if variant == 'pair':
        case.native('t/b', 'unlink')
    case.native('t/a')
    if variant == 'pair':
        w('link', 't/a', 't/b')
    a.writer_scope('end', 2)
    if variant == 'pair':
        assert codes(batch(case, ('add', 'file', 't/a'), ('add', 'file', 't/b'))) == [1, 1]
    else:
        case.route('t/a')
    side = os.stat(case.directory / 'sidecar/t/a')
    before = warnings()
    drop_caches()
    st = os.stat(m / 't/a')
    assert warnings() == before, 'a lookup read the index nlink of a sidecar file'
    assert (st.st_ino, st.st_nlink) == (side.st_ino, side.st_nlink), (st, side, old.st_ino)
    assert (m / 't/a').read_bytes() == b'producer\n'
    if variant == 'pair':
        k2_same_object(m / 't/a', m / 't/b')
    elif variant == 'linked':
        # The other name keeps the older version, its own file.
        assert os.stat(m / 't/b').st_ino == old.st_ino
    elif variant == 'unlink':
        # Removing the sidecar file still masks the older lower version.
        a.writer_scope('ack', 2)
        a.writer_scope('begin', 3)
        case.native('t/a', 'unlink')
        a.writer_scope('end', 3)
        drop_caches()
        assert not (m / 't/a').exists() and 'a' not in os.listdir(m / 't'), os.listdir(m / 't')


cases = [
    ('pinned-readonly-mmap-mprotect-drain-compile-add-restore', pinned_mmap_compile_restore),
    *[('pinned-mmap-escape-' + operation, lambda c, operation=operation: pinned_mmap_escape(c, operation))
      for operation in ('link-unlink', 'rename-file', 'rename-directory')],
    *[('pinned-mmap-fallback-' + variant, lambda c, variant=variant: pinned_mmap_fallback(c, variant))
      for variant in ('outside-pin', 'hardlink', 'writable')],
    ('cross-checkpoint-rebirth-policy-difference', rebirth),
    ('scope-ack-retains-same-interval-rejection', same_interval),
    *[(f'existing-{op}-rejected', lambda c, op=op: existing_object(c, op))
      for op in ('write', 'truncate', 'partial')],
    *[(f'{origin}-{who}-delete-recreate-admitted',
       lambda c, origin=origin, who=who: scoped_deletion(c, who == 'trusted', origin))
      for origin in ('upper', 'lower') for who in ('trusted', 'foreign')],
    *[(f'rebirth-{variant}-rejected', lambda c, variant=variant: rebirth_rejected(c, variant))
      for variant in ('foreign-write-first', 'foreign-write-after', 'link-before',
                      'link-after', 'foreign-birth', 'deleted-after')],
    ('lower-alias-rebirth-admitted', lower_alias_rebirth),
    ('published-new-admitted', lambda c: published_birth(c, 'new')),
    ('published-over-upper-admitted', lambda c: published_birth(c, 'upper')),
    ('lower-published-over-admitted', lambda c: published_birth(c, 'lower')),
    ('published-into-sidecar-restore-rebuild', published_into_sidecar),
    *[(f'published-{variant}-rejected', lambda c, variant=variant: published_rejected(c, variant))
      for variant in ('foreign-rename', 'foreign-write-before', 'link-before',
                      'other-scope', 'other-interval', 'partial', 'exchange',
                      'foreign-write-after', 'link-after')],
    ('published-sidecar-foreign-moved-pinned', lambda c: published_sidecar_refused(c, 'foreign')),
    ('published-sidecar-linked-exdev', lambda c: published_sidecar_refused(c, 'linked')),
    ('published-sidecar-unproven-moved-pinned', published_sidecar_unproven),
    ('k2-published-sidecar-other-producer-moved-kept',
     lambda c: published_sidecar_unproven(c, 'other-producer')),
    ('unmatched-deletion-policy-difference', unmatched_deletion),
    ('exact-sentinel-two-saves-first-foreign', lambda c: sentinel(c, 'file')),
    ('subtree-sentinel-two-saves-first-foreign', lambda c: sentinel(c, 'subtree')),
    ('post-publication-event-survives-ack', late_event),
    ('post-publication-route-foreign-survives-ack', late_route_event),
    ('same-generation-duplicate-boundary-ack', duplicate_boundary_ack),
    ('child-pin-exclusion-survives-boundary', child_pin),
    ('foreign-deletion-pin-survives-boundary', deletion_pin),
    ('producer-deletion-no-pin-save-restore', producer_deletion),
    *[(f'admitted-{variant}-rebuild', lambda c, variant=variant: admitted_rebuild(c, variant))
      for variant in ('producer', 'foreign-unlink', 'foreign-birth')],
    ('foreign-lower-deletion-pin-mask-restore', foreign_lower_deletion),
    ('continue-versus-restore-outcome-parity', continuation_restore_parity),
    ('recovered-route-without-descriptor-blocks-save', recovered_route_without_descriptor),
    ('retired-child-ancestor-rename-survives-ack', retired_child_rename),
    ('hot-import-rejects-surviving-sidecar', hot_import_surviving_sidecar),
    ('cold-import-masks-stale-lower', cold_import_masks_stale_lower),
    ('post-publication-health-stays-disabled', health),
    *[(f'k1-evict-live-{kind}', lambda c, kind=kind: evict_live(c, kind))
      for kind in ('file', 'subtree')],
    *[(f'k1-evict-refused-{variant}', lambda c, variant=variant: evict_refused(c, variant))
      for variant in ('pin', 'missing', 'duplicate', 'aliased')],
    *[(f'k1-{operation}-dead-new', lambda c, operation=operation: remove_checked_new(c, operation))
      for operation in ('remove-checked', 'evict')],
    *[(f'lower-k1-{operation}-dead-masked',
       lambda c, operation=operation: remove_checked_masked(c, operation))
      for operation in ('remove-checked', 'evict')],
    ('lower-k1-remove-checked-after-restore', remove_checked_after_restore),
    ('lowerdir-k1-remove-checked-undetermined', remove_checked_undetermined),
    ('k1-replayed-batch', replayed_batch),
    ('k1-capacity-across-batches', capacity_batches),
    *[(f'k1-recover-pending-evict-{variant}',
       lambda c, variant=variant: recover_pending_removal(c, variant))
      for variant in ('live-done', 'live-not-done', 'dead-done', 'dead-not-done')],
    *[(f'k2-rename-{variant}-admitted', lambda c, variant=variant: k2_rename_admitted(c, variant))
      for variant in ('two-processes', 'three-processes', 'other-producer-before',
                      'fresh-subtree', 'linked-unlinked', 'linked-relookup')],
    # Over the image's x (the former rebirth-rename-over-rejected).
    ('lower-k2-rename-over-lower-admitted', lambda c: k2_rename_admitted(c, 'over-lower')),
    *[(f'k2-rename-{variant}-rejected', lambda c, variant=variant: k2_rename_rejected(c, variant))
      for variant in ('foreign-write', 'foreign-truncate', 'foreign-chmod', 'foreign-link',
                      'foreign-rename', 'foreign-mmap', 'foreign-write-alias',
                      'foreign-write-alias-relookup', 'evicted', 'other-scope',
                      'checkpoint-between')],
    *[(f'k2-link-{variant}-admitted', lambda c, variant=variant: k2_link_admitted(c, variant))
      for variant in ('drop-old', 'drop-new', 'write-through-alias', 'rename-linked')],
    *[(f'k2-link-{variant}-rejected', lambda c, variant=variant: k2_link_rejected(c, variant))
      for variant in ('foreign-write-alias',
                      'foreign-write-alias-relookup', 'evicted', 'drop-old-uncached',
                      'foreign-link', 'into-fresh-subtree', 'other-scope')],
    ('k2-sealed-foreign-after-end', k2_sealed_after_end),
    *[(f'k2-subtree-{variant}-admitted', lambda c, variant=variant: k2_subtree_admitted(c, variant))
      for variant in ('internal-rename-evicted', 'internal-directory-rename', 'internal-link',
                      'root-rename', 'root-rename-into-range', 'rustc-session')],
    *[(f'k2-subtree-{variant}-rejected', lambda c, variant=variant: k2_subtree_rejected(c, variant))
      for variant in ('foreign-internal-rename', 'old-object-into-range', 'link-out-of-range',
                      'link-into-range', 'linked-renamed-out', 'root-rename-foreign',
                      'root-rename-other-scope', 'root-rename-foreign-child')],
    *[(f'k2-group-{variant}', lambda c, variant=variant: k2_group(c, variant))
      for variant in ('admitted', 'incomplete', 'evict', 'pin')],
    *[(f'k2-group-fault-{point}', lambda c, point=point: k2_group_fault(c, point))
      for point in (5, 6)],
    ('k2-group-fault-6-restore', lambda c: k2_group_fault(c, 6, 'restore')),
    *[(f'moved-dir-in-use-{variant}', lambda c, variant=variant: moved_dir_in_use(c, variant))
      for variant in ('cwd', 'open-file')],
    *[(f'precedence-{cell}', lambda c, cell=cell: precedence(c, cell))
      for cell in ('range-rename', 'range-alias', 'link-range', 'birth-range', 'link-alias',
                   'publish', 'provenance', 'range-exception', 'rebirth', 'rebirth-alias',
                   'publish-over-alias', 'range-pin', 'provenance-into-pin',
                   'provenance-onto-pin')],
    *[(f'range-rename-alias-{variant}', lambda c, variant=variant: range_rename_alias(c, variant))
      for variant in ('inside', 'outside-fresh', 'evicted', 'exception', 'pin')],
    *[(('lowert-' if variant.endswith('masked') else '') + 'rename-into-route-' + variant,
       lambda c, variant=variant: rename_into_route(c, variant))
      for variant in ('restore-add', 'restore-add-via-pin', 'restore-add-masked', 'in-tool-subtree',
                      'in-tool-subtree-mkdir', 'in-tool-file', 'foreign-file', 'foreign-subtree',
                      'nlink')],
    *[(f'fresh-root-links-{variant}', lambda c, variant=variant: fresh_root_links(c, variant))
      for variant in ('outside', 'inside')],
    *[(f'dead-route-parent-{variant}', lambda c, variant=variant: dead_route_parent(c, variant))
      for variant in ('rm-rf-file', 'rm-rf-subtree', 'mv-file', 'mv-subtree', 'live-mv', 'mv-lower')],
    *[(('lower-' if variant == 'image-file' else '') + 'rename-across-' + variant,
       lambda c, variant=variant: rename_across(c, variant))
      for variant in ('persistent-file', 'image-file', 'out-file', 'out-file-fresh', 'out-dir',
                      'out-exact', 'out-exact-reborn')],
    *[(f'k2-group-{variant}-refused', lambda c, variant=variant: k2_group_refused(c, variant))
      for variant in ('over-16', 'foreign-after-end', 'foreign-alias-unlinked-after-end')],
    *[(f'sidecar-shadow-{variant}', lambda c, variant=variant: sidecar_shadow(c, variant))
      for variant in ('linked', 'single', 'pair', 'unlink')],
    ('d40-group-rebuild-copy-admitted', lambda c: d40_group_rebuild(c, 'copy')),
    ('d40-group-rebuild-foreign-write-rejected', lambda c: d40_group_rebuild(c, 'foreign-write')),
    *[(f'd40-group-rebuild-{variant}-admitted', lambda c, variant=variant: d40_group_rebuild(c, variant))
      for variant in ('link', 'link-drop', 'link-pin')],
    *[(f'd40-group-lower-{variant}-admitted', lambda c, variant=variant: d40_group_lower(c, variant))
      for variant in ('cached', 'drop')],
    *[(f'd40-group-contagion-{variant}-rejected', lambda c, variant=variant: d40_group_contagion(c, variant))
      for variant in ('foreign-write', 'mmap')],
    ('d40-group-numbers-unique', d40_group_numbers),
    ('d40-group-recover-numbered', d40_group_recover),
    *[(f'd40-release-{variant}', lambda c, variant=variant: d40_release(c, variant))
      for variant in ('admit', 'evict', 'drop', 'pending', 'foreign', 'rollback', 'recover')],
    *[(f'd40-release-lower-{variant}', lambda c, variant=variant: d40_release_lower(c, variant))
      for variant in ('admit', 'visible', 'evict')],
]
selected = set(sys.argv[2:])
failures = []
run = 0
for name, test in cases:
    if selected and name not in selected:
        continue
    run += 1
    try:
        # A lower-backed directory rename needs overlay redirect support.
        options = ('redirect_dir=on',) if test is retired_child_rename else ()
        # build/ is persistent, so moving it needs redirects, as on plain overlayfs.
        if name.startswith('dead-route-parent-mv'):
            options = ('redirect_dir=on',)
        # The rebirth cases start from an earlier incarnation of x: in the
        # image's lower layer, or persistent from an earlier interval.
        lower = {'x': LOWER_X} if name.startswith(('lower-', 'rebirth-')) else None
        if name.startswith('lowerdir-'):
            lower = {'d/x': LOWER_X}
        if name.startswith('lowert-'):
            lower = {'t/old': LOWER_X}
        if name == 'dead-route-parent-mv-lower':
            lower = {'build/obj/x.o': LOWER_X}
        if name.startswith('d40-release-lower-'):
            lower = {GROUP[1]: LOWER_X, 'deps/rg-0': LOWER_X}
        with mount_case(name, options, lower) as case:
            test(case)
        print('PASS', name, flush=True)
    except Exception as exc:
        failures.append(name)
        print('FAIL', name, repr(exc), flush=True)
        traceback.print_exc()
assert run, 'no matching test cases'
print(f'interval: {run - len(failures)}/{run} passed', flush=True)
raise SystemExit(bool(failures))
