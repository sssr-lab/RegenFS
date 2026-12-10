#!/usr/bin/env python3
"""Kernel integration assertions using real native and shell writer processes."""
import errno
import importlib.util
import os
from pathlib import Path
import subprocess
import sys

spec = importlib.util.spec_from_file_location('agentfs', Path(__file__).with_name('agentfs-test-api.py'))
agentfs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agentfs)
mount, writer, cgroot, policy = sys.argv[1:]
api = agentfs.API(mount)

def check(label, condition, detail=None):
    assert condition, (label, detail)
    print('PASS:', label, flush=True)

def error(label, expected, fn):
    try:
        fn()
    except OSError as exc:
        check(label, exc.errno in expected, exc)
    else:
        raise AssertionError(label + ': unexpectedly succeeded')

def run(path, trusted=True, group='scope', op='write'):
    argv = [writer, op, str(Path(mount) / path)] if trusted else [
        '/bin/sh', '-c', 'printf foreign >> "$1"', 'foreign-writer', str(Path(mount) / path)]
    def attach():
        if group is not None:
            with open(str(Path(cgroot) / group / 'cgroup.procs'), 'w') as f:
                f.write(str(os.getpid()))
    subprocess.run(argv, check=True, preexec_fn=attach)

def record(path):
    records = api.records()
    assert path in records, (path, records)
    return records[path]

def exception_paths():
    return {value['path'] for value in api.exception_records().values()}

def begin(number):
    return api.writer_scope('begin', number, cgroup=os.stat(Path(cgroot) / 'scope').st_ino)

def end(number):
    return api.writer_scope('end', number)

def ack(number):
    return api.writer_scope('ack', number)

caps = api.caps()
check('agentfs explicit foundation capability', caps.capabilities & 7 == 7, agentfs.as_dict(caps))
check('advertised bounded ABI', (caps.writers_max, caps.page_max, caps.routes_max,
      caps.optional_max, caps.protected_max) == (32, 16, 128, 65536, 256), agentfs.as_dict(caps))
check('advertised optional byte budget', caps.optional_budget == 32 * 1024 * 1024,
      agentfs.as_dict(caps))
check('advertised record size', caps.record_size == agentfs.C.sizeof(agentfs.Record))
check('CAPS does not enable observation', not caps.enabled)
# Session and epoch are both mandatory independent identity dimensions.
identity = api.identity
for index, label in ((0, 'session'), (1, 'observation epoch')):
    bad = list(identity)
    bad[index] += 1
    api.identity = tuple(bad)
    error('stale ' + label + ' rejected', (errno.ESTALE,), api.caps)
api.identity = identity
for retired in (8, 9, 10, 11, 14):
    error('retired ioctl number ' + str(retired), (errno.ENOTTY,),
          lambda retired=retired: api.call(retired, agentfs.WriterScope()))
api.enable()
# Bounds and duplicate rejection must not silently replace the valid manifest.
error('33 writers rejected', (errno.E2BIG, errno.EINVAL, errno.ENOSPC),
      lambda: api.writer_manifest(1, [writer] * 33))
error('duplicate executable identities rejected', (errno.EEXIST, errno.EINVAL),
      lambda: api.writer_manifest(1, [writer, writer]))
api.writer_manifest(1, [writer])
initial = api.caps()
check('configuration does not create mutation freshness', initial.mutation_seq == 0)

# The caller remains outside the scope. Only selected children join it; the
# Python controller and shell are never listed as producer identities.
scope = begin(1)
check('atomic baseline starts at M', scope.baseline == scope.mutation_seq == 0)
for group in ('scope', 'scope/descendant', 'sibling', None):
    for trusted in (True, False):
        name = f'candidate-{group or "parent"}-{trusted}'.replace('/', '-')
        run(name, trusted, group)
        records = api.records()
        if group in ('scope', 'scope/descendant'):
            r = records[name]
            if trusted:
                check('zero-route producer ' + name,
                      r['last_producer_scope'] == 1 and r['last_producer_seq'] > scope.baseline
                      and r['flags'] & (agentfs.BORN | agentfs.COMPLETE) == agentfs.BORN | agentfs.COMPLETE
                      and not r['flags'] & (agentfs.FOREIGN | agentfs.TAINTED | agentfs.UNKNOWN), r)
            else:
                check('in-scope foreign ' + name,
                      r['flags'] & (agentfs.FOREIGN | agentfs.TAINTED) == agentfs.FOREIGN | agentfs.TAINTED, r)
        else:
            check('unowned outside scope unobserved ' + name, name not in records, records)

run('sticky', False)
first = record('sticky')
run('sticky')
r = record('sticky')
check('foreign first write remains sticky after producer',
      r['flags'] & (agentfs.FOREIGN | agentfs.TAINTED) == agentfs.FOREIGN | agentfs.TAINTED
      and r['first_foreign_seq'] == first['first_foreign_seq'] > 0, r)
run('sticky', op='unlink')
removed = record('sticky')
check('deletion retains tombstone', removed['presence'] == 2 and removed['root_id'] == first['root_id'], removed)
run('sticky')
r = record('sticky')
check('recreation cannot launder taint', r['root_id'] == first['root_id']
      and r['incarnation'] > first['incarnation'] and r['flags'] & agentfs.TAINTED, r)

# Native append to a file born before this scope cannot establish its history.
run('candidate-parent-True')
r = record('candidate-parent-True')
check('preexisting native append is unknown', r['flags'] & agentfs.UNKNOWN and not r['flags'] & agentfs.COMPLETE, r)

# Seed clean ranges automatically, with no declaration or registration path.
for name in ('owned-in-trusted', 'owned-in-foreign', 'owned-descendant',
             'owned-sibling-trusted', 'owned-parent-trusted', 'owned-between-trusted',
             'owned-between-foreign', 'suffix', 'other-suffix'):
    run(name, op='mkdir')
    run(name + '/data')
sealed = end(1)
check('END preserves mutation baseline', sealed.baseline == scope.baseline)
error('sealed result blocks next scope', (errno.EBUSY,), lambda: begin(2))
for name in ('owned-in-trusted', 'owned-in-foreign', 'owned-descendant',
             'owned-sibling-trusted', 'owned-parent-trusted', 'owned-between-trusted',
             'owned-between-foreign', 'suffix'):
    subprocess.run([policy, 'add', '--subtree', name, mount], check=True, stdout=subprocess.DEVNULL)
ack(1)
expired = record('candidate-scope-True')
check('ACK expires unadmitted positive completeness', not expired['flags'] & agentfs.COMPLETE, expired)

# No active scope is an independent matrix row, even for registered native code.
for name, trusted in (('owned-between-trusted', True), ('owned-between-foreign', False)):
    run(name + '/data', trusted, None)
    r = record(name)
    check('between-scope sidecar writer localizes ' + name,
          r['flags'] & agentfs.COMPLETE and
          not r['flags'] & (agentfs.FOREIGN | agentfs.TAINTED) and
          name + '/data' in exception_paths(), r)
run('no-scope-unowned', True, None)
check('no-scope unowned native write stays unobserved', 'no-scope-unowned' not in api.records())

second = begin(2)
for name, trusted, group in (
        ('owned-in-trusted', True, 'scope'), ('owned-in-foreign', False, 'scope'),
        ('owned-descendant', True, 'scope/descendant'),
        ('owned-sibling-trusted', True, 'sibling'),
        ('owned-parent-trusted', True, None)):
    run(name + '/data', trusted, group)
    r = record(name)
    producer = trusted and group in ('scope', 'scope/descendant')
    check('scope and executable sidecar matrix ' + name,
          (r['last_producer_scope'] == 2 and not r['flags'] & agentfs.TAINTED) if producer
          else (r['flags'] & agentfs.COMPLETE and
                not r['flags'] & (agentfs.FOREIGN | agentfs.TAINTED) and
                name + '/data' in exception_paths()), r)
# Whole-component matching: an outside foreign sibling with matching suffix
# cannot taint the separately owned root.
run('other-suffix/data', False, None)
check('suffix sibling does not taint owned root', not record('suffix')['flags'] & agentfs.TAINTED)
end(2)
ack(2)

# A nonzero tool exit cannot be rehabilitated by the next successful no-op.
failed_scope = begin(3)
failed = subprocess.run([writer, 'fail-write', str(Path(mount) / 'failed-output')],
    preexec_fn=lambda: Path(cgroot, 'scope/cgroup.procs').write_text(str(os.getpid())))
check('native failed tool actually exits nonzero', failed.returncode == 1)
check('failed tool produced real evidence', record('failed-output')['last_producer_scope'] == 3)
end(3)
ack(3)
noop = begin(4)
before = api.caps()
finished = end(4)
check('successful no-op does not manufacture freshness',
      finished.baseline == finished.mutation_seq == before.mutation_seq == noop.baseline)
check('failed producer does not become fresh in successful no-op scope',
      record('failed-output')['last_producer_scope'] != 4
      and not record('failed-output')['flags'] & agentfs.COMPLETE)
ack(4)
check('scope control never increments M', api.caps().mutation_seq == before.mutation_seq)
error('evidence page 17 rejected', (errno.EINVAL, errno.E2BIG), lambda: api.evidence(0, 17))
check('nondestructive pagination stable after drain', api.records() == api.records())
print('evidence foundation: PASS', flush=True)
