"""Disposable-VM evaluation: benchmark/run.sh vm <command> --work DIR (benchmark/run.sh run drives it for a queue).

Wraps debian13-qemu/experiment-vm.py and vm_batch.py. Every path lives under
--work; the batch/smoke inputs those entries need are derived here and written
to --work. build takes catalog entries (experiments.py): it groups them into
batches, writes --work/batches.json (each batch's entry ids; a row's number is
its place in its batch) and builds one base for every batch; smoke and run act
on one batch. The guest builds the rows from the committed catalog and the ids.
The build VM and the base are not measured and may live under --store on
another, larger filesystem; row measurement disks stay under --work (ext4).
A build reuses the dependency snapshot (kernel, dependencies, preloaded images)
of its inputs under --snapshots, building it first when there is none, and then
only updates the guest source and prepares the batches' tasks.
"""
from __future__ import annotations

import argparse
from collections import OrderedDict
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUEST_ROOT = '/opt/agentsfs'
GIB = 1 << 30
# 256 GiB rows: BranchFS retained 119 GB on a W4a row; a row that
# would still exceed it is stopped as unable to complete (guest storage guard).
ROW = dict(size='256G', known_commitment_bytes=32 * GIB, reserve_bytes=32 * GIB, margin_bytes=8 * GIB)
CRAB_POOL_BYTES = 64 * GIB
SECRETS = ROOT / 'benchmark/.cache/secrets/deepseek.env'
# One row's host planning (raw 256 + overlay 32 + reserve 32 + margin 8) and the base.
MIN_FREE_GIB = 400
# A row's guest paths need no batch name. Short names
# keep QGA/CRAB Unix sockets under the 107-byte sockaddr_un limit.
GUEST_WORK, GUEST_OUTPUT, ROW_PREFIX, SMOKE_PREFIX = '/mnt/experiment/w', '/opt/agentsfs-batch', 'r', 's'
SOCKET_LIMIT = 107
# Written by `vm build --formal` beside batch.json: the base is for formal data, so
# `vm run` requires the host CPU governor at performance first.
FORMAL_BASE = 'formal-base.json'


def batch_inputs(work, catalog, batches, store=None, work_disk_slot=None):
    """The public build inputs: each batch as its committed catalog file and entry ids (vm_batch_prepare.load_batch).
    work_disk_slot: the host's fixed work-disk slot its rows borrow from instead of each making a new file; smoke rows
    still make their own."""
    slot = {'work_disk_slot': str(work_disk_slot)} if work_disk_slot else {}
    return dict(work_root=GUEST_WORK, output=GUEST_OUTPUT,
                host_capture=str(work / 'inputs'), host_output=str(work / 'results'), base=str((store or work) / 'base'),
                runs_root=str(work / 'rows'), run_id_prefix=ROW_PREFIX, crab_pool_bytes=CRAB_POOL_BYTES,
                cohorts={name: dict(catalog=GUEST_ROOT + '/' + catalog, entries=ids) for name, ids in batches.items()},
                **ROW, **slot)


def work_disk_slot_directory(path):
    """The slot directory, made 0700 on first use and kept: later ledgers of the host borrow the same file."""
    path = Path(path).absolute()
    if not path.exists():
        path.mkdir(mode=0o700)
    path = path.resolve(strict=True)
    if not path.is_dir() or path.stat().st_mode & 0o077:
        raise SystemExit('--work-disk-slot must be a private (0700) directory: ' + str(path))
    return path


def smoke_inputs(work, batch, name, row):
    return dict(base=batch['base'], runs_root=str(work / 'smoke' / name), run_id_prefix=SMOKE_PREFIX,
                guest_root=GUEST_ROOT, row_bindings=batch['output'] + '/cohorts/' + name + '/row-bindings.json',
                row=row, **ROW)


def committed_catalog(path):
    """A catalog file of this checkout, relative to it: the guest reads it from the committed source."""
    path = Path(path).resolve()
    if not path.is_relative_to(ROOT):
        raise SystemExit('the catalog must be a file of this checkout (the guest builds rows from the committed source): ' + str(path))
    return path.relative_to(ROOT).as_posix()


def built_batches(work):
    """{batch: [entry ids]} of a built base (--work/batches.json)."""
    return OrderedDict(json.loads((work / 'batches.json').read_text())['batches'])


def selected(work, name):
    """The one batch a run/smoke acts on; optional when the base has only one."""
    built = list(built_batches(work))
    if not name:
        if len(built) != 1:
            raise SystemExit('this base has several batches; choose one with --batch: ' + ', '.join(built))
        return built[0]
    if name not in built:
        raise SystemExit('choose one batch built into this base: ' + ', '.join(built))
    return name


def write(path, value):
    with path.open('x') as output:
        json.dump(value, output, indent=2)
        output.write('\n')


def has_kvm():
    return os.access('/dev/kvm', os.R_OK | os.W_OK)


def call(argv, env=None):
    """Run with the kvm group even when this login session has not loaded it. What this process printed goes out first:
    the child writes to the same stdout, which a log file block-buffers."""
    if not has_kvm():
        argv = ['sg', 'kvm', '-c', shlex.join(argv)]
    sys.stdout.flush()
    sys.stderr.flush()
    return subprocess.call(argv, cwd=ROOT, env=env)


def check(work, catalog=None, batches=None, store=None):
    failed = False

    def note(name, ok, detail, fix=''):
        nonlocal failed
        failed |= not ok
        print('%-26s %s %s' % (name, 'ok  ' if ok else 'FAIL', detail if ok or not fix else fix))

    # A submodule checkout that moved (pin plus its repair series, or kernel
    # history) is not copied: the base clones every submodule at its gitlink.
    status = subprocess.run(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=ROOT,
                            capture_output=True, text=True).stdout.splitlines()
    modules = {line.split('\t', 1)[1] for line in subprocess.run(['git', 'ls-files', '--stage'], cwd=ROOT,
               capture_output=True, text=True).stdout.splitlines() if line.startswith('160000 ')}
    dirty = [line for line in status if not (line[0] == ' ' and line[3:] in modules)]
    note('committed source', not dirty, 'HEAD clean', 'commit tracked changes first')
    if catalog:
        tracked = subprocess.run(['git', 'ls-files', '--error-unmatch', catalog], cwd=ROOT, capture_output=True).returncode == 0
        note('committed catalog', tracked, catalog, 'commit %s first' % catalog)
    info = ROOT.stat()
    note('checkout root', info.st_uid == os.getuid() and not info.st_mode & 0o022, '%o' % (info.st_mode & 0o777),
         'chmod go-w ' + str(ROOT))
    kvm = has_kvm() or subprocess.call(['sg', 'kvm', '-c', 'test -r /dev/kvm -a -w /dev/kvm']) == 0
    note('KVM', kvm, '/dev/kvm' if has_kvm() else '/dev/kvm via sg kvm', 'join the kvm group (scripts/install-host-deps.sh)')
    for tool in ('qemu-system-x86_64', 'qemu-img', 'cloud-localds'):
        note(tool, shutil.which(tool) is not None, shutil.which(tool), 'sudo scripts/install-host-deps.sh $USER')
    batches = batches or {}
    rows = max((len(ids) for ids in batches.values()), default=999)
    name = max(batches, key=len, default='x' * 24)
    longest = max(len(str(path).encode()) for path in (
        (store or work) / 'build/preparation/qga.sock', work / 'rows' / name / ('%s-%d' % (ROW_PREFIX, rows - 1)) / 'vm/qga.sock',
        work / 'smoke' / name / ('%s-%d' % (SMOKE_PREFIX, rows - 1)) / 'vm/qga.sock'))
    note('socket path length', longest <= SOCKET_LIMIT - 8, '%d bytes (limit %d)' % (longest, SOCKET_LIMIT),
         '%d bytes (limit %d); use a shorter --work such as ~/afs/<name>' % (longest, SOCKET_LIMIT))
    parent = store or work
    while not parent.exists():
        parent = parent.parent
    free = shutil.disk_usage(parent).free // GIB
    note('free space', free >= MIN_FREE_GIB, '%d GiB (need %d)' % (free, MIN_FREE_GIB))
    state, problem = host_cpufreq()
    print('%-26s %s %s' % ('cpu governor', 'ok  ' if not problem else 'note',
          'performance' if not problem else problem + ' (a --formal base refuses it at run; a test base records it)'))
    ok = SECRETS.is_file() and SECRETS.stat().st_mode & 0o777 == 0o600
    print('%-26s %s %s' % ('credentials', 'ok  ' if ok else 'note', str(SECRETS) + ('' if ok else ' (mode 0600; needed by run)')))
    return 1 if failed else 0


def host_cpufreq():
    """The host's cpufreq state and why it is not ready for a formal run (None when it is).

    One reader for the preflight and the per-row record: experiment-vm.py's.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location('experiment_vm_cpufreq', ROOT / 'debian13-qemu/experiment-vm.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    state = module.cpufreq_state()
    return state, module.formal_cpu_governor(state)


GOVERNOR_FIX = ('an administrator sets it before the run, e.g. `sudo cpupower frequency-set -g performance` '
                '(or performance into /sys/devices/system/cpu/cpufreq/policy*/scaling_governor); '
                'this entry never changes it')


def credentials():
    env = dict(os.environ)
    for line in SECRETS.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            name, _, value = line.partition('=')
            env[name.strip()] = value.strip()
    return env


def build(work, catalog, queue, *, store=None, formal=False, cpus=24, memory_mb=65536, system_size='200G', snapshots=None,
          preload_images=(), work_disk_slot=None):
    """Build one base for the batches of a queue of entry ids (their order and repeats are the rows'). --work and
    --store must be new; the checks must pass first."""
    from experiments import Catalog
    rel = committed_catalog(catalog)
    entries = Catalog(ROOT / rel)
    batches = entries.batches(queue)
    if not batches:
        raise SystemExit('build requires at least one entry')
    refusal = entries.slot_refusal(queue, work_disk_slot)
    if refusal:
        raise SystemExit(refusal)
    if check(work, rel, batches, store):
        raise SystemExit('fix the failed checks above first')
    for path in (work, store):
        if path and path.exists():
            raise SystemExit('--work and --store must be new directories: ' + str(path))
    for path in (work, work / 'rows', work / 'smoke', work / 'inputs', *([store] if store else []),
                 *(work / 'rows' / name for name in batches), *(work / 'smoke' / name for name in batches)):
        path.mkdir(mode=0o700)
    write(work / 'batches.json', dict(catalog=rel, batches=batches))
    write(work / 'batch.json', batch_inputs(work, rel, batches, store,
                                            work_disk_slot_directory(work_disk_slot) if work_disk_slot else None))
    if formal:
        write(work / FORMAL_BASE, dict(formal=True, batches=list(batches),
              requires='every cpufreq policy at the performance governor when vm run starts'))
    snapshots = (snapshots or (store or work).parent / 'snapshots').absolute()
    preloads = [argument for path in preload_images for argument in ('--preload-image', str(Path(path).absolute()))]
    return call([sys.executable, '-I', '-B', 'debian13-qemu/experiment-vm.py', 'init', '--project-root', str(ROOT),
                 '--workspace', str((store or work) / 'build'), '--base', str((store or work) / 'base'),
                 '--snapshots', str(snapshots), '--cpus', str(cpus), '--memory-mb', str(memory_mb), '--jobs', str(cpus),
                 '--system-size', system_size, '--batch-inputs', str(work / 'batch.json'), *preloads])


def smoke(work, name, row=0):
    """A task container of one batch's row from the new base, before any measured row."""
    smoke_file = work / 'smoke' / (name + '.json')
    if not smoke_file.exists():
        write(smoke_file, smoke_inputs(work, json.loads((work / 'batch.json').read_text()), name, row))
    return call([sys.executable, '-I', '-B', 'benchmark/harness/vm_batch.py', 'smoke', '--inputs', str(smoke_file)])


def run(work, name, rows=None, jobs=1):
    """Run rows of one batch, each in its own VM: exit 0 or 1 finishes them (1: an agent-side outcome), 2 pauses the
    ledger. Formal rows compare checkpoint latencies: on a --formal base the host CPU governor is fixed at performance
    first; a test base only records it."""
    state, problem = host_cpufreq()
    if problem and (work / FORMAL_BASE).is_file():
        print('vm run refused: %s, and this base was built with --formal. A formal run needs the '
              'performance governor: %s.' % (problem, GOVERNOR_FIX), file=sys.stderr)
        return 2
    if problem:
        print('note: %s; recorded with every row (a test base; a --formal base refuses it)' % problem, file=sys.stderr)
    if not SECRETS.is_file():
        raise SystemExit('missing credentials file: ' + str(SECRETS))
    return call([sys.executable, '-I', '-B', 'benchmark/harness/vm_batch.py', 'run', '--inputs',
                 str(work / 'inputs' / name / 'launch-inputs.json'), *(['--rows', rows] if rows else []), '--jobs', str(jobs)],
                env=credentials())


def main(argv=None):
    from experiments import CATALOG, Catalog
    parser = argparse.ArgumentParser(prog='benchmark/run.sh vm', description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('check', 'build', 'smoke', 'run', 'status', 'finish'))
    parser.add_argument('run_dir', nargs='?', help='row directory for status/finish')
    parser.add_argument('--work', required=True, type=Path, help='short caller-owned ext4 directory for this ledger')
    parser.add_argument('--store', type=Path,
                        help='build/check: a new directory, possibly on a larger network share, for the build VM and '
                             'the base instead of --work')
    parser.add_argument('--catalog', type=Path, default=CATALOG, help='build/check: a committed catalog file of this checkout')
    parser.add_argument('--filter', action='append', default=[], help='build/check: entry id glob (repeatable)')
    parser.add_argument('--ids', type=Path, help='build/check: a file of entry ids, one a line, in run order (repeats kept)')
    parser.add_argument('--batch', help='smoke/run: the batch of this base to act on (--work/batches.json)')
    parser.add_argument('--cpus', type=int, default=24)
    parser.add_argument('--memory-mb', type=int, default=65536)
    parser.add_argument('--smoke-row', type=int, default=0)
    parser.add_argument('--rows', help='run: only these comma-separated row numbers of the batch; the others stay planned')
    parser.add_argument('--formal', action='store_true',
                        help='build: a base for formal data; its run then requires the host CPU governor at '
                             'performance. Without it the governor is only recorded with every row')
    parser.add_argument('--jobs', type=int, default=1,
                        help='run: rows at once, each in its own VM, when the host has memory for them '
                             '(test campaigns; timing rows keep 1)')
    parser.add_argument('--preload-image', action='append', default=[], type=Path,
                        help='build: an original registry image fetched on the host (provenance.json, '
                             'image.tar), loaded in the guest so preparation never pulls it')
    parser.add_argument('--system-size', default='200G',
                        help='build: the build VM system disk, which holds every prepared task image and archive '
                             '(about 150G for the 25 W1 tasks beside the preloaded images; a snapshot input)')
    parser.add_argument('--snapshots', type=Path,
                        help='build: directory of dependency snapshots (default: next to --store, else --work)')
    parser.add_argument('--work-disk-slot', type=Path,
                        help='build: a 0700 directory on the --work filesystem holding the host\'s fixed work-disk file; '
                             'each row borrows it, reset whole to allocated-but-unwritten, instead of a new file, so '
                             'every row of the host has the same disk layout. Required for the entries of the catalog\'s '
                             'work_disk_slot blocks and refused for every other entry')
    args = parser.parse_args(argv)
    work = args.work.absolute()
    store = args.store.absolute() if args.store else None
    if args.command in ('check', 'build'):
        queue = Catalog(args.catalog).select(args.filter, args.ids) if args.filter or args.ids else []
        if args.command == 'check':
            rel = committed_catalog(args.catalog) if queue else None
            return check(work, rel, Catalog(args.catalog).batches(queue) if queue else None, store)
        return build(work, args.catalog, queue, store=store, formal=args.formal, cpus=args.cpus, memory_mb=args.memory_mb,
                     system_size=args.system_size, snapshots=args.snapshots, preload_images=args.preload_image,
                     work_disk_slot=args.work_disk_slot)
    if args.command in ('status', 'finish'):
        if not args.run_dir:
            raise SystemExit(args.command + ' requires a row directory under ' + str(work / 'rows'))
        return call([sys.executable, '-I', '-B', 'debian13-qemu/experiment-vm.py', args.command, '--run-dir', args.run_dir])
    name = selected(work, args.batch)
    if args.command == 'smoke':
        return smoke(work, name, args.smoke_row)
    return run(work, name, args.rows, args.jobs)


if __name__ == '__main__':
    raise SystemExit(main())
