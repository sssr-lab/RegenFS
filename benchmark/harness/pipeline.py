#!/usr/bin/env python3
"""The experiment pipeline: run catalog entries on one host, then raw data -> reports -> selection -> CSV -> figures.

    benchmark/run.sh list   [--catalog FILE] [--filter GLOB]... [--ids FILE] [--groups]
    benchmark/run.sh plan   [--catalog FILE] (--filter GLOB... | --ids FILE) --hosts H1,H2,... --output DIR
    benchmark/run.sh run    [--catalog FILE] (--filter GLOB... | --ids FILE) [--repeat N] [--again] --work DIR --output RAW_DIR [...]
    benchmark/run.sh report --input RAW_DIR... --output REPORT_DIR
    benchmark/run.sh select --input REPORT_DIR... --output SEL_DIR [--since [GLOB=]COMMIT|DATE]... [--exclude FILE]... [--archive RAW_DIR]...
    benchmark/run.sh check  --input SEL_DIR [--catalog FILE]
    benchmark/run.sh csv    --input SEL_DIR --output CSV_DIR [--only NAME,...]
    benchmark/run.sh plot   --input CSV_FILE_OR_DIR... --output FIG_DIR [--figures NAME,...] [--format pdf|svg]...
    benchmark/run.sh all    --input RAW_DIR... --output DIR [--filter GLOB|--ids FILE] [--since ...] [--exclude FILE]... [--format pdf|svg]...
    benchmark/run.sh publish --input CSV_DIR --output RESULTS_DIR [--unchecked]

Every input and output is a parameter; an output is a new directory (report's may be an earlier report directory: it
only computes what changed). `benchmark/run.sh <command> --help` describes each; DEV.md "Running an evaluation" walks
through them. Other entries: `benchmark/run.sh vm ...` (the VM steps run uses), and cli.py's setup, test, experiment,
monitor, `run --spec` (one trial) and `report --run` (one batch state).
"""
import argparse
import collections
import contextlib
import csv
import datetime
import fnmatch
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import experiments  # noqa: E402

ROOT = experiments.ROOT
# Never packed into the raw data: VM disks and sockets, work disks, ssh material and the VM launch helpers.
UNPACKED = {'vm', 'storage', 'ssh', 'seed.img', 'vm-env.sh', 'ssh-vm.sh'}
PLOTS = ('fig1', 'fig2', 'fig3', 'fig5', 'fig6', 'restores', 'wait_breakdown', 'space_parts', 'policy_points')
FROM_FIGURES = ('reruns', 'framework_coverage')
SELECTION = {'selection.tsv': 'runs.csv', 'coverage.tsv': 'coverage.csv', 'groups.tsv': 'groups.csv', 'summary.tsv': 'summary.csv',
             'inputs.tsv': 'inputs.csv'}
GIB = 1 << 30


def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')


def head_commit():
    """(commit, dirty) of this checkout; changes inside submodules do not count."""
    commit = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True, text=True, check=True).stdout.strip()
    status = subprocess.run(['git', '-C', str(ROOT), 'status', '--porcelain', '--untracked-files=no', '--ignore-submodules=all'],
                            capture_output=True, text=True, check=True).stdout
    return commit, bool(status.strip())


def new_directory(path, what='--output'):
    if path.exists():
        raise SystemExit('%s %s exists: use a new directory' % (what, path))


def held_slot_bytes(slot):
    """The allocated bytes of the host's fixed work-disk file while it lies in its slot (eval-disk.py SLOT_DISK): the
    next row borrows it instead of allocating a disk, so the per-row free-space guard counts it as free."""
    disk = Path(slot) / 'disk.raw' if slot else None
    return disk.stat().st_blocks * 512 if disk and disk.is_file() else 0


def selection_args(parser, required=False):
    parser.add_argument('--catalog', type=Path, default=experiments.CATALOG, help='the experiment catalog (default: configs/experiments.json)')
    parser.add_argument('--filter', action='append', default=[], help='an entry id glob (repeatable)')
    parser.add_argument('--ids', type=Path, help='a file of entry ids or globs, one a line, in run order (repeats kept)')


def chosen(args, catalog):
    ids = catalog.select(args.filter, args.ids)
    if not ids:
        raise SystemExit('--filter and --ids name no entry')
    return ids


# --- plan ---------------------------------------------------------------------------------------------------------

def cmd_plan(args):
    """Whole comparison groups to hosts, balanced by the blocks' minute estimates; one ids file per host."""
    catalog = experiments.Catalog(args.catalog)
    ids = list(dict.fromkeys(chosen(args, catalog)))
    hosts = [h for h in args.hosts.split(',') if h]
    if not hosts:
        raise SystemExit('--hosts names no host')
    new_directory(args.output)
    groups = collections.OrderedDict()
    for i in ids:
        groups.setdefault(catalog.entries[i]['group'], []).append(i)
    load = {h: 0 for h in hosts}
    assigned = {h: [] for h in hosts}
    for group, members in sorted(groups.items(), key=lambda kv: -sum(catalog.entries[i]['minutes'] for i in kv[1])):
        host = min(hosts, key=lambda h: (load[h], hosts.index(h)))
        assigned[host].append(group)
        load[host] += sum(catalog.entries[i]['minutes'] for i in members)
    args.output.mkdir(parents=True)
    order = {i: n for n, i in enumerate(catalog.entries)}
    for host in hosts:
        members = sorted((i for g in assigned[host] for i in groups[g]), key=order.get)
        (args.output / (host + '.ids')).write_text(''.join(i + '\n' for i in members))
        print('%-16s %4d entries %4d groups %7.1f h  %s' % (host, len(members), len(assigned[host]), load[host] / 60, args.output / (host + '.ids')))
    return 0


# --- run ----------------------------------------------------------------------------------------------------------

def raw_runs(raw):
    """{entry: 'done' or 'tried'} of the ledgers already in RAW_DIR: done is a completed row whose cleanup was confirmed
    and that is no infrastructure error. A ledger recorded before counts under the catalog's ids
    (experiments.entry_name)."""
    found = {}
    for meta in sorted(Path(raw).glob('*/*/batches.json')):
        batches = json.loads(meta.read_text())['batches']
        for name, ids in batches.items():
            state = meta.parent / 'inputs' / name / 'batch-state.json'
            rows = json.loads(state.read_text())['rows'] if state.is_file() else []
            for row in rows:
                if row.get('execution_state') == 'planned' or row['index'] >= len(ids):
                    continue
                done = (row.get('execution_state') == 'completed' and row.get('acceptance') != 'infrastructure_error'
                        and (row.get('cleanup') or {}).get('state') in ('confirmed', 'isolated'))
                entry = experiments.entry_name(ids[row['index']])
                found[entry] = 'done' if done or found.get(entry) == 'done' else 'tried'
    return found


def running_vms():
    """This user's qemu processes: rows never share a host."""
    found = []
    for proc in Path('/proc').iterdir():
        if proc.name.isdigit():
            try:
                if (proc / 'comm').read_text().startswith('qemu-system') and proc.stat().st_uid == os.getuid():
                    found.append(proc.name)
            except OSError:
                pass
    return found


def pack(work, store, target, info):
    """Copy a ledger into RAW_DIR/<host>/<ledger>: its inputs, results, row and smoke records and build logs, without
    the base (only its base.json), VM disks, work disks, ssh material, launch helpers or sockets; then run.json and
    SHA256SUMS."""
    def walk(source, destination):
        destination.mkdir(parents=True, exist_ok=True)
        for child in sorted(source.iterdir()):
            if child.name in UNPACKED or child == work / 'base':
                continue
            if child.is_symlink():
                os.symlink(os.readlink(child), destination / child.name)
            elif child.is_dir():
                walk(child, destination / child.name)
            elif child.is_file():
                shutil.copy2(child, destination / child.name)
    walk(work, target)
    base = (store or work) / 'base' / 'base.json'
    if base.is_file():
        shutil.copy2(base, target / 'base.json')
    (target / 'run.json').write_text(json.dumps(info, indent=2) + '\n')
    files = sorted(p for p in target.rglob('*') if p.is_file() and not p.is_symlink() and p.name != 'SHA256SUMS')
    (target / 'SHA256SUMS').write_text(''.join('%s  %s\n' % (sha256(p), p.relative_to(target).as_posix()) for p in files))


def cmd_run(args):
    """One host: build a base for the queue, check, smoke each batch, then each row in its own VM; pack the ledger."""
    import vm_entry
    catalog = experiments.Catalog(args.catalog)
    ids = chosen(args, catalog)
    raw, work = args.output.absolute(), args.work.absolute()
    store = args.store.absolute() if args.store else None
    host = args.host or socket.gethostname().split('.')[0]
    target = raw / host / work.name
    new_directory(work, '--work')
    new_directory(target, 'the ledger target')
    history = raw_runs(raw)
    again = lambda i: any(fnmatch.fnmatchcase(i, g) for g in args.again)
    queue = [i for i in ids if again(i) or history.get(i) != 'done']
    queue = [i for i in queue if history.get(i) != 'tried'] + [i for i in queue if history.get(i) == 'tried']
    queue = queue * args.repeat
    skipped = len(ids) - len(queue) // args.repeat
    print('queue: %d rows (%d entries already done in %s skipped)' % (len(queue), skipped, raw), flush=True)
    if not queue:
        return 0
    commit, dirty = head_commit()
    info = dict(host=host, ledger=work.name, work=str(work), store=str(store) if store else None, source_commit=commit,
                catalog=vm_entry.committed_catalog(args.catalog), queue=queue, started=now(), command=sys.argv[1:])
    status, rows = 3, []
    try:
        # vm build runs vm check first and stops on a FAIL line.
        status = vm_entry.build(work, args.catalog, queue, store=store, formal=args.formal, cpus=args.cpus, memory_mb=args.memory_mb,
                                system_size=args.system_size, snapshots=args.snapshots, preload_images=args.preload_image,
                                work_disk_slot=args.work_disk_slot)
        if status:
            print('build failed (exit %d): nothing ran' % status, file=sys.stderr)
            return status
        batches = vm_entry.built_batches(work)
        for name in batches:
            status = vm_entry.smoke(work, name)
            if status:
                print('smoke of %s failed (exit %d): no row ran' % (name, status), file=sys.stderr)
                return status
        place = collections.Counter()
        for entry in queue:
            name = catalog.entries[entry]['batch']
            row = place[name]
            place[name] += 1
            if (work / 'STOP').exists():
                print('stopped before %s: %s exists (run the same command with a new --work to continue)' % (entry, work / 'STOP'), file=sys.stderr)
                status = 3
                return status
            free = (shutil.disk_usage(work).free + held_slot_bytes(args.work_disk_slot)) // GIB
            if free < args.min_free_gib or running_vms():
                print('stopped before %s: %d GiB free (need %d) or another VM runs' % (entry, free, args.min_free_gib), file=sys.stderr)
                status = 3
                return status
            code = vm_entry.run(work, name, str(row))
            rows.append(dict(entry=entry, batch=name, row=row, exit=code))
            print('%s %s row %d: exit %d' % (entry, name, row, code), flush=True)
            if code == 2:
                print('the ledger paused: run the same command with a new --work to continue (this entry goes last)', file=sys.stderr)
                status = 2
                return status
        status = max((r['exit'] for r in rows), default=0)
        return status
    finally:
        if work.exists():
            pack(work, store, target, dict(info, finished=now(), exit=status, rows=rows))
            print('packed %s' % target)


# --- report -------------------------------------------------------------------------------------------------------

def slim(report):
    """What the selection and figures read: metrics and trial_resources other than execution_totals dropped."""
    report.pop('metrics', None)
    for trial in report.get('trials') or []:
        data = trial.get('data') or {}
        if 'trial_resources' in data:
            data['trial_resources'] = dict(execution_totals=(data['trial_resources'] or {}).get('execution_totals'))
    return report


def cmd_report(args):
    """Each ledger's batches with this checkout's reporting code; a batch whose state and reporting commit are those
    of its report already is skipped, unless this checkout or the ledger's last report was dirty."""
    import reporting
    commit, dirty = head_commit()
    if dirty and not args.allow_dirty:
        raise SystemExit('the checkout has uncommitted changes (submodules aside): commit them, or pass --allow-dirty')
    made = kept = 0
    for raw in args.input:
        for info_path in sorted(Path(raw).absolute().glob('*/*/run.json')):
            ledger_dir = info_path.parent
            host, ledger = ledger_dir.parts[-2:]
            info = json.loads(info_path.read_text())
            batches = json.loads((ledger_dir / 'batches.json').read_text())['batches']
            base = ledger_dir / 'base.json'
            source = (json.loads(base.read_text()).get('preparation') or {}).get('source_commit') if base.is_file() else info['source_commit']
            target = args.output / host / ledger
            meta_path = target / 'ledger.json'
            meta = json.loads(meta_path.read_text()) if meta_path.is_file() else {}
            if meta.get('raw') not in (None, str(ledger_dir.resolve())):
                raise SystemExit('%s holds the reports of %s, not %s: use another --output' % (target, meta['raw'], ledger_dir))
            started, digests = dict(meta.get('started') or {}), dict(meta.get('state_sha256') or {})
            work = Path(info['work'])
            reporting.RELOCATE = lambda path, work=work, ledger_dir=ledger_dir: (
                ledger_dir / Path(path).relative_to(work) if Path(path).is_relative_to(work) else Path(path))
            for state_path in sorted(ledger_dir.glob('inputs/*/batch-state.json')):
                batch, digest = state_path.parent.name, sha256(state_path)
                # A dirty checkout's reporting code is not named by its commit: then every batch is computed again.
                if (not dirty and not meta.get('dirty') and digests.get(batch) == digest and meta.get('report_commit') == commit
                        and (target / batch / 'report.json').is_file()):
                    kept += 1
                    continue
                result = slim(reporting.batch_report(ROOT, state_path))
                # A path the report names inside the raw copy reads as the host wrote it, wherever RAW_DIR is.
                text = json.dumps(result, separators=(',', ':')).replace(str(ledger_dir) + '/', str(work) + '/')
                (target / batch).mkdir(parents=True, exist_ok=True)
                (target / batch / 'report.json').write_text(text + '\n')
                started[batch] = {str(r['index']): r['attempted_ns'] for r in json.loads(state_path.read_text())['rows'] if r.get('attempted_ns')}
                digests[batch] = digest
                made += 1
            reporting.RELOCATE = None
            target.mkdir(parents=True, exist_ok=True)
            meta_path.write_text(json.dumps(dict(host=host, ledger=ledger, raw=str(ledger_dir.resolve()), source_commit=source, report_commit=commit,
                                                 dirty=dirty, entries=batches, started=started, state_sha256=digests), indent=1) + '\n')
    print('reports: %d computed, %d unchanged, in %s (commit %s%s)' % (made, kept, args.output, commit[:12], ', dirty' if dirty else ''))
    return 0


# --- csv and plot -------------------------------------------------------------------------------------------------

def make_figures():
    spec = importlib.util.spec_from_file_location('make_figures', ROOT / 'scripts/make-figures.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def tsv(path):
    with open(path, newline='') as stream:
        return list(csv.DictReader(stream, delimiter='\t'))


def markdown(header, rows):
    return '\n'.join(['| ' + ' | '.join(header) + ' |', '|' + '---|' * len(header)] + ['| ' + ' | '.join(str(c) for c in row) + ' |' for row in rows])


def readme(selection, commit, dirty, command, check='not run'):
    """The package README from scripts/results-README.template.md."""
    runs = tsv(selection / 'selection.tsv')
    counts = collections.Counter((r['source_commit'][:12], r['host']) for r in runs if r['decision'] == 'selected')
    by_commit = collections.defaultdict(list)
    for (c, h), n in sorted(counts.items()):
        by_commit[c].append((h, n))
    sources = markdown(('source commit', 'selected runs', 'hosts'), [('`%s`' % c, sum(n for _, n in hs), ', '.join('%s %d' % hn for hn in hs))
                                                                      for c, hs in sorted(by_commit.items())])
    coverage = markdown(('block', 'entries', 'selected', 'missing'), [tuple(r.values()) for r in tsv(selection / 'coverage.tsv')])
    kinds = ('one host and commit', 'host', 'commit', 'host+commit', 'no run')
    table = collections.OrderedDict()
    for r in tsv(selection / 'groups.tsv'):
        t = table.setdefault(r['block'], collections.Counter())
        t['groups'] += 1
        t['complete'] += r['missing'] == '0'
        t[r['mixed'] or ('one host and commit' if r['selected'] != '0' else 'no run')] += 1
    groups = markdown(('block', 'groups', 'complete') + kinds, [(b,) + tuple(t[k] for k in ('groups', 'complete') + kinds) for b, t in table.items()])
    reports = ', '.join('`%s`' % c[:12] for c in sorted({r['report_commit'] for r in tsv(selection / 'inputs.tsv')})) or 'none'
    used = json.loads((selection / 'selection.json').read_text()) if (selection / 'selection.json').is_file() else {}
    rules = '\n'.join(['- Experiment directory: `%s` (sha256 `%s`)' % (used.get('catalog'), (used.get('catalog_sha256') or '')[:12])]
                      + ['- Scope: %s' % (' '.join('`%s`' % f for f in used.get('scope') or []) or 'all entries')]
                      + ['- `--since %s`' % rule for rule in used.get('since') or []]
                      + ['- `--exclude %s` (sha256 `%s`)' % (name, digest[:12]) for name, digest in (used.get('exclude') or {}).items()]
                      + ([] if used.get('since') or used.get('exclude') else ['- no `--since` or `--exclude`']))
    since_args = ''.join(' --since %s' % rule for rule in used.get('since') or [])
    text = (ROOT / 'scripts/results-README.template.md').read_text()
    for name, value in dict(generated=now(), commit=commit, dirty='uncommitted changes, recorded with --allow-dirty' if dirty else 'clean',
                            report_commits=reports, sources=sources, coverage=coverage, groups=groups, command=command,
                            rules=rules, since_args=since_args, check=check).items():
        text = text.replace('{{%s}}' % name, value)
    if '{{' in text:
        raise SystemExit('the README template has fields this does not fill')
    return text


def cmd_csv(args):
    """The figures' and tables' CSVs of a selection, laid out as results/: figures/, tables/, selection/, with build/
    (make-figures.py's own output and outputs.manifest), README.md and SHA256SUMS."""
    entry = make_figures()
    commit, dirty = head_commit()
    if dirty and not args.allow_dirty:
        raise SystemExit('the checkout has uncommitted changes (submodules aside): commit them, or pass --allow-dirty')
    selection, out = args.input.resolve(), args.output.resolve()
    new_directory(out)
    missing = [name for name in tuple(SELECTION) + ('reports.txt',) if not (selection / name).is_file()]
    if missing:
        raise SystemExit('%s is no selection: it has no %s' % (selection, ', '.join(missing)))
    only = set(args.only.split(',')) if args.only else None
    build = out / 'build'
    out.mkdir(parents=True)
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        # The checkout's state is checked above; make-figures records its own in build/outputs.manifest.
        entry.main(['--selection', str(selection), '--out', str(build), '--allow-dirty']
                   + [x for a in args.archive for x in ('--archive', str(a))])
    # The completeness check (completeness.py) of the selection, which publish requires to have passed.
    import completeness
    lines = []
    faults = completeness.check(selection, out=lines.append)
    (build / 'check.txt').write_text(''.join(line + '\n' for line in lines))
    for part in ('figures', 'tables', 'selection'):
        (out / part).mkdir()
    for path in sorted(build.glob('*.csv')):
        if path.stem != 'repeated_rows' and (only is None or path.stem in only):
            part = 'figures' if path.stem in PLOTS else 'selection' if path.stem in FROM_FIGURES else 'tables'
            shutil.copyfile(path, out / part / path.name)
    for name, target in SELECTION.items():
        if only is None or Path(target).stem in only:
            with open(selection / name, newline='') as stream:
                lines = list(csv.reader(stream, delimiter='\t'))
            with open(out / 'selection' / target, 'w', newline='') as stream:
                csv.writer(stream, lineterminator='\n').writerows(lines)
    check = 'passed (`build/check.txt`)' if not faults else '**failed**: %d finding(s), see `build/check.txt`; `publish` refuses such a package' % len(faults)
    (out / 'README.md').write_text(readme(selection, commit, dirty, 'benchmark/run.sh csv --input <selection> --output <csv>', check))
    files = sorted(p for p in out.rglob('*') if p.is_file())
    (out / 'SHA256SUMS').write_text(''.join('%s  %s\n' % (sha256(p), p.relative_to(out).as_posix()) for p in files))
    print('%d files in %s (commit %s%s)' % (len(files) + 1, out, commit[:12], ', dirty' if dirty else ''))
    return 0


def cmd_plot(args):
    """Figures from plotting CSVs: every figure whose CSVs are given (--figures limits them), in each --format (plots/)."""
    if importlib.util.find_spec('matplotlib') is None:
        raise SystemExit('plot needs Matplotlib, which %s lacks: pip install -r plots/requirements.txt (AGENTSFS_PYTHON picks the '
                         'interpreter)' % sys.executable)
    sys.path.insert(0, str(ROOT))
    from plots import draw
    new_directory(args.output)
    draw.redraw([Path(p) for p in args.input], args.output, args.figures.split(',') if args.figures else None, args.format or ('pdf', 'svg'))
    written = sorted(p.name for p in args.output.iterdir())
    print('%d files in %s' % (len(written), args.output))
    return 0


PUBLISHED = ('figures', 'tables', 'selection')
PAGE = 'evaluation.html'    # a hand-written page beside the tables in paper/: publish leaves it


def cmd_publish(args):
    """A CSV package (csv's --output) into a results directory: its figures/, tables/ and selection/ CSVs under their names, then
    paper/ again with scripts/make-paper-tables.py from them. Nothing else is touched (README.md stays hand-written). It refuses a
    package whose SHA256SUMS do not hold or whose completeness check (build/check.txt) did not pass (--unchecked publishes it
    anyway), and a target holding a file it does not own: in figures/, tables/ or selection/ anything but a CSV the package has,
    in paper/ anything but what make-paper-tables writes and the evaluation page. With --partial the package (csv --only) replaces
    only its own CSVs: the target's other CSVs stay and paper/ is typeset from them together."""
    import tempfile
    package, target = args.input.resolve(), args.output.resolve()
    missing = [part for part in PUBLISHED if not (package / part).is_dir()]
    if missing or not (package / 'SHA256SUMS').is_file():
        raise SystemExit('%s is no CSV package: it has no %s' % (package, ', '.join(missing + ([] if (package / 'SHA256SUMS').is_file() else ['SHA256SUMS']))))
    bad = []
    for line in (package / 'SHA256SUMS').read_text().splitlines():
        digest, _, name = line.partition('  ')
        if not (package / name).is_file() or sha256(package / name) != digest:
            bad.append(name)
    if bad:
        raise SystemExit('%s: SHA256SUMS does not hold for %s' % (package, ', '.join(bad[:12])))
    check = package / 'build' / 'check.txt'
    passed = check.is_file() and (check.read_text().splitlines() or [''])[-1].startswith('OK')
    if not passed and not args.unchecked:
        raise SystemExit('%s: its completeness check %s (build/check.txt); --unchecked publishes it anyway'
                         % (package, 'did not pass' if check.is_file() else 'is missing'))
    files = {part: sorted(p.name for p in (package / part).glob('*.csv')) for part in PUBLISHED}
    with tempfile.TemporaryDirectory() as temporary:
        # paper/ from the package's own tables first: what make-paper-tables writes is what publish owns there.
        staged = Path(temporary) / 'results'
        kept = {part: sorted(p.name for p in (target / part).glob('*.csv') if p.name not in files[part])
                if args.partial and (target / part).is_dir() else [] for part in PUBLISHED}
        def not_owned(parts):
            found = [target] if target.exists() and not target.is_dir() else []
            for part in parts:
                if (target / part).is_dir():
                    found += [p for p in sorted((target / part).iterdir())
                              if p.name not in files[part] and p.name not in kept.get(part, ()) and not (part == 'paper' and p.name == PAGE)]
            if found:
                raise SystemExit('%s holds files publish does not own: %s (move or git rm them first%s)'
                                 % (target, ', '.join(str(p.relative_to(target)) if p != target else str(p) for p in found[:12]),
                                    '' if args.partial else ', or publish a csv --only package with --partial'))
        not_owned(PUBLISHED)
        for part in PUBLISHED:
            (staged / part).mkdir(parents=True)
            for name in kept[part]:
                shutil.copyfile(target / part / name, staged / part / name)
            for name in files[part]:
                shutil.copyfile(package / part / name, staged / part / name)
        made = subprocess.run([sys.executable, str(ROOT / 'scripts/make-paper-tables.py'), '--results', str(staged), '--out', str(staged / 'paper')],
                              capture_output=True, text=True)
        if made.returncode:
            raise SystemExit('scripts/make-paper-tables.py failed on the package (exit %d): %s' % (made.returncode, made.stderr.strip()[-800:]))
        files['paper'] = sorted(p.name for p in (staged / 'paper').iterdir() if p.is_file())
        not_owned(['paper'])
        counts = collections.Counter()
        for part, names in files.items():
            (target / part).mkdir(parents=True, exist_ok=True)
            for name in names:
                source, destination = staged / part / name, target / part / name
                counts['unchanged' if destination.is_file() and destination.read_bytes() == source.read_bytes()
                       else 'changed' if destination.is_file() else 'new'] += 1
                shutil.copyfile(source, destination)
    print('published %s into %s: %d new, %d changed, %d unchanged (%s)%s%s'
          % (package, target, counts['new'], counts['changed'], counts['unchanged'], ', '.join('%s %d' % (p, len(n)) for p, n in files.items()),
             '; kept %d other CSVs' % sum(map(len, kept.values())) if args.partial else '', '' if passed else '; its completeness check did not pass'))
    return 0


def cmd_all(args):
    """report -> select -> check -> csv -> plot into DIR/reports, DIR/selection, DIR/csv and DIR/figures. Entries select finds
    missing (its exit 4) and a failed completeness check (its exit 5) do not stop the later steps, and all then exits with the
    larger of the two; any other failure stops it with its code."""
    new_directory(args.output)
    out = args.output
    common = ['--allow-dirty'] if args.allow_dirty else []
    steps = (['report'] + [x for r in args.input for x in ('--input', str(r))] + ['--output', str(out / 'reports')] + common,
             ['select', '--input', str(out / 'reports'), '--output', str(out / 'selection'), '--catalog', str(args.catalog)]
             + [x for f in args.filter for x in ('--filter', f)] + (['--ids', str(args.ids)] if args.ids else [])
             + [x for s in args.since for x in ('--since', s)] + [x for e in args.exclude for x in ('--exclude', str(e))]
             + [x for r in args.input for x in ('--archive', str(r))],
             ['check', '--input', str(out / 'selection'), '--catalog', str(args.catalog)],
             ['csv', '--input', str(out / 'selection'), '--output', str(out / 'csv')] + [x for r in args.input for x in ('--archive', str(r))] + common,
             ['plot', '--input', str(out / 'csv' / 'figures'), '--output', str(out / 'figures')] + [x for f in args.format or () for x in ('--format', f)])
    soft = 0
    for step in steps:
        print('== benchmark/run.sh ' + ' '.join(step), flush=True)
        code = main(step)
        if (step[0], code) in (('select', 4), ('check', 5)):
            soft = max(soft, code)
        elif code:
            return code
    return soft


def parser():
    top = argparse.ArgumentParser(prog='benchmark/run.sh', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = top.add_subparsers(dest='command', required=True)
    plan = commands.add_parser('plan', help=cmd_plan.__doc__, description=cmd_plan.__doc__)
    selection_args(plan)
    plan.add_argument('--hosts', required=True, help='comma-separated host names, the ids files\' names')
    plan.add_argument('--output', type=Path, required=True, help='a new directory for <host>.ids')
    run = commands.add_parser('run', help=cmd_run.__doc__, description=cmd_run.__doc__ + (
        ' Entries RAW_DIR already holds a done run of are skipped, so the same command with a new --work continues a paused '
        'or stopped queue (tried entries go last); --again runs them anyway (the newer run supersedes in select), --repeat N '
        'runs each N times. A file named STOP in --work stops the queue before its next row.'))
    selection_args(run)
    run.add_argument('--repeat', type=int, default=1, help='run each queued entry this many times (default 1)')
    run.add_argument('--again', nargs='?', const='*', action='append', default=[], metavar='GLOB',
                     help='also run the queued entries GLOB matches (default: all) that RAW_DIR already holds a done run of (repeatable)')
    run.add_argument('--work', type=Path, required=True, help='a new short directory on the host\'s ext4 data disk; its name is the ledger\'s')
    run.add_argument('--output', type=Path, required=True, help='RAW_DIR: the ledger is packed into RAW_DIR/<host>/<ledger>')
    run.add_argument('--host', help='the host\'s name in RAW_DIR (default: the short hostname)')
    run.add_argument('--store', type=Path, help='a new directory for the build VM and the base (default: inside --work)')
    run.add_argument('--snapshots', type=Path, help='the dependency snapshot directory (default: next to --store, else --work)')
    run.add_argument('--formal', action='store_true', help='a base for formal data: rows then require the performance CPU governor')
    run.add_argument('--cpus', type=int, default=8)
    run.add_argument('--memory-mb', type=int, default=49152)
    run.add_argument('--system-size', default='200G', help='the build VM system disk (W1 bases: 300G)')
    run.add_argument('--preload-image', type=Path, action='append', default=[], help='an original image fetched on the host (repeatable)')
    run.add_argument('--min-free-gib', type=int, default=340,
                     help='free space a row needs before it starts, the fixed work-disk file in --work-disk-slot counted as free '
                          '(default 340)')
    run.add_argument('--work-disk-slot', type=Path,
                     help='a 0700 directory on the --work filesystem for the host\'s fixed work-disk file: each row borrows '
                          'it, reset whole to allocated-but-unwritten, so every row of the host has the same disk layout. '
                          'Required for the entries of the catalog\'s work_disk_slot blocks and refused for every other entry')
    report = commands.add_parser('report', help=cmd_report.__doc__, description=cmd_report.__doc__)
    report.add_argument('--input', type=Path, action='append', required=True, help='a RAW_DIR (repeatable)')
    report.add_argument('--output', type=Path, required=True, help='REPORT_DIR: <host>/<ledger>/{ledger.json,<batch>/report.json}')
    report.add_argument('--allow-dirty', action='store_true', help='record a dirty checkout instead of refusing it')
    csv_parser = commands.add_parser('csv', help=cmd_csv.__doc__, description=cmd_csv.__doc__)
    csv_parser.add_argument('--input', type=Path, required=True, help='a selection directory (select\'s --output)')
    csv_parser.add_argument('--output', type=Path, required=True, help='a new directory for the CSVs')
    csv_parser.add_argument('--only', help='comma-separated CSV names to write (fig1,table3,runs,...); default: every CSV')
    csv_parser.add_argument('--archive', type=Path, action='append', default=[], help='a RAW_DIR, for the raw row files the route-policy summary reads')
    csv_parser.add_argument('--allow-dirty', action='store_true', help='record a dirty checkout instead of refusing it')
    plot = commands.add_parser('plot', help=cmd_plot.__doc__, description=cmd_plot.__doc__)
    plot.add_argument('--input', type=Path, action='append', required=True, help='a plotting CSV or a directory of them (repeatable)')
    plot.add_argument('--output', type=Path, required=True, help='a new directory for the figures')
    plot.add_argument('--figures', help='comma-separated figure names to write (fig1,fig2,fig3_restore,policy,...)')
    plot.add_argument('--format', action='append', choices=('pdf', 'svg', 'png'), help='a figure format (repeatable; default pdf and svg)')
    publish = commands.add_parser('publish', help=cmd_publish.__doc__, description=cmd_publish.__doc__)
    publish.add_argument('--input', type=Path, required=True, help="a CSV package (csv's --output)")
    publish.add_argument('--output', type=Path, required=True, help='the results directory (results/ of this checkout, or a new one)')
    publish.add_argument('--unchecked', action='store_true', help='publish a package whose completeness check did not pass')
    publish.add_argument('--partial', action='store_true', help="replace only the package's CSVs (csv --only), keeping the target's others")
    every = commands.add_parser('all', help=cmd_all.__doc__, description=cmd_all.__doc__)
    every.add_argument('--input', type=Path, action='append', required=True, help='a RAW_DIR (repeatable)')
    every.add_argument('--output', type=Path, required=True, help='a new directory for reports/, selection/, csv/ and figures/')
    every.add_argument('--catalog', type=Path, default=experiments.CATALOG)
    every.add_argument('--filter', action='append', default=[], help='select only these entries (id glob, repeatable)')
    every.add_argument('--ids', type=Path, help='select only the entries of this ids file')
    every.add_argument('--since', action='append', default=[], metavar='[GLOB=]COMMIT|DATE')
    every.add_argument('--exclude', type=Path, action='append', default=[])
    every.add_argument('--format', action='append', choices=('pdf', 'svg', 'png'))
    every.add_argument('--allow-dirty', action='store_true')
    return top


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == 'list':
        return experiments.main(argv[1:])
    if argv and argv[0] == 'select':
        import selection
        return selection.main(argv[1:])
    if argv and argv[0] == 'check':
        import completeness
        return completeness.main(argv[1:])
    args = parser().parse_args(argv)
    return dict(plan=cmd_plan, run=cmd_run, report=cmd_report, csv=cmd_csv, plot=cmd_plot, all=cmd_all, publish=cmd_publish)[args.command](args)


if __name__ == '__main__':
    sys.exit(main())
