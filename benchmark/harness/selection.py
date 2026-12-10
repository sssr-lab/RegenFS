#!/usr/bin/env python3
"""Select one run for each catalog entry: its latest valid run (benchmark/run.sh select).

Input: report directories written by `benchmark/run.sh report`, REPORTS/<host>/<ledger>/<batch>/report.json and
REPORTS/<host>/<ledger>/ledger.json (source and report commits, each row's entry id and start). A run is a row of a
report that ran or ended in an infrastructure error.

- valid: not an infrastructure error, cleanup confirmed, not in an --exclude list, its entry in the catalog with the
  recorded task, method, repeat and route policy, and every --since that covers its entry holds: --since COMMIT keeps
  the runs whose source contains COMMIT (git merge-base --is-ancestor), --since DATE (ISO, UTC) the runs that started
  at or after it; GLOB=VALUE limits it to the entries GLOB matches. This is how a fix makes earlier runs of what it
  affects stop counting;
- latest: by the time the run started, never by a ledger's name;
- selected: the latest valid run that met no degraded upstream, else the latest valid run. A newer
  run so supersedes an older one; both stay in the raw data and in selection.tsv.
An entry without a valid run is missing. A comparison group whose selected runs come from more than one host or source
commit is named in groups.tsv; nothing fails on it.

An --exclude file names runs, one a line: <host> <ledger> [<batch> [<row>]] [# reason], with * for any.

Output, a new directory: selection.tsv (every run and every missing entry of the selected scope), coverage.tsv (per
block), groups.tsv, selection.json (these arguments, the catalog's and exclude files' sha256), summary.tsv, inputs.tsv (each selected run's report and its sha256, source and report commits),
and for the CSV step <batch>/report.json with the selected runs and the runs figures.select_reruns accounts for
(the entry's infrastructure errors and the degraded valid runs a clean selected run supersedes), listed in
reports.txt (by default) and reports-policy.txt (the block's "reports": the route policies on the W4a projects and Poco). A run
recorded under an entry id or task identity of before counts under the catalog's ("renamed"). Each of those trials carries
"run": its entry, host, ledger, start and source commit. --archive names the raw roots the W4b verifier logs are read
from (reporting.row_directory).
Exit 0: every catalog entry of the scope selected; 4: written, entries missing; 3: nothing written, the faults printed."""
import argparse
import collections
import datetime
import fnmatch
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import experiments  # noqa: E402
import figures  # noqa: E402
import reporting  # noqa: E402

ROOT = experiments.ROOT
CLEANUP_OK = ('confirmed', 'isolated')
LISTS = {'main': 'reports.txt', 'policy': 'reports-policy.txt'}
DATE = re.compile(r'\d{4}-\d{2}-\d{2}')


def iso(ns):
    return datetime.datetime.fromtimestamp(ns / 1e9, datetime.timezone.utc).isoformat(timespec='seconds')


def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


class Ancestry:
    """Whether a run's source holds a commit: git merge-base --is-ancestor in this repository, which must know both."""
    def __init__(self, repository=ROOT):
        self.repository, self.known = repository, {}

    def __call__(self, fix, commit):
        if (fix, commit) not in self.known:
            code = subprocess.run(['git', '-C', str(self.repository), 'merge-base', '--is-ancestor', fix, commit], capture_output=True).returncode
            if code not in (0, 1):
                raise SystemExit('git does not know %s or %s: fetch the history that holds it' % (fix, commit))
            self.known[(fix, commit)] = code == 0
        return self.known[(fix, commit)]


def since_rule(text):
    """[GLOB=]COMMIT|DATE -> (glob, 'date', ns) or (glob, 'commit', full sha)."""
    glob, _, value = text.rpartition('=')
    glob = glob or '*'
    if DATE.match(value):
        moment = datetime.datetime.fromisoformat(value)
        moment = moment if moment.tzinfo else moment.replace(tzinfo=datetime.timezone.utc)
        return glob, 'date', int(moment.timestamp() * 1e9)
    found = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', '--verify', value + '^{commit}'], capture_output=True, text=True)
    if found.returncode:
        raise SystemExit('--since %s: not a date (YYYY-MM-DD[THH:MM]) or a commit git knows' % text)
    return glob, 'commit', found.stdout.strip()


def exclusions(paths):
    rules = []
    for path in paths:
        for line in Path(path).read_text().splitlines():
            text, _, reason = line.partition('#')
            fields = text.split()
            if fields:
                rules.append((fields + ['*'] * (4 - len(fields)), reason.strip() or 'excluded in %s' % Path(path).name))
    return rules


def read_runs(inputs, catalog):
    """The runs of every report under the inputs, light, and the faults that stop the selection."""
    runs, faults = [], []
    for root in inputs:
        for meta_path in sorted(Path(root).glob('*/*/ledger.json')):
            host, ledger = meta_path.parts[-3:-1]
            meta = json.loads(meta_path.read_text())
            for path in sorted(meta_path.parent.glob('*/report.json')):
                batch, digest = path.parent.name, sha256(path)
                entries = (meta.get('entries') or {}).get(batch) or []
                for row in json.loads(path.read_text()).get('trials') or []:
                    if not (figures.ran(row) or figures.infrastructure_error(row)):
                        continue
                    index, name = row.get('index'), '%s/%s %s row %s' % (host, ledger, batch, row.get('index'))
                    started = ((meta.get('started') or {}).get(batch) or {}).get(str(index))
                    if not isinstance(index, int) or not 0 <= index < len(entries) or not isinstance(started, int):
                        faults.append('%s: ledger.json gives no entry or start time for it' % name)
                        continue
                    # A run recorded before the catalog's names of counts under them ("renamed").
                    name = experiments.entry_name(entries[index], catalog.path)
                    entry = catalog.entries.get(name)
                    recorded = (experiments.task_name(row.get('identity'), catalog.path), row.get('system'), row.get('arm'), row.get('repeat'),
                                row.get('route_policy') or None)
                    planned = entry and (entry['task'], entry['system'], entry['arm'], entry['repeat'],
                                         dict(policy=entry['policy'], route_limit=entry['capacity']) if entry['policy'] else None)
                    differs = 'not in the catalog' if entry is None else '; '.join(
                        'recorded %s %s, entry %s' % (k, json.dumps(a), json.dumps(b))
                        for k, a, b in zip(('task', 'system', 'arm', 'repeat', 'route policy'), recorded, planned) if a != b)
                    runs.append(dict(entry=name, host=host, ledger=ledger, batch=batch, row=index, started=started,
                                     commit=meta['source_commit'], report_commit=meta.get('report_commit'), report=path, root=Path(root),
                                     report_sha256=digest, infra=figures.infrastructure_error(row), degraded=figures.upstream_degraded(row),
                                     cleanup=row.get('cleanup_state'), differs=differs))
    seen = collections.Counter((r['host'], r['ledger'], r['batch'], r['row']) for r in runs)
    faults += ['%s/%s %s row %s is in the inputs %d times' % (k + (n,)) for k, n in seen.items() if n > 1]
    return runs, faults


def why_not(run, rules, since, ancestry):
    """Why a run does not count, or None. An infrastructure error comes last: figures.py may still need to see it."""
    if run['differs']:
        return run['differs']
    for glob, kind, value in since:
        if fnmatch.fnmatchcase(run['entry'], glob):
            if kind == 'date' and run['started'] < value:
                return 'started before --since %s' % iso(value)
            if kind == 'commit' and not ancestry(value, run['commit']):
                return 'source %s lacks --since %s' % (run['commit'][:12], value[:12])
    for fields, reason in rules:
        if all(f == '*' or f == str(v) for f, v in zip(fields, (run['host'], run['ledger'], run['batch'], run['row']))):
            return 'excluded: ' + reason
    if run['infra']:
        return 'infrastructure error'
    if run['cleanup'] not in CLEANUP_OK:
        return 'cleanup not confirmed'
    return None


def decide(runs, scope, rules, since, ancestry):
    """({entry: chosen run or None}, {entry: why missing}); each run gets its decision, reason and whether figures.py sees it."""
    by_entry = collections.defaultdict(list)
    for run in runs:
        by_entry[run['entry']].append(run)
    chosen, missing = {}, {}
    for entry in list(scope) + sorted(set(by_entry) - set(scope)):
        every = sorted(by_entry.get(entry, ()), key=lambda r: r['started'], reverse=True)
        for run in every:
            run['why'] = why_not(run, rules, since, ancestry)
        valid = [r for r in every if r['why'] is None]
        pick = next((r for r in valid if not r['degraded']), valid[0] if valid else None)
        chosen[entry] = pick
        for run in every:
            # figures.select_reruns (rows known by their entry) also sees the entry's infrastructure errors and the
            # degraded valid runs a clean selected run supersedes: reruns.csv and Table 5's notes stay as the plan says.
            run['reported'] = run is pick or run['why'] == 'infrastructure error' or (
                bool(pick) and run['why'] is None and run['degraded'] and not pick['degraded'])
            if run is pick:
                run['decision'], run['reason'] = 'selected', 'latest valid run' + (' (every valid run met a degraded upstream)' if pick['degraded'] else '')
            elif run['why']:
                run['decision'], run['reason'] = 'excluded', run['why']
            else:
                run['decision'] = 'superseded'
                run['reason'] = 'superseded by %s/%s %s row %d' % (pick['host'], pick['ledger'], pick['batch'], pick['row']) + (
                    ' (upstream degraded)' if run['degraded'] else '')
        if pick is None and entry in scope:
            kinds = collections.Counter(r['why'].split(':')[0] for r in every)
            missing[entry] = 'no run' if not every else 'no valid run: ' + ', '.join('%s x%d' % kv for kv in sorted(kinds.items()))
    return chosen, missing


def table(path, header, rows):
    path.write_text('\t'.join(header) + '\n' + ''.join('\t'.join('' if v is None else str(v) for v in row) + '\n' for row in rows))


def main(argv=None):
    parser = argparse.ArgumentParser(prog='benchmark/run.sh select', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--input', type=Path, action='append', required=True, help='a report directory (repeatable)')
    parser.add_argument('--output', type=Path, required=True, help='a new directory for the selection')
    parser.add_argument('--catalog', type=Path, default=experiments.CATALOG, help='the experiment catalog (default: configs/experiments.json)')
    parser.add_argument('--filter', action='append', default=[], help='the entries to select, by id glob (repeatable; default: every entry)')
    parser.add_argument('--ids', type=Path, help='a file of entry ids or globs to select')
    parser.add_argument('--since', action='append', default=[], metavar='[GLOB=]COMMIT|DATE', help='only runs whose source holds COMMIT, or that started at or after DATE, count')
    parser.add_argument('--exclude', type=Path, action='append', default=[], help='a file of runs that do not count')
    parser.add_argument('--archive', type=Path, action='append', default=[], help='a raw root (RAW_DIR of run) for raw row files')
    args = parser.parse_args(argv)
    if args.output.exists():
        raise SystemExit('%s exists: use a new directory' % args.output)
    reporting.ARCHIVES[:] = [str(a.resolve()) for a in args.archive]
    catalog = experiments.Catalog(args.catalog)
    scope = catalog.select(args.filter, args.ids) if args.filter or args.ids else list(catalog.entries)
    since = [since_rule(text) for text in args.since]
    runs, faults = read_runs(args.input, catalog)
    if faults:
        print('\n'.join('FAULT ' + f for f in faults[:60]))
        print('%d faults: nothing written' % len(faults))
        return 3
    runs = [r for r in runs if r['entry'] in scope or r['entry'] not in catalog.entries]
    chosen, missing = decide(runs, scope, exclusions(args.exclude), since, Ancestry())

    # The reports the CSV step reads: per batch, the runs it is given, in row order, the latest run of a row first.
    args.output.mkdir(parents=True)
    given = collections.defaultdict(list)
    for run in runs:
        if run['reported']:
            given[run['report']].append(run)
    by_batch = collections.defaultdict(list)
    for path, wanted in sorted(given.items()):
        index = {r['row']: r for r in wanted}
        for row in json.loads(path.read_text()).get('trials') or []:
            run = index.get(row.get('index'))
            if run and (figures.ran(row) or figures.infrastructure_error(row)):
                row['run'] = dict(entry=run['entry'], host=run['host'], ledger=run['ledger'], started=iso(run['started']), source_commit=run['commit'])
                by_batch[run['batch']].append((run, row))
    lists = collections.defaultdict(list)
    for batch, pairs in sorted(by_batch.items()):
        pairs.sort(key=lambda pair: (pair[0]['entry'], -pair[0]['started']))
        rows = [row for _, row in pairs]
        counted = [row for run, row in pairs if chosen.get(run['entry']) is run]
        target = args.output / batch / 'report.json'
        target.parent.mkdir()
        target.write_text(json.dumps(dict(schema_version=1, scope="selection: each entry's latest valid run, and the runs figures.select_reruns accounts for",
                                          trial_count=len(rows), trials=rows, w4=reporting.w4_summary(ROOT, counted)), ensure_ascii=False, separators=(',', ':')) + '\n')
        tags = {catalog.blocks[catalog.entries[run['entry']]['block']].get('reports', 'main') for run, _ in pairs if run['entry'] in catalog.entries}
        lists[tags.pop() if len(tags) == 1 else 'main'].append('%s/report.json' % batch)
    for tag, name in LISTS.items():
        (args.output / name).write_text(''.join(line + '\n' for line in lists.get(tag, ())))

    order = {i: n for n, i in enumerate(list(catalog.entries) + sorted({r['entry'] for r in runs} - set(catalog.entries)))}
    lines = [(r['entry'], r['decision'], r['reason'], 'yes' if r['reported'] else 'no', r['host'], r['ledger'], r['batch'], r['row'], iso(r['started']), r['commit'])
             for r in sorted(runs, key=lambda r: (order[r['entry']], -r['started']))]
    lines += [(i, 'missing', why, 'no', '', '', '', '', '', '') for i, why in missing.items()]
    lines.sort(key=lambda line: order[line[0]])
    table(args.output / 'selection.tsv', ('entry', 'decision', 'reason', 'reported', 'host', 'ledger', 'batch', 'row', 'started', 'source_commit'), lines)
    coverage = collections.OrderedDict()
    for i in scope:
        c = coverage.setdefault(catalog.entries[i]['block'], [0, 0, 0])
        c[0] += 1
        c[1] += bool(chosen.get(i))
        c[2] += i in missing
    table(args.output / 'coverage.tsv', ('block', 'entries', 'selected', 'missing'), [(b,) + tuple(c) for b, c in coverage.items()])
    groups = collections.OrderedDict()
    for i in scope:
        e = catalog.entries[i]
        groups.setdefault(e['group'], (e['block'], []))[1].append(chosen.get(i))
    group_lines = []
    for group, (block, members) in groups.items():
        picked = [m for m in members if m]
        hosts, commits = sorted({m['host'] for m in picked}), sorted({m['commit'][:12] for m in picked})
        mixed = '+'.join(k for k, v in (('host', hosts), ('commit', commits)) if len(v) > 1)
        group_lines.append((group, block, len(members), len(picked), len(members) - len(picked), ' '.join(hosts), ' '.join(commits),
                            iso(min(m['started'] for m in picked)) if picked else '', iso(max(m['started'] for m in picked)) if picked else '', mixed))
    table(args.output / 'groups.tsv', ('group', 'block', 'entries', 'selected', 'missing', 'hosts', 'source_commits', 'first_started', 'last_started', 'mixed'), group_lines)
    summary = collections.Counter((catalog.entries[r['entry']]['block'] if r['entry'] in catalog.entries else '-', r['entry'].split('.')[-2] if r['entry'] in catalog.entries else '-',
                                   r['decision'], r['reason'].split(':')[0].split(' (')[0] if r['decision'] != 'superseded' else 'superseded') for r in runs)
    table(args.output / 'summary.tsv', ('block', 'last_id_part', 'decision', 'reason', 'runs'), [k + (n,) for k, n in sorted(summary.items())])
    table(args.output / 'inputs.tsv', ('entry', 'host', 'ledger', 'batch', 'row', 'report', 'report_sha256', 'source_commit', 'report_commit'),
          [(i, r['host'], r['ledger'], r['batch'], r['row'], r['report'].relative_to(r['root']).as_posix(), r['report_sha256'], r['commit'], r['report_commit'])
           for i, r in chosen.items() if r])

    (args.output / 'selection.json').write_text(json.dumps(dict(
        catalog=str(args.catalog), catalog_sha256=sha256(args.catalog), scope=args.filter + ([str(args.ids)] if args.ids else []),
        since=args.since, exclude={str(path): sha256(path) for path in args.exclude}, inputs=[str(i) for i in args.input]), indent=1) + '\n')
    tally = collections.Counter(line[1] for line in lines)
    print('runs %d: selected %d, superseded %d, excluded %d; entries %d, missing %d' % (
        len(runs), tally['selected'], tally['superseded'], tally['excluded'], len(scope), tally['missing']))
    mixed = collections.Counter(line[1] for line in group_lines if line[-1])
    for block, n in mixed.items():
        print('mixed groups %s: %d of %d' % (block, n, sum(1 for line in group_lines if line[1] == block)))
    return 4 if tally['missing'] else 0


if __name__ == '__main__':
    sys.exit(main())
