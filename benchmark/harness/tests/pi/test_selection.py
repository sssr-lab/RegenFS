"""selection.py on small made-up report directories of real catalog entries: the latest valid run by start time,
whatever the ledgers are called; validity (infrastructure errors, cleanup, --exclude, --since, the catalog); what the
CSV step is given; the comparison groups; and the faults that stop it."""
import contextlib
import csv
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
import experiments  # noqa: E402
import selection  # noqa: E402

CATALOG = experiments.Catalog()
NEW, OLD = 'a' * 40, 'b' * 40    # a source holding every commit --since names, and one holding none
HOUR = 3600 * 10**9
START = 1_794_000_000 * 10**9


def trial(entry, index, ledger, **extra):
    e = CATALOG.entries[entry]
    degraded = extra.pop('degraded', False)
    row = dict(evaluation_campaign_id=e['batch'], index=index, identity=e['task'], system=e['system'], arm=e['arm'], repeat=e['repeat'],
               route_policy=dict(policy=e['policy'], route_limit=e['capacity']) if e['policy'] else None,
               output='/h/%s/results/%s/%d' % (ledger, e['batch'], index), acceptance='goal_complete', attempted=True,
               cleanup_state='confirmed', data=dict(x=1, upstream_degraded=dict(flagged=degraded)))
    row.update(extra)
    return row


def ledger(root, host, name, commit, runs):
    """runs: [(entry, hours after START, trial fields)]; rows numbered per batch in this order."""
    target = Path(root) / host / name
    entries, started, reports = {}, {}, {}
    for entry, hours, fields in runs:
        batch = CATALOG.entries[entry]['batch']
        index = len(entries.setdefault(batch, []))
        entries[batch].append(entry)
        started.setdefault(batch, {})[str(index)] = START + int(hours * HOUR)
        reports.setdefault(batch, []).append(trial(entry, index, name, **fields))
    for batch, trials in reports.items():
        (target / batch).mkdir(parents=True)
        (target / batch / 'report.json').write_text(json.dumps(dict(trials=trials)))
    (target / 'ledger.json').write_text(json.dumps(dict(source_commit=commit, report_commit='c' * 40, entries=entries, started=started)))


def table(path):
    with open(path, newline='') as stream:
        return list(csv.DictReader(stream, delimiter='\t'))


class Selection(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.reports = self.root / 'reports'
        patcher = mock.patch.object(selection, 'Ancestry', lambda: (lambda fix, commit: commit == NEW))
        patcher.start()
        self.addCleanup(patcher.stop)

    def select(self, *extra, out='sel'):
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            code = selection.main(['--input', str(self.reports), '--output', str(self.root / out), *extra])
        self.printed = printed.getvalue()
        return code

    def runs(self, out='sel'):
        found = {}
        for line in table(self.root / out / 'selection.tsv'):
            found.setdefault(line['entry'], []).append(line)
        return found

    def test_the_latest_valid_run_by_start_whatever_the_ledgers_are_called(self):
        nocp, crab, ctx, bfs = ('w1.build-cython-ext.%s.r1' % m for m in ('nocp', 'crab', 'contextfs', 'branchfs'))
        ledger(self.reports, 'cs1', 'zz', OLD, [(nocp, 1, {}), (crab, 1, {}), (ctx, 1, {}), (bfs, 1, {})])
        ledger(self.reports, 'cs2', 'aa', OLD, [(nocp, 5, {}), (crab, 5, dict(cleanup_state='not_confirmed')), (ctx, 5, dict(degraded=True)),
                                                (bfs, 5, dict(acceptance='infrastructure_error'))])
        self.assertEqual(self.select('--filter', 'w1.build-cython-ext.*.r1'), 4)
        pick = lambda e: [(r['host'], r['decision'], r['reported']) for r in self.runs()[e]]
        self.assertEqual(pick(nocp), [('cs2', 'selected', 'yes'), ('cs1', 'superseded', 'no')])
        self.assertEqual(pick(crab), [('cs2', 'excluded', 'no'), ('cs1', 'selected', 'yes')])
        self.assertEqual(self.runs()[crab][0]['reason'], 'cleanup not confirmed')
        # A clean earlier run stands; the degraded later one and the infrastructure error are given to figures.py too.
        self.assertEqual(pick(ctx), [('cs2', 'superseded', 'yes'), ('cs1', 'selected', 'yes')])
        self.assertEqual(pick(bfs), [('cs2', 'excluded', 'yes'), ('cs1', 'selected', 'yes')])
        self.assertEqual([r['decision'] for r in self.runs()['w1.build-cython-ext.agentsfs-opt.r1']], ['missing'])
        trials = json.loads((self.root / 'sel/w1-short/report.json').read_text())['trials']
        self.assertEqual(sorted((t['run']['host'], t['run']['entry'].split('.')[2]) for t in trials),
                         [('cs1', 'branchfs'), ('cs1', 'contextfs'), ('cs1', 'crab'), ('cs2', 'branchfs'), ('cs2', 'contextfs'), ('cs2', 'nocp')])
        self.assertEqual((self.root / 'sel/reports.txt').read_text(), 'w1-short/report.json\n')
        group, = [g for g in table(self.root / 'sel/groups.tsv') if g['group'] == 'w1.build-cython-ext.*.r1']
        self.assertEqual((group['entries'], group['selected'], group['missing'], group['hosts'], group['mixed']), ('7', '4', '3', 'cs1 cs2', 'host'))
        self.assertEqual(table(self.root / 'sel/coverage.tsv'), [dict(block='w1-short', entries='7', selected='4', missing='3')])
        inputs = {i['entry']: i['report'] for i in table(self.root / 'sel/inputs.tsv')}
        self.assertEqual(inputs[nocp], 'cs2/aa/w1-short/report.json')

    def test_since_and_exclude_make_runs_stop_counting(self):
        git, rg = 'w4a.git.nocp.r1', 'w4a.ripgrep.nocp.r1'
        ledger(self.reports, 'cs1', 'old', OLD, [(git, 1, {}), (rg, 1, {})])
        ledger(self.reports, 'cs1', 'new', NEW, [(git, 0, {}), (rg, 0, {})])    # started earlier, but its source holds the fix
        exclude = self.root / 'exclude.txt'
        exclude.write_text('cs1 new w4a-build 1  # a polluted run\n')
        self.select('--filter', 'w4a.*.nocp.r1', '--since', 'w4a.git.*=HEAD', '--exclude', str(exclude))
        runs = self.runs()
        self.assertEqual([(r['ledger'], r['decision']) for r in runs[git]], [('old', 'excluded'), ('new', 'selected')])
        self.assertIn('lacks --since', runs[git][0]['reason'])
        self.assertEqual([(r['ledger'], r['decision'], r['reason']) for r in runs[rg]],
                         [('old', 'selected', 'latest valid run'), ('new', 'excluded', 'excluded: a polluted run')])
        self.select('--filter', 'w4a.*.nocp.r1', '--since', '2026-11-09T00:00', out='dated')    # START is 12:00 UTC
        self.assertEqual({r['decision'] for rs in self.runs('dated').values() for r in rs}, {'excluded', 'missing'})

    def test_runs_the_catalog_does_not_hold_or_whose_record_differs(self):
        ledger(self.reports, 'cs1', 'l', NEW, [('w4a.git.nocp.r1', 1, dict(identity='w4:w4a-git-v2')), ('w4a.git.crab.r1', 1, {})])
        meta = self.reports / 'cs1/l/ledger.json'
        value = json.loads(meta.read_text())
        value['entries']['w4a-build'][1] = 'w4a.gone.crab.r1'
        meta.write_text(json.dumps(value))
        self.select('--filter', 'w4a.git.*.r1')
        runs = self.runs()
        self.assertEqual(runs['w4a.git.nocp.r1'][0]['reason'], 'recorded task "w4:w4a-git-v2", entry "w4:w4a-git"')
        self.assertEqual(runs['w4a.gone.crab.r1'][0]['reason'], 'not in the catalog')

    def test_route_policy_runs_go_to_their_own_list(self):
        # Poco's first window is a project of the policy block: its runs share the batch and the list.
        ledger(self.reports, 'cs1', 'l', NEW, [('policy.git.m2.c48.r1', 1, {}), ('policy.git.none.c48.r1', 2, {}), ('policy.poco.m2.c48.r1', 3, {})])
        self.assertEqual(self.select('--filter', 'policy.git.*.c48.r1', '--filter', 'policy.poco.m2.c48.r1'), 4)
        self.assertEqual((self.root / 'sel/reports-policy.txt').read_text().split(), ['policy-m2-c48/report.json', 'policy-none-c48/report.json'])
        self.assertEqual([t['run']['entry'] for t in json.loads((self.root / 'sel/policy-m2-c48/report.json').read_text())['trials']],
                         ['policy.git.m2.c48.r1', 'policy.poco.m2.c48.r1'])
        self.assertEqual((self.root / 'sel/reports.txt').read_text(), '')
        self.assertEqual(sorted(p.name for p in (self.root / 'sel').glob('reports*.txt')), ['reports-policy.txt', 'reports.txt'])

    def test_runs_recorded_under_the_old_names_count_under_the_catalogs_ids(self):
        # Raw data keep what they recorded before: ledger batches (dated cohorts), entry ids e3a.*, d33.*, poco.p1.*.
        # Each run counts under the catalog's entry id ("renamed"); its report keeps the batch it recorded.
        recorded = (('w4-e3a-w4a-20261116-1', 'e3a.git.crab.r1'), ('w4d6-m2-r48-20261111-1', 'd33.git.m2.c48.r1'),
                    ('w4p-m2-r16', 'poco.p1.m2.c16.r1'))
        target = self.reports / 'cs1' / 'old'
        entries, started = {}, {}
        for n, (batch, old) in enumerate(recorded):
            (target / batch).mkdir(parents=True)
            row = dict(trial(experiments.entry_name(old), 0, 'old'), evaluation_campaign_id=batch)
            (target / batch / 'report.json').write_text(json.dumps(dict(trials=[row])))
            entries[batch], started[batch] = [old], {'0': START + n * HOUR}
        (target / 'ledger.json').write_text(json.dumps(dict(source_commit=NEW, report_commit='c' * 40, entries=entries, started=started)))
        self.assertEqual(self.select('--filter', 'rollback.git.crab.r1', '--filter', 'policy.git.m2.c48.r1', '--filter', 'policy.poco.m2.c16.r1'), 0)
        self.assertEqual({e: [(r['decision'], r['batch']) for r in rs] for e, rs in self.runs().items()},
                         {'rollback.git.crab.r1': [('selected', 'w4-e3a-w4a-20261116-1')], 'policy.git.m2.c48.r1': [('selected', 'w4d6-m2-r48-20261111-1')],
                          'policy.poco.m2.c16.r1': [('selected', 'w4p-m2-r16')]})
        self.assertEqual([t['run']['entry'] for t in json.loads((self.root / 'sel/w4p-m2-r16/report.json').read_text())['trials']],
                         ['policy.poco.m2.c16.r1'])
        self.assertEqual(sorted((self.root / 'sel/reports-policy.txt').read_text().split()), ['w4d6-m2-r48-20261111-1/report.json', 'w4p-m2-r16/report.json'])
        self.assertEqual((self.root / 'sel/reports.txt').read_text(), 'w4-e3a-w4a-20261116-1/report.json\n')
        self.assertEqual(table(self.root / 'sel/coverage.tsv'), [dict(block='rollback-build', entries='1', selected='1', missing='0'),
                                                                  dict(block='policy', entries='2', selected='2', missing='0')])

    def test_faults_stop_it(self):
        ledger(self.reports, 'cs1', 'x', NEW, [('w4a.git.nocp.r1', 1, {})])
        meta = self.reports / 'cs1/x/ledger.json'
        meta.write_text(json.dumps(dict(json.loads(meta.read_text()), started={})))
        self.assertEqual(self.select(), 3)
        self.assertIn('cs1/x w4a-build row 0: ledger.json gives no entry or start time for it', self.printed)
        self.assertFalse((self.root / 'sel').exists())
        (self.root / 'exists').mkdir()
        with self.assertRaisesRegex(SystemExit, 'use a new directory'):
            self.select(out='exists')

    def test_since_reads_a_date_or_a_commit(self):
        self.assertEqual(selection.since_rule('w4a.*=2026-11-13'), ('w4a.*', 'date', 1794528000 * 10**9))
        with self.assertRaisesRegex(SystemExit, 'not a date'):
            selection.since_rule('no-such-commit-anywhere')


class RowDirectory(unittest.TestCase):
    def test_the_newest_collection_holding_the_export_of_the_runs_host(self):
        import reporting
        with tempfile.TemporaryDirectory() as root:
            tail = 'led/results/w1-x/3'
            for collection, export in (('cs1', True), ('cs1.2', True), ('cs1.10', False), ('cs2.5', True)):
                (Path(root) / collection / tail).mkdir(parents=True)
                if export:
                    (Path(root) / collection / tail / 'manifest.json').write_text('{}')
            row = dict(output='/home/x/afs/' + tail, run=dict(host='cs1'))
            with mock.patch.object(reporting, 'ARCHIVES', [root]):
                self.assertEqual(reporting.row_directory(row), Path(root) / 'cs1.2' / tail)
                self.assertEqual(reporting.row_directory(dict(row, run=dict(host='cs3'))), Path(row['output']))
            self.assertEqual(reporting.row_directory(row), Path(row['output']))


class Ancestry(unittest.TestCase):
    def test_it_asks_git_and_refuses_an_unknown_commit(self):
        with tempfile.TemporaryDirectory() as root:
            git = lambda *a: subprocess.run(['git', '-C', root] + list(a), capture_output=True, text=True, check=True).stdout.strip()
            git('init', '-q')
            for n in (1, 2):
                git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '--allow-empty', '-m', str(n))
            first, second = git('rev-parse', 'HEAD~1'), git('rev-parse', 'HEAD')
            ancestry = selection.Ancestry(Path(root))
            self.assertTrue(ancestry(first, second))
            self.assertFalse(ancestry(second, first))
            with self.assertRaisesRegex(SystemExit, 'git does not know'):
                ancestry('0' * 40, second)


if __name__ == '__main__':
    unittest.main()
