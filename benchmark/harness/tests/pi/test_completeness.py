"""completeness.py (benchmark/run.sh check) on small selections of real catalog entries: what passes, and each fault that fails it."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
import completeness  # noqa: E402
import experiments  # noqa: E402

CATALOG = experiments.Catalog()
STEPS = (1, 5, 5, 5)    # a size-sweep task's four steps: the first sets up, the other three write at its level
HEADER = 'entry\tdecision\treason\treported\thost\tledger\tbatch\trow\tstarted\tsource_commit\n'


def run(entry, row=0, host='h1', ledger='l1', waits=(), **extra):
    """A selected run of an entry as select writes it into its batch's report: the entry's own task, method, repeat and policy."""
    e = CATALOG.entries[entry]
    tools = [dict(tool='write', identity=dict(recoveryEpoch=0), source_boundaries=dict(start=[dict(monotonic_ns=i)]),
                  call_blocking=dict(total=dict(value_ns=w, status='ok'))) for i, w in enumerate(waits)]
    trial = dict(evaluation_campaign_id=e['batch'], index=row, identity=e['task'], system=e['system'], arm=e['arm'], repeat=e['repeat'],
                 route_policy=dict(policy=e['policy'], route_limit=e['capacity']) if e['policy'] else None, attempted=True,
                 acceptance='script_completed', cleanup_state='confirmed', output='/w/%s/results/%s/%d' % (ledger, e['batch'], row),
                 data=dict(tool_metrics=dict(tools=tools)), run=dict(entry=entry, host=host, ledger=ledger, started='2026-11-16T00:00:00+00:00'))
    trial.update(extra)
    return trial


class Completeness(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def check(self, scope, trials, lists=None):
        """(faults, printed) of a selection whose scope is the given entries and whose reports hold the given runs."""
        selection = self.root / ('sel%d' % len(list(self.root.iterdir())))
        selection.mkdir()
        by_batch = {}
        for trial in trials:
            by_batch.setdefault(trial['evaluation_campaign_id'], []).append(trial)
        for batch, rows in by_batch.items():
            (selection / batch).mkdir(parents=True)
            (selection / batch / 'report.json').write_text(json.dumps(dict(trials=rows)))
        (selection / 'reports.txt').write_text(lists if lists is not None else ''.join('%s/report.json\n' % b for b in sorted(by_batch)))
        (selection / 'selection.tsv').write_text(HEADER + ''.join('%s\tselected\tlatest valid run\tyes\t\t\t\t\t\t\n' % e for e in scope))
        printed = []
        return completeness.check(selection, out=printed.append), printed

    def test_a_complete_selection_passes_with_its_counts(self):
        scope = CATALOG.select(['w4a.git.*.r1'])
        faults, printed = self.check(scope, [run(e, row=i) for i, e in enumerate(scope)])
        self.assertEqual(faults, [])
        self.assertIn('entries: 9 once, 0 missing (0 only an infrastructure error), 0 counted more than once', printed)
        self.assertEqual(printed[-1], 'OK 9 entries counted once; Fig 3(a)(b) complete')

    def test_a_missing_entry_fails_and_one_lost_to_an_infrastructure_error_is_named(self):
        scope = CATALOG.select(['w4a.git.*.r1'])
        trials = [run(e, row=i) for i, e in enumerate(scope[:-2])] + [run(scope[-2], row=7, acceptance='infrastructure_error')]
        faults, printed = self.check(scope, trials)
        self.assertEqual(faults, ['2 entries have no counted run: %s %s' % (scope[-2], scope[-1])])
        self.assertIn('entries: 7 once, 2 missing (1 only an infrastructure error), 0 counted more than once', printed)

    def test_an_entry_counted_twice_fails_whether_two_runs_or_one_listed_twice(self):
        entry = 'w4a.git.nocp.r1'
        faults, _ = self.check([entry], [run(entry, row=0), run(entry, row=1, ledger='l2')])
        self.assertEqual(len(faults), 1)
        self.assertRegex(faults[0], '^w4a.git.nocp.r1 counted 2 times \\(separate runs\\)')
        faults, _ = self.check([entry], [run(entry)], lists='w4a-build/report.json\nw4a-build/report.json\n')
        self.assertIn('listed 2 times: w4a-build/report.json', faults)
        self.assertIn('w4a.git.nocp.r1 counted 2 times (the same run): /w/l1/results/w4a-build/0 /w/l1/results/w4a-build/0', faults)

    def test_a_counted_run_that_is_not_its_entrys_fails(self):
        entry = 'policy.git.m2.c48.r1'
        for wrong in (dict(repeat=2), dict(arm='base'), dict(identity='w4:w4a-fmt'), dict(route_policy=dict(policy='m2', route_limit=32))):
            with self.subTest(wrong=wrong):
                faults, _ = self.check([entry], [run(entry, **wrong)])
                self.assertEqual(faults, ['1 counted runs differ from their entry in task, method, repeat or route policy: ' + entry])
        faults, _ = self.check([entry], [dict(run(entry), run=None)])
        self.assertIn('1 counted runs carry no run record (not from select): /w/l1/results/policy-m2-c48/0', faults)
        faults, _ = self.check(['w4a.git.nocp.r1'], [run('w4a.git.nocp.r1'), run('w4a.git.crab.r1', row=1)])
        self.assertEqual(faults, ['1 counted runs of entries outside the scope or the catalog: w4a.git.crab.r1'])
        # A run recorded before keeps its batch and task identity (w4:w4b2-fio); it is its entry under the catalog's names.
        faults, _ = self.check(['w4b.fio.crab.r1'], [run('w4b.fio.crab.r1', identity='w4:w4b2-fio', evaluation_campaign_id='w4-timing-b2-20261113-1')])
        self.assertEqual(faults, [])

    def test_a_run_whose_cleanup_was_not_confirmed_fails(self):
        faults, _ = self.check(['w4a.git.nocp.r1'], [run('w4a.git.nocp.r1', cleanup_state='unknown')])
        self.assertEqual(faults, ['1 counted runs whose cleanup was not confirmed: /w/l1/results/w4a-build/0'])

    def test_fig3_cells_need_their_three_runs_less_those_lost_to_an_infrastructure_error(self):
        scope = CATALOG.select(['w4s.size-00.branchfs.*'])
        self.assertEqual(len(scope), 3)
        faults, printed = self.check(scope, [run(e, row=i, waits=STEPS) for i, e in enumerate(scope)])
        self.assertEqual((faults, printed[-2]), ([], 'Fig 3(a)(b): 1 cells, n: {3: 1}'))
        # A run without a measured wait: the cell has 2 of its 3.
        faults, _ = self.check(scope, [run(e, row=i, waits=STEPS if i else (1,)) for i, e in enumerate(scope)])
        self.assertIn('Fig 3 bytes 4096 BranchFS: n=2 under 3 (0 lost to an infrastructure error, 0 met a degraded upstream): ' + ' '.join(scope), faults)
        # One lost to an infrastructure error: the entry is missing (check 1), and the cell's 2 are all it can have.
        trials = [run(e, row=i, waits=STEPS) for i, e in enumerate(scope[:2])] + [run(scope[2], row=2, waits=STEPS, acceptance='infrastructure_error')]
        faults, _ = self.check(scope, trials)
        self.assertEqual(faults, ['1 entries have no counted run: ' + scope[2]])
        # A degraded run with no other run may count or not.
        degraded = dict(run(scope[0], row=0), data=dict(tool_metrics=dict(tools=[]), upstream_degraded=dict(flagged=True)))
        faults, _ = self.check(scope, [degraded] + [run(e, row=i, waits=STEPS) for i, e in enumerate(scope) if i])
        self.assertEqual(faults, [])
        # Runs recorded in a formal round's cohort of before (w4-scale-size-<date>-<k>) are the w4s-bytes curve's.
        faults, printed = self.check(scope, [run(e, row=i, waits=STEPS, evaluation_campaign_id='w4-scale-size-20261104-1') for i, e in enumerate(scope)])
        self.assertEqual((faults, printed[-2]), ([], 'Fig 3(a)(b): 1 cells, n: {3: 1}'))

    def test_the_entry_exits_5_on_a_fault(self):
        faults, _ = self.check(['w4a.git.nocp.r1'], [])
        selection = sorted(self.root.iterdir())[-1]
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(completeness.main(['--input', str(selection)]), 5)
        self.assertIn('FAIL 1 problems', printed.getvalue())


if __name__ == '__main__':
    unittest.main()
