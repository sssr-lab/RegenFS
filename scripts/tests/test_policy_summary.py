"""scripts/policy-summary.py on a synthetic ledger: what it counts, and what it refuses to claim."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'policy-summary.py'
spec = importlib.util.spec_from_file_location('policy_summary', SCRIPT)
summary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(summary)


def decision(*evictions):
    return dict(event='evidence-decision', eligible=['x'], candidates=[], admission_disabled=False, evictions=list(evictions))


def replaced(path, loss=4096):
    return {'path': path, 'reason': 'replaced', 'for': 'new', 'loss': loss, 'value': loss + 1}


def outcomes(*items):
    return dict(event='policy-outcome', outcomes=[dict(operation=o, path=p, result=r) for o, p, r in items])


def boundary(generation):
    return dict(event='boundary-pending', generation=generation)


JOURNAL = [
    outcomes(('pin', 'tmp', 1), ('add', 'a', 1), ('add', 'b', 1), ('add', 'c', 1), ('add', 'd', 1)), boundary(1),
    decision(replaced('a', 100), replaced('b', 200), {'path': 'gone', 'reason': 'dead'}),
    outcomes(('evict', 'a', 1), ('evict', 'b', 7), ('evict', 'gone', 1), ('add', 'e', 1)), boundary(2),
    decision(), boundary(3),
    # a comes back, and goes again; c's EVICT is refused; d is an admitted route that must be pinned.
    decision(replaced('a', 300), replaced('c', 1000)),
    outcomes(('add', 'a', 1)), outcomes(('evict', 'a', 1), ('evict', 'c', 2), ('pin', 'd', 1), ('pin', 'f', 2)), boundary(4),
]


class Journal(unittest.TestCase):
    def columns(self, events, policy='m2'):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'journal'
            path.write_text(''.join(json.dumps(event) + '\n' for event in events))
            return summary.replacement_columns(summary.read_journal(path), policy)

    def test_replacements_per_save_come_from_the_decisions_and_their_generation(self):
        row = self.columns(JOURNAL)
        self.assertEqual((row['replaced'], row['replaced_saves'], row['replaced_max_per_save']), (4, 2, 2))
        self.assertEqual(row['replaced_by_generation'], '2:2 4:2')
        self.assertEqual(row['dead_reclaimed'], 1)  # a dead route is not a replacement

    def test_readmission_repeat_eviction_and_the_kernels_answers(self):
        row = self.columns(JOURNAL)
        self.assertEqual(row['readmitted'], 1)
        self.assertEqual(row['evicted_more_than_once'], 1)
        self.assertTrue(row['top_evicted'].startswith('a*2'))
        self.assertEqual(row['evict_results'], '1:3 2:1 7:1')
        self.assertEqual((row['pin_moves'], row['pins_rejected']), (1, 1))

    def test_a_restore_forgets_the_discarded_branchs_evictions_and_routes(self):
        row = self.columns([outcomes(('add', 'a', 1)), decision(replaced('a')), outcomes(('evict', 'a', 1)), boundary(2),
                            dict(event='restore-begin', generation=1),
                            dict(event='routing-recovery', committed_routes=[dict(path='b', operation='add')]),
                            outcomes(('add', 'a', 1), ('pin', 'b', 1))])
        self.assertEqual((row['restores'], row['readmitted'], row['pin_moves']), (1, 0, 1))

    def test_moved_back_is_what_the_routes_held_for_every_policy(self):
        held = [decision(dict(replaced('a', 900), held=100), dict(replaced('b', 900), held=200)),
                outcomes(('evict', 'a', 1), ('evict', 'b', 2)), boundary(2)]
        for policy in ('m2', 'fifo', 'lru'):
            self.assertEqual(self.columns(held, policy)['moved_back_evict_mb'], 100 / 1e6)  # b was refused

    def test_a_row_without_held_falls_back_only_where_the_loss_is_the_same_figure(self):
        self.assertEqual(self.columns(JOURNAL, 'lru')['moved_back_evict_mb'], 600 / 1e6)
        self.assertEqual(self.columns(JOURNAL, 'fifo')['moved_back_evict_mb'], 600 / 1e6)
        # m2's loss is an estimate: no number at all, rather than the estimate.
        self.assertIsNone(self.columns(JOURNAL, 'm2')['moved_back_evict_mb'])
        self.assertEqual(self.columns([decision(), boundary(1)], 'm2')['moved_back_evict_mb'], 0.0)

    def test_the_names_of_one_object_count_its_bytes_once(self):
        events = [decision(dict(replaced('x'), held=500, group='x'), dict(replaced('y'), held=500, group='x'), dict(replaced('z'), held=7)),
                  outcomes(('evict', 'x', 1), ('evict', 'y', 1), ('evict', 'z', 1)), boundary(5)]
        self.assertEqual(self.columns(events, 'm2')['moved_back_evict_mb'], 507 / 1e6)

    def test_a_pin_of_an_admitted_route_counts_what_it_held_and_what_is_unknown(self):
        admitted = outcomes(*[('add', name, 1) for name in 'abcde'])
        intent = dict(event='policy-intent', delta=[], pin_moves=[
            dict(path='a', scope='file', held=1000), dict(path='b', scope='file', held=30, group='1:2'),
            dict(path='c', scope='file', held=30, group='1:2'), dict(path='d', scope='subtree', held=None, unknown='subtree'),
            dict(path='e', scope='file', held=9)])
        row = self.columns([admitted, boundary(1), decision(), intent, outcomes(('pin', 'a', 1), ('pin', 'b', 1), ('pin', 'c', 1), ('pin', 'd', 1), ('pin', 'e', 2)), boundary(2)])
        self.assertEqual((row['pin_moves'], row['pin_moves_unknown'], row['pins_rejected']), (4, 1, 1))
        self.assertEqual(row['moved_back_pin_mb'], 1030 / 1e6)

    def test_a_row_without_pin_bytes_leaves_them_empty_and_one_without_pins_says_zero(self):
        row = self.columns([outcomes(('add', 'a', 1)), outcomes(('pin', 'a', 1))])
        self.assertEqual((row['pin_moves'], row['pin_moves_unknown'], row['moved_back_pin_mb']), (1, 1, None))
        row = self.columns([outcomes(('add', 'a', 1))])
        self.assertEqual((row['pin_moves'], row['moved_back_pin_mb']), (0, 0.0))


def tool(key, start, wait_ms):
    ms = lambda v: dict(status='ok', value_ns=int(v * 1e6))  # noqa: E731
    return dict(key=key, tool='bash', identity=dict(recoveryEpoch=0), source_boundaries=dict(start=[dict(monotonic_ns=start)]),
                durations=dict(visible=ms(wait_ms)), call_blocking=dict(total=ms(wait_ms), after_tool=ms(0), request_hold=ms(0), framework_deductible=dict(ms(5), kind='harness_cgroup')))


def trial(index, tools, route_policy=None):
    growth = dict(total_retained_bytes=dict(status='ok', value=5000000))
    storage = dict(per_run_growth=growth, checkpoint_growth=dict(series=[]))
    data = dict(storage=storage, trial_resources=dict(execution_totals=dict(working_disk=dict(write_bytes=dict(status='ok', value=2000000)))),
                tool_metrics=dict(tools=tools, saves=[dict(duration=dict(status='ok', value_ns=10**9)), dict(duration=dict(status='ok', value_ns=3 * 10**9))]))
    return dict(index=index, identity='w4:w4a-git', route_policy=route_policy, data=data)


class Ledger(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)

    def row(self, index, *, system='agentsfs', policy='lru', limit=4, routes=(3, 4), events=JOURNAL, cohort='c'):
        directory = self.work / 'results' / cohort / str(index)
        (directory / 'native/controller/generations').mkdir(parents=True)
        (directory / 'manifest.json').write_text(json.dumps(dict(
            system=system, arm='opt', acceptance='script_completed', evaluation=dict(repeat=2),
            task=dict(identity=dict(task_id='w4a-git')), official_score=dict(status='passed'))))
        actual = dict(required_persistent_paths=['tmp'], **(dict(agentfs_replacement_policy=policy, agentfs_route_limit=limit) if policy else {}))
        (directory / 'storage-metrics.json').write_text(json.dumps(dict(
            identity=dict(actual_configuration=actual), per_run_growth=dict(total_retained_bytes=dict(value=5000000)))))
        (directory / 'native/metrics.json').write_text(json.dumps(dict(
            policy_apply_ns=[10**9, None, 2 * 10**9], latest_controller_telemetry=dict(controller_analysis_ns_total=5 * 10**8))))
        (directory / 'native/controller/controller.journal').write_text(''.join(json.dumps(event) + '\n' for event in events))
        for generation, count in enumerate(routes, 1):
            table = [dict(path='tmp', operation='pin')] + [dict(path='r%d' % n, operation='add') for n in range(count - 1)]
            (directory / 'native/controller/generations' / ('%d.json' % generation)).write_text(json.dumps(dict(committed_routes=table)))

    def report(self, *trials, cohort='c'):
        path = self.work / 'report' / cohort / 'report.json'
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(dict(trials=list(trials))))

    def test_a_row_keys_on_what_the_controller_ran_and_says_whether_the_table_filled(self):
        self.row(0)
        self.row(1, policy='fifo', limit=8, cohort='d')
        self.row(2, system='nocp')
        first, second = sorted(summary.collect(self.work), key=lambda r: r['policy'], reverse=True)
        self.assertEqual((first['policy'], first['route_limit'], first['project'], first['arm'], first['repeat']), ('lru', 4, 'git', 'opt', 2))
        self.assertEqual((first['capacity'], first['routes_full_generation'], first['routes_over_limit']), ('full at generation 2', 2, 0))
        self.assertEqual((second['capacity'], second['routes_full_generation']), (summary.NO_PRESSURE, None))
        self.assertEqual((first['policy_apply_s'], first['controller_analysis_s']), (3.0, 0.5))

    def test_a_required_pin_missing_from_a_generation_is_reported_and_routes_over_the_limit_are_counted(self):
        self.row(0, routes=(3, 6))
        directory = self.work / 'results/c/0/native/controller/generations'
        self.assertEqual(summary.collect(self.work)[0]['routes_over_limit'], 2)
        self.assertIs(summary.collect(self.work)[0]['required_pin_kept'], True)
        (directory / '3.json').write_text(json.dumps(dict(committed_routes=[dict(path='r0', operation='add')])))
        self.assertIs(summary.collect(self.work)[0]['required_pin_kept'], False)

    def test_a_row_without_the_configuration_is_marked_and_one_that_differs_from_the_plan_is_flagged(self):
        self.row(0, policy=None)
        self.row(1, policy='none', limit=128)
        self.report(trial(0, []), trial(1, [], dict(policy='lru', route_limit=64)))
        old, wrong = sorted(summary.collect(self.work), key=lambda r: r['row'])
        self.assertEqual((old['policy'], old['route_limit'], old['configuration']), ('m2', 128, 'not recorded: what shipped'))
        self.assertTrue(wrong['configuration'].startswith('MISMATCH'))

    def test_the_costs_do_not_depend_on_the_order_of_tool_metrics_tools(self):
        tools = [tool('b', 3, 30), tool('c', 1, 10), tool('a', 2, 20), tool('d', 4, 40), tool('e', 5, 1000)]
        self.row(0)
        self.row(1)
        self.report(trial(0, tools), trial(1, tools[::-1]))
        one, other = summary.collect(self.work)
        names = ('wait_p50_ms', 'wait_p95_ms', 'tool_seconds', 'background_median_ms', 'background_max_ms', 'background_total_s', 'written_mb', 'extra_mb')
        self.assertEqual([one[n] for n in names], [other[n] for n in names])
        self.assertEqual((one['wait_p50_ms'], one['tool_seconds'], one['background_total_s'], one['written_mb']), (25.0, 1.075, 4.0, 2.0))
        self.assertAlmostEqual(one['wait_p95_ms'], 803.0)

    def test_a_row_without_a_report_keeps_its_replacements_and_leaves_its_costs_empty(self):
        self.row(0)
        row = summary.collect(self.work)[0]
        self.assertEqual(row['replaced'], 4)
        self.assertNotIn('wait_p50_ms', row)
        self.assertEqual(summary.table([row], ('replaced', 'wait_p50_ms')).splitlines()[-1], '| 4 |  |')


class Selected(unittest.TestCase):
    """--selected: a final selection's reports, where an L4 rerun row stands for a route-policy (then D33) row."""
    setUp, row = Ledger.setUp, Ledger.row

    def selected(self, cohort, index, **extra):
        self.row(index, cohort=cohort)
        return dict(trial(index, []), evaluation_campaign_id=cohort, system='agentsfs', arm='opt', repeat=1, attempted=True,
                    output=str(self.work / 'results' / cohort / str(index)), **extra)

    def write(self, *trials):
        path = self.work / 'selected.json'
        path.write_text(json.dumps(dict(trials=list(trials))))
        return path

    def test_only_the_policy_runs_standing_in_the_selection_count(self):
        # The catalog's policy batches (policy-), as the published runs recorded them too (d33's w4d6- and poco's w4p-); neither
        # the W4a timing batches nor the Poco pilot (w4pp-).
        path = self.write(self.selected('w4d6-lru-r32', 0), self.selected('w4d6-lru-r128', 0), self.selected('w4-timing', 0),
                          self.selected('w4p-lru-r16', 0), self.selected('w4pp-lru-r128', 0), self.selected('w4-timing-poco', 0),
                          self.selected('policy-lru-c64', 0), self.selected('w4a-build', 0))
        rows = summary.collect_selected([path])
        self.assertEqual(sorted((r['cohort'], r['row']) for r in rows),
                         [('policy-lru-c64', 0), ('w4d6-lru-r128', 0), ('w4d6-lru-r32', 0), ('w4p-lru-r16', 0)])
        self.assertEqual({r['policy'] for r in rows}, {'lru'})   # from the run's own configuration, not from its batch's name

    def test_a_standing_run_without_its_row_directory_is_an_error(self):
        lost = dict(trial(0, []), evaluation_campaign_id='w4d6-lru-r128', system='agentsfs', arm='opt', repeat=1,
                    attempted=True, output=str(self.work / 'nowhere' / '0'))
        with self.assertRaisesRegex(SystemExit, '1 selected route-policy runs have no row directory'):
            summary.collect_selected([self.write(lost)])


if __name__ == '__main__':
    unittest.main()
