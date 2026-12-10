"""Framework deductions are per observation, before statistics, and preserve source evidence."""
import copy
import sys
import unittest
from unittest import mock
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import figures
import figure_adjustments as adjustment


def metric(ns, **extra):
    return dict(value_ns=ns, status='ok', **extra)


def trial(waits=(100, 200, 1000), overheads=(10, 190, 20)):
    tools = [dict(tool='bash', identity=dict(recoveryEpoch=0),
                  source_boundaries=dict(start=[dict(monotonic_ns=i + 1)]),
                  durations=dict(command=metric(50), visible=metric(w + 50)),
                  call_blocking=dict(total=metric(w), in_tool=metric(w), after_tool=metric(0),
                                     request_hold=metric(0), framework_deductible=metric(d, kind='harness_cgroup')))
             for i, (w, d) in enumerate(zip(waits, overheads))]
    return dict(index=0, evaluation_campaign_id='w1-control-20261026-1', identity='swe:a',
                system='agentsfs', arm='opt', execution_state='completed', attempted=True, repeat=1,
                data=dict(tool_metrics=dict(tools=tools), whole_trial_timing=dict(begin_monotonic_ns=0, end_monotonic_ns=2000)))


class Adjustments(unittest.TestCase):
    def test_per_call_median_and_cumulative_time_do_not_subtract_group_medians(self):
        source = trial()
        before = copy.deepcopy(source)
        adjusted, coverage = adjustment.adjust_row(source)
        self.assertEqual(source, before)
        self.assertEqual([figures.wait(t) for t in figures.tools(adjusted)], [90, 10, 980])
        self.assertEqual(figures.fig1([adjusted])[0]['median_wait_ms'], 90 / 1e6)
        self.assertEqual(sum(figures.tool_time(t) for t in figures.tools(adjusted)), 1230)
        self.assertEqual(figures.duration_seconds(adjusted), 1780 / 1e9)
        self.assertEqual(coverage['deducted_ns'], 220)

    def test_missing_boundary_is_unknown_but_explicit_not_applicable_is_zero(self):
        source = trial()
        metrics = source['data']['tool_metrics']['tools']
        metrics[0]['call_blocking']['framework_deductible'] = dict(status='unavailable', kind='harness_cgroup', reason='missing')
        metrics[1]['call_blocking']['framework_deductible'] = dict(status='unavailable', kind='not_applicable')
        adjusted, coverage = adjustment.adjust_row(source)
        times = figures.tools(adjusted)
        self.assertIsNone(figures.wait(times[0]))
        self.assertEqual(figures.wait(times[1]), 200)
        self.assertIsNone(figures.duration_seconds(adjusted))
        self.assertEqual(coverage['missing_calls'], 1)
        self.assertEqual(coverage['not_applicable_calls'], 1)

    def test_restore_framework_is_deducted_once_and_native_time_is_preserved(self):
        source = trial((100,), (10,))
        source['data']['recovery'] = dict(restores=[dict(
            restore_ns=1000, native_restore_ns=700, resumption_ns=300,
            resumption_path='in_process', container_drain_ns=50)])
        source['system'] = 'branchfs'
        with mock.patch.object(figures, 'net_restore', return_value=(100, 900, 'ok', 'measured', None)):
            adjusted, coverage = adjustment.adjust_row(source)
        restore = adjusted['data']['recovery']['restores'][0]
        self.assertEqual((restore['restore_ns'], restore['native_restore_ns'], restore['resumption_ns']), (900, 700, 200))
        self.assertEqual(figures.net_restore('branchfs', restore)[1], 900)
        self.assertEqual(figures.duration_seconds(adjusted), 1890 / 1e9)

    def test_projection_keeps_scores_storage_and_measured_native_operations(self):
        source = trial()
        source['task_success'] = True
        source['data']['storage'] = {'per_run_growth': {'total_retained_bytes': {'value': 4096, 'status': 'ok'}}}
        source['data']['native_total_ledger'] = {'tools': 3}
        before = copy.deepcopy(source)
        result = figures.tables([source], [], framework_adjusted=True)
        point = result['fig1'][0]
        self.assertEqual(point['median_wait_ms'], 90 / 1e6)
        self.assertEqual(point['raw_median_wait_ms'], 200 / 1e6)
        self.assertEqual(point['median_space_per_call_mb'], point['raw_median_space_per_call_mb'])
        self.assertEqual(source, before)
        self.assertEqual(result['wait_breakdown'], figures.wait_breakdown([source]))
        self.assertEqual(len(result['framework_coverage']), 1)

    def test_missing_restore_split_keeps_native_time_and_marks_adjusted_total_missing(self):
        source = trial()
        source['data']['recovery'] = {'restores': [{'restore_ns': 1000, 'native_restore_ns': 700, 'resumption_ns': 300}]}
        with mock.patch.object(figures, 'net_restore', return_value=(None, None, 'missing', None, 'missing timeline')):
            adjusted, coverage = adjustment.adjust_row(source)
        self.assertEqual(adjusted['data']['recovery']['restores'][0]['native_restore_ns'], 700)
        self.assertIsNone(adjusted['data']['recovery']['restores'][0]['restore_ns'])
        self.assertIsNone(figures.duration_seconds(adjusted))
        self.assertEqual(coverage['restore_missing'], 1)

    def test_multiple_execution_phases_subtract_the_row_total_only_once(self):
        source = trial((100, 100), (10, 20))
        source['data']['tool_metrics']['timing'] = {'phases': [
            {'phase': 'execution', 'duration': metric(500)}, {'phase': 'execution', 'duration': metric(900)}]}
        adjusted, _ = adjustment.adjust_row(source)
        self.assertEqual(figures.execution_seconds(adjusted), 1370 / 1e9)
        self.assertEqual(figures.execution_seconds(source), 1400 / 1e9)

    def test_negative_adjusted_value_is_preserved(self):
        source = trial((5,), (8,))
        adjusted, coverage = adjustment.adjust_row(source)
        self.assertEqual(figures.wait(figures.tools(adjusted)[0]), -3)
        self.assertEqual(coverage['negative_calls'], 1)


if __name__ == '__main__':
    unittest.main()
