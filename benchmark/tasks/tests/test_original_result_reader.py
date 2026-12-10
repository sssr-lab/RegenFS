"""Fixed original output shapes; no scorer, SDK, Docker or task execution."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import run_verifier

PYRIGHT = 'frontier-swe:pyright-type-checking-optimization'
NOTEBOOK = 'frontier-swe:notebook-compression'


def notebook(value, reason='Round trip verified'):
    # Original compute_reward.py emit_result, lines 67-84 (ecdb0cd...).
    return dict(status='fail' if value is None else 'ok', scoring_mode='raw_metrics_only',
        metric_family='ratio', metric_direction='lower_is_better', primary_metric='geom_mean_ratio',
        raw_score=value, score=value, reward=value, total_time_ms=17,
        subscores=[dict(subtask='round_trip', score=0 if value is None else 1,
                       stdout='private notebook name', stderr='')], reason=reason)


class OriginalResultReaderTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.logs = Path(temporary.name)

    def write(self, text=None, payload=None):
        if text is not None:
            (self.logs/'reward.txt').write_text(text)
        if payload is not None:
            (self.logs/'reward.json').write_text(json.dumps(payload))

    def read(self, identity=NOTEBOOK, returncode=0, timed_out=False):
        self.assertTrue(callable(getattr(run_verifier, 'read_original_result', None)),
                        'single-shell reader must preserve original continuous/null results')
        return run_verifier.read_original_result(identity, self.logs, returncode, timed_out=timed_out)

    def test_binary_original_zero_and_one(self):
        for value in (0, 1):
            with self.subTest(value=value):
                self.write(str(value))
                result = self.read('terminal-bench:binary')
                self.assertTrue(result['qualified'])
                self.assertEqual(result['reward'], value)
                self.assertEqual(result['task_success'], bool(value))

    def test_pyright_speedup_above_one_preserves_original_payload(self):
        payload = dict(reward=1.75, score=1.75, geo_mean_speedup=1.75,
            hard_fail_reasons=[], reason='Geometric mean speedup: 1.7500x', subscores=[{'score':1.75}])
        self.write('1.75', payload)
        self.assertIsNone(run_verifier.accepted(0, self.logs/'reward.txt')[1])
        result = self.read(PYRIGHT)
        self.assertTrue(result['qualified'])
        self.assertEqual(result['reward'], 1.75)
        self.assertEqual(result['original_rewards'], payload)
        self.assertIsNone(result['task_success'])

    def test_pyright_original_hard_fail_zero_is_not_recalculated(self):
        payload = dict(reward=0, score=0, geo_mean_speedup=1.75,
            hard_fail_reasons=['jest_tests_failed: 3/5'], reason='HARD FAIL', subscores=[])
        self.write('0.0', payload)
        result = self.read(PYRIGHT)
        self.assertTrue(result['qualified'])
        self.assertEqual(result['reward'], 0)
        self.assertEqual(result['original_rewards'], payload)
        self.assertIsNone(result['task_success'])

    def test_notebook_ratios_keep_lower_direction_without_threshold(self):
        for value in (.4, 1, 1.25):
            with self.subTest(value=value):
                payload=notebook(value)
                self.write(str(value), payload)
                result=self.read()
                self.assertTrue(result['qualified'])
                self.assertEqual(result['reward'], value)
                self.assertEqual(result['original_rewards'], payload)
                self.assertEqual(result['original_status'], 'ok')
                self.assertEqual(result['metric_direction'], 'lower_is_better')
                self.assertIsNone(result['task_success'])

    def test_notebook_original_fail_null_is_completed_and_lossless(self):
        for reason in ('Run executable check failed: /app/run is absent', 'Round-trip mismatch'):
            with self.subTest(reason=reason):
                payload=notebook(None, reason)
                self.write('fail', payload)
                self.assertIsNone(run_verifier.accepted(0, self.logs/'reward.txt')[1])
                result=self.read()
                self.assertTrue(result['qualified'])
                self.assertEqual(result['grader_execution'], 'completed')
                self.assertIsNone(result['reward'])
                self.assertIsNone(result['task_success'])
                self.assertEqual(result['original_status'], 'fail')
                self.assertEqual(result['original_rewards'], payload)

    def test_notebook_missing_input_and_fallback_are_distinct(self):
        for reason, expected in [('Hidden input directory not found in holdout_dir','original_inputs_unavailable'),
                                 ('reward_computation_failed','original_computation_failed')]:
            with self.subTest(reason=reason):
                self.write('fail', notebook(None,reason))
                result=self.read()
                self.assertFalse(result['qualified'])
                self.assertEqual(result['infrastructure_reason'], expected)
                self.assertEqual(result['original_status'],'fail')
                self.assertEqual(result['original_rewards']['reason'],reason)

    def test_json_only_reward_and_text_precedence_keep_companion(self):
        payload={'reward':.25,'additional_data':{'private':'body'}}
        self.write(payload=payload)
        result=self.read('frontier-swe:libexpat-to-x86asm')
        self.assertEqual(result['reward'],.25)
        self.assertTrue(result['qualified'])
        self.write('1.75', {'score':.25,'additional_data':{'private':'body'}})
        result=self.read('frontier-swe:git-to-zig')
        self.assertEqual(result['reward'],1.75)
        self.assertEqual(result['original_rewards']['score'],.25)
        self.assertEqual(result['reward_artifact'],'logs/reward.txt')

    def test_missing_malformed_conflict_and_timeout_are_distinct(self):
        self.assertEqual(self.read()['infrastructure_reason'],'original_result_missing')
        self.write('fail')
        self.assertEqual(self.read()['infrastructure_reason'],'original_result_malformed')
        self.write('1.25',notebook(.4))
        result=self.read()
        self.assertEqual(result['infrastructure_reason'],'original_result_conflict')
        self.assertEqual(result['raw_reward'],1.25)
        self.assertEqual(result['original_rewards']['reward'],.4)
        result=self.read(timed_out=True)
        self.assertEqual(result['infrastructure_reason'],'original_verifier_timeout')
        self.assertFalse(result['qualified'])
        self.assertIsNone(result['reward'])
        self.assertEqual(result['raw_reward'],1.25)

    def test_corrupt_json_and_nonfinite_or_boolean_are_malformed(self):
        for text in ('NaN','inf','-inf','true'):
            with self.subTest(text=text):
                self.write(text)
                self.assertEqual(self.read(PYRIGHT)['infrastructure_reason'],'original_result_malformed')
        self.write('1.25')
        (self.logs/'reward.json').write_text('{broken')
        self.assertEqual(self.read()['infrastructure_reason'],'original_result_malformed')
        self.write(payload={'reward':True})
        (self.logs/'reward.txt').unlink()
        self.assertEqual(self.read(PYRIGHT)['infrastructure_reason'],'original_result_malformed')

    def test_indirect_or_oversized_outputs_are_rejected_without_tree_walk(self):
        target=self.logs/'other';target.write_text('1')
        (self.logs/'reward.txt').symlink_to(target)
        self.assertEqual(self.read(PYRIGHT)['infrastructure_reason'],'original_result_malformed')
        (self.logs/'reward.txt').unlink()
        self.write('1'*4097)
        self.assertEqual(self.read(PYRIGHT)['infrastructure_reason'],'original_result_malformed')

    def test_signal_or_nonzero_continuous_exit_cannot_qualify_stale_output(self):
        self.write('1.25',notebook(1.25))
        for code in (-9, 1):
            with self.subTest(code=code):
                result=self.read(returncode=code)
                self.assertFalse(result['qualified'])
                self.assertEqual(result['infrastructure_reason'],'original_verifier_incomplete')
                self.assertEqual(result['raw_reward'],1.25)

    def test_notebook_incomplete_or_contradictory_producer_fields_are_not_completed(self):
        self.write('1.25')
        self.assertFalse(self.read()['qualified'])
        payload=notebook(1.25);payload['status']='fail'
        self.write('1.25',payload)
        self.assertFalse(self.read()['qualified'])
        payload=notebook(1.25);payload['raw_score']=.4
        self.write('1.25',payload)
        self.assertEqual(self.read()['infrastructure_reason'],'original_result_conflict')

    def test_pyright_original_duplicate_score_conflict_is_rejected(self):
        self.write('1.75',dict(reward=1.75,score=1.5,reason='original',subscores=[]))
        result=self.read(PYRIGHT)
        self.assertFalse(result['qualified'])
        self.assertEqual(result['infrastructure_reason'],'original_result_conflict')

    def test_binary_out_of_range_rewards_keep_raw_but_never_qualify(self):
        for value in (-1, 1.75):
            with self.subTest(value=value):
                self.write(str(value))
                result=self.read('terminal-bench:binary')
                self.assertFalse(result['qualified'])
                self.assertIsNone(result['reward'])
                self.assertEqual(result['raw_reward'],value)
                self.assertEqual(result['infrastructure_reason'],'original_result_malformed')

    def test_wrong_notebook_reason_type_is_malformed_without_losing_private_payload(self):
        for reason in (None, 3, ['original'], {'reason':'original'}):
            with self.subTest(reason=reason):
                payload=notebook(1.25,reason)
                self.write('1.25',payload)
                result=self.read()
                self.assertFalse(result['qualified'])
                self.assertEqual(result['infrastructure_reason'],'original_result_malformed')
                self.assertEqual(result['original_rewards'],payload)

    def test_unrepresentable_json_integer_returns_malformed_receipt(self):
        self.write(payload={'reward':10**400})
        result=self.read(PYRIGHT)
        self.assertFalse(result['qualified'])
        self.assertEqual(result['infrastructure_reason'],'original_result_malformed')
        self.assertEqual(result['original_rewards']['reward'],10**400)

    def test_nonfinite_nested_json_stays_in_raw_file_not_structured_fields(self):
        payload=notebook(1.25);payload['subscores'][0]['score']=float('inf')
        self.write('1.25',payload)
        result=self.read()
        self.assertFalse(result['qualified'])
        self.assertEqual(result['infrastructure_reason'],'original_result_malformed')
        self.assertIsNone(result['original_rewards'])
        self.assertNotIn('subscores',result)
        self.assertIn('reward.json',result['artifacts'])
        json.dumps(result,allow_nan=False)


if __name__ == '__main__':
    unittest.main()
