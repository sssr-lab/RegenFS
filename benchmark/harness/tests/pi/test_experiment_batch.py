"""Durable sequential experiment behavior without native resources or models."""
import contextlib
import copy
import csv
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import cli


class ExperimentBatchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.plan = self.root / 'plan.json'
        self.plan.write_text('{"trials":[]}')
        self.state = self.root / 'state.json'
        self.trials = [(dict(identity='task'+str(i), system='nocp', evaluation={}),
                        self.root / ('row'+str(i)), {}) for i in range(3)]
        self.identity = dict(source_sha256='a'*64, runtime_artifact_id='runtime',
                             runtime_manifest_sha256='b'*64, kernel='fixture')

    def run_batch(self, run, **kwargs):
        import batch
        return batch.run_batch(self.plan, self.state, self.trials, self.identity, run, **kwargs)

    def result(self, index, *, acceptance='verified', reward=1, cleanup='confirmed'):
        import batch
        spec, output, _ = self.trials[index]
        output.mkdir(exist_ok=True)
        value = dict(system='nocp', acceptance=acceptance,
                     evaluation={}, official_score=dict(status='completed', qualified=True,
                     grader_execution='completed', reward=reward, task_success=None))
        (output/'manifest.json').write_text(json.dumps(value))
        batch.write_closure(spec, output, dict(state=cleanup, scope='fixture owned resources'), value)
        return value

    def test_selected_rows_run_alone_and_the_rest_stay_planned_until_a_later_call(self):
        seen = []
        def run(spec, output, limits):
            index = int(spec['identity'][-1]); seen.append(index)
            return self.result(index)
        with self.assertRaises(ValueError): self.run_batch(run, rows={3})
        value = self.run_batch(run, rows={0, 2})
        self.assertEqual((seen, value['state']), ([0, 2], 'partial'))
        self.assertEqual([row['execution_state'] for row in value['rows']], ['completed', 'planned', 'completed'])
        value = self.run_batch(run)
        self.assertEqual((seen, value['state']), ([0, 2, 1], 'completed'))

    def test_two_jobs_run_rows_side_by_side_and_a_pause_starts_no_further_row(self):
        import batch
        import threading
        import time
        self.trials = [(dict(identity='task'+str(i), system='nocp', evaluation={}), self.root / ('jobs'+str(i)), {})
                       for i in range(4)]
        both, seen, admitted = threading.Barrier(2, timeout=10), [], []
        def run(spec, output, limits):
            index = int(spec['identity'][-1]); seen.append(index)
            both.wait()  # passes only while rows 0 and 1 run at once
            if index == 1:
                batch.write_closure(spec, output, dict(state='unknown', scope='fixture'))
                raise RuntimeError('cleanup unknown')
            deadline = time.monotonic() + 10  # row 0 ends after row 1 has paused the batch
            while json.loads(self.state.read_text())['state'] != 'paused' and time.monotonic() < deadline:
                time.sleep(0.01)
            return self.result(index)
        value = self.run_batch(run, jobs=2, admit=lambda index, running: admitted.append((index, sorted(running()))))
        self.assertEqual((sorted(seen), value['state'], value['paused_row']), ([0, 1], 'paused', 1))
        self.assertEqual(admitted, [(0, []), (1, [0])])
        self.assertEqual([row['execution_state'] for row in value['rows']], ['completed', 'exception', 'planned', 'planned'])
        self.assertEqual([value['rows'][index]['concurrent_rows'] for index in (0, 1)], [0, 1])

    def test_second_exception_is_durable_before_third_and_completed_rows_skip(self):
        import batch
        seen = []
        def run(spec, output, limits):
            index = int(spec['identity'][-1]); seen.append(index)
            saved = json.loads(self.state.read_text())
            self.assertEqual(len(saved['rows']), 3)
            self.assertEqual(saved['rows'][index]['execution_state'], 'attempted')
            if index == 1:
                batch.write_closure(spec, output, dict(state='confirmed', scope='fixture closed'))
                raise RuntimeError('ordinary row error')
            if index == 2:
                self.assertEqual(saved['rows'][0]['score']['reward'], 1)
                self.assertEqual(saved['rows'][1]['execution_state'], 'exception')
            return self.result(index, acceptance='budget_exhausted' if index == 0 else 'verified',
                               reward=1 if index == 0 else 0)
        value = self.run_batch(run)
        self.assertEqual(value['state'], 'completed')
        self.assertEqual(seen, [0, 1, 2])
        self.assertEqual(value['rows'][0]['execution_exit_code'], 1)
        self.assertEqual(value['rows'][0]['outcome_kind'], 'budget_exhausted')
        self.assertEqual(value['rows'][1]['outcome_kind'], 'row_exception')
        self.assertEqual(value['rows'][0]['score']['reward'], 1)
        before = (self.trials[0][1]/'manifest.json').read_bytes()
        self.run_batch(lambda *args: self.fail('completed row restarted'))
        self.assertEqual((self.trials[0][1]/'manifest.json').read_bytes(), before)

    def test_cleanup_failed_unknown_or_missing_stops_next_row(self):
        for state in ('failed', 'unknown', None):
            with self.subTest(state=state):
                self.state = self.root / ('state-'+str(state)+'.json')
                self.trials = [(dict(identity='task'+str(i), system='nocp', evaluation={}),
                                self.root / (str(state)+'-row'+str(i)), {}) for i in range(3)]
                seen = []
                def run(spec, output, limits):
                    index = int(spec['identity'][-1]); seen.append(index)
                    if index == 1:
                        if state:
                            import batch
                            batch.write_closure(spec, output, dict(state=state, scope='fixture'))
                        raise RuntimeError('failed row')
                    return self.result(index)
                value = self.run_batch(run)
                self.assertEqual(value['state'], 'paused')
                self.assertEqual(seen, [0, 1])
                self.assertEqual(value['rows'][2]['execution_state'], 'planned')
                self.run_batch(lambda *args: self.fail('uncertain row retried'))

    def test_interrupt_leaves_attempted_and_never_retries_without_bound_terminal(self):
        def interrupt(*args):
            raise KeyboardInterrupt
        value = self.run_batch(interrupt)
        self.assertEqual(value['state'], 'paused')
        self.assertEqual(value['rows'][0]['execution_state'], 'interrupted')
        self.run_batch(lambda *args: self.fail('interrupted row restarted'))

    def test_unsupported_and_native_failure_remain_distinct_from_infrastructure(self):
        import batch
        def run(spec, output, limits):
            index = int(spec['identity'][-1])
            if index == 0:
                batch.write_closure(spec, output, dict(state='confirmed', scope='not allocated'))
                raise NotImplementedError('native capability unavailable')
            return self.result(index, acceptance='native_failure' if index == 1 else 'verified', reward=0)
        value = self.run_batch(run)
        self.assertEqual([row['outcome_kind'] for row in value['rows']], ['unsupported', 'native_failure', 'success'])
        # A W4 script row has no verifier; a completed script is its success.
        self.assertEqual(batch.outcome_kind('script_completed', None), 'success')

    def test_resume_reconciles_result_written_before_ledger_update(self):
        import batch
        with batch.Batch(self.plan, self.state, self.trials, self.identity) as ledger:
            ledger.begin(0)
            self.result(0, reward=1.75)
        seen = []
        def run(spec, output, limits):
            index = int(spec['identity'][-1]); seen.append(index)
            return self.result(index)
        value = self.run_batch(run)
        self.assertEqual(seen, [1, 2])
        self.assertEqual(value['rows'][0]['score']['reward'], 1.75)

    def test_outer_exception_preserves_completed_score_and_cancellation_stops_batch(self):
        def outer_error(spec, output, limits):
            self.result(0, acceptance='budget_exhausted', reward=1)
            raise RuntimeError('outer owner failed after original scorer')
        value = self.run_batch(outer_error)
        self.assertEqual(value['rows'][0]['score']['reward'], 1)
        self.assertEqual(value['rows'][0]['execution_state'], 'exception')
        # A returned cancellation is how the inner controller reports Ctrl-C.
        self.state = self.root/'cancel-state.json'
        self.trials = [(dict(identity='task'+str(i), system='nocp'), self.root/('cancel'+str(i)), {}) for i in range(3)]
        value = self.run_batch(lambda *args: self.result(0, acceptance='cancelled', reward=None))
        self.assertEqual(value['state'], 'paused')
        self.assertEqual(value['rows'][1]['execution_state'], 'planned')

    def test_paused_interruption_reconciles_only_a_published_bound_terminal(self):
        self.run_batch(lambda *args: (_ for _ in ()).throw(KeyboardInterrupt()))
        self.result(0)
        seen = []
        def run(spec, output, limits):
            index = int(spec['identity'][-1]); seen.append(index)
            return self.result(index)
        value = self.run_batch(run)
        self.assertEqual(value['state'], 'completed')
        self.assertEqual(seen, [1, 2])

    def test_plan_source_output_drift_is_rejected_before_execution(self):
        self.run_batch(lambda spec, output, limits: self.result(int(spec['identity'][-1])))
        for change in ('plan', 'source', 'output', 'spec'):
            with self.subTest(change=change):
                original_trials = copy.deepcopy(self.trials)
                original_identity = dict(self.identity)
                original_plan = self.plan.read_text()
                if change == 'plan': self.plan.write_text('{"trials":[1]}')
                if change == 'source': self.identity['source_sha256'] = 'c'*64
                if change == 'output': self.trials[1] = (self.trials[1][0], self.root/'different', {})
                if change == 'spec': self.trials[1][0]['identity'] = 'changed'
                with self.assertRaisesRegex(ValueError, 'identity'):
                    self.run_batch(lambda *args: self.fail('drift ran'))
                self.trials, self.identity = original_trials, original_identity
                self.plan.write_text(original_plan)

    def test_second_controller_cannot_enter_while_lock_held(self):
        import batch
        with batch.Batch(self.plan, self.state, self.trials, self.identity):
            with self.assertRaisesRegex(RuntimeError, 'owner'):
                self.run_batch(lambda *args: self.fail('second owner ran'))

    def test_report_retains_manifest_free_rows_and_score_independent_from_exit(self):
        def run(spec, output, limits):
            return self.result(0, acceptance='budget_exhausted', reward=1.75, cleanup='unknown')
        self.run_batch(run)
        destination = self.root/'report'
        report = cli.report(self.state, destination)
        self.assertEqual(report['trial_count'], 3)
        self.assertEqual(report['trials'][0]['score_reward'], 1.75)
        self.assertEqual(report['trials'][0]['execution_exit_code'], 1)
        self.assertIsNone(report['trials'][1]['score_reward'])
        self.assertEqual(report['trials'][1]['execution_state'], 'planned')
        self.assertEqual([group['planned'] for group in report['groups']], [3])
        with (destination/'trials.csv').open() as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]['score_reward'], '1.75')
        self.assertTrue((destination/'metrics.csv').is_file())
        # An ill-typed retained resource artifact must not hide the denominator or score.
        (self.trials[0][1]/'trial-resources.json').write_text('[]')
        report = cli.report(self.state)
        self.assertEqual(report['trial_count'], 3)
        self.assertIsNotNone(report['trials'][0]['report_error'])
        self.assertEqual(report['trials'][0]['score_reward'], 1.75)

    def test_group_success_rate_uses_only_scored_boolean_outcomes(self):
        import batch
        cases=[('unknown',[(True,None,.375)]*3,0,3,None),
               ('completed_null',[(True,None,None)]*3,0,3,None),
               ('mixed',[(True,True,1),(True,False,0),(True,None,.375)],2,1,.5),
               ('unqualified',[(True,True,1),(False,True,None),(True,None,.375)],1,1,1.0)]
        for name, outcomes, known, unknown, rate in cases:
            with self.subTest(case=name):
                self.state=self.root/(name+'-ledger.json')
                self.trials=[(dict(identity='task'+str(i),system='nocp',evaluation={}),
                    self.root/(name+'-'+str(i)),{}) for i in range(3)]
                def run(spec,output,limits):
                    index=int(spec['identity'][-1]);qualified,success,reward=outcomes[index]
                    output.mkdir()
                    value=dict(system='nocp',acceptance='verified',runtime_cleanup=dict(state='confirmed'),
                        official_score=dict(status='completed' if qualified else 'infrastructure_error',
                            qualified=qualified,grader_execution='completed' if qualified else 'infrastructure_error',
                            reward=reward,task_success=success))
                    (output/'manifest.json').write_text(json.dumps(value))
                    batch.write_closure(spec,output,dict(state='confirmed'),value)
                    return value
                self.run_batch(run)
                before=self.state.read_bytes()
                result=cli.report(self.state)
                group=result['groups'][0]
                self.assertEqual(group['scored'],known+unknown)
                self.assertEqual(group['official_scoring_coverage'],(known+unknown)/3)
                self.assertEqual(group['scored_task_success_rate'],rate)
                self.assertEqual(group['task_success_known'],known)
                self.assertEqual(group['task_success_unknown'],unknown)
                self.assertIsNone(result['trials'][2]['task_success'])
                self.assertEqual(result['trials'][2]['score_reward'],outcomes[2][2])
                self.assertEqual(self.state.read_bytes(),before)

    def test_flat_metrics_preserve_actual_tool_metric_clock_and_basis(self):
        from tool_metrics import _metric
        from reporting import metric_rows
        observed = _metric(123, clock='worker-monotonic', basis='actual recorded start/end')
        projected = list(metric_rows(dict(tool=observed)))[0]
        self.assertEqual(projected['value'], 123)
        self.assertEqual(projected['unit'], 'nanoseconds')
        self.assertEqual(projected['clock'], 'worker-monotonic')
        self.assertEqual(projected['source'], 'actual recorded start/end')
        self.assertEqual(projected['basis'], 'actual recorded start/end')
        with_source = dict(observed, source='events.jsonl', clock='explicit-host-clock')
        projected = list(metric_rows(with_source))[0]
        self.assertEqual(projected['source'], 'events.jsonl')
        self.assertEqual(projected['basis'], 'actual recorded start/end')
        self.assertEqual(projected['clock'], 'explicit-host-clock')
        self.run_batch(lambda *args: self.result(0, cleanup='unknown'))
        with patch('reporting.trial_data', return_value=dict(tool_metrics=dict(tool=observed))):
            cli.report(self.state, self.root/'clock-report')
        with (self.root/'clock-report/metrics.csv').open() as stream:
            metrics = list(csv.DictReader(stream))
        tool = next(row for row in metrics if row['metric'] == 'tool_metrics.tool')
        self.assertEqual(tool['clock'], 'worker-monotonic')
        self.assertEqual(tool['source'], 'actual recorded start/end')
        self.assertEqual(tool['basis'], 'actual recorded start/end')

    def test_readonly_preparation_error_proves_no_runtime_but_setup_error_is_unknown(self):
        import batch
        for setup, expected in ((False, 'confirmed'), (True, 'unknown')):
            output = self.root/('prepare-'+str(setup))
            args = cli.parser().parse_args(['experiment'] + (['--setup'] if setup else []))
            with patch('temporary_state.prepare_spec', side_effect=ValueError('invalid prepared input')):
                with self.assertRaises(ValueError):
                    cli.run_spec(args, {}, self.trials[0][0], output, resolved_limits={})
            self.assertEqual(batch.read_closure(self.trials[0][0], output)['cleanup']['state'], expected)

    def test_existing_row_artifacts_are_never_rewritten(self):
        import batch
        self.result(0)
        output = self.trials[0][1]
        closure = batch.closure_path(output)
        before = closure.read_bytes()
        args = cli.parser().parse_args(['experiment'])
        with self.assertRaises(ValueError):
            cli.run_spec(args, {}, self.trials[0][0], output, resolved_limits={})
        self.assertEqual(closure.read_bytes(), before)

    def test_exception_reason_redacts_declared_provider_secret(self):
        self.trials[0][0]['model'] = dict(key_env='BATCH_TEST_KEY')
        with patch.dict('os.environ', BATCH_TEST_KEY='private-provider-bytes'):
            value = self.run_batch(lambda *args: (_ for _ in ()).throw(RuntimeError('request private-provider-bytes failed')))
        reason = value['rows'][0].get('error_reason', '')
        self.assertIn('request', reason)
        self.assertNotIn('private-provider-bytes', self.state.read_text())

    def test_fresh_scorer_cleanup_failure_keeps_reward_but_pauses_batch(self):
        import batch
        for retained, removed, expected in ((False,False,'failed'),(False,None,'unknown'),(False,'missing','unknown'),(False,'missing-error','unknown'),(False,True,'confirmed'),(True,False,'confirmed')):
            with self.subTest(retained=retained,removed=removed):
                output=self.root/('score-'+str(retained)+'-'+str(removed))
                spec=dict(identity='task0',system='nocp')
                args=cli.parser().parse_args(['experiment'])
                def trial(root,spec,runtime,output,budget,*,logging_command):
                    self.assertEqual(logging_command,"experiment")
                    output.mkdir()
                    score=dict(status='failed',qualified=True,grader_execution='completed',reward=0,
                               container_removed=removed,retained_owner_cleanup_required=retained,container_name='fresh-fixture')
                    if removed in ('missing','missing-error'):score.pop('container_removed')
                    if removed=='missing-error':score.update(status='infrastructure_error',qualified=False,grader_execution='infrastructure_error',reward=None)
                    value=dict(system='nocp',acceptance='budget_exhausted',runtime_cleanup=dict(state='confirmed'),official_score=score)
                    (output/'manifest.json').write_text(json.dumps(value));return value
                def run(spec,output,limits):
                    return cli.run_spec(args,{},spec,output,resolved_limits={})
                with patch('temporary_state.prepare_spec',side_effect=lambda root,spec,*a,**kw:spec),patch('runner.run_trial',side_effect=trial):
                    if expected!='confirmed':
                        self.state=self.root/(output.name+'-ledger.json')
                        self.trials=[(spec,output,{})]+self.trials[1:]
                        ledger=self.run_batch(run)
                        self.assertEqual(ledger['state'],'paused')
                        self.assertEqual(ledger['rows'][1]['execution_state'],'planned')
                        self.assertEqual(ledger['rows'][0]['score']['reward'],None if removed=='missing-error' else 0)
                    else:
                        run(spec,output,{})
                self.assertEqual(json.loads((output/'manifest.json').read_text())['official_score']['reward'],None if removed=='missing-error' else 0)
                self.assertEqual(batch.read_closure(spec,output)['cleanup']['state'],expected)

    def test_real_run_spec_closure_includes_crab_outer_owner_and_preserves_score_on_exit_error(self):
        import batch
        for fail_outer in (False, True):
            output = self.root/('crab-'+str(fail_outer))
            spec = dict(identity='task0', system='crab', native_environment=dict(owner='agentsfs-pi-native'))
            args = cli.parser().parse_args(['experiment', '--start-owned-daemon'])
            @contextlib.contextmanager
            def owner(root, output, environment, **options):
                yield environment
                directory = output.with_name(output.name+'-crab-resources')
                directory.mkdir()
                (directory/'owned-crab-parent.json').write_text(json.dumps(dict(daemon_shutdown=dict(qualified=not fail_outer))))
                if fail_outer:
                    raise RuntimeError('outer daemon shutdown failed')
            def trial(root, spec, runtime, output, budget, *, logging_command):
                self.assertEqual(logging_command,"experiment")
                output.mkdir()
                value = dict(system='crab', acceptance='budget_exhausted', runtime_cleanup=dict(state='confirmed'),
                             official_score=dict(status='completed', qualified=True, grader_execution='completed', reward=1,
                                 retained_owner_cleanup_required=True,container_removed=False))
                (output/'manifest.json').write_text(json.dumps(value))
                return value
            with patch('temporary_state.prepare_spec', side_effect=lambda root, spec, *args, **kwargs: spec), \
                 patch('native_environment.inspect_crab_environment', side_effect=lambda root, runtime, environment: environment), \
                 patch('native_environment.owned_crab_runtime', side_effect=owner), patch('runner.run_trial', side_effect=trial):
                if fail_outer:
                    with self.assertRaises(RuntimeError):
                        cli.run_spec(args, {}, spec, output, resolved_limits={})
                else:
                    cli.run_spec(args, {}, spec, output, resolved_limits={})
            receipt = batch.read_closure(spec, output)
            self.assertEqual(receipt['cleanup']['state'], 'unknown' if fail_outer else 'confirmed')
            self.assertIsNotNone(receipt['manifest_sha256'])
            self.assertEqual(json.loads((output/'manifest.json').read_text())['official_score']['reward'], 1)


if __name__ == '__main__':
    unittest.main()
