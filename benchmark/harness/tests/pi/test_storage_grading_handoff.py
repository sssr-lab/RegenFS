"""Optional storage failure must not replace owner safety or block original scoring."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parents[1]),str(HERE.parents[1]/'trace')]
import resource_collection
import retained_grading
from events import EventLog
from storage_metrics import StorageSampler
ROOT=HERE.parents[3]


class StorageAttemptTests(unittest.TestCase):
    def collector(self, root, disabled=False):
        from evaluation import resolve_execution,execution_configuration
        spec=resolve_execution(dict(evaluation=dict(purpose='timing'),
            evaluation_execution=dict(schema_version=1,collection_enabled=not disabled)))
        live=root/'live';live.mkdir();(live/'public').write_text('task')
        collector=resource_collection.TrialResources(ROOT,root,EventLog(root/'events.jsonl',{}),
            system='Darwin',interval_sec=60,execution=execution_configuration(spec))
        collector.begin_storage(None,worker=SimpleNamespace(),workspace=live,spec=spec,manifest={})
        return collector

    def test_failed_end_and_metrics_write_are_terminal_not_post_scorer_retry(self):
        for failure in ('end','write'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);collector=self.collector(root);original_json=resource_collection.atomic_json
                def write(path,value):
                    if failure=='write' and Path(path).name=='storage-metrics.json':raise OSError('metrics write failed')
                    return original_json(path,value)
                original_end=collector.storage_sampler.end
                with patch.object(collector.storage_sampler,'end',
                        side_effect=RuntimeError('storage end failed') if failure=='end' else original_end) as end, \
                     patch.object(resource_collection,'atomic_json',side_effect=write):
                    with self.assertRaises((OSError,RuntimeError)):collector.seal_storage(settled=True)
                    self.assertEqual(collector.storage_collection_attempt['status'],'failed')
                    collector.begin_window('scorer');collector.end_window('scorer')
                    again=collector.seal_storage(settled=False)
                    self.assertIsNone(again['final']['per_run']['total_retained_bytes']['value'])
                    self.assertEqual(again['coverage']['status'],'unavailable')
                    result=collector.end(status='verified')
                    self.assertEqual(result['storage']['status'],'unavailable')
                    self.assertIsNone(result['storage']['artifact'])
                    self.assertEqual(end.call_count,1)

    def test_optional_pair_or_window_failure_also_finishes_attempt(self):
        for failure in ('pair','window'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as tmp:
                collector=self.collector(Path(tmp))
                target='bind_recovery_pair_storage' if failure=='pair' else 'begin_window'
                with patch.object(collector,target,side_effect=RuntimeError('optional '+failure)), \
                     patch.object(collector.storage_sampler,'end') as end:
                    with self.assertRaisesRegex(RuntimeError,'optional'):
                        collector.seal_storage(settled=True)
                self.assertEqual(collector.storage_collection_attempt['status'],'failed')
                collector.end(status='verified');end.assert_not_called()

    def test_no_collection_may_begin_after_scorer(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector=self.collector(Path(tmp));collector.begin_window('scorer');collector.end_window('scorer')
            with patch.object(collector.storage_sampler,'end',side_effect=AssertionError('post scorer scan')) as end:
                result=collector.end(status='verified')
            end.assert_not_called()
            self.assertEqual(result['storage']['status'],'unavailable')
            self.assertFalse(collector.storage_collection_attempt['sealed_before_scorer_cleanup'])

    def test_partial_and_disabled_are_completed_without_zero_substitution(self):
        for disabled in (False,True):
            with self.subTest(disabled=disabled),tempfile.TemporaryDirectory() as tmp:
                collector=self.collector(Path(tmp),disabled)
                if not disabled:collector.storage_sampler.coverage_reason='native allocation unknown'
                value=collector.seal_storage(settled=True)
                self.assertEqual(collector.storage_collection_attempt['status'],'completed')
                self.assertEqual(value['coverage']['status'],'not-collected' if disabled else 'partial')
                if disabled:self.assertIsNone(value['final']['per_run']['total_retained_bytes']['value'])
                collector.end()


class RetainedStorageHandoffTests(unittest.TestCase):
    def failed_attempt(self):
        return dict(status='failed',started_monotonic_ns=1,finished_monotonic_ns=2,
            final_settlement_proven=True,sealed_before_scorer_cleanup=True,error='optional metrics failed')

    def test_missing_failed_metrics_allows_only_real_safe_owner_seal(self):
        from test_retained_grading import owner_descriptor
        descriptor=owner_descriptor(self,dict(transport='docker'))
        descriptor['terminal_seal']['qualified']=False
        del descriptor['measurement_storage']
        missing=Path(descriptor['pregrade_seal_path']).parent/'missing.json'
        retained_grading.arm_measurement_handle(descriptor,missing,collection_attempt=self.failed_attempt())
        self.assertEqual(retained_grading.validate_descriptor(descriptor,inspect_live=False),descriptor['identity'])
        self.assertNotIn('measurement_storage',descriptor)
        for field in ('drain','publication','channels'):
            bad=copy.deepcopy(descriptor);path=Path(bad['pregrade_seal_path']);old=path.read_bytes()
            seal=json.loads(old);seal[field]['qualified']=False;path.write_text(json.dumps(seal))
            bad['pregrade_seal_sha256']=hashlib.sha256(path.read_bytes()).hexdigest()
            try:
                with self.assertRaises(retained_grading.RetainedGradingUnsupported):
                    retained_grading.arm_measurement_handle(bad,missing,collection_attempt=self.failed_attempt())
            finally:path.write_bytes(old)
        with self.assertRaises(retained_grading.RetainedGradingUnsupported):
            retained_grading.validate_descriptor(dict(schema_version=1,identity={},terminal_seal={'qualified':True},
                measurement_attempt=self.failed_attempt()),inspect_live=False)

    def test_incomplete_late_or_unsettled_attempt_does_not_arm(self):
        from test_retained_grading import owner_descriptor
        for change in ({'status':'collecting'},{'sealed_before_scorer_cleanup':False},{'final_settlement_proven':False}):
            descriptor=owner_descriptor(self,dict(transport='docker'));descriptor['terminal_seal']['qualified']=False
            attempt=dict(self.failed_attempt(),**change)
            with self.assertRaises(retained_grading.RetainedGradingUnsupported):
                retained_grading.arm_measurement_handle(descriptor,'missing',collection_attempt=attempt)

    def test_real_runner_storage_end_failure_still_calls_original_scorer_once(self):
        from test_orchestration import GoalControllerTests
        controller=GoalControllerTests()
        original_begin=resource_collection.TrialResources.begin_storage
        def begin(collector,_driver,**kwargs):
            # The existing controller double has no native storage_layout. Use
            # the real NoCP collector setup rather than miss the injected end.
            return original_begin(collector,None,worker=SimpleNamespace(),workspace=kwargs['workspace'],
                spec=kwargs['spec'],manifest=kwargs['manifest'])
        with patch.object(resource_collection.TrialResources,'begin_storage',new=begin), \
             patch.object(StorageSampler,'end',side_effect=RuntimeError('injected optional storage failure')) as end:
            result,*_=controller.run_controller(['public_complete'],original_score=True,lightweight=True)
        controller.original_scorer.assert_called_once()
        self.assertEqual(result['official_score']['reward'],0)
        self.assertEqual(end.call_count,1)
        self.assertEqual(result['storage_collection_attempt']['status'],'failed')
        self.assertTrue(result['storage_collection_errors'])
        self.assertNotEqual(result['acceptance'],'infrastructure_error')

if __name__=='__main__':unittest.main()
