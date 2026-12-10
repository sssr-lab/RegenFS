"""Opt-in research measurement wiring; no VM/model/native qualification."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT/'benchmark/harness'))
import evaluation
from events import EventLog


def opted(purpose='timing', **configuration):
    return dict(evaluation=dict(purpose=purpose), evaluation_execution=dict(schema_version=1, **configuration))


class ExecutionTests(unittest.TestCase):
    def test_non_evaluation_spec_is_unchanged(self):
        spec=dict(recovery=dict(enabled=True), max_turns=50)
        original=copy.deepcopy(spec); digest=evaluation.spec_hash(spec)
        self.assertIs(evaluation.resolve_execution(spec),spec)
        self.assertEqual(spec,original);self.assertEqual(evaluation.spec_hash(spec),digest)
        self.assertIsNone(evaluation.execution_configuration(spec))

    def test_frozen_configuration_is_idempotent_and_binds_effective_controls(self):
        spec=opted(resource_sampling_interval_s=.75)
        evaluation.resolve_execution(spec)
        config=spec['evaluation_execution']
        self.assertEqual(config['purpose'],'timing');self.assertFalse(config['checkpoint_storage_scan'])
        self.assertTrue(config['collection_enabled'])
        first=copy.deepcopy(spec);digest=evaluation.spec_hash(spec)
        evaluation.resolve_execution(spec)
        self.assertEqual(spec,first);self.assertEqual(evaluation.spec_hash(spec),digest)
        self.assertEqual(evaluation.execution_configuration(spec),config)
        spec['evaluation_execution']['resource_sampling_interval_s']=.5
        with self.assertRaises(ValueError):evaluation.execution_configuration(spec)

    def test_timing_cannot_inherit_recovery_or_per_checkpoint_measurement(self):
        for change in (dict(recovery=dict(enabled=True)),dict(storage_profile='verification')):
            spec=opted();spec.update(change)
            with self.subTest(change=change),self.assertRaises(ValueError):evaluation.resolve_execution(spec)
        for config in (dict(checkpoint_size_metrics=True),dict(collection_enabled=False,boundary_storage=True),
                       dict(resource_sampling_interval_s=True),dict(resource_sampling_interval_s=0)):
            with self.subTest(config=config),self.assertRaises(ValueError):evaluation.resolve_execution(opted(**config))

    def test_recovery_keeps_explicit_fault_configuration(self):
        spec=opted('recovery');spec['recovery']=dict(enabled=True,boundary='tool')
        evaluation.resolve_execution(spec)
        self.assertEqual(spec['evaluation_execution']['purpose'],'recovery')
        self.assertEqual(spec['recovery'],dict(enabled=True,boundary='tool'))

    def test_agentfs_method_construction_reaches_existing_no_du_switch(self):
        import audited_runner
        from agentsfs.driver import AgentSfsDriver
        for arm in ('base','opt'):
            with self.subTest(arm=arm),tempfile.TemporaryDirectory() as temporary:
                output=Path(temporary);source=output/'source';source.mkdir()
                spec=opted();spec.update(system='agentsfs',arm=arm,workspace=str(source),image='immutable',workdir='/app')
                evaluation.resolve_execution(spec)
                def factory(root,native,selected,**kwargs):
                    return AgentSfsDriver(root,native,selected,**kwargs)
                with patch('agentsfs_setup.inspect_agentfs',return_value=dict(ready=True,tools=None)),\
                     patch.object(AgentSfsDriver,'prepare',return_value=source),\
                     patch.object(AgentSfsDriver,'bind_mounts',return_value=[]),\
                     patch('workspace_metadata.preserve_root'):
                    driver,*_=audited_runner.method_driver(ROOT,output,spec,{},SimpleNamespace())
                self.assertEqual(driver.adapter.environment()['AGENTFS_CHECKPOINT_SIZE_METRICS'],'0')
                module_spec=importlib.util.spec_from_file_location('measurement_checkpoint',ROOT/'benchmark/harness/vm-scripts/agentfs_checkpoint.py')
                module=importlib.util.module_from_spec(module_spec);module_spec.loader.exec_module(module)
                checkpoint=module.ResidentCheckpoint(None,output,source,output/'metrics.json')
                with patch.object(checkpoint,'_sizes',side_effect=AssertionError('extra du')):\
                    event=checkpoint.collect_metrics(dict(size_stats_ns=0,generation=3,latency_ns=1,layer_size_bytes=None,
                      controller_wait_ns=0,policy_apply_ns=0,checkpoint_switch_ns=0,policy_migrated=0,policy_rejected=0,
                      kernel_policy_stats={},controller_telemetry={}))
                self.assertEqual(event['generation'],3)

    def test_deltafs_metadata_inspect_preserves_state_without_storage_walk(self):
        path=ROOT/'baseline/deltafs/deltafs_core.py'
        module_spec=importlib.util.spec_from_file_location('measurement_deltafs',path)
        module=importlib.util.module_from_spec(module_spec);module_spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'lock').touch()
            record=json.dumps(dict(id='point',generation=7,root_metadata={},upper='frozen',parent=None))+'\n'
            (root/module.CHECKPOINT_LOG).write_text(record)
            state=dict(schema_version=module.STATE_SCHEMA,label='label',durability='online_only',root=str(root),mount='mnt',
                       upper='upper',work='work',base_lowers=['lower'],head='point',checkpoint_log_bytes=len(record),
                       pending=None,kernel_release='release')
            (root/'state.json').write_text(json.dumps(state))
            view=dict(schema_version=module.STATE_SCHEMA,label='label',durability='online_only',root=str(root),mount='mnt',
                      upper='upper',work='work',lowers=['frozen','lower'],
                      checkpoints={'point':dict(lowers=['frozen','lower'],generation=7,root_metadata={})},
                      pending=None,kernel_release='release')
            with patch.object(module,'measure_storage',side_effect=AssertionError('extra traversal')):
                self.assertEqual(module.operate(root,'inspect',None,measure=False),view)
                state['pending']='uncertain';(root/'state.json').write_text(json.dumps(state))
                self.assertEqual(module.operate(root,'inspect',None,measure=False)['pending'],'uncertain')

    def test_branchfs_inventory_does_not_call_measurement_inspect(self):
        from methods.branchfs import BranchFS
        with tempfile.TemporaryDirectory() as temporary:
            store=Path(temporary);(store/'branches/saved').mkdir(parents=True)
            driver=object.__new__(BranchFS);driver.measurement_execution={'schema_version':1}
            driver.adapter=SimpleNamespace(store=store,snapshots={'point':'saved'},
                _request=lambda request:dict(data=[dict(name='saved',parent='seed')]),
                inspect=lambda:(_ for _ in ()).throw(AssertionError('duplicate tree_usage')))
            driver.points={'point':dict(native={})}
            self.assertEqual(driver.storage_inventory()[0]['parent_id'],'seed')

    def test_storage_off_still_seals_retained_scorer_handle(self):
        from resource_collection import TrialResources
        from retained_grading import arm_measurement_handle
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary);events=EventLog(output/'events.jsonl',{})
            spec=opted(collection_enabled=False);evaluation.resolve_execution(spec)
            resources=TrialResources(ROOT,output,events,system='Darwin',execution=spec['evaluation_execution'])
            try:
                with patch('storage_metrics.collect_tree',side_effect=AssertionError('collector-off scan')):
                    resources.begin_storage(None,worker=SimpleNamespace(),workspace=output,spec=spec,manifest={})
                    sealed=resources.seal_storage(settled=True,status='verified')
                self.assertEqual(sealed['coverage']['status'],'not-collected')
                self.assertIsNone(resources.sampler._thread);self.assertEqual(resources.sampler._samples,0)
                self.assertIsNone(resources.host._thread);self.assertEqual(resources.host.samples,[])
                from test_retained_grading import owner_descriptor
                descriptor=owner_descriptor(self,dict(transport='docker'))
                descriptor['terminal_seal']['qualified']=False
                arm_measurement_handle(descriptor,output/'storage-metrics.json')
                self.assertTrue(descriptor['terminal_seal']['qualified'])
            finally:resources.end()

    def test_cleanup_confirmation_requires_every_required_close(self):
        from resource_collection import close_runtime
        calls=[]
        receipt=close_runtime([('worker',lambda:calls.append('worker')),('native',lambda:calls.append('native'))])
        self.assertEqual(receipt['state'],'confirmed');self.assertEqual(calls,['worker','native'])
        def broken():raise RuntimeError('native close failed')
        receipt=close_runtime([('worker',lambda:None),('native',broken),('relay',lambda:calls.append('relay'))])
        self.assertEqual(receipt['state'],'failed');self.assertEqual(receipt['completed_operations'],['worker','relay'])
        self.assertEqual(len(receipt['errors']),1)
        self.assertEqual(close_runtime([], ownership_complete=False)['state'],'unknown')


    def test_timing_bypasses_recovery_resolution_and_recovery_reaches_it(self):
        import audited_runner
        from goal import Budget
        for purpose in ('timing','recovery'):
            spec=opted(purpose)
            if purpose=='recovery':spec['recovery']=dict(enabled=True)
            evaluation.resolve_execution(spec)
            visited=[]
            def resolve(root,value):
                visited.append('registered-recovery')
                return None
            with patch.object(audited_runner,'validate_task',return_value=('image','/app')), \
                 patch('temporary_state.require_profile'), \
                 patch('temporary_state.prepare_spec',side_effect=lambda root,value,*a,**kw:value), \
                 patch.object(audited_runner,'execution_policy',return_value=None), \
                 patch('registered_recovery.resolve',side_effect=resolve), \
                 patch.object(audited_runner,'policy_specification',side_effect=RuntimeError('normal Goal policy reached')):
                with self.assertRaisesRegex(RuntimeError,'normal Goal policy reached'):
                    audited_runner.run_trial(ROOT,spec,{'platform':'linux-x64'},'/unused',Budget())
            self.assertEqual(visited,[] if purpose=='timing' else ['registered-recovery'])

    def test_boundary_collection_stays_at_initial_and_final_events_are_lightweight(self):
        from resource_collection import TrialResources
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);workspace=root/'workspace';workspace.mkdir();(workspace/'file').write_text('state')
            output=root/'output';output.mkdir();events=EventLog(output/'events.jsonl',{})
            spec=opted(resource_sampling_interval_s=60);evaluation.resolve_execution(spec)
            resources=TrialResources(ROOT,output,events,system='Darwin',execution=spec['evaluation_execution'])
            try:
                resources.begin_storage(None,worker=SimpleNamespace(),workspace=workspace,spec=spec,manifest={})
                self.assertTrue(resources.storage_sampler.initial['tree_scan_performed'])
                row=resources.storage_sampler.event('checkpoint',dict(checkpoint_id='one'))
                self.assertFalse(row['tree_scan_performed'])
                sealed=resources.seal_storage(settled=True)
                self.assertTrue(sealed['final']['tree_scan_performed'])
                self.assertEqual(resources.sampler.interval_sec,60)
                self.assertTrue(any(row['phase']=='pre_run_storage_collection' for row in resources.windows))
            finally:resources.end()

    def test_task_collector_uses_shared_declared_cadence_and_off_control(self):
        from resource_collection import TaskResources
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);events=EventLog(root/'events.jsonl',{})
            spec=opted(collection_enabled=False,resource_sampling_interval_s=.7);evaluation.resolve_execution(spec)
            resources=TaskResources(ROOT,root,events,execution=spec['evaluation_execution'])
            self.assertEqual(resources.sampler.interval_sec,.7)
            result=resources.end()
            self.assertEqual(result['metrics']['sampling']['sample_count'],0)
            self.assertIsNone(result['metrics']['scopes']['task']['cgroup_cpu_seconds']['value'])

    def test_selected_recovery_oracle_has_its_own_measured_boundary(self):
        from registered_recovery import RegisteredRecovery
        from resource_collection import TrialResources
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);events=EventLog(root/'events.jsonl',{})
            spec=opted('recovery',collection_enabled=False);spec['recovery']=dict(enabled=True)
            evaluation.resolve_execution(spec)
            resources=TrialResources(ROOT,root,events,system='Darwin',execution=spec['evaluation_execution'])
            recovery=object.__new__(RegisteredRecovery);recovery.events=events
            recovery.common=SimpleNamespace(oracle=lambda workspace:dict(entries={'persisted':workspace}))
            try:
                self.assertEqual(recovery.oracle('restored')['entries'],{'persisted':'restored'})
                self.assertEqual(resources.windows[-1]['phase'],'recovery_validation')
                self.assertGreaterEqual(resources.windows[-1]['end_monotonic_ns'],resources.windows[-1]['begin_monotonic_ns'])
            finally:resources.end()


    def test_worker_process_sampler_honors_config_and_restore_rebind(self):
        from worker_client import WorkerClient
        from methods.crab import controller_payload
        script = """import json,sys
print(json.dumps({'type':'ready'}),flush=True)
for line in sys.stdin:
 value=json.loads(line)
 print(json.dumps({'type':'response','id':value['id'],'ok':True,'result':{}}),flush=True)
 if value['op']=='shutdown':break
"""
        for enabled in (False, True):
            with self.subTest(enabled=enabled), tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);events=EventLog(root/'events.jsonl',{})
                spec=opted(collection_enabled=enabled,resource_sampling_interval_s=.7);evaluation.resolve_execution(spec)
                config=dict(runtimeProfile='native',model={},evaluation_execution=spec['evaluation_execution'])
                # CRAB's real source-bound payload retains the same controller declaration.
                payload=controller_payload(ROOT/'benchmark/harness',config,'http://fixture/v1')
                config_path=root/'worker-config.json';config_path.write_text(payload['worker-config.json'])
                worker=WorkerClient([sys.executable,'-u','-c',script],config_path,events,root/'stderr.log')
                try:
                    worker.await_ready()
                    self.assertEqual(worker.resources.interval_seconds,.7)
                    self.assertEqual(worker.resources.enabled,enabled)
                    if not enabled:
                        self.assertIsNone(worker.resources._thread);self.assertEqual(worker.resources.samples,[])
                    worker.rebind_resources('1')
                    self.assertEqual(worker.resources.interval_seconds,.7)
                    if not enabled:
                        self.assertIsNone(worker.resources._thread);self.assertEqual(worker.resources.samples,[])
                finally:worker.close()
                if not enabled:
                    records=[json.loads(line) for line in events.path.read_text().splitlines()]
                    self.assertFalse(any(row['event']=='resource-sample' for row in records))
                    self.assertEqual(json.loads((root/'resources.json').read_text())['status'],'not-collected')

    def test_disabled_process_collector_retains_identity_without_resource_samples(self):
        from collection import ResourceCollector
        module_spec=importlib.util.spec_from_file_location('measurement_linux_fixture',ROOT/'benchmark/harness/trace/tests/test_metrics.py')
        module=importlib.util.module_from_spec(module_spec);module_spec.loader.exec_module(module)
        fixture=module.LinuxFixtures();fixture.setUp();self.addCleanup(fixture.doCleanups)
        fixture.process(301,birth=4321)
        collector=ResourceCollector(301,.7,proc_root=fixture.proc,system='Linux',clock_ticks=100,page_size=4096,enabled=False).start()
        self.assertEqual(collector.identity['starttime_ticks'],4321)
        self.assertIsNone(collector._thread);self.assertEqual(collector.samples,[])
        self.assertEqual(collector.stop()['status'],'not-collected')
        self.assertEqual(collector.samples,[])

    def test_disabled_owned_finalization_cannot_qualify_unobserved_counters(self):
        from resource_collection import TaskResources,TrialResources
        module_spec=importlib.util.spec_from_file_location('measurement_linux_fixture',ROOT/'benchmark/harness/trace/tests/test_metrics.py')
        module=importlib.util.module_from_spec(module_spec);module_spec.loader.exec_module(module)
        fixture=module.LinuxFixtures();fixture.setUp();self.addCleanup(fixture.doCleanups)
        output=fixture.root/'output';container=output/'container-0';container.mkdir(parents=True)
        events=EventLog(output/'events.jsonl',{})
        spec=opted(collection_enabled=False);evaluation.resolve_execution(spec)
        factory=lambda scopes,**kw:module.ResourceSampler(scopes,proc_root=fixture.proc,cgroup_root=fixture.cg,
                clock_ticks=100,page_size=4096,**kw)
        task=TaskResources(ROOT,container,events,sampler_factory=factory,execution=spec['evaluation_execution'])
        record,group=fixture.container(task.sampler)
        task.command=lambda argv:record['Id'] if argv[1]=='ps' else json.dumps([record])
        task.bind('owned','session-one')
        (group/'cpu.stat').write_text('usage_usec 99000\nuser_usec 99000\nsystem_usec 0\n')
        task.before_remove(quiescent=True)
        self.assertNotEqual(task.finalization['completion'],'final_sample_preserved')
        self.assertFalse(task.finalization['final_counter_qualified'])
        self.assertIsNone(task.finalization['final_sample_monotonic_ns'])
        result=task.end();self.assertEqual(result['metrics']['sampling']['sample_count'],0)
        with self.assertRaises(ValueError):task.sampler.permit_owned_restart(record,{},dict(passed=True,drained=True))
        trial=TrialResources(ROOT,output,events,system='Darwin',execution=spec['evaluation_execution'])
        self.assertFalse(trial.end()['roles']['task']['final_counter_qualified'])

    def test_branchfs_receives_measurement_controls_before_prepare(self):
        import audited_runner
        from methods.branchfs import BranchFS
        captured=[]
        def prepare(driver,source):
            captured.append(getattr(driver,'measurement_execution',None))
            return Path(source)
        with tempfile.TemporaryDirectory() as temporary:
            source=Path(temporary);spec=opted(collection_enabled=False,resource_sampling_interval_s=.8)
            spec.update(system='branchfs',workspace=str(source),workdir='/app');evaluation.resolve_execution(spec)
            with patch.object(BranchFS,'prepare',prepare),patch.object(BranchFS,'bind_mounts',return_value=[]), \
                 patch.object(BranchFS,'environment',return_value={}),patch('workspace_metadata.preserve_root'):
                audited_runner.method_driver(ROOT,source/'out',spec,{},SimpleNamespace())
            self.assertEqual(captured,[spec['evaluation_execution']])


    def test_a_route_policy_reaches_the_controller_only_when_it_is_not_what_ships(self):
        import audited_runner
        from agentsfs.driver import AgentSfsDriver
        for route,environment,recorded in ((None,{},('m2',128)),
                (dict(policy='lru',route_limit=32),dict(AGENTFS_REPLACEMENT_POLICY='lru',AGENTFS_ROUTE_LIMIT='32'),('lru',32)),
                (dict(policy='lru-write',route_limit=32),dict(AGENTFS_REPLACEMENT_POLICY='lru-write',AGENTFS_ROUTE_LIMIT='32'),('lru-write',32)),
                (dict(policy='none'),dict(AGENTFS_REPLACEMENT_POLICY='none'),('none',128))):
            with self.subTest(route=route),tempfile.TemporaryDirectory() as temporary:
                output=Path(temporary);source=output/'source';source.mkdir()
                spec=opted();spec.update(system='agentsfs',arm='opt',workspace=str(source),image='immutable',workdir='/app')
                if route:
                    spec['agentfs_route_policy']=route
                evaluation.resolve_execution(spec)
                with patch('agentsfs_setup.inspect_agentfs',return_value=dict(ready=True,tools=None)),\
                     patch.object(AgentSfsDriver,'prepare',return_value=source),\
                     patch.object(AgentSfsDriver,'bind_mounts',return_value=[]),\
                     patch('workspace_metadata.preserve_root'):
                    driver,*_=audited_runner.method_driver(ROOT,output,spec,{},SimpleNamespace())
                seen=driver.adapter.environment()
                self.assertEqual({name:seen[name] for name in ('AGENTFS_REPLACEMENT_POLICY','AGENTFS_ROUTE_LIMIT') if name in seen},environment)
                self.assertEqual((driver.adapter.config['agentfs_replacement_policy'],driver.adapter.config['agentfs_route_limit']),recorded)
        with self.assertRaisesRegex(ValueError,'unknown replacement policy'):
            AgentSfsDriver(ROOT,Path('/nonexistent'),'opt',image_id='i',route_policy=dict(policy='belady'))

    def test_branchfs_daemon_real_collector_off_before_thread_start(self):
        from methods.branchfs import BranchFS
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=root/'source';source.mkdir();native=root/'store';native.mkdir()
            receipt=dict(ready=True,branchfs_bin='/owned/branchfs')
            class Adapter:
                _process=SimpleNamespace(pid=os.getpid())
                def __init__(self,config,native):pass
                def prepare(self,source):return source
                def close(self):pass
            module=SimpleNamespace(BranchFS=Adapter)
            loader=SimpleNamespace(loader=SimpleNamespace(exec_module=lambda module:None))
            spec=opted(collection_enabled=False,resource_sampling_interval_s=.8);evaluation.resolve_execution(spec)
            driver=BranchFS(ROOT,root/'native',None);driver.measurement_execution=spec['evaluation_execution']
            with patch.object(driver,'inspect_native_setup',return_value=receipt), \
                 patch('methods.branchfs.importlib.util.spec_from_file_location',return_value=loader), \
                 patch('methods.branchfs.importlib.util.module_from_spec',return_value=module), \
                 patch.object(driver,'start_proxy'),patch('methods.branchfs.tempfile.mkdtemp',return_value=str(native)):
                self.assertEqual(driver.prepare(source),source)
            self.assertFalse(driver.resources.enabled);self.assertEqual(driver.resources.interval_seconds,.8)
            self.assertIsNone(driver.resources._thread);self.assertEqual(driver.resources.samples,[])
            driver.close()
            self.assertEqual(json.loads((root/'native/branchfs-resources.json').read_text())['status'],'not-collected')

if __name__=='__main__':unittest.main()
