"""Optional real pre-save observations; no VM, native controller or provider."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))


class ObserverFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.task = self.root/'task'; self.task.mkdir()
        (self.task/'a').write_bytes(b'hello')

    def helper(self):
        self.assertTrue((HARNESS/'checkpoint_storage.py').exists(), 'pre-checkpoint helper is not implemented')
        import checkpoint_storage
        return checkpoint_storage

    def config(self, name='observer'):
        return self.helper().create_config(self.root/(name+'.json'), root=self.task,
            identity=dict(run_id='run', system='branchfs', incarnation=name))


class CheckpointStorageTests(ObserverFixture):
    def test_directory_counts_hardlinks_once_and_never_follows_symlinks(self):
        h=self.helper(); os.link(self.task/'a', self.task/'hard')
        outside=self.root/'outside'; outside.write_bytes(b'x'*10000)
        (self.task/'link').symlink_to(outside)
        row=h.collect_directory(self.task)
        self.assertEqual(row['logical_bytes'], 10)
        expected=sum(p.lstat().st_blocks*512 for p in (self.task,self.task/'a',self.task/'link'))
        self.assertEqual(row['allocated_bytes'], expected)
        self.assertEqual(row['status'], 'ok')

    def test_missing_root_is_null_and_append_keeps_earlier_incarnation(self):
        h=self.helper(); config=self.config()
        h.sample_before(config,dict(sequence=1)); h.sample_before(config,dict(sequence=2))
        rows=[json.loads(x) for x in Path(config['ledger']).read_text().splitlines()]
        self.assertEqual([x['boundary']['sequence'] for x in rows],[1,2])
        self.assertTrue(all(x['end_monotonic_ns']>=x['begin_monotonic_ns'] for x in rows))
        with self.assertRaises(FileExistsError):self.config()
        other=self.config('new-owner'); self.assertNotEqual(other['ledger'],config['ledger'])
        shutil.rmtree(self.task)
        row=h.sample_before(other,dict(sequence=1))
        self.assertEqual(row['status'],'unavailable'); self.assertIsNone(row['logical_bytes'])

    def test_external_save_observer_precedes_native_and_failure_is_unchanged(self):
        h=self.helper()
        from methods.external_fs import ExternalFS
        order=[]
        class Native(ExternalFS):
            system='branchfs'; scope='fixture'
            def _save(s,identifier):
                rows=Path(s.checkpoint_storage['ledger']).read_text().splitlines()
                order.append(json.loads(rows[-1])['boundary']['identifier'])
                raise RuntimeError('original failure')
        d=Native(self.root,self.root/'native',None); d.workspace=self.task
        d.checkpoint_storage=self.config()
        with self.assertRaisesRegex(RuntimeError,'original failure'):d.checkpoint('one')
        self.assertEqual(order,['one'])

    def test_configuration_is_idempotent_and_binds_explicit_switch(self):
        self.helper()
        from evaluation import resolve_execution, checkpoint_storage_scan
        spec=dict(evaluation=dict(purpose='timing'))
        resolve_execution(spec); original=json.loads(json.dumps(spec))
        resolve_execution(spec); self.assertEqual(spec,original)
        self.assertFalse(checkpoint_storage_scan(spec))
        on=dict(evaluation=dict(purpose='timing'),evaluation_execution=dict(schema_version=1,checkpoint_storage_scan=True))
        resolve_execution(on)
        self.assertTrue(checkpoint_storage_scan(on))
        self.assertNotEqual(on['evaluation_execution']['config_sha256'],original['evaluation_execution']['config_sha256'])
        with self.assertRaises(ValueError):resolve_execution(dict(checkpoint_storage_scan='on'))

    def test_collection_off_refuses_scan(self):
        self.helper()
        from evaluation import resolve_execution, checkpoint_storage_scan
        off=dict(evaluation=dict(purpose='timing'),evaluation_execution=dict(schema_version=1,
            collection_enabled=False,checkpoint_storage_scan=True))
        with self.assertRaisesRegex(ValueError,'collection_enabled'):
            resolve_execution(off)
        allowed=dict(evaluation=dict(purpose='timing'),evaluation_execution=dict(collection_enabled=True,checkpoint_storage_scan=True))
        resolve_execution(allowed)
        self.assertTrue(checkpoint_storage_scan(allowed))
        captured=json.loads(json.dumps(allowed));resolve_execution(allowed)
        self.assertEqual(allowed,captured)
        for value in (1,'on',None):
            with self.assertRaises(ValueError):resolve_execution(dict(checkpoint_storage_scan=value))
        record=self.helper().manifest_record(True,'nocp')
        self.assertEqual(record['status'],'not_applicable');self.assertEqual(record['ledgers'],[])

    def test_crab_only_wraps_checkpoint_and_closes_delegate_once(self):
        h=self.helper(); config=self.config(); seen=[]
        class Worker:
            def checkpoint(s,job):
                self.assertTrue(Path(config['ledger']).read_text());seen.append(job);return 'native-result'
            def close(s):seen.append('close')
        worker=Worker(); restore=object()
        executor=types.SimpleNamespace(_checkpoint_worker=worker,_restore_worker=restore,
            _checkpoint_condition=threading.Condition(),_checkpoint_queue=[],_checkpoint_urgent_queue=[],
            _checkpoint_items={},_lock=threading.Lock(),_records={})
        runtime=types.SimpleNamespace(describe=lambda sid:types.SimpleNamespace(sandbox_id=sid,metadata=dict(rootfs_path=str(self.root))),
            inspect_runtime=lambda sid:types.SimpleNamespace(status='running',pid=os.getpid()))
        engine=types.SimpleNamespace(system=types.SimpleNamespace(executor=executor),runtime=runtime,
            _sandbox_lock=threading.Lock(),_sandboxes={})
        config=dict(config,workdir='/task')
        h.install_crab_observer(engine,config)
        self.assertIs(executor._restore_worker,restore)
        job=types.SimpleNamespace(job_id='j',sandbox_id='s')
        self.assertEqual(executor._checkpoint_worker.checkpoint(job),'native-result')
        executor._checkpoint_worker.close();executor._checkpoint_worker.close()
        self.assertEqual(seen,[job,'close'])
        with self.assertRaises(RuntimeError):h.install_crab_observer(engine,config)

    def test_crab_refuses_late_installation(self):
        h=self.helper(); config=self.config()
        engine=types.SimpleNamespace(_sandbox_lock=threading.Lock(),_sandboxes={'live':object()})
        with self.assertRaises(RuntimeError):h.install_crab_observer(engine,config)


    def test_resident_owner_scans_before_native_and_off_does_not_scan(self):
        h=self.helper()
        source=HARNESS/'vm-scripts/agentfs_controller_service.py'
        spec=importlib.util.spec_from_file_location('checkpoint_scan_owner_fixture',source)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        for enabled in (False,True):
            config=self.config('resident-'+str(enabled)); order=[]
            def before(boundary):
                order.append('scan'); h.sample_before(config,boundary)
            def native():
                order.append('native');return {}
            owner=module.CheckpointOwner(None,native,self.root/('owner-'+str(enabled)),'run',
                before_checkpoint=before if enabled else None)
            try:owner.request(dict(v=1,run_id='run',op='checkpoint'))
            finally:owner.close()
            self.assertEqual(order,['scan','native'] if enabled else ['native'])

    def test_crab_identity_failure_is_null_sample_and_native_still_called_once(self):
        h=self.helper(); config=self.config('identity-failure'); called=[]
        worker=types.SimpleNamespace(checkpoint=lambda job:called.append(job) or 'original')
        runtime=types.SimpleNamespace(describe=lambda sid:(_ for _ in ()).throw(RuntimeError('missing')))
        wrapped=h.CheckpointWorkerObserver(worker,types.SimpleNamespace(runtime=runtime),dict(config,workdir='/task'))
        job=types.SimpleNamespace(job_id='j',sandbox_id='s')
        self.assertEqual(wrapped.checkpoint(job),'original');self.assertEqual(called,[job])
        row=json.loads(Path(config['ledger']).read_text())
        self.assertEqual(row['status'],'unavailable');self.assertIsNone(row['logical_bytes'])

    def test_report_does_not_mix_on_off_without_evaluation_config(self):
        self.helper(); import cli
        for enabled in (False,True):
            output=self.root/str(enabled);output.mkdir()
            (output/'manifest.json').write_text(json.dumps(dict(system='nocp',acceptance='budget_exhausted',
                checkpoint_storage=dict(enabled=enabled))))
        result=cli.report(self.root)
        groups=result['groups_by_system_and_runtime_profile']
        self.assertEqual(len(groups),2)
        self.assertEqual({group['checkpoint_storage_scan'] for group in groups},{False,True})

    def test_agent_driver_passes_per_owner_config_without_rewriting_history(self):
        h=self.helper()
        from agentsfs.driver import AgentSfsDriver
        class Adapter:
            def __init__(s,config,root):
                s.root=Path(root);s.runtime=s.root/'runtime';s.workspace=s.root/'mnt'
                s.config=config;s.run_id='native-run';s.owner_epoch=0
            def environment(s):return {}
            def prepare(s,source):
                s.root.mkdir();s.runtime.mkdir();s.workspace.mkdir();return s._start_owner()
            def _start_owner(s):
                s.owner_epoch+=1;s.last_environment=s.environment();return s.workspace
        for enabled in (False,True):
            d=AgentSfsDriver(HARNESS.parents[1],self.root/('agent-'+str(enabled)),'base',
                image_id='sha256:'+'a'*64,adapter_factory=Adapter,
                checkpoint_storage=dict(system='agentsfs') if enabled else None)
            d.adapter.prepare(self.task)
            if not enabled:
                self.assertNotIn('AGENTFS_CHECKPOINT_STORAGE_CONFIG',d.adapter.last_environment)
                self.assertFalse((d.adapter.runtime/'checkpoint_storage.py').exists())
                continue
            first=h.load_config(d.adapter.last_environment['AGENTFS_CHECKPOINT_STORAGE_CONFIG'])
            h.sample_before(first,dict(sequence=1))
            original=Path(first['ledger']).read_bytes()
            d.adapter._start_owner()
            second=h.load_config(d.adapter.last_environment['AGENTFS_CHECKPOINT_STORAGE_CONFIG'])
            self.assertNotEqual(first['ledger'],second['ledger'])
            self.assertEqual(Path(first['ledger']).read_bytes(),original)
            self.assertEqual(second['identity']['owner_epoch'],2)

    def test_real_adapter_prepare_sanitizes_early_env_then_injects_owner_config(self):
        # Run real baseline prepare/_prepare/_run/_start_owner. Only attempted
        # subprocess boundaries are intercepted: no mounts or owner processes.
        from agentsfs.driver import AgentSfsDriver
        class StopBeforeNativeProcess(Exception):pass
        for enabled in (False,True):
            with self.subTest(enabled=enabled), patch.dict(os.environ,
                {'AGENTFS_CHECKPOINT_STORAGE_CONFIG':'/stale/other-owner.json'}):
                d=AgentSfsDriver(HARNESS.parents[1],self.root/('real-'+str(enabled)),'base',
                    image_id='sha256:'+'a'*64, checkpoint_storage=dict(system='agentsfs') if enabled else None)
                a=d.adapter
                self.assertFalse('AGENTFS_CHECKPOINT_STORAGE_CONFIG' in a.environment())
                early=[];launched=[]
                def run(argv,**kwargs):
                    early.append((str(argv[0]),dict(kwargs['env'])))
                    return types.SimpleNamespace(returncode=0,stdout='',stderr='')
                def launch(argv,**kwargs):
                    launched.append(dict(kwargs['env']))
                    raise StopBeforeNativeProcess()
                with patch('sys.platform','linux'), patch('subprocess.run',side_effect=run), \
                        patch('subprocess.Popen',side_effect=launch):
                    with self.assertRaises(StopBeforeNativeProcess):a.prepare(self.task)
                self.assertEqual([name for name,_ in early],['cp','mount'])
                self.assertTrue(all('AGENTFS_CHECKPOINT_STORAGE_CONFIG' not in env for _,env in early))
                self.assertEqual(len(launched),1)
                if enabled:
                    config=Path(launched[0]['AGENTFS_CHECKPOINT_STORAGE_CONFIG'])
                    self.assertTrue(config.is_file())
                    self.assertEqual(json.loads(config.read_text())['identity']['owner_epoch'],1)
                else:self.assertNotIn('AGENTFS_CHECKPOINT_STORAGE_CONFIG',launched[0])
                if a._log:a._log.close()

    def test_container_installs_context_shim_before_worker_start(self):
        self.helper()
        from methods.container_worker import ContainerWorker
        from events import EventLog
        def command(instance,argv,timeout=60):
            if argv[:3]==['docker','image','inspect']:
                return types.SimpleNamespace(stdout=json.dumps(['PATH=/usr/bin:/bin']))
            if argv[:2]==['docker','inspect']:
                return types.SimpleNamespace(stdout=json.dumps([dict(Mounts=[dict(Type='tmpfs',Destination='/tmp')])]))
            return types.SimpleNamespace(stdout='')
        with patch.object(ContainerWorker,'command',command):
            worker=ContainerWorker(HARNESS.parents[1],dict(artifact_dir='/owned/runtime',worker_command=['/owned/node/bin/node']),
                self.root/'container','sha256:'+'a'*64,dict(cwd='/app',model={},identity=dict(runId='r'),
                    checkpointStorage=dict(original='/original/bin/agentvfs-ctl',socket='/original/control.sock')),
                EventLog(self.root/'events.jsonl',dict(runId='r')),[],{},path_prefixes=['/original/bin'])
            worker.created=False
        self.assertTrue(worker.checkpoint_storage_ledger.is_file())
        config=json.loads((worker.layout/'controller/checkpoint-bin/config.json').read_text())
        self.assertEqual(config['ledger'],'/work/checkpoint-storage.jsonl')
        self.assertEqual(config['root'],'/app')
        self.assertTrue(worker.task_environment['PATH'].startswith('/opt/agentsfs-pi/controller/checkpoint-bin:/original/bin:'))
        self.assertNotIn('checkpointStorage',json.loads((worker.output/'worker-config.json').read_text()))

    def test_report_projects_only_declared_small_observer_ledgers(self):
        h=self.helper(); config=self.config('report')
        h.sample_before(config,dict(sequence=1))
        from reporting import trial_data, metric_rows
        manifest=dict(system='branchfs',checkpoint_storage=h.manifest_record(True,'branchfs',[config['ledger']]))
        data=trial_data(HARNESS.parents[1],self.root,manifest)
        observations=data['checkpoint_storage']['observations']
        self.assertEqual(len(observations),1)
        self.assertEqual(observations[0]['logical_bytes']['value'],5)
        metrics=list(metric_rows(data['checkpoint_storage']))
        self.assertTrue(any(row['metric'].endswith('collection_wall_ns') and row['value'] is not None for row in metrics))

    def test_source_binding_includes_node_companion(self):
        self.helper()
        from agentsfs_setup import firstparty_source_files
        self.assertIn(HARNESS/'checkpoint_storage.mjs',firstparty_source_files(HARNESS.parents[1]))

    def test_on_rejects_external_crab_before_task_entry(self):
        self.helper()
        from native_environment import owned_crab_runtime
        with self.assertRaisesRegex(ValueError,'fresh owned'):
            with owned_crab_runtime(HARNESS.parents[1],self.root/'crab',{},start_daemon=False,
                checkpoint_storage=dict(workdir='/app',task_identity='t')):self.fail('task admitted')

    def test_frozen_row_carries_only_explicit_new_flag(self):
        self.helper(); import batch
        plan=self.root/'plan.json';plan.write_text('{}')
        base=dict(identity='t',system='nocp')
        old=batch.Batch(plan,self.root/'ledger',[(base,self.root/'out',{})],{})
        self.assertNotIn('checkpoint_storage_scan',old.binding['rows'][0])
        new=batch.Batch(plan,self.root/'ledger2',[(dict(base,checkpoint_storage_scan=True),self.root/'out',{})],{})
        self.assertIs(new.binding['rows'][0]['checkpoint_storage_scan'],True)


class ContextShimTests(ObserverFixture):
    def node(self):
        node=shutil.which('node')
        if not node:self.skipTest('existing Node is unavailable; no installation')
        return node

    def shim(self, body):
        h=self.helper(); native=self.root/'original-ctl'
        native.write_text('#!'+sys.executable+'\n'+body);native.chmod(0o700)
        ledger=self.root/'samples.jsonl'
        entry=h.install_context_shim(self.root/'shim',node=self.node(),original=native,
            root=self.task,ledger=ledger,identity=dict(run_id='r',incarnation='startup'),socket='/expected.sock')
        return entry,ledger

    def test_node_and_host_agree_for_hardlinks_and_symlinks(self):
        os.link(self.task/'a',self.task/'hard')
        outside=self.root/'outside';outside.write_bytes(b'x'*20000)
        (self.task/'link').symlink_to(outside)
        expected=self.helper().collect_directory(self.task)
        entry,ledger=self.shim('import sys\nsys.exit(0)\n')
        result=subprocess.run([str(entry),'--sock','/expected.sock','checkpoint'],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        actual=json.loads(ledger.read_text())
        for key in ('logical_bytes','allocated_bytes','files','directories','status'):
            self.assertEqual(actual[key],expected[key],key)

    def test_checkpoint_counts_before_one_original_call_and_status_passes_through(self):
        entry,ledger=self.shim('import sys\nprint("native:"+"|".join(sys.argv[1:]))\nsys.exit(7)\n')
        cp=subprocess.run([str(entry),'--sock','/expected.sock','checkpoint','label'],capture_output=True,text=True)
        self.assertEqual(cp.returncode,7);self.assertEqual(cp.stdout,'native:--sock|/expected.sock|checkpoint|label\n')
        rows=ledger.read_text().splitlines();self.assertEqual(len(rows),1)
        self.assertEqual(json.loads(rows[0])['logical_bytes'],5)
        cp=subprocess.run([str(entry),'--sock','/expected.sock','status'],capture_output=True,text=True)
        self.assertEqual(cp.returncode,7);self.assertEqual(ledger.read_text().splitlines(),rows)

    def test_termination_during_async_scan_never_delegates_later(self):
        # Large directory walk yields to the event loop; a TERM cannot be starved
        # by synchronous stat recursion and then accidentally launch the save.
        entry,ledger=self.shim('from pathlib import Path\nPath('+repr(str(self.root/'called'))+').touch()\n')
        for i in range(8000):(self.task/str(i)).touch()
        p=subprocess.Popen([str(entry),'--sock','/expected.sock','checkpoint'])
        import time
        time.sleep(.04);p.terminate();p.wait(timeout=5)
        self.assertFalse((self.root/'called').exists())


    def test_signal_after_delegate_launch_drains_child_and_preserves_signal(self):
        child_pid=self.root/'child-pid'
        entry,ledger=self.shim('import os,time\nfrom pathlib import Path\nPath('+repr(str(child_pid))+').write_text(str(os.getpid()))\ntime.sleep(60)\n')
        p=subprocess.Popen([str(entry),'--sock','/expected.sock','checkpoint'])
        import time
        deadline=time.monotonic()+5
        while not child_pid.exists() and time.monotonic()<deadline:time.sleep(.01)
        self.assertTrue(child_pid.exists())
        pid=int(child_pid.read_text());p.terminate();code=p.wait(timeout=5)
        with self.assertRaises(ProcessLookupError):os.kill(pid,0)
        self.assertEqual(code,-15)

    def test_cancelled_wrapper_cannot_succeed_when_delegate_traps_term(self):
        child_pid=self.root/'trap-child-pid'
        entry,ledger=self.shim('import os,signal,sys,time\nfrom pathlib import Path\n'
            'signal.signal(signal.SIGTERM,lambda *_:sys.exit(0))\n'
            'Path('+repr(str(child_pid))+').write_text(str(os.getpid()))\ntime.sleep(60)\n')
        p=subprocess.Popen([str(entry),'--sock','/expected.sock','checkpoint'])
        import time
        deadline=time.monotonic()+5
        while not child_pid.exists() and time.monotonic()<deadline:time.sleep(.01)
        self.assertTrue(child_pid.exists())
        pid=int(child_pid.read_text());p.terminate();code=p.wait(timeout=5)
        with self.assertRaises(ProcessLookupError):os.kill(pid,0)
        self.assertEqual(code,-15)


if __name__=='__main__':unittest.main()
