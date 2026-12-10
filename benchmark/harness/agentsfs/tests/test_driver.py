import importlib.util
import hashlib
from pathlib import Path
import unittest
import tempfile
import os
import sys
import json
import stat
from types import SimpleNamespace
from unittest import mock

PATH = Path(__file__).resolve().parents[1] / 'driver.py'
sys.path.insert(0, str(PATH.parent.parent))
spec = importlib.util.spec_from_file_location('agentsfs_pi_driver', PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class Adapter:
    def __init__(self, config, output):
        self.config=config; self.root=Path(output); self.workspace=self.root/'mnt'; self.socket=Path('/tmp/owned.sock');self.run_id='run';self.timeout=600;self.operations=[]
    def _rpc(self, op):self.operations.append(op);return {'completed_sequence':3}
    def save(self, identifier):self.operations.append(('existing-save',identifier));return {'generation':3}

class ContractTests(unittest.TestCase):
    def test_kernel_identity_is_read_once_and_reused_by_policy_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(Path, 'read_bytes', return_value=b'actual-notes') as reader:
                driver = module.AgentSfsDriver(
                    PATH.parents[3], Path(directory)/'native', 'persistent',
                    image_id='sha256:immutable')
            reader.assert_called_once_with()
            adapter = driver.adapter
            adapter.root.mkdir()
            adapter.metrics.write_text(json.dumps({'checkpoint_events': []}))
            with mock.patch.object(Path, 'read_bytes', side_effect=AssertionError('per-tool kernel read')):
                for _ in range(2):
                    proof = adapter.validate_policy_evidence()
                    self.assertEqual(proof['kernel_notes_sha256'],
                                     hashlib.sha256(b'actual-notes').hexdigest())
                    self.assertTrue(proof['kernel_release'])

    def test_initial_root_is_preserved_before_owner_and_restore_root_is_untouched(self):
        class PreparingAdapter(Adapter):
            def __init__(self, *args):
                super().__init__(*args); self.owner_epoch = 0; self.seen = []
            def prepare(self, source):
                self.workspace.mkdir(parents=True)
                return self._start_owner()
            def _start_owner(self):
                self.seen.append(stat.S_IMODE(self.workspace.stat().st_mode))
                self.owner_epoch += 1
                return self.workspace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); source = root/'source'; source.mkdir(); source.chmod(0o775)
            driver = module.AgentSfsDriver('/unused',root/'native','base',image_id='sha256:immutable',
                                          adapter_factory=PreparingAdapter)
            previous = os.umask(0o077)
            try:
                workspace = driver.adapter.prepare(source)
            finally:
                os.umask(previous)
            self.assertEqual(driver.adapter.seen, [0o775])
            from workspace_metadata import preserve_root
            with mock.patch('workspace_metadata.os.chown') as chown, \
                 mock.patch.object(Path, 'chmod') as chmod:
                preserve_root(source, workspace)
            chown.assert_not_called(); chmod.assert_not_called()
            for mode in (0o700, 0o775):
                workspace.chmod(mode)
                driver.adapter._start_owner()
                self.assertEqual(driver.adapter.seen[-1], mode)
                self.assertEqual(stat.S_IMODE(workspace.stat().st_mode), mode)
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)

    def test_restore_correctness_retains_unmodified_baseline_routing_diagnostic(self):
        root = PATH.parents[3]
        with tempfile.TemporaryDirectory() as directory:
            driver = module.AgentSfsDriver(root,Path(directory)/'native','base',image_id='sha256:immutable')
            adapter = driver.adapter; adapter.points['point'] = 1
            manifests = adapter.state/'generations'; manifests.mkdir(parents=True)
            route = dict(operation='add',scope='file',path='build/output.so',owner='sidecar')
            (manifests/'1.json').write_text(json.dumps(dict(committed_routes=[route])))
            before = dict(root_metadata=dict(uid=501,gid=20,mode=0o775),entries={'original-input':dict(mode=0o644,sha256='original'),
                                   'build/output.so':dict(mode=0o755,sha256='compiled')})
            baseline = adapter.recovery_oracle('point',before,before)
            self.assertFalse(baseline['passed'])
            self.assertFalse(baseline['routing_conformance']['qualified'])
            result = driver.recovery_oracle('point',before,before)
            self.assertTrue(result['passed'])
            self.assertEqual(result['baseline_oracle'],baseline)
            self.assertEqual(result['task_declared_regeneration_conformance'],baseline['routing_conformance'])
            self.assertEqual(result['native_route_evidence']['actual_target_routes'],[route])
            for mutation in ('missing-input','missing-install','changed','extra','root-mode','root-uid','root-gid','missing-root'):
                with self.subTest(mutation=mutation):
                    expected = json.loads(json.dumps(before)); actual = json.loads(json.dumps(before))
                    if mutation=='missing-input': del actual['entries']['original-input']
                    elif mutation=='missing-install': expected['entries']['.agentsfs-state/install-0/original.py']=dict(sha256='seed')
                    elif mutation=='changed': actual['entries']['original-input']['sha256']='tampered'
                    elif mutation.startswith('root-'):actual['root_metadata'][mutation[5:]]+=1
                    elif mutation=='missing-root':actual.pop('root_metadata')
                    else: actual['entries']['extra']=dict(sha256='extra')
                    self.assertFalse(driver.recovery_oracle('point',expected,actual)['passed'])
            adapter.approved_regenerable_paths=['build/output.so']
            missing = dict(root_metadata=before['root_metadata'],entries={'original-input':before['entries']['original-input']})
            result = driver.recovery_oracle('point',before,missing)
            self.assertTrue(result['passed']); self.assertTrue(result['baseline_oracle']['passed'])
            self.assertEqual(adapter.approved_regenerable_paths,['build/output.so'])

    def test_checkpoint_root_metadata_is_bound_to_the_actual_frozen_layer(self):
        with tempfile.TemporaryDirectory() as directory:
            driver=module.AgentSfsDriver(PATH.parents[3],Path(directory)/'native','base',image_id='sha256:immutable')
            frozen=driver.adapter.base/'u4';frozen.mkdir(parents=True);frozen.chmod(0o775)
            from workspace_metadata import root_metadata
            expected=root_metadata(frozen);point=dict(native_checkpoint=dict(frozen_upper_path=str(frozen)))
            self.assertEqual(driver.validate_checkpoint_root(point,expected),expected)
            frozen.chmod(0o700)
            with self.assertRaisesRegex(ValueError,'root metadata differs'):
                driver.validate_checkpoint_root(point,expected)

    def test_four_arms_change_only_declared_native_factors(self):
        expected={'persistent':('persistent','base'),'observe':('observe','base'),'base':('dynamic','base'),'opt':('dynamic','opt')}
        for arm,(mode,schedule) in expected.items():
            driver=module.AgentSfsDriver('/unused','/owned',arm,image_id='sha256:immutable',adapter_factory=Adapter)
            self.assertEqual(driver.adapter.config['agentfs_policy_mode'],mode)
            self.assertEqual(driver.adapter.config['agentfs_schedule'],schedule)
            key=driver.allocate_execution_key()
            bridge=driver.bridge_config('actual-container')
            self.assertEqual(bridge['nativeExecutionKey'],key)
            self.assertEqual(bridge['workspaceRoot'],'/owned/mnt')
            self.assertEqual(bridge['containerWorkspace'],'/app')
            driver.before_request()
            self.assertEqual(driver.adapter.operations,[] if arm=='opt' else ['flush'])
            driver.seal_recovery_point('point')
            self.assertEqual(driver.adapter.operations[-1],('existing-save','point'))
    def test_explicit_tool_paths_use_subclass_environment_without_global_mutation(self):
        class EnvironmentAdapter(Adapter):
            def environment(self):
                return {"PATH": "/existing", "KEEP": "value"}
        with tempfile.TemporaryDirectory() as directory:
            tools = {}
            for name in ["checkpoint", "policy", "restore"]:
                path = Path(directory) / name
                path.write_text("#!/bin/sh\nexit 0\n")
                path.chmod(0o700)
                tools[name] = str(path.resolve())
            before = dict(os.environ)
            driver = module.AgentSfsDriver('/unused', '/owned', 'base', image_id='sha256:immutable',
                                         adapter_factory=EnvironmentAdapter, tool_paths=tools)
            env = driver.adapter.environment()
            self.assertEqual(env["AGENTFS_OPENCLAW_SANDBOX_IDENTITY_PROFILE"], "session-key-v1")
            self.assertEqual(env["AGENTFS_POLICY_TOOL"], tools["policy"])
            self.assertEqual(env["AGENTFS_CHECKPOINT_TOOL"], tools["checkpoint"])
            self.assertEqual(env["AGENTFS_RESTORE_BIN"], tools["restore"])
            self.assertEqual(env["PATH"], str(Path(directory).resolve()) + os.pathsep + "/existing")
            self.assertEqual(dict(os.environ), before)
            self.assertNotIn("environment", driver.adapter.__dict__)

    def test_proxy_close_failure_still_attempts_native_cleanup_and_preserves_both(self):
        class FailedProxy:
            def close(self):
                raise RuntimeError("proxy drain failed")
        class FailedAdapter(Adapter):
            def close(self):
                self.operations.append("native-close")
                raise ValueError("native unmount failed")
        driver=module.AgentSfsDriver('/unused','/owned','base',image_id='sha256:immutable',adapter_factory=FailedAdapter)
        driver.proxy=FailedProxy()
        with self.assertRaises(module.CleanupErrors) as caught:
            driver.close()
        self.assertEqual(driver.adapter.operations,["native-close"])
        self.assertEqual([phase for phase,error in caught.exception.failures],["proxy","native_adapter"])
        self.assertIsInstance(caught.exception.failures[1][1],ValueError)

    def test_close_interrupt_reaches_outer_coordinator_after_native_and_relay(self):
        from resource_collection import close_runtime
        for kind in (KeyboardInterrupt,SystemExit):
            with self.subTest(kind=kind):
                calls=[];original=kind('proxy close interrupted')
                def proxy_close():calls.append('proxy');raise original
                def native_close():calls.append('native');raise ValueError('adapter cleanup failed')
                driver=module.AgentSfsDriver.__new__(module.AgentSfsDriver)
                driver.proxy=SimpleNamespace(close=proxy_close)
                driver.adapter=SimpleNamespace(close=native_close)
                with self.assertRaises(kind) as caught:
                    close_runtime((('driver',driver.close),('relay',lambda:calls.append('relay'))))
                self.assertIs(caught.exception,original)
                self.assertEqual(calls,['proxy','native','relay'])
                self.assertEqual(original.runtime_cleanup['state'],'failed')
                self.assertIn('adapter cleanup failed',str(original.runtime_cleanup['errors']))
                self.assertIn('relay',original.runtime_cleanup['completed_operations'])
                self.assertIsNotNone(driver.proxy)

    def test_proxy_constructor_rollback_failure_reaches_factory_receipt(self):
        from audited_runner import method_driver
        proxy_spec=importlib.util.spec_from_file_location('factory_projection_proxy',PATH.with_name('scope_proxy.py'))
        proxy_module=importlib.util.module_from_spec(proxy_spec);proxy_spec.loader.exec_module(proxy_module)
        class PreparedAdapter(Adapter):
            def prepare(self,source):self.operations.append('prepare');return self.workspace
            def close(self):self.operations.append('close')
        def factory(*args,**kwargs):return proxy_module.ScopeProxy(*args,**kwargs,rpc=lambda *_:{'ok':True})
        with tempfile.TemporaryDirectory(prefix='afs-',dir='/tmp') as directory:
            root=Path(directory);source=root/'source';source.mkdir()
            driver=module.AgentSfsDriver('/unused',root/'native','base',image_id='sha256:immutable',
                adapter_factory=PreparedAdapter,proxy_factory=factory)
            driver.proxy_path=root/'proxy.sock';events=SimpleNamespace()
            original=PermissionError('proxy chmod failed')
            with mock.patch('agentsfs.driver.AgentSfsDriver',return_value=driver), \
                 mock.patch('agentsfs_setup.inspect_agentfs',return_value=dict(ready=True,tools={})), \
                 mock.patch.object(Path,'chmod',side_effect=original), \
                 mock.patch.object(Path,'unlink',side_effect=OSError('owned socket unlink failed')):
                with self.assertRaises(module.CleanupErrors) as caught:
                    method_driver(root,root/'trial',dict(system='agentsfs',workspace=str(source),workdir='/app',
                        image='sha256:immutable'),{},events)
            self.assertIs(caught.exception.__cause__,original)
            self.assertIsNone(driver.proxy)
            self.assertEqual(driver.adapter.operations,['prepare','close','close'])
            receipt=events.native_initialization_cleanup
            self.assertEqual(receipt['state'],'failed')
            self.assertIn('owned socket unlink failed',str(receipt['errors']))
            self.assertEqual(caught.exception.native_initialization_cleanup,receipt)
            # This is the exact existing run/replay consumer projection.
            consumer_errors=[dict(resource=row['resource'],error=str(row['error'])) for row in receipt['errors']]
            self.assertIn('owned socket unlink failed',str(consumer_errors))

    def test_proxy_prepare_failure_closes_prepared_native_adapter(self):
        class PreparedAdapter(Adapter):
            def prepare(self, source):
                self.operations.append("native-prepare")
                return self.workspace
            def close(self):
                self.operations.append("native-close")
        def failed_proxy(*args,**kwargs):
            raise RuntimeError("proxy socket failed")
        driver=module.AgentSfsDriver('/unused','/owned','base',image_id='sha256:immutable',adapter_factory=PreparedAdapter,proxy_factory=failed_proxy)
        with self.assertRaisesRegex(RuntimeError,"proxy socket failed"):
            driver.prepare('/source')
        self.assertEqual(driver.adapter.operations,["native-prepare","native-close"])

    def test_driver_proxy_failure_keeps_original_and_native_cleanup_error(self):
        proxy_spec = importlib.util.spec_from_file_location('driver_failure_proxy', PATH.with_name('scope_proxy.py'))
        proxy_module = importlib.util.module_from_spec(proxy_spec)
        proxy_spec.loader.exec_module(proxy_module)

        class FailedAdapter(Adapter):
            def prepare(self, source):
                self.operations.append('native-prepare')
                return self.workspace
            def close(self):
                self.operations.append('native-close')
                raise ValueError('native unmount failed')

        def proxy_factory(*args, **kwargs):
            return proxy_module.ScopeProxy(*args, **kwargs, rpc=lambda *_: {'ok': True})

        with tempfile.TemporaryDirectory(prefix='afs-', dir='/tmp') as directory:
            driver = module.AgentSfsDriver('/unused', Path(directory)/'native', 'base',
                image_id='sha256:immutable', adapter_factory=FailedAdapter, proxy_factory=proxy_factory)
            driver.proxy_path = Path(directory)/'proxy.sock'
            with mock.patch.object(Path, 'chmod', side_effect=PermissionError('proxy chmod failed')), \
                 mock.patch.object(Path, 'unlink', side_effect=OSError('proxy unlink failed')):
                with self.assertRaises(module.CleanupErrors) as caught:
                    driver.prepare('/source')
            self.assertIn('proxy chmod failed', str(caught.exception))
            self.assertIn('proxy unlink failed', str(caught.exception))
            self.assertIn('native unmount failed', str(caught.exception))
            self.assertIsNone(driver.proxy)
            self.assertEqual(driver.adapter.operations, ['native-prepare', 'native-close'])

    def test_driver_proxy_interrupt_keeps_native_cleanup_and_reraises(self):
        original = KeyboardInterrupt('proxy constructor interrupted')

        class FailedAdapter(Adapter):
            def prepare(self, source):
                return self.workspace
            def close(self):
                self.operations.append('native-close')
                raise ValueError('native cleanup failed')

        def failed_proxy(*_args, **_kwargs):
            raise original

        driver = module.AgentSfsDriver('/unused', '/owned', 'base', image_id='sha256:immutable',
            adapter_factory=FailedAdapter, proxy_factory=failed_proxy)
        with self.assertRaises(KeyboardInterrupt) as caught:
            driver.prepare('/source')
        self.assertIs(caught.exception, original)
        self.assertIn('native cleanup failed', str(original.proxy_cleanup))
        self.assertEqual(driver.adapter.operations, ['native-close'])

    def test_incarnation_is_explicit(self):
        driver=module.AgentSfsDriver('/unused','/owned','base',image_id='sha256:immutable',adapter_factory=Adapter)
        with self.assertRaises(ValueError):driver.bridge_config('')
        with self.assertRaisesRegex(RuntimeError,'allocate_execution_key'):driver.bridge_config('container')
        first=driver.allocate_execution_key()
        second=driver.allocate_execution_key()
        self.assertNotEqual(first,second)
        self.assertEqual(driver.bridge_config('container')['nativeExecutionKey'],second)

class ResidentOwnerTests(unittest.TestCase):
    """The real resident adapter and service script (persistent mode: no kernel)."""

    def owner(self, directory, **options):
        import shutil
        repo = PATH.parents[3]
        driver = module.AgentSfsDriver(repo, Path(directory) / 'native', 'persistent', image_id='sha256:immutable', **options)
        adapter = driver.adapter
        shutil.copytree(repo / 'benchmark/harness/vm-scripts', adapter.runtime)
        for path in (adapter.state, adapter.base / 'upper', adapter.workspace):
            path.mkdir(parents=True)
        (adapter.base / '.agentfs-state').write_text(str(adapter.base / 'upper') + '\n')
        adapter.metrics.write_text('{}\n')
        adapter.owner_epoch = 1  # past the initial root preservation of prepare
        return adapter

    def test_the_adapter_reads_the_whole_metrics_document_while_its_owner_journals(self):
        #  every reader of adapter.metrics (the original adapter's
        # save, inspect and policy checks, and this driver) sees metrics.json
        # with the journal of the saves since the owner's last close.
        with tempfile.TemporaryDirectory(prefix='afs-') as directory:
            adapter = self.owner(directory)
            event = dict(generation=1, index=1, hot_success=True, executor='resident', frozen_upper_path='/x',
                         latency_ns=1, layer_size_bytes=None, controller_wait_ns=0, policy_apply_ns=0,
                         checkpoint_switch_ns=0, policy_migrated=0, policy_rejected=0, kernel_policy_stats={},
                         controller_telemetry={})
            adapter.metrics.with_suffix('.jsonl').write_text(json.dumps(event) + '\n')
            self.assertEqual(json.loads(adapter.metrics.read_text())['checkpoint_events'], [event])
            self.assertEqual(adapter.inspect()['native_checkpoint_events'], [event])
            self.assertEqual(str(adapter.environment()['AGENTFS_METRICS_FILE']), str(adapter.root / 'metrics.json'))
            self.assertEqual((adapter.root / 'metrics.json').read_text(), '{}\n')

    def test_the_owner_stop_leaves_the_journal_and_the_rows_end_seals_it(self):
        # f4: an in-process restore's owner stop no longer writes
        # metrics.json whole; the driver's stop or close at the row's end does,
        # once no owner runs.
        import time
        with tempfile.TemporaryDirectory(prefix='afs-') as directory:
            adapter = self.owner(directory)
            driver = SimpleNamespace(adapter=adapter)
            journal = adapter.metrics.with_suffix('.jsonl')
            event = dict(generation=1, index=1, hot_success=True, executor='resident', frozen_upper_path='/x',
                         latency_ns=1, layer_size_bytes=None, controller_wait_ns=0, policy_apply_ns=0,
                         checkpoint_switch_ns=0, policy_migrated=0, policy_rejected=0, kernel_policy_stats={},
                         controller_telemetry={})
            journal.write_text(json.dumps(event) + '\n')
            adapter._start_owner()
            try:
                self.assertIsNone(module.AgentSfsDriver.seal_metrics(driver))  # an owner runs: untouched
                self.assertTrue(journal.exists())
            finally:
                adapter._stop()
            self.assertTrue(journal.exists())  # the owner's own stop left it
            self.assertEqual((adapter.root / 'metrics.json').read_text(), '{}\n')
            self.assertTrue(module.AgentSfsDriver.seal_metrics(driver))
            self.assertFalse(journal.exists())
            self.assertEqual(json.loads((adapter.root / 'metrics.json').read_text())['checkpoint_events'], [event])

    def test_the_owner_stops_without_waiting_for_select_timeouts_or_sleep_ticks(self):
        #  SIGTERM to reaped took 464 ms: two 0.2 s select
        # timeouts in the service loop and Popen.wait's sleep loop.
        with tempfile.TemporaryDirectory(prefix='afs-') as directory:
            adapter = self.owner(directory)
            adapter._start_owner()
            try:
                self.assertIsInstance(adapter.process, module.OwnerProcess)
                adapter._rpc('status')
                owner = adapter.process
                adapter._stop()
                self.assertEqual(owner.returncode, 0)
                self.assertLess(owner.signalled_ns, owner.reaped_ns)
                events = [json.loads(line)['event'] for line in (adapter.state / 'service-events.jsonl').read_text().splitlines()]
                # The owner's own drain flush still precedes its close.
                self.assertEqual(events[-3:], ['shutdown_started', 'flush', 'shutdown_completed'])
                self.assertFalse(adapter.socket.exists())
            finally:
                if adapter.process is not None and adapter.process.poll() is None:
                    adapter.process.kill(); adapter.process.wait()


    def test_the_owner_says_when_it_listens_with_its_startup_marks_and_a_status_reply_still_decides(self):
        #  the wait for the owner blocked in 50 ms sleeps between looks
        # at its socket.
        import time
        with tempfile.TemporaryDirectory(prefix='afs-') as directory:
            adapter = self.owner(directory)
            calls = []
            original = adapter._rpc
            adapter._rpc = lambda op, **fields: (calls.append(op), original(op, **fields))[1]
            started = time.monotonic_ns()
            adapter._start_owner()
            try:
                self.assertEqual(calls, ['status'])  # readiness is still the status reply
                (row,) = adapter.owner_start['timeline']['call']
                self.assertEqual(row[0], 'owner_ready_ns')
                self.assertLessEqual(started, row[1])
                rows = adapter.owner_start['timeline']['owner_ready_ns']
                self.assertEqual([name for name, *_ in rows], ['owner_start_launch_ns', 'owner_start_import_ns',
                    'owner_start_controller_load_ns', 'owner_start_serve_ns', 'owner_start_notify_ns'])
                marks = [row[1]] + [mark for _, first, last in rows for mark in (first, last)] + [row[2]]
                self.assertEqual(marks, sorted(marks))
                self.assertNotIn('values', adapter.owner_start)  # persistent: no controller startup writes
                restarted = dict(adapter.owner_start)
            finally:
                adapter._stop()
            self.assertEqual(restarted['timeline']['call'][0][0], 'owner_ready_ns')

    def test_a_controller_cgroup_owner_is_placed_by_a_shell_before_the_service_runs(self):
        # The Python exec-in-cgroup wrapper cost another interpreter start
        # at every owner start.
        with tempfile.TemporaryDirectory(prefix='afs-') as directory:
            cgroup = Path(directory) / 'cgroup'; cgroup.mkdir(); (cgroup / 'cgroup.procs').write_text('')
            adapter = self.owner(directory, controller_cgroup_path=cgroup)
            adapter._start_owner()
            try:
                pid = adapter.process.pid
                self.assertEqual(int((cgroup / 'cgroup.procs').read_text()), pid)
                command = Path('/proc', str(pid), 'cmdline').read_bytes().split(b'\0')
                self.assertTrue(command[1].endswith(b'agentfs_controller_service.py'), command)
                self.assertIsNotNone(adapter.owner_start)
            finally:
                adapter._stop()


class InPlaceRestoreTests(unittest.TestCase):
    """: an in-place restore keeps this run's drained sandbox and its
    proxy; the owner stop and the managed restore are the original ones."""

    def driver(self, root, containers):
        import subprocess
        class Native(Adapter):
            def __init__(self, *args):
                super().__init__(*args); self.points={'cp':4}; self.runtime=self.root/'runtime'; self.base=self.root/'base'
            def _stop(self, deadline=None): self.operations.append('owner-stop')
            def restore(self, identifier): self.operations.append(('original-restore', identifier)); return {'id': identifier}
            def restart_after_restore(self): self.operations.append('owner-start'); return {'owner_epoch': 2}
            def _run(self, argv, **kwargs):
                argv=[str(value) for value in argv]; self.operations.append(argv[:2] if argv[0]=='docker' else ('managed', argv[-5:]))
                if argv[:2]==['docker','ps']: return subprocess.CompletedProcess(argv,0,' '.join(c['Id'] for c in containers),'')
                if argv[:2]==['docker','inspect']: return subprocess.CompletedProcess(argv,0,json.dumps(containers),'')
                return subprocess.CompletedProcess(argv,0,'{"restored": true}','')
        driver=module.AgentSfsDriver('/unused',root,'base',image_id='sha256:immutable',adapter_factory=Native)
        driver.proxy=mock.Mock()
        return driver

    def mounts(self, *matches):
        return dict(contract='foreign-workspace-mounts-v1',matches=[dict(pid=pid,comm='sleep',cgroup=cgroup,mount_points=['/app'])
                                                                    for pid,cgroup in matches])

    def test_the_drained_sandbox_and_proxy_stay_and_any_other_live_sandbox_refuses(self):
        #  the other live sandboxes come from /proc (foreign_mounts,
        # with the drain's device and cgroup), not from docker ps/inspect.
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'native'
            driver=self.driver(root,[])
            drained=dict(container_id='kept',mountpoint=str(root/'mnt'),device='0:53',cgroup='/system.slice/docker-kept.scope')
            proxy=driver.proxy
            with mock.patch('methods.mount_references.foreign_mounts',return_value=self.mounts()) as check:
                receipt=driver.restore('cp',drained=drained)
            check.assert_called_once_with('0:53','/system.slice/docker-kept.scope')
            self.assertIs(driver.proxy,proxy); proxy.close.assert_not_called()
            self.assertEqual(driver.adapter.operations,['owner-stop',('managed',['restore','--target-gen','4','--mode','safe'])])
            self.assertEqual((receipt['generation'],receipt['native_managed_restore'],receipt['sandbox']),(4,{'restored':True},'drained in place'))
            self.assertEqual(receipt['mount_check'],self.mounts())
            driver.restart_owner_after_restore()
            self.assertEqual(driver.adapter.operations[-1],'owner-start'); self.assertIs(driver.proxy,proxy)
            for other,mounts,error in ((drained,self.mounts((500,'/system.slice/docker-gone.scope')),'other live sandboxes: sleep\\(500\\)'),
                                       (dict(drained,mountpoint='/other'),self.mounts(),'another mount'),
                                       ({k:v for k,v in drained.items() if k!='device'},self.mounts(),'lacks the workspace device')):
                with self.subTest(error=error):
                    driver=self.driver(root,[])
                    with mock.patch('methods.mount_references.foreign_mounts',return_value=mounts), \
                            self.assertRaisesRegex(RuntimeError,error):
                        driver.restore('cp',drained=other)
                    self.assertNotIn('owner-stop',driver.adapter.operations)

    def test_a_managed_restores_parts_come_from_its_marks_and_bad_marks_only_leave_it_undivided(self):
        # Plan D16. A timing record never fails a restore.
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'marks.json'
            self.assertEqual(module.native_restore_timeline(path,100,200),(None,None,'native_restore_timeline_unavailable'))
            write=lambda marks,**extra:path.write_text(json.dumps(dict(marks=marks,**extra)))
            write([['entered',110],['prepared',120],['layers_switched',150],['contracts_replayed',170]],costs=dict(prepared=1))
            rows,costs,reason=module.native_restore_timeline(path,100,200)
            self.assertEqual(rows,[['native_launch_ns',100,110],['native_prepare_ns',110,120],['native_switch_layers_ns',120,150],
                                   ['native_contracts_ns',150,170],['native_exit_ns',170,200]])
            self.assertEqual((costs,reason),(dict(prepared=1),None))
            for bad in ([['entered',90]],[['entered',210]],[['entered',120],['prepared',110]],[['unknown',110]],[['entered']],'x'):
                write(bad)
                self.assertEqual(module.native_restore_timeline(path,100,200),(None,None,'native_restore_timeline_invalid'),bad)
            path.write_text('{')
            self.assertEqual(module.native_restore_timeline(path,100,200)[2],'native_restore_timeline_unavailable')

    def test_a_bridge_rebind_is_divided_by_the_owners_own_registration_stamps(self):
        with tempfile.TemporaryDirectory() as directory:
            events=Path(directory)/'service-events.jsonl'
            self.assertEqual(module.bridge_rebind_timeline(events,100,200),dict(missing='registration_event_missing'))
            rows=[dict(event='incarnation_registered',started_monotonic_ns=10,completed_monotonic_ns=20),
                  dict(event='incarnation_revalidated',started_monotonic_ns=120,completed_monotonic_ns=170,costs=dict(fsyncs=3)),
                  dict(event='save_completed')]
            events.write_text(''.join(json.dumps(row)+'\n' for row in rows))
            self.assertEqual(module.bridge_rebind_timeline(events,100,200),dict(
                timeline=dict(call=[['bridge_rebind_request_ns',100,120],['bridge_rebind_register_ns',120,170],['bridge_rebind_reply_ns',170,200]]),
                values=dict(bridge_rebind_register_costs=dict(fsyncs=3))))
            # An older owner's registration, before this rebind, does not divide it.
            self.assertEqual(module.bridge_rebind_timeline(events,300,400),dict(missing='registration_event_missing'))

    def test_the_receipt_times_the_check_the_owner_stop_and_the_managed_restore_on_one_clock(self):
        #  each part of the driver's call is marked on the harness's
        # monotonic clock; duration_ns stays the managed restore command's wall time.
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'native'
            driver=self.driver(root,[])
            ticks=iter(range(1000,2000,10))
            with mock.patch('time.monotonic_ns',lambda:next(ticks)), \
                    mock.patch('methods.mount_references.foreign_mounts',return_value=self.mounts()):
                receipt=driver.restore('cp',drained=dict(container_id='kept',mountpoint=str(root/'mnt'),device='0:53',cgroup='/c'))
            (check,stop,native)=receipt['timeline']['call']
            self.assertEqual([row[0] for row in (check,stop,native)],['mount_check_ns','owner_stop_ns','native_restore_ns'])
            marks=[mark for row in (check,stop,native) for mark in row[1:]]
            self.assertEqual(marks,sorted(marks))
            self.assertEqual(check[2],stop[1])
            self.assertEqual(receipt['duration_ns'],native[2]-native[1])
            # No marks: the managed restore stays whole, with the reason, and the restore stands.
            self.assertEqual(receipt['values'],dict(native_restore_ns_undivided='native_restore_timeline_unavailable'))

    def test_the_owner_stop_is_timed_as_flush_shutdown_and_exit_with_a_reaped_owner(self):
        #  the owner's process is an OwnerProcess; the stop's SIGTERM
        # and reap marks and the owner's own shutdown_completed event divide it.
        import subprocess
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'native'
            driver=self.driver(root,[])
            adapter=driver.adapter; adapter.state=root/'controller'; adapter.state.mkdir(parents=True)
            events=adapter.state/'service-events.jsonl'
            child=('import json,signal,sys,time\n'
                   'def done(*_):\n'
                   '    open(sys.argv[1],"a").write(json.dumps(dict(event="shutdown_completed",at_ns=time.monotonic_ns()))+"\\n"); sys.exit(0)\n'
                   'signal.signal(signal.SIGTERM,done); print("ready",flush=True)\n'
                   'while True: time.sleep(1)\n')
            adapter.process=module.OwnerProcess([sys.executable,'-c',child,str(events)],stdout=subprocess.PIPE)
            adapter.process.stdout.readline()
            def stop(deadline=None):
                adapter.operations.append('owner-stop'); adapter._rpc('flush')
                adapter.process.terminate(); adapter.process.wait(timeout=30); adapter.process.stdout.close()
            adapter._stop=stop
            with mock.patch('methods.mount_references.foreign_mounts',return_value=self.mounts()):
                receipt=driver.restore('cp',drained=dict(container_id='kept',mountpoint=str(root/'mnt'),device='0:53',cgroup='/c'))
            (check,owner,native)=receipt['timeline']['call']
            rows=receipt['timeline']['owner_stop_ns']
            self.assertEqual([row[0] for row in rows],['owner_stop_flush_ns','owner_stop_shutdown_ns','owner_stop_exit_ns'])
            marks=[owner[1]]+[mark for row in rows for mark in row[1:]]+[owner[2]]
            self.assertEqual(marks,sorted(marks))
            self.assertEqual((rows[0][2],rows[2][2]),(adapter.process.signalled_ns,adapter.process.reaped_ns))

    def test_a_bounded_owner_wait_returns_when_the_owner_exits_not_at_a_sleep_tick(self):
        # Popen.wait(timeout) polls with sleeps growing to 50 ms: a child exiting
        # after 120 ms was reaped at 163.5 ms. OwnerProcess waits on a pidfd.
        process=module.OwnerProcess(['/bin/sleep','0.12'])
        self.assertEqual(process.wait(timeout=5),0)
        self.assertIsNotNone(process.reaped_ns)
        process=module.OwnerProcess(['/bin/sleep','5'])
        try:
            with self.assertRaises(module.subprocess.TimeoutExpired):
                process.wait(timeout=0.05)
        finally:
            process.kill(); process.wait()

    def test_without_a_drain_the_original_restore_runs_after_the_proxy_stops(self):
        with tempfile.TemporaryDirectory() as directory:
            driver=self.driver(Path(directory)/'native',[]); proxy=driver.proxy
            self.assertEqual(driver.restore('cp'),{'id':'cp'})
            proxy.close.assert_called_once_with(); self.assertIsNone(driver.proxy)
            self.assertEqual(driver.adapter.operations,[('original-restore','cp')])


if __name__=='__main__':unittest.main()
