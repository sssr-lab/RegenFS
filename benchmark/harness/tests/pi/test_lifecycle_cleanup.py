"""Owned lifecycle failures must leave independent cleanup operations reachable."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import json
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from methods.container_worker import ContainerWorker
from methods.crab import Crab
from methods.crab_task import CrabTaskPlan, CrabTaskWorker
from resource_collection import close_runtime


class LifecycleCleanup(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.calls = []

    def failing_operation(self, name, error=None):
        def operation(*args, **kwargs):
            self.calls.append(name)
            raise error if error is not None else RuntimeError(name)
        return operation

    def container(self):
        worker = object.__new__(ContainerWorker)
        worker.created = True
        worker.create_attempted = False
        worker.control = worker.state = worker.output = self.root
        worker.name, worker.image, worker.container_id = 'owned', 'sha256:'+'a'*64, 'b'*64
        worker.events = SimpleNamespace(resources=None, identity={'runId':'run'}, emit=lambda *a,**k: None)
        worker.inspect = lambda: self.calls.append('inspect') or dict(Id=worker.container_id,
            Name='/owned', Image=worker.image, Config=dict(Labels={'agentsfs.pi.owner':'run'}))
        worker.tool_scopes = worker.task_resources = worker.thread = None
        worker.stop = threading.Event()
        worker.drain_events = lambda: self.calls.append('events')
        def shutdown(*args, **kwargs):
            self.calls.append('shutdown')
            (self.root/'controller-completed.json').write_text('{"exit_code":0}')
        worker.call = shutdown
        return worker

    def removed(self, argv, **kwargs):
        self.calls.append(tuple(argv))
        return SimpleNamespace(returncode=0, stderr='')

    def crab(self):
        bridge = object.__new__(Crab)
        bridge.events = SimpleNamespace(path=self.root/'events', emit=lambda *a,**k:None)
        bridge.engine = SimpleNamespace(storage_root=self.root)
        bridge.telemetry_path = None
        bridge.agent = SimpleNamespace(directory='/pi-control')
        bridge.quiesce = lambda: self.calls.append('quiesce') or dict(qualified=True)
        bridge.sandbox = SimpleNamespace(sandbox_id='owned', kill=lambda:self.calls.append('kill'),
            commands=SimpleNamespace(run=lambda **kw:self.calls.append('cat') or SimpleNamespace(returncode=0, stdout='')))
        bridge.network_guard = lambda:SimpleNamespace(close=lambda:self.calls.append('guard'))
        bridge.thread = bridge.tail_thread = None
        bridge.tail_stop = threading.Event()
        bridge.drain_events = lambda:self.calls.append('tail')
        return bridge

    def test_container_close_survives_shutdown_and_event_failure(self):
        worker = self.container()
        worker.call = self.failing_operation('shutdown failed')
        worker.events.emit = self.failing_operation('event failed')
        with patch('methods.container_worker.subprocess.run', side_effect=self.removed):
            with self.assertRaises(RuntimeError) as raised:
                worker.close()
        self.assertIn('shutdown failed', str(raised.exception))
        self.assertIn('event failed', str(raised.exception))
        self.assertFalse(worker.created)
        self.assertEqual(self.calls.count(('docker','rm','-f',worker.container_id)), 1)
        self.assertTrue(worker.stop.is_set())

    def test_tail_event_failure_does_not_skip_resource_end(self):
        worker = self.container()
        worker._drain_receipt = dict(qualified=True,cleanup_errors=[])
        worker.drain_events = self.failing_operation('tail unavailable')
        worker.task_resources = SimpleNamespace(before_remove=lambda **kw:self.calls.append('before-remove'),
            end=lambda:self.calls.append('resource-end'))
        with patch('methods.container_worker.subprocess.run', side_effect=self.removed):
            with self.assertRaisesRegex(RuntimeError,'tail unavailable'):
                worker.close()
        self.assertIn('resource-end', self.calls)
        self.assertIsNone(worker.task_resources)
        self.assertFalse(worker.created)

    def test_close_does_not_destroy_unverified_owner(self):
        worker = self.container()
        worker.inspect = lambda:dict(Id='c'*64,Name='/other',Image=worker.image,Config=dict(Labels={}))
        with patch('methods.container_worker.subprocess.run', side_effect=self.removed):
            with self.assertRaises(RuntimeError):worker.close()
        self.assertTrue(worker.created)
        self.assertFalse(any(isinstance(row,tuple) for row in self.calls))

    def test_successful_cleanup_keeps_external_operation_sequence(self):
        worker = self.container()
        with patch('methods.container_worker.subprocess.run', side_effect=self.removed):worker.close()
        self.assertEqual(self.calls,['shutdown','events','inspect',('docker','rm','-f',worker.container_id),'events'])
        self.calls.clear()
        bridge = self.crab()
        with patch('methods.crab.export_checkpoint_inventory', side_effect=lambda *a:self.calls.append('inventory')):
            bridge.close(before_kill=lambda proof:self.calls.append('endpoint'))
        self.assertEqual(self.calls,['quiesce','cat','cat','cat','inventory','endpoint','kill','guard','tail'])

    def test_crab_close_survives_diagnostic_emit_failure(self):
        bridge = self.crab()
        bridge.sandbox.commands.run = self.failing_operation('diagnostic failed')
        bridge.events.emit = self.failing_operation('event failed')
        bridge.sandbox.kill = self.failing_operation('kill failed')
        with patch('methods.crab.export_checkpoint_inventory', return_value=None):
            with self.assertRaises(RuntimeError) as raised:bridge.close()
        for reason in ('diagnostic failed','event failed','kill failed'):
            self.assertIn(reason,str(raised.exception))
        self.assertIn('guard',self.calls)
        self.assertTrue(bridge.tail_stop.is_set())
        self.assertIn('tail',self.calls)

    def test_diagnostic_sink_is_not_called_again_after_it_fails(self):
        bridge=self.crab()
        bridge.sandbox.commands.run=lambda **kw:SimpleNamespace(returncode=1)
        bridge.events.emit=self.failing_operation('event failed')
        with patch('methods.crab.export_checkpoint_inventory',return_value=None):
            with self.assertRaisesRegex(RuntimeError,'event failed'):bridge.close()
        self.assertEqual(self.calls.count('event failed'),3)
        self.assertIn('kill',self.calls);self.assertIn('guard',self.calls)

    def test_crab_interrupt_releases_remaining_owners(self):
        for kind in (KeyboardInterrupt,SystemExit):
            for phase in ('quiesce','diagnostic','kill','guard'):
                with self.subTest(kind=kind,phase=phase):
                    self.calls.clear();bridge=self.crab();original=kind('cancel '+phase)
                    operation=self.failing_operation(phase,original)
                    if phase=='quiesce':bridge.quiesce=operation
                    elif phase=='diagnostic':bridge.sandbox.commands.run=operation
                    elif phase=='kill':bridge.sandbox.kill=operation
                    else:bridge.network_guard=lambda:SimpleNamespace(close=operation)
                    with patch('methods.crab.export_checkpoint_inventory',return_value=None):
                        with self.assertRaises(kind) as raised:bridge.close()
                    self.assertIs(raised.exception,original)
                    self.assertIn('kill',self.calls);self.assertIn('guard',self.calls)
                    self.assertTrue(bridge.tail_stop.is_set());self.assertIn('tail',self.calls)
                    self.assertEqual(original.runtime_cleanup['state'],'failed')

    def test_crab_live_thread_after_bounded_join_is_not_closed(self):
        bridge=self.crab()
        bridge.thread=SimpleNamespace(join=lambda **kw:self.calls.append('join'),is_alive=lambda:True)
        with patch('methods.crab.export_checkpoint_inventory',return_value=None):
            with self.assertRaisesRegex(RuntimeError,'thread still alive'):bridge.close()
        self.assertFalse(bridge.closed)
        self.assertIn('guard',self.calls);self.assertIn('tail',self.calls)

    def test_live_tail_join_does_not_reacquire_tail_lock_and_remaining_owner_finishes(self):
        for kind in ('docker','crab'):
            with self.subTest(kind=kind):
                self.calls.clear();occupied=threading.Lock();occupied.acquire()
                def blocked_tail():
                    self.calls.append('unsafe-tail-lock-acquisition')
                    raise AssertionError('tail lock reacquisition attempted while thread alive')
                thread=SimpleNamespace(join=lambda **kw:self.calls.append(('join',kw['timeout'])),is_alive=lambda:True)
                if kind=='docker':
                    owner=self.container();owner._drain_receipt=dict(qualified=True,cleanup_errors=[])
                    owner.thread=thread;owner.lock=occupied;owner.drain_events=blocked_tail
                    owner.task_resources=SimpleNamespace(before_remove=lambda **kw:None,
                        end=lambda:self.calls.append('summary'))
                else:
                    owner=self.crab();owner.tail_thread=thread;owner.tail_lock=occupied;owner.drain_events=blocked_tail
                with patch('methods.container_worker.subprocess.run',side_effect=self.removed), \
                     patch('methods.crab.export_checkpoint_inventory',return_value=None):
                    receipt=close_runtime((('worker',owner.close),('remaining-owner',lambda:self.calls.append('remaining-owner'))))
                self.assertEqual(receipt['state'],'failed')
                self.assertIn('thread still alive',str(receipt['errors']))
                self.assertNotIn('unsafe-tail-lock-acquisition',self.calls)
                self.assertIn('remaining-owner',self.calls)
                self.assertEqual(self.calls.count(('join',3 if kind=='docker' else 5)),1)
                if kind=='docker':
                    self.assertIn('summary',self.calls);self.assertFalse(owner.created)
                else:self.assertFalse(owner.closed)
                occupied.release()

    def test_worker_interrupt_still_closes_native_and_relay(self):
        for kind in (KeyboardInterrupt,SystemExit):
            with self.subTest(kind=kind):
                self.calls.clear();original=kind('cancelled')
                with self.assertRaises(kind) as raised:
                    close_runtime((('worker',self.failing_operation('worker',original)),
                        ('native',self.failing_operation('native failed')),('relay',lambda:self.calls.append('relay'))))
                self.assertIs(raised.exception,original)
                self.assertEqual(self.calls,['worker','native failed','relay'])
                receipt=original.runtime_cleanup
                self.assertEqual(receipt['state'],'failed')
                self.assertEqual(receipt['completed_operations'],['relay'])
                self.assertEqual([row['resource'] for row in receipt['errors']],['worker','native'])

    def test_container_interrupt_closes_remaining_owners(self):
        worker=self.container();original=KeyboardInterrupt('cancelled shutdown')
        worker.call=self.failing_operation('shutdown',original)
        with patch('methods.container_worker.subprocess.run', side_effect=self.removed):
            with self.assertRaises(KeyboardInterrupt) as raised:worker.close()
        self.assertIs(raised.exception,original)
        self.assertFalse(worker.created)
        self.assertTrue(worker.stop.is_set())
        self.assertEqual(original.runtime_cleanup['state'],'failed')

    def test_cleanup_retry_preserves_failed_state(self):
        worker=object.__new__(CrabTaskWorker);worker.closed=False
        worker.events=SimpleNamespace(resources=None)
        worker.name='owned';worker.resources=SimpleNamespace(end=lambda:self.calls.append('summary'))
        worker.bridge=SimpleNamespace(close=self.failing_operation('kill failed'))
        with self.assertRaisesRegex(RuntimeError,'kill failed'):worker.close()
        self.assertFalse(worker.closed)
        worker.bridge.close=lambda **kw:self.calls.append('kill succeeds')
        worker.close()
        self.assertTrue(worker.closed)
        self.assertEqual(self.calls,['kill failed','summary','kill succeeds'])

    def test_container_preparation_keeps_original_interrupt_after_cleanup_error(self):
        original=KeyboardInterrupt('prepare cancelled')
        with patch.object(ContainerWorker,'_prepare',side_effect=original), \
             patch.object(ContainerWorker,'close',side_effect=RuntimeError('remove failed')):
            with self.assertRaises(KeyboardInterrupt) as raised:
                ContainerWorker(self.root,{},self.root/'container','sha256:'+'a'*64,{},SimpleNamespace(),[],{})
        self.assertIs(raised.exception,original)
        self.assertIn('remove failed',str(original.runtime_cleanup['errors']))

    def test_adopt_interrupt_closes_bridge_and_keeps_original(self):
        plan=object.__new__(CrabTaskPlan);plan.worker=plan.bridge=None
        plan.output=self.root;plan.spec=dict(workdir='/app');plan.events=SimpleNamespace()
        plan.resources=SimpleNamespace(end=lambda:self.calls.append('summary'))
        bridge=SimpleNamespace(close=lambda **kw:self.calls.append('kill'))
        original=SystemExit('describe interrupted')
        with patch('methods.crab_task.CrabTaskWorker',side_effect=original):
            with self.assertRaises(SystemExit) as raised:plan._adopt_bridge(bridge)
        self.assertIs(raised.exception,original)
        self.assertEqual(self.calls,['kill','summary'])
        self.assertEqual(original.runtime_cleanup['state'],'confirmed')

    def test_method_factory_preserves_constructor_cleanup_failure(self):
        from audited_runner import method_driver
        original=ValueError('constructor failed')
        original.native_initialization_cleanup=dict(state='failed',completed_operations=['guard'],
            errors=[dict(resource='native',error='constructor kill failed')])
        events=SimpleNamespace()
        source=self.root/'source';source.mkdir()
        driver=SimpleNamespace(prepare=self.failing_operation('prepare',original),
            close=lambda:self.calls.append('plan summary'))
        with patch('methods.contextfs.ContextFS',return_value=driver):
            with self.assertRaises(ValueError) as raised:
                method_driver(self.root,self.root/'trial',dict(system='contextfs',workspace=str(source),workdir='/app'),{},events)
        self.assertIs(raised.exception,original)
        self.assertEqual(events.native_initialization_cleanup['state'],'failed')
        self.assertEqual(events.native_initialization_cleanup['errors'],
            [dict(resource='native',error='constructor kill failed')])

    def test_plan_keeps_bridge_after_failed_destruction(self):
        plan=object.__new__(CrabTaskPlan);plan.worker=None
        bridge=SimpleNamespace(close=self.failing_operation('kill failed'));plan.bridge=bridge
        plan.resources=SimpleNamespace(end=lambda:self.calls.append('summary'))
        with self.assertRaisesRegex(RuntimeError,'kill failed'):plan.close()
        self.assertIs(plan.bridge,bridge)
        bridge.close=lambda **kw:self.calls.append('kill succeeds')
        plan.close()
        self.assertIsNone(plan.bridge)


class CrabConstruction(unittest.TestCase):
    setUp = LifecycleCleanup.setUp
    def construct(self, *, config=None, failure=None, kill_failure=False):
        calls=self.calls
        original=failure[1] if failure else None
        class Sandbox:
            def __init__(self, **kwargs):
                calls.append('allocate')
                self._closed=False
                self._sandbox_id='owned'
                self._engine=kwargs['engine']
                if failure and failure[0]=='sdk':raise original
            @property
            def sandbox_id(self):return self._sandbox_id
            def kill(self):
                # Fixed SDK shape: deletion errors are swallowed after _closed.
                if self._closed:return
                self._closed=True
                try:self._engine.runtime.delete(self._sandbox_id)
                except Exception:pass
                finally:
                    self._engine.unregister_upstream(self._sandbox_id)
                    self._engine.release_network_lease(self._sandbox_id)
                    self._engine._unregister_sandbox(self)
        class Agent:
            HOST_INSPECTOR_IGNORED_PATH_PREFIXES=[]
            HOST_INSPECTOR_IGNORE_PROCESS_RULES=[]
            def __init__(self,*args,**kwargs):pass
            def bind(self,sandbox,**kwargs):
                calls.append('bind')
                if failure and failure[0]=='bind':raise original
                return self
        def emit(*args,**kwargs):
            calls.append('ready')
            if failure and failure[0]=='ready':raise original
        def guard_close():calls.append('guard')
        def delete(sandbox_id):
            self.assertEqual(sandbox_id,'owned');calls.append('kill')
            if kill_failure:raise RuntimeError('kill failed')
        engine=SimpleNamespace(runtime=SimpleNamespace(name='runc',delete=delete),
            config=SimpleNamespace(enable_interceptor=True),storage_root=self.root,
            unregister_upstream=lambda sid:calls.append('unregister-upstream'),
            release_network_lease=lambda sid:calls.append('release-lease'),
            _unregister_sandbox=lambda sandbox:calls.append('unregister-sandbox'))
        events=SimpleNamespace(path=Path(tempfile.mkdtemp(dir=self.root))/'events',emit=emit)
        self.connected={}
        sdk=SimpleNamespace(Engine=SimpleNamespace(connect=lambda socket,**kw:calls.append('connect') or self.connected.update(kw) or engine),Sandbox=Sandbox)
        with patch.dict(sys.modules,crab=sdk),patch('methods.crab.source_receipt',return_value={}), \
             patch('methods.crab.agent_class',return_value=Agent):
            return Crab(self.root,'socket','image',config if config is not None else dict(model=dict(baseUrl='http://fixture/v1')),
                events,network_guard=lambda:SimpleNamespace(close=guard_close))

    def test_crab_constructor_ready_emit_failure_kills_owned_sandbox(self):
        original=RuntimeError('ready failed')
        with self.assertRaises(RuntimeError) as raised:self.construct(failure=('ready',original))
        self.assertIs(raised.exception,original)
        self.assertEqual(self.calls,['connect','allocate','bind','ready','kill','unregister-upstream','release-lease','unregister-sandbox','guard'])
        self.assertEqual(original.runtime_cleanup['state'],'confirmed')

    def test_crab_constructor_cleanup_failure_keeps_original_error_and_guard_attempt(self):
        original=ValueError('bind failed')
        with self.assertRaises(ValueError) as raised:self.construct(failure=('bind',original),kill_failure=True)
        self.assertIs(raised.exception,original)
        self.assertEqual(self.calls,['connect','allocate','bind','kill','unregister-upstream','release-lease','unregister-sandbox','guard'])
        self.assertEqual(original.runtime_cleanup['state'],'failed')
        self.assertIn('kill failed',str(original.runtime_cleanup['errors']))

    def test_crab_constructor_interrupt_releases_and_reraises(self):
        for kind in (KeyboardInterrupt,SystemExit):
            with self.subTest(kind=kind):
                self.calls.clear();original=kind('cancel construction')
                with self.assertRaises(kind) as raised:self.construct(failure=('bind',original))
                self.assertIs(raised.exception,original)
                self.assertEqual(self.calls,['connect','allocate','bind','kill','unregister-upstream','release-lease','unregister-sandbox','guard'])

    def test_sdk_failure_still_attempts_guard_when_kill_fails(self):
        original=ValueError('sdk failed')
        with self.assertRaises(ValueError) as raised:self.construct(failure=('sdk',original),kill_failure=True)
        self.assertIs(raised.exception,original)
        self.assertEqual(self.calls,['connect','allocate','kill','unregister-upstream','release-lease','unregister-sandbox','guard'])
        self.assertEqual(original.runtime_cleanup['state'],'failed')

    def test_config_failure_after_allocation_releases_lease(self):
        with self.assertRaises(KeyError) as raised:self.construct(config={})
        self.assertEqual(self.calls,['connect','allocate','kill','unregister-upstream','release-lease','unregister-sandbox','guard'])
        self.assertEqual(raised.exception.runtime_cleanup['state'],'confirmed')

    def test_sdk_delete_failure_is_visible_and_explicit_close_retries_only_failed_step(self):
        bridge=self.construct(kill_failure=True)
        bridge.quiesce=lambda:dict(qualified=True)
        bridge.agent.directory='/pi-control'
        bridge.sandbox.commands=SimpleNamespace(run=lambda **kw:SimpleNamespace(returncode=0,stdout=''))
        self.calls.clear()
        with patch('methods.crab.export_checkpoint_inventory',return_value=None):
            with self.assertRaisesRegex(RuntimeError,'kill failed'):bridge.close()
            self.assertFalse(bridge.closed)
            self.assertFalse(bridge.sandbox._closed)
            self.assertEqual(self.calls,['kill','unregister-upstream','release-lease','unregister-sandbox','guard'])
            bridge.engine.runtime.delete=lambda sid:self.calls.append('kill succeeds')
            bridge.close()
        self.assertTrue(bridge.closed);self.assertTrue(bridge.sandbox._closed)
        self.assertEqual(self.calls,['kill','unregister-upstream','release-lease','unregister-sandbox','guard','kill succeeds'])

    def test_sdk_each_release_failure_keeps_remaining_releases_reachable(self):
        for kind in (ValueError,KeyboardInterrupt,SystemExit):
            for phase in ('delete','upstream','lease','sandbox'):
                with self.subTest(kind=kind,phase=phase):
                    bridge=self.construct();self.calls.clear();original=kind('release failed '+phase)
                    label={'delete':'kill','upstream':'unregister-upstream','lease':'release-lease',
                        'sandbox':'unregister-sandbox'}[phase]
                    def failed(*args):
                        self.calls.append(label)
                        raise original
                    owner,attribute=(bridge.engine.runtime,'delete') if phase=='delete' else (bridge.engine,
                        {'upstream':'unregister_upstream','lease':'release_network_lease','sandbox':'_unregister_sandbox'}[phase])
                    setattr(owner,attribute,failed)
                    with self.assertRaises(kind) as raised:bridge.sandbox.kill()
                    self.assertIs(raised.exception,original)
                    self.assertEqual(self.calls,['kill','unregister-upstream','release-lease','unregister-sandbox'])
                    self.assertFalse(bridge.sandbox._closed)
                    self.assertEqual(original.runtime_cleanup['state'],'failed')
                    setattr(owner,attribute,lambda *args:self.calls.append(label+' succeeds'))
                    bridge.sandbox.kill()
                    self.assertEqual(self.calls,['kill','unregister-upstream','release-lease','unregister-sandbox',label+' succeeds'])
                    self.assertTrue(bridge.sandbox._closed)

    def test_remaining_sdk_release_retry_does_not_reenter_destroyed_rootfs(self):
        bridge=self.construct();self.calls.clear()
        bridge.quiesce=lambda:dict(qualified=True)
        bridge.agent.directory='/pi-control'
        bridge.sandbox.commands=SimpleNamespace(run=lambda **kw:self.calls.append('cat') or SimpleNamespace(returncode=0,stdout=''))
        def upstream_failure(sid):
            self.calls.append('unregister-upstream')
            raise RuntimeError('unregister failed')
        bridge.engine.unregister_upstream=upstream_failure
        with patch('methods.crab.export_checkpoint_inventory',return_value=None):
            with self.assertRaisesRegex(RuntimeError,'unregister failed'):bridge.close()
            bridge.engine.unregister_upstream=lambda sid:self.calls.append('unregister succeeds')
            bridge.close()
        self.assertTrue(bridge.closed)
        self.assertEqual(self.calls,['cat','cat','cat','kill','unregister-upstream','release-lease',
            'unregister-sandbox','guard','unregister succeeds'])

    def test_sdk_success_keeps_original_release_sequence_and_is_idempotent(self):
        bridge=self.construct();self.calls.clear()
        bridge.sandbox.kill();bridge.sandbox.kill()
        self.assertEqual(self.calls,['kill','unregister-upstream','release-lease','unregister-sandbox'])

    def test_daemon_client_waits_for_a_launch_as_long_as_any_image_preparation(self):
        # W1 medium 5: the native launch copied a 2.8 GB task image for
        # 42.5 s; the SDK client default of 30 s had already given up. W4 
        # W4b row 21: the launch took 350.3 s (ZFS create 233.9 s, copy 116.4 s)
        # and a 300 s client gave up while the daemon was still launching.
        from methods.crab import isolated_config
        from task_preparation import PREPARATION_TIMEOUT
        self.construct()
        runc=isolated_config(self.root,'pool/pi-harness-x','image','run')['runc']
        timeout=self.connected.get('timeout_seconds',30.0)  # crab.daemon.DaemonClient default
        self.assertGreater(timeout,42.5)
        self.assertGreater(timeout,350.3)
        self.assertEqual(timeout,PREPARATION_TIMEOUT)
        self.assertGreaterEqual(timeout,max(runc['command_timeout_seconds'],runc['zfs_prepare_timeout_seconds']))

    def test_successful_crab_construction_adds_no_native_calls(self):
        bridge=self.construct()
        self.assertEqual(self.calls,['connect','allocate','bind','ready'])
        self.assertFalse(bridge.sandbox._closed)


class ReadinessBounds(unittest.TestCase):
    # W4 W4a ripgrep timing row 10 (AgentSFS base): the Pi worker's
    # session_start registration with the AgentSFS controller (its first fsync
    # after the workspace copy, on a host writing the row disk at ~17 MB/s)
    # took 68.7 s; the in-container controller stopped waiting after 60 s.
    OBSERVED_S = 68.7

    def test_worker_readiness_covers_a_slow_disk_preparation_stall(self):
        import inspect
        import worker_client
        bound = inspect.signature(worker_client.WorkerClient.await_ready).parameters['timeout'].default
        self.assertGreater(bound, self.OBSERVED_S)
        self.assertEqual(bound, worker_client.READINESS_TIMEOUT_S)

    def test_hosts_wait_longer_than_the_controller_they_launched(self):
        import worker_client
        bound = worker_client.READINESS_TIMEOUT_S
        clock = [0.0]
        fake_time = SimpleNamespace(monotonic=lambda: clock[0], sleep=lambda s: clock.__setitem__(0, clock[0] + s),
                                    monotonic_ns=lambda: int(clock[0] * 1e9))
        with tempfile.TemporaryDirectory() as temp:
            control = Path(temp)
            worker = object.__new__(ContainerWorker)
            worker.control, worker.name, worker.stop, worker.epoch = control, 'owned', threading.Event(), 0
            worker.events = SimpleNamespace(emit=lambda *a, **k: None)
            worker.drain_events = lambda: None
            worker.command = lambda argv, **kw: None
            try:
                with patch('methods.container_worker.time', fake_time):
                    with self.assertRaisesRegex(TimeoutError, 'owned container Pi readiness deadline'):
                        worker.start()
            finally:
                worker.stop.set()
                worker.thread.join()
            self.assertGreater(clock[0], bound)
        clock[0] = 0.0
        crab = object.__new__(Crab)
        crab.tail_stop, crab.drain_events = threading.Event(), lambda: None
        crab.control = Path('/nonexistent-w4c-control')
        crab.events = SimpleNamespace(emit=lambda *a, **k: None)
        release = threading.Event()
        crab.agent = SimpleNamespace(run=lambda _text: release.wait(5) or SimpleNamespace(exit_code=0))
        try:
            with patch('methods.crab.time', fake_time):
                with self.assertRaisesRegex(TimeoutError, 'rootfs Pi controller readiness deadline'):
                    crab.start()
        finally:
            release.set()
            crab.tail_stop.set()
            crab.thread.join()
            crab.tail_thread.join()
        self.assertGreater(clock[0], bound)



class DockerLifecycleBounds(unittest.TestCase):
    # W4b timing 46 (AgentSFS opt, a host writing its disk back at about
    # 19 MB/s): the row had passed its score when the owned `docker rm -f` ran
    # past its 30 s bound (cleanup iowait 73.9 s in 33.3 s) and the ledger
    # paused on cleanup_error. On the same removal took 12.6 s, waiting on
    # dockerd's overlay unmount sync and containerd's fdatasync.
    OBSERVED_S = 30.1

    def setUp(self):
        self.helper = LifecycleCleanup()
        self.helper.setUp()
        self.addCleanup(self.helper.temporary.cleanup)

    def bounds(self, worker):
        seen = []
        def removed(argv, **kwargs):
            seen.append((argv[:2], kwargs.get('timeout')))
            return SimpleNamespace(returncode=0, stderr='')
        with patch('methods.container_worker.subprocess.run', side_effect=removed):
            worker.close()
        return seen

    def test_owned_container_removal_outlasts_a_slow_disk_write_back(self):
        import worker_client
        seen = self.bounds(self.helper.container())
        self.assertEqual(seen, [(['docker', 'rm'], worker_client.READINESS_TIMEOUT_S)])
        self.assertGreater(seen[0][1], self.OBSERVED_S)

    def test_partial_removal_after_a_failed_create_has_the_same_bound(self):
        import worker_client
        worker = self.helper.container()
        worker.created, worker.create_attempted = False, True
        seen = self.bounds(worker)
        self.assertEqual(seen, [(['docker', 'rm'], worker_client.READINESS_TIMEOUT_S)])

    def test_owned_container_create_and_start_have_the_same_bound(self):
        import worker_client
        from events import EventLog
        root = self.helper.root
        seen = []
        def command(_self, argv, timeout=60):
            seen.append((argv[:2], timeout))
            inspected = [dict(Mounts=[dict(Type='tmpfs', Destination='/tmp')])]
            return SimpleNamespace(stdout=json.dumps(inspected) if argv[:2] == ['docker', 'inspect'] else '', returncode=0)
        with patch.object(ContainerWorker, 'command', command):
            client = ContainerWorker(Path(__file__).resolve().parents[4],
                dict(artifact_dir='/owned/artifact', worker_command=['/owned/node/bin/node']),
                root / 'container', 'sha256:' + 'a' * 64,
                dict(cwd='/app', model={}), EventLog(root / 'events.jsonl', dict(runId='outer')), [], {})
            client.created = False  # Only the Docker calls are under test, no instance exists.
        bounds = dict((tuple(argv), timeout) for argv, timeout in seen)
        self.assertEqual(bounds[('docker', 'create')], worker_client.READINESS_TIMEOUT_S)
        self.assertEqual(bounds[('docker', 'start')], worker_client.READINESS_TIMEOUT_S)

if __name__=='__main__':unittest.main()
