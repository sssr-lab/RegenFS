"""Native boundary contracts; actual FUSE/ioctl qualification is Linux-only."""
import ast
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
from methods.external_fs import ExternalFS
from methods import deltafs_core, branchfs
from runtime_setup import inspect_runtime


def managed_node():
    # inspect_runtime validates the current inputs, manifest, artifact and exact
    # Node bytes, including a retained donor's toolchain path. No PATH/env lookup.
    runtime = inspect_runtime(ROOT)
    if not runtime["ready"]:
        raise unittest.SkipTest(runtime["reason"])
    return Path(runtime["worker_command"][0])


class Events:
    identity = {'runId': 'trial-owner'}
    def emit(self, *args, **kwargs):
        pass


class FakeFS(ExternalFS):
    system, scope = 'fixture', 'native fixture only'
    def _save(self, identifier):
        if getattr(self, 'failure', False):
            raise RuntimeError('kernel busy; uncertain native state')
        if getattr(self, 'delays', None):
            time.sleep(self.delays.pop(0))
        return {'native_id': identifier}
    def _restore(self, identifier):
        return {'native_id': identifier}

class BranchRuntimeMetadataTests(unittest.TestCase):
    """Original save/restore/_child ordering with only native create simulated."""
    def fixture(self, events=None):
        from types import SimpleNamespace
        spec = importlib.util.spec_from_file_location('metadata_original_branch', ROOT/'baseline/harness/adapters_branch_context.py')
        original = importlib.util.module_from_spec(spec); spec.loader.exec_module(original)
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        base = Path(temp.name); source = base/'source'; source.mkdir(); source.chmod(0o755)
        (base/'native').mkdir()
        class Adapter(original.BranchFS):
            def prepare(self, source):
                self.workspace = source; self.selected = 'main'; self.published = []; self.creates = []
                self._process = SimpleNamespace(pid=123, poll=lambda: None); self._prepared = True
                return source
            def _run(self, argv):
                self.creates.append(argv); self.selected = argv[2]; self.workspace.chmod(0o700)
            def _current(self): return self.selected
            def _manifest(self): self.published.append(dict(self.snapshots))
        receipt = dict(ready=True, branchfs_bin='/original/native/binary')
        module = SimpleNamespace(BranchFS=Adapter)
        loading = SimpleNamespace(loader=SimpleNamespace(exec_module=lambda module: None))
        with patch.object(branchfs, 'inspect_setup', return_value=receipt), \
             patch.object(branchfs.importlib.util, 'spec_from_file_location', return_value=loading), \
             patch.object(branchfs.importlib.util, 'module_from_spec', return_value=module), \
             patch('collection.ResourceCollector'), patch.object(branchfs.BranchFS, 'start_proxy'), \
             patch.object(branchfs.tempfile, 'mkdtemp', return_value=str(base/'native')):
            driver = branchfs.BranchFS(ROOT, base/'out', events or Events()); driver.prepare(source)
        return driver

    def test_daemon_launches_in_the_owned_native_daemon_cgroup(self):
        from types import SimpleNamespace
        events = Events(); events.resources = SimpleNamespace(owned_domain=lambda role: '/sys/fs/cgroup/owned-' + role)
        self.assertEqual(self.fixture(events).adapter.config['controller_cgroup_path'], '/sys/fs/cgroup/owned-native_daemon')
        self.assertNotIn('controller_cgroup_path', self.fixture().adapter.config)

    def test_two_saves_and_restore_use_current_then_target_metadata(self):
        driver = self.fixture()
        first = driver.checkpoint('first'); driver.checkpoint('second')
        driver.workspace.chmod(0o775); wider = driver.checkpoint('wider')
        driver.workspace.chmod(0o711)
        driver.restore(wider); self.assertEqual(driver.workspace.stat().st_mode & 0o7777, 0o775)
        driver.restore(first); self.assertEqual(driver.workspace.stat().st_mode & 0o7777, 0o755)
        self.assertEqual(len(driver.adapter.creates), 5)
        self.assertEqual(driver.adapter.creates[-1][-3:], ['main', '--storage', str(driver.adapter.store)])
        self.assertEqual(driver.adapter.snapshots, {'first': 'main', 'second': 'eval_w_00000001', 'wider': 'eval_w_00000002'})

    def test_metadata_failure_fences_before_native_manifest_and_point_publication(self):
        for silent in (False, True):
            with self.subTest(silent=silent):
                driver = self.fixture()
                # Native create itself still succeeds and switches to its child.
                original_chmod = Path.chmod
                def chmod(path, mode, **kwargs):
                    if mode == 0o700: return original_chmod(path, mode, **kwargs)
                    if silent: return None
                    raise PermissionError('root setattr denied')
                with patch.object(Path, 'chmod', chmod), self.assertRaises((ValueError, PermissionError, RuntimeError)):
                    driver.checkpoint('failed')
                self.assertTrue(driver.fenced)
                self.assertEqual(driver.adapter.selected, 'eval_w_00000001')
                self.assertEqual(driver.adapter.published, [])
                self.assertEqual(driver.adapter.snapshots, {})
                self.assertEqual(driver.points, {})
                self.assertFalse((driver.output/'native-checkpoints.json').exists())

    def test_selected_child_change_during_setattr_rejects_publication(self):
        driver = self.fixture()
        original_chmod = Path.chmod
        def chmod(path, mode, **kwargs):
            result = original_chmod(path, mode, **kwargs)
            if mode != 0o700: driver.adapter.selected = 'unexpected-external-switch'
            return result
        with patch.object(Path, 'chmod', chmod), self.assertRaisesRegex(RuntimeError, 'selected.*child'):
            driver.checkpoint('failed')
        self.assertTrue(driver.fenced); self.assertEqual(driver.adapter.published, [])

    def test_pi_waits_for_a_save_the_branchfs_adapter_still_awaits(self):
        # W4a git BranchFS row 3 (cc61568): after a 79 s build the save took
        # 286 s and completed (the adapter bounds each command at 600 s), but the
        # RPC of Pi gave up at 120 s, fenced the run with an uncertain outcome and
        # the row ended as native_paused, as if the agent had paused its Goal.
        driver = self.fixture()
        pi_s = json.loads(driver.environment()['AGENTFS_EXTERNAL_FS_JSON'])['timeoutMs'] / 1000
        self.assertEqual(driver.adapter.timeout, 600.0)
        self.assertGreater(pi_s, driver.adapter.timeout)
        self.assertGreater(pi_s, 286.2)
        self.assertEqual(driver.boundary_save_bound_s, pi_s)  # the settled-prompt grace covers it

    def test_restore_setting_failure_keeps_target_and_fences_without_success_event(self):
        driver = self.fixture(); point = driver.checkpoint('saved')
        driver.workspace.chmod(0o711)
        with patch.object(branchfs, 'apply_root_metadata', side_effect=PermissionError('owner denied')), \
             self.assertRaisesRegex(PermissionError, 'owner denied'):
            driver.restore(point)
        self.assertTrue(driver.fenced); self.assertEqual(driver.points['saved'], point)
        self.assertEqual(driver.adapter.snapshots, {'saved':'main'})
        self.assertFalse(any(row['event'] == 'external-restore-completed' for row in driver.timeline))


class ExternalFSTests(unittest.TestCase):
    def fixture(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        driver = FakeFS(ROOT, base / 'out', Events())
        driver.workspace = base / 'workspace'
        driver.workspace.mkdir()
        return driver

    @staticmethod
    def rpc(driver, body):
        with socket.socket(socket.AF_UNIX) as sock:
            sock.connect(str(driver.control / 'socket'))
            sock.sendall((json.dumps(body) + '\n').encode())
            return json.loads(sock.makefile('rb').readline())

    def test_success_is_native_only_and_duplicate_unknown_ids_do_not_mutate(self):
        driver = self.fixture()
        receipt = driver.checkpoint('a')
        self.assertFalse(receipt['session_pair_committed'])
        self.assertEqual(receipt['native'], {'native_id': 'a'})
        with self.assertRaises(ValueError):
            driver.checkpoint('a')
        with self.assertRaises(ValueError):
            driver.restore('missing')
        self.assertEqual(len(driver.points), 1)
        self.assertFalse(driver.restore(receipt)['process_restore'])

    def test_native_cli_or_daemon_refusing_a_restore_is_the_method_result(self):
        from native_restore import NativeRestoreFailed
        for refusal in ('native CLI failed; preserved /out/command-000001.json: no such generation',
                        "BranchFS control failed: {'ok': False, 'error': 'unknown branch'}"):
            with self.subTest(refusal=refusal):
                driver = self.fixture(); point = driver.checkpoint('a')
                with patch.object(driver, '_restore', side_effect=RuntimeError(refusal)), \
                        self.assertRaisesRegex(NativeRestoreFailed, 'fixture native restore reported failure'):
                    driver.restore(point)
                self.assertTrue(driver.fenced)
        driver = self.fixture(); point = driver.checkpoint('a')
        with patch.object(driver, '_restore', side_effect=RuntimeError('bridge invariant broken')), \
                self.assertRaises(RuntimeError) as caught:
            driver.restore(point)
        self.assertNotIsInstance(caught.exception, NativeRestoreFailed)

    def test_only_an_explicit_save_refusal_is_reported_as_the_methods_checkpoint_result(self):
        from types import SimpleNamespace
        for refusal in ('native CLI failed; preserved /out/command-000005.json: deltafs-core: [Errno 16] Device or resource busy',
                        "BranchFS control failed: {'ok': False, 'error': 'busy'}"):
            with self.subTest(refusal=refusal):
                driver = self.fixture(); driver.checkpoint('a')
                self.assertIsNone(driver.native_checkpoint_failure())
                with patch.object(driver, '_save', side_effect=RuntimeError(refusal)), self.assertRaises(RuntimeError):
                    driver.checkpoint('b')
                self.assertEqual(driver.native_checkpoint_failure(), dict(kind='refused', error=refusal))
        # A bridge check failing after the native save is the harness's own error, not a refusal.
        driver = self.fixture(); driver.workspace.chmod(0o775)
        with patch.object(driver, '_save', side_effect=lambda name: driver.workspace.chmod(0o700)), self.assertRaises(RuntimeError):
            driver.checkpoint('one')
        self.assertTrue(driver.fenced)
        self.assertIsNone(driver.native_checkpoint_failure())
        # The harness's own tool boundary is never the method's refusal, whatever it decides.
        for receipt in (dict(scope='cgroup', attached=True, drained=True, background_violation=True, complete=False),
                        dict(scope='cgroup', attached=False, drained=True, background_violation=False, complete=False)):
            with self.subTest(receipt=receipt):
                driver = self.fixture()
                driver.scopes['k'] = SimpleNamespace(finish=lambda receipt=receipt: dict(receipt))
                driver._finish_scope('k')
                self.assertIsNone(driver.native_checkpoint_failure())

    def test_a_save_the_method_did_not_finish_within_the_framework_bound_is_its_checkpoint_result(self):
        # Plan: the method's own save outlasted the bound the framework gives one
        # native command (a real command here, as DeltaFS-core saves) or daemon request.
        driver = self.fixture(); driver.native_command_timeout_s = 0.2
        driver._save = lambda identifier: driver.command([sys.executable, '-c', 'import time; time.sleep(5)'])
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            driver.checkpoint('slow')
        self.assertLess(time.monotonic() - started, 4)
        failure = driver.native_checkpoint_failure()
        self.assertEqual((failure['kind'], failure['bound_s']), ('exceeded_bound', 0.2))
        self.assertTrue(failure['error'].startswith('native save exceeded the framework bound of 0.2 s: '), failure)
        self.assertEqual(driver.fenced, failure['error'])
        with self.assertRaisesRegex(RuntimeError, 'fenced'):
            driver.checkpoint('next')
        # A daemon request bounded by its socket timeout (the BranchFS adapter) is the same.
        driver = self.fixture()
        with patch.object(driver, '_save', side_effect=TimeoutError('timed out')), self.assertRaises(TimeoutError):
            driver.checkpoint('slow')
        self.assertEqual(driver.native_checkpoint_failure()['kind'], 'exceeded_bound')
        # A timeout outside the method's own save is a framework check, never the method's result.
        driver = self.fixture(); driver.checkpoint_storage = dict(ledger='unused')
        with patch('checkpoint_storage.observe', side_effect=TimeoutError('observer timed out')), \
                self.assertRaises(TimeoutError):
            driver.checkpoint('a')
        self.assertTrue(driver.fenced)
        self.assertIsNone(driver.native_checkpoint_failure())

    def test_uncertain_native_error_irreversibly_fences_save_and_restore(self):
        driver = self.fixture()
        first = driver.checkpoint('a')
        driver.failure = True
        with self.assertRaisesRegex(RuntimeError, 'kernel busy'):
            driver.checkpoint('b')
        driver.failure = False
        for action in (lambda: driver.checkpoint('c'), lambda: driver.restore(first)):
            with self.assertRaisesRegex(RuntimeError, 'fenced'):
                action()
        self.assertNotIn('b', driver.points)
        self.assertTrue(any(row['event'] == 'external-native-fenced' for row in driver.timeline))

    def test_restore_rejects_modified_point_and_unproved_container_removal(self):
        driver = self.fixture();point = driver.checkpoint('a')
        with self.assertRaisesRegex(ValueError, 'differs'):
            driver.restore(dict(point, native={'native_id': 'b'}))
        driver.container = dict(name='owned', id='exact-id', pid=99999999, start_ticks=1)
        for code, stderr in ((0, ''), (1, 'Cannot connect to Docker daemon')):
            with patch('methods.external_fs.subprocess.run', return_value=subprocess.CompletedProcess([], code, '', stderr)):
                with self.assertRaises(RuntimeError):
                    driver.restore(point)
        with patch('methods.external_fs.subprocess.run', return_value=subprocess.CompletedProcess([], 1, '', 'No such object: exact-id')):
            self.assertEqual(driver.restore(point)['identifier'], 'a')

    def test_in_place_restore_needs_the_drain_of_the_bound_container_instead_of_its_removal(self):
        #  the Pi worker and its task container stay; the drain receipt
        # of exactly that container and mount replaces the proof of removal.
        driver = self.fixture(); point = driver.checkpoint('saved')
        driver.container = dict(name='owned', id='exact-id', pid=123, start_ticks=17)
        drained = dict(container_id='exact-id', init_pid=123, init_start_ticks=17, mountpoint=str(driver.workspace))
        for field, value in (('container_id', 'other-id'), ('init_pid', 124), ('init_start_ticks', 18), ('mountpoint', '/other')):
            with self.subTest(field=field), patch.object(driver, '_restore', side_effect=AssertionError('unsafe native restore')), \
                    self.assertRaisesRegex(RuntimeError, 'another container or mount'):
                driver.restore(point, drained=dict(drained, **{field: value}))
        self.assertFalse(any(row['event'] == 'external-restore-started' for row in driver.timeline))
        with patch('methods.external_fs.subprocess.run', side_effect=AssertionError('no removal proof in place')):
            self.assertEqual(driver.restore(point, drained=drained)['native'], {'native_id': 'saved'})
        started = [row for row in driver.timeline if row['event'] == 'external-restore-started']
        self.assertIn('drained in place', started[0]['required_precondition'])

    def test_restore_accepts_only_known_removal_messages_in_either_case(self):
        for stderr in ('No such object: exact-id', 'error: no such object: exact-id\n',
                       'No such container: exact-id', 'error: no such container: exact-id\n'):
            with self.subTest(stderr=stderr):
                driver = self.fixture(); point = driver.checkpoint('saved')
                driver.container = dict(id='exact-id', pid=99999999, start_ticks=1)
                with patch('methods.external_fs.subprocess.run',
                           return_value=subprocess.CompletedProcess([], 1, '[]', stderr)) as inspect:
                    self.assertEqual(driver.restore(point)['native'], {'native_id': 'saved'})
                inspect.assert_called_once_with(['docker', 'inspect', 'exact-id'],
                    capture_output=True, text=True, timeout=10)
        for code, stderr in ((0, ''), (1, 'permission denied'), (1, 'Cannot connect to Docker daemon')):
            with self.subTest(code=code, stderr=stderr):
                driver = self.fixture(); point = driver.checkpoint('saved')
                driver.container = dict(id='exact-id', pid=99999999, start_ticks=1)
                with patch('methods.external_fs.subprocess.run',
                           return_value=subprocess.CompletedProcess([], code, '', stderr)), \
                     patch.object(driver, '_restore', side_effect=AssertionError('unsafe native restore')), \
                     self.assertRaises(RuntimeError):
                    driver.restore(point)
                self.assertFalse(any(row['event'] == 'external-restore-started' for row in driver.timeline))

    def test_lowercase_removal_proof_still_rejects_live_pid_incarnation(self):
        driver = self.fixture(); point = driver.checkpoint('saved')
        driver.container = dict(id='exact-id', pid=123, start_ticks=17)
        process = Mock()
        process.exists.return_value = True
        process.read_text.return_value = '123 (owned process) ' + ' '.join(['S'] + ['0'] * 18 + ['17'])
        with patch('methods.external_fs.subprocess.run',
                   return_value=subprocess.CompletedProcess([], 1, '[]', 'error: no such object: exact-id\n')), \
             patch('methods.external_fs.Path', return_value=process) as path, \
             patch.object(driver, '_restore', side_effect=AssertionError('live native restore')), \
             self.assertRaisesRegex(RuntimeError, 'PID incarnation still exists'):
            driver.restore(point)
        path.assert_called_once_with('/proc', '123', 'stat')
        self.assertFalse(any(row['event'] == 'external-restore-started' for row in driver.timeline))

    def test_root_metadata_mismatch_fences_before_false_checkpoint_publication(self):
        driver=self.fixture();driver.workspace.chmod(0o775)
        with patch.object(driver,'_save',side_effect=lambda name:driver.workspace.chmod(0o700)), \
             self.assertRaisesRegex(RuntimeError,'root metadata'):
            driver.checkpoint('one')
        self.assertNotIn('one',driver.points)
        self.assertFalse((driver.output/'native-checkpoints.json').exists())

    def test_root_metadata_mismatch_rejects_native_restore_completion(self):
        driver=self.fixture();driver.workspace.chmod(0o775);point=driver.checkpoint('one')
        self.assertEqual(point['workspace_root_metadata']['mode'],0o775)
        driver.workspace.chmod(0o700)
        with self.assertRaisesRegex(RuntimeError,'root metadata'):
            driver.restore(point)
        self.assertIsNotNone(driver.fenced)
        self.assertFalse(any(row['event']=='external-restore-completed' for row in driver.timeline))

    def test_actual_unix_rpc_auth_dedup_and_mutation_boundary(self):
        driver = self.fixture();driver.start_proxy();self.addCleanup(driver.close_proxy)
        body = dict(op='tool-completed', toolName='write', toolCallId='one')
        self.assertFalse(self.rpc(driver, dict(body, token='wrong'))['ok'])
        self.assertFalse(self.rpc(driver, dict(body, token=driver.token, toolName='read'))['ok'])
        first = self.rpc(driver, dict(body, token=driver.token))
        self.assertTrue(first['ok'])
        self.assertFalse(first['checkpoint']['session_pair_committed'])
        self.assertFalse(self.rpc(driver, dict(body, token=driver.token))['ok'])
        self.assertEqual(len(driver.points), 1)

    def test_worker_requires_registered_cgroup_and_only_builtin_extension(self):
        driver = self.fixture();driver.start_proxy();self.addCleanup(driver.close_proxy)
        failed = self.rpc(driver, dict(op='bash-started', token=driver.token))
        self.assertFalse(failed['ok'])
        self.assertIsNotNone(driver.fenced)
        options = driver.worker_options()
        self.assertNotIn('methodToolFactory', options)
        self.assertTrue(options['processBoundary']['requireCgroupDrain'])
        self.assertEqual(len(options['extensions']), 1)

    def test_failed_scope_finish_retains_owner_until_explicit_close(self):
        driver = self.fixture(); driver.start_proxy()
        self.addCleanup(driver.close_proxy)
        owned = driver.output / 'scope'; owned.mkdir()
        attempts = []
        class Scope:
            def finish(self):
                attempts.append('finish')
                if len(attempts) == 1:
                    raise RuntimeError('first drain failed')
                owned.rmdir()
                return dict(drained=True, complete=True)
        scope = Scope(); driver.scopes['owned'] = scope
        response = self.rpc(driver, dict(op='bash-finished', key='owned', token=driver.token))
        self.assertFalse(response['ok'])
        self.assertIs(driver.scopes['owned'], scope)
        self.assertEqual(driver.fenced, 'first drain failed')
        driver.close_proxy()
        self.assertEqual(attempts, ['finish', 'finish'])
        self.assertEqual(driver.scopes, {})
        self.assertFalse(owned.exists())
        self.assertEqual(driver.fenced, 'first drain failed')

    def test_close_retains_failed_scope_and_attempts_remaining_owners(self):
        driver = self.fixture()
        owned = driver.output / 'scope'; owned.mkdir()
        attempts = []
        class Scope:
            def finish(self):
                attempts.append('finish')
                if len(attempts) == 1:
                    raise RuntimeError('first drain failed')
                owned.rmdir()
                return dict(drained=True, complete=True)
        scope = Scope(); driver.scopes['owned'] = scope
        released = driver.output / 'second'; released.mkdir()
        class OtherScope:
            def finish(self):
                released.rmdir()
                return dict(drained=True, complete=True)
        driver.scopes['second'] = OtherScope()
        with self.assertRaisesRegex(RuntimeError, 'first drain failed'):
            driver.close_proxy()
        self.assertEqual(driver.scopes, {'owned': scope})
        self.assertFalse(released.exists())
        self.assertEqual(attempts, ['finish'])
        driver.close_proxy()
        self.assertEqual(attempts, ['finish', 'finish'])
        self.assertFalse(owned.exists())
        self.assertEqual(driver.scopes, {})
        self.assertEqual(driver.fenced, 'first drain failed')

    def test_rpc_shutdown_failures_still_drain_independent_scope(self):
        for failure in ('shutdown', 'server_close', 'thread'):
            with self.subTest(failure=failure):
                driver = self.fixture(); calls = []
                class Proxy:
                    def shutdown(self):
                        calls.append('shutdown')
                        if failure == 'shutdown': raise OSError('shutdown failed')
                    def server_close(self):
                        calls.append('server_close')
                        if failure == 'server_close': raise OSError('server close failed')
                class Thread:
                    def join(self, timeout): calls.append(('join', timeout))
                    def is_alive(self): return failure == 'thread'
                owned = driver.output / 'scope'; owned.mkdir()
                class Scope:
                    def finish(self):
                        calls.append('drain'); owned.rmdir()
                        return dict(drained=True, complete=True)
                driver.proxy = Proxy(); driver.proxy_thread = Thread(); driver.scopes['owned'] = Scope()
                with self.assertRaises(Exception): driver.close_proxy()
                self.assertEqual(calls, ['shutdown', 'server_close', ('join', 5), 'drain'])
                self.assertFalse(owned.exists())
                self.assertEqual(driver.scopes, {})
                self.assertIsNotNone(driver.proxy)

    def test_a_drained_background_writer_is_recorded_and_the_save_proceeds(self):
        from types import SimpleNamespace
        violation = dict(scope='cgroup', attached=True, drained=True, background_violation=True, complete=False,
                         attach_error=None, residual_processes=['sleep'])
        driver = self.fixture(); driver.start_proxy(); self.addCleanup(driver.close_proxy)
        driver.scopes['k'] = SimpleNamespace(finish=lambda: dict(violation))
        finished = self.rpc(driver, dict(op='bash-finished', key='k', token=driver.token))
        self.assertTrue(finished['ok'], finished)
        self.assertIsNone(driver.fenced)
        recorded = [row for row in driver.timeline if row['event'] == 'external-bash-cgroup-drained']
        self.assertEqual(recorded[-1]['receipt'], violation)  # the violation stays recorded, summary incomplete
        saved = self.rpc(driver, dict(op='tool-completed', toolName='bash', toolCallId='one', token=driver.token))
        self.assertTrue(saved['ok'], saved)
        self.assertIn('tool-000001', driver.points)
        # An unattached scope, an attach error, or an unproved drain still refuses and fences.
        for receipt in (dict(violation, attached=False), dict(violation, attach_error='attach deadline'),
                        dict(violation, drained=False)):
            with self.subTest(receipt=receipt):
                driver = self.fixture()
                driver.scopes['k'] = SimpleNamespace(finish=lambda receipt=receipt: dict(receipt))
                try:
                    driver._finish_scope('k')
                except RuntimeError:
                    pass
                self.assertTrue(driver.fenced)
                with self.assertRaisesRegex(RuntimeError, 'fenced'):
                    driver.checkpoint('next')

    def test_residual_process_names_are_read_before_the_cgroup_kill(self):
        import shutil, threading
        from agentsfs.scope_proxy import PersistentScope
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); scope = PersistentScope.__new__(PersistentScope)
            scope.path = root/'cg'; (scope.path/'child').mkdir(parents=True)
            (scope.path/'cgroup.procs').write_text('101\n'); (scope.path/'child'/'cgroup.procs').write_text('102\n103\n')
            scope.proc_root = root/'proc'
            for pid, comm in (('101', 'python3'), ('102', 'sleep')):
                (scope.proc_root/pid).mkdir(parents=True); (scope.proc_root/pid/'comm').write_text(comm+'\n')
            self.assertEqual(scope.residual_processes(), ['python3', 'sleep', '?'])
            self.assertEqual(scope.residual_processes(limit=1), ['python3'])
            # finish(): names are taken while the writers still exist, then cgroup.kill drains them.
            (scope.path/'cgroup.events').write_text('populated 1\n'); (scope.path/'cgroup.kill').write_text('')
            def kernel():  # the fixture's cgroup.kill: drains only once it is written
                deadline = time.monotonic() + 5
                while (scope.path/'cgroup.kill').read_text() != '1\n' and time.monotonic() < deadline:
                    time.sleep(.005)
                (scope.path/'cgroup.events').write_text('populated 0\n')
            watcher = threading.Thread(target=kernel, daemon=True); watcher.start()
            scope.stop = threading.Event(); scope.thread = threading.Thread(target=lambda: None); scope.thread.start()
            scope.control = root/'control'; scope.control.mkdir()
            scope.attached, scope.pid, scope.failure, scope.timing = True, 100, None, {}
            with patch.object(Path, 'rmdir'):
                receipt = scope.finish()
            watcher.join(5)
            self.assertEqual(receipt['residual_processes'], ['python3', 'sleep', '?'])
            self.assertEqual((receipt['background_violation'], receipt['complete'], receipt['drained']), (True, False, True))

    def test_drained_execution_violation_releases_owner_but_stays_failed(self):
        driver = self.fixture(); owned = driver.output / 'scope'; owned.mkdir()
        class Scope:
            def finish(self):
                owned.rmdir()
                return dict(drained=True, complete=False, background_violation=True)
        driver.scopes['owned'] = Scope()
        with self.assertRaisesRegex(RuntimeError, 'did not complete cleanly'):
            driver.close_proxy()
        self.assertEqual(driver.scopes, {})
        self.assertFalse(owned.exists())
        self.assertIn('did not complete cleanly', driver.fenced)

    def test_unproved_drain_retains_scope_owner(self):
        driver = self.fixture()
        class Scope:
            def finish(self): return dict(drained=False, complete=False)
        scope = Scope(); driver.scopes['owned'] = scope
        with self.assertRaisesRegex(RuntimeError, 'drain.*unproved'):
            driver.close_proxy()
        self.assertEqual(driver.scopes, {'owned': scope})

    def test_rpc_unproved_drain_retains_owner_and_execution_violation_releases_it(self):
        for drained in (False, True):
            with self.subTest(drained=drained):
                driver = self.fixture(); driver.start_proxy()
                self.addCleanup(driver.close_proxy)
                class Scope:
                    def finish(self): return dict(drained=drained, complete=False)
                scope = Scope(); driver.scopes['owned'] = scope
                driver.fenced = 'first execution failure'
                response = self.rpc(driver, dict(op='bash-finished', key='owned', token=driver.token))
                self.assertEqual(response['ok'], drained)
                self.assertEqual(driver.fenced, 'first execution failure')
                if drained:
                    self.assertEqual(driver.scopes, {})
                else:
                    self.assertIs(driver.scopes['owned'], scope)
                    # Keep this fixture's deliberate unreleased scope out of addCleanup.
                    driver.scopes.clear()

    def test_rpc_cancellation_preserves_first_error_and_still_drains_scope(self):
        driver = self.fixture(); original = KeyboardInterrupt('RPC interrupted')
        proxy = Mock(); proxy.shutdown.side_effect = original
        driver.proxy = proxy; driver.proxy_thread = Mock()
        driver.proxy_thread.is_alive.return_value = False
        owned = driver.output / 'scope'; owned.mkdir()
        class Scope:
            def finish(self):
                owned.rmdir()
                return dict(drained=True, complete=True)
        driver.scopes['owned'] = Scope()
        with self.assertRaises(KeyboardInterrupt) as caught:
            driver.close_proxy()
        self.assertIs(caught.exception, original)
        self.assertFalse(owned.exists())
        self.assertEqual(driver.scopes, {})
        self.assertEqual(original.runtime_cleanup['errors'][0],
            dict(resource='RPC shutdown', error='RPC interrupted'))
        proxy.server_close.assert_called_once_with()
        driver.proxy_thread.join.assert_called_once_with(timeout=5)

    def test_success_preserves_rpc_stop_then_scope_drain_order(self):
        driver = self.fixture(); calls = []
        proxy = Mock()
        proxy.shutdown.side_effect = lambda: calls.append('shutdown')
        proxy.server_close.side_effect = lambda: calls.append('server_close')
        driver.proxy = proxy; driver.proxy_thread = Mock()
        driver.proxy_thread.join.side_effect = lambda **k: calls.append('join')
        driver.proxy_thread.is_alive.return_value = False
        class Scope:
            def finish(self):
                calls.append('drain')
                return dict(drained=True, complete=True)
        driver.scopes['owned'] = Scope()
        with patch('methods.external_fs.subprocess.run', side_effect=AssertionError('unexpected process probe')):
            driver.close_proxy()
        self.assertEqual(calls, ['shutdown', 'server_close', 'join', 'drain'])
        proxy.shutdown.assert_called_once_with(); proxy.server_close.assert_called_once_with()
        driver.proxy_thread.join.assert_called_once_with(timeout=5)
        driver.proxy_thread.is_alive.assert_called_once_with()
        self.assertIsNone(driver.proxy)

    def test_delta_cli_is_existing_source_and_generation_pending_is_verified(self):
        driver = deltafs_core.DeltaFSCore(ROOT, self.fixture().output.parent / 'delta', Events())
        driver.workspace=driver.output/'mnt';driver.workspace.mkdir()
        metadata = {'uid': 0, 'gid': 0, 'mode': 493}
        def saved(name, generation, **changes):
            # The save output: its own fields, then the published state as inspect shows it.
            output = dict(checkpoint=name, kernel_generation=generation,
                          record=dict(id=name, generation=generation, root_metadata=metadata, upper='frozen-' + name, parent=None),
                          view=dict(lowers=['frozen-' + name, 'lower'], generation=generation, root_metadata=metadata), pending=None)
            output.update(changes)
            return output
        with patch.object(driver, '_cli', side_effect=[saved('a', 2)]) as cli:
            point = driver.checkpoint('a')
        # One CLI call, no inspect; the receipt is shaped as before.
        self.assertEqual([call.args for call in cli.call_args_list], [('save', 'a')])
        self.assertEqual(point['native'], dict(result=dict(checkpoint='a', kernel_generation=2),
            generation=dict(lowers=['frozen-a', 'lower'], generation=2, root_metadata=metadata), pending=None))
        self.assertIsNone(driver.fenced)
        disagreeing = saved('b', 3)
        disagreeing['record']['upper'] = 'other'  # the record and its view entry disagree
        refused = dict(fence=saved('b', 3, pending={'command': 'save'}), no_view=saved('b', 3, view=None),
                       no_record=saved('b', 3, record=None), disagreeing=disagreeing)
        for name, output in refused.items():
            fresh = deltafs_core.DeltaFSCore(ROOT, self.fixture().output.parent / ('delta-' + name), Events())
            fresh.workspace = fresh.output / 'mnt'; fresh.workspace.mkdir()
            with self.subTest(name=name), patch.object(fresh, '_cli', side_effect=[output]):
                with self.assertRaisesRegex(RuntimeError, 'fenced'):
                    fresh.checkpoint('b')
                self.assertIsNotNone(fresh.fenced)
        missing = saved('b', 3); del missing['pending']
        with patch.object(driver, '_cli', side_effect=[missing]), self.assertRaisesRegex(RuntimeError, 'fenced'):
            driver.checkpoint('b')
        self.assertIsNotNone(driver.fenced)
        self.assertTrue(driver.scope.startswith('DeltaFS-core'))

    def test_delta_restore_receipt_comes_from_the_restore_output_and_a_fence_is_refused(self):
        driver = deltafs_core.DeltaFSCore(ROOT, self.fixture().output.parent / 'delta-restore', Events())
        driver.last_command = dict(started_monotonic_ns=10, exited_monotonic_ns=30)
        published = dict(upper='fresh', lowers=['frozen-a', 'lower'], pending=None)
        with patch.object(driver, '_cli', side_effect=[dict(checkpoint='a', ioctl_ns=5, **published)]) as cli:
            receipt = driver._restore('a')
        self.assertEqual([call.args for call in cli.call_args_list], [('restore', 'a')])
        self.assertEqual(receipt, dict(result=dict(checkpoint='a', ioctl_ns=5), elapsed_ns=20, **published))
        for change, message in ((dict(pending={'command': 'restore'}), 'remains fenced'), (dict(lowers=None), 'lacks')):
            with self.subTest(change=change), patch.object(driver, '_cli', side_effect=[dict(checkpoint='a', **dict(published, **change))]):
                with self.assertRaisesRegex(RuntimeError, message):
                    driver._restore('a')

    def test_declared_container_workdir_is_preserved(self):
        driver = self.fixture()
        driver.container_workspace = '/testbed'
        driver.control = Path('/owned-control')
        self.assertEqual(driver.bind_mounts()[0][1], '/testbed')

    def test_cleanup_attempts_native_close_even_when_proxy_close_fails(self):
        from unittest.mock import Mock
        driver = branchfs.BranchFS(ROOT, self.fixture().output.parent / 'cleanup', Events())
        driver.adapter = Mock()
        with patch.object(driver, 'close_proxy', side_effect=RuntimeError('proxy failed')):
            with self.assertRaisesRegex(RuntimeError, 'proxy failed'):
                driver.close()
        driver.adapter.close.assert_called_once()

    def test_failed_delta_init_attempts_cleanup_and_preserves_failure(self):
        driver = deltafs_core.DeltaFSCore(ROOT, self.fixture().output.parent / 'init', Events())
        with patch.object(deltafs_core, 'inspect_setup', return_value={'ready': True}), \
             patch.object(driver, '_cli', side_effect=RuntimeError('init publication failed')), \
             patch.object(driver, 'close') as close:
            with self.assertRaisesRegex(RuntimeError, 'init publication'):
                driver.prepare(ROOT)
        close.assert_called_once()

    def test_settled_prompt_deadline_covers_the_awaited_boundary_save(self):
        # W4b BranchFS row 18: the wall deadline aborted the one long bash,
        # Pi awaited its BranchFS save (38.3 s) and settled 38.5 s after the
        # deadline; the runner had stopped waiting at deadline + 30 s and paused
        # the ledger with "worker command deadline: prompt".
        def pi_bound_s(driver):
            driver.token = 'fixture-token'
            return json.loads(driver.environment()['AGENTFS_EXTERNAL_FS_JSON'])['timeoutMs'] / 1000
        source = ROOT / 'benchmark/harness/audited_runner.py'
        tree = ast.parse(source.read_text())
        run = next(x for x in tree.body if isinstance(x, ast.FunctionDef) and x.name == 'run_trial')
        assign = next(x for x in ast.walk(run) if isinstance(x, ast.Assign) and
                      any(isinstance(t, ast.Name) and t.id == 'timeout' for t in x.targets) and
                      'remaining_seconds' in ast.unparse(x.value))
        def prompt_deadline(driver, wall=7200.0):
            from goal import AGENT_SETTLE_GRACE_S  # the runner imports it from goal
            env = dict(budget=type('B', (), dict(remaining_seconds=600.0, wall_seconds=wall))(),
                       shared=type('S', (), dict(remaining_s=lambda self: 900.0))(), driver=driver,
                       AGENT_SETTLE_GRACE_S=AGENT_SETTLE_GRACE_S)
            exec(compile(ast.Module(body=[assign], type_ignores=[]), str(source), 'exec'), env)
            return env['timeout']
        branch = object.__new__(branchfs.BranchFS)
        self.assertGreaterEqual(prompt_deadline(branch) - 600.0, 38.5)
        for driver in (branch, object.__new__(deltafs_core.DeltaFSCore)):
            self.assertGreaterEqual(prompt_deadline(driver), 600.0 + 30 + pi_bound_s(driver))
        self.assertEqual(prompt_deadline(None), 630.0)  # no awaited external save: grace unchanged
        self.assertIsNone(prompt_deadline(branch, wall=None))

    def test_pi_bound_exceeds_the_native_command_bound_of_the_save(self):
        # DeltaFS-core saves through ExternalFS.command: Pi and the CLI had the same
        # 120 s bound, so a slow save raced; the driver must answer first.
        driver = self.fixture(); driver.token = 'fixture-token'; seen = []
        def run(argv, **kwargs):
            seen.append(kwargs['timeout'])
            return subprocess.CompletedProcess(argv, 0, stdout='{}', stderr='')
        with patch('methods.external_fs.subprocess.run', run):
            driver.command(['true'])
        pi_s = json.loads(driver.environment()['AGENTFS_EXTERNAL_FS_JSON'])['timeoutMs'] / 1000
        self.assertGreater(pi_s, seen[0])
        self.assertEqual(driver.boundary_save_bound_s, pi_s)
        self.assertEqual(deltafs_core.DeltaFSCore.boundary_save_bound_s, ExternalFS.boundary_save_bound_s)

    def test_public_extension_uses_the_driver_bound_on_a_real_unix_save(self):
        node = managed_node()
        driver = self.fixture(); driver.boundary_save_bound_s = 1.0; driver.delays = [0.2, 2.0]
        driver.start_proxy(); self.addCleanup(driver.close_proxy)
        config = dict(json.loads(driver.environment()['AGENTFS_EXTERNAL_FS_JSON']), socket=str(driver.control / 'socket'))
        extension = ROOT / 'benchmark/harness/methods/external_checkpoint.ts'
        script = r'''
import assert from 'node:assert/strict';
const [source, config] = process.argv.slice(1);
process.env.AGENTFS_EXTERNAL_FS_JSON = config;
const {default:extension}=await import(source);
const handlers = new Map();const events=[];let aborted=0;
extension({on:(name,fn)=>handlers.set(name,fn),events:{emit:(name,data)=>events.push({name,...data})}});
const ctx={abort:()=>{aborted++}};
await handlers.get('tool_result')({toolName:'write',toolCallId:'within',isError:false},ctx);
assert.equal(events[0].name,'external-native-tool-checkpoint');
const started=Date.now();
await handlers.get('tool_result')({toolName:'write',toolCallId:'beyond',isError:false},ctx);
assert.equal(events[1].name,'external-native-checkpoint-failed');
assert.match(events[1].error,/RPC timeout/);
assert.ok(Date.now()-started<1900);
assert.equal(aborted,1);
console.log(JSON.stringify({withinBound:true,beyondBoundFenced:true}));
'''
        result = subprocess.run([str(node), '--input-type=module', '-e', script, extension.as_uri(), json.dumps(config)],
                                text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)['beyondBoundFenced'])

    def test_public_extension_awaits_real_unix_receipt_and_sticky_failure_blocks(self):
        node = managed_node()
        driver = self.fixture();driver.start_proxy();self.addCleanup(driver.close_proxy)
        extension = ROOT / 'benchmark/harness/methods/external_checkpoint.ts'
        script = r'''
import assert from 'node:assert/strict';
const [source, socket, token] = process.argv.slice(1);
process.env.AGENTFS_EXTERNAL_FS_JSON = JSON.stringify({socket, token, system:'fixture', timeoutMs:30000});
const {default:extension}=await import(source);
const handlers = new Map();const events=[];let aborted=0;
extension({on:(name,fn)=>handlers.set(name,fn),events:{emit:(name,data)=>events.push(data)}});
const ctx={abort:()=>{aborted++}};
await handlers.get('tool_result')({toolName:'write',toolCallId:'one',isError:false},ctx);
assert.equal(events[0].receipt.checkpoint.identifier,'tool-000001');
assert.equal(events[0].sessionPairCommitted,false);
await handlers.get('tool_result')({toolName:'write',toolCallId:'one',isError:false},ctx);
assert.equal(aborted,1);
assert.equal(handlers.get('tool_call')({toolName:'bash'}).block,true);
console.log(JSON.stringify({awaitedNativeReceipt:true,stickyFailure:true}));
'''
        result = subprocess.run([str(node), '--input-type=module', '-e', script, extension.as_uri(), str(driver.control / 'socket'), driver.token], text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)['stickyFailure'])
        self.assertEqual(len(driver.points), 1)


if __name__ == '__main__':
    unittest.main()
