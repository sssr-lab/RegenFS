"""Acceptance orchestration contracts; these do not qualify a native filesystem."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
from fixtures import external_fs_acceptance as fixture


class ExternalAcceptanceTests(unittest.TestCase):
    def test_branch_metadata_fixture_applies_common_initial_root_before_checkpoint(self):
        import ast, inspect
        from types import SimpleNamespace
        from workspace_metadata import root_metadata, preserve_root
        directory=self.directory();directory.chmod(0o700)
        source=directory/'source';source.mkdir();source.chmod(0o751)
        for name in ('nested','tmp','var','var/tmp'):(source/name).mkdir()
        for name in ('nested/private','nested/program'):(source/name).write_text('public fixture')
        (source/'nested/private').chmod(0o600);(source/'alias').symlink_to('nested/private')
        selected=dict(ready=True,branchfs_bin='/owned/executable');observed=[]
        class Native:
            def __init__(self,root,output,events,setup_receipt):
                self.workspace=directory/'mounted';self.control=directory/'control'
                self.adapter=SimpleNamespace(root=directory,store=directory/'store',socket=directory/'socket',_process=SimpleNamespace(pid=-1))
                self.selected=setup_receipt
            def prepare(self,seed):
                shutil.copytree(seed,self.workspace,symlinks=True);self.workspace.chmod(0o700)
                observed.append(('native_prepare',self.workspace.stat().st_mode & 0o7777))
                return self.workspace
            def checkpoint(self,name):
                self_mode=self.workspace.stat().st_mode & 0o7777
                observed.append((name,self_mode))
                if self_mode != 0o751:raise AssertionError('checkpoint before original initial root preparation')
                return dict(identifier=name)
        # Exercise this exact fixture block, not a duplicated repair in the
        # test. Native mounting/CP are the only simulated boundaries; actual
        # directories, owner/mode reads and preserve_root are untouched.
        program=ast.parse(inspect.getsource(fixture.branch_runtime_metadata_acceptance)).body[0]
        body=next(node.body for node in program.body if isinstance(node,ast.Try))
        begin=next(index for index,node in enumerate(body) if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='driver' for t in node.targets))
        end=next(index for index,node in enumerate(body) if isinstance(node,ast.For) and isinstance(node.target,ast.Name) and node.target.id=='name')
        fragment=ast.Module(body=body[begin:end+1],type_ignores=[])
        def metadata(path):
            value=Path(path).lstat()
            return dict(uid=value.st_uid,gid=value.st_gid,mode=value.st_mode & 0o7777)
        scope=dict(BranchFS=Native,root=ROOT,output=directory,source=source,setup_receipt=selected,
            result=dict(checkpoints=[]),process_reference=fixture.process_reference,
            root_metadata=root_metadata,preserve_root=preserve_root,metadata=metadata,
            equal=lambda actual,wanted,label:self.assertEqual(actual,wanted,label))
        exec(compile(fragment,str(Path(fixture.__file__)),'exec'),scope)
        self.assertIs(scope['driver'].selected,selected)
        self.assertEqual(observed,[('native_prepare',0o700),('first-0755',0o751),('second-0755',0o751)])
        self.assertEqual((scope['workspace']/'nested/private').stat().st_mode & 0o7777,0o600)
        self.assertEqual(directory.stat().st_mode & 0o7777,0o700)

    def directory(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return Path(temporary.name).resolve()

    def pair_fixture(self):
        directory = self.directory()
        session = directory / 'session.jsonl'
        session.write_bytes(b'{"public":"session-manager"}\n')
        driver = Mock(lock=threading.RLock(), fenced=None)
        driver.points = {'tool-000001': {'identifier': 'tool-000001', 'native': {'generation': 1}, 'session_pair_committed': False},
                         'tool-000002': {'identifier': 'tool-000002', 'native': {'generation': 2}, 'session_pair_committed': False}}
        worker = Mock()
        worker.session_path.return_value = session
        before = dict(id='public-session', leafId='leaf', incarnation='old-process',
                      nativeGoal={'goal': dict(goalId='original-goal', objective='original objective', status='paused')})
        return directory, driver, worker, before

    def test_pair_selects_last_existing_point_without_extra_save_or_mutation(self):
        directory, driver, worker, before = self.pair_fixture()
        pair, path = fixture.pair_existing_point(driver, worker, before, directory)
        self.assertEqual(pair['native_point']['identifier'], 'tool-000002')
        self.assertEqual(path.read_bytes(), worker.session_path.return_value.read_bytes())
        self.assertFalse(pair['extra_native_save'])
        self.assertFalse(pair['process_restore'])
        driver.checkpoint.assert_not_called()
        pair['native_point']['native']['generation'] = 999
        self.assertEqual(driver.points['tool-000002']['native']['generation'], 2)
        self.assertFalse(driver.points['tool-000002']['session_pair_committed'])

    def test_pair_rejects_fence_empty_history_false_session_claim_and_nonpaused_goal(self):
        for defect in ('fence', 'empty', 'session-claim', 'completed-goal'):
            directory, driver, worker, before = self.pair_fixture()
            if defect == 'fence':
                driver.fenced = 'unknown native outcome'
            elif defect == 'empty':
                driver.points = {}
            elif defect == 'session-claim':
                driver.points['tool-000002']['session_pair_committed'] = True
            else:
                before['nativeGoal']['goal']['status'] = 'complete'
            with self.subTest(defect=defect), self.assertRaises(RuntimeError):
                fixture.pair_existing_point(driver, worker, before, directory)
            self.assertFalse((directory / 'recovery-pair.json').exists())

    def test_pair_never_overwrites_an_existing_session_artifact(self):
        directory, driver, worker, before = self.pair_fixture()
        target = directory / 'paired-session.jsonl'
        target.write_text('old retained evidence')
        with self.assertRaises(FileExistsError):
            fixture.pair_existing_point(driver, worker, before, directory)
        self.assertEqual(target.read_text(), 'old retained evidence')

    def test_settled_boundary_uses_public_abort_and_waits_for_actual_prompt_drain(self):
        release = threading.Event()
        calls = []
        class Worker:
            def call(self, op, args=None, timeout=None):
                calls.append((op, args))
                if op == 'prompt':
                    if not release.wait(timeout=2):
                        raise TimeoutError('test prompt did not drain')
                    return {'settled': True, 'ledger': {'requests': 5}}
                if op == 'abort':
                    release.set()
                    return {'aborted': True}
                if op == 'wait.settled':
                    return {'settled': True}
        boundary = threading.Event()
        result = fixture.settled_phase(Worker(), Mock(requests=[{}]), [{}], boundary, 'same objective',
                                       Mock(fenced=None), Mock(), timeout=1)
        self.assertTrue(result['settled'])
        self.assertTrue(boundary.is_set())
        self.assertEqual([name for name, _ in calls], ['prompt', 'abort', 'wait.settled'])
        self.assertEqual(calls[1][1], {'reason': 'declared_recovery_boundary'})

    def test_continuous_save_failure_drains_prompt_without_fallback_save(self):
        release = threading.Event()
        calls = []
        class Worker:
            def call(self, op, args=None, timeout=None):
                calls.append((op, args))
                if op == 'prompt':
                    release.wait(timeout=2)
                    return {'settled': True}
                if op == 'abort':
                    release.set()
        boundary = threading.Event()
        driver = Mock(fenced='actual original CLI EBUSY')
        with self.assertRaisesRegex(RuntimeError, 'continuous-worker native tool save failed'):
            fixture.settled_phase(Worker(), Mock(requests=[]), [{}], boundary, 'original objective', driver, Mock(), timeout=1)
        self.assertTrue(release.is_set())
        self.assertTrue(boundary.is_set())
        self.assertIn(('abort', {'reason': 'fixture_failure'}), calls)
        driver.checkpoint.assert_not_called()

    def test_open_fd_control_holds_real_file_then_releases_it(self):
        workspace = self.directory()
        (workspace / 'busy.bin').write_bytes(b'content')
        with fixture.held_reference('open-fd', workspace) as receipt:
            self.assertEqual(os.fstat(receipt['fd']).st_size, 7)
        with self.assertRaises(OSError):
            os.fstat(receipt['fd'])

    def test_mmap_control_has_closed_original_fd_and_actual_mapping(self):
        workspace = self.directory()
        (workspace / 'busy.bin').write_bytes(b'content')
        with fixture.held_reference('mmap', workspace) as receipt:
            self.assertTrue(receipt['original_fd_closed'])
            self.assertTrue(receipt['actual_mapping_read'])
            self.assertEqual(receipt['mapped_bytes'], 7)
            if sys.platform.startswith('linux'):
                self.assertIn(str(workspace / 'busy.bin'), Path('/proc/self/maps').read_text())
                # libc mmap does not retain a duplicate user file descriptor.
                descriptors = []
                for entry in Path('/proc/self/fd').iterdir():
                    try:
                        descriptors.append(os.readlink(entry))
                    except FileNotFoundError:
                        pass
                self.assertNotIn(str(workspace / 'busy.bin'), descriptors)

    def test_descendant_cwd_control_has_a_live_child_and_reaps_it(self):
        workspace = self.directory()
        (workspace / 'nested').mkdir()
        with fixture.held_reference('descendant-cwd', workspace) as receipt:
            os.kill(receipt['pid'], 0)
            if sys.platform.startswith('linux'):
                self.assertEqual(os.readlink('/proc/' + str(receipt['pid']) + '/cwd'), str(workspace / 'nested'))
        with self.assertRaises(ProcessLookupError):
            os.kill(receipt['pid'], 0)

    def test_busy_receipt_requires_failed_save_exact_id_and_errno16(self):
        directory = self.directory()
        for index, row in enumerate([
            dict(argv=['python3', 'core.py', 'save', 'wanted'], exit_code=1, stderr='[Errno 16] Device or resource busy'),
            dict(argv=['python3', 'core.py', 'save', 'other'], exit_code=1, stderr='[Errno 16] Device or resource busy'),
            dict(argv=['python3', 'core.py', 'save', 'wanted'], exit_code=0, stderr='[Errno 16] Device or resource busy'),
            dict(argv=['python3', 'core.py', 'save', 'wanted'], exit_code=1, stderr='permission denied; busy perhaps'),
        ]):
            (directory / ('command-' + str(index) + '.json')).write_text(json.dumps(row))
        self.assertEqual(len(fixture.busy_rejection(directory, 'wanted')), 1)

    def test_cleanup_requires_exact_container_absence_and_rejects_daemon_errors(self):
        directory = self.directory()
        driver = Mock(container=dict(id='exact-owned-id', name='unique', pid=999999999, start_ticks=123))
        worker = Mock(output=directory)
        for status, stderr in ((0, ''), (1, 'Docker daemon is unavailable')):
            with self.subTest(stderr=stderr), patch.object(fixture.subprocess, 'run', return_value=Mock(returncode=status, stderr=stderr)):
                with self.assertRaisesRegex(RuntimeError, 'absence proof'):
                    fixture.close_owned_worker(worker, driver)
        with patch.object(fixture.subprocess, 'run', return_value=Mock(returncode=1, stderr='No such object: exact-owned-id')) as command:
            result = fixture.close_owned_worker(worker, driver)
        self.assertEqual(command.call_args.args[0], ['docker', 'inspect', 'exact-owned-id'])
        self.assertTrue(result['removed'])
        self.assertTrue((directory / 'owned-container-cleanup.json').is_file())

    def test_native_cleanup_rejects_mount_left_behind(self):
        driver = Mock(workspace=Path('/owned-native-workspace'))
        with patch.object(fixture.os.path, 'ismount', return_value=True):
            with self.assertRaisesRegex(RuntimeError, 'still mounted'):
                fixture.close_native(driver)
        driver.close.assert_called_once()

    def test_branch_probes_use_fresh_roots_and_report_original_mode_defect(self):
        directory = self.directory()
        instances = []
        class Branch:
            oracle_excludes = ('@*', '.branchfs_ctl')
            def __init__(self, root, output, *args):
                self.output = output
                output.mkdir(parents=True)
                self.points = {}
                self.closed = False
                instances.append(self)
            def prepare(self, source):
                self.workspace = self.output / 'workspace'
                shutil.copytree(source, self.workspace, symlinks=True)
                if self.output.parent.name == 'inherited-directory-mode':
                    os.chmod(self.workspace / 'shared', 0o755)
                return self.workspace
            def checkpoint(self, name):
                target = self.output / name
                shutil.copytree(self.workspace, target, symlinks=True)
                self.points[name] = target
                return {'identifier': name}
            def restore(self, point):
                name = point['identifier'] if isinstance(point, dict) else point
                shutil.rmtree(self.workspace)
                shutil.copytree(self.points[name], self.workspace, symlinks=True)
            def inspect(self):
                return {'process_restore': False}
            def close(self):
                self.closed = True
        with patch.object(fixture, 'BranchFS', Branch):
            results = fixture.branch_semantic_probes(ROOT, directory / 'probes', None)
        self.assertEqual(len(instances), 4)
        self.assertEqual(len({str(item.output) for item in instances}), 4)
        self.assertTrue(all(item.closed for item in instances))
        by_name = {row['probe']: row for row in results}
        self.assertFalse(by_name['inherited-directory-mode']['passed'])
        self.assertTrue(all(by_name[name]['passed'] for name in fixture.BRANCH_PROBES if name != 'inherited-directory-mode'))
        self.assertTrue(all(not row['native_repair_applied'] for row in results))

    def test_delta_controls_release_handles_before_unmount_and_never_retry_native_save(self):
        directory = self.directory()
        active, calls = set(), []
        @contextmanager
        def held(kind, workspace):
            active.add(kind)
            try:
                yield {'kind': kind, 'actually_held_for_contract_test': True}
            finally:
                active.remove(kind)
        class Delta:
            def __init__(self, root, output, *args):
                self.output = output
                output.mkdir(parents=True)
                self.kind = output.parent.name
                self.points = {}
                self.fenced = None
            def prepare(self, source):
                return source
            def checkpoint(self, identifier):
                calls.append((self.kind, identifier))
                if self.kind not in active:
                    raise AssertionError('handle was not held')
                self.fenced = 'observed native EBUSY'
                row = dict(argv=['python3', 'core.py', 'save', identifier], exit_code=1, stderr='deltafs-core: [Errno 16] Device or resource busy')
                (self.output / 'command-0.json').write_text(json.dumps(row))
                raise RuntimeError(self.fenced)
            def inspect(self):
                return {'native': {'pending': {'command': 'save', 'checkpoint': 'must-reject-busy'}}}
            def close(self):
                if self.kind in active:
                    raise AssertionError('unmounted with a held reference')
        with patch.object(fixture, 'DeltaFSCore', Delta), patch.object(fixture, 'held_reference', held):
            results = fixture.delta_busy_controls(ROOT, directory / 'controls', None)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(row['passed'] and row['cleanup_completed'] and row['reference_released_before_unmount'] for row in results))
        self.assertTrue(all(not row['mutating_cli_retried'] for row in results))

    def test_delta_unexpected_native_acceptance_fails_control(self):
        directory = self.directory()
        class Delta:
            def __init__(self, root, output, *args):
                self.output = output
                output.mkdir(parents=True)
                self.points, self.fenced = {}, None
            def prepare(self, source):
                return source
            def checkpoint(self, identifier):
                self.points[identifier] = {'unexpected': 'success'}
            def inspect(self):
                return {'native': {'pending': None}}
            def close(self):
                pass
        with patch.object(fixture, 'DeltaFSCore', Delta):
            results = fixture.delta_busy_controls(ROOT, directory / 'controls', None)
        self.assertTrue(all(not row['passed'] and row['cleanup_completed'] for row in results))

    def test_branch_cleanup_still_runs_after_inspect_failure(self):
        directory = self.directory()
        closed = []
        class FailedBranch:
            def __init__(self, root, output, *args):
                self.output = output
            def prepare(self, source):
                raise RuntimeError('native prepare failed')
            def inspect(self):
                raise RuntimeError('native inspect failed')
            def close(self):
                closed.append(self.output)
        with patch.object(fixture, 'BranchFS', FailedBranch):
            results = fixture.branch_semantic_probes(ROOT, directory / 'probes', None)
        self.assertEqual(len(closed), 4)
        self.assertTrue(all(not row['passed'] and row['cleanup_completed'] and row['inspect_error'] for row in results))


if __name__ == '__main__':
    unittest.main()
