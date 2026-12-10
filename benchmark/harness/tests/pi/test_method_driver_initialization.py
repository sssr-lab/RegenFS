"""Factory failure ownership and public fixture modes; no native qualification."""
import os
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from audited_runner import method_driver
from events import EventLog
from fixtures import registered_recovery_acceptance as fixture


class MethodInitializationTests(unittest.TestCase):
    def test_public_fixture_source_is_0755_under_private_umask(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'fixture'
            previous = os.umask(0o077)
            try:
                # Stop at the first transport boundary, after real directory creation.
                with patch.object(fixture, 'ThreadingHTTPServer', side_effect=RuntimeError('stop before transport')):
                    with self.assertRaisesRegex(RuntimeError, 'stop before transport'):
                        fixture.acceptance(Path(temporary), {}, output, dict(system='contextfs'), boundary='tool')
                self.assertEqual(output.stat().st_mode & 0o7777, 0o700)
                self.assertEqual((output / 'source').stat().st_mode & 0o7777, 0o755)
                self.assertEqual(os.umask(0o077), 0o077)
            finally:
                os.umask(previous)

    def factory(self, root, *, exists=False, prepare_error=None, close_error=None):
        source = root / 'source'; source.mkdir(); source.chmod(0o755)
        mounted = root / 'mounted'
        if exists: mounted.mkdir(); mounted.chmod(0o755)
        closed = []
        def prepare(_source):
            if prepare_error: raise prepare_error
            return mounted
        def close():
            closed.append('native')
            if close_error: raise close_error
        driver = SimpleNamespace(prepare=prepare, close=close, receipt=dict(source=str(root / 'native-source')),
            worker_options=lambda: dict(extensions=[str(root / 'native-source/extension.ts')]),
            build=root / 'build', state=root / 'state', socket_directory=root / 'control',
            worker_source=Path('/pi-contextfs/source'), worker_build=Path('/pi-contextfs/bin'),
            worker_state=Path('/pi-contextfs/state'), worker_socket=Path('/pi-contextfs-control/control.sock'),
            policy='original-native-policy')
        events = EventLog(root / 'events.jsonl', {})
        spec = dict(system='contextfs', workspace=str(source), workdir='/app')
        return driver, events, spec, mounted, closed

    def test_crab_accepts_a_task_that_declares_no_resource_limits(self):
        # SWE-bench Verified declares no CPU/memory/PID limits (swe.profile.json):
        # its prepared spec carries resources == {}, which is a resource gate that
        # ran, not a missing one.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / 'source'; source.mkdir(); source.chmod(0o755)
            workspace = root / 'crab-workspace'; workspace.mkdir(); workspace.chmod(0o755)
            plan = SimpleNamespace(workspace=workspace, policy='crab-native-policy', close=lambda: None)
            spec = dict(system='crab', workspace=str(source), workdir='/testbed', runtime_profile='linux-criu',
                        native_environment=dict(owner='agentsfs-pi-native'), resources={})
            with patch('methods.crab_task.CrabTaskPlan', return_value=plan) as created:
                driver, actual, *_ = method_driver(root, root / 'trial', spec, {}, EventLog(root / 'events.jsonl', {}))
            created.assert_called_once()
            self.assertIs(driver, plan)
            self.assertEqual(actual, workspace)
            del spec['resources']
            with patch('methods.crab_task.CrabTaskPlan', return_value=plan) as created:
                with self.assertRaisesRegex(ValueError, 'actual OCI resource limits'):
                    method_driver(root, root / 'trial', spec, {}, EventLog(root / 'events-2.jsonl', {}))
            created.assert_not_called()

    def test_real_root_metadata_failure_closes_prepared_owner_and_preserves_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            driver, events, spec, mounted, closed = self.factory(root)
            with patch('methods.contextfs.ContextFS', return_value=driver):
                with self.assertRaises(FileNotFoundError) as caught:
                    method_driver(root, root / 'trial', spec, {}, events)
            self.assertEqual(caught.exception.filename, str(mounted))
            self.assertEqual(closed, ['native'])
            self.assertEqual(events.native_initialization_cleanup['completed_operations'], ['native'])
            self.assertEqual(events.native_initialization_cleanup['errors'], [])

    def test_contextfs_root_mode_deviation_is_allowed_only_when_every_phase_runs_as_root(self):
        from audited_runner import phases_run_as_root
        root_phase = dict(effective=dict(user=0))
        contract = dict(phases=dict(agent=root_phase, scorer=dict(root_phase, stages=[root_phase])))
        self.assertTrue(phases_run_as_root(dict(execution_contract=contract)))
        self.assertFalse(phases_run_as_root({}))
        self.assertFalse(phases_run_as_root(dict(execution_contract=dict(phases=dict(
            agent=root_phase, scorer=dict(root_phase, stages=[dict(effective=dict(user=1000))]))))))
        for as_root in (True, False):
            with self.subTest(as_root=as_root), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                driver, events, spec, mounted, closed = self.factory(root, exists=True)
                Path(spec['workspace']).chmod(0o777)
                if as_root:
                    spec['execution_contract'] = contract
                original = Path.chmod
                def refuse(path, mode, *args, **kwargs):
                    if Path(path) == mounted:
                        raise FileNotFoundError(2, 'No such file or directory', str(mounted))
                    return original(path, mode, *args, **kwargs)
                with patch('methods.contextfs.ContextFS', return_value=driver), patch.object(Path, 'chmod', refuse):
                    if as_root:
                        result = method_driver(root, root / 'trial', spec, {}, events)
                        self.assertEqual(result[1], mounted)
                        self.assertEqual(mounted.stat().st_mode & 0o7777, 0o755)
                        self.assertEqual(closed, [])
                    else:
                        with self.assertRaises(FileNotFoundError):
                            method_driver(root, root / 'trial', spec, {}, events)
                        self.assertEqual(closed, ['native'])

    def test_cleanup_failure_remains_failed_without_masking_original_metadata_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            driver, events, spec, mounted, closed = self.factory(root, close_error=RuntimeError('owned unmount failed'))
            with patch('methods.contextfs.ContextFS', return_value=driver):
                with self.assertRaises(FileNotFoundError) as caught:
                    method_driver(root, root / 'trial', spec, {}, events)
            self.assertEqual(caught.exception.filename, str(mounted))
            self.assertEqual(closed, ['native'])
            self.assertEqual(events.native_initialization_cleanup['state'], 'failed')
            self.assertEqual(events.native_initialization_cleanup['completed_operations'], [])
            self.assertEqual(events.native_initialization_cleanup['errors'],
                [dict(resource='native', error='owned unmount failed')])

    def test_absent_event_sink_preserves_original_error_and_cleanup_receipt(self):
        for close_error in (None, RuntimeError('owned unmount failed')):
            with self.subTest(close_error=close_error), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); original = RuntimeError('mount readiness failed')
                driver, _, spec, _, closed = self.factory(root, prepare_error=original, close_error=close_error)
                with patch('methods.contextfs.ContextFS', return_value=driver):
                    with self.assertRaises(RuntimeError) as caught:
                        method_driver(root, root / 'trial', spec, {}, None)
                self.assertIs(caught.exception, original)
                self.assertEqual(closed, ['native'])
                self.assertEqual(original.native_initialization_cleanup['state'], 'failed' if close_error else 'unknown')
                self.assertEqual(original.native_initialization_cleanup['errors'],
                    [dict(resource='native', error=str(close_error))] if close_error else [])


    def test_trial_manifest_keeps_original_error_and_failed_initialization_cleanup(self):
        from contextlib import ExitStack
        from audited_runner import run_trial
        from runner import Budget
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary)
            driver, _, spec, mounted, closed = self.factory(root, close_error=RuntimeError('owned unmount failed'))
            document = root / 'task.md'; document.write_text('Public fixture task.\n')
            spec.update(identity='fixture:initialization', task_document=str(document), image='sha256:' + 'a' * 64,
                filesystem_profile='fixture-tmpfs-v1', model=dict(id='fixture', fixture=True, maxTokens=16),
                max_total_output_tokens=64, recovery=dict(enabled=False),
                goal_capture=dict(enabled=True, max_rounds=1, auditor=dict(max_output_tokens=16)))
            environment = SimpleNamespace(assert_public=lambda value: None, redact=lambda value: value,
                credential_policy={})
            resources = Mock(storage_result={}, parent_receipt=None, storage_collection_attempt={})
            stack.enter_context(patch('audited_runner.environment_plan', return_value=environment))
            stack.enter_context(patch('resource_collection.TrialResources', return_value=resources))
            stack.enter_context(patch('evidence.bind_sources', return_value={}))
            stack.enter_context(patch('evidence.finish_export', return_value={}))
            stack.enter_context(patch('methods.contextfs.ContextFS', return_value=driver))
            result = run_trial(root, spec, dict(platform='linux-x64', artifact_id='fixture', manifest_sha256='b' * 64),
                root / 'trial', Budget(max_attempts=1))
            self.assertIn(str(mounted), result['error'])
            self.assertEqual(closed, ['native'])
            self.assertEqual(result['acceptance'], 'cleanup_error')
            self.assertEqual(result['runtime_cleanup']['state'], 'failed')
            self.assertNotIn('native', result['runtime_cleanup']['completed_operations'])
            self.assertEqual(result['cleanup_errors'], [dict(resource='native', error='owned unmount failed')])

    def test_success_transfers_owner_without_closing_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            driver, events, spec, mounted, closed = self.factory(root, exists=True)
            with patch('methods.contextfs.ContextFS', return_value=driver):
                result = method_driver(root, root / 'trial', spec, {}, events)
            self.assertIs(result[0], driver)
            self.assertEqual(result[1], mounted)
            self.assertEqual(closed, [])
            self.assertFalse(hasattr(events, 'native_initialization_cleanup'))


if __name__ == '__main__': unittest.main()
