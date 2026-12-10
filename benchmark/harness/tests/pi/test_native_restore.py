"""A method's own refused restore is its result; harness checks keep their errors."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
from events import EventLog
from methods.crab import Crab
from native_restore import NativeRestoreFailed
from registered_recovery_contextfs import native_navigate


def agentsfs_driver_module():
    spec = importlib.util.spec_from_file_location('agentsfs_pi_driver_native_restore', HARNESS / 'agentsfs/driver.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NativeRestoreTests(unittest.TestCase):
    def crab(self, root, failure):
        instance = object.__new__(Crab)
        instance.control, instance.epoch = root, 0
        (root / 'epoch.json').write_text('{"epoch":0}')
        instance.events = EventLog(root / 'events.jsonl', dict(recoveryEpoch=0))
        instance.drain_events = lambda: None
        instance.agent = SimpleNamespace(recovery_epoch=0, on_restore=lambda _: self.fail('a failed restore cannot rebind'))
        instance.sandbox = SimpleNamespace(restore=Mock(side_effect=failure))
        return instance

    def test_crab_job_failure_reported_by_its_sdk_is_the_method_result(self):
        with tempfile.TemporaryDirectory() as temporary:
            # E3A chain: zfs rollback had destroyed the target's snapshot.
            instance = self.crab(Path(temporary), RuntimeError('restore failed: status=failed message='))
            with self.assertRaisesRegex(NativeRestoreFailed, 'crab native restore reported failure: restore failed'):
                instance.restore(dict(checkpoint_id='ckpt-b', scope='filesystem+process'))

    def test_other_crab_errors_stay_harness_errors(self):
        with tempfile.TemporaryDirectory() as temporary:
            instance = self.crab(Path(temporary), RuntimeError('daemon connection reset'))
            with self.assertRaises(RuntimeError) as caught:
                instance.restore(dict(checkpoint_id='ckpt-b', scope='filesystem+process'))
            self.assertNotIsInstance(caught.exception, NativeRestoreFailed)

    def test_agentsfs_managed_restore_refusal_is_the_method_result(self):
        module = agentsfs_driver_module()
        driver = object.__new__(module.AgentSfsDriver)
        driver.stop_proxy = lambda: None
        refused = subprocess.CalledProcessError(1, ['python3', 'agentfs-managed.py', 'restore', '--target-gen', '2'],
                                                stderr='restore failed: Invalid argument\n')
        driver.adapter = SimpleNamespace(restore=Mock(side_effect=refused))
        with self.assertRaisesRegex(NativeRestoreFailed, 'Invalid argument'):
            driver.restore('seeded-owner-1-generation-2')
        driver.adapter = SimpleNamespace(restore=Mock(side_effect=ValueError('owner journal differs')))
        with self.assertRaises(ValueError):
            driver.restore('seeded-owner-1-generation-2')

    def test_contextfs_extension_refusing_navigation_is_the_method_result(self):
        worker = Mock()
        worker.call.side_effect = RuntimeError('tree restore target is not a checkpoint')
        with self.assertRaisesRegex(NativeRestoreFailed, 'contextfs native restore reported failure'):
            native_navigate(worker, dict(targetId='leaf'), timeout=5)
        worker.call.side_effect = None
        worker.call.return_value = dict(cancelled=False)
        self.assertEqual(native_navigate(worker, dict(targetId='leaf'), timeout=5), dict(cancelled=False))


if __name__ == '__main__':
    unittest.main()


class OwnerStartupFailureTests(unittest.TestCase):
    def test_an_owner_that_exits_before_ready_reports_the_tail_of_its_log(self):
        # A cold POLICY_RECOVER refused with split_alias (or any other startup
        # failure) ends the owner before it is ready. Its log stays in the
        # guest, so the row's error must carry the owner's own account.
        module = agentsfs_driver_module()
        with tempfile.TemporaryDirectory() as td:
            driver = module.AgentSfsDriver(HARNESS.parents[1], Path(td) / 'native', 'base',
                                           image_id='sha256:' + 'a' * 64)
            adapter = driver.adapter
            for directory in (adapter.root, adapter.state, adapter.runtime):
                directory.mkdir(parents=True, exist_ok=True)

            class Exited:
                def __init__(self, argv, **kwargs):
                    kwargs['stdout'].write(b'earlier output\n' * 400)
                    kwargs['stdout'].write(b'RuntimeError: policy recovery failed: Structure needs cleaning\n'
                                           b'policy recovery deps/rg-1: split_alias\n\xff\n')

                def poll(self):
                    return 1
            with patch('subprocess.Popen', Exited), \
                    self.assertRaisesRegex(RuntimeError, 'policy recovery failed(.|\n)*split_alias') as caught:
                adapter._launch_owner()
            message = str(caught.exception)
            self.assertLess(len(message), module.OWNER_LOG_TAIL + 300)
            self.assertIn('exited before it was ready', message)
            # A log that cannot be read is named, not a second error.
            missing = Path(td) / 'gone' / 'service.log'
            self.assertIn('unreadable', module.owner_log_tail(missing))
