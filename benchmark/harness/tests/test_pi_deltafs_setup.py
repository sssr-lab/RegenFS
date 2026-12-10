"""DeltaFS uses its frozen CLI path, not per-command build proof hashing."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from methods import deltafs_core


class DeltaSetupTests(unittest.TestCase):
    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        core = root / 'baseline/deltafs/deltafs_core.py'
        core.parent.mkdir(parents=True)
        core.write_text('# frozen first-party CLI\n')
        return root, core

    def test_setup_retains_public_source_guard_without_build_or_kernel_hash_receipt(self):
        root, core = self.fixture()
        with patch.object(deltafs_core.platform, 'system', return_value='Linux'), \
                patch('runtime_setup.verify_sources', return_value={'pi': {'commit': 'fixed'}}) as guard, \
                patch.object(deltafs_core.shutil, 'which', return_value='/existing/tool'), \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('redundant build hash')):
            result = deltafs_core.setup(root)
        guard.assert_called_once_with(root)
        self.assertTrue(result['ready'])
        self.assertEqual(result['core'], str(core))
        for field in ('source_sha256', 'kernel_identity', 'sources', 'build_identity'):
            self.assertNotIn(field, result)

    def test_cli_reuses_selected_path_without_per_command_source_hash(self):
        root, core = self.fixture()
        driver = deltafs_core.DeltaFSCore(root, root / 'output', None)
        driver.setup_receipt = dict(ready=True, core=str(core))
        driver.native_root = root / 'native'
        with patch.object(driver, 'command', return_value='{"pending":null}') as command, \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('per-CLI source hash')):
            self.assertEqual(driver._cli('inspect'), {'pending': None})
            self.assertEqual(driver._cli('inspect'), {'pending': None})
        self.assertEqual(command.call_count, 2)
        self.assertEqual(command.call_args.args[0][:2], ['python3', str(core)])
        core.unlink()
        with patch.object(driver, 'command') as command:
            with self.assertRaisesRegex(RuntimeError, 'CLI.*unavailable'):
                driver._cli('inspect')
            command.assert_not_called()

    def test_fixed_source_or_missing_cli_failure_cannot_be_reported_ready(self):
        root, core = self.fixture()
        with patch.object(deltafs_core.platform, 'system', return_value='Linux'), \
                patch('runtime_setup.verify_sources', side_effect=RuntimeError('dirty pinned baseline')):
            with self.assertRaisesRegex(RuntimeError, 'dirty pinned'):
                deltafs_core.setup(root)
        core.unlink()
        with patch.object(deltafs_core.platform, 'system', return_value='Linux'), \
                patch('runtime_setup.verify_sources', return_value={}), \
                patch.object(deltafs_core.shutil, 'which', return_value='/existing/tool'):
            with self.assertRaisesRegex(RuntimeError, 'CLI.*unavailable'):
                deltafs_core.setup(root)


if __name__ == '__main__':
    unittest.main()
