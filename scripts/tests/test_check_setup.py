import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / 'check-setup.py'


class StagedPreflightFixture(unittest.TestCase):
    """The staged-snapshot fixture both test classes share; it holds no tests."""
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for path in ('scripts/tests', 'benchmark/harness/tests', '.githooks'):
            (self.root / path).mkdir(parents=True)
        shutil.copyfile(SCRIPT, self.root / 'scripts/check-setup.py')
        shared = SCRIPT.with_name('patch_series.py')
        if shared.is_file():
            shutil.copyfile(shared, self.root / 'scripts/patch_series.py')
        (self.root / 'start.sh').write_text('#!/bin/bash\ntrue\n')
        (self.root / 'scripts/tests/test_sample.py').write_text(
            'import unittest\nclass Sample(unittest.TestCase):\n'
            '    def test_valid(self): self.assertTrue(True)\n')
        (self.root / 'benchmark/harness/tests/__init__.py').write_text('')
        for name in ('test_agentfs_recovery_controller.py', 'test_agentfs_interval_boundary_controller.py'):
            (self.root / 'benchmark/harness/tests' / name).write_text(
                'import unittest\nclass Sample(unittest.TestCase):\n'
                '    def test_valid(self): self.assertTrue(True)\n')
        self.target = self.root / 'scripts/sample.py'
        self.target.write_text('value = 1\n')
        self.git('init', '-q')
        self.git('config', 'user.name', 'Hook Test')
        self.git('config', 'user.email', 'hook-test@example.invalid')
        self.git('add', '.')
        self.git('commit', '-qm', 'fixture')

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args], text=True)

    def check(self):
        return subprocess.run([sys.executable, str(self.root / 'scripts/check-setup.py'), '--staged'],
                              capture_output=True, text=True)


class StagedPreflightTests(StagedPreflightFixture):
    def test_broken_staged_file_cannot_be_hidden_by_worktree_fix(self):
        self.target.write_text('value = (\n')
        self.git('add', 'scripts/sample.py')
        self.target.write_text('value = 2\n')
        before = self.git('write-tree')
        self.assertNotEqual(self.check().returncode, 0)
        self.assertEqual(self.git('write-tree'), before)
        self.assertEqual(self.target.read_text(), 'value = 2\n')

    def test_unstaged_breakage_does_not_change_valid_staged_snapshot(self):
        self.target.write_text('value = (\n')
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.target.read_text(), 'value = (\n')

    def test_staged_renamed_kernel_stack_keeps_require_head_guard(self):
        import json
        head = self.git('rev-parse', 'HEAD').strip()
        old = self.root / 'patches/agentsfs/linux/0001.patch'
        old.parent.mkdir(parents=True)
        old.write_text('format-patch fixture bytes\n')
        recorder = self.root / 'scripts/apply-patches.py'
        recorder.write_text('import json,sys\nfrom pathlib import Path\n'
            'Path(sys.argv[1]).parent.joinpath("patch-call.json").write_text(json.dumps(sys.argv[1:]))\n')
        self.git('add', 'patches', 'scripts/apply-patches.py')
        self.git('update-index', '--add', '--cacheinfo', f'160000,{head},linux-6.12')
        self.git('commit', '-qm', 'kernel patch fixture')
        (self.root / 'linux-6.12/.git').mkdir(parents=True)
        destination = self.root / 'patches/linux/agentsfs'
        destination.mkdir(parents=True)
        self.git('mv', 'patches/agentsfs/linux/0001.patch', 'patches/linux/agentsfs/0001.patch')
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = json.loads((self.root / 'patch-call.json').read_text())
        self.assertEqual(Path(arguments[3]).parts[-3:], ('patches', 'linux', 'baseline'))
        self.assertTrue(arguments[4].endswith('/patches/linux/agentsfs'))
        self.assertEqual(arguments[-2:], ['--check', '--require-head'])
        self.assertEqual((destination / '0001.patch').read_bytes(), b'format-patch fixture bytes\n')

    def test_required_controller_suite_cannot_be_deleted_from_index(self):
        self.git('rm', 'benchmark/harness/tests/test_agentfs_recovery_controller.py')
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Required preflight test suite missing', result.stderr)

    def test_obsolete_candidate_preflight_cannot_reactivate_old_runtime(self):
        result = subprocess.run([sys.executable, str(self.root / 'scripts/check-setup.py'),
                                 '--staged', '--candidate-manifest', 'obsolete.json'],
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('unrecognized arguments', result.stderr)

    def test_any_gitlink_change_is_blocked_if_pi_guard_missing(self):
        # The kernel gitlink and a baseline gitlink are refused by the same branch.
        head = self.git('rev-parse', 'HEAD').strip()
        for path in ('linux-6.12', 'baseline/contextfs'):
            with self.subTest(path=path):
                self.git('update-index', '--add', '--cacheinfo', f'160000,{head},{path}')
                result = self.check()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('export patches', result.stderr)
                self.git('update-index', '--force-remove', path)


class ActiveSeriesTests(StagedPreflightFixture):
    def active_fixture(self):
        native = self.root / 'baseline/contextfs'
        native.mkdir(parents=True)
        def native_git(*args):
            return subprocess.check_output(['git', '-C', str(native), *args], text=True).strip()
        native_git('init', '-q', '-b', 'master')
        native_git('config', 'user.name', 'Series fixture')
        native_git('config', 'user.email', 'series@example.invalid')
        (native / 'value').write_text('base\n')
        native_git('add', '.')
        native_git('commit', '-qm', 'base')
        base = native_git('rev-parse', 'HEAD')
        # The repair is developed on agentsfs-series and exported with format-patch.
        native_git('switch', '-q', '-c', 'agentsfs-series')
        (native / 'value').write_text('patched\n')
        native_git('commit', '-qam', 'fix: patched value')
        patch_bytes = native_git('format-patch', '-1', '--stdout', 'HEAD')
        shutil.copyfile(SCRIPT.with_name('apply-patches.py'), self.root / 'scripts/apply-patches.py')
        self.git('add', 'scripts')
        self.git('update-index', '--add', '--cacheinfo', f'160000,{base},baseline/contextfs')
        self.git('commit', '-qm', 'pristine registered baseline')
        directory = self.root / 'patches/contextfs'
        directory.mkdir(parents=True)
        (directory / 'series').write_text('0001.patch\n')
        (directory / '0001.patch').write_text(patch_bytes)
        self.git('add', 'patches')
        return native, directory, patch_bytes

    def test_staged_invalid_patch_cannot_be_hidden_by_worktree_repair(self):
        native, directory, good = self.active_fixture()
        (directory / '0001.patch').write_text('broken staged patch\n')
        self.git('add', 'patches')
        (directory / '0001.patch').write_text(good)
        before = self.git('write-tree')
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.git('write-tree'), before)
        self.assertEqual((native / 'value').read_text(), 'patched\n')

    def test_good_staged_series_replays_while_submodule_head_and_index_are_preserved(self):
        native, directory, _ = self.active_fixture()
        before = self.git('write-tree')
        (directory / '0001.patch').write_text('broken unstaged patch\n')
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('contextfs: staged series replay', result.stdout)
        self.assertEqual(self.git('write-tree'), before)
        self.assertEqual((native / 'value').read_text(), 'patched\n')

    def test_affected_stack_missing_local_base_fails_without_fetching(self):
        native, _, _ = self.active_fixture()
        shutil.rmtree(native / '.git')
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('prepare the fixed source', result.stderr)

    def test_unknown_staged_stack_is_not_silently_skipped(self):
        directory = self.root / 'patches/new-native'
        directory.mkdir(parents=True)
        (directory / 'series').write_text('0001.patch\n')
        (directory / '0001.patch').write_text('not authorized\n')
        self.git('add', 'patches')
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unregistered patch stack', result.stderr)

    def test_missing_series_in_changed_active_directory_fails(self):
        _, directory, _ = self.active_fixture()
        (directory / 'series').unlink()
        self.git('add', 'patches')
        self.assertNotEqual(self.check().returncode, 0)

    def test_staged_reader_is_not_replaced_by_unstaged_helper(self):
        self.active_fixture()
        (self.root / 'scripts/patch_series.py').write_text('raise RuntimeError("unstaged reader")\n')
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('contextfs: staged series replay', result.stdout)

    def test_unrelated_staged_edit_does_not_require_inactive_local_source(self):
        native, _, _ = self.active_fixture()
        self.git('commit', '-qm', 'registered active series')
        shutil.rmtree(native / '.git')
        self.target.write_text('value = 2\n')
        self.git('add', 'scripts/sample.py')
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('contextfs: staged series replay', result.stdout)

    def test_changed_common_reader_requires_configured_fixed_source(self):
        native, _, _ = self.active_fixture()
        self.git('commit', '-qm', 'registered active series')
        shutil.rmtree(native / '.git')
        helper = self.root / 'scripts/patch_series.py'
        helper.write_text(helper.read_text() + '\n# changed common reader\n')
        self.git('add', 'scripts/patch_series.py')
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('prepare the fixed source', result.stderr)

    def test_changed_linux_stack_cannot_skip_uninitialized_fixed_source(self):
        head = self.git('rev-parse', 'HEAD').strip()
        self.git('update-index', '--add', '--cacheinfo', f'160000,{head},linux-6.12')
        self.git('commit', '-qm', 'registered kernel')
        directory = self.root / 'patches/linux/agentsfs'
        directory.mkdir(parents=True)
        (directory / '0001.patch').write_text('changed kernel patch\n')
        self.git('add', 'patches')
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('prepare the fixed source', result.stderr)

    def test_staged_series_must_be_exported_from_the_submodule_history(self):
        native, _, _ = self.active_fixture()
        subprocess.run(['git', '-C', str(native), 'switch', '-q', '--detach', 'HEAD~1'], check=True)
        before = self.git('write-tree')
        native_head = subprocess.check_output(['git', '-C', str(native), 'rev-parse', 'HEAD'], text=True)
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('do not describe current HEAD', result.stderr)
        self.assertEqual(self.git('write-tree'), before)
        self.assertEqual(subprocess.check_output(['git', '-C', str(native), 'rev-parse', 'HEAD'], text=True), native_head)
        self.assertEqual((native / 'value').read_text(), 'base\n')

    def test_nested_unregistered_stack_is_rejected_under_active_directory(self):
        self.active_fixture()
        nested = self.root / 'patches/contextfs/new-stack'
        nested.mkdir()
        (nested / 'series').write_text('0001.patch\n')
        (nested / '0001.patch').write_text('unregistered nested patch\n')
        self.git('add', 'patches')
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unregistered patch stack', result.stderr)
        self.assertIn('contextfs/new-stack/', result.stderr)



if __name__ == '__main__':
    unittest.main()
