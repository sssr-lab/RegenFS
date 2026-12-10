import importlib.util
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / 'apply-patches.py'
spec = importlib.util.spec_from_file_location('apply_patches', SCRIPT)
patches_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(patches_mod)


class PatchReplayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / 'repo'
        self.repo.mkdir()
        self.patch_dir = self.root / 'patches'
        self.patch_dir.mkdir()
        self.git('init', '-q', '-b', 'master')
        self.git('config', 'user.name', 'Patch Test')
        self.git('config', 'user.email', 'patch-test@example.invalid')
        self.commit('base', 'base\n')
        self.base = self.git('rev-parse', 'HEAD')
        self.commit('first', 'first\n')
        first = self.git('rev-parse', 'HEAD')
        self.commit('final', 'final\n')
        for index, commit in enumerate((first, self.git('rev-parse', 'HEAD'))):
            (self.patch_dir / f'{index:04d}.patch').write_text(
                self.git('format-patch', '-1', '--stdout', commit) + '\n')
        self.canonical = self.git('rev-parse', 'HEAD')

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.repo), *args], text=True).strip()

    def commit(self, message, content):
        (self.repo / 'value').write_text(content)
        self.git('add', 'value')
        self.git('commit', '-qm', message)

    def run_check(self, *args, env=None):
        return subprocess.run([sys.executable, str(SCRIPT), str(self.repo), self.base,
                               'master', str(self.patch_dir), *args],
                              text=True, capture_output=True, env=env)

    def test_equivalent_squashed_history_is_preserved(self):
        self.git('reset', '--soft', self.base)
        self.git('commit', '-qm', 'squashed implementation')
        before = self.git('rev-parse', 'HEAD')
        result = self.run_check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git('rev-parse', 'HEAD'), before)
        self.assertEqual(self.git('status', '--porcelain'), '')

    def test_local_followup_is_preserved_but_export_check_rejects_it(self):
        self.commit('local followup', 'local\n')
        self.assertEqual(self.run_check('--check').returncode, 0)
        self.assertNotEqual(self.run_check('--check', '--require-head').returncode, 0)

    def test_whitespace_difference_is_not_patch_id_equivalence(self):
        self.git('reset', '--hard', self.base)
        self.commit('different implementation', ' final\n')
        self.assertNotEqual(self.run_check().returncode, 0)
        self.assertEqual((self.repo / 'value').read_text(), ' final\n')

    def test_invalid_patch_fails_without_changing_real_index(self):
        (self.patch_dir / '0001.patch').write_text('not a patch\n')
        before = self.git('write-tree')
        self.assertNotEqual(self.run_check('--check').returncode, 0)
        self.assertEqual(self.git('write-tree'), before)

    def test_dirty_source_is_rejected(self):
        (self.repo / 'untracked').write_text('local work')
        self.assertNotEqual(self.run_check('--check').returncode, 0)

    def test_fresh_check_does_not_apply_and_setup_applies_once(self):
        self.git('reset', '--hard', self.base)
        self.assertEqual(self.run_check('--check').returncode, 0)
        self.assertEqual(self.git('rev-parse', 'HEAD'), self.base)
        result = self.run_check()
        self.assertEqual(result.returncode, 0, result.stderr)
        applied = self.git('rev-parse', 'HEAD')
        self.assertEqual((self.repo / 'value').read_text(), 'final\n')
        self.assertEqual(self.run_check().returncode, 0)
        self.assertEqual(self.git('rev-parse', 'HEAD'), applied)

    def test_build_setup_at_the_pin_applies_the_stacks(self):
        # vm build runs setup with --require-head on a fresh checkout at the pin.
        self.git('reset', '--hard', self.base)
        self.assertNotEqual(self.run_check('--check', '--require-head').returncode, 0)
        self.assertEqual(self.git('rev-parse', 'HEAD'), self.base)
        result = self.run_check('--require-head')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('applied 2 patches', result.stdout)
        self.assertEqual((self.repo / 'value').read_text(), 'final\n')
        self.assertEqual(self.run_check('--check', '--require-head').returncode, 0)

    def test_setup_extends_a_replay_of_an_earlier_export(self):
        # A host replayed the earlier export; the new export adds a patch.
        self.git('reset', '--hard', self.base)
        newer = self.patch_dir / '0001.patch'
        held = self.root / 'held.patch'
        newer.rename(held)
        self.assertEqual(self.run_check().returncode, 0)
        self.assertEqual((self.repo / 'value').read_text(), 'first\n')
        earlier = self.git('rev-parse', 'HEAD')
        held.rename(newer)
        self.assertNotEqual(self.run_check('--check', '--require-head').returncode, 0)
        result = self.run_check('--require-head')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('extended an earlier export by 1 patches', result.stdout)
        self.assertEqual((self.repo / 'value').read_text(), 'final\n')
        self.assertEqual(self.git('rev-parse', 'HEAD~1'), earlier)
        self.assertEqual(self.run_check('--check', '--require-head').returncode, 0)
        extended = self.git('rev-parse', 'HEAD')
        self.assertEqual(self.run_check('--require-head').returncode, 0)
        self.assertEqual(self.git('rev-parse', 'HEAD'), extended)

    def test_local_work_on_an_earlier_export_is_not_extended(self):
        self.git('reset', '--hard', self.base)
        newer = self.patch_dir / '0001.patch'
        held = self.root / 'held.patch'
        newer.rename(held)
        self.assertEqual(self.run_check().returncode, 0)
        self.commit('local work', 'local\n')
        local = self.git('rev-parse', 'HEAD')
        held.rename(newer)
        self.assertNotEqual(self.run_check('--require-head').returncode, 0)
        self.assertEqual(self.git('rev-parse', 'HEAD'), local)

    def test_hook_git_environment_does_not_redirect_submodule(self):
        env = dict(os.environ, GIT_DIR=str(self.root / 'nonexistent-git'),
                   GIT_INDEX_FILE=str(self.root / 'other-index'))
        result = self.run_check('--check', env=env)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_fresh_preflight_rejects_wrong_branch(self):
        self.git('reset', '--hard', self.base)
        self.git('switch', '-c', 'feature')
        self.assertNotEqual(self.run_check('--check').returncode, 0)

    def test_missing_patch_directory_is_not_an_empty_stack(self):
        shutil.rmtree(self.patch_dir)
        self.assertNotEqual(self.run_check('--check').returncode, 0)

    def shared(self):
        path = SCRIPT.with_name('patch_series.py')
        self.assertTrue(path.is_file(), 'shared series reader/export is missing')
        binding = importlib.util.spec_from_file_location('shared_patch_series', path)
        module = importlib.util.module_from_spec(binding)
        binding.loader.exec_module(module)
        return module

    def ordered_series(self):
        (self.patch_dir / '0000.patch').rename(self.patch_dir / 'z-first.patch')
        (self.patch_dir / '0001.patch').rename(self.patch_dir / 'a-second.patch')
        (self.patch_dir / 'series').write_text('# explicit dependency order\nz-first.patch\n\na-second.patch\n')

    def test_series_cli_uses_declared_order_and_leaves_original_index_unchanged(self):
        self.ordered_series()
        before = self.git('write-tree')
        result = subprocess.run([sys.executable, str(SCRIPT), str(self.repo), self.base, 'master',
                                 '--series', str(self.patch_dir), '--check'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git('write-tree'), before)
        self.assertEqual(self.git('rev-parse', 'HEAD'), self.canonical)

    def test_series_rejects_missing_duplicate_unlisted_and_escaping_paths(self):
        shared = self.shared()
        for content in ('0000.patch\n0000.patch\n', 'missing.patch\n', '../outside.patch\n', '/absolute.patch\n', '0000.patch\n'):
            with self.subTest(series=content):
                (self.patch_dir / 'series').write_text(content)
                with self.assertRaises((ValueError, FileNotFoundError)):
                    shared.series_paths(self.patch_dir)

    def test_series_rejects_symlinked_patch(self):
        shared = self.shared()
        target = self.patch_dir / '0000.patch'
        content = target.read_bytes()
        target.unlink()
        other = self.root / 'outside.patch'
        other.write_bytes(content)
        target.symlink_to(other)
        (self.patch_dir / 'series').write_text('0000.patch\n0001.patch\n')
        with self.assertRaises(ValueError):
            shared.series_paths(self.patch_dir)

    def prepared(self, shared, count=None):
        self.git('reset', '-q', '--hard', self.base)
        self.ordered_series()
        if count is not None:
            names = ['z-first.patch', 'a-second.patch'][:count]
            for name in ('z-first.patch', 'a-second.patch')[count:]:
                (self.patch_dir / name).rename(self.root / name)
            (self.patch_dir / 'series').write_text(''.join(name + '\n' for name in names))
        return shared.prepare_source(self.repo, self.base, self.patch_dir)

    def restore_series(self):
        for name in ('z-first.patch', 'a-second.patch'):
            if (self.root / name).exists():
                (self.root / name).rename(self.patch_dir / name)
        (self.patch_dir / 'series').write_text('z-first.patch\na-second.patch\n')

    def test_prepare_applies_series_from_pin(self):
        shared = self.shared()
        self.git('reset', '-q', '--hard', self.base)
        self.ordered_series()
        with patch.dict(os.environ, GIT_DIR='/absent/foreign', GIT_INDEX_FILE='/absent/index'):
            tree = shared.prepare_source(self.repo, self.base, self.patch_dir)
        self.assertEqual(tree, self.git('rev-parse', 'HEAD^{tree}'))
        self.assertEqual(tree, self.git('rev-parse', self.canonical + '^{tree}'))
        self.assertEqual(self.git('branch', '--show-current'), shared.BRANCH)
        self.assertEqual(self.git('status', '--porcelain'), '')

    def test_prepare_is_idempotent_and_extends_an_older_series(self):
        shared = self.shared()
        self.prepared(shared, count=1)
        self.assertEqual((self.repo / 'value').read_text(), 'first\n')
        self.restore_series()
        tree = shared.prepare_source(self.repo, self.base, self.patch_dir)
        head = self.git('rev-parse', 'HEAD')
        self.assertEqual((self.repo / 'value').read_text(), 'final\n')
        self.assertEqual(shared.prepare_source(self.repo, self.base, self.patch_dir), tree)
        self.assertEqual(self.git('rev-parse', 'HEAD'), head)

    def test_prepare_rejects_unexported_work_and_dirty_checkout(self):
        shared = self.shared()
        self.prepared(shared)
        self.commit('local work', 'local\n')
        head = self.git('rev-parse', 'HEAD')
        with self.assertRaisesRegex(ValueError, 'prefix'):
            shared.prepare_source(self.repo, self.base, self.patch_dir)
        self.assertEqual(self.git('rev-parse', 'HEAD'), head)
        (self.repo / 'untracked').write_text('local')
        with self.assertRaisesRegex(ValueError, 'untracked'):
            shared.prepare_source(self.repo, self.base, self.patch_dir)

    def test_prepare_failed_patch_restores_the_starting_commit(self):
        shared = self.shared()
        self.git('reset', '-q', '--hard', self.base)
        self.ordered_series()
        (self.patch_dir / 'a-second.patch').write_text('not a patch\n')
        with self.assertRaises(ValueError):
            shared.prepare_source(self.repo, self.base, self.patch_dir)
        self.assertEqual(self.git('rev-parse', 'HEAD'), self.base)
        self.assertEqual(self.git('status', '--porcelain'), '')

if __name__ == '__main__':
    unittest.main()
