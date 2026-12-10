"""Fresh common profile preparation; local Git fixture, no image/model/tests."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[2] / 'vm-scripts/task-hooks.d/swe-bench-verified'
SPEC = importlib.util.spec_from_file_location('pytest_workspace_temp', HERE / 'pytest-dev__pytest-6197.workspace-temp.py')
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)


class WorkspaceTempPreparationTests(unittest.TestCase):
    def fixture(self, root):
        source = root / 'original'
        source.mkdir()
        (source / '.gitignore').write_text('.tox\n')
        (source / 'required.py').write_text('public_source = 1\n')
        os.link(source / 'required.py', source / 'required-alias.py')
        subprocess.run(['git', 'init', str(source)], check=True, capture_output=True)
        subprocess.run(['git', '-C', str(source), 'add', '.'], check=True, capture_output=True)
        subprocess.run(['git', '-C', str(source), '-c', 'user.name=Public Fixture', '-c', 'user.email=fixture@example.invalid',
                        '-c', 'commit.gpgsign=false', 'commit', '-m', 'public fixture'], check=True, capture_output=True)
        commit = helper.git(source, 'rev-parse', 'HEAD')
        spec = root / 'original-spec.json'
        spec.write_text(json.dumps({'source_dir': str(source), 'task': {'suite': 'swe-bench-verified',
            'task_id': 'pytest-dev__pytest-6197', 'source_commit': commit},
            'sandbox': {'workdir': '/testbed', 'image_id': 'sha256:' + 'a' * 64,
                        'env': {'PATH': 'original-path'}, 'resources': {'cpus': 2, 'memory': '4g'}},
            'max_model_requests': 80, 'recovery': {'enabled': True}}))
        return source, spec

    def test_exact_empty_directory_addition_git_clean_original_unchanged_and_common_env(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, spec = self.fixture(root)
            before = helper.oracle(source)
            output, prepared, receipt = root / 'fresh', root / 'prepared.json', root / 'receipt.json'
            result = helper.prepare(spec, output, prepared, receipt)
            self.assertTrue(helper.compare_oracles(before, helper.oracle(source))['passed'])
            self.assertEqual(set(result['source_difference']['extra']), {'.tox', helper.RELATIVE})
            self.assertEqual(result['source_difference']['changed'], [])
            self.assertEqual((output / 'required.py').stat().st_ino, (output / 'required-alias.py').stat().st_ino)
            self.assertTrue(result['source_git_clean'])
            self.assertFalse(result['runtime_qualified'])
            rewritten = json.loads(prepared.read_text())
            self.assertEqual(rewritten['max_model_requests'], 80)
            self.assertEqual(rewritten['recovery'], {'enabled': True})
            self.assertEqual(rewritten['sandbox']['env']['PATH'], 'original-path')
            for key in ('TMPDIR', 'TMP', 'TEMP'):
                self.assertEqual(rewritten['sandbox']['env'][key], '/testbed/' + helper.RELATIVE)
            self.assertFalse(list((output / helper.RELATIVE).iterdir()))

    def test_reusing_outputs_or_old_ignored_temp_rejected_without_deletion(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, spec = self.fixture(root)
            old = source / '.tox/existing'
            old.mkdir(parents=True)
            (old / 'keep.txt').write_text('retain old temp')
            with self.assertRaisesRegex(ValueError, 'already contains'):
                helper.prepare(spec, root / 'fresh', root / 'prepared.json', root / 'receipt.json')
            self.assertEqual((old / 'keep.txt').read_text(), 'retain old temp')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, spec = self.fixture(root)
            (root / 'fresh').mkdir()
            with self.assertRaises(FileExistsError):
                helper.prepare(spec, root / 'fresh', root / 'prepared.json', root / 'receipt.json')

    def test_changed_public_source_or_spec_inside_fresh_source_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, spec = self.fixture(root)
            (source / 'required.py').write_text('changed = 1\n')
            with self.assertRaisesRegex(ValueError, 'must be clean'):
                helper.prepare(spec, root / 'fresh', root / 'prepared.json', root / 'receipt.json')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, spec = self.fixture(root)
            with self.assertRaisesRegex(ValueError, 'outside fresh'):
                helper.prepare(spec, root / 'fresh', root / 'fresh/spec.json', root / 'receipt.json')


if __name__ == '__main__':
    unittest.main()
