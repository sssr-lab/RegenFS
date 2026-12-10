"""Source-only exporter rejects omitted implementation before any --clean."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'export-linux-patches.sh'


class ExportLinuxTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repo = self.root / 'implementation'
        self.repo.mkdir()
        self.git('init', '-q', '-b', 'master')
        self.git('config', 'user.name', 'Export fixture')
        self.git('config', 'user.email', 'export@example.invalid')
        (self.repo / 'code').write_text('base\n')
        (self.repo / '.gitignore').write_text('ignored-output\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'base')
        self.base = self.git('rev-parse', 'HEAD')
        (self.repo / 'code').write_text('implementation\n')
        self.git('commit', '-qam', 'implementation')
        self.output = self.root / 'patches'
        self.output.mkdir()
        (self.output / 'old.patch').write_text('must survive rejected export\n')

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.repo), *args], text=True).strip()

    def export(self):
        return subprocess.run(['bash', str(SCRIPT), '--kernel', str(self.repo), '--base', self.base,
                               '--patch-dir', str(self.output), '--clean'], capture_output=True, text=True)

    def test_staged_changes_fail_before_clean(self):
        (self.repo / 'code').write_text('not exported\n')
        self.git('add', 'code')
        result = self.export()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.output / 'old.patch').read_text(), 'must survive rejected export\n')

    def test_untracked_changes_fail_before_clean(self):
        (self.repo / 'new-code').write_text('not exported\n')
        result = self.export()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.output / 'old.patch').is_file())

    def test_clean_committed_export_ignores_build_outputs(self):
        (self.repo / 'ignored-output').write_text('generated')
        result = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        patches = list(self.output.glob('*.patch'))
        self.assertEqual(len(patches), 1)
        self.assertIn('+implementation', patches[0].read_text())
        self.assertEqual(self.git('status', '--porcelain'), '')


if __name__ == '__main__':
    unittest.main()
