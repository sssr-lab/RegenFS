"""Fresh-checkout entry contracts without network, build or VM operations."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class PiEntrypointsTests(unittest.TestCase):
    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        for directory in ('scripts', 'benchmark', 'bin'):
            (root / directory).mkdir()
        for name in ('start.sh', 'scripts/setup-environment.sh'):
            shutil.copy2(ROOT / name, root / name)
        (root / 'scripts/install-hooks.sh').write_text('#!/bin/sh\nprintf "hooks\\n" >> "$CALL_LOG"\n')
        (root / 'benchmark/run.sh').write_text('#!/bin/sh\nprintf "common" >> "$CALL_LOG"\nprintf " <%s>" "$@" >> "$CALL_LOG"\nprintf "\\n" >> "$CALL_LOG"\n')
        (root / 'bin/git').write_text('#!/bin/sh\nprintf "git" >> "$CALL_LOG"\nprintf " <%s>" "$@" >> "$CALL_LOG"\nprintf "\\n" >> "$CALL_LOG"\n')
        for name in ('scripts/install-hooks.sh', 'benchmark/run.sh', 'bin/git'):
            (root / name).chmod(0o755)
        environment = dict(os.environ, CALL_LOG=str(root / 'calls'), PATH=str(root / 'bin') + os.pathsep + os.environ['PATH'])
        environment.pop('AGENTSFS_PYTHON', None)
        return root, environment

    def test_fresh_start_initializes_only_missing_pins_from_any_cwd(self):
        root, env = self.fixture()
        existing = root / 'pi'
        existing.mkdir()
        (existing / '.git').write_text('preserved private local fixture\n')
        result = subprocess.run(['bash', str(root / 'start.sh')], cwd='/', env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = (root / 'calls').read_text().splitlines()
        updates = [line for line in calls if '<update>' in line]
        self.assertEqual(len(updates), 7)
        self.assertTrue(all('openclaw' not in line for line in calls))
        self.assertTrue(all('<pi>' not in line for line in updates))
        self.assertTrue(any('<baseline/contextfs>' in line for line in updates))
        self.assertNotIn('hooks', calls)
        self.assertEqual((existing / '.git').read_text(), 'preserved private local fixture\n')

    def test_normal_setup_delegates_common_cli_exact_argv_and_no_vm_entry(self):
        root, env = self.fixture()
        result = subprocess.run(['bash', str(root / 'scripts/setup-environment.sh'), '--offline', '--systems', 'nocp',
                                 '--source-cache', '/tmp/path with spaces'], cwd='/', env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((root / 'calls').read_text().splitlines(), [
            'common <setup> <--offline> <--systems> <nocp> <--source-cache> </tmp/path with spaces>'])

    def test_inspect_and_preflight_do_not_install_hooks_or_setup(self):
        root, env = self.fixture()
        python = root / 'bin/python3'
        python.write_text('#!/bin/sh\nprintf "python" >> "$CALL_LOG"\nprintf " <%s>" "$@" >> "$CALL_LOG"\nprintf "\\n" >> "$CALL_LOG"\n')
        python.chmod(0o755)
        for flag, expected in (('--check', 'python <scripts/pi-runtime.py> <inspect>'),
                               ('--preflight', 'python <scripts/check-setup.py>')):
            with self.subTest(flag=flag):
                if (root / 'calls').exists():
                    (root / 'calls').unlink()
                result = subprocess.run(['bash', str(root / 'scripts/setup-environment.sh'), flag], env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((root / 'calls').read_text().strip(), expected)

    def test_kernel_provisioning_is_explicit_and_independent(self):
        script = ROOT / 'scripts/provision-kernel-vm.sh'
        result = subprocess.run(['bash', str(script), '--help'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--provision', result.stdout)
        self.assertIn('patches/linux/baseline patches/linux/agentsfs', script.read_text())
        exported = subprocess.run(['bash', str(ROOT / 'scripts/export-linux-patches.sh'), '--help'], capture_output=True, text=True)
        self.assertEqual(exported.returncode, 0, exported.stderr)
        self.assertIn('<this repo>/patches/linux/agentsfs', exported.stdout)
        source = script.read_text()
        self.assertNotIn('openclaw', source.lower())
        self.assertIn('debian13-qemu/build-kernel.sh --build-only', source)
        self.assertIn('./reboot-latest-build.sh', source)
        self.assertIn('test-agentfs-sidecar-restore.sh', source)
        ordinary = (ROOT / 'scripts/setup-environment.sh').read_text()
        self.assertNotIn('provision-kernel-vm.sh', ordinary)
        self.assertNotIn('debian13-qemu/stop.sh', ordinary)



if __name__ == '__main__':
    unittest.main()
