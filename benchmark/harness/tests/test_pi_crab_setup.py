"""CRAB setup output/cache/metadata contracts; no native build is executed."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
from methods import crab


class CrabSetupTests(unittest.TestCase):
    def test_owned_install_keeps_stderr_logs_and_functional_dependencies_without_build_proofs(self):
        original_cache = os.environ.get('PIP_CACHE_DIR')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            package = None
            receipt = dict(source=str(root / 'pristine'), source_commit='fixed-public', source_policy='pinned-unmodified')
            commands = []
            def run(argv, **options):
                nonlocal package
                commands.append((argv, options))
                self.assertIs(options['stdout'], sys.stderr)
                self.assertIs(options['stderr'], sys.stderr)
                if '-m' in argv and 'venv' in argv:
                    venv = Path(argv[-1])
                    (venv / 'bin').mkdir(parents=True)
                    (venv / 'bin/python').write_text('selected Python fixture')
                    (venv / 'bin/python').chmod(0o755)
                    package = venv / 'lib/python3.13/site-packages/crab'
                    (package / 'host_inspector/bpf').mkdir(parents=True)
                    for name in ('crab','integrations'):
                        path = package.parent / name
                        path.mkdir(exist_ok=True)
                        (path / '__init__.py').write_text('# public fixture\n')
                if '-m' in argv and 'pip' in argv:
                    self.assertEqual(os.environ['PIP_CACHE_DIR'], '/unowned/global-cache')
                    print('Stored wheel in ' + options['env']['PIP_CACHE_DIR'], file=options['stdout'])
                if argv[0] in ('clang', 'gcc'):
                    output = Path(argv[argv.index('-o') + 1])
                    output.write_bytes(b'contract fixture helper')
                    output.chmod(0o755)
                return subprocess.CompletedProcess(argv, 0)
            def output(argv, **options):
                if argv[0] == 'pkg-config':
                    return '-I/selected/include -lbpf'
                if 'json.dumps' in argv[-1]:
                    return json.dumps(dict(crab=str(package), integrations=str(package.parent / 'integrations')))
                return str(package) + '\n'
            archive = Mock(stdout=io.BytesIO(b'fixture archive bytes'))
            archive.wait.return_value = 0
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch.object(crab, 'source_receipt', return_value=receipt), \
                 patch.object(crab.platform, 'system', return_value='Linux'), \
                 patch.object(crab.platform, 'machine', return_value='x86_64'), \
                 patch.object(crab.subprocess, 'Popen', return_value=archive), \
                 patch.object(crab.subprocess, 'run', side_effect=run), \
                 patch.object(crab.subprocess, 'check_output', side_effect=output), \
                 patch.dict(os.environ, {'PIP_CACHE_DIR': '/unowned/global-cache'}), \
                 contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                result = crab.setup(root, offline=True)
                print(json.dumps(result))
            self.assertEqual(json.loads(stdout.getvalue()), result)
            self.assertIn('Stored wheel in ', stderr.getvalue())
            self.assertNotIn('Stored wheel in ', stdout.getvalue())
            expected = Path(result['pip_cache_dir'])
            self.assertEqual(expected.name, 'pip-cache')
            self.assertTrue(expected.parent.name.startswith('build-'))
            self.assertEqual(expected.parent.parent, root / 'benchmark/.cache/pi-native/crab')
            self.assertTrue(expected.is_dir())
            self.assertEqual(expected.stat().st_mode & 0o777, 0o700)
            pip = [(argv, options) for argv, options in commands if '-m' in argv and 'pip' in argv]
            self.assertEqual(len(pip), 1)
            self.assertEqual(pip[0][1]['env']['PIP_CACHE_DIR'], str(expected))
            self.assertTrue({'--no-deps', '--no-index', '--no-build-isolation'}.issubset(pip[0][0]))
            self.assertEqual(result['installed_package'], str(package))
            self.assertNotIn('python_environment', result)
            self.assertNotIn('binary_sha256', result)
            self.assertFalse((expected.parent / 'setup-receipt.json').exists())
            self.assertEqual(os.environ.get('PIP_CACHE_DIR'), original_cache)

    def test_selected_imports_and_helpers_are_required_without_whole_tree_or_dependency_hashes(self):
        with tempfile.TemporaryDirectory() as temporary:
            venv = Path(temporary).resolve()
            python = venv / 'bin/python'
            package = venv / 'lib/site-packages/crab'
            helpers = package / 'host_inspector/bpf'; helpers.mkdir(parents=True)
            (package.parent / 'integrations').mkdir()
            for name in ('fs_monitor','fs_monitor.bpf.o'):
                (helpers / name).write_text('functional fixture')
                (helpers / name).chmod(0o755)
            observed = dict(crab=str(package), integrations=str(package.parent / 'integrations'))
            with patch.object(crab.subprocess, 'check_output', return_value=json.dumps(observed)) as query, \
                    patch.object(Path, 'read_bytes', side_effect=AssertionError('redundant proof bytes')):
                crab.inspect_package(python, package)
            argv = query.call_args.args[0]
            self.assertEqual(argv[:3], [str(python), '-I', '-c'])
            self.assertIn('yaml', argv[-1])
            self.assertNotIn('importlib.metadata', argv[-1])
            with patch.object(crab.subprocess, 'check_output', return_value=json.dumps(dict(observed, integrations='/unrelated/integrations'))), \
                    self.assertRaisesRegex(RuntimeError, 'selected Python imports'):
                crab.inspect_package(python, package)
            (helpers / 'fs_monitor').chmod(0o600)
            with patch.object(crab.subprocess, 'check_output', return_value=json.dumps(observed)), self.assertRaisesRegex(RuntimeError, 'helper'):
                crab.inspect_package(python, package)


if __name__ == '__main__':
    unittest.main()
