"""SWE donor adoption binds real file bytes before any package import."""
import copy
import importlib.util
import marshal
import struct
import subprocess
import sys
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('swe_runtime_setup_test', ROOT / 'scripts/original-graders.py')
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)
REAL_PROBE = setup._swe_probe


class SweRuntimeSetupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / 'stage'
        self.root.mkdir()
        for name in ('configs/pi/evaluation/swe-runtime.lock.json', 'benchmark/tasks/swe-harness-lock.json'):
            source = ROOT / name
            if source.exists():
                target = self.root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
        self.venv = Path(temporary.name) / 'retained-venv'
        self.site = self.venv / 'lib/python3.11/site-packages'
        self.site.mkdir(parents=True)
        self.python = self.venv / 'bin/python'
        self.python.parent.mkdir()
        self.python.write_bytes(b'fixture interpreter bytes')
        self.python.chmod(0o755)
        (self.venv / 'pyvenv.cfg').write_text('include-system-site-packages = false\n')
        self.stdlib = Path(temporary.name) / 'stdlib'
        self.stdlib.mkdir()
        (self.stdlib / 'json.py').write_bytes(b'fixture standard library')
        self.abi = {'system': 'Linux', 'machine': 'x86_64', 'libc': ['glibc', '2.41']}
        self.info = {'executable': str(self.python), 'version': '3.11.fixture',
                     'base_prefix': str(self.stdlib.parent), 'stdlib': str(self.stdlib),
                     'platstdlib': str(self.stdlib), 'soabi': 'cpython-311-x86_64-linux-gnu',
                     'cache_tag': 'cpython-311', 'libpython': None, 'abi': self.abi}
        # Metadata and source validation execute for real. Only the locked public
        # package source fixture is reduced; no package from the fixture is run.
        package = self.site / 'swebench'
        package.mkdir()
        (package / '__init__.py').write_bytes(b'# fixed public source\n')
        for name, version, records in [('swebench', '4.1.0', 'swebench/__init__.py,,\n'), ('pyarrow', '21.0.0', '')]:
            dist = self.site / f'{name}-{version}.dist-info'
            dist.mkdir()
            (dist / 'METADATA').write_text(f'Name: {name}\nVersion: {version}\n')
            (dist / 'RECORD').write_text(records)
        lock = json.loads((ROOT / 'benchmark/tasks/swe-harness-lock.json').read_text())
        lock['package_python_sha256'] = {'swebench/__init__.py': hashlib.sha256(b'# fixed public source\n').hexdigest()}
        target = self.root / 'benchmark/tasks/swe-harness-lock.json'
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(lock))
        self.lock = {'schema_version': 1, 'suite': 'swe-bench-verified',
                     'harness_lock': 'benchmark/tasks/swe-harness-lock.json',
                     'harness_lock_sha256': setup.sha(target), 'release': 'v4.1.0',
                     'platforms': ['linux-x86_64'], 'installation': 'explicit_verified_donor_only',
                     'required_imports': ['pyarrow.parquet', 'swebench.harness.run_evaluation']}
        config = self.root / 'configs/pi/evaluation/swe-runtime.lock.json'
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(json.dumps(self.lock))
        self.probe = {'executable': str(self.python), 'version': '4.1.0', 'pyarrow_version': '21.0.0',
                      'workdir': '/testbed', 'soabi': self.info['soabi'], 'python': self.info['version'],
                      'packages': {'swebench': str(self.site / 'swebench/__init__.py'),
                                   'pyarrow': str(self.site / 'pyarrow/__init__.py')}}
        self.host = patch.object(setup, '_swe_host_abi', return_value=self.abi, create=True)
        self.host.start(); self.addCleanup(self.host.stop)
        self.interpreter = patch.object(setup, '_swe_interpreter_info', return_value=self.info, create=True)
        self.interpreter.start(); self.addCleanup(self.interpreter.stop)
        self.imports = patch.object(setup, '_swe_probe', return_value=self.probe, create=True)
        self.imports.start(); self.addCleanup(self.imports.stop)

    def prepare(self, **kwargs):
        return setup.prepare(self.root, 'swe-bench-verified', **kwargs)

    def test_explicit_fresh_install_is_published_only_through_original_source_adoption(self):
        with patch.object(setup, '_fresh_swe_python', return_value=self.python) as fresh:
            result=self.prepare(fresh=True)
        fresh.assert_called_once()
        manifest=json.loads(Path(result['manifest_path']).read_text())
        self.assertEqual(manifest['acquisition'],'fresh_hashed_binary')
        self.assertEqual(manifest['donor']['files'],setup._swe_snapshot(self.root,self.python)['files'])
        self.assertEqual(manifest['probe'],self.probe)

    def test_explicit_setup_adopts_retained_environment_without_installing_or_copying(self):
        before = setup._swe_file_map(self.venv)
        with patch.object(setup.subprocess, 'check_output', side_effect=AssertionError('external process forbidden')):
            result = self.prepare(donor_python=self.python)
            self.assertTrue(result['ready'])
            self.assertEqual(result['python'], str(self.python))
            self.assertEqual(result['suite'], 'swe-bench-verified')
            self.assertEqual(result['swe_harness_lock_sha256'], setup.sha(self.root / self.lock['harness_lock']))
            self.assertEqual(setup.inspect(self.root, 'swe-bench-verified'), result)
        self.assertEqual(setup._swe_file_map(self.venv), before)
        self.assertIn(str(self.stdlib.resolve()), result['retained_path_dependencies'])
        self.assertFalse((Path(result['artifact_dir']) / 'project').exists())

    def test_missing_receipt_never_installs_or_uses_environment_override(self):
        with patch.dict(os.environ, {'AGENTFS_SWE_SCORER_PYTHON': str(self.python)}), \
             patch.object(setup, '_run', side_effect=AssertionError('implicit execution forbidden')):
            with self.assertRaisesRegex(ValueError, 'absent|setup'):
                setup.inspect(self.root, 'swe-bench-verified')
            with self.assertRaisesRegex(ValueError, 'donor|closure'):
                self.prepare()

    def test_inspect_rejects_dependency_and_retained_standard_library_drift_before_import(self):
        self.prepare(donor_python=self.python)
        for path in (self.site / 'swebench/__init__.py', self.stdlib / 'json.py', self.python):
            with self.subTest(path=path):
                before = path.read_bytes()
                path.write_bytes(before + b'changed')
                with patch.object(setup, '_swe_probe', side_effect=AssertionError('unvalidated package import')):
                    with self.assertRaisesRegex(ValueError, 'bytes|manifest|interpreter|source'):
                        setup.inspect(self.root, 'swe-bench-verified')
                path.write_bytes(before)

    def test_donor_receipt_rejects_retargeted_python_and_incomplete_file_map(self):
        self.prepare(donor_python=self.python)
        manifest = json.loads(Path(setup.inspect(self.root, 'swe-bench-verified')['manifest_path']).read_text())
        for change in ('python', 'files'):
            donor = copy.deepcopy(manifest['donor'])
            if change == 'python':
                donor['python'] = '/different/python'
            else:
                donor['files'].pop('pyvenv.cfg')
            receipt = self.root / f'{change}-donor.json'
            receipt.write_text(json.dumps(donor))
            with patch.object(setup, '_swe_probe', side_effect=AssertionError('invalid donor import')):
                with self.assertRaisesRegex(ValueError, 'donor|interpreter|bytes|manifest'):
                    self.prepare(donor_receipt=receipt)

    def test_abi_and_public_source_mismatch_fail_before_package_probe(self):
        with patch.object(setup, '_swe_host_abi', return_value=dict(self.abi, machine='aarch64')):
            with self.assertRaisesRegex(ValueError, 'ABI|platform'):
                self.prepare(donor_python=self.python)
        (self.site / 'swebench/__init__.py').write_bytes(b'wrong source')
        with patch.object(setup, '_swe_probe', side_effect=AssertionError('wrong source imported')):
            with self.assertRaisesRegex(ValueError, 'source'):
                self.prepare(donor_python=self.python)

    def test_dependency_addition_and_external_symlink_target_are_bound(self):
        outside = self.stdlib.parent / 'retained-data'
        outside.write_bytes(b'retained dependency')
        (self.site / 'external.dat').symlink_to(outside)
        result = self.prepare(donor_python=self.python)
        self.assertIn(str(outside.resolve()), result['retained_path_dependencies'])
        added = self.site / 'injected.pth'
        added.write_text('import unwanted\n')
        with self.assertRaisesRegex(ValueError, 'bytes|manifest|pth'):
            setup.inspect(self.root, 'swe-bench-verified')
        added.unlink()
        outside.write_bytes(b'changed retained dependency')
        with self.assertRaisesRegex(ValueError, 'bytes|manifest'):
            setup.inspect(self.root, 'swe-bench-verified')


    def test_fixed_source_probe_ignores_poisoned_existing_bytecode(self):
        tasks = self.root / 'benchmark/tasks'
        adapter = tasks / 'swe_adapter.py'
        source = ('import sys; sys.path.insert(0, ' + repr(str(self.site)) + ')\n'
                  'def official_modules(): return {"release":"v4.1.0"}, "/testbed", None, None\n')
        adapter.write_text(source)
        cache = Path(importlib.util.cache_from_source(str(adapter)))
        cache.parent.mkdir()
        poison = compile('raise RuntimeError("POISONED_SWE_CACHE")', str(adapter), 'exec')
        cache.write_bytes(importlib.util.MAGIC_NUMBER + struct.pack('<III', 0, int(adapter.stat().st_mtime), adapter.stat().st_size) + marshal.dumps(poison))
        for name, text in {'swebench/harness/__init__.py': '', 'swebench/harness/run_evaluation.py': 'run_instance = object()\n',
                           'pyarrow/__init__.py': '__version__ = "21.0.0"\n', 'pyarrow/parquet.py': ''}.items():
            path = self.site / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text(text)
        try:
            actual = REAL_PROBE(self.root, sys.executable)
        except subprocess.CalledProcessError as exc:
            self.fail('source probe executed poisoned cache: ' + exc.output[-300:])
        self.assertEqual(actual['version'], '4.1.0')
        self.assertEqual(actual['workdir'], '/testbed')
        self.assertIn(b'POISONED_SWE_CACHE', cache.read_bytes())

    def test_executable_and_external_path_pth_files_fail_before_package_import(self):
        pth = self.site / 'unbound.pth'
        for content in ('import sys; sys.path.insert(0, "/unbound")\n', str(self.stdlib) + '\n'):
            with self.subTest(content_type='executable' if content.startswith('import') else 'external-path'):
                pth.write_text(content)
                with patch.object(setup, '_swe_probe', side_effect=AssertionError('unbound path imported')):
                    with self.assertRaisesRegex(ValueError, 'pth|path|donor'):
                        self.prepare(donor_python=self.python)

    def test_pth_comments_and_internal_paths_reuse_fully_manifested_venv(self):
        (self.site / 'internal.pth').write_text('# public comment\n\n.\n')
        self.assertTrue(self.prepare(donor_python=self.python)['ready'])

    def test_extra_actual_swe_source_outside_distribution_record_is_rejected(self):
        (self.site / 'swebench/unrecorded.py').write_text('unlocked source\n')
        with patch.object(setup, '_swe_probe', side_effect=AssertionError('unlocked source imported')):
            with self.assertRaisesRegex(ValueError, 'source|file set'):
                self.prepare(donor_python=self.python)

    def test_swe_package_directory_link_cannot_hide_unrecorded_source(self):
        outside = self.root.parent / 'hidden-source'
        outside.mkdir()
        (outside / 'unrecorded.py').write_text('unlocked source\n')
        (self.site / 'swebench/hidden').symlink_to(outside, target_is_directory=True)
        with patch.object(setup, '_swe_probe', side_effect=AssertionError('unlocked linked source imported')):
            with self.assertRaisesRegex(ValueError, 'source|link'):
                self.prepare(donor_python=self.python)

    def test_nested_retained_directory_links_are_bound(self):
        first = self.root.parent / 'external-package'
        second = self.root.parent / 'external-native-library'
        first.mkdir(); second.mkdir()
        (second / 'payload.so').write_bytes(b'fixed external bytes')
        (first / 'nested').symlink_to(second, target_is_directory=True)
        (self.site / 'linked').symlink_to(first, target_is_directory=True)
        self.prepare(donor_python=self.python)
        (second / 'payload.so').write_bytes(b'changed external bytes')
        with self.assertRaisesRegex(ValueError, 'bytes|manifest'):
            setup.inspect(self.root, 'swe-bench-verified')

    def test_imported_packages_cannot_escape_the_verified_donor(self):
        self.probe['packages'] = {'swebench': '/different/venv/swebench/__init__.py',
                                  'pyarrow': str(self.site / 'pyarrow/__init__.py')}
        with self.assertRaisesRegex(ValueError, 'package|import|donor'):
            self.prepare(donor_python=self.python)

    def test_normal_linux_lib64_alias_does_not_duplicate_distributions(self):
        (self.venv / 'lib64').symlink_to('lib', target_is_directory=True)
        self.assertTrue(self.prepare(donor_python=self.python)['ready'])

    def test_precaptured_donor_receipt_adopts_into_new_owned_stage(self):
        result = self.prepare(donor_python=self.python)
        donor = json.loads(Path(result['manifest_path']).read_text())['donor']
        receipt = self.root.parent / 'donor.json'
        receipt.write_text(json.dumps(donor))
        other = self.root.parent / 'new-stage'
        for name in ('configs/pi/evaluation/swe-runtime.lock.json', self.lock['harness_lock']):
            path = other / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.root / name, path)
        actual = setup.prepare(other, 'swe-bench-verified', donor_receipt=receipt)
        self.assertTrue(actual['ready'])
        self.assertEqual(actual['python'], str(self.python))
        self.assertNotEqual(actual['manifest_path'], result['manifest_path'])

    def test_bytecode_files_are_dependency_bytes_and_changes_fail_closed(self):
        cache = self.site / 'swebench/__pycache__'
        cache.mkdir()
        compiled = cache / '__init__.cpython-311.pyc'
        compiled.write_bytes(b'preexisting bytecode')
        self.prepare(donor_python=self.python)
        compiled.write_bytes(b'different bytecode')
        with self.assertRaisesRegex(ValueError, 'bytes|manifest'):
            setup.inspect(self.root, 'swe-bench-verified')

    def test_setup_environment_excludes_provider_and_python_configuration(self):
        with patch.dict(os.environ, {'PATH': '/usr/bin', 'LANG': 'C', 'HOME': '/private',
                                    'OPENAI_API_KEY': 'private-sentinel', 'ANTHROPIC_API_KEY': 'other-sentinel',
                                    'PYTHONPATH': '/foreign', 'PIP_CONFIG_FILE': '/foreign/config'}, clear=True):
            self.assertEqual(setup._swe_environment(), {'PATH': '/usr/bin', 'LANG': 'C'})




class FreshSweRuntimeTests(unittest.TestCase):
    def test_fresh_lock_binds_requirements_and_original_wheel_hash(self):
        lock = setup._swe_lock(ROOT)
        self.assertIn('fresh', lock)
        requirements = ROOT / lock['fresh']['requirements']
        self.assertEqual(setup.sha(requirements), lock['fresh']['requirements_sha256'])
        rows = [line for line in requirements.read_text().splitlines() if line and not line.startswith('#')]
        self.assertEqual(len(rows), 76)
        official = json.loads((ROOT / lock['harness_lock']).read_text())['wheel']['sha256']
        self.assertIn('swebench==4.1.0 --hash=sha256:' + official, rows)
        self.assertTrue(all('==' in row and ' --hash=sha256:' in row for row in rows))

    def test_explicit_fresh_uses_owned_venv_hashed_binary_no_dependency_resolution_then_check(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = root / 'cache/artifact'; artifact.parent.mkdir()
            lock = {'fresh': {'python': '3.13', 'requirements': 'requirements.lock'}}
            (root / 'requirements.lock').write_text('fixture==1 --hash=sha256:' + 'a' * 64 + '\n')
            calls = []
            with patch.object(setup.sys, 'version_info', (3, 13, 5)), \
                 patch.object(setup, '_run', side_effect=lambda argv, **kwargs: calls.append((list(map(str, argv)), kwargs)) or ''):
                python = setup._fresh_swe_python(root, artifact, lock, offline=False)
            self.assertTrue(python.is_relative_to(artifact.parent))
            self.assertEqual(calls[0][0][1:4], ['-I', '-m', 'venv'])
            install = calls[1][0]
            for flag in ('--isolated', '--require-hashes', '--only-binary=:all:', '--no-deps', '--force-reinstall', '--no-compile'):
                self.assertIn(flag, install)
            self.assertEqual(install[install.index('-r') + 1], str(root / 'requirements.lock'))
            self.assertEqual(calls[2][0][-1], 'check')
            self.assertFalse(any('run_evaluation' in str(call) for call in calls))

    def test_unsupported_fresh_python_and_changed_requirements_fail_before_install(self):
        with patch.object(setup.sys, 'version_info', (3, 12, 15)), \
             patch.object(setup, '_run', side_effect=AssertionError('unsupported installer executed')):
            with self.assertRaisesRegex(ValueError, '3.13'):
                setup._fresh_swe_python(ROOT, ROOT / 'unused', setup._swe_lock(ROOT), offline=False)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in (setup.SWE_LOCK, 'benchmark/tasks/swe-harness-lock.json', 'configs/pi/evaluation/swe-runtime.requirements.lock'):
                target = root / name; target.parent.mkdir(parents=True, exist_ok=True); shutil.copyfile(ROOT / name, target)
            (root / 'configs/pi/evaluation/swe-runtime.requirements.lock').write_text('changed')
            with self.assertRaisesRegex(ValueError, 'requirements'):
                setup._swe_lock(root)


if __name__ == '__main__':
    unittest.main()
