"""Exact common compressed/raw-tar identities must precede worker consumption."""
import base64
import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
binding = importlib.util.spec_from_file_location('package_identity_runtime', ROOT / 'benchmark/harness/runtime_setup.py')
runtime = importlib.util.module_from_spec(binding)
binding.loader.exec_module(runtime)


def integrity(data):
    return 'sha512-' + base64.b64encode(hashlib.sha512(data).digest()).decode()


class PackageIdentityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.cache = self.root / 'benchmark/.cache/pi-runtime'
        self.output = self.cache / 'build-packages'
        self.output.mkdir(parents=True)
        self.worker = self.root / 'benchmark/harness/pi'
        self.worker.mkdir(parents=True)
        for name in ('package.json', 'tsconfig.json'):
            shutil.copyfile(ROOT / 'benchmark/harness/pi' / name, self.worker / name)
        (self.worker / 'src').mkdir()
        (self.worker / 'src/worker.ts').write_text('export {};\n')
        self.cohort = json.loads((ROOT / 'configs/pi/source-packages.lock.json').read_text())
        self.cohort['tar_sha256'] = {}
        self.outputs = {}
        for package in self.cohort['packages']:
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w') as bundle:
                content = package['name'].encode()
                entry = tarfile.TarInfo('package/public.txt')
                entry.size = len(content); entry.mode = 0o644
                bundle.addfile(entry, io.BytesIO(content))
            raw = stream.getvalue()
            self.cohort['tar_sha256'][package['name']] = hashlib.sha256(raw).hexdigest()
            package['integrity'] = integrity(gzip.compress(raw, compresslevel=9, mtime=0))
            self.outputs[package['name']] = raw
        dependency_lock = json.loads((ROOT / 'benchmark/harness/pi/package-lock.json').read_text())
        values = {p['name']:p['integrity'] for p in self.cohort['packages']}
        for location, package in dependency_lock['packages'].items():
            name = location.removeprefix('node_modules/')
            if name in values: package['integrity'] = values[name]
        (self.worker / 'package-lock.json').write_text(json.dumps(dependency_lock))
        self.cohort['worker_lock_sha256'] = runtime._sha(self.worker / 'package-lock.json')
        self.lock = json.loads((ROOT / 'configs/pi/runtime.lock.json').read_text())
        self.save()
        self.emit()

    def save(self):
        path = self.root / 'configs/pi/source-packages.lock.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.cohort))
        self.lock['pi']['source_packages_lock_sha256'] = runtime._sha(path)
        (path.parent / 'runtime.lock.json').write_text(json.dumps(self.lock))

    def emit(self, mtime=0):
        packages = []
        for pin in self.cohort['packages']:
            data = gzip.compress(self.outputs[pin['name']], compresslevel=9, mtime=mtime)
            relative = 'tarballs/' + Path(pin['tarball']).name
            path = self.output / relative
            path.parent.mkdir(exist_ok=True); path.write_bytes(data)
            packages.append({**pin, 'tarball':relative, 'integrity':integrity(data)})
        self.manifest = {'schemaVersion':1, 'source':{'commit':runtime.PI_COMMIT, 'dirty':False}, 'packages':packages}
        self.write_manifest()

    def write_manifest(self):
        (self.output / 'manifest.json').write_text(json.dumps(self.manifest))

    def build_packages(self, platform='linux-x64'):
        with patch.object(runtime, '_platform_key', return_value=platform), \
             patch.object(runtime, '_download'), patch.object(runtime, '_run'):
            return runtime._source_packages(self.root, self.lock, 'node', 'npm', {})

    def assert_unpublished(self):
        self.assertFalse((self.cache / 'packages').exists())
        self.assertFalse((self.cache / 'source-packages.json').exists())

    def test_matching_compressed_but_wrong_tar_fails_before_any_publication(self):
        self.cohort['tar_sha256'][self.cohort['packages'][-1]['name']] = '0' * 64
        self.save()
        with self.assertRaisesRegex(runtime.RuntimeSetupError, 'tar'): self.build_packages()
        self.assert_unpublished()
        evidence = json.loads((self.output / 'validation.json').read_text())
        self.assertEqual(evidence['status'], 'failed')
        self.assertEqual(len(evidence['observations']), 10)

    def test_common_compressed_lock_has_no_platform_fallback(self):
        self.emit(mtime=1)
        for platform in ('linux-x64', 'darwin-arm64'):
            with self.subTest(platform=platform):
                with self.assertRaisesRegex(runtime.RuntimeSetupError, 'compressed'): self.build_packages(platform)
                self.assert_unpublished()
        self.emit()
        linux = self.build_packages('linux-x64')
        darwin = self.build_packages('darwin-arm64')
        self.assertEqual(linux['package_identity'], darwin['package_identity'])
        self.assertEqual(len(linux['packages']), 10)

    def test_full_cohort_rejects_missing_duplicate_extra_version_and_tamper(self):
        original = copy.deepcopy(self.manifest)
        for kind in ('missing', 'duplicate', 'extra', 'version', 'tamper'):
            with self.subTest(kind=kind):
                self.manifest = copy.deepcopy(original)
                items = self.manifest['packages']
                if kind == 'missing': items.pop()
                if kind == 'duplicate': items[-1] = items[0]
                if kind == 'extra': items.append({**items[0], 'name':'@earendil-works/unexpected'})
                if kind == 'version': items[-1]['version'] = '9.0.0'
                if kind == 'tamper':
                    path = self.output / items[-1]['tarball']; path.write_bytes(path.read_bytes() + b'changed')
                self.write_manifest()
                with self.assertRaises(runtime.RuntimeSetupError): self.build_packages()
                self.assert_unpublished()

    def test_missing_common_tar_hash_is_rejected(self):
        self.cohort['tar_sha256'].pop(self.cohort['packages'][-1]['name'])
        self.save()
        with self.assertRaisesRegex(runtime.RuntimeSetupError, 'tar'): self.build_packages()
        self.assert_unpublished()

    def test_worker_override_goal_nested_pi_and_lock_drift_rejected(self):
        packages = self.build_packages()
        for mutation in ('override', 'goal', 'external', 'nested'):
            with self.subTest(mutation=mutation):
                path = self.worker / ('package.json' if mutation == 'override' else 'package-lock.json')
                before = path.read_bytes(); data = json.loads(before)
                if mutation == 'override': data['overrides'].pop('@earendil-works/chord')
                if mutation == 'goal': data['packages']['node_modules/pi-codex-goal']['integrity'] = 'sha512-wrong'
                if mutation == 'external': data['packages']['node_modules/typebox']['version'] = '0.0.0'
                if mutation == 'nested': data['packages']['node_modules/x/node_modules/@earendil-works/pi-ai'] = data['packages']['node_modules/@earendil-works/pi-ai']
                path.write_text(json.dumps(data))
                if mutation in ('goal', 'nested'): self.cohort['worker_lock_sha256'] = runtime._sha(path)
                self.save()
                try:
                    with self.assertRaises(runtime.RuntimeSetupError): runtime.validate_worker_lock(self.root, packages)
                finally:
                    path.write_bytes(before)
                    self.cohort['worker_lock_sha256'] = runtime._sha(self.worker / 'package-lock.json')
                    self.save()

    def test_verified_source_cache_skips_pi_install_hydrate_and_pack(self):
        published = self.build_packages()
        (self.worker / 'src/worker.ts').write_text('export const changedWorker = true;\n')
        with patch.object(runtime, '_download', side_effect=AssertionError('cached packages need no download')), \
             patch.object(runtime, '_run', side_effect=AssertionError('fixed Pi must not rebuild')):
            reused = runtime._source_packages(self.root, self.lock, 'node', 'npm', {})
        self.assertEqual(reused, published)
        self.assertEqual(json.loads((self.cache/'validation.json').read_text())['status'], 'verified')

    def legacy_source_cache(self):
        # Exact schema1 emitted by the normal public bundle's existing producer:
        # no package_identity or per-package tar_sha256 in the saved manifest.
        published = self.build_packages()
        legacy = dict(schemaVersion=1, source=copy.deepcopy(published['source']),
            packages=[{key:package[key] for key in ('name','version','tarball','integrity')}
                      for package in published['packages']])
        saved = self.cache/'source-packages.json'
        saved.write_text(json.dumps(legacy))
        return saved, legacy

    def test_legacy_public_bundle_cache_dual_validates_without_rewrite(self):
        saved, legacy = self.legacy_source_cache()
        before = saved.read_bytes()
        with patch.object(runtime, '_download', side_effect=AssertionError('no legacy download')), \
             patch.object(runtime, '_run', side_effect=AssertionError('no Pi rebuild')):
            reused = runtime._source_packages(self.root,self.lock,'node','npm',{})
        identity = runtime._package_identity(self.root,self.lock)
        self.assertEqual(reused['package_identity'],identity)
        self.assertEqual(reused['packages'],identity['packages'])
        self.assertEqual(saved.read_bytes(),before)
        self.assertNotIn('package_identity',legacy)
        proof = json.loads((self.cache/'validation.json').read_text())
        self.assertEqual(proof['status'],'verified')
        self.assertEqual(len(proof['observations']),10)
        self.assertTrue(all(row['integrity'] and row['tar_sha256'] for row in proof['observations']))
        runtime.validate_worker_lock(self.root,reused)

    def test_legacy_cache_rejects_projection_and_actual_byte_mismatch(self):
        saved, legacy = self.legacy_source_cache()
        target = self.cache/legacy['packages'][-1]['tarball']; raw = target.read_bytes()
        original_tar_hash = self.cohort['tar_sha256'][legacy['packages'][-1]['name']]
        for kind in ('schema','extra_field','missing','version','integrity','path','source',
                     'mixed_identity','compressed','whole_tar'):
            with self.subTest(kind=kind):
                manifest = copy.deepcopy(legacy)
                if kind=='schema':manifest['schemaVersion']=2
                if kind=='extra_field':manifest['unexpected']=True
                if kind=='missing':manifest['packages'].pop()
                if kind=='version':manifest['packages'][-1]['version']='9.0.0'
                if kind=='integrity':manifest['packages'][-1]['integrity']='sha512-wrong'
                if kind=='path':manifest['packages'][-1]['tarball']='../outside.tgz'
                if kind=='source':manifest['source']['dirty']=True
                if kind=='mixed_identity':manifest['package_identity']={}
                if kind=='compressed':target.write_bytes(raw+b'changed')
                if kind=='whole_tar':
                    self.cohort['tar_sha256'][legacy['packages'][-1]['name']]='0'*64;self.save()
                saved.write_text(json.dumps(manifest));before=saved.read_bytes()
                try:
                    with patch.object(runtime,'_download',side_effect=AssertionError('no repair download')), \
                         patch.object(runtime,'_run',side_effect=AssertionError('no repair build')):
                        with self.assertRaises(runtime.RuntimeSetupError):
                            runtime._source_packages(self.root,self.lock,'node','npm',{})
                    self.assertEqual(saved.read_bytes(),before)
                    if kind=='compressed':self.assertEqual(target.read_bytes(),raw+b'changed')
                finally:
                    target.write_bytes(raw)
                    self.cohort['tar_sha256'][legacy['packages'][-1]['name']]=original_tar_hash;self.save()

    def test_present_invalid_source_cache_fails_without_rebuild_or_overwrite(self):
        published = self.build_packages()
        saved = self.cache/'source-packages.json'
        original_manifest = saved.read_bytes()
        target = self.cache/published['packages'][-1]['tarball']
        original_tar = target.read_bytes()
        for kind in ('json', 'cohort', 'identity', 'source', 'tamper', 'missing', 'manifest_link'):
            with self.subTest(kind=kind):
                manifest = copy.deepcopy(published)
                if kind == 'json': saved.write_text('{')
                elif kind == 'manifest_link':
                    saved.unlink(); saved.symlink_to(self.output/'manifest.json')
                else:
                    if kind == 'cohort': manifest['packages'].pop()
                    elif kind == 'identity': manifest['package_identity']['worker_lock_sha256'] = '0'*64
                    elif kind == 'source': manifest['source']['dirty'] = True
                    elif kind == 'tamper': target.write_bytes(original_tar + b'changed')
                    elif kind == 'missing': target.unlink()
                    saved.write_text(json.dumps(manifest))
                before = saved.read_bytes()
                try:
                    with patch.object(runtime, '_download', side_effect=AssertionError('no repair download')), \
                         patch.object(runtime, '_run', side_effect=AssertionError('no repair build')):
                        with self.assertRaises(runtime.RuntimeSetupError):
                            runtime._source_packages(self.root, self.lock, 'node', 'npm', {})
                    self.assertEqual(saved.read_bytes(), before)
                    if kind == 'manifest_link': self.assertTrue(saved.is_symlink())
                    if kind == 'tamper': self.assertEqual(target.read_bytes(), original_tar + b'changed')
                    if kind == 'missing': self.assertFalse(target.exists())
                finally:
                    if saved.is_symlink(): saved.unlink()
                    saved.write_bytes(original_manifest)
                    target.write_bytes(original_tar)

    def test_absent_source_manifest_retains_fixed_cold_build(self):
        with patch.object(runtime, '_download') as download, patch.object(runtime, '_run') as run:
            packages = runtime._source_packages(self.root, self.lock, 'node', 'npm', {})
        self.assertEqual(run.call_count, 3)
        self.assertTrue(all(call.args[1] == self.root/'pi' for call in run.call_args_list))
        self.assertIn('--force', run.call_args_list[-1].args[0])
        download.assert_called_once()
        self.assertEqual(len(packages['packages']), 10)

    def test_inspection_rejects_installed_worker_lock_not_common_bytes(self):
        packages = self.build_packages()
        identity = runtime._package_identity(self.root)
        artifact = self.cache / 'artifacts/fixture'
        (artifact / 'worker').mkdir(parents=True)
        (artifact / 'worker/package-lock.json').write_text('{}')
        (artifact / 'manifest.json').write_text(json.dumps({'artifact_id':'fixture', 'inputs':{},
            'platform':'linux-x64', 'package_identity':identity, 'packages':packages, 'files':{}}))
        with patch.object(runtime, '_platform_key', return_value='linux-x64'), \
             patch.object(runtime, 'verify_sources'), patch.object(runtime, '_identity', return_value=('fixture', {})):
            with self.assertRaisesRegex(runtime.RuntimeSetupError, 'installed worker lock'): runtime.inspect_runtime(self.root)

    def test_canonical_worker_setup_gates_publication_and_preserves_source_lock(self):
        original = (self.worker / 'package-lock.json').read_bytes()
        runtime_file = self.root / 'benchmark/harness/runtime_setup.py'
        shutil.copyfile(ROOT / 'benchmark/harness/runtime_setup.py', runtime_file)
        (self.root / 'pi').mkdir(); (self.root / 'pi/package-lock.json').write_text('{}')
        node = self.cache / 'toolchain/bin/node'; node.parent.mkdir(parents=True); node.write_text('fixture')
        npm = self.cache / 'toolchain/npm/package/bin/npm-cli.js'; npm.parent.mkdir(parents=True); npm.write_text('fixture')
        calls, pi_calls = [], []
        def fake_run(command, cwd, env):
            if cwd == self.root / 'pi':
                pi_calls.append(command)
                return
            self.assertEqual(cwd, self.worker)
            calls.append(command)
            if 'ci' in command:
                spec = json.loads((cwd / 'package-lock.json').read_text())
                for location, package in spec['packages'].items():
                    if location.startswith('node_modules/@earendil-works/'):
                        self.assertTrue((cwd / package['resolved'].removeprefix('file:')).resolve().is_file())
                (cwd / 'node_modules').mkdir(exist_ok=True)
            if 'build' in command:
                (cwd / 'dist').mkdir(exist_ok=True); (cwd / 'dist/worker.js').write_text('fixture')
        with patch.object(runtime, '_platform_key', return_value='linux-x64'), \
             patch.object(runtime, '__file__', str(runtime_file)), patch.object(runtime, 'verify_sources', return_value={}), \
             patch.object(runtime, '_toolchain', return_value=(node, npm, {})), patch.object(runtime, '_download'), \
             patch.object(runtime, '_run', side_effect=fake_run), patch.object(runtime, '_smoke', return_value={'fixture':True}) as smoke, \
             patch.object(runtime, '_verify_toolchain'), patch.object(runtime.subprocess, 'check_output', return_value='137'):
            self.assertIn('benchmark/harness/pi/package-lock.json', runtime._inputs(self.root))
            last = self.cohort['packages'][-1]['name']; correct = self.cohort['tar_sha256'][last]
            self.cohort['tar_sha256'][last] = '0' * 64; self.save()
            with self.assertRaisesRegex(runtime.RuntimeSetupError, 'tar'): runtime.setup_runtime(self.root)
            self.assertEqual(calls, []); self.assert_unpublished()
            self.assertFalse((self.cache / 'artifacts').exists())
            self.cohort['tar_sha256'][last] = correct; self.save()
            previous = os.umask(0o077)
            try: result = runtime.setup_runtime(self.root)
            finally: os.umask(previous)
            self.assertTrue(result['ready'])
            target = Path(result['artifact_dir']) / 'worker'
            self.assertEqual(target.stat().st_mode & 0o777, 0o755)
            for name in ('package.json', 'package-lock.json', 'tsconfig.json'):
                self.assertEqual((target / name).stat().st_mode & 0o777, 0o644)
            self.assertEqual((target / 'package-lock.json').read_bytes(), original)
            # A new worker source needs a fresh artifact, not another Pi pack.
            calls.clear(); pi_calls.clear()
            old_identity = result['artifact_id']
            (self.worker/'src/worker.ts').write_text('export const newWorker = true;\n')
            changed = runtime.setup_runtime(self.root, offline=True)
            self.assertTrue(changed['ready'])
            self.assertNotEqual(changed['artifact_id'], old_identity)
            self.assertEqual(pi_calls, [])
            self.assertEqual([command[-1] for command in calls], [self.lock['build']['install_args'][-1], 'build'])
            self.assertEqual(smoke.call_count, 2)
        self.assertEqual(len(calls), 2)
        self.assertEqual((self.worker / 'package-lock.json').read_bytes(), original)


if __name__ == '__main__':
    unittest.main()
