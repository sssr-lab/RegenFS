"""Owned userspace compilation and source-bound first-party closure guards."""
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import shutil
import sys
import json
import os
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
binding = importlib.util.spec_from_file_location('pi_agentsfs_setup_tests', ROOT / 'benchmark/harness/agentsfs_setup.py')
native = importlib.util.module_from_spec(binding)
binding.loader.exec_module(native)


class AgentfsSetupTests(unittest.TestCase):
    def test_actual_source_binding_hashes_the_closure_and_its_entry_starts_alone(self):
        paths=native.firstparty_source_files(ROOT)
        with tempfile.TemporaryDirectory() as directory:
            clean=Path(directory).resolve()
            for path in paths:
                destination=clean/path.relative_to(ROOT)
                destination.parent.mkdir(parents=True,exist_ok=True)
                shutil.copy2(path,destination)
            output=clean/'evidence';output.mkdir()
            with patch.object(sys,'path',[str(ROOT/'benchmark/harness'),*sys.path]):
                from evidence import bind_sources
                receipt=bind_sources(clean,output)
            captured=json.loads((output/'harness-sources.json').read_text())
            self.assertEqual(receipt['file_count'],len(paths))
            self.assertIn('benchmark/harness/auditing/core.py',{row['path'] for row in captured['files']})
            self.assertIn('benchmark/harness/trace/storage_metrics.py',{row['path'] for row in captured['files']})
            for row in captured['files']:
                self.assertEqual(row['sha256'],hashlib.sha256((clean/row['path']).read_bytes()).hexdigest())
            # A real fresh-process entry check catches transitive imports that
            # a file-list/hash-only assertion would miss. No original tree or
            # retired runner is on this child's module path.
            help_result=subprocess.run([sys.executable,str(clean/'benchmark/harness/cli.py'),'--help'],
                cwd=clean,env=dict(PATH=os.defpath,PYTHONNOUSERSITE='1',PYTHONDONTWRITEBYTECODE='1'),
                capture_output=True,text=True,timeout=10)
            self.assertEqual(help_result.returncode,0,help_result.stderr)
            self.assertIn('--systems',help_result.stdout)

    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        for name in native.CORE:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('fixture-source-' + name)
        compiler = root / 'cc'
        compiler.write_text('fixture-compiler')
        return root, dict(path=str(compiler))

    def linux(self, info):
        return patch.object(native, '_compiler', return_value=info)

    @staticmethod
    def compile(command, **kwargs):
        output = Path(command[command.index('-o') + 1])
        output.write_bytes(b'\x7fELF' + Path(command[-1]).read_bytes())
        output.chmod(0o755)

    def test_explicit_owned_build_and_inspect_do_not_generate_or_recompute_build_identities(self):
        root, info = self.fixture()
        with self.linux(info), patch.object(native.platform, 'system', return_value='Linux'), \
             patch.object(native.platform, 'machine', return_value='x86_64'), \
             patch.object(native.subprocess, 'run', side_effect=self.compile) as compile:
            result = native.setup_agentfs(root, offline=True)
            with patch.object(native, '_compiler', side_effect=AssertionError('inspect queried compiler')), \
                    patch.object(Path, 'read_bytes', side_effect=AssertionError('inspect hashed source/binary/kernel')):
                warm = native.inspect_agentfs(root)
        self.assertEqual(result, warm)
        self.assertEqual(compile.call_count, 3)
        self.assertEqual(set(result['tools']), {'checkpoint', 'restore', 'policy'})
        self.assertTrue(all(str(root / 'benchmark/.cache') in value for value in result['tools'].values()))
        self.assertTrue(all(call.args[0][0] == info['path'] for call in compile.call_args_list))
        self.assertFalse((root / 'usr/local/bin').exists())
        for name in ('artifact_id','manifest_path','manifest_sha256','kernel_identity','source_sha256','binaries_sha256'):
            self.assertNotIn(name, result)
        self.assertTrue((Path(result['directory']) / 'setup.json').is_file())
        self.assertFalse((Path(result['directory']) / 'manifest.json').exists())

    def test_runtime_checks_executable_readiness_without_a_binary_hash_gate(self):
        root, info = self.fixture()
        with self.linux(info), patch.object(native.platform, 'system', return_value='Linux'), \
             patch.object(native.platform, 'machine', return_value='x86_64'), \
             patch.object(native.subprocess, 'run', side_effect=self.compile):
            result = native.setup_agentfs(root)
            Path(result['tools']['policy']).write_bytes(b'wrong')
            self.assertTrue(native.inspect_agentfs(root)['ready'])
            Path(result['tools']['policy']).chmod(0o600)
            with self.assertRaisesRegex(RuntimeError, 'executable'):
                native.inspect_agentfs(root)

    def test_explicit_rebuild_uses_new_owned_path_and_failed_replacement_cannot_fall_back(self):
        root, info = self.fixture()
        with self.linux(info), patch.object(native.platform, 'system', return_value='Linux'), \
                patch.object(native.platform, 'machine', return_value='x86_64'), \
                patch.object(native.subprocess, 'run', side_effect=self.compile):
            first = native.setup_agentfs(root)
            second = native.setup_agentfs(root)
            self.assertNotEqual(first['directory'], second['directory'])
            with patch.object(native.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, ['cc'])):
                with self.assertRaisesRegex(RuntimeError, 'retained evidence'):
                    native.setup_agentfs(root)
            self.assertFalse(native.inspect_agentfs(root)['ready'])
        self.assertTrue((Path(first['directory']) / 'setup.json').is_file())
        self.assertTrue((Path(second['directory']) / 'setup.json').is_file())

    def test_failed_build_retains_log_and_failure_receipt(self):
        root, info = self.fixture()
        with self.linux(info), patch.object(native.platform, 'system', return_value='Linux'), \
             patch.object(native.platform, 'machine', return_value='x86_64'), \
             patch.object(native.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, ['cc'])):
            with self.assertRaisesRegex(RuntimeError, 'retained evidence'):
                native.setup_agentfs(root)
        failed = list((root / 'benchmark/.cache/pi-native/agentsfs').glob('build-*'))
        self.assertEqual(len(failed), 1)
        self.assertTrue((failed[0] / 'build.log').is_file())
        self.assertTrue((failed[0] / 'failure.json').is_file())

    def test_closure_includes_native_authorities_but_no_external_sources(self):
        paths = {str(path.relative_to(ROOT)) for path in native.firstparty_source_files(ROOT)}
        self.assertIn('baseline/harness/adapter_agentsfs.py', paths)
        self.assertIn('benchmark/harness/vm-scripts/agentfs_controller_service.py', paths)
        self.assertIn('benchmark/harness/vm-scripts/agentfs_checkpoint.py', paths)
        self.assertIn('agentfs/scripts/agentfs-managed.py', paths)
        self.assertIn('agentfs/tools/agentfs-policy.c', paths)
        self.assertIn('benchmark/harness/agentsfs/pi-extension.ts', paths)
        self.assertIn('benchmark/harness/live/prepare_temporary_image.py', paths)
        self.assertIn('benchmark/harness/auditing/core.py', paths)
        self.assertIn('benchmark/harness/auditing/shared.py', paths)
        self.assertIn('benchmark/harness/trace/resource_metrics.py', paths)
        self.assertIn('configs/pi/crab.example.json', paths)
        self.assertIn('configs/pi/registered-recovery.template.json', paths)
        self.assertIn('configs/pi/registered-recovery-experiment.template.json', paths)
        self.assertIn('configs/pi/contextfs-registered.example.json', paths)
        self.assertIn('configs/pi/crab-registered.example.json', paths)
        self.assertNotIn('docs/pi-harness-validation-history.md', paths)
        self.assertNotIn('docs/pi-harness-defects.md', paths)
        self.assertIn('benchmark/harness/vm-scripts/task-hooks.d/terminal-bench/cancel-async-tasks.sh', paths)
        self.assertIn('benchmark/harness/registered_recovery.py', paths)
        self.assertIn('benchmark/harness/execution_dependencies.py', paths)
        self.assertFalse(any(path.startswith(('baseline/contextfs/', 'baseline/crab/', 'baseline/branchfs/', 'baseline/deltabox/', 'pi/')) for path in paths))

    def test_historical_documents_are_excluded_from_source_bundles(self):
        binding = importlib.util.spec_from_file_location('pi_bundle_document_tests', ROOT / 'scripts/pi-runtime-bundle.py')
        bundle = importlib.util.module_from_spec(binding)
        binding.loader.exec_module(bundle)
        paths = {str(path.relative_to(ROOT)) for path in bundle.source_files(ROOT)}
        self.assertNotIn('docs/pi-harness-defects.md', paths)
        self.assertFalse(bundle._overlay_allowed('docs/pi-harness-defects.md'))
        self.assertFalse(bundle._overlay_allowed('docs/private-defects.md'))
        self.assertFalse(bundle._overlay_allowed('benchmark/.cache/pi-runtime/pi-harness-defects.md'))

    def test_non_linux_setup_fails_without_spawning_compiler(self):
        root, info = self.fixture()
        with patch.object(native.platform, 'system', return_value='Darwin'), patch.object(native, '_compiler') as compiler:
            with self.assertRaisesRegex(RuntimeError, 'actual Linux target'):
                native.setup_agentfs(root)
        compiler.assert_not_called()


class ResidentOwnerReadinessTests(unittest.TestCase):
    def owner(self, root, ready_after_s=None, exits=False):
        spec = importlib.util.spec_from_file_location('w4b_adapter_readiness', ROOT / 'baseline/harness/adapter_agentsfs.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        adapter = module.RegenFS(dict(agentfs_policy_mode='observe', agentfs_schedule='base'), root)
        adapter.root.mkdir(parents=True)
        adapter.socket = Path(root) / 'owner.sock'
        adapter._rpc = lambda operation, **fields: dict(ok=True)
        clock = dict(now=1000.0)
        def sleep(seconds):
            clock['now'] += seconds
            if ready_after_s is not None and clock['now'] - 1000.0 >= ready_after_s:
                adapter.socket.touch()
        process = type('Owner', (), dict(poll=lambda self: 1 if exits else None, pid=4242))()
        fake = type('Time', (), dict(monotonic=staticmethod(lambda: clock['now']), sleep=staticmethod(sleep)))
        return adapter, module, clock, process, fake

    def start(self, adapter, module, process, fake):
        with patch.dict(module.RegenFS._start_owner.__globals__, {'time': fake}), \
                patch.object(module.subprocess, 'Popen', return_value=process):
            try:
                return adapter._start_owner()
            finally:
                adapter._log.close()

    def test_owner_ready_after_a_slow_first_flush_is_ready(self):
        # W4a git, RegenFS observe: the owner wrote controller.tmp and was
        # still in its first fsync when the 30 s readiness bound expired.
        with tempfile.TemporaryDirectory() as d:
            adapter, module, clock, process, fake = self.owner(Path(d) / 'row', ready_after_s=45)
            self.assertEqual(self.start(adapter, module, process, fake), adapter.workspace)
            self.assertGreaterEqual(clock['now'] - 1000.0, 45)

    def test_owner_readiness_stays_bounded_and_an_exited_owner_fails_at_once(self):
        with tempfile.TemporaryDirectory() as d:
            adapter, module, clock, process, fake = self.owner(Path(d) / 'never')
            with self.assertRaisesRegex(TimeoutError, 'did not become ready'):
                self.start(adapter, module, process, fake)
            self.assertAlmostEqual(clock['now'] - 1000.0, adapter.timeout, delta=1)
            adapter, module, clock, process, fake = self.owner(Path(d) / 'exited', exits=True)
            with self.assertRaisesRegex(RuntimeError, 'exited'):
                self.start(adapter, module, process, fake)
            self.assertEqual(clock['now'], 1000.0)


if __name__ == '__main__':
    unittest.main()
