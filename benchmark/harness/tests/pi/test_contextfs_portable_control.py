"""Unchanged native ctl uses its own static build, never task-image glibc."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from methods import contextfs


STATIC = dict(interpreter=None, needed_libraries=[], dynamic_dependency_present=False)


class PortableContextControlTests(unittest.TestCase):
    def test_elf_static_proof_uses_program_and_dynamic_headers_not_ldd(self):
        with patch.object(contextfs.shutil, "which", return_value="/usr/bin/readelf"), \
                patch.object(contextfs.subprocess, "check_output", side_effect=[
                    "  LOAD 0x0000\n", "There is no dynamic section in this file.\n"]) as inspect:
            receipt = contextfs.elf_linkage(Path("/owned/control"))
        self.assertIsNone(receipt["interpreter"])
        self.assertEqual(receipt["needed_libraries"], [])
        self.assertFalse(receipt["dynamic_dependency_present"])
        self.assertEqual([c.args[0][1] for c in inspect.call_args_list], ["-lW", "-dW"])

    def test_elf_reports_loader_and_needed_library_without_ignoring_unknown_needed_format(self):
        for dynamic in (" 0x1 (NEEDED) Shared library: [libc.so.6]\n", " 0x1 (NEEDED) unexpected-format\n"):
            with self.subTest(dynamic=dynamic), patch.object(contextfs.shutil, "which", return_value="/usr/bin/readelf"), \
                    patch.object(contextfs.subprocess, "check_output", side_effect=[
                        " INTERP 0x0\n [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]\n", dynamic]):
                receipt = contextfs.elf_linkage(Path("/owned/control"))
            self.assertEqual(receipt["interpreter"], "/lib64/ld-linux-x86-64.so.2")
            self.assertTrue(receipt["dynamic_dependency_present"])

    def prepare_fixture(self, root):
        source = root / "baseline/contextfs"
        (source / "src/ctl").mkdir(parents=True)
        (source / "src/ctl/main.cpp").write_text("unchanged original CLI source\n")
        (source / 'extensions/pi/src').mkdir(parents=True)
        (source / 'extensions/pi/src/index.ts').write_text('// original extension\n')
        (source / '.gitignore').write_text('build-*/\n')  # as upstream: in-tree build output is ignored
        def git(*args):
            return subprocess.check_output(['git', '-C', str(source), *args], text=True).strip()
        git('init', '-q', '-b', 'main')
        git('config', 'user.name', 'Setup fixture')
        git('config', 'user.email', 'setup@example.invalid')
        git('add', '.')
        git('commit', '-qm', 'fixed baseline')
        receipt = dict(source=str(source.resolve()), source_commit=git('rev-parse', 'HEAD'))
        (source / 'src/ctl/main.cpp').write_text('patched CLI source\n')
        git('commit', '-qam', 'fix(ctl): patched CLI')
        patch_bytes = git('format-patch', '-1', '--stdout', 'HEAD')
        git('reset', '-q', '--hard', receipt['source_commit'])
        # An ordinary public checkout, independent of the test process umask.
        for path in (source, source / 'extensions', source / 'extensions/pi', source / 'extensions/pi/src'):
            path.chmod(0o755)
        (source / 'extensions/pi/src/index.ts').chmod(0o644)
        directory = root / 'patches/contextfs'
        directory.mkdir(parents=True)
        (directory / 'series').write_text('0001.patch\n')
        (directory / '0001.patch').write_text(patch_bytes)
        commands = []
        original_run = subprocess.run
        def run(argv, **kwargs):
            if argv[0] != 'cmake':
                return original_run(argv, **kwargs)
            commands.append(argv)
            if argv[1] == "--build":
                directory = Path(argv[2])
                directory.mkdir(parents=True, exist_ok=True)
                (directory / argv[4]).write_bytes(b"static control" if argv[4] == "agentvfs-ctl" else b"host ebpf daemon")
                (directory / argv[4]).chmod(0o700)
            return subprocess.CompletedProcess(argv, 0)

        return receipt, commands, run

    def test_setup_keeps_host_ebpf_daemon_and_builds_original_ctl_in_separate_static_tree(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, commands, run = self.prepare_fixture(root)
            with patch.dict(contextfs.PINS, contextfs=source["source_commit"]), \
                    patch.object(contextfs.platform, "system", return_value="Linux"), \
                    patch.object(contextfs.subprocess, "run", side_effect=run), \
                    patch.object(contextfs, "elf_linkage", return_value=STATIC):
                receipt = contextfs.setup(root, ebpf=True)
            build = Path(receipt["build_dir"])
            self.assertIn("-DAGENTVFS_EBPF=ON", commands[0])
            self.assertEqual(commands[1][3:5], ["--target", "agentvfs"])
            self.assertNotIn("-DCMAKE_EXE_LINKER_FLAGS=-static", commands[0])
            self.assertIn("-DAGENTVFS_EBPF=OFF", commands[2])
            self.assertIn("-DCMAKE_EXE_LINKER_FLAGS=-static", commands[2])
            self.assertEqual(commands[3][3:5], ["--target", "agentvfs-ctl"])
            self.assertEqual(Path(commands[2][4]), build / "control-static")
            self.assertEqual((build / "agentvfs-ctl").read_bytes(), (build / "control-static/agentvfs-ctl").read_bytes())
            # The series is applied in the submodule itself, which cmake builds out of tree.
            self.assertEqual(Path(commands[0][2]), Path(source['source']))
            self.assertEqual(receipt['source'], source['source'])
            self.assertEqual((Path(receipt['source']) / 'src/ctl/main.cpp').read_text(), 'patched CLI source\n')
            self.assertEqual(subprocess.check_output(['git', '-C', source['source'], 'branch', '--show-current'],
                                                     text=True).strip(), 'agentsfs-series')
            self.assertEqual(receipt['patched'], ['0001.patch'])
            self.assertEqual(receipt['build_profile'], 'ebpf-on')
            self.assertEqual(json.loads((build / "setup.json").read_text()), receipt)
            self.assertEqual(contextfs.prepared_build(root), receipt)
            self.assertNotIn('binary_builds', receipt)
            self.assertNotIn('binary_sha256', receipt)
            self.assertFalse((build / 'setup-receipt.json').exists())
            from audited_runner import method_driver
            from types import SimpleNamespace
            workspace = root / 'task'; workspace.mkdir()
            # Reading the source receipt runs git; anything else would be a build.
            original_run, unexpected = subprocess.run, []
            def no_build(argv, **kwargs):
                if argv[0] == 'git':
                    return original_run(argv, **kwargs)
                unexpected.append(argv)
                raise AssertionError('runtime selection must not build: ' + str(argv))
            with patch.dict(contextfs.PINS, contextfs=source["source_commit"]), \
                    patch.object(contextfs.ContextFS, 'prepare', return_value=workspace), \
                    patch.object(contextfs.subprocess, 'run', side_effect=no_build):
                driver, _, options, mounts, _, _, _ = method_driver(root, root / 'trial',
                    dict(system='contextfs', workspace=str(workspace), workdir='/app'), {}, SimpleNamespace(resources=None))
            self.assertEqual(unexpected, [])
            self.assertEqual(driver.receipt['source_policy'], 'pinned-patched')
            self.assertIn((receipt['source'], '/pi-contextfs/source', 'ro'), mounts)
            self.assertIn((receipt['build_dir'], '/pi-contextfs/bin', 'ro'), mounts)
            self.assertEqual(options['extensions'], ['/pi-contextfs/source/extensions/pi/src/index.ts'])
            with patch.object(contextfs, "elf_linkage", return_value=dict(STATIC, interpreter="/dynamic/loader")):
                with self.assertRaisesRegex(RuntimeError, "dynamic loader"):
                    contextfs.validate_control(build)

    def test_dynamic_result_or_static_build_failure_publishes_no_setup_receipt(self):
        for failure in ("dynamic", "compile"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source, commands, run = self.prepare_fixture(root)

                def build(argv, **kwargs):
                    if failure == "compile" and "--build" in argv and "agentvfs-ctl" in argv:
                        raise subprocess.CalledProcessError(1, argv)
                    return run(argv, **kwargs)

                with patch.dict(contextfs.PINS, contextfs=source["source_commit"]), \
                        patch.object(contextfs.platform, "system", return_value="Linux"), \
                        patch.object(contextfs.subprocess, "run", side_effect=build), \
                        patch.object(contextfs, "elf_linkage", return_value=dict(STATIC, needed_libraries=["libc.so.6"])):
                    with self.assertRaises((RuntimeError, subprocess.CalledProcessError)):
                        contextfs.setup(root)
                cache = root / 'benchmark/.cache/pi-native/contextfs'
                self.assertFalse(list(cache.glob('*/build/setup.json')))
                with self.assertRaisesRegex(RuntimeError, 'explicit setup'):
                    contextfs.prepared_build(root)

    def test_new_failed_setup_invalidates_current_without_destroying_old_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, _, run = self.prepare_fixture(root)
            with patch.dict(contextfs.PINS, contextfs=source["source_commit"]), \
                    patch.object(contextfs.platform, 'system', return_value='Linux'), \
                    patch.object(contextfs.subprocess, 'run', side_effect=run), \
                    patch.object(contextfs, 'elf_linkage', return_value=STATIC):
                first = contextfs.setup(root)
                (root / 'patches/contextfs/0001.patch').write_text('broken new patch\n')
                with self.assertRaises(ValueError):
                    contextfs.setup(root)
            # The rebuild reuses build-ebpf-on/; neither the profile nor that directory selects the old success.
            self.assertEqual(Path(first['build_dir']), Path(first['source']) / 'build-ebpf-on')
            with self.assertRaisesRegex(RuntimeError, 'explicit setup'):
                contextfs.prepared_build(root)
            with self.assertRaisesRegex(RuntimeError, 'explicit setup'):
                contextfs.prepared_build(root, first['build_dir'])

    def test_legacy_nonconfigured_build_and_wrong_profile_fail_without_building(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old = root / 'old-build'; old.mkdir()
            (old / 'setup-receipt.json').write_text('{"ready":true}')
            with patch.object(contextfs.subprocess, 'run') as run:
                with self.assertRaisesRegex(RuntimeError, 'explicit setup'):
                    contextfs.prepared_build(root, old)
                run.assert_not_called()
            source, _, build = self.prepare_fixture(root)
            with patch.dict(contextfs.PINS, contextfs=source["source_commit"]), \
                    patch.object(contextfs.platform, 'system', return_value='Linux'), \
                    patch.object(contextfs.subprocess, 'run', side_effect=build), \
                    patch.object(contextfs, 'elf_linkage', return_value=STATIC):
                result = contextfs.setup(root, ebpf=False)
            self.assertEqual(contextfs.prepared_build(root, ebpf=False), result)
            with self.assertRaisesRegex(RuntimeError, 'profile'):
                contextfs.prepared_build(root, result['build_dir'], ebpf=True)

    def test_restrictive_umask_keeps_owned_parent_private_and_public_mount_roots_traversable(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, _, run = self.prepare_fixture(root)
            previous = os.umask(0o077)
            try:
                with patch.dict(contextfs.PINS, contextfs=source["source_commit"]), \
                        patch.object(contextfs.platform, 'system', return_value='Linux'), \
                        patch.object(contextfs.subprocess, 'run', side_effect=run), \
                        patch.object(contextfs, 'elf_linkage', return_value=STATIC):
                    result = contextfs.setup(root)
            finally:
                os.umask(previous)
            build = Path(result['build_dir'])
            self.assertEqual(build, Path(result['source']) / 'build-ebpf-on')
            self.assertEqual(build.stat().st_mode & 0o777, 0o755)
            for relative in ('.', 'extensions', 'extensions/pi', 'extensions/pi/src'):
                self.assertEqual((Path(result['source']) / relative).stat().st_mode & 0o555, 0o555, relative)
            for name in ('agentvfs', 'agentvfs-ctl'):
                self.assertEqual((build / name).stat().st_mode & 0o777, 0o755)

    def test_setup_rejects_a_private_extension_directory_without_changing_modes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, _, run = self.prepare_fixture(root)
            private = Path(source['source']) / 'extensions/pi'
            private.chmod(0o700)
            with patch.dict(contextfs.PINS, contextfs=source["source_commit"]), \
                    patch.object(contextfs.platform, 'system', return_value='Linux'), \
                    patch.object(contextfs.subprocess, 'run', side_effect=run), \
                    patch.object(contextfs, 'elf_linkage', return_value=STATIC):
                with self.assertRaisesRegex(RuntimeError, 'world-traversable'):
                    contextfs.setup(root)
            self.assertEqual(private.stat().st_mode & 0o777, 0o700)

    def test_recovery_fixture_reads_only_minimal_configuration_before_starting_pi(self):
        import recovery
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            configuration = dict(ready=True, build_profile='ebpf-on', patched=['0001.patch'])
            backend = SimpleNamespace(receipt=dict(source='/owned/patched/source'),
                build_configuration=configuration, prepare=lambda path: path,
                worker_options=lambda: dict(extensions=[]), environment=lambda: {}, close=Mock())
            with patch.object(contextfs, 'ContextFS', return_value=backend), \
                    patch.object(recovery, 'bind_sources', return_value=dict(sha256='source-fixture')), \
                    patch.object(recovery, 'finish_export', return_value={}), \
                    patch.object(recovery, 'ScriptedProvider', side_effect=RuntimeError('stop before Pi fixture')):
                result = recovery.fixture_acceptance(root,
                    dict(artifact_id='runtime', manifest_sha256='runtime-manifest'), root / 'result', 'contextfs')
            self.assertEqual(result['error'], 'stop before Pi fixture')
            self.assertEqual(result['method_build'], configuration)
            self.assertNotIn('method_build_receipt_sha256', result)
            backend.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
