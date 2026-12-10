"""Instance profile data and environment precedence; never starts QEMU."""
import os
import importlib.util
import json
import shutil
from unittest import mock
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PARSER = ROOT / 'debian13-qemu/resource-profile.sh'


class ResourceProfileTests(unittest.TestCase):
    def load(self, profile=None, overrides=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            if profile is not None:
                (root / 'resource-profile.env').write_text(profile)
            env = {key: value for key, value in os.environ.items() if key not in ('QEMU_CPUS', 'QEMU_MEMORY_MB', 'QEMU_SYSTEM_DISK_SIZE', 'QEMU_DATA_DISK_SIZE', 'QEMU_EVAL_DISK_SIZE')}
            env.update(VM_DIR=str(root), **(overrides or {}))
            result = subprocess.run(['bash', '-c', 'set -eu; . "$1"; load_qemu_resource_profile; printf "%s %s\\n" "$QEMU_CPUS" "$QEMU_MEMORY_MB"',
                                    'profile-test', str(PARSER)], env=env, cwd=root, capture_output=True, text=True)
            self.assertFalse((root / 'execution-marker').exists())
            return result

    def test_missing_file_preserves_defaults(self):
        result = self.load()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '8 16384\n')

    def test_profile_and_partial_environment_precedence(self):
        profile = '# instance data\nQEMU_CPUS=16\n QEMU_MEMORY_MB = 49152 # MiB\n'
        self.assertEqual(self.load(profile).stdout, '16 49152\n')
        self.assertEqual(self.load(profile, {'QEMU_CPUS': '4'}).stdout, '4 49152\n')
        self.assertEqual(self.load(profile, {'QEMU_MEMORY_MB': '8192'}).stdout, '16 8192\n')
        self.assertEqual(self.load('QEMU_CPUS=00016\nQEMU_MEMORY_MB=049152').stdout, '16 49152\n')

    def test_invalid_data_and_duplicate_keys_rejected_without_execution(self):
        for profile in ('QEMU_CPUS=0\n', 'QEMU_CPUS=-1\n', 'QEMU_CPUS=1.5\n',
                        'OTHER=16\n', 'export QEMU_CPUS=16\n', 'QEMU_CPUS=16\nQEMU_CPUS=8\n',
                        'QEMU_CPUS=$(touch execution-marker)\n'):
            with self.subTest(profile=profile):
                result = self.load(profile)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, '')

    def test_explicit_empty_zero_or_shell_environment_does_not_fall_back(self):
        for value in ('', '0', '000', '4; true', '$((16))'):
            with self.subTest(value=value):
                self.assertEqual(self.load('QEMU_CPUS=16\n', {'QEMU_CPUS': value}).returncode, 2)


class DiskProfileTests(unittest.TestCase):
    load = ResourceProfileTests.load
    def test_disk_sizes_are_optional_and_environment_wins(self):
        command = 'set -eu; . "$1"; load_qemu_resource_profile; printf "%s %s" "$QEMU_SYSTEM_DISK_SIZE" "$QEMU_DATA_DISK_SIZE"'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'resource-profile.env').write_text('QEMU_SYSTEM_DISK_SIZE=040G\nQEMU_DATA_DISK_SIZE=2T\n')
            env = dict(os.environ, VM_DIR=directory, QEMU_DATA_DISK_SIZE='80G')
            result = subprocess.run(['bash', '-c', command, 'test', str(PARSER)], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, '40G 80G')

    def test_disk_sizes_reject_zero_fraction_shell_overflow_duplicates(self):
        for value in ('0G', '1.5T', '-2G', 'inf', '10', '9223372036854775808K', '$(touch execution-marker)'):
            with self.subTest(value=value):
                self.assertEqual(self.load('QEMU_SYSTEM_DISK_SIZE=' + value + '\n').returncode, 2)
                self.assertEqual(self.load(overrides={'QEMU_DATA_DISK_SIZE': value}).returncode, 2)
        self.assertEqual(self.load('QEMU_DATA_DISK_SIZE=1T\nQEMU_DATA_DISK_SIZE=2T\n').returncode, 2)


class AdditionalDiskProfileTests(unittest.TestCase):
    def load(self, profile='', override=None):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'resource-profile.env').write_text(profile)
            env = dict(os.environ, VM_DIR=directory)
            env.pop('QEMU_EVAL_DISK_SIZE', None)
            if override is not None:
                env['QEMU_EVAL_DISK_SIZE'] = override
            return subprocess.run(['bash', '-c', 'set -eu; . "$1"; load_qemu_resource_profile; printf "%s" "${QEMU_EVAL_DISK_SIZE-}"',
                                   'test', str(PARSER)], env=env, capture_output=True, text=True)

    def test_disabled_when_absent_and_profile_environment_precedence(self):
        self.assertEqual(self.load().stdout, '')
        result = self.load('QEMU_EVAL_DISK_SIZE=064G\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '64G')
        self.assertEqual(self.load('QEMU_EVAL_DISK_SIZE=64G\n', '32G').stdout, '32G')

    def test_explicit_empty_invalid_shell_and_duplicate_refuse(self):
        for value in ('', '0G', '8', '1.5G', '$(touch marker)'):
            with self.subTest(value=value):
                self.assertEqual(self.load(override=value).returncode, 2)
        self.assertEqual(self.load('QEMU_EVAL_DISK_SIZE=32G\nQEMU_EVAL_DISK_SIZE=64G\n').returncode, 2)


class InstanceCommandTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.scripts = self.root / 'scripts'
        shutil.copytree(ROOT / 'debian13-qemu', self.scripts,
                        ignore=shutil.ignore_patterns('*.qcow2', '*.img', 'base', 'kernel', 'ssh'))
        self.instance = self.root / 'instance'
        self.instance.mkdir()
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.calls = self.root / 'calls'
        self.env = dict(os.environ, VM_DIR=str(self.instance), PATH=str(self.bin) + os.pathsep + os.environ['PATH'], CALLS=str(self.calls))
        for key in ('QEMU_CPUS', 'QEMU_MEMORY_MB', 'QEMU_SYSTEM_DISK_SIZE', 'QEMU_DATA_DISK_SIZE', 'QEMU_EVAL_DISK_SIZE'):
            self.env.pop(key, None)
        # All external image/seed operations are command-boundary doubles. No real qcow2 is written.
        self.tool('qemu-img', 'printf "%s\\n" "$*" >> "$CALLS"')
        self.tool('sha512sum', 'cat >/dev/null')
        self.tool('cloud-localds', ':')
        self.tool('curl', 'echo unexpected-network-command >&2; exit 91')
        self.tool('realpath', "exec python3 -c 'import os,sys; print(os.path.realpath(sys.argv[-1]))' \"$@\"")
        for name in ('vm-env.sh', 'start.sh', 'stop.sh', 'ssh-vm.sh', 'resource-profile.sh'):
            shutil.copy2(self.scripts / name, self.instance / name)
        (self.instance / 'base').mkdir()
        (self.instance / 'base/debian-13-genericcloud-amd64.qcow2').write_text('base fixture')
        (self.instance / 'ssh').mkdir()
        (self.instance / 'ssh/debian13-host-ed25519').write_text('private fixture')
        (self.instance / 'ssh/debian13-host-ed25519.pub').write_text('ssh-ed25519 AAAA fixture')

    def tool(self, name, body):
        path = self.bin / name
        path.write_text('#!/bin/sh\n' + body + '\n')
        path.chmod(0o755)

    def run_script(self, name, *args):
        return subprocess.run(['bash', str(self.scripts / name), *map(str, args)], env=self.env, cwd=self.root, capture_output=True, text=True)

    def test_init_uses_selected_instance_and_sizes_and_skips_existing(self):
        (self.instance / 'resource-profile.env').write_text('QEMU_SYSTEM_DISK_SIZE=40G\nQEMU_DATA_DISK_SIZE=80G\n')
        result = self.run_script('init.sh')
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls.read_text().splitlines()
        self.assertIn('create -f qcow2 -b base/debian-13-genericcloud-amd64.qcow2 -F qcow2 debian13.qcow2 40G', calls)
        self.assertIn('create -f qcow2 fs.qcow2 80G', calls)
        for name in ('debian13.qcow2', 'fs.qcow2'):
            (self.instance / name).write_text('existing')
        self.calls.unlink()
        result = self.run_script('init.sh')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.calls.exists())
        self.assertEqual((self.instance / 'fs.qcow2').read_text(), 'existing')

    def test_clone_keeps_validated_profile_and_source_shares(self):
        for name in ('debian13.qcow2', 'fs.qcow2', 'seed.img'):
            (self.instance / name).write_text('fixture')
        (self.instance / 'resource-profile.env').write_text('QEMU_CPUS=12\nQEMU_DATA_DISK_SIZE=80G\n')
        target = self.root / 'clone'
        self.env.update(AGENTFS_DIR=str(self.root / 'source with space'), PROJECT_ROOT=str(ROOT))
        result = self.run_script('clone-instance.sh', target)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((target / 'resource-profile.env').read_text(), 'QEMU_CPUS=12\nQEMU_DATA_DISK_SIZE=80G\n')
        env = dict(self.env)
        env.pop('AGENTFS_DIR')
        env.pop('PROJECT_ROOT')
        result = subprocess.run(['bash', '-c', '. "$1"; printf "%s\\n%s" "$AGENTFS_DIR" "$PROJECT_ROOT"', 'test', str(target / 'vm-env.sh')], env=env, capture_output=True, text=True)
        self.assertEqual(result.stdout, str(self.root / 'source with space') + '\n' + str(ROOT))
        self.assertTrue((target / 'grow-disks.sh').is_file())

    def test_clone_of_selected_clone_retains_persisted_shares_and_environment_precedence(self):
        for key in ('AGENTFS_DIR', 'PROJECT_ROOT'):
            self.env.pop(key, None)
        for name in ('debian13.qcow2', 'fs.qcow2', 'seed.img'):
            (self.instance / name).write_text('fixture')
        with (self.instance / 'vm-env.sh').open('a') as stream:
            stream.write('\nAGENTFS_DIR=/retained/source/agentfs\nPROJECT_ROOT=/retained/source/project\n')
        first = self.root / 'clone-first'
        second = self.root / 'clone-second'
        for source, target in ((self.instance, first), (first, second)):
            self.env['VM_DIR'] = str(source)
            result = self.run_script('clone-instance.sh', target)
            self.assertEqual(result.returncode, 0, result.stderr)
            loaded = subprocess.run(['bash', '-c', '. "$1"; printf "%s\\n%s" "$AGENTFS_DIR" "$PROJECT_ROOT"',
                                     'test', str(target / 'vm-env.sh')], env=self.env, capture_output=True, text=True)
            self.assertEqual(loaded.stdout, '/retained/source/agentfs\n/retained/source/project')
        self.env.update(VM_DIR=str(self.instance), AGENTFS_DIR='/explicit/agentfs', PROJECT_ROOT='/explicit/project')
        target = self.root / 'clone-explicit'
        result = self.run_script('clone-instance.sh', target)
        self.assertEqual(result.returncode, 0, result.stderr)
        loaded = subprocess.run(['bash', '-c', 'unset AGENTFS_DIR PROJECT_ROOT; . "$1"; printf "%s\\n%s" "$AGENTFS_DIR" "$PROJECT_ROOT"',
                                 'test', str(target / 'vm-env.sh')], env=self.env, capture_output=True, text=True)
        self.assertEqual(loaded.stdout, '/explicit/agentfs\n/explicit/project')

    def test_init_rejects_bare_external_directory_before_creation(self):
        bare = self.root / 'bare'
        bare.mkdir()
        self.env['VM_DIR'] = str(bare)
        result = self.run_script('init.sh')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('prepared instance', result.stderr)
        self.assertEqual(list(bare.iterdir()), [])
        self.assertFalse(self.calls.exists())

    def test_prepared_instance_init_then_start_loads_retained_kernel_without_boot(self):
        build = self.instance / 'kernel/latest-build'
        build.mkdir(parents=True)
        (build / 'kernelrelease').write_text('retained-kernel')
        (build / 'vmlinuz-retained-kernel').write_text('fixture')
        with (self.instance / 'vm-env.sh').open('a') as stream:
            stream.write('\nensure_kvm_access() { :; }\nallocate_port() { GUEST_PORT=2222; }\nexport DISK_CACHE=unsafe\n')
        self.tool('qemu-system-x86_64', 'printf "%s\\n" "$*" >> "$CALLS"; exit 93')
        result = self.run_script('init.sh')
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_script('start.sh')
        self.assertEqual(result.returncode, 93, result.stderr)
        calls = self.calls.read_text()
        self.assertIn('-kernel kernel/latest-build/vmlinuz-retained-kernel', calls)
        self.assertIn('format=qcow2,cache=unsafe', calls)  # a disposable build disk ignores guest flushes
        self.assertEqual((build / 'kernelrelease').read_text(), 'retained-kernel')

    def test_grow_refuses_matching_running_vm_before_image_commands(self):
        with (self.scripts / 'vm-env.sh').open('a') as stream:
            stream.write('\nvm_pid_matches() { return 0; }\n')
        (self.instance / 'debian13.pid').write_text('123')
        result = self.run_script('grow-disks.sh')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('running', result.stderr)
        self.assertFalse(self.calls.exists())

    def test_clone_rejects_invalid_profile_without_creating_target(self):
        (self.instance / 'resource-profile.env').write_text('QEMU_DATA_DISK_SIZE=$(touch execution-marker)\n')
        target = self.root / 'clone'
        result = self.run_script('clone-instance.sh', target)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(target.exists())
        self.assertFalse((self.instance / 'execution-marker').exists())


    def test_clone_refuses_extra_disk_before_creating_target(self):
        (self.instance / 'resource-profile.env').write_text('QEMU_EVAL_DISK_SIZE=64G\n')
        target = self.root / 'unsafe-clone'
        result = self.run_script('clone-instance.sh', target)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('additional', result.stderr)
        self.assertFalse(target.exists())
        self.assertFalse(self.calls.exists())


class GrowDiskTests(unittest.TestCase):
    def setUp(self):
        helper = ROOT / 'debian13-qemu/grow-disks.py'
        self.assertTrue(helper.is_file(), 'offline grow helper is not implemented')
        spec = importlib.util.spec_from_file_location('qemu_grow', helper)
        self.grow = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.grow)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.vm = self.root / 'instance'
        self.vm.mkdir()
        self.system = self.vm / 'debian13.qcow2'
        self.data = self.vm / 'fs.qcow2'
        self.system.write_text('system fixture')
        self.data.write_text('data fixture')
        self.proc = self.root / 'proc'
        self.proc.mkdir()

    def process(self, pid, argv, cwd=None, opened=()):
        entry = self.proc / str(pid)
        entry.mkdir()
        (entry / 'comm').write_text(Path(argv[0]).name[:15] + '\n')
        (entry / 'cmdline').write_bytes(b'\0'.join(str(arg).encode() for arg in argv) + b'\0')
        (entry / 'cwd').symlink_to(cwd or self.root)
        (entry / 'fd').mkdir()
        for number, path in enumerate(opened):
            (entry / 'fd' / str(number)).symlink_to(path)
        return entry

    def test_grow_is_monotonic_and_lock_conflict_never_resizes(self):
        sizes = {str(self.system): 20 * 1024**3, str(self.data): 100 * 1024**3}
        operations = []
        def command(args, **kwargs):
            operations.append(args)
            if args[1] == 'info':
                return subprocess.CompletedProcess(args, 0, json.dumps([{'filename': args[-1], 'format': 'qcow2', 'virtual-size': sizes[args[-1]]}]), '')
            return subprocess.CompletedProcess(args, 0, '', '')
        with mock.patch.object(self.grow, 'assert_idle'), mock.patch.object(self.grow.subprocess, 'run', side_effect=command):
            self.grow.grow(self.vm, [(self.system, '40G'), (self.data, '80G')])
        resizes = [args for args in operations if args[1] == 'resize']
        self.assertEqual(resizes, [['qemu-img', 'resize', '-f', 'qcow2', str(self.system), '42949672960']])
        self.assertTrue(all('--force-share' not in args for args in operations))
        operations.clear()
        def locked(args, **kwargs):
            operations.append(args)
            raise subprocess.CalledProcessError(1, args, stderr='Failed to get write lock')
        with mock.patch.object(self.grow, 'assert_idle'), mock.patch.object(self.grow.subprocess, 'run', side_effect=locked):
            with self.assertRaises(subprocess.CalledProcessError):
                self.grow.grow(self.vm, [(self.system, '40G')])
        self.assertFalse(any(args[1] == 'resize' for args in operations))

    def test_unsafe_file_types_foreign_owner_and_base_are_rejected(self):
        base = self.vm / 'base'
        base.mkdir()
        base_disk = base / 'debian.qcow2'
        base_disk.write_text('base')
        outside = self.root / 'foreign.qcow2'
        outside.write_text('foreign')
        symlink = self.vm / 'link.qcow2'
        symlink.symlink_to(self.system)
        hardlink = self.vm / 'hard.qcow2'
        os.link(self.data, hardlink)
        fifo = self.vm / 'fifo.qcow2'
        os.mkfifo(fifo)
        for path in (base_disk, outside, symlink, hardlink, fifo, self.vm):
            with self.subTest(path=path), self.assertRaises((ValueError, RuntimeError)):
                self.grow.validate_target(self.vm, path)
        with mock.patch.object(self.grow.os, 'getuid', return_value=os.getuid() + 1):
            with self.assertRaises((ValueError, RuntimeError)):
                self.grow.validate_target(self.vm, self.system)

    def test_idle_requires_process_visibility_even_with_missing_or_stale_pid(self):
        for pid_file in (None, '999999'):
            with self.subTest(pid=pid_file):
                if pid_file:
                    (self.vm / 'debian13.pid').write_text(pid_file)
                self.grow.assert_idle(self.vm, [self.system], self.proc)
        self.process(123, ['qemu-system-x86_64', '-drive', 'file=' + str(self.system) + ',format=qcow2'])
        with self.assertRaises(RuntimeError):
            self.grow.assert_idle(self.vm, [self.system], self.proc)

    def test_foreign_instance_using_target_fd_or_relative_path_is_rejected(self):
        for argv, cwd, opened in ((['qemu-system-x86_64', '-drive', 'file=../instance/debian13.qcow2'], self.root / 'other', ()),
                                  (['qemu-system-x86_64', '-name', 'foreign'], self.root, (self.system,))):
            with self.subTest(argv=argv):
                shutil.rmtree(self.proc)
                self.proc.mkdir()
                (self.root / 'other').mkdir(exist_ok=True)
                self.process(123, argv, cwd, opened)
                with self.assertRaises(RuntimeError):
                    self.grow.assert_idle(self.vm, [self.system], self.proc)
        with self.assertRaises(RuntimeError):
            self.grow.assert_idle(self.vm, [self.system], self.root / 'missing-proc')

    def test_unreadable_process_or_qemu_fds_cannot_establish_idle(self):
        entry = self.process(123, ['qemu-system-x86_64'])
        (entry / 'fd').rmdir()
        with self.assertRaises(RuntimeError):
            self.grow.assert_idle(self.vm, [self.system], self.proc)
        with mock.patch.object(Path, 'read_bytes', side_effect=PermissionError('hidden process')):
            with self.assertRaises(RuntimeError):
                self.grow.assert_idle(self.vm, [self.system], self.proc)

    def test_non_qemu_process_arguments_are_never_read(self):
        self.process(124, ['unrelated-app', 'private-argument'])
        original_read = Path.read_bytes
        def read(path):
            if path == self.proc / '124/cmdline':
                raise AssertionError('unrelated cmdline must never be inspected')
            return original_read(path)
        with mock.patch.object(Path, 'read_bytes', read):
            self.grow.assert_idle(self.vm, [self.system], self.proc)

    def test_identified_qemu_argument_visibility_error_refuses_idle(self):
        self.process(123, ['qemu-system-x86_64'])
        original_read = Path.read_bytes
        def read(path):
            if path == self.proc / '123/cmdline':
                raise PermissionError('opaque QEMU arguments')
            return original_read(path)
        with mock.patch.object(Path, 'read_bytes', read):
            with self.assertRaises(RuntimeError):
                self.grow.assert_idle(self.vm, [self.system], self.proc)

    def test_local_unselected_overlay_backing_and_duplicate_targets_are_rejected(self):
        overlay = self.vm / 'other.qcow2'
        overlay.write_bytes(b'QFI\xfb' + b'\0' * 100)
        def command(args, **kwargs):
            chain = [{'filename': args[-1], 'format': 'qcow2', 'virtual-size': 20 * 1024**3}]
            if args[-1] == str(overlay):
                chain.append({'filename': str(self.system), 'format': 'qcow2', 'virtual-size': 20 * 1024**3})
            return subprocess.CompletedProcess(args, 0, json.dumps(chain), '')
        with mock.patch.object(self.grow, 'assert_idle'), mock.patch.object(self.grow.subprocess, 'run', side_effect=command):
            with self.assertRaises(RuntimeError):
                self.grow.grow(self.vm, [(self.system, '40G')])
            with self.assertRaises(ValueError):
                self.grow.grow(self.vm, [(self.system, '40G'), (self.system, '80G')])

    def test_any_extension_qcow2_backing_dependency_refuses_growth(self):
        overlay = self.vm / 'stopped-overlay.img'
        overlay.write_bytes(b'QFI\xfb' + b'\0' * 100)
        operations = []
        def command(args, **kwargs):
            operations.append(args)
            if args[1] != 'info':
                return subprocess.CompletedProcess(args, 0, '', '')
            chain = [{'filename': args[-1], 'format': 'qcow2', 'virtual-size': 20 * 1024**3}]
            if args[-1] == str(overlay):
                chain.append({'filename': str(self.system), 'format': 'qcow2', 'virtual-size': 20 * 1024**3})
            return subprocess.CompletedProcess(args, 0, json.dumps(chain), '')
        with mock.patch.object(self.grow, 'assert_idle'), mock.patch.object(self.grow.subprocess, 'run', side_effect=command):
            with self.assertRaises(RuntimeError):
                self.grow.grow(self.vm, [(self.system, '40G')])
        self.assertFalse(any(args[1] == 'resize' for args in operations))

    def test_unreadable_local_subtree_refuses_before_resize(self):
        hidden = self.vm / 'hidden'
        hidden.mkdir()
        original_scandir = os.scandir
        operations = []
        def scandir(path):
            if Path(path) == hidden:
                raise PermissionError('cannot inspect hidden subtree')
            return original_scandir(path)
        def command(args, **kwargs):
            operations.append(args)
            if args[1] == 'info':
                return subprocess.CompletedProcess(args, 0, json.dumps([{'filename': args[-1], 'format': 'qcow2', 'virtual-size': 20 * 1024**3}]), '')
            return subprocess.CompletedProcess(args, 0, '', '')
        with mock.patch.object(self.grow, 'assert_idle'), mock.patch.object(os, 'scandir', side_effect=scandir), mock.patch.object(self.grow.subprocess, 'run', side_effect=command):
            with self.assertRaises((PermissionError, RuntimeError)):
                self.grow.grow(self.vm, [(self.system, '40G')])
        self.assertFalse(any(args[1] == 'resize' for args in operations))

    def test_selected_target_cannot_be_other_disks_backing(self):
        def command(args, **kwargs):
            chain = [{'filename': args[-1], 'format': 'qcow2', 'virtual-size': 20 * 1024**3}]
            if args[-1] == str(self.data):
                chain.append({'filename': str(self.system), 'format': 'qcow2', 'virtual-size': 20 * 1024**3})
            return subprocess.CompletedProcess(args, 0, json.dumps(chain), '')
        with mock.patch.object(self.grow, 'assert_idle'), mock.patch.object(self.grow.subprocess, 'run', side_effect=command):
            with self.assertRaises(RuntimeError):
                self.grow.grow(self.vm, [(self.system, '40G'), (self.data, '80G')])


if __name__ == '__main__':
    unittest.main()
