"""Owned disk admission at command boundaries; never opens a real block device."""
import copy
from contextlib import contextmanager
import errno
import stat
from types import SimpleNamespace
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    path = ROOT / 'debian13-qemu' / (name + '.py')
    if not path.is_file():
        raise AssertionError('missing owned disk helper: ' + name)
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HostDiskTests(unittest.TestCase):
    def setUp(self):
        self.disk = load('eval-disk')
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.vm = self.base / 'vm'; self.vm.mkdir()
        self.storage = self.base / 'storage,with comma'; self.storage.mkdir(mode=0o700)
        self.calls = []

    def create(self, failure=False, **kw):
        def command(argv):
            self.calls.append(argv)
            if failure:
                raise RuntimeError('preallocation failed')
            target = Path(argv[-2])
            target.write_bytes(b'\0' * 8192)
        with mock.patch.object(self.disk, 'run', side_effect=command), \
             mock.patch.object(self.disk, 'filesystem', return_value=kw.get('kind', 'ext4')), \
             mock.patch.object(self.disk, 'free_bytes', return_value=100000):
            return self.disk.create(self.vm, self.storage, '8K', kw.get('commitments', 1000),
                                    kw.get('reserve', 2000), kw.get('margin', 1000), True)

    def test_create_reserved_raw_and_json_arguments_preserve_comma_filename(self):
        receipt = self.create()
        self.assertEqual(self.calls[0][:5], ['qemu-img', 'create', '-f', 'raw', '-o'])
        self.assertEqual(self.calls[0][5], 'preallocation=falloc')
        self.assertEqual(receipt['state'], 'ready')
        args = self.disk.arguments(self.vm, '8K', [])
        self.assertEqual(args[0]['file']['filename'], receipt['path'])
        self.assertEqual(args[0]['file']['locking'], 'on')
        self.assertEqual(args[0]['discard'], 'ignore')
        self.assertEqual(args[1]['serial'], receipt['serial'])
        self.assertEqual(json.loads(json.dumps(args))[0]['file']['filename'], receipt['path'])

    def test_a_shared_filesystem_needs_the_test_campaign_opt_in(self):
        with mock.patch.dict(os.environ, {'AGENTSFS_TEST_ROW_DISK_FILESYSTEMS': ''}):
            with self.assertRaisesRegex(ValueError, 'local ext4, not nfs4'):
                self.create(kind='nfs4')
        self.assertFalse(self.calls)
        with mock.patch.dict(os.environ, {'AGENTSFS_TEST_ROW_DISK_FILESYSTEMS': 'nfs4'}):
            self.assertEqual(self.create(kind='nfs4')['filesystem'], 'nfs4')
        # An automounted share lists autofs, then the active nfs4 mount.
        with mock.patch.object(self.disk, 'run', return_value=subprocess.CompletedProcess([], 0, 'autofs\nnfs4\n', '')):
            self.assertEqual(self.disk.filesystem(self.storage), 'nfs4')

    def test_capacity_keeps_commitments_reserve_and_margin(self):
        with self.assertRaisesRegex(ValueError, 'capacity'):
            self.create(commitments=90000, reserve=10000)
        self.assertFalse(self.calls)
        self.assertFalse((self.vm / 'eval-disk.json').exists())

    FILEFRAG = (' ext: logical_offset: physical_offset: length: expected: flags:\n'
                '   0:        0..       0:       1000..      1000:      1:             %s\n'
                '   1:        1..       1:       %d..      %d:      1:             last,%s,eof\n')

    def slot_commands(self, written=False, moved=False):
        """qemu-img writes the file; fallocate (the reset) records itself; filefrag reports two extents, physically
        contiguous unless moved after the first report."""
        reports = []

        def command(argv):
            self.calls.append(argv)
            if argv[0] == 'qemu-img':
                Path(argv[-2]).write_bytes(b'\0' * 8192)
            if argv[0].endswith('filefrag'):
                reports.append(argv)
                second = 2000 if moved and len(reports) > 1 else 1001
                flag = 'unwritten' if not (written and len(reports) > 1) else 'shared'
                return subprocess.CompletedProcess(argv, 0, self.FILEFRAG % (flag, second, second, flag), '')
            return subprocess.CompletedProcess(argv, 0, '', '')
        return command

    def acquire(self, vm, slot, **kw):
        with mock.patch.object(self.disk, 'run', side_effect=self.slot_commands(**kw)), \
             mock.patch.object(self.disk, 'filesystem', return_value='ext4'), \
             mock.patch.object(self.disk, 'free_bytes', return_value=100000):
            return self.disk.slot_acquire(vm, self.storage, slot, '8K', 1000, 2000, 1000, True)

    def test_a_slot_lends_one_file_reset_whole_and_takes_it_back(self):
        slot = self.base / 'slot'; slot.mkdir(mode=0o700)
        first = self.acquire(self.vm, slot)
        image = Path(first['path'])
        self.assertEqual((first['state'], first['slot']['generation'], image.parent.parent), ('ready', 1, self.storage))
        self.assertEqual(first['slot']['layout']['runs'], 1)  # the two contiguous extents are one run of blocks
        self.assertIn(['fallocate', '--zero-range', '--offset', '0', '--length', '8192', str(slot / 'disk.raw')], self.calls)
        self.assertFalse((slot / 'disk.raw').exists())
        self.assertEqual(json.loads((slot / 'slot.json').read_text())['state'], 'lent')
        self.disk.arguments(self.vm, '8K', [])  # start.sh validates it as a created disk
        self.disk.slot_release(self.vm)
        self.assertFalse(image.exists())
        self.assertEqual(json.loads((slot / 'slot.json').read_text())['state'], 'free')
        other = self.base / 'vm2'; other.mkdir()
        second = self.acquire(other, slot)
        self.assertEqual((second['image_identity'], second['slot']['generation']), (first['image_identity'], 1))
        self.assertEqual(second['slot']['layout']['digest'], first['slot']['layout']['digest'])
        self.assertEqual(sum(argv[0] == 'qemu-img' for argv in self.calls), 1)
        self.assertEqual(sum(argv[0] == 'fallocate' for argv in self.calls), 2)

    def test_a_disk_a_retained_row_keeps_leaves_it_and_the_next_row_makes_a_new_generation(self):
        slot = self.base / 'slot'; slot.mkdir(mode=0o700)
        kept = self.acquire(self.vm, slot)
        other = self.base / 'vm2'; other.mkdir()
        fresh = self.acquire(other, slot)
        self.assertEqual(fresh['slot']['generation'], 2)
        self.assertNotEqual(fresh['image_identity'], kept['image_identity'])
        self.assertTrue(Path(kept['path']).exists())
        record = json.loads((slot / 'slot.json').read_text())
        self.assertEqual([(p['generation'], p['holder']) for p in record['previous']], [(1, str(self.vm))])
        with self.assertRaisesRegex(ValueError, 'did not lend'):
            self.disk.slot_release(self.vm)
        self.assertTrue(Path(kept['path']).exists())

    def test_a_slot_refuses_a_reset_that_moved_the_blocks_or_left_them_written(self):
        for kw, message in (({'moved': True}, 'other blocks'), ({'written': True}, 'unwritten')):
            with self.subTest(**kw):
                slot = self.base / ('slot-' + message.split()[0]); slot.mkdir(mode=0o700)
                vm = self.base / ('vm-' + message.split()[0]); vm.mkdir()
                with self.assertRaisesRegex(ValueError, message):
                    self.acquire(vm, slot, **kw)
                self.assertTrue((slot / 'disk.raw').exists())  # never lent

    def test_a_slot_never_adopts_a_file_its_receipt_does_not_name(self):
        slot = self.base / 'slot'; slot.mkdir(mode=0o700)
        (slot / 'disk.raw').write_bytes(b'\0' * 8192); (slot / 'disk.raw').chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'disagree'):
            self.acquire(self.vm, slot)
        self.assertFalse(any(argv[0] == 'fallocate' for argv in self.calls))
        elsewhere = Path(tempfile.mkdtemp(dir='/dev/shm')) if Path('/dev/shm').is_dir() else None
        if elsewhere and elsewhere.stat().st_dev != self.storage.stat().st_dev:
            self.addCleanup(elsewhere.rmdir)
            elsewhere.chmod(0o700)
            with self.assertRaisesRegex(ValueError, 'one filesystem'):
                self.acquire(self.base / 'vm', elsewhere)

    def test_failure_leaves_nonready_receipt_and_refuses_retry(self):
        with self.assertRaisesRegex(RuntimeError, 'preallocation'):
            self.create(failure=True)
        self.assertEqual(json.loads((self.vm / 'eval-disk.json').read_text())['state'], 'creating')
        with self.assertRaises(ValueError):
            self.create()
        with self.assertRaises(ValueError):
            self.disk.arguments(self.vm, '8K', [])

    def test_refuses_symlink_or_nonprivate_storage_and_missing_retention(self):
        self.base.chmod(0o755)
        alias = self.base / 'alias'; alias.symlink_to(self.storage)
        for path in (alias, self.base):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.disk.create(self.vm, path, '8K', 0, 1, 1, True)
        with self.assertRaisesRegex(ValueError, 'retention'):
            self.disk.create(self.vm, self.storage, '8K', 0, 1, 1, False)
        self.assertFalse(self.calls)

    def test_validation_refuses_changed_inode_hardlink_size_or_receipt(self):
        receipt = self.create(); image = Path(receipt['path'])
        with self.assertRaises(ValueError):
            self.disk.arguments(self.vm, '16K', [])
        with self.assertRaises(ValueError):
            self.disk.arguments(self.vm, '8K', [image])
        link = self.storage / 'alias'; os.link(image, link)
        with self.assertRaises(ValueError):
            self.disk.arguments(self.vm, '8K', [])
        link.unlink()
        image.rename(self.storage / 'old')
        image.write_bytes(b'\0' * 8192)
        with self.assertRaises(ValueError):
            self.disk.arguments(self.vm, '8K', [])

    def test_validation_refuses_different_vm_and_symlink_receipt(self):
        self.create()
        other = self.base / 'other'; other.mkdir()
        (other / 'eval-disk.json').write_bytes((self.vm / 'eval-disk.json').read_bytes())
        with self.assertRaises(ValueError):
            self.disk.arguments(other, '8K', [])
        p = self.vm / 'eval-disk.json'; p.rename(self.vm / 'saved.json'); p.symlink_to(self.vm / 'saved.json')
        with self.assertRaises((ValueError, OSError)):
            self.disk.arguments(self.vm, '8K', [])

    def test_regular_guard_does_not_open_abnormal_file_type(self):
        with mock.patch.object(self.disk.os, 'open', side_effect=AssertionError('must reject before open')):
            with self.assertRaises(ValueError):
                self.disk.regular(self.storage)

    def test_numeric_capacity_requires_nonnegative_explicit_values(self):
        for value in (-1, True, '0'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.disk.capacity(100, 10, value, 0, 0)


    def start(self):
        scripts = ROOT / 'debian13-qemu'
        build = self.vm / 'kernel/latest-build'; build.mkdir(parents=True)
        (build / 'kernelrelease').write_text('fixed-kernel')
        (build / 'vmlinuz-fixed-kernel').write_text('fixture')
        (self.vm / 'vm-env.sh').write_text("""
VM_NAME=owned-test
PID_FILE=vm.pid
SERIAL_LOG=serial.log
LATEST_BUILD_LINK=kernel/latest-build
SYSTEM_DISK=root.qcow2
DATA_DISK=data.qcow2
SEED_IMAGE=seed.img
GUEST_USER=debian
vm_pid_matches() { return 1; }
ensure_kvm_access() { :; }
allocate_port() { GUEST_PORT=2222; }
""")
        (self.vm / 'resource-profile.env').write_text('QEMU_EVAL_DISK_SIZE=8K\n')
        binary = self.base / 'bin'; binary.mkdir()
        executable = binary / 'qemu-system-x86_64'
        executable.write_text('#!/usr/bin/env python3\nimport json,os,sys\njson.dump(sys.argv[1:],open(os.environ["ARGV_OUT"],"w"))\nsys.exit(93)\n')
        executable.chmod(0o755)
        output = self.base / 'argv.json'
        env = dict(os.environ, VM_DIR=str(self.vm), PATH=str(binary)+os.pathsep+os.environ['PATH'], ARGV_OUT=str(output))
        env.pop('QEMU_EVAL_DISK_SIZE', None)
        result = subprocess.run(['bash', str(scripts / 'start.sh')], env=env, capture_output=True, text=True)
        return result, json.loads(output.read_text()) if output.exists() else None

    def test_start_preserves_three_drives_and_appends_safe_json(self):
        receipt = self.create()
        result, argv = self.start()
        self.assertEqual(result.returncode, 93, result.stderr)
        drives = [argv[i+1] for i,arg in enumerate(argv) if arg == '-drive']
        self.assertEqual(drives, ['file=root.qcow2,if=virtio,format=qcow2',
                                 'file=data.qcow2,if=virtio,format=qcow2',
                                 'file=seed.img,if=virtio,format=raw,readonly=on'])
        self.assertGreater(argv.index('-blockdev'), max(i for i,arg in enumerate(argv) if arg == '-drive'))
        backend = json.loads(argv[argv.index('-blockdev')+1])
        device = json.loads(argv[argv.index('-device')+1])
        self.assertEqual(backend['file']['filename'], receipt['path'])
        self.assertEqual(device['serial'], receipt['serial'])
        self.assertEqual(backend['discard'], 'ignore')
        self.assertEqual(backend['detect-zeroes'], 'off')
        self.assertEqual(backend['file']['discard'], 'ignore')
        self.assertEqual(backend['file']['detect-zeroes'], 'off')
        self.assertIs(device['discard'], False)
        self.assertIs(device['write-zeroes'], False)
        self.assertEqual(argv[argv.index('-kernel')+1], 'kernel/latest-build/vmlinuz-fixed-kernel')
        self.assertNotIn('-qmp', argv)

    def test_start_lost_allocation_refuses_unchanged_identity_and_receipt(self):
        receipt = self.create()
        image = Path(receipt['path'])
        before = image.stat()
        receipt_bytes = (self.vm / 'eval-disk.json').read_bytes()
        # Small regular-file fixture: keep identity/length, release its blocks.
        with image.open('wb') as target:
            target.truncate(before.st_size)
        after = image.stat()
        self.assertEqual(self.disk.identity(after), self.disk.identity(before))
        self.assertEqual(after.st_size, before.st_size)
        self.assertLess(after.st_blocks * 512, after.st_size)
        result, argv = self.start()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('allocation changed', result.stderr)
        self.assertIsNone(argv)
        self.assertEqual((self.vm / 'eval-disk.json').read_bytes(), receipt_bytes)

    def test_start_missing_receipt_never_invokes_qemu_or_creates_disk(self):
        result, argv = self.start()
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(argv)
        self.assertEqual(list(self.storage.iterdir()), [])
        self.assertFalse((self.vm / 'eval-disk.json').exists())


class GuestDiskTests(unittest.TestCase):
    def setUp(self):
        self.guest = load('eval-disk-guest')
        self.disk = {'path': '/dev/vdd', 'type': 'disk', 'size': 8192, 'ro': False,
                     'maj:min': '252:48', 'serial': 'afseval-0123456789ab', 'fstype': None,
                     'mountpoints': [None]}
        self.observed = {'device': copy.deepcopy(self.disk), 'originals': ['252:0', '252:16', '252:32', '252:1'],
                         'holders': [], 'mounted': [], 'swap': [], 'signatures': [], 'blkid': {}}

    def check(self, observed=None, state=None):
        return self.guest.check_device(observed or self.observed, 'afseval-0123456789ab', 8192, state)

    def test_empty_whole_matching_device_is_eligible(self):
        self.assertEqual(self.check(), 'empty')

    def test_refuses_original_disk_or_partition_and_wrong_identity(self):
        for key, value in [('maj:min', '252:0'), ('maj:min', '252:16'), ('maj:min', '252:32'),
                           ('maj:min', '252:1'), ('type', 'part'), ('serial', 'other'), ('size', 16384),
                           ('ro', True), ('children', [{'path': '/dev/vdd1'}])]:
            observed = copy.deepcopy(self.observed); observed['device'][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.check(observed)

    def test_refuses_holder_mount_swap_or_any_signature(self):
        for key, value in [('holders', ['dm-1']), ('mounted', ['/mnt/foreign']), ('swap', ['/dev/vdd']),
                           ('signatures', [{'type': 'gpt'}]), ('blkid', {'TYPE': 'ext4', 'UUID': 'other'})]:
            observed = copy.deepcopy(self.observed); observed[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check(observed)

    def test_idempotent_matching_uuid_never_becomes_empty(self):
        observed = copy.deepcopy(self.observed)
        observed['device']['fstype'] = 'ext4'
        observed['signatures'] = [{'type': 'ext4'}]
        observed['blkid'] = {'TYPE': 'ext4', 'UUID': 'aabb'}
        state = {'state': 'formatted', 'uuid': 'aabb'}
        self.assertEqual(self.check(observed, state), 'formatted')
        with self.assertRaises(ValueError):
            self.check(observed)
        for bad in ({'state': 'formatting'}, {'state': 'formatted', 'uuid': 'wrong'}):
            with self.assertRaises(ValueError):
                self.check(observed, bad)

    def test_crash_gap_receipt_always_refuses_even_empty_device(self):
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            self.check(state={'state': 'formatting'})

    def test_missing_original_role_refuses(self):
        observed = copy.deepcopy(self.observed); observed['originals'] = []
        with self.assertRaises(ValueError):
            self.check(observed)

    def test_mount_unit_is_uuid_bound_nodiscard_and_no_fstab(self):
        text = self.guest.mount_unit('/mnt/afs-eval-test', 'aabb')
        self.assertIn('What=/dev/disk/by-uuid/aabb\n', text)
        self.assertIn('Where=/mnt/afs-eval-test\n', text)
        self.assertIn('Options=defaults,nodiscard\n', text)
        self.assertNotIn('fstab', text)
        for target in ('/', '/mnt/fs', '/var/tmp/a', '/mnt/afs-eval-x\nWhat=bad', '/mnt/afs-eval-%x'):
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.guest.mount_unit(target, 'aabb')

    def test_mount_probe_errors_are_not_treated_as_absence(self):
        result = subprocess.CompletedProcess([], 1, '', 'permission denied')
        with mock.patch.object(self.guest, 'run', return_value=result):
            with self.assertRaises(ValueError):
                self.guest.mounted_at('/mnt/afs-eval-test')

    def test_signature_probe_errors_refuse_instead_of_empty(self):
        for status in (1, 4, 8):
            with self.subTest(status=status), self.assertRaises(ValueError):
                self.guest.parse_blkid(subprocess.CompletedProcess([], status, '', 'probe failed'))
        self.assertEqual(self.guest.parse_blkid(subprocess.CompletedProcess([], 2, '', '')), {})

    def test_prepare_records_crash_barrier_before_format_and_no_force(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory).resolve(); state_dir.chmod(0o700)
            calls = []
            def execute(argv, **kwargs):
                calls.append(argv)
                if argv[0] == 'mkfs.ext4':
                    state = json.loads((state_dir / 'afseval-0123456789ab.json').read_text())
                    self.assertEqual(state['state'], 'formatting')
                    raise RuntimeError('simulated interruption')
                return subprocess.CompletedProcess(argv, 0, '', '')
            with mock.patch.object(self.guest, 'require_root'), \
                 mock.patch.object(self.guest, 'observe', return_value=self.observed), \
                 mock.patch.object(self.guest, 'preflight_mount'), \
                 mock.patch.object(self.guest, 'pinned_device') as locked, \
                 mock.patch.object(self.guest, 'run', side_effect=execute):
                locked.return_value.__enter__.return_value = 9
                with self.assertRaisesRegex(RuntimeError, 'interruption'):
                    self.guest.prepare('afseval-0123456789ab', 8192, '/mnt/afs-eval-test', state_dir)
                before = len(calls)
                with self.assertRaises(ValueError):
                    self.guest.prepare('afseval-0123456789ab', 8192, '/mnt/afs-eval-test', state_dir)
                self.assertEqual(len(calls), before)
            command = next(argv for argv in calls if argv[0] == 'mkfs.ext4')
            self.assertIn('nodiscard,lazy_itable_init=0,lazy_journal_init=0,hash_seed=' + self.guest.HASH_SEED, command)
            self.assertNotIn('-F', command)
            self.assertEqual(command[-1], '/proc/self/fd/9')

    def test_prepare_formats_under_the_fixed_hash_seed_and_checks_it_before_publishing(self):
        seed = self.guest.HASH_SEED
        for reported, formatted in ((seed, True), ('0' * 8 + seed[8:], False)):
            with self.subTest(formatted=formatted), tempfile.TemporaryDirectory() as directory:
                state_dir = Path(directory).resolve(); state_dir.chmod(0o700)
                calls = []
                def execute(argv, **kwargs):
                    calls.append(argv)
                    if argv[0] == 'dumpe2fs':
                        return subprocess.CompletedProcess(argv, 0, 'Filesystem UUID:          aabb\n'
                                                           'Directory Hash Seed:      ' + reported + '\n', '')
                    if argv[0] == 'blkid':
                        return subprocess.CompletedProcess(argv, 0, 'TYPE=ext4\nUUID=aabb\n', '')
                    return subprocess.CompletedProcess(argv, 0, '', '')
                with mock.patch.object(self.guest, 'require_root'), \
                     mock.patch.object(self.guest, 'observe', return_value=self.observed), \
                     mock.patch.object(self.guest, 'preflight_mount'), \
                     mock.patch.object(self.guest, 'pinned_device') as locked, \
                     mock.patch.object(self.guest, 'mount_owned', return_value={'uuid': 'aabb'}), \
                     mock.patch.object(self.guest.os, 'fsync'), \
                     mock.patch.object(self.guest, 'run', side_effect=execute):
                    locked.return_value.__enter__.return_value = 9
                    if formatted:
                        self.assertEqual(self.guest.prepare('afseval-0123456789ab', 8192, '/mnt/afs-eval-test', state_dir),
                                         {'uuid': 'aabb'})
                    else:
                        with self.assertRaisesRegex(ValueError, 'hash seed differs'):
                            self.guest.prepare('afseval-0123456789ab', 8192, '/mnt/afs-eval-test', state_dir)
                command = next(argv for argv in calls if argv[0] == 'mkfs.ext4')
                self.assertEqual(command[command.index('-E') + 1], 'nodiscard,lazy_itable_init=0,lazy_journal_init=0,hash_seed=' + seed)
                self.assertEqual(next(argv for argv in calls if argv[0] == 'dumpe2fs'), ['dumpe2fs', '-h', '/proc/self/fd/9'])
                state = json.loads((state_dir / 'afseval-0123456789ab.json').read_text())
                self.assertEqual((state['state'], state['hash_seed']), ('formatted' if formatted else 'formatting', seed))
                self.assertEqual(any(argv[0] == 'blkid' for argv in calls), formatted)

    def test_preflight_refuses_existing_unit_before_any_format(self):
        with tempfile.TemporaryDirectory() as directory:
            unit = Path(directory) / 'conflict.mount'; unit.write_text('foreign')
            with mock.patch.object(self.guest, 'mounted_at', return_value=None), \
                 mock.patch.object(self.guest, 'unit_path', return_value=unit):
                with self.assertRaisesRegex(ValueError, 'unit'):
                    self.guest.preflight_mount('/mnt/afs-eval-test', None)
            self.assertEqual(unit.read_text(), 'foreign')

    def test_mount_directory_refuses_populated_symlink_or_unsafe_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory).resolve() / 'target'; target.mkdir(mode=0o700)
            self.guest.empty_mountpoint(target)
            (target / 'history').write_text('keep')
            with self.assertRaises(ValueError):
                self.guest.empty_mountpoint(target)
            (target / 'history').unlink(); target.chmod(0o755)
            with self.assertRaises(ValueError):
                self.guest.empty_mountpoint(target)
            alias = target.parent / 'alias'; alias.symlink_to(target)
            with self.assertRaises(ValueError):
                self.guest.empty_mountpoint(alias)

    def test_already_mounted_filesystem_still_gets_persistent_owned_unit(self):
        state = {'serial': 'afseval-0123456789ab', 'uuid': 'aabb', 'mountpoint': '/mnt/afs-eval-test', 'hash_seed': self.guest.HASH_SEED}
        with tempfile.TemporaryDirectory() as directory:
            unit = Path(directory) / 'owned.mount'
            mounted = {'uuid': 'aabb', 'fstype': 'ext4'}
            with mock.patch.object(self.guest, 'preflight_mount'), \
                 mock.patch.object(self.guest, 'mounted_at', return_value=mounted), \
                 mock.patch.object(self.guest, 'unit_path', return_value=unit), \
                 mock.patch.object(self.guest, 'checked', return_value=''), \
                 mock.patch.object(self.guest, 'inspect_unit_namespace'), \
                 mock.patch.object(self.guest.os, 'statvfs', return_value=os.statvfs(directory)):
                result = self.guest.mount_owned('/mnt/afs-eval-test', state)
            self.assertEqual((result['uuid'], result['hash_seed']), ('aabb', self.guest.HASH_SEED))
            self.assertEqual(unit.read_text(), self.guest.mount_unit('/mnt/afs-eval-test', 'aabb'))

    def test_idempotent_prepare_and_missing_mount_verification_do_not_format(self):
        # A filesystem made without the fixed hash seed is never mounted again as a work disk.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); root.chmod(0o700)
            state = {'owner': self.guest.OWNER, 'state': 'formatted', 'uuid': 'aabb',
                     'serial': 'afseval-0123456789ab', 'bytes': 8192, 'mountpoint': '/mnt/afs-eval-test'}
            path = root / 'afseval-0123456789ab.json'; path.write_text(json.dumps(state)); path.chmod(0o600)
            observed = copy.deepcopy(self.observed)
            observed['device']['fstype'] = 'ext4'
            observed['signatures'] = [{'type': 'ext4'}]; observed['blkid'] = {'TYPE': 'ext4', 'UUID': 'aabb'}
            with mock.patch.object(self.guest, 'require_root'), \
                 mock.patch.object(self.guest, 'observe', return_value=observed), \
                 mock.patch.object(self.guest, 'preflight_mount'), \
                 mock.patch.object(self.guest, 'mount_owned', return_value={'uuid': 'aabb'}), \
                 mock.patch.object(self.guest, 'run', side_effect=AssertionError('must not format')), \
                 mock.patch.object(self.guest, 'mounted_at', return_value=None):
                with self.assertRaisesRegex(ValueError, 'another directory hash seed'):
                    self.guest.prepare(state['serial'], 8192, state['mountpoint'], root)
                path.write_text(json.dumps(dict(state, hash_seed=self.guest.HASH_SEED)))
                self.assertEqual(self.guest.prepare(state['serial'], 8192, state['mountpoint'], root), {'uuid': 'aabb'})
                with self.assertRaisesRegex(ValueError, 'mounted UUID absent'):
                    self.guest.verify(state['serial'], 8192, state['mountpoint'], root)


    def test_formatter_second_exclusive_open_succeeds_with_real_pinning_context(self):
        # Linux/e2fsprogs source model at open(): a different retained O_EXCL
        # holder makes mke2fs's O_RDONLY|O_EXCL busy probe fail. No real device.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); root.chmod(0o700)
            image = root / 'small-ordinary-file'; image.write_bytes(b'\0' * 8192)
            observed = copy.deepcopy(self.observed); observed['device']['path'] = str(image)
            actual_open, actual_close, actual_fstat = os.open, os.close, os.fstat
            pin_fds = set(); exclusive = set(); commands = []; probes = []
            def opening(path, flags, *args, **kwargs):
                value = str(path)
                if value == str(image) or value.startswith('/proc/self/fd/'):
                    if flags & os.O_EXCL and exclusive:
                        raise OSError(errno.EBUSY, 'another block holder exists')
                    fd = actual_open(image, flags & ~os.O_EXCL, *args, **kwargs)
                    pin_fds.add(fd)
                    if flags & os.O_EXCL:
                        exclusive.add(fd)
                    return fd
                return actual_open(path, flags, *args, **kwargs)
            def closing(fd):
                pin_fds.discard(fd); exclusive.discard(fd); actual_close(fd)
            def info(fd):
                if fd in pin_fds:
                    return SimpleNamespace(st_mode=stat.S_IFBLK | 0o600, st_rdev=os.makedev(252,48))
                return actual_fstat(fd)
            def execute(argv, **kwargs):
                commands.append(argv)
                if argv[0] == 'blockdev':
                    return subprocess.CompletedProcess(argv, 0, '8192\n', '')
                if argv[0] == 'mkfs.ext4':
                    state = json.loads((root / 'afseval-0123456789ab.json').read_text())
                    self.assertEqual(state['state'], 'formatting')
                    busy_probe = opening(argv[-1], os.O_RDONLY | os.O_EXCL)
                    probes.append(busy_probe); closing(busy_probe)
                if argv[0] == 'blkid':
                    return subprocess.CompletedProcess(argv, 0, 'TYPE=ext4\nUUID=aabb\n', '')
                if argv[0] == 'dumpe2fs':
                    return subprocess.CompletedProcess(argv, 0, 'Directory Hash Seed:      ' + self.guest.HASH_SEED + '\n', '')
                return subprocess.CompletedProcess(argv, 0, '', '')
            with mock.patch.object(self.guest, 'require_root'), \
                 mock.patch.object(self.guest, 'observe', return_value=observed), \
                 mock.patch.object(self.guest, 'preflight_mount'), \
                 mock.patch.object(self.guest, 'mount_owned', return_value={'uuid':'aabb'}), \
                 mock.patch.object(self.guest, 'run', side_effect=execute), \
                 mock.patch.object(self.guest.os, 'open', side_effect=opening), \
                 mock.patch.object(self.guest.os, 'close', side_effect=closing), \
                 mock.patch.object(self.guest.os, 'fstat', side_effect=info):
                result = self.guest.prepare('afseval-0123456789ab', 8192, '/mnt/afs-eval-test', root)
            self.assertEqual(result, {'uuid':'aabb'})
            self.assertEqual(len(probes), 1)
            state = json.loads((root / 'afseval-0123456789ab.json').read_text())
            self.assertEqual((state['state'],state['uuid']), ('formatted','aabb'))
            self.assertFalse(any('-F' in argv for argv in commands))

    @contextmanager
    def unit_namespace(self, directory, metadata=None):
        root = Path(directory).resolve()
        paths = [root / name for name in ('etc/systemd/system','run/systemd/system','usr/lib/systemd/system',
                  'run/systemd/generator','run/systemd/transient','run/systemd/system.control','run/systemd/generator.early')]
        for path in paths:
            path.mkdir(parents=True, exist_ok=True)
        name = r'mnt-afs\x2deval\x2dtest.mount'
        # systemd v257 shell_maybe_quote(): array entries containing a
        # backslash are double-quoted, and each backslash is doubled.
        values = {'Id':name, 'Names':r'"mnt-afs\\x2deval\\x2dtest.mount"', 'LoadState':'not-found', 'FragmentPath':'', 'SourcePath':'',
                  'DropInPaths':'', 'Transient':'no', 'UnitFileState':'', 'NeedDaemonReload':'no'}
        values.update(metadata or {})
        commands = []
        def command(argv, **kwargs):
            commands.append(argv)
            if argv[0] == 'systemd-escape':
                return name+'\n'
            if argv[:2] == ['systemctl','show']:
                if '--property=UnitPath' in argv:
                    return ' '.join(map(str,paths))+'\n'
                return ''.join(key+'='+value+'\n' for key,value in values.items())
            raise AssertionError('unexpected mutation/probe: '+repr(argv))
        with mock.patch.object(self.guest, 'UNIT_DIR', paths[0]), \
             mock.patch.object(self.guest, 'checked', side_effect=command), \
             mock.patch.object(self.guest, 'mounted_at', return_value=None):
            yield paths, name, values, commands

    def test_foreign_systemd_loadpath_fragments_refuse_before_format_or_unit_write(self):
        for location in range(1,7):
            with self.subTest(location=location), tempfile.TemporaryDirectory() as directory:
                with self.unit_namespace(directory) as (paths,name,values,commands):
                    foreign = paths[location] / name; foreign.write_text('foreign fragment')
                    state_dir = Path(directory).resolve() / 'receipts'
                    with mock.patch.object(self.guest, 'require_root'), \
                         mock.patch.object(self.guest, 'observe', return_value=self.observed), \
                         mock.patch.object(self.guest, 'pinned_device', side_effect=AssertionError('must refuse before device open')):
                        with self.assertRaises(ValueError):
                            self.guest.prepare('afseval-0123456789ab',8192,'/mnt/afs-eval-test',state_dir)
                    self.assertEqual(foreign.read_text(),'foreign fragment')
                    self.assertFalse((paths[0] / name).exists())
                    self.assertFalse((state_dir / 'afseval-0123456789ab.json').exists())
                    self.assertFalse(any(argv[0]=='mkfs.ext4' for argv in commands))

    def test_effective_metadata_refuses_loaded_fragment_alias_mask_and_transient(self):
        for changes in ({'LoadState':'loaded','FragmentPath':'/run/systemd/generator/foreign.mount'},
                        {'LoadState':'masked','UnitFileState':'masked'}, {'Transient':'yes'},
                        {'Names':r'"mnt-afs\\x2deval\\x2dtest.mount" "alias\\x2dother.mount"'}, {'Id':'foreign.mount'},
                        {'DropInPaths':'/usr/lib/systemd/system/mount.d/vendor.conf'},
                        {'NeedDaemonReload':'yes'}):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as directory:
                with self.unit_namespace(directory,changes) as (paths,name,values,commands):
                    with self.assertRaises(ValueError):
                        self.guest.preflight_mount('/mnt/afs-eval-test',None)
                    self.assertFalse((paths[0] / name).exists())

    def test_exact_prefix_type_dropins_and_symlink_masks_refuse(self):
        for variant in ('exact','prefix','type','mask','alias'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as directory:
                with self.unit_namespace(directory) as (paths,name,values,commands):
                    if variant in ('mask','alias'):
                        (paths[2] / name).symlink_to('/dev/null' if variant=='mask' else paths[2]/'foreign.mount')
                    else:
                        dirname = {'exact':name+'.d','prefix':'mnt-.mount.d','type':'mount.d'}[variant]
                        drop = paths[2] / dirname; drop.mkdir(); (drop/'override.conf').write_text('foreign')
                    with self.assertRaises(ValueError):
                        self.guest.preflight_mount('/mnt/afs-eval-test',None)
                    self.assertFalse((paths[0] / name).exists())

    def test_own_canonical_effective_unit_requires_identical_bytes_and_no_dropins(self):
        state={'state':'formatted','uuid':'aabb','mountpoint':'/mnt/afs-eval-test'}
        with tempfile.TemporaryDirectory() as directory:
            with self.unit_namespace(directory) as (paths,name,values,commands):
                unit=paths[0]/name;unit.write_text(self.guest.mount_unit('/mnt/afs-eval-test','aabb'))
                values.update(LoadState='loaded',FragmentPath=str(unit),UnitFileState='enabled')
                self.guest.preflight_mount('/mnt/afs-eval-test',state)
                drop=paths[1]/(name+'.d');drop.mkdir();(drop/'runtime.conf').write_text('foreign')
                with self.assertRaises(ValueError):
                    self.guest.preflight_mount('/mnt/afs-eval-test',state)
                self.assertEqual(unit.read_text(),self.guest.mount_unit('/mnt/afs-eval-test','aabb'))

    def test_fresh_unit_namespace_absent_is_admitted_without_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.unit_namespace(directory) as (paths,name,values,commands):
                self.guest.preflight_mount('/mnt/afs-eval-test',None)
                self.assertFalse((paths[0]/name).exists())
                self.assertTrue(any('--property=UnitPath' in argv for argv in commands))


    def test_final_signature_recheck_after_barrier_refuses_without_mkfs(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve(); root.chmod(0o700)
            changed=copy.deepcopy(self.observed);changed['signatures']=[{'type':'gpt'}]
            with mock.patch.object(self.guest,'require_root'), \
                 mock.patch.object(self.guest,'observe',side_effect=[self.observed,self.observed,changed]), \
                 mock.patch.object(self.guest,'preflight_mount'), \
                 mock.patch.object(self.guest,'pinned_device') as pinned, \
                 mock.patch.object(self.guest,'run',side_effect=AssertionError('must not format')):
                pinned.return_value.__enter__.return_value=9
                with self.assertRaisesRegex(ValueError,'signature-free'):
                    self.guest.prepare('afseval-0123456789ab',8192,'/mnt/afs-eval-test',root)
            state=json.loads((root/'afseval-0123456789ab.json').read_text())
            self.assertEqual(state['state'],'formatting')

    def test_publish_then_reload_verifies_effective_ownership_before_enable(self):
        for late_dropin in (False, True):
            with self.subTest(late_dropin=late_dropin), tempfile.TemporaryDirectory() as directory:
                with self.unit_namespace(directory) as (paths,name,values,queries):
                    unit=paths[0]/name; mountpoint='/mnt/afs-eval-test'
                    state={'state':'formatted','uuid':'aabb','serial':'afseval-0123456789ab','mountpoint':mountpoint,'hash_seed':self.guest.HASH_SEED}
                    query=self.guest.checked; actual_mkdir=Path.mkdir; mounted=False; actions=[]
                    filesystem_info=os.statvfs(directory)
                    def command(argv, **kwargs):
                        nonlocal mounted
                        if argv[:2]==['systemctl','daemon-reload']:
                            actions.append('reload')
                            self.assertEqual(unit.read_text(),self.guest.mount_unit(mountpoint,'aabb'))
                            values.update(LoadState='loaded',FragmentPath=str(unit),UnitFileState='disabled')
                            if late_dropin:
                                drop=paths[1]/(name+'.d');drop.mkdir();(drop/'late.conf').write_text('foreign')
                            return ''
                        if argv[:2]==['systemctl','enable']:
                            actions.append('enable');values['UnitFileState']='enabled';mounted=True;return ''
                        return query(argv,**kwargs)
                    def mkdir(path,*args,**kwargs):
                        if str(path)!=mountpoint:
                            return actual_mkdir(path,*args,**kwargs)
                    with mock.patch.object(self.guest,'checked',side_effect=command), \
                         mock.patch.object(self.guest,'mounted_at',side_effect=lambda target: {'uuid':'aabb','fstype':'ext4'} if mounted else None), \
                         mock.patch.object(self.guest.Path,'mkdir',autospec=True,side_effect=mkdir), \
                         mock.patch.object(self.guest.os,'statvfs',return_value=filesystem_info):
                        if late_dropin:
                            with self.assertRaisesRegex(ValueError,'drop-in'):
                                self.guest.mount_owned(mountpoint,state)
                            self.assertEqual(actions,['reload'])
                        else:
                            self.assertEqual(self.guest.mount_owned(mountpoint,state)['uuid'],'aabb')
                            self.assertEqual(actions,['reload','enable'])
                    self.assertTrue(unit.is_file())


    def test_v257_array_decoder_preserves_raw_unit_filename_bytes(self):
        self.assertEqual(self.guest.systemctl_array(r'"mnt-afs\\x2deval\\x2dtest.mount"'),
                         [r'mnt-afs\x2deval\x2dtest.mount'])
        self.assertEqual(self.guest.systemctl_array('/etc/systemd/system /run/systemd/system'),
                         ['/etc/systemd/system','/run/systemd/system'])
        self.assertEqual(self.guest.systemctl_array(''), [])
        self.assertEqual(self.guest.systemctl_array(r'"mnt-afs\\x2deval\\x2dtest.mount" "alias\\x2dother.mount"'),
                         [r'mnt-afs\x2deval\x2dtest.mount',r'alias\x2dother.mount'])

    def test_v257_names_aliases_and_malformed_arrays_refuse_without_publication(self):
        faithful=r'"mnt-afs\\x2deval\\x2dtest.mount"'
        for names in (faithful+' alias.mount', faithful+r' "alias\\x2dother.mount"',
                      faithful[:-1], faithful+'\\', r'"mnt-afs\x2deval\x2dtest.mount"',
                      r'mnt-afs\x2deval\x2dtest.mount', faithful+'""', '""',
                      faithful+' $(touch sentinel)'):
            with self.subTest(names=names), tempfile.TemporaryDirectory() as directory:
                with self.unit_namespace(directory,{'Names':names}) as (paths,name,values,queries):
                    with self.assertRaises(ValueError):
                        self.guest.preflight_mount('/mnt/afs-eval-test',None)
                    self.assertFalse((paths[0]/name).exists())

    def test_v257_unitpath_unsupported_quoted_path_stays_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.unit_namespace(directory) as (paths,name,values,queries):
                query=self.guest.checked
                def command(argv,**kwargs):
                    if '--property=UnitPath' in argv:
                        return str(paths[0])+' "/foreign path/with spaces"\n'
                    return query(argv,**kwargs)
                with mock.patch.object(self.guest,'checked',side_effect=command):
                    with self.assertRaises(ValueError):
                        self.guest.preflight_mount('/mnt/afs-eval-test',None)
                self.assertFalse((paths[0]/name).exists())


class FallocCreationTests(unittest.TestCase):
    def test_new_raw_creation_uses_falloc_argv_and_records_mode_without_relaxing_block_guard(self):
        disk = load('eval-disk')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            vm = root/'vm';vm.mkdir(mode=0o700)
            storage = root/'storage';storage.mkdir(mode=0o700)
            binary = root/'bin';binary.mkdir()
            argv_path = root/'qemu-argv.json'
            creating_path = root/'creating.json'
            executable = binary/'qemu-img'
            executable.write_text('#!/usr/bin/env python3\nimport json,pathlib,sys\na=sys.argv[1:]\n'
                'pathlib.Path('+repr(str(argv_path))+').write_text(json.dumps(a))\n'
                'pathlib.Path('+repr(str(creating_path))+').write_bytes(pathlib.Path('+repr(str(vm/'eval-disk.json'))+').read_bytes())\n'
                'pathlib.Path(a[-2]).write_bytes(b"x"*int(a[-1]))\n')
            executable.chmod(0o700)
            with mock.patch.dict(os.environ,{'PATH':str(binary)+':'+os.environ['PATH']}), \
                 mock.patch.object(disk,'filesystem',return_value='ext4'):
                receipt = disk.create(vm,storage,'8K',0,1024,1024,True)
            actual = json.loads(argv_path.read_text())
            self.assertEqual(actual[:6],['create','-f','raw','-o','preallocation=falloc',receipt['path']])
            self.assertEqual(actual[-1],'8192')
            self.assertEqual(json.loads(creating_path.read_text())['preallocation'],'falloc')
            self.assertEqual(receipt['preallocation'],'falloc')
            self.assertEqual(json.loads((vm/'eval-disk.json').read_text())['preallocation'],'falloc')
            self.assertEqual(receipt['state'],'ready')
            image = Path(receipt['path'])
            self.assertEqual(image.stat().st_size,8192)
            self.assertGreaterEqual(image.stat().st_blocks*512,8192)
            self.assertEqual(disk.arguments(vm,'8K',[])[1]['serial'],receipt['serial'])
            # The new mode does not make a sparse/unreserved image acceptable.
            with mock.patch.object(disk,'regular',return_value=SimpleNamespace(st_dev=image.stat().st_dev,
                    st_ino=image.stat().st_ino,st_uid=os.getuid(),st_size=8192,st_blocks=0)):
                with self.assertRaises(ValueError):disk.arguments(vm,'8K',[])


if __name__ == '__main__':
    unittest.main()
