"""Disposable guest admission; no real block devices or pools are touched."""
import errno
import copy
import importlib.util
import io
import json
import os
import tarfile
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), ROOT / 'debian13-qemu' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ExistingDiskProtectionTests(unittest.TestCase):
    def test_new_layout_excludes_root_and_seed_but_allows_serial_bound_work_vdb(self):
        disk = load('eval-disk-guest')
        observed = dict(device=dict(path='/dev/vdb', type='disk', size=8192, ro=False,
                                   **{'maj:min': '252:16'}, serial='afseval-0123456789ab',
                                   fstype=None, mountpoints=[None]),
                        originals=['252:0', '252:1', '252:32'], holders=[], mounted=[], swap=[], signatures=[], blkid={})
        with self.assertRaises(ValueError):
            disk.check_device(observed, 'afseval-0123456789ab', 8192)
        self.assertEqual(disk.check_device(observed, 'afseval-0123456789ab', 8192,
                                          original_devices=('/dev/vda', '/dev/vdc')), 'empty')
        for identity in ('252:0', '252:1', '252:32'):
            changed = copy.deepcopy(observed); changed['device']['maj:min'] = identity
            with self.assertRaises(ValueError):
                disk.check_device(changed, 'afseval-0123456789ab', 8192,
                                  original_devices=('/dev/vda', '/dev/vdc'))

    def test_measurement_mount_is_supported_without_broadening_arbitrary_mounts(self):
        disk = load('eval-disk-guest')
        self.assertIn('Where=/mnt/experiment', disk.mount_unit('/mnt/experiment', 'aabb'))
        with self.assertRaises(ValueError):
            disk.mount_unit('/mnt/anything', 'aabb')


class SealTests(unittest.TestCase):
    def fixture(self,root):
        self.init=load('experiment-guest-init');self.disk=self.init.disk
        self.serial='afseval-0123456789ab';self.size=8192;self.commands=[];self.mounted=True;self.busy=False
        self.state_dir=root/'state';self.state_dir.mkdir(mode=0o700)
        self.units=root/'units';self.units.mkdir();self.unit=self.units/'mnt-experiment.mount'
        self.link=self.units/'multi-user.target.wants'/self.unit.name;self.link.parent.mkdir()
        self.state=dict(owner=self.disk.OWNER,serial=self.serial,bytes=self.size,mountpoint=self.init.MOUNTPOINT,state='formatted',uuid='aabb')
        self.marker=self.state_dir/(self.serial+'.json');self.marker.write_text(json.dumps(self.state));self.marker.chmod(0o600)
        self.lock=self.state_dir/(self.serial+'.lock');self.lock.touch(mode=0o600)
        self.unit.write_text(self.disk.mount_unit(self.init.MOUNTPOINT,self.state['uuid']));self.unit.chmod(0o644)
        self.link.symlink_to(self.unit)
        self.observed=dict(device=dict(path='/dev/vdb',type='disk',size=self.size,ro=False,serial=self.serial,
            fstype='ext4',mountpoints=[self.init.MOUNTPOINT],**{'maj:min':'252:16'}),
            originals=['252:0','252:1','252:32'],holders=[],swap=[],mounted=[self.init.MOUNTPOINT],
            signatures=[{'type':'ext4'}],blkid={'TYPE':'ext4','UUID':'aabb'})
        self.other=root/'preserve';self.other.write_text('unrelated data')
        self.other_serial=self.state_dir/'afseval-ffffffffffff.json';self.other_serial.write_text('other serial')
        self.other_unit=self.units/'unrelated.service';self.other_unit.write_text('other unit')

    def checked(self,argv,**kwargs):
        self.commands.append(argv)
        if argv==['systemd-escape','--path','--suffix=mount',self.init.MOUNTPOINT]:return self.unit.name+'\n'
        if argv==['systemctl','show','--property=UnitPath','--value']:return str(self.units)+'\n'
        if argv[:3]==['systemctl','show','--all']:
            exists=self.unit.exists()
            properties=dict(Id=self.unit.name,Names=self.unit.name,LoadState='loaded' if exists else 'not-found',
                FragmentPath=str(self.unit) if exists else '',SourcePath='',DropInPaths='',Transient='no',
                UnitFileState=('enabled' if self.link.is_symlink() else 'disabled') if exists else '',NeedDaemonReload='no')
            return '\n'.join(key+'='+value for key,value in properties.items())+'\n'
        if argv==['systemctl','stop',self.unit.name]:
            if self.busy:raise ValueError('command failed: systemctl: target is busy')
            self.mounted=False;return ''
        if argv==['systemctl','disable','--now',self.unit.name]:self.link.unlink();return ''
        if argv==['systemctl','daemon-reload']:return ''
        raise AssertionError(argv)

    def patches(self):
        from contextlib import ExitStack
        stack=ExitStack()
        stack.enter_context(mock.patch.object(self.init,'preflight'))
        stack.enter_context(mock.patch.object(self.disk,'require_root'))
        stack.enter_context(mock.patch.object(self.disk,'UNIT_DIR',self.units))
        stack.enter_context(mock.patch.object(self.disk,'checked',side_effect=self.checked))
        stack.enter_context(mock.patch.object(self.disk,'observe',return_value=self.observed))
        stack.enter_context(mock.patch.object(self.disk,'mounted_at',side_effect=lambda path:
            dict(target=path,uuid='aabb',fstype='ext4') if self.mounted else None))
        stack.enter_context(mock.patch.object(self.disk,'empty_mountpoint'))
        return stack

    def test_success_retires_only_exact_unit_link_and_serial_after_normal_unmount(self):
        with tempfile.TemporaryDirectory() as temporary:
            self.fixture(Path(temporary).resolve())
            with self.patches():result=self.init.seal(self.serial,self.size,str(self.state_dir))
            self.assertEqual(result['state'],'sealed');self.assertEqual(result['uuid'],'aabb')
            for path in (self.unit,self.link,self.marker,self.lock):self.assertFalse(path.exists() or path.is_symlink())
            for path in (self.other,self.other_serial,self.other_unit):self.assertTrue(path.is_file())
            mutations=[argv for argv in self.commands if argv[0]=='systemctl' and argv[1] in ('stop','disable','daemon-reload')]
            self.assertEqual(mutations,[['systemctl','stop',self.unit.name],['systemctl','disable','--now',self.unit.name],['systemctl','daemon-reload']])

    def test_foreign_unit_link_or_marker_and_busy_unmount_preserve_configuration(self):
        for fault in ('unit','link','marker','busy'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as temporary:
                self.fixture(Path(temporary).resolve())
                if fault=='unit':self.unit.write_text('foreign mount unit')
                if fault=='link':self.link.unlink();self.link.symlink_to(self.other_unit)
                if fault=='marker':self.marker.write_text(json.dumps(dict(self.state,serial='afseval-ffffffffffff')))
                self.busy=fault=='busy'
                before={path:path.read_bytes() for path in (self.unit,self.marker,self.lock)}
                link=os.readlink(self.link)
                with self.patches(),self.assertRaises(ValueError):self.init.seal(self.serial,self.size,str(self.state_dir))
                self.assertEqual({path:path.read_bytes() for path in before},before)
                self.assertEqual(os.readlink(self.link),link)
                self.assertFalse(any(argv[:3]==['systemctl','disable','--now'] for argv in self.commands))


class InitTests(unittest.TestCase):
    def setUp(self):
        self.init = load('experiment-guest-init')
        self.serial = 'afseval-0123456789ab'
        self.nodes = [dict(path='/dev/vda', type='disk', **{'maj:min': '252:0'}, children=[
            dict(path='/dev/vda1', type='part', **{'maj:min': '252:1'})]),
            dict(path='/dev/vdb', type='disk', serial=self.serial, size=8192, ro=False, **{'maj:min': '252:16'}),
            dict(path='/dev/vdc', type='disk', ro=True, **{'maj:min': '252:32'})]

    def test_layout_requires_exact_root_work_seed_and_root_ancestry(self):
        self.init.check_layout(self.nodes, '252:1', self.serial, 8192)
        for change in ('extra', 'root', 'serial', 'seed'):
            nodes = copy.deepcopy(self.nodes)
            root = '252:1'
            if change == 'extra': nodes.append(dict(path='/dev/vdd', type='disk', **{'maj:min': '252:48'}))
            if change == 'root': root = '252:16'
            if change == 'serial': nodes[1]['serial'] = 'wrong'
            if change == 'seed': nodes[2]['ro'] = False
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.init.check_layout(nodes, root, self.serial, 8192)

    def test_legacy_fstab_or_cached_pool_is_rejected_before_prepare(self):
        self.init.check_legacy_configuration('# keep root\nUUID=root / ext4 defaults 0 1\n', False, [])
        for fstab, cache, pools in [('UUID=old /mnt/fs ext4 defaults 0 2', False, []),
                                    ('UUID=old /mnt/afs-eval-20261019 ext4 defaults 0 2', False, []),
                                    ('', True, []), ('', False, ['af_eval_20261013'])]:
            with self.subTest(fstab=fstab, cache=cache, pools=pools), self.assertRaises(ValueError):
                self.init.check_legacy_configuration(fstab, cache, pools)

    def test_prepare_reuses_disk_helper_with_exact_protected_devices(self):
        with mock.patch.object(self.init, 'preflight'), mock.patch.object(self.init.os, 'sync') as sync, \
             mock.patch.object(self.init.disk, 'prepare', return_value={'uuid': 'aabb'}) as prepare:
            result = self.init.initialize('prepare', self.serial, 8192, '/mnt/experiment', '/state')
        sync.assert_called_once_with()
        self.assertEqual(result['disk'], {'uuid': 'aabb'})
        prepare.assert_called_once_with(self.serial, 8192, '/mnt/experiment', '/state',
                                        original_devices=('/dev/vda', '/dev/vdc'))
        self.assertFalse(result['crab_pool'])

    def test_crab_pool_is_explicit_and_bound_to_disk_serial(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            calls = []
            def checked(argv, **kw):
                calls.append(argv)
                if argv[:3] == ['zpool', 'get', '-H']: return 'none\n' if 'cachefile' in argv else '12\n' if 'ashift' in argv else '1234\n'
                if argv[:3] == ['zpool', 'status', '-LP']: return str(root / 'crab' / 'pool.raw') + ' ONLINE 0 0 0\n'
                if argv[:2] == ['zfs', 'get']: return 'off\noff\non\non\n'
                return ''
            with mock.patch.object(self.init.disk, 'checked', side_effect=checked), \
                 mock.patch.object(self.init, 'imported_pools', return_value=[]):
                with self.assertRaises(ValueError):
                    self.init.prepare_crab_pool(self.serial, root, 'old-pool', 4096, prepare=True)
                self.assertFalse(calls)
                receipt = self.init.prepare_crab_pool(self.serial, root, 'afsexp-0123456789ab', 4096, prepare=True)
            self.assertEqual(receipt['state'], 'ready')
            command = next(argv for argv in calls if argv[:2] == ['zpool', 'create'])
            self.assertIn('cachefile=none', command)
            self.assertEqual(command[command.index('ashift=12') - 1], '-o')
            # Same uncompressed, undeduplicated basis as the ext4 disk the other methods use.
            for setting in ('compression=off', 'dedup=off', 'atime=on', 'relatime=on'):
                self.assertEqual(command[command.index(setting) - 1], '-O')
            self.assertNotIn('-f', command)
            self.assertIn(['fallocate', '-l', '4096', str(root / 'crab' / 'pool.raw')], calls)
            self.assertEqual(json.loads((root / 'crab' / 'pool.json').read_text()), receipt)

    def test_fixed_logical_crab_pool_preserves_serial_receipt_guid_and_collision_guards(self):
        for pool in ('afsexperiment', 'afsexp-0123456789ab'):
            with self.subTest(pool=pool), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                def checked(argv, **kw):
                    if argv[:3] == ['zpool', 'get', '-H']: return 'none\n' if 'cachefile' in argv else '12\n' if 'ashift' in argv else '1234\n'
                    if argv[:3] == ['zpool', 'status', '-LP']: return str(root / 'crab' / 'pool.raw') + ' ONLINE 0 0 0\n'
                    if argv[:2] == ['zfs', 'get']: return 'off\noff\non\non\n'
                    return ''
                with mock.patch.object(self.init.disk, 'checked', side_effect=checked) as commands, \
                     mock.patch.object(self.init, 'imported_pools', return_value=[]):
                    for forbidden in ('arbitrary', 'afsexperiment-other', 'afsexp-ffffffffffff'):
                        with self.assertRaises(ValueError):
                            self.init.prepare_crab_pool(self.serial, root, forbidden, 4096, prepare=True)
                    commands.assert_not_called()
                    receipt = self.init.prepare_crab_pool(self.serial, root, pool, 4096, prepare=True)
                    self.assertEqual((receipt['pool'], receipt['serial'], receipt['guid']), (pool, self.serial, '1234'))
                    with (root / 'crab/pool.raw').open('r+b') as image: image.truncate(4096)
                    commands.reset_mock()
                    self.assertEqual(self.init.prepare_crab_pool(self.serial, root, pool, 4096, prepare=False), receipt)
                    self.assertFalse(any(call.args[0][:2] == ['zpool', 'create'] for call in commands.call_args_list))
                    for serial, size in [('afseval-ffffffffffff', 4096), (self.serial, 8192)]:
                        with self.assertRaises(ValueError):
                            self.init.prepare_crab_pool(serial, root, pool, size, prepare=False)
                    with mock.patch.object(self.init, 'pool_identity', return_value='different-guid'), self.assertRaises(ValueError):
                        self.init.prepare_crab_pool(self.serial, root, pool, 4096, prepare=False)
        with tempfile.TemporaryDirectory() as temporary, \
             mock.patch.object(self.init, 'imported_pools', return_value=['afsexperiment']), \
             mock.patch.object(self.init.disk, 'checked') as commands, self.assertRaises(ValueError):
            self.init.prepare_crab_pool(self.serial, Path(temporary), 'afsexperiment', 4096, prepare=True)
        commands.assert_not_called()

    def test_new_layout_still_refuses_any_existing_signature_and_unapproved_protection(self):
        disk = load('eval-disk-guest')
        observed = dict(device=dict(path='/dev/vdb', type='disk', size=8192, ro=False,
                                   **{'maj:min': '252:16'}, serial=self.serial,
                                   fstype=None, mountpoints=[None]),
                        originals=['252:0', '252:1', '252:32'], holders=[], mounted=[], swap=[], signatures=[], blkid={})
        for key, value in [('signatures', [{'type': 'zfs_member'}]), ('holders', ['device-mapper']),
                           ('swap', ['/dev/vdb']), ('mounted', ['/'])]:
            changed = copy.deepcopy(observed); changed[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                disk.check_device(changed, self.serial, 8192, original_devices=self.init.PROTECTED)
        with self.assertRaises(ValueError):
            disk.check_device(observed, self.serial, 8192, original_devices=('/dev/vdc',))

    def test_verify_delegates_read_only_and_invalid_crab_options_do_not_touch_disk(self):
        with mock.patch.object(self.init, 'preflight'), \
             mock.patch.object(self.init.disk, 'verify', return_value={'verified': True}) as verify, \
             mock.patch.object(self.init.disk, 'prepare') as prepare:
            result = self.init.initialize('verify', self.serial, 8192, '/mnt/experiment', '/state')
            with self.assertRaises(ValueError):
                self.init.initialize('prepare', self.serial, 8192, crab_pool='afsexp-0123456789ab')
        self.assertTrue(result['disk']['verified'])
        verify.assert_called_once()
        prepare.assert_not_called()

    def test_pool_receipt_requires_same_live_guid_path_no_import_cache_and_uncompressed_properties(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / 'pool.raw'
            plain, online = 'off\noff\non\non\n', str(image) + ' ONLINE 0 0 0\n'
            for status, cache, guid, properties, ashift in [(online, 'none', '1234', plain, '12'),
                                                            ('/old/pool.raw ONLINE 0 0 0\n', 'none', '1234', plain, '12'),
                                                            (online, '/etc/zfs/zpool.cache', '1234', plain, '12'),
                                                            # OpenZFS's default compression: CRAB bytes would be halved.
                                                            (online, 'none', '1234', 'on\noff\non\non\n', '12'),
                                                            (online, 'none', '1234', 'off\non\non\non\n', '12'),
                                                            # A file vdev's default 512 B sectors round finer than ext4.
                                                            (online, 'none', '1234', plain, '9')]:
                def checked(argv, **kw):
                    if argv[:2] == ['zpool', 'status']: return status
                    if argv[:2] == ['zfs', 'get']: return properties
                    if 'ashift' in argv: return ashift
                    return cache if 'cachefile' in argv else guid
                with mock.patch.object(self.init.disk, 'checked', side_effect=checked):
                    if cache == 'none' and status.startswith(str(image)) and properties == plain and ashift == '12':
                        self.assertEqual(self.init.pool_identity('afsexp-0123456789ab', image), guid)
                    else:
                        with self.assertRaises(ValueError):
                            self.init.pool_identity('afsexp-0123456789ab', image)

    def test_existing_pool_receipt_never_reformats_or_recreates(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root / 'crab').mkdir()
            receipt = dict(owner=self.init.OWNER, serial=self.serial, pool='afsexp-0123456789ab',
                           bytes=4096, path=str(root / 'crab' / 'pool.raw'), state='creating')
            (root / 'crab' / 'pool.json').write_text(json.dumps(receipt))
            with mock.patch.object(self.init.disk, 'checked') as checked, self.assertRaises(ValueError):
                self.init.prepare_crab_pool(self.serial, root, receipt['pool'], 4096, prepare=True)
            checked.assert_not_called()


class BasePreparationTests(unittest.TestCase):
    def setUp(self):
        self.init = load('experiment-guest-init')
        self.manifest = dict(archive_restore_roots=['/mnt/owned/stage', '/mnt/fs/swe-venv'],
                             existing_path_dependencies=['/usr/bin/python3.13'])

    def archive(self, path, entries):
        with tarfile.open(path, 'w') as archive:
            for name, target in entries:
                item = tarfile.TarInfo(name)
                if target is None:
                    data = b'fixed bytes'; item.size = len(data)
                    archive.addfile(item, io.BytesIO(data))
                else:
                    item.type = tarfile.SYMTYPE; item.linkname = target
                    archive.addfile(item)

    def test_archive_restricts_paths_and_link_ancestors_before_extract(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'dependencies.tar'
            self.archive(path, [('mnt/owned/stage/package.json', None),
                                ('mnt/fs/swe-venv/bin/python', '/usr/bin/python3.13')])
            with tarfile.open(path) as archive:
                self.assertEqual(len(self.init.archive_members(archive, self.manifest)), 2)
            for entries in [[('../etc/shadow', None)], [('etc/shadow', None)],
                            [('mnt/owned/stage/link', '/etc')],
                            [('mnt/owned/stage/link', 'inside'), ('mnt/owned/stage/link/file', None)]]:
                self.archive(path, entries)
                with tarfile.open(path) as archive, self.assertRaises(ValueError):
                    self.init.archive_members(archive, self.manifest)


class RestoredDependencyMetadataTests(unittest.TestCase):
    def setUp(self):
        self.init = load('experiment-guest-init')
        if not hasattr(os,'listxattr'):
            observer=mock.patch.object(os,'listxattr',return_value=[],create=True)
            observer.start();self.addCleanup(observer.stop)

    def archive(self, path):
        with tarfile.open(path, 'w') as archive:
            for name, kind, mode in [('dep', tarfile.DIRTYPE, 0o750),
                                      ('dep/file', tarfile.REGTYPE, 0o640),
                                      ('dep/link', tarfile.SYMTYPE, 0o777)]:
                item = tarfile.TarInfo(name)
                item.type, item.mode = kind, mode
                item.uid, item.gid, item.uname, item.gname = 12345, 23456, 'root', 'root'
                if kind == tarfile.REGTYPE:
                    data = b'installed dependency'; item.size = len(data)
                    archive.addfile(item, io.BytesIO(data))
                else:
                    if kind == tarfile.SYMTYPE: item.linkname = 'file'
                    archive.addfile(item)

    def test_real_extraction_preserves_numeric_owner_arguments_mode_bytes_and_link(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); path = root / 'dependency.tar'
            self.archive(path)
            with tarfile.open(path) as archive, mock.patch.object(archive, 'chown', wraps=archive.chown) as ownership:
                self.init.restore_dependencies(archive, archive.getmembers(), root / 'restored')
            self.assertEqual((root / 'restored/dep/file').read_bytes(), b'installed dependency')
            self.assertEqual((root / 'restored/dep').stat().st_mode & 0o777, 0o750)
            self.assertEqual((root / 'restored/dep/file').stat().st_mode & 0o777, 0o640)
            self.assertEqual(os.readlink(root / 'restored/dep/link'), 'file')
            self.assertTrue(ownership.call_args_list)
            for call in ownership.call_args_list:
                member = call.args[0]
                numeric_owner = call.kwargs.get('numeric_owner', call.args[2] if len(call.args) > 2 else None)
                self.assertEqual((member.uid, member.gid), (12345, 23456))
                self.assertEqual((member.uname, member.gname), (None, None))
                self.assertTrue(numeric_owner)

    def test_asset_pax_metadata_is_validated_before_extract(self):
        invalid=[{'mtime':'1792768109.0163011731'}, {'agentsfs.xattrs':'[]'},
                 {'agentsfs.xattrs':'{"user.attr":"not-hex"}'}, {'agentsfs.xattrs':'{"":"00"}'}]
        for headers in invalid:
            with self.subTest(headers=headers),tempfile.TemporaryDirectory() as temporary:
                path=Path(temporary)/'bad.tar'
                with tarfile.open(path,'w',format=tarfile.PAX_FORMAT) as archive:
                    item=tarfile.TarInfo('mnt/owned/file');item.pax_headers=headers;item.size=1
                    archive.addfile(item,io.BytesIO(b'x'))
                with tarfile.open(path) as archive,self.assertRaises(ValueError):
                    self.init.archive_members(archive,dict(archive_restore_roots=['/mnt/owned'],existing_path_dependencies=[]))

    def test_restore_exact_pax_ns_without_float_rounding_and_remove_unwanted_xattrs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);path=root/'metadata.tar';destination=root/'restored';destination.mkdir()
            payload=destination/'file';payload.write_bytes(b'old')
            if hasattr(os,'setxattr'):
                try:os.setxattr(payload,'user.agentsfs-stale',b'remove')
                except OSError as error:
                    if error.errno in (errno.ENOTSUP,errno.EOPNOTSUPP):self.skipTest('local filesystem xattrs unsupported')
                    raise
            with tarfile.open(path,'w',format=tarfile.PAX_FORMAT) as archive:
                item=tarfile.TarInfo('file');item.size=1;item.mode=0o640
                item.uid,item.gid=os.getuid(),os.getgid()
                item.pax_headers={'mtime':'1792768109.016301173','agentsfs.xattrs':'{}'}
                archive.addfile(item,io.BytesIO(b'x'))
            with tarfile.open(path) as archive:self.init.restore_dependencies(archive,archive.getmembers(),destination)
            self.assertEqual(payload.stat().st_mtime_ns,1792768109016301173)
            self.assertEqual(payload.read_bytes(),b'x')
            self.assertEqual(os.listxattr(payload),[])

    def test_destination_xattr_write_errors_remain_errors(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);path=root/'metadata.tar'
            with tarfile.open(path,'w',format=tarfile.PAX_FORMAT) as archive:
                item=tarfile.TarInfo('file');item.size=1;item.uid,item.gid=os.getuid(),os.getgid()
                item.pax_headers={'mtime':'1792768109.016301173','agentsfs.xattrs':'{"user.attr":"00ff"}'}
                archive.addfile(item,io.BytesIO(b'x'))
            with tarfile.open(path) as archive,mock.patch.object(os,'setxattr',side_effect=PermissionError('cannot set required attribute'),create=True):
                with self.assertRaises(PermissionError):self.init.restore_dependencies(archive,archive.getmembers(),root/'restored')


if __name__ == '__main__':
    unittest.main()
