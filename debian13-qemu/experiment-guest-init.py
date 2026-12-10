#!/usr/bin/env python3
"""Initialize the disposable trial's receipt-bound raw disk after guest boot.

The fixed base supplies dependencies at their original paths on root; its
fresh root has no legacy data mount or ZFS import state (prepare-fresh-base
checks that). Trial initialization never imports a pool.
"""
import argparse
import errno
import fcntl
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import shutil
import subprocess
import sys

_spec = importlib.util.spec_from_file_location('eval_disk_guest', Path(__file__).with_name('eval-disk-guest.py'))
disk = importlib.util.module_from_spec(_spec)
# Importing the sibling helper must not create a __pycache__ entry next to it.
_previous_bytecode_policy = sys.dont_write_bytecode
try:
    sys.dont_write_bytecode = True
    _spec.loader.exec_module(disk)
finally:
    sys.dont_write_bytecode = _previous_bytecode_policy
OWNER = 'agentsfs-experiment-guest-v1'
# CRAB's pool stores bytes on the same basis as the ext4 experiment disk every other method
# uses: no compression or deduplication (OpenZFS would otherwise compress by default and
# halve CRAB's filesystem bytes), and ext4's default relatime. CRAB's datasets inherit these.
# ashift 12 allocates in 4 KiB units like the ext4 disk's blocks; a file vdev would
# otherwise default to 512 B sectors and round small files and deltas finer than ext4.
CRAB_POOL_PROPERTIES = (('compression', 'off'), ('dedup', 'off'), ('atime', 'on'), ('relatime', 'on'))
CRAB_POOL_ASHIFT = '12'
MOUNTPOINT = '/mnt/experiment'
PROTECTED = ('/dev/vda', '/dev/vdc')


def check_layout(nodes, root_identity, serial, size):
    disks = [node for node in disk.flatten(nodes) if node.get('type') == 'disk']
    if {node['path'] for node in disks} != {'/dev/vda', '/dev/vdb', '/dev/vdc'} or len(disks) != 3:
        raise ValueError('trial requires only root vda, serial-bound work vdb and read-only seed vdc')
    selected = {node['path']: node for node in disks}
    root_ids = {node['maj:min'] for node in disk.flatten([selected['/dev/vda']])}
    work = selected['/dev/vdb']
    if (root_identity not in root_ids or selected['/dev/vda'].get('ro') or
            not selected['/dev/vdc'].get('ro') or work.get('serial') != serial or
            work.get('size') != size or work.get('ro')):
        raise ValueError('root ancestry, work serial/size or read-only seed differs from trial layout')


def legacy_mount(target):
    return target == '/mnt/fs' or target.startswith('/mnt/fs/') or target.startswith('/mnt/afs-eval-')


def check_legacy_configuration(fstab, cache_present, pools, allowed_pool=None):
    for line in fstab.splitlines():
        fields = line.split('#', 1)[0].split()
        if len(fields) >= 2 and (legacy_mount(fields[1]) or fields[1] == MOUNTPOINT):
            raise ValueError('base still has a legacy/trial data mount in fstab')
    if cache_present:
        raise ValueError('base still has a cached ZFS pool import; retire it before freezing')
    if set(pools) - ({allowed_pool} if allowed_pool else set()):
        raise ValueError('unexpected imported ZFS pool in disposable guest')


def imported_pools():
    result = disk.run(['zpool', 'list', '-H', '-o', 'name'])
    if result.returncode == 0:
        return result.stdout.split()
    if result.returncode == 1 and (result.stdout + result.stderr).strip() == 'no pools available':
        return []
    raise ValueError('cannot establish imported ZFS pools: ' + result.stderr.strip())


def preflight(serial, size, mountpoint, allowed_pool=None):
    disk.require_root()
    if mountpoint != MOUNTPOINT or not re.fullmatch(r'afseval-[0-9a-f]{12}', serial) or type(size) is not int or size <= 0:
        raise ValueError('requires exact owned serial, positive disk bytes and /mnt/experiment')
    nodes = json.loads(disk.checked(['lsblk', '--json', '--tree', '--bytes', '--output',
                                   'PATH,TYPE,SIZE,RO,MAJ:MIN,SERIAL']))['blockdevices']
    roots = json.loads(disk.checked(['findmnt', '--json', '--mountpoint', '/', '--output', 'MAJ:MIN']))['filesystems']
    if len(roots) != 1:
        raise ValueError('cannot establish current root block identity')
    check_layout(nodes, roots[0]['maj:min'], serial, size)
    cache = Path('/etc/zfs/zpool.cache')
    check_legacy_configuration(Path('/etc/fstab').read_text(), cache.exists() and cache.stat().st_size > 0,
                               imported_pools(), allowed_pool)
    mounts = json.loads(disk.checked(['findmnt', '--json', '--output', 'TARGET']))['filesystems']
    if any(legacy_mount(node['target']) for node in disk.flatten_mounts(mounts)):
        raise ValueError('legacy data filesystem is mounted in disposable guest')
    for path in Path('/etc/systemd/system').glob('*.mount'):
        if path.is_file() and any(line.startswith('Where=') and legacy_mount(line[6:].strip())
                                  for line in path.read_text().splitlines()):
            raise ValueError('base still has a legacy data mount unit: ' + path.name)


def pool_identity(pool, image):
    guid = disk.checked(['zpool', 'get', '-H', '-o', 'value', 'guid', pool]).strip()
    if not re.fullmatch(r'[0-9]+', guid):
        raise ValueError('CRAB pool GUID unavailable')
    status = disk.checked(['zpool', 'status', '-LP', pool])
    leaves = [line.split() for line in status.splitlines() if line.split() and line.split()[0].startswith('/')]
    if len(leaves) != 1 or leaves[0][:2] != [str(image), 'ONLINE']:
        raise ValueError('CRAB pool does not use the exact owned online file vdev')
    cache = disk.checked(['zpool', 'get', '-H', '-o', 'value', 'cachefile', pool]).strip()
    if cache != 'none':
        raise ValueError('trial CRAB pool must not persist an import cache')
    ashift = disk.checked(['zpool', 'get', '-H', '-o', 'value', 'ashift', pool]).strip()
    if ashift != CRAB_POOL_ASHIFT:
        raise ValueError('trial CRAB pool must allocate in 4 KiB units like ext4 (ashift %s)' % ashift)
    names = [name for name, _ in CRAB_POOL_PROPERTIES]
    values = disk.checked(['zfs', 'get', '-H', '-o', 'value', ','.join(names), pool]).split()
    if values != [value for _, value in CRAB_POOL_PROPERTIES]:
        raise ValueError('trial CRAB pool properties differ from the uncompressed ext4 basis: %s'
                         % dict(zip(names, values)))
    return guid


def prepare_crab_pool(serial, mountpoint, pool, size, *, prepare):
    if pool not in ('afsexperiment', 'afsexp-' + serial.removeprefix('afseval-')) or type(size) is not int or size <= 0 or size % 4096:
        raise ValueError('CRAB requires afsexperiment or the serial-bound afsexp pool and positive 4096-aligned bytes')
    directory = Path(mountpoint) / 'crab'
    image, marker = directory / 'pool.raw', directory / 'pool.json'
    expected = dict(owner=OWNER, serial=serial, pool=pool, bytes=size, path=str(image))
    if marker.exists():
        info = marker.lstat()
        if not stat.S_ISREG(info.st_mode) or marker.is_symlink() or info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError('unsafe trial CRAB pool receipt')
        receipt = json.loads(marker.read_text())
        if any(receipt.get(key) != value for key, value in expected.items()) or receipt.get('state') != 'ready':
            raise ValueError('incomplete or mismatched CRAB pool receipt; never automatically recreate')
        info = image.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != size or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError('trial CRAB file vdev identity differs')
        if pool_identity(pool, image) != receipt.get('guid'):
            raise ValueError('trial CRAB pool GUID differs')
        return receipt
    if not prepare:
        raise ValueError('trial CRAB pool is not initialized')
    if pool in imported_pools() or directory.exists() or directory.is_symlink():
        raise ValueError('CRAB pool/directory collision; never adopt or overwrite old state')
    directory.mkdir(mode=0o700)
    receipt = dict(expected, state='creating')
    disk.save(marker, receipt)
    fd = os.open(image, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    disk.checked(['fallocate', '-l', str(size), str(image)])
    properties = [arg for name, value in CRAB_POOL_PROPERTIES for arg in ('-O', name + '=' + value)]
    disk.checked(['zpool', 'create', '-o', 'cachefile=none', '-o', 'ashift=' + CRAB_POOL_ASHIFT,
                  '-O', 'mountpoint=none', *properties, '-m', 'none',
                  pool, str(image)])
    receipt.update(state='ready', guid=pool_identity(pool, image))
    disk.save(marker, receipt)
    return receipt


def initialize(action, serial, size, mountpoint=MOUNTPOINT, state_dir='/var/lib/agentsfs-eval-disks',
               *, crab_pool=None, crab_pool_bytes=None):
    if action not in ('prepare', 'verify'):
        raise ValueError('unknown initialization action')
    if (crab_pool is None) != (crab_pool_bytes is None):
        raise ValueError('CRAB pool name and bytes must be supplied together')
    preflight(serial, size, mountpoint, crab_pool)
    result = getattr(disk, action)(serial, size, mountpoint, state_dir, original_devices=PROTECTED)
    pool = prepare_crab_pool(serial, mountpoint, crab_pool, crab_pool_bytes, prepare=action == 'prepare') if crab_pool else None
    if action == 'prepare':
        # The command starts next: flush what boot and initialization wrote, so
        # the host writes it back now rather than inside the row's first fsyncs (R5).
        os.sync()
    return dict(owner=OWNER, disk=result, crab_pool=pool,
                qualification='trial disk initialization only; no runtime, task, scorer or native qualification')


def seal(serial, size, state_dir='/var/lib/agentsfs-eval-disks'):
    """Retire only this preparation disk's root mount configuration, not data."""
    preflight(serial, size, MOUNTPOINT)
    marker = disk.state_path(state_dir, serial)
    lock = marker.with_suffix('.lock')
    fd = os.open(lock, os.O_RDWR | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ValueError('unsafe guest disk lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = disk.read_state(marker, serial, size, MOUNTPOINT)
        disk.verify(serial, size, MOUNTPOINT, state_dir, original_devices=PROTECTED)
        unit = disk.unit_path(MOUNTPOINT)
        link = unit.parent / 'multi-user.target.wants' / unit.name
        def check_link():
            current = link.lstat()
            if (not stat.S_ISLNK(current.st_mode) or current.st_uid != os.geteuid() or current.st_nlink != 1
                    or link.parent.resolve() != link.parent or link.resolve(strict=True) != unit):
                raise ValueError('owned mount enable link differs')
        check_link()
        # Stop first: a busy ordinary unmount must not remove enable links or
        # configuration. Never force/lazy-unmount or export a pool here.
        disk.checked(['systemctl', 'stop', unit.name])
        if disk.mounted_at(MOUNTPOINT) is not None:
            raise ValueError('owned preparation mount remains active')
        disk.empty_mountpoint(Path(MOUNTPOINT))
        check_link()
        disk.inspect_unit_namespace(unit, MOUNTPOINT, state, require_loaded=True)
        disk.checked(['systemctl', 'disable', '--now', unit.name])
        if link.exists() or link.is_symlink():
            raise ValueError('owned mount enable link remains')
        disk.inspect_unit_namespace(unit, MOUNTPOINT, state, require_loaded=True)
        if disk.read_state(marker, serial, size, MOUNTPOINT) != state:
            raise ValueError('owned disk receipt changed while sealing')
        current = lock.lstat()
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError('owned serial lock changed while sealing')
        unit.unlink()
        disk.checked(['systemctl', 'daemon-reload'])
        disk.inspect_unit_namespace(unit, MOUNTPOINT, state)
        marker.unlink()
        lock.unlink()
        if (disk.mounted_at(MOUNTPOINT) is not None or
                any(path.exists() or path.is_symlink() for path in (unit, link, marker, lock))):
            raise ValueError('owned preparation mount configuration remains')
        return dict(owner=OWNER, state='sealed', serial=serial, bytes=size, uuid=state['uuid'],
                    mountpoint=MOUNTPOINT, removed=[str(path) for path in (unit, link, marker, lock)],
                    qualification='owned root mount configuration retired only; work disk and task data preserved')
    finally:
        os.close(fd)



def asset_metadata(member):
    """Decode optional exact asset metadata; legacy tar headers stay unchanged."""
    mtime = member.pax_headers.get('mtime')
    nanoseconds = None
    if mtime is not None:
        if not re.fullmatch(r'-?[0-9]+(?:\.[0-9]{1,9})?', mtime):
            raise ValueError('asset PAX mtime must have exact nanosecond precision')
        whole, _, fraction = mtime.lstrip('-').partition('.')
        nanoseconds = (int(whole) * 1_000_000_000 + int(fraction.ljust(9, '0') or '0')) * (-1 if mtime.startswith('-') else 1)
    attributes = member.pax_headers.get('agentsfs.xattrs')
    if attributes is not None:
        attributes = json.loads(attributes)
        if (not isinstance(attributes, dict) or any(not isinstance(name, str) or not name or '\0' in name or
                not isinstance(value, str) or re.fullmatch(r'(?:[0-9a-f]{2})*', value) is None
                for name, value in attributes.items())):
            raise ValueError('asset xattrs must contain exact binary hex values')
        attributes = {name:bytes.fromhex(value) for name, value in attributes.items()}
    return nanoseconds, attributes


def archive_members(archive, manifest):
    roots = [PurePosixPath(value) for value in manifest['archive_restore_roots']]
    external = [PurePosixPath(value) for value in manifest['existing_path_dependencies']]
    if not roots or any(not value.is_absolute() or '..' in value.parts or value == PurePosixPath('/') for value in roots + external):
        raise ValueError('invalid declared dependency restore paths')
    def allowed(path, choices):
        return any(path == root or path.is_relative_to(root) for root in choices)
    members = archive.getmembers()
    seen, links = {}, set()
    for item in members:
        relative = PurePosixPath(item.name)
        path = PurePosixPath('/') / relative
        if relative.is_absolute() or '..' in relative.parts or not allowed(path, roots) or str(relative) in seen:
            raise ValueError('archive path is outside the exact retained dependency roots')
        if not (item.isfile() or item.isdir() or item.issym() or item.islnk()):
            raise ValueError('archive contains a non-file dependency')
        asset_metadata(item)  # Reject malformed metadata before any disk initialization/extraction.
        if item.issym() or item.islnk():
            target = PurePosixPath(item.linkname)
            if item.islnk(): target = PurePosixPath('/') / target
            elif not target.is_absolute(): target = path.parent / target
            target = PurePosixPath(os.path.normpath(str(target)))
            if not allowed(target, roots + external):
                raise ValueError('archive link escapes declared retained dependencies')
            links.add(path)
        seen[str(relative)] = item
    for item in members:
        path = PurePosixPath('/') / item.name
        if any(parent in links for parent in path.parents):
            raise ValueError('archive writes beneath a dependency link')
        if item.islnk() and (str(PurePosixPath(item.linkname)) not in seen or not seen[str(PurePosixPath(item.linkname))].isfile()):
            raise ValueError('archive hardlink lacks a declared regular target')
    return members


def restore_dependencies(archive, members, destination='/'):
    metadata = [(member, asset_metadata(member)) for member in members]
    archive.extractall(destination, members=[member for member, _ in metadata], numeric_owner=True,
                       filter=lambda info, target: info.replace(uname=None, gname=None))
    for member, (nanoseconds, attributes) in metadata:
        path = Path(destination) / member.name
        if attributes is not None:
            if not hasattr(os, 'listxattr'):
                raise OSError(errno.ENOTSUP, 'destination xattr observation unavailable', str(path))
            for name in set(os.listxattr(path, follow_symlinks=False)) - attributes.keys():
                os.removexattr(path, name, follow_symlinks=False)
            for name, value in attributes.items():
                os.setxattr(path, name, value, follow_symlinks=False)
            actual = {name:os.getxattr(path, name, follow_symlinks=False)
                      for name in os.listxattr(path, follow_symlinks=False)}
            if actual != attributes:
                raise ValueError('restored asset xattrs differ from captured values')
        if nanoseconds is not None:
            os.utime(path, ns=(path.lstat().st_atime_ns, nanoseconds), follow_symlinks=False)
            if path.lstat().st_mtime_ns != nanoseconds:
                raise ValueError('restored asset mtime_ns differs from captured value')


def install_helpers():
    installed = Path('/usr/local/lib/agentsfs-experiment')
    installed.mkdir(mode=0o755, exist_ok=True)
    for name in ('experiment-guest-init.py', 'eval-disk-guest.py'):
        source, target = Path(__file__).with_name(name), installed / name
        if source.resolve() != target.resolve():
            shutil.copy2(source, target)
    return installed


def prepare_fresh_base():
    """Install fixed init helpers into a newly provisioned, mount-free root."""
    disk.require_root()
    cache = Path('/etc/zfs/zpool.cache')
    check_legacy_configuration(Path('/etc/fstab').read_text(),
                               cache.exists() and cache.stat().st_size > 0, imported_pools())
    mounts = json.loads(disk.checked(['findmnt', '--json', '--output', 'TARGET']))['filesystems']
    if any(legacy_mount(node['target']) or node['target'] == MOUNTPOINT for node in disk.flatten_mounts(mounts)):
        raise ValueError('fresh base has a legacy/trial data mount')
    disk.checked(['systemctl', 'disable', 'zfs-import-cache.service', 'zfs-import-scan.service', 'zfs-mount.service'])
    installed = install_helpers()
    receipt = dict(owner=OWNER, state='fresh_base_dependencies_prepared',
                   qualification='dependency setup only; no task, scorer or native qualification')
    disk.save(installed / 'base-preparation.json', receipt)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare-fresh-base', 'prepare', 'verify', 'seal'))
    parser.add_argument('--serial')
    parser.add_argument('--bytes', type=int, dest='size')
    parser.add_argument('--mountpoint', default=MOUNTPOINT, choices=(MOUNTPOINT,))
    parser.add_argument('--state-dir', default='/var/lib/agentsfs-eval-disks')
    parser.add_argument('--crab-pool')
    parser.add_argument('--crab-pool-bytes', type=int)
    args = parser.parse_args()
    try:
        if args.action == 'prepare-fresh-base':
            print(json.dumps(prepare_fresh_base(), sort_keys=True))
            return 0
        if args.serial is None or args.size is None:
            parser.error('prepare/verify/seal requires --serial and --bytes')
        if args.action == 'seal':
            if any(value is not None for value in (args.crab_pool, args.crab_pool_bytes)):
                parser.error('seal only accepts the exact serial/bytes and owned mount/state paths')
            result = seal(args.serial, args.size, args.state_dir)
        else:
            result = initialize(args.action, args.serial, args.size, args.mountpoint, args.state_dir,
                                crab_pool=args.crab_pool, crab_pool_bytes=args.crab_pool_bytes)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print('experiment-guest-init: ' + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
