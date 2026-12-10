#!/usr/bin/env python3
"""Explicit root-only initialization/mount of the new receipt-bound evaluation disk.

Copy this first-party script into the owned guest, then supply the host receipt's
exact serial/size. It never touches fstab, original vda/vdb/vdc, Docker or ZFS.
"""
import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tempfile

OWNER = 'agentsfs-eval-disk-guest-v1'
UNIT_DIR = Path('/etc/systemd/system')
ORIGINAL_DEVICES = ('/dev/vda', '/dev/vdb', '/dev/vdc')
# Every work disk's ext4 directory hash seed. With mke2fs's random seed, Orlov puts the directory a row makes under the
# filesystem root in a different block group each row, so its data sit at a different distance from the journal on
# the host disk and every guest flush costs differently.
HASH_SEED = '5b1d7a3e-9c42-4f6b-8e0d-2a7c6f13b958'


def protected_devices(devices):
    if tuple(devices) not in (ORIGINAL_DEVICES, ('/dev/vda', '/dev/vdc')):
        raise ValueError('unsupported original device layout')
    return tuple(devices)


def run(argv, **kwargs):
    return subprocess.run(argv, text=True, capture_output=True, **kwargs)


def checked(argv, **kwargs):
    result = run(argv, **kwargs)
    if result.returncode:
        raise ValueError('command failed: ' + argv[0] + ': ' + result.stderr.strip())
    return result.stdout


def require_root():
    if os.geteuid() != 0:
        raise ValueError('guest disk preparation/verification requires root')


def parse_blkid(result):
    if result.returncode == 2 and not result.stdout.strip() and not result.stderr.strip():
        return {}
    if result.returncode != 0:
        raise ValueError('blkid probe failed; not proof of an empty disk')
    values = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
    if not values.get('TYPE') or not values.get('UUID'):
        raise ValueError('blkid omitted filesystem type/UUID')
    return values


def flatten(nodes):
    for node in nodes:
        yield node
        yield from flatten(node.get('children', []))


def observe(serial, original_devices=ORIGINAL_DEVICES):
    original_devices = protected_devices(original_devices)
    by_id = Path('/dev/disk/by-id') / ('virtio-' + serial)
    device = by_id.resolve(strict=True)
    if not str(device).startswith('/dev/'):
        raise ValueError('serial link does not name a guest block device')
    devices = json.loads(checked(['lsblk', '--json', '--tree', '--bytes', '--output',
                                  'PATH,TYPE,SIZE,RO,MAJ:MIN,SERIAL,FSTYPE,MOUNTPOINTS']))['blockdevices']
    nodes = list(flatten(devices))
    matches = [node for node in nodes if node.get('serial') == serial]
    if len(matches) != 1 or matches[0]['path'] != str(device):
        raise ValueError('missing/duplicate serial or by-id identity mismatch')
    selected = matches[0]
    originals = []
    for name in original_devices:
        original = [node for node in nodes if node['path'] == name and node['type'] == 'disk']
        if len(original) != 1:
            raise ValueError('cannot bind every original root/data/seed device')
        originals.extend(node['maj:min'] for node in flatten(original))
    major_minor = selected['maj:min']
    info = device.stat()
    if not stat.S_ISBLK(info.st_mode) or major_minor != f'{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}':
        raise ValueError('guest block node identity mismatch')
    holders = list((Path('/sys/dev/block') / major_minor / 'holders').iterdir())
    mounted = [node['target'] for node in flatten_mounts(json.loads(checked(
        ['findmnt', '--json', '--output', 'TARGET,MAJ:MIN']))['filesystems']) if node.get('maj:min') == major_minor]
    swaps = []
    for line in Path('/proc/swaps').read_text().splitlines()[1:]:
        path = Path(line.split()[0])
        if path.stat().st_rdev == info.st_rdev:
            swaps.append(str(path))
    signatures = json.loads(checked(['wipefs', '--no-act', '--json', '--output', 'TYPE,OFFSET', str(device)]))['signatures']
    probe = parse_blkid(run(['blkid', '-p', '-o', 'export', str(device)]))
    return {'device': selected, 'originals': originals, 'holders': [str(path) for path in holders],
            'mounted': mounted, 'swap': swaps, 'signatures': signatures, 'blkid': probe}


def flatten_mounts(nodes):
    for node in nodes:
        yield node
        yield from flatten_mounts(node.get('children', []))


def check_device(observed, serial, size, state=None, *, original_devices=ORIGINAL_DEVICES):
    original_devices = protected_devices(original_devices)
    if state is not None and state.get('state') != 'formatted':
        raise ValueError('incomplete format receipt; inspect and adopt manually, never automatically reformat')
    device = observed['device']
    if (not observed['originals'] or device['maj:min'] in observed['originals']
            or device['path'] in original_devices
            or device['type'] != 'disk' or device.get('children') or device['ro']
            or device['size'] != size or device['serial'] != serial):
        raise ValueError('device is original, partitioned, read-only or wrong serial/size')
    if observed['holders'] or observed['swap']:
        raise ValueError('device has holders or swap')
    mounts = set(observed['mounted']) | {item for item in device.get('mountpoints', []) if item}
    if mounts and (state is None or mounts != {state.get('mountpoint')}):
        raise ValueError('device is mounted outside its owned mountpoint')
    if state is not None:
        if (observed['blkid'].get('TYPE') != 'ext4' or observed['blkid'].get('UUID') != state.get('uuid')
                or device.get('fstype') != 'ext4'
                or any(item.get('type') != 'ext4' for item in observed['signatures'])):
            raise ValueError('existing filesystem does not match the completed receipt')
        return 'formatted'
    if device.get('fstype') or observed['signatures'] or observed['blkid'] or mounts:
        raise ValueError('new whole device is not signature-free and empty')
    return 'empty'


def mount_unit(mountpoint, fs_uuid):
    if (mountpoint != '/mnt/experiment' and not re.fullmatch(r'/mnt/afs-eval-[A-Za-z0-9_-]+', mountpoint)
            or not re.fullmatch(r'[a-fA-F0-9-]+', fs_uuid)):
        raise ValueError('requires a fresh /mnt/afs-eval-* mount and filesystem UUID')
    return ('[Unit]\nDescription=Owned RegenFS evaluation disk\n\n[Mount]\n'
            f'What=/dev/disk/by-uuid/{fs_uuid}\nWhere={mountpoint}\nType=ext4\n'
            'Options=defaults,nodiscard\nTimeoutSec=30\n\n[Install]\nWantedBy=multi-user.target\n')


def mounted_at(mountpoint):
    result = run(['findmnt', '--json', '--mountpoint', mountpoint, '--output', 'TARGET,UUID,FSTYPE'])
    if result.returncode == 1 and not result.stdout.strip() and not result.stderr.strip():
        return None
    if result.returncode:
        raise ValueError('cannot inspect exact mountpoint')
    items = json.loads(result.stdout)['filesystems']
    if len(items) != 1:
        raise ValueError('ambiguous mountpoint')
    return items[0]


def unit_path(mountpoint):
    name = checked(['systemd-escape', '--path', '--suffix=mount', mountpoint]).strip()
    if not re.fullmatch(r'[A-Za-z0-9_.\\-]+\.mount', name):
        raise ValueError('unsafe escaped mount unit')
    return UNIT_DIR / name


def empty_mountpoint(path):
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or any(path.iterdir())):
            raise ValueError('unmounted mountpoint must be an empty owned 0700 directory')


def optional_lstat(path):
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def systemctl_array(value):
    """Decode v257 shell-quoted arrays in our ASCII path/unit-name domain.

    Only CLI framing is decoded: literal systemd backslash-x filenames stay literal.
    Canonical round-trip rejects malformed/non-v257 escapes and quote joining.
    """
    words = shlex.split(value, comments=False, posix=True)
    if any(not re.fullmatch(r'[A-Za-z0-9_./:@\\-]+', word) for word in words):
        raise ValueError('unsupported systemctl string-array value')
    canonical = ' '.join('"' + word.replace('\\', '\\\\') + '"' if '\\' in word else word for word in words)
    if canonical != value:
        raise ValueError('noncanonical systemctl string-array serialization')
    return words


def inspect_unit_namespace(unit, mountpoint, state, require_loaded=False):
    """Refuse existing effective/disk configuration outside our one exact unit.

    UnitPath is read from the running system manager, not a compiled-in list.
    The scan also catches new files that its cached metadata has not loaded.
    This is a checked snapshot under the project lease, not a lock on systemd
    against an uncoordinated privileged writer.
    """
    own = optional_lstat(unit)
    if own is not None:
        if (state is None or state.get('state') != 'formatted' or not stat.S_ISREG(own.st_mode)
                or own.st_uid != os.geteuid() or own.st_nlink != 1 or own.st_mode & 0o022
                or unit.resolve() != unit or unit.read_text() != mount_unit(mountpoint, state['uuid'])):
            raise ValueError('mount unit already exists or conflicts')
    raw_paths = checked(['systemctl', 'show', '--property=UnitPath', '--value']).strip()
    paths = systemctl_array(raw_paths)
    if (not paths or any(not value.startswith('/') or '\\' in value
                         for value in paths) or str(UNIT_DIR) not in paths):
        raise ValueError('cannot establish actual systemd unit load path')
    # Exact unit, dash-prefix hierarchy and mount-wide drop-ins all apply.
    stem, kind = unit.name.rsplit('.', 1)
    drop_names = {unit.name + '.d', kind + '.d'}
    drop_names.update(stem[:index+1] + '.' + kind + '.d' for index,c in enumerate(stem) if c == '-')
    for value in paths:
        root = Path(value)
        candidate = root / unit.name
        if optional_lstat(candidate) is not None and candidate != unit:
            raise ValueError('foreign fragment/mask/alias in actual systemd load path: ' + str(candidate))
        for name in drop_names:
            drop = root / name
            info = optional_lstat(drop)
            if info is None:
                continue
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError('unsafe applicable systemd drop-in directory: ' + str(drop))
            if any(entry.name.endswith('.conf') for entry in drop.iterdir()):
                raise ValueError('applicable foreign systemd drop-in: ' + str(drop))
    properties = ('Id', 'Names', 'LoadState', 'FragmentPath', 'SourcePath', 'DropInPaths',
                  'Transient', 'UnitFileState', 'NeedDaemonReload')
    text = checked(['systemctl', 'show', '--all', '--no-pager',
                    *['--property=' + key for key in properties], unit.name])
    metadata = {}
    for line in text.splitlines():
        key, sep, value = line.partition('=')
        if not sep or key in metadata:
            raise ValueError('ambiguous systemd unit metadata')
        metadata[key] = value
    if set(metadata) != set(properties):
        raise ValueError('incomplete effective systemd unit metadata')
    if (metadata['Id'] != unit.name or systemctl_array(metadata['Names']) != [unit.name]
            or metadata['SourcePath'] or metadata['DropInPaths'] or metadata['Transient'] != 'no'
            or metadata['NeedDaemonReload'] != 'no'):
        raise ValueError('foreign/stale effective unit, alias, transient or drop-in')
    if own is None:
        if (require_loaded or metadata['LoadState'] != 'not-found' or metadata['FragmentPath']
                or metadata['UnitFileState']):
            raise ValueError('foreign effective mount unit or missing owned canonical unit')
    elif (metadata['LoadState'] != 'loaded' or metadata['FragmentPath'] != str(unit)
          or metadata['UnitFileState'] not in ('enabled', 'disabled')):
        raise ValueError('owned canonical unit is not the sole effective systemd fragment')


def preflight_mount(mountpoint, state):
    mount_unit(mountpoint, 'aa')  # Validate the constrained new target before mkfs.
    path = Path(mountpoint)
    mounted = mounted_at(mountpoint)
    if path.is_symlink() or path.resolve() != path:
        raise ValueError('mountpoint may not traverse a symlink')
    if mounted:
        if (not state or state.get('state') != 'formatted' or mounted.get('uuid') != state.get('uuid')
                or mounted.get('fstype') != 'ext4'):
            raise ValueError('mountpoint is already used by a different filesystem')
    else:
        empty_mountpoint(path)
    unit = unit_path(mountpoint)
    inspect_unit_namespace(unit, mountpoint, state)


def save(path, state):
    fd, name = tempfile.mkstemp(prefix='.eval-state-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as out:
            json.dump(state, out, indent=2, sort_keys=True); out.write('\n')
            out.flush(); os.fsync(out.fileno())
        os.replace(name, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        Path(name).unlink(missing_ok=True)


def state_path(state_dir, serial, create=False):
    if not re.fullmatch(r'afseval-[0-9a-f]{12}', serial):
        raise ValueError('invalid exact host receipt serial')
    root = Path(state_dir)
    if not root.is_absolute() or root.resolve() != root:
        raise ValueError('state directory must be canonical and absolute')
    if create:
        root.mkdir(mode=0o700, exist_ok=True)
    info = root.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('unsafe guest state directory')
    return root / (serial + '.json')


def read_state(path, serial, size, mountpoint):
    if not path.exists() and not path.is_symlink():
        return None
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
        raise ValueError('unsafe guest disk receipt')
    state = json.loads(path.read_text())
    if (state.get('owner') != OWNER or state.get('serial') != serial or state.get('bytes') != size
            or state.get('mountpoint') != mountpoint):
        raise ValueError('guest disk receipt identity mismatch')
    return state


@contextmanager
def pinned_device(observed):
    device = observed['device']
    # Do not retain a kernel O_EXCL claim: ordinary mke2fs performs its own
    # exclusive busy probe by reopening the proc FD path. The serial advisory
    # lease serializes cooperating helpers; this FD pins device identity only.
    fd = os.open(device['path'], os.O_RDWR | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISBLK(info.st_mode) or device['maj:min'] != f'{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}':
            raise ValueError('device identity changed before format')
        length = int(checked(['blockdev', '--getsize64', '/proc/self/fd/' + str(fd)], pass_fds=(fd,)).strip())
        if length != device['size']:
            raise ValueError('device size changed before format')
        yield fd
    finally:
        os.close(fd)


def mount_owned(mountpoint, state):
    preflight_mount(mountpoint, state)
    target = Path(mountpoint)
    if not mounted_at(mountpoint):
        target.mkdir(mode=0o700, exist_ok=True)
    unit = unit_path(mountpoint)
    if not unit.exists():
        with unit.open('x') as out:
            out.write(mount_unit(mountpoint, state['uuid'])); out.flush(); os.fsync(out.fileno())
        unit_directory = os.open(unit.parent, os.O_RDONLY)
        try:
            os.fsync(unit_directory)
        finally:
            os.close(unit_directory)
    checked(['systemctl', 'daemon-reload'])
    inspect_unit_namespace(unit, mountpoint, state, require_loaded=True)
    checked(['systemctl', 'enable', '--now', unit.name])
    inspect_unit_namespace(unit, mountpoint, state, require_loaded=True)
    mounted = mounted_at(mountpoint)
    if not mounted or mounted.get('uuid') != state['uuid'] or mounted.get('fstype') != 'ext4':
        raise ValueError('expected UUID ext4 mount is not active; do not use underlying root directory')
    info = os.statvfs(mountpoint)
    return {'serial': state['serial'], 'uuid': state['uuid'], 'mountpoint': mountpoint,
            'available_bytes': info.f_bavail * info.f_frsize, 'hash_seed': state['hash_seed']}


def prepare(serial, size, mountpoint, state_dir, *, original_devices=ORIGINAL_DEVICES):
    """Format the new disk under HASH_SEED, so every row's data lie in the same region of the disk."""
    original_devices = protected_devices(original_devices)
    require_root()
    if type(size) is not int or size <= 0:
        raise ValueError('size must be positive exact bytes')
    path = state_path(state_dir, serial, create=True)
    lock_fd = os.open(path.parent / (serial + '.lock'), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(lock_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ValueError('unsafe guest disk lock')
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = read_state(path, serial, size, mountpoint)
        observed = observe(serial, original_devices)
        kind = check_device(observed, serial, size, state, original_devices=original_devices)
        preflight_mount(mountpoint, state)
        if kind != 'empty' and (state or {}).get('hash_seed') != HASH_SEED:
            raise ValueError('existing filesystem was made with another directory hash seed')
        if kind == 'empty':
            with pinned_device(observed) as fd:
                # Keep the verified device pinned while ordinary tools reopen
                # its proc FD path. This is not a retained kernel busy claim.
                current = observe(serial, original_devices)
                if current['device']['maj:min'] != observed['device']['maj:min']:
                    raise ValueError('device changed at destructive boundary')
                check_device(current, serial, size, original_devices=original_devices)
                state = {'owner': OWNER, 'serial': serial, 'bytes': size, 'mountpoint': mountpoint,
                         'state': 'formatting', 'initial_major_minor': current['device']['maj:min'], 'hash_seed': HASH_SEED}
                save(path, state)
                final = observe(serial, original_devices)
                if final['device']['maj:min'] != current['device']['maj:min']:
                    raise ValueError('device changed after format barrier')
                check_device(final, serial, size, original_devices=original_devices)
                # Zero inode tables and journal now: lazy init would zero them
                # in the background during the row, and every guest fsync in
                # its first minute would wait on that host writeback (R5).
                checked(['mkfs.ext4', '-E', 'nodiscard,lazy_itable_init=0,lazy_journal_init=0,hash_seed=' + HASH_SEED,
                         '-m', '1', '/proc/self/fd/' + str(fd)], pass_fds=(fd,))
                os.fsync(fd)
                header = checked(['dumpe2fs', '-h', '/proc/self/fd/' + str(fd)], pass_fds=(fd,))
                if re.findall(r'^Directory Hash Seed:\s+(\S+)\s*$', header, re.M) != [HASH_SEED]:
                    raise ValueError('new filesystem directory hash seed differs from the fixed one; retain incomplete receipt')
                probe = parse_blkid(run(['blkid', '-p', '-o', 'export', '/proc/self/fd/' + str(fd)], pass_fds=(fd,)))
                if probe.get('TYPE') != 'ext4' or not probe.get('UUID'):
                    raise ValueError('new filesystem identity unavailable; retain incomplete receipt')
                state.update(state='formatted', uuid=probe['UUID'])
                save(path, state)
        return mount_owned(mountpoint, state)
    finally:
        os.close(lock_fd)


def verify(serial, size, mountpoint, state_dir, *, original_devices=ORIGINAL_DEVICES):
    original_devices = protected_devices(original_devices)
    require_root()
    path = state_path(state_dir, serial)
    state = read_state(path, serial, size, mountpoint)
    if state is None:
        raise ValueError('no completed guest disk receipt')
    check_device(observe(serial, original_devices), serial, size, state, original_devices=original_devices)
    mounted = mounted_at(mountpoint)
    if not mounted or mounted.get('uuid') != state['uuid'] or mounted.get('fstype') != 'ext4':
        raise ValueError('expected mounted UUID absent; stop before creating a manager')
    inspect_unit_namespace(unit_path(mountpoint), mountpoint, state, require_loaded=True)
    return {'serial': serial, 'uuid': state['uuid'], 'mountpoint': mountpoint, 'verified': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'verify'))
    parser.add_argument('--serial', required=True)
    parser.add_argument('--bytes', type=int, required=True, dest='size')
    parser.add_argument('--mountpoint', required=True)
    parser.add_argument('--state-dir', default='/var/lib/agentsfs-eval-disks')
    args = parser.parse_args()
    try:
        result = globals()[args.action](args.serial, args.size, args.mountpoint, args.state_dir)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print('eval-disk-guest: ' + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
