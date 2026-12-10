#!/usr/bin/env python3
"""Explicit new owned raw disk creation, or read-only validation for start.sh.

Storage location, persistence policy and project lifecycle coordination are
operator decisions. This helper never grows an image or inspects another VM.

A host may instead keep one fixed work-disk file in a slot directory: each row
borrows it, reset whole to allocated-but-unwritten, at the same physical blocks,
and a cleaned row returns it. A new file is a new layout, so a row whose disk was
kept leaves the slot empty and the next row makes the next generation.
"""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

OWNER = 'agentsfs-eval-disk-v1'
RECEIPT = 'eval-disk.json'
SLOT_OWNER = 'agentsfs-eval-disk-slot-v1'
SLOT_DISK, SLOT_RECEIPT = 'disk.raw', 'slot.json'


def run(argv):
    return subprocess.run(argv, check=True, text=True, capture_output=True)


def size_bytes(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]+[KMGT]', value):
        raise ValueError('size requires a positive integer and binary K/M/G/T unit')
    result = int(value[:-1]) * 1024 ** ('KMGT'.index(value[-1]) + 1)
    if not 0 < result < 2**63:
        raise ValueError('disk size outside positive signed 64-bit range')
    return result


def directory(value, private=False):
    path = Path(value)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError('directory must be an existing canonical absolute path')
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise ValueError('directory must be caller owned')
    if info.st_mode & (0o077 if private else 0o022):
        raise ValueError('directory permissions are not private/safe')
    return path


def identity(info):
    return {'device': info.st_dev, 'inode': info.st_ino, 'uid': info.st_uid}


def regular(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError('refusing nonregular file before open')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                or identity(before) != identity(info)):
            raise ValueError('requires separate caller-owned regular file with one link')
        if info.st_mode & 0o077:
            raise ValueError('disk/receipt must have private permissions')
        return info
    finally:
        os.close(fd)


def filesystem(path):
    # Stacked mounts (an automounted share: autofs, then nfs4) list the active one last.
    return run(['findmnt', '--noheadings', '--output', 'FSTYPE', '--target', str(path)]).stdout.split()[-1]


def allowed_filesystems():
    """Local ext4 for measured rows. A test campaign, whose timings are not
    measurements, may add a shared one: AGENTSFS_TEST_ROW_DISK_FILESYSTEMS=nfs4."""
    return {'ext4', *filter(None, os.environ.get('AGENTSFS_TEST_ROW_DISK_FILESYSTEMS', '').split(','))}


def free_bytes(path):
    info = os.statvfs(path)
    return info.f_bavail * info.f_frsize


def capacity(available, size, commitments, reserve, margin):
    for value in (available, size, commitments, reserve, margin):
        if type(value) is not int or value < 0:
            raise ValueError('capacity inputs must be explicit nonnegative integer bytes')
    if available < size + commitments + reserve + margin:
        raise ValueError('host capacity does not cover disk, commitments, reserve and margin')


@contextmanager
def lease(vm):
    fd = os.open(vm / 'eval-disk.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ValueError('unsafe owned disk lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


@contextmanager
def admission():
    """One disk creation at a time on this host, so concurrent rows cannot both
    pass the capacity check before either allocates."""
    with open(Path(tempfile.gettempdir()) / ('agentsfs-eval-disk-%d.lock' % os.getuid()), 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def save(path, receipt, exclusive=False):
    data = json.dumps(receipt, sort_keys=True, indent=2) + '\n'
    if exclusive:
        with open(path, 'x', opener=lambda p, flags: os.open(p, flags, 0o600)) as out:
            out.write(data); out.flush(); os.fsync(out.fileno())
    else:
        fd, name = tempfile.mkstemp(prefix='.eval-receipt-', dir=path.parent)
        try:
            with os.fdopen(fd, 'w') as out:
                out.write(data); out.flush(); os.fsync(out.fileno())
            os.replace(name, path)
        finally:
            Path(name).unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create(vm_dir, storage_root, size, commitments, reserve, margin, retention_confirmed):
    if not retention_confirmed:
        raise ValueError('explicit storage retention confirmation required')
    vm = directory(vm_dir)
    storage = directory(storage_root, private=True)
    length = size_bytes(size)
    with lease(vm), admission():
        if (vm / RECEIPT).exists() or (vm / RECEIPT).is_symlink():
            raise ValueError('owned receipt already exists; inspect partial/previous state, never overwrite')
        kind = filesystem(storage)
        if kind not in allowed_filesystems():
            raise ValueError('new backing storage requires verified local ext4, not ' + kind)
        capacity(free_bytes(storage), length, commitments, reserve, margin)
        token = uuid.uuid4().hex
        operation = storage / ('afs-eval-' + token)
        operation.mkdir(mode=0o700)
        image = operation / 'disk.raw'
        receipt = {'owner': OWNER, 'state': 'creating', 'vm_dir': str(vm),
                   'vm_identity': identity(vm.stat()), 'storage_root': str(storage),
                   'storage_identity': identity(storage.stat()), 'operation_identity': identity(operation.stat()),
                   'path': str(image), 'filesystem': kind, 'format': 'raw', 'preallocation': 'falloc', 'bytes': length,
                   'serial': 'afseval-' + token[:12], 'retention_confirmed': True,
                   'capacity_policy': {'known_commitment_bytes': commitments,
                                       'reserve_bytes': reserve, 'margin_bytes': margin}}
        save(vm / RECEIPT, receipt, exclusive=True)
        # The directory was just exclusively created (0700), so disk.raw cannot be
        # a preexisting user image. On failure retain both directory and receipt.
        # No umask change: it is process-wide and rows may be created in threads.
        run(['qemu-img', 'create', '-f', 'raw', '-o', 'preallocation=falloc', str(image), str(length)])
        image.chmod(0o600)
        info = regular(image)
        if info.st_size != length or info.st_blocks * 512 < length:
            raise ValueError('new raw disk is not fully allocated at requested size')
        with image.open('rb') as source:
            os.fsync(source.fileno())
        capacity(free_bytes(storage), 0, commitments, reserve, margin)
        receipt.update(state='ready', image_identity=identity(info), allocated_bytes=info.st_blocks * 512)
        save(vm / RECEIPT, receipt)
        return receipt


def fsync_directory(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def layout(image):
    """The file's physical extents (filefrag -v), physically contiguous ones merged: guest writes split an extent
    and a reset need not join it again, so the digest names the blocks, not the extent tree. unwritten counts the
    extents filefrag flags unwritten; a reset file has them all."""
    tool = shutil.which('filefrag') or '/usr/sbin/filefrag'
    rows, unwritten = [], 0
    for line in run([tool, '-v', str(image)]).stdout.splitlines():
        found = re.match(r'\s*\d+:\s+(\d+)\.\.\s*\d+:\s+(\d+)\.\.\s*\d+:\s+(\d+):', line)
        if found:
            rows.append(tuple(int(value) for value in found.groups()))
            unwritten += 'unwritten' in line.rsplit(':', 1)[1]
    merged = []
    for logical, physical, length in rows:
        if merged and merged[-1][0] + merged[-1][2] == logical and merged[-1][1] + merged[-1][2] == physical:
            merged[-1][2] += length
        else:
            merged.append([logical, physical, length])
    if not merged:
        raise ValueError('filefrag reported no extents for the work disk')
    return {'extents': len(rows), 'unwritten': unwritten, 'runs': len(merged),
            'digest': hashlib.sha256(json.dumps(merged).encode()).hexdigest()}


def read_slot(slot):
    path = slot / SLOT_RECEIPT
    if not (path.exists() or path.is_symlink()):
        return None
    regular(path)
    record = json.loads(path.read_text())
    if not isinstance(record, dict) or record.get('owner') != SLOT_OWNER or record.get('slot_root') != str(slot):
        raise ValueError('work-disk slot receipt is not this slot\'s; inspect, never adopt')
    return record


def slot_acquire(vm_dir, storage_root, slot_root, size, commitments, reserve, margin, retention_confirmed):
    """A row's raw disk from the host's fixed work-disk file instead of a new one: every row of a generation gets
    the same file at the same physical blocks, reset whole with FALLOC_FL_ZERO_RANGE to the allocated-but-unwritten
    state a new falloc file starts in. The file moves into the row's own afs-eval directory, so
    start.sh validates and the row uses it exactly as a created disk; slot_release moves it back."""
    if not retention_confirmed:
        raise ValueError('explicit storage retention confirmation required')
    vm = directory(vm_dir)
    storage = directory(storage_root, private=True)
    slot = directory(slot_root, private=True)
    length = size_bytes(size)
    with lease(vm), admission():
        if (vm / RECEIPT).exists() or (vm / RECEIPT).is_symlink():
            raise ValueError('owned receipt already exists; inspect partial/previous state, never overwrite')
        kind = filesystem(storage)
        if kind not in allowed_filesystems():
            raise ValueError('new backing storage requires verified local ext4, not ' + kind)
        if slot.stat().st_dev != storage.stat().st_dev:
            raise ValueError('the work-disk slot and the row storage must be one filesystem: the disk moves by rename')
        held, record = slot / SLOT_DISK, read_slot(slot)
        if held.exists() or held.is_symlink():
            info = regular(held)
            if (not record or record.get('state') != 'free' or record.get('image_identity') != identity(info)
                    or record.get('bytes') != length or info.st_size != length or info.st_blocks * 512 < length):
                raise ValueError('work-disk slot file and its receipt disagree; inspect, never adopt')
            capacity(free_bytes(storage), 0, commitments, reserve, margin)
        else:
            if record and record.get('state') != 'lent':
                raise ValueError('work-disk slot receipt has no file it could have lent; inspect')
            # First use, or the last borrower's row kept its disk (retained): a new file is a new layout generation.
            capacity(free_bytes(storage), length, commitments, reserve, margin)
            previous, generation = [], 1
            if record:
                previous = record.get('previous', []) + [{key: record.get(key) for key in
                                                          ('generation', 'image_identity', 'layout', 'holder')}]
                generation = record['generation'] + 1
            record = {'owner': SLOT_OWNER, 'slot_root': str(slot), 'state': 'creating',
                      'generation': generation, 'bytes': length, 'previous': previous}
            save(slot / SLOT_RECEIPT, record)
            run(['qemu-img', 'create', '-f', 'raw', '-o', 'preallocation=falloc', str(held), str(length)])
            held.chmod(0o600)
            info = regular(held)
            if info.st_size != length or info.st_blocks * 512 < length:
                raise ValueError('new raw disk is not fully allocated at requested size')
            with held.open('rb') as source:
                os.fsync(source.fileno())
            record.update(state='free', image_identity=identity(info), layout=layout(held))
            save(slot / SLOT_RECEIPT, record)
            capacity(free_bytes(storage), 0, commitments, reserve, margin)
        run(['fallocate', '--zero-range', '--offset', '0', '--length', str(length), str(held)])
        with held.open('rb') as source:
            os.fsync(source.fileno())
        info = regular(held)
        placed = layout(held)
        if info.st_size != length or info.st_blocks * 512 < length or placed['unwritten'] != placed['extents']:
            raise ValueError('reset work disk is not wholly allocated and unwritten')
        if placed['digest'] != record['layout']['digest']:
            raise ValueError('reset moved the work disk to other blocks; the slot no longer fixes the layout')
        token = uuid.uuid4().hex
        operation = storage / ('afs-eval-' + token)
        operation.mkdir(mode=0o700)
        image = operation / 'disk.raw'
        receipt = {'owner': OWNER, 'state': 'acquiring', 'vm_dir': str(vm),
                   'vm_identity': identity(vm.stat()), 'storage_root': str(storage),
                   'storage_identity': identity(storage.stat()), 'operation_identity': identity(operation.stat()),
                   'path': str(image), 'filesystem': kind, 'format': 'raw', 'preallocation': 'falloc', 'bytes': length,
                   'serial': 'afseval-' + token[:12], 'retention_confirmed': True,
                   'capacity_policy': {'known_commitment_bytes': commitments,
                                       'reserve_bytes': reserve, 'margin_bytes': margin},
                   'slot': {'root': str(slot), 'generation': record['generation'], 'reset': 'FALLOC_FL_ZERO_RANGE',
                            'layout': placed}}
        save(vm / RECEIPT, receipt, exclusive=True)
        record.update(state='lent', holder=str(vm))
        save(slot / SLOT_RECEIPT, record)
        os.rename(held, image)
        fsync_directory(operation)
        fsync_directory(slot)
        info = regular(image)
        if identity(info) != record['image_identity']:
            raise ValueError('the borrowed work disk changed identity in the move')
        receipt.update(state='ready', image_identity=identity(info), allocated_bytes=info.st_blocks * 512)
        save(vm / RECEIPT, receipt)
        return receipt


def slot_release(vm_dir):
    """Move a cleaned row's borrowed disk back into its slot for the next row, which resets it first."""
    vm = directory(vm_dir)
    regular(vm / RECEIPT)
    receipt = json.loads((vm / RECEIPT).read_text())
    if receipt.get('owner') != OWNER or receipt.get('state') != 'ready' or not isinstance(receipt.get('slot'), dict):
        raise ValueError('the row holds no borrowed work disk')
    slot, image = directory(receipt['slot']['root'], private=True), Path(receipt['path'])
    info = regular(image)
    if identity(info) != receipt['image_identity']:
        raise ValueError('borrowed work disk identity changed; keep it')
    with lease(vm), admission():
        record = read_slot(slot)
        if (not record or record.get('state') != 'lent' or record.get('holder') != str(vm)
                or record.get('image_identity') != identity(info) or record.get('generation') != receipt['slot']['generation']):
            raise ValueError('the slot did not lend this disk to this row; keep it')
        held = slot / SLOT_DISK
        if held.exists() or held.is_symlink():
            raise ValueError('the slot already holds a disk')
        os.rename(image, held)
        fsync_directory(slot)
        fsync_directory(image.parent)
        record.update(state='free', holder=None)
        save(slot / SLOT_RECEIPT, record)
        receipt.update(state='returned')
        save(vm / RECEIPT, receipt)
    return receipt


def arguments(vm_dir, size, excluded):
    vm = directory(vm_dir)
    # Validation is read-only: do not create a lock/receipt or repair anything.
    regular(vm / RECEIPT)
    receipt = json.loads((vm / RECEIPT).read_text())
    if (receipt.get('owner') != OWNER or receipt.get('state') != 'ready' or receipt.get('format') != 'raw'
            or receipt.get('vm_dir') != str(vm) or receipt.get('vm_identity') != identity(vm.stat())
            or type(receipt.get('bytes')) is not int or receipt['bytes'] != size_bytes(size)
            or not re.fullmatch(r'afseval-[0-9a-f]{12}', receipt.get('serial', ''))):
        raise ValueError('owned disk receipt/VM/size/serial mismatch or incomplete creation')
    storage = directory(receipt['storage_root'], private=True)
    image = Path(receipt['path'])
    if (image.name != 'disk.raw' or image.parent.parent != storage
            or not re.fullmatch(r'afs-eval-[0-9a-f]{32}', image.parent.name)
            or directory(image.parent, private=True) != image.parent
            or receipt.get('storage_identity') != identity(storage.stat())
            or receipt.get('operation_identity') != identity(image.parent.stat())):
        raise ValueError('owned backing directory identity changed')
    info = regular(image)
    if (receipt.get('image_identity') != identity(info) or info.st_size != receipt['bytes']
            or info.st_blocks * 512 < receipt['bytes']):
        raise ValueError('owned raw file identity/size/allocation changed')
    for value in excluded:
        original = Path(value)
        if not original.is_absolute():
            original = vm / original
        if original.exists() and identity(original.stat()) == identity(info):
            raise ValueError('additional disk aliases an existing original disk')
    return [
        {'driver': 'raw', 'node-name': 'afs_eval_data', 'discard': 'ignore', 'detect-zeroes': 'off',
         'file': {'driver': 'file', 'filename': str(image), 'locking': 'on',
                  'discard': 'ignore', 'detect-zeroes': 'off'}},
        {'driver': 'virtio-blk-pci', 'drive': 'afs_eval_data', 'id': 'afs_eval_data',
         'serial': receipt['serial'], 'discard': False, 'write-zeroes': False},
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    new = sub.add_parser('create', help='explicitly create a wholly new preallocated raw disk')
    new.add_argument('--vm-dir', required=True)
    new.add_argument('--storage-root', required=True, help='existing canonical owned 0700 directory with stable retention')
    new.add_argument('--size', required=True)
    for option in ('known-commitment-bytes', 'reserve-bytes', 'margin-bytes'):
        new.add_argument('--' + option, type=int, required=True)
    new.add_argument('--retention-confirmed', action='store_true')
    check = sub.add_parser('arguments', help='read-only validate and emit two JSON QEMU arguments')
    check.add_argument('--vm-dir', required=True)
    check.add_argument('--size', required=True)
    check.add_argument('--exclude', action='append', default=[])
    args = parser.parse_args()
    try:
        if args.action == 'create':
            print(json.dumps(create(args.vm_dir, args.storage_root, args.size, args.known_commitment_bytes,
                                    args.reserve_bytes, args.margin_bytes, args.retention_confirmed), sort_keys=True))
        else:
            for value in arguments(args.vm_dir, args.size, args.exclude):
                print(json.dumps(value, separators=(',', ':')))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print('eval-disk: ' + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
