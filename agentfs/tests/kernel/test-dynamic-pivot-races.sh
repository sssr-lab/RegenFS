#!/bin/bash
# Root cache lifetime and VFS exclusion across checkpoint/restore pivots.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
BASE=$(mktemp -d /mnt/fs/agentsfs-pivot-races.XXXXXX)
cleanup() {
    if mountpoint -q "$BASE/plain/mnt"; then
        umount "$BASE/plain/mnt" || return
    fi
    umount "$BASE/mnt" || return
    rm -rf "$BASE"
}
trap cleanup EXIT
mkdir -p "$BASE"/{lower,upper,work,mnt,sidecar,sidecar-work}
printf 'persistent\n' > "$BASE/lower/data"
mount -t overlay overlay -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$BASE/mnt"
mkdir "$BASE/mnt/scratch"
agentfs-policy add --subtree scratch "$BASE/mnt" >/dev/null
python3 - "$BASE" <<'PY'
import ctypes
import errno
import fcntl
import os
from pathlib import Path
import struct
import subprocess
import sys
import threading

base = Path(sys.argv[1]); mount = base / 'mnt'; upper = base / 'upper'
libc = ctypes.CDLL(None, use_errno=True)
buffer = ctypes.create_string_buffer(4096)
rootfd = os.open(mount, os.O_RDONLY | os.O_DIRECTORY)
# x86_64 VM: retain the kernel directory cache in this open file description.
assert libc.syscall(217, rootfd, buffer, len(buffer)) > 0
errors = []; stop = threading.Event(); operations = [0]

def reader(write_sidecar=False):
    try:
        while not stop.is_set():
            assert (mount / 'data').read_text() == 'persistent\n'
            os.stat(mount); os.statvfs(mount); os.listxattr(mount)
            os.listdir(mount)
            Path('/proc/self/mountinfo').read_text()
            if write_sidecar:
                (mount / 'scratch/artifact').write_text('disposable\n')
                assert (mount / 'scratch/artifact').read_text() == 'disposable\n'
            operations[0] += 1
    except BaseException as exc:
        errors.append(exc)
        stop.set()

worker = threading.Thread(target=reader, args=(True,), daemon=True)
worker.start()
generations = []; busy = 0
try:
    for number in range(12):
        new = base / f'u{number}'; work = base / f'w{number}'
        new.mkdir(); work.mkdir()
        r = subprocess.run(['agentfs-checkpoint', str(mount), str(new), str(work), str(upper)],
                           capture_output=True, text=True, timeout=20)
        if r.returncode:
            assert 'busy' in r.stderr.lower(), r.stderr
            busy += 1
        else:
            upper = new; generations.append(int(r.stdout.strip()))
        assert not errors, errors
finally:
    stop.set(); worker.join(timeout=20)
assert not worker.is_alive(), 'VFS reader deadlocked across pivot'
assert not errors, errors
assert operations[0] > 0
# Quiescence must become obtainable when competing application references drain.
for number in range(2):
    new = base / f'quiet-u{number}'; work = base / f'quiet-w{number}'
    new.mkdir(); work.mkdir()
    result = subprocess.check_output(['agentfs-checkpoint', str(mount), str(new),
                                      str(work), str(upper)], text=True, timeout=20)
    upper = new; generations.append(int(result.strip()))
    assert libc.syscall(217, rootfd, buffer, len(buffer)) >= 0
# Race lookup/root readers with removal of old layers as well as insertion.
stop.clear()
worker = threading.Thread(target=reader, daemon=True)
worker.start()
restore_busy = 0
restores = 0
try:
    for number in range(12):
        new = base / f'race-restore-u{number}'
        work = base / f'race-restore-w{number}'
        new.mkdir(); work.mkdir()
        result = subprocess.run(['agentfs-restore', str(mount), str(generations[-2]),
                                 str(new), str(work)], capture_output=True,
                                text=True, timeout=20)
        if result.returncode:
            assert 'busy' in result.stderr.lower(), result.stderr
            restore_busy += 1
        else:
            restores += 1
        assert not errors, errors
finally:
    stop.set(); worker.join(timeout=20)
assert not worker.is_alive(), 'VFS reader deadlocked across restore'
assert not errors, errors
new = base / 'restore-upper'; work = base / 'restore-work'
new.mkdir(); work.mkdir()
subprocess.run(['agentfs-restore', str(mount), str(generations[-2]), str(new), str(work)],
               check=True, capture_output=True, timeout=20)
os.lseek(rootfd, 0, os.SEEK_SET)
assert libc.syscall(217, rootfd, buffer, len(buffer)) > 0
os.close(rootfd)
assert (mount / 'data').read_text() == 'persistent\n'
print(f'PASS pivot concurrency: {operations[0]} reader cycles, {busy} busy rejections, '
      f'{len(generations)} successful checkpoints; {restore_busy} restore busy rejections, '
      f'{restores + 1} successful restores; retained root cache released')

# Raw switch has a separate validator and must reject overlay-backed candidates
# before locking their inodes under the stack writer. Keep a root stream across
# valid raw switches as well, since those also retire complete layer arrays.
plain = base / 'plain'
for part in ('lower', 'upper', 'work', 'mnt'):
    (plain / part).mkdir(parents=True)
(plain / 'lower/data').write_text('raw-persistent\n')
subprocess.run(['mount', '-t', 'overlay', 'overlay', '-o',
                f'lowerdir={plain}/lower,upperdir={plain}/upper,workdir={plain}/work',
                str(plain / 'mnt')], check=True)
try:
    plainfd = os.open(plain / 'mnt', os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert libc.syscall(217, plainfd, buffer, len(buffer)) > 0

        def raw_switch(paths):
            encoded = [os.fsencode(path) + b'\0' for path in paths]
            payload = b''.join(encoded)
            request = bytearray(struct.pack('=QQIIII', 0, 0, *map(len, encoded),
                                            len(payload)) + payload)
            fcntl.ioctl(plainfd, 0xc020f501, request)
            return struct.unpack_from('=Q', request, 8)[0]

        candidates = [plain / 'mnt' / part for part in ('new-upper', 'new-work', 'new-lower')]
        for path in candidates:
            path.mkdir()
        try:
            raw_switch(candidates)
        except OSError as exc:
            assert exc.errno == errno.EOPNOTSUPP, exc
        else:
            raise AssertionError('raw switch accepted overlay-backed candidates')
        assert (plain / 'mnt/data').read_text() == 'raw-persistent\n'
        for number in range(2):
            new_upper, new_work = plain / f'u{number}', plain / f'w{number}'
            new_upper.mkdir(); new_work.mkdir()
            assert raw_switch([new_upper, new_work, plain / 'lower']) == number + 1
            os.lseek(plainfd, 0, os.SEEK_SET)
            assert libc.syscall(217, plainfd, buffer, len(buffer)) > 0
            assert (plain / 'mnt/data').read_text() == 'raw-persistent\n'
    finally:
        os.close(plainfd)
finally:
    subprocess.run(['umount', str(plain / 'mnt')], check=True)
print('PASS raw switch rejects overlay backing and preserves retained root streams')

PY
