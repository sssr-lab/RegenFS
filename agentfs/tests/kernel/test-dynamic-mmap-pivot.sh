#!/bin/bash
# A layer pivot while one process maps an overlay file and, in another thread
# of the same process, reads a backing directory into an un-faulted buffer.
#
# ovl_mmap() runs under mmap_lock; it used to wait for stack_lock. A pivot
# (here policy recovery) holds stack_lock for writing while it takes backing
# directory locks, and a getdents64() on a backing directory holds that
# directory's i_rwsem while filldir64() faults the reader's buffer and waits
# for mmap_lock. The three edges form a cycle:
#
#   mmap_lock   -> stack_lock   (ovl_mmap)
#   stack_lock  -> dir i_rwsem  (the pivot, and overlay lookups under it)
#   dir i_rwsem -> mmap_lock    (getdents64 -> filldir64 user fault)
#
# The real deadlock needs two threads of one process: the mapper holds
# mmap_lock in ovl_mmap waiting for stack_lock (the pivot holds it for
# writing), and the reader holds the backing directory's i_rwsem and faults
# waiting for that same mm's mmap_lock. A backing directory read faults under
# per-VMA locking by default and never touches mmap_lock; it falls back to
# mmap_lock only when the same mm has concurrent mmap/munmap churn disturbing
# the VMA, so the mapper, the reader and the fillers must be threads of one
# process. Only the pivot (recover) is a separate process: a stack_lock writer
# between the reads is what closes the cycle. The reader reads the *backing*
# upper directory directly: through the overlay, ovl_iterate() holds stack_lock
# for reading and the pivot could never take the write lock meanwhile.
#
# Before the fix every worker must stall (the reader/mapper deadlock against
# the pivot) or, on a lockdep kernel, lockdep must report the cycle. After the
# fix every worker keeps making progress and lockdep stays silent.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
command -v agentfs-policy >/dev/null
FAULT=/sys/module/overlay/parameters/agentfs_policy_fault_after
[ -w "$FAULT" ] || { echo "SKIP: $FAULT is not writable"; exit 77; }
ROOT=/mnt/fs
[ -d "$ROOT" ] || ROOT=/tmp
BASE=$(mktemp -d "$ROOT/agentfs-mmap-pivot.XXXXXXXX")
cleanup() {
	# A deadlocked mapper/reader/pivot would hang the unmount and the walk.
	[ -e "$BASE/deadlock" ] && { echo "deadlock: $BASE left mounted" >&2; return; }
	local m
	for m in "$BASE"/r*/mnt; do
		mountpoint -q "$m" 2>/dev/null && umount "$m"
	done
	rm -rf -- "$BASE"
}
trap cleanup EXIT
KMSG_START=$(dmesg | wc -l)
python3 - "$BASE" "$KMSG_START" "${AGENTFS_MMAP_PIVOT_SECONDS:-20}" "$FAULT" <<'PY'
import ctypes
import json
import mmap as mmaplib
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

base, kmsg_start, seconds = Path(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
fault = Path(sys.argv[4])
failures = []
recovery = {}

libc = ctypes.CDLL(None, use_errno=True)
SYS_getdents64 = 217
libc.syscall.restype = ctypes.c_long
libc.syscall.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int,
                      ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
MAP_FAILED = ctypes.c_void_p(-1).value


class Worker:
    """A thread of this process, with a native tid and a progress counter."""

    def __init__(self, name, target, args):
        self.name = name
        self.count = 0
        self.tid = None
        self.error = None
        self.thread = threading.Thread(target=self._run, args=(target, args), daemon=True)

    def _run(self, target, args):
        self.tid = threading.get_native_id()
        try:
            target(self, *args)
        except Exception as error:  # a crashed worker is a failure, not a hang
            self.error = error

    def start(self):
        self.thread.start()
        while self.tid is None:
            time.sleep(0.001)


def lockdep():
    """True/False when lockdep is checking/has reported; None without lockdep."""
    try:
        text = Path('/proc/lockdep_stats').read_text()
    except FileNotFoundError:
        return None
    for line in text.splitlines():
        if line.strip().startswith('debug_locks:'):
            return line.split(':')[1].strip() == '1'
    return None


def kernel_log():
    return subprocess.run(['dmesg'], capture_output=True, text=True).stdout.splitlines()[kmsg_start:]


def run(*args, check=True):
    return subprocess.run([str(a) for a in args], check=check, capture_output=True,
                          text=True, timeout=60)


def mount(directory):
    run('mount', '-t', 'overlay', 'agentfs-mmap-pivot', '-o',
        f'lowerdir={directory}/lower,upperdir={directory}/upper,workdir={directory}/work,'
        f'sidecar={directory}/sidecar,sidecar_workdir={directory}/sidecar-work',
        directory / 'mnt')


def status(mnt):
    return json.loads(run('agentfs-policy', 'status', mnt).stdout)


def interrupted(directory):
    """A cold mount whose pinned build/keep an interrupted ADD of build carried
    into the sidecar: policy recovery then moves the child back, the pivot that
    takes the upper root directory lock under stack_lock for writing."""
    for name in ('lower', 'upper', 'work', 'sidecar', 'sidecar-work', 'mnt'):
        (directory / name).mkdir(parents=True)
    mnt = directory / 'mnt'
    mount(directory)
    (mnt / 'build/keep').mkdir(parents=True)
    (mnt / 'build/obj').mkdir()
    (mnt / 'build/keep/data').write_text('keep\n')
    (mnt / 'build/obj/data').write_text('object\n')
    run('agentfs-policy', 'pin', '--subtree', 'build/keep', mnt)
    s = status(mnt)
    (directory / 'routes.json').write_text(json.dumps({
        'session_id': s['session_id'], 'epoch': s['policy_epoch'],
        'committed_routes': [{'operation': 'pin', 'scope': 'subtree', 'path': 'build/keep',
                              'owner': 'upper', 'request_id': '0000000000000011'}],
        'unresolved_intents': [{'operation': 'add', 'scope': 'subtree', 'path': 'build',
                                'request_id': '0000000000000012'}]}))
    os.sync()
    fault.write_text('2')
    added = run('agentfs-policy', 'add', '--subtree', 'build', mnt, check=False)
    assert added.returncode != 0, 'ADD crossed the injected after-rename failure'
    assert fault.read_text().strip() == '0', 'the injected ADD failure was not consumed'
    run('umount', mnt)
    mount(directory)
    run('agentfs-policy', 'enable', mnt)
    # A plain upper file for the mapper, independent of the recovered routes.
    (mnt / 'mapme').write_bytes(b'0' * 4096)
    return mnt


def recover(directory, mnt, timeout=30):
    # A recovery stuck in the kernel cannot be killed: never wait past timeout.
    process = subprocess.Popen(
        ['agentfs-policy', 'recover', '--manifest', str(directory / 'routes.json'),
         '--session', str(status(mnt)['session_id']), '--mount', str(mnt)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    recovery['process'] = process
    try:
        out, err = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        report_deadlock('policy recovery')
    recovery.pop('process')
    assert process.returncode == 0, (process.returncode, err)


def filler(worker, mnt, index, stop):
    """Create and churn files in the mount so the backing upper directory keeps
    enough entries for getdents to span a page, and so overlay lookups take the
    upper directory lock under stack_lock. Also churns this mm's VMAs a little."""
    n = 0
    while not stop[0]:
        n += 1
        name = f'{mnt}/f{index}-{n}'
        fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        os.write(fd, b'x\n')
        os.close(fd)
        if n % 64 == 0:
            for k in range(n - 64, n):
                try:
                    os.unlink(f'{mnt}/f{index}-{k + 1}')
                except FileNotFoundError:
                    pass
        worker.count += 1
        time.sleep(0.0005)


def mapper(worker, mnt, stop):
    """mmap a shared writable overlay file and dirty it: ovl_mmap() takes
    mmap_lock then (used to) wait for stack_lock. The repeated mmap/munmap is
    also the VMA churn that pushes the reader's fault onto mmap_lock."""
    target = f'{mnt}/mapme'
    while not stop[0]:
        fd = os.open(target, os.O_RDWR)
        region = mmaplib.mmap(fd, 0, prot=mmaplib.PROT_READ | mmaplib.PROT_WRITE,
                              flags=mmaplib.MAP_SHARED)
        os.close(fd)
        region[0:1] = b'o'
        region.flush()
        region.close()
        worker.count += 1
        time.sleep(0.0005)


def reader(worker, directory, stop):
    """getdents64() the backing upper directory into a fresh, un-faulted anon
    buffer. filldir64()'s first write faults it while the directory's i_rwsem
    is held; with the mapper churning this mm's VMAs the fault falls back to
    mmap_lock, the dir -> mmap_lock edge of the cycle."""
    size = 1 << 20
    upper = str(directory / 'upper')
    while not stop[0]:
        buf = libc.mmap(None, size, mmaplib.PROT_READ | mmaplib.PROT_WRITE,
                        mmaplib.MAP_PRIVATE | mmaplib.MAP_ANONYMOUS, -1, 0)
        if buf == MAP_FAILED:
            raise OSError(ctypes.get_errno(), 'mmap anon buffer')
        fd = os.open(upper, os.O_RDONLY | os.O_DIRECTORY)
        n = libc.syscall(SYS_getdents64, fd, ctypes.c_void_p(buf), size)
        os.close(fd)
        libc.munmap(ctypes.c_void_p(buf), size)
        if n < 0:
            raise OSError(ctypes.get_errno(), 'getdents64')
        if n > 0:
            worker.reads = getattr(worker, 'reads', 0) + 1
        worker.count += 1
        time.sleep(0.0005)


def report_deadlock(what):
    print(f'FAIL: {what} made no progress for 30 s: deadlock', file=sys.stderr, flush=True)
    pid = os.getpid()
    for w in workers:
        try:
            stack = Path(f'/proc/{pid}/task/{w.tid}/stack').read_text()
        except OSError as error:
            stack = str(error)
        print(f'--- {w.name} tid {w.tid} count {w.count}\n{stack}', file=sys.stderr)
    if 'process' in recovery:
        rp = recovery['process'].pid
        try:
            stack = Path(f'/proc/{rp}/stack').read_text()
        except OSError as error:
            stack = str(error)
        print(f'--- agentfs-policy recover pid {rp}\n{stack}', file=sys.stderr)
    (base / 'deadlock').write_text(what + '\n')
    Path('/proc/sysrq-trigger').write_text('w')
    time.sleep(1)
    print('\n'.join(kernel_log()[-200:]), file=sys.stderr, flush=True)
    os._exit(1)


def wait_progress(target, limit=30):
    last = {w.name: (w.count, time.monotonic()) for w in workers}
    while True:
        now = time.monotonic()
        for w in workers:
            if w.error:
                raise w.error
            if w.count != last[w.name][0]:
                last[w.name] = (w.count, now)
            elif now - last[w.name][1] > limit:
                report_deadlock(w.name)
        if all(w.count >= target for w in workers):
            return
        time.sleep(0.01)


checking = lockdep()
reads = 0
rounds = pivots = 0
workers = []
deadline = time.monotonic() + seconds
while rounds < 6 or time.monotonic() < deadline:
    directory = base / f'r{rounds}'
    mnt = interrupted(directory)
    stop = [False]
    workers = [
        Worker('filler-0', filler, (mnt, 0, stop)),
        Worker('filler-1', filler, (mnt, 1, stop)),
        Worker('mapper', mapper, (mnt, stop)),
        Worker('reader', reader, (directory, stop)),
    ]
    for w in workers:
        w.start()
    wait_progress(20)
    for _ in range(3):
        recover(directory, mnt)   # the pivot: stack_lock writer between reads
        pivots += 1
    base_counts = {w.name: w.count for w in workers}
    wait_progress(max(base_counts.values()) + 20)
    stop[0] = True
    for w in workers:
        w.thread.join(30)
        if w.thread.is_alive():
            report_deadlock(w.name)
        if w.error:
            raise w.error
    reads += getattr(next(w for w in workers if w.name == 'reader'), 'reads', 0)
    run('umount', mnt)
    rounds += 1
assert reads > 0, 'the backing getdents never returned entries (edge not exercised)'
print(f'PASS: {pivots} recoveries while mapping an overlay file and reading the backing '
      f'directory in the same process ({reads} directory reads), every worker made progress',
      flush=True)
if checking is None:
    print('SKIP: lockdep is not configured; dependency check needs a lockdep kernel', flush=True)
elif not checking:
    print('SKIP: lockdep was already off before this test; dependency check not possible', flush=True)
elif not lockdep():
    print('\n'.join(kernel_log()[-80:]), file=sys.stderr)
    failures.append('lockdep reported a locking problem (log above)')
else:
    print('PASS: lockdep stays silent', flush=True)
if failures:
    raise SystemExit('FAIL: ' + '; '.join(failures))
PY
dmesg | tail -n +"$((KMSG_START + 1))" | grep -E "BUG:|KASAN|WARNING:|general protection|list_add corruption|list_del corruption|INFO: task .* blocked" && { echo "kernel warnings" >&2; exit 1; }
echo "mmap pivot: PASS"
