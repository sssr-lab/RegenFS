#!/bin/bash
# Mount-table readers, mount-table writers and layer pivots at the same time.
# Reading /proc/*/mountinfo shows overlay options under the global
# namespace_sem; a checkpoint or restore holds stack_lock for writing and takes
# namespace_sem in clone_private_mount(). If the options waited for stack_lock,
# a mountinfo reader, a queued mount writer and a pivot would wait in a cycle
# and every overlay and mount operation would hang. The test checks that the
# shown options follow each pivot, drives every lock dependency once and, on a
# lockdep kernel, requires lockdep to stay silent, then runs pivots, mountinfo
# readers, mount writers and overlay lookups together and requires each worker
# to keep making progress.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
command -v agentfs-checkpoint >/dev/null
command -v agentfs-restore >/dev/null
BASE=$(mktemp -d /tmp/agentfs-mount-table.XXXXXX)
MNT=$BASE/mnt
cleanup() {
	# A deadlocked mount table would hang every umount and the overlay walk.
	[ -e "$BASE/deadlock" ] && { echo "deadlock: $BASE left mounted" >&2; return; }
	umount "$BASE/bind-target" 2>/dev/null || true
	umount "$MNT" 2>/dev/null || true
	rm -rf "$BASE"
}
trap cleanup EXIT
mkdir -p "$BASE"/{lower/look,upper,work,sidecar,sidecar-work,mnt,bind-source,bind-target}
printf 'lower\n' > "$BASE/lower/keep.txt"
mount -t overlay overlay -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$MNT"
KMSG_START=$(dmesg | wc -l)
python3 - "$BASE" "$KMSG_START" "${AGENTFS_MOUNT_TABLE_SECONDS:-20}" <<'PY'
import ctypes
import multiprocessing as mp
import os
from pathlib import Path
import subprocess
import sys
import time

base, kmsg_start, seconds = Path(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
mnt = base / 'mnt'
libc = ctypes.CDLL(None, use_errno=True)
state = {'upper': base / 'upper', 'next': 1}
failures = []


def options():
    """The overlay's mount options as /proc/self/mountinfo shows them."""
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        fields = line.split()
        if fields[4] == str(mnt):
            return fields[fields.index('-') + 3].split(',')
    raise AssertionError('overlay missing from mountinfo')


def fresh(kind):
    upper, work = base / f'{kind}-upper-{state["next"]}', base / f'{kind}-work-{state["next"]}'
    state['next'] += 1
    upper.mkdir()
    work.mkdir()
    return upper, work


def checkpoint(attempts=200):
    upper, work = fresh('cp')
    for _ in range(attempts):
        result = subprocess.run(['agentfs-checkpoint', str(mnt), str(upper), str(work), str(state['upper'])],
                                capture_output=True, text=True)
        if result.returncode == 0:
            state['upper'] = upper
            return int(result.stdout), work
        assert 'Device or resource busy' in result.stderr, result.stderr
        time.sleep(0.01)
    raise AssertionError(f'checkpoint stayed busy: {result.stderr}')


def restore(generation, attempts=1000):
    upper, work = fresh('rs')
    for _ in range(attempts):
        result = subprocess.run(['agentfs-restore', str(mnt), str(generation), str(upper), str(work)],
                                capture_output=True, text=True)
        if result.returncode == 0:
            state['upper'] = upper
            return work
        assert 'Device or resource busy' in result.stderr, result.stderr
        time.sleep(0.01)
    return None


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


# 1. The shown options follow checkpoint and restore and stay complete.
checking = lockdep()
before = options()
assert f'upperdir={base}/upper' in before, before
generation1, work1 = checkpoint()
shown = options()
assert f'upperdir={state["upper"]}' in shown and f'workdir={work1}' in shown, shown
assert [o for o in shown if o.startswith('lowerdir+=')] == [f'lowerdir+={base}/upper', f'lowerdir+={base}/lower'], shown
frozen = state['upper']
generation2, work2 = checkpoint()
shown = options()
assert [o for o in shown if o.startswith('lowerdir+=')] == [f'lowerdir+={frozen}', f'lowerdir+={base}/upper',
                                                            f'lowerdir+={base}/lower'], shown
work = restore(generation1)
assert work is not None
shown = options()
assert f'upperdir={state["upper"]}' in shown and f'workdir={work}' in shown, shown
assert [o for o in shown if o.startswith('lowerdir+=')] == [f'lowerdir+={base}/upper', f'lowerdir+={base}/lower'], shown
print('PASS: mountinfo shows each pivot\'s complete options', flush=True)

# 2. Every dependency once: options under namespace_sem, an overlay lookup
# into the real upper directory, writes that re-enter the overlay (copy-up,
# then file_remove_privs() reading security.capability through the overlay
# while the write holds the layer stack), a mount on a directory of the
# upper's filesystem (its i_rwsem, then namespace_sem), checkpoint and restore.
options()
with open(mnt / 'keep.txt', 'a') as appended:
    appended.write('appended\n')
(mnt / 'look/written').write_text('written\n')
for name in ('look/absent', 'look/new'):
    try:
        os.stat(mnt / name)
    except FileNotFoundError:
        pass
(mnt / 'look/new').mkdir()
subprocess.run(['mount', '--bind', str(base / 'bind-source'), str(base / 'bind-target')], check=True)
subprocess.run(['umount', str(base / 'bind-target')], check=True)
checkpoint()
options()
assert restore(generation1) is not None
options()
if checking is None:
    print('SKIP: lockdep is not configured; dependency check needs a lockdep kernel', flush=True)
elif not checking:
    print('SKIP: lockdep was already off before this test; dependency check not possible', flush=True)
else:
    if not lockdep():
        print('\n'.join(kernel_log()[-80:]), file=sys.stderr, flush=True)
        failures.append('lockdep reported a locking problem (log above)')
        print('FAIL: lockdep reported a locking problem; continuing with the load phase', flush=True)
    else:
        print('PASS: lockdep stays silent across mountinfo, lookup, mount, checkpoint and restore', flush=True)


# 3. All together. A deadlock leaves workers in D state: report, never wait.
def reader(count, stop):
    while not stop.value:
        Path('/proc/self/mountinfo').read_bytes()
        Path('/proc/self/mounts').read_bytes()
        count.value += 1


def writer(index, count, stop):
    target = base / f'mount-{index}'
    target.mkdir()
    source = str(target).encode()
    while not stop.value:
        if libc.mount(b'none', source, b'tmpfs', 0, None):
            raise OSError(ctypes.get_errno(), 'mount')
        if libc.umount2(source, 0):
            raise OSError(ctypes.get_errno(), 'umount')
        count.value += 1


def looker(index, count, stop):
    n = 0
    while not stop.value:
        n += 1
        try:
            os.stat(mnt / f'look/absent-{index}-{n}')
        except FileNotFoundError:
            pass
        os.stat(mnt / 'keep.txt')
        if n % 16 == 0:
            os.mkdir(mnt / f'look/d-{index}-{n}')
            try:
                os.rmdir(mnt / f'look/d-{index}-{n}')
            except FileNotFoundError:
                pass  # a restore to generation1 in between discarded it
        count.value += 1


stop = mp.Value('b', 0)
workers = {}
for kind, target, n in (('reader', reader, 4), ('writer', writer, 4), ('looker', looker, 2)):
    for i in range(n):
        count = mp.Value('q', 0, lock=False)
        args = (count, stop) if kind == 'reader' else (i, count, stop)
        process = mp.Process(target=target, args=args, daemon=True)
        process.start()
        workers[f'{kind}-{i}'] = (process, count)
pivots = restores = 0
deadline = time.monotonic() + seconds
last = {name: (0, time.monotonic()) for name in workers}


def stalled():
    now = time.monotonic()
    for name, (process, count) in workers.items():
        value = count.value
        if value != last[name][0]:
            last[name] = (value, now)
        elif now - last[name][1] > 30:
            return name
    return None


def report_deadlock(what):
    print(f'FAIL: {what} made no progress for 30 s: deadlock', file=sys.stderr, flush=True)
    for name, (process, count) in workers.items():
        try:
            stack = Path(f'/proc/{process.pid}/stack').read_text()
            status = Path(f'/proc/{process.pid}/stat').read_text().rsplit(')', 1)[1].split()[0]
        except OSError as error:
            stack, status = str(error), '?'
        print(f'--- {name} pid {process.pid} state {status} count {count.value}\n{stack}', file=sys.stderr)
    (base / 'deadlock').write_text(what + '\n')
    Path('/proc/sysrq-trigger').write_text('w')
    time.sleep(1)
    print('\n'.join(kernel_log()[-200:]), file=sys.stderr, flush=True)
    os._exit(1)


import threading
pivot_done = threading.Event()
pivot_error = []


def pivot_loop():
    global pivots, restores
    try:
        while time.monotonic() < deadline:
            checkpoint()
            pivots += 1
            if pivots % 20 == 0 and restore(generation1) is not None:
                restores += 1
    except BaseException as error:
        pivot_error.append(error)
    pivot_done.set()


pivot_thread = threading.Thread(target=pivot_loop, daemon=True)
pivot_thread.start()
pivot_seen = (0, time.monotonic())
while not pivot_done.wait(1):
    name = stalled()
    if name:
        report_deadlock(name)
    if pivots != pivot_seen[0]:
        pivot_seen = (pivots, time.monotonic())
    elif time.monotonic() - pivot_seen[1] > 30:
        report_deadlock('checkpoint/restore')
if pivot_error:
    raise pivot_error[0]
stop.value = 1
for name, (process, count) in workers.items():
    process.join(30)
    if process.is_alive():
        report_deadlock(name)
    assert process.exitcode == 0, (name, process.exitcode)
counts = {name: count.value for name, (process, count) in workers.items()}
assert pivots >= 10 and restores >= 1, (pivots, restores)
assert all(value > 0 for value in counts.values()), counts
shown = options()
assert f'upperdir={state["upper"]}' in shown, shown
assert len([o for o in shown if o.startswith('lowerdir+=')]) >= 2, shown
print(f'PASS: {pivots} checkpoints and {restores} restores with mountinfo readers, '
      f'mount writers and lookups ({sum(counts.values())} worker iterations)', flush=True)
if checking and not failures:
    if not lockdep():
        print('\n'.join(kernel_log()[-80:]), file=sys.stderr)
        failures.append('lockdep reported a locking problem under load (log above)')
    else:
        print('PASS: lockdep stays silent under load', flush=True)
if failures:
    raise SystemExit('FAIL: ' + '; '.join(failures))
PY
dmesg | tail -n +"$((KMSG_START + 1))" | grep -E "BUG:|KASAN|WARNING:|general protection|list_add corruption|list_del corruption|INFO: task .* blocked" && { echo "kernel warnings" >&2; exit 1; }
echo "mount table: PASS"
