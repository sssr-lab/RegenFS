#!/bin/bash
# Policy recovery while other processes create and remove files in the mount.
# A cold recovery that finds a pinned child carried into the sidecar by an
# interrupted ADD of its parent moves the child back into the upper: it takes
# upper and sidecar directory locks (the upper root among them). An overlay
# creation or removal holds its upper parent's lock while it records evidence.
# Recovery used to do that directory work holding the evidence lock, so a
# recovery and a creator in the upper root could wait for each other forever.
# Each round rebuilds the interrupted ADD with the public fault point, enables
# evidence on the cold mount, starts creators in the mount root, then runs the
# recovery and one replay of it. Every recovery must finish with the same
# result, every creator must keep making progress, and on a lockdep kernel
# lockdep must stay silent.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
command -v agentfs-policy >/dev/null
FAULT=/sys/module/overlay/parameters/agentfs_policy_fault_after
[ -w "$FAULT" ] || { echo "SKIP: $FAULT is not writable"; exit 77; }
ROOT=/mnt/fs
[ -d "$ROOT" ] || ROOT=/tmp
BASE=$(mktemp -d "$ROOT/agentfs-recover-creator.XXXXXXXX")
cleanup() {
	# A deadlocked recovery would hang the unmount and the tree walk.
	[ -e "$BASE/deadlock" ] && { echo "deadlock: $BASE left mounted" >&2; return; }
	local m
	for m in "$BASE"/r*/mnt; do
		mountpoint -q "$m" 2>/dev/null && umount "$m"
	done
	rm -rf -- "$BASE"
}
trap cleanup EXIT
KMSG_START=$(dmesg | wc -l)
python3 - "$BASE" "$KMSG_START" "${AGENTFS_RECOVER_CREATOR_SECONDS:-20}" "$FAULT" <<'PY'
import json
import multiprocessing as mp
import os
from pathlib import Path
import subprocess
import sys
import time

base, kmsg_start, seconds = Path(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
fault = Path(sys.argv[4])
failures = []
workers = {}
recovery = {}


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
    return subprocess.run([str(arg) for arg in args], check=check, capture_output=True,
                          text=True, timeout=60)


def mount(directory):
    run('mount', '-t', 'overlay', 'agentfs-recover', '-o',
        f'lowerdir={directory}/lower,upperdir={directory}/upper,workdir={directory}/work,'
        f'sidecar={directory}/sidecar,sidecar_workdir={directory}/sidecar-work',
        directory / 'mnt')


def status(mnt):
    return json.loads(run('agentfs-policy', 'status', mnt).stdout)


def owner(mnt, path):
    query = json.loads(run('agentfs-policy', 'query', '--file', path, mnt).stdout)
    return query['desired_owner'], query['pinned']


def interrupted(directory):
    """A cold mount whose pinned build/keep an interrupted ADD of build carried along."""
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
    assert (directory / 'sidecar/build/keep/data').read_text() == 'keep\n'
    run('umount', mnt)
    mount(directory)
    # Evidence makes every creation and removal in the mount take the evidence lock.
    run('agentfs-policy', 'enable', mnt)
    return mnt


def recover(directory, mnt, timeout=30):
    # A recovery stuck in the kernel cannot be killed: never wait for it.
    process = subprocess.Popen(['agentfs-policy', 'recover', '--manifest', str(directory / 'routes.json'),
                                '--session', str(status(mnt)['session_id']), '--mount', str(mnt)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    recovery['process'] = process
    try:
        out, err = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        report_deadlock('policy recovery')
    recovery.pop('process')
    assert process.returncode == 0, (process.returncode, err)
    reply = json.loads(out)
    return reply['nr_rules'], sorted((r['path'], r['result'], r['physical_owner']) for r in reply['results'])


def creator(mnt, index, count, stop):
    n = 0
    while not stop.value:
        n += 1
        name = f'{mnt}/c{index}-{n}'
        fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        os.write(fd, b'x\n')
        os.close(fd)
        os.mkdir(name + '.d')
        os.rmdir(name + '.d')
        os.unlink(name)
        count.value += 1
        time.sleep(0.0005)


def report_deadlock(what):
    print(f'FAIL: {what} made no progress for 30 s: deadlock', file=sys.stderr, flush=True)
    tasks = {name: (process.pid, count.value) for name, (process, count) in workers.items()}
    if 'process' in recovery:
        tasks['agentfs-policy recover'] = (recovery['process'].pid, '-')
    for name, (pid, count) in tasks.items():
        try:
            stack = Path(f'/proc/{pid}/stack').read_text()
            state = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[0]
        except OSError as error:
            stack, state = str(error), '?'
        print(f'--- {name} pid {pid} state {state} count {count}\n{stack}', file=sys.stderr)
    (base / 'deadlock').write_text(what + '\n')
    Path('/proc/sysrq-trigger').write_text('w')
    time.sleep(1)
    print('\n'.join(kernel_log()[-200:]), file=sys.stderr, flush=True)
    os._exit(1)


def wait_progress(target, limit=30):
    last = {name: (count.value, time.monotonic()) for name, (process, count) in workers.items()}
    while True:
        now = time.monotonic()
        for name, (process, count) in workers.items():
            if count.value != last[name][0]:
                last[name] = (count.value, now)
            elif now - last[name][1] > limit:
                report_deadlock(name)
        if all(count.value >= target for process, count in workers.values()):
            return
        time.sleep(0.01)


checking = lockdep()
expected = None
rounds = creations = 0
deadline = time.monotonic() + seconds
while rounds < 10 or time.monotonic() < deadline:
    directory = base / f'r{rounds}'
    mnt = interrupted(directory)
    stop = mp.Value('b', 0)
    workers.clear()
    for i in range(4):
        count = mp.Value('q', 0, lock=False)
        process = mp.Process(target=creator, args=(mnt, i, count, stop), daemon=True)
        process.start()
        workers[f'creator-{i}'] = (process, count)
    wait_progress(20)
    cold = recover(directory, mnt)
    replay = recover(directory, mnt)
    started = {name: count.value for name, (process, count) in workers.items()}
    wait_progress(max(started.values()) + 20)
    stop.value = 1
    for name, (process, count) in workers.items():
        process.join(30)
        if process.is_alive():
            report_deadlock(name)
        assert process.exitcode == 0, (name, process.exitcode)
        creations += count.value
    if expected is None:
        expected = cold
        assert expected == (2, [('build', 'destination_present', 'sidecar'),
                                ('build/keep', 'installed', 'upper')]), expected
    assert cold == expected and replay == expected, (rounds, cold, replay, expected)
    assert owner(mnt, 'build/keep/data') == ('upper', 1), owner(mnt, 'build/keep/data')
    assert owner(mnt, 'build/obj/data') == ('sidecar', 0), owner(mnt, 'build/obj/data')
    assert (mnt / 'build/keep/data').read_text() == 'keep\n'
    assert (mnt / 'build/obj/data').read_text() == 'object\n'
    assert (directory / 'upper/build/keep/data').read_text() == 'keep\n'
    assert not (directory / 'sidecar/build/keep').exists()
    assert sorted(os.listdir(mnt)) == ['build'], sorted(os.listdir(mnt))
    run('umount', mnt)
    rounds += 1
print(f'PASS: {rounds} cold recoveries moved the carried PIN child back and replayed '
      f'with creators in the mount root ({creations} creations), same result each time', flush=True)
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
echo "recover creator: PASS"
