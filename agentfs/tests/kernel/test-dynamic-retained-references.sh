#!/bin/bash
# Checkpoint with references held outside the drained agent scope (lua timer).
# A resident task script, run by bash from an unmodified lower-only file (bash
# keeps it open on fd 255), with its cwd in the workspace, rewrites state files
# every 100 ms with open-write-close. Checkpoints must succeed while it runs,
# frozen layers must stay immutable, the script must keep working, and a
# restore must reproduce exactly the checkpointed view. Held read-only file
# and directory descriptors keep working across repeated pivots; an open
# writable descriptor is still refused, reported, and accepted after close.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
BASE=$(mktemp -d /tmp/agentfs-retained.XXXXXX)
MNT=$BASE/mnt
TIMER_PID=
cleanup() {
	[ -n "$TIMER_PID" ] && kill -- -"$TIMER_PID" 2>/dev/null && wait "$TIMER_PID" 2>/dev/null
	umount "$BASE/expect" 2>/dev/null || true
	umount "$MNT" 2>/dev/null || true
	rm -rf "$BASE"
}
trap cleanup EXIT
command -v agentfs-checkpoint >/dev/null
command -v agentfs-restore >/dev/null
mkdir -p "$BASE"/{lower/app,upper,work,sidecar,sidecar-work,mnt,expect}
cat > "$BASE/lower/app/timer.sh" <<'SH'
#!/bin/bash
# Resident task service: never modified, read by bash through fd 255.
cd "$(dirname "$0")"
mkdir -p .timer
n=0
while :; do
	n=$((n + 1))
	echo "$n" > .timer/count
	date +%s%N > .timer/stamp
	sleep 0.1
done
SH
chmod +x "$BASE/lower/app/timer.sh"
printf 'lower\n' > "$BASE/lower/app/keep.txt"
mount -t overlay overlay -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$MNT"
# Own process group: its sleep children inherit the workspace cwd too.
setsid "$MNT/app/timer.sh" &
TIMER_PID=$!
sleep 0.5
test -s "$MNT/app/.timer/count"
python3 - "$BASE" "$TIMER_PID" <<'PY'
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time

base, timer = Path(sys.argv[1]), int(sys.argv[2])
mnt = base / 'mnt'
uppers = [base / 'upper']


def manifest(root):
    result = {}
    for directory, dirs, files in os.walk(root):
        for name in dirs + files:
            path = Path(directory) / name
            st = os.lstat(path)
            relative = str(path.relative_to(root))
            if os.path.isfile(path) and not os.path.islink(path):
                result[relative] = ('f', st.st_mode & 0o7777, hashlib.sha256(path.read_bytes()).hexdigest())
            elif os.path.isdir(path):
                result[relative] = ('d', st.st_mode & 0o7777)
            else:
                result[relative] = ('o', st.st_mode)
    return result


def raw(root):
    """Frozen-layer bytes, including overlay whiteouts and xattrs."""
    result = {}
    for directory, dirs, files in os.walk(root):
        for name in dirs + files:
            path = Path(directory) / name
            st = os.lstat(path)
            xattrs = sorted((k, os.getxattr(path, k, follow_symlinks=False))
                            for k in os.listxattr(path, follow_symlinks=False))
            data = path.read_bytes() if os.path.isfile(path) and not os.path.islink(path) else b''
            result[str(path.relative_to(root))] = (st.st_mode, st.st_rdev, st.st_size,
                                                  hashlib.sha256(data).hexdigest(), xattrs)
    return result


def merged(layers):
    """Overlay semantics of the frozen layers alone (top first)."""
    result = {}

    def opaque(path):
        try:
            return os.getxattr(path, 'trusted.overlay.opaque') == b'y'
        except OSError:
            return False

    def visit(rel, stack):
        seen = set()
        for layer in stack:
            directory = layer / rel
            for name in sorted(os.listdir(directory)):
                if name in seen:
                    continue
                seen.add(name)
                path = directory / name
                st = os.lstat(path)
                child = Path(rel) / name
                if stat.S_ISCHR(st.st_mode) and st.st_rdev == 0:
                    continue
                if stat.S_ISDIR(st.st_mode):
                    below = []
                    for lower in stack[stack.index(layer):]:
                        candidate = lower / child
                        if not os.path.isdir(candidate) or os.path.islink(candidate):
                            break
                        below.append(lower)
                        if opaque(candidate):
                            break
                    result[str(child)] = ('d', st.st_mode & 0o7777)
                    visit(child, below)
                elif stat.S_ISREG(st.st_mode):
                    result[str(child)] = ('f', st.st_mode & 0o7777,
                                          hashlib.sha256(path.read_bytes()).hexdigest())
                else:
                    result[str(child)] = ('o', st.st_mode)
            if rel != '.' and opaque(directory):
                break

    visit('.', layers)
    return {key[2:] if key.startswith('./') else key: value for key, value in result.items()}


def checkpoint(attempts=40):
    index = len(uppers)
    upper, work = base / f'upper-{index}', base / f'work-{index}'
    upper.mkdir()
    work.mkdir()
    for attempt in range(attempts):
        result = subprocess.run(['agentfs-checkpoint', str(mnt), str(upper), str(work), str(uppers[-1])],
                                capture_output=True, text=True)
        if result.returncode == 0:
            uppers.append(upper)
            return int(result.stdout), attempt
        assert 'Device or resource busy' in result.stderr, result.stderr
        time.sleep(0.05)
    raise AssertionError(f'checkpoint refused {attempts} times with the resident timer running: {result.stderr}')


def alive():
    state = Path(f'/proc/{timer}/stat').read_text().rsplit(')', 1)[1].split()[0]
    assert state not in ('Z', 'X'), 'timer died'


def alive_state():
    try:
        return Path(f'/proc/{timer}/stat').read_text().rsplit(')', 1)[1].split()[0]
    except FileNotFoundError:
        return 'X'


def count():
    return int((mnt / 'app/.timer/count').read_text())


(mnt / 'work').mkdir()
(mnt / 'work/file1').write_text('A\n')
(mnt / 'work/old.txt').write_text('old\n')
held_file = os.open(mnt / 'work/file1', os.O_RDONLY)
held_dir = os.open(mnt / 'work', os.O_RDONLY | os.O_DIRECTORY)
held_lower = os.open(mnt / 'app/keep.txt', os.O_RDONLY)

generation1, retries = checkpoint()
frozen1 = raw(uppers[-2])
print(f'PASS: checkpoint with resident timer, held fds and cwd ({retries} busy retries)', flush=True)
before = count()
time.sleep(0.6)
alive()
assert count() > before, 'timer stopped writing after checkpoint'
assert (uppers[-1] / 'app/.timer/count').exists(), 'timer writes did not copy up into the new upper'
assert raw(uppers[-2]) == frozen1, 'frozen layer changed after checkpoint'
print('PASS: timer keeps writing into the new upper; frozen layer unchanged', flush=True)

# Held descriptors across the pivot.
(mnt / 'work/file1').write_text('B\n')
assert os.pread(held_file, 16, 0) == b'B\n', os.pread(held_file, 16, 0)
assert (uppers[-2] / 'work/file1').read_text() == 'A\n'
assert os.pread(held_lower, 16, 0) == b'lower\n'
(mnt / 'work/new.txt').write_text('new\n')
assert sorted(os.listdir(held_dir)) == ['file1', 'new.txt', 'old.txt'], os.listdir(held_dir)
os.unlink(mnt / 'work/old.txt')
assert sorted(os.listdir(held_dir)) == ['file1', 'new.txt'], os.listdir(held_dir)
print('PASS: held file, lower file and directory descriptors follow the new stack', flush=True)

# An open writable descriptor would write into the frozen layer: refused.
writer = open(mnt / 'work/busy', 'w')
writer.write('x')
writer.flush()
index = len(uppers)
(base / f'upper-{index}').mkdir()
(base / f'work-{index}').mkdir()
result = subprocess.run(['agentfs-checkpoint', str(mnt), str(base / f'upper-{index}'),
                         str(base / f'work-{index}'), str(uppers[-1])], capture_output=True, text=True)
assert result.returncode != 0 and 'Device or resource busy' in result.stderr, result
log = subprocess.run(['dmesg'], capture_output=True, text=True).stdout
assert 'is open for writing' in log, 'busy writer was not reported'
writer.close()
shutil.rmtree(base / f'upper-{index}')
shutil.rmtree(base / f'work-{index}')
print('PASS: an open writable descriptor is refused and reported', flush=True)

# Repeated pivots under the resident timer, with cache pressure.
for round in range(12):
    (mnt / 'work' / f'r{round}').write_text(f'{round}\n')
    generation, retries = checkpoint()
    frozen = raw(uppers[-2])
    with open('/proc/sys/vm/drop_caches', 'w') as caches:
        caches.write('2\n')
    assert os.pread(held_file, 16, 0) == b'B\n'
    assert os.pread(held_lower, 16, 0) == b'lower\n'
    assert f'r{round}' in os.listdir(held_dir)
    time.sleep(0.15)
    alive()
    assert raw(uppers[-2]) == frozen, f'frozen layer {round} changed'
target = generation
expected_layers = [str(u) for u in reversed(uppers[:-1])] + [str(base / 'lower')]
print(f'PASS: 12 more checkpoints with the timer running (last generation {target})', flush=True)
os.close(held_file)
os.close(held_dir)
os.close(held_lower)
(mnt / 'work/after-target.txt').write_text('discard\n')

# Exact restore: the restored view equals the frozen layers' own merged view.
os.killpg(timer, 15)
while Path(f'/proc/{timer}').exists() and alive_state() not in ('Z', 'X'):
    time.sleep(0.05)
expected = merged([Path(layer) for layer in expected_layers])
(base / 'restore-upper').mkdir()
(base / 'restore-work').mkdir()
# Restore stays strict: wait (bounded) until the stopped group's last child exits.
for attempt in range(50):
    restored = subprocess.run(['agentfs-restore', str(mnt), str(target), str(base / 'restore-upper'),
                               str(base / 'restore-work')], capture_output=True, text=True)
    if restored.returncode == 0 or 'Device or resource busy' not in restored.stderr:
        break
    time.sleep(0.1)
assert restored.returncode == 0, restored
actual = manifest(mnt)
assert actual == expected, sorted(set(actual.items()) ^ set(expected.items()))[:10]
assert not (mnt / 'work/after-target.txt').exists()
print('PASS: restore reproduces exactly the checkpointed view', flush=True)
PY
TIMER_PID=
# WARN_ON/BUG/KASAN/list debugging. Lockdep is checked by
# test-dynamic-mount-table.sh, which drives every stack_lock dependency.
dmesg | grep -E "BUG:|KASAN|WARNING: CPU|general protection|list_add corruption|list_del corruption" && { echo "kernel warnings" >&2; exit 1; }
echo "retained references: PASS"
