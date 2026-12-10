#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Layers a pivot discards are released after one RCU grace period, not one per
# layer: a restore that pops many layers (RegenFS) and a switch that replaces
# a deep stack (DeltaFS-core) take about as long as shallow ones. Both still
# give the selected view exactly and release every discarded layer mount and
# path: each side keeps its layers on its own loop-backed filesystem, which
# must unmount and detach once the overlay is gone.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
[ "$(uname -m)" = x86_64 ] || exit 77   # membarrier syscall number below
# Mount in a private mount namespace: no other namespace receives a copy of
# the test's mounts, so unmounting the layers' filesystem below depends only
# on the overlay's own references.
if [ -z "${AGENTFS_RELEASE_PRIVATE_NS:-}" ]; then
    exec env AGENTFS_RELEASE_PRIVATE_NS=1 unshare --mount --propagation private bash "$0" "$@"
fi
DEPTH=${AGENTFS_RELEASE_DEPTH:-40}
BASE=""
cleanup() {
    [ -n "$BASE" ] || return 0
    for m in "$BASE/mnt-a" "$BASE/mnt-b" "$BASE/fs/a" "$BASE/fs/b"; do
        if mountpoint -q "$m"; then umount "$m" || umount -l "$m"; fi
    done
    rm -rf -- "$BASE"
    BASE=""
}
trap cleanup EXIT
mkdir -p /mnt/fs
BASE=$(mktemp -d /mnt/fs/agentfs-pivot-release.XXXXXXXX)
mkdir -p "$BASE/fs/a" "$BASE/fs/b" "$BASE/mnt-a" "$BASE/mnt-b"
for side in a b; do
    truncate -s 1G "$BASE/img-$side"
    mkfs.ext4 -q -F "$BASE/img-$side"
    mount -o loop "$BASE/img-$side" "$BASE/fs/$side"
    mkdir -p "$BASE/fs/$side"/{lower,upper,work}
    printf 'lower %s\n' "$side" > "$BASE/fs/$side/lower/kept"
    mount -t overlay "pivot-release-$side" -o \
        "lowerdir=$BASE/fs/$side/lower,upperdir=$BASE/fs/$side/upper,workdir=$BASE/fs/$side/work" "$BASE/mnt-$side"
done

python3 - "$BASE" "$DEPTH" <<'PY'
import ctypes, fcntl, hashlib, os, stat, statistics, struct, subprocess, sys, time
from pathlib import Path

base, depth = Path(sys.argv[1]), int(sys.argv[2])
fs = base / 'fs'


def iowr(nr, size):
    return (3 << 30) | (size << 16) | (0xF5 << 8) | nr


def ioctl_ns(mount, request, buf):
    fd = os.open(mount, os.O_RDONLY | os.O_DIRECTORY)
    try:
        start = time.monotonic_ns()
        fcntl.ioctl(fd, request, buf, True)
        return time.monotonic_ns() - start
    finally:
        os.close(fd)


def restore(mount, gen, upper, work):
    upper.mkdir(); work.mkdir()
    u, w = os.fsencode(upper) + b'\0', os.fsencode(work) + b'\0'
    buf = bytearray(struct.pack('=QQQIIII', 0, gen, 0, len(u), len(w), len(u) + len(w), 0) + u + w)
    return ioctl_ns(mount, iowr(3, 40), buf)


def switch(mount, upper, work, lowers):
    upper.mkdir(); work.mkdir()
    paths = [os.fsencode(str(p)) + b'\0' for p in (upper, work, ':'.join(map(str, lowers)))]
    lengths = [len(p) for p in paths]
    buf = bytearray(struct.pack('=QQIIII', 0, 0, *lengths, sum(lengths)) + b''.join(paths))
    return ioctl_ns(mount, iowr(1, 32), buf)


def checkpoint(mount, upper, work, frozen):
    upper.mkdir(); work.mkdir()
    out = subprocess.check_output(['agentfs-checkpoint', str(mount), str(upper), str(work), str(frozen)], text=True)
    return int(out.split()[-1])


def tree(root):
    seen = {}
    for directory, dirs, files in os.walk(root):
        for name in dirs + files:
            path = os.path.join(directory, name)
            st = os.lstat(path)
            if stat.S_ISREG(st.st_mode):
                with open(path, 'rb') as data:
                    seen[os.path.relpath(path, root)] = ('file', st.st_mode, hashlib.sha256(data.read()).hexdigest())
            elif stat.S_ISLNK(st.st_mode):
                seen[os.path.relpath(path, root)] = ('link', os.readlink(path))
            else:
                seen[os.path.relpath(path, root)] = ('other', st.st_mode)
    return seen


def grace_ms():
    # membarrier(MEMBARRIER_CMD_GLOBAL) is one synchronize_rcu().
    libc = ctypes.CDLL(None, use_errno=True)
    samples = []
    for _ in range(7):
        start = time.monotonic_ns()
        if libc.syscall(324, 1, 0, 0) != 0:
            raise SystemExit('membarrier(MEMBARRIER_CMD_GLOBAL) failed: errno %d' % ctypes.get_errno())
        samples.append((time.monotonic_ns() - start) / 1e6)
    return statistics.median(samples)


def edit(mount, k):
    (mount / 'f').write_text('generation %d\n' % k)
    (mount / ('k%d' % k)).write_text('%d\n' % k)
    if k % 3 == 0:
        (mount / ('k%d' % (k - 1))).unlink()
        os.symlink('k%d' % k, mount / ('link%d' % k))


# RegenFS: OVL_IOC_RESTORE pops the current upper and the newer checkpoints.
side, mount = fs / 'a', base / 'mnt-a'
views, gens, frozen = {}, [], side / 'upper'
for k in range(1, depth + 1):
    edit(mount, k)
    views[k] = tree(mount)
    gens.append(checkpoint(mount, side / ('u%d' % k), side / ('w%d' % k), frozen))
    frozen = side / ('u%d' % k)
(mount / 'discarded').write_text('after the last checkpoint\n')
gp = grace_ms()
shallow = restore(mount, gens[depth - 2], side / 'r1', side / 'rw1')      # pops 2 layers
assert tree(mount) == views[depth - 1], 'shallow restore view differs'
(mount / 'discarded').write_text('after the shallow restore\n')
deep = restore(mount, gens[0], side / 'r2', side / 'rw2')                 # pops depth-1 layers
assert tree(mount) == views[1], 'deep restore view differs'

# DeltaFS-core: OVL_IOC_SWITCH_STACK releases every layer of the old stack.
side, mount = fs / 'b', base / 'mnt-b'
(mount / 'f').write_text('base\n')
view = tree(mount)
checkpoint(mount, side / 'u1', side / 'w1', side / 'upper')
(mount / 'discarded').write_text('1\n')
target = [side / 'upper', side / 'lower']
switch_shallow = switch(mount, side / 's1', side / 'sw1', target)          # releases 3 layers
assert tree(mount) == view, 'shallow switch view differs'
frozen = side / 's1'
for k in range(1, depth + 1):
    edit(mount, k)
    checkpoint(mount, side / ('v%d' % k), side / ('vw%d' % k), frozen)
    frozen = side / ('v%d' % k)
(mount / 'discarded').write_text('2\n')
switch_deep = switch(mount, side / 's2', side / 'sw2', target)             # releases depth+3 layers
assert tree(mount) == view, 'deep switch view differs'

ms = lambda ns: ns / 1e6
print('grace period %.1f ms; restore popping 2 / %d layers %.1f / %.1f ms; '
      'switch releasing 3 / %d layers %.1f / %.1f ms'
      % (gp, depth - 1, ms(shallow), ms(deep), depth + 3, ms(switch_shallow), ms(switch_deep)))
# One grace period per discarded layer would add about (extra layers) x gp.
for name, extra, delta in (('restore', depth - 3, ms(deep - shallow)),
                           ('switch', depth, ms(switch_deep - switch_shallow))):
    limit = extra * gp / 4
    if delta >= limit:
        raise SystemExit('FAIL: %s releasing %d more layers took %.1f ms longer (limit %.1f ms, '
                         'a quarter grace period per layer): one grace period per layer'
                         % (name, extra, delta, limit))
print('PASS: views exact; release time does not grow by a grace period per layer')
PY

# Once the overlay is unmounted nothing may hold the layers' filesystem: a
# leaked path reference keeps its mount busy, and a leaked private layer mount
# keeps the filesystem alive, so the loop device (autoclear) stays bound.
for side in a b; do
    what=restore; [ $side = b ] && what=switch
    umount "$BASE/mnt-$side"
    if ! umount "$BASE/fs/$side"; then
        echo "FAIL: after $what, the layers' filesystem stays busy once the overlay is unmounted: a path reference leaked"
        exit 1
    fi
    for _ in $(seq 100); do
        [ -z "$(losetup -j "$BASE/img-$side")" ] && break
        sleep 0.1
    done
    if [ -n "$(losetup -j "$BASE/img-$side")" ]; then
        echo "FAIL: after $what, the layers' filesystem stays bound after unmount: a layer mount leaked"
        exit 1
    fi
done
echo "PASS: every discarded layer mount and path reference was released"
