#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# OVL_IOC_SWITCH_STACK names every lower layer in its payload. A stack of
# OVL_MAX_STACK lower layers must fit, whatever the path length, and give the
# selected view exactly; more layers, a larger payload or an inconsistent
# header stay refused and leave the mounted stack as it was.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
if [ -z "${AGENTFS_SWITCH_LIMIT_PRIVATE_NS:-}" ]; then
    exec env AGENTFS_SWITCH_LIMIT_PRIVATE_NS=1 unshare --mount --propagation private bash "$0" "$@"
fi
BASE=""
cleanup() {
    [ -n "$BASE" ] || return 0
    for m in "$BASE/mnt" "$BASE/fs"; do
        if mountpoint -q "$m"; then umount "$m" || umount -l "$m"; fi
    done
    rm -rf -- "$BASE"
    BASE=""
}
trap cleanup EXIT
mkdir -p /mnt/fs
BASE=$(mktemp -d /mnt/fs/agentfs-switch-limit.XXXXXXXX)
mkdir -p "$BASE/fs" "$BASE/mnt"
truncate -s 2G "$BASE/img"
mkfs.ext4 -q -F "$BASE/img"
mount -o loop "$BASE/img" "$BASE/fs"
mkdir -p "$BASE/fs/lower" "$BASE/fs/upper" "$BASE/fs/work"
printf 'mounted\n' > "$BASE/fs/lower/kept"
mount -t overlay switch-limit -o \
    "lowerdir=$BASE/fs/lower,upperdir=$BASE/fs/upper,workdir=$BASE/fs/work" "$BASE/mnt"

python3 - "$BASE" <<'PY'
import errno, fcntl, os, struct, subprocess, sys
from pathlib import Path

base = Path(sys.argv[1])
fs, mount = base / 'fs', base / 'mnt'
OLD_LIMIT = 4096 * 4          # the limit a stack of about 135 layers ran into
MAX_STACK = 500               # OVL_MAX_STACK
PATH_MAX = 4096
LIMIT = (MAX_STACK + 2) * PATH_MAX
REQUEST = (3 << 30) | (32 << 16) | (0xF5 << 8) | 1
serial = [0]


def fresh_pair():
    serial[0] += 1
    upper, work = fs / ('s%d' % serial[0]), fs / ('sw%d' % serial[0])
    upper.mkdir()
    work.mkdir()
    return upper, work


def call(upper, work, lower, *, payload=None, lengths=None):
    paths = [os.fsencode(str(p)) + b'\0' for p in (upper, work)] + [lower + b'\0']
    lengths = lengths or [len(p) for p in paths]
    payload = sum(lengths) if payload is None else payload
    buf = bytearray(struct.pack('=QQIIII', 0, 0, *lengths, payload) + b''.join(paths))
    fd = os.open(mount, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.ioctl(fd, REQUEST, buf, True)
    finally:
        os.close(fd)
    return struct.unpack_from('=Q', buf, 8)[0], sum(lengths)


def lower_string(layers):
    return b':'.join(os.fsencode(str(p)) for p in layers)


def layer_dir(k, length):
    # One lower layer whose absolute path has exactly this length.
    prefix = str(fs / 'layers') + '/l%d-' % k
    path = Path(prefix + 'x' * (length - len(prefix)))
    assert len(str(path)) == length
    return path


def make_layers(count, length):
    # layers[0] is the top: every layer has its own file and overrides "top".
    layers = []
    (fs / 'layers').mkdir(exist_ok=True)
    for k in range(count):
        path = layer_dir(k, length)
        path.mkdir(exist_ok=True)
        (path / ('only%d' % k)).write_text('%d\n' % k)
        (path / 'top').write_text('%d\n' % k)
        layers.append(path)
    return layers


def view():
    return sorted(os.listdir(mount)), (mount / 'top').read_text() if (mount / 'top').exists() else None


def check_view(count):
    names, top = view()
    want = sorted(['top'] + ['only%d' % k for k in range(count)])
    assert names == want, 'view differs at %d layers: %d names, want %d' % (count, len(names), len(want))
    assert top == '0\n', 'the top layer does not win at %d layers: %r' % (count, top)
    # A name in the deepest layer resolves through the whole stack.
    assert (mount / ('only%d' % (count - 1))).read_text() == '%d\n' % (count - 1)


def refused(expected, what, *args, **kwargs):
    before = view()
    try:
        call(*args, **kwargs)
    except OSError as error:
        assert error.errno == expected, '%s: errno %s, want %s' % (what, errno.errorcode.get(error.errno), errno.errorcode[expected])
    else:
        raise SystemExit('FAIL: %s was accepted' % what)
    assert view() == before, '%s changed the mounted view' % what
    print('PASS refused (%s): %s' % (errno.errorcode[expected], what))


def accepted(count, length, what):
    layers = make_layers(count, length)
    upper, work = fresh_pair()
    generation, payload = call(upper, work, lower_string(layers))
    check_view(count)
    (mount / 'written').write_text('after the switch\n')
    assert (upper / 'written').read_text() == 'after the switch\n', 'a write did not reach the new upper'
    (mount / 'written').unlink()
    print('PASS %s: %d layers, %d payload bytes, generation %d' % (what, count, payload, generation))
    return layers, upper, payload


# Below and above the former limit, with DeltaFS-core's path length.
LENGTH = 118     # 119 bytes per layer with its separator
fixed = len(os.fsencode(str(fs / 's999'))) + len(os.fsencode(str(fs / 'sw999'))) + 2
below = (OLD_LIMIT - fixed) // (LENGTH + 1)
layers, _, payload = accepted(below, LENGTH, 'below the former limit')
assert payload <= OLD_LIMIT, payload
layers, _, payload = accepted(below + 1, LENGTH, 'above the former limit')
assert payload > OLD_LIMIT, payload
accepted(below + 3, LENGTH, 'above the former limit')

# OVL_MAX_STACK lower layers, and the same stack again after a checkpoint over it.
layers, upper, payload = accepted(MAX_STACK, LENGTH, 'OVL_MAX_STACK')
(mount / 'after').write_text('frozen\n')
frozen = upper
upper2, work2 = fs / 'cu', fs / 'cw'
upper2.mkdir()
work2.mkdir()
subprocess.run(['agentfs-checkpoint', str(mount), str(upper2), str(work2), str(frozen)], check=True, stdout=subprocess.DEVNULL)
assert (mount / 'after').read_text() == 'frozen\n'
(mount / 'after').unlink()
upper3, work3 = fresh_pair()
call(upper3, work3, lower_string(layers))
check_view(MAX_STACK)
print('PASS a checkpoint over OVL_MAX_STACK layers, and a switch back')

# The whole mount line is shown, however long.
line = [l for l in open('/proc/self/mountinfo') if ' %s ' % mount in l][0]
missing = [p for p in layers if str(p) not in line]
assert not missing, 'mountinfo misses %d lower paths' % len(missing)
print('PASS mountinfo names all %d layers in a line of %d bytes' % (MAX_STACK, len(line)))

# More lower layers than OVL_MAX_STACK, with paths too short for the byte limit
# to matter: the layer count is its own limit.
short = []
(fs / 'n').mkdir()
for k in range(MAX_STACK + 1):
    path = fs / 'n' / str(k)
    path.mkdir()
    short.append(path)
upper, work = fresh_pair()
lower = lower_string(short)
assert len(lower) < LIMIT
refused(errno.EINVAL, 'OVL_MAX_STACK + 1 lower layers', upper, work, lower)
call(upper, work, lower_string(short[:MAX_STACK]))
assert sorted(os.listdir(mount)) == [], 'the short layers hold no name'
print('PASS OVL_MAX_STACK short lower layers')
upper, work = fresh_pair()
call(upper, work, lower_string(layers))
check_view(MAX_STACK)

# Payload bytes: the largest legal payload (empty paths between colons are
# skipped), one byte more, and an inconsistent header.
upper, work = fresh_pair()
head = len(os.fsencode(str(upper))) + len(os.fsencode(str(work))) + 3
one = lower_string(layers[:1])
call(upper, work, one + b':' * (LIMIT - head - len(one)))
names, top = view()
assert names == ['only0', 'top'] and top == '0\n', names
print('PASS the largest payload, %d bytes' % LIMIT)
upper, work = fresh_pair()
head = len(os.fsencode(str(upper))) + len(os.fsencode(str(work))) + 3
refused(errno.EINVAL, 'a payload one byte over the limit', upper, work, one + b':' * (LIMIT + 1 - head - len(one)))
lengths = [len(os.fsencode(str(upper))) + 1, len(os.fsencode(str(work))) + 1, len(one) + 1]
refused(errno.EINVAL, 'a payload length that is not the sum of the paths', upper, work, one,
        payload=sum(lengths) + 1, lengths=lengths)
refused(errno.ENAMETOOLONG, 'a lower path over PATH_MAX', upper, work, b'/' + b'x' * PATH_MAX)

# An empty path between colons is skipped; colons alone name no layer.
upper, work = fresh_pair()
call(upper, work, os.fsencode(str(layers[0])) + b'::' + os.fsencode(str(layers[1])) + b':')
names, top = view()
assert names == ['only0', 'only1', 'top'] and top == '0\n', names
print('PASS empty paths between colons are skipped')
upper, work = fresh_pair()
refused(errno.EINVAL, 'a lower string of colons only', upper, work, b'::::')
PY

# Once the overlay is unmounted nothing may hold the layers' filesystem: a path
# reference or a layer mount leaked by the switches keeps it busy or bound.
umount "$BASE/mnt"
if ! umount "$BASE/fs"; then
    echo "FAIL: the layers' filesystem stays busy once the overlay is unmounted"
    exit 1
fi
for _ in $(seq 100); do
    [ -z "$(losetup -j "$BASE/img")" ] && break
    sleep 0.1
done
if [ -n "$(losetup -j "$BASE/img")" ]; then
    echo "FAIL: the layers' filesystem stays bound after unmount: a layer mount leaked"
    exit 1
fi
echo "PASS: every switched layer mount and path reference was released"
