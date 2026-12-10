#!/bin/bash
# Deterministic first-birth publication ordering and non-birth instantiation.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
TOOLS=$(cd "$(dirname "$0")" && pwd)
BASE=$(mktemp -d /tmp/agentfs-birth.XXXXXX)
PAUSE=/sys/module/overlay/parameters/agentfs_birth_pause_ms
cleanup() {
	if [ -e "$PAUSE" ]; then echo 0 > "$PAUSE"; fi
	umount "$BASE/mnt" 2>/dev/null || true
	rm -rf "$BASE"
}
trap cleanup EXIT

test -w "$PAUSE" || {
	echo "RegenFS deterministic birth pause is unavailable" >&2
	exit 1
}
mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar-work,mnt}
mount -t overlay overlay -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$BASE/mnt"
cc -O2 -Wall -Wextra -Werror "$TOOLS/agentfs-test-writer.c" -o "$BASE/writer"

python3 - "$TOOLS" "$BASE" "$PAUSE" <<'PY'
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import time

tools, base, pause = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
spec = importlib.util.spec_from_file_location('agentfs', tools / 'agentfs-test-api.py')
agentfs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agentfs)
root, writer = base / 'mnt', base / 'writer'
api = agentfs.API(root)
api.enable()
api.writer_manifest(1, [writer])
api.writer_scope('begin', 1)

def wait_published(path):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.01)
    raise AssertionError(f'creator never published {path}')

def record(path):
    value = api.records().get(path)
    assert value is not None, (path, api.records())
    return value

# Removing or moving pre-publication birth evidence makes this foreign write
# run while no matching record exists; the later producer write then appears clean.
pause.write_text('3000')
creator = subprocess.Popen([writer, 'write', root / 'atomic-file'])
wait_published(root / 'atomic-file')
(root / 'atomic-file').write_bytes(b'foreign-window\n')
assert creator.wait(timeout=5) == 0
r = record('atomic-file')
assert r['flags'] & (agentfs.FOREIGN | agentfs.TAINTED) == (agentfs.FOREIGN | agentfs.TAINTED), r
assert (root / 'atomic-file').read_bytes().startswith(b'foreign-window\n'), 'producer hid foreign prefix'

# A new directory must have aggregate evidence before a foreign task can lock
# it and publish an otherwise unobserved child.
pause.write_text('3000')
creator = subprocess.Popen([writer, 'mkdir', root / 'atomic-dir'])
wait_published(root / 'atomic-dir')
(root / 'atomic-dir/foreign-child').write_bytes(b'foreign child\n')
assert creator.wait(timeout=5) == 0
r = record('atomic-dir')
assert r['flags'] & (agentfs.FOREIGN | agentfs.TAINTED) == (agentfs.FOREIGN | agentfs.TAINTED), r
assert not r['flags'] & agentfs.COMPLETE, r

# ovl_instantiate() also serves hardlinks and O_TMPFILE. Neither may consume
# the genuine-birth pause or manufacture a birth record for the alias/tmpfile.
(root / 'link-source').write_bytes(b'foreign source\n')
pause.write_text('3000')
subprocess.run([writer, 'link', root / 'link-source', root / 'link-name'], check=True)
assert pause.read_text().strip() == '3000', 'hardlink consumed genuine-birth pause'
link_record = record('link-name')
assert not link_record['flags'] & agentfs.BORN, link_record
assert link_record['incarnation'] == 0 and link_record['birth_scope'] == 0, link_record
pause.write_text('3000')
subprocess.run([writer, 'tmpfile', root], check=True)
assert pause.read_text().strip() == '3000', 'tmpfile consumed genuine-birth pause'
pause.write_text('0')

api.writer_scope('end', 1)
print('first-birth atomicity: PASS', flush=True)
PY
