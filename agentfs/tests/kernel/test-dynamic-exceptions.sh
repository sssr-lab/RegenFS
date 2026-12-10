#!/bin/bash
# Localized aggregate exceptions remain kernel-enforced PIN obligations.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
TOOLS=$(cd "$(dirname "$0")" && pwd)
BASE=$(mktemp -d /tmp/agentfs-exceptions.XXXXXX)
cleanup() {
	umount "$BASE/mnt" 2>/dev/null || true
	rm -rf "$BASE"
}
trap cleanup EXIT
mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar-work,mnt}
mount -t overlay overlay -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$BASE/mnt"
cc -O2 -Wall -Wextra -Werror "$TOOLS/agentfs-test-writer.c" -o "$BASE/writer"
cc -O2 -Wall -Wextra -Werror "$TOOLS/../../tools/agentfs-policy.c" -o "$BASE/agentfs-policy"

python3 - "$TOOLS" "$BASE" <<'PY'
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

tools, base = Path(sys.argv[1]), Path(sys.argv[2])
spec = importlib.util.spec_from_file_location('agentfs', tools / 'agentfs-test-api.py')
agentfs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agentfs)
root, writer, policy = base / 'mnt', base / 'writer', base / 'agentfs-policy'
api = agentfs.API(root)
api.enable(); api.writer_manifest(1, [writer]); api.writer_scope('begin', 1)
subprocess.run([writer, 'mkdir', root / 'build'], check=True)
subprocess.run([writer, 'write', root / 'build/a.o'], check=True)
subprocess.run([writer, 'write', root / 'build/b.o'], check=True)
api.writer_scope('end', 1)
subprocess.run([policy, 'add', '--subtree', 'build', root], check=True)
api.writer_scope('ack', 1)
assert (base / 'sidecar/build/a.o').exists()

# A foreign write to one singly-linked regular child remains localized.
api.writer_scope('begin', 2)
(root / 'build/a.o').write_bytes(b'foreign exact bytes\n')
api.writer_scope('end', 2)
parent = api.records()['build']
assert (parent['flags'] & agentfs.COMPLETE and
        not parent['flags'] & (agentfs.FOREIGN | agentfs.TAINTED)), parent
page = api.exceptions()
assert page.returned == 1, agentfs.as_dict(page)
exception = page.entries[0]
assert bytes(exception.path) == b'build/a.o' and exception.aggregate_root_id == parent['root_id']
cli_page = json.loads(subprocess.check_output(
    [policy, 'exceptions', '--cursor', '0', '--mount', root], text=True))
assert [item['path'] for item in cli_page['entries']] == ['build/a.o'], cli_page

# Repeated foreign mutation retains the exception ID but advances the sequence.
# A controller that races with that mutation must not commit either stale
# coordinate, and a PIN for a sibling must not discharge this obligation.
stale_id, stale_seq = exception.exception_id, exception.mutation_seq
(root / 'build/a.o').write_bytes(b'foreign updated bytes\n')
current = api.exceptions().entries[0]
assert current.exception_id == stale_id and current.mutation_seq > stale_seq
for sequence, number, request_id in (
        (stale_seq, current.exception_id, '00000000000000a1'),
        (current.mutation_seq, current.exception_id + 1, '00000000000000a2')):
    stale = subprocess.run([
        policy, 'batch', '--session', str(api.identity[0]),
        '--entry', 'pin', '--file', 'build/a.o',
        str(sequence), str(number), request_id, '--mount', root,
    ], capture_output=True, text=True)
    assert stale.returncode != 0, ('stale exception identity committed', sequence, number)
    assert 'Resource temporarily unavailable' in stale.stderr, stale.stderr
assert api.exceptions().returned == 1
subprocess.run([policy, 'pin', '--file', 'build/unrelated', root], check=True)
remaining = api.exceptions()
assert remaining.returned == 1 and remaining.entries[0].exception_id == stale_id

# Raw checkpoint must remain closed until the exact current child obligation
# is committed with its current ID and mutation sequence.
for part in ('blocked-upper', 'blocked-work'):
    (base / part).mkdir()
blocked = subprocess.run(['agentfs-checkpoint', root, base / 'blocked-upper',
                          base / 'blocked-work', base / 'upper'])
assert blocked.returncode != 0, 'uncovered exception crossed save guard'

accepted = json.loads(subprocess.check_output([
    policy, 'batch', '--session', str(api.identity[0]),
    '--entry', 'pin', '--file', 'build/a.o',
    str(current.mutation_seq), str(current.exception_id),
    '00000000000000a3', '--mount', root,
], text=True))
assert [item['result'] for item in accepted['results']] == [1], accepted
assert api.exceptions().returned == 0
assert (base / 'upper/build/a.o').read_bytes() == b'foreign updated bytes\n'

for part in ('next-upper', 'next-work'):
    (base / part).mkdir()
generation = int(subprocess.check_output(
    ['agentfs-checkpoint', root, base / 'next-upper', base / 'next-work', base / 'upper']))
cut = api.call(23, agentfs.RecoveryDescriptor(generation=generation))

# A next-interval exception created after publication must survive ACK.
(root / 'build/b.o').write_bytes(b'late foreign bytes\n')
late = api.exceptions()
assert late.returned == 1 and bytes(late.entries[0].path) == b'build/b.o'
ack = api.boundary_ack(generation)
assert (ack.mutation_seq, ack.health_seq) == (cut.mutation_seq, cut.health_seq)
after = api.exceptions()
assert after.returned == 1 and after.entries[0].exception_id == late.entries[0].exception_id
print('aggregate exceptions: PASS', flush=True)
PY

# Boundary coverage for the per-aggregate exception cap. Each mount has a
# distinct policy session so limit-1, limit, and overflow cannot contaminate
# one another. Overflow must install the observable whole-parent fallback.
for COUNT in 63 64 65; do
	CASE="$BASE/limit-$COUNT"
	mkdir -p "$CASE"/{lower,upper,work,sidecar,sidecar-work,mnt}
	mount -t overlay overlay -o "lowerdir=$CASE/lower,upperdir=$CASE/upper,workdir=$CASE/work,sidecar=$CASE/sidecar,sidecar_workdir=$CASE/sidecar-work" "$CASE/mnt"
	python3 - "$TOOLS" "$CASE" "$BASE/writer" "$BASE/agentfs-policy" "$COUNT" <<'PY'
import importlib.util
from pathlib import Path
import subprocess
import sys

tools, case, writer, policy, raw_count = sys.argv[1:]
case, writer, policy, count = Path(case), Path(writer), Path(policy), int(raw_count)
spec = importlib.util.spec_from_file_location('agentfs', Path(tools) / 'agentfs-test-api.py')
agentfs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agentfs)
root = case / 'mnt'
api = agentfs.API(root)
api.enable(); api.writer_manifest(1, [writer]); api.writer_scope('begin', 1)
subprocess.run([writer, 'mkdir', root / 'aggregate'], check=True)
subprocess.run([writer, 'many', root / 'aggregate', '65'], check=True)
api.writer_scope('end', 1)
subprocess.run([policy, 'add', '--subtree', 'aggregate', root], check=True)
api.writer_scope('ack', 1)
for number in range(count):
    (root / f'aggregate/item-{number}').write_bytes(f'foreign-{number}\n'.encode())
exceptions = api.exception_records()
parent = api.records()['aggregate']
if count <= 64:
    assert len(exceptions) == count, (count, len(exceptions), parent)
    assert not parent['flags'] & agentfs.PRESERVE_RANGE, parent
else:
    assert len(exceptions) == 64, (count, len(exceptions), parent)
    assert parent['flags'] & agentfs.PRESERVE_RANGE, parent
    for part in ('blocked-upper', 'blocked-work'):
        (case / part).mkdir()
    blocked = subprocess.run([
        'agentfs-checkpoint', root, case / 'blocked-upper',
        case / 'blocked-work', case / 'upper',
    ])
    assert blocked.returncode != 0, 'overflow fallback crossed save guard'
    subprocess.run([policy, 'pin', '--subtree', 'aggregate', root], check=True)
    assert not api.exception_records(), 'parent PIN left child obligations live'
    assert not api.records()['aggregate']['flags'] & agentfs.PRESERVE_RANGE
print(f'exception boundary {count}: PASS', flush=True)
PY
	umount "$CASE/mnt"
done
