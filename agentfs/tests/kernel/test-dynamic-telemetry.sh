#!/bin/bash
# Bounded per-scope telemetry is independent of evidence/admission capacity.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
TOOLS=$(cd "$(dirname "$0")" && pwd)
BASE=$(mktemp -d /tmp/agentfs-agentfs-telemetry.XXXXXX)
cleanup() { umount "$BASE/mnt" 2>/dev/null || true; rm -rf "$BASE"; }
trap cleanup EXIT
mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar_work,mnt}
mount -t overlay overlay -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work" "$BASE/mnt"
cc -O2 -Wall -Wextra -Werror "$TOOLS/agentfs-test-writer.c" -o "$BASE/writer"
python3 - "$TOOLS" "$BASE" "${AGENTFS_POLICY_BIN:-agentfs-policy}" <<'PY'
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
spec=importlib.util.spec_from_file_location('agentfs',Path(sys.argv[1])/'agentfs-test-api.py')
agentfs=importlib.util.module_from_spec(spec);spec.loader.exec_module(agentfs)
base=Path(sys.argv[2]); root=base/'mnt'; policy=sys.argv[3]
a=agentfs.API(root);a.enable();a.writer_manifest(1,[base/'writer']);a.writer_scope('begin',1)
def telemetry(cursor=0):
    return json.loads(subprocess.check_output([policy,'telemetry','--cursor',str(cursor),str(root)]))
empty=telemetry(); assert empty['totals']==dict(total=0,producer=0,foreign=0,unresolved=0),empty
for i in range(65):
    subprocess.run([str(base/'writer'),'mkdir',str(root/f'bucket-{i}')],check=True)
    subprocess.run([str(base/'writer'),'write',str(root/f'bucket-{i}/data')],check=True)
(root/'root-note').write_text('foreign')
page=telemetry(); assert page['nr_buckets']==64,page
assert page['unrepresented']['producer']>0,page
assert page['root_files']['foreign']>0,page
assert page['totals']['total']==page['totals']['producer']+page['totals']['foreign'],page
names=set(); cursor=0
while True:
    p=telemetry(cursor)
    for b in p['buckets']:
        assert b['name'] not in names,b
        names.add(b['name'])
        assert b['counts']['producer']>0 and b['counts']['foreign']==0,b
    if not p['buckets']: break
    assert p['next_cursor']>cursor,p
    cursor=p['next_cursor']
assert len(names)==64 and 'bucket-64' not in names,names
assert not a.caps().status&1,'telemetry overflow must not disable admission'
a.writer_scope('end',1)
subprocess.run([policy, 'add', '--subtree', 'bucket-0', root], check=True)
assert (base/'sidecar/bucket-0/data').read_bytes() == b'producer\n'
a.writer_scope('ack',1)
a.writer_scope('begin',2)

# A path deeper than the bounded resolver can represent is counted explicitly,
# fences new admission, and cannot be mistaken for a harmless bucket overflow.
deep = root
for i in range(65):
    deep /= f'd{i}'
    subprocess.run([str(base/'writer'), 'mkdir', str(deep)], check=True)
unresolved = telemetry()
assert unresolved['totals']['unresolved'] > 0, unresolved
assert unresolved['unresolved_paths']['unresolved'] > 0, unresolved
assert a.caps().status&1,'unresolved path failed to fence admission'
denied = subprocess.run(
    [policy, 'add', '--subtree', 'deep-unresolved', root],
    capture_output=True, text=True)
assert denied.returncode != 0,'unresolved telemetry still authorized ADD'
assert (base/'sidecar/bucket-0/data').read_bytes() == b'producer\n'
a.writer_scope('end',2);sealed=telemetry()
(root/'bucket-0/data').write_text('foreign after scope')
assert telemetry()==sealed,'sealed result changed after END'
a.writer_scope('ack',2);a.writer_scope('begin',3)
assert telemetry()['totals']['total']==0,'next scope did not reset totals'
a.writer_scope('end',3);a.writer_scope('ack',3)
print('PASS: bucket saturation, unresolved-path fence, paging, sealed result, next-scope reset')
PY
