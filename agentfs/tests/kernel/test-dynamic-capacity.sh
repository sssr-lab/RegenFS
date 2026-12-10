#!/bin/bash
# Real optional-history exhaustion and protected-route capacity. No mocks.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
TOOLS=$(cd "$(dirname "$0")" && pwd)
BASE=$(mktemp -d /tmp/agentfs-agentfs-capacity.XXXXXX)
POLICY_BIN=${AGENTFS_POLICY_BIN:-agentfs-policy}
cleanup() { umount "$BASE/mnt" 2>/dev/null || true; rm -rf "$BASE"; }
trap cleanup EXIT
mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar_work,mnt}
mount -t overlay overlay -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work" "$BASE/mnt"
cc -O2 -Wall -Wextra -Werror "$TOOLS/agentfs-test-writer.c" -o "$BASE/writer"
python3 - "$TOOLS" "$BASE" "$POLICY_BIN" <<'PY'
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
spec=importlib.util.spec_from_file_location('agentfs', Path(sys.argv[1])/'agentfs-test-api.py')
agentfs=importlib.util.module_from_spec(spec)
spec.loader.exec_module(agentfs)
base=Path(sys.argv[2]); mount=base/'mnt'; policy=sys.argv[3]
a=agentfs.API(mount)
# Storage-control route reservation is independent of optional discovery.
for i in range(128):
    root=mount/f'route-{i}'
    root.mkdir()
    (root/'data').write_text(str(i))
    subprocess.run([policy,'add','--subtree',root.name,str(mount)],check=True,stdout=subprocess.DEVNULL)
extra=mount/'route-128';extra.mkdir();(extra/'data').write_text('persistent')
p=subprocess.run([policy,'add','--subtree',extra.name,str(mount)],capture_output=True,text=True)
assert p.returncode != 0 and 'No space left on device' in p.stderr, p
assert (base/'upper/route-128/data').read_text() == 'persistent'
# A whole-root PIN must replace the existing route in place at saturation.
subprocess.run([policy,'pin','--subtree','route-0',str(mount)],check=True,stdout=subprocess.DEVNULL)
assert (base/'upper/route-0/data').read_text() == '0'
assert not (base/'sidecar/route-0/data').exists()
print('PASS: 128/129 routes and in-place mandatory PIN',flush=True)
PY
umount "$BASE/mnt"
# Use distinct backing trees so observation starts fresh, with no inherited
# evidence. Root-level files cannot collapse into a fresh-directory summary.
mkdir -p "$BASE"/{optional-lower,optional-upper,optional-work,optional-sidecar,optional-sidecar-work}
mount -t overlay overlay -o "lowerdir=$BASE/optional-lower,upperdir=$BASE/optional-upper,workdir=$BASE/optional-work,sidecar=$BASE/optional-sidecar,sidecar_workdir=$BASE/optional-sidecar-work" "$BASE/mnt"
python3 - "$TOOLS" "$BASE" "$POLICY_BIN" <<'PY'
import importlib.util
from pathlib import Path
import subprocess
import sys
spec=importlib.util.spec_from_file_location('agentfs', Path(sys.argv[1])/'agentfs-test-api.py')
agentfs=importlib.util.module_from_spec(spec);spec.loader.exec_module(agentfs)
base=Path(sys.argv[2]);a=agentfs.API(base/'mnt');policy=sys.argv[3]
a.enable();a.writer_manifest(1,[base/'writer']);a.writer_scope('begin',1)
subprocess.run([str(base/'writer'),'mkdir',str(base/'mnt/protected')],check=True)
subprocess.run([str(base/'writer'),'write',str(base/'mnt/protected/data')],check=True)
a.writer_scope('end',1)
subprocess.run([policy,'add','--subtree','protected',str(base/'mnt')],check=True,stdout=subprocess.DEVNULL)
a.writer_scope('ack',1);a.writer_scope('begin',2)
budget=a.caps()
subprocess.run([str(base/'writer'),'many',str(base/'mnt'),str(budget.optional_max+1)],check=True)
caps=a.caps()
assert caps.status & 1, agentfs.as_dict(caps)
assert caps.nr_optional <= caps.optional_max, agentfs.as_dict(caps)
assert caps.optional_allocated <= caps.optional_budget, agentfs.as_dict(caps)
assert caps.protected_allocated <= caps.protected_budget, agentfs.as_dict(caps)
assert not any(r['flags'] & agentfs.COMPLETE for r in a.records().values()
               if not r['flags'] & agentfs.PROTECTED)
a.writer_scope('end',2);a.writer_scope('ack',2)
(base/'mnt/protected/data').write_text('foreign after exhaustion')
r=a.records()['protected']
assert r['flags'] & (agentfs.PROTECTED|agentfs.COMPLETE) == agentfs.PROTECTED|agentfs.COMPLETE,r
assert not r['flags'] & (agentfs.FOREIGN|agentfs.TAINTED),r
exceptions=a.exception_records()
assert len(exceptions) == 1 and next(iter(exceptions.values()))['path'] == 'protected/data',exceptions
subprocess.run([policy,'pin','--subtree','protected',str(base/'mnt')],check=True,stdout=subprocess.DEVNULL)
assert not a.exception_records(), 'covering committed PIN did not discharge exception'
assert (base/'optional-upper/protected/data').read_text() == 'foreign after exhaustion'
a.writer_scope('begin',3)
assert a.caps().status & 1, 'admission-disabled marker vanished across scope gap'
a.writer_scope('end',3);a.writer_scope('ack',3)
print('PASS: optional exhaustion disables admission, bounds allocation, and remains sticky')
PY
umount "$BASE/mnt"
# A producer's publishing rename (kernel patch 0007) after optional history is
# exhausted: the table cannot record the temporary file and the capacity gap
# took completeness from every optional record, so no rename can be proven.
mkdir -p "$BASE"/{publish-lower,publish-upper,publish-work,publish-sidecar,publish-sidecar-work}
mount -t overlay overlay -o "lowerdir=$BASE/publish-lower,upperdir=$BASE/publish-upper,workdir=$BASE/publish-work,sidecar=$BASE/publish-sidecar,sidecar_workdir=$BASE/publish-sidecar-work" "$BASE/mnt"
python3 - "$TOOLS" "$BASE" "$POLICY_BIN" <<'PY'
import importlib.util
from pathlib import Path
import subprocess
import sys
spec=importlib.util.spec_from_file_location('agentfs', Path(sys.argv[1])/'agentfs-test-api.py')
agentfs=importlib.util.module_from_spec(spec);spec.loader.exec_module(agentfs)
base=Path(sys.argv[2]);mount=base/'mnt';policy=sys.argv[3];writer=str(base/'writer')
a=agentfs.API(mount);a.enable();a.writer_manifest(1,[base/'writer']);a.writer_scope('begin',1)
subprocess.run([writer,'write',str(mount/'output')],check=True)
a.writer_scope('end',1)
subprocess.run([policy,'add','--file','output',str(mount)],check=True,stdout=subprocess.DEVNULL)
a.writer_scope('ack',1);a.writer_scope('begin',2)
subprocess.run([writer,'many',str(mount),str(a.caps().optional_max+1)],check=True)
assert a.caps().status & 1, agentfs.as_dict(a.caps())
# A new name published at exhaustion is not admitted and stays in the upper layer.
subprocess.run([writer,'publish',str(mount/'x.tmp'),str(mount/'x')],check=True)
# Onto the admitted name the rename cannot publish. A producer's rename onto
# an admitted exact-file route moves into the sidecar all the same, so no
# temporary file stays; the route is ambiguous and needs the PIN that moves
# the object back before the next checkpoint.
subprocess.run([writer,'publish',str(mount/'output.tmp'),str(mount/'output')],check=True)
a.writer_scope('end',2)
p=subprocess.run([policy,'add','--file','x',str(mount)],capture_output=True,text=True)
assert p.returncode != 0, p
assert (base/'publish-upper/x').read_bytes() == b'published\n', 'unadmitted name left the upper layer'
assert not (base/'publish-sidecar/x').exists(), 'unadmitted name entered the sidecar'
r=a.records()['output']
assert r['flags'] & agentfs.AMBIGUOUS and r['flags'] & agentfs.TAINTED, r
assert not (mount/'output.tmp').exists() and not (base/'publish-upper/output.tmp').exists()
assert (mount/'output').read_bytes() == b'published\n'
for n in (1, 2):
    (base/f'cp-upper-{n}').mkdir(); (base/f'cp-work-{n}').mkdir()
c=subprocess.run(['agentfs-checkpoint',str(mount),str(base/'cp-upper-1'),str(base/'cp-work-1'),str(base/'publish-upper')],
                 capture_output=True,text=True)
assert c.returncode != 0, 'checkpoint accepted an ambiguous route'
subprocess.run([policy,'pin','--file','output',str(mount)],check=True,stdout=subprocess.DEVNULL)
assert (base/'publish-upper/output').read_bytes() == b'published\n'
assert not (base/'publish-sidecar/output').exists()
c=subprocess.run(['agentfs-checkpoint',str(mount),str(base/'cp-upper-2'),str(base/'cp-work-2'),str(base/'publish-upper')],
                 capture_output=True,text=True)
assert c.returncode == 0, c
assert a.caps().status & 1, 'admission-disabled marker vanished'
print('PASS: publishing renames at exhaustion admit nothing; an unprovable rename onto a route moves and is pinned back')
PY
