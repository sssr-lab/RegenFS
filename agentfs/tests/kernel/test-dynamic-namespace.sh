#!/bin/bash
# Namespace replacement, reference-free aliases, and concurrent rename lifetime.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
TOOLS=$(cd "$(dirname "$0")" && pwd)
BASE=$(mktemp -d /tmp/agentfs-agentfs-namespace.XXXXXX)
cleanup() {
    umount "$BASE/bind" 2>/dev/null || true
    umount "$BASE/mnt" 2>/dev/null || true
    rm -rf "$BASE"
}
trap cleanup EXIT
mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar_work,mnt,bind}
mount -t overlay overlay -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work" "$BASE/mnt"
mount --bind "$BASE/mnt" "$BASE/bind"
cc -O2 -Wall -Wextra -Werror "$TOOLS/agentfs-test-writer.c" -o "$BASE/writer"
python3 - "$TOOLS" "$BASE" <<'PY'
import concurrent.futures
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import threading
spec=importlib.util.spec_from_file_location('agentfs',Path(sys.argv[1])/'agentfs-test-api.py')
agentfs=importlib.util.module_from_spec(spec);spec.loader.exec_module(agentfs)
base=Path(sys.argv[2]); root=base/'mnt'; writer=base/'writer'
a=agentfs.API(root)
# These objects have unobserved histories; a trusted namespace import must not
# manufacture birth/completeness for their contents.
(root/'unknown-source').write_text('old bytes')
(root/'unknown-tree').mkdir();(root/'unknown-tree/child').write_text('old child')
a.enable();a.writer_manifest(1,[writer]);a.writer_scope('begin',1)
def native(op,path,other=None):
    args=[str(writer),op,str(root/path)]
    if other is not None: args.append(str(root/other))
    subprocess.run(args,check=True)
def rec(path):
    records=a.records()
    assert path in records,(path,records)
    return records[path]
def rejected(path):
    r=rec(path)
    assert r['flags'] & (agentfs.UNKNOWN|agentfs.AMBIGUOUS|agentfs.TAINTED|agentfs.UNSUPPORTED),r
    assert not r['flags'] & agentfs.COMPLETE,r

native('rename','unknown-source','imported-file')
rejected('imported-file')
native('rename','unknown-tree','imported-tree')
rejected('imported-tree')
print('PASS: native rename does not certify unknown file/tree bytes',flush=True)

native('write','exact')
old=rec('exact');assert old['type']==1,old
native('unlink','exact');native('mkdir','exact');native('write','exact/child')
r=rec('exact')
assert r['root_id']==old['root_id'] and r['type']==1,r
assert not r['flags'] & agentfs.COMPLETE,r
print('PASS: exact file becoming directory never gains subtree authority',flush=True)

# A foreign deletion then a producer rebirth is a fresh birth, but it keeps
# the stable exact identity and the deletion's first foreign sample.
native('write','replacement')
(root/'replacement').unlink()
first=rec('replacement');assert first['flags'] & agentfs.TAINTED,first
native('write','replacement')
r=rec('replacement')
assert r['root_id']==first['root_id'] and r['first_foreign_seq']==first['first_foreign_seq'],r
assert r['flags'] & (agentfs.BORN|agentfs.COMPLETE)==agentfs.BORN|agentfs.COMPLETE,r
assert not r['flags'] & agentfs.TAINTED,r

subprocess.run([str(writer),'mkdir',str(base/'bind/bound')],check=True)
subprocess.run([str(writer),'write',str(base/'bind/bound/producer')],check=True)
(root/'bound/foreign').write_text('foreign')
r=rec('bound');assert r['flags'] & 3 == 3,r
print('PASS: bind alias shares aggregate foreign attribution',flush=True)

# A moved parent changes every known descendant namespace identity. Native
# import cannot preserve clean completeness of the replaced path.
native('mkdir','ancestor');native('mkdir','ancestor/build');native('write','ancestor/build/data')
native('rename','ancestor','ancestor-saved')
native('mkdir','ancestor');native('mkdir','ancestor/build');native('write','ancestor/build/data')
r=rec('ancestor');assert r['flags'] & (agentfs.TAINTED|agentfs.AMBIGUOUS|agentfs.UNKNOWN),r
(root/'ancestor/build/data').write_text('foreign after ancestor replacement')
after=rec('ancestor')
assert after['last_mutation_seq'] > r['last_mutation_seq'],after
assert after['first_foreign_seq'] > r['last_mutation_seq'],after
print('PASS: ancestor replacement retains subsequent foreign content write',flush=True)

# Keep an actual directory fd while names move. Both workers are joined before
# sealing; there is no process that can mutate after the checkpoint boundary.
native('mkdir','race-parent');native('mkdir','race-parent/tree')
native('write','race-parent/tree/producer');native('write','race-parent/tree/foreign')
native('mkdir','race-sibling')
before=rec('race-parent')
fd=os.open(root/'race-parent/tree',os.O_RDONLY|os.O_DIRECTORY)
barrier=threading.Barrier(2);rounds=300

def renames():
    barrier.wait()
    for _ in range(rounds):
        os.rename(root/'race-parent',root/'race-moving')
        os.rename(root/'race-sibling',root/'race-sibling-moving')
        os.rename(root/'race-moving',root/'race-parent')
        os.rename(root/'race-sibling-moving',root/'race-sibling')

def writes():
    barrier.wait()
    for _ in range(rounds):
        f=os.open('producer',os.O_WRONLY|os.O_APPEND,dir_fd=fd)
        try: assert os.write(f,b'p')==1
        finally: os.close(f)
        subprocess.run(['/bin/sh','-c','printf f >> "/proc/self/fd/$1/foreign"',
                        'foreign',str(fd)],pass_fds=(fd,),check=True)
try:
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(renames),pool.submit(writes)]
        for future in futures: future.result(timeout=120)
finally: os.close(fd)
for name in ('producer','foreign'):
    assert (root/'race-parent/tree'/name).stat().st_size==9+rounds
r=rec('race-parent')
assert r['last_mutation_seq']>before['last_mutation_seq'] and r['flags'] & 3==3,r
print('PASS: concurrent parent/sibling renames retain foreign evidence and live fd bytes',flush=True)
# Fresh, quiescent native writes must not inherit the race's taint or mutate
# old records. Workers above are joined before this independent clean phase.
before=a.records()
native('mkdir','race-quiescent')
for _ in range(300):
    native('write','race-quiescent/producer')
r=rec('race-quiescent')
assert r['flags'] & agentfs.COMPLETE and not r['flags'] & (agentfs.FOREIGN|agentfs.TAINTED),r
assert (root/'race-quiescent/producer').stat().st_size == 300*9
for path,old in before.items():
    assert rec(path)['last_mutation_seq'] == old['last_mutation_seq'],path
print('PASS: quiescent-producer-after-rename-race',flush=True)
a.writer_scope('end',1);a.writer_scope('ack',1)
print('agentfs namespace: PASS',flush=True)
PY
