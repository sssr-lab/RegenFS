#!/usr/bin/env python3
"""Finite no-model BranchFS cross-UID probe in the actual prepared task namespace.

Uses the normal bridge, task image/seed and ContainerWorker construction only.
Before/after never start Pi/Goal; score-original uses real Pi/Goal and loopback replies.
Existing root, Docker and native setup required; no setup or paid model fallback.
"""
import argparse
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]


def parse_apt(text):
    rows = text.strip().splitlines()
    if len(rows) != 2:
        raise ValueError('original image must resolve exactly one _apt passwd and group row')
    fields = rows[0].split(':')
    if len(fields) != 7 or fields[0] != '_apt':
        raise ValueError('original image _apt passwd row differs')
    uid, gid = int(fields[2]), int(fields[3])
    groups = sorted(set(map(int, rows[1].split())))
    if uid <= 0 or gid < 0 or gid not in groups or any(group < 0 for group in groups):
        raise ValueError('original image _apt identity/groups invalid')
    return dict(name='_apt', uid=uid, gid=gid, groups=groups)


def before_signature(proof, apt):
    if proof['owner']['uid'] != 0 or any(proof['apt'][key] != apt[key] for key in ('uid', 'gid', 'groups')):
        raise ValueError('actual task owner/_apt credentials differ')
    if len(proof['routes']) != 2 or any((row['mode'], row['uid'], row['gid']) != (0o1777, 0, 0) or
            not row['ancestors_searchable'] for row in proof['routes']):
        raise ValueError('task temporary route metadata/ancestors are not the intended control')
    if any(proof['control'][key] != value for key,value in (('mode',0o1777),('uid',0),('gid',0))):
        raise ValueError('ordinary filesystem control metadata differs')
    attempts = {(row['actor'], row['route']): row for row in proof['attempts']}
    if (len(attempts) != 6 or any(not attempts[actor, route]['ok'] for actor, route in
            (('owner', 'tmp'), ('owner', 'var-tmp'), ('owner', 'control'), ('apt', 'control')))):
        raise ValueError('owner or identical _apt ordinary-filesystem control failed')
    denied = [attempts['apt', route] for route in ('tmp', 'var-tmp')]
    return dict(reproduced=all(not row['ok'] and row['errno'] == errno.EACCES for row in denied),
        expected_signature='owner+ordinary-fs _apt create succeed, task /tmp and /var/tmp _apt create EACCES',
        qualification='cross-UID create mechanism only; not task/scorer/checkpoint/restore qualification')



AFTER_EXPECTATIONS = {
    'private-read': False, 'private-write': False, 'private-directory': False,
    'public-read': True, 'public-write': False, 'sticky-other-unlink': False,
    'sticky-own-unlink': True, 'root-control-read': False, 'root-control-write': False,
    'branch-control-read': False, 'branch-control-write': False,
}


def after_signature(proof, apt, workdir='/app'):
    # Reuse the before credential/route/control contract, then require all creates.
    before_signature(proof, apt)
    if not all(row['ok'] for row in proof['attempts']):
        raise ValueError('after cross-UID create failed')
    mounts={}
    for line in proof['mountinfo']:
        left,right=line.split(' - ',1);mounts[left.split()[4]]=right.split()
    native=mounts.get(workdir,[]);control=mounts.get('/dev/shm',[])
    if (len(native)<3 or native[:2]!=['fuse','branchfs'] or
            not {'allow_other','default_permissions'}<=set(native[2].split(',')) or not control or control[0]!='tmpfs'):
        raise ValueError('actual BranchFS allow_other/default_permissions or ordinary tmpfs control unconfirmed')
    checks = {row['name']: row for row in proof['checks']}
    if len(checks) != len(AFTER_EXPECTATIONS) or set(checks) != set(AFTER_EXPECTATIONS):
        raise ValueError('DAC/sticky/native-control checks incomplete')
    for name, expected in AFTER_EXPECTATIONS.items():
        row = checks[name]
        if any(row['identity'][key]!=apt[key] for key in ('uid','gid','groups')):
            raise ValueError('DAC probe did not use original image _apt credentials')
        if row['ok'] is not expected or (not expected and row['errno'] not in (errno.EACCES, errno.EPERM)):
            raise ValueError('DAC/sticky/native-control result differs: ' + name)
    if len(proof['control_metadata']) != 2 or any(row['mode'] != 0o600 or row['uid'] != 0 or row['gid'] != 0 for row in proof['control_metadata']):
        raise ValueError('native control files lost original root/0600 protection')
    return dict(passed=True, qualification='finite native cross-UID/DAC/sticky/control checks only')


def restored_signature(wanted, actual, apt):
    if apt['uid']<=0 or apt['gid']<=0 or any(
            wanted[kind][key]!=apt[key] for kind in ('file','directory') for key in ('uid','gid')):
        raise ValueError('saved file/directory must belong to original nonzero _apt UID/GID')
    def focused(value):
        return dict(value,file={key:item for key,item in value['file'].items() if key!='mtime_ns'})
    if focused(wanted) != focused(actual):
        raise ValueError('bounded restored content/UID/GID/mode differs from saved target')
    return dict(passed=True, compared='content + file/directory/root UID/GID/mode only',
        timestamp_comparison=dict(wanted_mtime_ns=wanted['file']['mtime_ns'],actual_mtime_ns=actual['file']['mtime_ns'],
            equal=wanted['file']['mtime_ns']==actual['file']['mtime_ns'],accepted=False,
            scope='supplemental observation only; timestamp preservation not qualified'))


def restored_access_signature(proof, apt, content):
    checks={row['name']:row for row in proof['checks']}
    if len(proof['checks'])!=3 or set(checks)!={'target-read','new-tmp-create','root-private-read'}:
        raise ValueError('three restored namespace access checks required')
    if any(row['identity'][key]!=apt[key] for row in checks.values() for key in ('uid','gid','groups')):
        raise ValueError('restored access did not use original _apt credentials')
    if (proof['root_private']!={'uid':0,'gid':0,'mode':0o600} or
            proof['temporary']!={'uid':0,'gid':0,'mode':0o1777}):
        raise ValueError('restored original root-private/tmp metadata differs')
    read,create,denied=(checks[key] for key in ('target-read','new-tmp-create','root-private-read'))
    if (read['ok'] is not True or read.get('content')!=content or create['ok'] is not True or
            create.get('created')!={'uid':apt['uid'],'gid':apt['gid'],'mode':0o600} or
            denied['ok'] is not False or denied['errno'] not in (errno.EACCES,errno.EPERM)):
        raise ValueError('restored low-UID target/tmp access or root-private denial differs')
    return dict(passed=True,scope='three actual _apt accesses in restored task namespace only')


def require_complete_observation(proof):
    error=proof.get('probe_error')
    if error:
        raise RuntimeError('task namespace probe failed at '+error['stage']+': '+error['error'])


def fd_lifetime_signature(proof, apt):
    rows={(row['route'],row['pattern']):row for row in proof['sequences']}
    expected={(route,pattern) for route in ('tmp','control') for pattern in ('unlink','rename')}
    if len(proof['sequences'])!=4 or set(rows)!=expected:
        raise ValueError('four fixed FD lifecycle sequences required')
    if any(row['identity'][key]!=apt[key] for row in rows.values() for key in ('uid','gid','groups')):
        raise ValueError('FD lifecycle probes did not use original _apt credentials')
    if any(row.get('child_error') or row.get('child_wait_status')!=0 for row in rows.values()):
        raise ValueError('FD lifecycle child proof is incomplete or did not exit normally')
    for row in rows.values():
        names=['open',row['pattern'],'write','fstat','seek','read_fd']+(['read_new_path'] if row['pattern']=='rename' else [])+['close']
        if ([step['op'] for step in row['steps']]!=names or
                any(step['status'] not in ('ok','error','skipped') for step in row['steps'])):
            raise ValueError('FD lifecycle syscall sequence proof is incomplete')
    def passed(row):
        names=['open',row['pattern'],'write','fstat','seek','read_fd']+(['read_new_path'] if row['pattern']=='rename' else [])+['close']
        if [step['op'] for step in row['steps']]!=names or any(step['status']!='ok' for step in row['steps']):return False
        steps={step['op']:step for step in row['steps']}
        info=steps['fstat']['value']
        return (steps['write']['value']==len('fd lifetime\n') and steps['read_fd']['value']=='fd lifetime\n' and
            (row['pattern']!='rename' or steps['read_new_path']['value']=='fd lifetime\n') and
            info['uid']==apt['uid'] and info['gid']==apt['gid'] and info['mode']==0o600 and
            info['nlink']==(0 if row['pattern']=='unlink' else 1))
    if any(not passed(rows['control',pattern]) for pattern in ('unlink','rename')):
        raise ValueError('identical _apt ordinary tmpfs FD lifecycle control failed')
    native={pattern:passed(rows['tmp',pattern]) for pattern in ('unlink','rename')}
    return dict(native_passed=all(native.values()),patterns=native,reproduced=not all(native.values()),
        qualification='finite FD-lifetime mechanism diagnostic only; not apt-cause/scorer/task qualification')



FD_ACCEPTANCE_SEEDS = {
    'lazy': 'lazy original\n', 'truncate': 'truncate original\n', 'otrunc': 'otrunc original\n',
    'recreate': 'recreate original\n', 'source': 'source original\n',
    'destination': 'destination original\n', 'write-only': 'write only original\n',
}
FD_EDGE_STEPS = {
    'open-only': ['lazy-write-open', 'lazy-rw-open', 'write-only-open', 'lazy-write-close', 'lazy-rw-close', 'write-only-close'],
    'edges': ['lazy-rw-open', 'lazy-read-open', 'lazy-write', 'lazy-peer-read', 'lazy-path-read', 'lazy-rw-close', 'lazy-survivor-read',
        'truncate-open', 'truncate-peer-open', 'ftruncate', 'truncated-peer-read', 'ftruncate-extend', 'extended-peer-read',
        'otrunc-old-open', 'otrunc-new-open', 'otrunc-old-stat', 'otrunc-write', 'otrunc-peer-read',
        'recreate-old-open', 'recreate-unlink', 'recreate-new-open', 'recreate-new-write',
        'recreate-old-write', 'recreate-old-read', 'recreate-new-read', 'recreate-path-read', 'recreate-old-stat', 'recreate-new-stat',
        'source-open', 'destination-open', 'overwrite-rename', 'source-write', 'destination-old-write',
        'overwrite-path-read', 'destination-old-read', 'destination-old-stat',
        'write-only-open', 'write-only-write', 'write-only-stat'] +
        [name+'-close' for name in ('lazy-read','truncate','truncate-peer','otrunc-old','otrunc-new',
            'recreate-old','recreate-new','source','destination','write-only')],
}
FD_EDGE_CHECKS = {
    'open-only': set(),
    'edges': {'lazy-peer-visible','lazy-path-visible','lazy-survivor-visible','truncate-peer-visible','truncate-extend-zero','otrunc-size-zero','otrunc-peer-visible',
        'recreate-old-independent','recreate-new-independent','recreate-path-new','recreate-old-unlinked','recreate-new-object',
        'overwrite-path-source','overwrite-old-independent','overwrite-old-unlinked','write-only-first-write'},
}


def fd_edges_signature(proof, apt, mode):
    require_complete_observation(proof)
    if mode not in FD_EDGE_STEPS or proof.get('mode') != mode:
        raise ValueError('fixed FD acceptance mode differs')
    if any(proof['identity'][key] != apt[key] for key in ('uid','gid','groups')):
        raise ValueError('FD acceptance did not use original _apt credentials')
    if (proof.get('fds_closed') is not True or [row['op'] for row in proof['steps']] != FD_EDGE_STEPS[mode] or
            any(row['status'] != 'ok' for row in proof['steps'])):
        raise ValueError('FD acceptance syscalls or close proof incomplete')
    checks = proof['checks']
    if (len(checks) != len(FD_EDGE_CHECKS[mode]) or {row['name'] for row in checks} != FD_EDGE_CHECKS[mode] or
            any(row['value'] is not True for row in checks)):
        raise ValueError('FD acceptance content/link/permission checks differ')
    return dict(passed=True, scope='fixed real descriptor operations; all descriptors closed before checkpoint/restore')


def copy_mtime_signature(wanted, actual, required=False):
    for row in (wanted, actual):
        if set(row) != {'file','directory'} or any(type(value) is not int or value < 0 for value in row.values()):
            raise ValueError('two ordinary file/directory nanosecond timestamps required')
    equal = wanted == actual
    if required and not equal:
        raise ValueError('ordinary file/directory copy mtime nanoseconds differ')
    return dict(wanted=wanted, actual=actual, equal=equal, required=required, accepted=bool(required and equal),
        scope='explicit copy-mtime specialty only; no atime/ctime/symlink or general metadata qualification')


def backing_snapshot(root, names, *, allow_absent):
    """Read only the finite caller-named backing files, never walk a store."""
    import hashlib
    import stat
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError('actual branch files directory required')
    result = {}
    for name in names:
        relative = Path(name)
        if relative.is_absolute() or not relative.parts or any(part in ('.','..') for part in relative.parts):
            raise ValueError('fixed relative backing filename required')
        path = root
        for part in relative.parts:
            path = path/part
            if path.is_symlink():
                raise ValueError('indirect backing evidence rejected')
        try:
            info = path.stat()
        except FileNotFoundError:
            if not allow_absent:
                raise ValueError('required saved backing file absent: '+name) from None
            result[name] = dict(exists=False)
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
            raise ValueError('bounded ordinary backing file required')
        data = path.read_bytes()
        result[name] = dict(exists=True, content=data.decode(), sha256=hashlib.sha256(data).hexdigest(),
            uid=info.st_uid, gid=info.st_gid, mode=stat.S_IMODE(info.st_mode), mtime_ns=info.st_mtime_ns)
    return result


def cleanup_task_network(worker, task_removed):
    """Normal owned network removal only after exact task-container cleanup."""
    if worker is None or not getattr(worker,'owned_network',None):
        return None
    if not task_removed or worker.owned_network != worker.name+'-network':
        raise RuntimeError('owned task network retained: container removal/name is unconfirmed')
    name=worker.owned_network
    done=worker.command(['docker','network','rm',name])
    worker.owned_network=None
    return dict(name=name,removed=True,stdout=done.stdout)


PROGRAM = r'''
import json,os,pathlib,stat,sys
apt=json.loads(sys.argv[1]);nonce=sys.argv[2]
def metadata(path):
    value=os.stat(path)
    return dict(path=str(path),uid=value.st_uid,gid=value.st_gid,mode=stat.S_IMODE(value.st_mode),device=value.st_dev,inode=value.st_ino)
def identity():return dict(uid=os.getuid(),gid=os.getgid(),groups=sorted(os.getgroups()))
def child(actor,path):
    reader,writer=os.pipe();pid=os.fork()
    if pid==0:
        os.close(reader)
        try:
            if actor=='apt':os.setgroups(apt['groups']);os.setgid(apt['gid']);os.setuid(apt['uid'])
            value=dict(identity=identity(),path=path,ok=False,errno=None,operation='open');fd=None
            try:
                fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                value['operation']='write';os.write(fd,b'finite cross uid\n')
                value['operation']='fstat';info=os.fstat(fd)
                value.update(ok=True,created=dict(uid=info.st_uid,gid=info.st_gid,mode=stat.S_IMODE(info.st_mode)))
            except OSError as error:
                value.update(errno=error.errno,error_class=type(error).__name__)
                observed=dict(method='fstat' if fd is not None else 'stat',path=path)
                try:
                    info=os.fstat(fd) if fd is not None else os.stat(path)
                    observed.update(exists=True,uid=info.st_uid,gid=info.st_gid,mode=stat.S_IMODE(info.st_mode),
                        device=info.st_dev,inode=info.st_ino,size=info.st_size)
                except OSError as lookup:
                    observed.update(exists=False if lookup.errno==2 else None,errno=lookup.errno,error_class=type(lookup).__name__)
                value['file_observation']=observed
            finally:
                if fd is not None:
                    try:os.close(fd)
                    except OSError as close_error:value.update(ok=False,errno=close_error.errno,operation='close',close_errno=close_error.errno)
            os.write(writer,json.dumps(value).encode())
        finally:os.close(writer);os._exit(0)
    os.close(writer)
    with os.fdopen(reader) as stream:value=json.load(stream)
    _,status=os.waitpid(pid,0)
    if status!=0:raise RuntimeError('credential probe child did not exit normally')
    return value
control=pathlib.Path('/dev/shm')/('agentsfs-cross-uid-'+nonce);control.mkdir(mode=0o1777);control.chmod(0o1777)
routes=[]
for path in ('/tmp','/var/tmp'):
    resolved=pathlib.Path(os.path.realpath(path));ancestors=[metadata(p) for p in (resolved,*resolved.parents)]
    routes.append(dict(metadata(path),literal_target=os.readlink(path) if os.path.islink(path) else None,
        resolved=str(resolved),ancestors=ancestors,ancestors_searchable=all(row['mode']&0o001 for row in ancestors)))
attempts=[]
for actor in ('owner','apt'):
    for route,parent in (('tmp','/tmp'),('var-tmp','/var/tmp'),('control',str(control))):
        path=str(pathlib.Path(parent)/('cross-uid-'+nonce+'-'+actor));value=child(actor,path)
        attempts.append(dict(actor=actor,route=route,**value))
result=dict(owner=identity(),apt=next(row['identity'] for row in attempts if row['actor']=='apt'),
    routes=routes,control=metadata(control),attempts=attempts,
    namespace=dict(mount=os.readlink('/proc/self/ns/mnt'),pid=os.readlink('/proc/self/ns/pid')),
    mountinfo=pathlib.Path('/proc/self/mountinfo').read_text().splitlines())
if len(sys.argv)>3:
    stage='dac-setup'
    try:
        branch=sys.argv[3];workdir=sys.argv[4]
        base=pathlib.Path('/tmp')/('dac-'+nonce);base.mkdir(mode=0o755);base.chmod(0o755)
        private=base/'private';private.write_text('root private\n');private.chmod(0o600)
        directory=base/'private-dir';directory.mkdir(mode=0o700);(directory/'file').write_text('root private directory\n')
        public=base/'public';public.write_text('public readable\n');public.chmod(0o644)
        sticky=base/'sticky';sticky.mkdir(mode=0o1777);sticky.chmod(0o1777)
        other=sticky/'root';other.write_text('root owns this\n');other.chmod(0o666)
        stage='sticky-own-create'
        own=sticky/'apt';created=child('apt',str(own))
        result['sticky_setup']=dict(path=str(own),create=created,metadata=[metadata(path) for path in (pathlib.Path('/tmp'),pathlib.Path(os.path.realpath('/tmp')),base,sticky)])
        if not created['ok']:raise RuntimeError('apt sticky control create failed')
        stage='dac-control-checks'
        ctl=[pathlib.Path(workdir)/'.branchfs_ctl',pathlib.Path(workdir)/('@'+branch)/'.branchfs_ctl']
        operations=[('private-read',private,'read'),('private-write',private,'write'),
            ('private-directory',directory/'file','read'),('public-read',public,'read'),('public-write',public,'write'),
            ('sticky-other-unlink',other,'unlink'),('sticky-own-unlink',own,'unlink'),
            ('root-control-read',ctl[0],'read'),('root-control-write',ctl[0],'write'),
            ('branch-control-read',ctl[1],'read'),('branch-control-write',ctl[1],'write')]
        checks=[]
        for name,path,op in operations:
            reader,writer=os.pipe();pid=os.fork()
            if pid==0:
                os.close(reader)
                try:
                    os.setgroups(apt['groups']);os.setgid(apt['gid']);os.setuid(apt['uid'])
                    value=dict(name=name,path=str(path),operation=op,identity=identity(),ok=False,errno=None)
                    try:
                        if op=='unlink':os.unlink(path)
                        else:
                            fd=os.open(path,os.O_RDONLY if op=='read' else os.O_WRONLY);os.close(fd)
                        value['ok']=True
                    except OSError as error:value.update(errno=error.errno,error_class=type(error).__name__)
                    os.write(writer,json.dumps(value).encode())
                finally:os.close(writer);os._exit(0)
            os.close(writer)
            with os.fdopen(reader) as stream:checks.append(json.load(stream))
            _,status=os.waitpid(pid,0)
            if status!=0:raise RuntimeError('DAC probe child did not exit normally')
        result.update(checks=checks,control_metadata=[metadata(path) for path in ctl],
            dac_metadata=[metadata(path) for path in (private,directory,public,sticky,other)])
        stage='target-metadata-setup'
        target=pathlib.Path(workdir)/('uid-metadata-'+nonce);target.mkdir(mode=0o750);target.chmod(0o750)
        item=target/'saved';item.write_text('before checkpoint\n');item.chmod(0o640)
        os.chown(target,apt['uid'],apt['gid']);os.chown(item,apt['uid'],apt['gid'])
        os.utime(item,ns=(1700000000000000000,1700000000000000000))
        def select(path,keys):return {key:metadata(path)[key] for key in keys}
        result['target']=dict(path=str(target),root_private=str(private),expected=dict(content=item.read_text(),
            file=select(item,('uid','gid','mode'))|dict(mtime_ns=item.stat().st_mtime_ns),
            directory=select(target,('uid','gid','mode')),root=select(workdir,('uid','gid','mode'))))
    except Exception as error:
        result['probe_error']=dict(stage=stage,error_type=type(error).__name__,error=str(error),errno=getattr(error,'errno',None))
print(json.dumps(result,sort_keys=True))
'''


TARGET_PROGRAM = r'''
import json,os,pathlib,stat,sys
base=pathlib.Path(sys.argv[1]);action=sys.argv[2];root=pathlib.Path(sys.argv[3]);item=base/'saved'
if action=='mutate':
    os.chown(item,0,0);os.chown(base,0,0)
    item.write_text('changed child layer\n');item.chmod(0o600);os.utime(item,ns=(1700000002000000000,1700000002000000000))
    base.chmod(0o755);root.chmod(0o775)
def meta(path):
    value=path.stat();return dict(uid=value.st_uid,gid=value.st_gid,mode=stat.S_IMODE(value.st_mode))
print(json.dumps(dict(content=item.read_text(),file=meta(item)|dict(mtime_ns=item.stat().st_mtime_ns),directory=meta(base),root=meta(root))))
'''


RESTORED_ACCESS_PROGRAM = r'''
import json,os,pathlib,stat,sys
apt=json.loads(sys.argv[1]);target=pathlib.Path(sys.argv[2])/'saved';private=pathlib.Path(sys.argv[3]);nonce=sys.argv[4]
def meta(path):
    value=path.stat();return dict(uid=value.st_uid,gid=value.st_gid,mode=stat.S_IMODE(value.st_mode))
checks=[]
for name,path in (('target-read',target),('new-tmp-create',pathlib.Path('/tmp')/('cross-uid-restored-'+nonce)),('root-private-read',private)):
    reader,writer=os.pipe();pid=os.fork()
    if pid==0:
        os.close(reader)
        try:
            os.setgroups(apt['groups']);os.setgid(apt['gid']);os.setuid(apt['uid'])
            value=dict(name=name,path=str(path),ok=False,errno=None,identity=dict(uid=os.getuid(),gid=os.getgid(),groups=sorted(os.getgroups())))
            try:
                if name=='new-tmp-create':
                    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                    os.write(fd,b'restored apt create\n');value['created']=meta(path);os.close(fd)
                else:value['content']=path.read_text()
                value['ok']=True
            except OSError as error:value.update(errno=error.errno,error_class=type(error).__name__)
            os.write(writer,json.dumps(value).encode())
        finally:os.close(writer);os._exit(0)
    os.close(writer)
    with os.fdopen(reader) as stream:checks.append(json.load(stream))
    _,status=os.waitpid(pid,0)
    if status!=0:raise RuntimeError('restored credential probe child did not exit normally')
print(json.dumps(dict(checks=checks,root_private=meta(private),temporary=meta(pathlib.Path('/tmp')))))
'''


FD_LIFETIME_PROGRAM = r'''
import json,os,pathlib,stat,sys
apt=json.loads(sys.argv[1]);nonce=sys.argv[2]
def meta(info):
    return dict(uid=info.st_uid,gid=info.st_gid,mode=stat.S_IMODE(info.st_mode),device=info.st_dev,inode=info.st_ino,size=info.st_size,nlink=info.st_nlink)
def observe(path):
    try:return dict(path=str(path),status='ok',value=meta(os.stat(path)))
    except OSError as error:return dict(path=str(path),status='error',errno=error.errno,error_class=type(error).__name__)
control=pathlib.Path('/dev/shm')/('agentsfs-fd-lifetime-'+nonce)
result=dict(qualification='FD-lifetime diagnostic only; no SDK/checkpoint/scorer',
    owner=dict(uid=os.getuid(),gid=os.getgid(),groups=sorted(os.getgroups())),
    mountinfo=pathlib.Path('/proc/self/mountinfo').read_text().splitlines(),sequences=[],routes=[])
try:control.mkdir(mode=0o1777);control.chmod(0o1777)
except OSError as error:
    result['probe_error']=dict(stage='ordinary-control-setup',error_type=type(error).__name__,error=str(error),errno=error.errno)
    print(json.dumps(result,sort_keys=True));sys.exit(0)
for route,parent in (('tmp',pathlib.Path('/tmp')),('control',control)):
    result['routes'].append(dict(route=route,metadata=observe(parent),resolved=os.path.realpath(parent)))
    for pattern in ('unlink','rename'):
        source=parent/('fd-lifetime-'+nonce+'-'+pattern);destination=parent/('fd-lifetime-'+nonce+'-'+pattern+'-renamed')
        reader,writer=os.pipe();pid=os.fork()
        if pid==0:
            os.close(reader);fd=None;steps=[];value=dict(route=route,pattern=pattern,source=str(source),destination=str(destination),steps=steps)
            def call(name,action,requires_fd=False):
                if requires_fd and fd is None:
                    steps.append(dict(op=name,status='skipped',reason='open failed'));return None
                try:
                    observed=action();steps.append(dict(op=name,status='ok',value=observed));return observed
                except OSError as error:
                    steps.append(dict(op=name,status='error',errno=error.errno,error_class=type(error).__name__));return None
            try:
                os.setgroups(apt['groups']);os.setgid(apt['gid']);os.setuid(apt['uid'])
                value['identity']=dict(uid=os.getuid(),gid=os.getgid(),groups=sorted(os.getgroups()))
                fd=call('open',lambda:os.open(source,os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600))
                call(pattern,lambda:os.unlink(source) if pattern=='unlink' else os.rename(source,destination))
                call('write',lambda:os.write(fd,b'fd lifetime\n'),requires_fd=True)
                call('fstat',lambda:meta(os.fstat(fd)),requires_fd=True)
                call('seek',lambda:os.lseek(fd,0,os.SEEK_SET),requires_fd=True)
                call('read_fd',lambda:os.read(fd,128).decode(),requires_fd=True)
                if pattern=='rename':call('read_new_path',lambda:destination.read_bytes().decode())
                call('close',lambda:os.close(fd),requires_fd=True);fd=None
            except Exception as error:
                value['child_error']=dict(error_type=type(error).__name__,error=str(error),errno=getattr(error,'errno',None))
            finally:
                if fd is not None:
                    try:os.close(fd)
                    except OSError:pass
            value['source_observation']=observe(source)
            value['destination_observation']=observe(destination)
            os.write(writer,json.dumps(value).encode());os.close(writer);os._exit(0)
        os.close(writer)
        with os.fdopen(reader) as stream:value=json.load(stream)
        _,status=os.waitpid(pid,0);value['child_wait_status']=status
        # Only exact two named files and their shared parent are observed by owner.
        value['parent_observations']=[observe(path) for path in (parent,source,destination)]
        result['sequences'].append(value)
print(json.dumps(result,sort_keys=True))
'''



FD_ACCEPTANCE_PROGRAM = r'''
import json,os,pathlib,stat,sys
apt=json.loads(sys.argv[1]);base=pathlib.Path(sys.argv[2]);mode=sys.argv[3];seeds=json.loads(sys.argv[4])
meta=base/'metadata-dir';saved=meta/'saved';private=meta/'private'
result=dict(mode=mode,steps=[],checks=[]);fds={}
def identity():return dict(uid=os.getuid(),gid=os.getgid(),groups=sorted(os.getgroups()))
def attrs(path):
    value=path.stat();return dict(uid=value.st_uid,gid=value.st_gid,mode=stat.S_IMODE(value.st_mode))
def snapshot():
    return dict(content=saved.read_text(),file=dict(attrs(saved),mtime_ns=saved.stat().st_mtime_ns),
        directory=attrs(meta),root=attrs(base.parent))
def observation():
    return dict(snapshot=snapshot(),timestamps=dict(file=saved.stat().st_mtime_ns,directory=meta.stat().st_mtime_ns))
def step(name,action):
    row=dict(op=name,status='error');result['steps'].append(row)
    try:
        value=action();row.update(status='ok',value=value);return value
    except Exception as error:
        row.update(errno=getattr(error,'errno',None),error_type=type(error).__name__,error=str(error));return None
def opening(name,path,flags):
    def action():
        fd=os.open(path,flags,0o600);fds[name]=fd;return fd
    return step(name+'-open',action)
def descriptor(name):
    if name not in fds:raise RuntimeError('required open descriptor absent: '+name)
    return fds[name]
def readfd(name):return os.pread(descriptor(name),4096,0).decode()
def info(name):
    value=os.fstat(descriptor(name));return dict(uid=value.st_uid,gid=value.st_gid,mode=stat.S_IMODE(value.st_mode),size=value.st_size,nlink=value.st_nlink,ino=value.st_ino)
def check(name,value):result['checks'].append(dict(name=name,value=bool(value)))
def closing(name):
    def action():os.close(descriptor(name));del fds[name]
    step(name+'-close',action)
try:
    if mode=='setup':
        base.mkdir(mode=0o750);os.chown(base,apt['uid'],apt['gid']);base.chmod(0o750)
        for name,content in seeds.items():
            path=base/name;path.write_text(content);os.chown(path,apt['uid'],apt['gid']);path.chmod(0o200 if name=='write-only' else 0o640)
        meta.mkdir(mode=0o750);os.chown(meta,apt['uid'],apt['gid']);meta.chmod(0o750)
        saved.write_text('before checkpoint\n');os.chown(saved,apt['uid'],apt['gid']);saved.chmod(0o640)
        private.write_text('root private\n');private.chmod(0o600)
        os.utime(saved,ns=(1700000000123456789,1700000000123456789))
        os.utime(meta,ns=(1700000000765432109,1700000000765432109))
        result.update(observation(),target=str(meta),root_private=str(private))
    elif mode in ('open-only','edges'):
        os.setgroups(apt['groups']);os.setgid(apt['gid']);os.setuid(apt['uid']);result['identity']=identity()
        lazy=base/'lazy'
        if mode=='open-only':
            opening('lazy-write',lazy,os.O_WRONLY);opening('lazy-rw',lazy,os.O_RDWR);opening('write-only',base/'write-only',os.O_WRONLY)
            closing('lazy-write');closing('lazy-rw');closing('write-only')
        else:
            opening('lazy-rw',lazy,os.O_RDWR);opening('lazy-read',lazy,os.O_RDONLY)
            step('lazy-write',lambda:os.write(descriptor('lazy-rw'),b'new'))
            check('lazy-peer-visible',step('lazy-peer-read',lambda:readfd('lazy-read'))=='new'+seeds['lazy'][3:])
            check('lazy-path-visible',step('lazy-path-read',lazy.read_text)=='new'+seeds['lazy'][3:])
            closing('lazy-rw')
            check('lazy-survivor-visible',step('lazy-survivor-read',lambda:readfd('lazy-read'))=='new'+seeds['lazy'][3:])
            opening('truncate',base/'truncate',os.O_RDWR);opening('truncate-peer',base/'truncate',os.O_RDWR)
            step('ftruncate',lambda:os.ftruncate(descriptor('truncate'),3))
            check('truncate-peer-visible',step('truncated-peer-read',lambda:readfd('truncate-peer'))==seeds['truncate'][:3])
            step('ftruncate-extend',lambda:os.ftruncate(descriptor('truncate'),8))
            check('truncate-extend-zero',step('extended-peer-read',lambda:readfd('truncate-peer'))==seeds['truncate'][:3]+'\0'*5)
            opening('otrunc-old',base/'otrunc',os.O_RDWR);opening('otrunc-new',base/'otrunc',os.O_RDWR|os.O_TRUNC)
            value=step('otrunc-old-stat',lambda:info('otrunc-old'));check('otrunc-size-zero',value is not None and value['size']==0)
            step('otrunc-write',lambda:os.write(descriptor('otrunc-new'),b'OT'))
            check('otrunc-peer-visible',step('otrunc-peer-read',lambda:readfd('otrunc-old'))=='OT')
            opening('recreate-old',base/'recreate',os.O_RDWR);step('recreate-unlink',lambda:os.unlink(base/'recreate'))
            opening('recreate-new',base/'recreate',os.O_RDWR|os.O_CREAT|os.O_EXCL)
            step('recreate-new-write',lambda:os.write(descriptor('recreate-new'),b'NEW'))
            step('recreate-old-write',lambda:os.write(descriptor('recreate-old'),b'OLD'))
            check('recreate-old-independent',step('recreate-old-read',lambda:readfd('recreate-old'))=='OLD'+seeds['recreate'][3:])
            check('recreate-new-independent',step('recreate-new-read',lambda:readfd('recreate-new'))=='NEW')
            check('recreate-path-new',step('recreate-path-read',(base/'recreate').read_text)=='NEW')
            value=step('recreate-old-stat',lambda:info('recreate-old'));check('recreate-old-unlinked',value is not None and value['nlink']==0)
            new=step('recreate-new-stat',lambda:info('recreate-new'))
            check('recreate-new-object',value is not None and new is not None and value['ino']!=new['ino'] and new['nlink']==1)
            opening('source',base/'source',os.O_RDWR);opening('destination',base/'destination',os.O_RDWR)
            step('overwrite-rename',lambda:os.rename(base/'source',base/'destination'))
            step('source-write',lambda:os.write(descriptor('source'),b'SRC'))
            step('destination-old-write',lambda:os.write(descriptor('destination'),b'OLD'))
            check('overwrite-path-source',step('overwrite-path-read',(base/'destination').read_text)=='SRC'+seeds['source'][3:])
            check('overwrite-old-independent',step('destination-old-read',lambda:readfd('destination'))=='OLD'+seeds['destination'][3:])
            value=step('destination-old-stat',lambda:info('destination'));check('overwrite-old-unlinked',value is not None and value['nlink']==0)
            opening('write-only',base/'write-only',os.O_WRONLY)
            count=step('write-only-write',lambda:os.write(descriptor('write-only'),b'WO'))
            value=step('write-only-stat',lambda:info('write-only'))
            check('write-only-first-write',count==2 and value is not None and (value['uid'],value['gid'],value['mode'])==(apt['uid'],apt['gid'],0o200))
            for name in ('lazy-read','truncate','truncate-peer','otrunc-old','otrunc-new','recreate-old','recreate-new','source','destination','write-only'):closing(name)
        result['fds_closed']=not fds
    elif mode in ('mutate','inspect'):
        if mode=='mutate':
            os.chown(saved,0,0);os.chown(meta,0,0);saved.chmod(0o600);meta.chmod(0o755)
            saved.write_text('changed child layer\n')
            os.utime(saved,ns=(1700000002123456789,1700000002123456789))
            os.utime(meta,ns=(1700000002765432109,1700000002765432109))
        result.update(observation())
    else:raise ValueError('unknown fixed FD acceptance mode')
except Exception as error:
    result['probe_error']=dict(stage=mode,error_type=type(error).__name__,errno=getattr(error,'errno',None),error=str(error))
finally:
    if fds:
        for name in list(fds):closing(name)
        result['fds_closed']=not fds
print(json.dumps(result,sort_keys=True))
'''



FD_RESTORED_PROGRAM = r'''
import json,pathlib,sys
apt=json.loads(sys.argv[1]);base=pathlib.Path(sys.argv[2]);seeds=json.loads(sys.argv[3]);result=dict(files={})
try:
    for name in seeds:result['files'][name]=(base/name).read_text()
except Exception as error:
    result['probe_error']=dict(stage='restored-seed-files',error_type=type(error).__name__,error=str(error))
print(json.dumps(result,sort_keys=True))
'''


def probe(spec_path, output, phase='before', require_copy_mtime=False):
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise RuntimeError('finite native probe requires the existing Linux root owner')
    sys.path.insert(0, str(ROOT/'benchmark/harness'))
    from events import EventLog, atomic_json
    from evaluation import verify_spec_binding
    from methods.branchfs import BranchFS
    from methods.container_worker import ContainerWorker
    from runtime_setup import inspect_runtime
    from task_preparation import cleanup_owned_container, execution_policy
    from temporary_state import sandbox, helpers, control_python_options, task_state_environment
    spec = json.loads(Path(spec_path).read_text()); verify_spec_binding(spec)
    if spec['identity'] != 'terminal-bench:cancel-async-tasks' or spec['system'] != 'branchfs':
        raise ValueError('before probe requires the actual prepared BranchFS cancellation spec')
    if (spec['task_state']['identity']['uid'], spec['task_state']['identity']['gid']) != (0, 0):
        raise ValueError('actual root task identity required; never change original task USER')
    runtime = inspect_runtime(ROOT)
    if not runtime.get('ready'):
        raise RuntimeError('existing fixed runtime is not ready; no setup/build fallback')
    output = Path(output).absolute()
    if output.exists() or output.is_symlink() or output.parent.resolve(strict=True) != output.parent:
        raise FileExistsError('new canonical output required')
    output.mkdir(mode=0o700)
    identity = dict(runId=uuid.uuid4().hex,trialId=uuid.uuid4().hex,attemptId=1,recoveryEpoch=0,controlEpoch=0)
    events = EventLog(output/'events.jsonl', identity)
    result = dict(phase=phase,status='started',project_root=str(ROOT),paid_model=False,SDK_started=False,official_scorer_execution=False,
        native_checkpoint_execution=False,native_restore_execution=False,
        spec_path=str(spec_path),spec_sha256=spec['evaluation']['spec_sha256'],image=spec['image'],
        source_image=spec['verifier_image'],scope='actual BranchFS bridge/task namespace; finite FD/COW + one checkpoint/restore acceptance' if phase=='fd-acceptance' else 'actual BranchFS bridge/task namespace; FD-lifetime mechanism diagnostic only' if phase=='fd-lifetime' else 'actual BranchFS bridge/task namespace; bounded cross-UID/DAC + one checkpoint/restore' if phase=='after' else 'actual BranchFS bridge/task namespace; bounded cross-UID create only',cleanup_errors=[])
    driver = worker = None
    source_container = 'apt-image-'+identity['runId'][:16]
    labels = {'agentsfs.pi.owner':identity['runId']}
    def save():atomic_json(output/'result.json',result)
    save()
    try:
        argv=['docker','run','--pull=never','--name',source_container,'--label','agentsfs.pi.owner='+identity['runId'],
            '--network','none','--cpus','1','--memory','512m','--entrypoint','/bin/sh',spec['verifier_image'],
            '-c','getent passwd _apt && id -G _apt']
        done=subprocess.run(argv,capture_output=True,text=True,timeout=30)
        result['image_identity_command']=dict(argv=argv,returncode=done.returncode,stdout=done.stdout,stderr=done.stderr)
        if done.returncode:raise RuntimeError('original image _apt lookup failed')
        apt=parse_apt(done.stdout);result['apt_original_image']=apt;save()
        driver=BranchFS(ROOT,output/'native',events,container_workspace=spec['workdir'])
        workspace=driver.prepare(Path(spec['workspace']))
        namespace=sandbox(spec)
        result['prepared_namespace']=helpers(ROOT).prepare_temporary_workspace(workspace,namespace,seed_archive=spec['task_state_seed_archive'])
        result['native_root']=str(driver.adapter.root);result['native_setup']=driver.setup_receipt
        def create_worker(stage):
            nonlocal worker
            worker=ContainerWorker.__new__(ContainerWorker)
            ContainerWorker.__init__(worker,ROOT,runtime,output/stage,spec['image'],
                dict(cwd=spec['workdir'],identity=identity),events,driver.bind_mounts(),
                {**spec.get('environment',{}),**task_state_environment(spec)},network='none',
                temporary_namespace=namespace,execution_policy=execution_policy(spec),controller_python=control_python_options(spec))
            driver.bind_worker(worker.name,spec['image'])
            inspected=worker.inspect()
            return dict(id=inspected['Id'],name=worker.name,image=inspected['Image'],
                user=inspected['Config'].get('User'),entrypoint=inspected['Config'].get('Entrypoint'),command=inspected['Config'].get('Cmd'),
                temporary_namespace=worker.validate_temporary())
        def execute(program,*arguments):
            python=worker.controller_python['config']
            return json.loads(worker.command(['docker','exec',worker.name,python['executable'],*python['flags'],
                '-c',program,*arguments]).stdout)
        def remove_worker(stage):
            nonlocal worker
            receipt=cleanup_owned_container(worker.name,labels,container_id=worker.container_id)
            network=cleanup_task_network(worker,True)
            result.setdefault('removed_workers',[]).append(dict(stage=stage,container=receipt,network=network))
            # Keep driver's exact removed-container binding for its normal restore guard.
            worker=None
            save()
        result['container']=create_worker('container')
        branch=driver.adapter._current()
        if phase=='fd-acceptance':
            nonce=identity['runId'][:16]
            proof=execute(FD_LIFETIME_PROGRAM,json.dumps(apt),nonce)
            result['fd_lifetime_observation']=proof;save();require_complete_observation(proof)
            result['fd_lifetime_signature']=fd_lifetime_signature(proof,apt)
            if result['fd_lifetime_signature']['native_passed'] is not True:
                raise ValueError('original four FD sequences are not all green')
            target=str(Path(spec['workdir'])/('fd-acceptance-'+nonce))
            def finite(mode):
                observation=execute(FD_ACCEPTANCE_PROGRAM,json.dumps(apt),target,mode,json.dumps(FD_ACCEPTANCE_SEEDS))
                result.setdefault('fd_acceptance',{})[mode]=observation
                save();require_complete_observation(observation)
                return observation
            seeded=finite('setup')
            relative=Path(target).relative_to(spec['workdir'])
            names=[str(relative/name) for name in (*FD_ACCEPTANCE_SEEDS,'metadata-dir/saved')]
            branches=driver.adapter.store/'branches'
            parent_files=branches/branch/'files'
            parent=backing_snapshot(parent_files,names,allow_absent=False)
            result['saved_backing_before']=parent;save()
            remove_worker('before-fd-checkpoint')
            point=driver.checkpoint('fd-acceptance-target')
            result.update(native_checkpoint_execution=True,checkpoint=point)
            child=driver.adapter._current()
            if child==branch:raise RuntimeError('native save did not select a new child layer')
            child_files=branches/child/'files'
            lazy_name=str(relative/'lazy')
            def lazy_absent(stage):
                value=backing_snapshot(child_files,[lazy_name,str(relative/'write-only')],allow_absent=True)
                result.setdefault('lazy_backing',{})[stage]=value;save()
                if any(row['exists'] for row in value.values()):raise ValueError('pure inherited open eagerly copied lazy/0200 content')
            lazy_absent('before-open')
            result['fd_container']=create_worker('fd-container')
            opened=finite('open-only')
            result['open_only_signature']=fd_edges_signature(opened,apt,'open-only')
            lazy_absent('after-open')
            if backing_snapshot(parent_files,names,allow_absent=False)!=parent:
                raise ValueError('saved parent changed during inherited open-only')
            edges=finite('edges')
            result['fd_edges_signature']=fd_edges_signature(edges,apt,'edges')
            first_write=backing_snapshot(child_files,[lazy_name,str(relative/'write-only')],allow_absent=False)
            result['first_write_backing']=first_write;save()
            if (first_write[lazy_name]['content']!='new'+FD_ACCEPTANCE_SEEDS['lazy'][3:] or
                    first_write[str(relative/'write-only')]['content']!='WO'+FD_ACCEPTANCE_SEEDS['write-only'][2:] or
                    first_write[str(relative/'write-only')]['mode']!=0o200):
                raise ValueError('first-write COW bytes/write-only mode differ')
            changed=finite('mutate')
            if (changed['snapshot']['content']!='changed child layer\n' or
                    any(changed['snapshot'][kind]!=expected for kind,expected in (
                        ('file',dict(uid=0,gid=0,mode=0o600,mtime_ns=1700000002123456789)),
                        ('directory',dict(uid=0,gid=0,mode=0o755)))) or
                    changed['timestamps']!=dict(file=1700000002123456789,directory=1700000002765432109)):
                raise ValueError('actual child target mutation incomplete')
            result['saved_backing_after_edges']=backing_snapshot(parent_files,names,allow_absent=False);save()
            if result['saved_backing_after_edges']!=parent:
                raise ValueError('saved parent changed during child writes/unlink/rename/truncate')
            remove_worker('before-fd-restore')
            result['restore']=driver.restore(point);result['native_restore_execution']=True
            restored=driver.adapter._current()
            if restored in (branch,child):raise RuntimeError('native restore did not create a distinct child')
            result['layers']=dict(saved=branch,mutation=child,restored=restored)
            result['restored_container']=create_worker('restored-container')
            actual=finite('inspect')
            result['restored_signature']=restored_signature(seeded['snapshot'],actual['snapshot'],apt)
            result['copy_mtime_observation']=dict(wanted=seeded['timestamps'],actual=actual['timestamps'],required=require_copy_mtime)
            save()
            result['copy_mtime_signature']=copy_mtime_signature(seeded['timestamps'],actual['timestamps'],require_copy_mtime)
            restored_files=execute(FD_RESTORED_PROGRAM,json.dumps(apt),target,json.dumps(FD_ACCEPTANCE_SEEDS))
            result['restored_seed_files']=restored_files;save();require_complete_observation(restored_files)
            if restored_files['files']!=FD_ACCEPTANCE_SEEDS:
                raise ValueError('restored named snapshot files differ from original seeds')
            accesses=execute(RESTORED_ACCESS_PROGRAM,json.dumps(apt),seeded['target'],seeded['root_private'],nonce)
            result['restored_accesses']=accesses;save()
            result['restored_access_signature']=restored_access_signature(accesses,apt,seeded['snapshot']['content'])
            result['saved_backing_after_restore']=backing_snapshot(parent_files,names,allow_absent=False);save()
            if result['saved_backing_after_restore']!=parent:
                raise ValueError('saved parent changed during restore')
            result['status']='passed'
        else:
            args=[json.dumps(apt),identity['runId'][:16]]
            if phase=='after':args += [branch,spec['workdir']]
            proof=execute(FD_LIFETIME_PROGRAM if phase=='fd-lifetime' else PROGRAM,*args);result['observation']=proof
            save()
            require_complete_observation(proof)
            if phase=='fd-lifetime':
                result['signature']=fd_lifetime_signature(proof,apt)
                result['status']='reproduced' if result['signature']['reproduced'] else 'passed'
            elif phase=='before':
                result['signature']=before_signature(proof,apt)
                result['status']='reproduced' if result['signature']['reproduced'] else 'not-reproduced'
            else:
                result['signature']=after_signature(proof,apt,spec['workdir'])
                result['control_branch']=dict(before=branch,after=driver.adapter._current())
                if result['control_branch']['after']!=branch:raise RuntimeError('low UID changed native current branch')
                remove_worker('before-checkpoint')
                point=driver.checkpoint('uid-metadata-target')
                result.update(native_checkpoint_execution=True,checkpoint=point)
                child=driver.adapter._current()
                if child==branch:raise RuntimeError('native save did not select a new child layer')
                result['mutation_container']=create_worker('mutation-container')
                result['mutation']=execute(TARGET_PROGRAM,proof['target']['path'],'mutate',spec['workdir'])
                mutation=result['mutation']
                if (mutation['content']!='changed child layer\n' or mutation['file']!={'uid':0,'gid':0,'mode':0o600,'mtime_ns':1700000002000000000} or
                        mutation['directory']!={'uid':0,'gid':0,'mode':0o755} or mutation['root']!={'uid':0,'gid':0,'mode':0o775}):
                    raise RuntimeError('actual mutation did not change target owner/mode/content before restore')
                remove_worker('before-restore')
                result['restore']=driver.restore(point)
                result['native_restore_execution']=True
                restored=driver.adapter._current()
                if restored in (branch,child):raise RuntimeError('native restore did not create a distinct child')
                result['layers']=dict(saved=branch,mutation=child,restored=restored)
                result['restored_container']=create_worker('restored-container')
                actual=execute(TARGET_PROGRAM,proof['target']['path'],'inspect',spec['workdir'])
                result['restored_target']=actual
                result['restored_signature']=restored_signature(proof['target']['expected'],actual,apt)
                accesses=execute(RESTORED_ACCESS_PROGRAM,json.dumps(apt),proof['target']['path'],proof['target']['root_private'],identity['runId'][:16])
                result['restored_accesses']=accesses
                result['restored_access_signature']=restored_access_signature(accesses,apt,proof['target']['expected']['content'])
                result['status']='passed'
        save()
    except BaseException as error:
        result.update(status='failed',error_type=type(error).__name__,error=str(error));save();raise
    finally:
        task_cleanup_ok = False
        for name,action in (
            ('original-image-container',lambda:cleanup_owned_container(source_container,labels)),
            ('task-container',lambda:cleanup_owned_container(worker.name,labels,container_id=worker.container_id)
                if worker is not None and getattr(worker,'create_attempted',False) else None),
            ('task-network',lambda:cleanup_task_network(worker,task_cleanup_ok)),
            ('native-daemon',lambda:driver.close() if driver is not None and task_cleanup_ok else None)):
            try:
                if name=='native-daemon' and driver is not None and not task_cleanup_ok:
                    raise RuntimeError('native daemon retained because task-container removal is unconfirmed')
                result.setdefault('cleanup',{})[name]=action()
                if name=='task-container':task_cleanup_ok=True
            except Exception as error:result['cleanup_errors'].append(dict(owner=name,error=str(error)))
        if result['cleanup_errors']:result['status']='cleanup-failed'
        save()
    return result



# This intentionally incomplete candidate uses only the public function/file API.
PUBLIC_STUB = 'async def run_tasks(tasks, max_concurrent):\n    return None\n'


def scoring_spec(original, model, names):
    from copy import deepcopy
    spec=deepcopy(original)
    spec['evaluation']=dict(schema_version=1,phase='readiness',purpose='ablation',
        campaign_id='branchfs-cross-uid-mechanism',block_id=spec['identity'],repeat=1,order_seed=0,model_release='scripted-loopback-no-LLM')
    spec.pop('budget_configuration',None)
    spec.pop('max_turns',None)
    spec.update(paid_model=False,model=dict(model,maxTokens=128,apiKeyEnv=names['agent']),
        max_attempts=1,max_continuations=1,max_model_requests=6,max_tools=4,max_tokens=None,max_total_output_tokens=1024,
        official_score_policy='original-task-v1',
        goal_capture=dict(enabled=True,max_rounds=1,auditor=dict(model='fixture-auditor',key_env=names['auditor'],
            base_url_env=names['url'],max_output_tokens=128,timeout_seconds=30)))
    if 'evaluation_execution' in spec:
        spec['evaluation_execution'].pop('config_sha256',None)
        spec['evaluation_execution']['purpose']='ablation'
    return spec


def score_original(spec_path, output):
    """One genuine Pi/Goal/retained-BranchFS original scorer, fixed local replies."""
    if sys.platform!='linux' or os.geteuid()!=0:
        raise RuntimeError('existing Linux root owner required')
    sys.path.insert(0,str(ROOT/'benchmark/harness'))
    import hashlib
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    import threading
    import cli
    from evaluation import verify_spec_binding,spec_hash
    from events import atomic_json
    from runtime_setup import inspect_runtime
    from fixtures.scripted_provider import ScriptedProvider
    original=json.loads(Path(spec_path).read_text());verify_spec_binding(original)
    if original['identity']!='terminal-bench:cancel-async-tasks' or original['system']!='branchfs':
        raise ValueError('original prepared BranchFS cancellation task required')
    # Retain task image, UID/GID, seed, original grading program/resources/timeouts.
    if (original['task_state']['identity']['uid'],original['task_state']['identity']['gid'])!=(0,0):
        raise ValueError('original root USER required')
    runtime=inspect_runtime(ROOT)
    if runtime.get('ready') is not True:raise RuntimeError('prepared Pi/Goal required; fixture never builds')
    output=Path(output).absolute()
    if output.exists() or output.is_symlink() or output.parent.resolve(strict=True)!=output.parent:
        raise FileExistsError('new canonical score output required')
    output.mkdir(mode=0o700)
    suffix=uuid.uuid4().hex.upper();names={key:'BRANCH_UID_'+key.upper()+'_'+suffix for key in ('agent','auditor','url')}
    previous={name:os.environ.get(name) for name in names.values()};audits=[];audit_errors=[]
    instruction=Path(original['task_document']).read_text()
    class Audit(BaseHTTPRequestHandler):
        def log_message(self,*_args):pass
        def do_POST(self):
            try:
                if self.path!='/v1/chat/completions' or self.headers.get('Authorization')!='Bearer fixture-auditor-'+suffix:
                    raise ValueError('wrong isolated loopback audit request')
                length=int(self.headers.get('Content-Length','0'))
                if not 0<length<=2*1024*1024:raise ValueError('finite audit request bound')
                payload=json.loads(self.rfile.read(length));evidence=json.loads(payload['messages'][-1]['content'])
                if evidence.get('goal')!=instruction:raise ValueError('original public instruction changed')
                # Deliberately incomplete public stub: never claim task completion.
                verdict=dict(achieved=False,feedback='Finite mechanism fixture wrote an empty public API stub; original task remains incomplete.')
                audits.append(dict(verdict=verdict,goal_sha256=hashlib.sha256(instruction.encode()).hexdigest()))
                response=json.dumps(dict(choices=[dict(message=dict(content=json.dumps(verdict)),finish_reason='stop')],
                    usage=dict(prompt_tokens=10,completion_tokens=5,total_tokens=15))).encode()
                self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(response)))
                self.end_headers();self.wfile.write(response)
            except Exception as error:
                audit_errors.append(type(error).__name__+': '+str(error));self.send_error(400)
    server=ThreadingHTTPServer(('127.0.0.1',0),Audit);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    result=dict(phase='score-original',status='started',qualification='mechanism/test fixture; not formal timing or real LLM quality',
        paid_model=False,original_spec_path=str(spec_path),original_spec_sha256=original['evaluation']['spec_sha256'],
        original_spec_file_sha256=hashlib.sha256(Path(spec_path).read_bytes()).hexdigest(),
        original_task_identity=original['identity'],original_public_instruction_sha256=hashlib.sha256(instruction.encode()).hexdigest(),
        scope='actual fixed Pi/Goal + normal run_spec + retained BranchFS + unchanged original scorer',
        candidate_scope='empty run.py public API stub; no private test inspection; valid original zero is accepted')
    atomic_json(output/'result.json',result)
    try:
        os.environ[names['agent']]='fixture-agent-'+suffix
        os.environ[names['auditor']]='fixture-auditor-'+suffix
        os.environ[names['url']]='http://127.0.0.1:'+str(server.server_port)
        steps=[dict(tool='write',arguments=dict(path='run.py',content=PUBLIC_STUB)),
            dict(tool='update_goal',arguments=dict(status='blocked',reason='Finite mechanism fixture intentionally leaves the public task incomplete.')),
            dict(text='The empty public API stub is intentionally incomplete; no task success is claimed.')]
        with ScriptedProvider(steps,max_requests=6,wall_seconds=float(original['wall_seconds'])+60) as provider:
            spec=scoring_spec(original,provider.model(),names)
            args=cli.parser().parse_args(['run','--runtime-profile',original['runtime_profile']])
            spec,limits=cli.resolve_spec(args,spec)
            spec['evaluation']['spec_sha256']=spec_hash(spec);verify_spec_binding(spec)
            atomic_json(output/'spec.json',spec)
            trial=cli.run_spec(args,runtime,spec,output/'trial',resolved_limits=limits)
            score=trial.get('official_score') or {}
            result.update(fixture_http=provider.summary(),audits=audits,audit_errors=audit_errors,
                acceptance=trial.get('acceptance'),attempts=trial.get('attempts'),official_score=score,
                pregrade_measurement_seal=trial.get('pregrade_measurement_seal'),runtime_cleanup=trial.get('runtime_cleanup'))
            # Qualified zero is a successful scorer-execution witness, not task success.
            passed=(score.get('qualified') is True and score.get('grader_execution')=='completed' and score.get('timed_out') is False
                and score.get('retained_owner_cleanup_required') is True and trial.get('pregrade_measurement_seal') is not None
                and score.get('private_original_tests_unchanged') is True and bool(audits) and not audit_errors
                and all(row['verdict']['achieved'] is False for row in audits)
                and (trial.get('runtime_cleanup') or {}).get('state')=='confirmed')
            result['status']='passed' if passed else 'failed'
    except BaseException as error:
        result.update(status='failed',error_type=type(error).__name__,error=str(error));raise
    finally:
        server.shutdown();thread.join(timeout=5);server.server_close()
        for name,value in previous.items():
            if value is None:os.environ.pop(name,None)
            else:os.environ[name]=value
        atomic_json(output/'result.json',result)
    return result


def main():
    global ROOT
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root',type=Path,default=ROOT,help='existing prepared repo; explicit when helper is uploaded separately')
    parser.add_argument('--phase',choices=('before','after','fd-lifetime','fd-acceptance','score-original'),default='before')
    parser.add_argument('--spec',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--require-copy-mtime',action='store_true',help='fd-acceptance only: require ordinary file/directory copy mtime ns')
    args=parser.parse_args()
    if args.require_copy_mtime and args.phase!='fd-acceptance':parser.error('--require-copy-mtime requires --phase fd-acceptance')
    ROOT=args.project_root.resolve(strict=True)
    result=score_original(args.spec,args.output) if args.phase=='score-original' else probe(args.spec,args.output,args.phase,args.require_copy_mtime)
    print(json.dumps(result,indent=2));return 0 if result['status'] in ('reproduced','passed') else 1


if __name__=='__main__':sys.exit(main())
