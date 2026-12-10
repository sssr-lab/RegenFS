"""Owned runc-only mount namespace protecting real shared ancestor controls.

The daemon, Inspector and ZFS stay in their original mount namespace. Every
wrapped runc child protects actual ancestor files, then execs the unchanged
hash-bound absolute binary. There is no unprotected fallback.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import stat
import subprocess
import sys
import time

MOUNTINFO = Path('/proc/self/mountinfo')
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8
MS_REMOUNT, MS_BIND, MS_PRIVATE = 32, 4096, 1 << 18
CLONE_NEWNS = 0x00020000


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024), b''):
            digest.update(block)
    return digest.hexdigest()


def identity(path):
    path = Path(path)
    info = path.lstat()
    if path.resolve() != path or stat.S_ISLNK(info.st_mode):
        raise ValueError('guard identity is indirect: '+str(path))
    return [info.st_dev,info.st_ino]


def file_state(path):
    info=Path(path).stat()
    return dict(size=info.st_size,mtime_ns=info.st_mtime_ns,ctime_ns=info.st_ctime_ns,mode=info.st_mode)


def file_binding(path):
    path = Path(path).resolve(strict=True)
    if not path.is_file():
        raise ValueError('guard binary/source is not a file')
    before=file_state(path)
    value=dict(path=str(path),identity=identity(path),sha256=sha(path),file_state=before)
    if file_state(path)!=before:
        raise ValueError('guard binary/source changed during hashing')
    return value


def mounts(path):
    result = []
    decode = lambda value:re.sub(r'\\([0-7]{3})',lambda match:chr(int(match[1],8)),value)
    for line in Path(path).read_text().splitlines():
        before, separator, after = line.partition(' - ')
        fields, filesystem = before.split(), after.split()
        if separator and len(fields)>=6 and filesystem:
            result.append(dict(mount_id=fields[0],device=fields[2],root=decode(fields[3]),
                path=decode(fields[4]),options=fields[5].split(','),optional=fields[6:],filesystem=filesystem[0]))
    return result


def root_mount(cgroups, mountinfo):
    rows=[row for row in mounts(mountinfo) if row['path']==str(cgroups) and row['filesystem']=='cgroup2']
    info=Path(cgroups).stat()
    if len(rows)!=1 or rows[0]['device']!=str(os.major(info.st_dev))+':'+str(os.minor(info.st_dev)) or 'rw' not in rows[0]['options']:
        raise ValueError('guard requires the exact observed writable cgroup-v2 mount')
    return {key:rows[0][key] for key in ('mount_id','device','root')}


def ancestor_snapshot(cgroups, parent):
    cgroups, parent=Path(cgroups),Path(parent)
    if parent.resolve()!=parent or parent==cgroups or not parent.is_relative_to(cgroups):
        raise ValueError('guard parent escapes the observed cgroup mount')
    paths=[cgroups]
    current=cgroups
    for part in parent.parent.relative_to(cgroups).parts:
        current=current/part
        paths.append(current)
    return [dict(path=str(path),identity=identity(path),
        control_path=str(path/'cgroup.subtree_control'),control_identity=identity(path/'cgroup.subtree_control'),
        controllers=sorted((path/'cgroup.subtree_control').read_text().split())) for path in paths]


def prepare_guard(resources, environment):
    """Create one owned shim and run the same protection in an attached child."""
    from events import atomic_json
    from native_resource_collection import validate_parent_receipt
    parent=resources.receipt
    cgroups=Path(parent['cgroup_root'])
    validate_parent_receipt(parent,cgroups,root_mount(cgroups,MOUNTINFO))
    directory=Path(resources.output)/'runc-controller-guard'
    directory.mkdir(mode=0o700)
    binary_dir=directory/'bin'
    binary_dir.mkdir(mode=0o700)
    helper=file_binding(Path(resources.root)/'benchmark/harness/runc_controller_guard.py')
    interpreter=file_binding(Path(sys.executable))
    real=file_binding(environment['native_toolchain']['tools']['runc']['path'])
    # Active launch binding, independent of any historical setup/build proof.
    binding_path=directory/'binding.json'
    shim=binary_dir/'runc'
    command=[interpreter['path'],'-I',helper['path'],'--binding',str(binding_path),'--']
    shim.write_text('#!/bin/sh\nexec '+shlex.join(command)+' "$@"\n')
    shim.chmod(0o700)
    engine=file_binding(environment['engine_config'])
    engine_config=json.loads(Path(engine['path']).read_text())
    binding=dict(schema_version=1,parent={key:parent[key] for key in
        ('owner_token','ownership_receipt','cgroup_path','cgroup_root','cgroup_identity','mount','scope')},
        helper=helper,interpreter=interpreter,real_runc=real,shim=file_binding(shim),engine=engine,
        state_root=str(Path(engine_config['storage_planes']['runtime_root'])/'runtime-state'),
        mountinfo=str(MOUNTINFO),ancestors=ancestor_snapshot(cgroups,Path(parent['cgroup_path'])))
    atomic_json(binding_path,binding)
    descriptor=dict(status='preparing',binding_path=str(binding_path),binding_sha256=sha(binding_path),
        bin_dir=str(binary_dir),invocations_path=str(directory/'invocations.jsonl'),
        helper=helper,interpreter=interpreter,real_runc=real,shim=binding['shim'],
        ancestors_before=binding['ancestors'],state_root=binding['state_root'],
        scope='only each runc CLI child; preflight/guard CPU after attachment included in owned parent')
    parent['runc_controller_guard']=descriptor
    atomic_json(parent['ownership_receipt'],parent)
    Path(descriptor['invocations_path']).touch(mode=0o600)
    preflight=resources.helper_command([interpreter['path'],'-I',helper['path'],'--binding',str(binding_path),'--preflight'])
    observed=subprocess.run(preflight,capture_output=True,text=True,timeout=30)
    if observed.returncode:
        descriptor.update(status='unavailable',reason='runc controller guard preflight failed')
        atomic_json(directory/'preflight.json',dict(status='unavailable',exit_code=observed.returncode,
            reason='protection child refused; no real runc was executed'))
        raise RuntimeError(descriptor['reason'])
    proof=json.loads(observed.stdout)
    if proof.get('qualified') is not True or proof.get('status')!='ready':
        raise RuntimeError('runc controller guard preflight lacks protection proof')
    atomic_json(directory/'preflight.json',proof)
    descriptor.update(status='ready',preflight=proof)
    atomic_json(parent['ownership_receipt'],parent)
    return descriptor


def load_binding(path):
    path=Path(path)
    identity(path)
    body=path.read_bytes()
    binding=json.loads(body)
    parent=binding['parent']
    expected=path.parent.parent/'owned-crab-parent.json'
    if Path(parent['ownership_receipt'])!=expected:
        raise ValueError('guard owner receipt is outside its exact runtime output')
    identity(expected)
    owner=json.loads(expected.read_text())
    if owner.get('status')!='observing' or any(owner.get(key)!=value for key,value in parent.items()):
        raise ValueError('guard parent owner token/identity differs')
    digest=hashlib.sha256(body).hexdigest()
    descriptor=owner.get('runc_controller_guard') or {}
    if descriptor.get('binding_path')!=str(path) or descriptor.get('binding_sha256')!=digest:
        raise ValueError('guard binding hash differs from runtime owner')
    for key in ('real_runc','helper','interpreter','shim','engine'):
        item=binding[key]
        if (identity(item['path'])!=item['identity'] or file_state(item['path'])!=item['file_state'] or
                sha(item['path'])!=item['sha256'] or file_state(item['path'])!=item['file_state']):
            raise ValueError('guard '+key+' binary/source hash or identity changed')
    cgroups=Path(parent['cgroup_root'])
    if identity(parent['cgroup_path'])!=parent['cgroup_identity'] or root_mount(cgroups,binding['mountinfo'])!=parent['mount']:
        raise ValueError('guard live parent/mount identity changed')
    if ancestor_snapshot(cgroups,Path(parent['cgroup_path']))!=binding['ancestors']:
        raise ValueError('shared ancestor controller set or identity changed before runc')
    return binding,digest


def unshare_mount_namespace():
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.unshare(CLONE_NEWNS)!=0:
        number=ctypes.get_errno()
        raise OSError(number,'unshare(CLONE_NEWNS) failed')


def mount(source,target,flags):
    libc=ctypes.CDLL(None,use_errno=True)
    libc.mount.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_ulong,ctypes.c_void_p]
    if libc.mount(os.fsencode(source) if source is not None else None,os.fsencode(target),None,flags,None)!=0:
        number=ctypes.get_errno()
        raise OSError(number,'private runc ancestor control mount failed')


def namespace_identity():
    info=Path('/proc/self/ns/mnt').stat()
    return [info.st_dev,info.st_ino]


def verify_private_mounts(binding):
    rows=mounts(binding['mountinfo'])
    root=next(row for row in rows if row['path']==binding['parent']['cgroup_root'])
    if 'rw' not in root['options'] or any(value.startswith(('shared:','master:')) for value in root['optional']):
        raise ValueError('runc cgroup mount did not become private and remain writable')
    for item in binding['ancestors']:
        protected=[row for row in rows if row['path']==item['control_path']]
        if len(protected)!=1 or 'ro' not in protected[0]['options'] or protected[0]['filesystem']!='cgroup2':
            raise ValueError('actual ancestor control file lacks its read-only bind mount')
    if ancestor_snapshot(Path(binding['parent']['cgroup_root']),Path(binding['parent']['cgroup_path']))!=binding['ancestors']:
        raise ValueError('ancestor identity/content changed while establishing protection')
    return dict(qualified=True,protected_controls=[row['control_path'] for row in binding['ancestors']],
        cgroup_mount_private=True,parent_and_children_writable=True)


def append_event(binding_path, row):
    directory=Path(binding_path).parent
    identity(directory)
    if directory.stat().st_uid!=os.geteuid() or stat.S_IMODE(directory.stat().st_mode)!=0o700:
        raise ValueError('guard log directory is not exact private runtime ownership')
    row.update(pid=os.getpid(),monotonic_ns=time.monotonic_ns())
    fd=os.open(directory/'invocations.jsonl',os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        data=(json.dumps(row,separators=(',',':'))+'\n').encode()
        if os.write(fd,data)!=len(data):
            raise OSError('guard event append incomplete')
    finally:
        os.close(fd)


def execute(binding_path, argv, *, preflight=False):
    try:
        binding,digest=load_binding(binding_path)
        if platform.system()!='Linux':
            raise RuntimeError('runc controller guard requires Linux mount namespaces')
        before=namespace_identity()
        unshare_mount_namespace()
        after=namespace_identity()
        if before==after:
            raise RuntimeError('runc guard did not enter a new mount namespace')
        mount(None,binding['parent']['cgroup_root'],MS_PRIVATE)
        for item in binding['ancestors']:
            path=item['control_path']
            mount(path,path,MS_BIND)
            mount(None,path,MS_BIND|MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC)
        proof=verify_private_mounts(binding)
        if identity(binding['parent']['cgroup_path'])!=binding['parent']['cgroup_identity']:
            raise ValueError('guard parent identity changed before original runc exec')
        # Full hashes were checked on entry. Close the namespace-setup interval
        # with stable inode/size/mtime/ctime checks, without rehashing big binaries.
        for key in ('real_runc','helper','interpreter','shim','engine'):
            item=binding[key]
            if identity(item['path'])!=item['identity'] or file_state(item['path'])!=item['file_state']:
                raise ValueError('guard binary/source identity changed before exec')
        proof.update(status='ready',qualified=True,mount_namespace_before=before,mount_namespace_after=after)
        append_event(binding_path,dict(status='ready',kind='preflight' if preflight else 'exec',
            binding_sha256=digest,real_runc_sha256=binding['real_runc']['sha256'],proof=proof,
            argv_sha256=hashlib.sha256(json.dumps(list(argv),separators=(',',':')).encode()).hexdigest()))
        if preflight:
            return proof
        os.execve(binding['real_runc']['path'],[binding['real_runc']['path'],*argv],os.environ)
    except BaseException as error:
        try:
            append_event(binding_path,dict(status='refused',kind='preflight' if preflight else 'exec',error_type=type(error).__name__))
        except (OSError,ValueError):
            pass
        raise


def finish_guard(parent):
    descriptor=parent.get('runc_controller_guard') or {}
    after,rows=None,[]
    try:
        after=ancestor_snapshot(Path(parent['cgroup_root']),Path(parent['cgroup_path']))
        binding,digest=load_binding(descriptor['binding_path'])
        content=Path(descriptor['invocations_path']).read_bytes()
        if not content.endswith(b'\n'):
            raise ValueError('guard invocation evidence is empty or incomplete')
        rows=[json.loads(line) for line in content.splitlines()]
        if (descriptor.get('status')!='ready' or descriptor.get('preflight',{}).get('qualified') is not True or
                not any(row.get('kind')=='exec' for row in rows) or
                any(row.get('status')!='ready' or row.get('binding_sha256')!=digest or
                    row.get('proof',{}).get('qualified') is not True for row in rows)):
            raise ValueError('runc guard preflight/invocation protection failed or is unavailable')
        return dict(qualified=True,reason=None,ancestors_after=after,invocations=rows,
            invocation_count=len(rows),invocations_sha256=hashlib.sha256(content).hexdigest())
    except (OSError,ValueError,KeyError) as error:
        return dict(qualified=False,reason=type(error).__name__+': '+str(error),ancestors_after=after,
            invocations=rows,invocation_count=len(rows))


if __name__=='__main__':
    try:
        if len(sys.argv)<4 or sys.argv[1]!='--binding':
            raise ValueError('guard invocation requires its runtime binding')
        if sys.argv[3]=='--preflight' and len(sys.argv)==4:
            print(json.dumps(execute(sys.argv[2],[],preflight=True)))
        elif sys.argv[3]=='--' and len(sys.argv)>4:
            execute(sys.argv[2],sys.argv[4:])
        else:
            raise ValueError('guard invocation lacks original runc arguments')
    except Exception as error:
        print('owned runc controller guard unavailable: '+type(error).__name__,file=sys.stderr)
        raise SystemExit(125)
