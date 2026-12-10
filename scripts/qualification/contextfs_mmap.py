#!/usr/bin/env python3
"""Finite public ContextFS mmap candidate checks, using real daemon/ctl operations.

No builds, model, network, task or scorer. See patches/contextfs/README.md.
"""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

IMAGE = 'sha256:b2a41c10dde020d36fbea4643794d8791118afb77db125e61837f21a02c1a3af'
TOOL = r'''
import hashlib,json,mmap,os,sys
path,mode,value=sys.argv[1:]; data=bytes([int(value)])*16384
stream=open(path,'r+b',buffering=0); stream.truncate(len(data))
if mode=='ordinary':
    stream.seek(0); stream.write(data); os.fsync(stream.fileno()); stream.close()
else:
    mapped=mmap.mmap(stream.fileno(),len(data),flags=mmap.MAP_SHARED,prot=mmap.PROT_READ|mmap.PROT_WRITE)
    mapped[:]=data
    if mode=='fsync': mapped.flush(); os.fsync(stream.fileno())
    if mode=='close-unmap': stream.close(); mapped.close()
    else: mapped.close(); stream.close()
print(json.dumps(dict(written_sha256=hashlib.sha256(data).hexdigest(),order=mode,pid=os.getpid())))
'''
READ = r'''
import hashlib,json,mmap,sys
with open(sys.argv[1],'rb') as stream:
    data=stream.read(); rows={'read':hashlib.sha256(data).hexdigest()}
    for name,kw in [('private',dict(flags=mmap.MAP_PRIVATE,prot=mmap.PROT_READ)),('shared',dict(access=mmap.ACCESS_READ)),
                    ('explicit_shared',dict(flags=mmap.MAP_SHARED,prot=mmap.PROT_READ))]:
        try:
            with mmap.mmap(stream.fileno(),0,**kw) as mapped: rows[name]=hashlib.sha256(mapped[:]).hexdigest()
        except OSError as error: rows[name]=dict(errno=error.errno)
print(json.dumps(rows))
'''
HOLD = r'''
import hashlib,json,mmap,os,sys
path,kind=sys.argv[1:]
stream=open(path,'r+b',buffering=0)
mapped=mmap.mmap(stream.fileno(),0,flags=mmap.MAP_SHARED if kind=='shared' else mmap.MAP_PRIVATE,prot=mmap.PROT_READ)
def observe():
    result={'map':hashlib.sha256(mapped[:]).hexdigest()}
    try: result['old_fd']=hashlib.sha256(os.pread(stream.fileno(),16384,0)).hexdigest()
    except OSError as error: result['old_fd']={'errno':error.errno}
    return result
print(json.dumps(dict(ready=observe(),pid=os.getpid(),dev=os.fstat(stream.fileno()).st_dev,ino=os.fstat(stream.fileno()).st_ino)),flush=True)
for command in sys.stdin:
    if command.strip()=='close': break
    print(json.dumps(observe()),flush=True)
mapped.close();stream.close()
'''

def digest(value):
    return hashlib.sha256(bytes([value])*16384).hexdigest()

def process_identity(pid):
    proc=Path('/proc')/str(pid)
    return dict(pid=pid,starttime_ticks=int((proc/'stat').read_text().rpartition(')')[2].split()[19]),
        cgroup=(proc/'cgroup').read_text().splitlines(),
        namespace={key:os.readlink(proc/'ns'/key) for key in ('mnt','pid')})

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--daemon',type=Path,required=True)
    parser.add_argument('--control',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--public-probe',type=Path,required=True,
        help='Existing reviewed contextfs-causal-probe.py, public program literals only')
    parser.add_argument('--routing-parent',type=Path,required=True,
        help='Existing exclusively owned writable cgroup-v2 parent; no delegation changes')
    parser.add_argument('--comparison-only',action='store_true',help='Old/private counterfactual only; skips already recorded mmap RED')
    args=parser.parse_args()
    if sys.platform!='linux' or os.geteuid()!=0: raise RuntimeError('existing Linux root owner required')
    daemon=args.daemon.resolve(strict=True); control=args.control.resolve(strict=True)
    output=args.output.absolute(); parent=args.routing_parent.resolve(strict=True)
    if output.exists() or output.is_symlink(): raise FileExistsError('fresh output required')
    if not (parent/'cgroup.procs').is_file() or parent.stat().st_uid!=os.geteuid():
        raise RuntimeError('explicit owned cgroup-v2 parent required')
    if output.parent.resolve(strict=True)!=output.parent: raise RuntimeError('canonical output parent required')
    output.mkdir(mode=0o700)
    # Reuse the reviewed finite public program, without importing/executing its owner runner.
    literals={}
    for node in ast.parse(args.public_probe.read_text()).body:
        if isinstance(node,ast.Assign):
            for target in node.targets:
                if isinstance(target,ast.Name) and target.id in ('COMMON','CHILD','PUBLIC_PIP_HASHES'):
                    literals[target.id]=ast.literal_eval(node.value)
    if set(literals)!={'COMMON','CHILD','PUBLIC_PIP_HASHES'}: raise RuntimeError('public probe literals missing')
    source=output/'source'; source.mkdir(mode=0o755); source.chmod(0o755)
    (source/'payload.bin').write_bytes(bytes([65])*16384)
    mount=output/'mount'; mount.mkdir(); store=output/'store'; store.mkdir()
    ordinary=output/'ordinary'; ordinary.mkdir(); (ordinary/'control.bin').write_bytes(bytes(range(256))*64)
    socketdir=Path(tempfile.mkdtemp(prefix='ctx-mmap-',dir='/tmp')); sock=socketdir/'control.sock'
    group=parent/('ctx-mmap-'+uuid.uuid4().hex[:12]); side=group/'side'
    result=dict(status='started',comparison_only=args.comparison_only,cases=[],negative_observations={},cleanup_errors=[],
        no_models=True,no_network=True,no_original_grader=True,
        scope='finite native control fixture; not Pi/Goal or common tool-scope qualification',
        outer_post_exit_cleanup_qualified=None,source=str(source),mount=str(mount),control_socket=str(sock),cgroup=str(group),
        helper_pid=os.getpid(),holder_pids=[],holder_exits=[])
    processes=[]; native=None; container='ctx-mmap-'+uuid.uuid4().hex[:16]
    container_id=None;container_client=None
    result['container']=dict(name=container,label={'agentsfs.contextfs.fixture':container},id=None,init_identity=None)
    def save():
        temp=output/'result.tmp';temp.write_text(json.dumps(result,indent=2)+'\n');temp.replace(output/'result.json')
    def run(argv,**kwargs):
        value=subprocess.run(list(map(str,argv)),capture_output=True,text=True,timeout=30,**kwargs)
        if value.returncode: raise RuntimeError('finite command failed: '+value.stderr[-1024:])
        return value
    def ctl(*words,check=True):
        start=time.monotonic_ns()
        completed=subprocess.run([str(control),'--sock',str(sock),'--json',*map(str,words)],capture_output=True,text=True,timeout=30)
        reply=json.loads(completed.stdout) if completed.stdout else None
        row=dict(arguments=list(words),returncode=completed.returncode,reply=reply,elapsed_ns=time.monotonic_ns()-start)
        result['cases'].append(dict(native_control=row));save()
        if check and (completed.returncode or not reply or reply.get('ok') is not True): raise RuntimeError('original native control refused')
        return row
    def in_side(): (side/'cgroup.procs').write_text(str(os.getpid()))
    def tool(mode,value,cgroup=False):
        completed=run([sys.executable,'-B','-c',TOOL,mount/'payload.bin',mode,str(value)],**({'preexec_fn':in_side} if cgroup else {}))
        result['cases'].append(dict(tool=json.loads(completed.stdout),boundary='finite tool child exited/reaped; no Pi/common cgroup claim'));save()
    def read_new(value):
        rows=json.loads(run([sys.executable,'-B','-c',READ,mount/'payload.bin']).stdout)
        result['cases'].append(dict(new_fd=rows,expected=digest(value)));save()
        keys=('read','private') if args.comparison_only else ('read','private','shared','explicit_shared')
        if any(rows[key]!=digest(value) for key in keys): raise AssertionError('fresh FD/map target bytes differ')
    def holder(cgroup=False):
        process=subprocess.Popen([sys.executable,'-B','-u','-c',HOLD,str(mount/'payload.bin'),'private' if args.comparison_only else 'shared'],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,**({'preexec_fn':in_side} if cgroup else {}))
        processes.append(process)
        result['holder_pids'].append(process.pid);save()
        line=process.stdout.readline(65537)
        return process,json.loads(line) if line else dict(exit_code=process.poll())
    def observe(process):
        try:
            process.stdin.write('read\n');process.stdin.flush();line=process.stdout.readline(65537)
            return json.loads(line) if line else dict(exit_code=process.poll())
        except (BrokenPipeError,OSError) as error:return dict(error=type(error).__name__,exit_code=process.poll())
    def close_holder(process):
        try: process.stdin.write('close\n');process.stdin.flush()
        except (BrokenPipeError,OSError): pass
        _,stderr=process.communicate(timeout=5)
        result['holder_exits'].append(dict(pid=process.pid,returncode=process.returncode,stderr=stderr[-1024:]));save()
    def alarm(*_): raise TimeoutError('finite ContextFS fixture deadline')
    signal.signal(signal.SIGALRM,alarm);signal.alarm(240);save()
    try:
        group.mkdir();side.mkdir()
        with (output/'daemon.log').open('wb') as log:
            native=subprocess.Popen([str(daemon),'--source',str(source),'--mountpoint',str(mount),'--store',str(store),
                '--control-sock',str(sock),'-f','-o','allow_other,default_permissions'],stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
        result['daemon_pid']=native.pid;save();deadline=time.monotonic()+30
        while not (sock.is_socket() and os.path.ismount(mount)):
            if native.poll() is not None or time.monotonic()>deadline: raise RuntimeError('original daemon not ready; inspect preserved log')
            time.sleep(.05)
        ctl('status')
        if not args.comparison_only:
            image=json.loads(run(['docker','image','inspect',IMAGE]).stdout)[0]
            if image['Id']!=IMAGE or image.get('Config',{}).get('User','') not in ('','0','0:0'):
                raise RuntimeError('original local image or USER differs')
            script=literals['COMMON']+'\n'+literals['CHILD']
            container_id=run(['docker','create','--pull=never','--rm','-i','--name',container,'--label','agentsfs.contextfs.fixture='+container,
                '--network','none','--read-only','--user','0:0','--cpus','1','--memory','2g','--pids-limit','64',
                '--mount',f'type=bind,src={mount},dst=/tmp','--mount',f'type=bind,src={mount},dst=/app',
                '--mount',f'type=bind,src={ordinary},dst=/logs','--workdir','/app','--entrypoint','/usr/local/bin/python3',IMAGE,
                '-B','-u','-c',script]).stdout.strip()
            result['container']['id']=container_id;save()
            container_client=subprocess.Popen(['docker','start','-i','-a',container_id],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            result['container_client_pid']=container_client.pid;save()
            ready=json.loads(container_client.stdout.readline(65537))
            if ready.get('gate')!='ready' or ready.get('uid')!=0 or ready.get('gid')!=0:
                raise RuntimeError('original image startup gate unavailable')
            inspected=json.loads(run(['docker','inspect',container_id]).stdout)[0]
            if (inspected['Id']!=container_id or inspected['Image']!=IMAGE or inspected['Name']!='/'+container or
                    inspected['Config']['Labels'].get('agentsfs.contextfs.fixture')!=container or
                    inspected['HostConfig']['NetworkMode']!='none' or inspected['HostConfig']['ReadonlyRootfs'] is not True):
                raise RuntimeError('owned container identity or policy differs')
            result['container'].update(init_identity=process_identity(inspected['State']['Pid']),gate=ready,
                image=inspected['Image'],network=inspected['HostConfig']['NetworkMode'],readonly=inspected['HostConfig']['ReadonlyRootfs'])
            save()
            stdout,stderr=container_client.communicate(json.dumps(dict(pip_hashes=literals['PUBLIC_PIP_HASHES']))+'\n',timeout=30)
            result['container_exit_code']=container_client.returncode;result['container_stderr']=stderr[-4096:];save()
            if container_client.returncode: raise RuntimeError('original image public probe failed')
            result['mechanism']=json.loads(stdout);save()
            observed=result['mechanism']
            for row in observed['file_cases']:
                for case in row['cases']:
                    if case['outcome']!='returned' or case.get('public_bytes_match') is not True: raise AssertionError('mmap/read/write mechanism not green')
            for case in observed['wrapper_cases']:
                if case['outcome']!='returned' or case.get('public_bytes_match') is not True or case['callback']!=[dict(bytes=16384,public_bytes_match=True)]:
                    raise AssertionError('original pip wrapper not green')
        tool('ordinary',65);baseline=ctl('checkpoint','fixture-base')['reply']['commit']
        orders=('ordinary',) if args.comparison_only else ('fsync','unmap-close','close-unmap')
        for index,order in enumerate(orders):
            value=80+index;tool(order,value);point=ctl('checkpoint','fixture-'+order)['reply']['commit']
            tool('ordinary',99);ctl('rollback',point);read_new(value)
        # Original failure must not ACK or change the current ref/data.
        before=ctl('status')['reply']['commit'];failed=ctl('rollback','missing-public-target',check=False)
        if failed['returncode']==0 or not failed['reply'] or failed['reply'].get('ok') is not False or ctl('status')['reply']['commit']!=before:
            raise AssertionError('invalid rollback falsely acknowledged/published')
        read_new(value)
        # Negative observations are not automatically promoted to native qualification.
        ctl('rollback',baseline);tool('ordinary',66);held,ready=holder()
        ctl('rollback',baseline)
        result['negative_observations']['live_map']=dict(before=ready,after_rollback_before_reopen=observe(held))
        close_holder(held);read_new(65)
        ctl('branch','create','fixture-side');ctl('session','register','--cgroup',str(side),'--id','707','--branch','fixture-side')
        tool('ordinary',67,cgroup=True)
        first,a=holder(); second,b=holder(cgroup=True)
        result['negative_observations']['two_branch']=dict(first=a,second=b,first_after_second=observe(first),second_again=observe(second),
            expected_main=digest(65),expected_side=digest(67))
        close_holder(first);close_holder(second)
        ctl('session','unregister','--cgroup',str(side));ctl('branch','delete','fixture-side')
        result.update(status='observations_complete',required_positive_cases_passed=True,negative_review_required=True)
    except BaseException as error:
        result.update(status='failed',error=dict(type=type(error).__name__,message=str(error)[:1024]))
    finally:
        signal.alarm(55)
        for process in processes:
            try:
                if process.poll() is None: process.kill()
                process.communicate(timeout=5)
            except BaseException as error: result['cleanup_errors'].append(type(error).__name__)
        try:
            inspected=subprocess.run(['docker','inspect',container],capture_output=True,text=True,timeout=10)
            if inspected.returncode==0:
                row=json.loads(inspected.stdout)[0]
                if (row['Name']!='/'+container or row['Image']!=IMAGE or row['Config']['Labels'].get('agentsfs.contextfs.fixture')!=container
                        or (container_id is not None and row['Id']!=container_id)): raise RuntimeError('unrelated container cleanup refused')
                run(['docker','rm','-f',row['Id']])
            elif 'No such object' not in inspected.stderr and 'No such container' not in inspected.stderr: raise RuntimeError('container absence unproven')
        except BaseException as error: result['cleanup_errors'].append(type(error).__name__)
        try:
            if container_client is not None:
                if container_client.poll() is None: container_client.kill()
                container_client.communicate(timeout=5)
        except BaseException as error: result['cleanup_errors'].append(dict(stage='docker-client',type=type(error).__name__))
        try:
            if os.path.ismount(mount): run([shutil.which('fusermount3') or 'fusermount','-u',mount])
        except BaseException as error: result['cleanup_errors'].append(dict(stage='unmount',type=type(error).__name__))
        try:
            if native:
                if native.poll() is None:
                    os.killpg(native.pid,signal.SIGTERM)
                    try: native.wait(timeout=10)
                    except subprocess.TimeoutExpired: os.killpg(native.pid,signal.SIGKILL);native.wait(timeout=5)
                else: native.wait(timeout=1)
            result['daemon_exit_code']=native.returncode if native else None
        except BaseException as error: result['cleanup_errors'].append(dict(stage='native-reap',type=type(error).__name__))
        try:
            if native and native.poll() is None:
                result['socket_cleanup']='preserved_live_native_owner'
            else:
                sock.unlink(missing_ok=True);socketdir.rmdir();result['socket_cleanup']='removed_after_native_exit'
            result['fuse_mount_remaining']=os.path.ismount(mount)
        except BaseException as error: result['cleanup_errors'].append(dict(stage='socket',type=type(error).__name__))
        try:
            for directory in (side,group):
                if not directory.exists(): continue
                if (directory/'cgroup.procs').read_text().strip(): raise RuntimeError('fixture cgroup not empty')
                directory.rmdir()
        except BaseException as error: result['cleanup_errors'].append(type(error).__name__)
        signal.alarm(0);save()
    print(json.dumps(dict(status=result['status'],result=str(output/'result.json'),negative_review_required=True)))
    return 0 if result['status']=='observations_complete' and not result['cleanup_errors'] else 1

if __name__=='__main__': raise SystemExit(main())
