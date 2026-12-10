"""Private terminal grading of the exact owner-retained task environment.

This module never starts a task, checkpoints it, or resumes Pi. A terminal seal
is an admission fence and evidence boundary, not native recovery qualification.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import time

from events import atomic_json


class RetainedGradingUnsupported(RuntimeError):
    pass


def file_hash(path):
    digest=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b''):digest.update(chunk)
    return digest.hexdigest()


def close_agent_channels(gate, relay, agent_ledger, verifier_ledger):
    errors=[]
    # Even when closing the gate fails, revoke the task's transport connection.
    for name,channel in (('gate',gate),('relay',relay)):
        try:
            if channel is None:raise ValueError('missing owned channel')
            channel.close()
        except Exception:
            errors.append(name+' close unproven')
    status=gate.status() if gate is not None else {}
    if status.get('state')!='closed' or status.get('inflight')!=0:
        errors.append('model gate not closed and settled')
    deadline=time.monotonic()+3
    while relay is not None and relay.connections and time.monotonic()<deadline:
        time.sleep(.01)
    if relay is None or relay.thread.is_alive() or relay.connections:
        errors.append('Unix relay not closed and drained')
    for name,ledger in (('agent',agent_ledger),('verifier',verifier_ledger)):
        if ledger is None and name=='verifier':continue  # a W4 script, or a Goal row whose verifier is disabled
        if ledger.get('settlement_complete') is not True or ledger.get('inflight_reserved_output_tokens')!=0:
            errors.append(name+' ledger unsettled')
    if errors:raise RetainedGradingUnsupported('terminal private grading refused: '+', '.join(errors))
    return dict(qualified=True,gate_state='closed',inflight=0,relay_closed=True,
                agent_ledger=agent_ledger,verifier_ledger=verifier_ledger)


def docker_identity(info, *, name, owner, image):
    if (info.get('Name')!='/'+name or info.get('Image')!=image or
            info.get('Config',{}).get('Labels',{}).get('agentsfs.pi.owner')!=owner):
        raise RetainedGradingUnsupported('retained task ownership/image differs')
    state=info.get('State',{})
    if state.get('Running') is not True or type(state.get('Pid')) is not int or state['Pid']<=0:
        raise RetainedGradingUnsupported('retained task is not running')
    cid=info.get('Id','')
    if len(cid)!=64 or any(c not in '0123456789abcdef' for c in cid) or not state.get('StartedAt'):
        raise RetainedGradingUnsupported('retained task incarnation unavailable')
    return dict(transport='docker',container_id=cid,container_name=name,owner_run_id=owner,
                image_id=image,init_pid=state['Pid'],started_at=state['StartedAt'])


def validate_docker_identity(info, identity):
    actual=docker_identity(info,name=identity['container_name'],owner=identity['owner_run_id'],image=identity['image_id'])
    if actual!=identity:raise RetainedGradingUnsupported('retained task incarnation changed')
    return actual


def require_phase_mapping(agent, phase):
    """No inferred resource or namespace grants for a retained task.

    User/cwd/env and independent timeout are mapped per exec by the original
    grader. Docker cannot change a container's network or cgroup per exec.
    Until an exact transition is implemented, mismatches remain unsupported.
    """
    for entry in [phase,*phase.get('stages',[])]:
        effective=entry['effective']
        if any(effective.get(key)!=agent.get(key) for key in ('network','resources')):
            raise RetainedGradingUnsupported('original scorer network/resource transition unsupported in retained environment')
        if effective.get('workdir')!=agent.get('workdir'):
            raise RetainedGradingUnsupported('original scorer workdir transition unsupported')
        timeout=effective.get('timeout_sec')
        if type(timeout) not in (int,float) or not 0<timeout<float('inf'):
            raise RetainedGradingUnsupported('original scorer independent timeout unavailable')
    return phase


def seal_candidate(workspace, output, *, identity, drain, publication, channels, observation=None, archive_candidate=True):
    if any(proof.get('qualified') is not True for proof in (drain,publication,channels)):
        raise RetainedGradingUnsupported('terminal private grading requires completed drain, publication and channel seals')
    workspace=Path(workspace).resolve(strict=True);output=Path(output).resolve()
    if output==workspace or workspace in output.parents or output in workspace.parents:
        raise ValueError('private pregrade evidence must be outside task state')
    output.mkdir(parents=True,exist_ok=False)
    if not archive_candidate:
        from workspace_metadata import root_metadata
        live = workspace.stat()
        receipt = dict(schema_version=1, identity=identity, drain=drain, publication=publication,
            channels=channels, sealed_monotonic_ns=time.monotonic_ns(), workspace_metadata=root_metadata(workspace),
            live_workspace=str(workspace), live_root_identity=dict(device=live.st_dev, inode=live.st_ino), candidate_archive=dict(status='not_collected', reason='bounded execution evidence'),
            observation=observation, grader_mutations='post_measurement_only', formal_qualified=False,
            export_scope='live retained original owner; no candidate or session archive',
            atomic_service_export_qualified=False)
        atomic_json(output/'seal.json', receipt)
        return receipt
    candidate=output/'candidate'
    # Live sockets/FIFOs/devices remain in the retained task. Record their
    # exact observed type instead of manufacturing a replacement special file.
    import os,stat
    special=[];hardlinks={}
    def copy_file(source,target):
        st=Path(source).lstat()
        if stat.S_ISREG(st.st_mode):
            key=(st.st_dev,st.st_ino)
            if st.st_nlink>1 and key in hardlinks:os.link(hardlinks[key],target)
            else:
                shutil.copy2(source,target)
                if st.st_nlink>1:hardlinks[key]=target
        else:special.append(dict(path=str(Path(source).relative_to(workspace)),file_type=stat.S_IFMT(st.st_mode),mode=stat.S_IMODE(st.st_mode),rdev=st.st_rdev))
        return target
    from workspace_metadata import copy_task_tree
    copy_task_tree(workspace,candidate,copy_function=copy_file)
    from workspace_metadata import root_metadata
    workspace_metadata=root_metadata(candidate)
    entries=[]
    for path in sorted(candidate.rglob('*')):
        name=str(path.relative_to(candidate))
        if path.is_symlink():entries.append(dict(path=name,kind='symlink',target=str(path.readlink())))
        elif path.is_file():entries.append(dict(path=name,kind='file',bytes=path.stat().st_size,sha256=file_hash(path)))
        elif path.is_dir():entries.append(dict(path=name,kind='directory'))
        else:raise RetainedGradingUnsupported('pregrade candidate contains an unsupported special file')
    atomic_json(output/'candidate-oracle.json',dict(entries=entries))
    receipt=dict(schema_version=1,identity=identity,drain=drain,publication=publication,channels=channels,
                 sealed_monotonic_ns=time.monotonic_ns(),candidate='candidate',workspace_metadata=workspace_metadata,
                 candidate_oracle_sha256=hashlib.sha256((output/'candidate-oracle.json').read_bytes()).hexdigest(),
                 observation=observation,grader_mutations='post_measurement_only',formal_qualified=False,
                 export_scope='declared workspace/managed aliases; retained rootfs and services remain the original incarnation',
                 atomic_service_export_qualified=False,special_state_metadata=special,
                 limitations=['concurrent service/timer writes are not an atomic filesystem export',
                              'retention does not qualify checkpoint scope, persistent services or outside-root recovery'])
    atomic_json(output/'seal.json',receipt)
    return receipt


def freeze_publication(system, driver, *, cleanup_only=False):
    """Drain existing saves and revoke each existing caller; create no point."""
    if system=='nocp':return dict(qualified=True,scope='NoCP has no checkpoint publisher')
    if system=='agentsfs':
        if cleanup_only:
            # Move the existing final adapter stop/flush before observation.
            # Calling stop() here would add its extra explicit handoff flush.
            from agentsfs.driver import cleanup_all
            cleanup_all([('proxy', driver.stop_proxy), ('native_owner', driver.adapter._stop)])
        else:
            driver.stop()
        if driver.proxy is not None or driver.adapter.process is not None:
            raise RetainedGradingUnsupported('RegenFS native owner did not stop')
        return dict(qualified=True,scope='existing flush and resident owner stop; mounted candidate retained')
    if system in ('branchfs','deltafs-core'):
        driver.close_proxy()
        if driver.proxy is not None or driver.scopes:
            raise RetainedGradingUnsupported('external native RPC/scopes not closed')
        return dict(qualified=True,scope='existing serialized caller RPC closed and tool scopes drained')
    if system=='contextfs':
        return revoke_contextfs_control(driver)
    raise RetainedGradingUnsupported('native terminal grading fence unavailable for '+str(system))


def infrastructure_environment():
    import os
    allowed={'PATH','HOME','TMPDIR','LANG','LC_ALL','LC_CTYPE','SSL_CERT_FILE','SSL_CERT_DIR',
             'DOCKER_HOST','DOCKER_TLS_VERIFY','DOCKER_CERT_PATH','DOCKER_CONTEXT','DOCKER_CONFIG'}
    return {key:value for key,value in os.environ.items() if key in allowed}


def validate_descriptor(descriptor, *, docker='docker', admission=True, inspect_live=True):
    import subprocess
    identity=descriptor['identity']
    seal_name = descriptor.get('pregrade_seal_path')
    revoked = Path(seal_name).parent/'handle-revoked.json' if seal_name else None
    if admission and revoked is not None and (revoked.exists() or revoked.is_symlink()):
        raise RetainedGradingUnsupported('retained private handle permanently revoked')
    if descriptor.get('schema_version')!=1 or descriptor.get('terminal_seal',{}).get('qualified') is not True:
        raise RetainedGradingUnsupported('owner-issued terminal retained handle missing')
    try:
        seal_path=Path(descriptor['pregrade_seal_path'])
        if (seal_path.is_symlink() or not seal_path.is_file() or
                hashlib.sha256(seal_path.read_bytes()).hexdigest()!=descriptor['pregrade_seal_sha256']):
            raise ValueError('seal artifact differs')
        measurement=descriptor.get('measurement_storage')
        if measurement is not None:
            storage_path=Path(measurement['path'])
            if (storage_path.is_symlink() or not storage_path.is_file() or
                    hashlib.sha256(storage_path.read_bytes()).hexdigest()!=measurement['sha256']):
                raise ValueError('measurement artifact differs')
        elif not terminal_collection(descriptor.get('measurement_attempt'), failed=True):
            raise ValueError('terminal measurement attempt unavailable')
        seal=json.loads(seal_path.read_text());binding=descriptor['binding']
        if descriptor.get('benchmark_control') != binding.get('benchmark_control'):
            raise ValueError('benchmark control grading attachment differs from owner seal')
        manifest=Path(binding['task_manifest_path'])
        if (seal['identity']!=binding or binding['environment_incarnation']!=identity or
                any(seal[name].get('qualified') is not True for name in ('drain','publication','channels')) or
                manifest.is_symlink() or not manifest.is_file() or
                hashlib.sha256(manifest.read_bytes()).hexdigest()!=binding['task_manifest_sha256']):
            raise ValueError('seal binding differs')
    except (KeyError,ValueError,OSError,TypeError) as error:
        raise RetainedGradingUnsupported('owner measurement seal unavailable or changed') from error
    if not inspect_live:
        return identity
    if identity['transport']=='docker':
        result=subprocess.run([docker,'inspect',identity['container_id']],capture_output=True,
                              timeout=15,env=infrastructure_environment())
        if result.returncode:raise RetainedGradingUnsupported('retained task inspection unavailable')
        validate_docker_identity(json.loads(result.stdout)[0],identity)
    elif identity['transport']=='crab':
        actual=crab_command(descriptor,operation='identity')
        if actual!=identity:raise RetainedGradingUnsupported('retained native incarnation differs')
    else:raise RetainedGradingUnsupported('unknown owned retained transport')
    return identity



def sealed_workspace_root(descriptor, workspace):
    """Before private grading, match actual roots to the immutable terminal seal.

    Initial image attributes remain provenance; task-authored final attributes
    are bound by the existing seal hash. Later grader mutations are outside it.
    """
    from workspace_metadata import check_root
    validate_descriptor(descriptor, inspect_live=False)
    try:
        seal_path = Path(descriptor['pregrade_seal_path'])
        seal = json.loads(seal_path.read_text())
        if seal.get('candidate_archive', {}).get('status') == 'not_collected':
            if 'pregrade_candidate' in descriptor or seal['live_workspace'] != str(Path(workspace).resolve(strict=True)):
                raise ValueError('live workspace differs from seal')
            actual = Path(workspace).stat()
            if seal['live_root_identity'] != dict(device=actual.st_dev, inode=actual.st_ino):
                raise ValueError('live workspace root identity changed')
            return check_root(workspace, seal['workspace_metadata'])
        candidate = Path(descriptor['pregrade_candidate'])
        if seal['candidate'] != 'candidate' or candidate != seal_path.parent / 'candidate':
            raise ValueError('candidate path differs from seal')
        expected = seal['workspace_metadata']
        check_root(candidate, expected)
        return check_root(workspace, expected)
    except (KeyError, ValueError, OSError, TypeError) as error:
        raise RetainedGradingUnsupported('sealed final WORKDIR root metadata unavailable or changed') from error


def validate_private_environment(environment):
    if any(not isinstance(key,str) or not key or key.startswith('#') or
           any(char in key for char in ('=','\0','\n','\r')) or any(char.isspace() for char in key) or
           not isinstance(value,str) or any(char in value for char in ('\0','\n','\r'))
           for key,value in environment.items()):
        raise ValueError('private environment cannot be represented faithfully')


def private_exec(descriptor, command, *, cwd, user, environment, timeout, docker='docker', stdin=None, stdout_file=None, stdout_limit=None):
    """Exact retained exec; environment values never reach argv or client env."""
    import os
    import subprocess
    import sys
    import tempfile
    environment = {**environment, **descriptor.get('benchmark_control', {}).get('environment', {})}
    validate_private_environment(environment)
    identity=validate_descriptor(descriptor,docker=docker)
    if identity['transport']=='crab':
        if stdin is not None or stdout_file is not None:raise ValueError('native private exec stream is unsupported')
        if user is not None:
            user=native_equivalent_user(descriptor,user,descriptor['binding']['native_process_user'])
        try:
            value=crab_command(descriptor,operation='exec',command=command,cwd=cwd,user=user,environment=environment,timeout=timeout)
        except BaseException:
            receipt = cancel_retained_execution(descriptor, reason='native private execution failed', docker=docker)
            if not receipt['qualified']:
                raise RetainedGradingUnsupported('native cleanup unproven: '+str(receipt.get('error'))) from None
            raise
        return subprocess.CompletedProcess([],value['returncode'],value['stdout'].encode(),value['stderr'].encode())
    with tempfile.TemporaryFile() as variables:
        variables.write(''.join(key+'='+value+'\n' for key,value in environment.items()).encode())
        variables.flush();variables.seek(0);fd=variables.fileno()
        fdroot='/proc/self/fd/' if sys.platform.startswith('linux') else '/dev/fd/'
        argv=[docker,'exec',*(['-i'] if stdin is not None else []),'--env-file',fdroot+str(fd),'--workdir',cwd]
        if user is not None:argv+=['--user',str(user)]
        argv+=[identity['container_id'],'bash','-c',command]
        try:
            if stdout_file is not None:
                import selectors
                if type(stdout_limit) is not int or stdout_limit<1:raise ValueError('private stdout bound missing')
                process=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    pass_fds=(fd,),env=infrastructure_environment())
                errors=bytearray();error_hash=hashlib.sha256();error_bytes=0;written=0;deadline=time.monotonic()+timeout
                try:
                    with selectors.DefaultSelector() as selector:
                        for stream in (process.stdout,process.stderr):selector.register(stream,selectors.EVENT_READ)
                        while selector.get_map():
                            remaining=deadline-time.monotonic()
                            if remaining<=0:raise subprocess.TimeoutExpired(argv,timeout)
                            for key,_ in selector.select(remaining):
                                chunk=os.read(key.fd,65536)
                                if not chunk:selector.unregister(key.fileobj);continue
                                if key.fileobj is process.stdout:
                                    if written+len(chunk)>stdout_limit:raise ValueError('private stdout exceeds bounded transfer')
                                    stdout_file.write(chunk);written+=len(chunk)
                                else:
                                    error_bytes+=len(chunk);error_hash.update(chunk);errors.extend(chunk[:max(0,8192-len(errors))])
                    result=subprocess.CompletedProcess([],process.wait(timeout=max(0,deadline-time.monotonic())),b'',bytes(errors))
                except BaseException as error:
                    if process.poll() is None:process.kill()
                    process.wait(timeout=5)
                    error.stderr=bytes(errors);error.stderr_bytes=error_bytes;error.stderr_sha256=error_hash.hexdigest();error.stderr_complete=False
                    raise
                finally:
                    process.stdout.close();process.stderr.close()
                result.stderr_bytes=error_bytes;result.stderr_sha256=error_hash.hexdigest()
                return result
            return subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,
                                  pass_fds=(fd,),env=infrastructure_environment(),
                                  **({'stdin':stdin} if stdin is not None else {}))
        except BaseException as error:
            receipt = cancel_retained_execution(descriptor, reason='private execution cancelled', docker=docker)
            if not receipt['qualified']:
                failed=RetainedGradingUnsupported('retained cleanup unproven: '+str(receipt.get('error')))
                for key in ('stderr','stderr_bytes','stderr_sha256','stderr_complete'):
                    if hasattr(error,key):setattr(failed,key,getattr(error,key))
                raise failed from None
            raise



def confined_rootfs_path(descriptor, path):
    from pathlib import PurePosixPath
    name=PurePosixPath(str(path));root=Path(descriptor['identity']['rootfs_path'])
    if not name.is_absolute() or '..' in name.parts or not name.parts[1:]:raise ValueError('private path escapes rootfs')
    if name.parts[1] not in ('tests','logs','agentsfs-verifier-bootstrap'):
        raise ValueError('private transfer path is outside original grader roots')
    target=root.joinpath(*name.parts[1:])
    if root.is_symlink() or root.resolve()!=root:raise ValueError('owned rootfs is indirect')
    for part in [target,*target.parents]:
        if part==root:break
        if part.is_symlink():raise ValueError('private transfer target is indirect')
    return target


def _private_parts(path):
    from pathlib import PurePosixPath
    name=PurePosixPath(str(path))
    if not name.is_absolute() or '..' in name.parts or len(name.parts)<2 or name.parts[1] not in ('tests','logs','agentsfs-verifier-bootstrap'):
        raise ValueError('private transfer path escapes original grader roots')
    return name.parts[1:]


def _rootfs_dir_fd(descriptor,parts,*,create=False):
    import os
    root=Path(descriptor['identity']['rootfs_path'])
    if root.resolve()!=root:raise ValueError('owned rootfs is indirect')
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
    fd=os.open(root,flags)
    try:
        for part in parts:
            created=False
            try:child=os.open(part,flags,dir_fd=fd)
            except FileNotFoundError:
                if not create:raise
                os.mkdir(part,0o755,dir_fd=fd);child=os.open(part,flags,dir_fd=fd);created=True
            os.close(fd);fd=child
            if created:os.fchmod(fd,0o755)
        return fd
    except BaseException:
        os.close(fd);raise ValueError('private rootfs transfer target is indirect or unavailable') from None


def copy_private_to_rootfs(descriptor, source, target):
    """Binary copy through directory FDs; task symlink races cannot escape."""
    import os,stat
    source=Path(source);parts=_private_parts(target)
    if source.is_symlink():raise ValueError('private source is indirect')
    paths=[source,*source.rglob('*')] if source.is_dir() else [source]
    if any(path.is_symlink() or not (path.is_dir() or path.is_file()) for path in paths):
        raise ValueError('private source contains an indirect or special entry')
    if sum(path.stat().st_size for path in paths if path.is_file())>256*1024*1024:
        raise ValueError('private original asset exceeds bounded transfer')
    def copy_file(path,names):
        parent=_rootfs_dir_fd(descriptor,names[:-1],create=True)
        try:
            fd=os.open(names[-1],os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600,dir_fd=parent)
            try:
                observed=os.fstat(fd)
                if not stat.S_ISREG(observed.st_mode) or observed.st_nlink!=1:
                    raise ValueError('private upload target is indirect or shared')
                os.ftruncate(fd,0)
                with path.open('rb') as stream,os.fdopen(fd,'wb',closefd=False) as output:shutil.copyfileobj(stream,output,1024*1024)
                os.fchmod(fd,stat.S_IMODE(path.stat().st_mode))
            finally:os.close(fd)
        except OSError:raise ValueError('private upload target is indirect or unavailable') from None
        finally:os.close(parent)
    if source.is_dir():
        directories=[((*parts,*path.relative_to(source).parts),stat.S_IMODE(path.stat().st_mode))
                     for path in paths if path.is_dir()]
        fd=_rootfs_dir_fd(descriptor,parts,create=True);os.close(fd)
        for path in paths[1:]:
            names=(*parts,*path.relative_to(source).parts)
            if path.is_dir():fd=_rootfs_dir_fd(descriptor,names,create=True);os.close(fd)
            else:copy_file(path,names)
        for names,mode in sorted(directories,key=lambda row:len(row[0]),reverse=True):
            fd=_rootfs_dir_fd(descriptor,names)
            try:os.fchmod(fd,mode)
            finally:os.close(fd)
    else:copy_file(source,parts)


def copy_private_from_rootfs(descriptor,source,target):
    import os,stat
    parts=_private_parts(source);parent=_rootfs_dir_fd(descriptor,parts[:-1]);total=[0]
    def transfer(directory,name,destination):
        observed=os.stat(name,dir_fd=directory,follow_symlinks=False)
        if stat.S_ISDIR(observed.st_mode):
            fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=directory)
            try:
                destination.mkdir(parents=True,exist_ok=True)
                for entry in os.listdir(fd):transfer(fd,entry,destination/entry)
            finally:os.close(fd)
        elif stat.S_ISREG(observed.st_mode) and observed.st_nlink==1:
            if total[0]+observed.st_size>256*1024*1024:raise ValueError('private grader output exceeds bounded transfer')
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=directory)
            try:
                destination.parent.mkdir(parents=True,exist_ok=True)
                with os.fdopen(fd,'rb',closefd=False) as stream,destination.open('wb') as output:
                    while True:
                        chunk=stream.read(min(1024*1024,256*1024*1024-total[0]+1))
                        if not chunk:break
                        total[0]+=len(chunk)
                        if total[0]>256*1024*1024:raise ValueError('private grader output grew beyond bounded transfer')
                        output.write(chunk)
            finally:os.close(fd)
        else:raise ValueError('private grader output is indirect or special')
    try:transfer(parent,parts[-1],Path(target))
    finally:os.close(parent)


def _private_download_error(descriptor, error, observed=None, *, stage='retained_download'):
    """Private host evidence only; callers expose the reference, never stderr."""
    import os,subprocess,uuid
    observed=observed or error
    raw=getattr(observed,'stderr',b'') or b''
    if isinstance(raw,str):raw=raw.encode()
    root=Path(descriptor['pregrade_seal_path']).parent/'private-transfer-errors'
    root.mkdir(mode=0o700,exist_ok=True)
    if root.is_symlink() or root.stat().st_mode&0o777!=0o700:raise ValueError('private transfer evidence root differs')
    path=root/('download-'+uuid.uuid4().hex+'.json')
    count=getattr(observed,'stderr_bytes',len(raw))
    value=dict(stage=stage,returncode=getattr(observed,'returncode',None),exception_type=type(error).__name__,timed_out=isinstance(error,subprocess.TimeoutExpired),
        stderr=raw[:8192].decode(errors='replace').encode()[:8192].decode(errors='ignore'),stderr_bytes=count,
        stderr_sha256=getattr(observed,'stderr_sha256',hashlib.sha256(raw).hexdigest()),stderr_truncated=count>8192,
        stderr_complete=getattr(observed,'stderr_complete',isinstance(observed,subprocess.CompletedProcess)),
        container_id=descriptor['identity'].get('container_id'))
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as stream:json.dump(value,stream)
    error.private_transfer_error=dict(path=str(path),sha256=file_hash(path))


def _extract_private_download(archive, source, target):
    """Validate the whole bounded archive before FD-relative host writes."""
    import os,stat,tarfile
    from pathlib import PurePosixPath
    base=PurePosixPath(str(source)).name;members=[];seen=set();total=0
    with tarfile.open(fileobj=archive,mode='r:') as payload:
        for member in payload:
            name=PurePosixPath(member.name)
            if (name.is_absolute() or '..' in name.parts or not name.parts or name.parts[0]!=base or
                    name.parts in seen or not (member.isdir() or member.isfile())):
                raise ValueError('indirect or invalid private download archive')
            seen.add(name.parts);total+=member.size
            if member.size<0 or total>256*1024*1024:raise ValueError('private download data exceeds bounded transfer')
            members.append((member,name.parts[1:]))
        if not members or members[0][1]:raise ValueError('private download root absent')
        root_member=members[0][0];target=Path(target).absolute()
        if target.is_symlink():raise ValueError('indirect private download destination')
        if root_member.isdir() and target.is_dir() and not str(source).endswith('/.'):
            target=target/base
        elif root_member.isfile() and target.is_dir():target=target/base
        flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
        def directory(path):
            fd=os.open('/',flags)
            try:
                for part in path.parts[1:]:
                    if part in ('.','..'):raise ValueError('private download destination escapes')
                    child=os.open(part,flags,dir_fd=fd);os.close(fd);fd=child
                return fd
            except BaseException:os.close(fd);raise
        modes=[]
        for member,relative in members:
            path=target.joinpath(*relative)
            parent=directory(path.parent)
            try:
                if member.isdir():
                    try:os.mkdir(path.name,0o700,dir_fd=parent);created=True
                    except FileExistsError:created=False
                    fd=os.open(path.name,flags,dir_fd=parent);os.close(fd)
                    if relative or created:modes.append((path,member.mode&0o7777))
                else:
                    fd=os.open(path.name,os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600,dir_fd=parent)
                    try:
                        info=os.fstat(fd)
                        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise ValueError('indirect or shared private destination')
                        os.ftruncate(fd,0)
                        with payload.extractfile(member) as stream,os.fdopen(fd,'wb',closefd=False) as output:shutil.copyfileobj(stream,output,1024*1024)
                        os.fchmod(fd,member.mode&0o7777)
                    finally:os.close(fd)
            finally:os.close(parent)
        for path,mode in reversed(modes):
            fd=directory(path)
            try:os.fchmod(fd,mode)
            finally:os.close(fd)


def private_copy(descriptor, source, target, *, upload, docker='docker'):
    import subprocess
    identity=validate_descriptor(descriptor,docker=docker)
    remote=target if upload else source
    # Validate path domain before either transport. Docker validates parents
    # inside the owned namespace; CRAB validates the independently bound rootfs.
    from pathlib import PurePosixPath
    name=PurePosixPath(str(remote))
    if not name.is_absolute() or '..' in name.parts or len(name.parts)<2 or name.parts[1] not in ('tests','logs','agentsfs-verifier-bootstrap'):
        raise ValueError('private transfer outside original grader roots')
    if identity['transport']=='crab':
        if upload:copy_private_to_rootfs(descriptor,source,target)
        else:copy_private_from_rootfs(descriptor,source,target)
        return
    import shlex
    parents=[str(name),*[str(parent) for parent in name.parents if str(parent)!='/']]
    guard=' && '.join('[ ! -L '+shlex.quote(part)+' ]' for part in parents)
    try:checked=private_exec(descriptor,guard,cwd='/',user='root',environment={},timeout=30,docker=docker)
    except Exception as error:
        if not upload:_private_download_error(descriptor,error,stage='download_path_guard')
        raise
    if checked.returncode:
        error=ValueError('private transfer target is indirect')
        if not upload:_private_download_error(descriptor,error,checked,stage='download_path_guard')
        raise error
    if upload:
        paths=[Path(source),*Path(source).rglob('*')] if Path(source).is_dir() else [Path(source)]
        if any(path.is_symlink() for path in paths) or sum(path.stat().st_size for path in paths if path.is_file())>256*1024*1024:
            raise ValueError('private transfer source is indirect or exceeds bound')
        source=Path(source)
        directory=source.is_dir()
        destination_directory=False
        if not directory:
            checked_directory=private_exec(descriptor,'test -d '+shlex.quote(str(name)),cwd='/',user='root',environment={},timeout=30,docker=docker)
            if checked_directory.returncode not in (0,1):raise RuntimeError('private upload target inspection failed')
            destination_directory=checked_directory.returncode==0
        parent=str(name if directory or destination_directory else name.parent)
        made=private_exec(descriptor,'mkdir -p '+shlex.quote(parent),cwd='/',user='root',environment={},timeout=30,docker=docker)
        if made.returncode:raise RuntimeError('private upload directory unavailable')
        # Docker's archive upload rejects ReadonlyRootfs CONFIG even after the
        # exact original-grading root transition. Exec observes the actual RW
        # mount; keep binary assets in an anonymous stdin file, never argv/env.
        import tarfile,tempfile
        with tempfile.TemporaryFile() as archive:
            with tarfile.open(fileobj=archive,mode='w') as payload:
                for path in paths:
                    if directory:
                        member='.' if path==source else str(path.relative_to(source))
                    else:
                        member=source.name if destination_directory else name.name
                    payload.add(path,arcname=member,recursive=False)
            archive.flush();archive.seek(0)
            command='/bin/tar --extract --file=- --no-same-owner --same-permissions --directory '+shlex.quote(parent)
            copied=private_exec(descriptor,command,cwd='/',user='root',environment={},timeout=60,docker=docker,stdin=archive)
        if copied.returncode:raise RuntimeError('private original grader upload failed')
        return
    else:
        # Check the complete live result tree before exact-exec archive output.
        # Shared files, symlinks/special payloads and oversized trees fail closed;
        # extraction independently validates the bounded anonymous archive.
        query='test -z "$(find '+shlex.quote(str(name))+' ! -type d \\( ! -type f -o -links +1 \\) -print -quit)" && du -sk '+shlex.quote(str(name))
        import tempfile
        copied=None;stage='download_scan'
        try:
            copied=private_exec(descriptor,query,cwd='/',user='root',environment={},timeout=30,docker=docker)
            try:size_kib=int(copied.stdout.split(None,1)[0])
            except (ValueError,IndexError):raise ValueError('private grader output size unavailable') from None
            if copied.returncode or size_kib<0 or size_kib>256*1024:
                raise ValueError('private grader output exceeds bounded transfer or contains indirect state')
            copied=None;stage='download_tar'
            with tempfile.TemporaryFile() as archive:
                command='/bin/tar --create --file=- --directory '+shlex.quote(str(name.parent))+' -- '+shlex.quote(name.name)
                copied=private_exec(descriptor,command,cwd='/',user='root',environment={},timeout=60,docker=docker,
                    stdout_file=archive,stdout_limit=288*1024*1024)
                if copied.returncode:raise RuntimeError('private original grader transfer failed')
                archive.flush();archive.seek(0)
                stage='download_extract'
                _extract_private_download(archive,source,target)
        except Exception as error:
            _private_download_error(descriptor,error,copied,stage=stage)
            raise


def crab_command(descriptor, **operation):
    """Separate locked CRAB interpreter; private payload travels only over stdin."""
    import subprocess
    import sys
    bootstrap="import runpy,sys;sys.path.insert(0,sys.argv.pop(1));runpy.run_path(sys.argv.pop(1),run_name='__main__')"
    result=subprocess.run([descriptor['crab_python'],'-I','-B','-X','pycache_prefix=/dev/null','-c',bootstrap,
                           str(Path(__file__).parent),str(Path(__file__).resolve()),'--crab-private'],
                          input=json.dumps(dict(descriptor=descriptor,operation=operation)).encode(),
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          timeout=operation.get('timeout',30)+30,env=infrastructure_environment())
    if result.returncode:raise RetainedGradingUnsupported('owned native private transport failed')
    if len(result.stdout)>256*1024*1024:raise ValueError('private transport result exceeds bound')
    return json.loads(result.stdout)


def _crab_private_main():
    import sys
    from crab import Engine
    from crab.daemon import DaemonClient
    from methods.crab_daemon import native_identity
    payload = json.load(sys.stdin)
    descriptor, operation = payload['descriptor'], payload['operation']
    identity = descriptor['identity']
    client = DaemonClient(descriptor['crab_socket'])
    if operation['operation'] == 'cancel':
        # Engine.connect() reads /info through the ordinary route lock. The
        # independent cancellation endpoint must be reachable without that read.
        native = {key:value for key,value in identity.items() if key != 'transport'}
        value = client.post_json('/agentsfs/cancel-grading/'+identity['sandbox_id'],
            dict(identity=native, binding=descriptor['private_exec_binding']), timeout_seconds=35)['result']
    else:
        engine = Engine.connect(descriptor['crab_socket'])
        actual = dict(native_identity(engine, identity['sandbox_id']), transport='crab')
        if actual != identity:
            raise ValueError('native retained incarnation differs')
        if operation['operation'] == 'identity':
            value = actual
        elif operation['operation'] == 'open-grading-root':
            value = client.post_json('/agentsfs/open-grading-root/'+identity['sandbox_id'],
                dict(descriptor=descriptor),timeout_seconds=15)['result']
        elif operation['operation'] == 'exec':
            body = {key:operation[key] for key in ('command','cwd','user','environment','timeout')}
            value = client.post_json('/agentsfs/private-exec/'+identity['sandbox_id'],
                body, timeout_seconds=operation['timeout']+30)['result']
        else:
            raise ValueError('private native operation unsupported')
    json.dump(value, sys.stdout)
    # Do not enter Sandbox context, call kill(), or stop the original engine.


def revoke_contextfs_control(driver, *, proc_root=Path('/proc')):
    import os
    import stat
    directory=getattr(driver,'socket_directory',None)
    if directory is None or getattr(driver,'socket_directory_identity',None) is None:
        raise RetainedGradingUnsupported('ContextFS old socket-file bind cannot be revoked safely')
    directory=Path(directory);socket=Path(driver.socket)
    st=directory.lstat()
    if (directory.is_symlink() or (st.st_dev,st.st_ino)!=driver.socket_directory_identity or
            st.st_uid!=os.geteuid() or socket.parent!=directory):
        raise RetainedGradingUnsupported('ContextFS socket directory ownership differs')
    sockstat=socket.lstat()
    if not stat.S_ISSOCK(sockstat.st_mode) or sockstat.st_uid!=os.geteuid():
        raise RetainedGradingUnsupported('ContextFS owned socket inode unavailable')
    daemon=driver.daemon;proc=Path(proc_root)/str(daemon.pid)
    before=(proc/'stat').read_text().rpartition(')')[2].split()[19]
    def inspect_clients():
        if daemon.poll() is not None:raise RetainedGradingUnsupported('ContextFS owning daemon exited')
        fd_inodes=set()
        for fd in (proc/'fd').iterdir():
            try:target=os.readlink(fd)
            except FileNotFoundError:continue
            if target.startswith('socket:['):fd_inodes.add(target[8:-1])
        listen=[]
        for line in (proc/'net/unix').read_text().splitlines()[1:]:
            fields=line.split()
            if len(fields)<7 or fields[6] not in fd_inodes or fields[4]!='0001':continue
            if fields[3]=='00010000' and fields[5]=='01' and len(fields)==8 and fields[7]==str(socket):listen.append(fields[6])
            else:raise RetainedGradingUnsupported('ContextFS connected/unclassified native control client remains')
        if len(listen)!=1:raise RetainedGradingUnsupported('ContextFS exact sole listener unavailable')
        return listen
    listeners=inspect_clients()
    current=socket.lstat()
    if (current.st_dev,current.st_ino)!=(sockstat.st_dev,sockstat.st_ino):
        raise RetainedGradingUnsupported('ContextFS socket inode replaced')
    socket.unlink()
    inspect_clients()
    if (proc/'stat').read_text().rpartition(')')[2].split()[19]!=before:
        raise RetainedGradingUnsupported('ContextFS daemon incarnation replaced')
    return dict(qualified=True,scope='owned directory socket path revoked after all extension clients ended; FUSE remains live',
                daemon_pid=daemon.pid,daemon_starttime=before,listener_inodes=listeners,accepted_clients=0,
                socket_inode=sockstat.st_ino,socket_directory_inode=st.st_ino)



def _root_mount(lines):
    rows=[line.split() for line in lines.splitlines()]
    roots=[row for row in rows if len(row)>7 and row[4]=='/' and '-' in row]
    if len(roots)!=1:
        raise RetainedGradingUnsupported('exact retained root mount unavailable')
    return roots[0]



def retained_root_identity(pid, *, proc_root=Path('/proc')):
    proc=Path(proc_root)/str(pid)
    root=proc.joinpath('root').stat()
    return dict(init_pid=pid,start=proc.joinpath('stat').read_text().rsplit(')',1)[1].split()[19],
        mount_namespace_inode=proc.joinpath('ns/mnt').stat().st_ino,
        root_device=root.st_dev,root_inode=root.st_ino,
        root_mount_id=int(_root_mount(proc.joinpath('mountinfo').read_text())[0]))

def remount_retained_root(pid, *, expected=None, proc_root=Path('/proc'), run=None, readonly=False):
    """Host-only transition of one pinned namespace's root mount.

    Terminal grading makes the read-only agent root writable. readonly=True
    makes a writable root read-only again: a CRAB restore (CRIU) brings the
    root back writable although its bundle declares it read-only.
    """
    import os,subprocess,sys
    run=run or subprocess.run
    if type(pid) is not int or pid<=1:
        raise RetainedGradingUnsupported('retained root transition PID differs')
    proc=Path(proc_root)/str(pid)
    start=proc.joinpath('stat').read_text().rsplit(')',1)[1].split()[19]
    observed=retained_root_identity(pid,proc_root=proc_root)
    if expected is not None and observed!=expected:
        raise RetainedGradingUnsupported('retained root identity differs from measured agent seal')
    before=proc.joinpath('mountinfo').read_text();root=_root_mount(before)
    options=root[5].split(',')
    if readonly:
        if 'rw' not in options:
            raise RetainedGradingUnsupported('restored agent root was not writable before its read-only remount')
    elif 'ro' not in options:
        raise RetainedGradingUnsupported('controlled agent root was not read-only before original grading')
    rootfd=os.open(proc/'root',os.O_RDONLY|os.O_DIRECTORY)
    nsfd=os.open(proc/'ns/mnt',os.O_RDONLY)
    try:
        rootstat=os.fstat(rootfd);nsstat=os.fstat(nsfd)
        if ((rootstat.st_dev,rootstat.st_ino)!=(observed['root_device'],observed['root_inode']) or
                nsstat.st_ino!=observed['mount_namespace_inode'] or retained_root_identity(pid,proc_root=proc_root)!=observed):
            raise RetainedGradingUnsupported('retained root identity changed before remount')
        if nsstat.st_ino==Path(proc_root).joinpath('self/ns/mnt').stat().st_ino:
            raise RetainedGradingUnsupported('refusing host mount namespace transition')
        flags={'nosuid':2,'nodev':4,'noexec':8,'sync':16,'dirsync':128,'nosymfollow':256,
               'noatime':1024,'nodiratime':2048,'relatime':1<<21,'strictatime':1<<24,'lazytime':1<<25}
        retained=sum(value for name,value in flags.items() if name in options)|(1 if readonly else 0)  # MS_RDONLY
        program = """import ctypes,os,sys
libc=ctypes.CDLL(None,use_errno=True)
namespace,root,flags=map(int,sys.argv[1:])
os.setns(namespace,0)
os.fchdir(root);os.chroot('.');os.chdir('/')
if libc.mount(None,b'/',None,ctypes.c_ulong(4096|32|flags),None):
    error=ctypes.get_errno();raise OSError(error,os.strerror(error))
"""
        result=run([sys.executable,'-I','-B','-c',program,str(nsfd),str(rootfd),str(retained)],
            pass_fds=(nsfd,rootfd),capture_output=True,timeout=10,env=infrastructure_environment())
        if result.returncode:
            raise RetainedGradingUnsupported('exact retained root remount failed')
        after=proc.joinpath('mountinfo').read_text();changed=_root_mount(after)
        old,new=('rw','ro') if readonly else ('ro','rw')
        expected=list(root);expected[5]=','.join(new if item==old else item for item in options)
        if (changed!=expected or [line for line in before.splitlines() if line.split()[4]!='/']!=
                [line for line in after.splitlines() if line.split()[4]!='/'] or
                proc.joinpath('stat').read_text().rsplit(')',1)[1].split()[19]!=start or
                proc.joinpath('ns/mnt').stat().st_ino!=nsstat.st_ino or
                (proc.joinpath('root').stat().st_dev,proc.joinpath('root').stat().st_ino)!=(rootstat.st_dev,rootstat.st_ino)):
            raise RetainedGradingUnsupported('retained identity/submounts changed across grading transition')
        return dict(qualified=True,init_pid=pid,mount_namespace_inode=nsstat.st_ino,
            root_mount_id=int(root[0]),before='writable' if readonly else 'read-only',
            after='read-only' if readonly else 'writable',readonly_submounts_preserved=True,
            scope=('exact restored root mount only; bundle-declared read-only root after native restore' if readonly
                   else 'exact retained root mount only; terminal original grading'))
    finally:
        os.close(nsfd);os.close(rootfd)


def enter_original_grading(descriptor, *, docker='docker'):
    profile=descriptor.get('binding',{}).get('agent_filesystem_profile')
    if profile is None:
        return None
    if profile.get('id')!='controlled-system-root-v1':
        raise RetainedGradingUnsupported('original grading controlled profile differs')
    identity=validate_descriptor(descriptor,docker=docker)
    existing=descriptor.get('original_grading_root')
    if existing is not None:
        path=Path(existing['path'])
        if path.is_symlink() or file_hash(path)!=existing['sha256'] or json.loads(path.read_text()).get('qualified') is not True:
            raise RetainedGradingUnsupported('original grading root receipt differs')
        return json.loads(path.read_text())
    try:
        if identity['transport']=='crab':
            proof=crab_command(descriptor,operation='open-grading-root')
        else:
            expected=descriptor['binding'].get('agent_root_identity')
            if expected is None:raise RetainedGradingUnsupported('measured agent root identity unavailable')
            proof=remount_retained_root(identity['init_pid'],expected=expected)
        if proof.get('qualified') is not True:
            raise RetainedGradingUnsupported('original grading writable-root transition unqualified')
        path=Path(descriptor['pregrade_seal_path']).parent/'original-grading-root.json'
        with path.open('x') as stream:json.dump(proof,stream,sort_keys=True)
        descriptor['original_grading_root']=dict(path=str(path),sha256=file_hash(path))
        atomic_json(path.parent/'owned-handle.json',descriptor)
        return proof
    except BaseException:
        revoke_handle(descriptor,'original grading root transition failed')
        raise

def prepare_private_roots(descriptor, *, docker='docker'):
    enter_original_grading(descriptor,docker=docker)
    if descriptor['identity']['transport']=='crab':
        validate_descriptor(descriptor,docker=docker)
        import os
        def directory(parent,name,mode,*,empty=True):
            flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
            try:fd=os.open(name,flags,dir_fd=parent)
            except FileNotFoundError:
                os.mkdir(name,0o755,dir_fd=parent)
                fd=os.open(name,flags,dir_fd=parent)
            try:
                if empty:
                    with os.scandir(fd) as entries:
                        if next(entries,None) is not None:
                            raise RetainedGradingUnsupported('original private test/log directory is not empty')
                os.fchmod(fd,mode)
                return fd
            except BaseException:
                os.close(fd)
                raise
        rootfd=_rootfs_dir_fd(descriptor,())
        try:
            os.close(directory(rootfd,'tests',0o755))
            logs=directory(rootfd,'logs',0o755,empty=False)
            try:
                for name in ('verifier','artifacts'):
                    os.close(directory(logs,name,0o777))
            finally:os.close(logs)
        finally:os.close(rootfd)
        return
    # Original images can precreate /logs and unrelated /logs/agent. Only
    # original scorer input/output directories must be empty; never clear them.
    command='''for path in /tests /logs /logs/verifier /logs/artifacts; do
    [ ! -L "$path" ] && { [ ! -e "$path" ] || [ -d "$path" ]; } || exit 1
done
for path in /tests /logs/verifier /logs/artifacts; do
    if [ -d "$path" ]; then
        first=$(find "$path" -mindepth 1 -maxdepth 1 -print -quit) || exit 1
        [ -z "$first" ] || exit 1
    fi
done
mkdir -p /tests /logs/verifier /logs/artifacts && chmod 755 /tests /logs && chmod 777 /logs/verifier /logs/artifacts'''
    result=private_exec(descriptor,command,cwd='/',user='root',environment={},timeout=30,docker=docker)
    if result.returncode:raise RetainedGradingUnsupported('original private test/log roots are existing, indirect or unavailable')


def native_equivalent_user(descriptor,user,process_user):
    """Resolve only an account exactly equivalent to the captured OCI user.

    Different UID/GID/supplementary groups require a separately qualified phase
    mapping. This never constructs broader process capabilities for an override.
    """
    import os
    user=str(user)
    numeric={str(process_user['uid']),str(process_user['uid'])+':'+str(process_user['gid'])}
    if user in numeric:return str(process_user['uid'])
    fd=_rootfs_dir_fd(descriptor,('etc',))
    def read(name):
        source=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=fd)
        try:
            with os.fdopen(source,'rb',closefd=False) as stream:data=stream.read(1024*1024+1)
            if len(data)>1024*1024:raise RetainedGradingUnsupported('native user database exceeds bounded observation')
            return data.decode().splitlines()
        finally:os.close(source)
    try:passwd,groups=read('passwd'),read('group')
    finally:os.close(fd)
    accounts=[line.split(':') for line in passwd if line.split(':',1)[0]==user]
    if len(accounts)!=1 or len(accounts[0])<4:raise RetainedGradingUnsupported('native scorer account cannot be resolved exactly')
    account=accounts[0]
    uid,gid=int(account[2]),int(account[3]);members={gid}
    for line in groups:
        fields=line.split(':')
        if len(fields)>=4 and user in fields[3].split(','):members.add(int(fields[2]))
    expected={process_user['gid'],*process_user.get('additionalGids',[])}
    if uid!=process_user['uid'] or gid!=process_user['gid'] or members!=expected:
        raise RetainedGradingUnsupported('specific native scorer user override changes original OCI identity/groups')
    return str(uid)


def make_handle(worker, driver, *, spec, output, workspace, channels, drain):
    """Issued only by the live worker owner after public admissions close."""
    from evaluation import complete_filesystem_checks
    archive = complete_filesystem_checks(spec)
    system=spec.get('system','nocp')
    if system=='crab':
        identity,publication=worker.retain_for_grading()
    else:
        identity=worker.retain_for_grading()
        publication=freeze_publication(system,driver)
    contract=spec.get('execution_contract')
    if not isinstance(contract,dict):raise RetainedGradingUnsupported('retained grading requires original source-bound phase contract')
    require_phase_mapping(contract['phases']['agent']['effective'],contract['phases']['scorer'])
    if system=='crab':
        native_user=publication['private_exec_binding']['process_user']
        base_user=contract['phases']['agent']['effective']['user']
        # Original SDK shell/CUA/multi-stage helpers explicitly exec as root.
        # Prove its equivalence before assets/keys, alongside declared users.
        users={'root',*[str(entry['effective']['user']) for entry in [contract['phases']['scorer'],*contract['phases']['scorer'].get('stages',[])]]}
        for user in users:native_equivalent_user({'identity':identity},user,native_user)
    binding=dict(run_id=worker.events.identity['runId'],task_identity=spec['identity'],system=system,arm=spec.get('arm'),
                 task_manifest_path=str(Path(spec['task_manifest']).resolve(strict=True)),
                 task_manifest_sha256=hashlib.sha256(Path(spec['task_manifest']).read_bytes()).hexdigest(),
                 environment_incarnation=identity,
                 **({'agent_filesystem_profile':spec['agent_filesystem_profile']} if spec.get('agent_filesystem_profile') else {}),
                 original_image_id=spec.get('verifier_image',spec['image']),actual_image_id=spec['image'],
                 workdir=spec['workdir'],execution_contract_sha256=contract['contract_sha256'])
    if system=='crab':binding.update(agent_user=base_user,native_process_user=native_user)
    if spec.get('benchmark_control_runtime') is not None:
        binding['benchmark_control'] = spec['benchmark_control_runtime']
    if spec.get('agent_filesystem_profile') is not None:
        binding['agent_root_identity']=retained_root_identity(identity['init_pid'])
        if identity['transport']=='docker':validate_docker_identity(worker.inspect(),identity)
    observation=dict(rootfs_output_scope='retained complete original incarnation; outside-workdir writes not native-recovery qualified',
                     inherited_services='retained; no service autostart/restart performed',timer='original timer continues; execution watchdog not rolled back')
    if identity['transport']=='docker':
        if archive:
            diff=worker.command(['docker','diff',identity['container_id']]).stdout
            observation['rootfs_changed_paths']=diff.splitlines()
        else:
            observation['rootfs_changed_paths_status']='not_collected'
        # docker top command text can include original agent secrets. Retain
        # PID/PPID/elapsed only, never command args or environment.
        observation['processes']=worker.command(['docker','top',identity['container_id'],'-eo','pid,ppid,etimes']).stdout.splitlines()
    seal=seal_candidate(workspace,output,identity=binding,drain=drain,publication=publication,channels=channels,observation=observation,archive_candidate=archive)
    if archive:
        public_state = Path(output) / 'public-state'
        public_state.mkdir()
        shutil.copy2(worker.events.path, public_state / 'events.jsonl')
        sessions = getattr(worker, 'sessions', None) or (worker.rootfs / 'pi-session')
        shutil.copytree(sessions, public_state / 'pi-session', symlinks=True)
    descriptor=dict(schema_version=1,identity=identity,binding=binding,terminal_seal=dict(qualified=False),
                    pregrade_seal_path=str(Path(output)/'seal.json'),
                    pregrade_seal_sha256=hashlib.sha256((Path(output)/'seal.json').read_bytes()).hexdigest(),
                    phase_contract_sha256=contract['contract_sha256'])
    if 'benchmark_control' in binding:
        descriptor['benchmark_control'] = binding['benchmark_control']
    if archive:descriptor['pregrade_candidate']=str(Path(output)/'candidate')
    else:descriptor['candidate_archive']=seal['candidate_archive']
    if system=='crab':
        descriptor.update(crab_python=spec['native_environment']['daemon_python'],crab_socket=worker.bridge.socket,
                          private_exec_binding=publication['private_exec_binding'])
    atomic_json(Path(output)/'owned-handle.json',descriptor)
    return descriptor,seal


def owned_docker_cleanup_id(info, *, name, owner, image, known_id):
    actual = info.get('Id', '')
    full_id = isinstance(actual, str) and len(actual) == 64 and all(c in '0123456789abcdef' for c in actual)
    if (not full_id or info.get('Name') != '/'+name or info.get('Image') != image or
            known_id is not None and actual != known_id or
            info.get('Config', {}).get('Labels', {}).get('agentsfs.pi.owner') != owner):
        raise RetainedGradingUnsupported('retained cleanup ownership/incarnation differs; environment preserved')
    return actual


def revoke_handle(descriptor, reason):
    """Publish an irreversible admission marker and sync it before cancellation."""
    import os
    import stat
    parent = Path(descriptor['pregrade_seal_path']).parent
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fd = os.open('handle-revoked.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            created = True
        except FileExistsError:
            fd = os.open('handle-revoked.json', os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
            created = False
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError('retained revocation marker is not regular')
            if created:
                payload = memoryview(json.dumps(dict(reason=reason, permanent=True)).encode())
                while payload:
                    written = os.write(fd, payload)
                    if written <= 0:
                        raise OSError('retained revocation write incomplete')
                    payload = payload[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(directory)
    finally:
        os.close(directory)


def cancel_retained_execution(descriptor, *, reason, dispatcher=None, docker='docker'):
    """Owner watchdog: revoke first, then cancel only the bound incarnation.

    Failure to prove a stopped container is returned explicitly. A dead transport
    client is never used as evidence that its container children have stopped.
    """
    import subprocess
    receipt = dict(qualified=False, revoked=False, dispatcher_stopped=dispatcher is None, execution_drained=False)
    errors = []
    try:
        revoke_handle(descriptor, reason)
        receipt['revoked'] = True
    except Exception as error:
        errors.append('durable revocation unproven: '+str(error))
    if dispatcher is not None:
        try:
            if dispatcher.returncode is None:
                dispatcher.kill()
            dispatcher.wait(timeout=10)
            receipt['dispatcher_stopped'] = dispatcher.returncode is not None
        except Exception as error:
            errors.append('dispatcher stop unproven: '+type(error).__name__)
    try:
        identity = validate_descriptor(descriptor, docker=docker, admission=False, inspect_live=False)
        if identity['transport'] == 'docker':
            def inspect():
                result = subprocess.run([docker, 'inspect', identity['container_id']], capture_output=True,
                                        timeout=15, env=infrastructure_environment())
                if result.returncode:
                    raise RetainedGradingUnsupported('owned cleanup inspection unavailable')
                info = json.loads(result.stdout)[0]
                owned_docker_cleanup_id(info, name=identity['container_name'], owner=identity['owner_run_id'],
                                        image=identity['image_id'], known_id=identity['container_id'])
                if info.get('State', {}).get('StartedAt') != identity['started_at']:
                    raise RetainedGradingUnsupported('owned cleanup incarnation changed')
                return info
            info = inspect()
            if info.get('State', {}).get('Running') is True:
                validate_docker_identity(info, identity)
                killed = subprocess.run([docker, 'kill', identity['container_id']], capture_output=True,
                                        timeout=30, env=infrastructure_environment())
                if killed.returncode:
                    raise RetainedGradingUnsupported('owned container kill failed')
            deadline = time.monotonic()+10
            while True:
                state = inspect().get('State', {})
                if state.get('Running') is False and state.get('Pid') == 0:
                    break
                if time.monotonic() >= deadline:
                    raise RetainedGradingUnsupported('owned container children did not drain')
                time.sleep(.05)
        elif identity['transport'] == 'crab':
            value = crab_command(descriptor, operation='cancel')
            if value.get('execution_drained') is not True:
                raise RetainedGradingUnsupported('native child drain unproven')
        else:
            raise RetainedGradingUnsupported('unknown retained cleanup transport')
        receipt['execution_drained'] = True
    except Exception as error:
        errors.append(str(error))
    receipt['qualified'] = all(receipt[key] for key in ('revoked', 'dispatcher_stopped', 'execution_drained'))
    if errors:
        receipt['error'] = '; '.join(errors)
    return receipt


def read_terminal_diagnostic(rootfs, name):
    """Read only three fixed diagnostic names through non-following dir FDs."""
    import os
    import stat
    if name not in ('controller.log', 'worker-stderr.log', 'resources.json'):
        raise ValueError('unknown terminal diagnostic')
    if Path(rootfs).resolve() != Path(rootfs):
        raise ValueError('terminal rootfs is indirect')
    root = os.open(rootfs, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory = os.open('pi-control', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        finally:
            os.close(directory)
    finally:
        os.close(root)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('terminal diagnostic must be regular')
        value = stream.read(32*1024*1024+1)
    if len(value) > 32*1024*1024:
        raise ValueError('terminal diagnostic exceeds bound')
    return value


def terminal_collection(attempt, *, failed=False):
    return (isinstance(attempt,dict) and attempt.get('status') in (('failed',) if failed else ('completed','failed'))
        and type(attempt.get('started_monotonic_ns')) is int and type(attempt.get('finished_monotonic_ns')) is int
        and 0 < attempt['started_monotonic_ns'] <= attempt['finished_monotonic_ns']
        and attempt.get('final_settlement_proven') is True and attempt.get('sealed_before_scorer_cleanup') is True)


def arm_measurement_handle(descriptor, storage_path, *, collection_attempt=None):
    if collection_attempt is not None and not terminal_collection(collection_attempt):
        raise RetainedGradingUnsupported('pregrade measurement attempt not terminal/settled before scorer')
    if collection_attempt is None or collection_attempt['status']=='completed':
        storage_path=Path(storage_path)
        if storage_path.is_symlink() or not storage_path.is_file():
            raise RetainedGradingUnsupported('pregrade measurement seal unavailable')
        storage=json.loads(storage_path.read_text())
        if storage.get('final_settlement_proven') is not True or storage.get('sealed_before_scorer_cleanup') is not True:
            raise RetainedGradingUnsupported('pregrade measurement settlement seal unqualified')
        descriptor['measurement_storage']=dict(path=str(storage_path),sha256=hashlib.sha256(storage_path.read_bytes()).hexdigest())
    else:
        descriptor.pop('measurement_storage',None)
    if collection_attempt is not None:
        descriptor['measurement_attempt']=dict(collection_attempt)
    descriptor['terminal_seal']['qualified']=True
    try:
        # A terminal metric failure is not owner authority. Always revalidate
        # the real sealed binding/drain/publication/channels and original task.
        validate_descriptor(descriptor,inspect_live=False)
    except Exception:
        descriptor['terminal_seal']['qualified']=False
        raise
    atomic_json(Path(descriptor['pregrade_seal_path']).parent/'owned-handle.json',descriptor)
    return descriptor


if __name__=='__main__':
    import sys
    if sys.argv[1:]==['--crab-private']:_crab_private_main()
    else:raise SystemExit('unsupported retained helper invocation')
