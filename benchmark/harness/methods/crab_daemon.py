"""Owned daemon entry adding only an irreversible original-native grading seal.

The baseline daemon, scheduler, executor, runtime and checkpoint code are reused
unchanged. This entry is exclusively for one harness-owned task per daemon.
"""
from __future__ import annotations

import argparse
import logging
from pathlib import Path
import threading

PROC_ROOT = Path('/proc')
CGROUP_ROOT = Path('/sys/fs/cgroup')
CGROUP_MOUNTINFO = Path('/proc/self/mountinfo')

# A rollback pairs CRAB's checkpoint with the request its response gate holds
# (methods/crab_gate.py): latest_armed reads the arm, request_released the
# policy release, and collect, which qualifies a registered point before its
# restore, the arm/wait/released=True chain. The SDK writes these four records
# only at DEBUG, and the engine logs at upstream's INFO. A daemon of a row that
# rolls back lets these four records through to this process's stderr (the
# daemon log); the module's other DEBUG records are dropped before they are
# formatted, and the engine log keeps its level.
GATE_LOGGER = 'crab.interceptor'
GATE_MESSAGES = frozenset((
    'Armed response gate: sandbox_id=%s request_id=%s generation=%s',
    'Waiting for response gate release: sandbox_id=%s generation=%s timeout=%s',
    'Finished waiting for response gate: sandbox_id=%s generation=%s released=%s',
    'Released pending response gate: sandbox_id=%s request_id=%s generation=%s',
))


class GateRecords(logging.Filter):
    def filter(self, record):
        return record.levelno >= logging.INFO or record.msg in GATE_MESSAGES


def install_gate_log():
    logger = logging.getLogger(GATE_LOGGER)
    logger.addFilter(GateRecords())
    logger.setLevel(logging.DEBUG)


def native_identity(engine, sandbox_id):
    description=engine.runtime.describe(sandbox_id)
    state=engine.runtime.inspect_runtime(sandbox_id)
    root=description.metadata.get('rootfs_path')
    if not isinstance(root,str) or not Path(root).is_absolute() or state.status!='running' or not state.pid:
        raise RuntimeError('owned native running incarnation/rootfs unavailable')
    return dict(sandbox_id=str(sandbox_id),rootfs_path=root,init_pid=state.pid,bundle_path=state.bundle_path)


def seal_system(engine, sandbox_id, *, set_stage=None):
    mark = set_stage or (lambda stage: None)
    mark('seal_identity')
    before=native_identity(engine,sandbox_id)
    system=engine.system
    # stop() joins original monitor/recovery/coordination pools but leaves the
    # sandbox and original executor/runtime alive. No Engine.stop or kill.
    mark('system_stop');system.stop()
    mark('native_quiesce');system.quiesce_for_verification(sandbox_id,drain_timeout_seconds=120)
    mark('terminal_guards')
    if not system.scheduler.is_sandbox_deactivated(sandbox_id):
        raise RuntimeError('native scheduler still active')
    if system.executor.has_active_job(sandbox_id):
        # The original native quiesce logs and proceeds on its timeout.
        raise RuntimeError('active native jobs remain after original terminal drain')
    if (not system._stop_event.is_set() or system._monitor_thread is not None or
            system._recovery_pool is not None or system._coordination_pool is not None or system._active_coordination):
        raise RuntimeError('native monitor/recovery/coordination admissions remain active')
    registry=getattr(system,'response_gate_registry',None)
    if registry is not None:
        with registry._lock:
            if registry._enabled:raise RuntimeError('native response gate remains enabled')
        if registry.get_oldest_pending(sandbox_id) is not None:raise RuntimeError('native responses remain pending')
    mark('incarnation_recheck');after=native_identity(engine,sandbox_id)
    if after!=before:raise RuntimeError('native task incarnation changed during terminal transition')
    return dict(before,qualified=True,scheduler_inactive=True,active_jobs=False,
                background_pools_stopped=True,response_gate_disabled=True,
                scope='original CrabSystem.stop and quiesce_for_verification; no checkpoint created; native init/services retained')


def native_cgroup(pid, sandbox_id):
    """Bind the actual live init domain, never infer it from OCI cgroupsPath."""
    import os, stat, sys
    from native_resource_collection import observed_cgroup_mount, observed_process_cgroup, observed_pid_identity
    from resource_collection import original_sampler
    generic = sys.modules[original_sampler(Path(__file__).resolve().parents[3]).__module__]
    mount = observed_cgroup_mount(CGROUP_ROOT, CGROUP_MOUNTINFO)
    first = observed_pid_identity(pid, proc_root=PROC_ROOT, read_processes=generic.read_processes)
    group = observed_process_cgroup(pid, proc_root=PROC_ROOT, cgroups=CGROUP_ROOT, mount=mount)
    if not any(part in (str(sandbox_id), 'runc-'+str(sandbox_id)+'.scope', 'task-'+str(sandbox_id))
               for part in group.relative_to(CGROUP_ROOT).parts):
        raise RuntimeError('native cgroup is not specific to the owned sandbox')
    observed = group.lstat()
    members = generic.cgroup_pids(group)
    own = observed_process_cgroup(os.getpid(), proc_root=PROC_ROOT, cgroups=CGROUP_ROOT, mount=mount, allow_root=True)
    if pid not in members or os.getpid() in members or own == group or group in own.parents:
        raise RuntimeError('native task cgroup omits init or includes harness')
    repeated = group.lstat()
    if (not stat.S_ISDIR(observed.st_mode) or (observed.st_dev,observed.st_ino) != (repeated.st_dev,repeated.st_ino) or
            first != observed_pid_identity(pid, proc_root=PROC_ROOT, read_processes=generic.read_processes) or
            mount != observed_cgroup_mount(CGROUP_ROOT, CGROUP_MOUNTINFO)):
        raise RuntimeError('native init/cgroup identity raced during binding')
    return group, dict(path=str(group), device=observed.st_dev, inode=observed.st_ino, mount=mount, init=first)


def verify_bound_cgroup(binding):
    """After kill the init may be gone; never select a replacement domain."""
    import stat
    from native_resource_collection import observed_cgroup_mount
    group = Path(binding['path'])
    if (group == CGROUP_ROOT or not group.is_relative_to(CGROUP_ROOT) or group.resolve() != group or
            observed_cgroup_mount(CGROUP_ROOT, CGROUP_MOUNTINFO) != binding['mount']):
        raise RuntimeError('native child drain cgroup mount/path changed')
    observed = group.lstat()
    if (not stat.S_ISDIR(observed.st_mode) or
            (observed.st_dev, observed.st_ino) != (binding['device'], binding['inode'])):
        raise RuntimeError('native child drain cgroup identity changed')
    return group


def native_runtime_binding(engine, sandbox_id, *, allow_stopped=False):
    import hashlib
    import json
    import os
    import re
    import shutil
    runtime = engine.runtime
    state = runtime.inspect_runtime(sandbox_id)
    description = runtime.describe(sandbox_id)
    sid = str(sandbox_id)
    payload = state.metadata.get('payload') or {}
    if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,199}', sid) or
            state.runtime_name != 'runc' or description.runtime_name != 'runc' or
            str(state.sandbox_id) != sid or str(description.sandbox_id) != sid or payload.get('id') != sid or
            state.status not in (('running','stopped') if allow_stopped else ('running',)) or
            payload.get('status') != state.status or
            state.status == 'running' and (type(state.pid) is not int or state.pid <= 1 or state.pid == os.getpid() or payload.get('pid') != state.pid)):
        raise RuntimeError('owned native runtime id/PID/status differs')
    bundle = Path(state.bundle_path)
    if (not bundle.is_absolute() or bundle.resolve(strict=True) != bundle or
            bundle != Path(runtime._paths.bundle_root)/sid or
            description.metadata.get('bundle_path') != str(bundle) or payload.get('bundle') != str(bundle)):
        raise RuntimeError('owned native runtime bundle differs')
    rootfs = bundle/'rootfs'
    if description.metadata.get('rootfs_path') != str(rootfs) or rootfs.resolve(strict=True) != rootfs or not rootfs.is_dir():
        raise RuntimeError('owned native rootfs differs')
    config_path = bundle/'config.json'
    if config_path.is_symlink() or not config_path.is_file():
        raise RuntimeError('original native process specification unavailable')
    raw = config_path.read_bytes()
    config = json.loads(raw)
    configured_root = Path(config.get('root',{}).get('path',''))
    if not configured_root.is_absolute():configured_root = bundle/configured_root
    if configured_root.resolve(strict=True) != rootfs:
        raise RuntimeError('original native OCI root differs')
    executable = shutil.which(runtime._runtime_bin, path=os.environ.get('PATH'))
    if executable is None:
        raise RuntimeError('verified native runtime executable unavailable')
    return state, dict(sandbox_id=sid, rootfs_path=str(rootfs), executable=executable,
        executable_sha256=hashlib.sha256(Path(executable).read_bytes()).hexdigest(), state_root=str(runtime._paths.state_root),
        bundle_path=str(bundle), process_sha256=hashlib.sha256(raw).hexdigest(), process_user=config['process']['user'])


def private_exec_binding(engine, sandbox_id):
    import sys
    from native_resource_collection import observed_pid_identity, observed_process_cgroup
    from resource_collection import original_sampler
    state, binding = native_runtime_binding(engine, sandbox_id)
    pid = state.pid
    _, cgroup = native_cgroup(pid, sandbox_id)
    current, repeated = native_runtime_binding(engine, sandbox_id)
    generic = sys.modules[original_sampler(Path(__file__).resolve().parents[3]).__module__]
    group = verify_bound_cgroup(cgroup)
    if (current.pid != pid or repeated != binding or group !=
            observed_process_cgroup(pid,proc_root=PROC_ROOT,cgroups=CGROUP_ROOT,mount=cgroup['mount']) or cgroup['init'] !=
            observed_pid_identity(pid, proc_root=PROC_ROOT, read_processes=generic.read_processes)):
        raise RuntimeError('native task identity changed during private binding')
    return dict(binding, cgroup=cgroup)


class PrivateAdmission:
    """Short launch registration lock, independent of the long route lock."""
    def __init__(self):
        self.lock = threading.Lock()
        self.cancelled = threading.Event()
        self.child = None

    def launch(self, callback):
        with self.lock:
            if self.cancelled.is_set():
                raise RuntimeError('native private admission permanently cancelled')
            self.child = callback()
            return self.child

    def cancel(self, engine, sandbox_id, binding, identity):
        self.cancelled.set()
        # A stuck Popen registration cannot be mistaken for a completed drain.
        if not self.lock.acquire(timeout=2):
            raise RuntimeError('native process registration unresolved; cleanup unproven')
        try:
            drain_private_native(engine, sandbox_id, binding, identity=identity)
            if self.child is not None:
                if self.child.poll() is None:
                    self.child.kill()
                self.child.wait(timeout=5)
            return dict(execution_drained=True)
        finally:
            self.lock.release()


def drain_private_native(engine, sandbox_id, binding, *, identity=None):
    import os
    import subprocess
    import time
    group = verify_bound_cgroup(binding['cgroup'])
    state, current = native_runtime_binding(engine, sandbox_id, allow_stopped=True)
    if current != {key:value for key,value in binding.items() if key != 'cgroup'}:
        raise RuntimeError('native cancellation runtime binding changed')
    if state.status == 'running' and private_exec_binding(engine,sandbox_id) != binding:
        raise RuntimeError('native cancellation live incarnation changed')
    if identity is not None:
        if (binding['sandbox_id'] != identity['sandbox_id'] or binding['bundle_path'] != identity['bundle_path'] or
                binding['rootfs_path'] != identity['rootfs_path'] or binding['cgroup']['init']['pid'] != identity['init_pid']):
            raise RuntimeError('native cancellation incarnation changed')
    if state.status == 'running':
        result = subprocess.run([binding['executable'], '--root', binding['state_root'], 'kill', '--all', str(sandbox_id), 'KILL'],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15,
                                env={key:value for key,value in os.environ.items() if key in {'PATH','HOME','TMPDIR','LANG','LC_ALL','LC_CTYPE'}})
        if result.returncode:
            raise RuntimeError('owned native container kill failed')
    deadline = time.monotonic()+10
    while True:
        state = engine.runtime.inspect_runtime(sandbox_id)
        verify_bound_cgroup(binding['cgroup'])
        payload = state.metadata.get('payload') or {}
        if (state.runtime_name != 'runc' or str(state.sandbox_id) != str(sandbox_id) or payload.get('id') != str(sandbox_id) or
                str(state.bundle_path) != binding['bundle_path'] or payload.get('bundle') != binding['bundle_path'] or
                payload.get('status') != state.status or
                state.status not in ('running','stopped') or
                state.status == 'running' and state.pid != binding['cgroup']['init']['pid']):
            raise RuntimeError('native cancellation runtime changed during drain')
        populated = dict(line.split() for line in (group/'cgroup.events').read_text().splitlines()).get('populated')
        if state.status == 'stopped' and populated == '0':
            return
        if time.monotonic() >= deadline:
            raise RuntimeError('native container children failed to drain')
        time.sleep(.05)


def log_private_failure(stage, sandbox_id, error):
    """Host daemon log only: frame references, never exception text or locals."""
    import json
    frames = []
    traceback = error.__traceback__
    while traceback is not None:
        code = traceback.tb_frame.f_code
        frames.append(dict(file=code.co_filename[-384:],function=code.co_name[:96],line=traceback.tb_lineno))
        frames = frames[-8:]
        traceback = traceback.tb_next
    record = dict(event='native-private-failure',stage=stage,sandbox_id=str(sandbox_id)[:200],
        exception_type=type(error).__name__[:128],frames=frames)
    encoded = json.dumps(record,ensure_ascii=True)
    while len(encoded.encode()) > 8192 and frames:
        frames.pop(0)
        encoded = json.dumps(record,ensure_ascii=True)
    try:logging.getLogger(__name__).error('%s',encoded)
    except Exception:pass  # Evidence failure must not replace the original refusal.


def private_native_exec(engine,sandbox_id,operation, *, admission=None, identity=None):
    import copy,json,os,subprocess,sys,tempfile
    binding=private_exec_binding(engine,sandbox_id)
    original=json.loads((Path(binding['bundle_path'])/'config.json').read_text())['process']
    user=str(operation['user']) if operation.get('user') is not None else None
    allowed={str(original['user']['uid']),str(original['user']['uid'])+':'+str(original['user']['gid']),None}
    if original['user'].get('username'):allowed.add(original['user']['username'])
    if user not in allowed:raise RuntimeError('original native scorer user override unsupported')
    process=copy.deepcopy(original)
    process.update(args=['bash','-c',operation['command']],cwd=operation['cwd'])
    environment=dict(item.split('=',1) for item in process.get('env',[]))
    environment.update(operation['environment'])
    process['env']=[key+'='+value for key,value in environment.items()]
    infrastructure={key:value for key,value in os.environ.items() if key in {'PATH','HOME','TMPDIR','LANG','LC_ALL','LC_CTYPE'}}
    buffers=[bytearray(),bytearray()];overflow=threading.Event()
    with tempfile.TemporaryFile() as stream:
        stream.write(json.dumps(process).encode());stream.flush();stream.seek(0);fd=stream.fileno()
        fdroot='/proc/self/fd/' if sys.platform.startswith('linux') else '/dev/fd/'
        argv=[binding['executable'],'--root',binding['state_root'],'exec','--process',fdroot+str(fd),str(sandbox_id)]
        def launch():
            return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                    pass_fds=(fd,), env=infrastructure)
        child = admission.launch(launch) if admission is not None else launch()
        def read(source,index):
            while True:
                chunk=source.read(65536)
                if not chunk:break
                if len(buffers[index])+len(chunk)>32*1024*1024:
                    overflow.set();child.kill();break
                buffers[index].extend(chunk)
        readers=[threading.Thread(target=read,args=(source,index),daemon=True) for index,source in enumerate((child.stdout,child.stderr))]
        for reader in readers:reader.start()
        failed=False
        try:child.wait(timeout=operation['timeout'])
        except BaseException:
            failed=True
            try:child.kill()
            except ProcessLookupError:pass
            try:child.wait(timeout=5)
            except subprocess.TimeoutExpired:pass
        if failed or overflow.is_set():
            # Owner-daemon terminal cleanup reaches the actual runc container,
            # not merely its CLI. The retained handle can never resume work.
            if admission is not None:
                admission.cancel(engine, sandbox_id, binding, identity)
            else:
                drain_private_native(engine, sandbox_id, binding)
        for reader in readers:reader.join(timeout=5)
        if any(reader.is_alive() for reader in readers):
            if admission is not None:
                admission.cancel(engine, sandbox_id, binding, identity)
            else:
                drain_private_native(engine, sandbox_id, binding)
            raise RuntimeError('native private output failed to drain')
        for source in (child.stdout,child.stderr):source.close()
        if failed or overflow.is_set():raise TimeoutError('native private exec failed or exceeded its output bound')
        return dict(returncode=child.returncode,stdout=buffers[0].decode(errors='replace'),stderr=buffers[1].decode(errors='replace'))


def handler_class(daemon):
    from crab.daemon.server import _build_handler
    from crab.ids import SandboxId
    original=_build_handler(daemon)
    class Handler(original):
        def _dispatch(self,method):
            path = self.path.split('?', 1)[0]
            cancel_prefix = '/agentsfs/cancel-grading/'
            if method == 'POST' and path.startswith(cancel_prefix):
                # This route must never wait for a private exec's grading_lock.
                body = self._read_body()
                sid = SandboxId(path[len(cancel_prefix):])
                if (not daemon.grading_sealed or body.get('identity') != daemon.grading_identity or
                        body.get('binding') != daemon.grading_private_binding or
                        str(sid) != (daemon.grading_identity or {}).get('sandbox_id')):
                    self._send_json(409, {'ok':False, 'error':'native cancellation ownership differs'})
                    return
                daemon.grading_failed = True
                try:
                    result = daemon.grading_admission.cancel(daemon.require_engine(), sid,
                        daemon.grading_private_binding, daemon.grading_identity)
                    self._send_json(200, {'ok':True, 'result':result})
                except BaseException as error:
                    log_private_failure('cancel_grading',sid,error)
                    self._send_json(409, {'ok':False, 'error':'native cancellation cleanup unproven'})
                return
            # Serialize route admission with terminal transition. Existing exec
            # must complete before the seal; future native writes are rejected.
            with daemon.grading_lock:
                path=self.path.split('?',1)[0]
                prefix='/agentsfs/seal-grading/'
                if method=='POST' and path.startswith(prefix):
                    sid=SandboxId(path[len(prefix):])
                    if daemon.grading_terminal:
                        self._send_json(409,{'ok':False,'error':'terminal seal is irreversible'});return
                    daemon.grading_terminal=True
                    stage='request_identity'
                    def set_stage(value):
                        nonlocal stage
                        stage=value
                    try:
                        if daemon.sandbox_ids()!=[sid]:raise RuntimeError('grading requires the sole owned task sandbox')
                        body=self._read_body()
                        before=native_identity(daemon.require_engine(),sid)
                        if before!=body.get('identity'):raise RuntimeError('owned native grading incarnation differs')
                        daemon.grading_identity=before
                        set_stage('seal_system')
                        proof=seal_system(daemon.require_engine(),sid,set_stage=set_stage)
                        set_stage('private_exec_binding')
                        daemon.grading_private_binding=private_exec_binding(daemon.require_engine(),sid)
                        proof['private_exec_binding']=daemon.grading_private_binding
                        daemon.grading_sealed=True
                        self._send_json(200,{'ok':True,'proof':proof})
                    except Exception as error:
                        log_private_failure(stage,sid,error)
                        self._send_json(409,{'ok':False,'error':type(error).__name__+': terminal native seal failed'})
                    return
                if method=='POST' and path.startswith('/agentsfs/open-grading-root/'):
                    sid=SandboxId(path[len('/agentsfs/open-grading-root/'):])
                    if (not daemon.grading_sealed or getattr(daemon,'grading_failed',False) or
                            str(sid)!=(daemon.grading_identity or {}).get('sandbox_id')):
                        self._send_json(409,{'ok':False,'error':'terminal native grading seal unavailable'});return
                    try:
                        from retained_grading import validate_descriptor, remount_retained_root
                        descriptor=self._read_body()['descriptor']
                        bound=validate_descriptor(descriptor,inspect_live=False)
                        actual=native_identity(daemon.require_engine(),sid)
                        if (dict(actual,transport='crab')!=bound or actual!=daemon.grading_identity or
                                private_exec_binding(daemon.require_engine(),sid)!=daemon.grading_private_binding):
                            raise RuntimeError('native grading root identity differs')
                        expected=descriptor['binding'].get('agent_root_identity')
                        if expected is None:raise RuntimeError('measured native agent root identity unavailable')
                        value=remount_retained_root(actual['init_pid'],expected=expected)
                        self._send_json(200,{'ok':True,'result':value})
                    except BaseException as error:
                        log_private_failure('open_grading_root',sid,error)
                        daemon.grading_failed=True
                        self._send_json(409,{'ok':False,'error':'terminal native root transition failed'})
                    return
                if method=='POST' and path.startswith('/agentsfs/private-exec/'):
                    sid=SandboxId(path[len('/agentsfs/private-exec/'):])
                    if (not daemon.grading_sealed or getattr(daemon,'grading_failed',False) or
                            str(sid)!=(daemon.grading_identity or {}).get('sandbox_id')):
                        self._send_json(409,{'ok':False,'error':'private native grading admission closed'});return
                    try:
                        if native_identity(daemon.require_engine(),sid)!=daemon.grading_identity:
                            raise RuntimeError('native incarnation differs')
                        if private_exec_binding(daemon.require_engine(),sid)!=daemon.grading_private_binding:
                            raise RuntimeError('native private execution binding differs')
                        value=private_native_exec(daemon.require_engine(),sid,self._read_body(),
                            admission=daemon.grading_admission, identity=daemon.grading_identity)
                        self._send_json(200,{'ok':True,'result':value})
                    except BaseException as error:
                        log_private_failure('private_exec',sid,error)
                        daemon.grading_failed=True
                        self._send_json(409,{'ok':False,'error':'private native execution failed; terminal handle revoked'})
                    return
                if daemon.grading_terminal:
                    sid=(daemon.grading_identity or {}).get('sandbox_id')
                    base='/sandboxes/'+str(sid)
                    allowed=(method=='GET' or method=='POST' and path=='/shutdown' or
                             method=='DELETE' and path in (base,base+'/network/lease',base+'/upstream'))
                    if not allowed:
                        self._send_json(409,{'ok':False,'error':'native admission permanently closed for private grading'});return
                super()._dispatch(method)
    return Handler


def main():
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from crab.daemon.server import DaemonServer
    from crab.daemon.transport import serve_unix_socket
    from crab.engine import Engine
    class OwnedDaemon(DaemonServer):
        def __init__(self,**kwargs):
            super().__init__(**kwargs)
            self.grading_admission = PrivateAdmission()
            self.grading_lock=threading.RLock();self.grading_terminal=False
            self.grading_sealed=False;self.grading_identity=None;self.grading_failed=False;self.grading_private_binding=None
        def start(self):
            if self._engine is not None:raise RuntimeError('daemon already started')
            self._engine=Engine.start(self._engine_config)
            if args.checkpoint_storage_config:
                # No owned client socket exists yet; reject late/reused engines.
                from checkpoint_storage import install_crab_observer, load_config
                try:
                    install_crab_observer(self._engine, load_config(args.checkpoint_storage_config))
                except BaseException:
                    self._engine.stop();self._engine=None;raise
            try:self._server=serve_unix_socket(self._socket_path,handler_class(self))
            except BaseException:
                self._engine.stop();self._engine=None;raise
            self._serve_thread=threading.Thread(target=self._server.serve_forever,name='crab-daemon-http',daemon=True)
            self._serve_thread.start()
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True);parser.add_argument('--socket',type=Path,required=True)
    parser.add_argument('--checkpoint-storage-config', type=Path)
    parser.add_argument('--gate-log', action='store_true', help='write the response-gate arm/wait/release records a rollback pairs on')
    args=parser.parse_args();logging.basicConfig(level=logging.INFO)
    if args.gate_log:
        install_gate_log()
    daemon=OwnedDaemon(engine_config=args.config,socket_path=args.socket)
    daemon.start();daemon.serve_forever()
    return 0


if __name__=='__main__':raise SystemExit(main())
