#!/usr/bin/env python3
"""One immutable prepared base; one disposable VM per task/method/repeat.

Preparation, boot, disk initialization and export are outside agent measurement.
The original guest CLI owns agent timing, native checkpoints, restore and scoring.
No host-cache coldness is claimed. A lost SSH session is never resubmitted.

init copies a stopped system, restores the explicitly archived dependencies in
a preparation clone, and freezes it after normal shutdown. It installs no packages.
run invokes a JSON argv file once. status observes; finish can attach to the
original command's completion marker and retry only export/qualification/stop.
Only verified owned working disk files are removed after a complete original
score (including zero), validated export and confirmed normal VM shutdown; a
work disk borrowed from the host's fixed slot is returned to it instead.
"""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

OWNER = 'agentsfs-experiment-vm'
HERE = Path(__file__).resolve().parent
SCRIPTS = ('vm-env.sh', 'resource-profile.sh', 'start.sh', 'stop.sh', 'ssh-vm.sh', 'eval-disk.py')


def save(path, value):
    fd, temporary = tempfile.mkstemp(prefix='.state-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as out:
            json.dump(value, out, indent=2, sort_keys=True, allow_nan=False)
            out.write('\n')
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
        fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        Path(temporary).unlink(missing_ok=True)


def regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
        raise ValueError('requires caller-owned separate regular file: ' + str(path))
    return info


def file_identity(path):
    info = regular(path)
    return dict(device=info.st_dev, inode=info.st_ino, uid=info.st_uid)


def directory(path, private=False):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError('requires canonical existing absolute directory')
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & (0o077 if private else 0o022):
        raise ValueError('requires caller-owned safe directory: ' + str(path))
    return path


def read_json(path):
    regular(path)
    return json.loads(path.read_text())


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def validate_run_id(value):
    if not isinstance(value, str) or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,95}', value) is None:
        raise ValueError('run-id requires a short plain identifier')
    return value


def check_qga_socket_path(vm_dir):
    """Linux sockaddr_un allows at most 107 pathname bytes plus its NUL."""
    length = len(str(Path(vm_dir)/'qga.sock').encode('utf-8'))
    if length >= 108:
        raise ValueError('QGA socket path is '+str(length)+' UTF-8 bytes; limit is 107; choose a shorter base or runs-root/run-id')


def guest_path(value):
    if (not isinstance(value, str) or not value.startswith('/') or value == '/' or
            any(ord(char) < 32 for char in value) or str(PurePosixPath(value)) != value or
            '..' in PurePosixPath(value).parts):
        raise ValueError('guest path requires canonical absolute non-root path')
    return value


def run_command(argv, *, vm=None, output=None, check=True, input_data=None, input_stream=None, extra_env=None):
    env = os.environ.copy()
    # Never inherit another selected VM, disks, shares or optional eval disk.
    for key in ('VM_DIR', 'VM_NAME', 'SYSTEM_DISK', 'DATA_DISK', 'SEED_IMAGE',
                'PID_FILE', 'PORT_FILE', 'SERIAL_LOG', 'LATEST_BUILD_LINK',
                'AGENTFS_DIR', 'PROJECT_ROOT', 'PROJECT_READONLY', 'QEMU_EVAL_DISK_SIZE', 'HOSTKEY', 'DATA_DISK_FORMAT',
                'DATA_DISK_SERIAL', 'QEMU_CPUS', 'QEMU_MEMORY_MB', 'QEMU_DATA_DISK_SIZE', 'QEMU_SYSTEM_DISK_SIZE',
                'ROW_KERNEL_APPEND'):
        env.pop(key, None)
    env.update(extra_env or {})
    if vm:
        env['VM_DIR'] = str(vm)
    if output:
        with output.with_suffix('.stdout').open('ab') as stdout, output.with_suffix('.stderr').open('ab') as stderr:
            return subprocess.run([str(item) for item in argv], cwd=vm, env=env,
                                  stdout=stdout, stderr=stderr, check=check, input=input_data, stdin=input_stream)
    return subprocess.run([str(item) for item in argv], cwd=vm, env=env,
                          capture_output=True, check=check, input=input_data, stdin=input_stream)


def event(run, state, **fields):
    result = run / 'results'
    current = read_json(result / 'state.json')
    current.update(fields, state=state)
    save(result / 'state.json', current)
    with (result / 'events.jsonl').open('a') as out:
        out.write(json.dumps(dict(state=state, wall_time_ns=time.time_ns(),
                                  monotonic_ns=time.monotonic_ns(), **fields), allow_nan=False) + '\n')
        out.flush()
        os.fsync(out.fileno())
    return current


@contextmanager
def run_lease(run):
    results = directory(run / 'results', private=True)
    fd = os.open(results / 'operation.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise ValueError('unsafe operation lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def vm_stopped(vm):
    """Fail closed on stale/reused PIDs and any live QEMU naming this directory."""
    proc = Path('/proc')
    if not (proc / 'self/cmdline').exists():
        raise ValueError('VM process verification requires Linux /proc')
    pidfile = vm / 'debian13.pid'
    if pidfile.exists() or pidfile.is_symlink():
        regular(pidfile)
        pid = pidfile.read_text().strip()
        if not pid.isdecimal():
            raise ValueError('invalid VM PID file')
        try:
            os.kill(int(pid), 0)
        except ProcessLookupError:
            pass
        else:
            return False
    for process in proc.iterdir():
        if not process.name.isdecimal():
            continue
        try:
            args = (process / 'cmdline').read_bytes().split(b'\0')
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError:
            # Other users cannot have opened our 0700 trial directory.
            if process.stat().st_uid == os.getuid():
                raise ValueError('cannot inspect caller-owned process')
            continue
        if args and Path(os.fsdecode(args[0])).name == 'qemu-system-x86_64':
            if any(str(vm).encode() in arg for arg in args):
                return False
    return True


def prepare_base_files(target, system, kernel, release, seed, key, *, output=None, move=False):
    """Flatten one system image and copy the finite common base file set.

    move: the image is discarded afterwards anyway, so merge its backing file
    into it and rename it into the base instead of holding a second full copy.
    """
    regular(system)
    if move:
        run_command(['qemu-img', 'rebase', '-f', 'qcow2', '-b', '', system], output=output)
        os.rename(system, target / 'system.qcow2')
    else:
        run_command(['qemu-img', 'convert', '-f', 'qcow2', '-O', 'qcow2', system, target / 'system.qcow2'], output=output)
    info = json.loads(run_command(['qemu-img', 'info', '--output=json', target / 'system.qcow2']).stdout)
    if info.get('format') != 'qcow2' or info.get('backing-filename'):
        raise ValueError('frozen base must be flattened qcow2')
    (target / 'system.qcow2').chmod(0o600)
    (target / 'kernel').mkdir(mode=0o700)
    for name in ('kernelrelease', 'vmlinuz-' + release, 'initrd.img-' + release):
        original = kernel / name
        if name.startswith('initrd') and not original.exists():
            continue
        regular(original)
        shutil.copyfile(original, target / 'kernel' / name)
        (target / 'kernel' / name).chmod(0o400)
    regular(seed)
    shutil.copyfile(seed, target / 'seed.img')
    (target / 'seed.img').chmod(0o400)
    (target / 'ssh').mkdir(mode=0o700)
    regular(key)
    shutil.copyfile(key, target / 'ssh/debian13-host-ed25519')
    (target / 'ssh/debian13-host-ed25519').chmod(0o400)
    for name in SCRIPTS:
        shutil.copyfile(HERE / name, target / name)
        (target / name).chmod(0o500)


def publish_base(args):
    """Publish after completed preparation, normal shutdown and bootstrap cleanup."""
    source, target = Path(args.source_vm), Path(args.base)
    preparation = args.fresh_preparation
    release = (target / 'kernel/kernelrelease').read_text().strip()
    (target / 'system.qcow2').chmod(0o400)
    files = {}
    fixed = [target/name for name in (*SCRIPTS, 'system.qcow2', 'seed.img', 'dependency-manifest.json',
                                      'ssh/debian13-host-ed25519')]
    fixed.extend((target / 'kernel').iterdir())
    for path in fixed:
        if path.is_file() and path.name != 'base.json':
            info = regular(path)
            files[str(path.relative_to(target))] = dict(identity=file_identity(path), size=info.st_size,
                                                       mtime_ns=info.st_mtime_ns)
    base = dict(owner=OWNER, state='ready', files=files, cpus=args.cpus, memory_mb=args.memory_mb,
                guest_user=args.guest_user, project_root=args.project_root, agentfs_dir=args.agentfs_dir,
                kernel_release=release, source_vm=str(source), measurement_disk='vdb',
                preparation=preparation,
                measurement_scope='original guest CLI only; preparation/boot/export excluded',
                host_cache_state='uncontrolled; no cold-cache claim')
    save(target / 'base.json', base)
    (target / 'base.json').chmod(0o400)
    return base


def configure_vm(vm, base, config, system, data, serial):
    (vm / 'ssh').mkdir(mode=0o700)
    for name in SCRIPTS:
        shutil.copyfile(base / name, vm / name)
        (vm / name).chmod(0o500)
    (vm / 'vm-env.sh').chmod(0o700)
    values = dict(SYSTEM_DISK=str(system), DATA_DISK=str(data), DATA_DISK_FORMAT='raw', DATA_DISK_SERIAL=serial,
                  SEED_IMAGE=str(base / 'seed.img'), HOSTKEY=str(base / 'ssh/debian13-host-ed25519'),
                  LATEST_BUILD_LINK=str(base / 'kernel'), GUEST_USER=config['guest_user'],
                  AGENTFS_DIR=config.get('agentfs_dir') or str(vm / 'no-agentfs-share'),
                  PROJECT_ROOT=config.get('project_root') or str(vm / 'no-project-share'))
    with (vm / 'vm-env.sh').open('a') as out:
        for key, value in values.items():
            out.write('\nexport ' + key + '=' + shlex.quote(value) + '\n')
    (vm / 'vm-env.sh').chmod(0o500)
    (vm / 'resource-profile.env').write_text('QEMU_CPUS=' + str(config['cpus']) + '\nQEMU_MEMORY_MB=' + str(config['memory_mb']) + '\n')


def wait_ssh(vm):
    deadline = time.monotonic() + 180
    while ssh(vm, 'true', check=False).returncode:
        if time.monotonic() >= deadline:
            raise ValueError('guest SSH readiness timed out')
        time.sleep(2)


def verify_base(base):
    directory(base, private=True)
    receipt = read_json(base / 'base.json')
    if receipt.get('owner') != OWNER or receipt.get('state') != 'ready':
        raise ValueError('base is not ready')
    for name, record in receipt['files'].items():
        path = base / name
        if path.parent.resolve() != path.parent or path.is_symlink():
            raise ValueError('base path changed')
        info = regular(path)
        if (file_identity(path) != record['identity'] or info.st_size != record['size'] or
                info.st_mtime_ns != record['mtime_ns'] or info.st_mode & 0o222):
            raise ValueError('frozen base file changed: ' + name)
    return receipt


def new_run_directory(root, run_id):
    directory(root, private=True)
    validate_run_id(run_id)
    result = root / run_id
    check_qga_socket_path(result/'vm')
    result.mkdir(mode=0o700)
    return result


def load_disk_helper():
    spec = importlib.util.spec_from_file_location('eval_disk', HERE / 'eval-disk.py')
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper


def create_run(args):
    base = directory(args.base, private=True)
    config = verify_base(base)
    command = read_json(Path(args.command_file).resolve(strict=True))
    if not isinstance(command, list) or not command or any(not isinstance(item, str) or '\0' in item for item in command):
        raise ValueError('command-file must be a nonempty JSON argv array')
    exports = [guest_path(path) for path in args.export]
    closure = guest_path(args.guest_closure)
    qualification = guest_path(args.qualification)
    run = new_run_directory(Path(args.runs_root), args.run_id)
    for name in ('vm', 'storage', 'results'):
        (run / name).mkdir(mode=0o700)
    vm = run / 'vm'
    state = dict(owner=OWNER, run_id=args.run_id, state='creating', run_dir=str(run), vm=str(vm),
                 base=str(base), command=command, exports=exports, qualification=qualification, guest_closure=closure, expected_spec_sha256=getattr(args, 'expected_spec_sha256', None),
                 env_names=sorted(getattr(args, 'env_names', [])),
                 export_limit_bytes=args.export_limit_bytes, work_disks={},
                 measurement_scope=config['measurement_scope'], host_cache_state=config['host_cache_state'])
    save(run / 'results/state.json', state)
    save(run / 'results/command.json', command)
    try:
        for name, backing in (('system.qcow2', 'system.qcow2'),):
            run_command(['qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', base / backing, vm / name],
                        output=run / 'results/create')
            (vm / name).chmod(0o600)
            state['work_disks'][str(vm / name)] = file_identity(vm / name)
            save(run / 'results/state.json', state)
        helper = load_disk_helper()
        slot = getattr(args, 'work_disk_slot', None)
        # With a slot the row borrows the host's fixed work-disk file, else a new file.
        disk = (helper.slot_acquire(str(vm), str(run / 'storage'), slot, args.size, args.known_commitment_bytes,
                                    args.reserve_bytes, args.margin_bytes, True) if slot else
                helper.create(str(vm), str(run / 'storage'), args.size,
                              args.known_commitment_bytes, args.reserve_bytes, args.margin_bytes, True))
        state['work_disks'][disk['path']] = disk['image_identity']
        state['raw_disk'] = disk
        save(run / 'results/state.json', state)
        configure_vm(vm, base, config, vm / 'system.qcow2', disk['path'], disk['serial'])
        return event(run, 'prepared')
    except Exception as error:
        event(run, 'retained', error=str(error))
        raise


def ssh(vm, command, *, output=None, check=True, input_data=None, input_stream=None):
    return run_command([vm / 'ssh-vm.sh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', command],
                       vm=vm, output=output, check=check, input_data=input_data, input_stream=input_stream)


GUEST_EXEC = r'''
import importlib.util, json, os, pathlib, re, subprocess, sys, threading, time
control=pathlib.Path(sys.argv[1]); argv=json.loads(sys.argv[2])
names=json.loads(sys.argv[3]) if len(sys.argv)>3 else []
private={}
if names:
    frame=sys.stdin.buffer.read(1048577)
    if len(frame)>1048576:raise ValueError('private environment frame too large')
    payload=json.loads(frame)
    private=payload.get('environment') if isinstance(payload,dict) and set(payload)=={'environment'} else None
    if (not isinstance(private,dict) or set(private)!=set(names) or len(set(names))!=len(names) or
        any(not isinstance(n,str) or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',n) is None for n in names) or
        any(not isinstance(v,str) or not v or '\0' in v for v in private.values())):
        raise ValueError('private environment does not match declared names')
    helper=pathlib.Path(argv[0]).parent/'harness/detached_jobs.py'
    spec=importlib.util.spec_from_file_location('experiment_detached_jobs',helper)
    jobs=importlib.util.module_from_spec(spec);spec.loader.exec_module(jobs)
control.mkdir(mode=0o700)
start=dict(argv=argv,env_names=sorted(names),started_wall_time_ns=time.time_ns(),started_monotonic_ns=time.monotonic_ns())
(control/'started.json').write_text(json.dumps(start))
if private:
    child=dict(os.environ);child.update(private)
    process=subprocess.Popen(argv,env=child,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    failures=[]
    readers=[threading.Thread(target=jobs.pump,args=(source,control/name,tuple(private.values()),failures))
             for source,name in ((process.stdout,'stdout'),(process.stderr,'stderr'))]
    for reader in readers:reader.start()
    process.wait()
    for reader in readers:reader.join()
    start['log_capture_errors']=failures
else:
    with (control/'stdout').open('wb') as out, (control/'stderr').open('wb') as err:
        process=subprocess.run(argv,stdout=out,stderr=err)
        out.flush();err.flush();os.fsync(out.fileno());os.fsync(err.fileno())
start.update(returncode=process.returncode,completed_wall_time_ns=time.time_ns(),completed_monotonic_ns=time.monotonic_ns())
with (control/'completed.tmp').open('w') as out:
    json.dump(start,out);out.flush();os.fsync(out.fileno())
os.replace(control/'completed.tmp',control/'completed.json')
fd=os.open(control,os.O_RDONLY);os.fsync(fd);os.close(fd)
'''


def python_guest(program, *args):
    # Harness control owns private trial/closure paths. SSH still logs in as
    # debian; noninteractive sudo preserves stdin for the private env frame.
    return shlex.join(['sudo', '-n', '-u', 'root', '--', 'python3', '-c', program, *args])


CPU_SAMPLE_SECONDS = 2


def _read(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


CPU_ROOT = Path('/sys/devices/system/cpu')


def cpufreq_state(root=None):
    """The host's CPU frequency scaling, as the kernel reports it.

    The governors and drivers of the cpufreq policies, their scaling and hardware
    minimum/maximum frequency (kHz, the distinct values) and the turbo/boost switch
    where the driver has one. None without cpufreq. Observation only: no setting
    is ever changed here; an administrator fixes the governor before a formal run.
    """
    root = Path(root or CPU_ROOT)
    policies = sorted((root / 'cpufreq').glob('policy[0-9]*'))
    if not policies:
        return None

    def values(name, number=False):
        found = {_read(policy / name) for policy in policies} - {None}
        return sorted(int(value) for value in found if value.isdigit()) if number else sorted(found)
    boost, no_turbo = _read(root / 'cpufreq/boost'), _read(root / 'intel_pstate/no_turbo')
    return dict(policies=len(policies), governors=values('scaling_governor'), drivers=values('scaling_driver'),
                scaling_min_khz=values('scaling_min_freq', True), scaling_max_khz=values('scaling_max_freq', True),
                cpuinfo_min_khz=values('cpuinfo_min_freq', True), cpuinfo_max_khz=values('cpuinfo_max_freq', True),
                boost=(boost == '1' if boost in ('0', '1') else no_turbo == '0' if no_turbo in ('0', '1') else None),
                intel_pstate=_read(root / 'intel_pstate/status'))


def formal_cpu_governor(state):
    """None when every cpufreq policy runs the performance governor, else why not."""
    if state is None:
        return 'the host has no cpufreq policy, so its CPU governor cannot be fixed at performance'
    if state['governors'] != ['performance']:
        return 'host CPU governor is %s, not performance' % (','.join(state['governors']) or 'unreadable')
    return None


def _vcpu_threads(vm):
    """[host CPU last run on, utime+stime ticks] per QEMU vCPU thread, by vCPU index."""
    threads = {}
    for task in Path('/proc', _read(vm / 'debian13.pid') or 'none', 'task').glob('*'):
        match = re.fullmatch(r'CPU (\d+)/KVM', _read(task / 'comm') or '')
        text = _read(task / 'stat')
        if match and text:
            fields = text.rsplit(')', 1)[1].split()  # fields[0] is stat field 3
            threads[int(match[1])] = [int(fields[36]), int(fields[11]) + int(fields[12])]
    return [threads[index] for index in sorted(threads)]


@contextmanager
def host_cpu_samples(vm, path):
    """Host CPU state beside the measured command, to explain timing spread (R5).

    Every CPU_SAMPLE_SECONDS: each host CPU's current frequency (kHz; null
    without cpufreq), the host CPU each vCPU thread last ran on with its CPU
    ticks, and the 1-minute load. The header also holds the cpufreq governors,
    min/max frequencies and boost (cpufreq_state). Observation only; it never
    fails a row.
    """
    cpus = sorted(Path('/sys/devices/system/cpu').glob('cpu[0-9]*'), key=lambda cpu: int(cpu.name[3:]))
    policy = Path('/sys/devices/system/cpu/cpu0/cpufreq')
    stop = threading.Event()

    def sample(out):
        while True:
            khz = [_read(cpu / 'cpufreq/scaling_cur_freq') for cpu in cpus]
            out.write(json.dumps(dict(t=time.time_ns(), khz=[int(value) if value else None for value in khz],
                                      vcpu=_vcpu_threads(vm), load1=float(_read('/proc/loadavg').split()[0]))) + '\n')
            out.flush()
            if stop.wait(CPU_SAMPLE_SECONDS):
                return

    with path.open('w') as out:
        out.write(json.dumps(dict(clk_tck=os.sysconf('SC_CLK_TCK'), interval_s=CPU_SAMPLE_SECONDS,
                                  driver=_read(policy / 'scaling_driver'), governor=_read(policy / 'scaling_governor'),
                                  cpufreq=cpufreq_state())) + '\n')
        thread = threading.Thread(target=sample, args=(out,), daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join()


# The distribution periodic jobs must not run inside a measured row: Debian
# apt-daily-upgrade.timer fires daily at 06:00 UTC plus up to an hour (and as a
# missed persistent run in every fresh overlay booted after it), and installed
# 20-43 package upgrades (bash, e2fsprogs, a kernel package) during W4 rows and
# held off one row VM poweroff. Each row boots a throwaway
# overlay, so its timers are stopped for this boot only; the base keeps them.
# The stop above cannot end an apt job that has already started (apt-daily-upgrade.service has
# KillMode=process; its dpkg then holds a block inhibitor and logind refuses the row's poweroff,
# and ). A row VM therefore boots with both apt timers and services masked
# for that boot only (systemd.mask on the kernel command line, a runtime mask under /run), so no
# apt job starts at all. The base and a build VM are unchanged: a build still waits for apt.
ROW_KERNEL_APPEND = ' '.join('systemd.mask=' + unit for unit in (
    'apt-daily.timer', 'apt-daily-upgrade.timer', 'apt-daily.service', 'apt-daily-upgrade.service'))
QUIESCE_PERIODIC_JOBS = ("systemctl stop '*.timer' apt-daily.service apt-daily-upgrade.service"
                         " && ! systemctl list-units --type=timer --state=active --no-legend | grep -q .")


def quiesce_periodic_jobs(vm, run):
    return ssh(vm, 'sudo -n sh -c ' + shlex.quote(QUIESCE_PERIODIC_JOBS), output=run / 'results/periodic-jobs')


# A build VM boots the dependency snapshot's system disk, whose timer stamps
# date from when the snapshot was made, so apt-daily-upgrade's missed
# persistent run fires within an hour of every build boot. It installs upgrades
# into the base being built, and while it runs logind refuses the poweroff that
# seals the base:, unattended-upgrade from 00:11:14 UTC (20
# packages, dpkg still unpacking at 00:16:33), "Call to PowerOff failed: Access
# denied" at 00:16, build exit 1. A build stops the timers for its own boot,
# like a row; an apt job that already started is left to finish, since
# interrupting dpkg would leave the base half-configured.
# A started apt job finishes (dpkg is never interrupted), within a guest-side
# bound so a hung job fails the build with this log instead of hanging it.
QUIESCE_BUILD_PERIODIC_JOBS = ("systemctl stop '*.timer'"
                               " && timeout 1800 sh -c 'while systemctl is-active -q apt-daily.service"
                               " apt-daily-upgrade.service; do sleep 5; done'"
                               " && ! systemctl list-units --type=timer --state=active --no-legend | grep -q .")


def quiesce_build_periodic_jobs(vm, logs):
    return ssh(vm, 'sudo -n sh -c ' + shlex.quote(QUIESCE_BUILD_PERIODIC_JOBS), output=logs / 'periodic-jobs')


def execute_run(run, guest_init_command=None, private_env=None):
    with run_lease(run):
        state = read_state(run)
        environment = private_environment(private_env, state.get('env_names', []), public=state)
        if state['state'] != 'prepared':
            raise ValueError('run already launched or incomplete; use status/finish without resubmission')
        vm = Path(state['vm'])
        try:
            event(run, 'booting')
            run_command([vm / 'start.sh'], vm=vm, output=run / 'results/boot', extra_env=dict(ROW_KERNEL_APPEND=ROW_KERNEL_APPEND))
            wait_ssh(vm)
            quiesce_periodic_jobs(vm, run)
            event(run, 'initializing_disk')
            if not guest_init_command:
                raise ValueError('explicit guest-init argv file required before measurement')
            init = read_json(Path(guest_init_command).resolve(strict=True))
            if not isinstance(init, list) or not init or any(not isinstance(item, str) for item in init):
                raise ValueError('guest-init file must be a JSON argv array')
            # Disk preparation is trusted harness control, like python_guest;
            # the original task command and its container USER remain unchanged.
            init = ['sudo', '-n', '-u', 'root', '--', *init,
                    '--serial', state['raw_disk']['serial'], '--bytes', str(state['raw_disk']['bytes'])]
            save(run / 'results/guest-init-command.json', init)
            ssh(vm, shlex.join(init), output=run / 'results/guest-init')
            # Fresh trial output and closure must not come from the base or a
            # previous command, even if the caller accidentally names one.
            precondition = 'import os,sys; assert not any(os.path.lexists(p) for p in sys.argv[1:]), \"trial result already exists\"'
            ssh(vm, python_guest(precondition, state['qualification'], state['guest_closure']), output=run / 'results/fresh-result-check')
            event(run, 'command_started')
            control = '/var/tmp/afs-experiment-' + state['run_id']
            names = sorted(environment)
            # Only names enter SSH argv/markers. Values use the same transient
            # environment frame as remote_transport, consumed by the child only.
            frame = json.dumps({'environment': environment}, ensure_ascii=False).encode() if environment else None
            with host_cpu_samples(vm, run / 'results/host-cpu.jsonl'):
                response = ssh(vm, python_guest(GUEST_EXEC, control, json.dumps(state['command']), json.dumps(names)),
                               output=run / 'results/ssh-command', check=False, input_data=frame)
            # Even SSH zero is insufficient: finish reads the durable guest marker.
            event(run, 'command_returned', ssh_returncode=response.returncode)
            return finish_run(run, leased=True)
        except Exception as error:
            event(run, 'retained', error=str(error))
            raise


def read_state(run):
    directory(run, private=True)
    state = read_json(run / 'results/state.json')
    if (state.get('owner') != OWNER or state.get('run_dir') != str(run) or
            state.get('vm') != str(run / 'vm') or state.get('run_id') != run.name):
        raise ValueError('run receipt ownership/path mismatch')
    return state


def score_complete(manifest):
    """Consume the common CLI's original score qualification, including null.

    A row stopped because its storage reached the row disk floor, or whose
    method's own restore or checkpoint reported failure, ends without a grader
    run; it is complete as not completed.
    """
    if not isinstance(manifest, dict):
        return False
    score = manifest.get('official_score') or {}
    if (manifest.get('acceptance') in ('storage_exhausted', 'native_restore_failed', 'native_checkpoint_failed') and
            isinstance(score, dict) and
            score.get('grader_execution') == 'not_run' and score.get('task_success') is False):
        return not manifest.get('evidence_export_error')
    if (isinstance(score, dict) and score.get('grader_execution') == 'timed_out' and
            score.get('timed_out') is True and score.get('outer_timed_out') is not True and
            score.get('status') == 'failed' and score.get('qualified') is True and
            score.get('task_success') is False and manifest.get('acceptance') not in (None, 'pending', 'cancelled')):
        # The original verifier exceeded the task's own timeout: a scored task failure.
        return not manifest.get('evidence_export_error')
    return (isinstance(score, dict) and score.get('qualified') is True and
            score.get('grader_execution') == 'completed' and
            score.get('status') != 'infrastructure_error' and
            score.get('timed_out') is not True and score.get('outer_timed_out') is not True and
            manifest.get('acceptance') not in (None, 'pending', 'cancelled') and
            not manifest.get('evidence_export_error'))


def closure_complete(closure, manifest_bytes, qualification, expected_spec_sha256=None):
    return (isinstance(closure, dict) and closure.get('owner') == 'agentsfs-experiment-batch-v1' and
            closure.get('manifest_sha256') == hashlib.sha256(manifest_bytes).hexdigest() and
            (closure.get('binding') or {}).get('output') == str(PurePosixPath(qualification).parent) and
            (closure.get('cleanup') or {}).get('state') in ('confirmed', 'isolated') and
            type(closure.get('completed_ns')) is int and
            (expected_spec_sha256 is None or (closure.get('binding') or {}).get('spec_sha256') == expected_spec_sha256))


GUEST_EXPORT = r'''
import hashlib, json, pathlib, stat, sys, tarfile
qualification,closure,control=sys.argv[1:4]; extras=json.loads(sys.argv[4]); limit=int(sys.argv[5])
root=pathlib.Path(qualification).parent
index=root/'evidence-export.json'
evidence=json.loads(index.read_text()); files={pathlib.Path(p):None for p in extras}
for p in (qualification,closure,str(index),control+'/started.json',control+'/completed.json',control+'/stdout',control+'/stderr'):
    files[pathlib.Path(p)]=None
for row in evidence['raw_logs']:
    name=row['relative_path']; relative=pathlib.PurePosixPath(name)
    if relative.is_absolute() or '..' in relative.parts or str(relative)!=name:
        raise ValueError('unsafe producer export path')
    files[root/name]=row
# Validate only producer-known individual files. Never walk native stores.
if sum(path.stat().st_size for path in files)>limit:
    raise ValueError('export exceeds explicit byte limit')
for path,row in files.items():
    if str(path.resolve(strict=True))!=str(path) or not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError('export refuses links, directories and special files')
    if row:
        h=hashlib.sha256()
        with path.open('rb') as stream:
            for block in iter(lambda:stream.read(1048576),b''):h.update(block)
        if h.hexdigest()!=row['sha256']:
            raise ValueError('producer export hash changed')
with tarfile.open(fileobj=sys.stdout.buffer,mode='w|') as out:
    for path in sorted(files):out.add(path,arcname=str(path).lstrip('/'),recursive=False)
'''


def extract_export(archive, destination, limit):
    if type(limit) is not int or limit <= 0:
        raise ValueError('export limit must be positive integer bytes')
    destination.mkdir(mode=0o700)
    manifest = {}
    total = 0
    with tarfile.open(archive, 'r:') as source:
        for entry in source:
            name = PurePosixPath(entry.name)
            if (name.is_absolute() or '..' in name.parts or str(name) != entry.name or
                    entry.name in manifest or not (entry.isfile() or entry.isdir())):
                raise ValueError('unsafe/duplicate exported archive member')
            target = destination / entry.name
            if target.parent.resolve() != target.parent:
                raise ValueError('export parent changed')
            manifest[entry.name] = {'type': 'directory' if entry.isdir() else 'file'}
            if entry.isdir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            total += entry.size
            if total > limit:
                raise ValueError('export exceeds explicit byte limit')
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with source.extractfile(entry) as content, target.open('xb') as out:
                shutil.copyfileobj(content, out)
                out.flush()
                os.fsync(out.fileno())
            if target.stat().st_size != entry.size:
                raise ValueError('truncated export')
            manifest[entry.name].update(bytes=entry.size, sha256=digest(target))
    return manifest


def receive_archive(vm, command, archive, stderr, limit):
    """Bound a tar stream on disk, preserving partial bytes on every failure."""
    if type(limit) is not int or limit <= 0:
        raise ValueError('export limit must be positive integer bytes')
    with archive.open('xb') as out, stderr.open('xb') as err:
        # Bound the host archive while receiving; an unexpectedly large stream
        # cannot consume the host filesystem before post-transfer validation.
        response = subprocess.Popen([str(vm / 'ssh-vm.sh'), '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', command],
                                    cwd=vm, env={**os.environ, 'VM_DIR': str(vm)}, stdout=subprocess.PIPE, stderr=err)
        received = 0
        try:
            for block in iter(lambda: response.stdout.read(1024 * 1024), b''):
                received += len(block)
                if received > limit + 64 * 1024**2:
                    raise ValueError('export archive exceeds byte limit plus metadata allowance')
                out.write(block)
            response.wait()
        finally:
            response.stdout.close()
            if response.poll() is None:
                response.kill()
                response.wait()
        out.flush()
        os.fsync(out.fileno())
    if response.returncode:
        raise ValueError('guest export failed; partial archive retained')


def export_results(run, state):
    return _export_results(run, state, run / 'results', state['export_limit_bytes'], record_completion=True)


def _export_results(run, state, results, limit, *, record_completion):
    """Share byte/hash checks; post-run exports write only to their separate root."""
    vm = Path(state['vm'])
    control = '/var/tmp/afs-experiment-' + state['run_id']
    marker = ssh(vm, shlex.join(['sudo', '-n', '-u', 'root', '--', 'cat', '--', control + '/completed.json']))
    completed = json.loads(marker.stdout)
    if (completed.get('argv') != state['command'] or type(completed.get('returncode')) is not int or
            completed.get('log_capture_errors')):
        raise ValueError('original command completion marker mismatch')
    save(results / 'guest-command-completed.json', completed)
    if record_completion:
        state = event(run, 'command_finished', command_returncode=completed['returncode'])
    raw = ssh(vm, shlex.join(['sudo', '-n', '-u', 'root', '--', 'cat', '--', state['qualification']]))
    closure_raw = ssh(vm, shlex.join(['sudo', '-n', '-u', 'root', '--', 'cat', '--', state['guest_closure']]))
    if len(raw.stdout) + len(closure_raw.stdout) > limit:
        raise ValueError('original score receipts exceed explicit export byte limit')
    manifest = json.loads(raw.stdout)
    closure = json.loads(closure_raw.stdout)
    save(results / 'trial-manifest.json', manifest)
    save(results / 'guest-row-closure.json', closure)
    qualified = score_complete(manifest) and closure_complete(closure, raw.stdout, state['qualification'], state.get('expected_spec_sha256'))
    # Each export attempt gets a new directory; partial failed exports are retained.
    attempt = tempfile.mkdtemp(prefix='export-', dir=results)
    attempt = Path(attempt)
    archive = attempt / 'artifacts.tar'
    command = python_guest(GUEST_EXPORT, state['qualification'], state['guest_closure'], control, json.dumps(state['exports']), str(limit))
    receive_archive(vm, command, archive, attempt / 'stderr', limit)
    files = extract_export(archive, attempt / 'files', limit)
    score_name = state['qualification'].lstrip('/')
    if files.get(score_name, {}).get('sha256') != hashlib.sha256(raw.stdout).hexdigest():
        raise ValueError('original scorer JSON changed during export')
    index_name = str(PurePosixPath(state['qualification']).parent / 'evidence-export.json').lstrip('/')
    index = read_json(attempt / 'files' / index_name)
    parent = PurePosixPath(state['qualification']).parent
    for row in index['raw_logs']:
        relative = PurePosixPath(row['relative_path'])
        if relative.is_absolute() or '..' in relative.parts:
            raise ValueError('unsafe producer export path')
        name = str(parent / relative).lstrip('/')
        record = files.get(name, {})
        if record.get('sha256') != row.get('sha256') or record.get('bytes') != row.get('bytes'):
            raise ValueError('exported log differs from production evidence inventory')
    closure_name = state['guest_closure'].lstrip('/')
    if files.get(closure_name, {}).get('sha256') != hashlib.sha256(closure_raw.stdout).hexdigest():
        raise ValueError('guest row closure changed during export')
    manifest = dict(score_complete=qualified, command_returncode=completed['returncode'],
                    archive_sha256=digest(archive), files=files,
                    checkpoint_retention='working disk only on anomaly; no checkpoint tree archive', export_directory=str(attempt))
    save(attempt / 'manifest.json', manifest)
    # Keep the checked extracted results; avoid retaining a duplicate result tar.
    archive.unlink()
    save(results / 'export-manifest.json', manifest)
    return manifest


def export_completed_run(run, output, *, expected_state_sha256, export_limit_bytes,
                         known_commitment_bytes, reserve_bytes, margin_bytes):
    """Export one retained completed command; never change its lifecycle or disks.

    Root/operator must first reconcile the original durable owner as exited.
    The existing operation lease excludes a still-attached lifecycle controller;
    the original guest completion marker is required even after that lease ends.
    """
    run, output = Path(run), Path(output)
    if type(export_limit_bytes) is not int or export_limit_bytes <= 0:
        raise ValueError('export limit must be positive integer bytes')
    if not isinstance(expected_state_sha256, str) or not re.fullmatch('[0-9a-f]{64}', expected_state_sha256):
        raise ValueError('explicit original state SHA256 required')
    with run_lease(run):
        state = read_state(run)
        original = (run / 'results/state.json').read_bytes()
        if hashlib.sha256(original).hexdigest() != expected_state_sha256:
            raise ValueError('original state identity changed')
        if state['state'] != 'retained':
            raise ValueError('post-run export requires a reconciled retained run')
        parent = directory(output.parent, private=True)
        if output.resolve() != output or output.is_relative_to(run):
            raise ValueError('post-run output must be a separate canonical absolute path')
        if output.exists() or output.is_symlink():
            raise FileExistsError('post-run export requires a fresh output directory')
        helper = load_disk_helper()
        available = helper.free_bytes(parent)
        peak = 2 * export_limit_bytes + 64 * 1024**2
        helper.capacity(available, peak, known_commitment_bytes, reserve_bytes, margin_bytes)
        output.mkdir(mode=0o700)
        request = dict(owner=OWNER + '-postrun-export', run_dir=str(run), output_dir=str(output),
            original_state_sha256=expected_state_sha256,
            original_export_limit_bytes=state['export_limit_bytes'], export_limit_bytes=export_limit_bytes,
            command=state['command'], expected_spec_sha256=state.get('expected_spec_sha256'),
            operator_source_sha256=digest(Path(__file__)),
            capacity=dict(available_bytes=available, transfer_peak_bytes=peak,
                          known_commitment_bytes=known_commitment_bytes, reserve_bytes=reserve_bytes,
                          margin_bytes=margin_bytes),
            scope='original completed-command evidence transfer only; no execution, stop, deletion or batch reconciliation')
        (output / 'original-state.json').write_bytes(original)
        save(output / 'request.json', request)
        receipt = dict(request, state='exporting')
        save(output / 'receipt.json', receipt)
        try:
            manifest = _export_results(run, state, output, export_limit_bytes, record_completion=False)
            if (run / 'results/state.json').read_bytes() != original:
                raise ValueError('original state changed during post-run export')
            control = '/var/tmp/afs-experiment-' + state['run_id']
            index = str(PurePosixPath(state['qualification']).parent / 'evidence-export.json').lstrip('/')
            receipt.update(state='exported', export_confirmed=True,
                export_manifest_path=str(output / 'export-manifest.json'),
                command_completed_sha256=manifest['files'][(control + '/completed.json').lstrip('/')]['sha256'],
                evidence_inventory_sha256=manifest['files'][index]['sha256'],
                score_complete=manifest['score_complete'])
        except BaseException as error:
            receipt.update(state='retained', export_confirmed=False, error=str(error))
            save(output / 'receipt.json', receipt)
            raise
        save(output / 'receipt.json', receipt)
        return receipt


def stop_vm(vm, results):
    run_command([vm / 'stop.sh'], vm=vm, output=results / 'stop')
    if not vm_stopped(vm):
        raise ValueError('VM shutdown not confirmed; retain working disks')


def cleanup_disks(vm, state):
    directory(vm, private=True)
    if not vm_stopped(vm):
        raise ValueError('VM is active or shutdown is unknown')
    checked = []
    for name, expected in state['work_disks'].items():
        path = Path(name)
        # Only the fixed system overlay or eval-disk's owned child.
        is_overlay = path.parent == vm and path.name in ('system.qcow2',)
        is_raw = (path.name == 'disk.raw' and path.parent.parent in (vm.parent / 'storage', vm.parent / 'preparation-storage') and
                  re.fullmatch(r'afs-eval-[0-9a-f]{32}', path.parent.name))
        if not (is_overlay or is_raw) or path.parent.resolve() != path.parent:
            raise ValueError('unowned cleanup path')
        if file_identity(path) != expected:
            raise ValueError('working disk identity changed; retain all disks')
        checked.append(path)
    borrowed = (state.get('raw_disk') or {}).get('path') if (state.get('raw_disk') or {}).get('slot') else None
    for path in checked:
        if file_identity(path) != state['work_disks'][str(path)]:
            raise ValueError('working disk changed before deletion')
        if str(path) == borrowed:
            # The host's fixed work-disk file goes back to its slot; the next row resets it.
            load_disk_helper().slot_release(str(vm))
        else:
            path.unlink()


def flush_retained_guest(run, state):
    """Best effort before a row is retained: its VM is not shut down, and
    whatever ends it later (the owning service stopping) kills QEMU with the
    guest dirty pages unwritten, so the kept work disk would miss the last
    guest logs.    Never changes the lifecycle or the disks."""
    vm = Path(state['vm'])
    try:
        return run_command([vm / 'ssh-vm.sh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5',
                            '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=4', 'sudo -n sync'],
                           vm=vm, output=run / 'results/retain-sync', check=False).returncode
    except (OSError, subprocess.SubprocessError) as error:
        return type(error).__name__


# A row whose restored tree differed from its restore target: the work disk is
# the only copy of that tree, so it is kept after the normal shutdown and the
# ledger continues (coordinator: W2 CRAB row 69 differed and its
# disk was deleted with the evidence). The operator deletes it after diagnosis.
DIAGNOSIS = 'retained_for_diagnosis'


def recovery_differs(run):
    """The exported original manifest reports a restore whose tree differs from its target."""
    try:
        recovery = read_json(run / 'results/trial-manifest.json').get('recovery')
    except (OSError, ValueError, AttributeError):
        return False
    if not isinstance(recovery, dict):
        return False
    restores = recovery.get('restores') if isinstance(recovery.get('restores'), list) else []
    return 'differs' in [recovery.get('filesystem_equivalence')] + [
        restore.get('filesystem_equivalence') for restore in restores if isinstance(restore, dict)]


def finish_run(run, leased=False):
    if not leased:
        with run_lease(run):
            return finish_run(run, leased=True)
    state = read_state(run)
    if state['state'] in ('cleaned', DIAGNOSIS):
        return state
    if state['state'] in ('creating', 'prepared', 'booting', 'initializing_disk'):
        raise ValueError('original command never launched; retain and inspect')
    try:
        manifest = export_results(run, state)
        if not manifest['score_complete']:
            return event(run, 'retained', reason='original_scorer_or_cleanup_unqualified', export=manifest,
                         guest_sync=flush_retained_guest(run, state))
        event(run, 'exported', export=manifest, export_confirmed=True)
        stop_vm(Path(state['vm']), run / 'results')
        state = event(run, 'stopped', vm_closed=True)
        if recovery_differs(run):
            return event(run, DIAGNOSIS, reason='recovery_filesystem_differs', retained_work_disks=sorted(state['work_disks']),
                         cleanup='work disks kept after score/export/normal shutdown: a restored tree differs from its target')
        cleanup_disks(Path(state['vm']), state)
        if (state.get('raw_disk') or {}).get('slot'):
            # workdisk_deleted: the row holds no working disk any more; the fixed one is back in its slot.
            return event(run, 'cleaned', workdisk_deleted=True, workdisk_returned_to_slot=True,
                         cleanup='system overlay removed and the fixed work disk returned to its slot after score/export/normal shutdown')
        return event(run, 'cleaned', workdisk_deleted=True, cleanup='owned working disks removed after score/export/normal shutdown')
    except Exception as error:
        event(run, 'retained', error=str(error))
        raise


def disposition(run):
    """Small host receipt consumed by vm_batch; no score recomputation."""
    state = read_state(run)
    export = state.get('export') or {}
    files = Path(export['export_directory']) / 'files' if export.get('export_directory') else None
    manifest_path = files / state['qualification'].lstrip('/') if files else None
    closure_path = files / state['guest_closure'].lstrip('/') if files else None
    manifest = read_json(manifest_path) if manifest_path and manifest_path.is_file() else None
    receipt = dict(state_path=str(run / 'results/state.json'), run_dir=str(run),
                   manifest_path=str(manifest_path) if manifest_path else None, manifest=manifest,
                   guest_closure_path=str(closure_path) if closure_path else None,
                   export_confirmed=bool(state.get('export_confirmed')),
                   export_manifest_path=str(run / 'results/export-manifest.json') if files else None,
                   vm_closed=bool(state.get('vm_closed')), workdisk_deleted=bool(state.get('workdisk_deleted')),
                   workdisk_retained=not bool(state.get('workdisk_deleted')),
                   unresolved_failure=state['state'] not in ('cleaned', DIAGNOSIS),
                   reason=state.get('error') or state.get('reason'), state=state['state'],
                   env_names=state.get('env_names', []))
    save(run / 'results/disposition.json', receipt)
    receipt['receipt_path'] = str(run / 'results/disposition.json')
    return receipt


def private_environment(private_env, names, *, public):
    """Validate the separate transient channel without printing its values."""
    environment = {} if private_env is None else private_env
    if (not isinstance(names, list) or
            any(not isinstance(name, str) or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name) is None for name in names) or
            len(set(names)) != len(names) or
            not isinstance(environment, dict) or set(environment) != set(names) or
            any(not isinstance(value, str) or not value or '\0' in value for value in environment.values())):
        raise ValueError('private environment must match the explicit declared names')
    frame = json.dumps({'environment': environment}, ensure_ascii=False).encode()
    if len(frame) > 1024 * 1024:
        raise ValueError('private environment frame too large')
    # As with detached_jobs public requests, reject known private values in the
    # public configuration before any run, command file or state is created.
    def contains_private(value):
        if isinstance(value, str):
            return any(secret in value for secret in environment.values())
        if isinstance(value, dict):
            return any(contains_private(key) or contains_private(child) for key, child in value.items())
        if isinstance(value, (list, tuple)):
            return any(contains_private(child) for child in value)
        return False
    if contains_private(public):
        raise ValueError('private values are forbidden in public lifecycle configuration')
    return dict(environment)


def run_trial(config, private_env=None):
    """Run one trial for vm_batch. Required config keys match the run CLI.

    Private values belong only in the separate private_env mapping; config
    declares their env_names. Values never enter public configuration or hashes.
    command and guest_init_command are argv arrays. qualification names the
    original guest trial/manifest.json; guest_closure names its sibling closure.
    export_paths is optional and accepts individual producer-known files only.
    Repeated run IDs raise without attaching or resubmitting an old guest job.
    Infrastructure failure after creation returns an unresolved retained receipt.
    """
    environment = private_environment(private_env, config.get('env_names', []), public=config)
    base = Path(config['base'])
    root = directory(config['runs_root'], private=True)
    run_id = validate_run_id(config['run_id'])
    run = root / run_id
    check_qga_socket_path(run/'vm')
    if run.exists() or run.is_symlink():
        raise FileExistsError('run ID already exists; use explicit status/finish')
    with tempfile.TemporaryDirectory(prefix='afs-experiment-command-') as temporary:
        command_file = Path(temporary).resolve() / 'command.json'
        init_file = command_file.with_name('guest-init.json')
        save(command_file, config['command'])
        save(init_file, config['guest_init_command'])
        args = argparse.Namespace(base=str(base), runs_root=str(root), run_id=run_id,
            size=config['size'], command_file=str(command_file),
            export=config.get('export_paths', []), qualification=config['qualification'],
            guest_closure=config['guest_closure'], expected_spec_sha256=config.get('expected_spec_sha256'),
            env_names=sorted(environment),
            export_limit_bytes=config.get('export_limit_bytes', 8 * 1024**3),
            known_commitment_bytes=config['known_commitment_bytes'], reserve_bytes=config['reserve_bytes'],
            margin_bytes=config['margin_bytes'], work_disk_slot=config.get('work_disk_slot'))
        try:
            create_run(args)
            execute_run(run, str(init_file), private_env=environment)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError):
            if not (run / 'results/state.json').is_file():
                raise
        return disposition(run)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    init = commands.add_parser('init', help='build a base: derive it from the dependency snapshot of its inputs, '
                                             'building the snapshot first when there is none')
    init.add_argument('--batch-inputs', required=True, help='external public batch JSON; init uploads it and exports receipt-bound launch files')
    init.add_argument('--snapshots', required=True, help='directory of dependency snapshots, one per set of snapshot inputs')
    init.add_argument('--preload-image', action='append', default=[],
                      help='a fetched original image directory (provenance.json, image.tar) loaded before task preparation')
    init.add_argument('--export-limit-bytes', type=int, default=8 * 1024**3)
    init.add_argument('--workspace', required=True, help='new build directory')
    init.add_argument('--system-size', default='40G')
    init.add_argument('--jobs', type=int, default=os.cpu_count())
    init.add_argument('--base', required=True)
    init.add_argument('--cpus', type=int, required=True)
    init.add_argument('--memory-mb', type=int, required=True)
    init.add_argument('--guest-user', default='debian')
    init.add_argument('--project-root', required=True)
    run = commands.add_parser('run', help='create and invoke one independent trial once')
    run.add_argument('--base', required=True)
    run.add_argument('--runs-root', required=True, help='existing caller-owned 0700 root on ext4')
    run.add_argument('--run-id', required=True)
    run.add_argument('--size', required=True)
    run.add_argument('--command-file', required=True, help='guest original CLI JSON argv array')
    run.add_argument('--guest-init-command-file', required=True, help='fixed guest init JSON argv; serial/bytes appended')
    run.add_argument('--export', action='append', default=[], help='extra individual guest file; production evidence inventory is automatic')
    run.add_argument('--qualification', required=True, help='guest common CLI trial/manifest.json')
    run.add_argument('--guest-closure', required=True, help='guest common CLI trial.row-closure.json')
    run.add_argument('--expected-spec-sha256', help='frozen batch row spec hash to check before disk deletion')
    run.add_argument('--export-limit-bytes', type=int, default=8 * 1024**3)
    for option in ('known-commitment-bytes', 'reserve-bytes', 'margin-bytes'):
        run.add_argument('--' + option, required=True, type=int)
    run.add_argument('--work-disk-slot', help='existing 0700 directory on the runs filesystem: borrow its fixed work-disk '
                                              'file, reset whole, instead of creating a new one')
    for name in ('status', 'finish'):
        action = commands.add_parser(name)
        action.add_argument('--run-dir', required=True)
    export = commands.add_parser('export-completed', help='export a reconciled retained original command to fresh independent output only')
    export.add_argument('--run-dir', required=True)
    export.add_argument('--output', required=True)
    export.add_argument('--expected-state-sha256', required=True)
    export.add_argument('--export-limit-bytes', required=True, type=int)
    for option in ('known-commitment-bytes', 'reserve-bytes', 'margin-bytes'):
        export.add_argument('--' + option, required=True, type=int)
    args = parser.parse_args()
    try:
        if args.action == 'init':
            if args.cpus <= 0 or args.memory_mb <= 0:
                raise ValueError('resources must be positive')
            spec = importlib.util.spec_from_file_location('experiment_bootstrap', HERE / 'bootstrap-experiment-base.py')
            bootstrap = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(bootstrap)
            result = bootstrap.run(args)
        elif args.action == 'run':
            state = create_run(args)
            result = execute_run(Path(state['run_dir']), args.guest_init_command_file)
        elif args.action == 'export-completed':
            result = export_completed_run(args.run_dir, args.output,
                expected_state_sha256=args.expected_state_sha256, export_limit_bytes=args.export_limit_bytes,
                known_commitment_bytes=args.known_commitment_bytes, reserve_bytes=args.reserve_bytes,
                margin_bytes=args.margin_bytes)
        else:
            path = Path(args.run_dir)
            result = read_state(path) if args.action == 'status' else finish_run(path)
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        success = (result.get('state') in ('ready', 'cleaned') or args.action == 'status' or
                   (args.action == 'export-completed' and result.get('state') == 'exported'))
        return 0 if success else 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError) as error:
        print('experiment-vm: ' + str(error), file=sys.stderr)
        if getattr(error, 'stderr', None):  # captured by run_command when no output file is named
            print(error.stderr.decode(errors='replace')[-4000:], file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
