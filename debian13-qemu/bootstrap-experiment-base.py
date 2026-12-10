#!/usr/bin/env python3
"""Build one experiment base from the pinned public sources on Linux x86_64/KVM.

A build has two stages. The dependency snapshot is a new Debian VM with the
pinned kernel and its headers, the guest source, every dependency and the
preloaded images, powered off; it is built once per SNAPSHOT_INPUTS (with every
gitlink and the VM resources) and kept under --snapshots. Each base then starts
a new build VM on a qcow2 overlay of its snapshot, moves the guest source to the
build's commit, prepares the tasks of its cohorts and publishes a flattened
base. Workspace and base must be new; failure preserves the VM and its logs.
"""
import argparse
import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
_spec = importlib.util.spec_from_file_location('experiment_vm_bootstrap', HERE / 'experiment-vm.py')
vm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vm)
SCRIPT_SHA256 = vm.digest(Path(__file__))
# What a dependency snapshot is built from, besides every gitlink and the VM
# resources. A build reuses a snapshot only while all of them are unchanged.
SNAPSHOT_INPUTS = ['.gitmodules', 'patches', 'configs/agentsfs/linux', 'configs/pi/runtime.lock.json',
                   'configs/pi/source-packages.lock.json', 'configs/pi/evaluation/swe-runtime.lock.json',
                   'configs/pi/evaluation/swe-runtime.requirements.lock', 'benchmark/tasks/swe-harness-lock.json',
                   'benchmark/harness/pi', 'benchmark/harness/agentsfs', 'benchmark/harness/methods',
                   'benchmark/harness/runtime_setup.py', 'scripts/original-graders.py', 'scripts/setup-environment.sh',
                   'package.json', 'package-lock.json', 'debian13-qemu/bootstrap-experiment-guest.sh',
                   'debian13-qemu/experiment-user-data', 'debian13-qemu/build-kernel.sh', 'debian13-qemu/init.sh',
                   'debian13-qemu/base-image.conf']


def preflight(args, *, host_check=True):
    base, workspace = Path(args.base), Path(args.workspace)
    # Full UTF-8 paths, including all child names, before mkdir/copy/allocation.
    vm.check_qga_socket_path(workspace / 'vm')
    vm.check_qga_socket_path(base / 'preparation')
    vm.check_qga_socket_path(Path(args.snapshots) / ('0' * 16) / 'build/vm')
    for path in (base, workspace):
        vm.directory(path.parent)
        if path.exists() or path.is_symlink():
            raise FileExistsError('a build requires a new directory: ' + str(path))
    if base == workspace or base.is_relative_to(workspace) or workspace.is_relative_to(base):
        raise ValueError('base and workspace must be separate sibling-owned paths')
    if base.parent.stat().st_dev != workspace.parent.stat().st_dev:
        raise ValueError('base and workspace must share one filesystem: the prepared disk is moved into the base')
    for path in (base, workspace, Path(args.snapshots)):
        if any(char.isspace() or char == ',' for char in str(path)):
            raise ValueError('QEMU instance paths must not contain whitespace or commas')
    source = vm.directory(args.project_root)
    if any(char.isspace() or char == ',' for char in str(source)):
        raise ValueError('QEMU source share path must not contain whitespace or commas')
    if type(args.cpus) is not int or args.cpus <= 0 or type(args.memory_mb) is not int or args.memory_mb <= 0:
        raise ValueError('resources must be positive integers')
    if getattr(args, 'guest_user', 'debian') != 'debian':
        raise ValueError('fresh cloud-init uses the fixed debian guest user')
    if hasattr(args, 'jobs') and (type(args.jobs) is not int or args.jobs <= 0):
        raise ValueError('build jobs must be a positive integer')
    if host_check:
        if platform.system() != 'Linux' or platform.machine() != 'x86_64' or os.getuid() == 0:
            raise ValueError('fresh bootstrap requires a non-root Linux x86_64 KVM host')
        if not os.access('/dev/kvm', os.R_OK | os.W_OK):
            raise ValueError('fresh bootstrap requires current-user read/write /dev/kvm access')
        tools = ('git', 'python3', 'gcc', 'make', 'flex', 'bison', 'bc', 'pahole', 'cpio', 'zstd',
                 'rsync', 'curl', 'qemu-system-x86_64', 'qemu-img', 'cloud-localds', 'ssh', 'scp', 'depmod')
        missing = [tool for tool in tools if not shutil.which(tool)]
        if missing:
            raise ValueError('install host prerequisites explicitly first: ' + ', '.join(missing))
    return base, workspace


def commands(args, workspace, kernel):
    """The existing init/build/start/stop scripts own their normal mechanics."""
    env = ['env', 'SRC_DIR=' + str(kernel), 'APP_DIR=' + str(workspace / 'vm'),
           'VM_DIR=' + str(workspace / 'vm'), 'JOBS=' + str(args.jobs)]
    return [[*env, 'USER_DATA_TEMPLATE=' + str(HERE / 'experiment-user-data'), str(HERE / 'init.sh')],
            [*env, str(HERE / 'build-kernel.sh'), '--build-only'],
            [str(workspace / 'vm/start.sh')],
            [*env, str(HERE / 'build-kernel.sh'), '--install-only', '{kernelrelease}']]


def validate_export(config):
    if not isinstance(config, dict) or set(config) != {'guest_directory', 'host_directory', 'files'}:
        raise ValueError('prepared export requires guest_directory, host_directory and explicit files')
    vm.guest_path(config['guest_directory'])
    destination = Path(config['host_directory'])
    vm.directory(destination.parent)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError('prepared export destination must be new')
    files = config['files']
    if (not isinstance(files, list) or not 1 <= len(files) <= 32 or len(set(files)) != len(files) or
            any(not isinstance(name, str) or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', name) is None for name in files)):
        raise ValueError('prepared export requires finite plain filenames')
    return destination


def export_prepared(instance, config, logs, limit=8 * 1024**3):
    destination = validate_export(config)
    program = r"""
import json,pathlib,stat,sys,tarfile
root=pathlib.Path(sys.argv[1]); names=json.loads(sys.argv[2]); paths=[root/name for name in names]; limit=int(sys.argv[3])
if str(root.resolve(strict=True)) != str(root): raise ValueError('export root is not canonical')
for path in paths:
    if not stat.S_ISREG(path.lstat().st_mode): raise ValueError('export requires individual regular files')
if sum(path.stat().st_size for path in paths)>limit: raise ValueError('prepared export exceeds explicit byte limit')
with tarfile.open(fileobj=sys.stdout.buffer,mode='w|') as out:
    for path in paths: out.add(path,arcname=path.name,recursive=False)
"""
    command = vm.python_guest(program, config['guest_directory'], json.dumps(config['files']), str(limit))
    archive = logs / 'prepared-export.tar'
    vm.receive_archive(instance, command, archive, logs / 'prepared-export.stderr', limit)
    files = vm.extract_export(archive, destination, limit)
    if set(files) != set(config['files']):
        raise ValueError('prepared export inventory differs from explicit files')
    receipt = dict(host_directory=str(destination), guest_directory=config['guest_directory'], files=files)
    vm.save(logs / 'prepared-export.json', receipt)
    archive.unlink()
    return receipt


def tracked_changes(source):
    """Tracked changes that would enter a committed snapshot.

    A submodule whose checkout moved (its pin plus an applied repair series, or
    local kernel history) shows as an unstaged change; the snapshot clones every
    submodule at its recorded gitlink, so only staged gitlink edits count.
    """
    status = subprocess.check_output(['git', '-C', str(source), 'status', '--porcelain', '--untracked-files=no'], text=True)
    entries = subprocess.check_output(['git', '-C', str(source), 'ls-files', '--stage'], text=True)
    modules = {line.split('\t', 1)[1] for line in entries.splitlines() if line.startswith('160000 ')}
    return [line for line in status.splitlines() if not (line[0] == ' ' and line[3:] in modules)]


def create_source_share(source, target, commit):
    """A separate shallow committed snapshot; never share the user's tree."""
    def clone(original, destination, commit):
        # Fetch the recorded commit itself: a submodule checkout may sit on its
        # repair branch or kernel history, whose shallow tip lacks the pin.
        server = 'git -c uploadpack.allowAnySHA1InWant=true upload-pack'
        subprocess.run(['git', 'init', '-q', str(destination)], check=True)
        subprocess.run(['git', '-C', str(destination), 'fetch', '-q', '--depth', '1', '--no-tags',
                        '--upload-pack=' + server, 'file://' + str(Path(original).resolve()), commit], check=True)
        subprocess.run(['git', '-C', str(destination), 'checkout', '-q', '-B', 'snapshot', 'FETCH_HEAD'], check=True)
    clone(source, target, commit)
    if (source / '.gitmodules').is_file():
        modules = subprocess.check_output(['git', '-C', str(source), 'config', '--blob', commit + ':.gitmodules',
                                           '--get-regexp', r'^submodule\..*\.path$'], text=True)
        for line in modules.splitlines():
            name = line.split(None, 1)[1]
            if name == 'linux-6.12':
                # The kernel builds from the host checkout and the guest never
                # clones it from the share; its 86k files only cost time.
                continue
            pin = subprocess.check_output(['git', '-C', str(source), 'rev-parse', commit + ':' + name], text=True).strip()
            clone(source / name, target / name, pin)
    return target


BATCH_EXPORT_FILES = ['plan.json', 'captured-trials.json', 'execution.json', 'trial-configs.json', 'launch-inputs.json']


def load_batch_inputs(path, base):
    inputs = vm.read_json(Path(path))
    harness = ROOT / 'benchmark/harness'
    definition = importlib.util.spec_from_file_location('fresh_batch_public_config', harness / 'vm_batch_prepare.py')
    module = importlib.util.module_from_spec(definition)
    definition.loader.exec_module(module)
    sys.path.insert(0, str(harness))
    try:
        module.public_configuration(inputs)
    finally:
        sys.path.pop(0)
    if not isinstance(inputs, dict) or inputs.get('base') != str(base):
        raise ValueError('public batch base must match the fresh init --base path')
    vm.guest_path(inputs['output'])
    cohorts = inputs.get('cohorts')
    if not isinstance(cohorts, dict) or not cohorts:
        raise ValueError('public batch inputs require at least one named cohort')
    for name in cohorts:
        validate_export(cohort_export(inputs, name))
    return inputs


def cohort_export(inputs, name):
    """Each cohort's launch files move from its guest directory to host_capture/<name>."""
    return dict(guest_directory=inputs['output'] + '/cohorts/' + name + '/host',
                host_directory=inputs['host_capture'] + '/' + name, files=BATCH_EXPORT_FILES)


def prepare_batch(instance, inputs, logs, limit):
    control = '/var/tmp/afs-batch-input.json'
    upload = r"""
import os,sys
fd=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,'wb') as out:
    for block in iter(lambda:sys.stdin.buffer.read(1048576),b''): out.write(block)
    out.flush();os.fsync(out.fileno())
"""
    vm.save(logs / 'batch-inputs.json', inputs)
    vm.ssh(instance, vm.python_guest(upload, control), input_data=json.dumps(inputs, allow_nan=False).encode(),
           output=logs / 'batch-input-upload')
    # The guest's apt cache (bootstrap-experiment-guest.sh) serves the task image builds.
    command = ['sudo', '-n', 'env', 'AGENTSFS_BUILD_HTTP_PROXY=http://172.17.0.1:3142',
               'python3', '-I', '-B', '/opt/agentsfs/benchmark/harness/vm_batch.py', 'prepare', '--inputs', control]
    vm.ssh(instance, shlex.join(command), output=logs / 'prepare')
    path = inputs['output'] + '/preparation.json'
    response = vm.ssh(instance, vm.python_guest('import pathlib,sys;sys.stdout.buffer.write(pathlib.Path(sys.argv[1]).read_bytes())', path))
    receipt = json.loads(response.stdout)
    if set(receipt.get('cohorts', {})) != set(inputs['cohorts']):
        raise ValueError('batch preparation receipt names different cohorts')
    for name, cohort in receipt['cohorts'].items():
        export = cohort_export(inputs, name)
        if (cohort.get('host_capture') != export['host_directory'] or
                cohort.get('host_export_directory') != export['guest_directory']):
            raise ValueError('batch preparation receipt differs from explicit public input paths')
        (logs / name).mkdir(mode=0o700)
        export_prepared(instance, export, logs / name, limit)
    vm.save(logs / 'batch-preparation.json', receipt)
    vm.ssh(instance, shlex.join(['sudo', '-n', 'rm', '--', control]), output=logs / 'batch-input-remove')
    return receipt


def inspect_prepared_dependencies(instance, logs):
    """Only inspect already successful runtime/native paths; never run setup."""
    program = r"""
import json,pathlib,sys
root=pathlib.Path('/opt/agentsfs');sys.path.insert(0,str(root/'benchmark/harness'))
from runtime_setup import inspect_runtime,inspect_original_graders
from methods.contextfs import prepared_build
from methods.branchfs import inspect_setup as branch
from methods.deltafs_core import inspect_setup as delta
from methods.crab import inspect_package
from native_environment import native_toolchain
from agentsfs_setup import inspect_agentfs
runtime=inspect_runtime(root)
if runtime.get('ready') is not True: raise ValueError('prepared fixed runtime is unavailable')
agentsfs=inspect_agentfs(root)
if agentsfs.get('ready') is not True: raise ValueError('prepared RegenFS tools are unavailable')
context=prepared_build(root,ebpf=True); branch_result=branch(root); delta_result=delta(root)
if branch_result.get('ready') is not True or delta_result.get('ready') is not True: raise ValueError('prepared native method paths are unavailable')
receipt=json.loads(pathlib.Path('/usr/local/lib/agentsfs-experiment/crab-package.json').read_text())
inspect_package(receipt['package']['python'],receipt['package']['installed_package'])
tools=native_toolchain(); swe=inspect_original_graders(root,['swe-bench-verified'])
print(json.dumps(dict(runtime=runtime,agentsfs=agentsfs,contextfs=context,branchfs=branch_result,deltafs=delta_result,crab_toolchain=tools,swe=swe)))
"""
    result = json.loads(vm.ssh(instance, vm.python_guest(program)).stdout)
    vm.save(logs / 'prepared-dependencies-inspection.json', result)
    return result


def preload_inputs(args):
    """Original registry images fetched on the host, checked before any build step."""
    images = []
    for value in getattr(args, 'preload_image', None) or ():
        directory = Path(value)
        provenance = vm.read_json(directory / 'provenance.json')
        archive = directory / str(provenance.get('archive'))
        if (Path(str(provenance.get('archive'))).name != provenance.get('archive') or archive.is_symlink() or
                not archive.is_file() or archive.stat().st_size != provenance.get('archive_bytes') or
                any(not re.fullmatch(r'sha256:[0-9a-f]{64}', str(provenance.get(key)))
                    for key in ('manifest_digest', 'config_digest'))):
            raise ValueError('preloaded image archive or identity is invalid: ' + str(directory))
        images.append((provenance, archive))
    return images


def preload_images(instance, images, logs):
    """docker load each archive so preparation finds its declared reference locally
    and never pulls it; a slow registry then cannot stall or fail the build."""
    for provenance, archive in images:
        name = re.sub(r'[^A-Za-z0-9_.-]', '_', provenance['reference'])
        inspect = shlex.join(['sudo', '-n', 'docker', 'image', 'inspect', '--format', '{{.Id}}', provenance['reference']])
        # The containerd image store names an image by its manifest digest, the
        # classic store by its config digest; either equals a pull of the reference.
        digests = (provenance['manifest_digest'], provenance['config_digest'])
        present = vm.ssh(instance, inspect, check=False)
        if present.returncode or present.stdout.decode().strip() not in digests:
            # The snapshot already holds the images it was built with.
            with archive.open('rb') as stream:
                vm.ssh(instance, 'sudo -n docker load', input_stream=stream, output=logs / ('preload-' + name))
        loaded = vm.ssh(instance, inspect).stdout.decode().strip()
        if loaded not in digests:
            raise ValueError('preloaded image identity differs from its registry digests: ' + provenance['reference'])
        vm.save(logs / ('preload-' + name + '.json'), dict(provenance, loaded_image_id=loaded))


def install_scripts(instance, workspace, share):
    """The instance scripts, selecting the read-only frozen source share."""
    for name in vm.SCRIPTS:
        shutil.copyfile(HERE / name, instance / name)
        (instance / name).chmod(0o700)
    # Host share is available only during bootstrap; the ready base uses none.
    # The build disk is disposable (a failed build is rebuilt), so guest flushes
    # need not reach the backing store: on NFS each one costs ~40 ms.
    with (instance / 'vm-env.sh').open('a') as out:
        out.write('\nexport PROJECT_ROOT=' + shlex.quote(str(share)) + '\nexport PROJECT_READONLY=1\nexport AGENTFS_DIR=' + shlex.quote(str(workspace / 'no-agentfs-share')) + '\nexport DISK_CACHE=unsafe\n')


def run(args):
    """Derive the base from the dependency snapshot of its inputs, building
    that snapshot first when there is none."""
    base, workspace = preflight(args)
    batch = load_batch_inputs(args.batch_inputs, base)
    preload_inputs(args)
    source = Path(args.project_root)
    # Only a clean committed snapshot is copied. Runtime caches, secrets and
    # ignored historical work directories are not source inputs.
    if tracked_changes(source):
        raise ValueError('a build requires a clean committed source snapshot')
    logs = workspace / 'logs'
    for path in (workspace, logs):
        path.mkdir(mode=0o700)
    # Fix the build's commit now: HEAD may move while a snapshot is being built.
    bundle = logs / 'source.bundle'
    subprocess.run(['git', '-C', str(source), 'bundle', 'create', '--quiet', str(bundle), 'HEAD'], check=True)
    commit = subprocess.check_output(['git', '-C', str(source), 'bundle', 'list-heads', str(bundle), 'HEAD'], text=True).split()[0]
    snapshot = ensure_snapshot(args, source, commit)
    derive_workspace(snapshot, workspace)
    return stop_on_failure(workspace / 'vm', logs, lambda: derive_base(args, batch, commit))


def snapshot_key(source, commit, args):
    """Names the snapshot of SNAPSHOT_INPUTS and every gitlink at commit, with the VM resources."""
    listed = subprocess.check_output(['git', '-C', str(source), 'ls-tree', commit, '--', *SNAPSHOT_INPUTS], text=True)
    inputs = dict(paths=listed, gitlinks=gitlinks(source, commit), cpus=args.cpus, memory_mb=args.memory_mb,
                  system_size=args.system_size)
    return hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()[:16]


def ensure_snapshot(args, source, commit):
    """The ready snapshot for these inputs, built under a lock when missing. An
    unfinished one (failed or killed) is moved aside and kept, never reused."""
    root = Path(args.snapshots)
    root.mkdir(mode=0o700, exist_ok=True)
    key = snapshot_key(source, commit, args)
    workspace = root / key / 'build'
    with (root / (key + '.lock')).open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = vm.read_json(workspace / 'bootstrap.json') if (workspace / 'bootstrap.json').is_file() else {}
        if state.get('owner') == vm.OWNER and state.get('state') == 'snapshot':
            return workspace
        if (root / key).exists():
            (root / key).rename(root / (key + '-unfinished-' + time.strftime('%Y%m%dT%H%M%S')))
        (root / key).mkdir(mode=0o700)
        build_snapshot(args, source, commit, workspace)
    return workspace


def build_snapshot(args, source, commit, workspace):
    """A new Debian VM up to the dependency boundary, then powered off."""
    pin = subprocess.check_output(['git', '-C', str(source), 'rev-parse', commit + ':linux-6.12'], text=True).strip()
    subprocess.run(['git', '-C', str(source / 'linux-6.12'), 'cat-file', '-e', pin + '^{commit}'], check=True)
    instance, logs = workspace / 'vm', workspace / 'logs'
    for path in (workspace, instance, logs):
        path.mkdir(mode=0o700)
    share = create_source_share(source, workspace / 'source-share', commit)
    vm.save(workspace / 'bootstrap.json', dict(owner=vm.OWNER, state='building', source=str(source), kernel_pin=pin,
                                               source_commit=commit))
    install_scripts(instance, workspace, share)
    (instance / 'resource-profile.env').write_text(f'QEMU_CPUS={args.cpus}\nQEMU_MEMORY_MB={args.memory_mb}\nQEMU_SYSTEM_DISK_SIZE={args.system_size}\nQEMU_DATA_DISK_SIZE=1G\n')
    return stop_on_failure(instance, logs, lambda: install_snapshot(args, source, pin, commit, workspace))


def install_snapshot(args, source, pin, commit, workspace):
    """Kernel and headers, the guest source copy, the one dependency setup and
    the preloaded images, then the snapshot powers off."""
    instance, logs, share, kernel = workspace / 'vm', workspace / 'logs', workspace / 'source-share', source / 'linux-6.12'
    # Builds on this host share the in-place kernel checkout: one at a time from
    # the patch check to the header packaging.
    (source / 'benchmark/.cache').mkdir(parents=True, exist_ok=True)
    with (source / 'benchmark/.cache/kernel-build.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        # The kernel checkout must be its pin plus both exported stacks: a checkout
        # at the pin gets them applied on master, local history must match them.
        # It is then built in place; kbuild keeps its outputs in ignored files.
        subprocess.run([sys.executable, str(source / 'scripts/apply-patches.py'), str(kernel), pin, 'master',
                        str(source / 'patches/linux/baseline'), str(source / 'patches/linux/agentsfs'), '--require-head'], check=True)
        planned = commands(args, workspace, kernel)
        for index in (0, 1, 2):
            vm.run_command(planned[index], vm=instance, output=logs / ('step-' + str(index)))
        vm.wait_ssh(instance)
        vm.ssh(instance, 'sudo cloud-init status --wait', output=logs / 'cloud-init')
        vm.quiesce_build_periodic_jobs(instance, logs)
        release = (instance / 'kernel/latest-build/kernelrelease').read_text().strip()
        install = [release if item == '{kernelrelease}' else item for item in planned[3]]
        vm.run_command(install, vm=instance, output=logs / 'install-kernel')
        vm.stop_vm(instance, logs)
        vm.run_command([instance / 'start.sh'], vm=instance, output=logs / 'reboot-kernel')
        vm.wait_ssh(instance)
        vm.quiesce_build_periodic_jobs(instance, logs)
        # Use the exact pinned kernel's own finite external-module header packager.
        header_tree = workspace / 'kernel-headers'
        vm.run_command(['env', 'srctree=' + str(kernel), 'SRCARCH=x86', 'CC=gcc', 'HOSTCC=gcc', 'MAKE=make',
                        str(kernel / 'scripts/package/install-extmod-build'), str(header_tree)],
                       vm=kernel, output=logs / 'headers-package')
    headers = workspace / 'kernel-headers.tar'
    subprocess.run(['tar', '-cf', str(headers), '-C', str(header_tree), '.'], check=True)
    with headers.open('rb') as content:
        vm.ssh(instance, shlex.join(['sudo', 'mkdir', '-p', '/usr/src/linux-' + release]), output=logs / 'headers-mkdir')
        vm.run_command([instance / 'ssh-vm.sh', '-o', 'BatchMode=yes', 'sudo tar -xf - -C ' + shlex.quote('/usr/src/linux-' + release)],
                       vm=instance, output=logs / 'headers-copy', input_stream=content)
    headers.unlink()
    shutil.rmtree(header_tree)
    vm.ssh(instance, 'sudo ln -sfn ' + shlex.quote('/usr/src/linux-' + release) + ' ' + shlex.quote('/lib/modules/' + release + '/build'), output=logs / 'headers-link')
    # Clone each fixed repo from the finite source share: no caches/private files
    # and no pointer back to the host's .git/modules survive in the guest.
    vm.ssh(instance, SOURCE_MOUNT, output=logs / 'source-mount')
    vm.save(logs / 'header-observation.json', inspect_header_guest(instance, release, commit))
    clone = 'set -eu\n' + shlex.join(['sudo', *source_clone('/mnt/project', '/opt/agentsfs')]) + '\n'
    submodules = subprocess.check_output(['git', '-C', str(share), 'config', '--file', '.gitmodules', '--get-regexp', r'^submodule\..*\.path$'], text=True)
    for line in submodules.splitlines():
        name = line.split(None, 1)[1]
        if name == 'linux-6.12':
            continue  # The exact finite external-module headers are under /usr/src.
        module = subprocess.check_output(['git', '-C', str(share), 'rev-parse', ':' + name], text=True).strip()
        clone += shlex.join(['sudo', *source_clone('/mnt/project/' + name, '/opt/agentsfs/' + name)]) + '\n'
        clone += shlex.join(['sudo', 'git', '-C', '/opt/agentsfs/' + name, 'checkout', '--detach', module]) + '\n'
    clone += 'sudo chown -R root:root /opt/agentsfs\nsudo mkdir -m 755 /mnt/experiment\n'
    vm.ssh(instance, clone, output=logs / 'source-copy')
    guest_commit = vm.ssh(instance, 'sudo -n git -C /opt/agentsfs rev-parse HEAD').stdout.decode().strip()
    if guest_commit != commit:
        raise ValueError('guest source HEAD differs from the actual frozen source share')
    vm.ssh(instance, shlex.join(['sudo', 'bash', '/opt/agentsfs/debian13-qemu/bootstrap-experiment-guest.sh', release]),
           output=logs / 'dependencies')
    preload_images(instance, preload_inputs(args), logs)
    return freeze_snapshot(workspace, instance, logs, guest_commit)


SOURCE_MOUNT = """set -eu
sudo mkdir -p /mnt/project
if ! mountpoint -q /mnt/project; then
  sudo mount -t 9p -o ro,trans=virtio,version=9p2000.L project /mnt/project
fi
"""


def stop_on_failure(instance, logs, tail):
    """Run the build steps; on failure shut the build VM down cleanly.

    A build run as a service would otherwise have QEMU killed under the guest
    when it exits; the stopped VM and its logs stay for diagnosis.
    """
    try:
        return tail()
    except BaseException:
        with contextlib.suppress(Exception):
            vm.stop_vm(instance, logs)
        raise


def trusted_git(repository, *arguments):
    """Trust only this finite shared checkout and its actual .git endpoint."""
    repository = str(repository)
    return ['git', '-c', 'safe.directory=' + repository, '-c', 'safe.directory=' + repository + '/.git', *arguments]


def source_clone(repository, destination):
    # Git2.47 removes client GIT_CONFIG_PARAMETERS before upload-pack. Put the
    # finite trust on the actual server command and bypass local object copying.
    server = shlex.join(trusted_git(repository, 'upload-pack'))
    return trusted_git(repository, 'clone', '--no-local', '--no-hardlinks',
                       '--upload-pack=' + server, str(repository), str(destination))


def inspect_header_guest(instance, release, source_commit, existing_source=None):
    """Inspect this exact running guest: before the source copy, or a derived
    snapshot (existing_source) before its source update."""
    program = r"""
import json,pathlib,subprocess,sys
release,commit=sys.argv[1:3]; existing=json.loads(sys.argv[3])
if subprocess.check_output(['uname','-r'],text=True).strip()!=release: raise ValueError('guest kernel differs from completed build')
mount=json.loads(subprocess.check_output(['findmnt','--json','--mountpoint','/mnt/project','--output','SOURCE,FSTYPE,OPTIONS'],text=True))['filesystems']
if len(mount)!=1 or mount[0]['source']!='project' or mount[0]['fstype']!='9p' or 'ro' not in mount[0]['options'].split(','): raise ValueError('prepared source share is not the exact read-only project mount')
actual=subprocess.check_output(['git','-c','safe.directory=/mnt/project','-c','safe.directory=/mnt/project/.git','-C','/mnt/project','rev-parse','HEAD'],text=True).strip()
if actual!=commit: raise ValueError('mounted source commit differs from frozen host snapshot')
headers=pathlib.Path('/usr/src/linux-'+release)
for relative in ('Makefile','Module.symvers','include/generated/autoconf.h','scripts/mod/modpost'):
    if not (headers/relative).is_file(): raise ValueError('prepared exact kernel headers are incomplete: '+relative)
if (pathlib.Path('/lib/modules')/release/'build').resolve(strict=True)!=headers: raise ValueError('guest module build path differs from exact prepared headers')
target=pathlib.Path('/opt/agentsfs')
if existing:
    if target.resolve(strict=True)!=target or not target.is_dir() or target.stat().st_uid!=0 or (target/'.git').is_symlink() or not (target/'.git').is_dir(): raise ValueError('copied source must be the exact owned guest repository')
    def git(*args): return subprocess.check_output(['git','-C',str(target),*args],text=True).strip()
    guest=git('rev-parse','HEAD')
    if guest!=existing['commit'] or git('status','--porcelain','--untracked-files=no','--ignore-submodules=all'): raise ValueError('snapshot guest source changed or has unknown tracked changes')
    marker=pathlib.Path('/usr/local/lib/agentsfs-experiment/base-preparation.json')
    if marker.is_symlink() or not marker.is_file() or marker.stat().st_uid!=0 or json.loads(marker.read_text())!={'owner':'agentsfs-experiment-guest-v1','state':'fresh_base_dependencies_prepared','qualification':'dependency setup only; no task, scorer or native qualification'}: raise ValueError('snapshot lacks its exact dependency receipt')
    for name,pin in existing['gitlinks'].items():
        if git('rev-parse',':'+name)!=pin: raise ValueError('guest fixed gitlink differs: '+name)
        if name!='linux-6.12':
            repo=target/name
            head=subprocess.check_output(['git','-C',str(repo),'rev-parse','HEAD'],text=True).strip()
            # Dependency setup applies an approved repair stack (pin plus series); the
            # prepared-dependency inspection checks that exact tree.
            if repo.resolve(strict=True)!=repo or head!=pin and not (target/'patches'/repo.name/'series').is_file(): raise ValueError('guest fixed source differs: '+name)
    batch=existing['batch']
    if any(pathlib.Path(path).exists() or pathlib.Path(path).is_symlink() for path in ('/var/tmp/afs-batch-input.json',batch['work_root'],batch['output'])): raise ValueError('snapshot already holds task preparation state')
else:
    guest=None
    if target.is_symlink() or target.exists() and (not target.is_dir() or any(target.iterdir())): raise ValueError('guest source destination contains existing state; do not overwrite')
print(json.dumps(dict(kernel_release=release,source_commit=actual,guest_source_commit=guest,readonly_project=True,headers_ready=True,source_destination_empty=not bool(existing))))
"""
    return json.loads(vm.ssh(instance, vm.python_guest(program, release, source_commit, json.dumps(existing_source))).stdout)


def gitlinks(repository, revision='HEAD'):
    rows = subprocess.check_output(['git', '-C', str(repository), 'ls-tree', '-r', revision], text=True).splitlines()
    return {row.split('\t', 1)[1]: row.split()[2] for row in rows if row.startswith('160000 ')}


def freeze_snapshot(workspace, instance, logs, source_commit):
    """Power off at the dependency boundary: kernel, headers, guest source,
    dependencies and preloaded images are ready and no task is prepared.
    Derived builds overlay this system disk, which stays read-only."""
    vm.stop_vm(instance, logs)
    (instance / 'debian13.qcow2').chmod(0o400)
    state = dict(vm.read_json(workspace / 'bootstrap.json'), state='snapshot', prepared_source_commit=source_commit)
    vm.save(workspace / 'bootstrap.json', state)
    return state


def derive_workspace(snapshot, workspace):
    """The build VM of one base over a dependency snapshot.

    Its system disk is a qcow2 overlay on the snapshot's (publication flattens
    it into the base); the kernel build and instance files are copied. The guest
    reads only HEAD from the source share, so the share is the snapshot's commit
    without a checkout.
    """
    state = vm.read_json(snapshot / 'bootstrap.json')
    source_vm = snapshot / 'vm'
    if state.get('owner') != vm.OWNER or state.get('state') != 'snapshot' or not vm.vm_stopped(source_vm):
        raise ValueError('a build derives only from a powered-off dependency snapshot')
    instance, logs, share = workspace / 'vm', workspace / 'logs', workspace / 'source-share'
    for path in (instance, instance / 'kernel'):
        path.mkdir(mode=0o700)
    subprocess.run(['git', 'clone', '-q', '--no-checkout', '--no-hardlinks', str(snapshot / 'source-share'), str(share)], check=True)
    subprocess.run(['git', '-C', str(share), 'sparse-checkout', 'set', '--no-cone', '/.gitmodules'], check=True)
    subprocess.run(['git', '-C', str(share), 'checkout', '-q', '--detach', state['source_commit']], check=True)
    install_scripts(instance, workspace, share)
    for name in ('resource-profile.env', 'seed.img', 'port.conf'):
        shutil.copyfile(source_vm / name, instance / name)
    shutil.copytree(source_vm / 'ssh', instance / 'ssh')
    build = (source_vm / 'kernel/latest-build').resolve(strict=True)
    shutil.copytree(build, instance / 'kernel' / build.name)
    (instance / 'kernel/latest-build').symlink_to(build.name)
    vm.run_command(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', source_vm / 'debian13.qcow2',
                    instance / 'debian13.qcow2'], output=logs / 'derive')
    vm.run_command(['qemu-img', 'create', '-q', '-f', 'qcow2', instance / 'fs.qcow2', '1G'], output=logs / 'derive')
    vm.save(workspace / 'bootstrap.json', dict(state, state='building', snapshot=str(snapshot)))


def derive_base(args, batch, commit):
    """Boot the derived build VM, move its guest source to the build's commit,
    check that this source accepts the snapshot's dependencies, then prepare
    the batch and publish the base."""
    workspace = Path(args.workspace)
    instance, logs, share = workspace / 'vm', workspace / 'logs', workspace / 'source-share'
    state = vm.read_json(workspace / 'bootstrap.json')
    release = (instance / 'kernel/latest-build/kernelrelease').read_text().strip()
    vm.run_command([instance / 'start.sh'], vm=instance, output=logs / 'boot')
    vm.wait_ssh(instance)
    # No periodic apt job may change the base or hold off its sealing poweroff.
    vm.quiesce_build_periodic_jobs(instance, logs)
    vm.ssh(instance, SOURCE_MOUNT, output=logs / 'source-mount')
    previous = state['prepared_source_commit']
    binding = dict(commit=previous, gitlinks=gitlinks(share), batch=batch)
    vm.save(logs / 'header-observation.json', inspect_header_guest(instance, release, state['source_commit'], binding))
    update = r"""
import os,pathlib,subprocess,sys
path,old,new=sys.argv[1:]
def git(*args): return subprocess.check_output(['git','-C','/opt/agentsfs',*args],text=True).strip()
if git('rev-parse','HEAD')!=old or git('status','--porcelain','--untracked-files=no','--ignore-submodules=all'): raise ValueError('guest source changed before exact update')
fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,'wb') as out:
    for block in iter(lambda:sys.stdin.buffer.read(1048576),b''): out.write(block)
    out.flush();os.fsync(out.fileno())
git('bundle','verify',path)
git('fetch','--no-tags',path,'HEAD')
git('checkout','--detach',new)
if git('rev-parse','HEAD')!=new: raise ValueError('updated guest source differs from the build commit')
pathlib.Path(path).unlink()
"""
    # The bundle holds the whole history (a few MB), so the snapshot's commit
    # need not be an ancestor of the build's commit (folded history).
    with (logs / 'source.bundle').open('rb') as content:
        vm.ssh(instance, vm.python_guest(update, '/var/tmp/afs-source-update.bundle', previous, commit),
               input_stream=content, output=logs / 'source-update')
    actual = vm.ssh(instance, 'sudo -n git -C /opt/agentsfs rev-parse HEAD').stdout.decode().strip()
    if actual != commit:
        raise ValueError('actual updated guest commit differs')
    vm.save(logs / 'source-update.json', dict(previous_guest_source_commit=previous, guest_source_commit=actual,
                                              source_share_commit=state['source_commit']))
    vm.save(workspace / 'bootstrap.json', dict(state, prepared_source_commit=actual))
    # The build's source must accept the snapshot's dependencies and system as they are.
    inspect_prepared_dependencies(instance, logs)
    vm.ssh(instance, shlex.join(['sudo', '-n', 'bash', '/opt/agentsfs/debian13-qemu/bootstrap-experiment-guest.sh', release,
                                 '--inspect-system-prerequisites']), output=logs / 'system-prerequisites')
    return finish_preparation(args, logs, actual, batch, previous)


def finish_preparation(args, logs, source_commit, batch, previous_source):
    """Load any further images, prepare the batch, then seal and publish the base."""
    workspace, base = Path(args.workspace), Path(args.base)
    instance, source = workspace / 'vm', workspace / 'source-share'
    pin = subprocess.check_output(['git', '-C', str(source), 'rev-parse', ':linux-6.12'], text=True).strip()
    original_share = subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip()
    release = (instance / 'kernel/latest-build/kernelrelease').read_text().strip()
    preload_images(instance, preload_inputs(args), logs)
    prepare_batch(instance, batch, logs, args.export_limit_bytes)
    guest_commit = vm.ssh(instance, 'sudo -n git -C /opt/agentsfs rev-parse HEAD').stdout.decode().strip()
    share_commit = subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip()
    if guest_commit != source_commit or share_commit != original_share:
        raise ValueError('selected guest source or retained source-share HEAD changed during task preparation')
    vm.save(logs / 'source-identity.json', dict(source_commit=guest_commit, source_share_commit=share_commit, previous_guest_source_commit=previous_source))
    # The host code that ran is the clean commit fixed at the start, not the checkout at seal time.
    manifest = dict(owner='agentsfs-fresh-base-v1', source_commit=guest_commit, source_share_commit=share_commit, previous_guest_source_commit=previous_source,
                    bootstrap_source_commit=source_commit, bootstrap_script_sha256=SCRIPT_SHA256,
                    guest_source='/opt/agentsfs', kernel_pin=pin, kernel_release=release,
                    normal_shutdown_confirmed=True, native_qualified=False, batch_preparation=True,
                    dependency_snapshot=vm.read_json(workspace / 'bootstrap.json')['snapshot'])
    ready = publish_prepared_base(args, logs, instance, instance / 'debian13.qcow2',
                                  instance / 'kernel/latest-build', manifest)
    # debian13.qcow2 itself became the base's system.qcow2.
    vm.regular(instance / 'fs.qcow2')
    (instance / 'fs.qcow2').unlink()
    vm.save(logs / 'base-result.json', ready)
    vm.save(workspace / 'bootstrap.json', dict(manifest, owner=vm.OWNER, state='ready', base=str(base), bootstrap_disks_removed=True))
    return ready


def publish_prepared_base(args, logs, instance, system, kernel, manifest):
    """Normal seal/stop and the common finite image/file preparation."""
    base = Path(args.base)
    release = manifest['kernel_release']
    vm.ssh(instance, 'sudo rmdir /mnt/experiment && sudo umount /mnt/project && sync', output=logs / 'seal')
    vm.stop_vm(instance, logs)
    base.mkdir(mode=0o700)
    vm.save(base / 'base.json', dict(owner=vm.OWNER, state='freezing', source_vm=str(instance)))
    vm.regular(kernel / ('initrd.img-' + release))
    vm.prepare_base_files(base, system, kernel, release, instance / 'seed.img', instance / 'ssh/debian13-host-ed25519',
                          output=logs / 'flatten', move=True)
    vm.save(base / 'dependency-manifest.json', manifest)
    (base / 'dependency-manifest.json').chmod(0o400)
    selected = argparse.Namespace(**vars(args))
    selected.base, selected.source_vm = str(base), str(instance)
    selected.agentfs_dir, selected.project_root = None, None
    selected.fresh_preparation = manifest
    ready = vm.publish_base(selected)
    vm.verify_base(base)
    return ready
