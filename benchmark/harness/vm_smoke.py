"""Two disposable rows proving disk isolation/export/cleanup, without a model or scorer.

This mechanism-only entry deliberately has its own receipt. It never calls the
production score/export/finish gates or creates an official result manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import shlex
import stat
import sys
import tarfile
import tempfile

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

ROOT = Path(__file__).resolve().parents[2]
WORK = Path('/mnt/experiment')
OWNER = 'agentsfs-vm-mechanism-smoke-v1'
GUEST_DIRECTORY = PurePosixPath('/mnt/experiment/.agentsfs-vm-smoke')
EXPORT_NAMES = tuple(str(GUEST_DIRECTORY/name).lstrip('/') for name in ('marker', 'receipt.json'))
EXPORT_LIMIT = 1024**2


def load_driver():
    definition = importlib.util.spec_from_file_location('mechanism_experiment_vm', ROOT/'debian13-qemu/experiment-vm.py')
    driver = importlib.util.module_from_spec(definition)
    definition.loader.exec_module(driver)
    return driver


def guest_files():
    directory = WORK/'.agentsfs-vm-smoke'
    return directory/'marker', directory/'receipt.json'


def guest_check(row_id):
    """Inspect the installed runtime, then exclusively write a new work-disk marker."""
    from runtime_setup import inspect_runtime
    load_driver().validate_run_id(row_id)
    marker, receipt_path = guest_files()
    if marker.parent.exists() or marker.parent.is_symlink():
        raise ValueError('smoke marker directory already exists; disk isolation is unconfirmed')
    runtime = inspect_runtime(ROOT)
    if runtime.get('ready') is not True:
        raise ValueError('fixed installed runtime is not ready')
    marker.parent.mkdir(mode=0o700)
    payload = (row_id+'\n').encode()
    with marker.open('xb') as out:
        os.fchmod(out.fileno(), 0o600)
        out.write(payload)
        out.flush()
        os.fsync(out.fileno())
    receipt = dict(owner=OWNER, qualification='mechanism_only', row_id=row_id,
        marker_path=str(GUEST_DIRECTORY/'marker'), marker_absent_before=True,
        marker_sha256=hashlib.sha256(payload).hexdigest(), model_execution=False, official_scorer_execution=False,
        runtime=dict(ready=True, artifact_id=runtime.get('artifact_id'), manifest_sha256=runtime.get('manifest_sha256')))
    with receipt_path.open('x') as out:
        os.fchmod(out.fileno(), 0o600)
        json.dump(receipt, out, indent=2)
        out.write('\n')
        out.flush()
        os.fsync(out.fileno())
    return receipt


def guest_export(stream):
    """Export exactly the two mechanism files, never a recursive guest tree."""
    selected = guest_files()
    for path in selected:
        info = path.lstat()
        if (path.resolve() != path or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_size > EXPORT_LIMIT//2):
            raise ValueError('smoke export requires exact small owned regular files')
    with tarfile.open(fileobj=stream, mode='w|', format=tarfile.GNU_FORMAT) as archive:
        for path, name in zip(selected, EXPORT_NAMES):
            archive.add(path, arcname=name, recursive=False)


def _export(driver, run, state, guest_root):
    vm, results = Path(state['vm']), run/'results'
    control = '/var/tmp/afs-experiment-'+state['run_id']
    response = driver.ssh(vm, shlex.join(['sudo', '-n', '-u', 'root', '--', 'cat', '--', control+'/completed.json']))
    if len(response.stdout) > EXPORT_LIMIT:
        raise ValueError('smoke completion marker exceeds byte limit')
    completed = json.loads(response.stdout)
    if (completed.get('argv') != state['command'] or type(completed.get('returncode')) is not int
            or completed['returncode'] != 0 or completed.get('log_capture_errors')):
        raise ValueError('smoke command completion is unconfirmed')
    driver.save(results/'smoke-command-completed.json', completed)
    attempt = Path(tempfile.mkdtemp(prefix='smoke-export-', dir=results))
    archive = attempt/'artifacts.tar'
    command = shlex.join(['sudo', '-n', '-u', 'root', '--', 'python3', '-I', '-B',
                         str(PurePosixPath(guest_root)/'benchmark/harness/vm_smoke.py'), 'guest-export'])
    driver.receive_archive(vm, command, archive, attempt/'stderr', EXPORT_LIMIT)
    inventory = driver.extract_export(archive, attempt/'files', EXPORT_LIMIT)
    if set(inventory) != set(EXPORT_NAMES):
        raise ValueError('smoke export contains unexpected or missing named files')
    receipt = driver.read_json(attempt/'files'/EXPORT_NAMES[1])
    marker = (state['run_id']+'\n').encode()
    expected_hash = hashlib.sha256(marker).hexdigest()
    if (receipt.get('owner') != OWNER or receipt.get('qualification') != 'mechanism_only'
            or receipt.get('row_id') != state['run_id'] or receipt.get('marker_absent_before') is not True
            or receipt.get('marker_path') != str(GUEST_DIRECTORY/'marker')
            or receipt.get('marker_sha256') != expected_hash
            or receipt.get('model_execution') is not False or receipt.get('official_scorer_execution') is not False
            or receipt.get('runtime', {}).get('ready') is not True
            or inventory[EXPORT_NAMES[0]].get('sha256') != expected_hash
            or inventory[EXPORT_NAMES[0]].get('bytes') != len(marker)):
        raise ValueError('smoke exported marker/receipt binding differs')
    exported = dict(owner=OWNER, qualification='mechanism_only', files=inventory,
                    archive_sha256=driver.digest(archive), export_directory=str(attempt))
    driver.save(results/'smoke-export-manifest.json', exported)
    archive.unlink()
    return receipt, exported


def _run_row(driver, inputs, row_id, guest_root):
    root = Path(inputs['runs_root'])
    run = root/row_id
    created = False
    command = ['python3', '-I', '-B', str(PurePosixPath(guest_root)/'benchmark/harness/vm_smoke.py'),
               'guest-check', '--row-id', row_id]
    initialization = ['sudo', '-n', '-u', 'root', '--', 'python3', '-I', '-B']
    if 'row_bindings' in inputs:
        initialization += [str(PurePosixPath(guest_root)/'benchmark/harness/vm_row_init.py'),
                           '--bindings', inputs['row_bindings'], '--row', str(inputs['row'])]
    else:
        initialization += [str(PurePosixPath(guest_root)/'debian13-qemu/experiment-guest-init.py'), 'prepare']
    try:
        with tempfile.TemporaryDirectory(prefix='afs-smoke-command-') as temporary:
            command_file = Path(temporary).resolve()/'command.json'
            driver.save(command_file, command)
            args = argparse.Namespace(base=inputs['base'], runs_root=str(root), run_id=row_id,
                size=inputs.get('size', '2G'), command_file=str(command_file), export=[],
                qualification=str(GUEST_DIRECTORY/'receipt.json'), guest_closure=str(GUEST_DIRECTORY/'no-official-row-closure.json'),
                export_limit_bytes=EXPORT_LIMIT, env_names=[],
                known_commitment_bytes=inputs['known_commitment_bytes'], reserve_bytes=inputs['reserve_bytes'],
                margin_bytes=inputs['margin_bytes'])
            driver.create_run(args)
            created = True
        with driver.run_lease(run):
            state = driver.read_state(run)
            vm = Path(state['vm'])
            driver.event(run, 'smoke_booting', smoke_qualification='mechanism_only')
            driver.run_command([vm/'start.sh'], vm=vm, output=run/'results/boot')
            driver.wait_ssh(vm)
            initialization += ['--serial', state['raw_disk']['serial'], '--bytes', str(state['raw_disk']['bytes'])]
            driver.save(run/'results/guest-init-command.json', initialization)
            driver.event(run, 'smoke_initializing')
            driver.ssh(vm, shlex.join(initialization), output=run/'results/guest-init')
            driver.event(run, 'smoke_command_started')
            control = '/var/tmp/afs-experiment-'+row_id
            # Exactly one submission. A lost transport may be reconciled by the
            # durable completed marker; the command itself is never submitted again.
            driver.ssh(vm, driver.python_guest(driver.GUEST_EXEC, control, json.dumps(command), '[]'),
                       output=run/'results/ssh-command', check=False)
            receipt, exported = _export(driver, run, state, guest_root)
            driver.event(run, 'smoke_exported', smoke_export=exported)
            driver.stop_vm(vm, run/'results')
            state = driver.event(run, 'smoke_stopped', vm_closed=True)
            driver.cleanup_disks(vm, state)
            state = driver.event(run, 'smoke_cleaned', workdisk_deleted=True)
            result = dict(receipt, run_dir=str(run), export_directory=exported['export_directory'],
                          state=state['state'], vm_closed=True, workdisk_deleted=True, workdisk_retained=False)
            driver.save(run/'results/smoke-receipt.json', result)
            return result
    except Exception as error:
        if created and (run/'results/state.json').is_file():
            driver.event(run, 'smoke_retained', error=str(error), smoke_qualification='mechanism_only')
        return dict(owner=OWNER, qualification='mechanism_only', row_id=row_id, run_dir=str(run),
                    state='smoke_retained', workdisk_deleted=False, workdisk_retained=True, error=str(error))


def run_smoke(inputs, *, driver=None):
    """Run both rows sequentially, pausing on the first unresolved mechanism failure."""
    driver = driver or load_driver()
    required = {'base', 'runs_root', 'run_id_prefix', 'known_commitment_bytes', 'reserve_bytes', 'margin_bytes'}
    optional = {'size', 'guest_root', 'row_bindings', 'row'}
    if not isinstance(inputs, dict) or not required <= set(inputs) or set(inputs)-required-optional:
        raise ValueError('smoke requires explicit base/runs/capacity inputs and only documented options')
    if ('row_bindings' in inputs) != ('row' in inputs):
        raise ValueError('row_bindings and original zero-based row must be supplied together')
    if 'row_bindings' in inputs:
        driver.guest_path(inputs['row_bindings'])
        if type(inputs['row']) is not int or inputs['row'] < 0:
            raise ValueError('row requires an original nonnegative integer index')
    guest_root = driver.guest_path(inputs.get('guest_root', '/opt/agentsfs'))
    root = driver.directory(inputs['runs_root'], private=True)
    prefix = driver.validate_run_id(inputs['run_id_prefix'])
    row_ids = [driver.validate_run_id(prefix+'-'+str(index)) for index in range(2)]
    summary = root/(prefix+'.smoke.json')
    for row_id in row_ids:
        driver.check_qga_socket_path(root/row_id/'vm')
        if (root/row_id).exists() or (root/row_id).is_symlink():
            raise FileExistsError('smoke run ID exists; retain evidence without resubmitting')
    if summary.exists() or summary.is_symlink():
        raise FileExistsError('smoke receipt exists; select a new run-id prefix')
    result = dict(owner=OWNER, qualification='mechanism_only', state='running', rows=[],
                  model_execution=False, official_scorer_execution=False)
    # Reserve this smoke identity atomically before any VM is created.
    with summary.open('x') as out:
        os.fchmod(out.fileno(), 0o600)
        json.dump(result, out, indent=2)
        out.write('\n')
        out.flush()
        os.fsync(out.fileno())
    for row_id in row_ids:
        row = _run_row(driver, dict(inputs, runs_root=str(root)), row_id, guest_root)
        result['rows'].append(row)
        if row['state'] != 'smoke_cleaned':
            result['state'] = 'paused'
            break
        driver.save(summary, result)
    else:
        result['state'] = 'completed'
    driver.save(summary, result)
    return result


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == 'guest-check':
        parser = argparse.ArgumentParser(description='Inspect runtime and create a mechanism-only work-disk marker')
        parser.add_argument('--row-id', required=True)
        args = parser.parse_args(argv[1:])
        print(json.dumps(guest_check(args.row_id), indent=2))
        return 0
    if argv and argv[0] == 'guest-export':
        argparse.ArgumentParser().parse_args(argv[1:])
        guest_export(sys.stdout.buffer)
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', required=True, type=Path)
    args = parser.parse_args(argv)
    result = run_smoke(json.loads(args.inputs.read_text()))
    print(json.dumps(result, indent=2))
    return 0 if result['state'] == 'completed' else 2


if __name__ == '__main__':
    raise SystemExit(main())
