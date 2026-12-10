"""Host Batch wrapper: one existing single-row CLI invocation per disposable VM.

The lifecycle owner exports original evidence and decides disk disposition. This
consumer never scores, changes budgets, submits an uncertain row again, or turns
host boot/setup/cache behavior into guest agent timing. Actual roots/base bindings
and captured effective limits must be supplied by preparation, not guessed here.
"""
from __future__ import annotations

from copy import deepcopy
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import time

# Direct -I entry points load only this checkout's sibling modules.
if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from batch import COMPLETED, OWNER, SAFE, digest, durable_owner, run_batch, write_closure
from auditing.environment import EnvironmentPlan
from evaluation import spec_hash, verify_spec_binding
from detached_jobs import atomic_json


def _run_trial(config, private_env=None):
    path = Path(__file__).resolve().parents[2]/'debian13-qemu/experiment-vm.py'
    loader = importlib.util.spec_from_file_location('agentsfs_experiment_vm', path)
    module = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(module)
    return module.run_trial(config, private_env=private_env)


def _publish_trial_files(receipt, guest_output, host_output):
    """Publish only hash-bound producer names; never discover or rescan a tree."""
    if receipt.get('export_confirmed') is not True:
        raise ValueError('original export is not confirmed')
    export = json.loads(Path(receipt['export_manifest_path']).read_text())
    files_root = Path(export['export_directory'])/'files'
    inventory = export['files']
    for name in inventory:
        relative = PurePosixPath(name)
        if relative.is_absolute() or '..' in relative.parts or str(relative) != name:
            raise ValueError('unsafe verified export name')

    def source(name):
        record = inventory[name]
        path = files_root/name
        if (record.get('type') != 'file' or path.resolve(strict=True) != path
                or not path.is_file() or path.stat().st_size != record.get('bytes')):
            raise ValueError('verified export file identity/size differs')
        return path, record

    prefix = str(PurePosixPath(guest_output)).lstrip('/')+'/'
    index_path, index_record = source(prefix+'evidence-export.json')
    index_raw = index_path.read_bytes()
    if hashlib.sha256(index_raw).hexdigest() != index_record.get('sha256'):
        raise ValueError('verified producer inventory hash differs')
    rows = json.loads(index_raw)['raw_logs']
    selected, names = [], set()
    for row in rows:
        name = row['relative_path']
        relative = PurePosixPath(name)
        if (relative.is_absolute() or '..' in relative.parts or str(relative) != name
                or name in ('', '.', 'manifest.json', 'guest-row-closure.json', 'vm-lifecycle.json', 'evidence-export.json')
                or name in names):
            raise ValueError('unsafe/duplicate producer artifact name')
        names.add(name)
        path, record = source(prefix+name)
        if record.get('bytes') != row.get('bytes') or record.get('sha256') != row.get('sha256'):
            raise ValueError('verified export differs from original producer inventory')
        selected.append((name, path, record))
    for name, path, record in selected:
        target = host_output/name
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.parent.resolve() != target.parent:
            raise ValueError('report artifact parent is indirect')
        pending = target.with_name(target.name+'.publish-pending')
        checksum, size = hashlib.sha256(), 0
        with path.open('rb') as original, pending.open('xb') as copied:
            for block in iter(lambda: original.read(1024*1024), b''):
                checksum.update(block)
                size += len(block)
                copied.write(block)
        if checksum.hexdigest() != record['sha256'] or size != record['bytes']:
            raise ValueError('verified artifact bytes changed during publication')
        pending.replace(target)
    (host_output/'evidence-export.json').write_bytes(index_raw)


def _declared_private_names(spec):
    model = spec.get('model', {})
    auditor = spec.get('goal_capture', {}).get('auditor', {})
    return {name for name in (model.get('apiKeyEnv', model.get('key_env')),
            auditor.get('key_env'), auditor.get('base_url_env')) if isinstance(name, str) and name}


def _sensitive_values(environment, spec):
    """Project host model aliases only for the existing public-endpoint rule."""
    from auditing.core import goal_policy, sensitive_values
    model = dict(spec.get('model', {}))
    for public, canonical in (('apiKeyEnv', 'key_env'), ('baseUrl', 'base_url')):
        if public in model:
            if canonical in model and model[canonical] != model[public]:
                raise ValueError('model field aliases disagree')
            model[canonical] = model[public]
    selected = dict(spec, model=model)
    policy = goal_policy(selected)
    protected = sensitive_values(environment, selected)
    endpoint_name = policy['auditor']['base_url_env'] if policy else None
    # Keep every selected private value protected except the exact endpoint
    # explicitly exempted by core. A key/alias equal to that URL stays secret.
    return tuple(value for name, value in environment.items() if value and
                 (name != endpoint_name or value in protected))


def _capture_export(receipt, spec, guest_output, host_output):
    """Keep the guest bytes and publish a distinct host lifecycle closure."""
    host_output = Path(host_output).resolve()
    host_output.mkdir(parents=True)
    atomic_json(host_output/'vm-lifecycle.json', receipt)
    result, guest, errors = None, {}, []
    for key, name in (('manifest_path', 'manifest.json'), ('guest_closure_path', 'guest-row-closure.json')):
        value = receipt.get(key)
        path = Path(value) if isinstance(value, str) and value else None
        if path is None or path.is_symlink() or not path.is_file():
            errors.append('exported_' + key + '_unavailable')
            continue
        raw = path.read_bytes()
        (host_output/name).write_bytes(raw)
        try:
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError('exported evidence is not an object')
        except (ValueError, UnicodeError):
            errors.append('exported_' + key + '_invalid')
            continue
        if key == 'manifest_path':
            result = parsed
            manifest_digest = hashlib.sha256(raw).hexdigest()
        else:
            guest = parsed
    if (guest.get('owner') != OWNER or guest.get('binding') !=
            dict(output=str(guest_output), spec_sha256=spec_hash(spec))):
        errors.append('guest_closure_binding_invalid')
    if result is None or guest.get('manifest_sha256') != manifest_digest:
        errors.append('guest_manifest_hash_invalid')
    try:
        _publish_trial_files(receipt, guest_output, host_output)
    except (OSError, ValueError, KeyError, TypeError):
        errors.append('verified_trial_artifact_publication_unconfirmed')
    guest_cleanup = guest.get('cleanup')
    if not isinstance(guest_cleanup, dict) or guest_cleanup.get('state') not in SAFE:
        errors.append('guest_cleanup_unconfirmed')
    # The lifecycle keeps the work disk of a row whose restored tree differs,
    # after a normal shutdown: a resolved disposition, and the ledger continues.
    diagnosis = receipt.get('state') == 'retained_for_diagnosis'
    for key in ('export_confirmed', 'vm_closed') + (() if diagnosis else ('workdisk_deleted',)):
        if receipt.get(key) is not True:
            errors.append(key + '_unconfirmed')
    if receipt.get('workdisk_retained') is not diagnosis or receipt.get('unresolved_failure') is not False:
        errors.append('vm_disposition_unresolved')
    cleanup = dict(state='unknown' if errors else 'confirmed',
                   scope='host per-row VM, original-result export and work-disk disposition',
                   guest_cleanup=guest_cleanup, lifecycle_receipt=str(host_output/'vm-lifecycle.json'),
                   errors=errors, reason=receipt.get('reason'))
    # Only the bound original closure supplies guest timing. Host boot/export/
    # deletion and cleanup qualification remain independent of this interval.
    timing_bound = not any(error in errors for error in
        ('guest_closure_binding_invalid', 'guest_manifest_hash_invalid'))
    write_closure(spec, host_output, cleanup, result,
                  timing=guest.get('cli_row_timing') if timing_bound else None)
    if result is None:
        raise RuntimeError('VM returned no exported original manifest; retained state requires reconciliation')
    return result


HOST_MARGIN = 8 << 30


def available_memory():
    return int(re.search(r'^MemAvailable:\s+(\d+) kB', Path('/proc/meminfo').read_text(), re.M)[1]) << 10


def memory_admission(configs, available=available_memory, pause=30):
    """Start a row only when the host has memory for its VM and a margin beside
    what this batch's running row VMs have yet to touch: QEMU allocates guest
    RAM lazily, so free memory alone overstates the room."""
    sizes = {}

    def size(config):
        if config['base'] not in sizes:
            sizes[config['base']] = json.loads((Path(config['base'])/'base.json').read_text())['memory_mb'] << 20
        return sizes[config['base']]

    def untouched(config):
        try:
            pid = (Path(config['runs_root'])/config['run_id']/'vm/debian13.pid').read_text().strip()
            resident = int(re.search(r'^VmRSS:\s+(\d+) kB', Path('/proc', pid, 'status').read_text(), re.M)[1]) << 10
        except (OSError, TypeError, ValueError):
            return size(config)  # not booted yet, or already stopped and still finishing
        return max(size(config) - resident, 0)

    def admit(index, running):
        while available() < size(configs[index]) + HOST_MARGIN + sum(untouched(configs[other]) for other in running()):
            time.sleep(pause)
    return admit


def run_vm_batch(plan, state_path, trials, execution, trial_configs, *, guest_run_sh,
                 run_trial=None, owner=None, private_env=None, rows=None, jobs=1):
    """Reuse the existing durable batch with a disposable-VM callback.

    trials contains (frozen spec, host result directory, captured limits). The
    unchanged plan supplies guest spec/output paths. trial_configs supplies the
    lifecycle owner's base/runs_root/run_id/size/init/capacity inputs per row.
    Its run_trial API alone owns launching, exporting and deleting VM disks.
    private_env is transient and separate; only supplied declared names enter
    configurations/receipts. Source validation still runs inside the guest CLI.
    """
    frozen = json.loads(Path(plan).read_text())
    if set(frozen) != {'trials'} or not frozen['trials'] or len(frozen['trials']) != len(trials):
        raise ValueError('VM batch requires the complete frozen plan and all captured rows')
    if len(trial_configs) != len(trials) or not Path(guest_run_sh).is_absolute():
        raise ValueError('VM batch requires one configuration per row and an absolute guest runner')
    private = {} if private_env is None else dict(private_env)
    allowed = set().union(*(_declared_private_names(spec) for spec, _, _ in trials))
    if any(not isinstance(name, str) or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name) is None
           or name not in allowed or not isinstance(value, str) or not value or '\0' in value
           for name, value in private.items()):
        raise ValueError('private environment requires declared names and nonempty string values')
    plan_digest, configs, selected, environments = digest(frozen), [], set(), []
    required = {'base', 'runs_root', 'run_id', 'size', 'guest_init_command',
                'known_commitment_bytes', 'reserve_bytes', 'margin_bytes'}
    for index, ((spec, _, _), row, config) in enumerate(zip(trials, frozen['trials'], trial_configs)):
        verify_spec_binding(spec)
        metadata = spec.get('evaluation', {})
        if (row.get('spec_sha256') != spec_hash(spec) or metadata.get('plan_sha256') != plan_digest
                or metadata.get('trial_index') != index):
            raise ValueError('VM row differs from frozen plan content or order')
        if 'private_env' in config:
            raise ValueError('private environment must be passed separately from VM configuration')
        if not required <= set(config):
            raise ValueError('VM row lacks explicit lifecycle base/init/capacity inputs')
        identity = (str(Path(config['runs_root']).resolve()), config['run_id'])
        if not isinstance(identity[1], str) or not identity[1] or identity in selected:
            raise ValueError('VM rows require unique explicit lifecycle identities')
        selected.add(identity)
        command = [str(guest_run_sh), 'run', '--spec', row['spec'], '--output', row['output'],
                   '--runtime-profile', spec.get('runtime_profile', 'linux-criu'), '--start-owned-daemon']
        environments.append({name: value for name, value in private.items() if name in _declared_private_names(spec)})
        configs.append(dict(deepcopy(config), command=command, env_names=sorted(environments[-1]),
                            expected_spec_sha256=spec_hash(spec),
                            qualification=str(Path(row['output'])/'manifest.json'),
                            guest_closure=str(Path(row['output']).with_name(Path(row['output']).name+'.row-closure.json'))))
    # Bind the full VM plan without putting configuration/credential values in
    # the batch execution receipt or misreporting the host kernel as the guest.
    bound_execution = dict(execution, vm_configuration_sha256=digest(configs))
    runner = run_trial or _run_trial

    def run(spec, output, limits):
        index = spec['evaluation']['trial_index']
        environment = EnvironmentPlan({}, {}, {}, _sensitive_values(environments[index], spec))
        if environments[index]:
            try:
                receipt = runner(deepcopy(configs[index]), private_env=dict(environments[index]))
            except Exception as error:
                raise RuntimeError(environment.redact(str(error))) from None
        else:
            receipt = runner(deepcopy(configs[index]))
        if not isinstance(receipt, dict):
            raise RuntimeError('VM lifecycle returned no disposition receipt')
        return _capture_export(environment.redact(receipt), spec, frozen['trials'][index]['output'], output)

    return run_batch(plan, state_path, trials, bound_execution, run, owner=owner, rows=rows, jobs=jobs,
                     admit=memory_admission(trial_configs) if jobs > 1 else None)


def main(argv=None):
    """Consume preparation artifacts without resolving guest tasks on the host."""
    from cli import json_file
    from detached_jobs import assert_public

    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == 'smoke':
        from vm_smoke import main as smoke_main
        return smoke_main(argv[1:])
    if argv and argv[0] == 'prepare':
        from vm_batch_prepare import main as prepare_main
        return prepare_main(argv[1:])
    if argv and argv[0] == 'run':
        argv = argv[1:]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', required=True, type=Path,
                        help='public launch JSON referencing frozen preparation artifacts')
    parser.add_argument('--rows', type=lambda value: {int(index) for index in value.split(',')},
                        help='comma-separated plan row indexes to run now; the others stay planned')
    parser.add_argument('--jobs', type=int, default=1,
                        help='rows run at once, each in its own VM (test campaigns; timing cohorts use 1)')
    args = parser.parse_args(argv)
    private = {}
    try:
        inputs = json_file(args.inputs)
        required = {'plan', 'captured_trials', 'execution', 'trial_configs',
                    'batch_state', 'guest_run_sh', 'env_names'}
        if not isinstance(inputs, dict) or set(inputs) != required:
            raise ValueError('launch JSON requires only the documented public input fields')
        captured = json_file(inputs['captured_trials'])
        execution = json_file(inputs['execution'])
        configs = json_file(inputs['trial_configs'])
        frozen = json_file(inputs['plan'])
        if (not isinstance(captured, list) or not captured
                or any(not isinstance(row, dict) or set(row) != {'spec', 'output', 'limits'} for row in captured)):
            raise ValueError('captured trials require spec, host output and captured limits per row')
        names = inputs['env_names']
        allowed = set().union(*(_declared_private_names(row['spec']) for row in captured))
        if (not isinstance(names, list) or any(not isinstance(name, str)
                or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name) is None
                or name not in allowed for name in names) or len(set(names)) != len(names)):
            raise ValueError('env_names must contain unique declared environment variable names')
        # Select only explicit declarations. Values never enter launch/config/
        # owner bindings, and the existing consumer filters them per frozen row.
        private = {name: os.environ[name] for name in names if name in os.environ}
        public = [inputs, captured, execution, configs, frozen]
        secrets = set()
        for row in captured:
            selected = {name:value for name,value in private.items() if name in _declared_private_names(row['spec'])}
            secrets.update(_sensitive_values(selected, row['spec']))
        secrets = tuple(secrets)
        assert_public(public, secrets)
        EnvironmentPlan({}, {}, {}, secrets).assert_public(public)
        missing = [name for name in names if not private.get(name)]
        if missing:
            raise ValueError('missing environment variables: '+', '.join(missing))
        trials = [(row['spec'], Path(row['output']), row['limits']) for row in captured]
        value = run_vm_batch(inputs['plan'], inputs['batch_state'], trials, execution, configs,
            guest_run_sh=inputs['guest_run_sh'], private_env=private,
            owner=durable_owner(Path(__file__).resolve().parents[2]), rows=args.rows, jobs=args.jobs)
        print(json.dumps(value, indent=2))
        if value['state'] == 'paused':
            return 2
        # The exit code is this call's: with --rows, only the selected rows count,
        # so a single-row queue is not failed by an earlier row of the same ledger.
        ran = [row for index, row in enumerate(value['rows'])
               if row['execution_state'] != 'planned' and (args.rows is None or index in args.rows)]
        return 0 if all(row['acceptance'] in COMPLETED for row in ran) else 1
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError) as error:
        environment = EnvironmentPlan({}, {}, {}, tuple(private.values()))
        print(json.dumps(dict(status='unavailable', error=environment.redact(str(error)))), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
