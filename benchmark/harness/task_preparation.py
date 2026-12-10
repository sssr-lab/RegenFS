"""Prepare original public task inputs for Pi without an agent or scorer call.

The original materializer, image stager and scoring discovery remain authoritative.
This module deliberately does not invoke the old live runner or its runtime setup.
"""
from __future__ import annotations

from argparse import Namespace
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import subprocess
import uuid

from events import atomic_json
from public_task_hooks import public_contract

# A bound against a hung step, not a measurement: on a slow disk (a build VM on
# NFS) the first docker create of an image unpacks gigabytes first.
PREPARATION_TIMEOUT = 1800

# No configuration writes core dumps. No code set
# the limit: Docker task containers inherited containerd's (unlimited, so
# crashing agent-built programs left core files in the workspace, about 42.6 GB
# in one lua row: five cores, sizes inferred from 4 KiB write counts) and CRAB's
# runc sandbox the harness session's (0). Every task container, CRAB's runc spec
# and the engine reference they are checked against carry 0:0.
NO_CORE_DUMPS = ('--ulimit', 'core=0:0')
CORE_RLIMIT = dict(type='RLIMIT_CORE', hard=0, soft=0)


def component(name, path):
    definition = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(definition)
    definition.loader.exec_module(module)
    return module


def memory_bytes(value):
    match = re.fullmatch(r"([0-9]+)([kmgt]?)(?:i?b)?", str(value).lower())
    if not match:
        raise ValueError("original task memory/storage requirement is invalid")
    return int(match[1]) * (1024 ** ("kmgt".index(match[2]) + 1) if match[2] else 1)


def resource_gate(resources, output):
    """Admission planning preserves absent original caps and never claims quota."""
    cpus, gpus = resources.get('cpus'), resources.get('gpus')
    if gpus not in (None, 0):
        raise ValueError('original task GPU requirement has no qualified device mapping')
    limits = {}
    if cpus is not None:
        if type(cpus) not in (int, float) or not 0 < cpus <= (os.cpu_count() or 0):
            raise ValueError('original task CPU resources exceed this target or are invalid')
        limits['cpus'] = cpus
    memory = resources.get('memory')
    if memory is None and resources.get('memory_mb') is not None:
        memory = str(resources['memory_mb']) + 'm'
    if memory is not None:
        size = memory_bytes(memory)
        if not size or size > os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE'):
            raise ValueError('original task memory resources exceed this target or are invalid')
        limits['memory'] = memory
    storage = resources.get('storage')
    if storage is None and resources.get('storage_mb') is not None:
        storage = str(resources['storage_mb']) + 'm'
    if storage is not None and (not memory_bytes(storage) or shutil.disk_usage(output).free < memory_bytes(storage)):
        raise ValueError('original task storage planning reserve unavailable')
    if resources.get('pids_limit') is not None:
        limits['pids_limit'] = resources['pids_limit']
    return limits


def exclude_expected_outputs(workspace):
    """Keep the source-bound public image view byte-for-byte.

    Grader exclusion belongs to materialize's explicit public/private split.
    A filename such as ``expected_output_schema.json`` is not evidence that a
    public input is a private answer; the original runner does not delete it.
    """
    return dict(policy="original public image inputs preserved; private grader uses separate materializer view", removed=[])


def execution_policy(spec, inspected=None):
    """Validate the source projection and map its agent phase for every method.

    This is an execution mapping, not a native/formal acceptance receipt. Never
    accept a serialized phase as authority without re-resolving its pinned source.
    """
    contract = spec.get('execution_contract')
    if spec.get('workspace_metadata') is not None:
        from workspace_metadata import validate_binding
        validate_binding(spec['workspace_metadata'], (contract or {}).get('image', {}).get('id'), spec.get('workdir'))
    if contract is None:
        if spec.get('model', {}).get('fixture') is True:
            return None
        raise ValueError('original source-bound execution_contract is required')
    tasks = Path(__file__).resolve().parents[1] / 'tasks'
    if str(tasks) not in sys.path:
        sys.path.insert(0, str(tasks))
    from scoring_contract import load_runner_contract, resolve_execution_contract, validate_public_execution_source
    manifest = Path(spec.get("task_manifest", ""))
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("actual original task_manifest is required before execution grants")
    metadata = json.loads(manifest.read_text())
    if Path(metadata.get("task_manifest_path", "")).resolve() != manifest.resolve():
        raise ValueError("actual original manifest path differs from requested task_manifest")
    public = validate_public_execution_source(metadata)
    claimed = dict(identity=contract.get("identity"), suite=contract.get("suite"),
        source=contract.get("source", {}), document=contract.get("raw", {}).get("document", {}))
    if public != claimed:
        raise ValueError("source-bound execution source/raw declaration differs from actual original catalog-bound input")
    declared_identity = spec.get("task_identity", {})
    if not isinstance(declared_identity, dict):
        raise ValueError("task_identity must be an original source identity object")
    expected_identity = dict(identity=metadata["identity"], suite=public["suite"],
        task_id=metadata["identity"].split(":", 1)[1], source_version=metadata["source_version"],
        source_artifact_sha256=metadata["source_artifact_sha256"])
    if any(declared_identity[key] != value for key, value in expected_identity.items() if key in declared_identity):
        raise ValueError("task_identity differs from actual original source identity")
    if public["suite"] == "swe-bench-verified" and contract.get("raw", {}).get("profile") != metadata.get("experimental_resource_profile"):
        raise ValueError("SWE execution profile differs from dedicated validated task metadata")
    if spec.get('identity') is not None and spec['identity'] != contract.get('identity'):
        raise ValueError('source-bound execution task identity differs from prepared spec')
    bound = contract.get('image', {})
    image = dict(Id=bound.get('id'), Config=bound.get('config'))
    resolved = resolve_execution_contract(public, image, load_runner_contract(public['suite']),
                                          profile=contract.get('raw', {}).get('profile'))
    if resolved != contract:
        raise ValueError('source-bound execution contract differs from pinned original resolver')
    blockers = [row for row in resolved['unsupported'] if row.get('phase') in (None, 'agent')]
    if blockers:
        raise ValueError('unsupported original agent policy: ' + json.dumps(blockers, sort_keys=True))
    if bound.get('inspection_pending') or not bound.get('id'):
        raise ValueError('actual immutable image CONFIG is required')
    expected_image = spec.get('temporary_state_profile', {}).get('base_image_id', spec.get('image'))
    if bound['id'] != expected_image:
        raise ValueError('original execution contract image differs from prepared base image')
    if inspected is not None:
        if inspected.get('Id') != spec.get('image'):
            raise ValueError('actual immutable image identity differs from prepared task')
        actual = inspected.get('Config', {})
        for key in ('User', 'WorkingDir', 'Entrypoint', 'Cmd', 'Env', 'Volumes', 'Healthcheck', 'ExposedPorts', 'StopSignal', 'Shell'):
            left, right = actual.get(key), bound['config'].get(key)
            if key == 'User':
                left, right = left or '0', right or '0'
            if left != right:
                raise ValueError('actual image CONFIG differs from original bound field ' + key)
    phase = resolved['phases']['agent']['effective']
    if spec.get('system') == 'crab':
        health = bound['config'].get('Healthcheck') or {}
        if health.get('Test') and health['Test'][0] != 'NONE':
            raise ValueError('unsupported image.Config.Healthcheck: original Docker health timer/status has no native CRAB lifecycle mapping')
        if bound['config'].get('Volumes'):
            raise ValueError('unsupported image.Config.Volumes: native CRAB anonymous-volume lifecycle/provenance differs from original Docker runner')
    if phase['workdir'] != spec.get('workdir'):
        raise ValueError('original effective WORKDIR differs from task spec')
    if phase['network']['mode'] not in ('public', 'no-network') or phase['network']['allowed_hosts']:
        raise ValueError('unsupported original agent network: ' + json.dumps(phase['network']))
    if phase['security']['overrides'] or phase['writable_rootfs'] is not True:
        raise ValueError('unsupported original agent security/root policy')
    if any('${' in value for value in phase['env'].values()):
        raise ValueError('original agent env contains unexpanded private/host template; explicit phase environment resolution required')
    raw = phase['resources']
    if raw.get('gpus') not in (None, 0):
        raise ValueError('unsupported original agent resources.gpus: device mapping not qualified')
    limits = {}
    for source, destination in (('cpus', 'cpus'), ('memory_mb', 'memory'), ('pids_limit', 'pids_limit')):
        value = raw.get(source)
        if value is not None:
            limits[destination] = str(value) + 'm' if source == 'memory_mb' else value
    if spec.get('resources') is not None and spec['resources'] != limits:
        raise ValueError('task resource overrides differ from original effective CPU/memory/PID limits')
    return dict(execution_contract_sha256=contract['contract_sha256'], source=resolved['source'],
        runner_sha256=resolved['runner']['contract_sha256'], network=phase['network']['mode'],
        resources=limits, declared_resources=raw, user=str(phase['user']), workdir=phase['workdir'], image_config=bound['config'],
        environment=phase['env'], entrypoint=phase['entrypoint'], command=phase['command'] or phase['image_command'],
        original_writable_rootfs=phase['writable_rootfs'], writable_rootfs=False,
        filesystem_profile=dict(schema_version=1, id='controlled-system-root-v1',
            system_root='read-only', installation_prefix='/usr/local'), storage_quota_enforced=False,
        storage_semantics='planning reserve; original Docker runner does not impose filesystem quota',
        security=phase['security'], services=phase['services'],
        runtime_profile=spec.get('runtime_profile', 'native'), timeout_sec=phase['timeout_sec'],
        recovery_scope='owning method filesystem/session scope; only native CRAB includes process state',
        formal_qualified=False)


def execution_capability_rows(spec, policy, reference=None):
    """Export method-specific admission reasons without manufacturing readiness."""
    rows = []
    configurations = [('nocp', None), ('contextfs', None), ('crab', None), ('branchfs', None),
                      ('deltafs-core', None), ('agentsfs', 'base'), ('agentsfs', 'opt'),
                      ('agentsfs', 'persistent'), ('agentsfs', 'observe')]
    identity = (reference or {}).get('identity')
    for system, arm in configurations:
        def add(capability, status, reason, **fields):
            rows.append(dict(task=spec.get('identity'), system=system, arm=arm, capability=capability,
                status=status, reason=reason, execution_contract_sha256=policy.get('execution_contract_sha256'),
                formal_qualified=False, **fields))
        unsupported = None
        if identity is None:
            unsupported = 'actual engine-default task UID/GID reference not observed'
        elif system != 'crab' and (identity.get('uid'), identity.get('gid')) != (0, 0):
            unsupported = 'native helper handshake creates root-owned mode0700 control paths; task USER cannot be widened'
        health = policy.get('services', {}).get('healthcheck') or {}
        if system == 'crab' and health.get('Test') and health['Test'][0] != 'NONE':
            unsupported = 'image.Config.Healthcheck: original Docker health timer/status has no native CRAB mapping'
        if system == 'crab' and policy.get('image_config', {}).get('Volumes'):
            unsupported = 'image.Config.Volumes: native anonymous-volume lifecycle/provenance is unmapped'
        add('agent_permissions', 'unsupported' if unsupported else 'mapped_live_unqualified',
            unsupported or 'common controlled read-only system root and managed /usr/local; original source UID/security/CPU/memory/PID retained; actual backend live probes required',
            filesystem_profile=policy.get('filesystem_profile'), original_writable_rootfs=policy.get('original_writable_rootfs'))
        add('agent_network', 'mapped_live_unqualified',
            ('owned bridge/NAT required; actual egress probe pending' if policy['network'] == 'public' else
             'fixed native interceptor through owned filtered veth; nft/namespace/live restore proof required' if system == 'crab' else
             'Docker network none plus Unix model gate; actual egress probe pending'), mode=policy['network'])
        add('original_image_entrypoint', 'mapped_live_unqualified',
            'source-declared benchmark service moved to external logical-run owner; original runner CMD preserved; effective ownership/access profile changed' if policy.get('benchmark_control') or spec.get('benchmark_control') else
            'original image ENTRYPOINT plus original runner CMD; native CRAB uses sealed initialization barrier' if system == 'crab' else
            'Docker inherits image ENTRYPOINT and applies original runner CMD; PID1 services excluded from tool cgroups')
        add('agent_started_background_service', 'unsupported',
            'existing task-tool process/cgroup drain rejects residual descendants; selected tasks need source-bound service/bootstrap bridge; ENTRYPOINT alone is not a service-requirement oracle')
        scope = ('no checkpoint or restore' if system == 'nocp' else 'native filesystem and process state' if system == 'crab'
                 else 'native filesystem and paired Pi session; no process or service-state equivalence claim')
        add('recovery_scope', 'not_applicable' if system == 'nocp' else 'native_unqualified',
            'owning original method triggers retained; task-specific service/recovery acceptance required', scope=scope)
    return rows


def validate_native_helper_identity(spec, reference):
    identity = reference['identity']
    if spec.get('system', 'nocp') != 'crab' and (identity.get('uid'), identity.get('gid')) != (0, 0):
        raise ValueError('unsupported agent.user=' + str(identity) + ': ' + spec.get('system', 'nocp') +
            ' native tool cgroup/control handshake creates root-owned mode0700 paths; task USER is preserved, no helper privilege grant or native qualification')


def resolve_execution_watchdog(spec, limits):
    """Freeze the original agent ceiling before plan hashing, without clocks."""
    formal = spec.get('evaluation', {}).get('phase') == 'formal'
    if spec.get('execution_contract') is None:
        if formal:
            raise ValueError('formal budgets require the original execution contract')
        return
    policy = execution_policy(spec)
    timeout = policy['timeout_sec']
    requested = limits['wall_seconds']
    if timeout is None and not formal:
        return
    effective = timeout if requested is None else requested if timeout is None else min(requested, timeout)
    if effective != requested and spec.get('evaluation', {}).get('spec_sha256'):
        raise ValueError('frozen spec exceeds original agent timeout; materialize a new plan')
    metadata = spec['budget_configuration']['wall_seconds']
    if metadata.get('execution_contract_sha256') == policy['execution_contract_sha256'] and metadata.get('value') == effective:
        return
    spec['budget_configuration']['wall_seconds'] = dict(value=effective, source='spec_guard',
        requested_value=requested, requested_source=metadata['source'], original_task_timeout_sec=timeout,
        execution_contract_sha256=policy['execution_contract_sha256'])
    limits['wall_seconds'] = effective
    spec['wall_seconds'] = effective


RUNTIME_BUNDLE_ROOTS = (Path('/run/docker/containerd/daemon/io.containerd.runtime.v2.task/moby'),
                        Path('/run/containerd/io.containerd.runtime.v2.task/moby'))


def inspect_task_image(image):
    observed = json.loads(subprocess.run(['docker', 'image', 'inspect', image], capture_output=True,
                                        text=True, check=True, timeout=PREPARATION_TIMEOUT).stdout)
    if len(observed) != 1 or observed[0].get('Id') != image or not isinstance(observed[0].get('Config'), dict):
        raise ValueError('actual immutable task image CONFIG is absent or differs')
    return observed[0]


def daemon_identity(run=subprocess.run):
    info = json.loads(run(['docker', 'info', '--format', '{{json .}}'], capture_output=True,
                          text=True, check=True, timeout=PREPARATION_TIMEOUT).stdout)
    return {key: info.get(key) for key in ('ID', 'ServerVersion', 'OSType', 'Architecture', 'SecurityOptions',
            'DefaultRuntime', 'Driver', 'CgroupDriver', 'CgroupVersion')}


def owned_runtime_security(inspected, *, bundle_roots=RUNTIME_BUNDLE_ROOTS):
    container, state = inspected.get('Id'), inspected.get('State', {})
    if (not isinstance(container, str) or re.fullmatch('[0-9a-f]{64}', container) is None or
            type(state.get('Pid')) is not int or state['Pid'] <= 0 or state.get('Running') is not True):
        raise ValueError('owned container lacks actual running ID/PID binding')
    available = [root / container / 'config.json' for root in bundle_roots if (root / container / 'config.json').is_file()]
    if len(available) != 1:
        raise RuntimeError('original engine-default OCI security unavailable at bounded owned Docker/containerd bundle paths')
    path = available[0]
    if path.is_symlink():
        raise ValueError('owned Docker runtime bundle is indirect')
    pidfile = path.parent / 'init.pid'
    if pidfile.exists() and (pidfile.is_symlink() or int(pidfile.read_text()) != state['Pid']):
        raise ValueError('owned runtime OCI bundle init PID differs from actual container incarnation')
    payload = json.loads(path.read_text())
    process, linux = payload.get('process', {}), payload.get('linux', {})
    if not isinstance(process.get('user'), dict) or not isinstance(process.get('capabilities'), dict):
        raise ValueError('actual engine OCI user/capabilities are absent')
    return dict(identity=copy.deepcopy(process['user']), security=dict(
        process={key: copy.deepcopy(process[key]) for key in
                 ('capabilities', 'noNewPrivileges', 'apparmorProfile', 'selinuxLabel', 'rlimits') if key in process},
        linux={key: copy.deepcopy(linux[key]) for key in ('seccomp', 'maskedPaths', 'readonlyPaths') if key in linux}),
        resource_controls={key: copy.deepcopy(linux.get('resources', {})[key]) for key in ('cpu', 'memory', 'pids')
                           if key in linux.get('resources', {})},
        default_pids=copy.deepcopy(linux.get('resources', {}).get('pids')),
        reference=dict(container_id=container, pid=state['Pid'], bundle=str(path)))


def cleanup_owned_container(name, labels, *, run=subprocess.run, container_id=None):
    """Remove only a positively owned incarnation, including lost-create replies."""
    result = run(['docker', 'inspect', name], capture_output=True, text=True, check=False, timeout=PREPARATION_TIMEOUT)
    if result.returncode:
        missing = r'(?:Error response from daemon: |Error: )?No such (?:object|container): ' + re.escape(name)
        if re.fullmatch(missing, result.stderr.strip(), re.I):  # Docker 29: "error: no such object: ..."
            return dict(absent=True, removed=False)
        raise RuntimeError('owned cleanup inspection failed: ' + result.stderr)
    inspected = json.loads(result.stdout)
    if len(inspected) != 1:
        raise RuntimeError('owned cleanup has ambiguous container identity')
    actual = inspected[0]
    identity = actual.get('Id')
    observed = actual.get('Config', {}).get('Labels') or {}
    if (not isinstance(identity, str) or re.fullmatch('[0-9a-f]{64}', identity) is None or
            actual.get('Name') != '/' + name or (container_id is not None and identity != container_id) or
            any(observed.get(key) != value for key, value in labels.items())):
        raise RuntimeError('owned cleanup owner label/name/incarnation differs; foreign container retained')
    run(['docker', 'rm', '-f', identity], capture_output=True, text=True, check=True, timeout=PREPARATION_TIMEOUT)
    return dict(absent=False, removed=True, container_id=identity)


def capture_runtime_reference(policy, image, receipt_path, *, run=subprocess.run, bundle_roots=RUNTIME_BUNDLE_ROOTS, capture_root_metadata=False):
    """Observe engine defaults using one owned harmless process.

    This never invokes the image service ENTRYPOINT, publishes ports, or reads
    its environment. Only the exact owned container's bounded OCI paths are read.
    Missing readable daemon state is an explicit prerequisite failure for native
    parity; it never falls back to a guessed capability or seccomp profile.
    The caller owns the timing boundary; launch-time root metadata capture is
    included in the existing task start/E2E window.
    """
    daemon = daemon_identity(run)
    if capture_root_metadata and ((os.geteuid(), os.getegid()) != (0, 0) or daemon.get('OSType') != 'linux'):
        raise ValueError('image root metadata capture requires the local Linux root owner')
    name = 'pi-policy-' + uuid.uuid4().hex[:16]
    command = ['docker', 'create', '--name', name, '--network', 'none', '--user', policy['user'],
               '--entrypoint', '/bin/sh', '--label', 'agentsfs.pi.policy-reference=' + name, *NO_CORE_DUMPS]
    for key, flag in (('cpus', '--cpus'), ('memory', '--memory'), ('pids_limit', '--pids-limit')):
        if policy['resources'].get(key) is not None:
            command += [flag, str(policy['resources'][key])]
    command += [image, '-c', 'exec sleep infinity']
    def execute(argv):
        return run(argv, capture_output=True, text=True, check=True, timeout=PREPARATION_TIMEOUT)
    container, original_error, create_attempted = None, None, False
    try:
        create_attempted = True
        candidate = execute(command).stdout.strip()
        if re.fullmatch('[0-9a-f]{64}', candidate) is None:
            raise ValueError('owned policy-reference container ID is invalid')
        container = candidate
        execute(['docker', 'start', container])
        inspected = json.loads(execute(['docker', 'inspect', container]).stdout)[0]
        state = inspected.get('State', {})
        if inspected.get('Id') != container or type(state.get('Pid')) is not int or state['Pid'] <= 0 or state.get('Running') is not True:
            raise ValueError('owned policy reference lacks actual running PID binding')
        observed = owned_runtime_security(inspected, bundle_roots=bundle_roots)
        if capture_root_metadata:
            if inspected.get('Image') != image:
                raise ValueError('owned root reference immutable image differs')
            info = (Path('/proc') / str(state['Pid']) / 'root').stat()
            if not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid) != (0, 0):
                raise ValueError('image root metadata currently supports only actual owner 0:0')
            observed['image_root_metadata'] = dict(uid=info.st_uid, gid=info.st_gid, mode=stat.S_IMODE(info.st_mode))
        # Container ID binds the daemon runtime namespace; retain its actual PID
        # and recheck the live incarnation after reading the generated spec.
        after = json.loads(execute(['docker', 'inspect', container]).stdout)[0]
        if after.get('Id') != container or after.get('State', {}).get('Pid') != state['Pid'] or not after['State'].get('Running'):
            raise ValueError('owned policy-reference PID changed during OCI observation')
        if capture_root_metadata and after.get('Image') != image:
            raise ValueError('owned root reference image changed during observation')
        record = dict(schema_version=2, image=image, execution_contract_sha256=policy['execution_contract_sha256'],
            daemon=daemon, **observed,
            qualification='actual engine-generated defaults; service and native recovery qualification pending')
    except BaseException as error:
        original_error = error
        raise
    finally:
        if create_attempted:
            try:
                cleanup_owned_container(name, {'agentsfs.pi.policy-reference': name}, run=run, container_id=container)
            except Exception as cleanup:
                evidence = dict(owned_name=name, container_id=container,
                    error=(type(original_error).__name__ + ': ' + str(original_error)) if original_error else None,
                    cleanup_error=type(cleanup).__name__ + ': ' + str(cleanup))
                failure_path = Path(receipt_path).with_suffix('.failure.json')
                atomic_json(failure_path, evidence)
                raise RuntimeError('policy-reference cleanup failed; owner retained evidence: ' + str(failure_path) +
                    '; ' + evidence['cleanup_error']) from (original_error or cleanup)
    record['reference']['removed'] = True
    atomic_json(receipt_path, record)
    return record


def load_runtime_reference(spec, policy, *, run=subprocess.run):
    binding = spec.get('runtime_security_reference', {})
    path = Path(binding.get('path', ''))
    if not path.is_file():
        raise ValueError('source-bound actual engine-default security reference is required; explicit preparation only')
    record = json.loads(path.read_text())
    if record.get('schema_version') != 2 or not isinstance(record.get('resource_controls'), dict):
        raise ValueError('actual engine resource reference lacks complete OCI controls; explicit preparation required')
    if (record.get('execution_contract_sha256') != policy['execution_contract_sha256'] or
            record.get('image') != spec.get('temporary_state_profile', {}).get('base_image_id', spec['image']) or
            record.get('reference', {}).get('removed') is not True):
        raise ValueError('actual engine-default security reference source/image binding differs')
    if record.get('daemon') != daemon_identity(run):
        raise ValueError('actual container daemon/security identity drift; explicit preparation required')
    return record


def bind_original_grader_runtime(root, spec, *, setup=False, offline=False, swe_scorer_python=None):
    """Prepare only on explicit setup; bind/inspect before formal freezing."""
    suite = (spec.get('execution_contract', {}).get('suite') or spec.get('task_identity', {}).get('suite') or
             spec.get('identity', '').partition(':')[0])
    if swe_scorer_python is not None and suite != 'swe-bench-verified':
        raise ValueError('SWE donor interpreter is only supported for swe-bench-verified')
    if suite != 'swe-bench-verified':
        return
    frozen = bool(spec.get('evaluation', {}).get('spec_sha256'))
    declared = spec.get('original_grader_runtime')
    if frozen and declared is None:
        raise ValueError('frozen spec lacks source-bound original grader runtime; prepare and freeze a new plan')
    if swe_scorer_python is not None and (suite != 'swe-bench-verified' or not setup or frozen):
        raise ValueError('SWE donor interpreter requires explicit --setup on an unfrozen SWE spec')
    from runtime_setup import prepare_original_graders, inspect_original_graders
    donor = {'swe_donor_python': swe_scorer_python} if swe_scorer_python is not None else {}
    receipts = (prepare_original_graders(root, [suite], offline=offline, **donor) if setup and not frozen
                else inspect_original_graders(root, [suite]))
    actual = receipts[suite]
    if suite == 'swe-bench-verified':
        if not actual.get('ready') or not isinstance(actual.get('python'), str) or not Path(actual['python']).is_absolute():
            raise ValueError('SWE requires a ready source-bound original grader runtime receipt and absolute interpreter')
        override = os.environ.get('AGENTFS_SWE_SCORER_PYTHON')
        if override is not None and override != actual['python']:
            raise ValueError('AGENTFS_SWE_SCORER_PYTHON differs from verified original grader runtime receipt')
    if declared is not None and actual != declared and (frozen or not setup):
        raise ValueError(('frozen ' if frozen else '') + 'original grader runtime differs from prepared spec; prepare a new plan')
    if not frozen:
        spec['original_grader_runtime'] = actual


def bind_script(spec, suite, metadata):
    """A W4 task's open-loop script answers in the model's place."""
    if suite == 'w4':
        script = Path(metadata['private_verifier_dir']).parent / 'script.json'
        spec['model'] = dict(spec['model'], script=str(script),
                             script_sha256=hashlib.sha256(script.read_bytes()).hexdigest())


def prepare_task(root, *, suite, task, template, output, image_artifact=None, offline=False, source_cache=None, setup=False, swe_scorer_python=None):
    """Materialize a registered task and verify an already prepared image artifact.

    SWE dispatches to its dedicated official adapter before generic materialize;
    all other suites require their source-bound original image artifact.
    """
    if Path(output).is_symlink():
        raise FileExistsError("task preparation output must not be a symlink")
    root, output = Path(root).resolve(), Path(output).resolve()
    if output.exists():
        raise FileExistsError("task preparation output exists; retained evidence is never overwritten")
    if not isinstance(suite, str) or not isinstance(task, str) or not suite or not task or ":" in suite or ":" in task:
        raise ValueError("an explicit suite and original task ID are required")
    spec = copy.deepcopy(template)
    spec.pop("public_task_hooks", None)  # Never reuse another task's prepared binding.
    spec.pop("public_task_patterns", None)
    identity = suite + ":" + task
    if spec.get("identity") not in (None, identity):
        raise ValueError("model template is bound to a different original task")
    if spec.get("workspace") or spec.get("task_document") or spec.get("task_manifest"):
        raise ValueError("suite/task requires an unbound model template, not a foreign prepared workspace")
    if spec.get('evaluation', {}).get('spec_sha256'):
        raise ValueError('frozen task specs cannot be prepared again; prepare before freezing a new plan')
    if suite == 'swe-bench-verified':
        spec['identity'] = identity
        bind_original_grader_runtime(root, spec, setup=setup, offline=offline, swe_scorer_python=swe_scorer_python)
        from swe_preparation import prepare_swe_task
        return prepare_swe_task(root, suite=suite, task=task, template=spec, output=output,
            image_artifact=image_artifact, offline=offline, source_cache=source_cache, setup=setup,
            scorer_python=spec['original_grader_runtime']['python'])
    if image_artifact is None:
        raise ValueError('original non-SWE task preparation requires --task-image-artifact')
    if swe_scorer_python is not None:
        raise ValueError('SWE donor interpreter is only supported for swe-bench-verified')
    tasks = root / "benchmark/tasks"
    sys.path.insert(0, str(tasks))
    from materialize import materialize, hash_file
    from scoring_contract import require_supported_scoring, validate_public_execution_source
    output.mkdir(parents=True, mode=0o700)
    metadata = materialize(identity, output / "original", offline=offline,
                           **({"cache": Path(source_cache)} if source_cache else {}))
    require_supported_scoring(metadata, allow_swe=True)
    public_input = validate_public_execution_source(metadata)
    bind_script(spec, suite, metadata)
    if not metadata.get("environment_dir"):
        raise ValueError("this original task needs its dedicated SWE image/source preparation; supply the qualified prepared spec")
    builder = component("pi_original_image_builder", root / "benchmark/harness/prepare-task-image.py")
    stager = component("pi_original_image_stager", root / "benchmark/harness/vm-scripts/stage-task-image.py")
    artifact = Path(image_artifact).resolve(strict=True)
    image = stager.read_metadata(artifact)
    if (image.get("identity") != identity or image.get("source_artifact_sha256") != metadata["source_artifact_sha256"] or
            image.get("context_hash") != builder.context_hash(Path(metadata["environment_dir"]))):
        raise ValueError("task image identity/source/context differs from the original materialized definition")
    staged = stager.stage(Namespace(artifact_dir=artifact, baseline_root=output / "source", docker_bin="docker"))
    if metadata.get("declared_workdir") and staged["workdir"] != metadata["declared_workdir"]:
        raise ValueError("image WORKDIR differs from the original task definition")
    inspected = inspect_task_image(staged['image_id'])
    from scoring_contract import load_runner_contract, resolve_execution_contract
    contract = resolve_execution_contract(public_input, inspected, load_runner_contract(suite),
                                          profile=spec.get('execution_profile'))
    stored_contract = image.get('execution_contract')
    if stored_contract is not None and stored_contract != contract:
        raise ValueError('prepared image execution contract differs from original source/actual CONFIG')
    spec.update(execution_contract=contract, image=staged['image_id'], workdir=staged['workdir'],
                workspace_metadata=staged['workspace_metadata'],
                task_manifest=metadata['task_manifest_path'])
    mapped = execution_policy(spec, inspected)
    raw_resources = mapped['declared_resources']
    resources = resource_gate(raw_resources, output)
    if resources != mapped['resources']:
        raise ValueError('actual resource planning differs from resolved original runtime policy')
    security_path = output / 'runtime-security-reference.json'
    reference = capture_runtime_reference(mapped, staged['image_id'], security_path)
    spec['execution_capabilities'] = execution_capability_rows(dict(spec, identity=identity), mapped, reference)
    spec['runtime_security_reference'] = dict(path=str(security_path), sha256=hash_file(security_path))
    privacy = exclude_expected_outputs(output / "source")
    document = Path(metadata["public_dir"]) / "instruction.md"
    spec.update(identity=identity, workspace=str(output / "source"), task_document=str(document),
                task_manifest=metadata["task_manifest_path"], image=staged["image_id"],
                workdir=staged["workdir"], resources=resources,
                task_identity=dict(suite=suite, task_id=task, source_version=metadata["source_version"],
                                   source_artifact_sha256=metadata["source_artifact_sha256"]),
                verifier_image=staged["image_id"],
                verifier_network={"public": "bridge", "no-network": "none"}.get(contract["phases"]["scorer"]["effective"]["network"]["mode"]))
    hook_contract = public_contract(identity, hooks_root=root / "benchmark/harness/vm-scripts/task-hooks.d")
    if hook_contract:
        hook_contract_path = output / "public-task-contract.json"
        atomic_json(hook_contract_path, hook_contract)
        hook_contract_path.chmod(0o600)
        spec["environment"] = {**spec.get("environment", {}), **hook_contract["sandbox_env"]}
        spec["public_task_hooks"] = dict(artifact=str(hook_contract_path), sha256=hash_file(hook_contract_path))
        spec["public_task_patterns"] = hook_contract["goal_command_patterns"]
        # Public hook passive patterns do not override the original scorer phase network.
    spec.setdefault("temporary_state_profile", dict(id="workspace-temp-alias-v1", backing_root=".agentsfs-tmp",
                                                    base_image_id=staged["image_id"]))
    spec.setdefault("task_state_profile", dict(id="workspace-home-alias-v1", backing_root=".agentsfs-state"))
    from benchmark_control import prepare as prepare_benchmark_control
    spec = prepare_benchmark_control(root, spec, metadata, output)
    bind_original_grader_runtime(root, spec, setup=setup, offline=offline)
    from temporary_state import common_filesystem
    spec = common_filesystem(spec)
    from execution_dependencies import declared_packages
    packages = declared_packages(identity, root / "benchmark/harness/vm-scripts/task-hooks.d")
    if packages and spec.get('execution_dependencies') is not None:
        from execution_dependencies import load as load_dependencies
        _, lock = load_dependencies(spec['execution_dependencies'], staged['image_id'])
        if set(packages) - set(lock.get('requested_packages', [])):
            raise ValueError('explicit execution dependency lock lacks the task\'s registered packages')
    if setup and spec.get('execution_dependencies') is None:
        from execution_dependencies import prepare_python3
        reference = prepare_python3(spec['image'], output, offline=offline, packages=packages)
        if reference == 'image-layer':
            spec['control_python_source'] = reference
        elif reference is not None:
            spec['execution_dependencies'] = reference
    if spec.get('control_python') is not None or 'install_roots' in (spec.get('task_state_profile') or {}):
        from temporary_state import prepare_spec
        spec = prepare_spec(root, spec, output / 'managed-state', setup=setup)
    receipt = dict(identity=identity, original_task_manifest_sha256=hash_file(metadata["task_manifest_path"]),
                   original_instruction_sha256=hash_file(document), image_id=staged["image_id"],
                   image_archive_sha256=image["archive_sha256"], image_context_hash=image["context_hash"],
                   workspace_metadata=spec["workspace_metadata"],
                   public_source_privacy=privacy, resources=resources, execution_contract=spec["execution_contract"],
                   execution_capabilities=spec["execution_capabilities"],
                   runtime_security_reference=spec["runtime_security_reference"],
                   **({'benchmark_control':spec['benchmark_control']} if spec.get('benchmark_control') else {}),
                   temporary_image_receipt=spec.get('temporary_image_receipt'),
                   public_task_contract=(dict(artifact="public-task-contract.json", sha256=hash_file(hook_contract_path),
                                              hook_sha256=hook_contract["hook_sha256"]) if hook_contract else None),
                   qualification="prepared original components only; no model or official scoring executed")
    atomic_json(output / "spec.json", spec)
    atomic_json(output / "preparation-receipt.json", receipt)
    return spec
