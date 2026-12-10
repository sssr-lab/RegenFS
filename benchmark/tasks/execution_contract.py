"""Pure projection of pinned original execution semantics, never a runtime grant.

Raw declaration, resolved defaults and actual enforcement are distinct. The
backend must map every effective phase and retain its own actual-state receipt.
No upstream Python snapshot is imported or executed by this module.
"""
from copy import deepcopy
import hashlib
import json
import math
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
RUNNER_LOCK_PATH = ROOT / 'configs/pi/evaluation/original-runners.lock.json'
RESOURCE_KEYS = ('cpus', 'memory_mb', 'storage_mb', 'gpus', 'pids_limit')
# First-party W4 tasks use Terminal-Bench's Harbor task format, so its pinned
# runner defines how they are built, run and scored.
FIRST_PARTY_RUNNERS = {'w4': 'terminal-bench'}


def contract_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def load_runner_contract(suite, *, lock_path=RUNNER_LOCK_PATH):
    """Read a fixed runner definition and verify its readable source snapshots."""
    raw = Path(lock_path).read_bytes()
    lock = json.loads(raw)
    original = FIRST_PARTY_RUNNERS.get(suite, suite)
    if lock.get('schema_version') != 1 or original not in lock.get('runners', {}):
        raise ValueError('unknown original runner suite or lock schema')
    runner = deepcopy(lock['runners'][original])
    runner['suite'] = suite
    for snapshot in runner['source_snapshots']:
        path = ROOT / snapshot['path']
        if path.is_symlink() or ROOT not in path.resolve().parents or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != snapshot['sha256']:
            raise ValueError('original runner source snapshot differs: ' + snapshot['path'])
    runner['lock_sha256'] = hashlib.sha256(raw).hexdigest()
    runner['contract_sha256'] = contract_digest(runner)
    return runner


def resolve_execution_contract(public_task, image_config, runner_contract, *, profile=None):
    """Resolve original public inputs without IO, backend execution or env expansion.

    ``public_task`` contains suite/identity, parsed ``document`` and ``source``
    hashes. ``image_config`` is an immutable Docker inspect object, or None
    before image preparation. ``runner_contract`` comes from the pinned loader.
    A supported projection is not native/runtime qualification.
    """
    task, runner = deepcopy(public_task), deepcopy(runner_contract)
    suite = task.get('suite', runner.get('suite'))
    if suite != runner.get('suite'):
        raise ValueError('public task suite differs from original runner binding')
    document = task.get('document', {})
    if not isinstance(document, dict):
        raise ValueError('public task document must be an object')
    unsupported = []

    def reject(field, value, reason, phase=None):
        unsupported.append({'field': field, 'value': deepcopy(value), 'reason': reason,
                            'phase': 'build' if field == 'environment.build_timeout_sec' else phase})

    def table(value, field):
        if not isinstance(value, dict):
            reject(field, value, 'expected a table')
            return {}
        return value

    env = table(document.get('environment', {}), 'environment')
    agent = table(document.get('agent', {}), 'agent')
    verifier = table(document.get('verifier', {}), 'verifier')
    defaults, semantics = runner['defaults'], runner['semantics']
    for section, value, known in (
        ('environment', env, {'build_timeout_sec', 'docker_image', 'os', 'cpus', 'memory', 'memory_mb', 'storage', 'storage_mb', 'gpus', 'gpu_types', 'mcp_servers', 'env', 'skills_dir', 'healthcheck', 'workdir', 'allow_internet', 'network_mode', 'allowed_hosts', 'tpu'}),
        ('agent', agent, {'timeout_sec', 'user', 'network_mode', 'allowed_hosts', 'env', 'start_url', 'kwargs'}),
        ('verifier', verifier, {'timeout_sec', 'user', 'network_mode', 'allowed_hosts', 'env', 'type', 'name', 'weight', 'required', 'cua', 'environment', 'collect'})):
        for key, value_field in value.items():
            if key not in known:
                reject(section + '.' + key, value_field, 'field is not mapped by the pinned original execution projection')
    for key in set(document) - {'version', 'metadata', 'task', 'source', 'environment', 'agent', 'verifier', 'verifiers', 'aggregator', 'solution', 'grader'}:
        reject(key, document[key], 'unknown original execution section')
    declaration_effectiveness = {}
    if 'grader' in document:
        grader = table(document['grader'], 'grader')
        for key, value in grader.items():
            attribution = runner.get('semantics', {}).get('grader_restore_paths', {})
            source = task.get('source', {})
            if (key == 'restore_paths' and suite == 'swe-marathon' and attribution and
                    source.get('source_version') == attribution.get('task_source_version') and
                    source.get('source_artifact_sha256') == attribution.get('task_source_artifact_sha256') and
                    isinstance(value, list) and all(isinstance(row, dict) and set(row) <= {'from', 'to', 'unpack'} and
                        isinstance(row.get('from'), str) and isinstance(row.get('to'), str) and
                        ('unpack' not in row or type(row['unpack']) is bool) for row in value)):
                declaration_effectiveness['grader.restore_paths'] = deepcopy(attribution)
            else:
                reject('grader.' + key, value, 'unresolved declaration: fixed Harbor TaskConfig has no grader field; original runner effectiveness requires source attribution', 'scorer')
    for key in ('gpu_types', 'tpu', 'skills_dir', 'healthcheck', 'mcp_servers'):
        if env.get(key):
            reject('environment.' + key, env[key], 'declared feature requires a dedicated backend mapping')
    if env.get('os', 'linux') != 'linux':
        reject('environment.os', env['os'], 'only linux task images are supported')

    def number(value, field, *, zero=False):
        if value is None:
            return None
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0 or (not zero and value == 0):
            reject(field, value, 'expected a finite ' + ('nonnegative' if zero else 'positive') + ' number')
            return None
        return value

    resources = {}
    for key in RESOURCE_KEYS:
        value = number(env.get(key, defaults['resources'].get(key)), 'environment.' + key, zero=key == 'gpus')
        if value is not None and value != int(value):
            reject('environment.' + key, value, 'fixed runner resource fields require integer values')
            value = None
        resources[key] = value
    for legacy, key in (('memory', 'memory_mb'), ('storage', 'storage_mb')):
        if legacy not in env:
            continue
        value = env[legacy]
        match = re.fullmatch(r'\s*(\d+(?:\.\d+)?)\s*([KMG])\s*', value, re.I) if isinstance(value, str) else None
        if not match:
            reject('environment.' + legacy, value, 'expected original Harbor size syntax such as 512M or 2G')
            continue
        converted = int(float(match[1]) * {'K': 1 / 1024, 'M': 1, 'G': 1024}[match[2].upper()])
        if key in env and env[key] != converted:
            reject('environment.' + key, env[key], 'conflicts with original legacy ' + legacy)
        resources[key] = number(converted, 'environment.' + legacy)

    def network(declaration, field, fallback):
        if 'allow_internet' in declaration and type(declaration['allow_internet']) is not bool:
            reject(field + '.allow_internet', declaration['allow_internet'], 'expected bool; missing is distinct from false')
        explicit = 'network_mode' in declaration or 'allowed_hosts' in declaration
        if explicit and not semantics.get('phase_network_overrides', False):
            reject(field + '.network_mode', declaration.get('network_mode'), 'fixed runner schema has no phase network policy support')
        if 'network_mode' in declaration:
            mode = declaration['network_mode']
        elif explicit:
            mode = 'public'  # Pinned baseline default; allowed_hosts alone is invalid.
        elif type(declaration.get('allow_internet')) is bool:
            mode = 'public' if declaration['allow_internet'] else 'no-network'
        else:
            mode = fallback['mode']
        hosts = declaration.get('allowed_hosts', []) or []
        if mode not in ('public', 'no-network', 'allowlist', None) or not isinstance(hosts, list) or any(not isinstance(host, str) or not host for host in hosts):
            reject(field + '.network_mode', mode, 'invalid network policy or allowed_hosts type')
            return {'mode': None, 'allowed_hosts': []}
        if bool(hosts) != (mode == 'allowlist'):
            reject(field + '.allowed_hosts', hosts, 'allowed_hosts must be nonempty exactly when network_mode=allowlist')
        if mode == 'allowlist':
            reject(field + '.network_mode', mode, 'allowlist is preserved but backend enforcement is not implemented')
        return {'mode': mode, 'allowed_hosts': deepcopy(hosts)}

    baseline = network(env, 'environment', {'mode': defaults.get('network_mode'), 'allowed_hosts': []})
    config = table((image_config or {}).get('Config', {}), 'image.Config')
    image_id = (image_config or {}).get('Id')
    if image_id is not None and (not isinstance(image_id, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id)):
        reject('image.Id', image_id, 'immutable image content ID required')
    image_env = {}
    for item in config.get('Env') or []:
        if not isinstance(item, str) or '=' not in item:
            reject('image.Config.Env', item, 'expected KEY=value image environment entry')
        else:
            key, value = item.split('=', 1); image_env[key] = value

    def environment_variables(value, field):
        value = table(value, field)
        if any(not isinstance(key, str) or not isinstance(item, str) for key, item in value.items()):
            reject(field, value, 'environment templates must map strings to strings')
            return {}
        return value

    common_env = {**image_env, **environment_variables(env.get('env', {}), 'environment.env')}
    profile_basis = None
    if suite == 'swe-bench-verified':
        if not isinstance(profile, dict) or profile.get('basis') != 'our_explicit_experiment_profile_not_official_task_requirement':
            reject('profile', profile, 'SWE task records declare no resource/agent time limits; explicit experiment network profile required')
        else:
            profile_basis = profile['basis']
            resources = {key: number(profile.get(key), 'profile.' + key, zero=key == 'gpus') for key in RESOURCE_KEYS}
            if profile.get('network') not in ('none', 'bridge'):
                reject('profile.network', profile.get('network'), 'OUR profile must explicitly select none or bridge')
            baseline = {'mode': {'none': 'no-network', 'bridge': 'public'}.get(profile.get('network')), 'allowed_hosts': []}
    force_build = defaults.get('force_build', False)
    acquisition_basis = 'original runner default models.trial.config.EnvironmentConfig.force_build'
    runner_override = profile.get('runner_environment') if isinstance(profile, dict) else None
    if runner_override is not None:
        if (not isinstance(runner_override, dict) or set(runner_override) - {'force_build'} or
                profile.get('basis') not in ('explicit_original_runner_environment_override', 'our_explicit_experiment_profile_not_official_task_requirement')):
            reject('profile.runner_environment', runner_override, 'explicit original runner override requires a declared profile basis and mapped fields only', 'build')
        elif 'force_build' in runner_override:
            if type(runner_override['force_build']) is not bool:
                reject('profile.runner_environment.force_build', runner_override['force_build'], 'fixed runner force_build override must be bool', 'build')
            else:
                force_build = runner_override['force_build']
                acquisition_basis = 'explicit original runner environment override; fixed EnvironmentConfig.force_build semantics'
    declared_image = env.get('docker_image')
    if declared_image is not None and (not isinstance(declared_image, str) or not declared_image.strip()):
        reject('environment.docker_image', declared_image, 'original image reference must be a nonempty string', 'build')
        declared_image = None
    definitions = task.get('source', {}).get('definition_checksums')
    has_dockerfile = 'environment/Dockerfile' in definitions if isinstance(definitions, dict) else None
    acquisition_mode = 'prebuilt' if declared_image and not force_build else 'dockerfile'
    if declared_image and force_build and has_dockerfile is False and semantics.get('force_build_without_dockerfile') == 'prebuilt':
        acquisition_mode = 'prebuilt'
    if force_build and has_dockerfile is None:
        reject('source.definition_checksums.environment/Dockerfile', None, 'force_build requires source-bound Dockerfile availability', 'build')
    if acquisition_mode == 'dockerfile' and has_dockerfile is False:
        reject('source.definition_checksums.environment/Dockerfile', None, 'selected original Dockerfile build is unavailable; no prebuilt fallback for this runner selection', 'build')
    acquisition = {'mode': acquisition_mode, 'declared_reference': declared_image, 'force_build': force_build,
                   'dockerfile_present': has_dockerfile, 'selected_image_id': image_id}
    phases = {}
    build_timeout = number(env.get('build_timeout_sec', defaults.get('build_timeout_sec')), 'environment.build_timeout_sec')
    phases['build'] = {'raw': {'environment': deepcopy(env)},
        'effective': {'timeout_sec': build_timeout, 'network': {'mode': 'daemon-default', 'allowed_hosts': []}, 'resources': deepcopy(semantics.get('build_resources', {})), 'acquisition': acquisition},
        'provenance': {'acquisition': {'basis': acquisition_basis, 'runner': runner.get('contract_sha256'), 'task_field': 'environment.docker_image', 'override_field': 'profile.runner_environment.force_build' if runner_override is not None else None}, 'timeout_sec': {'task_field': 'environment.build_timeout_sec' if 'build_timeout_sec' in env else None, 'runner': runner.get('contract_sha256')},
                       'network': {'runner': runner.get('contract_sha256'), 'semantics': semantics.get('build_network')},
                       'resources': {'runner': runner.get('contract_sha256'), 'semantics': semantics.get('build_resource_enforcement')}},
        'enforcement': {'timeout': 'builder watchdog required', 'network': 'original daemon default; no runtime policy inherited', 'resources': 'not imposed by original builder', 'runtime_resources_inherited': False}}
    workdir = env.get('workdir', config.get('WorkingDir') or ('/' if image_config is not None else None))
    # The dedicated SWE image guard accepts only original /testbed plus trailing
    # separators; project that equivalent spelling to official DOCKER_WORKDIR.
    # Keep the raw image CONFIG unchanged for immutable-image reinspection.
    if suite == 'swe-bench-verified' and isinstance(workdir, str) and workdir.rstrip('/') == '/testbed':
        workdir = '/testbed'
    for phase, declaration, default_time in (('agent', agent, 'agent_timeout_sec'), ('scorer', verifier, 'scorer_timeout_sec')):
        field = 'agent' if phase == 'agent' else 'verifier'
        timeout = declaration.get('timeout_sec', defaults.get(default_time))
        if profile_basis:
            key = 'agent_timeout_sec' if phase == 'agent' else 'verifier_timeout_sec'
            timeout = profile.get(key, defaults.get(default_time))
            if phase == 'scorer' and timeout is None:
                timeout = defaults.get(default_time)
        timeout = number(timeout, field + '.timeout_sec')
        phase_network = network(declaration, field, baseline) if ('network_mode' in declaration or 'allowed_hosts' in declaration) else deepcopy(baseline)
        if phase == 'scorer' and declaration.get('environment'):
            reject('verifier.environment', declaration['environment'], 'separate original scorer image and resource mapping is not implemented', 'scorer')
            own_env = table(declaration['environment'], 'verifier.environment')
            phase_network = network(own_env, 'verifier.environment', phase_network)
            if 'network_mode' in declaration:
                phase_network = network(declaration, field, baseline)
        user = declaration.get('user', config.get('User') or ('0' if image_config is not None else None))
        if user is not None and type(user) not in (str, int):
            reject(field + '.user', user, 'user must be a name, UID or UID:GID string', phase)
        phases[phase] = {'raw': {'environment': deepcopy(env), field: deepcopy(declaration)},
            'effective': {'network': phase_network, 'resources': deepcopy(resources), 'timeout_sec': timeout,
                'user': user, 'uid_gid': {'identity': user, 'resolved_numeric_ids': False},
                'workdir': workdir,
                'env': {**common_env, **environment_variables(declaration.get('env', {}), field + '.env')},
                'entrypoint': deepcopy(config.get('Entrypoint')), 'image_command': deepcopy(config.get('Cmd')),
                'command': deepcopy(semantics.get('command')), 'writable_rootfs': semantics.get('writable_rootfs'),
                'writable_paths': deepcopy(config.get('Volumes', {})),
                'security': {'policy': semantics.get('security'), 'overrides': {}},
                'services': {'exposed_ports': deepcopy(config.get('ExposedPorts', {})), 'healthcheck': deepcopy(config.get('Healthcheck')), 'host_ports_published': False}},
            'provenance': {'network': {'runner': runner.get('contract_sha256'), 'task_phase': field, 'baseline': 'environment'},
                'resources': {'basis': profile_basis or 'original task declaration and fixed runner defaults', 'runner': runner.get('contract_sha256')},
                'image': {'id': image_id, 'inspection_pending': image_config is None},
                'user': {'task_field': field + '.user' if 'user' in declaration else None, 'image_id': image_id, 'image_field': 'Config.User'},
                'workdir': {'task_field': 'environment.workdir' if 'workdir' in env else None, 'image_id': image_id, 'image_field': 'Config.WorkingDir'},
                'env': {'image_id': image_id, 'image_field': 'Config.Env', 'task_fields': ['environment.env', field + '.env'], 'host_templates_expanded': False},
                'entrypoint': {'image_id': image_id, 'image_field': 'Config.Entrypoint'},
                'writable_rootfs': {'runner': runner.get('contract_sha256'), 'semantics': 'no original read_only rootfs override'},
                'writable_paths': {'image_id': image_id, 'image_field': 'Config.Volumes'},
                'security': {'runner': runner.get('contract_sha256'), 'semantics': 'engine defaults require actual backend inspection'},
                'services': {'image_id': image_id, 'image_fields': ['Config.ExposedPorts', 'Config.Healthcheck'], 'actual_service_lifecycle': 'unqualified'},
                'command': {'runner': runner.get('contract_sha256'), 'semantics': semantics.get('entrypoint')}},
            'enforcement': {'status': 'backend mapping and actual-state qualification pending', 'storage_quota_enforced': False}}
    stages = document.get('verifiers', [])
    if not isinstance(stages, list):
        reject('verifiers', stages, 'expected original verifier stage array', 'scorer')
        stages = []
    phases['scorer']['stages'] = []
    phases['scorer']['aggregator'] = deepcopy(document.get('aggregator'))
    if stages and suite != 'swe-marathon':
        reject('verifiers', stages, 'fixed suite runner does not declare the Marathon plural-verifier schema', 'scorer')
    for index, stage in enumerate(stages):
        if not isinstance(stage, dict):
            reject('verifiers.' + str(index), stage, 'expected stage table', 'scorer')
            continue
        path = 'verifiers.' + str(index)
        known = {'name', 'type', 'timeout_sec', 'env', 'user', 'weight', 'required', 'cua', 'network_mode', 'allowed_hosts', 'environment', 'environment_mode'}
        for key in set(stage) - known:
            reject(path + '.' + key, stage[key], 'unknown original stage field', 'scorer')
        if stage.get('environment') or stage.get('environment_mode') == 'separate':
            reject(path + '.environment', stage.get('environment'), 'separate original stage image/resource mapping is not implemented', 'scorer')
        effective_stage = deepcopy(phases['scorer']['effective'])
        # A plural stage never inherits the compatibility singular verifier
        # timeout or its private env; fixed Marathon stages are authoritative.
        stage_user = stage.get('user', config.get('User') or ('0' if image_config is not None else None))
        if stage_user is not None and type(stage_user) not in (str, int):
            reject(path + '.user', stage_user, 'user must be a name, UID or UID:GID string', 'scorer')
            stage_user = None
        effective_stage.update(network=network(stage, path, baseline),
            timeout_sec=number(stage.get('timeout_sec', defaults.get('scorer_timeout_sec')), path + '.timeout_sec'),
            env={**common_env, **environment_variables(stage.get('env', {}), path + '.env')},
            user=stage_user, uid_gid={'identity': stage_user, 'resolved_numeric_ids': False})
        phases['scorer']['stages'].append({'raw': deepcopy(stage), 'effective': effective_stage,
            'provenance': {'runner': runner.get('contract_sha256'), 'task_field': path,
                'user': {'task_field': path + '.user' if 'user' in stage else None, 'image_id': image_id, 'image_field': 'Config.User'}},
            'enforcement': {'status': 'original multi-stage executor qualification pending'}})
    if stages and suite == 'swe-marathon':
        timeouts = [stage['effective']['timeout_sec'] for stage in phases['scorer']['stages']]
        phases['scorer']['effective']['timeout_sec'] = sum(timeouts) if all(value is not None for value in timeouts) else None
        phases['scorer']['provenance']['timeout_sec'] = {
            'runner': runner.get('contract_sha256'), 'symbol': 'Trial._compute_verifier_timeout_sec',
            'semantics': 'sum of plural per-stage timeouts; singular compatibility declaration is replaced'}
    result = {'schema_version': 1, 'kind': 'original execution contract', 'identity': task.get('identity'), 'suite': suite,
        'source': deepcopy(task.get('source', {})), 'runner': runner, 'image': {'id': image_id, 'config': deepcopy(config), 'inspection_pending': image_config is None},
        'raw': {'document': deepcopy(task.get('document', {})), 'profile': deepcopy(profile)}, 'phases': phases,
        'unsupported': unsupported, 'status': 'unsupported' if unsupported else 'resolved',
        'backend_mapping_status': 'pending', 'formal_qualified': False, 'declaration_effectiveness': declaration_effectiveness}
    result['contract_sha256'] = contract_digest(result)
    return result
