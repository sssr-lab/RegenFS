"""Source-declared benchmark supervision, owned by one logical run.

Agent state is the complete prepared workspace with only declared payload links
projected to an external mount. This module never infers services from names.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import time
import uuid

from events import atomic_json

MOUNT = '/agentsfs-benchmark-control'
PROFILE = 'source-bound-benchmark-control-v1'


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def payload_relative(path, workdir):
    path, workdir = PurePosixPath(path), PurePosixPath(workdir)
    if (not path.is_absolute() or '..' in path.parts or path == workdir or
            workdir not in path.parents):
        raise ValueError('benchmark control payload must be below original WORKDIR')
    return Path(str(path.relative_to(workdir)))


def validate(declaration):
    fields = {'schema_version', 'identity', 'workdir', 'source_files', 'payload', 'startup', 'agent_view'}
    if not isinstance(declaration, dict) or set(declaration) != fields or declaration['schema_version'] != 1:
        raise ValueError('unsupported benchmark control declaration')
    if declaration['agent_view'] != 'read-only':
        raise ValueError('benchmark control agent view must reject unprotected writes')
    paths = []
    for row in declaration['payload']:
        path = PurePosixPath(row['path'])
        payload_relative(str(path), declaration['workdir'])
        if row.get('type') not in ('file', 'directory') or set(row) != (
                {'path', 'type', 'sha256'} if row['type'] == 'file' else {'path', 'type', 'initial'}):
            raise ValueError('benchmark control payload requires exact type/hash')
        if row['type'] == 'file' and re.fullmatch('[0-9a-f]{64}', row['sha256']) is None:
            raise ValueError('invalid benchmark control payload sha256')
        # 'absent': the original image has no such entry; the declared service creates it.
        if row['type'] == 'directory' and row['initial'] not in ('empty', 'absent'):
            raise ValueError('benchmark control requires explicitly empty or absent initial mutable state')
        if any(path == old or path in old.parents or old in path.parents for old in paths):
            raise ValueError('benchmark control payload paths overlap')
        paths.append(path)
    startup = declaration['startup']
    if (set(startup) != {'entrypoint', 'command_passthrough', 'environment', 'service_argv', 'ready_files',
            'epoch_files', 'completion', 'source_environment', 'service_workdir', 'service_unset_environment'} or
            startup['command_passthrough'] is not True or not startup['service_argv'] or
            startup['service_argv'][0] not in [str(path) for path in paths] or
            not startup['ready_files'] or not isinstance(startup['environment'], dict) or
            any(not isinstance(k, str) or not isinstance(v, str) or '\0' in k+v
                for k, v in startup['environment'].items())):
        raise ValueError('benchmark control requires an explicit source startup split')
    if (startup['service_workdir'] != '/' or
            any(re.fullmatch('[A-Za-z_][A-Za-z0-9_]*', name) is None for name in startup['service_unset_environment']) or
            set(startup['completion']) != {'path', 'text', 'exit_code'} or startup['completion']['exit_code'] != 0 or
            not isinstance(startup['completion']['text'], str) or len(startup['completion']['text']) > 128):
        raise ValueError('benchmark control requires exact original service environment/completion mapping')
    for ready in [*startup['ready_files'], *startup['epoch_files'], startup['completion']['path']]:
        payload_relative(ready, declaration['workdir'])
        if not any(PurePosixPath(row['path']) in PurePosixPath(ready).parents
                   for row in declaration['payload'] if row['type'] == 'directory'):
            raise ValueError('benchmark control readiness must be in declared mutable payload')
    return declaration


def project(source, destination, seed, declaration):
    """Preserve all other initial files and numeric metadata, never edit input."""
    validate(declaration)
    source, destination, seed = Path(source), Path(destination), Path(seed)
    for row in declaration['payload']:
        path = source / payload_relative(row['path'], declaration['workdir'])
        if row['type'] == 'directory' and row['initial'] == 'absent':
            if os.path.lexists(path):
                raise ValueError('benchmark control payload declared absent exists in the source')
            continue
        if path.is_symlink() or not path.exists() or any(parent.is_symlink() for parent in path.parents if parent != source and source in parent.parents):
            raise ValueError('benchmark control payload is absent or indirect')
        info = path.lstat()
        if row['type'] == 'file' and info.st_nlink != 1:
            raise ValueError('benchmark control file hardlink can cross into writable agent state')
        if row['type'] == 'file' and (not stat.S_ISREG(info.st_mode) or digest(path) != row['sha256']):
            raise ValueError('benchmark control payload sha256/type differs')
        if row['type'] == 'directory' and (not stat.S_ISDIR(info.st_mode) or any(path.iterdir())):
            raise ValueError('benchmark control initial mutable payload must be empty')
    from workspace_metadata import copy_task_tree
    copy_task_tree(source, destination)
    seed.mkdir(mode=0o755)
    for row in declaration['payload']:
        relative = payload_relative(row['path'], declaration['workdir'])
        path = destination / relative
        target = seed / row['path'].lstrip('/')
        target.parent.mkdir(parents=True, exist_ok=True)
        if row['type'] == 'directory' and row['initial'] == 'absent':
            # Only the agent-side link: the original service creates the entry in its own view.
            info = path.parent.lstat()
            path.symlink_to(MOUNT + row['path'], target_is_directory=True)
            os.chown(path, info.st_uid, info.st_gid, follow_symlinks=False)
            continue
        info = path.lstat()
        path.rename(target)
        path.symlink_to(MOUNT + row['path'], target_is_directory=row['type'] == 'directory')
        os.chown(path, info.st_uid, info.st_gid, follow_symlinks=False)
    return destination, seed


def registration(root, identity):
    suite, task = identity.split(':', 1)
    if any(re.fullmatch('[A-Za-z0-9_-]+', part) is None for part in (suite, task)):
        raise ValueError('invalid benchmark control identity')
    return Path(root)/'benchmark/harness/vm-scripts/task-hooks.d'/suite/(task+'.control.json')


def prepare(root, spec, metadata, output):
    path = registration(root, spec['identity'])
    if not path.exists():
        return spec
    if path.is_symlink() or not path.is_file():
        raise ValueError('benchmark control registration must be regular')
    declaration = validate(json.loads(path.read_text()))
    if declaration['identity'] != spec['identity'] or declaration['workdir'] != spec['workdir']:
        raise ValueError('benchmark control task identity/workdir differs')
    environment = Path(metadata['environment_dir'])
    for relative, expected in declaration['source_files'].items():
        rel = Path(relative)
        candidate = environment/rel
        if rel.is_absolute() or '..' in rel.parts or candidate.is_symlink() or digest(candidate) != expected:
            raise ValueError('benchmark control public source differs')
    phase = spec['execution_contract']['phases']['agent']['effective']
    if phase['entrypoint'] != declaration['startup']['entrypoint']:
        raise ValueError('benchmark control original ENTRYPOINT differs')
    if any(phase.get('env', {}).get(key) != value for key, value in declaration['startup']['source_environment'].items()):
        raise ValueError('benchmark control original bootstrap environment differs')
    workspace, seed = project(spec['workspace'], Path(output)/'agent-source', Path(output)/'benchmark-control-seed', declaration)
    seed_metadata = {row['path']: None if row.get('initial') == 'absent' else entry_metadata(seed/row['path'].lstrip('/'))
                     for row in declaration['payload']}
    contract = dict(schema_version=1, profile=PROFILE, declaration=declaration, seed_metadata=seed_metadata,
        registration_sha256=digest(path), identity=spec['identity'],
        source_artifact_sha256=metadata['source_artifact_sha256'], source_version=metadata['source_version'],
        execution_contract_sha256=spec['execution_contract']['contract_sha256'],
        base_image_id=spec['execution_contract']['image']['id'], seed=str(seed.resolve()),
        effective_mapping='original service runs once outside agent process/filesystem protection; caller CMD passes through; declared bootstrap guard only',
        clock='logical-run benchmark clock continues across agent restore and scoring; no rollback',
        permissions='original target bytes/numeric owners/modes; agent and scorer read-only external mount intentionally changes effective access; supervisor remains read-write')
    artifact = Path(output)/'benchmark-control-contract.json'
    atomic_json(artifact, contract)
    return dict(spec, workspace=str(workspace.resolve()), benchmark_control=dict(artifact=str(artifact.resolve()), sha256=digest(artifact)))


def resolve(spec, root=None):
    binding = spec.get('benchmark_control')
    if binding is None:
        return None
    contract = json.loads(Path(binding['artifact']).read_text())
    declaration = validate(contract['declaration'])
    root = Path(root or Path(__file__).resolve().parents[2])
    registered = registration(root, spec['identity'])
    original = spec['execution_contract']
    if (contract.get('profile') != PROFILE or contract['identity'] != spec['identity'] or
            contract['base_image_id'] != original['image']['id'] or
            contract['execution_contract_sha256'] != original['contract_sha256'] or
            contract['source_artifact_sha256'] != spec['task_identity']['source_artifact_sha256'] or
            contract['source_version'] != spec['task_identity']['source_version'] or
            digest(registered) != contract['registration_sha256'] or json.loads(registered.read_text()) != declaration):
        raise ValueError('benchmark control source binding differs')
    seed = Path(contract['seed'])
    if seed.is_symlink() or not seed.is_dir() or seed.resolve() != seed:
        raise ValueError('benchmark control initial seed is indirect')
    for row in declaration['payload']:
        payload = seed/row['path'].lstrip('/')
        if row.get('initial') == 'absent':
            if os.path.lexists(payload) or contract['seed_metadata'][row['path']] is not None:
                raise ValueError('benchmark control seed contains a payload declared absent')
            continue
        if entry_metadata(payload) != contract['seed_metadata'][row['path']]:
            raise ValueError('benchmark control seed metadata differs')
        if row['type'] == 'file' and digest(payload) != row['sha256']:
            raise ValueError('benchmark control seed sha256 differs')
        if row['type'] == 'directory' and any(payload.iterdir()):
            raise ValueError('benchmark control seed initial mutable state differs')
    return contract


def entry_metadata(path):
    info = Path(path).lstat()
    return dict(uid=info.st_uid, gid=info.st_gid, mode=stat.S_IMODE(info.st_mode), type=stat.S_IFMT(info.st_mode))


def effective_policy(policy, contract):
    if contract is None:
        return policy
    result = copy.deepcopy(policy)
    startup = contract['declaration']['startup']
    if result['entrypoint'] != startup['entrypoint']:
        raise ValueError('benchmark control original ENTRYPOINT differs')
    if any(result['environment'].get(key) != value for key, value in startup.get('source_environment', {}).items()):
        raise ValueError('benchmark control original bootstrap environment differs')
    result.update(entrypoint=[], environment={**result['environment'], **startup['environment']},
                  benchmark_control=dict(profile=PROFILE, registration_sha256=contract['registration_sha256']))
    return result


def aliases(contract):
    if contract is None:
        return {}
    declaration = contract['declaration']
    return {str(payload_relative(row['path'], declaration['workdir'])): MOUNT+row['path'] for row in declaration['payload']}


def attachment_options(attachment):
    """Only an issued logical-run attachment may grant this one external bind."""
    if attachment is None:
        return [], {}
    root = Path(attachment['root'])
    if (attachment.get('profile') != PROFILE or not root.is_absolute() or root.is_symlink() or
            not root.is_dir() or root.resolve() != root or
            re.fullmatch('[0-9a-f]{64}', attachment.get('container_id', '')) is None):
        raise ValueError('benchmark control attachment identity/root differs')
    if attachment.get('agent_view') != 'read-only':
        raise ValueError('benchmark control attachment must reject agent writes')
    return [(str(root), MOUNT, 'ro')], dict(attachment['environment'])


def validate_mount(inspected, attachment):
    if attachment is None:
        return None
    mounts, _ = attachment_options(attachment)
    actual = [row for row in inspected.get('Mounts', []) if row.get('Destination') == MOUNT]
    if len(actual) != 1 or actual[0].get('Type') != 'bind' or actual[0].get('Source') != mounts[0][0]:
        raise ValueError('benchmark control exact external mount differs')
    if actual[0].get('RW') is not False:
        raise ValueError('benchmark control agent mount must be read-only')
    return dict(destination=MOUNT, source=mounts[0][0], read_only=True, profile=PROFILE)


class Supervisor:
    """One exact Docker owner; worker replacement and scorers only attach it."""
    def __init__(self, output, contract, policy, image, events):
        self.output, self.contract, self.policy = Path(output), contract, policy
        self.image, self.events = image, events
        self.name = 'pi-benchmark-control-' + uuid.uuid4().hex[:16]
        self.container_id = None
        self.created = False
        self.started = False
        self.attachment = None

    def command(self, argv, timeout=30):
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        if result.returncode:
            raise RuntimeError('benchmark control command failed: ' + json.dumps(dict(
                argv=argv, returncode=result.returncode, stderr=result.stderr[:4096])))
        return result.stdout

    def inspect(self):
        observed = json.loads(self.command(['docker','inspect',self.container_id or self.name]))
        if len(observed) != 1:
            raise RuntimeError('benchmark control exact container unavailable')
        info = observed[0]
        from retained_grading import owned_docker_cleanup_id
        owned_docker_cleanup_id(info, name=self.name, owner=self.events.identity['runId'],
            image=self.image, known_id=self.container_id)
        return info

    def prepare(self):
        if self.created:
            raise RuntimeError('benchmark control owner is already prepared')
        self.output.mkdir(mode=0o700, parents=True, exist_ok=False)
        root = self.output/'payload'
        from workspace_metadata import copy_task_tree
        copy_task_tree(self.contract['seed'], root)
        startup = self.contract['declaration']['startup']
        control_contract = self.output/'control-contract.json'
        atomic_json(control_contract, self.contract)
        workdir = self.contract['declaration']['workdir']
        source = root/workdir.lstrip('/')
        argv = ['docker','create','--name',self.name,'--network','none','--read-only',
            '--label','agentsfs.pi.owner='+self.events.identity['runId'],
            '--label','agentsfs.benchmark-control='+self.contract['registration_sha256'],
            '--user',self.policy['user'],'--workdir',startup.get('service_workdir', '/'),
            '--mount',f'type=bind,src={source},dst={workdir}', '--entrypoint','/usr/bin/env']
        for key, flag in (('cpus','--cpus'),('memory','--memory'),('pids_limit','--pids-limit')):
            if self.policy['resources'].get(key) is not None:
                argv += [flag,str(self.policy['resources'][key])]
        for key, value in {**self.policy['environment'], **startup['environment']}.items():
            argv += ['--env',key+'='+value]
        argv += [self.image, *[part for name in startup.get('service_unset_environment', []) for part in ('-u', name)],
            *startup['service_argv']]
        self.created = True  # Even an interrupted create must retain exact-name ownership.
        identifier = self.command(argv).strip()
        if re.fullmatch('[0-9a-f]{64}',identifier) is None:
            raise RuntimeError('benchmark control create lacks full container ID')
        self.container_id = identifier
        self.attachment = dict(profile=PROFILE, root=str(root.resolve()), container_id=identifier,
            name=self.name, image=self.image, owner=self.events.identity['runId'],
            environment=startup['environment'], aliases=aliases(self.contract),
            agent_view='read-only', registration_sha256=self.contract['registration_sha256'],
            root_identity=dict(device=root.stat().st_dev, inode=root.stat().st_ino),
            control_contract=dict(path=str(control_contract.resolve()), sha256=digest(control_contract)),
            receipt=str((self.output/'owner.json').resolve()))
        atomic_json(self.output/'owner.json',dict(attachment=self.attachment, state='prepared_not_started'))
        return self.attachment

    def start(self, timeout=30):
        if not self.created:
            self.prepare()
        if self.started:
            info = self.inspect()
            self.check_lifetime(info)
            if info['State'].get('Running') is not True and not self.completed(info):
                raise RuntimeError('logical-run benchmark supervisor exited; restart forbidden')
            if not info['State'].get('Running'):
                atomic_json(self.output/'natural-completion.json',dict(state=info['State'],
                    same_start=self.start_identity, epoch_files=self.epoch_evidence,
                    source_completion=self.contract['declaration']['startup']['completion']))
            return self.attachment
        self.started = True  # A failed start/readiness must never refill the epoch.
        self.command(['docker','start',self.container_id])
        started = time.monotonic()
        root = Path(self.attachment['root'])
        startup = self.contract['declaration']['startup']
        self.start_identity = None
        while True:
            info = self.inspect()
            if info['State'].get('Running') is not True:
                raise RuntimeError('original benchmark supervisor exited before readiness')
            state = info['State']
            identity = dict(pid=state.get('Pid'), started_at=state.get('StartedAt'))
            if type(identity['pid']) is not int or identity['pid'] <= 0 or not identity['started_at']:
                raise RuntimeError('benchmark supervisor start identity is unavailable')
            if self.start_identity is None:
                self.start_identity = identity
            elif identity != self.start_identity:
                raise RuntimeError('benchmark supervisor incarnation changed during readiness')
            ready = [root/path.lstrip('/') for path in startup['ready_files']]
            if all(path.is_file() and path.stat().st_size for path in ready):
                break
            if time.monotonic()-started >= timeout:
                raise TimeoutError('original benchmark supervisor readiness timed out')
            time.sleep(min(.05, max(0, timeout-(time.monotonic()-started))))
        self.epoch_evidence = {path:self.read_control(path) for path in startup.get('epoch_files', [])}
        atomic_json(self.output/'owner.json',dict(attachment=self.attachment, state=info['State'],
            same_start=self.start_identity, epoch_files=self.epoch_evidence,
            actual_service=dict(image=info.get('Image'),
                config={key:info.get('Config', {}).get(key) for key in ('Entrypoint','Cmd','User','WorkingDir')},
                resource_controls={key:info.get('HostConfig', {}).get(key) for key in ('NanoCpus','Memory','PidsLimit')}),
            readiness_elapsed_sec=time.monotonic()-started, logical_run_lifetime=True,
            scope='benchmark control outside agent filesystem and process checkpoint; physical payload remains retained'))
        return self.attachment

    def read_control(self, path):
        target = Path(self.attachment['root'])/path.lstrip('/')
        if target.is_symlink() or not target.is_file():
            raise RuntimeError('owned benchmark control evidence is absent or indirect')
        with target.open('rb') as stream:
            value = stream.read(129)
        if len(value) > 128:
            raise RuntimeError('owned benchmark control evidence exceeds bound')
        return value.decode('utf-8')

    def check_lifetime(self, info):
        state = info['State']
        if (info.get('RestartCount', 0) != 0 or state.get('StartedAt') != self.start_identity['started_at'] or
                state.get('Running') and state.get('Pid') != self.start_identity['pid'] or
                any(self.read_control(path) != value for path, value in self.epoch_evidence.items())):
            raise RuntimeError('logical-run benchmark supervisor identity/epoch changed')

    def completed(self, info):
        expected = self.contract['declaration']['startup']['completion']
        return info['State'].get('ExitCode') == expected['exit_code'] and self.read_control(expected['path']) == expected['text']

    def close(self):
        if not self.created:
            return
        info = self.inspect()
        lifetime_error = None
        if self.started and getattr(self, 'epoch_evidence', None) is not None:
            try:
                self.check_lifetime(info)
                if not info['State'].get('Running') and not self.completed(info):
                    raise RuntimeError('benchmark supervisor exited without source completion evidence')
            except Exception as error:
                lifetime_error = str(error)
        before = info['State']
        started = time.monotonic()
        if before.get('Running'):
            self.command(['docker','stop','--time','10',info['Id']],timeout=40)
        final = self.inspect()
        if final['State'].get('Running') is not False:
            raise RuntimeError('benchmark control stop left exact owner running')
        atomic_json(self.output/'cleanup.json',dict(container_id=info['Id'], before=before,
            after=final['State'], stop_elapsed_sec=time.monotonic()-started,
            lifetime_error=lifetime_error,
            graceful_exit=final['State'].get('ExitCode') == 0,
            note='Docker finite stop may escalate after grace; exit137 is not a graceful script exit'))
        self.command(['docker','rm',info['Id']])
        self.created = False
        if lifetime_error is not None:
            raise RuntimeError(lifetime_error)
