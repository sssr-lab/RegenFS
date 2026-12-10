#!/usr/bin/env python3
"""Pinned SWE-bench legacy preparation and isolated official patch scoring.

Preparation never runs Docker. Scoring is a separate explicit command, requires
an already-local immutable image and a caller-supplied candidate patch, and
never supplies gold/test records to the agent or measured workspace.
"""
import argparse
from dataclasses import fields
import importlib.metadata
import json
import math
import sys
import selectors
import signal
import time
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
import uuid

from materialize import CACHE, HERE, hash_file, materialize

LOCK_PATH = HERE / 'swe-harness-lock.json'


def official_modules():
    lock = json.loads(LOCK_PATH.read_text())
    distribution = importlib.metadata.distribution('swebench')
    if distribution.version != lock['release'].lstrip('v'):
        raise ValueError('installed SWE-bench version differs from the supplemental harness lock')
    installed = {str(path) for path in distribution.files if str(path).startswith('swebench/') and str(path).endswith('.py')}
    if installed != set(lock['package_python_sha256']):
        raise ValueError('installed official SWE-bench Python source set differs from locked wheel')
    for relative, expected in lock['package_python_sha256'].items():
        if hash_file(distribution.locate_file(relative)) != expected:
            raise ValueError('installed official SWE-bench source differs: ' + relative)
    from swebench.harness.constants import DOCKER_WORKDIR
    from swebench.harness.test_spec.test_spec import make_test_spec, TestSpec
    return lock, DOCKER_WORKDIR, make_test_spec, TestSpec


def validate_profile(profile):
    if not isinstance(profile, dict) or profile.get('basis') != 'our_explicit_experiment_profile_not_official_task_requirement':
        raise ValueError('SWE resources must be explicitly labeled as OUR experiment profile')
    from execution_contract import load_runner_contract
    defaults = load_runner_contract('swe-bench-verified')['defaults']
    profile = dict(profile)
    for key in ('cpus', 'memory_mb', 'storage_mb', 'agent_timeout_sec'):
        profile.setdefault(key, None)
    # The official CLI supplies its test timeout even though direct run_instance
    # defaults to None. No original SWE agent wall-clock budget is declared.
    if profile.get('verifier_timeout_sec') is None:
        profile['verifier_timeout_sec'] = defaults['scorer_timeout_sec']
    for key in ('cpus', 'memory_mb', 'storage_mb', 'gpus', 'pids_limit', 'agent_timeout_sec', 'verifier_timeout_sec'):
        value = profile.get(key)
        if value is not None and (type(value) not in (int, float) or not math.isfinite(value) or
                                  value < 0 or (value == 0 and key != 'gpus')):
            raise ValueError('SWE profile requires null or a positive finite number: ' + key)
    if profile.get('network') not in ('none', 'bridge'):
        raise ValueError('explicit SWE verifier network must be none or bridge')
    return profile


def private_record(metadata):
    """The materialized row bound to its recorded hash; needs no Parquet reader."""
    path = Path(metadata['private_official_record'])
    if hash_file(path) != metadata['private_official_record_sha256']:
        raise ValueError('private official record differs from materialized source')
    return json.loads(path.read_text())


def official_row(metadata):
    row = private_record(metadata)
    source = json.loads((HERE / 'source-lock.json').read_text())['sources']['swe-bench-verified']['artifact']
    archive = Path(metadata['source_artifact_path'])
    if hash_file(archive) != source['sha256']:
        raise ValueError('locked SWE Parquet source checksum differs')
    import pyarrow.parquet as parquet
    locked_rows = [entry for entry in parquet.read_table(archive).to_pylist() if entry['instance_id'] == row['instance_id']]
    if len(locked_rows) != 1 or locked_rows[0] != row:
        raise ValueError('private SWE gold/test/grading record differs from immutable official Parquet')
    if metadata['identity'] != 'swe-bench-verified:' + row['instance_id']:
        raise ValueError('SWE row/manifest identity mismatch')
    catalog = json.loads((HERE / 'catalog.json').read_text())
    pinned = next(item for item in catalog['tasks'] if item['identity'] == metadata['identity'])
    for key in ('repo', 'base_commit', 'environment_setup_commit', 'version'):
        expected = pinned.get({'repo': 'repository', 'version': 'project_version'}.get(key, key))
        if row[key] != expected:
            raise ValueError('private official record public metadata differs from pinned catalog: ' + key)
    import hashlib
    if hashlib.sha256(row['problem_statement'].encode()).hexdigest() != pinned['instruction_sha256']:
        raise ValueError('SWE public problem statement differs from pinned catalog')
    return row


def prepare(identity, output, profile, cache=CACHE, image_reference=None):
    profile = validate_profile(profile)
    if not identity.startswith('swe-bench-verified:'):
        raise ValueError('SWE adapter accepts only suite-qualified SWE Verified identities')
    lock, workdir, make_spec, _ = official_modules()
    metadata = materialize(identity, output, cache=cache, offline=True)
    record = Path(metadata['private_verifier_dir']) / 'official-record.json'
    source = json.loads((HERE / 'source-lock.json').read_text())['sources']['swe-bench-verified']['artifact']
    metadata.update(private_official_record=str(record), private_official_record_sha256=hash_file(record),
                    source_artifact_path=str((Path(cache)/source['cache_filename']).resolve()))
    row = official_row(metadata)
    # Official env-script discovery can fetch small repository dependency definitions.
    # It does not execute their scripts, build/pull images or invoke any agent.
    spec = make_spec(row, namespace='swebench', arch='x86_64')
    private = record.parent
    private.chmod(0o700)
    (private / 'official-eval.sh').write_text(spec.eval_script)
    (private / 'official-eval.sh').chmod(0o600)
    record.chmod(0o600)
    metadata.update(declared_workdir=workdir, environment_dir=None, scorer_python=sys.executable,
                    original_verifier_entry_sha256=hash_file(private / 'official-eval.sh'),
                    original_declared_resources=None, declared_resources=None,
                    experimental_resource_profile=profile,
                    verifier_timeout_sec=profile['verifier_timeout_sec'],
                    official_image_reference=spec.instance_image_key,
                    image_reference=image_reference or spec.instance_image_key,
                    image_digest=None, image_local_verified=False,
                    private_eval_script=str(private / 'official-eval.sh'),
                    private_eval_script_sha256=hash_file(private / 'official-eval.sh'),
                    swe_harness_lock_sha256=hash_file(LOCK_PATH),
                    scoring_contract={'kind':'swe_official_harness', 'adapter_status':'implemented_shape_runtime_unvalidated',
                                      'workdir':workdir, 'prediction':'candidate git patch against pinned base_commit',
                                      'grader':'unchanged official run_instance and get_eval_report',
                                      'stages':[], 'environment_names':[]},
                    execution_gates=['local_immutable_image_and_base_commit_not_validated',
                                     'our_resource_profile_native_acceptance_pending',
                                     'shared_live_swe_dispatch_and_native_acceptance_pending',
                                     'official_positive_negative_scoring_not_exercised'],
                    formal_qualified=False, runtime_status='prepared_source_only')
    Path(metadata['task_manifest_path']).write_text(json.dumps(metadata, indent=2)+'\n')
    return metadata


def bounded_git(argv, environment, *, timeout_s=30, output_limit_bytes=64 * 1024 * 1024):
    process = subprocess.Popen(argv, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ, 'stdout')
    selector.register(process.stderr, selectors.EVENT_READ, 'stderr')
    output, errors = bytearray(), bytearray()
    deadline = time.monotonic() + timeout_s
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('bounded SWE patch export exceeded timeout')
            for key, _ in selector.select(remaining):
                block = os.read(key.fd, 65536)
                if not block:
                    selector.unregister(key.fileobj)
                    continue
                if key.data == 'stdout':
                    output.extend(block)
                    if len(output) > output_limit_bytes:
                        raise ValueError('SWE candidate patch export exceeds explicit size cap')
                elif len(errors) < 8192:
                    errors.extend(block[:8192-len(errors)])
        code = process.wait(timeout=max(0.01, deadline-time.monotonic()))
        if code:
            raise ValueError('SWE isolated git export failed: ' + errors.decode('utf-8',errors='replace')[-2000:])
        return bytes(output)
    finally:
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except PermissionError:
                process.kill()
            process.wait(timeout=5)
        selector.close()
        process.stdout.close(); process.stderr.close()


TASK_ENVIRONMENT_KEYS = {'HOME', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'CARGO_HOME',
                         'RUSTUP_HOME', 'PIP_CACHE_DIR', 'NPM_CONFIG_CACHE', 'npm_config_cache',
                         'GOCACHE', 'GOPATH', 'UV_CACHE_DIR'}


def submission_contract(metadata, layout, *, image_id=None):
    """Resolve only prepare-sealed managed views, never caller exclusion lists.

    The receipt reference comes from the validated run specification, outside
    the candidate workspace. Its exact bytes bind the base image and public
    namespace. A name such as .agentsfs-state alone grants no exclusion.
    """
    if layout is None:
        return None, []
    if not isinstance(layout, dict):
        raise ValueError('SWE submission layout requires a preparation receipt')
    binding = layout.get('preparation_receipt', {})
    path = Path(binding.get('path', ''))
    if path.is_symlink() or not path.is_file() or hash_file(path) != binding.get('sha256'):
        raise ValueError('SWE submission preparation receipt identity differs')
    receipt = json.loads(path.read_text())
    if metadata.get('identity') is not None:
        manifest_ref = layout.get('task_manifest', {})
        manifest = Path(manifest_ref.get('path', ''))
        if (layout.get('task_identity') != metadata['identity'] or manifest.is_symlink() or
                not manifest.is_file() or hash_file(manifest) != manifest_ref.get('sha256') or
                json.loads(manifest.read_text()) != metadata):
            raise ValueError('SWE submission task manifest/source identity differs from preparation receipt context')
    state = layout.get('task_state')
    base = layout.get('base_image_id')
    home_profile = {'id':'workspace-home-alias-v1','backing_root':'.agentsfs-state'}
    common_install = {'schema_version':1,'paths':['/usr/local']}
    profile = receipt.get('sandbox', {}).get('task_state_profile')
    common = (profile == dict(home_profile, install_roots=common_install) and
              type(profile['install_roots']['schema_version']) is int)
    if (not re.fullmatch(r'sha256:[0-9a-f]{64}', base or '') or
            image_id is not None and base != image_id or
            not isinstance(state, dict) or receipt.get('task_state') != state or
            receipt.get('sandbox', {}).get('task_state') != state or
            (profile != home_profile and not common) or
            state.get('workdir') != metadata.get('declared_workdir') or
            receipt.get('sandbox', {}).get('workdir') != metadata.get('declared_workdir') or
            receipt.get('scoring_image_id') != base or
            receipt.get('base_execution_contract_preserved') is not True or
            receipt.get('rootfs_provenance', {}).get('complete_base_prefix_verified') is not True):
        raise ValueError('SWE submission layout differs from sealed preparation receipt')
    if state.get('id') != 'workspace-home-alias-v1' or state.get('backing_root') != '.agentsfs-state':
        raise ValueError('SWE submission layout has unsupported managed state profile')
    if common:
        managed = state.get('managed_paths')
        if (state.get('install_roots') != common_install or
                type(state['install_roots']['schema_version']) is not int or
                not isinstance(managed, dict) or managed.get('/usr/local') != '.agentsfs-state/install-0'):
            raise ValueError('SWE submission receipt has unsupported common install mapping')
    elif 'install_roots' in state:
        raise ValueError('SWE submission receipt has undeclared install mapping')
    environment = state.get('environment')
    if (not isinstance(environment, dict) or 'HOME' not in environment or set(environment) - TASK_ENVIRONMENT_KEYS or
            any(not isinstance(value, str) or not value.startswith('/') or
                str(PurePosixPath(value)) != value or '..' in PurePosixPath(value).parts for value in environment.values())):
        raise ValueError('SWE submission receipt has invalid task environment')
    workdir = PurePosixPath(state['workdir'])
    excluded = []
    install_seen = False
    for row in state.get('roots', []):
        alias, relative = PurePosixPath(row['path']), PurePosixPath(row['relative'])
        install = common and row == {'path':'/usr/local','relative':'.agentsfs-state/install-0'}
        install_seen |= install
        if (not alias.is_absolute() or str(alias) != row['path'] or '..' in alias.parts or
                alias == PurePosixPath('/') or alias == workdir or alias in workdir.parents or workdir in alias.parents or
                any(alias == PurePosixPath(value) or PurePosixPath(value) in alias.parents for value in ('/tests', '/logs', '/run', '/dev', '/tmp', '/var/tmp', '/pi-session', '/pi-control', '/pi-runtime')) or
                relative.is_absolute() or len(relative.parts) != 2 or relative.parts[0] != '.agentsfs-state' or
                (not install and not re.fullmatch(r'home|root-[0-9]+', relative.parts[1])) or str(relative) != row['relative'] or
                (not install and row['path'] not in environment.values())):
            raise ValueError('SWE submission receipt has unconfined managed root')
        excluded.append(str(relative))
    if common and not install_seen:
        raise ValueError('SWE submission receipt lacks common install root')
    aliases = state.get('temporary_aliases', {})
    temporary = receipt.get('sandbox', {}).get('temporary_state_profile', {})
    temporary_root = PurePosixPath(temporary.get('backing_root', ''))
    if (temporary.get('id') != 'workspace-temp-alias-v1' or temporary.get('base_image_id') != base or
            temporary_root.is_absolute() or '..' in temporary_root.parts or temporary_root.name != '.agentsfs-tmp' or
            str(temporary_root) != temporary.get('backing_root') or
            aliases != {'/tmp': str(temporary_root / 'tmp'), '/var/tmp': str(temporary_root / 'var-tmp')}):
        raise ValueError('SWE submission receipt has unregistered temporary views')
    excluded.extend(aliases.values())
    if len(excluded) != len(set(excluded)):
        raise ValueError('SWE submission receipt has duplicate managed roots')
    return receipt, sorted(excluded)


def scoring_environment(metadata, layout, declared, image):
    receipt, _ = submission_contract(metadata, layout, image_id=image.id)
    if declared is None:
        return None
    if receipt is None or not isinstance(declared, dict):
        raise ValueError('SWE scorer environment requires a sealed public layout')
    allowed = dict(layout['task_state']['environment'])
    workspace_bin = receipt.get('workspace_bin')
    if workspace_bin is not None:
        paths = [row.split('=', 1)[1] for row in image.attrs['Config'].get('Env', []) if row.startswith('PATH=')]
        if (len(paths) != 1 or workspace_bin.get('original_path') != paths[0] or
                workspace_bin.get('path') != paths[0] + ':' + metadata['declared_workdir'] + '/.local/bin'):
            raise ValueError('SWE scorer PATH differs from original image and prepared workspace bin')
        allowed['PATH'] = workspace_bin['path']
    if set(declared) - allowed.keys() or any(value != allowed[key] for key, value in declared.items()):
        raise ValueError('SWE scorer accepts only sealed public task environment values')
    return dict(declared)


def export_candidate_patch(metadata, workspace, destination, *, submission_layout=None, native_root_excludes=None, timeout_s=30, max_patch_bytes=64 * 1024 * 1024):
    """Full tracked + nonignored-new binary patch using an isolated Git index.

    Candidate .git/config, hooks, filter definitions and system/global config are
    never used. Original object data is read through an alternate, while all new
    index/object writes go to a private temporary Git directory. The measured
    workspace and original index/object database remain unchanged.
    """
    row = official_row(metadata)
    # The canonical head is the base, or the official setup commit the agent started from.
    start = (metadata.get('public_source_baseline') or {}).get('canonical_head') or row['base_commit']
    receipt, excluded = submission_contract(metadata, submission_layout)
    workspace, destination = Path(workspace).resolve(strict=True), Path(destination).resolve()
    if destination == workspace or workspace in destination.parents:
        raise ValueError('candidate patch must remain outside measured workspace')
    if submission_layout is not None:
        references = [submission_layout['preparation_receipt'], submission_layout.get('task_manifest', {})]
        if any(Path(reference['path']).resolve().is_relative_to(workspace) for reference in references if reference):
            raise ValueError('SWE submission preparation receipt must remain outside measured workspace')
    native_excluded = [] if native_root_excludes is None else native_root_excludes
    if (not isinstance(native_excluded, list) or any(not isinstance(name, str) or not name or
            Path(name).name != name or name in ('.', '..') or any(c in name for c in '*?[]') or
            not (name.startswith('@') or name == '.branchfs_ctl') for name in native_excluded) or
            len(set(native_excluded)) != len(native_excluded)):
        raise ValueError('native submission exclusions must be literal reserved direct-root names')
    # This separate driver projection cannot expand the sealed managed layout.
    # Check pinned source for both sets before any omission enters Git's index.
    original_git = workspace / '.git'
    if not original_git.is_dir() or original_git.is_symlink() or (original_git/'objects').is_symlink():
        raise ValueError('SWE exporter requires a local nonsymlink Git object directory')
    environment = {key:value for key,value in os.environ.items() if not key.startswith('GIT_')}
    environment.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null')
    deadline = time.monotonic()+timeout_s
    def run(argv, limit=1024*1024):
        return bounded_git(argv,environment,timeout_s=max(0.01,deadline-time.monotonic()),output_limit_bytes=limit)
    with tempfile.TemporaryDirectory(prefix='swe-patch-index-') as directory:
        git_dir=Path(directory)/'git'
        run(['git','init','--bare',str(git_dir)])
        environment['GIT_ALTERNATE_OBJECT_DIRECTORIES']=json.dumps(str((original_git/'objects').resolve()))
        argv=['git','-C',str(workspace),'-c','core.fsmonitor=false','-c','core.hooksPath=/dev/null','-c','core.attributesFile=/dev/null',
              '-c','core.fileMode=true','-c','core.bare=false','--git-dir='+str(git_dir),'--work-tree='+str(workspace)]
        run(argv+['read-tree',start])
        for relative in [*excluded, *native_excluded]:
            # Refuse to turn any pinned project file into an omission. Even a
            # prepared namespace cannot override the immutable source oracle.
            tracked = run(argv+['ls-tree','-r','--name-only','-z',start,'--',relative])
            if tracked:
                raise ValueError('managed submission root overlaps pinned project source: ' + relative)
            path = workspace / relative
            for parent in (path, *path.parents):
                if parent == workspace:
                    break
                if parent.is_symlink():
                    raise ValueError('managed submission root has a symlink backing path')
            if relative in excluded and path.exists() and not path.is_dir():
                raise ValueError('managed submission backing root must be a directory')
        pathspec = ['.', *[':(top,exclude,literal)' + relative for relative in [*excluded, *native_excluded]]]
        run(argv+['add','-A','--',*pathspec])
        data=run(argv+['diff','--cached','--no-ext-diff','--no-textconv','--binary','--src-prefix=a/','--dst-prefix=b/',start,'--'],limit=max_patch_bytes)
    destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_bytes(data);destination.chmod(0o600)
    return {'path':str(destination),'sha256':hash_file(destination),'bytes':len(data),
            'scope':'tracked_and_nonignored_new_files_against_canonical_head','canonical_head':start,
            'timeout_s':timeout_s,'max_patch_bytes':max_patch_bytes,'source_workspace_modified':False,
            'excluded_managed_roots':excluded, 'excluded_native_roots':native_excluded,
            'preparation_receipt_sha256':submission_layout['preparation_receipt']['sha256'] if receipt else None}


# Backward-compatible function spelling for callers from the source-only phase.
export_tracked_patch = export_candidate_patch


class LocalImages:
    def __init__(self, images, allowed_id):
        self.images, self.allowed_id = images, allowed_id
    def get(self, reference):
        if reference != self.allowed_id:
            raise ValueError('official scorer requested a different image identity')
        return self.images.get(reference)
    def pull(self, *args, **kwargs):
        raise ValueError('SWE scoring cannot pull images; prepare an immutable local image separately')
    def build(self, *args, **kwargs):
        raise ValueError('SWE scoring cannot build images')


class EvidenceBoundContainer:
    def __init__(self, container, workdir, base_commit, evidence):
        self.container, self.workdir, self.base_commit, self.evidence = container, workdir, base_commit, evidence
    def __getattr__(self, key):
        return getattr(self.container, key)
    def start(self):
        self.container.start()
        common=['git','-c','core.fileMode=true','-c','core.fsmonitor=false','-c','core.hooksPath=/dev/null']
        def probe(arguments):
            return self.container.exec_run(common+arguments,workdir=self.workdir,user='root')
        head=probe(['rev-parse','HEAD'])
        actual=head.output.decode('utf-8').strip()
        actual_tree=probe(['rev-parse','HEAD^{tree}'])
        expected_tree=probe(['rev-parse',self.base_commit+'^{tree}'])
        tree=actual_tree.output.decode('utf-8').strip()
        expected=expected_tree.output.decode('utf-8').strip()
        status=probe(['status','--porcelain=v1','--untracked-files=all'])
        index=probe(['diff','--cached','--quiet','--no-ext-diff','--no-textconv','HEAD','--'])
        working=probe(['diff','--quiet','--no-ext-diff','--no-textconv','HEAD','--'])
        clean=status.exit_code == 0 and not status.output.strip() and index.exit_code == 0 and working.exit_code == 0
        verified=all(result.exit_code == 0 for result in (head,actual_tree,expected_tree)) and bool(re.fullmatch(r'[0-9a-f]{40}',actual)) and bool(re.fullmatch(r'[0-9a-f]{40}',tree)) and tree == expected and clean
        self.evidence.update(image_base_commit_observed=actual,image_expected_base_commit=self.base_commit,
                             image_actual_head_tree=tree,image_expected_base_tree=expected,
                             image_base_commit_identity_equal=actual == self.base_commit,
                             image_base_commit_verified=actual == self.base_commit and verified,
                             image_worktree_and_index_clean=clean,image_source_tree_verified=verified,
                             validation_contract='canonical head (pinned base, or its official SWE-bench setup commit) + exact Git tree + clean working/index/untracked state')
        if not verified:
            raise ValueError('fresh official image source tree differs from the canonical head or working/index state is dirty')



class OwnedContainers:
    def __init__(self, containers, image_id, profile, expected_name, workdir, base_commit, public_environment=None):
        self.containers, self.image_id, self.profile, self.expected_name = containers, image_id, profile, expected_name
        self.created = []
        self.public_environment = public_environment
        self.workdir, self.base_commit, self.evidence = workdir, base_commit, {}
    def create(self, **kwargs):
        if kwargs.get('image') != self.image_id or kwargs.get('name') != self.expected_name:
            raise ValueError('official scorer container ownership/image differs')
        kwargs.update(labels={'agentsfs.scorer':'swe-official','agentsfs.scoring_container':self.expected_name},
                      network_mode=self.profile['network'])
        for source, destination, factor in (('cpus', 'nano_cpus', 1_000_000_000),
                                             ('memory_mb', 'mem_limit', 1024 * 1024),
                                             ('pids_limit', 'pids_limit', 1)):
            value = self.profile.get(source)
            if value is not None:
                kwargs[destination] = int(value * factor)
        if self.public_environment is not None:
            original = kwargs.get('environment') or {}
            if isinstance(original, list):
                original = dict(value.split('=', 1) for value in original)
            kwargs['environment'] = {**original, **self.public_environment}
        container = self.containers.create(**kwargs)
        self.created.append(container.id)
        return EvidenceBoundContainer(container,self.workdir,self.base_commit,self.evidence)


class LocalOwnedClient:
    def __init__(self, client, image_id, profile, name, workdir, base_commit, public_environment=None):
        self.images = LocalImages(client.images, image_id)
        self.containers = OwnedContainers(client.containers, image_id, profile, name, workdir, base_commit, public_environment)
        self.api = client.api


def score(task_manifest, candidate_patch, image_id, output, *, client=None, summary_output=None, public_layout=None, public_environment=None):
    """Explicit official evaluation; this function is never called by preparation."""
    metadata = json.loads(Path(task_manifest).read_text())
    profile = validate_profile(metadata['experimental_resource_profile'])
    lock, workdir, make_spec, spec_type = official_modules()
    if metadata.get('swe_harness_lock_sha256') != hash_file(LOCK_PATH) or metadata.get('declared_workdir') != workdir:
        raise ValueError('SWE manifest official harness/workdir binding differs')
    row = official_row(metadata)
    candidate = Path(candidate_patch).resolve(strict=True)
    private = Path(metadata['private_verifier_dir']).resolve(strict=True)
    if candidate == private or private in candidate.parents:
        raise ValueError('candidate patch cannot be a private official/gold record')
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
        raise ValueError('SWE scoring requires an already-local immutable sha256 image ID')
    spec = make_spec(row, namespace='swebench', arch='x86_64')
    import hashlib
    if hashlib.sha256(spec.eval_script.encode()).hexdigest() != metadata['private_eval_script_sha256']:
        raise ValueError('official generated eval script differs from prepared private script')
    output = Path(output).resolve()
    if output.exists() and any(output.iterdir()):
        raise FileExistsError('SWE scoring output must be fresh; official report cache reuse is prohibited')
    output.mkdir(parents=True, exist_ok=True); output.chmod(0o700)
    if client is None:
        import docker
        client = docker.from_env()
    image = client.images.get(image_id)
    if image.id != image_id:
        raise ValueError('local SWE image identity mismatch')
    public_environment = scoring_environment(metadata, public_layout, public_environment, image)
    # A subclass only fixes transport image identity; all official generated
    # scripts, test lists, parser/grader and run_instance remain unchanged.
    class ImmutableSpec(spec_type):
        @property
        def instance_image_key(self):
            return image_id
    bound = ImmutableSpec(**{field.name:getattr(spec,field.name) for field in fields(spec_type)})
    run_id = 'agentsfs-' + uuid.uuid4().hex
    name = bound.get_instance_container_name(run_id)
    canonical = (metadata.get('public_source_baseline') or {}).get('canonical_head') or row['base_commit']
    owned = LocalOwnedClient(client,image_id,profile,name,workdir,canonical,public_environment)
    prediction = {'instance_id':row['instance_id'],'model_name_or_path':'agentsfs-candidate','model_patch':candidate.read_text()}
    candidate_copy = output / 'candidate.diff'
    candidate_copy.write_text(prediction['model_patch']); candidate_copy.chmod(0o600)
    from swebench.harness.run_evaluation import run_instance
    previous = Path.cwd()
    summary = {'identity':metadata['identity'],'kind':'official SWE isolated candidate patch scoring',
               'status':'infrastructure_error','reward':None,'qualified':False,'grader_execution':'infrastructure_error',
               'image_id':image_id,'workdir':workdir,
               'resources':profile,'storage_quota_enforced':False,'run_id':run_id,
               'candidate_patch_sha256':hash_file(candidate_copy),'source_workspace_mounted':False,
               'formal_qualified':False,'swe_harness_lock_sha256':hash_file(LOCK_PATH)}
    summary_path = Path(summary_output).resolve() if summary_output else output/'result.json'
    summary.update(container_name=name, ownership_labels={'agentsfs.scorer':'swe-official','agentsfs.scoring_container':name},
                   verifier_workspace=None, phase='private_official_SWE_patch_evaluation_outside_measured_workspace')
    if public_environment is not None:
        summary['public_execution_environment'] = public_environment
    summary_path.write_text(json.dumps(summary,indent=2)+'\n')
    summary_path.chmod(0o600)
    try:
        os.chdir(output)
        outcome = run_instance(bound,prediction,False,False,owned,run_id,
                               timeout=profile['verifier_timeout_sec'],rewrite_reports=False)
        report = output / 'logs/run_evaluation' / run_id / 'agentsfs-candidate' / row['instance_id'] / 'report.json'
        cleanup_ok = True
        import docker
        for identifier in owned.containers.created:
            try:
                client.containers.get(identifier)
                cleanup_ok = False
            except docker.errors.NotFound:
                pass
            except Exception as error:
                cleanup_ok = False
                summary.setdefault('cleanup_errors', []).append(type(error).__name__)
        summary.update(official_outcome=outcome,container_removed=cleanup_ok,
                       owned_container_ids=owned.containers.created,official_report_path=str(report),
                       image_base_commit_evidence=owned.containers.evidence)
        if outcome.get('completed') is True and report.is_file() and owned.containers.evidence.get('image_source_tree_verified') is True:
            original_report = json.loads(report.read_text())[row['instance_id']]
            if not isinstance(original_report.get('resolved'),bool) or original_report['resolved'] != outcome.get('resolved'):
                raise ValueError('official report/outcome resolved binding differs')
            summary.update(status='passed' if original_report['resolved'] else 'failed',
                           reward=1 if original_report['resolved'] else 0, qualified=True, grader_execution='completed',
                           task_success=original_report['resolved'], task_success_basis='original SWE resolved report',
                           official_report_sha256=hash_file(report))
    finally:
        os.chdir(previous)
        (output/'result.json').write_text(json.dumps(summary,indent=2)+'\n')
        summary_path.write_text(json.dumps(summary,indent=2)+'\n')
    return summary


def verify_workspace(task_manifest, workspace, image_id, output_parent, network, *, public_layout=None, public_environment=None, native_root_excludes=None):
    metadata = json.loads(Path(task_manifest).read_text())
    if metadata['experimental_resource_profile']['network'] != network:
        raise ValueError('SWE explicit verifier network differs from prepared OUR profile')
    submission_contract(metadata, public_layout, image_id=image_id)
    Path(output_parent).mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix='verify-',dir=Path(output_parent).resolve()))
    root.chmod(0o700)
    exported = export_candidate_patch(metadata,workspace,root/'candidate.diff',submission_layout=public_layout,
                                    **({'native_root_excludes':native_root_excludes} if native_root_excludes is not None else {}))
    result = score(task_manifest,exported['path'],image_id,root/'official-score',summary_output=root/'result.json',
                   public_layout=public_layout,public_environment=public_environment)
    result.update(source_workspace=str(Path(workspace).resolve()),patch_export=exported,run_dir=str(root),
                  original_verifier_entry_sha256=metadata['private_eval_script_sha256'])
    (root/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command',required=True)
    prep = sub.add_parser('prepare')
    prep.add_argument('--task',required=True); prep.add_argument('--output',type=Path,required=True)
    prep.add_argument('--profile',type=Path,required=True); prep.add_argument('--cache',type=Path,default=CACHE)
    prep.add_argument('--image-reference')
    evaluate = sub.add_parser('score')
    evaluate.add_argument('--task-manifest',type=Path,required=True);evaluate.add_argument('--candidate-patch',type=Path,required=True)
    evaluate.add_argument('--image-id',required=True);evaluate.add_argument('--output',type=Path,required=True)
    evaluate.add_argument('--summary-output',type=Path)
    workspace_eval=sub.add_parser('verify-workspace')
    workspace_eval.add_argument('--task-manifest',type=Path,required=True);workspace_eval.add_argument('--workspace',type=Path,required=True)
    workspace_eval.add_argument('--image-id',required=True);workspace_eval.add_argument('--output-parent',type=Path,required=True)
    workspace_eval.add_argument('--network',choices=('none','bridge'),required=True)
    workspace_eval.add_argument('--public-layout',type=Path)
    workspace_eval.add_argument('--native-root-excludes',type=Path)
    workspace_eval.add_argument('--public-environment',type=Path)
    args=parser.parse_args()
    if args.command=='prepare':
        result=prepare(args.task,args.output,json.loads(args.profile.read_text()),args.cache,args.image_reference)
    elif args.command=='score':
        result=score(args.task_manifest,args.candidate_patch,args.image_id,args.output,summary_output=args.summary_output)
    else:
        result=verify_workspace(args.task_manifest,args.workspace,args.image_id,args.output_parent,args.network,
                                native_root_excludes=json.loads(args.native_root_excludes.read_text()) if args.native_root_excludes else None,
                                public_layout=json.loads(args.public_layout.read_text()) if args.public_layout else None,
                                public_environment=json.loads(args.public_environment.read_text()) if args.public_environment else None)
    print(json.dumps(result,sort_keys=True))
    return 0 if args.command=='prepare' or result['status']=='passed' else 1


if __name__=='__main__':
    raise SystemExit(main())
