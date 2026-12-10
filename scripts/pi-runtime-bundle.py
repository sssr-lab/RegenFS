#!/usr/bin/env python3
"""Export/restore an isolated Pi source stage, without copying host node_modules.

Restore requires a nonexistent destination. It creates no commits, changes no
existing checkout, and restores exact public source objects from Git bundles.
"""
import argparse
import configparser
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
# The pinned baseline repair stacks. A stack's files are its series
# and the git format-patch files that series lists; patch_series.series_paths
# rejects a patch the series does not list, so no patch name is pinned here.
REPAIR_STACKS = ('branchfs', 'contextfs')
REPAIR_PATCH = re.compile(r'\d{4}-[A-Za-z0-9][A-Za-z0-9._-]*\.patch')
# Policy1 remains readable for immutable historical jobs. New stages require a
# clean policy2 base, never an overlay that leaves retired sources underneath.
SOURCE_BUNDLE_POLICY = 2
SHARED_TRACE = {'resource_metrics', 'storage_metrics', 'capture_common', 'auditor_http',
                'native_policy', 'sandbox_identity', 'temporary_workspace', 'tool_boundary', 'tool_rejections'}
SHARED_TRACE_TESTS = {'test_metrics.py','test_whole_guest_metrics.py','test_prepare_temporary_image.py',
                      'test_temporary_workspace.py','temporary_seed_fixture.py','test_recovery_copy_symlinks.py','test_recovery_task_hooks.py',
                      'test_swe_pytest_recovery_hook.py','test_swe_workspace_temp_preparation.py'}
PUBLIC_PI_CONFIGS = ('runtime.lock.json', 'source-packages.lock.json', 'README.md',
                     'agentsfs.example.json', 'crab.example.json',
                     'registered-recovery.template.json', 'registered-recovery-experiment.template.json',
                     'contextfs-registered.example.json', 'crab-registered.example.json')

# Exact public data only. Never sweep evaluation specs or user credentials.
PUBLIC_EXECUTION_CONFIGS = (
    'evaluation/default.template.json',
    'evaluation/original-runners.lock.json',
    'evaluation/swe-runtime.lock.json',
    'evaluation/swe-runtime.requirements.lock',
    'evaluation/public-contract-source/swe-docker_build.py.txt',
    'evaluation/public-contract-source/swe-run_evaluation.py.txt',
    'evaluation/public-contract-source/marathon-ci-replay-agent.py.txt',
    'evaluation/public-contract-source/marathon-ci-run-grader.yml.txt',
    'evaluation/public-contract-source/frontier-LICENSE.txt',
    'evaluation/public-contract-source/frontier-environments-docker-docker-compose-base.yaml.txt',
    'evaluation/public-contract-source/frontier-environments-docker-docker-compose-build.yaml.txt',
    'evaluation/public-contract-source/frontier-environments-docker-docker-compose-no-network.yaml.txt',
    'evaluation/public-contract-source/frontier-environments-docker-docker.py.txt',
    'evaluation/public-contract-source/frontier-models-task-config.py.txt',
    'evaluation/public-contract-source/frontier-trial-trial.py.txt',
    'evaluation/public-contract-source/marathon-LICENSE.txt',
    'evaluation/public-contract-source/marathon-__init__.py.txt',
    'evaluation/public-contract-source/marathon-aggregator.py.txt',
    'evaluation/public-contract-source/marathon-config.py.txt',
    'evaluation/public-contract-source/marathon-docker-compose-build.yaml.txt',
    'evaluation/public-contract-source/marathon-docker-compose-no-network.yaml.txt',
    'evaluation/public-contract-source/marathon-docker.py.txt',
    'evaluation/public-contract-source/marathon-factory.py.txt',
    'evaluation/public-contract-source/marathon-multi_stage.py.txt',
    'evaluation/public-contract-source/marathon-trial.py.txt',
    'evaluation/public-contract-source/tb-LICENSE.txt',
    'evaluation/public-contract-source/tb-__init__.py.txt',
    'evaluation/public-contract-source/tb-docker-compose-build.yaml.txt',
    'evaluation/public-contract-source/tb-docker-compose-no-network.yaml.txt',
    'evaluation/public-contract-source/tb-docker.py.txt',
    'evaluation/public-contract-source/tb-harbor-config.py.txt',
    'evaluation/public-contract-source/tb-trial.py.txt',
    'evaluation/public-contract-source/tb-definition.py.txt',
    'evaluation/public-contract-source/tb-trial-config.py.txt',
    'evaluation/public-contract-source/tb-docker-compose-prebuilt.yaml.txt',
    'evaluation/public-contract-source/marathon-definition.py.txt',
    'evaluation/public-contract-source/marathon-trial-config.py.txt',
    'evaluation/public-contract-source/marathon-docker-compose-prebuilt.yaml.txt',
    'evaluation/public-contract-source/frontier-trial-config.py.txt',
    'evaluation/public-contract-source/frontier-docker-compose-prebuilt.yaml.txt',
)


# Public project layout and Linux source inputs are an explicit transfer closure.
PROJECT_SOURCE_FILES = (
    'debian13-qemu/experiment-guest-init.py',
    'debian13-qemu/eval-disk-guest.py',
    'debian13-qemu/experiment-vm.py',
    'debian13-qemu/eval-disk.py',
    'debian13-qemu/vm-env.sh',
    'debian13-qemu/resource-profile.sh',
    'debian13-qemu/start.sh',
    'debian13-qemu/stop.sh',
    'debian13-qemu/ssh-vm.sh',
    'DEV.md',
    'baseline/manifest.json',
    'baseline/patch-workflow.md',
    'baseline/deltafs/README.md',
    'patches/README.md',
    'scripts/export-linux-patches.sh',
    'scripts/provision-kernel-vm.sh',
    'scripts/apply-patches.py',
    'scripts/patch_series.py',
    'scripts/check-setup.py',
    'scripts/original-graders.py',
    'scripts/tests/test_apply_patches.py',
    'scripts/tests/test_check_setup.py',
    'scripts/tests/test_pi_entrypoints.py',
    'scripts/tests/test_pi_runtime_bundle.py',
    'patches/linux/agentsfs/.gitkeep',
)
# Old names are deletion-only: exact base-owned bytes may be removed, never written.
MIGRATED_SOURCE_PATHS = frozenset((
    'configs/pi/branchfs.lock.json',
    'configs/pi/branchfs-patched.lock.json',
    'benchmark/harness/methods/branchfs_patched.py',
    'benchmark/harness/fixtures/branchfs_patched_native.py',
    'benchmark/harness/tests/test_pi_branchfs_patched.py',
    'configs/pi/branchfs-fixed-candidate.lock.json',
    'benchmark/harness/methods/branchfs_candidate.py',
    'benchmark/harness/fixtures/branchfs_candidate_native.py',
    'benchmark/harness/tests/test_pi_branchfs_candidate.py',
    'patches/branchfs-fixed-candidate/0001-preserve-owned-metadata.patch',
    'patches/branchfs-fixed-candidate/0002-publish-coherent-namespace.patch',
    'patches/branchfs-fixed-candidate/series',
    'patches/baseline/linux/001-overlayfs-checkpoint-restore-hot-switch.patch',
    'patches/agentsfs/linux/.gitkeep',
    'patches/agentsfs/linux/0001-feat-overlayfs-add-dynamic-sidecar-routing-and-owner.patch',
    'patches/agentsfs/linux/0002-feat-overlayfs-support-lower-deltas-and-persistent-c.patch',
    'patches/agentsfs/linux/0003-fix-overlayfs-invalidate-discarded-sidecar-ranges-on.patch',
    'patches/agentsfs/linux/0004-feat-overlayfs-replace-watch-registration-with-unifi.patch',
    'patches/agentsfs/linux/0005-feat-overlayfs-add-durable-recovery-descriptor-expor.patch',
    'patches/agentsfs/linux/0006-feat-overlayfs-add-interval-lifecycle-with-safe-publ.patch',
    'patches/agentsfs/linux/0007-feat-overlayfs-pre-publication-birth-evidence-and-ag.patch',
    'patches/agentsfs/linux/0008-feat-overlayfs-add-manifest-registry-and-indexed-evi.patch',
    'patches/agentsfs/linux/0009-refactor-overlayfs-drop-version-markers-from-evidenc.patch',
    'patches/agentsfs/linux/0010-fix-overlayfs-merge-sidecar-directory-streams-consis.patch',
))


def source_policy(manifest):
    policy = manifest.get('source_bundle_policy', 1)
    if type(policy) is not int or policy not in (1, 2):
        raise ValueError('unsupported source bundle policy')
    return policy


def validate_clean_files(names, gitmodules):
    """Policy2 owns a clean source tree, not an overlay over retired code."""
    for name in names:
        path = Path(name)
        if name.startswith(('pi/', '.git/', 'baseline/branchfs/', 'baseline/contextfs/', 'baseline/crab/', 'baseline/deltabox/')):
            continue  # Public pinned trees are checked by verify_sources, never rewritten.
        if (name.startswith(('openclaw/', 'configs/openclaw/', 'patches/baseline/openclaw/', 'patches/agentsfs/openclaw/'))
                or name in ('agentfs/scripts/start.sh','agentfs/scripts/on-turn-end.sh','scripts/create-harness-snapshot.py')
                or ('openclaw' in path.name.lower() and path.suffix in ('.py', '.sh', '.mjs', '.cjs', '.ts', '.json'))
                or path.name in ('candidate-build-contract.py', 'runtime-platform.py', 'snapshot-harness.sh',
                                 'mock-sidecar-llm.py', 'run-qemu-task.sh', 'run-vm-tmux.sh', 'benchmark-monitor.py',
                                 'capture-plugin.cjs', 'native_argument_binding_fixture.mjs',
                                 'native-goal-pending-worker.mts', 'native_transport_equivalence_fixture.mts',
                                 'pytest-dev__pytest-6197.tool-boundary-acceptance.py',
                                 'pytest-dev__pytest-6197.workspace-temp-acceptance.py')
                or (name.startswith('benchmark/harness/trace/') and path.suffix == '.py'
                    and path.parent.as_posix() == 'benchmark/harness/trace' and path.stem not in SHARED_TRACE)
                or (path.parent.as_posix()=='benchmark/harness/trace/tests' and path.suffix=='.py'
                    and path.name not in SHARED_TRACE_TESTS)
                or (path.parent.as_posix()=='benchmark/harness/tests' and
                    (path.name.startswith(('native_goal_','native_session_','native_exec_','native_transport_'))
                     or path.name in ('test_goal_audit.py','test_task_sandbox_env.py')))
                or (path.parent.as_posix()=='scripts/tests' and
                    path.name.startswith(('test_candidate_runtime','test_runtime_candidate_contract','test_harness_snapshot')))
                or (name.startswith('benchmark/harness/live/') and path.suffix == '.py'
                    and path.name not in ('report.py', 'prepare_temporary_image.py', 'test_report.py'))):
            raise ValueError('clean source bundle contains retired runtime source: ' + name)
    modules = configparser.ConfigParser()
    modules.read_string(gitmodules)
    for section in modules.sections():
        if (section.lower() == 'submodule "openclaw"'
                or modules[section].get('path', '').strip('./') == 'openclaw'
                or 'openclaw/openclaw' in modules[section].get('url', '').lower()):
            raise ValueError('clean source bundle retains OpenClaw registration')


def validate_clean_tree(snapshot):
    names = []
    for base, directories, files in os.walk(snapshot):
        directories[:] = [name for name in directories if name not in ('.git', '.cache', 'node_modules', 'dist', '__pycache__')]
        names.extend(str((Path(base) / name).relative_to(snapshot)) for name in files)
    validate_clean_files(names, (snapshot / '.gitmodules').read_text())


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def run(*command, cwd=None):
    subprocess.run([str(value) for value in command], cwd=cwd, check=True,
                   stdout=sys.stderr, stderr=sys.stderr)


def runtime(root):
    import importlib.util
    binding = importlib.util.spec_from_file_location('bundle_runtime_setup', root / 'benchmark/harness/runtime_setup.py')
    module = importlib.util.module_from_spec(binding)
    binding.loader.exec_module(module)
    return module


def source_files(root):
    files = [root / '.gitmodules', root / '.gitignore', root / 'benchmark/run.sh']
    files += sorted((root / 'benchmark/harness').glob('*.py'))
    for name in ('methods', 'fixtures'):
        files += sorted(path for path in (root / 'benchmark/harness' / name).rglob('*') if path.is_file() and path.suffix in ('.py', '.ts', '.mjs'))
    files += sorted((root / 'scripts/qualification').glob('*.py'))  # native repair qualification
    # Do not sweep arbitrary JSON profiles: target/auth/model configuration may
    # be local to the user. Transfer only declared first-party build inputs.
    for name in PUBLIC_PI_CONFIGS:
        public_config = root / 'configs/pi' / name
        if name in PUBLIC_PI_CONFIGS[:3] or public_config.is_file():
            files.append(public_config)
    files += [root / 'configs/pi' / name for name in PUBLIC_EXECUTION_CONFIGS]
    files.append(root / 'benchmark/tasks/execution_contract.py')
    files.append(root / 'benchmark/tasks/original_graders.py')
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        from patch_series import series_paths
    finally:
        sys.path.pop(0)
    for system in REPAIR_STACKS:
        directory = root / 'patches' / system
        if directory.is_dir():
            files += [directory / 'series', *series_paths(directory)]
    # Kernel stacks are listed by directory so a new export is never left out.
    for stack in ('baseline', 'agentsfs'):
        files += sorted((root / 'patches/linux' / stack).glob('*.patch'))
    files += [root / name for name in PROJECT_SOURCE_FILES]
    worker = root / 'benchmark/harness/pi'
    files += [worker / name for name in ('package.json', 'package-lock.json', 'tsconfig.json', 'README.md')]
    files += sorted((worker / 'src').rglob('*.ts'))
    files += sorted((worker / 'test').rglob('*.mjs'))
    files += sorted((root / 'benchmark/harness/tests').glob('test_pi*.py'))
    for name in ('test_detached_jobs.py',):
        job_tests = root / 'benchmark/harness/tests' / name
        if job_tests.is_file():
            files.append(job_tests)
    files += sorted((root / 'benchmark/harness/tests/pi').rglob('*.py'))
    files += [root / 'benchmark/harness/trace/tests' / name for name in SHARED_TRACE_TESTS]
    files += sorted((root / 'benchmark/harness/tests/sdk').glob('*.py'))
    files += [root / 'scripts' / name for name in ('pi-runtime.py', 'pi-runtime-bundle.py', 'pi_source_guard.py')]
    files.append(root / 'scripts/tests/test_pi_source_guard.py')
    files += [root / 'docs' / name for name in ('pi-harness-implementation.md',)
              if (root / 'docs' / name).is_file()]
    agentfs_setup = root / 'benchmark/harness/agentsfs_setup.py'
    if agentfs_setup.is_file():
        import importlib.util
        binding = importlib.util.spec_from_file_location('bundle_agentsfs_sources', agentfs_setup)
        native = importlib.util.module_from_spec(binding)
        binding.loader.exec_module(native)
        files += native.source_files(root, include_tests=True)
        files += native.firstparty_source_files(root)
        files += native.public_pipeline_source_files(root, include_tests=True)
    files += [root / name for name in ('baseline/harness/adapters_branch_context.py', 'baseline/deltafs/deltafs_core.py')]
    return sorted(set(files))


def create(root, archive):
    root, archive = root.resolve(), archive.resolve()
    if archive.exists():
        raise ValueError('bundle output already exists; choose a new output path')
    source_policy({'source_bundle_policy': SOURCE_BUNDLE_POLICY})
    if SOURCE_BUNDLE_POLICY == 2:
        validate_clean_files((str(path.relative_to(root)) for path in source_files(root)), (root / '.gitmodules').read_text())
    module = runtime(root)
    sources = module.verify_sources(root)
    lock = module.load_lock(root)
    cache = root / 'benchmark/.cache/pi-runtime'
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.source-bundle-', dir=cache) as temporary:
        stage = Path(temporary)
        snapshot = stage / 'snapshot'
        snapshot.mkdir()
        for path in source_files(root):
            if not path.is_file() or path.is_symlink():
                raise ValueError('required source file missing or symlink: ' + str(path))
            target = snapshot / path.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
        for name, pin in sources.items():
            target = stage / 'git-bundles' / (name.replace('/', '-') + '.bundle')
            target.parent.mkdir(exist_ok=True)
            run('git', '-C', root / name, 'bundle', 'create', target, 'HEAD')
            pin['bundle'] = str(target.relative_to(stage))
        cache_paths = ['model-catalog.json', 'source-packages.json']
        cache_paths += ['packages/' + path.name for path in sorted((cache / 'packages').glob('*.tgz'))]
        cache_paths += ['toolchain/npm-' + lock['toolchain']['npm'] + '.tgz']
        for name in cache_paths:
            source = cache / name
            if not source.is_file():
                raise ValueError('required prepared cache input is absent: ' + str(source))
            target = snapshot / 'benchmark/.cache/pi-runtime' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        # Bind every byte copied, including Git bundles and source tarballs.
        files = {str(path.relative_to(stage)): {'sha256': sha(path), 'mode': path.stat().st_mode & 0o777}
                 for path in sorted(stage.rglob('*')) if path.is_file()}
        if SOURCE_BUNDLE_POLICY == 2:
            validate_clean_tree(snapshot)
        manifest = {'schema_version': 1, 'source_bundle_policy': SOURCE_BUNDLE_POLICY, 'policy': 'pinned-unmodified', 'sources': sources,
                    'files': files, 'host_node_modules_included': False}
        (stage / 'bundle-manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
        module.verify_sources(root)
        with tarfile.open(archive, 'w:gz', compresslevel=1) as bundle:
            for path in sorted(stage.rglob('*')):
                if path.is_file():
                    bundle.add(path, arcname=str(path.relative_to(stage)), recursive=False)
    return {'archive': str(archive), 'sha256': sha(archive), 'bytes': archive.stat().st_size}


def restore(archive, destination, expected_sha256):
    archive, destination = archive.resolve(), destination.resolve()
    if destination.exists():
        raise ValueError('restore destination exists; refusing to modify an existing checkout')
    if sha(archive) != expected_sha256:
        raise ValueError('source bundle archive digest mismatch')
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.pi-source-restore-', dir=destination.parent) as temporary:
        stage = Path(temporary)
        with tarfile.open(archive) as bundle:
            for member in bundle.getmembers():
                target = (stage / member.name).resolve()
                if not target.is_relative_to(stage) or not member.isfile():
                    raise ValueError('source bundle may contain only contained regular files')
            bundle.extractall(stage)
        manifest = json.loads((stage / 'bundle-manifest.json').read_text())
        if manifest.get('schema_version') != 1 or manifest.get('host_node_modules_included') is not False:
            raise ValueError('unsupported source bundle manifest')
        actual_files = {str(path.relative_to(stage)) for path in stage.rglob('*') if path.is_file()} - {'bundle-manifest.json'}
        if actual_files != set(manifest['files']):
            raise ValueError('source bundle file set mismatch')
        for name, pin in manifest['files'].items():
            path = stage / name
            if sha(path) != pin['sha256'] or path.stat().st_mode & 0o777 != pin['mode']:
                raise ValueError('source bundle file digest/mode mismatch: ' + name)
        snapshot = stage / 'snapshot'
        if source_policy(manifest) == 2:
            validate_clean_tree(snapshot)
        run('git', 'init', '-q', snapshot)
        for name, pin in manifest['sources'].items():
            source = snapshot / name
            source.parent.mkdir(parents=True, exist_ok=True)
            run('git', 'clone', '--quiet', '--no-checkout', stage / pin['bundle'], source)
            run('git', '-C', source, 'checkout', '--quiet', '--detach', pin['commit'])
            run('git', '-C', snapshot, 'update-index', '--add', '--cacheinfo',
                '160000,' + pin['commit'] + ',' + name)
        module = runtime(snapshot)
        module.verify_sources(snapshot)
        shutil.copy2(stage / 'bundle-manifest.json', snapshot / 'source-bundle-manifest.json')
        snapshot.rename(destination)
    # Restore paths moved, but git clones use self-contained .git directories.
    runtime(destination).verify_sources(destination)
    if source_policy(manifest) == 2:
        validate_clean_tree(destination)
    return {'root': str(destination), 'sources_verified': True, 'source_bundle_policy': source_policy(manifest),
            'setup_command': ['python3', str(destination / 'scripts/pi-runtime.py'), 'setup']}


def overlay_deletions(base_manifest, files):
    """Only absent first-party files owned by this exact full base may be removed."""
    deletions = {}
    for entry, pin in base_manifest['files'].items():
        if not entry.startswith('snapshot/'):
            continue
        name = entry[len('snapshot/'):]
        if name.startswith(('baseline/', 'pi/')) or not (_overlay_allowed(name) or name in MIGRATED_SOURCE_PATHS):
            continue
        if name not in files:
            deletions[name] = pin
    return deletions


def overlay_target(destination, name, *, deletion=False):
    target = destination / name
    allowed = _overlay_allowed(name) or (deletion and name in MIGRATED_SOURCE_PATHS)
    if not allowed or target.resolve() != target or not target.is_relative_to(destination):
        raise ValueError('overlay path is outside first-party source scope or contains a symlink: ' + name)
    return target


def create_overlay(root, archive, base_bundle):
    root, archive = root.resolve(), archive.resolve()
    if archive.exists():
        raise ValueError('overlay output already exists; choose a new output path')
    runtime(root).verify_sources(root)
    with tarfile.open(base_bundle) as bundle:
        base_manifest = bundle.extractfile('bundle-manifest.json').read()
    if source_policy(json.loads(base_manifest)) != SOURCE_BUNDLE_POLICY:
        raise ValueError('source overlay policy differs from full base; prepare a new source bundle')
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.pi-overlay-', dir=archive.parent) as temporary:
        stage = Path(temporary)
        files = {}
        for source in source_files(root):
            name = str(source.relative_to(root))
            # Root git registration and all source/cache paths belong to the
            # full bundle. An overlay is only first-party harness/config code.
            if name == '.gitmodules':
                continue
            target = stage / 'snapshot' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if source.is_symlink():
                raise ValueError('source overlay refuses symlinks')
            shutil.copy2(source, target)
            files[name] = {'sha256': sha(target), 'mode': target.stat().st_mode & 0o777}
        if SOURCE_BUNDLE_POLICY == 2:
            validate_clean_files(files, (root / '.gitmodules').read_text())
        manifest = {'schema_version': 1, 'source_bundle_policy': SOURCE_BUNDLE_POLICY, 'kind': 'pi-source-overlay', 'files': files,
                    'deletions': overlay_deletions(json.loads(base_manifest), files),
                    'base_bundle_manifest_sha256': hashlib.sha256(base_manifest).hexdigest()}
        (stage / 'overlay-manifest.json').write_text(json.dumps(manifest, sort_keys=True, indent=2) + '\n')
        with tarfile.open(archive, 'w:gz', compresslevel=1) as output:
            for path in sorted(stage.rglob('*')):
                if path.is_file():
                    output.add(path, arcname=str(path.relative_to(stage)), recursive=False)
    return {'archive': str(archive), 'sha256': sha(archive), 'bytes': archive.stat().st_size,
            'base_bundle_manifest_sha256': manifest['base_bundle_manifest_sha256']}


def _overlay_allowed(name):
    if not isinstance(name, str):
        return False
    if name in MIGRATED_SOURCE_PATHS:
        return False
    path = Path(name)
    if path.as_posix() != name or '\\' in name or path.is_absolute() or any(part in ('.git', 'node_modules', 'dist', '.cache', '..') for part in path.parts):
        return False
    if name in PROJECT_SOURCE_FILES:
        return True
    if len(path.parts) == 4 and path.parts[:2] == ('patches', 'linux') and path.parts[2] in ('baseline', 'agentsfs') \
            and path.suffix == '.patch':
        return True
    # A repair stack's series and its numbered format-patch files, by name only:
    # an overlay may then also remove a patch a later series renamed or folded.
    if len(path.parts) == 3 and path.parts[0] == 'patches' and path.parts[1] in REPAIR_STACKS \
            and (path.name == 'series' or REPAIR_PATCH.fullmatch(path.name)):
        return True
    if name.startswith('configs/pi/'):
        return (path.parent.as_posix() == 'configs/pi' and path.name in PUBLIC_PI_CONFIGS) or name.removeprefix('configs/pi/') in PUBLIC_EXECUTION_CONFIGS
    if name.startswith('benchmark/tasks/') and (path.suffix == '.py' or path.name in ('catalog.json', 'source-lock.json', 'swe-harness-lock.json')):
        return True
    if name == '.gitignore':
        return True
    if name == 'benchmark/run.sh':
        return True
    if name == 'docs/pi-harness-implementation.md':
        return True
    if name in ('baseline/harness/adapter_agentsfs.py', 'baseline/harness/adapters_branch_context.py',
                'baseline/harness/common.py', 'baseline/deltafs/deltafs_core.py', 'agentfs/scripts/agentfs-managed.py',
                'agentfs/tools/Makefile', 'agentfs/tools/agentfs-checkpoint.c',
                'agentfs/tools/agentfs-restore.c', 'agentfs/tools/agentfs-policy.c'):
        return True
    if name.startswith('benchmark/harness/vm-scripts/') and path.suffix in ('.py', '.sh', '.json'):
        return True
    if name in ('scripts/pi-runtime.py', 'scripts/pi-runtime-bundle.py', 'scripts/pi_source_guard.py'):
        return True
    if name == 'scripts/tests/test_pi_source_guard.py':
        return True
    return name.startswith('benchmark/harness/') and path.suffix in ('.py', '.json', '.ts', '.mjs', '.md')


def apply_overlay(archive, destination, expected_sha256):
    import fcntl
    archive, destination = archive.resolve(), destination.resolve()
    marker = destination / 'source-bundle-manifest.json'
    if marker.is_symlink() or not marker.is_file():
        raise ValueError('overlay destination must be a newly restored owned Pi source stage')
    if sha(archive) != expected_sha256:
        raise ValueError('overlay archive digest mismatch')
    runtime(destination).verify_sources(destination)
    with tempfile.TemporaryDirectory(prefix='.pi-overlay-apply-', dir=destination.parent) as temporary:
        stage = Path(temporary)
        with tarfile.open(archive) as bundle:
            for member in bundle.getmembers():
                if not (stage / member.name).resolve().is_relative_to(stage) or not member.isfile():
                    raise ValueError('overlay may contain only contained regular files')
            bundle.extractall(stage)
        manifest = json.loads((stage / 'overlay-manifest.json').read_text())
        if (manifest.get('schema_version') != 1 or manifest.get('kind') != 'pi-source-overlay'
                or manifest.get('base_bundle_manifest_sha256') != sha(marker)):
            raise ValueError('overlay does not match the restored base source stage')
        actual = {str(path.relative_to(stage / 'snapshot')) for path in (stage / 'snapshot').rglob('*') if path.is_file()}
        if actual != set(manifest['files']):
            raise ValueError('overlay file set mismatch')
        for name, pin in manifest['files'].items():
            source, target = stage / 'snapshot' / name, destination / name
            overlay_target(destination, name)
            if sha(source) != pin['sha256'] or source.stat().st_mode & 0o777 != pin['mode']:
                raise ValueError('overlay file digest/mode mismatch: ' + name)
        if source_policy(manifest) == 2:
            validate_clean_files(manifest['files'], (destination / '.gitmodules').read_text())
        cache = destination / 'benchmark/.cache/pi-runtime'
        if cache.resolve() != cache or (cache / '.setup.lock').is_symlink():
            raise ValueError('overlay owned cache/lock contains a symlink')
        cache.mkdir(parents=True, exist_ok=True)
        with (cache / '.setup.lock').open('a') as stream:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError('runtime setup is active; wait before applying source overlay')
            base = json.loads(marker.read_text())
            if source_policy(manifest) != source_policy(base):
                raise ValueError('source overlay policy differs from owned base')
            deletions = overlay_deletions(base, manifest['files'])
            if manifest.get('deletions') != deletions:
                raise ValueError('overlay deletions differ from base-owned absent first-party files')
            receipt = cache / ('source-overlay-' + expected_sha256 + '.json')
            if receipt.is_symlink():
                raise ValueError('overlay receipt is a symlink')
            reapplied = receipt.is_file()
            if reapplied and json.loads(receipt.read_text()) != manifest:
                raise ValueError('applied overlay receipt differs')
            for name, pin in deletions.items():
                target = overlay_target(destination, name, deletion=True)
                if reapplied:
                    if target.exists():
                        raise ValueError('deleted overlay source reappeared: ' + name)
                elif (not target.is_file() or not stat.S_ISREG(target.stat().st_mode) or
                        sha(target) != pin['sha256'] or target.stat().st_mode & 0o777 != pin['mode']):
                    raise ValueError('base-owned deletion source digest/mode/type differs: ' + name)
            if reapplied:
                for name, pin in manifest['files'].items():
                    target = overlay_target(destination, name)
                    if not target.is_file() or sha(target) != pin['sha256'] or target.stat().st_mode & 0o777 != pin['mode']:
                        raise ValueError('applied overlay source drifted: ' + name)
            for name in manifest['files']:
                target = destination / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(stage / 'snapshot' / name, target)
            for name in deletions:
                if not reapplied:
                    (destination / name).unlink()
            runtime(destination).verify_sources(destination)
            if source_policy(manifest) == 2:
                validate_clean_tree(destination)
            receipt.write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
    return {'root': str(destination), 'files_applied': len(manifest['files']), 'files_deleted': len(deletions),
            'reapplied': reapplied, 'sources_verified': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='operation', required=True)
    prepare = subs.add_parser('create')
    prepare.add_argument('--root', type=Path, default=ROOT)
    prepare.add_argument('--output', type=Path, required=True)
    extract = subs.add_parser('restore')
    extract.add_argument('--archive', type=Path, required=True)
    extract.add_argument('--destination', type=Path, required=True)
    extract.add_argument('--sha256', required=True)
    overlay = subs.add_parser('create-overlay')
    overlay.add_argument('--root', type=Path, default=ROOT)
    overlay.add_argument('--output', type=Path, required=True)
    overlay.add_argument('--base-bundle', type=Path, required=True)
    apply = subs.add_parser('apply-overlay')
    apply.add_argument('--archive', type=Path, required=True)
    apply.add_argument('--destination', type=Path, required=True)
    apply.add_argument('--sha256', required=True)
    args = parser.parse_args()
    if args.operation == 'create':
        result = create(args.root, args.output)
    elif args.operation == 'restore':
        result = restore(args.archive, args.destination, args.sha256)
    elif args.operation == 'create-overlay':
        result = create_overlay(args.root, args.output, args.base_bundle)
    else:
        result = apply_overlay(args.archive, args.destination, args.sha256)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print('Pi source bundle: ' + str(error), file=sys.stderr)
        sys.exit(1)
