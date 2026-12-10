"""Owned RegenFS userspace tools; existing kernel and global VM stay untouched."""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

TOOLS = ('agentfs-checkpoint', 'agentfs-restore', 'agentfs-policy')
FLAGS = ('-Wall', '-Wextra', '-O2')
CORE = (
    'baseline/harness/adapter_agentsfs.py',
    'baseline/harness/common.py',
    'agentfs/scripts/agentfs-managed.py',
    'benchmark/harness/trace/resource_metrics.py',
    'benchmark/harness/trace/sandbox_identity.py',
    'benchmark/harness/agentsfs_setup.py',
    'agentfs/tools/Makefile',
    *(f'agentfs/tools/{name}.c' for name in TOOLS),
)


def source_files(root, include_tests=False):
    """First-party production closure, excluding all external source trees."""
    root = Path(root)
    files = [root / name for name in CORE]
    for path in (root / 'benchmark/harness/vm-scripts').rglob('*'):
        if path.is_file() and path.suffix in ('.py', '.sh', '.json') and '__pycache__' not in path.parts:
            files.append(path)
    directory = root / 'benchmark/harness/agentsfs'
    files += [path for path in directory.glob('*') if path.is_file() and path.suffix in ('.py', '.mjs', '.ts', '.json', '.md')]
    if include_tests:
        files += [path for path in (directory / 'tests').rglob('*') if path.is_file() and path.suffix in ('.py', '.mjs', '.ts', '.json')]
    return sorted(set(files))


def firstparty_source_files(root):
    """Canonical first-party runtime/build closure for evidence binding."""
    root = Path(root)
    harness = root / 'benchmark/harness'
    files = [*harness.glob('*.py'), *harness.glob('*.mjs'), *harness.joinpath('methods').glob('*.py'),
             *harness.joinpath('fixtures').glob('*.py'), *harness.joinpath('pi/src').glob('*.ts')]
    files += list(harness.joinpath('methods').glob('*.ts')) + list(harness.joinpath('methods').glob('*.mjs'))
    files += [root / name for name in ('baseline/harness/adapters_branch_context.py',
                                      'baseline/deltafs/deltafs_core.py')]
    files += [root / name for name in ('.gitignore', 'benchmark/run.sh', 'configs/pi/runtime.lock.json',
                                      'configs/pi/source-packages.lock.json', 'benchmark/harness/pi/package.json',
                                      'benchmark/harness/pi/package-lock.json', 'benchmark/harness/pi/tsconfig.json',
                                      'scripts/pi-runtime.py', 'scripts/pi-runtime-bundle.py')]
    files.append(root / 'scripts/patch_series.py')
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
    try:
        from patch_series import series_paths
    finally:
        sys.path.pop(0)
    for system in ('branchfs', 'contextfs'):
        directory = root / 'patches' / system
        if directory.is_dir():
            files += [directory / 'series', *series_paths(directory)]
    for name in ('agentsfs.example.json', 'crab.example.json',
                 'registered-recovery.template.json', 'registered-recovery-experiment.template.json',
                 'contextfs-registered.example.json', 'crab-registered.example.json'):
        native_example = root / 'configs/pi' / name
        if native_example.is_file():
            files.append(native_example)
    return sorted(set(files + source_files(root) + public_pipeline_source_files(root)))


def public_pipeline_source_files(root, include_tests=False):
    """Declared public auditor/task call graph; never sweep user JSON profiles."""
    root = Path(root)
    files = [root / 'benchmark/harness/live' / name for name in ('prepare_temporary_image.py', 'report.py')]
    audit = root / 'benchmark/harness/auditing'
    for name in ('__init__', 'core', 'shared', 'environment', 'budget', 'evidence', 'adapter', 'gate', 'source_redaction'):
        path = audit / (name + '.py')
        if path.is_file():
            files.append(path)
    for name in ('capture_common', 'storage_metrics', 'tool_boundary', 'auditor_http', 'native_policy',
                 'sandbox_identity', 'temporary_workspace', 'tool_rejections'):
        files.append(root / 'benchmark/harness/trace' / (name + '.py'))
    for name in ('materialize.py', 'scoring_contract.py', 'catalog.json', 'source-lock.json',
                 'run_verifier.py', 'verifier_bootstrap.py', 'swe_adapter.py', 'swe-harness-lock.json'):
        files.append(root / 'benchmark/tasks' / name)
    if include_tests:
        files += list((audit / 'tests').glob('*.py'))
        # Generic collector, temporary-image/task preparation and metric
        # projection tests; do not discover the old runtime suite.
        for name in ('test_metrics.py','test_whole_guest_metrics.py','test_prepare_temporary_image.py','test_temporary_workspace.py',
                     'test_recovery_copy_symlinks.py',
                     'test_recovery_task_hooks.py','test_swe_pytest_recovery_hook.py','test_swe_workspace_temp_preparation.py'):
            files.append(root/'benchmark/harness/trace/tests'/name)
        files.append(root/'benchmark/harness/live/tests'/'test_report.py')
        if (audit / 'README.md').is_file():
            files.append(audit / 'README.md')
    return files


def _inputs(root):
    files = [root / 'agentfs/tools' / (name + '.c') for name in TOOLS]
    for path in files:
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root):
            raise ValueError('RegenFS userspace source is missing or escapes the checkout: ' + str(path))
    return files


def _compiler():
    requested = os.environ.get('AGENTFS_CC', 'cc')
    path = shutil.which(requested)
    if not path:
        raise RuntimeError('RegenFS userspace build requires an existing C compiler; no global install is performed')
    return {'path': str(Path(path).resolve())}


def _platform():
    if platform.system() != 'Linux' or platform.machine() not in ('x86_64', 'aarch64', 'arm64'):
        raise RuntimeError('RegenFS userspace setup requires the actual Linux target')


def _result(directory, ready=True):
    return {'ready': ready, 'scope': 'userspace tool build; native mount/ABI acceptance is separate',
            'directory': str(directory),
            'tools': {name.removeprefix('agentfs-'): str(directory / 'bin' / name) for name in TOOLS},
            'bin_dir': str(directory / 'bin')}


def _publish(path, configuration):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, prefix=path.name + '-', delete=False) as stream:
        json.dump(configuration, stream, indent=2)
        stream.write('\n')
    os.replace(stream.name, path)


def inspect_agentfs(root):
    root = Path(root).resolve()
    _platform()
    cache = root / 'benchmark/.cache/pi-native/agentsfs'
    path = cache / 'current.json'
    if not path.is_file():
        return {'ready': False, 'reason': 'owned RegenFS userspace configuration is absent; run setup', 'directory': str(cache)}
    configuration = json.loads(path.read_text())
    if not isinstance(configuration, dict) or configuration.get('ready') is not True:
        return {'ready': False, 'reason': 'last explicit RegenFS setup did not finish; run setup', 'directory': str(cache)}
    directory = Path(configuration.get('directory', ''))
    if (not directory.is_absolute() or directory.parent != cache or directory.is_symlink() or
            configuration != _result(directory)):
        raise RuntimeError('RegenFS userspace setup configuration has invalid owned paths')
    for name in TOOLS:
        binary = directory / 'bin' / name
        if binary.is_symlink() or not binary.is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError('RegenFS userspace executable unavailable: ' + name)
    return configuration


def setup_agentfs(root, offline=False):
    """Compile three self-contained ioctl CLIs in cache; no install/kernel work."""
    root = Path(root).resolve()
    _platform()
    cache = root / 'benchmark/.cache/pi-native/agentsfs'
    cache.mkdir(parents=True, exist_ok=True)
    with (cache / '.setup.lock').open('a') as lease:
        fcntl.flock(lease, fcntl.LOCK_EX)
        directory = Path(tempfile.mkdtemp(prefix='build-', dir=cache))
        _publish(cache / 'current.json', _result(directory, ready=False))
        try:
            (directory / 'bin').mkdir()
            (directory / 'bin').chmod(0o755)
            with (directory / 'build.log').open('w') as log:
                files, compiler = _inputs(root), _compiler()
                for name, source in zip(TOOLS, files):
                    command = [compiler['path'], *FLAGS, '-o', str(directory / 'bin' / name), str(source)]
                    subprocess.run(command, check=True, stdout=log, stderr=log)
                    binary = directory / 'bin' / name
                    if binary.is_symlink() or not binary.is_file() or not os.access(binary, os.X_OK):
                        raise RuntimeError('RegenFS build did not produce executable: ' + name)
                    binary.chmod(0o755)
            result = _result(directory)
            _publish(directory / 'setup.json', result)
            _publish(cache / 'current.json', result)
        except BaseException as error:
            (directory / 'failure.json').write_text(json.dumps({'error': str(error), 'error_type': type(error).__name__}, indent=2) + '\n')
            raise RuntimeError('RegenFS userspace build failed; retained evidence: ' + str(directory)) from error
        return result
