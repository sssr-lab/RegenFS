#!/usr/bin/env python3
"""Portable setup preflight; the commit hook checks an isolated staged snapshot."""
import argparse
import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile


MODULES = {'linux-6.12': ('linux', 'master')}
RETIRED_TESTS = ('test_openclaw', 'test_candidate_runtime', 'test_runtime_candidate_contract', 'test_harness_snapshot')
ACTIVE_SERIES = {'branchfs': 'baseline/branchfs', 'contextfs': 'baseline/contextfs'}
PATCH_INPUTS = {'scripts/check-setup.py', 'scripts/apply-patches.py', 'scripts/patch_series.py',
                'scripts/pi_source_guard.py', 'benchmark/harness/runtime_setup.py', 'configs/pi/runtime.lock.json', '.gitmodules'}


def check_active_series(root, source, staged, require_submodules):
    """Replay only selected active series, always from staged bytes in hooks."""
    patch_root = source / 'patches'
    allowed = {'linux/baseline', 'linux/agentsfs',
               'branchfs', 'contextfs', 'baseline/linux', 'agentsfs/linux'}
    for path in patch_root.rglob('*'):
        if path.name == 'series' or path.suffix == '.patch':
            relative = path.relative_to(patch_root).as_posix()
            if path.parent.relative_to(patch_root).as_posix() not in allowed:
                raise SystemExit('unregistered patch stack (Pi/CRAB/DeltaBox currently have none): ' + relative)
    changed = set(subprocess.check_output(['git', '-C', str(root), 'diff', '--cached', '--name-only', '--no-renames', '-z'], text=True).split('\0')) if staged else set()
    entries = subprocess.check_output(['git', '-C', str(root), 'ls-files', '--stage'], text=True)
    bases = {line.split('\t')[1]: line.split()[1] for line in entries.splitlines() if line.startswith('160000 ')}
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    for name, module in ACTIVE_SERIES.items():
        directory = patch_root / name
        affected = any(path.startswith('patches/' + name + '/') or path == module for path in changed)
        configured = directory.exists() or affected or require_submodules
        if not configured or (staged and not require_submodules and not affected and not changed.intersection(PATCH_INPUTS)):
            continue
        base = bases.get(module)
        present = base and (root / module / '.git').exists()
        if present:
            present = subprocess.run(['git', '-C', str(root / module), 'cat-file', '-e', base + '^{commit}'],
                                     env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        if not present:
            raise SystemExit(name + ': prepare the fixed source locally before checking its affected series; no fetch performed')
        # A patched submodule must sit on agentsfs-series with exactly this series;
        # staged series changes must be exported from that submodule history.
        args = [sys.executable, str(source / 'scripts/apply-patches.py'), str(root / module), base,
                'agentsfs-series', '--series', str(directory), '--check']
        if affected:
            args.append('--require-head')
        run(args, root, env)
        print(name + ': ' + ('staged' if staged else 'active') + ' series replay PASS', flush=True)


def run(command, cwd, env=None):
    subprocess.run(command, cwd=cwd, env=env, check=True)


def check(root, source, staged=False, require_submodules=False):
    if (source / 'scripts/pi_source_guard.py').is_file():
        import importlib.util
        binding = importlib.util.spec_from_file_location('preflight_source_guard', source / 'scripts/pi_source_guard.py')
        guard = importlib.util.module_from_spec(binding)
        binding.loader.exec_module(guard)
        guard.validate_registrations(source, guard.gitlinks(root))
    if (source / 'configs/pi/runtime.lock.json').is_file():
        import importlib.util
        binding = importlib.util.spec_from_file_location('preflight_pi_runtime', source / 'benchmark/harness/runtime_setup.py')
        pi_runtime = importlib.util.module_from_spec(binding)
        binding.loader.exec_module(pi_runtime)
        required = ['pi', *pi_runtime.BASELINE_COMMITS]
        missing = [name for name in required if not (root / name / '.git').exists()]
        if missing:
            if require_submodules:
                raise SystemExit('Pi source preflight requires initialized pinned sources: ' + ', '.join(missing))
            print('Pi/baseline source preflight: SKIP uninitialized pinned sources: ' + ', '.join(missing), flush=True)
        else:
            pi_runtime.verify_sources(root, snapshot=source)
            print('Pi/baseline source preflight: PASS public Pi and four pinned-unmodified baselines', flush=True)
    check_active_series(root, source, staged, require_submodules)
    bash = os.environ.get('AGENTFS_CHECK_BASH', 'bash')
    version = subprocess.check_output([bash, '-c', 'echo ${BASH_VERSINFO[0]}.${BASH_VERSINFO[1]}'], text=True).strip()
    modern_bash = tuple(map(int, version.split('.'))) >= (4, 3)
    if not modern_bash:
        print('SKIP Linux/VM shell syntax: Bash 4.3+ required; set AGENTFS_CHECK_BASH or use Linux CI', flush=True)
    run([bash, '-n', str(source / 'start.sh')], source)
    for directory in ('.githooks', 'scripts', 'debian13-qemu', 'agentfs', 'benchmark/harness'):
        for base, directories, files in os.walk(source / directory):
            directories[:] = [name for name in directories if name not in ('node_modules', 'dist', '__pycache__', '.cache', '.git')]
            for name in sorted(files):
                path = Path(base) / name
                if path.suffix == '.py':
                    ast.parse(path.read_text(), filename=str(path))
                elif path.suffix == '.sh' or directory == '.githooks':
                    if modern_bash or directory in ('.githooks', 'scripts'):
                        run([bash, '-n', str(path)], source)
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    for key in ('GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE', 'GIT_PREFIX'):
        env.pop(key, None)
    for test in sorted((source / 'scripts/tests').glob('test_*.py')):
        if not test.name.startswith(RETIRED_TESTS):
            run([sys.executable, '-m', 'unittest', 'discover', '-s', 'scripts/tests', '-p', test.name, '-v'], source, env)
    for pattern in ('test_agentfs_recovery_controller.py', 'test_agentfs_interval_boundary_controller.py'):
        if not (source / 'benchmark/harness/tests' / pattern).is_file():
            raise SystemExit(f'Required preflight test suite missing: {pattern}')
        run([sys.executable, '-m', 'unittest', 'discover', '-s', 'benchmark/harness/tests',
             '-p', pattern, '-v'], source, env)
    git_args = ['git', '-C', str(root)]
    entries = subprocess.check_output(git_args + ['ls-files', '--stage'], text=True)
    bases = {line.split()[3]: line.split()[1] for line in entries.splitlines()
             if line.startswith('160000 ')}
    changed = subprocess.check_output(git_args + ['diff', '--cached', '--name-only', '--no-renames', '-z'], text=True).split('\0') if staged else []
    for module, (kind, branch) in MODULES.items():
        prefixes = ('patches/' + kind + '/baseline/', 'patches/' + kind + '/agentsfs/',
                    'patches/baseline/' + kind + '/', 'patches/agentsfs/' + kind + '/')
        affected = any(path.startswith(prefixes) for path in changed)
        if not (root / module / '.git').exists():
            if require_submodules or affected:
                raise SystemExit(f'{module}: prepare the fixed source locally before checking its affected stack; no fetch performed')
            print(f'{module}: SKIP source replay (submodule not initialized); verify on Linux before release', flush=True)
            continue
        args = [sys.executable, str(source / 'scripts/apply-patches.py'), str(root / module),
                bases[module], branch, str(source / 'patches' / kind / 'baseline'),
                str(source / 'patches' / kind / 'agentsfs'), '--check']
        if affected:
            args.append('--require-head')
        run(args, root, env)
    print('Setup preflight: PASS (applicable syntax, setup regressions, controller recovery, available source replay)', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--staged', action='store_true')
    parser.add_argument('--require-submodules', action='store_true')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    if args.staged:
        staged = subprocess.check_output(['git', '-C', str(root), 'diff', '--cached', '--name-only'], text=True).splitlines()
        with tempfile.TemporaryDirectory(prefix='agentsfs-staged-check-') as temporary:
            source = Path(temporary)
            run(['git', 'checkout-index', '--all', '--prefix=' + str(source) + os.sep], root)
            if (source / 'scripts/pi_source_guard.py').is_file():
                import importlib.util
                binding = importlib.util.spec_from_file_location('staged_source_guard', source / 'scripts/pi_source_guard.py')
                guard = importlib.util.module_from_spec(binding)
                binding.loader.exec_module(guard)
                guard.validate_staged_gitlinks(root, source)
            else:
                entries = subprocess.check_output(['git', '-C', str(root), 'ls-files', '--stage', '-z'], text=True).split('\0')
                links = {row.split('\t', 1)[1] for row in entries if row.startswith('160000 ')}
                entries = subprocess.check_output(['git', '-C', str(root), 'ls-tree', '-r', '-z', 'HEAD'], text=True).split('\0')
                links.update(row.split('\t', 1)[1] for row in entries if row.startswith('160000 '))
                if links.intersection(staged):
                    raise SystemExit('Do not commit implementation gitlinks; export patches: ' + ', '.join(sorted(links.intersection(staged))))
            check(root, source, staged=True, require_submodules=args.require_submodules)
    else:
        check(root, root, require_submodules=args.require_submodules)


if __name__ == '__main__':
    try:
        main()
    except (subprocess.CalledProcessError, SyntaxError, OSError, ValueError) as exc:
        print(f'Setup preflight failed: {exc}', file=sys.stderr)
        sys.exit(1)
