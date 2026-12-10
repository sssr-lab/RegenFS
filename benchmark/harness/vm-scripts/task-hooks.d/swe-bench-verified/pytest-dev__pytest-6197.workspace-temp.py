#!/usr/bin/env python3
"""Prepare a fresh common workspace-temp profile; never run an agent/container."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[5] / 'baseline/harness'))
from common import oracle, compare_oracles

RELATIVE = '.tox/agentsfs-runtime-tmp'
PROFILE = 'pytest-workspace-temp-v1'


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def git(source, *arguments):
    environment = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    environment.update(GIT_OPTIONAL_LOCKS='0', GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null')
    return subprocess.run(['git', '-C', str(source), '-c', 'core.hooksPath=/dev/null',
        '-c', 'core.fsmonitor=false', '-c', 'core.attributesFile=/dev/null', *arguments],
        env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30, check=True).stdout.strip()


def prepare(spec_path, output_source, output_spec, receipt_path):
    spec_path = Path(spec_path).resolve(strict=True)
    spec = json.loads(spec_path.read_text())
    if spec.get('task', {}).get('suite') != 'swe-bench-verified' or spec['task'].get('task_id') != 'pytest-dev__pytest-6197':
        raise ValueError('workspace temp preparation is registered only for the public pytest task')
    if spec.get('sandbox', {}).get('workdir') != '/testbed':
        raise ValueError('public pytest task requires its original /testbed workspace')
    source = Path(spec['source_dir']).resolve(strict=True)
    output_source, output_spec, receipt_path = map(lambda p: Path(p).resolve(), (output_source, output_spec, receipt_path))
    outputs = (output_source, output_spec, receipt_path)
    if any(path.exists() or path.is_symlink() for path in outputs):
        raise FileExistsError('workspace temp preparation requires fresh outputs')
    if any(path == source or source in path.parents for path in outputs):
        raise ValueError('preparation outputs must be outside immutable original source')
    if len(set(outputs)) != 3 or any(path == output_source or output_source in path.parents for path in (output_spec, receipt_path)):
        raise ValueError('spec/receipt must be distinct and outside fresh prepared source')
    if (source / '.tox').exists() or (source / '.tox').is_symlink():
        raise ValueError('pristine source already contains temp profile state; do not reuse or delete it')
    if git(source, 'status', '--porcelain=v1', '--untracked-files=all'):
        raise ValueError('original public source Git worktree/index must be clean')
    expected_commit = spec['task'].get('source_commit')
    if not isinstance(expected_commit, str) or len(expected_commit) != 40:
        raise ValueError('prepared source must declare its original base commit')
    actual_tree = git(source, 'rev-parse', 'HEAD^{tree}')
    if actual_tree != git(source, 'rev-parse', expected_commit + '^{tree}'):
        raise ValueError('original public source tree differs from declared base commit')
    if git(source, 'check-ignore', '--', RELATIVE) != RELATIVE:
        raise ValueError('original gitignore does not exclude the registered runtime-temp path')
    before = oracle(source)
    identities = {}
    def copy_file(left, right):
        info = Path(left).stat()
        key = (info.st_dev, info.st_ino)
        if key in identities:
            os.link(identities[key], right)
            return str(right)
        result = shutil.copy2(left, right)
        identities[key] = right
        return result
    shutil.copytree(source, output_source, symlinks=True, copy_function=copy_file)
    copied = oracle(output_source)
    if not compare_oracles(before, copied)['passed']:
        raise ValueError('fresh copied public source differs from pristine complete oracle')
    (output_source / '.tox').mkdir(mode=0o700)
    temporary = output_source / RELATIVE
    temporary.mkdir(mode=0o700)
    after = oracle(output_source)
    difference = compare_oracles(before, after)
    if difference['changed'] or difference['missing'] or set(difference['extra']) != {'.tox', RELATIVE}:
        raise ValueError('temp profile changed more than the two declared empty directories')
    clean = not git(output_source, 'status', '--porcelain=v1', '--untracked-files=all')
    if not clean or list(temporary.iterdir()):
        raise ValueError('fresh source must remain Git-clean with empty runtime temp directory')
    if not compare_oracles(before, oracle(source))['passed']:
        raise ValueError('preparation modified the original source')
    original_spec_digest = digest(spec)
    environment = dict(spec['sandbox'].get('env', {}))
    expected_temp = '/testbed/' + RELATIVE
    environment.update(TMPDIR=expected_temp, TMP=expected_temp, TEMP=expected_temp)
    spec['source_dir'] = str(output_source)
    spec['sandbox']['env'] = environment
    spec['task']['workspace_temp_profile'] = PROFILE
    spec['task']['workspace_temp_scope'] = 'original gitignored .tox; full required checkpoint/oracle state; unchanged candidate patch contract'
    output_spec.parent.mkdir(parents=True, exist_ok=True)
    output_spec.write_text(json.dumps(spec, indent=2) + '\n')
    output_spec.chmod(0o600)
    receipt = {'schema_version': 1, 'profile': PROFILE,
        'scope': 'fresh local source/spec preparation only; no agent, Docker, test or grader execution',
        'original_source': str(source), 'prepared_source': str(output_source),
        'original_spec_sha256': original_spec_digest, 'prepared_spec_sha256': digest(spec),
        'original_source_unchanged': True, 'copied_original_tree_equal': True,
        'source_oracle_sha256': digest(before), 'prepared_source_oracle_sha256': digest(after),
        'source_difference': difference, 'source_git_clean': clean, 'original_head_tree': actual_tree,
        'temporary_directory': RELATIVE, 'temporary_directory_empty': True,
        'temporary_environment': {key: expected_temp for key in ('TMPDIR', 'TMP', 'TEMP')},
        'all_workspace_paths_required': True, 'candidate_patch_exclusion': 'existing original .gitignore only',
        'runtime_qualified': False, 'required_runtime_probe': 'actual tempfile.gettempdir and nested pytest; all sandbox tmpfs empty'}
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps(receipt, indent=2) + '\n')
    receipt_path.chmod(0o600)
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--spec', required=True)
    parser.add_argument('--output-source', required=True)
    parser.add_argument('--output-spec', required=True)
    parser.add_argument('--receipt', required=True)
    arguments = parser.parse_args()
    print(json.dumps(prepare(arguments.spec, arguments.output_source, arguments.output_spec, arguments.receipt), indent=2))
