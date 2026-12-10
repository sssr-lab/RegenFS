"""Source-bound task environment and official scorer network configuration."""
from pathlib import Path
import hashlib
import json
import os
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
CONTRACT_VERSION = 2


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def public_contract(identity, *, hooks_root=None, budget=None):
    suite, task = identity.split(':', 1)
    if any(re.fullmatch('[A-Za-z0-9_-]+', value) is None for value in (suite, task)):
        raise ValueError('invalid public task hook identity')
    path = Path(hooks_root or ROOT / 'benchmark/harness/vm-scripts/task-hooks.d') / suite / (task + '.sh')
    if not path.exists():
        return None
    if path.is_symlink() or not path.is_file():
        raise ValueError('public task hook must be a registered regular file')
    # Only environment, passive transcript selection and scorer configuration leave this subprocess.
    script = '''set -euo pipefail
. "$1"
case "$2" in
 patterns) if declare -F agentfs_task_goal_command_patterns >/dev/null; then agentfs_task_goal_command_patterns; fi ;;
 environment) if declare -F agentfs_task_sandbox_env >/dev/null; then agentfs_task_sandbox_env; else echo '{}'; fi ;;
 network) if declare -F agentfs_task_verifier_network >/dev/null; then agentfs_task_verifier_network; else echo none; fi ;;
esac
'''
    def query(kind):
        timeout = min(10, budget.require_time()) if budget is not None else 10
        result = subprocess.run(['bash', '-c', script, 'public-task-contract', str(path), kind],
            env={'PATH': os.defpath}, capture_output=True, text=True, check=True, timeout=timeout).stdout
        if budget is not None:
            budget.require_time()
        return result
    environment = json.loads(query('environment'))
    if not isinstance(environment, dict) or any(not isinstance(k, str) or re.fullmatch('[A-Za-z_][A-Za-z0-9_]*', k) is None or
            not isinstance(v, str) or '\0' in v for k, v in environment.items()):
        raise ValueError('sandbox env must be a JSON object of strings')
    network = query('network')
    if network not in ('none\n', 'bridge\n', 'none', 'bridge'):
        raise ValueError('task verifier network must be exactly none or bridge')
    patterns = [line.strip() for line in query('patterns').splitlines() if line.strip()]
    if sum(map(len, patterns)) > 8192:
        raise ValueError('public task command patterns exceed evidence bound')
    return {'schema_version': CONTRACT_VERSION, 'identity': identity, 'hook_sha256': digest(path),
        'sandbox_env': environment, 'goal_command_patterns': patterns, 'verifier_network': network.strip(),
        'scope': 'task environment, passive transcript selection and official scorer network; no Goal correctness checker'}


def resolve(spec, *, budget=None):
    """Revalidate the exact preparation artifact against registered source."""
    binding = spec.get('public_task_hooks')
    if binding is None:
        return None
    if not isinstance(binding, dict) or set(binding) != {'artifact', 'sha256'}:
        raise ValueError('public task hooks require exact artifact/hash binding')
    path = Path(binding['artifact'])
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536 or digest(path) != binding['sha256']:
        raise ValueError('public task contract artifact differs')
    contract = json.loads(path.read_text())
    if not isinstance(contract, dict) or contract.get('schema_version') != CONTRACT_VERSION:
        raise ValueError('unsupported public task contract schema; prepare the task again')
    expected = public_contract(contract.get('identity', ''), budget=budget)
    if contract != expected or contract['identity'] != spec.get('identity'):
        raise ValueError('public hook identity/source differs from registered task')
    if any(spec.get('environment', {}).get(name) != value for name, value in contract['sandbox_env'].items()):
        raise ValueError('registered public task environment differs from preparation')
    if spec.get('public_task_patterns') != contract['goal_command_patterns']:
        raise ValueError('registered public evidence command patterns differ from preparation')
    return contract
