#!/bin/bash
# Fresh independent public copy only. Reproduction comes from the issue text.
set -eu
export PYTHONDONTWRITEBYTECODE=1
export PYTEST_DISABLE_PLUGIN_AUTOLOAD=1
export PYTHONPATH=/testbed/src
/opt/miniconda3/envs/testbed/bin/python -B - <<'PY'
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

source = Path('/testbed')
for relative in ('src/_pytest/main.py', 'src/_pytest/python.py'):
    path = source / relative
    compile(path.read_bytes(), relative, 'exec')
# The preinstalled dependencies belong to the official image, but the pytest
# implementation under test must be this exact mounted repository copy.
import pytest
if source / 'src' not in Path(pytest.__file__).resolve().parents:
    raise RuntimeError('public probe did not import mounted candidate source')
with tempfile.TemporaryDirectory(prefix='.public-pytest-issue-', dir=str(source)) as temp:
    root = Path(temp)
    (root / 'foobar').mkdir()
    (root / 'foobar/__init__.py').write_text('assert False\n')
    (root / 'test_public_smoke.py').write_text('def test_public_smoke():\n    assert 2 + 2 == 4\n')
    process = subprocess.run([sys.executable, '-B', '-m', 'pytest', '-q', '-p', 'no:cacheprovider', str(root)],
                             cwd=str(root), env=dict(os.environ), stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, universal_newlines=True, timeout=30)
    print(process.stdout, file=sys.stderr)
    # Compare only authored status/count fields; ignore timings, paths and prose.
    counts = {'passed': 0, 'failed': 0, 'error': 0, 'skipped': 0}
    for number, name in re.findall(r'\b(\d+) (passed|failed|errors?|skipped)\b', process.stdout):
        key = 'error' if name.startswith('error') else name
        counts[key] = max(counts[key], int(number))
    if not any(counts.values()):
        raise RuntimeError('public pytest execution lacks parsed test/collection outcome')
    print(json.dumps({'infrastructure_passed': True, 'public_result': {
        'required_sources_compile': True, 'candidate_source_imported': True,
        'public_issue_exit_code': process.returncode, 'public_issue_counts': counts}}, sort_keys=True))
PY
