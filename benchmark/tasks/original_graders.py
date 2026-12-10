#!/usr/bin/env python3
"""Shared original phase policy and bounded registered execution qualification.

The unchanged task scripts own scoring. SWE alone uses the separate runtime.
"""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import time

from materialize import hash_file, execution_public_task
from execution_contract import load_runner_contract, resolve_execution_contract

ROOT = Path(__file__).resolve().parents[2]
INFRA_ENV = {'PATH','HOME','TMPDIR','LANG','LC_ALL','LC_CTYPE','SSL_CERT_FILE','SSL_CERT_DIR',
             'DOCKER_HOST','DOCKER_TLS_VERIFY','DOCKER_CERT_PATH','DOCKER_CONTEXT','DOCKER_CONFIG'}


class QualificationBudget:
    """One finite active-time allowance, paused while original grading runs."""
    def __init__(self, seconds=180):
        if type(seconds) not in (int, float) or not math.isfinite(seconds) or not 0 < seconds <= 180:
            raise ValueError('registered qualification allowance must be finite and at most 180 seconds')
        self.budget = seconds
        self.elapsed = 0
        self.started = None
        self.exhausted = False

    def begin(self):
        if self.started is not None or self.elapsed >= self.budget:
            self.exhausted = True
            raise TimeoutError('shared original qualification allowance exhausted or already active')
        self.started = time.monotonic()
        self.deadline = self.started + self.budget - self.elapsed
        return self.deadline

    def finish(self, deadline, *, existing_cleanup_wall_sec=0):
        if self.started is None or deadline != self.deadline:
            raise ValueError('original qualification deadline does not match active action')
        self.elapsed += max(0, time.monotonic() - self.started - existing_cleanup_wall_sec)
        self.started = None

    def receipt(self):
        return dict(budget_sec=self.budget, elapsed_sec=self.elapsed,
            remaining_sec=max(0, self.budget-self.elapsed), within_budget=not self.exhausted and self.elapsed <= self.budget,
            scope='shared read-only qualification actions; original grading excluded; owned cleanup uses existing transport allowance')


def infrastructure_environment():
    return {key:value for key,value in os.environ.items() if key in INFRA_ENV}


def resolve_stage_environment(declaration):
    """Resolve only source-declared templates; never copy the host environment."""
    resolved={}
    for key,value in declaration.items():
        if not isinstance(key,str) or not isinstance(value,str):
            raise ValueError('original stage environment must map strings to strings')
        match=re.fullmatch(r'\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-(.*))?\}',value)
        if match:
            name,default=match.groups()
            if name in os.environ:resolved[key]=os.environ[name]
            elif default is not None:resolved[key]=default
            else:raise ValueError('original scorer credential/environment unavailable: '+name)
            if re.search('api_key',key,re.I) and not resolved[key]:
                raise ValueError('original scorer credential/environment unavailable: '+name)
        else:resolved[key]=value
    return resolved


def scorer_policy(metadata, document, policy, image_id, network):
    if not isinstance(policy,dict):
        raise ValueError('original scorer requires the prepared source-bound execution contract')
    runner=load_runner_contract(metadata['identity'].split(':',1)[0])
    public_input=execution_public_task(metadata,document)
    if metadata.get('task_manifest_path'):
        public_input=__import__('scoring_contract').validate_public_execution_source(metadata)
        if public_input['document']!=document:raise ValueError('scorer document differs from actual original public source')
    expected=resolve_execution_contract(public_input,
        {'Id':image_id,'Config':policy.get('image',{}).get('config',{})},runner,
        profile=policy.get('raw',{}).get('profile'))
    if policy != expected or policy['image']['id'] != image_id:
        raise ValueError('scorer policy differs from original resolved source/image contract')
    unsupported=[entry for entry in policy['unsupported'] if entry.get('phase') in ('scorer',None)]
    if unsupported:
        raise ValueError('unmapped original scorer policy: '+','.join(entry['field'] for entry in unsupported))
    phase=policy['phases']['scorer']
    for entry in [phase,*phase['stages']]:
        effective=entry['effective']
        mode=effective['network']['mode']
        if {'public':'bridge','no-network':'none'}.get(mode)!=network:
            raise ValueError('explicit scorer network differs from original phase policy')
        if effective['writable_rootfs'] is not True or effective['resources'].get('gpus',0):
            raise ValueError('original scorer rootfs/GPU policy cannot be mapped')
        if type(effective['timeout_sec']) not in (int,float) or not math.isfinite(effective['timeout_sec']) or effective['timeout_sec']<=0:
            raise ValueError('finite independent original scorer timeout required')
    return phase


def _check_deadline(deadline):
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError('shared original qualification allowance exhausted')


def _deadline_paths(directory, deadline):
    """Bound traversal before sorting; preserve the existing Path ordering."""
    pending, paths = [Path(directory)], []
    while pending:
        _check_deadline(deadline)
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                _check_deadline(deadline)
                path = Path(entry.path)
                paths.append(path)
                if len(paths) > 100000:
                    raise ValueError('original qualification artifact count exceeds bound')
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
    _check_deadline(deadline)
    paths.sort()
    _check_deadline(deadline)
    return paths


def _deadline_hash(path, deadline):
    digest = hashlib.sha256()
    _check_deadline(deadline)
    with Path(path).open('rb') as stream:
        while True:
            _check_deadline(deadline)
            block = stream.read(65536)
            _check_deadline(deadline)
            if not block:
                break
            digest.update(block)
    _check_deadline(deadline)
    return digest.hexdigest()


def _deadline_tree_fingerprint(directory, deadline):
    """Same canonical identity as materialize.tree_fingerprint, with checkpoints."""
    directory = Path(directory)
    digest = hashlib.sha256()
    for path in _deadline_paths(directory, deadline):
        _check_deadline(deadline)
        mode = path.lstat().st_mode
        digest.update(path.relative_to(directory).as_posix().encode()+b'\0'+str(mode & 0o777).encode()+b'\0')
        if stat.S_ISLNK(mode):
            digest.update(b'symlink\0'+os.readlink(path).encode())
        elif stat.S_ISREG(mode):
            digest.update(b'file\0'+_deadline_hash(path, deadline).encode())
        else:
            digest.update(b'directory')
        digest.update(b'\n')
    _check_deadline(deadline)
    return digest.hexdigest()


def grade_receipt(result, logs, *, required_artifacts=(), optional_artifacts=(), execution_validator=None,
                  execution_context=None, deadline=None):
    """Qualify the source-declared companions of a parsed single-shell result."""
    receipt = dict(result, artifacts=dict(result.get('artifacts', {})), errors=[])
    errors = receipt['errors']
    if result.get('qualified') is not True:
        errors.append(result.get('infrastructure_reason', 'original result is unqualified'))
    receipt['artifact_scan_complete'] = False
    try:
        required = set(required_artifacts) | set(receipt['artifacts'])
        for name in sorted(required | set(optional_artifacts)):
            if not isinstance(name, str) or re.fullmatch(r'[A-Za-z0-9_.-]+', name) is None or name in ('.', '..'):
                raise ValueError('original artifact name is not confined')
            path = Path(logs) / name
            if not path.exists() and not path.is_symlink():
                if name in required:
                    errors.append('required original artifact absent: ' + name)
                continue
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError('original artifact is indirect or shared')
            receipt['artifacts'][name] = dict(bytes=info.st_size,
                sha256=_deadline_hash(path, deadline) if deadline is not None else hash_file(path))
        receipt['artifact_scan_complete'] = True
        if execution_validator is not None:
            _check_deadline(deadline)
            execution = execution_validator(logs, result.get('raw_reward'),
                dict(execution_context or {}, qualification_deadline=deadline))
            receipt['execution_receipt'] = execution
            _check_deadline(deadline)
            if execution.get('qualified') is not True:
                errors.append('registered original execution receipt is unqualified')
    except TimeoutError:
        errors.append('original artifact qualification deadline exhausted')
    except Exception as exc:
        errors.append('original artifact qualification unavailable: '+type(exc).__name__)
    if errors:
        receipt.update(qualified=False, reward=None, status='infrastructure_error', grader_execution='infrastructure_error')
    return receipt


def registered_grade_receipt(result, logs, *, qualification_budget, source_check=None, **options):
    """Charge final file identities/JSON/hook/source checks to the shared budget."""
    deadline = None
    try:
        deadline = qualification_budget.begin()
    except TimeoutError:
        # grade_receipt initializes retained raw values even with no scan time.
        return grade_receipt(result, logs, deadline=time.monotonic(), **options)
    try:
        receipt = grade_receipt(result, logs, deadline=deadline, **options)
        _check_deadline(deadline)
        if source_check is not None:
            receipt.update(source_check(deadline))
            _check_deadline(deadline)
            if not receipt.get('private_original_tests_unchanged') or not receipt.get('scoring_receipt_source_unchanged'):
                receipt.update(qualified=False, reward=None)
                receipt['errors'].append('original source identity qualification failed')
    except TimeoutError:
        qualification_budget.exhausted = True
        receipt.update(qualified=False, reward=None, grader_execution='infrastructure_error')
        receipt['errors'].append('complete original qualification deadline exhausted')
    except Exception as exc:
        receipt.update(qualified=False, reward=None, grader_execution='infrastructure_error')
        receipt['errors'].append('complete original source qualification failed: '+type(exc).__name__)
    finally:
        qualification_budget.finish(deadline)
    if not qualification_budget.receipt()['within_budget']:
        receipt.update(qualified=False, reward=None, grader_execution='infrastructure_error')
        if 'execution_receipt' in receipt:
            receipt['execution_receipt']['qualified'] = False
    return receipt


def retained_module():
    path=str(ROOT/'benchmark/harness')
    if path not in sys.path:sys.path.insert(0,path)
    import retained_grading
    return retained_grading


def _runtime_script():
    import importlib.util
    spec=importlib.util.spec_from_file_location('agentsfs_original_sdk_setup',ROOT/'scripts/original-graders.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
