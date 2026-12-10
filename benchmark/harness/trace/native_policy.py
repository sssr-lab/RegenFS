"""Opt-in provider-native limits; accounting continues without aggregate vetoes."""
import copy
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit
from capture_common import canonical_hash

PROFILE = 'provider-native-live-v1'
AGGREGATE_FIELDS = ('max_model_requests', 'max_tool_calls', 'max_total_output_tokens')


def native(spec):
    return spec.get('live_budget_profile') == PROFILE


def positive(value, label):
    if type(value) is not int or value <= 0:
        raise ValueError(label + ' must be an explicit positive integer')
    return value


def endpoint_hash(value):
    parsed = urlsplit(value)
    if parsed.scheme != 'https' or not parsed.netloc or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ValueError('native endpoint must be credential-free HTTPS')
    return hashlib.sha256(value.rstrip('/').encode('utf-8')).hexdigest()


def resolve(spec):
    if not native(spec):
        return None
    if spec.get('purpose') != 'live' or spec.get('aggregate_enforcement') != 'none':
        raise ValueError('native policy requires purpose=live and explicit aggregate_enforcement=none')
    if any(key not in spec or spec[key] is not None for key in AGGREGATE_FIELDS):
        raise ValueError('native aggregate request/tool/output declarations must all be explicit null')
    watchdog = positive(spec.get('watchdog_s'), 'native watchdog_s')
    timeout = positive(spec.get('timeout_s'), 'native round timeout_s')
    execution = positive(spec.get('exec_timeout_s'), 'native exec_timeout_s')
    if execution > min(timeout, watchdog):
        raise ValueError('native explicit exec timeout must fit the declared round timeout and watchdog')
    if spec.get('execution_profile') != 'foreground-workspace-v2' or spec.get('tool_schema_profile') not in ('foreground-exec-or-no-tools-v2', 'foreground-exec-2026.10.3-or-no-tools-v1'):
        raise ValueError('native policy requires foreground-workspace-v2 and the explicit native no-tools schema v2')
    if spec.get('provider_failure_policy') != 'bounded-provider-v1':
        raise ValueError('native policy requires explicit provider output-limit veto without hidden retry')
    goal = spec.get('goal_capture', {})
    if not isinstance(goal, dict) or goal.get('enabled') is not True:
        raise ValueError('native policy requires the existing explicitly enabled goal loop')
    if positive(goal.get('max_rounds'), 'native goal max_rounds') > 40:
        raise ValueError('native goal cap exceeds the existing monitor policy maximum40')
    if type(goal.get('auditor', {}).get('max_output_tokens')) is not int or goal['auditor']['max_output_tokens'] != 1600:
        raise ValueError('native agent policy retains explicitly declared auditor role cap1600')
    model = spec.get('model', {})
    if not isinstance(model, dict) or not isinstance(model.get('id'), str) or not model['id'] or any(ord(char) < 32 for char in model['id']):
        raise ValueError('native model ID must be explicit and nonempty')
    if model.get('api') != 'openai-responses':
        raise ValueError('native model requires explicit verified openai-responses API')
    binding = model.get('native_profile')
    if not isinstance(binding, dict) or set(binding) != {'artifact', 'sha256'}:
        raise ValueError('native model requires artifact path and byte SHA256')
    path = Path(binding['artifact'])
    if not path.is_absolute() or not re.fullmatch('[0-9a-f]{64}', binding.get('sha256', '')):
        raise ValueError('native metadata requires absolute artifact path and SHA256')
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, 'O_NOFOLLOW', 0))
    except OSError as exc:
        raise ValueError('native metadata artifact unavailable or symlinked') from exc
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1024 * 1024:
            raise ValueError('native metadata must be a bounded single-link regular artifact')
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024 or hashlib.sha256(raw).hexdigest() != binding['sha256']:
        raise ValueError('native provider metadata byte hash differs')
    data = json.loads(raw)
    expected = {'schema_version': 1, 'kind': 'provider-model-capabilities-v1',
                'model': model.get('id'), 'api': model['api'], 'endpoint_sha256': endpoint_hash(model['base_url'])}
    if not isinstance(data, dict) or type(data.get('schema_version')) is not int or any(data.get(key) != value for key, value in expected.items()):
        raise ValueError('native metadata model/API/endpoint identity differs')
    if set(data) != set(expected) | {'context_window', 'max_output_tokens', 'supported_reasoning_efforts', 'default_reasoning_effort', 'source'}:
        raise ValueError('native normalized metadata contains unknown fields')
    source = data.get('source', {})
    if (not isinstance(source, dict) or set(source) != {'method', 'retrieved_at', 'raw_response_sha256'} or
            source.get('method') != 'authenticated_GET_models' or
            not re.fullmatch('[0-9a-f]{64}', source.get('raw_response_sha256', '')) or
            not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|\+00:00)', source.get('retrieved_at', ''))):
        raise ValueError('native metadata discovery provenance is missing')
    try:
        timestamp = datetime.fromisoformat(source['retrieved_at'].replace('Z', '+00:00'))
        if timestamp.tzinfo is None or timestamp.utcoffset().total_seconds() != 0:
            raise ValueError('native discovery timestamp must be aware UTC')
    except ValueError as exc:
        raise ValueError('native metadata retrieval timestamp is invalid') from exc
    cap = positive(data.get('max_output_tokens'), 'native provider response maximum')
    context = positive(data.get('context_window'), 'native provider context window')
    if cap > context:
        raise ValueError('native response maximum exceeds native context')
    efforts = data.get('supported_reasoning_efforts')
    if (not isinstance(efforts, list) or not efforts or
            any(not isinstance(effort, str) or effort not in ('none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max') for effort in efforts) or
            len(set(efforts)) != len(efforts) or
            data.get('default_reasoning_effort') not in efforts or model.get('thinking') not in efforts):
        raise ValueError('native reasoning effort must be explicit and supported by metadata')
    for key in ('max_output_tokens', 'context_window'):
        if key in model and (type(model[key]) is not int or model[key] != data[key]):
            raise ValueError('native model override differs from provider metadata')
    effective = copy.deepcopy(model)
    effective.update(max_output_tokens=cap, context_window=context)
    return {'id': PROFILE, 'aggregate_enforcement': 'none', 'aggregate_limit_applicability': 'not_applicable',
            'resolved_spec_sha256': canonical_hash(spec),
            'watchdog_s': watchdog, 'round_timeout_s': timeout, 'exec_timeout_s': execution,
            'agent_limit_source': 'verified_provider_metadata', 'auditor_limit_source': 'explicit_role_cap1600',
            'scope': 'agent-native/auditor-role-bounded; shared continuous accounting, not billing',
            'metadata_sha256': binding['sha256'], 'metadata': data, 'model': effective}


def effective_model(spec):
    policy = resolve(spec)
    return policy['model'] if policy else spec.get('model', {})


def watchdog(spec):
    return resolve(spec)['watchdog_s'] if native(spec) else spec.get('timeout_s', 900)
