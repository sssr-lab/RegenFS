"""Bounded HTTP facts for an explicitly opted-in auditor retry policy.

No prose error message is promoted into a successful verdict or token usage.
"""
from __future__ import annotations

from datetime import timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
import math
import time

AUDITOR_RETRY_POLICY = 'bounded-transient-audit-v1'
PERMANENT_CODES = {
    'insufficient_quota', 'quota_exceeded', 'billing_hard_limit_reached', 'billing_not_active',
    'insufficient_balance', 'payment_required', 'account_deactivated', 'invalid_api_key',
    'authentication_error', 'permission_error', 'access_denied', 'forbidden',
    'content_filter', 'content_policy_violation', 'policy_violation', 'safety_rejection',
    'session_blocked_by_cyber_policy', 'model_not_found', 'context_length_exceeded',
    'max_output_tokens', 'output_limit_exceeded', 'invalid_request_error',
    'quota_error', 'billing_error', 'authentication_failed', 'unauthorized',
}
RATE_CODES = {'rate_limit_exceeded', 'rate_limit_error', 'requests_rate_limit_exceeded',
              'tokens_rate_limit_exceeded', 'too_many_requests', 'request_rate_limit_exceeded'}
BUSY_CODES = {'server_busy', 'server_overloaded', 'overloaded', 'overloaded_error',
              'temporarily_unavailable', 'service_unavailable'}
GENERIC_ERROR_TYPES = {'api_error', 'server_error', 'upstream_error'}
ALLOWED_HEADERS = {'retry-after', 'date', 'x-ratelimit-limit-requests', 'x-ratelimit-limit-tokens',
    'x-ratelimit-remaining-requests', 'x-ratelimit-remaining-tokens',
    'x-ratelimit-reset-requests', 'x-ratelimit-reset-tokens'}


def retry_after_fact(value, *, now=None):
    fact = {'present': value is not None, 'valid': False, 'seconds': None, 'format': None}
    if value is None:
        return fact
    try:
        seconds = float(value.strip())
        if not math.isfinite(seconds) or seconds < 0:
            return fact
        fact.update(valid=True, seconds=seconds, format='delay-seconds')
        return fact
    except (ValueError, TypeError, AttributeError):
        pass
    try:
        date = parsedate_to_datetime(value)
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        seconds = max(0, date.timestamp() - (time.time() if now is None else now))
        if not math.isfinite(seconds):
            return fact
        fact.update(valid=True, seconds=seconds, format='http-date')
    except (ValueError, TypeError, OverflowError, AttributeError):
        pass
    return fact


def http_error_facts(status, headers, raw, *, body_truncated=False, now=None):
    headers = {str(key).lower(): str(value) for key, value in (headers.items() if headers else [])}
    allowed = {key: value[:512] for key, value in headers.items() if key in ALLOWED_HEADERS}
    request_ids = {key: hashlib.sha256(value.encode()).hexdigest() for key, value in headers.items()
                   if key in ('x-request-id', 'request-id', 'openai-request-id')}
    code = error_type = None
    parsed = False
    if not body_truncated:
        try:
            data = json.loads(raw)
            problem = data.get('error', data) if isinstance(data, dict) else None
            if isinstance(problem, dict):
                parsed = True
                code, error_type = problem.get('code'), problem.get('type')
        except (ValueError, UnicodeDecodeError):
            pass
    values = {value.lower() for value in (code, error_type) if isinstance(value, str)}
    # A specific code is authoritative. A generic API wrapper may accompany it,
    # but an unknown or conflicting code/type is not evidence of transience.
    def explicit_category(category):
        if code is not None:
            return (isinstance(code, str) and code.lower() in category and
                    (error_type is None or isinstance(error_type, str) and
                     error_type.lower() in category | GENERIC_ERROR_TYPES))
        return isinstance(error_type, str) and error_type.lower() in category
    retry_after = retry_after_fact(headers.get('retry-after'), now=now)
    retryable, reason = False, 'unclassified_http_error'
    if values & PERMANENT_CODES or status in (400, 401, 403, 404, 405, 409, 410, 413, 414, 415, 422, 451):
        reason = 'permanent_quota_auth_policy_or_request_error'
    elif body_truncated:
        reason = 'truncated_error_body'
    elif retry_after['present'] and not retry_after['valid']:
        reason = 'invalid_retry_after'
    elif parsed and status == 429 and explicit_category(RATE_CODES):
        retryable, reason = True, 'explicit_rate_limit'
    elif parsed and 500 <= status <= 599 and explicit_category(BUSY_CODES):
        retryable, reason = True, 'explicit_service_busy'
    return {'schema_version': 1, 'status': status, 'error_json_parsed': parsed,
        'error_code': code[:128] if isinstance(code, str) else code if isinstance(code, (int, float)) else None,
        'error_type': error_type[:128] if isinstance(error_type, str) else None,
        'body_sha256': hashlib.sha256(raw).hexdigest(), 'body_captured_bytes': len(raw),
        'body_truncated': body_truncated, 'allowed_response_headers': allowed,
        'truncated_response_headers': [key for key, value in headers.items() if key in ALLOWED_HEADERS and len(value) > 512],
        'request_id_hashes': request_ids, 'retry_after': retry_after,
        'retryable': retryable, 'retry_reason': reason,
        'usage_observed': False, 'usage_unknown': True}
