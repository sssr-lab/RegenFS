"""Separate host transport credentials from task child environments."""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib

from . import core

DISTINCT_CREDENTIALS = "distinct-provider-credentials-v1"
SHARED_HOST_PROVIDER = "shared-host-provider-v1"
HOST_GATE_TRANSPORT = "host-http-gate-v1"


def credential_policy(spec):
    """Public declaration only; it cannot attest to a caller's transport."""
    selected = spec.get("credential_policy", DISTINCT_CREDENTIALS)
    if selected not in (DISTINCT_CREDENTIALS, SHARED_HOST_PROVIDER):
        raise ValueError("unknown provider credential policy")
    return selected


@dataclass(frozen=True)
class EnvironmentPlan:
    worker: dict = field(repr=False)
    task: dict = field(repr=False)
    auditor: dict = field(repr=False)
    secrets: tuple = field(repr=False)
    credential_policy: str = DISTINCT_CREDENTIALS

    def redact(self, value):
        # Legacy redaction handles values/sensitive field names. Path dictionary
        # keys can themselves contain credentials, so sanitize those exports too.
        def keys(item):
            if isinstance(item, dict):
                result = {}
                for name, child in item.items():
                    safe = name
                    if isinstance(name, str) and any(secret in name for secret in self.secrets):
                        safe = "[REDACTED_NAME_" + hashlib.sha256(name.encode()).hexdigest()[:16] + "]"
                    result[safe] = keys(child)
                return result
            if isinstance(item, list):
                return [keys(child) for child in item]
            return item
        return core.redact(keys(value), self.secrets)[0]

    def assert_public(self, value):
        """Known credential bytes cannot be rewritten in original public inputs."""
        def contains(item):
            if isinstance(item, str):
                return any(secret in item for secret in self.secrets)
            if isinstance(item, dict):
                return any(contains(name) or contains(child) for name, child in item.items())
            if isinstance(item, (list, tuple)):
                return any(contains(child) for child in item)
            return False
        if contains(value):
            raise ValueError("public instruction or identity contains a known credential")
        return value


def environment_plan(environment, spec, *, provider_transport=None):
    """Plan credential placement for a trusted caller's actual transport.

    Only the common host-gate runner/replayer passes HOST_GATE_TRANSPORT. This
    caller argument is never taken from a run specification. Under the shared
    policy the worker and task receive sanitized children;
    the host agent gate reads its key separately and the host auditor receives
    only its declared key/endpoint names.
    """
    selected = credential_policy(spec)
    if provider_transport not in (None, HOST_GATE_TRANSPORT):
        raise ValueError("unknown provider credential transport")
    shared_host = selected == SHARED_HOST_PROVIDER
    if shared_host and provider_transport != HOST_GATE_TRANSPORT:
        raise ValueError("shared-host-provider-v1 requires the common host HTTP gate")
    policy = core.goal_policy(spec)
    # A W4 script answers in the model's place inside the guest: no provider
    # credential and no auditor, so such a row declares no goal_capture. A Goal
    # row whose verifier is disabled has no auditor either.
    if policy is None and not spec.get("model", {}).get("script") and not core.verifier_disabled(spec):
        raise ValueError("auditing requires explicit goal_capture.enabled=true")
    agent_name = spec.get("model", {}).get("key_env", "OPENAI_API_KEY")
    agent_key = environment.get(agent_name)
    auditor_key = environment.get(policy["auditor"]["key_env"]) if policy else None
    if agent_key and auditor_key and agent_key == auditor_key and not shared_host:
        raise ValueError("worker and auditor credentials have identical values; isolation unavailable")
    task = core.child_environment(environment, spec)
    worker = dict(task)
    if agent_key and not shared_host:
        worker[agent_name] = agent_key
    auditor = {name: environment[name] for name in
               (policy["auditor"]["key_env"], policy["auditor"]["base_url_env"]) if name in environment} if policy else {}
    return EnvironmentPlan(worker, dict(task), auditor,
                           tuple(dict.fromkeys(core.sensitive_values(environment, spec))), selected)


class RedactedEvents:
    """Never send unredacted auditor payloads/errors to artifact producers."""

    def __init__(self, events, environment):
        self.events = events
        self.environment = environment

    def emit(self, event, **fields):
        return self.events.emit(event, **self.environment.redact(fields))
