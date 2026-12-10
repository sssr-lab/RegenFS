"""Global admission budget and public Goal bridge, outside recovery scope."""
from __future__ import annotations

from dataclasses import dataclass, field
import math
import time


class BudgetExhausted(RuntimeError):
    pass


def validate_budget_limits(limits):
    """Validate selected numeric limits without starting an execution clock."""
    for name in ("max_attempts", "max_requests", "max_tools", "max_continuations", "max_recoveries", "max_tokens", "max_turns"):
        if name not in limits:
            continue
        value = limits[name]
        if value is None:
            continue
        minimum = 0 if name in ("max_continuations", "max_recoveries") else 1
        if type(value) is not int or value < minimum:
            raise ValueError(name + " must be an integer >= " + str(minimum))
    wall = limits["wall_seconds"]
    if wall is not None and (type(wall) not in (int, float) or not math.isfinite(wall) or wall <= 0):
        raise ValueError("wall_seconds must be positive and finite")


# Pi's execution watchdog aborts and drains at the row's agent deadline
# (limits.deadlineMs). Every method's host side then waits this long for the
# settled result, plus the method's own bound on the boundary save that the
# abort awaits; a row without an agent deadline has no such wait bound.
AGENT_SETTLE_GRACE_S = 30


@dataclass
class Budget:
    max_attempts: int | None = 3
    max_continuations: int | None = 3
    max_requests: int | None = 100
    max_tokens: int | None = None
    max_turns: int | None = None
    max_tools: int | None = 300
    max_recoveries: int | None = 3
    wall_seconds: float | None = 1800
    bash_timeout_seconds: int | None = None
    started: float = field(default_factory=time.monotonic)
    ledger: dict = field(default_factory=lambda: dict(requests=0, tokens=0, tools=0,
                                                    continuations=0, turns=0, recoveries=0, unknownUsage=0))

    def __post_init__(self):
        validate_budget_limits(vars(self))

    @property
    def remaining_seconds(self):
        return math.inf if self.wall_seconds is None else max(0, self.wall_seconds - (time.monotonic() - self.started))

    def admit(self):
        if self.remaining_seconds <= 0:
            raise BudgetExhausted("global wall deadline")
        if self.max_tokens is not None and self.ledger.get("unknownUsage", 0):
            raise BudgetExhausted("provider usage unknown under an explicit global token ceiling")
        for name, maximum in (("requests", self.max_requests), ("tools", self.max_tools),
                              ("tokens", self.max_tokens), ("turns", self.max_turns)):
            if maximum is not None and self.ledger.get(name) is not None and self.ledger[name] >= maximum:
                raise BudgetExhausted("global " + name + " limit")

    def observe(self, ledger):
        # Worker accepts the previous aggregate ledger on startup. Native session
        # recovery must never replace this outer ledger with historical counters.
        for name in ("requests", "tokens", "tools", "continuations", "turns"):
            value = ledger.get(name)
            if value is None:
                if name == "tokens":
                    self.ledger["unknownUsage"] += 1
            elif self.ledger.get(name) is not None:
                if value < self.ledger[name]:
                    raise ValueError("worker ledger regressed: " + name)
                self.ledger[name] = value
        self.ledger["unknownUsage"] = max(self.ledger["unknownUsage"], ledger.get("unknownUsage", 0))
        if self.max_tokens is not None and self.ledger["unknownUsage"]:
            raise BudgetExhausted("provider usage unknown under an explicit global token ceiling")

    def worker_limits(self):
        self.admit()
        limits = {key: value for key, value in dict(maxModelRequests=self.max_requests,
                    maxTools=self.max_tools, maxContinuations=self.max_continuations).items() if value is not None}
        if self.wall_seconds is not None:
            limits['deadlineMs'] = int(time.time() * 1000 + self.remaining_seconds * 1000)
        if self.max_tokens is not None:
            limits["maxTokens"] = self.max_tokens
        if self.max_turns is not None:
            limits["maxTurns"] = self.max_turns
        if self.bash_timeout_seconds is not None:
            limits["bashTimeoutSeconds"] = self.bash_timeout_seconds
        return limits


# Shared by manifests and the monitor; never contains environment or model bodies.
BUDGET_CONFIGURATION_FIELDS = ("max_attempts", "max_continuations", "max_requests", "max_tools",
                               "max_tokens", "max_turns", "wall_seconds", "max_output_tokens", "per_call_output_tokens")
BUDGET_CONFIGURATION_SOURCES = ("cli", "spec", "default", "external_budget", "spec_guard", "replay_single_attempt", "original_task", "not_limited", "research_condition")


def budget_configuration(budget, spec, *, max_requests=None):
    """Describe actual limits without admission, elapsed-time resets or ledger mutation."""
    values = dict(max_attempts=budget.max_attempts, max_continuations=budget.max_continuations,
                  max_requests=budget.max_requests, max_tools=budget.max_tools,
                  max_tokens=budget.max_tokens, max_turns=budget.max_turns, wall_seconds=budget.wall_seconds)
    declared = spec.get("budget_configuration", {})
    result = {}
    for name, value in values.items():
        provenance = declared.get(name, {})
        source = (provenance.get("source") if provenance.get("value") == value and
                  provenance.get("source") in BUDGET_CONFIGURATION_SOURCES else "external_budget")
        result[name] = dict(value=value, source=source)
    # Independently supplied Budget remains authoritative; keep the policy min guard.
    if max_requests is not None and max_requests != budget.max_requests:
        result["max_requests"] = dict(value=max_requests, source="spec_guard")
    if "max_total_output_tokens" in spec:
        value = spec["max_total_output_tokens"]
        previous = declared.get('max_output_tokens', {})
        source = previous.get('source') if previous.get('value') == value and previous.get('source') in BUDGET_CONFIGURATION_SOURCES else 'spec' 
        result["max_output_tokens"] = dict(value=value, source=source)
    model = spec.get("model", {})
    cap = model.get("maxTokens", model.get("max_output_tokens"))
    if cap is not None:
        result["per_call_output_tokens"] = dict(value=cap, source="spec")
    return result


def objective(task_identity: str, task_document: str, task_sha256: str, feedback: str = ""):
    value = (f"Complete the task described in the full immutable task document at "
             f"{task_document} (SHA256 {task_sha256}). Keep all its acceptance requirements. "
             "Use create_goal/get_goal/update_goal to track completion. External verification follows.")
    if feedback:
        value += "\nPublic feedback from the preceding attempt:\n" + feedback
    if len(value) > 8000:
        raise ValueError("goal objective exceeds public extension limit; put feedback in a document")
    return value
