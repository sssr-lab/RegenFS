"""Bounded public-only audit decisions around the unchanged GoalAuditor."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json

from .environment import RedactedEvents
from . import core


@dataclass(frozen=True)
class AuditDecision:
    outcome: str
    verdict: dict | None
    feedback: str | None
    transport_id: str | None
    error: dict | None
    budget: dict
    verification_scope: str = "public evidence only; official scoring is separate"


class PublicGoalAudit:
    """Finite independent verification without changing native Goal or agent quotas.

    An incomplete assessment gives feedback to an eligible next outer attempt.
    Transport errors remain distinct from task incompleteness and official score.
    """

    def __init__(self, spec, *, instruction, task_identity, events, environment, budget=None):
        policy = core.goal_policy(spec)
        if policy is None:
            raise ValueError("public auditing requires explicit goal_capture policy")
        if budget is None:
            budget = core.AuditorBudget(policy["auditor"], policy["max_rounds"])
        if not isinstance(budget, core.AuditorBudget):
            raise TypeError("verifier requires its independent AuditorBudget, never the agent ledger")
        if not isinstance(instruction, str) or not instruction:
            raise ValueError("original instruction must be supplied verbatim")
        environment.assert_public({"goal": instruction, "task_identity": task_identity})
        self.instruction = instruction
        self.task_identity = json.loads(json.dumps(task_identity))
        self.instruction_sha256 = hashlib.sha256(instruction.encode()).hexdigest()
        self.max_rounds = policy["max_rounds"]
        self.budget = budget
        self.environment = environment
        self.events = RedactedEvents(events, environment)
        self.auditor = core.GoalAuditor(policy["auditor"], budget, self.events, environment.auditor)
        self.attempts = set()

    def audit(self, evidence, *, attempt_id):
        if type(attempt_id) is not int or not 1 <= attempt_id <= self.max_rounds or attempt_id in self.attempts:
            raise ValueError("audit attempt is duplicate or outside original round ceiling")
        if evidence.get("goal") != self.instruction or evidence.get("task_identity") != self.task_identity:
            raise ValueError("audit evidence changed original task identity or instruction")
        if core.evidence_wire_bytes(evidence) > core.PUBLIC_EVIDENCE_WIRE_MAX_BYTES:
            raise ValueError("public evidence exceeds original wire ceiling before reservation")
        # Exported copies only: original task state/session databases are untouched.
        safe = self.environment.redact(evidence)
        if safe.get("goal") != self.instruction or safe.get("task_identity") != self.task_identity:
            raise ValueError("original task contains credential material")
        self.attempts.add(attempt_id)
        audit_id, round_id = f"pi-audit-{attempt_id:04d}", f"pi-attempt-{attempt_id:04d}"
        try:
            self.budget.begin_audit()
            verdict, transport_id = self.auditor.audit(safe, audit_id=audit_id, round_id=round_id)
            verdict = self.environment.redact(verdict)
            achieved = verdict["achieved"]
            outcome = "public_complete" if achieved else "continue" if attempt_id < self.max_rounds else "incomplete"
            feedback = core.continuation_prompt(self.instruction, verdict, attempt_id + 1, self.max_rounds) if outcome == "continue" else None
            decision = AuditDecision(outcome, verdict, feedback, transport_id, None, self.budget.snapshot())
        except Exception as error:
            category = "audit_error"
            details = self.environment.redact({"type": type(error).__name__, "message": str(error)})
            decision = AuditDecision(category, None, None, None, details, self.budget.snapshot())
        self.events.emit("pi-public-audit-decision", attempt_id=attempt_id,
                         instruction_sha256=self.instruction_sha256, decision=decision.__dict__)
        return decision
