"""Four independent read-only views; structured output works without a TTY."""
import json
from collections import deque
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import uuid

VIEWS = ("pi_activity", "goal_verification_budget", "checkpoint_restore_gate", "resources_usage_errors_cleanup")


def worker_record(value):
    """Unwrap only declared real transport envelopes, retaining source metadata."""
    if value.get("event") in ("crab-worker", "agentsfs-worker"):
        return value.get("raw") or {}
    return value


class MonitorState:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.offset = 0
        self.file_identity = None
        self.resets = 0
        self.reset()

    def reset(self):
        self.activity, self.checkpoint, self.resource = (deque(maxlen=20) for _ in range(3))
        self.native_goal, self.identity = {}, None
        self.ledger = None
        self.verification = "not_run"
        self.external_budget, self.auditor_budget, self.audit = None, None, None
        self.limits, self.attempt_limits = None, None
        self.attempt = None

    def consume(self, value):
        event = value.get("event", "")
        self.identity = value.get("identity", self.identity)
        raw = worker_record(value)
        if event == "pi-gate-settled":
            self.external_budget = value.get("global_budget", self.external_budget)
        if event in ("audit_request_start", "audit_budget_settled"):
            self.auditor_budget = value.get("auditor_output_budget", value.get("global_budget", self.auditor_budget))
        if event == "audit_request_start":
            self.audit = dict(status="running")
        elif event == "pi-public-audit-decision":
            self.audit = dict(value.get("decision") or {}, status="completed", attempt=value.get("attempt_id"))
            self.auditor_budget = self.audit.get("budget", self.auditor_budget)
        if event == "attempt-budget-declared":
            self.attempt_limits = value.get("attempt_limits", value.get("limits", self.attempt_limits))
        if event in ("attempt-budget-declared", "attempt-started"):
            self.limits = value.get("native_limits", self.limits)
        if event in ("attempt-started", "verification-completed") and type(value.get("attempt")) is int:
            self.attempt = value["attempt"]
        if raw.get("event") == "pi-worker":
            native = raw.get("native") or {}
            name = native.get("event", "")
            self.identity = native.get("identity", self.identity)
            self.activity.append(dict(event=name, seq=native.get("seq"), timestampMs=native.get("timestampMs"),
                                      recovery_epoch=(self.identity or {}).get("recoveryEpoch")))
            receipt = (native.get("nativeGoal") or {}).get("goal")
            if receipt:
                self.native_goal = receipt
            entry = native.get("entry", {})
            if entry.get("customType") == "pi-codex-goal":
                data = entry.get("data", {})
                if data.get("goal"):
                    self.native_goal = data["goal"]
                elif data.get("goalId") == self.native_goal.get("goalId") and data.get("usage"):
                    self.native_goal = dict(self.native_goal, usage=data["usage"], status=data.get("status", self.native_goal.get("status")))
            self.ledger = native.get("ledger", self.ledger)
            if any(word in name for word in ("checkpoint", "restore", "gate", "recovery", "save", "agentsfs.tool.accepted")):
                self.checkpoint.append(event_summary(value))
            if any(word in name for word in ("resource", "error", "cleanup", "closed", "failed")):
                self.resource.append(event_summary(value))
        if any(word in event for word in ("checkpoint", "restore", "gate", "recovery", "save")):
            self.checkpoint.append(event_summary(value))
        if any(word in raw.get("event", "") for word in ("resource", "error", "cleanup", "closed", "fenced")):
            self.resource.append(event_summary(value))
        if event == "verification-completed":
            self.verification = value.get("verification", {}).get("status", self.verification)
            self.external_budget = value.get("external_output_budget", self.external_budget)
            self.auditor_budget = value.get("auditor_output_budget", self.auditor_budget)
            self.ledger = value.get("native_total_ledger", self.ledger)

    def update(self):
        path = self.directory / "events.jsonl"
        if path.is_file():
            info = path.stat()
            identity = (info.st_dev, info.st_ino)
            if self.file_identity != identity or info.st_size < self.offset:
                if self.file_identity is not None:
                    self.resets += 1
                self.reset()
                self.offset, self.file_identity = 0, identity
            with path.open("rb") as stream:
                stream.seek(self.offset)
                while True:
                    line = stream.readline()
                    if not line.endswith(b"\n"):
                        break  # leave an incomplete append for the next update
                    self.offset = stream.tell()
                    try:
                        self.consume(json.loads(line))
                    except (ValueError, UnicodeDecodeError):
                        continue
        return self.render()

    def render(self):
        directory = self.directory
        manifest = json.loads((directory / "manifest.json").read_text())
        goal = json.loads((directory / "status.json").read_text()) if (directory / "status.json").exists() else {}
        native_goal, identity = self.native_goal, self.identity or manifest.get("identity")
        ledger = self.ledger if self.ledger is not None else goal.get("ledger", manifest.get("native_total_ledger", manifest.get("ledger")))
        verification = self.verification if self.verification != "not_run" else goal.get("verification_status", "not_run")
        attempts = goal.get("attempts", manifest.get("attempts")) or []
        audit = self.audit
        if attempts:
            last = attempts[-1]
            if not native_goal:
                native_goal = dict(goalId=last.get("native_goal_id"), status=last.get("native_goal_status"))
            if audit is None and last.get("audit"):
                audit = dict(last["audit"], status="completed", attempt=last.get("audit_attempt_id"))
            if self.verification == "not_run":
                outcome = (last.get("audit") or {}).get("outcome")
                verification = ("verified" if outcome == "public_complete" else outcome) or last.get("verification", {}).get("status", verification)
        shared = self.external_budget if self.external_budget is not None else goal.get("external_output_budget", manifest.get("external_output_budget"))
        auditor_budget = self.auditor_budget if self.auditor_budget is not None else goal.get("auditor_output_budget", manifest.get("auditor_output_budget"))
        return render_views(directory, goal, native_goal, identity, ledger, verification, self,
                            audit=audit, shared=shared, auditor_budget=auditor_budget, manifest=manifest, attempts=attempts)


def numbers(value, names):
    """Views contain declared counters only, never nested payloads or feedback."""
    value = value if isinstance(value, dict) else {}
    return {name: value[name] for name in names if name in value and
            (value[name] is None or type(value[name]) in (int, float, bool))}


NATIVE_COUNTERS = ("requests", "tokens", "tools", "continuations", "turns", "recoveries", "unknownUsage")
NATIVE_LIMITS = ("maxModelRequests", "maxTokens", "maxTools", "maxTurns", "maxContinuations", "deadlineMs", "settleTimeoutMs")
OUTPUT_COUNTERS = ("max_requests", "issued_requests", "max_total_output_tokens", "charged_budget_output_tokens",
                   "inflight_reserved_output_tokens", "available_output_tokens", "remaining_wall_s", "settlement_complete")
SCOPE_COUNTERS = ("issued_requests", "charged_output_tokens", "known_output_tokens", "known_input_tokens",
                  "known_total_tokens", "conservative_settlements")
AUDIT_OUTCOMES = ("public_complete", "continue", "incomplete", "audit_error", "budget_exhausted")


def event_summary(value):
    """Gate events may contain full HTTP payloads; never forward their raw body."""
    raw = worker_record(value)
    native = raw.get("native") if raw.get("event") == "pi-worker" else raw
    native = native if isinstance(native, dict) else {}
    summary = dict(event=value.get("event"), native_event=native.get("event"),
                   counters=numbers(native, ("seq", "sequence", "timestampMs", "timestamp_ns", "monotonic_ns",
                                             "epoch", "inflight", "generation")),
                   identity=numbers(native.get("identity", value.get("identity")),
                                    ("attemptId", "recoveryEpoch", "controlEpoch")))
    # Samples retain measured values, not free-form errors or process arguments.
    sample = native.get("sample")
    if isinstance(sample, dict):
        summary["sample"] = numbers(sample, ("pid", "timestamp_ns", "monotonic_ns", "cpu_seconds",
                                             "rss_bytes", "kernel_peak_rss_bytes"))
        if sample.get("status") in ("available", "unavailable", "process_missing", "identity_raced"):
            summary["sample"]["status"] = sample["status"]
        summary["sample"]["io"] = numbers(sample.get("io"),
            ("rchar", "wchar", "syscr", "syscw", "read_bytes", "write_bytes", "cancelled_write_bytes"))
    return summary


def audit_view(audit):
    if not isinstance(audit, dict):
        return dict(status="not_run")
    verdict = audit.get("verdict") or {}
    return dict(status=audit.get("status") if audit.get("status") in ("running", "completed") else "completed",
                outcome=audit.get("outcome") if audit.get("outcome") in AUDIT_OUTCOMES else None,
                achieved=verdict.get("achieved") if type(verdict.get("achieved")) is bool else None,
                attempt=audit.get("attempt") if type(audit.get("attempt")) is int else None,
                verification_scope="public evidence only; official scoring is separate")


def render_views(directory, goal, native_goal, identity, ledger, verification, state, *, audit=None, shared=None, auditor_budget=None,
                 manifest=None, attempts=()):
    manifest = manifest or {}
    native_usage = native_goal.get("usage")
    if native_usage is None and "tokensUsed" in native_goal:
        native_usage = dict(tokensUsed=native_goal["tokensUsed"], timeUsedSeconds=native_goal.get("timeUsedSeconds"))
    config_path = directory / "worker-config.json"
    configured = json.loads(config_path.read_text()).get("limits") if config_path.is_file() else None
    limits = numbers(state.limits if state.limits is not None else manifest.get("native_limits", configured), NATIVE_LIMITS)
    if "maxTokens" not in limits and "total_token_limit" in manifest:
        limits["maxTokens"] = manifest["total_token_limit"]
    attempt_limits = numbers(state.attempt_limits if state.attempt_limits is not None else manifest.get("attempt_limits"),
                             ("max_attempts", "harness_max_attempts", "auditor_max_rounds"))
    agent_view = (dict(token_unit="output tokens including reasoning", scope="agent only across attempts and recoveries",
                       counters=numbers(shared, OUTPUT_COUNTERS),
                       usage=numbers((shared.get("usage_by_scope") or {}).get("agent"), SCOPE_COUNTERS))
                  if isinstance(shared, dict) else None)
    verifier_view = (dict(scope="independent auxiliary verifier; never debits the agent budget",
                          deadline_scope="fresh bounded deadline per assessment; original agent watchdog is not reset",
                          counters=numbers(auditor_budget, OUTPUT_COUNTERS + ("max_rounds", "audit_calls", "timeout_seconds")),
                          usage=numbers((auditor_budget.get("usage_by_scope") or {}).get("auditor"), SCOPE_COUNTERS))
                     if isinstance(auditor_budget, dict) else None)
    counters = numbers(ledger, NATIVE_COUNTERS) if ledger is not None else None
    attempt = state.attempt if state.attempt is not None else (identity or {}).get("attemptId")
    if attempts and (attempt is None or attempt == 0):
        attempt = attempts[-1].get("attempt")
    from goal import BUDGET_CONFIGURATION_FIELDS, BUDGET_CONFIGURATION_SOURCES
    configuration = {name: dict(value=row["value"], source=row["source"])
                     for name, row in (manifest.get("budget_configuration") or {}).items()
                     if name in BUDGET_CONFIGURATION_FIELDS and isinstance(row, dict)
                     and row.get("source") in BUDGET_CONFIGURATION_SOURCES and "value" in row
                     and (row.get("value") is None or type(row.get("value")) in (int, float))}
    goal_view = dict(native_goal_id=native_goal.get("goalId"), native_goal_status=native_goal.get("status"),
                     native_goal_usage=native_usage, verification_status=verification,
                     aggregate_ledger=counters, aggregate_ledger_scope="alias of native_total_budget.counters; agent only",
                     native_total_budget=dict(token_unit="total tokens (input + output)", scope="native Pi agent across all attempts and recoveries; excludes auditor",
                                              counters=counters, limits=limits, limit_scopes={
                                                  name: ("global across retries and recovery" if name == "maxContinuations" else
                                                         "original agent execution watchdog including elapsed inter-round verifier time" if name == "deadlineMs" else
                                                         "per settle operation timeout" if name == "settleTimeoutMs" else
                                                         "native agent trial aggregate") for name in limits}),
                     budget_configuration=configuration, agent_external_output_budget=agent_view, auditor_output_budget=verifier_view, auditor=audit_view(audit),
                     execution_status=attempts[-1].get("execution_status") if attempts else None,
                     assessment_context=attempts[-1].get("assessment_context") if attempts else None,
                     assessment_native_goal_id=attempts[-1].get("assessment_native_goal_id") if attempts else None,
                     final_assessment={name: (manifest.get("final_assessment") or {}).get(name)
                                       for name in ("status", "reason", "attempt", "audit_attempt_id", "outcome", "assessment_context", "native_goal_id")},
                     attempt=attempt, attempt_limits=attempt_limits, completed_attempts=len(attempts),
                     public_limits=limits, recovery_epoch=(identity or {}).get("recoveryEpoch"), run_status=goal.get("status"))
    return dict(pi_activity=list(state.activity), goal_verification_budget=goal_view,
                checkpoint_restore_gate=list(state.checkpoint), resources_usage_errors_cleanup=list(state.resource),
                identity=identity, event_cursor=dict(offset=state.offset, resets=state.resets))


def views(directory):
    return MonitorState(directory).update()


def open_tmux(directory):
    if not shutil.which("tmux"):
        raise RuntimeError("tmux is unavailable; monitor without --tmux emits the same four structured views")
    directory = Path(directory).resolve(strict=True)
    session = "agentsfs-pi-monitor-" + uuid.uuid4().hex[:10]
    cli = Path(__file__).with_name("cli.py")
    def command(view):
        return shlex.join([sys.executable, str(cli), "monitor", "--run", str(directory), "--view", view, "--follow"])
    left = subprocess.check_output(["tmux", "new-session", "-d", "-s", session, "-n", "four-views",
                                    "-P", "-F", "#{pane_id}", command(VIEWS[0])], text=True).strip()
    right = subprocess.check_output(["tmux", "split-window", "-h", "-t", left, "-P", "-F", "#{pane_id}", command(VIEWS[1])], text=True).strip()
    subprocess.run(["tmux", "split-window", "-v", "-t", left, command(VIEWS[2])], check=True)
    subprocess.run(["tmux", "split-window", "-v", "-t", right, command(VIEWS[3])], check=True)
    subprocess.run(["tmux", "set-option", "-t", session, "pane-border-status", "top"], check=True)
    return dict(session=session, views=list(VIEWS), run=str(directory),
                attach_command=shlex.join(["tmux", "attach-session", "-t", session]))
