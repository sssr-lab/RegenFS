"""Registered public task faults through native points and real Pi sessions.

The registry is independent of the retired runtime. Native drivers retain save
ownership; this coordinator associates an existing point with a settled public
session, injects the declared fault, and validates real continuation.
"""
from __future__ import annotations

from contextlib import contextmanager, nullcontext
import ast
import hashlib
import json
import math
from pathlib import Path
import re
import shutil
import sys
import time

from auditing import pi_transcript
from auditing import core as audit_core
from events import atomic_json, event_prefix, jsonl_prefix, projected_from
from methods.crab_recovery import REQUEST_WINDOW_TIMEOUT_S
from task_preparation import component
from verification import bounded_command_output, container_public_verify


SUPPORTED = {"agentsfs", "branchfs", "deltafs-core", "contextfs", "crab"}


@contextmanager
def replacement_ownership(worker):
    """Keep a replacement owned until its validated return to the main loop."""
    try:
        yield worker
    except BaseException as error:
        try:
            worker.close()
        except Exception as cleanup_error:
            raise RuntimeError(str(error) + "; restored owned worker cleanup failed: " + str(cleanup_error)) from error
        raise


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def observer_session(worker, system, shared, args=None):
    """One authoritative session.info read of an admission observer.

    A CRAB worker answers only once CRAB's own dump of the current request
    window has thawed the sandbox. That dump grows with the data and the disk
    ( W4c depth x CRAB,: 32.2 s for the first window on a slow
    disk). With a task deadline, allow the rest of its budget for the read;
    without one, use CRAB's native request-window wait for this RPC only.
    Other workers keep their 10 s read limit."""
    remaining = shared.require_time()
    if system == "crab":
        timeout = REQUEST_WINDOW_TIMEOUT_S if math.isinf(remaining) else remaining
    else:
        timeout = min(10, remaining)
    try:
        return worker.call("session.info", args, timeout=timeout)
    except TimeoutError:
        shared.require_time()  # the agent's own deadline ended the wait, not the observer
        raise


def worker_frames(records):
    for outer in records:
        frame = outer
        if outer.get("event") in ("agentsfs-worker", "crab-worker"):
            wrapped = outer.get("raw") or {}
            frame = wrapped.get("native") if wrapped.get("event") == "pi-worker" else None
        elif outer.get("event") == "pi-worker":
            frame = outer.get("native")
        if isinstance(frame, dict) and frame.get("type") == "event":
            yield frame, hashlib.sha256(json.dumps(outer, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def successful_task_tool(tool):
    if tool.get("translation_warning") or tool.get("result", {}).get("isError"):
        return False
    return tool.get("tool") in ("read", "write", "edit") or (tool.get("tool") == "bash" and
        type(tool.get("result", {}).get("details", {}).get("exitCode")) is int and
        tool["result"]["details"]["exitCode"] == 0)


def latest_session_task_tool(session, kinds):
    """Read the active public branch, never a newer entry on another branch."""
    entries = session.get("entries")
    if not isinstance(entries, list):
        return None
    indexed = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str) or entry["id"] in indexed:
            return None
        indexed[entry["id"]] = entry
    branch, visited, current = [], set(), session.get("leafId")
    if not isinstance(current, str) or not current:
        return None
    while current is not None:
        if not isinstance(current, str) or current in visited or current not in indexed:
            return None
        visited.add(current)
        entry = indexed[current]
        branch.append(entry)
        if "parentId" not in entry:
            return None
        current = entry["parentId"]
    for entry in branch:
        message = entry.get("message")
        if (entry.get("type") == "message" and isinstance(message, dict) and
                message.get("role") == "toolResult" and message.get("toolName") in kinds):
            call_id = message.get("toolCallId")
            if message.get("isError") is not False or not isinstance(call_id, str) or not call_id:
                return None
            return call_id, message["toolName"]
    return None


def latest_request_task_tool(payload, kinds):
    """Bind the latest task response to its actual ChatCompletions call name."""
    messages = payload.get("messages")
    if not isinstance(messages, list) or any(not isinstance(row, dict) for row in messages):
        return None
    calls = {}
    for row in messages:
        if row.get("role") != "assistant":
            continue
        for call in row.get("tool_calls") or []:
            if not isinstance(call, dict):
                return None
            call_id, function = call.get("id"), call.get("function")
            if (not isinstance(call_id, str) or not call_id or call_id in calls or
                    not isinstance(function, dict) or not isinstance(function.get("name"), str)):
                return None
            calls[call_id] = function["name"]
    for row in reversed(messages):
        if row.get("role") == "tool":
            call_id = row.get("tool_call_id")
            if not isinstance(call_id, str) or call_id not in calls:
                return None
            if calls[call_id] in kinds:
                return call_id, calls[call_id]
    return None


def enabled(spec):
    """Whether this row rolls back: the runner's rule (audited_runner) before resolve().

    A recovery policy is declared and the row is not a timing row.
    """
    if spec.get("evaluation", {}).get("purpose") == "timing":
        return False
    return spec.get("recovery") not in (None, {"enabled": False})


def resolve(root, spec):
    """Resolve unchanged registered JSON/Python/shell sources, never a grader."""
    policy = spec.get("recovery")
    if policy is None or policy == {"enabled": False}:
        return None
    if isinstance(policy, dict) and "selection" in policy:
        from seeded_recovery import resolve_seeded
        return resolve_seeded(spec)
    if policy not in ({"enabled": True}, {"enabled": True, "boundary": "tool"}):
        raise ValueError("recovery requires enabled=true and optional boundary=tool")
    if spec.get("system", "nocp") not in SUPPORTED:
        raise NotImplementedError("registered task recovery has no validated native point/session pairing for " + spec.get("system", "nocp"))
    if spec.get("goal_capture", {}).get("enabled") is not True:
        raise ValueError("registered recovery requires public Goal capture")
    identity = spec.get("identity", "")
    if not isinstance(identity, str) or identity.count(":") != 1:
        raise ValueError("registered recovery requires a public suite:task identity")
    suite, task = identity.split(":")
    suite = {"terminal-bench-2.0": "terminal-bench"}.get(suite, suite)
    if any(re.fullmatch(r"[A-Za-z0-9_-]+", value) is None for value in (suite, task)):
        raise ValueError("invalid registered recovery task identity")
    directory = Path(root) / "benchmark/harness/vm-scripts/task-hooks.d" / suite
    path = directory / (task + ".recovery.json")
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
        raise ValueError("registered recovery case must be a bounded regular file")
    case = json.loads(path.read_text())
    required = {"schema_version", "identity", "hook", "fault_paths", "approved_regenerable_paths"}
    if (not isinstance(case, dict) or not required.issubset(case) or set(case) - required - {"sandbox_validation", "managed_state_faults"} or
            case.get("schema_version") != 1 or case.get("identity") != suite + ":" + task):
        raise ValueError("registered recovery identity/schema differs")
    for name in ("fault_paths", "approved_regenerable_paths"):
        paths = case[name]
        if not isinstance(paths, list) or any(
                not isinstance(value, str) or not value or Path(value).is_absolute() or
                ".." in Path(value).parts or str(Path(value)) != value for value in paths):
            raise ValueError("registered recovery paths must be normalized mount-relative names")
        if len(paths) != len(set(paths)):
            raise ValueError("registered recovery path declarations cannot contain duplicates")
    if not case["fault_paths"]:
        raise ValueError("registered recovery requires declared fault paths")
    result = dict(case, case_path=str(path), case_sha256=digest(path), boundary=policy.get("boundary", "round"),
                  system=spec.get("system"))
    if case.get('managed_state_faults') and spec.get('task_state'):
        state = spec['task_state']
        managed = {key: state['managed_paths'][value] for key, value in state['environment'].items()}
        temporary = spec['temporary_state_profile']['backing_root']
        managed.update(TMP=temporary + '/tmp', VAR_TMP=temporary + '/var-tmp')
        expanded = []
        for key, name in case['managed_state_faults'].items():
            if key not in managed or not isinstance(name, str) or Path(name).name != name or name in ('.', '..'):
                raise ValueError('registered managed state fault path differs from declared task layout')
            relative = str(Path(managed[key]) / name)
            if Path(relative).is_absolute() or '..' in Path(relative).parts:
                raise ValueError('registered managed fault escapes task workspace')
            expanded.append(relative)
        result['fault_paths'] = [*case['fault_paths'], *expanded]
    for field, prefix in (("hook", "hook"), ("sandbox_validation", "validation")):
        if field not in case:
            continue
        name = case[field]
        if not isinstance(name, str) or Path(name).name != name:
            raise ValueError("registered recovery hook must be task-local")
        selected = directory / name
        if selected.is_symlink() or not selected.is_file():
            raise ValueError("registered recovery hook must be a regular source file")
        result[prefix + "_path"] = str(selected)
        result[prefix + "_sha256"] = digest(selected)
    if case["approved_regenerable_paths"] and "validation_path" not in result:
        raise ValueError("approved omission requires independent registered sandbox validation")
    declarations = [node.value for node in ast.parse(Path(result['hook_path']).read_text()).body
        if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == 'INSTALL_ROOTS'
                                               for target in node.targets)]
    if len(declarations) > 1:
        raise ValueError('registered install layout constant is duplicated')
    install = ast.literal_eval(declarations[0]) if declarations else None
    if install is not None:
        # Optional trusted hook metadata binds exact aliases, never discovers
        # targets or executes candidate code. Older hooks declare no such map.
        if (not isinstance(install, dict) or not install or any(not isinstance(path, str) for path in install) or
                list(install) != sorted(install) or
                any(not isinstance(path, str) or not Path(path).is_absolute() or path == '/' or
                    '..' in Path(path).parts or str(Path(path)) != path or
                    not isinstance(relative, str) or Path(relative).is_absolute() or
                    '..' in Path(relative).parts or str(Path(relative)) != relative or not Path(relative).parts
                    for path, relative in install.items()) or len(set(install.values())) != len(install)):
            raise ValueError('registered install layout constant is malformed')
        profile = spec.get('task_state_profile') or {}
        declaration = profile.get('install_roots') or {}
        if (profile.get('id') != 'workspace-home-alias-v1' or
                any(str(Path(relative).parent) != profile.get('backing_root') for relative in install.values()) or
                type(declaration.get('schema_version')) is not int or declaration['schema_version'] != 1 or
                not isinstance(declaration.get('paths'), list) or any(not isinstance(path, str) for path in declaration['paths']) or
                sorted(declaration['paths']) != list(install) or
                (spec.get('task_state') is not None and any(spec['task_state'].get('managed_paths', {}).get(path) != relative
                    for path, relative in install.items()))):
            raise ValueError('registered install artifact layout differs from prepared aliases')
    return result


def validate_budget(case, budget):
    if case and not (case.get("selection") and case.get("system") == "nocp") and (case["boundary"] == "tool" or case.get("system") == "crab") and budget.max_tokens is not None:
        raise NotImplementedError("registered tool-boundary or native CRAB recovery with a native TOTAL-token ceiling is unsupported: "
            "pre-upstream rejection has known zero external cost but native Pi usage remains conservatively unknown; "
            "use the agent OUTPUT ceiling; other filesystem methods also support a completed-round native TOTAL ceiling")


class RegisteredRecovery:
    """One bounded registered fault, followed by an actual free continuation."""

    def __init__(self, root, spec, output, events, environment, budget, shared, source_oracle):
        self.root, self.spec, self.events = Path(root), spec, events
        self.environment, self.budget, self.shared = environment, budget, shared
        self.case = resolve(root, spec)
        if self.case is None:
            raise ValueError("registered recovery was not enabled")
        validate_budget(self.case, budget)
        self.output = Path(output)
        self.output.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.common = component("pi_registered_recovery_oracle", self.root / "baseline/harness/common.py")
        if spec['system'] == 'branchfs':
            from methods.branchfs import task_oracle
            self.common.oracle = task_oracle(self.common.oracle)
        self.source_oracle = source_oracle
        self.state = dict(status="awaiting_semantic_trigger", boundary=self.case["boundary"],
            native_recovery_qualified=False, case=self.case, events=[],
            scope="registered task fault at existing native point plus authoritative public Pi session; no process restore")
        self.pending_boundary = None
        # Selection errors can still assess the intact settled task. Once
        # worker teardown or fault mutation begins, failures must fail closed.
        self.fault_started = False
        self.boundary_receipt = None
        self.request_candidate = None
        self.native_request = None
        self.context = None
        if self.spec["system"] == "crab":
            from methods.crab_recovery import NativeRequestRecovery
            self.native_request = NativeRequestRecovery(spec["native_environment"], budget, events)
            self.state["scope"] = "original native automatic full filesystem/process request-window snapshot; same restored worker and outside budget/authority"
        self.before = self.original_session = self.original_container = None
        self.source_offset = 0
        self.persist()

    def bind(self, *, worker, driver, workspace, identity, attempt):
        self.worker, self.driver, self.workspace = worker, driver, Path(workspace)
        self.identity, self.attempt = dict(identity), attempt
        self.attempt_offset = self.events.path.stat().st_size
        if self.spec["system"] == "contextfs" and self.context is None:
            from registered_recovery_contextfs import ContextFSRecovery
            self.context = ContextFSRecovery(driver, workspace, self.spec["workdir"], self.output / "contextfs",
                self.events, self.shared, self.common.oracle, self.common.compare_oracles)
            self.state["scope"] = "original ContextFS filesystem rollback and exact public Pi tree/Goal restoration in the same worker; no process restore"

    def before_admit(self, *, payload, binding):
        """Observe a declared fault boundary before the next model reservation.

        The handler never restores or waits for prompt completion. The outer
        controller drains the rejected prompt and performs the transition.
        """
        started, cpu = time.monotonic_ns(), time.thread_time_ns()
        try:
            return self._before_admit(payload=payload, binding=binding)
        finally:
            self.event("admission-observer", wall_ns=time.monotonic_ns() - started,
                observer_cpu_ns=time.thread_time_ns() - cpu, selected=self.pending_boundary is not None,
                scope="declared fault coordination only; not provider inference or steady-state native overlap")

    def _before_admit(self, *, payload, binding):
        # The registered combined fixture observes existing native request
        # identities only. It neither holds admission nor requests a save.
        if self.state['status'] == 'awaiting_continuation' and self.case.get('managed_state_faults') and self.native_request:
            from methods.crab_gate import latest_armed
            tool = latest_request_task_tool(payload, self.task_tool_kinds())
            if tool:
                try:
                    held = latest_armed(self.native_request.logs, self.state['continuation_native_log_offsets'], self.worker.name)
                    self.state.setdefault('continuation_native_requests', []).append(dict(held,
                        tool_call_id=tool[0], identity=dict(binding['identity']), incarnation=binding['incarnation']))
                except RuntimeError as error:
                    self.state['continuation_checkpoint_observation_error'] = str(error)
            return None
        if self.state["status"] != "awaiting_semantic_trigger" or self.pending_boundary:
            return None
        if any(binding["identity"].get(key) != self.identity.get(key) for key in
               ("runId", "trialId", "attemptId", "recoveryEpoch", "controlEpoch")):
            raise ValueError("registered tool observer belongs to another admission identity")
        # The public RPC response is an ordered barrier for preceding SDK tool
        # events. Drain only afterwards: the external log tail can lag the
        # session and the provider request by seconds.
        session = observer_session(self.worker, self.spec["system"], self.shared)
        self._semantic_session = session
        tool = self.completed_tool()
        kinds = self.task_tool_kinds()
        latest = latest_session_task_tool(session, kinds)
        if (tool is None or latest is None or latest_request_task_tool(payload, kinds) != latest or
                (tool["call_id"], tool["tool"]) != latest or not self.eligible(self.workspace)):
            return None
        before = self.oracle(self.workspace)
        point = self.select_point(self.driver, tool)
        if point is None:
            # The native scheduler may intentionally release a clean request
            # without a point. Preserve its policy and any earlier candidate;
            # final pairing must still prove the exact unchanged task bytes.
            return None
        if not self.common.compare_oracles(before, self.oracle(self.workspace))["passed"]:
            raise ValueError("registered workspace changed during the pre-request native point association")
        if self.native_request and self.case["boundary"] == "round":
            self.request_candidate = dict(point=point, oracle=before)
            self.event("native-round-candidate", checkpoint_id=point["checkpoint_id"],
                request_identity=point["native_manifest"].get("metadata", {}), pi_tool_call_id=tool["call_id"])
            return None
        self.pending_boundary = dict(boundary="tool", native_point=point, call_id=tool["call_id"],
            session_id=session["id"], leaf_id=session["leafId"], binding_identity=binding["identity"],
            native_goal_id=((session.get("nativeGoal") or {}).get("goal") or {}).get("goalId"),
            reservation_created=False, upstream_sent=False)
        self.environment.assert_public(self.pending_boundary)
        selection = self.output / "tool-boundary-selection.json"
        atomic_json(selection, self.pending_boundary)
        selection.chmod(0o600)
        # Keep potentially large native manifests/public session trees in the
        # private coordinator state. The gate's bounded public receipt binds
        # their complete bytes without transporting those trees in a 409 body.
        self.boundary_receipt = dict(contract="registered-task-tool-boundary-v1",
            task_identity=self.case["identity"], call_id=tool["call_id"],
            session_id=session["id"], leaf_id=session["leafId"],
            selection_sha256=hashlib.sha256(json.dumps(self.pending_boundary, sort_keys=True,
                separators=(",", ":"), allow_nan=False).encode()).hexdigest(),
            selection_file=selection.name, selection_file_sha256=digest(selection),
            reservation_created=False, upstream_sent=False)
        self.tool_boundary_oracle = before
        self.event("tool-boundary-selected", receipt=self.pending_boundary)
        return self.boundary_receipt

    def persist(self):
        atomic_json(self.output / "state.json", self.state)

    def event(self, name, **fields):
        fields = self.environment.redact(fields)
        self.state["events"].append(dict(event=name, **fields))
        self.events.emit("registered-recovery-" + name, **fields)
        self.persist()

    def check_sources(self):
        for prefix in ("case", "hook", "validation"):
            path = self.case.get(prefix + "_path")
            if path and (Path(path).is_symlink() or digest(path) != self.case[prefix + "_sha256"]):
                raise ValueError("registered recovery source changed: " + prefix)

    def measured(self, phase):
        resources = getattr(self.events, "resources", None)
        return (resources.window(phase, roles=["combined_host_harness"])
                if resources and getattr(resources, "execution", None) else nullcontext())

    def oracle(self, workspace):
        with self.measured("recovery_validation"):
            return self.common.oracle(workspace)

    def probe(self, phase, workspace):
        with self.measured("recovery_validation"):
            return self._probe(phase, workspace)

    def _probe(self, phase, workspace):
        self.check_sources()
        output = self.output / ("probe-" + phase + "-" + str(len(self.state["events"])) + ".json")
        remaining = self.shared.require_time()
        timeout = min(30, remaining)
        captured = bounded_command_output([sys.executable, self.case["hook_path"], phase, str(workspace)],
            output, timeout=timeout, maximum_bytes=65536,
            environment=self.environment.task)
        drain = captured['process_group_drain']
        if (captured['timed_out'] and timeout < 30 and self.shared.remaining_s() <= 0
                and not captured['truncated'] and drain['drained'] is True
                and drain['residual_detected'] is False and not drain.get('observation_error')):
            raise audit_core.BudgetExhausted('original agent wall exhausted during bounded recovery hook')
        if captured["exit_code"] != 0 or captured["timed_out"] or captured["truncated"] or not captured["process_group_drain"]["drained"] or captured["process_group_drain"]["residual_detected"]:
            raise RuntimeError("registered recovery hook did not finish within its public bounded process contract")
        value = json.loads(output.read_text())
        if not isinstance(value, dict) or type(value.get("passed")) is not bool:
            raise ValueError("registered recovery hook lacks a boolean public result")
        self.environment.assert_public(value)
        self.event("task-" + phase, result=value, output_sha256=digest(output))
        return value

    def records(self):
        self.worker.drain_events()
        event_log = getattr(self.events, 'events', self.events)
        end = event_prefix(self.events.path, event_log.lock)
        return jsonl_prefix(self.events.path, getattr(self, 'attempt_offset', 0), end)

    def semantic_rows(self, records, session=None):
        event_log = getattr(self.events, 'events', self.events)
        if getattr(event_log, 'debug_logging', False):
            return pi_transcript(records)[0]
        from auditing.evidence import session_transcript
        session = session if session is not None else getattr(self, '_semantic_session', None)
        if session is None:
            raise ValueError('registered semantic evidence requires its existing stable session observation')
        rows, _ = session_transcript(records, session, dict(started_monotonic_ns=0,
            completed_monotonic_ns=time.monotonic_ns()))
        return rows()

    def completed_tool(self):
        rows = self.semantic_rows(self.records())
        tools = [row for row in rows if row.get("event_type") == "tool_end" and row.get("tool") in self.task_tool_kinds()]
        if not tools:
            return None
        tool = tools[-1]
        if not successful_task_tool(tool):
            return None
        return tool

    def task_tool_kinds(self):
        return ("read", "bash", "write", "edit") if self.spec["system"] in ("agentsfs", "crab") else ("bash", "write", "edit")

    def eligible(self, workspace):
        # Trusted trigger phases are read-only. An unavailable fixed artifact
        # cannot justify hashing the whole workspace before each model request.
        if not self.probe("trigger", workspace)["passed"]:
            return False
        before = self.oracle(workspace)
        changed = self.common.compare_oracles(self.source_oracle, before)
        return bool(set(self.case["fault_paths"]) & set(changed["changed"] + changed["extra"]))

    def select_point(self, driver, tool):
        if self.context:
            return self.context.candidate(self.worker.call("session.info"), tool)
        if self.native_request:
            point = self.native_request.select(self.worker)
            if point is None:
                return None
            point["triggering_sdk_tool_call_id"] = tool["call_id"]
            return point
        if self.spec["system"] == "agentsfs":
            point = driver.seal_recovery_point("registered-task-prefix")
            candidates = [(frame, source) for frame, source in worker_frames(self.records())
                if frame.get("event") == "agentsfs.tool.accepted" and frame.get("toolCallId") == tool["call_id"]]
            if len(candidates) != 1:
                raise ValueError("native registered point lacks a unique actual Pi/native accepted-tool mapping")
            accepted, source = candidates[0]
            if (point.get("native_call_id") != accepted.get("callId") or
                    (accepted.get("accepted") or {}).get("sequence") != point.get("completed_sequence")):
                raise ValueError("native registered point does not match the actual completed tool")
            point["pi_native_tool_mapping"] = dict(pi_tool_call_id=tool["call_id"], native_call_id=accepted["callId"],
                accepted_sequence=point["completed_sequence"], source_event_sha256=source)
            return point
        with driver.lock:
            if driver.fenced or not driver.points:
                raise RuntimeError("registered recovery lacks a completed unfenced native point")
            point = json.loads(json.dumps(next(reversed(driver.points.values()))))
        if point.get("identifier") not in driver.points:
            raise ValueError("registered external point is not owned by this native driver")
        mapped = [frame for frame, _ in worker_frames(self.records()) if frame.get("event") == "external-native-tool-checkpoint"
                  and frame.get("toolCallId") == tool["call_id"] and projected_from((frame.get("receipt") or {}).get("checkpoint"), point)]
        if len(mapped) != 1:
            raise ValueError("external native point lacks its actual completed Pi tool mapping")
        return point

    def public_copy(self, workspace, phase):
        if "validation_path" not in self.case:
            return None
        self.check_sources()
        aliases = None
        if self.spec.get("temporary_state_profile"):
            from temporary_state import helpers, sandbox
            aliases = helpers(self.root).temporary_profile(sandbox(self.spec))["aliases"]
        observed = container_public_verify(workspace, ["/bin/bash", "-c", Path(self.case["validation_path"]).read_text()],
            self.output / ("public-validation-" + phase), image=self.spec["image"], workdir=self.spec["workdir"],
            environment=dict(self.spec.get("environment", {})), resources=self.spec.get("resources"),
            timeout=min(120, self.shared.require_time()), max_output_bytes=1024 * 1024,
            readonly=True, workspace_writable=True, namespace_aliases=aliases,
            **({'benchmark_control':self.spec['benchmark_control_runtime']} if self.spec.get('benchmark_control_runtime') else {}),
            copy_observer=lambda copied: self.probe("trigger", copied))
        if observed["status"] != "verified" or not observed.get("copy_observation", {}).get("passed"):
            raise RuntimeError("registered public scratch validation infrastructure or rebuilt artifact failed")
        lines = (self.output / ("public-validation-" + phase) / "public-verifier.log").read_text().splitlines()
        value = json.loads(lines[-1])
        if not isinstance(value, dict) or value.get("infrastructure_passed") is not True or not isinstance(value.get("public_result"), dict):
            raise ValueError("registered validation lacks its original structured public result")
        self.event("public-validation", phase=phase, result=value, execution=observed)
        return value["public_result"]

    def after_prompt(self, *, worker, driver, workspace, gate, identity, result, attempt, max_attempts, launch, settled_session=None):
        self.worker = worker
        self._semantic_session = settled_session if settled_session is not None else result.get("session")
        if self.state["status"] != "awaiting_semantic_trigger":
            return None
        if self.case["boundary"] == "tool" and self.pending_boundary is None:
            return None
        if self.pending_boundary and gate.boundary != self.boundary_receipt:
            raise RuntimeError("registered tool boundary was not accepted by the actual external admission gate; fault not injected")
        if self.pending_boundary:
            selection = self.output / "tool-boundary-selection.json"
            canonical = hashlib.sha256(json.dumps(self.pending_boundary, sort_keys=True,
                separators=(",", ":"), allow_nan=False).encode()).hexdigest()
            if (selection.is_symlink() or not selection.is_file() or
                    digest(selection) != self.boundary_receipt["selection_file_sha256"] or
                    canonical != self.boundary_receipt["selection_sha256"] or
                    json.loads(selection.read_bytes()) != self.pending_boundary):
                raise ValueError("accepted registered native selection artifact or canonical identity changed; fault not injected")
        if result.get("error") and self.pending_boundary is None:
            raise RuntimeError("ordinary worker/provider failure cannot become a registered recovery boundary")
        if not self.eligible(workspace):
            if self.pending_boundary:
                raise ValueError("selected registered tool boundary lost its semantic trigger")
            return None
        tool = self.completed_tool()
        if tool is None:
            raise ValueError("registered semantic trigger lacks an actual completed mutating Pi tool")
        if attempt >= max_attempts or (self.budget.max_recoveries is not None and self.budget.ledger["recoveries"] >= self.budget.max_recoveries):
            raise audit_core.BudgetExhausted("registered fault requires a remaining bounded continuation attempt")
        self.budget.admit()
        cap = self.spec["model"].get("maxTokens", self.spec["model"].get("max_output_tokens"))
        if type(cap) is not int or cap <= 0:
            raise ValueError("registered recovery requires the same explicit agent output cap as the common gate")
        if not self.shared.request_available() or not self.shared.output_available(cap):
            raise audit_core.BudgetExhausted("registered fault requires remaining agent request/output budget")
        admission = gate.status()
        if not isinstance(admission, dict) or admission.get("admission_observer_failure") is not None:
            raise RuntimeError("registered admission observer failed; ordinary transport failure cannot qualify a task fault")
        worker.call("abort", dict(reason="registered_task_recovery_boundary"), timeout=min(30, self.shared.require_time()))
        if worker.call("wait.settled", timeout=min(30, self.shared.require_time())).get("settled") is not True:
            raise RuntimeError("registered recovery requires actual settled Pi before session pairing")
        gate.freeze(reason="registered task recovery", timeout_s=min(30, self.shared.require_time()))
        if not self.shared.snapshot()["settlement_complete"]:
            raise RuntimeError("registered recovery cannot abandon an actual admitted model reservation")
        if hasattr(driver, "flush"):
            driver.flush()
        worker.validate_temporary(record_payload=True)
        if self.native_request and self.case["boundary"] == "round" and self.request_candidate is None:
            raise ValueError("completed round has no native captured request window paired to its task state; fault not injected")
        point = (self.pending_boundary["native_point"] if self.pending_boundary else
                 self.request_candidate["point"] if self.native_request else self.select_point(driver, tool))
        before = self.oracle(workspace)
        if self.pending_boundary and not self.common.compare_oracles(self.tool_boundary_oracle, before)["passed"]:
            raise ValueError("selected tool-boundary workspace changed before the controlled host stop")
        if self.native_request and self.request_candidate and not self.common.compare_oracles(self.request_candidate["oracle"], before)["passed"]:
            raise ValueError("native request-point task bytes differ from completed round; fault not injected")
        session = worker.call("session.info")
        goal = (session.get("nativeGoal") or {}).get("goal") or {}
        if goal.get("status") not in ("active", "paused", "complete") or not goal.get("goalId"):
            raise ValueError("registered recovery cannot automatically reactivate a user-blocked or missing Goal")
        if self.context:
            # The controlled rejected request/abort may append authoritative
            # public entries after the provisional pre-request observation.
            # Bind that settled branch while retaining the SAME native point.
            selected = self.context.select(worker, session, tool)
            if selected["native_checkpoint"] != point["native_checkpoint"]:
                raise ValueError("ContextFS settled public pairing changed the selected native checkpoint")
            point = selected
        native_gate = self.native_request.validate_prefix(point, session) if self.native_request else None
        paired_root = before.get('root_metadata')
        if not isinstance(paired_root, dict) or set(paired_root) != {'uid', 'gid', 'mode'}:
            raise ValueError('registered recovery lacks actual workspace root metadata')
        physical_route_evidence = None
        if self.spec['system'] == 'agentsfs':
            driver.validate_checkpoint_root(point, paired_root)
            if driver.arm in ('base', 'opt'):
                with self.measured("recovery_validation"):
                    physical_route_evidence = driver.selected_route_evidence(
                        point, before, timeout_s=min(5, self.shared.remaining_s()))
        source = worker.session_path(session)
        paired = self.output / source.name
        shutil.copyfile(source, paired)
        pair = dict(native_point=point, pi_session_id=session["id"], pi_leaf_id=session["leafId"],
            original_goal_id=goal["goalId"], objective=goal["objective"], session_sha256=digest(paired),
            source_worker_incarnation=session["incarnation"], extra_native_save=False)
        pair.update(workspace_root_metadata=paired_root, workspace_oracle_sha256=audit_core.canonical_hash(before))
        if physical_route_evidence is not None:
            pair['physical_route_evidence'] = physical_route_evidence
        if self.native_request:
            captured = point["registered_boundary"]["session"]
            captured_goal = captured["nativeGoal"]["goal"]
            pair.update(prefix_pi_leaf_id=pair["pi_leaf_id"],
                prefix_goal=goal, pi_leaf_id=captured["leafId"], native_checkpoint_goal=captured_goal,
                session_restore_authority="native process/rootfs snapshot; exported prefix file is provenance only, never overlaid")
        if not self.common.compare_oracles(before, self.oracle(workspace))["passed"]:
            raise RuntimeError("workspace changed while pairing existing native point and public session")
        atomic_json(self.output / "recovery-pair.json", pair)
        atomic_json(self.output / "session-original.json", session)
        atomic_json(self.output / "workspace-before-recovery.json", before)
        public_before = self.public_copy(workspace, "before")
        for relative in self.case["fault_paths"]:
            path = Path(workspace) / relative
            if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(Path(workspace).resolve()):
                raise ValueError("registered fault target must be a confined existing regular file")
        self.original_container = worker.name
        self.fault_started = True
        if not self.native_request and not self.context:
            worker.close()
        mutation = self.probe("fault", workspace)
        faulty = self.oracle(workspace)
        difference = self.common.compare_oracles(before, faulty)
        atomic_json(self.output / 'workspace-after-fault.json', faulty)
        atomic_json(self.output / 'fault-difference.json', difference)
        affected = set(difference["changed"] + difference["missing"] + difference["extra"])
        if (not mutation["passed"] or affected != set(self.case["fault_paths"]) or
                difference.get('root_metadata_changed') or not self.probe("negative", workspace)["passed"]):
            raise ValueError("registered known fault did not change exactly its declared targets")
        self.event("fault-confirmed", difference=difference)
        self.budget.ledger["recoveries"] += 1
        ledger_refence = None
        with self.measured("native_restore"):
            if self.native_request:
                native_session, ledger_refence = self.native_request.restore(worker, point, gate=gate, budget=self.budget, identity=identity, restore_hold=True)
                # A completed outer round can restore an earlier ACTIVE native
                # request-window Goal. The restored point, rather than the later
                # exported prefix, determines same-Goal versus linked validation.
                goal = native_session["nativeGoal"]["goal"]
                restored = dict(scope="native full filesystem/process restore", checkpoint_id=point["checkpoint_id"])
            elif self.context:
                # Both the mailbox and the worker authority remain outside the
                # ContextFS task mount. Advance them before invoking either native
                # public navigation; admission remains frozen until the next round.
                identity.update(controlEpoch=identity["controlEpoch"] + 1)
                self.events.identity.update(identity)
                worker.call("control.rebind", dict(identity=identity, ledger=self.budget.ledger,
                    limits=self.budget.worker_limits(), restoreHold=True))
                restored = self.context.restore(worker, point, before, session, gate=gate)
                identity.update(recoveryEpoch=identity["recoveryEpoch"] + 1, controlEpoch=identity["controlEpoch"] + 1)
                self.events.identity.update(identity)
                worker.epoch = identity["recoveryEpoch"]
                worker._liveness_rebind_epoch = worker.epoch
                atomic_json(worker.control / "epoch.json", dict(epoch=worker.epoch))
                worker.call("control.rebind", dict(identity=identity, ledger=self.budget.ledger,
                    limits=self.budget.worker_limits(), restoreHold=True))
                native_session = worker.call("session.info")
            else:
                identity.update(recoveryEpoch=identity["recoveryEpoch"] + 1, controlEpoch=identity["controlEpoch"] + 1)
                self.events.identity.update(identity)
                restored = driver.restore("registered-task-prefix" if self.spec["system"] == "agentsfs" else point)
                if self.spec["system"] == "agentsfs":
                    driver.restart_after_restore()
        actual = self.oracle(workspace)
        with self.measured("recovery_validation"):
            checked = (driver.recovery_oracle("registered-task-prefix", before, actual)
                       if self.spec["system"] == "agentsfs" else self.common.compare_oracles(before, actual))
        if not checked["passed"]:
            raise ValueError("registered native restore failed the independent full-tree correctness oracle")
        if self.public_copy(workspace, "restored") != public_before:
            raise ValueError("registered public validation outcome changed across native restore")
        if digest(paired) != pair["session_sha256"]:
            raise ValueError("paired authoritative Pi session changed before public reopen")
        resident = self.native_request is not None or self.context is not None
        new_worker = worker if resident else launch(identity["recoveryEpoch"], paired, restore_hold=True)
        with replacement_ownership(new_worker):
            reopened = native_session if resident else new_worker.call("session.info")
            reopened_goal = (reopened.get("nativeGoal") or {}).get("goal") or {}
            process_mismatch = ((new_worker.name != self.original_container or reopened.get("incarnation") != session["incarnation"])
                if resident else (new_worker.name == self.original_container or reopened.get("incarnation") == session["incarnation"]))
            session_keys = ("id",) if self.native_request else ("id", "leafId")
            if (process_mismatch or any(reopened.get(key) != session.get(key) for key in session_keys) or
                    any(reopened_goal.get(key) != goal.get(key) for key in ("goalId", "objective", "status"))):
                raise ValueError("registered public session/Goal restore or new execution identity differs")
            self.before, self.original_session = before, session
            self.source_offset = self.events.path.stat().st_size
            self.state.update(status="awaiting_continuation", native_point=point, pair=pair,
                restored_monotonic_ns=time.monotonic_ns(),
                independent_oracle=checked, restored=restored, output_budget=self.shared.snapshot(),
                original_completed_goal_restored=goal["status"] == "complete",
                continuation_contract="linked_completed_goal_validation" if goal["status"] == "complete" else "same_goal",
                native_gate=native_gate, ledger_refence=ledger_refence, full_process_restore=self.native_request is not None)
            if self.case.get('managed_state_faults') and self.native_request:
                from methods.crab_gate import offsets
                self.state['continuation_native_log_offsets'] = offsets(self.native_request.logs)
            self.persist()
            atomic_json(self.output / "session-restored.json", reopened)
            self.event("restored", original_container=self.original_container, restored_container=new_worker.name,
                       native_point=point, independent_oracle=checked)
            return new_worker, reopened, ("/goal resume" if goal["status"] == "paused" else
                "The workspace and this same public Pi session were restored to a matching native filesystem point after a controlled task fault. "
                + ("The original process memory was restored. " if self.native_request else "Process memory was not restored. ") +
                "Continue the original task and perform meaningful fresh validation with real tools. "
                "Read /task/instruction.md; the original global budget and attempt bound still apply.")
    def link_validation_goal(self, created):
        if self.state.get("continuation_contract") != "linked_completed_goal_validation":
            raise ValueError("only an exactly restored completed Goal needs a linked validation Goal")
        goal = created.get("goal") or {}
        source = self.state["pair"]["original_goal_id"]
        if not goal.get("goalId") or goal["goalId"] == source or goal.get("status") != "active":
            raise ValueError("public recovery validation Goal did not establish its explicit new active identity")
        self.state["validation_goal"] = dict(source_goal_id=source, goal_id=goal["goalId"], objective=goal["objective"],
            scope="new public Goal for recovery validation; original completed Goal remains terminal in the same Pi session")
        self.event("validation-goal-created", mapping=self.state["validation_goal"])

    def continuation_checkpoint(self, worker, session, tools):
        """Read existing completed receipts for the registered mechanism fixture.

        This projection never changes general recovery qualification, waits for
        a save, requests a checkpoint or grants another execution/model turn.
        """
        original = self.state['native_point']
        proof = dict(qualified=False, original_point=original, recovery_epoch=self.identity.get('recoveryEpoch'),
            session_id=session.get('id'), incarnation=session.get('incarnation'),
            reason='no new completed native checkpoint bound to a successful post-restore tool')
        if self.context:
            point = self.context.candidate(session, tools[-1])
            before, after = original['native_checkpoint']['native'], point['native_checkpoint']['native']
            if before['id'] != after['id'] and after.get('sessionId') == session.get('id'):
                proof.update(qualified=True, subsequent_point=point, tool_call_id=tools[-1]['call_id'])
        elif self.native_request:
            from methods.crab_gate import collect
            bridge = worker.bridge
            calls = {tool['call_id'] for tool in tools}
            requests = [row for row in self.state.get('continuation_native_requests', [])
                if row['tool_call_id'] in calls and row['incarnation'] == session.get('incarnation')
                and row['identity'].get('recoveryEpoch') == self.identity.get('recoveryEpoch')]
            for point in reversed(bridge.sandbox.checkpoints.list()):
                if point['checkpoint_id'] == original['checkpoint_id']:
                    continue
                path = bridge.engine.storage_root / 'manifests' / worker.name / (point['checkpoint_id'] + '.json')
                if not path.is_file():
                    continue
                manifest = json.loads(path.read_text())
                metadata = manifest.get('metadata', {})
                matches = [row for row in requests if row['request_id'] == metadata.get('captured_request_id')
                    and row['generation'] == metadata.get('captured_request_generation')]
                if not matches:
                    continue
                gate = collect(self.native_request.logs, self.state['continuation_native_log_offsets'], worker.name, manifest)
                if not gate['qualified']:
                    continue
                receipt = bridge.receipt_for(point['checkpoint_id'], 'native-request-inspector-scheduler')
                if receipt.get('scope') == 'filesystem+process' and receipt.get('sandbox_id') == worker.name:
                    proof.update(qualified=True, subsequent_point=receipt, native_gate=gate, tool_call_id=matches[-1]['tool_call_id'])
                    break
        elif self.spec['system'] == 'agentsfs':
            point = self.state.get('continuation_agentfs_point') or {}
            calls = {tool['call_id'] for tool in tools}
            mapped = [frame for frame, _ in worker_frames(self.records()) if frame.get('event') == 'agentsfs.tool.accepted'
                and frame.get('identity', {}).get('recoveryEpoch') == self.identity.get('recoveryEpoch')
                and frame.get('toolCallId') in calls and frame.get('callId') == point.get('native_call_id')
                and frame.get('accepted', {}).get('sequence') == point.get('completed_sequence')]
            if (len(mapped) == 1 and point.get('generation') != original.get('generation')
                    and point.get('owner_epoch') != original.get('owner_epoch')
                    and point.get('native_tool_end_accepted_monotonic_ns', -1) >= self.state['restored_monotonic_ns']):
                proof.update(qualified=True, subsequent_point=point, tool_call_id=mapped[0]['toolCallId'])
        else:
            calls = {tool['call_id'] for tool in tools}
            for point in reversed(list(self.driver.points.values())):
                mapped = [frame for frame, _ in worker_frames(self.records()) if frame.get('event') == 'external-native-tool-checkpoint'
                    and frame.get('identity', {}).get('recoveryEpoch') == self.identity.get('recoveryEpoch')
                    and frame.get('toolCallId') in calls and projected_from(frame.get('receipt', {}).get('checkpoint'), point)]
                if point.get('identifier') != original.get('identifier') and len(mapped) == 1:
                    proof.update(qualified=True, subsequent_point=point, tool_call_id=mapped[0]['toolCallId'])
                    break
        if proof['qualified']:
            proof.pop('reason', None)
        return proof

    def verify_continuation(self, worker):
        if self.state["status"] != "awaiting_continuation":
            return
        worker.drain_events()
        event_log = getattr(self.events, 'events', self.events)
        end = event_prefix(self.events.path, event_log.lock)
        records = jsonl_prefix(self.events.path, self.source_offset, end)
        session = worker.call("session.info")
        rows = self.semantic_rows(records, session)
        tools = [row for row in rows if row.get("event_type") == "tool_end" and successful_task_tool(row)]
        goal = (session.get("nativeGoal") or {}).get("goal") or {}
        original = self.state["pair"]
        linked = self.state.get("validation_goal")
        expected_id = linked["goal_id"] if linked else original["original_goal_id"]
        expected_objective = linked["objective"] if linked else original["objective"]
        if (self.state.get("continuation_contract") == "linked_completed_goal_validation" and not linked or
                not tools or session.get("id") != original["pi_session_id"] or
                goal.get("goalId") != expected_id or goal.get("objective") != expected_objective or
                ((self.native_request or self.context) and session.get("incarnation") != original["source_worker_incarnation"])):
            raise ValueError("registered recovery continuation lacks fresh real tools or the original Pi Goal/session")
        self.state.update(status="restored_and_continued", native_recovery_qualified=True,
            continuation_tool_call_ids=[row["call_id"] for row in tools], output_budget=self.shared.snapshot(),
            same_goal_continued=linked is None, linked_validation_goal_executed=linked is not None)
        if self.case.get('managed_state_faults'):
            try:
                self.state['continuation_checkpoint'] = self.continuation_checkpoint(worker, session, tools)
            except Exception as error:
                self.state['continuation_checkpoint'] = dict(qualified=False, reason=str(error))
        atomic_json(self.output / "session-final.json", session)
        self.event("continued", tool_call_ids=self.state["continuation_tool_call_ids"])

    def finalize_terminal(self, *, terminal_status, drain, error=None, reason=None):
        """Finalize an intact untriggered candidate without qualifying recovery.

        A selected boundary or any recovery error still requires the strict
        restore/continuation proof. Terminal drain alone cannot repair either.
        """
        if drain.get("qualified") is not True:
            raise RuntimeError("registered terminal candidate lacks a qualified actual drain")
        if error is not None:
            raise RuntimeError("registered terminal candidate has a recovery failure: " + str(error))
        if (self.state["status"] == "awaiting_semantic_trigger" and
                self.fault_started is False and self.pending_boundary is None):
            self.state.update(status="not_triggered", native_recovery_qualified=False,
                reason=reason or ("task terminated as " + terminal_status + " before an eligible registered fault"))
            self.event("not-triggered", reason=self.state["reason"], terminal_status=terminal_status)
            return
        self.require_completed()

    def require_completed(self):
        if self.state["status"] != "restored_and_continued":
            raise RuntimeError("requested registered recovery was not qualified: " + self.state["status"])
