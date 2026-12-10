"""Pair existing ContextFS checkpoints through public Pi tree navigation only.

The original extension owns both rollback and its before-tree safety snapshots.
Two public navigations avoid Pi's current-leaf no-op and finish at the original
leaf, preserving the complete authoritative Goal rather than projecting a new
Goal from an older checkpoint. No session file or native CAS object is edited.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import time

from events import atomic_json


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def branch_entries(session):
    """Follow the actual public parent chain; never guess from wall timestamps."""
    entries = session.get("entries")
    if not isinstance(entries, list):
        raise ValueError("ContextFS pairing requires public session entries")
    indexed = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str) or entry["id"] in indexed:
            raise ValueError("ContextFS public tree has invalid or duplicate entry identity")
        indexed[entry["id"]] = entry
    result, seen, current = [], set(), session.get("leafId")
    while current is not None:
        if current in seen or current not in indexed:
            raise ValueError("ContextFS public branch is cyclic or missing an ancestor")
        seen.add(current)
        entry = indexed[current]
        result.append(entry)
        current = entry.get("parentId")
    if not result:
        raise ValueError("ContextFS pairing requires a nonempty authoritative branch")
    return list(reversed(result))


def checkpoint_data(entry):
    if entry.get("type") == "custom" and entry.get("customType") == "agentvfs_checkpoint":
        data = entry.get("data")
        return data if isinstance(data, dict) else None
    return None


def native_goal(session):
    goal = (session.get("nativeGoal") or {}).get("goal")
    if not isinstance(goal, dict) or not goal.get("goalId") or goal.get("status") not in ("active", "paused", "complete"):
        raise ValueError("ContextFS requires an original active, paused or completed public Goal")
    return goal


class ContextFSRecovery:
    def __init__(self, driver, workspace, logicalcwd, output, events, shared, oracle, compare_oracles):
        if driver.scope != "filesystem+pi-session" or driver.policy != "native-session-start/pre-tool/turn-end":
            raise ValueError("ContextFS registered recovery requires its original native extension policy")
        self.driver, self.workspace = driver, Path(workspace).resolve()
        self.logicalcwd = str(logicalcwd)
        if not self.logicalcwd.startswith("/") or ".." in Path(self.logicalcwd).parts:
            raise ValueError("ContextFS metadata requires the declared absolute worker cwd")
        if self.workspace != Path(driver.mount).resolve():
            raise ValueError("ContextFS oracle must cover the exact owned native mount")
        self.output, self.events, self.shared = Path(output), events, shared
        if self.output == self.workspace or self.output in self.workspace.parents or self.workspace in self.output.parents:
            raise ValueError("ContextFS recovery evidence must stay outside its native task mount")
        self.output.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.oracle, self.compare = oracle, compare_oracles
        key = hashlib.sha256(self.logicalcwd.encode()).hexdigest()[:16]
        self.metadata_path = Path(driver.state) / "pi-agentvfs-rewind" / ("checkpoints-" + key + ".json")

    def metadata(self, session_id=None):
        if self.metadata_path.is_symlink() or not self.metadata_path.is_file():
            raise ValueError("ContextFS lacks original logical-cwd checkpoint metadata")
        raw = self.metadata_path.read_bytes()
        if len(raw) > 16 * 1024 * 1024:
            raise ValueError("ContextFS checkpoint metadata exceeds its bounded inspection scope")
        value = json.loads(raw)
        if (not isinstance(value, dict) or value.get("version") != 1 or value.get("workspace") != self.logicalcwd or
                not isinstance(value.get("checkpoints"), list) or
                session_id is not None and value.get("sessionId") != session_id):
            raise ValueError("ContextFS original checkpoint metadata schema differs")
        return value

    def validate_artifact(self, receipt):
        commit = receipt["native"].get("commitHash")
        if not isinstance(commit, str) or re.fullmatch(r"[0-9a-f]{64}", commit) is None:
            raise ValueError("ContextFS native commit identity is invalid")
        path = Path(self.driver.store) / "objects" / commit[:2] / commit
        artifact = receipt.get("artifact") or {}
        if path.resolve() != path or artifact.get("path") != str(path) or not path.is_file():
            raise ValueError("ContextFS commit artifact is not the exact owned regular CAS object")
        raw = path.read_bytes()
        if not raw or len(raw) > 1024 * 1024 or len(raw) != artifact.get("size_bytes") or hashlib.sha256(raw).hexdigest() != artifact.get("sha256"):
            raise ValueError("ContextFS commit artifact changed or exceeds its commit inspection bound")

    def _selection(self, session, tool):
        self.shared.require_time()
        native_goal(session)
        self.metadata(session.get("id"))
        branch = branch_entries(session)
        tool_call = tool.get("call_id")
        tool_positions = [index for index, entry in enumerate(branch) if entry.get("type") == "message" and
            (entry.get("message") or {}).get("role") == "toolResult" and
            (entry.get("message") or {}).get("toolCallId") == tool_call]
        if len(tool_positions) != 1:
            raise ValueError("ContextFS pairing lacks the actual completed tool in this public branch")
        receipts = self.driver.checkpoints(session, worker_workspace=self.logicalcwd)
        candidates = []
        for receipt in receipts:
            native = receipt["native"]
            if native.get("sessionId") != session.get("id"):
                continue
            for index, entry in enumerate(branch):
                data = checkpoint_data(entry)
                if data and data.get("checkpointId") == native.get("id") and data.get("commitHash") == native.get("commitHash"):
                    if any(data.get(key) != native.get(key) for key in ("trigger", "turnIndex", "timestamp")):
                        raise ValueError("ContextFS custom entry and original checkpoint metadata disagree")
                    self.validate_artifact(receipt)
                    candidates.append((index, entry, receipt))
        eligible = [row for row in candidates if row[2]["native"].get("trigger") == "tool" and row[0] > tool_positions[0]]
        if not eligible:
            raise ValueError("ContextFS has no existing post-tool native checkpoint for this actual branch")
        selected = max(eligible, key=lambda row: row[0])
        # Later writes would make the current independent oracle unsuitable as
        # the selected native point's expected filesystem state.
        for entry in branch[selected[0] + 1:]:
            message = entry.get("message") or {}
            if message.get("role") == "toolResult" and message.get("toolName") in ("bash", "write", "edit"):
                raise ValueError("ContextFS selected checkpoint precedes a later mutating tool result")
        return branch, candidates, selected

    def candidate(self, session, tool):
        """Read-only native point selection before a controlled HTTP rejection.

        The authoritative session/Goal pair is deliberately made only after the
        rejected prompt and its abort have settled. No native save occurs here.
        """
        _branch, _candidates, selected = self._selection(session, tool)
        return dict(method="contextfs", native_checkpoint=selected[2], checkpoint_entry=selected[1]["id"],
                    actual_tool_call_id=tool["call_id"], scope=self.driver.scope, extra_caller_checkpoint=False)

    def select(self, worker, session, tool):
        if not session.get("settled"):
            raise ValueError("ContextFS authoritative pairing requires the rejected prompt to settle first")
        if (self.output / "selected-point.json").exists():
            raise FileExistsError("ContextFS authoritative pair is already published; preserve its original evidence")
        goal = native_goal(session)
        branch, candidates, selected = self._selection(session, tool)
        tool_call = tool["call_id"]
        # Goal's unchanged session_tree handler resumes an ACTIVE ancestor.
        # Native safety/rollback awaits make that queued work observable before
        # the second hop. Use an existing session-start point that demonstrably
        # predates every Goal entry instead; never pause/rewrite historical Goal
        # state or discount a continuation from the no-work ledger guard.
        goal_positions = [index for index, entry in enumerate(branch)
                          if entry.get("customType") == "pi-codex-goal"]
        if not goal_positions:
            raise ValueError("ContextFS cannot prove a public pre-Goal native ancestor")
        ancestors = [row for row in candidates if row[0] < min(goal_positions)
                     and row[2]["native"].get("trigger") == "resume"]
        if not ancestors:
            raise ValueError("ContextFS lacks an existing pre-Goal session-start native checkpoint")
        first = max(ancestors, key=lambda row: row[0])
        first_hop_proof = dict(contract="existing-native-pre-goal-ancestor-v1", target_id=first[1]["id"],
            first_goal_entry_id=branch[min(goal_positions)]["id"],
            public_branch_prefix_sha256=fingerprint(branch[:first[0] + 1]),
            native_checkpoint=first[2], expected_native_goal=None)
        before = self.oracle(self.workspace)
        if not self.compare(before, self.oracle(self.workspace))["passed"]:
            raise ValueError("ContextFS workspace changed during checkpoint/session association")
        point = dict(schema_version=1, method="contextfs", scope=self.driver.scope, policy=self.driver.policy,
            original_session_id=session["id"], original_leaf_id=session["leafId"], original_incarnation=session["incarnation"],
            original_goal=json.loads(json.dumps(goal)), native_checkpoint=selected[2],
            checkpoint_entry=selected[1]["id"], actual_tool_call_id=tool_call,
            expected_oracle_sha256=fingerprint(before),
            navigation=[dict(target_id=first[1]["id"], commit_hash=first[2]["native"]["commitHash"]),
                        dict(target_id=session["leafId"], commit_hash=selected[2]["native"]["commitHash"])],
            restore_contract="public-two-hop-original-leaf-v1", first_hop_proof=first_hop_proof,
            extra_caller_checkpoint=False)
        atomic_json(self.output / "selected-workspace-oracle.json", before)
        atomic_json(self.output / "selected-point.json", point)
        self.events.emit("registered-contextfs-point-selected", point=point)
        return point

    def assert_fenced(self, gate):
        state = gate.status()
        if state.get("state") != "frozen" or state.get("inflight") != 0 or not self.shared.snapshot()["settlement_complete"]:
            raise RuntimeError("ContextFS public navigation requires frozen, settled external admission throughout")
        self.shared.require_time()

    def restore(self, worker, point, expected_oracle, original_session, *, gate):
        self.assert_fenced(gate)
        if json.loads((self.output / "selected-point.json").read_text()) != point:
            raise ValueError("ContextFS selected navigation pair changed before restoration")
        if (point.get("original_session_id") != original_session.get("id") or
                point.get("original_leaf_id") != original_session.get("leafId") or
                point.get("original_goal") != native_goal(original_session) or
                fingerprint(expected_oracle) != point.get("expected_oracle_sha256")):
            raise ValueError("ContextFS restoration inputs differ from the selected authoritative pair")
        self.validate_artifact(point["native_checkpoint"])
        self.validate_artifact(point["first_hop_proof"]["native_checkpoint"])
        current = worker.call("session.info", timeout=min(30, self.shared.require_time()))
        if not current.get("settled") or any(current.get(key) != original_session.get(key) for key in ("id", "leafId", "incarnation")):
            raise ValueError("ContextFS requires the same idle authoritative worker and original branch before navigation")
        baseline_ledger = current.get("ledger")
        budget_before = self.shared.snapshot()
        operations = []
        try:
            for navigation in point["navigation"]:
                self.assert_fenced(gate)
                if current.get("leafId") == navigation["target_id"]:
                    raise ValueError("ContextFS navigation would be Pi's current-leaf no-op")
                metadata_before = self.metadata(original_session["id"])
                started = time.monotonic_ns()
                response = native_navigate(worker, dict(targetId=navigation["target_id"]),
                                           timeout=min(90, self.shared.require_time()))
                current = worker.call("session.info", timeout=min(30, self.shared.require_time()))
                metadata = self.metadata(original_session["id"])
                restored = metadata.get("lastTreeRestore") or {}
                if (response.get("cancelled") is not False or restored.get("targetId") != navigation["target_id"] or
                        restored.get("commitHash") != navigation["commit_hash"] or restored.get("mode") != "entry"):
                    raise ValueError("ContextFS original native tree hook did not confirm the requested entry/commit")
                if not any(row.get("id") == restored.get("checkpointId") and row.get("commitHash") == navigation["commit_hash"]
                           for row in metadata["checkpoints"]):
                    raise ValueError("ContextFS restore receipt is not bound to original native checkpoint metadata")
                previous = metadata_before.get("redoStack", [])
                redos = metadata.get("redoStack", [])
                if not isinstance(redos, list) or len(redos) != len(previous) + 1 or redos[:len(previous)] != previous or redos[-1].get("trigger") != "before-tree-restore":
                    raise ValueError("ContextFS original before-tree safety checkpoint is not evidenced")
                safety = redos[-1]
                safety_hash = safety.get("commitHash", "")
                if (safety.get("sessionId") != original_session["id"] or
                        re.fullmatch(r"[0-9a-f]{64}", safety_hash) is None):
                    raise ValueError("ContextFS safety checkpoint identity differs from the original native session")
                safety_path = Path(self.driver.store) / "objects" / safety_hash[:2] / safety_hash
                safety_artifact = dict(path=str(safety_path), size_bytes=safety_path.stat().st_size,
                    sha256=hashlib.sha256(safety_path.read_bytes()).hexdigest())
                self.validate_artifact(dict(native=safety, artifact=safety_artifact))
                if not operations:
                    public_goal = current.get("nativeGoal")
                    if not isinstance(public_goal, dict) or "goal" not in public_goal or public_goal["goal"] is not None:
                        raise ValueError("ContextFS first public hop did not prove the existing pre-Goal state")
                if not current.get("settled") or current.get("ledger") != baseline_ledger:
                    raise ValueError("ContextFS navigation ran intermediate model/tool work or did not settle")
                operation = dict(target_id=navigation["target_id"], commit_hash=navigation["commit_hash"],
                    native_tree_restore=restored, native_safety_checkpoint=redos[-1], native_safety_artifact=safety_artifact,
                    completed_leaf_id=current["leafId"], wall_ns=time.monotonic_ns() - started,
                    metadata_sha256=fingerprint(metadata),
                    first_hop_proof=point["first_hop_proof"] if not operations else None,
                    public_goal_absent=(current.get("nativeGoal") or {}).get("goal") is None,
                    extra_caller_checkpoint=False)
                operations.append(operation)
                atomic_json(self.output / ("navigation-" + str(len(operations)) + ".json"), operation)
                self.events.emit("registered-contextfs-native-navigation", **operation)
                self.assert_fenced(gate)
            actual = self.oracle(self.workspace)
            checked = self.compare(expected_oracle, actual)
            if not checked["passed"]:
                raise ValueError("ContextFS native navigation failed the independent full-tree oracle")
            if (any(current.get(key) != original_session.get(key) for key in ("id", "leafId", "incarnation")) or
                    native_goal(current) != point["original_goal"]):
                raise ValueError("ContextFS final public Goal/session/leaf differs from the original authoritative pair")
            budget_after = self.shared.snapshot()
            for key in ("issued_requests", "charged_budget_output_tokens", "inflight_reserved_output_tokens", "original_deadline_monotonic_ns", "usage_by_scope"):
                if budget_before[key] != budget_after[key]:
                    raise ValueError("ContextFS two-hop navigation changed the external provider/auditor ledger")
            self.validate_artifact(point["native_checkpoint"])
            receipt = dict(status="restored", scope=self.driver.scope, process_restore=False,
                restore_contract=point["restore_contract"], navigation=operations, independent_oracle=checked,
                original_leaf_restored=True, exact_original_goal_restored=True, worker_incarnation=current["incarnation"],
                external_budget_unchanged=True, extra_caller_checkpoint=False)
            atomic_json(self.output / "restore-receipt.json", receipt)
            return dict(session=current, oracle=actual, receipt=receipt)
        except BaseException as error:
            atomic_json(self.output / "restore-failure.json", dict(status="failed", completed_navigation=operations,
                error_type=type(error).__name__, admission_remains_frozen=gate.status().get("state") == "frozen"))
            raise


def native_navigate(worker, args, *, timeout):
    """The original extension's tree restore; its refusal is the method's result."""
    try:
        return worker.call("session.navigate", args, timeout=timeout)
    except RuntimeError as error:
        from native_restore import NativeRestoreFailed
        raise NativeRestoreFailed("contextfs", error) from error


def restore_historical(worker, pair, metadata, *, timeout):
    """One public navigation to a previously witnessed historical entry.

    The original extension owns native safety save/rollback. Unlike the strict
    two-hop mechanism path this never navigates back to the stopping leaf.
    """
    previous = metadata()
    response = native_navigate(worker, dict(targetId=pair["leaf_id"], restoreHold=True), timeout=timeout)
    current = worker.call("session.info", timeout=timeout)
    after = metadata()
    restored = after.get("lastTreeRestore") or {}
    old_redos, redos = previous.get("redoStack", []), after.get("redoStack", [])
    if (not isinstance(redos, list) or len(redos) != len(old_redos)+1 or redos[:-1] != old_redos or
            redos[-1].get("trigger") != "before-tree-restore" or redos[-1].get("sessionId") != pair["session_id"]):
        raise ValueError("historical ContextFS navigation lacks its original before-tree safety checkpoint")
    native = pair["native_point"]["native"]
    if (response.get("cancelled") is not False or current.get("id") != pair["session_id"] or
            current.get("leafId") != pair["leaf_id"] or current.get("settled") is not True or
            (current.get("restoreHold") or {}).get("active") is not True or
            restored.get("targetId") != pair["leaf_id"] or restored.get("commitHash") != native["commitHash"] or
            restored.get("mode") != "entry" or restored.get("checkpointId") != native["id"]):
        raise ValueError("historical ContextFS navigation did not confirm exact native target under hold")
    goal = (current.get("nativeGoal") or {}).get("goal") or {}
    if any(goal.get(k) != pair["goal"].get(k) for k in ("goalId", "objective", "status")):
        raise ValueError("historical ContextFS navigation changed the paired Goal")
    return current
