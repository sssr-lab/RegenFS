"""Public ContextFS pairing contracts; actual native hooks require Linux acceptance."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditing import core
from events import EventLog
from registered_recovery_contextfs import ContextFSRecovery, branch_entries
from task_preparation import component

ROOT = Path(__file__).resolve().parents[4]
COMMON = component("context_registered_test_oracle", ROOT / "baseline/harness/common.py")


def entry(identity, parent, **fields):
    return dict(id=identity, parentId=parent, **fields)


class Driver:
    scope = "filesystem+pi-session"
    policy = "native-session-start/pre-tool/turn-end"

    def __init__(self, root):
        self.mount, self.store, self.state = root / "mount", root / "store", root / "state"
        self.mount.mkdir()
        self.receipts = []

    def artifact(self, commit):
        path = self.store / "objects" / commit[:2] / commit
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"fixture CAS commit identity " + commit.encode())
        return dict(path=str(path), size_bytes=path.stat().st_size,
                    sha256=hashlib.sha256(path.read_bytes()).hexdigest())

    def checkpoints(self, session, worker_workspace=None):
        if worker_workspace != "/app":
            raise ValueError("metadata must use the actual container cwd")
        return deepcopy(self.receipts)

    def control(self, *_args):
        raise AssertionError("registered helper must never directly call native control")


class Worker:
    def __init__(self, session, helper, driver):
        self.session, self.original = deepcopy(session), deepcopy(session)
        self.helper, self.driver, self.calls = helper, driver, []
        self.skip_hook = self.skip_safety = self.extra_model_work = self.corrupt_goal = self.bad_oracle = False
        self.first_hop_has_goal = False

    def call(self, op, args=None, **_kwargs):
        self.calls.append((op, deepcopy(args)))
        if op == "session.info":
            return deepcopy(self.session)
        if op != "session.navigate":
            raise AssertionError("only public session inspection and navigation are allowed")
        target = args["targetId"]
        self.session["leafId"] = target
        branch = branch_entries(self.session)
        nearest = next(row["data"] for row in reversed(branch) if row.get("customType") == "agentvfs_checkpoint")
        native = next(row["native"] for row in self.driver.receipts if row["native"]["id"] == nearest["checkpointId"])
        metadata = self.helper.metadata()
        if not self.skip_safety:
            commit = hashlib.sha256(str(len(self.calls)).encode()).hexdigest()
            self.driver.artifact(commit)
            metadata.setdefault("redoStack", []).append(dict(id="safety-" + str(len(self.calls)),
                commitHash=commit, sessionId=self.original["id"], trigger="before-tree-restore"))
        if not self.skip_hook:
            metadata["lastTreeRestore"] = dict(targetId=target, checkpointId=native["id"],
                commitHash=native["commitHash"], mode="entry")
        self.helper.metadata_path.write_text(json.dumps(metadata))
        marker = self.driver.mount / "required-output"
        if native["trigger"] == "resume":
            marker.unlink(missing_ok=True)
        elif not self.bad_oracle:
            marker.write_text("ORIGINAL\n")
        if target == self.original["leafId"]:
            self.session["nativeGoal"] = deepcopy(self.original["nativeGoal"])
        elif native["trigger"] == "resume":
            self.session["nativeGoal"] = (deepcopy(self.original["nativeGoal"]) if self.first_hop_has_goal else dict(goal=None))
        else:
            self.session["nativeGoal"] = deepcopy(self.original["nativeGoal"])
            self.session["nativeGoal"]["goal"]["status"] = "active"
        if self.corrupt_goal and self.session["nativeGoal"].get("goal"):
            self.session["nativeGoal"]["goal"]["tokensUsed"] += 1
        if self.extra_model_work:
            self.session["ledger"]["turns"] += 1
        return dict(cancelled=False)


class ContextRegisteredTests(unittest.TestCase):
    def fixture(self, root, *, checkpoint_is_leaf=False, original_status="complete"):
        root = root.resolve()
        driver = Driver(root)
        events = EventLog(root / "events.jsonl", dict(runId="fixture"))
        shared = core.GlobalBudget(30, 10, 1000)
        helper = ContextFSRecovery(driver, driver.mount, "/app", root / "recovery", events, shared,
                                   COMMON.oracle, COMMON.compare_oracles)
        checkpoints = []
        for identity, commit, trigger, timestamp in (("resume", "a" * 64, "resume", 1), ("after-tool", "b" * 64, "tool", 2)):
            native = dict(id=identity, sessionId="session", commitHash=commit, trigger=trigger,
                          timestamp=timestamp, turnIndex=0)
            checkpoints.append(native)
            driver.receipts.append(dict(native=native, artifact=driver.artifact(commit), session_entry="unused-driver-guess"))
        entries = [entry("root", None, type="model_change"),
                   entry("resume-entry", "root", type="custom", customType="agentvfs_checkpoint",
                         data=dict(checkpointId="resume", **{k: checkpoints[0][k] for k in ("commitHash", "trigger", "timestamp", "turnIndex")})),
                   entry("goal", "resume-entry", type="custom", customType="pi-codex-goal", data={}),
                   entry("tool-result", "goal", type="message", message=dict(role="toolResult", toolCallId="tool-1", toolName="bash")),
                   entry("checkpoint", "tool-result", type="custom", customType="agentvfs_checkpoint",
                         data=dict(checkpointId="after-tool", **{k: checkpoints[1][k] for k in ("commitHash", "trigger", "timestamp", "turnIndex")}))]
        if not checkpoint_is_leaf:
            entries.append(entry("original-final", "checkpoint", type="message", message=dict(role="assistant", content="done")))
        session = dict(id="session", incarnation="same-real-process", leafId=entries[-1]["id"], entries=entries,
            settled=True, ledger=dict(requests=2, tokens=30, tools=1, turns=2, continuations=0, unknownUsage=0),
            nativeGoal=dict(goal=dict(goalId="original-goal", objective="Original task", status=original_status,
                                     tokensUsed=30, tokenBudget=None, timeUsedSeconds=2, createdAt=1, updatedAt=2)))
        helper.metadata_path.parent.mkdir(parents=True)
        helper.metadata_path.write_text(json.dumps(dict(version=1, workspace="/app", sessionId="session", checkpoints=checkpoints, redoStack=[])))
        (driver.mount / "required-output").write_text("ORIGINAL\n")
        worker = Worker(session, helper, driver)
        point = helper.select(worker, session, dict(call_id="tool-1"))
        before = COMMON.oracle(driver.mount)
        (driver.mount / "required-output").write_text("FAULT\n")
        gate = SimpleNamespace(status=lambda: dict(state="frozen", inflight=0))
        return helper, worker, point, before, session, gate

    def test_two_public_hooks_restore_complete_goal_original_leaf_and_actual_file_oracle(self):
        with tempfile.TemporaryDirectory() as temporary:
            helper, worker, point, before, original, gate = self.fixture(Path(temporary))
            result = helper.restore(worker, point, before, original, gate=gate)
            self.assertEqual([args["targetId"] for op, args in worker.calls if op == "session.navigate"], ["resume-entry", "original-final"])
            self.assertEqual(result["session"]["nativeGoal"], original["nativeGoal"])
            self.assertEqual(result["session"]["leafId"], original["leafId"])
            self.assertTrue(result["receipt"]["independent_oracle"]["passed"])
            self.assertEqual(len(result["receipt"]["navigation"]), 2)
            self.assertTrue(all(row["native_safety_artifact"]["size_bytes"] > 0 for row in result["receipt"]["navigation"]))
            self.assertEqual(worker.session["ledger"], original["ledger"])

    def test_current_checkpoint_leaf_uses_nearest_confined_native_ancestor_not_noop(self):
        with tempfile.TemporaryDirectory() as temporary:
            helper, worker, point, before, original, gate = self.fixture(Path(temporary), checkpoint_is_leaf=True, original_status="active")
            result = helper.restore(worker, point, before, original, gate=gate)
            self.assertEqual([args["targetId"] for op, args in worker.calls if op == "session.navigate"], ["resume-entry", "checkpoint"])
            self.assertEqual(result["session"]["nativeGoal"]["goal"]["status"], "active")
            self.assertTrue(result["receipt"]["original_leaf_restored"])

    def test_missing_native_hook_safety_oracle_goal_and_intermediate_work_fail_closed(self):
        for flag in ("skip_hook", "skip_safety", "bad_oracle", "corrupt_goal", "extra_model_work"):
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as temporary:
                helper, worker, point, before, original, gate = self.fixture(Path(temporary))
                setattr(worker, flag, True)
                with self.assertRaises((ValueError, RuntimeError)):
                    helper.restore(worker, point, before, original, gate=gate)
                failure = json.loads((helper.output / "restore-failure.json").read_text())
                self.assertTrue(failure["admission_remains_frozen"])
                self.assertFalse((helper.output / "restore-receipt.json").exists())

    def test_open_gate_modified_pair_or_cas_cannot_begin_restore(self):
        for fault in ("open", "pair", "cas"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temporary:
                helper, worker, point, before, original, gate = self.fixture(Path(temporary))
                if fault == "open":
                    gate.status = lambda: dict(state="open", inflight=0)
                elif fault == "pair":
                    point["navigation"][0]["target_id"] = "outside-branch"
                else:
                    Path(point["native_checkpoint"]["artifact"]["path"]).write_bytes(b"changed")
                with self.assertRaises((ValueError, RuntimeError)):
                    helper.restore(worker, point, before, original, gate=gate)
                self.assertFalse(any(op == "session.navigate" for op, _ in worker.calls))

    def test_candidate_is_read_only_and_does_not_bind_an_unsettled_leaf(self):
        with tempfile.TemporaryDirectory() as temporary:
            helper, worker, point, before, original, gate = self.fixture(Path(temporary))
            published = (helper.output / "selected-point.json").read_bytes()
            session = deepcopy(original)
            session["settled"] = False
            session["entries"].append(entry("failed-admission", session["leafId"], type="message",
                                            message=dict(role="assistant", content=[], stopReason="error")))
            session["leafId"] = "failed-admission"
            candidate = helper.candidate(session, dict(call_id="tool-1"))
            self.assertEqual(candidate["native_checkpoint"], point["native_checkpoint"])
            self.assertEqual((helper.output / "selected-point.json").read_bytes(), published)
            with self.assertRaisesRegex(ValueError, "settle first"):
                helper.select(worker, session, dict(call_id="tool-1"))

    def test_later_mutation_or_other_logical_cwd_metadata_cannot_select_old_point(self):
        for fault in ("mutation", "metadata"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temporary:
                helper, worker, point, before, original, gate = self.fixture(Path(temporary))
                if fault == "mutation":
                    original["entries"].append(entry("later-write", original["leafId"], type="message",
                        message=dict(role="toolResult", toolCallId="new-tool", toolName="write")))
                    original["leafId"] = "later-write"
                else:
                    metadata = helper.metadata()
                    metadata["workspace"] = "/another-native-mount"
                    helper.metadata_path.write_text(json.dumps(metadata))
                with self.assertRaises(ValueError):
                    helper.candidate(original, dict(call_id="tool-1"))

    def test_tree_rejects_orphan_and_cycle_instead_of_timestamp_fallback(self):
        for entries in ([entry("a", "missing")], [entry("a", "b"), entry("b", "a")]):
            with self.assertRaisesRegex(ValueError, "cyclic or missing"):
                branch_entries(dict(entries=entries, leafId="a"))

    def test_no_existing_pre_goal_native_ancestor_fails_before_any_navigation(self):
        for case in ("goal_before_resume", "no_known_goal_entries"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                helper, worker, _point, _before, session, _gate = self.fixture(Path(temporary))
                (helper.output / "selected-point.json").unlink()
                entries = {row["id"]: row for row in session["entries"]}
                if case == "goal_before_resume":
                    entries["goal"]["parentId"] = "root"
                    entries["resume-entry"]["parentId"] = "goal"
                    entries["tool-result"]["parentId"] = "resume-entry"
                else:
                    entries["goal"]["customType"] = "unknown-goal-provider"
                with self.assertRaisesRegex(ValueError, "pre-Goal"):
                    helper.select(worker, session, dict(call_id="tool-1"))
                self.assertFalse(worker.calls)
                self.assertFalse((helper.output / "selected-point.json").exists())

    def test_public_first_hop_goal_presence_rejected_even_with_unchanged_ledger(self):
        with tempfile.TemporaryDirectory() as temporary:
            helper, worker, point, before, session, gate = self.fixture(Path(temporary))
            worker.first_hop_has_goal = True
            with self.assertRaisesRegex(ValueError, "first public hop"):
                helper.restore(worker, point, before, session, gate=gate)
            self.assertEqual([args["targetId"] for op, args in worker.calls if op == "session.navigate"], ["resume-entry"])
            self.assertEqual(worker.session["ledger"], session["ledger"])


if __name__ == "__main__":
    unittest.main()
