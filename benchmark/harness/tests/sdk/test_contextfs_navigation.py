"""Actual managed SDK two-hop Goal/tree mechanism; no native ContextFS claim."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
from events import EventLog, atomic_json
from fixtures.scripted_provider import ScriptedProvider
from runtime_setup import inspect_runtime
from worker_client import WorkerClient


class PublicTreeGoalTests(unittest.TestCase):
    def test_two_public_hops_restore_exact_completed_goal_and_leaf_without_new_provider_or_tool_work(self):
        selected = os.environ.get("PI_TEST_RUNTIME_JSON")
        if not selected:
            self.skipTest("requires explicit verified PI_TEST_RUNTIME_JSON; no global Node or development fallback")
        runtime = inspect_runtime(HARNESS.parents[1])
        self.assertTrue(runtime["ready"])
        supplied = json.loads(selected)
        self.assertEqual(supplied["manifest_sha256"], runtime["manifest_sha256"])
        self.assertEqual(supplied["worker_command"], runtime["worker_command"])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            workspace = root / "workspace"
            workspace.mkdir()
            events = EventLog(root / "events.jsonl", dict(runId="public-tree-sdk"))
            steps = [dict(tool="write", arguments=dict(path="answer.txt", content="ORIGINAL\n")),
                     dict(tool="update_goal", arguments=dict(status="complete")), dict(text="Done")]
            with ScriptedProvider(steps, events=events) as provider:
                worker = None
                limits = dict(maxModelRequests=10, maxTools=10, maxContinuations=1, settleTimeoutMs=5000)
                extension = root / "slow-public-tree.ts"
                extension.write_text("export default function(pi) { pi.on('session_tree', async () => { await new Promise(resolve => setTimeout(resolve, 250)); }); }\n")
                config = dict(extensions=[str(extension)], cwd=str(workspace), sessionDir=str(root / "session"), model=provider.model(),
                    goalExtensionPath=runtime["goal_extension_path"], identity=dict(controlEpoch=0, recoveryEpoch=0),
                    limits=limits)
                atomic_json(root / "worker-config.json", config)
                try:
                    environment = {key: value for key, value in os.environ.items() if key in ("PATH", "HOME", "LANG")}
                    worker = WorkerClient(runtime["worker_command"], root / "worker-config.json", events,
                                          root / "stderr.log", environment)
                    worker.await_ready()
                    worker.call("goal.create", dict(objective="Write answer.txt, then mark this Goal complete."))
                    worker.call("prompt", dict(text="Execute the original task."), timeout=30)
                    original = worker.call("session.info")
                    self.assertEqual(original["nativeGoal"]["goal"]["status"], "complete")
                    self.assertEqual((workspace / "answer.txt").read_text(), "ORIGINAL\n")
                    # Pi intentionally short-circuits navigation to its current
                    # leaf. A genuine native restore must select a distinct
                    # public ancestor first, then return to the original leaf.
                    noop = worker.call("session.navigate", dict(targetId=original["leafId"]))
                    self.assertFalse(noop["cancelled"])
                    self.assertEqual(worker.call("session.info")["leafId"], original["leafId"])
                    goal_index = next(index for index, entry in enumerate(original["entries"])
                                      if entry.get("customType") == "pi-codex-goal")
                    self.assertGreater(goal_index, 0)
                    target = original["entries"][goal_index - 1]["id"]
                    worker.call("control.rebind", dict(identity=dict(controlEpoch=1, recoveryEpoch=1),
                        ledger=original["ledger"], limits=limits))
                    worker.call("session.navigate", dict(targetId=target))
                    time.sleep(.3)  # Longer than Goal's native continuation scheduling interval.
                    middle = worker.call("session.info")
                    self.assertIsNone(middle["nativeGoal"]["goal"])
                    self.assertTrue(middle["settled"])
                    self.assertEqual(middle["ledger"], original["ledger"])
                    worker.call("session.navigate", dict(targetId=original["leafId"]))
                    final = worker.call("session.info")
                    self.assertEqual(final["nativeGoal"], original["nativeGoal"])
                    self.assertEqual(final["ledger"], original["ledger"])
                    self.assertTrue(final["settled"])
                    self.assertEqual((final["id"], final["incarnation"], final["leafId"]),
                                     (original["id"], original["incarnation"], original["leafId"]))
                    self.assertEqual(len(provider.requests), 3)
                finally:
                    if worker:
                        worker.close()

    def test_active_goal_ancestor_reproduces_real_queued_work_under_slow_public_tree_hook(self):
        selected = os.environ.get("PI_TEST_RUNTIME_JSON")
        if not selected:
            self.skipTest("requires explicit verified PI_TEST_RUNTIME_JSON")
        runtime = inspect_runtime(HARNESS.parents[1])
        self.assertTrue(runtime["ready"])
        self.assertEqual(json.loads(selected)["manifest_sha256"], runtime["manifest_sha256"])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            events = EventLog(root / "events.jsonl", dict(runId="active-tree-negative"))
            extension = root / "slow-public-tree.ts"
            extension.write_text("export default function(pi) { pi.on('session_tree', async () => { await new Promise(resolve => setTimeout(resolve, 250)); }); }\n")
            with ScriptedProvider([dict(tool="write", arguments=dict(path="answer.txt", content="ORIGINAL\n")),
                    dict(tool="update_goal", arguments=dict(status="complete")), dict(text="Done")], events=events) as provider:
                config = dict(cwd=str(root), sessionDir=str(root / "sessions"), model=provider.model(), extensions=[str(extension)],
                    goalExtensionPath=runtime["goal_extension_path"], identity=dict(controlEpoch=0, recoveryEpoch=0),
                    limits=dict(maxModelRequests=10, maxTools=10, maxContinuations=1, settleTimeoutMs=5000))
                atomic_json(root / "worker-config.json", config)
                environment = {key: value for key, value in os.environ.items() if key in ("PATH", "HOME", "LANG")}
                worker = WorkerClient(runtime["worker_command"], root / "worker-config.json", events, root / "stderr.log", environment)
                try:
                    worker.await_ready()
                    worker.call("goal.create", dict(objective="Write answer.txt then mark complete."))
                    worker.call("prompt", dict(text="Perform original task."), timeout=30)
                    original = worker.call("session.info")
                    target = next(entry["id"] for entry in original["entries"] if entry.get("type") == "message" and
                        entry.get("message", {}).get("role") == "toolResult" and entry["message"].get("toolName") == "write")
                    worker.call("control.rebind", dict(identity=dict(controlEpoch=1, recoveryEpoch=1),
                        ledger=original["ledger"], limits=config["limits"]))
                    worker.call("session.navigate", dict(targetId=target))
                    time.sleep(.3)
                    worker.call("wait.settled")
                    intermediate = worker.call("session.info")
                    self.assertGreater(intermediate["ledger"]["turns"], original["ledger"]["turns"])
                    self.assertGreater(intermediate["ledger"]["continuations"], original["ledger"]["continuations"])
                    for key in ("requests", "tokens", "tools", "unknownUsage"):
                        self.assertEqual(intermediate["ledger"][key], original["ledger"][key])
                    self.assertEqual(len(provider.requests), 3, "provider fence prevented extra upstream while unwanted native turn remains observable")
                    self.assertEqual((root / "answer.txt").read_text(), "ORIGINAL\n")
                finally:
                    worker.close()


if __name__ == "__main__":
    unittest.main()
