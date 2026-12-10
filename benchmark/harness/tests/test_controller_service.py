import importlib.util
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

MODULE = (
    Path(__file__).resolve().parents[1] / "vm-scripts/agentfs_controller_service.py"
)
spec = importlib.util.spec_from_file_location("agentfs_controller_service", MODULE)
service = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = service
spec.loader.exec_module(service)


class ControllerFixture:
    def __init__(self):
        self.events = []

    def register_incarnation(self, **kwargs):
        self.events.append(("register", kwargs["session_id"]))
        return {"incarnation_id": 1, "manifest_id": 1, "manifest_version": 1}

    def revalidate_incarnation(self, **kwargs):
        self.events.append(("revalidate", kwargs["session_id"]))
        return {
            "incarnation_id": 1,
            "manifest_id": 1,
            "manifest_version": 1,
            "persistent_only": False,
        }

    def observe_tool_start(self, **kwargs):
        self.events.append(("start", kwargs["call_id"]))
        return {}

    def observe_tool_end(self, call_id, success):
        self.events.append(("end", call_id, success))


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.controller = ControllerFixture()
        self.entered = threading.Event()
        self.release = threading.Event()
        self.saved = []

        def checkpoint():
            self.entered.set()
            if not self.release.wait(3):
                raise RuntimeError("test checkpoint stalled")
            self.saved.append("checkpoint")

        self.owner = service.CheckpointOwner(
            self.controller, checkpoint, Path(self.tmp.name), "run-1"
        )

    def tearDown(self):
        self.release.set()
        self.owner.close()
        self.tmp.cleanup()

    def request(self, op, **data):
        return self.owner.request({"v": 1, "run_id": "run-1", "op": op, **data})

    def start(self, call="a", tool="exec"):
        if not getattr(self, "registered", False):
            self.request(
                "register_incarnation",
                session_id="agent:main:main",
                spawner_session_id=None,
                container_name="sandbox",
                workspace_root="/mnt/overlay/app",
                container_workspace="/app",
            )
            self.registered = True
        return self.request(
            "tool_start",
            call_id=call,
            tool_name=tool,
            params={"command": "gcc -o build/a.o a.c"},
            workspace_root="/mnt/overlay/app",
            container_workspace="/app",
            sandbox_container="sandbox",
            session_id="agent:main:main",
        )

    def end(self, call="a", tool="exec", code=0):
        return self.request(
            "tool_end", call_id=call, tool_name=tool, success=code == 0, exit_code=code
        )

    def test_failed_execution_scope_rejects_start_and_clears_active_lease(self):
        self.controller.observe_tool_start = lambda **_kwargs: {
            "ok": False, "error": "AgentFS execution scope unavailable"}
        with self.assertRaisesRegex(RuntimeError, "execution scope unavailable"):
            self.start()
        self.assertIsNone(self.owner.active)
        self.assertIn("execution scope unavailable", self.owner.failure)
        self.assertFalse(self.entered.is_set())

    def test_registration_is_separate_and_unregistered_tool_start_is_denied(self):
        with self.assertRaisesRegex(RuntimeError, "not registered"):
            self.request(
                "tool_start",
                call_id="unregistered",
                tool_name="exec",
                params={},
                workspace_root="/mnt/overlay/app",
                container_workspace="/app",
                sandbox_container="sandbox",
                session_id="agent:main:main",
            )
        result = self.request(
            "register_incarnation",
            session_id="agent:main:main",
            spawner_session_id=None,
            container_name="sandbox",
            workspace_root="/mnt/overlay/app",
            container_workspace="/app",
        )
        self.assertEqual(result["manifest_id"], 1)
        self.assertEqual(self.controller.events, [("register", "agent:main:main")])

    def test_delegated_registration_requires_registered_spawner(self):
        with self.assertRaisesRegex(ValueError, "spawner"):
            self.request(
                "register_incarnation",
                session_id="agent:main:subagent:child",
                spawner_session_id="agent:main:main",
                container_name="child",
                workspace_root="/mnt/overlay/app",
                container_workspace="/app",
            )

    def test_incarnation_registry_rejects_entry_seventeen(self):
        self.request(
            "register_incarnation",
            session_id="agent:main:main",
            spawner_session_id=None,
            container_name="sandbox",
            workspace_root="/mnt/overlay/app",
            container_workspace="/app",
        )
        for index in range(15):
            self.request(
                "register_incarnation",
                session_id=f"agent:main:subagent:child-{index}",
                spawner_session_id="agent:main:main",
                container_name=f"child-{index}",
                workspace_root="/mnt/overlay/app",
                container_workspace="/app",
            )
        with self.assertRaisesRegex(RuntimeError, "capacity"):
            self.request(
                "register_incarnation",
                session_id="agent:main:subagent:overflow",
                spawner_session_id="agent:main:main",
                container_name="overflow",
                workspace_root="/mnt/overlay/app",
                container_workspace="/app",
            )

    def test_registration_during_active_tool_or_save_is_busy(self):
        self.start()
        with self.assertRaisesRegex(RuntimeError, "busy"):
            self.request(
                "register_incarnation",
                session_id="agent:main:subagent:child",
                spawner_session_id="agent:main:main",
                container_name="child",
                workspace_root="/mnt/overlay/app",
                container_workspace="/app",
            )
        self.end()
        self.assertTrue(self.entered.wait(1))
        with self.assertRaisesRegex(RuntimeError, "busy"):
            self.request(
                "register_incarnation",
                session_id="agent:main:subagent:child",
                spawner_session_id="agent:main:main",
                container_name="child",
                workspace_root="/mnt/overlay/app",
                container_workspace="/app",
            )

    def test_every_mutation_tool_revalidates_before_release_and_a_read_does_not(self):
        # A read opens no scope and grants no authority.
        for call_id, tool in (("read", "read"), ("write", "write")):
            self.start(call_id, tool)
            self.assertEqual(("revalidate", "agent:main:main") in self.controller.events, tool != "read")
            self.end(call_id, tool)
            self.release.set()
            self.request("flush")
            self.controller.events.clear()

    def test_service_restart_loads_membership_but_controller_revalidates_on_use(self):
        assertion = {
            "session_id": "agent:main:main",
            "spawner_session_id": None,
            "container_name": "sandbox",
            "workspace_root": "/mnt/overlay/app",
            "container_workspace": "/app",
        }
        self.controller.incarnations = {
            "agent:main:main": {
                **assertion,
                "incarnation_id": 4,
                "manifest_id": 7,
                "manifest_version": 9,
                "validated": False,
            }
        }
        restarted = service.CheckpointOwner(
            self.controller, lambda: None, Path(self.tmp.name) / "restart", "run-1"
        )
        try:
            result = restarted.request({
                "v": 1, "run_id": "run-1", "op": "tool_start",
                "call_id": "after-restart", "tool_name": "read",
                "session_id": "agent:main:main", "sandbox_container": "sandbox",
                "workspace_root": "/mnt/overlay/app", "container_workspace": "/app",
            })
            self.assertEqual(result["active_call"], "after-restart")
        finally:
            restarted.close()

    def test_end_acknowledges_before_checkpoint_and_next_read_waits(self):
        self.start()
        ack = self.end()
        self.assertEqual(ack["sequence"], 1)
        self.assertTrue(self.entered.wait(1))
        self.assertEqual(self.saved, [])
        results = []
        reader = threading.Thread(
            target=lambda: results.append(self.start("b", "read"))
        )
        reader.start()
        time.sleep(0.04)
        self.assertEqual(results, [])
        self.release.set()
        reader.join(2)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["completed_sequence"], 1)
        self.end("b", "read")
        events = [json.loads(line) for line in (Path(self.tmp.name) / 'service-events.jsonl').read_text().splitlines()]
        wait = next(row for row in events if row.get('event') == 'before_tool_wait_finished' and row.get('call_id') == 'b')
        admitted = next(row for row in events if row.get('event') == 'tool_start' and row.get('call_id') == 'b')
        self.assertGreater(wait['condition_wait_count'], 0)
        self.assertGreater(wait['condition_wait_ns'], 0)
        self.assertGreaterEqual(wait['full_wait_ns'], wait['condition_wait_ns'])
        self.assertEqual(wait['owner_id'], self.owner.owner_id)
        self.assertEqual(wait['lease_id'], admitted['lease_id'])
        self.assertEqual(wait['session_id'], 'agent:main:main')
        self.assertLessEqual(wait['wait_completed_monotonic_ns'], admitted['scope_setup_started_monotonic_ns'])

    def test_acceptance_decision_precedes_save_even_when_event_publication_loses_race(self):
        self.start()
        started_recorded = threading.Event()
        original_event = self.owner._event
        def delayed_event(name, **fields):
            if name == 'tool_end_accepted':
                # Deterministically let the real worker append save_started
                # first. No timestamp is substituted or backfilled.
                if not started_recorded.wait(1):
                    raise RuntimeError('worker did not publish its real save start')
            original_event(name, **fields)
            if name == 'save_started':
                started_recorded.set()
        self.owner._event = delayed_event
        self.end()
        self.assertTrue(self.entered.wait(1))
        self.release.set()
        self.request('flush')
        rows = [json.loads(line) for line in (Path(self.tmp.name) / 'service-events.jsonl').read_text().splitlines()]
        accepted = next(row for row in rows if row['event'] == 'tool_end_accepted')
        started = next(row for row in rows if row['event'] == 'save_started')
        self.assertGreater(accepted['at_ns'], started['at_ns'])
        self.assertLessEqual(accepted['accepted_monotonic_ns'], started['at_ns'])
        self.assertEqual(accepted['sequence'], started['sequence'])
        self.assertEqual(accepted['owner_id'], started['owner_id'])

    def test_genuine_fastpath_zero_excludes_slow_scope_setup_and_closes_same_lease(self):
        observe = self.controller.observe_tool_start
        def slow_scope(**kwargs):
            time.sleep(.025)
            return observe(**kwargs)
        self.controller.observe_tool_start = slow_scope
        self.start('slow-scope')
        self.end('slow-scope')
        self.release.set(); self.request('flush')
        events = [json.loads(line) for line in (Path(self.tmp.name) / 'service-events.jsonl').read_text().splitlines()]
        rows = [row for row in events if row.get('call_id') == 'slow-scope' and row.get('event') in
                ('before_tool_wait_started', 'before_tool_wait_finished', 'tool_start', 'tool_end_accepted')]
        self.assertEqual(len(rows), 4)
        self.assertEqual(len({row['lease_id'] for row in rows}), 1)
        self.assertEqual(len({row['owner_id'] for row in rows}), 1)
        finish, admitted = rows[1], rows[2]
        self.assertEqual(finish['status'], 'passed')
        self.assertEqual(finish['condition_wait_count'], 0)
        self.assertEqual(finish['condition_wait_ns'], 0)
        self.assertGreaterEqual(finish['full_wait_ns'], 0)
        self.assertGreaterEqual(admitted['scope_setup_ns'], 20_000_000)
        self.assertLessEqual(finish['wait_completed_monotonic_ns'], admitted['scope_setup_started_monotonic_ns'])

    def test_failed_barrier_keeps_failed_timer_without_admitted_or_closed_lease(self):
        self.start(); self.end(); self.assertTrue(self.entered.wait(1))
        self.owner.timeout = .01
        with self.assertRaisesRegex(TimeoutError, 'barrier timed out'):
            self.start('timed-out', 'read')
        events = [json.loads(line) for line in (Path(self.tmp.name) / 'service-events.jsonl').read_text().splitlines()]
        rows = [row for row in events if row.get('call_id') == 'timed-out']
        self.assertEqual([row['event'] for row in rows], ['before_tool_wait_started', 'before_tool_wait_finished'])
        self.assertEqual(rows[-1]['status'], 'failed')
        self.assertGreater(rows[-1]['condition_wait_ns'], 0)
        self.assertIsNone(self.owner.active)
        self.release.set()

    def test_nonzero_result_is_observed_as_failure_but_saved(self):
        self.start()
        self.end(code=2)
        self.release.set()
        self.request("flush")
        self.assertIn(("end", "a", False), self.controller.events)
        self.assertEqual(len(self.saved), 1)

    def test_explicit_sample_checkpoint_uses_owner_without_fake_tool_observation(self):
        self.release.set()
        result = self.request("checkpoint")
        self.assertEqual(result["completed_sequence"], 1)
        self.assertEqual(self.saved, ["checkpoint"])
        self.assertEqual(self.controller.events, [])

    def test_duplicate_end_does_not_checkpoint_twice(self):
        self.start()
        first = self.end()
        again = self.end()
        self.assertEqual(first["sequence"], again["sequence"])
        self.release.set()
        self.request("flush")
        self.assertEqual(len(self.saved), 1)

    def test_conflicting_duplicate_end_is_rejected(self):
        self.start()
        self.end(code=0)
        with self.assertRaisesRegex(ValueError, "conflicting"):
            self.end(code=2)

    def test_stale_run_and_unknown_end_rejected(self):
        with self.assertRaises(ValueError):
            self.owner.request({"v": 1, "run_id": "old", "op": "status"})
        with self.assertRaises(ValueError):
            self.end("unknown")

    def test_checkpoint_failure_blocks_next_tool_and_flush(self):
        self.owner.checkpoint = lambda: (_ for _ in ()).throw(
            RuntimeError("PIN failed")
        )
        self.start()
        self.end()
        with self.assertRaisesRegex(RuntimeError, "PIN failed"):
            self.request("flush")
        with self.assertRaisesRegex(RuntimeError, "PIN failed"):
            self.start("b")

    def test_flush_and_explicit_checkpoint_drain_metrics_after_completion(self):
        for operation in ("flush", "checkpoint"):
            with self.subTest(operation=operation):
                entered, release, done = (threading.Event() for _ in range(3))
                collected, results, errors = [], [], []

                class Checkpoint:
                    def __call__(self):
                        return {"generation": 1}

                    save = __call__

                    def collect_metrics(self, event):
                        entered.set()
                        if not release.wait(5):
                            raise RuntimeError("test metrics stalled")
                        collected.append(event)
                        return event

                self.owner.checkpoint = Checkpoint()
                if operation == "flush":
                    self.start("flush-source")
                    self.end("flush-source")

                def drain():
                    try:
                        results.append(self.request(operation))
                    except Exception as error:
                        errors.append(error)
                    finally:
                        done.set()

                waiter = threading.Thread(target=drain)
                waiter.start()
                try:
                    self.assertTrue(entered.wait(2), "size collection never started")
                    # The save worker queues metrics with the completion and clears
                    # `saving` in its next critical section; metrics may start first.
                    with self.owner.condition:
                        self.assertTrue(self.owner.condition.wait_for(lambda: not self.owner.saving, 2),
                                        "save stayed open while metrics were pending")
                    status = self.request("status")
                    marker = json.loads(
                        (Path(self.tmp.name) / "service-completion.json").read_text()
                    )
                    self.assertEqual(marker["completed_sequence"], status["sequence"])
                    self.assertFalse(status["saving"])
                    self.assertFalse(done.wait(0.05), "runner returned before metrics")
                    release.set()
                    self.assertTrue(done.wait(2))
                    self.assertEqual(errors, [])
                    self.assertEqual(len(results), 1)
                    self.assertEqual(collected, [{"generation": 1}])
                finally:
                    release.set()
                    waiter.join(5)

    def test_read_only_does_not_create_save_work(self):
        self.start("read", "read")
        self.end("read", "read")
        self.assertEqual(self.request("flush")["completed_sequence"], 0)
        self.assertEqual(self.controller.events, [("register", "agent:main:main")])

    def test_metrics_failure_is_reported_to_runner_and_blocks_later_tools(self):
        class Checkpoint:
            def __call__(self):
                return {"generation": 1}

            save = __call__

            def collect_metrics(self, event):
                raise OSError("metrics fsync failed")

        self.owner.checkpoint = Checkpoint()
        self.start()
        self.end()
        with self.assertRaisesRegex(RuntimeError, "metrics fsync failed"):
            self.request("flush")
        with self.assertRaisesRegex(RuntimeError, "metrics fsync failed"):
            self.start("b")
        marker = json.loads((Path(self.tmp.name) / "service-completion.json").read_text())
        self.assertEqual(marker["completed_sequence"], 1)

    def test_active_tool_prefetches_without_saving_or_confirming(self):
        observed = threading.Event()

        def prefetch(call_id):
            self.assertEqual(call_id, "a")
            observed.set()
            return {"read_cursor": 8, "changed_roots": 1, "complete": True}

        self.controller.prefetch_active_tool = prefetch
        self.start()
        self.assertTrue(observed.wait(2), "no analysis while the tool is active")
        self.assertFalse(self.entered.is_set())
        self.assertEqual(self.request("status")["completed_sequence"], 0)
        self.end()
        self.release.set()
        self.request("flush")
        self.assertEqual(len(self.saved), 1)

    def test_prefetch_failure_marks_incomplete_but_final_save_runs(self):
        attempted = threading.Event()
        incomplete = []

        def broken_prefetch(call_id):
            attempted.set()
            raise RuntimeError("summary reader failed")

        self.controller.prefetch_active_tool = broken_prefetch
        self.controller.invalidate_prefetch = incomplete.append
        self.start()
        self.assertTrue(attempted.wait(2))
        with self.owner.controller_lock:
            self.assertEqual(incomplete, ["a"])
        self.assertIsNone(self.owner.failure)
        self.end()
        self.release.set()
        self.request("flush")
        self.assertEqual(self.saved, ["checkpoint"])
        self.assertTrue(self.owner.controller_lock.acquire(blocking=False))
        self.owner.controller_lock.release()

    def test_tool_waiting_for_save_cannot_start_after_draining(self):
        self.start()
        self.end()
        self.assertTrue(self.entered.wait(1))
        caught = []

        def waiting_tool():
            try:
                self.start("b", "read")
            except RuntimeError as exc:
                caught.append(str(exc))

        thread = threading.Thread(target=waiting_tool)
        thread.start()
        time.sleep(0.04)
        with self.owner.condition:
            self.owner.draining = True
        self.release.set()
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(caught, ["controller is draining"])
        self.assertIsNone(self.owner.active)

    def test_cancelled_tool_drains_its_own_scope_and_never_stops_the_container(self):
        # Under Pi the sandbox container also runs the worker and the task
        # namespace: stopping it when the watchdog cancelled a tool failed the
        # terminal assessment.
        self.release.set()
        drained = []
        self.controller.drain_cancelled_tool = lambda call_id: (
            self.controller.events.append(("drain", call_id)) or drained.append(call_id) or True)
        state = Path(self.tmp.name) / "cancelled"
        owner = service.CheckpointOwner(self.controller, lambda: self.saved.append("checkpoint"), state, "run-1",
                                        cancel_tool=service.cancel_tool_for(self.controller))
        try:
            self.owner, original = owner, self.owner
            with mock.patch("subprocess.run", side_effect=AssertionError("no docker command")), \
                    mock.patch("subprocess.check_output", side_effect=AssertionError("no docker command")):
                self.start("a", "exec")
                self.request("tool_end", call_id="a", tool_name="exec", success=False, exit_code=None, abandon=True)
                status = self.request("flush")
            self.assertEqual(status["completed_sequence"], 1)
            self.assertIsNone(owner.failure)
            self.assertEqual(drained, ["a"])
            events = self.controller.events
            self.assertLess(events.index(("drain", "a")), events.index(("end", "a", False)))
            self.assertEqual(self.saved, ["checkpoint"])
        finally:
            self.owner = original
            owner.close()
        with self.assertRaisesRegex(RuntimeError, "native tool scope"):
            service.drain_cancelled_tool(None, {"call_id": "a"})

    def test_aborted_active_tool_is_closed_before_final_flush(self):
        self.start()
        self.release.set()
        self.assertEqual(self.request("flush", abandon=True)["completed_sequence"], 1)
        self.assertIn(("end", "a", False), self.controller.events)


class SocketServiceTests(unittest.TestCase):
    def test_sigterm_during_a_save_drains_it_then_exits_at_once(self):
        #  the loop wakes on SIGTERM and on the drain's end through a
        # self-pipe instead of two 0.2 s select timeouts. The order is unchanged:
        # the in-flight save completes, the drain flush follows, then the close.
        import os
        import subprocess
        import signal

        with tempfile.TemporaryDirectory(prefix="afs-rpc-") as tmp:
            root = Path(tmp)
            socket, state, base = root / "owner.sock", root / "state", root / "workspace"
            (base / "upper").mkdir(parents=True)
            (base / "mnt").mkdir()
            (base / ".agentfs-state").write_text(str(base / "upper"))
            executor = root / "agentfs-checkpoint"
            executor.write_text("#!/bin/sh\nsleep 0.3\necho 1\n")
            executor.chmod(0o755)
            process = subprocess.Popen(
                [sys.executable, str(MODULE), "serve", "--socket", str(socket), "--state-dir", str(state),
                 "--run-id", "socket-run"],
                env={**os.environ, "AGENTFS_DYNAMIC_POLICY_MODE": "persistent", "AGENTFS_BASE": str(base),
                     "AGENTFS_MNT": str(base / "mnt"), "AGENTFS_METRICS_FILE": str(root / "metrics.json"),
                     "AGENTFS_CHECKPOINT_TOOL": str(executor)},
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                for _ in range(200):
                    if socket.exists() or process.poll() is not None:
                        break
                    time.sleep(0.01)

                def request(op, **values):
                    return service.rpc(socket, {"v": 1, "run_id": "socket-run", "op": op, **values}, timeout=3)

                identity = dict(workspace_root="/mnt/overlay", container_workspace="/app", sandbox_container="sandbox",
                                session_id="agent:main:main")
                request("register_incarnation", session_id="agent:main:main", spawner_session_id=None,
                        container_name="sandbox", workspace_root="/mnt/overlay", container_workspace="/app")
                request("tool_start", call_id="write", tool_name="write", params={}, **identity)
                self.assertEqual(request("tool_end", call_id="write", tool_name="write", success=True)["sequence"], 1)
                # A client of another run is refused over the real socket.
                with self.assertRaisesRegex(RuntimeError, "stale"):
                    service.rpc(socket, {"v": 1, "run_id": "stale", "op": "status"}, timeout=3)
                process.send_signal(signal.SIGTERM)
                self.assertEqual(process.wait(timeout=5), 0)
                events = [json.loads(line) for line in (state / "service-events.jsonl").read_text().splitlines()]
                names = [row["event"] for row in events]
                self.assertEqual(names[names.index("shutdown_started"):],
                                 ["shutdown_started", "save_completed", "checkpoint_timing", "metrics_completed",
                                  "flush", "shutdown_completed"])
                self.assertEqual(events[names.index("flush")]["completed_sequence"], 1)
                self.assertEqual((base / ".agentfs-state").read_text().strip(), str(base / "u1"))
                self.assertFalse(socket.exists())
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                process.stderr.close()


if __name__ == "__main__":
    unittest.main()
