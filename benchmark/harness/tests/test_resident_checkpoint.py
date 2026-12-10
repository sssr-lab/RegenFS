"""Durability and failure boundaries of the in-process save executor."""

import importlib.util
import json
import os
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1] / "vm-scripts"
spec = importlib.util.spec_from_file_location(
    "resident_checkpoint", SCRIPTS / "agentfs_checkpoint.py"
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
service_spec = importlib.util.spec_from_file_location(
    "checkpoint_test_service", SCRIPTS / "agentfs_controller_service.py"
)
service = importlib.util.module_from_spec(service_spec)
service_spec.loader.exec_module(service)


class ResidentSaveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        (self.base / "upper").mkdir()
        (self.base / "mnt").mkdir()
        (self.base / ".agentfs-state").write_text(str(self.base / "upper"))
        self.controller = mock.Mock()
        self.controller.session_id = 91
        self.controller.epoch = 0
        self.controller.cursor = 7
        self.controller.mode = "dynamic"
        self.controller.telemetry = {}
        self.controller.discovery = {}
        self.controller.take_costs.return_value = None  # no per-step cost diagnostics
        self.controller.register_incarnation.return_value = {
            "incarnation_id": 1, "manifest_id": 1, "manifest_version": 1,
        }
        self.controller.wait_for_idle.return_value = True
        self.controller.checkpoint_reconcile.return_value = {
            "ok": True,
            "cursor": 7,
            "summary_seq": 7,
            "stats": {"session_id": 91, "policy_epoch": 0},
        }
        self.controller.pending_delta.return_value = []
        self.controller.released_delta.return_value = []
        self.save = module.ResidentCheckpoint(
            self.controller, self.base, self.base / "mnt", self.base / "metrics.json"
        )
        self.commands = []
        self.events = []
        self.controller._journal_pending_delta.side_effect = lambda _: (
            self.events.append("intent")
        )
        self.controller.record_policy_outcome.side_effect = lambda *args: (
            self.events.append("outcome")
        )
        self.controller.acknowledge.side_effect = lambda *args, **kw: (
            self.events.append("ack")
        )
        self.outcomes = []
        self.checkpoint_error = None

        def run(args, **kwargs):
            self.commands.append(args)
            self.events.append(
                "policy" if args[0] == "agentfs-policy" else "checkpoint"
            )
            if args[0] == "agentfs-policy":
                return subprocess.CompletedProcess(
                    args, 0, json.dumps(self.outcomes.pop(0)), ""
                )
            if args[0] == "agentfs-checkpoint":
                if self.checkpoint_error:
                    raise self.checkpoint_error
                return subprocess.CompletedProcess(args, 0, "1\n", "")
            raise AssertionError(args)

        self.run = mock.patch.object(self.save, "_run", side_effect=run).start()
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(self.save, "_sync").start()
        mock.patch.object(self.save, "_drop_caches").start()
        mock.patch.object(self.save, "_sizes", return_value=(10, 20, 30)).start()

    def delta(self, operation="add", count=1):
        entries = [
            dict(
                operation=operation,
                scope="subtree",
                path=f"build{i}",
                expected_summary_seq=0,
                expected_root_id=0,
                request_id=f"{i + 1:016x}",
            )
            for i in range(count)
        ]
        self.controller.pending_delta.return_value = entries
        return entries

    def outcome(self, entries, result=1, epoch=1):
        return dict(
            session_id=91,
            policy_epoch=epoch,
            migrated=sum(result == 1 for _ in entries),
            rejected=sum(result == 2 for _ in entries),
            results=[
                {k: e[k] for k in ("operation", "path", "request_id")}
                | {"result": result}
                for e in entries
            ],
        )

    def test_next_upper_preserves_live_root_metadata_under_private_umask(self):
        private_mode = stat.S_IMODE(self.base.stat().st_mode)
        for mode in (0o755, 0o775, 0o700, 0o2775):
            with self.subTest(mode=oct(mode)):
                self.save.mount.chmod(mode)
                source = self.save.mount.stat()
                def checkpoint(args, **kwargs):
                    target = Path(args[2]).stat()
                    self.assertEqual((target.st_uid, target.st_gid, stat.S_IMODE(target.st_mode)),
                                     (source.st_uid, source.st_gid, stat.S_IMODE(source.st_mode)))
                    return subprocess.CompletedProcess(args, 0, "1\n", "")
                previous = os.umask(0o077)
                try:
                    with mock.patch.object(self.save, "_run", side_effect=checkpoint):
                        self.save.save()
                finally:
                    os.umask(previous)
                self.assertEqual(stat.S_IMODE(self.base.stat().st_mode), private_mode)
                self.assertEqual(stat.S_IMODE(self.save.mount.stat().st_mode), stat.S_IMODE(source.st_mode))

    def test_next_upper_chowns_before_restoring_mode(self):
        self.save.mount.chmod(0o2775)
        source = self.save.mount.stat()
        operations = []
        real_chmod = os.chmod
        def chmod(path, mode, **kwargs):
            if Path(path) == self.base / "u1":
                operations.append(("chmod", mode))
            return real_chmod(path, mode, **kwargs)
        with mock.patch.object(module.os, "chown", side_effect=lambda path, uid, gid:
                               operations.append(("chown", uid, gid))), \
             mock.patch.object(module.os, "chmod", side_effect=chmod):
            self.save.save()
        self.assertEqual(operations, [("chown", source.st_uid, source.st_gid), ("chmod", stat.S_IMODE(source.st_mode))])

    def test_root_metadata_failure_never_attempts_ioctl_or_publishes(self):
        with mock.patch.object(module.os, "chown", side_effect=PermissionError("root metadata")):
            with self.assertRaisesRegex(PermissionError, "root metadata"):
                self.save.save()
        self.assertEqual(self.commands, [])
        self.assertEqual((self.base / ".agentfs-state").read_text(), str(self.base / "upper"))
        self.assertFalse((self.base / "u1").exists())
        self.assertFalse((self.base / "w1").exists())
        self.controller.acknowledge.assert_not_called()

    def test_no_delta_direct_save_publishes_pointer_before_ack(self):
        self.controller.acknowledge.side_effect = lambda *a, **kw: self.assertEqual(
            (self.base / ".agentfs-state").read_text().strip(), str(self.base / "u1")
        )
        event = self.save()
        self.assertEqual([c[0] for c in self.commands], ["agentfs-checkpoint"])
        self.assertEqual(event["generation"], 1)
        self.assertTrue(event["hot_success"])
        self.controller.acknowledge.assert_called_once_with(
            0, [], summary_cursor=7, generation=1
        )

    def test_default_checkpoint_skips_global_sync_and_cache_drop(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            event = self.save()
        self.assertEqual(event["sync_ns"], 0)
        self.assertEqual(event["cache_drop_ns"], 0)
        self.save._sync.assert_not_called()
        self.save._drop_caches.assert_not_called()

    def test_measurement_mode_syncs_before_dropping_caches_and_checkpoint(self):
        self.save._sync.side_effect = lambda: self.events.append("sync")
        self.save._drop_caches.side_effect = lambda: self.events.append("drop")
        with mock.patch.dict(os.environ, {"AGENTFS_CHECKPOINT_COLD_CACHE": "1"}):
            event = self.save()
        self.assertEqual(self.events, ["intent", "sync", "drop", "checkpoint", "ack"])
        self.assertGreaterEqual(event["sync_ns"], 0)
        self.assertGreaterEqual(event["cache_drop_ns"], 0)

    def test_completion_marker_does_not_require_disabled_size_collection(self):
        self.save._sizes.side_effect = AssertionError("size collection blocks save")
        state = self.base / "service"
        owner = service.CheckpointOwner(self.controller, self.save, state, "test-run")
        try:
            with mock.patch.dict(os.environ, {"AGENTFS_CHECKPOINT_SIZE_METRICS": "0"}):
                result = owner.request({
                    "v": 1, "run_id": "test-run", "op": "checkpoint",
                })
            self.assertEqual(result["completed_sequence"], 1)
            marker = json.loads((state / "service-completion.json").read_text())
            self.assertEqual(marker["completed_sequence"], 1)
            # Completion releases the next workspace tool through the real owner.
            owner.request({
                "v": 1, "run_id": "test-run", "op": "register_incarnation",
                "session_id": "agent:main:main", "spawner_session_id": None,
                "container_name": "sandbox", "workspace_root": "/mnt/overlay",
                "container_workspace": "/app",
            })
            started = owner.request({
                "v": 1, "run_id": "test-run", "op": "tool_start",
                "call_id": "read-after-save", "tool_name": "read",
                "session_id": "agent:main:main", "sandbox_container": "sandbox",
                "workspace_root": "/mnt/overlay", "container_workspace": "/app",
            })
            self.assertEqual(started["completed_sequence"], 1)
            metrics = module.read_metrics(self.save.metrics)  # the journal holds it until close
            event = metrics["checkpoint_events"][0]
            self.assertEqual(event["size_stats_ns"], 0)
            for key in ("layer_size_bytes", "logical_bytes", "physical_bytes"):
                self.assertIsNone(event[key])
            self.assertEqual(metrics["layer_sizes_bytes"], [None])
        finally:
            owner.close()

    def test_default_benchmark_metrics_keep_per_checkpoint_sizes(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            event = self.save()
        metrics = json.loads(self.save.metrics.read_text())
        self.assertEqual(metrics["layer_sizes_bytes"], [10])
        self.assertEqual(metrics["checkpoint_events"], [event])
        self.assertEqual(event["layer_size_bytes"], 10)
        self.assertEqual(event["logical_bytes"], 20)
        self.assertEqual(event["physical_bytes"], 30)
        self.assertGreaterEqual(event["size_stats_ns"], 0)

    def test_size_collection_retries_a_live_tree_du_race(self):
        self.save._sizes.side_effect = lambda upper: module.ResidentCheckpoint._sizes(
            self.save, upper
        )
        checkpoint = self.run.side_effect
        attempts = []

        def run(args, **kwargs):
            if args[0] != "du":
                return checkpoint(args, **kwargs)
            attempts.append(args[-1])
            if len(attempts) == 2:
                raise subprocess.CalledProcessError(
                    1, args, output="12\tpartial\n", stderr="file disappeared"
                )
            return subprocess.CompletedProcess(args, 0, "123\ttree\n", "")

        self.run.side_effect = run
        event = self.save()
        self.assertEqual(event["logical_bytes"], 123)
        self.assertEqual(json.loads(self.save.metrics.read_text())["layer_sizes_bytes"], [123])

    def test_size_collection_does_not_retry_past_its_deadline(self):
        self.save.timeout = 0.01
        self.save._sizes.side_effect = lambda upper: module.ResidentCheckpoint._sizes(
            self.save, upper
        )
        checkpoint = self.run.side_effect

        def run(args, **kwargs):
            if args[0] != "du":
                return checkpoint(args, **kwargs)
            raise subprocess.CalledProcessError(1, args, stderr="cannot read tree")

        self.run.side_effect = run
        with self.assertRaises(subprocess.CalledProcessError):
            self.save()
        self.assertFalse(self.save.metrics.exists())

    def test_next_tools_and_saves_proceed_while_slow_du_is_pending(self):
        entered, release = threading.Event(), threading.Event()
        state = self.base / "service"
        real_run = module.ResidentCheckpoint._run
        run_ioctl = self.run.side_effect
        du = self.base / "du"
        # Exercise subprocess size parsing too, with a bounded slow-du stub.
        du.write_text("#!/bin/sh\nsleep 0.05\nprintf '123\\t%s\\n' \"$3\"\n")
        du.chmod(0o755)

        def run(args, **kwargs):
            if args[0] != "du":
                return run_ioctl(args, **kwargs)
            entered.set()
            if not release.wait(5):
                raise RuntimeError("test du stalled")
            return real_run(self.save, [str(du), *args[1:]], **kwargs)

        self.run.side_effect = run
        self.save._sizes.side_effect = lambda upper: module.ResidentCheckpoint._sizes(
            self.save, upper
        )
        owner = service.CheckpointOwner(self.controller, self.save, state, "test-run")

        def request(op, **kwargs):
            return owner.request({"v": 1, "run_id": "test-run", "op": op, **kwargs})

        request("register_incarnation", session_id="agent:main:main",
                spawner_session_id=None, container_name="sandbox",
                workspace_root=str(self.save.mount), container_workspace="/app")

        results, errors = [], []
        finished = threading.Event()

        def next_tools():
            try:
                results.append(request("tool_start", call_id="second", tool_name="write",
                                       workspace_root=str(self.save.mount),
                                       container_workspace="/app", sandbox_container="sandbox",
                                       session_id="agent:main:main"))
                request("tool_end", call_id="second", tool_name="write", success=True)
                results.append(request("tool_start", call_id="reader", tool_name="read",
                                       workspace_root=str(self.save.mount),
                                       container_workspace="/app", sandbox_container="sandbox",
                                       session_id="agent:main:main"))
                request("tool_end", call_id="reader", tool_name="read", success=True)
            except Exception as error:
                errors.append(error)
            finally:
                finished.set()

        reader = threading.Thread(target=next_tools)
        try:
            request("tool_start", call_id="first", tool_name="write",
                    workspace_root=str(self.save.mount), container_workspace="/app",
                    sandbox_container="sandbox", session_id="agent:main:main")
            request("tool_end", call_id="first", tool_name="write", success=True)
            self.assertTrue(entered.wait(2))
            reader.start()
            self.assertTrue(finished.wait(2), "next tool/save waited for du")
            self.assertEqual(errors, [])
            self.assertEqual([r["completed_sequence"] for r in results], [1, 2])
            self.assertFalse(release.is_set())
            marker = json.loads((state / "service-completion.json").read_text())
            self.assertEqual(marker["completed_sequence"], 2)
            self.assertEqual(self.events.count("ack"), 2)
            release.set()
            self.assertEqual(request("flush")["completed_sequence"], 2)
            metrics = module.read_metrics(self.save.metrics)  # the journal holds them until close
            self.assertEqual(metrics["layer_sizes_bytes"], [123, 123])
            self.assertEqual([e["index"] for e in metrics["checkpoint_events"]], [1, 2])
            for event in metrics["checkpoint_events"]:
                for key in ("layer_size_bytes", "logical_bytes", "physical_bytes"):
                    self.assertEqual(event[key], 123)
                self.assertGreater(event["size_stats_ns"], 0)
        finally:
            release.set()
            if reader.ident is not None:
                reader.join(5)
            owner.close()

    def test_batches_are_journaled_and_outcomes_durable_before_checkpoint(self):
        entries = self.delta(count=17)
        self.outcomes = [
            self.outcome(entries[:16]),
            self.outcome(entries[16:], epoch=2),
        ]
        self.save()
        self.assertEqual(
            [c[0] for c in self.commands],
            ["agentfs-policy", "agentfs-policy", "agentfs-checkpoint"],
        )
        self.assertEqual(
            self.events,
            ["intent", "policy", "outcome", "policy", "outcome", "checkpoint", "ack"],
        )
        self.controller._journal_pending_delta.assert_called_once_with(entries)
        self.assertEqual(self.controller.record_policy_outcome.call_count, 2)
        self.controller.acknowledge.assert_called_once_with(
            2, [e["path"] for e in entries], summary_cursor=7, generation=1
        )

    def test_logical_pin_and_parent_add_ack_both_with_one_physical_move(self):
        entries = self.delta(count=2)
        entries[0].update(operation="pin", path="build/keep", from_owner="upper")
        entries[1]["path"] = "build"
        self.outcomes = [self.outcome(entries) | {"migrated": 1}]
        event = self.save()
        self.assertEqual(event["policy_migrated"], 1)
        self.assertEqual([c[0] for c in self.commands],
                         ["agentfs-policy", "agentfs-checkpoint"])
        self.assertEqual(self.commands[0].count("--entry"), 2)
        self.controller.acknowledge.assert_called_once_with(
            1, ["build/keep", "build"], summary_cursor=7, generation=1
        )
        self.assertEqual(self.events,
                         ["intent", "policy", "outcome", "checkpoint", "ack"])

    def test_accepted_logical_rule_can_checkpoint_without_physical_migration(self):
        entries = self.delta(operation="pin")
        self.outcomes = [self.outcome(entries) | {"migrated": 0}]
        self.assertEqual(self.save()["policy_migrated"], 0)
        self.controller.acknowledge.assert_called_once_with(
            1, ["build0"], summary_cursor=7, generation=1
        )

    def test_observe_saves_without_migration_and_rejects_an_unexpected_delta(self):
        self.controller.mode = "observe"
        self.assertEqual(self.save()["policy_migrated"], 0)
        self.controller.acknowledge.reset_mock()
        self.commands.clear()
        self.delta()
        with self.assertRaisesRegex(RuntimeError, "observe"):
            self.save()
        self.assertEqual(self.commands, [])
        self.controller.acknowledge.assert_not_called()

    def test_persistent_save_does_not_use_dynamic_controller(self):
        self.save.controller = None
        event = self.save()
        self.assertEqual([args[0] for args in self.commands], ["agentfs-checkpoint"])
        self.assertFalse(event["stats_available"])
        self.assertEqual(event["controller_wait_ns"], 0)
        self.assertEqual(event["policy_apply_ns"], 0)
        self.controller.checkpoint_reconcile.assert_not_called()
        self.controller.acknowledge.assert_not_called()

    def test_rejected_add_epoch_zero_can_save_but_required_pin_cannot(self):
        for operation in ("add", "pin"):
            with self.subTest(operation=operation):
                entries = self.delta(operation)
                self.outcomes = [self.outcome(entries, result=2, epoch=0)]
                self.commands.clear()
                if operation == "pin":
                    with self.assertRaisesRegex(RuntimeError, "PIN"):
                        self.save()
                    self.assertNotIn(
                        "agentfs-checkpoint", [c[0] for c in self.commands]
                    )
                else:
                    self.assertEqual(self.save()["policy_rejected"], 1)

    def test_incomplete_or_wrong_session_outcome_never_checkpoints(self):
        entries = self.delta()
        first = self.outcome(entries)["results"][0]
        for change in (
            {"results": []},
            {"session_id": 92},
            {"policy_epoch": -1},
            *({"migrated": value} for value in (-1, 2, None, True, "1")),
            {"rejected": 1},
            *(
                {"results": [first | wrong]}
                for wrong in (
                    {"path": "other"},
                    {"request_id": "0000000000000002"},
                    {"operation": "pin"},
                    {"result": 3},
                )
            ),
        ):
            self.outcomes = [self.outcome(entries) | change]
            with self.assertRaises((RuntimeError, ValueError)):
                self.save()
        self.assertNotIn("agentfs-checkpoint", [c[0] for c in self.commands])
        self.controller.acknowledge.assert_not_called()

    def test_checkpoint_busy_does_not_advance_pointer_or_ack(self):
        self.checkpoint_error = subprocess.CalledProcessError(
            1, "agentfs-checkpoint", stderr="Device or resource busy"
        )
        with self.assertRaises(subprocess.CalledProcessError):
            self.save()
        self.assertEqual(len(self.commands), 3)
        self.assertEqual(
            (self.base / ".agentfs-state").read_text(), str(self.base / "upper")
        )
        self.assertFalse((self.base / "u1").exists())
        self.controller.acknowledge.assert_not_called()

    def test_unknown_checkpoint_completion_preserves_destination_for_recovery(self):
        self.checkpoint_error = subprocess.TimeoutExpired("agentfs-checkpoint", 1)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.save()
        self.assertEqual(len(self.commands), 1)
        self.assertTrue((self.base / "u1").is_dir())
        self.controller.acknowledge.assert_not_called()

    def test_durable_outcome_failure_blocks_checkpoint(self):
        entries = self.delta()
        self.outcomes = [self.outcome(entries)]
        self.controller.record_policy_outcome.side_effect = OSError("fsync failed")
        with self.assertRaises(OSError):
            self.save()
        self.assertEqual([c[0] for c in self.commands], ["agentfs-policy"])

    def test_pointer_or_ack_failure_retains_committed_directories(self):
        with mock.patch.object(module, "atomic_json", side_effect=OSError("metrics")):
            with self.assertRaises(OSError):
                self.save()
        self.assertTrue((self.base / "u1").is_dir())
        self.assertEqual(
            (self.base / ".agentfs-state").read_text().strip(), str(self.base / "u1")
        )

    def test_pointer_publication_failure_keeps_new_upper_and_skips_ack(self):
        with mock.patch.object(
            module, "atomic_text", side_effect=OSError("pointer fsync")
        ):
            with self.assertRaises(OSError):
                self.save()
        self.assertTrue((self.base / "u1").is_dir())
        self.assertEqual(
            (self.base / ".agentfs-state").read_text(), str(self.base / "upper")
        )
        self.controller.acknowledge.assert_not_called()

    def test_transient_busy_retries_but_other_ioctl_errors_do_not(self):
        busy = subprocess.CalledProcessError(
            1, "agentfs-checkpoint", stderr="Device or resource busy"
        )
        self.run.side_effect = [busy, subprocess.CompletedProcess([], 0, "1", "")]
        self.assertEqual(self.save()["busy_retries"], 1)
        self.run.reset_mock()
        self.run.side_effect = subprocess.CalledProcessError(
            1, "agentfs-checkpoint", stderr="Input/output error"
        )
        with self.assertRaises(subprocess.CalledProcessError):
            self.save()
        self.assertEqual(self.run.call_count, 1)
        self.assertTrue((self.base / "u2").is_dir())

    def test_pending_scope_or_reconcile_failure_never_reaches_policy(self):
        self.controller.wait_for_idle.return_value = False
        with self.assertRaisesRegex(RuntimeError, "drained"):
            self.save()
        self.assertEqual(self.commands, [])
        self.controller.wait_for_idle.return_value = True
        self.controller.checkpoint_reconcile.side_effect = RuntimeError(
            "missing summary"
        )
        with self.assertRaisesRegex(RuntimeError, "missing summary"):
            self.save()
        self.controller._journal_pending_delta.assert_not_called()
        self.controller.acknowledge.assert_not_called()

    def test_ack_failure_does_not_report_success(self):
        self.controller.acknowledge.side_effect = OSError("manifest fsync")
        with self.assertRaises(OSError):
            self.save()
        self.assertTrue((self.base / "u1").is_dir())
        self.assertFalse((self.base / "metrics.json").exists())


def checkpoint_event(generation, **fields):
    return dict(dict(generation=generation, latency_ns=1000 + generation, layer_size_bytes=10 * generation,
                     controller_wait_ns=1, policy_apply_ns=2, checkpoint_switch_ns=3, policy_migrated=generation % 2,
                     policy_rejected=0, kernel_policy_stats={"rules": generation}, controller_telemetry={"g": generation},
                     hot_success=True, executor="resident", frozen_upper_path="/base/u%d" % generation,
                     size_stats_ns=0), **fields)


class MetricsJournalTests(unittest.TestCase):
    """: each save appends its metrics to metrics.jsonl (fdatasync)
    instead of rewriting and fsyncing the whole metrics.json; the owner's close
    writes metrics.json whole, byte for byte what the per-save rewrite left."""

    class Before:
        """ResidentCheckpoint._metrics until, verbatim: every save
        rewrote the whole document (atomic_json fsyncs file and directory)."""

        def __init__(self, metrics):
            self.metrics = Path(metrics)

        def _metrics(self, event):
            metrics = json.loads(self.metrics.read_text()) if self.metrics.exists() else {}
            events = metrics.setdefault("checkpoint_events", [])
            event["index"] = len(events) + 1
            events.append(event)
            for key, value in [
                ("checkpoint_latencies_ns", event["latency_ns"]),
                ("checkpoint_generations", event["generation"]),
                ("layer_sizes_bytes", event["layer_size_bytes"]),
                *[
                    (k, event[k])
                    for k in (
                        "controller_wait_ns",
                        "policy_apply_ns",
                        "checkpoint_switch_ns",
                    )
                ],
            ]:
                metrics.setdefault(key, []).append(value)
            for key in ("policy_migrated", "policy_rejected"):
                metrics[key] = metrics.get(key, 0) + event[key]
            metrics["latest_kernel_policy_stats"] = event["kernel_policy_stats"]
            metrics["latest_controller_telemetry"] = event["controller_telemetry"]
            module.atomic_json(self.metrics, metrics)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def saver(self, kind, metrics):
        if kind == "old":
            return self.Before(metrics)
        return module.ResidentCheckpoint(mock.Mock(), self.root, self.root / "mnt", metrics)

    def test_the_owners_close_writes_what_the_per_save_rewrite_left(self):
        old_path, new_path = self.root / "old/metrics.json", self.root / "new/metrics.json"
        for path in (old_path, new_path):
            path.parent.mkdir()
            path.write_text("{}\n")
        old, new = self.saver('old', old_path), self.saver('new', new_path)
        synced = []
        real = os.fdatasync
        for generation in (1, 2, 3):
            old._metrics(checkpoint_event(generation))
            with mock.patch.object(module.os, "fdatasync", side_effect=lambda fd: (synced.append(fd), real(fd))), \
                    mock.patch.object(module, "atomic_json", side_effect=AssertionError("rewrote metrics.json")):
                new._metrics(checkpoint_event(generation))
            # During the run metrics.json stays as it was; readers merge the journal.
            self.assertEqual(new_path.read_text(), "{}\n")
            self.assertEqual(module.read_metrics(new_path), json.loads(old_path.read_text()))
        self.assertEqual(len(synced), 3)
        self.assertEqual(len(module.metrics_journal(new_path).read_text().splitlines()), 3)
        new.close_metrics()
        self.assertEqual(new_path.read_bytes(), old_path.read_bytes())
        self.assertFalse(module.metrics_journal(new_path).exists())

    def test_a_restarted_owner_continues_the_document_and_a_crash_keeps_every_durable_event(self):
        old_path, new_path = self.root / "old.json", self.root / "new.json"
        old, new = self.saver('old', old_path), self.saver('new', new_path)
        for generation in (1, 2):
            old._metrics(checkpoint_event(generation)); new._metrics(checkpoint_event(generation))
        new.close_metrics()
        # The next owner, killed after two saves: no close, its journal remains.
        old, new = self.saver('old', old_path), self.saver('new', new_path)
        for generation in (3, 4):
            old._metrics(checkpoint_event(generation)); new._metrics(checkpoint_event(generation))
        expected = json.loads(old_path.read_text())
        self.assertEqual(module.read_metrics(new_path), expected)
        journal = module.metrics_journal(new_path)
        # A torn append (a crash inside the third save's write) was never durable.
        with journal.open("a") as stream:
            stream.write(json.dumps(checkpoint_event(5, index=5))[:40])
        self.assertEqual(module.read_metrics(new_path), expected)
        # A crash between the whole write and the journal's removal counts nothing twice.
        journal.write_text(journal.read_text()[:journal.read_text().rindex("\n") + 1])
        module.atomic_json(new_path, expected)
        self.assertEqual(module.read_metrics(new_path), expected)
        # The owner after the crash finishes the document from both.
        third = self.saver('new', new_path)
        old._metrics(checkpoint_event(5)); third._metrics(checkpoint_event(5)); third.close_metrics()
        self.assertEqual(new_path.read_bytes(), old_path.read_bytes())

    def test_owners_restarted_by_restores_share_one_journal_sealed_once_at_the_end(self):
        # f4: writing metrics.json whole at every owner stop put
        # 79-274 ms into an in-process restore on a slow disk. The journal now
        # spans the owners of a row; the row's end writes the whole file once.
        old_path, new_path = self.root / "old.json", self.root / "new.json"
        for path in (old_path, new_path):
            path.write_text("{}\n")
        old = self.saver("old", old_path)
        for owner, generations in enumerate(((1, 2), (3,), (4, 5))):
            new = self.saver("new", new_path)  # a restarted owner, no seal between
            for generation in generations:
                old._metrics(checkpoint_event(generation)); new._metrics(checkpoint_event(generation))
            self.assertEqual(new_path.read_text(), "{}\n")
            self.assertEqual(module.read_metrics(new_path), json.loads(old_path.read_text()))
        self.assertEqual([json.loads(line)["index"] for line in module.metrics_journal(new_path).read_text().splitlines()],
                         [1, 2, 3, 4, 5])
        self.assertTrue(module.seal_metrics(new_path))
        self.assertEqual(new_path.read_bytes(), old_path.read_bytes())
        self.assertFalse(module.metrics_journal(new_path).exists())
        self.assertFalse(module.seal_metrics(new_path))  # nothing left to seal
        self.assertEqual(new_path.read_bytes(), old_path.read_bytes())

    def test_a_journal_that_skips_a_checkpoint_is_refused(self):
        path = self.root / "metrics.json"
        path.write_text("{}\n")
        module.metrics_journal(path).write_text(json.dumps(checkpoint_event(2, index=2)) + "\n")
        with self.assertRaisesRegex(ValueError, "skips a checkpoint"):
            module.read_metrics(path)


if __name__ == "__main__":
    unittest.main()
