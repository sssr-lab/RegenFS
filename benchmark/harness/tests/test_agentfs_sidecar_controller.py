from __future__ import annotations

import importlib.util
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "vm-scripts" / "agentfs-sidecar-controller.py"
SPEC = importlib.util.spec_from_file_location("agentfs_sidecar_controller", SCRIPT)
controller_mod = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = controller_mod
SPEC.loader.exec_module(controller_mod)
from test_agentfs_evidence_controller import EvidenceKernel, docker_cli_inspect

controller_mod._docker_get = docker_cli_inspect(controller_mod)


class AgentFSSidecarControllerTests(unittest.TestCase):
    def pending_attach_fixture(self, root, *, resident):
        parent = root / "cgroup/docker/test"
        child = parent / "pending"
        child.mkdir(parents=True)
        (child / "cgroup.procs").write_text("")
        controls = root / "control"
        control = controls / "pending"
        control.mkdir(parents=True)
        c = controller_mod.Controller(root / "state", resident=resident,
            cgroup_root=root / "cgroup", scope_control_root=controls)
        self.begin_evidence(c, "preflight")
        observation = json.loads(c._scope_path("preflight").read_text())
        observation.update(scope_external=False, scope_attached=False,
            scope_control_key="pending", scope_control_token="test-control-token",
            scope_cgroup_relative="docker/test/pending", sandbox_cgroup_relative="docker/test")
        c._write_observation("preflight", observation)
        return c, control, child

    def test_resident_preflight_joins_real_attach_thread_before_final_scope_cleanup(self):
        with tempfile.TemporaryDirectory() as td:
            c, control, _child = self.pending_attach_fixture(Path(td), resident=True)
            entered = threading.Event()
            original = c._attach_observation_current
            def observed(*args):
                entered.set()
                return original(*args)
            c._attach_observation_current = observed
            failures, returns = [], []
            attach = c.attach_tool_scope
            def captured(*args, **kwargs):
                try:
                    result = attach(*args, **kwargs)
                    returns.append(result)
                    return result
                except BaseException as error:
                    failures.append(error)
                    return False
            c.attach_tool_scope = captured
            c._start_attach_worker("preflight")
            worker, cancel = c._attach_workers["preflight"]
            self.assertTrue(entered.wait(1))
            started = time.monotonic()
            result = c.observe_tool_end("preflight", False)
            self.assertLess(time.monotonic() - started, 1.0)
            self.assertEqual(result["candidates"], [])
            self.assertTrue(cancel.is_set())
            self.assertFalse(worker.is_alive())
            self.assertEqual(failures, [])
            self.assertEqual(returns, [False])
            self.assertFalse(c._attach_workers)
            self.assertFalse(c._scope_path("preflight").exists())
            self.assertFalse(control.exists())
            self.assertTrue(c.wait_for_idle(0))
            # The production handshake timeout is 4000 ms. After that original
            # deadline, no delayed publisher may resurrect the completed scope.
            time.sleep(4.05)
            self.assertFalse(c._scope_path("preflight").exists())
            self.assertTrue(c.wait_for_idle(0))

    def test_standalone_timeout_publication_cannot_resurrect_closed_scope(self):
        with tempfile.TemporaryDirectory() as td:
            c, _control, _child = self.pending_attach_fixture(Path(td), resident=False)
            peer = controller_mod.Controller(c.state_dir, cgroup_root=c.cgroup_root,
                scope_control_root=c.scope_control_root)
            timed_out, publish = threading.Event(), threading.Event()
            original = peer._attach_publication_lock
            from contextlib import contextmanager
            @contextmanager
            def delayed(call_id):
                # Hold the old timeout path immediately before publication,
                # without holding its flock. This reproduces the late writer.
                timed_out.set()
                self.assertTrue(publish.wait(2))
                with original(call_id):
                    yield
            peer._attach_publication_lock = delayed
            failures, returns = [], []
            def captured():
                try:
                    returns.append(peer.attach_tool_scope("preflight", 0))
                except BaseException as error:
                    failures.append(error)
            worker = threading.Thread(target=captured)
            worker.start()
            try:
                self.assertTrue(timed_out.wait(1))
                c.observe_tool_end("preflight", False)
                self.assertFalse(c._scope_path("preflight").exists())
                publish.set()
                worker.join(timeout=2)
                self.assertFalse(worker.is_alive())
                self.assertEqual(failures, [])
                self.assertEqual(returns, [False])
                self.assertFalse(c._scope_path("preflight").exists())
                self.assertTrue(c.wait_for_idle(0))
            finally:
                publish.set()
                worker.join(timeout=2)

    def test_resident_real_attach_ready_is_preserved_when_worker_closes(self):
        with tempfile.TemporaryDirectory() as td:
            c, control, child = self.pending_attach_fixture(Path(td), resident=True)
            c._namespace_pid_candidates = lambda *_args: [456]
            (control / "pid").write_text("17 test-control-token")
            c._start_attach_worker("preflight")
            worker, _cancel = c._attach_workers["preflight"]
            worker.join(timeout=1)
            self.assertFalse(worker.is_alive())
            self.assertEqual((control / "ready").read_text().strip(), "test-control-token")
            self.assertEqual((child / "cgroup.procs").read_text(), "456\n")
            (child / "cgroup.procs").write_text("")
            c.observe_tool_end("preflight", True)
            self.assertFalse(c._scope_path("preflight").exists())
            self.assertTrue(c.wait_for_idle(0))

    def test_a_drained_kill_records_the_killed_writers_without_a_violation(self):
        # Plan D42: a scope drained before it is sealed keeps what its killed
        # background writers wrote; only a scope that cannot drain fails closed.
        with tempfile.TemporaryDirectory() as td:
            c, _control, child = self.pending_attach_fixture(Path(td), resident=True)
            procs, kill_file = child / "cgroup.procs", child / "cgroup.kill"
            procs.write_text("456\n")
            kill_file.write_text("")
            original = Path.write_text
            def kill_and_drain(path, text, **kwargs):
                if path == kill_file:
                    original(procs, "")
                return original(path, text, **kwargs)
            observation = {"scope_attached": True, "scope_cgroup_relative": "docker/test/pending"}
            with mock.patch.object(Path, "write_text", kill_and_drain):
                self.assertTrue(c.drain_tool_scope(observation))
            self.assertNotIn("scope_background_violation", observation)
            self.assertNotIn("scope_drain_blocked", observation)
            self.assertEqual(observation["scope_background_killed"], 1)

    def test_a_kill_that_does_not_drain_stays_a_violation(self):
        with tempfile.TemporaryDirectory() as td:
            c, _control, child = self.pending_attach_fixture(Path(td), resident=True)
            (child / "cgroup.procs").write_text("456\n")
            (child / "cgroup.kill").write_text("")
            observation = {"scope_attached": True, "scope_cgroup_relative": "docker/test/pending"}
            with mock.patch.object(controller_mod.time, "monotonic", side_effect=[0.0, 0.0, 3.0]):
                self.assertFalse(c.drain_tool_scope(observation))
            self.assertTrue(observation["scope_background_violation"])
            self.assertTrue(observation["scope_drain_blocked"])
            self.assertNotIn("scope_background_killed", observation)

    def test_cancelled_tool_is_drained_in_its_scope_and_its_killed_writer_is_recorded(self):
        # A tool Pi aborted is drained through its own cgroup scope before its
        # end is observed. Plan D42: a residual writer killed
        # and drained then leaves the tool end complete.
        with tempfile.TemporaryDirectory() as td:
            c, _control, child = self.pending_attach_fixture(Path(td), resident=True)
            observation = json.loads(c._scope_path("preflight").read_text())
            observation["scope_attached"] = True
            c._write_observation("preflight", observation)
            procs, kill_file = child / "cgroup.procs", child / "cgroup.kill"
            procs.write_text("456\n")
            kill_file.write_text("")
            original = Path.write_text
            def kill_and_drain(path, text, **kwargs):
                if path == kill_file:
                    original(procs, "")
                return original(path, text, **kwargs)
            with mock.patch.object(Path, "write_text", kill_and_drain):
                self.assertTrue(c.drain_cancelled_tool("preflight"))
            self.assertEqual(procs.read_text(), "")
            saved = json.loads(c._scope_path("preflight").read_text())
            self.assertNotIn("scope_background_violation", saved)
            self.assertEqual(saved["scope_background_killed"], 1)
            completeness = []
            observe_end = c.observe_end
            def recorded(*args, **kwargs):
                completeness.append(kwargs.get("summary_complete"))
                return observe_end(*args, **kwargs)
            c.observe_end = recorded
            c.observe_tool_end("preflight", False)
            self.assertEqual(completeness, [True])

    def evidence(self, values):
        """Complete evidence record fixtures; transaction summary_seq remains separate."""
        values = dict(values)
        seq = values.pop("summary_seq", values.pop("last_mutation_seq", 0))
        return dict({"root_id": 1, "incarnation": 1, "birth_scope": 1,
                     "writer_policy_version": 1, "last_mutation_seq": seq,
                     "last_producer_seq": seq, "last_producer_scope": 1,
                     "health_seq": 1, "presence": 1, "type": 2,
                     "routing_state": 0, "physical_owner": 0,
                     "first_foreign_seq": 0, "first_foreign_reason": 0,
                     "first_foreign_writer": {}}, **values)

    def bind_evidence(self, c):
        k = EvidenceKernel()
        c.session_id = 91
        c.observation_epoch = 1
        c._evidence_call = k.call
        return k

    def begin_evidence(self, c, call_id, scope=1):
        """Establish an ABI scope; command diagnostics supply no inputs."""
        k = self.bind_evidence(c)
        k.version = 1
        c.writer_policy_version = 1
        response = k.call(["writer-scope-begin", str(scope), "1"])
        c._write_observation(call_id, dict(
            call_id=call_id, scope_id=scope, writer_policy_version=1,
            baseline=response["baseline"], health_seq=k.health,
            session_id=91, observation_epoch=1, kernel_scope_started=True,
            scope_external=True))
        return k

    def test_missing_writer_families_keep_execution_scope_and_foreign_accounting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            parent = root / "cgroup/docker/test"
            parent.mkdir(parents=True)
            control = root / "control"
            control.mkdir()
            c = controller_mod.Controller(root / "state", cgroup_root=root / "cgroup",
                                           scope_control_root=control)
            k = self.bind_evidence(c)
            c.ensure_mount_session = lambda _mount, **_kwargs: True
            c._container_incarnation = lambda *_args, **_kwargs: "container-incarnation"
            c._inspect_container = lambda _name: {"Id": "sandbox-id", "State": {"Pid": 123}}
            c.resolve_container_cgroup_relative = lambda *_args, **_kwargs: "docker/test"
            c.resolve_writer_identities = lambda *_args, **_kwargs: None
            c._start_attach_worker = lambda _call: None
            start = c.observe_tool_start("degraded", "exec", {"command": "make -C build"},
                                         "/mnt/overlay", "/app", "sandbox")
            self.assertTrue(start["ok"])
            observation = json.loads(c._scope_path("degraded").read_text())
            self.assertTrue(observation["kernel_scope_started"])
            self.assertEqual(c._manifest_cache["writers"], [])
            self.assertEqual([a for a in k.calls if a[0] == "manifest"], [["manifest", "1"]])
            child = parent / start["scope_control_key"]
            (control / start["scope_control_key"] / "pid").write_text(
                "17 " + start["scope_control_token"])
            c._namespace_pid_candidates = lambda *_args: [456]
            self.assertTrue(c.attach_tool_scope("degraded", timeout_ms=20))
            self.assertEqual((child / "cgroup.procs").read_text(), "456\n")
            (child / "cgroup.procs").write_text("")
            k.mutate("build", producer=False, directory=True)
            end = c.observe_tool_end("degraded", True)
            self.assertEqual(end["candidates"], [])
            self.assertTrue(c.roots["build"].tainted)
            self.assertEqual(c.cursor, 1)
            self.assertFalse(c._scope_path("degraded").exists())
            self.assertTrue(c.wait_for_idle(0))

    def test_scope_setup_failure_explicitly_blocks_execution(self):
        for failure in ("kernel", "cgroup", "mount", "control"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                parent = root / "cgroup/docker/test"
                parent.mkdir(parents=True)
                control = root / "control"
                control.mkdir()
                c = controller_mod.Controller(root / "state", cgroup_root=root / "cgroup",
                                               scope_control_root=control)
                k = self.bind_evidence(c)
                c.ensure_mount_session = lambda _mount, **_kwargs: failure != "mount"
                c._container_incarnation = lambda *_args, **_kwargs: "container"
                c._inspect_container = lambda _name: {"Id": "sandbox-id", "State": {"Pid": 123}}
                c.resolve_container_cgroup_relative = lambda *_args, **_kwargs: (
                    None if failure == "cgroup" else "docker/test")
                c.resolve_writer_identities = lambda *_args, **_kwargs: [(8, 1, 123)]
                def call(args, mount=None):
                    if failure == "kernel" and args[0] == "writer-scope-begin":
                        raise RuntimeError("scope setup failed")
                    return k.call(args, mount)
                c._evidence_call = call
                with mock.patch.object(c, "_start_attach_worker") as worker:
                    result = c.observe_tool_start("blocked", "exec", {"command": "gcc -o out.o -c a.c"},
                        "/mnt/overlay", "/app", "sandbox", scope_control_enabled=failure != "control")
                self.assertFalse(result["ok"])
                self.assertNotIn("scope_control_key", result)
                worker.assert_not_called()
                self.assertEqual(list(parent.iterdir()), [])

    def test_provenance_admits_files_and_subtrees_without_output_contracts(self):
        for directory, path in ((False, "build/a.o"), (True, "build")):
            with self.subTest(directory=directory), tempfile.TemporaryDirectory() as td:
                c = controller_mod.Controller(td)
                k = self.begin_evidence(c, "producer")
                k.mutate(path, directory=directory)
                result = c.observe_tool_end("producer", True)
                self.assertEqual([r["path"] for r in result["candidates"]], [path])
                self.assertEqual(c.pending_delta()[0]["scope"], "subtree" if directory else "file")
                state = json.loads(c.state_file.read_text())
                self.assertNotIn("contract", state["roots"][path])

    def test_cli_diagnostic_observation_cannot_authorize_add(self):
        with tempfile.TemporaryDirectory() as td:
            common = ["--state-dir", td, "--mode", "dynamic"]
            with mock.patch("sys.stdout", new_callable=io.StringIO):
                controller_mod.main(common + [
                    "observe-start", "--call-id", "cli", "--cwd", "/app",
                    "--argv-json", '["gcc", "-o", "build/a.o"]',
                    "--root", "build",
                ])
            with mock.patch("sys.stdout", new_callable=io.StringIO) as output:
                controller_mod.main(common + [
                    "observe-end", "--call-id", "cli", "--exit-code", "0",
                    "--summaries-json", json.dumps([self.evidence({
                        "path": "build", "root_id": 7, "summary_seq": 1,
                        "flags": (controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_COMPLETE),
                    })]),
                ])
            self.assertEqual(json.loads(output.getvalue())["candidates"], [])
            self.assertEqual(controller_mod.Controller(td).pending_delta(), [])

    def test_state_directory_fsync_failure_keeps_scope_marker(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.observe_start("durability", "/app", ["gcc"], [])
            marker = Path(td) / "scope-durability.json"
            real_fsync = os.fsync
            failed_fds = []

            def fsync(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    failed_fds.append(fd)
                    raise OSError("directory fsync failed")
                real_fsync(fd)

            with mock.patch.object(controller_mod.os, "fsync", side_effect=fsync):
                with self.assertRaisesRegex(OSError, "directory fsync failed"):
                    c.observe_end("durability", 0, [])
            self.assertTrue(marker.exists())
            self.assertEqual(len(failed_fds), 1)
            with self.assertRaises(OSError):
                os.fstat(failed_fds[0])

    def test_readonly_scope_does_not_pin_existing_sidecar(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build", physical_owner="sidecar", desired_owner="sidecar")
            self.begin_evidence(c, "inspect")
            c.observe_tool_end("inspect", True)
            self.assertFalse(c.roots["build"].tainted)
            self.assertEqual(c.pending_delta(), [])

    def test_prefetch_keeps_tentative_cursor_and_merges_late_foreign_write(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td, mode="dynamic")
            c.session_id = 91
            self.begin_evidence(c, "long")
            c._save()
            before = c.state_file.read_bytes()
            early = self.evidence({"path": "build", "root_id": 1, "summary_seq": 3,
                     "flags": (controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_COMPLETE),
                     "physical_owner": "upper"})
            late = self.evidence({**early, "summary_seq": 5,
                    "flags": controller_mod.SUMMARY_FOREIGN | controller_mod.SUMMARY_TAINTED})
            with mock.patch.object(c, "read_summary_pages", side_effect=[[early], [late]]), \
                    mock.patch.object(c, "drain_tool_scope", return_value=True):
                progress = c.prefetch_active_tool("long")
                self.assertEqual(progress["read_cursor"], 3)
                self.assertEqual(c.cursor, 0)
                self.assertEqual(c.confirmed_cursor, 0)
                self.assertEqual(c.pending_delta(), [])
                self.assertEqual(c.state_file.read_bytes(), before)
                c.observe_tool_end("long", True)
            self.assertEqual(c.cursor, 5)
            self.assertTrue(c.roots["build"].tainted)
            self.assertEqual(c.pending_delta(), [])

    def test_prefetched_candidate_is_not_admitted_after_failed_or_lost_observation(self):
        for failure in ("tool-failed", "summary-failed", "new-session"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as td:
                c = controller_mod.Controller(td, mode="dynamic")
                c.session_id = 91
                self.begin_evidence(c, "long")
                early = self.evidence({"path": "build", "root_id": 1, "summary_seq": 3,
                         "flags": (controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_COMPLETE),
                         "physical_owner": "upper"})

                def pages(*args, **kwargs):
                    if failure == "summary-failed":
                        c._summary_complete = False
                    return [early]

                with mock.patch.object(c, "read_summary_pages", side_effect=pages), \
                        mock.patch.object(c, "drain_tool_scope", return_value=True):
                    c.prefetch_active_tool("long")
                    if failure == "new-session":
                        c.session_id = 92
                    c.observe_tool_end("long", failure != "tool-failed")
                self.assertEqual(c.pending_delta(), [])
                self.assertEqual(c.roots["build"].physical_owner, "upper")
                self.assertEqual(c.confirmed_cursor, 0)

    def test_policy_mode_accepts_exact_names_and_rejects_unknown_values(self):
        for mode in ("persistent", "observe", "dynamic"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as td:
                self.assertEqual(
                    controller_mod.Controller(td, mode=mode).mode, mode
                )
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError, "policy mode"):
                controller_mod.Controller(td, mode="enabled")

    def test_observe_mode_consumes_producer_summary_without_authorizing_policy(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td, mode="observe")
            self.begin_evidence(c, "observe")
            result = c.observe_end("observe", 0, [self.evidence({
                "path": "build",
                "root_id": 7,
                "summary_seq": 1,
                "flags": (controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_COMPLETE),
                "physical_owner": "upper",
            })])

            self.assertEqual(result["candidates"], [])
            self.assertEqual(c.cursor, 1)
            self.assertEqual(c.telemetry["summary_entries_consumed"], 1)
            self.assertEqual(c.telemetry["policy_delta_entries"], 0)
            self.assertEqual(c.roots["build"].physical_owner, "upper")
            self.assertEqual(c.roots["build"].desired_owner, "upper")
            self.assertFalse(c.roots["build"].policy_dirty)
            self.assertEqual(c.pending_delta(), [])

            saved = json.loads(
                (Path(td) / "controller.json").read_text(encoding="utf-8")
            )
            self.assertEqual(saved["mode"], "observe")
            self.assertEqual(controller_mod.Controller(td, mode="observe").cursor, 1)

    def test_controller_rejects_clean_state_mode_change_without_rewriting_state(self):
        with tempfile.TemporaryDirectory() as td:
            controller_mod.Controller(td, mode="dynamic")._save()
            state_path = Path(td) / "controller.json"
            before = state_path.read_bytes()

            with self.assertRaisesRegex(ValueError, "mode"):
                controller_mod.Controller(td, mode="observe")

            self.assertEqual(state_path.read_bytes(), before)

    def test_observe_mode_rejects_impossible_sidecar_owned_state(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td, mode="observe")
            c.roots["build"] = controller_mod.RootState(
                path="build",
                physical_owner="sidecar",
                desired_owner="sidecar",
            )
            c._save()

            with self.assertRaisesRegex(ValueError, "sidecar authority"):
                controller_mod.Controller(td, mode="observe")

    def admit_with_free_slots(self, td, mount, free, records):
        c = controller_mod.Controller(td)
        c._mount = str(mount)
        for index in range(controller_mod.MAX_ROUTES - free):
            c._committed_routes[f"held/{index}"] = {
                "operation": "add", "owner": "sidecar", "path": f"held/{index}",
                "request_id": f"held-{index}", "scope": "file"}
        self.begin_evidence(c, "build")
        born = controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_COMPLETE
        result = c.observe_end("build", 0, [self.evidence(dict(
            {"path": path, "root_id": index, "summary_seq": index, "flags": born},
            type=kind)) for index, (path, kind) in enumerate(records, 1)])
        return [(item["path"], item["scope"]) for item in result["candidates"]]

    def test_bounded_route_slots_go_to_the_largest_outputs(self):
        # A relink rewrites a few large executables beside many small objects;
        # the bounded route table keeps the largest out of the checkpoint.
        with tempfile.TemporaryDirectory() as td:
            mount = Path(td) / "mnt"
            mount.mkdir()
            (mount / "a.o").write_bytes(b"o" * 4096)
            (mount / "git").write_bytes(b"x" * (1 << 20))
            (mount / "libgit.a").write_bytes(b"a" * (256 << 10))
            records = [("a.o", 1), ("git", 1), ("libgit.a", 1), ("missing", 1)]
            self.assertEqual(self.admit_with_free_slots(td + "/state", mount, 2, records),
                             [("git", "file"), ("libgit.a", "file")])

    def test_size_order_keeps_a_subtree_ahead_of_its_descendants(self):
        # A subtree counts all it holds, so a large child never takes a slot
        # before its born parent; with plenty of free slots a small file follows,
        # and a file whose size cannot be read orders last.
        with tempfile.TemporaryDirectory() as td:
            mount = Path(td) / "mnt"
            (mount / "out").mkdir(parents=True)
            (mount / "out/a").write_bytes(b"x" * (1 << 20))
            (mount / "z").write_bytes(b"z" * 8192)
            records = [("z", 1), ("out/a", 1), ("out", 2), ("gone", 1)]
            self.assertEqual(self.admit_with_free_slots(td + "/state", mount, 70, records),
                             [("out", "subtree"), ("z", "file"), ("gone", "file")])
            # With 3 free slots the 8 KiB file waits for room; the unreadable size is no evidence of a small one.
            self.assertEqual(self.admit_with_free_slots(td + "/state-3", mount, 3, records),
                             [("out", "subtree"), ("gone", "file")])

    def test_an_empty_file_never_gets_a_route(self):
        # An empty output (a lock file, a stamp) saves no bytes. Without this
        # rule every eligible empty file took one of the 128 routes, and
        # rustc's empty session locks filled the table ahead of the binaries.
        with tempfile.TemporaryDirectory() as td:
            mount = Path(td) / "mnt"
            mount.mkdir()
            (mount / "s-1.lock").write_bytes(b"")
            (mount / "a.o").write_bytes(b"o" * 4096)
            records = [("s-1.lock", 1), ("a.o", 1)]
            self.assertEqual(self.admit_with_free_slots(td + "/state", mount, controller_mod.MAX_ROUTES, records),
                             [("a.o", "file")])

    def test_a_small_file_gets_a_route_only_while_more_than_64_are_free(self):
        with tempfile.TemporaryDirectory() as td:
            mount = Path(td) / "mnt"
            mount.mkdir()
            (mount / "a.o").write_bytes(b"o" * 8192)
            (mount / "b.o").write_bytes(b"o" * 8193)
            records = [("a.o", 1), ("b.o", 1)]
            # 64 free: only the file above 8 KiB is routed; 66 free: both.
            self.assertEqual(self.admit_with_free_slots(td + "/state-64", mount, 64, records),
                             [("b.o", "file")])
            self.assertEqual(self.admit_with_free_slots(td + "/state-66", mount, 66, records),
                             [("b.o", "file"), ("a.o", "file")])
            # The slot b.o takes counts: with 65 free, a.o finds only 64 left.
            self.assertEqual(self.admit_with_free_slots(td + "/state-65", mount, 65, records),
                             [("b.o", "file")])

    def published_rename(self, td, records, routes=()):
        """observe_end over the records the kernel exports after a build whose
        producer renamed its own temporary file (kernel patch 0007)."""
        c = controller_mod.Controller(td)
        for path in routes:
            c._committed_routes[path] = {"operation": "add", "owner": "sidecar", "path": path,
                                         "request_id": "route-" + path, "scope": "file"}
            c.roots[path] = controller_mod.RootState(path=path, scope="file", root_id=50,
                                                     summary_seq=1, physical_owner="sidecar",
                                                     desired_owner="sidecar")
        self.begin_evidence(c, "build")
        result = c.observe_end("build", 0, [self.evidence(dict(value, type=1)) for value in records])
        return c, [item["path"] for item in result["candidates"]]

    def test_published_rename_admits_the_new_name_and_never_its_temporary_file(self):
        # clang: x-1a2b3c4d.o.tmp is born, written and renamed to x.o by one
        # process. The new name is a clean producer birth; the temporary name
        # is a clean deletion, neither a candidate nor a PIN.
        born = controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_COMPLETE
        with tempfile.TemporaryDirectory() as td:
            c, candidates = self.published_rename(td, [
                {"path": "build/x-1a2b3c4d.o.tmp", "root_id": 1, "summary_seq": 2, "flags": born,
                 "presence": 2, "physical_owner": 1},
                {"path": "build/x.o", "root_id": 2, "summary_seq": 4, "flags": born,
                 "physical_owner": 1}])
            self.assertEqual(candidates, ["build/x.o"])
            self.assertEqual([(item["operation"], item["path"]) for item in c.pending_delta()],
                             [("add", "build/x.o")])

    def test_rejected_renames_are_never_admitted(self):
        # Two processes, a foreign renamer, a write before or after the rename,
        # another scope or interval: the kernel leaves the new name ambiguous,
        # tainted or not complete, and the controller admits nothing.
        born = controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_COMPLETE
        shapes = {
            "ambiguous": {"flags": controller_mod.SUMMARY_AMBIGUOUS | controller_mod.SUMMARY_TAINTED},
            "foreign": {"flags": controller_mod.SUMMARY_AMBIGUOUS | controller_mod.SUMMARY_TAINTED |
                        controller_mod.SUMMARY_FOREIGN, "first_foreign_seq": 3},
            "foreign-after": {"flags": born | controller_mod.SUMMARY_FOREIGN | controller_mod.SUMMARY_TAINTED},
            "linked": {"flags": born | controller_mod.SUMMARY_UNSUPPORTED | controller_mod.SUMMARY_TAINTED},
            "other-scope": {"flags": born, "birth_scope": 7},
            "unknown": {"flags": controller_mod.EVIDENCE_UNKNOWN},
        }
        for name, shape in shapes.items():
            with self.subTest(shape=name), tempfile.TemporaryDirectory() as td:
                c, candidates = self.published_rename(td, [dict(
                    {"path": "build/x.o", "root_id": 2, "summary_seq": 4, "physical_owner": 1}, **shape)])
                self.assertEqual(candidates, [])
                self.assertEqual(c.pending_delta(), [])

    def test_publish_onto_an_admitted_name_keeps_its_route(self):
        # The next build renames a new object onto the sidecar-owned name: the
        # kernel moves it into the sidecar and the route stays as it is.
        born = controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_COMPLETE
        with tempfile.TemporaryDirectory() as td:
            c, candidates = self.published_rename(td, [
                {"path": "build/x-5e6f7a8b.o.tmp", "root_id": 3, "summary_seq": 2, "flags": born,
                 "presence": 2, "physical_owner": 1},
                {"path": "build/x.o", "root_id": 50, "summary_seq": 5, "physical_owner": 2,
                 "flags": born | 1 << 8}], routes=["build/x.o"])  # OVL_AGENTFS_PROTECTED
            self.assertEqual(candidates, [])
            self.assertEqual(c.pending_delta(), [])
            self.assertFalse(c.roots["build/x.o"].tainted)

    def test_a_rename_onto_an_admitted_name_that_does_not_publish_pins_it(self):
        # If the exclusive check after a move into the sidecar fails, the name
        # is ambiguous: a PIN moves the object back before the next checkpoint.
        with tempfile.TemporaryDirectory() as td:
            c, candidates = self.published_rename(td, [
                {"path": "build/x.o", "root_id": 50, "summary_seq": 5, "physical_owner": 2,
                 "flags": controller_mod.SUMMARY_AMBIGUOUS | controller_mod.SUMMARY_TAINTED}],
                routes=["build/x.o"])
            self.assertEqual(candidates, [])
            self.assertEqual([(item["operation"], item["path"]) for item in c.pending_delta()],
                             [("pin", "build/x.o")])

    def test_tool_end_telemetry_counts_only_new_summaries_and_survives_reload(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            self.begin_evidence(c, "first")
            with mock.patch.object(
                controller_mod.time, "monotonic_ns", side_effect=[100, 160]
            ):
                c.observe_end("first", 0, [self.evidence({
                    "path": "build",
                    "root_id": 7,
                    "summary_seq": 1,
                    "flags": (controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_COMPLETE),
                })])

            c.observe_start(
                "repeat", "/repo", ["gcc", "-o", "build/a.o"], ["build"]
            )
            with mock.patch.object(
                controller_mod.time, "monotonic_ns", side_effect=[200, 260]
            ):
                c.observe_end("repeat", 0, [self.evidence({
                    "path": "build",
                    "root_id": 7,
                    "summary_seq": 1,
                    "flags": (controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_COMPLETE),
                })])

            self.assertEqual(c.telemetry, {
                "tool_end_count": 2,
                "summary_entries_consumed": 1,
                "changed_root_events": 1,
                "controller_analysis_ns_total": 120,
                "controller_analysis_ns_max": 60,
                "policy_delta_entries": 1,
            })
            self.assertEqual(controller_mod.Controller(td).telemetry, c.telemetry)

    def test_tool_end_telemetry_records_empty_observation_and_reset_clears_it(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.observe_start("empty", "/repo", ["true"], [])
            with mock.patch.object(
                controller_mod.time, "monotonic_ns", side_effect=[10, 15]
            ):
                c.observe_end("empty", 0, [])

            self.assertEqual(c.telemetry["tool_end_count"], 1)
            self.assertEqual(c.telemetry["summary_entries_consumed"], 0)
            self.assertEqual(c.telemetry["changed_root_events"], 0)
            self.assertEqual(c.telemetry["controller_analysis_ns_total"], 5)
            self.assertEqual(c.telemetry["controller_analysis_ns_max"], 5)
            self.assertEqual(c.telemetry["policy_delta_entries"], 0)

            c.reset_session()
            self.assertEqual(
                c.telemetry,
                {field: 0 for field in controller_mod.TELEMETRY_FIELDS},
            )
            self.assertEqual(controller_mod.Controller(td).telemetry, c.telemetry)

    def test_tool_end_telemetry_saturates_at_unsigned_64_bit_maximum(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.telemetry = {
                field: controller_mod.U64_MAX
                for field in controller_mod.TELEMETRY_FIELDS
            }
            c.observe_start("saturated", "/repo", ["true"], [])
            with mock.patch.object(
                controller_mod.time, "monotonic_ns", side_effect=[10, 20]
            ):
                c.observe_end("saturated", 0, [])

            self.assertEqual(
                c.telemetry,
                {
                    field: controller_mod.U64_MAX
                    for field in controller_mod.TELEMETRY_FIELDS
                },
            )

    def test_corrupt_telemetry_fails_closed_without_rewriting_root_authority(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build",
                physical_owner="sidecar",
                desired_owner="sidecar",
            )
            c._save()
            state_path = Path(td) / "controller.json"
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            saved["telemetry"]["tool_end_count"] = -1
            state_path.write_text(json.dumps(saved), encoding="utf-8")
            before = state_path.read_bytes()

            with self.assertRaisesRegex(ValueError, "telemetry"):
                controller_mod.Controller(td)

            self.assertEqual(state_path.read_bytes(), before)
            self.assertEqual(saved["roots"]["build"]["desired_owner"], "sidecar")

    def test_delta_output_contains_an_informational_telemetry_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c._save()
            output = io.StringIO()
            with mock.patch.object(
                controller_mod.Controller,
                "ensure_mount_session",
                return_value=True,
            ), mock.patch("sys.stdout", output):
                self.assertEqual(
                    controller_mod.main(["--state-dir", td, "delta"]), 0
                )

            payload = json.loads(output.getvalue())
            self.assertEqual(payload["telemetry"], c.telemetry)
            self.assertEqual(payload["delta"], [])

    def test_controller_state_requires_current_protocol_version(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c._save()
            saved = json.loads(
                (Path(td) / "controller.json").read_text(encoding="utf-8")
            )
            self.assertEqual(saved["v"], controller_mod.CONTROLLER_STATE_VERSION)

            c._journal("policy-commit", epoch=1)
            record = json.loads(
                (Path(td) / "controller.journal").read_text(
                    encoding="utf-8"
                ).splitlines()[-1]
            )
            self.assertEqual(
                record["v"], controller_mod.CONTROLLER_JOURNAL_VERSION
            )

        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "controller.json").write_text(
                json.dumps({"cursor": 7, "roots": {}}), encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "state version"):
                controller_mod.Controller(td)

    def test_controller_journal_requires_current_protocol_version(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c._save()
            (Path(td) / "controller.journal").write_text(
                json.dumps({"event": "policy-commit", "seq": 1, "epoch": 9})
                + "\n",
                encoding="utf-8",
            )

            recovered = controller_mod.Controller(td)

            self.assertFalse(recovered.recovery_manifest()["complete"])
            with mock.patch.object(controller_mod.subprocess, "run") as run:
                self.assertFalse(recovered.ensure_mount_session("/mnt/overlay"))
            run.assert_not_called()

    def test_fresh_controller_adopts_and_persists_live_mount_session(self):
        with tempfile.TemporaryDirectory() as td:
            class Result:
                returncode = 0
                stdout = json.dumps({
                    "session_id": 91,
                    "policy_epoch": 0,
                    "nr_rules": 0,
                    "recovery_required": 0,
                })

            c = controller_mod.Controller(td)
            with mock.patch.object(
                controller_mod.subprocess, "run", return_value=Result()
            ) as run:
                self.assertTrue(c.ensure_mount_session("/mnt/overlay"))

            self.assertEqual(c.session_id, 91)
            self.assertFalse(c.recovery_required)
            self.assertEqual(
                run.call_args.args[0],
                ["agentfs-policy", "status", "/mnt/overlay"],
            )
            recovered = controller_mod.Controller(td)
            self.assertEqual(recovered.session_id, 91)
            self.assertFalse(recovered.recovery_required)

    def test_mount_session_change_fails_closed_without_resetting_epoch(self):
        with tempfile.TemporaryDirectory() as td:
            class Result:
                returncode = 0
                stdout = json.dumps({
                    "session_id": 92,
                    "policy_epoch": 0,
                    "nr_rules": 0,
                    "recovery_required": 0,
                })

            c = controller_mod.Controller(td)
            c.session_id = 91
            c.epoch = 7
            c._save()
            with mock.patch.object(
                controller_mod.subprocess, "run", return_value=Result()
            ):
                self.assertFalse(c.ensure_mount_session("/mnt/overlay"))

            self.assertEqual(c.session_id, 91)
            self.assertEqual(c.epoch, 7)
            self.assertTrue(c.recovery_required)
            recovered = controller_mod.Controller(td)
            self.assertEqual(recovered.session_id, 91)
            self.assertEqual(recovered.epoch, 7)
            self.assertTrue(recovered.recovery_required)

    def test_mount_rule_count_mismatch_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c.epoch = 7
            c._committed_routes["build"] = {
                "operation": "add",
                "owner": "sidecar",
                "path": "build",
                "request_id": "req-build",
                "scope": "subtree",
            }
            c._save()
            result = mock.Mock(
                returncode=0,
                stdout=json.dumps({
                    "session_id": 91,
                    "policy_epoch": 7,
                    "nr_rules": 0,
                    "recovery_required": 0,
                }),
            )

            with mock.patch.object(
                controller_mod.subprocess, "run", return_value=result
            ):
                self.assertFalse(c.ensure_mount_session("/mnt/overlay"))

            self.assertEqual(c.session_id, 91)
            self.assertEqual(c.epoch, 7)
            self.assertTrue(c.recovery_required)
            self.assertTrue(controller_mod.Controller(td).recovery_required)

    def test_mount_status_rejects_malformed_values_without_binding(self):
        cases = (
            mock.Mock(returncode=1, stdout=""),
            mock.Mock(returncode=0, stdout="not-json"),
            mock.Mock(returncode=0, stdout=json.dumps({
                "session_id": 0, "policy_epoch": 0, "nr_rules": 0,
                "recovery_required": 0,
            })),
            mock.Mock(returncode=0, stdout=json.dumps({
                "session_id": 91, "policy_epoch": -1, "nr_rules": 0,
                "recovery_required": 0,
            })),
            mock.Mock(returncode=0, stdout=json.dumps({
                "session_id": 91, "policy_epoch": 0, "nr_rules": -1,
                "recovery_required": 0,
            })),
            mock.Mock(returncode=0, stdout=json.dumps({
                "session_id": 91, "policy_epoch": 0, "nr_rules": 0,
                "recovery_required": 2,
            })),
        )
        for result in cases:
            with self.subTest(stdout=result.stdout):
                with tempfile.TemporaryDirectory() as td:
                    c = controller_mod.Controller(td)
                    with mock.patch.object(
                        controller_mod.subprocess, "run", return_value=result
                    ):
                        self.assertFalse(
                            c.ensure_mount_session("/mnt/overlay")
                        )
                    self.assertEqual(c.session_id, 0)

    def test_fresh_controller_refuses_nonempty_kernel_policy(self):
        for epoch, rules in ((1, 0), (0, 1)):
            with self.subTest(epoch=epoch, rules=rules):
                with tempfile.TemporaryDirectory() as td:
                    c = controller_mod.Controller(td)
                    result = mock.Mock(
                        returncode=0,
                        stdout=json.dumps({
                            "session_id": 91,
                            "policy_epoch": epoch,
                            "nr_rules": rules,
                            "recovery_required": 0,
                        }),
                    )
                    with mock.patch.object(
                        controller_mod.subprocess, "run", return_value=result
                    ):
                        self.assertFalse(
                            c.ensure_mount_session("/mnt/overlay")
                        )
                    self.assertEqual(c.session_id, 0)
                    self.assertTrue(c.recovery_required)

    def test_policy_observation_calls_carry_bound_mount_session(self):
        with tempfile.TemporaryDirectory() as td:
            class Result:
                returncode = 0
                stdout = json.dumps({"session_id": 91})

            c = controller_mod.Controller(td)
            c.session_id = 91
            with mock.patch.object(
                controller_mod.subprocess, "run", return_value=Result()
            ) as run:
                self.assertTrue(c._policy_call(["writer-scope-end", "7", "1"]))

            self.assertEqual(
                run.call_args.args[0],
                ["agentfs-policy", "writer-scope-end", "7", "1", "--session", "91",
                 "--mount", "/mnt/overlay"],
            )

    def test_tool_start_refuses_scope_when_mount_requires_recovery(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            events = []
            c.ensure_mount_session = lambda mount: events.append(("status", mount)) or False
            c._policy_call = lambda args: events.append(("policy", args)) or True

            result = c.observe_tool_start(
                "stale", "exec",
                {"command": "gcc -o /app/build/a.o", "workdir": "/app"},
                "/mnt/overlay/repo", "/app", "sandbox",
            )

            self.assertTrue(result["recovery_required"])
            self.assertEqual(events, [("status", "/mnt/overlay")])

    def test_summary_pages_carry_and_validate_bound_mount_session(self):
        with tempfile.TemporaryDirectory() as td:
            class Result:
                returncode = 0
                stdout = json.dumps({
                    "session_id": 91, "health_seq": 0, "status": 0,
                    "next_cursor": 0,
                    "entries": [],
                })

            c = controller_mod.Controller(td)
            c.session_id = 91
            with mock.patch.object(
                controller_mod.subprocess, "run", return_value=Result()
            ) as run:
                self.assertEqual(c.read_summary_pages("/mnt/overlay"), [])

            self.assertEqual(
                run.call_args.args[0],
                ["agentfs-policy", "evidence", "--cursor", "0", "--session", "91",
                 "--mount", "/mnt/overlay"],
            )
            self.assertTrue(c._summary_complete)

    def test_summary_page_from_another_mount_session_is_incomplete(self):
        with tempfile.TemporaryDirectory() as td:
            result = mock.Mock(
                returncode=0,
                stdout=json.dumps({
                    "session_id": 92,
                    "next_cursor": 4,
                    "entries": [self.evidence({
                        "path": "build",
                        "summary_seq": 4,
                        "flags": 1,
                        "root_id": 7,
                    })],
                }),
            )
            c = controller_mod.Controller(td)
            c.session_id = 91
            with mock.patch.object(
                controller_mod.subprocess, "run", return_value=result
            ):
                self.assertEqual(c.read_summary_pages("/mnt/overlay"), [])

            self.assertFalse(c._summary_complete)
            self.assertEqual(c.cursor, 0)

    def test_resolves_writer_identities_from_container_path_and_symlinks(self):
        # An absolute and a relative symlink, both resolved inside the container root.
        for target in ("/opt/toolchain/producer", "../../opt/toolchain/producer"):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                proc = root / "proc"
                container_root = proc / "123" / "root"
                real_writer = container_root / "opt" / "toolchain" / "producer"
                real_writer.parent.mkdir(parents=True)
                real_writer.write_text("writer\n", encoding="utf-8")
                real_writer.chmod(0o755)
                link = container_root / "usr" / "bin" / "producer"
                link.parent.mkdir(parents=True)
                link.symlink_to(target)

                class Result:
                    returncode = 0
                    stderr = ""
                    stdout = json.dumps([{
                        "Id": "sandbox-id", "State": {"Pid": 123},
                        "Config": {"Env": ["LANG=C", "PATH=/usr/bin:/bin"]},
                        "HostConfig": {"ReadonlyRootfs": True},
                        "Mounts": [],
                    }])

                with mock.patch.object(controller_mod.subprocess, "run", return_value=Result()):
                    c = controller_mod.Controller(root / "state", proc_root=proc)
                    identities = c.resolve_writer_identities(
                        "sandbox", ("producer",), "/app"
                    )

                writer_stat = real_writer.stat()
                self.assertEqual(identities, [(
                    os.major(writer_stat.st_dev),
                    os.minor(writer_stat.st_dev),
                    writer_stat.st_ino,
                )])


    def test_optional_writer_resolution_includes_present_and_skips_missing(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc = root / "proc"
            bin_dir = proc / "123" / "root" / "usr" / "bin"
            bin_dir.mkdir(parents=True)
            required = bin_dir / "make"
            optional = bin_dir / "gcc"
            for writer in (required, optional):
                writer.write_text("writer\n", encoding="utf-8")
                writer.chmod(0o755)

            result = mock.Mock(
                returncode=0,
                stderr="",
                stdout=json.dumps([{
                    "Id": "sandbox-id", "State": {"Pid": 123},
                    "Config": {"Env": ["PATH=/usr/bin:/bin"]},
                    "HostConfig": {"ReadonlyRootfs": True, "Tmpfs": {}},
                    "Mounts": [],
                }]),
            )
            with mock.patch.object(
                controller_mod.subprocess, "run", return_value=result
            ):
                c = controller_mod.Controller(root / "state", proc_root=proc)
                identities = c.resolve_writer_identities(
                    "sandbox", ("make",), "/app",
                    optional_writer_names=("gcc", "clang"),
                )

            expected = {
                (os.major(path.stat().st_dev), os.minor(path.stat().st_dev),
                 path.stat().st_ino)
                for path in (required, optional)
            }
            self.assertEqual(identities, sorted(expected))

    def test_one_check_resolves_each_writer_name_once_with_unchanged_results(self):
        families = ((("make",), controller_mod.MAKE_OPTIONAL_WRITERS),
                    (("gcc", "as"), controller_mod.MAKE_OPTIONAL_WRITERS))
        container = {"Id": "sandbox-id", "State": {"Pid": 123},
                     "Config": {"Env": ["PATH=/usr/bin:/bin"]},
                     "HostConfig": {"ReadonlyRootfs": True, "Tmpfs": {}}, "Mounts": []}
        # Second case: an optional name resolves into the workspace, an error
        # that must fail every family that lists it, cached or not.
        for workspace_cc in (False, True):
            with self.subTest(workspace_cc=workspace_cc), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                proc = root / "proc"
                bin_dir = proc / "123" / "root" / "usr" / "bin"
                bin_dir.mkdir(parents=True)
                for name in ("make", "gcc", "as", "ld", "ar"):
                    (bin_dir / name).write_text("writer\n", encoding="utf-8")
                    (bin_dir / name).chmod(0o755)
                if workspace_cc:
                    (proc / "123" / "root" / "app").mkdir()
                    (proc / "123" / "root" / "app" / "cc").write_text("x\n", encoding="utf-8")
                    (bin_dir / "cc").symlink_to("/app/cc")
                c = controller_mod.Controller(root / "state", proc_root=proc)

                def resolve(cache):
                    return [c.resolve_writer_identities(
                        "sandbox", required, "/app", optional_writer_names=optional,
                        container_inspect=container, name_cache=cache)
                        for required, optional in families]

                uncached = resolve(None)
                original = c._resolve_container_executable
                lookups = []

                def counted(container_root, path, *args):
                    lookups.append(path)
                    return original(container_root, path, *args)

                with mock.patch.object(c, "_resolve_container_executable", side_effect=counted):
                    cached = resolve({})
                self.assertEqual(cached, uncached)
                self.assertEqual(all(value is None for value in uncached), workspace_cc)
                self.assertEqual(len(lookups), len(set(lookups)))

    def test_optional_writer_resolution_remains_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc = root / "proc"
            container_root = proc / "123" / "root"
            bin_dir = container_root / "usr" / "bin"
            bin_dir.mkdir(parents=True)
            make = bin_dir / "make"
            make.write_text("writer\n", encoding="utf-8")
            make.chmod(0o755)
            unsafe_target = container_root / "app" / "unsafe-helper"
            unsafe_target.parent.mkdir(parents=True)
            unsafe_target.write_text("writer\n", encoding="utf-8")
            unsafe_target.chmod(0o755)
            (bin_dir / "unsafe-helper").symlink_to("/app/unsafe-helper")
            optional_names = tuple(f"optional-{index}" for index in range(32))
            for name in optional_names:
                writer = bin_dir / name
                writer.write_text("writer\n", encoding="utf-8")
                writer.chmod(0o755)

            result = mock.Mock(
                returncode=0,
                stderr="",
                stdout=json.dumps([{
                    "Id": "sandbox-id", "State": {"Pid": 123},
                    "Config": {"Env": ["PATH=/usr/bin:/bin"]},
                    "HostConfig": {"ReadonlyRootfs": True, "Tmpfs": {}},
                    "Mounts": [],
                }]),
            )
            with mock.patch.object(
                controller_mod.subprocess, "run", return_value=result
            ):
                c = controller_mod.Controller(root / "state", proc_root=proc)
                self.assertIsNone(c.resolve_writer_identities(
                    "sandbox", ("missing",), "/app",
                    optional_writer_names=("gcc",),
                ))
                self.assertIsNone(c.resolve_writer_identities(
                    "sandbox", ("make",), "/app",
                    optional_writer_names=("unsafe-helper",),
                ))
                self.assertIsNone(c.resolve_writer_identities(
                    "sandbox", ("make",), "/app",
                    optional_writer_names=optional_names,
                ))

    def test_rustup_backend_resolution_includes_every_immutable_toolchain(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc = root / "proc"
            container_root = proc / "123" / "root"
            cargo_bin = container_root / "root" / ".cargo" / "bin"
            system_bin = container_root / "usr" / "bin"
            cargo_bin.mkdir(parents=True)
            system_bin.mkdir(parents=True)
            proxy = system_bin / "rustup"
            proxy.write_text("proxy\n", encoding="utf-8")
            proxy.chmod(0o755)
            for name in ("cargo", "rustc"):
                (cargo_bin / name).symlink_to("/usr/bin/rustup")
            cc = system_bin / "cc"
            cc.write_text("linker\n", encoding="utf-8")
            cc.chmod(0o755)

            backend_paths = []
            for toolchain in ("nightly", "stable"):
                backend_bin = (
                    container_root / "root" / ".rustup" / "toolchains"
                    / toolchain / "bin"
                )
                backend_bin.mkdir(parents=True)
                for name in ("cargo", "rustc"):
                    backend = backend_bin / name
                    backend.write_text(f"{toolchain}-{name}\n", encoding="utf-8")
                    backend.chmod(0o755)
                    backend_paths.append(backend)
            # The optional rust-lld is registered where a toolchain ships it
            # and skipped where it does not.
            rust_lld = (
                container_root / "root" / ".rustup" / "toolchains" / "nightly"
                / "lib" / "rustlib" / "x86_64-unknown-linux-gnu" / "bin" / "rust-lld"
            )
            rust_lld.parent.mkdir(parents=True)
            rust_lld.write_text("rust-lld\n", encoding="utf-8")
            rust_lld.chmod(0o755)

            result = mock.Mock(
                returncode=0,
                stderr="",
                stdout=json.dumps([{
                    "Id": "sandbox-id", "State": {"Pid": 123},
                    "Config": {"Env": [
                        "PATH=/root/.cargo/bin:/usr/bin",
                        "RUSTUP_HOME=/root/.rustup",
                    ]},
                    "HostConfig": {"ReadonlyRootfs": True, "Tmpfs": {}},
                    "Mounts": [],
                }]),
            )
            with mock.patch.object(
                controller_mod.subprocess, "run", return_value=result
            ):
                c = controller_mod.Controller(root / "state", proc_root=proc)
                identities = c.resolve_writer_identities(
                    "sandbox",
                    ("cargo", "rustc"),
                    "/app",
                    optional_writer_names=("cc", "missing-linker"),
                    required_rustup_writer_names=("cargo", "rustc"),
                    optional_rustup_writer_names=("rust-lld",),
                )

            expected_paths = [proxy, cc, *backend_paths, rust_lld]
            expected = sorted({
                (
                    os.major(path.stat().st_dev),
                    os.minor(path.stat().st_dev),
                    path.stat().st_ino,
                )
                for path in expected_paths
            })
            self.assertEqual(identities, expected)

    def test_rustup_backend_resolution_is_fail_closed(self):
        def resolve_with_layout(
            root: Path,
            *,
            rustup_home: str | None,
            backend_count: int,
            omit_rustc: bool = False,
            external_mount: str | None = None,
            escape_rustc: bool = False,
        ):
            proc = root / "proc"
            container_root = proc / "123" / "root"
            cargo_bin = container_root / "root" / ".cargo" / "bin"
            system_bin = container_root / "usr" / "bin"
            cargo_bin.mkdir(parents=True)
            system_bin.mkdir(parents=True)
            proxy = system_bin / "rustup"
            proxy.write_text("proxy\n", encoding="utf-8")
            proxy.chmod(0o755)
            for name in ("cargo", "rustc"):
                (cargo_bin / name).symlink_to("/usr/bin/rustup")

            if rustup_home is not None and rustup_home.startswith("/"):
                rustup_root = container_root.joinpath(
                    *Path(rustup_home).parts[1:]
                )
                for index in range(backend_count):
                    backend_bin = rustup_root / "toolchains" / str(index) / "bin"
                    backend_bin.mkdir(parents=True)
                    cargo = backend_bin / "cargo"
                    cargo.write_text("cargo\n", encoding="utf-8")
                    cargo.chmod(0o755)
                    if not omit_rustc:
                        rustc = backend_bin / "rustc"
                        if escape_rustc:
                            workspace_writer = container_root / "app" / "rustc"
                            workspace_writer.parent.mkdir(parents=True, exist_ok=True)
                            workspace_writer.write_text(
                                "workspace\n", encoding="utf-8"
                            )
                            workspace_writer.chmod(0o755)
                            rustc.symlink_to("/app/rustc")
                        else:
                            rustc.write_text("rustc\n", encoding="utf-8")
                            rustc.chmod(0o755)

            mounts = []
            if external_mount is not None:
                mounts.append({"Destination": external_mount, "RW": False})
            result = mock.Mock(
                returncode=0,
                stderr="",
                stdout=json.dumps([{
                    "Id": "sandbox-id", "State": {"Pid": 123},
                    "Config": {"Env": [
                        "PATH=/root/.cargo/bin:/usr/bin",
                        *([f"RUSTUP_HOME={rustup_home}"] if rustup_home is not None else []),
                    ]},
                    "HostConfig": {"ReadonlyRootfs": True, "Tmpfs": {}},
                    "Mounts": mounts,
                }]),
            )
            with mock.patch.object(
                controller_mod.subprocess, "run", return_value=result
            ):
                c = controller_mod.Controller(root / "state", proc_root=proc)
                return c.resolve_writer_identities(
                    "sandbox",
                    ("cargo", "rustc"),
                    "/app",
                    required_rustup_writer_names=("cargo", "rustc"),
                )

        cases = (
            # No RUSTUP_HOME and no toolchain under the default home.
            {"rustup_home": None, "backend_count": 0},
            {"rustup_home": "relative", "backend_count": 0},
            {
                "rustup_home": "/opt/rustup",
                "backend_count": 1,
                "external_mount": "/opt/rustup",
            },
            {
                "rustup_home": "/root/.rustup",
                "backend_count": 1,
                "omit_rustc": True,
            },
            {
                "rustup_home": "/root/.rustup",
                "backend_count": 1,
                "escape_rustc": True,
            },
            {"rustup_home": "/root/.rustup", "backend_count": 16},
        )
        for index, kwargs in enumerate(cases):
            with self.subTest(case=index), tempfile.TemporaryDirectory() as td:
                self.assertIsNone(resolve_with_layout(Path(td), **kwargs))

    def test_task_manifest_resolves_all_reviewed_native_families(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            k = self.bind_evidence(c)
            c._container_incarnation = lambda *_args, **_kwargs: "stable-container"
            c._inspect_container = lambda _name: {"Id": "sandbox-id", "State": {"Pid": 123}}
            with mock.patch.object(c, "resolve_writer_identities", return_value=[(8, 1, 123)]) as resolve:
                c.register_writer_manifest("sandbox", "/app")
                c.register_writer_manifest("sandbox", "/app")
            required = [call.args[1] for call in resolve.call_args_list]
            self.assertEqual(required, [("make",), ("gcc", "as"), ("clang",),
                                        ("cargo", "rustc"), ("ninja",)])
            self.assertEqual([a for a in k.calls if a[0] == "manifest"],
                             [["manifest", "1", "--writer", "8:1:123"]])
            for call in resolve.call_args_list:
                self.assertEqual(call.args[0], "sandbox")
                self.assertEqual(call.args[2], "/app")
                self.assertNotIn("node", call.args[1])
                self.assertNotIn("python", call.args[1])

    def test_task_manifest_registers_cargo_backends_and_native_helpers(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            self.bind_evidence(c)
            c._container_incarnation = lambda *_args, **_kwargs: "stable-container"
            c._inspect_container = lambda _name: {"Id": "sandbox-id", "State": {"Pid": 123}}
            with mock.patch.object(c, "resolve_writer_identities", return_value=[(8, 1, 123)]) as resolve:
                c.register_writer_manifest("sandbox", "/app")
            cargo = next(call for call in resolve.call_args_list if call.args[1] == ("cargo", "rustc"))
            self.assertEqual(cargo.kwargs["required_rustup_writer_names"], ("cargo", "rustc"))
            self.assertEqual(cargo.kwargs["optional_rustup_writer_names"], ("rust-lld",))
            self.assertEqual(cargo.kwargs["optional_writer_names"], controller_mod.CARGO_OPTIONAL_WRITERS)

    def test_writer_resolution_rejects_ambiguous_path_and_workspace_binary(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc = root / "proc"
            container_root = proc / "123" / "root"
            writer = container_root / "app" / "bin" / "producer"
            writer.parent.mkdir(parents=True)
            writer.write_text("writer\n", encoding="utf-8")
            writer.chmod(0o755)

            class Result:
                returncode = 0
                stderr = ""

                def __init__(self, path_value):
                    self.stdout = json.dumps([{
                        "Id": "sandbox-id", "State": {"Pid": 123},
                        "Config": {"Env": [f"PATH={path_value}"]},
                        "HostConfig": {"ReadonlyRootfs": True, "Tmpfs": {}},
                        "Mounts": [],
                    }])

            c = controller_mod.Controller(root / "state", proc_root=proc)
            with mock.patch.object(
                controller_mod.subprocess, "run", return_value=Result("/app/bin")
            ):
                self.assertIsNone(c.resolve_writer_identities(
                    "sandbox", ("producer",), "/app"
                ))
                self.assertIsNone(c.resolve_writer_identities(
                    "sandbox", ("producer",), "/"
                ))
            for invalid_path in ("/usr/bin::/bin", "relative:/bin"):
                with self.subTest(path=invalid_path), mock.patch.object(
                    controller_mod.subprocess, "run", return_value=Result(invalid_path)
                ):
                    self.assertIsNone(c.resolve_writer_identities(
                        "sandbox", ("producer",), "/app"
                    ))

    def test_writer_resolution_rejects_missing_or_excess_identities(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc = root / "proc"
            bin_dir = proc / "123" / "root" / "usr" / "bin"
            bin_dir.mkdir(parents=True)
            names = tuple(f"writer-{index}" for index in range(33))
            for name in names:
                writer = bin_dir / name
                writer.write_text("writer\n", encoding="utf-8")
                writer.chmod(0o755)

            class Result:
                returncode = 0
                stderr = ""
                stdout = json.dumps([{
                    "Id": "sandbox-id", "State": {"Pid": 123},
                    "Config": {"Env": ["PATH=/usr/bin:/bin"]},
                    "HostConfig": {"ReadonlyRootfs": True, "Tmpfs": {}},
                    "Mounts": [],
                }])

            with mock.patch.object(controller_mod.subprocess, "run", return_value=Result()):
                c = controller_mod.Controller(root / "state", proc_root=proc)
                self.assertIsNone(c.resolve_writer_identities(
                    "sandbox", ("missing",), "/app"
                ))
                self.assertIsNone(c.resolve_writer_identities(
                    "sandbox", names, "/app"
                ))

    def test_writer_resolution_requires_immutable_container_filesystem(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc = root / "proc"
            writer = proc / "123" / "root" / "usr" / "bin" / "producer"
            writer.parent.mkdir(parents=True)
            writer.write_text("writer\n", encoding="utf-8")
            writer.chmod(0o755)

            class Result:
                returncode = 0
                stderr = ""

                def __init__(self, readonly, mounts):
                    self.stdout = json.dumps([{
                        "Id": "sandbox-id", "State": {"Pid": 123},
                        "Config": {"Env": ["PATH=/usr/bin:/bin"]},
                        "HostConfig": {"ReadonlyRootfs": readonly, "Tmpfs": {}},
                        "Mounts": mounts,
                    }])

            c = controller_mod.Controller(root / "state", proc_root=proc)
            with mock.patch.object(
                controller_mod.subprocess, "run",
                return_value=Result(False, []),
            ):
                self.assertIsNone(c.resolve_writer_identities(
                    "sandbox", ("producer",), "/app"
                ))
            with mock.patch.object(
                controller_mod.subprocess, "run",
                return_value=Result(True, [{"Destination": "/usr", "RW": True}]),
            ):
                self.assertIsNone(c.resolve_writer_identities(
                    "sandbox", ("producer",), "/app"
                ))
            # A read-only bind/volume is still mutable from the host or from
            # another mount namespace.  Container-side RO is therefore not
            # sufficient evidence that its executable identity is immutable.
            with mock.patch.object(
                controller_mod.subprocess, "run",
                return_value=Result(True, [{"Destination": "/usr", "RW": False}]),
            ):
                self.assertIsNone(c.resolve_writer_identities(
                    "sandbox", ("producer",), "/app"
                ))
            tmpfs_result = Result(True, [])
            value = json.loads(tmpfs_result.stdout)
            value[0]["HostConfig"]["Tmpfs"] = {"/usr": ""}
            tmpfs_result.stdout = json.dumps(value)
            with mock.patch.object(
                controller_mod.subprocess, "run", return_value=tmpfs_result,
            ):
                self.assertIsNone(c.resolve_writer_identities(
                    "sandbox", ("producer",), "/app"
                ))

    def test_explicit_trusted_writer_paths_are_bounded_and_deduplicated(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc = root / "proc"
            container_root = proc / "123" / "root"
            producer = container_root / "usr" / "bin" / "producer"
            helper = container_root / "opt" / "tools" / "helper"
            for writer in (producer, helper):
                writer.parent.mkdir(parents=True, exist_ok=True)
                writer.write_text("writer\n", encoding="utf-8")
                writer.chmod(0o755)

            class Result:
                returncode = 0
                stderr = ""
                stdout = json.dumps([{
                    "Id": "sandbox-id", "State": {"Pid": 123},
                    "Config": {"Env": ["PATH=/usr/bin:/bin"]},
                    "HostConfig": {"ReadonlyRootfs": True, "Tmpfs": {}},
                    "Mounts": [],
                }])

            with mock.patch.object(controller_mod.subprocess, "run", return_value=Result()):
                c = controller_mod.Controller(root / "state", proc_root=proc)
                identities = c.resolve_writer_identities(
                    "sandbox", ("producer",), "/app",
                    ("/opt/tools/helper", "/usr/bin/producer"),
                )

            expected = {
                (os.major(path.stat().st_dev), os.minor(path.stat().st_dev),
                 path.stat().st_ino)
                for path in (producer, helper)
            }
            self.assertEqual(identities, sorted(expected))

    def test_tool_start_creates_per_call_child_cgroup_and_control_handshake(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc = root / "proc"
            cgroups = root / "cgroup"
            control = root / "control"
            (proc / "123").mkdir(parents=True)
            (proc / "123" / "cgroup").write_text(
                "0::/docker/test\n", encoding="utf-8"
            )
            writer = proc / "123" / "root" / "usr" / "bin" / "make"
            writer.parent.mkdir(parents=True)
            writer.write_text("writer\n", encoding="utf-8")
            writer.chmod(0o755)
            (cgroups / "docker" / "test").mkdir(parents=True)
            control.mkdir()

            class Result:
                returncode = 0
                stderr = ""

                def __init__(self, stdout):
                    self.stdout = stdout

            def run(argv, **_kwargs):
                if "--format" in argv:
                    return Result("123\n")
                return Result(json.dumps([{
                    "Id": "sandbox-id", "State": {"Pid": 123},
                    "Config": {"Env": ["PATH=/usr/bin:/bin"]},
                    "HostConfig": {"ReadonlyRootfs": True, "Tmpfs": {}},
                    "Mounts": [],
                }]))

            policy_calls = []
            workers = []
            with mock.patch.object(controller_mod.subprocess, "run", side_effect=run):
                c = controller_mod.Controller(
                    root / "state",
                    proc_root=proc,
                    cgroup_root=cgroups,
                    scope_control_root=control,
                )
                c.ensure_mount_session = lambda _mount, **_kwargs: True
                k = self.bind_evidence(c)
                c._container_incarnation = lambda *_args, **_kwargs: "container-fixture"
                c._policy_call = lambda args: policy_calls.append(args) or True
                c._start_attach_worker = lambda call_id: workers.append(call_id)
                result = c.observe_tool_start(
                    "make-child", "exec",
                    {"command": "make -C /app/build", "workdir": "/app"},
                    "/mnt/overlay/repo", "/app", "openclaw-sbx-test",
                )

            key = result["scope_control_key"]
            child = cgroups / "docker" / "test" / key
            observation = json.loads(
                (root / "state" / "scope-make-child.json").read_text(encoding="utf-8")
            )
            self.assertTrue(child.is_dir())
            self.assertTrue((control / key).is_dir())
            self.assertRegex(result["scope_control_token"], r"^[0-9a-f]{32}$")
            self.assertEqual(observation["scope_cgroup_id"], child.stat().st_ino)
            self.assertEqual(observation["scope_cgroup_relative"], f"docker/test/{key}")
            writer_identity = (
                os.major(writer.stat().st_dev),
                os.minor(writer.stat().st_dev),
                writer.stat().st_ino,
            )
            self.assertNotIn("writer_identities", observation)
            self.assertEqual(observation["writer_policy_version"], 1)
            self.assertEqual(c._manifest_cache["writers"], [writer_identity])
            self.assertIn(["writer-scope-begin", str(result["scope_id"]), "1",
                           "--cgroup", str(child.stat().st_ino)], k.calls)
            self.assertEqual(workers, ["make-child"])

    def test_attach_worker_maps_namespace_pid_only_within_container_cgroup(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc = root / "proc"
            cgroups = root / "cgroup"
            control = root / "control"
            state = root / "state"
            child_relative = "docker/test/tool-scope"
            child = cgroups / child_relative
            child.mkdir(parents=True)
            (child / "cgroup.procs").write_text("", encoding="utf-8")
            (proc / "456").mkdir(parents=True)
            (proc / "456" / "status").write_text(
                "Name:\tsh\nNSpid:\t456\t17\n", encoding="utf-8"
            )
            (proc / "456" / "cgroup").write_text(
                "0::/docker/test\n", encoding="utf-8"
            )
            (cgroups / "docker/test" / "cgroup.procs").write_text("1\n456\n", encoding="utf-8")
            handshake = control / "tool-scope"
            handshake.mkdir(parents=True)
            token = "0123456789abcdef0123456789abcdef"
            (handshake / "pid").write_text(f"17 {token}\n", encoding="utf-8")
            c = controller_mod.Controller(
                state,
                proc_root=proc,
                cgroup_root=cgroups,
                scope_control_root=control,
            )
            c.observe_start("attach", "/app", ["make", "-C", "/app/build"], ["build"])
            marker = state / "scope-attach.json"
            observation = json.loads(marker.read_text(encoding="utf-8"))
            observation.update({
                "sandbox_cgroup_relative": "docker/test",
                "scope_cgroup_relative": child_relative,
                "scope_control_key": "tool-scope",
                "scope_control_token": token,
            })
            marker.write_text(json.dumps(observation), encoding="utf-8")

            # The PID is found among the container cgroup's members, not by listing /proc.
            with mock.patch.object(Path, "iterdir", side_effect=AssertionError("scanned /proc")):
                self.assertTrue(c.attach_tool_scope("attach", timeout_ms=1))
            self.assertEqual((child / "cgroup.procs").read_text(encoding="utf-8"), "456\n")
            self.assertEqual((handshake / "ready").read_text(encoding="utf-8"), token + "\n")
            attached = json.loads(marker.read_text(encoding="utf-8"))
            self.assertEqual(attached["scope_host_pid"], 456)
            self.assertTrue(attached["scope_attached"])

    def test_setup_records_only_the_generic_boundary_intervals_with_native_work_outside_them(self):
        # Plan D16: the observation and the kernel evidence scope lie between the two
        # intervals, so nothing native is in them and nothing is subtracted afterwards.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "proc/456").mkdir(parents=True)
            (root / "proc/456/cgroup").write_text("0::/docker/test\n", encoding="utf-8")
            (root / "cgroup/docker/test").mkdir(parents=True)
            (root / "control").mkdir()
            c = controller_mod.Controller(root / "state", resident=True, proc_root=root / "proc",
                                          cgroup_root=root / "cgroup", scope_control_root=root / "control")
            native = []
            mark = lambda name, result=None: lambda *_args, **_kwargs: (native.append((name, time.monotonic_ns())), result)[1]
            with mock.patch.object(c, "_write_observation", side_effect=mark("observation")), \
                    mock.patch.object(c, "_begin_evidence_scope", side_effect=mark("evidence")), \
                    mock.patch.object(c, "_start_attach_worker", side_effect=mark("thread")):
                self.assertIsNotNone(c._setup_per_tool_scope("call", "box", 7, {"call_id": "call"},
                                                             container_inspect={"State": {"Pid": 456}}))
            prep = c._scope_boundary["call"]["prep_ns"]
            times = dict(native)
            self.assertEqual(len(prep), 2)
            self.assertLessEqual(prep[0][0], prep[0][1])
            self.assertLessEqual(prep[0][1], times["observation"])
            self.assertLessEqual(times["observation"], times["evidence"])
            self.assertLessEqual(times["evidence"], prep[1][0])
            self.assertLessEqual(prep[1][0], times["thread"])
            self.assertLessEqual(times["thread"], prep[1][1])
            self.assertEqual(c.take_scope_boundary("call")["prep_ns"], prep)
            self.assertIsNone(c.take_scope_boundary("call"))
            # A failed set-up leaves no boundary to report.
            with mock.patch.object(c, "_write_observation", side_effect=mark("observation")), \
                    mock.patch.object(c, "_begin_evidence_scope", side_effect=OSError("kernel")):
                self.assertIsNone(c._setup_per_tool_scope("failed", "box", 8, {"call_id": "failed"},
                                                          container_inspect={"State": {"Pid": 456}}))
            self.assertIsNone(c.take_scope_boundary("failed"))

    def test_attach_stamps_order_the_handshake_and_name_the_native_write_nested_in_it(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            c, control, child = self.pending_attach_fixture(root, resident=True)
            (root / "proc/456").mkdir(parents=True)
            (root / "proc/456/status").write_text("Name:\tsh\nNSpid:\t456\t17\n", encoding="utf-8")
            (root / "proc/456/cgroup").write_text("0::/docker/test\n", encoding="utf-8")
            (root / "cgroup/docker/test/cgroup.procs").write_text("456\n", encoding="utf-8")
            (control / "pid").write_text("17 test-control-token\n", encoding="utf-8")
            c.proc_root = root / "proc"
            c._scope_boundary["preflight"] = {}
            self.assertTrue(c.attach_tool_scope("preflight", timeout_ms=1))
            stamps = c._scope_boundary["preflight"]
            names = ["pid_read_ns", "pid_matched_ns", "attached_ns", "observation_write_started_ns",
                     "observation_write_completed_ns", "ready_ns"]
            values = [stamps[name] for name in names]
            self.assertEqual(values, sorted(values))
            self.assertEqual((control / "ready").read_text(encoding="utf-8"), "test-control-token\n")

    def test_a_cancelled_attach_has_no_release_and_the_tool_end_records_drain_and_teardown(self):
        with tempfile.TemporaryDirectory() as td:
            c, _control, _child = self.pending_attach_fixture(Path(td), resident=True)
            c._scope_boundary["preflight"] = {"prep_ns": [[1, 2]]}
            cancel = threading.Event()
            cancel.set()
            self.assertFalse(c.attach_tool_scope("preflight", timeout_ms=1, cancel_event=cancel))
            self.assertNotIn("ready_ns", c._scope_boundary["preflight"])
            c.observe_tool_end("preflight", False)
            stamps = c.take_scope_boundary("preflight")
            self.assertEqual(stamps["prep_ns"], [[1, 2]])
            self.assertNotIn("ready_ns", stamps)
            self.assertLessEqual(stamps["drain_started_ns"], stamps["drain_completed_ns"])
            self.assertLessEqual(stamps["drain_completed_ns"], stamps["cleanup_started_ns"])
            self.assertLessEqual(stamps["cleanup_started_ns"], stamps["cleanup_completed_ns"])
            self.assertEqual((stamps["attached"], stamps["background_violation"]), (False, False))

    def test_attach_worker_rejects_ambiguous_namespace_pid(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc = root / "proc"
            cgroups = root / "cgroup"
            control = root / "control"
            state = root / "state"
            child_relative = "docker/test/tool-scope"
            child = cgroups / child_relative
            child.mkdir(parents=True)
            (child / "cgroup.procs").write_text("", encoding="utf-8")
            for host_pid in (456, 789):
                (proc / str(host_pid)).mkdir(parents=True)
                (proc / str(host_pid) / "status").write_text(
                    f"Name:\tsh\nNSpid:\t{host_pid}\t17\n", encoding="utf-8"
                )
                (proc / str(host_pid) / "cgroup").write_text(
                    "0::/docker/test\n", encoding="utf-8"
                )
            (cgroups / "docker/test" / "cgroup.procs").write_text("456\n789\n", encoding="utf-8")
            handshake = control / "tool-scope"
            handshake.mkdir(parents=True)
            token = "0123456789abcdef0123456789abcdef"
            (handshake / "pid").write_text(f"17 {token}\n", encoding="utf-8")
            c = controller_mod.Controller(
                state,
                proc_root=proc,
                cgroup_root=cgroups,
                scope_control_root=control,
            )
            c.observe_start("ambiguous", "/app", ["make", "-C", "/app/build"], ["build"])
            marker = state / "scope-ambiguous.json"
            observation = json.loads(marker.read_text(encoding="utf-8"))
            observation.update({
                "sandbox_cgroup_relative": "docker/test",
                "scope_cgroup_relative": child_relative,
                "scope_control_key": "tool-scope",
                "scope_control_token": token,
            })
            marker.write_text(json.dumps(observation), encoding="utf-8")

            self.assertFalse(c.attach_tool_scope("ambiguous", timeout_ms=1))
            self.assertEqual((handshake / "abort").read_text(encoding="utf-8"), token + "\n")
            failed = json.loads(marker.read_text(encoding="utf-8"))
            self.assertTrue(failed["scope_attach_failed"])

    def test_tool_end_drains_and_seals_scope_before_reading_final_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            k = self.begin_evidence(c, "drain-order")
            events = []
            c.drain_tool_scope = lambda _observation: events.append("drain") or True
            c.read_summary_pages = lambda _mount, **_kwargs: events.append("evidence") or []
            def call(args, mount=None):
                if args[0] == "writer-scope-end":
                    events.append("end")
                return k.call(args, mount)
            c._evidence_call = call
            c.observe_tool_end("drain-order", True)
            self.assertEqual(events, ["drain", "end", "evidence"])


    def test_background_violation_pins_every_admitted_root(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.observe_start("leaked", "/app", ["gcc", "-o", "build/a.o"], ["build"])
            marker = Path(td) / "scope-leaked.json"
            observation = json.loads(marker.read_text(encoding="utf-8"))
            observation.update({"scope_id": 78, "scope_attached": True})
            marker.write_text(json.dumps(observation), encoding="utf-8")
            for path in ("build", "cache"):
                c.roots[path] = controller_mod.RootState(
                    path=path,
                    physical_owner="sidecar",
                    desired_owner="sidecar",
                )
            c.drain_tool_scope = lambda _observation: False
            c.read_summary_pages = lambda _mount, **_kwargs: []
            c._policy_call = lambda _args: True

            result = c.observe_tool_end("leaked", True)

            self.assertEqual(result["candidates"], [])
            self.assertEqual(
                [(item["operation"], item["path"]) for item in c.pending_delta()],
                [("pin", "build"), ("pin", "cache")],
            )

    def test_drain_fails_closed_without_cgroup_kill(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            child = root / "cgroup" / "docker" / "test" / "tool-scope"
            child.mkdir(parents=True)
            (child / "cgroup.procs").write_text("456\n", encoding="utf-8")
            c = controller_mod.Controller(
                root / "state", cgroup_root=root / "cgroup",
            )
            observation = {
                "scope_attached": True,
                "scope_cgroup_relative": "docker/test/tool-scope",
            }

            self.assertFalse(c.drain_tool_scope(observation))
            self.assertTrue(observation["scope_background_violation"])
            self.assertTrue(observation["scope_kill_unsupported"])
            self.assertTrue(observation["scope_drain_blocked"])

    def test_undrained_scope_marker_blocks_checkpoint_until_retry_is_empty(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.observe_start("blocked", "/app", ["gcc", "-o", "build/a.o"], ["build"])
            marker = Path(td) / "scope-blocked.json"
            observation = json.loads(marker.read_text(encoding="utf-8"))
            observation.update({"scope_id": 79, "scope_attached": True})
            marker.write_text(json.dumps(observation), encoding="utf-8")

            def cannot_drain(value):
                value["scope_background_violation"] = True
                value["scope_drain_blocked"] = True
                return False

            c.drain_tool_scope = cannot_drain
            c.read_summary_pages = lambda _mount, **_kwargs: []
            c._policy_call = lambda _args: True
            c.observe_tool_end("blocked", True)

            self.assertTrue(marker.exists())
            self.assertFalse(c.wait_for_idle(0))
            c.drain_tool_scope = lambda _observation: True
            self.assertTrue(c.wait_for_idle(20))
            self.assertFalse(marker.exists())

    def test_container_cgroup_is_not_used_without_per_tool_handshake(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(
            os.environ,
            {"AGENTFS_SCOPE_CONTROL_HOST": ""},
        ):
            c = controller_mod.Controller(td)
            c.ensure_mount_session = lambda _mount, **_kwargs: True
            k = self.bind_evidence(c)
            c._container_incarnation = lambda *_args, **_kwargs: "container-fixture"
            c._inspect_container = lambda _name: {"Id": "sandbox-id", "State": {"Pid": 123}}
            policy_calls = []
            c._policy_call = lambda args: policy_calls.append(args) or True
            with mock.patch.object(
                c, "resolve_writer_identities", return_value=[(8, 1, 123)]
            ):
                result = c.observe_tool_start(
                    "no-handshake", "exec",
                    {"command": "make -C /app/build", "workdir": "/app"},
                    "/mnt/overlay/repo", "/app", "openclaw-sbx-test",
                )

            observation = json.loads(
                (Path(td) / "scope-no-handshake.json").read_text(encoding="utf-8")
            )
            self.assertNotIn("scope_control_key", result)
            self.assertTrue(observation["kernel_scope_failed"])
            self.assertFalse(any(call[0] == "scope-begin" for call in policy_calls))

    def test_failed_control_directory_setup_removes_unattached_child_cgroup(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc = root / "proc"
            cgroups = root / "cgroup"
            control = root / "control-file"
            (proc / "123").mkdir(parents=True)
            (proc / "123" / "cgroup").write_text(
                "0::/docker/test\n", encoding="utf-8"
            )
            parent = cgroups / "docker" / "test"
            parent.mkdir(parents=True)
            control.write_text("not a directory", encoding="utf-8")

            class Result:
                returncode = 0
                stdout = json.dumps([{"Id": "sandbox-id", "State": {"Pid": 123}}])

            with mock.patch.object(controller_mod.subprocess, "run", return_value=Result()):
                c = controller_mod.Controller(
                    root / "state",
                    proc_root=proc,
                    cgroup_root=cgroups,
                    scope_control_root=control,
                )
                c.ensure_mount_session = lambda _mount, **_kwargs: True
                k = self.bind_evidence(c)
                c._container_incarnation = lambda *_args, **_kwargs: "container-fixture"
                c._policy_call = lambda _args: True
                with mock.patch.object(
                    c, "resolve_writer_identities", return_value=[(8, 1, 123)]
                ):
                    result = c.observe_tool_start(
                        "setup-fail", "exec",
                        {"command": "make -C /app/build", "workdir": "/app"},
                        "/mnt/overlay/repo", "/app", "openclaw-sbx-test",
                    )

            observation = json.loads(
                (root / "state" / "scope-setup-fail.json").read_text(encoding="utf-8")
            )
            self.assertNotIn("scope_control_key", result)
            self.assertTrue(observation["scope_attach_failed"])
            self.assertEqual(list(parent.glob("tool-*")), [])

    def test_rejects_scope_id_path_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            with self.assertRaises(ValueError):
                c.observe_start("../escape", "/repo", ["gcc"], ["build"])
            self.assertFalse((Path(td).parent / "escape.json").exists())

    def test_scope_marker_is_removed_after_state_is_saved(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.observe_start("ordered", "/repo", ["gcc", "-o", "build/a.o"], ["build"])
            marker = Path(td) / "scope-ordered.json"
            saved_while_marker_exists = []
            original_save = c._save

            def save_with_marker_check():
                saved_while_marker_exists.append(marker.exists())
                original_save()

            c._save = save_with_marker_check
            c.observe_end("ordered", 0, [])
            self.assertGreaterEqual(len(saved_while_marker_exists), 1)
            self.assertTrue(all(saved_while_marker_exists))
            self.assertFalse(marker.exists())

    def test_wait_for_idle_blocks_while_tool_end_scope_is_pending(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            (Path(td) / "scope-pending.json").write_text("{}", encoding="utf-8")
            self.assertFalse(c.wait_for_idle(1))
            (Path(td) / "scope-pending.json").unlink()
            self.assertTrue(c.wait_for_idle(1))

    def test_tool_end_consumes_all_evidence_pages(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            k = self.begin_evidence(c, "pages")
            for i in range(17):
                k.mutate(f"build/output-{i}", producer=False)
            result = c.observe_tool_end("pages", True)
            calls = [args for args in k.calls if args[0] == "evidence"]
            self.assertEqual([args[args.index("--cursor") + 1] for args in calls], ["0", "16"])
            self.assertEqual(result["cursor"], 17)
            self.assertEqual(len(c.roots), 17)
            self.assertEqual(c.telemetry["tool_end_count"], 1)
            self.assertEqual(c.telemetry["summary_entries_consumed"], 17)
            self.assertEqual(c.telemetry["changed_root_events"], 17)

    def test_scope_end_failure_blocks_candidate_admission(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            k = self.begin_evidence(c, "scope-fail")
            k.mutate("build/a.o")
            def call(args, mount=None):
                if args[0] == "writer-scope-end":
                    raise RuntimeError("scope end failed")
                return k.call(args, mount)
            c._evidence_call = call
            result = c.observe_tool_end("scope-fail", True)
            self.assertEqual(result["candidates"], [])
            self.assertEqual(c.pending_delta(), [])

    def test_summary_failure_taints_existing_sidecar_root(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.observe_start("summary-fail", "/repo", ["gcc", "-o", "build/a.o"], ["build"])
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=7, summary_seq=3,
                physical_owner="sidecar", desired_owner="sidecar",
            )
            c._policy_call = lambda _args: True

            class FailedSummary:
                returncode = 1
                stderr = "injected evidence read failure"
                stdout = ""

            old_run = controller_mod.subprocess.run
            controller_mod.subprocess.run = lambda *args, **kwargs: FailedSummary()
            try:
                result = c.observe_tool_end("summary-fail", True)
            finally:
                controller_mod.subprocess.run = old_run

            self.assertEqual(result["candidates"], [])
            self.assertTrue(c.roots["build"].tainted)
            delta = c.pending_delta()
            self.assertEqual(delta[0]["operation"], "pin")
            self.assertEqual(delta[0]["expected_summary_seq"], 0)
            self.assertEqual(delta[0]["expected_root_id"], 0)

    def test_incomplete_summary_never_admits_upper_candidate(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            self.begin_evidence(c, "partial")

            result = c.observe_end(
                "partial", 0,
                [self.evidence({"path": "build", "summary_seq": 4, "flags": 192})],
                summary_complete=False,
            )

            self.assertEqual(result["candidates"], [])

    def test_incomplete_later_scope_cancels_uncommitted_add(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=7, summary_seq=3,
                physical_owner="upper", desired_owner="sidecar",
                policy_dirty=True,
            )
            c.observe_start(
                "later-partial", "/repo", ["gcc", "-o", "build/b.o"], ["build"]
            )

            c.observe_end(
                "later-partial", 0, [], summary_complete=False,
            )

            self.assertEqual(c.roots["build"].desired_owner, "upper")
            self.assertFalse(c.roots["build"].policy_dirty)
            self.assertEqual(c.pending_delta(), [])

    def test_malformed_summary_page_is_incomplete_not_an_exception(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.observe_start("malformed", "/repo", ["gcc", "-o", "build/a.o"], ["build"])

            class MalformedSummary:
                returncode = 0
                stdout = json.dumps({"next_cursor": 1, "entries": ["not-an-entry"]})

            old_run = controller_mod.subprocess.run
            controller_mod.subprocess.run = lambda *args, **kwargs: MalformedSummary()
            try:
                result = c.observe_tool_end("malformed", True)
            finally:
                controller_mod.subprocess.run = old_run

            self.assertEqual(result["candidates"], [])

    def test_journal_restart_trims_torn_suffix_before_next_durable_append(self):
        for suffix in (b'{"event":"policy-outcome","seq":99', b'\xf0\x9f'):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as td:
                c = controller_mod.Controller(td)
                c._journal("policy-commit", epoch=4)
                journal = Path(td) / "controller.journal"
                prefix = journal.read_bytes()
                with journal.open("ab") as stream:
                    stream.write(suffix)

                recovered = controller_mod.Controller(td)
                self.assertEqual(recovered.epoch, 4)
                recovered._journal("checkpoint-ack", epoch=8, summary_cursor=6,
                                   request_ids=["after-restart"])

                recovered_again = controller_mod.Controller(td)
                self.assertEqual(recovered_again.epoch, 8)
                self.assertEqual(recovered_again.confirmed_cursor, 6)
                self.assertIn("after-restart", recovered_again._journaled_requests)
                self.assertTrue(recovered_again.recovery_manifest()["complete"])
                self.assertTrue(journal.read_bytes().startswith(prefix))
                self.assertEqual(len(journal.read_bytes().split(b"\n")), 3)

    def test_journal_json_valid_unterminated_record_is_not_committed(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c._journal("policy-commit", epoch=4)
            journal = Path(td) / "controller.journal"
            prefix = journal.read_bytes()
            with journal.open("ab") as stream:
                stream.write(b'{"v":4,"event":"policy-commit","seq":99,"epoch":99}')

            recovered = controller_mod.Controller(td)

            self.assertEqual(recovered.epoch, 4)
            self.assertEqual(recovered.journal_seq, 1)
            self.assertEqual(journal.read_bytes(), prefix)

    def test_malformed_complete_journal_record_keeps_recovery_incomplete(self):
        for malformed in (
            b'{"event":\n',
            b'\xff\n',
            b'{"v":4,"event":"policy-commit","seq":"invalid","epoch":99}\n',
        ):
            with self.subTest(malformed=malformed), tempfile.TemporaryDirectory() as td:
                c = controller_mod.Controller(td)
                c._journal("policy-commit", epoch=4)
                journal = Path(td) / "controller.journal"
                with journal.open("ab") as stream:
                    stream.write(malformed)
                c._journal("checkpoint-ack", epoch=8, summary_cursor=6,
                           request_ids=["after-malformed"])
                original = journal.read_bytes()

                recovered = controller_mod.Controller(td)

                self.assertEqual(recovered.epoch, 8)
                self.assertEqual(recovered.confirmed_cursor, 6)
                self.assertIn("after-malformed", recovered._journaled_requests)
                self.assertFalse(recovered.recovery_manifest()["complete"])
                self.assertFalse(recovered.ensure_mount_session("/unused"))
                with self.assertRaisesRegex(RuntimeError, "journal is incomplete"):
                    recovered.recover_mount("/unused")
                self.assertEqual(journal.read_bytes(), original)

    def test_invalid_policy_intent_is_quarantined_without_aborting_replay(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c._journal("policy-commit", epoch=4)
            c._journal("policy-intent", epoch=4, cursor="invalid", delta=[{
                "request_id": "req-1",
                "operation": "add",
                "scope": "subtree",
                "path": "build",
                "expected_summary_seq": 2,
                "expected_root_id": 1,
            }])

            recovered = controller_mod.Controller(td)

            self.assertEqual(recovered.epoch, 4)
            self.assertFalse(recovered.recovery_manifest()["complete"])
            self.assertEqual(recovered.recovery_manifest()["unresolved_intents"], [])

    def test_policy_outcome_replay_restores_committed_owner(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=7, summary_seq=4,
                physical_owner="upper", desired_owner="sidecar",
                policy_dirty=True,
            )
            c._save()
            delta = c.pending_delta()
            c._journal_pending_delta(delta)
            outcome = {
                "policy_epoch": 2,
                "results": [{
                    "operation": "add",
                    "path": "build",
                    "request_id": delta[0]["request_id"],
                    "result": 1,
                }],
            }

            with mock.patch.object(
                c, "_save", side_effect=OSError("crash after outcome fsync")
            ):
                with self.assertRaisesRegex(OSError, "crash after outcome fsync"):
                    c.record_policy_outcome(2, outcome)

            recovered = controller_mod.Controller(td)
            manifest = recovered.recovery_manifest()
            self.assertEqual(recovered.roots["build"].physical_owner, "sidecar")
            self.assertEqual(recovered.roots["build"].desired_owner, "sidecar")
            self.assertFalse(recovered.roots["build"].policy_dirty)
            self.assertEqual(recovered.pending_delta(), [])
            self.assertEqual(manifest["unresolved_intents"], [])
            self.assertEqual(manifest["committed_routes"], [{
                "operation": "add",
                "owner": "sidecar",
                "path": "build",
                "request_id": delta[0]["request_id"],
                "scope": "subtree",
            }])

    def test_policy_outcome_replay_restores_accepted_pin(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=7, summary_seq=5,
                physical_owner="sidecar", desired_owner="upper",
                policy_dirty=True, tainted=True,
            )
            c.roots["build/edited.txt"] = controller_mod.RootState(
                path="build/edited.txt", root_id=8, summary_seq=6,
                physical_owner="sidecar", desired_owner="upper",
                policy_dirty=True, tainted=True,
            )
            c._save()
            delta = c.pending_delta()
            c._journal_pending_delta(delta)

            c.record_policy_outcome(3, {
                "policy_epoch": 3,
                "results": [{
                    "operation": "pin",
                    "path": "build",
                    "request_id": delta[0]["request_id"],
                    "result": 1,
                }],
            })

            recovered = controller_mod.Controller(td)
            self.assertEqual(recovered.roots["build"].physical_owner, "upper")
            self.assertEqual(recovered.roots["build"].desired_owner, "upper")
            self.assertFalse(recovered.roots["build"].policy_dirty)
            child = recovered.roots["build/edited.txt"]
            self.assertEqual(child.physical_owner, "upper")
            self.assertEqual(child.desired_owner, "upper")
            self.assertFalse(child.policy_dirty)
            self.assertEqual(recovered.pending_delta(), [])

    def test_rejected_pin_is_retryable_but_not_indeterminate(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=7, summary_seq=5,
                physical_owner="sidecar", desired_owner="upper",
                policy_dirty=True, tainted=True,
            )
            c._save()
            delta = c.pending_delta()
            c._journal_pending_delta(delta)

            c.record_policy_outcome(2, {
                "policy_epoch": 2,
                "results": [{
                    "operation": "pin",
                    "path": "build",
                    "request_id": delta[0]["request_id"],
                    "result": 2,
                }],
            })

            recovered = controller_mod.Controller(td)
            manifest = recovered.recovery_manifest()
            self.assertEqual(recovered.roots["build"].physical_owner, "sidecar")
            self.assertTrue(recovered.roots["build"].policy_dirty)
            self.assertEqual(recovered.pending_delta()[0]["operation"], "pin")
            self.assertEqual(manifest["unresolved_intents"], [])

    def test_torn_policy_outcome_keeps_intent_unresolved(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=7, summary_seq=4,
                physical_owner="upper", desired_owner="sidecar",
                policy_dirty=True,
            )
            c._save()
            delta = c.pending_delta()
            c._journal_pending_delta(delta)
            with (Path(td) / "controller.journal").open(
                "a", encoding="utf-8"
            ) as journal:
                journal.write('{"event":"policy-outcome","seq":99')

            recovered = controller_mod.Controller(td)
            manifest = recovered.recovery_manifest()
            self.assertEqual(len(manifest["unresolved_intents"]), 1)
            self.assertEqual(
                manifest["unresolved_intents"][0]["request_id"],
                delta[0]["request_id"],
            )
            self.assertEqual(recovered.roots["build"].physical_owner, "upper")
            self.assertFalse(recovered.roots["build"].policy_dirty)
            self.assertTrue(recovered.admission_disabled)
            self.assertEqual(recovered.pending_delta(), [])

    def test_invalid_policy_outcome_is_validated_before_state_changes(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=7, summary_seq=4,
                physical_owner="upper", desired_owner="sidecar",
                policy_dirty=True,
            )
            c._save()
            delta = c.pending_delta()
            c._journal_pending_delta(delta)

            with self.assertRaisesRegex(ValueError, "matching durable intent"):
                c.record_policy_outcome(2, {
                    "policy_epoch": 2,
                    "results": [{
                        "operation": "add",
                        "path": "build",
                        "request_id": delta[0]["request_id"],
                        "result": 1,
                    }, {
                        "operation": "add",
                        "path": "other",
                        "request_id": "missing-intent",
                        "result": 1,
                    }],
                })

            self.assertEqual(c.recovery_manifest()["committed_routes"], [])
            self.assertEqual(c.roots["build"].physical_owner, "upper")

    def test_policy_outcome_from_another_mount_session_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=7, summary_seq=4,
                physical_owner="upper", desired_owner="sidecar",
                policy_dirty=True,
            )
            c._save()
            delta = c.pending_delta()
            c._journal_pending_delta(delta)
            journal = Path(td) / "controller.journal"
            before = journal.read_bytes()

            with self.assertRaisesRegex(ValueError, "session mismatch"):
                c.record_policy_outcome(2, {
                    "session_id": 92,
                    "policy_epoch": 2,
                    "results": [{
                        "operation": "add",
                        "path": "build",
                        "request_id": delta[0]["request_id"],
                        "result": 1,
                    }],
                })

            self.assertEqual(journal.read_bytes(), before)
            self.assertEqual(c.roots["build"].physical_owner, "upper")
            self.assertTrue(c.roots["build"].policy_dirty)

    def test_policy_outcome_cli_records_kernel_results(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=7, summary_seq=4,
                physical_owner="upper", desired_owner="sidecar",
                policy_dirty=True,
            )
            c._save()
            delta = c.pending_delta()
            c._journal_pending_delta(delta)
            result = json.dumps({
                "policy_epoch": 2,
                "results": [{
                    "operation": "add",
                    "path": "build",
                    "request_id": delta[0]["request_id"],
                    "result": 1,
                }],
            })

            with mock.patch("sys.stdout", new=io.StringIO()) as stdout:
                returncode = controller_mod.main([
                    "--state-dir", td, "policy-outcome",
                    "--epoch", "2", "--result-json", result,
                ])

            self.assertEqual(returncode, 0)
            self.assertTrue(json.loads(stdout.getvalue())["ok"])
            recovered = controller_mod.Controller(td)
            self.assertEqual(recovered.roots["build"].physical_owner, "sidecar")

    def test_accepted_policy_outcome_cannot_append_a_replacement(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=7, summary_seq=4,
                physical_owner="upper", desired_owner="sidecar",
                policy_dirty=True,
            )
            c._save()
            delta = c.pending_delta()
            c._journal_pending_delta(delta)
            accepted = {
                "policy_epoch": 2,
                "results": [{
                    "operation": "add",
                    "path": "build",
                    "request_id": delta[0]["request_id"],
                    "result": 1,
                }],
            }
            c.record_policy_outcome(2, accepted)
            journal = Path(td) / "controller.journal"
            before = journal.read_bytes()

            rejected = json.loads(json.dumps(accepted))
            rejected["results"][0]["result"] = 2
            with self.assertRaisesRegex(ValueError, "cannot be replaced"):
                c.record_policy_outcome(2, rejected)

            self.assertEqual(journal.read_bytes(), before)

    def test_restore_reset_journal_clears_stale_root_map_after_crash(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build", physical_owner="sidecar", desired_owner="sidecar",
            )
            c.telemetry["tool_end_count"] = 9
            c._save()
            c._journal("restore-reset", previous_epoch=4, epoch=0)

            recovered = controller_mod.Controller(td)

            self.assertEqual(recovered.roots, {})
            self.assertEqual(
                recovered.telemetry,
                {field: 0 for field in controller_mod.TELEMETRY_FIELDS},
            )

    def test_restore_reset_does_not_clear_state_saved_after_reset(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.reset_session()
            c.roots["new-build"] = controller_mod.RootState(path="new-build")
            c.telemetry["tool_end_count"] = 1
            c._save()

            recovered = controller_mod.Controller(td)

            self.assertIn("new-build", recovered.roots)
            self.assertEqual(recovered.telemetry["tool_end_count"], 1)

    def test_restore_reset_replay_starts_new_epoch_session(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.record_policy_commit(5)
            c.reset_session()

            recovered = controller_mod.Controller(td)

            self.assertEqual(recovered.epoch, 0)

    def test_tool_boundary_rejects_workspace_root_outside_overlay_mount(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(
            os.environ,
            {
                "AGENTFS_MNT": "/mnt/overlay",
            },
        ):
            c = controller_mod.Controller(td)
            c.ensure_mount_session = lambda _mount, **_kwargs: True
            with self.assertRaisesRegex(ValueError, "workspace root"):
                c.observe_tool_start(
                    "outside-mount",
                    "exec",
                    {"command": "cargo build", "workdir": "/app/compiler"},
                    "/tmp/not-overlay/app",
                    "/app",
                    "sandbox",
                )

    def test_direct_mutation_boundary_creates_private_data_free_marker(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(
            os.environ, {"AGENTFS_MNT": "/mnt/overlay"}
        ):
            c = controller_mod.Controller(td)
            c.ensure_mount_session = lambda _mount, **_kwargs: True
            k = self.bind_evidence(c)
            c._container_incarnation = lambda *_args, **_kwargs: "container-fixture"
            policy_calls = []
            c._policy_call = lambda args: policy_calls.append(args) or True

            result = c.observe_tool_start(
                "write-one",
                "write",
                {"path": "build/a.o", "content": "must not persist"},
                "/mnt/overlay/repo/app",
                "/app",
                "sandbox",
                True,
            )
            marker = json.loads(
                c._scope_path("write-one").read_text(encoding="utf-8")
            )

            self.assertEqual(result, {"ok": True})
            self.assertEqual(marker["tool_name"], "write")
            self.assertEqual(marker["metadata"], {"path": "build/a.o"})
            self.assertNotIn("roots", marker)
            self.assertNotIn("root_scopes", marker)
            self.assertNotIn("content", json.dumps(marker))
            self.assertEqual(policy_calls, [])

    def test_direct_mutation_end_consumes_foreign_summary_and_pins(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(
            os.environ, {"AGENTFS_MNT": "/mnt/overlay"}
        ):
            c = controller_mod.Controller(td)
            c.session_id = 17
            c.roots["repo/app/build"] = controller_mod.RootState(
                path="repo/app/build",
                root_id=9,
                summary_seq=3,
                physical_owner="sidecar",
                desired_owner="sidecar",
            )
            c.ensure_mount_session = lambda _mount, **_kwargs: True
            k = self.bind_evidence(c)
            c._container_incarnation = lambda *_args, **_kwargs: "container-fixture"
            c.observe_tool_start(
                "edit-one",
                "edit",
                {"path": "build/a.o"},
                "/mnt/overlay/repo/app",
                "/app",
            )
            c.read_summary_pages = lambda _mount, **_kwargs: [self.evidence({
                "path": "repo/app/build",
                "root_id": 9,
                "summary_seq": 4,
                "flags": controller_mod.SUMMARY_FOREIGN,
                "physical_owner": "sidecar",
            })]

            result = c.observe_tool_end("edit-one", True)

            self.assertEqual(result["cursor"], 4)
            self.assertFalse(c._scope_path("edit-one").exists())
            self.assertTrue(c.roots["repo/app/build"].tainted)
            self.assertEqual(
                [(item["operation"], item["path"])
                 for item in c.pending_delta()],
                [("pin", "repo/app/build")],
            )

    def test_checkpoint_reconcile_skips_summary_read_at_current_sequence(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 17
            c.cursor = 4
            c.ensure_mount_session = lambda _mount, **_kwargs: True
            c.read_policy_stats = lambda _mount, **_kwargs: {
                "session_id": 17,
                "policy_epoch": 2,
                "health_seq": 0,
                "mutation_seq": 4,
                "scope_active": 0,
                "pending_entries": 0,
                "recovery_required": 0,
            }
            c.read_summary_pages = lambda _mount, **_kwargs: self.fail(
                "equal sequence must not paginate summaries"
            )

            result = c.checkpoint_reconcile("/mnt/overlay")

            self.assertTrue(result["ok"])
            self.assertFalse(result["reconciled"])
            self.assertEqual(result["cursor"], 4)

    def test_checkpoint_reconcile_consumes_gap_without_admitting_root(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 17
            c.cursor = 3
            c.ensure_mount_session = lambda _mount, **_kwargs: True
            c.read_policy_stats = lambda _mount, **_kwargs: {
                "session_id": 17,
                "policy_epoch": 2,
                "health_seq": 0,
                "mutation_seq": 4,
                "scope_active": 0,
                "pending_entries": 0,
                "recovery_required": 0,
            }
            c.read_summary_pages = lambda _mount, **_kwargs: [self.evidence({
                "path": "repo/app/build",
                "root_id": 9,
                "summary_seq": 4,
                "flags": (controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_COMPLETE),
                "physical_owner": "upper",
            })]
            c.read_exception_pages = lambda _mount, **_kwargs: []

            result = c.checkpoint_reconcile("/mnt/overlay")

            self.assertTrue(result["reconciled"])
            self.assertEqual(result["cursor"], 4)
            self.assertEqual(c.pending_delta(), [])
            self.assertEqual(c.roots["repo/app/build"].desired_owner, "upper")

    def test_checkpoint_reconcile_foreign_gap_pins_existing_sidecar_root(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 17
            c.cursor = 3
            c.roots["repo/app/build"] = controller_mod.RootState(
                path="repo/app/build",
                root_id=9,
                summary_seq=3,
                physical_owner="sidecar",
                desired_owner="sidecar",
            )
            c.ensure_mount_session = lambda _mount, **_kwargs: True
            c.read_policy_stats = lambda _mount, **_kwargs: {
                "session_id": 17,
                "policy_epoch": 2,
                "health_seq": 0,
                "mutation_seq": 4,
                "scope_active": 0,
                "pending_entries": 0,
                "recovery_required": 0,
            }
            c.read_summary_pages = lambda _mount, **_kwargs: [self.evidence({
                "path": "repo/app/build",
                "root_id": 9,
                "summary_seq": 4,
                "flags": controller_mod.SUMMARY_FOREIGN,
                "physical_owner": "sidecar",
            })]
            c.read_exception_pages = lambda _mount, **_kwargs: []

            c.checkpoint_reconcile("/mnt/overlay")

            self.assertEqual(
                [(item["operation"], item["path"])
                 for item in c.pending_delta()],
                [("pin", "repo/app/build")],
            )

    def test_checkpoint_reconcile_rejects_active_scope_or_incomplete_gap(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 17
            c.cursor = 3
            c.ensure_mount_session = lambda _mount, **_kwargs: True
            stats = {
                "session_id": 17,
                "policy_epoch": 2,
                "health_seq": 0,
                "mutation_seq": 4,
                "scope_active": 1,
                "pending_entries": 0,
                "recovery_required": 0,
            }
            c.read_policy_stats = lambda _mount, **_kwargs: stats
            with self.assertRaisesRegex(RuntimeError, "not quiescent"):
                c.checkpoint_reconcile("/mnt/overlay")

            stats["scope_active"] = 0
            stats["mutation_seq"] = 5
            c.read_summary_pages = lambda _mount, **_kwargs: [self.evidence({
                "path": "repo/app/build",
                "root_id": 9,
                "summary_seq": 4,
                "flags": controller_mod.SUMMARY_FOREIGN,
                "physical_owner": "upper",
            })]
            with self.assertRaisesRegex(RuntimeError, "evidence gap"):
                c.checkpoint_reconcile("/mnt/overlay")
            self.assertEqual(c.cursor, 3)

    def test_exact_scope_survives_outcome_restart_and_generation(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c.roots["build/a.o"] = controller_mod.RootState(
                path="build/a.o", scope="file", root_id=9, summary_seq=7,
                desired_owner="sidecar", policy_dirty=True,
            )
            c.cursor = 7
            c._save()
            delta = c.pending_delta()
            self.assertEqual(delta[0]["scope"], "file")
            c._journal_pending_delta(delta)
            c.record_policy_outcome(2, {
                "session_id": 91,
                "policy_epoch": 2,
                "results": [{
                    "operation": "add",
                    "path": "build/a.o",
                    "request_id": delta[0]["request_id"],
                    "result": 1,
                }],
            })
            c.acknowledge(2, ["build/a.o"], 7, generation=3)

            restarted = controller_mod.Controller(td)
            manifest = restarted.recovery_manifest()
            generation = restarted._generation_recovery_manifest(3)

            self.assertEqual(restarted.roots["build/a.o"].scope, "file")
            self.assertEqual(manifest["committed_routes"][0]["scope"], "file")
            self.assertEqual(generation["committed_routes"][0]["scope"], "file")

    def test_controller_state_rejects_invalid_or_missing_root_scope(self):
        for case in ("invalid", "missing"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                c = controller_mod.Controller(td)
                c.roots["build/a.o"] = controller_mod.RootState(
                    path="build/a.o", scope="file"
                )
                c._save()
                state_path = Path(td) / "controller.json"
                saved = json.loads(state_path.read_text(encoding="utf-8"))
                if case == "invalid":
                    saved["roots"]["build/a.o"]["scope"] = "recursive-maybe"
                else:
                    del saved["roots"]["build/a.o"]["scope"]
                state_path.write_text(json.dumps(saved), encoding="utf-8")

                with self.assertRaisesRegex(ValueError, "root scope is " + case):
                    controller_mod.Controller(td)

    def test_same_mutation_sequence_still_merges_sticky_negative_health(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.consume_summaries([self.evidence({"path": "build", "summary_seq": 4, "flags": 1})])
            c.consume_summaries([self.evidence({"path": "build", "summary_seq": 4, "flags": 2})])
            self.assertEqual(c.cursor, 4)
            self.assertEqual(c.roots["build"].flags, 3)


    def test_whole_tool_result_and_evidence_gates_apply_to_compound_commands(self):
        for success, complete, taint, expected in (
            (True, True, False, True), (False, True, False, False),
            (True, False, False, False), (True, True, True, False),
        ):
            with self.subTest(success=success, complete=complete, taint=taint), tempfile.TemporaryDirectory() as td:
                c = controller_mod.Controller(td)
                k = self.begin_evidence(c, "compound")
                record = k.mutate("repo/src/program", producer=not taint)
                if not complete:
                    record["flags"] &= ~controller_mod.EVIDENCE_COMPLETE
                result = c.observe_tool_end("compound", success)
                self.assertEqual(bool(result["candidates"]), expected)
                self.assertEqual(bool(c.pending_delta()), expected)

    def test_foreign_overlap_preserves_existing_root_pin_and_sticky_taint(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["y"] = controller_mod.RootState(
                path="y", scope="file", physical_owner="sidecar", desired_owner="sidecar")
            k = self.begin_evidence(c, "overlap")
            record = k.mutate("y", producer=False)
            record["physical_owner"] = 2
            k.mutate("y")
            result = c.observe_tool_end("overlap", True)
            self.assertEqual(result["candidates"], [])
            self.assertEqual([(r["operation"], r["path"]) for r in c.pending_delta()], [("pin", "y")])
            self.assertTrue(c.roots["y"].tainted)

    def test_rustc_override_identity_and_evidence_gates(self):
        cases = (
            # Override, ignored legacy declaration, complete evidence, exit, old taint, ADD.
            ("registered", True, True, 0, False, True),
            ("registered", False, True, 0, False, True),
            ("registered", True, False, 0, False, False),
            ("registered", True, True, 1, False, False),
            ("registered", True, True, 0, True, False),
            ("immutable-foreign", True, True, 0, False, False),
            ("workspace-foreign", True, True, 0, False, False),
        )
        for override, contract, complete, exit_code, old_taint, admitted in cases:
            with self.subTest(case=(override, contract, complete, exit_code, old_taint)), \
                    tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {
                        "AGENTFS_MNT": "/mnt/overlay",
                        "AGENTFS_TRUSTED_OUTPUT_ROOTS": "src/target" if contract else "",
                        "AGENTFS_TRUSTED_OUTPUT_FILES": "", "AGENTFS_TRUSTED_WRITER_PATHS": "",
                    }):
                root = Path(td)
                proc = root / "proc"
                container_root = proc / "123" / "root"
                backend = "/root/.rustup/toolchains/stable/bin"
                paths = ["/usr/bin/rustup", backend + "/cargo", backend + "/rustc",
                         "/opt/custom/rustc", "/app/custom/rustc"]
                identities = {}
                for path in paths:
                    executable = container_root / path.lstrip("/")
                    executable.parent.mkdir(parents=True, exist_ok=True)
                    executable.write_text("executable fixture\n")
                    executable.chmod(0o755)
                    metadata = executable.stat()
                    identities[path] = (os.major(metadata.st_dev), os.minor(metadata.st_dev), metadata.st_ino)
                for name in ("cargo", "rustc"):
                    (container_root / "usr/bin" / name).symlink_to("/usr/bin/rustup")
                rustc = {"registered": backend + "/rustc",
                         "immutable-foreign": "/opt/custom/rustc",
                         "workspace-foreign": "/app/custom/rustc"}[override]
                command = f"cd src && HOME=/root RUSTC='{rustc}' {backend}/cargo build --release"
                c = controller_mod.Controller(root / "state", proc_root=proc)
                k = self.begin_evidence(c, "override")
                if old_taint:
                    c.roots["src/target"] = controller_mod.RootState(path="src/target", tainted=True)
                inspection = mock.Mock(returncode=0, stdout=json.dumps([{
                    "Id": "sandbox-id", "State": {"Pid": 123}, "Config": {"Env": ["PATH=/usr/bin", "HOME=/root"]},
                    "HostConfig": {"ReadonlyRootfs": True, "Tmpfs": {}},
                    "Mounts": [{"Destination": "/app", "RW": True}],
                }]))
                # Only Docker inspection and kernel ioctls are substituted; the
                # actual resolver walks real files/symlinks and reads their inodes.
                with mock.patch.object(controller_mod.subprocess, "run", return_value=inspection):
                    identities_resolved = c.resolve_writer_identities(
                        "sandbox", ("cargo", "rustc"), "/app",
                        optional_writer_names=controller_mod.CARGO_OPTIONAL_WRITERS,
                        required_rustup_writer_names=("cargo", "rustc"),
                        optional_rustup_writer_names=("rust-lld",))
                registered = set(identities_resolved)
                self.assertEqual(registered, {identities[path] for path in paths[:3]})
                self.assertEqual(identities[rustc] in registered, override == "registered")
                # Model the kernel's identity comparison at the summary boundary.
                foreign = override != "registered"
                record = k.mutate("src/target", producer=not foreign, directory=True)
                if not complete:
                    record["flags"] &= ~controller_mod.EVIDENCE_COMPLETE
                end = c.observe_tool_end("override", exit_code == 0)
                self.assertEqual(bool(end["candidates"]), admitted)
                self.assertEqual([(item["operation"], item["path"]) for item in c.pending_delta()],
                                 [("add", "src/target")] if admitted else [])
                self.assertEqual(c.roots["src/target"].tainted, foreign or old_taint)


    def test_unresolved_scope_cannot_authorize_sidecar_candidate(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            self.bind_evidence(c)
            c.ensure_mount_session = lambda _mount, **_kwargs: True
            c.observe_tool_start(
                "make-unscoped", "exec",
                {"command": "make -C /app/build", "workdir": "/app"},
                "/mnt/overlay/repo", "/app",
            )
            result = c.observe_end(
                "make-unscoped", 0,
                [self.evidence({"path": "build", "root_id": 7, "summary_seq": 1, "flags": 192})],
            )
            self.assertEqual(result["candidates"], [])

    def test_acknowledges_policy_and_cursor_separately(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.consume_summaries([self.evidence({"path": "build", "root_id": 4, "summary_seq": 3, "flags": 1})])
            c.roots["build"].policy_dirty = True
            c.roots["build"].desired_owner = "sidecar"
            c.acknowledge(9, ["build"], 3)
            self.assertEqual(c.epoch, 9)
            self.assertEqual(c.confirmed_cursor, 3)
            self.assertFalse(c.roots["build"].policy_dirty)

    def test_acknowledge_writes_generation_routing_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c.epoch = 4
            c.cursor = 7
            c.confirmed_cursor = 3
            c._committed_routes["build"] = {
                "operation": "add",
                "owner": "sidecar",
                "path": "build",
                "request_id": "00000000000000a1",
                "scope": "subtree",
            }
            c.roots["build"] = controller_mod.RootState(
                path="build", physical_owner="sidecar",
                desired_owner="sidecar",
            )

            c.acknowledge(4, [], 7, generation=12)

            manifest_path = Path(td) / "generations" / "12.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest, {
                "v": 3,
                "observation_epoch": 0,
                "health_seq": 0,
                "admission_disabled": False,
                "generation": 12,
                "session_id": 91,
                "policy_epoch": 4,
                "confirmed_cursor": 7,
                "committed_routes": [{
                    "operation": "add",
                    "owner": "sidecar",
                    "path": "build",
                    "request_id": "00000000000000a1",
                    "scope": "subtree",
                }],
            })

            recovered = controller_mod.Controller(td)
            self.assertEqual(recovered.confirmed_cursor, 7)

    def test_generation_manifest_cannot_be_replaced_with_different_routing(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c.epoch = 4
            c.acknowledge(4, [], 0, generation=12)
            before = (Path(td) / "generations" / "12.json").read_bytes()
            c._committed_routes["other"] = {
                "operation": "add",
                "owner": "sidecar",
                "path": "other",
                "request_id": "00000000000000a2",
                "scope": "subtree",
            }

            with self.assertRaisesRegex(ValueError, "generation.*different"):
                c.acknowledge(5, [], 0, generation=12)

            self.assertEqual(
                (Path(td) / "generations" / "12.json").read_bytes(), before
            )

    def test_recover_mount_installs_current_manifest_in_new_session(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c.epoch = 4
            c.cursor = 7
            c.confirmed_cursor = 7
            c._committed_routes["build"] = {
                "operation": "add",
                "owner": "sidecar",
                "path": "build",
                "request_id": "00000000000000a1",
                "scope": "subtree",
            }
            c.roots["build"] = controller_mod.RootState(
                path="build", physical_owner="sidecar",
                desired_owner="sidecar",
            )
            c._save()
            seen_manifest = {}

            def policy_call(argv, **_kwargs):
                if argv[1] == "status":
                    return mock.Mock(returncode=0, stdout=json.dumps({
                        "session_id": 92,
                        "policy_epoch": 0,
                        "nr_rules": 0,
                        "recovery_required": 0,
                    }))
                self.assertEqual(argv[1], "recover")
                self.assertEqual(argv[-4:], ["--session", "92", "--mount", "/mnt/overlay"])
                manifest_path = Path(argv[argv.index("--manifest") + 1])
                seen_manifest.update(json.loads(manifest_path.read_text(encoding="utf-8")))
                return mock.Mock(returncode=0, stdout=json.dumps({
                    "session_id": 92,
                    "policy_epoch": 5,
                    "nr_rules": 1,
                    "results": [{
                        "path": "build",
                        "result": "installed",
                        "physical_owner": "sidecar",
                    }],
                }))

            with mock.patch.object(controller_mod.subprocess, "run", side_effect=policy_call):
                result = c.recover_mount("/mnt/overlay")

            self.assertEqual(result["session_id"], 92)
            self.assertEqual(seen_manifest["epoch"], 4)
            self.assertEqual(
                [route["path"] for route in seen_manifest["committed_routes"]],
                ["build"],
            )
            self.assertEqual(c.session_id, 92)
            self.assertEqual(c.epoch, 5)
            self.assertEqual(c.cursor, 0)
            self.assertEqual(c.confirmed_cursor, 0)
            self.assertFalse(c.recovery_required)
            self.assertEqual(c.recovery_manifest()["committed_routes"], [
                c._committed_routes["build"]
            ])

            restarted = controller_mod.Controller(td)
            self.assertEqual(restarted.session_id, 92)
            self.assertEqual(restarted.epoch, 5)
            self.assertEqual(
                [route["path"] for route in restarted.recovery_manifest()["committed_routes"]],
                ["build"],
            )

    def test_routing_recovery_receipt_records_the_cli_busy_retries(self):
        cases = (({"busy_retries": 3, "busy_wait_ns": 31000000}, [3, 31000000]),
                 ({}, [None, None]),  # An older CLI reported nothing: unknown, not zero.
                 ({"busy_retries": -1, "busy_wait_ns": True}, [None, None]))
        for reported, recorded in cases:
            with self.subTest(reported=reported), tempfile.TemporaryDirectory() as td:
                c = controller_mod.Controller(td)
                c.session_id = 91
                c.epoch = 4
                c._save()

                def policy_call(argv, **_kwargs):
                    if argv[1] == "status":
                        return mock.Mock(returncode=0, stdout=json.dumps({
                            "session_id": 92, "policy_epoch": 0,
                            "nr_rules": 0, "recovery_required": 0}))
                    return mock.Mock(returncode=0, stdout=json.dumps({
                        "session_id": 92, "policy_epoch": 5, "nr_rules": 0,
                        "results": [], **reported}))

                with mock.patch.object(controller_mod.subprocess, "run", side_effect=policy_call):
                    c.recover_mount("/mnt/overlay")
                journal = [json.loads(line) for line in
                           (Path(td) / "controller.journal").read_text().splitlines()]
                receipts = [[row["busy_retries"], row["busy_wait_ns"]] for row in journal
                            if row["event"] == "routing-recovery"]
                self.assertEqual(receipts, [recorded])
                # Recording never changes the recovery itself.
                self.assertEqual((c.session_id, c.epoch), (92, 5))
                self.assertEqual(controller_mod.Controller(td).epoch, 5)

    def test_generation_recovery_ignores_routes_created_after_target(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c.epoch = 4
            c._committed_routes["build"] = {
                "operation": "add", "owner": "sidecar", "path": "build",
                "request_id": "00000000000000a1", "scope": "subtree",
            }
            c.acknowledge(4, [], 0, generation=10)
            c.epoch = 7
            c._committed_routes["later"] = {
                "operation": "add", "owner": "sidecar", "path": "later",
                "request_id": "00000000000000a2", "scope": "subtree",
            }
            c.acknowledge(7, [], 0, generation=11)
            c.begin_restore(10)
            submitted = {}

            def policy_call(argv, **_kwargs):
                if argv[1] == "status":
                    return mock.Mock(returncode=0, stdout=json.dumps({
                        "session_id": 91, "policy_epoch": 8,
                        "nr_rules": 0, "recovery_required": 0,
                    }))
                manifest_path = Path(argv[argv.index("--manifest") + 1])
                submitted.update(json.loads(manifest_path.read_text(encoding="utf-8")))
                return mock.Mock(returncode=0, stdout=json.dumps({
                    "session_id": 91, "policy_epoch": 5, "nr_rules": 1,
                    "results": [{"path": "build", "result": "absent",
                                 "physical_owner": "none"}],
                }))

            with mock.patch.object(controller_mod.subprocess, "run", side_effect=policy_call):
                c.recover_mount("/mnt/overlay", generation=10)

            self.assertEqual(
                [route["path"] for route in submitted["committed_routes"]],
                ["build"],
            )
            self.assertEqual(list(c._committed_routes), ["build"])
            self.assertNotIn("later", c.roots)

    def test_failed_recovery_keeps_controller_blocked_and_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c.epoch = 4
            c._committed_routes["build"] = {
                "operation": "add", "owner": "sidecar", "path": "build",
                "request_id": "00000000000000a1", "scope": "subtree",
            }
            c._save()
            responses = [
                mock.Mock(returncode=0, stdout=json.dumps({
                    "session_id": 92, "policy_epoch": 0,
                    "nr_rules": 0, "recovery_required": 0,
                })),
                mock.Mock(returncode=1, stdout="", stderr="conflict"),
            ]

            with mock.patch.object(controller_mod.subprocess, "run", side_effect=responses):
                with self.assertRaisesRegex(RuntimeError, "policy recovery failed"):
                    c.recover_mount("/mnt/overlay")

            self.assertEqual(c.session_id, 91)
            self.assertEqual(c.epoch, 4)
            self.assertEqual(list(c._committed_routes), ["build"])
            self.assertTrue(c.recovery_required)

    def test_recovery_commits_an_unresolved_add_found_at_destination(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=7, summary_seq=4,
                physical_owner="upper", desired_owner="sidecar",
                policy_dirty=True,
            )
            c._save()
            delta = c.pending_delta()
            c._journal_pending_delta(delta)
            responses = [
                mock.Mock(returncode=0, stdout=json.dumps({
                    "session_id": 92, "policy_epoch": 0,
                    "nr_rules": 0, "recovery_required": 0,
                })),
                mock.Mock(returncode=0, stdout=json.dumps({
                    "session_id": 92, "policy_epoch": 1, "nr_rules": 1,
                    "results": [{
                        "path": "build", "result": "destination_present",
                        "physical_owner": "sidecar",
                    }],
                })),
            ]

            with mock.patch.object(controller_mod.subprocess, "run", side_effect=responses):
                c.recover_mount("/mnt/overlay")

            self.assertEqual(c._committed_routes["build"]["owner"], "sidecar")
            self.assertEqual(c.pending_delta(), [])
            restarted = controller_mod.Controller(td)
            self.assertEqual(
                restarted._committed_routes["build"]["request_id"],
                delta[0]["request_id"],
            )

    def test_recovery_retries_an_unresolved_pin_left_at_source(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c.epoch = 4
            c._committed_routes["build"] = {
                "operation": "add", "owner": "sidecar", "path": "build",
                "request_id": "00000000000000a1", "scope": "subtree",
            }
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=7, summary_seq=9,
                physical_owner="sidecar", desired_owner="upper",
                policy_dirty=True, tainted=True,
            )
            c._save()
            delta = c.pending_delta()
            c._journal_pending_delta(delta)
            responses = [
                mock.Mock(returncode=0, stdout=json.dumps({
                    "session_id": 92, "policy_epoch": 0,
                    "nr_rules": 0, "recovery_required": 0,
                })),
                mock.Mock(returncode=0, stdout=json.dumps({
                    "session_id": 92, "policy_epoch": 5, "nr_rules": 1,
                    "results": [{
                        "path": "build", "result": "source_present",
                        "physical_owner": "sidecar",
                    }],
                })),
            ]

            with mock.patch.object(controller_mod.subprocess, "run", side_effect=responses):
                c.recover_mount("/mnt/overlay")

            retry = c.pending_delta()
            self.assertEqual([(item["operation"], item["path"]) for item in retry], [
                ("pin", "build")
            ])
            self.assertEqual(retry[0]["expected_summary_seq"], 0)
            self.assertEqual(retry[0]["expected_root_id"], 0)
            restarted = controller_mod.Controller(td)
            self.assertEqual(restarted.pending_delta()[0]["operation"], "pin")

    def test_absent_logical_pin_recovers_as_persistent_override(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td, mode="dynamic")
            c.session_id = 91
            c.roots["build/keep"] = controller_mod.RootState(
                path="build/keep", policy_dirty=True, tainted=True)
            c._save()
            delta = c.pending_delta()
            self.assertEqual(delta[0]["from_owner"], "upper")
            c._journal_pending_delta(delta)
            responses = [
                mock.Mock(returncode=0, stdout=json.dumps({
                    "session_id": 92, "policy_epoch": 0, "nr_rules": 0,
                    "recovery_required": 0})),
                mock.Mock(returncode=0, stdout=json.dumps({
                    "session_id": 92, "policy_epoch": 1, "nr_rules": 1,
                    "results": [{"path": "build/keep", "result": "absent",
                                 "physical_owner": "none"}]})),
            ]
            with mock.patch.object(controller_mod.subprocess, "run", side_effect=responses):
                c.recover_mount("/mnt/overlay")
            self.assertEqual(c._committed_routes["build/keep"]["operation"], "pin")
            self.assertEqual(c.pending_delta(), [])
            restarted = controller_mod.Controller(td, mode="dynamic")
            restarted.roots["build/keep/new"] = controller_mod.RootState(
                path="build/keep/new", desired_owner="sidecar", policy_dirty=True)
            self.assertEqual(restarted.pending_delta(), [])

    def test_restore_reset_clears_recovery_retry_pins_live_and_replayed(self):
        for save_reset in (False, True):
            with self.subTest(save_reset=save_reset), tempfile.TemporaryDirectory() as td:
                c = controller_mod.Controller(td)
                c._journal("routing-recovery", session_id=92, epoch=5,
                           generation=None, committed_routes=[], retry_pins=["old"])
                c._replayed_retry_pins = {"old"}
                if save_reset:
                    c.reset_session()
                    self.assertEqual(c._replayed_retry_pins, set())
                else:
                    c._journal("restore-reset", previous_epoch=5, epoch=0)
                restarted = controller_mod.Controller(td)
                self.assertEqual(restarted._replayed_retry_pins, set())
                self.assertEqual(restarted.roots, {})
                self.assertFalse(restarted._routing_recovery_after_state)

    def test_subtree_pin_clears_only_covered_recovery_retries(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c._replayed_retry_pins = {"build/a", "build/sub/b", "build-other/a"}
            intent = {"request_id": "0000000000000001", "operation": "pin",
                      "scope": "subtree", "path": "build", "from_owner": "sidecar",
                      "expected_summary_seq": 0, "expected_root_id": 0}
            c._remember_policy_intent(intent)
            c._remember_policy_outcome(dict(intent, result=1, owner="upper"))
            self.assertEqual(c._replayed_retry_pins, {"build-other/a"})

    def test_successful_retried_pin_clears_recovery_retry_across_restart(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 92
            c.epoch = 5
            c._committed_routes["build"] = {
                "operation": "add", "owner": "sidecar", "path": "build",
                "request_id": "00000000000000a1", "scope": "subtree",
            }
            c.roots = c._roots_for_recovered_routes(
                c._committed_routes, {"build"}
            )
            c._journal(
                "routing-recovery", session_id=92, epoch=5, generation=None,
                committed_routes=list(c._committed_routes.values()),
                retry_pins=["build"],
            )
            c._replayed_retry_pins = {"build"}
            c._save()
            delta = c.pending_delta()
            c._journal_pending_delta(delta)

            c.record_policy_outcome(6, {
                "session_id": 92, "policy_epoch": 6,
                "results": [{
                    "operation": "pin", "path": "build",
                    "request_id": delta[0]["request_id"], "result": 1,
                }],
            })

            restarted = controller_mod.Controller(td)
            self.assertEqual(restarted.pending_delta(), [])
            self.assertEqual(restarted.roots["build"].physical_owner, "upper")
            self.assertEqual(restarted._replayed_retry_pins, set())

    def test_restart_does_not_erase_foreign_taint_newer_than_accepted_add(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=7, summary_seq=1,
                physical_owner="upper", desired_owner="sidecar",
                policy_dirty=True,
            )
            c._save()
            delta = c.pending_delta()
            c._journal_pending_delta(delta)
            c.record_policy_outcome(1, {
                "policy_epoch": 1,
                "results": [{
                    "operation": "add", "path": "build",
                    "request_id": delta[0]["request_id"], "result": 1,
                }],
            })
            c.consume_summaries([self.evidence({
                "path": "build", "root_id": 7, "summary_seq": 2,
                "flags": controller_mod.SUMMARY_FOREIGN,
                "physical_owner": 2,
            })])

            restarted = controller_mod.Controller(td)

            self.assertTrue(restarted.roots["build"].tainted)
            self.assertEqual(restarted.roots["build"].desired_owner, "upper")
            self.assertEqual(
                [(item["operation"], item["path"])
                 for item in restarted.pending_delta()],
                [("pin", "build")],
            )

    def test_corrupt_generation_manifest_is_rejected_without_kernel_call(self):
        with tempfile.TemporaryDirectory() as td:
            generations = Path(td) / "generations"
            generations.mkdir()
            (generations / "8.json").write_text(
                '{"v":1,"generation":8', encoding="utf-8"
            )
            c = controller_mod.Controller(td)

            with mock.patch.object(controller_mod.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "generation manifest"):
                    c.begin_restore(8)

            run.assert_not_called()

    def test_restore_begin_returns_target_routes_including_empty_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c.epoch = 4
            c.acknowledge(4, [], 0, generation=8)
            route = {"operation": "add", "owner": "sidecar", "scope": "file",
                     "path": "x", "request_id": "0000000000000001"}
            c._committed_routes = {"x": route}
            c.acknowledge(4, [], 0, generation=9)
            for _ in range(2):
                self.assertEqual(c.begin_restore(8)["committed_routes"], [])
            self.assertEqual(c._committed_routes["x"], route)
            restarted = controller_mod.Controller(td)
            self.assertEqual(restarted.begin_restore(8)["committed_routes"], [])
            self.assertEqual(restarted._generation_recovery_manifest(9)["committed_routes"], [route])

    def test_restore_intent_survives_restart_and_blocks_normal_recovery(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c.epoch = 4
            c.acknowledge(4, [], 0, generation=8)

            c.begin_restore(8)
            restarted = controller_mod.Controller(td)

            self.assertEqual(restarted.pending_restore_generation, 8)
            self.assertTrue(restarted.recovery_required)
            with mock.patch.object(controller_mod.subprocess, "run") as run:
                with self.assertRaisesRegex(RuntimeError, "restore.*pending"):
                    restarted.recover_mount("/mnt/overlay")
            run.assert_not_called()

    def test_restore_intent_is_idempotent_but_rejects_another_generation(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c.epoch = 4
            c.acknowledge(4, [], 0, generation=8)
            c.acknowledge(4, [], 0, generation=9)

            c.begin_restore(8)
            c.begin_restore(8)
            with self.assertRaisesRegex(ValueError, "another generation"):
                c.begin_restore(9)

    def test_generation_recovery_requires_matching_restore_intent(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.session_id = 91
            c.epoch = 4
            c.acknowledge(4, [], 0, generation=8)

            with mock.patch.object(controller_mod.subprocess, "run") as run:
                with self.assertRaisesRegex(RuntimeError, "restore intent"):
                    c.recover_mount("/mnt/overlay", generation=8)

            run.assert_not_called()

    def test_acknowledge_cannot_move_policy_epoch_backwards(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.epoch = 12

            c.acknowledge(9, [], None)

            self.assertEqual(c.epoch, 12)

    def test_pending_delta_drops_only_redundant_descendant_rule(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            for path in ("build", "build/obj"):
                c.roots[path] = controller_mod.RootState(
                    path=path, summary_seq=1, policy_dirty=True,
                    desired_owner="sidecar",
                )
            self.assertEqual([item["path"] for item in c.pending_delta()], ["build"])

    def test_pending_delta_keeps_sibling_exact_files_until_subtree_is_proven(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            for path in ("build/a.o", "build/b.o"):
                c.roots[path] = controller_mod.RootState(
                    path=path, scope="file", summary_seq=1,
                    policy_dirty=True, desired_owner="sidecar",
                )

            self.assertEqual(
                [(item["path"], item["scope"]) for item in c.pending_delta()],
                [("build/a.o", "file"), ("build/b.o", "file")],
            )

            c.roots["build"] = controller_mod.RootState(
                path="build", scope="subtree", summary_seq=2,
                policy_dirty=True, desired_owner="sidecar",
            )
            self.assertEqual(
                [(item["path"], item["scope"]) for item in c.pending_delta()],
                [("build", "subtree")],
            )

    def test_foreign_write_pins_admitted_exact_file(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build/a.o"] = controller_mod.RootState(
                path="build/a.o", scope="file", root_id=11, summary_seq=8,
                physical_owner="sidecar", desired_owner="sidecar",
            )

            c.consume_summaries([self.evidence({
                "path": "build/a.o", "root_id": 11,
                "summary_seq": 9, "type": 1, "flags": controller_mod.SUMMARY_FOREIGN,
                "physical_owner": "sidecar",
            })])

            self.assertEqual(
                [(item["operation"], item["scope"], item["path"])
                 for item in c.pending_delta()],
                [("pin", "file", "build/a.o")],
            )

    def test_pending_delta_request_id_includes_each_operation(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build", summary_seq=3, policy_dirty=True,
                desired_owner="sidecar",
            )
            c.roots["logs"] = controller_mod.RootState(
                path="logs", summary_seq=4, policy_dirty=True,
                desired_owner="upper",
            )
            deltas = {item["path"]: item for item in c.pending_delta()}
            self.assertEqual(deltas["build"]["operation"], "add")
            self.assertEqual(deltas["logs"]["operation"], "pin")
            self.assertEqual(
                deltas["build"]["request_id"],
                hashlib.sha256(b"build:subtree:3:add").hexdigest()[:16],
            )
            self.assertEqual(
                deltas["logs"]["request_id"],
                hashlib.sha256(b"logs:subtree:4:pin").hexdigest()[:16],
            )

    def test_nested_pin_preserves_containing_sidecar_root(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=11, summary_seq=8,
                physical_owner="sidecar", desired_owner="sidecar",
                policy_dirty=False,
            )
            c.roots["build/keep"] = controller_mod.RootState(
                path="build/keep", root_id=12, summary_seq=9,
                physical_owner="sidecar", desired_owner="upper",
                policy_dirty=True, tainted=True,
            )

            deltas = c.pending_delta()

            self.assertEqual(
                [(item["operation"], item["path"]) for item in deltas],
                [("pin", "build/keep")],
            )
            self.assertEqual(deltas[0]["expected_root_id"], 12)

    def test_parent_add_outcome_does_not_erase_pending_child_pin(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td, mode="dynamic")
            c.session_id = 91
            c.roots["build"] = controller_mod.RootState(
                path="build", desired_owner="sidecar", policy_dirty=True)
            c.roots["build/keep"] = controller_mod.RootState(
                path="build/keep", physical_owner="sidecar",
                desired_owner="upper", policy_dirty=True, tainted=True)
            delta = c.pending_delta()
            self.assertEqual([(d["operation"], d["path"]) for d in delta],
                             [("pin", "build/keep"), ("add", "build")])
            c._journal_pending_delta(delta)
            add = next(item for item in delta if item["operation"] == "add")
            c.record_policy_outcome(1, {"session_id": 91, "policy_epoch": 1,
                "results": [{**add, "result": 1}]})
            self.assertEqual(c.roots["build"].physical_owner, "sidecar")
            self.assertTrue(c.roots["build/keep"].policy_dirty)
            self.assertEqual(c.roots["build/keep"].desired_owner, "upper")
            reloaded = controller_mod.Controller(td, mode="dynamic")
            self.assertEqual([(d["operation"], d["path"]) for d in reloaded.pending_delta()],
                             [("pin", "build/keep")])

    def test_definite_add_refusal_at_initial_epoch_remains_persistent(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td, mode="dynamic")
            c.session_id = 91
            c.roots["build"] = controller_mod.RootState(
                path="build", desired_owner="sidecar", policy_dirty=True)
            delta = c.pending_delta()
            c._journal_pending_delta(delta)
            c.record_policy_outcome(0, {"session_id": 91, "policy_epoch": 0,
                "results": [{**delta[0], "result": 2}]})
            self.assertEqual(c.pending_delta(), [])
            self.assertEqual(c.roots["build"].physical_owner, "upper")
            self.assertEqual(c.roots["build"].desired_owner, "upper")
            c.acknowledge(0, [], 0, 1)
            reloaded = controller_mod.Controller(td, mode="dynamic")
            self.assertEqual(reloaded.pending_delta(), [])
            self.assertTrue(reloaded.recovery_manifest()["complete"])

    def test_acknowledging_child_pin_preserves_parent_sidecar(self):
        with tempfile.TemporaryDirectory() as td:
            c = controller_mod.Controller(td)
            c.roots["build"] = controller_mod.RootState(
                path="build", root_id=11, summary_seq=8,
                physical_owner="sidecar", desired_owner="sidecar",
            )
            c.roots["build/keep"] = controller_mod.RootState(
                path="build/keep", root_id=12, summary_seq=9,
                physical_owner="sidecar", desired_owner="upper",
                policy_dirty=True, tainted=True,
            )
            c.acknowledge(4, ["build/keep"], 0)

            self.assertFalse(c.roots["build"].policy_dirty)
            self.assertEqual(c.roots["build"].physical_owner, "sidecar")
            self.assertFalse(c.roots["build/keep"].policy_dirty)
            self.assertEqual(c.roots["build/keep"].physical_owner, "upper")
            self.assertEqual(c.pending_delta(), [])


class StandaloneRustToolchainTests(unittest.TestCase):
    """cargo and rustc installed without rustup (W4a ripgrep: rust-1.88.0 from
    static.rust-lang.org, install.sh --prefix=/opt/rust). The cargo family used
    to require rustup toolchains and registered nothing here."""

    def layout(self, root: Path, *, prefix="/opt/rust", components=("rustc", "cargo"),
               manifests=None, same_inode=False, script_rustc=False, proxy=False, rust_lld=True):
        container_root = root / "proc" / "123" / "root"
        bin_dir = container_root.joinpath(*Path(prefix).parts[1:], "bin")
        bin_dir.mkdir(parents=True)
        rustlib = bin_dir.parent / "lib" / "rustlib"
        rustlib.mkdir(parents=True)
        system_bin = container_root / "usr" / "bin"
        system_bin.mkdir(parents=True)
        cc = system_bin / "cc"
        cc.write_bytes(b"\x7fELF cc")
        cc.chmod(0o755)
        if proxy:
            rustup = system_bin / "rustup"
            rustup.write_bytes(b"\x7fELF rustup")
            rustup.chmod(0o755)
            for name in ("cargo", "rustc"):
                (bin_dir / name).symlink_to("/usr/bin/rustup")
        else:
            cargo = bin_dir / "cargo"
            cargo.write_bytes(b"\x7fELF cargo")
            cargo.chmod(0o755)
            if same_inode:
                os.link(cargo, bin_dir / "rustc")
            else:
                rustc = bin_dir / "rustc"
                rustc.write_bytes(b"#!/bin/sh\n" if script_rustc else b"\x7fELF rustc")
                rustc.chmod(0o755)
        (rustlib / "components").write_text("".join(c + "\n" for c in components))
        if manifests is None:
            # install.sh writes each installed file with its absolute path.
            manifests = {"rustc": f"file:{prefix}/bin/rustc\nfile:{prefix}/bin/rustdoc\n",
                         "cargo": f"file:{prefix}/bin/cargo\n"}
        for component, text in manifests.items():
            (rustlib / ("manifest-" + component)).write_text(text)
        if rust_lld:
            lld = rustlib / "x86_64-unknown-linux-gnu" / "bin" / "rust-lld"
            lld.parent.mkdir(parents=True)
            lld.write_bytes(b"\x7fELF lld")
            lld.chmod(0o755)
        return container_root

    def resolve(self, root: Path, path=("/opt/rust/bin", "/usr/bin"), mounts=(), env=()):
        result = mock.Mock(returncode=0, stderr="", stdout=json.dumps([{
            "Id": "sandbox-id", "State": {"Pid": 123},
            "Config": {"Env": ["PATH=" + ":".join(path), *env]},
            "HostConfig": {"ReadonlyRootfs": True, "Tmpfs": {}},
            "Mounts": [{"Destination": m, "RW": False} for m in mounts],
        }]))
        with mock.patch.object(controller_mod.subprocess, "run", return_value=result):
            c = controller_mod.Controller(root / "state", proc_root=root / "proc")
            return c.resolve_writer_identities(
                "sandbox", ("cargo", "rustc"), "/app", optional_writer_names=("cc",),
                required_rustup_writer_names=("cargo", "rustc"),
                optional_rustup_writer_names=("rust-lld",))

    @staticmethod
    def identity(path: Path):
        st = path.stat()
        return (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)

    def test_an_installer_toolchain_registers_cargo_rustc_and_rust_lld(self):
        with tempfile.TemporaryDirectory() as td:
            container_root = self.layout(Path(td))
            expected = sorted({self.identity(container_root / "opt/rust/bin" / n) for n in ("cargo", "rustc")} |
                              {self.identity(container_root / "usr/bin/cc"),
                               self.identity(container_root / "opt/rust/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld")})
            self.assertEqual(self.resolve(Path(td)), expected)

    def test_the_installer_records_must_list_both_binaries(self):
        cases = (dict(manifests={"rustc": "file:/opt/rust/bin/rustc\n"}),  # no manifest-cargo
                 dict(manifests={"rustc": "file:/opt/rust/bin/rustdoc\n", "cargo": "file:/opt/rust/bin/cargo\n"}),  # rustc not listed
                 dict(manifests={"rustc": "file:/usr/local/bin/rustc\n", "cargo": "file:/opt/rust/bin/cargo\n"}),  # another prefix's rustc
                 dict(components=("cargo",)))  # component rustc not installed
        with tempfile.TemporaryDirectory() as td:
            self.layout(Path(td) / "ok")
            self.assertIsNotNone(self.resolve(Path(td) / "ok"))
            for index, case in enumerate(cases):
                with self.subTest(case=case):
                    self.layout(Path(td) / str(index), **case)
                    self.assertIsNone(self.resolve(Path(td) / str(index)))

    def test_a_rustup_proxy_one_binary_or_a_script_is_not_a_toolchain(self):
        with tempfile.TemporaryDirectory() as td:
            self.layout(Path(td) / "ok")
            self.assertIsNotNone(self.resolve(Path(td) / "ok"))
            for index, case in enumerate((dict(proxy=True), dict(same_inode=True), dict(script_rustc=True))):
                with self.subTest(case=case):
                    self.layout(Path(td) / str(index), **case)
                    self.assertIsNone(self.resolve(Path(td) / str(index)))

    def test_a_toolchain_in_the_workspace_or_a_mount_is_refused_and_an_explicit_rustup_home_must_exist(self):
        with tempfile.TemporaryDirectory() as td:
            self.layout(Path(td) / "ok")
            self.assertIsNotNone(self.resolve(Path(td) / "ok"))
            self.layout(Path(td) / "app", prefix="/app/rust")
            self.assertIsNone(self.resolve(Path(td) / "app", path=("/app/rust/bin", "/usr/bin")))
            self.layout(Path(td) / "mount")
            self.assertIsNone(self.resolve(Path(td) / "mount", mounts=("/opt",)))
            self.layout(Path(td) / "explicit")
            self.assertIsNone(self.resolve(Path(td) / "explicit", env=("RUSTUP_HOME=/root/.rustup",)))

    def test_a_dpkg_listed_toolchain_registers_and_needs_both_lists(self):
        with tempfile.TemporaryDirectory() as td:
            def layout(root, lists):
                container_root = root / "proc" / "123" / "root"
                usr_bin = container_root / "usr" / "bin"
                usr_bin.mkdir(parents=True)
                for name in ("cargo", "rustc", "cc"):
                    (usr_bin / name).write_bytes(b"\x7fELF " + name.encode())
                    (usr_bin / name).chmod(0o755)
                info = container_root / "var" / "lib" / "dpkg" / "info"
                info.mkdir(parents=True)
                for package, paths in lists.items():
                    (info / (package + ".list")).write_text("".join(p + "\n" for p in paths))
                return container_root
            container_root = layout(Path(td) / "ok", {"cargo": ["/usr/bin/cargo"], "rustc:amd64": ["/usr/bin/rustc"]})
            self.assertEqual(self.resolve(Path(td) / "ok", path=("/usr/bin",)),
                             sorted({self.identity(container_root / "usr/bin" / n) for n in ("cargo", "rustc", "cc")}))
            self.assertEqual(controller_mod.Controller.executable_provenance(container_root, "/usr/bin/rustc"),
                             ("dpkg", "rustc:amd64"))
            layout(Path(td) / "one", {"cargo": ["/usr/bin/cargo"]})
            self.assertIsNone(self.resolve(Path(td) / "one", path=("/usr/bin",)))

    def test_provenance_names_the_installer_component_and_follows_no_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            container_root = self.layout(Path(td))
            provenance = controller_mod.Controller.executable_provenance
            self.assertEqual(provenance(container_root, "/opt/rust/bin/rustc"), ("rust-installer", "rustc"))
            self.assertEqual(provenance(container_root, "/opt/rust/bin/cargo"), ("rust-installer", "cargo"))
            self.assertIsNone(provenance(container_root, "/usr/bin/cc"))
            # rustup's toolchains list their files relative to the toolchain.
            (container_root / "opt/rust/lib/rustlib/manifest-cargo").write_text("file:bin/cargo\n")
            self.assertEqual(provenance(container_root, "/opt/rust/bin/cargo"), ("rust-installer", "cargo"))
            manifest = container_root / "opt/rust/lib/rustlib/manifest-rustc"
            manifest.rename(manifest.with_name("elsewhere"))
            manifest.symlink_to("elsewhere")
            self.assertIsNone(provenance(container_root, "/opt/rust/bin/rustc"))


class RouteReplacementTests(unittest.TestCase):
    """C2: a full table hands a route to a candidate worth more (online
    replacement), a dead route is evicted, and EVICT outcomes update the
    routes. Every EVICT is committed before the first ADD."""

    evidence = AgentFSSidecarControllerTests.evidence
    bind_evidence = AgentFSSidecarControllerTests.bind_evidence
    begin_evidence = AgentFSSidecarControllerTests.begin_evidence
    BORN = controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_COMPLETE

    def full_table(self, root: Path, *, routes=controller_mod.MAX_ROUTES, size=16384, ewma=1686.0, dev=0.0):
        """A controller whose table holds `routes` cold exact ADD routes."""
        mount = root / "mnt"
        (mount / "build").mkdir(parents=True)
        c = controller_mod.Controller(root / "state")
        c._mount = str(mount)
        c._evict_supported = True  # a K1 kernel (CAP_EVICT)
        for index in range(routes):
            path = f"build/cold{index:03}.o"
            (mount / path).write_bytes(b"c" * size)
            self.route(c, path, root_id=1000 + index, ewma=ewma, route_dev=dev)
        return c, mount

    @staticmethod
    def route(c, path, *, scope="file", operation="add", root_id=1, ewma=0.0, **state):
        c._committed_routes[path] = {
            "operation": operation, "owner": "sidecar" if operation == "add" else "upper",
            "path": path, "request_id": f"r-{root_id}", "scope": scope}
        owner = "sidecar" if operation == "add" else "upper"
        c.roots[path] = controller_mod.RootState(
            path=path, scope=scope, root_id=root_id, summary_seq=1, presence=1,
            physical_owner=owner, desired_owner=owner, route_ewma=ewma, **state)

    def end_tool(self, c, records, call="build", scope=1):
        """One tool end whose kernel records are `records` [(path, type, extra)]."""
        self.begin_evidence(c, call, scope)
        result = c.observe_end(call, 0, [self.evidence(dict(
            {"path": path, "root_id": 5000 + index, "summary_seq": 5000 + index,
             "flags": self.BORN, "type": kind}, **extra))
            for index, (path, kind, extra) in enumerate(records, 1)])
        decision = [json.loads(line) for line in c.journal_file.read_text().splitlines()
                    if json.loads(line).get("event") == "evidence-decision"][-1]
        return [item["path"] for item in result["candidates"]], decision["evictions"]

    def commit(self, c, results, epoch):
        """Journal the delta and record the kernel's codes, by path."""
        delta = c.pending_delta()
        c._journal_pending_delta(delta)
        c.record_policy_outcome(epoch, {"session_id": c.session_id, "policy_epoch": epoch, "results": [
            {"operation": item["operation"], "path": item["path"],
             "request_id": item["request_id"], "result": results[item["path"]]}
            for item in delta if item["path"] in results]})
        return delta

    def test_a_large_candidate_evicts_the_route_worth_least_and_its_evict_comes_first(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td))
            # cold000 was rewritten more recently than the rest: it is worth keeping.
            c.roots["build/cold000.o"].route_ewma = 100000.0
            (mount / "build/hot.o").write_bytes(b"h" * (1028 << 10))
            (mount / "build/small.o").write_bytes(b"s" * 4096)
            (mount / "build/empty.o").write_bytes(b"")
            candidates, evictions = self.end_tool(c, [
                ("build/hot.o", 1, {}), ("build/small.o", 1, {}), ("build/empty.o", 1, {})])
            self.assertEqual(candidates, ["build/hot.o"])
            self.assertEqual([(e["path"], e["reason"], e["for"]) for e in evictions],
                             [("build/cold001.o", "replaced", "build/hot.o")])
            # loss = (EWMA + 2 deviations) x 10 + its 16 KiB, value = 1028 KiB + the siblings' bound x 10
            victim = c.roots["build/cold001.o"]
            self.assertEqual(evictions[0]["loss"], int((victim.route_ewma + 2 * victim.route_dev) * 10 + 16384))
            self.assertGreater(evictions[0]["value"], 1028 << 10)
            delta = c.pending_delta()
            self.assertEqual([(d["operation"], d["path"]) for d in delta],
                             [("evict", "build/cold001.o"), ("add", "build/hot.o")])
            self.assertEqual((delta[0]["expected_summary_seq"], delta[0]["expected_root_id"]), (0, 0))

    def test_a_candidate_worth_less_than_every_route_keeps_waiting(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), ewma=50000.0)
            (mount / "build/mid.o").write_bytes(b"m" * (64 << 10))
            candidates, evictions = self.end_tool(c, [("build/mid.o", 1, {})])
            self.assertEqual((candidates, evictions), ([], []))
            self.assertFalse(any(d["operation"] == "evict" for d in c.pending_delta()))

    @staticmethod
    def rewritten(c, prefix="build/"):
        """Records that rewrite every committed route under `prefix` in this tool."""
        return [(path, 1, {"root_id": c.roots[path].root_id, "physical_owner": 2})
                for path in sorted(c._committed_routes) if path.startswith(prefix)]

    def test_a_steady_candidate_larger_than_a_steady_route_takes_it(self):
        # Every route and sibling rewrites its 16 KiB at each save (mean 16 KiB,
        # no deviation): a candidate holding more bytes now is worth more over
        # any horizon. C2's margin (twice the rate) kept it waiting.
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), ewma=16384.0)
            (mount / "build/mid.o").write_bytes(b"m" * (64 << 10))
            candidates, evictions = self.end_tool(c, self.rewritten(c) + [("build/mid.o", 1, {})])
            self.assertEqual((candidates, [e["path"] for e in evictions]), (["build/mid.o"], ["build/cold000.o"]))
            steady = c.roots["build/cold001.o"]
            self.assertAlmostEqual(steady.route_ewma, 16384.0)
            self.assertAlmostEqual(steady.route_dev, 0.0)
            self.assertEqual((evictions[0]["loss"], evictions[0]["value"]),
                             (int(steady.route_ewma * 10 + 16384), int((64 << 10) + steady.route_ewma * 10)))

    def test_a_new_name_after_a_burst_its_siblings_shared_takes_no_peer_route(self):
        # The ping-pong C2 made on git: a rebuild rewrote every object once, so
        # each route's mean and deviation are both 0.3 x 64 KiB; one route has
        # been idle since. A new object of the same size credited with the
        # siblings' burst rate took the idle peer's route, which its next
        # rebuild took back. Lowered by two deviations the burst credits nothing.
        with tempfile.TemporaryDirectory() as td:
            burst = 0.3 * 65536
            c, mount = self.full_table(Path(td), size=65536, ewma=burst, dev=burst)
            c.roots["build/cold000.o"].route_ewma = c.roots["build/cold000.o"].route_dev = 500.0
            (mount / "build/peer.o").write_bytes(b"p" * 65536)
            self.assertEqual(self.end_tool(c, [("build/peer.o", 1, {})]), ([], []))
            # A candidate larger than the idle route's bound still takes it.
            (mount / "build/big.o").write_bytes(b"b" * (128 << 10))
            candidates, evictions = self.end_tool(c, [("build/big.o", 1, {})], "big", 1)
            self.assertEqual((candidates, [e["path"] for e in evictions]), (["build/big.o"], ["build/cold000.o"]))
            self.assertEqual(evictions[0]["value"], 128 << 10)

    def test_a_candidate_whose_siblings_rewrite_steadily_keeps_their_rate(self):
        # Siblings that rewrite their 16 KiB at each save credit a new name with
        # that rate: it takes an idle route elsewhere that holds more bytes than
        # it does now. Its bytes alone (no prior) would not.
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), routes=controller_mod.MAX_ROUTES - 1, ewma=16384.0)
            (mount / "other").mkdir()
            (mount / "other/log.dat").write_bytes(b"l" * (128 << 10))
            self.route(c, "other/log.dat", root_id=999, ewma=2000.0)
            (mount / "build/new.o").write_bytes(b"n" * (64 << 10))
            candidates, evictions = self.end_tool(c, self.rewritten(c) + [("build/new.o", 1, {})])
            self.assertEqual((candidates, [e["path"] for e in evictions]), (["build/new.o"], ["other/log.dat"]))
            idle, steady = c.roots["other/log.dat"], c.roots["build/cold000.o"]
            self.assertEqual((evictions[0]["loss"], evictions[0]["value"]),
                             (int((idle.route_ewma + 2 * idle.route_dev) * 10 + (128 << 10)),
                              int((64 << 10) + (steady.route_ewma - 2 * steady.route_dev) * 10)))
            self.assertLess(64 << 10, evictions[0]["loss"])  # its bytes alone would not

    def test_pin_tainted_dirty_and_parent_subtree_routes_are_never_victims(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), routes=123, ewma=90000.0)
            (mount / "pinned").mkdir()
            (mount / "tainted.o").write_bytes(b"t")
            (mount / "dirty.o").write_bytes(b"d")
            (mount / "out/inner").mkdir(parents=True)
            self.route(c, "pinned", scope="subtree", operation="pin", root_id=1)
            self.route(c, "tainted.o", root_id=2, tainted=True)
            self.route(c, "dirty.o", root_id=3, policy_dirty=True)
            self.route(c, "out", scope="subtree", root_id=4)
            self.route(c, "out/inner", scope="subtree", operation="pin", root_id=5)
            self.assertEqual(len(c._committed_routes), controller_mod.MAX_ROUTES)
            (mount / "build/hot.o").write_bytes(b"h" * (8 << 20))
            candidates, evictions = self.end_tool(c, [("build/hot.o", 1, {})])
            # Only the cold routes, worth 90 KB x 10 each, could go; the cheaper
            # PIN, tainted, dirty and parent routes stay.
            self.assertEqual([e["path"] for e in evictions], ["build/cold000.o"])

    def test_a_small_or_empty_candidate_never_evicts(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), ewma=0.0, size=4096)
            (mount / "build/eight.o").write_bytes(b"e" * 8192)
            (mount / "build/empty.o").write_bytes(b"")
            self.assertEqual(self.end_tool(c, [("build/eight.o", 1, {}), ("build/empty.o", 1, {})]), ([], []))

    def test_a_dead_route_is_evicted_and_frees_its_route_in_the_same_save(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td))
            (mount / "build/cold005.o").unlink()            # gone, and the kernel says absent
            c.roots["build/cold005.o"].presence = controller_mod.PRESENCE_ABSENT
            (mount / "build/cold006.o").unlink()            # gone, but no kernel evidence yet
            c.roots["build/cold007.o"].presence = controller_mod.PRESENCE_ABSENT  # absent, then recreated
            (mount / "build/hot.o").write_bytes(b"h" * (1 << 20))
            candidates, evictions = self.end_tool(c, [("build/hot.o", 1, {})])
            self.assertEqual(candidates, ["build/hot.o"])
            self.assertEqual([(e["path"], e["reason"]) for e in evictions], [("build/cold005.o", "dead")])
            self.assertEqual([(d["operation"], d["path"]) for d in c.pending_delta()],
                             [("evict", "build/cold005.o"), ("add", "build/hot.o")])

    def test_without_the_evict_capability_no_route_is_freed_or_replaced(self):
        # An older kernel (no CAP_EVICT) never sees op 5: C2 falls back to C1.
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td))
            c._evict_supported = False
            (mount / "build/cold005.o").unlink()
            c.roots["build/cold005.o"].presence = controller_mod.PRESENCE_ABSENT
            (mount / "build/hot.o").write_bytes(b"h" * (1 << 20))
            self.assertEqual(self.end_tool(c, [("build/hot.o", 1, {})]), ([], []))
            self.assertFalse(any(d["operation"] == "evict" for d in c.pending_delta()))
            # ensure_evidence takes the bit from the kernel's capabilities.
            for capabilities, supported in ((255, False), (255 | controller_mod.CAP_EVICT, True)):
                kernel = self.bind_evidence(c).call

                def call(args, *rest, **kwargs):
                    result = kernel(args, *rest, **kwargs)
                    if args[0] == "caps":
                        result["capabilities"] = capabilities
                    return result
                c._evidence_call = call
                c.ensure_evidence(str(mount))
                self.assertIs(c._evict_supported, supported)

    def test_every_commit_result_code_of_an_evict(self):
        # 1 ACCEPTED and 7 ACCEPTED_MASKED remove the route; 2, 3, 4 and 5 leave
        # it, and a refused dead route is tried again at the next tool end.
        for code, effective in ((1, True), (7, True), (2, False), (3, False), (4, False), (5, False)):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as td:
                c, mount = self.full_table(Path(td), routes=3)
                (mount / "build/cold001.o").unlink()
                c.roots["build/cold001.o"].presence = controller_mod.PRESENCE_ABSENT
                self.assertEqual(self.end_tool(c, [])[1], [{"path": "build/cold001.o", "reason": "dead"}])
                c.telemetry["tool_end_count"] = 10
                self.commit(c, {"build/cold001.o": code}, 2)
                state = c.roots["build/cold001.o"]
                self.assertEqual("build/cold001.o" in c._committed_routes, not effective)
                self.assertEqual(state.evict, "")
                self.assertEqual((state.physical_owner, state.desired_owner),
                                 ("upper", "upper") if effective else ("sidecar", "sidecar"))
                if not effective:
                    self.assertEqual(self.end_tool(c, [], "again", 2)[1],
                                     [{"path": "build/cold001.o", "reason": "dead"}])
                self.assertEqual("build/cold001.o" in {r["path"] for r in c.recovery_manifest()["committed_routes"]},
                                 not effective)

    def test_a_code_its_operation_cannot_return_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), routes=2)
            (mount / "build/cold000.o").unlink()
            c.roots["build/cold000.o"].presence = controller_mod.PRESENCE_ABSENT
            (mount / "build/new.o").write_bytes(b"n" * 65536)
            self.end_tool(c, [("build/new.o", 1, {})])
            for path, code in (("build/cold000.o", 6), ("build/new.o", 7), ("build/new.o", 3)):
                with self.subTest(path=path, code=code), self.assertRaisesRegex(ValueError, "not one its operation"):
                    self.commit(c, {path: code}, 2)

    def test_an_evicted_name_needs_only_a_new_birth(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td))
            (mount / "build/hot.o").write_bytes(b"h" * (1 << 20))
            _, evictions = self.end_tool(c, [("build/hot.o", 1, {})])
            victim = evictions[0]["path"]
            self.commit(c, {victim: 1, "build/hot.o": 1}, 2)
            self.assertNotIn(victim, c._committed_routes)
            self.assertIn("build/hot.o", c._committed_routes)
            self.assertEqual((c.roots[victim].route_ewma, c.roots[victim].route_dev), (0.0, 0.0))
            c._committed_routes.pop("build/cold100.o")
            root_id = c.roots[victim].root_id

            def reborn(scope, birth):
                return [(victim, 1, {"root_id": root_id, "summary_seq": 6000 + scope,
                                     "birth_scope": birth, "last_producer_scope": scope})]
            # An old birth is no evidence; the next new one is, with no cooldown.
            self.assertEqual(self.end_tool(c, reborn(2, 1), "stale", 2)[0], [])
            self.assertEqual(self.end_tool(c, reborn(3, 3), "fresh", 3)[0], [victim])

    def valid_request_ids(self, c):
        for number, route in enumerate(c._committed_routes.values()):
            route["request_id"] = "%016x" % (0xa000 + number)

    def test_route_statistics_survive_the_checkpoint_boundary(self):
        # Each save's boundary rebuilds the roots, and the kernel's records fill
        # them again. They hold no replacement statistics: without carrying them
        # every save started from zero, and k and the horizon changed nothing.
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), routes=4, ewma=1000.0, dev=500.0)
            self.valid_request_ids(c)
            self.end_tool(c, [("build/cold000.o", 1, {"root_id": 1000, "physical_owner": 2})])
            rewritten, idle = c.roots["build/cold000.o"], c.roots["build/cold001.o"]
            means = rewritten.route_ewma, idle.route_ewma
            deviations = rewritten.route_dev, idle.route_dev
            self.assertAlmostEqual(means[0], 0.3 * 16384 + 0.7 * 1000.0)
            self.assertAlmostEqual(means[1], 700.0)
            c.acknowledge(c.epoch, [], c.cursor, generation=1)
            self.assertIsNot(c.roots["build/cold000.o"], rewritten)  # the boundary rebuilt them
            self.assertEqual((c.roots["build/cold000.o"].route_ewma, c.roots["build/cold001.o"].route_ewma), means)
            self.assertEqual((c.roots["build/cold000.o"].route_dev, c.roots["build/cold001.o"].route_dev), deviations)
            # So an idle route decays over saves instead of restarting from zero,
            self.end_tool(c, [], "next", 1)
            self.assertAlmostEqual(c.roots["build/cold001.o"].route_ewma, 490.0)
            # and a restarted owner reads them back from its snapshot.
            self.assertAlmostEqual(controller_mod.Controller(c.state_dir).roots["build/cold001.o"].route_ewma, 490.0)

    def test_only_a_route_that_is_still_an_add_keeps_its_statistics(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), routes=4, ewma=1000.0, dev=500.0)
            self.valid_request_ids(c)
            c._committed_routes["build/cold001.o"]["operation"] = "pin"
            c._committed_routes["build/cold001.o"]["owner"] = "upper"
            del c._committed_routes["build/cold002.o"]
            self.end_tool(c, [])
            c.acknowledge(c.epoch, [], c.cursor, generation=1)
            self.assertAlmostEqual(c.roots["build/cold000.o"].route_ewma, 700.0)
            self.assertEqual((c.roots["build/cold001.o"].route_ewma, c.roots["build/cold001.o"].route_dev), (0.0, 0.0))
            self.assertNotIn("build/cold002.o", c.roots)

    def test_a_restore_starts_the_route_statistics_over(self):
        # A discarded branch's rewrites do not come back with the restored route.
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), routes=2, ewma=1000.0, dev=500.0)
            self.valid_request_ids(c)
            self.end_tool(c, [])
            c.acknowledge(c.epoch, [], c.cursor, generation=1)
            self.assertGreater(c.roots["build/cold000.o"].route_ewma, 0.0)
            c.begin_restore(1)
            routes = c._generation_recovery_manifest(1)["committed_routes"]

            def policy_call(argv, **_kwargs):
                if argv[1] == "status":
                    return mock.Mock(returncode=0, stdout=json.dumps({
                        "session_id": c.session_id, "policy_epoch": c.epoch + 1, "nr_rules": 0, "recovery_required": 0}))
                return mock.Mock(returncode=0, stdout=json.dumps({
                    "session_id": c.session_id, "policy_epoch": c._generation_recovery_manifest(1)["epoch"] + 1,
                    "nr_rules": len(routes), "results": [
                        {"path": route["path"], "result": "installed", "physical_owner": route["owner"]} for route in routes]}))
            with mock.patch.object(controller_mod.subprocess, "run", side_effect=policy_call), \
                    mock.patch.object(c, "ensure_evidence"):
                c.recover_mount(str(mount), generation=1)
            self.assertEqual((c.roots["build/cold000.o"].route_ewma, c.roots["build/cold000.o"].route_dev), (0.0, 0.0))

    def policy_table(self, root: Path, policy=None, limit=None, **table):
        """full_table under a route-policy experiment's configuration."""
        with mock.patch.dict(os.environ, {"AGENTFS_REPLACEMENT_POLICY": policy or "",
                                          "AGENTFS_ROUTE_LIMIT": str(limit or "")}):
            return self.full_table(root, **table)

    def test_the_default_policy_decides_as_it_did_before_the_route_policy_experiment(self):
        # Recorded on the commit before the experiment, with neither variable
        # set: each step's decisions, their order and the fsyncs of its tool
        # end, policy commit and acknowledgment. The 12 M2 rows of the rerun
        # are reused as the experiment's M2 arm only while this holds.
        cold = "build/cold%03d.o"
        recorded = [
            dict(candidates=["build/hot.o"], evictions=[[cold % 0, "replaced", "build/hot.o", 38302, 2098838]],
                 operations=[["evict", cold % 0], ["add", "build/hot.o"]], fsyncs=[3, 4, 8]),
            dict(candidates=["build/mid.o"], evictions=[[cold % 5, "dead", None, None, None]],
                 operations=[["evict", cold % 5], ["add", "build/mid.o"]], fsyncs=[3, 4, 7]),
            dict(candidates=[], evictions=[], operations=[], fsyncs=[3, 0, 7]),
            dict(candidates=["build/late.o"], evictions=[[cold % 1, "replaced", "build/late.o", 34311, 1048576]],
                 operations=[["evict", cold % 1], ["add", "build/late.o"]], fsyncs=[3, 4, 7])]
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td))
            self.valid_request_ids(c)
            self.assertEqual((c.replacement_policy, c.route_limit), ("m2", controller_mod.MAX_ROUTES))
            trace, generation = [], 0
            controller_mod._take_costs()

            def step(records, call):
                nonlocal generation
                candidates, evictions = self.end_tool(c, records, call, 1)
                tool_end = controller_mod._take_costs()["fsyncs"]
                delta = c.pending_delta()
                if delta:
                    self.commit(c, {item["path"]: 1 for item in delta}, c.epoch + 1)
                policy = controller_mod._take_costs()["fsyncs"]
                generation += 1
                c.acknowledge(c.epoch, [item["path"] for item in delta if item["operation"] != "evict"],
                              c.cursor, generation=generation)
                trace.append(dict(
                    candidates=candidates,
                    evictions=[[e["path"], e["reason"], e.get("for"), e.get("loss"), e.get("value")] for e in evictions],
                    operations=[[item["operation"], item["path"]] for item in delta],
                    fsyncs=[tool_end, policy, controller_mod._take_costs()["fsyncs"]]))

            for name, size in (("hot", 2 << 20), ("small", 4096), ("empty", 0)):
                (mount / f"build/{name}.o").write_bytes(b"x" * size)
            step([(f"build/{name}.o", 1, {}) for name in ("hot", "small", "empty")], "one")
            (mount / (cold % 5)).unlink()
            c.roots[cold % 5].presence = controller_mod.PRESENCE_ABSENT
            (mount / "build/mid.o").write_bytes(b"x" * (64 << 10))
            step([("build/mid.o", 1, {})], "two")
            step([], "three")
            (mount / "build/late.o").write_bytes(b"x" * (1 << 20))
            step([("build/late.o", 1, {})], "four")
            self.assertEqual(trace, recorded)
            self.assertEqual(len(c._committed_routes), controller_mod.MAX_ROUTES)
            # It keeps no age: fifo and lru alone pay for their order.
            self.assertEqual({(state.route_admitted_at, state.route_written_at) for state in c.roots.values()}, {(0, 0)})

    def test_an_unset_configuration_is_what_ships_and_an_unknown_one_stops_the_controller(self):
        configure = controller_mod.route_configuration
        self.assertEqual(configure(None, None), ("m2", controller_mod.MAX_ROUTES))
        self.assertEqual(configure("", ""), ("m2", controller_mod.MAX_ROUTES))
        self.assertEqual(configure("lru", "32"), ("lru", 32))
        for policy, limit in (("belady", None), (None, "1"), (None, str(controller_mod.MAX_ROUTES + 1)), (None, "many")):
            with self.subTest(policy=policy, limit=limit), self.assertRaises(ValueError):
                configure(policy, limit)
        with tempfile.TemporaryDirectory() as td, self.assertRaisesRegex(ValueError, "unknown replacement policy"):
            self.policy_table(Path(td), "belady", routes=0)

    def test_policy_none_replaces_no_live_route_and_still_reclaims_a_dead_one(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.policy_table(Path(td), "none", ewma=0.0)
            (mount / "build/hot.o").write_bytes(b"h" * (2 << 20))
            self.assertEqual(self.end_tool(c, [("build/hot.o", 1, {})]), ([], []))
            self.assertEqual(c.pending_delta(), [])
            (mount / "build/cold005.o").unlink()
            c.roots["build/cold005.o"].presence = controller_mod.PRESENCE_ABSENT
            (mount / "build/late.o").write_bytes(b"l" * (1 << 20))
            candidates, evictions = self.end_tool(c, [("build/late.o", 1, {})], "next")
            self.assertEqual(candidates, ["build/late.o"])
            self.assertEqual([(e["path"], e["reason"]) for e in evictions], [("build/cold005.o", "dead")])

    def test_fifo_takes_the_route_admitted_first_only_for_a_candidate_holding_more_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.policy_table(Path(td), "fifo")
            for state in c.roots.values():
                state.route_admitted_at = 9
            c.roots["build/cold007.o"].route_admitted_at = 3
            c.roots["build/cold007.o"].route_ewma = 1e9  # m2 would keep it; fifo does not look
            (mount / "build/mid.o").write_bytes(b"m" * (64 << 10))
            candidates, evictions = self.end_tool(c, [("build/mid.o", 1, {})])
            self.assertEqual(candidates, ["build/mid.o"])
            self.assertEqual([(e["path"], e["reason"], e["for"], e["loss"], e["value"]) for e in evictions],
                             [("build/cold007.o", "replaced", "build/mid.o", 16384, 64 << 10)])
            self.assertEqual(c.roots["build/mid.o"].route_admitted_at, c.telemetry["tool_end_count"])

    def test_fifo_and_lru_keep_a_route_holding_as_many_bytes_as_the_candidate(self):
        for policy in ("fifo", "lru"):
            with self.subTest(policy=policy), tempfile.TemporaryDirectory() as td:
                c, mount = self.policy_table(Path(td), policy, size=64 << 10)
                (mount / "build/same.o").write_bytes(b"s" * (64 << 10))
                self.assertEqual(self.end_tool(c, [("build/same.o", 1, {})]), ([], []))

    def test_lru_write_replaces_equal_or_smaller_candidates_but_preserves_small_file_admission(self):
        for size, admitted in ((65536, True), (16384, True), (4096, False), (0, False)):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as td:
                c, mount = self.policy_table(Path(td), "lru-write", 4, routes=4, size=65536)
                for state in c.roots.values():
                    state.route_written_at = 9
                c.roots["build/cold002.o"].route_written_at = 1
                (mount / "build/new.o").write_bytes(b"n" * size)
                candidates, evictions = self.end_tool(c, [("build/new.o", 1, {})])
                self.assertEqual(candidates, ["build/new.o"] if admitted else [])
                self.assertEqual([e["path"] for e in evictions], ["build/cold002.o"] if admitted else [])
                if admitted:
                    self.assertEqual((evictions[0]["held"], evictions[0]["loss"], evictions[0]["value"]),
                                     (65536, 65536, size))
                    self.assertEqual(c.roots["build/new.o"].route_written_at, c.telemetry["tool_end_count"])

    def test_lru_write_keeps_protected_routes_out_of_its_victim_pool(self):
        with mock.patch.dict(os.environ, {"AGENTFS_REPLACEMENT_POLICY": "lru-write"}):
            self.test_pin_tainted_dirty_and_parent_subtree_routes_are_never_victims()

    def test_lru_write_updates_recency_at_tool_boundaries(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.policy_table(Path(td), "lru-write", 4, routes=4, size=65536)
            self.valid_request_ids(c)
            self.end_tool(c, [(path, 1, {"root_id": c.roots[path].root_id, "physical_owner": 2})
                              for path in ("build/cold000.o", "build/cold001.o", "build/cold003.o")], "first")
            self.assertEqual(c.roots["build/cold001.o"].route_written_at, c.telemetry["tool_end_count"])
            c.acknowledge(c.epoch, [], c.cursor, generation=1)
            (mount / "build/new.o").write_bytes(b"n" * 16384)
            candidates, evictions = self.end_tool(c, [("build/new.o", 1, {})], "next", 1)
            self.assertEqual(candidates, ["build/new.o"])
            self.assertEqual([e["path"] for e in evictions], ["build/cold002.o"])

    def test_lru_takes_the_route_a_producer_rewrote_longest_ago_and_the_order_survives_the_boundary(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.policy_table(Path(td), "lru", 4, routes=4)
            self.valid_request_ids(c)
            self.end_tool(c, [(path, 1, {"root_id": c.roots[path].root_id, "physical_owner": 2})
                              for path in ("build/cold000.o", "build/cold001.o", "build/cold003.o")], "first")
            ages = {path: state.route_written_at for path, state in c.roots.items()}
            self.assertEqual(ages["build/cold002.o"], 0)
            self.assertEqual(ages["build/cold001.o"], c.telemetry["tool_end_count"])
            c.acknowledge(c.epoch, [], c.cursor, generation=1)
            self.assertEqual({path: state.route_written_at for path, state in c.roots.items()}, ages)
            (mount / "build/mid.o").write_bytes(b"m" * (64 << 10))
            candidates, evictions = self.end_tool(c, [("build/mid.o", 1, {})], "next", 1)
            self.assertEqual(candidates, ["build/mid.o"])
            self.assertEqual([e["path"] for e in evictions], ["build/cold002.o"])

    def test_a_lowered_table_limits_adds_scales_the_small_reserve_and_leaves_a_required_pin_alone(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.policy_table(Path(td), "none", 4, routes=3)
            for name in ("one", "two"):
                (mount / f"build/{name}.o").write_bytes(b"x" * (64 << 10))
            candidates, _ = self.end_tool(c, [("build/one.o", 1, {}), ("build/two.o", 1, {})])
            self.assertEqual(candidates, ["build/one.o"])
            self.assertEqual([item["path"] for item in c.pending_delta()], ["build/one.o"])
        # A limit of 8 keeps 4 routes for what is not small: with 4 free a small file waits, with 5 it gets one.
        for committed, admitted in ((4, []), (3, ["build/s.o"])):
            with self.subTest(committed=committed), tempfile.TemporaryDirectory() as td:
                c, mount = self.policy_table(Path(td), "none", 8, routes=committed)
                (mount / "build/s.o").write_bytes(b"s" * 4096)
                self.assertEqual(self.end_tool(c, [("build/s.o", 1, {})])[0], admitted)
        # At the limit an ADD finds no route, and a required PIN still does.
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.policy_table(Path(td), "none", 4, routes=4)
            c.roots["build/keep.o"] = controller_mod.RootState(
                path="build/keep.o", scope="file", root_id=77, summary_seq=1, presence=1,
                physical_owner="upper", desired_owner="upper", policy_dirty=True)
            self.assertEqual([(item["operation"], item["path"]) for item in c.pending_delta()],
                             [("pin", "build/keep.o")])

    def test_every_replacement_records_what_the_route_holds_apart_from_the_policys_loss(self):
        for policy in ("fifo", "lru", "m2"):
            with self.subTest(policy=policy), tempfile.TemporaryDirectory() as td:
                c, mount = self.policy_table(Path(td), policy)
                (mount / "build/hot.o").write_bytes(b"h" * (2 << 20))
                _, evictions = self.end_tool(c, [("build/hot.o", 1, {})])
                self.assertEqual(len(evictions), 1)
                self.assertEqual(evictions[0]["held"], 16384)
                if policy == "m2":  # the model's term: the predicted rewrites
                    self.assertLess(evictions[0]["held"], evictions[0]["loss"])
                else:
                    self.assertEqual(evictions[0]["held"], evictions[0]["loss"])
                self.assertNotIn("group", evictions[0])

    def pin_intent(self, c):
        """Journal the pending delta; its policy-intent, the lstats in the mount and its fsyncs."""
        delta = c.pending_delta()
        calls, real = [], os.lstat

        def counted(path, *args, **kwargs):
            calls.append(os.fspath(path))
            return real(path, *args, **kwargs)
        controller_mod._take_costs()
        with mock.patch.object(controller_mod.os, "lstat", side_effect=counted):
            c._journal_pending_delta(delta)
        fsyncs = controller_mod._take_costs()["fsyncs"]
        intent = [json.loads(line) for line in c.journal_file.read_text().splitlines()
                  if json.loads(line).get("event") == "policy-intent"][-1]
        return intent, [path for path in calls if str(path).startswith(str(c._mount))], fsyncs

    def tainted(self, c, path, kind=1):
        self.end_tool(c, [(path, kind, {"root_id": c.roots[path].root_id, "physical_owner": 1,
                                        "flags": self.BORN | controller_mod.SUMMARY_TAINTED})])

    def test_a_pin_of_an_admitted_file_records_its_bytes_with_one_lstat_and_no_fsync_of_its_own(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), routes=3)
            self.valid_request_ids(c)
            self.tainted(c, "build/cold001.o")
            intent, lstats, fsyncs = self.pin_intent(c)
            self.assertEqual(intent["pin_moves"], [{"path": "build/cold001.o", "scope": "file", "held": 16384}])
            self.assertEqual(lstats, [str(mount / "build/cold001.o")])
            self.assertEqual(fsyncs, 1)  # the intent's own journal record
            # The delta the owner replays keeps its shape, and a restarted owner reads the journal back.
            self.assertNotIn("held", intent["delta"][0])
            self.assertTrue(controller_mod.Controller(c.state_dir)._recovery_complete)

    def test_a_pin_of_a_multi_name_object_names_its_group(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), routes=3)
            self.valid_request_ids(c)
            os.link(mount / "build/cold001.o", mount / "build/other")
            self.tainted(c, "build/cold001.o")
            intent, _, _ = self.pin_intent(c)
            info = (mount / "build/cold001.o").stat()
            self.assertEqual(intent["pin_moves"][0]["group"], "%d:%d" % (info.st_dev, info.st_ino))

    def test_a_pin_whose_bytes_one_lstat_cannot_tell_stays_unknown(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), routes=3)
            self.valid_request_ids(c)
            (mount / "target").mkdir()
            self.route(c, "target", scope="subtree", root_id=77)
            c._committed_routes["target"]["request_id"] = "%016x" % 0xb000
            self.tainted(c, "target", kind=2)
            intent, lstats, _ = self.pin_intent(c)
            self.assertEqual(intent["pin_moves"], [{"path": "target", "scope": "subtree", "held": None, "unknown": "subtree"}])
            self.assertEqual(lstats, [])
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), routes=3)
            self.valid_request_ids(c)
            self.tainted(c, "build/cold001.o")
            (mount / "build/cold001.o").unlink()
            intent, _, _ = self.pin_intent(c)
            self.assertEqual(intent["pin_moves"], [{"path": "build/cold001.o", "scope": "file", "held": None, "unknown": "absent"}])

    def test_an_intent_with_no_admitted_route_to_pin_is_what_it_was(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), routes=3)
            self.valid_request_ids(c)
            (mount / "build/new.o").write_bytes(b"n" * (1 << 20))
            self.end_tool(c, [("build/new.o", 1, {})])
            intent, lstats, _ = self.pin_intent(c)
            self.assertEqual(lstats, [])
            self.assertNotIn("pin_moves", intent)
            self.assertEqual([item["operation"] for item in intent["delta"]], ["add"])

    def test_route_ewma_follows_the_bytes_each_save_rewrites(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), routes=2, ewma=1000.0)
            # cold000 is rewritten (its summary changes), cold001 is not.
            self.end_tool(c, [("build/cold000.o", 1, {"root_id": 1000, "physical_owner": 2})])
            self.assertAlmostEqual(c.roots["build/cold000.o"].route_ewma, 0.3 * 16384 + 0.7 * 1000.0)
            self.assertAlmostEqual(c.roots["build/cold001.o"].route_ewma, 0.7 * 1000.0)
            # The deviation follows |bytes - mean| before the mean moves.
            self.assertAlmostEqual(c.roots["build/cold000.o"].route_dev, 0.3 * (16384 - 1000.0))
            self.assertAlmostEqual(c.roots["build/cold001.o"].route_dev, 0.3 * 1000.0)
            # An admitted candidate starts from its birth.
            (mount / "build/new.o").write_bytes(b"n" * 65536)
            self.end_tool(c, [("build/new.o", 1, {"birth_scope": 2, "last_producer_scope": 2})], "second", 2)
            self.assertAlmostEqual(c.roots["build/new.o"].route_ewma, 0.3 * 65536)
            self.assertAlmostEqual(c.roots["build/new.o"].route_dev, 0.3 * 65536)

    def test_an_evidence_decision_names_the_roots_this_tool_end_left_tainted(self):
        # Why a PIN follows: the root, the kernel's flags and the controller's.
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td), routes=3)
            foreign = self.BORN | controller_mod.SUMMARY_FOREIGN
            self.end_tool(c, [("build/cold001.o", 1, {"root_id": 1001, "physical_owner": 2, "flags": foreign})])
            decision = [json.loads(line) for line in c.journal_file.read_text().splitlines()
                        if json.loads(line).get("event") == "evidence-decision"][-1]
            self.assertEqual((decision["tainted"], decision["tainted_total"]), (
                [{"path": "build/cold001.o", "flags": foreign, "state_flags": foreign, "root_id": 1001}], 1))
            self.assertEqual([(d["operation"], d["path"]) for d in c.pending_delta()], [("pin", "build/cold001.o")])

    def test_a_committed_route_its_root_taints_becomes_a_pin_wherever_the_object_is(self):
        # A rename the kernel cannot prove into a routed name lands in upper and
        # taints the route's root (rejecting or preserving evidence): at the
        # next tool end the route is pinned, whether the summary reports the
        # object in the sidecar or already in upper.
        for scope, path in (("file", "build/cold001.o"), ("subtree", "target")):
            for flag in (controller_mod.SUMMARY_TAINTED, controller_mod.SUMMARY_AMBIGUOUS,
                         controller_mod.EVIDENCE_PRESERVE_RANGE):
                for owner in (1, 2):
                    with self.subTest(scope=scope, flag=flag, owner=owner), tempfile.TemporaryDirectory() as td:
                        c, mount = self.full_table(Path(td), routes=3)
                        if scope == "subtree":
                            (mount / "target").mkdir()
                            self.route(c, "target", scope="subtree", root_id=77)
                        root_id = c.roots[path].root_id
                        self.end_tool(c, [(path, 2 if scope == "subtree" else 1,
                                           {"root_id": root_id, "physical_owner": owner, "flags": self.BORN | flag})])
                        self.assertEqual([(d["operation"], d["path"]) for d in c.pending_delta()], [("pin", path)])
                        self.commit(c, {path: 1}, 2)
                        self.assertEqual(c._committed_routes[path]["operation"], "pin")
                        # A preserved range keeps asking for its PIN until the
                        # kernel's next summary clears the flag; a taint does not.
                        self.assertEqual([(d["operation"], d["path"]) for d in c.pending_delta()],
                                         [("pin", path)] if flag == controller_mod.EVIDENCE_PRESERVE_RANGE else [])

    def test_evictions_lead_the_batches_and_a_refused_one_leaves_its_dependent_add_rejected(self):
        checkpoint_mod = importlib.util.module_from_spec(importlib.util.spec_from_file_location(
            "agentfs_checkpoint_c2", SCRIPT.parent / "agentfs_checkpoint.py"))
        checkpoint_mod.__spec__.loader.exec_module(checkpoint_mod)
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.full_table(Path(td))
            for index in range(20):
                path = f"build/cold{index:03}.o"
                (mount / path).unlink()
                c.roots[path].presence = controller_mod.PRESENCE_ABSENT
            for index in range(3):
                (mount / f"build/new{index}.o").write_bytes(b"n" * (1 << 20))
            candidates, evictions = self.end_tool(c, [(f"build/new{index}.o", 1, {}) for index in range(3)])
            self.assertEqual(len(evictions), 20)
            self.assertEqual(len(candidates), 3)
            c.session_id = 91
            batches = []

            def kernel(args, **_kwargs):
                entries = [args[i + 1:i + 7] for i, a in enumerate(args) if a == "--entry"]
                batches.append([(e[0], e[2]) for e in entries])
                results = []
                for operation, scope, path, *_ in entries:
                    code = {"build/cold003.o": 4, "build/cold004.o": 7}.get(path, 1)
                    if path == "build/new2.o":
                        code = 2  # its route depended on the refused cold003 eviction
                    results.append(dict(operation=operation, path=path, request_id=_[-1], result=code))
                rejected = sum(r["result"] not in (1, 7) for r in results)
                migrated = sum(r["result"] == 1 and r["operation"] == "add" for r in results)
                return mock.Mock(stdout=json.dumps(dict(session_id=91, policy_epoch=len(batches) + 1,
                                                        results=results, rejected=rejected, migrated=migrated)))

            saver = checkpoint_mod.ResidentCheckpoint(c, Path(td) / "base", mount, Path(td) / "m.json")
            saver._run = kernel
            epoch, paths, migrated, rejected = saver._policy(c.pending_delta(), 91, 1)
            self.assertEqual([len(b) for b in batches], [16, 7])
            self.assertTrue(all(op == "evict" for op, _ in batches[0]))
            self.assertEqual([op for op, _ in batches[1]], ["evict"] * 4 + ["add"] * 3)
            self.assertEqual((epoch, migrated, rejected), (3, 2, 2))
            self.assertIn("build/cold003.o", c._committed_routes)   # 4: undetermined, kept
            self.assertNotIn("build/cold004.o", c._committed_routes)  # 7: masked, removed
            self.assertEqual(len(c._committed_routes), controller_mod.MAX_ROUTES - 19 + 2)
            self.assertEqual(c.pending_delta(), [])

    def test_a_journaled_evict_outcome_survives_an_owner_restart(self):
        with tempfile.TemporaryDirectory() as td:
            mount = Path(td) / "mnt"
            mount.mkdir()
            c = controller_mod.Controller(Path(td) / "state")
            c._mount = str(mount)
            c._evict_supported = True
            for name in ("a.o", "b.o"):
                (mount / name).write_bytes(b"o" * 65536)
            self.assertEqual(self.end_tool(c, [("a.o", 1, {}), ("b.o", 1, {})])[0], ["a.o", "b.o"])
            self.commit(c, {"a.o": 1, "b.o": 1}, 2)          # journaled routes
            (mount / "a.o").unlink()
            gone = {"root_id": c.roots["a.o"].root_id, "summary_seq": 7000,
                    "presence": controller_mod.PRESENCE_ABSENT, "physical_owner": 2}
            self.assertEqual(self.end_tool(c, [("a.o", 1, gone)], "rm", 2)[1], [{"path": "a.o", "reason": "dead"}])
            delta = c.pending_delta()
            c._journal_pending_delta(delta)
            # The outcome reaches the journal; the owner dies before its snapshot.
            c._journal("policy-outcome", session_id=c.session_id, epoch=3, outcomes=[
                dict(delta[0], result=7, owner="upper")])
            c._sync_journal()
            restarted = controller_mod.Controller(Path(td) / "state")
            self.assertEqual(sorted(restarted._committed_routes), ["b.o"])
            self.assertEqual(restarted.roots["a.o"].physical_owner, "upper")
            self.assertEqual(restarted.pending_delta(), [])


    def test_recovery_asks_the_kernel_whether_an_unresolved_evict_took_effect(self):
        # The owner died after the EVICT commit and before its outcome. K1
        # answers by where the objects are: "removed" (back in upper, the rule
        # is gone), or it reinstalls the committed route: "source_present"
        # (still in the sidecar) or "absent" (a dead route).
        with tempfile.TemporaryDirectory() as td:
            mount = Path(td) / "mnt"
            mount.mkdir()
            c = controller_mod.Controller(Path(td) / "state")
            c._mount = str(mount)
            c._evict_supported = True
            names = ("a.o", "b.o", "c.o")
            for name in names:
                (mount / name).write_bytes(b"o" * 65536)
            self.end_tool(c, [(name, 1, {}) for name in names])
            self.commit(c, {name: 1 for name in names}, 2)
            for name in names:
                (mount / name).unlink()
            gone = [(name, 1, {"root_id": c.roots[name].root_id, "summary_seq": 7000 + i,
                               "presence": controller_mod.PRESENCE_ABSENT, "physical_owner": 2})
                    for i, name in enumerate(names)]
            self.assertEqual(len(self.end_tool(c, gone, "rm", 2)[1]), 3)
            c._journal_pending_delta(c.pending_delta())
            restarted = controller_mod.Controller(Path(td) / "state")
            restarted._evict_supported = True
            manifest = restarted.recovery_manifest()
            self.assertEqual([(i["operation"], i["path"]) for i in manifest["unresolved_intents"]],
                             [("evict", "a.o"), ("evict", "b.o"), ("evict", "c.o")])
            calls = []

            def tool(args, **_kwargs):
                calls.append(args[1])
                if args[1] == "status":
                    out = dict(session_id=91, policy_epoch=2, nr_rules=3, recovery_required=0)
                else:
                    out = dict(session_id=91, policy_epoch=3, nr_rules=2, results=[
                        dict(path="a.o", result="removed", physical_owner="upper"),
                        dict(path="b.o", result="absent", physical_owner="none"),
                        dict(path="c.o", result="source_present", physical_owner="sidecar")])
                return mock.Mock(returncode=0, stdout=json.dumps(out), stderr="")
            with mock.patch.object(controller_mod.subprocess, "run", side_effect=tool):
                restarted.recover_mount(str(mount))
            self.assertEqual(calls, ["status", "recover"])
            self.assertEqual(sorted(restarted._committed_routes), ["b.o", "c.o"])
            # "removed" settles it even without the route; "absent" would reinstall
            # a route the controller does not have.
            for result in ("removed", "absent"):
                again = controller_mod.Controller(Path(td) / ("state-" + result))
                again._committed_routes = {}
                again.session_id = 91
                again._remember_policy_intent(dict(request_id="x" * 16, operation="evict", scope="file",
                                                   path="c.o", expected_summary_seq=0, expected_root_id=0))
                def bad(args, **_kwargs):
                    out = (dict(session_id=91, policy_epoch=0, nr_rules=0, recovery_required=0)
                           if args[1] == "status" else
                           dict(session_id=91, policy_epoch=1, nr_rules=0,
                                results=[dict(path="c.o", result=result,
                                              physical_owner="upper" if result == "removed" else "none")]))
                    return mock.Mock(returncode=0, stdout=json.dumps(out), stderr="")
                with mock.patch.object(controller_mod.subprocess, "run", side_effect=bad):
                    if result == "removed":
                        again.recover_mount(str(mount))
                        self.assertEqual(again._committed_routes, {})
                    else:
                        with self.assertRaisesRegex(RuntimeError, "contradicts intent"):
                            again.recover_mount(str(mount))


class SmallSubtreeAndAliasGroupTests(unittest.TestCase):
    """C3: a small subtree waits for room like a small file; with
    CAP_ALIAS_GROUPS the names of one object move, and are pinned, together."""

    evidence = AgentFSSidecarControllerTests.evidence
    bind_evidence = AgentFSSidecarControllerTests.bind_evidence
    begin_evidence = AgentFSSidecarControllerTests.begin_evidence
    BORN = RouteReplacementTests.BORN
    full_table = RouteReplacementTests.full_table
    route = staticmethod(RouteReplacementTests.route)
    end_tool = RouteReplacementTests.end_tool
    commit = RouteReplacementTests.commit

    def test_a_small_subtree_gets_a_route_only_with_room_and_never_evicts(self):
        def fingerprint(mount, name, files):
            directory = mount / name
            directory.mkdir(parents=True)
            for index in range(files):
                (directory / f"f{index}").write_bytes(b"f" * 100)
        with tempfile.TemporaryDirectory() as td:
            # 64 free: the 16 KiB fingerprint directory waits; the 68 KiB subtree does not.
            c, mount = self.full_table(Path(td) / "a", routes=controller_mod.MAX_ROUTES - 64)
            fingerprint(mount, "fp", 3)
            (mount / "big").mkdir()
            (mount / "big/x").write_bytes(b"x" * 65536)
            self.assertEqual(self.end_tool(c, [("fp", 2, {}), ("big", 2, {})])[0], ["big"])
            # 66 free: both get routes.
            c, mount = self.full_table(Path(td) / "b", routes=controller_mod.MAX_ROUTES - 66)
            fingerprint(mount, "fp", 3)
            (mount / "big").mkdir()
            (mount / "big/x").write_bytes(b"x" * 65536)
            self.assertEqual(self.end_tool(c, [("fp", 2, {}), ("big", 2, {})])[0], ["big", "fp"])
            # A full table: the small subtree never evicts, a large one may.
            c, mount = self.full_table(Path(td) / "c", ewma=0.0)
            fingerprint(mount, "fp", 3)
            self.assertEqual(self.end_tool(c, [("fp", 2, {})]), ([], []))
            (mount / "big").mkdir()
            (mount / "big/x").write_bytes(b"x" * (1 << 20))
            candidates, evictions = self.end_tool(c, [("big", 2, {})], "big", 1)
            self.assertEqual((candidates, len(evictions)), (["big"], 1))

    def alias_table(self, root: Path, *, routes=2, names=("deps/x", "debug/x"), supported=True):
        c, mount = self.full_table(root, routes=routes)
        c._alias_groups_supported = supported
        first = mount / names[0]
        first.parent.mkdir(parents=True, exist_ok=True)
        first.write_bytes(b"x" * 65536)
        for name in names[1:]:
            (mount / name).parent.mkdir(parents=True, exist_ok=True)
            os.link(first, mount / name)
        return c, mount

    def test_a_multi_name_object_is_not_admitted(self):
        # D40: cargo links target/debug/x to deps/x-<hash> on every build; as
        # two routes, the next link is EXDEV and cargo copies x whole.
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.alias_table(Path(td) / "a")
            (mount / "build/one.o").write_bytes(b"o" * 65536)
            records = [("deps/x", 1, {}), ("build/one.o", 1, {}), ("debug/x", 1, {})]
            self.assertEqual(self.end_tool(c, records)[0], ["build/one.o"])
            self.assertFalse(any("group" in d for d in c.pending_delta()))
            # Nor is a name of an incomplete group.
            c, mount = self.alias_table(Path(td) / "c")
            self.assertEqual(self.end_tool(c, [("deps/x", 1, {})])[0], [])
            # Without the capability the controller is as before C3: each name
            # alone, nothing tagged (before K2 no such name is eligible).
            c, mount = self.alias_table(Path(td) / "b", supported=False)
            self.assertEqual(sorted(self.end_tool(c, [("deps/x", 1, {}), ("debug/x", 1, {})])[0]),
                             ["debug/x", "deps/x"])
            self.assertFalse(any("group" in d for d in c.pending_delta()))

    def test_with_alias_group_ids_a_multi_name_object_is_admitted_whole(self):
        # D40 III: with CAP_ALIAS_GROUP_IDS the kernel keeps the names one
        # alias group, so cargo links them again inside the sidecar: they are
        # admitted whole and batched together (D40 A only without the bit).
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.alias_table(Path(td) / "a")
            c._alias_group_ids_supported = True
            (mount / "build/one.o").write_bytes(b"o" * 65536)
            records = [("deps/x", 1, {}), ("build/one.o", 1, {}), ("debug/x", 1, {})]
            self.assertEqual(sorted(self.end_tool(c, records)[0]), ["build/one.o", "debug/x", "deps/x"])
            delta = c.pending_delta()
            groups = [d.get("group") for d in delta]
            self.assertEqual(len({g for g in groups if g}), 1)
            first = groups.index(next(g for g in groups if g))
            self.assertEqual([d["path"] for d in delta[first:first + 2]], ["debug/x", "deps/x"])
            # A name of an incomplete group is no unit.
            c, mount = self.alias_table(Path(td) / "c")
            c._alias_group_ids_supported = True
            self.assertEqual(self.end_tool(c, [("deps/x", 1, {})])[0], [])

    def released_table(self, root: Path):
        """cargo after a hash change: debug/x and deps/x-1 were admitted as a
        group; cargo removed debug/x and linked the new deps/x-2 (upper) at
        it, and the kernel released debug/x's route (routing_state 3)."""
        c, mount = self.alias_table(root, names=("deps/x-2", "debug/x"))
        c._alias_group_ids_supported = True
        (mount / "deps/x-1").write_bytes(b"1" * 65536)
        self.route(c, "deps/x-1", root_id=78)
        self.route(c, "debug/x", root_id=77)
        return c, mount

    def released_records(self, c, flags=None):
        released = {"root_id": 77, "summary_seq": 7000, "routing_state": controller_mod.POLICY_RELEASED,
                    "physical_owner": 1}
        if flags is not None:
            released["flags"] = flags
        return [("deps/x-2", 1, {}), ("debug/x", 1, released)]

    def test_a_released_route_is_admitted_again_with_its_new_object(self):
        # The tool end admits deps/x-2 and debug/x whole, which replaces the
        # released rule: no EVICT, and the route counts no new slot.
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.released_table(Path(td))
            self.assertEqual(sorted(self.end_tool(c, self.released_records(c))[0]), ["debug/x", "deps/x-2"])
            self.assertTrue(c.roots["debug/x"].released)
            events = [json.loads(line) for line in c.journal_file.read_text().splitlines()]
            self.assertEqual([e["path"] for e in events if e.get("event") == "route-released"], ["debug/x"])
            delta = c.pending_delta()
            self.assertEqual(sorted((d["operation"], d["path"]) for d in delta),
                             [("add", "debug/x"), ("add", "deps/x-2")])
            old = c._committed_routes["debug/x"]["request_id"]
            self.commit(c, {"debug/x": 1, "deps/x-2": 1}, 2)
            self.assertEqual(c.released_delta(), [])
            self.assertFalse(c.roots["debug/x"].released)
            self.assertNotEqual(c._committed_routes["debug/x"]["request_id"], old)
            self.assertEqual(c.roots["debug/x"].physical_owner, "sidecar")
            self.assertEqual(c.pending_delta(), [])

    def test_a_released_route_is_evicted_when_it_is_not_admitted_again(self):
        with tempfile.TemporaryDirectory() as td:
            # A refused re-admission: the save evicts the rule before its checkpoint.
            c, mount = self.released_table(Path(td) / "a")
            self.end_tool(c, self.released_records(c))
            self.commit(c, {"debug/x": 2, "deps/x-2": 2}, 2)
            self.assertTrue(c.roots["debug/x"].released)
            settle = c.released_delta()
            self.assertEqual([(d["operation"], d["path"]) for d in settle], [("evict", "debug/x")])
            self.assertEqual([{k: v for k, v in d.items() if k != "group"} for d in c.pending_delta()], settle)
            c._journal_pending_delta(settle)
            c.record_policy_outcome(3, {"session_id": c.session_id, "policy_epoch": 3, "results": [
                dict(operation="evict", path="debug/x", request_id=settle[0]["request_id"], result=1)]})
            self.assertNotIn("debug/x", c._committed_routes)
            self.assertFalse(c.roots["debug/x"].released)
            self.assertEqual(c.roots["debug/x"].physical_owner, "upper")
            self.assertEqual(c.pending_delta(), [])
            # A tainted released name: evicted, never pinned (its name is in
            # upper already, and a PIN would keep every later build there).
            c, mount = self.released_table(Path(td) / "b")
            tainted = self.BORN | controller_mod.SUMMARY_TAINTED
            candidates, _ = self.end_tool(c, self.released_records(c, flags=tainted))
            self.assertEqual(candidates, [])
            self.assertEqual([(d["operation"], d["path"]) for d in c.pending_delta()], [("evict", "debug/x")])

    def test_recovery_drops_a_released_route_the_kernel_reports_removed(self):
        # The owner died before settling a release; a new mount's POLICY_RECOVER
        # finds the name in upper and no sidecar object: "removed".
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.released_table(Path(td))
            c.session_id, c.epoch = 91, 2
            for index, route in enumerate(c._committed_routes.values(), 1):
                route["request_id"] = f"{index:016x}"

            def tool(args, **_kwargs):
                if args[1] == "status":
                    out = dict(session_id=91, policy_epoch=5, nr_rules=4, recovery_required=0)
                else:
                    results = [dict(path=path, result="installed", physical_owner="sidecar")
                               for path in sorted(c._committed_routes) if path != "debug/x"]
                    results.append(dict(path="debug/x", result="removed", physical_owner="upper"))
                    out = dict(session_id=91, policy_epoch=3, nr_rules=len(results) - 1, results=results)
                return mock.Mock(returncode=0, stdout=json.dumps(out), stderr="")
            with mock.patch.object(controller_mod.subprocess, "run", side_effect=tool):
                c.recover_mount(str(mount))
            self.assertNotIn("debug/x", c._committed_routes)
            self.assertIn("deps/x-1", c._committed_routes)

    def test_a_group_above_sixteen_names_is_never_admitted(self):
        with tempfile.TemporaryDirectory() as td:
            names = tuple(f"bin/git-{index}" for index in range(controller_mod.MAX_ALIAS_GROUP + 1))
            c, mount = self.alias_table(Path(td), names=names)
            self.assertEqual(self.end_tool(c, [(name, 1, {}) for name in names])[0], [])

    def test_policy_batches_keep_a_group_in_one_batch(self):
        checkpoint_mod = importlib.util.module_from_spec(importlib.util.spec_from_file_location(
            "agentfs_checkpoint_c3", SCRIPT.parent / "agentfs_checkpoint.py"))
        checkpoint_mod.__spec__.loader.exec_module(checkpoint_mod)
        single = lambda name: {"path": name}  # noqa: E731
        delta = ([single(f"s{index}") for index in range(15)] +
                 [{"path": "g1", "group": "1:7"}, {"path": "g2", "group": "1:7"}] +
                 [single(f"t{index}") for index in range(3)])
        self.assertEqual([[e["path"] for e in b] for b in checkpoint_mod.policy_batches(delta)],
                         [[f"s{index}" for index in range(15)], ["g1", "g2", "t0", "t1", "t2"]])
        self.assertEqual([len(b) for b in checkpoint_mod.policy_batches([single(str(i)) for i in range(33)])],
                         [16, 16, 1])
        with self.assertRaisesRegex(ValueError, "exceeds one policy batch"):
            checkpoint_mod.policy_batches([{"path": str(i), "group": "g"} for i in range(17)])

    def test_a_pin_of_one_name_pins_the_whole_group(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.alias_table(Path(td), routes=1)
            for index, name in enumerate(("deps/x", "debug/x"), 1):
                self.route(c, name, root_id=900 + index)
            state = c.roots["deps/x"]
            state.tainted, state.desired_owner, state.policy_dirty = True, "upper", True
            pins = [(d["operation"], d["path"], d.get("group") is not None) for d in c.pending_delta()]
            self.assertEqual(sorted(pins), [("pin", "debug/x", True), ("pin", "deps/x", True)])
            c._alias_groups_supported = False  # without the capability: as before, only the tainted name
            self.assertEqual([(d["operation"], d["path"]) for d in c.pending_delta()], [("pin", "deps/x")])

    def test_a_full_table_tool_end_lstats_each_path_in_the_mount_about_once(self):
        # Five candidates each replacing a route in a full table: the routes'
        # units and sizes come from one lstat per path, with or without
        # CAP_ALIAS_GROUPS (without it, no route is lstat'ed for its group).
        for supported in (True, False):
            with self.subTest(alias_groups=supported), tempfile.TemporaryDirectory() as td:
                c, mount = self.full_table(Path(td))
                c._alias_groups_supported = supported
                hot = [f"build/hot{index}.o" for index in range(5)]
                for name in hot:
                    (mount / name).write_bytes(b"h" * (1 << 20))
                calls, real = [], os.lstat

                def counted(path, *args, **kwargs):
                    calls.append(os.fspath(path))
                    return real(path, *args, **kwargs)
                with mock.patch.object(controller_mod.os, "lstat", side_effect=counted):
                    candidates, evictions = self.end_tool(c, [(name, 1, {}) for name in hot])
                self.assertEqual((len(candidates), len(evictions)), (5, 5))
                in_mount = [path for path in calls if str(path).startswith(str(mount))]
                self.assertLessEqual(len(in_mount), controller_mod.MAX_ROUTES + 3 * len(hot), len(in_mount))

    def test_each_name_of_a_replaced_object_carries_its_bytes_and_their_group(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.alias_table(Path(td), routes=controller_mod.MAX_ROUTES - 2, names=("g/a", "g/b"))
            for index, name in enumerate(("g/a", "g/b"), 1):
                self.route(c, name, root_id=900 + index, ewma=0.0)
            for name in list(c.roots):
                if name.startswith("build/"):
                    c.roots[name].route_ewma = 80000.0
            (mount / "build/hot.o").write_bytes(b"h" * (4 << 20))
            _, evictions = self.end_tool(c, [("build/hot.o", 1, {})])
            allocated = (mount / "g/a").stat().st_blocks * 512
            self.assertEqual([(e["path"], e["held"]) for e in sorted(evictions, key=lambda e: e["path"])],
                             [("g/a", allocated), ("g/b", allocated)])
            self.assertEqual(len({e["group"] for e in evictions}), 1)

    def test_replacement_takes_whole_groups_and_a_group_is_no_candidate(self):
        with tempfile.TemporaryDirectory() as td:
            # A full table whose cheapest unit is a two-name group: both names go.
            c, mount = self.alias_table(Path(td) / "a", routes=controller_mod.MAX_ROUTES - 2, names=("g/a", "g/b"))
            for index, name in enumerate(("g/a", "g/b"), 1):
                self.route(c, name, root_id=900 + index, ewma=0.0)
            for name in list(c.roots):
                if name.startswith("build/"):
                    c.roots[name].route_ewma = 80000.0
            (mount / "build/hot.o").write_bytes(b"h" * (4 << 20))
            candidates, evictions = self.end_tool(c, [("build/hot.o", 1, {})])
            self.assertEqual((candidates, sorted(e["path"] for e in evictions)), (["build/hot.o"], ["g/a", "g/b"]))
            self.assertEqual([d["path"] for d in c.pending_delta() if d["operation"] == "evict"], ["g/a", "g/b"])
            # A two-name object in a full table is no candidate and evicts nothing (D40).
            c, mount = self.alias_table(Path(td) / "b", routes=controller_mod.MAX_ROUTES, names=("n/a", "n/b"))
            (mount / "n/a").write_bytes(b"n" * (4 << 20))
            self.assertEqual(self.end_tool(c, [("n/a", 1, {}), ("n/b", 1, {})]), ([], []))


class KernelRebirthTests(unittest.TestCase):
    """A legal kernel rebirth (agentfs_evidence.c `reborn`) after the controller
    has already consumed the deletion of the name's pre-interval incarnation:
    the controller follows the kernel's new incarnation of the same object.
    Its own faults and decisions, and every other negative record, stay."""

    evidence = AgentFSSidecarControllerTests.evidence
    bind_evidence = AgentFSSidecarControllerTests.bind_evidence
    begin_evidence = AgentFSSidecarControllerTests.begin_evidence
    full_table = RouteReplacementTests.full_table
    route = staticmethod(RouteReplacementTests.route)
    valid_request_ids = RouteReplacementTests.valid_request_ids
    PATH = "build/reborn.o"
    DELETED = (controller_mod.EVIDENCE_UNKNOWN | controller_mod.SUMMARY_FOREIGN |
               controller_mod.SUMMARY_TAINTED)
    BORN = controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_COMPLETE
    WRITER = {"dev_major": 0, "dev_minor": 21, "inode": 4242}

    def deleted(self, **extra):
        """The absent record: the old incarnation's unknown history and its foreign deletion."""
        return self.evidence(dict({
            "path": self.PATH, "type": 1, "root_id": 5001, "summary_seq": 100,
            "flags": self.DELETED, "presence": 0, "incarnation": 0, "birth_scope": 0,
            "last_producer_seq": 0, "last_producer_scope": 0, "first_foreign_seq": 100,
            "first_foreign_reason": 4, "first_foreign_writer": self.WRITER}, **extra))

    def reborn(self, **extra):
        """The kernel's record after the producer's birth at the name in scope 2."""
        return self.evidence(dict({
            "path": self.PATH, "type": 1, "root_id": 5001, "summary_seq": 200,
            "flags": self.BORN, "presence": 1, "incarnation": 1, "birth_scope": 2,
            "last_producer_scope": 2, "first_foreign_seq": 100,
            "first_foreign_reason": 4, "first_foreign_writer": self.WRITER}, **extra))

    def table(self, td):
        c, mount = self.full_table(Path(td), routes=0)
        (mount / self.PATH).write_bytes(b"r" * 65536)
        return c, mount

    def end(self, c, records, call="reborn", scope=2):
        """One tool end of scope `scope` whose final export is `records`."""
        self.begin_evidence(c, call, scope)
        return [item["path"] for item in c.observe_end(call, 0, records)["candidates"]]

    def assert_follows_kernel(self, c):
        state = c.roots[self.PATH]
        self.assertFalse(state.tainted)
        self.assertEqual((state.flags, state.controller_flags, state.controller_tainted), (self.BORN, 0, False))
        self.assertEqual((state.incarnation, state.birth_scope, state.summary_seq), (1, 2, 200))
        # The deleter stays on the record, for audit only.
        self.assertEqual((state.first_foreign_seq, state.first_foreign_reason, state.first_foreign_writer),
                         (100, 4, self.WRITER))
        self.assertEqual([(d["operation"], d["path"]) for d in c.pending_delta()], [("add", self.PATH)])

    def test_a_rebirth_after_a_deletion_consumed_at_an_earlier_tool_end_is_admitted(self):
        with tempfile.TemporaryDirectory() as td:
            c, _ = self.table(td)
            self.assertEqual(self.end(c, [self.deleted()], "deleted", 1), [])
            self.assertTrue(c.roots[self.PATH].tainted)
            self.assertEqual(c.roots[self.PATH].flags, self.DELETED)
            self.assertEqual(self.end(c, [self.reborn()]), [self.PATH])
            self.assert_follows_kernel(c)
            # A replay of the old deletion is older than the rebirth.
            c.consume_summaries([self.deleted()], persist=False)
            self.assertFalse(c.roots[self.PATH].tainted)

    def test_a_deletion_the_boundary_imports_then_a_rebirth_is_admitted(self):
        with tempfile.TemporaryDirectory() as td:
            c, _ = self.table(td)
            self.begin_evidence(c, "first", 1)
            c.observe_end("first", 0, [])
            # The kernel's export after the boundary cut: the deletion belongs
            # to the next interval and lands in the rebuilt roots.
            c.read_summary_pages = lambda *_args, **_kwargs: [self.deleted()]
            c.acknowledge(c.epoch, [], c.cursor, generation=1)
            del c.read_summary_pages
            self.assertIsNone(c.pending_boundary_generation)
            self.assertTrue(c.roots[self.PATH].tainted)
            self.assertEqual(self.end(c, [self.reborn()]), [self.PATH])
            self.assert_follows_kernel(c)

    def test_a_deletion_checkpoint_reconcile_imports_then_a_rebirth_is_admitted(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.table(td)
            self.begin_evidence(c, "first", 1)
            c.observe_end("first", 0, [])
            c.ensure_mount_session = lambda *_args, **_kwargs: True
            c.read_policy_stats = lambda *_args, **_kwargs: dict(
                scope_active=0, pending_entries=0, recovery_required=0, mutation_seq=100,
                health_seq=c.health_seq + 1, session_id=c.session_id)
            c.read_summary_pages = lambda *_args, **_kwargs: [self.deleted()]
            c.read_exception_pages = lambda *_args, **_kwargs: []
            self.assertTrue(c.checkpoint_reconcile(str(mount))["reconciled"])
            self.assertTrue(c.roots[self.PATH].tainted)
            self.assertEqual(c.pending_delta(), [])
            self.assertEqual(self.end(c, [self.reborn()]), [self.PATH])
            self.assert_follows_kernel(c)

    def test_a_rebirth_record_that_is_itself_negative_or_incomplete_is_refused(self):
        S = controller_mod
        for name, extra in (
                ("foreign write or creation", dict(flags=self.BORN | S.SUMMARY_FOREIGN | S.SUMMARY_TAINTED)),
                ("foreign, complete cleared", dict(flags=S.EVIDENCE_BORN | S.SUMMARY_FOREIGN | S.SUMMARY_TAINTED)),
                ("rename or link", dict(flags=S.EVIDENCE_BORN | S.SUMMARY_AMBIGUOUS | S.SUMMARY_TAINTED)),
                ("alias or non-regular", dict(flags=S.EVIDENCE_BORN | S.SUMMARY_UNSUPPORTED | S.SUMMARY_TAINTED)),
                ("evidence gap", dict(flags=S.EVIDENCE_BORN | S.EVIDENCE_GAP)),
                ("unknown history", dict(flags=self.BORN | S.EVIDENCE_UNKNOWN)),
                ("not complete", dict(flags=S.EVIDENCE_BORN)),
                ("absent", dict(presence=S.PRESENCE_ABSENT)),
                ("no birth scope", dict(birth_scope=0))):
            with self.subTest(name), tempfile.TemporaryDirectory() as td:
                c, _ = self.table(td)
                self.end(c, [self.deleted()], "deleted", 1)
                self.assertEqual(self.end(c, [self.reborn(**extra)]), [])
                state = c.roots[self.PATH]
                self.assertTrue(state.tainted)
                self.assertEqual(state.flags & self.DELETED, self.DELETED)
                self.assertEqual(c.pending_delta(), [])

    def test_a_same_incarnation_or_a_replay_at_the_same_or_an_older_sequence_is_refused(self):
        for name, deleted, reborn in (
                ("same incarnation", dict(incarnation=1), {}),
                ("lower incarnation", dict(incarnation=3), dict(incarnation=2)),
                ("same sequence", {}, dict(summary_seq=100)),
                ("older sequence", {}, dict(summary_seq=99))):
            with self.subTest(name), tempfile.TemporaryDirectory() as td:
                c, _ = self.table(td)
                self.end(c, [self.deleted(**deleted)], "deleted", 1)
                self.assertEqual(self.end(c, [self.reborn(**reborn)]), [])
                self.assertTrue(c.roots[self.PATH].tainted)
                self.assertEqual(c.roots[self.PATH].flags & self.DELETED, self.DELETED)
        # A health-only record at the rebirth's M still merges its negative,
        # and a gap is not what a rebirth replaces: it outlives the next one.
        with tempfile.TemporaryDirectory() as td:
            c, _ = self.table(td)
            self.end(c, [self.deleted()], "deleted", 1)
            self.end(c, [self.reborn()])
            c.consume_summaries([self.reborn(flags=controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_GAP,
                                             health_seq=2)], persist=False)
            self.assertTrue(c.roots[self.PATH].tainted)
            c.consume_summaries([self.reborn(summary_seq=300, incarnation=2)], persist=False)
            self.assertTrue(c.roots[self.PATH].tainted)
            self.assertEqual(c.roots[self.PATH].flags, self.BORN | controller_mod.EVIDENCE_GAP)

    def test_only_the_deletion_bits_are_replaced_as_in_the_kernel(self):
        # A rename or alias of the old object poisons the name in the kernel;
        # its bits are not the deletion's and outlive a rebirth-shaped record.
        S = controller_mod
        for other in (S.SUMMARY_AMBIGUOUS, S.SUMMARY_UNSUPPORTED, S.EVIDENCE_GAP):
            with self.subTest(other=other), tempfile.TemporaryDirectory() as td:
                c, _ = self.table(td)
                self.end(c, [self.deleted(flags=self.DELETED | other)], "deleted", 1)
                self.assertEqual(self.end(c, [self.reborn()]), [])
                self.assertEqual(c.roots[self.PATH].flags, self.BORN | other)
                self.assertTrue(c.roots[self.PATH].tainted)

    def test_an_identity_or_scope_mismatch_stays_ambiguous_after_a_later_clean_rebirth(self):
        for name, deleted, mismatched in (
                ("root id", {}, dict(root_id=5002)),
                ("scope", dict(type=2), {})):
            with self.subTest(name), tempfile.TemporaryDirectory() as td:
                c, _ = self.table(td)
                self.end(c, [self.deleted(**deleted)], "deleted", 1)
                self.assertEqual(self.end(c, [self.reborn(**mismatched)]), [])
                state = c.roots[self.PATH]
                self.assertTrue(state.controller_tainted)
                self.assertTrue(state.controller_flags & controller_mod.SUMMARY_AMBIGUOUS)
                # The kernel's next incarnation of the record now on file is
                # clean; the controller's own fault is not the kernel's to clear.
                clean = self.reborn(**mismatched, summary_seq=300, incarnation=2, birth_scope=3,
                                    last_producer_scope=3)
                self.assertEqual(self.end(c, [clean], "clean", 3), [])
                state = c.roots[self.PATH]
                self.assertTrue(state.tainted)
                self.assertTrue(state.flags & controller_mod.SUMMARY_AMBIGUOUS)

    def test_negative_evidence_of_an_expired_identity_stays(self):
        # Recovery import expires the root IDs and keeps the negative bits
        # (_recover_descriptor); a record cannot replace what it never named.
        with tempfile.TemporaryDirectory() as td:
            c, _ = self.table(td)
            self.end(c, [self.deleted()], "deleted", 1)
            state = c.roots[self.PATH]
            state.root_id = state.summary_seq = state.birth_scope = 0
            state.flags &= ~(controller_mod.EVIDENCE_BORN | controller_mod.EVIDENCE_COMPLETE)
            c.consume_summaries([self.deleted(root_id=7001, summary_seq=150, flags=0)], persist=False)
            self.assertEqual(self.end(c, [self.reborn(root_id=7001)]), [])
            self.assertTrue(c.roots[self.PATH].tainted)
            self.assertEqual(c.roots[self.PATH].controller_flags, self.DELETED)

    def test_a_subtree_record_merges_its_negatives_as_before(self):
        with tempfile.TemporaryDirectory() as td:
            c, mount = self.table(td)
            (mount / "build/cache").mkdir()
            (mount / "build/cache/x.o").write_bytes(b"x" * 65536)
            self.end(c, [self.deleted(path="build/cache", type=2)], "deleted", 1)
            self.assertEqual(self.end(c, [self.reborn(path="build/cache", type=2)]), [])
            self.assertTrue(c.roots["build/cache"].tainted)

    def test_a_committed_route_pin_decided_on_the_deletion_is_not_revoked(self):
        for owner in (2, 1):
            with self.subTest(physical_owner=owner), tempfile.TemporaryDirectory() as td:
                c, _ = self.table(td)
                self.route(c, self.PATH, root_id=5001)
                self.valid_request_ids(c)
                self.end(c, [self.deleted(physical_owner=2)], "deleted", 1)
                pin = [("pin", self.PATH)]
                self.assertEqual([(d["operation"], d["path"]) for d in c.pending_delta()], pin)
                self.assertEqual(self.end(c, [self.reborn(physical_owner=owner)]), [])
                state = c.roots[self.PATH]
                self.assertEqual((state.desired_owner, state.policy_dirty, state.tainted), ("upper", True, True))
                self.assertEqual([(d["operation"], d["path"]) for d in c.pending_delta()], pin)
                self.assertEqual(c._committed_routes[self.PATH]["operation"], "add")

    def test_an_existing_pin_route_stays_and_admits_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            c, _ = self.table(td)
            self.route(c, self.PATH, operation="pin", root_id=5001)
            self.end(c, [self.deleted(physical_owner=1)], "deleted", 1)
            self.assertEqual(self.end(c, [self.reborn(physical_owner=1)]), [])
            self.assertTrue(c.roots[self.PATH].tainted)
            self.assertEqual(c._committed_routes[self.PATH]["operation"], "pin")
            self.assertEqual(c.pending_delta(), [])

    def test_a_replayed_retry_pin_survives_the_rebirth(self):
        for after_state in (False, True):
            with self.subTest(journaled_after_state=after_state), tempfile.TemporaryDirectory() as td:
                c, mount = self.table(td)
                self.route(c, self.PATH, root_id=5001)
                self.valid_request_ids(c)
                c.session_id, c.epoch = 92, 5
                c.roots = c._roots_for_recovered_routes(c._committed_routes, set())

                def journal():
                    c._journal("routing-recovery", session_id=92, epoch=5, generation=None,
                               committed_routes=list(c._committed_routes.values()), retry_pins=[self.PATH])
                if after_state:
                    c._save()
                    journal()
                else:
                    journal()
                    c._save()
                restarted = controller_mod.Controller(c.state_dir)
                self.assertEqual(restarted._replayed_retry_pins, {self.PATH})
                self.assertTrue(restarted.roots[self.PATH].controller_tainted)
                restarted._mount = str(mount)
                restarted.admission_disabled = False  # only the PIN may refuse the ADD
                self.end(restarted, [self.deleted()], "deleted", 1)
                self.assertEqual(self.end(restarted, [self.reborn(physical_owner=1)]), [])
                state = restarted.roots[self.PATH]
                self.assertEqual((state.desired_owner, state.policy_dirty, state.tainted), ("upper", True, True))
                self.assertTrue(state.flags & controller_mod.SUMMARY_AMBIGUOUS)
                self.assertEqual([(d["operation"], d["path"]) for d in restarted.pending_delta()],
                                 [("pin", self.PATH)])

    def test_controller_state_keeps_the_split_and_older_state_loads_conservatively(self):
        with tempfile.TemporaryDirectory() as td:
            c, _ = self.table(td)
            self.end(c, [self.deleted()], "deleted", 1)
            saved = json.loads(c.state_file.read_text())
            self.assertEqual((saved["roots"][self.PATH]["controller_flags"],
                              saved["roots"][self.PATH]["controller_tainted"]), (0, False))
            # A snapshot of this version: the deletion is the kernel's, and the
            # restarted controller follows the rebirth.
            restarted = controller_mod.Controller(c.state_dir)
            restarted.consume_summaries([self.reborn()], persist=False)
            self.assertFalse(restarted.roots[self.PATH].tainted)
            self.assertEqual(restarted.roots[self.PATH].flags, self.BORN)
            # A snapshot from before the split cannot tell the kernel's negative
            # bits from the controller's: it loads, and keeps all of them.
            for root in saved["roots"].values():
                del root["controller_flags"], root["controller_tainted"]
            saved["roots"]["build/clean.o"] = {"path": "build/clean.o", "scope": "file", "flags": self.BORN}
            c.state_file.write_text(json.dumps(saved))
            legacy = controller_mod.Controller(c.state_dir)
            state = legacy.roots[self.PATH]
            self.assertEqual((state.tainted, state.controller_tainted, state.controller_flags),
                             (True, True, self.DELETED))
            clean = legacy.roots["build/clean.o"]
            self.assertEqual((clean.tainted, clean.controller_tainted, clean.controller_flags), (False, False, 0))
            legacy.consume_summaries([self.reborn()], persist=False)
            self.assertTrue(legacy.roots[self.PATH].tainted)
            self.assertEqual(legacy.roots[self.PATH].flags & self.DELETED, self.DELETED)
            legacy._save()
            self.assertTrue(controller_mod.Controller(c.state_dir).roots[self.PATH].controller_tainted)


if __name__ == "__main__":
    unittest.main()
