"""Protocol/retention tests; real FUSE oracle is executed by the Linux harness."""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from adapters_branch_context import BranchFS, tree_usage


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.source = self.base / "source"
        self.source.mkdir()
        (self.source / "data").write_text("seed")

    def ready(self, adapter):
        adapter._stage(self.source)
        adapter._prepared = True
        adapter._process = Mock()
        adapter._process.poll.return_value = None
        return adapter

    def test_branch_parent_follows_current_and_retains_siblings(self):
        adapter = self.ready(BranchFS({"branchfs_bin": "explicit-branchfs"}, self.base / "branch"))
        current = "main"
        parents = {}
        commands = []

        def request(command):
            self.assertEqual(command["cmd"], "get_mount_branch")
            return {"ok": True, "data": current}

        def run(command):
            nonlocal current
            commands.append(command)
            self.assertEqual(command[0], "explicit-branchfs")
            self.assertEqual(command[1], "create")
            current = command[2]
            parents[current] = command[command.index("--parent") + 1]

        adapter._request = request
        adapter._run = run
        adapter.save("A")
        branch_after_a = current
        adapter.save("B")
        adapter.restore("A")
        branch_after_restore = current
        adapter.save("C")
        adapter.restore("B")
        self.assertEqual(adapter.snapshots, {"A": "main", "B": branch_after_a,
                                            "C": branch_after_restore})
        self.assertEqual([parents[cmd[2]] for cmd in commands],
                         ["main", branch_after_a, "main", branch_after_restore, branch_after_a])
        self.assertEqual(len(set(cmd[2] for cmd in commands)), 5)
        manifest = json.loads((adapter.root / "snapshots.json").read_text())
        self.assertEqual(manifest["snapshots"], adapter.snapshots)
        self.assertIn("adapter-only", manifest["history_protection"])

    def test_branch_real_daemon_json_protocol(self):
        adapter = BranchFS({}, self.base / "branch")
        adapter.store.mkdir(parents=True)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(adapter.socket))
            server.listen(1)
            observed = []

            def serve():
                client, _ = server.accept()
                with client, client.makefile("rb") as reader:
                    observed.append(json.loads(reader.readline()))
                    client.sendall(b'{"ok":true,"data":"eval_w_17"}\n')

            thread = threading.Thread(target=serve)
            thread.start()
            try:
                self.assertEqual(adapter._current(), "eval_w_17")
            finally:
                thread.join(timeout=5)
            self.assertEqual(observed, [{"cmd": "get_mount_branch", "mountpoint": str(adapter.workspace)}])

    def test_branch_failed_switch_is_not_a_save(self):
        adapter = self.ready(BranchFS({}, self.base / "branch"))
        adapter._current = Mock(return_value="main")
        adapter._run = Mock()
        with self.assertRaisesRegex(RuntimeError, "did not switch"):
            adapter.save("A")
        self.assertEqual(adapter.snapshots, {})

    def test_duplicate_id_and_unknown_restore_fail_before_backend(self):
        adapter = self.ready(BranchFS({}, self.base / "branch"))
        adapter.snapshots["A"] = "main"
        adapter._request = Mock()
        adapter._run = Mock()
        with self.assertRaises(ValueError):
            adapter.save("A")
        with self.assertRaises(KeyError):
            adapter.restore("missing")
        adapter._request.assert_not_called()
        adapter._run.assert_not_called()

    def test_stage_is_private_preserves_source_and_rejects_existing_data(self):
        (self.source / "link").symlink_to("data")
        adapter = BranchFS({}, self.base / "branch")
        adapter._stage(self.source)
        self.assertTrue((adapter.seed / "link").is_symlink())
        (adapter.seed / "data").write_text("changed")
        self.assertEqual((self.source / "data").read_text(), "seed")
        with self.assertRaises(FileExistsError):
            BranchFS({}, adapter.root)._stage(self.source)
        with self.assertRaisesRegex(ValueError, "outside source"):
            BranchFS({}, self.source / "nested")._stage(self.source)

    def test_branch_namespace_collisions_are_rejected_before_staging(self):
        for name in ("@saved-view", ".branchfs_ctl"):
            entry = self.source / name
            entry.write_text("user file")
            adapter = BranchFS({}, self.base / "branch")
            with self.assertRaisesRegex(ValueError, "reserved namespace"):
                adapter._stage(self.source)
            self.assertFalse(adapter.root.exists())
            entry.unlink()

    def test_seed_preserves_hardlinks_modes_symlinks_without_linking_to_source(self):
        original = self.source / "data"
        original.chmod(0o751)
        self.source.chmod(0o750)
        os.link(original, self.source / "alias")
        (self.source / "symlink").symlink_to("alias")
        adapter = BranchFS({}, self.base / "branch")
        adapter._stage(self.source)
        seeded = adapter.seed / "data"
        alias = adapter.seed / "alias"
        self.assertEqual(seeded.stat().st_ino, alias.stat().st_ino)
        self.assertNotEqual((seeded.stat().st_dev, seeded.stat().st_ino),
                            (original.stat().st_dev, original.stat().st_ino))
        self.assertEqual(seeded.stat().st_mode & 0o7777, 0o751)
        self.assertEqual(adapter.seed.stat().st_mode & 0o7777, 0o750)
        self.assertEqual(os.readlink(adapter.seed / "symlink"), "alias")
        seeded.write_text("changed through hardlink")
        self.assertEqual(alias.read_text(), "changed through hardlink")
        self.assertEqual(original.read_text(), "seed")

    def test_source_inside_adapter_root_is_rejected_before_creating_artifacts(self):
        adapter = BranchFS({}, self.base)
        before = list(self.base.iterdir())
        with self.assertRaisesRegex(ValueError, "source must be outside adapter root"):
            adapter._stage(self.source)
        self.assertEqual(list(self.base.iterdir()), before)
        self.assertFalse(adapter.seed.exists())
        self.assertFalse(adapter.store.exists())
        self.assertFalse(adapter.workspace.exists())

    def test_storage_skips_root_virtual_views_but_keeps_real_nested_atfiles(self):
        virtual = self.source / "@other-branch"
        virtual.mkdir()
        (virtual / "large").write_bytes(b"x" * 100000)
        (self.source / ".branchfs_ctl").write_bytes(b"x" * 100000)
        nested = self.source / "nested"
        nested.mkdir()
        (nested / "@legitimate").write_text("app file")
        os.link(self.source / "data", self.source / "hardlink")
        (self.source / "outside-link").symlink_to(virtual, target_is_directory=True)
        usage = tree_usage(self.source, BranchFS.oracle_excludes)
        self.assertLess(usage["apparent_bytes"], 100000)
        self.assertEqual(usage["entries"], 5)  # root, data, nested, @legitimate, symlink
        self.assertIsNone(usage["physical_bytes"])
        self.assertIsNone(usage["shared_extent_bytes"])

    def test_preparation_failure_remains_primary_when_cleanup_also_fails(self):
        adapter = BranchFS({}, self.base / "branch")
        adapter._spawn = Mock(side_effect=FileNotFoundError("binary missing"))
        adapter.close = Mock(side_effect=RuntimeError("unmount failed"))
        with self.assertRaisesRegex(FileNotFoundError, "binary missing"):
            adapter.prepare(self.source)

    def test_long_private_socket_path_fails_without_starting_a_daemon(self):
        adapter = BranchFS({}, self.base / ("a" * 100))
        with patch("adapters_branch_context.subprocess.Popen") as spawn:
            with self.assertRaisesRegex(ValueError, "socket path is too long"):
                adapter._spawn(["branchfs"])
            spawn.assert_not_called()

    def test_daemon_launch_default_preserves_native_argv_and_io(self):
        for factory in (BranchFS,):
            with self.subTest(backend=factory.backend):
                adapter = factory({}, self.base / factory.backend)
                adapter.root.mkdir()
                self.addCleanup(lambda adapter=adapter: adapter._log.close())
                argv = ["native-daemon", "--foreground", adapter.workspace]
                with patch("adapters_branch_context.subprocess.Popen") as spawn:
                    adapter._spawn(argv)
                spawn.assert_called_once_with([str(x) for x in argv], stdin=subprocess.DEVNULL,
                    stdout=adapter._log, stderr=adapter._log, start_new_session=True)
                self.assertIs(adapter._process, spawn.return_value)

    def test_daemon_launch_optional_group_targets_service_without_secret_arguments(self):
        group = self.base / "fresh-service-group"
        group.mkdir()
        (group / "cgroup.procs").write_text("")
        wrapper = Path(__file__).resolve().parents[2] / "benchmark/harness/trace/resource_metrics.py"
        for factory in (BranchFS,):
            with self.subTest(backend=factory.backend):
                adapter = factory({"controller_cgroup_path": str(group)}, self.base / factory.backend)
                adapter.root.mkdir()
                self.addCleanup(lambda adapter=adapter: adapter._log.close())
                argv = ["native-daemon", "--foreground", str(adapter.workspace)]
                with patch.dict(os.environ, {"OPENAI_API_KEY": "fixture-secret-value"}), \
                     patch("adapters_branch_context.subprocess.Popen") as spawn:
                    adapter._spawn(argv)
                expected = [sys.executable, str(wrapper), "exec-in-cgroup", str(group.resolve()), "--", *argv]
                self.assertEqual(spawn.call_args.args[0], expected)
                self.assertNotIn("fixture-secret-value", repr(spawn.call_args))
                self.assertNotIn("env", spawn.call_args.kwargs)
                self.assertIs(adapter._process, spawn.return_value)

    def test_invalid_service_group_fails_before_daemon_or_log_creation(self):
        group = self.base / "not-a-cgroup"
        group.mkdir()
        adapter = BranchFS({"controller_cgroup_path": str(group)}, self.base / "branch")
        adapter.root.mkdir()
        with patch("adapters_branch_context.subprocess.Popen") as spawn:
            with self.assertRaisesRegex(ValueError, "existing fresh delegated domain"):
                adapter._spawn(["native-daemon"])
        spawn.assert_not_called()
        self.assertFalse((adapter.root / "daemon.log").exists())


if __name__ == "__main__":
    unittest.main()
