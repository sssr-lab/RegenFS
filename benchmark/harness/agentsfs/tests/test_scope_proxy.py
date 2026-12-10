"""Transport policy tests; fake scopes make no native cgroup qualification claim."""
import importlib.util
import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

spec = importlib.util.spec_from_file_location("pi_scope_proxy", Path(__file__).resolve().parents[1] / "scope_proxy.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class Scope:
    complete = True

    def __init__(self, *_args):
        pass

    def directive(self):
        return {"scope_control_key": "owned", "scope_control_token": "a" * 32}

    def finish(self):
        return {"scope": "cgroup", "drained": True, "complete": self.complete, "evidence_enabled": False}


class PersistentScopeTimingTests(unittest.TestCase):
    def test_a_real_scope_stamps_attached_before_ready_and_times_its_finish(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "proc/456").mkdir(parents=True)
            (root / "proc/456/status").write_text("Name:\tsh\nNSpid:\t456\t17\n")
            (root / "proc/456/cgroup").write_text("0::/docker/test\n")
            (root / "proc/9/").mkdir()
            (root / "proc/9/cgroup").write_text("0::/docker/test\n")
            (root / "cgroup/docker/test").mkdir(parents=True)
            (root / "cgroup/docker/test/cgroup.procs").write_text("456\n")
            (root / "control").mkdir()
            inspected = dict(Image="image", State=dict(Running=True, Pid=9), Mounts=[dict(Source=str(root), Destination="/app")])
            with mock.patch.object(module, "docker_inspect", return_value=inspected):
                scope = module.PersistentScope("call", "box", root, "/app", "image", root / "control",
                                        cgroup_root=root / "cgroup", proc_root=root / "proc")
            (scope.path / "cgroup.events").write_text("populated 0\n")
            (scope.control / "pid").write_text("17 " + scope.token + "\n")
            scope.thread.join(5)
            timing = dict(scope.timing)
            names = ["started_ns", "scope_created_ns", "pid_read_ns", "pid_matched_ns", "attached_ns", "ready_ns"]
            self.assertEqual([timing[name] for name in names], sorted(timing[name] for name in names))
            with mock.patch.object(Path, "rmdir"):  # a real cgroup directory takes its files with it
                receipt = scope.finish()
            finish = receipt["finish_monotonic_ns"]
            self.assertLessEqual(timing["ready_ns"], finish["started_ns"])
            self.assertLessEqual(finish["started_ns"], finish["completed_ns"])
            self.assertEqual(receipt["handshake_monotonic_ns"]["attached_ns"], timing["attached_ns"])


class ProxyTests(unittest.TestCase):
    def proxy(self, arm, scope=Scope):
        proxy = module.ScopeProxy.__new__(module.ScopeProxy)
        proxy.arm = arm
        proxy.adapter = SimpleNamespace(run_id="run", socket="native", timeout=10,
                                        workspace=Path("/workspace"), root=Path("/owned"),
                                        config={"container_workspace": "/app", "image_id": "image"})
        proxy.scope_factory = scope
        proxy.scopes = {}
        proxy.lock = threading.Lock()
        proxy.emit = lambda *_args, **_kwargs: None
        calls = []

        def rpc(_socket, request, _timeout):
            calls.append(request)
            return {"ok": True, "owner_id": "owner", "run_id": "run"}

        proxy.rpc = rpc
        return proxy, calls

    def request(self, op, **fields):
        return {"v": 1, "run_id": "run", "op": op, "tool_name": "exec",
                "call_id": "call", "sandbox_container": "container", **fields}

    def test_persistent_adds_scope_without_checkpoint_or_evidence(self):
        proxy, calls = self.proxy("persistent")
        started = proxy.request(self.request("tool_start"))
        self.assertEqual(started["directive"]["scope_control_key"], "owned")
        ended = proxy.request(self.request("tool_end", success=True))
        self.assertTrue(ended["execution_scope"]["complete"])
        self.assertFalse(ended["execution_scope"]["evidence_enabled"])
        self.assertEqual([item["op"] for item in calls], ["tool_start", "tool_end"])

    def test_residual_scope_forwards_failed_end_and_preserves_receipt(self):
        class Residual(Scope):
            complete = False
        proxy, calls = self.proxy("persistent", Residual)
        proxy.request(self.request("tool_start"))
        receipt = proxy.request(self.request("tool_end", success=True))
        self.assertFalse(receipt["execution_scope"]["complete"])
        self.assertFalse(calls[-1]["success"])

    def test_native_controller_retains_observe_dynamic_scope_policy(self):
        for arm in ["observe", "base", "opt"]:
            proxy, calls = self.proxy(arm)
            request = self.request("tool_start")
            proxy.request(request)
            self.assertIs(calls[0], request)
            self.assertEqual(proxy.scopes, {})

    def test_stale_owner_rejected_before_forwarded_mutation(self):
        proxy, calls = self.proxy("persistent")
        with self.assertRaisesRegex(RuntimeError, "stale resident owner"):
            proxy.request(self.request("tool_start", owner_id="old-owner"))
        self.assertEqual([item["op"] for item in calls], ["status"])

    def test_failed_drain_retained_for_owned_cleanup(self):
        class Failed(Scope):
            def finish(self):
                raise RuntimeError("drain failed")
        proxy, calls = self.proxy("persistent", Failed)
        proxy.request(self.request("tool_start"))
        with self.assertRaisesRegex(RuntimeError, "drain failed"):
            proxy.request(self.request("tool_end"))
        self.assertIn("call", proxy.scopes)
        self.assertEqual([item["op"] for item in calls], ["tool_start"])


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="afs-", dir="/tmp")
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "proxy.sock"
        self.adapter = SimpleNamespace(run_id="run", socket="native", timeout=10)
        self.servers = []
        socketserver_init = module.socketserver.ThreadingUnixStreamServer.__init__

        def record(server, *args, **kwargs):
            self.servers.append(server)
            return socketserver_init(server, *args, **kwargs)

        self.patch = mock.patch.object(module.socketserver.ThreadingUnixStreamServer, "__init__", record)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.addCleanup(self.release_servers)

    def release_servers(self):
        # Also release the intentionally leaked pre-fix FD in red runs.
        for server in self.servers:
            server.socket.close()

    def create(self):
        return module.ScopeProxy(self.adapter, "observe", self.path,
                                 rpc=lambda *_args: {"ok": True})

    def test_constructor_chmod_failure_removes_owned_socket(self):
        original = PermissionError("chmod failed")
        with mock.patch.object(Path, "chmod", side_effect=original):
            with self.assertRaises(PermissionError) as caught:
                self.create()
        self.assertIs(caught.exception, original)
        self.assertEqual(self.servers[0].socket.fileno(), -1)
        self.assertFalse(self.path.exists())
        self.assertFalse(any(thread.name == "pi-scope-proxy" for thread in threading.enumerate()))

    def test_constructor_thread_start_failure_closes_fd_and_socket(self):
        original = RuntimeError("thread start failed")
        with mock.patch.object(threading.Thread, "start", side_effect=original):
            with self.assertRaises(RuntimeError) as caught:
                self.create()
        self.assertIs(caught.exception, original)
        self.assertEqual(self.servers[0].socket.fileno(), -1)
        self.assertFalse(self.path.exists())
        self.assertFalse(any(thread.name == "pi-scope-proxy" for thread in threading.enumerate()))

    def test_failed_start_does_not_call_blocking_shutdown(self):
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("start failed")), \
             mock.patch.object(module.ScopeServer, "shutdown",
                               side_effect=AssertionError("shutdown before serve_forever")) as shutdown:
            with self.assertRaisesRegex(RuntimeError, "start failed"):
                self.create()
        shutdown.assert_not_called()
        self.assertEqual(self.servers[0].socket.fileno(), -1)

    def test_constructor_retains_original_and_cleanup_error(self):
        original = PermissionError("chmod failed")
        with mock.patch.object(Path, "chmod", side_effect=original), \
             mock.patch.object(Path, "unlink", side_effect=OSError("unlink failed")):
            with self.assertRaises(PermissionError) as caught:
                self.create()
        self.assertIs(caught.exception, original)
        self.assertIn("unlink failed", str(caught.exception.proxy_cleanup))
        self.assertEqual(self.servers[0].socket.fileno(), -1)
        self.assertTrue(self.path.exists())

    def test_constructor_interrupt_releases_and_reraises(self):
        original = KeyboardInterrupt("constructor interrupted")
        with mock.patch.object(Path, "chmod", side_effect=original):
            with self.assertRaises(KeyboardInterrupt) as caught:
                self.create()
        self.assertIs(caught.exception, original)
        self.assertEqual(self.servers[0].socket.fileno(), -1)
        self.assertFalse(self.path.exists())

    def test_thread_start_failure_after_launch_stops_service(self):
        thread_start = threading.Thread.start
        threads = []

        def start(thread):
            threads.append(thread)
            thread_start(thread)
            raise RuntimeError("start interrupted after launch")

        with mock.patch.object(threading.Thread, "start", start):
            with self.assertRaisesRegex(RuntimeError, "start interrupted after launch"):
                self.create()
        self.assertFalse(threads[0].is_alive())
        self.assertEqual(self.servers[0].socket.fileno(), -1)
        self.assertFalse(self.path.exists())

    def test_cleanup_preserves_replaced_socket(self):
        proxy = self.create()
        self.path.unlink()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as replacement:
            replacement.bind(str(self.path))
            identity = self.path.lstat()
            errors = []
            try:
                proxy.close()
            except RuntimeError as error:
                errors.append(str(error))
            self.assertTrue(self.path.exists())
            self.assertEqual(self.path.lstat().st_ino, identity.st_ino)
        self.assertTrue(any("identity" in error for error in errors))
        self.assertEqual(proxy.server.socket.fileno(), -1)
        self.assertFalse(proxy.thread.is_alive())

    def test_socket_identity_checks_are_lifecycle_only(self):
        original_lstat = Path.lstat
        reads, calls = [], []

        def lstat(path, *args, **kwargs):
            reads.append(str(path))
            return original_lstat(path, *args, **kwargs)

        with mock.patch.object(Path, "lstat", lstat):
            for _ in range(2):
                proxy = self.create()
                proxy.rpc = lambda _socket, request, _timeout: calls.append(request) or {"ok": True}
                after_create = len(reads)
                try:
                    self.assertGreater(after_create, 0)
                    for operation in ("tool_start", "status", "tool_end"):
                        request = {"v": 1, "run_id": "run", "op": operation}
                        self.assertTrue(proxy.request(request)["ok"])
                    self.assertEqual(len(reads), after_create)
                finally:
                    proxy.close()
                self.assertEqual(len(reads), after_create + 1)
                proxy.close()
                self.assertEqual(len(reads), after_create + 1)
        self.assertEqual(len(calls), 6)

    def test_shutdown_timeout_reports_failure_and_still_closes_fd(self):
        proxy = self.create()
        event = proxy.server._BaseServer__is_shut_down
        try:
            with mock.patch.object(event, "wait", return_value=False) as wait:
                with self.assertRaisesRegex(RuntimeError, "shutdown.*deadline"):
                    proxy.close()
                self.assertGreater(wait.call_args.args[0], 0)
                self.assertLessEqual(wait.call_args.args[0], 5)
            self.assertEqual(proxy.server.socket.fileno(), -1)
            self.assertFalse(proxy.thread.is_alive())
        finally:
            proxy.close()

    def test_close_failure_retains_scope_for_explicit_retry(self):
        proxy = self.create()
        scope = Scope()
        scope.finish = mock.Mock(side_effect=[RuntimeError("drain failed"), {"complete": True}])
        proxy.scopes["owned"] = scope
        with self.assertRaisesRegex(RuntimeError, "drain failed"):
            proxy.close()
        self.assertIs(proxy.scopes["owned"], scope)
        self.assertEqual(proxy.server.socket.fileno(), -1)
        self.assertFalse(proxy.thread.is_alive())
        self.assertFalse(self.path.exists())
        proxy.close()
        self.assertEqual(proxy.scopes, {})
        self.assertEqual(scope.finish.call_count, 2)

    def test_real_wire_keeps_response_and_thread_closure(self):
        proxy = self.create()
        calls = []
        proxy.rpc = lambda _socket, request, _timeout: calls.append(request) or {"ok": True, "original": "response"}
        request = {"v": 1, "run_id": "run", "op": "status"}
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(2)
                client.connect(str(self.path))
                client.sendall(json.dumps(request).encode() + b"\n")
                with client.makefile("rb") as stream:
                    self.assertEqual(json.loads(stream.readline()), {"ok": True, "original": "response"})
            self.assertEqual(calls, [request])
        finally:
            proxy.close()
        self.assertFalse(proxy.thread.is_alive())
        self.assertFalse(self.path.exists())


class PersistentScopeInspectTests(unittest.TestCase):
    """The persistent arm reads its container from the Engine API, not the CLI."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="afs-", dir="/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "proc/123").mkdir(parents=True)
        (self.root / "proc/123/cgroup").write_text("0::/docker/sandbox\n")
        (self.root / "cgroup/docker/sandbox").mkdir(parents=True)
        (self.root / "control").mkdir()
        self.container = dict(Image="sha256:image", State=dict(Running=True, Pid=123),
                              Mounts=[dict(Source=str(self.root / "workspace"), Destination="/workspace")])

    def serve(self, status, body):
        import http.server
        import socketserver

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.server.paths.append(self.path)
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = socketserver.UnixStreamServer(str(self.root / "docker.sock"), Handler)
        server.paths = []
        thread = threading.Thread(target=server.serve_forever, kwargs=dict(poll_interval=0.01), daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join()))
        environment = mock.patch.dict(module.os.environ, {"DOCKER_HOST": "unix://" + str(self.root / "docker.sock")})
        environment.start()
        self.addCleanup(environment.stop)
        return server

    def scope(self, image="sha256:image"):
        return module.PersistentScope("call", "sandbox", self.root / "workspace", "/workspace", image,
                                      self.root / "control", cgroup_root=self.root / "cgroup",
                                      proc_root=self.root / "proc")

    def test_scope_reads_the_container_from_the_engine_api(self):
        server = self.serve(200, json.dumps(self.container).encode())
        with mock.patch("subprocess.run", side_effect=AssertionError("no docker CLI")), \
             mock.patch("subprocess.check_output", side_effect=AssertionError("no docker CLI")):
            scope = self.scope()
        scope.stop.set()
        scope.thread.join(timeout=5)
        self.assertEqual(server.paths, ["/containers/sandbox/json"])
        self.assertEqual(scope.parent_relative, "docker/sandbox")
        self.assertTrue(scope.path.is_dir())

    def test_identity_mismatch_and_missing_container_create_no_scope(self):
        self.serve(200, json.dumps(self.container).encode())
        with self.assertRaisesRegex(RuntimeError, "image/running identity differs"):
            self.scope(image="sha256:other")
        self.assertEqual(list((self.root / "cgroup/docker/sandbox").iterdir()), [])

    def test_missing_container_and_remote_daemon_are_errors(self):
        self.serve(404, b'{"message":"No such container: sandbox"}')
        with self.assertRaisesRegex(RuntimeError, "HTTP 404"):
            self.scope()
        with mock.patch.dict(module.os.environ, {"DOCKER_HOST": "tcp://127.0.0.1:2375"}):
            with self.assertRaisesRegex(RuntimeError, "local unix socket"):
                self.scope()
        self.assertEqual(list((self.root / "cgroup/docker/sandbox").iterdir()), [])

    def test_attach_matches_only_members_of_the_container_cgroup(self):
        self.serve(200, json.dumps(self.container).encode())
        for pid, cgroup in (("200", "docker/sandbox"), ("300", "other")):
            (self.root / "proc" / pid).mkdir()
            (self.root / "proc" / pid / "status").write_text(f"Name:\tsh\nNSpid:\t{pid}\t7\n")
            (self.root / "proc" / pid / "cgroup").write_text(f"0::/{cgroup}\n")
        (self.root / "cgroup/docker/sandbox/cgroup.procs").write_text("123\n200\n")
        scope = self.scope()
        directive = scope.directive()
        # The PID is found among the container cgroup's members, not by listing /proc.
        with mock.patch.object(Path, "iterdir", side_effect=AssertionError("scanned /proc")):
            (self.root / "control" / directive["scope_control_key"] / "pid").write_text(
                "7 " + directive["scope_control_token"] + "\n")
            scope.thread.join(timeout=5)
        self.assertIsNone(scope.failure)
        self.assertTrue(scope.attached)
        self.assertEqual(scope.pid, 200)
        self.assertEqual((scope.path / "cgroup.procs").read_text(), "200\n")
        self.assertEqual(list(scope.timing), ["started_ns", "scope_created_ns", "pid_read_ns", "pid_matched_ns", "attached_ns", "ready_ns"])
        self.assertEqual(list(scope.timing.values()), sorted(scope.timing.values()))


if __name__ == "__main__":
    unittest.main()
