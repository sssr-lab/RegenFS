"""First-party transport and persistent-arm cgroup instrumentation.

Observe/dynamic requests and their scope policy pass to the existing resident
owner unchanged. Persistent keeps controller=None/ACK0: this proxy adds only
actual process attachment/drain, never evidence, ADD/PIN, journal or checkpoints.
"""
from __future__ import annotations

import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import socketserver
import stat
import threading
import time
import urllib.parse

MAX_MESSAGE = 1024 * 1024


class ProxyCleanupErrors(RuntimeError):
    def __init__(self, failures):
        self.failures = tuple(failures)
        super().__init__("; ".join(f"{phase}: {type(error).__name__}: {error}"
                                  for phase, error in failures))


class ScopeServer(socketserver.ThreadingUnixStreamServer):
    def shutdown(self, timeout=5):
        # BaseServer.shutdown waits without a deadline. Use the same stdlib
        # flag/event handshake, retaining serve_forever's existing poll interval.
        self._BaseServer__shutdown_request = True
        if not self._BaseServer__is_shut_down.wait(timeout):
            raise RuntimeError("RegenFS proxy shutdown deadline exceeded")


def load_original_rpc(harness):
    path = Path(harness) / "agentfs_controller_service.py"
    spec = importlib.util.spec_from_file_location("agentsfs_pi_original_rpc", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.rpc


def docker_inspect(container, timeout=10):
    """The object `docker inspect` prints, read from the local Docker Engine API."""
    host = os.environ.get("DOCKER_HOST", "unix:///var/run/docker.sock")
    if not host.startswith("unix://"):
        raise RuntimeError("Docker Engine API requires a local unix socket")
    path = "/containers/" + urllib.parse.quote(container, safe="") + "/json"
    connection = http.client.HTTPConnection("localhost", timeout=timeout)
    connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        connection.sock.settimeout(timeout)
        connection.sock.connect(host[len("unix://"):])
        connection.request("GET", path)
        response = connection.getresponse()
        body = response.read()
    except http.client.HTTPException as error:
        raise RuntimeError(f"Docker Engine API {path}: {error}") from error
    finally:
        connection.close()
    if response.status != 200:
        raise RuntimeError(f"Docker Engine API {path}: HTTP {response.status}")
    return json.loads(body)


def cgroup_relative(pid, proc_root=Path("/proc")):
    for line in (Path(proc_root) / str(pid) / "cgroup").read_text().splitlines():
        if line.startswith("0::"):
            relative = line[3:].lstrip("/")
            if ".." in Path(relative).parts:
                raise RuntimeError("unsafe native cgroup membership")
            return relative
    raise RuntimeError("unified cgroup v2 membership unavailable")


class PersistentScope:
    """Own one cgroup/PID-token handshake; no policy/evidence interfaces."""

    def __init__(self, call_id, container, workspace, container_workspace, image_id,
                 control_root, *, cgroup_root=Path("/sys/fs/cgroup"), proc_root=Path("/proc")):
        # Monotonic step times of the handshake, kept in the receipt.
        self.timing = dict(started_ns=time.monotonic_ns())
        inspected = docker_inspect(container)
        if inspected.get("Image") != image_id or not inspected.get("State", {}).get("Running"):
            raise RuntimeError("persistent scope container image/running identity differs")
        if not any(mount.get("Source") == str(workspace) and mount.get("Destination") == container_workspace
                   for mount in inspected.get("Mounts", [])):
            raise RuntimeError("persistent scope container workspace mount differs")
        self.proc_root = Path(proc_root)
        self.cgroup_root = Path(cgroup_root)
        self.parent_relative = cgroup_relative(inspected["State"]["Pid"], self.proc_root)
        self.key = "pi-tool-" + hashlib.sha256(call_id.encode()).hexdigest()[:12] + "-" + secrets.token_hex(4)
        self.token = secrets.token_hex(16)
        self.path = self.cgroup_root / self.parent_relative / self.key
        self.control = Path(control_root) / self.key
        self.path.mkdir(mode=0o700)
        try:
            self.control.mkdir(mode=0o700)
        except Exception:
            self.path.rmdir()
            raise
        self.stop = threading.Event()
        self.attached = False
        self.failure = None
        self.pid = None
        self.timing["scope_created_ns"] = time.monotonic_ns()
        self.thread = threading.Thread(target=self._attach, name="pi-persistent-attach", daemon=True)
        self.thread.start()

    def directive(self):
        return dict(scope_control_key=self.key, scope_control_token=self.token)

    def _signal(self, name):
        temporary = self.control / ("." + name + ".pending")
        temporary.write_text(self.token + "\n")
        temporary.replace(self.control / name)

    def _attach(self):
        deadline = time.monotonic() + 4
        try:
            while not self.stop.is_set() and time.monotonic() < deadline:
                try:
                    fields = (self.control / "pid").read_text().split()
                except FileNotFoundError:
                    self.stop.wait(.01)
                    continue
                if len(fields) != 2 or not fields[0].isdigit() or fields[1] != self.token:
                    raise RuntimeError("invalid persistent scope PID/token assertion")
                self.timing["pid_read_ns"] = time.monotonic_ns()
                namespace_pid = int(fields[0])
                matches = []
                # Only direct members of the verified container cgroup can match,
                # so read their PIDs instead of every process in /proc.
                members = (self.cgroup_root / self.parent_relative / "cgroup.procs").read_text().split()
                for entry in (self.proc_root / member for member in members):
                    try:
                        ids = next(line for line in (entry / "status").read_text().splitlines()
                                   if line.startswith("NSpid:")).split()[1:]
                        if ids and int(ids[-1]) == namespace_pid and cgroup_relative(entry.name, self.proc_root) == self.parent_relative:
                            matches.append(int(entry.name))
                    except (OSError, StopIteration, ValueError, RuntimeError):
                        continue
                if len(matches) != 1:
                    raise RuntimeError("persistent scope PID is not unique in the verified container cgroup")
                if self.stop.is_set():
                    return
                self.timing["pid_matched_ns"] = time.monotonic_ns()
                self.pid = matches[0]
                (self.path / "cgroup.procs").write_text(str(self.pid) + "\n")
                if str(self.pid) not in (self.path / "cgroup.procs").read_text().split():
                    raise RuntimeError("persistent cgroup attachment did not take effect")
                self.attached = True
                self.timing["attached_ns"] = time.monotonic_ns()
                self._signal("ready")
                self.timing["ready_ns"] = time.monotonic_ns()
                return
            raise RuntimeError("persistent scope attachment deadline/cancellation")
        except Exception as error:
            self.failure = str(error)
            try:
                self._signal("abort")
            except OSError:
                pass

    def residual_processes(self, limit=16):
        """Program names (comm, no arguments) left in this tool cgroup: diagnostics only."""
        names = []
        for procs in sorted(self.path.rglob("cgroup.procs")):
            try:
                members = procs.read_text().split()
            except OSError:
                continue
            for pid in members:
                try:
                    names.append((self.proc_root / pid / "comm").read_text().strip())
                except OSError:
                    names.append("?")
                if len(names) >= limit:
                    return names
        return names

    def finish(self):
        finish_started_ns = time.monotonic_ns()
        self.stop.set()
        self.thread.join(timeout=5)
        if self.thread.is_alive():
            raise RuntimeError("persistent attach helper did not stop")
        def populated():
            events = dict(line.split() for line in (self.path / "cgroup.events").read_text().splitlines())
            if events.get("populated") not in {"0", "1"}:
                raise RuntimeError("native cgroup subtree population proof unavailable")
            return events["populated"] == "1"

        background = populated()
        residual = []
        if background:
            residual = self.residual_processes()
            kill = self.path / "cgroup.kill"
            if not kill.exists():
                raise RuntimeError("native cgroup.kill unavailable; cannot safely drain residual writers")
            kill.write_text("1\n")
            deadline = time.monotonic() + 2
            while populated():
                if time.monotonic() >= deadline:
                    raise RuntimeError("persistent native cgroup failed to drain")
                time.sleep(.01)
        receipt = dict(scope="cgroup", cgroup_path=str(self.path), attached=self.attached,
                       host_pid=self.pid, drained=True, background_violation=background,
                       residual_processes=residual,
                       complete=self.attached and not background and self.failure is None,
                       attach_error=self.failure, evidence_enabled=False,
                       handshake_monotonic_ns=dict(self.timing))
        shutil.rmtree(self.control)
        # Empty descendants still prevent rmdir; remove only this owned subtree.
        for descendant in sorted(self.path.rglob("*"), key=lambda path: len(path.parts), reverse=True):
            if descendant.is_dir():
                descendant.rmdir()
        self.path.rmdir()
        receipt["finish_monotonic_ns"] = dict(started_ns=finish_started_ns, completed_ns=time.monotonic_ns())
        return receipt


class ScopeProxy:
    def __init__(self, adapter, arm, path, *, emit=None, scope_factory=PersistentScope, rpc=None):
        self.adapter, self.arm, self.path = adapter, arm, Path(path)
        self.emit = emit or (lambda *_args, **_kwargs: None)
        self.scope_factory = scope_factory
        self.rpc = rpc or load_original_rpc(adapter.runtime)
        self.scopes = {}
        self.lock = threading.Lock()
        self.server = self.thread = None
        self._server_closed = False
        self._bound = False
        self._socket_identity = None
        if self.path.exists():
            raise RuntimeError("owned RegenFS proxy socket already exists")
        proxy = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                try:
                    line = self.rfile.readline(MAX_MESSAGE + 1)
                    if not line or len(line) > MAX_MESSAGE:
                        raise ValueError("invalid RegenFS bridge wire message")
                    response = proxy.request(json.loads(line))
                except Exception as error:
                    response = dict(ok=False, error=str(error))
                self.wfile.write(json.dumps(response).encode() + b"\n")

        try:
            self.server = ScopeServer(str(self.path), Handler, bind_and_activate=False)
            self.server.daemon_threads = True
            self.server.server_bind()
            self._bound = True
            self._socket_identity = self._identity(self.path.lstat())
            self.server.server_activate()
            self.path.chmod(0o600)
            self.thread = threading.Thread(target=self.server.serve_forever, name="pi-scope-proxy", daemon=True)
            self.thread.start()
        except BaseException as error:
            try:
                self.close()
            except BaseException as cleanup:
                error.proxy_cleanup = cleanup
            raise

    @staticmethod
    def _identity(metadata):
        if not stat.S_ISSOCK(metadata.st_mode):
            raise RuntimeError("RegenFS proxy socket identity is not a socket")
        return metadata.st_dev, metadata.st_ino, stat.S_IFMT(metadata.st_mode)

    def _unlink_socket(self):
        if not self._bound:
            return
        try:
            identity = self._identity(self.path.lstat())
        except FileNotFoundError:
            self._bound = False
            return
        if identity != self._socket_identity:
            raise RuntimeError("RegenFS proxy socket identity changed; preserving path")
        self.path.unlink()
        self._bound = False

    def request(self, request):
        if request.get("v") != 1 or request.get("run_id") != self.adapter.run_id:
            raise ValueError("stale bridge protocol/run identity")
        op = request.get("op")
        # Preflight narrows a stale-owner race, but the original service does
        # not implement atomic owner assertions. Recovery must stop old clients.
        if request.get("owner_id"):
            status = self.rpc(self.adapter.socket, dict(v=1, run_id=self.adapter.run_id, op="status"), self.adapter.timeout)
            if status.get("owner_id") != request["owner_id"]:
                raise RuntimeError("stale resident owner assertion rejected by bridge before mutation")
        if self.arm != "persistent" or request.get("tool_name") != "exec":
            return self.rpc(self.adapter.socket, request, self.adapter.timeout)
        call_id = request.get("call_id")
        if op == "tool_start":
            response = self.rpc(self.adapter.socket, request, self.adapter.timeout)
            try:
                scope = self.scope_factory(call_id, request["sandbox_container"], self.adapter.workspace,
                                           self.adapter.config["container_workspace"], self.adapter.config["image_id"],
                                           self.adapter.root / "scope-control")
                with self.lock:
                    self.scopes[call_id] = scope
                response["directive"] = scope.directive()
            except Exception:
                self.rpc(self.adapter.socket, dict(v=1, run_id=self.adapter.run_id, op="tool_end",
                                                  call_id=call_id, tool_name="exec", success=False, exit_code=None),
                         self.adapter.timeout)
                raise
            return response
        if op == "tool_end":
            with self.lock:
                scope = self.scopes.get(call_id)
            if scope is None:
                raise RuntimeError("persistent tool_end has no owned cgroup scope")
            receipt = scope.finish()
            with self.lock:
                self.scopes.pop(call_id, None)
            self.emit("agentsfs.persistent.scope", receipt=receipt, call_id=call_id)
            native_request = dict(request)
            if not receipt["complete"]:
                native_request["success"] = False
            response = self.rpc(self.adapter.socket, native_request, self.adapter.timeout)
            response["execution_scope"] = receipt
            return response
        return self.rpc(self.adapter.socket, request, self.adapter.timeout)

    def close(self):
        failures = []

        def attempt(phase, operation):
            try:
                operation()
                return True
            except BaseException as error:
                failures.append((phase, error))
                return False

        deadline = time.monotonic() + 5
        if self.thread is not None and self.thread.is_alive():
            attempt("shutdown", lambda: self.server.shutdown(timeout=max(0, deadline - time.monotonic())))
        if self.server is not None and not self._server_closed:
            self._server_closed = attempt("server_close", self.server.server_close)
        if self.thread is not None and self.thread.ident is not None:
            attempt("thread_join", lambda: self.thread.join(timeout=max(0, deadline - time.monotonic())))
            if self.thread.is_alive():
                failures.append(("thread_join", RuntimeError("RegenFS proxy service thread did not stop")))
        with self.lock:
            scopes = list(self.scopes.items())
        for call_id, scope in scopes:
            if attempt("persistent_scope", scope.finish):
                with self.lock:
                    self.scopes.pop(call_id, None)
        attempt("socket_unlink", self._unlink_socket)
        if failures:
            cleanup = ProxyCleanupErrors(failures)
            for _phase, error in failures:
                if not isinstance(error, Exception):
                    error.proxy_cleanup = cleanup
                    raise error
            raise cleanup from failures[0][1]
