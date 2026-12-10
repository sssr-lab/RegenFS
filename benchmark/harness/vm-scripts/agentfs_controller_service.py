#!/usr/bin/env python3
"""Per-run checkpoint owner. Private JSON-line RPC; one workspace lease and saver."""

from __future__ import annotations
import time

# When this interpreter began running the service (monotonic ns), for the
# startup timeline sent with the ready notification (serve --ready-fd).
STARTED_NS = time.monotonic_ns()

import argparse
from collections import OrderedDict
import importlib.util
import json
import os
from pathlib import Path
import queue
import selectors
import signal
import socket
import socketserver
import sys
import threading
import uuid

VERSION = 1
TOOL_WAIT_PROTOCOL = 'native-before-tool-wait-v1'
MAX_MESSAGE = 1024 * 1024
MUTATIONS = frozenset({"exec", "write", "edit", "apply_patch"})
WORKSPACE_TOOLS = MUTATIONS | {"read"}
MAX_INCARNATIONS = 16


def rpc(socket_path, request, timeout=660):
    payload = json.dumps(request).encode() + b"\n"
    if len(payload) > MAX_MESSAGE:
        raise ValueError("controller request too large")
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(timeout)
        connection.connect(str(socket_path))
        connection.sendall(payload)
        with connection.makefile("rb") as stream:
            line = stream.readline(MAX_MESSAGE + 1)
    if not line or len(line) > MAX_MESSAGE:
        raise RuntimeError("invalid controller response")
    result = json.loads(line)
    if result.get("ok") is not True:
        raise RuntimeError(result.get("error", "controller request failed"))
    return result


class CheckpointOwner:
    def __init__(
        self, controller, checkpoint, state_dir, run_id, timeout=600, cancel_tool=None, before_checkpoint=None
    ):
        self.controller = controller
        self.checkpoint = checkpoint
        self.before_checkpoint = before_checkpoint
        self.cancel_tool = cancel_tool or (lambda _: None)
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.owner_id = uuid.uuid4().hex
        self.lease_sequence = 0  # Observability identity; never a checkpoint sequence.
        self.timeout = timeout
        self.condition = threading.Condition()
        self.controller_lock = threading.RLock()
        self.active = None
        self.sequence = 0
        self.completed = 0
        self.failure = None
        self.closed = False
        self.draining = False
        self.saving = False
        self.receipts = OrderedDict()
        self.incarnations = {}
        saved_incarnations = getattr(controller, "incarnations", {})
        if not isinstance(saved_incarnations, dict):
            saved_incarnations = {}
        for session_id, incarnation in saved_incarnations.items():
            if not isinstance(session_id, str) or not isinstance(incarnation, dict):
                continue
            assertion = {key: incarnation.get(key) for key in (
                "session_id", "spawner_session_id", "container_name",
                "workspace_root", "container_workspace")}
            if assertion["session_id"] != session_id:
                continue
            self.incarnations[session_id] = {
                "assertion": assertion,
                "result": {key: incarnation.get(key) for key in (
                    "incarnation_id", "manifest_id", "manifest_version")},
            }
        self.jobs = queue.Queue()
        self.metrics_jobs = queue.Queue()
        self.pending_metrics = 0
        self.metrics_worker = threading.Thread(
            target=self._collect_metrics, name="agentfs-metrics", daemon=True
        )
        self.metrics_worker.start()
        self.worker = threading.Thread(
            target=self._work, name="agentfs-save", daemon=True
        )
        self.worker.start()
        self.prefetch_stop = threading.Event()
        self.prefetcher = threading.Thread(
            target=self._prefetch, name="agentfs-prefetch", daemon=True
        )
        self.prefetcher.start()

    def _prefetch(self):
        delay = 0.25
        previous_call = None
        failed_call = None
        while not self.prefetch_stop.wait(delay):
            with self.condition:
                active = self.active
                prefetch = getattr(self.controller, "prefetch_active_tool", None)
                if (
                    self.closed
                    or self.failure
                    or not active
                    or active["tool_name"] != "exec"
                    or prefetch is None
                    or active["call_id"] == failed_call
                ):
                    delay = 0.25
                    continue
                if not self.controller_lock.acquire(blocking=False):
                    continue
                call_id = active["call_id"]
            started = time.monotonic_ns()
            failure = None
            try:
                progress = prefetch(call_id)
            except Exception as error:
                # Tentative paging never replaces the final drained export.
                self.controller.invalidate_prefetch(call_id)
                failed_call = call_id
                failure = f"controller prefetch failed: {error}"
            finally:
                self.controller_lock.release()
            if failure is not None:
                self._event("tool_prefetch_incomplete", call_id=call_id, error=failure)
                continue
            self._event(
                "tool_prefetch",
                call_id=call_id,
                analysis_ns=time.monotonic_ns() - started,
                **progress,
            )
            delay = (
                0.25
                if call_id != previous_call or progress["changed_roots"]
                else min(2.0, delay * 2)
            )
            previous_call = call_id

    def _event(self, name, **data):
        with (self.state_dir / "service-events.jsonl").open("a") as out:
            out.write(
                json.dumps(
                    {
                        "event": name,
                        "at_ns": time.monotonic_ns(),
                        "run_id": self.run_id,
                        "owner_id": self.owner_id,
                        **data,
                    }
                )
                + "\n"
            )

    def _costs(self):
        """Return and reset this thread's controller step costs (diagnostic)."""
        take = getattr(self.controller, "take_costs", None)
        return take() if take is not None else None

    def _check(self):
        if self.failure:
            raise RuntimeError(self.failure)
        if self.closed:
            raise RuntimeError("controller is closed")

    def _wait(self, active=False, metrics=False, timing=None):
        deadline = time.monotonic() + self.timeout
        if timing is not None:
            timing.update(wait_started_monotonic_ns=time.monotonic_ns(),
                          condition_wait_count=0, condition_wait_ns=0, status='pending',
                          pending_save_at_entry=self.saving,
                          active_lease_at_entry=self.active is not None,
                          save_sequence_at_entry=self.sequence,
                          completed_save_sequence_at_entry=self.completed)
            self._event('before_tool_wait_started', **timing)
            timing['status'] = 'failed'
        while (
            self.saving
            or (active and self.active is not None)
            or (metrics and self.pending_metrics)
        ):
            self._check()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("controller barrier timed out")
            started = time.monotonic_ns() if timing is not None else None
            try:
                self.condition.wait(remaining)
            finally:
                if timing is not None:
                    timing['condition_wait_ns'] += time.monotonic_ns() - started
                    timing['condition_wait_count'] += 1
        self._check()
        if timing is not None:
            timing['status'] = 'passed'

    def _status(self):
        return {
            "ok": True,
            "run_id": self.run_id,
            "owner_id": self.owner_id,
            "sequence": self.sequence,
            "completed_sequence": self.completed,
            "saving": self.saving,
            "active_call": self.active["call_id"] if self.active else None,
        }

    def request(self, request):
        if (
            type(request.get("v")) is not int
            or request.get("v") != VERSION
            or request.get("run_id") != self.run_id
        ):
            raise ValueError("stale controller protocol or run identity")
        op = request.get("op")
        with self.condition:
            self._check()
            if op == "status":
                return self._status()
            if op == "register_incarnation":
                register_started_ns = time.monotonic_ns()
                if self.active is not None or self.saving:
                    raise RuntimeError("incarnation registration busy")
                session_id = request.get("session_id")
                spawner = request.get("spawner_session_id")
                container = request.get("container_name")
                workspace = request.get("workspace_root")
                container_workspace = request.get("container_workspace")
                if (
                    not isinstance(session_id, str)
                    or not session_id
                    or len(session_id) > 512
                    or (spawner is not None and
                        (not isinstance(spawner, str) or not spawner or len(spawner) > 512))
                    or not isinstance(container, str)
                    or not container
                    or len(container) > 128
                    or not isinstance(workspace, str)
                    or not workspace.startswith("/")
                    or not isinstance(container_workspace, str)
                    or not container_workspace.startswith("/")
                ):
                    raise ValueError("invalid incarnation registration")
                if spawner == session_id or (
                    spawner is not None and spawner not in self.incarnations
                ):
                    raise ValueError("incarnation spawner is not registered")
                assertion = {
                    "session_id": session_id,
                    "spawner_session_id": spawner,
                    "container_name": container,
                    "workspace_root": workspace,
                    "container_workspace": container_workspace,
                }
                prior = self.incarnations.get(session_id)
                if prior is not None and prior["assertion"] != assertion:
                    raise ValueError("session incarnation registration changed")
                cold = (getattr(self.controller, "incarnations", None) or {}).get(session_id)
                if prior is not None and isinstance(cold, dict) and cold.get("validated") is not True:
                    # A restarted owner loaded this registration unvalidated, and
                    # after a restore its kernel manifest is gone. Revalidate it
                    # now, as the first tool start would, so the restore's
                    # resumption pays it rather than the agent's first tool
                    #. Its durable effects are the same, earlier.
                    self._costs()
                    with self.controller_lock:
                        result = self.controller.revalidate_incarnation(
                            session_id=session_id, container_name=container,
                            workspace_root=workspace, container_workspace=container_workspace)
                    prior["result"] = {key: result[key] for key in
                                       ("incarnation_id", "manifest_id", "manifest_version")}
                    self._event("incarnation_revalidated", **assertion, **prior["result"],
                                persistent_only=result.get("persistent_only"), costs=self._costs(),
                                started_monotonic_ns=register_started_ns, completed_monotonic_ns=time.monotonic_ns())
                if prior is None:
                    if len(self.incarnations) >= MAX_INCARNATIONS:
                        raise RuntimeError("incarnation registry capacity exceeded")
                    result = (
                        self.controller.register_incarnation(**assertion)
                        if self.controller is not None
                        else {"incarnation_id": len(self.incarnations) + 1,
                              "manifest_id": 0, "manifest_version": 0}
                    )
                    if not isinstance(result, dict):
                        raise RuntimeError("invalid incarnation registration result")
                    self.incarnations[session_id] = {
                        "assertion": assertion,
                        "result": result,
                    }
                    self._event("incarnation_registered", **assertion, **result,
                                started_monotonic_ns=register_started_ns, completed_monotonic_ns=time.monotonic_ns())
                return {**self._status(), **self.incarnations[session_id]["result"]}
            if op == "tool_start":
                if self.draining:
                    raise RuntimeError("controller is draining")
                call_id, tool = request.get("call_id"), request.get("tool_name")
                if (
                    not isinstance(call_id, str)
                    or not call_id
                    or len(call_id) > 200
                    or tool not in WORKSPACE_TOOLS
                ):
                    raise ValueError("invalid workspace tool identity")
                if self.active and self.active["call_id"] == call_id:
                    raise ValueError("duplicate active tool start")
                if call_id in self.receipts:
                    raise ValueError("completed tool identity cannot be reused")
                session_id = request.get("session_id")
                registered = self.incarnations.get(session_id)
                if registered is None:
                    raise RuntimeError("sandbox incarnation is not registered")
                assertion = registered["assertion"]
                if (
                    assertion["container_name"] != request.get("sandbox_container")
                    or assertion["workspace_root"] != request.get("workspace_root")
                    or assertion["container_workspace"] != request.get(
                        "container_workspace", "/app"
                    )
                ):
                    raise ValueError("tool identity does not match registered incarnation")
                self.lease_sequence += 1
                lease = {'protocol': TOOL_WAIT_PROTOCOL,
                         'lease_id': self.owner_id + ':' + str(self.lease_sequence),
                         'call_id': call_id, 'tool_name': tool, 'session_id': session_id,
                         'sandbox_container': assertion['container_name'],
                         'incarnation_id': registered['result'].get('incarnation_id')}
                timing = dict(lease)
                try:
                    self._wait(active=True, timing=timing)
                finally:
                    timing['wait_completed_monotonic_ns'] = time.monotonic_ns()
                    timing['completed_save_sequence_after_wait'] = self.completed
                    timing['full_wait_ns'] = timing['wait_completed_monotonic_ns'] - timing['wait_started_monotonic_ns']
                    self._event('before_tool_wait_finished', **timing)
                if self.draining or self.closed:
                    raise RuntimeError("controller is draining" if self.draining
                                       else "controller is closed")
                if call_id in self.receipts:
                    raise ValueError("completed tool identity cannot be reused")
                self.active = {
                    **lease,
                    "call_id": call_id,
                    "tool_name": tool,
                    "sandbox_container": request.get("sandbox_container"),
                    "workspace_root": request.get("workspace_root"),
                    "session_id": session_id,
                }
                try:
                    self._costs()
                    scope_started = time.monotonic_ns()
                    directive = {}
                    incarnation_selection = None
                    # A read opens no scope and grants no authority.
                    if self.controller is not None and tool in MUTATIONS:
                        with self.controller_lock:
                            incarnation_selection = self.controller.revalidate_incarnation(
                                session_id=session_id,
                                container_name=request.get("sandbox_container"),
                                workspace_root=request.get("workspace_root"),
                                container_workspace=request.get(
                                    "container_workspace", "/app"
                                ),
                            )
                    if tool in MUTATIONS and self.controller is not None:
                        params = request.get("params", {})
                        if not isinstance(params, dict):
                            raise ValueError("invalid tool params")
                        with self.controller_lock:
                            directive = self.controller.observe_tool_start(
                                call_id=call_id,
                                tool_name=tool,
                                params=params,
                                workspace_root=request["workspace_root"],
                                container_workspace=request.get(
                                    "container_workspace", "/app"
                                ),
                                sandbox_container=request.get("sandbox_container"),
                                scope_control_enabled=True,
                                session_id=session_id,
                                incarnation_selection=incarnation_selection,
                            )
                    if directive.get("ok") is False:
                        raise RuntimeError(directive.get("error") or "AgentFS execution scope setup failed")
                    scope_completed = time.monotonic_ns()
                    self._event("tool_start", **lease,
                                scope_setup_started_monotonic_ns=scope_started,
                                scope_setup_completed_monotonic_ns=scope_completed,
                                scope_setup_ns=scope_completed - scope_started,
                                costs=self._costs())
                    return {**self._status(), "directive": directive}
                except Exception as error:
                    self.active = None
                    self.failure = f"tool start failed: {error}"
                    self.condition.notify_all()
                    raise
            if op == "tool_end":
                return self._end(request)
            if op == "checkpoint":
                # Explicit post-run sample saves share the same state owner.
                self._wait(active=True, metrics=True)
                self.sequence += 1
                self.saving = True
                self.jobs.put((self.sequence, None, True, None))
                self._wait(metrics=True)
                return self._status()
            if op == "flush":
                if self.active is not None and request.get("abandon") is True:
                    self._end(
                        {
                            **self.active,
                            "success": False,
                            "exit_code": None,
                            "abandon": True,
                        }
                    )
                self._wait(active=True, metrics=True)
                self._event("flush", completed_sequence=self.completed)
                return self._status()
            raise ValueError("unknown controller operation")

    def _end(self, request):
        call_id = request.get("call_id")
        signature = (
            request.get("tool_name"),
            request.get("success") is True,
            request.get("exit_code"),
            request.get("abandon") is True,
        )
        if call_id in self.receipts:
            sequence, prior = self.receipts[call_id]
            if signature != prior:
                raise ValueError("conflicting duplicate tool end")
            return {**self._status(), "sequence": sequence}
        if (
            self.active is None
            or self.active["call_id"] != call_id
            or self.active["tool_name"] != request.get("tool_name")
        ):
            raise ValueError("tool end does not match active workspace lease")
        tool = self.active["tool_name"]
        success = request.get("success") is True
        if tool == "exec":
            success = (
                success
                and type(request.get("exit_code")) is int
                and request["exit_code"] == 0
            )
        lease = dict(self.active)
        cancelled = dict(self.active) if request.get("abandon") is True else None
        # The validated acceptance decision precedes job visibility. The worker
        # can publish save_started before this thread appends its observation;
        # retain both clocks instead of treating append order as decision order.
        accepted_monotonic_ns = time.monotonic_ns()
        self.active = None
        if tool in MUTATIONS:
            self.sequence += 1
            self.saving = True
            self.jobs.put((self.sequence, call_id, success, cancelled))
        self.receipts[call_id] = (self.sequence, signature)
        while len(self.receipts) > 128:
            self.receipts.popitem(last=False)
        self._event(
            "tool_end_accepted",
            call_id=call_id,
            protocol=lease['protocol'], lease_id=lease['lease_id'],
            tool_name=lease['tool_name'], session_id=lease['session_id'],
            sandbox_container=lease['sandbox_container'], incarnation_id=lease['incarnation_id'],
            sequence=self.sequence,
            success=success,
            accepted_monotonic_ns=accepted_monotonic_ns,
        )
        self.condition.notify_all()
        return self._status()

    def _work(self):
        while True:
            job = self.jobs.get()
            if job is None:
                return
            sequence, call_id, success, cancelled = job
            try:
                self._event("save_started", sequence=sequence, call_id=call_id)
                self._costs()
                if cancelled is not None:
                    with self.controller_lock:
                        self.cancel_tool(cancelled)
                if self.controller is not None and call_id is not None:
                    with self.controller_lock:
                        self.controller.observe_tool_end(call_id, success)
                        take_boundary = getattr(self.controller, "take_scope_boundary", None)
                        boundary = take_boundary(call_id) if take_boundary else None
                        self._event("discovery_metrics", call_id=call_id,
                                    discovery=getattr(self.controller, "discovery", {}),
                                    **({"scope_boundary": boundary} if isinstance(boundary, dict) else {}))
                tool_end_costs = self._costs()
                with self.controller_lock:
                    save = getattr(self.checkpoint, "save", self.checkpoint)
                    collect = getattr(self.checkpoint, "collect_metrics", None)
                    if self.before_checkpoint is not None:
                        self.before_checkpoint(dict(sequence=sequence, call_id=call_id, owner_id=self.owner_id))
                    timing = save()
                save_costs = self._costs()
                if collect is None and isinstance(timing, dict):
                    self._event("checkpoint_timing", sequence=sequence, **timing)
                # Completion is published only after checkpoint/manifest writes.
                # It is a progress marker that no recovery reads; the pointer,
                # manifest and controller state committed their own writes.
                path = self.state_dir / "service-completion.json"
                temporary = path.with_suffix(".tmp")
                with temporary.open("w") as out:
                    json.dump(
                        {
                            "v": VERSION,
                            "run_id": self.run_id,
                            "completed_sequence": sequence,
                        },
                        out,
                    )
                temporary.replace(path)
                with self.condition:
                    if collect is not None:
                        self.pending_metrics += 1
                        self.metrics_jobs.put((sequence, collect, timing))
                    self.completed = sequence
                    self._event("save_completed", sequence=sequence,
                                tool_end_costs=tool_end_costs, save_costs=save_costs)
            except Exception as error:
                with self.condition:
                    # The checkpoint tool reports the kernel's errno on stderr; keep it with the failure.
                    detail = (getattr(error, "stderr", None) or "").strip()
                    self.failure = f"checkpoint owner failed: {error}" + (f" [{detail}]" if detail else "")
                    self._event("save_failed", sequence=sequence, error=str(error))
                    print(self.failure, file=sys.stderr, flush=True)
            finally:
                with self.condition:
                    self.saving = False
                    self.condition.notify_all()

    def _collect_metrics(self):
        # A single writer preserves checkpoint order and atomic JSON updates.
        # This worker never takes controller_lock or delays tool admission.
        while True:
            job = self.metrics_jobs.get()
            if job is None:
                return
            sequence, collect, event = job
            try:
                timing = collect(event)
                self._event("checkpoint_timing", sequence=sequence, **timing)
                self._event("metrics_completed", sequence=sequence)
            except Exception as error:
                with self.condition:
                    self.failure = f"checkpoint metrics failed: {error}"
                    self._event("metrics_failed", sequence=sequence, error=str(error))
                    print(self.failure, file=sys.stderr, flush=True)
            finally:
                with self.condition:
                    self.pending_metrics -= 1
                    self.condition.notify_all()

    def close(self):
        with self.condition:
            self.closed = True
            self.condition.notify_all()
        self.prefetch_stop.set()
        self.prefetcher.join(self.timeout + 5)
        if self.prefetcher.is_alive():
            raise RuntimeError("controller prefetch worker did not stop")
        self.jobs.put(None)
        self.worker.join(self.timeout + 5)
        if self.worker.is_alive():
            raise RuntimeError("checkpoint worker did not stop")
        self.metrics_jobs.put(None)
        self.metrics_worker.join(self.timeout + 5)
        if self.metrics_worker.is_alive():
            raise RuntimeError("checkpoint metrics worker did not stop")
        # The metrics journal stays: an owner stopped for an in-process restore
        # is restarted and appends to it; the row's end writes metrics.json
        # whole (agentfs_checkpoint.seal_metrics via AgentSfsDriver).


def drain_cancelled_tool(controller, context):
    """Drain a tool Pi aborted through the tool's own native cgroup scope.

    Under Pi the sandbox container also runs the Pi worker and holds the task
    namespace that the terminal assessment and scorer read, so it keeps running
    (stopping it failed every row whose watchdog fired during a tool, W1
    ). Residual processes are killed with cgroup.kill and stay
    recorded as a background-writer violation; without a native tool scope the
    cancellation is rejected rather than drained.
    """
    call_id = context.get("call_id")
    if controller is None or not isinstance(call_id, str) or not call_id:
        raise RuntimeError("cannot drain cancelled workspace tool without its native tool scope")
    return controller.drain_cancelled_tool(call_id)


def cancel_tool_for(controller):
    return lambda context: drain_cancelled_tool(controller, context)


def load_controller():
    path = Path(__file__).with_name("agentfs-sidecar-controller.py")
    spec = importlib.util.spec_from_file_location("agentfs_resident_controller", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class RpcServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class RpcHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(660)
        try:
            raw = self.rfile.readline(MAX_MESSAGE + 1)
            if not raw.endswith(b"\n") or len(raw) > MAX_MESSAGE:
                raise ValueError("invalid controller frame")
            request = json.loads(raw)
            if not isinstance(request, dict):
                raise ValueError("request must be an object")
            result = self.server.owner.request(request)
        except (Exception, SystemExit) as error:
            result = {"ok": False, "error": str(error)}
        self.wfile.write(json.dumps(result).encode() + b"\n")


def serve(args):
    # Startup marks (monotonic ns), in order; sent once the owner is ready.
    timeline = [["started", STARTED_NS], ["imported", time.monotonic_ns()]]
    path = Path(args.socket)
    if len(str(path).encode()) >= 104:
        raise ValueError("controller Unix socket path too long")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise ValueError("controller socket already exists")
    state = Path(args.state_dir)
    mode = os.environ.get("AGENTFS_DYNAMIC_POLICY_MODE", "dynamic")
    module = load_controller()
    timeline.append(["controller_loaded", time.monotonic_ns()])
    controller = (
        None
        if mode == "persistent"
        else module.Controller(state, mode=mode, resident=True)
    )
    if controller is not None:
        timeline.append(["controller_initialized", time.monotonic_ns()])
        controller.recover_mount(os.environ.get("AGENTFS_MNT", "/mnt/overlay"))
        timeline.append(["recovered", time.monotonic_ns()])
        # Its snapshot also reserves the first tool's scope ID (Controller._save).
        controller.ensure_evidence(os.environ.get("AGENTFS_MNT", "/mnt/overlay"), reserve_scope=True)
        timeline.append(["evidence", time.monotonic_ns()])
        pin_roots = args.pin_root + [
            root.strip()
            for root in os.environ.get("AGENTFS_PIN_ROOTS", "").split(",")
            if root.strip()
        ]
        if pin_roots:
            controller.pin_roots_before_tools(
                os.environ.get("AGENTFS_MNT", "/mnt/overlay"), pin_roots
            )
            timeline.append(["pinned", time.monotonic_ns()])
    # The controller's own startup work: its fsyncs and the wall time of its
    # snapshot and journal writes (diagnostic, as tool costs are).
    startup_costs = controller.take_costs() if controller is not None else None
    from agentfs_checkpoint import ResidentCheckpoint

    checkpoint = ResidentCheckpoint(
        controller,
        os.environ.get("AGENTFS_BASE", "/mnt/fs/workspace"),
        os.environ.get("AGENTFS_MNT", "/mnt/overlay"),
        os.environ.get("AGENTFS_METRICS_FILE", "/tmp/agentfs-metrics.json"),
        timeout=args.timeout,
        checkpoint_tool=os.environ.get("AGENTFS_CHECKPOINT_TOOL", "agentfs-checkpoint"),
        policy_tool=os.environ.get("AGENTFS_POLICY_TOOL", "agentfs-policy"),
        busy_retries=int(os.environ.get("AGENTFS_CHECKPOINT_BUSY_RETRIES", "2")),
    )

    cancel_tool = cancel_tool_for(controller)

    before_checkpoint = None
    observer_path = os.environ.get('AGENTFS_CHECKPOINT_STORAGE_CONFIG')
    if observer_path:
        from checkpoint_storage import load_config, observe
        observer_config = load_config(observer_path)
        before_checkpoint = lambda boundary: observe(observer_config, boundary)
    owner = CheckpointOwner(
        controller, checkpoint, state, args.run_id, args.timeout, cancel_tool, before_checkpoint
    )
    server = RpcServer(str(path), RpcHandler)
    os.chmod(path, 0o600)
    server.owner = owner
    stop = threading.Event()
    # SIGTERM and the end of the shutdown drain wake the loop at once through
    # this pipe. Before, the loop saw each only at its 0.2 s select timeout:
    # an owner stop waited about 0.4 s for nothing.
    wake_read, wake_write = os.pipe()
    os.set_blocking(wake_read, False)
    os.set_blocking(wake_write, False)
    signal.set_wakeup_fd(wake_write, warn_on_full_buffer=False)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    server.timeout = 0.2
    drained = threading.Event()

    def wake():
        try:
            os.write(wake_write, b"\0")
        except BlockingIOError:
            pass  # A wakeup is already pending.

    def drain_shutdown():
        try:
            owner.request(
                {"v": VERSION, "run_id": args.run_id, "op": "flush", "abandon": True}
            )
        except Exception as error:
            owner._event("shutdown_failed", error=str(error))
        finally:
            drained.set()
            wake()

    selector = selectors.DefaultSelector()
    selector.register(server, selectors.EVENT_READ)
    selector.register(wake_read, selectors.EVENT_READ)
    if args.ready_fd is not None:
        # The socket listens: tell the parent at once, with the startup marks,
        # instead of letting it find the socket by polling. The parent still
        # requires a status reply before it treats the owner as ready.
        timeline.append(["ready", time.monotonic_ns()])
        with os.fdopen(args.ready_fd, "w") as ready:
            ready.write(json.dumps({"ready": True, "pid": os.getpid(), "timeline": timeline,
                                    "startup_costs": startup_costs}) + "\n")
    shutdown_started = False
    try:
        while not drained.is_set():
            if stop.is_set() and not shutdown_started:
                owner._event("shutdown_started")
                with owner.condition:
                    owner.draining = True
                threading.Thread(
                    target=drain_shutdown, name="agentfs-drain", daemon=True
                ).start()
                shutdown_started = True
            # The timeout only bounds a lost wakeup; it no longer paces the loop.
            for key, _ in selector.select(server.timeout):
                if key.fileobj is server:
                    server.handle_request()
                else:
                    try:
                        while os.read(wake_read, 512):
                            pass
                    except BlockingIOError:
                        pass
    finally:
        signal.set_wakeup_fd(-1)
        selector.close()
        server.server_close()
        owner.close()
        path.unlink(missing_ok=True)
        os.close(wake_read)
        os.close(wake_write)
        owner._event("shutdown_completed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    daemon = sub.add_parser("serve")
    daemon.add_argument("--socket", required=True)
    daemon.add_argument("--state-dir", required=True)
    daemon.add_argument("--run-id", required=True)
    daemon.add_argument("--timeout", type=int, default=600)
    daemon.add_argument("--ready-fd", type=int, default=None,
                        help="inherited pipe to write one JSON line to once the socket listens")
    daemon.add_argument(
        "--pin-root",
        action="append",
        default=[],
        help="controller-owned persistent subtree, mount-relative",
    )
    client = sub.add_parser("request")
    client.add_argument("operation", choices=["status", "flush", "checkpoint"])
    client.add_argument("--abandon", action="store_true")
    args = parser.parse_args()
    if args.command == "serve":
        serve(args)
    else:
        print(
            json.dumps(
                rpc(
                    os.environ["AGENTFS_CONTROLLER_SOCKET"],
                    {
                        "v": VERSION,
                        "run_id": os.environ["AGENTFS_CONTROLLER_RUN_ID"],
                        "op": args.operation,
                        "abandon": args.abandon,
                    },
                )
            )
        )


if __name__ == "__main__":
    main()
