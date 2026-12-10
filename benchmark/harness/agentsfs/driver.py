"""Reuse the existing resident lifecycle; no policy/kernel/controller copy.

This module does not launch Pi. A
caller must supply an independently validated sandbox incarnation/image and
bind the existing controller socket/scope-control mount into that container.
"""
from __future__ import annotations

import importlib.util
import os
import select
import signal
import subprocess
import time
import uuid
from pathlib import Path

ARMS = {
    "persistent": ("persistent", "base"),
    "observe": ("observe", "base"),
    "base": ("dynamic", "base"),
    "opt": ("dynamic", "opt"),
}



class CleanupErrors(RuntimeError):
    """Retain every owned-resource cleanup failure on Python 3.9 and newer."""

    def __init__(self, failures):
        self.failures = tuple(failures)
        super().__init__("; ".join(f"{phase}: {type(error).__name__}: {error}" for phase, error in failures))


def cleanup_all(operations):
    failures, completed = [], []
    result = None
    for phase, operation in operations:
        try:
            result = operation()
            completed.append(phase)
        except BaseException as error:
            failures.append((phase, error))
    if failures:
        combined = CleanupErrors(failures)
        receipt = dict(state='failed', scope='RegenFS native adapter and scope proxy cleanup',
            completed_operations=completed, errors=[dict(resource=phase,
                error=str(error) + ('; ' + str(error.proxy_cleanup) if getattr(error, 'proxy_cleanup', None) else ''))
                for phase, error in failures])
        combined.runtime_cleanup = receipt
        for _phase, error in failures:
            if not isinstance(error, Exception):
                error.proxy_cleanup = combined
                error.runtime_cleanup = receipt
                raise error
        raise combined from failures[0][1]
    return result

def pidfd_open(pid):
    """A pidfd of the process, or None. CPython builds against old kernel
    headers lack os.pidfd_open; the system call (434 on every Linux
    architecture, since 5.3) is the same."""
    try:
        return os.pidfd_open(pid)
    except AttributeError:
        pass
    except OSError:
        return None
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        descriptor = libc.syscall(434, ctypes.c_int(pid), ctypes.c_uint(0))
    except (OSError, AttributeError):
        return None
    return descriptor if descriptor >= 0 else None


class OwnerProcess(subprocess.Popen):
    """The resident owner's process. A bounded wait for its exit
    blocks on a pidfd, which is readable once the process exits, instead of
    Popen.wait's sleep loop, whose sleeps grow to 50 ms; the stop is timed:
    when SIGTERM went out and when the exit was reaped (monotonic ns)."""
    signalled_ns = reaped_ns = None

    def send_signal(self, sig):
        if sig == signal.SIGTERM and self.signalled_ns is None and self.returncode is None:
            self.signalled_ns = time.monotonic_ns()
        super().send_signal(sig)

    def wait(self, timeout=None):
        if timeout is not None and self.returncode is None:
            descriptor = pidfd_open(self.pid)  # None: Popen's own wait.
            if descriptor is not None:
                try:
                    poller = select.poll()
                    poller.register(descriptor, select.POLLIN)
                    if not poller.poll(max(0, int(timeout * 1000 + .999))):
                        raise subprocess.TimeoutExpired(self.args, timeout)
                finally:
                    os.close(descriptor)
        code = super().wait(timeout=timeout)  # Exited: reaps without sleeping.
        if self.reaped_ns is None:
            self.reaped_ns = time.monotonic_ns()
        return code


# Each mark of agentfs-managed.py's restore, and the part it ends.
NATIVE_RESTORE_PARTS = dict(entered='native_launch_ns', prepared='native_prepare_ns',
    controller_opened='native_controller_open_ns', restore_begun='native_restore_begin_ns',
    layers_switched='native_switch_layers_ns', state_written='native_state_write_ns',
    sidecar_cleaned='native_sidecar_clean_ns', recovered='native_recover_ns',
    contracts_replayed='native_contracts_ns')


def native_restore_timeline(path, started_ns, finished_ns):
    """(rows, costs, reason): the managed restore's parts, from its launch to its
    exit, on the caller's monotonic clock. Timing only: anything wrong with the
    marks leaves the restore undivided, with the reason, and never fails it."""
    import json
    try:
        document = json.loads(open(path, encoding='utf-8').read())
        marks = document['marks']
    except (OSError, ValueError, KeyError, TypeError):
        return None, None, 'native_restore_timeline_unavailable'
    rows, previous = [], started_ns
    for entry in marks if isinstance(marks, list) else [None]:
        if not (isinstance(entry, list) and len(entry) == 2 and entry[0] in NATIVE_RESTORE_PARTS and
                type(entry[1]) is int and previous <= entry[1] <= finished_ns):
            return None, None, 'native_restore_timeline_invalid'
        rows.append([NATIVE_RESTORE_PARTS[entry[0]], previous, entry[1]])
        previous = entry[1]
    rows.append(['native_exit_ns', previous, finished_ns])
    return rows, document.get('costs'), None


def bridge_rebind_timeline(events, started_ns, finished_ns, *, tail=65536):
    """The rebind's parts around the restarted owner's registration of the bridge
    (its revalidation, or a first registration), from the owner's own stamps."""
    import json
    missing = dict(missing='registration_event_missing')
    try:
        with open(events, 'rb') as stream:
            start = max(0, stream.seek(0, os.SEEK_END) - tail)
            stream.seek(start)
            lines = stream.read().split(b'\n')[1 if start else 0:]
    except OSError:
        return missing
    for line in reversed(lines):
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if row.get('event') in ('incarnation_revalidated', 'incarnation_registered'):
            first, last = row.get('started_monotonic_ns'), row.get('completed_monotonic_ns')
            if type(first) is int and type(last) is int and started_ns <= first <= last <= finished_ns:
                return dict(timeline=dict(call=[['bridge_rebind_request_ns', started_ns, first],
                                                ['bridge_rebind_register_ns', first, last],
                                                ['bridge_rebind_reply_ns', last, finished_ns]]),
                            values=dict(bridge_rebind_register_costs=row.get('costs')))
    return missing


def owner_shutdown_completed(events, after_ns, before_ns, *, tail=65536):
    """When the stopped owner finished its own shutdown (its last
    service event, agentfs_controller_service.serve), or None."""
    import json
    try:
        with open(events, 'rb') as stream:
            start = max(0, stream.seek(0, os.SEEK_END) - tail)
            stream.seek(start)
            lines = stream.read().split(b'\n')[1 if start else 0:]  # a cut first line is not an event
    except OSError:
        return None
    for line in reversed(lines):
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if row.get('event') == 'shutdown_completed' and type(row.get('at_ns')) is int and after_ns <= row['at_ns'] <= before_ns:
            return row['at_ns']
    return None


def owner_start(spawned_ns, received_ns, notice):
    """The owner's launch, timed: spawn until its ready line was read
    (owner_ready_ns), divided by the marks it sent: launch until the service
    ran, imports, controller load, init, recover_mount, ensure_evidence
    (with the startup's durable snapshot), PIN roots, serving setup, and the
    notice's delivery. The controller's startup fsyncs and the wall time of
    its snapshot and journal writes are kept beside them."""
    names = dict(started='owner_start_launch_ns', imported='owner_start_import_ns',
                 controller_loaded='owner_start_controller_load_ns', controller_initialized='owner_start_controller_init_ns',
                 recovered='owner_start_recover_ns', evidence='owner_start_evidence_ns', pinned='owner_start_pin_ns',
                 ready='owner_start_serve_ns')
    rows, previous = [], spawned_ns
    for mark, at in notice.get('timeline') or []:
        if mark not in names or type(at) is not int or not previous <= at <= received_ns:
            return None  # Not this clock or not this launch: leave the launch undivided.
        rows.append([names[mark], previous, at])
        previous = at
    rows.append(['owner_start_notify_ns', previous, received_ns])
    result = dict(timeline=dict(call=[['owner_ready_ns', spawned_ns, received_ns]], owner_ready_ns=rows))
    costs = notice.get('startup_costs')
    if isinstance(costs, dict) and type(costs.get('fsyncs')) is int:
        steps = costs.get('steps') or {}
        result['values'] = dict(owner_start_fsyncs=costs['fsyncs'], owner_start_persist_ns=sum(
            step.get('wall_ns', 0) for name, step in steps.items() if name in ('state_save', 'journal')),
            owner_start_costs=costs)
    return result


OWNER_LOG_TAIL = 2048  # bytes of service.log an owner startup failure carries


def owner_log_tail(path, limit=OWNER_LOG_TAIL):
    """The last `limit` bytes of the owner's log, for the error of an owner
    that exited before it was ready. The log stays in the guest and is not
    exported with the row, so its own account of why it failed (a refused
    policy recovery, a bad state file, anything else) would be lost."""
    try:
        with open(path, "rb") as stream:
            size = stream.seek(0, os.SEEK_END)
            stream.seek(max(0, size - limit))
            data = stream.read(limit)
    except OSError as error:
        return f"its log {path} is unreadable: {error.strerror or error}"
    return f"the last {len(data)} bytes of {path}:\n" + data.decode("utf-8", errors="replace")


def metrics_view_class(root):
    """A metrics.json path whose read_text is the whole document: since
     the resident owners journal each save's metrics and
    metrics.json is written whole only at the end of the row
    (agentfs_checkpoint.read_metrics, seal_metrics)."""
    path = Path(root) / "benchmark/harness/vm-scripts/agentfs_checkpoint.py"
    spec = importlib.util.spec_from_file_location("agentsfs_metrics_reader", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    class MetricsView(type(Path())):
        def read_text(self, *args, **kwargs):
            import json
            return json.dumps(module.read_metrics(Path(self)), indent=2) + "\n"

        def journal(self):
            return module.metrics_journal(Path(self))

        def seal(self):
            return module.seal_metrics(Path(self))
    return MetricsView


def adapter_class(root):
    path = Path(root) / "baseline/harness/adapter_agentsfs.py"
    spec = importlib.util.spec_from_file_location("agentsfs_existing_resident_adapter", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.RegenFS


class AgentSfsDriver:
    def __init__(self, root, output, arm, *, image_id, container_workspace="/app", timeout=600,
                 required_persistent_paths=(), approved_regenerable_paths=(), adapter_factory=None,
                 tool_paths=None, emit=None, proxy_factory=None, controller_cgroup_path=None, timing_profile=None, checkpoint_storage=None,
                 route_policy=None):
        if arm not in ARMS:
            raise ValueError("unknown RegenFS arm")
        from evaluation import ROUTE_TABLE, route_policy as resolve_route_policy
        replacement_policy, route_limit = resolve_route_policy(route_policy)
        mode, schedule = ARMS[arm]
        self.arm, self.output = arm, Path(output)
        self.emit, self.proxy_factory, self.proxy = emit, proxy_factory, None
        self.checkpoint_storage_ledgers = []
        storage_observer = checkpoint_storage
        observer_ledgers = self.checkpoint_storage_ledgers
        helper_source = Path(root) / "benchmark/harness/checkpoint_storage.py"
        self.execution_key = None
        self.proxy_path = Path("/tmp") / ("afs-pi-" + uuid.uuid4().hex[:16] + ".sock")
        adapter_type = adapter_factory or adapter_class(root)
        launches_owner = adapter_factory is None  # the resident adapter: its owner process is an OwnerProcess
        metrics_view = metrics_view_class(root) if launches_owner else None
        explicit = {"AGENTFS_OPENCLAW_SANDBOX_IDENTITY_PROFILE": "session-key-v1"}
        if replacement_policy != "m2":
            explicit["AGENTFS_REPLACEMENT_POLICY"] = replacement_policy
        if route_limit != ROUTE_TABLE:
            explicit["AGENTFS_ROUTE_LIMIT"] = str(route_limit)
        directories = []
        if tool_paths:
            names = {"checkpoint": "AGENTFS_CHECKPOINT_TOOL", "policy": "AGENTFS_POLICY_TOOL",
                     "restore": "AGENTFS_RESTORE_BIN"}
            for name, variable in names.items():
                path = Path(tool_paths[name]).resolve(strict=True)
                if not path.is_file() or not os.access(path, os.X_OK):
                    raise ValueError(f"native {name} tool is not executable")
                explicit[variable] = str(path)
                directories.append(str(path.parent))

        class ExplicitToolAdapter(adapter_type):
            """Pin public identity/tool config without mutating methods or global env."""

            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                if metrics_view is not None:
                    # Every reader of self.metrics, the original adapter's too,
                    # sees the whole document while its owner runs.
                    self.metrics = metrics_view(self.metrics)

            def prepare(self, source):
                self._initial_workspace_source = Path(source)
                return super().prepare(source)

            def _start_owner(self):
                if self.owner_epoch == 0:
                    # Root setattr after evidence/PIN initialization is a lost
                    # root-path observation. Finish initial layout first; later
                    # owners must retain their restored task metadata.
                    from workspace_metadata import preserve_root
                    preserve_root(self._initial_workspace_source, self.workspace)
                if storage_observer:
                    import shutil
                    from checkpoint_storage import create_config
                    epoch = self.owner_epoch + 1
                    path = self.runtime / ('checkpoint-storage-owner-' + str(epoch) + '.json')
                    ledger = self.root / ('checkpoint-storage-owner-' + str(epoch) + '.jsonl')
                    create_config(path, root=self.workspace, ledger=ledger,
                        identity=dict(storage_observer, native_run_id=self.run_id, owner_epoch=epoch))
                    shutil.copyfile(helper_source, self.runtime / 'checkpoint_storage.py')
                    self._checkpoint_storage_config = str(path)
                    observer_ledgers.append(str(ledger))
                return self._launch_owner() if launches_owner else super()._start_owner()

            def _launch_owner(self):
                """The original _start_owner, its process an OwnerProcess, with
                two changes. The owner tells when its socket listens
                on an inherited pipe, with its startup marks, so the wait for it
                blocks on that pipe instead of sleeping 50 ms between looks at
                the socket; readiness is still a status reply, as before. In the
                controller cgroup the owner is placed by a shell that writes its
                PID to cgroup.procs and execs the service, as
                resource_metrics.py exec-in-cgroup did without starting another
                Python interpreter first. The launch is timed in
                self.owner_start (owner_ready_ns and its parts)."""
                import json
                import socket
                import sys
                events = self.state / "service-events.jsonl"
                self.owner_event_offset = events.stat().st_size if events.exists() else 0
                self.owner_epoch += 1
                self._log = (self.root / "service.log").open("ab", buffering=0)
                ready_read, ready_write = os.pipe()
                argv = [sys.executable, str(self.runtime / "agentfs_controller_service.py"), "serve",
                        "--socket", str(self.socket), "--state-dir", str(self.state),
                        "--run-id", self.run_id, "--timeout", str(int(self.timeout)), "--ready-fd", str(ready_write)]
                cgroup = self.config.get("controller_cgroup_path")
                if cgroup is not None:
                    cgroup = Path(cgroup).resolve(strict=True)
                    if not cgroup.is_dir() or not (cgroup / "cgroup.procs").is_file():
                        raise ValueError("controller cgroup must be an existing fresh delegated domain")
                    argv = ["/bin/sh", "-c", 'echo "$$" > "$1/cgroup.procs" && shift && exec "$@"', "sh", str(cgroup), *argv]
                self.owner_start = None
                try:
                    spawned = time.monotonic_ns()
                    # A caller that replaced subprocess.Popen (a test double) gets its own.
                    launch = OwnerProcess if subprocess.Popen is OwnerProcess.__bases__[0] else subprocess.Popen
                    self.process = launch(argv, env=self.environment(), stdout=self._log, stderr=self._log,
                                          start_new_session=True, pass_fds=(ready_write,))
                except BaseException:
                    os.close(ready_read)
                    raise
                finally:
                    os.close(ready_write)
                # The first durable controller state write waits until the host has
                # flushed what preparation just staged (the lower copy of the task
                # workspace on a fresh row disk), which grows with the workspace and
                # exceeded 30 s for W4a git; wait while the owner lives, up to its bound.
                deadline = time.monotonic() + self.timeout
                try:
                    line = self._await_ready(ready_read, deadline)
                finally:
                    os.close(ready_read)
                received = time.monotonic_ns()
                if line is not None:
                    try:
                        notice = json.loads(line)
                    except ValueError:
                        notice = None
                    if isinstance(notice, dict):
                        self.owner_start = owner_start(spawned, received, notice)
                while time.monotonic() < deadline:
                    if self.process.poll() is not None:
                        raise RuntimeError("RegenFS resident owner exited before it was ready; " +
                                           owner_log_tail(self.root / "service.log"))
                    if self.socket.exists():
                        original_timeout = self.timeout
                        try:
                            self.timeout = min(original_timeout, .5, max(.01, deadline - time.monotonic()))
                            self._rpc("status")
                            return self.workspace
                        except (ConnectionRefusedError, FileNotFoundError, socket.timeout):
                            # An old socket pathname can survive until the service's
                            # shutdown/startup cleanup. Existence is not readiness.
                            pass
                        finally:
                            self.timeout = original_timeout
                    time.sleep(.05)
                raise TimeoutError("RegenFS resident owner did not become ready")

            def _await_ready(self, descriptor, deadline):
                """The owner's ready line, or None once it closed the pipe without
                one (it exited) or the deadline passed; the caller's status check
                then decides, as before."""
                poller = select.poll()
                poller.register(descriptor, select.POLLIN)
                data = b""
                while b"\n" not in data:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not poller.poll(int(remaining * 1000) + 1):
                        return None
                    chunk = os.read(descriptor, 65536)
                    if not chunk:
                        return None
                    data += chunk
                return data.split(b"\n", 1)[0]

            def restore(self, identifier, drained=None):
                """In place (drained: ContainerWorker.drain_for_restore of this run's
                registered sandbox) the drained sandbox stays; the original restore
                requires every live sandbox of this workspace removed. Everything
                else is the original restore: any other live sandbox on this
                workspace refuses, the resident owner stops, the managed restore
                and its kernel quiescence check run unchanged. Its timeline marks
                each part on the harness's monotonic clock:
                mount_check_ns, owner_stop_ns and native_restore_ns, the
                duration_ns of the managed restore command.

                The other live sandboxes are found in /proc, not by asking Docker
                : mount_references.foreign_mounts matches every
                container outside the drained one's cgroup whose mount table
                holds the workspace's device. The original check refused a
                running container labelled openclaw.sandbox=1, other than the
                drained one, with a mount whose Source is the workspace; such a
                container has a process in its own cgroup, pivoted into its own
                root, whose mount table binds the workspace's overlay device, so
                the same restores still refuse. A bind of a directory in the
                workspace, an unlabelled or a non-Docker container refuse too.
                Host processes were never a sandbox; any of them holding the
                workspace below its root still fails the kernel's quiescence."""
                if drained is None:
                    return super().restore(identifier)
                if drained.get('mountpoint') != str(self.workspace):
                    raise RuntimeError("RegenFS in-place restore drain belongs to another mount")
                import json
                import sys
                import time
                from methods.mount_references import foreign_mounts
                checking = time.monotonic_ns()
                if not isinstance(drained.get('device'), str) or not isinstance(drained.get('cgroup'), str):
                    raise RuntimeError("RegenFS in-place restore drain lacks the workspace device or its cgroup")
                mounts = foreign_mounts(drained['device'], drained['cgroup'])
                if mounts['matches']:
                    raise RuntimeError("RegenFS restore requires removal of this run's other live sandboxes: " +
                        '; '.join('%s(%d) in %s mounts it at %s' % (row['comm'], row['pid'], row['cgroup'], ', '.join(row['mount_points']))
                                  for row in mounts['matches']))
                stopping = time.monotonic_ns()
                owner = getattr(self, "process", None)
                self._stop()
                stopped = time.monotonic_ns()
                # Within the stop: the flush RPC until SIGTERM, the owner's own
                # shutdown (its drain flush and close) and its exit until reaped.
                stop = []
                if isinstance(owner, OwnerProcess) and owner.signalled_ns and owner.reaped_ns:
                    stop.append(["owner_stop_flush_ns", stopping, owner.signalled_ns])
                    completed = owner_shutdown_completed(self.state / "service-events.jsonl",
                                                         owner.signalled_ns, owner.reaped_ns)
                    if completed is not None:
                        stop += [["owner_stop_shutdown_ns", owner.signalled_ns, completed],
                                 ["owner_stop_exit_ns", completed, owner.reaped_ns]]
                state = getattr(self, "state", None)
                marks = state / "restore-timeline.json" if state is not None else None
                if marks is not None:
                    marks.unlink(missing_ok=True)
                started = time.monotonic_ns()
                result = self._run([sys.executable, self.runtime / "agentfs-managed.py", "--base", self.base,
                                    "--mnt", self.workspace, "restore", "--target-gen", str(self.points[identifier]), "--mode", "safe",
                                    *(["--timeline-file", marks] if marks is not None else [])])
                finished = time.monotonic_ns()
                native, costs, undivided = native_restore_timeline(marks, started, finished)
                return {"id": identifier, "generation": self.points[identifier],
                        "duration_ns": finished - started, "native_managed_restore": json.loads(result.stdout),
                        "scope": "target generation native ADD/PIN recovery and sidecar invalidation",
                        "sandbox": "drained in place", "mount_check": mounts,
                        "timeline": {"call": [["mount_check_ns", checking, stopping], ["owner_stop_ns", stopping, stopped],
                                              ["native_restore_ns", started, finished]],
                                     **({"owner_stop_ns": stop} if stop else {}),
                                     **({"native_restore_ns": native} if native else {})},
                        "values": {"native_restore_costs": costs} if native else {"native_restore_ns_undivided": undivided}}

            def environment(self):
                result = super().environment()
                result.update(explicit)
                result.pop("AGENTFS_CHECKPOINT_STORAGE_CONFIG", None)
                observer_config = getattr(self, "_checkpoint_storage_config", None)
                if storage_observer and observer_config is not None:
                    result["AGENTFS_CHECKPOINT_STORAGE_CONFIG"] = observer_config
                if directories:
                    result["PATH"] = os.pathsep.join(dict.fromkeys(directories + [result.get("PATH", "")]))
                return result

        adapter_type = ExplicitToolAdapter
        self.adapter = adapter_type({
            "agentfs_policy_mode": mode, "agentfs_schedule": schedule,
            "agentfs_replacement_policy": replacement_policy, "agentfs_route_limit": route_limit,
            **({"timing_profile": timing_profile} if timing_profile is not None else {}),
            **({"controller_cgroup_path": str(controller_cgroup_path)} if controller_cgroup_path else {}),
            "image_id": image_id, "container_workspace": container_workspace, "timeout_s": timeout,
            "required_persistent_paths": list(required_persistent_paths),
            "approved_regenerable_paths": list(approved_regenerable_paths),
        }, self.output)


    def prepare(self, source):
        workspace = self.adapter.prepare(source)
        try:
            self.restart_proxy()
        except BaseException as error:
            failures = [("proxy_prepare", error)]
            proxy_cleanup = getattr(error, "proxy_cleanup", None)
            if proxy_cleanup is not None:
                failures.append(("proxy_cleanup", proxy_cleanup))
            completed = []
            try:
                self.adapter.close()
                completed.append('native_cleanup')
            except BaseException as cleanup:
                failures.append(("native_cleanup", cleanup))
            # A constructor that never returned a proxy may still own a socket
            # whose rollback failed. A later adapter close cannot release it.
            receipt = dict(state='failed' if len(failures) > 1 else 'confirmed',
                scope='RegenFS preparation rollback; proxy constructor and native adapter',
                completed_operations=completed,
                errors=[dict(resource=phase, error=str(failure)) for phase, failure in failures[1:]])
            error.native_initialization_cleanup = receipt
            if len(failures) > 1:
                combined = CleanupErrors(failures)
                combined.native_initialization_cleanup = receipt
                for _phase, failure in failures:
                    if not isinstance(failure, Exception):
                        failure.proxy_cleanup = combined
                        failure.native_initialization_cleanup = receipt
                        raise failure
                raise combined from error
            raise
        return workspace

    def restart_proxy(self):
        if self.proxy is not None:
            raise RuntimeError("RegenFS proxy is already running")
        factory = self.proxy_factory
        if factory is None:
            path = Path(__file__).with_name("scope_proxy.py")
            spec = importlib.util.spec_from_file_location("agentsfs_pi_scope_proxy", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            factory = module.ScopeProxy
        self.proxy = factory(self.adapter, self.arm, self.proxy_path, emit=self.emit)
        return {"socket": str(self.proxy_path), "run_id": self.adapter.run_id}

    def stop_proxy(self):
        if self.proxy is not None:
            self.proxy.close()
            self.proxy = None

    def flush(self):
        return self.adapter._rpc("flush")

    def stop(self, *, deadline=None):
        return cleanup_all([
            ("flush", self.flush),
            ("proxy", self.stop_proxy),
            ("native_owner", lambda: self.adapter._stop(deadline=deadline)),
            ("metrics", self.seal_metrics),
        ])

    def seal_metrics(self):
        """At the end of the row, with no owner left: metrics.json whole from
        its journal, as the per-save rewrite left it. An owner
        stopped for an in-process restore leaves the journal to its successor."""
        adapter = self.adapter
        seal = getattr(getattr(adapter, 'metrics', None), 'seal', None)
        process = getattr(adapter, 'process', None)
        if seal is None or (process is not None and process.poll() is None):
            return None  # No journaling owner here, or one still runs: readers merge.
        return seal()

    def allocate_execution_key(self):
        """Allocate BEFORE Docker create; immutable native labels use this key."""
        self.execution_key = "pi-exec-" + uuid.uuid4().hex
        return self.execution_key

    def bridge_config(self, sandbox_container):
        if not isinstance(sandbox_container, str) or not sandbox_container:
            raise ValueError("actual native sandbox identity is required")
        if not self.execution_key:
            raise RuntimeError("allocate_execution_key must precede container creation and bridge binding")
        return dict(arm=self.arm, socket="/agentfs-controller.sock", runId=self.adapter.run_id,
                    nativeExecutionKey=self.execution_key,
                    workspaceRoot=str(self.adapter.workspace), containerWorkspace=self.adapter.config["container_workspace"],
                    sandboxContainer=sandbox_container, scopeControlRoot="/agentfs-scope-control",
                    timeoutMs=int(self.adapter.timeout * 1000))

    def bind_mounts(self):
        if self.proxy is None:
            raise RuntimeError("prepare/restart_proxy must establish the owned bridge socket")
        return [(str(self.adapter.workspace), self.adapter.config["container_workspace"], "rw"),
                (str(self.proxy_path), "/agentfs-controller.sock", "rw"),
                (str(self.adapter.root / "scope-control"), "/agentfs-scope-control", "rw")]

    def before_request(self):
        if self.arm == "opt":
            return {"schedule": "opt", "presend_barrier": "not_applicable"}
        return self.adapter._rpc("flush")

    def completed_recovery_points(self):
        """Associate a committed resident generation without flush/save/Opt wait.

        Metrics publication can lag the native completion: absence or an
        unmatched causal witness is unavailable, never permission to wait or save.
        """
        import json
        adapter = self.adapter
        if adapter.process is None or adapter.process.poll() is not None:
            raise RuntimeError("historical point observation lost its resident owner")
        status = adapter._rpc("status")
        if status.get("run_id") != adapter.run_id or not status.get("owner_id"):
            raise RuntimeError("historical point resident owner differs")
        if not adapter.metrics.is_file():
            return []
        owner_key = (adapter.owner_epoch, adapter.owner_event_offset, status['owner_id'])
        cache = getattr(self, '_historical_observation', None)
        if cache is None or cache['owner_key'] != owner_key:
            cache = dict(owner_key=owner_key, cursor=adapter.owner_event_offset, rows=[])
            self._historical_observation = cache
        with (adapter.state / "service-events.jsonl").open("rb") as stream:
            stream.seek(cache['cursor'])
            while True:
                line = stream.readline()
                if not line.endswith(b"\n"):
                    break
                cache['cursor'] = stream.tell()
                row = json.loads(line)
                if row.get('event') in ('tool_end_accepted','save_started','save_completed','checkpoint_timing',
                                        'before_tool_wait_finished'):
                    cache['rows'].append(row)
        cache['rows'] = cache['rows'][-96:]
        rows = [row for row in cache['rows'] if row.get("owner_id") == status["owner_id"] and row.get("run_id") == adapter.run_id]
        result = []
        for checkpoint in json.loads(adapter.metrics.read_text()).get("checkpoint_events", [])[-8:]:
            if checkpoint.get("hot_success") is not True or checkpoint.get("executor") != "resident":
                continue
            generation = checkpoint["generation"]
            # checkpoint_timing carries the native event plus its exact service
            # sequence. Native start/finish use Unix time; service at_ns uses
            # monotonic time, so these clocks must never be ordered together.
            timings = [row for row in rows if row.get("event") == "checkpoint_timing" and
                all(key in checkpoint and row.get(key) == checkpoint[key]
                    for key in ("generation", "started_at_ns", "finished_at_ns"))]
            if len(timings) != 1:
                continue
            sequence = timings[0].get("sequence")
            if type(sequence) is not int or sequence <= 0 or sequence > status.get("completed_sequence", 0):
                continue
            starts = [row for row in rows if row.get("event") == "save_started" and row.get("sequence") == sequence]
            ends = [row for row in rows if row.get("event") == "save_completed" and row.get("sequence") == sequence]
            if len(starts) != 1 or len(ends) != 1:
                continue
            start = starts[0]
            accepted = [row for row in rows if row.get("event") == "tool_end_accepted" and row.get("sequence") == sequence
                and row.get("call_id") == start.get("call_id")]
            if len(accepted) != 1 or start["at_ns"] > ends[0]["at_ns"] or timings[0]["at_ns"] < start["at_ns"]:
                continue
            identifier = "seeded-owner-" + str(adapter.owner_epoch) + "-generation-" + str(generation)
            if identifier in adapter.points and adapter.points[identifier] != generation:
                raise RuntimeError("historical native point mapping changed")
            artifact = adapter.state / "generations" / (str(generation) + ".json")
            if getattr(adapter, "policy_mode", None) == "persistent":
                artifact = adapter.base / ".agentfs-state"
            if artifact.is_symlink() or not artifact.is_file():
                continue
            adapter.points[identifier] = generation
            result.append(dict(id=identifier, generation=generation, artifact=str(artifact),
                native_checkpoint=checkpoint, completed_sequence=sequence, native_call_id=start["call_id"],
                owner_epoch=adapter.owner_epoch, owner_id=status["owner_id"],
                native_save_started_monotonic_ns=start["at_ns"], native_save_completed_monotonic_ns=ends[0]["at_ns"],
                scope="existing completed resident point; metadata association only; no flush or added save"))
        if result:
            from events import atomic_json
            atomic_json(adapter.root / "replay-points.json", adapter.points)
        return result

    def wait_native_save_idle(self, *, timeout_s=120.0, interval_s=0.02, clock=None, sleep=None):
        """Bounded read-only wait until the resident owner has no save in
        flight; returns the nanoseconds waited (0 when idle or not running)."""
        import time
        clock = clock or time.monotonic_ns
        sleep = sleep or time.sleep
        adapter = self.adapter
        if adapter.process is None or adapter.process.poll() is not None:
            return 0
        started = clock()
        while True:
            status = adapter._rpc("status")
            if not status.get("saving") and status.get("completed_sequence") == status.get("sequence"):
                return clock() - started
            if clock() - started >= timeout_s * 1e9:
                raise TimeoutError("RegenFS native save still in flight before the recovery scan")
            sleep(interval_s)

    def saved_before_tools(self, point, call_ids):
        """The native before-tool wait proves each later tool started only after
        this point's save completed: it passed with that save sequence complete.
        Only rows already read by completed_recovery_points; never waits."""
        cache = getattr(self, '_historical_observation', None)
        if cache is None or not call_ids:
            return False
        for call in call_ids:
            waits = [row for row in cache['rows'] if row.get('event') == 'before_tool_wait_finished' and
                     row.get('call_id') == call and row.get('owner_id') == point['owner_id'] and
                     row.get('run_id') == self.adapter.run_id]
            if len(waits) != 1:
                return False
            after = waits[0].get('completed_save_sequence_after_wait')
            if waits[0].get('status') != 'passed' or type(after) is not int or after < point['completed_sequence']:
                return False
        return True

    def seal_recovery_point(self, identifier):
        # save() only flushes/associates an already-native tool-end generation;
        # it rejects a missing native generation rather than making a new save.
        return self.adapter.save(identifier)

    def restore(self, identifier, drained=None):
        # Native adapter requires all this run's containers removed and owner
        # stopped. Its own ABI/journal/recovery path enforces those conditions.
        # In place (drained) the sandbox and its Pi worker stay: so does the
        # proxy, whose socket is bound into that sandbox as a file (a new socket
        # at the same path would not reach it). It forwards each request to the
        # owner by path; the worker's bridge, retired before, sends none.
        if drained is None:
            self.stop_proxy()
        import subprocess
        try:
            return self.adapter.restore(identifier, drained=drained) if drained is not None else self.adapter.restore(identifier)
        except subprocess.CalledProcessError as error:
            # The native managed restore (and its kernel ioctl) refused.
            from native_restore import NativeRestoreFailed
            raise NativeRestoreFailed("agentsfs", "%s %s" % (error, (error.stderr or "")[-1000:])) from error

    def validate_checkpoint_root(self, point, expected):
        from workspace_metadata import root_metadata
        frozen = Path(point['native_checkpoint']['frozen_upper_path'])
        if frozen.parent != self.adapter.base or frozen.name in ('.', '..'):
            raise ValueError('checkpoint root is outside its owned base')
        actual = root_metadata(frozen)
        if actual != expected:
            raise ValueError('checkpoint root metadata differs from paired workspace')
        return actual

    def selected_route_evidence(self, point, before, *, timeout_s):
        """Observe one declared derived ADD at the caller's frozen pre-fault boundary.

        This receipt never grants omission permission or replaces native producer
        evidence. Missing/failed observations remain unqualified, not score errors.
        """
        import hashlib
        import json
        import stat
        import struct
        import time
        from verification import bounded_command_output

        started = time.monotonic()
        receipt = dict(qualified=False, status="not_observed", queries=[],
            generation=point.get("generation"), native_call_id=point.get("native_call_id"),
            completed_sequence=point.get("completed_sequence"))
        try:
            if self.arm not in ("base", "opt"):
                receipt["status"] = "not_applicable"
                return receipt
            deadline = started + min(5, max(0, timeout_s))
            if time.monotonic() >= deadline:
                raise TimeoutError("selected owner observation budget exhausted")
            generation = point["generation"]
            if type(generation) is not int or generation <= 0:
                raise ValueError("selected generation is invalid")
            manifest_path = self.adapter.state / "generations" / f"{generation}.json"
            manifest_bytes = manifest_path.read_bytes()
            manifest = json.loads(manifest_bytes)
            if manifest.get("generation") != generation:
                raise ValueError("selected generation manifest differs")
            session, epoch = manifest["session_id"], manifest["policy_epoch"]
            receipt.update(session_id=session, policy_epoch=epoch,
                manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest())
            approved = self.adapter.approved_regenerable_paths
            within = lambda path, root: path == root or path.startswith(root + "/")
            selected = None
            for route in manifest["committed_routes"]:
                root = route["path"]
                if (route["operation"] != "add" or not any(within(root, path) for path in approved)):
                    continue
                for name, item in sorted(before["entries"].items()):
                    if (item.get("type") == "file" and name.endswith((".o", ".so")) and
                            (name == root or route["scope"] == "subtree" and within(name, root))):
                        selected = route, name, item
                        break
                if selected:
                    break
            if selected is None:
                receipt["status"] = "no_declared_add_artifact"
                return receipt
            route, name, expected = selected
            relative = Path(name)
            if relative.is_absolute() or ".." in relative.parts or str(relative) != name:
                raise ValueError("selected artifact path is invalid")
            path = self.adapter.workspace
            for part in relative.parts[:-1]:
                path = path / part
                if not stat.S_ISDIR(path.lstat().st_mode):
                    raise ValueError("selected artifact ancestor is indirect")
            fd = os.open(path / relative.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                        info.st_size != expected["size"] or stat.S_IMODE(info.st_mode) != expected["mode"]):
                    raise ValueError("selected artifact differs from paired regular file")
                header = os.pread(fd, 64, 0)
            finally:
                os.close(fd)
            if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01" or
                    struct.unpack_from("<HHI", header, 16) not in ((1, 62, 1), (2, 62, 1), (3, 62, 1))):
                raise ValueError("selected artifact has no supported ELF header")
            receipt.update(route=route, artifact=dict(path=name, size=info.st_size,
                oracle_sha256=expected["sha256"], header_hex=header.hex(),
                header_sha256=hashlib.sha256(header).hexdigest(), elf_type=struct.unpack_from("<H", header, 16)[0]))
            environment = self.adapter.environment()
            tool = Path(environment["AGENTFS_POLICY_TOOL"])
            receipt["tool"] = dict(path=str(tool), sha256=hashlib.sha256(tool.read_bytes()).hexdigest())
            for scope, target in ((route["scope"], route["path"]), ("file", name)):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("selected owner observation budget exhausted")
                output = self.output / ("selected-owner-" + str(generation) + "-" + str(len(receipt["queries"])) + ".json")
                argv = [str(tool), "query", "--" + scope, target, str(self.adapter.workspace), "--session", str(session)]
                result = bounded_command_output(argv, output, timeout=remaining, maximum_bytes=8192, environment=environment)
                raw = output.read_text()
                row = dict(scope=scope, path=target, result=result, raw_output=raw)
                receipt["queries"].append(row)
                if (result["exit_code"] != 0 or result["timed_out"] or result["truncated"] or
                        result.get("process_group_drain", {}).get("drained") is not True or
                        result.get("process_group_drain", {}).get("residual_detected", False)):
                    raise RuntimeError("selected owner query did not complete")
                value = json.loads(raw)
                row["raw_json"] = value
                if (value.get("session_id") != session or value.get("epoch") != epoch or
                        value.get("physical_owner") != "sidecar" or value.get("desired_owner") != "sidecar" or
                        value.get("pinned") != 0 or value.get("tainted") != 0):
                    raise ValueError("selected owner query is unqualified")
            if time.monotonic() > deadline:
                raise TimeoutError("selected owner observation budget exhausted")
            receipt.update(qualified=True, status="observed")
        except Exception as error:
            receipt.update(status="observation_failed", error=type(error).__name__ + ": " + str(error))
        finally:
            receipt["wall_ns"] = int((time.monotonic() - started) * 1e9)
        return receipt

    def recovery_oracle(self, identifier, expected, actual):
        baseline = self.adapter.recovery_oracle(identifier, expected, actual)
        roots = [expected.get('root_metadata'), actual.get('root_metadata')]
        qualified = all(isinstance(row, dict) and set(row) == {'uid', 'gid', 'mode'} and
                        all(type(value) is int and value >= 0 for value in row.values()) for row in roots)
        correctness = dict(baseline["independent_recovery_correctness"],
            root_metadata_qualified=qualified, root_metadata_changed=roots[0] != roots[1])
        correctness['passed'] = correctness['passed'] is True and qualified and roots[0] == roots[1]
        routing = baseline["routing_conformance"]
        # A native ADD route is not permission to omit files. Keep the fixed
        # baseline's declaration-based routing verdict intact and separate from
        # actual restore equality, including its existing explicit omissions.
        return dict(passed=correctness["passed"] is True,
            independent_recovery_correctness=correctness,
            baseline_oracle=baseline,
            task_declared_regeneration_conformance=routing,
            native_route_evidence=dict(target_generation=routing["target_generation"],
                actual_target_routes=routing["actual_target_routes"],
                authority="committed target generation; existing native save policy validation"))

    def restart_after_restore(self):
        result = self.adapter.restart_after_restore()
        self.restart_proxy()
        return result

    def restart_owner_after_restore(self):
        """After an in-place restore: the owner only; its proxy kept running.
        The launch's timeline (owner_ready_ns and its parts) comes with it."""
        result = self.adapter.restart_after_restore()
        start = getattr(self.adapter, 'owner_start', None)
        if isinstance(result, dict) and start:
            result = dict(result, **start)
        return result

    def bridge_rebind_timeline(self, started_ns, finished_ns):
        return bridge_rebind_timeline(self.adapter.state / "service-events.jsonl", started_ns, finished_ns)

    def close(self):
        return cleanup_all([("proxy", self.stop_proxy), ("native_adapter", self.adapter.close),
                            ("metrics", self.seal_metrics)])

    def _requires_generation_manifest(self):
        return getattr(self.adapter,'policy_mode',getattr(self.adapter,'config',{}).get('agentfs_policy_mode','dynamic')) != 'persistent'

    def storage_layout(self):
        import json
        history=self.adapter.state/'generations'
        history_roots=[history] if history.exists() else []
        metrics=getattr(self.adapter,'metrics',None)
        rows=json.loads(metrics.read_text()).get('checkpoint_events',[]) if metrics is not None and metrics.is_file() else []
        if self._requires_generation_manifest():
            history_roots.extend(history/f"{row['generation']}.json" for row in rows
                if row.get('hot_success') is True and row.get('generation') is not None)
        history_status=('observed' if history_roots else 'not_yet_created') if self._requires_generation_manifest() else 'not_applicable'
        current_metadata = [self.adapter.base/'.agentfs-state']
        current_metadata.extend(path for path in (self.adapter.state/'controller.json',
            self.adapter.state/'controller.journal') if path.exists())
        return dict(logical_roots=[self.adapter.workspace,*current_metadata], task_roots=[self.adapter.workspace],
            allocated_roots=self.adapter.storage_paths,
            storage_partitions=self.adapter.storage_partitions, exclude_paths=self.adapter.storage_excluded_paths,
            harness_exclude_paths=[self.adapter.runtime] if getattr(self.adapter,'runtime',None) is not None else [],
            isolated_domain=True, comparison_kind='retained-vs-current-view-reference',
            purpose_groups={
                'task_state.project':dict(current=[self.adapter.workspace]),
                'native_checkpoint_payload.filesystem':dict(retained=[self.adapter.base/'lower',self.adapter.base/'sidecar',
                    *[path for path in self.adapter.base.glob('*') if path.name == 'upper' or (path.name.startswith('u') and path.name[1:].isdigit())]],
                    scope='native lower/upper generations and sidecar file payload, nonadditive with metadata references'),
                'native_metadata.current':dict(current=current_metadata,retained=current_metadata),
                'native_metadata.history':dict(retained=list(dict.fromkeys(history_roots)),retained_status=history_status)},
            scope='merged OverlayFS task view including inherited lower data; retained native layers/controller/scope metadata',
            shared_dependencies='immutable task image and source-built Pi runtime are outside owned persistent-state quantities')

    def storage_inventory(self):
        """Finalized saver observations, never flush/save to create evidence."""
        import json
        rows = json.loads(self.adapter.metrics.read_text()).get('checkpoint_events', [])
        result = []
        for row in rows:
            generation = row.get('generation')
            references = [row['frozen_upper_path']] if row.get('frozen_upper_path') else []
            manifest = self.adapter.state/'generations'/f'{generation}.json'
            required=self._requires_generation_manifest()
            metadata_coverage=dict(status='observed' if manifest.is_file() else 'unavailable',
                reason=None if manifest.is_file() else 'published generation lacks required native manifest',
                expected_path=str(manifest)) if required else dict(status='not_applicable',reason='Persistent policy publishes layers without a generation manifest')
            if manifest.is_file():
                references.append(str(manifest))
            result.append(dict(checkpoint_id=generation,generation=generation,parent_id=None,
                completion_status='completed' if row.get('hot_success') is True else 'unqualified',
                native_completed_at_ns=row.get('finished_at_ns'),native_clock='Unix epoch nanoseconds (time.time_ns)',
                native_receipt=row,
                backing_references=references,purpose_references={'native_checkpoint_payload.filesystem':references[:1],
                    **({'native_metadata.history':[str(manifest)]} if required else {})},
                expected_native_metadata_references=[str(manifest)] if required else [],metadata_coverage=metadata_coverage,
                reference_coverage=dict(status='unavailable' if required and not manifest.is_file() else 'observed',
                    reason=metadata_coverage.get('reason') if required else None,purpose='native_metadata.history'),
                retention_state='retained' if references and all(Path(p).exists() for p in references) else 'unavailable',
                native_counters={key:row.get(key) for key in ('layer_size_bytes','logical_bytes','physical_bytes','size_stats_ns')},
                shared_sidecar_dependency=str(self.adapter.base/'sidecar'),
                size_semantics='frozen-upper and generation-manifest components; shared sidecar/history domain counted once in total, per-generation exclusive attribution unavailable',
                native_counter_semantics='existing allocated inode observations sampled after save; not exclusive extents or save-only increment'))
        return result
