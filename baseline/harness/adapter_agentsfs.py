"""Actual dynamic RegenFS resident-controller adapter for native OpenClaw replay.

The original OpenClaw tool wrapper drives scope start/end and the resident saver.
save() flushes that owner's actual checkpoint, rather than creating a second
checkpoint. No DeltaFS alias, static output classification, or simulated policy.
This adapter requires OpenClaw's registered persistent sandbox incarnation.
"""
from __future__ import annotations

import json
import hashlib
import os
from pathlib import Path
import shutil
import socket
import re
import signal
import subprocess
import sys
import time
import uuid


def native_policy(mode, schedule):
    """Describe the existing resident runtime switches, never substitute a backend."""
    if not isinstance(mode, str) or mode not in {"persistent", "observe", "dynamic"}:
        raise ValueError("RegenFS policy mode must be persistent, observe, or dynamic")
    if not isinstance(schedule, str) or schedule not in {"base", "opt"}:
        raise ValueError("RegenFS schedule must be base or opt")
    if mode != "dynamic" and schedule != "base":
        raise ValueError("persistent/observe ablations require the common base schedule")
    return {"agentfs_policy_mode": mode, "agentfs_schedule": schedule,
            "controller_enabled": mode != "persistent", "evidence_enabled": mode != "persistent",
            "selective_history_enabled": mode == "dynamic",
            "checkpoint_executor": "resident", "checkpoint_boundary": "native mutating tool-end",
            "inference_schedule": "wait-before-upstream" if schedule == "base" else "admit-overlap"}


class RegenFS:
    label = "RegenFS dynamic (execution-only drained checkpoint boundaries)"
    oracle_excludes = ()

    def __init__(self, config, root):
        self.config = dict(config)
        self.schedule = config.get("agentfs_schedule", "opt")
        self.policy_mode = config.get("agentfs_policy_mode", "dynamic")
        self.effective_policy = native_policy(self.policy_mode, self.schedule)
        self.timing_profile = config.get("timing_profile", "validation")
        if self.timing_profile not in {"validation", "measurement"}:
            raise ValueError("unsupported RegenFS timing profile")
        self.label = "RegenFS " + self.policy_mode + " / " + self.schedule
        self.root = Path(root).resolve()
        if any(c in str(self.root) for c in ",:\n\r "):
            raise ValueError("RegenFS root must be a plain OverlayFS-option-safe path")
        self.workspace = self.root / "mnt"
        self.base = self.root / "workspace-state"
        self.state = self.root / "controller"
        self.metrics = self.root / "metrics.json"
        self.runtime = self.root / "runtime"
        self.run_id = str(uuid.uuid4())
        # Bind the real guest kernel once, not once per tool/save.
        self.kernel_identity = {"kernel_release": os.uname().release, "kernel_notes_sha256": None}
        try:
            self.kernel_identity["kernel_notes_sha256"] = hashlib.sha256(Path("/sys/kernel/notes").read_bytes()).hexdigest()
        except OSError:
            pass  # Unsupported/missing actual build evidence remains unavailable.
        self.socket = Path("/tmp") / ("afs-replay-" + uuid.uuid4().hex[:16] + ".sock")
        self.process = None
        self.owner_epoch = 0
        self.owner_event_offset = 0
        self.points = {}
        self.timeout = float(config.get("timeout_s", 600))
        repo = Path(__file__).resolve().parents[2]
        self.harness = Path(config.get("agentfs_harness", repo / "benchmark/harness/vm-scripts")).resolve()
        self.managed = Path(config.get("agentfs_managed", repo / "agentfs/scripts/agentfs-managed.py")).resolve()
        self.storage_paths = [self.base, self.state, self.root / "scope-control"]
        self.storage_partitions = {"roots": {"base": [self.base], "controller": [self.state],
                                             "scope_control": [self.root / "scope-control"]},
                                   "active_upper_pointer": self.base / ".agentfs-state"}
        # Keep generation/recovery/controller state, excluding only the
        # append-only observation timeline from retained filesystem storage.
        self.storage_excluded_paths = [self.state / "service-events.jsonl"]
        self._closed = False
        self._created = False
        self.cleanup_details = []
        self.required_persistent_paths = list(config.get("required_persistent_paths", []))
        if any(not isinstance(p, str) or not p or Path(p).is_absolute() or ".." in Path(p).parts
               or any(c in p for c in ",:\n\r ") for p in self.required_persistent_paths):
            raise ValueError("required persistent paths must be normalized mount-relative paths")
        self.approved_regenerable_paths = list(config.get("approved_regenerable_paths", []))
        if any(not isinstance(p, str) or not p or Path(p).is_absolute() or ".." in Path(p).parts
               for p in self.approved_regenerable_paths):
            raise ValueError("approved regenerable paths must be independently declared mount-relative paths")

    def _run(self, argv, **kwargs):
        try:
            return subprocess.run([str(x) for x in argv], check=True, capture_output=True,
                                  text=True, timeout=self.timeout, env=self.environment(), **kwargs)
        except subprocess.CalledProcessError as error:
            if self._created:
                with (self.root / "native-command-errors.jsonl").open("a") as log:
                    log.write(json.dumps({"argv": [str(x) for x in argv], "returncode": error.returncode,
                                          "stdout": error.stdout, "stderr": error.stderr}) + "\n")
            raise

    def environment(self):
        env = {key: value for key, value in os.environ.items()
               if not re.search(r"API.?KEY|TOKEN|SECRET|PASSWORD|AUTHORIZATION|CREDENTIAL", key, re.I)}
        env.update({"AGENTFS_BASE": str(self.base), "AGENTFS_MNT": str(self.workspace),
                    "AGENTFS_WORKSPACE_ROOT": str(self.workspace),
                    "AGENTFS_CONTAINER_WORKSPACE": self.config.get("container_workspace", "/app"),
                    "AGENTFS_DYNAMIC_POLICY_MODE": self.policy_mode,
                    "AGENTFS_DYNAMIC_POLICY": "0" if self.policy_mode == "persistent" else "1",
                    "AGENTFS_CONTROLLER_STATE": str(self.state), "AGENTFS_SIDECAR_CONTROLLER_STATE": str(self.state),
                    "AGENTFS_CONTROLLER_SOCKET": str(self.socket), "AGENTFS_CONTROLLER_RUN_ID": self.run_id,
                    "AGENTFS_CONTROLLER_SCRIPT": str(self.runtime / "agentfs-sidecar-controller.py"),
                    "AGENTFS_SIDECAR_CONTROLLER": str(self.runtime / "agentfs-sidecar-controller.py"),
                    "AGENTFS_SCOPE_CONTROL_HOST": str(self.root / "scope-control"),
                    "AGENTFS_SCOPE_CONTROL_CONTAINER": "/agentfs-scope-control",
                    "AGENTFS_METRICS_FILE": str(self.metrics),
                    "AGENTFS_PIN_ROOTS": ",".join(self.required_persistent_paths),
                    "AGENTFS_EXPECTED_IMAGE_ID": self.config.get("image_id", "")})
        # Accounting scans have a separate qualification/measurement contract;
        # policy analysis, persistence, checkpoint and ACK are always identical.
        env["AGENTFS_CHECKPOINT_SIZE_METRICS"] = "0" if self.timing_profile == "measurement" else "1"
        return env

    def _rpc(self, operation, **fields):
        payload = json.dumps({"v": 1, "run_id": self.run_id, "op": operation, **fields}).encode() + b"\n"
        applied_timeout, applied, phase = self.timeout, False, 'rpc_socket_create'
        started = time.monotonic_ns()
        try:
            with socket.socket(socket.AF_UNIX) as connection:
                connection.settimeout(applied_timeout)
                applied = True
                phase = 'rpc_connect'
                connection.connect(str(self.socket))
                phase = 'rpc_send'
                connection.sendall(payload)
                phase = 'rpc_readline'
                with connection.makefile("rb") as stream:
                    response = stream.readline(1024 * 1024 + 1)
        except (TimeoutError, socket.timeout) as exc:
            exc._agentsfs_rpc_timeout = {'source': 'native_resident_socket', 'operation': operation, 'wait_phase': phase,
                'timeout_s': applied_timeout, 'timeout_applied': applied, 'started_monotonic_ns': str(started),
                'completed_monotonic_ns': str(time.monotonic_ns()), 'exception_type': type(exc).__module__ + '.' + type(exc).__name__}
            raise
        result = json.loads(response)
        if result.get("ok") is not True:
            raise RuntimeError("RegenFS resident owner rejected operation: " + str(result.get("error")))
        return result

    def prepare(self, source):
        try:
            return self._prepare(source)
        except BaseException as original:
            if self._created:
                try:
                    if self.process is not None and self.process.poll() is None:
                        self.process.terminate()
                        self.process.wait(timeout=30)
                    if os.path.ismount(self.workspace):
                        self._run(["umount", self.workspace])
                except Exception as cleanup:
                    if hasattr(original, "add_note"):
                        original.add_note("RegenFS preparation cleanup failed: " + str(cleanup))
            raise

    def _prepare(self, source):
        if sys.platform != "linux" or self.process is not None or self._closed:
            raise RuntimeError("RegenFS requires a fresh Linux patched-kernel run")
        source = Path(source).resolve(strict=True)
        if not source.is_dir() or source == self.root or source in self.root.parents or self.root in source.parents:
            raise ValueError("source and adapter root must be separate directories")
        if not self.config.get("image_id", "").startswith("sha256:"):
            raise ValueError("RegenFS requires the exact immutable sandbox image_id")
        self.root.mkdir(parents=True, exist_ok=False)
        self._created = True
        shutil.copytree(self.harness, self.runtime, symlinks=True)
        shutil.copy2(self.managed, self.runtime / "agentfs-managed.py")
        for directory in (self.workspace, self.state, self.root / "scope-control", self.base / "lower",
                          self.base / "upper", self.base / "work", self.base / "sidecar", self.base / "sidecar_work"):
            directory.mkdir(parents=True, exist_ok=True)
        self._run(["cp", "-a", str(source) + "/.", self.base / "lower"])
        options = (f"lowerdir+={self.base}/lower,upperdir={self.base}/upper,workdir={self.base}/work,"
                   f"sidecar={self.base}/sidecar,sidecar_workdir={self.base}/sidecar_work")
        self._run(["mount", "-t", "overlay", "overlay", "-o", options, self.workspace])
        (self.base / ".agentfs-state").write_text(str(self.base / "upper") + "\n")
        self.metrics.write_text("{}\n")
        return self._start_owner()

    def _start_owner(self):
        # Sequence numbers are owner-local. Keep the append-only prior history
        # but never match a restarted owner's sequence against its predecessor.
        events = self.state / "service-events.jsonl"
        self.owner_event_offset = events.stat().st_size if events.exists() else 0
        self.owner_epoch += 1
        self._log = (self.root / "service.log").open("ab", buffering=0)
        argv = [sys.executable, str(self.runtime / "agentfs_controller_service.py"), "serve",
                "--socket", str(self.socket), "--state-dir", str(self.state),
                "--run-id", self.run_id, "--timeout", str(int(self.timeout))]
        cgroup = self.config.get("controller_cgroup_path")
        if cgroup is not None:
            cgroup = Path(cgroup).resolve(strict=True)
            if not cgroup.is_dir() or not (cgroup / "cgroup.procs").is_file():
                raise ValueError("controller cgroup must be an existing fresh delegated domain")
            wrapper = Path(__file__).resolve().parents[2] / "benchmark/harness/trace/resource_metrics.py"
            argv = [sys.executable, str(wrapper), "exec-in-cgroup", str(cgroup), "--", *argv]
        self.process = subprocess.Popen(argv,
                                        env=self.environment(), stdout=self._log, stderr=self._log, start_new_session=True)
        # The first durable controller state write waits until the host has
        # flushed what preparation just staged (the lower copy of the task
        # workspace on a fresh row disk), which grows with the workspace and
        # exceeded 30 s for W4a git; wait while the owner lives, up to its bound.
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"RegenFS resident owner exited; see {self.root / 'service.log'}")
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

    def restart_after_restore(self):
        if not self._created or self._closed or not os.path.ismount(self.workspace):
            raise RuntimeError("RegenFS restart requires this adapter's prepared mounted workspace")
        if self.process is not None and self.process.poll() is None:
            raise RuntimeError("RegenFS restart requires a stopped resident owner")
        self._start_owner()
        return {"running": self.process.poll() is None, "pid": self.process.pid,
                "native_status": self._rpc("status"), "run_id": self.run_id,
                "owner_epoch": self.owner_epoch, "owner_event_offset": self.owner_event_offset}

    def save(self, identifier):
        if identifier in self.points or self.process is None or self.process.poll() is not None:
            raise RuntimeError("RegenFS save requires a fresh ID and running resident owner")
        started = time.monotonic_ns()
        status = self._rpc("flush")
        events = json.loads(self.metrics.read_text()).get("checkpoint_events", [])
        if not events:
            raise RuntimeError("No native OpenClaw tool-end checkpoint exists; refusing synthetic save")
        latest = events[-1]
        generation = latest["generation"]
        if generation in self.points.values():
            raise RuntimeError("Native tool-end did not produce a new generation")
        manifest = self.state / "generations" / f"{generation}.json"
        if latest.get("hot_success") is not True or latest.get("executor") != "resident":
            raise RuntimeError("RegenFS checkpoint lacks actual resident commit evidence")
        if self.policy_mode == "persistent":
            # Controller=None has no controller generation manifest. Require
            # the real ioctl's frozen and published upper layers instead.
            routes = []
            artifact = Path(latest["frozen_upper_path"])
            new_upper = Path(latest["new_upper_path"])
            if any(path.parent != self.base or not path.is_dir() for path in (artifact, new_upper)):
                raise RuntimeError("persistent checkpoint lacks native frozen/published upper layers")
        else:
            if not manifest.is_file():
                raise RuntimeError("RegenFS checkpoint lacks actual resident manifest evidence")
            routes = json.loads(manifest.read_text()).get("committed_routes")
            if not isinstance(routes, list):
                raise RuntimeError("RegenFS checkpoint lacks committed native routes")
            artifact = manifest
        self.validate_policy_evidence()
        service_events = [json.loads(line) for line in
                          (self.state / "service-events.jsonl").read_bytes()[self.owner_event_offset:].decode().splitlines()]
        sequence = status["completed_sequence"]
        accepted = [e for e in service_events if e.get("event") == "tool_end_accepted" and e.get("sequence") == sequence]
        starts = [e["at_ns"] for e in service_events if e.get("event") == "save_started" and e.get("sequence") == sequence]
        ends = [e["at_ns"] for e in service_events if e.get("event") == "save_completed" and e.get("sequence") == sequence]
        if len(starts) != 1 or len(ends) != 1 or not accepted:
            raise RuntimeError("Native save lacks causal tool-end/start/completion timeline")
        self.points[identifier] = generation
        (self.root / "replay-points.json").write_text(json.dumps(self.points, indent=2) + "\n")
        return {"id": identifier, "generation": generation, "artifact": str(artifact),
                "physical_new": True,
                "flush_wait_ns": time.monotonic_ns() - started, "native_checkpoint": latest,
                "native_save_started_to_completed_ns": ends[-1] - starts[-1] if starts and ends else None,
                "native_save_started_monotonic_ns": starts[0], "native_save_completed_monotonic_ns": ends[0],
                "native_tool_end_accepted_monotonic_ns": accepted[-1]["at_ns"],
                "native_tool_end_decision_monotonic_ns": accepted[-1].get("accepted_monotonic_ns"),
                "native_call_id": accepted[-1]["call_id"],
                "native_route_selection": [{key: route.get(key) for key in ("operation", "path", "scope")}
                                           for route in routes],
                "completed_sequence": status["completed_sequence"],
                "owner_epoch": self.owner_epoch, "owner_event_offset": self.owner_event_offset,
                "schedule": self.schedule,
                "effective_policy": self.effective_policy,
                "scope": "actual native resident save; flush_wait_ns is remaining wait plus evidence publication, not full save cost"}

    def validate_policy_evidence(self):
        """Fail closed if the actual persisted runtime disagrees with its arm."""
        path = self.state / "controller.json"
        events = json.loads(self.metrics.read_text()).get("checkpoint_events", [])
        if self.policy_mode == "persistent":
            if path.exists() or any(event.get("stats_available") or event.get("controller_telemetry")
                                    or event.get("policy_migrated") or event.get("policy_rejected") for event in events):
                raise RuntimeError("persistent arm contains controller or selective-policy evidence")
        else:
            state = json.loads(path.read_text()) if path.is_file() else {}
            if state.get("mode") != self.policy_mode:
                raise RuntimeError("native controller mode differs from requested live arm")
            if any(event.get("stats_available") is not True for event in events):
                raise RuntimeError("controller-enabled arm lacks actual native evidence statistics")
            if self.policy_mode == "observe":
                if any(root.get("physical_owner") == "sidecar" or root.get("desired_owner") == "sidecar"
                       for root in state.get("roots", {}).values()):
                    raise RuntimeError("observe arm contains selective-history ownership")
                for manifest in (self.state / "generations").glob("*.json"):
                    if json.loads(manifest.read_text()).get("committed_routes") != []:
                        raise RuntimeError("observe arm contains selective-history routes")
                if any(event.get("policy_migrated") or event.get("policy_rejected") for event in events):
                    raise RuntimeError("observe arm applied native selective-history policy")
        required_proof = None
        if self.required_persistent_paths:
            generations = []
            if self.policy_mode == "dynamic":
                for manifest in sorted((self.state / "generations").glob("*.json")):
                    routes = json.loads(manifest.read_text()).get("committed_routes", [])
                    def covers(route, path):
                        return route.get("path") == path or (route.get("scope") == "subtree" and
                            path.startswith(str(route.get("path")) + "/"))
                    missing = [root for root in self.required_persistent_paths if not any(
                        route.get("operation") == "pin" and route.get("scope") == "subtree" and covers(route, root)
                        for route in routes)]
                    conflicts = [route for route in routes if route.get("operation") == "add" and any(
                        covers(route, root) or str(route.get("path")).startswith(root + "/")
                        for root in self.required_persistent_paths)]
                    if missing or conflicts:
                        raise RuntimeError("required persistent temporary state lacks actual subtree PIN or has ADD conflict")
                    generations.append({"manifest": manifest.name, "qualified": True,
                        "actual_pin_routes": [route for route in routes if route.get("operation") == "pin" and any(
                            covers(route, root) for root in self.required_persistent_paths)]})
                if events and not generations:
                    raise RuntimeError("required persistent temporary state lacks native generation manifests")
            required_proof = {"qualified": self.policy_mode != "dynamic" or bool(generations),
                "required_paths": self.required_persistent_paths, "generation_proofs": generations,
                "authority": "actual subtree PIN in every saved generation" if self.policy_mode == "dynamic" else
                             "persistent/observe arm retains all filesystem state without ADD routes"}
        return {"passed": True, "effective_policy": dict(self.effective_policy),
                **getattr(self, "kernel_identity", {}),
                "checkpoint_count": len(events), "controller_state_present": path.is_file(),
                "required_persistent_state": required_proof,
                "runtime_source_sha256": {name: hashlib.sha256((self.runtime / name).read_bytes()).hexdigest()
                    for name in ("agentfs_controller_service.py", "agentfs-sidecar-controller.py", "agentfs_checkpoint.py")
                    if (self.runtime / name).is_file()},
                "authority": "actual resident checkpoint metrics and persisted controller/generation state"}

    def persistent_recovery_authority(self, session_key, inspected, call_id, drain):
        """Bind a completed Persistent tool to the current live resident owner.

        Persistent deliberately has no selective controller state. Its authority
        is the authenticated owner RPC plus its immutable registry/lease/save
        events, checked against an independently inspected and drained sandbox.
        """
        if self.policy_mode != "persistent" or self.schedule != "base":
            raise RuntimeError("persistent recovery requires the original persistent/base arm")
        policy = self.validate_policy_evidence()
        if policy.get("passed") is not True or policy.get("effective_policy") != native_policy("persistent", "base"):
            raise RuntimeError("persistent recovery policy differs from the requested arm")
        events = json.loads(self.metrics.read_text()).get("checkpoint_events", [])
        if (not events or any(event.get("checkpoint_ack_ns") != 0 for event in events)
                or (self.state / "controller.journal").exists()
                or any((self.state / "generations").glob("*.json"))):
            raise RuntimeError("persistent recovery requires ACK0 and no controller journal/generations")
        if (self.process is None or self.process.poll() is not None or type(self.process.pid) is not int
                or self.process.pid <= 0 or type(self.owner_epoch) is not int or self.owner_epoch < 1):
            raise RuntimeError("persistent recovery requires the current live resident PID/epoch")
        status = self._rpc("flush")
        owner = status.get("owner_id")
        if (status.get("run_id") != self.run_id or not isinstance(owner, str) or not owner
                or status.get("active_call") is not None or status.get("saving") is not False):
            raise RuntimeError("persistent recovery owner identity or quiescence differs")
        cid, name = inspected.get("Id"), inspected.get("Name", "").lstrip("/")
        if (not isinstance(cid, str) or not cid or not name
                or drain.get("drained") is not True or drain.get("container_id") != cid):
            raise RuntimeError("persistent recovery requires the exact independently drained sandbox")
        contents = (self.state / "service-events.jsonl").read_bytes()
        current = [json.loads(line) for line in contents[self.owner_event_offset:].decode().splitlines()]
        current = [row for row in current if row.get("owner_id") == owner and row.get("run_id") == self.run_id]
        registrations = [row for row in current if row.get("event") == "incarnation_registered"
                         and row.get("session_id") == session_key]
        if len(registrations) != 1:
            raise RuntimeError("persistent recovery lacks one current-owner incarnation registration")
        registration = registrations[0]
        container = registration.get("container_name")
        if (container not in (cid, name) or registration.get("workspace_root") != str(self.workspace)
                or registration.get("container_workspace") != self.config.get("container_workspace", "/app")
                or registration.get("spawner_session_id") is not None
                or type(registration.get("incarnation_id")) is not int or registration["incarnation_id"] < 1
                or registration.get("manifest_id") != 0 or registration.get("manifest_version") != 0):
            raise RuntimeError("persistent recovery registered session/container/workspace authority differs")
        selected = {}
        for event in ("tool_start", "tool_end_accepted"):
            matching = [row for row in current if row.get("event") == event and row.get("call_id") == call_id]
            if len(matching) != 1:
                raise RuntimeError("persistent recovery lacks unique current-owner tool lease/completion")
            row = selected[event] = matching[0]
            if (row.get("session_id") != session_key or row.get("sandbox_container") != container
                    or row.get("incarnation_id") != registration["incarnation_id"]
                    or not str(row.get("lease_id", "")).startswith(owner + ":")):
                raise RuntimeError("persistent recovery tool lease does not bind current session/container/owner")
        start, end = selected["tool_start"], selected["tool_end_accepted"]
        sequence = end.get("sequence")
        if (start.get("lease_id") != end.get("lease_id") or start.get("tool_name") != end.get("tool_name")
                or type(sequence) is not int or sequence <= 0 or sequence != status.get("completed_sequence")):
            raise RuntimeError("persistent recovery tool lease/save sequence differs")
        saves = {}
        for event in ("save_started", "save_completed"):
            matching = [row for row in current if row.get("event") == event
                        and row.get("sequence") == sequence
                        and (event == "save_completed" or row.get("call_id") == call_id)]
            if len(matching) != 1:
                raise RuntimeError("persistent recovery lacks the actual current-owner resident save")
            saves[event] = matching[0]
        if not (registration["at_ns"] <= start["at_ns"] <= end["accepted_monotonic_ns"]
                <= saves["save_started"]["at_ns"] <= saves["save_completed"]["at_ns"]):
            raise RuntimeError("persistent recovery registry/tool/save causal order differs")
        return {"passed": True, "authority": "live resident RPC and current-owner registry/tool/save chain",
                "run_id": self.run_id, "owner_id": owner, "owner_pid": self.process.pid,
                "owner_epoch": self.owner_epoch, "owner_event_offset": self.owner_event_offset,
                "session_key": session_key, "container_id": cid, "container_name": name,
                "call_id": call_id, "completed_sequence": sequence, "drain": drain,
                "registration": registration, "tool_start": start, "tool_end_accepted": end, **saves,
                "retained_service_prefix_bytes": len(contents),
                "retained_service_prefix_sha256": hashlib.sha256(contents).hexdigest(),
                "effective_policy": policy["effective_policy"], "checkpoint_ack_ns": 0,
                "controller_state_present": False, "controller_journal_present": False}

    def recovery_oracle(self, identifier, expected, actual):
        """Independent tree oracle; native routing is a separate conformance test.

        No runtime decision creates its own permission to lose a path. Only
        independently supplied task/fixture declarations tolerate missing files.
        With the default empty declaration, the complete tree must be preserved.
        """
        generation = self.points[identifier]
        routes = ([] if self.policy_mode == "persistent" else
                  json.loads((self.state / "generations" / f"{generation}.json").read_text())["committed_routes"])
        def approved(path):
            return (not any(path == root or path.startswith(root + "/") for root in self.required_persistent_paths) and
                    any(path == root or path.startswith(root + "/") for root in self.approved_regenerable_paths))
        before, after = expected["entries"], actual["entries"]
        missing = sorted(set(before) - set(after))
        extras = sorted(set(after) - set(before))
        changed = sorted(path for path in set(before) & set(after) if before[path] != after[path])
        unexpected_missing = [path for path in missing if not approved(path)]
        unapproved_add = [r["path"] for r in routes if r["operation"] == "add" and not approved(r["path"])]
        correctness = {"passed": not (unexpected_missing or extras or changed),
                       "missing": missing, "unexpected_missing": unexpected_missing, "extra": extras,
                       "changed": changed, "approved_regenerable_paths": self.approved_regenerable_paths,
                       "ground_truth": "independent complete pre-save tree plus explicit task/fixture declaration"}
        routing = {"qualified": not unapproved_add, "unapproved_add_paths": unapproved_add,
                   "actual_target_routes": routes, "target_generation": generation}
        return {"passed": correctness["passed"] and routing["qualified"],
                "independent_recovery_correctness": correctness, "routing_conformance": routing}

    def _stop(self, *, deadline=None):
        failure = None
        old_timeout = self.timeout
        def wait_time(cap):
            return cap if deadline is None else max(0.001, min(cap, deadline - time.monotonic()))
        try:
            if self.process is not None and self.process.poll() is None:
                try:
                    if deadline is not None:
                        if deadline <= time.monotonic():
                            raise TimeoutError("native owner cleanup deadline exhausted")
                        self.timeout = min(old_timeout, deadline - time.monotonic())
                    self._rpc("flush", abandon=True)
                except Exception as error:
                    failure = error
                finally:
                    self.process.terminate()
                    try:
                        self.process.wait(timeout=wait_time(30))
                    except subprocess.TimeoutExpired:
                        self.cleanup_details.append({"phase": "owner_stop", "forced_kill": True,
                                                     "scope": "only this adapter's start_new_session service group"})
                        try:
                            os.killpg(self.process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        self.process.wait(timeout=wait_time(10))
        except Exception as cleanup:
            self.cleanup_details.append({"phase": "owner_stop", "type": type(cleanup).__name__, "error": str(cleanup)})
            if failure is None:
                failure = cleanup
            elif hasattr(failure, "add_note"):
                failure.add_note("owner stop also failed: " + str(cleanup))
        finally:
            self.timeout = old_timeout
            if hasattr(self, "_log"):
                self._log.close()
            if self.process is not None and self.process.poll() is not None:
                self.process = None
        if failure is not None:
            raise failure

    def restore(self, identifier):
        # Caller must remove its original OpenClaw sandbox before this operation.
        ids = self._run(["docker", "ps", "-q", "--filter", "label=openclaw.sandbox=1"]).stdout.split()
        if ids:
            for container in json.loads(self._run(["docker", "inspect", *ids]).stdout):
                if any(m.get("Source") == str(self.workspace) for m in container.get("Mounts", [])):
                    raise RuntimeError("RegenFS restore requires removal of this run's live sandbox")
        self._stop()
        started = time.monotonic_ns()
        result = self._run([sys.executable, self.runtime / "agentfs-managed.py", "--base", self.base,
                            "--mnt", self.workspace, "restore", "--target-gen", str(self.points[identifier]), "--mode", "safe"])
        return {"id": identifier, "generation": self.points[identifier],
                "duration_ns": time.monotonic_ns() - started, "native_managed_restore": json.loads(result.stdout),
                "scope": "target generation native ADD/PIN recovery and sidecar invalidation"}

    def inspect(self):
        events = json.loads(self.metrics.read_text()).get("checkpoint_events", [])
        return {"label": self.label, "points": dict(self.points), "native_checkpoint_events": events,
                "run_id": self.run_id,
                "controller_state": str(self.state), "runtime_snapshot": str(self.runtime),
                "cleanup_details": self.cleanup_details,
                "schedule": self.schedule, "timing_profile": self.timing_profile,
                "effective_policy": dict(self.effective_policy),
                "owner_epoch": self.owner_epoch, "owner_event_offset": self.owner_event_offset,
                "async_inference_overlap": "causal scheduler timeline required; inspect alone does not prove overlap", "data_retained": True}

    def close(self, *, deadline=None):
        if self._closed:
            return
        try:
            self._stop(deadline=deadline)
        finally:
            if self._created and os.path.ismount(self.workspace):
                old_timeout = self.timeout
                try:
                    if deadline is not None:
                        if deadline <= time.monotonic():
                            raise TimeoutError("native mount cleanup deadline exhausted; mount retained")
                        self.timeout = min(old_timeout, deadline - time.monotonic())
                    self._run(["umount", self.workspace])
                finally:
                    self.timeout = old_timeout
            self._closed = True
