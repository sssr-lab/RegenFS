"""Owned Docker transport for a real in-container Pi SDK worker.

This transport performs no filesystem checkpoint and makes no process-restore
claim. The method driver owns all native storage and recovery operations.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
import time
import uuid

from events import atomic_json, metadata_fields
import controller_liveness as liveness


def docker_lifecycle_timeout_s():
    """Bound for creating, starting and removing an owned container.

    These steps are preparation or cleanup around a worker, a bound against a
    hung Docker, not a measurement. dockerd and containerd make their state
    durable (fsync/fdatasync, and unmounting the overlay rootfs syncs its upper
    filesystem), so on a host whose disk is still writing back a method's data
    every one of those flushes waits behind it: `docker rm -f` took 12.6 s on
     (1.6 GB host write-back at 19 MB/s) and ran past the former 30 s on
     (W4b timing 46), pausing a ledger whose row had already passed its
    score. Same preparation bound as worker readiness.
    """
    from worker_client import READINESS_TIMEOUT_S
    return READINESS_TIMEOUT_S


class ContainerWorker:
    def __init__(self, root, runtime, output, image, worker_config, events, mounts, environment, *, epoch=0, session_source=None,
                 network="host", resources=None, native_identity=None, path_prefixes=(), scope_boundary=False,
                 collect_resources=False, temporary_namespace=None, execution_policy=None, controller_python=None,
                 before_agent_start=None, benchmark_control=None):
        if not image.startswith("sha256:"):
            raise ValueError("Pi container requires an explicit immutable image ID")
        self.root, self.output, self.events = Path(root), Path(output), events
        self.name = "pi-agentsfs-" + uuid.uuid4().hex[:16]
        self.control = self.output / "control"
        self.sessions = self.output / "sessions"
        self.state = self.output / "runtime-state"
        self.layout = self.output / "runtime-layout"
        self.output.mkdir(parents=True, exist_ok=False)
        self.control.mkdir()
        self.sessions.mkdir()
        self.state.mkdir()
        self.layout.mkdir()
        for name in ("node", "worker", "agentsfs", "external", "controller"):
            (self.layout / name).mkdir()
        (self.layout / "node_modules").symlink_to("worker/node_modules", target_is_directory=True)
        self.epoch = epoch
        self.offset = 0
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.thread = None
        self.created = False
        self.create_attempted = False
        self.container_id = None
        self.execution_policy = execution_policy
        self.image = image
        self.owned_network = None
        self.tool_scopes = None
        self.task_resources = None
        self.temporary_namespace = temporary_namespace
        self.controller_python = controller_python
        self.before_agent_start = before_agent_start
        self.benchmark_control = benchmark_control
        self.temporary_workspace = None
        try:
            if collect_resources:
                from resource_collection import TaskResources
                self.task_resources = TaskResources(self.root, self.output, self.events,
                    **({"execution": self.events.resources.execution} if getattr(self.events, "resources", None)
                        and self.events.resources.execution else {}))
            self._prepare(runtime, image, worker_config, mounts, environment, session_source, network,
                          resources, native_identity, path_prefixes, scope_boundary)
        except BaseException as error:
            from resource_collection import close_runtime
            try:
                cleanup = close_runtime((('container', self.close),))
            except BaseException as interrupted:
                cleanup = interrupted.runtime_cleanup
            error.runtime_cleanup = error.native_initialization_cleanup = cleanup
            events.native_initialization_cleanup = cleanup
            raise

    def _prepare(self, runtime, image, worker_config, mounts, environment, session_source, network,
                 resources, native_identity, path_prefixes, scope_boundary):
        atomic_json(self.control / "epoch.json", dict(epoch=self.epoch))
        config = dict(worker_config)
        self.debug_logging = config.get("debugLogging", False)
        if 'controllerPython' in config:
            raise ValueError('control Python needs its separately validated setup artifact')
        if self.controller_python is not None:
            from worker_client import control_python_argv
            control_python_argv(self.controller_python['config'], 'python3')
            config['controllerPython'] = self.controller_python['config']
        mounts, environment = list(mounts), dict(environment)
        if scope_boundary:
            if config.get("methodToolFactory") or config.get("processBoundary"):
                raise ValueError("method already owns its native tool scope boundary")
            sources = [source for source, target, mode in mounts if target == config["cwd"] and mode == "rw"]
            if len(sources) != 1:
                raise ValueError("common tool scope requires one explicit writable workspace mount")
            from .tool_scopes import ToolScopes
            self.tool_scopes = ToolScopes(self.root, self.output / "tool-scopes", self.events, sources[0], config["cwd"])
            config.update(self.tool_scopes.worker_options())
            environment.update(self.tool_scopes.environment())
            mounts += self.tool_scopes.bind_mounts()
            if not any(target == "/opt/agentsfs-pi/external" for _, target, _ in mounts):
                mounts.append((str(self.root / "benchmark/harness/methods"), "/opt/agentsfs-pi/external", "ro"))
        config.update(controlDir="/work", recoveryAuthorityFile="/work/epoch.json", sessionDir="/pi-session", agentDir="/pi-session/agent",
                      worker_command=["/opt/agentsfs-pi/node/bin/node", "/opt/agentsfs-pi/worker/dist/worker.js"],
                      goalExtensionPath="/opt/agentsfs-pi/worker/node_modules/pi-codex-goal/extensions/index.ts")
        if session_source:
            source = Path(session_source)
            target = self.sessions / source.name
            target.write_bytes(source.read_bytes())
            config["sessionFile"] = "/pi-session/" + source.name
        self.checkpoint_storage_ledger = None
        observer = config.pop('checkpointStorage', None)
        if observer:
            from checkpoint_storage import install_context_shim
            self.checkpoint_storage_ledger = self.control/'checkpoint-storage.jsonl'
            install_context_shim(self.layout/'controller/checkpoint-bin',
                node='/opt/agentsfs-pi/node/bin/node', original=observer['original'], root=config['cwd'],
                ledger=self.checkpoint_storage_ledger, runtime_ledger='/work/checkpoint-storage.jsonl',
                identity=dict(config['identity'], system='contextfs', incarnation=self.name), socket=observer['socket'])
            path_prefixes = ['/opt/agentsfs-pi/controller/checkpoint-bin', *path_prefixes]
        config_path = self.output / "worker-config.json"
        atomic_json(config_path, config)
        atomic_json(self.state / "worker-config.json", config)
        harness = self.root / "benchmark/harness"
        for source in [harness / name for name in ("worker_client.py", "events.py", "collection.py", "process_profile.py", "transport.py")] + [harness / "fixtures/sandbox_controller.py"]:
            shutil.copyfile(source, self.layout / "controller" / source.name)
        bindings = [*mounts, (str(self.control), "/work", "rw"), (str(self.sessions), "/pi-session", "rw"),
                    (str(self.state), "/pi-runtime-state", "rw"),
                    (str(self.layout), "/opt/agentsfs-pi", "ro"),
                    (str(Path(runtime["artifact_dir"]) / "worker"), "/opt/agentsfs-pi/worker", "ro"),
                    (str(Path(runtime["worker_command"][0]).parent.parent), "/opt/agentsfs-pi/node", "ro"),
                    (str(self.root / "benchmark/harness/agentsfs"), "/opt/agentsfs-pi/agentsfs", "ro")]
        if self.controller_python is not None and self.controller_python['directory']:
            (self.layout/'control-python').mkdir()
            bindings.append((self.controller_python['directory'], '/opt/agentsfs-pi/control-python', 'ro'))
        policy = self.execution_policy
        if policy:
            inspected = json.loads(self.command(['docker', 'image', 'inspect', image]).stdout)[0]
            expected = policy['image_config']
            for key in ('User', 'WorkingDir', 'Entrypoint', 'Cmd', 'Env', 'Volumes', 'Healthcheck', 'ExposedPorts', 'StopSignal', 'Shell'):
                actual, original = inspected.get('Config', {}).get(key), expected.get(key)
                if key == 'User':
                    actual, original = actual or '0', original or '0'
                if actual != original:
                    raise ValueError('actual image CONFIG differs from source-bound field ' + key)
            if inspected.get('Id') != image:
                raise ValueError('actual immutable task image differs')
            resources = policy['resources']
            network = 'none'
            if policy['network'] == 'public':
                self.owned_network = self.name + '-network'
                self.command(['docker', 'network', 'create', '--driver', 'bridge', '--label',
                    'agentsfs.pi.owner=' + self.events.identity['runId'], self.owned_network])
                network = self.owned_network
            environment = {**policy['environment'], **environment}
        if not policy and network not in ("host", "none"):
            raise ValueError("container transport requires an explicit host fixture or offline task network")
        temporary_mount = "/tmp:rw,nosuid,nodev,size=512m,mode=1777"
        if self.temporary_namespace:
            from temporary_state import helpers
            inspected_image = json.loads(self.command(["docker", "image", "inspect", image]).stdout)[0]
            helpers(self.root).validate_image_profile(self.temporary_namespace, inspected_image)
            sources = [source for source, target, mode in mounts if target == config["cwd"] and mode == "rw"]
            if len(sources) != 1:
                raise ValueError("temporary namespace requires exactly one actual task workspace mount")
            self.temporary_workspace = Path(sources[0])
            temporary_mount = "/run:rw,nosuid,nodev,size=64m,mode=755"
        from task_preparation import NO_CORE_DUMPS
        argv = ["docker", "create", "--name", self.name, "--network", network, *NO_CORE_DUMPS,
                "--tmpfs", temporary_mount, "--label", "openclaw.sandbox=1",
                "--label", "agentsfs.pi.owner=" + self.events.identity["runId"], "--workdir", config["cwd"]]
        if not policy or not policy["writable_rootfs"]:
            argv.append("--read-only")
        if policy:
            argv += ["--user", policy["user"]]
        if native_identity is not None:
            if (set(native_identity) != {"run_id", "session_key"} or
                    any(not isinstance(value, str) or not value for value in native_identity.values())):
                raise ValueError("native controller authentication requires explicit host run and execution session identities")
            argv += ["--label", "agentsfs.runId=" + native_identity["run_id"],
                     "--label", "openclaw.sessionKey=" + native_identity["session_key"]]
        elif self.task_resources:
            argv += ["--label", "openclaw.sessionKey=" + self.name]
        for key, flag in (('cpus', '--cpus'), ('memory', '--memory'), ('pids_limit', '--pids-limit')):
            if (resources or {}).get(key) is not None:
                argv += [flag, str(resources[key])]
        for source, target, mode in bindings:
            argv += ["--mount", f"type=bind,src={source},dst={target}" + (",readonly" if mode == "ro" else "")]
        environment = dict(environment)
        if path_prefixes:
            original = json.loads(self.command(["docker", "image", "inspect", "--format", "{{json .Config.Env}}", image]).stdout)
            paths = [value.partition("=")[2] for value in original or [] if value.startswith("PATH=")]
            if "PATH" not in environment and len(paths) != 1:
                raise RuntimeError("task image lacks one unambiguous original PATH for native ctl integration")
            environment["PATH"] = os.pathsep.join([*path_prefixes, environment.get("PATH", paths[0] if paths else "")])
        self.task_environment = dict(environment)
        for key, value in environment.items():
            argv += ["--env", key + "=" + value]
        if policy:
            # A source-declared ownership split passes the original caller CMD
            # through; ordinary tasks still inherit their original ENTRYPOINT.
            if policy.get('benchmark_control'):
                argv += ['--entrypoint', '']
            argv += [image, *(policy['command'] or [])]
        else:
            argv += ["--entrypoint", "/bin/sh", image, "-c", "exec sleep infinity"]
        if policy and policy.get('security_reference'):
            user = policy['security_reference']['identity']
            # Native host helper changes only new owned control/session files;
            # task processes retain the original image/phase execution identity.
            for directory in (self.control, self.sessions, self.state):
                os.chown(directory, user['uid'], user['gid'])
                for child in directory.iterdir():
                    os.chown(child, user['uid'], user['gid'])
        self.create_attempted = True
        created = self.command(argv, timeout=docker_lifecycle_timeout_s())
        self.container_id = created.stdout.strip()
        self.created = True
        if self.before_agent_start is not None:
            self.before_agent_start()
        self.command(["docker", "start", self.name], timeout=docker_lifecycle_timeout_s())
        if policy:
            self.execution_receipt = self.validate_execution()
        if self.task_resources:
            self.task_resources.bind(self.name, native_identity["session_key"] if native_identity else self.name)
        namespace_proof = self.validate_temporary() if self.temporary_namespace else None
        if self.tool_scopes:
            self.tool_scopes.bind_worker(self.name, image)
        self.events.emit("container-filesystem-profile", container=self.name, immutable_root=not bool(policy and policy["writable_rootfs"]),
                         filesystem_profile=(policy or {}).get("filesystem_profile"),
                         original_writable_rootfs=(policy or {}).get("original_writable_rootfs"),
                         controller_source="readonly /opt/agentsfs-pi/controller",
                         runtime_state="owned external /pi-runtime-state", session="owned /pi-session",
                         temporary=(dict(backing="workspace aliases", checkpointed=None, actual_namespace=namespace_proof,
                                         managed_root=str(self.temporary_workspace), task_state=self.temporary_namespace.get('task_state'),
                                         qualification="placement proof; checkpoint availability/policy belongs to owning method; NoCP has no checkpoints",
                                         restore_scope="native filesystem and paired session when supported; no process memory claim") if namespace_proof else
                                    dict(path="/tmp", backing="tmpfs", checkpointed=False,
                                         inspected_mounts=self.inspect().get('Mounts'), qualification="fixture temporary state only")))

    def validate_execution(self):
        """Check the actual Docker create result before any model request."""
        policy, actual = self.execution_policy, self.inspect()
        config, host = actual.get('Config', {}), actual.get('HostConfig', {})
        if actual.get('Image') != self.image or actual.get('State', {}).get('Running') is not True:
            raise RuntimeError('actual Docker task image/running identity drift')
        reference = policy.get('security_reference')
        if reference:
            from task_preparation import owned_runtime_security
            current = owned_runtime_security(actual)
            if any(current[key] != reference[key] for key in ('identity', 'security', 'resource_controls')):
                raise RuntimeError('actual Docker engine-default OCI security/identity/PID policy drift')
        expected_network = self.owned_network if policy['network'] == 'public' else 'none'
        expected = dict(User=policy['user'], WorkingDir=policy['workdir'],
                        Entrypoint=policy['entrypoint'], Cmd=policy['command'])
        for key, value in expected.items():
            observed = config.get(key)
            if key == 'Entrypoint' and policy.get('benchmark_control'):
                observed = observed or []  # Docker serializes a cleared entrypoint as null or [].
            if observed != value:
                raise RuntimeError('actual Docker task policy drift: Config.' + key)
        from benchmark_control import validate_mount
        control_proof = validate_mount(actual, getattr(self, 'benchmark_control', None))
        if host.get('NetworkMode') != expected_network or host.get('ReadonlyRootfs') is not (not policy['writable_rootfs']):
            raise RuntimeError('actual Docker task network/writable-root policy drift')
        if host.get('Privileged') or host.get('CapAdd') or host.get('CapDrop') or host.get('SecurityOpt'):
            raise RuntimeError('actual Docker task security differs from original engine defaults')
        if host.get('Ulimits') != [dict(Name='core', Hard=0, Soft=0)]:
            raise RuntimeError('actual Docker task core-dump limit differs from 0:0')
        from task_preparation import memory_bytes
        limits = policy['resources']
        for key, value in (('NanoCpus', int(limits.get('cpus', 0) * 1000000000)),
                           ('Memory', memory_bytes(limits.get('memory', '0')))):
            if host.get(key, 0) != value:
                raise RuntimeError('actual Docker task resource drift: ' + key)
        expected_pids = limits.get('pids_limit')
        if expected_pids is not None and host.get('PidsLimit') != expected_pids:
            raise RuntimeError('actual Docker task resource drift: PidsLimit')
        env = dict(value.split('=', 1) for value in config.get('Env', []))
        if any(env.get(key) != value for key, value in self.task_environment.items()):
            raise RuntimeError('actual Docker task environment drift')
        receipt = dict(execution_contract_sha256=policy['execution_contract_sha256'],
            actual=dict(image=actual.get('Image'), config=expected,
                        network=host['NetworkMode'], writable_rootfs=policy['writable_rootfs'],
                        filesystem_profile=policy.get('filesystem_profile'),
                        original_writable_rootfs=policy.get('original_writable_rootfs'),
                        cpus=host.get('NanoCpus'), memory=host.get('Memory'), pids=host.get('PidsLimit'),
                        oci_resource_controls=current['resource_controls'] if reference else None,
                        privileged=host.get('Privileged'), cap_add=host.get('CapAdd'), cap_drop=host.get('CapDrop'),
                        security_options=host.get('SecurityOpt'), apparmor=actual.get('AppArmorProfile')),
            storage_quota_enforced=False, service_lifecycle=('source-declared original supervision in external logical-run owner; caller CMD preserved; benchmark bootstrap guard attached'
                if policy.get('benchmark_control') else 'original image ENTRYPOINT and original runner CMD; tool drain excludes PID1 services'),
            runtime_profile=policy['runtime_profile'], formal_qualified=False,
            benchmark_control=control_proof,
            qualification='actual Docker configuration observed; egress/service/recovery live probes pending')
        atomic_json(self.output / 'execution-policy.json', receipt)
        return receipt

    def command(self, argv, timeout=60):
        started = time.monotonic_ns()
        try:
            result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            if result.returncode == 0:
                return result
            failure = dict(exit_code=result.returncode, stdout=result.stdout, stderr=result.stderr, timed_out=False)
        except subprocess.TimeoutExpired as exc:
            def decoded(value):
                return value.decode(errors="replace") if isinstance(value, bytes) else value or ""
            failure = dict(exit_code=None, stdout=decoded(exc.stdout), stderr=decoded(exc.stderr), timed_out=True)
        safe_argv = []
        redact_next = False
        for value in argv:
            if redact_next:
                safe_argv.append(value.split("=", 1)[0] + "=<redacted>")
                redact_next = False
            else:
                safe_argv.append(value)
                redact_next = value in ("--env", "-e")
        failure.update(argv=safe_argv, timeout_seconds=timeout, wall_ns=time.monotonic_ns() - started,
                       container=self.name)
        path = self.output / "command-failures.jsonl"
        with path.open("a") as stream:
            stream.write(json.dumps(failure if getattr(self, "debug_logging", False) else metadata_fields(failure)) + "\n")
        raise RuntimeError("owned container command failed; retained receipt: " + str(path) +
                           "; exit=" + str(failure["exit_code"]) + "; stderr=" + failure["stderr"][-8192:])

    def start(self, bridge_config=None):
        if getattr(self, "_terminal_grading", False):
            raise RuntimeError("Pi control is permanently closed for private grading")
        # The immutable native registration identity includes the actual name.
        env = json.dumps(bridge_config)
        command = ["docker", "exec"]
        if bridge_config is not None:
            command += ["--env", "AGENTFS_PI_BRIDGE_JSON=" + env]
        from worker_client import READINESS_TIMEOUT_S, detached_control_command
        options = getattr(self, 'controller_python', None)
        control = options['config'] if options else None
        launcher = detached_control_command(control, '/opt/agentsfs-pi/controller/sandbox_controller.py', '/pi-runtime-state')
        self.command([*command, self.name, *launcher], timeout=30)
        def tail():
            while not self.stop.wait(.1):
                self.drain_events()
        self.thread = threading.Thread(target=tail, daemon=True)
        self.thread.start()
        # The controller's own readiness wait decides; the host keeps its margin.
        deadline = time.monotonic() + READINESS_TIMEOUT_S + 30
        while time.monotonic() < deadline:
            path = self.control / "ready.json"
            if path.is_file():
                ready = json.loads(path.read_text())
                if ready.get("controller_process", {}).get("ppid") != 1:
                    raise RuntimeError("container Pi controller lacks proved sandbox PID1 parentage")
                liveness.accept_controller(self, ready.get('controller_process'))
                self.events.emit("container-worker-ready", container=self.name, ready=ready,
                                 resource_scope="actual Node PID sampled inside container; Docker client is not Node")
                return ready
            failure = self.control / "controller-completed.json"
            if failure.is_file():
                raise RuntimeError("container Pi controller exited before readiness: " + failure.read_text())
            time.sleep(.1)
        raise TimeoutError("owned container Pi readiness deadline")

    def _check_prompt_owner(self):
        try:
            template = '{"id":{{json .Id}},"image":{{json .Image}},"owner":{{json (index .Config.Labels "agentsfs.pi.owner")}},"running":{{json .State.Running}},"pid":{{json .State.Pid}}}'
            state = json.loads(self.command(['docker', 'inspect', '--format', template, self.container_id],
                timeout=liveness.PROBE_TIMEOUT_SECONDS).stdout)
            if (state['id'] != self.container_id or state['image'] != self.image or
                    state['owner'] != self.events.identity['runId'] or state['running'] is not True):
                raise RuntimeError('owned Docker container identity/running state changed')
            if getattr(self, '_controller_epoch', None) != self.epoch:
                raise RuntimeError('current epoch lacks a live controller receipt')
            self._prompt_owner_binding = liveness.controller_binding(state['pid'], self._controller_process,
                expected=getattr(self, '_prompt_owner_binding', None))
        except Exception as error:
            raise RuntimeError('container Pi prompt owner liveness unavailable: ' + type(error).__name__) from error

    def call(self, op, args=None, timeout=180, *, stop_when=None, stop_grace_s=60):
        """stop_when() names a row stop (storage floor, refused checkpoint); Pi gets stop_grace_s to settle."""
        if getattr(self, '_terminal_grading', False):
            raise RuntimeError('Pi control is permanently closed for private grading')
        if timeout is None and op != 'prompt':
            raise ValueError('only an active prompt may omit its task deadline')
        epoch = self.epoch
        next_probe = time.monotonic()
        stop_seen = None
        request_id = uuid.uuid4().hex
        name = f"{time.time_ns()}-{request_id}.json"
        atomic_json(self.control / "inbox" / name, dict(id=request_id, op=op, args=args or {}, epoch=self.epoch, timeout=timeout))
        deadline = None if timeout is None else time.monotonic() + timeout + 10
        while deadline is None or time.monotonic() < deadline:
            if self.epoch != epoch:
                raise RuntimeError('container Pi mailbox operation superseded by recovery epoch: ' + op)
            path = self.control / "outbox" / name
            if path.is_file():
                value = json.loads(path.read_text())
                if value.get("id") != request_id or value.get("epoch") != self.epoch:
                    raise RuntimeError("stale container Pi control response")
                if not value.get("ok"):
                    raise RuntimeError(str(value.get("error")))
                if op == 'session.info':
                    liveness.accept_controller(self, value.get('controller_process'))
                return value.get("result")
            if (self.control / 'controller-completed.json').is_file():
                raise RuntimeError('Pi controller exited while awaiting ' + op)
            if deadline is None and time.monotonic() >= next_probe:
                self._check_prompt_owner()
                next_probe = time.monotonic() + liveness.PROBE_INTERVAL_SECONDS
            reason = stop_when() if stop_when is not None else None
            if reason:
                stop_seen = stop_seen or time.monotonic()
                if time.monotonic() - stop_seen >= stop_grace_s:
                    from storage_guard import RowStopped
                    raise RowStopped(reason, op)
            time.sleep(.05)
        raise TimeoutError("owned container Pi operation deadline: " + op)

    def drain_events(self):
        path = self.control / "worker-events.jsonl"
        with self.lock:
            if not path.exists():
                return
            with path.open("rb") as stream:
                stream.seek(self.offset)
                while True:
                    offset = stream.tell()
                    raw = stream.readline()
                    if not raw.endswith(b"\n"):
                        break
                    self.offset = stream.tell()
                    self.events.emit("agentsfs-worker", container=self.name, source_byte_offset=offset,
                                     recovery_epoch=self.epoch, raw=json.loads(raw))

    def session_path(self, session):
        path = Path(session["path"])
        if path.parent != Path("/pi-session"):
            raise RuntimeError("authoritative Pi session escaped its explicit session mount")
        return self.sessions / path.name

    def inspect(self):
        return json.loads(self.command(["docker", "inspect", self.name]).stdout)[0]

    def validate_temporary(self, record_payload=False):
        if not self.temporary_namespace:
            return None
        from temporary_state import live_proof
        proof = live_proof(self.root, self.temporary_workspace, self.temporary_namespace, self.inspect(),
                           record_payload=record_payload)
        if proof.get("uncheckpointed_payload"):
            self.events.emit("uncheckpointed-temporary-payload", payload=proof["uncheckpointed_payload"])
        if proof.get("temporary_backing_changed"):
            self.events.emit("temporary-backing-changed", changes=proof["temporary_backing_changed"])
        state = self.temporary_namespace.get('task_state')
        if state:
            actual = self.command(['docker', 'exec', self.name, '/bin/sh', '-c', 'id -u; id -g']).stdout.splitlines()
            expected = [str(state['identity']['uid']), str(state['identity']['gid'])]
            if actual != expected:
                raise RuntimeError('actual task execution UID/GID differs from original public image identity')
            proof['execution_identity'] = dict(uid=int(actual[0]), gid=int(actual[1]), authority='actual docker exec in unchanged image USER')
        atomic_json(self.output / "temporary-namespace.json", proof)
        self.events.emit("temporary-namespace-verified", proof=proof)
        return proof

    def drain_for_restore(self, workspace):
        """Prove this running task container drained for an in-place restore of
        the workspace mount (mount_references.container_drain): only its PID1, the
        Pi controller and the worker remain, holding the mount by a cwd at its
        root at most. Raises RestoreDrainRefused with the receipt otherwise."""
        from .mount_references import RestoreDrainRefused, container_drain
        actual = self.inspect()
        if actual.get('Id') != self.container_id or actual.get('State', {}).get('Running') is not True:
            raise RestoreDrainRefused('the owned task container is not this running incarnation',
                                      dict(container=self.name, container_id=actual.get('Id')))
        process = json.loads((self.control / 'ready.json').read_text())['controller_process']
        init = actual['State']['Pid']
        receipt = container_drain(init, {1: 'init', process['pid']: 'controller', process['worker_pid']: 'worker'}, workspace)
        receipt.update(container=self.name, container_id=self.container_id, init_pid=init,
                       init_start_ticks=int(Path('/proc', str(init), 'stat').read_text().rsplit(')', 1)[1].split()[19]))
        return receipt

    def drain(self):
        """Existing terminal shutdown/drain, retaining the container and mounts."""
        if getattr(self, '_drain_receipt', None) is not None:
            return self._drain_receipt
        from resource_collection import close_runtime
        trial_resources = getattr(self.events, 'resources', None)
        quiescent, shutdown_error = False, None
        def shutdown():
            nonlocal quiescent, shutdown_error
            try:
                self.call('shutdown', timeout=10)
                deadline = time.monotonic()+15
                completion = self.control/'controller-completed.json'
                while time.monotonic()<deadline and not completion.is_file():
                    time.sleep(.05)
                receipt = json.loads(completion.read_text()) if completion.is_file() else {}
                quiescent = receipt.get('exit_code') == 0
                if not quiescent:
                    raise RuntimeError('controller completion not proven successful')
            except BaseException as error:
                shutdown_error = error
                raise
        def shutdown_diagnostic():
            if shutdown_error is not None:
                self.events.emit('container-shutdown-error', container=self.name, error=str(shutdown_error))
        def scopes():
            if self.tool_scopes:
                self.tool_scopes.close()
                self.tool_scopes = None
        operations = []
        if trial_resources:
            operations.append(('drain window', lambda: trial_resources.begin_window('drain',
                roles=['task','combined_host_harness'],key='drain:'+self.name)))
        operations.extend((('shutdown', shutdown), ('shutdown diagnostic', shutdown_diagnostic),
                           ('tool scope cleanup', scopes), ('drain events', self.drain_events)))
        interrupted = None
        try:
            closed = close_runtime(operations)
        except BaseException as error:
            interrupted, closed = error, error.runtime_cleanup
        errors = [row['resource'] + ': ' + row['error'] for row in closed['errors']]
        self._drain_receipt = dict(qualified=quiescent and not errors, errors=errors, cleanup_errors=errors,
            scope='existing terminal worker shutdown and native tool scope drain; owned container retained for storage/scoring')
        if trial_resources:
            try:
                trial_resources.end_window('drain',key='drain:'+self.name,
                    status='completed' if self._drain_receipt['qualified'] else 'unproven')
            except BaseException as error:
                errors.append('drain window endpoint: ' + str(error))
                closed['errors'].append(dict(resource='drain window endpoint', error=str(error)))
                closed['state'] = 'failed'
                self._drain_receipt['qualified'] = False
                if not isinstance(error, Exception) and interrupted is None:
                    interrupted = error
        if interrupted is not None:
            interrupted.runtime_cleanup = closed
            raise interrupted
        return self._drain_receipt

    def retain_for_grading(self):
        from retained_grading import docker_identity, RetainedGradingUnsupported
        if self.drain().get('qualified') is not True:
            raise RetainedGradingUnsupported('Pi/controller drain unqualified')
        actual = self.inspect()
        identity = docker_identity(actual, name=self.name, owner=self.events.identity['runId'], image=self.image)
        if identity['container_id'] != self.container_id:
            raise RetainedGradingUnsupported('retained container differs from original create incarnation')
        completion = json.loads((self.control / 'controller-completed.json').read_text())
        pid = completion.get('pid')
        if type(pid) is not int or pid <= 1:
            raise RetainedGradingUnsupported('controller process identity unavailable')
        deadline = time.monotonic() + 5
        while True:
            result = subprocess.run(['docker','exec',identity['container_id'],'/bin/sh','-c',
                                     'test ! -e /proc/' + str(pid)], capture_output=True, timeout=10)
            if result.returncode == 0:break
            if time.monotonic() >= deadline:
                raise RetainedGradingUnsupported('controller process still alive after completion')
            time.sleep(.05)
        self._terminal_grading = True
        return identity

    def close(self):
        from resource_collection import close_runtime
        quiescent = False
        events_stopped = self.thread is None
        def drain():
            nonlocal quiescent
            drained = self.drain()
            quiescent = drained['qualified']
            if drained.get('cleanup_errors'):
                raise RuntimeError('; '.join(drained['cleanup_errors']))
        def diagnostic(name):
            path = self.state / name
            if path.is_file():
                shutil.copyfile(path, self.output / name)
        def before_remove():
            if self.task_resources:
                self.task_resources.before_remove(quiescent=quiescent)
        def remove():
            from retained_grading import owned_docker_cleanup_id
            target = owned_docker_cleanup_id(self.inspect(), name=self.name,
                owner=self.events.identity['runId'], image=self.image, known_id=self.container_id)
            removed = subprocess.run(['docker', 'rm', '-f', target], capture_output=True, text=True,
                                     timeout=docker_lifecycle_timeout_s())
            if removed.returncode:
                raise RuntimeError(removed.stderr)
            self.created = False
            self.create_attempted = False
        def scopes():
            if self.tool_scopes:
                self.tool_scopes.close()
                self.tool_scopes = None
        def partial_remove():
            if getattr(self, 'create_attempted', False) and not self.created:
                from retained_grading import owned_docker_cleanup_id
                target = owned_docker_cleanup_id(self.inspect(), name=self.name,
                    owner=self.events.identity['runId'], image=self.image, known_id=self.container_id)
                self.container_id = target
                removed = subprocess.run(['docker', 'rm', '-f', target], capture_output=True, text=True,
                                         timeout=docker_lifecycle_timeout_s())
                if removed.returncode and 'No such container' not in removed.stderr:
                    raise RuntimeError(removed.stderr)
                self.create_attempted = False
        def network():
            if (getattr(self, 'owned_network', None) and not self.created
                    and not getattr(self, 'create_attempted', False)):
                self.command(['docker', 'network', 'rm', self.owned_network])
                self.owned_network = None
        def stop():
            self.stop.set()
        def join():
            nonlocal events_stopped
            if self.thread:
                self.thread.join(timeout=3)
                events_stopped = not self.thread.is_alive()
                if not events_stopped:
                    raise RuntimeError('container event thread still alive after bounded join')
        def tail():
            if not events_stopped:
                raise RuntimeError('tail events skipped: container event thread still alive')
            self.drain_events()
        def summary():
            if self.task_resources:
                self.task_resources.end()
                self.task_resources = None
        if self.created:
            operations = [('drain', drain)]
            operations.extend((name, lambda name=name: diagnostic(name))
                for name in ('controller.log', 'worker-stderr.log', 'resources.json', 'process-profile.json'))
            operations.extend((('task resource finalization', before_remove), ('owned container removal', remove)))
        else:
            operations = [('tool scope cleanup', scopes)]
        operations.extend((('partial owned container removal', partial_remove), ('owned task network removal', network),
            ('stop events', stop), ('join events', join), ('tail events', tail),
            ('task resource collection', summary)))
        receipt = close_runtime(operations)
        if receipt['errors']:
            error = RuntimeError('; '.join(row['resource'] + ': ' + row['error'] for row in receipt['errors']))
            error.runtime_cleanup = receipt
            raise error
