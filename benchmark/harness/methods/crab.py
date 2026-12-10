"""External BYO-agent bridge to original CRAB runc/ZFS/CRIU/Inspector SDK."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from .source import source_receipt
from events import atomic_json, metadata_fields
from goal import AGENT_SETTLE_GRACE_S
import controller_liveness as liveness
from task_preparation import PREPARATION_TIMEOUT
from tool_metrics import CRAB_DURATION_SCOPES


def export_checkpoint_inventory(storage_root, sandbox_id, telemetry_path, output):
    """Observe owned native metadata once, without saving or qualifying recovery.

    Completion clocks belong to the original engine. The export time is never
    a checkpoint boundary, and referenced CRIU/ZFS payloads are not measured.
    This also supports read-only collection of a retained, stopped sandbox.
    """
    sandbox_id = str(sandbox_id)
    result = dict(schema_version=1, system="crab", sandbox_id=sandbox_id, points=[], errors=[],
        completed_checkpoint_ids=None, status="partial",
        scope="owned persisted native manifests and metadata references; no CRIU image/ZFS validation, full storage accounting or recovery qualification",
        clock_scope="original native timestamps only; collection creates no checkpoint/save window")
    metadata_keys = {"policy", "reason", "job_id", "checkpoint_scope", "leave_running", "captures_inflight_llm",
        "captured_request_id", "captured_request_ids", "captured_request_generation", "captured_request_provider",
        "captured_request_started_at", "captured_request_group_kind", "captured_request_group_id",
        "captured_request_group_started_at", "process_checkpoint_size_bytes", "process_checkpoint_file_count",
        "filesystem_checkpoint_written_bytes", "filesystem_checkpoint_used_bytes", "checkpoint_estimated_io_bytes"}
    telemetry_names = {"scheduler.checkpoint_complete", "checkpoint.persist_manifest.finish", "checkpoint.flow.finish",
        "checkpoint.process.finish", "checkpoint.filesystem.finish",
        *[name[:-12] + ".finish" for name in CRAB_DURATION_SCOPES]}
    telemetry_keys = {"sandbox_id", "checkpoint_id", "process_checkpoint_id", "at", "status", "op_id",
        "job_id", "reason", "policy", "request_id", "request_generation", "is_incremental_process",
        "dropped_event_records", "dropped_metric_records", "writer_mode", "overflow_policy"}
    # Deliberately exclude arbitrary native metadata, Inspector request bodies,
    # headers, environment and referenced metadata contents from public output.
    def selected(value, keys):
        return {key: item for key, item in value.items() if key in keys and
            (item is None or isinstance(item, (str, int, float, bool)) or
             key == "captured_request_ids" and isinstance(item, list) and all(isinstance(x, str) for x in item))}

    def descriptor(path, data):
        return dict(path=str(path), sha256=hashlib.sha256(data).hexdigest(), size_bytes=len(data))

    telemetry = result["telemetry"] = dict(status="unavailable", records=[])
    try:
        if telemetry_path is None:
            raise ValueError("owned environment did not supply a telemetry path")
        path = Path(telemetry_path)
        digest, size = hashlib.sha256(), 0
        with path.open("rb") as stream:
            for number, line in enumerate(stream, 1):
                digest.update(line)
                size += len(line)
                try:
                    record = json.loads(line)
                    attributes = record.get("attributes") or {}
                    event = record.get("kind") == "event" and record.get("name") in telemetry_names
                    metric = record.get("kind") == "metric" and record.get("name") in CRAB_DURATION_SCOPES
                    dropped = record.get("kind") == "event" and record.get("name") == "telemetry.writer.dropped"
                    if (event or metric) and attributes.get("sandbox_id") == sandbox_id or dropped:
                        observed = dict(timestamp=record.get("timestamp"), kind=record["kind"],
                            name=record["name"], attributes=selected(attributes, telemetry_keys),
                            source_line=number, source_line_sha256=hashlib.sha256(line).hexdigest())
                        if metric:
                            value = record.get("value")
                            observed["value"] = value if type(value) in (int, float, bool) else None
                        telemetry["records"].append(observed)
                except (ValueError, TypeError, AttributeError) as error:
                    result["errors"].append(dict(source="telemetry", line=number, error=str(error)))
        telemetry.update(status="observed", source=dict(path=str(path), sha256=digest.hexdigest(), size_bytes=size))
        result["completed_checkpoint_ids"] = []
    except Exception as error:
        result["errors"].append(dict(source="telemetry", error=str(error)))

    try:
        storage_root = Path(storage_root).resolve(strict=True)
        if not sandbox_id or sandbox_id in (".", "..") or Path(sandbox_id).name != sandbox_id:
            raise ValueError("native sandbox identity is not one namespace component")
        manifests = storage_root / "manifests"
        if not manifests.is_dir() or manifests.resolve() != manifests:
            raise ValueError("native manifest storage is missing or indirect")
        directory = manifests / sandbox_id
        if directory.resolve() != directory:
            raise ValueError("owned native manifest namespace is indirect")
        from crab import CheckpointManifest
        for path in sorted(directory.glob("*.json")):
            try:
                if path.is_symlink():
                    raise ValueError("native manifest is indirect")
                data = path.read_bytes()
                raw = json.loads(data)
                CheckpointManifest.from_dict(raw).validate_integrity()
                checkpoint = raw["checkpoint_id"]
                if raw["sandbox_id"] != sandbox_id or checkpoint != path.stem:
                    raise ValueError("native manifest identity differs from its owned path")
                artifacts = []
                for reference in raw.get("process_artifacts", []) + raw.get("filesystem_artifacts", []):
                    observed = {key: reference[key] for key in ("kind", "name", "relative_path", "size_bytes", "sha256")}
                    try:
                        artifact = storage_root / reference["relative_path"]
                        if not artifact.is_relative_to(storage_root) or artifact.resolve() != artifact:
                            raise ValueError("native metadata reference escapes storage or is indirect")
                        content = artifact.read_bytes()
                        if (len(content) != reference["size_bytes"] or
                                hashlib.sha256(content).hexdigest() != reference["sha256"]):
                            raise ValueError("native metadata reference size/hash differs")
                        observed["observation_status"] = "hash_verified"
                    except Exception as error:
                        observed.update(observation_status="unavailable", error=str(error))
                        result["errors"].append(dict(source="artifact_reference", checkpoint_id=checkpoint,
                            relative_path=reference["relative_path"], error=str(error)))
                    artifacts.append(observed)
                events = telemetry["records"]
                persisted = [row for row in events if row["name"] == "checkpoint.persist_manifest.finish"
                    and row["attributes"].get("checkpoint_id") == checkpoint]
                scheduled = [row for row in events if row["name"] == "scheduler.checkpoint_complete"
                    and row["attributes"].get("process_checkpoint_id") == checkpoint]
                # scheduler.process_checkpoint_id is absent for filesystem-only
                # saves; their original successful flow supplies completion ID.
                flows = [row for row in events if row["name"] == "checkpoint.flow.finish"
                    and row["attributes"].get("checkpoint_id") == checkpoint]
                status = ("failed" if any(row["attributes"].get("status") == "failed" for row in persisted + flows) else
                    "completed" if persisted and persisted[-1]["attributes"].get("status") == "succeeded" and
                    (scheduled or any(row["attributes"].get("status") == "succeeded" for row in flows)) else "unavailable")
                result["points"].append(dict(checkpoint_id=checkpoint, sandbox_id=sandbox_id,
                    created_at=raw.get("created_at"), runtime_name=raw.get("runtime_name"),
                    process_kind=raw.get("process_kind", "full"), parent_checkpoint_id=raw.get("parent_checkpoint_id"),
                    manifest=descriptor(path, data), native_integrity=raw.get("integrity"),
                    metadata=selected(raw.get("metadata") or {}, metadata_keys), artifacts=artifacts,
                    has_process=bool(raw.get("process_artifacts")), has_filesystem=bool(raw.get("filesystem_artifacts")),
                    completion_status=status))
                if status == "completed":
                    result["completed_checkpoint_ids"].append(checkpoint)
            except Exception as error:
                result["errors"].append(dict(source="manifest", path=str(path), error=str(error)))
        result["manifest_namespace"] = dict(path=str(directory), status="observed",
            empty_reason="no persisted manifest in the owned namespace" if not list(directory.glob("*.json")) else None)
    except Exception as error:
        result["errors"].append(dict(source="manifest_namespace", error=str(error)))
    known = {point["checkpoint_id"] for point in result["points"]}
    # Retention, damaged metadata and a lost namespace are observation gaps,
    # never proof that the original scheduler produced zero checkpoints.
    native_ids = {row["attributes"].get("process_checkpoint_id") if row["name"] == "scheduler.checkpoint_complete"
        else row["attributes"].get("checkpoint_id") for row in telemetry["records"]
        if row["name"] == "scheduler.checkpoint_complete" or row["name"] in
        ("checkpoint.persist_manifest.finish", "checkpoint.flow.finish") and row["attributes"].get("status") == "succeeded"}
    missing = sorted(identifier for identifier in native_ids - known if identifier is not None)
    if missing:
        result["errors"].append(dict(source="completion_manifest_binding", checkpoint_ids=missing,
            error="original native evidence has no readable matching owned manifest; it may be missing, damaged or pruned"))
    if not result["errors"] and all(row["completion_status"] == "completed" for row in result["points"]):
        result["status"] = "observed"
    atomic_json(Path(output) / "checkpoints.json", result)
    return result


def control_snapshot(directory):
    """Bounded, read-only mailbox metadata for failure diagnosis."""
    directory = Path(directory)
    result = dict(directory=str(directory))
    try:
        result["epoch"] = json.loads((directory / "epoch.json").read_text())
    except Exception as exc:
        result["epoch_error"] = str(exc)
    for name in ("inbox", "outbox"):
        try:
            paths = sorted((directory / name).glob("*.json"))
            rows = []
            for path in paths[-100:]:
                row = dict(name=path.name, inode=path.stat().st_ino, size=path.stat().st_size)
                try:
                    value = json.loads(path.read_text())
                    row.update({key: value[key] for key in ("id", "op", "epoch", "ok", "error") if key in value})
                except Exception as exc:
                    row["read_error"] = str(exc)
                rows.append(row)
            result[name] = dict(total=len(paths), entries=rows, truncated=len(paths) > 100)
        except Exception as exc:
            result[name] = dict(error=str(exc))
    return result


def process_image_receipt(directory):
    """Hash the real CRIU image tree referenced by native metadata."""
    if not isinstance(directory, (str, Path)) or not str(directory):
        raise RuntimeError("native CRIU image metadata lacks an absolute directory")
    directory = Path(directory)
    if not directory.is_absolute() or not directory.is_dir() or directory.is_symlink():
        raise RuntimeError("native CRIU image directory is absent or indirect")
    paths = sorted(directory.rglob("*"))
    if any(path.is_symlink() for path in paths):
        raise RuntimeError("standalone full CRIU image has an unexpected indirect artifact")
    names = {path.name for path in paths if path.is_file()}
    if (not {"inventory.img", "pstree.img"}.issubset(names) or
            not any(name.startswith("core-") and name.endswith(".img") for name in names) or
            not any(name.startswith("pages-") and name.endswith(".img") for name in names)):
        raise RuntimeError("native CRIU tree lacks actual inventory/process/memory image files")
    images = []
    for path in paths:
        if not path.is_file():
            continue
        before = path.stat()
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        after = path.stat()
        if (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
            raise RuntimeError("native CRIU artifact changed during independent receipt")
        images.append(dict(path=str(path), sha256=digest.hexdigest(), size_bytes=after.st_size))
    return dict(directory=str(directory), files=images, file_count=len(images),
                size_bytes=sum(value["size_bytes"] for value in images))


def inspect_package(python, package):
    """Check selected imports/helpers without whole-tree or build proofs."""
    query = r'''
import crab,integrations,yaml,json,pathlib
from crab import Engine
print(json.dumps({name:str(pathlib.Path(module.__file__).resolve().parent)
    for name,module in (("crab",crab),("integrations",integrations))}))
'''
    selected = json.loads(subprocess.check_output([str(python), '-I', '-c', query], text=True))
    package = Path(package).resolve()
    if (not package.is_relative_to(Path(python).parent.parent.resolve()) or
            any(Path(selected.get(name, '')).resolve() != expected for name, expected in
                (('crab', package), ('integrations', package.parent / 'integrations')))):
        raise RuntimeError('CRAB selected Python imports outside the owned installed package')
    for name in ('fs_monitor', 'fs_monitor.bpf.o'):
        helper = package / 'host_inspector/bpf' / name
        if (helper.is_symlink() or not helper.is_file() or not os.access(helper, os.R_OK) or
                (name == 'fs_monitor' and not os.access(helper, os.X_OK))):
            raise RuntimeError('CRAB required native helper unavailable: ' + name)


def setup(root, offline=False):
    """Package pristine source and compile helper into the installed artifact.

    A disposable git archive is only a build input; no baseline patches,
    metadata edits, editable install or helper writes touch the source checkout.
    """
    receipt = source_receipt(root, "crab")
    if platform.system() != "Linux":
        raise RuntimeError("CRAB native integration requires Linux runc/ZFS/CRIU/eBPF")
    cache = Path(root).resolve() / 'benchmark/.cache/pi-native/crab'
    cache.mkdir(parents=True, exist_ok=True)
    artifact = Path(tempfile.mkdtemp(prefix='build-', dir=cache))
    pip_cache = artifact / "pip-cache"
    pip_cache.mkdir(mode=0o700, exist_ok=True)
    build_environment = dict(os.environ, PIP_CACHE_DIR=str(pip_cache))
    environment = artifact / "venv"
    if not environment.exists():
        subprocess.run([sys.executable, "-m", "venv", "--system-site-packages", str(environment)], check=True,
                       stdout=sys.stderr, stderr=sys.stderr, env=build_environment)
    python = environment / "bin/python"
    with tempfile.TemporaryDirectory(prefix="crab-pristine-build-", dir=artifact) as temporary:
        archive = subprocess.Popen(["git", "-C", receipt["source"], "archive", "HEAD"],
                                   stdout=subprocess.PIPE, stderr=sys.stderr)
        subprocess.run(["tar", "-x", "-C", temporary], stdin=archive.stdout, check=True,
                       stdout=sys.stderr, stderr=sys.stderr)
        archive.stdout.close()
        if archive.wait() != 0:
            raise RuntimeError("failed to export original CRAB source")
        args = [str(python), "-m", "pip", "install", "--no-deps"]
        if offline:
            args += ["--no-build-isolation", "--no-index"]
        subprocess.run([*args, temporary], check=True, stdout=sys.stderr, stderr=sys.stderr, env=build_environment)
    package = Path(subprocess.check_output([str(python), "-c", "import crab,pathlib; print(pathlib.Path(crab.__file__).parent)"], text=True).strip())
    if not package.resolve().is_relative_to(environment):
        raise RuntimeError('CRAB installation resolved outside its new owned environment')
    source = Path(receipt["source"]) / "crab/host_inspector/bpf"
    destination = package / "host_inspector/bpf"
    flags = shlex.split(subprocess.check_output(["pkg-config", "--cflags", "--libs", "libbpf"], text=True))
    architecture = platform.machine()
    subprocess.run(["clang", "-O2", "-g", "-target", "bpf", "-D__TARGET_ARCH_x86",
                    "-I/usr/include/" + architecture + "-linux-gnu", "-c", str(source / "fs_monitor.bpf.c"),
                    "-o", str(destination / "fs_monitor.bpf.o")], check=True, stdout=sys.stderr, stderr=sys.stderr)
    subprocess.run(["gcc", "-O2", "-g", "-Wall", "-Wextra", str(source / "fs_monitor.c"),
                    "-o", str(destination / "fs_monitor"), *flags, "-lelf", "-lz", "-pthread"], check=True,
                   stdout=sys.stderr, stderr=sys.stderr)
    source_receipt(root, "crab")
    inspect_package(python, package)
    result = dict(**receipt, ready=True, python=str(python), installed_package=str(package),
                  feature_scope="runc+ZFS+CRIU+native-eBPF-Inspector",
                  pip_cache_dir=str(pip_cache))
    return result


def validate_dataset_prefix(dataset_prefix):
    if not dataset_prefix or "/" not in dataset_prefix or "pi-harness-" not in dataset_prefix:
        raise ValueError("explicit owned pi-harness-* dataset prefix is required; never guess an installed pool")


def isolated_config(directory, dataset_prefix, image, run_id, *, tcp_skip_in_flight=False):
    directory = Path(directory).resolve()
    validate_dataset_prefix(dataset_prefix)
    paths = {key: str(directory / key.replace("_root", "")) for key in
             ("runtime_root", "storage_root", "agent_state_root", "work_dir_host_root", "image_cache_root")}
    # Scheduler/executor/runc values are upstream config/crab.yaml; network,
    # interceptor and detailed telemetry follow its agent example
    # (examples/sdk/configs/iflow_replay_engine.runc.yaml). The engine log keeps
    # upstream config/crab.yaml's level (info; the Host Inspector already
    # defaults to INFO): debug logging added records on the interceptor,
    # scheduler, inspector, executor, worker and storage paths (about 150
    # logger.debug sites) inside CRAB's measured tools and saves, a cost no
    # other method's adapter pays. Telemetry stays detailed although
    # upstream's default is basic: basic drops every TelemetryOperation
    # start/finish event (ConfiguredTelemetrySink.emit_event), and the harness
    # needs the finish events it reads from telemetry.jsonl: checkpoint
    # completion (checkpoint.flow.finish, checkpoint.persist_manifest.finish in
    # export_checkpoint_inventory) and each native duration's matching finish
    # record (tool_metrics._crab_native_costs, operation_finish_missing).
    return dict(runtime="runc", run_id=run_id, default_image=image, zfs_dataset_prefix=dataset_prefix,
                storage_planes=paths, max_workers=2,
                network=dict(enable_sandbox_network=True, expected_sandboxes=1),
                interceptor=dict(enabled=True, host="127.0.0.1", port=0),
                forwarder=dict(host="127.0.0.1", port=0),
                host_inspector=dict(launch_mode="process", host="127.0.0.1", port=0,
                                    log_file=str(directory / "host-inspector.log")),
                scheduler=dict(min_checkpoint_interval_seconds=0, force_checkpoint_after_seconds=0,
                               require_change_signal=True, checkpoint_full_baseline_on_first_checkpoint=True,
                               prefer_checkpoint_during_llm_request=True, require_llm_request_for_checkpoint=False,
                               inspect_without_pause=False, incremental_process_enabled=False),
                executor=dict(max_workers=2, checkpoint_workers=1, restore_workers=1,
                              coordination_workers=1, composite_step_workers=2, max_retries=0),
                runc=dict(command_timeout_seconds=120, zfs_prepare_timeout_seconds=300,
                          checkpoint=dict(tcp_established=True, shell_job=True, tcp_skip_in_flight=tcp_skip_in_flight, ext_unix_sk=True),
                          restore=dict(detach=True, tcp_established=True, shell_job=True, ext_unix_sk=True, lazy_pages=False)),
                telemetry=dict(output=str(directory / "telemetry.jsonl"), detail_level="detailed",
                               capture_command_output=False, keep_in_memory_copy=False),
                logging=dict(file=str(directory / "engine.log"), level="info", file_mode="append"))


def controller_payload(harness, config, base_url):
    harness = Path(harness)
    payload = {name: (harness / name).read_text() for name in
               ('worker_client.py', 'events.py', 'collection.py', 'process_profile.py')}
    payload['sandbox_controller.py'] = (harness / 'fixtures/sandbox_controller.py').read_text()
    worker = dict(config, controlDir='/work', recoveryAuthorityFile='/work/epoch.json',
                  model=dict(config['model'], baseUrl=base_url.rstrip('/')))
    if any(worker['model'].get(key) for key in ('apiKeyEnv', 'apiKey', 'api_key')):
        raise ValueError('real task controller cannot contain a provider credential binding')
    payload['worker-config.json'] = json.dumps(worker)
    return payload


def bootstrap_controller_rootfs(rootfs, harness, config, base_url, identity, sandbox_id, *, precreated=False, readonly_sources=None):
    """Populate only the fresh owned rootfs instrumentation before service exec."""
    rootfs = Path(rootfs)
    if not rootfs.is_absolute() or rootfs.resolve() != rootfs or not rootfs.is_dir():
        raise ValueError('owned native controller rootfs identity is unavailable or indirect')
    if any(type(identity.get(key)) is not int or identity[key] < 0 for key in ('uid', 'gid')):
        raise ValueError('native controller requires actual numeric task UID/GID')
    directory = rootfs / 'pi-control'
    if precreated:
        if (directory.is_symlink() or not directory.is_dir() or
                (any(directory.iterdir()) and readonly_sources is None) or directory.stat().st_uid!=os.geteuid()):
            raise ValueError('precreated owned native controller directory differs')
        directory.chmod(0o700)
    else:
        if directory.exists() or directory.is_symlink():
            raise ValueError('reserved owned native controller path already exists; foreign contents retained')
        directory.mkdir(mode=0o700)
    payload = controller_payload(harness, config, base_url)
    checksums = {}
    if readonly_sources is not None and (set(readonly_sources)!=set(payload) or
            {path.name for path in directory.iterdir()}!=set(payload)):
        raise ValueError('precreated readonly controller placeholders differ')
    for name, content in payload.items():
        path = directory / name
        digest=hashlib.sha256(content.encode()).hexdigest()
        if readonly_sources is not None:
            source=Path(readonly_sources[name])
            if (path.is_symlink() or not path.is_file() or path.stat().st_size or path.stat().st_nlink!=1 or
                    source.is_symlink() or not source.is_file() or source.resolve()!=source or
                    hashlib.sha256(source.read_bytes()).hexdigest()!=digest):
                raise ValueError('readonly controller original payload differs')
        else:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
            with os.fdopen(descriptor, 'w') as stream:
                stream.write(content)
            os.chown(path, identity['uid'], identity['gid'], follow_symlinks=False)
        checksums[name] = digest
    os.chown(directory, identity['uid'], identity['gid'], follow_symlinks=False)
    return dict(sandbox_id=str(sandbox_id), rootfs=str(rootfs), directory='/pi-control',
                identity=dict(identity), files=checksums, prepared_before_service_exec=True)


def agent_class():
    # This import must resolve the installed, unmodified public package.
    from crab import Agent, TaskResult

    class PiAgent(Agent):
        name = "agentsfs-pi-sdk"
        version = "1"
        llm_protocol = "openai"
        requires_network_namespace = True
        # The public Inspector contract excludes instrumentation only. Actual
        # Pi state, task files, worker memory and task children remain observed.
        HOST_INSPECTOR_IGNORED_PATH_PREFIXES = ("/work",)
        HOST_INSPECTOR_IGNORE_PROCESS_RULES = (
            {"cmdline_contains": ["sandbox_controller.py"], "scope": "process_only"},
        )

        def __init__(self, harness, config, directory="/pi-control", initializer=None):
            self.harness = Path(harness)
            self.config = dict(config)
            self.directory = directory
            self.stop = threading.Event()
            self.initializer = initializer

        def install(self, sbx):
            initialization = self.initializer(sbx) if self.initializer else None
            if self.config['model'].get('api') != 'openai-completions':
                raise ValueError('CRAB native fixture requires direct supported Chat Completions; no protocol translation')
            user = self.config.get('taskExecutionUser')
            if user:
                # A numeric task UID never provisions instrumentation or gains
                # root caps through runc exec. The owned host initializer sealed
                # it before the service barrier can be released.
                bootstrap = (initialization or {}).get('bootstrap')
                expected = controller_payload(self.harness, self.config, self.llm_base_url)
                hashes = {name: hashlib.sha256(value.encode()).hexdigest() for name, value in expected.items()}
                identity = (bootstrap or {}).get('identity', {})
                if (self.directory != '/pi-control' or not bootstrap or
                        bootstrap.get('sandbox_id') != str(sbx.sandbox_id) or
                        bootstrap.get('prepared_before_service_exec') is not True or bootstrap.get('files') != hashes or
                        user != str(identity.get('uid')) + ':' + str(identity.get('gid')) or
                        not callable((initialization or {}).get('release'))):
                    raise ValueError('mapped native task lacks exact owned pre-service controller initialization')
                verifier = ("import hashlib,json,pathlib,sys; root=pathlib.Path(sys.argv[1]); "
                            "expected=json.loads(sys.argv[2]); "
                            "assert not root.is_symlink() and root.is_dir(); "
                            "assert all(not (root/name).is_symlink() and (root/name).is_file() and "
                            "hashlib.sha256((root/name).read_bytes()).hexdigest()==digest for name,digest in expected.items())")
                for path in (self.config['cwd'], self.config['sessionDir'], self.directory):
                    if path == '/work' or path.startswith('/work/'):
                        raise ValueError('host /work bind is outside native rootfs restoration')
                    sbx.commands.run(argv=['test', '-d', path], user=user, check=True)
                from worker_client import control_python_argv
                sbx.commands.run(argv=[*control_python_argv(self.config.get('controllerPython'), 'python3'), '-c', verifier,
                    self.directory, json.dumps(hashes)], user=user, check=True)
            else:
                if self.config['model'].get('fixture') is not True:
                    raise ValueError('unmapped native instrumentation bootstrap is restricted to explicit fixtures')
                # Retained finite fixture path; never a fallback for real tasks.
                for path in (self.config['cwd'], self.config['sessionDir'], self.directory):
                    if path == '/work' or path.startswith('/work/'):
                        raise ValueError('host /work bind is outside native rootfs restoration')
                    sbx.commands.run(argv=['mkdir', '-p', path], check=True)
                for name, content in controller_payload(self.harness, self.config, self.llm_base_url).items():
                    sbx.files.write(self.directory + '/' + name, content)
            command = self.config['worker_command']
            sbx.commands.run(argv=[command[0], '--version'], user=user, check=True)
            for path in command[1:]:
                sbx.commands.run(argv=['test', '-f', path], user=user, check=True)
            if user:
                initialization['release']()

        def execute(self, sbx, task):
            # runc exec processes have a host-parent death relationship and
            # are not safe as the long-lived checkpoint process root. Double
            # fork through the public command API, then prove reparenting to
            # sandbox PID1 before starting Pi. No process is restarted on restore.
            from worker_client import detached_control_command
            launcher = detached_control_command(self.config.get('controllerPython'),
                self.directory + '/sandbox_controller.py', self.directory)
            result = sbx.commands.run(argv=launcher,
                                      env=self.command_env(), cwd=self.directory, timeout=30, capture_output=True,
                                      user=self.config.get("taskExecutionUser"))
            if result.returncode:
                return TaskResult(exit_code=result.returncode, output=result.stdout, extra={"stderr": result.stderr})
            completion = Path(self.control_host) / "controller-completed.json"
            # Pi's watchdog owns the row's agent deadline and its abort; the
            # bridge waits as long as the runner waits for that prompt: the
            # deadline, the settle grace of every method and the mailbox's own
            # 10 s (call()). Without an agent deadline (SWE) it has no bound
            # either: Pi, a stop request or the controller's exit ends it.
            deadline_ms = (self.config.get("limits") or {}).get("deadlineMs")
            deadline = None if deadline_ms is None else deadline_ms / 1000 + AGENT_SETTLE_GRACE_S + 10
            while deadline is None or time.time() < deadline:
                if completion.is_file():
                    observed = json.loads(completion.read_text())
                    return TaskResult(exit_code=observed["exit_code"], extra={"controller_completion": observed})
                if self.stop.wait(.2):
                    return TaskResult(exit_code=130, extra={"stop_requested": True})
            self.request_stop()
            raise TimeoutError("owned detached Pi controller completion deadline")

        def on_restore(self, sbx):
            # Full process restore retains the real worker/session in memory.
            # Never overlay a historical session export onto that restored state.
            self.stop.clear()

        def request_stop(self):
            self.stop.set()
            name = str(time.time_ns()) + "-stop-" + uuid.uuid4().hex + ".json"
            root = self.directory
            request = dict(id=name, op="abort", args=dict(reason="public_agent_request_stop"),
                           epoch=getattr(self, "recovery_epoch", 0), timeout=10)
            atomic_json(Path(self.control_host) / "inbox" / name, request)

    return PiAgent


# The SDK daemon client gives a request without its own timeout 30 s. The
# native launch (POST /sandboxes) creates a fresh ZFS dataset and runs the
# original CRAB rootfs materializer, a copy of the whole task image into it;
# neither the in-process engine nor the daemon bounds that copy. It took 42.5 s
# for the 2.8 GB scikit-learn SWE image on a W1 host, and 350.3 s for the W4b
# image on a W4 host (the dataset creation waited 233.9 s on the pool, the copy
# took 116.4 s), so a 30 s and then a 300 s client gave up ("timed out") while
# the daemon was still launching. The launch is image preparation, so the client
# waits as long as every other image preparation step (a bound against a hung
# step, not a measurement). Checkpoint and restore keep the upstream client's own
# 300 s, exec its task timeout plus 60 s.
DAEMON_CLIENT_TIMEOUT_S = float(PREPARATION_TIMEOUT)


class Crab:
    def __init__(self, root, socket, image, worker_config, events, control_dir=None, *, template=None, environment=None,
                 initializer=None, telemetry_path=None, execution_policy=None, network_guard=None):
        self.receipt = source_receipt(root, "crab")
        from crab import Engine, Sandbox
        self.socket = str(socket)
        self.engine = Engine.connect(socket, timeout_seconds=DAEMON_CLIENT_TIMEOUT_S)
        if self.engine.runtime.name != "runc" or not self.engine.config.enable_interceptor:
            raise RuntimeError("native CRAB requires runc and the original interceptor")
        self.events = events
        self.debug_logging = worker_config.get("debugLogging", False)
        self.execution_policy = execution_policy
        self.network_guard = network_guard
        self.telemetry_path = telemetry_path
        self.control = Path(control_dir or events.path.parent / "outer-control").resolve()
        self.control.mkdir(mode=0o700, parents=True, exist_ok=False)
        atomic_json(self.control / "epoch.json", dict(epoch=0))
        if execution_policy:
            user = execution_policy['security_reference']['identity']
            for path in (self.control, self.control / 'epoch.json'):
                os.chown(path, user['uid'], user['gid'])
        from resource_collection import close_runtime
        def rollback(sandbox, error):
            def guard():
                owned = network_guard() if network_guard else None
                if owned:
                    owned.close()
            try:
                cleanup = close_runtime((('native', sandbox.kill), ('native owned egress filter', guard)))
            except BaseException as interrupted:
                cleanup = interrupted.runtime_cleanup
            error.runtime_cleanup = error.native_initialization_cleanup = cleanup
            events.native_initialization_cleanup = cleanup
        class OwnedSandbox(Sandbox):
            # The SDK allocates its lease before template launch. A constructor
            # failure remains ours; a complete Crab is never published here.
            def __init__(self, *args, **kwargs):
                try:
                    super().__init__(*args, **kwargs)
                except BaseException as error:
                    if hasattr(self, '_closed'):
                        rollback(self, error)
                    raise

            def kill(self):
                # The fixed SDK marks closed before delete and swallows delete
                # errors. This first-party owner keeps the same four operations
                # and their order, but records each actual release separately.
                if self._closed:
                    return
                sandbox_id = self._sandbox_id
                if sandbox_id is None:
                    self._closed = True
                    return
                completed = getattr(self, '_owned_release_completed', None)
                if completed is None:
                    completed = self._owned_release_completed = set()
                failures = []
                def release(name, operation):
                    if name not in completed:
                        try:
                            operation()
                        except BaseException as error:
                            failures.append(error)
                            raise
                        completed.add(name)
                operations = (
                    ('delete', lambda: self._engine.runtime.delete(sandbox_id)),
                    ('unregister upstream', lambda: self._engine.unregister_upstream(sandbox_id)),
                    ('release network lease', lambda: self._engine.release_network_lease(sandbox_id)),
                    ('unregister sandbox', lambda: self._engine._unregister_sandbox(self)))
                try:
                    cleanup = close_runtime((name, lambda name=name, operation=operation: release(name, operation))
                        for name, operation in operations)
                finally:
                    self._closed = len(completed) == len(operations)
                if failures:
                    failures[0].runtime_cleanup = cleanup
                    raise failures[0]

        self.sandbox = None
        try:
            self.sandbox = OwnedSandbox(image=image, work_dir=self.control, network=True, engine=self.engine,
                template=template, env=environment, name='pi-harness-' + uuid.uuid4().hex[:12])
            upstream = worker_config['model']['baseUrl']
            if upstream.endswith('/v1'):
                upstream = upstream[:-3]
            self.agent = agent_class()(Path(root) / 'benchmark/harness', worker_config, initializer=initializer).bind(
                self.sandbox, llm_url=upstream)
            self.agent.control_host = str(self.control)
            self.epoch = 0
            self.thread = None
            self.tail_thread = None
            self.tail_stop = threading.Event()
            self.tail_lock = threading.Lock()
            self.tail_offset = 0
            self.events.emit('native-backend-ready', system='crab', policy='native-request-inspector-scheduler',
                task_scope='rootfs', session_scope='rootfs', control_scope='external-/work-bind',
                recovery_authority=dict(path='/work/epoch.json', host_path=str(self.control / 'epoch.json'),
                    scope='external bind; excluded from native rootfs/process rollback', advance='before native restore'),
                inspector_ignored_paths=list(self.agent.HOST_INSPECTOR_IGNORED_PATH_PREFIXES),
                inspector_process_filters=list(self.agent.HOST_INSPECTOR_IGNORE_PROCESS_RULES), **self.receipt)
        except BaseException as error:
            if self.sandbox is not None:
                rollback(self.sandbox, error)
            raise

    def drain_events(self):
        path = self.control / "worker-events.jsonl"
        with self.tail_lock:
            if not path.exists():
                return
            with path.open("rb") as stream:
                stream.seek(self.tail_offset)
                while True:
                    offset = stream.tell()
                    line = stream.readline()
                    if not line.endswith(b"\n"):
                        break
                    self.tail_offset = stream.tell()
                    try:
                        raw = json.loads(line)
                        self.events.emit("crab-worker", raw=raw, recovery_epoch=self.epoch,
                                         source_byte_offset=offset,
                                         instrumentation_scope="external /work control only")
                    except json.JSONDecodeError:
                        self.events.emit("crab-worker-invalid-frame", recovery_epoch=self.epoch,
                                         source_byte_offset=offset, size_bytes=len(line))

    def start(self):
        if getattr(self, "_terminal_grading", False):
            raise RuntimeError("Pi control is permanently closed for private grading")
        def tail():
            while not self.tail_stop.wait(.1):
                self.drain_events()
        self.tail_thread = threading.Thread(target=tail, daemon=True)
        self.tail_thread.start()
        def execute():
            try:
                result = self.agent.run("native Pi fixture")
                self.events.emit("native-agent-execution-returned", exit_code=result.exit_code)
            except Exception as exc:
                self.events.emit("native-agent-execution-channel-closed", error=str(exc))
        self.thread = threading.Thread(target=execute, daemon=True)
        self.thread.start()
        from worker_client import READINESS_TIMEOUT_S
        deadline = time.monotonic() + READINESS_TIMEOUT_S + 60
        while time.monotonic() < deadline:
            ready = self.control / "ready.json"
            if ready.is_file():
                value = json.loads(ready.read_text())
                process = value.get("controller_process") or {}
                if process.get("ppid") != 1 or not isinstance(process.get("pid"), int):
                    raise RuntimeError("native Pi controller was not reparented to sandbox PID1 before ready")
                liveness.accept_controller(self, process)
                return value
            if not self.thread.is_alive():
                raise RuntimeError("rootfs Pi controller exited before ready")
            time.sleep(.2)
        raise TimeoutError("rootfs Pi controller readiness deadline")

    def _check_prompt_owner(self):
        try:
            sid = str(self.sandbox.sandbox_id)
            observed = self.engine.client.get_json('/sandboxes/' + sid, timeout_seconds=liveness.PROBE_TIMEOUT_SECONDS)
            state = observed['runtime_state']
            if state['sandbox_id'] != sid or state['runtime_name'] != 'runc' or state['status'] not in ('running', 'paused'):
                raise RuntimeError('owned native runtime is no longer live')
            if getattr(self, '_controller_epoch', None) != self.epoch:
                raise RuntimeError('current epoch lacks a live controller receipt')
            self._prompt_owner_binding = liveness.controller_binding(state['pid'], self._controller_process,
                expected=getattr(self, '_prompt_owner_binding', None))
        except Exception as error:
            raise RuntimeError('native Pi prompt owner liveness unavailable: ' + type(error).__name__ + ': ' + str(error)) from error

    def call(self, op, args=None, timeout=180, *, stop_when=None, stop_grace_s=60):
        """stop_when() names a row stop (storage floor); Pi gets stop_grace_s to settle."""
        if getattr(self, '_terminal_grading', False):
            raise RuntimeError('Pi control is permanently closed for private grading')
        if timeout is None and op != 'prompt':
            raise ValueError('only an active prompt may omit its task deadline')
        epoch = self.epoch
        next_probe = time.monotonic()
        stop_seen = None
        request_id = uuid.uuid4().hex
        name = f"{time.time_ns()}-{request_id}.json"
        request = dict(id=request_id, op=op, args=args or {}, epoch=self.epoch, timeout=timeout)
        atomic_json(self.control / "inbox" / name, request)
        deadline = None if timeout is None else time.monotonic() + timeout + 10
        while deadline is None or time.monotonic() < deadline:
            if self.epoch != request["epoch"]:
                raise RuntimeError("rootfs Pi mailbox operation superseded by recovery epoch: " + op)
            path = self.control / "outbox" / name
            if path.is_file():
                response = json.loads(path.read_text())
                if response.get("epoch") != request["epoch"] or response.get("id") != request_id:
                    raise RuntimeError("stale CRAB control response rejected")
                if not response.get("ok"):
                    raise RuntimeError(str(response.get("error")))
                if op == 'session.info':
                    liveness.accept_controller(self, response.get('controller_process'))
                return response.get("result")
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
            time.sleep(.1)
        raise TimeoutError("rootfs Pi mailbox operation deadline: " + op)

    def checkpoint(self):
        checkpoint = self.sandbox.checkpoint(leave_running=True)
        return self.receipt_for(checkpoint, "explicit-manual-mechanism")

    def receipt_for(self, checkpoint, policy):
        values = [cp for cp in self.sandbox.checkpoints.list() if cp["checkpoint_id"] == checkpoint]
        if not values or not values[0].get("has_filesystem"):
            raise RuntimeError("native CRAB filesystem checkpoint manifest missing")
        receipt = dict(**values[0], policy=policy,
                       scope="filesystem+process" if values[0].get("has_process") else "filesystem-only")
        manifest_path = self.engine.storage_root / "manifests" / str(self.sandbox.sandbox_id) / (checkpoint + ".json")
        if not manifest_path.is_file():
            raise RuntimeError("native checkpoint manifest artifact is not readable on the target")
        manifest = json.loads(manifest_path.read_text())
        from crab import CheckpointManifest
        CheckpointManifest.from_dict(manifest).validate_integrity()
        artifacts = []
        runtime_images, snapshots = [], []
        for reference in manifest.get("filesystem_artifacts", []) + manifest.get("process_artifacts", []):
            path = self.engine.storage_root / reference["relative_path"]
            if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != reference["sha256"]:
                raise RuntimeError("native CRAB artifact missing or checksum mismatch: " + str(path))
            artifacts.append(dict(path=str(path), sha256=reference["sha256"], size_bytes=path.stat().st_size))
            payload = json.loads(path.read_text())
            if payload.get("sandbox_id") != str(self.sandbox.sandbox_id):
                raise RuntimeError("native artifact metadata belongs to another sandbox")
            if reference in manifest.get("process_artifacts", []):
                if not payload.get("status", {}).get("executed"):
                    raise RuntimeError("native process metadata has no executed checkpoint")
                runtime_images.append(process_image_receipt(payload.get("process_checkpoint_location", "")))
            else:
                snapshot = payload.get("filesystem", {}).get("snapshot")
                if not isinstance(snapshot, str) or "@" not in snapshot:
                    raise RuntimeError("native filesystem metadata has no actual ZFS snapshot reference")
                observed = subprocess.check_output(["zfs", "get", "-H", "-p", "-o", "property,value",
                                                     "guid,creation,used", snapshot], text=True, timeout=10)
                properties = dict(line.split("\t", 1) for line in observed.splitlines())
                if not properties.get("guid", "").isdigit():
                    raise RuntimeError("native ZFS snapshot GUID could not be verified")
                snapshots.append(dict(snapshot=snapshot, properties=properties))
        receipt.update(manifest=str(manifest_path), artifacts=artifacts,
                       native_runtime_images=runtime_images, native_zfs_snapshots=snapshots,
                       native_manifest=manifest, sandbox_id=str(self.sandbox.sandbox_id))
        self.events.emit("checkpoint-completed", receipt=receipt)
        return receipt

    def restore(self, receipt):
        self.drain_events()
        self.epoch += 1
        atomic_json(self.control / "epoch.json", dict(epoch=self.epoch))
        self.events.identity["recoveryEpoch"] = self.epoch
        self.agent.recovery_epoch = self.epoch
        self.events.emit("restore-started", checkpoint=receipt["checkpoint_id"], scope=receipt["scope"])
        guard = self.network_guard() if getattr(self, 'network_guard', None) else None
        if guard:
            guard.verify()
        try:
            started = time.monotonic_ns()
            self.sandbox.restore(receipt["checkpoint_id"])
            elapsed = time.monotonic_ns() - started
        except RuntimeError as error:
            # CRAB's SDK reports its own failed restore job this way.
            if str(error).startswith("restore failed: status="):
                from native_restore import NativeRestoreFailed
                raise NativeRestoreFailed("crab", error) from error
            raise
        if guard:
            guard.verify()
        self.agent.on_restore(self.sandbox)
        self._liveness_rebind_epoch = self.epoch
        self.events.emit("restored", checkpoint=receipt["checkpoint_id"], scope=receipt["scope"], elapsed_ns=elapsed)
        return dict(elapsed_ns=elapsed, scope="CRAB SDK sandbox restore call")

    def failure_diagnostics(self):
        """Observe only after a failed trial, before destroying its sandbox.

        This adds no observer exec to the normal checkpoint policy. Failures
        here are evidence fields and must never replace the original error.
        """
        result = dict(host_control=control_snapshot(self.control), scope="failure-only owned sandbox")
        # Keep diagnostic runtime bounded independently of the worker mailbox.
        # The public SDK command remains useful if the controller itself died.
        code = r'''
import json, pathlib, subprocess
root = pathlib.Path(__import__('sys').argv[1])
control = pathlib.Path('/work')
result = {}
try:
    ps = subprocess.run(['ps', '-e', '-o', 'pid,ppid,stat,args'], capture_output=True, text=True, timeout=3)
    result['processes'] = dict(exit_code=ps.returncode, stdout=ps.stdout[-65536:], stderr=ps.stderr[-4096:])
except Exception as exc:
    result['process_error'] = str(exc)
for name in ('epoch.json',):
    try: result[name] = (control / name).read_text()[:65536]
    except Exception as exc: result[name] = dict(error=str(exc))
for name in ('inbox', 'outbox'):
    try:
        paths = sorted((control / name).glob('*.json'))
        rows = []
        for path in paths[-100:]:
            row = dict(name=path.name, inode=path.stat().st_ino, size=path.stat().st_size)
            try:
                value = json.loads(path.read_text())
                row.update({key: value[key] for key in ('id', 'op', 'epoch', 'ok', 'error') if key in value})
            except Exception as exc: row['read_error'] = str(exc)
            rows.append(row)
        result[name] = dict(total=len(paths), entries=rows, truncated=len(paths) > 100)
    except Exception as exc: result[name] = dict(error=str(exc))
for name in ('controller.log', 'worker-stderr.log'):
    try:
        with (root / name).open('rb') as stream:
            stream.seek(max(0, (root / name).stat().st_size - 65536))
            result[name] = stream.read(65536).decode('utf-8', errors='replace')
    except Exception as exc: result[name] = dict(error=str(exc))
print(json.dumps(result))
'''
        try:
            from worker_client import control_python_argv
            observed = self.sandbox.commands.run(argv=[*control_python_argv(self.agent.config.get('controllerPython'), 'python3'), "-c", code, self.agent.directory],
                                                 timeout=8, capture_output=True, check=False)
            result["sandbox_exit_code"] = observed.returncode
            result["sandbox_stderr"] = observed.stderr[-4096:]
            try:
                result["sandbox"] = json.loads(observed.stdout)
            except Exception as exc:
                result["sandbox_decode_error"] = str(exc)
                result["sandbox_stdout"] = observed.stdout[-65536:]
        except Exception as exc:
            result["sandbox_error"] = str(exc)
        try:
            atomic_json(self.events.path.parent / "failure-diagnostics.json", result if self.debug_logging else metadata_fields(result))
            self.events.emit("failure-diagnostics", path=str(self.events.path.parent / "failure-diagnostics.json"))
        except Exception:
            pass
        return result

    def quiesce(self):
        """Stop owned work before the resource endpoint and native kill.

        A shutdown response alone precedes controller/WorkerClient cleanup.
        Require its fresh completion receipt as well; an error still permits
        destruction, but cannot qualify the final resource interval.
        """
        completion = self.control / "controller-completed.json"
        completion.unlink(missing_ok=True)
        receipt = dict(qualified=False, settled=False, shutdown_acknowledged=False,
                       controller_completed=None, errors=[])
        for op, timeout in (("abort", 5), ("wait.settled", 5), ("shutdown", 10)):
            try:
                result = self.call(op, timeout=timeout)
                if op == "wait.settled":
                    deadline = time.monotonic() + timeout
                    while result.get("settled") is not True and time.monotonic() < deadline:
                        time.sleep(.05)
                        result = self.call(op, timeout=max(.01, deadline - time.monotonic()))
                    receipt["settled"] = result.get("settled") is True
                elif op == "shutdown":
                    receipt["shutdown_acknowledged"] = True
            except Exception as error:
                receipt["errors"].append(op + ": " + str(error))
        deadline = time.monotonic() + 10
        while not completion.is_file() and time.monotonic() < deadline:
            time.sleep(.05)
        try:
            observed = json.loads(completion.read_text())
            if observed.get("exit_code") != 0:
                raise RuntimeError("controller cleanup did not complete successfully")
            receipt["controller_completed"] = observed
        except Exception as error:
            receipt["errors"].append("controller completion: " + str(error))
        receipt["qualified"] = (receipt["settled"] and receipt["shutdown_acknowledged"] and
                                receipt["controller_completed"] is not None and not receipt["errors"])
        receipt["scope"] = "Pi prompt/tool settlement and rootfs controller cleanup before task cgroup resource endpoint; native init remains alive"
        self.events.emit("native-task-quiescence", receipt=receipt)
        return receipt

    def close(self, *, before_kill=None):
        if getattr(self, 'closed', False):
            return
        from resource_collection import close_runtime
        quiescence = dict(qualified=False, reason='quiescence not observed')
        def settle():
            nonlocal quiescence
            quiescence = getattr(self, 'storage_quiescence', None) or self.quiesce()
        def diagnostic(name):
            diagnostic_error, unavailable = None, None
            def read():
                nonlocal diagnostic_error, unavailable
                try:
                    identity = getattr(self, 'grading_identity', None)
                    if identity is not None:
                        from retained_grading import read_terminal_diagnostic
                        value = read_terminal_diagnostic(identity['rootfs_path'], name)
                        (self.events.path.parent/name).write_bytes(value)
                    else:
                        result = self.sandbox.commands.run(argv=['cat', self.agent.directory + '/' + name],
                            timeout=5, capture_output=True, check=False)
                        if result.returncode == 0:
                            (self.events.path.parent/name).write_text(result.stdout)
                        else:
                            unavailable = result.returncode
                except BaseException as error:
                    diagnostic_error = error
                    raise
            def report():
                if diagnostic_error is not None:
                    self.events.emit('diagnostic-unavailable', artifact=name, error=str(diagnostic_error))
                elif unavailable is not None:
                    self.events.emit('diagnostic-unavailable', artifact=name, exit_code=unavailable)
            receipt = close_runtime((('read', read), ('report', report)))
            if receipt['errors']:
                raise RuntimeError('; '.join(row['error'] for row in receipt['errors']))
        def inventory():
            try:
                export_checkpoint_inventory(self.engine.storage_root, self.sandbox.sandbox_id,
                    self.telemetry_path, self.events.path.parent)
            except Exception as error:
                # Inventory remains optional evidence, with its failure retained.
                self.checkpoint_collection_error = str(error)
                try:
                    self.events.emit('diagnostic-unavailable', artifact='checkpoints.json', error=str(error))
                except Exception as diagnostic_error:
                    self.checkpoint_collection_error += '; diagnostic publication failed: ' + str(diagnostic_error)
        def kill():
            if not getattr(self, '_sandbox_closed', False):
                self.sandbox.kill()
                self._sandbox_closed = True
        def guard():
            if not getattr(self, '_network_guard_closed', False):
                owned = self.network_guard() if getattr(self, 'network_guard', None) else None
                if owned:
                    owned.close()
                self._network_guard_closed = True
        def join():
            if self.thread:
                # After the native kill the controller can no longer report
                # completion (a failed native restore leaves none at all), so
                # the agent thread stops waiting for it.
                stop = getattr(getattr(self, 'agent', None), 'stop', None)
                if stop is not None:
                    stop.set()
                self.thread.join(timeout=10)
                if self.thread.is_alive():
                    raise RuntimeError('native worker thread still alive after bounded join')
            self._thread_closed = True
        def stop_tail():
            self.tail_stop.set()
        def join_tail():
            self._tail_thread_closed = False
            if self.tail_thread:
                self.tail_thread.join(timeout=5)
                if self.tail_thread.is_alive():
                    raise RuntimeError('native tail thread still alive after bounded join')
            self._tail_thread_closed = True
        def tail():
            if not self._tail_thread_closed:
                raise RuntimeError('tail events skipped: native tail thread still alive')
            self.drain_events()
        operations = []
        native_deleted = 'delete' in getattr(self.sandbox, '_owned_release_completed', ())
        if not getattr(self, '_sandbox_closed', False) and not native_deleted:
            operations.append(('quiescence', settle))
            operations.extend((name, lambda name=name: diagnostic(name))
                for name in ('worker-stderr.log', 'controller.log', 'resources.json'))
            operations.extend((('checkpoint inventory', inventory),
                ('pre-kill finalizer', lambda: before_kill(quiescence) if before_kill else None)))
        operations.extend((('native kill', kill), ('native owned egress filter cleanup', guard), ('native thread', join),
            ('stop tail', stop_tail), ('tail thread', join_tail), ('tail events', tail)))
        try:
            receipt = close_runtime(operations)
        finally:
            self.closed = (getattr(self, '_sandbox_closed', False) and getattr(self, '_network_guard_closed', False)
                and getattr(self, '_thread_closed', False) and getattr(self, '_tail_thread_closed', False))
        if receipt['errors']:
            error = RuntimeError('native owned cleanup failed: ' + '; '.join(
                row['resource'] + ': ' + row['error'] for row in receipt['errors']))
            error.runtime_cleanup = receipt
            raise error
