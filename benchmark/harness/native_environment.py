"""Owned native image/config preparation; never runs a global installer."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import uuid

from events import atomic_json


def pinned_image_packages(config):
    values = config.get("image_packages", [])
    if not isinstance(values, list):
        raise ValueError("image_packages must list exact Debian package=version strings")
    result = []
    for value in values:
        if not isinstance(value, str) or value.count("=") != 1:
            raise ValueError("image package requires an exact package=version")
        package, version = value.split("=", 1)
        if (not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9]+)?", package) or
                not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+:~%-]*", version)):
            raise ValueError("invalid exact image package/version")
        result.append(value)
    if len({value.split("=", 1)[0] for value in result}) != len(result):
        raise ValueError("duplicate image package declarations")
    return sorted(result)


def verify_installed_packages(requested, manifest):
    installed = dict(line.split("\t", 1) for line in manifest.splitlines() if "\t" in line)
    resolved = {}
    for value in requested:
        name, version = value.split("=", 1)
        candidates = {key: actual for key, actual in installed.items() if key == name or
                      (":" not in name and key.startswith(name + ":"))}
        if not candidates or set(candidates.values()) != {version}:
            raise RuntimeError("owned image did not install exact requested package version: " + name)
        resolved.update(candidates)
    return resolved


def native_toolchain():
    tools = {}
    for name, version_args in (("runc", ["--version"]), ("criu", ["--version"]), ("zfs", ["version"])):
        binary = shutil.which(name)
        if not binary:
            raise RuntimeError("native CRAB requires " + name + " on the actual daemon PATH")
        binary = Path(binary).resolve()
        subprocess.run([str(binary), *version_args], capture_output=True, text=True, check=True)
        tools[name] = dict(path=str(binary))
    help_result = subprocess.run([tools["runc"]["path"], "checkpoint", "--help"], capture_output=True, text=True, check=True)
    help_text = help_result.stdout + help_result.stderr
    supported = sorted(set(re.findall(r"--[a-z][a-z0-9-]*", help_text)))
    required = {"--tcp-established", "--shell-job", "--ext-unix-sk"}
    if not required.issubset(supported):
        raise RuntimeError("installed runc lacks required native checkpoint capabilities: " + ",".join(sorted(required - set(supported))))
    tools['runc']['checkpoint_capabilities'] = supported
    return dict(tools=tools)


def crab_resource_accounting(accounting):
    if (not isinstance(accounting, dict) or set(accounting) - {"delegated_parent"} or
            (accounting.get("delegated_parent") is not None and
             (not isinstance(accounting["delegated_parent"], str) or not Path(accounting["delegated_parent"]).is_absolute()))):
        raise ValueError("resource_accounting permits only optional absolute delegated_parent")
    return dict(accounting)


def inspect_crab_setup(root, receipt):
    """Validate one explicitly selected package; never discover or rebuild it."""
    from methods.source import source_receipt
    from methods.crab import inspect_package
    source = source_receipt(root, 'crab')
    if (not isinstance(receipt, dict) or receipt.get('ready') is not True or
            any(receipt.get(key) != value for key, value in source.items())):
        raise RuntimeError('CRAB package receipt differs from the fixed source')
    for key in ('python', 'installed_package'):
        if not isinstance(receipt.get(key), str) or not Path(receipt[key]).is_absolute():
            raise ValueError('CRAB package receipt requires explicit absolute ' + key)
    inspect_package(receipt['python'], receipt['installed_package'])
    return dict(receipt)


def inspect_crab_execution_dependencies(environment):
    record = environment.get('execution_dependencies')
    if record is None:
        return
    from execution_dependencies import load, digest
    _, lock = load(record['input'], environment['base_image_id'])
    inventory = record['installed_inventory']
    path = Path(environment['installed_package_manifest'])
    if (record.get('downloaded_packages') != lock['packages'] or
            record.get('exact_downloaded_versions_verified') is not True or
            path != Path(environment['directory']) / 'image-packages.txt' or
            inventory.get('path') != path.name or path.is_symlink() or
            digest(path) != inventory.get('sha256') or
            inventory.get('sha256') != environment.get('installed_package_manifest_sha256')):
        raise RuntimeError('CRAB execution dependency installation receipt differs')
    verify_installed_packages([row['package'] + '=' + row['version'] for row in lock['packages']], path.read_text())


def prepare_crab_environment(root, runtime, config, *, native_setup=None):
    from methods.crab import setup, isolated_config, validate_dataset_prefix
    config = dict(config)
    accounting_requested = "resource_accounting" in config
    resource_accounting = crab_resource_accounting(config.pop("resource_accounting", {}))
    for name in ("directory", "dataset_prefix"):
        value = config.get(name)
        if not isinstance(value, str):
            raise ValueError("CRAB setup requires explicit " + name)
        config[name] = value.replace("{runtime_artifact_id}", runtime["artifact_id"])
        if "{" in config[name] or "}" in config[name]:
            raise ValueError("unknown CRAB setup placeholder in " + name)
    allowed = {"directory", "base_image", "dataset_prefix", "image_packages", "offline", "execution_dependencies",
               "control_python"}
    if set(config) - allowed:
        raise ValueError("unknown CRAB setup configuration fields: " + ",".join(sorted(set(config) - allowed)))
    if native_setup is not None:
        native_setup = inspect_crab_setup(root, native_setup)
    directory = Path(config["directory"]).resolve()
    socket = str(directory / "crab.sock")
    if len(socket.encode()) >= 104:
        raise ValueError("CRAB owned directory/socket path is too long for a Unix socket")
    validate_dataset_prefix(config["dataset_prefix"])
    packages = pinned_image_packages(config)
    image_info = json.loads(subprocess.check_output(["docker", "image", "inspect", config["base_image"]], text=True))[0]
    base = image_info["Id"]
    reference = config.get('execution_dependencies')
    if reference is not None:
        import execution_dependencies as dependencies
        dependency_path, dependency_lock = dependencies.load(reference, base)
    ownership = dict(owner="agentsfs-pi-native-preparation", directory=str(directory),
                     runtime_artifact_id=runtime["artifact_id"], base_image_id=base,
                     dataset_prefix=config["dataset_prefix"])
    marker = directory / "preparation-owner.json"
    if directory.exists() and any(directory.iterdir()):
        if not marker.is_file() or json.loads(marker.read_text()) != ownership:
            raise RuntimeError("CRAB setup directory contains unrelated or differently bound state")
        if (directory / "environment.json").exists():
            prepared = json.loads((directory / "environment.json").read_text())
            expected = dict(directory=str(directory), base_image_id=base,
                            dataset_prefix=config["dataset_prefix"], image_requested_packages=packages)
            if native_setup is not None:
                expected['native_setup'] = native_setup
            if accounting_requested:
                expected["resource_accounting"] = resource_accounting
            if (prepared.get('execution_dependencies') or {}).get('input') != reference:
                raise RuntimeError('owned CRAB execution dependency lock differs; use a fresh owned directory')
            if any(prepared.get(key) != value for key, value in expected.items()):
                raise RuntimeError("owned CRAB environment differs from the requested setup configuration; use a fresh owned directory")
            package_manifest = Path(prepared["installed_package_manifest"])
            if (package_manifest.parent != directory or
                    hashlib.sha256(package_manifest.read_bytes()).hexdigest() != prepared.get("installed_package_manifest_sha256")):
                raise RuntimeError("owned CRAB image package manifest differs from the original setup receipt")
            if verify_installed_packages(packages, package_manifest.read_text()) != prepared.get("installed_requested_packages"):
                raise RuntimeError("owned CRAB installed packages differ from the requested exact versions")
            # Reuse is read-only: inspect validates the original runtime, native
            # source/helpers, tools, config and immutable image before returning.
            return inspect_crab_environment(root, runtime, prepared)
    receipt = native_setup if native_setup is not None else setup(root, offline=config.get("offline", False))
    toolchain = native_toolchain()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    atomic_json(marker, ownership)
    token_input = str(directory) + runtime["artifact_id"] + base + json.dumps(packages)
    if reference is not None:
        token_input += json.dumps(reference, sort_keys=True)
    token = hashlib.sha256(token_input.encode()).hexdigest()[:16]
    image = "agentsfs-pi-native:" + token
    base_tag = "agentsfs-pi-owned-base:" + base.removeprefix("sha256:")[:24]
    existing = subprocess.run(["docker", "image", "inspect", base_tag], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True)
    if existing.returncode == 0:
        if json.loads(existing.stdout)[0]["Id"] != base:
            raise RuntimeError("owned base tag exists but points at another immutable image ID")
    else:
        subprocess.run(["docker", "image", "tag", base, base_tag], check=True)
    artifact = Path(runtime["artifact_dir"])
    node = Path(runtime["worker_command"][0])
    with tempfile.TemporaryDirectory(prefix="image-input-", dir=directory) as temporary:
        temporary = Path(temporary)
        shutil.copytree(artifact / "worker", temporary / "worker", symlinks=True)
        shutil.copytree(node.parent.parent, temporary / "node", symlinks=True)
        install = ("RUN apt-get update && apt-get install --no-install-recommends -y " +
                   shlex.join(packages) + " && rm -rf /var/lib/apt/lists/*\n") if packages else ""
        if reference is not None:
            debs = temporary / 'execution-debs'
            debs.mkdir()
            for package in dependency_lock['packages']:
                target = debs / package['filename']
                shutil.copyfile(dependency_path.parent / 'debs' / package['filename'], target)
                if target.stat().st_size != package['bytes'] or dependencies.digest(target) != package['sha256']:
                    raise ValueError('CRAB execution dependency changed while copying build input')
            install += dependencies.install_dockerfile(reference)
        # A task that declares a control Python brings it into every container
        # (crab_task sets controllerPython), so its image need not carry
        # python3; one without dpkg (zstd-decoder removes apt and dpkg) records
        # that instead of a package inventory.
        python_check = "" if config.get("control_python") else "python3 --version && "
        recipe = (
            "ARG BASE\nFROM ${BASE}\n" + install + "COPY node /opt/agentsfs-pi/node\nCOPY worker /opt/agentsfs-pi/worker\n"
            "RUN " + python_check + "test \"$(/opt/agentsfs-pi/node/bin/node --version)\" = v24.19.0 "
            "&& command -v bash && command -v base64 && command -v cat "
            "&& { dpkg-query -W || echo 'unmanaged: no dpkg in the task image'; } > /opt/agentsfs-pi/image-packages.txt\n"
            "ENV PATH=/opt/agentsfs-pi/node/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n")
        (temporary / "Dockerfile").write_text(recipe)
        recipe_sha256 = hashlib.sha256(recipe.encode()).hexdigest()
        log_path = directory / ("setup-attempt-" + uuid.uuid4().hex + ".log")
        with log_path.open("wb") as log:
            try:
                network = ['--network', 'none'] if reference is not None and not packages else []
                subprocess.run(["docker", "build", "--pull=false", *network, "--build-arg", "BASE=" + base_tag,
                                "-t", image, str(temporary)], stdout=log, stderr=subprocess.STDOUT, check=True)
            except subprocess.CalledProcessError as exc:
                raise RuntimeError("owned CRAB image build failed; retained log: " + str(log_path)) from exc
    if json.loads(subprocess.check_output(["docker", "image", "inspect", base_tag], text=True))[0]["Id"] != base:
        raise RuntimeError("owned base tag changed during image preparation")
    image_id = json.loads(subprocess.check_output(["docker", "image", "inspect", image], text=True))[0]["Id"]
    installed_packages = subprocess.check_output(["docker", "run", "--rm", "--entrypoint", "cat", image_id,
                                                  "/opt/agentsfs-pi/image-packages.txt"], text=True)
    (directory / "image-packages.txt").write_text(installed_packages)
    installed_requested = verify_installed_packages(packages, installed_packages)
    if reference is not None:
        verify_installed_packages([row['package'] + '=' + row['version'] for row in dependency_lock['packages']], installed_packages)
    skip_in_flight = "--tcp-skip-in-flight" in toolchain["tools"]["runc"]["checkpoint_capabilities"]
    engine = isolated_config(directory / "engine", config["dataset_prefix"], image_id, "pi-harness-" + token,
                             tcp_skip_in_flight=skip_in_flight)
    atomic_json(directory / "engine-config.json", engine)  # JSON is valid YAML.
    worker_config = dict(cwd="/root/pi-task", sessionDir="/root/pi-session",
                         worker_command=["/opt/agentsfs-pi/node/bin/node", "/opt/agentsfs-pi/worker/dist/worker.js"],
                         goalExtensionPath="/opt/agentsfs-pi/worker/node_modules/pi-codex-goal/extensions/index.ts",
                         model={"api": "openai-completions"})
    result = dict(schema_version=1, owner="agentsfs-pi-native", ownership_token=token,
                  directory=str(directory), socket=socket, image=image_id, image_tag=image,
                  base_image_id=base, base_image_owned_tag=base_tag, runtime_artifact_id=runtime["artifact_id"],
                  image_requested_packages=packages, image_recipe_sha256=recipe_sha256,
                  installed_requested_packages=installed_requested,
                  installed_package_manifest_sha256=hashlib.sha256(installed_packages.encode()).hexdigest(),
                  installed_package_manifest=str(directory / "image-packages.txt"),
                  runtime_manifest_sha256=runtime["manifest_sha256"], native_setup=receipt,
                  engine_config_sha256=hashlib.sha256((directory / "engine-config.json").read_bytes()).hexdigest(),
                  native_toolchain=toolchain,
                  daemon_python=receipt["python"], installed_package=receipt["installed_package"],
                  engine_config=str(directory / "engine-config.json"),
                  telemetry=engine["telemetry"]["output"], worker_config=worker_config,
                  dataset_prefix=config["dataset_prefix"])
    if accounting_requested:
        result["resource_accounting"] = resource_accounting
    if reference is not None:
        result['execution_dependencies'] = dict(input=reference, downloaded_packages=dependency_lock['packages'],
            installed_inventory=dict(path='image-packages.txt', sha256=result['installed_package_manifest_sha256']),
            exact_downloaded_versions_verified=True)
    atomic_json(directory / "environment.json", result)
    return result


def inspect_crab_environment(root, runtime, environment):
    """Check selected runtime/image/config and actual dependencies; never build."""
    from methods.source import source_receipt
    from methods.crab import inspect_package
    accounting = crab_resource_accounting(environment.get("resource_accounting", {}))
    source_receipt(root, "crab")
    if environment.get("owner") != "agentsfs-pi-native" or environment.get("runtime_artifact_id") != runtime["artifact_id"]:
        raise RuntimeError("owned CRAB environment is not bound to the selected fixed Pi artifact")
    if environment.get("runtime_manifest_sha256") != runtime["manifest_sha256"]:
        raise RuntimeError("CRAB setup receipt lacks the exact original runtime manifest hash")
    current_toolchain = native_toolchain()
    image = json.loads(subprocess.check_output(["docker", "image", "inspect", environment["image"]], text=True))[0]
    if image["Id"] != environment["image"]:
        raise RuntimeError("CRAB runtime image differs from its immutable setup receipt")
    inspect_crab_execution_dependencies(environment)
    engine_path = Path(environment["engine_config"])
    if hashlib.sha256(engine_path.read_bytes()).hexdigest() != environment.get("engine_config_sha256"):
        raise RuntimeError("CRAB engine config differs from its original setup receipt")
    engine = json.loads(engine_path.read_text())
    if (engine.get("zfs_dataset_prefix") != environment["dataset_prefix"] or
            engine.get("runtime") != "runc" or engine.get("host_inspector", {}).get("launch_mode") != "process" or
            not engine.get("interceptor", {}).get("enabled")):
        raise RuntimeError("CRAB configuration lacks the declared native runc/Inspector/interceptor scope")
    if (engine.get('runc', {}).get('checkpoint', {}).get('tcp_skip_in_flight') and
            '--tcp-skip-in-flight' not in current_toolchain['tools']['runc']['checkpoint_capabilities']):
        raise RuntimeError('selected runc lacks the configured checkpoint capability --tcp-skip-in-flight')
    inspect_package(environment['daemon_python'], environment['installed_package'])
    from native_resource_collection import inspect_crab_delegation
    proof = inspect_crab_delegation(accounting.get("delegated_parent"))
    selected = {key:value for key,value in environment.items() if key not in
                ('native_setup_receipt', 'native_setup_receipt_sha256', 'inspection')}
    return dict(selected, native_toolchain=current_toolchain, resource_accounting_inspection=proof,
                inspection=dict(verification='selected imports/helpers and native capabilities available; runtime/image/engine config verified'))


def daemon_command(environment, socket, *, checkpoint_storage_config=None, gate_log=False):
    command = [environment["daemon_python"], "-I", "-B", "-X", "pycache_prefix=/dev/null", str(Path(__file__).parent / "methods/crab_daemon.py"), "--config", environment["engine_config"], "--socket", str(socket)]
    if checkpoint_storage_config is not None:
        command += ["--checkpoint-storage-config", str(checkpoint_storage_config)]
    if gate_log:
        command.append("--gate-log")
    return command


@contextmanager
def owned_crab_daemon(environment, *, resources=None, checkpoint_storage_config=None, gate_log=False):
    if environment.get("owner") != "agentsfs-pi-native":
        raise ValueError("refuse daemon lifecycle without a generated ownership receipt")
    socket = Path(environment["socket"])
    if socket.exists():
        raise RuntimeError("owned daemon socket already exists; don't replace or stop an existing owner")
    daemon_environment = None
    if environment.get('resource_accounting', {}).get('delegated_parent') is not None:
        if resources is None or resources.receipt.get('status') != 'observing':
            raise RuntimeError('requested CRAB accounting requires an available owned runc controller guard')
        resources.receipt['runc_controller_guard_required'] = True
        from runc_controller_guard import prepare_guard
        try:
            guard = prepare_guard(resources, environment)
        except Exception as error:
            resources.receipt.setdefault('binding_errors', []).append('runc controller guard preflight unavailable')
            raise RuntimeError('owned runc controller guard preflight unavailable') from error
        daemon_environment = dict(os.environ, PATH=guard['bin_dir']+os.pathsep+os.environ.get('PATH',''))
    log = (Path(environment["directory"]) / "daemon.log").open("ab")
    command = daemon_command(environment, socket, checkpoint_storage_config=checkpoint_storage_config, gate_log=gate_log)
    if resources:
        command = resources.helper_command(command)
    process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                               start_new_session=True, env=daemon_environment)
    try:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError("owned native CRAB daemon exited; retained log: " + str(Path(environment["directory"]) / "daemon.log"))
            if socket.exists():
                import site
                site.addsitedir(str(Path(environment["installed_package"]).parent))
                from crab import Engine
                try:
                    Engine.connect(socket).stop()
                    break
                except Exception:
                    pass
            time.sleep(.2)
        else:
            raise TimeoutError("owned native CRAB daemon readiness deadline")
        from collection import ResourceCollector
        # Runtime-only ownership evidence from this exact Popen handle; never
        # persisted into the reusable environment.json setup receipt.
        probe = ResourceCollector(process.pid)
        probe.sample()
        if resources:
            resources.observe_daemon(process.pid)
        environment['daemon_resource_owner'] = dict(pid=process.pid, identity=probe.identity,
            scope='owned native daemon; setup/readiness predates the trial measurement window')
        yield environment
    finally:
        # SIGTERM reaches only our daemon; its native shutdown destroys only
        # sandboxes tracked by this isolated daemon. Historical datasets remain.
        shutdown_requested = process.poll() is None
        if shutdown_requested:
            if resources:
                resources.observe_daemon(process.pid)
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(timeout=45)
            except subprocess.TimeoutExpired:
                # Preserve live state for diagnosis; don't force-kill a daemon
                # whose native owned cleanup has not completed.
                raise RuntimeError("owned daemon did not finish cleanup; retained PID " + str(process.pid))
        if resources:
            code = process.poll()
            resources.receipt['daemon_shutdown'] = dict(pid=process.pid, exit_code=code,
                shutdown_requested=shutdown_requested, qualified=shutdown_requested and code == 0)
            if not resources.receipt['daemon_shutdown']['qualified']:
                resources.receipt.setdefault('binding_errors', []).append('owned daemon normal shutdown/exit was not proven')
        environment.pop('daemon_resource_owner', None)
        log.close()


@contextmanager
def owned_crab_runtime(root, output, environment, *, start_daemon, results=None, evaluation_execution=None, checkpoint_storage=None, known_outputs=None, gate_log=False):
    """Keep the accounting owner outside existing daemon/task finalizers."""
    from contextlib import nullcontext
    from events import EventLog
    from native_resource_collection import OwnedCrabResources
    from resource_collection import finalize_crab_resource_outputs
    output = Path(output).resolve()
    owned_output = output.with_name(output.name+'-crab-resources')
    owned_output.mkdir(parents=True, exist_ok=False, mode=0o700)
    checkpoint_storage_config = None
    if checkpoint_storage:
        if not start_daemon:
            raise ValueError('checkpoint storage scan requires a fresh owned CRAB daemon')
        from checkpoint_storage import create_config
        checkpoint_storage_config = owned_output/'checkpoint-storage.json'
        config = create_config(checkpoint_storage_config, root=Path('/'),
            identity=dict(system='crab', incarnation=owned_output.name, task_identity=checkpoint_storage['task_identity']))
        config['workdir'] = checkpoint_storage['workdir']
        checkpoint_storage_config.write_text(json.dumps(config)+'\n')
        environment['checkpoint_storage_ledger'] = config['ledger']
    events = EventLog(owned_output/'events.jsonl', {})
    delegated = environment.get('resource_accounting', {}).get('delegated_parent') if start_daemon else None
    resources = OwnedCrabResources(root, owned_output, events, delegated_parent=delegated,
        **({"interval_sec": evaluation_execution["resource_sampling_interval_s"],
            "enabled": evaluation_execution["collection_enabled"]} if evaluation_execution else {}))
    errors = []
    first_result = len(results) if results is not None else 0
    with resources:
        environment['owned_parent_resources'] = resources.receipt
        if not start_daemon:
            resources.receipt['reason'] = 'external daemon excluded; no retroactive parent accounting'
        try:
            if not start_daemon and environment.get('resource_accounting', {}).get('delegated_parent') is not None:
                raise RuntimeError('requested CRAB accounting requires a guarded owned daemon; external daemon excluded')
            owner = owned_crab_daemon(environment, resources=resources, checkpoint_storage_config=checkpoint_storage_config,
                                      gate_log=gate_log) if start_daemon else nullcontext(environment)
            with owner:
                yield environment
        except BaseException as error:
            errors.append(type(error).__name__+': '+str(error))
            raise
        finally:
            # The existing daemon context has already waited for native exit.
            # A timeout keeps P and its evidence, with all final totals unknown.
            summary = resources.finish('failed' if errors else 'completed', errors)
            try:
                finalize_crab_resource_outputs(output, summary, known_outputs=known_outputs)
                if results is not None:
                    for row in results[first_result:]:
                        directory = output/('crab-'+row['policy']) if row.get('policy') else output
                        manifest = directory/'manifest.json'
                        if manifest.is_file():
                            row.update(json.loads(manifest.read_text()))
            finally:
                environment.pop('owned_parent_resources', None)
