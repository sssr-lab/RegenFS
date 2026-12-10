"""Public acceptance checks and independent original scorers are distinct."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import os
import signal
import time
import threading

ORIGINAL_TASK_SCORE = "original-task-v1"


def official_score_policy(spec):
    """The unchanged original task scorer always runs; there is no skip policy."""
    if spec.get("official_score_policy", ORIGINAL_TASK_SCORE) != ORIGINAL_TASK_SCORE:
        raise ValueError("only the original task scorer is supported")
    return ORIGINAL_TASK_SCORE


def hash_document(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def group_members(group):
    observed = subprocess.run(["ps", "-eo", "pid=,pgid=,stat="], check=True, capture_output=True, text=True, timeout=3)
    values = []
    for line in observed.stdout.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[1] == str(group) and not fields[2].startswith("Z"):
            values.append(int(fields[0]))
    return values


def drain_group(group, timeout=3):
    observation_error = None
    try:
        residual = group_members(group)
    except Exception as exc:
        residual, observation_error = [], str(exc)
    initially_unobservable = observation_error is not None
    if residual or observation_error:
        try:
            os.killpg(group, signal.SIGKILL)
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + timeout
    remaining = residual
    while True:
        try:
            remaining = group_members(group)
            observation_error = None
        except Exception as exc:
            observation_error = str(exc)
        if (not observation_error and not remaining) or time.monotonic() >= deadline:
            break
        time.sleep(.02)
    return dict(drained=not remaining and observation_error is None, residual_detected=bool(residual) or initially_unobservable,
                residual_pids=residual, remaining_pids=remaining, observation_error=observation_error,
                scope="owned verifier process group; detached sessions are outside this host boundary")


def bounded_command_output(argv, path, *, timeout, maximum_bytes, environment=None):
    """Drain an owned command's output without unbounded memory or log growth."""
    if type(maximum_bytes) is not int or maximum_bytes <= 0:
        raise ValueError("public output ceiling must be a positive integer")
    state = dict(observed_bytes=0, maximum_bytes=maximum_bytes, truncated=False, timed_out=False)
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True, env=environment)
    def stop():
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    def read():
        with Path(path).open("wb") as stream:
            while True:
                chunk = process.stdout.read(65536)
                if not chunk:
                    break
                allowed = max(0, maximum_bytes - state["observed_bytes"])
                stream.write(chunk[:allowed])
                state["observed_bytes"] += len(chunk)
                if state["observed_bytes"] > maximum_bytes:
                    state["truncated"] = True
                    stop()
    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        state["timed_out"] = True
        stop()
        process.wait(timeout=10)
    finally:
        state["process_group_drain"] = drain_group(process.pid)
        reader.join(timeout=3)
        if reader.is_alive():
            stop()
            reader.join(timeout=3)
        if reader.is_alive():
            raise RuntimeError("public observer output did not drain after its owned process ended")
        process.stdout.close()
    state["exit_code"] = process.returncode
    return state


def container_public_verify(workspace, command, output, *, image, workdir, environment, resources=None, timeout=120,
                            max_output_bytes=None, readonly=False, namespace_aliases=None,
                            workspace_writable=False, copy_observer=None, benchmark_control=None):
    """Run declared public checks in a private copy using the same task image.

    Provider/auditor environments are not inherited. Docker removal owns the
    complete verifier container, including descendants after parent exit.
    """
    import uuid
    from methods.container_worker import docker_lifecycle_timeout_s
    if not isinstance(command, list) or not command or not all(isinstance(value, str) for value in command):
        raise ValueError("public_verifier must be an explicit argv list")
    if not image.startswith("sha256:") or not workdir.startswith("/"):
        raise ValueError("public verifier requires the immutable task image and absolute workdir")
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    temporary = Path(tempfile.mkdtemp(prefix="public-verify-", dir=output))
    name = "pi-public-verify-" + uuid.uuid4().hex[:16]
    removed = False
    try:
        copy = temporary / "workspace"
        from workspace_metadata import copy_task_tree
        copy_task_tree(workspace, copy)
        from temporary_state import validate_copied_workspace_symlinks
        from benchmark_control import attachment_options
        control_mounts, control_env = attachment_options(benchmark_control)
        copied_links = validate_copied_workspace_symlinks(copy, workdir, namespace_aliases=namespace_aliases,
            external_aliases=(benchmark_control or {}).get('aliases'))
        argv = ["docker", "run", "--name", name, "--network", "none", "--workdir", workdir,
                "--mount", "type=bind,src=" + str(copy.resolve()) + ",dst=" + workdir +
                (",readonly" if readonly and not workspace_writable else "")]
        if readonly:
            argv += ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
        for source, target, _ in control_mounts:
            argv += ['--mount',f'type=bind,src={source},dst={target},readonly']
        for key, flag in (('cpus', '--cpus'), ('memory', '--memory'), ('pids_limit', '--pids-limit')):
            if (resources or {}).get(key) is not None:
                argv += [flag, str(resources[key])]
        for key, value in {**environment, **control_env}.items():
            argv += ["--env", key + "=" + value]
        argv += ["--entrypoint", command[0], image, *command[1:]]
        started = time.monotonic_ns()
        timed_out = False
        capture = None
        if max_output_bytes:
            capture = bounded_command_output(argv, output / "public-verifier.log", timeout=timeout, maximum_bytes=max_output_bytes)
            timed_out, exit_code = capture["timed_out"], capture["exit_code"]
        else:
            with (output / "public-verifier.log").open("wb") as stream:
                process = subprocess.Popen(argv, stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
                try:
                    process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
                exit_code = process.returncode
        inspected = json.loads(subprocess.check_output(["docker", "inspect", name], text=True, timeout=30))[0]
        from benchmark_control import validate_mount
        validate_mount(inspected, benchmark_control)
        if inspected.get("Image") != image or not inspected.get("Id"):
            raise RuntimeError("public verifier actual container/image identity differs")
        cleanup = subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True,
                                 timeout=docker_lifecycle_timeout_s())
        # This container is created without --rm, so absence cannot hide a
        # failed owned cleanup or an unobserved background process lifecycle.
        removed = cleanup.returncode == 0
        if not removed:
            raise RuntimeError("owned public verifier container removal failed: " + cleanup.stderr)
        copy_observation = copy_observer(copy) if copy_observer else None
        passed = exit_code == 0 and not timed_out and not (capture and (capture["truncated"] or
            not capture["process_group_drain"]["drained"] or capture["process_group_drain"]["residual_detected"]))
        return dict(status="verified" if passed else "failed", exit_code=exit_code, timed_out=timed_out, output_capture=capture,
                    wall_ns=time.monotonic_ns() - started, container_removed=True, image_id=image,
                    container_id=inspected["Id"], log_sha256=hash_document(output / "public-verifier.log"),
                    copied_symlink_validation=copied_links,
                    copy_observation=copy_observation,
                    scope="declared public checks in private workspace and same immutable task image",
                    public_feedback="Public acceptance checks passed." if passed else "Public acceptance checks failed.")
    finally:
        if not removed:
            cleanup = subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True,
                                     timeout=docker_lifecycle_timeout_s())
            removed = cleanup.returncode == 0
        if removed:
            shutil.rmtree(temporary)


def official_score(root, task_manifest, workspace, image, network, output, *, public_environment=None, public_layout=None, resource_observer=None, execution_contract=None, original_grader_runtime=None, retained_environment=None, native_root_excludes=None, benchmark_control=None):
    # The original module validates verifier hashes, resources and private-copy
    # execution. Keep it intact and don't expose its output to the agent.
    tasks = Path(root) / "benchmark/tasks"
    sys.path.insert(0, str(tasks))
    try:
        from run_verifier import verify
        options = {
            **({"public_environment": public_environment} if public_environment is not None else {}),
            **({"public_layout": public_layout} if public_layout is not None else {}),
            **({"execution_contract": execution_contract} if execution_contract is not None else {}),
            **({"original_grader_runtime": original_grader_runtime} if original_grader_runtime is not None else {}),
            **({"retained_environment": retained_environment} if retained_environment is not None else {}),
            **({"native_root_excludes": native_root_excludes} if native_root_excludes is not None else {})}
        if benchmark_control is not None:
            options['benchmark_control'] = benchmark_control
        result = verify(task_manifest, workspace, image, network, output,
                      **options,
                      **({"resource_observer": resource_observer} if resource_observer is not None else {}))
        return result
    finally:
        sys.path.remove(str(tasks))
