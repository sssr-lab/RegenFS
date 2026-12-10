"""Owned reconnectable benchmark jobs; no daemon, relaunch heuristic or broad kill.

Run this helper on the machine that owns the actual benchmark CLI process.
Submission reserves a key durably before forking. A lost submit response is
resolved by read-only status or repeating that same key, never by another trial.
Environment VALUES stay in memory and are never included in requests/receipts.

The submit CLI accepts public JSON on stdin (argv, canonical cwd/workspace and
new output_dir, source_manifest/runtime_manifest {path, sha256}, the manifest's
runtime_artifact_id, and explicit env_names). Its JSON reference can be kept
locally. After a transport failure, lookup with the same root/key and then
status/wait/tail are read-only. Never substitute a new key for an uncertain
submission. A durable intent without a process receipt remains uncertain.

Linux /proc start ticks and boot identity are the production identity contract;
posix-development is explicit local test support only. stdout/stderr redact
known credential values from the submit environment, including aliases. This
helper is not a same-user security sandbox or a native descendant drain owner.
"""
from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import threading
import time

OWNER = "agentsfs-remote-jobs-v1"  # persisted in job receipts; kept across the module rename
MAX_REQUEST = 1024 * 1024
CREDENTIAL_NAME = re.compile(r"API.?KEY|(?:^|_)KEY$|TOKEN|SECRET|PASSWORD|AUTHORIZATION|CREDENTIAL", re.I)
CREDENTIAL_ARGUMENT = re.compile(r"^--(?:api[-_]key|access[-_]token|token|secret|password|authorization|credential)(?:=|$)", re.I)


def known_secrets(environment, selected=()):
    return tuple(dict.fromkeys(value for name, value in environment.items()
                              if value and (CREDENTIAL_NAME.search(name) or name in selected)))


def assert_public(value, secrets):
    text = json.dumps(value, ensure_ascii=False)
    if any(secret in text for secret in secrets):
        raise ValueError("public binding contains a credential or selected environment value")
    if re.search(r"(?i)sshpass|(?:password|api[-_]key|access[-_]token)=", text):
        raise ValueError("inline credentials are forbidden in public configuration")


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode()


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def file_digest(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def absolute(value, *, exists=False):
    path = Path(value)
    if not path.is_absolute() or path.resolve(strict=exists) != path:
        raise ValueError("job paths must be absolute canonical paths without symlink aliases")
    return path


def atomic_json(path, value):
    path = Path(path)
    temporary = path.with_name("." + path.name + "." + str(os.getpid()) + ".pending")
    descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(encoded(value))
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def owned_root(root, *, create=False):
    root = absolute(root)
    if str(root) in {"/", "/tmp", "/var/tmp", "/home", "/root"}:
        raise ValueError("job root must be a dedicated owned directory")
    expected = {"owner": OWNER, "root": str(root), "uid": os.getuid()}
    if create:
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
        marker = root / "owner.json"
        if not marker.exists():
            if any(not re.fullmatch(r"\.owner-\d+-\d+\.pending", path.name) for path in root.iterdir()):
                raise ValueError("job root contains unrelated files")
            temporary = root / f".owner-{os.getpid()}-{threading.get_ident()}.pending"
            descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                with os.fdopen(descriptor, "wb") as output:
                    output.write(encoded(expected))
                    output.flush()
                    os.fsync(output.fileno())
                try:
                    os.link(temporary, marker)
                    sync_directory(root)
                except FileExistsError:
                    pass
            finally:
                temporary.unlink(missing_ok=True)
    if (root.stat().st_mode & 0o077) or root.stat().st_uid != os.getuid() or (root / "owner.json").is_symlink():
        raise ValueError("job root must be private and owned by the current user")
    if json.loads((root / "owner.json").read_text()) != expected:
        raise ValueError("remote job root ownership mismatch")
    return root


def process_identity(pid, profile):
    """PID plus start identity; never signal a process based on this observation."""
    if profile == "linux":
        try:
            text = Path(f"/proc/{pid}/stat").read_text()
            fields = text[text.rfind(")") + 2:].split()
            return {"pid": pid, "start_identity": fields[19], "parent_pid": int(fields[1]), "state": fields[0],
                    "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "source": "linux-proc-start-ticks"}
        except FileNotFoundError:
            return None
    if profile != "posix-development":
        raise ValueError("unknown process identity profile")
    result = subprocess.run(["ps", "-p", str(pid), "-o", "lstart=", "-o", "ppid=", "-o", "stat="],
                            capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    if result.returncode:
        return None
    fields = result.stdout.split()
    if len(fields) != 7:
        raise RuntimeError("development process identity unavailable")
    return {"pid": pid, "start_identity": " ".join(fields[:5]), "parent_pid": int(fields[5]), "state": fields[6],
            "boot_id": None, "source": "ps-development-only"}


def alive(identity, profile):
    if not identity:
        return False
    current = process_identity(identity["pid"], profile)
    return bool(current and current["start_identity"] == identity["start_identity"]
                and current["boot_id"] == identity["boot_id"] and not current["state"].startswith("Z"))


def validate_request(request, root, environment):
    allowed = {"argv", "cwd", "workspace", "output_dir", "source_manifest", "runtime_manifest", "runtime_artifact_id", "env_names", "secret_env_names", "profile"}
    if not isinstance(request, dict) or set(request) - allowed:
        raise ValueError("unknown remote job request fields; environment values are not accepted")
    argv = request.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(value, str) and value and "\0" not in value for value in argv):
        raise ValueError("job command must be an explicit nonempty argv list")
    absolute(argv[0], exists=True)
    if not os.access(argv[0], os.X_OK):
        raise ValueError("job executable is not executable")
    profile = request.get("profile", "linux")
    if profile not in {"linux", "posix-development"} or profile == "linux" and sys.platform != "linux":
        raise ValueError("production remote jobs require Linux /proc; development mode must be explicit")
    cwd, workspace = absolute(request["cwd"], exists=True), absolute(request["workspace"], exists=True)
    output = absolute(request["output_dir"])
    absolute(str(output.parent), exists=True)
    if not cwd.is_dir() or not workspace.is_dir():
        raise ValueError("job cwd/workspace must be directories")
    if root == workspace or root in workspace.parents or workspace in root.parents:
        raise ValueError("job receipts/logs must be outside the task workspace")
    if output == workspace or workspace in output.parents or output in workspace.parents or output == root:
        raise ValueError("trial output must be outside the task workspace and distinct from job root")
    names = request.get("env_names", [])
    if not isinstance(names, list) or not all(isinstance(name, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) for name in names) or len(set(names)) != len(names):
        raise ValueError("job environment accepts explicit names only")
    missing = [name for name in names if name not in environment]
    if missing:
        raise ValueError("required job environment names are unavailable")
    secret_names = request.get("secret_env_names", [])
    if not isinstance(secret_names, list) or not all(isinstance(name, str) and name in names for name in secret_names) or len(set(secret_names)) != len(secret_names):
        raise ValueError("secret environment names must be an explicit subset of selected names")
    secrets = tuple(dict.fromkeys(value for name, value in environment.items()
                                 if value and (CREDENTIAL_NAME.search(name) or name in secret_names)))
    public = json.dumps(request, ensure_ascii=False)
    if any(secret in public for secret in secrets) or any(CREDENTIAL_ARGUMENT.search(value) or re.search(r"(?i)Bearer\s+\S+|\bsk-[A-Za-z0-9_-]{12,}|https?://[^/\s]+@|[?&](?:api[-_]key|access[-_]token|token|password|secret)=", value) for value in argv):
        raise ValueError("credentials are forbidden in job argv and public receipts")
    manifests = {}
    for kind in ("source_manifest", "runtime_manifest"):
        binding = request.get(kind)
        if not isinstance(binding, dict) or set(binding) != {"path", "sha256"} or not re.fullmatch(r"[a-f0-9]{64}", str(binding.get("sha256", ""))):
            raise ValueError("source/runtime manifests require exact path and SHA256")
        path = absolute(binding["path"], exists=True)
        if not path.is_file() or file_digest(path) != binding["sha256"]:
            raise ValueError("job source/runtime manifest fingerprint mismatch")
        manifests[kind] = dict(binding)
    artifact = request.get("runtime_artifact_id")
    if not isinstance(artifact, str) or not artifact:
        raise ValueError("job runtime artifact identity is required")
    runtime_manifest = json.loads(Path(manifests["runtime_manifest"]["path"]).read_text())
    if not isinstance(runtime_manifest, dict) or runtime_manifest.get("artifact_id") != artifact:
        raise ValueError("job runtime artifact identity does not match its manifest")
    bound = {"argv": list(argv), "cwd": str(cwd), "workspace": str(workspace), "output_dir": str(output),
             **manifests, "runtime_artifact_id": artifact, "env_names": sorted(names), "secret_env_names": sorted(secret_names), "profile": profile,
             "helper_sha256": file_digest(__file__), "executable_sha256": file_digest(argv[0])}
    child_environment = {name: environment[name] for name in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR") if name in environment}
    child_environment.update({name: environment[name] for name in names})
    return bound, child_environment, secrets


def reference(root, directory):
    return {"owner": OWNER, "root": str(root), "job_id": directory.name,
            "intent_sha256": file_digest(directory / "intent.json")}


def status(ref):
    """Read-only: missing/uncertain state never triggers launch or repairs."""
    if ref.get("owner") != OWNER or not re.fullmatch(r"job-[a-f0-9]{64}", str(ref.get("job_id", ""))):
        raise ValueError("invalid owned job reference")
    root = owned_root(ref["root"])
    directory = root / ref["job_id"]
    if directory.is_symlink():
        raise ValueError("remote job directory cannot be a symlink")
    intent = json.loads((directory / "intent.json").read_text())
    if file_digest(directory / "intent.json") != ref.get("intent_sha256") or intent.get("job_id") != directory.name:
        raise ValueError("remote job intent/reference fingerprint mismatch")
    result = {"reference": dict(ref), "binding": intent["binding"], "state": "submission_uncertain",
              "stdout": str(directory / "stdout.log"), "stderr": str(directory / "stderr.log"),
              "scope": "owned command process; native descendant cleanup remains the benchmark CLI's responsibility"}
    started = directory / "started.json"
    supervisor = directory / "supervisor.json"
    if started.exists():
        result.update(json.loads(started.read_text()))
    elif supervisor.exists():
        result.update(json.loads(supervisor.read_text()))
    final = directory / "exit.json"
    if final.exists():
        result.update(json.loads(final.read_text()))
        return result
    profile = intent["binding"]["profile"]
    if started.exists():
        facts = json.loads(started.read_text())
        result.update(facts)
        result["state"] = "running" if alive(facts["supervisor"], profile) else "orphaned_running" if alive(facts["process"], profile) else "outcome_unknown"
    elif supervisor.exists():
        facts = json.loads(supervisor.read_text())
        result.update(facts)
        result["state"] = "starting" if alive(facts["supervisor"], profile) else "outcome_unknown"
    # The supervisor publishes its final receipt before exiting. It can finish
    # between the first final.exists() and either process identity observation.
    # Prefer that durable atomic outcome over an already-stale liveness result.
    if final.exists():
        result.update(json.loads(final.read_text()))
    return result


def lookup(root, key):
    """Read-only recovery when SSH lost the submit response/reference."""
    if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", key):
        raise ValueError("invalid public submission key")
    root = absolute(root)
    if not root.exists():
        return {"state": "not_found", "uncertain_after_interrupted_submit": True}
    root = owned_root(root)
    directory = root / ("job-" + digest(key.encode()))
    if not directory.exists():
        return {"state": "not_found", "uncertain_after_interrupted_submit": True}
    if not (directory / "intent.json").exists():
        return {"state": "submission_uncertain", "root": str(root), "job_id": directory.name}
    ref = reference(root, directory)
    return {"reference": ref, "status": status(ref)}


def tail(ref, *, stream="stdout", offset=0, maximum=65536):
    if stream not in {"stdout", "stderr"} or type(offset) is not int or offset < 0 or type(maximum) is not int or not 0 < maximum <= 1024 * 1024:
        raise ValueError("invalid read-only log cursor")
    current = status(ref)
    path = Path(current[stream])
    if not path.exists():
        return {"state": current["state"], "offset": offset, "next_offset": offset, "data_base64": ""}
    with path.open("rb") as source:
        source.seek(offset)
        blob = source.read(maximum)
    return {"state": current["state"], "offset": offset, "next_offset": offset + len(blob),
            "data_base64": base64.b64encode(blob).decode()}


def pump(source, path, secrets, failures):
    patterns = sorted({value.encode() for value in secrets}, key=len, reverse=True)
    overlap = max((len(value) for value in patterns), default=1) - 1
    pending = b""
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            while True:
                chunk = source.read1(65536)
                pending += chunk
                limit = len(pending) if not chunk else max(0, len(pending) - overlap)
                position = 0
                while position < limit:
                    candidates = [(pending.find(value, position), value) for value in patterns]
                    candidates = [(start, value) for start, value in candidates if 0 <= start < limit]
                    if not candidates:
                        output.write(pending[position:limit])
                        position = limit
                        break
                    start, value = min(candidates, key=lambda pair: (pair[0], -len(pair[1])))
                    output.write(pending[position:start] + b"[REDACTED]")
                    position = start + len(value)
                pending = pending[position:]
                output.flush()
                if not chunk:
                    os.fsync(output.fileno())
                    break
    except BaseException as exc:
        failures.append(type(exc).__name__)
    finally:
        source.close()


def supervise(directory, intent, environment, secrets):
    profile = intent["binding"]["profile"]
    process = None
    try:
        supervisor = process_identity(os.getpid(), profile)
        if supervisor is None:
            raise RuntimeError("supervisor start identity unavailable")
        atomic_json(directory / "supervisor.json", {"supervisor": supervisor, "supervisor_started_ns": time.time_ns()})
        if Path(intent["binding"]["output_dir"]).exists():
            raise FileExistsError("trial output appeared before launch")
        for kind in ("source_manifest", "runtime_manifest"):
            binding = intent["binding"][kind]
            if file_digest(binding["path"]) != binding["sha256"]:
                raise ValueError("job source/runtime manifest changed before launch")
        if file_digest(intent["binding"]["argv"][0]) != intent["binding"]["executable_sha256"]:
            raise ValueError("job executable changed before launch")
        process = subprocess.Popen(intent["binding"]["argv"], cwd=intent["binding"]["cwd"], env=environment,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   start_new_session=True)
        identity = process_identity(process.pid, profile)
        if identity is None:
            raise RuntimeError("job process start identity unavailable")
        atomic_json(directory / "started.json", {"supervisor": supervisor, "process": identity, "started_ns": time.time_ns()})
        failures = []
        readers = [threading.Thread(target=pump, args=(source, directory / name, secrets, failures))
                   for source, name in ((process.stdout, "stdout.log"), (process.stderr, "stderr.log"))]
        for reader in readers:
            reader.start()
        code = process.wait()
        for reader in readers:
            reader.join()
        atomic_json(directory / "exit.json", {"state": "exited" if not failures else "log_capture_failed", "exit_code": code,
                    "finished_ns": time.time_ns(), "log_capture_errors": failures})
    except BaseException as exc:
        atomic_json(directory / "exit.json", {"state": "launch_failed" if process is None else "supervisor_failed",
                    "exit_code": None, "finished_ns": time.time_ns(), "error_type": type(exc).__name__,
                    "errno": getattr(exc, "errno", None)})


def detach(directory, intent, environment, secrets):
    first = os.fork()
    if first:
        os.waitpid(first, 0)
        return
    try:
        os.setsid()
        if os.fork():
            os._exit(0)
        # Close inherited SSH/stdin/stdout and the parent's flock descriptor.
        maximum = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        os.closerange(3, min(maximum if maximum != resource.RLIM_INFINITY else 1048576, 1048576))
        null = os.open(os.devnull, os.O_RDWR)
        for descriptor in (0, 1, 2):
            os.dup2(null, descriptor)
        if null > 2:
            os.close(null)
        os.umask(0o077)
        os.chdir(directory)
        supervise(directory, intent, environment, secrets)
    finally:
        os._exit(0)


def submit(root, key, request, *, environment=None):
    """Idempotent submit. Existing uncertain intent is returned without forking."""
    environment = dict(os.environ if environment is None else environment)
    if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", key):
        raise ValueError("submission key must be an explicit opaque public identifier")
    root = owned_root(root, create=True)
    bound, child_environment, secrets = validate_request(request, root, environment)
    if any(value in key for value in secrets):
        raise ValueError("submission key contains credential material")
    job_id = "job-" + digest(key.encode())
    directory = root / job_id
    with (root / ".submit.lock").open("a") as lease:
        fcntl.flock(lease, fcntl.LOCK_EX)
        if directory.exists():
            if directory.is_symlink() or not (directory / "intent.json").is_file():
                raise RuntimeError("existing submission has uncertain or invalid intent; do not relaunch")
            intent = json.loads((directory / "intent.json").read_text())
            if intent["binding"] != bound:
                raise ValueError("idempotency key already binds a different command/source/artifact")
            ref = reference(root, directory)
            return {"reference": ref, "duplicate": True, "status": status(ref)}
        directory.mkdir(mode=0o700)
        sync_directory(root)
        intent = {"schema_version": 1, "owner": OWNER, "job_id": job_id, "submission_key_sha256": digest(key.encode()),
                  "created_ns": time.time_ns(), "binding": bound}
        atomic_json(directory / "intent.json", intent)
        ref = reference(root, directory)
        output = Path(bound["output_dir"])
        reservation = output.with_name("." + output.name + ".remote-job-owner.json")
        try:
            if output.exists():
                raise FileExistsError("existing trial output is never overwritten")
            descriptor = os.open(reservation, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(descriptor, "wb") as target:
                target.write(encoded({"reference": ref, "output_dir": str(output)}))
                target.flush()
                os.fsync(target.fileno())
            sync_directory(output.parent)
            detach(directory, intent, child_environment, secrets)
        except BaseException as exc:
            atomic_json(directory / "exit.json", {"state": "submission_failed", "exit_code": None,
                        "finished_ns": time.time_ns(), "error_type": type(exc).__name__, "errno": getattr(exc, "errno", None)})
            raise
    return {"reference": ref, "duplicate": False, "status": status(ref)}


def wait(ref, *, timeout_s=60, poll_s=.5):
    if timeout_s <= 0 or not 0 < poll_s <= 5:
        raise ValueError("invalid read-only wait limits")
    deadline = time.monotonic() + timeout_s
    while True:
        current = status(ref)
        if current["state"] not in {"starting", "running", "submission_uncertain", "orphaned_running"} or time.monotonic() >= deadline:
            return current
        time.sleep(min(poll_s, max(0, deadline - time.monotonic())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="op", required=True)
    launch = commands.add_parser("submit")
    launch.add_argument("--root", required=True)
    launch.add_argument("--key", required=True)
    launch.add_argument("--request", default="-", help="public request JSON file or stdin; no environment values")
    find = commands.add_parser("lookup")
    find.add_argument("--root", required=True)
    find.add_argument("--key", required=True)
    for name in ("status", "wait", "tail"):
        operation = commands.add_parser(name)
        operation.add_argument("--reference", required=True, help="owned receipt JSON file")
        if name == "wait":
            operation.add_argument("--timeout", type=float, default=60)
        if name == "tail":
            operation.add_argument("--stream", choices=("stdout", "stderr"), default="stdout")
            operation.add_argument("--offset", type=int, default=0)
    args = parser.parse_args()
    if args.op == "submit":
        blob = sys.stdin.buffer.read(MAX_REQUEST + 1) if args.request == "-" else Path(args.request).read_bytes()
        if len(blob) > MAX_REQUEST:
            raise ValueError("remote job request exceeds bound")
        result = submit(args.root, args.key, json.loads(blob))
    elif args.op == "lookup":
        result = lookup(args.root, args.key)
    else:
        ref = json.loads(Path(args.reference).read_text())
        if "reference" in ref:
            ref = ref["reference"]
        result = status(ref) if args.op == "status" else wait(ref, timeout_s=args.timeout) if args.op == "wait" else tail(ref, stream=args.stream, offset=args.offset)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Never echo argv, environment values or arbitrary OS exception paths.
        print(json.dumps({"ok": False, "error_type": type(error).__name__}), file=sys.stderr)
        raise SystemExit(2)
