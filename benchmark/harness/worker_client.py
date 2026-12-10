"""Concurrent JSONL transport for the long-lived Pi SDK worker."""
from __future__ import annotations

import json
import os
import queue
import signal
import sys
import subprocess
import threading
import time
import uuid
import re
from pathlib import Path

from collection import ResourceCollector
from events import atomic_json
from process_profile import descriptor, verify_child

# Worker readiness is preparation, outside every measured interval: a bound
# against a hung start, not a measurement. It covers the method's own session
# registration in the worker's session_start (RegenFS register_incarnation),
# which on a host that writes the fresh row disk slowly is the first fsync after
# the workspace copy: 68 s on (W4a ripgrep, RegenFS-Base). Same bound as
# the RegenFS owner readiness and the BranchFS/ContextFS startup (600 s).
READINESS_TIMEOUT_S = 600


class WorkerError(RuntimeError):
    pass


def control_python_argv(config, fallback):
    if config is None:
        return [fallback]
    copied = (isinstance(config, dict) and set(config)=={'executable','flags','sha256'} and
        isinstance(config.get('executable'),str) and re.fullmatch(
            r'/opt/agentsfs-pi/control-python/(?:python|bin/python[0-9]+\.[0-9]+)', config['executable']) is not None)
    image = (isinstance(config,dict) and set(config)=={'executable','flags','sha256','origin'} and
        config.get('origin')=='immutable-image' and isinstance(config.get('executable'),str) and
        Path(config['executable']).is_absolute() and str(Path(config['executable']))==config['executable'] and
        '..' not in Path(config['executable']).parts and not config['executable'].startswith('/usr/local/'))
    if (not (copied or image) or config['flags'] != ['-S', '-B'] or
            not isinstance(config['sha256'], str) or re.fullmatch(r'[0-9a-f]{64}', config['sha256']) is None):
        raise ValueError('control Python runtime projection differs')
    return [config['executable'], *config['flags']]


def detached_control_command(config, script, directory):
    """Self-contained bootstrap: no task-directory imports before no-site exec."""
    python = control_python_argv(config, 'python3')
    launcher = '''import os, sys
child = os.fork()
if child:
    _, status = os.waitpid(child, 0)
    raise SystemExit(os.waitstatus_to_exitcode(status))
os.setsid()
if os.fork():
    os._exit(0)
fd = os.open('/dev/null', os.O_RDWR)
for target in (0, 1, 2): os.dup2(fd, target)
if fd > 2: os.close(fd)
os.execv(sys.executable, [sys.executable, *sys.argv[3:], sys.argv[1], sys.argv[2]])
'''
    return [*python, '-c', launcher, script, directory, *python[1:]]


class WorkerClient:
    def __init__(self, command, config_path, events, stderr_path, env=None, *, controller_python=None, evaluation_execution=None):
        python = control_python_argv(controller_python, sys.executable)
        self.events = events
        self.responses = {}
        self.lock = threading.Lock()
        self.ready = queue.Queue()
        self.failure = None
        config = json.loads(Path(config_path).read_text())
        self.evaluation_execution = evaluation_execution if evaluation_execution is not None else config.get("evaluation_execution")
        self.profile = descriptor(config.get("runtimeProfile", "native"))
        if self.profile["name"] == "linux-criu" and not sys.platform.startswith("linux"):
            raise WorkerError("linux-criu runtime profile requires Linux libseccomp; no fallback is permitted")
        self.profile_path = Path(stderr_path).parent / "process-profile.json"
        self.stderr_path = Path(stderr_path)
        self.resource_role = "profile launcher then exec of original Node" if self.profile["name"] == "linux-criu" else "original Node worker"
        self.debug_logging = config.get('debugLogging', False)
        self.stderr = open(stderr_path, "ab")
        launched = [*map(str, command), "--config", str(config_path)]
        if self.profile["name"] == "linux-criu":
            launched = [*python, str(Path(__file__).with_name("process_profile.py")),
                        str(self.profile_path), "--", *launched]
        self.process = subprocess.Popen(launched,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=self.stderr if self.debug_logging else subprocess.PIPE, text=True, bufsize=1,
                                        start_new_session=True, env=env)
        self.stderr_reader = None
        if not self.debug_logging:
            self.stderr_reader = threading.Thread(target=self._read_stderr, daemon=True)
            self.stderr_reader.start()
        self.resource_path = Path(stderr_path).parent / "resources.json"
        self.resources = self._start_resources()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read_stderr(self):
        """First-party diagnostics retain counts and process outcome only."""
        size = 0
        source = self.process.stderr.buffer
        for chunk in iter(lambda: source.read(65536), b''):
            size += len(chunk)
        self.stderr.write((json.dumps(dict(event='worker-stderr-summary', bytes=size)) + '\n').encode())
        self.stderr.flush()

    def _start_resources(self):
        execution = self.evaluation_execution
        options = ({"enabled": execution["collection_enabled"],
                    "interval_seconds": execution["resource_sampling_interval_s"]} if execution else {})
        return ResourceCollector(self.process.pid, callback=lambda sample:
            self.events.emit("resource-sample", sample=sample, process_role=self.resource_role), **options).start()

    def _read(self):
        try:
            for line in self.process.stdout:
                value = json.loads(line)
                kind = value.get("type")
                if kind == "ready":
                    self.ready.put(value)
                elif kind == "response":
                    with self.lock:
                        target = self.responses.get(value.get("id"))
                    if target is not None:
                        target.put(value)
                elif kind == "event":
                    self.events.emit("pi-worker", native=value)
                else:
                    raise WorkerError("unexpected worker JSONL record")
        except Exception as exc:
            self.failure = str(exc)
        finally:
            self.failure = self.failure or "worker output closed"
            self.ready.put({"error": self.failure})
            with self.lock:
                for target in self.responses.values():
                    target.put({"ok": False, "error": self.failure})

    def await_ready(self, timeout=READINESS_TIMEOUT_S):
        value = self.ready.get(timeout=timeout)
        if value.get("error"):
            detail = self.stderr_path.read_text(errors="replace")[-4096:] if self.profile["name"] == "linux-criu" else ""
            raise WorkerError(str(value["error"]) + ("; linux-criu launcher: " + detail if detail else ""))
        if self.profile["name"] == "linux-criu":
            self.profile = json.loads(self.profile_path.read_text())
            self.profile["worker_oracle"] = verify_child(self.process.pid)
        value["runtime_profile"] = self.profile
        self.events.emit("runtime-launch-profile", profile=self.profile)
        return value

    def call(self, op, args=None, timeout=60):
        if timeout is None and op != 'prompt':
            raise ValueError('only an active prompt may omit its task deadline')
        identity = uuid.uuid4().hex
        target = queue.Queue()
        with self.lock:
            if self.failure:
                raise WorkerError(self.failure)
            self.responses[identity] = target
            self.process.stdin.write(json.dumps(dict(id=identity, op=op, args=args or {})) + "\n")
            self.process.stdin.flush()
        try:
            response = target.get(timeout=timeout)
            if not response.get("ok"):
                raise WorkerError(str(response.get("error")))
            return response.get("result")
        except queue.Empty as exc:
            raise TimeoutError("worker command deadline: " + op) from exc
        finally:
            with self.lock:
                self.responses.pop(identity, None)

    def close(self):
        if self.process.poll() is None:
            try:
                self.call("abort", timeout=5)
                self.call("shutdown", timeout=5)
                self.process.wait(timeout=5)
            except Exception:
                # This process group was created solely for this trial.
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait(timeout=10)
        self.reader.join(timeout=2)
        if self.stderr_reader is not None:
            self.stderr_reader.join(timeout=5)
        if not self.debug_logging:
            self.events.emit('worker-process-exit', returncode=self.process.returncode)
        self.stderr.close()
        summary = self.resources.stop()
        summary["process_role"] = self.resource_role
        atomic_json(self.resource_path, summary)
        self.events.emit("resource-summary", summary=summary)

    def rebind_resources(self, epoch):
        # CRIU may preserve namespace PID but assigns a new kernel starttime.
        # Keep the old sampling window, then explicitly bind a fresh identity.
        summary = self.resources.stop()
        summary["process_role"] = self.resource_role
        atomic_json(self.resource_path.with_name("resources-before-epoch-" + epoch + ".json"), summary)
        self.events.emit("resource-rebound", prior_summary=summary, recovery_epoch=epoch)
        self.resources = self._start_resources()
        if self.profile["name"] == "linux-criu":
            self.profile["worker_oracle_after_recovery"] = verify_child(self.process.pid)
            self.events.emit("runtime-launch-profile-restored", profile=self.profile)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
