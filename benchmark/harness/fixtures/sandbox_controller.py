#!/usr/bin/env python3
"""Rootfs-resident control mailbox, reconnectable after native process restore.

The worker and Python controller remain real sandbox processes. Host control
uses new unique mailbox filenames each epoch; no host pipe is restored or
treated as authoritative session state.
"""
import json
import os
from pathlib import Path
import sys
import time
import threading
import hashlib

from events import EventLog, atomic_json
from worker_client import WorkerClient


def admitted_epoch(control, current, incoming, op):
    authority = json.loads((Path(control) / "epoch.json").read_text()).get("epoch", 0)
    readonly = {"ready", "session.info", "goal.get", "wait.settled", "shutdown"}
    if (incoming != authority or incoming < current or
            (incoming > current and op not in readonly | {"abort", "control.rebind"})):
        raise RuntimeError("stale or unbound recovery control epoch")
    # An abort only drains old work. A read only observes. Neither rebinds
    # the worker's identity/admission ledger to the current external owner.
    return incoming if op == "control.rebind" else current


def controller_process(worker_pid):
    raw = Path('/proc/self/stat').read_text()
    fields = raw[raw.rindex(')') + 1:].split()
    return dict(pid=os.getpid(), ppid=os.getppid(), start_ticks=int(fields[19]), worker_pid=worker_pid,
                launch='public SDK double-fork; no worker restart on restore')


DEBUG_LOGGING = False


def main():
    global DEBUG_LOGGING
    root = Path(sys.argv[1])
    config_path = root / "worker-config.json"
    config = json.loads(config_path.read_text())
    DEBUG_LOGGING = config.get("debugLogging", False)
    evaluation_execution = config.pop('evaluation_execution', None)
    controller_python = config.pop('controllerPython', None)
    if controller_python is not None:
        from worker_client import control_python_argv
        control_python_argv(controller_python, sys.executable)
        if (sys.executable != controller_python['executable'] or not sys.flags.no_site or not sys.flags.dont_write_bytecode or
                hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest() != controller_python['sha256']):
            raise RuntimeError('control Python actual interpreter/flags/hash differ')
    transport = None
    if config.get("transportSocket"):
        from transport import Relay
        transport = Relay.container(config.pop("transportSocket"))
        config["model"] = dict(config["model"], baseUrl=transport.base_url)
    control = Path(config.pop("controlDir", str(root)))
    control.mkdir(exist_ok=True)
    deadline = time.monotonic() + 5
    while os.getppid() != 1 and time.monotonic() < deadline:
        time.sleep(.01)
    if os.getppid() != 1:
        raise RuntimeError("native controller requires detached sandbox PID1 parentage")
    # CRIU must not inherit the host runc-exec capture pipe as an external
    # unrecoverable handle. All controller I/O belongs to restored rootfs.
    null = os.open("/dev/null", os.O_RDONLY)
    os.dup2(null, 0)
    os.close(null)
    # Long-lived stdio files must roll back with the rootfs. A mutable host-bind
    # log can change size after save and fail CRIU file metadata validation.
    log = os.open(str(root / "controller.log"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.dup2(log, 1)
    os.dup2(log, 2)
    os.close(log)
    events = EventLog(control / "worker-events.jsonl", config.get("identity", {}), debug_logging=config.get("debugLogging", False))
    command = config.pop("worker_command")
    # The input payload may be a read-only bind. Keep normalized worker state
    # in this same restored rootfs directory, separate from that immutable input.
    runtime_config_path = root / "worker-runtime-config.json"
    atomic_json(runtime_config_path, config)
    inbox, outbox = control / "inbox", control / "outbox"
    inbox.mkdir(exist_ok=True)
    outbox.mkdir(exist_ok=True)
    completed = set()
    shutdown = threading.Event()
    epoch = 0
    epoch_lock = threading.Lock()
    with WorkerClient(command, runtime_config_path, events, root / "worker-stderr.log", controller_python=controller_python,
                      **({"evaluation_execution": evaluation_execution} if evaluation_execution else {})) as worker:
        ready = worker.await_ready()
        ready["controller_process"] = controller_process(worker.process.pid)
        if controller_python is not None:
            ready['controller_process']['control_python'] = dict(controller_python, no_site=bool(sys.flags.no_site),
                no_bytecode=bool(sys.flags.dont_write_bytecode), actual_executable=sys.executable)
        atomic_json(control / "ready.json", ready)
        def execute(path, request):
            nonlocal epoch
            try:
                with epoch_lock:
                    proposed_epoch = admitted_epoch(control, epoch, request["epoch"], request["op"])
                result = worker.call(request["op"], request.get("args"), timeout=request.get("timeout", 180))
                if request["op"] == "control.rebind":
                    with epoch_lock:
                        epoch = proposed_epoch
                    worker.rebind_resources(str(epoch))
                response = dict(ok=True, result=result, epoch=request["epoch"], id=request["id"])
                if request['op'] == 'session.info':
                    response['controller_process'] = controller_process(worker.process.pid)
            except Exception as exc:
                response = dict(ok=False, error=str(exc), epoch=request["epoch"], id=request["id"])
            authority = json.loads((control / "epoch.json").read_text()).get("epoch", 0)
            if request["epoch"] < authority:
                # A restored in-flight thread can complete an old operation.
                # Retain that late response without replacing its earlier
                # authoritative host-side result or executing any follow-up.
                events.emit("stale-control-response", request_id=request["id"],
                            request_epoch=request["epoch"], current_epoch=authority, response=response)
                atomic_json(outbox / (path.stem + ".stale-epoch-" + str(authority) + ".json"), response)
                return
            atomic_json(outbox / path.name, response)
            if request["op"] == "shutdown":
                shutdown.set()

        while not shutdown.is_set():
            for path in sorted(inbox.glob("*.json")):
                if path.name in completed:
                    continue
                request = json.loads(path.read_text())
                completed.add(path.name)
                threading.Thread(target=execute, args=(path, request), daemon=True).start()
            time.sleep(.05)
    if transport:
        transport.close()


if __name__ == "__main__":
    exit_code = 0
    try:
        main()
    except BaseException as error:
        exit_code = 1
        if DEBUG_LOGGING:
            raise
        print(json.dumps(dict(event='controller-error',error_type=type(error).__name__)), file=sys.stderr)
    finally:
        try:
            atomic_json(Path("/work") / "controller-completed.json",
                        dict(exit_code=exit_code, pid=os.getpid(), timestamp_ns=time.time_ns()))
        except Exception:
            pass
