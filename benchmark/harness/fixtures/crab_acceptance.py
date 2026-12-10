"""Privileged real CRAB acceptance at a declared active Goal progress point."""
from __future__ import annotations

import json
from pathlib import Path
from methods.crab_recovery import require_same_process_incarnation
import threading
import time
import uuid

from events import EventLog, atomic_json
from fixtures.scripted_provider import ScriptedProvider, goal_script
from methods.crab import Crab
from process_profile import descriptor
from fixtures.native_gate import log_paths, offsets, latest_armed, collect as collect_gate
from evidence import bind_sources, finish_export




def acceptance(root, output, config, policy="manual", runtime_profile="native"):
    output = Path(output).resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    identity = dict(runId=uuid.uuid4().hex, trialId=uuid.uuid4().hex, attemptId=1,
                    recoveryEpoch=0, controlEpoch=0)
    events = EventLog(output / "events.jsonl", identity)
    result = dict(system="crab", policy=policy, status="failed", paid_model=False,
                  runtime_profile=descriptor(runtime_profile),
                  evidence_directory=str(output), native_toolchain=config.get("native_toolchain"),
                  native_recovery_qualified=False, runtime_artifact_id=config.get("runtime_artifact_id"),
                  runtime_manifest_sha256=config.get("runtime_manifest_sha256"),
                  image_id=config.get("image"), engine_config_sha256=config.get("engine_config_sha256"),
                  image_recipe_sha256=config.get("image_recipe_sha256"),
                  image_requested_packages=config.get("image_requested_packages"),
                  installed_package_manifest_sha256=config.get("installed_package_manifest_sha256"))
    atomic_json(output / "manifest.json", dict(identity=identity, **result))
    bridge = None
    hold = threading.Event()
    native_logs = log_paths(config)
    native_log_starts = offsets(native_logs)
    source_binding = bind_sources(root, output)
    result["harness_sources"] = source_binding
    try:
        if runtime_profile != "linux-criu":
            raise RuntimeError("native CRAB Pi qualification requires explicit --runtime-profile linux-criu; native Node24 io_uring is unsupported by this CRIU")
        # Both policies save during a real upstream model window after the first
        # tool. The SAME original Goal remains active at that native boundary.
        steps = [dict(tool="write", arguments=dict(path="checkpoint-marker.txt", content="ORIGINAL\n")),
                 *goal_script("continuation-marker.txt", "CONTINUED\n")]
        steps[1]["hold"] = hold
        with ScriptedProvider(steps, events=events, host=config.get("fixture_bind", "127.0.0.1"),
                              max_requests=50, wall_seconds=1200) as provider:
            worker = dict(config["worker_config"])
            worker["model"] = provider.model()
            worker["identity"] = identity
            worker["runtimeProfile"] = runtime_profile
            worker["limits"] = dict(maxModelRequests=50, maxTools=30, maxTurns=30, maxContinuations=3)
            bridge = Crab(root, config["socket"], config["image"], worker, events)
            result["method_source"] = bridge.receipt
            ready = bridge.start()
            result["runtime_profile"] = ready["runtime_profile"]
            events.emit("fixture-worker-ready", ready=ready)
            objective = ("Original native CRAB fixture " + identity["trialId"] +
                         ": first write checkpoint-marker.txt containing ORIGINAL, then write continuation-marker.txt containing CONTINUED.")
            bridge.call("goal.create", dict(objective=objective))
            receipt = None
            if policy in ("auto", "manual"):
                pending = {}
                def initial_prompt():
                    try:
                        pending["result"] = bridge.call("prompt", dict(text=objective), timeout=480)
                    except Exception as exc:
                        pending["error"] = str(exc)
                prompt_thread = threading.Thread(target=initial_prompt, daemon=True)
                prompt_thread.start()
                deadline = time.monotonic() + 120
                while time.monotonic() < deadline and len(provider.requests) < 2:
                    if "error" in pending:
                        raise RuntimeError(pending["error"])
                    time.sleep(.1)
                if len(provider.requests) < 2:
                    raise TimeoutError("Pi did not reach second real request after writing original artifact")
                boundary_session = bridge.call("session.info")
                if policy == "manual":
                    receipt = bridge.checkpoint()
                else:
                    # Original native scheduling is the sole automatic save
                    # owner. Holding upstream creates a measurable model window.
                    held_request = latest_armed(native_logs, native_log_starts, str(bridge.sandbox.sandbox_id))
                    atomic_json(output / "native-held-request.json", held_request)
                    deadline = time.monotonic() + 330
                    while time.monotonic() < deadline:
                        checkpoints = bridge.sandbox.checkpoints.list()
                        for checkpoint in reversed(checkpoints):
                            manifest_path = bridge.engine.storage_root / "manifests" / str(bridge.sandbox.sandbox_id) / (checkpoint["checkpoint_id"] + ".json")
                            if not manifest_path.is_file():
                                continue
                            metadata = json.loads(manifest_path.read_text()).get("metadata", {})
                            if (metadata.get("captured_request_id") == held_request["request_id"] and
                                    metadata.get("captured_request_generation") == held_request["generation"] and
                                    metadata.get("reason") == "llm_request_window_available"):
                                receipt = bridge.receipt_for(checkpoint["checkpoint_id"], "native-request-inspector-scheduler")
                                break
                        if receipt:
                            break
                        time.sleep(.2)
                if receipt is None:
                    raise RuntimeError("native scheduler did not publish the post-tool request-boundary checkpoint")
                atomic_json(output / "session-native-boundary.json", boundary_session)
                hold.set()
                prompt_thread.join(timeout=480)
                if prompt_thread.is_alive() or "error" in pending:
                    raise RuntimeError("initial native prompt failed to settle: " + pending.get("error", "deadline"))
                initial = pending["result"]
            else:
                initial = bridge.call("prompt", dict(text=objective))
            if not initial.get("settled"):
                raise RuntimeError("initial Pi phase did not settle after native boundary capture")
            original_session = boundary_session
            original_goal = (original_session.get("nativeGoal") or {}).get("goal") or {}
            if objective != original_goal.get("objective") or original_goal.get("status") != "active":
                raise RuntimeError("original active Goal identity is missing at checkpoint phase")
            marker = worker["cwd"].rstrip("/") + "/checkpoint-marker.txt"
            continuation_path = worker["cwd"].rstrip("/") + "/continuation-marker.txt"
            extra = worker["cwd"].rstrip("/") + "/after-checkpoint-only.txt"
            if bridge.sandbox.files.read(marker) != "ORIGINAL\n":
                raise RuntimeError("Pi did not execute actual first write tool")
            atomic_json(output / "checkpoint.json", receipt)
            result["recovery_scope"] = receipt["scope"]
            if receipt["scope"] != "filesystem+process":
                raise RuntimeError("native point is filesystem-only; full Pi process/session recovery is unqualified at this boundary")
            bridge.sandbox.files.write(marker, "CORRUPTED\n")
            bridge.sandbox.files.write(extra, "must disappear\n")
            # Prevent restored in-flight fixture traffic from consuming a new
            # script before the explicit stop/rebind handshake. This external
            # admission gate and its monotonic ledger are outside restored state.
            provider.reset([])
            bridge.restore(receipt)
            bridge.call("abort", dict(reason="recovery_refence"), timeout=60)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                settled = bridge.call("wait.settled", timeout=max(1, deadline - time.monotonic()))
                if settled.get("settled") and bridge.call("session.info", timeout=10).get("settled"):
                    break
                time.sleep(.05)
            else:
                raise TimeoutError("restored Pi failed to settle after abort before rebind/resume")
            identity["recoveryEpoch"] = bridge.epoch
            identity["controlEpoch"] += 1
            external = dict(initial["ledger"])
            external["requests"] = max(external["requests"], provider.summary()["requests"])
            external["tokens"] = max(external["tokens"], provider.summary()["tokens"])
            bridge.call("control.rebind", dict(identity=identity, ledger=external, limits=worker["limits"], restoreHold=True))
            if bridge.sandbox.files.read(marker) != "ORIGINAL\n":
                raise RuntimeError("native checkpoint failed independent ORIGINAL bytes oracle")
            if bridge.sandbox.commands.run(argv=["test", "!", "-e", extra]).returncode != 0:
                raise RuntimeError("native restore retained post-checkpoint-only artifact")
            restored_session = bridge.call("session.info", timeout=60)
            process_incarnation = require_same_process_incarnation(original_session, restored_session)
            restored_goal = (restored_session.get("nativeGoal") or {}).get("goal") or {}
            if (restored_session.get("id") != original_session.get("id") or
                    restored_goal.get("goalId") != original_goal.get("goalId") or
                    restored_goal.get("objective") != objective or restored_goal.get("status") not in ("active", "paused")):
                raise RuntimeError("native process restore did not preserve the original session/Goal for resume")
            atomic_json(output / "session-original.json", original_session)
            atomic_json(output / "session-restored.json", restored_session)
            provider.reset(goal_script("continuation-marker.txt", "CONTINUED\n"))
            # Explicit recovery resume uses the extension's documented public
            # command. An abort handshake can legitimately pause native Goal.
            resume_text = "/goal resume" if restored_goal.get("status") == "paused" else "Continue the SAME original active Goal and finish its remaining second requirement."
            continuation = bridge.call("prompt", dict(text=resume_text, resumeRestored=True))
            final_goal = (continuation.get("nativeGoal") or {}).get("goal") or {}
            if (not continuation.get("settled") or bridge.sandbox.files.read(continuation_path) != "CONTINUED\n" or
                    final_goal.get("goalId") != original_goal.get("goalId") or final_goal.get("status") != "complete"):
                raise RuntimeError("native restore did not permit real HTTP/tool continuation to complete the SAME original Goal")
            if bridge.sandbox.files.read(marker) != "ORIGINAL\n":
                raise RuntimeError("continuation damaged restored original artifact")
            final_session = bridge.call("session.info")
            require_same_process_incarnation(original_session, final_session)
            atomic_json(output / "session-final.json", final_session)
            if policy == "auto":
                gate = collect_gate(native_logs, native_log_starts, str(bridge.sandbox.sandbox_id), receipt["native_manifest"])
                atomic_json(output / "native-gate-debug.json", gate)
                result["native_response_gate"] = gate
                if not gate["qualified"]:
                    raise RuntimeError(gate["error"])
            events.emit("continuation-verified", policy=policy, scope=receipt["scope"],
                        http_requests=len(provider.requests), epoch=bridge.epoch)
            result.update(status="passed", native_recovery_qualified=True,
                          http_requests=len(provider.requests), recovery_epoch=bridge.epoch,
                          worker_incarnation=process_incarnation,
                          native_goal_id=final_goal["goalId"], native_session_ledger=final_session.get("ledger"),
                          outer_ledger=dict(provider.summary(), counter_scope="external HTTP fixture admission, never restored"),
                          qualification="zero-paid mechanism only; live external admission/reconnect not qualified")
    except Exception as exc:
        result["error"] = str(exc)
        events.emit("fixture-error", error=str(exc))
        if bridge:
            try:
                bridge.failure_diagnostics()
            except Exception as diagnostic_error:
                result["diagnostic_error"] = str(diagnostic_error)
    finally:
        hold.set()
        if bridge:
            try:
                bridge.close()
                for name in ("worker-events.jsonl", "worker-stderr.log", "resources.json", "controller.log"):
                    try:
                        source = bridge.control / name
                        if source.is_file():
                            (output / name).write_bytes(source.read_bytes())
                    except Exception:
                        pass
                telemetry = Path(config.get("telemetry", ""))
                if telemetry.is_file():
                    (output / "native-telemetry.jsonl").write_bytes(telemetry.read_bytes())
                for index, path in enumerate(native_logs):
                    if path.is_file():
                        with path.open("rb") as stream:
                            stream.seek(native_log_starts[str(path)])
                            data = stream.read(max(0, path.stat().st_size - native_log_starts[str(path)]))
                        (output / ("native-sdk-debug-" + str(index) + ".log")).write_bytes(data)
            except Exception as exc:
                result.update(status="cleanup_error", cleanup_error=str(exc))
        atomic_json(output / "result.json", result)
        try:
            result["evidence_export"] = finish_export(output,
                dict(artifact_id=config.get("runtime_artifact_id"), manifest_sha256=config.get("runtime_manifest_sha256")),
                dict(crab=result.get("method_source", {})), source_binding)
        except Exception as exc:
            result["evidence_export_error"] = str(exc)
        atomic_json(output / "result.json", result)
        atomic_json(output / "status.json", result)
        atomic_json(output / "manifest.json", dict(identity=identity, **result))
    return result
