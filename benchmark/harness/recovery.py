"""Native recovery acceptance uses independent state and real continuation."""
from __future__ import annotations

import json
import os
from pathlib import Path
import uuid

from events import EventLog, atomic_json
from fixtures.scripted_provider import ScriptedProvider, goal_script
from worker_client import WorkerClient
from process_profile import descriptor
from evidence import bind_sources, finish_export


def fixture_acceptance(root, runtime, output, system="nocp", build_dir=None, runtime_profile="native"):
    output = Path(output).resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    identity = dict(runId=uuid.uuid4().hex, trialId=uuid.uuid4().hex, attemptId=1, recoveryEpoch=0, controlEpoch=0)
    events = EventLog(output / "events.jsonl", identity)
    workspace = output / "fixture-source"
    workspace.mkdir()
    (workspace / "original-task.md").write_text("Write checkpoint-marker.txt containing ORIGINAL. Preserve task identity.\n")
    backend = None
    worker = None
    result = dict(system=system, status="failed", paid_model=False, native_recovery_qualified=False,
                  runtime_profile=descriptor(runtime_profile),
                  evidence_directory=str(output),
                  runtime_artifact_id=runtime["artifact_id"], runtime_manifest_sha256=runtime["manifest_sha256"])
    atomic_json(output / "manifest.json", dict(identity=identity, **result))
    source_binding = bind_sources(root, output)
    result["harness_sources"] = source_binding
    try:
        environment = os.environ.copy()
        extensions = []
        if system == "contextfs":
            from methods.contextfs import ContextFS
            backend = ContextFS(root, output, events, build_dir)
            workspace = backend.prepare(workspace)
            result.update(method_source=backend.receipt, method_build=backend.build_configuration)
            extensions = backend.worker_options()["extensions"]
            environment = backend.environment()
        elif system != "nocp":
            raise ValueError("fixture_acceptance supports nocp/contextfs; crab uses SDK sandbox acceptance")
        initial_script = [dict(tool="write", arguments=dict(path="checkpoint-marker.txt", content="ORIGINAL\n")),
                          *goal_script("continuation-marker.txt", "CONTINUED\n")]
        with ScriptedProvider(initial_script, events=events) as provider:
            config = dict(cwd=str(workspace), sessionDir=str(output / "pi-session"), model=provider.model(),
                          runtimeProfile=runtime_profile,
                          goalExtensionPath=runtime["goal_extension_path"], extensions=extensions,
                          identity=identity, limits=dict(maxModelRequests=30, maxTools=20,
                                                       maxContinuations=3, maxTurns=12))
            atomic_json(output / "worker-config.json", config)
            worker = WorkerClient(runtime["worker_command"], output / "worker-config.json", events,
                                  output / "worker-stderr.log", environment)
            ready = worker.await_ready()
            result["runtime_profile"] = ready["runtime_profile"]
            events.emit("fixture-worker-ready", ready=ready)
            original_objective = ("Native fixture task " + identity["trialId"] +
                                  ": write checkpoint-marker.txt containing ORIGINAL, then continuation-marker.txt containing CONTINUED.")
            goal = worker.call("goal.create", dict(objective=original_objective))
            initial = worker.call("prompt", dict(text=original_objective), timeout=180)
            if not initial.get("settled") or (workspace / "checkpoint-marker.txt").read_text() != "ORIGINAL\n":
                raise RuntimeError("real Pi HTTP/tool/Goal fixture did not produce its acceptance artifact")
            session = worker.call("session.info")
            atomic_json(output / "session-before-recovery.json", session)
            if original_objective not in json.dumps(session.get("nativeGoal")):
                raise RuntimeError("authoritative native Goal does not retain original task identity")
            if backend:
                receipts = backend.checkpoints(session)
                # Native post-tool turn checkpoint includes the marker. Pre-tool
                # save may precede it; selecting by trigger is explicit policy.
                candidates = [cp for cp in receipts if cp["native"].get("trigger") in ("tool", "manual")]
                if not candidates:
                    raise RuntimeError("native turn-end checkpoint unavailable; no synthetic save is added")
                chosen = candidates[0]
                atomic_json(output / "checkpoints.json", receipts)
                events.emit("recovery-point-ready", receipt=chosen)
                (workspace / "checkpoint-marker.txt").write_text("CORRUPTED\n")
                (workspace / "after-checkpoint-only.txt").write_text("must disappear\n")
                if (workspace / "checkpoint-marker.txt").read_text() != "CORRUPTED\n":
                    raise RuntimeError("fault injection did not change actual mounted workspace")
                identity["recoveryEpoch"] += 1
                identity["controlEpoch"] += 1
                events.identity.update(identity)
                events.emit("restore-started", checkpoint=chosen["native"]["commitHash"], owner="original-contextfs-pi-extension")
                # This invokes the original extension's session_before_tree and
                # session_tree hooks, including its native safety save/rollback.
                worker.call("session.navigate", dict(targetId=chosen["session_entry"]), timeout=90)
                restored = worker.call("session.info")
                atomic_json(output / "session-after-recovery.json", restored)
                if (workspace / "checkpoint-marker.txt").read_text() != "ORIGINAL\n":
                    raise RuntimeError("ContextFS restore returned without restoring actual task bytes")
                if (workspace / "after-checkpoint-only.txt").exists():
                    raise RuntimeError("ContextFS restore retained a post-checkpoint-only file")
                if original_objective not in json.dumps(restored.get("nativeGoal")):
                    raise RuntimeError("native Goal original identity was lost during tree restore")
                if restored.get("id") != session.get("id"):
                    raise RuntimeError("native session identity changed during paired tree restore")
                restored_goal = (restored.get("nativeGoal") or {}).get("goal") or {}
                original_goal = (session.get("nativeGoal") or {}).get("goal") or {}
                if restored_goal.get("goalId") != original_goal.get("goalId") or restored_goal.get("status") != "active":
                    raise RuntimeError("native tree restore did not restore the original active Goal")
                if (workspace / "continuation-marker.txt").exists():
                    raise RuntimeError("selected native checkpoint contains work from after the declared progress boundary")
                events.emit("restored", checkpoint=chosen["native"]["commitHash"],
                            scope=backend.scope, fs_oracle=True, session_oracle=True)
                result["recovery_scope"] = backend.scope
                provider.reset(goal_script("continuation-marker.txt", "CONTINUED\n"))
                worker.call("control.rebind", dict(identity=identity, ledger=initial["ledger"],
                                                   limits=config["limits"]))
                continued = worker.call("prompt", dict(text="Continue the same original active Goal; finish its remaining acceptance requirements."), timeout=180)
                if not continued.get("settled") or (workspace / "continuation-marker.txt").read_text() != "CONTINUED\n":
                    raise RuntimeError("Pi did not execute real continuation through the HTTP provider and tool")
            if (workspace / "checkpoint-marker.txt").read_text() != "ORIGINAL\n":
                raise RuntimeError("continuation changed restored original artifact")
            final_session = worker.call("session.info")
            atomic_json(output / "session-final.json", final_session)
            final_goal = (final_session.get("nativeGoal") or {}).get("goal") or {}
            first_goal = (session.get("nativeGoal") or {}).get("goal") or {}
            if final_goal.get("goalId") != first_goal.get("goalId") or final_goal.get("status") != "complete":
                raise RuntimeError("fixture did not complete the same original native Goal")
            if final_session.get("ledger", {}).get("requests") != len(provider.requests):
                raise RuntimeError("outer HTTP requests and Pi aggregate ledger differ")
            events.emit("continuation-verified", real_http_requests=len(provider.requests),
                        actual_tool_effect=True, native_recovery=bool(backend))
            result.update(status="passed", real_http_requests=len(provider.requests),
                          native_recovery_qualified=bool(backend), goal_tool_loop_qualified=True,
                          native_goal_id=final_goal.get("goalId"), outer_ledger=final_session["ledger"],
                          recovery_epoch=identity["recoveryEpoch"], feature_scope=("filesystem+Pi-session; " + backend.build_configuration["build_profile"])
                          if backend else "Pi Goal/tools, checkpoint disabled")
    except Exception as exc:
        result["error"] = str(exc)
        events.emit("fixture-error", error=str(exc))
    finally:
        if worker:
            worker.close()
        if backend:
            try:
                backend.close()
            except Exception as exc:
                result.update(status="cleanup_error", cleanup_error=str(exc))
        atomic_json(output / "result.json", result)
        try:
            result["evidence_export"] = finish_export(output, runtime,
                {system: result.get("method_source", {})}, source_binding)
        except Exception as exc:
            result["evidence_export_error"] = str(exc)
        atomic_json(output / "result.json", result)
        atomic_json(output / "status.json", result)
        atomic_json(output / "manifest.json", dict(identity=identity, **result))
    return result
