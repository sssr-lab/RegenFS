"""Real four-arm RegenFS filesystem/session recovery; no process restore claim."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import shlex
import threading
import time
import uuid

from agentsfs.driver import AgentSfsDriver, ARMS
from auditing import pi_transcript
from events import EventLog, atomic_json
from evidence import bind_sources, finish_export
from fixtures.scripted_provider import ScriptedProvider
from methods.container_worker import ContainerWorker
from process_profile import descriptor
from fixtures.agentsfs_timeline import timeline, continuation_checkpoint
from fixtures.namespace_probe import probe as namespace_probe, command as namespace_command


def layout_paths(state):
    """One shared file scenario in the existing native fixtures."""
    if not state:
        return []
    paths = [(key, value, state['managed_paths'][value]) for key, value in state['environment'].items()]
    paths += [('TMP', '/tmp', '.agentsfs-tmp/tmp'), ('VAR_TMP', '/var/tmp', '.agentsfs-tmp/var-tmp')]
    return [dict(key=key, path=path.rstrip('/') + '/pi-layout-' + key.lower(),
                 relative=relative.rstrip('/') + '/pi-layout-' + key.lower(), content='PUBLIC-LAYOUT-' + key + '\n')
            for key, path, relative in paths]


def layout_code(state, phase):
    if not state:
        return ''
    lines = ['import os,json,stat,hashlib,posixpath', 'from pathlib import Path',
             'rows=' + repr(layout_paths(state))]
    if phase == 'create':
        lines += ['saved={}', 'for row in rows:',
            ' p=Path(row["path"]);p.parent.mkdir(parents=True,exist_ok=True);p.write_text(row["content"]);p.chmod(0o640)',
            ' s=p.stat();saved[row["key"]]=[s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),hashlib.sha256(p.read_bytes()).hexdigest()]',
            'Path("fixture-layout-metadata.json").write_text(json.dumps(saved,sort_keys=True))']
        lines += ['Path("fixture-layout-paths.json").write_text(json.dumps([str(Path(row["relative"])) for row in rows]))']
    elif phase == 'verify':
        lines += ['saved=json.loads(Path("fixture-layout-metadata.json").read_text())', 'for row in rows:',
            ' p=Path(row["path"]);s=p.stat();assert p.read_text()==row["content"]',
            ' assert [s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),hashlib.sha256(p.read_bytes()).hexdigest()]==saved[row["key"]]',
            'for alias,relative in ' + repr({row['path']: row['relative'] for row in state['roots']}) + '.items():',
            ' target=' + repr(state['workdir'] + '/') + '+relative;literal=os.readlink(alias)',
            ' assert literal in (target,posixpath.relpath(target.lstrip("/"),posixpath.dirname(alias.lstrip("/")) or "."))',
            'Path("fixture-layout-continued").write_text("NEW TOOL AFTER RESTORE\\n")']
    else:
        raise ValueError('unknown layout fixture phase')
    return '\n'.join(lines)


def layout_command(state, phase):
    return 'python3 -c ' + shlex.quote(layout_code(state, phase))


def damage_layout(workspace, state):
    for row in layout_paths(state):
        path = Path(workspace) / row['relative']
        path.write_text('DAMAGED AFTER CHECKPOINT\n'); path.chmod(0o600)


def require_original_goal(before, after, *, status):
    original = (before.get("nativeGoal") or {}).get("goal") or {}
    restored = (after.get("nativeGoal") or {}).get("goal") or {}
    if (before.get("id") != after.get("id") or not original.get("goalId") or
            original.get("goalId") != restored.get("goalId") or original.get("objective") != restored.get("objective") or
            restored.get("status") not in status):
        raise RuntimeError("RegenFS paired public session did not retain the same original Goal/session")
    return restored


def tree_oracle(root, workspace):
    path = Path(root) / "baseline/harness/common.py"
    spec = importlib.util.spec_from_file_location("agentsfs_original_tree_oracle", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.oracle(workspace)


def selective_routes(routes, artifact, arm):
    selected = [route for route in routes if route.get("operation") == "add" and
                (route.get("path") == artifact or route.get("scope") == "subtree" and
                 artifact.startswith(str(route.get("path")) + "/"))]
    required = arm in ("base", "opt")
    return dict(required=required, artifact=artifact, selected_add_routes=selected,
                actual_target_routes=routes, selection_qualified=bool(selected) if required else not any(
                    route.get("operation") == "add" for route in routes),
                authority="actual selected native generation committed_routes; no inferred command classification")


def actual_spill(events_path):
    for line in reversed(Path(events_path).read_text().splitlines()):
        outer = json.loads(line)
        if outer.get("event") != "agentsfs-worker":
            continue
        row = outer.get("raw", {})
        frame = row.get("native", {}) if row.get("event") == "pi-worker" else {}
        native = frame.get("native", {})
        details = (native.get("result") or {}).get("details") or {}
        if (frame.get("event") == "sdk" and native.get("type") == "tool_execution_end" and
                native.get("toolName") == "bash" and details.get("truncation", {}).get("truncated") is True and
                isinstance(details.get("fullOutputPath"), str)):
            path = Path(details["fullOutputPath"])
            if path.parent != Path("/tmp"):
                raise RuntimeError("actual Pi Bash spill escaped the declared /tmp alias")
            return dict(path=str(path), source_event_sha256=hashlib.sha256(line.encode()).hexdigest())
    raise RuntimeError("actual Pi Bash did not expose its native truncated-output spill receipt")


def acceptance(root, runtime, output, config, arm, runtime_profile="native"):
    if arm not in ARMS:
        raise ValueError("unknown RegenFS arm")
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    identity = dict(runId=uuid.uuid4().hex, trialId=uuid.uuid4().hex, attemptId=1, recoveryEpoch=0, controlEpoch=0)
    events = EventLog(output / "events.jsonl", identity)
    result = dict(system="agentsfs", arm=arm, status="failed", paid_model=False, native_recovery_qualified=False,
                  image_id=config["image"],
                  runtime_artifact_id=runtime["artifact_id"], runtime_manifest_sha256=runtime["manifest_sha256"],
                  runtime_profile=descriptor(runtime_profile), recovery_scope="filesystem+paired-Pi-session; new worker incarnation",
                  native_setup=config.get("native_setup"),
                  evidence_directory=str(output))
    binding = bind_sources(root, output)
    result["harness_sources"] = binding
    atomic_json(output / "manifest.json", dict(identity=identity, **result))
    driver, worker = None, None
    boundary = threading.Event()
    source = output / "source"
    source.mkdir()
    (source / "required").mkdir()
    (source / "source.c").write_text("int fixture_value(void) { return 42; }\n")
    command = "mkdir -p build/native-compiled && gcc -c source.c -o build/native-compiled/generated.o"
    temporary_namespace = None
    spill_body = ("PI-NATIVE-SPILL-PAYLOAD\n" * 10000).encode()
    var_payload = b"PI-VAR-TMP-PERSISTENT\n"
    steps = [
        dict(tool="write", arguments=dict(path="checkpoint-marker.txt", content="INITIAL\n")),
        dict(tool="read", arguments=dict(path="checkpoint-marker.txt")),
        dict(tool="edit", arguments=dict(path="checkpoint-marker.txt", edits=[dict(oldText="INITIAL", newText="ORIGINAL")])),
        dict(tool="write", arguments=dict(path="required/state.txt", content="REQUIRED\n")),
        dict(tool="bash", arguments=dict(command=command)),
        dict(text="The first phase is ready.", hold=boundary, disconnect=True),
    ]
    if config.get("temporary_state_profile"):
        from temporary_state import helpers, sandbox, prepare_spec
        declared = prepare_spec(root, dict(config, workdir="/app"), output / "unused-temporary-preparation")
        temporary_namespace = sandbox(declared)
        result["temporary_state_profile"] = declared["temporary_state_profile"]
        result['task_state'] = declared.get('task_state')
        spill_command = "python3 -c " + shlex.quote("from pathlib import Path;import sys;"
            "Path('/var/tmp/pi-fixture-state.txt').write_bytes(" + repr(var_payload) + ");"
            "sys.stdout.write('PI-NATIVE-SPILL-PAYLOAD\\n'*10000)")
        if declared.get('task_state'):
            spill_command += ' && ' + layout_command(declared['task_state'], 'create')
        steps.insert(-2, dict(tool="bash", arguments=dict(command=spill_command)))
    from resource_collection import TrialResources
    resources = TrialResources(root, output, events, method='agentsfs')
    resources.begin_window('prepare', roles=['combined_host_harness', 'native_controller'])
    try:
        driver = AgentSfsDriver(root, output / "native", arm, image_id=config["image"], container_workspace="/app",
                               timeout=config.get("timeout", 300), required_persistent_paths=["required", *(
                                   [temporary_namespace["temporary_state_profile"]["backing_root"]] if temporary_namespace else [])],
                               approved_regenerable_paths=["build"] if arm in ("base", "opt") else [], tool_paths=config.get("tools"),
                               emit=lambda name, **data: events.emit(name, **data))
        # As the runner: the task-state seed is the method's base, not its first change.
        seeded = helpers(root).prepare_temporary_workspace(
            source, temporary_namespace, seed_archive=declared.get('task_state_seed_archive')) if temporary_namespace else None
        workspace = Path(driver.prepare(source))
        resources.bind_driver(driver)
        if temporary_namespace:
            result['managed_workspace'] = helpers(root).verify_seeded_workspace(workspace, temporary_namespace, seeded)
        result["native_policy"] = driver.adapter.effective_policy
        resources.end_window('prepare')
        with ScriptedProvider(steps, events=events, max_requests=40, wall_seconds=1200) as provider:
            objective = ("Original RegenFS fixture " + identity["trialId"] + ": preserve checkpoint-marker.txt ORIGINAL and "
                         "required/state.txt REQUIRED, compile source.c to build/native-compiled/generated.o, then write continuation-marker.txt CONTINUED and finish.")
            if temporary_namespace:
                objective += " Preserve the real Pi Bash overflow file and /var/tmp/pi-fixture-state.txt, then read both from a real Bash tool after recovery."
            config_worker = dict(cwd="/app", model=provider.model(), identity=identity, runtimeProfile=runtime_profile,
                                 methodToolFactory="/opt/agentsfs-pi/agentsfs/pi-extension.ts",
                                 limits=dict(maxModelRequests=40, maxTools=40, maxTurns=40, maxContinuations=3))
            def launch(epoch, session_source=None):
                execution_key = driver.allocate_execution_key()
                instance = ContainerWorker(root, runtime, output / ("container-" + str(epoch)), config["image"],
                    config_worker, events, driver.bind_mounts(), declared.get('environment', {}) if temporary_namespace else {}, epoch=epoch, session_source=session_source,
                    native_identity=dict(run_id=driver.adapter.run_id, session_key=execution_key),
                    temporary_namespace=temporary_namespace, collect_resources=True)
                try:
                    ready = instance.start(driver.bridge_config(instance.name))
                    result["runtime_profile"] = ready["runtime_profile"]
                    return instance
                except Exception:
                    instance.close()
                    raise
            worker = launch(0)
            worker.call("goal.create", dict(objective=objective))
            pending = {}
            def initial_prompt():
                try:
                    pending["result"] = worker.call("prompt", dict(text=objective), timeout=300)
                except Exception as exc:
                    pending["error"] = str(exc)
            initial_thread = threading.Thread(target=initial_prompt, daemon=True)
            resources.begin_window('execution', roles=['combined_host_harness', 'task'], key='initial-tools')
            initial_thread.start()
            deadline = time.monotonic() + 240
            while len(provider.requests) < len(steps) and time.monotonic() < deadline:
                if "error" in pending:
                    raise RuntimeError(pending["error"])
                if "result" in pending:
                    atomic_json(output / "initial-phase-return.json", pending["result"])
                    early = pending["result"]
                    raise RuntimeError("RegenFS initial prompt returned before the declared recovery window; "
                                       "requests=" + str(len(provider.requests)) + "; stopped=" + str(early.get("stopped")) +
                                       "; error=" + str(early.get("error")) +
                                       "; retained receipt: " + str(output / "initial-phase-return.json"))
                time.sleep(.05)
            if len(provider.requests) < len(steps):
                raise TimeoutError("RegenFS did not reach the declared post-tool recovery window")
            events.emit("declared-recovery-boundary", phase="settled tool phase; abort held next response", limits=config_worker["limits"])
            worker.call("abort", dict(reason="declared_recovery_boundary"), timeout=60)
            initial_thread.join(timeout=30)
            if initial_thread.is_alive() or "error" in pending:
                raise RuntimeError("initial phase did not settle at explicit recovery boundary: " + pending.get("error", "deadline"))
            initial = pending["result"]
            resources.end_window('execution', key='initial-tools')
            if not initial.get("settled"):
                raise RuntimeError("RegenFS initial phase is not settled")
            if not worker.call("wait.settled", timeout=30).get("settled"):
                raise RuntimeError("RegenFS declared boundary is not idle after abort")
            if provider.summary()["requests"] < len(steps):
                raise RuntimeError("declared canceled request is missing from the external admission ledger")
            result["declared_recovery_boundary"] = dict(limits=config_worker["limits"],
                external_requests=provider.summary()["requests"], worker_ledger=initial["ledger"],
                mechanism="public abort of declared held response; no hard ceiling changed")
            boundary.set()
            before = worker.call("session.info")
            worker.validate_temporary()
            spill = None
            if temporary_namespace:
                worker.drain_events()
                spill = actual_spill(events.path)
                backing = workspace / temporary_namespace["temporary_state_profile"]["backing_root"]
                spill_file = backing / "tmp" / Path(spill["path"]).name
                if spill_file.read_bytes() != spill_body or (backing / "var-tmp/pi-fixture-state.txt").read_bytes() != var_payload:
                    raise RuntimeError("native Pi spill or /var/tmp bytes differ before the saved point")
                spill.update(sha256=hashlib.sha256(spill_body).hexdigest(), bytes=len(spill_body),
                             var_tmp_sha256=hashlib.sha256(var_payload).hexdigest(), preserved_after_restore=False)
                atomic_json(output / "temporary-spill-proof.json", spill)
            initial_goal = (before.get("nativeGoal") or {}).get("goal") or {}
            if initial_goal.get("objective") != objective or initial_goal.get("status") != "paused":
                raise RuntimeError("original unfinished native Goal did not pause at the declared recovery boundary")
            if (workspace / "checkpoint-marker.txt").read_text() != "ORIGINAL\n" or (workspace / "required/state.txt").read_text() != "REQUIRED\n":
                raise RuntimeError("actual Pi read/write/edit tools did not produce the independent expected state")
            artifact_name = "build/native-compiled/generated.o"
            artifact = workspace / artifact_name
            if not artifact.is_file() or artifact.stat().st_size == 0:
                raise RuntimeError("actual native scoped compiler tool did not produce an object file")
            point = driver.seal_recovery_point("settled-phase-one")
            expected = tree_oracle(root, workspace)
            atomic_json(output / "workspace-before-recovery.json", expected)
            namespace = dict(before=dict(host=namespace_probe(workspace, artifact_name)),
                             original_readdir_oracle_contains_artifact=artifact_name in expected["entries"],
                             scope="unmodified readdir inventory and separate fixture-declared direct-path inventory; no silent supplementation")
            object_sha256 = hashlib.sha256(artifact.read_bytes()).hexdigest()
            session_path = worker.session_path(before)
            paired = output / ("paired-" + session_path.name)
            paired.write_bytes(session_path.read_bytes())
            paired_sha = hashlib.sha256(paired.read_bytes()).hexdigest()
            pair = dict(native_point=point, pi_session_id=before["id"], pi_leaf_id=before.get("leafId"),
                        original_goal_id=initial_goal["goalId"], objective=objective,
                        session_file=paired.name, session_sha256=paired_sha,
                        source_worker_incarnation=before.get("incarnation"),
                        scope="settled public SessionManager file paired with actual completed native generation")
            atomic_json(output / "recovery-pair.json", pair)
            atomic_json(output / "session-original.json", before)
            # Read-only diagnostics share the actual container mount namespace,
            # but explicitly do NOT claim the already-drained Pi tool cgroup.
            # No extra model turn, Goal mutation or native save is introduced.
            inspection_command = namespace_command("/app", artifact_name)
            inspected_output = worker.command(["docker", "exec", worker.name, "/bin/sh", "-c", inspection_command]).stdout
            namespace["before"]["container_observer"] = dict(observation=json.loads(inspected_output),
                authority="read-only docker exec in the same owned container mount namespace",
                scope_limitation="separate PID/cgroup observer; not the original drained Pi Bash tool owner")
            atomic_json(output / "namespace-inventory-probe.json", namespace)
            result["native_point"] = point
            native_artifact = Path(point["artifact"])
            if native_artifact.is_file():
                result["native_point_artifact_sha256"] = hashlib.sha256(native_artifact.read_bytes()).hexdigest()
            result["policy_evidence"] = driver.adapter.validate_policy_evidence()
            generation_path = driver.adapter.state / "generations" / (str(point["generation"]) + ".json")
            routes = json.loads(generation_path.read_text())["committed_routes"] if arm != "persistent" else []
            selective = selective_routes(routes, artifact_name, arm)
            selective.update(generation=point["generation"], before_sha256=object_sha256,
                             compiler_command=command, birth_profile="build subtree absent from original source; created within real scoped Bash")
            result["selective_history_proof"] = selective
            atomic_json(output / "selective-history-proof.json", selective)
            inspected = worker.inspect()
            atomic_json(output / "container-original.json", {key: inspected[key] for key in ("Id", "Name", "Image", "Mounts", "State")})
            worker.close()
            worker = None
            (workspace / "checkpoint-marker.txt").write_text("CORRUPTED\n")
            (workspace / "required/state.txt").write_text("CORRUPTED\n")
            (workspace / "after-checkpoint-only.txt").write_text("must disappear\n")
            if spill:
                spill_file.write_bytes(b"CORRUPTED SPILL\n")
                (backing / "var-tmp/pi-fixture-state.txt").write_bytes(b"CORRUPTED VAR TMP\n")
                damage_layout(workspace, declared.get('task_state'))
            restore = driver.restore("settled-phase-one")
            restarted = driver.restart_after_restore()
            restored_at = time.monotonic_ns()
            atomic_json(output / "native-restore.json", dict(restore=restore, restarted=restarted))
            if (workspace / "checkpoint-marker.txt").read_text() != "ORIGINAL\n" or (workspace / "required/state.txt").read_text() != "REQUIRED\n" or (workspace / "after-checkpoint-only.txt").exists():
                raise RuntimeError("native RegenFS restore failed independent saved-state/required-path oracle")
            if spill and (spill_file.read_bytes() != spill_body or (backing / "var-tmp/pi-fixture-state.txt").read_bytes() != var_payload):
                raise RuntimeError("native restore did not roll back the corrupted Pi overflow and /var/tmp payloads")
            actual = tree_oracle(root, workspace)
            namespace["after_restore"] = dict(host=namespace_probe(workspace, artifact_name),
                original_readdir_oracle_contains_artifact=artifact_name in actual["entries"])
            namespace["declared_artifact_inventory"] = dict(before=namespace["before"]["host"]["direct_lookup"],
                                                            after=namespace["after_restore"]["host"]["direct_lookup"])
            namespace["readdir_inventory_complete_for_declared_artifact"] = bool(
                namespace["original_readdir_oracle_contains_artifact"] and
                not namespace["before"]["host"]["listing_lookup_disagree"] and
                not namespace["before"]["container_observer"]["observation"]["listing_lookup_disagree"])
            atomic_json(output / "namespace-inventory-probe.json", namespace)
            result["namespace_inventory_probe"] = namespace
            result["recovery_oracle_scope"] = ("declared-artifact direct inventory plus required-path/readdir inventory; "
                "native listing mismatch retained as a separate limitation" if not namespace["readdir_inventory_complete_for_declared_artifact"]
                else "complete readdir tree plus independent declared-artifact direct inventory")
            recovery_oracle = driver.adapter.recovery_oracle("settled-phase-one", expected, actual)
            atomic_json(output / "workspace-after-recovery.json", actual)
            atomic_json(output / "independent-recovery-oracle.json", recovery_oracle)
            result["independent_recovery_oracle"] = recovery_oracle
            if not recovery_oracle["passed"]:
                raise RuntimeError("native full-tree content/mode/required-path or approved-omission routing oracle failed")
            result["omittable_artifact_after_restore"] = "present" if artifact.exists() else "omitted"
            selective["omitted_after_restore"] = not artifact.exists()
            selective["omission_qualified"] = selective["omitted_after_restore"] if selective["required"] else artifact.is_file()
            atomic_json(output / "selective-history-proof.json", selective)
            if not selective["required"] and not artifact.is_file():
                raise RuntimeError("persistent/observe native recovery omitted an artifact despite having no ADD authority")
            if hashlib.sha256(paired.read_bytes()).hexdigest() != paired_sha:
                raise RuntimeError("authoritative paired session changed before public reopen")
            identity["recoveryEpoch"] = 1
            identity["controlEpoch"] += 1
            events.identity.update(identity)
            external = dict(initial["ledger"])
            external["requests"] = max(external["requests"], provider.summary()["requests"])
            external["tokens"] = max(external["tokens"], provider.summary()["tokens"])
            config_worker.update(identity=dict(identity), ledger=external,
                                 limits=dict(maxModelRequests=40, maxTools=40, maxTurns=40, maxContinuations=3))
            worker = launch(1, paired)
            inspected_output = worker.command(["docker", "exec", worker.name, "/bin/sh", "-c", inspection_command]).stdout
            namespace["after_restore"]["container_observer"] = dict(observation=json.loads(inspected_output),
                authority="read-only docker exec in the restored task container mount namespace",
                scope_limitation="new container/PID/cgroup observer; no claim of original process/tool-owner restoration")
            atomic_json(output / "namespace-inventory-probe.json", namespace)
            identity["controlEpoch"] += 1
            worker.call("control.rebind", dict(identity=identity, ledger=external, limits=config_worker["limits"]))
            restored = worker.call("session.info")
            require_original_goal(before, restored, status={"paused"})
            if restored.get("incarnation") == before.get("incarnation"):
                raise RuntimeError("RegenFS session recovery unexpectedly claims the old process incarnation")
            atomic_json(output / "session-restored.json", restored)
            continuation = [
                dict(tool="bash", arguments=dict(command=command)),
                dict(tool="write", arguments=dict(path="continuation-marker.txt", content="CONTINUED\n")),
                dict(tool="update_goal", arguments=dict(status="complete")),
                dict(text="The same restored original Goal is complete."),
            ]
            if spill:
                check = "python3 -c " + shlex.quote("from pathlib import Path;import hashlib;"
                    "assert hashlib.sha256(Path(" + repr(spill["path"]) + ").read_bytes()).hexdigest()==" + repr(spill["sha256"]) + ";"
                    "assert Path('/var/tmp/pi-fixture-state.txt').read_bytes()==" + repr(var_payload))
                continuation.insert(0, dict(tool="bash", arguments=dict(command=check)))
                if declared.get('task_state'):
                    continuation[0]['arguments']['command'] = check = check + ' && ' + layout_command(declared['task_state'], 'verify')
            provider.reset(continuation)
            with resources.window('execution', roles=['combined_host_harness', 'task']):
                continued = worker.call("prompt", dict(text="/goal resume"), timeout=300)
            final = worker.call("session.info")
            final_goal = require_original_goal(before, final, status={"complete"})
            if not continued.get("settled") or (workspace / "continuation-marker.txt").read_text() != "CONTINUED\n" or not artifact.is_file():
                raise RuntimeError("actual post-restore model/tool continuation did not regenerate the object and finish")
            if hashlib.sha256(artifact.read_bytes()).hexdigest() != object_sha256:
                raise RuntimeError("real post-restore compiler produced a different object from the saved source")
            result["regenerated_object_sha256"] = object_sha256
            if spill:
                worker.validate_temporary()
                worker.drain_events()
                rows, _ = pi_transcript([json.loads(line) for line in events.path.read_text().splitlines()])
                successful_reads = [row for row in rows if row.get("event_type") == "tool_end" and
                    row.get("tool") == "bash" and row.get("arguments", {}).get("command") == check and
                    row.get("result", {}).get("details", {}).get("exitCode") == 0 and
                    row.get("result", {}).get("isError") is False]
                if not successful_reads:
                    raise RuntimeError("restored model did not actually read both saved temporary payloads successfully")
                if spill_file.read_bytes() != spill_body:
                    raise RuntimeError("same original Goal continuation lost its recovered Pi spill")
                spill.update(preserved_after_restore=True, model_tool_read_after_restore=True,
                             read_receipts=[row["source_event_sha256"] for row in successful_reads],
                             qualified=True, scope="actual Pi-native Bash overflow file plus /var/tmp payload; paired native FS/session recovery")
                atomic_json(output / "temporary-spill-proof.json", spill)
                result["temporary_spill_proof"] = spill
            selective["regenerated_sha256"] = object_sha256
            selective["regeneration_qualified"] = True
            selective["qualified"] = selective["selection_qualified"] and selective["omission_qualified"]
            atomic_json(output / "selective-history-proof.json", selective)
            # This associates the existing point using the same flush already
            # performed here; adapter.save never requests a new native save.
            subsequent = driver.seal_recovery_point('settled-phase-two')
            worker.drain_events()
            records = [json.loads(line) for line in events.path.read_text().splitlines()]
            next_checkpoint = continuation_checkpoint(point, subsequent, records, restored, final, restored_at, 1)
            result['post_restore_checkpoint'] = next_checkpoint
            atomic_json(output / 'post-restore-checkpoint.json', next_checkpoint)
            if not next_checkpoint['qualified']:
                raise RuntimeError('native continuation lacks a new completed checkpoint bound to its actual successful tool')
            schedule = timeline(driver.adapter.state / "service-events.jsonl", events.path, arm)
            atomic_json(output / "native-schedule-timeline.json", schedule)
            result["native_schedule_evidence"] = schedule
            if not schedule["qualified"]:
                raise RuntimeError("actual native save/HTTP admission timeline did not qualify the declared " + arm + " schedule")
            if (workspace / "required/state.txt").read_text() != "REQUIRED\n" or (workspace / "checkpoint-marker.txt").read_text() != "ORIGINAL\n":
                raise RuntimeError("continuation damaged native recovered required state")
            atomic_json(output / "session-final.json", final)
            atomic_json(output / "native-inspect.json", driver.adapter.inspect())
            if not selective["qualified"]:
                raise RuntimeError("native selective history did not prove actual ADD selection, matching artifact omission and same-source compiler regeneration")
            result.update(status="passed", native_recovery_qualified=True, native_goal_id=final_goal["goalId"],
                          source_worker_incarnation=before.get("incarnation"), new_worker_incarnation=final.get("incarnation"),
                          recovery_epoch=1, outer_ledger=provider.summary(), native_session_ledger=final.get("ledger"),
                          qualification="zero-paid native filesystem and paired public Pi-session mechanism; no process snapshot claim")
            if not namespace["readdir_inventory_complete_for_declared_artifact"]:
                result.update(status="partial_correctness", native_recovery_qualified=False,
                              declared_artifact_recovery_qualified=True,
                              native_behavioral_limitation="native directory enumeration omitted a directly readable fixture-declared artifact; full namespace correctness unqualified")
    except Exception as exc:
        result["error"] = str(exc)
        events.emit("fixture-error", error=str(exc))
    finally:
        resources.begin_window('cleanup', roles=['combined_host_harness', 'native_controller', 'task'])
        boundary.set()
        if worker:
            try:
                worker.close()
            except Exception as exc:
                result["container_cleanup_error"] = str(exc)
                result.update(status="cleanup_error", native_recovery_qualified=False)
        if driver:
            try:
                result["native_final_state"] = driver.adapter.inspect()
                driver.close()
            except Exception as exc:
                result["native_cleanup_error"] = str(exc)
                result.update(status="cleanup_error", native_recovery_qualified=False)
        resources.end_window('cleanup', status='failed' if result['status'] == 'cleanup_error' else 'completed')
        resources.end(status=result['status'])
        result['trial_resources'] = 'trial-resources.json'
        try:
            result["evidence_export"] = finish_export(output, runtime, {}, binding)
        except Exception as exc:
            result["evidence_export_error"] = str(exc)
        atomic_json(output / "result.json", result)
        atomic_json(output / "manifest.json", dict(identity=identity, **result))
        atomic_json(output / "status.json", result)
    return result
