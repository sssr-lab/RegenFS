"""Public GoalAuditor controller with separate agent and verifier ledgers.

Task execution uses the declared immutable image. Native storage policy stays in
method drivers; this module never turns an FS-only method into process restore.
"""
from __future__ import annotations

from contextlib import nullcontext
import fcntl
import hashlib
import json
import os
import sys
from pathlib import Path, PurePosixPath
import shutil
import tempfile
import time
import uuid

from auditing import PiHTTPGate, PublicGoalAudit, environment_plan, build_public_evidence
from auditing import core as audit_core
from auditing.environment import HOST_GATE_TRANSPORT
from events import EventLog, atomic_json, logging_policy, metadata_fields, event_prefix, jsonl_prefix, fence_event
from goal import AGENT_SETTLE_GRACE_S, BudgetExhausted as NativeBudgetExhausted, objective
from protocol_integrity import declare_protocol, bind_worker, assess_records
from storage_guard import RowStopped, StorageGuard
from native_restore import NativeRestoreFailed
from methods.container_worker import ContainerWorker
from process_profile import descriptor
from task_preparation import component, execution_policy, load_runtime_reference, validate_native_helper_identity, execution_capability_rows
from transport import Relay
from temporary_state import scorer_options, sandbox
from verification import hash_document, official_score, official_score_policy


class PublicEvents:
    def __init__(self, events, environment):
        self.events, self.environment = events, environment
        self.identity, self.path = events.identity, events.path

    def emit(self, event, **fields):
        return self.events.emit(event, **self.environment.redact(fields if self.events.debug_logging else metadata_fields(fields)))


def _jsonl_records(raw):
    """LF frames only; Unicode line separators remain JSON string payload."""
    lines = raw.split(b'\n') if raw else []
    if lines and lines[-1] == b'':
        lines.pop()
    return [json.loads(line.decode('utf-8')) for line in lines]


def policy_specification(spec, budget):
    """Keep original OUTPUT admission units separate from Pi TOTAL observations."""
    model = dict(spec["model"])
    if model.get("api", "openai-completions") != "openai-completions":
        raise NotImplementedError("shared external admission currently qualifies native ChatCompletions only")
    cap = model.get("maxTokens", model.get("max_output_tokens"))
    total = spec.get("max_total_output_tokens")
    if type(cap) is not int or cap <= 0 or (total is not None and (type(total) is not int or total <= 0)):
        raise ValueError("audited runner requires a positive model output cap and optional positive aggregate OUTPUT")
    policy = dict(spec, model=dict(model, key_env=model.get("apiKeyEnv", model.get("key_env", "OPENAI_API_KEY")),
                                  max_output_tokens=cap))
    ceilings = [value for value in (spec.get("max_model_requests"), budget.max_requests) if value is not None]
    policy["max_model_requests"] = min(ceilings) if ceilings else None
    return policy, cap, total


def disabled_verifier_ledger():
    """The verifier ledger of a Goal row whose verifier is disabled: no assessment, request or output."""
    return dict(verifier="disabled", audit_calls=0, max_rounds=0, issued_requests=0,
                charged_budget_output_tokens=0, inflight_reserved_output_tokens=0, settlement_complete=True)


# Pi's controlled stops on the agent's budget: the attempt ends budget_exhausted.
BUDGET_STOPS = ("deadline", "max_model_requests", "max_tokens", "usage_unknown_with_token_limit", "max_tools", "max_turns")


# The method's own failed save that ends its row:
# its kind -> (why the row stopped, why it was not graded).
CHECKPOINT_FAILURE_REASONS = dict(
    refused=("the method refused a checkpoint", "the method's own checkpoint refused"),
    exceeded_bound=("the method's own save exceeded the framework's bound on it",
                    "the method's own save exceeded the framework's bound on it"))


def checkpoint_failure(driver):
    """The method's own failed save that fenced its run (refused or exceeded_bound), or None."""
    failure = getattr(driver, "native_checkpoint_failure", None)
    return failure() if callable(failure) else None


def checkpoint_failure_reason(driver, part):
    return CHECKPOINT_FAILURE_REASONS[(checkpoint_failure(driver) or dict(kind="refused"))["kind"]][part]


def checkpoint_failure_record(failure):
    return {key: failure[key] for key in ("kind", "bound_s") if key in failure}


def framework_fence(driver, records):
    """A fence of the method's run that is not the method's own failed save.

    A check of the driver (workspace root metadata changed during a save, a tool's
    cgroup drain unproved, ...) or a Pi-side fence of the RegenFS bridge or of an
    external method's save hook. Pi then aborts and pauses the Goal: that is not the
    agent's own pause. None when nothing fenced the run.
    """
    if getattr(driver, "fenced", None):
        return str(driver.fenced)
    name = fence_event(records)
    return "Pi-side " + name if name else None


def validate_task(spec):
    image, workdir = spec.get("image", ""), spec.get("workdir", "")
    if not image.startswith("sha256:") or len(image) != 71:
        raise ValueError("audited task requires an explicit immutable image ID")
    path = PurePosixPath(workdir)
    if not workdir.startswith("/") or path == PurePosixPath("/") or ".." in path.parts:
        raise ValueError("audited task requires its original absolute image WORKDIR below /")
    if path == PurePosixPath("/task") or PurePosixPath("/task") in path.parents:
        raise ValueError("task WORKDIR conflicts with the immutable /task instruction mount")
    return image, str(path)


def phases_run_as_root(spec):
    """Every agent and scorer phase of the execution contract runs as uid 0."""
    phases = (spec.get("execution_contract") or {}).get("phases") or {}
    scorer = phases.get("scorer") or {}
    entries = [phases.get("agent"), phases.get("scorer"), *(scorer.get("stages") or [])]
    return all(((entry or {}).get("effective") or {}).get("user") in (0, "0", "root") for entry in entries)


def method_driver(root, output, spec, runtime, events):
    from evaluation import execution_configuration, checkpoint_storage_scan, complete_filesystem_checks
    execution = execution_configuration(spec)
    complete_filesystem = complete_filesystem_checks(spec)
    system = spec.get("system", "nocp")
    source = Path(spec["workspace"]).resolve(strict=True)
    options, mounts, environment, bridge = {}, [], {}, None
    driver = None
    try:
        if system == "nocp":
            workspace = output / "task-workspace"
            from workspace_metadata import copy_task_tree
            copy_task_tree(source, workspace)
            driver = None
            policy = "no checkpoint"
        elif system == "contextfs":
            from methods.contextfs import ContextFS
            driver = ContextFS(root, output, events, spec.get("native_build_dir"))
            workspace = driver.prepare(source)
            native_source = Path(driver.receipt['source'])
            extension = Path(driver.worker_options()["extensions"][0])
            # Host source/build/state may live under task HOME/tmp aliases. Keep
            # every native control destination independent of its host location.
            mounts += [(str(native_source), str(driver.worker_source), "ro"),
                       (str(driver.build), str(driver.worker_build), "ro"),
                       (str(driver.state), str(driver.worker_state), "rw"),
                       (str(driver.socket_directory), str(driver.worker_socket.parent), "ro")]
            options["extensions"] = [str(driver.worker_source / extension.relative_to(native_source))]
            environment.update(AGENTVFS_SOCK=str(driver.worker_socket), XDG_STATE_HOME=str(driver.worker_state))
            policy = driver.policy
        elif system == "agentsfs":
            from agentsfs.driver import AgentSfsDriver
            from agentsfs_setup import inspect_agentfs
            native = inspect_agentfs(root)
            if not native.get("ready"):
                raise RuntimeError("RegenFS userspace tools unavailable; run explicit setup")
            arm = spec.get("arm", "opt")
            driver = AgentSfsDriver(root, output / "native", arm, image_id=spec["image"],
                container_workspace=spec["workdir"], timeout=spec.get("native_timeout_seconds", 300),
                required_persistent_paths=spec.get("required_persistent_paths", []),
                approved_regenerable_paths=spec.get("approved_regenerable_paths", []), tool_paths=native["tools"],
                route_policy=spec.get("agentfs_route_policy"),
                emit=lambda name, **data: events.emit(name, **data),
                checkpoint_storage=(dict(events.identity, system="agentsfs", arm=arm) if checkpoint_storage_scan(spec) else None),
                **({"timing_profile": "measurement"} if execution or not complete_filesystem else {}),
                controller_cgroup_path=(events.resources.owned_domain("native_controller")
                    if getattr(events, "resources", None) else None))
            workspace = Path(driver.prepare(source))
            mounts += driver.bind_mounts()
            options["methodToolFactory"] = "/opt/agentsfs-pi/agentsfs/pi-extension.ts"
            bridge = driver.bridge_config
            policy = driver.adapter.effective_policy
        elif system in ("branchfs", "deltafs-core"):
            from methods.branchfs import BranchFS
            from methods.deltafs_core import DeltaFSCore
            kind = BranchFS if system == "branchfs" else DeltaFSCore
            driver = kind(root, output / "native", events, container_workspace=spec["workdir"])
            driver.bounded_inspection = not complete_filesystem
            if execution:
                driver.measurement_execution = execution
            workspace = Path(driver.prepare(source))
            mounts += driver.bind_mounts()
            options.update(driver.worker_options())
            options["extensions"] = ["/opt/agentsfs-pi/external/external_checkpoint.ts"]
            environment.update(driver.environment())
            policy = "caller-driven mutating-tool native save; settled public session pairing only"
        elif system == "crab":
            from methods.crab_task import CrabTaskPlan
            if checkpoint_storage_scan(spec) and not spec.get('native_environment', {}).get('checkpoint_storage_ledger'):
                raise ValueError('checkpoint storage scan requires the installed fresh owned CRAB daemon observer')
            if spec.get("runtime_profile") != "linux-criu":
                raise ValueError("CRAB common process checkpointing requires explicit linux-criu profile")
            # resources == {} is a task that declares no limits (SWE-bench Verified),
            # which the resource gate resolved; only an absent mapping is unresolved.
            if not spec.get("native_environment") or not isinstance(spec.get("resources"), dict):
                raise ValueError("CRAB common task requires verified native_environment and actual OCI resource limits")
            driver = CrabTaskPlan(root, output / "native", spec, runtime, events)
            workspace, policy = driver.workspace, driver.policy
        else:
            raise NotImplementedError(system + " common audited task factory has not been qualified")
        if system in ('branchfs', 'deltafs-core') and checkpoint_storage_scan(spec):
            from checkpoint_storage import create_config
            driver.checkpoint_storage = create_config(output/'checkpoint-storage.json', root=workspace,
                identity=dict(events.identity, system=system), excludes=getattr(driver, 'oracle_excludes', ()))
        if driver is not None and execution:
            driver.measurement_execution = execution
        if system != "crab" and not any(target == spec["workdir"] for _, target, _ in mounts):
            mounts.append((str(workspace), spec["workdir"], "rw"))
        from workspace_metadata import preserve_root
        preserve_root(source, workspace, expected=spec.get("workspace_metadata"),
                      mode_deviation_allowed=phases_run_as_root(spec))
        return driver, workspace, options, mounts, environment, bridge, policy
    except BaseException as error:
        if driver is not None:
            from resource_collection import close_runtime
            try:
                cleanup = close_runtime((("native", driver.close),), ownership_complete=False)
            except BaseException as interrupted:
                cleanup = interrupted.runtime_cleanup
            initial = getattr(error, 'native_initialization_cleanup', None)
            if initial:
                cleanup['completed_operations'] = initial['completed_operations'] + cleanup['completed_operations']
                cleanup['errors'] = initial['errors'] + cleanup['errors']
                if cleanup['errors']:
                    cleanup['state'] = 'failed'
            error.native_initialization_cleanup = cleanup
            if events is not None:
                events.native_initialization_cleanup = cleanup
        raise


def run_trial(root, spec, runtime, output, budget, *, prompt_hook=None, logging_command="run"):
    log_policy = logging_policy(spec, command=logging_command)
    debug_logging = log_policy["debug_logging"]
    trial_started_ns = time.monotonic_ns()
    if "public_verifier" in spec:
        raise ValueError("public_verifier is obsolete for Goal runs; the LLM verifier uses passive task evidence")
    from evaluation import execution_configuration, checkpoint_storage_scan, complete_filesystem_checks
    execution = execution_configuration(spec)
    complete_filesystem = complete_filesystem_checks(spec)
    scoring_policy = official_score_policy(spec)
    root, output = Path(root).resolve(), Path(output).resolve()
    if not runtime.get("platform", "").startswith("linux-"):
        raise RuntimeError("same-image task containers require the selected runtime built on the actual Linux target; use an explicit target config")
    image, workdir = validate_task(spec)
    from temporary_state import prepare_spec, require_profile
    require_profile(spec)
    spec = prepare_spec(root, spec, Path(output).with_name(Path(output).name + "-temporary-preparation"))
    from benchmark_control import resolve as resolve_benchmark_control, effective_policy, Supervisor, attachment_options
    control_contract = resolve_benchmark_control(spec, root)
    mapped_execution = execution_policy(spec)
    original_execution = mapped_execution
    if mapped_execution:
        if (mapped_execution['timeout_sec'] is not None and
                (budget.wall_seconds is None or budget.wall_seconds > mapped_execution['timeout_sec'] or spec.get('wall_seconds') != budget.wall_seconds)):
            raise ValueError('resolved original agent timeout differs from frozen spec/budget; prepare a new plan')
        # No native preparation occurs inside the execution window. The actual
        # base/derived image CONFIG is checked again by its owning transport.
        spec = dict(spec, resources=mapped_execution['resources'])
        native_security = load_runtime_reference(spec, mapped_execution)
        validate_native_helper_identity(spec, native_security)
        mapped_execution['security_reference'] = native_security
        mapped_execution = effective_policy(mapped_execution, control_contract)
        spec['agent_execution_policy'] = mapped_execution
    from registered_recovery import resolve as resolve_recovery, validate_budget as validate_recovery_budget, RegisteredRecovery
    recovery_case = (None if spec.get("evaluation", {}).get("purpose") == "timing" else resolve_recovery(root, spec))
    validate_recovery_budget(recovery_case, budget)
    if recovery_case:
        if prompt_hook:
            raise ValueError("registered task recovery cannot combine a separate fixture fault coordinator")
        spec = dict(spec, approved_regenerable_paths=sorted(set(spec.get("approved_regenerable_paths", [])) |
                    set(recovery_case["approved_regenerable_paths"])))
    policy, agent_cap, output_ceiling = policy_specification(spec, budget)
    # This runner sends both model roles from host-only HTTP clients. Its Pi
    # model below has an anonymous local transport; child environments never
    # receive environment.worker or either host credential.
    environment = environment_plan(os.environ, policy, provider_transport=HOST_GATE_TRANSPORT)
    document = Path(spec["task_document"]).resolve(strict=True)
    source = Path(spec["workspace"]).resolve(strict=True)
    if output == source or output in source.parents or source in output.parents:
        raise ValueError("outer control/evidence must be outside the recoverable source workspace")
    instruction = document.read_bytes().decode("utf-8")
    environment.assert_public(instruction)
    task_identity = spec.get("task_identity", {"identity": spec["identity"]})
    environment.assert_public(task_identity)
    task_hash = hash_document(document)
    if output.exists():
        raise FileExistsError("trial output exists; failed evidence is never overwritten")
    output.mkdir(parents=True, mode=0o700)
    identity = dict(runId=uuid.uuid4().hex, trialId=uuid.uuid4().hex, attemptId=0, recoveryEpoch=0, controlEpoch=0)
    events = PublicEvents(EventLog(output / "events.jsonl", identity, debug_logging=debug_logging), environment)
    public_task = output / "public-task"
    public_task.mkdir()
    original = public_task / "instruction.md"
    original.write_bytes(document.read_bytes())
    original.chmod(0o444)
    task_env = {**(mapped_execution["environment"] if mapped_execution else {}), **spec.get("environment", {})}
    environment.assert_public(task_env)
    if any(not isinstance(name, str) or not isinstance(value, str) for name, value in task_env.items()):
        raise ValueError("task environment requires explicit string keys and values")
    system = spec.get("system", "nocp")
    manifest = dict(schema_version=2, identity=identity, system=system, arm=spec.get("arm"), paid_model=not spec["model"].get("fixture", False),
        runtime_artifact_id=runtime["artifact_id"], runtime_manifest_sha256=runtime["manifest_sha256"],
        runtime_profile=descriptor(spec.get("runtime_profile", "native")), image_id=image, workdir=workdir,
        task=dict(identity=task_identity, sha256=task_hash, document="/task/instruction.md"), acceptance="pending",
        credential_policy=environment.credential_policy, logging_policy=log_policy,
        temporary_state_profile=spec.get("temporary_state_profile"),
        admission_scope="agent-only external output-token ledger including reasoning; verifier costs are independent",
        deadline_scope="original agent execution watchdog includes elapsed verification between attempts; final verifier timeout is independent",
        total_token_limit=budget.max_tokens, native_recovery_qualified=False,
        qualification="common runner implementation; native method acceptance and official task scoring are separate")
    from goal import budget_configuration
    manifest["budget_configuration"] = budget_configuration(budget, spec, max_requests=policy["max_model_requests"])
    if mapped_execution:
        declared_watchdog = spec.get('budget_configuration', {}).get('wall_seconds', {})
        if declared_watchdog.get('value') == budget.wall_seconds:
            manifest['budget_configuration']['wall_seconds'].update({key: declared_watchdog[key] for key in
                ('requested_value', 'requested_source', 'original_task_timeout_sec', 'execution_contract_sha256') if key in declared_watchdog})
    manifest["filesystem_oracle"] = dict(status="pending" if complete_filesystem else "not_collected", scope="complete workspace content and metadata")
    manifest["evaluation"] = dict(spec.get("evaluation", {}))
    from checkpoint_storage import manifest_record
    manifest['checkpoint_storage'] = manifest_record(checkpoint_storage_scan(spec), system)
    checkpoint_storage_ledgers = []
    if execution:
        manifest["evaluation_execution"] = execution
        if execution["purpose"] == "timing":
            manifest["physical_route_validation"] = dict(status="not-collected", value=None,
                reason="timing evaluation excludes additional physical-owner validation")
    manifest["runtime_cleanup"] = dict(state="unknown", scope="inner trial runtime only; preparation and outer CRAB owner excluded",
        completed_operations=[], errors=[])
    manifest["official_score_policy"] = scoring_policy
    # A W4 script, and a Goal row whose verifier is disabled, have no verifier:
    # one execution, plus one per recovery.
    goal = audit_core.goal_policy(policy)
    verifier_off = audit_core.verifier_disabled(policy)
    audit_rounds = goal["max_rounds"] if goal else 0
    restores = recovery_case.get("max_restores", 1) if recovery_case else 0
    manifest["attempt_limits"] = dict(max_attempts=budget.max_attempts,
        harness_max_attempts=budget.max_attempts if budget.max_attempts is not None else max(audit_rounds, 1) + restores,
        auditor_max_rounds=audit_rounds, verifier="enabled" if goal else "disabled" if verifier_off else "none")
    atomic_json(output / "manifest.json", manifest)
    from evidence import bind_sources, finish_export, lightweight_artifacts
    binding = bind_sources(root, output)
    budget.bash_timeout_seconds = spec.get("bash_timeout_seconds")
    manifest["native_limits"] = budget.worker_limits()
    events.emit("attempt-budget-declared", limits=manifest["attempt_limits"], native_limits=manifest["native_limits"])
    manifest["harness_sources"] = binding
    declare_protocol(manifest)
    atomic_json(output / "manifest.json", manifest)
    lock = (source.parent / ("." + source.name + ".pi-harness.lock")).open("a")
    driver = worker = gate = relay = relay_dir = control_owner = provider = storage_guard = None
    agent_channels_closed = False
    runtime_started = False
    pending_interrupt = None
    shared = recovery = auditor_budget = None
    worker_outputs = []
    artifact_attempts = []
    protocol_reviews = {}
    def review_settled_session(session, records=None):
        # Classify while the existing response is live, before recovery may
        # navigate away. Keep metadata only, not old growing session histories.
        if session.get('settled') is not True or not session.get('entries'):
            return
        try:
            if records is None:
                end = event_prefix(events.path, events.events.lock)
                records = jsonl_prefix(events.path, 0, end)
            reviewed = assess_records(records, root=root,
                source_ref='events.jsonl', session=session, identity=dict(identity))
            protocol_reviews.update(reviewed['semantic_reviews'])
        except Exception as error:
            manifest['protocol_integrity']['semantic_review_error'] = type(error).__name__
    def record_temporary(proof, stage):
        # Files the agent left in the uncheckpointed temporary paths after it ran:
        # recorded with the row, never turned into an infrastructure failure.
        payload = proof.get("uncheckpointed_payload") if isinstance(proof, dict) else None
        if isinstance(payload, list) and payload:
            manifest.setdefault("uncheckpointed_temporary_payload", []).append(dict(stage=stage, payload=payload))
        # So is a reserved backing directory the agent itself removed or changed.
        changed = proof.get("temporary_backing_changed") if isinstance(proof, dict) else None
        if isinstance(changed, list) and changed:
            manifest.setdefault("temporary_backing_changed", []).append(dict(stage=stage, changes=changed))
    attempts, status = [], "infrastructure_error"
    from resource_collection import TrialResources
    resources = TrialResources(root, output, events, method=system,
        parent_receipt=spec.get("native_environment", {}).get("owned_parent_resources"),
        **({"execution": execution} if execution else {}))
    daemon_owner = spec.get("native_environment", {}).get("daemon_resource_owner")
    if daemon_owner and daemon_owner.get("identity"):
        resources.register_process("native_daemon", daemon_owner["pid"],
            owner_reference="owned_crab_daemon actual Popen runtime receipt", expected_identity=daemon_owner["identity"])
    if execution:
        resources.begin_window("whole_trial", roles=[])
    resources.begin_window("prepare", roles=["combined_host_harness", "native_controller", "native_daemon"])
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if control_contract is not None:
            control_owner = Supervisor(output/'benchmark-control', control_contract, original_execution,
                spec['image'], events)
            attachment = control_owner.prepare()
            spec['benchmark_control_runtime'] = attachment
            manifest['benchmark_control'] = attachment
        temporary_namespace = temporary_seed = None
        if spec.get("temporary_state_profile"):
            from temporary_state import helpers
            temporary_namespace = sandbox(spec)
            # The task-state seed (the image's HOME, install roots and temporary
            # layout) is the task's initial state, not an agent change. Unpack it
            # into the frozen task workspace before any method builds its
            # base/lower from that tree, so no method checkpoints it as a change.
            temporary_seed = helpers(root).prepare_temporary_workspace(
                source, temporary_namespace, seed_archive=spec.get('task_state_seed_archive'))
        driver, workspace, options, mounts, method_env, bridge, native_policy = method_driver(root, output, spec, runtime, events)
        if system == 'crab' and control_owner is not None:
            driver.before_agent_service = control_owner.start
        control_mounts, control_env = attachment_options(spec.get('benchmark_control_runtime'))
        if system != 'crab':
            mounts += control_mounts
        task_env.update(control_env)
        if system == 'branchfs':
            manifest.update(source_policy=driver.receipt.get('source_policy'), patched=driver.receipt.get('patched'))
        from workspace_metadata import root_metadata
        manifest["workspace_metadata"] = root_metadata(workspace)
        expected_root = spec.get("workspace_metadata")
        if expected_root is not None and manifest["workspace_metadata"]["mode"] != expected_root["mode"]:
            # Only reachable when every phase runs as root (preserve_root): recorded, not hidden.
            manifest["workspace_metadata_deviation"] = dict(
                expected_mode=expected_root["mode"], actual_mode=manifest["workspace_metadata"]["mode"],
                basis="the method's mount cannot represent the image WORKDIR root mode; every task phase runs as root")
            events.emit("workspace-root-mode-deviation", **manifest["workspace_metadata_deviation"])
        resources.bind_driver(driver)
        manifest["policy"] = native_policy
        manifest["execution_contract"] = spec.get("execution_contract")
        manifest["agent_execution_policy"] = mapped_execution
        manifest["execution_capabilities"] = (execution_capability_rows(spec, mapped_execution, native_security)
            if mapped_execution else [])
        if temporary_namespace is not None:
            # The method's own view of its base must carry exactly that seed.
            manifest["temporary_workspace"] = helpers(root).verify_seeded_workspace(
                workspace, temporary_namespace, temporary_seed)
        oracle = component("pi_common_original_oracle", root / "baseline/harness/common.py").oracle
        if system == 'branchfs':
            from methods.branchfs import task_oracle
            oracle = task_oracle(oracle)
        source_oracle = oracle(workspace) if complete_filesystem else None
        manifest["filesystem_oracle"] = dict(status="collected" if complete_filesystem else "not_collected", scope="complete workspace content and metadata")
        shared = audit_core.GlobalBudget(budget.remaining_seconds if budget.wall_seconds is not None else None, policy["max_model_requests"], output_ceiling)
        audit_policy = audit_core.goal_policy(policy)
        auditor_budget = audit_core.AuditorBudget(audit_policy["auditor"], audit_policy["max_rounds"]) if audit_policy else None
        if recovery_case:
            from seeded_recovery import SeededRecovery
            coordinator = SeededRecovery if "selection" in recovery_case else RegisteredRecovery
            recovery = coordinator(root, spec, output / "registered-recovery", events, environment,
                                   budget, shared, source_oracle)
        from public_task_hooks import resolve as resolve_public_hooks
        resolve_public_hooks(spec, budget=shared)
        auditor = PublicGoalAudit(policy, instruction=instruction, task_identity=task_identity,
                                  budget=auditor_budget, events=events, environment=environment) if audit_policy else None
        model = spec["model"]
        if model.get("script"):
            # A W4 open-loop script answers in the model's place, inside the guest.
            from fixtures.scripted_provider import ScriptedProvider
            if hash_document(model["script"]) != model.get("script_sha256"):
                raise ValueError("W4 script differs from the prepared task")
            script = json.loads(Path(model["script"]).read_text())
            responses = len(script.get("steps", [])) + sum(len(branch.get("steps", [])) for branch in script.get("branches", {}).values())
            provider = ScriptedProvider(script=script, events=events, max_requests=2 * responses + 10,
                                        wall_seconds=budget.remaining_seconds if budget.wall_seconds is not None else 7 * 86400)
            provider.__enter__()
            model = dict(model, baseUrl=provider.base_url, fixture=True)
        key = os.environ.get(policy["model"]["key_env"])
        if not key and not model.get("fixture"):
            raise ValueError("configured host-only agent key environment variable is missing")
        gate = PiHTTPGate(base_url=model.get("baseUrl", model.get("base_url")), api_key=key or "declared-local-fixture",
            model=model["id"], max_output_tokens=agent_cap, budget=shared, events=events,
            environment=environment, output=output / "wire", fixture=model.get("fixture", False),
            before_admit=recovery.before_admit if recovery and (recovery_case["boundary"] == "tool" or system == "crab") else None,
            timeout_s=min(spec.get("request_timeout_seconds", 180), budget.remaining_seconds), debug_logging=debug_logging)
        gate_url = gate.start()
        relay_dir = Path(tempfile.mkdtemp(prefix="pi-gate-"))
        relay = Relay.host(relay_dir / "gate.sock", gate_url)
        mounts += [(str(relay_dir), "/pi-transport", "ro"), (str(public_task), "/task", "ro"),
                   (str(root / "benchmark/harness/methods"), "/opt/agentsfs-pi/external", "ro")]
        worker_model = {name: model[name] for name in ("provider", "id", "contextWindow", "reasoning") if name in model}
        worker_model.update(api="openai-completions", allowAnonymous=True, baseUrl="http://127.0.0.1:1/v1", maxTokens=agent_cap)
        if model.get("fixture") is True:
            worker_model["fixture"] = True
        config = dict(debugLogging=debug_logging, cwd=workdir, model=worker_model, identity=identity, runtimeProfile=spec.get("runtime_profile", "native"),
                      transportSocket="/pi-transport/gate.sock", limits=budget.worker_limits(), ledger=budget.ledger, **options)
        if execution:
            config["evaluation_execution"] = execution
        def launch_container(epoch, session_source=None, *, restore_hold=False):
            from temporary_state import control_python_options
            control_python = control_python_options(spec)
            native_identity = (dict(run_id=driver.adapter.run_id, session_key=driver.allocate_execution_key())
                               if system == "agentsfs" else None)
            selected = dict(config, identity=dict(identity), ledger=dict(budget.ledger), limits=budget.worker_limits(),
                            **({"restoreHold": True} if restore_hold else {}))
            if system == 'contextfs' and checkpoint_storage_scan(spec):
                selected['checkpointStorage'] = dict(original=str(driver.worker_build/'agentvfs-ctl'),
                    socket=str(driver.worker_socket))
            instance = ContainerWorker(root, runtime, output / ("container-" + str(epoch)), image, selected, events, mounts,
                dict(task_env, **method_env), network="none", resources=spec.get("resources"), native_identity=native_identity,
                path_prefixes=[str(driver.worker_build)] if system == "contextfs" else [],
                scope_boundary=system in ("nocp", "contextfs"), collect_resources=True,
                temporary_namespace=temporary_namespace, epoch=epoch, session_source=session_source,
                execution_policy=mapped_execution, **({'controller_python': control_python} if control_python is not None else {}),
                **({'before_agent_start':control_owner.start,
                    'benchmark_control':spec['benchmark_control_runtime']} if control_owner is not None else {}))
            worker_outputs.append(output / ("container-" + str(epoch)))
            try:
                if hasattr(driver, "bind_worker"):
                    driver.bind_worker(instance.name, image)
                if system == "contextfs":
                    driver.verify_worker_control(instance)
                if getattr(instance, 'checkpoint_storage_ledger', None):
                    checkpoint_storage_ledgers.append(str(instance.checkpoint_storage_ledger))
                ready = instance.start(bridge(instance.name) if bridge else None)
                manifest["runtime_profile"] = ready["runtime_profile"]
                if epoch:
                    if identity["recoveryEpoch"] != epoch:
                        raise RuntimeError("replacement worker recovery epoch differs from its owner")
                    identity["controlEpoch"] += 1
                    events.identity.update(identity)
                    instance.call("control.rebind", dict(identity=dict(identity), ledger=dict(budget.ledger),
                        limits=budget.worker_limits(), **({"restoreHold": True} if restore_hold else {})),
                        timeout=min(30, budget.remaining_seconds))
                instance.validate_temporary()
                return instance
            except BaseException:
                instance.close()
                raise
        resources.end_window("prepare")
        resources.begin_window("start", roles=["combined_host_harness", "task"])
        if system == "crab":
            worker = driver.launch(gate_url, config, task_env, public_task)
            workspace = worker.workspace
            initialization = driver.receipt.get('initialization')
            if not complete_filesystem:
                if not initialization or initialization.get("proved_before_service_exec") is not True or initialization.get("copy_completed") is not True:
                    raise RuntimeError("native CRAB lacks pre-service public input copy receipt")
            elif mapped_execution:
                expected = hashlib.sha256(json.dumps(source_oracle, sort_keys=True).encode()).hexdigest()
                if (not initialization or initialization.get('proved_before_service_exec') is not True or
                        initialization.get('source_oracle_sha256') != expected):
                    raise RuntimeError('native CRAB lacks sealed public source proof before original service startup')
            elif oracle(workspace) != source_oracle:
                raise RuntimeError("native CRAB task root differs from the original staged public input before any model request")
        else:
            worker = launch_container(0)
        if system == "crab":
            ready = worker.start()
            worker.validate_temporary()
            manifest["runtime_profile"] = ready["runtime_profile"]
        info = worker.call("session.info")
        bind_worker(manifest, info, stage="initial")
        resources.end_window("start")
        runtime_started = True
        manifest["worker_incarnation"] = info["incarnation"]
        try:
            resources.begin_storage(driver,worker=worker,workspace=workspace,spec=spec,manifest=manifest)
        except Exception as error:
            manifest.setdefault('storage_collection_errors',[]).append(environment.redact(str(error)))
        feedback = None
        previous_verdict = None
        previous_stop = None
        max_attempts = manifest["attempt_limits"]["harness_max_attempts"]
        audit_attempt = 0
        recovery_prompt = None
        pending_restored = None
        recovery_deferral = None
        # CRAB writes its filesystem state into its own fixed-size ZFS pool (the
        # pool of its owned dataset prefix), so the guard watches that pool too.
        crab_pool = ((spec.get("native_environment") or {}).get("dataset_prefix") or "").split("/", 1)[0] or None
        storage_guard = StorageGuard.for_row(output, lambda: worker.call("abort", dict(reason="storage_exhausted"), timeout=30), events,
                                             zfs_pool=crab_pool if system == "crab" else None)
        if storage_guard:
            storage_guard.start()
        for next_attempt in range(1, max_attempts + 1):
            artifact_attempts.append(dict(attempt=next_attempt))
            resources.bind_driver(driver)
            resources.begin_window("execution", roles=["task", "combined_host_harness", "native_controller", "native_daemon"])
            attempt = next_attempt
            assessment_context = None
            restored_prefix_index = None
            created = None
            controller_goal_created = False
            try:
                if storage_guard and storage_guard.tripped:
                    status = "storage_exhausted"
                    break
                budget.admit()
                if control_owner is not None:
                    control_owner.start()  # Verify/attach the same lifetime; never restart it.
                shared.require_time()
                if not shared.request_available():
                    raise audit_core.BudgetExhausted("global request budget cannot admit the next Pi attempt")
                if not shared.output_available(agent_cap):
                    raise audit_core.BudgetExhausted("global output-token budget cannot admit the next Pi attempt")
                if hash_document(document) != task_hash or hash_document(original) != task_hash:
                    raise RuntimeError("original task instruction changed")
                identity.update(attemptId=attempt, controlEpoch=identity["controlEpoch"] + 1)
                events.identity.update(identity)
                native_limits = budget.worker_limits()
                worker.call("control.rebind", dict(identity=identity, ledger=budget.ledger, limits=native_limits,
                    **({"restoreHold": True} if recovery_prompt is not None and getattr(recovery, "resume_restored", True) is not False else {})))
                native = worker.call("goal.get")
                native_state = (native.get("goal") or {}).get("status")
                if native_state == "blocked" or (native_state == "paused" and previous_stop != "max_continuations" and recovery_prompt is None):
                    status = "native_" + native_state
                    break
                aim = objective(spec["identity"], "/task/instruction.md", task_hash,
                                "Read full public auditor feedback at /task/feedback-" + str(attempt - 1) + ".md" if feedback else "")
                if recovery_prompt is not None and recovery.state.get("continuation_contract") == "linked_completed_goal_validation":
                    linked_objective = aim + "\nValidate the restored public task state of completed native Goal " + recovery.state["pair"]["original_goal_id"] + ". Perform fresh real task validation before completing this recovery-validation Goal."
                    created = worker.call("goal.create", dict(objective=linked_objective, replace_existing=True))
                    controller_goal_created = True
                    recovery.link_validation_goal(created)
                else:
                    created = native if recovery_prompt is not None else worker.call("goal.create", dict(objective=aim, replace_existing=attempt > 1))
                    controller_goal_created = recovery_prompt is None
                prompt_text = aim
                if recovery_prompt is not None:
                    prompt_text = recovery_prompt
                elif feedback is not None:
                    prompt_text = feedback
                resume_restored = recovery_prompt is not None and getattr(recovery, "resume_restored", True) is not False
                recovery_prompt = None
                admission_identity = dict(identity, nativeGoalId=(created.get("goal") or {}).get("goalId"))
                gate.rebind(epoch=identity["controlEpoch"], incarnation=info["incarnation"], identity=admission_identity)
            except (NativeBudgetExhausted, audit_core.BudgetExhausted) as error:
                manifest["error"] = environment.redact(str(error))
                if pending_restored is None or pending_restored.get("without_restore") is True:
                    status = "budget_exhausted"
                    events.emit("trial-error", classification=status, error_type=type(error).__name__, error=str(error))
                    break
                # No new prompt was issued. Assess the pending restored state
                # on the original execution row after bounded safety checks.
                attempt = pending_restored["attempt"]
                result = pending_restored["result"]
                restored_prefix_index = pending_restored["prefix_index"]
                execution_error = recovery_error = error
                assessment_context = "restored_without_continuation"
                restored_info = pending_restored["session"]
                info = worker.call("session.info")
                bind_worker(manifest, info, stage="restored")
                expected_goal = ((created or restored_info.get("nativeGoal") or {}).get("goal") or {})
                current_goal = (info.get("nativeGoal") or {}).get("goal") or {}
                goal_fields = ("goalId", "objective", "status", "tokenBudget", "tokensUsed", "createdAt", "blockedReason")
                if (any(info.get(name) != restored_info.get(name) for name in ("id", "incarnation", "ledger")) or
                        any(current_goal.get(name) != expected_goal.get(name) for name in goal_fields) or
                        (not controller_goal_created and any(info.get(name) != restored_info.get(name) for name in ("leafId", "entries")))):
                    raise RuntimeError("pending restored session/Goal changed outside known controller preparation")
                if info.get("settled") is not True:
                    raise RuntimeError("restored worker did not prove a settled terminal state")
                if getattr(recovery, "seeded", False) is True:
                    # The budget refused the resumed attempt itself: no original-task tool after
                    # the restore. The restore stands, not continued, on the paired session and Goal.
                    try:
                        recovery.verify_continuation(worker, budget_stop="resumed_attempt_not_admitted")
                        recovery_error = None
                    except Exception as unpaired:
                        recovery_error = unpaired
                if recovery_error is not None:
                    manifest["recovery_error"] = environment.redact(str(recovery_error))
                worker.drain_events()
                started = time.monotonic_ns()
                gate.freeze(reason="terminal restored-state assessment", timeout_s=30, drain_after_deadline=True)
                restored_settlement = worker.call("wait.settled", timeout=30)
                if not restored_settlement.get("settled") or not shared.snapshot()["settlement_complete"]:
                    raise RuntimeError("restored state is not settled for terminal assessment")
                if driver and hasattr(driver, "flush"):
                    driver.flush()
                record_temporary(worker.validate_temporary(record_payload=True), "terminal-restored")
                session = worker.call("session.info")
                bind_worker(manifest, session, stage="handoff")
                worker.drain_events()
                current_goal = (session.get("nativeGoal") or {}).get("goal") or {}
                # Native get_goal has live display clocks. Persistent entries,
                # ledger and Goal identity/state remain exactly unchanged.
                if (session.get("settled") is not True or
                        any(session.get(name) != info.get(name) for name in ("id", "leafId", "incarnation", "entries", "ledger")) or
                        any(current_goal.get(name) != expected_goal.get(name) for name in goal_fields)):
                    raise RuntimeError("restored session/Goal is not stable for terminal assessment")
                created = session["nativeGoal"]
                pending_restored = None
            else:
                pending_restored = None
                events.emit("attempt-started", attempt=attempt, native_limits=native_limits)
                if recovery:
                    recovery.bind(worker=worker, driver=driver, workspace=workspace, identity=identity, attempt=attempt)
                worker.drain_events()
                started = time.monotonic_ns()
                # Pi owns the unchanged execution deadline and its abort/drain policy.
                # Receiving that settled result gets bounded cleanup grace only,
                # after the bound of the method on the boundary save that the
                # abort of Pi awaits for the tool the deadline interrupted.
                timeout = (min(budget.remaining_seconds, shared.remaining_s()) + AGENT_SETTLE_GRACE_S + getattr(driver, "boundary_save_bound_s", 0)
                           if budget.wall_seconds is not None else None)
                manifest["final_assessment"] = dict(status="awaiting_settlement", attempt=attempt)
                def row_stop():
                    # A full row disk or the method's own failed native save can leave Pi unable
                    # to settle (its controller cannot write its answer): the row ends on its own stop.
                    if storage_guard and storage_guard.tripped:
                        return "storage_exhausted"
                    return "native_checkpoint_failed" if checkpoint_failure(driver) else None
                result = (prompt_hook(worker=worker, gate=gate, budget=budget, identity=identity,
                                      objective=aim, attempt=attempt, timeout=timeout) if prompt_hook else
                          worker.call("prompt", dict(text=prompt_text, **({"resumeRestored": True} if resume_restored else {})), timeout=timeout,
                                      stop_when=row_stop, stop_grace_s=AGENT_SETTLE_GRACE_S + getattr(driver, "boundary_save_bound_s", 0)))
                execution_error = None
                try:
                    budget.observe(result.get("ledger", {}))
                except (NativeBudgetExhausted, audit_core.BudgetExhausted) as error:
                    execution_error = error
                gate.freeze(reason="settled public audit handoff", timeout_s=30, drain_after_deadline=True)
                worker.drain_events()
                if not result.get("settled") or not shared.snapshot()["settlement_complete"]:
                    raise RuntimeError("native Pi or agent transport is not settled before final verifier assessment")
                if driver and hasattr(driver, "flush"):
                    if (system == 'agentsfs' and recovery and recovery.case.get('managed_state_faults') and
                            recovery.state.get('status') == 'awaiting_continuation'):
                        # Same existing handoff flush; associate the completed
                        # native point for the source-bound fixture only.
                        recovery.state['continuation_agentfs_point'] = driver.seal_recovery_point('registered-task-continuation')
                    else:
                        driver.flush()
                record_temporary(worker.validate_temporary(record_payload=True), "terminal")
                if hash_document(document) != task_hash or hash_document(original) != task_hash:
                    raise RuntimeError("original task instruction changed during agent execution")
                session = worker.call("session.info")
                bind_worker(manifest, session, stage="handoff")
                worker.drain_events()
                recovery_error = None
                assessment_context = None
                if recovery:
                    review_settled_session(session)
                    # Continuation qualification is read-only. Its failure cannot
                    # erase assessment of an otherwise settled original task.
                    try:
                        if getattr(recovery, "seeded", False) is True:
                            # A budget stop can end the resumed attempt before its first original-task tool.
                            recovery.verify_continuation(worker, budget_stop=result.get("stopped") if result.get("stopped") in BUDGET_STOPS else None)
                        else:
                            recovery.verify_continuation(worker)
                    except Exception as error:
                        recovery_error = error
                    if recovery_error is None and recovery.state.get("status") == "awaiting_semantic_trigger" and getattr(recovery, "seeded", False) is not True:
                        try:
                            if result.get("error") and not recovery.pending_boundary:
                                raise RuntimeError("ordinary worker/provider failure cannot become a registered recovery boundary")
                            goal_status = ((session.get("nativeGoal") or {}).get("goal") or {}).get("status")
                            if goal_status == "blocked" or (goal_status == "paused" and not result.get("stopped") and not recovery.pending_boundary):
                                raise RuntimeError("explicit paused or blocked Goal cannot automatically enter recovery continuation")
                            # Refuse before invoking any fault/restore operation.
                            budget.admit()
                            shared.require_time()
                            if not shared.request_available() or not shared.output_available(agent_cap):
                                raise audit_core.BudgetExhausted("registered fault requires remaining agent request/output budget")
                            if attempt >= max_attempts or (budget.max_recoveries is not None and budget.ledger["recoveries"] >= budget.max_recoveries):
                                raise audit_core.BudgetExhausted("registered fault requires a remaining bounded continuation attempt")
                        except (NativeBudgetExhausted, audit_core.BudgetExhausted) as error:
                            recovery_deferral = "agent continuation unavailable before registered fault: " + str(error)
                        except RuntimeError as error:
                            recovery_error = error
                    transition = None
                    if storage_guard and storage_guard.tripped:
                        recovery_deferral = recovery_deferral or "row stopped: storage reached the row disk floor"
                    if recovery_error is None and recovery_deferral is None:
                        # An explicit marker distinguishes read-only selection
                        # failure from an unsafe fault/restore failure.
                        try:
                            transition = recovery.after_prompt(worker=worker, driver=driver, workspace=workspace, gate=gate,
                                identity=identity, result=result, attempt=attempt, max_attempts=max_attempts, launch=launch_container, settled_session=session)
                        except (NativeBudgetExhausted, audit_core.BudgetExhausted) as error:
                            if recovery.fault_started is not False or recovery.pending_boundary is not None:
                                raise
                            recovery_deferral = 'agent continuation unavailable during read-only selection: ' + str(error)
                        except Exception as error:
                            if recovery.fault_started is not False:
                                raise
                            recovery_error = error
                    if recovery_error is not None:
                        manifest["recovery_error"] = environment.redact(str(recovery_error))
                        events.emit("registered-recovery-unavailable", error=str(recovery_error))
                    manifest["recovery"] = recovery.state
                    if transition:
                        worker, info, recovery_prompt = transition
                        unchanged = recovery.state.get("transition_kind") == "unchanged_task_continuation"
                        bind_worker(manifest, info, stage="handoff" if unchanged else "restored")
                        resources.bind_driver(driver)
                        resources.bind_storage_worker(worker)
                        prefix_goal = ((info.get("nativeGoal") or {}).get("goal") or {}).get("goalId") if unchanged else recovery.state["pair"]["original_goal_id"]
                        attempts.append(dict(attempt=attempt, recovery_prefix=True,
                            recovery_transition="unchanged_task_continuation" if unchanged else "native_restore",
                            native_goal_id=prefix_goal,
                            native_goal_status=((session.get("nativeGoal") or {}).get("goal") or {}).get("status"),
                            native_total_ledger=dict(budget.ledger),
                            public_audit=dict(status="deferred_until_unchanged_task_continuation" if unchanged else "deferred_until_real_recovery_continuation")))
                        pending_restored = dict(attempt=attempt, result=result,
                                                session=info, prefix_index=len(attempts) - 1, without_restore=unchanged)
                        atomic_json(output / "manifest.json", dict(manifest, attempts=attempts))
                        continue
            source_end = event_prefix(events.path, events.events.lock)
            finished = time.monotonic_ns()
            class PrefixRecords:
                def __init__(self, path, start, end):
                    self.path, self.start, self.end = path, start, end
                def __iter__(self):
                    return jsonl_prefix(self.path, self.start, self.end)
            records = PrefixRecords(events.path, 0, source_end)
            if not recovery:
                review_settled_session(session, records)
            if debug_logging:
                atomic_json(output / ("session-attempt-" + str(attempt) + ".json"), session)
            native_goal = (session.get("nativeGoal") or {}).get("goal") or {}
            row = dict(attempt=attempt, native_goal_id=(created.get("goal") or {}).get("goalId"),
                       native_goal_status=native_goal.get("status"), controlled_stop=result.get("stopped"),
                       worker_error=result.get("error"), native_total_ledger=dict(budget.ledger))
            if assessment_context:
                prefix = attempts[restored_prefix_index]
                row.update(native_goal_id=prefix["native_goal_id"], native_goal_status=prefix["native_goal_status"],
                           recovery_prefix=True, assessment_context=assessment_context,
                           assessment_native_goal_id=native_goal.get("goalId"))
            execution_status = None
            failure = checkpoint_failure(driver)
            # Pi aborts after a fence and the Goal reads paused: only then are its events read.
            fence = None if failure else framework_fence(driver, records if native_goal.get("status") == "paused" else ())
            if failure:
                # A baseline method refused a checkpoint, or its own save
                # outlasted the framework's bound on it: its result. The run
                # was fenced from then on, so a later budget or deadline stop is not the cause.
                execution_status = "native_checkpoint_failed"
                manifest["error"] = environment.redact(failure["error"])
                manifest["native_checkpoint_failure"] = checkpoint_failure_record(failure)
            elif fence and not (storage_guard and storage_guard.tripped):
                # A framework check fenced the run. Pi aborted and the Goal
                # reads paused, which is not the agent's pause: an infrastructure error that
                # stops here and keeps the row for its cause. A full row disk outranks it.
                row["execution_status"] = "infrastructure_error"
                if restored_prefix_index is None:
                    attempts.append(row)
                else:
                    attempts[restored_prefix_index] = row
                manifest["final_assessment"] = dict(status="not_applicable", attempt=attempt,
                    reason="row stopped: a framework check fenced the native method run")
                raise RuntimeError("a framework check fenced the native method run: " + fence)
            elif execution_error:
                execution_status = "budget_exhausted"
                manifest["error"] = environment.redact(str(execution_error))
            elif result.get("stopped") in BUDGET_STOPS:
                execution_status = "budget_exhausted"
            elif (result.get("error") and getattr(recovery, "seeded", False) is True and
                    recovery.fault_started is False and recovery.state.get("status") == "not_triggered" and
                    recovery.state.get("trusted_controlled_boundary") is True):
                execution_status = "recovery_not_triggered"
            elif result.get("error"):
                execution_status = "worker_or_provider_error"
            elif native_goal.get("status") == "blocked":
                execution_status = "native_blocked"
            elif provider is not None and provider.script_exhausted:
                pass  # Pi paused the Goal after the script's last step was answered: the scripted workload settled
            elif native_goal.get("status") == "paused" and not result.get("stopped"):
                execution_status = "native_paused"
            if recovery_error is not None:
                row["recovery_error"] = environment.redact(str(recovery_error))
                execution_status = execution_status or "infrastructure_error"
            if storage_guard and storage_guard.tripped:
                execution_status = "storage_exhausted"
            row["execution_status"] = execution_status or "settled"
            resources.end_window("execution")
            if auditor is None or execution_status in ("storage_exhausted", "native_checkpoint_failed"):
                # A W4 script has no verifier; its settled execution ends the row.
                # Nor has a Goal row whose verifier is disabled: the
                # agent's first completion claim ends its attempt, the original scorer decides.
                # A row stopped for storage, or whose method refused a checkpoint,
                # could not complete: no verifier round.
                if restored_prefix_index is None:
                    attempts.append(row)
                else:
                    attempts[restored_prefix_index] = row
                manifest["final_assessment"] = dict(status="not_applicable", attempt=attempt,
                    reason="scripted workload without a verifier" if auditor is None and not verifier_off else
                           "row stopped: storage reached the row disk floor" if execution_status == "storage_exhausted" else
                           "row stopped: " + checkpoint_failure_reason(driver, 0) if execution_status == "native_checkpoint_failed" else
                           "verifier disabled: the agent's first completion claim ends the attempt; the original scorer decides")
                if verifier_off:
                    manifest["final_assessment"].update(verifier="disabled", verifier_calls=0)
                    # Only the agent's own completion claim completes the attempt; any
                    # other end keeps its execution status, and every one is scored.
                    status = execution_status or ("goal_complete" if native_goal.get("status") == "complete" else
                        "controlled_stop" if result.get("stopped") not in (None, "max_continuations") else "incomplete")
                else:
                    status = execution_status or "script_completed"
                auditor_snapshot = (auditor_budget.snapshot() if auditor_budget else
                                    disabled_verifier_ledger() if verifier_off else None)
                events.emit("verification-completed", attempt=attempt, verification=dict(status=status),
                            external_output_budget=shared.snapshot(), auditor_output_budget=auditor_snapshot,
                            native_total_ledger=budget.ledger)
                atomic_json(output / "status.json", dict(status=status, attempts=attempts, ledger=budget.ledger,
                                                          external_output_budget=shared.snapshot(), auditor_output_budget=auditor_snapshot))
                break
            round_record = dict(round_id=("pi-restored-terminal-" if assessment_context else "pi-attempt-") + str(attempt), audit_attempt_id=audit_attempt + 1, agent_exit_code=0 if not result.get("error") else 1,
                timed_out=result.get("stopped") == "deadline", started_monotonic_ns=str(started), completed_monotonic_ns=str(finished))
            evidence_directory = output / ("public-evidence-" + str(attempt))
            with (resources.window("verifier_evidence", roles=["combined_host_harness"]) if execution else nullcontext()):
                evidence = build_public_evidence(evidence_directory, instruction=instruction,
                    task_identity=task_identity, source_oracle=source_oracle, current_oracle=oracle(workspace) if complete_filesystem else None,
                    workspace=workspace, records=records,
                    round_record=round_record, environment=environment, task_layout=sandbox(spec),
                    public_task_patterns=spec.get("public_task_patterns"), previous_verdict=previous_verdict,
                    complete_filesystem=complete_filesystem,
                    session=None if debug_logging else session, debug_logging=debug_logging)
            if assessment_context and evidence["latestAssistantText"] is not None:
                raise RuntimeError("terminal restored-state interval unexpectedly contains a new assistant response")
            audit_attempt += 1
            with resources.window("verifier", roles=["combined_host_harness"]):
                decision = auditor.audit(evidence, attempt_id=audit_attempt)
            row["audit_attempt_id"] = audit_attempt
            row["audit"] = (decision.__dict__ if debug_logging else dict(outcome=decision.outcome,
                achieved=decision.verdict.get('achieved') if decision.verdict is not None else None,
                transport_id=decision.transport_id,
                error=dict(type=decision.error.get('type')) if decision.error else None,
                budget=decision.budget, verification_scope=decision.verification_scope))
            if restored_prefix_index is None:
                attempts.append(row)
            else:
                attempts[restored_prefix_index] = row
            manifest["final_assessment"] = dict(status="assessed", attempt=attempt, audit_attempt_id=audit_attempt,
                                               outcome=decision.outcome)
            if assessment_context:
                manifest["final_assessment"].update(assessment_context=assessment_context,
                                                    native_goal_id=native_goal.get("goalId"))
            status = execution_status or ("verified" if decision.outcome == "public_complete" else decision.outcome)
            if decision.verdict is not None:
                previous_verdict = decision.verdict
            events.emit("verification-completed", attempt=attempt, verification=dict(status=status),
                        external_output_budget=shared.snapshot(), auditor_output_budget=auditor_budget.snapshot(),
                        native_total_ledger=budget.ledger)
            atomic_json(output / "status.json", dict(status=status, attempts=attempts, ledger=budget.ledger,
                                                      external_output_budget=shared.snapshot(), auditor_output_budget=auditor_budget.snapshot()))
            if status != "continue":
                break
            if result.get("stopped") not in (None, "max_continuations"):
                status = "controlled_stop"
                break
            if attempt == max_attempts or audit_attempt >= audit_rounds:
                status = "incomplete"
                break
            feedback = decision.feedback
            previous_stop = result.get("stopped")
            path = public_task / ("feedback-" + str(attempt) + ".md")
            path.write_text(feedback)
            path.chmod(0o444)
        if storage_guard:
            storage_guard.close()
            if storage_guard.tripped:
                storage_guard.release()  # the row stopped: its evidence gets the reserved space
            manifest["storage_guard"] = storage_guard.receipt()
        if system == "contextfs":
            atomic_json(output / "checkpoints.json", driver.checkpoints(worker.call("session.info"), worker_workspace=workdir))
        final_oracle = output / "workspace-final-oracle.json"
        if complete_filesystem:
            atomic_json(final_oracle, oracle(workspace))
            manifest["final_workspace_oracle"] = dict(path=final_oracle.name, sha256=hash_document(final_oracle))
        else:
            manifest["final_workspace_oracle"] = dict(status="not_collected", reason="bounded execution evidence")
        drain = worker.drain() if hasattr(worker,'drain') else dict(qualified=False)
        if control_owner is not None:
            control_owner.start()
        if recovery:
            admission = gate.status()
            if not isinstance(admission, dict) or admission.get("admission_observer_failure") is not None:
                raise RuntimeError("registered terminal candidate has an admission observer failure")
            recovery.finalize_terminal(terminal_status=status, drain=drain,
                error=manifest.get("recovery_error"), reason=recovery_deferral)
            manifest.update(recovery=recovery.state, native_recovery_qualified=recovery.state["native_recovery_qualified"])
        retained = None
        if (spec.get('task_manifest') and status not in ('storage_exhausted', 'native_checkpoint_failed') and
                not spec['identity'].startswith('swe-bench-verified:')):
            from retained_grading import close_agent_channels, make_handle
            channels = close_agent_channels(gate, relay, shared.snapshot(), auditor_budget.snapshot() if auditor_budget else None)
            agent_channels_closed = True
            retained, seal = make_handle(worker, driver, spec=spec, output=output / 'pregrade-seal',
                                         workspace=workspace, channels=channels, drain=drain)
            manifest['pregrade_measurement_seal'] = dict(path='pregrade-seal/seal.json',
                sha256=retained['pregrade_seal_sha256'], formal_qualified=False)
        try:
            storage = resources.seal_storage(status=status,settled=drain.get('qualified') is True,recovery=recovery)
            manifest['storage'] = dict(artifact='storage-metrics.json',identity=storage.get('identity'),
                coverage=storage.get('coverage'),sealed_before_scorer_cleanup=True)
        except Exception as error:
            manifest.setdefault('storage_collection_errors',[]).append(environment.redact(str(error)))
        if spec.get("task_manifest") and status in ("storage_exhausted", "native_checkpoint_failed"):
            # Could not complete within the row disk, or the method's own checkpoint
            # failed: not graded, not completed.
            score = dict(status="not_graded", grader_execution="not_run", qualified=False, reward=None,
                         task_success=False, task_success_basis=status,
                         reason="row stopped before completion: storage reached the row disk floor"
                                if status == "storage_exhausted" else checkpoint_failure_reason(driver, 1))
            atomic_json(output / "official-score.json", score)
            manifest["official_score"] = score
            events.emit("official-score-completed", status=score["status"], reward=None)
        elif spec.get("task_manifest"):
            if retained is not None:
                from retained_grading import arm_measurement_handle
                arm_measurement_handle(retained, output / 'storage-metrics.json',
                    collection_attempt=resources.storage_collection_attempt)
            with resources.window("scorer", roles=["combined_host_harness", "official_scorer", *(["task"] if retained else [])]):
                score = official_score(root, spec["task_manifest"], workspace, spec.get("verifier_image", image),
                                       spec.get("verifier_network", "none"), output / "official-score", resource_observer=resources,
                                       **({"retained_environment": retained} if retained is not None else {}),
                                       **({"native_root_excludes": driver.submission_root_excludes()}
                                          if spec['identity'].startswith('swe-bench-verified:') and
                                          hasattr(driver, 'submission_root_excludes') else {}), **scorer_options(spec))
            atomic_json(output / "official-score.json", score)
            manifest["official_score"] = score
            events.emit("official-score-completed", status=score.get("status"), reward=score.get("reward"))
    except (KeyboardInterrupt, SystemExit) as error:
        pending_interrupt = error
        status = 'cancelled'
        try:
            events.emit('user-cancelled')
        except BaseException as diagnostic_error:
            manifest['cancellation_recording_error'] = type(diagnostic_error).__name__
    except Exception as error:
        if storage_guard:
            storage_guard.release()  # the agent has stopped; a full row disk must still take the evidence
        status = ("budget_exhausted" if isinstance(error, (audit_core.BudgetExhausted, NativeBudgetExhausted)) else
                  "native_restore_failed" if isinstance(error, NativeRestoreFailed) else
                  error.status if isinstance(error, RowStopped) else "infrastructure_error")
        manifest["error"] = environment.redact(str(error))
        manifest["error_type"] = type(error).__name__
        if isinstance(error, RowStopped) and status == "native_checkpoint_failed":
            failure = checkpoint_failure(driver)
            manifest["error"] = environment.redact(failure["error"])
            manifest["native_checkpoint_failure"] = checkpoint_failure_record(failure)
        if status in ("native_restore_failed", "storage_exhausted", "native_checkpoint_failed") and spec.get("task_manifest"):
            # The method could not restore, or the row stopped (row disk floor, refused
            # checkpoint) while Pi never settled: the task cannot continue. A method
            # result, not graded, counted as not completed.
            score = dict(status="not_graded", grader_execution="not_run", qualified=False, reward=None,
                         task_success=False, task_success_basis=status,
                         reason="the method's own restore reported failure" if status == "native_restore_failed" else
                                "row stopped before completion: storage reached the row disk floor"
                                if status == "storage_exhausted" else checkpoint_failure_reason(driver, 1))
            atomic_json(output / "official-score.json", score)
            manifest["official_score"] = score
        # A restore not continued that then fails (an unproved drain) fails as before.
        if (recovery and getattr(recovery, "seeded", False) and recovery.fault_started and
                recovery.state["status"] in ("awaiting_semantic_trigger", "awaiting_continuation", "restored_not_continued")):
            recovery.state.update(status="failed", native_recovery_qualified=False, error=manifest["error"])
            recovery.event("failed", error=manifest["error"])
        if isinstance(error, RowStopped):
            if storage_guard:
                manifest["storage_guard"] = storage_guard.receipt()
            manifest["final_assessment"] = dict(status="not_applicable", attempt=attempt,
                reason="row stopped: storage reached the row disk floor" if status == "storage_exhausted" else
                       "row stopped: " + checkpoint_failure_reason(driver, 0))
        elif manifest.get("final_assessment", {}).get("status") == "awaiting_settlement":
            manifest["final_assessment"] = dict(status="unavailable", reason="no proven settled safe final state")
        events.emit("trial-error", classification=status, error=str(error))
    finally:
        from resource_collection import close_runtime
        active = sys.exception()
        if pending_interrupt is None and not isinstance(active, Exception) and isinstance(active, BaseException):
            pending_interrupt = active
        def terminal_storage():
            if resources.storage_collection_attempt is None:
                settled = False
                if worker and hasattr(worker,'drain'):
                    try:
                        settled = worker.drain().get('qualified') is True
                    except Exception as error:
                        manifest.setdefault('storage_collection_errors',[]).append(environment.redact(str(error)))
                try:
                    storage = resources.seal_storage(status=status,settled=settled,recovery=recovery)
                    manifest['storage'] = dict(artifact='storage-metrics.json',identity=storage.get('identity'),
                        coverage=storage.get('coverage'),sealed_before_scorer_cleanup=True)
                except Exception as error:
                    manifest.setdefault('storage_collection_errors',[]).append(environment.redact(str(error)))
            manifest['storage_collection_attempt']=resources.storage_collection_attempt
            resources.begin_window("cleanup", roles=["combined_host_harness", "task", "native_controller", "native_daemon"])
        initialization_cleanup = getattr(events, 'native_initialization_cleanup', None)
        cleanup = [dict(resource=row['resource'], error=environment.redact(row['error']))
            for row in (initialization_cleanup or {}).get('errors', [])]
        completed_close = list((initialization_cleanup or {}).get('completed_operations', []))
        if recovery:
            manifest.update(recovery=recovery.state, native_recovery_qualified=recovery.state['native_recovery_qualified'])
        if storage_guard:
            storage_guard.close()  # never raises; it only stops watching
            storage_guard.release()
        operations = [('terminal storage', terminal_storage)]
        operations.extend((('gate', lambda: gate.close() if gate and not agent_channels_closed else None),
            ('worker', lambda: worker.close() if worker else None), ('native', lambda: driver.close() if driver else None),
            ('relay', lambda: relay.close() if relay and not agent_channels_closed else None),
            ('scripted model', lambda: provider.__exit__(None, None, None) if provider else None),
            ('benchmark-control', lambda: control_owner.close() if control_owner else None)))
        try:
            closed = close_runtime(operations, redact=environment.redact, ownership_complete=runtime_started)
        except BaseException as error:
            closed = error.runtime_cleanup
            if pending_interrupt is None:
                pending_interrupt = error
        completed_close.extend(name for name in closed['completed_operations']
            if name != 'terminal storage' and (name != 'native' or initialization_cleanup is None))
        cleanup.extend(closed['errors'])
        def relay_directory():
            if relay_dir and not cleanup:
                relay_dir.rmdir()
                completed_close.append('relay-directory')
        try:
            tail = close_runtime((('relay-directory', relay_directory), ('workspace-lock', lock.close)), redact=environment.redact)
        except BaseException as error:
            tail = error.runtime_cleanup
            if pending_interrupt is None:
                pending_interrupt = error
        cleanup.extend(tail['errors'])
        try:
            manifest["runtime_cleanup"] = dict(state="failed" if cleanup else closed["state"],
                scope="inner trial runtime only; preparation and outer CRAB owner excluded",
                completed_operations=completed_close, errors=cleanup)
            if cleanup:
                manifest["cleanup_errors"] = cleanup
                status = "cleanup_error"
            if system == "crab":
                observed = getattr(worker, "resource_summary", None)
                manifest["task_resources"] = (dict(path="native/task-resources.json",
                    qualified=observed["task_observed_interval"]["qualified"], scope=observed["scope"],
                    whole_trial_totals=observed["whole_trial_totals"]) if observed else
                    dict(status="unavailable", value=None, reason="native task sampler did not produce a settled owned summary"))
            def resource_summary():
                resources.end(status=status, cleanup_errors=cleanup)
                manifest['trial_resources'] = 'trial-resources.json'
                if resources.parent_receipt:
                    manifest['owned_runtime_resources'] = resources.finished['owned_runtime_resources']
            try:
                endpoints = close_runtime((('cleanup window', lambda: resources.end_window('cleanup', status='failed' if cleanup else 'completed')),
                    ('whole trial window', lambda: resources.end_window('whole_trial', status='failed' if cleanup else 'completed')),
                    ('resource summary', resource_summary)), redact=environment.redact)
            except BaseException as error:
                endpoints = error.runtime_cleanup
                if pending_interrupt is None:
                    pending_interrupt = error
            if endpoints['errors']:
                cleanup.extend(endpoints['errors'])
                manifest['resource_collection_error'] = '; '.join(row['error'] for row in endpoints['errors'])
                manifest['runtime_cleanup'].update(state='failed', errors=cleanup)
                status = 'cleanup_error'
            manifest.update(acceptance=status, attempts=attempts, native_total_ledger=budget.ledger,
                            external_output_budget=shared.snapshot() if shared else None,
                            auditor_output_budget=auditor_budget.snapshot() if auditor_budget else
                                                  disabled_verifier_ledger() if verifier_off else None)
            if prompt_hook and getattr(prompt_hook, "receipt", None):
                manifest["native_recovery"] = prompt_hook.receipt
                manifest["native_recovery_qualified"] = bool(prompt_hook.receipt.get("native_recovery_qualified")) and not cleanup
                manifest["recovery_scope"] = "filesystem+process; same native Pi incarnation and original Goal"
            try:
                with events.path.open() as stream:
                    assessment = assess_records((json.loads(line) for line in stream if line.strip()), root=root,
                        source_ref="events.jsonl", semantic_reviews=protocol_reviews)
                manifest['protocol_integrity'].update({key:assessment[key] for key in ('assessment','review_coverage','findings','tool_commands')})
                manifest['clean_task_eligible'] = assessment['clean_task_eligible']
                atomic_json(output / 'protocol-integrity.json', manifest['protocol_integrity'])
            except Exception as error:
                manifest['protocol_integrity']['assessment_error'] = type(error).__name__
            try:
                manifest["evidence_export"] = finish_export(output, runtime, {system: getattr(driver, "receipt", {})}, binding,
                    **({"artifacts": lightweight_artifacts(output, events.path, artifact_attempts, worker, driver,
                        worker_outputs=worker_outputs, score=manifest.get("official_score")) +
                        [path for path in getattr(recovery, "evidence_artifacts", ()) if Path(path).is_file()]} if not complete_filesystem else {}))
            except Exception as error:
                manifest["evidence_export_error"] = environment.redact(str(error))
            if checkpoint_storage_scan(spec):
                checkpoint_storage_ledgers.extend(getattr(driver, 'checkpoint_storage_ledgers', ()))
                if getattr(driver, 'checkpoint_storage', None):
                    checkpoint_storage_ledgers.append(driver.checkpoint_storage['ledger'])
                native_ledger = spec.get('native_environment', {}).get('checkpoint_storage_ledger')
                if native_ledger:
                    checkpoint_storage_ledgers.append(native_ledger)
                manifest['checkpoint_storage'] = manifest_record(True, system, dict.fromkeys(checkpoint_storage_ledgers))
            manifest["whole_trial_timing"] = dict(begin_monotonic_ns=trial_started_ns,
                end_monotonic_ns=time.monotonic_ns(), clock="host-monotonic", scope="inner common trial through cleanup/evidence export; final manifest publication and outer CRAB owner excluded")
            atomic_json(output / "manifest.json", manifest)
            atomic_json(output / "status.json", dict(status=status, attempts=attempts, ledger=budget.ledger,
                                                      external_output_budget=manifest["external_output_budget"],
                                                      auditor_output_budget=manifest["auditor_output_budget"]))
        finally:
            if pending_interrupt is not None:
                pending_interrupt.runtime_cleanup = manifest.get('runtime_cleanup', dict(state='failed',
                    completed_operations=completed_close, errors=cleanup))
                raise pending_interrupt
    return manifest
