"""Evaluation identity and plan files for the existing common trial entry."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import math
from pathlib import Path


EVALUATION_FIELDS = {"schema_version", "phase", "purpose", "campaign_id", "block_id",
                     "repeat", "order_seed", "model_release", "plan_sha256", "trial_index", "spec_sha256"}
MODEL_RELEASE = "DeepSeek-V4.1-Flash-1017"
# A cohort declares only campaign_id and purpose; rows carry block_id/repeat/order_seed.
EVALUATION_DEFAULTS = dict(schema_version=1, phase="formal", repeat=1, order_seed=0, model_release=MODEL_RELEASE)


def validate_evaluation(spec, *, command, level):
    """Validate declared identity; an entry command never grants formal status."""
    if not isinstance(spec, dict):
        raise ValueError("trial spec must be an object")
    from events import logging_policy
    logging_policy(spec, command=command, experiment=command == "experiment")
    if "evaluation" not in spec:
        return {}
    value = spec["evaluation"]
    if not isinstance(value, dict) or set(value) - EVALUATION_FIELDS:
        raise ValueError("unknown evaluation fields or invalid evaluation object")
    # Without a declared phase, run/experiment are formal and test is readiness.
    value = {**EVALUATION_DEFAULTS, "phase": "formal" if command in ("run", "experiment") else "readiness", **value}
    required = {"purpose", "campaign_id", "block_id"}
    if required - set(value):
        raise ValueError("evaluation identity is incomplete: " + ", ".join(sorted(required - set(value))))
    if value["schema_version"] != 1:
        raise ValueError("evaluation schema_version must be 1")
    if value["phase"] not in ("readiness", "formal"):
        raise ValueError("unknown evaluation phase")
    if value["purpose"] not in ("timing", "recovery", "ablation"):
        raise ValueError("unknown evaluation purpose")
    for key in ("campaign_id", "block_id", "model_release"):
        if not isinstance(value[key], str) or not value[key].strip():
            raise ValueError("evaluation " + key + " must be nonempty text")
    for key, minimum in (("repeat", 1), ("order_seed", 0), ("trial_index", 0)):
        if key in value and (type(value[key]) is not int or value[key] < minimum):
            raise ValueError("evaluation " + key + " must be an integer >= " + str(minimum))
    if ("plan_sha256" in value) != ("trial_index" in value):
        raise ValueError("evaluation plan_sha256 and trial_index must be paired")
    for key in ("plan_sha256", "spec_sha256"):
        if key in value:
            _require_digest(value[key], "evaluation " + key)
    if value["phase"] == "formal":
        if command not in ("run", "experiment"):
            raise ValueError("formal evaluation requires run or experiment")
        model = spec.get("model", {})
        goal = spec.get("goal_capture", {})
        if not isinstance(model, dict) or not isinstance(goal, dict) or not isinstance(goal.get("auditor", {}), dict):
            raise ValueError("formal model, goal_capture and auditor must be objects")
        auditor = goal.get("auditor", {})
        # W4 rows: an open-loop script in the model's place and no verifier.
        scripted = bool(model.get("script"))
        # A Goal row whose verifier is disabled names no auditor.
        from auditing.core import verifier_disabled
        unverified = verifier_disabled(spec)
        if scripted:
            if model.get("fixture") is not True or goal.get("enabled") is not False or not model.get("script_sha256"):
                raise ValueError("a formal W4 row requires a fixture script with its digest and no Goal verifier")
        elif (model.get("fixture") or model.get("provider") != "deepseek" or
                model.get("id") != "deepseek-flash" or (not unverified and auditor.get("model") != "deepseek-flash") or
                value["model_release"] != MODEL_RELEASE):
            raise ValueError("formal evaluation requires live deepseek-flash agent/verifier and declared " + MODEL_RELEASE)
        from verification import official_score_policy, ORIGINAL_TASK_SCORE
        if official_score_policy(spec) != ORIGINAL_TASK_SCORE or not spec.get("task_manifest"):
            raise ValueError("formal evaluation requires the original task scorer")
        if not scripted and goal.get("enabled") is not True:
            raise ValueError("formal evaluation requires a native Goal row")
        # Resolved null is an explicit absent task limit, never a finite default.
        for key in ('wall_seconds', 'max_model_requests', 'max_total_output_tokens'):
            if key not in spec:
                raise ValueError('formal budget is unresolved: ' + key)
            number = spec[key]
            provenance_key = {'max_model_requests': 'max_requests', 'max_total_output_tokens': 'max_output_tokens'}.get(key, key)
            provenance = spec.get('budget_configuration', {}).get(provenance_key, {})
            if (number is not None and (type(number) not in (int, float) or not math.isfinite(number) or number <= 0)
                    or provenance.get('source') not in ('spec_guard', 'original_task', 'research_condition', 'not_limited')
                    or provenance.get('value') != number):
                raise ValueError('formal budget lacks original/research provenance: ' + key)
        allowances = [("model output", model.get("maxTokens", model.get("max_output_tokens")))]
        if not scripted and not unverified:
            allowances += [("verifier output", auditor.get("max_output_tokens")), ("verifier rounds", goal.get("max_rounds"))]
        for name, number in allowances:
            if type(number) is not int or number <= 0:
                raise ValueError("formal evaluation requires finite positive " + name + " allowance")
    elif command == "test" and level != "live":
        raise ValueError("evaluation readiness tasks require test --level live")
    return dict(value)


def _require_digest(value, name):
    if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError(name + " must be a SHA256 hex digest")


def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def spec_hash(spec):
    """Bind effective content, excluding only self-referential plan identity."""
    content = deepcopy(spec)
    for key in ("plan_sha256", "trial_index", "spec_sha256"):
        content.get("evaluation", {}).pop(key, None)
    return _hash(content)


def verify_spec_binding(spec):
    metadata = spec.get("evaluation", {})
    expected = metadata.get("spec_sha256")
    if metadata.get("phase") == "formal" and expected is None:
        raise ValueError("formal execution requires a frozen resolved spec_sha256")
    if expected is not None and expected != spec_hash(spec):
        raise ValueError("effective spec differs from frozen spec_sha256; materialize a new plan")


def plan_trials(path, *, args=None):
    """Capture and validate all effective rows once before any preparation."""
    from cli import parser, resolve_spec
    args = args or parser().parse_args(["experiment"])
    plan = json.loads(Path(path).read_text())
    if not isinstance(plan, dict) or set(plan) != {"trials"} or not isinstance(plan["trials"], list) or not plan["trials"]:
        raise ValueError("plan requires a nonempty trials list")
    resolved, outputs, bound_rows = [], set(), []
    for row in plan["trials"]:
        if not isinstance(row, dict) or set(row) not in ({"spec", "output"}, {"spec", "output", "spec_sha256"}):
            raise ValueError("plan rows reference spec/output and optional spec_sha256; resolve overrides into each spec")
        if any(not isinstance(row[key], str) or not row[key].strip() for key in ("spec", "output")):
            raise ValueError("plan spec/output must be nonempty paths")
        output = Path(row["output"]).resolve()
        if output in outputs:
            raise ValueError("plan output paths must be unique")
        outputs.add(output)
        spec, limits = resolve_spec(args, json.loads(Path(row["spec"]).read_text()))
        digest = spec_hash(spec)
        metadata = spec.get("evaluation", {})
        if metadata.get("phase") == "formal" and ("spec_sha256" not in row or
                not {"spec_sha256", "plan_sha256", "trial_index"} <= set(metadata)):
            raise ValueError("formal plan requires frozen row/spec/plan identities")
        if "spec_sha256" in row:
            _require_digest(row["spec_sha256"], "plan row spec_sha256")
            if row["spec_sha256"] != digest:
                raise ValueError("effective spec differs from frozen plan row; materialize a new plan")
        verify_spec_binding(spec)
        bound_rows.append(dict(row, spec_sha256=digest))
        resolved.append((spec, output, limits))
    plan_digest = _hash(dict(trials=bound_rows))
    for index, (spec, _, _) in enumerate(resolved):
        metadata = spec.get("evaluation")
        if metadata is not None:
            if metadata.get("plan_sha256", plan_digest) != plan_digest or metadata.get("trial_index", index) != index:
                raise ValueError("resolved spec differs from frozen plan identity")
            spec["evaluation"] = dict(metadata, plan_sha256=plan_digest, trial_index=index,
                                      spec_sha256=bound_rows[index]["spec_sha256"])
    return resolved


ROUTE_POLICIES = ("m2", "none", "fifo", "lru", "lru-write")
ROUTE_TABLE = 128


def route_policy(value):
    """(replacement policy, route limit) of an RegenFS row; no value means what ships."""
    value = {} if value is None else value
    if not isinstance(value, dict) or set(value) - {"policy", "route_limit"}:
        raise ValueError("agentfs_route_policy names only policy and route_limit")
    policy, limit = value.get("policy", "m2"), value.get("route_limit", ROUTE_TABLE)
    if policy not in ROUTE_POLICIES:
        raise ValueError("unknown replacement policy: " + str(policy))
    if type(limit) is not int or not 2 <= limit <= ROUTE_TABLE:
        raise ValueError("route limit out of range: " + str(limit))
    return policy, limit


# No bash call of an agent runs longer than this.
BASH_TIMEOUT_SECONDS = 1800


def default_bash_timeout(spec):
    """A row's limit unless its cohort names one. This is the only place that decides which rows have
    it: a W4 script row has none, since its bash is the load being measured (W4a git on BranchFS runs
    for its whole 7200 s), so the spec and hash of a W4 row do not change."""
    return None if spec.get("model", {}).get("script") else BASH_TIMEOUT_SECONDS


def materialize_plan(cohort, templates, protocol, output):
    """Write fully resolved specs and existing {trials:[{spec,output}]} shape.

    cohort rows select a named complete spec template and explicit system/arm;
    optional block_id/repeat/order_seed override protocol.evaluation identity.
    An optional protocol recovery block applies to every row, so a recovery
    cohort shares the task preparation and template of its timing cohorts.
    An optional protocol evaluation_execution likewise sets the measurement
    controls of every row, so a collection-off cohort shares one base with its
    collection-on twin; a template that already declares them is refused.
    An optional protocol agentfs_route_policy sets every RegenFS row's
    replacement policy and route limit.    An optional protocol bash_timeout_seconds replaces every row's limit on a
    bash call; otherwise default_bash_timeout decides.    This function prepares configuration only and never starts a task.
    """
    if (not isinstance(protocol, dict) or "evaluation" not in protocol
            or set(protocol) - {"evaluation", "recovery", "evaluation_execution", "agentfs_route_policy", "bash_timeout_seconds"}):
        raise ValueError("protocol contains only evaluation metadata, an optional recovery block, optional "
                         "evaluation_execution, optional agentfs_route_policy and optional bash_timeout_seconds; "
                         "budgets belong in complete templates")
    if "agentfs_route_policy" in protocol:
        route_policy(protocol["agentfs_route_policy"])
    if "bash_timeout_seconds" in protocol and (type(protocol["bash_timeout_seconds"]) is not int or protocol["bash_timeout_seconds"] <= 0):
        raise ValueError("bash_timeout_seconds must be a positive integer")
    if not isinstance(cohort, list) or not cohort:
        raise ValueError("cohort requires explicit trial rows")
    output = Path(output).resolve()
    if output.exists():
        raise FileExistsError("plan output exists; frozen plans are never overwritten")
    trials, specs = [], []
    for index, row in enumerate(cohort):
        if not isinstance(row, dict) or set(row) - {"template", "system", "arm", "block_id", "repeat", "order_seed"}:
            raise ValueError("cohort rows require template/system/arm and optional block/repeat/seed")
        if not {"template", "system", "arm"} <= set(row):
            raise ValueError("cohort rows require explicit template/system/arm")
        spec = deepcopy(templates[row["template"]])
        spec.update(system=row["system"], arm=row["arm"])
        if "recovery" in protocol:
            spec["recovery"] = deepcopy(protocol["recovery"])
        if "evaluation_execution" in protocol:
            if "evaluation_execution" in spec:
                raise ValueError("cohort evaluation_execution would override its template's measurement controls")
            spec["evaluation_execution"] = deepcopy(protocol["evaluation_execution"])
        if "agentfs_route_policy" in protocol:
            if row["system"] != "agentsfs":
                raise ValueError("agentfs_route_policy applies to RegenFS rows only")
            spec["agentfs_route_policy"] = deepcopy(protocol["agentfs_route_policy"])
        bash_timeout = protocol.get("bash_timeout_seconds", default_bash_timeout(spec))
        if bash_timeout is not None:
            spec["bash_timeout_seconds"] = bash_timeout
        metadata = dict(EVALUATION_DEFAULTS, **deepcopy(protocol["evaluation"]))
        metadata.update({key: row[key] for key in ("block_id", "repeat", "order_seed") if key in row})
        spec["evaluation"] = metadata
        from cli import parser, resolve_spec
        args = parser().parse_args(["experiment"])
        args.runtime_profile = spec.get("runtime_profile", args.runtime_profile)
        spec, _ = resolve_spec(args, spec)
        digest = spec_hash(spec)
        spec["evaluation"]["spec_sha256"] = digest
        specs.append(spec)
        trials.append(dict(spec=str(output / "specs" / (str(index) + ".json")),
                           output=str(output / "results" / str(index)), spec_sha256=digest))
    plan = dict(trials=trials)
    digest = _hash(plan)
    from events import atomic_json
    output.mkdir(parents=True)
    (output / "specs").mkdir()
    for index, spec in enumerate(specs):
        spec["evaluation"].update(plan_sha256=digest, trial_index=index)
        atomic_json(Path(trials[index]["spec"]), spec)
    atomic_json(output / "plan.json", plan)
    return plan


EXECUTION_FIELDS = {"schema_version", "purpose", "collection_enabled", "resource_sampling_interval_s",
                    "checkpoint_storage_scan", "config_sha256"}


def resolve_execution(spec):
    """Freeze measurement controls before the spec hash.

    Every evaluation spec gets the defaults: collection on with 0.25 s sampling
    and begin/end storage, no per-checkpoint scan. Native method work, Goal,
    protocol identities and the original scorer are never optional collectors.
    """
    from seeded_recovery import freeze_selection
    freeze_selection(spec)
    for retired in ("checkpoint_storage_scan", "storage_profile"):
        if retired in spec:
            raise ValueError(retired + " belongs in evaluation_execution")
    purpose = spec.get("evaluation", {}).get("purpose")
    if "evaluation_execution" not in spec and purpose is None:
        return spec
    declared = spec.get("evaluation_execution", {})
    if not isinstance(declared, dict) or set(declared) - EXECUTION_FIELDS:
        raise ValueError("unknown evaluation_execution fields")
    if purpose is not None and purpose not in ("timing", "recovery", "ablation"):
        raise ValueError("unknown evaluation purpose")
    if purpose == "timing" and spec.get("recovery", {}).get("enabled", False):
        raise ValueError("timing evaluation cannot enable registered recovery")
    enabled = declared.get("collection_enabled", True)
    interval = declared.get("resource_sampling_interval_s", .25)
    scan = declared.get("checkpoint_storage_scan", False)
    if type(enabled) is not bool or type(scan) is not bool or scan and not enabled:
        raise ValueError("collection_enabled/checkpoint_storage_scan must be booleans; a scan requires collection")
    if type(interval) not in (int, float) or not math.isfinite(interval) or not 0 < interval <= 60:
        raise ValueError("resource_sampling_interval_s must be finite in (0,60]")
    if declared.get("purpose", purpose) != purpose:
        raise ValueError("contradictory evaluation_execution purpose")
    effective = dict(schema_version=1, purpose=purpose, collection_enabled=enabled,
                     resource_sampling_interval_s=interval, checkpoint_storage_scan=scan)
    effective["config_sha256"] = _hash(effective)
    if "config_sha256" in declared and declared["config_sha256"] != effective["config_sha256"]:
        raise ValueError("evaluation_execution differs from frozen config_sha256")
    spec["evaluation_execution"] = effective
    return spec


def execution_configuration(spec):
    """Read canonical frozen controls; runtime never silently resolves defaults."""
    if "evaluation_execution" not in spec:
        return None
    captured = deepcopy(spec)
    resolve_execution(captured)
    if captured["evaluation_execution"] != spec["evaluation_execution"]:
        raise ValueError("evaluation_execution must be resolved before execution")
    return dict(captured["evaluation_execution"])


def complete_filesystem_checks(spec):
    """Keep mechanism checks; formal observation uses bounded evidence."""
    execution = execution_configuration(spec)
    if spec.get('evaluation', {}).get('purpose') == 'timing' and (spec.get('recovery') or {}).get('enabled') is True:
        raise ValueError('timing evaluation cannot enable registered recovery')
    recovery = spec.get('recovery') or {}
    seeded = recovery.get('enabled') is True and (recovery.get('selection') or {}).get('kind') in ('seeded-progress', 'scripted')
    if recovery.get('enabled') is True and not seeded:
        return True
    purpose = spec.get('evaluation', {}).get('purpose')
    if purpose == 'timing':
        return False
    if purpose == 'recovery' and seeded:
        return False
    return not (purpose == 'ablation' and execution is not None and recovery.get('enabled', False) is False)


def checkpoint_storage_scan(spec):
    return (spec.get('evaluation_execution') or {}).get('checkpoint_storage_scan', False)
