#!/usr/bin/env python3
"""Common Pi migration entry. Unsupported native paths fail explicitly."""
from __future__ import annotations

import argparse
from contextlib import nullcontext
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]


def runtime(setup=False, offline=False):
    from runtime_setup import inspect_runtime, setup_runtime
    result = setup_runtime(ROOT, offline=offline) if setup else inspect_runtime(ROOT)
    if not result.get("ready"):
        raise RuntimeError(result.get("reason", "fixed Pi runtime unavailable; run setup explicitly"))
    return result


def json_file(path):
    return json.loads(Path(path).read_text())


def unit_tests(path, name):
    """Load one test file as module `name`; distinct names keep equal stems in other directories apart."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return unittest.defaultTestLoader.loadTestsFromModule(module)


class ImportPathSuite(unittest.TestSuite):
    """Run tests with the import path they were loaded with, so no other suite's path changes their imports."""

    def __init__(self, tests, path):
        super().__init__(tests)
        self.path = path

    def run(self, result, debug=False):
        shared = sys.path[:]
        sys.path[:] = self.path
        try:
            return super().run(result, debug)
        finally:
            sys.path[:] = shared


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("command", choices=("setup", "test", "run", "experiment", "report", "monitor"))
    result.add_argument("--systems", default="nocp")
    result.add_argument("--system", choices=("nocp", "contextfs", "crab", "agentsfs", "branchfs", "deltafs-core", "deltabox"))
    result.add_argument("--variants", default="persistent,observe,base,opt")
    result.add_argument("--level", choices=("unit", "integration", "live"), default="unit")
    result.add_argument("--debug-logging", action="store_true", help="explicit content diagnostics for test only; forbidden for run and experiments")
    result.add_argument("--setup", action="store_true")
    result.add_argument("--offline", action="store_true")
    result.add_argument("--spec", type=Path, help="explicit bound task/workspace/model/public verifier JSON")
    result.add_argument("--plan", type=Path, help="explicit JSON trial list")
    result.add_argument("--batch-state", type=Path,
                        help="durable experiment ledger; default <plan-stem>.batch-state.json beside plan, independent of --output")
    result.add_argument("--suite")
    result.add_argument("--task")
    result.add_argument("--task-image-artifact", type=Path, help="checksum-bound original task image archive and metadata")
    result.add_argument("--source-cache", type=Path)
    result.add_argument("--swe-scorer-python", type=Path,
                        help="explicit --setup donor interpreter for the fixed source-bound SWE runtime; never installs dependencies")
    result.add_argument("--arm", choices=("persistent", "observe", "base", "opt"))
    result.add_argument("--recovery", choices=("round", "tool"),
                        help="enable the unchanged registered public task fault at a completed round or explicit pre-request tool boundary")
    result.add_argument("--output", type=Path)
    result.add_argument("--run", type=Path)
    result.add_argument("--view", choices=("pi_activity", "goal_verification_budget", "checkpoint_restore_gate", "resources_usage_errors_cleanup"))
    result.add_argument("--follow", action="store_true")
    result.add_argument("--tmux", action="store_true")
    result.add_argument("--native-config", type=Path, help="CRAB setup config or generated environment receipt")
    result.add_argument("--start-owned-daemon", action="store_true")
    result.add_argument("--native-build-dir", type=Path)
    result.add_argument("--contextfs-ebpf", choices=("on", "off"), default="on")
    result.add_argument("--crab-policy", choices=("manual", "auto", "both"), default="both")
    result.add_argument("--runtime-profile", choices=("native", "linux-criu"), default="linux-criu",
                        help="explicit common worker syscall profile; linux-criu forbids io_uring_setup and privilege gains")
    result.add_argument("--max-attempts", type=int)
    result.add_argument("--max-continuations", type=int)
    result.add_argument("--max-requests", type=int)
    result.add_argument("--max-tools", type=int)
    result.add_argument("--max-tokens", type=int)
    result.add_argument("--max-output-tokens", type=int, help="agent-only OUTPUT ceiling including reasoning across attempts and recovery; distinct from native TOTAL --max-tokens")
    result.add_argument("--wall-seconds", type=float)
    return result


def selected_systems(args):
    return [args.system] if args.system else args.systems.split(",")


def setup_systems(args, prepared):
    systems = selected_systems(args)
    result = {"runtime": prepared}
    for name in systems:
        if name in ("nocp", "common", "goal-verifier"):
            continue
        if name == "contextfs":
            from methods.contextfs import setup
            result[name] = setup(ROOT, offline=args.offline, ebpf=args.contextfs_ebpf == "on")
        elif name in ("crab", "common-crab", "common-crab-pending"):
            if not args.native_config:
                raise ValueError("CRAB setup requires --native-config with owned directory/dataset_prefix/base_image")
            from native_environment import prepare_crab_environment, inspect_crab_environment
            config = json_file(args.native_config)
            config["offline"] = args.offline
            environment = config if config.get("owner") == "agentsfs-pi-native" else prepare_crab_environment(ROOT, prepared, config)
            result[name] = inspect_crab_environment(ROOT, prepared, environment)
        elif name in ("agentsfs", "agentsfs-temp"):
            from agentsfs_setup import setup_agentfs
            result[name] = setup_agentfs(ROOT, offline=args.offline)
        elif name in ("registered-recovery-round", "registered-recovery-tool"):
            if not args.native_config:
                raise ValueError("registered recovery acceptance requires an immutable image --native-config")
            selected = json_file(args.native_config).get("system", "agentsfs")
            if selected == "agentsfs":
                from agentsfs_setup import setup_agentfs
                result[name] = setup_agentfs(ROOT, offline=args.offline)
            elif selected in ("branchfs", "deltafs-core"):
                from methods import branchfs, deltafs_core
                result[name] = (branchfs if selected == "branchfs" else deltafs_core).setup(ROOT, offline=args.offline)
            elif selected == "contextfs":
                from methods.contextfs import setup
                result[name] = setup(ROOT, offline=args.offline, ebpf=args.contextfs_ebpf == "on")
            elif selected == "crab":
                from native_environment import prepare_crab_environment, inspect_crab_environment
                config = json_file(args.native_config)
                reference = config.get("native_environment")
                if not isinstance(reference, dict):
                    raise ValueError("registered CRAB acceptance requires native_environment with an owned setup config or receipt")
                if "resource_accounting" in config:
                    reference = dict(reference, resource_accounting=config["resource_accounting"])
                environment = reference if reference.get("owner") == "agentsfs-pi-native" else prepare_crab_environment(
                    ROOT, prepared, dict(reference, offline=args.offline))
                result[name] = inspect_crab_environment(ROOT, prepared, environment)
            else:
                raise NotImplementedError("registered recovery acceptance has no native setup for " + selected)
        elif name in ("branchfs", "deltafs-core"):
            from methods import branchfs, deltafs_core
            result[name] = (branchfs if name == "branchfs" else deltafs_core).setup(ROOT, offline=args.offline)
        else:
            raise NotImplementedError(name + " Pi native setup is not qualified")
    return result


def resolve_budget(args, spec):
    """Resolve once; formal rows never inherit development quotas."""
    from goal import validate_budget_limits
    if "max_continuations_per_attempt" in spec:
        raise ValueError("max_continuations_per_attempt is retired; declare cumulative max_continuations in a new spec")
    values, metadata = {}, {}
    formal = spec.get("evaluation", {}).get("phase") == "formal"
    declared = spec.get("budget_configuration", {})
    # (CLI attribute, existing/public spec key, Budget field, current default)
    fields = (("max_attempts", "max_attempts", "max_attempts", 3),
              ("max_continuations", "max_continuations", "max_continuations", 3),
              ("max_requests", "max_model_requests", "max_requests", 100),
              ("max_tools", "max_tools", "max_tools", 300),
              ("max_tokens", "max_tokens", "max_tokens", None),
              ("max_turns", "max_turns", "max_turns", None),
              ("wall_seconds", "wall_seconds", "wall_seconds", 1800))
    for flag, key, field, default in fields:
        explicit = getattr(args, flag, None)
        previous = declared.get(flag, {})
        value = explicit if explicit is not None else spec.get(key, None if formal else default)
        source = "cli" if explicit is not None else "spec" if key in spec else "default"
        if formal:
            if value is not None and (previous.get('value') != value or previous.get('source') not in (('research_condition', 'spec_guard') if key == 'wall_seconds' else ('research_condition',))):
                raise ValueError('formal budget requires an explicit research condition or original source: ' + key)
            source = previous.get('source') if value is not None else 'not_limited'
            spec[key] = value
        if explicit is None and previous.get("value") == value and previous.get("source") in ("spec", "default", "cli", "spec_guard"):
            source = previous["source"]
        values[field] = value
        metadata[flag] = (dict(previous) if source == 'spec_guard' and previous.get('value') == value
                          else dict(value=value, source=source))
    validate_budget_limits(values)
    if not formal and any(value is None for key, value in values.items() if key not in ('max_tokens', 'max_turns')):
        raise ValueError('readiness/development limits require explicit finite controller bounds')
    if not formal and "max_turns" in spec and spec["max_turns"] is None:
        raise ValueError("max_turns must be a positive integer when declared")
    if formal:
        values['max_recoveries'] = None
    spec["max_model_requests"] = values["max_requests"]
    if formal or args.max_output_tokens is not None or "max_total_output_tokens" in spec:
        output = args.max_output_tokens if args.max_output_tokens is not None else spec.get("max_total_output_tokens")
        if output is not None and (type(output) is not int or output <= 0):
            raise ValueError("max_total_output_tokens must be a positive integer")
        spec["max_total_output_tokens"] = output
        previous = declared.get("max_output_tokens", {})
        source = "cli" if args.max_output_tokens is not None else "spec"
        if args.max_output_tokens is None and previous.get("value") == output and previous.get("source") in ("spec", "default", "cli", "spec_guard"):
            source = previous["source"]
        if formal:
            if output is not None and previous != dict(value=output, source='research_condition'):
                raise ValueError('formal output budget requires an explicit research condition')
            source = 'research_condition' if output is not None else 'not_limited'
        elif output is None:
            raise ValueError('max_total_output_tokens must be a positive integer')
        metadata["max_output_tokens"] = dict(value=output, source=source)
    spec["budget_configuration"] = metadata
    return values


def resolve_spec(args, spec):
    """Resolve effective CLI/spec configuration without preparing or executing."""
    if not isinstance(spec, dict):
        raise ValueError("trial spec must be an object")
    if getattr(args, 'debug_logging', False):
        spec['debug_logging'] = True
    from events import logging_policy
    logging_policy(spec, command=args.command, experiment=args.command == 'experiment')
    for key in ("model", "goal_capture"):
        if key in spec and not isinstance(spec[key], dict):
            raise ValueError(key + " must be an object")
    from verification import official_score_policy
    official_score_policy(spec)
    if args.system:
        spec["system"] = args.system
    if args.arm:
        spec["arm"] = args.arm
    if args.recovery:
        spec["recovery"] = dict(enabled=True, **({"boundary": "tool"} if args.recovery == "tool" else {}))
    if args.native_build_dir:
        spec["native_build_dir"] = str(args.native_build_dir)
    limits = resolve_budget(args, spec)
    from task_preparation import resolve_execution_watchdog, bind_original_grader_runtime
    resolve_execution_watchdog(spec, limits)
    bind_original_grader_runtime(ROOT, spec)
    spec["runtime_profile"] = args.runtime_profile
    from evaluation import validate_evaluation, resolve_execution
    metadata = validate_evaluation(spec, command=args.command, level=args.level)
    if metadata:
        spec["evaluation"] = metadata
    resolve_execution(spec)
    # Freeze every effective native limit, not only the CLI's request guard.
    for field, key in (("max_attempts", "max_attempts"), ("max_continuations", "max_continuations"),
                       ("max_requests", "max_model_requests"), ("max_tools", "max_tools"),
                       ("max_tokens", "max_tokens"), ("wall_seconds", "wall_seconds")):
        spec[key] = limits[field]
    from auditing.core import goal_policy
    if spec.get("goal_capture", {}).get("enabled") is True:
        from audited_runner import policy_specification
        from types import SimpleNamespace
        policy, _, _ = policy_specification(spec, SimpleNamespace(max_requests=limits["max_requests"]))
        goal_policy(policy)
    else:
        goal_policy(spec)
    return spec, limits


def run_spec(args, prepared, spec, output, native_setup=None, *, resolved_limits=None):
    from events import logging_policy
    logging_policy(spec, command=args.command, experiment=args.command == "experiment")
    from goal import Budget
    from runner import run_trial
    if resolved_limits is None:
        spec, limits = resolve_spec(args, spec)
        from evaluation import verify_spec_binding
        verify_spec_binding(spec)
    else:
        # Experiment passes the captured, completely validated row. Do not
        # re-read its file or apply CLI options a second time after preflight.
        limits = resolved_limits
    if not output:
        raise ValueError("--output is required; failed trial evidence is never overwritten")
    from copy import deepcopy
    from batch import write_closure, closure_path
    from temporary_state import prepare_spec
    if output.exists() or closure_path(output).exists():
        raise ValueError("trial output or row closure already exists; failed evidence is never overwritten")
    bound_spec = deepcopy(spec)
    begin = time.monotonic_ns()
    allocation_possible, outer_closed = bool(args.setup), False
    result = None
    cleanup = dict(state="unknown", scope="complete run_spec preparation/runtime/outer owner")
    try:
        spec = prepare_spec(ROOT, spec, output.with_name(output.name + "-temporary-preparation"), setup=args.setup)
        owner = nullcontext()
        if spec.get("system") == "crab":
            from native_environment import inspect_crab_environment, owned_crab_runtime
            reference = (native_setup or {}).get("crab") or (json_file(args.native_config) if args.native_config else spec.get("native_environment"))
            if not reference:
                raise ValueError("CRAB common task requires a verified native environment or explicit --native-config --setup")
            if reference.get("owner") != "agentsfs-pi-native":
                if not args.setup:
                    raise ValueError("CRAB setup config requires explicit --setup; otherwise pass its environment.json receipt")
                from native_environment import prepare_crab_environment
                reference = prepare_crab_environment(ROOT, prepared, dict(reference, offline=args.offline))
            environment = inspect_crab_environment(ROOT, prepared, reference)
            spec["native_environment"] = environment
            from evaluation import checkpoint_storage_scan, complete_filesystem_checks
            from registered_recovery import enabled as recovery_enabled
            owner = owned_crab_runtime(ROOT, output, environment, start_daemon=args.start_owned_daemon,
                                       gate_log=recovery_enabled(spec),
                                       evaluation_execution=spec.get("evaluation_execution"),
                                       known_outputs=[output] if not complete_filesystem_checks(spec) else None,
                                       checkpoint_storage=(dict(workdir=spec["workdir"], task_identity=spec["identity"])
                                           if checkpoint_storage_scan(spec) else None))
        allocation_possible = True
        with owner:
            result = run_trial(ROOT, spec, prepared, output, Budget(**limits), logging_command=args.command)
        outer_closed = True
        if spec.get("system") == "crab":
            result = json_file(output / "manifest.json")
        return result
    finally:
        if not allocation_possible:
            cleanup.update(state="confirmed", reason="read_only_preparation_failed_before_runtime_allocation")
        elif outer_closed and isinstance(result, dict):
            inner = result.get("runtime_cleanup") or {}
            cleanup.update(state=inner.get("state", "unknown"), inner=inner)
            if spec.get("system") == "crab":
                parent = output.with_name(output.name + "-crab-resources") / "owned-crab-parent.json"
                try:
                    receipt = json_file(parent)
                    proved = (args.start_owned_daemon and receipt.get("daemon_shutdown", {}).get("qualified") is True
                              and not receipt.get("cleanup_errors") and not receipt.get("removal_errors")
                              and (not receipt.get("cgroup_path") or receipt.get("cleanup_qualified") is True))
                    cleanup["outer_owner"] = dict(path=str(parent), sha256=hashlib.sha256(parent.read_bytes()).hexdigest())
                    if not proved:
                        cleanup.update(state="unknown", reason="crab_outer_owner_closure_unproven")
                except (OSError, ValueError):
                    cleanup.update(state="unknown", reason="crab_outer_owner_receipt_unavailable")
        score = (result or {}).get('official_score') or {}
        if isinstance(score, dict) and score.get('retained_owner_cleanup_required') is not True and (
                'container_removed' in score or score.get('cleanup_error') or score.get('container_name') or
                score.get('grader_execution') == 'completed'):
            removed = score.get('container_removed')
            cleanup['fresh_scorer'] = dict(container_removed=removed, cleanup_error=score.get('cleanup_error'))
            if removed is not True:
                if cleanup.get('state') != 'failed':
                    cleanup['state'] = 'failed' if removed is False else 'unknown'
                cleanup['reason'] = 'fresh_original_scorer_cleanup_not_confirmed'
        write_closure(bound_spec, output, cleanup, result,
                      timing=dict(begin_monotonic_ns=begin, end_monotonic_ns=time.monotonic_ns(),
                                  clock="CLI process monotonic_ns", scope="run_spec including outer owner; excludes ledger and final row-closure publication"))


def profile_binding(value):
    fields = ("name", "launcher_sha256", "policy", "capability_limitation")
    if not isinstance(value, dict) or any(key not in value for key in fields):
        raise ValueError("runtime profile descriptor/hash is missing")
    return {key: value[key] for key in fields}


def report(directory, output=None):
    directory = Path(directory)
    if directory.is_file():
        from reporting import batch_report
        return batch_report(ROOT, directory, output)
    rows = []
    # A fixture publishes one canonical wrapper around its real inner trial.
    # Select the shallowest run frontier so its child does not become another trial.
    candidates = sorted(directory.rglob("manifest.json"),
                        key=lambda path: (len(path.relative_to(directory).parts), str(path)))
    manifests, owners = [], []
    for path in candidates:
        if any(owner == path.parent or owner in path.parent.parents for owner in owners):
            continue
        value = json_file(path)
        if (not isinstance(value, dict) or not isinstance(value.get("system"), str) or not value["system"].strip() or
                not isinstance(value.get("acceptance", value.get("status")), str) or
                not value.get("acceptance", value.get("status")).strip()):
            continue
        manifests.append((path, value))
        owners.append(path.parent)
    for path, data in manifests:
        profile = data.get("runtime_profile") or {}
        try:
            binding = profile_binding(profile)
            profile_hash = hashlib.sha256(json.dumps(binding, sort_keys=True).encode()).hexdigest()
        except ValueError:
            profile_hash = None
        status = data.get("acceptance", data.get("status"))
        calibration = data.get("calibration_profile", data.get("timing_profile", data.get("timing")))
        from reporting import trial_data
        recovery = data.get("recovery") or {}
        rows.append(dict(path=str(path.parent), system=data.get("system"), method=data.get("method", data.get("system")), arm=data.get("arm"),
                         source_policy=data.get('source_policy'), patched=data.get('patched'),
                         recovery_boundary=data.get("boundary", recovery.get("boundary")),
                         continuation_contract=recovery.get("continuation_contract"),
                         auditor_replay_contract=data.get("auditor_replay_contract"),
                         runtime_artifact_id=data.get("runtime_artifact_id"),
                         runtime_manifest_sha256=data.get("runtime_manifest_sha256"),
                         runtime_profile=profile.get("name"), runtime_profile_sha256=profile_hash,
                         profile_launcher_sha256=profile.get("launcher_sha256"),
                         status=status, evaluation=data.get("evaluation"),
                         checkpoint_storage_scan=(data.get("evaluation_execution") or {}).get("checkpoint_storage_scan",
                             (data.get("checkpoint_storage") or {}).get("enabled", False)),
                         native_recovery_qualified=data.get("native_recovery_qualified") is True,
                         recovery_scope=data.get("recovery_scope"), policy=data.get("policy"),
                         calibration_profile=calibration,
                         temporary_state_profile=data.get("temporary_state_profile"),
                         paid_model=data.get("paid_model"), error=data.get("error"),
                         data=trial_data(ROOT, path.parent, data)))
    if not rows:
        raise ValueError("no Pi run manifests found")
    for row in rows:
        for name in ("phase", "purpose", "campaign_id", "model_release"):
            row["evaluation_" + name] = (row.get("evaluation") or {}).get(name)
        storage = row['data'].get('storage') or {}
        final_storage = storage.get('final') or {}
        for name in ('comparison_kind','accounting_revision','state_scope','qualifications','difference_semantics'):
            row['storage_'+name]=final_storage.get(name)
        for name in ('total_retained_bytes','current_state_only_bytes','checkpoint_overhead_bytes','storage_amplification'):
            observed = final_storage.get(name) or {}
            column = name if name.startswith('storage_') else 'storage_'+name
            row[column] = observed.get('value')
            row[column+'_status'] = observed.get('status','unavailable')
            if name in ('total_retained_bytes','current_state_only_bytes'):
                row[column+'_basis'] = observed.get('basis')
    result = dict(schema_version=1, trials=rows, trial_count=len(rows),
                  accepted=sum(row["status"] in ("passed", "verified") for row in rows),
                  accepted_scope="acceptance or fixture status only; not original task scoring",
                  native_recovery_qualified=sum(row["native_recovery_qualified"] for row in rows))
    groups = {}
    for row in rows:
        dimensions = ("system", "method", "source_policy", "patched", "arm", "policy", "recovery_boundary", "continuation_contract", "auditor_replay_contract", "runtime_artifact_id", "runtime_manifest_sha256",
                      "runtime_profile", "runtime_profile_sha256", "calibration_profile", "temporary_state_profile",
                      "storage_comparison_kind", "storage_accounting_revision", "storage_state_scope",
                      "evaluation_phase", "evaluation_purpose", "evaluation_campaign_id", "evaluation_model_release", "checkpoint_storage_scan")
        bindings = {name: row[name] for name in dimensions}
        key = json.dumps(bindings, sort_keys=True, separators=(",", ":"))
        group = groups.setdefault(key, dict(bindings, trial_count=0, accepted=0,
            accepted_scope=result["accepted_scope"], native_recovery_qualified=0))
        group["trial_count"] += 1
        group["accepted"] += int(row["status"] in ("passed", "verified"))
        group["native_recovery_qualified"] += int(bool(row["native_recovery_qualified"]))
    result["groups_by_system_and_runtime_profile"] = list(groups.values())
    if output:
        output = Path(output)
        output.mkdir(exist_ok=True, parents=True)
        (output / "report.json").write_text(json.dumps(result, indent=2) + "\n")
        with (output / "trials.csv").open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows({key: json.dumps(value, sort_keys=True) if isinstance(value, (dict, list)) else value
                              for key, value in row.items()} for row in rows)
    return result


def validate_task_options(args):
    """Check preparation options before runtime setup or any trial launch."""
    if args.swe_scorer_python is not None and not (args.setup or args.command == 'setup'):
        raise ValueError('SWE donor interpreter requires explicit --setup')
    if args.command == 'experiment' and (args.suite or args.task or args.swe_scorer_python):
        raise ValueError('experiment requires already prepared and frozen plan rows; prepare with setup --suite/--task before freezing')
    if args.suite or args.task:
        if not args.suite or not args.task or not args.spec or not args.output:
            raise ValueError('original task preparation requires --suite, --task, --spec and fresh --output')
        if args.command not in ('setup', 'run', 'test') or args.command == 'test' and args.level != 'live':
            raise ValueError('suite/task preparation requires setup, run, or test --level live')
        if args.suite != 'swe-bench-verified' and args.task_image_artifact is None:
            raise ValueError('original non-SWE task preparation requires --task-image-artifact')
    if args.swe_scorer_python is not None and args.command not in ('setup', 'run') and not (args.command == 'test' and args.level == 'live'):
        raise ValueError('SWE donor setup requires setup, run, or test --level live')
    if args.swe_scorer_python is not None and args.suite not in (None, 'swe-bench-verified'):
        raise ValueError('SWE donor interpreter is only supported for swe-bench-verified')


def prepare_selected_task(args, spec, *, output=None):
    from task_preparation import prepare_task
    return prepare_task(ROOT, suite=args.suite, task=args.task, template=spec,
        output=output or args.output.with_name(args.output.name + '-preparation'),
        image_artifact=args.task_image_artifact, offline=args.offline, source_cache=args.source_cache,
        setup=args.setup or args.command == 'setup', swe_scorer_python=args.swe_scorer_python)


def main(argv=None):
    argv = list(argv if argv is not None else sys.argv[1:])
    args = parser().parse_args(argv)
    if args.debug_logging and args.command != 'test':
        raise ValueError('--debug-logging is only allowed with the explicit test command')
    validate_task_options(args)
    if args.command == "test":
        # Real runs execute as root in the VM with umask 022. A stricter login
        # umask would leave fixture directories untraversable for task users.
        os.umask(0o022)
    if args.command == "test" and args.level == "unit":
        if args.setup:
            runtime(setup=True, offline=args.offline)
        launch = sys.path[:]
        suite = unittest.defaultTestLoader.discover(str(ROOT / "benchmark/harness/tests/pi"), pattern="test_*.py")
        for directory in (ROOT / "benchmark/harness/agentsfs/tests", ROOT / "benchmark/harness/auditing/tests"):
            sys.path.insert(0, str(directory))
            for path in sorted(directory.glob("test_*.py")):
                if path.stem == "test_real_pi":
                    continue  # actual managed SDK suites belong to integration
                suite.addTests(unit_tests(path, path.stem))
        test_root = ROOT / "benchmark/harness/tests"
        sys.path.insert(0, str(test_root))  # controller suites import their sibling suites
        for path in sorted(test_root.glob("test_*.py")):
            suite.addTests(unit_tests(path, path.stem))
        retained = [*sorted((ROOT / "benchmark/harness/trace/tests").glob("test_*.py")),
                    *sorted((ROOT / "benchmark/harness/live/tests").glob("test_*.py"))]
        for path in retained:
            suite.addTests(unit_tests(path, "pi_retained_" + path.stem))
        # The other offline suites (DEV.md "Source and commit checks") load and run with the path of their own
        # `python -m unittest` command from the checkout root: the root in place of this script's directory,
        # after the start directory for `discover -s`.
        shared, checkout = sys.path[:], [str(ROOT), *launch[1:]]
        for directory in ("scripts/tests", "benchmark/tasks/tests", "baseline/harness/tests", "baseline/harness"):
            sys.path[:] = checkout if directory == "scripts/tests" else [str(ROOT / directory), *checkout]
            tests = [unit_tests(path, directory.replace("/", "_") + "_" + path.stem)
                     for path in sorted((ROOT / directory).glob("test_*.py"))]
            suite.addTest(ImportPathSuite(tests, sys.path[:]))
        sys.path[:] = shared
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if args.command == "report":
        print(json.dumps(report(args.run or args.output, args.output), indent=2))
        return 0
    if args.command == "monitor":
        from monitor import views, open_tmux, MonitorState
        if not args.run:
            raise ValueError("monitor requires --run")
        if args.tmux:
            session = open_tmux(args.run)
            if sys.stdout.isatty():
                return subprocess.call(["tmux", "attach-session", "-t", session["session"]])
            print(json.dumps(session))
            return 0
        try:
            state = MonitorState(args.run) if args.follow else None
            while True:
                data = state.update() if state else views(args.run)
                data = data[args.view] if args.view else data
                if args.follow and sys.stdout.isatty():
                    print("\033[2J\033[H", end="")
                print(json.dumps(data, indent=2 if sys.stdout.isatty() or not args.follow else None), flush=True)
                if not args.follow:
                    return 0
                time.sleep(1)
        except KeyboardInterrupt:
            return 0
    trials = None
    if args.command == "experiment":
        if not args.plan:
            raise ValueError("experiment requires an explicit --plan JSON")
        from evaluation import plan_trials
        trials = plan_trials(args.plan, args=args)
    prepared = runtime(setup=args.setup or args.command == "setup", offline=args.offline)
    setup = setup_systems(args, prepared) if args.setup or args.command == "setup" else None
    if args.command == "setup":
        if args.suite or args.task:
            task_spec = prepare_selected_task(args, json_file(args.spec), output=args.output)
            setup["task"] = dict(identity=task_spec["identity"], spec=str(args.output / "spec.json"))
        elif args.swe_scorer_python is not None:
            from runtime_setup import prepare_original_graders
            setup["swe_runtime"] = prepare_original_graders(ROOT, ["swe-bench-verified"], offline=args.offline,
                swe_donor_python=args.swe_scorer_python)["swe-bench-verified"]
        print(json.dumps(setup, indent=2))
        return 0
    if args.command == "test" and args.level == "integration":
        if not args.output:
            raise ValueError("integration requires a new --output directory")
        results = []
        from fixtures.sdk_acceptance import acceptance as sdk_acceptance
        results.append(sdk_acceptance(ROOT, prepared, args.output / "pi-sdk"))
        for system in selected_systems(args):
            if system in ("nocp", "contextfs"):
                from recovery import fixture_acceptance
                build = args.native_build_dir
                if system == "contextfs" and not build:
                    from methods.contextfs import prepared_build
                    build = Path((setup.get(system) if setup else
                                  prepared_build(ROOT, ebpf=args.contextfs_ebpf == 'on'))['build_dir'])
                results.append(fixture_acceptance(ROOT, prepared, args.output / system, system, build, args.runtime_profile))
            elif system == "crab":
                from fixtures.crab_acceptance import acceptance
                from native_environment import owned_crab_runtime, inspect_crab_environment
                if not args.native_config:
                    raise ValueError("CRAB integration requires generated --native-config environment.json")
                environment = setup.get("crab") if setup else json_file(args.native_config)
                environment = inspect_crab_environment(ROOT, prepared, environment)
                if environment.get('resource_accounting', {}).get('delegated_parent') is not None:
                    raise RuntimeError('direct CRAB fixture does not support delegated accounting; use registered-recovery-tool or common-crab')
                owner = owned_crab_runtime(ROOT, args.output, environment,
                    start_daemon=args.start_owned_daemon, results=results, gate_log=True)
                with owner:
                    import site
                    site.addsitedir(str(Path(environment["installed_package"]).parent))
                    import crab
                    if Path(crab.__file__).resolve().parent != Path(environment["installed_package"]).resolve():
                        raise RuntimeError("CRAB import resolves outside the verified untouched installed artifact")
                    policies = ("manual", "auto") if args.crab_policy == "both" else (args.crab_policy,)
                    for policy in policies:
                        results.append(acceptance(ROOT, args.output / ("crab-" + policy), environment, policy, args.runtime_profile))
            elif system in ("agentsfs", "agentsfs-temp"):
                from fixtures.agentsfs_acceptance import acceptance
                from agentsfs_setup import inspect_agentfs
                if not args.native_config:
                    raise ValueError("RegenFS integration requires --native-config with an immutable Pi-capable image")
                config = json_file(args.native_config)
                native = setup.get(system) if setup else inspect_agentfs(ROOT)
                if not native.get("ready"):
                    raise RuntimeError("RegenFS userspace tools not ready; run explicit --setup")
                config.update(tools=native["tools"], native_setup=native)
                if system == "agentsfs-temp":
                    from temporary_state import prepare_spec
                    config.setdefault("temporary_state_profile", dict(id="workspace-temp-alias-v1",
                                      backing_root=".agentsfs-tmp", base_image_id=config["image"]))
                    config.setdefault('task_state_profile', dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state'))
                    config = prepare_spec(ROOT, dict(config, workdir="/app"),
                                          args.output / "temporary-image-preparation", setup=args.setup)
                for arm in args.variants.split(","):
                    results.append(acceptance(ROOT, prepared, args.output / (system + "-" + arm), config, arm, args.runtime_profile))
            elif system in ("registered-recovery-round", "registered-recovery-tool"):
                from fixtures.registered_recovery_acceptance import acceptance
                if not args.native_config:
                    raise ValueError("registered recovery acceptance requires an immutable image --native-config")
                config = json_file(args.native_config)
                selected = config.get("system", "agentsfs")
                if config.get('temporary_state_profile'):
                    from temporary_state import prepare_spec
                    config = prepare_spec(ROOT, dict(config, workdir='/app'), args.output / 'temporary-image-preparation', setup=args.setup)
                owner = nullcontext()
                if selected == "contextfs":
                    from methods.contextfs import prepared_build
                    config["native_build_dir"] = str(args.native_build_dir or
                        (setup[system]["build_dir"] if setup else
                         prepared_build(ROOT, ebpf=args.contextfs_ebpf == 'on')['build_dir']))
                elif selected == "crab":
                    from native_environment import owned_crab_runtime, inspect_crab_environment
                    environment = inspect_crab_environment(ROOT, prepared,
                        setup[system] if setup else config.get("native_environment"))
                    if "resource_accounting" in config:
                        environment = dict(environment, resource_accounting=config["resource_accounting"])
                    config.update(native_environment=environment)
                    if not config.get('temporary_state_profile'):
                        config['image'] = environment['image']
                    owner = owned_crab_runtime(ROOT, args.output / system, environment,
                        start_daemon=args.start_owned_daemon, results=results, gate_log=True)
                with owner:
                    results.append(acceptance(ROOT, prepared, args.output / system, config,
                        "tool" if system.endswith("-tool") else "round", args.runtime_profile))
            elif system in ("common-crab", "common-crab-pending"):
                from fixtures.common_acceptance import acceptance
                from native_environment import owned_crab_runtime, inspect_crab_environment
                if not args.native_config:
                    raise ValueError("CRAB common controller integration requires --native-config")
                environment = setup.get(system) if setup else json_file(args.native_config)
                environment = inspect_crab_environment(ROOT, prepared, environment)
                owner = owned_crab_runtime(ROOT, args.output / system, environment,
                    start_daemon=args.start_owned_daemon, results=results, gate_log=True)
                with owner:
                    config = dict(system="crab", image=environment["image"], native_environment=environment)
                    if system == "common-crab-pending":
                        config["fault_variant"] = "pending-response"
                    results.append(acceptance(ROOT, prepared, args.output / system, config, args.runtime_profile))
            elif system in ("common", "goal-verifier"):
                from fixtures.common_acceptance import acceptance, verifier_acceptance
                if not args.native_config:
                    raise ValueError("common controller acceptance requires --native-config with immutable task image")
                config = json_file(args.native_config)
                if config.get('temporary_state_profile'):
                    from temporary_state import prepare_spec
                    config = prepare_spec(ROOT, dict(config, workdir='/app'), args.output / 'temporary-image-preparation', setup=args.setup)
                selected_acceptance = verifier_acceptance if system == "goal-verifier" else acceptance
                results.append(selected_acceptance(ROOT, prepared, args.output / system, config, args.runtime_profile))
            elif system in ("branchfs", "deltafs-core"):
                from fixtures.external_fs_acceptance import acceptance
                from methods import branchfs, deltafs_core
                if not args.native_config:
                    raise ValueError(system + " integration requires --native-config with an immutable task image")
                config = json_file(args.native_config)
                if config.get('temporary_state_profile'):
                    from temporary_state import prepare_spec
                    config = prepare_spec(ROOT, dict(config, workdir='/app'), args.output / 'temporary-image-preparation', setup=args.setup)
                native = setup.get(system) if setup else ({"branchfs": branchfs, "deltafs-core": deltafs_core}[system]).inspect_setup(ROOT)
                if not native.get("ready"):
                    raise RuntimeError(system + " native tools not ready; run explicit --setup")
                config["native_setup"] = native
                results.append(acceptance(ROOT, prepared, args.output / system, config, system, args.runtime_profile))
            else:
                raise NotImplementedError(system + " Pi integration not qualified; no native success is fabricated")
        print(json.dumps(results, indent=2))
        return 0 if all(item["status"] == "passed" for item in results) else 1
    if args.command in ("run", "test"):
        if not args.spec:
            raise ValueError("run/live requires --spec with explicit model/auditor policy or a bound prepared task")
        spec = json_file(args.spec)
        if args.suite or args.task:
            spec = prepare_selected_task(args, spec)
        elif args.setup and (args.swe_scorer_python is not None or
                (spec.get('execution_contract', {}).get('suite') or spec.get('task_identity', {}).get('suite') or
                 spec.get('identity', '').partition(':')[0]) == 'swe-bench-verified'):
            from task_preparation import bind_original_grader_runtime
            bind_original_grader_runtime(ROOT, spec, setup=True, offline=args.offline,
                                         swe_scorer_python=args.swe_scorer_python)
        result = run_spec(args, prepared, spec, args.output, native_setup=setup)
        print(json.dumps(result, indent=2))
        from batch import COMPLETED
        return 0 if result["acceptance"] in COMPLETED else 1
    if args.command == "experiment":
        from batch import run_batch, execution_identity, durable_owner
        state = args.batch_state or args.plan.with_name(args.plan.stem + ".batch-state.json")
        value = run_batch(args.plan, state, trials, execution_identity(ROOT, prepared),
                          lambda spec, output, limits: run_spec(args, prepared, spec, output,
                              native_setup=setup, resolved_limits=limits), owner=durable_owner(ROOT, prepared))
        print(json.dumps(value, indent=2))
        if value["state"] == "paused":
            return 2
        from batch import COMPLETED
        return 0 if all(row["acceptance"] in COMPLETED for row in value["rows"]) else 1
    raise ValueError("unsupported command")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, RuntimeError, NotImplementedError, FileNotFoundError) as exc:
        print(json.dumps(dict(status="unavailable", error=str(exc))), file=sys.stderr)
        raise SystemExit(2)
