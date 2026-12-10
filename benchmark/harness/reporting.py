"""Metadata-only Pi report projections using the original metric helpers."""
import hashlib
import csv
import json
from pathlib import Path

from task_preparation import component
from tool_metrics import collect_tool_metrics, checkpoint_cost_summary


# Rows that ended before completion as a result of the method.
STOPPED = ('storage_exhausted', 'native_restore_failed', 'native_checkpoint_failed')


def timed_out_failure(score):
    """The original verifier exceeded the task's own timeout: scored as a task failure."""
    return (isinstance(score, dict) and score.get('grader_execution') == 'timed_out' and
            score.get('timed_out') is True and score.get('outer_timed_out') is not True and
            score.get('status') == 'failed' and score.get('qualified') is True and score.get('task_success') is False)

# Original scorer outcomes set by a method's limitation, not by the agent's work:
# the report lists such rows apart from the verifier/scorer agreement (R4).
# Each entry is (kind, method or None for any, signatures all present in the output).
# ContextFS (EPERM for special files) and BranchFS (no mknod) cannot create a
# FIFO, and the task's /tmp is in the method workspace, so valgrind cannot start
#.
# ContextFS copies the whole contiguous dirty segment on every sequential write
#. fix-ocaml-gc's scorer clones
# the OCaml fork (a 530 MB pack) into the workspace, and the image's git 2.43
# index-pack writes the pack 4 KiB at a time: the receive slows until the server
# cancels it, so the tests never run.
# A failed clone on another method is not this limitation.
METHOD_LIMITATIONS = (
    ('valgrind_vgdb_fifo_unsupported', None, (b'valgrind: fatal error: vgdb FIFOs cannot be created',)),
    ('contextfs_sequential_write_scorer_clone', 'contextfs',
     (b"Cloning into 'ocaml-original'...", b'fatal: fetch-pack: invalid index-pack output')),
)


def method_limitation(directory, system=None):
    """The first known method-limitation signature in the row's original scorer output, else None."""
    directory = Path(directory)
    for log in sorted(directory.glob('official-score/verify-*/verifier-output.log')):
        output = log.read_bytes()
        for kind, method, signatures in METHOD_LIMITATIONS:
            if method in (None, system) and all(signature in output for signature in signatures):
                return dict(kind=kind, scope='original scorer output', artifact=artifact(log, directory))
    return None


# Tools that keep working in a reduced mode when a method's filesystem lacks
# something, so nothing fails and every outcome check passes: the row only runs
# slower. Each entry is (kind, signature). GNU make cannot create its jobserver
# FIFO in /tmp on ContextFS (no special files) and runs -j1 instead of -j8
#.
DEGRADED_EXECUTION = (
    ('make_jobserver_unavailable_serial', b'jobserver unavailable: using -j1'),
)


def degraded_execution(directory):
    """Known reduced-mode warnings in the row's original scorer output: kind, line count and artifact."""
    directory = Path(directory)
    found = []
    for log in sorted(directory.glob('official-score/verify-*/verifier-output.log')):
        output = log.read_bytes()
        for kind, signature in DEGRADED_EXECUTION:
            count = output.count(signature)
            if count:
                found.append(dict(kind=kind, count=count, scope='original scorer output', artifact=artifact(log, directory)))
    return found

# A row whose agent ran against a failing or stalled upstream model.
# Around 08:51-09:12 UTC the upstream first slowed and from 08:53:41 to
# 09:04:49 UTC answered HTTP 503: on seven rows Pi gave up after three 503s,
# and on an eighth the request after a 503 took 639 s for one output token and
# spent the row's budget. Such a row's completion and duration say nothing
# about the method: the figures leave it out of completion rates, of the
# end-to-end ratio and of what a restore cost after it, keep its per-call
# metrics (they exclude model time) and prefer a rerun of the same row. Only
# the agent worker's requests count: the gate's wire records (verifier and
# auditor requests go to auditor-wire).
# A request is degraded when the upstream answered 5xx, or when it took longer
# than UPSTREAM_SLOW_REQUEST_S from the gate's receipt to its completion while
# producing fewer than UPSTREAM_SLOW_OUTPUT_TOKENS_PER_S output tokens a second
# (or reporting no usage). Duration alone is not enough: a normal long output
# can exceed the request threshold while writing hundreds of tokens a second,
# so the rate decides.
UPSTREAM_SLOW_REQUEST_S = 120
UPSTREAM_SLOW_OUTPUT_TOKENS_PER_S = 10


def upstream_degraded(directory):
    """Whether the row's agent met a failing or stalled upstream: the kinds
    (HTTP 5xx; stalled requests, over UPSTREAM_SLOW_REQUEST_S and under
    UPSTREAM_SLOW_OUTPUT_TOKENS_PER_S) with their counts, the longest request
    and each degraded request's wire record. flagged is None when the row has
    no wire records (no agent request reached the gate)."""
    directory = Path(directory)
    records = sorted((directory / 'wire').glob('*/metadata.json'))
    scope = 'agent worker model requests at the gate (wire/*/metadata.json); verifier and auditor requests are not read'
    if not records:
        return dict(flagged=None, reason='no agent wire records', scope=scope)
    statuses, slow, longest, evidence = {}, 0, None, []
    for path in records:
        record = json.loads(path.read_text())
        status, received, completed = record.get('status'), record.get('received_monotonic_ns'), record.get('completed_monotonic_ns')
        seconds = (completed - received) / 1e9 if type(received) is int and type(completed) is int else None
        longest = seconds if seconds is not None and (longest is None or seconds > longest) else longest
        usage = record.get('usage') or {}
        tokens = usage.get('completion_tokens', usage.get('output_tokens'))
        failed = type(status) is int and 500 <= status <= 599
        stalled = (seconds is not None and seconds > UPSTREAM_SLOW_REQUEST_S and
                   (type(tokens) is not int or tokens / seconds < UPSTREAM_SLOW_OUTPUT_TOKENS_PER_S))
        if failed:
            statuses[str(status)] = statuses.get(str(status), 0) + 1
        slow += stalled
        if failed or stalled:
            evidence.append(dict(artifact(path, directory), status=status, seconds=seconds, output_tokens=tokens))
    kinds = ([dict(kind='upstream_http_5xx', count=sum(statuses.values()), statuses=statuses)] if statuses else []) + (
        [dict(kind='stalled_request', count=slow)] if slow else [])
    return dict(flagged=bool(kinds), kinds=kinds, requests=len(records), max_request_seconds=longest,
                slow_request_seconds=UPSTREAM_SLOW_REQUEST_S, slow_output_tokens_per_s=UPSTREAM_SLOW_OUTPUT_TOKENS_PER_S,
                evidence=evidence, scope=scope)


def upstream_flagged(row):
    return ((row.get('data') or {}).get('upstream_degraded') or {}).get('flagged') is True


def artifact(path, directory):
    path, directory = Path(path), Path(directory)
    return dict(path=str(path.relative_to(directory)), bytes=path.stat().st_size,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def unavailable(reason, scope):
    return dict(status="unavailable", value=None, reason=reason, scope=scope)


def score_coverage(score):
    """Derived report coverage, never edits the official result or batch ledger."""
    import math
    score = score or {}
    if timed_out_failure(score):
        return dict(qualified=True, reward=None, task_success=False,
                    basis='original verifier exceeded the task timeout: task failure')
    execution = score.get('verifier_execution') or {}
    report = execution.get('report') or {}
    executed = report.get('executed_tests')
    reward = score.get('reward')
    finite_reward = type(reward) in (int,float) and math.isfinite(reward)
    denied = (score.get('status') == 'infrastructure_error' or execution.get('qualified') is False or
        execution.get('integrity_unchanged') is False or report.get('passed') is False or
        score.get('qualified') is False or score.get('timed_out') is True or score.get('outer_timed_out') is True)
    witness = (execution.get('qualified') is True and report.get('passed') is True and
        type(executed) is int and executed > 0 and score.get('status') in ('passed','failed'))
    top = score.get('qualified') is True and score.get('grader_execution') == 'completed'
    qualified = False if denied else True if (finite_reward and (witness or top) or top and reward is None) else None
    return dict(qualified=qualified, reward=reward,
        task_success=(score['task_success'] if 'task_success' in score else None if reward is None else reward == 1) if qualified is True else None,
        basis='original verifier_execution/report' if witness else 'original top-level grader execution' if top else 'unavailable_or_denied')


def trial_data(root, directory, manifest):
    directory = Path(directory)
    original = component("pi_original_metric_report", Path(root) / "benchmark/harness/live/report.py")
    resources = []
    for path in sorted(directory.glob("container-*/task-resources.json")):
        captured = json.loads(path.read_text())
        raw = captured.get("metrics", {})
        projected, qualification = original.resource_metrics(raw)
        # The unchanged helper knows historical scope names as well. Only its
        # real combined domain and diagnostics apply here; raw task scopes and
        # their native units are retained without relabeling them as OpenClaw.
        selected = {key: value for key, value in projected.items() if key.startswith(
            ("combined.", "sampling.", "instrumentation.", "guest_diagnostic."))}
        resources.append(dict(artifact=artifact(path, directory), actual_scoped_metrics=raw,
            original_metric_projection=selected, owned_lifetime_qualified=qualification.get("combined", False),
            registration=captured.get("registration"), finalization=captured.get("finalization"),
            other_domains=captured.get("other_domains"), whole_trial_totals=captured.get("whole_trial_totals")))
    native_resources = directory / "native/task-resources.json"
    if native_resources.is_file():
        observed = json.loads(native_resources.read_text())
        resources.append(dict(artifact=artifact(native_resources, directory), actual_scoped_metrics=observed,
            native_task_observed_interval=observed.get("task_observed_interval"),
            native_restore_intervals=observed.get("restore_intervals"), scope=observed.get("scope"),
            owned_runtime_resources=observed.get("owned_runtime_resources"), additive_with_parent=False,
            other_domains=observed.get("other_domains"), whole_trial_totals=observed.get("whole_trial_totals"),
            original_metric_projection=unavailable("native runc intervals use their explicit task scope, not Docker lifetime labels",
                                                   "exact original sampler segment metrics retained in actual_scoped_metrics")))
    trial_resource_path = directory / "trial-resources.json"
    trial_resources = unavailable("trial role resource artifact absent", "owned userspace roles")
    if trial_resource_path.is_file():
        observed = json.loads(trial_resource_path.read_text())
        roles = observed.get('roles', {})
        independent = [row for row in roles.values() if not row.get('included_in')]
        full = bool(independent) and all(row.get('final_counter_qualified') is True and row.get('disjoint') is True
            and isinstance(row.get('metrics'), dict) and row['metrics'].get('cpu_seconds', {}).get('status') == 'ok'
            for row in independent) and observed.get('whole_trial_totals', {}).get('status') == 'ok'
        trial_resources = dict(artifact=artifact(trial_resource_path, directory), **observed)
        from resource_collection import window_counter_deltas
        for window in trial_resources.get('windows', []):
            if window.get('phase') == 'execution' and 'task_begin' in window and 'task_end' in window:
                # Re-project retained endpoints only; keep original deltas/status
                # and raw bytes intact, including interrupted/untimed windows.
                window['counter_deltas_recomputed'] = window_counter_deltas(window)
        trial_resources['coverage'] = dict(status='full' if full else 'partial',
            reason=None if full else 'actual complete disjoint counters are not available for every owned role')
        if not full:
            trial_resources['whole_trial_totals'] = unavailable('actual complete disjoint lifetime counters are not proven', 'owned userspace roles')
    storage_path = directory / "storage-metrics.json"
    storage = (dict(artifact=artifact(storage_path, directory), metrics=original.storage_metrics(json.loads(storage_path.read_text())))
               if storage_path.is_file() else unavailable("native storage collector artifact absent", "retained native storage; no zero inferred"))
    if storage_path.is_file():
        retained_storage = json.loads(storage_path.read_text())
        for key in ('identity','configuration_identity','checkpoint_inventory','per_run_growth','checkpoint_growth','native_components',
                    'coverage','outcome','final_settlement_proven','collection_wall_ns','sealed_before_scorer_cleanup',
                    'accounting_revision','collection_mode','detail_collection','harness_records','storage_layout'):
            if key in retained_storage:
                storage[key] = retained_storage[key]
        for storage_component in ('purpose_groups','native_domains','purpose_inode_ledger'):
            storage[storage_component]={boundary:(retained_storage.get(boundary) or {}).get(storage_component) for boundary in ('initial','final')}
        for boundary in ('initial','final'):
            storage[boundary] = (retained_storage.get(boundary) or {}).get('per_run')
        # How each boundary flushed (every method's begin syncfs; a ZFS method's
        # zpool sync at both) and, at begin, how the storage is configured: the
        # mount options of the filesystems holding the method's roots and a ZFS
        # dataset's compression/dedup/recordsize/... and its pool's ashift.
        storage['boundary_flush'] = {boundary: dict(
            filesystems=(retained_storage.get(boundary) or {}).get('storage_flush'),
            zpool_sync=((retained_storage.get(boundary) or {}).get('zfs') or {}).get('pool_sync'))
            for boundary in ('initial','final')}
        storage['storage_configuration'] = (retained_storage.get('initial') or {}).get('storage_configuration')
        storage['collection_costs'] = {}
        for name, value, source, scope in (
            ('initial_snapshot', (retained_storage.get('initial') or {}).get('collection_wall_ns'),
             'initial.collection_wall_ns', 'initial storage snapshot collection'),
            ('final_snapshot', (retained_storage.get('final') or {}).get('collection_wall_ns'),
             'final.collection_wall_ns', 'final storage snapshot; contained in end seal'),
            ('end_seal', retained_storage.get('collection_wall_ns'), 'collection_wall_ns',
             'end seal including native inventory, final snapshot and settlement bookkeeping')):
            valid = type(value) is int and value >= 0
            storage['collection_costs'][name] = dict(value=value if valid else None, unit='ns',
                status='ok' if valid else 'unavailable', reason=None if valid else 'source_duration_absent_or_invalid',
                source='storage-metrics.json#'+source, scope=scope, clock='producer monotonic elapsed')
        storage['collection_costs']['final_snapshot']['additive_with_end_seal'] = False
    attempt_rows = manifest.get("attempts")
    attempts = []
    if isinstance(attempt_rows, list):
        for row in attempt_rows:
            safe = {key: row.get(key) for key in ("attempt", "audit_attempt_id", "recovery_prefix", "recovery_transition", "native_goal_id", "native_goal_status", "execution_status", "assessment_context", "assessment_native_goal_id", "controlled_stop", "worker_error", "native_total_ledger")}
            audit = row.get("audit") or {}
            safe["public_audit"] = {key: audit.get(key) for key in ("outcome", "transport_id", "error", "budget", "verification_scope")}
            verification = row.get("verification") or {}
            safe["public_verification"] = {key: verification.get(key) for key in ("status", "exit_code", "timed_out", "cleanup_completed")}
            attempts.append(safe)
    score_path = directory / "official-score.json"
    score = json.loads(score_path.read_text()) if score_path.is_file() else manifest.get("official_score")
    if isinstance(score, dict):
        original_score = score
        score = {key: original_score.get(key) for key in ("status", "reward", "verifier_exit_code", "timed_out", "error", "qualification")}
        if isinstance(original_score.get('verifier_execution'),dict):
            execution=original_score['verifier_execution']
            score['verifier_execution']={k:execution.get(k) for k in ('qualified','integrity_unchanged')}
            score['verifier_execution']['report']={k:(execution.get('report') or {}).get(k) for k in
                ('passed','executed_tests','recorded_tests','passed_tests','failed_tests')}
        if 'outer_timed_out' in original_score:
            score['outer_timed_out']=original_score['outer_timed_out']
        for key in ("grader_execution", "qualified", "raw_reward", "task_success", "task_success_basis", "original_status", "metric_direction", "primary_metric", "container_removed", "retained_owner_cleanup_required", "cleanup_error"):
            if key in original_score:
                score[key] = original_score[key]
        if isinstance(original_score.get("original_rewards"), dict):
            score["original_rewards"] = {key: value for key, value in original_score["original_rewards"].items()
                if value is None or type(value) in (int, float)}
        original_payload = original_score.get('original_rewards') or {}
        if isinstance(original_payload, dict):
            score['original_reason_available'] = 'reason' in original_payload
            if isinstance(original_payload.get('subscores'), list):
                score['original_subscore_count'] = len(original_payload['subscores'])
        if isinstance(original_score.get("stage_execution"), dict):
            score["stage_execution"] = {name: {key: row[key] for key in ("completed", "exception_type", "judge_exceptions") if key in row}
                for name, row in original_score["stage_execution"].items() if isinstance(row, dict)}
        if isinstance(original_score.get("artifacts"), dict):
            score["artifacts"] = {name: {key: row[key] for key in ("sha256", "bytes") if key in row}
                for name, row in original_score["artifacts"].items() if isinstance(row, dict)}
            score["original_score_artifact"] = dict(
                artifact(score_path, directory) if score_path.is_file() else dict(path="manifest.json#official_score"),
                scope="private full original scorer receipt, including subscores and additional_data; summary omits private report bodies")
    else:
        score = unavailable("official scorer not executed", "official task scoring; separate from public audit")
    native_files = [directory / name for name in ("checkpoint.json", "checkpoints.json", "native-restore.json", "native-inspect.json",
        "native-schedule-timeline.json", "native-gate-debug.json", "common-native-recovery.json", "oci-task.json",
        "selective-history-proof.json", "namespace-inventory-probe.json", "temporary-spill-proof.json", "pending-response-proof.json")]
    native_recovery = manifest.get("native_recovery") or {}
    checkpoint = native_recovery.get("checkpoint")
    if checkpoint is None and (directory / "checkpoint.json").is_file():
        checkpoint = json.loads((directory / "checkpoint.json").read_text())
    native_storage = (dict(scope=checkpoint.get("scope"), checkpoint_id=checkpoint.get("checkpoint_id"),
        process_images=[{key: image.get(key) for key in ("directory", "file_count", "size_bytes")}
                        for image in checkpoint.get("native_runtime_images", [])],
        zfs_snapshots=checkpoint.get("native_zfs_snapshots"),
        semantics="native CRIU bytes and exact ZFS property observations; retained references are not a durable post-cleanup backup")
        if isinstance(checkpoint, dict) else unavailable("native process/ZFS checkpoint receipt absent", "native storage observations"))
    native_events = []
    native_fence = None
    from events import fence_event
    events_path = directory / "events.jsonl"
    if events_path.is_file():
        with events_path.open() as stream:
            for line in stream:
                line = line.removesuffix('\n')
                event = json.loads(line)
                native_fence = native_fence or fence_event([event])
                if event.get("event") not in {"restore-started", "restored", "checkpoint-completed", "external-save-started",
                                              "external-save-completed", "external-restore-started", "external-restore-completed"}:
                    continue
                receipt = event.get("receipt") or {}
                native_events.append(dict(event=event["event"], monotonic_ns=event.get("monotonic_ns"),
                    timestamp_ns=event.get("timestamp_ns"), outer_identity=event.get("identity"),
                    checkpoint_id=event.get("checkpoint", receipt.get("checkpoint_id")), scope=event.get("scope", receipt.get("scope")),
                    policy=receipt.get("policy", event.get("policy")), identifier=event.get("identifier"),
                    source_event_sha256=hashlib.sha256(line.encode()).hexdigest(),
                    clock="outer host observer monotonic ns; native logger clocks remain in their original artifacts"))
    process_paths = [*directory.glob("container-*/resources.json"), directory / "resources.json"]
    process_samples = [dict(artifact=artifact(path, directory), metrics=json.loads(path.read_text()))
                       for path in sorted(set(process_paths)) if path.is_file()]
    tool_sources = [directory / name for name in (
        "native/controller/service-events.jsonl", "native/metrics.json",
        "native/native-schedule-timeline.json", "native-schedule-timeline.json", "trial-resources.json", "checkpoints.json") if (directory / name).is_file()]
    tool_metrics = collect_tool_metrics(events_path, tool_sources,
                                        commands=(manifest.get('protocol_integrity') or {}).get('tool_commands'),
                                        system=manifest.get('system'))
    tool_metrics['checkpoint_summary'] = checkpoint_cost_summary(tool_metrics, manifest.get('system'),
        storage.get('checkpoint_inventory'))
    storage['checkpoint_tools'] = checkpoint_tool_alignment(storage.get('checkpoint_inventory'), tool_metrics.get('tools'))
    storage['initial_point'] = initial_point(storage.get('checkpoint_growth'), storage['checkpoint_tools'],
                                             (storage.get('initial') or {}).get('total_retained_bytes'), manifest.get('system'))
    storage['unattributed_retained'] = unattributed_retained(storage.get('checkpoint_growth'), storage['initial_point'],
                                                             storage.get('per_run_growth'),
                                                             (storage.get('initial') or {}).get('total_retained_bytes'))
    assessment = manifest.get("final_assessment") or {}
    recovery = manifest.get("recovery") or {}
    recovery_result = dict(
        status=recovery.get("status"), reason=(recovery.get("reason") or "")[:1024] or None,
        selection=recovery.get("selection"), completed_tool_count=recovery.get("completed_tool_count"),
        stop_tool_count=recovery.get("stop_tool_count"), target_tool_count=recovery.get("target_tool_count"),
        drawn_target_tool_count=recovery.get("drawn_target_tool_count"),
        target_boundary_tool_count=recovery.get("target_boundary_tool_count"),
        rollback_tool_distance=recovery.get("rollback_tool_distance"), filesystem_equivalence=recovery.get("filesystem_equivalence"),
        boundary=recovery.get("boundary"), continuation_contract=recovery.get("continuation_contract"),
        native_recovery_qualified=recovery.get("native_recovery_qualified") is True,
        fired=(True if recovery.get("restored") or any(row.get("event") == "fault-confirmed" for row in recovery.get("events", []))
               else False if recovery.get("status") in ("not_triggered", "not_applicable") else None),
        restore_attempted=recovery.get("restore_attempted"),
        restores=resumption_paths(oracle_sidecar_absent(rollback_spans(recovery.get("restores"), tool_metrics, storage, native_events), directory),
                                  manifest.get("system")),
        restored=bool(recovery.get("restored")), continued=recovery.get("status") == "restored_and_continued",
        artifacts=[artifact(path, directory) for path in
            (directory / "registered-recovery" / name for name in
             ("state.json", "recovery-pair.json", "session-restored.json", "session-final.json")) if path.is_file()])
    return dict(protocol_integrity=manifest.get("protocol_integrity"), clean_task_eligible=manifest.get("clean_task_eligible"),
        event_logging=manifest.get("event_logging"), evaluation=manifest.get("evaluation", {}),
        evaluation_execution=manifest.get("evaluation_execution"), checkpoint_storage=checkpoint_storage_data(directory, manifest.get("checkpoint_storage")), whole_trial_timing=manifest.get("whole_trial_timing"),
        filesystem_oracle=manifest.get("filesystem_oracle"), final_workspace_oracle=manifest.get("final_workspace_oracle"),
        runtime_cleanup=manifest.get("runtime_cleanup"), budget_configuration=manifest.get("budget_configuration", {}),
        source_policy=manifest.get('source_policy'), patched=manifest.get('patched'),
        final_assessment={name: assessment.get(name) for name in ("status", "reason", "attempt", "audit_attempt_id", "outcome", "assessment_context", "native_goal_id", "verifier", "verifier_calls")},
        native_total_ledger=manifest.get("native_total_ledger", manifest.get("native_session_ledger")),
        external_output_budget=manifest.get("external_output_budget"), auditor_output_budget=manifest.get("auditor_output_budget"),
        fixture_http_ledger=manifest.get("outer_ledger", manifest.get("fixture_http")),
        attempts=attempts if isinstance(attempt_rows, list) else unavailable("per-attempt records absent", "bounded outer attempts"),
        owned_runtime_resources=manifest.get("owned_runtime_resources"),
        tool_metrics=tool_metrics, official_score=score, method_limitation=method_limitation(directory, manifest.get('system')), degraded_execution=degraded_execution(directory),
        upstream_degraded=upstream_degraded(directory),
        native_checkpoint_failure=manifest.get("native_checkpoint_failure"), native_fence=native_fence,
        trial_resources=trial_resources, resources=resources or unavailable("qualified task-container resource artifact absent", "actual task cgroup"),
        node_process_diagnostics=process_samples or unavailable("process diagnostic artifact absent", "single Node process only; not task descendants"),
        storage=storage, native_schedule=manifest.get("native_schedule_evidence"), native_policy=manifest.get("native_policy"),
        native_storage_observations=native_storage, native_save_restore_events=native_events,
        native_point=manifest.get("native_point"), native_point_artifact_sha256=manifest.get("native_point_artifact_sha256"),
        recovery_scope=manifest.get("recovery_scope"), recovery=recovery_result,
        native_artifacts=[artifact(path, directory) for path in native_files if path.is_file()],
        aggregation=unavailable("cross-trial resource/calibration domains are not all qualified; peaks are not additive",
                                "whole-trial CPU/RSS/io/storage totals"))


# The task tools K, j and j' count (seeded_recovery.TOOLS); Goal tools are not among them.
TASK_TOOLS = ('read', 'write', 'edit', 'bash')
# A ContextFS restore first saves the current tree (its redo point), after the stop.
RESTORE_SAFETY_TRIGGERS = ('before-restore', 'before-tree-restore')
ROLLBACK_SCOPES = dict(
    rollback_tool_calls="task tool calls (read, write, edit, bash: what K and j' count) the restore discarded: "
                        "stop_tool_count K minus target_tool_count j'; the same rule for every method",
    rollback_model_requests="agent model requests from the target boundary j' to the stop: the request at j' counts "
                            "(the restored state is before it, its reply is discarded), the stop request does not (the "
                            "gate holds it before upstream, unanswered); Pi transport requests (provider.request) of the "
                            "agent worker, each at the task tools ended before it on the worker clock; verifier and auditor "
                            "requests are host audit events, outside this source; the same source and rule for every method",
    rollback_discarded_checkpoints="the method's own checkpoints in the final inventory completed after the restore "
                                   "target and before the restore began, all discarded by it; a method result for "
                                   "reference, not part of the target: methods checkpoint at different points (after "
                                   "mutating tools, before and after each tool, in request windows), so the count does "
                                   "not compare across methods")


def rollback_spans(restores, tool_metrics, storage, native_events):
    """Each restore record with what the rollback crossed (Fig 6). A row
    without a restore (not_triggered,
    NoCP) gets none.

    rollback_tool_calls is K - j' (stop_tool_count - target_tool_count).
    rollback_model_requests counts the agent's model requests from j' to K
    with one source and rule for every method: Pi's transport requests
    (provider.request) of the agent worker in the stop's recovery epoch, each
    at the number of task tools that had ended before it on the worker clock
    (counts carry over from earlier epochs). Only a request boundary has a
    target (j' ends the reply holding tool j), and the restored state is
    before the request issued there, so that request counts. The stop request
    does not: the gate held it before upstream and it was never answered
    (a stop at the end of a prompt has none). So it counts the requests at
    tool counts j' to K - 1, every reply the restore discarded, text-only and
    failed ones included. It stays missing, with the reason, when the stop
    epoch's tool ends do not reproduce K or j' is not one of its request
    boundaries.    rollback_discarded_checkpoints counts the method's own checkpoints in the
    final inventory (storage.checkpoint_tools) completed after the restore
    target and before the restore began, on the target's completion clock.
    The restore had begun by the earliest of the method's restore-started
    receipt (CRAB, BranchFS, DeltaFS-core), the safety point its restore saves
    first (ContextFS) and the first tool start after it. It is a method result
    for reference: methods checkpoint at different points, so it does not
    compare across methods."""
    import bisect
    if not isinstance(restores, list) or not restores:
        return restores
    ends, starts, issued = {}, {}, {}
    for tool in (tool_metrics or {}).get('tools') or []:
        epoch, bounds = (tool.get('identity') or {}).get('recoveryEpoch'), tool.get('source_boundaries') or {}
        if bounds.get('start'):
            starts.setdefault(epoch, []).append(bounds['start'][0])
        if tool.get('tool') in TASK_TOOLS and bounds.get('admitted') and bounds.get('end'):
            ends.setdefault(epoch, []).append(bounds['end'][0])  # counted like seeded recovery: admitted, then ended
    for provider in (tool_metrics or {}).get('providers') or []:
        if len(provider.get('key') or []) == 6:
            issued.setdefault(provider['key'][3], []).append(provider)
    epochs = sorted(epoch for epoch in ends if type(epoch) is int)
    began = sorted((event for event in native_events or [] if event.get('event') in ('restore-started', 'external-restore-started')),
                   key=lambda event: event.get('monotonic_ns') or 0)
    began = began if len(began) == len(restores) else []
    storage = storage if isinstance(storage, dict) else {}
    alignment = storage.get('checkpoint_tools')
    rows = alignment.get('rows') if isinstance(alignment, dict) else None
    safety = {str(entry.get('checkpoint_id')) for entry in storage.get('checkpoint_inventory') or []
              if isinstance(entry, dict) and (entry.get('native_receipt') or {}).get('trigger') in RESTORE_SAFETY_TRIGGERS}

    def metric(name, value, basis):
        return dict(value=value, unit='count', status='ok', reason=None, scope=ROLLBACK_SCOPES[name], basis=basis)

    def missing(name, reason):
        return unavailable(reason, ROLLBACK_SCOPES[name])

    def model_requests(epoch, stop, target):
        if epoch is None:
            return missing('rollback_model_requests', 'no task tool ends with a recovery epoch')
        before = sum(len(ends[earlier]) for earlier in epochs if earlier < epoch)
        own = ends.get(epoch, [])
        if before + len(own) != stop:
            return missing('rollback_model_requests', "the stop epoch's task tool ends do not reproduce stop_tool_count")
        if target < before:
            return missing('rollback_model_requests', 'the target precedes the recovery epoch of the stop')
        clocks = {end.get('clock_domain') for end in own}
        marks = sorted(end.get('monotonic_ns') for end in own if end.get('monotonic_ns') is not None)
        if len(clocks) > 1 or None in clocks or len(marks) != len(own):
            return missing('rollback_model_requests', "the stop epoch's task tool ends lack one worker clock")
        counts = []
        for request in issued.get(epoch, []):
            at, clock = request.get('started_ns'), (request.get('duration') or {}).get('clock_domain')
            if at is None or clock is not None and clock not in clocks:
                return missing('rollback_model_requests', "a request of the stop epoch lacks its start on the tools' worker clock")
            counts.append(before + bisect.bisect_left(marks, at))
        if target not in counts:
            return missing('rollback_model_requests', "j' is not a request boundary of the stop epoch")
        if any(count > stop for count in counts) or counts.count(stop) > 1:
            return missing('rollback_model_requests', 'requests were issued past the stop count')
        return metric('rollback_model_requests', sum(target <= count < stop for count in counts),
                      "provider.request at task tool counts j' to K - 1 in recovery epoch %d" % epoch)

    def discarded_checkpoints(index, epoch, point):
        name = 'rollback_discarded_checkpoints'
        if not isinstance(rows, list) or not isinstance(point, str):
            return missing(name, 'checkpoint alignment or restore point absent')
        # RegenFS names a seeded point by its generation, the inventory's checkpoint_id.
        found = [row for row in rows if str(row.get('checkpoint_id')) == point
                 or point.endswith('-generation-' + str(row.get('checkpoint_id')))]
        if len(found) != 1 or found[0].get('at_ns') is None or found[0].get('basis') == 'sampled':
            return missing(name, 'the restore target has no completion time in the final inventory')
        clock, begin = found[0]['clock'], found[0]['at_ns']
        if any(row.get('at_ns') is None or row.get('clock') != clock for row in rows):
            return missing(name, 'inventory checkpoints lack a completion time on one clock')
        bounds = [began[index].get('monotonic_ns' if clock == 'monotonic' else 'timestamp_ns')] if began else []
        bounds += [row['at_ns'] for row in rows if str(row.get('checkpoint_id')) in safety and row['at_ns'] > begin]
        bounds += [start.get('received_monotonic_ns') if clock == 'monotonic' else
                   start['timestamp_ms'] * 1000000 if start.get('timestamp_ms') is not None else None
                   for start in (starts.get(epoch + 1, []) if epoch is not None else [])]
        bounds = [bound for bound in bounds if bound is not None]
        if not bounds:
            return missing(name, 'no restore start on the checkpoint completion clock')
        return metric(name, sum(begin < row['at_ns'] < min(bounds) for row in rows),
                      'final inventory completions after the target point and before the restore began (' + clock + ' clock)')

    result = []
    for index, restore in enumerate(restores):
        if not isinstance(restore, dict):
            result.append(restore)
            continue
        stop, target = restore.get('stop_tool_count'), restore.get('target_tool_count')
        epoch = epochs[0] + index if epochs else None  # each restore opens the next recovery epoch
        if type(stop) is int and type(target) is int and 0 <= target < stop:
            calls = metric('rollback_tool_calls', stop - target, 'stop_tool_count - target_tool_count')
            asked = model_requests(epoch, stop, target)
        else:
            calls = missing('rollback_tool_calls', 'stop or target tool count absent')
            asked = missing('rollback_model_requests', 'stop or target tool count absent')
        result.append(dict(restore, rollback_tool_calls=calls, rollback_model_requests=asked,
                           rollback_discarded_checkpoints=discarded_checkpoints(index, epoch, restore.get('point_id'))))
    return result


SIDECAR_ABSENT_SCOPE = ("workspace paths the independent recovery oracle found missing after the restore that the target "
                        "generation had routed to the RegenFS sidecar (seeded_recovery.compare_restored): absent by design, "
                        "to be rebuilt; the persistent policy and the other methods route none")


# The methods that restore only files (seeded_recovery.FILE_ONLY).
FILE_ONLY = ('agentsfs', 'branchfs', 'deltafs-core')


def resumption_path(system, restore):
    """How the agent resumed after a file-only method's restore: in_process (the
    same Pi worker and task container) or relaunch (both removed and
    started again, the only path before, kept for comparisons and as the
    fallback). None for the methods that restore their own agent state."""
    if system not in FILE_ONLY or not isinstance(restore, dict):
        return None
    return restore.get('resumption_path') or 'relaunch'


# The timed parts of a file-only method's restore, by resumption path,
# each with the methods it applies to. A record lacking a part that applies to
# it was written before that part was timed: unavailable, never derived from
# the others. The parts a record lists in its segments divide each
# part exactly, with that part's unattributed remainder (seeded_recovery.restore_parts).
AGENTSFS_ONLY = ('agentsfs',)
RESUMPTION_PARTS = dict(
    in_process=(('worker_rebind_ns', FILE_ONLY), ('container_drain_ns', FILE_ONLY), ('native_call_ns', FILE_ONLY),
                ('mount_check_ns', AGENTSFS_ONLY), ('owner_stop_ns', AGENTSFS_ONLY),
                ('owner_stop_flush_ns', AGENTSFS_ONLY), ('owner_stop_shutdown_ns', AGENTSFS_ONLY),
                ('owner_stop_exit_ns', AGENTSFS_ONLY), ('owner_stop_unattributed_ns', AGENTSFS_ONLY),
                ('native_call_unattributed_ns', AGENTSFS_ONLY), ('owner_restart_ns', AGENTSFS_ONLY),
                ('owner_ready_ns', AGENTSFS_ONLY), ('owner_restart_unattributed_ns', AGENTSFS_ONLY),
                ('bridge_rebind_ns', AGENTSFS_ONLY), ('session_ns', FILE_ONLY), ('unattributed_ns', FILE_ONLY)),
    relaunch=(('worker_close_ns', FILE_ONLY), ('native_call_ns', FILE_ONLY), ('owner_restart_ns', AGENTSFS_ONLY),
              ('worker_launch_ns', FILE_ONLY), ('session_ns', FILE_ONLY), ('unattributed_ns', FILE_ONLY)))


def resumption_part_status(system, restore):
    """Each timed part of this restore: measured, not_applicable (the method or
    the resumption path has no such part) or unavailable (recorded before it was
    timed)."""
    path = resumption_path(system, restore)
    if path is None:
        return None
    applicable = {name for name, systems in RESUMPTION_PARTS[path] if system in systems}
    known = [name for rows in RESUMPTION_PARTS.values() for name, _ in rows]
    if path == 'relaunch' and restore.get('fallback_reason'):
        applicable |= {'worker_rebind_ns', 'container_drain_ns'}  # an in-place attempt's drain came first
    return {name: ('measured' if type(restore.get(name)) is int else 'unavailable' if name in applicable else 'not_applicable')
            for name in dict.fromkeys(known)}


def restore_part_names(restore):
    """The timed parts a restore record lists (its segments), each divided part's
    remainder included; none for a record written before."""
    from seeded_recovery import unattributed_part
    segments = restore.get('segments') if isinstance(restore, dict) else None
    if not isinstance(segments, dict):
        return []
    names = []
    for parent, parts in segments.items():
        names += [name for name in parts if name != 'native_restore_ns'] + [unattributed_part(parent)]
    return list(dict.fromkeys(names))


def resumption_parts_consistent(restore):
    """Every divided part of a restore equals its listed parts plus its remainder;
    None without segments."""
    from seeded_recovery import unattributed_part
    segments = restore.get('segments') if isinstance(restore, dict) else None
    if not isinstance(segments, dict):
        return None
    for parent, parts in segments.items():
        values = [restore.get(name) for name in [parent, unattributed_part(parent), *parts]]
        if any(type(value) is not int for value in values) or values[0] != sum(values[1:]):
            return False
    return True


def restore_table_row(restore):
    """A restore in w4-restores.csv: a timed part the record lacks reads its
    status (not_applicable or unavailable), never an empty or zero cell."""
    return dict(restore, **{name: status for name, status in (restore.get('resumption_part_status') or {}).items()
                            if status != 'measured'})


def resumption_paths(restores, system):
    """Each restore record with its resumption path, a record written before the
    path was recorded relaunched, and the status of each timed part."""
    if not isinstance(restores, list) or system not in FILE_ONLY:
        return restores
    return [dict(restore, resumption_path=resumption_path(system, restore),
                 resumption_part_status=resumption_part_status(system, restore),
                 resumption_parts_consistent=resumption_parts_consistent(restore))
            if isinstance(restore, dict) else restore for restore in restores]


def oracle_sidecar_absent(restores, directory):
    """Each restore record with the number of sidecar paths its oracle found
    absent (Fig 6(c) subtracts RegenFS's rebuild after it). The
    count is in the row's own evidence, registered-recovery/
    independent-recovery-oracle.json (-N.json for the N-th restore of a
    scripted row); the restore record's filesystem_equivalence is only the
    verdict string. Without that file or its list the count stays missing,
    with the reason."""
    if not isinstance(restores, list):
        return restores
    result = []
    for number, restore in enumerate(restores, 1):
        if not isinstance(restore, dict):
            result.append(restore)
            continue
        path = Path(directory) / 'registered-recovery' / (
            'independent-recovery-oracle%s.json' % ('' if number == 1 else '-%d' % number))
        field = unavailable('independent recovery oracle absent (no comparison for this restore)', SIDECAR_ABSENT_SCOPE)
        entries = None
        if path.is_file():
            oracle = json.loads(path.read_text())
            if oracle.get('target_tool_count') == restore.get('target_tool_count'):
                entries = oracle.get('expected_entries')
            if oracle.get('target_tool_count') != restore.get('target_tool_count'):
                field = unavailable("the oracle's target tool count is not the restore's", SIDECAR_ABSENT_SCOPE)
            elif not isinstance(oracle.get('sidecar_absent'), list):
                field = unavailable('the oracle has no sidecar_absent list', SIDECAR_ABSENT_SCOPE)
            else:
                field = dict(value=len(oracle['sidecar_absent']), unit='paths', status='ok', reason=None,
                             scope=SIDECAR_ABSENT_SCOPE, artifact=artifact(path, directory))
        result.append(dict(restore, sidecar_absent=field, oracle_expected_entries=entries))
    return result


def checkpoint_tool_alignment(inventory, tools):
    """Each retained checkpoint against the tool calls: how many tools had
    started, and ended, when the checkpoint completed. A checkpoint taken after
    tool N (BranchFS, DeltaFS-core, RegenFS, ContextFS after the tool) has
    started == ended == N; one taken while tool N+1 runs (ContextFS before the
    tool, CRAB in a request window) has started N+1, ended N. A scripted W4 row
    maps the count to its step.

    The completion time comes from the harness monotonic clock when the
    inventory has it (BranchFS, DeltaFS-core). Those two save inside the tool's
    own window, after execute() returned and before Pi emits the tool's end,
    so the end receipt follows the save ( W4a timing 40 and 69: all 80
    tool checkpoints completed 10-30 ms before their tool's end receipt); such
    a checkpoint holds tool N's effects and counts as after tool N. Otherwise
    the completion time comes from the native
    receipt's wall clock (RegenFS epoch ns, ContextFS epoch ms, CRAB ISO
    created_at), compared with the tools' wall clock (the same guest clock).
    Only without either does the end-of-run sampling time stand in (basis
    'sampled'), which places a checkpoint after the last tool."""
    if not isinstance(inventory, list):
        return unavailable('checkpoint inventory absent', 'checkpoint to tool alignment')
    import bisect
    from datetime import datetime

    def marks(boundary, key, scale=1):
        found = [((row.get('source_boundaries') or {}).get(boundary) or [None])[0] for row in tools or []]
        return sorted(mark[key] * scale for mark in found if mark and mark.get(key) is not None)
    clocks = dict(monotonic=(marks('start', 'received_monotonic_ns'), marks('end', 'received_monotonic_ns')),
                  wall=(marks('start', 'timestamp_ms', 1000000), marks('end', 'timestamp_ms', 1000000)))

    def completion(row):
        if row.get('completion_monotonic_ns') is not None:
            return 'monotonic', row['completion_monotonic_ns'], 'harness completion'
        native = row.get('native_receipt') if isinstance(row.get('native_receipt'), dict) else {}
        if row.get('native_completed_at_ns') is not None and 'epoch nanoseconds' in str(row.get('native_clock')):
            return 'wall', row['native_completed_at_ns'], 'native wall clock ns'
        if type(native.get('timestamp')) is int and 'epoch millis' in str(row.get('native_clock')):
            return 'wall', native['timestamp'] * 1000000, 'native wall clock ms'
        if isinstance(native.get('created_at'), str):
            try:
                return 'wall', int(datetime.fromisoformat(native['created_at']).timestamp() * 1e9), 'native created_at'
            except ValueError:
                pass
        if row.get('sampled_monotonic_ns') is not None:
            return 'monotonic', row['sampled_monotonic_ns'], 'sampled'
        return None, None, None
    rows, bases = [], {}
    for row in inventory:
        clock, at, basis = completion(row)
        starts, ends = clocks.get(clock, ([], []))
        bases[basis] = bases.get(basis, 0) + 1
        started = bisect.bisect_right(starts, at) if at is not None else None
        ended = bisect.bisect_right(ends, at) if at is not None else None
        if basis == 'harness completion' and started is not None and started == ended + 1:
            ended = started  # saved inside tool N's window, after its execute(): after tool N
        rows.append(dict(checkpoint_id=row.get('checkpoint_id'), at_ns=at, clock=clock, basis=basis,
                         tools_started=started, tools_ended=ended))
    used = {row['clock'] for row in rows if row['clock']}
    complete = (all(row['at_ns'] is not None and row['basis'] != 'sampled' for row in rows) and
                all(len(clocks[clock][0]) == len(clocks[clock][1]) == len(tools or []) for clock in used))
    return dict(status='observed' if complete else 'partial', rows=rows, tools=len(tools or []), bases=bases,
                tools_with_receipts=min(len(clocks['monotonic'][0]), len(clocks['monotonic'][1])),
                clock='harness monotonic receipts, or the guest wall clock for native wall-clock completions')


# Methods whose every checkpoint references the initial base, so the growth
# series credits it to their first checkpoint: DeltaFS-core's lower chain ends
# in the `init --source` lower ( W2 row 26: first checkpoint 37.1 MB,
# begin total 37.1 MB, series end 640.2 MB against per_run_growth 604.3 MB).
# ContextFS's points all reference the CAS objects it imported; its session-start
# (resume) point normally holds them before any tool ends, but the extension
# drops that point when agentvfs-ctl times out (30 s) on a large tree, and then
# the pre-tool point of the first mutating tool, after a read-only first tool,
# holds them (W1: medium 51, astropy-14365, first point 151.2
# MB, series end 158.6 MB against per_run_growth 7.9 MB; medium 17,
# matplotlib, 508.0 MB, 582.4 against 149.3 MB).
BASE_IN_FIRST_CHECKPOINT = ('deltafs-core', 'contextfs')


def initial_point(growth, alignment, begin=None, system=None, base_in_first=None):
    """The checkpoints a method completed before the first tool ended (tools
    ended 0) hold the initial tree, not agent changes: ContextFS's resume point
    references every CAS object it imported, CRAB's first snapshot holds the
    materialized rootfs and its CRIU images. The growth series credits that
    tree to them (each inode goes to its first referencing checkpoint), while
    per_run_growth starts after preparation. Their bytes are kept here as
    measured (initial_point_bytes); cumulative curves count from the part that
    was already there at the begin boundary (initial_tree_bytes: at most the
    begin total, per_run_growth's own zero). ContextFS imports before begin,
    so that is the whole point; CRAB's begin precedes its first snapshot, so
    the rootfs only, and the first CRIU dump stays a checkpoint cost
    (w2e, W2: ContextFS 14 initial point 129.7 MB, series end
    138.4 MB against per_run_growth 9.5 MB; CRAB 32 initial point 899.3 MB of
    which 684.5 MB at begin, series end 1881.8 MB against 1197.6 MB). Methods
    without such a point have zero. For BASE_IN_FIRST_CHECKPOINT methods the
    first checkpoint is part of the initial point: the base it holds is at
    most the begin total, the rest of it its own increment (bounded the same way).
    base_in_first applies that to any method (None: by system)."""
    series = growth.get('series') if isinstance(growth, dict) else None
    rows = alignment.get('rows') if isinstance(alignment, dict) else None
    scope = 'checkpoints completed before the first tool ended; the zero of cumulative space curves'
    if not isinstance(series, list) or not isinstance(rows, list):
        missing = unavailable('growth series or checkpoint alignment absent', scope)
        return dict(checkpoint_ids=[], initial_point_bytes=missing, initial_tree_bytes=missing)
    ended = {str(row.get('checkpoint_id')): row.get('tools_ended') for row in rows if isinstance(row, dict)}
    flags = [ended.get(str(entry.get('checkpoint_id'))) == 0 for entry in series]
    count = flags.index(False) if False in flags else len(flags)
    if (system in BASE_IN_FIRST_CHECKPOINT if base_in_first is None else base_in_first) and series and not count:
        flags[0], count = True, 1
    ids = [series[index].get('checkpoint_id') for index, flag in enumerate(flags) if flag]
    if any(flags[count:]):
        missing = unavailable('a checkpoint completed before the first tool ended follows a later one in creation order', scope)
        return dict(checkpoint_ids=ids, initial_point_bytes=missing, initial_tree_bytes=missing)
    value = series[count - 1].get('cumulative_bytes') if count else dict(status='ok', value=0, unit='bytes', reason=None)
    measured = value.get('value') if isinstance(value, dict) and value.get('status', 'ok') == 'ok' else None
    at_begin = begin.get('value') if isinstance(begin, dict) and begin.get('status', 'ok') == 'ok' else None
    if measured == 0:
        tree = dict(status='ok', value=0, unit='bytes', reason=None)
    elif measured is None or at_begin is None:
        tree = unavailable('initial point or begin total unavailable', scope)
    else:
        tree = dict(status='ok', value=min(measured, at_begin), unit='bytes', reason=None,
                    basis='initial point bytes, at most the begin boundary total retained bytes')
    return dict(checkpoint_ids=ids, initial_point_bytes=value, initial_tree_bytes=tree, scope=scope)


def unattributed_retained(growth, point, per_run, begin=None):
    """The end point of a row's cumulative space curve ( (a),
    ): what the row retained (per_run_growth, its whole extra space)
    beyond the curve end, the growth series' last cumulative value counted
    from the initial tree (initial_point). These bytes are retained but no
    checkpoint is credited with them: ContextFS writes every file into its CAS
    and reclaims nothing during a run, so what a tool wrote and removed before
    the next point is held by no point; RegenFS's shared sidecar and
    BranchFS's current branch hold retained bytes the same way, though neither
    is a checkpoint. Curves end with this as a separately labelled point, so that
    they end at the row's extra space. Kept signed as measured (a negative
    value is a curve end above the row total) and missing when either side is,
    with one exception. The curve credits each inode of the final walk to the
    first checkpoint that references it, also an inode that already existed
    at the begin boundary, which per_run_growth counts in its zero: RegenFS's
    first checkpoint freezes the upper layer that the begin boundary already
    held (its directory skeleton), so the difference comes out short by those
    bytes, at most the begin total less the curve's zero (formal round 2: 943
    of 1384 RegenFS runs, -20 to -240 KiB, begin totals 416-424 KiB; W4
    scale-size 256: begin 424 KiB, difference -196 KiB). The retained bytes no
    checkpoint holds then lie between the difference and the difference plus
    that room, so a negative difference within it is reported as 0, with the
    signed difference kept as signed_value; a larger one stays signed."""
    scope = ('retained by the row (per_run_growth total) beyond the end of its cumulative space curve: '
             'credited to no checkpoint; the separately labelled end point of the curve')
    series = growth.get('series') if isinstance(growth, dict) else None
    last = series[-1].get('cumulative_bytes') if isinstance(series, list) and series and isinstance(series[-1], dict) else None
    zero = point.get('initial_tree_bytes') if isinstance(point, dict) else None
    total = per_run.get('total_retained_bytes') if isinstance(per_run, dict) else None

    def known(metric):
        valid = isinstance(metric, dict) and metric.get('status', 'ok') == 'ok' and type(metric.get('value')) is int
        return metric['value'] if valid else None
    last, zero, total, floor = known(last), known(zero), known(total), known(begin)
    if last is None or zero is None:
        end = unavailable('growth series end or initial tree unavailable', 'cumulative space curve end')
    else:
        end = dict(status='ok', value=last - zero, unit='bytes', reason=None,
                   basis='last growth series cumulative bytes minus initial_point.initial_tree_bytes')
    if end['value'] is None or total is None:
        gap = unavailable('curve end or per_run_growth total unavailable', scope)
    elif total - end['value'] < 0 and floor is not None and end['value'] - total <= floor - zero:
        gap = dict(status='ok', value=0, unit='bytes', reason=None, scope=scope, signed_value=total - end['value'],
                   basis='per_run_growth.total_retained_bytes minus curve_end_bytes is negative by no more than the begin '
                         'total less initial_tree_bytes, begin-time bytes the curve may credit to a checkpoint as well '
                         '(signed_value): reported as 0')
    else:
        gap = dict(status='ok', value=total - end['value'], unit='bytes', reason=None, scope=scope,
                   signed_value=total - end['value'],
                   basis='per_run_growth.total_retained_bytes minus curve_end_bytes; signed')
    return dict(curve_end_bytes=end, unattributed_retained_bytes=gap, scope=scope)


def checkpoint_storage_data(directory, declared):
    """Read only explicit observer ledgers; never discover/scan task trees."""
    if not isinstance(declared, dict):
        return declared
    result = dict(declared, observations=[], artifact_errors=[])
    if declared.get('enabled') is not True:
        return result
    for name in dict.fromkeys(declared.get('ledgers', [])):
        path = Path(name)
        if not path.is_absolute():
            path = Path(directory)/path
        try:
            if path.is_symlink() or not path.is_file():
                raise ValueError('observer ledger unavailable')
            with path.open() as stream:
                for line in stream:
                    raw = json.loads(line)
                    if raw.get('schema') != 'checkpoint-storage-before-v1':
                        raise ValueError('observer schema differs')
                    row = {key:raw.get(key) for key in ('identity','boundary','root','scope','quiescence','boundary_position')}
                    for key, unit in (('logical_bytes','bytes'),('allocated_bytes','bytes'),('collection_wall_ns','ns')):
                        value = raw.get(key)
                        valid = type(value) is int and value >= 0
                        row[key] = dict(value=value if valid else None, unit=unit,
                            status='ok' if valid and raw.get('status') == 'ok' else 'unavailable',
                            reason=None if raw.get('status') == 'ok' and valid else ','.join(raw.get('errors', [])) or 'observer unavailable',
                            scope=raw.get('scope'), source=str(path),
                            clock='host-monotonic' if unit == 'ns' else None)
                    result['observations'].append(row)
        except (OSError, ValueError, TypeError, KeyError) as error:
            result['artifact_errors'].append(dict(path=str(path), reason=type(error).__name__))
    return result


def metric_rows(value, prefix=''):
    """Flatten retained metric objects; never execute a collector or fill zero."""
    if isinstance(value, dict):
        if 'value' in value or 'value_ns' in value:
            observed = value.get('value', value.get('value_ns'))
            yield dict(metric=prefix, value=observed, unit=value.get('unit', 'ns' if 'value_ns' in value else None),
                       status=value.get('status', 'ok' if observed is not None else 'unavailable'),
                       reason=value.get('reason', value.get('reason_code')), scope=value.get('scope'),
                       source=value.get('source') or value.get('basis'), basis=value.get('basis'),
                       clock=value.get('clock') or value.get('clock_domain'),
                       boundary=value.get('boundary'), inclusion=value.get('inclusion'),
                       qualified=value.get('qualified'), filesystem_configuration=value.get('filesystem_configuration'))
        else:
            for key, nested in value.items():
                yield from metric_rows(nested, prefix+'.'+str(key) if prefix else str(key))
    elif isinstance(value, list):
        for index, nested in enumerate(value):
            yield from metric_rows(nested, prefix+'.'+str(index))


def interval_metric(value, name, scope):
    value = value if isinstance(value, dict) else {}
    begin, end = value.get('begin_monotonic_ns'), value.get('end_monotonic_ns')
    clock = value.get('clock')
    valid = (type(begin) is int and type(end) is int and 0 <= begin <= end
             and isinstance(clock, str) and bool(clock)
             and value.get('begin_clock', clock) == value.get('end_clock', clock) == clock)
    return dict(metric=name, value=end-begin if valid else None, unit='ns', status='ok' if valid else 'unavailable',
                reason=None if valid else 'complete_same_clock_boundaries_absent', scope=value.get('scope', scope),
                source='retained timing receipt', clock=value.get('clock'))


# Roots of collected ledgers, <root>/<host>[.<k>]/<ledger>/results/<batch>/<row>; selection.py and make-figures.py set them.
ARCHIVES = []
# benchmark/run.sh report: where the raw copy holds a path the host wrote (a ledger's work directory moved into RAW_DIR).
RELOCATE = None


def local(path):
    return Path(RELOCATE(path)) if RELOCATE else Path(path)


def row_directory(row):
    """A row's own directory: <ledger>/results/<cohort>/<row> of its output in a collection under ARCHIVES (of its run
    record's host when it has one), the host's newest collection that holds the row's export (its manifest.json; a later
    incremental collection may hold only the directories), else its output as the host wrote it."""
    output = Path(row['output'])
    tail, host = Path(*output.parts[-4:]), (row.get('run') or {}).get('host')
    for root in ARCHIVES:
        found = [p for p in Path(root).glob('%s/%s' % (host or '*', tail)) if (p / 'manifest.json').is_file()]
        found += [p for p in Path(root).glob('%s.*/%s' % (host or '*', tail)) if (p / 'manifest.json').is_file()]
        if found:
            return max(found, key=lambda p: int(p.parts[-5].partition('.')[2] or 1))
    return local(output)


def main_tools(data):
    """The main script's tool calls (recovery epoch 0) in start order: a scripted W4 row's steps."""
    return sorted((tool for tool in (data.get('tool_metrics') or {}).get('tools', [])
                   if tool['identity'].get('recoveryEpoch') == 0 and tool['source_boundaries'].get('start')),
                  key=lambda tool: tool['source_boundaries']['start'][0]['monotonic_ns'])


# W4m: a data-path rate from its phases (MB/s, 1e6 B), a phase's own time (ms), a per-file time (µs) from an
# op's samples. write_sync is the sequential write, its fsync and the sync(2) after it: a FUSE file system without fsync
# (BranchFS) reports success, so sync carries the durability on every method; fsync and sync also stand alone.
W4M_RATES = (('seq_write', ('seq_write',)), ('write_sync', ('seq_write', 'fsync', 'sync')), ('rand_write', ('rand_write',)),
             ('seq_read', ('seq_read',)), ('rand_read', ('rand_read',)))
W4M_PHASES = ('fsync', 'sync')
W4M_SAMPLES = {'dpmd': (('create', 'create'), ('stat', 'stat'), ('unlink', 'unlink')), 'overwrite': (('overwrite', 'overwrite'),),
               'rename': (('rename_over', 'rename_over'), ('rename', 'rename')), 'unlink': (('unlink_captured', 'unlink'),),
               'update': (('update', 'update'),)}


def w4m_run(row, results, directory, error=None):
    """One W4m run from its W4M_RESULTS line: per item, path and size the value of each pass and the run's value. A rate
    or a phase's time has one value per pass and the run's value is their median; a per-file time is the median of all
    samples of the passes pooled, each pass's median beside it. Only steps whose engines succeeded count. An RegenFS run
    also has its route check (w4m_routes) of the path make wrote. ERROR: why the line could not be read (no items then)."""
    import statistics
    passes, pooled, units, routed = {}, {}, {}, None
    for step in results.get('steps') or []:
        for result in step.get('results') or [] if step.get('ok') else ():
            routed = result.get('path') if result.get('engine') == 'make' else routed
            key = (step.get('path'), step.get('size'))
            if step['op'] == 'dpmd':
                phases = result['phases']
                for item, parts in W4M_RATES:
                    ns = sum(phases[part]['ns'] for part in parts)
                    passes.setdefault((item,) + key, []).append(result['bytes'] / ns * 1e3 if ns > 0 else None)
                    units[item] = 'MB/s'
                for item in W4M_PHASES:
                    passes.setdefault((item,) + key, []).append(phases[item]['ns'] / 1e6)
                    units[item] = 'ms'
            for item, name in W4M_SAMPLES.get(step['op'], ()):
                samples = result['samples_ns'][name]
                pooled.setdefault((item,) + key, []).extend(samples)
                passes.setdefault((item,) + key, []).append(statistics.median(samples) / 1e3 if samples else None)
                units[item] = 'µs'
    items = []
    for (item, path, size), values in sorted(passes.items(), key=repr):
        known, samples = [v for v in values if v is not None], pooled.get((item, path, size))
        value = statistics.median(samples) / 1e3 if samples else statistics.median(known) if known and samples is None else None
        items.append(dict(item=item, path=path, size=size, unit=units[item], value=value, passes=values,
                          samples=len(samples) if samples is not None else len(known)))
    synchronous = row['system'] == 'agentsfs' and row.get('arm') != 'opt'
    return dict(campaign=row.get('evaluation_campaign_id'), index=row.get('index'), output=row.get('output'), identity=row['identity'],
                system=row['system'], arm=row.get('arm'), repeat=row.get('repeat'), complete=results.get('complete') is True,
                steps=sum(bool(step.get('ok')) for step in results.get('steps') or []), items=items, error=error,
                routes=w4m_routes(row, directory, routed) if row['system'] == 'agentsfs' else None,
                gate_opens=w4m_gate_opens(row, directory) if synchronous else None)


WORKER_WRAPPERS = {'agentsfs-worker': 'raw', 'crab-worker': 'raw', 'pi-worker': 'native'}    # tool_metrics._unwrap's


def w4m_gate_opens(row, directory):
    """A synchronous RegenFS run's model-gate wait after each call, {call number (str): ns}, or None without its events.
    The gate opens before every model request, so one opens before call 1, one after each call, and more after the
    session's first end (a second prompt): counting them does not say which call each follows. Each gate.open the
    worker relayed (events.jsonl) is placed among the calls by the harness's receipt time, the clock of the calls'
    receipt boundaries: the first gate after call k ended and before call k+1 started is call k's."""
    tools = main_tools(row['data'])
    edges = [[((tool['source_boundaries'].get(name) or [{}])[0]).get('received_monotonic_ns') for tool in tools] for name in ('start', 'end')]
    path = directory / 'events.jsonl'
    if not path.is_file() or None in edges[0] + edges[1]:
        return None
    found = {}
    with open(path, errors='replace') as stream:
        for line in stream:
            if 'agentsfs.inference.gate.open' not in line:
                continue
            try:
                event = json.loads(line)
            except ValueError:
                continue
            received, native = event.get('monotonic_ns'), event
            while native.get('event') in WORKER_WRAPPERS and isinstance(native.get(WORKER_WRAPPERS[native['event']]), dict):
                native = native[WORKER_WRAPPERS[native['event']]]
            if native.get('event') != 'agentsfs.inference.gate.open' or not isinstance(received, int):
                continue
            try:
                ns = int(native['completedMonotonicNs']) - int(native['startedMonotonicNs'])
            except (KeyError, TypeError, ValueError):
                continue
            after = sum(end < received for end in edges[1])
            if after >= 1 and (after == len(tools) or received < edges[0][after]):
                found.setdefault(str(after), ns)
    return found


def w4m_routes(row, directory, routed):
    """Whether ROUTED (the path the make-loaded engine wrote) ran on the sidecar path in every call after the first of an
    RegenFS W4m run, as a route of its own on base and opt and on no route at all on the persistent and observe arms.

    From the controller's journal and generation manifests (basis controller), attributing each checkpoint-ack to the
    call whose evidence decision (by its native call id) came last: (a) the generation after call 1 holds ROUTED as a
    subtree ADD and no other route on or under it; (b) so does every later generation; (c) the evidence decision of every
    later call left nothing on or under ROUTED tainted and admission enabled. Only when the row directory has no journal,
    the coarser check of the checkpoint receipts (basis receipts): the checkpoint after call 1 moved an object, none after
    it did, and the kernel's rule count stayed the same from the checkpoint after call 2 on. The persistent and observe
    arms: no generation holds an ADD route, or without manifests no receipt moved an object."""
    storage = row['data'].get('storage') or {}
    ended = {str(a.get('checkpoint_id')): a.get('tools_ended') for a in (storage.get('checkpoint_tools') or {}).get('rows') or []}
    receipts = [(ended.get(str(p.get('checkpoint_id'))), p.get('native_receipt') or {}) for p in storage.get('checkpoint_inventory') or []
                if isinstance(p, dict)]
    journal, generations = directory / 'native/controller/controller.journal', directory / 'native/controller/generations'
    failures = []

    def result(basis):
        reason = '; '.join(failures[:3]) + (' (%d more)' % (len(failures) - 3) if len(failures) > 3 else '')
        return dict(verified=not failures, basis=basis, path=routed, reason=reason or None)

    def routes(generation):
        """The routes of a generation's manifest; None when it is missing, and an unreadable one is a failure."""
        path = generations / ('%s.json' % generation)
        try:
            return json.loads(path.read_text()).get('committed_routes') or [] if path.is_file() else None
        except ValueError:
            failures.append('generation %s has an unreadable manifest' % generation)
            return []
    if row.get('arm') not in ('base', 'opt'):
        listed = sorted(generations.glob('*.json')) if generations.is_dir() else []
        added = [path.stem for path in listed if any(r.get('operation') == 'add' for r in routes(path.stem) or [])]
        moved = [n for n, receipt in receipts if (receipt.get('policy_migrated') or 0) > 0]
        failures += ['generation %s holds an ADD route' % added[0]] if added else []
        failures += ['the checkpoint after call %s moved objects' % moved[0]] if moved and not listed else []
        return result('controller' if listed else 'receipts')
    if routed is None:
        failures.append('no successful step of the make-loaded engine')
        return result(None)
    if not journal.is_file():
        after = [(n, receipt) for n, receipt in receipts if n is not None and n >= 1]
        first = [receipt for n, receipt in after if n == 1]
        # Call 1's checkpoint commits the ADD (and the harness PIN); from the next one on the rules must stay.
        rules = sorted({(receipt.get('kernel_policy_stats') or {}).get('nr_rules') for n, receipt in after if n >= 2} - {None})
        moved = [n for n, receipt in after if n >= 2 and (receipt.get('policy_migrated') or 0) > 0]
        failures += [] if first else ['no checkpoint after call 1']
        failures += ['the checkpoint after call 1 moved no object'] if first and not (first[-1].get('policy_migrated') or 0) > 0 else []
        failures += ['the checkpoint after call %d moved objects' % moved[0]] if moved else []
        failures += ['the kernel rule count changed after call 2: %s' % rules] if len(rules) > 1 else []
        return result('receipts')
    tools = main_tools(row['data'])
    calls = {tool['native_call_id']: number for number, tool in enumerate(tools, 1) if tool.get('native_call_id')}
    decided, saved, last = {}, [], None
    with open(journal, errors='replace') as stream:
        for number, line in enumerate(stream, 1):
            try:
                event = json.loads(line)
            except ValueError:
                failures.append('controller journal line %d is unreadable' % number)
                continue
            if event.get('event') == 'evidence-decision':
                last = calls.get(event.get('call_id'))
                if last is not None:
                    decided[last] = event
            elif event.get('event') == 'checkpoint-ack' and last is not None and event.get('generation') is not None:
                saved.append((last, event['generation']))

    def holds(found):
        on = [r for r in found or [] if r.get('path') == routed or (r.get('path') or '').startswith(routed + '/')]
        return len(on) == 1 and (on[0].get('operation'), on[0].get('scope')) == ('add', 'subtree')
    one = [generation for number, generation in saved if number == 1]
    if not one or not holds(routes(one[-1])):
        failures.append('the generation after call 1 holds no subtree ADD of %s alone' % routed)
    for number, generation in saved:
        found = routes(generation) if number >= 2 else []
        if number >= 2 and not holds(found):
            failures.append('generation %s (after call %d) %s' % (generation, number, 'has no manifest' if found is None
                                                                  else 'changed the routes on ' + routed))
    for number in range(2, len(tools) + 1):
        event = decided.get(number)
        tainted = event and any(t.get('path') == routed or (t.get('path') or '').startswith(routed + '/') for t in event.get('tainted') or [])
        if event is None or event.get('admission_disabled') or tainted:
            failures.append('call %d: %s' % (number, 'no evidence decision' if event is None else
                                              'admission disabled' if event.get('admission_disabled') else routed + ' tainted'))
    failures += [] if len(tools) >= 2 else ['fewer than two tool calls']
    return result('controller')


# ctest's per-test limit of each W4b item that has one (benchmark/w4/lib/w4b_io.py POCO_TEST_TIMEOUT).
W4B_TEST_LIMITS = {'poco-test': 1500}


def w4b_failure_kind(failure):
    """'timeout' when the end of ctest's log shows a test that ran to the item's limit, else 'failed'.

    ctest writes a test it stopped at --timeout as "Test Failed." after "Test time = <seconds> sec", the
    same words as for a test that failed: the time tells them apart."""
    import re
    limit = W4B_TEST_LIMITS.get(failure.get('item'))
    times = [float(value) for value in re.findall(r'Test time =\s*([0-9.]+) sec', '\n'.join(failure.get('log') or []))]
    return 'timeout' if limit is not None and any(value >= limit - 1 for value in times) else 'failed'


def w4b_failed_tests(failure):
    """The cases Poco's CppUnit testrunner lists as failed at the end of ctest's log, as Fixture.case."""
    import re
    return {'%s.%s' % case for case in re.findall(r'^\s*\d+: CppUnit::TestCaller<(\w+)>\.(\w+)', '\n'.join(failure.get('log') or []), re.M)}


def w4_summary(root, rows):
    """W4b file-path ratios to NoCP (E2A), W4c per-step call blocking by swept value (E1b), W4 restores, W4m runs."""
    import random
    import statistics
    import experiments
    measured, bandwidth, synced, steps, restores, w4m, failed = {}, {}, {}, {}, [], [], {}
    for row in rows:
        # A run that ended in an infrastructure error counts in no table or figure.
        if not str(row['identity']).startswith('w4:') or row.get('acceptance') == 'infrastructure_error':
            continue
        # A task renamed since its run (experiments.task_name: w4:w4b2-fio is w4:w4b-fio) reads its files under the catalog's name.
        task, data, method = experiments.task_name(row['identity'])[3:], row['data'], (row['system'], row['arm'])
        for restore in (data.get('recovery') or {}).get('restores') or []:
            # The table keeps a rollback span's or the sidecar count's value; its reason stays in the row's recovery record.
            restores.append(dict(task=task, system=row['system'], arm=row['arm'], repeat=row['repeat'],
                                 **{key: value.get('value') if (key in ROLLBACK_SCOPES or key == 'sidecar_absent') and isinstance(value, dict) else value
                                    for key, value in restore.items()}))
        # W4m's line: the one of the verification the official score names (its run_dir), else of the latest log written.
        directory, scored, found = row_directory(row), Path(str((data.get('official_score') or {}).get('run_dir'))).name, []
        for log in directory.glob('official-score/verify-*/verifier-output.log'):
            for position, line in enumerate(log.read_text().splitlines()):
                if line.startswith('W4M_RESULTS '):
                    found.append(((log.parent.name == scored, log.stat().st_mtime_ns, position), line[len('W4M_RESULTS '):]))
                if line.startswith('W4B_RESULTS '):
                    report = json.loads(line[len('W4B_RESULTS '):])
                    results = report['results']
                    # A test command that failed or timed out: its pass's time stays in results.
                    stopped = {(f['item'], f['index']): f for f in report.get('failed') or []}
                    for project in sorted({item[:-len('-build')] for item in results if item.endswith('-build')}):
                        # The plan's build ratio is build plus tests of one project, per repeat.
                        if project + '-test' in results:
                            results[project + '-full'] = [b + t for b, t in zip(results[project + '-build'], results[project + '-test'])]
                            stopped.update({(project + '-full', index): f for (item, index), f in list(stopped.items())
                                            if item == project + '-test'})
                    for item, values in results.items():
                        measured.setdefault((item, method), []).append(
                            [value['seconds'] if isinstance(value, dict) else value for value in values])
                        for index in range(len(values)):
                            if (item, index) in stopped:
                                kinds = failed.setdefault((item, method), dict(timeout=0, failed=0, tests=set()))
                                kinds[w4b_failure_kind(stopped[item, index])] += 1
                                kinds['tests'] |= w4b_failed_tests(stopped[item, index])
                        if values and isinstance(values[0], dict) and 'bw_bytes' in values[0]:
                            bandwidth.setdefault((item, method), []).append([value['bw_bytes'] for value in values])
                            # W4b2 times the sync(2) after a write apart: the same bytes over both times.
                            synced.setdefault((item, method), []).extend(value['bw_bytes'] * value['seconds'] / (value['seconds'] + value['sync_seconds'])
                                                                         for value in values if value.get('sync_seconds') is not None and value['seconds'] > 0)
        if found:
            line = max(found, key=lambda item: item[0])[1]
            try:
                w4m.append(w4m_run(row, json.loads(line), directory))
            except (ValueError, KeyError, TypeError) as error:
                w4m.append(w4m_run(row, {}, directory, 'W4M_RESULTS unreadable: %s' % type(error).__name__))
        # A task the generator no longer makes (the catalog dropped it) has no sweep to read; its run still reports.
        meta = Path(root) / 'benchmark/w4/tasks' / task / 'w4.json'
        scale = json.loads(meta.read_text()).get('scale') if meta.is_file() else None
        if scale:
            # The main script's tools in order; a restored branch is not part of the sweep.
            for value, tool in zip(scale['values'], main_tools(data)):
                blocking = tool['call_blocking']['total']['value_ns']
                if value is not None and blocking is not None:
                    steps.setdefault((scale['variable'], value, method), []).append(blocking)

    def ratio(rows_, baseline):
        return (statistics.median(value for row in rows_ for value in row) /
                statistics.median(value for row in baseline for value in row))
    generator, w4b = random.Random(0), []
    for (item, method), rows_ in sorted(measured.items(), key=repr):
        baseline = measured.get((item, ('nocp', None)))
        row = dict(item=item, system=method[0], arm=method[1], rows=len(rows_),
                   median_seconds=statistics.median(value for row in rows_ for value in row),
                   median_bw_bytes=statistics.median(value for row in bandwidth[(item, method)] for value in row) if (item, method) in bandwidth else None,
                   # The spread across rows: the repeats inside a row share its VM.
                   bw_row_min=min(statistics.median(row) for row in bandwidth[(item, method)]) if (item, method) in bandwidth else None,
                   bw_row_max=max(statistics.median(row) for row in bandwidth[(item, method)]) if (item, method) in bandwidth else None,
                   median_synced_bw_bytes=statistics.median(synced[(item, method)]) if synced.get((item, method)) else None,
                   ratio_to_nocp=None, ratio_ci95_low=None, ratio_ci95_high=None)
        kinds, passes = failed.get((item, method)), sum(len(values) for values in rows_)
        if kinds:
            # (user): a pass whose tests ran to their limit did not complete; one where a test failed ran to
            # the end and is timed as usual, its failed cases listed. From half of the passes timed out on, the item has
            # no value, only the status 'timeout'; below half, the median is kept without an interval (a resample can
            # pick the timed-out passes).
            row.update(passes=passes, timed_out_passes=kinds['timeout'], failed_passes=kinds['failed'])
            if kinds['tests']:
                row.update(failed_tests=' '.join(sorted(kinds['tests'])))
            if 2 * kinds['timeout'] >= passes:
                row.update(status='timeout', stopped_median_seconds=row['median_seconds'], median_seconds=None)
        if baseline:
            # Rows are the clusters: resample them on both sides (fixed seed; drawn for every item, so that one item's
            # timed-out passes leave the others' intervals as they were).
            draws = sorted(ratio(generator.choices(rows_, k=len(rows_)), generator.choices(baseline, k=len(baseline)))
                           for _ in range(2000))
            base_timeouts = (failed.get((item, ('nocp', None))) or {}).get('timeout', 0)
            if base_timeouts or row.get('status'):
                if base_timeouts and method != ('nocp', None):
                    row.update(baseline_timed_out_passes=base_timeouts)
                if not row.get('status') and 2 * base_timeouts < sum(len(values) for values in baseline):
                    row.update(ratio_to_nocp=ratio(rows_, baseline))
            elif kinds and kinds['timeout']:
                row.update(ratio_to_nocp=ratio(rows_, baseline))
            else:
                row.update(ratio_to_nocp=ratio(rows_, baseline), ratio_ci95_low=draws[49], ratio_ci95_high=draws[1949])
        w4b.append(row)
    e1b = [dict(variable=variable, value=value, system=method[0], arm=method[1], steps=len(values),
                median_blocking_ns=statistics.median(values), max_blocking_ns=max(values))
           for (variable, value, method), values in sorted(steps.items(), key=repr)]
    return dict(w4b=w4b, e1b=e1b, restores=restores, w4m=w4m,
                scope='E1b space per step comes with I2 and its checkpoint-to-tool alignment; blocking is in_tool + after_tool + request_hold')


def host_cpu_summary(directory):
    """Host CPU frequency the row's busy vCPUs saw, from the VM run's host samples (R5).

    Per sampling interval, each vCPU's CPU ticks weight the frequency of the host
    CPU it last ran on. host_cpu_mhz is the busy-weighted mean over the command,
    host_cpu_mhz_p10 the 10th percentile of the per-interval means (slow spells).
    """
    import statistics
    lifecycle = Path(directory)/'vm-lifecycle.json'
    run = json.loads(lifecycle.read_text()).get('run_dir') if lifecycle.is_file() else None
    path = local(run)/'results/host-cpu.jsonl' if run else None
    if path is None or not path.is_file():
        return dict(host_cpu_mhz=None, host_cpu_mhz_p10=None, host_load1_median=None, host_cpu_governor=None,
                    host_cpu_boost=None, host_cpu_scaling_min_mhz=None, host_cpu_scaling_max_mhz=None)
    lines = path.read_text().splitlines()
    header = json.loads(lines[0]) if lines else {}
    # The host's cpufreq governors and limits at the row's start;
    # rows recorded before it carry only CPU 0's governor.
    cpufreq = header.get('cpufreq') or {}
    governors = cpufreq.get('governors') or ([header['governor']] if header.get('governor') else [])
    scaling = dict(host_cpu_governor=','.join(governors) or None, host_cpu_boost=cpufreq.get('boost'),
                   host_cpu_scaling_min_mhz=min(cpufreq['scaling_min_khz']) // 1000 if cpufreq.get('scaling_min_khz') else None,
                   host_cpu_scaling_max_mhz=max(cpufreq['scaling_max_khz']) // 1000 if cpufreq.get('scaling_max_khz') else None)
    samples = [json.loads(line) for line in lines[1:]]
    intervals = []
    for before, after in zip(samples, samples[1:]):
        busy = [(after['khz'][cpu], ticks - previous) for (_, previous), (cpu, ticks) in zip(before['vcpu'], after['vcpu'])]
        busy = [(khz, ticks) for khz, ticks in busy if khz and ticks > 0]
        if busy:
            intervals.append((sum(khz*ticks for khz, ticks in busy)/sum(ticks for _, ticks in busy)/1000,
                              sum(ticks for _, ticks in busy)))
    weight = sum(ticks for _, ticks in intervals)
    return dict(host_cpu_mhz=round(sum(mhz*ticks for mhz, ticks in intervals)/weight) if weight else None,
                host_cpu_mhz_p10=round(statistics.quantiles([mhz for mhz, _ in intervals], n=10, method='inclusive')[0]) if len(intervals) > 1 else None,
                host_load1_median=statistics.median(sample['load1'] for sample in samples) if samples else None,
                **scaling)


RERUN_FIELDS = ('index', 'evaluation_campaign_id', 'identity', 'system', 'arm', 'repeat', 'output', 'acceptance', 'kinds',
                'max_request_seconds')


def batch_report(root, state_path, output=None):
    """A frozen row is the denominator, even when no run manifest was written."""
    from batch import OWNER
    state_path = Path(state_path)
    state = json.loads(state_path.read_text())
    if state.get('owner') != OWNER or len(state.get('rows', [])) != len(state.get('binding', {}).get('rows', [])):
        raise ValueError('invalid experiment batch state')
    rows, metrics, groups = [], [], {}
    for saved, frozen in zip(state['rows'], state['binding']['rows']):
        if any(saved.get(name) != frozen.get(name) for name in ('index', 'output', 'spec_sha256')):
            raise ValueError('batch report row identity differs from frozen denominator')
        directory = local(frozen['output'])
        score, evaluation = saved.get('score') or {}, frozen.get('evaluation') or {}
        config = frozen.get('evaluation_execution') or {}
        row = dict(index=frozen['index'], identity=frozen.get('identity'), system=frozen.get('system'), arm=frozen.get('arm'),
            output=str(frozen['output']), spec_sha256=frozen['spec_sha256'], plan_sha256=evaluation.get('plan_sha256'),
            evaluation_phase=evaluation.get('phase'), route_policy=frozen.get('agentfs_route_policy'),
            evaluation_purpose=evaluation.get('purpose'), evaluation_campaign_id=evaluation.get('campaign_id'),
            repeat=evaluation.get('repeat'), collection_config_sha256=config.get('config_sha256'),
            collection_enabled=config.get('collection_enabled'), resource_sampling_interval_s=config.get('resource_sampling_interval_s'),
            boundary_storage=config.get('boundary_storage'), execution_state=saved['execution_state'], outcome_kind=saved.get('outcome_kind'),
            acceptance=saved.get('acceptance'), execution_exit_code=saved.get('execution_exit_code'),
            execution_exit_scope=saved.get('execution_exit_scope'), error_type=saved.get('error_type'),
            error_reason=saved.get('error_reason'),
            cleanup_state=(saved.get('cleanup') or {}).get('state'), concurrent_rows=saved.get('concurrent_rows'),
            score_status=score.get('status'), score_qualified=score.get('qualified'),
            score_grader_execution=score.get('grader_execution'), score_reward=score.get('reward'),
            score_raw_reward=score.get('raw_reward'), task_success=score.get('task_success'),
            attempted=saved['execution_state'] != 'planned',
            scored=score.get('qualified') is True and score.get('grader_execution') == 'completed' or timed_out_failure(score),
            report_error=None, data={})
        row.update(state['binding']['execution'])
        manifest_path = directory/'manifest.json'
        if manifest_path.is_file():
            try:
                manifest = json.loads(manifest_path.read_text())
                row['data'] = trial_data(root, directory, manifest)
                row['data']['cli_row_timing'] = saved.get('cli_row_timing')
            except Exception as error:
                row['report_error'] = type(error).__name__
        else:
            row['report_error'] = 'manifest_not_written'
        original_score=row['data'].get('official_score')
        row.update(ledger_score_qualified=row['score_qualified'], ledger_score_grader_execution=row['score_grader_execution'],
            ledger_score_reward=row['score_reward'], ledger_task_success=row['task_success'], score_coverage_basis='batch ledger')
        if isinstance(original_score,dict):
            projected=score_coverage(original_score)
            row.update(score_qualified=projected['qualified'], score_reward=projected['reward'],
                task_success=projected['task_success'], scored=projected['qualified'] is True,
                score_coverage_basis=projected['basis'])
        failure = row['data'].get('native_checkpoint_failure') or {}
        # The method's own failed save: refused, or exceeded the framework's bound.
        # A row recorded before whose run a check fenced reads as the agent's own
        # pause (fenced_pause): it is not a verifier/scorer pair for R4.
        row.update(native_checkpoint_failure_kind=failure.get('kind') if row['acceptance'] == 'native_checkpoint_failed' else None,
                   fenced_pause=row['acceptance'] == 'native_paused' and row['data'].get('native_fence') is not None)
        if row['acceptance'] in STOPPED:
            # Stopped at the row disk floor, or the method's own restore or
            # checkpoint failed: not graded, counted as not completed.
            row.update(task_success=False, score_coverage_basis=row['acceptance'] + ': not graded, not completed')
        tools = (row['data'].get('tool_metrics') or {}).get('tools', [])
        row.update(harness_python_path_calls=sum(tool['harness_python']['path_reference'] for tool in tools),
                   python_calls=sum(tool['harness_python']['python_invocation'] for tool in tools))
        row.update(host_cpu_summary(directory))
        storage = row['data'].get('storage') or {}
        row.update(storage_accounting_revision=storage.get('accounting_revision'),
            storage_collection_mode=storage.get('collection_mode'), checkpoint_storage_scan=config.get('checkpoint_storage_scan',
                frozen.get('checkpoint_storage_scan', (row['data'].get('checkpoint_storage') or {}).get('enabled', False))))
        recovery = row['data'].get('recovery') or {}
        selected = (frozen.get('recovery') or {}).get('selection')
        condition = None if not selected else json.dumps({k:v for k,v in selected.items() if k!='tool_count'},sort_keys=True,separators=(',',':'))
        row.update(recovery_condition=condition, recovery_selection_kind=(selected or {}).get('kind'),
            recovery_tool_count=(selected or {}).get('tool_count'), recovery_status=recovery.get('status'),
            recovery_mode=('seeded-nocp-not-applicable' if selected and row['system']=='nocp' else selected['kind'] if selected else 'not_declared_in_binding'),
            restore_attempted=recovery.get('restore_attempted'), native_restore_returned=recovery.get('restored'),
            fresh_continuation_qualified=recovery.get('native_recovery_qualified'),
            recovery_stop_tool_count=recovery.get('stop_tool_count'), recovery_target_tool_count=recovery.get('target_tool_count'))
        observed = list(metric_rows(row['data']))
        observed.extend([
            interval_metric(row['data'].get('whole_trial_timing'), 'timing.inner_whole_trial',
                            'inner trial including cleanup/export; excludes final manifest and outer CRAB owner'),
            interval_metric(saved.get('cli_row_timing'), 'timing.cli_row', 'run_spec including outer owner; excludes batch bookkeeping')])
        if not row['data']:
            observed.append(dict(metric='trial_observations', value=None, unit=None, status='unavailable',
                                 reason=row['report_error'], scope='frozen row', source=str(manifest_path), clock=None))
        metrics.extend(dict(index=row['index'], identity=row['identity'], system=row['system'], arm=row['arm'], **metric)
                       for metric in observed)
        rows.append(row)
        key = (row['system'], row['arm'], row['evaluation_purpose'], row['collection_config_sha256'], row['checkpoint_storage_scan'], row['recovery_condition'],
               json.dumps(row['route_policy'], sort_keys=True))
        group = groups.setdefault(key, dict(system=key[0], arm=key[1], purpose=key[2], collection_config_sha256=key[3], checkpoint_storage_scan=key[4], recovery_condition=key[5],
            route_policy=row['route_policy'],
            planned=0, attempted=0, scored=0, accepted=0, goal_complete=0, task_success=0, task_success_known=0, task_success_unknown=0, storage_exhausted=0, native_restore_failed=0, native_checkpoint_failed=0, native_checkpoint_exceeded_bound=0, native_paused_fenced=0, restore_attempted=0, native_restore_returned=0,
            fresh_continuation_qualified=0, recovery_not_triggered=0, recovery_not_applicable=0, recovery_restored_not_continued=0, upstream_degraded=0))
        group['restore_attempted'] += int(row['restore_attempted'] is True)
        group['native_restore_returned'] += int(row['native_restore_returned'] is True)
        group['fresh_continuation_qualified'] += int(row['fresh_continuation_qualified'] is True)
        group['recovery_not_triggered'] += int(row['recovery_status']=='not_triggered')
        group['recovery_not_applicable'] += int(row['recovery_status']=='not_applicable')
        # Restored, then the budget ended the row before its first original-task tool.
        group['recovery_restored_not_continued'] += int(row['recovery_status']=='restored_not_continued')
        group['planned'] += 1
        group['attempted'] += int(row['attempted'])
        group['scored'] += int(row['scored'])
        group['accepted'] += int(row['acceptance'] == 'verified')
        group['goal_complete'] += int(row['acceptance'] == 'goal_complete')  # the verifier was disabled
        # A row that met a degraded upstream counts in no completion rate (upstream_degraded).
        flagged = upstream_flagged(row)
        group['upstream_degraded'] += int(flagged)
        group['task_success'] += int(row['scored'] and row['task_success'] is True and not flagged)
        group['storage_exhausted'] += int(row['acceptance'] == 'storage_exhausted')
        group['native_restore_failed'] += int(row['acceptance'] == 'native_restore_failed')
        group['native_checkpoint_failed'] += int(row['acceptance'] == 'native_checkpoint_failed')
        group['native_checkpoint_exceeded_bound'] += int(row['native_checkpoint_failure_kind'] == 'exceeded_bound')
        group['native_paused_fenced'] += int(row['fenced_pause'])
        group['task_success_known'] += int((row['scored'] or row['acceptance'] in STOPPED) and
                                           type(row['task_success']) is bool and not flagged)
        group['task_success_unknown'] += int(row['scored'] and type(row['task_success']) is not bool and not flagged)
    for group in groups.values():
        group.update(official_scoring_coverage=group['scored']/group['planned'],
            scored_task_success_rate=group['task_success']/group['task_success_known'] if group['task_success_known'] else None,
            triggered_restore_return_rate=group['native_restore_returned']/group['restore_attempted'] if group['restore_attempted'] else None,
            triggered_fresh_continuation_rate=group['fresh_continuation_qualified']/group['restore_attempted'] if group['restore_attempted'] else None)
    result = dict(schema_version=1, batch_state=state['state'], pause_reason=state.get('pause_reason'),
                  binding=state['binding'], trial_count=len(rows), trials=rows, metrics=metrics,
                  groups=list(groups.values()), scope='all frozen rows; execution, score and metric availability remain separate')
    if any(str(row['identity']).startswith('w4:') for row in rows):
        result['w4'] = w4_summary(root, rows)
    # The rows to run again in a new ledger: their agent met a degraded upstream.
    result['reruns'] = [dict(index=row['index'], evaluation_campaign_id=row['evaluation_campaign_id'], identity=row['identity'],
                             system=row['system'], arm=row['arm'], repeat=row['repeat'], output=row['output'], acceptance=row['acceptance'],
                             kinds=' '.join('%s:%d' % (kind['kind'], kind['count']) for kind in row['data']['upstream_degraded']['kinds']),
                             max_request_seconds=row['data']['upstream_degraded']['max_request_seconds'])
                        for row in rows if upstream_flagged(row)]
    if output:
        output = Path(output)
        output.mkdir(parents=True, exist_ok=False)
        (output/'report.json').write_text(json.dumps(result, indent=2, allow_nan=False)+'\n')
        def table(name, data, fields):
            with (output/name).open('w', newline='') as stream:
                writer = csv.DictWriter(stream, fieldnames=fields, extrasaction='ignore')
                writer.writeheader()
                writer.writerows(data)
        table('trials.csv', rows, [key for key in rows[0] if key != 'data'])
        table('metrics.csv', metrics, ('index', 'identity', 'system', 'arm', 'metric', 'status', 'value', 'unit', 'reason', 'scope', 'source', 'basis', 'clock', 'boundary', 'inclusion', 'qualified', 'filesystem_configuration'))
        table('reruns.csv', result['reruns'], RERUN_FIELDS)
        for name, key in (('w4b.csv', 'w4b'), ('e1b.csv', 'e1b'), ('w4-restores.csv', 'restores')):
            data = result.get('w4', {}).get(key)
            if data:
                # Restores of different methods record different parts (D11); a
                # part a record lacks reads not_applicable or unavailable.
                if key == 'restores':
                    data = [restore_table_row(row) for row in data]
                table(name, data, list(dict.fromkeys(field for row in data for field in row)))
    return result
