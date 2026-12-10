"""Native CRAB checkpoint selection and outer-ledger refencing primitives.

Shared by production task recovery and no-paid mechanism fixtures; no provider
script, fabricated checkpoint, or session overlay belongs in this module.
"""
import json
import time
from datetime import datetime
from .crab_gate import latest_armed, log_paths, offsets, collect, request_released

REQUEST_WINDOW_TIMEOUT_S = 330


class NativePointMissing(RuntimeError):
    """The original policy released this exact request without an eligible save."""


def recovery_refence_ledger(outer, checkpoint, restored):
    """Merge historical process state without presenting it as a new spend observation.

    The external ledger remains authoritative. A newly unknown request created
    by the restored abort is retained in addition to pre-fault unknown usage.
    This is restricted to the declared held-request boundary while the external
    gate is frozen and the restored worker has been aborted and drained. It is
    not delta accounting for arbitrary execution after a restored checkpoint.
    Public Budget.observe still rejects ordinary counter regressions.
    """
    merged = dict(outer)
    for name in ("requests", "tokens", "tools", "continuations", "turns", "unknownUsage"):
        for ledger in (outer, checkpoint, restored):
            value = ledger.get(name)
            if value is not None and (type(value) is not int or value < 0):
                raise ValueError("invalid native recovery ledger: " + name)
        if name != "unknownUsage":
            merged[name] = max(outer.get(name) or 0, restored.get(name) or 0)
    new_unknown = max(0, (restored.get("unknownUsage") or 0) - (checkpoint.get("unknownUsage") or 0))
    merged["unknownUsage"] = (outer.get("unknownUsage") or 0) + new_unknown
    if restored.get("tokens") is None:
        merged["unknownUsage"] += 1
    return merged


def native_request_point(bridge, logs, starts, budget, *, observe_policy_skip=False, metadata_only=False):
    held = latest_armed(logs, starts, str(bridge.sandbox.sandbox_id))
    deadline = time.monotonic() + min(REQUEST_WINDOW_TIMEOUT_S, budget.remaining_seconds)
    while time.monotonic() < deadline:
        for point in reversed(bridge.sandbox.checkpoints.list()):
            path = bridge.engine.storage_root / "manifests" / str(bridge.sandbox.sandbox_id) / (point["checkpoint_id"] + ".json")
            if not path.is_file():
                continue
            if metadata_only and (path.is_symlink() or path.stat().st_size > 1024*1024):
                raise RuntimeError("native request manifest is not bounded regular metadata")
            metadata = json.loads(path.read_text()).get("metadata", {})
            if (metadata.get("captured_request_id") == held["request_id"] and
                    metadata.get("captured_request_generation") == held["generation"] and
                    metadata.get("reason") == "llm_request_window_available"):
                if metadata_only:
                    # Metadata-only history association. Actual SDK restore keeps
                    # its own manifest/payload integrity and runtime guards.
                    manifest = json.loads(path.read_text())
                    if path.is_symlink() or path.stat().st_size > 1024 * 1024:
                        raise RuntimeError("native request manifest is not bounded regular metadata")
                    from crab import CheckpointManifest
                    CheckpointManifest.from_dict(manifest).validate_integrity()
                    receipt = dict(point, policy="native-request-inspector-scheduler", manifest=str(path),
                        native_manifest=manifest, sandbox_id=str(bridge.sandbox.sandbox_id),
                        scope="filesystem+process" if point.get("has_process") and point.get("has_filesystem") else "incomplete")
                else:
                    receipt = bridge.receipt_for(point["checkpoint_id"], "native-request-inspector-scheduler")
                if receipt["scope"] != "filesystem+process":
                    raise RuntimeError("native automatic point lacks actual filesystem and process scope")
                return receipt
        if observe_policy_skip and request_released(logs, starts, str(bridge.sandbox.sandbox_id), held["request_id"], held["generation"]):
            raise NativePointMissing("original native policy released this request window without a full process checkpoint")
        time.sleep(.2)
    raise RuntimeError("native automatic point did not capture the declared held request")


def require_restored_at_boundary(boundary, restored, restore_started_ms):
    """The restored image holds the captured leaf; later entries are new.

    A restored in-flight request whose connection did not survive the restore
    ends with an error at once and Pi retries it (the retry is refused by the
    advanced recovery epoch), so the restored process may append entries before
    the first observation. Those must descend from the captured leaf and carry
    wall times after the restore began; an older one was in the restored image.
    """
    if restored.get("leafId") == boundary.get("leafId"):
        return False
    from registered_recovery_contextfs import branch_entries
    branch = branch_entries(restored)
    ids = [entry["id"] for entry in branch]
    if ids.count(boundary.get("leafId")) != 1:
        raise RuntimeError("native restored session does not descend from the captured leaf")
    for entry in branch[ids.index(boundary["leafId"]) + 1:]:
        try:
            at = datetime.fromisoformat(entry["timestamp"].replace("Z", "+00:00")).timestamp() * 1000
        except (KeyError, AttributeError, TypeError, ValueError) as error:
            raise RuntimeError("native restored entry lacks its wall time") from error
        if at < restore_started_ms:
            raise RuntimeError("native restored image holds entries after the captured leaf")
    return True


def require_same_process_incarnation(boundary, restored):
    before, after = boundary.get("incarnation"), restored.get("incarnation")
    if not isinstance(before, str) or not before or after != before:
        raise RuntimeError("native full process restore did not preserve the original worker incarnation")
    return before


class NativeRequestRecovery:
    """Select existing original automatic points; retain full-process ownership.

    The production admission observer holds a native interceptor request before
    external upstream reservation. Native Inspector/scheduler/gate policy owns
    the save. This object neither requests another save nor starts a process.
    """

    def __init__(self, environment, budget, events):
        self.logs, self.starts = log_paths(environment), None
        self.starts = offsets(self.logs)
        self.budget, self.events = budget, events

    def select(self, worker, *, metadata_only=False):
        try:
            checkpoint = native_request_point(worker.bridge, self.logs, self.starts, self.budget, observe_policy_skip=True, metadata_only=metadata_only)
        except NativePointMissing as error:
            self.events.emit("registered-crab-request-point-unavailable", reason=str(error),
                scope="original native policy unchanged; no caller save was requested")
            return None
        session = worker.call("session.info", dict(includeEntries=False) if metadata_only else None, timeout=min(30, self.budget.remaining_seconds))
        goal = (session.get("nativeGoal") or {}).get("goal") or {}
        if not goal.get("goalId") or goal.get("status") not in ("active", "paused", "complete"):
            raise RuntimeError("native registered request point has no eligible original Goal")
        checkpoint["registered_boundary"] = dict(session=session,
            scope="actual public Pi session observed at the captured native request window; no session-file overlay")
        return checkpoint

    def validate_prefix(self, point, session):
        boundary = point["registered_boundary"]["session"]
        require_same_process_incarnation(boundary, session)
        original = (boundary.get("nativeGoal") or {}).get("goal") or {}
        current = (session.get("nativeGoal") or {}).get("goal") or {}
        if session.get("id") != boundary.get("id") or any(current.get(name) != original.get(name) for name in ("goalId", "objective")):
            raise RuntimeError("selected native request window belongs to another task Goal/session")
        gate = collect(self.logs, self.starts, point["sandbox_id"], point["native_manifest"])
        if not gate["qualified"]:
            raise RuntimeError("native registered point lacks its exact original response-gate arm/wait/release chain")
        return gate

    def restore(self, worker, point, *, gate, budget, identity, restore_hold=False, historical_leaf=False):
        before = gate.status()
        if before["state"] != "frozen" or before["inflight"] or not gate.budget.snapshot()["settlement_complete"]:
            raise RuntimeError("native registered restore requires frozen settled external admission")
        spent = gate.budget.snapshot()
        worker.drain_events()
        control_offset = worker.events.path.stat().st_size if historical_leaf else None
        boundary = point["registered_boundary"]["session"]
        # The owned wrapper advances the non-restored authority file BEFORE
        # resuming CRIU processes and wraps the actual task resource segments.
        restore_started_ms = time.time_ns() // 1_000_000
        native = worker.restore(point)
        checkpoint_state = worker.call("session.info", timeout=min(30, budget.remaining_seconds))
        require_same_process_incarnation(boundary, checkpoint_state)
        advanced = require_restored_at_boundary(boundary, checkpoint_state, restore_started_ms)
        original = (boundary.get("nativeGoal") or {}).get("goal") or {}
        checkpoint_goal = (checkpoint_state.get("nativeGoal") or {}).get("goal") or {}
        # An advanced Goal status is checked with the tail that changed it.
        if (checkpoint_state.get("id") != boundary.get("id") or
                any(checkpoint_goal.get(name) != original.get(name) for name in
                    ("goalId", "objective") + (() if advanced else ("status",))) or
                (original.get("status") == "complete" and checkpoint_goal != original)):
            raise RuntimeError("native registered process state differs from its actual captured public Goal/session/leaf")
        worker.call("abort", dict(reason="registered_native_recovery_refence"), timeout=min(60, budget.remaining_seconds))
        deadline = time.monotonic() + min(60, budget.remaining_seconds)
        while True:
            settled = worker.call("wait.settled", timeout=min(10, budget.remaining_seconds))
            if settled.get("settled") is True:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("native registered restored worker did not settle before ledger binding")
            time.sleep(.05)
        restored = worker.call("session.info")
        require_same_process_incarnation(boundary, restored)
        goal = (restored.get("nativeGoal") or {}).get("goal") or {}
        if (restored.get("id") != boundary.get("id") or any(goal.get(name) != original.get(name) for name in ("goalId", "objective")) or
                (original.get("status") == "complete" and goal != original)):
            raise RuntimeError("native registered full-process restore lost the captured original Goal/session")
        post_abort = restored
        control_records = []
        if historical_leaf:
            worker.drain_events()
            with worker.events.path.open("rb") as stream:
                stream.seek(control_offset)
                control_records = [json.loads(line) for line in stream if line.endswith(b"\n")]
            self.events.emit("seeded-crab-control-tail-observed", checkpoint_leaf=boundary.get('leafId'),
                post_abort_leaf=restored.get('leafId'), checkpoint_tools=checkpoint_state.get('ledger',{}).get('tools'),
                post_abort_tools=restored.get('ledger',{}).get('tools'),
                entries=[dict(id=row.get('id'), parentId=row.get('parentId'), type=row.get('type'),
                    role=(row.get('message') or {}).get('role'), stop_reason=(row.get('message') or {}).get('stopReason'),
                    custom_type=row.get('customType'), kind=(row.get('data') or {}).get('kind'), source=(row.get('data') or {}).get('source'))
                    for row in restored.get('entries',[]) if row.get('id') not in {e.get('id') for e in checkpoint_state.get('entries',[])}])
        retained = dict(budget.ledger)
        merged = recovery_refence_ledger(retained, boundary.get("ledger", {}), restored.get("ledger", {}))
        budget.observe(merged)
        identity.update(recoveryEpoch=worker.bridge.epoch, controlEpoch=identity["controlEpoch"] + 1)
        worker.events.identity.update(identity)
        worker.call("control.rebind", dict(identity=identity, ledger=budget.ledger, limits=budget.worker_limits(),
            **({"restoreHold": True} if restore_hold else {})))
        if historical_leaf:
            rebound = worker.call("session.info")
            restored = restore_control_tail(worker, boundary, checkpoint_state, post_abort, control_records,
                timeout=min(30,budget.remaining_seconds), navigation_ledger=rebound.get('ledger'))
        after = gate.budget.snapshot()
        if any(after[name] != spent[name] for name in ("issued_requests", "charged_budget_output_tokens")) or not after["settlement_complete"]:
            raise RuntimeError("authoritative external spend changed while native recovery admission was frozen")
        return restored, dict(native_restore=native, checkpoint_ledger=boundary.get("ledger"), restored_checkpoint_session=checkpoint_state,
            post_abort_session=post_abort, retained_outer_ledger=retained,
            restored_ledger=restored.get("ledger"), rebound_ledger=dict(budget.ledger),
            external_budget_before=spent, external_budget_after=after,
            scope="captured request boundary; original restored worker aborted/drained while host admission remains frozen")


def _abort_accounting_goal(value):
    """Normalize only fixed Goal's public tool view / persisted snapshot."""
    try:
        goal = {key: value[key] for key in ('goalId','objective','status','tokenBudget','createdAt','updatedAt')}
        goal['usage'] = dict(value['usage'] if 'usage' in value else
            dict(tokensUsed=value['tokensUsed'], activeSeconds=value['timeUsedSeconds']))
        if 'blockedReason' in value:
            goal['blockedReason'] = value['blockedReason']
        if (set(goal['usage']) != {'tokensUsed','activeSeconds'} or
                any(type(number) is not int or number < 0 for number in
                    [goal['createdAt'],goal['updatedAt'],*goal['usage'].values()])):
            raise ValueError('invalid Goal accounting counters')
        return goal
    except (KeyError,TypeError,ValueError) as error:
        raise RuntimeError('native abort accounting lacks an exact public Goal snapshot') from error


def restore_control_tail(worker, boundary, checkpoint, restored, records, *, timeout, navigation_ledger=None):
    """Remove only proved abort/control tail via the public session tree API.

    External admission stays frozen. Original held-request captures follow the
    awaited tool/cgroup-drain boundary; no tool may have been newly admitted or
    completed during this restore/abort window. This is not arbitrary log repair.
    """
    from registered_recovery import worker_frames
    from registered_recovery_contextfs import branch_entries
    if (checkpoint.get('ledger',{}).get('tools') != restored.get('ledger',{}).get('tools') or
            restored.get('settled') is not True or any(row.get('event')=='pi-gate-request' for row in records)):
        raise RuntimeError('native restored control window contains execution or is unsettled')
    for frame,_ in worker_frames(records):
        native=frame.get('native') or {}
        if frame.get('event')=='tool.admitted' or (frame.get('event')=='sdk' and
                native.get('type')=='tool_execution_end' and native.get('toolName') in ('read','write','edit','bash')):
            raise RuntimeError('native restored control window admitted/completed a tool')
    if restored.get('leafId')==boundary['leafId']:
        return restored
    branch=branch_entries(restored)
    indexes=[i for i,row in enumerate(branch) if row['id']==boundary['leafId']]
    if len(indexes)!=1:
        raise RuntimeError('native abort tail is not descended from the captured target')
    original=(boundary.get('nativeGoal') or {}).get('goal') or {}
    # Accounting starts from the first observation of the restored process,
    # or from the captured Goal when the process had already advanced.
    first=checkpoint if checkpoint.get('leafId')==boundary['leafId'] else boundary
    accounting = None
    empty_abort = usage_seen = pause_seen = False
    empty_failures = set()
    for entry in branch[indexes[0]+1:]:
        message=entry.get('message') or {}
        abort_message=(entry.get('type')=='message' and message.get('role')=='assistant' and
            message.get('stopReason') in ('aborted','error'))
        if abort_message:
            # An empty error is the restored in-flight request whose
            # connection was lost, or its retry refused by the recovery epoch.
            empty_abort = (message.get('content')==[] and
                all(type((message.get('usage') or {}).get(key)) is int and message['usage'][key]==0
                    for key in ('input','output','totalTokens')))
            if empty_abort and message.get('stopReason')=='error':
                empty_failures.add(entry.get('id'))
            continue
        if entry.get('type')=='context_edit':
            # Pi's automatic retry drops the failed empty response from context.
            if entry.get('targetId') not in empty_failures or entry.get('replacement') is not None:
                raise RuntimeError('native restored tail edits more than a failed empty response')
            continue
        data=entry.get('data') or {}
        if (not empty_abort or entry.get('type')!='custom' or entry.get('customType')!='pi-codex-goal' or
                type(data.get('version')) is not int or data['version']!=1 or data.get('source')!='runtime' or
                type(data.get('at')) is not int or data['at']<0):
            raise RuntimeError('native restored tail is not exclusively abort/control metadata')
        if accounting is None:
            accounting=_abort_accounting_goal((first.get('nativeGoal') or {}).get('goal') or {})
            captured=_abort_accounting_goal(original)
            if (accounting['status']!='active' or any(accounting[key]!=captured[key]
                    for key in ('goalId','objective','status','tokenBudget','createdAt')) or
                    accounting['usage']['tokensUsed']!=captured['usage']['tokensUsed'] or
                    accounting['usage']['activeSeconds']<captured['usage']['activeSeconds']):
                raise RuntimeError('native abort accounting changed the captured Goal')
        if data.get('kind')=='usage' and not pause_seen:
            usage=data.get('usage') or {}
            if (set(data)!={'version','kind','source','goalId','status','usage','updatedAt','at'} or
                    data.get('goalId')!=accounting['goalId'] or data.get('status')!='active' or
                    set(usage)!={'tokensUsed','activeSeconds'} or type(usage.get('tokensUsed')) is not int or
                    usage.get('tokensUsed')!=accounting['usage']['tokensUsed'] or
                    type(usage.get('activeSeconds')) is not int or usage['activeSeconds']<accounting['usage']['activeSeconds'] or
                    type(data.get('updatedAt')) is not int or not accounting['updatedAt']<=data['updatedAt']<=data['at']):
                raise RuntimeError('native abort usage is not same-Goal zero-token accounting')
            accounting=dict(accounting,usage=dict(usage),updatedAt=data['updatedAt'])
            usage_seen=True
        elif data.get('kind')=='set' and not pause_seen:
            paused=data.get('goal') or {}
            _abort_accounting_goal(paused)
            updated=paused.get('updatedAt')
            if (set(data)!={'version','kind','source','goal','at'} or type(updated) is not int or
                    not accounting['updatedAt']<=updated<=data['at'] or
                    paused!=dict(accounting,status='paused',updatedAt=updated)):
                raise RuntimeError('native abort pause changed more than the original Goal status')
            accounting=dict(paused)
            pause_seen=True
        else:
            raise RuntimeError('native abort accounting order differs from fixed Goal')
    if accounting is not None and (not pause_seen or
            _abort_accounting_goal((restored.get('nativeGoal') or {}).get('goal') or {})!=accounting):
        raise RuntimeError('native abort accounting differs from the settled Goal')
    before=dict(navigation_ledger if navigation_ledger is not None else restored.get('ledger') or {})
    response=worker.call('session.navigate',dict(targetId=boundary['leafId'],restoreHold=True),timeout=timeout)
    current=worker.call('session.info',timeout=timeout)
    goal=(current.get('nativeGoal') or {}).get('goal') or {}
    if (response.get('cancelled') is not False or any(current.get(k)!=boundary.get(k) for k in ('id','leafId','incarnation')) or
            current.get('settled') is not True or (current.get('restoreHold') or {}).get('active') is not True or
            current.get('ledger')!=before or any(goal.get(k)!=original.get(k) for k in ('goalId','objective','status'))):
        raise RuntimeError('native abort-tail navigation did not retain captured target/Goal/ledger under hold')
    return current
