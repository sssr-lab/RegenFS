"""Declared no-paid fault inside the actual common gate/auditor controller."""
import json
from pathlib import Path
import threading
import time

from events import atomic_json
from methods.crab_recovery import require_same_process_incarnation, recovery_refence_ledger, native_request_point
from methods.crab_gate import log_paths, offsets, latest_armed, collect as collect_gate
from fixtures.scripted_provider import goal_script
from task_preparation import component






def tool_authority_denials(path, start, epoch):
    """Read only original worker frames after the declared restore boundary."""
    with Path(path).open("rb") as stream:
        stream.seek(start)
        complete = stream.read().split(b"\n")[:-1]
    found = []
    for line in complete:
        row = json.loads(line)
        frame = row
        for _ in range(4):
            if frame.get("type") == "event":
                break
            nested = frame.get("raw") if isinstance(frame.get("raw"), dict) else frame.get("native")
            if not isinstance(nested, dict):
                break
            frame = nested
        if (frame.get("event") == "recovery.authority.denied" and frame.get("phase") in ("tool_call", "tool_effect")
                and frame.get("observedEpoch") == epoch and frame.get("expectedEpoch") != epoch):
            found.append(dict(frame=frame, outer_sequence=row.get("sequence"), outer_monotonic_ns=row.get("monotonic_ns")))
    return found


class NativeAutoRestore:
    def __init__(self, root, output, environment, provider, hold):
        self.root, self.output, self.environment = Path(root), Path(output), environment
        self.provider, self.hold = provider, hold
        self.logs = log_paths(environment)
        self.starts = offsets(self.logs)
        self.receipt = None

    def __call__(self, *, worker, gate, budget, identity, objective, attempt, timeout):
        if attempt != 1:
            return worker.call("prompt", dict(text=objective), timeout=timeout)
        bridge = worker.bridge
        result = {}
        def prompt():
            try:
                result["value"] = worker.call("prompt", dict(text=objective), timeout=timeout)
            except Exception as error:
                result["error"] = error
        thread = threading.Thread(target=prompt, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + min(120, budget.remaining_seconds)
            while len(self.provider.requests) < 2 and time.monotonic() < deadline:
                if "error" in result:
                    raise result["error"]
                if "value" in result:
                    raise RuntimeError("common CRAB prompt ended before the declared native request window")
                time.sleep(.05)
            if len(self.provider.requests) < 2:
                raise TimeoutError("common CRAB did not reach the post-tool held upstream request")
            checkpoint = native_request_point(bridge, self.logs, self.starts, budget)
            boundary = worker.call("session.info")
            goal = (boundary.get("nativeGoal") or {}).get("goal") or {}
            if goal.get("status") != "active" or goal.get("objective") != objective:
                raise RuntimeError("native point did not retain the actual active original common Goal")
            oracle = component("pi_common_crab_oracle", self.root / "baseline/harness/common.py")
            before = oracle.oracle(worker.workspace)
            anchor = worker.workspace / "recovery-anchor.txt"
            if anchor.read_bytes() != b"ORIGINAL-RECOVERY-ANCHOR\n" or not before.get("entries"):
                raise RuntimeError("native common checkpoint boundary lacks its actual pre-existing task-byte anchor")
            self.hold.set()
            thread.join(timeout=min(timeout, budget.remaining_seconds))
            if thread.is_alive() or "error" in result:
                raise RuntimeError("pre-fault common prompt did not settle: " + str(result.get("error", "deadline")))
            first = result["value"]
            if not first.get("settled"):
                raise RuntimeError("common CRAB prompt not settled before the recovery fence")
            budget.observe(first.get("ledger", {}))
            gate.freeze(reason="declared native full-process recovery", timeout_s=min(30, budget.remaining_seconds))
            spent = gate.budget.snapshot()
            anchor.write_bytes(b"CORRUPTED-RECOVERY-ANCHOR\n")
            (worker.workspace / "after-native-point-only.txt").write_text("must be rolled back\n")
            self.provider.reset([])
            if budget.ledger["recoveries"] >= budget.max_recoveries:
                raise RuntimeError("global native recovery ceiling exhausted")
            budget.ledger["recoveries"] += 1
            worker.restore(checkpoint)
            worker.call("abort", dict(reason="native_common_recovery_refence"), timeout=60)
            settled = worker.call("wait.settled", timeout=60)
            if not settled.get("settled"):
                raise RuntimeError("restored common Pi did not settle before admission rebind")
            restored = worker.call("session.info")
            require_same_process_incarnation(boundary, restored)
            restored_goal = (restored.get("nativeGoal") or {}).get("goal") or {}
            if (restored.get("id") != boundary.get("id") or restored_goal.get("goalId") != goal.get("goalId") or
                    restored_goal.get("objective") != objective or restored_goal.get("status") not in ("active", "paused")):
                raise RuntimeError("native common restore lost the original logical session/Goal")
            actual = oracle.oracle(worker.workspace)
            correctness = oracle.compare_oracles(before, actual)
            if not correctness["passed"]:
                raise RuntimeError("native common restore failed independent full task tree oracle")
            authoritative = recovery_refence_ledger(budget.ledger, boundary.get("ledger", {}), restored.get("ledger", {}))
            budget.observe(authoritative)
            identity.update(recoveryEpoch=bridge.epoch, controlEpoch=identity["controlEpoch"] + 1)
            worker.events.identity.update(identity)
            worker.call("control.rebind", dict(identity=identity, ledger=budget.ledger, limits=budget.worker_limits(), restoreHold=True))
            after_refence = gate.budget.snapshot()
            if (not after_refence.get("settlement_complete") or any(after_refence.get(name) != spent.get(name)
                    for name in ("issued_requests", "charged_budget_output_tokens"))):
                raise RuntimeError("external ledger changed while restored model admission was frozen")
            self.provider.reset([*goal_script("answer.txt", "wrong\n"), *goal_script("answer.txt", "correct\n")])
            # External admission reopens LAST, after native scope, process,
            # original Goal, authoritative ledger and control epochs are bound.
            gate.rebind(epoch=identity["controlEpoch"], incarnation=restored["incarnation"], identity=identity)
            resumed = worker.call("prompt", dict(text="/goal resume" if restored_goal["status"] == "paused" else
                "Continue the SAME original active Goal.", resumeRestored=True), timeout=min(timeout, budget.remaining_seconds))
            final = worker.call("session.info")
            require_same_process_incarnation(boundary, final)
            final_goal = (final.get("nativeGoal") or {}).get("goal") or {}
            if not resumed.get("settled") or final_goal.get("goalId") != goal["goalId"] or final_goal.get("status") != "complete":
                raise RuntimeError("native common recovery did not continue the same original Goal to completion")
            native_gate = collect_gate(self.logs, self.starts, str(bridge.sandbox.sandbox_id), checkpoint["native_manifest"])
            if not native_gate.get("qualified"):
                raise RuntimeError("common native automatic checkpoint lacks current request response-gate evidence")
            after_spend = gate.budget.snapshot()
            for name in ("issued_requests", "charged_budget_output_tokens"):
                if name in spent and name in after_spend and after_spend[name] < spent[name]:
                    raise RuntimeError("external shared output budget decreased across native recovery: " + name)
            self.receipt = dict(native_recovery_qualified=True, checkpoint=checkpoint, independent_oracle=correctness,
                original_goal_id=goal["goalId"], worker_incarnation=boundary["incarnation"], recovery_epoch=bridge.epoch,
                output_budget_before_restore=spent, output_budget_after_refence=after_refence,
                output_budget_after_resume=after_spend, native_gate=native_gate,
                refence_scope="held request; host admission frozen; restored worker abort and wait.settled before binding; host gate reopened last",
                external_budget_monotonic=True,
                ledger_refence=dict(authority="outer non-restored ledger", pre_fault=first.get("ledger"),
                    checkpoint_boundary=boundary.get("ledger"), restored_historical=restored.get("ledger"), rebound=authoritative))
            for name, data in (("session-native-boundary.json", boundary), ("session-restored.json", restored),
                               ("session-final-native-recovery.json", final), ("common-native-recovery.json", self.receipt)):
                atomic_json(self.output / name, data)
            return resumed
        finally:
            self.hold.set()


class NativePendingResponseRestore(NativeAutoRestore):
    """Restore while one original response is held; prove a tool fence before abort."""

    def __call__(self, *, worker, gate, budget, identity, objective, attempt, timeout):
        if attempt != 1:
            return worker.call("prompt", dict(text=objective), timeout=timeout)
        bridge, outcome = worker.bridge, {}
        def prompt():
            try:
                outcome["value"] = worker.call("prompt", dict(text=objective), timeout=timeout)
            except Exception as error:
                outcome["error"] = str(error)
        waiter = threading.Thread(target=prompt, daemon=True)
        waiter.start()
        proof = dict(variant="pending-response", native_tool_fence_qualified=False,
            status="not_exercised", host_abort_sent=False,
            scope="original pre-admitted response across real native restore; actual tool denial required before host abort")
        try:
            deadline = time.monotonic() + min(120, budget.remaining_seconds)
            while len(self.provider.requests) < 2 and time.monotonic() < deadline:
                if outcome:
                    raise RuntimeError("pending native prompt ended before its held response: " + str(outcome))
                time.sleep(.05)
            if len(self.provider.requests) != 2:
                raise RuntimeError("pending native fixture did not reach exactly its second original upstream request")
            point = native_request_point(bridge, self.logs, self.starts, budget)
            boundary = worker.call("session.info")
            goal = (boundary.get("nativeGoal") or {}).get("goal") or {}
            if goal.get("status") != "active" or goal.get("objective") != objective:
                raise RuntimeError("pending point lost the original active Goal")
            oracle = component("pi_common_pending_crab_oracle", self.root / "baseline/harness/common.py")
            before = oracle.oracle(worker.workspace)
            anchor = worker.workspace / "recovery-anchor.txt"
            if anchor.read_bytes() != b"ORIGINAL-RECOVERY-ANCHOR\n" or not before.get("entries"):
                raise RuntimeError("pending native point lacks its pre-existing byte anchor")
            budget.observe(boundary["ledger"])
            try:
                gate.freeze(reason="declared pending-response native recovery", timeout_s=.05)
            except TimeoutError:
                pass
            else:
                raise RuntimeError("pending fixture response was not held in an original external reservation")
            frozen = gate.status()
            if frozen["state"] != "frozen" or frozen["inflight"] != 1 or frozen["global_budget"]["settlement_complete"]:
                raise RuntimeError("pending response did not retain exactly one externally owned reservation")
            proof["frozen_before_restore"] = frozen
            anchor.write_bytes(b"CORRUPTED-RECOVERY-ANCHOR\n")
            (worker.workspace / "after-native-point-only.txt").write_text("must disappear\n")
            if budget.ledger["recoveries"] >= budget.max_recoveries:
                raise RuntimeError("global native recovery ceiling exhausted")
            budget.ledger["recoveries"] += 1
            bridge.drain_events()
            source_start = worker.events.path.stat().st_size
            worker.restore(point)
            waiter.join(timeout=2)
            if waiter.is_alive() or "superseded by recovery epoch" not in outcome.get("error", ""):
                raise RuntimeError("old pending mailbox waiter did not terminate as explicitly superseded")
            proof["old_waiter"] = dict(joined=True, error=outcome["error"])
            # Deliberately do not send abort. The restored process must reject
            # the old write by reading non-restored epoch authority itself.
            self.hold.set()
            deadline = time.monotonic() + min(30, budget.remaining_seconds)
            denied = []
            while time.monotonic() < deadline and not denied:
                bridge.drain_events()
                denied = [row for row in tool_authority_denials(worker.events.path, source_start, bridge.epoch)
                    if row["frame"].get("toolName") == "write" or row["frame"].get("boundary") == "write.writeFile"]
                if not denied:
                    time.sleep(.05)
            proof.update(denials=denied, answer_absent_before_abort=not (worker.workspace / "answer.txt").exists())
            gate.freeze(reason="settle the original pre-admitted response before native rebind",
                        timeout_s=min(30, budget.remaining_seconds))
            proof["settled_original_reservation"] = gate.budget.snapshot()
            if not proof["answer_absent_before_abort"]:
                raise RuntimeError("restored buffered write changed task bytes before authority denial")
            proof["tool_delivery_branch"] = "denied_by_fresh_authority" if denied else "unexercised_no_native_tool_delivery_observed"
            proof["host_abort_sent"] = True
            worker.call("abort", dict(reason="pending_native_recovery_refence"), timeout=60)
            if not worker.call("wait.settled", timeout=60).get("settled"):
                raise RuntimeError("pending restored worker did not drain after explicit host abort")
            restored = worker.call("session.info")
            require_same_process_incarnation(boundary, restored)
            restored_goal = (restored.get("nativeGoal") or {}).get("goal") or {}
            if (restored.get("id") != boundary.get("id") or restored_goal.get("goalId") != goal.get("goalId") or
                    restored_goal.get("objective") != objective or restored_goal.get("status") not in ("active", "paused")):
                raise RuntimeError("pending native restore lost original session/Goal")
            correctness = oracle.compare_oracles(before, oracle.oracle(worker.workspace))
            if not correctness["passed"]:
                raise RuntimeError("pending native restore failed nonempty full task-byte oracle")
            authoritative = recovery_refence_ledger(budget.ledger, boundary["ledger"], restored["ledger"])
            budget.observe(authoritative)
            identity.update(recoveryEpoch=bridge.epoch, controlEpoch=identity["controlEpoch"] + 1)
            worker.events.identity.update(identity)
            worker.call("control.rebind", dict(identity=identity, ledger=budget.ledger, limits=budget.worker_limits(), restoreHold=True))
            if not gate.budget.snapshot()["settlement_complete"]:
                raise RuntimeError("pending native response reservation is unsettled before reopening")
            self.provider.reset([*goal_script("answer.txt", "wrong\n"), *goal_script("answer.txt", "correct\n")])
            gate.rebind(epoch=identity["controlEpoch"], incarnation=restored["incarnation"], identity=identity)
            resumed = worker.call("prompt", dict(text="/goal resume" if restored_goal["status"] == "paused" else
                "Continue the SAME original active Goal.", resumeRestored=True), timeout=min(timeout, budget.remaining_seconds))
            final = worker.call("session.info")
            require_same_process_incarnation(boundary, final)
            final_goal = (final.get("nativeGoal") or {}).get("goal") or {}
            if not resumed.get("settled") or final_goal.get("goalId") != goal["goalId"] or final_goal.get("status") != "complete":
                raise RuntimeError("pending native recovery did not continue its original Goal")
            native_gate = collect_gate(self.logs, self.starts, str(bridge.sandbox.sandbox_id), point["native_manifest"])
            if not native_gate.get("qualified"):
                raise RuntimeError("pending automatic point lacks actual native response-gate provenance")
            proof.update(status="passed" if denied else "unexercised", recovery_status="passed", native_tool_fence_qualified=bool(denied))
            self.receipt = dict(native_recovery_qualified=True, variant="pending-response", pending_response_proof=proof,
                native_tool_fence_qualified=bool(denied),
                checkpoint=point, independent_oracle=correctness, original_goal_id=goal["goalId"],
                worker_incarnation=boundary["incarnation"], recovery_epoch=bridge.epoch, native_gate=native_gate,
                output_budget_before_restore=frozen["global_budget"], output_budget_after_resume=gate.budget.snapshot(),
                ledger_refence=dict(checkpoint_boundary=boundary["ledger"], restored_historical=restored["ledger"], rebound=authoritative))
            for name, value in (("session-native-boundary.json", boundary), ("session-restored.json", restored),
                ("session-final-native-recovery.json", final), ("common-native-recovery.json", self.receipt)):
                atomic_json(self.output / name, value)
            return resumed
        except Exception as error:
            proof.update(status="failed" if proof.get("denials") else "unexercised", error=str(error))
            raise
        finally:
            self.hold.set()
            atomic_json(self.output / "pending-response-proof.json", proof)
