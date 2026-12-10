"""Public native bridge contracts; these mocks do not qualify CRIU execution."""
from pathlib import Path
import json
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditing import core
from goal import Budget
from methods.crab_recovery import (NativeRequestRecovery, NativePointMissing, native_request_point,
    require_restored_at_boundary)
from registered_recovery import RegisteredRecovery


def session(status="active", requests=2, unknown=0):
    return dict(id="original-session", leafId="native-leaf", incarnation="same-process",
        nativeGoal=dict(goal=dict(goalId="original-goal", objective="original task", status=status)),
        ledger=dict(requests=requests, tokens=60, tools=1, turns=1, continuations=0, unknownUsage=unknown))


class NativeRegisteredRecoveryContracts(unittest.TestCase):
    def test_restored_process_may_have_appended_only_new_entries_after_the_captured_leaf(self):
        boundary = session()
        started = 1793329200000  # restore began; the image was captured earlier
        def observed(*tail):
            entries = [dict(id="root", parentId=None, timestamp="2026-10-30T02:49:00.000Z"),
                dict(id="native-leaf", parentId="root", timestamp="2026-10-30T02:49:04.653Z")]
            parent = "native-leaf"
            for name, stamp in tail:
                entries.append(dict(id=name, parentId=parent, timestamp=stamp)); parent = name
            return dict(boundary, leafId=parent, entries=entries)
        self.assertFalse(require_restored_at_boundary(boundary, observed(), started))
        # W4c depth: the lost in-flight request's error and its refused retry.
        self.assertTrue(require_restored_at_boundary(boundary, observed(
            ("lost", "2026-10-30T03:00:34.614Z"), ("refused", "2026-10-30T03:00:34.637Z")), started))
        with self.assertRaisesRegex(RuntimeError, "image holds entries"):
            require_restored_at_boundary(boundary, observed(("later", "2026-10-30T02:49:07.266Z")), started)
        with self.assertRaisesRegex(RuntimeError, "does not descend"):
            require_restored_at_boundary(boundary, dict(observed(("x", "2026-10-30T03:00:34.614Z")),
                entries=[dict(id="x", parentId=None, timestamp="2026-10-30T03:00:34.614Z")]), started)

    def test_continuation_point_requires_new_native_manifest_and_current_tool_request_gate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); log = root / 'native.log'
            log.write_text('Armed response gate: sandbox_id=owned request_id=request-new generation=7\n'
                'Waiting for response gate release: sandbox_id=owned generation=7 timeout=30\n'
                'Finished waiting for response gate: sandbox_id=owned generation=7 released=True\n')
            coordinator = object.__new__(RegisteredRecovery)
            coordinator.spec = dict(system='crab'); coordinator.case = dict(managed_state_faults={'HOME': 'fixture'})
            coordinator.state = dict(status='awaiting_continuation', native_point=dict(checkpoint_id='old'),
                continuation_native_log_offsets={str(log): 0})
            coordinator.context = None; coordinator.native_request = SimpleNamespace(logs=[log])
            coordinator.identity = dict(recoveryEpoch=1)
            points = [dict(checkpoint_id='old')]
            def receipt(checkpoint, policy):
                self.assertEqual((checkpoint, policy), ('new', 'native-request-inspector-scheduler'))
                return dict(checkpoint_id=checkpoint, sandbox_id='owned', scope='filesystem+process')
            bridge = SimpleNamespace(engine=SimpleNamespace(storage_root=root),
                sandbox=SimpleNamespace(checkpoints=SimpleNamespace(list=lambda: points)), receipt_for=receipt)
            worker = SimpleNamespace(name='owned', bridge=bridge); coordinator.worker = worker
            payload = dict(messages=[dict(role='assistant', tool_calls=[dict(id='fresh',
                function=dict(name='bash'))]), dict(role='tool', tool_call_id='fresh', content='real tool result')])
            binding = dict(identity=coordinator.identity, incarnation='same-process')
            self.assertIsNone(coordinator._before_admit(payload=payload, binding=binding))
            current = session(); tools = [dict(call_id='fresh')]
            self.assertFalse(coordinator.continuation_checkpoint(worker, current, tools)['qualified'])
            path = root / 'manifests/owned/new.json'; path.parent.mkdir(parents=True)
            path.write_text(json.dumps(dict(checkpoint_id='new', metadata=dict(captured_request_id='request-new',
                captured_request_generation=7, reason='llm_request_window_available', captures_inflight_llm=True))))
            points.append(dict(checkpoint_id='new'))
            proof = coordinator.continuation_checkpoint(worker, current, tools)
            self.assertTrue(proof['qualified']); self.assertEqual(proof['tool_call_id'], 'fresh')
            coordinator.state['continuation_native_requests'][0]['identity'] = dict(recoveryEpoch=0)
            self.assertFalse(coordinator.continuation_checkpoint(worker, current, tools)['qualified'])
    def test_original_policy_no_save_release_does_not_request_a_checkpoint(self):
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / "native.log"
            log.write_text("Armed response gate: sandbox_id=owned request_id=request generation=3\n"
                           "Released pending response gate: sandbox_id=owned request_id=request generation=3\n")
            bridge = SimpleNamespace(sandbox=SimpleNamespace(sandbox_id="owned", checkpoints=SimpleNamespace(list=lambda: [])))
            with self.assertRaisesRegex(NativePointMissing, "original native policy released"):
                native_request_point(bridge, [log], {str(log): 0}, Budget(), observe_policy_skip=True)

    def recovery(self):
        value = NativeRequestRecovery.__new__(NativeRequestRecovery)
        value.logs, value.starts, value.events = [], {}, Mock()
        return value

    def test_completed_outer_round_may_select_earlier_active_native_goal(self):
        recovery = self.recovery()
        point = dict(registered_boundary=dict(session=session()), sandbox_id="owned", native_manifest={})
        with patch("methods.crab_recovery.collect", return_value=dict(qualified=True)) as collect:
            self.assertTrue(recovery.validate_prefix(point, session("complete"))["qualified"])
        collect.assert_called_once_with([], {}, "owned", {})

    def test_restore_refences_rolled_back_counters_without_erasing_outer_spend(self):
        recovery = self.recovery()
        shared = core.GlobalBudget(30, 20, 512)
        gate = SimpleNamespace(status=lambda: dict(state="frozen", inflight=0), budget=shared)
        budget = Budget()
        budget.ledger.update(requests=4, tokens=120, tools=3, turns=2, continuations=1)
        original = dict(budget.ledger)
        restored = session("paused", requests=3, unknown=1)
        worker = Mock()
        worker.bridge.epoch = 1
        worker.restore.return_value = dict(elapsed_ns=880)
        worker.events = SimpleNamespace(identity={})
        answers = iter([dict(settled=False), dict(settled=True)])
        sessions = iter([session(), restored])
        def call(operation, *args, **kwargs):
            if operation == "wait.settled":
                return next(answers)
            if operation == "session.info":
                return next(sessions)
            return {}
        worker.call.side_effect = call
        identity = dict(recoveryEpoch=0, controlEpoch=2)
        point = dict(registered_boundary=dict(session=session()))
        with patch("methods.crab_recovery.time.sleep"):
            actual, receipt = recovery.restore(worker, point, gate=gate, budget=budget, identity=identity)
        self.assertEqual(actual, restored)
        worker.restore.assert_called_once_with(point)
        self.assertEqual(receipt["native_restore"], dict(elapsed_ns=880))  # CRAB's own restore (D11)
        self.assertEqual(budget.ledger["requests"], original["requests"])
        self.assertEqual(budget.ledger["tokens"], original["tokens"])
        self.assertEqual(budget.ledger["tools"], original["tools"])
        self.assertEqual(budget.ledger["unknownUsage"], 1)
        self.assertEqual(identity, dict(recoveryEpoch=1, controlEpoch=3))
        self.assertEqual(receipt["external_budget_before"]["issued_requests"], 0)
        self.assertEqual(receipt["external_budget_after"]["issued_requests"], 0)
        self.assertEqual(worker.call.call_args_list[-1].args[0], "control.rebind")

    def test_unfenced_or_inflight_admission_rejects_before_native_restore(self):
        recovery = self.recovery()
        worker = Mock()
        for state in (dict(state="open", inflight=0), dict(state="frozen", inflight=1)):
            gate = SimpleNamespace(status=lambda: state, budget=core.GlobalBudget(30, 20, 512))
            with self.assertRaisesRegex(RuntimeError, "frozen settled"):
                recovery.restore(worker, {}, gate=gate, budget=Budget(), identity={})
        worker.restore.assert_not_called()


if __name__ == "__main__":
    unittest.main()
