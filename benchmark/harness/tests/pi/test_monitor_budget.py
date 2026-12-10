"""Monitor projections preserve the independent accounting units and verifier scope."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from events import atomic_json
from monitor import MonitorState


def output_budget(agent=30, reserved=0):
    return dict(max_requests=20, issued_requests=7, max_total_output_tokens=200,
                charged_budget_output_tokens=agent, inflight_reserved_output_tokens=reserved,
                available_output_tokens=200-agent-reserved, remaining_wall_s=25,
                settlement_complete=not reserved, usage_by_scope={
                    "agent": dict(issued_requests=7, charged_output_tokens=agent),
                    "auditor": dict(issued_requests=0, charged_output_tokens=0)},
                secret_payload="MUST NOT APPEAR")


def verifier_budget(auditor=10, reserved=0):
    value = output_budget(0, reserved)
    value.update(issued_requests=2, charged_budget_output_tokens=auditor, available_output_tokens=200-auditor-reserved, max_rounds=3, started_rounds=2)
    value["usage_by_scope"]["agent"] = dict(issued_requests=0, charged_output_tokens=0)
    value["usage_by_scope"]["auditor"] = dict(issued_requests=2, charged_output_tokens=auditor)
    return value


class MonitorBudgetTests(unittest.TestCase):
    def setup_run(self, root):
        atomic_json(root / "manifest.json", dict(identity=dict(attemptId=0), total_token_limit=None,
            attempt_limits=dict(max_attempts=3, harness_max_attempts=4, auditor_max_rounds=3)))
        return MonitorState(root)

    def test_numeric_configuration_is_visible_with_only_numeric_values_and_known_sources(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = self.setup_run(root)
            configuration = dict(max_requests=dict(value=40, source="cli"),
                max_tokens=dict(value=None, source="default"),
                max_output_tokens=dict(value=800, source="spec"),
                per_call_output_tokens=dict(value=5, source="spec"))
            atomic_json(root / "manifest.json", dict(budget_configuration=dict(configuration,
                secret_payload=dict(value="MUST NOT APPEAR", source="cli"),
                wall_seconds=dict(value=4, source="MUST NOT APPEAR"))))
            full = state.update()
            self.assertEqual(full["goal_verification_budget"]["budget_configuration"], configuration)
            self.assertNotIn("MUST NOT APPEAR", json.dumps(full))

    def test_execution_failure_and_unavailable_assessment_reason_remain_visible(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = self.setup_run(root)
            atomic_json(root / "manifest.json", dict(final_assessment=dict(status="unavailable", reason="unsafe final state"),
                attempts=[dict(attempt=1, execution_status="worker_or_provider_error")]))
            view = state.update()["goal_verification_budget"]
            self.assertEqual(view["execution_status"], "worker_or_provider_error")
            self.assertEqual(view["final_assessment"]["status"], "unavailable")
            self.assertEqual(view["final_assessment"]["reason"], "unsafe final state")

    def test_terminal_restored_assessment_keeps_one_execution_attempt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = self.setup_run(root)
            context = "restored_without_continuation"
            row = dict(attempt=1, recovery_prefix=True, audit_attempt_id=1, execution_status="budget_exhausted",
                native_goal_id="original-goal", native_goal_status="complete", assessment_native_goal_id="linked-assessment-goal",
                assessment_context=context, latestAssistantText="MUST NOT APPEAR",
                audit=dict(outcome="public_complete", verdict=dict(achieved=True, feedback="MUST NOT APPEAR")))
            atomic_json(root / "manifest.json", dict(identity=dict(attemptId=1), attempts=[row],
                final_assessment=dict(status="assessed", attempt=1, audit_attempt_id=1,
                                      outcome="public_complete", assessment_context=context, native_goal_id="linked-assessment-goal")))
            atomic_json(root / "status.json", dict(status="infrastructure_error", attempts=[row]))
            full = state.update()
            view = full["goal_verification_budget"]
            self.assertEqual(view["attempt"], 1)
            self.assertEqual(view["completed_attempts"], 1)
            self.assertEqual(view["auditor"]["attempt"], 1)
            self.assertEqual(view["assessment_context"], context)
            self.assertEqual(view["final_assessment"]["assessment_context"], context)
            self.assertEqual(view["native_goal_id"], "original-goal")
            self.assertEqual(view["assessment_native_goal_id"], "linked-assessment-goal")
            self.assertEqual(view["final_assessment"]["native_goal_id"], "linked-assessment-goal")
            self.assertEqual(view["execution_status"], "budget_exhausted")
            self.assertEqual(view["run_status"], "infrastructure_error")
            self.assertNotIn("MUST NOT APPEAR", json.dumps(full))

    def test_status_fallback_two_public_audits_preserves_distinct_units(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = self.setup_run(root)
            rows = [dict(attempt=1, verification=dict(status="verified"), audit=dict(outcome="continue")),
                    dict(attempt=2, native_goal_id="actual-second-goal", native_goal_status="complete",
                         verification=dict(status="failed"), audit=dict(outcome="public_complete",
                             verdict=dict(achieved=True, explanation="MUST NOT APPEAR"),
                             feedback="MUST NOT APPEAR", transport_id="MUST NOT APPEAR"))]
            atomic_json(root / "status.json", dict(status="verified", attempts=rows,
                ledger=dict(tokens=970, requests=7, unknownUsage=0), external_output_budget=output_budget(60), auditor_output_budget=verifier_budget(20)))
            view = state.update()["goal_verification_budget"]
            self.assertEqual(view["verification_status"], "verified")
            self.assertEqual(view["auditor"]["outcome"], "public_complete")
            self.assertTrue(view["auditor"]["achieved"])
            self.assertEqual(view["attempt"], 2)
            self.assertEqual(view["attempt_limits"]["max_attempts"], 3)
            self.assertEqual(view["native_goal_id"], "actual-second-goal")
            self.assertEqual(view["native_total_budget"]["counters"]["tokens"], 970)
            shared = view["agent_external_output_budget"]
            self.assertEqual(shared["counters"]["charged_budget_output_tokens"], 60)
            self.assertEqual(shared["usage"]["charged_output_tokens"], 60)
            self.assertEqual(view["auditor_output_budget"]["counters"]["charged_budget_output_tokens"], 20)
            self.assertEqual(view["auditor_output_budget"]["usage"]["issued_requests"], 2)
            self.assertNotEqual(shared["token_unit"], view["native_total_budget"]["token_unit"])
            self.assertNotIn("MUST NOT APPEAR", json.dumps(view))

    def test_new_live_events_override_previous_status_without_leaking_audit_payload(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = self.setup_run(root)
            atomic_json(root / "status.json", dict(status="continue", attempts=[dict(attempt=1,
                audit=dict(outcome="continue"))], ledger=dict(tokens=40), external_output_budget=output_budget(10), auditor_output_budget=verifier_budget(5)))
            events = [dict(event="pi-gate-request", payload={"messages": "MUST NOT APPEAR"}),
                      dict(event="attempt-started", attempt=2, native_limits=dict(maxModelRequests=20, deadlineMs=999, maxContinuations=3)),
                      dict(event="audit_request_start", attempt=1, request_payload={"secret":"MUST NOT APPEAR"},
                           global_budget=verifier_budget(10,32))]
            path = root / "events.jsonl"
            path.write_text("".join(json.dumps(row)+"\n" for row in events))
            full = state.update()
            self.assertNotIn("MUST NOT APPEAR", json.dumps(full))
            view = full["goal_verification_budget"]
            self.assertEqual(view["attempt"], 2)  # auditor HTTP retry ordinal is not the outer attempt
            self.assertEqual(view["auditor"]["status"], "running")
            self.assertEqual(view["public_limits"]["deadlineMs"], 999)
            self.assertEqual(view["native_total_budget"]["limit_scopes"]["maxContinuations"], "global across retries and recovery")
            self.assertEqual(view["auditor_output_budget"]["counters"]["inflight_reserved_output_tokens"], 32)
            self.assertEqual(view["agent_external_output_budget"]["counters"]["charged_budget_output_tokens"], 10)
            for row in [dict(event="pi-public-audit-decision", attempt_id=2, decision=dict(outcome="public_complete",
                                 verdict=dict(achieved=True), feedback="MUST NOT APPEAR", budget=verifier_budget(20))),
                        dict(event="verification-completed", attempt=2, verification=dict(status="verified"),
                             external_output_budget=output_budget(60), auditor_output_budget=verifier_budget(20), native_total_ledger=dict(tokens=970,requests=7))]:
                with path.open("a") as stream:
                    stream.write(json.dumps(row)+"\n")
            view = state.update()["goal_verification_budget"]
            self.assertEqual(view["verification_status"], "verified")
            self.assertEqual(view["auditor"]["outcome"], "public_complete")
            self.assertEqual(view["aggregate_ledger"]["tokens"], 970)
            self.assertEqual(view["agent_external_output_budget"]["counters"]["charged_budget_output_tokens"], 60)
            self.assertNotIn("MUST NOT APPEAR", json.dumps(view))

    def test_live_recovery_continuation_keeps_execution_attempt_separate_from_first_audit(self):
        for include_started in (True, False):
            with self.subTest(include_started=include_started), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                state = self.setup_run(root)
                events = []
                if include_started:
                    events.append(dict(event="attempt-started", attempt=2, identity=dict(attemptId=2)))
                events.append(dict(event="pi-public-audit-decision", attempt_id=1, identity=dict(attemptId=2),
                    decision=dict(outcome="public_complete", verdict=dict(achieved=True, feedback="MUST NOT APPEAR"),
                                  feedback="MUST NOT APPEAR", budget=output_budget())))
                (root / "events.jsonl").write_text("".join(json.dumps(row) + "\n" for row in events))
                # Observe the interval before verification-completed can hide a
                # mistaken overwrite of the execution attempt by the audit ID.
                full = state.update()
                view = full["goal_verification_budget"]
                self.assertEqual(view["attempt"], 2)
                self.assertEqual(view["auditor"]["attempt"], 1)
                self.assertTrue(view["auditor"]["achieved"])
                self.assertNotIn("MUST NOT APPEAR", json.dumps(full))

    def test_manifest_recovery_continuation_uses_only_explicit_audit_round_metadata(self):
        for audit_attempt_id in (1, None):
            with self.subTest(audit_attempt_id=audit_attempt_id), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                state = self.setup_run(root)
                continuation = dict(attempt=2, audit=dict(outcome="public_complete",
                    verdict=dict(achieved=True, feedback="MUST NOT APPEAR")))
                if audit_attempt_id is not None:
                    continuation["audit_attempt_id"] = audit_attempt_id
                manifest = json.loads((root / "manifest.json").read_text())
                manifest["attempts"] = [dict(attempt=1, recovery_prefix=True), continuation]
                atomic_json(root / "manifest.json", manifest)
                full = state.update()
                view = full["goal_verification_budget"]
                self.assertEqual(view["attempt"], 2)
                self.assertEqual(view["auditor"]["attempt"], audit_attempt_id)
                self.assertEqual(view["completed_attempts"], 2)
                self.assertNotIn("MUST NOT APPEAR", json.dumps(full))

    def test_no_auditor_run_is_explicit_and_rotation_clears_all_budget_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = self.setup_run(root)
            path = root / "events.jsonl"
            path.write_text(json.dumps(dict(event="audit_request_start", global_budget=output_budget()))+"\n")
            self.assertEqual(state.update()["goal_verification_budget"]["auditor"]["status"], "running")
            path.rename(root / "old-events.jsonl")
            path.write_text("")
            view = state.update()["goal_verification_budget"]
            self.assertEqual(view["auditor"]["status"], "not_run")
            self.assertIsNone(view["agent_external_output_budget"])
            self.assertIsNone(view["auditor_output_budget"])
            self.assertIsNone(view["native_total_budget"]["counters"])


if __name__ == "__main__":
    unittest.main()
