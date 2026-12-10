"""Explicit auditor provider mode, with real loopback HTTP and unchanged caps."""
import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditing import core, PublicGoalAudit, environment_plan
from test_auditing import Events, HTTPFixture, response, failure, spec


class AuditorThinkingTests(unittest.TestCase):
    def test_optional_mode_is_validated_without_default_or_arbitrary_body(self):
        original = spec(False)
        normalized = core.goal_policy(original)
        self.assertNotIn("thinking", normalized["auditor"])
        for mode in ("enabled", "disabled"):
            declared = copy.deepcopy(original)
            declared["goal_capture"]["auditor"]["thinking"] = mode
            self.assertEqual(core.goal_policy(declared), {
                **normalized, "auditor": {**normalized["auditor"], "thinking": mode}})
        for mode in (None, True, False, 0, {}, [], "", "auto", "DISABLED", {"type": "disabled"}):
            declared = copy.deepcopy(original)
            declared["goal_capture"]["auditor"]["thinking"] = mode
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "auditor thinking"):
                core.goal_policy(declared)
        for name in ("extra_body", "reasoning_effort"):
            declared = copy.deepcopy(original)
            declared["goal_capture"]["auditor"][name] = {"thinking": {"type": "disabled"}}
            with self.subTest(field=name), self.assertRaisesRegex(ValueError, "auditor accepts only"):
                core.goal_policy(declared)
        self.assertNotIn("thinking", original["goal_capture"]["auditor"])

    def test_actual_http_has_only_explicit_top_level_mode_and_preserves_ledger(self):
        baseline = None
        for mode in (None, "enabled", "disabled"):
            with self.subTest(mode=mode), HTTPFixture([response(True)]) as server:
                original = spec(False)
                if mode is not None:
                    original["goal_capture"]["auditor"]["thinking"] = mode
                source = copy.deepcopy(original)
                environment = environment_plan({"MODEL_KEY": "fixture-model-secret", "AUDIT_KEY": "fixture-audit-secret",
                                                "AUDIT_URL": server.base}, original)
                budget = core.AuditorBudget(core.goal_policy(original)["auditor"], 3)
                deadline = budget.deadline
                audit = PublicGoalAudit(original, instruction="Original public task.\n", task_identity={"id": "one"},
                                        budget=budget, events=Events(), environment=environment)
                result = audit.audit({"goal": "Original public task.\n", "task_identity": {"id": "one"}}, attempt_id=1)
                self.assertEqual(result.outcome, "public_complete")
                self.assertEqual(original, source)
                self.assertEqual(len(server.requests), 1)
                payload = json.loads(server.requests[0])
                if mode is None:
                    self.assertNotIn("thinking", payload)
                    baseline = payload
                else:
                    self.assertEqual(payload.pop("thinking"), {"type": mode})
                    self.assertEqual(payload, baseline)
                self.assertNotIn("extra_body", payload)
                self.assertEqual(payload["max_tokens"], 5)
                self.assertGreaterEqual(budget.deadline, deadline)
                self.assertEqual(budget.snapshot()["issued_requests"], 1)
                self.assertEqual(budget.snapshot()["charged_budget_output_tokens"], 2)
                self.assertTrue(budget.snapshot()["settlement_complete"])

    def test_explicit_mode_does_not_enable_retry_or_change_failure_charge(self):
        with HTTPFixture([failure(), response(True)]) as server:
            original = spec(False)
            original["goal_capture"]["auditor"]["thinking"] = "disabled"
            budget = core.GlobalBudget(10, 3, 100)
            audit = core.GoalAuditor(core.goal_policy(original)["auditor"], budget, Events(),
                                     {"AUDIT_KEY": "fixture-audit-secret", "AUDIT_URL": server.base})
            from urllib.error import HTTPError
            with self.assertRaises(HTTPError):
                audit.audit({"public": "evidence"}, audit_id="one", round_id="one")
            self.assertEqual(len(server.requests), 1)
            self.assertEqual(json.loads(server.requests[0])["thinking"], {"type": "disabled"})
            self.assertEqual(budget.snapshot()["issued_requests"], 1)
            self.assertEqual(budget.snapshot()["charged_budget_output_tokens"], 5)
            self.assertTrue(budget.snapshot()["settlement_complete"])


if __name__ == "__main__":
    unittest.main()
