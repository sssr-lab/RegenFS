"""Preserved accounting contracts and a deliberately reduced Goal verification."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
from auditing import core


class CoreExtractionTests(unittest.TestCase):
    def test_a_goal_row_whose_verifier_is_disabled_has_no_auditor_policy_or_credential(self):
        from auditing import environment_plan
        spec = dict(model=dict(key_env='MODEL_KEY'), goal_capture=dict(enabled=True, verifier=False))
        self.assertTrue(core.verifier_disabled(spec))
        self.assertIsNone(core.goal_policy(spec))
        plan = environment_plan({'MODEL_KEY': 'fixture-model', 'AGENTFS_GOAL_AUDITOR_API_KEY': 'fixture-auditor',
                                 'AGENTFS_GOAL_AUDITOR_BASE_URL': 'http://127.0.0.1:1/v1'}, spec)
        self.assertEqual(plan.auditor, {})
        for goal in (dict(enabled=True, verifier=False, max_rounds=3), dict(enabled=True, verifier=False, auditor={}),
                     dict(enabled=True, verifier=0)):
            with self.subTest(goal_capture=goal), self.assertRaises(ValueError):
                core.goal_policy(dict(spec, goal_capture=goal))
        # Without the field, or with it true, the verifier is on exactly as before.
        for goal in (dict(enabled=True), dict(enabled=True, verifier=True)):
            with self.subTest(goal_capture=goal):
                self.assertFalse(core.verifier_disabled(dict(spec, goal_capture=goal)))
                self.assertEqual(core.goal_policy(dict(spec, goal_capture=goal))['max_rounds'], 3)
        # A W4 script row still declares no Goal verifier at all.
        self.assertFalse(core.verifier_disabled(dict(spec, goal_capture=dict(enabled=False))))

    def test_independent_verifier_limits_derive_from_rounds_retry_and_per_call_cap(self):
        policy = dict(max_output_tokens=7, timeout_seconds=2, retry_policy=core.AUDITOR_RETRY_POLICY)
        now = [10.0]
        budget = core.AuditorBudget(policy, 2, clock=lambda: now[0])
        self.assertEqual((budget.max_requests, budget.max_output_tokens), (4, 28))
        budget.begin_audit()
        reservation = budget.reserve(7, "auditor")
        budget.settle(reservation, None)
        now[0] = 13.0
        with self.assertRaises(core.BudgetExhausted):
            budget.require_time()
        budget.begin_audit()
        self.assertEqual(budget.deadline, 15.0)
        self.assertEqual(budget.snapshot()["charged_budget_output_tokens"], 7)
        self.assertEqual(budget.snapshot()["issued_requests"], 1)
        with self.assertRaises(core.BudgetExhausted):
            budget.begin_audit()
        with self.assertRaisesRegex(ValueError, "only auditor"):
            budget.reserve(7, "agent")

    def test_verifier_per_call_cap_is_independent_of_agent_output_ceiling(self):
        declared = {"model": {"key_env": "MODEL_KEY"}, "max_total_output_tokens": 1,
                    "goal_capture": {"enabled": True, "max_rounds": 2,
                                     "auditor": {"max_output_tokens": 1000, "timeout_seconds": .2}}}
        self.assertEqual(core.goal_policy(declared)["auditor"]["max_output_tokens"], 1000)
        for timeout in (0, -1, float("inf"), float("nan"), True, "1"):
            with self.subTest(timeout=timeout), self.assertRaisesRegex(ValueError, "finite and positive"):
                core.goal_policy({**declared, "goal_capture": {**declared["goal_capture"],
                    "auditor": {"timeout_seconds": timeout}}})

    def test_fresh_process_never_imports_old_goal_or_execution_chain_or_changes_path(self):
        script = r'''
import importlib.abc,json,sys
class Forbidden(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'tool_boundary' or fullname.startswith('openclaw'):
            raise AssertionError('retained old runtime chain imported: '+fullname)
sys.meta_path.insert(0,Forbidden())
before=list(sys.path)
from auditing import core,environment_plan,PublicGoalAudit
spec={'model':{'key_env':'MODEL_KEY'},'max_total_output_tokens':20,
      'goal_capture':{'enabled':True,'max_rounds':2,'auditor':{'model':'fixture','key_env':'AUDIT_KEY','base_url_env':'AUDIT_URL','max_output_tokens':5}}}
budget=core.AuditorBudget(core.goal_policy(spec)['auditor'],2)
plan=environment_plan({'MODEL_KEY':'fixture-model','AUDIT_KEY':'fixture-auditor','AUDIT_URL':'http://127.0.0.1:1/v1'},spec)
audit=PublicGoalAudit(spec,instruction='Original task',task_identity={'id':'one'},budget=budget,events=object(),environment=plan)
assert audit.budget is budget
assert before==sys.path
assert not hasattr(core,'run_goal_rounds') and not hasattr(core,'execute_round') and not hasattr(core,'session_goal')
print(json.dumps({'neutral_import':True,'path_unchanged':True}))
'''
        environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(HARNESS),
                       "PYTHONDONTWRITEBYTECODE": "1"}
        process = subprocess.run([sys.executable, "-c", script], env=environment, cwd=HARNESS, capture_output=True, text=True, timeout=10)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(json.loads(process.stdout), {"neutral_import": True, "path_unchanged": True})

    def test_shared_ledger_unknown_usage_deadline_and_identity_are_preserved(self):
        now = [10.0]
        budget = core.GlobalBudget(5, 3, 12, clock=lambda: now[0])
        agent = budget.reserve(5, "agent")
        audit = budget.reserve(5, "auditor")
        self.assertEqual((agent, audit), ("transport-00000001", "audit-request-00000002"))
        self.assertEqual(budget.settle(agent, None), 5)
        self.assertEqual(budget.settle(audit, 2, {"input_tokens": 4, "total_tokens": 6}), 2)
        self.assertEqual(budget.snapshot()["charged_budget_output_tokens"], 7)
        self.assertTrue(budget.snapshot()["settlement_complete"])
        now[0] = 15.0
        with self.assertRaisesRegex(core.BudgetExhausted, "global wall budget exhausted"):
            budget.reserve(1, "agent")
        self.assertEqual(budget.snapshot()["issued_requests"], 2)

    def test_native_policy_does_not_enable_an_untested_pi_transport(self):
        from audited_runner import policy_specification
        with self.assertRaisesRegex(NotImplementedError, "ChatCompletions"):
            policy_specification({"model": {"api": "openai-responses"}}, object())


if __name__ == "__main__":
    unittest.main()
