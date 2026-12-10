"""The unchanged original task scorer always runs; no skip policy exists."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

HARNESS = Path(__file__).resolve().parents[2]
ROOT = HARNESS.parents[1]
sys.path.insert(0, str(HARNESS))
import audited_runner
import runner
from goal import Budget
from verification import ORIGINAL_TASK_SCORE, official_score_policy


class OfficialScorePolicyTests(unittest.TestCase):
    def test_invalid_policy_is_rejected_before_launch(self):
        for value in ("unknown", "", None, False, {}):
            spec = dict(official_score_policy=value)
            with self.subTest(value=value), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary) / "trial"
                with patch.object(audited_runner, "method_driver") as method:
                    with self.assertRaisesRegex(ValueError, "only the original task scorer"):
                        audited_runner.run_trial(ROOT, spec, {}, output, Budget())
                    method.assert_not_called()
                    self.assertFalse(output.exists())
        self.assertEqual(official_score_policy({}), ORIGINAL_TASK_SCORE)

    def test_the_entry_runs_only_goal_or_script_rows_under_the_audited_controller(self):
        with patch.object(audited_runner, "run_trial", return_value={"acceptance": "verified"}) as audited:
            for spec in (dict(goal_capture=dict(enabled=True)), dict(model=dict(script="w4.json"))):
                self.assertEqual(runner.run_trial(ROOT, spec, {}, "/unused")["acceptance"], "verified")
            with self.assertRaisesRegex(ValueError, "only runner"):
                runner.run_trial(ROOT, dict(model=dict(fixture=True)), {}, "/unused")
        self.assertEqual(audited.call_count, 2)

if __name__ == "__main__":
    unittest.main()
