"""The shared template gets formal or development budget defaults from its use."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
import cli
from evaluation import EVALUATION_DEFAULTS, validate_evaluation
from task_preparation import resolve_execution_watchdog


class EvaluationTemplateTests(unittest.TestCase):
    def load(self):
        return json.loads((HARNESS.parents[1] / 'configs/pi/evaluation/default.template.json').read_text())

    def test_formal_use_has_no_development_caps_and_binds_original_watchdog(self):
        for timeout in (900, None):
            with self.subTest(timeout=timeout):
                spec = self.load()
                spec.update(task_manifest='original/task.json', evaluation=dict(EVALUATION_DEFAULTS,
                    campaign_id='template', purpose='timing', block_id='terminal-bench:task'))
                limits = cli.resolve_budget(cli.parser().parse_args(['experiment']), spec)
                for key in ('max_attempts', 'max_continuations', 'max_requests', 'max_tools', 'max_tokens', 'max_turns', 'wall_seconds'):
                    self.assertIsNone(limits[key], key)
                    self.assertEqual(spec['budget_configuration'][key], dict(value=None, source='not_limited'))
                self.assertIsNone(spec['max_total_output_tokens'])
                self.assertEqual(spec['budget_configuration']['max_output_tokens'], dict(value=None, source='not_limited'))
                # Preparation supplies this actual contract, not the template.
                spec['execution_contract'] = dict(contract_sha256='actual-original')
                with patch('task_preparation.execution_policy', return_value=dict(timeout_sec=timeout, execution_contract_sha256='actual-original')):
                    resolve_execution_watchdog(spec, limits)
                self.assertEqual(limits['wall_seconds'], timeout)
                self.assertEqual(spec['budget_configuration']['wall_seconds']['source'], 'spec_guard')
                self.assertEqual(spec['budget_configuration']['wall_seconds']['original_task_timeout_sec'], timeout)
                self.assertEqual(spec['model']['maxTokens'], 393216)
                self.assertEqual(spec['model']['contextWindow'], 1048576)
                # Plan (C10): the Goal stays, its verifier is off.
                self.assertEqual(spec['goal_capture'], dict(enabled=True, verifier=False))
                self.assertEqual(validate_evaluation(spec, command='experiment', level='live'), spec['evaluation'])

    def test_formal_w4_row_is_a_digest_bound_script_without_a_verifier(self):
        def w4(**model):
            spec = self.load()
            spec.update(model=dict(dict(provider='agentsfs-fixture', id='fixture', api='openai-completions', fixture=True,
                                        maxTokens=1000, script='/task/script.json', script_sha256='a' * 64), **model),
                        goal_capture=dict(enabled=False), task_manifest='original/task.json',
                        evaluation=dict(EVALUATION_DEFAULTS, campaign_id='w4', purpose='ablation', block_id='agentsfs-w4:w4a-git'))
            cli.resolve_budget(cli.parser().parse_args(['experiment']), spec)
            return spec
        spec = w4()
        self.assertEqual(validate_evaluation(spec, command='experiment', level='live'), spec['evaluation'])
        for broken in (w4(script_sha256=None), w4(fixture=False)):
            with self.subTest(model=broken['model']), self.assertRaisesRegex(ValueError, 'W4 row'):
                validate_evaluation(broken, command='experiment', level='live')
        verified = w4()
        verified['goal_capture'] = self.load()['goal_capture']
        with self.assertRaisesRegex(ValueError, 'W4 row'):
            validate_evaluation(verified, command='experiment', level='live')
        # Without a script a fixture model is still not a formal agent.
        unscripted = w4()
        del unscripted['model']['script']
        with self.assertRaisesRegex(ValueError, 'live deepseek-flash'):
            validate_evaluation(unscripted, command='experiment', level='live')

    def test_the_verifier_template_keeps_the_verifier_exactly_as_before(self):
        from auditing.core import goal_policy, verifier_disabled
        default = self.load()
        verifier = json.loads((HARNESS.parents[1] / 'configs/pi/evaluation/verifier.template.json').read_text())
        self.assertEqual(dict(verifier, goal_capture=None), dict(default, goal_capture=None))
        self.assertEqual(verifier['goal_capture'], dict(enabled=True, verifier=True, max_rounds=3, auditor=dict(
            model='deepseek-flash', thinking='disabled', key_env='AGENTFS_DEEPSEEK_AUDITOR_API_KEY',
            base_url_env='AGENTFS_DEEPSEEK_AUDITOR_BASE_URL', max_output_tokens=4000, timeout_seconds=120,
            retry_policy='bounded-transient-audit-v1')))
        self.assertTrue(verifier_disabled(default))
        self.assertIsNone(goal_policy(default))
        self.assertFalse(verifier_disabled(verifier))
        # The same policy as a goal_capture without the field, the form every row had before.
        before = dict(verifier, goal_capture={key: value for key, value in verifier['goal_capture'].items() if key != 'verifier'})
        self.assertEqual(goal_policy(verifier), goal_policy(before))
        self.assertEqual(goal_policy(verifier)['max_rounds'], 3)
        for spec in (default, verifier):
            spec.update(task_manifest='original/task.json', evaluation=dict(EVALUATION_DEFAULTS,
                campaign_id='template', purpose='timing', block_id='terminal-bench:task'))
            cli.resolve_budget(cli.parser().parse_args(['experiment']), spec)
            self.assertEqual(validate_evaluation(spec, command='experiment', level='live'), spec['evaluation'])
        for goal in (dict(enabled=True, verifier=False, max_rounds=3), dict(enabled=True, verifier=False, auditor={}),
                     dict(enabled=True, verifier='off')):
            with self.subTest(goal_capture=goal), self.assertRaises(ValueError):
                validate_evaluation(dict(default, goal_capture=goal), command='experiment', level='live')
        # The verifier, once on, still has to be the declared live model.
        wrong = dict(verifier, goal_capture=dict(verifier['goal_capture'], auditor=dict(verifier['goal_capture']['auditor'], model='other')))
        with self.assertRaisesRegex(ValueError, 'live deepseek-flash'):
            validate_evaluation(wrong, command='experiment', level='live')

    def test_development_use_gets_finite_test_caps(self):
        spec = self.load()
        limits = cli.resolve_budget(cli.parser().parse_args(['test']), spec)
        self.assertEqual((limits['max_attempts'], limits['max_continuations']), (3, 3))
        self.assertEqual((limits['max_requests'], limits['max_tools'], limits['wall_seconds']), (100, 300, 1800))
        self.assertEqual(spec['budget_configuration']['max_requests'], dict(value=100, source='default'))

if __name__ == '__main__':
    unittest.main()
