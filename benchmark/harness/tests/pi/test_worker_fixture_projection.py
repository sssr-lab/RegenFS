"""Actual runner projection and CRAB install guard; no native lifecycle claim."""
import ast
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
from fixtures.scripted_provider import ScriptedProvider
from methods.crab import agent_class


def projected_model(model):
    # Execute the original contiguous construction block, including any
    # conditionals, rather than reproducing its allowlist in the test.
    tree = ast.parse((HARNESS/'audited_runner.py').read_text())
    blocks = []
    for node in ast.walk(tree):
        body = getattr(node, 'body', None)
        if not isinstance(body, list):
            continue
        assignments = {target.id: i for i, statement in enumerate(body)
            if isinstance(statement, ast.Assign) for target in statement.targets
            if isinstance(target, ast.Name) and target.id in ('worker_model', 'config')}
        if set(assignments) == {'worker_model', 'config'}:
            blocks.append(body[assignments['worker_model']:assignments['config']])
    if len(blocks) != 1 or not blocks[0]:
        raise AssertionError('actual worker-model construction block changed shape')
    namespace = dict(model=model, agent_cap=64)
    exec(compile(ast.Module(body=blocks[0], type_ignores=[]), 'actual-worker-model-projection', 'exec'), namespace)
    return namespace['worker_model']


class RetainedFixtureReached(Exception):
    pass


class WorkerFixtureProjectionTests(unittest.TestCase):
    def install_boundary(self, model):
        commands = []

        def command(*, argv, **kwargs):
            commands.append(argv)
            # Stop at the first actual retained bootstrap operation. No command,
            # payload write, native sandbox or daemon is simulated as successful.
            raise RetainedFixtureReached()

        config = dict(model=model, cwd='/app', sessionDir='/pi-session',
            worker_command=['/opt/agentsfs-pi/node/bin/node', '/opt/agentsfs-pi/worker/dist/worker.js'])
        with patch.dict(sys.modules, crab=SimpleNamespace(Agent=object, TaskResult=object)):
            agent = agent_class()(HARNESS, config)
            agent.llm_base_url = 'http://127.0.0.1:1/v1'
            sandbox = SimpleNamespace(commands=SimpleNamespace(run=command))
            try:
                agent.install(sandbox)
            except Exception as error:
                return error, commands
        raise AssertionError('install must stop before any real native operation')

    def test_actual_scripted_model_survives_projection_and_reaches_explicit_fixture_bootstrap(self):
        # Original public model producer, without starting its HTTP server.
        public = ScriptedProvider.model(SimpleNamespace(base_url='http://127.0.0.1:1/v1'))
        projected = projected_model(public)
        error, commands = self.install_boundary(projected)
        self.assertIsInstance(error, RetainedFixtureReached)
        self.assertEqual(commands, [['mkdir', '-p', '/app']])
        self.assertIs(projected['fixture'], True)
        self.assertTrue(projected['allowAnonymous'])
        self.assertEqual(projected['maxTokens'], 64)

    def test_undeclared_or_nontrue_fixture_remains_absent_and_native_guard_rejects(self):
        for marker in (None, False, 'true', 1):
            with self.subTest(marker=marker):
                model = dict(provider='public', id='public', baseUrl='http://127.0.0.1:1/v1')
                if marker is not None:
                    model['fixture'] = marker
                projected = projected_model(model)
                self.assertNotIn('fixture', projected)
                error, commands = self.install_boundary(projected)
                self.assertIsInstance(error, ValueError)
                self.assertIn('restricted to explicit fixtures', str(error))
                self.assertEqual(commands, [])


if __name__ == '__main__':
    unittest.main()
