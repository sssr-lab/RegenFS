"""Thin host CLI through the real Batch consumer; the VM boundary is a fixture."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import vm_batch
import test_vm_batch as fixtures


class VMBatchCLITests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.VMBatchTests(methodName='runTest')
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.f = self.fixture
        self.inputs = self.f.root/'launch.json'

    def launch(self, env_names=()):
        captured = [dict(spec=spec, output=str(output), limits=limits)
                    for spec, output, limits in self.f.trials]
        paths = {}
        for name, value in (('captured_trials', captured), ('execution', self.f.execution),
                            ('trial_configs', self.f.options)):
            path = self.f.root/(name+'.json')
            path.write_text(json.dumps(value))
            paths[name] = str(path)
        value = dict(paths, plan=str(self.f.plan), batch_state=str(self.f.state),
                     guest_run_sh='/opt/agentsfs/benchmark/run.sh', env_names=list(env_names))
        self.inputs.write_text(json.dumps(value))
        return value

    def invoke(self, runner, environment=None):
        self.assertTrue(callable(getattr(vm_batch, 'main', None)), 'host CLI main is missing')
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(vm_batch, '_run_trial', runner), patch.dict(os.environ, environment or {}, clear=True):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = vm_batch.main(['--inputs', str(self.inputs)])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_cli_selected_environment_is_private_and_public_values_are_rejected(self):
        self.f.rebind_declared_credentials()
        secret = 'sentinel-cli-private-bfa4'
        self.launch(['DEEPSEEK_API_KEY'])
        seen = []
        def runner(config, private_env=None):
            self.assertEqual(config['env_names'], ['DEEPSEEK_API_KEY'])
            seen.append(private_env)
            return self.f.lifecycle(config)
        code, out, err = self.invoke(runner, {'DEEPSEEK_API_KEY': secret, 'UNSELECTED': 'ignored'})
        self.assertEqual((code, err), (1, ''))
        self.assertEqual(seen, [{'DEEPSEEK_API_KEY': secret}]*2)
        self.assertNotIn(secret, out)
        for path in self.f.root.rglob('*'):
            if path.is_file():
                self.assertNotIn(secret.encode(), path.read_bytes(), str(path))
        self.f.execution['unsafe'] = secret
        self.launch(['DEEPSEEK_API_KEY'])
        code, out, err = self.invoke(lambda *a, **kw: self.fail('public secret reached VM'), {'DEEPSEEK_API_KEY': secret})
        self.assertEqual(code, 2)
        self.assertEqual(out, '')
        self.assertNotIn(secret, err)
        self.assertIn('public binding', err)

    def test_escaped_private_value_in_execution_is_rejected_before_ledger(self):
        self.f.rebind_declared_credentials()
        secret = 'sentinel-"quoted"\\slash\nline-97a'
        self.f.execution['unsafe'] = secret
        self.launch(['DEEPSEEK_API_KEY'])
        code, out, err = self.invoke(lambda config, private_env=None: self.f.lifecycle(config),
                                     {'DEEPSEEK_API_KEY': secret})
        self.assertFalse(self.f.state.exists(), 'escaped private value reached persistent Batch ledger')
        self.assertEqual((code, out), (2, ''))
        self.assertIn('known credential', json.loads(err)['error'])
        self.assertNotIn(secret, err)
        self.assertEqual(self.f.seen, [])

    def test_missing_environment_reports_only_name_before_any_submission(self):
        self.f.rebind_declared_credentials()
        self.launch(['DEEPSEEK_API_KEY'])
        code, out, err = self.invoke(lambda *a, **kw: self.fail('missing environment reached VM'))
        self.assertEqual((code, out), (2, ''))
        self.assertEqual(json.loads(err)['error'], 'missing environment variables: DEEPSEEK_API_KEY')
        self.assertFalse(self.f.state.exists())
        code, out, err = self.invoke(lambda *a, **kw: self.fail('empty environment reached VM'),
                                     {'DEEPSEEK_API_KEY': ''})
        self.assertEqual((code, out), (2, ''))
        self.assertEqual(json.loads(err)['error'], 'missing environment variables: DEEPSEEK_API_KEY')


if __name__ == '__main__':
    unittest.main()
