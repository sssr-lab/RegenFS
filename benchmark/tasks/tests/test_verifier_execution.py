"""No Docker/network: original scorer bytes, isolated copy and actual local CLI."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from materialize import hash_file, tree_fingerprint
from scoring_contract import verifier_execution_contract, ctrf_execution_receipt
from run_verifier import verify


# Exact pinned original shell entrypoint only; no private tests or gold outputs.
ORIGINAL_SCRIPT = (
    '#!/bin/bash\n\n# Install curl\napt-get update\napt-get install -y curl\n\n# Install uv\n'
    'curl -LsSf https://astral.sh/uv/0.9.5/install.sh | sh\n\nsource $HOME/.local/bin/env\n\n'
    '# Check if we\'re in a valid working directory\nif [ "$PWD" = "/" ]; then\n'
    '    echo "Error: No working directory set. Please set a WORKDIR in your Dockerfile before running this script."\n'
    '    exit 1\nfi\n\nuvx \\\n  -p 3.13 \\\n  -w pytest==8.4.1 \\\n  -w pytest-json-ctrf==0.3.5 \\\n'
    '  pytest --ctrf /logs/verifier/ctrf.json /tests/test_outputs.py -rA\n\n\n'
    'if [ $? -eq 0 ]; then\n  echo 1 > /logs/verifier/reward.txt\nelse\n  echo 0 > /logs/verifier/reward.txt\nfi\n'
)


def ctrf(statuses=('passed', 'passed')):
    keys = ('passed', 'failed', 'pending', 'skipped', 'other')
    return {'results': {'tool': {'name': 'pytest', 'version': '8.4.1'},
        'summary': {'tests': len(statuses), **{key: statuses.count(key) for key in keys}, 'start': 100.25, 'stop': 101.5},
        'tests': [{'name': 'PRIVATE_TEST_NAME', 'status': status, 'message': 'PRIVATE_EXPECTED_OUTPUT'} for status in statuses]}}


class CTRFReceiptTests(unittest.TestCase):
    def test_compact_executed_test_counts_keep_private_names_and_messages_out(self):
        for statuses in (('passed', 'passed'), ('passed', 'failed'), ('skipped', 'passed')):
            with self.subTest(statuses=statuses), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / 'ctrf.json'; path.write_text(json.dumps(ctrf(statuses)))
                receipt = ctrf_execution_receipt(path, expected_tool={'name': 'pytest', 'version': '8.4.1'})
                self.assertTrue(receipt['passed'], receipt)
                self.assertEqual(receipt['recorded_tests'], len(statuses))
                self.assertEqual(receipt['executed_tests'], statuses.count('passed') + statuses.count('failed'))
                self.assertEqual(receipt['artifact_sha256'], hash_file(path))
                self.assertNotIn('PRIVATE_', json.dumps(receipt))

    def test_missing_invalid_empty_or_inconsistent_execution_evidence_denies_score(self):
        cases = ('missing', 'json', 'empty', 'all_skipped', 'wrong_version', 'count', 'status', 'name', 'negative', 'boolean', 'time')
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / 'ctrf.json'; report = ctrf()
                summary = report['results']['summary']
                if case == 'empty': report = ctrf(())
                elif case == 'all_skipped': report = ctrf(('skipped', 'skipped'))
                elif case == 'wrong_version': report['results']['tool']['version'] = 'other'
                elif case == 'count': summary['passed'] = 1
                elif case == 'status': report['results']['tests'][0]['status'] = 'failed'
                elif case == 'name': del report['results']['tests'][0]['name']
                elif case == 'negative': summary['failed'] = -1
                elif case == 'boolean': summary['tests'] = True
                elif case == 'time': summary['stop'] = 99.0
                if case != 'missing': path.write_text('invalid JSON' if case == 'json' else json.dumps(report))
                receipt = ctrf_execution_receipt(path, expected_tool={'name': 'pytest', 'version': '8.4.1'})
                self.assertFalse(receipt['passed'])
                self.assertTrue(receipt['error'])
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / 'source'; source.write_text(json.dumps(ctrf()))
            path = Path(temp) / 'ctrf.json'; path.symlink_to(source)
            self.assertFalse(ctrf_execution_receipt(path, expected_tool={'name': 'pytest', 'version': '8.4.1'})['passed'])


class OriginalExecutionTests(unittest.TestCase):
    def fixture(self, root, report, reward, *, log_text='', exit_code=0, identity='terminal-bench:log-summary-date-ranges', script_bytes=None):
        workspace, private = root / 'final', root / 'tests'; workspace.mkdir(); private.mkdir()
        (workspace / 'public.txt').write_text('unchanged final public workspace')
        script = private / 'test.sh'; script.write_bytes(script_bytes if script_bytes is not None else ORIGINAL_SCRIPT.encode())
        metadata = {'identity': identity, 'private_verifier_dir': str(private),
            'original_verifier_entry_sha256': hash_file(script), 'verifier_tree_sha256': tree_fingerprint(private),
            'declared_workdir': '/app', 'declared_resources': {'cpus': 1, 'memory': '2G'}, 'verifier_timeout_sec': 5}
        self.assertIsNotNone(verifier_execution_contract(metadata))
        manifest = root / 'manifest.json'; manifest.write_text(json.dumps(metadata))
        docker = root / 'fixture-docker'
        body = ['#!' + sys.executable, 'import json,pathlib,sys', 'args=sys.argv[1:]',
            "if args[:2]==['image','inspect']: print(json.dumps([{'Id':'sha256:'+'a'*64}]))",
            "elif args and args[0]=='run':",
            " assert args[-1]=='/tests/test.sh' and args[args.index('--entrypoint')+1]=='/bin/bash'",
            " mounts=[args[n+1] for n,value in enumerate(args) if value=='--mount']",
            " for mount in mounts:",
            "  fields=dict(part.split('=',1) for part in mount.split(',') if '=' in part)",
            "  if fields['dst']=='/logs/verifier':",
            "   logs=pathlib.Path(fields['src'])"]
        if reward is not None:
            body.append("   (logs/'reward.txt').write_text(" + repr(str(reward) + '\n') + ')')
        if report is not None:
            body.append("   (logs/'ctrf.json').write_text(" + repr(json.dumps(report)) + ')')
        body += [' print(' + repr(log_text) + ')', ' sys.exit(' + str(exit_code) + ')']
        docker.write_text('\n'.join(body) + '\n'); docker.chmod(0o755)
        return manifest, workspace, private, docker

    def test_registered_tb_zero_requires_each_own_source_bound_execution_report(self):
        # Only authorized shell entrypoint bytes are copied for hash binding;
        # no shell, private test, solution or original scorer runs in this test.
        import tarfile, hashlib
        archive = HERE.parents[1] / 'benchmark/.cache/task-sources/terminal-bench-69671fbaac6d67a7ef0dfec016cc38a64ef7a77c.tar.gz'
        if not archive.is_file():
            self.skipTest(archive.name + ' not cached; `python3 benchmark/tasks/materialize.py --task terminal-bench:cancel-async-tasks` '
                          'downloads it')
        expected = {
            'cancel-async-tasks': '79600a6b863def31b4daa008297423010cd2d6243e689d67503e118e4dc53397',
            'build-cython-ext': '0156c9c4085258b696ce424cf1ce96cba44d1263c5d73bdf54083fd80237f915',
            'sqlite-with-gcov': '4770437ea96c3cc84684b4f99d55fb148fcac09f9ea1e8ef49de487716e6c334',
        }
        with tarfile.open(archive) as source:
            scripts = {}
            for task, digest in expected.items():
                members = [m for m in source.getmembers() if m.name.endswith('/'+task+'/tests/test.sh')]
                self.assertEqual(len(members), 1)
                scripts[task] = source.extractfile(members[0]).read()
                self.assertEqual(hashlib.sha256(scripts[task]).hexdigest(), digest)
        for task, script in scripts.items():
            for report, status, effective in ((None, 'infrastructure_error', None), (ctrf(('failed',)), 'failed', 0)):
                with self.subTest(task=task, status=status), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp)
                    manifest, workspace, _, docker = self.fixture(root, report, 0, identity='terminal-bench:'+task, script_bytes=script)
                    with patch('run_verifier.require_supported_scoring', return_value={'kind': 'harbor_single_shell'}):
                        result = verify(manifest, workspace, 'fixture', 'bridge', root / 'results', str(docker))
                    self.assertEqual(result['status'], status)
                    self.assertEqual(result['reward'], effective)
                    self.assertEqual(result['raw_reward'], 0)
                    self.assertEqual(result['exit_code'], 0)
                    self.assertEqual(result['verifier_execution']['qualified'], report is not None)
                    self.assertTrue(result['container_removed'])

    def test_private_copy_grades_actual_changed_root_without_restoring_initial_mode(self):
        import os
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); root.chmod(0o700)
            manifest, workspace, _, docker = self.fixture(root,ctrf(('failed',)),0)
            initial = dict(schema_version=1,image_id='sha256:'+'a'*64,workdir='/app',uid=os.getuid(),gid=os.getgid(),mode=0o755)
            workspace.chmod(0o775)
            alternate_gid = next((gid for gid in os.getgroups() if gid != os.getgid()), os.getgid())
            os.chown(workspace,os.getuid(),alternate_gid)
            layout = dict(base_image_id=initial['image_id'],workspace_metadata=initial,task_state=dict(workdir='/app',roots=[]))
            with patch('run_verifier.require_supported_scoring',return_value={'kind':'harbor_single_shell'}):
                result=verify(manifest,workspace,'fixture','bridge',root/'results',str(docker),public_layout=layout)
            self.assertEqual(result['status'],'failed');self.assertEqual(result['reward'],0)
            self.assertEqual(result['workspace_metadata']['mode'],0o775)
            self.assertEqual(result['workspace_metadata']['gid'],alternate_gid)
            self.assertEqual(Path(result['verifier_workspace']).stat().st_gid,alternate_gid)
            self.assertEqual(Path(result['verifier_workspace']).stat().st_mode & 0o7777,0o775)
            self.assertEqual(workspace.stat().st_mode & 0o7777,0o775)
            self.assertEqual(root.stat().st_mode & 0o7777,0o700)
            self.assertEqual(result['public_task_layout']['workspace_metadata'],initial)

    def test_bootstrap_never_ran_tests_is_infrastructure_with_raw_zero_preserved(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest, workspace, private, docker = self.fixture(root, None, 0,
                log_text='/tests/test.sh: line 8: curl: command not found\n/tests/test.sh: line 19: uvx: command not found')
            before = tree_fingerprint(private)
            with patch('run_verifier.require_supported_scoring', return_value={'kind': 'harbor_single_shell'}):
                result = verify(manifest, workspace, 'fixture', 'none', root / 'results', str(docker))
            self.assertEqual(result['status'], 'infrastructure_error')
            self.assertIsNone(result['reward'])
            self.assertEqual(result['raw_reward'], 0)
            self.assertFalse(result['verifier_execution']['qualified'])
            path = Path(result['run_dir']) / result['raw_reward_artifact']
            self.assertEqual(path.read_text(), '0\n')
            self.assertEqual(result['raw_reward_sha256'], hash_file(path))
            self.assertIn('command not found', (Path(result['run_dir']) / 'verifier-output.log').read_text())
            self.assertEqual(tree_fingerprint(private), before)
            self.assertTrue(result['container_removed'])

    def test_real_test_failure_with_command_not_found_output_remains_valid_failure(self):
        for reward, report, expected in ((0, ctrf(('passed', 'failed')), 'failed'), (1, ctrf(), 'passed')):
            with self.subTest(reward=reward), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                manifest, workspace, private, docker = self.fixture(root, report, reward,
                    log_text='user task test output: command not found')
                with patch('run_verifier.require_supported_scoring', return_value={'kind': 'harbor_single_shell'}):
                    result = verify(manifest, workspace, 'fixture', 'bridge', root / 'results', str(docker))
                self.assertEqual(result['status'], expected)
                self.assertEqual(result['reward'], reward)
                self.assertTrue(result['verifier_execution']['qualified'])
                self.assertEqual(result['verifier_execution']['image_id'], 'sha256:' + 'a' * 64)
                self.assertEqual(result['verifier_execution']['network'], 'bridge')
                self.assertEqual((workspace / 'public.txt').read_text(), 'unchanged final public workspace')
                self.assertNotIn('PRIVATE_', json.dumps(result))

    def test_reward_and_report_mismatch_and_nonzero_original_exit_are_infrastructure(self):
        for report, reward, code in ((ctrf(), 0, 0), (ctrf(('failed',)), 1, 0), (ctrf(), 1, 2)):
            with self.subTest(reward=reward, code=code), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                manifest, workspace, _, docker = self.fixture(root, report, reward, exit_code=code)
                with patch('run_verifier.require_supported_scoring', return_value={'kind': 'harbor_single_shell'}):
                    result = verify(manifest, workspace, 'fixture', 'bridge', root / 'results', str(docker))
                self.assertEqual(result['status'], 'infrastructure_error')
                self.assertEqual(result['raw_reward'], reward)
                self.assertIsNone(result['reward'])

    def test_unknown_invalid_or_missing_reward_preserves_raw_artifact_without_score(self):
        for raw in ('NaN', 'Infinity', 'unknown', None):
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                manifest, workspace, _, docker = self.fixture(root, ctrf(), raw)
                with patch('run_verifier.require_supported_scoring', return_value={'kind': 'harbor_single_shell'}):
                    result = verify(manifest, workspace, 'fixture', 'bridge', root / 'results', str(docker))
                self.assertEqual(result['status'], 'infrastructure_error')
                self.assertIsNone(result['reward'])
                self.assertIsNone(result['raw_reward'])
                self.assertTrue(result['verifier_execution']['report']['passed'])
                self.assertFalse(result['verifier_execution']['qualified'])
                path = Path(result['run_dir']) / result['raw_reward_artifact']
                if raw is None:
                    self.assertFalse(path.exists())
                    self.assertIsNone(result['raw_reward_sha256'])
                else:
                    self.assertEqual(path.read_text(), raw + '\n')
                    self.assertEqual(result['raw_reward_sha256'], hash_file(path))

    def test_contract_is_task_local_and_cannot_accept_an_altered_original_entry(self):
        known = {'identity': 'terminal-bench:log-summary-date-ranges',
            'original_verifier_entry_sha256': '4770437ea96c3cc84684b4f99d55fb148fcac09f9ea1e8ef49de487716e6c334'}
        contract = verifier_execution_contract(known)
        self.assertEqual(contract['report_relative_path'], 'ctrf.json')
        self.assertEqual(contract['expected_tool'], {'name': 'pytest', 'version': '8.4.1'})
        self.assertEqual(len(contract['contract_sha256']), 64)
        self.assertIsNone(verifier_execution_contract({**known, 'identity': 'terminal-bench:fixture'}))
        self.assertIsNone(verifier_execution_contract({**known, 'identity': 'swe-marathon:zstd-decoder'}))
        with self.assertRaises(ValueError): verifier_execution_contract({**known, 'original_verifier_entry_sha256': '0' * 64})


if __name__ == '__main__':
    unittest.main()
