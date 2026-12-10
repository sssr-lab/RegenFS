"""Original result, execution qualification and cleanup are independent facts."""
import contextlib
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

TASKS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TASKS))
sys.path.insert(0, str(TASKS.parent / 'harness'))
import run_verifier
import original_graders
from materialize import hash_file, tree_fingerprint
from reporting import score_coverage, trial_data


class ScoreCloseoutTests(unittest.TestCase):
    def shell(self, root, reward, *, exit_code=0, mutate=False):
        workspace = root/'workspace'; workspace.mkdir()
        private = root/'tests'; private.mkdir(); (private/'test.sh').write_text('public fixture scorer')
        manifest = root/'manifest.json'
        manifest.write_text(json.dumps(dict(identity='terminal-bench:fixture', declared_workdir='/app',
            private_verifier_dir=str(private), original_verifier_entry_sha256=hash_file(private/'test.sh'),
            verifier_tree_sha256=tree_fingerprint(private), declared_resources=dict(cpus=1,memory='1G'),
            verifier_timeout_sec=5, scoring_contract=dict(kind='harbor_single_shell',adapter_status='supported_shape'))))
        docker = root/'docker'
        docker.write_text('#!'+sys.executable+'\nimport sys,json,pathlib\na=sys.argv[1:]\n'
            'if a[:2]==["image","inspect"]: print(json.dumps([{"Id":"original","Config":{}}]))\n'
            'elif a and a[0]=="run":\n'
            ' for i,v in enumerate(a):\n'
            '  if v=="--mount":\n'
            '   m=dict(x.split("=",1) for x in a[i+1].split(",") if "=" in x)\n'
            '   if m["dst"]=="/logs/verifier":\n'
            + ('    (pathlib.Path(m["src"])/"reward.txt").write_text('+repr(str(reward))+')\n' if reward is not None else '    pass\n')
            + (' pathlib.Path('+repr(str(private/'test.sh'))+').write_text("tampered")\n' if mutate else '')
            + ' sys.exit('+str(exit_code)+')\n')
        docker.chmod(0o755)
        return manifest, workspace, docker

    def test_a_timed_out_original_verifier_is_a_scored_task_failure(self):
        timed = dict(status='failed', reward=None, task_success=False, qualified=True, grader_execution='timed_out',
                     timed_out=True, exit_code=-9, failure_reason='original_verifier_timeout')
        self.assertEqual(score_coverage(timed), dict(qualified=True, reward=None, task_success=False,
            basis='original verifier exceeded the task timeout: task failure'))
        # An infrastructure failure, or an outer harness bound, is still denied.
        for change in (dict(status='infrastructure_error', qualified=False, grader_execution='infrastructure_error'),
                       dict(outer_timed_out=True)):
            with self.subTest(change=change):
                self.assertIsNot(score_coverage(dict(timed, **change))['qualified'], True)

    def test_generic_zero_and_one_remain_qualified_with_failed_fresh_cleanup(self):
        for reward in (0, 1):
            with self.subTest(reward=reward), tempfile.TemporaryDirectory() as directory:
                root=Path(directory);manifest,workspace,docker=self.shell(root,reward)
                checked=run_verifier.checked
                def command(argv, **kwargs):
                    if argv[1:3]==['ps','-aq']:
                        raise RuntimeError('owned cleanup observation failed')
                    return checked(argv,**kwargs)
                with patch.object(run_verifier,'checked',side_effect=command):
                    score=run_verifier.verify(manifest,workspace,'original','none',root/'score',str(docker))
                self.assertEqual(score['reward'],reward)
                self.assertEqual(score['status'],'passed' if reward else 'failed')
                self.assertTrue(score['qualified']);self.assertEqual(score['grader_execution'],'completed')
                self.assertFalse(score['container_removed']);self.assertIn('cleanup_error',score)
                self.assertTrue(score_coverage(score)['qualified'])
                self.assertEqual(score_coverage(score)['task_success'],reward==1)

    def test_registered_original_execution_stays_valid_when_only_cleanup_fails(self):
        from test_verifier_execution import OriginalExecutionTests,ctrf
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            manifest,workspace,private,docker=OriginalExecutionTests().fixture(root,ctrf(('failed',)),0)
            checked=run_verifier.checked
            def command(argv,**kwargs):
                if argv[1:3]==['ps','-aq']:raise RuntimeError('cleanup observation failed')
                return checked(argv,**kwargs)
            with patch.object(run_verifier,'checked',side_effect=command),patch.object(run_verifier,'require_supported_scoring',
                    return_value=dict(kind='harbor_single_shell')):
                score=run_verifier.verify(manifest,workspace,'original','none',root/'score',str(docker))
            self.assertEqual(score['reward'],0);self.assertTrue(score['qualified'])
            self.assertTrue(score['verifier_execution']['qualified'])
            self.assertFalse(score['verifier_execution']['cleanup_confirmed'])
            self.assertTrue(score_coverage(score)['qualified'])

    def test_generic_nonzero_exit_preserves_fresh_reward_without_inventing_test_counts(self):
        for reward in (0,1):
            with self.subTest(reward=reward),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);manifest,workspace,docker=self.shell(root,reward,exit_code=1)
                score=run_verifier.verify(manifest,workspace,'original','none',root/'score',str(docker))
                self.assertTrue(score['qualified']);self.assertEqual(score['reward'],reward)
                self.assertEqual(score['status'],'failed');self.assertFalse(score['task_success'])
                self.assertEqual(score['exit_code'],1);self.assertNotIn('verifier_execution',score)
                projected=score_coverage(score)
                self.assertTrue(projected['qualified']);self.assertFalse(projected['task_success'])

    def test_generic_missing_and_changed_original_never_qualify(self):
        for options in (dict(reward=None),dict(reward=1,mutate=True)):
            with self.subTest(options=options),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);manifest,workspace,docker=self.shell(root,**options)
                score=run_verifier.verify(manifest,workspace,'original','none',root/'score',str(docker))
                self.assertFalse(score['qualified']);self.assertIsNone(score['reward'])
                self.assertFalse(score_coverage(score)['qualified'])

    def test_continuous_explicit_unknown_success_and_basis_survive_projection(self):
        for reward in (0,0.5,1,1.75):
            score=dict(status='completed',qualified=True,grader_execution='completed',reward=reward,
                task_success=None,task_success_basis='no original task success threshold declared',
                container_removed=False,cleanup_error='owned fresh cleanup failed')
            self.assertIsNone(score_coverage(score)['task_success'])
            with tempfile.TemporaryDirectory() as directory:
                projected=trial_data(TASKS.parents[1],Path(directory),dict(official_score=score))['official_score']
                self.assertIsNone(projected['task_success'])
                self.assertEqual(projected['task_success_basis'],score['task_success_basis'])
                self.assertFalse(projected['container_removed'])
                self.assertEqual(projected['cleanup_error'],score['cleanup_error'])

    def test_runner_only_enumerates_native_submission_roots_for_swe(self):
        import ast
        import audited_runner
        tree=ast.parse(Path(audited_runner.__file__).read_text())
        node=next(n for n in ast.walk(tree) if isinstance(n,ast.Assign) and
                  isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=='official_score')
        code=compile(ast.fix_missing_locations(ast.Module(body=[node],type_ignores=[])),'actual official_score call','exec')
        for identity in ('terminal-bench:fixture','swe-bench-verified:fixture'):
            calls=[]; received={}
            driver=types.SimpleNamespace(submission_root_excludes=lambda:calls.append('roots') or ['@branch'])
            env=dict(root=TASKS.parents[1],spec=dict(identity=identity,task_manifest='task'),workspace='workspace',
                image='image',output=Path('/owned'),resources=object(),retained=None,driver=driver,
                scorer_options=lambda spec:{},official_score=lambda *a,**kw:received.update(kw))
            exec(code,env)
            self.assertEqual(calls,['roots'] if identity.startswith('swe') else [])
            self.assertEqual(received.get('native_root_excludes'),['@branch'] if calls else None)




if __name__=='__main__':unittest.main()
