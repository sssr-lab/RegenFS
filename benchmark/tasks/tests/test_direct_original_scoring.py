"""Direct shell consumers: local subprocess boundary, no SDK/Docker/scorer."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

TASKS=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(TASKS));sys.path.insert(0,str(TASKS.parent/'harness'))
import run_verifier,scoring_contract,task_preparation,runtime_setup
from materialize import hash_file,tree_fingerprint
from reporting import score_coverage,trial_data
from batch import score_summary

ROOT=TASKS.parents[1]

class DirectOriginalScoringTests(unittest.TestCase):
    def shell(self, root, identity, text, payload, *, cleanup_fail=False):
        workspace=root/'work';workspace.mkdir()
        private=root/'tests';private.mkdir();(private/'test.sh').write_text('original private fixture; not executed')
        manifest=root/'manifest.json';manifest.write_text(json.dumps(dict(identity=identity,
            private_verifier_dir=str(private),original_verifier_entry_sha256=hash_file(private/'test.sh'),
            verifier_tree_sha256=tree_fingerprint(private),declared_workdir='/app',declared_resources=dict(cpus=1,memory_mb=128),
            verifier_timeout_sec=600,scoring_contract={'kind':'harbor_single_shell','adapter_status':'supported_shape'})))
        docker=root/'docker';docker.write_text('#!'+sys.executable+'\nimport json,sys,pathlib\na=sys.argv[1:]\n'
            'if a[:2]==["image","inspect"]: print(json.dumps([{"Id":"original","Config":{}}]))\n'
            'elif a[0]=="run":\n'
            ' assert a[-1]=="/tests/test.sh"\n'
            ' p=pathlib.Path(next(x.split("src=",1)[1].split(",dst=",1)[0] for x in a if x.endswith("dst=/logs/verifier")))\n'
            ' (p/"reward.txt").write_text('+repr(text)+')\n'
            +(' (p/"reward.json").write_text('+repr(json.dumps(payload))+')\n' if payload is not None else '')+
            ' print("original private stdout")\n'
            +('elif a[0]=="ps": print("owned")\nelif a[0]=="rm": sys.exit(1)\n' if cleanup_fail else ''))
        docker.chmod(0o755)
        # These are output-transport fixtures, with explicit source admission
        # substituted; original-source admission has its own negative tests.
        with patch.object(run_verifier,'require_supported_scoring',return_value={'kind':'harbor_single_shell'}):
            return run_verifier.verify(manifest,workspace,'original','none',root/'output',str(docker))

    def test_frontier_speedup_uses_original_shell_without_sdk(self):
        with tempfile.TemporaryDirectory() as d:
            result=self.shell(Path(d),'frontier-swe:fixture','1.75',{'reward':1.75,'reason':'private','subscores':[]})
            self.assertTrue(result['qualified'],result)
            self.assertEqual(result['reward'],1.75)
            self.assertIsNone(result['task_success'])
            self.assertEqual(result['original_rewards']['reason'],'private')
            self.assertTrue(result['container_removed'])

    def test_notebook_null_keeps_completed_execution_and_safe_report(self):
        payload=dict(status='fail',reward=None,score=None,raw_score=None,metric_direction='lower_is_better',
            reason='Run executable check failed: private output',subscores=[{'stdout':'PRIVATE_TEST_BODY','score':0}])
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);result=self.shell(root,'frontier-swe:notebook-compression','fail',payload)
            self.assertTrue(result['qualified'],result)
            self.assertIsNone(result['reward'])
            self.assertEqual(result['original_status'],'fail')
            self.assertEqual(result['original_rewards'],payload)
            self.assertTrue(score_coverage(result)['qualified'])
            self.assertIsNone(score_coverage(result)['task_success'])
            summary=score_summary({'official_score':result})
            self.assertTrue(summary['qualified'])
            self.assertIsNone(summary['reward'])
            (root/'official-score.json').write_text(json.dumps(result))
            projected=trial_data(ROOT,root,{})['official_score']
            self.assertTrue(score_coverage(projected)['qualified'])
            self.assertEqual(projected['original_status'],'fail')
            self.assertEqual(projected['metric_direction'],'lower_is_better')
            self.assertNotIn('PRIVATE_TEST_BODY',json.dumps(projected))
            self.assertNotIn('Run executable check failed',json.dumps(projected))

    def test_continuous_score_survives_independent_cleanup_failure(self):
        with tempfile.TemporaryDirectory() as d:
            result=self.shell(Path(d),'frontier-swe:fixture','1.75',{'reward':1.75},cleanup_fail=True)
            self.assertTrue(result['qualified'],result)
            self.assertEqual(result['reward'],1.75)
            self.assertFalse(result['container_removed'])
            self.assertIn('cleanup_error',result)

    def test_non_swe_prepare_and_inspect_do_not_load_original_sdk(self):
        for suite in ('swe-marathon','frontier-swe','terminal-bench'):
            with self.subTest(suite=suite),patch('runtime_setup.prepare_original_graders',side_effect=AssertionError('SDK setup')),patch('runtime_setup.inspect_original_graders',side_effect=AssertionError('SDK inspect')):
                spec={'identity':suite+':fixture'}
                task_preparation.bind_original_grader_runtime(ROOT,spec,setup=True)
                self.assertNotIn('original_grader_runtime',spec)
            self.assertEqual(runtime_setup.inspect_original_graders(ROOT,[suite]),{})

    def test_multistage_definition_is_rejected_before_dispatch(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);public=root/'public';public.mkdir()
            path=public/'task.toml';path.write_text('[[verifiers]]\nname="required"\ntype="shell"\n')
            metadata=dict(identity='swe-marathon:unknown-fixture',public_dir=str(public),
                definition_checksums={'task.toml':hash_file(path)})
            with self.assertRaisesRegex(ValueError,'multi-stage'):
                scoring_contract.require_supported_scoring(metadata)

    def test_single_cua_cannot_be_silently_executed_as_shell(self):
        contract=scoring_contract.discover_scoring({'verifier':{'type':'cua'}},'swe-marathon')
        self.assertEqual(contract['adapter_status'],'unsupported_multistage')



class RegisteredDirectFlowTests(unittest.TestCase):
    """Exercise actual reader/registered validation around substituted exec I/O."""
    def case(self, mode, retained=False, *, check_export=False):
        import subprocess
        from types import SimpleNamespace as N
        import original_graders
        from test_replacement_grader_receipts import artifacts,hook_module,IDENTITY
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);workspace=root/'work';workspace.mkdir();private=root/'tests';private.mkdir()
            (private/'test.sh').write_text('unchanged fixture')
            public=root/'public';public.mkdir();(public/'task.toml').write_text('[verifier]\ntimeout_sec=86400\n')
            metadata=dict(identity=IDENTITY,private_verifier_dir=str(private),public_dir=str(public),
                original_verifier_entry_sha256=hash_file(private/'test.sh'),verifier_tree_sha256=tree_fingerprint(private),
                declared_workdir='/app',declared_resources=dict(cpus=8,memory_mb=32768),verifier_timeout_sec=86400)
            manifest=root/'manifest.json';manifest.write_text(json.dumps(metadata))
            effective=dict(user='1234',env={'SCORER_KEY':'${DECLARED_KEY}'},workdir='/app',timeout_sec=86400,
                resources=dict(cpus=8,memory_mb=32768),network={'mode':'public'})
            phase=dict(effective=effective,stages=[])
            policy=dict(contract_sha256='source',image=dict(config={}),phases=dict(agent=dict(effective=effective),scorer=phase))
            contract={'id':'registered-fixture'};events=[];active=[False];timeouts=[];logs=[None]
            original_hook=hook_module()
            hook=N(LATER=original_hook.LATER, image_reference=lambda *a,**k:dict(qualified=True),probe_command=lambda *a:'probe',
                admission=lambda *a:dict(qualified=mode!='pre_fail',original_assets_source_image_bound=True),
                completion_command=lambda:'readback',completion_admission=lambda *a:dict(qualified=mode!='post_fail'),
                validate=original_hook.validate)
            def original_output():
                artifacts(logs[0],build=mode!='zero',reward=0 if mode=='zero' else 1.75)
                if mode=='missing_companion':(logs[0]/'verifier_state.json').unlink()
                if mode=='source_changed':(private/'test.sh').write_text('changed after source admission')
                if mode=='stdout_symlink':
                    (root/'sentinel').write_bytes(b'private target stays unchanged')
                    (logs[0]/'test-stdout.txt').unlink()
                    (logs[0]/'test-stdout.txt').symlink_to(root/'sentinel')
            real_checked=run_verifier.checked
            def checked(argv,**kwargs):
                if argv[0]=='cp':
                    import shutil
                    shutil.copytree(argv[2],argv[3],dirs_exist_ok=True)
                    return ''
                if argv[1:3]==['image','inspect']:return json.dumps([dict(Id='original',Config={})])
                if argv[1]=='run':
                    self.assertIn('-d',argv);self.assertIn('--cpus',argv);self.assertIn('8',argv)
                    self.assertEqual(argv[argv.index('--user')+1],'1234')
                    logs[0]=Path(next(x.split('src=',1)[1].split(',dst=',1)[0] for x in argv if x.endswith('dst=/logs/verifier')))
                    active[0]=True;events.append('start');return 'owned'
                if argv[1]=='ps':return 'owned' if active[0] else ''
                if argv[1]=='rm':
                    events.append('cleanup')
                    if mode=='cleanup_fail':raise RuntimeError('owned cleanup failed')
                    active[0]=False;return ''
                raise AssertionError(argv)
            real_run=subprocess.run
            def run(argv,**kwargs):
                if argv[0]=='cp':return real_run(argv,**kwargs)
                self.assertEqual(argv[1],'exec');self.assertEqual(argv[argv.index('--user')+1],'1234')
                self.assertIn('SCORER_KEY=private-declared',argv)
                self.assertNotIn('UNDECLARED_SECRET',kwargs['env'])
                command=argv[-1];events.append(command)
                if command=='readback' and mode=='post_error':raise RuntimeError('readback unavailable')
                return subprocess.CompletedProcess(argv,0,b'{}',b'')
            class Process:
                pid=999999;returncode=0
                def __init__(self,argv,stdout,stderr,**kwargs):
                    self.waits=0;events.append('score');self_test.assertEqual(argv[-2:],['/bin/bash','/tests/test.sh'])
                    original_output();stdout.write(b'actual captured original invocation stdout');stderr.write(b'original stderr')
                def wait(self,timeout=None):
                    if timeout is not None:timeouts.append(timeout)
                    self.waits+=1
                    if mode=='timeout' and self.waits==1:raise subprocess.TimeoutExpired('original',timeout)
                    if mode=='timeout':self.returncode=-9
                    return self.returncode
            self_test=self
            descriptor=dict(binding={'task_identity':IDENTITY},phase_contract_sha256='source')
            def private_exec(handle,command,**kwargs):
                self.assertEqual(kwargs['user'],'1234');self.assertEqual(kwargs['environment'],{'SCORER_KEY':'private-declared'})
                if command=='/bin/bash /tests/test.sh':
                    events.append('score');timeouts.append(kwargs['timeout']);original_output()
                    if mode=='timeout':raise subprocess.TimeoutExpired('original',kwargs['timeout'])
                    return subprocess.CompletedProcess([],0,b'actual captured original invocation stdout',b'original stderr')
                events.append(command)
                if command=='readback' and mode=='post_error':raise RuntimeError('readback unavailable')
                return subprocess.CompletedProcess([],0,b'{}',b'')
            def copy(handle,source,target,**kwargs):
                if not kwargs['upload']:
                    logs[0]=Path(target);original_output()
            # Retained outputs exist remotely until download; use a private
            # fixture root to model that transfer without a fresh container.
            remote=root/'remote';remote.mkdir()
            transport=N(validate_descriptor=lambda *a,**k:None,require_phase_mapping=lambda *a:None,
                prepare_private_roots=lambda *a,**k:logs.__setitem__(0,remote),private_copy=copy,private_exec=private_exec)
            with patch.object(run_verifier,'require_supported_scoring',return_value={'kind':'harbor_single_shell'}),\
                 patch('scoring_contract.validate_public_execution_source'),patch('scoring_contract.registered_scoring_receipt',return_value=contract),\
                 patch('scoring_contract.load_scoring_receipt_hook',return_value=hook),patch('scoring_contract.scoring_artifact_requirements',return_value=['reward.txt','reward.json','verifier_state.json']),\
                 patch.object(original_graders,'scorer_policy',return_value=phase),patch.object(original_graders,'retained_module',return_value=transport),\
                 patch('retained_grading.sealed_workspace_root',return_value={'mode':0o775}),\
                 patch.object(run_verifier,'checked',side_effect=checked),patch.object(subprocess,'run',side_effect=run),\
                 patch.object(subprocess,'Popen',side_effect=Process),patch.object(run_verifier.os,'killpg'),\
                 patch.dict('os.environ',{'DECLARED_KEY':'private-declared','UNDECLARED_SECRET':'must-not-cross'},clear=True):
                result=run_verifier.verify(manifest,workspace,'original','bridge',root/'out',execution_contract=policy,
                    retained_environment=descriptor if retained else None)
            self.assertNotIn('private-declared',json.dumps(result))
            if mode=='stdout_symlink':
                self.assertEqual((root/'sentinel').read_bytes(),b'private target stays unchanged')
            if mode=='pre_fail':
                self.assertNotIn('score',events);self.assertFalse(result['qualified']);self.assertIsNone(result['reward'])
            else:
                self.assertEqual(timeouts,[86400.0])
                self.assertEqual(result.get('raw_reward'),0 if mode=='zero' else 1.75,result)
                if mode=='timeout':
                    # Exceeding the task's own timeout is a scored task failure.
                    self.assertEqual((result['status'],result['qualified'],result['grader_execution'],result['task_success'],
                                      result['reward'],result.get('failure_reason')),
                                     ('failed',True,'timed_out',False,None,'original_verifier_timeout'),result)
                else:
                    self.assertIsNone(result['task_success'])
                if mode in ('ok','zero','cleanup_fail'):
                    self.assertTrue(result['qualified'],result)
                    self.assertEqual(result['reward'],0 if mode=='zero' else 1.75)
                    self.assertEqual(result['metric_direction'],'higher_is_better')
                    self.assertEqual((logs[0]/'test-stdout.txt').read_bytes(),b'actual captured original invocation stdout')
                elif mode!='timeout':
                    self.assertFalse(result['qualified'],result);self.assertIsNone(result['reward'])
            if retained:
                self.assertNotIn('start',events);self.assertNotIn('cleanup',events)
                self.assertTrue(result['retained_owner_cleanup_required'])
            else:
                self.assertIn('cleanup',events)
                self.assertEqual(result['container_removed'],mode!='cleanup_fail')
            if check_export:
                from evidence import lightweight_artifacts, finish_export
                later={'jest_output.json','jest_counts.txt','benchmark_results.json',
                    'speedups.json','parity_ok.txt','parity_failures.txt'}
                with patch.object(Path,'rglob',side_effect=AssertionError('no output tree discovery')):
                    paths=lightweight_artifacts(root,root/'events.jsonl',[],None,None,score=result)
                    finish_export(root,{}, {},{'sha256':'source'},artifacts=paths)
                exported={row['relative_path']:row for row in json.loads((root/'evidence-export.json').read_text())['raw_logs']}
                for name in later:
                    relative=str((logs[0]/name).resolve().relative_to(root.resolve()))
                    if mode=='zero':
                        self.assertNotIn(name,result['artifacts'])
                        self.assertNotIn(relative,exported)
                    else:
                        self.assertIn(name,result['artifacts'])
                        self.assertIn(relative,exported)
                        expected=hash_file(logs[0]/name)
                        self.assertEqual(result['artifacts'][name]['sha256'],expected)
                        self.assertEqual(exported[relative]['sha256'],expected)
            return result

    def test_registered_branch_companions_reach_lightweight_export(self):
        for retained in (False,True):
            for mode in ('ok','zero'):
                with self.subTest(retained=retained,mode=mode):
                    self.case(mode,retained=retained,check_export=True)

    def test_standalone_registered_original_flow_and_failures(self):
        for mode in ('ok','zero','pre_fail','post_fail','post_error','missing_companion','source_changed','stdout_symlink','timeout','cleanup_fail'):
            with self.subTest(mode=mode):self.case(mode)

    def test_retained_registered_original_flow_and_failures_without_fresh_docker(self):
        for mode in ('ok','zero','pre_fail','post_fail','post_error','missing_companion','timeout'):
            with self.subTest(mode=mode):self.case(mode,retained=True)


if __name__ == '__main__':
    unittest.main()
