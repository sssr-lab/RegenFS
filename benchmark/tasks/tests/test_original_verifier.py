import json
import hashlib
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
import tarfile
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from materialize import hash_file, tree_fingerprint
import run_verifier
from run_verifier import accepted, verify
sys.path.insert(0, str(HERE.parent / "harness"))
from events import EventLog
from resource_collection import TrialResources
from verification import official_score
from temporary_state import prepare_spec, scorer_options, sandbox, helpers
sys.path.insert(0, str(HERE.parent / 'harness/trace/tests'))
from temporary_seed_fixture import with_empty_tmp, root_tmp_ownership


class OriginalVerifierTests(unittest.TestCase):
    def test_install_directory_export_uses_final_bytes_at_original_scorer_path_without_path_override(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); workspace = root / 'final'; private = root / 'tests'
            installed = workspace / '.agentsfs-state/install-0'; installed.mkdir(parents=True); private.mkdir()
            tool = installed / 'public-tool'; tool.write_bytes(b'final installed bytes'); tool.chmod(0o751)
            (private / 'test.sh').write_text('original fixture scorer')
            metadata = dict(identity='terminal-bench:install-fixture', private_verifier_dir=str(private),
                original_verifier_entry_sha256=hash_file(private / 'test.sh'), verifier_tree_sha256=tree_fingerprint(private),
                declared_workdir='/app', declared_resources=dict(cpus=1, memory='2G'), verifier_timeout_sec=5,
                scoring_contract=dict(kind='harbor_single_shell', adapter_status='supported_shape'))
            manifest = root / 'task.json'; manifest.write_text(json.dumps(metadata))
            state = dict(workdir='/app', environment={}, temporary_aliases={},
                         roots=[dict(path='/usr/local/bin', relative='.agentsfs-state/install-0')])
            docker = root / 'docker'
            docker.write_text('#!' + sys.executable + '\nimport sys,json,pathlib,stat\na=sys.argv[1:]\n'
                'if a[:2]==["image","inspect"]: print(json.dumps([{"Id":"original-image","Config":{"Env":["PATH=/usr/local/bin:/usr/bin"]}}]))\n'
                'elif a and a[0]=="run":\n'
                ' assert "--env" not in a\n'
                ' mounts=[a[i+1] for i,v in enumerate(a) if v=="--mount"]\n'
                ' views={dict(x.split("=",1) for x in m.split(",") if "=" in x)["dst"]:dict(x.split("=",1) for x in m.split(",") if "=" in x)["src"] for m in mounts}\n'
                ' installed=pathlib.Path(views["/usr/local/bin"])/"public-tool"\n'
                ' assert installed.read_bytes()==b"final installed bytes"\n'
                ' assert stat.S_IMODE(installed.stat().st_mode)==0o751\n'
                ' installed.write_bytes(b"private scorer mutation")\n'
                ' (pathlib.Path(views["/logs/verifier"])/"reward.txt").write_text("0\\n")\n')
            docker.chmod(0o755)
            result = verify(manifest, workspace, 'original-image', 'bridge', root / 'output', str(docker),
                public_layout=dict(base_image_id='original-image', task_state=state))
            self.assertEqual(result['reward'], 0)
            self.assertFalse(result['timed_out'])
            self.assertEqual(tool.read_bytes(), b'final installed bytes')
            self.assertEqual(result['public_task_layout']['task_state']['roots'], state['roots'])

    def test_managed_swe_reaches_original_dedicated_route_and_preserves_valid_zero(self):
        import run_verifier
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / 'task.json'; manifest.write_text(json.dumps(dict(identity='swe-bench-verified:public-case')))
            observer = object()
            layout = dict(task_state=dict(seed=dict(sha256='public-seed')))
            with patch.object(run_verifier, 'verify_swe_dispatch', return_value=dict(status='failed', reward=0)) as scorer:
                result = official_score(HERE.parents[1], manifest, '/public/workspace', 'original-image', 'none', '/owned/output',
                    public_environment=dict(HOME='/root'), public_layout=layout, resource_observer=observer)
            scorer.assert_called_once_with(manifest, '/public/workspace', 'original-image', 'none', '/owned/output', 'docker',
                resource_observer=observer, public_environment=dict(HOME='/root'), public_layout=layout)
            self.assertEqual(result, dict(status='failed', reward=0))
            with patch.object(run_verifier, 'verify_swe_dispatch', return_value=dict(status='passed',reward=1)) as scorer:
                result = official_score(HERE.parents[1], manifest, '/public/workspace', 'original-image', 'none', '/owned/output',
                    resource_observer=observer)
            scorer.assert_called_once_with(manifest, '/public/workspace', 'original-image', 'none', '/owned/output', 'docker',
                resource_observer=observer, public_environment=None, public_layout=None)
            self.assertEqual(result['reward'], 1)
            with self.assertRaisesRegex(ValueError, 'unregistered bootstrap'):
                run_verifier.verify(manifest,'/public/workspace','original-image','none','/owned/output',bootstrap_options={'arbitrary':'hook'})

    def test_original_shell_mounts_and_runs_at_nested_original_workdir(self):
        for workdir in ('/app/personal-site','/app/dclm'):
            with self.subTest(workdir=workdir),tempfile.TemporaryDirectory() as d:
                root=Path(d);workspace=root/'final';workspace.mkdir();private=root/'tests';private.mkdir();(private/'test.sh').write_text('original fixture')
                metadata={'identity':'terminal-bench:fixture','private_verifier_dir':str(private),'original_verifier_entry_sha256':hash_file(private/'test.sh'),'verifier_tree_sha256':tree_fingerprint(private),'declared_workdir':workdir,'declared_resources':{'cpus':1,'memory':'1G'},'verifier_timeout_sec':3,'scoring_contract':{'kind':'harbor_single_shell','adapter_status':'supported_shape'}}
                manifest=root/'manifest.json';manifest.write_text(json.dumps(metadata));docker=root/'docker'
                docker.write_text('#!'+sys.executable+'\nimport sys,json,pathlib\na=sys.argv[1:]\nif a[:2]==["image","inspect"]: print(json.dumps([{"Id":"original","Config":{"Env":[],"WorkingDir":'+repr(workdir)+'}}]))\nelif a and a[0]=="run":\n for i,x in enumerate(a):\n  if x=="--mount":\n   f=dict(y.split("=",1) for y in a[i+1].split(",") if "=" in y)\n   if f["dst"]=="/logs/verifier": (pathlib.Path(f["src"])/"reward.txt").write_text("0")\n')
                docker.chmod(0o755)
                result=verify(manifest,workspace,'original','none',root/'results',str(docker))
                self.assertEqual(result['reward'],0)
                self.assertEqual(result['argv'][result['argv'].index('--workdir')+1],workdir)
                self.assertTrue(any('dst='+workdir==part.split(',')[-1] for part in result['argv'] if part.startswith('type=bind,') and 'dst='+workdir in part))

    def test_private_scorer_exports_managed_home_with_original_image_and_bound_environment(self):
        from run_verifier import public_execution_environment
        image = dict(Id='sha256:original', Config=dict(Env=['PATH=/usr/bin:/bin', 'HOME=/root']))
        state = dict(environment=dict(HOME='/root', XDG_CACHE_HOME='/root/.cache', CARGO_HOME='/root/.cargo'))
        layout = dict(base_image_id=image['Id'], task_state=state)
        self.assertEqual(public_execution_environment(image, state['environment'], layout), state['environment'])
        for changed in (dict(state['environment'], HOME='/host/home'), dict(state['environment'], API_KEY='secret')):
            with self.assertRaisesRegex(ValueError, 'only accepts'):
                public_execution_environment(image, changed, layout)

    def test_exit_zero_does_not_override_original_reward_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            reward = Path(directory) / "reward.txt"
            reward.write_text("0\n")
            self.assertFalse(accepted(0, reward)[0])
            reward.write_text("1\n")
            self.assertFalse(accepted(1, reward)[0])
            self.assertFalse(accepted(0, reward, timed_out=True)[0])
            self.assertTrue(accepted(0, reward)[0])

    def test_missing_or_invalid_reward_is_never_a_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            reward = Path(directory) / "reward.txt"
            self.assertFalse(accepted(0, reward)[0])
            for text in ("NaN", "Infinity", "true", "2", "", "-1"):
                reward.write_text(text)
                self.assertFalse(accepted(0, reward)[0], text)

    def test_verifier_operates_on_independent_copy_and_failure_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workspace, private = root / "final", root / "tests"
            workspace.mkdir(); private.mkdir()
            (workspace / "run.py").write_text("original final workspace\n")
            base, derived = 'sha256:' + 'a' * 64, 'sha256:' + 'b' * 64
            spec = dict(image=derived, workdir='/app', temporary_state_profile=dict(id='workspace-temp-alias-v1',
                backing_root='.agentsfs-tmp', base_image_id=base),
                task_state_profile=dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state'))
            module = helpers(HERE.parents[1])
            state = module.plan_task_state(sandbox(spec), dict(User='', Env=['HOME=/root']), 'root:x:0:0::/root:/bin/sh\n', '')
            payload = io.BytesIO()
            with tarfile.open(fileobj=payload, mode='w') as archive:
                member = tarfile.TarInfo('root'); member.type = tarfile.DIRTYPE
                member.uid, member.gid, member.mode = os.getuid(), os.getgid(), 0o700; archive.addfile(member)
            state = module.seal_task_seed(state, with_empty_tmp(state, {'/root': payload.getvalue()}), root / 'task-state.tar')
            spec['task_state'] = state
            receipt = root / 'profile.json'
            receipt.write_text(json.dumps(dict(derived_image_id=derived, sandbox=sandbox(spec), task_state=state,
                base_execution_contract_preserved=True, rootfs_provenance=dict(complete_base_prefix_verified=True))))
            spec['temporary_image_receipt'] = dict(path=str(receipt), sha256=hashlib.sha256(receipt.read_bytes()).hexdigest())
            prepared = prepare_spec(HERE.parents[1], spec, root / 'unused')
            with root_tmp_ownership(workspace, state['temporary_aliases']):
                module.prepare_temporary_workspace(workspace, sandbox(prepared), seed_archive=root / 'task-state.tar')
            home = workspace / '.agentsfs-state/home'; (home / '.cache').mkdir(parents=True)
            (home / '.cache/public-tool').write_text('public toolchain cache')
            script = private / "test.sh"
            script.write_text("fixture verifier entry\n")
            metadata = {"identity": "terminal-bench:fixture",
                        "scoring_contract": {"kind": "harbor_single_shell", "adapter_status": "supported_shape"}, "private_verifier_dir": str(private),
                        "original_verifier_entry_sha256": hash_file(script), "verifier_tree_sha256": tree_fingerprint(private),
                        "declared_workdir": "/app", "declared_resources": {"cpus": 1, "memory": "2G"}, "verifier_timeout_sec": 5}
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps(metadata))
            docker = root / "docker"
            docker.write_text("#!" + sys.executable + "\n" +
                "import json,pathlib,sys\nargs=sys.argv[1:]\n"
                "if args[:2]==['image','inspect']: print(json.dumps([{'Id':" + repr(base) + ",'Config':{'Env':['HOME=/root']}}]))\n"
                "elif args and args[0]=='run':\n"
                " mounts=[args[n+1] for n,value in enumerate(args) if value=='--mount']\n"
                " for mount in mounts:\n"
                "  fields=dict(part.split('=',1) for part in mount.split(',') if '=' in part)\n"
                "  target=pathlib.Path(fields['src'])\n"
                "  if fields['dst']=='/app': (target/'test.py').write_text('private verifier copied this')\n"
                "  if fields['dst']=='/logs/verifier': (target/'reward.txt').write_text('0\\n')\n")
            with docker.open('a') as fixture:
                fixture.write("  if fields['dst']=='/root':\n"
                    "   assert (target/'.cache/public-tool').read_text()=='public toolchain cache'\n"
                    "   (target/'scored-cache').write_text('used public cache')\n")
            docker.chmod(0o755)
            observation = root / "resources"
            observer = TrialResources(HERE.parents[1], observation, EventLog(observation / "events.jsonl", {}), interval_sec=60)
            try:
                with patch.dict(os.environ, PATH=str(root) + os.pathsep + os.environ.get('PATH', '')):
                    result = official_score(HERE.parents[1], manifest, workspace, base, 'bridge', root / 'results',
                        resource_observer=observer, **scorer_options(prepared))
            finally:
                resources = observer.end()
            self.assertIn("official_scorer_launcher", resources["roles"])
            self.assertIsNone(resources["roles"]["official_scorer"]["value"])
            self.assertIsNotNone(resources["roles"]["official_scorer"]["reason"])
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["exit_code"], 0)
            self.assertEqual(result["reward"], 0)
            self.assertFalse((workspace / "test.py").exists())
            self.assertEqual((workspace / "run.py").read_text(), "original final workspace\n")
            self.assertTrue((Path(result["verifier_workspace"]) / "test.py").exists())
            self.assertFalse((home / 'scored-cache').exists())
            self.assertEqual((Path(result['verifier_workspace']) / '.agentsfs-state/home/scored-cache').read_text(), 'used public cache')
            self.assertTrue(result['public_task_layout']['original_scoring_image_preserved'])
            self.assertFalse(result["source_workspace_mounted"])
            self.assertTrue((Path(result["run_dir"]) / "result.json").exists())

class OriginalGradersTests(unittest.TestCase):




    def test_marathon_restore_declaration_is_attributed_to_ci_regrade_only(self):
        from execution_contract import resolve_execution_contract,load_runner_contract
        from materialize import execution_public_task
        import original_graders
        source=json.loads((HERE/'source-lock.json').read_text())['sources']['swe-marathon']
        metadata={'identity':'swe-marathon:zstd-decoder','source_version':source['dataset_version'],'source_artifact_sha256':source['artifact']['sha256']}
        document={'grader':{'restore_paths':[{'from':'artifacts/src','to':'/app/src'}]}}
        policy=resolve_execution_contract(execution_public_task(metadata,document),None,load_runner_contract('swe-marathon'))
        self.assertFalse(any(e['field']=='grader.restore_paths' for e in policy['unsupported']))
        self.assertEqual(policy['raw']['document']['grader'],document['grader'])
        attribution=policy['declaration_effectiveness']['grader.restore_paths']
        self.assertFalse(attribution['normal_trial_effective'])
        self.assertEqual(attribution['effective_in'],'suite CI Oddish artifact regrading only')
        changed=execution_public_task(dict(metadata,source_artifact_sha256='wrong'),document)
        rejected=resolve_execution_contract(changed,None,load_runner_contract('swe-marathon'))
        self.assertTrue(any(e['field']=='grader.restore_paths' for e in rejected['unsupported']))
        document['grader']['unknown_policy']=True
        rejected=resolve_execution_contract(execution_public_task(metadata,document),None,load_runner_contract('swe-marathon'))
        self.assertTrue(any(e['field']=='grader.unknown_policy' for e in rejected['unsupported']))

    def test_source_environment_resolves_only_declared_names_and_missing_key_fails(self):
        import original_graders as adapter
        with patch.dict(os.environ, {'ANTHROPIC_API_KEY': 'private-key', 'UNDECLARED_SECRET': 'hidden'}, clear=True):
            values = adapter.resolve_stage_environment({'ANTHROPIC_API_KEY': '${ANTHROPIC_API_KEY}', 'MODE': 'original','FALLBACK':'${MISSING:-value}','LITERAL':'prefix-${UNDECLARED_SECRET}'})
        self.assertEqual(values, {'ANTHROPIC_API_KEY': 'private-key', 'MODE': 'original','FALLBACK':'value','LITERAL':'prefix-${UNDECLARED_SECRET}'})
        self.assertNotIn('UNDECLARED_SECRET', values)
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(ValueError, 'ANTHROPIC_API_KEY'):
            adapter.resolve_stage_environment({'ANTHROPIC_API_KEY': '${ANTHROPIC_API_KEY}'})

    def test_original_frontier_parser_preserves_zero_fractional_over_one_and_all_artifacts(self):
        import original_graders as adapter
        from types import SimpleNamespace
        for value in (0, .375, 1.75):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as directory:
                logs=Path(directory)
                (logs/'reward.txt').write_text(str(value))
                payload={'score': value, 'subscores': {'performance': min(1,value)}, 'additional_data': {'compile': 3.1}}
                (logs/'reward.json').write_text(json.dumps(payload))
                receipt=adapter.grade_receipt(run_verifier.read_original_result('frontier-swe:fixture',logs,0), logs)
                self.assertTrue(receipt['qualified'])
                self.assertEqual(receipt['reward'],value)
                self.assertEqual(receipt['original_rewards'],payload)
                self.assertIsNone(receipt['task_success'])
                self.assertEqual(receipt['grader_execution'],'completed')

    def test_public_execution_source_rejects_forged_self_consistent_permissions(self):
        from materialize import materialize
        from scoring_contract import validate_public_execution_source
        cache=HERE.parent/'.cache/task-sources'
        if not (cache/'swe-marathon-1ae44d4656c40ad9f8891bccb8820d31286d0590.tar.gz').exists():
            self.skipTest('original public source archive not cached')
        with tempfile.TemporaryDirectory() as d:
            metadata=materialize('swe-marathon:zstd-decoder',Path(d),offline=True)
            actual=validate_public_execution_source(metadata)
            self.assertEqual(actual,metadata['public_execution_input'])
            toml=Path(metadata['public_dir'])/'task.toml';before=toml.read_text()
            toml.write_text(before+'\n[agent.env]\nPRIVATE_ALLOWED="${HOST_SECRET}"\n')
            changed=json.loads(json.dumps(metadata));changed['definition_checksums']['task.toml']=hash_file(toml)
            Path(metadata['task_manifest_path']).write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError,'catalog|original|checksum'):
                validate_public_execution_source(changed)
            toml.write_text(before);Path(metadata['task_manifest_path']).write_text(json.dumps(metadata))
            changed=dict(metadata,source_artifact_sha256='a'*64)
            Path(metadata['task_manifest_path']).write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError,'source'):
                validate_public_execution_source(changed)

    def test_registered_original_additional_reward_receipt_is_required(self):
        import original_graders
        from types import SimpleNamespace as N
        with tempfile.TemporaryDirectory() as d:
            logs=Path(d);(logs/'reward.txt').write_text('1.75')
            receipt=original_graders.grade_receipt(run_verifier.read_original_result('frontier-swe:fixture',logs,0),logs,required_artifacts=['reward.txt','reward.json'])
            self.assertFalse(receipt['qualified']);self.assertEqual(receipt['raw_reward'],1.75)
            self.assertIn('required original artifact absent: reward.json',receipt['errors'])


    def test_phase_policy_cannot_be_replaced_by_agent_cap_or_compatibility_timeout(self):
        import original_graders as adapter
        from execution_contract import resolve_execution_contract,load_runner_contract,contract_digest
        document={'environment':{'cpus':4,'memory_mb':16384,'storage_mb':20480,'gpus':0,'allow_internet':True},
            'agent':{'timeout_sec':14400},'verifier':{'timeout_sec':8000},
            'verifiers':[{'name':'correctness','type':'shell','timeout_sec':6000,'weight':.5,'required':True},
                         {'name':'ux','type':'cua','timeout_sec':1800,'weight':.5,'required':True,'cua':{'model':'anthropic/claude-opus-4-7','max_turns':200,'start_url':'http://127.0.0.1:8000/'}}],
            'aggregator':{'strategy':'weighted_sum'}}
        policy=resolve_execution_contract(__import__('materialize').execution_public_task({'identity':'swe-marathon:fixture'},document),
            {'Id':'sha256:'+'a'*64,'Config':{'WorkingDir':'/app','User':'1000','Env':[]}},load_runner_contract('swe-marathon'))
        validated=adapter.scorer_policy({'identity':'swe-marathon:fixture'},document,policy,'sha256:'+'a'*64,'bridge')
        self.assertEqual(validated['effective']['timeout_sec'],7800)
        self.assertEqual([s['effective']['timeout_sec'] for s in validated['stages']],[6000,1800])
        self.assertEqual(validated['stages'][1]['raw']['cua']['max_turns'],200)
        changed=json.loads(json.dumps(policy));changed['phases']['scorer']['effective']['timeout_sec']=100
        changed['contract_sha256']=contract_digest({k:v for k,v in changed.items() if k!='contract_sha256'})
        with self.assertRaisesRegex(ValueError,'source|original|resolved'):
            adapter.scorer_policy({'identity':'swe-marathon:fixture'},document,changed,'sha256:'+'a'*64,'bridge')

    def test_scorer_options_forward_explicit_source_policy_without_agent_settings(self):
        contract={'identity':'fixture:fixture','phases':{'scorer':{'effective':{'timeout_sec':86400}}}}
        options=scorer_options({'identity':'swe-bench-verified:fixture','execution_contract':contract,'max_turns':7,'original_grader_runtime':{'ready':True}})
        self.assertEqual(options['execution_contract'],contract)
        self.assertEqual(options['original_grader_runtime'],{'ready':True})
        self.assertNotIn('max_turns',options)



if __name__ == "__main__":
    unittest.main()
