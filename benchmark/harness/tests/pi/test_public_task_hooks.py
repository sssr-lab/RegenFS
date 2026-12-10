"""Task preparation retains environment and passive, source-bound metadata."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[4] / 'benchmark/tasks'))
import public_task_hooks as hooks
import task_preparation as preparation
from verification import official_score


class PublicTaskHookTests(unittest.TestCase):
    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        directory = root / 'benchmark/harness/vm-scripts/task-hooks.d/fixture'
        directory.mkdir(parents=True)
        source = directory / 'task.sh'
        source.write_text('''agentfs_task_upstream_verify() { touch "$AGENT_WORKDIR/private-invoked"; echo PRIVATE_GOLD; }
agentfs_task_sandbox_env() { echo '{"CARGO_NET_OFFLINE":"true"}'; }
agentfs_task_goal_command_patterns() { echo make; }
agentfs_task_verifier_network() { echo none; }
agentfs_task_validate_progress() { touch "PROGRESS_MARKER"; return 9; }
agentfs_task_retry_state_summary() { touch "RETRY_MARKER"; return 9; }
'''.replace('PROGRESS_MARKER', str(root / 'progress-invoked')).replace('RETRY_MARKER', str(root / 'retry-invoked')))
        return root, source

    def contract(self, root):
        return hooks.public_contract('fixture:task', hooks_root=root / 'benchmark/harness/vm-scripts/task-hooks.d')

    def test_contract_retains_environment_and_passive_metadata_without_exporting_or_running_checkers(self):
        root, source = self.fixture()
        contract = self.contract(root)
        self.assertEqual(contract['schema_version'], 2)
        self.assertEqual(set(contract), {'schema_version', 'identity', 'hook_sha256', 'sandbox_env',
                                        'goal_command_patterns', 'verifier_network', 'scope'})
        self.assertEqual(contract['sandbox_env'], {'CARGO_NET_OFFLINE': 'true'})
        self.assertEqual(contract['goal_command_patterns'], ['make'])
        self.assertEqual(contract['hook_sha256'], hashlib.sha256(source.read_bytes()).hexdigest())
        self.assertNotIn('PRIVATE_GOLD', json.dumps(contract))
        self.assertFalse(hasattr(hooks, 'observer_command'))
        self.assertFalse(hasattr(hooks, 'parse_observation'))
        self.assertFalse((root / 'private-invoked').exists())
        self.assertFalse((root / 'progress-invoked').exists())
        self.assertFalse((root / 'retry-invoked').exists())

    def test_registered_task_environment_and_scorer_defaults_are_preserved(self):
        expected = {
            'frontier-swe:cranelift-codegen-opt': (
                {'RUSTUP_HOME': '/root/.rustup', 'CARGO_HOME': '/root/.cargo', 'CARGO_NET_OFFLINE': 'true'}, 'none'),
            'swe-marathon:rust-c-compiler': ({}, 'bridge'),
            'swe-marathon:zstd-decoder': ({}, 'none'),
            'terminal-bench:cancel-async-tasks': ({}, 'none'),
        }
        for identity, (environment, network) in expected.items():
            with self.subTest(identity=identity):
                contract = hooks.public_contract(identity)
                self.assertEqual(contract['sandbox_env'], environment)
                self.assertEqual(contract['verifier_network'], network)
                self.assertTrue(contract['goal_command_patterns'])
                self.assertNotIn('public_definitions', contract)

    def test_source_bound_resolution_rejects_mutation_foreign_identity_env_and_patterns(self):
        root, source = self.fixture()
        contract = self.contract(root)
        path = root / 'contract.json'
        path.write_text(json.dumps(contract))
        spec = dict(identity='fixture:task', environment=contract['sandbox_env'], public_task_patterns=['make'],
                    public_task_hooks=dict(artifact=str(path), sha256=hooks.digest(path)))
        with patch.object(hooks, 'ROOT', root):
            self.assertEqual(hooks.resolve(spec), contract)
            for override in (dict(identity='other:task'), dict(environment={}), dict(public_task_patterns=[])):
                with self.subTest(override=override), self.assertRaises(ValueError):
                    hooks.resolve({**spec, **override})
            source.write_text(source.read_text()+'\n# changed source\n')
            with self.assertRaisesRegex(ValueError, 'source differs'):
                hooks.resolve(spec)
        path.write_text('{}')
        with self.assertRaisesRegex(ValueError, 'artifact differs'):
            hooks.resolve(spec)
        self.assertIsNone(hooks.resolve(dict(identity='manual synthetic fixture')))

    def test_old_checker_contract_is_explicitly_rejected(self):
        root, _ = self.fixture()
        contract = dict(self.contract(root), schema_version=1, public_definitions='legacy checker')
        artifact = root / 'old-contract.json'
        artifact.write_text(json.dumps(contract))
        spec = dict(identity='fixture:task', public_task_hooks=dict(artifact=str(artifact), sha256=hooks.digest(artifact)))
        with self.assertRaisesRegex(ValueError, 'unsupported public task contract schema; prepare the task again'):
            hooks.resolve(spec)

    def test_contract_queries_keep_original_per_operation_wall_bound_and_failure(self):
        root, source = self.fixture()
        class Budget:
            def require_time(self): return .5
        original = subprocess.run
        seen = []
        def run(argv, **kwargs):
            seen.append(kwargs['timeout'])
            return original(argv,**kwargs)
        with patch.object(hooks.subprocess, 'run', side_effect=run):
            hooks.public_contract('fixture:task', hooks_root=source.parent.parent,budget=Budget())
        self.assertEqual(seen,[.5]*3)
        source.write_text("agentfs_task_sandbox_env() { echo '{}'; return 7; }\n")
        with self.assertRaises(subprocess.CalledProcessError):
            self.contract(root)

    def test_original_task_preparation_merges_registered_context_and_writes_bound_artifact(self):
        repository = Path(__file__).resolve().parents[4]
        registered = repository / 'benchmark/harness/vm-scripts/task-hooks.d'
        cases = [('fixture', 'task', {'OTHER':'kept','CARGO_NET_OFFLINE':'true'}, ['make'], 'none'),
                 ('terminal-bench', 'log-summary-date-ranges', {'OTHER':'kept','CARGO_NET_OFFLINE':'false'}, [], 'bridge')]
        for suite, task, environment, patterns, network in cases:
            with self.subTest(identity=suite+':'+task):
                root, source = self.fixture()
                if suite != 'fixture':
                    source = root / 'benchmark/harness/vm-scripts/task-hooks.d' / suite / (task+'.sh')
                    source.parent.mkdir(parents=True)
                    registered_source = registered / suite / (task+'.sh')
                    if registered_source.exists():
                        source.write_bytes(registered_source.read_bytes())
                identity = suite+':'+task
                environment_dir=root/'original-image';environment_dir.mkdir()
                public=root/'public';public.mkdir();(public/'instruction.md').write_text('entire original task')
                task_manifest=root/'task-manifest.json';task_manifest.write_text('{}')
                artifact=root/'image-artifact';artifact.mkdir()
                metadata=dict(identity=identity,environment_dir=str(environment_dir),public_dir=str(public),
                              task_manifest_path=str(task_manifest),source_version='fixed',source_artifact_sha256='a'*64,
                              declared_workdir='/app',public_execution_input=dict(identity=identity,suite=suite,document={}))
                image=dict(identity=identity,source_artifact_sha256='a'*64,context_hash='context',archive_sha256='b'*64)
                def stage(args):
                    args.baseline_root.mkdir(parents=True)
                    (args.baseline_root/'input.txt').write_text('public original')
                    return dict(image_id='sha256:'+'c'*64,workdir='/app',
                        workspace_metadata=dict(schema_version=1, image_id='sha256:'+'c'*64,
                            workdir='/app', uid=0, gid=0, mode=0o755))
                resolved=dict(phases=dict(scorer=dict(effective=dict(network=dict(mode='public')))))
                mapped=dict(declared_resources=dict(cpus=1,memory_mb=1024,storage_mb=1024),
                    resources=dict(cpus=1,memory='1024m'),network='public',services={},image_config={})
                def capture(policy,image,path):
                    path.write_text(json.dumps(dict(reference=dict(removed=True))))
                modules={'materialize':SimpleNamespace(materialize=lambda *a,**k:metadata,hash_file=hooks.digest),
                         'scoring_contract':SimpleNamespace(require_supported_scoring=lambda *a,**k:None,
                            validate_public_execution_source=lambda metadata:metadata['public_execution_input'],
                            load_runner_contract=lambda suite:{},resolve_execution_contract=lambda *a,**k:resolved)}
                components={'pi_original_image_builder':SimpleNamespace(context_hash=lambda p:'context'),
                            'pi_original_image_stager':SimpleNamespace(read_metadata=lambda p:image,stage=stage)}
                with patch.dict(sys.modules,modules),patch.object(preparation,'component',side_effect=lambda name,path:components[name]),\
                     patch.object(preparation,'resource_gate',return_value=dict(cpus=1,memory='1024m')), \
                     patch.object(preparation,'inspect_task_image',return_value=dict(Id='sha256:'+'c'*64,Config=dict(WorkingDir='/app'))), \
                     patch.object(preparation,'execution_policy',return_value=mapped), \
                     patch('temporary_state.prepare_spec', side_effect=lambda root,value,*a,**kw:value), \
                     patch.object(preparation,'capture_runtime_reference',side_effect=capture):
                    result=preparation.prepare_task(root,suite=suite,task=task,template=dict(environment={'OTHER':'kept','CARGO_NET_OFFLINE':'false'},
                        public_task_hooks=dict(artifact='/foreign',sha256='f'*64)),output=root/'prepared',image_artifact=artifact)
                # Missing log-summary registration silently selected none and
                # blocked its original apt/curl/uv bootstrap before pytest.
                # The original scorer phase is public in this source double;
                # a passive task hook cannot silently force it offline.
                network='bridge'
                self.assertEqual(result['verifier_network'],network)
                self.assertEqual(result['environment'],environment)
                self.assertEqual(result['public_task_patterns'],patterns)
                binding=result['public_task_hooks'];contract_path=Path(binding['artifact'])
                self.assertEqual(contract_path.stat().st_mode&0o777,0o600)
                self.assertEqual(hooks.digest(contract_path),binding['sha256'])
                self.assertNotIn('PRIVATE_GOLD',contract_path.read_text())
                receipt=json.loads((root/'prepared/preparation-receipt.json').read_text())
                self.assertEqual(receipt['public_task_contract'],dict(artifact='public-task-contract.json',
                    sha256=binding['sha256'],hook_sha256=hooks.digest(source)))
                with patch.object(hooks,'ROOT',root):
                    self.assertEqual(hooks.resolve(result)['identity'],identity)
                # Retain real preparation and official wrapper; Docker and
                # original-grader behavior have their own scorer tests.
                with patch('run_verifier.verify',return_value={'status':'infrastructure_error','reward':None}) as scorer:
                    score=official_score(repository,result['task_manifest'],result['workspace'],
                        result['verifier_image'],result['verifier_network'],root/'official-score')
                scorer.assert_called_once_with(str(task_manifest),result['workspace'],'sha256:'+'c'*64,
                    network,root/'official-score')
                self.assertEqual(score,{'status':'infrastructure_error','reward':None})


if __name__=='__main__':unittest.main()
