import importlib.util
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import subprocess
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE))
from swe_adapter import validate_profile, LocalImages, OwnedContainers, EvidenceBoundContainer


class SWEPublicExecutionSourceTests(unittest.TestCase):
    def prepared(self, output):
        from swe_adapter import prepare
        parquet = HERE.parent/'.cache/task-sources'/json.loads((HERE/'source-lock.json').read_text())['sources'][
            'swe-bench-verified']['artifact']['cache_filename']
        if not parquet.is_file():
            # git-ignored, absent on CI and a fresh host
            self.skipTest(parquet.name + ' not cached; `python3 benchmark/tasks/materialize.py --task '
                          'swe-bench-verified:pytest-dev__pytest-6197` downloads it (needs the locked pyarrow)')
        identity = 'swe-bench-verified:pytest-dev__pytest-6197'
        profile = json.loads((HERE/'tests/fixtures/swe-profile.json').read_text())
        def make_spec(row, **kwargs):
            self.assertEqual(row['instance_id'], 'pytest-dev__pytest-6197')
            self.assertEqual(kwargs, {'namespace': 'swebench', 'arch': 'x86_64'})
            return SimpleNamespace(eval_script='#!/bin/sh\nexit 0\n', instance_image_key='fixture-local-image')
        # Only official script generation is replaced: materialize/official_row
        # still read and hash the real locked Parquet and selected catalog row.
        with patch('swe_adapter.official_modules', return_value=({}, '/testbed', make_spec, None)):
            return prepare(identity, output, profile)

    def test_private_record_is_hash_bound_without_a_parquet_reader(self):
        import swe_adapter
        with tempfile.TemporaryDirectory() as temp, patch.dict(sys.modules, {'pyarrow': None, 'pyarrow.parquet': None}):
            path = Path(temp)/'record.json'; path.write_text('{"patch": "x"}')
            metadata = dict(private_official_record=str(path), private_official_record_sha256=swe_adapter.hash_file(path))
            self.assertEqual(swe_adapter.private_record(metadata), {'patch': 'x'})
            path.write_text('{"patch": "y"}')
            with self.assertRaises(ValueError):
                swe_adapter.private_record(metadata)

    def test_locked_swe_materialize_adapter_passes_public_execution_source(self):
        from scoring_contract import validate_public_execution_source
        with tempfile.TemporaryDirectory() as directory:
            metadata = self.prepared(Path(directory))
            self.assertEqual(set(metadata['definition_checksums']), {'problem_statement_sha256'})
            self.assertFalse((Path(metadata['public_dir'])/'problem_statement_sha256').exists())
            actual = validate_public_execution_source(metadata)
            self.assertEqual(actual, metadata['public_execution_input'])

    def test_locked_swe_source_manifest_instruction_task_and_eval_tampering_are_rejected(self):
        from materialize import hash_file
        from scoring_contract import validate_public_execution_source
        with tempfile.TemporaryDirectory() as directory:
            metadata = self.prepared(Path(directory))
            manifest = Path(metadata['task_manifest_path'])
            original_manifest = manifest.read_bytes()
            for key, value in (('source_artifact_sha256', '0'*64),
                               ('definition_checksums', {'problem_statement_sha256': '0'*64}),
                               ('instruction_sha256', '0'*64)):
                with self.subTest(metadata=key):
                    changed = dict(metadata, **{key: value})
                    manifest.write_text(json.dumps(changed))
                    with self.assertRaisesRegex(ValueError, 'source lock|catalog'):
                        validate_public_execution_source(changed)
                    manifest.write_bytes(original_manifest)
            changed = dict(metadata, declared_workdir='/forged')
            manifest.write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError, 'manifest bytes/identity'):
                validate_public_execution_source(metadata)
            manifest.write_bytes(original_manifest)
            paths = (Path(metadata['public_dir'])/'instruction.md',
                     Path(metadata['public_dir'])/'task.json', Path(metadata['private_eval_script']))
            for path in paths:
                with self.subTest(path=path.name):
                    original = path.read_bytes()
                    try:
                        path.write_bytes(b'{}\n' if path.name == 'task.json' else original+b'changed\n')
                        self.assertNotEqual(hash_file(path), hashlib.sha256(original).hexdigest())
                        with self.assertRaisesRegex(ValueError, 'instruction|metadata|evaluator'):
                            validate_public_execution_source(metadata)
                    finally:
                        path.write_bytes(original)

    def test_private_grading_record_rewrite_does_not_pass_with_recomputed_manifest_hash(self):
        from materialize import hash_file
        from swe_adapter import official_row
        with tempfile.TemporaryDirectory() as directory:
            metadata = self.prepared(Path(directory))
            record = Path(directory)/'altered-record.json'
            altered = json.loads(Path(metadata['private_official_record']).read_text())
            altered['FAIL_TO_PASS'] = '[]'; altered['PASS_TO_PASS'] = '[]'
            record.write_text(json.dumps(altered))
            # A rewritten record with a matching recomputed hash still differs from the Parquet row.
            metadata.update(private_official_record=str(record), private_official_record_sha256=hash_file(record))
            with self.assertRaisesRegex(ValueError, 'immutable official Parquet'):
                official_row(metadata)


class SWETransportTests(unittest.TestCase):
    def setUp(self):
        self.profile=json.loads((HERE/'tests/fixtures/swe-profile.json').read_text())

    def test_resource_profile_cannot_be_misrepresented_as_official(self):
        self.assertEqual(validate_profile(self.profile)['cpus'],2)
        for key,value in [('basis','official'),('memory_mb',0),('cpus',True),('network','host')]:
            changed=dict(self.profile);changed[key]=value
            with self.assertRaises(ValueError):validate_profile(changed)

    def test_nullable_resources_omit_docker_quotas_without_changing_network(self):
        profile = validate_profile(dict(basis=self.profile['basis'], network='none', agent_timeout_sec=None))
        self.assertIsNone(profile['cpus']); self.assertIsNone(profile['memory_mb']); self.assertIsNone(profile['storage_mb'])
        self.assertEqual(profile['verifier_timeout_sec'], 1800)
        observed = {}
        manager = OwnedContainers(SimpleNamespace(create=lambda **kwargs: (observed.update(kwargs) or SimpleNamespace(id='owned'))),
            'sha256:fixture', profile, 'fresh-name', '/testbed', 'a'*40)
        manager.create(image='sha256:fixture', name='fresh-name')
        self.assertEqual(observed['network_mode'], 'none')
        for key in ('nano_cpus', 'mem_limit', 'pids_limit', 'storage_opt'):
            self.assertNotIn(key, observed)
        explicit = dict(profile, cpus=3, memory_mb=8192, pids_limit=512)
        manager.profile = explicit
        manager.create(image='sha256:fixture', name='fresh-name')
        self.assertEqual(observed['nano_cpus'], 3_000_000_000)
        self.assertEqual(observed['mem_limit'], 8192*1024**2)
        self.assertEqual(observed['pids_limit'], 512)

    def test_score_transport_cannot_build_or_pull_or_change_image(self):
        images=SimpleNamespace(get=lambda identity:identity)
        transport=LocalImages(images,'sha256:fixture')
        self.assertEqual(transport.get('sha256:fixture'),'sha256:fixture')
        with self.assertRaises(ValueError):transport.get('mutable:latest')
        with self.assertRaises(ValueError):transport.pull('image')
        with self.assertRaises(ValueError):transport.build('image')

    def test_owned_container_enforces_profile_and_checks_pristine_repository(self):
        observed={};base='a'*40;tree='b'*40
        def execute(command,**kwargs):
            if command[-2:]==['rev-parse','HEAD']:
                return SimpleNamespace(exit_code=0,output=(base+'\n').encode())
            if 'rev-parse' in command:
                return SimpleNamespace(exit_code=0,output=(tree+'\n').encode())
            return SimpleNamespace(exit_code=0,output=b'')
        container=SimpleNamespace(id='owned',start=lambda:None,exec_run=execute)
        def create(**kwargs): observed.update(kwargs);return container
        manager=OwnedContainers(SimpleNamespace(create=create),'sha256:fixture',self.profile,'fresh-name','/testbed',base)
        bound=manager.create(image='sha256:fixture',name='fresh-name');bound.start()
        self.assertTrue(manager.evidence['image_source_tree_verified'])
        self.assertEqual(observed['nano_cpus'],2_000_000_000)
        self.assertEqual(observed['mem_limit'],4096*1024*1024)
        self.assertEqual(observed['network_mode'],'none')
        with self.assertRaises(ValueError):manager.create(image='other',name='fresh-name')

    def test_normalized_setup_commit_requires_exact_base_tree_and_clean_index_worktree(self):
        base='a'*40;head='c'*40;tree='b'*40
        def factory(changed_tree=False,dirty=False,dirty_index=False,missing_base=False):
            def execute(command,**kwargs):
                if command[-2:]==['rev-parse','HEAD']:
                    return SimpleNamespace(exit_code=0,output=(head+'\n').encode())
                if command[-2:]==['rev-parse','HEAD^{tree}']:
                    return SimpleNamespace(exit_code=0,output=(('d'*40 if changed_tree else tree)+'\n').encode())
                if command[-2:]==['rev-parse',base+'^{tree}']:
                    return SimpleNamespace(exit_code=1 if missing_base else 0,output=(tree+'\n').encode())
                if 'status' in command:
                    return SimpleNamespace(exit_code=0,output=b' M tracked.py\n' if dirty else b'')
                if '--cached' in command:
                    return SimpleNamespace(exit_code=1 if dirty_index else 0,output=b'')
                return SimpleNamespace(exit_code=0,output=b'')
            return SimpleNamespace(start=lambda:None,exec_run=execute)
        evidence={};EvidenceBoundContainer(factory(),'/testbed',base,evidence).start()
        self.assertTrue(evidence['image_source_tree_verified'])
        self.assertFalse(evidence['image_base_commit_identity_equal'])
        self.assertFalse(evidence['image_base_commit_verified'])
        self.assertEqual(evidence['image_expected_base_tree'],evidence['image_actual_head_tree'])
        for kwargs in ({'changed_tree':True},{'dirty':True},{'dirty_index':True},{'missing_base':True}):
            with self.subTest(kwargs=kwargs),self.assertRaisesRegex(ValueError,'source tree'):
                EvidenceBoundContainer(factory(**kwargs),'/testbed',base,{}).start()

    def test_patch_export_is_relative_to_the_canonical_head_the_agent_started_from(self):
        from swe_adapter import export_candidate_patch
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);workspace=root/'repo';workspace.mkdir()
            environment={**os.environ,'GIT_CONFIG_GLOBAL':'/dev/null','GIT_CONFIG_NOSYSTEM':'1'}
            def git(*args):
                return subprocess.check_output(['git','-C',str(workspace),'-c','user.name=Fixture','-c','user.email=fixture@example.invalid',*args],
                                               env=environment,stderr=subprocess.DEVNULL)
            git('init');(workspace/'pyproject.toml').write_text('requires = ["setuptools"]\n');(workspace/'fix.py').write_text('bug\n')
            git('add','.');git('commit','-qm','base');base=git('rev-parse','HEAD').decode().strip()
            # The official image build pins setuptools in its SWE-bench setup commit.
            (workspace/'pyproject.toml').write_text('requires = ["setuptools==68.0.0"]\n');git('commit','-qam','SWE-bench')
            setup=git('rev-parse','HEAD').decode().strip()
            (workspace/'fix.py').write_text('fixed\n')
            with patch('swe_adapter.official_row',return_value={'base_commit':base}):
                result=export_candidate_patch({'public_source_baseline':{'canonical_head':setup}},workspace,root/'candidate.diff')
            text=(root/'candidate.diff').read_text()
            self.assertIn('fix.py',text);self.assertNotIn('pyproject.toml',text)
            self.assertEqual(result['canonical_head'],setup)

    def test_isolated_full_patch_export_includes_new_files_without_executing_candidate_filters(self):
        from swe_adapter import export_candidate_patch
        from materialize import hash_file
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);workspace=root/'repo';workspace.mkdir()
            environment={**os.environ,'GIT_CONFIG_GLOBAL':'/dev/null','GIT_CONFIG_NOSYSTEM':'1'}
            def git(*args):
                return subprocess.check_output(['git','-C',str(workspace),*args],env=environment,stderr=subprocess.DEVNULL)
            git('init');(workspace/'old.txt').write_text('before\n');git('add','old.txt')
            git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-m','base')
            base=git('rev-parse','HEAD').decode().strip()
            (workspace/'old.txt').write_text('after\n');(workspace/'old.txt').chmod(0o755)
            (workspace/'new.txt').write_text('new source\n');(workspace/'new.txt').chmod(0o755)
            (workspace/'.gitattributes').write_text('new.txt filter=attack\n')
            sentinel=root/'filter-executed'
            git('config','filter.attack.clean','touch '+str(sentinel)+'; cat')
            index_before=hash_file(workspace/'.git/index')
            objects_before={str(path.relative_to(workspace)):hash_file(path) for path in (workspace/'.git/objects').rglob('*') if path.is_file()}
            with patch('swe_adapter.official_row',return_value={'base_commit':base}):
                result=export_candidate_patch({},workspace,root/'candidate.diff')
                self.assertIn('new.txt',(root/'candidate.diff').read_text())
                self.assertIn('old.txt',(root/'candidate.diff').read_text())
                self.assertIn('old mode 100644',(root/'candidate.diff').read_text())
                self.assertIn('new mode 100755',(root/'candidate.diff').read_text())
                self.assertIn('new file mode 100755',(root/'candidate.diff').read_text())
                self.assertFalse(sentinel.exists())
                self.assertFalse(result['source_workspace_modified'])
                with self.assertRaisesRegex(ValueError,'size cap'):
                    export_candidate_patch({},workspace,root/'oversize.diff',max_patch_bytes=1)
            self.assertEqual(index_before,hash_file(workspace/'.git/index'))
            self.assertEqual(objects_before,{str(path.relative_to(workspace)):hash_file(path) for path in (workspace/'.git/objects').rglob('*') if path.is_file()})

    def test_native_root_exclusions_are_literal_and_preserve_nested_project_files(self):
        from swe_adapter import export_candidate_patch
        from methods.branchfs import BranchFS
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); workspace=root/'repo'; workspace.mkdir()
            def git(*args):
                return subprocess.check_output(['git','-C',str(workspace),*args],stderr=subprocess.DEVNULL)
            git('init');(workspace/'tracked').write_text('base\n');git('add','.')
            git('-c','user.name=Fixture','-c','user.email=f@example.invalid','commit','-m','base')
            base=git('rev-parse','HEAD').decode().strip()
            for name in ('@history/view', '.branchfs_ctl', 'nested/@project/source'):
                path=workspace/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text('native' if not name.startswith('nested') else 'project\n')
            driver=BranchFS.__new__(BranchFS);driver.workspace=workspace
            excluded=driver.submission_root_excludes()
            self.assertEqual(excluded,['.branchfs_ctl','@history'])
            with patch('swe_adapter.official_row',return_value={'base_commit':base}):
                result=export_candidate_patch({},workspace,root/'candidate.diff',native_root_excludes=excluded)
                clean=root/'clean';git('clone','--no-hardlinks',str(workspace),str(clean))
                subprocess.run(['git','-C',str(clean),'apply',str(root/'candidate.diff')],check=True)
                self.assertEqual((clean/'nested/@project/source').read_text(),'project\n')
                self.assertFalse((clean/'@history').exists());self.assertFalse((clean/'.branchfs_ctl').exists())
                self.assertEqual(result['excluded_native_roots'],excluded)
                plain=export_candidate_patch({},workspace,root/'plain.diff')
                self.assertIn('@history/view',(root/'plain.diff').read_text())
                self.assertEqual(plain['excluded_native_roots'],[])
                for bad in (['@*'],['nested/@project'],['.git'],['..'],['@history','@history']):
                    with self.subTest(bad=bad),self.assertRaises(ValueError):
                        export_candidate_patch({},workspace,root/'bad.diff',native_root_excludes=bad)
                git('add','@history/view');git('-c','user.name=Fixture','-c','user.email=f@example.invalid','commit','-m','pinned')
                pinned=git('rev-parse','HEAD').decode().strip()
                with patch('swe_adapter.official_row',return_value={'base_commit':pinned}),self.assertRaisesRegex(ValueError,'pinned project'):
                    export_candidate_patch({},workspace,root/'pinned.diff',native_root_excludes=excluded)

    def managed_layout(self, root, *, common=False):
        from materialize import hash_file
        state = dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state', workdir='/testbed',
                     environment={'HOME': '/root', 'XDG_CACHE_HOME': '/root/.cache'},
                     roots=[dict(path='/root', relative='.agentsfs-state/home')],
                     temporary_aliases={'/tmp': '.agentsfs-tmp/tmp', '/var/tmp': '.agentsfs-tmp/var-tmp'})
        profile=dict(id='workspace-home-alias-v1',backing_root='.agentsfs-state')
        if common:
            install=dict(schema_version=1,paths=['/usr/local'])
            profile['install_roots']=install;state['install_roots']=install
            state['roots'].append(dict(path='/usr/local',relative='.agentsfs-state/install-0'))
            state['managed_paths']={'/root':'.agentsfs-state/home','/usr/local':'.agentsfs-state/install-0'}
        receipt = root / 'profile.json'
        receipt.write_text(json.dumps(dict(task_state=state, scoring_image_id='sha256:'+'a'*64,
            base_execution_contract_preserved=True, rootfs_provenance={'complete_base_prefix_verified': True},
            sandbox={'workdir': '/testbed', 'task_state': state,
                     'task_state_profile':profile,
                     'temporary_state_profile':dict(id='workspace-temp-alias-v1',backing_root='.agentsfs-tmp',base_image_id='sha256:'+'a'*64)})))
        return dict(base_image_id='sha256:'+'a'*64, task_state=state,
                    preparation_receipt={'path': str(receipt), 'sha256': hash_file(receipt)})

    def test_common_install_exclusion_requires_exact_sealed_prefix_and_slot(self):
        from materialize import hash_file
        from swe_adapter import submission_contract
        for change in ('prefix','slot','managed','missing','extra','version','duplicate','undeclared'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                layout=self.managed_layout(Path(directory),common=True)
                state=layout['task_state'];path=Path(layout['preparation_receipt']['path'])
                receipt=json.loads(path.read_text());profile=receipt['sandbox']['task_state_profile']
                if change=='prefix':
                    profile['install_roots']['paths']=['/usr/local/bin'];state['install_roots']['paths']=['/usr/local/bin']
                elif change=='slot':state['roots'][-1]['relative']='.agentsfs-state/install-1'
                elif change=='managed':state['managed_paths']['/usr/local']='.agentsfs-state/install-1'
                elif change=='missing':state['roots'].pop()
                elif change=='extra':state['roots'].append(dict(path='/usr/bin',relative='.agentsfs-state/install-1'))
                elif change=='version':profile['install_roots']['schema_version']=True;state['install_roots']['schema_version']=True
                elif change=='duplicate':state['roots'].append(dict(state['roots'][-1]))
                else:profile.pop('install_roots')
                receipt['task_state']=state;receipt['sandbox']['task_state']=state
                path.write_text(json.dumps(receipt));layout['preparation_receipt']['sha256']=hash_file(path)
                with self.assertRaises(ValueError):
                    submission_contract({'declared_workdir':'/testbed'},layout)

    def test_source_bound_projection_keeps_project_names_binary_and_deletions_without_mutation(self):
        from swe_adapter import export_candidate_patch
        from materialize import hash_file
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); workspace=root/'repo'; workspace.mkdir()
            environment={**os.environ,'GIT_CONFIG_GLOBAL':'/dev/null','GIT_CONFIG_NOSYSTEM':'1'}
            def git(*args):
                return subprocess.check_output(['git','-C',str(workspace),*args],env=environment,stderr=subprocess.DEVNULL)
            git('init')
            for name in ('tracked.txt', 'deleted.txt', 'cache/project.txt', '.agentsfs-state/project.txt', '.agentsfs-tmp/project.txt'):
                path=workspace/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text('base\n')
            git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-m','base')
            base=git('rev-parse','HEAD').decode().strip()
            (workspace/'tracked.txt').write_text('changed\n');(workspace/'deleted.txt').unlink()
            (workspace/'cache/project.txt').write_text('legitimate cache project\n')
            (workspace/'.agentsfs-state/project.txt').write_text('legitimate state project\n')
            (workspace/'.agentsfs-tmp/project.txt').write_text('legitimate temp project\n')
            (workspace/'new.bin').write_bytes(b'\x00binary\xffnew')
            (workspace/'.agentsfs-state/new.py').write_text('legitimate new project source\n')
            for name in ('.agentsfs-state/home/.cache/token', '.agentsfs-tmp/tmp/runtime', '.agentsfs-tmp/var-tmp/runtime', '.agentsfs-state/install-0/bin/new-tool', '.agentsfs-state/install-0/lib/python3.13/new.py'):
                path=workspace/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text('managed payload\n')
            layout=self.managed_layout(root,common=True)
            before={str(path.relative_to(workspace)): hash_file(path) for path in workspace.rglob('*') if path.is_file()}
            with patch('swe_adapter.official_row',return_value={'base_commit':base}):
                exported=export_candidate_patch({'declared_workdir':'/testbed'},workspace,root/'candidate.diff',submission_layout=layout)
            patch_text=(root/'candidate.diff').read_text()
            self.assertNotIn('managed payload',patch_text)
            for name in ('tracked.txt','deleted.txt','new.bin','cache/project.txt','.agentsfs-state/project.txt','.agentsfs-state/new.py','.agentsfs-tmp/project.txt'):
                self.assertIn(name,patch_text)
            self.assertIn('GIT binary patch',patch_text)
            self.assertEqual(before,{str(path.relative_to(workspace)):hash_file(path) for path in workspace.rglob('*') if path.is_file()})
            # Applying the candidate to a clean base tests the actual submission,
            # including new binary and deleted paths, rather than path regexes.
            clean=root/'clean';git('clone','--no-hardlinks',str(workspace),str(clean))
            subprocess.run(['git','-C',str(clean),'apply','--binary',str(root/'candidate.diff')],check=True)
            self.assertEqual((clean/'new.bin').read_bytes(),b'\x00binary\xffnew')
            self.assertFalse((clean/'deleted.txt').exists())
            self.assertEqual((clean/'.agentsfs-state/new.py').read_text(),'legitimate new project source\n')
            self.assertFalse((clean/'.agentsfs-state/install-0').exists())
            self.assertIn('.agentsfs-state/install-0',exported['excluded_managed_roots'])
            self.assertFalse((clean/'.agentsfs-state/home').exists())
            self.assertFalse((clean/'.agentsfs-tmp/tmp').exists())
            self.assertFalse(exported['source_workspace_modified'])

    def test_submission_exclusions_require_sealed_receipt_and_cannot_hide_pinned_project_paths(self):
        from swe_adapter import export_candidate_patch
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); workspace=root/'repo';workspace.mkdir()
            def git(*args):
                return subprocess.check_output(['git','-C',str(workspace),*args],stderr=subprocess.DEVNULL)
            git('init');path=workspace/'.agentsfs-state/home/project.py';path.parent.mkdir(parents=True);path.write_text('source\n')
            git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-m','base')
            base=git('rev-parse','HEAD').decode().strip();layout=self.managed_layout(root)
            with patch('swe_adapter.official_row',return_value={'base_commit':base}):
                with self.assertRaisesRegex(ValueError,'pinned project'):
                    export_candidate_patch({'declared_workdir':'/testbed'},workspace,root/'candidate.diff',submission_layout=layout)
                layout['task_state']['roots'][0]['relative']='source'
                with self.assertRaisesRegex(ValueError,'receipt'):
                    export_candidate_patch({'declared_workdir':'/testbed'},workspace,root/'candidate.diff',submission_layout=layout)

    def test_submission_receipt_cannot_be_candidate_controlled_or_rebound_to_another_task(self):
        from materialize import hash_file
        from swe_adapter import export_candidate_patch, submission_contract
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);workspace=root/'repo';workspace.mkdir();layout=self.managed_layout(root)
            manifest=root/'task.json';metadata={'identity':'swe-bench-verified:fixture','declared_workdir':'/testbed'}
            manifest.write_text(json.dumps(metadata));layout.update(task_identity=metadata['identity'],
                task_manifest={'path':str(manifest),'sha256':hash_file(manifest)})
            submission_contract(metadata,layout,image_id=layout['base_image_id'])
            with self.assertRaisesRegex(ValueError,'receipt'):
                submission_contract(metadata,dict(layout,task_identity='swe-bench-verified:other'))
            with self.assertRaisesRegex(ValueError,'receipt'):
                submission_contract(metadata,layout,image_id='sha256:'+'f'*64)
            # Even otherwise valid bytes cannot acquire host preparation authority
            # by being placed into an agent writable path.
            candidate_receipt=workspace/'profile.json';candidate_receipt.write_bytes(Path(layout['preparation_receipt']['path']).read_bytes())
            layout['preparation_receipt']={'path':str(candidate_receipt),'sha256':hash_file(candidate_receipt)}
            with patch('swe_adapter.official_row',return_value={'base_commit':'b'*40}):
                with self.assertRaisesRegex(ValueError,'outside measured workspace'):
                    export_candidate_patch(metadata,workspace,root/'candidate.diff',submission_layout=layout)

    def test_verify_workspace_accepts_prepared_layout_preserves_zero_and_never_mounts_managed_state(self):
        from swe_adapter import verify_workspace
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);workspace=root/'repo';workspace.mkdir();output=root/'output';output.mkdir()
            manifest=root/'manifest.json';manifest.write_text(json.dumps(dict(declared_workdir='/testbed',
                experimental_resource_profile=self.profile, private_eval_script_sha256='evalhash')))
            layout=self.managed_layout(root)
            def exported(metadata, workspace, destination, **options):
                self.assertEqual(options['submission_layout'],layout);destination.write_text('candidate')
                return {'path':str(destination)}
            def original_score(*args, **options):
                self.assertEqual(options['public_environment'],{'HOME':'/root'})
                self.assertEqual(options['public_layout'],layout)
                return {'status':'failed','reward':0,'source_workspace_mounted':False}
            with patch('swe_adapter.export_candidate_patch',side_effect=exported),patch('swe_adapter.score',side_effect=original_score):
                result=verify_workspace(manifest,workspace,layout['base_image_id'],output,'none',
                    public_layout=layout,public_environment={'HOME':'/root'})
            self.assertEqual(result['reward'],0);self.assertEqual(result['status'],'failed')
            self.assertFalse(result['source_workspace_mounted'])

    def test_public_dispatch_resources_and_grader_helpers_use_explicit_ours_profile(self):
        from scoring_contract import resources_for_scoring,grader_identity
        metadata={'identity':'swe-bench-verified:fixture','experimental_resource_profile':self.profile,'private_eval_script_sha256':'private-eval-hash'}
        with patch('scoring_contract.validate_swe_dispatch'):
            self.assertEqual(resources_for_scoring(metadata),{'cpus':2,'memory_mb':4096,'storage_mb':16384})
            self.assertEqual(grader_identity(metadata),'private-eval-hash')

    def test_existing_verifier_interface_dispatches_swe_before_harbor_app_assumption(self):
        from run_verifier import verify
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'manifest.json'
            path.write_text(json.dumps({'identity':'swe-bench-verified:fixture'}))
            with patch('run_verifier.verify_swe_dispatch',return_value={'status':'failed','reward':0}) as dispatch:
                result=verify(path,'/testbed-copy','image','none',Path(directory)/'out')
                self.assertEqual(result['reward'],0)
                dispatch.assert_called_once()

    def test_official_scoring_without_resource_caps_uses_original_cli_timeout(self):
        self.profile = dict(basis=self.profile['basis'], network=self.profile['network'],
            cpus=None, memory_mb=None, storage_mb=None, agent_timeout_sec=None)
        self.test_official_scoring_keeps_original_run_instance_test_record_and_independent_timeout()

    def test_official_scoring_keeps_original_run_instance_test_record_and_independent_timeout(self):
        from dataclasses import dataclass
        import hashlib
        from types import ModuleType
        from swe_adapter import score, LOCK_PATH
        from materialize import hash_file
        @dataclass
        class Spec:
            instance_id: str
            eval_script: str
            def get_instance_container_name(self, run_id):
                return 'swe-fixture-' + run_id
        class NotFound(Exception):
            pass
        for resolved, cleanup_mode in ((True,'removed'),(False,'removed'),(True,'present'),(False,'present'),(False,'error')):
            cleanup_ok=cleanup_mode=='removed'
            with self.subTest(resolved=resolved), tempfile.TemporaryDirectory() as directory:
                root=Path(directory);private=root/'private';private.mkdir()
                (private/'gold.json').write_text('private-gold-must-stay-private')
                layout=self.managed_layout(root)
                manifest=root/'manifest.json';script='original official eval\n';base='b'*40;tree='c'*40
                metadata=dict(identity='swe-bench-verified:fixture',experimental_resource_profile=self.profile,
                    declared_workdir='/testbed',private_verifier_dir=str(private),
                    private_eval_script_sha256=hashlib.sha256(script.encode()).hexdigest(),swe_harness_lock_sha256=hash_file(LOCK_PATH))
                manifest.write_text(json.dumps(metadata));layout.update(task_identity=metadata['identity'],
                    task_manifest={'path':str(manifest),'sha256':hash_file(manifest)})
                candidate=root/'candidate.diff';candidate.write_text('candidate-patch-only')
                observed={}
                def execute(command, **options):
                    if command[-2:]==['rev-parse','HEAD']:
                        return SimpleNamespace(exit_code=0,output=(base+'\n').encode())
                    if 'rev-parse' in command:
                        return SimpleNamespace(exit_code=0,output=(tree+'\n').encode())
                    return SimpleNamespace(exit_code=0,output=b'')
                container=SimpleNamespace(id='owned-container',start=lambda:None,exec_run=execute)
                def create(**options):
                    observed['container']=options;return container
                def absent(identifier):
                    if cleanup_ok: raise NotFound(identifier)
                    if cleanup_mode=='error':raise RuntimeError('cleanup inspection failed')
                    return container
                image=SimpleNamespace(id=layout['base_image_id'],attrs={'Config':{'Env':['PATH=/usr/bin:/bin']}})
                client=SimpleNamespace(images=SimpleNamespace(get=lambda identity:image),
                    containers=SimpleNamespace(create=create,get=absent),api=object())
                row=dict(instance_id='fixture',base_commit=base,test_patch='private test patch',
                    FAIL_TO_PASS=['private-test'],PASS_TO_PASS=['private-regression'])
                def make_spec(record, **options):
                    self.assertEqual(record, row)
                    self.assertEqual(options, {'namespace':'swebench','arch':'x86_64'})
                    return Spec('fixture',script)
                def original(bound,prediction,rm_image,force_rebuild,owned,run_id,**options):
                    observed['timeout']=options['timeout'];observed['prediction']=prediction
                    self.assertFalse(rm_image);self.assertFalse(force_rebuild)
                    owned.containers.create(image=bound.instance_image_key,name=bound.get_instance_container_name(run_id),
                                            environment={'ORIGINAL_FLAG':'preserved'}).start()
                    report=Path.cwd()/'logs/run_evaluation'/run_id/'agentsfs-candidate'/'fixture'/'report.json'
                    report.parent.mkdir(parents=True);report.write_text(json.dumps({'fixture':{'resolved':resolved,'tests_status':{'original':True}}}))
                    return {'completed':True,'resolved':resolved}
                module=ModuleType('swebench.harness.run_evaluation');module.run_instance=original
                docker=ModuleType('docker');docker.errors=SimpleNamespace(NotFound=NotFound)
                with patch('swe_adapter.official_row',return_value=row), \
                     patch('swe_adapter.official_modules',return_value=({},'/testbed',make_spec,Spec)), \
                     patch.dict(sys.modules,{'swebench.harness.run_evaluation':module,'docker':docker}), \
                     patch.dict(os.environ,{'OPENAI_API_KEY':'host-secret'}):
                    result=score(manifest,candidate,image.id,root/'score',client=client,
                                 public_layout=layout,public_environment={'HOME':'/root'})
                self.assertEqual(result['reward'],1 if resolved else 0)
                self.assertTrue(result['qualified'])
                self.assertEqual(result['grader_execution'],'completed')
                self.assertEqual(result['container_removed'],cleanup_ok)
                self.assertEqual(result['status'],'passed' if resolved else 'failed')
                self.assertEqual(observed['timeout'],validate_profile(self.profile)['verifier_timeout_sec'])
                self.assertEqual(observed['prediction']['model_patch'],'candidate-patch-only')
                self.assertEqual(observed['container']['environment'],{'ORIGINAL_FLAG':'preserved','HOME':'/root'})
                self.assertNotIn('volumes',observed['container']);self.assertNotIn('mounts',observed['container'])
                self.assertFalse(result['source_workspace_mounted']);self.assertEqual(result['container_removed'],cleanup_ok)
                self.assertEqual((private/'gold.json').read_text(),'private-gold-must-stay-private')

    def test_scorer_environment_rejects_credentials_and_arbitrary_path_even_with_valid_layout(self):
        from swe_adapter import scoring_environment
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);layout=self.managed_layout(root)
            metadata={'declared_workdir':'/testbed'}
            image=SimpleNamespace(id=layout['base_image_id'],attrs={'Config':{'Env':['PATH=/usr/bin:/bin']}})
            for declared in ({'OPENAI_API_KEY':'private'},{'HOME':'/host/home'},{'PATH':'/attacker/bin'}):
                with self.subTest(declared=declared),self.assertRaisesRegex(ValueError,'sealed public'):
                    scoring_environment(metadata,layout,declared,image)
            self.assertEqual(scoring_environment(metadata,layout,{'HOME':'/root'},image),{'HOME':'/root'})
            from materialize import hash_file
            receipt_path=Path(layout['preparation_receipt']['path']);receipt=json.loads(receipt_path.read_text())
            receipt['workspace_bin']={'relative':'.local/bin','original_path':'/usr/bin:/bin',
                                      'path':'/usr/bin:/bin:/testbed/.local/bin','executable_seeded':False}
            receipt_path.write_text(json.dumps(receipt));layout['preparation_receipt']['sha256']=hash_file(receipt_path)
            self.assertEqual(scoring_environment(metadata,layout,{'PATH':'/usr/bin:/bin:/testbed/.local/bin'},image),
                             {'PATH':'/usr/bin:/bin:/testbed/.local/bin'})
            with self.assertRaisesRegex(ValueError,'sealed public'):
                scoring_environment(metadata,layout,{'PATH':'/testbed/.local/bin:/usr/bin:/bin'},image)

    def test_swe_dispatch_resolves_unspecified_scorer_timeout_before_outer_guard(self):
        self.profile = dict(basis=self.profile['basis'], network='none', agent_timeout_sec=None)
        self.test_swe_dispatch_transfers_sealed_layout_without_leaking_host_credentials()

    def test_swe_dispatch_transfers_sealed_layout_without_leaking_host_credentials(self):
        from verification import official_score
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);manifest=root/'manifest.json';workspace=root/'workspace';workspace.mkdir()
            metadata={'identity':'swe-bench-verified:fixture','experimental_resource_profile':self.profile,'scorer_python':sys.executable}
            manifest.write_text(json.dumps(metadata));layout=self.managed_layout(root);observed={}
            runtime={'python':sys.executable,'manifest_sha256':'locked-runtime'}
            process=SimpleNamespace(returncode=1)
            def spawn(argv, **options):
                observed.update(argv=argv, options=options)
                for flag, value in (('--public-layout',layout),('--public-environment',{'HOME':'/root'}),('--native-root-excludes',['@main','.branchfs_ctl'])):
                    index=argv.index(flag);self.assertEqual(json.loads(Path(argv[index+1]).read_text()),value)
                result=root/'out'/'verify-fixture';result.mkdir()
                (result/'result.json').write_text(json.dumps(dict(identity=metadata['identity'],status='failed',reward=0,container_removed=True)))
                process.communicate=lambda **kw: (observed.update(timeout=kw['timeout']) or 'original unresolved',None)
                return process
            with patch('run_verifier.require_supported_scoring'),patch('run_verifier.grader_identity',return_value='hash'), \
                 patch('run_verifier.checked',return_value=json.dumps([{'Id':layout['base_image_id']}])), \
                 patch('run_verifier.subprocess.Popen',side_effect=spawn), \
                 patch('original_graders._runtime_script',return_value=SimpleNamespace(inspect=lambda *args:runtime)), \
                 patch.dict(os.environ,{'OPENAI_API_KEY':'private-host-secret'}):
                result=official_score(HERE.parents[1],manifest,workspace,layout['base_image_id'],'none',root/'out',
                              public_layout=layout,public_environment={'HOME':'/root'},original_grader_runtime=runtime,
                              native_root_excludes=['@main','.branchfs_ctl'])
            self.assertEqual(result['reward'],0);self.assertEqual(result['status'],'failed')
            self.assertNotIn('OPENAI_API_KEY',observed['options']['env'])
            self.assertFalse(observed['options']['start_new_session'])
            self.assertEqual(observed['timeout'], validate_profile(self.profile)['verifier_timeout_sec'] + 180)

    def test_inner_dispatch_timeout_kills_adapter_pid_and_never_returns_green(self):
        from run_verifier import verify_swe_dispatch
        with tempfile.TemporaryDirectory() as directory:
            parent=Path(directory)/'results';manifest=Path(directory)/'manifest.json'
            metadata={'identity':'swe-bench-verified:fixture','experimental_resource_profile':self.profile,'scorer_python':sys.executable}
            manifest.write_text(json.dumps(metadata));observed={}
            runtime={'python':sys.executable,'manifest_sha256':'locked-runtime'}
            fake=SimpleNamespace(returncode=-9,kill=unittest.mock.Mock())
            fake.communicate=unittest.mock.Mock(side_effect=[subprocess.TimeoutExpired('adapter',1),('stopped',None)])
            def spawn(argv,**kwargs):
                observed.update(kwargs);root=parent/'verify-fixture';root.mkdir()
                (root/'result.json').write_text(json.dumps({'identity':metadata['identity'],'status':'passed','reward':1,
                                                           'container_removed':False,'container_name':'owned',
                                                           'image_id':'sha256:'+'a'*64,'ownership_labels':{'agentsfs.scorer':'swe-official','agentsfs.scoring_container':'owned'}}))
                return fake
            with patch('run_verifier.require_supported_scoring'),patch('run_verifier.grader_identity',return_value='evalsha'), \
                 patch('run_verifier.checked',return_value=json.dumps([{'Id':'sha256:'+'a'*64}])), \
                 patch('run_verifier.subprocess.Popen',side_effect=spawn),patch('run_verifier.cleanup_swe_record',return_value=True), \
                 patch('run_verifier.os.killpg') as kill_group, \
                 patch('original_graders._runtime_script',return_value=SimpleNamespace(inspect=lambda *args:runtime)):
                result=verify_swe_dispatch(manifest,'/repo','image','none',parent,original_grader_runtime=runtime)
            self.assertFalse(observed['start_new_session'])
            fake.kill.assert_called_once();kill_group.assert_not_called()
            self.assertEqual(result['status'],'infrastructure_error')
            self.assertIsNone(result['reward']);self.assertTrue(result['timed_out']);self.assertTrue(result['container_removed'])

    def test_swe_cleanup_requires_exact_image_and_labels(self):
        from run_verifier import cleanup_swe_record
        record={'container_name':'fresh','image_id':'sha256:fixture','ownership_labels':{'agentsfs.scorer':'swe-official','agentsfs.scoring_container':'fresh'}}
        wrong={'Id':'foreign','Image':'sha256:other','Config':{'Labels':record['ownership_labels']}}
        with patch('run_verifier.checked',side_effect=['foreign',json.dumps([wrong])]) as commands:
            with self.assertRaisesRegex(ValueError,'retained'):cleanup_swe_record(record)
            self.assertEqual(commands.call_count,2)



@unittest.skipUnless(importlib.util.find_spec('swebench') and importlib.util.find_spec('pyarrow'), 'isolated pinned SWE/pyarrow environment required')
class OfficialSWETests(unittest.TestCase):
    def test_real_official_grader_requires_both_f2p_and_p2p(self):
        from swe_adapter import official_modules
        official_modules()  # Verify all 73 official Python files before import/use.
        from swebench.harness.grading import get_eval_report
        from swebench.harness.constants import START_TEST_OUTPUT,END_TEST_OUTPUT
        spec=SimpleNamespace(instance_id='fixture',repo='pytest-dev/pytest',version='5.2',
                             FAIL_TO_PASS=['tests/test_x.py::test_fixed'],PASS_TO_PASS=['tests/test_x.py::test_kept'])
        prediction={'instance_id':'fixture','model_name_or_path':'fixture','model_patch':'synthetic candidate'}
        with tempfile.TemporaryDirectory() as directory:
            log=Path(directory)/'output.txt'
            def grade(rows):
                log.write_text(START_TEST_OUTPUT+'\n'+rows+'\n'+END_TEST_OUTPUT+'\n')
                return get_eval_report(spec,prediction,log,True)['fixture']['resolved']
            self.assertTrue(grade('PASSED tests/test_x.py::test_fixed\nPASSED tests/test_x.py::test_kept'))
            self.assertFalse(grade('PASSED tests/test_x.py::test_fixed\nFAILED tests/test_x.py::test_kept'))
            self.assertFalse(grade('FAILED tests/test_x.py::test_fixed\nPASSED tests/test_x.py::test_kept'))
            self.assertFalse(grade('no test results'))


if __name__=='__main__':unittest.main()
