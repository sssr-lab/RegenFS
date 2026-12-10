"""Generic SWE preparation: real Git semantic checks, no Docker or network."""
import copy
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import swe_preparation as swe

ROOT = Path(__file__).resolve().parents[4]
PROFILE = dict(basis='our_explicit_experiment_profile_not_official_task_requirement', cpus=2,
               memory_mb=4096, storage_mb=2048, agent_timeout_sec=300, verifier_timeout_sec=900, network='none')
# The locked SWE Verified Parquet is a git-ignored private cache (absent on CI).
SWE_PARQUET = ROOT / 'benchmark/.cache/task-sources' / json.loads((ROOT / 'benchmark/tasks/source-lock.json').read_text())[
    'sources']['swe-bench-verified']['artifact']['cache_filename']
needs_swe_parquet = unittest.skipUnless(SWE_PARQUET.is_file(), SWE_PARQUET.name + ' not cached; `python3 benchmark/tasks/'
    'materialize.py --task swe-bench-verified:pytest-dev__pytest-6197` downloads it (needs the locked pyarrow)')


def git(path, *args):
    return subprocess.check_output(['git', '-C', str(path), *args], text=True,
        env={**os.environ, 'GIT_CONFIG_NOSYSTEM':'1', 'GIT_CONFIG_GLOBAL':os.devnull}).strip()


class SWEContainerCommandTests(unittest.TestCase):
    def test_owned_cleanup_reads_docker29_absence(self):
        missing = lambda argv, **kwargs: SimpleNamespace(returncode=1, stdout='', stderr='error: no such object: owned\n')
        self.assertEqual(swe.common.cleanup_owned_container('owned', {}, run=missing), dict(absent=True, removed=False))

    def official_command(self):
        lock=json.loads((ROOT/'benchmark/tasks/swe-harness-lock.json').read_text())
        relative='swebench/harness/docker_build.py'
        path=ROOT/'configs/pi/evaluation/public-contract-source/swe-docker_build.py.txt'
        raw=path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),lock['package_python_sha256'][relative])
        tree=ast.parse(raw);function=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='build_container')
        calls=[node for node in ast.walk(function) if isinstance(node,ast.Call) and
            isinstance(node.func,ast.Attribute) and ast.unparse(node.func)=='client.containers.create']
        self.assertEqual(len(calls),1)
        keywords={item.arg:item.value for item in calls[0].keywords}
        self.assertNotIn('entrypoint',keywords)
        self.assertTrue(ast.literal_eval(keywords['detach']))
        return shlex.split(ast.literal_eval(keywords['command']))

    def test_runner_command_is_the_hash_verified_official_build_container_command(self):
        sys.path.insert(0,str(ROOT/'benchmark/tasks'))
        from execution_contract import load_runner_contract,resolve_execution_contract
        runner=load_runner_contract('swe-bench-verified')
        expected=self.official_command()
        snapshot='configs/pi/evaluation/public-contract-source/swe-docker_build.py.txt'
        self.assertEqual(next(item['sha256'] for item in runner['source_snapshots'] if item['path']==snapshot),
            hashlib.sha256((ROOT/snapshot).read_bytes()).hexdigest())
        import importlib.util
        binding=importlib.util.spec_from_file_location('swe_command_bundle',ROOT/'scripts/pi-runtime-bundle.py')
        bundle=importlib.util.module_from_spec(binding);binding.loader.exec_module(bundle)
        self.assertIn(ROOT/snapshot,bundle.source_files(ROOT))
        self.assertTrue(bundle._overlay_allowed(snapshot))
        self.assertEqual(expected,['tail','-f','/dev/null'])
        self.assertEqual(runner['semantics']['command'],expected)
        image=dict(Id='sha256:'+'a'*64,Config=dict(WorkingDir='/testbed/',Cmd=['/bin/bash'],Entrypoint=None))
        contract=resolve_execution_contract(dict(identity='swe-bench-verified:pytest-dev__pytest-6197',
            suite='swe-bench-verified',document={},source={}),image,runner,profile=PROFILE)
        for phase in ('agent','scorer'):
            self.assertEqual(contract['phases'][phase]['effective']['command'],expected)
        self.assertEqual(contract['image']['config']['Cmd'],['/bin/bash'])

    def test_scorer_timeout_matches_locked_official_cli_instead_of_agent_budget(self):
        from execution_contract import load_runner_contract
        runner = load_runner_contract('swe-bench-verified')
        relative = 'swebench/harness/run_evaluation.py'
        source = ROOT/'configs/pi/evaluation/public-contract-source/swe-run_evaluation.py.txt'
        lock = json.loads((ROOT/'benchmark/tasks/swe-harness-lock.json').read_text())
        self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), lock['package_python_sha256'][relative])
        calls = [node for node in ast.walk(ast.parse(source.read_bytes())) if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute) and node.func.attr == 'add_argument'
            and any(isinstance(arg, ast.Constant) and arg.value == '--timeout' for arg in node.args)]
        self.assertEqual(len(calls), 1)
        default = next(row.value for row in calls[0].keywords if row.arg == 'default')
        self.assertEqual(runner['defaults']['scorer_timeout_sec'], ast.literal_eval(default))
        self.assertIsNone(runner['defaults']['agent_timeout_sec'])

    @needs_swe_parquet
    def test_actual_source_policy_reaches_container_create_and_retains_running_guard(self, profile=None):
        profile = swe.validate_execution_profile(PROFILE if profile is None else profile)
        sys.path.insert(0,str(ROOT/'benchmark/tasks'))
        from swe_adapter import prepare
        from scoring_contract import validate_public_execution_source,load_runner_contract,resolve_execution_contract
        from methods.container_worker import ContainerWorker
        from events import EventLog
        image=dict(Id='sha256:503678cac345e4e967acfc3ac6e6bec391290714059aaebf174f99394500156b',
            Config=dict(WorkingDir='/testbed/',User='',Env=['PATH=/usr/bin:/bin'],Cmd=['/bin/bash'],Entrypoint=None))
        expected=self.official_command();commands=[];actual={}
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            generated=SimpleNamespace(eval_script='#!/bin/sh\nexit 0\n',instance_image_key='fixture-official-reference')
            with patch('swe_adapter.official_modules',return_value=({},'/testbed',lambda *a,**k:generated,None)):
                metadata=prepare('swe-bench-verified:pytest-dev__pytest-6197',root/'original',profile)
            contract=resolve_execution_contract(validate_public_execution_source(metadata),image,
                load_runner_contract('swe-bench-verified'),profile=profile)
            spec=dict(task_manifest=metadata['task_manifest_path'],execution_contract=contract,image=image['Id'],workdir='/testbed')
            policy=swe.common.execution_policy(spec,image)
            def command(worker,argv,**kwargs):
                commands.append(argv)
                if argv[:3]==['docker','image','inspect']:return SimpleNamespace(stdout=json.dumps([image]))
                if argv[:2]==['docker','create']:
                    # Docker reports each --ulimit name=soft:hard it was given as HostConfig.Ulimits.
                    ulimits=[dict(Name=name,Hard=int(hard),Soft=int(soft)) for flag,value in zip(argv,argv[1:]) if flag=='--ulimit'
                             for name,_,limits in [value.partition('=')] for soft,hard in [limits.split(':')]]
                    actual.update(Image=image['Id'],State={'Running':argv[-len(expected):]==expected},
                        Config=dict(User=policy['user'],WorkingDir=policy['workdir'],Entrypoint=policy['entrypoint'],
                            Cmd=argv[argv.index(image['Id'])+1:] or image['Config']['Cmd'],Env=['PATH=/usr/bin:/bin']),
                        HostConfig=dict(NetworkMode='none',ReadonlyRootfs=True,NanoCpus=int(policy['resources'].get('cpus',0)*1_000_000_000),
                            Memory=int((profile.get('memory_mb') or 0)*1024**2),Privileged=False,Ulimits=ulimits or None),Mounts=[])
                    return SimpleNamespace(stdout='f'*64)
                if argv[:2]==['docker','inspect']:return SimpleNamespace(stdout=json.dumps([actual]))
                return SimpleNamespace(stdout='')
            with patch.object(ContainerWorker,'command',command):
                worker=ContainerWorker(ROOT,dict(artifact_dir='/owned/runtime',worker_command=['/owned/node/bin/node']),
                    root/'worker',image['Id'],dict(cwd='/testbed',model={}),EventLog(root/'events.jsonl',dict(runId='fixture')),
                    [],{},execution_policy=policy)
                create=next(argv for argv in commands if argv[:2]==['docker','create'])
                self.assertEqual(create[-4:],[image['Id'],*expected])
                self.assertNotIn('--entrypoint',create)
                if not policy['resources']:
                    for flag in ('--cpus','--memory','--pids-limit'):
                        self.assertNotIn(flag,create)
                self.assertEqual(worker.execution_receipt['actual']['config']['Cmd'],expected)
                self.assertFalse(worker.execution_receipt['formal_qualified'])
                actual['State']['Running']=False
                with self.assertRaisesRegex(RuntimeError,'running identity drift'):worker.validate_execution()
                worker.created=False


    @needs_swe_parquet
    def test_unlimited_source_policy_omits_task_quotas_at_container_create(self):
        self.test_actual_source_policy_reaches_container_create_and_retains_running_guard(
            dict(basis=PROFILE['basis'], network=PROFILE['network'], agent_timeout_sec=None))


class SWERootMetadataTests(unittest.TestCase):
    def test_whole_workdir_root_survives_nocp_and_temporary_creation_under_private_parent(self):
        from workspace_metadata import root_metadata
        from audited_runner import method_driver
        from temporary_state import helpers
        image=dict(Id='sha256:'+'a'*64)
        owner=(1234,2345) if os.geteuid()==0 else (os.getuid(),os.getgid())
        with tempfile.TemporaryDirectory() as temporary:
            parent=Path(temporary);parent.chmod(0o700);destination=parent/'source';calls=[]
            def run(argv,**kwargs):
                calls.append(argv)
                if argv[1]=='cp':
                    target=Path(argv[-1])
                    if argv[2:4]==['-a','c'*64+':/testbed']:
                        target=target/'testbed';target.mkdir()
                        if os.geteuid()==0:os.chown(target,*owner)
                        target.chmod(0o777)
                    child=target/'private-payload';child.write_text('public image input');child.chmod(0o600)
                    if os.geteuid()==0:os.chown(child,*owner)
                return subprocess.CompletedProcess(argv,0,stdout='c'*64 if argv[1]=='create' else '',stderr='')
            with patch.object(swe.subprocess,'run',side_effect=run),\
                 patch.object(swe.common,'cleanup_owned_container',return_value={'removed':True}):
                swe.collect_public_workdir(image,destination)
            attributes=dict(uid=owner[0],gid=owner[1],mode=0o777)
            self.assertEqual(root_metadata(destination),attributes)
            self.assertNotEqual(owner,(0,0),'test exercises numeric owner preservation, not a nonroot agent')
            copy=next(argv for argv in calls if argv[1]=='cp')
            self.assertEqual(copy[:4],['docker','cp','-a','c'*64+':/testbed'])
            binding=dict(schema_version=1,image_id=image['Id'],workdir='/testbed',**attributes)
            trial=parent/'trial';trial.mkdir(mode=0o700)
            _,workspace,_,_,_,_,_=method_driver(ROOT,trial,dict(system='nocp',workspace=str(destination),
                workdir='/testbed',workspace_metadata=binding),{},None)
            self.assertEqual(root_metadata(workspace),attributes)
            profile=dict(workdir='/testbed',workspace_metadata=binding,
                temporary_state_profile=dict(id='workspace-temp-alias-v1',backing_root='.agentsfs-tmp',base_image_id=image['Id']))
            helpers(ROOT).prepare_temporary_workspace(workspace,profile)
            self.assertEqual(root_metadata(workspace),attributes)
            self.assertEqual((workspace/'.agentsfs-tmp').stat().st_mode & 0o7777,0o755)
            self.assertEqual((workspace/'.agentsfs-tmp/tmp').stat().st_mode & 0o7777,0o1777)
            self.assertEqual((workspace/'private-payload').stat().st_mode & 0o7777,0o600)
            self.assertEqual(parent.stat().st_mode & 0o7777,0o700)
            self.assertEqual(trial.stat().st_mode & 0o7777,0o700)


class SWEWorkdirProjectionTests(unittest.TestCase):
    def test_original_testbed_equivalence_is_narrow_and_raw_image_stays_bound(self):
        sys.path.insert(0,str(ROOT/'benchmark/tasks'))
        from execution_contract import load_runner_contract, resolve_execution_contract
        public=dict(identity='swe-bench-verified:pytest-dev__pytest-6197',suite='swe-bench-verified',document={},source={})
        runner=load_runner_contract(public['suite'])
        for workdir in ('/testbed','/testbed/','/testbed///','/testbed/.','/other',''):
            with self.subTest(workdir=workdir):
                image=dict(Id='sha256:'+'a'*64,Config={'WorkingDir':workdir})
                contract=resolve_execution_contract(public,image,runner,profile=PROFILE)
                expected='/testbed' if workdir.rstrip('/')=='/testbed' else workdir or '/'
                for phase in ('agent','scorer'):
                    self.assertEqual(contract['phases'][phase]['effective']['workdir'],expected)
                self.assertEqual(contract['image']['config']['WorkingDir'],workdir)
                self.assertEqual(image['Config']['WorkingDir'],workdir)
        public.update(identity='terminal-bench:fixture',suite='terminal-bench')
        image=dict(Id='sha256:'+'a'*64,Config={'WorkingDir':'/testbed/'})
        contract=resolve_execution_contract(public,image,load_runner_contract(public['suite']))
        self.assertEqual(contract['phases']['agent']['effective']['workdir'],'/testbed/')

    @needs_swe_parquet
    def test_actual_locked_swe_preparation_reaches_policy_and_publishes_spec(self):
        sys.path.insert(0,str(ROOT/'benchmark/tasks'))
        from swe_adapter import prepare
        from materialize import hash_file
        task='pytest-dev__pytest-6197'
        image=dict(Id='sha256:503678cac345e4e967acfc3ac6e6bec391290714059aaebf174f99394500156b',
            Os='linux',Architecture='amd64',Config=dict(WorkingDir='/testbed/',User='',Env=['PATH=/usr/bin:/bin'],Cmd=['/bin/bash']))
        profile=dict(PROFILE,storage_mb=16384,agent_timeout_sec=900)
        runtime=dict(ready=True,suite='swe-bench-verified',python=sys.executable,manifest_sha256='a'*64)
        def original(root,identity,destination,profile,**kwargs):
            spec=SimpleNamespace(eval_script='#!/bin/sh\nexit 0\n',instance_image_key='fixture-official-reference')
            with patch('swe_adapter.official_modules',return_value=({},'/testbed',lambda *a,**k:spec,None)):
                return prepare(identity,destination,profile),runtime
        def collect(actual,destination):
            destination.mkdir();destination.chmod(0o777)
            (destination/'public-source.py').write_text('public source fixture\n');return {'passed':True}
        def security(policy,identity,path):
            self.assertEqual(policy['workdir'],'/testbed');self.assertEqual(identity,image['Id'])
            value={'identity':{'uid':0,'gid':0}};path.write_text(json.dumps(value));return value
        def managed(root,spec,destination,**kwargs):
            # Docker-derived image preparation is outside this source/policy test.
            swe.common.execution_policy(spec,image)
            spec=copy.deepcopy(spec);spec['temporary_image_receipt']={'path':'fixture','sha256':'c'*64};return spec
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary)/'prepared'
            with patch('runtime_setup.inspect_original_graders',return_value={'swe-bench-verified':runtime}),\
                 patch.object(swe,'verified_interpreter',return_value=(sys.executable,runtime)),\
                 patch.object(swe,'prepare_original_metadata',side_effect=original),\
                 patch.object(swe,'inspect_image',return_value=image),\
                 patch.object(swe,'collect_public_workdir',side_effect=collect),\
                 patch.object(swe,'canonicalize_public_source',return_value={'source_tree_verified':True}),\
                 patch.object(swe.common,'capture_runtime_reference',side_effect=security),\
                 patch.object(swe.common.os,'cpu_count',return_value=2),\
                 patch.object(swe.common.os,'sysconf',side_effect=lambda key:4096 if key=='SC_PAGE_SIZE' else 4*1024**2),\
                 patch.object(swe.common.shutil,'disk_usage',return_value=SimpleNamespace(free=32*1024**3)),\
                 patch('temporary_state.prepare_spec',side_effect=managed):
                spec=swe.prepare_swe_task(ROOT,suite='swe-bench-verified',task=task,
                    template={'system':'nocp','wall_seconds':900,'execution_profile':profile},output=output,setup=True,offline=True)
            mapped=swe.common.execution_policy(spec,image)
            self.assertEqual(mapped['workdir'],'/testbed');self.assertEqual(mapped['user'],'0')
            self.assertEqual(mapped['resources'],{'cpus':2,'memory':'4096m'})
            self.assertEqual(mapped['network'],'no-network');self.assertEqual(mapped['timeout_sec'],900)
            self.assertEqual(mapped['environment'],{'PATH':'/usr/bin:/bin'})
            self.assertEqual(spec['execution_contract']['image']['config']['WorkingDir'],'/testbed/')
            self.assertEqual(spec['workspace_metadata'],dict(schema_version=1,image_id=image['Id'],
                workdir='/testbed',uid=os.getuid(),gid=os.getgid(),mode=0o777))
            self.assertFalse([item for item in spec['execution_contract']['unsupported'] if item.get('phase') in (None,'agent')])
            self.assertEqual(json.loads((output/'spec.json').read_text()),spec)
            receipt=json.loads((output/'preparation-receipt.json').read_text())
            self.assertEqual(receipt['original_instruction_sha256'],hash_file(spec['task_document']))
            self.assertFalse(receipt['formal_qualified'])
            self.assertEqual(receipt['workspace_metadata'],spec['workspace_metadata'])
            with self.assertRaisesRegex(ValueError,'WORKDIR.*binding|effective WORKDIR'):
                swe.common.execution_policy(dict(spec,workdir='/forged'),image)
            changed=copy.deepcopy(image);changed['Config']['WorkingDir']='/testbed'
            with self.assertRaisesRegex(ValueError,'CONFIG.*WorkingDir'):
                swe.common.execution_policy(spec,changed)


class SWEPreparationTests(unittest.TestCase):
    def setUp(self):
        receipt=dict(ready=True,suite='swe-bench-verified',python=sys.executable,manifest_sha256='a'*64)
        guard=patch('runtime_setup.inspect_original_graders',return_value={'swe-bench-verified':receipt})
        guard.start();self.addCleanup(guard.stop)

    def repository(self, path):
        path.mkdir(); git(path, 'init', '-q')
        git(path, 'config', 'user.name', 'Preparation Test'); git(path, 'config', 'user.email', 'test@example.invalid')
        (path / 'source.py').write_text('original = True\n')
        git(path, 'add', '.'); git(path, 'commit', '-qm', 'base')
        return git(path, 'rev-parse', 'HEAD')

    def test_canonicalize_owned_copy_allows_clean_official_setup_commit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); donor = root / 'donor'; base = self.repository(donor)
            git(donor, 'commit', '--allow-empty', '-qm', 'official setup')
            donor_head = git(donor, 'rev-parse', 'HEAD'); original_index = (donor / '.git/index').read_bytes()
            owned = root / 'owned'; shutil.copytree(donor, owned)
            evidence = swe.canonicalize_public_source(owned, base)
            self.assertNotEqual(donor_head, base)
            self.assertEqual(git(owned, 'rev-parse', 'HEAD'), base)
            self.assertEqual(git(donor, 'rev-parse', 'HEAD'), donor_head)
            self.assertEqual((donor / '.git/index').read_bytes(), original_index)
            self.assertTrue(evidence['source_tree_verified']); self.assertFalse(evidence['original_head_equal'])
            self.assertEqual(evidence['canonical_head'], base)
            self.assertEqual(git(owned, 'status', '--porcelain=v1', '--untracked-files=all'), '')

    def test_official_setup_commit_with_edits_becomes_the_canonical_head_off_gold_and_test_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'owned'; base = self.repository(source)
            # Like the official build: one pre-install edit plus chmod -R on the sources.
            (source / 'pyproject.toml').write_text('requires = ["setuptools==68.0.0"]\n'); (source / 'source.py').chmod(0o755)
            git(source, 'add', '.')
            git(source, '-c', 'user.name=SWE-bench', '-c', 'user.email=setup@swebench.com', 'commit', '-qm', 'SWE-bench')
            setup = git(source, 'rev-parse', 'HEAD')
            with self.assertRaisesRegex(ValueError, 'gold or test path'):
                swe.canonicalize_public_source(source, base, protected_paths={'pyproject.toml'})
            # A mode-only change on a gold path carries no content.
            evidence = swe.canonicalize_public_source(source, base, protected_paths={'source.py'})
            self.assertEqual((evidence['canonical_head'], git(source, 'rev-parse', 'HEAD')), (setup, setup))
            self.assertEqual(evidence['official_setup_commit'],
                             dict(commit=setup, content_changed_paths=['pyproject.toml'], mode_only_changes=1))
            self.assertEqual(git(source, 'status', '--porcelain=v1', '--untracked-files=all'), '')

    def test_patch_paths_name_old_and_new_paths(self):
        diff = 'diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\ndiff --git a/old.py b/new.py\nrename from old.py\n'
        self.assertEqual(swe.patch_paths(diff), {'x.py', 'old.py', 'new.py'})

    def test_wrong_tree_dirty_index_worktree_and_untracked_payload_rejected(self):
        for state in ('wrong-tree', 'index', 'worktree', 'untracked'):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as temporary:
                source = Path(temporary) / 'owned'; base = self.repository(source)
                if state in ('wrong-tree', 'index', 'worktree'):
                    (source / 'source.py').write_text('changed = True\n')
                    if state != 'worktree':git(source, 'add', '.')
                    if state == 'wrong-tree':git(source, 'commit', '-qm', 'wrong tree')
                elif state == 'untracked':(source / 'official-record.json').write_text('private gold')
                with self.assertRaisesRegex(ValueError, 'tree|clean|untracked'):
                    swe.canonicalize_public_source(source, base)



    def test_inherited_index_flags_cannot_hide_modified_tracked_bytes_or_modes(self):
        for flag in ('--assume-unchanged', '--skip-worktree'):
            for mutation in ('bytes', 'mode'):
                with self.subTest(flag=flag, mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                    root=Path(temporary); donor=root/'donor'; base=self.repository(donor)
                    git(donor,'update-index',flag,'source.py')
                    if mutation == 'bytes':(donor/'source.py').write_text('modified = True\n')
                    else:(donor/'source.py').chmod(0o755)
                    before=(donor/'.git/index').read_bytes(); owned=root/'owned';shutil.copytree(donor,owned)
                    with self.assertRaisesRegex(ValueError,'tracked|tree|clean'):
                        swe.canonicalize_public_source(owned,base)
                    self.assertEqual((donor/'.git/index').read_bytes(),before)
                    self.assertEqual(git(donor,'rev-parse','HEAD'),base)

    def test_clean_inherited_index_flags_removed_from_final_owned_index(self):
        for flag in ('--assume-unchanged','--skip-worktree'):
            with self.subTest(flag=flag),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);donor=root/'donor';base=self.repository(donor)
                git(donor,'update-index',flag,'source.py');before=(donor/'.git/index').read_bytes()
                owned=root/'owned';shutil.copytree(donor,owned)
                swe.canonicalize_public_source(owned,base)
                self.assertEqual(git(owned,'ls-files','-v'),'H source.py')
                (owned/'source.py').write_text('later candidate change\n')
                self.assertIn('source.py',git(owned,'status','--porcelain=v1'))
                self.assertEqual((donor/'.git/index').read_bytes(),before)

    def test_loose_and_packed_replacement_refs_cannot_redefine_pinned_base(self):
        for packed in (False,True):
            with self.subTest(packed=packed),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);donor=root/'donor';base=self.repository(donor)
                (donor/'source.py').write_text('replacement = True\n');git(donor,'add','.')
                git(donor,'commit','-qm','different source');replacement=git(donor,'rev-parse','HEAD')
                git(donor,'replace',base,replacement)
                if packed:git(donor,'pack-refs','--all','--prune')
                self.assertEqual(git(donor,'--no-replace-objects','show',base+':source.py'),'original = True')
                owned=root/'owned';shutil.copytree(donor,owned)
                with self.assertRaisesRegex(ValueError,'replacement|replace|tree'):
                    swe.canonicalize_public_source(owned,base)
                self.assertEqual(git(donor,'replace','-l'),base)
                self.assertEqual((donor/'source.py').read_text(),'replacement = True\n')
                self.assertEqual(git(donor,'--no-replace-objects','rev-parse',base+'^{tree}'),
                                 git(owned,'--no-replace-objects','rev-parse',base+'^{tree}'))

    def test_checkout_conversion_from_pinned_attributes_accepted_and_recorded(self):
        # astropy-7671 checks out astropy.0.3.windows.cfg with eol=crlf.
        for change in (None, 'bytes', 'info-attributes'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                source = Path(temporary) / 'owned'; self.repository(source)
                (source / '.gitattributes').write_text('windows.cfg eol=crlf\n')
                (source / 'windows.cfg').write_text('[section]\nkey = value\n')
                git(source, 'add', '.'); git(source, 'commit', '-qm', 'crlf data')
                base = git(source, 'rev-parse', 'HEAD')
                (source / 'windows.cfg').unlink(); git(source, 'checkout', '--', 'windows.cfg')
                self.assertEqual((source / 'windows.cfg').read_bytes(), b'[section]\r\nkey = value\r\n')
                if change is None:
                    evidence = swe.canonicalize_public_source(source, base)
                    self.assertEqual(evidence['checkout_converted_paths'], ['windows.cfg'])
                    self.assertEqual(git(source, 'status', '--porcelain=v1', '--untracked-files=all'), '')
                    continue
                if change == 'bytes':
                    # Same text after clean conversion, but not what checkout produces.
                    (source / 'windows.cfg').write_bytes(b'[section]\r\nkey = value\n')
                else:
                    (source / '.git/info/attributes').write_text('windows.cfg eol=crlf\n')
                with self.assertRaisesRegex(ValueError, 'tracked bytes differ|not clean'):
                    swe.canonicalize_public_source(source, base)

    def submodule_repository(self, root):
        helper = root / 'helper'; self.repository(helper)
        (helper / 'helper.py').write_text('helper = 1\n'); git(helper, 'add', '.'); git(helper, 'commit', '-qm', 'helper')
        source = root / 'owned'; self.repository(source)
        git(source, '-c', 'protocol.file.allow=always', 'submodule', '--quiet', 'add', str(helper), 'astropy_helpers')
        git(source, 'commit', '-qm', 'add helpers')
        return source, git(source, 'rev-parse', 'HEAD'), git(helper, 'rev-parse', 'HEAD')

    def test_initialized_submodule_verified_and_kept_initialized(self):
        # astropy-7671 carries astropy_helpers as an initialized submodule.
        for change in (None, 'moved', 'hidden-bytes', 'external'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                source, base, helper = self.submodule_repository(Path(temporary))
                module = source / 'astropy_helpers'; metadata = source / '.git/modules/astropy_helpers'
                if change is None:
                    marker = Path(temporary) / 'executed'
                    git(module, 'config', 'core.fsmonitor', 'touch ' + str(marker))
                    evidence = swe.canonicalize_public_source(source, base)
                    self.assertFalse(marker.exists())
                    self.assertEqual(evidence['submodules'], [dict(path='astropy_helpers', commit=helper)])
                    self.assertEqual(evidence['raw_tracked_bytes_and_modes_verified'], 4)
                    # The leading space is the initialized, up-to-date status ah_bootstrap reads.
                    status = subprocess.check_output(['git', '-C', str(source), 'submodule', 'status'], text=True,
                        env={**os.environ, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull})
                    self.assertTrue(status.startswith(' ' + helper + ' astropy_helpers'), status)
                    self.assertIn('submodule.astropy_helpers.url=', git(source, 'config', '--list'))
                    self.assertEqual([line for line in git(module, 'config', '--list').splitlines() if 'fsmonitor' in line], [])
                    self.assertEqual(git(source, 'status', '--porcelain=v1', '--untracked-files=all'), '')
                    continue
                if change == 'moved':
                    git(module, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '--allow-empty', '-qm', 'moved')
                elif change == 'hidden-bytes':
                    (module / 'helper.py').write_text('helper = 2\n')
                    git(module, 'update-index', '--assume-unchanged', 'helper.py')
                else:
                    (metadata / 'objects/info/alternates').write_text(str(Path(temporary) / 'helper/.git/objects') + '\n')
                with self.assertRaisesRegex(ValueError, 'not clean|differs from its gitlink|tracked bytes differ|external'):
                    swe.canonicalize_public_source(source, base)

    def test_inherited_grafts_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            source=Path(temporary)/'owned';base=self.repository(source)
            (source/'.git/info/grafts').write_text(base+'\n')
            with self.assertRaisesRegex(ValueError,'graft'):
                swe.canonicalize_public_source(source,base)

    def test_ignored_original_image_payload_preserved_and_bound(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'owned'; self.repository(source)
            (source / '.gitignore').write_text('cache/\n'); git(source, 'add', '.'); git(source, 'commit', '-qm', 'public ignore')
            base = git(source, 'rev-parse', 'HEAD'); (source / 'cache').mkdir()
            payload = source / 'cache/public-input'; payload.write_bytes(b'original image input')
            result = swe.canonicalize_public_source(source, base)
            self.assertEqual(payload.read_bytes(), b'original image input')
            self.assertEqual(result['ignored_public_image_files'], [dict(path='cache/public-input', sha256=swe.digest(payload), bytes=20)])

    def test_repository_config_commands_are_not_executed(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'owned'; base = self.repository(source)
            (source / '.gitattributes').write_text('source.py filter=untrusted\n')
            git(source, 'add', '.gitattributes'); git(source, 'commit', '-qm', 'public attributes')
            base=git(source,'rev-parse','HEAD')
            marker = Path(temporary) / 'executed'
            git(source, 'config', 'filter.untrusted.clean', 'touch ' + str(marker))
            git(source, 'config', 'core.fsmonitor', 'touch ' + str(marker))
            git(source, 'config', 'include.path', str(Path(temporary) / 'untrusted-config'))
            swe.canonicalize_public_source(source, base)
            self.assertFalse(marker.exists())

    def test_collector_copies_only_workdir_and_uses_owned_cleanup(self):
        image = dict(Id='sha256:'+'a'*64)
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / 'source'
            calls=[]
            def run(argv, **kwargs):
                calls.append(argv)
                if argv[1]=='cp':(Path(argv[-1])/'testbed').mkdir()
                return subprocess.CompletedProcess(argv, 0, stdout='c'*64 if argv[1]=='create' else '', stderr='')
            with patch.object(swe.subprocess, 'run', side_effect=run), patch.object(swe.common, 'cleanup_owned_container', return_value={'removed':True}) as clean:
                swe.collect_public_workdir(image, destination)
            copy=next(call for call in calls if call[1]=='cp')
            self.assertEqual(copy[:4],['docker','cp','-a','c'*64+':/testbed'])
            self.assertEqual(Path(copy[4]).parent,destination.parent)
            self.assertIn('--network', calls[0]); self.assertIn('none', calls[0])
            self.assertEqual(clean.call_args.kwargs['container_id'], 'c'*64)
            self.assertFalse((destination/'official-record.json').exists())

    def test_dedicated_manifest_exists_before_validation_and_missing_runtime_is_early(self):
        task='pytest-dev__pytest-6197'
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary)/'preparation'
            metadata=dict(identity='swe-bench-verified:'+task)
            def prepare(root, identity, original, profile, **kwargs):
                original.mkdir(); manifest=original/'materialized-task.json'
                metadata['task_manifest_path']=str(manifest); manifest.write_text(json.dumps(metadata))
                return metadata, {'release':'v4.1.0'}
            def validate(actual, **kwargs):
                self.assertEqual(json.loads(Path(actual['task_manifest_path']).read_text()),actual)
                raise ValueError('validation reached after dedicated preparation')
            sys.path.insert(0,str(ROOT/'benchmark/tasks'))
            with patch.object(swe,'verified_interpreter',return_value=(sys.executable,{})), patch.object(swe,'prepare_original_metadata',side_effect=prepare), patch('scoring_contract.require_supported_scoring',side_effect=validate):
                with self.assertRaisesRegex(ValueError,'validation reached'):
                    swe.prepare_swe_task(ROOT,suite='swe-bench-verified',task=task,template={'execution_profile':PROFILE},output=output)
            self.assertEqual(list(output.glob('original/*')), [output/'original/materialized-task.json'])
        with tempfile.TemporaryDirectory() as temporary, patch.object(swe,'verified_interpreter',side_effect=RuntimeError('missing runtime')), patch.object(swe,'prepare_original_metadata') as prepare:
            output=Path(temporary)/'missing'
            with self.assertRaisesRegex(RuntimeError,'missing runtime'):
                swe.prepare_swe_task(ROOT,suite='swe-bench-verified',task=task,template={'execution_profile':PROFILE},output=output,setup=True)
            self.assertFalse(output.exists());prepare.assert_not_called()

    def test_missing_base_object_and_external_git_metadata_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'owned'; base = self.repository(source)
            with self.assertRaisesRegex(ValueError, 'base object'):swe.canonicalize_public_source(source, 'f' * 40)
            (source / '.git/objects/info/alternates').write_text('/foreign/objects\n')
            with self.assertRaisesRegex(ValueError, 'external'):swe.canonicalize_public_source(source, base)


    def test_shared_preparation_preserves_budgets_and_private_partition(self):
        task='pytest-dev__pytest-6197'; identity='swe-bench-verified:'+task
        image=dict(Id='sha256:'+'a'*64,Os='linux',Architecture='amd64',Config={'WorkingDir':'/testbed'})
        with tempfile.TemporaryDirectory() as temporary:
            temporary=Path(temporary); donor=temporary/'donor'; base=self.repository(donor)
            output=temporary/'prepared'; observed=[]
            def original(root, identity, destination, profile, **kwargs):
                destination.mkdir(); public=destination/'public'; public.mkdir(); private=destination/'private';private.mkdir(mode=0o700)
                (public/'instruction.md').write_text('original task');(private/'official-record.json').write_text('private gold/test data')
                metadata=dict(identity=identity,public_dir=str(public),private_verifier_dir=str(private),
                    source_version='pinned',source_artifact_sha256='b'*64,official_image_reference='official/example:latest',
                    task_manifest_path=str(destination/'materialized-task.json'),execution_gates=['local_immutable_image_and_base_commit_not_validated'])
                Path(metadata['task_manifest_path']).write_text(json.dumps(metadata));return metadata,{'release':'v4.1.0'}
            def collect(actual,destination):shutil.copytree(donor,destination);return {'passed':True}
            def validate(metadata):
                self.assertEqual(json.loads(Path(metadata['task_manifest_path']).read_text()),metadata)
                observed.append(metadata.get('runtime_status'));return {'identity':identity}
            contract={'phases':{'agent':{'effective':{'timeout_sec':300}},'scorer':{'effective':{'timeout_sec':900}}}}
            mapped={'declared_resources':{'cpus':2,'memory_mb':4096,'storage_mb':2048},'resources':{'cpus':2,'memory':'4096m'}}
            def managed(root,spec,destination,*,setup):
                self.assertTrue(setup);spec=copy.deepcopy(spec);spec['temporary_image_receipt']={'path':'sealed/profile.json','sha256':'c'*64};return spec
            template={'execution_profile':PROFILE,'max_turns':77,'wall_seconds':111,'verifier':{'timeout':180}}
            sys.path.insert(0,str(ROOT/'benchmark/tasks'))
            with patch.object(swe,'verified_interpreter',return_value=(sys.executable,{})), patch.object(swe,'prepare_original_metadata',side_effect=original), patch.object(swe,'selected_task',return_value={'base_commit':base}), patch.object(swe,'local_original_image',return_value=(image,{'image_id':image['Id']})) as image_source, patch.object(swe,'collect_public_workdir',side_effect=collect), patch('scoring_contract.require_supported_scoring'), patch('scoring_contract.validate_public_execution_source',side_effect=validate), patch('scoring_contract.load_runner_contract',return_value={}), patch('scoring_contract.resolve_execution_contract',return_value=contract), patch.object(swe.common,'execution_policy',return_value=mapped), patch.object(swe.common,'resource_gate',return_value=mapped['resources']), patch.object(swe.common,'capture_runtime_reference',side_effect=lambda policy,image,path: path.write_text('{}') or {}), patch.object(swe.common,'execution_capability_rows',return_value=[]), patch.object(swe.common,'public_contract',return_value=None), patch('temporary_state.prepare_spec',side_effect=managed), patch('swe_adapter.private_record',return_value={'patch':'','test_patch':''}):
                spec=swe.prepare_swe_task(ROOT,suite='swe-bench-verified',task=task,template=template,output=output,setup=True,offline=True)
            self.assertTrue(image_source.call_args.kwargs['offline'])
            self.assertTrue(image_source.call_args.kwargs['setup'])
            self.assertEqual(spec['max_turns'],77);self.assertEqual(spec['wall_seconds'],111)
            self.assertEqual(spec['verifier'],{'timeout':180});self.assertEqual(spec['execution_contract'],contract)
            self.assertEqual(spec['verifier_image'],image['Id']);self.assertEqual(spec['workdir'],'/testbed')
            self.assertEqual(observed,[None,'prepared_original_components_native_unqualified'])
            self.assertFalse((output/'source/official-record.json').exists())
            self.assertFalse((output/'source/private').exists())
            self.assertEqual(git(output/'source','rev-parse','HEAD'),base)
            receipt=json.loads((output/'preparation-receipt.json').read_text())
            self.assertFalse(receipt['formal_qualified']);self.assertTrue((output/'spec.json').is_file())
            self.assertEqual(receipt['original_grader_runtime'],spec['original_grader_runtime'])
            self.assertNotIn('workspace',template)



    def test_common_dispatch_rejects_dangling_output_before_runtime_setup(self):
        import task_preparation as preparation
        with tempfile.TemporaryDirectory() as temporary,patch('runtime_setup.prepare_original_graders') as runtime,patch.object(swe,'prepare_swe_task') as helper:
            output=Path(temporary)/'linked';output.symlink_to(Path(temporary)/'absent')
            with self.assertRaises(FileExistsError):
                preparation.prepare_task(ROOT,suite='swe-bench-verified',task='pytest-dev__pytest-6197',template={'execution_profile':PROFILE},output=output,setup=True)
            runtime.assert_not_called();helper.assert_not_called()

    def test_common_dispatch_resolves_receipt_before_dedicated_helper_not_generic_materialize(self):
        import task_preparation as preparation
        receipt=dict(ready=True,suite='swe-bench-verified',python='/owned/venv/bin/python',manifest_sha256='a'*64)
        with tempfile.TemporaryDirectory() as temporary,patch('runtime_setup.prepare_original_graders',return_value={'swe-bench-verified':receipt}) as runtime,patch.object(swe,'prepare_swe_task',return_value={'original_grader_runtime':receipt}) as helper,patch('materialize.materialize') as generic:
            output=Path(temporary)/'prepared'
            result=preparation.prepare_task(ROOT,suite='swe-bench-verified',task='pytest-dev__pytest-6197',template={'execution_profile':PROFILE},output=output,image_artifact=None,setup=True,swe_scorer_python=Path('/owned/venv/bin/python'))
            generic.assert_not_called();runtime.assert_called_once_with(ROOT,['swe-bench-verified'],offline=False,swe_donor_python=Path('/owned/venv/bin/python'))
            self.assertEqual(helper.call_args.kwargs['scorer_python'],receipt['python'])
            self.assertEqual(helper.call_args.kwargs['template']['original_grader_runtime'],receipt)
            self.assertEqual(result['original_grader_runtime'],receipt)

    def test_swe_runtime_inspection_preserves_frozen_receipt_and_rejects_env_override(self):
        from task_preparation import bind_original_grader_runtime
        receipt=dict(ready=True,suite='swe-bench-verified',python='/owned/venv/bin/python',manifest_sha256='a'*64)
        with patch.dict(os.environ,{},clear=True),patch('runtime_setup.inspect_original_graders',return_value={'swe-bench-verified':receipt}) as inspect,patch('runtime_setup.prepare_original_graders') as prepare:
            spec={'identity':'swe-bench-verified:example'};bind_original_grader_runtime(ROOT,spec)
            self.assertEqual(spec['original_grader_runtime'],receipt);prepare.assert_not_called()
            frozen={**spec,'evaluation':{'spec_sha256':'b'*64}};bind_original_grader_runtime(ROOT,frozen,setup=True)
            prepare.assert_not_called()
            with self.assertRaisesRegex(ValueError,'frozen.*grader runtime'):
                bind_original_grader_runtime(ROOT,{'identity':spec['identity'],'evaluation':frozen['evaluation']},setup=True)
            with self.assertRaisesRegex(ValueError,'frozen.*grader runtime'):
                bind_original_grader_runtime(ROOT,{**frozen,'original_grader_runtime':{**receipt,'manifest_sha256':'c'*64}},setup=True)
            with patch.dict(os.environ,{'AGENTFS_SWE_SCORER_PYTHON':'/foreign/python'}):
                with self.assertRaisesRegex(ValueError,'SWE_SCORER_PYTHON.*receipt'):
                    bind_original_grader_runtime(ROOT,spec)
            with patch.dict(os.environ,{'AGENTFS_SWE_SCORER_PYTHON':receipt['python']}):
                bind_original_grader_runtime(ROOT,spec)


    def test_direct_helper_rejects_unbound_runtime_or_foreign_interpreter_before_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary)/'prepared'
            with patch('runtime_setup.inspect_original_graders',side_effect=ValueError('SWE receipt absent')),patch.object(swe,'verified_interpreter') as interpreter:
                with self.assertRaisesRegex(ValueError,'receipt absent'):
                    swe.prepare_swe_task(ROOT,suite='swe-bench-verified',task='pytest-dev__pytest-6197',template={'execution_profile':PROFILE},output=output,setup=True)
                interpreter.assert_not_called();self.assertFalse(output.exists())
            with patch.object(swe,'verified_interpreter') as interpreter:
                with self.assertRaisesRegex(ValueError,'interpreter differs.*receipt'):
                    swe.prepare_swe_task(ROOT,suite='swe-bench-verified',task='pytest-dev__pytest-6197',template={'execution_profile':PROFILE},output=output,scorer_python='/foreign/python')
                interpreter.assert_not_called();self.assertFalse(output.exists())

    def test_frozen_task_template_cannot_be_reprepared(self):
        import task_preparation as preparation
        with tempfile.TemporaryDirectory() as temporary,patch.object(swe,'prepare_swe_task') as helper:
            with self.assertRaisesRegex(ValueError,'frozen'):
                preparation.prepare_task(ROOT,suite='swe-bench-verified',task='pytest-dev__pytest-6197',template={'evaluation':{'spec_sha256':'a'*64}},output=Path(temporary)/'prepared',image_artifact=None,setup=True)
            helper.assert_not_called()

    def test_all_45_catalog_public_metadata_shapes_share_generic_selection(self):
        catalog = json.loads((ROOT / 'benchmark/tasks/catalog.json').read_text())
        selected = json.loads((ROOT / 'benchmark/tasks/selection.json').read_text())['task_identities']
        rows = [row for row in catalog['tasks'] if row['identity'] in selected and row['suite'] == 'swe-bench-verified']
        self.assertEqual(len(rows), 45)
        for row in rows:
            self.assertEqual(swe.selected_task(ROOT, row['identity']), row)
            self.assertEqual(len(row['base_commit']), 40)
        with self.assertRaisesRegex(ValueError, 'catalog'):swe.selected_task(ROOT, 'swe-bench-verified:invented')

    def test_profile_preserves_unlimited_original_dimensions_and_scorer_cli_default(self):
        self.assertEqual(swe.validate_execution_profile(PROFILE), PROFILE)
        for key in ('agent_timeout_sec', 'cpus', 'memory_mb', 'storage_mb'):
            for missing in (False, True):
                value = dict(PROFILE, **{key: None})
                if missing: value.pop(key)
                self.assertIsNone(swe.validate_execution_profile(value)[key])
        for value in (dict(PROFILE, verifier_timeout_sec=None),
                      {key: item for key, item in PROFILE.items() if key != 'verifier_timeout_sec'}):
            self.assertEqual(swe.validate_execution_profile(value)['verifier_timeout_sec'], 1800)
        for key in ('agent_timeout_sec', 'verifier_timeout_sec', 'cpus', 'memory_mb', 'storage_mb'):
            for invalid in (0, -1, True, float('inf'), '900'):
                with self.subTest(key=key, invalid=invalid), self.assertRaisesRegex(ValueError, key):
                    swe.validate_execution_profile(dict(PROFILE, **{key: invalid}))

    def test_unlimited_swe_policy_reaches_formal_budget_without_finite_watchdog(self):
        sys.path.insert(0, str(ROOT/'benchmark/tasks'))
        from execution_contract import load_runner_contract, resolve_execution_contract
        from cli import parser, resolve_spec
        from goal import Budget
        profile = dict(basis=PROFILE['basis'], network=PROFILE['network'], agent_timeout_sec=None)
        contract = resolve_execution_contract(dict(identity='swe-bench-verified:fixture',
            suite='swe-bench-verified', document={}, source={}),
            dict(Id='sha256:'+'a'*64, Config=dict(WorkingDir='/testbed')), load_runner_contract('swe-bench-verified'), profile=profile)
        self.assertEqual(contract['status'], 'resolved', contract['unsupported'])
        agent = contract['phases']['agent']['effective']
        self.assertIsNone(agent['timeout_sec'])
        self.assertTrue(all(value is None for value in agent['resources'].values()))
        self.assertEqual(contract['phases']['scorer']['effective']['timeout_sec'], 1800)
        spec = dict(execution_contract=contract, model=dict(provider='deepseek', id='deepseek-flash', maxTokens=64),
            task_manifest='/public/task.json', goal_capture=dict(enabled=True, max_rounds=2,
                auditor=dict(model='deepseek-flash', max_output_tokens=32)),
            evaluation=dict(schema_version=1, phase='formal', purpose='timing',
                campaign_id='public', block_id='one', repeat=1, order_seed=1, model_release='DeepSeek-V4.1-Flash-1017'))
        with patch('task_preparation.execution_policy', return_value=dict(timeout_sec=agent['timeout_sec'], execution_contract_sha256=contract['contract_sha256'])):
            _, limits = resolve_spec(parser().parse_args(['experiment']), spec)
        self.assertIsNone(limits['wall_seconds'])
        budget = Budget(**limits)
        self.assertIsNone(budget.wall_seconds)
        self.assertNotIn('deadlineMs', budget.worker_limits())


    def test_interpreter_verification_ignores_bytecode_cache_and_does_not_write_it(self):
        receipt=dict(executable=sys.executable,release='v4.1.0',pyarrow_version='test',
            harness_lock_sha256=swe.digest(ROOT/'benchmark/tasks/swe-harness-lock.json'))
        with patch.object(swe.subprocess,'run',return_value=subprocess.CompletedProcess([],0,stdout=json.dumps(receipt),stderr='')) as run:
            swe.verified_interpreter(ROOT,sys.executable)
        arguments=run.call_args.args[0]
        self.assertEqual(arguments[1:6],['-I','-B','-X','pycache_prefix=/dev/null','-c'])

    def test_metadata_preparation_ignores_bytecode_cache_without_rewriting_donor(self):
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary)/'original';output.mkdir();manifest=output/'materialized-task.json'
            metadata=dict(identity='swe-bench-verified:pytest-dev__pytest-6197',task_manifest_path=str(manifest))
            manifest.write_text(json.dumps(metadata))
            with patch.object(swe,'verified_interpreter',return_value=(sys.executable,{'release':'v4.1.0'})),patch.object(swe.subprocess,'run',return_value=subprocess.CompletedProcess([],0,stdout=json.dumps(metadata),stderr='')) as run:
                actual,_=swe.prepare_original_metadata(ROOT,metadata['identity'],output,PROFILE)
            self.assertEqual(actual,metadata)
            arguments=run.call_args.args[0]
            self.assertEqual(arguments[1:6],['-I','-B','-X','pycache_prefix=/dev/null','-c'])

    def test_missing_interpreter_never_installs_even_setup(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(swe.subprocess, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'AGENTFS_SWE_SCORER_PYTHON'):
                swe.verified_interpreter(ROOT)
            run.assert_not_called()

    def test_output_cannot_overwrite_before_any_preparation(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(swe, 'prepare_original_metadata') as prepare:
            with self.assertRaises(FileExistsError):
                swe.prepare_swe_task(ROOT, suite='swe-bench-verified', task='pytest-dev__pytest-6197',
                                     template={}, output=temporary, setup=True)
            prepare.assert_not_called()

    def test_original_workdir_trailing_slash_preserves_raw_image_config(self):
        metadata = dict(official_image_reference='swebench/sweb.eval.x86_64.example:latest')
        for workdir in ('/testbed', '/testbed/', '/testbed///'):
            image = dict(Id='sha256:'+'c'*64, Os='linux', Architecture='amd64',
                         Config={'WorkingDir':workdir, 'Env':['ORIGINAL=value']})
            with self.subTest(workdir=workdir), patch.object(swe, 'inspect_image', return_value=image):
                actual, binding = swe.local_original_image(ROOT, metadata)
                self.assertEqual(actual['Config'], {'WorkingDir':workdir, 'Env':['ORIGINAL=value']})
                self.assertEqual(binding['image_id'], image['Id'])
        for workdir in ('testbed', 'testbed/', '/testbed-other/', '//testbed/', '/other/../testbed', '/testbed/..', '', None):
            with self.subTest(workdir=workdir), patch.object(swe, 'inspect_image', return_value={**image, 'Config':{'WorkingDir':workdir}}):
                with self.assertRaisesRegex(ValueError, 'WORKDIR'):
                    swe.local_original_image(ROOT, metadata)

    def image_acquisition_fixture(self):
        metadata = dict(identity='swe-bench-verified:example', source_artifact_sha256='a'*64,
                        swe_harness_lock_sha256='b'*64, official_image_reference='swebench/sweb.eval.x86_64.example:latest')
        image = dict(Id='sha256:'+'c'*64, Os='linux', Architecture='amd64',
                     Config={'WorkingDir':'/testbed/'}, RepoDigests=['swebench/example@sha256:'+'d'*64])
        return metadata, image

    def test_online_setup_acquires_exact_official_reference_and_reinspects_id(self):
        metadata, image = self.image_acquisition_fixture()
        builder = swe.common.component('swe_acquisition_test', ROOT/'benchmark/harness/prepare-task-image.py')
        commands = []
        def docker(command, **options):
            commands.append(command)
            if command[1] == 'pull':
                self.assertEqual(options['timeout'], builder.PREBUILT_PULL_TIMEOUT_SEC)
            else:
                self.assertGreater(options['timeout'], 0); self.assertLessEqual(options['timeout'], swe.PREPARATION_TIMEOUT)
            if len(commands) == 1:
                raise subprocess.CalledProcessError(1, command, stderr='Error response from daemon: No such image: '+metadata['official_image_reference'])
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps([image]), stderr='')
        with patch.object(swe.common, 'component', return_value=builder), patch.object(builder, 'run', side_effect=docker), patch.object(swe.subprocess,'run',side_effect=docker):
            actual, binding = swe.local_original_image(ROOT, metadata, setup=True)
        self.assertEqual(commands, [
            ['docker','image','inspect',metadata['official_image_reference']],
            ['docker','pull','--platform','linux/amd64',metadata['official_image_reference']],
            ['docker','image','inspect',metadata['official_image_reference']],
            ['docker','image','inspect',image['Id']]])
        self.assertEqual(actual['Config']['WorkingDir'], '/testbed/')
        receipt = binding['setup_acquisition']
        self.assertEqual(receipt['image_id'], image['Id'])
        self.assertEqual(receipt['source'], {key:metadata[key] for key in ('identity','source_artifact_sha256','swe_harness_lock_sha256')})
        self.assertEqual(receipt['image_config'], {'WorkingDir':'/testbed/'})
        self.assertEqual(receipt['pull_timeout_sec'], builder.PREBUILT_PULL_TIMEOUT_SEC)
        self.assertGreaterEqual(receipt['pull_seconds'], 0)
        self.assertFalse(receipt['formal_qualified'])

    def test_missing_image_in_ordinary_or_offline_preparation_never_acquires(self):
        metadata, _ = self.image_acquisition_fixture()
        for setup, offline in ((False,False), (False,True), (True,True)):
            commands=[]
            def docker(command, **options):
                commands.append(command)
                raise subprocess.CalledProcessError(1,command,stderr='No such image: '+metadata['official_image_reference'])
            with self.subTest(setup=setup,offline=offline), patch.object(swe.subprocess,'run',side_effect=docker), patch.object(swe.common,'component') as component:
                with self.assertRaises(subprocess.CalledProcessError):
                    swe.local_original_image(ROOT,metadata,setup=setup,offline=offline)
                component.assert_not_called()
            self.assertEqual(commands,[['docker','image','inspect',metadata['official_image_reference']]])

    def test_online_pull_has_its_own_bound_and_inspections_keep_theirs(self):
        metadata, _ = self.image_acquisition_fixture()
        builder=swe.common.component('swe_deadline_test',ROOT/'benchmark/harness/prepare-task-image.py')
        missing=subprocess.CalledProcessError(1,['docker'],stderr='No such image: '+metadata['official_image_reference'])
        # A 900 s pull is within its own bound; the inspections after it get their own bound from its end.
        with patch.object(swe.common,'component',return_value=builder),patch.object(swe,'inspect_image',side_effect=missing) as inspect,patch.object(builder,'run') as pull,patch.object(swe.time,'monotonic',side_effect=[1000,1005,1905,1905+swe.PREPARATION_TIMEOUT+1]):
            with self.assertRaises(subprocess.TimeoutExpired):
                swe.local_original_image(ROOT,metadata,setup=True)
        self.assertEqual(pull.call_args.kwargs['timeout'],builder.PREBUILT_PULL_TIMEOUT_SEC)
        inspect.assert_called_once_with(metadata['official_image_reference'])

    def test_artifact_route_keeps_exact_source_binding_without_official_pull(self):
        metadata,image=self.image_acquisition_fixture()
        binding={**metadata,'image_ref':metadata['official_image_reference'],'image_id':image['Id'],
                 'acquisition':'official_swe_instance_image'}
        with tempfile.TemporaryDirectory() as temporary:
            stager=type('Stager',(),{'read_metadata':staticmethod(lambda artifact:binding)})
            with patch.object(swe.common,'component',return_value=stager),patch.object(swe,'inspect_image',return_value=image) as inspect,patch.object(swe.subprocess,'run') as run:
                actual,receipt=swe.local_original_image(ROOT,metadata,temporary,offline=True)
                self.assertEqual(actual['Config']['WorkingDir'],'/testbed/')
                self.assertEqual(receipt['acquisition'],'source_bound_image_artifact')
                inspect.assert_called_once_with(image['Id']);run.assert_not_called()
            for field in ('identity','source_artifact_sha256','swe_harness_lock_sha256','image_ref','acquisition'):
                invalid={**binding,field:'wrong'}
                stager=type('Stager',(),{'read_metadata':staticmethod(lambda artifact:invalid)})
                with self.subTest(field=field),patch.object(swe.common,'component',return_value=stager),patch.object(swe.subprocess,'run') as run:
                    with self.assertRaisesRegex(ValueError,'artifact source/harness/official'):
                        swe.local_original_image(ROOT,metadata,temporary,setup=True)
                    run.assert_not_called()

    def test_online_daemon_and_malformed_inspection_never_acquires(self):
        metadata, _ = self.image_acquisition_fixture()
        for failure in (subprocess.CalledProcessError(1,['docker'],stderr='Cannot connect to the Docker daemon'),
                        subprocess.TimeoutExpired(['docker'],30),ValueError('invalid image inspection')):
            with self.subTest(failure=failure),patch.object(swe,'inspect_image',side_effect=failure),patch.object(swe.common,'component') as component:
                with self.assertRaises(type(failure)):
                    swe.local_original_image(ROOT,metadata,setup=True)
                component.assert_not_called()

    def test_online_failed_pull_timeout_and_invalid_image_never_succeed(self):
        metadata, image = self.image_acquisition_fixture()
        for failure in ('pull', 'timeout', 'identity', 'platform', 'workdir', 'changed-id'):
            builder=swe.common.component('swe_failure_test',ROOT/'benchmark/harness/prepare-task-image.py');commands=[]
            invalid=copy.deepcopy(image)
            if failure=='identity':invalid['Id']='tag:latest'
            if failure=='platform':invalid['Architecture']='arm64'
            if failure=='workdir':invalid['Config']['WorkingDir']='/app'
            def docker(command, **options):
                commands.append(command)
                if len(commands)==1:
                    raise subprocess.CalledProcessError(1,command,stderr='Error response from daemon: No such image: '+metadata['official_image_reference'])
                if command[1]=='pull':
                    if failure=='pull':raise subprocess.CalledProcessError(1,command)
                    if failure=='timeout':raise subprocess.TimeoutExpired(command,options['timeout'])
                actual={**invalid,'Id':'sha256:'+'e'*64} if failure=='changed-id' and len(commands)==4 else invalid
                return subprocess.CompletedProcess(command,0,stdout=json.dumps([actual]),stderr='')
            with self.subTest(failure=failure),patch.object(swe.common,'component',return_value=builder),patch.object(builder,'run',side_effect=docker),patch.object(swe.subprocess,'run',side_effect=docker):
                with self.assertRaises((subprocess.CalledProcessError,subprocess.TimeoutExpired,ValueError)):
                    swe.local_original_image(ROOT,metadata,setup=True)
            self.assertTrue(all(command[1] in ('image','pull') for command in commands))

    def test_image_requires_exact_official_reference_and_platform(self):
        metadata = dict(identity='swe-bench-verified:example', official_image_reference='swebench/sweb.eval.x86_64.example:latest',
                        source_artifact_sha256='a'*64, swe_harness_lock_sha256='b'*64)
        image = dict(Id='sha256:'+'c'*64, Os='linux', Architecture='amd64', Config={'WorkingDir':'/testbed'})
        with patch.object(swe, 'inspect_image', return_value=image) as inspect:
            result, binding = swe.local_original_image(ROOT, metadata)
            self.assertEqual(result, image); self.assertEqual(binding['official_reference'], metadata['official_image_reference'])
            inspect.assert_called_once_with(metadata['official_image_reference'])
        for field, value in (('Architecture','arm64'), ('Os','darwin'), ('Id','tag:latest'), ('Config',{'WorkingDir':'/app'})):
            with self.subTest(field=field), patch.object(swe, 'inspect_image', return_value={**image, field:value}):
                with self.assertRaisesRegex(ValueError, 'image|WORKDIR'):swe.local_original_image(ROOT, metadata)


if __name__ == '__main__':unittest.main()
