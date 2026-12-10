"""Opt-in control copy never replaces the original task interpreter."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
sys.path.insert(0, str(ROOT / 'benchmark/harness/trace/tests'))
from temporary_seed_fixture import with_empty_tmp
import temporary_state
import worker_client
from task_preparation import component


class ControlPythonTests(unittest.TestCase):
    def spec(self, directory):
        content = b'public original image executable fixture'
        declaration = dict(schema_version=1, source_image_id='sha256:'+'a'*64,
            source_executable='/usr/local/bin/python3.13', sha256=hashlib.sha256(content).hexdigest(), flags=['-S','-B'])
        spec = dict(image='sha256:'+'b'*64, workdir='/app', control_python=declaration,
            temporary_state_profile=dict(id='workspace-temp-alias-v1',backing_root='.agentsfs-tmp',base_image_id=declaration['source_image_id']))
        target = directory/'control-python/python'; target.parent.mkdir(); target.write_bytes(content); target.chmod(0o555)
        receipt = dict(derived_image_id=spec['image'],scoring_image_id=declaration['source_image_id'],base_execution_contract_preserved=True,
            control_python=dict(declaration=declaration,artifact=dict(path='control-python/python',
            sha256=declaration['sha256'],bytes=len(content),mode=0o555)))
        path = directory/'profile.json'; path.write_text(json.dumps(receipt))
        spec['temporary_image_receipt'] = dict(path=str(path),sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        return spec, target, receipt

    def test_first_preparation_accepts_complete_large_seed_receipt_and_revalidates_reuse(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve();spec,_,_=self.spec(root)
            spec['control_python']['source_executable']='/usr/bin/python3.13'
            spec.pop('temporary_image_receipt');spec['image']=spec['control_python']['source_image_id']
            spec['environment']={'PATH':'/usr/local/bin:/usr/bin'}
            spec['task_state_profile']=dict(id='workspace-home-alias-v1',backing_root='.agentsfs-state',
                install_roots=dict(schema_version=1,paths=['/usr/local/bin','/usr/local/include',
                    '/usr/local/lib/python3.13/site-packages','/usr/local/share']))
            spec['execution_contract']=dict(identity='public-suite:compiled-task',source={'source_artifact_sha256':'c'*64},
                contract_sha256='d'*64,image={'id':spec['image']})
            original=copy.deepcopy(spec);calls=[];module=temporary_state.helpers(ROOT)
            def build(build_spec,output):
                calls.append(output);output.mkdir()
                derived,target,receipt=self.spec(output);target.parent.chmod(0o755)
                receipt['control_python']['declaration']=copy.deepcopy(build_spec['control_python'])
                state=module.plan_task_state(build_spec['sandbox'],dict(User='',Env=['HOME=/root','PATH=/usr/local/bin:/usr/bin']),
                    'root:x:0:0::/root:/bin/sh\n','')
                archives={}
                for row in state['roots']:
                    payload=io.BytesIO();prefix=Path(row['path']).name
                    with tarfile.open(fileobj=payload,mode='w',format=tarfile.GNU_FORMAT) as archive:
                        entry=tarfile.TarInfo(prefix);entry.type=tarfile.DIRTYPE;entry.mode=0o755;archive.addfile(entry)
                        if row['path']=='/usr/local':
                            for index in range(2100):
                                entry=tarfile.TarInfo(prefix+'/public-'+str(index).zfill(4)+'x'*80)
                                entry.mode=0o644;archive.addfile(entry,io.BytesIO())
                    archives[row['path']]=payload.getvalue()
                state=module.seal_task_seed(state,with_empty_tmp(state,archives),output/'task-state.tar')
                declared=temporary_state.sandbox(dict(build_spec,image=derived['image'],task_state=state))
                receipt.update(module.temporary_profile(declared),sandbox=declared,
                    rootfs_provenance={'complete_base_prefix_verified':True})
                path=output/'profile.json';path.write_text(json.dumps(receipt,indent=2))
                self.assertGreater(path.stat().st_size,1024*1024)
                self.assertNotIn('temporary_image_receipt',build_spec)
                return receipt
            # Only the external image producer and existing source-policy boundary
            # are doubled; namespace inventory, first bind, artifact admission and reuse are real.
            with patch('task_preparation.execution_policy',return_value={}), \
                    patch('temporary_state.component',return_value=SimpleNamespace(prepare_image=build)):
                prepared=temporary_state.prepare_spec(ROOT,spec,root/'managed-state',setup=True)
                self.assertEqual(prepared['image'],'sha256:'+'b'*64)
                self.assertEqual(spec,original)
                self.assertEqual(prepared['environment']['PATH'],'/usr/local/bin:/usr/bin')
                self.assertEqual(prepared['control_python'],original['control_python'])
                receipt_path=root/'managed-state/profile.json'
                self.assertEqual(prepared['temporary_image_receipt'],dict(path=str(receipt_path),
                    sha256=hashlib.sha256(receipt_path.read_bytes()).hexdigest()))
                options=temporary_state.control_python_options(prepared)
                self.assertEqual(options['config']['executable'],'/opt/agentsfs-pi/control-python/python')
                self.assertEqual(options['config']['flags'],['-S','-B'])
                reused=temporary_state.prepare_spec(ROOT,prepared,root/'unused',setup=False)
                self.assertEqual(reused,prepared);self.assertEqual(calls,[root/'managed-state'])
                self.assertFalse((root/'unused').exists())
                bad=copy.deepcopy(prepared);bad['image']='sha256:'+'e'*64
                with self.assertRaises(ValueError):temporary_state.prepare_spec(ROOT,bad,root/'unused')
                self.assertEqual(calls,[root/'managed-state'])

    def test_defaults_do_not_create_copy_or_change_sqlite_swe_launch(self):
        for spec in ({}, {'identity':'terminal-bench:sqlite-with-gcov'}, {'identity':'swe-bench-verified:public'}):
            self.assertIsNone(temporary_state.control_python_options(spec))
        self.assertEqual(worker_client.control_python_argv(None, 'python3'), ['python3'])
        self.assertEqual(worker_client.control_python_argv(None, sys.executable), [sys.executable])

    def test_exact_source_bound_copy_and_all_control_flags(self):
        with tempfile.TemporaryDirectory() as temp:
            spec, target, receipt = self.spec(Path(temp))
            options = temporary_state.control_python_options(spec)
            self.assertEqual(options['directory'],str(target.parent.resolve()))
            self.assertEqual(options['config']['flags'],['-S','-B'])
            argv = worker_client.control_python_argv(options['config'],'python3')
            self.assertEqual(argv,['/opt/agentsfs-pi/control-python/python','-S','-B'])
            self.assertEqual(options['config']['sha256'],spec['control_python']['sha256'])
            self.assertNotIn('environment',options)

    def test_wrong_descriptor_or_missing_artifact_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            spec, target, receipt = self.spec(Path(temp))
            for field,value in [('source_image_id','sha256:'+'c'*64),('source_executable','python'),
                ('flags',['-B']),('sha256','bad')]:
                bad=copy.deepcopy(spec);bad['control_python'][field]=value
                with self.subTest(field=field),self.assertRaises(ValueError):
                    temporary_state.control_python_options(bad)
            saved=target.read_bytes();target.unlink()
            with self.assertRaises(ValueError):temporary_state.control_python_options(spec)
            target.write_bytes(saved);target.chmod(0o555)
            bad=copy.deepcopy(spec);bad.pop('temporary_image_receipt')
            with self.assertRaises(ValueError):temporary_state.control_python_options(bad)

    def test_profile_exec_uses_copy_flags_without_changing_node_or_environment(self):
        config=dict(executable='/opt/agentsfs-pi/control-python/python',flags=['-S','-B'],sha256='a'*64)
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);path=root/'config.json';path.write_text(json.dumps(dict(runtimeProfile='linux-criu')))
            with patch.object(worker_client.sys,'platform','linux'),patch.object(worker_client.subprocess,'Popen') as popen, \
                    patch.object(worker_client,'ResourceCollector'),patch.object(worker_client.threading,'Thread'):
                worker=worker_client.WorkerClient(['node','worker.js'],path,unittest.mock.Mock(),root/'err',env={'FIXTURE':'same'},controller_python=config)
                command=popen.call_args.args[0]
                self.assertEqual(command[:3],[config['executable'],'-S','-B'])
                self.assertEqual(command[-5:],['--','node','worker.js','--config',str(path)])
                self.assertEqual(popen.call_args.kwargs['env'],{'FIXTURE':'same'})
                worker.stderr.close()

    def test_setup_copies_only_declared_stopped_image_file_and_always_cleans(self):
        from types import SimpleNamespace
        builder=component('control_python_image_builder',ROOT/'benchmark/harness/live/prepare_temporary_image.py')
        for mutation in ('regular','symlink','hash'):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as temp:
                root=Path(temp);spec,target,receipt=self.spec(root);target.unlink();target.parent.rmdir()
                declaration=spec['control_python'];content=b'public original image executable fixture'
                payload=io.BytesIO()
                with tarfile.open(fileobj=payload,mode='w',format=tarfile.GNU_FORMAT) as archive:
                    info=tarfile.TarInfo('python3.13');info.mode=0o755
                    if mutation=='symlink':info.type=tarfile.SYMTYPE;info.linkname='other';archive.addfile(info)
                    else:
                        data=content if mutation=='regular' else b'wrong';info.size=len(data);archive.addfile(info,io.BytesIO(data))
                cleanup=unittest.mock.Mock(return_value={'absent':True})
                def read(argv,**kwargs):
                    self.assertEqual(argv[1],'create');self.assertEqual(argv[-1],declaration['source_image_id']);return 'c'*64
                def copy_file(argv,**kwargs):
                    self.assertEqual(argv,['docker','cp','c'*64+':/usr/local/bin/python3.13','-'])
                    kwargs['stdout'].write(payload.getvalue());return SimpleNamespace(returncode=0)
                with patch.object(builder,'dependency_module',return_value=SimpleNamespace(OWNER_LABEL='owner',cleanup_container=cleanup)), \
                        patch.object(builder.subprocess,'check_output',side_effect=read),patch.object(builder.subprocess,'run',side_effect=copy_file):
                    if mutation=='regular':
                        prior=os.umask(0o077)
                        try:recorded=builder.collect_control_python('docker',{},declaration,{'Id':declaration['source_image_id']},root)
                        finally:os.umask(prior)
                        self.assertEqual(recorded['artifact']['sha256'],declaration['sha256']);self.assertEqual(target.read_bytes(),content)
                        self.assertEqual(target.stat().st_mode & 0o777,0o555)
                        self.assertEqual(target.parent.stat().st_mode & 0o777,0o755)
                    else:
                        with self.assertRaises(ValueError):builder.collect_control_python('docker',{},declaration,{'Id':declaration['source_image_id']},root)
                        self.assertFalse(target.exists())
                cleanup.assert_called_once();self.assertTrue((root/'control-python-container-cleanup.json').is_file())

    def test_bad_receipt_paths_types_and_foreign_derived_image_refuse(self):
        for mutation in ('unsafe','foreign'):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as temp:
                root=Path(temp);spec,target,receipt=self.spec(root)
                if mutation=='unsafe':receipt['control_python']['artifact']['path']='../python'
                else:spec['image']='sha256:'+'c'*64
                path=root/'profile.json';path.write_text(json.dumps(receipt));spec['temporary_image_receipt']['sha256']=hashlib.sha256(path.read_bytes()).hexdigest()
                with self.assertRaises(ValueError):temporary_state.control_python_options(spec)

    def test_docker_initial_launch_and_crab_trusted_observer_use_same_copy(self):
        from types import SimpleNamespace
        from methods.container_worker import ContainerWorker
        from methods.crab_task import CrabTaskWorker
        import threading
        config=dict(executable='/opt/agentsfs-pi/control-python/python',flags=['-S','-B'],sha256='a'*64)
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);control=root/'control';control.mkdir()
            process=dict(pid=42,ppid=1,start_ticks=1234)
            (control/'ready.json').write_text(json.dumps(dict(controller_process=process)))
            instance=object.__new__(ContainerWorker);instance.control=control;instance.name='owned';instance.stop=threading.Event()
            instance.epoch=0
            instance.events=unittest.mock.Mock();instance.drain_events=lambda:None
            calls=[];instance.command=lambda argv,**kw:calls.append(argv)
            instance.controller_python=dict(config=config,directory='/cache/control-python')
            try:
                instance.start()
            finally:
                instance.stop.set()
                if getattr(instance,'thread',None) is not None:instance.thread.join()
            self.assertEqual(instance._controller_process,process)
            self.assertEqual(instance._controller_epoch,instance.epoch)
            self.assertEqual(calls[0][:7],['docker','exec','owned',config['executable'],'-S','-B','-c'])
            observer=object.__new__(CrabTaskWorker);observer.temporary_profile={};observer.workdir='/app';observer.events=unittest.mock.Mock()
            observed=[]
            def command(**kwargs):
                observed.append(kwargs['argv']);return SimpleNamespace(stdout=json.dumps(dict(id='profile',strict_empty_paths_verified=True)))
            observer.temporary_profile={'id':'profile'}
            observer.bridge=SimpleNamespace(agent=SimpleNamespace(config=dict(controllerPython=config)),sandbox=SimpleNamespace(commands=SimpleNamespace(run=command)))
            with patch('methods.crab_task._temporary_profile',return_value={'id':'profile'}):observer.validate_temporary()
            self.assertEqual(observed[0][:4],[config['executable'],'-S','-B','-c'])

    def test_crab_checksum_verifier_keeps_task_uid_and_uses_control_python(self):
        from types import SimpleNamespace
        from methods.crab import agent_class,controller_payload
        config=dict(executable='/opt/agentsfs-pi/control-python/python',flags=['-S','-B'],sha256='a'*64)
        with patch.dict(sys.modules,crab=SimpleNamespace(Agent=object,TaskResult=object)):
            worker=dict(cwd='/app',sessionDir='/pi-session',taskExecutionUser='1001:1002',controllerPython=config,
                model=dict(api='openai-completions'),worker_command=['/opt/pi/node','/opt/pi/worker.js'])
            harness=ROOT/'benchmark/harness';agent=agent_class()(harness,worker);agent.llm_base_url='http://public-fixture.invalid/v1'
            hashes={name:hashlib.sha256(data.encode()).hexdigest() for name,data in controller_payload(harness,worker,agent.llm_base_url).items()}
            release=unittest.mock.Mock();agent.initializer=lambda sbx:dict(bootstrap=dict(sandbox_id='owned',prepared_before_service_exec=True,
                files=hashes,identity=dict(uid=1001,gid=1002)),release=release)
            calls=[]
            def command(**kwargs):calls.append(kwargs);return SimpleNamespace(returncode=0)
            agent.install(SimpleNamespace(sandbox_id='owned',commands=SimpleNamespace(run=command)))
            verification=[call for call in calls if call['argv'][0]==config['executable']]
            self.assertEqual(len(verification),1);self.assertEqual(verification[0]['argv'][:4],[config['executable'],'-S','-B','-c'])
            self.assertTrue(all(call['user']=='1001:1002' for call in calls));release.assert_called_once()

    def test_sdk_fixture_binds_its_python_consumer_to_source_without_changing_task_env(self):
        from fixtures.sdk_acceptance import acceptance
        import subprocess
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve();harness=root/'benchmark/harness';worker=root/'runtime/worker'
            for directory in (harness/'pi/test',harness/'agentsfs/tests',harness/'auditing/tests',harness/'tests/sdk',root/'baseline/contextfs',worker/'dist',worker/'node_modules'):
                directory.mkdir(parents=True,exist_ok=True)
            (worker/'package.json').write_text('{}');(worker/'dist/worker.js').write_text('// authored fixture')
            (harness/'pi/test/public.test.mjs').write_text('// authored fixture')
            (harness/'auditing/__init__.py').write_text('SOURCE_BOUND_PUBLIC_FIXTURE=True\n')
            for name in ('test_real_pi',):
                (harness/'auditing/tests'/f'{name}.py').write_text('def test_public(): pass\n')
            (harness/'tests/sdk/test_public.py').write_text('def test_public(): pass\n')
            calls=[]
            def suite(command,*,cwd,environment,log,timeout):
                calls.append(environment)
                if command[0]=='node-fixture':
                    self.assertEqual(environment.get('PYTHONPATH'),str(harness))
                    self.assertEqual(environment.get('AGENTSFS_TEST_PYTHON'),sys.executable)
                    probe=subprocess.run([environment['AGENTSFS_TEST_PYTHON'],'-c','import auditing; assert auditing.SOURCE_BOUND_PUBLIC_FIXTURE'],
                        cwd=cwd,env=environment,capture_output=True,text=True)
                    self.assertEqual(probe.returncode,0,probe.stderr)
                    Path(log).write_text('authored Node command environment verified\n')
                else:Path(log).write_text('Ran 1 tests\nOK\n')
                return dict(passed=True)
            runtime=dict(artifact_id='fixture',manifest_sha256='a'*64,artifact_dir=str(worker.parent),worker_command=['node-fixture'])
            with patch('fixtures.sdk_acceptance.run_owned_suite',side_effect=suite),patch.dict(os.environ,PYTHONPATH='/unrelated/public-fixture'):
                result=acceptance(root,runtime,root/'output')
            self.assertEqual(result['status'],'passed',result.get('error'))
            self.assertEqual(calls[1]['PYTHONPATH'],'/unrelated/public-fixture')

    def test_original_non_swe_setup_prepares_common_install_profile_for_every_task(self):
        from types import SimpleNamespace
        from contextlib import ExitStack
        import task_preparation as preparation
        for explicit in (None,'install','control'):
            with self.subTest(explicit=explicit),tempfile.TemporaryDirectory() as temp,ExitStack() as stack:
                root=Path(temp);artifact=root/'image';artifact.mkdir();out=root/'prepared';identity='terminal-bench:public-fixture'
                def materialize(name,destination,**kwargs):
                    public=destination/'public';public.mkdir(parents=True);(public/'instruction.md').write_text('Original public instruction')
                    manifest=destination/'task.json';manifest.write_text('{}')
                    return dict(environment_dir=str(destination/'environment'),task_manifest_path=str(manifest),public_dir=str(public),
                        source_artifact_sha256='a'*64,source_version='public',declared_workdir='/app')
                stack.enter_context(patch.dict(sys.modules,materialize=SimpleNamespace(materialize=materialize,
                    hash_file=lambda path:hashlib.sha256(Path(path).read_bytes()).hexdigest())))
                contract=dict(phases=dict(scorer=dict(effective=dict(network=dict(mode='public')))))
                stack.enter_context(patch.dict(sys.modules,scoring_contract=SimpleNamespace(require_supported_scoring=lambda *a,**k:None,
                    validate_public_execution_source=lambda data:{},load_runner_contract=lambda suite:{},resolve_execution_contract=lambda *a,**k:contract)))
                def stage(args):
                    Path(args.baseline_root).mkdir();return dict(image_id='sha256:'+'a'*64,workdir='/app',workspace_metadata={})
                builder=SimpleNamespace(context_hash=lambda path:'context')
                stager=SimpleNamespace(read_metadata=lambda path:dict(identity=identity,source_artifact_sha256='a'*64,context_hash='context',archive_sha256='b'*64),stage=stage)
                stack.enter_context(patch.object(preparation,'component',side_effect=lambda name,path:stager if 'stager' in name else builder))
                for name,value in [('inspect_task_image',{}),('execution_policy',dict(declared_resources={},resources={})),
                    ('resource_gate',{}),('execution_capability_rows',[]),('public_contract',None),('bind_original_grader_runtime',None)]:
                    stack.enter_context(patch.object(preparation,name,return_value=value))
                def reference(policy,image,path):Path(path).write_text('{}');return {}
                stack.enter_context(patch.object(preparation,'capture_runtime_reference',side_effect=reference))
                stack.enter_context(patch('execution_dependencies.prepare_python3', return_value=None))
                managed=stack.enter_context(patch('temporary_state.prepare_spec',side_effect=lambda root,spec,path,**kw:dict(spec,temporary_image_receipt={'path':'actual-setup-receipt'})))
                template={}
                if explicit=='install':template['task_state_profile']=dict(install_roots={'schema_version':1,'paths':['/usr/local/bin']})
                elif explicit=='control':template['control_python']={'source_image_id':'declared'}
                prepared=preparation.prepare_task(ROOT,suite='terminal-bench',task='public-fixture',template=template,output=out,image_artifact=artifact,setup=True)
                managed.assert_called_once();self.assertEqual(managed.call_args.args[2],out.resolve()/'managed-state')
                self.assertTrue(managed.call_args.kwargs['setup']);self.assertEqual(prepared['temporary_image_receipt']['path'],'actual-setup-receipt')
                self.assertEqual(managed.call_args.args[1]['task_state_profile']['install_roots']['paths'],['/usr/local'])
                self.assertEqual((out/'original/public/instruction.md').read_text(),'Original public instruction')

    def test_runtime_projection_rejects_fallback_or_wrong_flags(self):
        for config in ({},dict(executable='/usr/bin/python3',flags=['-S','-B'],sha256='a'*64),
            dict(executable='/opt/agentsfs-pi/control-python/python',flags=[],sha256='a'*64)):
            with self.assertRaises(ValueError):worker_client.control_python_argv(config,'python3')

    def test_detached_exec_preserves_opted_in_flags_and_default(self):
        from types import SimpleNamespace
        for config in (None,dict(executable='/opt/agentsfs-pi/control-python/python',flags=['-S','-B'],sha256='a'*64),
                       dict(executable='/opt/agentsfs-pi/control-python/bin/python3.13',flags=['-S','-B'],sha256='a'*64),
                       dict(executable='/usr/bin/python3.13',flags=['-S','-B'],sha256='a'*64,origin='immutable-image')):
            command=worker_client.detached_control_command(config,'/control/sandbox_controller.py','/state')
            python=worker_client.control_python_argv(config,'python3')
            self.assertEqual(command[:len(python)],python)
            code=command[command.index('-c')+1]
            fake_os=SimpleNamespace(fork=lambda:0,setsid=lambda:None,open=lambda *args:3,O_RDWR=2,
                dup2=lambda *args:None,close=lambda *args:None,execv=unittest.mock.Mock())
            fake_sys=SimpleNamespace(executable=python[0],argv=['-c',*command[command.index('-c')+2:]])
            with patch.dict(sys.modules,{'os':fake_os,'sys':fake_sys}):exec(code,{})
            fake_os.execv.assert_called_once_with(python[0],[*python,'/control/sandbox_controller.py','/state'])


if __name__ == '__main__':unittest.main()
