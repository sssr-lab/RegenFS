"""One source-owned agent layout and irreversible original-grading boundary."""
import copy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import temporary_state


class ControlledFilesystemTests(unittest.TestCase):
    def test_all_real_tasks_share_whole_prefix_and_original_inputs_unchanged(self):
        for identity in ('terminal-bench:build-cython-ext', 'terminal-bench:sqlite-with-gcov',
                         'terminal-bench:cancel-async-tasks', 'swe-bench-verified:public'):
            for method in ('nocp', 'contextfs', 'crab', 'branchfs', 'deltafs-core', 'agentsfs'):
                spec = dict(identity=identity, system=method, execution_contract={'identity':identity},
                    task_state_profile=dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state',
                        install_roots=dict(schema_version=1, paths=['/usr/local/bin'])))
                original = copy.deepcopy(spec)
                mapped = temporary_state.common_filesystem(spec)
                self.assertEqual(mapped['task_state_profile']['install_roots'],dict(schema_version=1,paths=['/usr/local']))
                self.assertEqual(mapped['agent_filesystem_profile']['system_root'],'read-only')
                self.assertEqual(spec,original)

    def test_old_prepared_layout_and_changed_source_profile_refuse(self):
        with self.assertRaisesRegex(ValueError,'prepare a fresh'):
            temporary_state.common_filesystem(dict(execution_contract={},task_state=dict(
                install_roots=dict(schema_version=1,paths=['/usr/local/bin']))))
        with self.assertRaisesRegex(ValueError,'source-owned'):
            temporary_state.common_filesystem(dict(execution_contract={},agent_filesystem_profile={'system_root':'writable'}))
        fixture=dict(model={'fixture':True}, filesystem_profile='fixture-tmpfs-v1')
        self.assertIs(temporary_state.common_filesystem(fixture),fixture)

class ControlledPhaseTests(unittest.TestCase):
    def test_crab_owned_writable_views_remain_in_same_native_rootfs(self):
        from methods.crab_task import controlled_native_mounts
        with tempfile.TemporaryDirectory() as td:
            bundle=Path(td).resolve();config=dict(root=dict(readonly=True),mounts=[dict(destination='/opt/runtime',options=['ro'])])
            paths=controlled_native_mounts(config,bundle,'/app')
            self.assertEqual(paths,['/app','/pi-session','/pi-control'])
            for row in config['mounts'][1:]:
                self.assertEqual(Path(row['source']),bundle/'rootfs'/row['destination'].lstrip('/'))
                self.assertIn('rw',row['options'])
            self.assertEqual(config['mounts'][0]['options'],['ro'])
            with self.assertRaisesRegex(ValueError,'already exists'):
                controlled_native_mounts(config,bundle,'/app')

    def test_private_prefix_has_original_bytes_and_no_site_packages(self):
        from task_preparation import component
        import hashlib
        builder=component('controlled_prefix_test',Path(__file__).resolve().parents[2]/'live/prepare_temporary_image.py')
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);source=root/'source';(source/'bin').mkdir(parents=True)
            (source/'bin/python3.13').write_bytes(b'original public executable');(source/'bin/python3.13').chmod(0o755)
            (source/'lib/python3.13/lib-dynload').mkdir(parents=True)
            (source/'lib/python3.13/os.py').write_bytes(b'original public stdlib')
            (source/'lib/python3.13/lib-dynload/native.so').write_bytes(b'original public module')
            (source/'lib/libpython3.13.so.1.0').write_bytes(b'original public library')
            (source/'lib/python3.13/site-packages').mkdir();(source/'lib/python3.13/site-packages/sitecustomize.py').write_text('raise Exception()')
            target=root/'control-python';inventory=builder.copy_control_prefix(source,target,'bin/python3.13')
            self.assertEqual((target/'bin/python3.13').read_bytes(),(source/'bin/python3.13').read_bytes())
            self.assertFalse((target/'lib/python3.13/site-packages').exists())

    def test_root_transition_is_only_after_measurement_and_retains_ro_submounts(self):
        import retained_grading as grading
        descriptor=dict(binding=dict(agent_filesystem_profile=dict(id='controlled-system-root-v1')))
        with patch.object(grading,'validate_descriptor',side_effect=grading.RetainedGradingUnsupported('unsealed')),patch.object(grading,'remount_retained_root') as remount:
            with self.assertRaisesRegex(grading.RetainedGradingUnsupported,'unsealed'):
                grading.enter_original_grading(descriptor)
            remount.assert_not_called()
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);proc=root/'proc';child=proc/'123';(child/'root').mkdir(parents=True);(child/'ns').mkdir()
            (proc/'self/ns').mkdir(parents=True);(proc/'self/ns/mnt').touch();(child/'ns/mnt').touch()
            (child/'stat').write_text('123 (init) '+' '.join(['0']*19+['100']))
            before='1 0 0:1 / / ro,relatime - overlay overlay rw\n2 1 0:2 / /opt/control ro,relatime - ext4 fixture ro\n'
            (child/'mountinfo').write_text(before)
            def run(argv,**kwargs):
                self.assertEqual(argv[-1],str(1<<21))
                self.assertEqual(len(kwargs['pass_fds']),2)
                self.assertIn('os.setns(namespace,0)',argv[4]);self.assertIn("os.chroot('.')",argv[4])
                (child/'mountinfo').write_text(before.replace('/ / ro,','/ / rw,'))
                return type('Result',(),dict(returncode=0))()
            measured=grading.retained_root_identity(123,proc_root=proc)
            wrong=dict(measured,root_inode=measured['root_inode']+1)
            with self.assertRaisesRegex(grading.RetainedGradingUnsupported,'measured agent seal'):
                grading.remount_retained_root(123,expected=wrong,proc_root=proc,run=unittest.mock.Mock(side_effect=AssertionError('must reject before remount')))
            proof=grading.remount_retained_root(123,expected=measured,proc_root=proc,run=run)
            self.assertTrue(proof['readonly_submounts_preserved'])
            self.assertEqual(proof['after'],'writable')
            (child/'mountinfo').write_text(before)
            def bad(argv,**kwargs):
                (child/'mountinfo').write_text(before.replace(' ro,',' rw,'));return type('Result',(),dict(returncode=0))()
            with self.assertRaisesRegex(grading.RetainedGradingUnsupported,'submounts changed'):
                grading.remount_retained_root(123,proc_root=proc,run=bad)
            (child/'mountinfo').write_text(before)
            (child/'ns/mnt').unlink();(child/'ns/mnt').hardlink_to(proc/'self/ns/mnt')
            with self.assertRaisesRegex(grading.RetainedGradingUnsupported,'host mount namespace'):
                grading.remount_retained_root(123,proc_root=proc,run=run)

class RestoredRootTests(unittest.TestCase):
    """W4: after a CRAB (CRIU) restore the agent root came back
    writable although the bundle declares root.readonly, so every restored
    CRAB row failed terminal grading (controlled agent root was not read-only)."""
    def fixture(self, root, options):
        proc=root/'proc';child=proc/'123';(child/'root').mkdir(parents=True);(child/'ns').mkdir()
        (proc/'self/ns').mkdir(parents=True);(proc/'self/ns/mnt').touch();(child/'ns/mnt').touch()
        (child/'stat').write_text('123 (init) '+' '.join(['0']*19+['100']))
        before='1 0 0:1 / / '+options+',relatime - overlay overlay rw\n2 1 0:2 / /app rw,relatime - ext4 fixture rw\n'
        (child/'mountinfo').write_text(before)
        return proc,child,before

    def test_readonly_remount_of_a_restored_root_keeps_identity_and_submounts(self):
        import retained_grading as grading
        with tempfile.TemporaryDirectory() as td:
            proc,child,before=self.fixture(Path(td),'rw')
            def run(argv,**kwargs):
                self.assertEqual(argv[-1],str((1<<21)|1))  # relatime kept, MS_RDONLY added
                self.assertIn('os.setns(namespace,0)',argv[4])
                (child/'mountinfo').write_text(before.replace('/ / rw,','/ / ro,'))
                return type('Result',(),dict(returncode=0))()
            proof=grading.remount_retained_root(123,proc_root=proc,run=run,readonly=True)
            self.assertEqual((proof['before'],proof['after']),('writable','read-only'))
            (child/'mountinfo').write_text(before.replace('/ / rw,','/ / ro,'))
            with self.assertRaisesRegex(grading.RetainedGradingUnsupported,'not writable before'):
                grading.remount_retained_root(123,proc_root=proc,run=run,readonly=True)
            (child/'mountinfo').write_text(before)
            def submount(argv,**kwargs):
                (child/'mountinfo').write_text(before.replace('/ / rw,','/ / ro,').replace('/app rw,','/app ro,'))
                return type('Result',(),dict(returncode=0))()
            with self.assertRaisesRegex(grading.RetainedGradingUnsupported,'submounts changed'):
                grading.remount_retained_root(123,proc_root=proc,run=submount,readonly=True)

    def test_crab_restore_makes_the_declared_readonly_root_readonly_again(self):
        import json
        from unittest.mock import Mock
        from methods.crab_task import CrabTaskWorker
        for case in ('writable','already_readonly','not_declared'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                root=Path(td);proc,child,before=self.fixture(root,'ro' if case=='already_readonly' else 'rw')
                bundle=root/'bundle';bundle.mkdir()
                (bundle/'config.json').write_text(json.dumps(dict(root=dict(path='rootfs',readonly=case!='not_declared'))))
                worker=object.__new__(CrabTaskWorker);worker.events=Mock()
                worker.bridge=Mock();worker.bridge.sandbox.sandbox_id='sb'
                identity=dict(sandbox_id='sb',rootfs_path=str(bundle/'rootfs'),init_pid=123,bundle_path=str(bundle))
                run=Mock(side_effect=lambda argv,**kw:((child/'mountinfo').write_text(before.replace('/ / rw,','/ / ro,')),
                    type('Result',(),dict(returncode=0))())[1])
                with patch('methods.crab_daemon.native_identity',return_value=identity):
                    proof=worker.readonly_root_after_restore(proc_root=proc,run=run)
                if case=='not_declared':
                    self.assertIsNone(proof);run.assert_not_called();worker.events.emit.assert_not_called()
                    continue
                self.assertEqual(proof['after'],'read-only')
                self.assertEqual(proof['remounted'],case=='writable')
                self.assertEqual(run.call_count,1 if case=='writable' else 0)
                worker.events.emit.assert_called_once_with('native-restored-root-readonly',proof=proof)

    def test_crab_worker_restore_reapplies_the_root_before_rebinding_resources(self):
        from unittest.mock import Mock
        from methods.crab_task import CrabTaskWorker
        order=[]
        worker=object.__new__(CrabTaskWorker);worker.bridge=Mock();worker.resources=Mock()
        worker.bridge.restore.side_effect=lambda point:order.append('native restore')
        worker.resources.bind.side_effect=lambda *a,**k:order.append('resources')
        worker.readonly_root_after_restore=lambda:order.append('readonly root')
        worker.restore('point')
        self.assertEqual(order,['native restore','readonly root','resources'])


class WriterAuthorityTests(unittest.TestCase):
    def test_stock_system_writer_remains_eligible_aliased_install_writer_is_foreign(self):
        from task_preparation import component
        import importlib.util
        definition=importlib.util.spec_from_file_location('controlled_writer_authority',
            Path(__file__).resolve().parents[2]/'vm-scripts/agentfs-sidecar-controller.py')
        module=importlib.util.module_from_spec(definition);sys.modules[definition.name]=module;definition.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);proc=root/'proc';namespace=proc/'123/root'
            (namespace/'usr/bin').mkdir(parents=True);(namespace/'usr/local').parent.mkdir(exist_ok=True)
            stock=namespace/'usr/bin/gcc';stock.write_text('public fixture');stock.chmod(0o755)
            (namespace/'app/.agentsfs-state/install-0/bin').mkdir(parents=True)
            installed=namespace/'app/.agentsfs-state/install-0/bin/newcc';installed.write_text('public fixture');installed.chmod(0o755)
            (namespace/'usr/local').symlink_to('/app/.agentsfs-state/install-0')
            container=dict(State=dict(Pid=123),Config=dict(Env=['PATH=/usr/local/bin:/usr/bin']),
                HostConfig=dict(ReadonlyRootfs=True,Tmpfs={}),Mounts=[])
            controller=module.Controller(root/'state',proc_root=proc)
            self.assertEqual(len(controller.resolve_writer_identities('owned',('gcc',),'/app',container_inspect=container)),1)
            self.assertIsNone(controller.resolve_writer_identities('owned',('newcc',),'/app',container_inspect=container))

class PreparedControlDiscoveryTests(unittest.TestCase):
    def test_normal_prepared_discovery_is_offline_source_bound_and_keeps_task_environment(self):
        from task_preparation import component
        import ast,hashlib,json
        from types import SimpleNamespace
        builder=component('controlled_discovery_test',Path(__file__).resolve().parents[2]/'live/prepare_temporary_image.py')
        workspace_module=sys.modules['temporary_workspace']
        for prefix in ('/usr/local','/usr'):
            with self.subTest(prefix=prefix),tempfile.TemporaryDirectory() as td:
                output=Path(td);sandbox=dict(workdir='/app',task_state=dict(roots=[dict(path='/usr/local',relative='.agentsfs-state/install-0')]))
                data=b'exact original public Python bytes';sha=hashlib.sha256(data).hexdigest();environment={'PATH':'unchanged-original'}
                def seed(workspace,*args,**kwargs):
                    source=workspace/'.agentsfs-state/install-0';(source/'bin').mkdir(parents=True)
                    (source/'bin/python3.13').write_bytes(data);(source/'bin/python3.13').chmod(0o755)
                    (source/'lib/python3.13/lib-dynload').mkdir(parents=True)
                    (source/'lib/python3.13/os.py').write_text('original public standard library')
                    (source/'lib/libpython3.13.so.1.0').write_bytes(b'original library')
                def command(argv,**kwargs):
                    self.assertEqual(kwargs['env'],environment)
                    if argv[1]=='create':
                        self.assertIn('--read-only',argv);self.assertEqual(argv[argv.index('--network')+1],'none')
                        self.assertEqual(argv[argv.index('--entrypoint')+1],'python3')
                        self.assertEqual(argv[-4:-2],['-S','-B']);ast.parse(argv[-1]);return 'c'*64
                    self.assertEqual(argv[1:3],['start','--attach'])
                    root='/app/.agentsfs-state/install-0' if prefix=='/usr/local' else '/usr'
                    return json.dumps(dict(executable=root+'/bin/python3.13',prefix=root,sha256=sha,bytes=len(data),mode=0o755)).encode()
                cleanup=SimpleNamespace(OWNER_LABEL='owned',cleanup_container=lambda *args,**kwargs:{'absent':True})
                with patch.object(workspace_module,'prepare_temporary_workspace',side_effect=seed),patch.object(builder,'dependency_module',return_value=cleanup),patch.object(builder.subprocess,'check_output',side_effect=command):
                    result=builder.collect_prepared_control_python('docker',environment,{},dict(Id='sha256:'+'d'*64),sandbox,output,None)
                self.assertEqual(result['declaration']['source_image_id'],'sha256:'+'d'*64)
                receipt=dict(derived_image_id='sha256:'+'d'*64,scoring_image_id='sha256:'+'b'*64,
                    base_execution_contract_preserved=True,task_state=sandbox['task_state'],control_python=result)
                path=output/'profile.json';path.write_text(json.dumps(receipt))
                spec=dict(image=receipt['derived_image_id'],workdir='/app',control_python=result['declaration'],
                    temporary_state_profile=dict(base_image_id=receipt['scoring_image_id']),
                    temporary_image_receipt=dict(path=str(path),sha256=hashlib.sha256(path.read_bytes()).hexdigest()),
                    agent_filesystem_profile=dict(id='controlled-system-root-v1'))
                projection=temporary_state.control_python_options(spec)
                self.assertEqual(projection['config']['flags'],['-S','-B'])
                self.assertEqual(projection['config']['executable'],
                    '/opt/agentsfs-pi/control-python/bin/python3.13' if prefix=='/usr/local' else '/usr/bin/python3.13')
                self.assertEqual(environment,{'PATH':'unchanged-original'})
                self.assertFalse((output/'control-discovery-workspace').exists())
                if prefix=='/usr/local':
                    self.assertEqual(result['artifact']['path'],'control-python/bin/python3.13')
                else:
                    self.assertEqual(result['origin'],'immutable-image');self.assertFalse((output/'control-python').exists())

    def test_layer_python_is_relocated_from_the_diff_id_bound_layer_a_later_layer_deleted(self):
        from task_preparation import component
        from types import SimpleNamespace
        import gzip,hashlib,io,json,tarfile
        builder=component('controlled_layer_test',Path(__file__).resolve().parents[2]/'live/prepare_temporary_image.py')
        def layer(entries):
            data=io.BytesIO()
            with tarfile.open(fileobj=data,mode='w') as archive:
                for name,kind,value in entries:
                    info=tarfile.TarInfo(name);info.mode=0o4755 if name.startswith('usr/bin/') else 0o755
                    if kind=='dir':info.type=tarfile.DIRTYPE;archive.addfile(info)
                    elif kind=='link':info.type=tarfile.SYMTYPE;info.linkname=value;archive.addfile(info)
                    else:info.size=len(value);archive.addfile(info,io.BytesIO(value))
            return data.getvalue()
        executable=b'original public interpreter'
        python=[('usr/bin/python3.12','file',executable),('usr/bin/python3','link','python3.12'),
            ('usr/lib/python3.12','dir',None),('usr/lib/python3.12/os.py','file',b'original stdlib'),
            ('usr/lib/python3.12/_sysconfigdata_real.py','file',b'build data'),
            ('usr/lib/python3.12/_sysconfigdata_alias.py','link','_sysconfigdata_real.py'),
            ('usr/lib/python3.12/sitecustomize.py','link','/etc/python3.12/sitecustomize.py'),
            ('usr/lib/python3.12/dist-packages/tool.py','file',b'not control code')]
        whiteout=[('usr/bin/.wh.python3.12','file',b''),('usr/lib/.wh.python3.12','file',b'')]
        def image(layers):
            diffs=['sha256:'+hashlib.sha256(raw).hexdigest() for raw in layers]
            data=io.BytesIO()
            with tarfile.open(fileobj=data,mode='w') as archive:
                paths=[]
                for index,raw in enumerate(layers):
                    blob=gzip.compress(raw) if index%2 else raw  # containerd keeps gzip, the classic store plain tar
                    path='blobs/sha256/'+hashlib.sha256(blob).hexdigest();paths.append(path)
                    info=tarfile.TarInfo(path);info.size=len(blob);archive.addfile(info,io.BytesIO(blob))
                manifest=json.dumps([dict(Config='blobs/sha256/config',Layers=paths)]).encode()
                info=tarfile.TarInfo('manifest.json');info.size=len(manifest);archive.addfile(info,io.BytesIO(manifest))
            return data.getvalue(),diffs
        cleanup=SimpleNamespace(OWNER_LABEL='owned',cleanup_container=lambda *args,**kwargs:{'absent':True})
        derived=dict(Id='sha256:'+'d'*64)
        def collect(saved,diffs,output,created):
            def run(argv,**kwargs):
                self.assertEqual(argv[1:3],['image','save']);kwargs['stdout'].write(saved)
                return SimpleNamespace(returncode=0)
            def command(argv,**kwargs):
                if argv[1]=='create':
                    created.append(argv);return 'c'*64
                self.assertEqual(argv[1:3],['start','--attach'])
                return json.dumps(dict(prefix='/opt/agentsfs-pi/control-python')).encode()
            base=dict(Id='sha256:'+'b'*64,RootFS=dict(Layers=diffs))
            with patch.object(builder,'dependency_module',return_value=cleanup),patch.object(builder.subprocess,'run',side_effect=run),patch.object(builder.subprocess,'check_output',side_effect=command):
                return builder.collect_layer_control_python('docker',{},base,derived,output,None)
        with tempfile.TemporaryDirectory() as td:
            output=Path(td);created=[]
            saved,diffs=image([layer([('bin/sh','file',b'shell')]),layer(python),layer(whiteout)])
            result=collect(saved,diffs,output,created)
            self.assertEqual((result['origin'],result['declaration']['source_layer']),('image-layer',diffs[1]))
            self.assertEqual(result['declaration']['sha256'],hashlib.sha256(executable).hexdigest())
            target=output/'control-python'
            self.assertEqual((target/'bin/python3.12').read_bytes(),executable)
            self.assertEqual((target/'bin/python3.12').stat().st_mode&0o7777,0o555)
            self.assertTrue((target/'lib/python3.12/_sysconfigdata_alias.py').is_symlink())
            for absent in ('lib/python3.12/sitecustomize.py','lib/python3.12/dist-packages','bin/python3'):
                self.assertFalse((target/absent).exists() or (target/absent).is_symlink(),absent)
            self.assertEqual(list(output.glob('control-layer-*')),[])
            argv=created[0]
            self.assertIn('--read-only',argv);self.assertEqual(argv[argv.index('--network')+1],'none')
            self.assertEqual(argv[argv.index('--entrypoint')+1],'/opt/agentsfs-pi/control-python/bin/python3.12')
            self.assertTrue(argv[argv.index('--mount')+1].endswith(',dst=/opt/agentsfs-pi/control-python,readonly'))
            receipt=dict(derived_image_id=derived['Id'],scoring_image_id='sha256:'+'b'*64,control_python=result)
            path=output/'profile.json';path.write_text(json.dumps(receipt))
            spec=dict(image=derived['Id'],workdir='/app',control_python=result['declaration'],
                temporary_state_profile=dict(base_image_id='sha256:'+'b'*64),
                temporary_image_receipt=dict(path=str(path)),agent_filesystem_profile=dict(id='controlled-system-root-v1'))
            projection=temporary_state.control_python_options(spec)
            self.assertEqual((projection['directory'],projection['config']['executable']),
                             (str(target),'/opt/agentsfs-pi/control-python/bin/python3.12'))
        for case,layers,error in (('tampered',[layer(python)],'diff ID'),('two interpreters',[layer(python),layer(python)],'exactly one')):
            with self.subTest(case=case),tempfile.TemporaryDirectory() as td:
                saved,diffs=image(layers)
                if case=='tampered':diffs=['sha256:'+'0'*64]
                with self.assertRaisesRegex(ValueError,error):
                    collect(saved,diffs,Path(td),[])
                self.assertFalse((Path(td)/'control-python').exists())

class CrabControlSourceTests(unittest.TestCase):
    def test_native_template_mounts_original_control_files_ro_and_bootstrap_only_accepts_exact_placeholders(self):
        from methods.crab_task import template_factory
        from methods.crab import bootstrap_controller_rootfs
        from types import SimpleNamespace
        import json,os
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();bundle=root/'bundle';bundle.mkdir();image='sha256:'+'a'*64
            cache=root/'images';original=cache/('a'*64)/'rootfs';(original/'app').mkdir(parents=True)
            source=root/'public';source.mkdir();receipt=root/'oci-task.json'
            class OriginalTemplate:
                def __init__(self,**kwargs):pass
                def configure_runc_bundle(self,**kwargs):
                    config=dict(root=dict(path='rootfs',readonly=False),process={},linux={},mounts=[])
                    (bundle/'config.json').write_text(json.dumps(config))
                    return SimpleNamespace(runtime_metadata=dict(rootfs_init_dirs=[],rootfs_copy_paths=[dict(source=str(original),destination='/')]),metadata={},image=image)
            templates=SimpleNamespace(DockerComposeTemplate=OriginalTemplate,TemplateLaunchData=lambda **kwargs:SimpleNamespace(**kwargs))
            identity=dict(uid=os.getuid(),gid=os.getgid())
            policy=dict(filesystem_profile=dict(id='controlled-system-root-v1'),original_writable_rootfs=True,writable_rootfs=False,
                security_reference=dict(identity=identity,security=dict(process=dict(capabilities={}),linux={}),resource_controls={}),
                workdir='/app',entrypoint=None,command=['sleep','infinity'],environment={},resources={},network='public')
            config=dict(cwd='/app',sessionDir='/pi-session',model=dict(api='openai-completions'))
            with patch.dict(sys.modules,{'crab':SimpleNamespace(),'crab.templates':templates}):
                template=template_factory(root/'compose',source,'/app',[],{},receipt,execution_policy=policy,controller_config=config)
                result=template.configure_runc_bundle(bundle_dir=bundle,sandbox_id='owned',engine=SimpleNamespace(image_cache_root=cache,interceptor_base_url='http://native-gate.invalid'))
            effective=json.loads((bundle/'config.json').read_text())
            self.assertTrue(effective['root']['readonly'])
            expected={'worker_client.py','events.py','collection.py','process_profile.py','sandbox_controller.py','worker-config.json'}
            readonly={Path(item['destination']).name:item for item in effective['mounts'] if item['destination'].startswith('/pi-control/')}
            self.assertEqual(set(readonly),expected)
            self.assertTrue(all('ro' in item['options'] for item in readonly.values()))
            self.assertEqual(set(result.runtime_metadata['rootfs_init_dirs']),{'pi-session','pi-control'})
            rootfs=bundle/'rootfs';control=rootfs/'pi-control';control.mkdir(parents=True)
            for name in expected:(control/name).touch()
            proof=bootstrap_controller_rootfs(rootfs,Path(__file__).resolve().parents[2],config,'http://native-gate.invalid/v1',identity,'owned',precreated=True,readonly_sources=template.controlled_sources)
            self.assertEqual(set(proof['files']),expected)
            self.assertTrue(all(not (control/name).read_bytes() for name in expected),'host rootfs keeps only source-bound empty mount placeholders')
            (control/'unexpected').touch()
            with self.assertRaisesRegex(ValueError,'placeholders differ'):
                bootstrap_controller_rootfs(rootfs,Path(__file__).resolve().parents[2],config,'http://native-gate.invalid/v1',identity,'owned',precreated=True,readonly_sources=template.controlled_sources)

class MeasuredGradingAdmissionTests(unittest.TestCase):
    def test_real_seal_gate_opens_once_and_binds_transition_receipt_without_agent_reentry(self):
        import retained_grading as grading
        from test_retained_grading import owner_descriptor
        from types import SimpleNamespace
        import hashlib,json
        identity=dict(transport='docker',container_id='a'*64,container_name='owned',owner_run_id='run',
            image_id='sha256:'+'b'*64,init_pid=123,started_at='original-start')
        descriptor=owner_descriptor(self,identity)
        descriptor['binding'].update(agent_filesystem_profile=dict(id='controlled-system-root-v1'),agent_root_identity={'source':'measured fixture'})
        seal=Path(descriptor['pregrade_seal_path']);body=json.loads(seal.read_text());body['identity']=descriptor['binding'];seal.write_text(json.dumps(body));descriptor['pregrade_seal_sha256']=hashlib.sha256(seal.read_bytes()).hexdigest()
        info=dict(Id='a'*64,Name='/owned',Image=identity['image_id'],State=dict(Running=True,Pid=123,StartedAt='original-start'),Config=dict(Labels={'agentsfs.pi.owner':'run'}))
        response=SimpleNamespace(returncode=0,stdout=json.dumps([info]))
        with patch.object(grading,'remount_retained_root',return_value=dict(qualified=True,before='read-only',after='writable',readonly_submounts_preserved=True)) as remount,patch('subprocess.run',return_value=response):
            descriptor['terminal_seal']['qualified']=False
            with self.assertRaisesRegex(grading.RetainedGradingUnsupported,'terminal retained handle'):
                grading.enter_original_grading(descriptor)
            remount.assert_not_called();descriptor['terminal_seal']['qualified']=True
            proof=grading.enter_original_grading(descriptor)
            remount.assert_called_once_with(123,expected=descriptor['binding']['agent_root_identity'])
            self.assertEqual(grading.enter_original_grading(descriptor),proof);self.assertEqual(remount.call_count,1)
            Path(descriptor['original_grading_root']['path']).write_text('{}')
            with self.assertRaisesRegex(grading.RetainedGradingUnsupported,'root receipt differs'):
                grading.enter_original_grading(descriptor)
            self.assertEqual(remount.call_count,1)


if __name__ == '__main__':
    unittest.main()
