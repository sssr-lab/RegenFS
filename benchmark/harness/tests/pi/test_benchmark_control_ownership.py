"""The declared benchmark clock is outside recovered agent state."""
import importlib
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[4]/'benchmark/tasks'))


class BenchmarkControlTests(unittest.TestCase):
    def test_owner_keeps_bound_control_contract_in_owned_output(self):
        import benchmark_control as control
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve();seed=root/'seed';(seed/'app').mkdir(parents=True)
            contract=dict(seed=str(seed),identity='fixture:task',base_image_id='sha256:'+'b'*64,
                registration_sha256='a'*64,declaration=dict(workdir='/app',payload=[],
                startup=dict(service_argv=['/app/service.sh'],environment={'BOOTSTRAP_ATTACHED':'1'})))
            owner=control.Supervisor(root/'benchmark-control',contract,dict(user='0',resources={},environment={}),
                'sha256:'+'b'*64,SimpleNamespace(identity={'runId':'one-run'}))
            with patch.object(control.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout='a'*64,stderr='')):
                attachment=owner.prepare()
            artifact=root/'benchmark-control/control-contract.json'
            self.assertTrue(artifact.is_file(),'bound source-control metadata is missing from owned output')
            self.assertEqual(json.loads(artifact.read_text()),contract)
            self.assertEqual(attachment['control_contract'],dict(path=str(artifact),sha256=control.digest(artifact)))
            receipt=json.loads((owner.output/'owner.json').read_text())
            self.assertEqual(receipt['attachment']['container_id'],attachment['container_id'])
            self.assertEqual(receipt['attachment']['image'],contract['base_image_id'])
            self.assertEqual(receipt['attachment']['owner'],'one-run')
            self.assertEqual(receipt['attachment']['registration_sha256'],contract['registration_sha256'])
            from evidence import lightweight_artifacts,finish_export
            for mode in ('bounded','full'):
                with self.subTest(mode=mode):
                    options={'artifacts':lightweight_artifacts(root,root/'events.jsonl',[],None,None)} if mode=='bounded' else {}
                    finish_export(root,{}, {},{'sha256':'source'},**options)
                    exported={row['relative_path']:row for row in json.loads((root/'evidence-export.json').read_text())['raw_logs']}
                    self.assertEqual(exported['benchmark-control/control-contract.json']['sha256'],attachment['control_contract']['sha256'])
                    self.assertEqual(exported['benchmark-control/owner.json']['sha256'],control.digest(owner.output/'owner.json'))

    def test_control_json_export_is_exact_in_bounded_and_full_modes(self):
        from evidence import lightweight_artifacts,finish_export
        with tempfile.TemporaryDirectory() as directory:
            output=Path(directory).resolve();control=output/'benchmark-control';control.mkdir()
            names=['control-contract.json','owner.json','cleanup.json','natural-completion.json']
            for name in names:(control/name).write_text('{"bound":"metadata"}')
            payload=control/'payload';payload.mkdir()
            for name in ['private.log','private.jsonl','owner.json','request.body']:
                (payload/name).write_text('supervisor payload must not be exported')
            expected={'benchmark-control/'+name for name in names}
            with patch.object(Path,'rglob',side_effect=AssertionError('bounded export discovered output')):
                paths=lightweight_artifacts(output,output/'events.jsonl',[],None,None)
                finish_export(output,{}, {},{'sha256':'source'},artifacts=paths)
            bounded={row['relative_path'] for row in json.loads((output/'evidence-export.json').read_text())['raw_logs']}
            with self.subTest(mode='bounded'):
                self.assertTrue(expected<=bounded,'bounded exporter loses owned control evidence')
            finish_export(output,{}, {},{'sha256':'source'})
            full={row['relative_path'] for row in json.loads((output/'evidence-export.json').read_text())['raw_logs']}
            with self.subTest(mode='full'):
                self.assertTrue(expected<=full,'full exporter loses owned control evidence')
            with self.subTest(mode='full-payload-refusal'):
                self.assertFalse(any(path.startswith('benchmark-control/payload/') for path in full))
            with self.assertRaisesRegex(ValueError,'benchmark control'):
                finish_export(output,{}, {},{'sha256':'source'},artifacts=[payload/'private.log'])
            (control/'natural-completion.json').unlink()
            paths=lightweight_artifacts(output,output/'events.jsonl',[],None,None)
            finish_export(output,{}, {},{'sha256':'source'},artifacts=paths)
            self.assertNotIn('benchmark-control/natural-completion.json',
                {row['relative_path'] for row in json.loads((output/'evidence-export.json').read_text())['raw_logs']})

    def test_natural_source_completion_attaches_without_refilling_epoch(self):
        import benchmark_control as control
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); (root/'app').mkdir(); (root/'app/remaining').write_text('0\n')
            owner=object.__new__(control.Supervisor)
            owner.created=owner.started=True;owner.attachment={'root':str(root)}
            owner.output=root;owner.start_identity=dict(pid=123,started_at='one-start');owner.epoch_evidence={}
            owner.contract=dict(declaration=dict(startup=dict(
                completion=dict(path='/app/remaining',text='0\n',exit_code=0),epoch_files=[])))
            state=dict(Running=False,Pid=0,ExitCode=0,StartedAt='one-start')
            owner.inspect=lambda:dict(State=state,RestartCount=0)
            try:
                attached=owner.start()
            except RuntimeError:
                attached=None
            self.assertIs(attached,owner.attachment,'original natural completion must not restart or reset the timer')
            state['ExitCode']=1
            with self.assertRaises(RuntimeError):owner.start()
            state['ExitCode']=0;(root/'app/remaining').write_text('1\n')
            with self.assertRaises(RuntimeError):owner.start()

    def test_crab_observer_rejects_writable_external_control_view(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from test_crab_materialization import CrabImageMaterialization
        fixture=CrabImageMaterialization();fixture.setUp();self.addCleanup(fixture.doCleanups)
        worker=fixture.live_worker()
        view=fixture.root/'live/agentsfs-benchmark-control';view.mkdir()
        worker.benchmark_control=dict(root_identity={'device':view.stat().st_dev,'inode':view.stat().st_ino})
        mounts=fixture.root/'live/proc/self/mountinfo'
        original=mounts.read_text()
        mounts.write_text(original+'12 1 0:12 / /agentsfs-benchmark-control ro - ext4 source rw\n')
        with fixture.root_ownership():
            proof=worker.validate_temporary()
            self.assertIsNotNone(proof.get('benchmark_control'),'native observer lost external ownership boundary')
            mounts.write_text(original+'12 1 0:12 / /agentsfs-benchmark-control rw - ext4 source rw\n')
            with self.assertRaisesRegex(RuntimeError,'read-only'):
                worker.validate_temporary()

    def test_actual_docker_control_mount_must_be_readonly_and_exact(self):
        import benchmark_control as control
        self.assertTrue(hasattr(control,'validate_mount'),'actual control mount proof is missing')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve()
            attachment=dict(profile=control.PROFILE,root=str(root),container_id='a'*64,
                environment={},agent_view='read-only')
            mount=dict(Source=str(root),Destination=control.MOUNT,RW=False,Type='bind')
            control.validate_mount({'Mounts':[mount]},attachment)
            with self.assertRaisesRegex(ValueError,'read-only'):
                control.validate_mount({'Mounts':[dict(mount,RW=True)]},attachment)
            with self.assertRaisesRegex(ValueError,'exact'):
                control.validate_mount({'Mounts':[dict(mount,Source=str(root/'other'))]},attachment)

    def test_prepare_seals_source_and_only_declared_projection(self):
        import benchmark_control as control
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve(); source=root/'source';source.mkdir()
            (source/'service.sh').write_text('supervisor');(source/'clock').mkdir()
            (source/'code').write_text('initial code');(source/'cache').mkdir();(source/'cache'/'dep').write_text('dep')
            environment=root/'environment';environment.mkdir();(environment/'Dockerfile').write_text('pinned source')
            declaration=dict(schema_version=1,identity='fixture:task',workdir='/app',agent_view='read-only',
                source_files={'Dockerfile':control.digest(environment/'Dockerfile')},
                payload=[dict(path='/app/service.sh',type='file',sha256=control.digest(source/'service.sh')),
                    dict(path='/app/clock',type='directory',initial='empty')],startup=dict(entrypoint=['/app/start.sh'],
                    command_passthrough=True,environment={'BOOTSTRAP_ATTACHED':'1'},service_argv=['/app/service.sh'],
                    ready_files=['/app/clock/epoch'],epoch_files=[],completion=dict(path='/app/clock/remaining',text='0\n',exit_code=0),
                    source_environment={},service_workdir='/',service_unset_environment=[]))
            registration=control.registration(root,'fixture:task');registration.parent.mkdir(parents=True)
            registration.write_text(json.dumps(declaration))
            contract=dict(contract_sha256='a'*64,image={'id':'sha256:'+'b'*64},phases={'agent':{'effective':{'entrypoint':['/app/start.sh']}}})
            metadata=dict(environment_dir=str(environment),source_artifact_sha256='c'*64,source_version='fixed')
            spec=dict(identity='fixture:task',workspace=str(source),workdir='/app',execution_contract=contract,
                task_identity={'source_artifact_sha256':'c'*64,'source_version':'fixed'})
            prepared=control.prepare(root,spec,metadata,root)
            resolved=control.resolve(prepared,root)
            # Source code and dependency modifications remain ordinary protected
            # files; advancing the external clock is outside a copied restore.
            projected=Path(prepared['workspace']);(projected/'code').write_text('changed code')
            (projected/'cache/dep').write_text('changed dep')
            from workspace_metadata import copy_task_tree
            copy_task_tree(projected,root/'snapshot')
            runtime=root/'runtime-control';copy_task_tree(resolved['seed'],runtime)
            (runtime/'app/clock/epoch').write_text('200')
            copy_task_tree(root/'snapshot',root/'restored')
            self.assertEqual((root/'restored/code').read_text(),'changed code')
            self.assertEqual((root/'restored/cache/dep').read_text(),'changed dep')
            self.assertEqual((runtime/'app/clock/epoch').read_text(),'200')
            # Registered source mutation cannot silently broaden the exclusion.
            registration.write_text(json.dumps(dict(declaration,agent_view='read-write')))
            with self.assertRaisesRegex(ValueError,'source binding'):
                control.resolve(prepared,root)
            unregistered=dict(spec,identity='fixture:unregistered')
            self.assertIs(control.prepare(root,unregistered,metadata,root),unregistered)

    def test_retained_bash_exec_uses_declared_guard(self):
        import retained_grading
        descriptor=dict(identity={'transport':'crab'},benchmark_control=dict(
            environment={'BOOTSTRAP_ATTACHED':'1'}))
        with patch.object(retained_grading,'validate_descriptor',return_value={'transport':'crab'}), \
                patch.object(retained_grading,'crab_command',return_value=dict(returncode=0,stdout='',stderr='')) as invoke:
            retained_grading.private_exec(descriptor,'true',cwd='/app',user=None,
                environment={'BASH_ENV':'/etc/profile.d/source.sh'},timeout=1)
        self.assertEqual(invoke.call_args.kwargs['environment'],dict(
            BASH_ENV='/etc/profile.d/source.sh',BOOTSTRAP_ATTACHED='1'))

    def test_official_score_propagates_one_control_attachment_without_restarting(self):
        from verification import official_score
        root=Path(__file__).resolve().parents[4]
        attachment={'binding':'logical-run'}
        with patch('run_verifier.verify',return_value={'reward':0}) as verify:
            try:
                result=official_score(root,'manifest','workspace','image','none','score',benchmark_control=attachment)
            except TypeError:
                result=None
        self.assertIsNotNone(result,'official scorer loses logical-run benchmark control')
        self.assertEqual(verify.call_args.kwargs['benchmark_control'],attachment)

    def test_external_aliases_allow_only_exact_source_declared_link(self):
        from temporary_state import validate_copied_workspace_symlinks
        with tempfile.TemporaryDirectory() as directory:
            workspace=Path(directory)
            (workspace/'service.sh').symlink_to('/agentsfs-benchmark-control/app/service.sh')
            options=dict(external_aliases={'service.sh':'/agentsfs-benchmark-control/app/service.sh'})
            # This grant cannot be an arbitrary external-prefix exemption.
            try:
                proof=validate_copied_workspace_symlinks(workspace,'/app',**options)
            except TypeError:
                proof=None
            self.assertIsNotNone(proof, 'exact benchmark-control alias support is missing')
            (workspace/'escape').symlink_to('/agentsfs-benchmark-control/app/other')
            with self.assertRaisesRegex(ValueError,'outside'):
                validate_copied_workspace_symlinks(workspace,'/app',**options)
            (workspace/'escape').unlink();(workspace/'service.sh').unlink()
            (workspace/'service.sh').symlink_to('/agentsfs-benchmark-control/../etc/passwd')
            with self.assertRaisesRegex(ValueError,'invalid'):
                validate_copied_workspace_symlinks(workspace,'/app',external_aliases={
                    'service.sh':'/agentsfs-benchmark-control/../etc/passwd'})

    def test_crab_external_control_mount_does_not_enter_native_writable_views(self):
        from methods import crab_task
        self.assertTrue(hasattr(crab_task,'apply_benchmark_control_mount'), 'CRAB external control binding is missing')
        import benchmark_control as control
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve(); (root/'control').mkdir()
            attachment=dict(profile=control.PROFILE,root=str(root/'control'),container_id='a'*64,
                environment={'BOOTSTRAP_ATTACHED':'1'},agent_view='read-only')
            config={'mounts':[], 'process':{'args':['sh','-c','sleep infinity']}}
            crab_task.apply_benchmark_control_mount(config,attachment)
            mount=config['mounts'][0]
            self.assertEqual(mount['source'],str(root/'control'))
            self.assertEqual(mount['destination'],control.MOUNT)
            self.assertIn('ro',mount['options'])
            with self.assertRaisesRegex(ValueError,'reject agent writes'):
                control.attachment_options(dict(attachment,agent_view='read-write'))
            self.assertEqual(config['process']['args'],['sh','-c','sleep infinity'])
            self.assertNotIn('/app',mount['source'])

    def test_effective_mapping_preserves_command_limits_and_only_declared_guard(self):
        import benchmark_control as control
        original = dict(entrypoint=['/app/start.sh'], command=['sh','-c','sleep infinity'],
            environment={'BASH_ENV':'/etc/profile.d/original.sh','TASK_BUDGET_SECS':'14400'},
            resources={'cpus':8,'memory':'32768m'}, timeout_sec=72000, user='0')
        contract = dict(registration_sha256='a'*64, declaration=dict(startup=dict(
            entrypoint=['/app/start.sh'], environment={'BOOTSTRAP_ATTACHED':'1'})))
        effective = control.effective_policy(original, contract)
        self.assertEqual(effective['entrypoint'], [])
        self.assertEqual(effective['command'], original['command'])
        self.assertEqual(effective['environment'], {**original['environment'],'BOOTSTRAP_ATTACHED':'1'})
        for field in ('resources','timeout_sec','user'):
            self.assertEqual(effective[field], original[field])
        self.assertEqual(original['entrypoint'], ['/app/start.sh'])
        self.assertIs(control.effective_policy(original, None), original)

    def test_owner_attachment_and_worker_close_do_not_restart_supervisor(self):
        import benchmark_control as control
        self.assertTrue(hasattr(control, 'Supervisor'), 'logical-run owner is missing')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); seed=root/'seed'; (seed/'app').mkdir(parents=True)
            (seed/'app/clock').mkdir(); (seed/'app/clock/epoch').write_text('123')
            contract = dict(seed=str(seed), registration_sha256='a'*64,
                declaration=dict(workdir='/app', payload=[dict(path='/app/clock',type='directory')], startup=dict(service_argv=['/app/service.sh'],
                    ready_files=['/app/clock/epoch'], environment={'BOOTSTRAP_ATTACHED':'1'},epoch_files=[])))
            policy=dict(user='0',environment={'TASK_BUDGET_SECS':'14400'},resources={'cpus':8,'memory':'32768m'})
            events=SimpleNamespace(identity={'runId':'one-run'})
            container_id='a'*64; running=False; calls=[]
            def run(argv, **kwargs):
                nonlocal running
                calls.append(argv)
                if argv[1]=='create': out=container_id
                elif argv[1]=='start': running=True; out=container_id
                elif argv[1]=='stop': running=False; out=container_id
                elif argv[1]=='inspect': out=json.dumps([dict(Id=container_id,Name='/'+owner.name,
                    Image='sha256:'+'b'*64,Config={'Labels':{'agentsfs.pi.owner':'one-run'}},
                    State={'Running':running,'Pid':123 if running else 0,'ExitCode':0,'StartedAt':'one-start'})])
                else: out=container_id
                return SimpleNamespace(returncode=0,stdout=out,stderr='')
            owner=control.Supervisor(root/'owner', contract, policy, 'sha256:'+'b'*64, events)
            self.assertTrue(hasattr(owner,'prepare'), 'service create/start boundary is missing')
            with patch.object(control.subprocess,'run',side_effect=run):
                owner.prepare()
                self.assertEqual(sum(argv[1]=='start' for argv in calls),0)
                attachment=owner.start()
                owner.start()  # A replacement attaches, never restarts.
                first=control.attachment_options(attachment)
                second=control.attachment_options(attachment)
                self.assertEqual(first,second)
                self.assertEqual((Path(attachment['root'])/'app/clock/epoch').read_text(),'123')
                self.assertEqual(sum(argv[1]=='start' for argv in calls),1)
                owner.close()
            stop=next(argv for argv in calls if argv[1]=='stop')
            self.assertEqual(stop[-1],container_id)
            self.assertEqual(stop[2:4],['--time','10'])
            create=next(argv for argv in calls if argv[1]=='create')
            self.assertIn('TASK_BUDGET_SECS=14400',create)
            self.assertIn('BOOTSTRAP_ATTACHED=1',create,'service lost original entrypoint bootstrap Env')
            self.assertEqual(policy['environment'],{'TASK_BUDGET_SECS':'14400'})
            self.assertIn('/usr/bin/env',create)
            self.assertNotIn('--pid',create)

    def test_control_declaration_requires_source_bound_projection(self):
        try:
            control = importlib.import_module('benchmark_control')
        except ModuleNotFoundError:
            control = None
        self.assertIsNotNone(control, 'source-bound benchmark ownership projection is missing')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root/'source'; source.mkdir()
            (source/'service.sh').write_text('original supervisor bytes\n')
            (source/'.clock').mkdir()
            (source/'existing-code').write_text('original code')
            (source/'dependency-cache').mkdir(); (source/'dependency-cache'/'v1').write_text('cache')
            declaration = dict(schema_version=1, identity='fixture:task', workdir='/app',agent_view='read-only',
                source_files={}, payload=[dict(path='/app/service.sh', type='file',
                    sha256=hashlib.sha256((source/'service.sh').read_bytes()).hexdigest()),
                    dict(path='/app/.clock', type='directory',initial='empty')],
                startup=dict(entrypoint=['/app/entrypoint.sh'], command_passthrough=True,
                    environment={'BOOTSTRAP_ATTACHED':'1'}, service_argv=['/app/service.sh'],
                    ready_files=['/app/.clock/epoch'],epoch_files=[],completion=dict(path='/app/.clock/remaining',text='0\n',exit_code=0),
                    source_environment={},service_workdir='/',service_unset_environment=[]))
            projected, seed = control.project(source, root/'projection', root/'seed', declaration)
            self.assertEqual((projected/'existing-code').read_text(), 'original code')
            self.assertEqual((projected/'dependency-cache'/'v1').read_text(), 'cache')
            self.assertEqual((projected/'service.sh').readlink(), Path('/agentsfs-benchmark-control/app/service.sh'))
            self.assertTrue((seed/'app/.clock').is_dir())
            self.assertEqual((source/'service.sh').read_text(), 'original supervisor bytes\n')
            (source/'service.sh').write_text('changed')
            with self.assertRaisesRegex(ValueError, 'payload.*sha256'):
                control.project(source, root/'bad', root/'bad-seed', declaration)

    def test_registered_declarations_bind_the_cached_task_source(self):
        # Every source-registered service must validate and name the exact public source bytes:
        # Dockerfile and service files by hash, file payloads equal to their workspace/ source,
        # an 'empty' directory created by the Dockerfile, an 'absent' one only by the declared service.
        import re, tarfile
        import benchmark_control as control
        repo = Path(__file__).resolve().parents[4]
        hooks = repo/'benchmark/harness/vm-scripts/task-hooks.d'
        archives = {'frontier-swe': repo/'benchmark/.cache/task-sources/frontier-swe-111464af7933002a9192240798cbcf65d2790296.tar.gz'}
        registered = sorted(hooks.glob('*/*.control.json'))
        self.assertIn(hooks/'frontier-swe/lua-native-compiler.control.json', registered)
        for path in registered:
            with self.subTest(registration=path.name):
                declaration = control.validate(json.loads(path.read_text()))
                suite, task = declaration['identity'].split(':', 1)
                self.assertEqual(control.registration(repo, declaration['identity']), path)
                if not archives[suite].is_file():
                    self.skipTest(archives[suite].name + ' not cached; `python3 benchmark/tasks/materialize.py '
                                  '--task ' + declaration['identity'] + '` downloads it')
                with tarfile.open(archives[suite]) as source:
                    members = {member.name.split('/tasks/'+task+'/environment/', 1)[1]: member for member in source.getmembers()
                               if '/tasks/'+task+'/environment/' in member.name}
                    read = lambda name: source.extractfile(members[name]).read()
                    for name, expected in declaration['source_files'].items():
                        self.assertEqual(hashlib.sha256(read(name)).hexdigest(), expected, name)
                    dockerfile = read('Dockerfile').decode()
                    service = read('workspace/'+declaration['startup']['service_argv'][0].rsplit('/', 1)[1]).decode()
                    for row in declaration['payload']:
                        relative = 'workspace/' + str(control.payload_relative(row['path'], declaration['workdir']))
                        if row['type'] == 'file':
                            self.assertEqual(declaration['source_files'][relative], row['sha256'], row['path'])
                        elif row['initial'] == 'empty':
                            self.assertRegex(dockerfile, r'mkdir[^\n]*\s'+re.escape(row['path'])+r'(\s|$)')
                        else:
                            self.assertNotIn(relative, members)
                            self.assertNotRegex(dockerfile, r'mkdir[^\n]*\s'+re.escape(row['path'])+r'(\s|$)')
                            self.assertIn(row['path'], service)
                self.assertIn('ENTRYPOINT ' + json.dumps(declaration['startup']['entrypoint']), dockerfile)
                for key, value in declaration['startup']['source_environment'].items():
                    self.assertIn('ENV %s=%s' % (key, value), dockerfile)

    def test_absent_service_directory_is_linked_but_never_seeded(self):
        import benchmark_control as control
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve(); source=root/'source';source.mkdir()
            (source/'service.sh').write_text('mkdir -p /app/.clock\n');(source/'code').write_text('initial code')
            environment=root/'environment';environment.mkdir();(environment/'Dockerfile').write_text('pinned source')
            declaration=dict(schema_version=1,identity='fixture:task',workdir='/app',agent_view='read-only',
                source_files={'Dockerfile':control.digest(environment/'Dockerfile')},
                payload=[dict(path='/app/service.sh',type='file',sha256=control.digest(source/'service.sh')),
                    dict(path='/app/.clock',type='directory',initial='absent')],startup=dict(entrypoint=['/app/start.sh'],
                    command_passthrough=True,environment={'BOOTSTRAP_ATTACHED':'1'},service_argv=['/app/service.sh'],
                    ready_files=['/app/.clock/epoch'],epoch_files=['/app/.clock/epoch'],completion=dict(path='/app/.clock/remaining',text='0\n',exit_code=0),
                    source_environment={},service_workdir='/',service_unset_environment=[]))
            registration=control.registration(root,'fixture:task');registration.parent.mkdir(parents=True)
            registration.write_text(json.dumps(declaration))
            contract=dict(contract_sha256='a'*64,image={'id':'sha256:'+'b'*64},phases={'agent':{'effective':{'entrypoint':['/app/start.sh']}}})
            metadata=dict(environment_dir=str(environment),source_artifact_sha256='c'*64,source_version='fixed')
            spec=dict(identity='fixture:task',workspace=str(source),workdir='/app',execution_contract=contract,
                task_identity={'source_artifact_sha256':'c'*64,'source_version':'fixed'})
            prepared=control.prepare(root,spec,metadata,root)
            resolved=control.resolve(prepared,root)
            projected=Path(prepared['workspace'])
            self.assertEqual((projected/'.clock').readlink(),Path(control.MOUNT+'/app/.clock'))
            self.assertEqual((projected/'code').read_text(),'initial code')
            self.assertFalse((Path(resolved['seed'])/'app/.clock').exists())
            self.assertIsNone(resolved['seed_metadata']['/app/.clock'])
            self.assertEqual(control.aliases(resolved)['.clock'],control.MOUNT+'/app/.clock')
            # The seed may not gain the entry later, and a source that has it is not 'absent'.
            (Path(resolved['seed'])/'app/.clock').mkdir()
            with self.assertRaisesRegex(ValueError,'declared absent'):
                control.resolve(prepared,root)
            (source/'.clock').mkdir()
            with self.assertRaisesRegex(ValueError,'declared absent'):
                control.project(source,root/'bad',root/'bad-seed',declaration)

    def test_control_hardlink_cannot_leave_a_writable_agent_alias(self):
        import benchmark_control as control
        import os
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source';source.mkdir()
            (source/'service.sh').write_text('supervisor');(source/'clock').mkdir()
            declaration=dict(schema_version=1,identity='fixture:task',workdir='/app',agent_view='read-only',
                source_files={},payload=[dict(path='/app/service.sh',type='file',sha256=control.digest(source/'service.sh')),
                    dict(path='/app/clock',type='directory',initial='empty')],startup=dict(entrypoint=['/app/start.sh'],
                    command_passthrough=True,environment={},source_environment={},service_workdir='/',
                    service_unset_environment=[],service_argv=['/app/service.sh'],ready_files=['/app/clock/epoch'],
                    epoch_files=[],completion=dict(path='/app/clock/remaining',text='0\n',exit_code=0)))
            os.link(source/'service.sh',source/'agent-alias')
            with self.assertRaisesRegex(ValueError,'hardlink'):
                control.project(source,root/'projection',root/'seed',declaration)


if __name__ == '__main__':
    unittest.main()
