"""Terminal retained-environment admission; no Docker/native execution."""
import copy
import json
import os
import stat
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'tasks'))
import retained_grading as retained


def owner_descriptor(testcase,identity):
    import hashlib
    temporary=tempfile.TemporaryDirectory();testcase.addCleanup(temporary.cleanup)
    root=Path(temporary.name).resolve();manifest=root/'manifest.json';manifest.write_text('original source')
    binding={'task_manifest_path':str(manifest),'task_manifest_sha256':hashlib.sha256(manifest.read_bytes()).hexdigest(),'environment_incarnation':identity}
    seal=root/'seal.json';seal.write_text(json.dumps(dict(identity=binding,drain={'qualified':True},publication={'qualified':True},channels={'qualified':True})))
    storage=root/'storage.json';storage.write_text('sealed pregrade measurement')
    return dict(schema_version=1,identity=identity,binding=binding,terminal_seal={'qualified':True},pregrade_seal_path=str(seal),
                pregrade_seal_sha256=hashlib.sha256(seal.read_bytes()).hexdigest(),measurement_storage={'path':str(storage),'sha256':hashlib.sha256(storage.read_bytes()).hexdigest()})


class RetainedAdmissionTests(unittest.TestCase):
    def test_channels_close_before_private_admission_and_unknown_usage_is_preserved(self):
        order=[]
        gate=SimpleNamespace(close=lambda:order.append('gate'),status=lambda:dict(state='closed',inflight=0))
        relay=SimpleNamespace(close=lambda:order.append('relay'),thread=SimpleNamespace(is_alive=lambda:False),connections=[])
        agent=dict(settlement_complete=True,inflight_reserved_output_tokens=0,unknown_usage=3)
        verifier=dict(settlement_complete=True,inflight_reserved_output_tokens=0)
        proof=retained.close_agent_channels(gate,relay,agent,verifier)
        self.assertEqual(order,['gate','relay'])
        self.assertTrue(proof['qualified'])
        self.assertEqual(proof['agent_ledger'],agent)
        self.assertEqual(proof['verifier_ledger'],verifier)
        # A W4 script row has no verifier ledger; the agent ledger is still required settled.
        self.assertTrue(retained.close_agent_channels(gate,relay,agent,None)['qualified'])
        with self.assertRaisesRegex(retained.RetainedGradingUnsupported,'agent ledger'):
            retained.close_agent_channels(gate,relay,dict(agent,settlement_complete=False),None)

    def test_failed_close_or_unsettled_ledger_refuses_admission_and_closes_relay(self):
        for failure in ('gate','inflight','ledger','relay'):
            with self.subTest(failure=failure):
                closed=[]
                def close_gate():
                    if failure=='gate':raise RuntimeError('close failed')
                gate=SimpleNamespace(close=close_gate,status=lambda:dict(state='closed',inflight=int(failure=='inflight')))
                relay=SimpleNamespace(close=lambda:closed.append(True),thread=SimpleNamespace(is_alive=lambda:failure=='relay'),connections=[])
                ledger=dict(settlement_complete=failure!='ledger',inflight_reserved_output_tokens=0)
                with self.assertRaisesRegex(retained.RetainedGradingUnsupported,'terminal'):
                    retained.close_agent_channels(gate,relay,ledger,ledger)
                self.assertEqual(closed,[True])

    def test_exact_incarnation_owner_image_and_running_state_required(self):
        original=dict(Id='a'*64,Name='/owned',Image='sha256:'+'b'*64,
                      Config={'Labels':{'agentsfs.pi.owner':'run'}},State={'Running':True,'Pid':72,'StartedAt':'date'})
        identity=retained.docker_identity(original,name='owned',owner='run',image=original['Image'])
        self.assertEqual(identity['container_id'],original['Id'])
        for mutate in (lambda x:x.update(Id='c'*64),lambda x:x['Config']['Labels'].update({'agentsfs.pi.owner':'foreign'}),
                       lambda x:x['State'].update(Pid=73),lambda x:x['State'].update(Running=False)):
            changed=copy.deepcopy(original);mutate(changed)
            with self.assertRaisesRegex(retained.RetainedGradingUnsupported,'incarnation|ownership|running'):
                retained.validate_docker_identity(changed,identity)

    def test_phase_transition_preserves_source_user_workdir_timeout_but_refuses_unmapped_resources_network(self):
        agent=dict(network={'mode':'public'},resources={'cpus':2,'memory_mb':1024,'pids_limit':None},workdir='/app/nested')
        scorer=dict(agent,user='root',env={'KEY':'${KEY}'},timeout_sec=6000)
        phase=dict(effective=scorer,stages=[dict(effective=dict(scorer,user='ubuntu',timeout_sec=1800))])
        self.assertEqual(retained.require_phase_mapping(agent,phase),phase)
        for key,value in [('network',{'mode':'no-network'}),('resources',{'cpus':4,'memory_mb':1024,'pids_limit':None})]:
            bad=copy.deepcopy(phase);bad['stages'][0]['effective'][key]=value
            with self.assertRaisesRegex(retained.RetainedGradingUnsupported,'transition'):
                retained.require_phase_mapping(agent,bad)

    def test_pregrade_copy_is_frozen_and_seal_rejects_failed_drain_or_publication(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);root.chmod(0o700);workspace=root/'work';workspace.mkdir();workspace.chmod(0o751);(workspace/'answer').write_bytes(b'\0\xffcandidate')
            identity={'run_id':'r','task_identity':'suite:task','system':'nocp','arm':None}
            proof=dict(qualified=True)
            for bad in ('drain','publication','channels'):
                values=dict(drain=proof,publication=proof,channels=proof)
                values[bad]=dict(qualified=False)
                with self.assertRaises(retained.RetainedGradingUnsupported):
                    retained.seal_candidate(workspace,root/('bad-'+bad),identity=identity,**values)
                self.assertFalse((root/('bad-'+bad)).exists())
            receipt=retained.seal_candidate(workspace,root/'seal',identity=identity,drain=proof,publication=proof,channels=proof)
            self.assertEqual(receipt['workspace_metadata']['mode'],0o751)
            self.assertEqual((root/'seal/candidate').stat().st_mode & 0o7777,0o751)
            self.assertEqual(root.stat().st_mode & 0o7777,0o700)
            (workspace/'answer').write_bytes(b'grader changed')
            self.assertEqual((root/'seal/candidate/answer').read_bytes(),b'\0\xffcandidate')
            self.assertEqual(json.loads((root/'seal/seal.json').read_text()),receipt)
            self.assertFalse(receipt['formal_qualified'])
            self.assertEqual(receipt['grader_mutations'],'post_measurement_only')


if __name__=='__main__':unittest.main()

class NativeSealTests(unittest.TestCase):
    def test_crab_terminal_transition_drains_original_pools_and_checks_timeout_failure(self):
        from methods.crab_daemon import seal_system
        import threading
        for active in (False,True):
            calls=[]
            description=SimpleNamespace(metadata={'rootfs_path':'/owned/rootfs'},status='running')
            runtime=SimpleNamespace(describe=lambda sid:description,inspect_runtime=lambda sid:SimpleNamespace(pid=10,status='running',bundle_path='/owned/bundle'))
            system=SimpleNamespace(_stop_event=threading.Event(),_monitor_thread=None,_recovery_pool=None,_coordination_pool=None,
                _active_coordination=set(),scheduler=SimpleNamespace(is_sandbox_deactivated=lambda sid:True),
                executor=SimpleNamespace(has_active_job=lambda sid:active))
            def stop():calls.append('stop');system._stop_event.set()
            system.stop=stop
            system.quiesce_for_verification=lambda sid,**kwargs:calls.append('native-quiesce')
            engine=SimpleNamespace(system=system,runtime=runtime)
            if active:
                with self.assertRaisesRegex(RuntimeError,'active native jobs'):seal_system(engine,'owned')
            else:
                result=seal_system(engine,'owned');self.assertTrue(result['qualified']);self.assertEqual(result['init_pid'],10)
            self.assertEqual(calls,['stop','native-quiesce'])

    def test_publication_freeze_uses_existing_owned_drain_without_checkpoint(self):
        calls=[]
        driver=SimpleNamespace(stop=lambda:calls.append('stop'),proxy=None,adapter=SimpleNamespace(process=None))
        result=retained.freeze_publication('agentsfs',driver)
        self.assertEqual(calls,['stop']);self.assertTrue(result['qualified'])
        with self.assertRaisesRegex(retained.RetainedGradingUnsupported,'ContextFS'):
            retained.freeze_publication('contextfs',SimpleNamespace())

class RetainedTransportTests(unittest.TestCase):
    def test_owner_handle_cannot_reopen_and_private_exec_env_uses_only_anonymous_fd(self):
        import subprocess
        identity=dict(transport='docker',container_id='a'*64,container_name='owned',owner_run_id='run',image_id='sha256:'+'b'*64,init_pid=72,started_at='date')
        descriptor=owner_descriptor(self,identity)
        seen=[]
        def run(argv,**kwargs):
            seen.append((argv,kwargs))
            if argv[1]=='inspect':return SimpleNamespace(returncode=0,stdout=json.dumps([dict(Id='a'*64,Name='/owned',Image=identity['image_id'],Config={'Labels':{'agentsfs.pi.owner':'run'}},State={'Running':True,'Pid':72,'StartedAt':'date'})]).encode(),stderr=b'')
            self.assertNotIn('private-key',str(argv));self.assertNotIn('private-key',str(kwargs.get('env')))
            fd=kwargs['pass_fds'][0]
            import os
            self.assertEqual(os.read(fd,4096),b'KEY=private-key\nPATH=/container\n')
            return subprocess.CompletedProcess(argv,0,b'answer',b'')
        with patch('subprocess.run',side_effect=run):
            result=retained.private_exec(descriptor,'echo result',cwd='/app',user='root',environment={'KEY':'private-key','PATH':'/container'},timeout=5)
        self.assertEqual(result.stdout,b'answer')
        self.assertTrue(any('--env-file' in argv for argv,kwargs in seen))
        with self.assertRaisesRegex(ValueError,'represent'):
            retained.private_exec(descriptor,'true',cwd='/app',user='root',environment={'KEY':'bad\nvalue'},timeout=5)

    def test_crab_host_file_copy_is_binary_safe_and_refuses_symlink_escape(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();fs=root/'rootfs';fs.mkdir();source=root/'asset';source.write_bytes(bytes(range(256)));source.chmod(0o751)
            tree=root/'source';tree.mkdir();tree.chmod(0o755)
            (tree/'nested').mkdir();(tree/'nested').chmod(0o750)
            (tree/'nested/tool').write_bytes(b'#!/bin/sh\n');(tree/'nested/tool').chmod(0o755)
            descriptor=dict(identity={'transport':'crab','rootfs_path':str(fs)})
            previous_umask=os.umask(0o077)
            try:
                retained.copy_private_to_rootfs(descriptor,source,'/tests/asset')
                with self.subTest(mode='new-parent'):
                    self.assertEqual(stat.S_IMODE((fs/'tests').stat().st_mode),0o755)
                (fs/'tests').chmod(0o700)
                retained.copy_private_to_rootfs(descriptor,tree,'/tests/tree')
            finally:os.umask(previous_umask)
            self.assertEqual((fs/'tests/asset').read_bytes(),bytes(range(256)))
            self.assertEqual(stat.S_IMODE((fs/'tests/asset').stat().st_mode),0o751)
            self.assertEqual(stat.S_IMODE((fs/'tests').stat().st_mode),0o700)
            for path,mode in (('tests/tree',0o755),('tests/tree/nested',0o750)):
                with self.subTest(path=path):
                    self.assertEqual(stat.S_IMODE((fs/path).stat().st_mode),mode)
            self.assertEqual(stat.S_IMODE((fs/'tests/tree/nested/tool').stat().st_mode),0o755)
            self.assertEqual((fs/'tests/tree/nested/tool').read_bytes(),b'#!/bin/sh\n')
            empty=root/'empty';empty.mkdir()
            with self.subTest(failure='chmod'),patch('os.fchmod',side_effect=PermissionError('mode denied')),self.assertRaises((ValueError,PermissionError)):
                retained.copy_private_to_rootfs(descriptor,empty,'/tests/tree')
            (fs/'logs').symlink_to(root)
            with self.assertRaisesRegex(ValueError,'indirect'):
                retained.copy_private_to_rootfs(descriptor,source,'/logs/secret')

class ContextPublicationTests(unittest.TestCase):
    def test_directory_socket_revoke_requires_no_accepted_client(self):
        for connected in (False,True):
            with tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary).resolve();owned=root/'control';owned.mkdir();sock=owned/'control.sock';sock.touch()
                proc=root/'proc';fd=proc/'99/fd';fd.mkdir(parents=True);(fd/'5').symlink_to('socket:[100]')
                (proc/'99/stat').write_text('99 (daemon) '+ ' '.join(['S']+['0']*18+['55']))
                (proc/'99/net').mkdir();(proc/'99/net/unix').write_text('header\nx: 2 0 00010000 0001 01 100 '+str(sock)+'\n'+('y: 2 0 00000000 0001 03 101\n' if connected else ''))
                if connected:(fd/'6').symlink_to('socket:[101]')
                driver=SimpleNamespace(socket=sock,socket_directory=owned,socket_directory_identity=(owned.stat().st_dev,owned.stat().st_ino),daemon=SimpleNamespace(pid=99,poll=lambda:None))
                with patch('stat.S_ISSOCK',return_value=True):
                    if connected:
                        with self.assertRaisesRegex(retained.RetainedGradingUnsupported,'connected'):retained.revoke_contextfs_control(driver,proc_root=proc)
                        self.assertTrue(sock.exists())
                    else:
                        proof=retained.revoke_contextfs_control(driver,proc_root=proc);self.assertTrue(proof['qualified']);self.assertFalse(sock.exists())

class OriginalRetainedWireTests(unittest.TestCase):
    def test_light_live_shell_preserves_original_execution_without_candidate_copy(self):
        self.retained_shell_case(archive=False)

    def test_download_failure_does_not_erase_completed_original_execution(self):
        self.retained_shell_case(download_failure=True, expected_status='infrastructure_error', expected_reward=None)

    def test_download_failure_does_not_erase_original_execution_timeout(self):
        self.retained_shell_case(download_failure=True, original_timeout=True, expected_status='failed', expected_reward=None)

    def test_original_timeout_is_recorded_instead_of_the_revoked_handle(self):
        # Production order: the timed-out private exec revokes the retained handle before it
        # re-raises, so the leftover-output download through it fails with the revoked-handle error.
        self.retained_shell_case(original_timeout=True, revoked_after_timeout=True, expected_status='failed', expected_reward=None)

    def test_shell_grades_same_owned_state_and_keeps_original_zero_without_new_container(self):
        self.retained_shell_case()

    def test_registered_tb_retained_raw_zero_needs_each_original_ctrf_report(self):
        import tarfile, hashlib
        archive = Path(__file__).resolve().parents[4] / 'benchmark/.cache/task-sources/terminal-bench-69671fbaac6d67a7ef0dfec016cc38a64ef7a77c.tar.gz'
        if not archive.is_file():
            self.skipTest(archive.name + ' not cached; `python3 benchmark/tasks/materialize.py '
                          '--task terminal-bench:cancel-async-tasks` downloads it')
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
        report = dict(results=dict(tool=dict(name='pytest', version='8.4.1'),
            summary=dict(tests=1, passed=0, failed=1, pending=0, skipped=0, other=0, start=1, stop=2),
            tests=[dict(name='synthetic test', status='failed')]))
        for task, script in scripts.items():
            for evidence, status, reward in ((None, 'infrastructure_error', None), (report, 'failed', 0)):
                with self.subTest(task=task, status=status):
                    self.retained_shell_case(identity='terminal-bench:'+task, script=script, report=evidence, expected_status=status, expected_reward=reward, witness=True)

    def retained_shell_case(self, *, identity='terminal-bench:fixture', script=b'unchanged original test', report=None, expected_status='failed', expected_reward=0, witness=False, download_failure=False, original_timeout=False, archive=True, revoked_after_timeout=False):
        import subprocess
        import run_verifier,materialize
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();workspace=root/'candidate';workspace.mkdir();(workspace/'candidate').write_text('original')
            private=root/'private';private.mkdir();(private/'test.sh').write_bytes(script)
            metadata=dict(identity=identity,private_verifier_dir=str(private),original_verifier_entry_sha256=materialize.hash_file(private/'test.sh'),
                verifier_tree_sha256=materialize.tree_fingerprint(private),declared_workdir='/app/nested',declared_resources={'cpus':1,'memory_mb':128},verifier_timeout_sec=6000)
            metadata['public_dir']=str(root)
            manifest=root/'manifest.json';manifest.write_text(json.dumps(metadata))
            effective=dict(user='root',workdir='/app/nested',env={},network={'mode':'public'},resources={'cpus':1,'memory_mb':128},timeout_sec=6000)
            image_config={'Env':[]}
            contract={'image':{'config':image_config},'contract_sha256':'bound','phases':{'agent':{'effective':effective},'scorer':{'effective':effective,'stages':[]}}}
            workspace.chmod(0o775)
            owner = dict(transport='docker')
            binding = dict(task_identity=metadata['identity'],task_manifest_path=str(manifest),
                task_manifest_sha256=materialize.hash_file(manifest),environment_incarnation=owner)
            proof = dict(qualified=True)
            retained.seal_candidate(workspace,root/'seal',identity=binding,drain=proof,publication=proof,channels=proof,archive_candidate=archive)
            storage=root/'storage.json';storage.write_text('sealed measurement')
            seal_path=root/'seal/seal.json'
            descriptor=dict(schema_version=1,identity=owner,binding=binding,terminal_seal=proof,
                phase_contract_sha256='bound',pregrade_candidate=str(root/'seal/candidate'),
                pregrade_seal_path=str(seal_path),pregrade_seal_sha256=materialize.hash_file(seal_path),
                measurement_storage=dict(path=str(storage),sha256=materialize.hash_file(storage)))
            if not archive:
                del descriptor['pregrade_candidate']
                self.assertFalse((root/'seal/candidate').exists())
            state={'outside_workdir':'/git/original','service_pid':987,'timer':123};seen=[]
            def checked(argv,**kwargs):
                seen.append(argv)
                if argv[0]=='cp':
                    import shutil
                    shutil.copytree(workspace,argv[-1],dirs_exist_ok=True);return ''
                if argv[1:3]==['image','inspect']:return json.dumps([{'Id':'original','Config':image_config}])
                raise AssertionError('unexpected fresh container or cleanup: '+str(argv))
            def execute(handle,command,**kwargs):
                self.assertIs(handle,descriptor);self.assertEqual(state,{'outside_workdir':'/git/original','service_pid':987,'timer':123})
                self.assertEqual(command,'/bin/bash /tests/test.sh');self.assertEqual(kwargs['timeout'],6000)
                if original_timeout:raise subprocess.TimeoutExpired([],6000)
                return subprocess.CompletedProcess([],0,b'original grader output',b'')
            def copy(handle,source,target,*,upload,**kwargs):
                self.assertIs(handle,descriptor)
                if not upload:
                    if revoked_after_timeout:
                        raise retained.RetainedGradingUnsupported('retained private handle permanently revoked')
                    if download_failure:
                        pending=json.loads((Path(target).parent/'result.json').read_text())
                        self.assertEqual(pending.get('exit_code'),-9 if original_timeout else 0,'original execution must be persisted before download')
                        self.assertIs(pending.get('timed_out'),original_timeout)
                        self.assertGreater(pending.get('wall_ns',0),0)
                        raise RuntimeError('private original grader transfer failed')
                    (Path(target)/'reward.txt').write_text('0')
                    if report is not None:(Path(target)/'ctrf.json').write_text(json.dumps(report))
            transport=SimpleNamespace(validate_descriptor=lambda *a,**k:None,require_phase_mapping=retained.require_phase_mapping,
                prepare_private_roots=lambda *a,**k:None,private_exec=execute,private_copy=copy)
            with patch.object(run_verifier,'require_supported_scoring',return_value={'kind':'harbor_single_shell'}), \
                 patch.object(run_verifier,'checked',side_effect=checked),patch('original_graders.scorer_policy',return_value=contract['phases']['scorer']), \
                 patch('original_graders.retained_module',return_value=transport),patch.object(run_verifier,'verifier_execution_contract',side_effect=run_verifier.verifier_execution_contract if witness else lambda metadata:dict(report_relative_path='ctrf.json',expected_tool='pytest') if download_failure else None), \
                 patch.object(run_verifier.verifier_bootstrap,'resolve',return_value=None),patch('scoring_contract.parse_task_toml',return_value={}):
                metadata['public_dir']=str(root);manifest.write_text(json.dumps(metadata));(root/'task.toml').write_text('')
                with patch('scoring_contract.validate_public_execution_source'):
                    result=run_verifier.verify(manifest,workspace,'original','bridge',root/'out',execution_contract=contract,retained_environment=descriptor)
            self.assertEqual(result['reward'],expected_reward);self.assertEqual(result['status'],expected_status)
            if download_failure:
                self.assertEqual(result.get('exit_code'),-9 if original_timeout else 0)
                self.assertIs(result['timed_out'],original_timeout)
                self.assertEqual(result['error'],'original grader timed out before confirmed completion' if original_timeout else
                                 'RuntimeError: private original grader transfer failed')
            if original_timeout:
                self.assertNotIn('revoked',str(result.get('error')))
                # Exceeding the task's own timeout is a scored task failure.
                self.assertEqual((result['status'], result['qualified'], result['grader_execution'], result['task_success'],
                                  result['reward'], result.get('failure_reason')),
                                 ('failed', True, 'timed_out', False, None, 'original_verifier_timeout'))
                self.assertNotIn('infrastructure_reason', result)
                self.assertEqual(result.get('exit_code'),-9)
                self.assertIs(result['timed_out'],True)
                self.assertEqual(result.get('post_timeout_transfer_error'),
                    'RetainedGradingUnsupported: retained private handle permanently revoked' if revoked_after_timeout else
                    'RuntimeError: private original grader transfer failed' if download_failure else None)
            self.assertEqual(result['workspace_metadata']['mode'],0o775)
            self.assertEqual(workspace.stat().st_mode & 0o7777,0o775)
            self.assertTrue(result['retained_owner_cleanup_required'])
            if witness:
                self.assertEqual(result['raw_reward'],0);self.assertEqual(result['exit_code'],0)
                self.assertEqual(result['verifier_execution']['qualified'],report is not None)
            self.assertEqual((workspace/'candidate').read_text(),'original')
            self.assertFalse(any('run' in argv or 'rm' in argv or 'start' in argv for argv in seen))


class HandleSealTests(unittest.TestCase):
    def test_private_handle_rejects_missing_or_tampered_owner_measurement_artifact(self):
        with self.assertRaisesRegex(retained.RetainedGradingUnsupported,'seal'):
            retained.validate_descriptor({'schema_version':1,'identity':{'transport':'docker'},'terminal_seal':{'qualified':True}})

    def test_controller_cannot_restart_or_submit_after_private_transition(self):
        from methods.container_worker import ContainerWorker
        worker=ContainerWorker.__new__(ContainerWorker);worker._terminal_grading=True
        with self.assertRaisesRegex(RuntimeError,'permanently closed'):worker.call('prompt',{'text':'private result'})
        from methods.crab import Crab
        bridge=Crab.__new__(Crab);bridge._terminal_grading=True
        with self.assertRaisesRegex(RuntimeError,'permanently closed'):bridge.call('prompt',{'text':'private result'})

    def test_swe_missing_receipt_or_different_interpreter_rejects_before_docker(self):
        import run_verifier,original_graders
        with tempfile.TemporaryDirectory() as temporary:
            manifest=Path(temporary)/'manifest.json';manifest.write_text(json.dumps({'identity':'swe-bench-verified:fixture',
                'experimental_resource_profile':{'basis':'our_explicit_experiment_profile_not_official_task_requirement','network':'none'}}))
            runtime={'python':'/verified/venv/bin/python','manifest_sha256':'bound'}
            with patch.object(run_verifier,'require_supported_scoring'),patch.object(original_graders,'_runtime_script',return_value=SimpleNamespace(inspect=lambda *a:runtime)),patch.object(run_verifier,'checked') as docker:
                with self.assertRaisesRegex(ValueError,'receipt'):run_verifier.verify_swe_dispatch(manifest,'/candidate','image','none',Path(temporary)/'out')
                with patch.dict('os.environ',{'AGENTFS_SWE_SCORER_PYTHON':'/other/venv/bin/python'}):
                    with self.assertRaisesRegex(ValueError,'override'):run_verifier.verify_swe_dispatch(manifest,'/candidate','image','none',Path(temporary)/'out',original_grader_runtime=runtime)
                docker.assert_not_called()

class DaemonAdmissionTests(unittest.TestCase):
    def test_terminal_route_rejects_new_native_jobs_restore_bind_and_foreign_cleanup(self):
        import threading,types
        from methods.crab_daemon import handler_class
        forwarded=[];responses=[]
        class Original:
            def _dispatch(self,method):forwarded.append((method,self.path))
            def _send_json(self,status,payload):responses.append((status,payload))
        daemon=SimpleNamespace(grading_lock=threading.RLock(),grading_terminal=True,grading_sealed=True,grading_identity={'sandbox_id':'owned'})
        modules={'crab.daemon.server':SimpleNamespace(_build_handler=lambda daemon:Original),'crab.ids':SimpleNamespace(SandboxId=str)}
        with patch.dict(sys.modules,modules):handler=handler_class(daemon)()
        for method,path in [('POST','/sandboxes'),('POST','/sandboxes/owned/checkpoints'),('POST','/sandboxes/owned/checkpoints/cp/restore'),
                            ('POST','/sandboxes/owned/upstream'),('POST','/sandboxes/owned/exec'),('POST','/sandboxes/foreign/exec'),('DELETE','/sandboxes/foreign')]:
            handler.path=path;handler._dispatch(method)
        self.assertEqual(forwarded,[]);self.assertTrue(all(code==409 for code,payload in responses))
        for method,path in [('GET','/sandboxes/owned'),('DELETE','/sandboxes/owned')]:
            handler.path=path;handler._dispatch(method)
        self.assertEqual(len(forwarded),2)

    def test_timeout_closes_private_fd_and_refuses_killing_replaced_foreign_owner(self):
        import os,subprocess
        identity=dict(transport='docker',container_id='a'*64,container_name='owned',owner_run_id='run',image_id='sha256:'+'b'*64,init_pid=72,started_at='date')
        descriptor=owner_descriptor(self,identity);calls=[];fds=[];inspect_count=0
        def command(argv,**kwargs):
            nonlocal inspect_count
            calls.append(argv)
            if argv[1]=='inspect':
                inspect_count+=1
                info=dict(Id='a'*64,Name='/owned',Image=identity['image_id'],Config={'Labels':{'agentsfs.pi.owner':'run' if inspect_count==1 else 'foreign'}},State={'Running':True,'Pid':72,'StartedAt':'date'})
                return SimpleNamespace(returncode=0,stdout=json.dumps([info]).encode())
            if argv[1]=='exec':
                fds.extend(kwargs['pass_fds']);raise subprocess.TimeoutExpired('private exec',1)
            raise AssertionError('foreign cleanup must never run')
        with patch('subprocess.run',side_effect=command):
            with self.assertRaisesRegex(retained.RetainedGradingUnsupported,'ownership'):
                retained.private_exec(descriptor,'original',cwd='/app',user='root',environment={'KEY':'private'},timeout=1)
        self.assertFalse(any('kill' in argv for argv in calls))
        for fd in fds:
            with self.assertRaises(OSError):os.fstat(fd)

def native_runtime_fixture(testcase):
    """Real bounded proc/cgroup files; only the external runtime is a double."""
    temporary = tempfile.TemporaryDirectory()
    testcase.addCleanup(temporary.cleanup)
    root = Path(temporary.name).resolve()
    sid, pid = 'owned-task', 41001
    proc, cgroups = root/'proc', root/'cgroups'
    proc.mkdir(); cgroups.mkdir()
    bundle = root/'runtime/bundles'/sid
    (bundle/'rootfs').mkdir(parents=True)
    domain = cgroups/'slice/crab-sdk'/sid
    domain.mkdir(parents=True)
    (domain/'cgroup.procs').write_text(str(pid)+'\n')
    (domain/'cgroup.events').write_text('populated 1\n')
    def process(process_pid, start, membership):
        directory = proc/str(process_pid); directory.mkdir(exist_ok=True)
        fields = ['S'] + ['0']*49
        fields[19] = str(start)
        (directory/'stat').write_text(f'{process_pid} (native init) ' + ' '.join(fields)+'\n')
        (directory/'cgroup').write_text('0::'+membership+'\n')
    process(pid, 123, '/slice/crab-sdk/'+sid)
    process(os.getpid(), 456, '/slice/instrumentation')
    mountinfo = root/'mountinfo'
    info = cgroups.stat()
    mountinfo.write_text(f'32 23 {os.major(info.st_dev)}:{os.minor(info.st_dev)} / {cgroups} rw - cgroup2 cgroup rw\n')
    config = dict(root={'path':'rootfs'}, linux={'cgroupsPath':'crab-sdk/'+sid},
        process={'user':{'uid':0,'gid':0},'args':['sleep','infinity'],'env':[]})
    (bundle/'config.json').write_text(json.dumps(config))
    executable = root/'runc'; executable.write_text('verified runtime fixture'); executable.chmod(0o755)
    state = SimpleNamespace(runtime_name='runc',sandbox_id=sid,status='running',pid=pid,bundle_path=str(bundle),
        metadata={'payload':{'id':sid,'pid':pid,'status':'running','bundle':str(bundle)}})
    description = SimpleNamespace(runtime_name='runc',sandbox_id=sid,
        metadata={'bundle_path':str(bundle),'rootfs_path':str(bundle/'rootfs')})
    runtime = SimpleNamespace(_runtime_bin=str(executable),
        _paths=SimpleNamespace(state_root=root/'runtime/state',bundle_root=bundle.parent),
        inspect_runtime=lambda sid:state,describe=lambda sid:description)
    from methods import crab_daemon
    for name, value in [('PROC_ROOT',proc),('CGROUP_ROOT',cgroups),('CGROUP_MOUNTINFO',mountinfo)]:
        patched = patch.object(crab_daemon,name,value,create=True);patched.start();testcase.addCleanup(patched.stop)
    return SimpleNamespace(root=root,sid=sid,pid=pid,proc=proc,cgroups=cgroups,domain=domain,bundle=bundle,
        config=config,mountinfo=mountinfo,state=state,description=description,runtime=runtime,
        engine=SimpleNamespace(runtime=runtime),process=process)


class NativeMembershipBindingTests(unittest.TestCase):
    def setUp(self):
        self.fixture = native_runtime_fixture(self)

    def test_relative_or_absolute_config_uses_observed_init_not_config_path(self):
        from methods.crab_daemon import private_exec_binding
        f = self.fixture
        for configured in ('crab-sdk/'+f.sid, '/a/configured/path', 'different/relative-shape'):
            with self.subTest(configured=configured):
                f.config['linux']['cgroupsPath'] = configured
                (f.bundle/'config.json').write_text(json.dumps(f.config))
                original = (f.bundle/'config.json').read_bytes()
                binding = private_exec_binding(f.engine,f.sid)
                self.assertEqual(binding['cgroup']['path'],str(f.domain))
                self.assertEqual(binding,private_exec_binding(f.engine,f.sid))
                self.assertEqual((f.bundle/'config.json').read_bytes(),original)

    def test_nonroot_mount_root_maps_init_membership(self):
        from methods.crab_daemon import private_exec_binding
        f = self.fixture
        f.mountinfo.write_text(f.mountinfo.read_text().replace(' / '+str(f.cgroups), ' /delegated '+str(f.cgroups)))
        f.process(f.pid,123,'/delegated/slice/crab-sdk/'+f.sid)
        f.process(os.getpid(),456,'/delegated/slice/instrumentation')
        self.assertEqual(private_exec_binding(f.engine,f.sid)['cgroup']['path'],str(f.domain))

    def test_existing_owned_task_leaf_uses_runtime_membership(self):
        from methods.crab_daemon import private_exec_binding
        f = self.fixture
        target = f.domain.with_name('task-'+f.sid)
        f.domain.rename(target);f.domain=target
        f.process(f.pid,123,'/slice/crab-sdk/task-'+f.sid)
        self.assertEqual(private_exec_binding(f.engine,f.sid)['cgroup']['path'],str(target))

    def test_wrong_runtime_owner_or_oci_root_is_rejected(self):
        from methods.crab_daemon import private_exec_binding
        f = self.fixture
        for change in ('owner','payload','root'):
            with self.subTest(change=change):
                f.state.sandbox_id = 'foreign' if change=='owner' else f.sid
                f.state.metadata['payload']['id'] = 'foreign' if change=='payload' else f.sid
                f.config['root']['path'] = str(f.root) if change=='root' else 'rootfs'
                (f.bundle/'config.json').write_text(json.dumps(f.config))
                with self.assertRaises((ValueError,RuntimeError)):
                    private_exec_binding(f.engine,f.sid)

    def test_harness_containing_global_and_non_task_domains_are_rejected(self):
        from methods.crab_daemon import private_exec_binding
        f = self.fixture
        (f.cgroups/'cgroup.procs').write_text(str(f.pid)+'\n')
        for bad in ('global','foreign','harness','ancestor','missing-init'):
            with self.subTest(bad=bad):
                f.process(f.pid,123,'/' if bad=='global' else '/slice/crab-sdk/'+f.sid)
                f.process(os.getpid(),456,'/slice/crab-sdk/'+f.sid+'/observer' if bad=='ancestor' else '/slice/instrumentation')
                (f.domain/'cgroup.procs').write_text('' if bad=='missing-init' else str(f.pid)+'\n'+(str(os.getpid())+'\n' if bad=='harness' else ''))
                if bad=='foreign':f.process(f.pid,123,'/slice/instrumentation')
                with self.assertRaises((ValueError,RuntimeError)):
                    private_exec_binding(f.engine,f.sid)

    def test_pid_reuse_during_binding_is_rejected(self):
        from methods.crab_daemon import private_exec_binding
        f = self.fixture
        calls = 0
        def inspect(sid):
            nonlocal calls
            calls += 1
            if calls==2:f.process(f.pid,999,'/slice/crab-sdk/'+f.sid)
            return f.state
        f.runtime.inspect_runtime = inspect
        with self.assertRaises((ValueError,RuntimeError)):
            private_exec_binding(f.engine,f.sid)

    def test_kill_then_missing_init_drains_the_original_empty_domain(self):
        from methods import crab_daemon
        f = self.fixture
        binding = crab_daemon.private_exec_binding(f.engine,f.sid)
        calls = []
        def kill(argv,**kwargs):
            calls.append(argv)
            f.state.status='stopped';f.state.pid=None
            f.state.metadata['payload'].update(status='stopped',pid=0)
            (f.proc/str(f.pid)/'stat').unlink();(f.proc/str(f.pid)/'cgroup').unlink()
            (f.domain/'cgroup.events').write_text('populated 0\n')
            return SimpleNamespace(returncode=0)
        with patch('subprocess.run',side_effect=kill):
            crab_daemon.drain_private_native(f.engine,f.sid,binding)
            crab_daemon.drain_private_native(f.engine,f.sid,binding)
        self.assertEqual(calls,[[binding['executable'],'--root',binding['state_root'],'kill','--all',f.sid,'KILL']])
        self.assertFalse((f.proc/str(f.pid)/'stat').exists())
        (f.domain/'cgroup.events').write_text('populated 1\n')
        with patch('time.monotonic',side_effect=[0,11]):
            with self.assertRaisesRegex(RuntimeError,'failed to drain'):
                crab_daemon.drain_private_native(f.engine,f.sid,binding)
        f.domain.rename(f.domain.with_name('retired'))
        f.domain.mkdir();(f.domain/'cgroup.events').write_text('populated 0\n')
        with self.assertRaisesRegex(RuntimeError,'cgroup identity changed'):
            crab_daemon.drain_private_native(f.engine,f.sid,binding)

    def test_replaced_cgroup_or_mount_and_reused_pid_refuse_kill(self):
        from methods import crab_daemon
        f = self.fixture
        binding = crab_daemon.private_exec_binding(f.engine,f.sid)
        for bad in ('mount','pid','directory'):
            with self.subTest(bad=bad):
                original_mount = f.mountinfo.read_text()
                if bad=='mount':f.mountinfo.write_text(original_mount.replace('32 23','33 23'))
                if bad=='pid':f.process(f.pid,999,'/slice/crab-sdk/'+f.sid)
                if bad=='directory':
                    f.domain.rename(f.domain.with_name('retired'))
                    f.domain.mkdir();(f.domain/'cgroup.procs').write_text(str(f.pid)+'\n')
                with patch('subprocess.run') as kill:
                    with self.assertRaises((ValueError,RuntimeError)):
                        crab_daemon.drain_private_native(f.engine,f.sid,binding)
                    kill.assert_not_called()
                f.mountinfo.write_text(original_mount)
                f.process(f.pid,123,'/slice/crab-sdk/'+f.sid)


class NativeFailureEvidenceTests(unittest.TestCase):
    def test_seal_binding_failure_has_private_stage_frames_and_generic_response(self):
        import threading
        from methods import crab_daemon
        responses = []
        identity = {'sandbox_id':'owned'}
        class Original:
            path = '/agentsfs/seal-grading/owned'
            def _read_body(self):return {'identity':identity}
            def _send_json(self,status,value):responses.append((status,value))
        daemon = SimpleNamespace(grading_lock=threading.RLock(),grading_terminal=False,grading_sealed=False,
            sandbox_ids=lambda:['owned'],require_engine=lambda:None)
        modules = {'crab.daemon.server':SimpleNamespace(_build_handler=lambda daemon:Original),
                   'crab.ids':SimpleNamespace(SandboxId=str)}
        secret = 'credential=not-for-logs; private-test-body='+('x'*20000)
        with patch.dict(sys.modules,modules), patch.object(crab_daemon,'native_identity',return_value=identity), \
                patch.object(crab_daemon,'seal_system',return_value={'qualified':True}), \
                patch.object(crab_daemon,'private_exec_binding',side_effect=RuntimeError(secret)):
            with self.assertLogs('methods.crab_daemon',level='ERROR') as captured:
                crab_daemon.handler_class(daemon)()._dispatch('POST')
        self.assertEqual(responses,[(409,{'ok':False,'error':'RuntimeError: terminal native seal failed'})])
        self.assertTrue(daemon.grading_terminal);self.assertFalse(daemon.grading_sealed)
        record = json.loads(captured.records[0].getMessage())
        self.assertEqual(record['stage'],'private_exec_binding')
        self.assertEqual(record['exception_type'],'RuntimeError')
        self.assertTrue(record['frames']);self.assertLessEqual(len(record['frames']),8)
        self.assertLessEqual(len(captured.records[0].getMessage().encode()),8192)
        self.assertNotIn('credential',captured.records[0].getMessage())
        self.assertNotIn('private-test-body',captured.records[0].getMessage())

    def test_actual_quiesce_failure_is_staged_and_logger_failure_does_not_change_refusal(self):
        import threading
        from methods import crab_daemon
        f = native_runtime_fixture(self)
        responses = []
        def quiesce(*args,**kwargs):raise RuntimeError('not public')
        f.engine.system = SimpleNamespace(stop=lambda:None,quiesce_for_verification=quiesce)
        identity = crab_daemon.native_identity(f.engine,f.sid)
        class Original:
            path = '/agentsfs/seal-grading/'+f.sid
            def _read_body(self):return {'identity':identity}
            def _send_json(self,status,value):responses.append((status,value))
        modules = {'crab.daemon.server':SimpleNamespace(_build_handler=lambda daemon:Original),
                   'crab.ids':SimpleNamespace(SandboxId=str)}
        def daemon():return SimpleNamespace(grading_lock=threading.RLock(),grading_terminal=False,grading_sealed=False,
            sandbox_ids=lambda:[f.sid],require_engine=lambda:f.engine)
        with patch.dict(sys.modules,modules):
            with self.assertLogs('methods.crab_daemon',level='ERROR') as captured:
                crab_daemon.handler_class(daemon())()._dispatch('POST')
            self.assertEqual(json.loads(captured.records[0].getMessage())['stage'],'native_quiesce')
            with patch('logging.Logger.error',side_effect=OSError('log unavailable')):
                crab_daemon.handler_class(daemon())()._dispatch('POST')
        self.assertEqual(responses,[(409,{'ok':False,'error':'RuntimeError: terminal native seal failed'})]*2)

    def test_large_trace_references_stay_bounded_without_exception_text(self):
        from methods.crab_daemon import log_private_failure
        namespace = {}
        exec(compile('def fail():\n raise RuntimeError("credential=secret")\n','密'*1000,'exec'),namespace)
        try:namespace['fail']()
        except RuntimeError as error:
            with self.assertLogs('methods.crab_daemon',level='ERROR') as captured:
                log_private_failure('private_exec_binding','owned',error)
        raw = captured.records[0].getMessage()
        self.assertLessEqual(len(raw.encode()),8192)
        self.assertNotIn('credential',raw)
        self.assertTrue(json.loads(raw)['frames'])


class NativePrivateExecTests(unittest.TestCase):
    def test_inner_runc_uses_original_process_policy_and_anonymous_json_fd_without_secret_argv(self):
        from methods.crab_daemon import private_native_exec
        import io
        f = native_runtime_fixture(self)
        original=dict(user={'uid':0,'gid':0,'additionalGids':[12]},capabilities={'bounding':['CAP_CHOWN']},
            noNewPrivileges=True,rlimits=[{'type':'RLIMIT_NOFILE','hard':4096,'soft':4096}],cwd='/app',args=['sh','-c','sleep infinity'],env=['PATH=/usr/bin','PUBLIC=old'])
        f.config['process']=original
        (f.bundle/'config.json').write_text(json.dumps(f.config))
        before = sorted(f.bundle.iterdir())
        seen=[];fds=[]
        class Process:
            returncode=0
            def wait(self,timeout=None):return 0
        def spawn(argv,**options):
            seen.append((argv,options));fd=options['pass_fds'][0];fds.append(fd)
            process=json.loads(os.read(fd,100000))
            self.assertEqual(process['user'],original['user']);self.assertEqual(process['capabilities'],original['capabilities'])
            self.assertTrue(process['noNewPrivileges']);self.assertEqual(process['rlimits'],original['rlimits'])
            self.assertIn('ANTHROPIC_API_KEY=private-key',process['env']);self.assertNotIn('private-key',str(argv));self.assertNotIn('private-key',str(options['env']))
            proc=Process();proc.stdout=io.BytesIO(b'original output');proc.stderr=io.BytesIO(b'');return proc
        operation=dict(command='original grader',cwd='/app',user='0',environment={'ANTHROPIC_API_KEY':'private-key'},timeout=1800)
        with patch('subprocess.Popen',side_effect=spawn):
            result=private_native_exec(f.engine,f.sid,operation)
        self.assertEqual(result['stdout'],'original output');self.assertEqual(seen[0][0][0],str(f.root/'runc'))
        self.assertIn('--process',seen[0][0]);self.assertEqual(sorted(f.bundle.iterdir()),before)
        for fd in fds:
            with self.assertRaises(OSError):os.fstat(fd)
        operation['user']='ubuntu'
        with self.assertRaisesRegex(RuntimeError,'user'):private_native_exec(f.engine,f.sid,operation)

class CleanupIdentityTests(unittest.TestCase):
    def test_cleanup_accepts_stopped_original_id_and_refuses_reused_name(self):
        info=dict(Id='a'*64,Name='/owned',Image='sha256:'+'b'*64,Config={'Labels':{'agentsfs.pi.owner':'run'}},State={'Running':False})
        self.assertEqual(retained.owned_docker_cleanup_id(info,name='owned',owner='run',image=info['Image'],known_id='a'*64),'a'*64)
        info['Id']='c'*64
        with self.assertRaisesRegex(retained.RetainedGradingUnsupported,'ownership'):
            retained.owned_docker_cleanup_id(info,name='owned',owner='run',image=info['Image'],known_id='a'*64)

class MeasurementFenceTests(unittest.TestCase):
    def test_handle_remains_unusable_until_storage_seal_and_pregrade_bytes_survive_scorer_mutation(self):
        import hashlib
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();workspace=root/'work';workspace.mkdir();(workspace/'answer').write_text('candidate')
            sessions=root/'sessions';sessions.mkdir();(sessions/'session.jsonl').write_text('public session')
            events=root/'events.jsonl';events.write_text('public events')
            manifest=root/'manifest.json';manifest.write_text('original task')
            effective=dict(network={'mode':'public'},resources={'cpus':1,'memory_mb':128},workdir='/app',user='0',timeout_sec=100)
            spec=dict(system='nocp',identity='terminal-bench:fixture',task_manifest=str(manifest),image='actual-image',verifier_image='original-image',workdir='/app',
                      execution_contract={'contract_sha256':'bound','phases':{'agent':{'effective':effective},'scorer':{'effective':effective,'stages':[]}}})
            identity=dict(transport='docker',container_id='a'*64,container_name='owned',owner_run_id='run',image_id='actual-image',init_pid=72,started_at='date')
            worker=SimpleNamespace(retain_for_grading=lambda:identity,sessions=sessions,events=SimpleNamespace(identity={'runId':'run'},path=events),
                command=lambda argv:SimpleNamespace(stdout='A /git/server\n' if argv[1]=='diff' else 'PID PPID ELAPSED\n72 1 3\n'))
            descriptor,seal=retained.make_handle(worker,None,spec=spec,output=root/'pregrade',workspace=workspace,
                channels={'qualified':True},drain={'qualified':True})
            with patch('subprocess.run',side_effect=AssertionError('private work before measurement seal')):
                with self.assertRaisesRegex(retained.RetainedGradingUnsupported,'terminal'):retained.validate_descriptor(descriptor)
            storage=root/'storage-metrics.json';storage.write_text(json.dumps(dict(final_settlement_proven=True,sealed_before_scorer_cleanup=True)))
            retained.arm_measurement_handle(descriptor,storage)
            (workspace/'answer').write_text('private grader mutated workspace')
            self.assertEqual((root/'pregrade/candidate/answer').read_text(),'candidate')
            self.assertEqual((root/'pregrade/public-state/pi-session/session.jsonl').read_text(),'public session')
            self.assertEqual(seal['observation']['rootfs_changed_paths'],['A /git/server'])
            storage.write_text('mutated storage')
            with patch('subprocess.run',side_effect=AssertionError('changed seal must reject before transport')):
                with self.assertRaisesRegex(retained.RetainedGradingUnsupported,'seal'):retained.validate_descriptor(descriptor)

class IsolatedSdkCommandTests(unittest.TestCase):
    def test_isolated_sdk_child_preserves_venv_spelling_and_disables_existing_bytecode(self):
        import run_verifier
        python='/owned/venv/bin/python'
        command=run_verifier.isolated_sdk_command(python,Path('/owned/tasks/swe_adapter.py'),'verify-workspace')
        self.assertEqual(command[:6],[python,'-I','-B','-X','pycache_prefix=/dev/null','-c'])
        self.assertIn('/owned/tasks',command);self.assertIn('/owned/tasks/swe_adapter.py',command)
        self.assertEqual(command[-1],'verify-workspace')

class SpecialCandidateStateTests(unittest.TestCase):
    def test_pregrade_preserves_hardlinks_and_records_live_fifo_without_recreating_it(self):
        import os,stat
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();source=root/'candidate';source.mkdir();(source/'one').write_text('state')
            os.link(source/'one',source/'two');os.mkfifo(source/'service-channel')
            proof={'qualified':True}
            receipt=retained.seal_candidate(source,root/'seal',identity={},drain=proof,publication=proof,channels=proof)
            self.assertEqual((root/'seal/candidate/one').stat().st_ino,(root/'seal/candidate/two').stat().st_ino)
            self.assertFalse((root/'seal/candidate/service-channel').exists())
            self.assertEqual(receipt['special_state_metadata'][0]['file_type'],stat.S_IFIFO)
            self.assertTrue((source/'service-channel').exists());self.assertFalse(receipt['atomic_service_export_qualified'])

class NativeUserMappingTests(unittest.TestCase):
    def test_named_root_alias_requires_exact_current_uid_gid_and_supplementary_groups(self):
        with tempfile.TemporaryDirectory() as temporary:
            fs=Path(temporary).resolve();(fs/'etc').mkdir();(fs/'etc/passwd').write_text('root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n')
            groups=fs/'etc/group';groups.write_text('root:x:0:\nextra:x:12:root\n')
            descriptor={'identity':{'rootfs_path':str(fs)}};user={'uid':0,'gid':0,'additionalGids':[12]}
            self.assertEqual(retained.native_equivalent_user(descriptor,'root',user),'0')
            with self.assertRaisesRegex(retained.RetainedGradingUnsupported,'identity/groups'):
                retained.native_equivalent_user(descriptor,'ubuntu',user)
            groups.write_text('root:x:0:\nextra:x:12:root\nchanged:x:17:root\n')
            with self.assertRaisesRegex(retained.RetainedGradingUnsupported,'identity/groups'):
                retained.native_equivalent_user(descriptor,'root',user)

class ReviewRepairTests(unittest.TestCase):
    def worker_for_cleanup(self, root, *, known_id='a'*64, foreign=False):
        import threading
        from methods.container_worker import ContainerWorker
        worker = ContainerWorker.__new__(ContainerWorker)
        worker.name = 'owned'
        worker.image = 'sha256:' + 'b'*64
        worker.container_id = known_id
        worker.events = SimpleNamespace(identity={'runId': 'run'})
        worker.created = known_id is not None
        worker.create_attempted = True
        worker.state = worker.output = root
        worker.tool_scopes = worker.task_resources = worker.thread = None
        worker.stop = threading.Event()
        worker.drain = lambda: {'qualified': True, 'cleanup_errors': []}
        worker.drain_events = lambda: None
        info = {'Name': '/owned', 'Id': 'c'*64 if foreign else 'a'*64, 'Image': worker.image,
                'Config': {'Labels': {'agentsfs.pi.owner': 'foreign' if foreign else 'run'}},
                'State': {'Running': True, 'Pid': 123, 'StartedAt': 'original'}}
        worker.inspect = lambda: info
        return worker

    def test_failed_retention_finalizer_preserves_foreign_replacement(self):
        with tempfile.TemporaryDirectory() as temporary:
            worker = self.worker_for_cleanup(Path(temporary), foreign=True)
            with self.assertRaises(retained.RetainedGradingUnsupported):
                worker.retain_for_grading()
            with patch('subprocess.run') as remove:
                with self.assertRaisesRegex(RuntimeError, 'ownership'):
                    worker.close()
            remove.assert_not_called()

    def test_cleanup_uses_validated_full_id_without_successful_retention(self):
        from methods.container_worker import docker_lifecycle_timeout_s
        for known_id in ('a'*64, None):
            with self.subTest(known_id=known_id), tempfile.TemporaryDirectory() as temporary:
                worker = self.worker_for_cleanup(Path(temporary), known_id=known_id)
                with patch('subprocess.run', return_value=SimpleNamespace(returncode=0, stderr='')) as remove:
                    worker.close()
                remove.assert_called_once_with(['docker', 'rm', '-f', 'a'*64], capture_output=True, text=True,
                                               timeout=docker_lifecycle_timeout_s())

    def test_lost_create_response_preserves_foreign_and_unlabelled_name(self):
        for missing_label in (False, True):
            with self.subTest(missing_label=missing_label), tempfile.TemporaryDirectory() as temporary:
                worker = self.worker_for_cleanup(Path(temporary), known_id=None, foreign=True)
                if missing_label:
                    info = worker.inspect()
                    info['Config']['Labels'] = {}
                    worker.inspect = lambda:info
                with patch('subprocess.run') as remove:
                    with self.assertRaisesRegex(RuntimeError,'ownership'):
                        worker.close()
                remove.assert_not_called()

    def test_terminal_diagnostics_read_only_fixed_bounded_rootfs_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root/'pi-control').mkdir()
            (root/'pi-control/controller.log').write_bytes(b'owned log')
            self.assertEqual(retained.read_terminal_diagnostic(root, 'controller.log'), b'owned log')
            with self.assertRaises(ValueError):
                retained.read_terminal_diagnostic(root, '../etc/passwd')
            (root/'pi-control/controller.log').unlink()
            (root/'pi-control/controller.log').symlink_to('/etc/passwd')
            with self.assertRaises((ValueError, OSError)):
                retained.read_terminal_diagnostic(root, 'controller.log')

    def test_owner_cancel_durably_revokes_before_dispatcher_kill_and_exact_docker_drain(self):
        import subprocess
        identity = dict(transport='docker', container_id='a'*64, container_name='owned', owner_run_id='run',
                        image_id='sha256:'+'b'*64, init_pid=72, started_at='date')
        descriptor = owner_descriptor(self, identity)
        revoked = Path(descriptor['pregrade_seal_path']).parent/'handle-revoked.json'
        order = []
        class Dispatcher:
            returncode = None
            def kill(self):
                self_test.assertTrue(revoked.is_file())
                order.append('dispatcher-kill')
                self.returncode = -9
            def wait(self, timeout):
                return self.returncode
        self_test = self
        running = True
        def command(argv, **kwargs):
            nonlocal running
            order.append(argv[1])
            if argv[1] == 'inspect':
                info = {'Id': identity['container_id'], 'Name': '/owned', 'Image': identity['image_id'],
                        'Config': {'Labels': {'agentsfs.pi.owner': 'run'}},
                        'State': {'Running': running, 'Pid': 72 if running else 0, 'StartedAt': 'date'}}
                return SimpleNamespace(returncode=0, stdout=json.dumps([info]).encode())
            self.assertEqual(argv, ['docker', 'kill', 'a'*64])
            self.assertTrue(revoked.exists())
            running = False
            return SimpleNamespace(returncode=0)
        with patch('subprocess.run', side_effect=command):
            receipt = retained.cancel_retained_execution(descriptor, dispatcher=Dispatcher(), reason='outer timeout')
        self.assertTrue(receipt['qualified'])
        self.assertTrue(receipt['execution_drained'])
        self.assertEqual(order[0], 'dispatcher-kill')
        with self.assertRaisesRegex(retained.RetainedGradingUnsupported, 'revoked'):
            retained.validate_descriptor(descriptor)

class WatchdogRepairTests(unittest.TestCase):
    def test_unproven_stop_stays_revoked_and_never_claims_cleanup(self):
        identity = dict(transport='docker', container_id='a'*64, container_name='owned', owner_run_id='run',
                        image_id='sha256:'+'b'*64, init_pid=72, started_at='date')
        descriptor = owner_descriptor(self, identity)
        with patch('subprocess.run', return_value=SimpleNamespace(returncode=1)):
            receipt = retained.cancel_retained_execution(descriptor, reason='timeout')
        self.assertTrue(receipt['revoked'])
        self.assertFalse(receipt['qualified'])
        self.assertFalse(receipt['execution_drained'])
        with self.assertRaisesRegex(retained.RetainedGradingUnsupported, 'revoked'):
            retained.validate_descriptor(descriptor)

    def test_cancel_during_registration_cannot_admit_later_child_or_claim_false_drain(self):
        import threading
        from methods.crab_daemon import PrivateAdmission
        admission = PrivateAdmission()
        entered = threading.Event()
        release = threading.Event()
        stopped = []
        class Child:
            def poll(self):return None
            def kill(self):stopped.append('client')
            def wait(self, timeout):return -9
        def spawn():
            entered.set()
            self.assertTrue(release.wait(2))
            return Child()
        launcher = threading.Thread(target=lambda:admission.launch(spawn))
        launcher.start()
        self.assertTrue(entered.wait(2))
        result = []
        with patch('methods.crab_daemon.drain_private_native', side_effect=lambda *args,**kwargs:stopped.append('container')):
            cancel = threading.Thread(target=lambda:result.append(admission.cancel(None,'owned',{},{})))
            cancel.start()
            self.assertTrue(admission.cancelled.wait(2))
            release.set()
            launcher.join(2)
            cancel.join(2)
        self.assertFalse(launcher.is_alive())
        self.assertFalse(cancel.is_alive())
        self.assertEqual(stopped, ['container','client'])
        self.assertTrue(result[0]['execution_drained'])
        with self.assertRaisesRegex(RuntimeError,'cancelled'):
            admission.launch(lambda:self.fail('post-cancel child admitted'))

    def test_cancel_endpoint_does_not_acquire_long_grading_lock(self):
        import threading
        from methods.crab_daemon import handler_class
        responses = []
        identity = {'sandbox_id':'owned'}
        binding = {'executable':'/bound/runc'}
        admission = SimpleNamespace(cancel=lambda *args: {'execution_drained':True})
        class Original:
            path = '/agentsfs/cancel-grading/owned'
            def _read_body(self):return dict(identity=identity,binding=binding)
            def _send_json(self, status, value):responses.append((status,value))
            def _dispatch(self, method):self_test.fail('cancel forwarded to original routes')
        self_test = self
        class ForbiddenLock:
            def __enter__(self):self_test.fail('cancel waited for long grading lock')
        daemon = SimpleNamespace(grading_lock=ForbiddenLock(), grading_sealed=True, grading_identity=identity,
            grading_private_binding=binding, grading_admission=admission, require_engine=lambda:None)
        modules = {'crab.daemon.server':SimpleNamespace(_build_handler=lambda daemon:Original),
                   'crab.ids':SimpleNamespace(SandboxId=str)}
        with patch.dict(sys.modules,modules):
            handler_class(daemon)()._dispatch('POST')
        self.assertEqual(responses,[(200,{'ok':True,'result':{'execution_drained':True}})])
        self.assertTrue(daemon.grading_failed)

class WatchdogFailureProofTests(unittest.TestCase):
    def test_stuck_registration_is_permanently_cancelled_but_cleanup_unproven(self):
        from methods.crab_daemon import PrivateAdmission
        admission = PrivateAdmission()
        admission.lock = SimpleNamespace(acquire=lambda **kwargs:False)
        with patch('methods.crab_daemon.drain_private_native') as drain:
            with self.assertRaisesRegex(RuntimeError,'cleanup unproven'):
                admission.cancel(None,'owned',{}, {})
        self.assertTrue(admission.cancelled.is_set())
        drain.assert_not_called()


class CancelTransportIsolationTests(unittest.TestCase):
    def test_cancel_helper_skips_engine_connect_info_route_while_private_exec_holds_lock(self):
        import io
        descriptor = dict(identity={'transport':'crab','sandbox_id':'owned'},crab_socket='/owned/daemon.sock',private_exec_binding={'bound':True})
        payload = dict(descriptor=descriptor,operation={'operation':'cancel'})
        requests = []
        def post(path, body, **kwargs):
            requests.append((path,body))
            return {'result':{'execution_drained':True}}
        modules = {'crab':SimpleNamespace(Engine=SimpleNamespace(connect=lambda *args:self.fail('Engine.connect blocks on /info'))),
                   'crab.daemon':SimpleNamespace(DaemonClient=lambda socket:SimpleNamespace(post_json=post))}
        output = io.StringIO()
        with patch.dict(sys.modules,modules),patch('sys.stdin',io.StringIO(json.dumps(payload))),patch('sys.stdout',output):
            retained._crab_private_main()
        self.assertEqual(requests,[('/agentsfs/cancel-grading/owned',dict(identity={'sandbox_id':'owned'},binding={'bound':True}))])
        self.assertTrue(json.loads(output.getvalue())['execution_drained'])
