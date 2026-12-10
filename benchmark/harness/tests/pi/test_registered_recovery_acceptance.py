"""Contract tests for the zero-paid fixture; native acceptance is target-only."""
import copy
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
ROOT=Path(__file__).resolve().parents[4]
from fixtures.registered_recovery_acceptance import (REQUIRED, CONTINUED, IDENTITY, commands, script,
    audit_receipt, removed_containers, crab_cleanup, session_receipt, acceptance, post_restore_checkpoint)
from methods.crab import isolated_config


class RegisteredRecoveryAcceptanceTests(unittest.TestCase):
    def test_accounting_cpu_tools_preserve_bytes_and_record_real_cpu_before_after(self):
        # Removing the fixture CPU work must lose actual measured process CPU,
        # while required task bytes and existing continuation remain unchanged.
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            import inspect
            self.assertIn('accounting_cpu', inspect.signature(commands).parameters, 'fixture CPU probe missing')
            first, continued = commands(accounting_cpu=True)
            for command in (first, continued):
                result = subprocess.run(shlex.split(command), cwd=directory, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
            receipt = json.loads((directory/'crab-accounting-cpu.json').read_text())
            self.assertEqual(set(receipt), {'create','verify'})
            self.assertTrue(all(row['cpu_seconds'] >= .1 for row in receipt.values()))
            self.assertEqual((directory/'required-output').read_bytes(), REQUIRED)
            self.assertEqual((directory/'continuation-proof').read_bytes(), CONTINUED)
            self.assertEqual(script('tool', accounting_cpu=True)[0]['arguments']['command'], first)

    def test_combined_qualification_rejects_only_old_point_even_after_successful_continuation(self):
        original = dict(checkpoint_id='old')
        recovery = dict(native_point=original, continuation_tool_call_ids=['fresh-tool'])
        sessions = dict(session_id='same-session', final_incarnation='same-process')
        self.assertFalse(post_restore_checkpoint(recovery, sessions))
        recovery['continuation_checkpoint'] = dict(qualified=True, original_point=original, subsequent_point=original,
            recovery_epoch=1, session_id='same-session', incarnation='same-process', tool_call_id='fresh-tool')
        self.assertFalse(post_restore_checkpoint(recovery, sessions))
        recovery['continuation_checkpoint']['subsequent_point'] = dict(checkpoint_id='new')
        self.assertTrue(post_restore_checkpoint(recovery, sessions))
        recovery['continuation_checkpoint']['tool_call_id'] = 'before-restore-tool'
        self.assertFalse(post_restore_checkpoint(recovery, sessions))
    def evidence(self):
        instruction = 'Original public task.\n'
        evidence = dict(goal=instruction, task_identity=IDENTITY,
            source_integrity=dict(instruction_sha256=hashlib.sha256(instruction.encode()).hexdigest()),
            workspace_changes={}, changed_file_contents={}, native_transcript=[dict(event_type='tool_end', tool='bash',
                arguments=dict(command=commands()[1]), result=dict(isError=False, details=dict(exitCode=0)))])
        for name, content in (('required-output', REQUIRED), ('continuation-proof', CONTINUED)):
            evidence['workspace_changes'][name] = dict(after=dict(type='file', sha256=hashlib.sha256(content).hexdigest()))
            evidence['changed_file_contents'][name] = dict(text=content.decode(), truncated=False)
        return instruction, evidence

    def test_declared_scripts_keep_round_and_tool_goal_semantics_distinct(self):
        self.assertEqual(len(script('round')), 6)
        self.assertEqual(len(script('tool')), 4)
        self.assertEqual([step.get('tool') for step in script('round')], ['bash', 'update_goal', None, 'bash', 'update_goal', None])
        self.assertEqual([step.get('tool') for step in script('tool')], ['bash', 'bash', 'update_goal', None])
        with self.assertRaisesRegex(ValueError, 'round or tool'):
            script('unknown')

    def test_real_fixture_commands_require_restored_bytes_before_writing_continuation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first, continued = commands()
            subprocess.run(shlex.split(first), cwd=root, capture_output=True, check=True)
            self.assertEqual((root/'required-output').read_bytes(), REQUIRED)
            subprocess.run(shlex.split(continued), cwd=root, capture_output=True, check=True)
            self.assertEqual((root/'continuation-proof').read_bytes(), CONTINUED)
            (root/'continuation-proof').unlink()
            (root/'required-output').write_bytes(b'INTENTIONAL_REQUIRED_CORRUPTION\n')
            observed = subprocess.run(shlex.split(continued), cwd=root, capture_output=True)
            self.assertNotEqual(observed.returncode, 0)
            self.assertFalse((root/'continuation-proof').exists())

    def test_auditor_accepts_exact_original_task_bytes_and_actual_continuation_receipt(self):
        instruction, evidence = self.evidence()
        result = audit_receipt(evidence, instruction)
        self.assertEqual(result['successful_continuation_receipts'], 1)
        self.assertEqual(result['artifact_sha256']['required-output'], hashlib.sha256(REQUIRED).hexdigest())

    def test_auditor_rejects_missing_or_corrupted_bytes_and_failed_or_absent_real_tool(self):
        instruction, evidence = self.evidence()
        corruptions = [
            lambda row: row.update(goal='Changed task'),
            lambda row: row['source_integrity'].update(instruction_sha256='0'*64),
            lambda row: row['changed_file_contents']['required-output'].update(truncated=True),
            lambda row: row['workspace_changes']['continuation-proof']['after'].update(sha256='0'*64),
            lambda row: row.update(native_transcript=[]),
            lambda row: row['native_transcript'][0]['result']['details'].update(exitCode=1),
        ]
        for mutate in corruptions:
            with self.subTest(mutation=mutate):
                changed = copy.deepcopy(evidence)
                mutate(changed)
                with self.assertRaises(ValueError):
                    audit_receipt(changed, instruction)

    def test_cleanup_requires_two_observed_owned_names_and_actual_not_found_not_daemon_failure(self):
        records = [dict(event='container-worker-ready', container='owned-a'),
                   dict(event='container-worker-ready', container='owned-b')]
        absent = subprocess.CompletedProcess([], 1, '[]', 'Error: No such container: owned')
        unavailable = subprocess.CompletedProcess([], 1, '', 'Cannot connect to the Docker daemon')
        with patch('fixtures.registered_recovery_acceptance.subprocess.run', return_value=absent):
            self.assertTrue(removed_containers(records)['qualified'])
            self.assertFalse(removed_containers(records[:1])['qualified'])
        with patch('fixtures.registered_recovery_acceptance.subprocess.run', return_value=unavailable):
            self.assertFalse(removed_containers(records)['qualified'])

    def test_contextfs_cleanup_observes_one_resident_owned_container(self):
        records=[dict(event='container-worker-ready',container='same-contextfs-worker')]
        absent=subprocess.CompletedProcess([],1,'[]','Error: No such container: same-contextfs-worker')
        with patch('fixtures.registered_recovery_acceptance.subprocess.run',return_value=absent):
            self.assertTrue(removed_containers(records,expected_count=1)['qualified'])
            self.assertFalse(removed_containers(records)['qualified'])

    def crab_environment(self, root):
        directory=root/'owned-native';directory.mkdir()
        # Use the actual public setup producer and its actual caller's engine
        # subdirectory, so a handwritten fixture cannot hide path drift.
        engine_config=isolated_config(directory/'engine','pool/pi-harness-unit','sha256:'+'0'*64,'unit')
        runtime=Path(engine_config['storage_planes']['runtime_root']);runtime.mkdir(parents=True)
        (runtime/'runtime-state').mkdir();(runtime/'bundles').mkdir()
        engine=directory/'engine.json';engine.write_text(json.dumps(engine_config))
        binary=root/'runc';binary.write_bytes(b'unit-fixture-do-not-execute')
        zfs=root/'zfs';zfs.write_bytes(b'unit-zfs-do-not-execute')
        binary.chmod(0o755);zfs.chmod(0o755)
        config=dict(native_environment=dict(directory=str(directory),engine_config=str(engine),
            dataset_prefix=engine_config['zfs_dataset_prefix'],
            engine_config_sha256=hashlib.sha256(engine.read_bytes()).hexdigest(),
            native_toolchain=dict(tools=dict(runc=dict(path=str(binary)),zfs=dict(path=str(zfs))))))
        records=[dict(event='registered-recovery-restored',original_container='owned-sandbox',restored_container='owned-sandbox')]
        recovery=dict(native_point=dict(sandbox_id='owned-sandbox'))
        return config,records,recovery,runtime

    def mountinfo(self, text=''):
        original=Path.read_text
        return patch('fixtures.registered_recovery_acceptance.Path.read_text',autospec=True,
            side_effect=lambda path,*args,**kwargs: text if str(path)=='/proc/self/mountinfo' else original(path,*args,**kwargs))

    def cleanup_probe(self, command, **kwargs):
        if command[-2:] == ['state','owned-sandbox']:
            return subprocess.CompletedProcess(command,1,'','level=error msg="container does not exist"')
        dataset='pool/pi-harness-unit/owned-sandbox'
        self.assertEqual(command[-5:],['list','-H','-o','name',dataset])
        return subprocess.CompletedProcess(command,1,'',"cannot open '"+dataset+"': dataset does not exist")

    def test_crab_cleanup_accepts_retained_static_bundle_only_after_native_dataset_and_mount_absence(self):
        with tempfile.TemporaryDirectory() as directory:
            config,records,recovery,runtime=self.crab_environment(Path(directory))
            with patch('fixtures.registered_recovery_acceptance.subprocess.run',side_effect=self.cleanup_probe),self.mountinfo():
                first=crab_cleanup(config,records,recovery)
                self.assertTrue(first['qualified'])
                self.assertTrue(first['owned_bundle_absent'])
                self.assertIn(str((runtime/'runtime-state').resolve()),first['command'])
                (runtime/'bundles/owned-sandbox').mkdir()
                (runtime/'bundles/owned-sandbox/config.json').write_text('{}')
                retained=crab_cleanup(config,records,recovery)
                self.assertTrue(retained['qualified'])
                self.assertFalse(retained['owned_bundle_absent'])
                self.assertTrue(retained['static_bundle_retained'])
                self.assertTrue(retained['dataset_absent'])
                (runtime/'runtime-state/owned-sandbox').mkdir()
                self.assertFalse(crab_cleanup(config,records,recovery)['qualified'])
            denied=subprocess.CompletedProcess([],1,'','permission denied')
            with patch('fixtures.registered_recovery_acceptance.subprocess.run',return_value=denied),self.mountinfo():
                self.assertFalse(crab_cleanup(config,records,recovery)['qualified'])
            records[0]['restored_container']='other-sandbox'
            with patch('fixtures.registered_recovery_acceptance.subprocess.run') as probe:
                self.assertFalse(crab_cleanup(config,records,recovery)['qualified'])
                probe.assert_not_called()

    def test_crab_cleanup_rejects_live_dataset_mounts_symlink_bundle_and_unrelated_zfs_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            config,records,recovery,runtime=self.crab_environment(Path(directory))
            bundle=runtime/'bundles/owned-sandbox';bundle.mkdir()
            dataset='pool/pi-harness-unit/owned-sandbox'
            mountpoints=[(str(bundle/'rootfs'),'some-other-dataset'),('/elsewhere',dataset),('/elsewhere',dataset+'/child')]
            for mountpoint,source in mountpoints:
                with self.subTest(mountpoint=mountpoint,source=source):
                    info=f'42 1 0:42 / {mountpoint} rw - zfs {source} rw\n'
                    with patch('fixtures.registered_recovery_acceptance.subprocess.run',side_effect=self.cleanup_probe),self.mountinfo(info):
                        observed=crab_cleanup(config,records,recovery)
                    self.assertFalse(observed['qualified']);self.assertFalse(observed['owned_mounts_absent'])
            for diagnostic in ('permission denied',"cannot open 'unrelated': dataset does not exist"):
                def probe(command,**kwargs):
                    return (self.cleanup_probe(command,**kwargs) if command[-2:]==['state','owned-sandbox'] else
                            subprocess.CompletedProcess(command,1,'',diagnostic))
                with patch('fixtures.registered_recovery_acceptance.subprocess.run',side_effect=probe),self.mountinfo():
                    self.assertFalse(crab_cleanup(config,records,recovery)['qualified'])
            def present(command,**kwargs):
                return (self.cleanup_probe(command,**kwargs) if command[-2:]==['state','owned-sandbox'] else
                        subprocess.CompletedProcess(command,0,dataset+'\n',''))
            with patch('fixtures.registered_recovery_acceptance.subprocess.run',side_effect=present),self.mountinfo():
                self.assertFalse(crab_cleanup(config,records,recovery)['qualified'])
            bundle.rmdir();bundle.symlink_to(runtime,target_is_directory=True)
            with patch('fixtures.registered_recovery_acceptance.subprocess.run',side_effect=self.cleanup_probe),self.mountinfo():
                self.assertFalse(crab_cleanup(config,records,recovery)['qualified'])

    def test_crab_cleanup_rejects_changed_native_configuration_before_any_command(self):
        with tempfile.TemporaryDirectory() as directory:
            config,records,recovery,_=self.crab_environment(Path(directory))
            Path(config['native_environment']['engine_config']).write_text('{}')
            with patch('fixtures.registered_recovery_acceptance.subprocess.run') as probe,self.assertRaisesRegex(ValueError,'binding differs'):
                crab_cleanup(config,records,recovery)
            probe.assert_not_called()

    def test_failed_cleanup_observer_preserves_the_underlying_trial_result_and_error(self):
        server=SimpleNamespace(server_port=12345,serve_forever=lambda **kwargs:None,
                               shutdown=lambda:None,server_close=lambda:None)
        provider=SimpleNamespace(model=lambda:dict(fixture=True),
            summary=lambda:dict(requests=0,produced_responses=0,rejected_requests=0))
        trial=dict(acceptance='infrastructure_error',error='original native point is unavailable before fault',
                   recovery=dict(status='awaiting_semantic_trigger'),attempts=[])
        with tempfile.TemporaryDirectory() as directory:
            output=Path(directory)/'fixture'
            with patch('fixtures.registered_recovery_acceptance.ThreadingHTTPServer',return_value=server), \
                 patch('fixtures.registered_recovery_acceptance.ScriptedProvider') as context, \
                 patch('fixtures.registered_recovery_acceptance.run_trial',return_value=trial), \
                 patch('fixtures.registered_recovery_acceptance.crab_cleanup',side_effect=ValueError('cleanup path mismatch')), \
                 patch('evidence.finish_export',return_value={}):
                context.return_value.__enter__.return_value=provider
                result=acceptance(ROOT,dict(artifact_id='unit-no-runtime',manifest_sha256='0'*64),output,
                                  dict(system='crab',image='sha256:'+'0'*64),runtime_profile='linux-criu')
            self.assertEqual(result['status'],'failed')
            self.assertEqual(result['actual_trial_status'],trial['acceptance'])
            self.assertEqual(result['trial_error'],trial['error'])
            self.assertEqual(result['owner_cleanup']['observation_error'],'cleanup path mismatch')
            self.assertFalse(result['native_recovery_qualified'])
            persisted=json.loads((output/'manifest.json').read_text())
            self.assertEqual(persisted['trial_error'],trial['error'])

    def test_explicit_parent_request_retains_required_probe_when_initial_owner_unavailable(self):
        server=SimpleNamespace(server_port=12345,serve_forever=lambda **kwargs:None,
                               shutdown=lambda:None,server_close=lambda:None)
        provider=SimpleNamespace(model=lambda:dict(fixture=True))
        with tempfile.TemporaryDirectory() as directory:
            output=Path(directory)/'fixture'
            config=dict(system='crab',image='sha256:'+'0'*64,
                resource_accounting=dict(delegated_parent='/explicit/delegation'),
                native_environment=dict(owned_parent_resources=dict(status='unavailable',reason='delegation disappeared')))
            with patch('fixtures.registered_recovery_acceptance.ThreadingHTTPServer',return_value=server), \
                 patch('fixtures.registered_recovery_acceptance.ScriptedProvider') as context, \
                 patch('fixtures.registered_recovery_acceptance.run_trial',side_effect=RuntimeError('original native failure')), \
                 patch('evidence.finish_export',return_value={}):
                context.return_value.__enter__.return_value=provider
                result=acceptance(ROOT,dict(artifact_id='unit-no-runtime',manifest_sha256='0'*64),output,config,
                                  runtime_profile='linux-criu')
            self.assertTrue(result.get('required_parent_accounting',{}).get('required'),
                            'explicit accounting request was silently discarded')
            self.assertFalse(result['accounting_probe']['qualified'])
            self.assertEqual(result['accounting_probe']['reason'],'delegation disappeared')
            self.assertEqual(result['status'],'failed')
            self.assertEqual(result['error'],'original native failure')
            self.assertEqual(json.loads((output/'crab-accounting-probe.json').read_text()),result['accounting_probe'])

    def test_contextfs_public_session_chain_requires_exact_original_goal_leaf_and_incarnation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);data=root/'trial/registered-recovery';data.mkdir(parents=True)
            goal=dict(goalId='original-goal',objective='original task',status='complete',updatedAt=123)
            original=dict(id='same-session',leafId='original-leaf',incarnation='same-process',nativeGoal=dict(goal=goal))
            restored=copy.deepcopy(original)
            final=copy.deepcopy(original);final['nativeGoal']['goal']['goalId']='linked-validation'
            def write():
                for name,value in zip(('original','restored','final'),(original,restored,final)):
                    (data/('session-'+name+'.json')).write_text(json.dumps(value))
            write();recovery=dict(validation_goal=dict(goal_id='linked-validation'))
            self.assertTrue(session_receipt(root,'contextfs',recovery)['qualified'])
            restored['nativeGoal']['goal']['updatedAt']=124;write()
            self.assertFalse(session_receipt(root,'contextfs',recovery)['qualified'])
            restored=copy.deepcopy(original);restored['leafId']='other-leaf';write()
            self.assertFalse(session_receipt(root,'contextfs',recovery)['qualified'])
            restored=copy.deepcopy(original);restored['incarnation']='replacement-process';write()
            self.assertFalse(session_receipt(root,'contextfs',recovery)['qualified'])


if __name__ == '__main__':
    unittest.main()
