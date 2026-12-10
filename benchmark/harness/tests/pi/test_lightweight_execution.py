"""Portable lightweight contracts; no native mechanism qualification."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import evaluation
from retained_grading import seal_candidate

class LightweightPolicyTests(unittest.TestCase):
    def test_purpose_and_frozen_ablation(self):
        self.assertFalse(evaluation.complete_filesystem_checks({'evaluation': {'purpose':'timing'}}))
        self.assertTrue(evaluation.complete_filesystem_checks({'evaluation': {'purpose':'ablation'}}))
        spec={'evaluation':{'purpose':'ablation'},'recovery':{'enabled':False},'evaluation_execution':{'schema_version':1}}
        evaluation.resolve_execution(spec)
        self.assertFalse(evaluation.complete_filesystem_checks(spec))
        with self.assertRaises(ValueError):
            evaluation.complete_filesystem_checks({'evaluation':{'purpose':'timing'},'recovery':{'enabled':True}})
        spec['evaluation_execution']['resource_sampling_interval_s']=.5
        with self.assertRaises(ValueError): evaluation.complete_filesystem_checks(spec)
    def test_explicit_strict_contracts_take_precedence(self):
        self.assertTrue(evaluation.complete_filesystem_checks({'evaluation':{'purpose':'recovery'},'recovery':{'enabled':True}}))
        self.assertFalse(evaluation.complete_filesystem_checks({'evaluation':{'purpose':'recovery'},'recovery':{'enabled':True,'selection':{'kind':'seeded-progress'}}}))
    def test_live_seal_does_not_copy_or_enumerate_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); workspace=root/'workspace'; workspace.mkdir(); (workspace/'file').write_text('live')
            with patch('workspace_metadata.copy_task_tree', side_effect=AssertionError('archive')), patch.object(Path,'rglob',side_effect=AssertionError('tree enumeration')):
                seal=seal_candidate(workspace,root/'seal',identity={},drain={'qualified':True},publication={'qualified':True},channels={'qualified':True},archive_candidate=False)
            self.assertEqual(seal['candidate_archive']['status'],'not_collected')
            self.assertNotIn('candidate',seal)
            self.assertFalse((root/'seal/candidate').exists())
            self.assertEqual(seal['workspace_metadata']['mode'],workspace.stat().st_mode & 0o7777)

class BoundedEvidenceTests(unittest.TestCase):
    def test_recent_distinct_paths_match_reverse_transcript_before_file_access(self):
        from auditing.evidence import build_public_evidence
        from auditing.environment import EnvironmentPlan
        import auditing.evidence as projection
        paths = ['file' + str(n) for n in range(24)]
        paths += ['/app/file2', 'file5', '/app/./file2', '../outside', '/private/file', '.']
        expected = ['file2', 'file5'] + ['file' + str(n) for n in range(23, 9, -1)]
        # Explicitly compare with the original reverse-then-distinct contract.
        from pathlib import PurePosixPath
        legacy = []
        for name in reversed(paths):
            path = PurePosixPath(name)
            if '..' in path.parts:
                continue
            if path.is_absolute():
                try: path = path.relative_to('/app')
                except ValueError: continue
            if str(path) not in ('.', '') and str(path) not in legacy:
                legacy.append(str(path))
            if len(legacy) == 16:
                break
        self.assertEqual(legacy, expected)
        traversals = []
        def rows():
            traversal = []
            traversals.append(traversal)
            for name in paths:
                traversal.append(name)
                yield dict(event_type='tool_end', tool='read', arguments={'path': name})
        def public_evidence(*args, candidate_paths, **kwargs):
            self.assertEqual(candidate_paths, legacy)
            self.assertEqual(traversals[-1], paths)
            return {'evidence_budget': {'serialized_wire_bytes': 0}}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); workspace = root / 'workspace'; workspace.mkdir()
            original_open = Path.open
            def public_open(path, *args, **kwargs):
                if path == workspace or workspace in path.parents:
                    self.fail('workspace accessed before core selected bounded candidates')
                return original_open(path, *args, **kwargs)
            with patch.object(projection, 'session_transcript', return_value=(rows, {})), \
                    patch.object(projection.core, 'public_evidence', side_effect=public_evidence), \
                    patch.object(Path, 'rglob', side_effect=AssertionError('early filesystem scan')), \
                    patch.object(Path, 'open', public_open):
                build_public_evidence(root / 'evidence', instruction='task', task_identity={'id': 'public'},
                    source_oracle=None, current_oracle=None, workspace=workspace, records=[], session={},
                    round_record=dict(round_id='r', agent_exit_code=0, timed_out=False,
                        started_monotonic_ns='0', completed_monotonic_ns='4'),
                    environment=EnvironmentPlan({}, {}, {}, ()), task_layout={'workdir': '/app'},
                    complete_filesystem=False)

    def test_bounds_paths_and_reads_before_filesystem_access(self):
        from auditing.evidence import build_public_evidence
        from auditing.environment import EnvironmentPlan
        def event(native, stamp):
            return dict(type='event',event='sdk',native=native,monotonicNs=str(stamp),identity={})
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); workspace=root/'workspace'; workspace.mkdir()
            records=[]
            for n in range(24):
                name='file'+str(n); (workspace/name).write_bytes(b'x'*9000)
                records += [event(dict(type='tool_execution_start',toolCallId=str(n),toolName='read',args={'path':'/app/'+name}),1),
                            event(dict(type='tool_execution_end',toolCallId=str(n),toolName='read',result={}),2)]
            (workspace/'outside').symlink_to(root/'private')
            (root/'private').write_text('PRIVATE')
            records += [event(dict(type='tool_execution_start',toolCallId='out',toolName='read',args={'path':'outside'}),1),
                        event(dict(type='tool_execution_end',toolCallId='out',toolName='read',result={}),2),
                        event(dict(type='message_end',message={'role':'assistant','content':'exact latest'}),3)]
            with patch.object(Path,'rglob',side_effect=AssertionError('tree enumeration')):
                result=build_public_evidence(root/'evidence',instruction='all requirements',task_identity={'id':'public'},
                    source_oracle=None,current_oracle=None,workspace=workspace,records=records,
                    round_record=dict(round_id='r',agent_exit_code=0,timed_out=False,started_monotonic_ns='0',completed_monotonic_ns='4'),
                    environment=EnvironmentPlan({}, {}, {}, ()),task_layout={'workdir':'/app'},complete_filesystem=False,
                    previous_verdict={'achieved':False,'feedback':'exact previous'})
            self.assertEqual(result['latestAssistantText'],'exact latest')
            self.assertIsNone(result['workspace_change_coverage']['total_changed_paths'])
            self.assertFalse((root/'evidence/source-oracle.json').exists())
            self.assertLessEqual(len(result['changed_file_contents']),16)
            self.assertLessEqual(sum(len(v['text'].encode()) for v in result['changed_file_contents'].values()),65536)
            self.assertTrue(all(len(v['text'].encode())<=4096 for v in result['changed_file_contents'].values()))
            self.assertNotIn('outside',result['changed_file_contents'])
            self.assertNotIn('PRIVATE',json.dumps(result))

class KnownExportTests(unittest.TestCase):
    def test_outer_finally_updates_only_known_partial_trial_and_settled_resources(self):
        import contextlib
        from types import SimpleNamespace
        from native_environment import owned_crab_runtime
        from evidence import finish_export
        summary=dict(scope='owned-runtime-task-domain',qualified=False,status='unavailable',task_membership_qualified=False,
            metrics={'cpu_seconds':{'status':'unavailable'},'memory_peak_bytes':{'status':'unavailable'},
                     'block_io':{key:{'status':'unavailable'} for key in ('rbytes','wbytes','rios','wios')}},
            cleanup_qualified=True,owner_token='owned',included_roles=[],excluded_roles=[],whole_trial_totals={'value':None})
        class Resources:
            def __init__(self,*a,**kw):self.receipt={}
            def __enter__(self):return self
            def __exit__(self,*a):pass
            def finish(self,status,errors):
                self.finished=(status,errors);return summary
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);output=root/'row';output.mkdir();(output/'native').mkdir()
            (output/'native/task-resources.json').write_text('{}')
            (output/'trial-resources.json').write_text('{}')
            (output/'events.jsonl').write_text('preserved settled raw log')
            (output/'unrelated').mkdir();(output/'unrelated/manifest.json').write_text('{"system":"crab"}')
            (output/'manifest.json').write_text('{"system":"crab"}')
            with patch.object(Path,'rglob',side_effect=AssertionError('output discovery')):
                finish_export(output,{}, {},{'sha256':'source'},artifacts=[output/'events.jsonl'])
                old=json.loads((output/'evidence-export.json').read_text())['raw_logs'][0]
                with patch('native_resource_collection.OwnedCrabResources',Resources):
                    with self.assertRaisesRegex(RuntimeError,'partial row'):
                        with owned_crab_runtime(root,output,{},start_daemon=False,known_outputs=[output]):
                            raise RuntimeError('partial row')
            manifest=json.loads((output/'manifest.json').read_text())
            self.assertTrue(manifest['owned_runtime_resources']['cleanup_qualified'])
            self.assertFalse((output/'unrelated/owned-crab-parent.json').exists())
            exported=json.loads((output/'evidence-export.json').read_text())
            self.assertIn(old,exported['raw_logs'])
            self.assertIn('owned-crab-parent.json',[x['relative_path'] for x in exported['raw_logs']])

    def test_explicit_export_refuses_outside_and_has_no_discovery(self):
        from evidence import finish_export
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);output=root/'row';output.mkdir();(output/'known.log').write_text('known')
            with patch.object(Path,'rglob',side_effect=AssertionError('output discovery')):
                finish_export(output,{}, {},{'sha256':'source'},artifacts=[output/'known.log',output/'missing.log'])
                with self.assertRaises(ValueError):finish_export(output,{}, {},{},artifacts=[root/'outside'])
            self.assertEqual(json.loads((output/'evidence-export.json').read_text())['raw_logs'][0]['relative_path'],'known.log')

class ProducerIntegrationTests(unittest.TestCase):
    def test_crab_pre_service_copy_and_root_metadata_without_content_oracle(self):
        from methods.crab_task import replace_public_workspace, public_initialization
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);rootfs=root/'rootfs';rootfs.mkdir();workspace=root/'input';workspace.mkdir();workspace.chmod(0o751)
            (workspace/'public').write_text('public original input')
            spec={'workdir':'/app','evaluation':{'purpose':'timing'}}
            replace_public_workspace(rootfs,'/app',workspace)
            with patch('task_preparation.component',side_effect=AssertionError('content oracle')):
                receipt=public_initialization(root,spec,rootfs,workspace,policy={'present':True},
                    image_root_actual={'uid':0,'gid':0,'mode':493},image_root_reference=root/'reference.json')
            self.assertTrue(receipt['proved_before_service_exec'])
            self.assertTrue(receipt['copy_completed'])
            self.assertEqual(receipt['workspace_metadata']['mode'],0o751)
            self.assertEqual((rootfs/'app/public').read_text(),'public original input')
            self.assertNotIn('source_oracle_sha256',receipt)
            (rootfs/'app').chmod(0o700)
            with self.assertRaises(ValueError):public_initialization(root,spec,rootfs,workspace,policy={},image_root_actual={},image_root_reference=root/'ref')

    def test_real_live_handle_has_no_archive_and_keeps_terminal_root_fence(self):
        import hashlib
        from types import SimpleNamespace
        import retained_grading as retained
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);workspace=root/'work';workspace.mkdir();manifest=root/'task.json';manifest.write_text('original task')
            phase={'network':{},'resources':{},'workdir':'/app','timeout_sec':900}
            spec=dict(system='nocp',identity='public:task',image='original',workdir='/app',task_manifest=str(manifest),
                evaluation={'purpose':'timing'},execution_contract={'contract_sha256':'source','phases':{'agent':{'effective':phase},'scorer':{'effective':phase}}})
            commands=[]
            def command(argv):
                commands.append(argv);self.assertEqual(argv[1],'top');return SimpleNamespace(stdout='1 0 10')
            worker=SimpleNamespace(retain_for_grading=lambda:{'transport':'docker','container_id':'owned'},command=command,
                events=SimpleNamespace(identity={'runId':'original'}))
            with patch('retained_grading.shutil.copytree',side_effect=AssertionError('session archive')), patch.object(Path,'rglob',side_effect=AssertionError('tree enumeration')):
                handle,seal=retained.make_handle(worker,None,spec=spec,output=root/'seal',workspace=workspace,channels={'qualified':True},drain={'qualified':True})
            self.assertNotIn('pregrade_candidate',handle)
            self.assertFalse((root/'seal/public-state').exists())
            storage=root/'storage.json';storage.write_text('{}')
            handle['terminal_seal']['qualified']=True
            handle['measurement_storage']={'path':str(storage),'sha256':hashlib.sha256(storage.read_bytes()).hexdigest()}
            self.assertEqual(retained.sealed_workspace_root(handle,workspace)['mode'],workspace.stat().st_mode & 0o7777)
            workspace.chmod(0o711)
            with self.assertRaises(retained.RetainedGradingUnsupported):retained.sealed_workspace_root(handle,workspace)

    def test_existing_metadata_only_driver_calls_keep_native_save_outside_scope(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from methods.branchfs import BranchFS
        from methods.deltafs_core import DeltaFSCore
        branch=BranchFS.__new__(BranchFS);branch.bounded_inspection=True;branch.points={}
        branch.adapter=SimpleNamespace(_request=Mock(return_value={'data':[]}),inspect=Mock(side_effect=AssertionError('byte inventory')))
        self.assertEqual(branch.storage_inventory(),[])
        branch.adapter._request.assert_called_once_with({'cmd':'list'})
        with tempfile.TemporaryDirectory() as tmp:
            core=Path(tmp)/'core.py';core.write_text('public native core')
            delta=DeltaFSCore.__new__(DeltaFSCore);delta.bounded_inspection=True;delta.setup_receipt={'core':str(core)};delta.native_root=Path(tmp)
            delta.command=Mock(return_value='{}')
            self.assertEqual(delta._cli('inspect'),{})
            self.assertEqual(delta.command.call_args.args[0][-2:],['inspect','--metadata-only'])

    def test_base_and_opt_timing_without_collection_use_existing_measurement_profile(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from audited_runner import method_driver
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/'source';source.mkdir()
            driver=SimpleNamespace(prepare=Mock(return_value=str(source)), bind_mounts=lambda:[],
                bridge_config=lambda *a:None,adapter=SimpleNamespace(effective_policy='native'))
            for arm in ('base','opt'):
                spec=dict(system='agentsfs',arm=arm,image='original',workdir='/app',workspace=str(source),evaluation={'purpose':'timing'})
                with patch('agentsfs.driver.AgentSfsDriver',return_value=driver) as constructor, patch('agentsfs_setup.inspect_agentfs',return_value={'ready':True,'tools':{}}):
                    actual=method_driver(Path(tmp),Path(tmp)/'out',spec,{},SimpleNamespace(identity={},emit=lambda *a,**k:None))
                self.assertIs(actual[0],driver)
                self.assertEqual(constructor.call_args.kwargs['timing_profile'],'measurement')
                self.assertEqual(constructor.call_args.args[2],arm)

    def test_common_verifier_request_keeps_protocol_and_cannot_waive_requirements(self):
        from auditing import core
        auditor=core.GoalAuditor.__new__(core.GoalAuditor);auditor.policy={'model':'same','max_output_tokens':50}
        auditor._audit_attempt=lambda payload, raw, **kwargs:payload
        result=auditor.audit({'goal':'original'},audit_id='audit',round_id='round')
        system=result['messages'][0]['content']
        self.assertIn('Every explicit task requirement remains required',system)
        self.assertIn('An omitted bounded sample alone does not prove',system)
        self.assertIn('exactly achieved and feedback',system)
        self.assertEqual(json.loads(result['messages'][1]['content']),{'goal':'original'})

class ExactProducerExportTests(unittest.TestCase):
    def export(self, output, *, driver=None, score=None):
        from evidence import lightweight_artifacts, finish_export
        with patch.object(Path,'rglob',side_effect=AssertionError('no output/native discovery')):
            paths=lightweight_artifacts(output,output/'events.jsonl',[],None,driver,score=score)
            finish_export(output,{}, {},{'sha256':'source'},artifacts=paths)
        return {row['relative_path'] for row in json.loads((output/'evidence-export.json').read_text())['raw_logs']}

    def test_actual_agentfs_controller_and_completed_generation_references(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            output=Path(tmp);state=output/'native/controller';(state/'generations').mkdir(parents=True)
            names=['controller.json','controller.journal','generations/0.json','generations/1.json']
            for name in names:(state/name).write_text('authoritative native route metadata')
            metrics=output/'native/metrics.json';metrics.write_text(json.dumps({'checkpoint_events':[
                {'generation':0,'hot_success':True},{'generation':1,'hot_success':False}]}))
            driver=SimpleNamespace(adapter=SimpleNamespace(state=state,metrics=metrics))
            paths=self.export(output,driver=driver)
            self.assertTrue({'native/controller/controller.json','native/controller/controller.journal',
                             'native/controller/generations/0.json'} <= paths)
            self.assertNotIn('native/controller/generations/1.json',paths)

    def test_original_receipt_named_artifacts_and_no_directory_discovery(self):
        from types import SimpleNamespace
        sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'tasks'))
        from run_verifier import read_original_result
        with tempfile.TemporaryDirectory() as tmp:
            output=Path(tmp);run=output/'official-score/verify-real';verifier=run/'trial/verifier'
            (verifier/'stage').mkdir(parents=True)
            names=['reward.json','stage/reward.txt','stage/test-stdout.txt','stage/original-report.json']
            for name in names:(verifier/name).write_text('{"reward":1}' if name.endswith('json') else '1')
            receipt=read_original_result('frontier-swe:fixture',verifier,0)
            receipt['artifacts'].update({name:{'sha256':'private'} for name in names[1:]})
            self.assertTrue(receipt['qualified'])
            score=dict(receipt,run_dir=str(run),verifier_artifact_root=str(verifier))
            paths=self.export(output,score=score)
            self.assertTrue({str((verifier/name).relative_to(output)) for name in names} <= paths)
            score['artifacts']['../not-a-receipt']={}
            with self.assertRaises(ValueError):self.export(output,score=score)
            del score['artifacts']['../not-a-receipt']
            (verifier/'indirect.txt').symlink_to(verifier/'reward.json')
            score['artifacts']['indirect.txt']={}
            with self.assertRaises(ValueError):self.export(output,score=score)

    def test_swe_absolute_report_and_patch_are_in_exact_export_index(self):
        with tempfile.TemporaryDirectory() as temporary:
            output=(Path(temporary)/'row').resolve();output.mkdir()
            run=output/'official-score/verify-public';report=run/'official-score/logs/run_evaluation/run/public/report.json'
            report.parent.mkdir(parents=True);report.write_text('{"public":{"resolved":false}}')
            candidate=run/'candidate.diff';candidate.write_text('public candidate patch')
            score=dict(run_dir=str(run),official_report_path=str(report),patch_export=dict(path=str(candidate)))
            original={path:path.read_bytes() for path in (report,candidate)}
            paths=self.export(output,score=score)
            self.assertIn(str(report.relative_to(output)),paths)
            self.assertIn(str(candidate.relative_to(output)),paths)
            index=json.loads((output/'evidence-export.json').read_text())['raw_logs']
            import hashlib
            for path,content in original.items():
                row=next(row for row in index if row['relative_path']==str(path.relative_to(output)))
                self.assertEqual(row['sha256'],hashlib.sha256(content).hexdigest())
                self.assertEqual(path.read_bytes(),content)
            # A failed scorer may not have produced its optional original report.
            report.unlink()
            paths=self.export(output,score=score)
            self.assertNotIn(str(report.relative_to(output)),paths)
            self.assertIn(str(candidate.relative_to(output)),paths)

    def test_swe_reference_rejects_escape_and_symlink_even_inside_owned_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();output=root/'row';output.mkdir()
            report=output/'report.json';report.write_text('{}')
            outside=root/'outside.json';outside.write_text('{}')
            link=output/'report-link';link.symlink_to(report)
            parent=output/'parent-link';parent.symlink_to(output,target_is_directory=True)
            for path in (outside,link,parent/'report.json'):
                for key in ('official_report_path','patch_export'):
                    score={}
                    score[key]=str(path) if key=='official_report_path' else dict(path=str(path))
                    with self.subTest(path=path,key=key),self.assertRaises(ValueError):
                        self.export(output,score=score)

    def test_shell_uses_declared_report_and_reward_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            output=Path(tmp);run=output/'official-score/verify-real';(run/'logs').mkdir(parents=True)
            for name in ('actual-ctrf.json','actual-reward.txt'):(run/'logs'/name).write_text('real artifact')
            score=dict(run_dir=str(run),verifier_execution={'artifact':'logs/actual-ctrf.json'},raw_reward_artifact='logs/actual-reward.txt')
            paths=self.export(output,score=score)
            self.assertTrue({'official-score/verify-real/logs/actual-ctrf.json',
                             'official-score/verify-real/logs/actual-reward.txt'} <= paths)

if __name__=='__main__': unittest.main()



