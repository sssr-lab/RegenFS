"""Selected-generation owner observation; portable tests are not native proof."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT/'benchmark/harness'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from agentsfs.driver import AgentSfsDriver
from task_preparation import component
import test_registered_recovery as recovery_tests


class SelectedAddOwnerTests(unittest.TestCase):
    def setup_driver(self, root):
        workspace = root/'workspace'; workspace.mkdir()
        artifact = workspace/'project/build/output.o'; artifact.parent.mkdir(parents=True)
        artifact.write_bytes(struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01'+b'\0'*9,
            1,62,1,0,0,0,0,64,0,0,0,0,0)+b'authored object bytes')
        tool = root/'verified-policy'; tool.write_text('# authored query transport fixture\n'); tool.chmod(0o755)
        state = root/'controller'; (state/'generations').mkdir(parents=True)
        manifest = dict(generation=7,session_id=42,policy_epoch=9,
            committed_routes=[dict(operation='add',scope='subtree',path='project/build')])
        (state/'generations/7.json').write_text(json.dumps(manifest))
        driver = object.__new__(AgentSfsDriver); driver.arm = 'base'; driver.output = root
        driver.adapter = SimpleNamespace(workspace=workspace,state=state,
            approved_regenerable_paths=['project/build'],
            environment=lambda:{'AGENTFS_POLICY_TOOL':str(tool)})
        point = dict(generation=7,native_call_id='native-real',completed_sequence=11)
        common = component('selected_owner_oracle', ROOT/'baseline/harness/common.py')
        return driver, point, common.oracle(workspace), manifest

    def query(self, argv, output, **kwargs):
        self.commands.append((argv,kwargs))
        output.write_text(json.dumps(dict(state=1,desired_owner='sidecar',physical_owner='sidecar',
            epoch=9,pinned=0,root_id=123,tainted=0,session_id=42)))
        return dict(exit_code=0,timed_out=False,truncated=False,process_group_drain=dict(drained=True))

    def test_actual_header_and_native_query_bind_owner_to_selected_generation(self):
        with tempfile.TemporaryDirectory() as temporary:
            driver, point, before, _ = self.setup_driver(Path(temporary)); self.commands=[]
            with patch('verification.bounded_command_output',side_effect=self.query):
                proof = driver.selected_route_evidence(point,before,timeout_s=2)
            self.assertTrue(proof['qualified']); self.assertEqual(proof['generation'],7)
            self.assertEqual(proof['native_call_id'],'native-real'); self.assertEqual(proof['completed_sequence'],11)
            self.assertEqual(proof['artifact']['path'],'project/build/output.o')
            self.assertEqual(proof['artifact']['elf_type'],1)
            self.assertEqual(proof['artifact']['header_sha256'],hashlib.sha256(bytes.fromhex(proof['artifact']['header_hex'])).hexdigest())
            self.assertEqual(len(self.commands),2)
            self.assertEqual(self.commands[0][0][1:],['query','--subtree','project/build',str(driver.adapter.workspace),'--session','42'])
            self.assertEqual(self.commands[1][0][1], 'query')
            self.assertTrue(all(0 < kw['timeout'] <= 2 for _,kw in self.commands))
            self.assertTrue(all(row['raw_json']['physical_owner']=='sidecar' and row['result']['exit_code']==0 for row in proof['queries']))

    def test_missing_candidate_and_invalid_header_never_claim_owner_or_call_query(self):
        for mutation in ('no_add','outside_declaration','invalid_header','symlink'):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as temporary:
                driver, point, before, manifest = self.setup_driver(Path(temporary))
                if mutation=='no_add': manifest['committed_routes']=[]
                elif mutation=='outside_declaration': driver.adapter.approved_regenerable_paths=[]
                elif mutation=='invalid_header': (driver.adapter.workspace/'project/build/output.o').write_bytes(b'not ELF')
                else:
                    target=driver.adapter.workspace/'project/build/output.o';target.unlink();target.symlink_to('/dev/null')
                (driver.adapter.state/'generations/7.json').write_text(json.dumps(manifest))
                with patch('verification.bounded_command_output') as query:
                    result=driver.selected_route_evidence(point,before,timeout_s=2)
                self.assertFalse(result['qualified']);query.assert_not_called()

    def test_transport_errors_and_unverified_or_stale_physical_owner_are_unqualified(self):
        for mutation in ('nonzero','timeout','malformed','wrong_session','wrong_epoch','upper','pinned','tainted','budget'):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as temporary:
                driver,point,before,_=self.setup_driver(Path(temporary));self.commands=[]
                def execute(argv,output,**kw):
                    result=self.query(argv,output,**kw)
                    payload=json.loads(output.read_text())
                    for name,value in {'wrong_session':('session_id',43),'wrong_epoch':('epoch',10),
                            'upper':('physical_owner','upper'),'pinned':('pinned',1),'tainted':('tainted',1)}.items():
                        if mutation==name:payload[value[0]]=value[1]
                    output.write_text('not-json' if mutation=='malformed' else json.dumps(payload))
                    if mutation=='nonzero':result['exit_code']=1
                    if mutation=='timeout':result['timed_out']=True
                    return result
                with patch('verification.bounded_command_output',side_effect=execute):
                    result=driver.selected_route_evidence(point,before,timeout_s=0 if mutation=='budget' else 2)
                self.assertFalse(result['qualified']);self.assertLessEqual(len(self.commands),2)
                if mutation=='nonzero':self.assertEqual(result['queries'][0]['result']['exit_code'],1)

    def test_pair_observes_owner_synchronously_after_flush_and_before_public_validation_or_fault(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);coordinator,workspace=recovery_tests.RegisteredRecoveryTests().coordinator(root)
            (workspace/'required-output').write_bytes(b'LIVE_PARITY_REQUIRED_OK\n')
            coordinator.eligible=lambda path:True
            coordinator.completed_tool=lambda:dict(call_id='actual-tool')
            point=dict(generation=7,native_call_id='native-real',completed_sequence=11)
            coordinator.case['boundary']='tool'
            pending=dict(boundary='tool',native_point=point,call_id='actual-tool')
            coordinator.pending_boundary=pending
            original_point=copy.deepcopy(point); original_pending=copy.deepcopy(pending)
            selection=coordinator.output/'tool-boundary-selection.json'
            selection.write_text(json.dumps(pending))
            selection_bytes=selection.read_bytes()
            coordinator.boundary_receipt=dict(selection_file_sha256=hashlib.sha256(selection_bytes).hexdigest(),
                selection_sha256=hashlib.sha256(json.dumps(pending,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest())
            coordinator.tool_boundary_oracle=coordinator.common.oracle(workspace)
            session_file=root/'session.jsonl';session_file.write_text('public session fixture')
            session=dict(id='session',leafId='leaf',incarnation='worker',nativeGoal=dict(goal=dict(status='active',goalId='goal',objective='original')))
            worker=Mock();worker.name='old-worker';worker.session_path.return_value=session_file
            worker.call.side_effect=lambda method,*a,**kw:dict(settled=True) if method=='wait.settled' else session if method=='session.info' else {}
            order=[];driver=Mock();driver.arm='base';driver.flush.side_effect=lambda:order.append('flush')
            driver.validate_checkpoint_root.side_effect=lambda *a:order.append('root')
            receipt=dict(qualified=False,status='no_candidate')
            driver.selected_route_evidence.side_effect=lambda *a,**kw:order.append('query') or receipt
            def public_copy(*args):
                order.append('public');raise RuntimeError('stop before fault')
            coordinator.public_copy=public_copy
            gate=Mock(status=Mock(return_value=dict(admission_observer_failure=None)))
            gate.boundary=coordinator.boundary_receipt
            with self.assertRaisesRegex(RuntimeError,'stop before fault'):
                coordinator.after_prompt(worker=worker,driver=driver,workspace=workspace,gate=gate,
                    identity={},result={},attempt=1,max_attempts=3,launch=Mock())
            self.assertEqual(order,['flush','root','query','public'])
            pair=json.loads((coordinator.output/'recovery-pair.json').read_text())
            self.assertIs(coordinator.pending_boundary['native_point'],point)
            self.assertEqual(point,original_point);self.assertEqual(pending,original_pending)
            self.assertEqual(selection.read_bytes(),selection_bytes)
            self.assertEqual(pair['physical_route_evidence'],receipt)
            self.assertEqual(pair['native_point'],original_point)
            self.assertFalse(coordinator.fault_started);worker.close.assert_not_called()


if __name__=='__main__':unittest.main()
