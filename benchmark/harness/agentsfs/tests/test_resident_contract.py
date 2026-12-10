"""Exercise the unchanged real resident owner, using explicit non-kernel fixtures."""
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

SOURCE=Path(__file__).resolve().parents[2]/'vm-scripts/agentfs_controller_service.py'
spec=importlib.util.spec_from_file_location('agentsfs_original_owner',SOURCE)
owner_module=importlib.util.module_from_spec(spec);spec.loader.exec_module(owner_module)

class NativePolicyFixture:
    def register_incarnation(self,**kwargs):return {'incarnation_id':1,'manifest_id':1,'manifest_version':1}
    def revalidate_incarnation(self,**kwargs):return {'incarnation_id':1,'manifest_id':1,'manifest_version':1}
    def observe_tool_start(self,**kwargs):return {'ok':True,'scope_control_key':'fixture','scope_control_token':'a'*32}
    def observe_tool_end(self,*args):pass

class ResidentContractTests(unittest.TestCase):
    def test_the_scope_boundary_reaches_the_event_of_the_tools_end_without_a_new_event(self):
        class Fixture(NativePolicyFixture):
            def take_scope_boundary(self,call_id):return dict(prep_ns=[[1,2]],ready_ns=7) if call_id=='write' else None
        with tempfile.TemporaryDirectory() as temporary:
            owner=owner_module.CheckpointOwner(Fixture(),lambda:{'fixture_no_kernel':True},temporary,'run',timeout=5)
            def request(op,**kwargs):return owner.request(dict(v=1,run_id='run',op=op,**kwargs))
            try:
                request('register_incarnation',session_id='pi',spawner_session_id=None,container_name='box',workspace_root='/host/mnt',container_workspace='/app')
                common=dict(tool_name='write',session_id='pi',sandbox_container='box',workspace_root='/host/mnt',container_workspace='/app',params={})
                for call in ('write','other'):
                    request('tool_start',call_id=call,**common)
                    request('tool_end',call_id=call,tool_name='write',success=True,exit_code=None)
                request('flush')
            finally:
                owner.close()
            events=[json.loads(line) for line in (Path(temporary)/'service-events.jsonl').read_text().splitlines()]
            found={event['call_id']:event.get('scope_boundary') for event in events if event['event']=='discovery_metrics'}
            self.assertEqual(found,dict(write=dict(prep_ns=[[1,2]],ready_ns=7),other=None))
            # The registration a restart's bridge rebind waits on carries its own stamps.
            registered=next(event for event in events if event['event']=='incarnation_registered')
            self.assertLessEqual(registered['started_monotonic_ns'],registered['completed_monotonic_ns'])

    def test_end_accepts_async_job_and_next_tool_and_base_flush_wait_actual_owner(self):
        entered,release=threading.Event(),threading.Event()
        def save():entered.set();release.wait(3);return {'fixture_no_kernel':True}
        with tempfile.TemporaryDirectory() as temporary:
            owner=owner_module.CheckpointOwner(NativePolicyFixture(),save,temporary,'run',timeout=5)
            def request(op,**kwargs):return owner.request(dict(v=1,run_id='run',op=op,**kwargs))
            try:
                request('register_incarnation',session_id='pi',spawner_session_id=None,container_name='box',workspace_root='/host/mnt',container_workspace='/app')
                common=dict(call_id='write',tool_name='write',session_id='pi',sandbox_container='box',workspace_root='/host/mnt',container_workspace='/app',params={'path':'x'})
                request('tool_start',**common)
                accepted=request('tool_end',call_id='write',tool_name='write',success=True,exit_code=None)
                self.assertEqual(accepted['sequence'],1)
                self.assertTrue(entered.wait(1))
                self.assertEqual(accepted['completed_sequence'],0)
                results={}
                base=threading.Thread(target=lambda:results.update(base=request('flush')))
                next_tool=threading.Thread(target=lambda:results.update(read=request('tool_start',**dict(common,call_id='read',tool_name='read'))))
                base.start();next_tool.start();time.sleep(.03)
                self.assertNotIn('base',results);self.assertNotIn('read',results)
                release.set();next_tool.join(2)
                # flush(active=True) also waits for the admitted read lease.
                request('tool_end',call_id='read',tool_name='read',success=True,exit_code=None)
                base.join(2)
                self.assertEqual(results['read']['completed_sequence'],1)
                self.assertEqual(results['base']['completed_sequence'],1)
                self.assertEqual(owner.sequence,1,'read must not manufacture a native save')
            finally:release.set();owner.close()

if __name__=='__main__':unittest.main()
