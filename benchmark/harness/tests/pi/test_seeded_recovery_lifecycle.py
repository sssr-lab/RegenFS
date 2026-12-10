"""One selection lifetime; cumulative evidence survives every native restore."""
import copy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from seeded_recovery import Progress

INDEXES = ('entries','goal_prefix','count_prefix','call_entries','context_entries',
           'history','seen_points','native_calls','external_points')
def indexes(progress):
    return copy.deepcopy({name:getattr(progress,name) for name in INDEXES})


class SelectionLifecycleTests(unittest.TestCase):
    def test_unsealed_identity_and_parent_checks_still_reject(self):
        p=Progress();p.entry(dict(id='root',parentId=None,type='message'))
        with self.assertRaisesRegex(ValueError,'rewritten'):
            p.entry(dict(id='root',parentId='root',type='message'))
        with self.assertRaisesRegex(ValueError,'precedes its parent'):
            p.entry(dict(id='a',parentId='missing',type='message'))
        p.entries['root']['parentId']='root'
        with self.assertRaisesRegex(ValueError,'missing/cyclic'):p.branch('root')

    def test_sealed_indexes_remain_exact_while_epoch_tools_are_cumulative(self):
        p=Progress();p.entry(dict(id='root',parentId=None,type='message'))
        p.history.append(dict(point_id='old-point',leaf_id='root'));p.source_cursor=537108
        before=indexes(p);p.selection_sealed=True
        p.frame(dict(event='session.entry',entry=dict(id='root',parentId='new-parent',type='custom')))
        p.frame(dict(event='agentsfs.tool.accepted',callId='native',toolCallId='tool',accepted=dict(sequence=2)))
        p.frame(dict(event='external-native-tool-checkpoint',toolCallId='tool',receipt=dict(checkpoint=dict(identifier='new'))))
        self.assertEqual(indexes(p),before)
        for epoch in [0,0,1]:
            p.frame(dict(event='tool.admitted',identity=dict(recoveryEpoch=epoch),toolCallId='tool',toolName='read'))
            p.frame(dict(event='sdk',identity=dict(recoveryEpoch=epoch,controlEpoch=2),
                native=dict(type='tool_execution_end',toolCallId='tool',toolName='read')))
        self.assertEqual(p.count,2);self.assertEqual(set(p.completed),{(0,'tool'),(1,'tool')})
        self.assertEqual(p.source_cursor,537108);self.assertEqual(indexes(p),before)


class ContextAvailabilityTests(unittest.TestCase):
    def test_point_older_than_the_capped_metadata_file_stays_available_while_its_commit_is_unchanged(self):
        import hashlib
        from seeded_recovery import SeededRecovery
        with tempfile.TemporaryDirectory() as directory:
            commit=Path(directory)/'commit';commit.write_bytes(b'commit')
            r=object.__new__(SeededRecovery);r.spec=dict(system='contextfs')
            r.context_metadata=Mock(side_effect=AssertionError('the capped metadata file is not consulted'))
            pair=dict(point_id='old',native_point=dict(native=dict(id='old',commitHash='a'*64),
                artifact=dict(path=str(commit),size_bytes=6,sha256=hashlib.sha256(b'commit').hexdigest())))
            self.assertTrue(r.point_available(pair))
            commit.write_bytes(b'change')
            self.assertFalse(r.point_available(pair))


class CoordinatorLifecycleTests(unittest.TestCase):
    def coordinator(self,directory,system='crab',arm='base',mismatch=None):
        from test_seeded_recovery import CoordinatorTests
        r,worker,driver,gate,session,events,_=CoordinatorTests().coordinator(directory)
        r.spec.update(system=system,arm=arm);r.point_available=Mock(return_value=True)
        r.manifests.clear()  # this lifecycle compares no tree; the fixture's was the branchfs one
        driver.restart_after_restore=Mock();driver.completed_recovery_points=Mock(return_value=[])
        r.context_metadata=Mock(return_value=dict(lastTreeRestore='receipt'))
        r.context_metadata_path=Mock(return_value=directory/'no-extra-context-point.json')
        worker.control=directory/'control';worker.control.mkdir();original_call=worker.call
        worker.call=lambda op,args=None,**kw: {} if op=='control.rebind' else original_call(op,args,**kw)
        def restored(*args,**kwargs):
            if mismatch=='native':raise RuntimeError('native failed')
            session.update(leafId='a',restoreHold=dict(active=True))
            if system=='crab':events.identity['recoveryEpoch']=1
            if mismatch=='goal':session['nativeGoal']['goal']['objective']='different'
            elif mismatch=='hold':session['restoreHold']['active']=False
            elif mismatch=='spend':r.shared.issued+=1
            elif mismatch=='incarnation':session['incarnation']='replacement'
            elif mismatch=='ledger':r.budget.ledger['tools']+=1
            elif mismatch=='fence':gate.status=lambda:dict(state='open',inflight=[])
            # Exact kind of queued metadata that no longer has a selection use.
            frame=dict(type='event',event='session.entry',identity=dict(recoveryEpoch=0,controlEpoch=1),
                entry=dict(id='b',parentId='a',type='custom'))
            if system=='crab':
                events.emit('crab-worker',recovery_epoch=1,raw=dict(event='pi-worker',native=frame))
            else:events.emit('pi-worker',native=frame)
            return session,dict(restored=True)
        r.native_request=Mock() if system=='crab' else None
        if r.native_request:r.native_request.restore.side_effect=restored
        driver.restore.side_effect=lambda *_:restored()[1]
        class Replacement:
            name='new'
            def drain_events(self):pass
            def close(self):pass
            def call(self,op,args=None,**kwargs):
                if op=='session.navigate':session['leafId']=args['targetId'];return dict(cancelled=False)
                if op=='session.info':return dict(session,incarnation='new',restoreHold=dict(active=True))
                if op=='session.context':return dict(leafId=session['leafId'],agentContextSha256='h',fileBranchContextSha256='h')
                raise AssertionError(op)
        return r,worker,driver,gate,session,events,Mock(return_value=Replacement()),restored

    def run_stop(self,values):
        r,worker,driver,gate,_,events,launch,restore=values
        with patch('registered_recovery_contextfs.restore_historical',side_effect=lambda *a,**kw:restore()[0]):
            return r.after_prompt(worker=worker,driver=driver,workspace=r.workspace,gate=gate,
                identity=events.identity,result={},attempt=1,max_attempts=4,launch=launch)

    def test_six_native_arms_seal_and_still_require_fresh_upstream_and_tool(self):
        for system,arm in [('crab','base'),('contextfs','base'),('branchfs','base'),
                           ('deltafs-core','base'),('agentsfs','base'),('agentsfs','opt')]:
            with self.subTest(system=system,arm=arm),tempfile.TemporaryDirectory() as temporary:
                values=self.coordinator(Path(temporary),system,arm);r,worker,driver,gate,_,events,_,_=values
                before=indexes(r.progress);ledger=dict(r.budget.ledger);result=self.run_stop(values)
                self.assertTrue(getattr(r.progress,'selection_sealed',False));self.assertEqual(indexes(r.progress),before)
                self.assertEqual(r.budget.ledger,dict(ledger,recoveries=1));self.assertEqual(r.progress.count,2)
                r.progress.entry=Mock(side_effect=AssertionError('entry after seal'))
                r.progress.capture=Mock(side_effect=AssertionError('capture after seal'))
                r.progress.select=Mock(side_effect=AssertionError('selection after seal'))
                self.assertIsNone(r.before_admit(payload={},binding={}))
                self.assertIsNone(r.after_prompt(worker=result[0],driver=driver,workspace=temporary,gate=gate,
                    identity=events.identity,result={},attempt=2,max_attempts=4,launch=Mock()))
                old_identity=dict(events.identity,recoveryEpoch=0);old_binding=dict(identity=old_identity)
                events.emit('pi-gate-request',call_id='old',binding=old_binding)
                events.emit('pi-gate-settled',call_id='old',binding=old_binding,failure=None)
                events.emit('pi-worker',native=dict(type='event',event='sdk',identity=old_identity,
                    native=dict(type='tool_execution_end',toolCallId='b',toolName='read')))
                with self.assertRaisesRegex(RuntimeError,'fresh actual upstream'):r.verify_continuation(result[0])
                self.assertEqual(r.progress.count,2);events.identity['controlEpoch']+=1
                binding=dict(identity=dict(events.identity))
                events.emit('pi-gate-request',call_id='fresh',binding=binding)
                events.emit('pi-gate-settled',call_id='fresh',binding=binding,failure=None)
                with self.assertRaisesRegex(RuntimeError,'fresh actual upstream'):r.verify_continuation(result[0])
                for frame in [dict(event='tool.admitted',toolCallId='fresh',toolName='read'),
                              dict(event='sdk',native=dict(type='tool_execution_end',toolCallId='fresh',toolName='read')),
                              dict(event='session.entry',entry=dict(id='new',parentId='b',type='message'))]:
                    events.emit('pi-worker',native=dict(frame,type='event',identity=dict(events.identity)))
                r.verify_continuation(result[0]);self.assertEqual(r.state['status'],'restored_and_continued')
                self.assertEqual(r.progress.count,3);self.assertEqual(indexes(r.progress),before)
                r.finalize_terminal(terminal_status='incomplete',drain=dict(qualified=True))

    def test_failed_restore_or_guard_never_seals(self):
        for mismatch in ['native','goal','hold','incarnation','ledger','spend','fence']:
            with self.subTest(mismatch=mismatch),tempfile.TemporaryDirectory() as temporary:
                values=self.coordinator(Path(temporary),mismatch=mismatch);r=values[0];before=indexes(r.progress)
                with self.assertRaises(RuntimeError):self.run_stop(values)
                self.assertFalse(getattr(r.progress,'selection_sealed',False));self.assertEqual(indexes(r.progress),before)

    def test_nocp_remains_not_applicable_without_restore(self):
        from test_seeded_recovery import CoordinatorTests
        with tempfile.TemporaryDirectory() as temporary:
            r,worker,driver,gate,_,events,_=CoordinatorTests().coordinator(Path(temporary),'nocp')
            self.assertEqual(r.state['status'],'not_applicable')
            self.assertIsNone(r.after_prompt(worker=worker,driver=driver,workspace=temporary,gate=gate,
                identity=events.identity,result={},attempt=1,max_attempts=4,launch=Mock()))
            driver.restore.assert_not_called();self.assertFalse(r.state['native_recovery_qualified'])
            self.assertEqual(r.progress.count,2)


if __name__=='__main__':unittest.main()
