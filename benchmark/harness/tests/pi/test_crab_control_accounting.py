"""Retained public abort shape and actual fixed Goal abort; no CRIU claim."""
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

HARNESS=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(HARNESS))
from methods.crab_recovery import restore_control_tail


def retained_shape():
    # Public source15 observation: checkpoint tokens60/time7, then the exact
    # empty-abort -> runtime usage(active) -> runtime set(paused) sequence.
    goal=dict(goalId='3ac77a6a-49f2-4943-8b0b-d42d9e61f47d',objective='Original public fixture task',
        status='active',tokenBudget=None,tokensUsed=60,timeUsedSeconds=3,createdAt=1792573529,updatedAt=1792573531)
    boundary=dict(id='public-session',leafId='target',incarnation='same',ledger=dict(tools=2),nativeGoal=dict(goal=goal))
    usage=dict(tokensUsed=60,activeSeconds=7)
    paused={key:value for key,value in goal.items() if key not in ('tokensUsed','timeUsedSeconds')}
    paused.update(status='paused',usage=usage,updatedAt=1792573537)
    entries=[dict(id='target',parentId=None,type='message'),
        dict(id='abort',parentId='target',type='message',message=dict(role='assistant',content=[],stopReason='aborted',
            usage=dict(input=0,output=0,totalTokens=0))),
        dict(id='usage',parentId='abort',type='custom',customType='pi-codex-goal',data=dict(version=1,kind='usage',
            source='runtime',goalId=goal['goalId'],status='active',usage=usage,updatedAt=1792573537,at=1792573537)),
        dict(id='pause',parentId='usage',type='custom',customType='pi-codex-goal',data=dict(version=1,kind='set',
            source='runtime',goal=paused,at=1792573537))]
    restored=copy.deepcopy(boundary)
    restored.update(leafId='pause',settled=True,entries=entries)
    restored['nativeGoal']['goal'].update(status='paused',timeUsedSeconds=7,updatedAt=1792573537)
    return boundary,restored


def checkpoint_shape(boundary):
    checkpoint=copy.deepcopy(boundary)
    checkpoint['nativeGoal']['goal']['timeUsedSeconds']=7
    return checkpoint


def lost_request_shape():
    # W4c depth: the restored in-flight request lost its
    # connection and ended in an empty error before the harness looked; Pi's
    # retry dropped it from context and was refused by the recovery epoch.
    boundary,restored=retained_shape()
    entries=restored['entries']
    failed=dict(id='lost',parentId='target',type='message',message=dict(role='assistant',content=[],stopReason='error',
        usage=dict(input=0,output=0,totalTokens=0)))
    edit=dict(id='retry',parentId='usage',type='context_edit',targetId='lost',replacement=None)
    refused=dict(id='refused',parentId='retry',type='message',message=dict(role='assistant',content=[],stopReason='error',
        usage=dict(input=0,output=0,totalTokens=0)))
    entries[2]['parentId']='lost'
    entries[3]['parentId']='refused'
    restored['entries']=[entries[0],failed,entries[2],edit,refused,entries[3]]
    return boundary,restored


class CrabAbortAccountingTests(unittest.TestCase):
    def worker(self,boundary):
        worker=Mock();worker.call.side_effect=[dict(cancelled=False),dict(boundary,settled=True,restoreHold=dict(active=True))]
        return worker

    def test_retained_runtime_accounting_pause_preserves_target_goal_and_navigation_ledger(self):
        boundary,restored=retained_shape();worker=self.worker(boundary)
        result=restore_control_tail(worker,boundary,checkpoint_shape(boundary),restored,[],timeout=10)
        self.assertEqual(result['leafId'],'target')
        self.assertEqual(worker.call.call_args_list[0].args,('session.navigate',dict(targetId='target',restoreHold=True)))

    def test_lost_request_retry_tail_observed_before_the_abort_is_navigated_away(self):
        boundary,restored=lost_request_shape();worker=self.worker(boundary)
        # The first observation already held the whole tail.
        result=restore_control_tail(worker,boundary,copy.deepcopy(restored),restored,[],timeout=10)
        self.assertEqual(result['leafId'],'target')

    def test_lost_request_tail_rejects_other_edits_and_answers(self):
        mutations={
            'edit_before_tail':lambda r:r['entries'][3].update(targetId='target'),
            'edit_replaces':lambda r:r['entries'][3].update(replacement=dict(content='new')),
            'error_with_answer':lambda r:r['entries'][1]['message'].update(content=[dict(type='text',text='answer')]),
            'error_with_tokens':lambda r:r['entries'][1]['message'].update(usage=dict(input=5,output=1,totalTokens=6)),
        }
        for name,mutate in mutations.items():
            with self.subTest(name=name):
                boundary,restored=lost_request_shape();mutate(restored);worker=self.worker(boundary)
                with self.assertRaises(RuntimeError):restore_control_tail(worker,boundary,copy.deepcopy(restored),restored,[],timeout=10)
                worker.call.assert_not_called()

    def test_custom_goal_changes_or_unproved_accounting_are_rejected(self):
        mutations={
            'foreign_custom':lambda b,r:r['entries'][2].update(customType='other'),
            'tool_source':lambda b,r:r['entries'][2]['data'].update(source='tool'),
            'foreign_goal':lambda b,r:r['entries'][2]['data'].update(goalId='other'),
            'new_objective':lambda b,r:r['entries'][3]['data']['goal'].update(objective='other'),
            'new_budget':lambda b,r:r['entries'][3]['data']['goal'].update(tokenBudget=100),
            'new_creation':lambda b,r:r['entries'][3]['data']['goal'].update(createdAt=1792573537),
            'new_tokens':lambda b,r:r['entries'][2]['data'].update(usage=dict(tokensUsed=61,activeSeconds=7)),
            'decreased_time':lambda b,r:r['entries'][2]['data'].update(usage=dict(tokensUsed=60,activeSeconds=6)),
            'new_field':lambda b,r:r['entries'][3]['data']['goal'].update(extra=True),
            'not_pause':lambda b,r:r['entries'][3]['data']['goal'].update(status='active'),
            'complete':lambda b,r:b['nativeGoal']['goal'].update(status='complete'),
            'nonempty_abort':lambda b,r:r['entries'][1]['message'].update(content=[dict(type='text',text='new answer')]),
            'missing_abort':lambda b,r:r['entries'][1]['message'].update(stopReason='stop'),
            'unexpected_custom':lambda b,r:r['entries'][2]['data'].update(extra=True),
        }
        for name,mutate in mutations.items():
            with self.subTest(name=name):
                boundary,restored=retained_shape();mutate(boundary,restored);worker=self.worker(boundary)
                with self.assertRaises(RuntimeError):restore_control_tail(worker,boundary,checkpoint_shape(boundary),restored,[],timeout=10)
                worker.call.assert_not_called()


if __name__=='__main__':unittest.main()
