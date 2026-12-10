"""Real local worker restart + original mailbox admission; no native claims."""
import ast
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
from events import EventLog
from goal import Budget, BudgetExhausted


def runner_tree():
    return ast.parse((HARNESS/'audited_runner.py').read_text())


def launch_function(namespace):
    nodes = [node for node in ast.walk(runner_tree())
        if isinstance(node, ast.FunctionDef) and node.name == 'launch_container']
    if len(nodes) != 1:
        raise AssertionError('actual launch_container changed shape')
    exec(compile(ast.Module(body=nodes, type_ignores=[]), 'actual-launch-container', 'exec'), namespace)
    return namespace['launch_container']


class ReplacementEpochTests(unittest.TestCase):
    def test_initial_epoch_is_unchanged_and_bad_replacement_binding_closes(self):
        for case in ('initial','wrong_owner_epoch','rebind_error'):
            with self.subTest(case=case),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);operations=[]
                identity=dict(recoveryEpoch=0 if case=='initial' else 2 if case=='wrong_owner_epoch' else 1,controlEpoch=2)
                events=EventLog(root/'events.jsonl',identity)
                def start(_bridge):
                    operations.append('ready');return dict(runtime_profile={})
                def call(op,args,**kwargs):
                    operations.append(op);raise RuntimeError('public rebind failure')
                instance=SimpleNamespace(name='public',start=start,call=call,
                    close=lambda:operations.append('closed'),validate_temporary=lambda **_:operations.append('validated'))
                namespace=dict(ContainerWorker=lambda *args,**kwargs:instance,root=HARNESS.parents[1],runtime={},
                    output=root,config={},events=events,mounts=[],task_env={},method_env={},bridge=None,
                    image='sha256:'+'b'*64,spec={},system='branchfs',driver=SimpleNamespace(),identity=identity,
                    budget=Budget(wall_seconds=60),temporary_namespace=None,mapped_execution=None,control_owner=None,
                    worker_outputs=[],checkpoint_storage_ledgers=[],manifest={})
                launch=launch_function(namespace)
                if case=='initial':
                    self.assertIs(launch(0),instance)
                    self.assertEqual(operations,['ready','validated'])
                    self.assertEqual(identity['controlEpoch'],2)
                else:
                    with self.assertRaisesRegex(RuntimeError,'epoch differs' if case=='wrong_owner_epoch' else 'public rebind failure'):
                        launch(1,restore_hold=True)
                    self.assertEqual(operations,['ready','closed'] if case=='wrong_owner_epoch' else ['ready','control.rebind','closed'])

    def test_fault_exception_marks_actual_seeded_state_failed_without_erasing_restore_attempt(self):
        from auditing import core
        from evaluation import resolve_execution
        from seeded_recovery import SeededRecovery
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);events=EventLog(root/'events.jsonl',{})
            spec=dict(identity='public:epoch-restart',system='branchfs',evaluation=dict(purpose='recovery'),goal_capture=dict(enabled=True),
                recovery=dict(enabled=True,boundary='tool',selection=dict(kind='seeded-progress',seed=42,
                    tool_window=[3,3],target='after-tool',max_restores=1)))
            resolve_execution(spec)
            recovery=SeededRecovery(HARNESS.parents[1],spec,root/'recovery',events,SimpleNamespace(),
                Budget(),core.GlobalBudget(60,10,1000))
            recovery.fault_started=True;recovery.state['restore_attempted']=True
            handlers=[node for node in ast.walk(runner_tree()) if isinstance(node,ast.ExceptHandler) and
                isinstance(node.type,ast.Name) and node.type.id=='Exception' and
                any(isinstance(call,ast.Call) and isinstance(call.func,ast.Attribute) and call.func.attr=='emit' and
                    call.args and isinstance(call.args[0],ast.Constant) and call.args[0].value=='trial-error'
                    for statement in node.body for call in ast.walk(statement))]
            self.assertEqual(len(handlers),1)
            error=RuntimeError('stale or unbound recovery control epoch')
            from native_restore import NativeRestoreFailed
            from storage_guard import RowStopped
            namespace=dict(error=error,audit_core=core,NativeBudgetExhausted=BudgetExhausted,NativeRestoreFailed=NativeRestoreFailed,RowStopped=RowStopped,storage_guard=None,manifest={},
                environment=SimpleNamespace(redact=lambda value:value),events=events,recovery=recovery)
            exec(compile(ast.Module(body=handlers[0].body,type_ignores=[]),'actual-trial-error-handler','exec'),namespace)
            self.assertEqual(namespace['manifest']['error'],str(error))
            self.assertEqual(recovery.state['status'],'failed')
            self.assertTrue(recovery.state['restore_attempted'])
            self.assertFalse(recovery.state['native_recovery_qualified'])
            self.assertEqual(json.loads((root/'recovery/state.json').read_text())['status'],'failed')
            # An unrelated later error must not erase already proved recovery,
            # or classify a pre-fault ordinary task failure as an attempted restore.
            for state,fault,qualified in [('restored_and_continued',True,True),('awaiting_semantic_trigger',False,False)]:
                recovery.state.update(status=state,native_recovery_qualified=qualified)
                recovery.fault_started=fault
                exec(compile(ast.Module(body=handlers[0].body,type_ignores=[]),'actual-trial-error-handler','exec'),namespace)
                self.assertEqual(recovery.state['status'],state)
                self.assertIs(recovery.state['native_recovery_qualified'],qualified)


if __name__=='__main__':unittest.main()
