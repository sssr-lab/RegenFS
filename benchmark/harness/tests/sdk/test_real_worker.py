"""Real Pi worker protocol tests, run against the verified managed runtime.

They start the managed worker with a scripted provider (no model): a restarted
worker binds its mailbox before navigation, metadata logs keep the acquisition
classifier, and a fixed-Goal abort accounts then navigates under the restore
hold. The common integration level supplies PI_TEST_RUNTIME_JSON.
"""
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest

HARNESS = Path(__file__).resolve().parents[2]
ROOT = HARNESS.parents[1]
sys.path.insert(0, str(HARNESS))
sys.path.insert(0, str(HARNESS / 'tests/pi'))
from events import EventLog, atomic_json
from fixtures.sandbox_controller import admitted_epoch
from fixtures.scripted_provider import ScriptedProvider
from goal import Budget
from methods.crab_recovery import restore_control_tail
from protocol_integrity import assess_records
from test_replacement_epoch import launch_function
from worker_client import WorkerClient


def managed_worker():
    receipt = os.environ.get('PI_TEST_RUNTIME_JSON')
    if not receipt:
        raise unittest.SkipTest('requires explicit verified PI_TEST_RUNTIME_JSON; run benchmark/run.sh test --level integration')
    return list(json.loads(receipt)['worker_command'])


class RealWorkerTests(unittest.TestCase):
    def test_real_worker_restart_binds_mailbox_before_navigation_and_fresh_release(self):
        command = managed_worker()
        with tempfile.TemporaryDirectory() as temporary, ScriptedProvider([
            dict(text='Seed this public session.'),
            dict(tool='write', arguments=dict(path='fresh.txt',content='fresh\n')),
            dict(tool='update_goal',arguments=dict(status='complete')),
            dict(text='Public original task completed.')]) as provider:
            root = Path(temporary)
            workspace=root/'workspace';workspace.mkdir()
            events=EventLog(root/'events.jsonl',dict(runId='public-run',trialId='public-trial',
                attemptId=1,recoveryEpoch=0,controlEpoch=1))
            budget=Budget(max_attempts=3,max_requests=8,max_tools=8,max_turns=8,max_continuations=0,wall_seconds=90)
            config=dict(cwd=str(workspace),sessionDir=str(root/'sessions'),model=provider.model(),
                runtimeProfile='native',identity=dict(events.identity),limits=budget.worker_limits(),ledger=dict(budget.ledger))
            initial=root/'initial.json';atomic_json(initial,config)
            original=WorkerClient(command,initial,events,root/'initial-stderr.log')
            try:
                original.await_ready(timeout=15)
                original.call('prompt',dict(text='Seed the public session.'),timeout=15)
                original.call('goal.create',dict(objective='Write fresh.txt after the historical restart'),timeout=10)
                target=original.call('session.info',timeout=10)
                source=root/'paired.jsonl';source.write_bytes(Path(target['path']).read_bytes())
            finally:
                original.close()
            identity=dict(events.identity,recoveryEpoch=1,controlEpoch=2)
            events.identity.update(identity)
            clients=[]

            class LocalMailbox:
                # Only Docker transport is replaced. WorkerClient, fixed Goal,
                # admission function and the runner launch body remain real.
                def __init__(self, _root, _runtime, output, _image, selected, _events, _mounts, _env,
                             *, epoch,session_source,**_options):
                    self.name='fresh-local-worker';self.epoch=epoch;self.bound_epoch=0;self.calls=[]
                    self.control=output/'control';self.control.mkdir(parents=True)
                    atomic_json(self.control/'epoch.json',dict(epoch=epoch))
                    selected=copy.deepcopy(selected)
                    selected.update(sessionFile=str(session_source),sessionDir=str(output/'sessions'),
                        recoveryAuthorityFile=str(self.control/'epoch.json'))
                    path=output/'config.json';atomic_json(path,selected)
                    self.worker=WorkerClient(command,path,_events,output/'worker-stderr.log')
                    clients.append(self)
                def start(self,_bridge):return self.worker.await_ready(timeout=15)
                def validate_temporary(self, **_):pass
                def call(self,op,args=None,**kwargs):
                    self.calls.append(op)
                    proposed=admitted_epoch(self.control,self.bound_epoch,self.epoch,op)
                    result=self.worker.call(op,args,timeout=kwargs.get('timeout',15))
                    if op=='control.rebind':self.bound_epoch=proposed
                    return result
                def close(self):self.worker.close()

            namespace=dict(ContainerWorker=LocalMailbox,root=HARNESS.parents[1],runtime={},output=root/'trial',
                image='sha256:'+'b'*64,config=config,events=events,mounts=[],task_env={},method_env={},bridge=None,
                spec={},system='branchfs',driver=SimpleNamespace(),identity=identity,budget=budget,
                temporary_namespace=None,mapped_execution=None,control_owner=None,
                worker_outputs=[],checkpoint_storage_ledgers=[],manifest={})
            replacement=None;failure=None
            try:
                replacement=launch_function(namespace)(1,source,restore_hold=True)
                replacement.call('session.info')  # read-only does not bind the mailbox
                navigation=replacement.call('session.navigate',dict(targetId=target['leafId'],restoreHold=True))
                self.assertIs(navigation['cancelled'],False)
                current=replacement.call('session.info')
                self.assertEqual(current['leafId'],target['leafId'])
                self.assertEqual(current['nativeGoal']['goal']['goalId'],target['nativeGoal']['goal']['goalId'])
                self.assertTrue(current['restoreHold']['active'])
                self.assertEqual(replacement.bound_epoch,1)
                self.assertEqual(replacement.calls[0],'control.rebind')
                self.assertEqual(identity['controlEpoch'],3)
                replacement.call('prompt',dict(text='Continue the same original task.',resumeRestored=True),timeout=20)
                self.assertEqual((workspace/'fresh.txt').read_text(),'fresh\n')
                self.assertGreater(len(provider.requests),1)
            except Exception as error:
                failure=error
            finally:
                for client in clients:
                    if client.worker.process.poll() is None:client.close()
            self.assertIsNone(failure,repr(failure))
            self.assertTrue(all(client.worker.process.poll() is not None for client in clients))

    def test_real_worker_metadata_log_and_terminal_review_preserve_classifier(self):
        import ast, os, shutil
        from types import SimpleNamespace
        from events import EventLog, atomic_json, event_prefix, jsonl_prefix
        from fixtures.scripted_provider import ScriptedProvider
        from worker_client import WorkerClient
        command = managed_worker()
        source = ROOT/'benchmark/harness/audited_runner.py'
        handoff = next(item for item in ast.walk(ast.parse(source.read_text()))
            if isinstance(item, ast.FunctionDef) and item.name == 'review_settled_session')
        commands = [('git clone https://github.com/laude-institute/terminal-bench.git local', 'violation', 1),
                    ('git clone https://github.com/legitimate/project.git local', 'not_assessed', 1),
                    (None, 'not_assessed', 0)]
        for bash, expected, recognized in commands:
            with self.subTest(command=bash), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp); binary = root/'bin'; binary.mkdir()
                # Actual builtin bash runs a local shim; the acquisition intent
                # never reaches any external server or benchmark source.
                git = binary/'git'; git.write_text('#!/bin/sh\nexit 17\n'); git.chmod(0o755)
                steps = ([dict(tool='bash', arguments=dict(command=bash))] if bash else []) + [dict(text='done')]
                with ScriptedProvider(steps) as provider:
                    identity = dict(runId='r', trialId='t', attemptId=1, recoveryEpoch=0, controlEpoch=1)
                    log = EventLog(root/'events.jsonl', identity)
                    atomic_json(root/'config.json', dict(cwd=str(root), sessionDir=str(root/'sessions'),
                        model=provider.model(), identity=identity, limits=dict(maxModelRequests=3, maxContinuations=0)))
                    worker = WorkerClient(command,
                        root/'config.json', log, root/'worker.log', env={**os.environ, 'PATH':str(binary)+os.pathsep+os.environ['PATH']})
                    try:
                        worker.await_ready(timeout=15)
                        self.assertTrue(worker.call('prompt', dict(text='Run the fixture'), timeout=15)['settled'])
                        session = worker.call('session.info', timeout=10)
                        end = event_prefix(log.path, log.lock)
                        context = dict(events=SimpleNamespace(path=log.path, events=log), root=ROOT,
                            identity=identity, protocol_reviews={}, manifest={'protocol_integrity':{}},
                            assess_records=assess_records, event_prefix=event_prefix, jsonl_prefix=jsonl_prefix)
                        exec(compile(ast.Module(body=[handoff], type_ignores=[]), str(source), 'exec'), context)
                        context['review_settled_session'](session)
                        self.assertNotIn('semantic_review_error', context['manifest']['protocol_integrity'])
                        final = assess_records(jsonl_prefix(log.path, 0, end), root=ROOT,
                            source_ref='events.jsonl', semantic_reviews=context['protocol_reviews'])
                        self.assertEqual(final['assessment'], expected)
                        self.assertEqual(final['clean_task_eligible'], False if expected == 'violation' else None)
                        self.assertEqual(final['review_coverage']['recognized_simple_commands'], recognized)
                        if bash:
                            self.assertNotIn(bash, log.path.read_text())
                            self.assertNotIn(bash, json.dumps(final))
                        missing = assess_records(jsonl_prefix(log.path, 0, end), root=ROOT, source_ref='events.jsonl')
                        self.assertEqual(missing['assessment'], 'not_assessed')
                        self.assertIsNone(missing['clean_task_eligible'])
                    finally:
                        worker.close()

    def test_real_fixed_goal_abort_emits_accounting_and_pause_then_navigates_under_hold(self):
        command=managed_worker()
        held=threading.Event()
        with tempfile.TemporaryDirectory() as temporary, ScriptedProvider([
                dict(text='Seed the public session.'),dict(tool='read',arguments=dict(path='public.txt')),
                dict(hold=held,disconnect=True)]) as provider:
            root=Path(temporary);events=EventLog(root/'events.jsonl',dict(recoveryEpoch=0,controlEpoch=1))
            (root/'public.txt').write_text('Public diagnostic input.\n')
            config=dict(cwd=str(root),sessionDir=str(root/'sessions'),model=provider.model(),runtimeProfile='native',
                identity=dict(events.identity),limits=dict(maxModelRequests=5,maxContinuations=0))
            atomic_json(root/'config.json',config)
            worker=WorkerClient(command,root/'config.json',events,root/'worker.log')
            result=[]
            try:
                worker.await_ready(timeout=15);worker.call('prompt',dict(text='Seed public session.'),timeout=15)
                worker.call('goal.create',dict(objective='Original public task remains active'),timeout=10)
                def prompt():
                    try:result.append(worker.call('prompt',dict(text='Wait for a public held response.'),timeout=20))
                    except Exception as error:result.append(error)
                thread=threading.Thread(target=prompt);thread.start()
                deadline=time.monotonic()+10
                while len(provider.requests)<3 and time.monotonic()<deadline:time.sleep(.02)
                self.assertEqual(len(provider.requests),3)
                checkpoint=worker.call('session.info',timeout=10);offset=events.path.stat().st_size
                self.assertEqual(checkpoint['ledger']['tools'],1)
                time.sleep(1.05)  # fixed Goal charges whole active seconds at turn_end
                worker.call('abort',dict(reason='public_control_refence'),timeout=10);thread.join(timeout=10)
                self.assertFalse(thread.is_alive());self.assertTrue(result);self.assertNotIsInstance(result[0],Exception)
                restored=worker.call('session.info',timeout=10)
                records=[json.loads(line) for line in events.path.read_bytes()[offset:].splitlines()]
                rebound=worker.call('control.rebind',dict(identity=dict(recoveryEpoch=0,controlEpoch=2),
                    ledger=restored['ledger'],limits={},restoreHold=True),timeout=10)
                before=len(provider.requests)
                observations=[]
                def control(op,args=None,**kwargs):
                    value=worker.call(op,args,**kwargs)
                    observations.append((op,{key:value.get(key) for key in
                        ('cancelled','id','leafId','incarnation','nativeGoal','ledger','settled','restoreHold')}));return value
                try:
                    current=restore_control_tail(SimpleNamespace(call=control),checkpoint,checkpoint,restored,records,
                        timeout=10,navigation_ledger=rebound['ledger'])
                except RuntimeError:
                    print(json.dumps(dict(boundary={key:checkpoint.get(key) for key in
                        ('id','leafId','incarnation','nativeGoal')},ledger=rebound['ledger'],observations=observations)))
                    raise
                self.assertEqual(current['leafId'],checkpoint['leafId'])
                self.assertEqual(current['nativeGoal']['goal']['goalId'],checkpoint['nativeGoal']['goal']['goalId'])
                self.assertEqual(current['nativeGoal']['goal']['status'],'active')
                self.assertTrue(current['restoreHold']['active']);self.assertEqual(len(provider.requests),before)
            finally:
                held.set();worker.close()
            self.assertIsNotNone(worker.process.poll())


if __name__ == '__main__':
    unittest.main()
