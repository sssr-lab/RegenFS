"""Default diagnostics cannot duplicate authoritative model/session content."""
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from events import EventLog

class MetadataLoggingTests(unittest.TestCase):
    def test_default_disk_metadata_preserves_observer_content(self):
        with tempfile.TemporaryDirectory() as name:
            log = EventLog(Path(name)/'events.jsonl', {'runId':'run'})
            observed=[]; log.observers.append(observed.append)
            log.emit('pi-worker', native={'type':'event','event':'sdk','seq':3,'monotonicNs':'100',
                'native':{'type':'tool_execution_end','toolCallId':'t1','toolName':'bash','result':{'content':'MODEL_SENTINEL','structuredContent':{'exit_code':7}},'isError':True}})
            data=log.path.read_text()
            self.assertNotIn('MODEL_SENTINEL',data)
            self.assertIn('MODEL_SENTINEL',str(observed))
            native=json.loads(data)['native']['native']
            self.assertEqual(native['toolCallId'],'t1'); self.assertTrue(native['isError'])
            self.assertEqual(native['result']['structuredContent']['exit_code'],7)

    def test_debug_is_explicit_and_experiment_cannot_enable(self):
        from events import logging_policy
        self.assertFalse(logging_policy({})['debug_logging'])
        self.assertTrue(logging_policy({'debug_logging':True},command='test')['debug_logging'])
        for spec in ({'debug_logging':True}, {'debug_logging':True,'logging_command':'run'}, {'debug_logging':True,'logging_command':'test','evaluation':{}},{'debug_logging':True,'logging_command':'test','experiment':True}):
            with self.assertRaisesRegex(ValueError,'debug_logging'):
                logging_policy(spec)
        with tempfile.TemporaryDirectory() as name:
            log=EventLog(Path(name)/'events.jsonl',{},debug_logging=True)
            log.emit('diagnostic', content='SENTINEL')
            self.assertIn('SENTINEL',log.path.read_text())

    def test_snapshot_is_fixed_lf_prefix_bounded_and_unlocked(self):
        from events import event_prefix, jsonl_prefix
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)/'events.jsonl'; lock=threading.Lock()
            first={'text':'A\u0085B\u2028中文🙂','pad':'x'*100000}
            path.write_bytes(json.dumps(first,ensure_ascii=False).encode()+b'\n'+b'{"torn":')
            boundary=event_prefix(path,lock)
            with path.open('ab') as stream: stream.write(b'1}\n{"late":true}\n')
            self.assertEqual(list(jsonl_prefix(path,0,boundary)),[first])
            self.assertFalse(lock.locked())

    def test_authoritative_session_supplies_full_semantics_without_disk_mirror(self):
        from auditing.evidence import session_transcript, verifier_context
        begin,end=10,40
        records=[{'type':'event','event':'sdk','monotonicNs':str(stamp),'native':native} for stamp,native in [
            (11,{'type':'tool_execution_start','toolCallId':'t','toolName':'bash'}),
            (20,{'type':'tool_execution_end','toolCallId':'t','toolName':'bash','isError':False}),
            (30,{'type':'message_end','message_metadata':{'role':'assistant','timestamp':3}})]]
        records.append({'type':'event','event':'session.entry','monotonicNs':'31','entry_metadata':{'id':'last'}})
        session={'id':'session','leafId':'last','entries':[
            {'id':'a','type':'message','message':{'role':'assistant','timestamp':1,'content':[{'type':'toolCall','id':'t','name':'bash','arguments':{'command':'EXACT_COMMAND'}}]}},
            {'id':'b','type':'message','message':{'role':'toolResult','toolCallId':'t','toolName':'bash','content':[{'type':'text','text':'EXACT_OUTPUT'}],'structuredContent':{'exit_code':7}}},
            {'id':'last','type':'message','message':{'role':'assistant','timestamp':3,'content':[{'type':'text','text':'FULL_ANSWER\u0085中文🙂'}]}}]}
        interval={'round_id':'one','started_monotonic_ns':str(begin),'completed_monotonic_ns':str(end)}
        rows,provenance=session_transcript(iter(records),session,interval)
        selected=list(rows())
        self.assertEqual(selected[0]['arguments'],{'command':'EXACT_COMMAND'})
        self.assertEqual(selected[0]['result']['details']['exitCode'],7)
        context,_=verifier_context(selected,interval)
        self.assertEqual(context['latestAssistantText'],'FULL_ANSWER\u0085中文🙂')
        self.assertEqual(provenance['source_format'],'metadata events plus authoritative Pi session at settled handoff')

    def test_fixed_prefix_never_uses_unbounded_reads_or_a_whole_file_split(self):
        from events import event_prefix, jsonl_prefix
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)/'events.jsonl';lock=threading.Lock()
            rows=[{'i':i,'text':'中\u0085文🙂'*6000} for i in range(8)]
            path.write_bytes(b''.join(json.dumps(row,ensure_ascii=False).encode()+b'\n' for row in rows))
            original=Path.open; reads=[]
            class Reader:
                def __init__(self,stream):self.stream=stream
                def __enter__(self):return self
                def __exit__(self,*args):return self.stream.__exit__(*args)
                def seek(self,*args):return self.stream.seek(*args)
                def read(self,size=-1):
                    self_test.assertGreater(size,0);self_test.assertLessEqual(size,65536)
                    reads.append((size,lock.locked()));return self.stream.read(size)
            self_test=self
            def opened(target,*args,**kwargs):
                stream=original(target,*args,**kwargs)
                return Reader(stream) if target==path and args and args[0]=='rb' else stream
            with patch.object(Path,'open',opened):
                end=event_prefix(path,lock)
                with path.open('ab') as stream:stream.write(b'{"late":true}\n')
                self.assertEqual(list(jsonl_prefix(path,0,end)),rows)
            self.assertTrue(reads[0][1]);self.assertTrue(all(not held for _,held in reads[1:]))

    def test_same_timestamp_assistant_completions_keep_distinct_boundary_provenance(self):
        from auditing.evidence import session_transcript
        import hashlib
        from auditing.evidence import canonical_bytes
        records = [dict(type='event', event='sdk', monotonicNs=str(n), native=dict(
            type='message_end', message_metadata=dict(role='assistant', timestamp=100))) for n in (20, 30)]
        records += [dict(type='event', event='session.entry', monotonicNs='31',
            entry_metadata=dict(id=name)) for name in ('first', 'second')]
        session = dict(entries=[dict(id=name, message=dict(role='assistant', timestamp=100,
            content=[dict(type='text', text=name)])) for name in ('first', 'second')])
        factory, _ = session_transcript(records, session,
            dict(started_monotonic_ns='10', completed_monotonic_ns='40'))
        for _ in range(2):
            rows = list(factory())
            self.assertEqual([row['observed_monotonic_ns'] for row in rows], ['20', '30'])
            self.assertEqual([row['source_event_sha256'] for row in rows],
                [hashlib.sha256(canonical_bytes(row)).hexdigest() for row in records[:2]])

    def test_first_party_stderr_sink_writes_counts_without_body(self):
        from worker_client import WorkerClient
        from types import SimpleNamespace
        import io
        client=object.__new__(WorkerClient)
        client.process=SimpleNamespace(stderr=SimpleNamespace(buffer=io.BytesIO(b'PRIVATE_STDERR'*5000)))
        client.stderr=io.BytesIO()
        client._read_stderr()
        raw=client.stderr.getvalue()
        self.assertNotIn(b'PRIVATE_STDERR',raw)
        self.assertEqual(json.loads(raw)['bytes'],70000)

    def test_runtime_and_cli_modes_reject_debug_before_any_preparation(self):
        from cli import main
        from audited_runner import run_trial
        for command in ('run','experiment'):
            with self.assertRaisesRegex(ValueError,'debug-logging'):
                main([command,'--debug-logging'])
        with self.assertRaisesRegex(ValueError,'debug_logging'):
            run_trial(Path('/not-read'),{'debug_logging':True,'logging_command':'run'},None,None,None)

    def test_seeded_entry_ids_use_existing_rpc_once_without_content_event_copy(self):
        from seeded_recovery import SeededRecovery, Progress
        from types import SimpleNamespace
        calls=[]
        goal={'goalId':'g','objective':'FUNCTIONAL_GOAL_SENTINEL','status':'active'}
        entry={'id':'goal','parentId':None,'type':'custom','customType':'pi-codex-goal','data':{'kind':'set','goal':goal}}
        def call(op,args,**kwargs):
            calls.append((op,args))
            return {'id':'s','leafId':'goal','nativeGoal':{'goal':goal},'entries':[entry] if args['includeEntries'] else []}
        with tempfile.TemporaryDirectory() as name:
            log=EventLog(Path(name)/'events.jsonl',{})
            log.emit('pi-worker',native={'type':'event','event':'session.entry','entry_metadata':{'id':'goal','parentId':None}})
            recovery=object.__new__(SeededRecovery)
            recovery.events=log;recovery.progress=Progress();recovery.cursor=0
            recovery.worker=SimpleNamespace(call=call,drain_events=lambda:None)
            recovery.shared=SimpleNamespace(require_time=lambda:10)
            recovery.spec={'system':'branchfs'}
            recovery.ingest()
            self.assertEqual(calls,[])
            selected=recovery.session()
            self.assertNotIn('entries',selected)
            self.assertEqual(calls,[('session.info',{'includeEntries':True,'entryIds':['goal']})])
            self.assertEqual(recovery.progress.goal_prefix['goal'][0],goal)
            recovery.session()
            self.assertEqual(calls[-1],('session.info',{'includeEntries':False,'entryIds':[]}))
            self.assertNotIn('FUNCTIONAL_GOAL_SENTINEL',log.path.read_text())

    def test_metadata_keeps_exact_tool_save_provider_timing_usage_and_exit_outcome(self):
        from tool_metrics import collect_tool_metrics
        from events import metadata_fields
        from copy import deepcopy
        identity=dict(runId='r',trialId='t',attemptId=1,recoveryEpoch=0,controlEpoch=0)
        def frame(kind,stamp,**fields):
            return dict(type='event',event=kind,clockDomain='source',monotonicNs=str(stamp),identity=identity,**fields)
        usage=dict(input=10,output=20,totalTokens=30)
        rows=[frame('sdk',10,native=dict(type='tool_execution_start',toolCallId='t',toolName='bash',args=dict(command='pytest'))),
            frame('provider.request',20,requestId='p'),
            frame('save_started',30,run_id='r',owner_id='o',sequence=1,call_id='n'),
            frame('save_completed',50,run_id='r',owner_id='o',sequence=1,call_id='n'),
            frame('provider.end',90,requestId='p',usage=usage),
            frame('sdk',100,native=dict(type='tool_execution_end',toolCallId='t',toolName='bash',durationMs=.00009,
                isError=False,result=dict(content='PRIVATE_OUTPUT',structuredContent=dict(exit_code=7))))]
        projected=deepcopy(rows)
        projected[0]['native'].pop('args')
        projected[-1]['native']['result_metadata']={'structuredContent':{'exit_code':7}}
        projected[-1]['native'].pop('result')
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)/'events.jsonl'
            path.write_text(''.join(json.dumps(row)+'\n' for row in rows))
            original=collect_tool_metrics(path)
            path.write_text(''.join(json.dumps(metadata_fields(row))+'\n' for row in projected))
            actual=collect_tool_metrics(path)
            self.assertEqual(actual['tools'][0]['durations'],original['tools'][0]['durations'])
            self.assertFalse(actual['tools'][0]['success'])
            self.assertEqual(actual['saves'],original['saves'])
            self.assertEqual(actual['providers'],original['providers'])
            self.assertEqual(json.loads(path.read_text().split('\n')[4])['usage'],usage)
            self.assertIsNone(actual['tools'][0]['arguments_bytes'])
            self.assertIsNone(actual['tools'][0]['result_bytes'])
