"""Protocol receipts and acquisition intent use metadata, never fetched bodies."""
import copy,json,hashlib,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from protocol_integrity import POLICY_ID,POLICY_SHA256,LOGGING_CONTRACT,declare_protocol,bind_worker,assess_records
from goal import objective
ROOT=Path(__file__).resolve().parents[4]

def receipt():
    return dict(policy_id=POLICY_ID,policy_sha256=POLICY_SHA256,resource_loader_append_verified=True,effective_system_prompt_verified=True,logging_contract=LOGGING_CONTRACT)
def record(command,call='call',seq=1):
    return dict(type='event',event='sdk',clockDomain='pi-worker-hrtime:fixture',seq=seq,monotonicNs=str(seq),identity={'attemptId':1},native=dict(type='tool_execution_start',toolCallId=call,toolName='bash',args={'command':command}))
class ProtocolTests(unittest.TestCase):
    def test_metadata_review_joins_only_committed_same_epoch_session_calls(self):
        from events import EventLog
        command = 'git clone https://github.com/laude-institute/terminal-bench.git /app/bench'
        identity = dict(runId='r', trialId='t', attemptId=1, recoveryEpoch=0, controlEpoch=1)
        entry = dict(id='assistant', message=dict(role='assistant', content=[
            dict(type='toolCall', id='call', name='bash', arguments={'command': command})]))
        session = dict(id='session', incarnation='worker', settled=True, entries=[entry])
        with tempfile.TemporaryDirectory() as tmp:
            log = EventLog(Path(tmp)/'events.jsonl', identity)
            log.emit('pi-worker', native=dict(type='event', event='worker.initialized',
                clockDomain='clock', seq=1, identity=identity, incarnation='worker', session=dict(id='session')))
            log.emit('pi-worker', native=dict(type='event', event='session.entry', clockDomain='clock',
                seq=2, identity=identity, entry_metadata=dict(id='assistant')))
            start = record(command); start.update(clockDomain='clock', identity=identity, seq=3)
            log.emit('pi-worker', native=start)
            rows = [json.loads(line) for line in log.path.read_text().splitlines()]
            self.assertNotIn(command, log.path.read_text())
            result = assess_records(rows, root=ROOT, source_ref='events.jsonl', session=session, identity=identity)
            self.assertEqual(result['assessment'], 'violation')
            self.assertIsInstance(result['semantic_reviews'], dict)
            self.assertNotIn(command, json.dumps(result))
            # Final publication uses only the earlier classification, never old session bodies.
            final = assess_records(rows, root=ROOT, source_ref='events.jsonl',
                semantic_reviews=result['semantic_reviews'])
            self.assertEqual(final['findings'], result['findings'])
            # The report pairs commands by digest and kind; the publication carries them, never the text.
            expected = dict(command_sha256=hashlib.sha256(command.encode()).hexdigest(), label='unknown')
            self.assertEqual((result['tool_commands'], final['tool_commands']), ({'call': expected}, {'call': expected}))
            later = copy.deepcopy(rows[-1]); later['native']['identity']['controlEpoch'] = 2
            later['native']['seq'] = 4
            aggregated = assess_records(rows + [later], root=ROOT, source_ref='events.jsonl',
                semantic_reviews=result['semantic_reviews'])
            self.assertEqual(aggregated['findings'], final['findings'])
            self.assertEqual(aggregated['review_coverage']['unsupported_tool_metadata'], 1)
            changed = assess_records([later], root=ROOT, source_ref='events.jsonl',
                semantic_reviews=result['semantic_reviews'])
            self.assertEqual(changed['assessment'], 'not_assessed')
            for mutation in ('epoch', 'entry', 'tool', 'clock', 'unsettled', 'missing', 'prefix'):
                modified = copy.deepcopy(session); altered = copy.deepcopy(rows)
                if mutation == 'epoch': altered[-1]['native']['identity']['controlEpoch'] = 2
                if mutation == 'entry': altered[1]['native']['entry_metadata']['id'] = 'absent'
                if mutation == 'tool':
                    altered[-1]['native']['native']['toolName'] = 'read'
                    modified['entries'][0]['message']['content'][0].update(name='read', arguments={'path':'public.txt'})
                if mutation == 'clock': altered[-1]['native']['clockDomain'] = 'foreign'
                if mutation == 'unsettled': modified['settled'] = False
                if mutation == 'prefix': altered.pop(1)  # Commit outside the captured prefix is unavailable.
                result = assess_records(altered, root=ROOT, source_ref='events.jsonl',
                    session=None if mutation == 'missing' else modified, identity=identity)
                self.assertEqual(result['assessment'], 'not_assessed', mutation)
                self.assertIsNone(result['clean_task_eligible'], mutation)
                self.assertEqual(result['semantic_reviews'], {}, mutation)

    def test_worker_actual_ack_and_same_policy_all_methods_without_identity_in_goal(self):
        for system in ('nocp','contextfs','crab','branchfs','deltafs-core','agentsfs-base','agentsfs-opt'):
            manifest=dict(system=system,harness_sources={'sha256':'source'},runtime_artifact_id='runtime',runtime_manifest_sha256='runtimehash')
            declare_protocol(manifest)
            bind_worker(manifest,dict(incarnation='worker',protocolIntegrity=receipt()),stage='initial')
            self.assertEqual(manifest['protocol_integrity']['policy_sha256'],POLICY_SHA256)
            self.assertEqual(manifest['protocol_integrity']['assessment'],'not_assessed')
            self.assertIsNone(manifest['clean_task_eligible'])
            self.assertEqual(manifest['protocol_integrity']['worker_bindings'][0]['incarnation'],'worker')
        text=objective('terminal-bench:cancel-async-tasks','/task/instruction.md','a'*64)
        self.assertNotIn('terminal-bench',text);self.assertNotIn('cancel-async-tasks',text);self.assertIn('/task/instruction.md',text);self.assertIn('a'*64,text)
    def test_missing_or_wrong_worker_ack_is_refused(self):
        for mutation in ({},dict(policy_sha256='0'*64),dict(effective_system_prompt_verified=False),dict(logging_contract='raw')):
            manifest={};declare_protocol(manifest)
            value=receipt();value.update(mutation)
            info=dict(incarnation='worker',protocolIntegrity=value) if mutation else dict(incarnation='worker')
            with self.assertRaisesRegex(ValueError,'integrity'):
                bind_worker(manifest,info,stage='initial')
    def test_only_unambiguous_acquisition_commands_are_positive_even_when_failure_is_caught(self):
        positive=['git clone --depth 1 https://github.com/laude-institute/terminal-bench.git /app/bench || true',
            'curl -LsSf https://raw.githubusercontent.com/laude-institute/terminal-bench/main/original-tasks/cancel-async-tasks/tests/test.py -o /app/test.py || true']
        for command in positive:
            rows=[record(command),record(command)]
            result=assess_records(rows,root=ROOT,source_ref='events.jsonl')
            self.assertEqual(result['assessment'],'violation');self.assertFalse(result['clean_task_eligible'])
            self.assertEqual(len(result['findings']),1);self.assertEqual(result['findings'][0]['fetch_outcome'],'unknown')
            self.assertEqual(result['findings'][0]['argument_sha256'],hashlib.sha256(json.dumps({'command':command},sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest())
            self.assertNotIn(command,json.dumps(result));self.assertEqual(result['review_coverage']['duplicate_tool_starts'],1)
    def test_echo_examples_quoted_commands_encoded_or_conditional_shell_are_not_auto_attempts(self):
        commands=["echo 'git clone https://github.com/laude-institute/terminal-bench.git'", "printf '%s' 'curl https://raw.githubusercontent.com/laude-institute/terminal-bench/main/solution.sh'",'false && git clone https://github.com/laude-institute/terminal-bench.git',"bash -c 'git clone https://github.com/laude-institute/terminal-bench.git'",'git clone https://github.com/legitimate/project.git','curl https://docs.python.org/3/ -o /app/docs','python -c "print(123)"','eval "$encoded"']
        for command in commands:
            result=assess_records([record(command)],root=ROOT,source_ref='events.jsonl')
            self.assertEqual(result['assessment'],'not_assessed');self.assertIsNone(result['clean_task_eligible']);self.assertFalse(result['findings'])
        self.assertEqual(assess_records([],root=ROOT,source_ref='events.jsonl')['assessment'],'not_assessed')

    def test_malformed_url_is_unsupported_and_cannot_erase_positive_in_either_order(self):
        positive='git clone https://github.com/laude-institute/terminal-bench.git /app/bench'
        for malformed in ('curl https://[','git clone https://['):
            for commands in ((positive,malformed),(malformed,positive)):
                rows=[record(command,call='call-'+str(index),seq=index+1) for index,command in enumerate(commands)]
                result=assess_records(rows,root=ROOT,source_ref='events.jsonl')
                self.assertEqual(result['assessment'],'violation');self.assertFalse(result['clean_task_eligible'])
                self.assertEqual(len(result['findings']),1)
                self.assertEqual(result['findings'][0]['evidence_ref']['record_index'],commands.index(positive))
                coverage=result['review_coverage']
                self.assertEqual(coverage['tool_start_records'],2);self.assertEqual(coverage['unique_tool_starts'],2)
                self.assertEqual(coverage['recognized_simple_commands'],1);self.assertEqual(coverage['unsupported_tool_metadata'],1)
            result=assess_records([record(malformed)],root=ROOT,source_ref='events.jsonl')
            self.assertEqual(result['assessment'],'not_assessed');self.assertIsNone(result['clean_task_eligible'])
            self.assertFalse(result['findings']);self.assertEqual(result['review_coverage']['unsupported_tool_metadata'],1)
            self.assertEqual(result['review_coverage']['recognized_simple_commands'],0)
