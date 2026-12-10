"""Report units, unavailable values and private-body boundaries."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from events import atomic_json
from reporting import trial_data

ROOT = Path(__file__).resolve().parents[4]


class ReportDataTests(unittest.TestCase):
    def test_jsonl_unicode_native_scope_and_source_digest_are_preserved(self):
        import hashlib
        expected = 'A\u0085B\u2028C\u2029中文🙂'
        event = dict(event='checkpoint-completed', scope=expected, monotonic_ns=15)
        line = json.dumps(event, ensure_ascii=False)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary); events = directory/'events.jsonl'
            events.write_text(line+'\n')
            data = trial_data(ROOT, directory, {})
            native = data['native_save_restore_events']
            self.assertEqual(len(native), 1)
            self.assertEqual(native[0]['scope'], expected)
            self.assertEqual(native[0]['source_event_sha256'], hashlib.sha256(line.encode()).hexdigest())
            self.assertEqual(data['tool_metrics']['quality']['source_errors'], [])
            events.write_text(line+'\nnot-json\n')
            with self.assertRaises(json.JSONDecodeError):
                trial_data(ROOT, directory, {})

    def test_a_scorer_failure_set_by_a_method_limitation_is_labelled_on_the_row(self):
        # W2, w2k row 22 (ContextFS, custom-memory-heap-crash): the
        # valgrind test failed because vgdb's FIFO cannot be created in /tmp.
        failed = ('==1035== error 1 Operation not permitted\n'
                  '==1035== mknod /tmp/vgdb-pipe-to-vgdb-from-1035-by-???-on-3ee205bde971\n'
                  '==1035== valgrind: fatal error: vgdb FIFOs cannot be created.\n')
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'events.jsonl').write_text('')
            log = directory / 'official-score' / 'verify-abc' / 'verifier-output.log'
            log.parent.mkdir(parents=True)
            log.write_text('FAILED ../tests/test_outputs.py::test_cli_tool_output\n')
            self.assertIsNone(trial_data(ROOT, directory, {})['method_limitation'])
            log.write_text(failed + 'FAILED ../tests/test_outputs.py::test_no_memory_leaks_with_valgrind\n')
            label = trial_data(ROOT, directory, {})['method_limitation']
            self.assertEqual(label['kind'], 'valgrind_vgdb_fifo_unsupported')
            self.assertEqual(label['artifact']['path'], 'official-score/verify-abc/verifier-output.log')
            log.unlink()
            self.assertIsNone(trial_data(ROOT, directory, {})['method_limitation'])

    def test_a_scorer_clone_that_contextfs_cannot_write_is_labelled_on_contextfs_rows_only(self):
        # W2, w2o row 38 (ContextFS, fix-ocaml-gc): the scorer's own
        # clone of the OCaml fork into the workspace never finished (verifier-output.log).
        failed = ("Cloning into 'ocaml-original'...\n"
                  'error: RPC failed; curl 92 HTTP/2 stream 5 was not closed cleanly: CANCEL (err 8)\n'
                  'error: 3012 bytes of body are still expected\n'
                  'fetch-pack: unexpected disconnect while reading sideband packet\n'
                  'fatal: early EOF\n'
                  'fatal: fetch-pack: invalid index-pack output\n'
                  "cp: cannot stat 'ocaml-original/testsuite': No such file or directory\n")
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'events.jsonl').write_text('')
            log = directory / 'official-score' / 'verify-abc' / 'verifier-output.log'
            log.parent.mkdir(parents=True)
            log.write_text(failed + 'FAILED ../../tests/test_outputs.py::test_tests_output\n')
            label = trial_data(ROOT, directory, dict(system='contextfs'))['method_limitation']
            self.assertEqual(label['kind'], 'contextfs_sequential_write_scorer_clone')
            self.assertEqual(label['artifact']['path'], 'official-score/verify-abc/verifier-output.log')
            # The same failure on another method is not a ContextFS limitation.
            for system in ('deltafs-core', 'branchfs', None):
                self.assertIsNone(trial_data(ROOT, directory, dict(system=system))['method_limitation'])
            # A ContextFS row whose scorer cloned the fork and failed on the tests is the agent's.
            log.write_text("Cloning into 'ocaml-original'...\nNote: switching to "
                           "'tag_purposefully_broken_sweeping_changes'.\n"
                           'FAILED ../../tests/test_outputs.py::test_tests_output\n')
            self.assertIsNone(trial_data(ROOT, directory, dict(system='contextfs'))['method_limitation'])

    def test_a_scorer_build_that_fell_back_to_one_job_is_marked_degraded_whatever_its_outcome(self):
        # W4a git, row 0 (ContextFS): make could not create its
        # jobserver FIFO in /tmp and ran -j1; the scorer still passed.
        serial = ("make: jobserver mkfifo: /tmp/GMfifo76382: Operation not permitted\n"
                  "make[1]: warning: jobserver unavailable: using -j1.  Add '+' to parent make rule.\n")
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'events.jsonl').write_text('')
            self.assertEqual(trial_data(ROOT, directory, {})['degraded_execution'], [])
            log = directory / 'official-score' / 'verify-abc' / 'verifier-output.log'
            log.parent.mkdir(parents=True)
            log.write_text('CC builtin/add.o\nok 1 - passed\n')
            self.assertEqual(trial_data(ROOT, directory, {})['degraded_execution'], [])
            log.write_text(serial + 'CC builtin/add.o\n' + serial + 'ok 1 - passed\n')
            data = trial_data(ROOT, directory, dict(system='contextfs'))
            [mark] = data['degraded_execution']
            self.assertEqual((mark['kind'], mark['count']), ('make_jobserver_unavailable_serial', 2))
            self.assertEqual(mark['artifact']['path'], 'official-score/verify-abc/verifier-output.log')
            # A reduced mode is not a method limitation of the outcome.
            self.assertIsNone(data['method_limitation'])

    def test_rederive_owned_execution_window_without_rewriting_raw_or_upgrading_status(self):
        from reporting import metric_rows
        cid='7'*64
        def endpoint(value):
            record=dict(container_id=cid,path='/sys/fs/cgroup/docker/'+cid,domain_key='domain',
                cgroup_identity=[27,4110],init_pid=1790,init_start=4254,scope='task',expected_session='session',
                created_wall_ns=100,reason=None,completion='observing',
                cpu_seconds=dict(status='ok',value=value,unit='seconds'),block_io={})
            return dict(key='docker:0',scopes=dict(task=dict(owned_container_lifetime=dict(containers={cid:record}))))
        old=dict(task=[dict(roles=dict(task=dict(cpu_seconds=dict(status='unavailable',value=None))))])
        window=dict(phase='execution',status='interrupted',begin_monotonic_ns=10,end_monotonic_ns=20,
            begin_sample={'scopes':{}},end_sample={'scopes':{}},task_begin=[endpoint(7)],task_end=[endpoint(12)],
            counter_deltas=old)
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary);path=directory/'trial-resources.json'
            atomic_json(path,dict(roles={},windows=[window]));before=path.read_bytes()
            data=trial_data(ROOT,directory,dict(official_score=dict(status='failed',qualified=True,
                grader_execution='completed',reward=0,task_success=False)))
            retained=data['trial_resources']['windows'][0]
            self.assertEqual(retained['counter_deltas'],old)
            self.assertEqual(retained['status'],'interrupted')
            derived=retained['counter_deltas_recomputed']
            self.assertEqual(derived['task'][0]['roles']['task']['cpu_seconds']['value'],5)
            self.assertEqual(derived['task'][0]['sample_interval']['status'],'unavailable')
            self.assertEqual(data['official_score']['reward'],0)
            rows=list(metric_rows(data))
            self.assertTrue(any(row['metric'].endswith('counter_deltas_recomputed.task.0.roles.task.cpu_seconds')
                and row['value']==5 and 'owned_container_lifetime' in row['source'] for row in rows))
            metric=next(row for row in rows if row['metric'].endswith(
                'counter_deltas_recomputed.task.0.roles.task.cpu_seconds'))
            self.assertIn('snapshot',metric['scope'])
            self.assertIn('interrupted',metric['boundary'])
            self.assertIn('do not add',metric['inclusion'])
            self.assertEqual(path.read_bytes(),before)

    def test_reference_qualification_scope_and_reason_stay_with_numeric_metric(self):
        from reporting import metric_rows
        value=dict(allocated_bytes=dict(status='ok',value=12,unit='bytes',qualified=False,
            reason='source xattr namespace unsupported',scope='observable ordinary task metadata',
            filesystem_configuration='ext4-observation',basis='dense ordinary copy'))
        row=list(metric_rows(value))[0]
        self.assertFalse(row['qualified'])
        self.assertEqual(row['value'],12)
        self.assertEqual(row['scope'],'observable ordinary task metadata')
        self.assertEqual(row['reason'],'source xattr namespace unsupported')
        self.assertEqual(row['filesystem_configuration'],'ext4-observation')

    def test_an_upstream_5xx_or_a_stalled_agent_request_marks_the_row_and_verifier_requests_do_not(self):
        # w1-main 3 (ContextFS): a 503, then a request of 639 s for
        # one output token; the auditor's own requests are in auditor-wire. A long
        # request that writes fast is a long output, not a stall (fw173b W2 65: 222 s).
        from reporting import upstream_degraded
        def request(directory, name, status, seconds, tokens=None, folder='wire'):
            path = directory / folder / name / 'metadata.json'
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(dict(call_id=name, status=status, received_monotonic_ns=1_000_000_000,
                                            completed_monotonic_ns=1_000_000_000 + int(seconds * 1e9),
                                            usage=dict(completion_tokens=tokens) if tokens is not None else None)))
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.assertEqual(upstream_degraded(directory)['flagged'], None)   # no agent request reached the gate
            request(directory, 'transport-00000001', 200, 2.5, 120)
            request(directory, 'transport-00000002', 200, 119.9, 10)        # slow but not over 120 s
            request(directory, 'transport-00000003', 200, 221.9, 30000)     # a long output: over 120 s, 135 tokens/s
            request(directory, 'auditor-00000001', 503, 0.2, folder='auditor-wire')
            request(directory, 'auditor-00000002', 200, 900, 1, folder='auditor-wire')
            clean = upstream_degraded(directory)
            self.assertEqual((clean['flagged'], clean['kinds'], clean['requests'], clean['max_request_seconds']), (False, [], 3, 221.9))
            request(directory, 'transport-00000004', 503, 0.2)
            request(directory, 'transport-00000005', 200, 638.6, 1)
            marked = upstream_degraded(directory)
            self.assertTrue(marked['flagged'])
            self.assertEqual(marked['kinds'], [dict(kind='upstream_http_5xx', count=1, statuses={'503': 1}),
                                               dict(kind='stalled_request', count=1)])
            self.assertEqual((marked['requests'], marked['max_request_seconds']), (5, 638.6))
            self.assertEqual([(e['path'], e['status'], e['seconds'], e['output_tokens']) for e in marked['evidence']],
                             [('wire/transport-00000004/metadata.json', 503, 0.2, None),
                              ('wire/transport-00000005/metadata.json', 200, 638.6, 1)])
            self.assertEqual(trial_data(ROOT, directory, {})['upstream_degraded'], marked)

        # w1-main 4: all 200, but
        # 127 s for 245 tokens and 122 s for 287 (about 2 a second); a request over
        # 120 s that reports no usage is a stall too.
        for stalls in ([(127.0, 245), (122.0, 287)], [(130.0, None)]):
            with tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                request(directory, 'transport-00000001', 200, 10.0, 1707)
                for number, (seconds, tokens) in enumerate(stalls, 2):
                    request(directory, 'transport-%08d' % number, 200, seconds, tokens)
                marked = upstream_degraded(directory)
                self.assertEqual((marked['flagged'], marked['kinds']), (True, [dict(kind='stalled_request', count=len(stalls))]))
                self.assertEqual([e['output_tokens'] for e in marked['evidence']], [tokens for _, tokens in stalls])

    def test_a_row_that_met_a_degraded_upstream_is_listed_for_a_rerun_and_left_out_of_its_group_rate(self):
        import csv
        from batch import OWNER
        from reporting import batch_report
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary); frozen = []; saved = []
            for index, status in enumerate((200, 503, 200)):
                directory = parent / str(index)
                row = dict(index=index, output=str(directory), spec_sha256=str(index), system='crab', identity='tb:a',
                           evaluation=dict(campaign_id='w1-main-20261026-1', repeat=index + 1))
                frozen.append(row)
                saved.append(dict(row, execution_state='completed', acceptance='incomplete' if status == 503 else 'goal_complete'))
                directory.mkdir()
                atomic_json(directory / 'manifest.json', dict(system='crab'))
                atomic_json(directory / 'official-score.json', dict(status='passed' if index == 0 else 'failed', reward=float(index == 0),
                                                                    qualified=True, grader_execution='completed', task_success=index == 0))
                (directory / 'wire' / 'transport-00000001').mkdir(parents=True)
                atomic_json(directory / 'wire' / 'transport-00000001' / 'metadata.json',
                            dict(status=status, received_monotonic_ns=0, completed_monotonic_ns=200_000_000))
            state = parent / 'state.json'
            atomic_json(state, dict(owner=OWNER, state='completed', binding=dict(rows=frozen, execution={}), rows=saved))
            result = batch_report(ROOT, state, parent / 'report')
            self.assertEqual([r['data']['upstream_degraded']['flagged'] for r in result['trials']], [False, True, False])
            [rerun] = result['reruns']
            self.assertEqual((rerun['index'], rerun['evaluation_campaign_id'], rerun['kinds'], rerun['max_request_seconds']),
                             (1, 'w1-main-20261026-1', 'upstream_http_5xx:1', 0.2))
            with (parent / 'report' / 'reruns.csv').open() as stream:
                self.assertEqual([r['index'] for r in csv.DictReader(stream)], ['1'])
            group, = result['groups']
            # Rows 0 and 2 count: one success in two; row 1 counts in neither.
            self.assertEqual((group['upstream_degraded'], group['task_success'], group['task_success_known'],
                              group['scored_task_success_rate']), (1, 1, 2, 0.5))

    def test_rows_of_different_route_policies_never_share_a_group(self):
        from batch import OWNER
        from reporting import batch_report
        with tempfile.TemporaryDirectory() as temporary:
            parent=Path(temporary);frozen=[];saved=[]
            routes=(None,None,dict(policy='lru',route_limit=128),dict(policy='lru',route_limit=32))
            for index,route in enumerate(routes):
                directory=parent/str(index)
                row=dict(index=index,output=str(directory),spec_sha256=str(index),system='agentsfs',arm='opt',identity='tb:a')
                if route:
                    row['agentfs_route_policy']=route
                frozen.append(row);saved.append(dict(row,execution_state='completed'))
                directory.mkdir();atomic_json(directory/'manifest.json',dict(system='agentsfs'))
            state=parent/'state.json'
            atomic_json(state,dict(owner=OWNER,state='completed',binding=dict(rows=frozen,execution={}),rows=saved))
            result=batch_report(ROOT,state,parent/'report')
            self.assertEqual([(group['route_policy'],group['planned']) for group in result['groups']],
                             [(None,2),(routes[2],1),(routes[3],1)])
            self.assertEqual([trial['route_policy'] for trial in result['trials']],list(routes))

    def test_a_completion_claim_without_a_verifier_is_counted_apart_from_verifier_acceptance(self):
        from batch import OWNER
        from reporting import batch_report
        with tempfile.TemporaryDirectory() as temporary:
            parent=Path(temporary);frozen=[];saved=[]
            assessments=[dict(status='not_applicable',attempt=1,verifier='disabled',verifier_calls=0,
                              reason="verifier disabled: the agent's first completion claim ends the attempt; the original scorer decides"),
                         dict(status='assessed',attempt=1,audit_attempt_id=1,outcome='public_complete')]
            for index,(acceptance,assessment) in enumerate(zip(('goal_complete','verified'),assessments)):
                directory=parent/str(index)
                row=dict(index=index,output=str(directory),spec_sha256=str(index),system='nocp',identity=str(index))
                frozen.append(row);saved.append(dict(row,execution_state='completed',acceptance=acceptance))
                directory.mkdir();atomic_json(directory/'manifest.json',dict(system='nocp',acceptance=acceptance,final_assessment=assessment))
            state=parent/'state.json'
            atomic_json(state,dict(owner=OWNER,state='completed',binding=dict(rows=frozen,execution={}),rows=saved))
            result=batch_report(ROOT,state)
            group,=result['groups']
            self.assertEqual((group['planned'],group['accepted'],group['goal_complete']),(2,1,1))
            self.assertEqual(result['trials'][0]['data']['final_assessment']['verifier'],'disabled')
            self.assertEqual(result['trials'][0]['data']['final_assessment']['verifier_calls'],0)
            self.assertIsNone(result['trials'][1]['data']['final_assessment']['verifier'])

    def test_the_kind_of_a_failed_save_and_a_fenced_pause_reach_the_row_and_its_group(self):
        from batch import OWNER
        from reporting import batch_report
        fence=dict(event='agentsfs-worker',raw=dict(event='pi-worker',native=dict(type='event',
            event='external-native-checkpoint-failed',toolCallId='call')))
        rows=[('native_checkpoint_failed',dict(native_checkpoint_failure=dict(kind='exceeded_bound',bound_s=600)),[]),
              ('native_checkpoint_failed',{},[]),  # recorded before: a refusal
              ('native_paused',{},[fence]),       # recorded before: the run was fenced
              ('native_paused',{},[dict(event='attempt-started')])]
        with tempfile.TemporaryDirectory() as temporary:
            parent=Path(temporary);frozen=[];saved=[]
            for index,(acceptance,fields,events) in enumerate(rows):
                directory=parent/str(index)
                row=dict(index=index,output=str(directory),spec_sha256=str(index),system='branchfs',identity=str(index))
                frozen.append(row);saved.append(dict(row,execution_state='completed',acceptance=acceptance))
                directory.mkdir();atomic_json(directory/'manifest.json',dict(system='branchfs',acceptance=acceptance,**fields))
                (directory/'events.jsonl').write_text(''.join(json.dumps(event)+'\n' for event in events))
            state=parent/'state.json'
            atomic_json(state,dict(owner=OWNER,state='completed',binding=dict(rows=frozen,execution={}),rows=saved))
            result=batch_report(ROOT,state)
            self.assertEqual([trial['native_checkpoint_failure_kind'] for trial in result['trials']],['exceeded_bound',None,None,None])
            self.assertEqual([trial['fenced_pause'] for trial in result['trials']],[False,False,True,False])
            self.assertEqual(result['trials'][2]['data']['native_fence'],'external-native-checkpoint-failed')
            group,=result['groups']
            self.assertEqual((group['native_checkpoint_failed'],group['native_checkpoint_exceeded_bound'],group['native_paused_fenced']),(2,1,1))

    def test_storage_collection_boundaries_remain_separate_nonadditive_metrics(self):
        from reporting import metric_rows
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            atomic_json(directory/'storage-metrics.json', dict(initial=dict(collection_wall_ns=0),
                final=dict(collection_wall_ns=7), collection_wall_ns=10))
            data = trial_data(ROOT, directory, dict(system='nocp'))
            costs = data['storage']['collection_costs']
            self.assertEqual(costs['initial_snapshot']['value'], 0)
            self.assertEqual(costs['final_snapshot']['value'], 7)
            self.assertEqual(costs['end_seal']['value'], 10)
            self.assertFalse(costs['final_snapshot']['additive_with_end_seal'])
            self.assertEqual(costs['final_snapshot']['source'], 'storage-metrics.json#final.collection_wall_ns')
            self.assertEqual(len(list(metric_rows(costs))), 3)
            atomic_json(directory/'storage-metrics.json', dict(initial=dict(collection_wall_ns=True),
                final=dict(collection_wall_ns=-1), collection_wall_ns=None))
            for cost in trial_data(ROOT, directory, {})['storage']['collection_costs'].values():
                self.assertIsNone(cost['value']); self.assertEqual(cost['status'], 'unavailable')

    def test_storage_reports_each_boundary_flush_and_the_begin_storage_configuration(self):
        # Reports carried only space counters: neither how a boundary flushed (CRAB's
        # zpool sync alone) nor how the storage was configured reached them.
        from reporting import metric_rows
        flush = dict(status='ok', bound_s=600, wall_ns=5, filesystems=[dict(path='/mnt/experiment/w', device=1, status='ok')])
        configuration = dict(filesystems=[dict(filesystem='ext4', mount_options=['rw', 'relatime'])],
                             zfs=dict(status='ok', dataset_properties=dict(status='ok', values=dict(compression='off'),
                                                                           sources=dict(compression='local'))))
        sync = dict(command='zpool sync', pool='pool', status='ok', wall_ns=9, bound_s=600)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            atomic_json(directory/'storage-metrics.json', dict(
                initial=dict(collection_wall_ns=0, storage_flush=flush, storage_configuration=configuration, zfs=dict(pool_sync=sync)),
                final=dict(collection_wall_ns=1, zfs=dict(pool_sync=dict(sync, wall_ns=4)))))
            storage = trial_data(ROOT, directory, dict(system='crab'))['storage']
            self.assertEqual(storage['boundary_flush']['initial'], dict(filesystems=flush, zpool_sync=sync))
            self.assertEqual(storage['boundary_flush']['final'], dict(filesystems=None, zpool_sync=dict(sync, wall_ns=4)))
            self.assertEqual(storage['storage_configuration'], configuration)
            # Settings are not metrics: flattening the storage summary yields no row for them.
            self.assertFalse([row for row in metric_rows(storage)
                              if row['metric'].startswith(('boundary_flush', 'storage_configuration'))])
            atomic_json(directory/'storage-metrics.json', dict(initial=dict(collection_wall_ns=0), final=dict(collection_wall_ns=1)))
            older = trial_data(ROOT, directory, dict(system='nocp'))['storage']
            self.assertEqual(older['boundary_flush']['initial'], dict(filesystems=None, zpool_sync=None))
            self.assertIsNone(older['storage_configuration'])

    def test_storage_reports_the_unattributed_end_of_the_cumulative_curve(self):
        # W1 long 3 (ContextFS, zstd): curve end 188547072, per_run_growth 5963505664.
        from reporting import metric_rows
        def ok(value):
            return dict(status='ok', value=value, unit='bytes', reason=None)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            def data(per_run):
                atomic_json(directory/'storage-metrics.json', dict(
                    initial=dict(per_run=dict(total_retained_bytes=ok(5894144))), final=dict(per_run={}),
                    checkpoint_inventory=[], per_run_growth=dict(total_retained_bytes=per_run),
                    checkpoint_growth=dict(series=[dict(index=1, checkpoint_id='resume', cumulative_bytes=ok(2920448)),
                                                   dict(index=2, checkpoint_id='last', cumulative_bytes=ok(191467520))])))
                return trial_data(ROOT, directory, dict(system='contextfs'))
            storage = data(ok(5963505664))['storage']
            end = storage['unattributed_retained']
            self.assertEqual((end['curve_end_bytes']['value'], end['unattributed_retained_bytes']['value']), (188547072, 5774958592))
            rows = {row['metric']: row['value'] for row in metric_rows(storage)}
            self.assertEqual(rows['unattributed_retained.unattributed_retained_bytes'], 5774958592)
            end = data(dict(status='unavailable', value=None))['storage']['unattributed_retained']
            self.assertEqual((end['unattributed_retained_bytes']['status'], end['unattributed_retained_bytes']['value']), ('unavailable', None))

    def test_malformed_or_cross_clock_cli_boundaries_remain_unavailable(self):
        from reporting import interval_metric
        for value in ('bad', [], 3, dict(begin_monotonic_ns=True, end_monotonic_ns=1, clock='c'),
                dict(begin_monotonic_ns=-1, end_monotonic_ns=1, clock='c'),
                dict(begin_monotonic_ns=1, end_monotonic_ns=2, clock=None),
                dict(begin_monotonic_ns=1, end_monotonic_ns=2, clock='a', end_clock='b')):
            self.assertIsNone(interval_metric(value, 'cli', 'cli')['value'])
        self.assertEqual(interval_metric(dict(begin_monotonic_ns=0, end_monotonic_ns=0, clock='c'), 'cli', 'cli')['value'], 0)

    def test_integrity_eligibility_does_not_rewrite_score_public_or_native_results(self):
        with tempfile.TemporaryDirectory() as temporary:
            manifest=dict(protocol_integrity=dict(assessment='violation',findings=[dict(argument_sha256='a'*64)]),
                clean_task_eligible=False,event_logging=dict(contract='sdk-message-update-progress-v1'),
                official_score=dict(status='passed',reward=1),final_assessment=dict(status='assessed',outcome='public_complete'),
                recovery=dict(status='restored_and_continued',native_recovery_qualified=True))
            result=trial_data(ROOT,Path(temporary),manifest)
            self.assertEqual(result['protocol_integrity'],manifest['protocol_integrity'])
            self.assertFalse(result['clean_task_eligible']);self.assertEqual(result['official_score']['reward'],1)
            self.assertEqual(result['final_assessment']['outcome'],'public_complete')
            self.assertTrue(result['recovery']['native_recovery_qualified'])

    def test_official_continuous_reward_execution_and_task_success_stay_separate(self):
        with tempfile.TemporaryDirectory() as temporary:
            for reward in (0,.375,1.75):
                score=dict(status='completed',grader_execution='completed',qualified=True,reward=reward,
                    raw_reward=reward,task_success=None,original_rewards={'reward':reward},
                    artifacts={'reward.json':{'value':{'score':reward,'subscores':{'performance':.8},'additional_data':{'compile':2}}}})
                atomic_json(Path(temporary)/'official-score.json',score)
                result=trial_data(ROOT,Path(temporary),dict(official_score=score))
                projected=result['official_score']
                for key in ('reward','raw_reward','task_success','original_rewards','grader_execution','qualified'):
                    self.assertEqual(projected[key],score[key])
                self.assertEqual(projected['original_score_artifact']['path'],'official-score.json')
                self.assertNotIn('value',projected['artifacts']['reward.json'])
                self.assertEqual(json.loads((Path(temporary)/'official-score.json').read_text()),score)

    def test_native_qualification_is_explicit_and_independent_of_task_status_and_reward(self):
        from cli import report
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for index, (status, qualified) in enumerate((("budget_exhausted", True), ("incomplete", True),
                    ("verified", False), ("cleanup_error", True))):
                run = directory / str(index); run.mkdir()
                atomic_json(run / "manifest.json", dict(system="agentsfs", acceptance=status,
                    native_recovery_qualified=qualified, official_score=dict(status="passed", reward=0, task_success=False)))
            result = report(directory)
            self.assertEqual(result["native_recovery_qualified"], 3)
            self.assertEqual(result["accepted"], 1)
            self.assertEqual(result["groups_by_system_and_runtime_profile"][0]["native_recovery_qualified"], 3)
            self.assertTrue(all(row["data"]["official_score"]["task_success"] is False for row in result["trials"]))

    def test_directory_accepted_count_is_not_official_task_success(self):
        from cli import report
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary);trial=output/'trial';trial.mkdir()
            score=dict(status='failed',qualified=True,grader_execution='completed',reward=0,task_success=False)
            manifest=dict(system='nocp',acceptance='verified',official_score=score,
                final_assessment=dict(status='assessed',outcome='public_complete'),native_goal_status='completed')
            atomic_json(trial/'manifest.json',manifest)
            before=(trial/'manifest.json').read_bytes()
            result=report(output)
            self.assertEqual(result['accepted'],1);self.assertNotIn('passed',result)
            self.assertIn('not original task scoring',result['accepted_scope'])
            group=result['groups_by_system_and_runtime_profile'][0]
            self.assertEqual(group['accepted'],1);self.assertNotIn('passed',group)
            self.assertEqual(group['accepted_scope'],result['accepted_scope'])
            row=result['trials'][0]
            self.assertEqual(row['status'],'verified')
            self.assertEqual(row['data']['official_score']['reward'],0)
            self.assertFalse(row['data']['official_score']['task_success'])
            self.assertEqual(row['data']['final_assessment']['outcome'],'public_complete')
            self.assertEqual((trial/'manifest.json').read_bytes(),before)

    def test_recovery_projection_exports_bounded_metadata_and_artifact_references(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary); recovery_dir = directory / "registered-recovery"; recovery_dir.mkdir()
            (recovery_dir / "state.json").write_text('{"private-session-tree":"DO NOT EXPORT"}')
            recovery = dict(status="not_triggered", reason="bounded task completed before registered fault", boundary="tool",
                native_recovery_qualified=False, pair=dict(objective="DO NOT EXPORT"), case=dict(hook="DO NOT EXPORT"),
                events=[dict(body="DO NOT EXPORT")])
            result = trial_data(ROOT, directory, dict(recovery=recovery))
            projected = result["recovery"]
            self.assertEqual(projected["status"], "not_triggered")
            self.assertEqual(projected["reason"], recovery["reason"])
            self.assertFalse(projected["native_recovery_qualified"])
            self.assertFalse(projected["restored"])
            self.assertFalse(projected["fired"])
            self.assertEqual(projected["artifacts"][0]["path"], "registered-recovery/state.json")
            self.assertNotIn("DO NOT EXPORT", json.dumps(result))

    def test_each_file_only_restore_record_names_how_the_agent_resumed(self):
        #  in_process (same Pi worker) or relaunch; a record written
        # before the path existed relaunched, and ContextFS/CRAB have none.
        from reporting import resumption_paths
        old, new = dict(restore_ns=7), dict(restore_ns=1, resumption_path='in_process', fallback_reason=None)
        self.assertEqual([r['resumption_path'] for r in resumption_paths([old, new], 'agentsfs')], ['relaunch', 'in_process'])
        self.assertEqual(resumption_paths([old], 'contextfs'), [old])
        self.assertEqual(resumption_paths(None, 'branchfs'), None)
        with tempfile.TemporaryDirectory() as temporary:
            manifest = dict(system='deltafs-core', recovery=dict(status='restored_and_continued', restored=True, restores=[old]))
            (record,) = trial_data(ROOT, Path(temporary), manifest)['recovery']['restores']
            self.assertEqual(record['resumption_path'], 'relaunch')

    def test_each_timed_part_reads_measured_not_applicable_or_unavailable_and_sums_are_checked(self):
        #  a part a record lacks is never derived: an AgentSFS record
        # written before its driver timed the mount check reads it unavailable;
        # BranchFS and DeltaFS-core have no such part (not_applicable, never 0).
        from reporting import resumption_paths, restore_part_names
        new = dict(restore_ns=100, native_restore_ns=40, resumption_ns=60, resumption_path='in_process',
                   worker_rebind_ns=5, container_drain_ns=10, native_call_ns=60, owner_restart_ns=10, bridge_rebind_ns=5,
                   session_ns=8, unattributed_ns=2, mount_check_ns=4, owner_stop_ns=12, native_call_unattributed_ns=4,
                   owner_stop_flush_ns=1, owner_stop_shutdown_ns=6, owner_stop_exit_ns=4, owner_stop_unattributed_ns=1,
                   owner_ready_ns=8, owner_restart_unattributed_ns=2, owner_start_serve_ns=8, owner_ready_unattributed_ns=0,
                   segments=dict(restore_ns=['worker_rebind_ns', 'container_drain_ns', 'native_call_ns', 'owner_restart_ns',
                                             'bridge_rebind_ns', 'session_ns'],
                                 native_call_ns=['mount_check_ns', 'owner_stop_ns', 'native_restore_ns'],
                                 owner_stop_ns=['owner_stop_flush_ns', 'owner_stop_shutdown_ns', 'owner_stop_exit_ns'],
                                 owner_restart_ns=['owner_ready_ns'], owner_ready_ns=['owner_start_serve_ns']))
        old = {key: new[key] for key in ('restore_ns', 'native_restore_ns', 'resumption_ns', 'resumption_path', 'worker_rebind_ns',
                                         'container_drain_ns', 'native_call_ns', 'owner_restart_ns', 'bridge_rebind_ns', 'session_ns')}
        (current, previous) = resumption_paths([new, old], 'agentsfs')
        self.assertTrue(current['resumption_parts_consistent'])
        self.assertEqual(set(current['resumption_part_status'].values()), {'measured'} | {'not_applicable'})
        self.assertEqual(current['resumption_part_status']['mount_check_ns'], 'measured')
        self.assertEqual(current['resumption_part_status']['worker_launch_ns'], 'not_applicable')
        self.assertIsNone(previous['resumption_parts_consistent'])
        self.assertEqual({name: previous['resumption_part_status'][name] for name in
                          ('mount_check_ns', 'owner_stop_ns', 'unattributed_ns', 'native_call_ns')},
                         dict(mount_check_ns='unavailable', owner_stop_ns='unavailable', unattributed_ns='unavailable',
                              native_call_ns='measured'))
        branchfs = dict(restore_ns=100, native_restore_ns=40, resumption_ns=60, resumption_path='in_process', worker_rebind_ns=5,
                        container_drain_ns=10, native_call_ns=70, session_ns=8, unattributed_ns=7,
                        segments=dict(restore_ns=['worker_rebind_ns', 'container_drain_ns', 'native_call_ns', 'session_ns']))
        (other,) = resumption_paths([branchfs], 'branchfs')
        self.assertTrue(other['resumption_parts_consistent'])
        self.assertEqual({name: other['resumption_part_status'][name] for name in ('mount_check_ns', 'owner_restart_ns', 'unattributed_ns')},
                         dict(mount_check_ns='not_applicable', owner_restart_ns='not_applicable', unattributed_ns='measured'))
        (other,) = resumption_paths([dict(branchfs, unattributed_ns=6)], 'branchfs')
        self.assertFalse(other['resumption_parts_consistent'])  # its listed parts do not sum to restore_ns
        self.assertEqual(restore_part_names(new), ['worker_rebind_ns', 'container_drain_ns', 'native_call_ns', 'owner_restart_ns',
            'bridge_rebind_ns', 'session_ns', 'unattributed_ns', 'mount_check_ns', 'owner_stop_ns', 'native_call_unattributed_ns',
            'owner_stop_flush_ns', 'owner_stop_shutdown_ns', 'owner_stop_exit_ns', 'owner_stop_unattributed_ns',
            'owner_ready_ns', 'owner_restart_unattributed_ns', 'owner_start_serve_ns', 'owner_ready_unattributed_ns'])
        self.assertEqual(restore_part_names(old), [])
        from reporting import restore_table_row
        self.assertEqual({name: restore_table_row(previous)[name] for name in ('mount_check_ns', 'worker_launch_ns', 'native_call_ns')},
                         dict(mount_check_ns='unavailable', worker_launch_ns='not_applicable', native_call_ns=60))
        broken = dict(new, mount_check_ns=5)
        self.assertFalse(resumption_paths([broken], 'agentsfs')[0]['resumption_parts_consistent'])

    def test_a_restore_record_carries_the_number_of_sidecar_paths_its_oracle_found_absent(self):
        # W2 row 5: the restore's
        # verdict is the string exact_except_sidecar; its eight sidecar products (four
        # .so, four .o) are listed only in the row's oracle.
        absent = ['pyknotid/build/lib.linux-x86_64-cpython-313/pyknotid/' + name for name in (
            'cinvariants.cpython-313-x86_64-linux-gnu.so', 'simplify/coctree.cpython-313-x86_64-linux-gnu.so',
            'spacecurves/ccomplexity.cpython-313-x86_64-linux-gnu.so', 'spacecurves/chelpers.cpython-313-x86_64-linux-gnu.so')]
        absent += ['pyknotid/build/temp.linux-x86_64-cpython-313/pyknotid/' + name for name in (
            'cinvariants.o', 'simplify/coctree.o', 'spacecurves/ccomplexity.o', 'spacecurves/chelpers.o')]
        oracle = dict(passed=True, missing=absent, root_metadata_qualified=True, root_metadata_changed=False, extra=[], changed=[],
                      expected_entries=12949, actual_entries=12941, changed_attributes={}, sidecar_absent=absent,
                      unexpected_missing=[], exact=False, target_tool_count=26,
                      compared=['existence', 'type', 'mode', 'sha256', 'symlink_target', 'hardlink_relationship', 'root_metadata'],
                      not_compared=['timestamps', 'child_uid', 'child_gid', 'xattrs', 'sparse_extent_layout'])
        restore = dict(stop_tool_count=37, target_tool_count=26, point_id='seeded-owner-1-generation-25',
                       filesystem_equivalence='exact_except_sidecar', restore_ns=7362248199)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary); (directory / "registered-recovery").mkdir()
            atomic_json(directory / "registered-recovery" / "independent-recovery-oracle.json", oracle)
            manifest = dict(system='agentsfs', arm='opt', recovery=dict(status='restored_and_continued', restored=True,
                filesystem_equivalence='exact_except_sidecar', stop_tool_count=37, target_tool_count=26, restores=[restore]))
            def counts():
                return [r['sidecar_absent'] for r in trial_data(ROOT, directory, manifest)['recovery']['restores']]
            self.assertEqual(trial_data(ROOT, directory, manifest)['recovery']['restores'][0]['oracle_expected_entries'], 12949)
            (field,) = counts()
            self.assertEqual((field['value'], field['unit'], field['status']), (8, 'paths', 'ok'))
            self.assertEqual(field['artifact']['path'], 'registered-recovery/independent-recovery-oracle.json')
            self.assertNotIn('pyknotid', json.dumps(field))  # the count and its artifact, not the paths
            # A scripted row's second restore has its own file (-2); absent, or for another target: no count.
            manifest['recovery']['restores'] = [restore, dict(restore, stop_tool_count=40, target_tool_count=30)]
            first, second = counts()
            self.assertEqual((first['value'], second['status'], second['value']), (8, 'unavailable', None))
            self.assertIn('oracle absent', second['reason'])
            atomic_json(directory / "registered-recovery" / "independent-recovery-oracle-2.json", dict(oracle, target_tool_count=29))
            self.assertIn('target tool count', counts()[1]['reason'])
            atomic_json(directory / "registered-recovery" / "independent-recovery-oracle-2.json", dict(oracle, target_tool_count=30, sidecar_absent=[]))
            self.assertEqual(counts()[1]['value'], 0)

    def test_w4_summary_adds_build_and_tests_for_every_w4b_project(self):
        from reporting import w4_summary
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / 'official-score/verify-x/verifier-output.log'
            log.parent.mkdir(parents=True)
            log.write_text('W4B_RESULTS ' + json.dumps(dict(repeat=1, results={
                name + part: [1.0] for name in ('git', 'rg', 'fmt', 'zstd') for part in ('-build', '-test')})))
            row = dict(identity='w4:w4b2-build', system='nocp', arm=None, repeat=1, output=temporary, data={})
            summary = w4_summary(ROOT, [row])
        self.assertEqual({item['item']: item['median_seconds'] for item in summary['w4b'] if item['item'].endswith('-full')},
                         {'git-full': 2.0, 'rg-full': 2.0, 'fmt-full': 2.0, 'zstd-full': 2.0})

    def test_w4_summary_forms_poco_and_gives_tests_that_timed_out_a_status(self):
        # Poco joined W4b on. w4b_io lists a test command that failed or timed out and keeps its pass's time.
        # (user): from half of the passes timed out on, the item has no value, only its status; a pass where
        # a test failed ran to the end and is timed as usual, its failed cases listed.
        from reporting import w4_summary
        timeout = ['testTwo: ', '<end of output>', 'Test time = 1500.02 sec', '-' * 58, 'Test Failed.']
        # The end of ctest's log in BranchFS's row, shortened.
        failure = ['HashMapTest::testIndex: ', '', '!!!FAILURES!!!', 'Runs: 991   Failures: 1   Errors: 0', '',
                   'There was 1 failure: ', ' 1: CppUnit::TestCaller<FileChannelTest>.testFlushing', '    "flushTime > noFlushTime"',
                   '    in "/app/poco/Foundation/testsuite/src/FileChannelTest.cpp", line 197', '', '<end of output>',
                   'Test time = 593.28 sec', '-' * 58, 'Test Failed.']
        with tempfile.TemporaryDirectory() as temporary:
            rows = []
            for system, test, failed in (
                    ('nocp', [270.0, 280.0, 290.0], []),
                    ('contextfs', [1500.0, 1500.0, 1500.0], [dict(item='poco-test', index=i, returncode=8, log=timeout) for i in range(3)]),
                    ('branchfs', [300.0, 1500.0, 310.0], [dict(item='poco-test', index=1, returncode=8, log=timeout)]),
                    ('crab', [300.0, 310.0, 320.0], [dict(item='poco-test', index=i, returncode=8, log=failure) for i in (0, 2)])):
                log = Path(temporary) / system / 'official-score/verify-x/verifier-output.log'
                log.parent.mkdir(parents=True)
                log.write_text('W4B_RESULTS ' + json.dumps(dict(repeat=3, failed=failed, results={
                    'git-build': [1.0] * 3, 'git-test': [1.0] * 3, 'poco-build': [250.0] * 3, 'poco-test': test})))
                rows.append(dict(identity='w4:w4b-build', system=system, arm=None, repeat=1, output=str(log.parents[2]), data={}))
            w4b = {(r['item'], r['system']): r for r in w4_summary(ROOT, rows)['w4b']}
        self.assertEqual(w4b[('poco-full', 'nocp')]['median_seconds'], 530.0)
        self.assertNotIn('status', w4b[('poco-full', 'nocp')])
        stopped = w4b[('poco-full', 'contextfs')]
        self.assertEqual({k: stopped[k] for k in ('status', 'passes', 'timed_out_passes', 'failed_passes', 'median_seconds', 'stopped_median_seconds',
                                                  'ratio_to_nocp', 'ratio_ci95_low')},
                         dict(status='timeout', passes=3, timed_out_passes=3, failed_passes=0, median_seconds=None,
                              stopped_median_seconds=1750.0, ratio_to_nocp=None, ratio_ci95_low=None))
        self.assertEqual(w4b[('poco-test', 'contextfs')]['status'], 'timeout')
        # One of three timed out: the median, without an interval.
        partial = w4b[('poco-full', 'branchfs')]
        self.assertNotIn('status', partial)
        self.assertEqual((partial['timed_out_passes'], partial['passes'], partial['ratio_ci95_low']), (1, 3, None))
        self.assertAlmostEqual(partial['ratio_to_nocp'], 560 / 530)
        # A test that failed in under the limit is a failure, not a timeout: two of three, and still a value with its interval.
        failed = w4b[('poco-full', 'crab')]
        self.assertNotIn('status', failed)
        self.assertEqual({k: failed[k] for k in ('passes', 'timed_out_passes', 'failed_passes', 'failed_tests', 'median_seconds')},
                         dict(passes=3, timed_out_passes=0, failed_passes=2, failed_tests='FileChannelTest.testFlushing', median_seconds=560.0))
        self.assertAlmostEqual(failed['ratio_to_nocp'], 560 / 530)
        self.assertIsNotNone(failed['ratio_ci95_low'])
        for system in ('contextfs', 'branchfs', 'crab'):
            clean = w4b[('git-full', system)]
            self.assertNotIn('passes', clean)
            self.assertIsNotNone(clean['ratio_ci95_low'])
            self.assertNotIn('passes', w4b[('poco-build', system)])

    def test_w4b_test_limits_are_the_ones_w4b_io_runs_with(self):
        import importlib.util
        import reporting
        spec = importlib.util.spec_from_file_location('w4b_io_limits', ROOT / 'benchmark/w4/lib/w4b_io.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(reporting.W4B_TEST_LIMITS, {'poco-test': module.POCO_TEST_TIMEOUT})

    def test_w4_summary_keeps_the_spread_across_rows_and_the_bandwidth_with_its_sync(self):
        from reporting import w4_summary
        with tempfile.TemporaryDirectory() as temporary:
            rows = []
            # Two rows, three repeats each. The first repeat of a row is cold, so a row's median drops it.
            for index, bw in enumerate(((568, 2600, 2600), (2000, 3000, 3000))):
                log = Path(temporary) / str(index) / 'official-score/verify-x/verifier-output.log'
                log.parent.mkdir(parents=True)
                log.write_text('W4B_RESULTS ' + json.dumps(dict(repeat=3, results={
                    'fio-write-1M': [dict(seconds=1.0, bw_bytes=b, iops=1, sync_seconds=3.0) for b in bw],
                    'fio-read-1M': [dict(seconds=1.0, bw_bytes=b, iops=1) for b in bw]})))
                rows.append(dict(identity='w4:w4b2-fio', system='nocp', arm=None, repeat=index + 1, output=str(log.parents[2]), data={}))
            summary = {row['item']: row for row in w4_summary(ROOT, rows)['w4b']}
        write = summary['fio-write-1M']
        self.assertEqual((write['median_bw_bytes'], write['bw_row_min'], write['bw_row_max']), (2600, 2600, 3000))
        self.assertEqual(write['median_synced_bw_bytes'], 650.0)  # a quarter of 2600: one second of write, three of sync
        self.assertIsNone(summary['fio-read-1M']['median_synced_bw_bytes'])

    def test_w4_summary_reads_w4b_results_and_groups_w4c_steps_by_swept_value(self):
        from reporting import w4_summary
        def tool(epoch, start, blocking):
            return dict(identity=dict(recoveryEpoch=epoch), source_boundaries=dict(start=[dict(monotonic_ns=start)]),
                        call_blocking=dict(total=dict(value_ns=blocking)))
        with tempfile.TemporaryDirectory() as temporary:
            rows = []
            for index, (system, arm, seconds) in enumerate((('nocp', None, 1.0), ('agentsfs', 'base', 1.5))):
                log = Path(temporary) / str(index) / 'official-score/verify-x/verifier-output.log'
                log.parent.mkdir(parents=True)
                fio = [dict(seconds=seconds, bw_bytes=1000, iops=1), dict(seconds=seconds, bw_bytes=3000, iops=1)]
                log.write_text('build noise\nW4B_RESULTS ' + json.dumps(dict(repeat=2, results={
                    'git-status': [seconds, seconds], 'fio-write-4k': fio, 'git-build': [seconds, seconds], 'git-test': [1.0, 3.0]})))
                rows.append(dict(identity='w4:w4b-paths', system=system, arm=arm, repeat=1, output=str(log.parents[2]), data={}))
            # Tools arrive out of order; the restored epoch is not a sweep step; tree creation (None) is setup.
            tools = [tool(0, 30, 300), tool(0, 10, 100), tool(1, 40, 999), tool(0, 20, 200)]
            rows.append(dict(identity='w4:w4s-files-00', system='crab', arm=None, repeat=1, output=temporary,
                             data=dict(tool_metrics=dict(tools=tools), recovery=dict(restores=[dict(restore_ns=5)]))))
            summary = w4_summary(ROOT, rows)
            # A run that ended in an infrastructure error counts nowhere.
            log = Path(temporary) / 'failed/official-score/verify-x/verifier-output.log'
            log.parent.mkdir(parents=True)
            log.write_text('W4B_RESULTS ' + json.dumps(dict(repeat=2, results={'git-status': [9.0, 9.0]})))
            failed = dict(identity='w4:w4b-paths', system='agentsfs', arm='base', repeat=2, output=str(log.parents[2]),
                          acceptance='infrastructure_error', data=dict(recovery=dict(restores=[dict(restore_ns=7)])))
            again = w4_summary(ROOT, rows + [failed])
            # Raw data keep runs of tasks the catalog and generator dropped (w4c-files-*, w4c-size): they still report,
            # their restores included, with no sweep step read from a task directory that is gone.
            dropped = dict(identity='w4:w4c-files-10', system='crab', arm=None, repeat=1, output=temporary,
                           data=dict(tool_metrics=dict(tools=tools), recovery=dict(restores=[dict(restore_ns=9)])))
            kept = w4_summary(ROOT, rows + [dropped])
        self.assertFalse((ROOT / 'benchmark/w4/tasks/w4c-files-10').exists())
        self.assertEqual(kept['e1b'], summary['e1b'])
        self.assertEqual([(r['task'], r['restore_ns']) for r in kept['restores']], [('w4s-files-00', 5), ('w4c-files-10', 9)])
        self.assertEqual((again['w4b'], again['restores']), (summary['w4b'], summary['restores']))
        base = next(row for row in summary['w4b'] if row['system'] == 'agentsfs')
        self.assertEqual((base['ratio_to_nocp'], base['ratio_ci95_low'], base['ratio_ci95_high']), (1.5, 1.5, 1.5))
        self.assertEqual({row['item']: row['median_bw_bytes'] for row in summary['w4b'] if row['system'] == 'nocp'},
                         {'fio-write-4k': 2000, 'git-build': None, 'git-full': None, 'git-status': None, 'git-test': None})
        # git-full is build plus tests per repeat: NoCP (1+1, 1+3) -> median 3.0.
        self.assertEqual(next(row['median_seconds'] for row in summary['w4b'] if row['system'] == 'nocp' and row['item'] == 'git-full'), 3.0)
        self.assertEqual([(row['value'], row['median_blocking_ns']) for row in summary['e1b']], [(10, 250.0)])
        self.assertEqual(summary['restores'][0]['restore_ns'], 5)

    def test_checkpoints_are_aligned_to_the_tools_on_their_own_completion_clock(self):
        from reporting import checkpoint_tool_alignment
        wall = 1793300000000  # ms
        def tool(start, end, index):
            return dict(source_boundaries=dict(
                start=[dict(received_monotonic_ns=start, timestamp_ms=wall + start // 10)],
                end=[dict(received_monotonic_ns=end, timestamp_ms=wall + end // 10)]))
        tools = [tool(100, 200, 0), tool(300, 400, 1), tool(500, 600, 2)]
        ms = lambda value: (wall + value // 10) * 1000000
        inventory = [dict(checkpoint_id='a', completion_monotonic_ns=250, sampled_monotonic_ns=9000),   # BranchFS-style
                     dict(checkpoint_id='b', native_clock='Unix epoch nanoseconds (time.time_ns)',
                          native_completed_at_ns=ms(450), sampled_monotonic_ns=9000),                    # AgentSFS
                     dict(checkpoint_id='c', native_clock='native extension wall-clock epoch millis',
                          native_receipt=dict(timestamp=wall + 35), sampled_monotonic_ns=9000),           # ContextFS, tool 2 running
                     dict(checkpoint_id='d', native_receipt=dict(created_at='2026-10-29T08:00:00+00:00'),
                          sampled_monotonic_ns=9000),                                                       # CRAB
                     dict(checkpoint_id='e', sampled_monotonic_ns=9000)]
        result = checkpoint_tool_alignment(inventory, tools)
        rows = {row['checkpoint_id']: row for row in result['rows']}
        self.assertEqual([(rows[k]['tools_started'], rows[k]['tools_ended']) for k in 'abc'], [(1, 1), (2, 2), (2, 1)])
        self.assertEqual([rows[k]['basis'] for k in 'abcde'],
                         ['harness completion', 'native wall clock ns', 'native wall clock ms', 'native created_at', 'sampled'])
        self.assertEqual((rows['e']['tools_ended'], result['status']), (3, 'partial'))  # sampled only: after every tool
        self.assertEqual(checkpoint_tool_alignment(inventory[:3], tools)['status'], 'observed')
        self.assertEqual(checkpoint_tool_alignment(None, tools)['status'], 'unavailable')

    def test_a_harness_completed_tool_checkpoint_saved_inside_its_tool_is_after_that_tool(self):
        # BranchFS and DeltaFS-core save inside the tool's own window, after
        # execute returned and before Pi emits the tool's end ( W4a
        # timing 40: tool 1 runs 396.62-397.64 s by its receipts, its checkpoint
        # completes at 397.57 s). The checkpoint holds tool N's effects: after
        # tool N, like AgentSFS's, not taken while tool N runs. A one-tool row
        # (W4b) then has no initial point and its curve ends at the checkpoint
        #.
        from reporting import checkpoint_tool_alignment, initial_point, unattributed_retained
        def tool(start, end):
            return dict(source_boundaries=dict(start=[dict(received_monotonic_ns=start)],
                                               end=[dict(received_monotonic_ns=end)]))
        tools = [tool(100, 200), tool(300, 400), tool(500, 600)]
        inventory = [dict(checkpoint_id='tool-%06d' % (n + 1), completion_monotonic_ns=at, sampled_monotonic_ns=9000)
                     for n, at in enumerate((190, 395, 590))]
        result = checkpoint_tool_alignment(inventory, tools)
        self.assertEqual([(row['tools_started'], row['tools_ended']) for row in result['rows']], [(1, 1), (2, 2), (3, 3)])
        self.assertEqual(result['status'], 'observed')
        byte = lambda value: dict(status='ok', value=value, unit='bytes', reason=None)
        alignment = checkpoint_tool_alignment(inventory[:1], tools[:1])
        growth = dict(series=[dict(checkpoint_id='tool-000001', new_bytes=byte(1016856576),
                                   cumulative_bytes=byte(1016856576))])
        point = initial_point(growth, alignment, byte(1104011264), 'branchfs')
        self.assertEqual((point['checkpoint_ids'], point['initial_tree_bytes']['value']), ([], 0))
        end = unattributed_retained(growth, point, dict(total_retained_bytes=byte(2120605696)))
        self.assertEqual((end['curve_end_bytes']['value'], end['unattributed_retained_bytes']['value']),
                         (1016856576, 1103749120))
        # AgentSFS's first checkpoint freezes the upper layer the begin boundary
        # already held: the curve credits those inodes too, so the difference
        # is short by at most the begin total: 0.
        agentsfs = dict(series=[dict(checkpoint_id='g1', new_bytes=byte(1141182464), cumulative_bytes=byte(1141182464)),
                                dict(checkpoint_id='g4', new_bytes=byte(541999104), cumulative_bytes=byte(1683181568))])
        zero = dict(initial_tree_bytes=byte(0))
        end = unattributed_retained(agentsfs, zero, dict(total_retained_bytes=byte(1682980864)), byte(434176))
        self.assertEqual((end['unattributed_retained_bytes']['value'], end['unattributed_retained_bytes']['signed_value']),
                         (0, -200704))
        # Beyond the begin total, or without one, it stays signed.
        end = unattributed_retained(agentsfs, zero, dict(total_retained_bytes=byte(1682980864)), byte(100000))
        self.assertEqual(end['unattributed_retained_bytes']['value'], -200704)
        end = unattributed_retained(agentsfs, zero, dict(total_retained_bytes=byte(1682980864)))
        self.assertEqual(end['unattributed_retained_bytes']['value'], -200704)
        # DeltaFS-core's first checkpoint still holds the base it references.
        point = initial_point(dict(series=[dict(checkpoint_id='tool-000001', new_bytes=byte(2114666496),
                                                cumulative_bytes=byte(2114666496))]),
                              alignment, byte(1104011264), 'deltafs-core')
        self.assertEqual((point['checkpoint_ids'], point['initial_tree_bytes']['value']), (['tool-000001'], 1104011264))

    def test_report_retains_evaluation_identity_and_turn_budget(self):
        with tempfile.TemporaryDirectory() as temporary:
            metadata=dict(phase="readiness", campaign_id="campaign", trial_index=0, plan_sha256="a"*64)
            budget=dict(max_turns=dict(value=100,source="spec"))
            result=trial_data(ROOT,Path(temporary),dict(evaluation=metadata,budget_configuration=budget))
            self.assertEqual(result["evaluation"],metadata)
            self.assertEqual(result["budget_configuration"],budget)

    def test_readiness_and_formal_do_not_merge_report_groups(self):
        from cli import report
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            for phase in ("readiness","formal"):
                (root/phase).mkdir()
                atomic_json(root/phase/"manifest.json", dict(system="nocp",acceptance="verified",
                    evaluation=dict(phase=phase,campaign_id="example",purpose="timing")))
            result=report(root)
            self.assertEqual(len(result["groups_by_system_and_runtime_profile"]),2)
            self.assertEqual({row["evaluation_phase"] for row in result["trials"]},{"readiness","formal"})

    def test_report_groups_plain_policy_and_patch_names_without_build_identity(self):
        from cli import report
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary)
            declarations=[('patched',['repair.patch'],'a'),('patched',['repair.patch'],'b'),
                          ('patched',['different.patch'],'c'),('pinned-unmodified',[],'d')]
            for index,(policy,names,digest) in enumerate(declarations):
                run=directory/str(index);run.mkdir()
                atomic_json(run/'manifest.json',dict(system='branchfs',status='passed',source_policy=policy,patched=names,
                    method_build_identity=digest,method_build=dict(binary_sha256=digest,inputs={'secret':'private-body'})))
            result=report(directory,directory/'report')
            self.assertEqual(len(result['groups_by_system_and_runtime_profile']),3)
            self.assertEqual(sorted(row['trial_count'] for row in result['groups_by_system_and_runtime_profile']),[1,1,2])
            for row in result['trials']:
                self.assertNotIn('method_build_identity',row)
                self.assertNotIn('method_build_identity',row['data']);self.assertNotIn('method_build',row['data'])
                expected=declarations[int(Path(row['path']).name)]
                self.assertEqual((row['source_policy'],row['patched']),(expected[0],expected[1]))
            self.assertNotIn('method_build_identity',(directory/'report/trials.csv').read_text().splitlines()[0])
            self.assertEqual(json.loads((directory/'0/manifest.json').read_text())['method_build_identity'],'a')
            self.assertNotIn('private-body',str(result))

    def test_report_passes_existing_checkpoint_inventory_as_explicit_native_input(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary);path=directory/'checkpoints.json';path.write_text('{}')
            with patch('reporting.collect_tool_metrics',return_value={}) as collect:
                trial_data(ROOT,directory,{})
            self.assertIn(path,collect.call_args.args[1])

    def test_agentsfs_native_costs_include_the_saves_its_owner_left_journaled(self):
        #  an owner that did not close leaves its newer saves in
        # native/metrics.jsonl; the report reads the whole document.
        from tool_metrics import collect_tool_metrics
        with tempfile.TemporaryDirectory() as temporary:
            native = Path(temporary) / 'native'; native.mkdir()
            event = lambda generation, index: dict(generation=generation, index=index, latency_ns=5, size_stats_ns=0,
                                                   started_at_ns=1, finished_at_ns=2)
            (native / 'metrics.json').write_text(json.dumps(dict(checkpoint_events=[event(1, 1)]), indent=2) + '\n')
            costs = collect_tool_metrics(None, [native / 'metrics.json'])['native_costs']
            self.assertEqual([row['generation'] for row in costs], [1])
            (native / 'metrics.jsonl').write_text(json.dumps(dict(event(2, 2), latency_ns=6, layer_size_bytes=1,
                controller_wait_ns=0, policy_apply_ns=0, checkpoint_switch_ns=0, policy_migrated=0, policy_rejected=0,
                kernel_policy_stats={}, controller_telemetry={})) + '\n')
            costs = collect_tool_metrics(None, [native / 'metrics.json'])['native_costs']
            self.assertEqual([(row['generation'], row['save_operation']['value_ns']) for row in costs], [(1, 5), (2, 6)])

    def test_trial_role_report_preserves_metrics_and_rejects_label_only_full_coverage(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            captured = dict(schema_version=1, roles=dict(combined_host_harness=dict(
                identity=dict(pid=45,starttime_ticks=8), metrics=dict(observed_cpu_seconds=.25),
                coverage="observed process interval")), windows=[dict(phase="scorer",status="failed")],
                coverage=dict(status="full"), whole_trial_totals=dict(status="unavailable",value=None,reason="missing daemon final"))
            atomic_json(directory / "trial-resources.json", captured)
            result = trial_data(ROOT, directory, {})
            self.assertIn("trial_resources", result, "collected host roles are not consumed by report")
            row = result["trial_resources"]
            self.assertEqual(row["roles"]["combined_host_harness"]["metrics"]["observed_cpu_seconds"], .25)
            self.assertEqual(row["windows"][0]["status"], "failed")
            self.assertEqual(row["coverage"]["status"], "partial")
            self.assertIsNone(row["whole_trial_totals"]["value"])
            captured["whole_trial_totals"] = dict(status="ok",value=dict(cpu_seconds=2),unit="seconds")
            atomic_json(directory / "trial-resources.json", captured)
            result = trial_data(ROOT, directory, {})
            self.assertEqual(result["trial_resources"]["coverage"]["status"], "partial")
            captured["roles"] = {name: dict(final_counter_qualified=True, disjoint=True,
                metrics=dict(cpu_seconds=dict(status="ok", value=value, unit="seconds", reason=None)))
                for name, value in (("task", 1.5), ("combined_host_harness", .5))}
            atomic_json(directory / "trial-resources.json", captured)
            result = trial_data(ROOT, directory, {})
            self.assertEqual(result["trial_resources"]["coverage"]["status"], "full")
            self.assertEqual(result["trial_resources"]["whole_trial_totals"]["value"]["cpu_seconds"], 2)

    def test_terminal_restored_assessment_stays_on_original_execution_row(self):
        with tempfile.TemporaryDirectory() as temporary:
            context = "restored_without_continuation"
            result = trial_data(ROOT, Path(temporary), dict(
                final_assessment=dict(status="assessed", attempt=1, audit_attempt_id=1,
                                      outcome="public_complete", assessment_context=context, native_goal_id="linked-assessment-goal"),
                attempts=[dict(attempt=1, recovery_prefix=True, audit_attempt_id=1,
                    native_goal_id="original-goal", native_goal_status="complete", assessment_native_goal_id="linked-assessment-goal",
                    execution_status="budget_exhausted", assessment_context=context,
                    latestAssistantText="DO NOT EXPORT")]))
            self.assertEqual(len(result["attempts"]), 1)
            self.assertEqual(result["attempts"][0]["attempt"], 1)
            self.assertEqual(result["attempts"][0]["audit_attempt_id"], 1)
            self.assertTrue(result["attempts"][0]["recovery_prefix"])
            self.assertEqual(result["attempts"][0]["assessment_context"], context)
            self.assertEqual(result["final_assessment"]["assessment_context"], context)
            self.assertEqual(result["attempts"][0]["native_goal_id"], "original-goal")
            self.assertEqual(result["attempts"][0]["assessment_native_goal_id"], "linked-assessment-goal")
            self.assertEqual(result["final_assessment"]["native_goal_id"], "linked-assessment-goal")
            self.assertEqual(result["attempts"][0]["execution_status"], "budget_exhausted")
            self.assertNotIn("DO NOT EXPORT", json.dumps(result))

    def test_positive_final_assessment_does_not_hide_agent_execution_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = trial_data(ROOT, Path(temporary), dict(
                final_assessment=dict(status="assessed", outcome="public_complete", attempt=1, audit_attempt_id=1),
                attempts=[dict(attempt=1, execution_status="budget_exhausted", worker_error="quota exhausted")]))
            self.assertEqual(result["attempts"][0]["execution_status"], "budget_exhausted")
            self.assertEqual(result["attempts"][0]["worker_error"], "quota exhausted")
            self.assertEqual(result["final_assessment"]["outcome"], "public_complete")
            unavailable = trial_data(ROOT, Path(temporary), dict(final_assessment=dict(status="unavailable", reason="unsafe final state")))
            self.assertEqual(unavailable["final_assessment"]["reason"], "unsafe final state")

    def test_experiment_parent_counts_only_shallowest_runs_not_sealed_artifacts_or_inner_trials(self):
        from cli import report
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            records = {
                'recorded/manifest.json': dict(system='nocp', acceptance='verified', attempts=[]),
                'recorded/recorded-attempt-1/bundle/manifest.json': dict(schema_version=1, task={}, runtime={}),
                'recorded/recorded-attempt-1/bundle/auditor/manifest.json': dict(contract='auditor-evidence-provenance-v2'),
                'fixture/manifest.json': dict(system='common-controller', status='passed'),
                'fixture/trial/manifest.json': dict(system='nocp', acceptance='verified'),
                'unavailable/manifest.json': dict(system='contextfs', status='unavailable'),
                'cache/manifest.json': dict(artifact_id='runtime-artifact'),
            }
            for relative, value in records.items():
                path = directory / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                atomic_json(path, value)
            result = report(directory)
            self.assertEqual(result['trial_count'], 3)
            self.assertEqual(result['accepted'], 2)
            self.assertEqual({row['system'] for row in result['trials']}, {'nocp', 'common-controller', 'contextfs'})
            self.assertEqual({Path(row['path']).name for row in result['trials']}, {'recorded', 'fixture', 'unavailable'})
            direct = report(directory / 'fixture')
            self.assertEqual(direct['trial_count'], 1)
            self.assertEqual(direct['trials'][0]['system'], 'common-controller')

    def test_recovery_prefix_and_actual_audit_round_survive_metadata_only_projection(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            manifest = dict(attempts=[
                dict(attempt=1, recovery_prefix=True, native_total_ledger=dict(requests=2)),
                dict(attempt=2, audit_attempt_id=1, native_total_ledger=dict(requests=4),
                     audit=dict(outcome="public_complete", verdict=dict(achieved=True, feedback="DO NOT EXPORT"),
                                feedback="DO NOT EXPORT"))])
            result = trial_data(ROOT, directory, manifest)
            prefix, continuation = result["attempts"]
            self.assertEqual(prefix["attempt"], 1)
            self.assertTrue(prefix["recovery_prefix"])
            self.assertIsNone(prefix["audit_attempt_id"])
            self.assertEqual(continuation["attempt"], 2)
            self.assertEqual(continuation["audit_attempt_id"], 1)
            self.assertIsNone(continuation["recovery_prefix"])
            self.assertEqual(continuation["native_total_ledger"]["requests"], 4)
            self.assertNotIn("DO NOT EXPORT", json.dumps(result))

    def test_native_runc_intervals_retain_units_and_failed_quiescence_without_docker_labels(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            native = directory / "native"
            native.mkdir()
            captured = dict(scope="actual native runc task cgroup", segments=[dict(index=1)],
                restore_intervals=[dict(qualified=False, reason="counter reset")],
                task_observed_interval=dict(qualified=False, metrics=dict(cpu_seconds=
                    dict(status="unavailable", value=None, unit="seconds", reason="unproven drain"))),
                final_quiescence=dict(qualified=False, reason="active tool"),
                whole_trial_totals=dict(status="unavailable", value=None, reason="not all domains measured"))
            atomic_json(native / "task-resources.json", captured)
            row = trial_data(ROOT, directory, {})["resources"][0]
            self.assertEqual(row["actual_scoped_metrics"], captured)
            self.assertFalse(row["native_task_observed_interval"]["qualified"])
            self.assertEqual(row["native_restore_intervals"], captured["restore_intervals"])
            self.assertIsNone(row["native_task_observed_interval"]["metrics"]["cpu_seconds"]["value"])
            self.assertEqual(row["original_metric_projection"]["status"], "unavailable")
            self.assertNotIn("owned_lifetime_qualified", row)

    def test_owned_lifetime_units_survive_while_missing_delta_and_other_domains_stay_unavailable(self):
        def metric(value, unit):
            return dict(status="ok", value=value, unit=unit, reason=None)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            container = directory / "container-0"
            container.mkdir()
            record = dict(completion="final_sample_preserved", reason=None,
                          cpu_seconds=metric(6.16759, "seconds"), memory_peak_bytes=metric(251830272, "bytes"))
            owned = dict(cpu_seconds=metric(6.16759, "seconds"), memory_peak_bytes=metric(251830272, "bytes"),
                         containers={"actual-docker-id": record})
            raw = dict(scopes=dict(combined=dict(owned_container_lifetime=owned,
                cgroup_cpu_seconds=dict(status="unavailable", value=None, unit="seconds", reason="domain did not exist at begin"),
                sampled_peak_process_rss_bytes=metric(123456, "bytes"))))
            atomic_json(container / "task-resources.json", dict(metrics=raw,
                whole_trial_totals=dict(status="unavailable", value=None, reason="controller not measured")))
            atomic_json(directory / "official-score.json", dict(status="scored", reward=1, private_body="DO NOT EXPORT"))
            manifest = dict(native_total_ledger=dict(requests=5, tokens=60), external_output_budget=dict(issued_requests=7),
                auditor_output_budget=dict(issued_requests=2, charged_budget_output_tokens=10),
                attempts=[dict(attempt=1, audit=dict(outcome="continue", feedback="DO NOT EXPORT"))])
            result = trial_data(ROOT, directory, manifest)
            projection = result["resources"][0]["original_metric_projection"]
            self.assertEqual(projection["combined.owned_lifetime_cpu_seconds"]["value"], 6.16759)
            self.assertEqual(projection["combined.owned_lifetime_memory_peak_bytes"]["value"], 251830272)
            self.assertEqual(projection["combined.sampled_peak_rss_bytes"]["value"], 123456)
            self.assertIsNone(projection["combined.cgroup_cpu_seconds"]["value"])
            self.assertEqual(result["external_output_budget"]["issued_requests"], 7)
            self.assertEqual(result["auditor_output_budget"]["issued_requests"], 2)
            self.assertEqual(result["auditor_output_budget"]["charged_budget_output_tokens"], 10)
            self.assertEqual(result["official_score"]["reward"], 1)
            self.assertIsNone(result["storage"]["value"])
            self.assertNotIn("DO NOT EXPORT", json.dumps(result))



class W4mReportTests(unittest.TestCase):
    """W4m: a run's values from its W4M_RESULTS line and the route check of its sidecar path."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    @staticmethod
    def results():
        mib = 1 << 20

        def dpmd(path, number, seq_ns, ok=True):
            phases = dict(seq_write=dict(ns=seq_ns), fsync=dict(ns=seq_ns // 2), sync=dict(ns=seq_ns // 2), rand_write=dict(ns=2 * seq_ns),
                          seq_read=dict(ns=seq_ns // 2), rand_read=dict(ns=seq_ns))
            engine = 'make' if path == 'build' else 'io'
            result = dict(engine=engine, path=path, bytes=32 * mib, phases=phases, samples_ns=dict(create=[1000 * number, 3000], stat=[10], unlink=[20]))
            return dict(op='dpmd', path=path, size='4k', results=[result], ok=ok, **{'pass': number})
        steps = [dict(op='setup', path=None, size=None, ok=True, results=[dict(engine='io', path='data'), dict(engine='make', path='build')])]
        steps += [dpmd('data', n, ns) for n, ns in ((1, 32 * mib), (2, 16 * mib), (3, 8 * mib))]
        steps += [dpmd('data', 4, 1, ok=False)]    # a failed step counts nowhere
        steps += [dict(op='overwrite', path='build', size='1m', ok=True, results=[dict(engine='make', path='build', samples_ns=dict(overwrite=v))],
                       **{'pass': n}) for n, v in ((1, [1000, 2000, 9000]), (2, [4000]), (3, []))]
        return dict(schema='w4m-v1', complete=False, steps=steps)

    def test_a_run_has_each_pass_and_the_median_of_its_passes_or_of_its_pooled_samples(self):
        from reporting import w4m_run
        row = dict(evaluation_campaign_id='w4m', index=3, output='/x/3', identity='w4:w4m-paths', system='nocp', arm=None, repeat=2, data={})
        run = w4m_run(row, self.results(), self.directory)
        items = {(i['item'], i['path'], i['size']): i for i in run['items']}
        # 32 MiB over 32, 16 and 8 Mi nanoseconds: 1000, 2000 and 4000 MB/s (1e6 B), so the run's value is 2000.
        self.assertEqual(items['seq_write', 'data', '4k']['passes'], [1000.0, 2000.0, 4000.0])
        self.assertEqual((items['seq_write', 'data', '4k']['value'], items['seq_write', 'data', '4k']['unit']), (2000.0, 'MB/s'))
        # Write + sync is the write, its fsync and sync(2): twice the write's time here; fsync and sync stand alone in ms.
        self.assertEqual(items['write_sync', 'data', '4k']['value'], 1000.0)
        self.assertEqual((items['sync', 'data', '4k']['passes'], items['sync', 'data', '4k']['unit']), ([16 * 1.048576, 8 * 1.048576, 4 * 1.048576], 'ms'))
        self.assertEqual(items['fsync', 'data', '4k']['value'], 8 * 1.048576)
        # Per-file times pool the samples of all passes: 1, 2, 9 and 4 us -> median 3 us; each pass's median beside it.
        self.assertEqual((items['overwrite', 'build', '1m']['value'], items['overwrite', 'build', '1m']['unit']), (3.0, 'µs'))
        self.assertEqual(items['overwrite', 'build', '1m']['passes'], [2.0, 4.0, None])
        self.assertEqual((items['create', 'data', '4k']['value'], items['create', 'data', '4k']['passes']), (3.0, [2.0, 2.5, 3.0]))
        self.assertEqual((run['steps'], run['complete'], run['routes'], run['repeat']), (7, False, None, 2))

    def test_an_update_run_pools_its_samples_per_path_and_size_like_overwrite(self):
        #  the in-place update task's per-file times, by path and size (32 and 256 MiB too).
        from reporting import w4m_run
        steps = [dict(op='setup', path=None, size=None, ok=True, results=[dict(engine='io', path='data'), dict(engine='make', path='build')])]
        steps += [dict(op='update', path=path, size='256m', ok=True, results=[dict(engine='make' if path == 'build' else 'io', path=path,
                                                                                  samples_ns=dict(update=v))], **{'pass': n})
                  for path, n, v in (('data', 1, [100000, 300000]), ('data', 2, [200000, 400000]), ('build', 1, [5000, 7000]))]
        row = dict(evaluation_campaign_id='w4m-update', index=1, output='/x/1', identity='w4:w4m-update', system='nocp', arm=None, repeat=1, data={})
        run = w4m_run(row, dict(schema='w4m-v1', complete=True, steps=steps), self.directory)
        items = {(i['item'], i['path'], i['size']): i for i in run['items']}
        self.assertEqual((items['update', 'data', '256m']['value'], items['update', 'data', '256m']['passes'], items['update', 'data', '256m']['unit']),
                         (250.0, [200.0, 300.0], 'µs'))
        self.assertEqual((items['update', 'build', '256m']['value'], items['update', 'build', '256m']['samples']), (6.0, 2))
        self.assertEqual((run['steps'], run['complete']), (4, True))

    def agentsfs(self, arm='base', calls=4, generations=None, journal=True, receipts=None, events=None):
        """An AgentSFS W4m row and its controller files: one generation after each call."""
        routes = [dict(path='build', operation='add', owner='sidecar', scope='subtree', request_id='r1'),
                  dict(path='.agentsfs-tmp', operation='pin', owner='upper', scope='subtree', request_id='r0')]
        generations = generations or {g: routes for g in range(1, calls + 1)}
        controller = self.directory / 'native/controller'
        (controller / 'generations').mkdir(parents=True, exist_ok=True)
        for g, found in generations.items():
            (controller / 'generations' / ('%d.json' % g)).write_text(json.dumps(dict(generation=g, committed_routes=found)))
        if journal:
            events = events or {}
            lines = [dict(event='checkpoint-ack', generation=0)]
            for n in range(1, calls + 1):
                lines += [dict(dict(event='evidence-decision', call_id='c%d' % n, admission_disabled=False, tainted=[]), **events.get(n, {})),
                          dict(event='checkpoint-ack', generation=n)]
            (controller / 'controller.journal').write_text(''.join(json.dumps(line) + '\n' for line in lines))
        receipts = receipts or {g: (1 if g == 1 else 0, 2) for g in range(1, calls + 1)}
        tools = [dict(native_call_id='c%d' % n, identity=dict(recoveryEpoch=0), source_boundaries=dict(start=[dict(monotonic_ns=n)]))
                 for n in reversed(range(1, calls + 1))]
        storage = dict(checkpoint_tools=dict(rows=[dict(checkpoint_id=g, tools_ended=g) for g in receipts]),
                       checkpoint_inventory=[dict(checkpoint_id=g, native_receipt=dict(policy_migrated=moved, kernel_policy_stats=dict(nr_rules=rules)))
                                             for g, (moved, rules) in receipts.items()])
        return dict(system='agentsfs', arm=arm, data=dict(tool_metrics=dict(tools=tools), storage=storage))

    def test_the_sidecar_path_passes_when_build_is_one_subtree_add_from_the_first_call_on(self):
        from reporting import w4m_routes
        self.assertEqual(w4m_routes(self.agentsfs(), self.directory, 'build'), dict(verified=True, basis='controller', path='build', reason=None))

    def test_the_route_check_fails_on_each_of_its_conditions(self):
        from reporting import w4m_routes
        add = dict(path='build', operation='add', scope='subtree')
        pin = dict(path='build/h4k/o/f000', operation='pin', scope='file')
        cases = (
            (dict(generations={1: [], 2: [add], 3: [add], 4: [add]}), 'the generation after call 1 holds no subtree ADD of build alone'),
            (dict(generations={1: [add], 2: [add], 3: [add, pin], 4: [add]}), 'generation 3 (after call 3) changed the routes on build'),
            (dict(generations={1: [add], 2: [add], 3: [add]}), 'generation 4 (after call 4) has no manifest'),
            (dict(events={3: dict(tainted=[dict(path='build/h4k/r/f001')])}), 'call 3: build tainted'),
            (dict(events={4: dict(admission_disabled=True)}), 'call 4: admission disabled'),
            (dict(journal=False, receipts={1: (1, 2), 2: (3, 2), 3: (0, 2), 4: (0, 2)}), 'the checkpoint after call 2 moved objects'),
            (dict(journal=False, receipts={1: (1, 2), 2: (0, 2), 3: (0, 2), 4: (0, 3)}), 'the kernel rule count changed after call 2: [2, 3]'))
        for options, reason in cases:
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as temporary:
                self.directory = Path(temporary)
                result = w4m_routes(self.agentsfs(**options), self.directory, 'build')
                self.assertFalse(result['verified'])
                self.assertIn(reason, result['reason'])
        # A tainted path outside build/ does not count, and with the journal the receipts are not read: a later harness PIN
        # changes the rule count without touching build/.
        result = w4m_routes(self.agentsfs(events={2: dict(tainted=[dict(path='data/h4k/o/f000'), dict(path='buildx')])},
                                          receipts={1: (1, 1), 2: (0, 2), 3: (0, 2), 4: (0, 2)}), self.directory, 'build')
        self.assertTrue(result['verified'], result)

    def test_without_the_journal_the_receipts_decide_and_other_arms_need_no_add_route(self):
        from reporting import w4m_routes
        self.assertEqual(w4m_routes(self.agentsfs(journal=False), self.directory, 'build')['basis'], 'receipts')
        self.assertTrue(w4m_routes(self.agentsfs(journal=False), self.directory, 'build')['verified'])
        # As in the pilot's base row: call 1's checkpoint has one rule and the later ones two (the ADD and the harness PIN
        # settle there); the rule count is compared from the checkpoint after call 2 on.
        pilot = self.agentsfs(journal=False, receipts={1: (1, 1), 2: (0, 2), 3: (0, 2), 4: (0, 2)})
        self.assertEqual(w4m_routes(pilot, self.directory, 'build'), dict(verified=True, basis='receipts', path='build', reason=None))
        with tempfile.TemporaryDirectory() as temporary:
            self.directory = Path(temporary)
            result = w4m_routes(self.agentsfs(journal=False, receipts={1: (0, 1), 2: (0, 1)}, calls=2), self.directory, 'build')
            self.assertEqual((result['verified'], result['reason']), (False, 'the checkpoint after call 1 moved no object'))
        observe = self.agentsfs(arm='observe')    # its generations hold the ADD of the fixture
        self.assertEqual(w4m_routes(observe, self.directory, 'build')['reason'], 'generation 1 holds an ADD route')
        with tempfile.TemporaryDirectory() as temporary:
            self.directory = Path(temporary)
            persistent = self.agentsfs(arm='persistent', generations={1: [dict(path='.agentsfs-tmp', operation='pin', scope='subtree')]})
            self.assertTrue(w4m_routes(persistent, self.directory, 'build')['verified'])
        self.assertEqual(w4m_routes(self.agentsfs(), self.directory, None)['reason'], 'no successful step of the make-loaded engine')

    def test_the_summary_keeps_a_record_per_run_from_the_scored_verification(self):
        import os
        from reporting import w4_summary
        row = dict(self.agentsfs(calls=1), identity='w4:w4m-paths', repeat=1, output=str(self.directory), evaluation_campaign_id='w4m', index=0)
        # mkdtemp names verifications at random: the official score's run_dir names the one that counted, else the newest log.
        for name, complete, written in (('verify-zz', False, 1), ('verify-aa', True, 2)):
            log = self.directory / 'official-score' / name / 'verifier-output.log'
            log.parent.mkdir(parents=True)
            log.write_text('noise\nW4M_RESULTS ' + json.dumps(dict(self.results(), complete=complete)) + '\n')
            os.utime(log, ns=(written * 10**18, written * 10**18))
        runs = w4_summary(ROOT, [row, dict(row, acceptance='infrastructure_error')])['w4m']
        self.assertEqual(len(runs), 1)
        self.assertEqual((runs[0]['complete'], runs[0]['output'], runs[0]['routes']['path'], runs[0]['error']), (True, str(self.directory), 'build', None))
        scored = dict(row, data=dict(row['data'], official_score=dict(run_dir='/host/out/official-score/verify-zz')))
        self.assertFalse(w4_summary(ROOT, [scored])['w4m'][0]['complete'])

    def test_a_synchronous_gate_counts_for_the_call_it_followed_by_receipt_order(self):
        from reporting import w4m_gate_opens

        def gate(received, duration):
            native = dict(type='event', event='agentsfs.inference.gate.open', clockDomain='agentsfs-bridge-hrtime:x',
                          startedMonotonicNs=str(1000), completedMonotonicNs=str(1000 + duration))
            return dict(event='agentsfs-worker', monotonic_ns=received, raw=dict(event='pi-worker', monotonic_ns=received - 5, native=native))
        # Three calls received at 100-110, 200-210, 300-310. As in the pilot (49 calls, 51 gates): a gate before call 1, one
        # after each call, and one more after the session's first end (a second prompt); a frame of another kind between.
        tools = [dict(identity=dict(recoveryEpoch=0), native_call_id='c%d' % n,
                      source_boundaries=dict(start=[dict(monotonic_ns=n, received_monotonic_ns=100 * n)],
                                             end=[dict(monotonic_ns=n, received_monotonic_ns=100 * n + 10)])) for n in (1, 2, 3)]
        events = [gate(50, 1), gate(150, 1100), dict(event='agentsfs-worker', monotonic_ns=160, raw=dict(event='pi-worker', native=dict(event='sdk'))),
                  gate(250, 1200), gate(350, 1300), gate(400, 7)]
        (self.directory / 'events.jsonl').write_text(''.join(json.dumps(e) + '\n' for e in events) + '{"truncated agentsfs.inference.gate.open\n')
        row = dict(system='agentsfs', arm='base', data=dict(tool_metrics=dict(tools=tools)))
        self.assertEqual(w4m_gate_opens(row, self.directory), {'1': 1100, '2': 1200, '3': 1300})
        self.assertIsNone(w4m_gate_opens(row, self.directory / 'missing'))

    def test_a_truncated_line_or_file_is_a_failure_of_its_run_and_the_report_goes_on(self):
        from reporting import w4_summary, w4m_routes
        row = dict(self.agentsfs(calls=2), identity='w4:w4m-paths', repeat=1, output=str(self.directory), evaluation_campaign_id='w4m', index=0)
        log = self.directory / 'official-score/verify-x/verifier-output.log'
        log.parent.mkdir(parents=True)
        log.write_text('W4M_RESULTS {"schema":"w4m-v1","steps":[{"op":"dpmd","ok":tr\n')
        run, = w4_summary(ROOT, [row])['w4m']
        self.assertEqual((run['error'], run['items'], run['complete'], run['routes']['verified']), ('W4M_RESULTS unreadable: JSONDecodeError', [], False, False))
        journal = self.directory / 'native/controller/controller.journal'
        journal.write_text(journal.read_text() + '{"event": "evidence-dec')
        (self.directory / 'native/controller/generations/2.json').write_text('{"generation": 2, "committed_rou')
        result = w4m_routes(row, self.directory, 'build')
        self.assertFalse(result['verified'])
        self.assertIn('generation 2 has an unreadable manifest', result['reason'])
        self.assertIn('controller journal line 6 is unreadable', result['reason'])


class PerRunStorageReportTests(unittest.TestCase):
    def test_same_run_metrics_identity_and_qualifications_reach_report_and_csv(self):
        from cli import report
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary);run=directory/'run';run.mkdir()
            def measured(value,basis='inode_allocation',unit='bytes'):
                return dict(status='ok',value=value,unit=unit,reason=None,basis=basis,scope='one run')
            pair=dict(total_retained_bytes=measured(8192),current_state_only_bytes=measured(4096,'current_view_reported_inode_allocation'),
                checkpoint_overhead_bytes=measured(4096),storage_amplification=measured(2,unit='ratio'),
                comparison_kind='retained-vs-current-view-reference',accounting_revision='storage-direct-v3',
                state_scope={'retained':'owned backing','current':'current effective view'},qualifications={'exact_physical':False})
            atomic_json(run/'manifest.json',dict(system='agentsfs',arm='opt',acceptance='budget_exhausted'))
            atomic_json(run/'storage-metrics.json',dict(initial={'per_run':pair},final={'per_run':pair,
                'purpose_groups':{'task_state.project':{'current':{'logical_content_bytes':measured(12)}}},
                'native_domains':{'components':{'e_process':measured(4096)}}},harness_records={'included_in_native_totals':False},
                identity={'run_id':'one','arm':'opt'},checkpoint_inventory=[{'checkpoint_id':'cp-7'}],per_run_growth={}))
            data=trial_data(ROOT,run,{})
            self.assertEqual(data['storage']['final']['current_state_only_bytes']['basis'],'current_view_reported_inode_allocation')
            self.assertEqual(data['storage']['checkpoint_inventory'][0]['checkpoint_id'],'cp-7')
            result=report(directory,directory/'report')
            self.assertEqual(result['trials'][0]['storage_total_retained_bytes'],8192)
            self.assertEqual(result['trials'][0]['storage_amplification'],2)
            self.assertEqual(result['trials'][0]['storage_checkpoint_overhead_bytes'],4096)
            self.assertEqual(result['trials'][0]['storage_comparison_kind'],'retained-vs-current-view-reference')
            self.assertEqual(result['trials'][0]['storage_accounting_revision'],'storage-direct-v3')
            self.assertEqual(data['storage']['purpose_groups']['final']['task_state.project']['current']['logical_content_bytes']['value'],12)
            self.assertEqual(data['storage']['native_domains']['final']['components']['e_process']['value'],4096)
            self.assertEqual(result['groups_by_system_and_runtime_profile'][0]['storage_state_scope'],pair['state_scope'])
            self.assertIn('storage_comparison_kind',(directory/'report/trials.csv').read_text())
            self.assertIn('storage_current_state_only_bytes',(directory/'report/trials.csv').read_text())
            # Historical materialized results retain their own denominator and
            # cannot enter the direct-view population even with identical runs.
            old=directory/'old';old.mkdir()
            atomic_json(old/'manifest.json',dict(system='agentsfs',arm='opt',acceptance='budget_exhausted'))
            historical=dict(pair,comparison_kind='retained-vs-materialized-current',accounting_revision='storage-domains-v2')
            atomic_json(old/'storage-metrics.json',dict(initial={'per_run':historical},final={'per_run':historical}))
            mixed=report(directory,directory/'mixed-report')
            self.assertEqual(len(mixed['groups_by_system_and_runtime_profile']),2)
            self.assertEqual({row['storage_accounting_revision'] for row in mixed['trials']},{'storage-domains-v2','storage-direct-v3'})
            from task_preparation import component
            projected=component('pi_original_metric_report',ROOT/'benchmark/harness/live/report.py').storage_metrics(dict(initial={'per_run':pair},final={'per_run':pair}))
            ratio=projected['final.per_run.storage_amplification']
            self.assertEqual(ratio['value'],2)
            self.assertEqual(ratio['comparison_kind'],'retained-vs-current-view-reference')
            self.assertEqual(ratio['accounting_revision'],'storage-direct-v3')


if __name__ == '__main__':
    unittest.main()


class ToolTimingReportTests(unittest.TestCase):
    def test_existing_report_path_exposes_source_tool_timing_and_complete_phase_envelope(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary)
            identity=dict(runId='run',trialId='trial',attemptId=1,recoveryEpoch=0,controlEpoch=1)
            events=[dict(event='sdk',identity=identity,clockDomain='worker',monotonicNs=str(at),
                native=dict(type=kind,toolCallId='one',toolName='read',**data)) for at,kind,data in
                ((10,'tool_execution_start',{'args':{'path':'private'}}),(20,'tool_execution_end',{'isError':False,'result':{'content':[]}}))]
            (directory/'events.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in events))
            atomic_json(directory/'trial-resources.json',dict(roles={},windows=[
                dict(phase='prepare',begin_monotonic_ns=100,end_monotonic_ns=110,status='completed'),
                dict(phase='run',begin_monotonic_ns=120,end_monotonic_ns=150,status='failed'),
                dict(phase='post_run_storage_collection',begin_monotonic_ns=155,end_monotonic_ns=160,status='completed'),
                dict(phase='scorer',begin_monotonic_ns=200,end_monotonic_ns=500,status='failed'),
                dict(phase='cleanup',begin_monotonic_ns=600,end_monotonic_ns=650,status='completed')]))
            metrics=trial_data(ROOT,directory,{})['tool_metrics']
            self.assertEqual(metrics['tools'][0]['durations']['visible']['value_ns'],10)
            self.assertEqual(metrics['timing']['e2e']['value_ns'],550)
            self.assertEqual([(r['phase'],r['duration']['value_ns']) for r in metrics['timing']['phases']],
                [('prepare',10),('run',30),('post_run_storage_collection',5),('scorer',300),('cleanup',50)])
            self.assertNotIn('private',json.dumps(metrics))
            self.assertEqual(metrics['saves'],[])
            self.assertFalse((directory/'tool-metrics.json').exists(),'report projection must remain read only')
            from cli import report
            atomic_json(directory/'manifest.json',dict(system='nocp',acceptance='budget_exhausted'))
            report(directory,directory/'report')
            saved=json.loads((directory/'report/report.json').read_text())['trials'][0]['data']['tool_metrics']
            self.assertEqual(saved['tools'][0]['durations']['visible']['value_ns'],10)
            self.assertEqual(saved['timing']['e2e']['value_ns'],550)

    def test_calls_naming_the_harness_python_or_running_python_are_counted_without_their_text(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary)
            identity=dict(runId='r',trialId='t',attemptId=1,recoveryEpoch=0,controlEpoch=0)
            commands=('ls /opt','/opt/agentsfs-pi/control-python/bin/python3.12 -c 1','python3 decode.py','make -j8')
            events=[dict(event='sdk',identity=identity,clockDomain='worker',monotonicNs=str(10*index+offset),
                native=dict(type=kind,toolCallId=str(index),toolName='bash',**data))
                for index,command in enumerate(commands) for offset,kind,data in
                ((1,'tool_execution_start',{'args':{'command':command}}),(2,'tool_execution_end',{'isError':False,'result':{}}))]
            (directory/'events.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in events))
            tools=trial_data(ROOT,directory,{})['tool_metrics']['tools']
            flags=sorted((tool['tool_call_id'],tool['harness_python']['path_reference'],tool['harness_python']['python_invocation']) for tool in tools)
            self.assertEqual(flags,[('0',False,False),('1',True,True),('2',False,True),('3',False,False)])
            self.assertNotIn('decode.py',json.dumps(tools))

    def test_host_cpu_frequency_is_weighted_by_vcpu_busy_ticks(self):
        from reporting import host_cpu_summary
        with tempfile.TemporaryDirectory() as temporary:
            directory,run=Path(temporary)/'row',Path(temporary)/'run'
            (run/'results').mkdir(parents=True);directory.mkdir()
            self.assertEqual(host_cpu_summary(directory),dict(host_cpu_mhz=None,host_cpu_mhz_p10=None,host_load1_median=None,
                host_cpu_governor=None,host_cpu_boost=None,host_cpu_scaling_min_mhz=None,host_cpu_scaling_max_mhz=None))
            (directory/'vm-lifecycle.json').write_text(json.dumps(dict(run_dir=str(run))))
            samples=[dict(clk_tck=100,interval_s=2),
                     dict(t=0,khz=[1000000,3000000],vcpu=[[0,0],[1,0]],load1=2.0),
                     dict(t=1,khz=[1000000,3000000],vcpu=[[0,10],[1,0]],load1=4.0),
                     dict(t=2,khz=[1000000,3000000],vcpu=[[1,40],[1,30]],load1=6.0)]
            (run/'results/host-cpu.jsonl').write_text(''.join(json.dumps(s)+'\n' for s in samples))
            # 10 ticks at 1000 MHz, then 60 at 3000 MHz; an idle vCPU's last CPU does not count.
            unrecorded=dict(host_cpu_governor=None,host_cpu_boost=None,host_cpu_scaling_min_mhz=None,host_cpu_scaling_max_mhz=None)
            self.assertEqual(host_cpu_summary(directory),dict(host_cpu_mhz=2714,host_cpu_mhz_p10=1200,host_load1_median=4.0,**unrecorded))
            # The header's cpufreq state reaches the row; an older header has CPU 0's governor.
            samples[0]=dict(clk_tck=100,interval_s=2,governor='powersave',cpufreq=dict(governors=['performance'],boost=False,
                            scaling_min_khz=[800000,1200000],scaling_max_khz=[3000000,3900000]))
            (run/'results/host-cpu.jsonl').write_text(''.join(json.dumps(s)+'\n' for s in samples))
            self.assertEqual(host_cpu_summary(directory),dict(host_cpu_mhz=2714,host_cpu_mhz_p10=1200,host_load1_median=4.0,
                host_cpu_governor='performance',host_cpu_boost=False,host_cpu_scaling_min_mhz=800,host_cpu_scaling_max_mhz=3900))
            samples[0]=dict(clk_tck=100,interval_s=2,governor='powersave')
            (run/'results/host-cpu.jsonl').write_text(''.join(json.dumps(s)+'\n' for s in samples))
            self.assertEqual(host_cpu_summary(directory)['host_cpu_governor'],'powersave')

    def test_missing_events_remain_unavailable_without_zero_or_invented_e2e(self):
        with tempfile.TemporaryDirectory() as temporary:
            metrics=trial_data(ROOT,Path(temporary),{})['tool_metrics']
            self.assertEqual(metrics['status'],'partial')
            self.assertIsNone(metrics['timing']['e2e']['value_ns'])
            self.assertEqual(metrics['quality']['source_errors'][0]['reason'],'FileNotFoundError')

    def test_failed_sdk_bash_argument_validation_preserves_report_and_unknown_label(self):
        for invalid in (123,None,[],{'nested':'value'}):
            with self.subTest(command=invalid),tempfile.TemporaryDirectory() as temporary:
                directory=Path(temporary)
                identity=dict(runId='r',trialId='t',attemptId=1,recoveryEpoch=0,controlEpoch=0)
                rows=[dict(event='sdk',identity=identity,clockDomain='worker',monotonicNs=str(at),
                    native=dict(type=kind,toolCallId='bad-args',toolName='bash',**data)) for at,kind,data in (
                        (10,'tool_execution_start',{'args':{'command':invalid}}),
                        (40,'tool_execution_end',{'isError':True,'result':{'content':[]}}))]
                (directory/'events.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
                result=trial_data(ROOT,directory,{'official_score':{'status':'completed','reward':.375}})
                tool=result['tool_metrics']['tools'][0]
                self.assertEqual(tool['passive_label'],'unknown')
                self.assertFalse(tool['success'])
                self.assertEqual(tool['durations']['visible']['value_ns'],30)
                self.assertEqual(result['official_score']['reward'],.375)


class RollbackSpanTests(unittest.TestCase):
    """What a restore crossed: one source and rule for every method."""
    WALL = 1793400000000  # guest wall clock, ms

    def restore_record(self, system, script, after, stop, target, drawn):
        """Write a row in the event shapes of real W2 rows and return trial_data's restore record.

        AgentSFS and ContextFS frames are relayed in agentsfs-worker records,
        CRAB's in crab-worker records naming the host epoch at receipt (
        w2g rows 10, 11, 3). script holds the steps before the stop in worker
        order: 'q' issues a model request, a tool name runs that tool in the
        reply to the last request, 'stop' is the request the gate holds. after
        holds the steps after the restore. Each method checkpoints the way it
        does: AgentSFS after a mutating tool, ContextFS before and after each
        task tool (its restore first saves a before-tree-restore point), CRAB
        in each request window (its restore runs on a restore-started receipt).
        """
        from datetime import datetime, timezone
        records, inventory, state = [], [], dict(t=0, seq=0, request=0, tool=0, gen=0, ckpt=0, gate=0, epoch=0)
        points, windows = {}, {}  # task tool count -> the method's point after it; CRAB: its request window
        tasks = ('read', 'write', 'edit', 'bash')

        def host(event, **fields):
            state['seq'] += 1
            identity = dict(runId='run', trialId='trial', attemptId=1 + state['epoch'], recoveryEpoch=state['epoch'],
                            controlEpoch=1 + 3 * state['epoch'])
            records.append(dict(schema_version=1, event=event, sequence=state['seq'], identity=identity,
                                timestamp_ns=(self.WALL + state['t']) * 1000000 + 500, monotonic_ns=state['t'] * 1000000 + 500,
                                **fields))

        def worker(event, epoch=None, worker_ms=None, **fields):
            epoch = state['epoch'] if epoch is None else epoch
            # A relaunched AgentSFS worker has a clock of its own; ContextFS keeps
            # its worker; a restored CRAB process resumes the clock of its dump.
            domain = 'pi-worker-hrtime:' + ('second' if system == 'agentsfs' and state['epoch'] else 'first')
            at = state['t'] if worker_ms is None else worker_ms
            if system == 'crab' and state['epoch'] and worker_ms is None:
                at = state['dump'] + state['t'] - state['restored']
            identity = dict(runId='run', trialId='trial', attemptId=1 + epoch, recoveryEpoch=epoch, controlEpoch=1 + 3 * epoch)
            frame = dict(type='event', clockDomain=domain, event=event, seq=state['seq'], timestampMs=self.WALL + state['t'],
                         monotonicNs=str(at * 1000000), identity=identity, **fields)
            relay = dict(event='pi-worker', sequence=state['seq'], identity=identity, native=frame,
                         timestamp_ns=(self.WALL + state['t']) * 1000000, monotonic_ns=at * 1000000)
            host('crab-worker' if system == 'crab' else 'agentsfs-worker', recovery_epoch=state['epoch'], raw=relay)

        def point(kind, ms, trigger=None):
            if system == 'agentsfs':
                state['gen'] += 1
                inventory.append(dict(checkpoint_id=state['gen'], native_clock='Unix epoch nanoseconds (time.time_ns)',
                                      native_completed_at_ns=(self.WALL + ms) * 1000000, sampled_monotonic_ns=10 ** 12))
                return 'seeded-owner-1-generation-%d' % state['gen']
            state['ckpt'] += 1
            identifier = '%s-%d' % (kind, state['ckpt'])
            if system == 'crab':
                created = datetime.fromtimestamp((self.WALL + ms) / 1000, timezone.utc).isoformat()
                inventory.append(dict(checkpoint_id=identifier, native_receipt=dict(created_at=created), sampled_monotonic_ns=10 ** 12))
            else:
                inventory.append(dict(checkpoint_id=identifier, native_clock='native extension wall-clock epoch millis',
                                      native_receipt=dict(timestamp=self.WALL + ms, trigger=trigger or kind), sampled_monotonic_ns=10 ** 12))
            return identifier

        last_request = None
        for epoch, steps in ((0, script), (1, after)):
            if epoch:
                state['t'] += 1000
                if system == 'contextfs':
                    point('before-tree-restore', state['t'])  # saved by the restore itself, after the stop
                state['epoch'], state['restored'] = 1, state['t'] + 100
                state['dump'] = windows[target][1] if system == 'crab' else None
                if system == 'crab':
                    host('restore-started', scope='filesystem+process')
                    state['t'] += 100
                    # The restored process ends the request its checkpoint captured once
                    # more, under that request's identity, on its restored clock.
                    worker('provider.end', epoch=0, worker_ms=state['dump'] + 5, requestId=windows[target][0])
                state['t'] += 100
            for step in steps:
                state['t'] += 100
                if step in ('q', 'stop'):
                    state['request'] += 1
                    last_request = 'r:%d' % state['request']
                    worker('provider.request', requestId=last_request)
                    count = state['tool']
                    if system == 'crab':
                        identifier = point('ckpt', state['t'] + 20)  # its request-window checkpoint
                        if epoch == 0 and count not in points:
                            points[count], windows[count] = identifier, (last_request, state['t'] + 20)
                    state['t'] += 50
                    if step == 'stop':
                        host('pi-gate-boundary', receipt=dict(stop_tool_count=count), upstream_sent=False)
                    else:
                        state['gate'] += 1
                        host('pi-gate-request', call_id='transport-%08d' % state['gate'], received_monotonic_ns=state['t'] * 1000000)
                    worker('provider.end', requestId=last_request)
                    continue
                call = 'call-%d-%s' % (state['request'], step) + '-%d' % state['t']
                worker('tool.admitted', toolCallId=call, toolName=step)
                worker('sdk', native=dict(type='tool_execution_start', toolCallId=call, toolName=step, args={}))
                if system == 'contextfs' and step in tasks:
                    point('pre-tool', state['t'] + 5)
                state['t'] += 30
                worker('sdk', native=dict(type='tool_execution_end', toolCallId=call, toolName=step, isError=False, result={}))
                if step in tasks:
                    state['tool'] += 1
                    if system == 'contextfs':
                        points.setdefault(state['tool'], point('tool', state['t'] + 5))
                    elif system == 'agentsfs' and step != 'read':
                        points.setdefault(state['tool'], point('gen', state['t'] + 10))
        restore = dict(stop_tool_count=stop, target_tool_count=target, drawn_target_tool_count=drawn,
                       point_id=points.get(target, 'none'), restore_ns=1)
        manifest = dict(system=system, recovery=dict(status='restored_and_continued', stop_tool_count=stop,
                        target_tool_count=target, drawn_target_tool_count=drawn, restored=True, restores=[restore]))
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'events.jsonl').write_text(''.join(json.dumps(record) + '\n' for record in records))
            atomic_json(directory / 'storage-metrics.json', dict(checkpoint_inventory=inventory))
            data = trial_data(ROOT, directory, manifest)
        return data['recovery']['restores'][0], data

    def test_k_minus_j_prime_and_the_requests_crossed_are_the_same_for_every_method(self):
        from reporting import metric_rows
        # j = 3 lies in the reply of tools 2-4, so j' = 4. The requests at counts
        # 4 to 6 were issued, one of them answered with a Goal tool only; the
        # request at 7 is the stop. K - j' = 3 tool calls over 3 requests.
        several = (['q', 'bash', 'q', 'read', 'bash', 'write', 'q', 'bash', 'q', 'get_goal', 'q', 'edit', 'bash', 'stop'],
                   ['q', 'bash'], 7, 4, 3)
        # One tool a reply: j = j' = 2, K = 4, the requests at counts 2 and 3.
        single = (['q', 'bash', 'q', 'bash', 'q', 'read', 'q', 'write', 'stop'], ['q', 'bash'], 4, 2, 2)
        # Each method checkpoints at its own points; this count is for reference only.
        discarded = {'several': dict(agentsfs=3, crab=3, contextfs=6), 'single': dict(agentsfs=1, crab=2, contextfs=4)}
        for label, (script, after, stop, target, drawn), crossed in (('several', several, (3, 3)), ('single', single, (2, 2))):
            for system in ('agentsfs', 'crab', 'contextfs'):
                with self.subTest(case=label, system=system):
                    restore, data = self.restore_record(system, script, after, stop, target, drawn)
                    spans = {name: (restore[name]['status'], restore[name]['value'])
                             for name in ('rollback_tool_calls', 'rollback_model_requests', 'rollback_discarded_checkpoints')}
                    self.assertEqual(spans, dict(rollback_tool_calls=('ok', crossed[0]), rollback_model_requests=('ok', crossed[1]),
                                                 rollback_discarded_checkpoints=('ok', discarded[label][system])))
                    self.assertEqual((restore['stop_tool_count'], restore['target_tool_count']), (stop, target))
                    rows = {row['metric']: row for row in metric_rows(data)}
                    self.assertEqual((rows['recovery.restores.0.rollback_model_requests']['value'],
                                      rows['recovery.restores.0.rollback_model_requests']['unit']), (crossed[1], 'count'))

    def test_a_target_inside_a_reply_or_a_row_without_a_restore_has_no_invented_span(self):
        # Before the j' rule a target could sit inside a reply ( w2g row 3,
        # ContextFS, j = 26 among the tools of one reply): no request is issued
        # at that count, so the request span stays missing with its reason.
        script = ['q', 'bash', 'q', 'read', 'bash', 'write', 'q', 'bash', 'stop']
        restore, _ = self.restore_record('contextfs', script, ['q', 'bash'], 5, 3, 3)
        self.assertEqual((restore['rollback_tool_calls']['value'], restore['rollback_model_requests']['status'],
                          restore['rollback_model_requests']['value'], restore['rollback_model_requests']['reason']),
                         (2, 'unavailable', None, "j' is not a request boundary of the stop epoch"))
        # A stop count the stop epoch's tool ends do not reproduce is not counted either.
        restore, _ = self.restore_record('agentsfs', script, ['q', 'bash'], 6, 4, 4)
        self.assertEqual(restore['rollback_model_requests']['reason'],
                         "the stop epoch's task tool ends do not reproduce stop_tool_count")
        with tempfile.TemporaryDirectory() as temporary:
            recovery = dict(status='not_triggered', reason='no_request_boundary_between_target_and_stop', restores=[])
            self.assertEqual(trial_data(ROOT, Path(temporary), dict(system='crab', recovery=recovery))['recovery']['restores'], [])

    def test_the_w4_restore_table_keeps_each_span_value(self):
        from reporting import w4_summary
        span = dict(rollback_tool_calls=dict(value=1, unit='count', status='ok'),
                    rollback_model_requests=dict(value=1, unit='count', status='ok'),
                    rollback_discarded_checkpoints=dict(value=None, status='unavailable', reason='no restore start on the checkpoint completion clock'),
                    sidecar_absent=dict(value=0, unit='paths', status='ok', reason=None))
        with tempfile.TemporaryDirectory() as temporary:
            rows = [dict(identity='w4:e3a-chain', system='crab', arm=None, repeat=1, output=temporary,
                         data=dict(tool_metrics=dict(tools=[]), recovery=dict(restores=[dict(stop_tool_count=2, target_tool_count=1, **span)])))]
            restore = w4_summary(ROOT, rows)['restores'][0]
        self.assertEqual((restore['stop_tool_count'], restore['rollback_tool_calls'], restore['rollback_model_requests'],
                          restore['rollback_discarded_checkpoints'], restore['sidecar_absent']), (2, 1, 1, None, 0))
