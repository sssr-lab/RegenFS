"""Truthful process identity, sampling boundaries and metadata export guards."""
import hashlib
import json
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
binding = importlib.util.spec_from_file_location('pi_collection_tests', ROOT / 'benchmark/harness/collection.py')
collection = importlib.util.module_from_spec(binding)
binding.loader.exec_module(collection)


class CollectionTests(unittest.TestCase):
    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        directory = root / '123'
        directory.mkdir()
        (root / 'sys/kernel/random').mkdir(parents=True)
        (root / 'sys/kernel/random/boot_id').write_text('boot-fixture\n')
        (directory / 'io').write_text('read_bytes: 100\nwrite_bytes: 200\nrchar: 300\nwchar: 400\nsyscr: 5\nsyscw: 6\ncancelled_write_bytes: 0\n')
        (directory / 'status').write_text('VmHWM:\t128 kB\n')
        (directory / 'cgroup').write_text('0::/owned/task\n')
        self.stat(directory)
        collector = collection.ResourceCollector(123, proc_root=root, system='Linux', clock_ticks=100, page_size=4096)
        return root, directory, collector

    @staticmethod
    def stat(directory, *, start=900, user=100, system=50, rss=10):
        # Comm deliberately contains whitespace and parentheses.
        fields = ['S'] + ['0'] * 49
        fields[11], fields[12], fields[19], fields[21] = map(str, (user, system, start, rss))
        (directory / 'stat').write_text('123 (worker (private) name) ' + ' '.join(fields) + '\n')

    def test_linux_units_identity_and_observed_intervals(self):
        root, directory, collector = self.fixture()
        with patch.object(collection.time, 'monotonic_ns', side_effect=[1_000_000_000, 3_000_000_000]):
            first = collector.sample()
            self.stat(directory, user=140, system=60, rss=12)
            (directory / 'io').write_text('read_bytes: 160\nwrite_bytes: 250\n')
            second = collector.sample()
        self.assertEqual(first['identity']['starttime_ticks'], 900)
        self.assertEqual(first['identity']['boot_id'], 'boot-fixture')
        self.assertEqual(first['rss_bytes'], 40960)
        self.assertEqual(first['kernel_peak_rss_bytes'], 128 * 1024)
        self.assertEqual(second['interval']['cpu_seconds'], 0.5)
        self.assertEqual(second['interval']['cpu_fraction_one_core'], 0.25)
        self.assertEqual(second['interval']['io']['read_bytes'], 60)
        summary = collector.summary()
        self.assertEqual(summary['observed_cpu_seconds'], 0.5)
        self.assertEqual(summary['observed_io']['write_bytes'], 50)
        self.assertIsNone(summary['lifetime_totals'])
        self.assertIsNone(summary['descendant_resources'])
        self.assertIsNone(summary['storage_exclusive_bytes'])
        self.assertEqual(summary['scope'], 'single_process')

    def test_pid_reuse_never_adopts_new_process_or_adds_its_counters(self):
        root, directory, collector = self.fixture()
        collector.sample()
        self.stat(directory, start=999, user=10000)
        reused = collector.sample()
        self.assertEqual(reused['status'], 'pid_reused')
        self.assertEqual(reused['identity']['starttime_ticks'], 900)
        self.assertEqual(reused['observed_identity']['starttime_ticks'], 999)
        self.assertIsNone(reused['cpu_seconds'])
        self.assertIsNone(reused['interval'])
        self.assertEqual(collector.summary()['available_samples'], 1)

    def test_partial_proc_permissions_and_process_disappearance_preserve_unknown(self):
        root, directory, collector = self.fixture()
        (directory / 'io').unlink()
        (directory / 'status').unlink()
        sample = collector.sample()
        self.assertEqual(sample['status'], 'available')
        self.assertIsNone(sample['io']['read_bytes'])
        self.assertIsNone(sample['kernel_peak_rss_bytes'])
        self.assertIn('io', sample['unavailable'])
        (directory / 'stat').unlink()
        absent = collector.sample()
        self.assertEqual(absent['status'], 'process_missing')
        self.assertEqual(absent['identity']['starttime_ticks'], 900)
        self.assertIsNone(absent['rss_bytes'])

    def test_pid_change_during_one_sample_discards_all_mixed_counters(self):
        root, directory, collector = self.fixture()
        first = collection._stat((directory / 'stat').read_text())
        second = dict(first, starttime_ticks=901)
        with patch.object(collection, '_stat', side_effect=[first, second]):
            sample = collector.sample()
        self.assertEqual(sample['status'], 'identity_raced')
        self.assertIsNone(sample['identity'])
        self.assertIsNone(sample['cpu_seconds'])
        self.assertIsNone(sample['io']['read_bytes'])

    def test_macos_is_explicitly_unavailable_and_never_reads_fake_proc(self):
        collector = collection.ResourceCollector(123, system='Darwin')
        with patch.object(collector, '_read', side_effect=AssertionError('proc read forbidden')):
            sample = collector.sample()
        self.assertEqual(sample['status'], 'unavailable')
        self.assertEqual(sample['unavailable_reason'], 'Linux_procfs_required')
        self.assertIsNone(sample['cpu_seconds'])
        self.assertIsNone(collector.summary()['observed_peak_rss_bytes'])

    def test_callback_error_is_recorded_without_corrupting_samples(self):
        root, directory, collector = self.fixture()
        def callback(sample):
            raise RuntimeError('collector sink failed')
        collector.callback = callback
        self.assertEqual(collector.sample()['status'], 'available')
        self.assertEqual(len(collector.summary()['callback_errors']), 1)

    def test_export_retains_plain_source_policy_and_names_without_build_bundle(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'raw.events.jsonl';path.write_text('private-session-body-and-secret\n')
            result=collection.export_manifest(
                {'artifact_id':'fixed','manifest_sha256':'abc','platform':'linux-x64','apiKey':'secret'},
                {'contextfs':{'commit':'123','tree':'456','patches':[],'session':'private-body'},
                 'branchfs':dict(source_policy='patched',patched=['repair.patch'],source_id='obsolete',
                    source_tree='obsolete',binary_sha256='obsolete',build_identity='obsolete',
                    patches=[dict(name='repair.patch',sha256='obsolete',environment={'TOKEN':'private-patch-secret'})],
                    inputs={'environment':{'TOKEN':'private-env-secret'}})},[path])
            self.assertEqual(result['sources']['branchfs'],dict(source_policy='patched',patched=['repair.patch']))
            self.assertEqual(result['sources']['contextfs'],dict(commit='123',tree='456',patches=[]))
            self.assertFalse(result['contents_exported']);self.assertNotIn('apiKey',result['runtime'])
            self.assertEqual(result['raw_logs'][0]['sha256'],hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(result['raw_logs'][0]['bytes'],path.stat().st_size)
            self.assertNotIn('private',str(result));self.assertNotIn('obsolete',str(result))

    def test_invalid_identity_or_sampling_period_is_rejected(self):
        for pid, period in ((True, 1), (-1, 1), (10, 0), (10, float('inf'))):
            with self.subTest(pid=pid, period=period), self.assertRaises(ValueError):
                collection.ResourceCollector(pid, period, system='Darwin')


if __name__ == '__main__':
    unittest.main()


class ToolMetricsTests(unittest.TestCase):
    """Catch receipt-time substitution, scope mixing and invented timing splits."""
    def test_jsonl_unicode_payload_is_retained_and_malformed_records_remain_errors(self):
        import json
        import sys
        sys.path.insert(0, str(ROOT/'benchmark/harness'))
        from tool_metrics import _read, collect_tool_metrics
        expected = {'event': 'fixture', 'text': 'A\u0085B\u2028C\u2029\u03b1\u03b2\U0001F642'}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'events.jsonl'
            path.write_text(json.dumps(expected, ensure_ascii=False)+'\n')
            self.assertEqual(_read(path), [expected])
            self.assertEqual(collect_tool_metrics(path)['quality']['source_errors'], [])
            path.write_text('{}\nnot-json\n')
            with self.assertRaises(json.JSONDecodeError):
                _read(path)
            self.assertEqual(collect_tool_metrics(path)['quality']['source_errors'],
                [{'name': 'events.jsonl', 'reason': 'JSONDecodeError'}])
            path.write_bytes(b'\xc2\x85\n')
            self.assertEqual(collect_tool_metrics(path)['quality']['source_errors'],
                [{'name': 'events.jsonl', 'reason': 'JSONDecodeError'}])

    def project(self, events, native=(), system=None):
        import json
        import sys
        sys.path.insert(0, str(ROOT / 'benchmark/harness'))
        from tool_metrics import collect_tool_metrics
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'events.jsonl'
            path.write_text(''.join(json.dumps(e) + '\n' for e in events))
            return collect_tool_metrics(path, native, **(dict(system=system) if system else {}))

    def frame(self, kind, at, *, epoch=0, clock='worker-one', **data):
        return dict(event=kind, monotonicNs=str(at), clockDomain=clock,
                    identity=dict(runId='r', trialId='t', attemptId=1, recoveryEpoch=epoch, controlEpoch=epoch), **data)

    def test_exported_command_digests_and_labels_fill_rows_whose_events_carry_no_arguments(self):
        a=self.frame('sdk',100,native=dict(type='tool_execution_start',toolCallId='c',toolName='bash'))
        b=self.frame('sdk',900,native=dict(type='tool_execution_end',toolCallId='c',toolName='bash',durationMs=1,isError=False,result={'content':[]}))
        known={'c': dict(command_sha256='ab'*32, label='build')}
        import sys; sys.path.insert(0, str(ROOT / 'benchmark/harness'))
        from tool_metrics import collect_tool_metrics
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'events.jsonl'
            path.write_text(''.join(json.dumps(e) + '\n' for e in (a, b)))
            tool = collect_tool_metrics(path, commands=known)['tools'][0]
            bare = collect_tool_metrics(path)['tools'][0]
        self.assertEqual((tool['command_sha256'], tool['passive_label']), ('ab'*32, 'build'))
        self.assertEqual((bare['command_sha256'], bare['passive_label']), (None, 'unknown'))

    def test_bash_handshake_uses_emission_time_and_labels_native_scope_setup(self):
        identity = dict(runId='r', trialId='t', attemptId=1, recoveryEpoch=0, controlEpoch=0)
        wrap = lambda raw, at: dict(event='pi-worker', monotonic_ns=at, identity=identity, native=raw)
        def call(name, start, end):
            return [wrap(self.frame('sdk', start, native=dict(type='tool_execution_start', toolCallId=name, toolName='bash', args={'command': 'true'})), start * 10),
                    wrap(self.frame('sdk', end, native=dict(type='tool_execution_end', toolCallId=name, toolName='bash', durationMs=1, isError=False, result={'content': []})), end * 10)]
        # The receipt precedes the delayed tool-start wrapper at 1000. Its
        # producer interval belongs to the actual tool interval [100, 200].
        drained = dict(event='external-bash-cgroup-drained', monotonic_ns=195, identity=identity, receipt=dict(
            cgroup_path='/sys/fs/cgroup/x/pi-tool-abc-def', handshake_monotonic_ns=dict(started_ns=140, ready_ns=190)))
        # The second call is named by the RegenFS controller, which measured its scope setup.
        executed = self.frame('agentsfs.tool.executed', 350, toolCallId='d', callId='pi-1-d')
        with tempfile.TemporaryDirectory() as temporary:
            native = Path(temporary) / 'service-events.jsonl'
            native.write_text(json.dumps(dict(event='tool_start', call_id='pi-1-d', scope_setup_ns=77, at_ns=3400)) + '\n')
            result = self.project([*call('c', 100, 200), drained, *call('d', 300, 400), executed], [native])
        shakes = {tool['tool_call_id']: tool['call_blocking']['handshake']['value_ns'] for tool in result['tools']}
        self.assertEqual(shakes, {'c': 50, 'd': 77})
        self.assertEqual((result['call_blocking']['handshake']['value_ns'], result['call_blocking']['handshake_calls']), (127, 2))
        kinds = {tool['tool_call_id']: tool['durations']['handshake']['kind'] for tool in result['tools']}
        self.assertEqual(kinds, {'c': 'harness_cgroup', 'd': 'agentsfs_native_scope_setup'})

    def test_handshake_matching_rejects_foreign_ambiguous_and_unqualified_intervals(self):
        from tool_metrics import match_harness_handshakes
        scope = ('r', 't', 1, 0, 0)
        key = (*scope, 'call')
        boundaries = dict(start=[dict(_clock='w', _at=100, _receipt_epoch=0)],
                          end=[dict(_clock='w', _at=200, _receipt_epoch=0)])
        clock = dict(worker_clock='w', recovery_epoch=0, qualified=True, clock_shift_ns=0)
        receipt = dict(scope=scope, started_ns=120, ready_ns=150, completed_ns=180)
        def match(receipts, clocks=None, calls=None):
            return match_harness_handshakes(calls or [(key, boundaries)], receipts,
                                           [clock] if clocks is None else clocks)[key]
        self.assertEqual(match([receipt])['value_ns'], 30)
        self.assertEqual(match([receipt], [dict(clock, qualified=False)])['reason'], 'handshake_clock_not_paired')
        self.assertIsNone(match([dict(receipt, scope=('other', *scope[1:]))])['value_ns'])
        self.assertIsNone(match([dict(receipt, scope=(*scope[:3], 1, 1))])['value_ns'])
        self.assertEqual(match([receipt, dict(receipt, ready_ns=155)])['reason'], 'ambiguous_handshake_receipts')
        self.assertEqual(match([dict(receipt, ready_ns=None)])['reason'], 'handshake_timing_incomplete')
        self.assertEqual(match([dict(receipt, ready_ns=110)])['reason'], 'handshake_timing_incomplete')
        self.assertIsNone(match([dict(receipt, started_ns=90)])['value_ns'])
        self.assertEqual(match([receipt], calls=[(key, boundaries), ((*scope, 'other'), boundaries)])['reason'],
                         'handshake_shared_by_multiple_tools')
        shifted = dict(clock, clock_shift_ns=-1000)
        self.assertEqual(match([dict(receipt, started_ns=1120, ready_ns=1150, completed_ns=1180)],
                               [shifted])['value_ns'], 30)

    def test_delayed_duplicate_disordered_source_frames_and_recovery_ids(self):
        a=self.frame('sdk',100,native=dict(type='tool_execution_start',toolCallId='same',toolName='bash',args={'command':'pytest && make'}))
        b=self.frame('sdk',900,native=dict(type='tool_execution_end',toolCallId='same',toolName='bash',durationMs=.0007,isError=True,result={'content':[]}))
        wrapper=lambda raw, at:dict(event='agentsfs-worker',monotonic_ns=at,raw=dict(event='pi-worker',monotonic_ns=at-1,native=raw))
        result=self.project([wrapper(b,999999),wrapper(a,10000),wrapper(a,20000),self.frame('sdk',200,epoch=1,native=dict(type='tool_execution_start',toolCallId='same',toolName='read',args={})),self.frame('sdk',250,epoch=1,native=dict(type='tool_execution_end',toolCallId='same',toolName='read',isError=False,result={}))])
        self.assertEqual(len(result['tools']),2)
        first=result['tools'][0]
        self.assertEqual(first['durations']['visible']['value_ns'],800)
        self.assertEqual(first['durations']['sdk_reported']['value_ns'],700)
        self.assertEqual(first['passive_label'],'mixed')
        self.assertEqual(first['command_sha256'],hashlib.sha256(b'pytest && make').hexdigest())
        self.assertFalse(first['success'])
        self.assertEqual(result['quality']['duplicate_events'],1)
        self.assertEqual(result['groups']['bash']['failed'],1)
        self.assertEqual(result['groups']['read']['succeeded'],1)
        self.assertIsNone(first['durations']['execute']['value_ns'])

    def test_missing_cross_clock_conflicts_and_failure_never_become_zero(self):
        events=[self.frame('sdk',10,native=dict(type='tool_execution_start',toolCallId='x',toolName='write',args={'content':'SECRET'})),self.frame('sdk',20,clock='other',native=dict(type='tool_execution_end',toolCallId='x',toolName='write',isError=True,result={})),self.frame('tool.admitted',30,toolCallId='y',toolName='edit')]
        rows=self.project(events)['tools']
        self.assertEqual(rows[0]['durations']['visible']['reason'],'clock_domain_mismatch')
        self.assertIsNone(rows[1]['success'])
        self.assertIsNone(rows[1]['durations']['visible']['value_ns'])
        self.assertNotIn('SECRET',str(rows))
        conflict=self.project([events[0],dict(events[0],monotonicNs='11')])['tools'][0]
        self.assertEqual(conflict['durations']['visible']['reason'],'conflicting_boundary')

    def test_save_gate_provider_only_overlap_with_proven_same_clock(self):
        events=[self.frame('provider.request',100,requestId='p'),self.frame('provider.end',200,requestId='p'),self.frame('agentsfs.tool.accepted',90,toolCallId='x',callId='native-x',toolName='write',accepted={})]
        identity=events[0]['identity']
        native=[dict(event='save_started',at_ns=150,clockDomain='worker-one',identity=identity,owner_id='owner',sequence=1,call_id='native-x'),dict(event='save_completed',at_ns=250,clockDomain='worker-one',identity=identity,owner_id='owner',sequence=1),dict(event='before_tool_wait_finished',at_ns=300,clockDomain='controller',identity=identity,owner_id='owner',call_id='native-x',full_wait_ns=25,condition_wait_ns=20)]
        result=self.project(events,native)
        self.assertEqual(result['saves'][0]['duration']['value_ns'],100)
        self.assertEqual(result['saves'][0]['tool_key'],result['tools'][0]['key'])
        self.assertEqual(result['overlaps'][0]['value_ns'],50)
        self.assertEqual(result['gates'][0]['blocking']['value_ns'],20)
        native[0]['clockDomain']=native[1]['clockDomain']='different'
        result=self.project(events,native)
        self.assertEqual(result['overlaps'],[])
        self.assertIn('cross_clock_overlap_unavailable',result['quality']['limitations'])

    def test_native_owner_sequence_scope_and_no_outer_identity_borrowing(self):
        identity=dict(runId='r',trialId='t',attemptId=1,recoveryEpoch=0,controlEpoch=0)
        native=[dict(event='save_started',at_ns=1,owner_id='a',sequence=1,call_id='n'),dict(event='save_completed',at_ns=3,owner_id='b',sequence=1)]
        missing=dict(event='agentsfs-worker',identity=identity,monotonic_ns=100,raw=dict(event='pi-worker',native=dict(event='sdk',native=dict(type='tool_execution_end',toolCallId='bad',toolName='read'))))
        result=self.project([missing],native)
        self.assertEqual(result['tools'],[])
        self.assertEqual(result['quality']['unscoped_tool_events'],1)
        self.assertTrue(all(x['duration']['value_ns'] is None for x in result['saves']))

    def test_redacted_export_does_not_invent_result_sizes_or_crash(self):
        events=[self.frame('sdk',10,native=dict(type='tool_execution_start',toolCallId='x',toolName='read',args={'path':'x'})),self.frame('sdk',20,native=dict(type='tool_execution_end',toolCallId='x',toolName='read',isError=False,result={'structuredContent':'[REDACTED]','content':[]}))]
        row=self.project(events)['tools'][0]
        self.assertTrue(row['success'])
        self.assertIsNone(row['result_bytes'])

    def test_bridge_execute_interval_remains_separate_from_visible_and_native_save(self):
        events=[self.frame('sdk',10,native=dict(type='tool_execution_start',toolCallId='x',toolName='write',args={})),self.frame('agentsfs.tool.executed',80,clock='bridge',toolCallId='x',callId='n',toolName='write',startedMonotonicNs='40',completedMonotonicNs='70'),self.frame('agentsfs.tool.accepted',90,clock='bridge',toolCallId='x',callId='n',toolName='write'),self.frame('sdk',100,native=dict(type='tool_execution_end',toolCallId='x',toolName='write',result={},isError=False))]
        row=self.project(events)['tools'][0]
        self.assertEqual(row['durations']['visible']['value_ns'],90)
        self.assertEqual(row['durations']['execute']['value_ns'],30)
        self.assertEqual(row['durations']['execute']['clock_domain'],'bridge')
        self.assertEqual(row['durations']['accepted_after_execute']['value_ns'],10)
        self.assertEqual(row['durations']['admission_to_end']['reason'],'missing_boundary')

    def blocking_events(self, receipt_delay, command=(dict(event='bash.command.sent', at=200, pid=7),)):
        received = lambda frame: dict(event='pi-worker', monotonic_ns=int(frame['monotonicNs']) + receipt_delay, native=frame)
        identity = self.frame('sdk', 0)['identity']
        worker = [self.frame('sdk', 100, native=dict(type='tool_execution_start', toolCallId='x', toolName='bash', args={})),
                  self.frame('bash.spawn', 120, pid=7),
                  *(self.frame(row['event'], row['at'], **{k: v for k, v in row.items() if k not in ('event', 'at')})
                    for row in command),
                  self.frame('bash.drain.started', 600, pid=7),
                  self.frame('bash.drain.completed', 700, pid=7),
                  self.frame('sdk', 1000, native=dict(type='tool_execution_end', toolCallId='x', toolName='bash',
                                                      durationMs=.0005, isError=False, result={})),
                  self.frame('provider.request', 1100, requestId='p'), self.frame('provider.end', 1950, requestId='p')]
        host = [dict(event='pi-gate-request', monotonic_ns=1150, received_monotonic_ns=1120, call_id='c', identity=identity),
                dict(event='pi-gate-settled', monotonic_ns=1900, call_id='c', identity=identity)]
        return [received(frame) for frame in worker] + host

    def test_call_blocking_partitions_a_tool_call_with_known_answers(self):
        result = self.project(self.blocking_events(10))
        blocking = result['tools'][0]['call_blocking']
        # execute = command sent 200 -> shell exit 600; visible 900 ns; tool end -> request 100 ns;
        # request -> upstream send 50 ns plus upstream settled -> worker end 50 ns.
        self.assertEqual({name: blocking[name]['value_ns'] for name in ('in_tool', 'after_tool', 'request_hold', 'total')},
                         dict(in_tool=500, after_tool=100, request_hold=100, total=700))
        self.assertEqual((blocking['execution']['value_ns'], blocking['next_call']), (400, 'request'))
        summary = result['call_blocking']
        self.assertEqual((summary['measured'], summary['total']['value_ns']), (1, 700))
        self.assertEqual([(row['frames'], row['min_ns'], row['qualified']) for row in summary['clock_pairing']], [(8, 10, True)])

    # Plan D16: the worker path of RegenFS. Spawn returns at 150, the command is released at 300.
    AGENTSFS_FRAMES = (dict(event='agentsfs.bash.spawned', at=150, toolCallId='x', pid=9),
                       dict(event='bash.command.sent', at=300, toolCallId='x'),
                       dict(event='agentsfs.tool.executed', at=720, toolCallId='x', callId='pi-1-x'),
                       dict(event='bash.process.exited', at=700, toolCallId='x'))
    # Set-up in two intervals of 2 and 1 ns; the attach thread's stamps; the native write it nests, 6 ns.
    SCOPE_BOUNDARY = dict(prep_ns=[[110, 112], [130, 131]], pid_read_ns=200, pid_matched_ns=210, attached_ns=250,
                          observation_write_started_ns=252, observation_write_completed_ns=258, ready_ns=270,
                          drain_started_ns=800, drain_completed_ns=801, cleanup_started_ns=810, cleanup_completed_ns=815,
                          attached=True, attach_error=None, background_violation=False)
    SCOPE_RECEIPT = dict(started_ns=130, scope_created_ns=140, pid_read_ns=150, pid_matched_ns=160, ready_ns=190)

    def generic_boundary(self, *, timing=None, **options):
        identity = self.frame('sdk', 0)['identity']
        receipt = dict(event='external-bash-cgroup-drained', monotonic_ns=650, identity=identity,
                       receipt=dict(handshake_monotonic_ns=timing or self.SCOPE_RECEIPT, background_violation=False))
        return self.project(self.blocking_events(10) + [receipt], **options)

    def native_boundary(self, boundary=None, *, frames=None, delay=10, **options):
        events = dict(event='discovery_metrics', call_id='pi-1-x', owner_id='o', run_id='r',
                      scope_boundary=boundary if boundary is not None else self.SCOPE_BOUNDARY)
        setup = dict(event='tool_start', call_id='pi-1-x', scope_setup_ns=25,
                     costs=dict(steps=dict(writer_resolution=dict(wall_ns=20), docker_inspect=dict(wall_ns=4))))
        native = ([setup] if boundary == {} else [setup, events])
        return self.project(self.blocking_events(delay, frames if frames is not None else self.AGENTSFS_FRAMES), native, **options)

    def test_generic_boundary_is_spawn_to_release_and_keeps_the_handshake_view_of_d19(self):
        result = self.generic_boundary()
        tool = result['tools'][0]
        boundary = tool['durations']['framework_boundary']
        # bash.spawn 120 -> bash.command.sent 200. The earlier handshake field stays 190 - 130.
        self.assertEqual((boundary['value_ns'], boundary['kind'], boundary['ready_minus_started_ns']), (80, 'harness_cgroup', 60))
        self.assertEqual(boundary['parts'], dict(prep_ns=10, spawned_to_pid_read_ns=30, pid_match_ns=10, attach_ns=30,
                                                 ready_signal_ns=None, release_ns=10))
        self.assertEqual((boundary['raw']['started_ns'], boundary['raw']['spawned_worker_ns'], boundary['raw']['command_sent_worker_ns']), (130, 120, 200))
        self.assertEqual(boundary['identity']['recoveryEpoch'], 0)
        blocking = tool['call_blocking']
        self.assertEqual((blocking['framework_deductible']['value_ns'], blocking['handshake']['value_ns']), (80, 60))
        # The original wait fields are unchanged by the deduction.
        self.assertEqual((blocking['total']['value_ns'], blocking['in_tool']['value_ns']), (700, 500))
        newer = self.generic_boundary(timing=dict(self.SCOPE_RECEIPT, attached_ns=180))['tools'][0]['durations']['framework_boundary']
        self.assertEqual((newer['value_ns'], newer['parts']['attach_ns'], newer['parts']['ready_signal_ns']), (80, 20, 10))

    def test_agentsfs_boundary_lists_the_processes_killed_at_its_end(self):
        # Plan D42: listed beside background_violation; a record without the field adds no key.
        plain = self.native_boundary()['tools'][0]['durations']['framework_boundary']
        self.assertNotIn('background_killed', plain)
        killed = self.native_boundary(dict(self.SCOPE_BOUNDARY, background_killed=2))['tools'][0]['durations']['framework_boundary']
        self.assertEqual((killed['background_violation'], killed['background_killed']), (False, 2))

    def test_agentsfs_boundary_is_explicit_intervals_never_scope_setup_or_its_steps(self):
        tool = self.native_boundary()['tools'][0]
        boundary = tool['durations']['framework_boundary']
        # Set-up 2 + 1, spawn 150 -> release 300, less the nested native write of 6.
        self.assertEqual((boundary['value_ns'], boundary['kind']), (147, 'agentsfs_native_path'))
        parts = boundary['parts']
        self.assertEqual(parts, dict(prep_ns=3, spawned_to_pid_read_ns=50, pid_match_ns=10, attach_ns=40, ready_signal_ns=14, release_ns=30))
        self.assertEqual(sum(parts.values()), boundary['value_ns'])
        self.assertEqual(boundary['excluded_native'], dict(observation_write_ns=6))
        # scope_setup_ns stays what it was, labelled native; drain and teardown stay a record.
        self.assertEqual((tool['durations']['handshake']['value_ns'], tool['durations']['handshake']['kind']), (25, 'agentsfs_native_scope_setup'))
        self.assertEqual((boundary['raw']['drain_started_ns'], boundary['raw']['cleanup_completed_ns']), (800, 815))
        blocking = tool['call_blocking']
        self.assertEqual((blocking['framework_deductible']['value_ns'], blocking['in_tool']['value_ns'], blocking['total']['value_ns']), (147, 500, 700))

    def test_persistent_boundary_is_the_generic_scope_on_the_agentsfs_worker_path(self):
        identity = self.frame('sdk', 0)['identity']
        receipt = dict(event='agentsfs.persistent.scope', monotonic_ns=650, identity=identity, call_id='pi-1-x', receipt=dict(
            handshake_monotonic_ns=dict(started_ns=110, scope_created_ns=112, pid_read_ns=200, pid_matched_ns=210, attached_ns=250, ready_ns=270),
            attached=True, attach_error=None, background_violation=False, finish_monotonic_ns=dict(started_ns=800, completed_ns=801)))
        boundary = self.project(self.blocking_events(10, self.AGENTSFS_FRAMES) + [receipt])['tools'][0]['durations']['framework_boundary']
        self.assertEqual((boundary['value_ns'], boundary['kind'], boundary['parts']['prep_ns']), (152, 'persistent_cgroup', 2))
        self.assertEqual(boundary['raw']['finish'], dict(started_ns=800, completed_ns=801))

    def test_crab_is_not_applicable_and_other_tools_have_no_boundary_rather_than_a_missing_value(self):
        # CRAB has bash.spawn and bash.command.sent, 80 ns apart here: no cgroup handshake, nothing to deduct.
        crab = self.project(self.blocking_events(10), system='crab')
        boundary = crab['tools'][0]['durations']['framework_boundary']
        self.assertEqual((boundary['value_ns'], boundary['kind'], boundary['reason']), (None, 'not_applicable', 'no_cgroup_handshake_path'))
        self.assertEqual(crab['tools'][0]['call_blocking']['total']['value_ns'], 700)
        self.assertEqual(crab['call_blocking']['framework_deductible_coverage'],
                         dict(bash_calls=1, deducted=0, by_kind=dict(not_applicable=1), missing_reasons=dict(no_cgroup_handshake_path=1)))
        # The same frames without the system and without a receipt are a missing measurement.
        self.assertEqual(self.project(self.blocking_events(10))['tools'][0]['durations']['framework_boundary']['reason'], 'handshake_not_recorded')
        read = [self.frame('sdk', 100, native=dict(type='tool_execution_start', toolCallId='r', toolName='read', args={})),
                self.frame('sdk', 200, native=dict(type='tool_execution_end', toolCallId='r', toolName='read', durationMs=.00001, isError=False, result={}))]
        received = [dict(event='pi-worker', monotonic_ns=int(f['monotonicNs']) + 10, native=f) for f in read]
        tool = self.project(received)['tools'][0]
        self.assertEqual((tool['durations']['framework_boundary']['value_ns'], tool['durations']['framework_boundary']['kind']), (0, 'no_process_boundary'))

    def test_a_boundary_without_proof_keeps_its_stamps_and_gives_no_value(self):
        frames = self.AGENTSFS_FRAMES
        unreleased = {k: v for k, v in self.SCOPE_BOUNDARY.items() if k not in
                      ('attached_ns', 'observation_write_started_ns', 'observation_write_completed_ns', 'ready_ns')}
        cases = (
            # Cancelled in the PID wait: no ready, no command. The partial stamps stay.
            (dict(boundary=unreleased, frames=frames[:1] + frames[2:]), 'boundary_not_released'),
            (dict(boundary=dict(self.SCOPE_BOUNDARY, attach_error='scope handshake timed out')), 'boundary_not_released'),
            # A row written before the frame and the record.
            (dict(boundary={}, frames=frames[1:]), 'boundary_not_measured'),
            (dict(frames=frames[1:]), 'spawn_not_recorded'),
            # Stamps outside the tool interval, a set-up after the spawn, an unpaired clock.
            (dict(boundary=dict(self.SCOPE_BOUNDARY, prep_ns=[[90, 95]])), 'boundary_outside_tool_interval'),
            (dict(boundary=dict(self.SCOPE_BOUNDARY, prep_ns=[[110, 160]])), 'boundary_outside_tool_interval'),
            (dict(boundary=dict(self.SCOPE_BOUNDARY, prep_ns=[])), 'boundary_outside_tool_interval'),
            (dict(boundary=dict(self.SCOPE_BOUNDARY, ready_ns=301)), 'boundary_outside_tool_interval'),
            (dict(boundary=dict(self.SCOPE_BOUNDARY, observation_write_completed_ns=280)), 'boundary_outside_tool_interval'),
            (dict(delay=-1), 'boundary_clock_not_paired'),
        )
        for options, reason in cases:
            with self.subTest(reason=reason, options=sorted(options)):
                tool = self.native_boundary(**options)['tools'][0]
                boundary = tool['durations']['framework_boundary']
                self.assertEqual((boundary['value_ns'], boundary['reason']), (None, reason))
                self.assertIsNone(tool['call_blocking']['framework_deductible']['value_ns'])
                self.assertEqual(tool['call_blocking']['handshake']['value_ns'], 25)
        kept = self.native_boundary(unreleased, frames=frames[:1] + frames[2:])['tools'][0]['durations']['framework_boundary']
        self.assertEqual((kept['raw']['pid_read_ns'], kept['raw']['spawned_worker_ns'], kept['raw']['command_sent_worker_ns']), (200, 150, None))
        # Two records for one call are never split between calls or added.
        doubled = self.project(self.blocking_events(10, frames), [dict(event='discovery_metrics', call_id='pi-1-x', scope_boundary=dict(self.SCOPE_BOUNDARY)),
                                                                  dict(event='discovery_metrics', call_id='pi-1-x', scope_boundary=dict(self.SCOPE_BOUNDARY, ready_ns=271))])
        self.assertEqual(doubled['tools'][0]['durations']['framework_boundary']['reason'], 'boundary_shared_by_multiple_tools')

    def test_a_background_writer_leaves_the_boundary_and_is_recorded(self):
        boundary = self.native_boundary(dict(self.SCOPE_BOUNDARY, background_violation=True))['tools'][0]['durations']['framework_boundary']
        self.assertEqual((boundary['value_ns'], boundary['background_violation']), (147, True))

    def test_a_deduction_never_exceeds_the_calls_own_in_tool(self):
        import sys
        sys.path.insert(0, str(ROOT / 'benchmark/harness'))
        from tool_metrics import _deductible, _metric
        row = dict(durations=dict(framework_boundary=dict(_metric(147, clock='c', basis='b'), kind='agentsfs_native_path')))
        self.assertEqual(_deductible(row, _metric(147))['value_ns'], 147)
        self.assertEqual(_deductible(row, _metric(146))['reason'], 'boundary_exceeds_in_tool')
        self.assertEqual(_deductible(row, _metric(reason='x'))['reason'], 'in_tool_unavailable')

    def test_the_first_tool_after_a_restore_keeps_its_own_identity_clock_and_record(self):
        # A new bridge incarnation and owner on recovery epoch 1, with the clock of its worker.
        def call(epoch, clock, offset, name):
            frames = [self.frame('sdk', offset + 100, epoch=epoch, clock=clock, native=dict(type='tool_execution_start', toolCallId=name, toolName='bash', args={})),
                      self.frame('agentsfs.bash.spawned', offset + 150, epoch=epoch, clock=clock, toolCallId=name, pid=9),
                      self.frame('bash.command.sent', offset + 300, epoch=epoch, clock=clock, toolCallId=name),
                      self.frame('bash.process.exited', offset + 700, epoch=epoch, clock=clock, toolCallId=name),
                      self.frame('agentsfs.tool.executed', offset + 720, epoch=epoch, clock=clock, toolCallId=name, callId='pi-' + str(epoch) + '-' + name),
                      self.frame('sdk', offset + 1000, epoch=epoch, clock=clock, native=dict(type='tool_execution_end', toolCallId=name, toolName='bash', durationMs=.0005, isError=False, result={}))]
            return [dict(event='pi-worker', monotonic_ns=int(f['monotonicNs']) + 10, native=f) for f in frames]
        def record(epoch, offset, name):
            shifted = dict(self.SCOPE_BOUNDARY, prep_ns=[[offset + 110, offset + 112], [offset + 130, offset + 131]],
                           **{key: offset + value for key, value in self.SCOPE_BOUNDARY.items() if key.endswith('_ns') and key != 'prep_ns'})
            return dict(event='discovery_metrics', call_id='pi-' + str(epoch) + '-' + name, owner_id='owner-' + str(epoch), run_id='r', scope_boundary=shifted)
        result = self.project(call(0, 'worker-one', 0, 'same') + call(1, 'worker-two', 5000, 'same'),
                              [record(0, 0, 'same'), record(1, 5000, 'same')])
        boundaries = {tool['identity']['recoveryEpoch']: tool['durations']['framework_boundary'] for tool in result['tools']}
        self.assertEqual({epoch: boundary['value_ns'] for epoch, boundary in boundaries.items()}, {0: 147, 1: 147})
        self.assertEqual(boundaries[1]['raw']['owner_id'], 'owner-1')
        self.assertEqual((boundaries[1]['identity']['native_call_id'], boundaries[1]['raw']['worker_clock']), ('pi-1-same', 'worker-two'))
        self.assertEqual(result['call_blocking']['framework_deductible_coverage'],
                         dict(bash_calls=2, deducted=2, by_kind=dict(agentsfs_native_path=2), missing_reasons={}))

    def test_recovery_oracle_save_wait_is_not_the_methods_request_hold(self):
        # W4: a recovery row waits for an RegenFS-Opt save before its
        # workspace scan while the request is held; that wait is oracle cost.
        identity = self.frame('sdk', 0)['identity']
        inside = dict(event='seeded-oracle-save-wait', monotonic_ns=1145, started_monotonic_ns=1125,
                      finished_monotonic_ns=1145, waited_ns=20, identity=identity)
        outside = dict(inside, started_monotonic_ns=1000, finished_monotonic_ns=1010, monotonic_ns=1010)
        blocking = self.project(self.blocking_events(10) + [inside, outside])['tools'][0]['call_blocking']
        self.assertEqual({name: blocking[name]['value_ns'] for name in ('in_tool', 'after_tool', 'request_hold', 'total')},
                         dict(in_tool=500, after_tool=100, request_hold=80, total=680))

    def test_recovery_oracle_admission_interval_is_not_the_methods_request_hold(self):
        # W2: before a CRAB restore the oracle held each request at the
        # gate (before_admit) until the native checkpoint appeared, about 0.9 s,
        # and that counted as CRAB request hold. The gate now records the call.
        events = self.blocking_events(10)
        gate = next(event for event in events if event['event'] == 'pi-gate-request')
        gate.update(admission_observer_started_monotonic_ns=1125, admission_observer_returned_monotonic_ns=1145)
        result = self.project(events)
        blocking = result['tools'][0]['call_blocking']
        self.assertEqual({name: blocking[name]['value_ns'] for name in ('in_tool', 'after_tool', 'request_hold', 'total')},
                         dict(in_tool=500, after_tool=100, request_hold=80, total=680))
        summary = result['call_blocking']
        self.assertEqual((summary['oracle_admission']['value_ns'], summary['oracle_admission_requests']), (20, 1))
        # An RegenFS save wait inside the admission interval is not subtracted twice.
        identity = self.frame('sdk', 0)['identity']
        save = dict(event='seeded-oracle-save-wait', monotonic_ns=1140, started_monotonic_ns=1130,
                    finished_monotonic_ns=1140, waited_ns=10, identity=identity)
        blocking = self.project(events + [save])['tools'][0]['call_blocking']
        self.assertEqual((blocking['request_hold']['value_ns'], blocking['total']['value_ns']), (80, 680))
        # An interval outside its request window is no measurement.
        gate.update(admission_observer_started_monotonic_ns=1100)
        blocking = self.project(events)['tools'][0]['call_blocking']
        self.assertEqual(blocking['request_hold']['reason'], 'oracle_admission_interval_outside_request_window')
        # A row without an admission observer is unchanged.
        plain = self.project(self.blocking_events(10))
        self.assertEqual(plain['tools'][0]['call_blocking']['total']['value_ns'], 700)
        self.assertEqual((plain['call_blocking']['oracle_admission']['value_ns'], plain['call_blocking']['oracle_admission_requests']),
                         (None, 0))

    def test_bash_execution_starts_when_the_command_reaches_the_attached_shell(self):
        # RegenFS names the call; spawn and attachment (100 -> 300) are blocking as on the default path.
        agentsfs = (dict(event='bash.command.sent', at=300, toolCallId='x'),
                    dict(event='bash.process.exited', at=700, toolCallId='x'))
        blocking = self.project(self.blocking_events(10, agentsfs))['tools'][0]['call_blocking']
        self.assertEqual((blocking['execution']['value_ns'], blocking['in_tool']['value_ns']), (400, 500))
        # Without the event there is no fallback to SDK durationMs.
        blocking = self.project(self.blocking_events(10, ()))['tools'][0]['call_blocking']
        self.assertEqual(blocking['execution']['reason'], 'command_sent_not_recorded')
        self.assertIsNone(blocking['total']['value_ns'])
        other = (dict(agentsfs[0], clock='other'), dict(agentsfs[1], clock='other'))
        blocking = self.project(self.blocking_events(10, other))['tools'][0]['call_blocking']
        self.assertEqual(blocking['execution']['reason'], 'command_clock_differs_from_tool_clock')

    def test_a_clock_is_paired_though_no_frame_landed_just_before_a_read(self):
        # Formal: row 641 and row 826 (CRAB, 184 frames) lost all four T_wait, their smallest
        # receipt delay 11.55 and 10.49 ms against a 10 ms bound; receipts spread over the reader's 100 ms period.
        for delay in (11_550_000, 99_500_000):
            result = self.project(self.blocking_events(delay))
            blocking = result['tools'][0]['call_blocking']
            self.assertEqual({name: blocking[name]['value_ns'] for name in ('in_tool', 'after_tool', 'request_hold', 'total')},
                             dict(in_tool=500, after_tool=100, request_hold=100, total=700))
            self.assertEqual([row['qualified'] for row in result['call_blocking']['clock_pairing']], [True])

    def test_unpaired_worker_clock_leaves_the_cross_clock_part_unavailable(self):
        # A receipt before its emission, and one further off than a reader's period: other clocks.
        for delay in (-1, 200_000_000):
            blocking = self.project(self.blocking_events(delay))['tools'][0]['call_blocking']
            self.assertEqual((blocking['in_tool']['value_ns'], blocking['after_tool']['value_ns']), (500, 100))
            self.assertEqual(blocking['request_hold']['reason'], 'worker_clock_not_paired_with_host')
            self.assertIsNone(blocking['total']['value_ns'])

    def crab_relayed(self, frame, host_at, shift, receipt_epoch):
        # CRAB relays a worker frame inside the container (pi-worker) and wraps it
        # on the host (crab-worker). CLOCK_REALTIME = host CLOCK_MONOTONIC + wall
        # everywhere; a restored time namespace reads CLOCK_MONOTONIC + shift.
        wall = 10 ** 18
        relay = dict(event='pi-worker', monotonic_ns=host_at + 5 + shift, timestamp_ns=host_at + 5 + wall, native=frame)
        return dict(event='crab-worker', monotonic_ns=host_at + 10, timestamp_ns=host_at + 10 + wall,
                    recovery_epoch=receipt_epoch, raw=relay)

    def crab_events(self, shift, epoch):
        # The layout of blocking_events on the host clock; the worker reads host + shift.
        base = 20_000_000_000
        identity = self.frame('sdk', 0, epoch=epoch)['identity']
        layout = [('sdk', 100, dict(native=dict(type='tool_execution_start', toolCallId='x', toolName='bash', args={}))),
                  ('bash.spawn', 120, dict(pid=7)), ('bash.command.sent', 200, dict(pid=7)),
                  ('bash.drain.started', 600, dict(pid=7)), ('bash.drain.completed', 700, dict(pid=7)),
                  ('sdk', 1000, dict(native=dict(type='tool_execution_end', toolCallId='x', toolName='bash',
                                                   durationMs=.0005, isError=False, result={}))),
                  ('provider.request', 1100, dict(requestId='p')), ('provider.end', 1950, dict(requestId='p'))]
        worker = [self.crab_relayed(self.frame(kind, base + at + shift, epoch=epoch, **data), base + at, shift, epoch)
                  for kind, at, data in layout]
        host = [dict(event='pi-gate-request', monotonic_ns=base + 1150, received_monotonic_ns=base + 1120,
                     call_id='c', identity=identity),
                dict(event='pi-gate-settled', monotonic_ns=base + 1900, call_id='c', identity=identity)]
        return worker + host

    def test_restored_crab_worker_clock_is_paired_through_its_measured_shift(self):
        # W2: CRIU restored the CRAB worker with
        # CLOCK_MONOTONIC 11.72 s / 7.00 s behind the host (dump-to-restore), so
        # every restored call blocking was worker_clock_not_paired_with_host.
        shift = -7_000_000_000
        result = self.project(self.crab_events(shift, 1))
        blocking = result['tools'][0]['call_blocking']
        self.assertEqual({name: blocking[name]['value_ns'] for name in ('in_tool', 'after_tool', 'request_hold', 'total')},
                         dict(in_tool=500, after_tool=100, request_hold=100, total=700))
        pairing = result['call_blocking']['clock_pairing']
        self.assertEqual([(row['recovery_epoch'], row['min_ns'], row['qualified'], row['clock_shift_ns']) for row in pairing],
                         [(1, 10, True, shift)])
        # Unshifted frames keep their unshifted pairing and values.
        unshifted = self.project(self.crab_events(0, 1))
        self.assertEqual(unshifted['tools'][0]['call_blocking']['total']['value_ns'], 700)
        self.assertEqual(unshifted['call_blocking']['clock_pairing'][0]['clock_shift_ns'], 0)
        # Frames that disagree on the shift (one relayed unshifted) leave the epoch unpaired.
        mixed = self.crab_events(shift, 1)
        mixed[1]['raw']['monotonic_ns'] -= shift
        blocking = self.project(mixed)['tools'][0]['call_blocking']
        self.assertEqual(blocking['request_hold']['reason'], 'worker_clock_not_paired_with_host')
        self.assertIsNone(blocking['total']['value_ns'])

    def test_restored_crab_worker_clock_is_paired_though_its_receipts_wait_for_the_reader(self):
        # Formal W4: 4.9 s off before the shift, 26.1 ms after it; a 10 ms bound
        # refused the shift, and the tool after the restore lost its T_wait. A frame shifted further stays unpaired.
        shift = -4_900_000_000
        for delay, paired in ((26_100_000, True), (200_000_000, False)):
            events = self.crab_events(shift, 1)
            for event in events:
                if event.get('event') == 'crab-worker':
                    # Both of the record's clocks read later: the measured shift stays what it was.
                    event['monotonic_ns'] += delay
                    event['timestamp_ns'] += delay
            result = self.project(events)
            self.assertEqual([(row['qualified'], row['clock_shift_ns']) for row in result['call_blocking']['clock_pairing']], [(paired, shift if paired else 0)])

    def test_restored_crab_echo_of_the_captured_request_end_is_not_its_end(self):
        # The restored process ends the request its checkpoint captured once more,
        # under that request identity, on its restored clock, after the host
        # advanced the epoch; the original end alone settles the request.
        shift, base = -7_000_000_000, 20_000_000_000
        events = self.crab_events(0, 0)
        echo = self.crab_relayed(self.frame('provider.end', base + 5000 + shift, epoch=0, requestId='p'),
                                 base + 5000, shift, 1)
        result = self.project(events + [echo])
        blocking = result['tools'][0]['call_blocking']
        self.assertEqual((blocking['request_hold']['value_ns'], blocking['total']['value_ns']), (100, 700))
        self.assertEqual(result['providers'][0]['duration']['value_ns'], 850)
        self.assertEqual([(row['recovery_epoch'], row['qualified'], row['clock_shift_ns'])
                          for row in result['call_blocking']['clock_pairing']], [(0, True, 0), (1, True, shift)])

    def test_contextfs_checkpoints_last_from_their_start_to_the_end_of_their_hook(self):
        import sys
        sys.path.insert(0, str(ROOT / 'benchmark/harness'))
        from tool_metrics import checkpoint_cost_summary
        edge = lambda mono, ms: [dict(monotonic_ns=mono, clock_domain='worker-one', timestamp_ms=ms)]
        metrics = dict(tools=[dict(source_boundaries=dict(start=edge(1_000_000_000, 1000), admitted=edge(1_090_000_000, 1090),
                                                          end=edge(2_000_000_000, 2000)))],
                       turn_ends=[dict(monotonic_ns=2_130_000_000, clock_domain='worker-one', timestamp_ms=2130)])
        point = lambda name, trigger, started: dict(checkpoint_id=name, completion_status='completed', retention_state='retained',
                                                     native_receipt=dict(trigger=trigger, timestamp=started))
        inventory = [point('resume', 'resume', 500), point('pre', 'pre-tool', 1010), point('turn', 'tool', 2005)]
        context = checkpoint_cost_summary(metrics, 'contextfs', inventory)['contextfs_retained']
        # pre-tool: 1010 -> admitted 1090; turn: 2005 -> turn_end 2130; the resume checkpoint precedes any tool.
        self.assertEqual(context['duration']['value_ns'], (80 + 125) * 1_000_000)
        self.assertEqual({name: value['value_ns'] for name, value in context['bracketed']['triggers'].items()},
                         {'pre-tool': 80_000_000, 'tool': 125_000_000})
        self.assertEqual(context['bracketed']['hook_upper_bound']['value_ns'], 90_000_000 + 130_000_000)
        inventory.append(point('lost', 'tool', 5000))
        context = checkpoint_cost_summary(metrics, 'contextfs', inventory)['contextfs_retained']
        self.assertIsNone(context['duration']['value_ns'])
        self.assertEqual(context['bracketed']['unbracketed'], [dict(checkpoint_id='lost', trigger='tool')])

    def test_same_clock_other_attempt_save_cannot_overlap_current_provider(self):
        events=[self.frame('provider.request',100,requestId='p'),self.frame('provider.end',200,requestId='p')]
        identity=dict(events[0]['identity'],attemptId=2)
        native=[dict(event='save_started',at_ns=150,clockDomain='worker-one',identity=identity,owner_id='o',sequence=1),dict(event='save_completed',at_ns=250,clockDomain='worker-one',identity=identity,owner_id='o',sequence=1)]
        self.assertEqual(self.project(events,native)['overlaps'],[])

    def test_native_external_save_source_supersedes_delayed_observer_copy(self):
        import json
        import sys
        sys.path.insert(0,str(ROOT/'benchmark/harness'))
        from tool_metrics import collect_tool_metrics
        identity=dict(runId='r',trialId='t',attemptId=1,recoveryEpoch=0,controlEpoch=0)
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);events=root/'events.jsonl';native=root/'native-schedule-timeline.json'
            events.write_text(''.join(json.dumps(dict(event=kind,identifier='cp',system='branchfs',monotonic_ns=at,identity=identity))+'\n' for kind,at in [('external-save-started',1000),('external-save-completed',9000)]))
            native.write_text(json.dumps([dict(event=kind,identifier='cp',system='branchfs',monotonic_ns=at) for kind,at in [('external-save-started',100),('external-save-completed',300)]]))
            result=collect_tool_metrics(events,[native])
            self.assertEqual(len(result['saves']),1)
            self.assertEqual(result['saves'][0]['duration']['value_ns'],200)

    def test_partial_save_scope_requires_compatible_proven_scope_for_overlap(self):
        events=[self.frame('provider.request',100,requestId='p'),self.frame('provider.end',200,requestId='p')]
        provider_scope=events[0]['identity']
        accepted=self.frame('agentsfs.tool.accepted',90,toolCallId='x',callId='native-x',toolName='write',accepted={})
        for changed,missing,mapped,want_overlap,reason in (
                ({'attemptId':2},'controlEpoch',False,False,'scope_conflict'),
                ({'recoveryEpoch':2},'trialId',True,False,'scope_conflict'),
                ({},'controlEpoch',False,False,'incomplete_save_scope_without_unique_native_call_mapping'),
                ({},'controlEpoch','ambiguous',False,'incomplete_save_scope_without_unique_native_call_mapping'),
                ({},'controlEpoch',True,True,None)):
            with self.subTest(changed=changed,missing=missing,mapped=mapped):
                identity=dict(provider_scope,**changed);identity.pop(missing)
                native=[dict(event='save_started',at_ns=150,clockDomain='worker-one',identity=identity,
                             run_id='r',owner_id='owner',sequence=1,call_id='native-x'),
                        dict(event='save_completed',at_ns=250,clockDomain='worker-one',identity=identity,
                             run_id='r',owner_id='owner',sequence=1)]
                calls=[accepted] if mapped else []
                if mapped == 'ambiguous':
                    calls.append(dict(accepted,identity=dict(accepted['identity'],controlEpoch=2)))
                result=self.project(events+calls,native)
                self.assertEqual(bool(result['overlaps']),want_overlap)
                if want_overlap:
                    self.assertEqual(result['overlaps'][0]['value_ns'],50)
                    self.assertEqual(result['saves'][0]['tool_key'],result['tools'][0]['key'])
                else:
                    self.assertEqual(result['quality']['overlap_scope_rejections'][0]['reason'],reason)


    def test_crab_actual_wrapper_slice_matches_existing_container_projection(self):
        # Source28 raw lines 67/200/205/207/209, stripped of args, results and
        # provider/model bodies; exact leaf identity/clock/seq/times retained.
        import copy
        frames = [{'event': 'crab-worker', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 1, 'recoveryEpoch': 0, 'controlEpoch': 1}, 'monotonic_ns': 43381113294630, 'sequence': 67, 'raw': {'event': 'pi-worker', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 0, 'recoveryEpoch': 0, 'controlEpoch': 0}, 'monotonic_ns': 43381055552942, 'sequence': 61, 'native': {'type': 'event', 'event': 'provider.request', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 1, 'recoveryEpoch': 0, 'controlEpoch': 1}, 'clockDomain': 'pi-worker-hrtime:d2cf691e-1e82-458b-9694-9574768d7ca2', 'monotonicNs': '43381055121361', 'seq': 25, 'requestId': '0d4cbb4d-ad7d-448b-8003-db6b1fc5b6e9:1'}}}, {'event': 'crab-worker', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 1, 'recoveryEpoch': 0, 'controlEpoch': 1}, 'monotonic_ns': 43382921832679, 'sequence': 200, 'raw': {'event': 'pi-worker', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 0, 'recoveryEpoch': 0, 'controlEpoch': 0}, 'monotonic_ns': 43382853921956, 'sequence': 191, 'native': {'type': 'event', 'event': 'provider.end', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 1, 'recoveryEpoch': 0, 'controlEpoch': 1}, 'clockDomain': 'pi-worker-hrtime:d2cf691e-1e82-458b-9694-9574768d7ca2', 'monotonicNs': '43382853507828', 'seq': 150, 'requestId': '0d4cbb4d-ad7d-448b-8003-db6b1fc5b6e9:1'}}}, {'event': 'crab-worker', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 1, 'recoveryEpoch': 0, 'controlEpoch': 1}, 'monotonic_ns': 43382924659009, 'sequence': 205, 'raw': {'event': 'pi-worker', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 0, 'recoveryEpoch': 0, 'controlEpoch': 0}, 'monotonic_ns': 43382856138310, 'sequence': 196, 'native': {'type': 'event', 'event': 'sdk', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 1, 'recoveryEpoch': 0, 'controlEpoch': 1}, 'clockDomain': 'pi-worker-hrtime:d2cf691e-1e82-458b-9694-9574768d7ca2', 'monotonicNs': '43382855942868', 'seq': 155, 'native': {'type': 'tool_execution_start', 'toolCallId': 'call_00_ET_4duV1yr11jhdvX07KeAG9259', 'toolName': 'read'}}}}, {'event': 'crab-worker', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 1, 'recoveryEpoch': 0, 'controlEpoch': 1}, 'monotonic_ns': 43382926004293, 'sequence': 207, 'raw': {'event': 'pi-worker', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 0, 'recoveryEpoch': 0, 'controlEpoch': 0}, 'monotonic_ns': 43382861013378, 'sequence': 198, 'native': {'type': 'event', 'event': 'tool.admitted', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 1, 'recoveryEpoch': 0, 'controlEpoch': 1}, 'clockDomain': 'pi-worker-hrtime:d2cf691e-1e82-458b-9694-9574768d7ca2', 'monotonicNs': '43382860738030', 'seq': 157, 'toolCallId': 'call_00_ET_4duV1yr11jhdvX07KeAG9259', 'toolName': 'read'}}}, {'event': 'crab-worker', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 1, 'recoveryEpoch': 0, 'controlEpoch': 1}, 'monotonic_ns': 43382927310372, 'sequence': 209, 'raw': {'event': 'pi-worker', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 0, 'recoveryEpoch': 0, 'controlEpoch': 0}, 'monotonic_ns': 43382876700549, 'sequence': 200, 'native': {'type': 'event', 'event': 'sdk', 'identity': {'runId': 'e0ec8b61b9c744bf8b65713180b4d338', 'trialId': '926b09ab2a0e478f8a971d281f3c0624', 'attemptId': 1, 'recoveryEpoch': 0, 'controlEpoch': 1}, 'clockDomain': 'pi-worker-hrtime:d2cf691e-1e82-458b-9694-9574768d7ca2', 'monotonicNs': '43382876140528', 'seq': 159, 'native': {'type': 'tool_execution_end', 'toolCallId': 'call_00_ET_4duV1yr11jhdvX07KeAG9259', 'toolName': 'read', 'isError': False, 'durationMs': 11}}}}]
        result = self.project(frames)
        self.assertEqual(len(result['tools']), 1)
        self.assertEqual(len(result['providers']), 1)
        container = copy.deepcopy(frames)
        for row in container:
            row['event'] = 'agentsfs-worker'
        equivalent = self.project(container)
        for key in ('tools', 'providers', 'groups'):
            self.assertEqual(result[key], equivalent[key])
        leaf = frames[2]['raw']['native']
        tool = result['tools'][0]
        self.assertEqual(tool['identity'], leaf['identity'])
        self.assertEqual(tool['durations']['visible']['clock_domain'], leaf['clockDomain'])
        self.assertEqual(tool['source_boundaries']['start'][0]['source_sequence'], leaf['seq'])
        self.assertIsNone(tool['arguments_bytes'])
        self.assertIsNone(tool['result_bytes'])
        # Another raw copy with a different transport timestamp must not count twice.
        duplicate = copy.deepcopy(frames)
        for row in duplicate:
            row['monotonic_ns'] += 100000
            row['identity']['attemptId'] = 999
        repeated = self.project(frames + duplicate)
        self.assertEqual(len(repeated['tools']), 1)
        self.assertEqual(len(repeated['providers']), 1)
        self.assertEqual(repeated['quality']['duplicate_events'], 5)
        copied_source = self.project(frames, frames)
        self.assertEqual(len(copied_source['tools']), 1)
        self.assertEqual(len(copied_source['providers']), 1)
        self.assertEqual(copied_source['quality']['duplicate_events'], 5)

    def test_crab_wrapper_never_borrows_outer_scope_clock_or_source_time(self):
        import copy
        identity = dict(runId='outer',trialId='outer',attemptId=99,recoveryEpoch=9,controlEpoch=9)
        def wrap(leaf):
            return dict(event='crab-worker',identity=identity,clockDomain='outer-clock',
                monotonic_ns=999999,sequence=99,raw=dict(event='pi-worker',identity=identity,native=leaf))
        start = self.frame('sdk',10,native=dict(type='tool_execution_start',toolCallId='same',toolName='read'))
        end = self.frame('sdk',30,native=dict(type='tool_execution_end',toolCallId='same',toolName='read',isError=False))
        for row in (start,end): row.pop('clockDomain')
        result = self.project([wrap(start),wrap(end)])
        self.assertEqual(len(result['tools']), 1)
        self.assertEqual(result['tools'][0]['durations']['visible']['reason'], 'source_clock_unavailable')
        self.assertEqual(result['tools'][0]['identity']['attemptId'], 1)
        missing = copy.deepcopy(start); missing.pop('identity')
        result = self.project([wrap(missing)])
        self.assertEqual(result['tools'], [])
        self.assertEqual(result['quality']['unscoped_tool_events'], 1)
        # Unknown/non-dict wrappers do not become measurements from outer fields.
        for bad in (dict(event='crab-worker',raw=None),dict(event='unknown-worker',raw=start)):
            self.assertEqual(self.project([bad])['tools'], [])
