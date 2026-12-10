"""Actual original sampler against synthetic, identity-bound Linux filesystems."""
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
import native_resource_collection as native


class Events:
    def __init__(self):
        self.rows = []

    def emit(self, kind, **fields):
        self.rows.append(dict(kind=kind, **fields))


class NativeResourceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.proc, self.cg = self.root/'proc', self.root/'cgroup'
        self.proc.mkdir()
        self.cg.mkdir()
        self.sid, self.pid = 'native-sandbox-17', 4242
        self.runtime_root = self.root/'owned-runtime'
        self.bundle = self.runtime_root/'bundles'/self.sid
        (self.bundle/'rootfs').mkdir(parents=True)
        (self.runtime_root/'runtime-state').mkdir()
        (self.bundle/'config.json').write_text(json.dumps({'root': {'path': 'rootfs'}}))
        self.domain = self.cg/'runc'/self.sid
        self.domain.mkdir(parents=True)
        self.counters(1000, 600, 400, 8192)
        self.process(self.pid, 100)
        own = self.proc/str(os.getpid())
        own.mkdir(exist_ok=True)
        (own/'cgroup').write_text('0::/\n')
        info = self.cg.stat()
        self.mountinfo = self.root/'mountinfo'
        self.mountinfo.write_text(f'29 23 {os.major(info.st_dev)}:{os.minor(info.st_dev)} / {self.cg} rw - cgroup2 cgroup rw\n')
        self.description = SimpleNamespace(runtime_name='runc', sandbox_id=self.sid,
            metadata={'bundle_path': str(self.bundle), 'rootfs_path': str(self.bundle/'rootfs')})
        self.state = SimpleNamespace(runtime_name='runc', sandbox_id=self.sid,
            pid=self.pid, status='running', bundle_path=str(self.bundle),
            metadata={'payload': {'id': self.sid, 'pid': self.pid, 'status': 'running', 'bundle': str(self.bundle)}})
        # Match RuntimeProxy's public API: it has no .paths property.
        self.runtime = SimpleNamespace(describe=lambda sid: self.description,
            inspect_runtime=lambda sid: self.state)
        self.events = Events()
        self.collector = native.NativeTaskResources(ROOT, self.root/'output', self.events,
            proc_root=self.proc, cgroup_root=self.cg, mountinfo=self.mountinfo, interval_sec=60)
        linux = patch.object(native.platform, 'system', return_value='Linux')
        linux.start()
        self.addCleanup(linux.stop)
        # Stop both actual sampling threads even if an assertion fails.
        self.addCleanup(self.collector.end)

    def process(self, pid, start):
        directory = self.proc/str(pid)
        directory.mkdir(exist_ok=True)
        fields = ['S'] + ['0']*49
        fields[11], fields[12], fields[19], fields[21] = map(str, (10, 5, start, 2))
        (directory/'stat').write_text(f'{pid} (native init) ' + ' '.join(fields) + '\n')
        (directory/'cgroup').write_text(f'0::/runc/{self.sid}\n')
        (self.domain/'cgroup.procs').write_text(str(pid)+'\n')

    def counters(self, total, user, system, peak):
        rows = [f'usage_usec {total}']
        if user is not None:
            rows.append(f'user_usec {user}')
        if system is not None:
            rows.append(f'system_usec {system}')
        (self.domain/'cpu.stat').write_text('\n'.join(rows)+'\n')
        (self.domain/'memory.current').write_text('4096\n')
        (self.domain/'memory.peak').write_text(str(peak)+'\n')

    def bind(self, phase='fresh'):
        return self.collector.bind(self.runtime, self.sid, self.runtime_root, phase=phase)

    def restore_pid(self):
        self.pid += 1
        self.process(self.pid, 200)
        self.state.pid = self.pid
        self.state.metadata['payload']['pid'] = self.pid

    def test_block_io_deltas_are_native_and_missing_logical_io_is_not_zero(self):
        (self.domain/'io.stat').write_text('8:0 rbytes=100 wbytes=200 rios=1 wios=2\n')
        self.bind()
        (self.domain/'io.stat').write_text('8:0 rbytes=170 wbytes=250 rios=3 wios=4\n')
        self.counters(4000,2600,1400,16384)
        result = self.collector.end()
        task = result['segments'][0]['metrics']['scopes']['task']
        self.assertIn('cgroup_block_io', task, 'native io.stat observations missing')
        self.assertEqual(task['cgroup_block_io']['rbytes']['value'], 70)
        self.assertEqual(task['cgroup_block_io']['wbytes']['value'], 50)
        self.assertIsNone(task['logical_file_io']['value'])
        self.assertIn('cache', task['cgroup_block_io']['basis'])

    def execution_resources(self):
        from resource_collection import TrialResources
        from events import EventLog
        (self.root/'trial').mkdir(exist_ok=True)
        resources = TrialResources(ROOT, self.root/'trial', EventLog(self.root/'trial-events', {}),
            proc_root=self.proc, cgroup_root=self.cg, system='Linux', interval_sec=60,
            execution=dict(collection_enabled=True, resource_sampling_interval_s=60))
        resources.task_window_collectors = [self.collector]
        self.addCleanup(resources.end)
        return resources

    def test_execution_endpoints_exclude_later_storage_and_scorer_growth(self):
        (self.domain/'io.stat').write_text('8:0 rbytes=100 wbytes=200 rios=1 wios=2\n')
        self.bind()
        resources = self.execution_resources()
        resources.begin_window('execution')
        self.counters(4000, 2600, 1400, 16384)
        (self.domain/'io.stat').write_text('8:0 rbytes=170 wbytes=250 rios=3 wios=4\n')
        resources.end_window('execution')
        sealed = json.loads(json.dumps(resources.windows[0]))
        task = sealed['counter_deltas']['task'][0]
        self.assertEqual(task['block_io'].get('rbytes', {}).get('value'), 70)
        self.assertEqual(task['block_io']['wbytes']['value'], 50)
        self.assertEqual(task['block_io']['rios']['value'], 2)
        self.assertEqual(task['metrics']['cpu_seconds']['value'], .003)
        self.assertEqual(task['sample_interval']['status'], 'ok')
        self.assertGreaterEqual(task['sample_begin_monotonic_ns'], sealed['begin_monotonic_ns'])
        self.assertGreaterEqual(task['sample_end_monotonic_ns'], sealed['end_monotonic_ns'])
        for phase in ('post_run_storage_collection', 'scorer'):
            resources.begin_window(phase)
            self.counters(9000, 5500, 3500, 32768)
            (self.domain/'io.stat').write_text('8:0 rbytes=900 wbytes=1000 rios=20 wios=30\n')
            resources.end_window(phase)
        self.assertEqual(resources.windows[0], sealed)
        self.assertNotIn('memory_peak_bytes', task['metrics'])

    def test_execution_io_failure_preserves_cpu_and_never_invents_zero(self):
        from resource_collection import window_counter_deltas
        for failure in ('missing', 'regressed', 'device-disappeared', 'malformed'):
            with self.subTest(failure=failure):
                self.counters(1000, 600, 400, 8192)
                (self.domain/'io.stat').write_text('8:0 rbytes=100 wbytes=200 rios=1 wios=2\n')
                if self.collector.active is None:
                    self.bind()
                resources = self.execution_resources()
                beginning = resources._task_window_sample()
                self.counters(4000, 2600, 1400, 16384)
                if failure == 'missing':
                    (self.domain/'io.stat').unlink()
                else:
                    (self.domain/'io.stat').write_text({'regressed':'8:0 rbytes=90 wbytes=250 rios=3 wios=4\n',
                        'device-disappeared':'8:1 rbytes=900 wbytes=1000 rios=20 wios=30\n',
                        'malformed':'8:0 rbytes=wrong\n'}[failure])
                ending = resources._task_window_sample()
                result = window_counter_deltas(dict(task_begin=beginning, task_end=ending))['task'][0]
                self.assertEqual(result['metrics']['cpu_seconds']['value'], .003)
                self.assertIn('rbytes', result['block_io'])
                self.assertIsNone(result['block_io']['rbytes']['value'])

    def test_execution_empty_device_sets_are_unavailable_but_explicit_zero_and_new_devices_are_valid(self):
        import copy
        from reporting import metric_rows
        from resource_collection import window_counter_deltas
        for case in ('empty', 'zero', 'new-device'):
            with self.subTest(case=case):
                self.counters(1000, 600, 400, 8192)
                path = self.domain/'io.stat'
                path.write_text('8:0 rbytes=0 wbytes=0 rios=0 wios=0\n' if case == 'zero' else '')
                if self.collector.active is None:
                    self.bind()
                resources = self.execution_resources()
                beginning = resources._task_window_sample()
                self.counters(4000, 2600, 1400, 16384)
                if case == 'new-device':
                    path.write_text('8:0 rbytes=0 wbytes=50 rios=0 wios=1\n')
                ending = resources._task_window_sample()
                row = dict(task_begin=beginning, task_end=ending)
                saved = copy.deepcopy(row)
                projected = window_counter_deltas(row)
                task = projected['task'][0]
                self.assertEqual(task['metrics']['cpu_seconds']['value'], .003)
                expected = None if case == 'empty' else 50 if case == 'new-device' else 0
                exported = next(value for value in metric_rows(projected) if value['metric'] == 'task.0.block_io.wbytes')
                self.assertEqual(exported['value'], expected)
                self.assertEqual(exported['status'], 'unavailable' if case == 'empty' else 'ok')
                if case == 'empty':
                    self.assertIn('no attributed', exported['reason'])
                    self.assertEqual(beginning[0]['block_io']['devices'], {})
                    self.assertEqual(ending[0]['block_io']['devices'], {})
                self.assertEqual(row, saved)

    def test_execution_changed_domain_or_invalid_time_refuses_counter_difference(self):
        import copy
        from resource_collection import window_counter_deltas
        self.bind()
        resources = self.execution_resources()
        beginning = resources._task_window_sample()
        self.assertIn('sampled_monotonic_ns', beginning[0])
        self.counters(4000, 2600, 1400, 16384)
        ending = resources._task_window_sample()
        for failure in ('domain', 'time', 'unit'):
            with self.subTest(failure=failure):
                changed = copy.deepcopy(ending)
                if failure == 'domain':
                    changed[0]['domain']['identity'][1] += 1
                elif failure == 'time':
                    changed[0]['sampled_monotonic_ns'] = beginning[0]['sampled_monotonic_ns']-1
                else:
                    changed[0]['native_counters']['cpu_usage_usec']['unit'] = 'seconds'
                result = window_counter_deltas(dict(task_begin=beginning, task_end=changed))['task'][0]
                self.assertIsNone(result['metrics']['cpu_seconds']['value'])

    def test_execution_replaced_actual_cgroup_is_not_observed_as_the_old_incarnation(self):
        self.bind()
        resources = self.execution_resources()
        resources.begin_window('execution')
        self.domain.rename(self.domain.with_name(self.sid+'-old'))
        self.domain.mkdir()
        self.process(self.pid, 100)
        self.counters(9000, 5500, 3500, 16384)
        resources.end_window('execution')
        ending = resources.windows[0]['task_end'][0]
        self.assertEqual(ending['status'], 'unavailable')
        self.assertIn('inode changed', ending['reason'])

    def test_execution_missing_initial_io_preserves_same_domain_cpu(self):
        from resource_collection import window_counter_deltas
        self.bind()
        resources = self.execution_resources()
        beginning = resources._task_window_sample()
        self.counters(4000, 2600, 1400, 16384)
        (self.domain/'io.stat').write_text('8:0 rbytes=170 wbytes=250 rios=3 wios=4\n')
        result = window_counter_deltas(dict(task_begin=beginning, task_end=resources._task_window_sample()))['task'][0]
        self.assertEqual(result['metrics']['cpu_seconds']['value'], .003)
        self.assertIsNone(result['block_io']['rbytes']['value'])

    def test_actual_sampler_task_cgroup_no_fabricated_docker_lifetime(self):
        self.bind()
        self.counters(4000, 2600, 1400, 16384)
        result = self.collector.end()
        measured = result['task_observed_interval']
        self.assertTrue(measured['qualified'])
        self.assertAlmostEqual(measured['metrics']['cpu_seconds']['value'], .003)
        self.assertAlmostEqual(measured['metrics']['cpu_user_seconds']['value'], .002)
        self.assertAlmostEqual(measured['metrics']['cpu_system_seconds']['value'], .001)
        self.assertEqual(measured['metrics']['memory_peak_bytes']['value'], 16384)
        original = result['segments'][0]['metrics']
        self.assertEqual(original['schema'], 'resource-metrics-v1')
        self.assertEqual(original['scopes']['task']['owned_container_lifetime']['cpu_seconds']['status'], 'unavailable')
        self.assertEqual(original['scopes']['task']['owned_container_lifetime']['container_count'], 0)
        self.assertGreaterEqual(original['sampling']['sample_count'], 2)
        self.assertIsNone(result['whole_trial_totals']['value'])
        self.assertTrue(all(row['value'] is None for row in result['other_domains'].values()))
        self.assertEqual(json.loads((self.root/'output/task-resources.json').read_text()), result)

    def test_restore_same_domain_exact_endpoints_do_not_double_count(self):
        self.bind()
        self.counters(3000, 1800, 1200, 9000)
        self.collector.before_restore()
        self.restore_pid()
        self.counters(5000, 3000, 2000, 10000)
        self.bind('restored')
        self.counters(9000, 5500, 3500, 12000)
        result = self.collector.end()
        metrics = result['task_observed_interval']['metrics']
        self.assertTrue(result['task_observed_interval']['qualified'])
        self.assertAlmostEqual(metrics['cpu_seconds']['value'], .008)
        self.assertAlmostEqual(metrics['cpu_user_seconds']['value'], .0049)
        self.assertAlmostEqual(metrics['cpu_system_seconds']['value'], .0031)
        self.assertEqual(metrics['memory_peak_bytes']['value'], 12000)
        self.assertEqual(result['restore_intervals'][0]['counters_delta']['cpu_usage_usec'], 2000)
        self.assertEqual([row['phase'] for row in result['segments']], ['fresh', 'restored'])

    def test_recreated_domain_keeps_segments_but_never_rebaselines_total(self):
        self.bind()
        self.counters(3000, 1800, 1200, 9000)
        self.collector.before_restore()
        self.domain.rename(self.domain.with_name(self.sid+'-retired'))
        self.domain.mkdir()
        self.restore_pid()
        self.counters(1000, 600, 400, 1000)
        self.bind('restored')
        self.counters(2000, 1200, 800, 2000)
        result = self.collector.end()
        self.assertTrue(all(row['qualified'] for row in result['segments']))
        self.assertFalse(result['restore_intervals'][0]['qualified'])
        self.assertFalse(result['task_observed_interval']['qualified'])
        self.assertTrue(all(row['value'] is None for row in result['task_observed_interval']['metrics'].values()))

    def test_counter_reset_same_inode_is_not_silently_zeroed(self):
        self.bind()
        self.counters(3000, 1800, 1200, 9000)
        self.collector.before_restore()
        self.restore_pid()
        self.counters(500, 300, 200, 1000)
        self.bind('restored')
        result = self.collector.end()
        self.assertFalse(result['restore_intervals'][0]['qualified'])
        self.assertIsNone(result['task_observed_interval']['metrics']['cpu_seconds']['value'])

    def test_pid_reuse_invalidates_live_segment(self):
        self.bind()
        self.process(self.pid, 101)
        result = self.collector.end()
        self.assertFalse(result['segments'][0]['qualified'])
        self.assertIn('PID identity changed', result['segments'][0]['identity_errors'][0])
        self.assertIsNone(result['task_observed_interval']['metrics']['cpu_seconds']['value'])

    def test_wrong_public_native_owner_rejected_before_sampling(self):
        self.state.metadata['payload']['id'] = 'other'
        with self.assertRaisesRegex(ValueError, 'public runc state'):
            self.bind()
        self.assertIsNone(self.collector.active)

    def test_ancestor_or_instrumentation_cgroup_rejected(self):
        (self.proc/str(os.getpid())/'cgroup').write_text(f'0::/runc/{self.sid}/observer\n')
        with self.assertRaisesRegex(ValueError, 'ancestor of instrumentation'):
            self.bind()
        (self.proc/str(os.getpid())/'cgroup').write_text('0::/\n')
        (self.domain/'cgroup.procs').write_text(f'{self.pid}\n{os.getpid()}\n')
        with self.assertRaisesRegex(ValueError, 'contains the collector'):
            self.bind()

    def test_missing_split_counters_are_unavailable_not_zero(self):
        self.counters(1000, None, None, 8192)
        self.bind()
        self.counters(2000, None, None, 9000)
        result = self.collector.end()
        metrics = result['task_observed_interval']['metrics']
        self.assertEqual(metrics['cpu_seconds']['value'], .001)
        self.assertIsNone(metrics['cpu_user_seconds']['value'])
        self.assertIsNone(metrics['cpu_system_seconds']['value'])

    def test_init_moved_outside_domain_invalidates_final_sample(self):
        self.bind()
        (self.proc/str(self.pid)/'cgroup').write_text('0::/other\n')
        result = self.collector.end()
        self.assertFalse(result['segments'][0]['qualified'])
        self.assertIsNone(result['task_observed_interval']['metrics']['cpu_seconds']['value'])

    def test_observed_mount_device_and_owned_oci_root_required(self):
        self.mountinfo.write_text(f'29 23 999:999 / {self.cg} rw - cgroup2 cgroup rw\n')
        with self.assertRaisesRegex(ValueError, 'mount device'):
            self.bind()
        info = self.cg.stat()
        self.mountinfo.write_text(f'29 23 {os.major(info.st_dev)}:{os.minor(info.st_dev)} / {self.cg} rw - cgroup2 cgroup rw\n')
        (self.bundle/'config.json').write_text(json.dumps({'root': {'path': '/foreign-root'}}))
        with self.assertRaisesRegex(ValueError, 'actual OCI root'):
            self.bind()

    def test_process_mapping_preserves_nonroot_mount_and_ambiguous_membership_refusal(self):
        mount = dict(self.collector._mount(),root='/delegated')
        membership = self.proc/str(self.pid)/'cgroup'
        membership.write_text(f'0::/delegated/runc/{self.sid}\n')
        self.assertEqual(self.collector._process_cgroup(self.pid,mount),self.domain)
        for raw in (f'0::/outside/runc/{self.sid}\n',f'0::/delegated/runc/{self.sid}\n0::/delegated/other\n'):
            membership.write_text(raw)
            with self.assertRaises(ValueError):self.collector._process_cgroup(self.pid,mount)

    def test_duplicate_cgroup_mount_records_remain_ambiguous(self):
        self.mountinfo.write_text(self.mountinfo.read_text()*2)
        with self.assertRaisesRegex(ValueError,'one observed'):
            self.collector._mount()

    def test_symlinked_cgroup_and_missing_instrumentation_membership_fail_closed(self):
        moved = self.domain.with_name(self.sid+'-actual')
        self.domain.rename(moved)
        self.domain.symlink_to(moved, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'symlinked'):
            self.bind()
        self.domain.unlink()
        moved.rename(self.domain)
        (self.proc/str(os.getpid())/'cgroup').unlink()
        with self.assertRaises(FileNotFoundError):
            self.bind()

    def test_restore_requires_explicit_sealed_native_boundary(self):
        with self.assertRaisesRegex(ValueError, 'distinguish creation and restore'):
            self.bind('restored')
        self.bind()
        self.collector.before_stop()
        with self.assertRaisesRegex(ValueError, 'pre-restore endpoint'):
            self.bind('restored')

    def test_unfinished_restore_keeps_qualified_segment_but_no_aggregate(self):
        self.bind()
        self.counters(3000,1800,1200,9000)
        self.collector.before_restore()
        self.state.status='missing'
        self.state.metadata['payload']['status']='missing'
        with self.assertRaisesRegex(ValueError,'public runc state'):
            self.bind('restored')
        result=self.collector.end()
        self.assertTrue(result['segments'][0]['qualified'])
        self.assertFalse(result['task_observed_interval']['qualified'])
        self.assertFalse(result['task_observed_interval']['complete_restore_segment_chain'])
        self.assertIsNone(result['task_observed_interval']['metrics']['cpu_seconds']['value'])

    def test_endpoint_peak_reset_after_sampler_end_is_unavailable(self):
        self.bind()
        self.counters(3000,1800,1200,12000)
        original_end=self.collector.active['sampler'].end
        def after_sample():
            report=original_end()
            self.counters(3000,1800,1200,9000)
            return report
        self.collector.active['sampler'].end=after_sample
        result=self.collector.end()
        self.assertTrue(result['task_observed_interval']['metrics']['cpu_seconds']['status']=='ok')
        self.assertIsNone(result['segments'][0]['memory_peak']['value'])
        self.assertIsNone(result['task_observed_interval']['metrics']['memory_peak_bytes']['value'])

    def test_endpoint_cpu_regression_after_final_sampler_read_is_unavailable(self):
        self.bind()
        self.counters(3000,1800,1200,12000)
        original_end=self.collector.active['sampler'].end
        def after_sample():
            report=original_end()
            self.counters(2000,1200,800,12000)
            return report
        self.collector.active['sampler'].end=after_sample
        result=self.collector.end()
        self.assertTrue(all(row['value'] is None for row in result['segments'][0]['cpu_interval'].values()))
        self.assertFalse(result['task_observed_interval']['qualified'])
        self.assertIsNone(result['task_observed_interval']['metrics']['cpu_seconds']['value'])

    def test_endpoint_inconsistent_split_retains_total_but_not_split(self):
        self.bind()
        self.counters(3000,1800,1200,12000)
        original_end=self.collector.active['sampler'].end
        def after_sample():
            report=original_end()
            self.counters(4000,3000,2000,12000)
            return report
        self.collector.active['sampler'].end=after_sample
        result=self.collector.end()
        metrics=result['task_observed_interval']['metrics']
        self.assertEqual(metrics['cpu_seconds']['value'],.003)
        self.assertIsNone(metrics['cpu_user_seconds']['value'])
        self.assertIsNone(metrics['cpu_system_seconds']['value'])

    def test_missing_optional_split_across_restore_keeps_total_and_peak(self):
        self.counters(1000,None,None,8192)
        self.bind()
        self.counters(3000,None,None,9000)
        self.collector.before_restore()
        self.restore_pid()
        self.counters(4000,None,None,10000)
        self.bind('restored')
        self.counters(6000,None,None,11000)
        result=self.collector.end()
        metrics=result['task_observed_interval']['metrics']
        self.assertTrue(result['task_observed_interval']['qualified'])
        self.assertEqual(metrics['cpu_seconds']['value'],.005)
        self.assertEqual(metrics['memory_peak_bytes']['value'],11000)
        self.assertIsNone(metrics['cpu_user_seconds']['value'])
        self.assertIsNone(metrics['cpu_system_seconds']['value'])

    def test_failed_shutdown_quiescence_invalidates_aggregate_not_raw_segments(self):
        self.bind()
        self.counters(3000,1800,1200,9000)
        receipt=dict(qualified=False,reason='shutdown not acknowledged',shutdown_acknowledged=False,
                     settled=False,controller_completed=False)
        self.collector.before_stop(quiescence=receipt)
        result=self.collector.end()
        self.assertTrue(result['segments'][0]['qualified'])
        self.assertFalse(result['task_observed_interval']['qualified'])
        self.assertEqual(result['final_quiescence'],receipt)
        self.assertIsNone(result['task_observed_interval']['metrics']['cpu_seconds']['value'])

    def test_actual_qualified_shutdown_receipt_survives_end(self):
        self.bind()
        receipt=dict(qualified=True,reason=None,shutdown_acknowledged=True,settled=True,controller_completed=True)
        self.collector.before_stop(quiescence=receipt)
        result=self.collector.end()
        self.assertTrue(result['task_observed_interval']['qualified'])
        self.assertEqual(result['final_quiescence'],receipt)
        with self.assertRaisesRegex(RuntimeError,'after publication'):
            self.collector.before_stop(quiescence={**receipt,'qualified':False})

    def owned_parent(self, *, delegation=True):
        self.assertTrue(hasattr(native, 'OwnedCrabResources'), 'stable owned CRAB parent missing')
        delegated = self.cg/'delegated'
        delegated.mkdir(exist_ok=True)
        (delegated/'cgroup.subtree_control').write_text('cpu memory pids')
        # The existing shared ancestor is occupied. Only the new P must be empty.
        (delegated/'cgroup.procs').write_text('9999\n')
        original_mkdir, original_stat = Path.mkdir, Path.stat
        def delegated_stat(path, *args, **kwargs):
            info = original_stat(path, *args, **kwargs)
            if path in (delegated, delegated/'cgroup.procs', delegated/'cgroup.subtree_control'):
                fields = {name: getattr(info, name) for name in dir(info) if name.startswith('st_')}
                # Synthetic delegated uid; preserve every other actual metadata field.
                return SimpleNamespace(**dict(fields, st_uid=1000))
            return info
        def cgroup_mkdir(path, *args, **kwargs):
            original_mkdir(path, *args, **kwargs)
            if path != delegated and path.is_relative_to(delegated):
                for name, value in {'cpu.stat':'usage_usec 0\nuser_usec 0\nsystem_usec 0\n',
                    'memory.current':'0', 'memory.peak':'0', 'cgroup.procs':'',
                    'cgroup.controllers':'cpu memory pids', 'cgroup.subtree_control':''}.items():
                    (path/name).write_text(value)
        owner = native.OwnedCrabResources(ROOT, self.root/'parent-output', self.events,
            delegated_parent=str(delegated) if delegation else None, proc_root=self.proc,
            cgroup_root=self.cg, mountinfo=self.mountinfo, interval_sec=60)
        with patch.object(Path, 'mkdir', cgroup_mkdir), patch.object(Path, 'stat', delegated_stat), \
                patch.object(Path, 'lstat', lambda path: delegated_stat(path, follow_symlinks=False)):
            owner.__enter__()
        self.addCleanup(lambda: owner.finish('test-cleanup', []))
        return owner

    def bind_parent_task_and_daemon(self, owner, *, parent_receipt=None):
        parent = Path(owner.receipt['cgroup_path'])
        daemon_pid = self.pid+100
        self.process(daemon_pid, 300)
        (self.proc/str(daemon_pid)/'cgroup').write_text('0::'+str(
            Path(owner.receipt['mount']['root'])/parent.relative_to(self.cg)/'native-helpers')+'\n')
        (parent/'native-helpers/cgroup.procs').write_text(str(daemon_pid)+'\n')
        owner.observe_daemon(daemon_pid)
        (parent/'native-helpers/cgroup.procs').write_text('')
        owner.receipt['daemon_shutdown'] = dict(pid=daemon_pid, exit_code=0, shutdown_requested=True, qualified=True)
        target = parent/('task-'+self.sid)
        self.domain.rename(target)
        self.domain = target
        (self.domain/'cgroup.procs').write_text(str(self.pid)+'\n')
        (self.proc/str(self.pid)/'cgroup').write_text('0::'+owner.task_cgroups_path(self.sid)+'\n')
        config = json.loads((self.bundle/'config.json').read_text())
        config['linux'] = {'cgroupsPath':owner.task_cgroups_path(self.sid)}
        (self.bundle/'config.json').write_text(json.dumps(config))
        self.collector.parent_receipt = parent_receipt if parent_receipt is not None else owner.receipt
        self.bind()

    def test_real_temporary_spec_copy_keeps_canonical_runtime_parent_binding_owner(self):
        import hashlib
        from temporary_state import prepare_spec, sandbox
        owner = self.owned_parent()
        base, image = 'sha256:'+'a'*64, 'sha256:'+'b'*64
        spec = dict(system='crab',image=image,workdir='/app',
            temporary_state_profile=dict(id='workspace-temp-alias-v1',backing_root='.agentsfs-tmp',base_image_id=base),
            native_environment=dict(owned_parent_resources=owner.receipt,immutable_metadata=['original']))
        image_receipt = self.root/'profile.json'
        image_receipt.write_text(json.dumps(dict(derived_image_id=image,sandbox=sandbox(spec),
            base_execution_contract_preserved=True,rootfs_provenance=dict(complete_base_prefix_verified=True))))
        spec['temporary_image_receipt'] = dict(path=str(image_receipt),sha256=hashlib.sha256(image_receipt.read_bytes()).hexdigest())
        prepared = prepare_spec(ROOT, spec, self.root/'unused-preparation')
        prepared = prepare_spec(ROOT, prepared, self.root/'unused-second-preparation')
        self.assertIsNot(prepared,spec)
        self.assertIsNot(prepared['native_environment'],spec['native_environment'])
        prepared['native_environment']['immutable_metadata'].append('copied-only')
        self.assertEqual(spec['native_environment']['immutable_metadata'],['original'])
        # Environment inspection shallow-copies this mapping, so the validated
        # runtime parent must still be the exact outer owner after preparation.
        inspected = dict(prepared['native_environment'])
        self.bind_parent_task_and_daemon(owner,parent_receipt=inspected['owned_parent_resources'])
        self.assertEqual(len(owner.receipt.get('task_bindings',[])),1,
                         'real task binding disappeared into a copied runtime parent receipt')
        self.assertIs(inspected['owned_parent_resources'],owner.receipt)
        self.assertEqual(owner.receipt['task_bindings'][0]['init']['pid'],self.pid)
        self.collector.before_stop()
        (self.domain/'cgroup.procs').write_text('')
        self.assertTrue(owner.finish('completed',[])['task_membership_qualified'])
        self.assertEqual(json.loads(json.dumps(owner.receipt))['owner_token'],owner.receipt['owner_token'])

    def test_owned_parent_missing_delegation_is_explicit_unavailable_without_fallback(self):
        owner = self.owned_parent(delegation=False)
        self.assertEqual(owner.helper_command(['daemon']), ['daemon'])
        self.assertIsNone(owner.task_cgroups_path(self.sid))
        result = owner.finish('completed', [])
        self.assertFalse(result['qualified'])
        self.assertIsNone(result['metrics']['cpu_seconds']['value'])
        self.assertIn('delegat', result['reason'])
        self.assertEqual(list((self.cg/'delegated').iterdir()).__len__(), 2)

    def test_owned_parent_continuous_cpu_peak_survive_task_replacement_without_io(self):
        owner = self.owned_parent()
        parent = Path(owner.receipt['cgroup_path'])
        self.assertEqual((parent/'cgroup.subtree_control').read_text(), '+cpu +memory +pids')
        self.assertEqual((self.cg/'delegated/cgroup.subtree_control').read_text(), 'cpu memory pids')
        self.assertTrue(owner.task_cgroups_path(self.sid).endswith('/task-native-sandbox-17'))
        self.assertEqual(owner.helper_command(['daemon'])[-3:],
            [str(parent/'native-helpers'), '--', 'daemon'])
        self.bind_parent_task_and_daemon(owner)
        self.counters(3000,1800,1200,9000)
        self.collector.before_restore()
        self.domain.rename(self.cg/'retired-task')
        self.domain.mkdir()
        self.restore_pid()
        (self.proc/str(self.pid)/'cgroup').write_text('0::'+owner.task_cgroups_path(self.sid)+'\n')
        self.counters(1000,600,400,1000)
        self.bind('restored')
        self.counters(2000,1200,800,2000)
        self.collector.before_stop()
        (self.domain/'cgroup.procs').write_text('')
        # Native parent counters include work in a retired child and restore helpers.
        (parent/'cpu.stat').write_text('usage_usec 13000\nuser_usec 8000\nsystem_usec 5000\n')
        (parent/'memory.peak').write_text('65536')
        result = owner.finish('completed', [])
        self.assertTrue(result['qualified'], result)
        self.assertEqual(result['scope'], 'owned-runtime-task-domain')
        self.assertEqual(result['metrics']['cpu_seconds']['value'], .013)
        self.assertEqual(result['metrics']['memory_peak_bytes']['value'], 65536)
        self.assertIsNone(result['metrics']['block_io']['rbytes']['value'])
        self.assertFalse(result['additive_with_task_segments'])
        self.assertIsNone(result['whole_trial_totals']['value'])
        self.assertEqual(owner.finish('other', []), result)

    def test_replaced_helper_leaf_is_preserved_and_invalidates_owned_domain(self):
        owner = self.owned_parent()
        helper = Path(owner.receipt['cgroup_path'])/'native-helpers'
        helper.rename(helper.with_name('retired-helper'))
        helper.mkdir()
        (helper/'cgroup.procs').write_text('')
        result = owner.finish('completed', [])
        self.assertFalse(result['qualified'])
        self.assertTrue(helper.exists())
        self.assertIn('helper', result['reason'])

    def test_root_owned_shared_slice_is_never_inferred_as_delegation_under_sudo(self):
        owner = self.owned_parent()
        delegated = self.cg/'delegated'
        original = Path.lstat
        def root_owned(path, *args, **kwargs):
            info = original(path, *args, **kwargs)
            return SimpleNamespace(st_uid=0, st_mode=info.st_mode) if path == delegated else info
        with patch.object(Path, 'lstat', root_owned):
            proof = native.inspect_crab_delegation(str(delegated), cgroups=self.cg, mountinfo=self.mountinfo)
        self.assertEqual(proof['status'], 'unavailable')
        self.assertIn('non-root', proof['reason'])

    def test_parent_report_keeps_available_cpu_and_child_diagnostics_nonadditive(self):
        from resource_collection import finalize_crab_resource_outputs
        from reporting import trial_data
        owner = self.owned_parent()
        self.bind_parent_task_and_daemon(owner)
        self.counters(3000,1800,1200,10000)
        self.collector.before_stop()
        child = self.collector.end()
        (self.domain/'cgroup.procs').write_text('')
        parent = Path(owner.receipt['cgroup_path'])
        (parent/'cpu.stat').write_text('usage_usec 17000\nuser_usec 10000\nsystem_usec 7000\n')
        (parent/'memory.peak').write_text('65536')
        summary = owner.finish('completed', [])
        output = self.root/'report-output'
        (output/'native').mkdir(parents=True)
        (output/'native/task-resources.json').write_text(json.dumps(child))
        (output/'manifest.json').write_text(json.dumps(dict(system='crab')))
        (output/'trial-resources.json').write_text(json.dumps(dict(roles=dict(task={},native_daemon={}))))
        finalize_crab_resource_outputs(output, summary)
        manifest = json.loads((output/'manifest.json').read_text())
        report = trial_data(ROOT, output, manifest)
        parent_row = report['owned_runtime_resources']
        self.assertTrue(parent_row['qualified'])
        self.assertEqual(parent_row['metrics']['cpu_seconds']['value'], .017)
        self.assertIsNone(parent_row['metrics']['block_io']['rbytes']['value'])
        self.assertEqual(report['trial_resources']['roles']['task']['included_in'], 'owned-runtime-task-domain')
        self.assertFalse(report['resources'][0]['additive_with_parent'])
        self.assertEqual(report['resources'][0]['native_task_observed_interval']['metrics']['cpu_seconds']['value'], .002)
        self.assertIsNone(report['trial_resources']['whole_trial_totals']['value'])

    def test_required_registered_acceptance_fails_after_late_parent_identity_loss(self):
        from resource_collection import finalize_crab_resource_outputs
        owner = self.owned_parent()
        self.bind_parent_task_and_daemon(owner)
        self.collector.before_stop()
        (self.domain/'cgroup.procs').write_text('')
        parent = Path(owner.receipt['cgroup_path'])
        parent.rename(parent.with_name(parent.name+'-retired'))
        parent.mkdir()
        summary = owner.finish('completed', [])
        output = self.root/'required-fixture'
        output.mkdir()
        manifest = dict(system='registered-recovery',method='crab',status='passed',
            native_recovery_qualified=True,accounting_probe=dict(qualified=True),
            required_parent_accounting=dict(required=True,functional_status='passed',status='pending_outer_finalization'))
        (output/'manifest.json').write_text(json.dumps(manifest))
        finalize_crab_resource_outputs(output, summary)
        final = json.loads((output/'manifest.json').read_text())
        self.assertEqual(final['status'],'failed','late unavailable parent must fail required acceptance')
        self.assertTrue(final['native_recovery_qualified'],'functional recovery evidence must remain separate')
        self.assertFalse(final['required_parent_accounting']['qualified'])
        self.assertIn('identity',final['required_parent_accounting']['parent_reason'])
        ordinary = self.root/'ordinary-fixture'
        ordinary.mkdir()
        (ordinary/'manifest.json').write_text(json.dumps(dict(system='registered-recovery',method='crab',status='passed')))
        finalize_crab_resource_outputs(ordinary, summary)
        self.assertEqual(json.loads((ordinary/'manifest.json').read_text())['status'],'passed')

    def test_parent_missing_peak_does_not_erase_valid_continuous_cpu(self):
        owner = self.owned_parent()
        self.bind_parent_task_and_daemon(owner)
        self.collector.before_stop()
        (self.domain/'cgroup.procs').write_text('')
        parent = Path(owner.receipt['cgroup_path'])
        (parent/'cpu.stat').write_text('usage_usec 12000\nuser_usec 8000\nsystem_usec 4000\n')
        (parent/'memory.peak').unlink()
        result = owner.finish('completed', [])
        self.assertEqual(result['metrics']['cpu_seconds']['value'], .012)
        self.assertIsNone(result['metrics']['memory_peak_bytes']['value'])
        self.assertFalse(result['qualified'])

    def test_parent_requires_actual_role_membership_and_retains_raw_counters(self):
        owner = self.owned_parent()
        parent = Path(owner.receipt['cgroup_path'])
        (parent/'cpu.stat').write_text('usage_usec 12000\nuser_usec 8000\nsystem_usec 4000\n')
        result = owner.finish('completed', [])
        self.assertFalse(result['qualified'])
        self.assertIsNone(result['metrics']['cpu_seconds']['value'])
        self.assertEqual(result['raw_metrics']['scopes']['owned_runtime']['cgroup_cpu_seconds']['value'], .012)
        self.assertIn('membership bindings', result['reason'])
        self.assertTrue(parent.exists(), 'unqualified ownership evidence must be retained')

    def test_parent_finalizer_preserves_sample_before_exact_empty_cgroup_removal(self):
        owner = self.owned_parent()
        self.bind_parent_task_and_daemon(owner)
        self.collector.before_stop()
        (self.domain/'cgroup.procs').write_text('')
        parent = Path(owner.receipt['cgroup_path'])
        (parent/'cpu.stat').write_text('usage_usec 17000\nuser_usec 10000\nsystem_usec 7000\n')
        (parent/'memory.peak').write_text('65536')
        (parent/'native-helpers/cgroup.procs').write_text(str(self.pid+100)+'\n')
        def helper_exit(_seconds):
            (parent/'cpu.stat').write_text('usage_usec 19000\nuser_usec 12000\nsystem_usec 7000\n')
            (parent/'native-helpers/cgroup.procs').write_text('')
        # Real cgroupfs removes its virtual control files with rmdir. Simulate
        # only that kernel filesystem behavior, retaining the real finalizer.
        rmdir, removed = Path.rmdir, []
        def kernel_rmdir(path):
            self.assertTrue(path.is_relative_to(parent))
            self.assertFalse(owner.sampler._active, 'sampling must finish before removing P')
            for child in path.iterdir():
                if child.is_file(): child.unlink()
            removed.append(path)
            rmdir(path)
        with patch.object(Path, 'rmdir', kernel_rmdir), patch.object(native.time, 'sleep', helper_exit):
            result = owner.finish('completed', [])
        self.assertTrue(result['qualified'])
        self.assertTrue(result['cleanup_qualified'])
        self.assertEqual(result['metrics']['cpu_seconds']['value'], .019)
        self.assertEqual(removed[-1], parent)
        self.assertFalse(parent.exists())
        self.assertTrue((self.cg/'delegated').exists())
        from resource_collection import finalize_crab_resource_outputs
        output = self.root/'qualified-registered-fixture'
        output.mkdir()
        (output/'manifest.json').write_text(json.dumps(dict(system='registered-recovery',method='crab',
            status='pending_parent_accounting', accounting_probe=dict(qualified=True),
            required_parent_accounting=dict(required=True,functional_status='passed'))))
        finalize_crab_resource_outputs(output, result)
        missing = json.loads((output/'manifest.json').read_text())
        self.assertEqual(missing['status'],'failed','required accounting must also require ancestor guard proof')
        result['runc_controller_guard'] = dict(status='ready',final=dict(qualified=True))
        (output/'manifest.json').write_text(json.dumps(dict(system='registered-recovery',method='crab',
            status='pending_parent_accounting',accounting_probe=dict(qualified=True),
            required_parent_accounting=dict(required=True,functional_status='passed'))))
        finalize_crab_resource_outputs(output, result)
        settled = json.loads((output/'manifest.json').read_text())
        self.assertEqual(settled['status'],'passed')
        self.assertTrue(settled['required_parent_accounting']['qualified'])
        self.assertIsNone(settled['owned_runtime_resources']['metrics']['block_io']['rbytes']['value'])

    def test_owned_parent_replaced_inode_cannot_publish_final_counters(self):
        owner = self.owned_parent()
        parent = Path(owner.receipt['cgroup_path'])
        parent.rename(parent.with_name(parent.name+'-retired'))
        parent.mkdir()
        result = owner.finish('completed', [])
        self.assertFalse(result['qualified'])
        self.assertIsNone(result['metrics']['cpu_seconds']['value'])
        self.assertIn('identity', result['reason'])
        self.assertTrue(parent.exists(), 'replacement must not be removed')

    def test_explicit_parent_receipt_is_required_for_task_prefixed_membership(self):
        owner = self.owned_parent()
        parent = Path(owner.receipt['cgroup_path'])
        target = parent/('task-'+self.sid)
        self.domain.rename(target)
        self.domain = target
        (self.proc/str(self.pid)/'cgroup').write_text('0::'+owner.task_cgroups_path(self.sid)+'\n')
        config = json.loads((self.bundle/'config.json').read_text())
        config['linux'] = {'cgroupsPath':owner.task_cgroups_path(self.sid)}
        (self.bundle/'config.json').write_text(json.dumps(config))
        with self.assertRaisesRegex(ValueError, 'specific to this native sandbox'):
            self.bind()
        self.collector.parent_receipt = owner.receipt
        binding = self.bind()
        self.assertEqual(binding['parent_owner_token'], owner.receipt['owner_token'])
        self.assertEqual(binding['cgroup_path'], str(target))
        self.collector.before_stop()
        (self.domain/'cgroup.procs').write_text('')
        owner.finish('completed', [])

    def test_runtime_parent_finalization_follows_daemon_exit_and_rebinds_export(self):
        import contextlib
        import hashlib
        import native_environment
        from evidence import finish_export
        self.assertTrue(hasattr(native_environment, 'owned_crab_runtime'), 'outer runtime accounting context missing')
        output = self.root/'runtime-output'
        calls = []
        environment = dict(owner='agentsfs-pi-native')
        results = []
        @contextlib.contextmanager
        def daemon(env, *, resources=None, checkpoint_storage_config=None, gate_log=False):
            self.assertIsNone(checkpoint_storage_config)
            self.assertFalse(gate_log)
            calls.append('daemon-start')
            self.assertEqual(resources.receipt['status'], 'unavailable')
            try:
                yield env
            finally:
                calls.append('daemon-exit')
                (output/'events.jsonl').write_text('drained\n')
        with patch.object(native_environment, 'owned_crab_daemon', daemon):
            with native_environment.owned_crab_runtime(ROOT, output, environment, start_daemon=True, results=results):
                output.mkdir()
                (output/'native').mkdir()
                (output/'native/task-resources.json').write_text(json.dumps(dict(
                    scope='diagnostic task', task_observed_interval=dict(qualified=False))))
                (output/'trial-resources.json').write_text(json.dumps(dict(roles=dict(task={},native_daemon={}),
                    whole_trial_totals=dict(status='unavailable',value=None))))
                (output/'events.jsonl').write_text('before-daemon-exit\n')
                export = finish_export(output, {}, {}, {'sha256':'source'})
                fixture = dict(system='registered-recovery',method='crab',status='passed',evidence_export=export,
                    accounting_probe=dict(qualified=True),required_parent_accounting=dict(required=True,functional_status='passed'))
                results.append(fixture)
                (output/'manifest.json').write_text(json.dumps(fixture))
                self.assertFalse((output/'owned-crab-parent.json').exists())
        self.assertEqual(calls, ['daemon-start','daemon-exit'])
        manifest = json.loads((output/'manifest.json').read_text())
        self.assertFalse(manifest['owned_runtime_resources']['qualified'])
        self.assertEqual(manifest['status'],'failed')
        self.assertEqual(results[0]['status'],'failed')
        trial = json.loads((output/'trial-resources.json').read_text())
        self.assertEqual(trial['roles']['task']['included_in'], 'owned-runtime-task-domain')
        self.assertFalse(trial['roles']['task']['additive'])
        exported = json.loads((output/'evidence-export.json').read_text())
        rows = {row['relative_path']:row for row in exported['raw_logs']}
        self.assertEqual(rows['events.jsonl']['sha256'], hashlib.sha256(b'drained\n').hexdigest())
        for relative in ('task-resources.json','trial-resources.json','owned-crab-parent.json'):
            path = output/'native'/relative if relative=='task-resources.json' else output/relative
            key = str(path.relative_to(output))
            self.assertEqual(rows[key]['sha256'], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertNotIn('owned_parent_resources', environment)

    def test_empty_or_non_linux_has_no_inferred_zero_total(self):
        with patch.object(native.platform, 'system', return_value='Darwin'):
            with self.assertRaisesRegex(RuntimeError, 'require Linux'):
                self.bind()
        result = self.collector.end()
        self.assertFalse(result['task_observed_interval']['qualified'])
        self.assertIsNone(result['task_observed_interval']['metrics']['cpu_seconds']['value'])


if __name__ == '__main__':
    unittest.main()
