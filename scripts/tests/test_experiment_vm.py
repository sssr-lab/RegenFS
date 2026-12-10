"""Local fail-closed lifecycle contracts; QEMU/guest qualification is separate."""
import importlib.util
import hashlib
import os
import subprocess
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
import argparse
import shutil
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[2] / 'debian13-qemu/experiment-vm.py'


def load():
    spec = importlib.util.spec_from_file_location('experiment_vm', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def score(reward=0):
    return dict(acceptance='verified', official_score=dict(status='failed' if reward == 0 else 'passed', reward=reward,
                qualified=True, grader_execution='completed', container_removed=False, retained_owner_cleanup_required=True))


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.exists(), 'one-time VM lifecycle entry is absent')
        self.m = load()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def test_qemu_names_its_vcpu_threads_and_the_process_matcher_still_finds_it(self):
        # The sampler finds vCPU threads by their "CPU N/KVM" names, which QEMU
        # gives only with debug-threads=on; vm-env.sh must still match that name.
        import subprocess
        import sys
        here = Path(self.m.__file__).resolve().parent
        self.assertIn('-name "$VM_NAME,debug-threads=on"', (here / 'start.sh').read_text())
        vm_dir = self.root / 'vm'
        vm_dir.mkdir()
        argv = ['qemu-system-x86_64', '-c', 'import time; time.sleep(30)', '-name', 'debian13-test,debug-threads=on',
                '-chardev', 'socket,path=%s/qga.sock,server=on,wait=off,id=qga0' % vm_dir.resolve()]
        process = subprocess.Popen(argv, executable=sys.executable, cwd='/')
        try:
            matcher = subprocess.run(['bash', '-c', 'VM_DIR="$1"; VM_NAME=debian13-test; source <(sed -n "/^vm_pid_matches()/,/^}/p" "$2"); vm_pid_matches "$3"',
                                      'match', str(vm_dir), str(here / 'vm-env.sh'), str(process.pid)])
            other = subprocess.run(['bash', '-c', 'VM_DIR="$1"; VM_NAME=debian13-other; source <(sed -n "/^vm_pid_matches()/,/^}/p" "$2"); vm_pid_matches "$3"',
                                    'match', str(vm_dir), str(here / 'vm-env.sh'), str(process.pid)])
        finally:
            process.kill()
            process.wait()
        self.assertEqual((matcher.returncode, other.returncode), (0, 1))

    def test_cpufreq_state_reads_governors_limits_and_boost_without_changing_them(self):
        cpu = self.root / 'cpu'
        def policy(index, governor, low, high):
            path = cpu / 'cpufreq' / ('policy%d' % index); path.mkdir(parents=True)
            for name, value in (('scaling_governor', governor), ('scaling_driver', 'intel_cpufreq'),
                                ('scaling_min_freq', low), ('scaling_max_freq', high),
                                ('cpuinfo_min_freq', 800000), ('cpuinfo_max_freq', 3900000)):
                (path / name).write_text('%s\n' % value)
        self.assertIsNone(self.m.cpufreq_state(cpu))
        self.assertIn('no cpufreq policy', self.m.formal_cpu_governor(None))
        policy(0, 'performance', 1200000, 3900000); policy(1, 'powersave', 800000, 3000000)
        (cpu / 'intel_pstate').mkdir(); (cpu / 'intel_pstate/no_turbo').write_text('0\n')
        (cpu / 'intel_pstate/status').write_text('passive\n')
        before = sorted((path, path.read_bytes()) for path in cpu.rglob('*') if path.is_file())
        state = self.m.cpufreq_state(cpu)
        self.assertEqual(state, dict(policies=2, governors=['performance', 'powersave'], drivers=['intel_cpufreq'],
                                     scaling_min_khz=[800000, 1200000], scaling_max_khz=[3000000, 3900000],
                                     cpuinfo_min_khz=[800000], cpuinfo_max_khz=[3900000], boost=True, intel_pstate='passive'))
        self.assertEqual(self.m.formal_cpu_governor(state), 'host CPU governor is performance,powersave, not performance')
        self.assertEqual(sorted((path, path.read_bytes()) for path in cpu.rglob('*') if path.is_file()), before)
        (cpu / 'cpufreq/policy1/scaling_governor').write_text('performance\n')
        (cpu / 'cpufreq/boost').write_text('0\n')  # acpi-cpufreq's switch is read first
        state = self.m.cpufreq_state(cpu)
        self.assertEqual((state['governors'], state['boost']), (['performance'], False))
        self.assertIsNone(self.m.formal_cpu_governor(state))

    def test_host_cpu_samples_find_vcpu_threads_by_name(self):
        import threading
        (self.root/'debian13.pid').write_text(str(os.getpid()))
        named, release = threading.Event(), threading.Event()

        def vcpu():
            Path('/proc/self/task', str(threading.get_native_id()), 'comm').write_text('CPU 0/KVM')
            named.set()
            release.wait()
        thread = threading.Thread(target=vcpu)
        thread.start()
        named.wait()
        try:
            with self.m.host_cpu_samples(self.root, self.root/'host-cpu.jsonl'):
                pass
        finally:
            release.set()
            thread.join()
        header, sample = [json.loads(line) for line in (self.root/'host-cpu.jsonl').read_text().splitlines()]
        self.assertEqual(header['interval_s'], self.m.CPU_SAMPLE_SECONDS)
        # Every row records the host's cpufreq state with its samples.
        self.assertEqual(header['cpufreq'], self.m.cpufreq_state())
        self.assertIn('cpufreq', header)
        self.assertEqual(len(sample['khz']), len(list(Path('/sys/devices/system/cpu').glob('cpu[0-9]*'))))
        self.assertEqual([type(value) for value in sample['vcpu'][0]], [int, int])
        self.assertEqual(len(sample['vcpu']), 1)

    def test_valid_zero_is_complete_but_unknown_scorer_and_cleanup_retain(self):
        self.assertTrue(self.m.score_complete(score()))
        self.assertTrue(self.m.score_complete(score(None)))
        for change in ({'qualified': False}, {'grader_execution': 'unknown'},
                       {'timed_out': True}, {'status': 'infrastructure_error'}):
            with self.subTest(change=change):
                candidate = score()
                candidate['official_score'].update(change)
                self.assertFalse(self.m.score_complete(candidate))

    def test_a_timed_out_original_verifier_is_a_complete_scored_failure(self):
        timed = dict(acceptance='verified', official_score=dict(status='failed', reward=None, task_success=False,
            qualified=True, grader_execution='timed_out', timed_out=True, failure_reason='original_verifier_timeout'))
        self.assertTrue(self.m.score_complete(timed))
        for change in (dict(outer_timed_out=True), dict(qualified=False), dict(status='infrastructure_error'),
                       dict(grader_execution='infrastructure_error'), dict(task_success=None)):
            with self.subTest(change=change):
                self.assertFalse(self.m.score_complete(dict(timed, official_score=dict(timed['official_score'], **change))))
        self.assertFalse(self.m.score_complete(dict(timed, evidence_export_error='lost')))

    def test_a_row_stopped_for_storage_is_complete_without_a_grader_run(self):
        stopped = dict(acceptance='storage_exhausted', official_score=dict(
            status='not_graded', grader_execution='not_run', qualified=False, task_success=False))
        self.assertTrue(self.m.score_complete(stopped))
        self.assertTrue(self.m.score_complete(dict(stopped, acceptance='native_restore_failed')))
        self.assertTrue(self.m.score_complete(dict(stopped, acceptance='native_checkpoint_failed')))
        for change in (dict(acceptance='infrastructure_error'), dict(evidence_export_error='lost')):
            with self.subTest(change=change):
                self.assertFalse(self.m.score_complete(dict(stopped, **change)))
        self.assertFalse(self.m.score_complete(dict(stopped, official_score=dict(
            stopped['official_score'], task_success=None))))

    def test_export_rejects_path_escape_symlinks_and_duplicate_members(self):
        for names, kind in [(['../outside'], None), (['/outside'], None),
                            (['safe', 'safe'], None), (['safe'], tarfile.SYMTYPE),
                            (['safe'], tarfile.LNKTYPE)]:
            with self.subTest(names=names, kind=kind):
                archive = self.root / 'bad.tar'
                with tarfile.open(archive, 'w') as out:
                    for name in names:
                        entry = tarfile.TarInfo(name)
                        if kind:
                            entry.type = kind
                            entry.linkname = '/etc/passwd'
                        else:
                            entry.size = 1
                        out.addfile(entry, io.BytesIO(b'x') if not kind else None)
                destination = self.root / ('export-' + str(len(list(self.root.iterdir()))))
                with self.assertRaises(ValueError):
                    self.m.extract_export(archive, destination, 1000)
        self.assertFalse((self.root / 'outside').exists())

    def test_export_hashes_real_bytes_and_enforces_size_limit(self):
        archive = self.root / 'good.tar'
        with tarfile.open(archive, 'w') as out:
            entry = tarfile.TarInfo('results/score.json')
            entry.size = 3
            out.addfile(entry, io.BytesIO(b'abc'))
        manifest = self.m.extract_export(archive, self.root / 'out', 3)
        self.assertEqual(manifest['results/score.json']['sha256'],
                         'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
        self.assertEqual((self.root / 'out/results/score.json').read_bytes(), b'abc')
        with self.assertRaises(ValueError):
            self.m.extract_export(archive, self.root / 'too-big', 2)

    def test_owned_cleanup_refuses_replacement_symlink_and_active_vm(self):
        vm = self.root / 'vm'
        vm.mkdir(mode=0o700)
        disk = vm / 'system.qcow2'
        disk.write_bytes(b'owned')
        receipt = {'work_disks': {str(disk): self.m.file_identity(disk)}}
        with mock.patch.object(self.m, 'vm_stopped', return_value=False):
            with self.assertRaises(ValueError):
                self.m.cleanup_disks(vm, receipt)
        self.assertTrue(disk.exists())
        original = vm / 'original'
        disk.rename(original)
        disk.symlink_to(original)
        with mock.patch.object(self.m, 'vm_stopped', return_value=True):
            with self.assertRaises(ValueError):
                self.m.cleanup_disks(vm, receipt)
        self.assertEqual(original.read_bytes(), b'owned')

    def test_owned_cleanup_unlinks_only_recorded_disks_and_preserves_results(self):
        vm = self.root / 'vm'
        vm.mkdir(mode=0o700)
        disk = vm / 'system.qcow2'
        disk.write_bytes(b'owned')
        other = vm / 'other.qcow2'
        other.write_bytes(b'keep')
        receipt = {'work_disks': {str(disk): self.m.file_identity(disk)}}
        with mock.patch.object(self.m, 'vm_stopped', return_value=True):
            self.m.cleanup_disks(vm, receipt)
        self.assertFalse(disk.exists())
        self.assertEqual(other.read_bytes(), b'keep')

    def test_cleanup_returns_a_borrowed_slot_disk_and_unlinks_only_the_overlay(self):
        vm = self.root / 'vm'
        vm.mkdir(mode=0o700)
        overlay = vm / 'system.qcow2'
        overlay.write_bytes(b'owned')
        operation = self.root / 'storage' / ('afs-eval-' + '0' * 32)
        operation.mkdir(parents=True, mode=0o700)
        disk = operation / 'disk.raw'
        disk.write_bytes(b'slot')
        state = {'work_disks': {str(overlay): self.m.file_identity(overlay), str(disk): self.m.file_identity(disk)},
                 'raw_disk': {'path': str(disk), 'slot': {'root': '/slot', 'generation': 1}}}
        helper = mock.Mock()
        with mock.patch.object(self.m, 'vm_stopped', return_value=True), \
             mock.patch.object(self.m, 'load_disk_helper', return_value=helper):
            self.m.cleanup_disks(vm, state)
        helper.slot_release.assert_called_once_with(str(vm))
        self.assertFalse(overlay.exists())
        self.assertEqual(disk.read_bytes(), b'slot')  # moved back by the helper, never unlinked here
        state.pop('raw_disk')
        overlay.write_bytes(b'owned')
        state['work_disks'][str(overlay)] = self.m.file_identity(overlay)
        with mock.patch.object(self.m, 'vm_stopped', return_value=True):
            self.m.cleanup_disks(vm, state)
        self.assertFalse(disk.exists())

    def test_run_id_and_guest_paths_reject_escape_and_checkpoint_export_conflict(self):
        for run_id in ('../escape', '.', '/tmp/x', 'bad space'):
            with self.assertRaises(ValueError):
                self.m.validate_run_id(run_id)
        for path in ('relative', '/', '/a/../b', '/a\nb'):
            with self.assertRaises(ValueError):
                self.m.guest_path(path)
        self.assertEqual(self.m.guest_path('/mnt/fs/results'), '/mnt/fs/results')

    def test_existing_run_cannot_be_resubmitted(self):
        run = self.root / 'same'
        run.mkdir(mode=0o700)
        (run / 'evidence').write_text('retained')
        with self.assertRaises(FileExistsError):
            self.m.new_run_directory(self.root, 'same')
        self.assertEqual((run / 'evidence').read_text(), 'retained')

    def test_unqualified_finish_never_deletes_disks(self):
        run = self.root / 'r'
        vm = run / 'vm'
        results = run / 'results'
        vm.mkdir(mode=0o700, parents=True)
        run.chmod(0o700)
        results.mkdir(mode=0o700)
        disk = vm / 'system.qcow2'
        disk.write_text('retain')
        state = dict(owner=self.m.OWNER, run_id='r', state='command_finished',
                     command_returncode=0, vm=str(vm), run_dir=str(run),
                     work_disks={str(disk): self.m.file_identity(disk)})
        self.m.save(results / 'state.json', state)
        with mock.patch.object(self.m, 'export_results', return_value={'score_complete': False}), \
             mock.patch.object(self.m, 'stop_vm') as stop, \
             mock.patch.object(self.m, 'run_command', return_value=subprocess.CompletedProcess([], 0)) as command:
            result = self.m.finish_run(run)
        self.assertEqual(result['state'], 'retained')
        self.assertTrue(disk.exists())
        stop.assert_not_called()
        # The retained VM stays up; its guest is synced so the kept disk holds its last logs.
        self.assertEqual(command.call_args.args[0][-1], 'sudo -n sync')
        self.assertEqual(command.call_args.kwargs['check'], False)
        self.assertEqual(result['guest_sync'], 0)
        with mock.patch.object(self.m, 'export_results', return_value={'score_complete': False}), \
             mock.patch.object(self.m, 'run_command', side_effect=subprocess.TimeoutExpired('ssh', 5)):
            self.assertEqual(self.m.finish_run(run)['guest_sync'], 'TimeoutExpired')

    def test_closure_requires_actual_manifest_hash_output_and_frozen_spec(self):
        raw = b'{"official_score":{"qualified":true}}'
        closure = dict(owner='agentsfs-experiment-batch-v1',
            manifest_sha256=hashlib.sha256(raw).hexdigest(), completed_ns=123,
            binding=dict(output='/mnt/experiment/trial', spec_sha256='frozen'),
            cleanup=dict(state='isolated'))
        self.assertTrue(self.m.closure_complete(closure, raw, '/mnt/experiment/trial/manifest.json', 'frozen'))
        self.assertFalse(self.m.closure_complete(closure, raw+b' ', '/mnt/experiment/trial/manifest.json', 'frozen'))
        self.assertFalse(self.m.closure_complete(closure, raw, '/mnt/experiment/other/manifest.json', 'frozen'))
        self.assertFalse(self.m.closure_complete(closure, raw, '/mnt/experiment/trial/manifest.json', 'wrong'))
        self.assertTrue(self.m.closure_complete(closure, raw, '/mnt/experiment/trial/manifest.json'))
        closure['cleanup']['state'] = 'unknown'
        self.assertFalse(self.m.closure_complete(closure, raw, '/mnt/experiment/trial/manifest.json', 'frozen'))

    def test_guest_wrapper_preserves_nonzero_completion_and_refuses_second_submission(self):
        control = self.root / 'control'
        argv = ['python3', '-c', 'import sys; print("visible"); print("problem",file=sys.stderr); sys.exit(7)']
        response = subprocess.run(['python3', '-c', self.m.GUEST_EXEC, str(control), json.dumps(argv)], capture_output=True)
        self.assertEqual(response.returncode, 0)
        completion = json.loads((control / 'completed.json').read_text())
        self.assertEqual(completion['returncode'], 7)
        self.assertEqual((control / 'stdout').read_bytes(), b'visible\n')
        self.assertEqual((control / 'stderr').read_bytes(), b'problem\n')
        repeated = subprocess.run(['python3', '-c', self.m.GUEST_EXEC, str(control), json.dumps(argv)], capture_output=True)
        self.assertNotEqual(repeated.returncode, 0)
        self.assertEqual(json.loads((control / 'completed.json').read_text()), completion)

    def test_guest_export_reads_only_producer_files_and_rejects_changed_log(self):
        trial = self.root / 'trial'
        trial.mkdir()
        control = self.root / 'control'
        control.mkdir()
        for name in ('started.json', 'completed.json', 'stdout', 'stderr'):
            (control / name).write_bytes(b'{}')
        manifest = trial / 'manifest.json'
        manifest.write_text(json.dumps(score(None)))
        closure = self.root / 'trial.row-closure.json'
        closure.write_text('{}')
        (trial / 'known.log').write_bytes(b'raw-log')
        index = dict(raw_logs=[dict(relative_path='known.log', bytes=7,
                                   sha256=hashlib.sha256(b'raw-log').hexdigest())])
        (trial / 'evidence-export.json').write_text(json.dumps(index))
        # This invalid symlink in a checkpoint tree must never be traversed.
        native = trial / 'native-full-checkpoints'
        native.mkdir()
        (native / 'loop').symlink_to(native)
        argv = ['python3', '-c', self.m.GUEST_EXPORT, str(manifest), str(closure), str(control), '[]', '100000']
        completed = subprocess.run(argv, capture_output=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        archive = self.root / 'export.tar'
        archive.write_bytes(completed.stdout)
        inventory = self.m.extract_export(archive, self.root / 'exported', 100000)
        self.assertIn(str(trial / 'known.log').lstrip('/'), inventory)
        self.assertFalse(any('native-full-checkpoints' in name for name in inventory))
        (trial / 'known.log').write_bytes(b'changed')
        failed = subprocess.run(argv, capture_output=True)
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(failed.stdout, b'')

    def test_complete_export_then_failed_shutdown_preserves_every_work_disk(self):
        run = self.root / 'r'
        run.mkdir(mode=0o700)
        vm = run / 'vm'
        vm.mkdir(mode=0o700)
        (run / 'results').mkdir(mode=0o700)
        disk = vm / 'system.qcow2'
        disk.write_text('owned')
        state = dict(owner=self.m.OWNER, run_id='r', state='command_finished',
            command_returncode=1, vm=str(vm), run_dir=str(run),
            work_disks={str(disk): self.m.file_identity(disk)})
        self.m.save(run / 'results/state.json', state)
        with mock.patch.object(self.m, 'export_results', return_value={'score_complete': True}), \
             mock.patch.object(self.m, 'stop_vm', side_effect=ValueError('shutdown unknown')):
            with self.assertRaises(ValueError):
                self.m.finish_run(run)
        self.assertTrue(disk.exists())
        self.assertEqual(self.m.read_state(run)['state'], 'retained')

    def test_a_restore_that_differs_keeps_the_work_disk_after_a_normal_shutdown(self):
        # W2, w2n2 row 69 (CRAB): the restored tree differed and the
        # disk holding it was deleted with the row. Keep it; the ledger goes on.
        for verdict, kept in (('differs', True), ('exact', False)):
            with self.subTest(verdict=verdict):
                run = self.root / verdict
                run.mkdir(mode=0o700)
                vm = run / 'vm'
                vm.mkdir(mode=0o700)
                (run / 'results').mkdir(mode=0o700)
                disk = vm / 'system.qcow2'
                disk.write_text('owned')
                state = dict(owner=self.m.OWNER, run_id=verdict, state='command_finished',
                    command_returncode=0, vm=str(vm), run_dir=str(run),
                    work_disks={str(disk): self.m.file_identity(disk)})
                self.m.save(run / 'results/state.json', state)
                self.m.save(run / 'results/trial-manifest.json', dict(score(1), recovery=dict(
                    status='restored_and_continued', filesystem_equivalence=verdict,
                    restores=[dict(filesystem_equivalence=verdict)])))
                with mock.patch.object(self.m, 'export_results', return_value={'score_complete': True}), \
                     mock.patch.object(self.m, 'stop_vm') as stop, mock.patch.object(self.m, 'vm_stopped', return_value=True):
                    result = self.m.finish_run(run)
                stop.assert_called_once()
                self.assertEqual(disk.exists(), kept)
                receipt = self.m.disposition(run)
                self.assertFalse(receipt['unresolved_failure'])
                self.assertTrue(receipt['vm_closed'])
                self.assertEqual(receipt['workdisk_retained'], kept)
                if kept:
                    self.assertEqual(result['state'], 'retained_for_diagnosis')
                    self.assertEqual(receipt['reason'], 'recovery_filesystem_differs')
                    self.assertEqual(result['retained_work_disks'], [str(disk)])
                    # Finishing again neither exports nor deletes.
                    with mock.patch.object(self.m, 'export_results', side_effect=AssertionError('exported again')):
                        self.assertEqual(self.m.finish_run(run)['state'], 'retained_for_diagnosis')
                    self.assertTrue(disk.exists())
                else:
                    self.assertEqual(result['state'], 'cleaned')

    def test_trial_environment_ignores_other_vm_disk_and_resource_overrides(self):
        vm = self.root / 'vm'
        vm.mkdir(mode=0o700)
        with mock.patch.dict(os.environ, dict(DATA_DISK='another', DATA_DISK_FORMAT='qcow2',
                DATA_DISK_SERIAL='another', QEMU_EVAL_DISK_SIZE='999G', QEMU_MEMORY_MB='1')):
            response = self.m.run_command(['python3', '-c',
                'import os,json; print(json.dumps({k:os.environ.get(k) for k in ["VM_DIR","DATA_DISK","DATA_DISK_FORMAT","DATA_DISK_SERIAL","QEMU_EVAL_DISK_SIZE","QEMU_MEMORY_MB"]}))'], vm=vm)
        values = json.loads(response.stdout)
        self.assertEqual(values, dict(VM_DIR=str(vm), DATA_DISK=None, DATA_DISK_FORMAT=None,
                                    DATA_DISK_SERIAL=None, QEMU_EVAL_DISK_SIZE=None, QEMU_MEMORY_MB=None))


class PrivateEnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.m = load()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.secret = 'sentinel-private-environment-8e0149c325'
        self.name = 'AGENTSFS_TEST_PRIVATE_KEY'

    def guest_cli(self):
        benchmark = self.root / 'guest/benchmark'
        harness = benchmark / 'harness'
        harness.mkdir(parents=True)
        shutil.copyfile(SCRIPT.parent.parent / 'benchmark/harness/detached_jobs.py', harness / 'detached_jobs.py')
        executable = benchmark / 'run.sh'
        executable.write_text('#!/usr/bin/env python3\nimport os,sys\nvalue=os.environ["AGENTSFS_TEST_PRIVATE_KEY"]\nprint("received")\nsys.stdout.flush()\nos.write(1,value[:9].encode())\nos.write(1,value[9:].encode())\nos.write(2,value.encode())\n')
        executable.chmod(0o700)
        return executable

    def assert_secret_absent(self):
        for path in self.root.rglob('*'):
            if path.is_file():
                self.assertNotIn(self.secret.encode(), path.read_bytes(), str(path))

    def test_private_values_use_stdin_and_known_value_redaction(self):
        executable = self.guest_cli()
        control = self.root / 'control'
        command = ['python3', '-c', self.m.GUEST_EXEC, str(control), json.dumps([str(executable)]), json.dumps([self.name])]
        frame = json.dumps({'environment': {self.name: self.secret}}).encode()
        self.assertNotIn(self.secret, json.dumps(command))
        result = subprocess.run(command, input=frame, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((control / 'stdout').read_bytes(), b'received\n[REDACTED]')
        self.assertEqual((control / 'stderr').read_bytes(), b'[REDACTED]')
        self.assertEqual(json.loads((control / 'completed.json').read_text())['env_names'], [self.name])
        self.assert_secret_absent()

    def test_private_payload_rejects_unknown_names_without_persisting_values(self):
        executable = self.guest_cli()
        control = self.root / 'control'
        command = ['python3', '-c', self.m.GUEST_EXEC, str(control), json.dumps([str(executable)]), json.dumps([self.name])]
        result = subprocess.run(command, input=json.dumps({'environment': {'OTHER': self.secret}}).encode(), capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(self.secret.encode(), result.stderr)
        self.assertFalse((control / 'completed.json').exists())
        self.assert_secret_absent()

    def test_zero_private_environment_keeps_legacy_guest_child_output(self):
        control = self.root / 'control'
        command = ['python3', '-c', self.m.GUEST_EXEC, str(control), json.dumps(['python3', '-c', 'print("legacy")'])]
        result = subprocess.run(command, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((control / 'stdout').read_bytes(), b'legacy\n')
        self.assertEqual((control / 'stderr').read_bytes(), b'')
        self.assertEqual(json.loads((control / 'completed.json').read_text())['returncode'], 0)

    def test_public_config_and_declared_name_mismatch_fail_before_run_creation(self):
        root = self.root / 'runs'
        root.mkdir(mode=0o700)
        config = dict(base=str(self.root / 'base'), runs_root=str(root), run_id='new', env_names=[self.name],
            size='1G', command=['/guest/benchmark/run.sh'], guest_init_command=['true'],
            qualification='/mnt/experiment/trial/manifest.json', guest_closure='/mnt/experiment/trial.row-closure.json',
            known_commitment_bytes=0, reserve_bytes=0, margin_bytes=0)
        for supplied in ({}, {'UNDECLARED': self.secret}, {self.name: 'bad\0value'}):
            with self.subTest(names=list(supplied)):
                with self.assertRaises(ValueError):
                    self.m.run_trial(config, private_env=supplied)
        leaked_config = {**config, 'command': ['echo', self.secret]}
        with self.assertRaises(ValueError):
            self.m.run_trial(leaked_config, private_env={self.name: self.secret})
        escaped_secret = 'quoted-private-\"-newline\nvalue'
        with self.assertRaises(ValueError):
            self.m.run_trial({**config, 'command': ['echo', escaped_secret]}, private_env={self.name: escaped_secret})
        self.assertEqual(list(root.iterdir()), [])

    def test_run_trial_forwards_private_frame_and_persists_only_names(self):
        executable = self.guest_cli()
        root = self.root / 'runs'
        root.mkdir(mode=0o700)
        config = dict(base=str(self.root / 'base'), runs_root=str(root), run_id='new', env_names=[self.name],
            size='1G', command=[str(executable)], guest_init_command=['true'],
            qualification='/mnt/experiment/trial/manifest.json', guest_closure='/mnt/experiment/trial.row-closure.json',
            known_commitment_bytes=0, reserve_bytes=0, margin_bytes=0)
        frame_seen = []
        def fake_create(args):
            run = self.m.new_run_directory(root, args.run_id)
            for name in ('vm', 'results'):
                (run / name).mkdir(mode=0o700)
            state = dict(owner=self.m.OWNER, run_id=args.run_id, run_dir=str(run), vm=str(run / 'vm'),
                state='prepared', command=config['command'], env_names=args.env_names,
                qualification=config['qualification'], guest_closure=config['guest_closure'], raw_disk=dict(serial='afseval-123456789abc', bytes=1024))
            self.m.save(run / 'results/state.json', state)
            self.m.save(run / 'results/command.json', config['command'])
            return state
        def local_ssh(vm, command, **kwargs):
            argv = __import__('shlex').split(command)
            program = argv[argv.index('-c')+1] if '-c' in argv else None
            if program == self.m.GUEST_EXEC:
                argv = argv[argv.index('python3'):]
                frame_seen.append(kwargs['input_data'])
                self.assertNotIn(self.secret, command)
                argv[3] = str(self.root / 'guest-control')
                result = subprocess.run(argv, input=kwargs['input_data'], capture_output=True)
                if kwargs.get('output'):
                    kwargs['output'].with_suffix('.stdout').write_bytes(result.stdout)
                    kwargs['output'].with_suffix('.stderr').write_bytes(result.stderr)
                return result
            return subprocess.CompletedProcess(argv, 0, stdout=b'', stderr=b'')
        with mock.patch.object(self.m, 'create_run', side_effect=fake_create), \
             mock.patch.object(self.m, 'run_command', return_value=subprocess.CompletedProcess([], 0)), \
             mock.patch.object(self.m, 'wait_ssh'), mock.patch.object(self.m, 'quiesce_periodic_jobs'), mock.patch.object(self.m, 'ssh', side_effect=local_ssh), \
             mock.patch.object(self.m, 'finish_run', side_effect=lambda run, **kwargs: self.m.read_state(run)):
            result = self.m.run_trial(config, private_env={self.name: self.secret})
        self.assertEqual(json.loads(frame_seen[0]), {'environment': {self.name: self.secret}})
        self.assertEqual(json.loads((root / 'new/results/state.json').read_text())['env_names'], [self.name])
        self.assertTrue(Path(result['receipt_path']).is_file())
        self.assert_secret_absent()


class GuestControlPermissionTests(unittest.TestCase):
    def setUp(self):
        self.m = load()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def run_state(self, name='r'):
        run = self.root / name
        run.mkdir(mode=0o700)
        for part in ('vm', 'results'):
            (run / part).mkdir(mode=0o700)
        disk = run / 'vm/system.qcow2'
        disk.write_bytes(b'owned-work-disk')
        state = dict(owner=self.m.OWNER, run_id=name, run_dir=str(run), vm=str(run / 'vm'),
            state='command_returned', command=['/guest/benchmark/run.sh', 'run'], exports=[],
            qualification='/root/private/trial/manifest.json', guest_closure='/root/private/trial.row-closure.json',
            export_limit_bytes=1000000, work_disks={str(disk): self.m.file_identity(disk)})
        self.m.save(run / 'results/state.json', state)
        return run, state, disk

    def large_export_fixture(self, name, reward=0, *, qualified=True, bound=True):
        import shlex
        run, state, disk = self.run_state(name)
        state['expected_spec_sha256'] = 'frozen-spec'
        document = score(reward)
        document['diagnostics'] = 'x' * (9 * 1024**2)
        if not qualified:
            document['official_score'] = None
            document['error'] = 'original scorer handoff unsupported'
        raw = json.dumps(document).encode()
        closure = json.dumps(dict(owner='agentsfs-experiment-batch-v1',
            binding=dict(output='/root/private/trial', spec_sha256='frozen-spec' if bound else 'other-spec'),
            manifest_sha256=hashlib.sha256(raw).hexdigest(), cleanup=dict(state='confirmed'), completed_ns=1)).encode()
        completion = json.dumps(dict(argv=state['command'], returncode=0)).encode()
        control = '/var/tmp/afs-experiment-' + name
        content = {state['qualification']:raw, state['guest_closure']:closure,
            '/root/private/trial/evidence-export.json':b'{"raw_logs":[]}',
            control+'/started.json':b'{}', control+'/completed.json':completion,
            control+'/stdout':b'original command log', control+'/stderr':b''}
        state['export_limit_bytes'] = sum(map(len, content.values()))
        self.m.save(run / 'results/state.json', state)
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode='w') as out:
            for path, data in content.items():
                member = tarfile.TarInfo(path.lstrip('/')); member.size = len(data)
                out.addfile(member, io.BytesIO(data))
        observed = []
        def read(vm, command, **kwargs):
            argv = shlex.split(command)
            self.assertEqual(argv[:7], ['sudo', '-n', '-u', 'root', '--', 'cat', '--'])
            observed.append(argv[-1])
            return subprocess.CompletedProcess(argv, 0, stdout=content[argv[-1]], stderr=b'')
        case = self
        class ExportProcess:
            def __init__(self, argv, **kwargs):
                remote = shlex.split(argv[-1])
                case.assertEqual(remote[:7], ['sudo', '-n', '-u', 'root', '--', 'python3', '-c'])
                case.assertEqual(remote[7], case.m.GUEST_EXPORT)
                case.assertEqual(int(remote[-1]), state['export_limit_bytes'])
                self.stdout = io.BytesIO(archive.getvalue()); self.returncode = 0
            def wait(self):return 0
            def poll(self):return 0
        return run, state, disk, raw, closure, read, ExportProcess

    def test_large_original_manifest_exports_valid_zero_and_completed_null(self):
        for name, reward in (('large-zero', 0), ('large-null', None)):
            with self.subTest(reward=reward):
                run, state, disk, raw, closure, read, process = self.large_export_fixture(name, reward)
                self.assertGreater(len(raw), 8 * 1024**2)
                with mock.patch.object(self.m, 'ssh', side_effect=read) as ssh, \
                        mock.patch.object(self.m.subprocess, 'Popen', process):
                    result = self.m.export_results(run, state)
                self.assertTrue(result['score_complete'])
                self.assertEqual([call.args[1].split()[-1] for call in ssh.call_args_list],
                                 ['/var/tmp/afs-experiment-' + name + '/completed.json', state['qualification'], state['guest_closure']])
                exported = Path(result['export_directory']) / 'files' / state['qualification'].lstrip('/')
                self.assertEqual(exported.read_bytes(), raw)
                self.assertEqual(result['files'][state['qualification'].lstrip('/')]['sha256'], hashlib.sha256(raw).hexdigest())
                self.assertTrue(disk.exists())

    def postrun_fixture(self, name):
        run, state, disk, raw, closure, read, process = self.large_export_fixture(name)
        frozen = dict(state, state='retained', export_limit_bytes=1, error='export exceeds explicit byte limit')
        self.m.save(run/'results/state.json', frozen)
        (run/'results/events.jsonl').write_bytes(b'original lifecycle history\n')
        (run/'results/failed-export').mkdir()
        (run/'results/failed-export/artifacts.tar').write_bytes(b'partial original')
        before = {str(path.relative_to(run)):path.read_bytes() for path in run.rglob('*') if path.is_file()}
        output = self.root/(name+'-postrun')
        kwargs = dict(expected_state_sha256=hashlib.sha256((run/'results/state.json').read_bytes()).hexdigest(),
            export_limit_bytes=state['export_limit_bytes'], known_commitment_bytes=0, reserve_bytes=0, margin_bytes=0)
        return run, state, disk, raw, read, process, before, output, kwargs

    def assert_original_postrun_files(self, run, before):
        for name, raw in before.items():
            self.assertEqual((run/name).read_bytes(), raw, name)

    def test_postrun_export_uses_explicit_budget_and_retains_original_state_and_history(self):
        self.assertTrue(callable(getattr(self.m, 'export_completed_run', None)), 'post-terminal export-only API missing')
        run, state, disk, raw, read, process, before, output, kwargs = self.postrun_fixture('postrun-ok')
        with mock.patch.object(self.m, 'ssh', side_effect=read), \
             mock.patch.object(self.m.subprocess, 'Popen', process), \
             mock.patch.object(self.m, 'execute_run', side_effect=AssertionError('must not submit')), \
             mock.patch.object(self.m, 'stop_vm', side_effect=AssertionError('must not stop')), \
             mock.patch.object(self.m, 'cleanup_disks', side_effect=AssertionError('must not delete')):
            receipt = self.m.export_completed_run(run, output, **kwargs)
        self.assertEqual(receipt['state'], 'exported')
        self.assertEqual(receipt['original_export_limit_bytes'], 1)
        self.assertEqual(receipt['export_limit_bytes'], kwargs['export_limit_bytes'])
        self.assertEqual(receipt['original_state_sha256'], kwargs['expected_state_sha256'])
        exported = json.loads(Path(receipt['export_manifest_path']).read_text())
        self.assertTrue(exported['score_complete'])
        self.assertEqual((Path(exported['export_directory'])/'files'/state['qualification'].lstrip('/')).read_bytes(), raw)
        self.assertEqual((output/'original-state.json').read_bytes(), before['results/state.json'])
        self.assertEqual(json.loads((output/'receipt.json').read_text()), receipt)
        self.assertTrue(disk.exists())
        self.assert_original_postrun_files(run, before)

    def test_postrun_export_over_limit_retains_independent_partial_attempt(self):
        self.assertTrue(callable(getattr(self.m, 'export_completed_run', None)), 'post-terminal export-only API missing')
        run, state, disk, raw, read, process, before, output, kwargs = self.postrun_fixture('postrun-limit')
        kwargs['export_limit_bytes'] -= 1
        state['export_limit_bytes'] -= 1
        with mock.patch.object(self.m, 'ssh', side_effect=read), mock.patch.object(self.m.subprocess, 'Popen', process):
            with self.assertRaisesRegex(ValueError, 'export exceeds explicit byte limit'):
                self.m.export_completed_run(run, output, **kwargs)
        self.assertEqual(json.loads((output/'receipt.json').read_text())['state'], 'retained')
        self.assertTrue(list(output.glob('export-*/artifacts.tar')))
        self.assertTrue(disk.exists())
        self.assert_original_postrun_files(run, before)

    def test_postrun_export_refuses_state_mismatch_existing_output_and_active_lease(self):
        self.assertTrue(callable(getattr(self.m, 'export_completed_run', None)), 'post-terminal export-only API missing')
        run, state, disk, raw, read, process, before, output, kwargs = self.postrun_fixture('postrun-refuse')
        with mock.patch.object(self.m, 'ssh', side_effect=AssertionError('must refuse before SSH')):
            with self.assertRaisesRegex(ValueError, 'state.*changed'):
                self.m.export_completed_run(run, output, **dict(kwargs, expected_state_sha256='0'*64))
            self.assertFalse(output.exists())
            with self.m.run_lease(run):
                with self.assertRaises(BlockingIOError):
                    self.m.export_completed_run(run, output, **kwargs)
            self.assertFalse(output.exists())
            output.mkdir()
            (output/'keep').write_bytes(b'old')
            with self.assertRaises(FileExistsError):
                self.m.export_completed_run(run, output, **kwargs)
        self.assertEqual((output/'keep').read_bytes(), b'old')
        self.assert_original_postrun_files(run, before)

    def test_postrun_export_refuses_insufficient_capacity_and_nonterminal_state(self):
        self.assertTrue(callable(getattr(self.m, 'export_completed_run', None)), 'post-terminal export-only API missing')
        run, state, disk, raw, read, process, before, output, kwargs = self.postrun_fixture('postrun-capacity')
        helper = self.m.load_disk_helper()
        with mock.patch.object(helper, 'free_bytes', return_value=0), \
             mock.patch.object(self.m, 'load_disk_helper', return_value=helper), \
             mock.patch.object(self.m, 'ssh', side_effect=AssertionError('must refuse before SSH')):
            with self.assertRaisesRegex(ValueError, 'capacity'):
                self.m.export_completed_run(run, output, **kwargs)
        self.assertFalse(output.exists())
        self.assert_original_postrun_files(run, before)
        self.m.save(run/'results/state.json', dict(self.m.read_state(run), state='command_started'))
        kwargs['expected_state_sha256'] = self.m.digest(run/'results/state.json')
        with self.assertRaisesRegex(ValueError, 'retained'):
            self.m.export_completed_run(run, output, **kwargs)
        self.assertFalse(output.exists())

    def test_postrun_export_missing_or_wrong_completion_is_retained_without_original_mutation(self):
        self.assertTrue(callable(getattr(self.m, 'export_completed_run', None)), 'post-terminal export-only API missing')
        for name in ('missing', 'wrong-command', 'capture-error'):
            with self.subTest(name=name):
                run, state, disk, raw, read, process, before, output, kwargs = self.postrun_fixture('postrun-'+name)
                def invalid(vm, command, **unused):
                    if name == 'missing':
                        raise subprocess.CalledProcessError(1, command)
                    marker = dict(argv=['other'] if name == 'wrong-command' else state['command'], returncode=1)
                    if name == 'capture-error':marker['log_capture_errors']=['incomplete']
                    return subprocess.CompletedProcess([], 0, stdout=json.dumps(marker).encode())
                with mock.patch.object(self.m, 'ssh', side_effect=invalid), \
                     mock.patch.object(self.m.subprocess, 'Popen', side_effect=AssertionError('must refuse before transfer')):
                    with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                        self.m.export_completed_run(run, output, **kwargs)
                self.assertEqual(json.loads((output/'receipt.json').read_text())['state'], 'retained')
                self.assert_original_postrun_files(run, before)

    def test_postrun_export_retains_hash_mismatch_and_failed_guest_stream(self):
        self.assertTrue(callable(getattr(self.m, 'export_completed_run', None)), 'post-terminal export-only API missing')
        for kind in ('manifest', 'closure', 'inventory', 'guest-failed'):
            with self.subTest(kind=kind):
                run, state, disk, raw, read, process, before, output, kwargs = self.postrun_fixture('postrun-'+kind)
                class ChangedProcess(process):
                    def __init__(child, argv, **values):
                        super().__init__(argv, **values)
                        if kind == 'guest-failed':
                            child.returncode = 1
                            child.stdout = io.BytesIO(b'partial transfer')
                            return
                        changed = io.BytesIO()
                        with tarfile.open(fileobj=child.stdout, mode='r:') as original, \
                             tarfile.open(fileobj=changed, mode='w') as archive:
                            for member in original:
                                data = original.extractfile(member).read()
                                if kind == 'manifest' and member.name == state['qualification'].lstrip('/'):
                                    data = data.replace(b'verified', b'tampered')
                                if kind == 'closure' and member.name == state['guest_closure'].lstrip('/'):
                                    data = data.replace(b'confirmed', b'untrusted')
                                if kind == 'inventory' and member.name.endswith('/evidence-export.json'):
                                    data = b'{"raw_logs":[{"relative_path":"missing.log","bytes":3,"sha256":"wrong"}]}'
                                member.size = len(data)
                                archive.addfile(member, io.BytesIO(data))
                        child.stdout = io.BytesIO(changed.getvalue())
                # Inventory corruption adds bytes; let it reach the inventory check.
                if kind == 'inventory':
                    kwargs['export_limit_bytes'] += 1024
                    state['export_limit_bytes'] += 1024
                with mock.patch.object(self.m, 'ssh', side_effect=read), \
                     mock.patch.object(self.m.subprocess, 'Popen', ChangedProcess):
                    with self.assertRaisesRegex(ValueError, 'changed during export|differs from production|guest export failed'):
                        self.m.export_completed_run(run, output, **kwargs)
                self.assertEqual(json.loads((output/'receipt.json').read_text())['state'], 'retained')
                self.assertTrue(list(output.glob('export-*/artifacts.tar')))
                self.assert_original_postrun_files(run, before)

    def test_postrun_cli_requires_explicit_capacity_budget_and_state_identity(self):
        result = subprocess.run(['python3', '-B', str(SCRIPT), 'export-completed', '--help'], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'--expected-state-sha256', result.stdout)
        result = subprocess.run(['python3', '-B', str(SCRIPT), 'export-completed', '--run-dir', str(self.root)], capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b'--export-limit-bytes', result.stderr)

    def test_large_receipts_and_total_export_still_obey_explicit_limit(self):
        for name in ('manifest', 'receipts', 'all-files'):
            with self.subTest(limit=name):
                run, state, disk, raw, closure, read, process = self.large_export_fixture('limit-' + name)
                state['export_limit_bytes'] = (len(raw) - 1 if name == 'manifest' else
                    len(raw) + len(closure) - 1 if name == 'receipts' else state['export_limit_bytes'] - 1)
                self.m.save(run / 'results/state.json', state)
                with mock.patch.object(self.m, 'ssh', side_effect=read), \
                        mock.patch.object(self.m.subprocess, 'Popen', process), \
                        mock.patch.object(self.m, 'stop_vm') as stop, mock.patch.object(self.m, 'cleanup_disks') as cleanup:
                    with self.assertRaisesRegex(ValueError, 'explicit.*byte limit'):
                        self.m.finish_run(run)
                self.assertEqual(self.m.read_state(run)['state'], 'retained')
                self.assertEqual(disk.read_bytes(), b'owned-work-disk')
                stop.assert_not_called(); cleanup.assert_not_called()

    def test_large_unqualified_or_wrongly_bound_finish_retries_export_only_and_retains(self):
        for name, qualified, bound in (('unqualified', False, True), ('wrong-binding', True, False)):
            with self.subTest(case=name):
                run, state, disk, raw, closure, read, process = self.large_export_fixture(name, qualified=qualified, bound=bound)
                state.update(state='retained', error='original score receipt too large')
                self.m.save(run / 'results/state.json', state)
                with mock.patch.object(self.m, 'ssh', side_effect=read), \
                        mock.patch.object(self.m.subprocess, 'Popen', process), \
                        mock.patch.object(self.m, 'execute_run') as execute, \
                        mock.patch.object(self.m, 'flush_retained_guest', return_value=0), \
                        mock.patch.object(self.m, 'stop_vm') as stop, mock.patch.object(self.m, 'cleanup_disks') as cleanup:
                    result = self.m.finish_run(run)
                self.assertEqual(result['state'], 'retained')
                self.assertFalse(result['export']['score_complete'])
                self.assertEqual(result['reason'], 'original_scorer_or_cleanup_unqualified')
                self.assertTrue((run / 'results/export-manifest.json').is_file())
                self.assertEqual(disk.read_bytes(), b'owned-work-disk')
                execute.assert_not_called(); stop.assert_not_called(); cleanup.assert_not_called()

    def test_root_python_wrapper_preserves_private_stdin_through_noninteractive_sudo(self):
        import shlex
        executable = self.root / 'guest/benchmark/run.sh'
        executable.parent.mkdir(parents=True)
        harness = executable.parent / 'harness'
        harness.mkdir()
        shutil.copyfile(SCRIPT.parent.parent / 'benchmark/harness/detached_jobs.py', harness / 'detached_jobs.py')
        executable.write_text('#!/usr/bin/env python3\nimport os\nprint(os.environ["TEST_PRIVATE_KEY"])\n')
        executable.chmod(0o700)
        binary = self.root / 'bin'
        binary.mkdir()
        sudo = binary / 'sudo'
        record = self.root / 'sudo-argv.json'
        sudo.write_text('#!/usr/bin/env python3\nimport json,os,pathlib,sys\nassert sys.argv[1:5]==["-n","-u","root","--"]\npathlib.Path('+repr(str(record))+').write_text(json.dumps(sys.argv[1:]))\nos.execvp(sys.argv[5],sys.argv[5:])\n')
        sudo.chmod(0o700)
        control = self.root / 'control'
        private = 'sudo-stdin-sentinel-c722fd05a6d1'
        command = self.m.python_guest(self.m.GUEST_EXEC, str(control), json.dumps([str(executable)]), '["TEST_PRIVATE_KEY"]')
        self.assertEqual(shlex.split(command)[:7], ['sudo', '-n', '-u', 'root', '--', 'python3', '-c'])
        result = subprocess.run(shlex.split(command), input=json.dumps({'environment': {'TEST_PRIVATE_KEY': private}}).encode(),
            env={**os.environ, 'PATH':str(binary)+':'+os.environ['PATH']}, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((control / 'stdout').read_bytes(), b'[REDACTED]\n')
        self.assertEqual(json.loads(record.read_text())[:4], ['-n', '-u', 'root', '--'])
        for path in self.root.rglob('*'):
            if path.is_file():self.assertNotIn(private.encode(), path.read_bytes(), str(path))

    def test_missing_sudo_and_private_read_failure_retain_owned_disk(self):
        for stage in ('missing-sudo', 'read-failed'):
            with self.subTest(stage=stage):
                run, state, disk = self.run_state(stage)
                def denied(vm, command, **kwargs):
                    if stage == 'read-failed' and command.endswith('/completed.json'):
                        return subprocess.CompletedProcess([], 0, stdout=json.dumps(dict(argv=state['command'], returncode=0)).encode())
                    raise subprocess.CalledProcessError(1, command, stderr=b'noninteractive root command failed')
                with mock.patch.object(self.m, 'ssh', side_effect=denied):
                    with self.assertRaises(subprocess.CalledProcessError):self.m.finish_run(run)
                self.assertEqual(disk.read_bytes(), b'owned-work-disk')
                self.assertEqual(self.m.read_state(run)['state'], 'retained')

    def test_failed_root_precondition_never_dispatches_original_command(self):
        import shlex
        run, state, disk = self.run_state()
        state.update(state='prepared', env_names=[], raw_disk=dict(serial='afseval-123456789abc', bytes=1024))
        self.m.save(run / 'results/state.json', state)
        init = self.root / 'init.json'
        init.write_text('["sudo","python3","guest-init.py","prepare"]')
        commands = []
        def denied(vm, command, **kwargs):
            commands.append(command)
            argv = shlex.split(command)
            if '-c' in argv:
                self.assertEqual(argv[:7], ['sudo', '-n', '-u', 'root', '--', 'python3', '-c'])
                raise subprocess.CalledProcessError(1, argv, stderr=b'sudo unavailable')
            return subprocess.CompletedProcess(argv, 0)
        with mock.patch.object(self.m, 'run_command', return_value=subprocess.CompletedProcess([],0)), \
             mock.patch.object(self.m, 'wait_ssh'), mock.patch.object(self.m, 'quiesce_periodic_jobs'), mock.patch.object(self.m, 'ssh', side_effect=denied):
            with self.assertRaises(subprocess.CalledProcessError):self.m.execute_run(run, str(init))
        self.assertFalse(any(self.m.GUEST_EXEC in command for command in commands))
        self.assertTrue(disk.exists())
        self.assertEqual(self.m.read_state(run)['state'], 'retained')


    def initializer_fixture(self):
        import sys
        binary=self.root/'initializer-bin';binary.mkdir()
        sudo=binary/'sudo';record=self.root/'initializer-sudo.jsonl'
        sudo.write_text('#!'+sys.executable+'\nimport json,os,pathlib,sys\n'
            +'argv=sys.argv[1:]\n'
            +'with pathlib.Path('+repr(str(record))+').open("a") as out:out.write(json.dumps(argv)+"\\n")\n'
            +'if argv[:4]==["-n","-u","root","--"]:argv=argv[4:]\n'
            +'else:assert os.environ.get("FIXTURE_INITIALIZER_ROOT")=="1"\n'
            +'os.environ["FIXTURE_INITIALIZER_ROOT"]="1"\nos.execvp(argv[0],argv)\n')
        sudo.chmod(0o700)
        initializer=self.root/'initializer.py'
        initializer.write_text('import argparse,json,os,pathlib,sys\n'
            +'assert os.environ.get("FIXTURE_INITIALIZER_ROOT")=="1", "initializer requires explicit root channel"\n'
            +'parser=argparse.ArgumentParser();parser.add_argument("--serial");parser.add_argument("--bytes",type=int)\n'
            +'args=parser.parse_args()\n'
            +'pathlib.Path('+repr(str(self.root/'initializer-receipt.json'))+').write_text(json.dumps(dict(serial=args.serial,bytes=args.bytes)))\n'
            +'sys.exit(int(os.environ.get("FIXTURE_INITIALIZER_EXIT","0")))\n')
        return initializer,binary,record

    def test_initializer_uses_explicit_root_channel_and_records_actual_argv(self):
        import shlex,sys
        initializer,binary,record=self.initializer_fixture()
        for number,prefix in enumerate(([],['sudo'],['sudo','-n','-u','root','--'])):
            with self.subTest(existing_prefix=prefix):
                run,state,disk=self.run_state('init-'+str(number))
                state.update(state='prepared',env_names=[],raw_disk=dict(serial='afseval-123456789abc',bytes=1024))
                original_command=list(state['command']);self.m.save(run/'results/state.json',state)
                selected=[*prefix,sys.executable,str(initializer)]
                init=self.root/('init-'+str(number)+'.json');init.write_text(json.dumps(selected))
                executed=[]
                def local_ssh(vm,command,**kwargs):
                    argv=shlex.split(command);executed.append(argv)
                    if kwargs['output'].name=='guest-init':
                        response=subprocess.run(argv,env={**os.environ,'PATH':str(binary)+os.pathsep+os.environ['PATH']},capture_output=True)
                        self.assertEqual(response.returncode,0,response.stderr.decode())
                        return response
                    return subprocess.CompletedProcess(argv,0,stdout=b'',stderr=b'')
                with mock.patch.object(self.m,'run_command',return_value=subprocess.CompletedProcess([],0)), \
                     mock.patch.object(self.m,'wait_ssh'),mock.patch.object(self.m,'quiesce_periodic_jobs'),mock.patch.object(self.m,'ssh',side_effect=local_ssh), \
                     mock.patch.object(self.m,'finish_run',side_effect=lambda run,**kwargs:self.m.read_state(run)):
                    result=self.m.execute_run(run,str(init))
                expected=['sudo','-n','-u','root','--',*selected,'--serial',state['raw_disk']['serial'],'--bytes','1024']
                self.assertEqual(executed[0],expected)
                self.assertEqual(json.loads((run/'results/guest-init-command.json').read_text()),expected)
                self.assertEqual(json.loads((self.root/'initializer-receipt.json').read_text()),dict(serial=state['raw_disk']['serial'],bytes=1024))
                self.assertEqual(json.loads(init.read_text()),selected)
                self.assertEqual(result['command'],original_command)
                self.assertEqual(json.loads(executed[-1][-2]),original_command)
                self.assertTrue(disk.exists())
        self.assertTrue(record.is_file())

    def test_build_quiesce_stops_timers_and_waits_for_a_started_apt_job(self):
        #  unattended-upgrade ran in a build VM and the sealing
        # poweroff was refused. A build stops the timers; a running apt job is left
        # to finish (interrupting dpkg would leave the base half-configured).
        import os
        bin_dir=self.root/'quiesce-bin';bin_dir.mkdir()
        calls=self.root/'quiesce-calls';state=self.root/'quiesce-active';state.write_text('2')
        (bin_dir/'systemctl').write_text('#!/bin/sh\necho "$*" >> '+str(calls)+'\n'
            'case "$1" in is-active) n=$(cat '+str(state)+'); [ "$n" -gt 0 ] || exit 3; echo $((n-1)) > '+str(state)+'; exit 0;; esac\nexit 0\n')
        (bin_dir/'sleep').write_text('#!/bin/sh\nexit 0\n')
        for name in ('systemctl','sleep'):(bin_dir/name).chmod(0o755)
        env=dict(os.environ,PATH=str(bin_dir)+os.pathsep+os.environ['PATH'])
        done=subprocess.run(['sh','-c',self.m.QUIESCE_BUILD_PERIODIC_JOBS],env=env,capture_output=True,text=True)
        self.assertEqual(done.returncode,0,done.stderr)
        lines=calls.read_text().splitlines()
        self.assertEqual(lines[0],"stop *.timer")
        self.assertEqual(lines[1:4],['is-active -q apt-daily.service apt-daily-upgrade.service']*3)
        self.assertFalse(any(line.startswith('stop') and 'apt-daily' in line for line in lines))
        with mock.patch.object(self.m,'ssh') as ssh:
            self.m.quiesce_build_periodic_jobs(self.root,self.root/'logs')
        self.assertEqual(ssh.call_args.kwargs['output'],self.root/'logs/periodic-jobs')
        self.assertTrue(ssh.call_args.args[1].startswith('sudo -n sh -c '))

    def test_row_boot_stops_periodic_jobs_before_the_initializer(self):
        # W4: apt-daily-upgrade installed package upgrades inside
        # measured rows and held off a row VM poweroff.
        import shlex
        run,state,disk=self.run_state('quiesce')
        state.update(state='prepared',env_names=[],raw_disk=dict(serial='afseval-123456789abc',bytes=1024))
        self.m.save(run/'results/state.json',state)
        init=self.root/'quiesce-init.json';init.write_text('["true"]')
        executed=[]
        def local_ssh(vm,command,**kwargs):
            executed.append((kwargs['output'].name,shlex.split(command)))
            if kwargs['output'].name=='guest-init':raise subprocess.CalledProcessError(7,command)
            return subprocess.CompletedProcess([],0,stdout=b'',stderr=b'')
        with mock.patch.object(self.m,'run_command',return_value=subprocess.CompletedProcess([],0)), \
             mock.patch.object(self.m,'wait_ssh'),mock.patch.object(self.m,'ssh',side_effect=local_ssh):
            with self.assertRaises(subprocess.CalledProcessError):self.m.execute_run(run,str(init))
        self.assertEqual([name for name,_ in executed],['periodic-jobs','guest-init'])
        argv=executed[0][1]
        self.assertEqual(argv[:4],['sudo','-n','sh','-c'])
        self.assertIn("systemctl stop '*.timer' apt-daily.service apt-daily-upgrade.service",argv[4])
        self.assertIn('--type=timer --state=active',argv[4])

    def test_row_boot_masks_the_apt_jobs_on_its_kernel_command_line_only(self):
        # and: an apt job that started at boot outlived the stop above,
        # held a block inhibitor, and logind refused the row's poweroff.
        run,state,disk=self.run_state('mask')
        state.update(state='prepared',env_names=[],raw_disk=dict(serial='afseval-123456789abc',bytes=1024))
        self.m.save(run/'results/state.json',state)
        init=self.root/'mask-init.json';init.write_text('["true"]')
        with mock.patch.object(self.m,'run_command',return_value=subprocess.CompletedProcess([],0)) as command, \
             mock.patch.object(self.m,'wait_ssh'),mock.patch.object(self.m,'quiesce_periodic_jobs'), \
             mock.patch.object(self.m,'ssh',side_effect=subprocess.CalledProcessError(7,'init')):
            with self.assertRaises(subprocess.CalledProcessError):self.m.execute_run(run,str(init))
        boot=command.call_args_list[0]
        self.assertEqual(Path(boot.args[0][0]).name,'start.sh')
        self.assertEqual(boot.kwargs['extra_env'],dict(ROW_KERNEL_APPEND=self.m.ROW_KERNEL_APPEND))
        self.assertEqual(self.m.ROW_KERNEL_APPEND.split(),['systemd.mask=apt-daily.timer','systemd.mask=apt-daily-upgrade.timer',
                                                           'systemd.mask=apt-daily.service','systemd.mask=apt-daily-upgrade.service'])
        # A build VM's boot never inherits it from the caller's environment.
        with mock.patch.dict(os.environ,dict(ROW_KERNEL_APPEND='inherited')):
            shown=lambda **kwargs:self.m.run_command(['sh','-c','printf %s "${ROW_KERNEL_APPEND-unset}"'],**kwargs).stdout
            self.assertEqual(shown(),b'unset')
            self.assertEqual(shown(extra_env=dict(ROW_KERNEL_APPEND='x')),b'x')
        base=(SCRIPT.parent/'bootstrap-experiment-base.py').read_text()
        self.assertNotIn('ROW_KERNEL_APPEND',base)
        self.assertIn('KERNEL_APPEND="$KERNEL_APPEND $ROW_KERNEL_APPEND"',(SCRIPT.parent/'start.sh').read_text())

    def test_failed_initializer_retains_disk_without_task_dispatch(self):
        import shlex,sys
        initializer,binary,_=self.initializer_fixture()
        run,state,disk=self.run_state('init-failed')
        state.update(state='prepared',env_names=[],raw_disk=dict(serial='afseval-123456789abc',bytes=1024))
        self.m.save(run/'results/state.json',state)
        init=self.root/'failed-init.json';init.write_text(json.dumps([sys.executable,str(initializer)]))
        executed=[]
        def local_ssh(vm,command,**kwargs):
            argv=shlex.split(command);executed.append(argv)
            return subprocess.run(argv,env={**os.environ,'PATH':str(binary)+os.pathsep+os.environ['PATH'],'FIXTURE_INITIALIZER_EXIT':'7'},capture_output=True,check=True)
        with mock.patch.object(self.m,'run_command',return_value=subprocess.CompletedProcess([],0)), \
             mock.patch.object(self.m,'wait_ssh'),mock.patch.object(self.m,'quiesce_periodic_jobs'),mock.patch.object(self.m,'ssh',side_effect=local_ssh), \
             mock.patch.object(self.m,'finish_run') as finish:
            with self.assertRaises(subprocess.CalledProcessError) as failure:self.m.execute_run(run,str(init))
        self.assertEqual(failure.exception.returncode,7)
        self.assertEqual(len(executed),1);finish.assert_not_called()
        self.assertEqual(disk.read_bytes(),b'owned-work-disk')
        self.assertEqual(self.m.read_state(run)['state'],'retained')
        events=[json.loads(line)['state'] for line in (run/'results/events.jsonl').read_text().splitlines()]
        self.assertEqual(events,['booting','initializing_disk','retained'])
        self.assertFalse(any(self.m.GUEST_EXEC in command for command in executed))


class StartDiskOrderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        binaries = self.root / 'bin'
        binaries.mkdir()
        qemu = binaries / 'qemu-system-x86_64'
        qemu.write_text('#!/usr/bin/env python3\nimport json,pathlib,sys\na=sys.argv[1:]\npathlib.Path("qemu-argv.json").write_text(json.dumps(a))\npathlib.Path(a[a.index("-pidfile")+1]).write_text("12345")\n')
        qemu.chmod(0o700)
        sleep = binaries / 'sleep'
        sleep.write_text('#!/bin/sh\nexit 0\n')
        sleep.chmod(0o700)
        self.binaries = binaries
        kernel = self.root / 'kernel'
        kernel.mkdir()
        (kernel / 'kernelrelease').write_text('6.12-fixture')
        (kernel / 'vmlinuz-6.12-fixture').write_bytes(b'kernel')
        self.kernel = kernel

    def start(self, format=None, serial=None):
        vm = self.root / 'vm'
        vm.mkdir(mode=0o700)
        for name in ('start.sh', 'resource-profile.sh'):
            shutil.copyfile(SCRIPT.parent / name, vm / name)
            (vm / name).chmod(0o700)
        values = ['VM_DIR=' + str(vm), 'VM_NAME=fixture', 'PID_FILE=debian13.pid',
            'SYSTEM_DISK=system.qcow2', 'DATA_DISK=work.raw' if format == 'raw' else 'DATA_DISK=fs.qcow2',
            'SEED_IMAGE=seed.img', 'SERIAL_LOG=serial.log', 'LATEST_BUILD_LINK=' + str(self.kernel),
            'GUEST_USER=debian', 'AGENTFS_DIR=/nonexistent', 'PROJECT_ROOT=/nonexistent',
            'vm_pid_matches() { return 1; }', 'ensure_kvm_access() { return 0; }',
            'allocate_port() { GUEST_PORT=2244; }']
        if format:values.append('DATA_DISK_FORMAT=' + format)
        if serial:values.append('DATA_DISK_SERIAL=' + serial)
        (vm / 'vm-env.sh').write_text('\n'.join(values) + '\n')
        result = subprocess.run([str(vm / 'start.sh')], cwd=vm,
            env={**os.environ,'PATH':str(self.binaries)+':'+os.environ['PATH'],'VM_DIR':str(vm)},capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads((vm / 'qemu-argv.json').read_text())

    def assert_explicit_order(self, argv, serial):
        devices = [argv[index+1] for index,value in enumerate(argv) if value == '-device' and argv[index+1].startswith('virtio-blk-pci,')]
        self.assertEqual(len(devices), 3)
        self.assertTrue(devices[0].startswith('virtio-blk-pci,drive=afs_system'))
        self.assertTrue(devices[1].startswith('virtio-blk-pci,drive=afs_data'))
        self.assertTrue(devices[2].startswith('virtio-blk-pci,drive=afs_seed'))
        if serial:self.assertIn('serial=' + serial, devices[1])
        drives = [argv[index+1] for index,value in enumerate(argv) if value == '-drive']
        self.assertIn('file=system.qcow2,if=none,id=afs_system,format=qcow2', drives)
        self.assertIn('file=seed.img,if=none,id=afs_seed,format=raw,readonly=on', drives)
        self.assertFalse(any('if=virtio' in value for value in drives))
        self.assertIn('root=/dev/vda1', argv[argv.index('-append')+1])

    def test_raw_serial_uses_system_work_seed_explicit_device_order(self):
        argv = self.start('raw','afseval-123456789abc')
        self.assert_explicit_order(argv,'afseval-123456789abc')
        block = json.loads(argv[argv.index('-blockdev')+1])
        self.assertEqual((block['driver'], block['file']['filename']), ('raw', 'work.raw'))
        self.assertIn('virtio-blk-pci,drive=afs_data,serial=afseval-123456789abc,discard=off,write-zeroes=off', argv)
        self.assertNotIn('systemd.mask=', argv[argv.index('-append')+1])

    def test_raw_without_serial_still_uses_explicit_device_order(self):
        self.assert_explicit_order(self.start('raw'),None)

    def test_legacy_default_keeps_original_three_implicit_drives(self):
        argv = self.start()
        drives = [argv[index+1] for index,value in enumerate(argv) if value == '-drive']
        self.assertEqual(drives, ['file=system.qcow2,if=virtio,format=qcow2',
            'file=fs.qcow2,if=virtio,format=qcow2','file=seed.img,if=virtio,format=raw,readonly=on'])
        self.assertFalse(any(value.startswith('virtio-blk-pci,') for value in argv))
        self.assertNotIn('-blockdev', argv)


class LayoutTreePublicationTests(unittest.TestCase):
    def setUp(self):
        self.m = load()
        spec = importlib.util.spec_from_file_location('layout_tree_guest_init', SCRIPT.parent/'experiment-guest-init.py')
        self.init = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.init)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def test_the_layout_entrypoint_forces_lsblk_tree_without_accepting_flat_ancestry(self):
        serial = 'afseval-0123456789ab'
        size = 1024**3
        partition = dict(path='/dev/vda1',type='part',**{'maj:min':'254:1'})
        nodes = [dict(path='/dev/vda',type='disk',size=100*1024**3,ro=False,**{'maj:min':'254:0'},children=[partition]),
            dict(path='/dev/vdb',type='disk',size=size,ro=False,serial=serial,**{'maj:min':'254:16'}),
            dict(path='/dev/vdc',type='disk',size=4096,ro=True,**{'maj:min':'254:32'})]
        flat = json.loads(json.dumps(nodes))
        flat[0].pop('children')
        flat.insert(1, partition)
        with self.assertRaises(ValueError):self.init.check_layout(flat,'254:1',serial,size)
        class LayoutAccepted(Exception):pass
        original_check = self.init.check_layout
        def accepted(*args):
            original_check(*args)
            raise LayoutAccepted()
        calls = []
        def checked(argv):
            calls.append(argv)
            if argv[0] == 'lsblk':return json.dumps({'blockdevices':nodes if '--tree' in argv else flat})
            if argv[0] == 'findmnt':return '{"filesystems":[{"maj:min":"254:1"}]}'
            raise AssertionError('no post-layout operation should run')
        with mock.patch.object(self.init.disk,'require_root'), mock.patch.object(self.init.disk,'checked',side_effect=checked), \
             mock.patch.object(self.init,'check_layout',side_effect=accepted), mock.patch.object(self.init,'imported_pools',return_value=[]):
            with self.assertRaises(LayoutAccepted):self.init.preflight(serial,size,'/mnt/experiment')
        commands = [argv for argv in calls if argv[0]=='lsblk']
        self.assertEqual(len(commands),1)
        for argv in commands:self.assertIn('--tree',argv)
        # The reused disk observer must also retain vda1 in its original-device
        # protection list; its flat PATH-only producer formerly lost that ID.
        device = mock.MagicMock()
        device.__str__.return_value = '/dev/vdb'
        device.stat.return_value = mock.Mock(st_mode=self.init.disk.stat.S_IFBLK|0o600,st_rdev=0)
        by_id = mock.MagicMock()
        by_id.__truediv__.return_value.resolve.return_value = device
        sysroot = self.root/'sys'
        (sysroot/'254:16/holders').mkdir(parents=True)
        swaps = self.root/'swaps'
        swaps.write_text('Filename Type Size Used Priority\n')
        def guest_path(value):
            if value=='/dev/disk/by-id':return by_id
            if value=='/sys/dev/block':return sysroot
            if value=='/proc/swaps':return swaps
            return Path(value)
        shared_calls = []
        def shared_checked(argv):
            shared_calls.append(argv)
            if argv[0]=='lsblk':return json.dumps({'blockdevices':nodes if '--tree' in argv else flat})
            if argv[0]=='findmnt':return '{"filesystems":[{"target":"/","maj:min":"254:1"}]}'
            if argv[0]=='wipefs':return '{"signatures":[]}'
            raise AssertionError('unexpected disk observation')
        with mock.patch.object(self.init.disk,'Path',side_effect=guest_path), \
             mock.patch.object(self.init.disk.os,'major',return_value=254), mock.patch.object(self.init.disk.os,'minor',return_value=16), \
             mock.patch.object(self.init.disk,'checked',side_effect=shared_checked), \
             mock.patch.object(self.init.disk,'run',return_value=subprocess.CompletedProcess([],2,stdout='',stderr='')):
            observed = self.init.disk.observe(serial,('/dev/vda','/dev/vdc'))
        self.assertIn('254:1',observed['originals'])
        self.assertIn('--tree',next(argv for argv in shared_calls if argv[0]=='lsblk'))

    def test_publication_records_the_read_only_base_files(self):
        self.assertTrue(callable(getattr(self.m,'publish_base',None)), 'publication-only tail is missing')
        base = self.root/'base'
        base.mkdir(mode=0o700)
        (base/'kernel').mkdir()
        (base/'kernel/kernelrelease').write_text('6.12-fixture')
        (base/'kernel/vmlinuz-6.12-fixture').write_bytes(b'kernel')
        (base/'ssh').mkdir()
        for name in (*self.m.SCRIPTS,'seed.img','ssh/debian13-host-ed25519','dependency-manifest.json'):
            path = base/name
            if name in self.m.SCRIPTS:shutil.copyfile(SCRIPT.parent/name,path)
            else:path.write_bytes(b'{}')
            path.chmod(0o500 if name in self.m.SCRIPTS else 0o400)
        for path in (base/'kernel').iterdir():path.chmod(0o400)
        (base/'system.qcow2').write_bytes(b'system')
        args = argparse.Namespace(source_vm=str(self.root/'source'),base=str(base),fresh_preparation={},cpus=24,memory_mb=65536,
            guest_user='debian',project_root=None,agentfs_dir=None)
        result = self.m.publish_base(args)
        self.assertEqual(result['state'],'ready')
        self.assertEqual(self.m.verify_base(base)['cpus'],24)
        self.assertEqual((base/'system.qcow2').stat().st_mode & 0o222,0)


class GuestHelperBytecodeTests(unittest.TestCase):
    def test_normal_script_import_leaves_exclusive_upload_directory_without_bytecode(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            for name in ('experiment-guest-init.py','eval-disk-guest.py'):
                shutil.copyfile(SCRIPT.parent/name,root/name)
            # Match ordinary python script.py execution without -B, and make
            # adjacent caches observable even when this Mac exports a prefix.
            program = ('import runpy,sys; sys.pycache_prefix=None; sys.dont_write_bytecode=False; '
                       'sys.argv=[sys.argv[1],"--help"]; '
                       'runpy.run_path(sys.argv[0],run_name="__main__")')
            result = subprocess.run(['python3','-c',program,str(root/'experiment-guest-init.py')],capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual({p.name for p in root.iterdir()},{'experiment-guest-init.py','eval-disk-guest.py'})
            # Also verify the override is local: loading the module restores
            # Python's preexisting bytecode policy instead of changing callers.
            program = ('import runpy,sys; sys.pycache_prefix=None; sys.dont_write_bytecode=False; '
                       'runpy.run_path(sys.argv[1],run_name="bytecode_policy_probe"); '
                       'assert sys.dont_write_bytecode is False')
            result = subprocess.run(['python3','-c',program,str(root/'experiment-guest-init.py')],capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual({p.name for p in root.iterdir()},{'experiment-guest-init.py','eval-disk-guest.py'})


class QgaSocketPathTests(unittest.TestCase):
    def setUp(self):
        self.m = load()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def test_unix_socket_limit_counts_utf8_bytes_and_accepts_107_only(self):
        self.assertTrue(callable(getattr(self.m,'check_qga_socket_path',None)), 'socket-path preflight is absent')
        suffix = '/qga.sock'
        vm = '/'+'a'*(107-len(suffix.encode())-1)
        self.assertEqual(len((vm+suffix).encode()),107)
        self.m.check_qga_socket_path(Path(vm))
        with self.assertRaises(ValueError):self.m.check_qga_socket_path(Path(vm+'a'))
        with self.assertRaises(ValueError):self.m.check_qga_socket_path(Path(vm[:-1]+'é'))

    def test_long_run_path_fails_before_mkdir_or_image_allocation(self):
        base = self.root/'base'
        base.mkdir(mode=0o700)
        runs = self.root/'runs'
        runs.mkdir(mode=0o700)
        command = self.root/'command.json'
        command.write_text('["true"]')
        args = argparse.Namespace(base=str(base),runs_root=str(runs),run_id='r'+'x'*95,size='32G',
            command_file=str(command),export=[],qualification='/mnt/experiment/trial/manifest.json',
            guest_closure='/mnt/experiment/trial.row-closure.json',export_limit_bytes=1000,
            known_commitment_bytes=0,reserve_bytes=0,margin_bytes=0)
        config = dict(measurement_scope='original CLI',host_cache_state='unknown')
        with mock.patch.object(self.m,'verify_base',return_value=config), mock.patch.object(self.m,'run_command') as images, \
             mock.patch.object(self.m,'load_disk_helper') as disks:
            with self.assertRaises(ValueError):self.m.create_run(args)
        self.assertFalse((runs/args.run_id).exists())
        self.assertEqual(images.call_count,0)
        self.assertEqual(disks.call_count,0)


class FreshEntryAndSeedTests(unittest.TestCase):
    def test_seed_renderer_handles_external_instance_and_custom_template_before_image_io(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();instance=root/'instance';instance.mkdir();tools=root/'bin';tools.mkdir()
            scripts=SCRIPT.parent;calls=root/'calls'
            for name in ('vm-env.sh','resource-profile.sh','start.sh','stop.sh','ssh-vm.sh'):
                shutil.copyfile(scripts/name,instance/name)
            (instance/'ssh').mkdir();(instance/'ssh/debian13-host-ed25519').write_text('private fixture')
            public='ssh-ed25519 AAAA fixture';(instance/'ssh/debian13-host-ed25519.pub').write_text(public)
            (instance/'base').mkdir();image=instance/'base/debian-13-genericcloud-amd64.qcow2';image.write_text('image fixture')
            for name in ('debian13.qcow2','fs.qcow2'):(instance/name).write_text('existing disk')
            for name,body in [('sha512sum','cat >/dev/null'),('qemu-img','echo qemu >> "$CALLS"; exit 91'),
                    ('curl','echo curl >> "$CALLS"; exit 91'),
                    ('cloud-localds','echo cloud >> "$CALLS"; cp "$2" "$1"; cat "$3" >> "$1"')]:
                path=tools/name;path.write_text('#!/bin/sh\n'+body+'\n');path.chmod(0o700)
            template=root/'user-data';template.write_text('#cloud-config\ncustom: __AGENTFS_SSH_PUBLIC_KEY__\n')
            env={key:value for key,value in os.environ.items() if not key.startswith('QEMU_')}
            env.update(VM_DIR=str(instance),USER_DATA_TEMPLATE=str(template),PATH=str(tools)+os.pathsep+env['PATH'],CALLS=str(calls))
            for script in ('init.sh','rebuild-seed.sh'):
                done=subprocess.run(['bash',str(scripts/script)],env=env,cwd=root,capture_output=True,text=True)
                self.assertEqual(done.returncode,0,done.stderr)
                seed=(instance/'seed.img').read_text();self.assertIn('custom: '+public,seed);self.assertIn('instance-id:',seed)
            self.assertEqual(calls.read_text().splitlines(),['cloud','cloud'])
            calls.unlink();image.unlink()
            for name in ('debian13.qcow2','fs.qcow2','seed.img'):(instance/name).unlink()
            template.write_text('invalid: no key placeholder\n')
            failed=subprocess.run(['bash',str(scripts/'init.sh')],env=env,cwd=root,capture_output=True,text=True)
            self.assertNotEqual(failed.returncode,0);self.assertIn('expected exactly one',failed.stderr)
            self.assertFalse(calls.exists());self.assertFalse((instance/'seed.img').exists())


if __name__ == '__main__':
    unittest.main()


class StopScriptTests(unittest.TestCase):
    """stop.sh on stubs: a fake guest whose logind accepts or refuses the poweroff (after fr's stub test)."""
    MARKER = '== poweroff refused; logind state follows'

    def stop(self, poweroff, start, timer='true'):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        root = Path(temp.name); bin_dir = root/'bin'; bin_dir.mkdir()
        shutil.copyfile(SCRIPT.parent/'stop.sh', root/'stop.sh')
        # Not this test's child: once killed it is reaped by init, as QEMU is, not left a zombie.
        qemu = int(subprocess.check_output(['sh', '-c', 'sleep 60 </dev/null >/dev/null 2>&1 & echo $!'], text=True))
        self.addCleanup(lambda: subprocess.run(['kill', str(qemu)], capture_output=True))
        (root/'qemu.pid').write_text(str(qemu))
        (root/'vm-env.sh').write_text('PID_FILE=%s/qemu.pid\nvm_pid_matches() { [ -n "$1" ] && kill -0 "$1" 2>/dev/null; }\n' % root)
        (root/'ssh-vm.sh').write_text('#!/bin/bash\nwhile [ "$1" = -o ]; do shift 2; done\nPATH=%s:$PATH bash -c "$1"\n' % bin_dir)
        stubs = dict(sudo='exec "$@"', sync='exit 0', seq='echo $(/usr/bin/seq 1 30)', sleep='exec /bin/sleep 0.1',
                     loginctl='echo "stub loginctl $*"', pgrep='echo "stub pgrep $*"', tail='echo "stub tail $*"', journalctl='echo "stub journalctl $*"',
                     **{'systemd-inhibit': 'echo "stub systemd-inhibit $*"',
                        # A transient timer: record it, then run its command as PID 1 would, unless it fails.
                        'systemd-run': 'echo "systemd-run $*" >> %s/calls\n%s || exit $?\nwhile [ "${1#--}" != "$1" ]; do shift; done\n"$@" &' % (root, timer)},
                     systemctl='echo "$*" >> %s/calls\ncase "$1" in\n poweroff) %s;;\n start) %s;;\n is-active) echo active;;\nesac\n'
                               % (root, poweroff, start))
        for name, body in stubs.items():
            (bin_dir/name).write_text('#!/bin/bash\n' + body + '\n')
        for path in [root/'stop.sh', root/'ssh-vm.sh', *bin_dir.iterdir()]:
            path.chmod(0o755)
        done = subprocess.run([str(root/'stop.sh')], env=dict(os.environ, VM_DIR=str(root), PATH=str(bin_dir) + os.pathsep + os.environ['PATH']),
                              capture_output=True, text=True, timeout=60)
        calls = (root/'calls').read_text().splitlines() if (root/'calls').exists() else []
        return done, calls, qemu

    def test_an_accepted_poweroff_is_one_call_and_nothing_else(self):
        done, calls, _ = self.stop('kill $(cat ${0%/bin/*}/qemu.pid)', 'exit 9')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(calls, ['poweroff'])
        self.assertNotIn(self.MARKER, done.stderr)

    def test_a_refused_poweroff_records_logind_and_asks_pid_1_for_the_same_target(self):
        refuse = "echo 'Call to PowerOff failed: Access denied' >&2; exit 1"
        done, calls, _ = self.stop(refuse, 'kill $(cat ${0%/bin/*}/qemu.pid)')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(calls[0], 'poweroff')
        self.assertEqual(calls[-2:], ['systemd-run --quiet --on-active=2 systemctl start --no-block --job-mode=replace-irreversibly poweroff.target',
                                     'start --no-block --job-mode=replace-irreversibly poweroff.target'])
        self.assertEqual(done.stderr.count(self.MARKER), 1)
        for line in ('stub loginctl list-sessions', 'stub systemd-inhibit --list', 'stub journalctl -u systemd-logind'):
            self.assertIn(line, done.stderr)

    def test_a_vm_that_still_runs_is_never_reported_stopped(self):
        refuse = "echo 'Call to PowerOff failed: Access denied' >&2; exit 1"
        # The delayed start does nothing or fails: the wait runs out. The timer itself fails: SSH reports it.
        for start, timer, message in (('exit 0', 'true', 'has not powered off'), ('exit 1', 'true', 'has not powered off'),
                                      ('exit 0', 'false', 'VM remains running')):
            with self.subTest(start=start, timer=timer):
                done, calls, qemu = self.stop(refuse, start, timer)
                self.assertEqual(done.returncode, 1)
                self.assertIn(message, done.stderr)
                os.kill(qemu, 0)
