"""Smoke mechanism only. QEMU, SSH and installed-runtime boundaries are fixtures."""
import argparse
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))


def smoke_module():
    if importlib.util.find_spec('vm_smoke') is None:
        raise AssertionError('normal mechanism smoke entry is missing')
    import vm_smoke
    return vm_smoke


class GuestSmokeTests(unittest.TestCase):
    def test_real_marker_and_named_archive_keep_mechanism_qualification(self):
        smoke = smoke_module()
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary).resolve()
            with patch.object(smoke, 'WORK', work), patch('runtime_setup.inspect_runtime', return_value=dict(ready=True, artifact_id='fixture')):
                receipt = smoke.guest_check('smoke-0')
                self.assertEqual(receipt['qualification'], 'mechanism_only')
                self.assertTrue(receipt['marker_absent_before'])
                self.assertFalse(receipt['model_execution']); self.assertFalse(receipt['official_scorer_execution'])
                marker, metadata = smoke.guest_files()
                self.assertEqual(marker.read_bytes(), b'smoke-0\n')
                self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
                self.assertEqual(json.loads(metadata.read_text()), receipt)
                archive = io.BytesIO(); smoke.guest_export(archive)
                archive.seek(0)
                import tarfile
                with tarfile.open(fileobj=archive) as stream:
                    self.assertEqual({item.name for item in stream}, set(smoke.EXPORT_NAMES))
                with self.assertRaisesRegex(ValueError, 'already exists'):
                    smoke.guest_check('smoke-1')
                self.assertEqual(marker.read_bytes(), b'smoke-0\n')

    def test_unready_runtime_does_not_create_marker(self):
        smoke = smoke_module()
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary).resolve()
            with patch.object(smoke, 'WORK', work), patch('runtime_setup.inspect_runtime', return_value=dict(ready=False)):
                with self.assertRaisesRegex(ValueError, 'runtime'):
                    smoke.guest_check('smoke-0')
                self.assertEqual(list(work.iterdir()), [])

    def test_isolated_cli_help_uses_normal_source(self):
        smoke = smoke_module()
        for script, arguments in [('vm_smoke.py', ['--help']), ('vm_batch.py', ['smoke','--help'])]:
            result = subprocess.run([sys.executable, '-I', '-B', str(smoke.ROOT/'benchmark/harness'/script), *arguments],
                cwd='/', text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('--inputs', result.stdout)


class HostSmokeTests(unittest.TestCase):
    def setUp(self):
        self.smoke = smoke_module(); self.driver = self.smoke.load_driver()
        self.temporary = tempfile.TemporaryDirectory(prefix='afs-smoke-', dir='/tmp')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve(); self.root.chmod(0o700)
        self.runs = self.root/'runs'; self.runs.mkdir(mode=0o700)
        self.guest = self.root/'guest'; self.guest.mkdir()
        self.inputs = dict(base=str(self.root/'base'), runs_root=str(self.runs), run_id_prefix='smoke',
            known_commitment_bytes=32*1024**3, reserve_bytes=32*1024**3, margin_bytes=8*1024**3)
        self.created=[]; self.initializers=[]; self.completed={}; self.active=set(); self.guest_roots={}

    def create(self, args):
        # Only the QEMU/raw-disk provisioning boundary is replaced. State files,
        # leases, export checks, archive extraction and owned deletion are real.
        run = self.driver.new_run_directory(Path(args.runs_root), args.run_id)
        for name in ('vm','storage','results'): (run/name).mkdir(mode=0o700)
        overlay=run/'vm/system.qcow2'; overlay.write_bytes(b'owned fixture overlay')
        directory=run/'storage'/('afs-eval-'+('0' if args.run_id.endswith('0') else '1')*32); directory.mkdir()
        disk=directory/'disk.raw'; disk.write_bytes(b'owned fixture raw disk')
        state=dict(owner=self.driver.OWNER,run_dir=str(run),vm=str(run/'vm'),run_id=args.run_id,state='prepared',
            command=json.loads(Path(args.command_file).read_text()),exports=[],qualification=args.qualification,
            guest_closure=args.guest_closure,env_names=[],export_limit_bytes=args.export_limit_bytes,
            work_disks={str(path):self.driver.file_identity(path) for path in (overlay,disk)},
            raw_disk=dict(serial='afseval-'+('0' if args.run_id.endswith('0') else '1')*12,bytes=2*1024**3,path=str(disk)))
        self.driver.save(run/'results/state.json',state)
        work=self.guest/args.run_id; work.mkdir(); self.guest_roots[run/'vm']=work
        self.created.append(args)
        return state

    def command(self, argv, **kwargs):
        vm=Path(kwargs['vm'])
        if Path(argv[0]).name=='start.sh': self.active.add(vm)
        elif Path(argv[0]).name=='stop.sh': self.active.remove(vm)
        else: self.fail('unexpected external command')
        return subprocess.CompletedProcess(argv,0,stdout=b'',stderr=b'')

    def ssh(self, vm, command, **kwargs):
        words=shlex.split(command)
        state=self.driver.read_state(vm.parent)
        if self.driver.GUEST_EXEC in words:
            self.completed[vm]=dict(argv=state['command'],returncode=0)
            with patch.object(self.smoke,'WORK',self.guest_roots[vm]), patch('runtime_setup.inspect_runtime',return_value=dict(ready=True)):
                self.smoke.guest_check(state['run_id'])
            return subprocess.CompletedProcess(words,0,stdout=b'',stderr=b'')
        if words[-1].endswith('/completed.json'):
            return subprocess.CompletedProcess(words,0,stdout=json.dumps(self.completed[vm]).encode(),stderr=b'')
        self.initializers.append(words)
        return subprocess.CompletedProcess(words,0,stdout=b'',stderr=b'')

    def receive(self, vm, command, archive, stderr, limit):
        with patch.object(self.smoke,'WORK',self.guest_roots[vm]),archive.open('xb') as out:
            self.smoke.guest_export(out)
        stderr.write_bytes(b'')

    def run_fixture(self, failure=None, **overrides):
        receive=self.receive
        if failure=='export':
            def receive(vm,command,archive,stderr,limit):
                self.receive(vm,command,archive,stderr,limit)
                # Actual extraction sees corrupted archive bytes.
                archive.write_bytes(b'not a tar stream')
        with patch.object(self.driver,'create_run',self.create), patch.object(self.driver,'run_command',self.command), \
             patch.object(self.driver,'wait_ssh'), patch.object(self.driver,'ssh',self.ssh), \
             patch.object(self.driver,'receive_archive',receive), patch.object(self.driver,'vm_stopped',side_effect=lambda vm:vm not in self.active):
            if failure=='stop':
                with patch.object(self.driver,'stop_vm',side_effect=ValueError('shutdown unconfirmed')):
                    return self.smoke.run_smoke(dict(self.inputs,**overrides),driver=self.driver)
            return self.smoke.run_smoke(dict(self.inputs,**overrides),driver=self.driver)

    def test_two_fresh_rows_export_real_markers_then_delete_only_owned_disks(self):
        result=self.run_fixture()
        self.assertEqual(result['state'],'completed'); self.assertEqual(result['qualification'],'mechanism_only')
        self.assertEqual(len(self.created),2)
        self.assertEqual([args.size for args in self.created],['2G','2G'])
        for index,row in enumerate(result['rows']):
            self.assertTrue(row['marker_absent_before']); self.assertTrue(row['vm_closed']); self.assertTrue(row['workdisk_deleted'])
            self.assertNotIn('official_score',row)
            state=self.driver.read_state(self.runs/('smoke-'+str(index)))
            self.assertEqual(state['state'],'smoke_cleaned')
            self.assertTrue(all(not Path(path).exists() for path in state['work_disks']))
            exported=Path(row['export_directory'])/'files'/self.smoke.guest_files()[0].relative_to('/')
            self.assertEqual(exported.read_bytes(),('smoke-'+str(index)+'\n').encode())
        self.assertTrue(all('experiment-guest-init.py' in words[5] or any('experiment-guest-init.py' in word for word in words) for words in self.initializers))
        with self.assertRaises(FileExistsError): self.run_fixture()
        self.assertEqual(len(self.created),2)

    def test_unconfirmed_export_or_shutdown_retains_disks_and_stops_before_second_row(self):
        for failure in ('export','stop'):
            with self.subTest(failure=failure):
                result=self.run_fixture(failure,run_id_prefix=failure)
                self.assertEqual(result['state'],'paused')
                self.assertEqual(len(result['rows']),1)
                row=result['rows'][0]; self.assertTrue(row['workdisk_retained']); self.assertFalse(row['workdisk_deleted'])
                state=self.driver.read_state(Path(row['run_dir']))
                self.assertTrue(all(Path(path).is_file() for path in state['work_disks']))
                self.assertEqual(state['state'],'smoke_retained')

    def test_create_collision_does_not_rewrite_another_runs_state(self):
        command_file = self.root/'command.json'; command_file.write_text('[]')
        args = argparse.Namespace(runs_root=str(self.runs),run_id='smoke-0',command_file=str(command_file),
            qualification='/unused',guest_closure='/unused-closure',export_limit_bytes=1024)
        self.create(args)
        state_path = self.runs/'smoke-0/results/state.json'; before = state_path.read_bytes()
        with patch.object(self.driver, 'create_run', side_effect=FileExistsError('competing run exists')):
            row = self.smoke._run_row(self.driver, self.inputs, 'smoke-0', '/opt/agentsfs')
        self.assertEqual(row['state'], 'smoke_retained')
        self.assertEqual(state_path.read_bytes(), before, 'failed creation must never adopt another run')

    def test_replaced_owned_disk_retains_every_disk_after_normal_stop(self):
        original_stop = self.driver.stop_vm
        def replace_after_stop(vm, results):
            original_stop(vm, results)
            overlay = vm/'system.qcow2'; overlay.rename(vm/'original-overlay')
            overlay.write_bytes(b'replaced inode must never be deleted')
        with patch.object(self.driver, 'stop_vm', replace_after_stop):
            result = self.run_fixture()
        self.assertEqual(result['state'], 'paused')
        self.assertEqual(len(self.created), 1)
        row = result['rows'][0]; state = self.driver.read_state(Path(row['run_dir']))
        self.assertTrue(all(Path(path).exists() for path in state['work_disks']))
        self.assertEqual((Path(state['vm'])/'system.qcow2').read_bytes(), b'replaced inode must never be deleted')
        self.assertIn('identity changed', row['error'])

    def test_explicit_row_assets_use_normal_initializer_and_caller_size(self):
        result=self.run_fixture(row_bindings='/opt/owned/row-bindings.json',row=4,size='128G')
        self.assertEqual(result['state'],'completed')
        self.assertEqual([args.size for args in self.created],['128G','128G'])
        self.assertTrue(all(any(word.endswith('/vm_row_init.py') for word in words) and '--row' in words and '4' in words for words in self.initializers))

    def test_bad_ownership_path_or_partial_asset_binding_fails_before_creation(self):
        for override in (dict(run_id_prefix='../escape'),dict(row=0),dict(row_bindings='/safe/bindings'),dict(guest_root='/x/../root')):
            with self.subTest(override=override), self.assertRaises(ValueError): self.run_fixture(**override)
        self.assertEqual(self.created,[])


if __name__=='__main__': unittest.main()
