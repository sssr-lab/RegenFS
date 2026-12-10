"""Portable guard boundaries; real Linux mount/CRIU acceptance is separate."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'benchmark/harness'))
try:
    import runc_controller_guard as guard
except ModuleNotFoundError:
    guard = None


class RuncControllerGuardTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(guard,'owned runc controller guard missing')
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.cg = self.directory/'cgroup'
        self.parent = self.cg/'delegated'/'owned-parent'
        (self.parent/'native-helpers').mkdir(parents=True)
        for directory in (self.cg,self.parent.parent,self.parent):
            (directory/'cgroup.subtree_control').write_text('cpu memory pids\n')
        info = self.cg.stat()
        self.mountinfo = self.directory/'mountinfo'
        self.mountinfo.write_text(f'32 23 {os.major(info.st_dev)}:{os.minor(info.st_dev)} / {self.cg} rw,nosuid,nodev,noexec shared:2 - cgroup2 cgroup rw\n')
        self.output = self.directory/'resources'
        self.output.mkdir()
        info = self.parent.stat()
        mount = dict(root='/',mount_id='32',device=str(os.major(info.st_dev))+':'+str(os.minor(info.st_dev)))
        receipt = dict(schema_version=1,status='observing',scope='owned-runtime-task-domain',owner_token='runtime-owner',
            ownership_receipt=str(self.output/'owned-crab-parent.json'),cgroup_path=str(self.parent),
            cgroup_root=str(self.cg),cgroup_identity=[info.st_dev,info.st_ino],mount=mount)
        (self.output/'owned-crab-parent.json').write_text(json.dumps(receipt))
        self.resources = SimpleNamespace(root=ROOT,output=self.output,receipt=receipt,helper_command=lambda argv:list(argv))
        self.binary = self.directory/'runc-real'
        self.binary.write_text('#!/bin/sh\nexit 0\n')
        self.binary.chmod(0o700)
        engine = self.directory/'engine.json'
        engine.write_text(json.dumps(dict(storage_planes=dict(runtime_root=str(self.directory/'runtime')))))
        self.environment = dict(engine_config=str(engine),native_toolchain=dict(tools=dict(runc=dict(path=str(self.binary)))))
        self.addCleanup(patch.stopall)
        patch.object(guard,'MOUNTINFO',self.mountinfo).start()

    def prepared(self, *, preflight_code=0):
        completed = subprocess.CompletedProcess([],preflight_code,
            json.dumps(dict(status='ready',qualified=True)) if preflight_code==0 else '', 'mount denied' if preflight_code else '')
        with patch.object(guard.subprocess,'run',return_value=completed):
            return guard.prepare_guard(self.resources,self.environment)

    def test_binding_pins_real_binary_and_only_owned_path_overlay(self):
        descriptor = self.prepared()
        binding = json.loads(Path(descriptor['binding_path']).read_text())
        self.assertEqual(binding['real_runc']['sha256'],hashlib.sha256(self.binary.read_bytes()).hexdigest())
        self.assertEqual(binding['parent']['owner_token'],'runtime-owner')
        self.assertEqual([Path(row['path']) for row in binding['ancestors']],[self.cg,self.parent.parent])
        self.assertEqual([path.name for path in Path(descriptor['bin_dir']).iterdir()],['runc'])
        self.assertEqual(binding['helper']['path'],str(ROOT/'benchmark/harness/runc_controller_guard.py'))
        from agentsfs_setup import firstparty_source_files
        self.assertIn(Path(binding['helper']['path']),firstparty_source_files(ROOT))

    def test_launch_binds_current_bytes_without_a_stale_setup_toolchain_proof(self):
        self.environment['native_toolchain']['tools']['runc']['sha256'] = 'obsolete-setup-proof'
        descriptor = self.prepared()
        binding = json.loads(Path(descriptor['binding_path']).read_text())
        self.assertEqual(binding['real_runc']['sha256'], hashlib.sha256(self.binary.read_bytes()).hexdigest())
        self.assertEqual(binding['parent']['owner_token'], 'runtime-owner')

    def test_hash_drift_refuses_before_namespace_or_exec(self):
        descriptor = self.prepared()
        self.binary.write_text('changed original binary')
        with patch.object(guard,'unshare_mount_namespace') as unshare, patch.object(guard.os,'execve') as execute:
            with self.assertRaisesRegex((ValueError,RuntimeError),'binary|hash|identity'):
                guard.execute(descriptor['binding_path'],['--root','owned-state','create','sandbox'])
        unshare.assert_not_called()
        execute.assert_not_called()

    def test_namespace_failure_never_execs_original_runc(self):
        descriptor = self.prepared()
        with patch.object(guard.platform,'system',return_value='Linux'), \
             patch.object(guard,'namespace_identity',return_value=[1,10]), \
             patch.object(guard,'unshare_mount_namespace',side_effect=PermissionError('unshare denied')), \
             patch.object(guard.os,'execve') as execute:
            with self.assertRaisesRegex(PermissionError,'unshare denied'):
                guard.execute(descriptor['binding_path'],['--root','owned-state','restore','sandbox'])
        execute.assert_not_called()
        rows=[json.loads(line) for line in Path(descriptor['invocations_path']).read_text().splitlines()]
        self.assertEqual(rows[-1]['status'],'refused')

    def test_guard_syscalls_protect_only_real_ancestor_files_then_absolute_exec(self):
        descriptor = self.prepared()
        calls=[]
        def mount(source,target,flags):
            calls.append((source,str(target),flags))
            if flags==guard.MS_PRIVATE:
                self.mountinfo.write_text(self.mountinfo.read_text().replace(' shared:2',''))
            elif flags & guard.MS_REMOUNT:
                info=Path(target).stat()
                with self.mountinfo.open('a') as stream:
                    stream.write(f'{40+len(calls)} 32 {os.major(info.st_dev)}:{os.minor(info.st_dev)} / {target} ro,nosuid,nodev,noexec - cgroup2 cgroup rw\n')
        args=['--root','owned-state','restore','--image-path','sensitive-token-value','sandbox']
        with patch.object(guard.platform,'system',return_value='Linux'), \
             patch.object(guard,'namespace_identity',side_effect=[[1,10],[1,11]]), \
             patch.object(guard,'unshare_mount_namespace',side_effect=lambda:calls.append('unshare')), \
             patch.object(guard,'mount',side_effect=mount), \
             patch.object(guard.os,'execve') as execute:
            guard.execute(descriptor['binding_path'],args)
        self.assertEqual(calls[0],'unshare')
        self.assertEqual(calls[1],(None,str(self.cg),guard.MS_PRIVATE))
        protected=[self.cg/'cgroup.subtree_control',self.parent.parent/'cgroup.subtree_control']
        self.assertEqual([row[1] for row in calls[2:]],[str(path) for path in protected for _ in range(2)])
        self.assertTrue(all(str(self.parent) not in row[1] for row in calls[1:]))
        execute.assert_called_once_with(str(self.binary),[str(self.binary),*args],os.environ)
        self.assertNotIn('sensitive-token-value',Path(descriptor['invocations_path']).read_text())
        self.assertEqual((self.cg/'cgroup.subtree_control').read_text(),'cpu memory pids\n')
        final=guard.finish_guard(self.resources.receipt)
        self.assertTrue(final['qualified'],final)
        self.assertEqual(final['invocations'][0]['proof']['protected_controls'],[str(path) for path in protected])

    def test_direct_crab_accounting_refuses_before_owned_runtime(self):
        import cli
        environment=dict(resource_accounting=dict(delegated_parent=str(self.parent.parent)))
        config=self.directory/'environment.json'
        config.write_text(json.dumps(environment))
        with patch.object(cli,'runtime',return_value={}), \
             patch('fixtures.sdk_acceptance.acceptance',return_value=dict(status='passed')), \
             patch('native_environment.inspect_crab_environment',return_value=environment), \
             patch('native_environment.owned_crab_runtime') as owner:
            with self.assertRaisesRegex(RuntimeError,'direct CRAB fixture.*accounting'):
                cli.main(['test','--systems','crab','--level','integration','--native-config',str(config),
                    '--start-owned-daemon','--output',str(self.directory/'direct')])
        owner.assert_not_called()

    def test_preflight_failure_refuses_owned_daemon_without_popen(self):
        import native_environment
        environment=dict(self.environment,owner='agentsfs-pi-native',socket=str(self.directory/'crab.sock'),
            directory=str(self.directory),daemon_python=sys.executable,
            resource_accounting=dict(delegated_parent=str(self.parent.parent)))
        with patch.object(guard.subprocess,'run',return_value=subprocess.CompletedProcess([],1,'','denied')), \
             patch.object(native_environment.subprocess,'Popen') as popen:
            with self.assertRaisesRegex(RuntimeError,'guard|preflight'):
                with native_environment.owned_crab_daemon(environment,resources=self.resources): pass
        popen.assert_not_called()

    def test_requested_accounting_refuses_external_daemon_before_task(self):
        import native_environment
        output=self.directory/'external'
        environment=dict(resource_accounting=dict(delegated_parent=str(self.parent.parent)))
        entered=False
        with self.assertRaisesRegex(RuntimeError,'accounting requires.*owned daemon'):
            with native_environment.owned_crab_runtime(ROOT,output,environment,start_daemon=False):
                entered=True
        self.assertFalse(entered)
        receipt=json.loads((self.directory/'external-crab-resources/owned-crab-parent.json').read_text())
        self.assertFalse(receipt['qualified'])

    def test_successful_daemon_overlay_is_local_and_keeps_original_toolchain(self):
        import native_environment
        before = os.environ.get('PATH')
        socket = self.directory/'crab.sock'
        environment=dict(self.environment,owner='agentsfs-pi-native',socket=str(socket),directory=str(self.directory),
            daemon_python=sys.executable,installed_package=str(self.directory/'crab'),
            resource_accounting=dict(delegated_parent=str(self.parent.parent)))
        code=[None]
        process=SimpleNamespace(pid=12345,poll=lambda:code[0],send_signal=lambda _signal:None,
            wait=lambda **_kwargs:code.__setitem__(0,0))
        def launch(*args,**kwargs):
            socket.touch()
            self.assertEqual(os.environ.get('PATH'),before)
            self.assertTrue(kwargs['env']['PATH'].startswith(str(self.output/'runc-controller-guard/bin')+os.pathsep))
            return process
        self.resources.observe_daemon=lambda _pid:None
        probe=SimpleNamespace(identity=dict(pid=12345,starttime_ticks=1),sample=lambda:None)
        with patch.object(guard.subprocess,'run',return_value=subprocess.CompletedProcess([],0,
                json.dumps(dict(status='ready',qualified=True)),'')), \
             patch.object(native_environment.subprocess,'Popen',side_effect=launch), \
             patch('collection.ResourceCollector',return_value=probe), \
             patch.dict(sys.modules,crab=SimpleNamespace(Engine=SimpleNamespace(connect=lambda _socket:SimpleNamespace(stop=lambda:None)))):
            with native_environment.owned_crab_daemon(environment,resources=self.resources):
                self.assertEqual(environment['native_toolchain']['tools']['runc']['path'],str(self.binary))
        self.assertEqual(os.environ.get('PATH'),before)
        self.assertTrue(self.resources.receipt['daemon_shutdown']['qualified'])

    def test_final_ancestor_drift_is_unavailable_without_undo(self):
        descriptor = self.prepared()
        log=Path(descriptor['invocations_path'])
        log.write_text(json.dumps(dict(status='ready',kind='exec',binding_sha256=descriptor['binding_sha256']))+'\n')
        (self.parent.parent/'cgroup.subtree_control').write_text('cpu io memory pids\n')
        final=guard.finish_guard(self.resources.receipt)
        self.assertFalse(final['qualified'])
        self.assertIn('controller',final['reason'])
        self.assertEqual((self.parent.parent/'cgroup.subtree_control').read_text(),'cpu io memory pids\n')


if __name__=='__main__': unittest.main()
