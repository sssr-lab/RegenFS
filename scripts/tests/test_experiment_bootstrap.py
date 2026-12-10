"""Fresh bootstrap contracts; local tests never download, boot or build a kernel."""
import argparse
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'debian13-qemu/bootstrap-experiment-base.py'


def load():
    spec = importlib.util.spec_from_file_location('fresh_bootstrap', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FreshBootstrapTests(unittest.TestCase):
    def test_complete_socket_path_checked_before_workspace_creation(self):
        m = load()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            args = argparse.Namespace(base=str(root / ('b' * 85)), workspace=str(root / 'new'),
                                      snapshots=str(root / 'snapshots'), project_root=str(ROOT), cpus=2, memory_mb=2048)
            with self.assertRaisesRegex(ValueError, 'UTF-8 bytes'):
                m.preflight(args, host_check=False)
            self.assertFalse((root / 'new').exists())

    def test_inputs_are_plain_source_and_new_directories(self):
        m = load()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            args = argparse.Namespace(base=str(root / 'base'), workspace=str(root / 'new'),
                                      snapshots=str(root / 'snapshots'), project_root=str(ROOT), cpus=2, memory_mb=2048)
            m.preflight(args, host_check=False)
            self.assertFalse((root / 'new').exists())
            (root / 'new').mkdir()
            with self.assertRaises(FileExistsError):
                m.preflight(args, host_check=False)

    def test_fresh_template_has_no_data_mount_or_implicit_node_install(self):
        template = (ROOT / 'debian13-qemu/experiment-user-data').read_text()
        self.assertEqual(template.count('__AGENTFS_SSH_PUBLIC_KEY__'), 1)
        for forbidden in ('/mnt/fs', 'mkfs', 'NODE_VERSION', 'docker.io'):
            self.assertNotIn(forbidden, template)

    def test_guest_bootstrap_installs_dependencies_once_before_normal_setup(self):
        script = (ROOT / 'debian13-qemu/bootstrap-experiment-guest.sh').read_text()
        self.assertLess(script.index('apt-get install'), script.index('./scripts/setup-environment.sh'))
        self.assertIn('python3-yaml', script)
        self.assertIn('python3-venv', script)
        self.assertIn('zfs-dkms', script)
        self.assertIn('modprobe zfs', script)
        self.assertIn('pkg-config clang llvm bpftool', script)
        self.assertIn('clang llvm-config bpftool', script)
        self.assertIn('--systems nocp,agentsfs,contextfs,branchfs,deltafs-core', script)
        self.assertIn('from methods.crab import setup', script)
        self.assertIn('native_toolchain()', script)
        self.assertNotIn('node_version=', script)
        self.assertIn('scripts/original-graders.py prepare --suite swe-bench-verified --fresh', script)
        self.assertNotIn('scripts/original-graders.py score', script)
        self.assertNotIn('test-checkpoint.sh', script)
        self.assertNotIn('test-agentfs-sidecar-restore.sh', script)

    def test_fresh_plan_reuses_normal_vm_and_single_publication(self):
        m = load()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            args = argparse.Namespace(base=str(root / 'b'), workspace=str(root / 'w'),
                project_root=str(ROOT), cpus=2, memory_mb=2048, guest_user='debian',
                system_size='40G', jobs=2)
            plan = m.commands(args, root / 'w', root / 'w/kernel-source')
            flat = '\n'.join(' '.join(map(str, command)) for command in plan)
            self.assertIn(str(ROOT / 'debian13-qemu/init.sh'), flat)
            self.assertIn('--build-only', flat)
            self.assertIn('--install-only', flat)
            self.assertNotIn('provision-kernel-vm.sh', flat)


class FreshGuestTests(unittest.TestCase):
    def test_fresh_base_rejects_legacy_mounts_before_installing_helpers(self):
        spec = importlib.util.spec_from_file_location('fresh_guest', ROOT / 'debian13-qemu/experiment-guest-init.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with mock.patch.object(module.disk, 'require_root'), mock.patch.object(module, 'imported_pools', return_value=[]), \
             mock.patch.object(module.Path, 'read_text', return_value='/dev/vdb /mnt/fs ext4 defaults 0 0\n'):
            with self.assertRaisesRegex(ValueError, 'legacy/trial'):
                module.prepare_fresh_base()

class PreparedExportTests(unittest.TestCase):
    def test_finite_export_extracts_real_files_and_refuses_existing_destination(self):
        import io
        import tarfile
        import subprocess
        m = load()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w') as archive:
                info = tarfile.TarInfo('launch.json')
                info.size = 3
                archive.addfile(info, io.BytesIO(b'abc'))
            config = dict(guest_directory='/opt/batch/host', host_directory=str(root / 'export'), files=['launch.json'])
            def receive(instance, command, archive, stderr, limit):
                archive.write_bytes(stream.getvalue())
            with mock.patch.object(m.vm, 'receive_archive', side_effect=receive) as ssh:
                receipt = m.export_prepared(root, config, root)
                self.assertEqual((root / 'export/launch.json').read_bytes(), b'abc')
                self.assertEqual(receipt['files']['launch.json']['bytes'], 3)
                with self.assertRaises(FileExistsError):
                    m.export_prepared(root, config, root)
                self.assertEqual(ssh.call_count, 1)

    def test_every_snapshot_build_boot_stops_periodic_jobs_before_using_apt(self):
        # The snapshot build installs dependencies with apt on the first boot and
        # again after the kernel reboot; a missed apt-daily-upgrade must not run then.
        script = SCRIPT.read_text()
        first = script.index("vm.ssh(instance, 'sudo cloud-init status --wait', output=logs / 'cloud-init')")
        reboot = script.index("output=logs / 'reboot-kernel')")
        quiesce = 'vm.quiesce_build_periodic_jobs(instance, logs)'
        self.assertEqual(script.find(quiesce, first), script.find(quiesce, first, script.index("release = (instance", first)))
        self.assertNotEqual(script.find(quiesce, first, script.index("release = (instance", first)), -1)
        self.assertNotEqual(script.find(quiesce, reboot, script.index('header_tree = workspace', reboot)), -1)

    def test_header_install_uses_the_pinned_kernel_own_packager(self):
        m = load()
        script = SCRIPT.read_text()
        self.assertIn('scripts/package/install-extmod-build', script)
        self.assertNotIn("'--exclude=*.o'", script)

class ExternalKernelInstanceTests(unittest.TestCase):
    def test_install_only_uses_selected_instance_port_key_and_artifacts(self):
        import os
        import shutil
        import subprocess
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            instance, binaries = root / 'vm', root / 'bin'
            instance.mkdir(); binaries.mkdir()
            (instance / 'ssh').mkdir()
            (instance / 'port.conf').write_text('2298\n')
            release = '6.12-fixture'
            output = instance / 'kernel' / ('build-' + release)
            output.mkdir(parents=True)
            (instance / 'kernel' / ('stage-' + release) / 'lib/modules' / release).mkdir(parents=True)
            for name in ('vmlinuz-', 'config-', 'System.map-'):
                (output / (name + release)).write_text('fixture\n')
            log = root / 'ssh-argv'
            for name in ('ssh', 'scp'):
                stub = binaries / name
                stub.write_text('#!/bin/bash\nprintf "%s\\n" "$@" >> "$BOOTSTRAP_TEST_LOG"\n' +
                    ('for last; do :; done\nif [[ "$1" == -* && "$last" == */initrd.img-* ]]; then printf initrd > "$last"; fi\n' if name == 'scp' else '') + 'exit 0\n')
                stub.chmod(0o700)
            tar = binaries / 'tar'
            tar.write_text('#!/bin/bash\nwhile [ "$#" -gt 0 ]; do if [ "$1" = -cf ]; then touch "$2"; break; fi; shift; done\n')
            tar.chmod(0o700)
            # macOS lacks sha256sum on PATH; this stub checks the real files and
            # emits valid checksums using the test's own Python interpreter.
            checksum = binaries / 'sha256sum'
            import sys
            checksum.write_text('#!' + sys.executable + '\nimport hashlib,pathlib,sys\nfor p in sys.argv[1:]: print(hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest(),p)\n')
            checksum.chmod(0o700)
            env = dict(os.environ, VM_DIR=str(instance), APP_DIR=str(instance), JOBS='1',
                       BOOTSTRAP_TEST_LOG=str(log), PATH=str(binaries) + os.pathsep + os.environ['PATH'])
            completed = subprocess.run(['bash', str(ROOT / 'debian13-qemu/build-kernel.sh'), '--install-only', release],
                                       env=env, capture_output=True, text=True)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            calls = log.read_text()
            self.assertIn('-p\n2298\n', calls)
            self.assertIn(str(instance / 'ssh/debian13-host-ed25519'), calls)
            self.assertEqual((output / ('initrd.img-' + release)).read_bytes(), b'initrd')
            self.assertEqual((instance / 'kernel/latest-build').readlink(), Path('build-' + release))

class SourceSnapshotTests(unittest.TestCase):
    def test_moved_submodule_checkout_is_not_a_tracked_change_but_a_staged_gitlink_is(self):
        import subprocess
        m = load()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            def git(repo, *args):
                return subprocess.check_output(['git', '-C', str(repo), '-c', 'user.name=t', '-c', 'user.email=t@t.invalid',
                                                '-c', 'protocol.file.allow=always', *args], text=True).strip()
            module = root / 'module'; module.mkdir()
            git(module, 'init', '-q'); (module / 'value').write_text('pin\n')
            git(module, 'add', '.'); git(module, 'commit', '-qm', 'pin')
            project = root / 'project'; project.mkdir()
            git(project, 'init', '-q'); (project / 'file').write_text('a\n')
            git(project, 'submodule', '-q', 'add', str(module), 'sub')
            git(project, 'add', '.'); git(project, 'commit', '-qm', 'project')
            self.assertEqual(m.tracked_changes(project), [])
            (project / 'sub/value').write_text('series\n')
            git(project / 'sub', 'commit', '-qam', 'series')
            self.assertEqual(m.tracked_changes(project), [])
            git(project, 'add', 'sub')
            self.assertEqual(m.tracked_changes(project), ['M  sub'])
            git(project, 'reset', '-q', 'sub')
            (project / 'file').write_text('b\n')
            self.assertEqual(m.tracked_changes(project), [' M file'])


class LargePreparedExportTests(unittest.TestCase):
    def test_finite_metadata_above_eight_mib_streams_and_explicit_limit_refuses(self):
        import os
        import subprocess
        m = load()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            guest = root / 'guest'; guest.mkdir()
            data = b'x' * (9 * 1024**2)
            (guest / 'captured-trials.json').write_bytes(data)
            instance = root / 'vm'; instance.mkdir()
            wrapper = instance / 'ssh-vm.sh'
            # The normal python_guest control prefix is sudo -n -u root --;
            # this fixture runs its actual Python/tar producer without sudo.
            wrapper.write_text('#!/bin/bash\ncommand="${@: -1}"\ncommand="${command#sudo -n -u root -- }"\nexec bash -c "$command"\n')
            wrapper.chmod(0o700)
            config = dict(guest_directory=str(guest), host_directory=str(root / 'out'), files=['captured-trials.json'])
            receipt = m.export_prepared(instance, config, root)
            self.assertEqual((root / 'out/captured-trials.json').read_bytes(), data)
            self.assertEqual(receipt['files']['captured-trials.json']['bytes'], len(data))
            config['host_directory'] = str(root / 'limited')
            (root / 'limit').mkdir()
            with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                m.export_prepared(instance, config, root / 'limit', limit=1024)
            self.assertFalse((root / 'limited').exists())

class SourceOnlyShareTests(unittest.TestCase):
    def test_clone_contains_committed_source_and_omits_private_untracked_ignored_files(self):
        import subprocess
        m = load()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            source = root / 'source'; source.mkdir()
            subprocess.run(['git', 'init', '-q', str(source)], check=True)
            (source / 'visible').write_text('tracked')
            (source / '.gitignore').write_text('private/\n.cache/\n.private-notes/\n')
            subprocess.run(['git', '-C', str(source), 'add', 'visible', '.gitignore'], check=True)
            subprocess.run(['git', '-C', str(source), '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            'commit', '-qm', 'fixture'], check=True)
            for name in ('private', '.cache', '.private-notes'):
                (source / name).mkdir(); (source / name / 'secret').write_text('private')
            (source / 'untracked-secret').write_text('private')
            target = root / 'share'
            m.create_source_share(source, target, subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip())
            self.assertEqual((target / 'visible').read_text(), 'tracked')
            for name in ('private', '.cache', '.private-notes', 'untracked-secret'):
                self.assertFalse((target / name).exists())
            self.assertEqual((source / 'private/secret').read_text(), 'private')

    def test_submodule_share_is_its_gitlink_even_when_the_checkout_moved_past_it(self):
        import subprocess
        m = load()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            def git(repo, *args):
                return subprocess.check_output(['git', '-C', str(repo), '-c', 'user.name=t', '-c', 'user.email=t@t.invalid',
                                                '-c', 'protocol.file.allow=always', *args], text=True).strip()
            module = root / 'module'; module.mkdir()
            git(module, 'init', '-q'); (module / 'value').write_text('pin\n')
            git(module, 'add', '.'); git(module, 'commit', '-qm', 'pin')
            source = root / 'source'; source.mkdir()
            git(source, 'init', '-q'); git(source, 'submodule', '-q', 'add', str(module), 'sub')
            git(source, 'submodule', '-q', 'add', str(module), 'linux-6.12')
            git(source, 'commit', '-qm', 'project')
            pin = git(source, 'rev-parse', ':sub')
            # A repair series applied in the submodule moves its checkout past the gitlink.
            git(source / 'sub', 'switch', '-q', '-c', 'agentsfs-series')
            (source / 'sub/value').write_text('series\n'); git(source / 'sub', 'commit', '-qam', 'series')
            target = root / 'share'
            m.create_source_share(source, target, git(source, 'rev-parse', 'HEAD'))
            self.assertEqual(git(target / 'sub', 'rev-parse', 'HEAD'), pin)
            self.assertEqual((target / 'sub/value').read_text(), 'pin\n')
            self.assertEqual(git(target, 'rev-parse', 'HEAD'), git(source, 'rev-parse', 'HEAD'))
            # The kernel is never cloned into the share; its gitlink stays in the index.
            self.assertEqual(list((target / 'linux-6.12').iterdir()), [])
            self.assertEqual(git(target, 'rev-parse', ':linux-6.12'), pin)

class ReadOnlyProjectShareTests(unittest.TestCase):
    def test_qemu_receives_readonly_for_the_explicit_fresh_source_share(self):
        from scripts.tests.test_qemu_resource_profile import InstanceCommandTests
        fixture = InstanceCommandTests(methodName='runTest')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        share = fixture.root / 'source-share'; share.mkdir()
        fixture.env.update(PROJECT_ROOT=str(share), PROJECT_READONLY='1')
        build = fixture.instance / 'kernel/latest-build'; build.mkdir(parents=True)
        (build / 'kernelrelease').write_text('fixture')
        (build / 'vmlinuz-fixture').write_text('kernel')
        with (fixture.instance / 'vm-env.sh').open('a') as stream:
            stream.write('\nensure_kvm_access() { :; }\nallocate_port() { GUEST_PORT=2222; }\n')
        fixture.tool('qemu-system-x86_64', 'printf "%s\\n" "$*" >> "$CALLS"; exit 93')
        result = fixture.run_script('start.sh')
        self.assertEqual(result.returncode, 93, result.stderr)
        self.assertIn('path=' + str(share) + ',mount_tag=project,security_model=none,id=project,readonly=on', fixture.calls.read_text())



class PublicBatchInputTests(unittest.TestCase):
    def test_external_public_config_needs_no_repository_edit_and_rejects_inline_credentials(self):
        import json
        m=load()
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve()
            config=root/'batch.json';(root/'inputs').mkdir()
            value=dict(base=str(root/'base'),host_capture=str(root/'inputs'),output='/opt/agentsfs-batches/test',
                       cohorts=dict(pilot='/opt/agentsfs/configs/pi/evaluation/pilot.cohort.json'))
            config.write_text(json.dumps(value))
            self.assertEqual(m.load_batch_inputs(config,root/'base'),value)
            self.assertFalse((root/'inputs/pilot').exists())
            value['api_key']='public-input-must-refuse-inline-value'
            config.write_text(json.dumps(value))
            with self.assertRaisesRegex(ValueError,'credentials|credential|private'):
                m.load_batch_inputs(config,root/'base')
            self.assertFalse((root/'inputs/pilot').exists())

    def test_batch_upload_uses_stdin_and_original_prepare_then_receipt_bound_export(self):
        import json
        import subprocess
        m=load()
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();instance=root/'vm';instance.mkdir();logs=root/'logs';logs.mkdir()
            inputs=dict(base=str(root/'base'),host_capture=str(root/'inputs'),output='/opt/agentsfs-batches/test',
                        cohorts=dict(a='/opt/agentsfs/a.cohort.json',b='/opt/agentsfs/b.cohort.json'))
            receipt=dict(cohorts={name:dict(host_capture=inputs['host_capture']+'/'+name,rows=7,
                host_export_directory=inputs['output']+'/cohorts/'+name+'/host') for name in ('a','b')})
            calls=[]
            def ssh(instance,command,**kwargs):
                calls.append((command,kwargs))
                return subprocess.CompletedProcess([],0,stdout=json.dumps(receipt).encode())
            with mock.patch.object(m.vm,'ssh',side_effect=ssh),mock.patch.object(m,'export_prepared',return_value={'files':{}}) as export:
                result=m.prepare_batch(instance,inputs,logs,1024**3)
            self.assertEqual(json.loads(calls[0][1]['input_data']),inputs)
            self.assertIn('/opt/agentsfs/benchmark/harness/vm_batch.py prepare --inputs',calls[1][0])
            # One export per cohort, from its guest directory into host_capture/<name>.
            self.assertEqual([(call.args[1]['guest_directory'],call.args[1]['host_directory']) for call in export.call_args_list],
                [(inputs['output']+'/cohorts/'+name+'/host',inputs['host_capture']+'/'+name) for name in ('a','b')])
            self.assertTrue(all(len(call.args[1]['files'])==5 for call in export.call_args_list))
            self.assertEqual(result,receipt)
            self.assertEqual(json.loads((logs/'batch-preparation.json').read_text()),receipt)



class StopOnFailureTests(unittest.TestCase):
    def test_a_failed_tail_stops_the_vm_and_reraises(self):
        m=load()
        with mock.patch.object(m.vm,'stop_vm') as stop:
            self.assertEqual(m.stop_on_failure('vm','logs',lambda:'ready'),'ready')
            stop.assert_not_called()
            with self.assertRaisesRegex(RuntimeError,'task 12'):
                m.stop_on_failure('vm','logs',lambda:(_ for _ in ()).throw(RuntimeError('task 12')))
            stop.assert_called_once_with('vm','logs')


class DependencySnapshotTests(unittest.TestCase):
    def test_the_snapshot_powers_off_and_keeps_its_disk_read_only(self):
        import json
        m=load()
        with tempfile.TemporaryDirectory() as temporary:
            workspace=Path(temporary);instance=workspace/'vm';instance.mkdir()
            (instance/'debian13.qcow2').write_text('disk')
            (workspace/'bootstrap.json').write_text(json.dumps(dict(owner=m.vm.OWNER,state='building')))
            with mock.patch.object(m.vm,'stop_vm') as stop:
                state=m.freeze_snapshot(workspace,instance,workspace,'c'*40)
            stop.assert_called_once_with(instance,workspace)
            self.assertEqual(json.loads((workspace/'bootstrap.json').read_text()),state)
            self.assertEqual((state['state'],state['prepared_source_commit']),('snapshot','c'*40))
            self.assertEqual((instance/'debian13.qcow2').stat().st_mode&0o777,0o400)

    def test_a_derived_build_overlays_the_snapshot_disk_and_starts_from_its_commit(self):
        import json
        import subprocess
        m=load()
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();snapshot=root/'snapshot/build';source=snapshot/'vm'
            (source/'kernel/build-fixture').mkdir(parents=True);(source/'ssh').mkdir();(snapshot/'logs').mkdir()
            (source/'kernel/latest-build').symlink_to('build-fixture')
            for name in ('resource-profile.env','seed.img','port.conf','serial.log','debian13.qcow2','ssh/key'):(source/name).write_text(name)
            for name in ('install-kernel','reboot-kernel','headers-package','headers-copy','headers-link'):
                (snapshot/'logs'/(name+'.stdout')).write_text('done')
            share=snapshot/'source-share'
            subprocess.run(['git','init','-q',str(share)],check=True)
            (share/'tracked').write_text('source');(share/'.gitmodules').write_text('')
            subprocess.run(['git','-C',str(share),'add','.'],check=True)
            subprocess.run(['git','-C',str(share),'update-index','--add','--cacheinfo','160000,'+'1'*40+',linux-6.12'],check=True)
            subprocess.run(['git','-C',str(share),'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','s'],check=True)
            commit=subprocess.check_output(['git','-C',str(share),'rev-parse','HEAD'],text=True).strip()
            (snapshot/'bootstrap.json').write_text(json.dumps(dict(owner=m.vm.OWNER,state='snapshot',kernel_pin='1'*40,
                                                                   source_commit=commit,prepared_source_commit=commit)))
            workspace=root/'derived/build';(workspace/'logs').mkdir(parents=True)
            with mock.patch.object(m.vm,'vm_stopped',return_value=True),mock.patch.object(m.vm,'run_command') as qemu:
                m.derive_workspace(snapshot,workspace)
            instance,derived=workspace/'vm',workspace/'source-share'
            self.assertEqual(qemu.call_args_list[0].args[0][-3:],['-b',source/'debian13.qcow2',instance/'debian13.qcow2'])
            state=json.loads((workspace/'bootstrap.json').read_text())
            self.assertEqual((state['state'],state['snapshot'],state['prepared_source_commit']),('building',str(snapshot),commit))
            # Continuation's share checks: exact HEAD and kernel pin, clean, nothing checked out.
            git=lambda *args:subprocess.check_output(['git','-C',str(derived),*args],text=True).strip()
            self.assertEqual((git('rev-parse','HEAD'),git('status','--porcelain','--untracked-files=all'),git('rev-parse',':linux-6.12')),
                             (commit,'','1'*40))
            self.assertFalse((derived/'tracked').exists())
            self.assertEqual((instance/'kernel/latest-build').resolve(),instance/'kernel/build-fixture')
            self.assertIn('export PROJECT_ROOT='+str(derived)+'\n',(instance/'vm-env.sh').read_text())
            (snapshot/'bootstrap.json').write_text(json.dumps(dict(state,state='building')))
            with mock.patch.object(m.vm,'vm_stopped',return_value=True),self.assertRaisesRegex(ValueError,'snapshot'):
                m.derive_workspace(snapshot,root/'derived/again')


class SnapshotSelectionTests(unittest.TestCase):
    def test_the_key_follows_snapshot_inputs_gitlinks_and_resources_only(self):
        import subprocess
        m=load()
        with tempfile.TemporaryDirectory() as temporary:
            source=Path(temporary).resolve()
            subprocess.run(['git','init','-q',str(source)],check=True)
            def commit(name=None,value=None):
                if name:
                    (source/name).parent.mkdir(parents=True,exist_ok=True);(source/name).write_text(value)
                    subprocess.run(['git','-C',str(source),'add',name],check=True)
                subprocess.run(['git','-C',str(source),'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','c'],check=True)
                return subprocess.check_output(['git','-C',str(source),'rev-parse','HEAD'],text=True).strip()
            args=argparse.Namespace(cpus=16,memory_mb=32768,system_size='200G')
            first=m.snapshot_key(source,commit('benchmark/harness/methods/crab.py','one'),args)
            # Host-side code is not a snapshot input; a dependency input is.
            self.assertEqual(m.snapshot_key(source,commit('benchmark/harness/vm_entry.py','host only'),args),first)
            changed=m.snapshot_key(source,commit('benchmark/harness/methods/crab.py','two'),args)
            self.assertNotEqual(changed,first)
            self.assertNotEqual(m.snapshot_key(source,'HEAD',argparse.Namespace(cpus=24,memory_mb=32768,system_size='200G')),changed)
            subprocess.run(['git','-C',str(source),'update-index','--add','--cacheinfo','160000,'+'1'*40+',baseline/crab'],check=True)
            self.assertNotEqual(m.snapshot_key(source,commit(),args),changed)

    def test_a_ready_snapshot_is_reused_and_an_unfinished_one_is_kept_aside(self):
        import json
        m=load()
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve()/'snapshots';args=argparse.Namespace(snapshots=str(root))
            def build(args,source,commit,workspace):
                workspace.mkdir()
                (workspace/'bootstrap.json').write_text(json.dumps(dict(owner=m.vm.OWNER,state='snapshot')))
            with mock.patch.object(m,'snapshot_key',return_value='k'*16),mock.patch.object(m,'build_snapshot',side_effect=build) as built:
                workspace=m.ensure_snapshot(args,'source','commit')
                self.assertEqual(workspace,root/('k'*16)/'build')
                self.assertEqual(m.ensure_snapshot(args,'source','commit'),workspace)
                self.assertEqual(built.call_count,1)
                (workspace/'bootstrap.json').write_text(json.dumps(dict(owner=m.vm.OWNER,state='building')))
                self.assertEqual(m.ensure_snapshot(args,'source','commit'),workspace)
                self.assertEqual(built.call_count,2)
            aside=[path for path in root.iterdir() if path.name.startswith('k'*16+'-unfinished-')]
            self.assertEqual(len(aside),1)
            self.assertEqual(json.loads((aside[0]/'build/bootstrap.json').read_text())['state'],'building')

    def test_the_derived_vm_moves_to_the_build_commit_before_its_dependencies_are_inspected(self):
        import json
        import subprocess
        m=load()
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();workspace=root/'build';instance=workspace/'vm';logs=workspace/'logs'
            (instance/'kernel/build-fixture').mkdir(parents=True);logs.mkdir()
            (instance/'kernel/latest-build').symlink_to('build-fixture')
            (instance/'kernel/build-fixture/kernelrelease').write_text('6.12.fixture')
            share=workspace/'source-share'
            subprocess.run(['git','init','-q',str(share)],check=True)
            subprocess.run(['git','-C',str(share),'update-index','--add','--cacheinfo','160000,'+'1'*40+',linux-6.12'],check=True)
            subprocess.run(['git','-C',str(share),'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','s'],check=True)
            (logs/'source.bundle').write_bytes(b'bundle')
            state=dict(owner=m.vm.OWNER,state='building',source_commit='a'*40,prepared_source_commit='a'*40,snapshot='snap')
            (workspace/'bootstrap.json').write_text(json.dumps(state))
            batch=dict(work_root='/mnt/experiment/w',output='/opt/agentsfs-batch')
            order=[]
            def ssh(instance,command,**kwargs):
                if command==m.SOURCE_MOUNT:order.append('mount')
                elif getattr(kwargs.get('output'),'name',None)=='periodic-jobs':
                    order.append('quiesce');self.assertIn('systemctl stop',command)
                elif 'input_stream' in kwargs:
                    order.append('update');self.assertEqual(kwargs['input_stream'].read(),b'bundle')
                    self.assertIn('a'*40,command);self.assertIn('b'*40,command)
                elif 'rev-parse HEAD' in command:order.append('head')
                elif '--inspect-system-prerequisites' in command:order.append('system')
                return subprocess.CompletedProcess([],0,stdout=('b'*40).encode())
            def header(instance,release,commit,binding):
                order.append('header')
                self.assertEqual((release,commit,binding['commit'],binding['batch']),('6.12.fixture','a'*40,'a'*40,batch))
                return {}
            with mock.patch.object(m.vm,'run_command',side_effect=lambda *a,**k:order.append('boot')), \
                 mock.patch.object(m.vm,'wait_ssh'),mock.patch.object(m.vm,'ssh',side_effect=ssh), \
                 mock.patch.object(m,'inspect_header_guest',side_effect=header), \
                 mock.patch.object(m,'inspect_prepared_dependencies',side_effect=lambda *a:order.append('dependencies')), \
                 mock.patch.object(m,'finish_preparation',side_effect=lambda *a:order.append('finish') or {'state':'ready'}) as finish:
                self.assertEqual(m.derive_base(argparse.Namespace(workspace=str(workspace)),batch,'b'*40),{'state':'ready'})
            #  the snapshot's missed apt-daily-upgrade ran in the
            # build VM and logind refused the sealing poweroff; the timers stop first.
            self.assertEqual(order,['boot','quiesce','mount','header','update','head','dependencies','system','finish'])
            self.assertEqual(finish.call_args.args[2:],('b'*40,batch,'a'*40))
            self.assertEqual(json.loads((workspace/'bootstrap.json').read_text())['prepared_source_commit'],'b'*40)


class ExplicitUploadPackTrustTests(unittest.TestCase):
    def test_real_transport_discards_client_config_and_server_has_exact_trust(self):
        import os
        import shlex
        import subprocess
        m=load()
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();source=root/'source'
            subprocess.run(['git','init','-q',str(source)],check=True)
            (source/'tracked').write_text('frozen')
            subprocess.run(['git','-C',str(source),'add','tracked'],check=True)
            subprocess.run(['git','-C',str(source),'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture'],check=True)
            env={key:value for key,value in os.environ.items() if not key.startswith('GIT_')}
            env['GIT_TEST_ASSUME_DIFFERENT_OWNER']='1'
            command=m.source_clone(source,root/'new')
            self.assertNotIn('--global',command)
            self.assertNotIn('safe.directory=*',command)
            self.assertIn('--no-local',command)
            self.assertIn('--no-hardlinks',command)
            upload=next(value for value in command if value.startswith('--upload-pack='))
            server=upload.split('=',1)[1]
            self.assertEqual(shlex.split(server),m.trusted_git(source,'upload-pack'))
            # Reproduce the actual Git2.47 transport's environment boundary,
            # independently of local ownership behavior in newer Apple Git.
            import sys,json
            wrapper=root/'upload-pack-boundary.py'
            observation=root/'server-environment.json'
            wrapper.write_text("import json,os,sys\nenv=dict(os.environ);env.pop('GIT_CONFIG_PARAMETERS',None);env.pop('GIT_CONFIG_COUNT',None)\n"
                + "json.dump(dict(parameters_present='GIT_CONFIG_PARAMETERS' in env,argv=sys.argv[1:]),open(os.environ['SERVER_OBSERVATION'],'w'))\n"
                + "os.execvpe(sys.argv[1],sys.argv[1:],env)\n")
            env['SERVER_OBSERVATION']=str(observation)
            command[command.index(upload)]='--upload-pack='+shlex.join([sys.executable,str(wrapper),*shlex.split(server)])
            fixed=subprocess.run(command,env=env,capture_output=True,text=True)
            self.assertEqual(fixed.returncode,0,fixed.stderr)
            observed=json.loads(observation.read_text())
            self.assertFalse(observed['parameters_present'])
            self.assertEqual(observed['argv'][:-1],m.trusted_git(source,'upload-pack'))
            self.assertEqual((root/'new/tracked').read_text(),'frozen')



class FreshPreparationTests(unittest.TestCase):
    def test_shared_fresh_publication_uses_actual_layout_and_refuses_nonstandalone_output(self):
        import subprocess
        m=load();self.assertTrue(callable(getattr(m.vm,'prepare_base_files',None)),'finite common file preparation absent')
        self.assertTrue(callable(getattr(m,'publish_prepared_base',None)),'fresh publication seam absent')
        for fault in ('none','backing','missing-initrd'):
            backing=fault=='backing'
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary).resolve();instance=root/'vm';instance.mkdir(mode=0o700);logs=root/'logs';logs.mkdir()
                kernel=instance/'kernel/build';kernel.mkdir(parents=True);(instance/'kernel/latest-build').symlink_to('build')
                for name,value in [('kernelrelease','6.12.fixture'),('vmlinuz-6.12.fixture','kernel'),('initrd.img-6.12.fixture','initrd')]:
                    (kernel/name).write_text(value)
                if fault=='missing-initrd':(kernel/'initrd.img-6.12.fixture').unlink()
                system=instance/'debian13.qcow2';system.write_bytes(b'original system')
                (instance/'seed.img').write_bytes(b'seed');(instance/'ssh').mkdir();(instance/'ssh/debian13-host-ed25519').write_bytes(b'key')
                base=root/'base';args=argparse.Namespace(base=str(base),cpus=2,memory_mb=2048,guest_user='debian',project_root='temporary share',agentfs_dir='temporary share')
                manifest=dict(kernel_release='6.12.fixture',normal_shutdown_confirmed=True,source_commit='a'*40)
                observed=[]
                def command(argv,**kwargs):
                    observed.append(list(map(str,argv)))
                    if argv[:2]==['qemu-img','rebase']:
                        self.assertEqual(argv[-3:],['-b','',system])
                    info=b'{"format":"qcow2","backing-filename":"old"}' if backing else b'{"format":"qcow2"}'
                    return subprocess.CompletedProcess(argv,0,stdout=info)
                with mock.patch.object(m.vm,'ssh',side_effect=lambda vm,cmd,**kw:observed.append(cmd)), \
                     mock.patch.object(m.vm,'stop_vm',side_effect=lambda *args:observed.append('normal-stop')), \
                     mock.patch.object(m.vm,'run_command',side_effect=command):
                    if fault!='none':
                        with self.assertRaises((ValueError,OSError)):m.publish_prepared_base(args,logs,instance,system,instance/'kernel/latest-build',manifest)
                        self.assertEqual(m.vm.read_json(base/'base.json')['state'],'freezing')
                    else:
                        ready=m.publish_prepared_base(args,logs,instance,system,instance/'kernel/latest-build',manifest)
                        self.assertEqual(m.vm.verify_base(base),ready)
                        self.assertEqual((base/'kernel/vmlinuz-6.12.fixture').read_text(),'kernel')
                        self.assertEqual((base/'seed.img').read_bytes(),b'seed');self.assertEqual((base/'ssh/debian13-host-ed25519').read_bytes(),b'key')
                        self.assertIsNone(ready['project_root']);self.assertIsNone(ready['agentfs_dir'])
                        for name in ('system.qcow2','seed.img','kernel/kernelrelease','ssh/debian13-host-ed25519'):
                            self.assertEqual((base/name).stat().st_mode&0o222,0)
                self.assertEqual(observed[0],'sudo rmdir /mnt/experiment && sudo umount /mnt/project && sync')
                self.assertEqual(observed[1],'normal-stop')
                if fault=='missing-initrd':self.assertEqual(len(observed),2)
                else:self.assertEqual(observed[2][:2],['qemu-img','rebase'])
                # The flattened build disk itself becomes the base; no second copy is written.
                if fault=='missing-initrd':self.assertEqual(system.read_bytes(),b'original system')
                else:self.assertFalse(system.exists());self.assertEqual((base/'system.qcow2').read_bytes(),b'original system')


if __name__ == '__main__':
    unittest.main()
