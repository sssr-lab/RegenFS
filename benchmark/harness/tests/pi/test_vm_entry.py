"""The VM entry derives batch/smoke inputs from --work and catalog entries."""
from pathlib import Path
import json
import re
import tempfile
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import vm_entry


class VmEntryTests(unittest.TestCase):
    def test_one_base_serves_every_batch_of_its_entries_and_each_selects_its_own_inputs(self):
        work = Path('/home/user/afs/pilot')
        from experiments import Catalog
        batches = Catalog().batches(['w4a.git.nocp.r1', 'policy.git.m2.c48.r1', 'w4a.git.crab.r1', 'policy.git.m2.c48.r1'])
        self.assertEqual(dict(batches), {'w4a-build': ['w4a.git.nocp.r1', 'w4a.git.crab.r1'], 'policy-m2-c48': ['policy.git.m2.c48.r1'] * 2})
        batch = vm_entry.batch_inputs(work, 'configs/experiments.json', batches)
        self.assertEqual(batch['cohorts'], {
            'w4a-build': dict(catalog='/opt/agentsfs/configs/experiments.json', entries=['w4a.git.nocp.r1', 'w4a.git.crab.r1']),
            'policy-m2-c48': dict(catalog='/opt/agentsfs/configs/experiments.json', entries=['policy.git.m2.c48.r1'] * 2)})
        self.assertEqual((batch['base'], batch['runs_root']), (str(work / 'base'), str(work / 'rows')))
        self.assertEqual((batch['work_root'], batch['size']), ('/mnt/experiment/w', '256G'))
        smoke = vm_entry.smoke_inputs(work, batch, 'w4a-build', 1)
        self.assertEqual((smoke['row'], smoke['row_bindings'], smoke['runs_root']),
                         (1, '/opt/agentsfs-batch/cohorts/w4a-build/row-bindings.json', str(work / 'smoke/w4a-build')))
        for name, ids in batches.items():
            socket = work / 'rows' / name / ('r-%d' % (len(ids) - 1)) / 'vm/qga.sock'
            self.assertLess(len(str(socket).encode()), vm_entry.SOCKET_LIMIT)

    def test_what_was_printed_goes_out_before_a_vm_step_writes(self):
        # run's log is a file: the checks and the queue line must precede the build's and the rows' own output.
        import io
        from unittest import mock
        order = []
        class Stream(io.StringIO):
            def flush(self):
                order.append('flush')
        with mock.patch.object(sys, 'stdout', Stream()), mock.patch.object(sys, 'stderr', Stream()), \
                mock.patch.object(vm_entry, 'has_kvm', return_value=True), \
                mock.patch.object(vm_entry.subprocess, 'call', side_effect=lambda *a, **k: order.append('child') or 0):
            print('committed source           ok   HEAD clean')
            self.assertEqual(vm_entry.call(['true']), 0)
        self.assertEqual(order, ['flush', 'flush', 'child'])

    def test_the_catalog_must_be_a_file_of_this_checkout(self):
        self.assertEqual(vm_entry.committed_catalog(vm_entry.ROOT / 'configs/experiments.json'), 'configs/experiments.json')
        with tempfile.TemporaryDirectory() as temporary, self.assertRaisesRegex(SystemExit, 'a file of this checkout'):
            vm_entry.committed_catalog(Path(temporary) / 'experiments.json')

    def test_build_loads_preloaded_images_before_task_preparation(self):
        from unittest.mock import patch
        import importlib.util
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); image = root / 'lua'; image.mkdir()
            calls = []
            with patch.object(vm_entry, 'check', return_value=0), \
                    patch.object(vm_entry, 'call', side_effect=lambda argv, env=None: calls.append(argv) or 0):
                vm_entry.main(['build', '--work', str(root / 'w'), '--filter', 'w4a.git.nocp.r1',
                               '--preload-image', str(image)])
            self.assertEqual(calls[0][-2:], ['--preload-image', str(image)])
            spec = importlib.util.spec_from_file_location(
                'bootstrap_under_test', Path(__file__).resolve().parents[4] / 'debian13-qemu/bootstrap-experiment-base.py')
            bootstrap = importlib.util.module_from_spec(spec); spec.loader.exec_module(bootstrap)
            (image / 'image.tar').write_bytes(b'x' * 10)
            digest = lambda c: 'sha256:' + c * 64
            provenance = dict(reference='ghcr.io/o/lua:v4', archive='image.tar', archive_bytes=10,
                              manifest_digest=digest('a'), config_digest=digest('b'))
            (image / 'provenance.json').write_text(json.dumps(provenance))
            args = type('Args', (), {'preload_image': [str(image)]})()
            images = bootstrap.preload_inputs(args)
            commands = []
            def ssh(instance, command, **kwargs):
                commands.append((command, kwargs.get('input_stream') is not None))
                current = before if kwargs.get('check') is False else loaded
                return type('Result', (), {'returncode': int(current is None), 'stdout': ((current or '') + '\n').encode()})()
            # (present before, present after a load, accepted, loaded): a continued
            # build already holding the image skips the load but is still checked.
            for before, loaded, accepted, load in ((None, digest('a'), True, True), (None, digest('b'), True, True),
                                                   (None, digest('c'), False, True), (digest('a'), digest('a'), True, False),
                                                   (digest('c'), digest('b'), True, True)):
                commands.clear()
                with patch.object(bootstrap.vm, 'ssh', side_effect=ssh), patch.object(bootstrap.vm, 'save'):
                    if accepted:
                        bootstrap.preload_images(root, images, root)
                    else:
                        with self.assertRaisesRegex(ValueError, 'identity differs'):
                            bootstrap.preload_images(root, images, root)
                self.assertEqual(('sudo -n docker load', True) in commands, load)
            # A changed archive fails before any build step.
            (image / 'image.tar').write_bytes(b'x' * 11)
            with self.assertRaisesRegex(ValueError, 'invalid'):
                bootstrap.preload_inputs(args)

    def test_store_holds_the_build_and_base_while_rows_stay_under_work(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            work, store = root / 'w', root / 'nfs/w'
            (root / 'nfs').mkdir()
            calls = []
            with patch.object(vm_entry, 'check', return_value=0), \
                    patch.object(vm_entry, 'call', side_effect=lambda argv, env=None: calls.append(argv) or 0):
                vm_entry.main(['build', '--work', str(work), '--store', str(store), '--filter', 'w4a.git.nocp.r1'])
            argv = calls[0]
            self.assertEqual((argv[argv.index('--workspace') + 1], argv[argv.index('--base') + 1]),
                             (str(store / 'build'), str(store / 'base')))
            batch = json.loads((work / 'batch.json').read_text())
            self.assertEqual((batch['base'], batch['runs_root']), (str(store / 'base'), str(work / 'rows')))
            self.assertTrue(store.is_dir())
            with patch.object(vm_entry, 'check', return_value=0), self.assertRaisesRegex(SystemExit, 'new directories'):
                vm_entry.main(['build', '--work', str(root / 'w2'), '--store', str(store), '--filter', 'w4a.git.nocp.r1'])

    def test_a_build_selects_its_dependency_snapshots_next_to_the_build(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'nfs').mkdir()
            calls = []
            with patch.object(vm_entry, 'check', return_value=0), \
                    patch.object(vm_entry, 'call', side_effect=lambda argv, env=None: calls.append(argv) or 0):
                vm_entry.main(['build', '--work', str(root / 'a'), '--filter', 'w4a.git.nocp.r1'])
                vm_entry.main(['build', '--work', str(root / 'b'), '--store', str(root / 'nfs/b'), '--filter', 'w4a.git.nocp.r1'])
                vm_entry.main(['build', '--work', str(root / 'c'), '--filter', 'w4a.git.nocp.r1', '--snapshots', str(root / 's')])
            self.assertEqual([argv[argv.index('--snapshots') + 1] for argv in calls],
                             [str(root / 'snapshots'), str(root / 'nfs/snapshots'), str(root / 's')])
            for argv in calls:
                self.assertNotIn('--fresh', argv)

    def test_the_bootstrap_disk_is_flattened_in_place_and_moved_into_the_base(self):
        import importlib.util, shutil, subprocess
        if not shutil.which('qemu-img'):
            self.skipTest('qemu-img is not installed')
        spec = importlib.util.spec_from_file_location(
            'experiment_vm_under_test', Path(__file__).resolve().parents[4] / 'debian13-qemu/experiment-vm.py')
        vm = importlib.util.module_from_spec(spec); spec.loader.exec_module(vm)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, kernel, target = root / 'vm', root / 'kernel', root / 'base'
            for path in (source, kernel, target):
                path.mkdir()
            subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', source / 'cloud.qcow2', '1M'], check=True)
            subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', 'cloud.qcow2',
                            source / 'debian13.qcow2'], check=True)
            for path in (kernel / 'kernelrelease', kernel / 'vmlinuz-6.12', source / 'seed.img', source / 'key'):
                path.write_text('6.12')
            inode = (source / 'debian13.qcow2').stat().st_ino
            vm.prepare_base_files(target, source / 'debian13.qcow2', kernel, '6.12', source / 'seed.img',
                                  source / 'key', move=True)
            self.assertFalse((source / 'debian13.qcow2').exists())
            self.assertEqual((target / 'system.qcow2').stat().st_ino, inode)
            info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', target / 'system.qcow2']))
            self.assertNotIn('backing-filename', info)

    def test_only_a_formal_base_refuses_a_host_cpu_governor_other_than_performance(self):
        # Plan: `vm build --formal` marks the base; its run refuses before any row
        # (exit 2 stops a row queue). A test base records the governor and runs. Nothing
        # changes the setting.
        import io
        from contextlib import redirect_stderr
        from unittest.mock import patch
        powersave, performance = dict(policies=2, governors=['powersave']), dict(policies=2, governors=['performance'])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            calls = []
            with patch.object(vm_entry, 'check', return_value=0), \
                    patch.object(vm_entry, 'call', side_effect=lambda argv, env=None: calls.append(argv) or 0):
                vm_entry.main(['build', '--work', str(root / 'formal'), '--filter', 'w4a.git.nocp.r1', '--formal'])
                vm_entry.main(['build', '--work', str(root / 'test'), '--filter', 'w4a.git.nocp.r1'])
            self.assertEqual(json.loads((root / 'formal' / vm_entry.FORMAL_BASE).read_text())['formal'], True)
            self.assertFalse((root / 'test' / vm_entry.FORMAL_BASE).exists())
            self.assertFalse(any('--formal' in argv for argv in calls))  # the build itself is unchanged
            secrets = root / 'deepseek.env'; secrets.write_text('')
            for base, state, expected in (('formal', powersave, 2), ('formal', None, 2), ('formal', performance, 0),
                                          ('test', powersave, 0), ('test', None, 0), ('test', performance, 0)):
                with self.subTest(base=base, state=state):
                    calls, stderr = [], io.StringIO()
                    with patch.object(vm_entry, 'SECRETS', secrets), patch.object(vm_entry, 'credentials', return_value={}), \
                            patch.object(vm_entry, 'host_cpufreq', return_value=self.governor_problem(state)), \
                            patch.object(vm_entry, 'call', side_effect=lambda argv, env=None: calls.append(argv) or 0), \
                            redirect_stderr(stderr):
                        self.assertEqual(vm_entry.main(['run', '--work', str(root / base)]), expected)
                    self.assertEqual(len(calls), int(expected == 0))
                    if expected:
                        self.assertIn('vm run refused: ', stderr.getvalue())
                        self.assertIn('--formal', stderr.getvalue())
                        self.assertIn('cpupower frequency-set -g performance', stderr.getvalue())
                    elif state != performance:
                        self.assertIn('recorded with every row', stderr.getvalue())
                    else:
                        self.assertEqual(stderr.getvalue(), '')
        # The real reader runs on this host without changing anything.
        state, problem = vm_entry.host_cpufreq()
        self.assertEqual(problem is None, state is not None and state['governors'] == ['performance'])

    @staticmethod
    def governor_problem(state):
        import importlib.util
        spec = importlib.util.spec_from_file_location('experiment_vm_governor', vm_entry.ROOT / 'debian13-qemu/experiment-vm.py')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        return state, module.formal_cpu_governor(state)

    def test_run_selects_a_built_batch_and_requires_one_when_several_exist(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            (work / 'batches.json').write_text(json.dumps(dict(catalog='c', batches={'a': ['x'], 'b': ['y']})))
            self.assertEqual(vm_entry.selected(work, 'b'), 'b')
            for name in (None, 'c'):
                with self.subTest(name=name), self.assertRaises(SystemExit):
                    vm_entry.selected(work, name)
            (work / 'batches.json').write_text(json.dumps(dict(catalog='c', batches={'only': ['x']})))
            self.assertEqual(vm_entry.selected(work, None), 'only')

    def test_a_build_writes_its_batches_and_the_public_inputs_of_each(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch.object(vm_entry, 'check', return_value=0), patch.object(vm_entry, 'call', return_value=0):
                ids = root / 'queue.ids'
                ids.write_text('w1.build-cython-ext.crab.r1\nw1.build-cython-ext.nocp.r1  # two\nw1.build-cython-ext.crab.r1\n')
                self.assertEqual(vm_entry.main(['build', '--work', str(root / 'w'), '--ids', str(ids)]), 0)
            built = json.loads((root / 'w/batches.json').read_text())
            self.assertEqual(built, dict(catalog='configs/experiments.json', batches={'w1-short': [
                'w1.build-cython-ext.crab.r1', 'w1.build-cython-ext.nocp.r1', 'w1.build-cython-ext.crab.r1']}))
            self.assertTrue((root / 'w/rows/w1-short').is_dir() and (root / 'w/smoke/w1-short').is_dir())
            self.assertEqual(json.loads((root / 'w/batch.json').read_text())['cohorts']['w1-short']['entries'], built['batches']['w1-short'])
            self.assertNotIn('work_disk_slot', json.loads((root / 'w/batch.json').read_text()))

    def test_a_work_disk_slot_is_made_private_once_and_named_in_the_rows_inputs_only(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            ids = root / 'queue.ids'
            ids.write_text('policy.ripgrep.none.c16.r1\n')
            with patch.object(vm_entry, 'check', return_value=0), patch.object(vm_entry, 'call', return_value=0):
                for ledger in ('a', 'b'):  # a later ledger of the host borrows the same slot
                    self.assertEqual(vm_entry.main(['build', '--work', str(root / ledger), '--ids', str(ids),
                                                    '--work-disk-slot', str(root / 'slot')]), 0)
                    batch = json.loads((root / ledger / 'batch.json').read_text())
                    self.assertEqual(batch['work_disk_slot'], str(root / 'slot'))
                    self.assertNotIn('work_disk_slot', vm_entry.smoke_inputs(root / ledger, batch, 'policy-none-c16', 0))
            self.assertEqual((root / 'slot').stat().st_mode & 0o777, 0o700)
            (root / 'open').mkdir(mode=0o755)
            with self.assertRaises(SystemExit):
                vm_entry.work_disk_slot_directory(root / 'open')

    def test_a_build_refuses_a_queue_the_slot_does_not_fit_before_making_anything(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            slot = ['--work-disk-slot', str(root / 'slot')]
            with patch.object(vm_entry, 'check', return_value=0), patch.object(vm_entry, 'call', return_value=0):
                for filters, extra, said in ((['policy.git.m2.c32.r1'], [], 'add --work-disk-slot'),
                                             (['w4a.git.nocp.r1'], slot, 'without --work-disk-slot'),
                                             (['policy.git.m2.c32.r1', 'w4a.git.nocp.r1'], slot, 'separate ledgers')):
                    with self.subTest(filters=filters, slot=bool(extra)), self.assertRaisesRegex(SystemExit, said):
                        vm_entry.main(['build', '--work', str(root / 'w'), *[a for f in filters for a in ('--filter', f)], *extra])
                    self.assertFalse((root / 'w').exists() or (root / 'slot').exists())


if __name__ == '__main__':
    unittest.main()
