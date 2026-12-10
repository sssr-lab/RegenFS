"""Ordinary isolated BranchFS setup; portable tests never compile or mount FUSE."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stderr
from io import StringIO
from types import SimpleNamespace
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
from methods import branchfs as patched
from methods.branchfs import BranchFS

class PatchedTests(unittest.TestCase):
    def fixture(self, parent=None):
        temporary = tempfile.TemporaryDirectory(dir=parent)
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        (root/'baseline').mkdir()
        # Setup builds in the submodule itself, so each test uses its own clone of it.
        subprocess.run(['git','clone','-q','--shared',str(ROOT/'baseline/branchfs'),str(root/'baseline/branchfs')],check=True)
        subprocess.run(['git','-C',str(root/'baseline/branchfs'),'switch','-q','--detach',patched.BASE_COMMIT],check=True)
        shutil.copytree(ROOT/'patches/branchfs', root/'patches/branchfs')
        return root

    def build(self, root, *, fail=False):
        commands = []
        real_run = subprocess.run
        def command(argv, **kwargs):
            if Path(argv[0]).name != 'cargo': return real_run(argv, **kwargs)
            commands.append((argv, kwargs))
            if fail: raise subprocess.CalledProcessError(1, argv)
            source = Path(argv[argv.index('--manifest-path')+1]).parent
            self.assertEqual(source.resolve(), (root/'baseline/branchfs').resolve())
            self.assertIn('pub fn copy_metadata', (source/'src/storage.rs').read_text())
            self.assertIn('struct NamespaceState', (source/'src/branch.rs').read_text())
            self.assertNotIn('--target-dir', argv)
            binary = source/'target/release/branchfs'
            binary.parent.mkdir(parents=True,exist_ok=True); binary.write_bytes(b'fixture executable'); binary.chmod(0o755)
            return SimpleNamespace(returncode=0)
        with patch.object(patched.platform,'system',return_value='Linux'), \
             patch.object(patched.shutil,'which',return_value='/installed/cargo'), \
             patch.object(patched.subprocess,'run',side_effect=command):
            result = patched.setup(root, offline=True)
        return result, commands

    def test_setup_builds_the_patched_submodule_out_of_tree_without_lock_or_identity(self):
        root = self.fixture()
        result, commands = self.build(root)
        self.assertEqual(set(result), {'ready','source','source_tree','build_dir','branchfs_bin','patched','source_policy'})
        self.assertTrue(result['ready']); self.assertEqual(result['source_policy'],'patched')
        self.assertEqual(result['patched'], (root/'patches/branchfs/series').read_text().splitlines())
        build, source = Path(result['build_dir']), Path(result['source'])
        self.assertEqual(source,root/'baseline/branchfs'); self.assertEqual(build,source/'target')
        self.assertEqual(result['source_tree'],subprocess.check_output(['git','-C',str(source),'rev-parse','HEAD^{tree}'],text=True).strip())
        self.assertTrue((source/'src/open_handles.rs').is_file())
        self.assertEqual(len(commands),1); argv, kwargs = commands[0]
        self.assertEqual(argv[:4], ['/installed/cargo','build','--release','--locked'])
        self.assertIn('--offline',argv)
        self.assertTrue(kwargs['env']['CARGO_HOME'].startswith(str(root/'benchmark/.cache/pi-native/branchfs')))
        self.assertEqual(patched.inspect_setup(root),result)
        self.assertFalse((root/'configs/pi/branchfs.lock.json').exists())
        # The series is applied on agentsfs-series; the build output is ignored by the checkout.
        self.assertEqual(subprocess.check_output(['git','-C',str(source),'branch','--show-current'],text=True).strip(),'agentsfs-series')
        self.assertEqual(subprocess.check_output(['git','-C',str(source),'status','--porcelain','--untracked-files=all']),b'')

    def test_setup_is_fresh_and_failed_replacement_does_not_select_old_success(self):
        root = self.fixture()
        first,_ = self.build(root); second,_ = self.build(root)
        self.assertEqual(first,second)
        with self.assertRaises(subprocess.CalledProcessError): self.build(root,fail=True)
        # A failed rebuild leaves the selection not-ready even though the old binary is still on disk.
        self.assertFalse(patched.inspect_setup(root)['ready'])
        self.assertTrue(Path(first['branchfs_bin']).is_file())
        current=json.loads((root/'benchmark/.cache/pi-native/branchfs/current.json').read_text())
        self.assertFalse(current['ready'])

    def test_inspect_uses_ready_paths_without_building_hashing_or_reading_baseline(self):
        root = self.fixture(); result,_ = self.build(root)
        # A changed executable with ordinary executable permissions is not a
        # build identity: functionality remains a separate native acceptance.
        Path(result['branchfs_bin']).write_bytes(b'another executable')
        with patch.object(patched.subprocess,'check_output',side_effect=AssertionError('runtime source/compiler probe')), \
             patch.object(patched.subprocess,'run',side_effect=AssertionError('runtime build')), \
             patch.object(patched.shutil,'which',side_effect=AssertionError('runtime compiler lookup')):
            self.assertEqual(patched.inspect_setup(root),result)
        Path(result['branchfs_bin']).chmod(0o600)
        self.assertFalse(patched.inspect_setup(root)['ready'])

    def test_legacy_or_malformed_current_cannot_supply_ready_fallback(self):
        root = self.fixture(); cache=root/'benchmark/.cache/pi-native/branchfs'; cache.mkdir(parents=True)
        old=cache/'old-build'; old.mkdir(); (old/'setup-receipt.json').write_text(json.dumps(dict(ready=True)))
        self.assertFalse(patched.inspect_setup(root)['ready'])
        (cache/'current.json').write_text('{invalid')
        self.assertFalse(patched.inspect_setup(root)['ready'])
        result,_=self.build(root)
        (cache/'current.json').write_text(json.dumps(dict(result,branchfs_bin='/foreign/branchfs')))
        self.assertFalse(patched.inspect_setup(root)['ready'])

    def test_bad_series_or_unexported_source_fails_without_success_publication(self):
        root = self.fixture(); (root/'patches/branchfs/series').write_text('missing.patch\n')
        with self.assertRaises(ValueError): self.build(root)
        self.assertFalse(patched.inspect_setup(root)['ready'])
        root = self.fixture()
        with patch.object(patched,'prepare_source',side_effect=ValueError('not the pin plus a prefix of the series')), \
             self.assertRaisesRegex(ValueError,'prefix'):
            self.build(root)
        self.assertFalse(patched.inspect_setup(root)['ready'])

    def test_prepare_uses_only_selected_ready_executable_path(self):
        root=self.fixture(); source=root/'task'; source.mkdir(); native=root/'store'; native.mkdir()
        receipt=dict(ready=True,branchfs_bin='/owned/build/target/release/branchfs',source='/owned/source',patched=['repair.patch'])
        launched=[]
        class Adapter:
            _process=SimpleNamespace(pid=123)
            def __init__(self,config,native): launched.append(config)
            def prepare(self,source): return source
        module=SimpleNamespace(BranchFS=Adapter); spec=SimpleNamespace(loader=SimpleNamespace(exec_module=lambda module:None))
        with patch.object(patched,'inspect_setup',return_value=receipt), \
             patch.object(patched.importlib.util,'spec_from_file_location',return_value=spec), \
             patch.object(patched.importlib.util,'module_from_spec',return_value=module), \
             patch('collection.ResourceCollector'),patch.object(BranchFS,'start_proxy'), \
             patch.object(patched.tempfile,'mkdtemp',return_value=str(native)):
            driver=BranchFS(root,root/'native',None,receipt); self.assertEqual(driver.prepare(source),source)
            foreign=BranchFS(root,root/'foreign',None,dict(receipt,branchfs_bin='/other/binary'))
            with self.assertRaisesRegex(RuntimeError,'selected.*path'): foreign.prepare(source)
        # The experiment bridge enables allow_other explicitly.
        self.assertEqual(launched,[{'branchfs_bin': receipt['branchfs_bin'], 'allow_other': True,
                                    'startup_timeout_s': 600, 'timeout_s': 600}])

    def test_legacy_adapter_mount_option_is_explicit_and_other_commands_unchanged(self):
        spec = importlib.util.spec_from_file_location('branchfs_mount_options_test',
            ROOT / 'baseline/harness/adapters_branch_context.py')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        for configured in (None, False, True):
            with self.subTest(allow_other=configured):
                root = self.fixture(); source = root / 'task'; source.mkdir()
                (source / 'candidate').write_text('original task bytes')
                config = {'branchfs_bin': '/owned/branchfs'}
                if configured is not None:
                    config['allow_other'] = configured
                adapter = module.BranchFS(config, root / 'native')
                commands = []
                real_run = adapter._run
                def run(argv):
                    if argv[0] != adapter.binary:
                        return real_run(argv)
                    commands.append(list(argv))
                    return SimpleNamespace(returncode=0)
                with patch.object(adapter, '_spawn'), patch.object(adapter, '_wait'), \
                     patch.object(adapter, '_run', side_effect=run), \
                     patch.object(module.os.path, 'ismount', return_value=True):
                    self.assertEqual(adapter.prepare(source), adapter.workspace)
                    with patch.object(adapter, '_current', return_value='eval_w_00000001'):
                        adapter._child('main')
                    adapter.close()
                expected = [adapter.binary, 'mount', str(adapter.workspace), '--base',
                            str(adapter.seed), '--storage', str(adapter.store)]
                if configured is True:
                    expected.append('--allow-other')
                self.assertEqual(commands[0], expected)
                self.assertEqual([row[1] for row in commands], ['mount', 'create', 'unmount'])
                self.assertTrue(all('--allow-other' not in row for row in commands[1:]))
                self.assertEqual((adapter.seed / 'candidate').read_text(), 'original task bytes')

    def busy_adapter(self):
        spec = importlib.util.spec_from_file_location('branchfs_busy_unmount_test',
            ROOT / 'baseline/harness/adapters_branch_context.py')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        root = self.fixture()
        adapter = patched._metadata_adapter(module.BranchFS)({'branchfs_bin': '/owned/branchfs'}, root / 'native')
        adapter.workspace.mkdir(parents=True)
        records = []
        adapter.unmount_record = lambda name, **data: records.append(dict(data, event=name))
        adapter.unmount_retry_interval_s = 0.05
        busy = subprocess.CalledProcessError(1, ['unmount'], '', 'Error: io error: Device or resource busy (os error 16)\n')
        return adapter, records, busy

    def test_busy_unmount_is_retried_until_its_holder_leaves(self):
        adapter, records, busy = self.busy_adapter()
        # A real holder: a process whose working directory is inside the mount.
        holder = subprocess.Popen(['sleep', '30'], cwd=adapter.workspace)
        self.addCleanup(holder.wait); self.addCleanup(holder.kill)
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            if len(calls) == 4:
                holder.kill(); holder.wait()
            if holder.poll() is None:
                raise busy
            return subprocess.CompletedProcess(argv, 0, '', '')
        stopped = []
        with patch.object(patched.os.path, 'ismount', return_value=True), \
             patch.object(patched.subprocess, 'run', side_effect=run), patch.object(adapter, '_stop', side_effect=lambda: stopped.append(1)):
            adapter.close()
        self.assertEqual(calls, [[str(adapter.binary), 'unmount', str(adapter.workspace), '--storage', str(adapter.store)]] * 4)
        self.assertEqual([row['event'] for row in records], ['branchfs-unmount-busy'] * 3 + ['branchfs-unmount-completed'])
        self.assertEqual([row.get('attempt') for row in records[:3]], [1, 2, 3])
        self.assertEqual(records[0]['holders'], [dict(pid=holder.pid, comm='sleep')])
        self.assertNotIn('holders', records[1]); self.assertEqual(records[3]['attempts'], 4)
        self.assertEqual(stopped, [1])

    def test_mount_that_stays_busy_fails_with_its_holders_and_other_errors_are_not_retried(self):
        adapter, records, busy = self.busy_adapter()
        adapter.unmount_busy_bound_s = 0.3
        holder = subprocess.Popen(['sleep', '30'], cwd=adapter.workspace)
        self.addCleanup(holder.wait); self.addCleanup(holder.kill)
        stopped = []
        with patch.object(patched.os.path, 'ismount', return_value=True), \
             patch.object(patched.subprocess, 'run', side_effect=busy), patch.object(adapter, '_stop', side_effect=lambda: stopped.append(1)):
            with self.assertRaisesRegex(RuntimeError, r'stayed busy after \d+ unmount attempts.*holders: sleep\(%d\)' % holder.pid):
                adapter.close()
        self.assertGreaterEqual(len(records), 2); self.assertEqual(stopped, [1])
        self.assertEqual([row["attempt"] for row in records], list(range(1, len(records) + 1)))
        self.assertEqual(records[-1]['holders'], [dict(pid=holder.pid, comm='sleep')])
        records.clear()
        other = subprocess.CalledProcessError(1, ['unmount'], '', 'Error: mountpoint not tracked\n')
        with patch.object(patched.os.path, 'ismount', return_value=True), \
             patch.object(patched.subprocess, 'run', side_effect=other) as run, patch.object(adapter, '_stop'):
            with self.assertRaises(subprocess.CalledProcessError):
                adapter.close()
        self.assertEqual((run.call_count, records), (1, []))

    def test_legacy_adapter_rejects_nonboolean_mount_option_before_staging(self):
        spec = importlib.util.spec_from_file_location('branchfs_mount_option_types_test',
            ROOT / 'baseline/harness/adapters_branch_context.py')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        root = self.fixture()
        for value in ('true', 'false', 1, None):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'allow_other.*boolean'):
                module.BranchFS({'allow_other': value}, root / 'unused')
        self.assertFalse((root / 'unused').exists())

    def test_native_root_is_on_the_trial_output_disk_and_socket_must_fit(self):
        root = self.fixture(); source = root / 'task'; source.mkdir(); output = root / 'out'
        receipt = dict(ready=True, branchfs_bin='/owned/branchfs')
        created, roots = [], []
        class Adapter:
            _process = SimpleNamespace(pid=123)
            def __init__(self, config, native): roots.append(native)
            def prepare(self, source): return source
        module = SimpleNamespace(BranchFS=Adapter)
        spec = SimpleNamespace(loader=SimpleNamespace(exec_module=lambda module: None))
        def mkdtemp(prefix, dir):
            created.append(Path(dir)); path = Path(dir) / (prefix + 'x'); path.mkdir(); return str(path)
        with patch.object(patched, 'inspect_setup', return_value=receipt), \
             patch.object(patched.importlib.util, 'spec_from_file_location', return_value=spec), \
             patch.object(patched.importlib.util, 'module_from_spec', return_value=module), \
             patch('collection.ResourceCollector'), patch.object(BranchFS, 'start_proxy'), \
             patch.object(patched.tempfile, 'mkdtemp', side_effect=mkdtemp):
            BranchFS(root, output, None, receipt).prepare(source)
            self.assertEqual((created, roots), ([output], [(output / 'pi-branch-x').resolve()]))
            deep = root / ('d' * 100)
            with self.assertRaisesRegex(RuntimeError, 'sockaddr_un'):
                BranchFS(root, deep, None, receipt).prepare(source)
        self.assertEqual(len(roots), 1)

    def test_checkpoint_and_registered_recovery_preserve_native_point_not_build_hash(self):
        from registered_recovery import RegisteredRecovery
        root=self.fixture(); driver=BranchFS(ROOT,root/'out',None,dict(ready=True,branchfs_bin='/owned/binary'))
        driver.workspace=root/'workspace'; driver.workspace.mkdir()
        driver.adapter=SimpleNamespace(save=lambda name:dict(saved_branch='parent'),restore=lambda name:dict(current_branch='child'))
        point=driver.checkpoint('actual'); self.assertEqual(point['native'],dict(saved_branch='parent'))
        coordinator=object.__new__(RegisteredRecovery); coordinator.context=coordinator.native_request=None
        coordinator.spec=dict(system='branchfs')
        coordinator.records=lambda:[dict(event='pi-worker',native=dict(type='event',event='external-native-tool-checkpoint',toolCallId='write-1',receipt=dict(checkpoint=point)))]
        selected=coordinator.select_point(driver,dict(call_id='write-1'))
        self.assertEqual(driver.restore(selected)['native'],dict(current_branch='child'))
        # Experiment logs are metadata-only: the logged receipt drops native text.
        from events import metadata_fields
        coordinator.records=lambda:[metadata_fields(dict(event='pi-worker',native=dict(type='event',
            event='external-native-tool-checkpoint',toolCallId='write-1',receipt=dict(checkpoint=point))))]
        self.assertNotIn('saved_branch',coordinator.records()[0]['native']['receipt']['checkpoint']['native'])
        self.assertEqual(coordinator.select_point(driver,dict(call_id='write-1')),point)
        with self.assertRaisesRegex(ValueError,'differs'):
            driver.restore(dict(point,native=dict(saved_branch='different')))

    def test_direct_native_phase_checks_ready_path_not_removed_identity_fields(self):
        from fixtures.branchfs_native import patched_native_semantic_probes
        root=self.fixture(); receipt=dict(ready=True,branchfs_bin='/owned/branchfs',patched=['repair.patch'])
        rows=[dict(passed=True)]
        with patch.object(patched,'inspect_setup',return_value=receipt), \
             patch('fixtures.external_fs_acceptance.branch_semantic_probes',return_value=rows) as probe:
            with self.assertRaisesRegex(RuntimeError,'selected.*path'):
                patched_native_semantic_probes(root,root/'bad',None,dict(receipt,branchfs_bin='/other/binary'))
            self.assertFalse((root/'bad').exists()); probe.assert_not_called()
            out=root/'good'; out.mkdir()
            self.assertEqual(patched_native_semantic_probes(root,out,None,receipt),rows)
            self.assertEqual(probe.call_count,1)

    def test_public_branchfs_source_is_repaired_and_old_selector_is_rejected(self):
        import cli
        from fixtures.external_fs_acceptance import SYSTEMS
        self.assertIs(SYSTEMS['branchfs'], BranchFS)
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            cli.parser().parse_args(['test', '--system', 'branchfs-patched'])
        self.assertEqual(cli.selected_systems(cli.parser().parse_args(['setup', '--system', 'branchfs'])), ['branchfs'])

    def test_prepare_rejects_reserved_root_inputs_before_native_setup(self):
        for name in ('@real-input', '.branchfs_ctl'):
            with self.subTest(name=name):
                root = self.fixture(); source = root / 'task'; source.mkdir()
                (source / name).write_text('real task bytes must not be hidden')
                driver = BranchFS(root, root / 'native', None)
                with patch.object(patched, 'inspect_setup', return_value=dict(ready=False)):
                    with self.assertRaisesRegex(RuntimeError, 'reserved root'):
                        driver.prepare(source)

    def test_patched_plainfs_operations_and_metadata_backing_audit(self):
        from fixtures import external_fs_acceptance as fixture
        import os
        from types import SimpleNamespace
        for name in fixture.BRANCH_PROBES:
            temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
            directory = Path(temporary.name)
            source = directory / 'source'
            fixture.branch_seed(source); fixture.patched_seed(source)
            reference = directory / 'reference'
            shutil.copytree(source, reference, symlinks=True)
            fixture.patched_mutation(reference, name)
            actual = directory / 'actual'
            shutil.copytree(reference, actual, symlinks=True)
            backing = directory / 'store/branches/current/files'
            shutil.copytree(reference, backing, symlinks=True)
            driver = SimpleNamespace(adapter=SimpleNamespace(store=directory / 'store', _current=lambda: 'current'))
            audit = fixture.patched_metadata_audit(driver, reference, actual)
            self.assertEqual(audit['paths']['group']['expected']['mode'], (source / 'group').stat().st_mode & 0o7777)
            if sys.platform == 'linux':
                self.assertEqual(audit['paths']['group']['expected']['mode'], 0o2750)
            os.chmod(backing / 'group', 0o700)
            with self.assertRaisesRegex(RuntimeError, 'delta metadata'):
                fixture.patched_metadata_audit(driver, reference, actual)

    def test_failed_direct_native_phase_prevents_bridge_and_runs_once(self):
        from fixtures import external_fs_acceptance as fixture
        from unittest.mock import Mock
        root = self.fixture()
        with patch('resource_collection.TrialResources'), patch.object(fixture, 'bind_sources', return_value={}), patch.object(fixture, 'finish_export', return_value={}), patch('fixtures.branchfs_native.patched_native_semantic_probes', return_value=[dict(passed=False, probe='inherited-directory-mode')]) as direct, patch.dict(fixture.SYSTEMS, {patched.SYSTEM: Mock(side_effect=AssertionError('bridge must not start'))}):
            result = fixture.acceptance(ROOT, dict(artifact_id='fixture-runtime', manifest_sha256='fixture-manifest'), root / 'acceptance', dict(image='fixture-image', native_setup={}), patched.SYSTEM)
            self.assertEqual(result['status'], 'failed')
            self.assertFalse(result['native_recovery_qualified'])
            self.assertIn('Pi bridge was not started', result['error'])
            self.assertEqual(direct.call_count, 1)
            fixture.SYSTEMS[patched.SYSTEM].assert_not_called()

if __name__ == '__main__': unittest.main()
