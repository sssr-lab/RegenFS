"""Isolated source transfer must never overwrite a target checkout."""
import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch, Mock
import json
import subprocess
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
binding = importlib.util.spec_from_file_location('pi_runtime_bundle_tests', ROOT / 'scripts/pi-runtime-bundle.py')
bundle = importlib.util.module_from_spec(binding)
binding.loader.exec_module(bundle)


class RuntimeBundleTests(unittest.TestCase):
    def test_normal_vm_public_source_closure_roundtrips_and_imports_without_donor_helpers(self):
        expected={'debian13-qemu/'+name for name in ('experiment-guest-init.py','eval-disk-guest.py',
            'experiment-vm.py','eval-disk.py','vm-env.sh','resource-profile.sh','start.sh','stop.sh','ssh-vm.sh')}
        expected.update('configs/pi/evaluation/'+name for name in ('default.template.json',))
        selected={str(path.relative_to(ROOT)):path for path in bundle.source_files(ROOT)}
        self.assertTrue(expected <= selected.keys(),expected-selected.keys())
        for name in expected:self.assertTrue(bundle._overlay_allowed(name),name)
        for name in ('debian13-qemu/private.json','debian13-qemu/system.qcow2',
                'debian13-qemu/ssh/debian13-host-ed25519','debian13-qemu/kernel/vmlinuz',
                'debian13-qemu/build-kernel.sh','configs/pi/evaluation/private-spec.json'):
            self.assertFalse(bundle._overlay_allowed(name),name)
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);base=root/'base.tar';stage=root/'stage';stage.mkdir()
            manifest=json.dumps(dict(source_bundle_policy=2,files={}),sort_keys=True).encode()
            with tarfile.open(base,'w') as archive:
                member=tarfile.TarInfo('bundle-manifest.json');member.size=len(manifest)
                archive.addfile(member,io.BytesIO(manifest))
            (stage/'source-bundle-manifest.json').write_bytes(manifest)
            (stage/'.gitmodules').write_text('')
            overlay=root/'overlay.tar.gz'
            with patch.object(bundle,'runtime',return_value=Mock()),patch.object(
                    bundle,'source_files',return_value=[selected[name] for name in sorted(expected)]):
                bundle.create_overlay(ROOT,overlay,base)
            with patch.object(bundle,'runtime',return_value=Mock()):
                bundle.apply_overlay(overlay,stage,bundle.sha(overlay))
            for name in expected:self.assertEqual((stage/name).read_bytes(),(ROOT/name).read_bytes())
            code="""import importlib.util,json,sys
from pathlib import Path
root=Path(sys.argv[1])
def load(name):
 path=root/'debian13-qemu'/name
 spec=importlib.util.spec_from_file_location(name,path)
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
helper=load('experiment-guest-init.py')
assert callable(helper.archive_members) and callable(helper.restore_dependencies) and callable(helper.initialize)
vm=load('experiment-vm.py')
assert callable(vm.load_disk_helper().create)
assert all((root/'debian13-qemu'/name).is_file() for name in vm.SCRIPTS)
for path in (root/'configs/pi/evaluation').iterdir():json.loads(path.read_text())
"""
            subprocess.run([sys.executable,'-I','-B','-c',code,str(stage)],cwd=root,check=True)

    def test_temporary_workspace_test_and_fixture_are_selected_and_allowed_together(self):
        expected = {'benchmark/harness/trace/tests/test_temporary_workspace.py',
                    'benchmark/harness/trace/tests/temporary_seed_fixture.py'}
        candidates = {str(path.relative_to(ROOT)): path for path in bundle.source_files(ROOT)}
        self.assertTrue(expected <= candidates.keys(), expected - candidates.keys())
        with patch.object(bundle, 'SHARED_TRACE_TESTS', bundle.SHARED_TRACE_TESTS - {'temporary_seed_fixture.py'}):
            before = {str(path.relative_to(ROOT)) for path in bundle.source_files(ROOT)}
        self.assertEqual(candidates.keys() - before, {'benchmark/harness/trace/tests/temporary_seed_fixture.py'})
        self.assertFalse(before - candidates.keys())
        for name in expected:
            self.assertTrue(bundle._overlay_allowed(name), name)
        bundle.validate_clean_files(expected, '')
        with tempfile.TemporaryDirectory() as temporary:
            archive_path = Path(temporary) / 'selected-tests.tar'
            with tarfile.open(archive_path, 'w') as archive:
                for name in sorted(expected):
                    archive.add(candidates[name], arcname=name, recursive=False)
            with tarfile.open(archive_path) as archive:
                self.assertEqual(set(archive.getnames()), expected)
                for name in expected:
                    self.assertEqual(archive.extractfile(name).read(), candidates[name].read_bytes())
                # Import the actual dependency in an isolated directory, using
                # exactly the bytes selected by the real source collector.
                fixture = Path(temporary) / 'temporary_seed_fixture.py'
                fixture.write_bytes(archive.extractfile('benchmark/harness/trace/tests/temporary_seed_fixture.py').read())
            subprocess.run([sys.executable, '-I', '-c',
                'import runpy,sys; m=runpy.run_path(sys.argv[1]); '
                'assert callable(m["with_empty_tmp"]) and callable(m["root_tmp_ownership"])', str(fixture)],
                cwd=temporary, check=True)

    def test_contextfs_patch_preparation_is_in_both_source_closures(self):
        # The patch names come from each approved stack's own series, never a
        # pinned list (a renumbered or folded series needs no edit here).
        self.assertEqual(bundle.REPAIR_STACKS, ('branchfs', 'contextfs'))
        sys.path.insert(0, str(ROOT / 'scripts'))
        try:
            from patch_series import series_paths
        finally:
            sys.path.pop(0)
        series = {system: tuple(path.name for path in series_paths(ROOT / 'patches' / system))
                  for system in bundle.REPAIR_STACKS}
        self.assertTrue(all(series.values()))
        expected = {'scripts/patch_series.py'}
        for system, names in series.items():
            expected.update(f'patches/{system}/{name}' for name in ('series', *names))
        self.assertTrue(expected.issubset({str(p.relative_to(ROOT)) for p in bundle.source_files(ROOT)}))
        for name in expected:
            with self.subTest(name=name):
                self.assertTrue(bundle._overlay_allowed(name), name)
        for system, names in series.items():
            for name in (f'patches/{system}/unreviewed.patch',
                         f'patches/{system}/history/{names[-1]}',
                         f'patches/{system}/{names[-1]}.extra',
                         f'patches/{system}/README.md'):
                with self.subTest(rejected=name):
                    self.assertFalse(bundle._overlay_allowed(name), name)
        # A patch a later series renamed or folded stays in overlay scope, so an
        # overlay onto an older stage can remove it (BranchFS 0012 became 0011).
        for name in ('patches/branchfs/0012-report-a-busy-unmount-instead-of-waiting.patch',
                     'patches/branchfs/0010-drop-dead-code-left-by-the-repair-series.patch'):
            self.assertTrue(bundle._overlay_allowed(name), name)
        for name in ('patches/other/0001-repair.patch', 'patches/0001-repair.patch'):
            self.assertFalse(bundle._overlay_allowed(name), name)
        binding = importlib.util.spec_from_file_location('contextfs_native_closure', ROOT / 'benchmark/harness/agentsfs_setup.py')
        native = importlib.util.module_from_spec(binding); binding.loader.exec_module(native)
        self.assertTrue(expected.issubset({str(p.relative_to(ROOT)) for p in native.firstparty_source_files(ROOT)}))
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary)
            for name in expected:
                destination = stage / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, destination)
            for system, names in series.items():
                with self.subTest(system=system):
                    result = subprocess.check_output([sys.executable, '-c',
                        'import sys;sys.path.insert(0,"scripts");from patch_series import series_paths;'
                        'print(",".join(p.name for p in series_paths(sys.argv[1])))', f'patches/{system}'],
                        cwd=stage, text=True)
                    self.assertEqual(result.strip(), ','.join(names))

    def test_common_worker_lock_is_in_public_and_native_source_closure(self):
        expected = 'benchmark/harness/pi/package-lock.json'
        self.assertIn(expected, {str(p.relative_to(ROOT)) for p in bundle.source_files(ROOT)})
        binding = importlib.util.spec_from_file_location('common_native_closure', ROOT / 'benchmark/harness/agentsfs_setup.py')
        native = importlib.util.module_from_spec(binding); binding.loader.exec_module(native)
        self.assertIn(expected, {str(p.relative_to(ROOT)) for p in native.firstparty_source_files(ROOT)})

    def test_existing_checkout_is_rejected_before_any_read_or_write(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            destination = root / 'existing-checkout'
            destination.mkdir()
            sentinel = destination / 'private-history'
            sentinel.write_text('preserve')
            with self.assertRaisesRegex(ValueError, 'existing checkout'):
                bundle.restore(root / 'absent.tar.gz', destination, 'unused')
            self.assertEqual(sentinel.read_text(), 'preserve')

    def test_wrong_archive_digest_does_not_create_destination(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / 'bundle.tar.gz'
            archive.write_bytes(b'wrong')
            destination = root / 'new-stage'
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                bundle.restore(archive, destination, '1' * 64)
            self.assertFalse(destination.exists())

    def test_archive_traversal_or_symlink_cannot_write_outside_new_stage(self):
        for kind in ('traversal', 'symlink'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                archive = root / 'bundle.tar.gz'
                with tarfile.open(archive, 'w:gz') as output:
                    info = tarfile.TarInfo('../escaped' if kind == 'traversal' else 'link')
                    if kind == 'symlink':
                        info.type = tarfile.SYMTYPE
                        info.linkname = '/etc/hosts'
                        output.addfile(info)
                    else:
                        info.size = 1
                        output.addfile(info, io.BytesIO(b'x'))
                destination = root / 'new-stage'
                with self.assertRaisesRegex(ValueError, 'contained regular files'):
                    bundle.restore(archive, destination, hashlib.sha256(archive.read_bytes()).hexdigest())
                self.assertFalse(destination.exists())
                self.assertFalse((root / 'escaped').exists())

    def test_overlay_source_scope_rejects_repositories_dependencies_and_metadata(self):
        for name in ('pi/package.json', 'baseline/contextfs/src/main.rs', '.git/index',
                     'benchmark/.cache/pi-runtime/model-catalog.json',
                     'benchmark/harness/pi/node_modules/typebox/package.json',
                     'benchmark/harness/pi/dist/worker.js', 'benchmark/harness/../../baseline/crab/a.py'):
            with self.subTest(name=name):
                self.assertFalse(bundle._overlay_allowed(name))
        for name in ('benchmark/harness/collection.py', 'benchmark/harness/pi/src/worker.ts',
                     'configs/pi/runtime.lock.json', 'scripts/pi-runtime-bundle.py',
                     'benchmark/harness/vm-scripts/test-agentfs-sidecar-restore.sh',
                     'agentfs/tools/agentfs-policy.c', 'baseline/harness/common.py'):
            self.assertTrue(bundle._overlay_allowed(name))

    def test_source_selection_excludes_arbitrary_auth_and_target_configuration(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            private = [root / 'configs/pi/targets.local.json', root / 'configs/pi/auth.json',
                       root / 'benchmark/harness/pi/private-model.json',
                       root / 'benchmark/harness/pi/.pi/auth.json',
                       root / 'benchmark/harness/pi/node_modules/example/package.json']
            for path in private:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('{"apiKey":"private"}')
            self.assertFalse(set(private).intersection(bundle.source_files(root)))
            for path in private[:2]:
                self.assertFalse(bundle._overlay_allowed(str(path.relative_to(root))))

    def test_original_execution_public_closure_roundtrips_without_sdd_or_cache(self):
        runner_lock = json.loads((ROOT / 'configs/pi/evaluation/original-runners.lock.json').read_text())
        exact = {'configs/pi/evaluation/original-runners.lock.json', 'configs/pi/evaluation/swe-runtime.lock.json', 'configs/pi/evaluation/swe-runtime.requirements.lock', 'benchmark/tasks/swe-harness-lock.json', 'scripts/original-graders.py', 'benchmark/tasks/original_graders.py'}
        exact.update(item['path'] for runner in runner_lock['runners'].values() for item in runner['source_snapshots'])
        names = {str(path.relative_to(ROOT)) for path in bundle.source_files(ROOT)}
        self.assertTrue(exact <= names, 'pinned original contract source closure is missing')
        for name in exact:
            self.assertTrue(bundle._overlay_allowed(name), name)
        for name in ('configs/pi/evaluation/private-spec.json',
                     'configs/pi/evaluation/public-contract-source/private.txt',
                     'configs/pi/evaluation/public-contract-source/marathon-config.py',
                     '.private-notes/private-source.json'):
            self.assertFalse(bundle._overlay_allowed(name), name)
        exact.update({'benchmark/tasks/execution_contract.py', 'benchmark/tasks/scoring_contract.py'})
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); stage = root / 'stage'; stage.mkdir()
            archive = root / 'contract-sources.tar.gz'
            with tarfile.open(archive, 'w:gz') as output:
                for name in exact: output.add(ROOT / name, arcname=name, recursive=False)
            with tarfile.open(archive, 'r:gz') as source: source.extractall(stage, filter='data')
            self.assertFalse((stage / '.private-notes').exists())
            self.assertFalse((stage / 'benchmark/.cache').exists())
            code = "import sys; from pathlib import Path; sys.path.insert(0,str(Path(sys.argv[1])/'benchmark/tasks')); from scoring_contract import load_runner_contract,resolve_execution_contract; r=load_runner_contract('terminal-bench'); c=resolve_execution_contract({'suite':'terminal-bench','document':{}},None,r); assert c['phases']['agent']['effective']['network']['mode']=='public'; [load_runner_contract(s) for s in ('frontier-swe','swe-marathon','swe-bench-verified')]"
            subprocess.run([sys.executable, '-I', '-c', code, str(stage)], cwd=root, check=True)
            sdk = importlib.util.spec_from_file_location('staged_sdk', stage / 'scripts/original-graders.py')
            module = importlib.util.module_from_spec(sdk); sdk.loader.exec_module(module)
            self.assertEqual(module._swe_lock(stage)['suite'], 'swe-bench-verified')

    def test_registered_recovery_public_closure_is_captured_without_local_profiles(self):
        names = {str(path.relative_to(ROOT)) for path in bundle.source_files(ROOT)}
        expected = {'configs/pi/registered-recovery.template.json',
                    'configs/pi/registered-recovery-experiment.template.json',
                    'configs/pi/contextfs-registered.example.json',
                    'configs/pi/crab-registered.example.json',
                    'benchmark/harness/registered_recovery.py',
                    'benchmark/harness/tests/pi/test_registered_recovery.py',
                    'benchmark/harness/fixtures/registered_recovery_acceptance.py',
                    'benchmark/harness/tests/pi/test_registered_recovery_acceptance.py',
                    'scripts/tests/test_pi_source_guard.py',
                    'benchmark/harness/vm-scripts/task-hooks.d/acceptance/live-parity.recovery.json',
                    'benchmark/harness/vm-scripts/task-hooks.d/acceptance/live-parity.recovery.py'}
        self.assertTrue(expected.issubset(names), expected - names)
        for name in expected:
            self.assertTrue((ROOT / name).is_file(), name)
            self.assertTrue(bundle._overlay_allowed(name), name)
        public_example = json.loads((ROOT / 'configs/pi/registered-recovery.template.json').read_text())
        self.assertEqual(public_example['recovery'], {'enabled': True})
        self.assertNotIn('apiKey', public_example['model'])
        self.assertNotIn('key', public_example['goal_capture']['auditor'])
        experiment = json.loads((ROOT / 'configs/pi/registered-recovery-experiment.template.json').read_text())
        self.assertEqual(len(experiment['trials']), 2)
        self.assertTrue(all(set(trial) == {'spec', 'output'} for trial in experiment['trials']))
        context = json.loads((ROOT / 'configs/pi/contextfs-registered.example.json').read_text())
        crab = json.loads((ROOT / 'configs/pi/crab-registered.example.json').read_text())
        self.assertEqual(context, dict(system='contextfs', image=json.loads(
            (ROOT / 'configs/pi/agentsfs.example.json').read_text())['image']))
        self.assertEqual(crab, dict(system='crab', native_environment=json.loads(
            (ROOT / 'configs/pi/crab.example.json').read_text())))
        for name in ('configs/pi/auth.json', 'configs/pi/targets.local.json',
                     'configs/pi/private-experiment.json', 'configs/pi/subdir/registered-recovery.template.json'):
            self.assertNotIn(name, names)
            self.assertFalse(bundle._overlay_allowed(name), name)

    def policy_archive(self, root, *, policy=2, retired=None, registration=False):
        members = {'snapshot/.gitmodules': b'[submodule "pi"]\n path = pi\n url = https://github.com/earendil-works/pi.git\n',
                   'snapshot/benchmark/harness/cli.py': b'# current Pi entry\n'}
        if registration:
            members['snapshot/.gitmodules'] += b'[submodule "openclaw"]\n path = openclaw\n url = https://github.com/openclaw/openclaw.git\n'
        if retired:
            members['snapshot/' + retired] = b'# retired source must not reappear\n'
        manifest = dict(schema_version=1, source_bundle_policy=policy, host_node_modules_included=False,
                        sources={}, files={name: dict(sha256=hashlib.sha256(data).hexdigest(),mode=0o644)
                                           for name,data in members.items()})
        members['bundle-manifest.json'] = json.dumps(manifest).encode()
        archive = root / ('policy-' + str(policy) + '.tar.gz')
        with tarfile.open(archive,'w:gz') as output:
            for name,data in members.items():
                info=tarfile.TarInfo(name);info.size=len(data);info.mode=0o644
                output.addfile(info,io.BytesIO(data))
        return archive

    def test_clean_policy_rejects_retired_members_and_registration_before_publication(self):
        for name,registration in (('benchmark/harness/trace/goal_capture.py',False),
                                  ('benchmark/harness/prepare-openclaw-runtime.py',False),
                                  ('benchmark/harness/trace/capture-plugin.cjs',False),
                                  ('benchmark/harness/trace/tests/native_argument_binding_fixture.mjs',False),
                                  ('benchmark/harness/tests/native-goal-pending-worker.mts',False),
                                  ('benchmark/harness/tests/native_transport_equivalence_fixture.mts',False),
                                  ('agentfs/scripts/start.sh',False),('agentfs/scripts/on-turn-end.sh',False),
                                  ('scripts/create-harness-snapshot.py',False),('scripts/tests/test_candidate_runtime.py',False),
                                  ('benchmark/harness/trace/tests/test_goal_capture.py',False),
                                  ('benchmark/harness/tests/native_goal_cli_fixture.py',False),
                                  ('benchmark/harness/vm-scripts/task-hooks.d/swe-bench-verified/pytest-dev__pytest-6197.tool-boundary-acceptance.py',False),
                                  ('benchmark/harness/vm-scripts/task-hooks.d/swe-bench-verified/pytest-dev__pytest-6197.workspace-temp-acceptance.py',False),(None,True)):
            with self.subTest(name=name,registration=registration),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);archive=self.policy_archive(root,retired=name,registration=registration)
                destination=root/'refused-stage'
                with patch.object(bundle,'runtime',return_value=Mock()),self.assertRaisesRegex(ValueError,'retired runtime source|OpenClaw registration'):
                    bundle.restore(archive,destination,bundle.sha(archive))
                self.assertFalse(destination.exists())

    def test_policy1_is_interpretable_but_unknown_revisions_are_rejected(self):
        self.assertEqual(bundle.source_policy({}),1)
        for policy in (0,3,True,'2'):
            with self.assertRaisesRegex(ValueError,'unsupported'):
                bundle.source_policy(dict(source_bundle_policy=policy))
        bundle.validate_clean_files(['pi/test/openclaw.test.ts','baseline/crab/crab/agents_openclaw.py'], '')

    def deletion_fixture(self, root):
        root = root.resolve()
        obsolete = 'benchmark/harness/vm-scripts/task-hooks.d/terminal-bench/cancel-async-tasks.recovery-validation.sh'
        base = self.policy_archive(root, retired=obsolete)
        local, destination = root / 'current', root / 'owned-stage'
        (local / 'benchmark/harness').mkdir(parents=True)
        (local / '.gitmodules').write_text('')
        (local / 'benchmark/harness/cli.py').write_text('# current source\n')
        overlay = root / 'overlay.tar.gz'
        with patch.object(bundle, 'runtime', return_value=Mock()), patch.object(bundle, 'source_files', return_value=[
                local / '.gitmodules', local / 'benchmark/harness/cli.py']):
            bundle.create_overlay(local, overlay, base)
            restored = bundle.restore(base, destination, bundle.sha(base))
        # A policy2 restore reports its policy and leaves a Git checkout of the bundle.
        self.assertEqual(restored['source_bundle_policy'], 2)
        self.assertTrue((destination / '.git').is_dir())
        return obsolete, overlay, destination

    def test_overlay_deletes_only_absent_base_owned_firstparty_and_reapplies_exactly(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            obsolete, overlay, destination = self.deletion_fixture(root)
            with tarfile.open(overlay) as archive:
                manifest = json.load(archive.extractfile('overlay-manifest.json'))
            self.assertEqual(set(manifest['deletions']), {obsolete})
            original = destination / obsolete
            self.assertEqual(manifest['deletions'][obsolete]['sha256'], bundle.sha(original))
            with patch.object(bundle, 'runtime', return_value=Mock()):
                result = bundle.apply_overlay(overlay, destination, bundle.sha(overlay))
                self.assertEqual(result['files_deleted'], 1)
                self.assertFalse(result['reapplied'])
                self.assertFalse(original.exists())
                self.assertEqual((destination / 'benchmark/harness/cli.py').read_text(), '# current source\n')
                self.assertTrue(bundle.apply_overlay(overlay, destination, bundle.sha(overlay))['reapplied'])
            forbidden = ['baseline/harness/common.py', 'baseline/contextfs/source.py', 'pi/package.json',
                         '.gitmodules', 'benchmark/.cache/pi-runtime/private.py', 'benchmark/harness/pi/node_modules/pkg/a.py']
            base = dict(files={'snapshot/' + name: dict(sha256='a' * 64, mode=0o644) for name in forbidden})
            self.assertEqual(bundle.overlay_deletions(base, {}), {})

    def test_deletion_refuses_base_drift_and_symlink_before_copying_any_source(self):
        for drift in ('bytes', 'mode', 'missing', 'symlink'):
            with self.subTest(drift=drift), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                obsolete, overlay, destination = self.deletion_fixture(root)
                target = destination / obsolete
                if drift == 'bytes':
                    target.write_text('unrelated modified bytes')
                elif drift == 'mode':
                    target.chmod(0o600)
                else:
                    target.unlink()
                    if drift == 'symlink':
                        outside = root / 'private-file'
                        outside.write_text('preserve')
                        target.symlink_to(outside)
                original_cli = (destination / 'benchmark/harness/cli.py').read_bytes()
                with patch.object(bundle, 'runtime', return_value=Mock()), self.assertRaisesRegex(ValueError, 'digest/mode/type|symlink'):
                    bundle.apply_overlay(overlay, destination, bundle.sha(overlay))
                self.assertEqual((destination / 'benchmark/harness/cli.py').read_bytes(), original_cli)
                if drift == 'symlink':
                    self.assertEqual(outside.read_text(), 'preserve')

    def test_forged_tombstones_cannot_remove_unowned_or_protected_paths(self):
        for name in ('../private.py', 'baseline/contextfs/source.py', 'baseline/harness/common.py',
                     'pi/package.json', '.git/index', 'benchmark/.cache/pi-runtime/private.py',
                     'benchmark/harness/./cli.py', 'benchmark/harness/not-owned.py'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                obsolete, overlay, destination = self.deletion_fixture(root)
                with tarfile.open(overlay) as archive:
                    members = {member.name: (archive.extractfile(member).read(), member.mode) for member in archive.getmembers()}
                manifest = json.loads(members['overlay-manifest.json'][0])
                manifest['deletions'][name] = dict(sha256='a' * 64, mode=0o644)
                members['overlay-manifest.json'] = (json.dumps(manifest).encode(), 0o644)
                forged = root / 'forged.tar.gz'
                with tarfile.open(forged, 'w:gz') as archive:
                    for path, (data, mode) in members.items():
                        member = tarfile.TarInfo(path); member.size = len(data); member.mode = mode
                        archive.addfile(member, io.BytesIO(data))
                with patch.object(bundle, 'runtime', return_value=Mock()), self.assertRaisesRegex(ValueError, 'deletions differ'):
                    bundle.apply_overlay(forged, destination, bundle.sha(forged))
                self.assertTrue((destination / obsolete).is_file())

    def test_reapply_refuses_source_drift_and_reappeared_deleted_file(self):
        for drift in ('source', 'deletion'):
            with self.subTest(drift=drift), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                obsolete, overlay, destination = self.deletion_fixture(root)
                with patch.object(bundle, 'runtime', return_value=Mock()):
                    bundle.apply_overlay(overlay, destination, bundle.sha(overlay))
                    target = destination / ('benchmark/harness/cli.py' if drift == 'source' else obsolete)
                    target.write_text('changed after publication')
                    with self.assertRaisesRegex(ValueError, 'drifted|reappeared'):
                        bundle.apply_overlay(overlay, destination, bundle.sha(overlay))
                    self.assertEqual(target.read_text(), 'changed after publication')

    def test_overlay_without_matching_owned_stage_receipt_cannot_modify_target(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            destination = root / 'existing-checkout'
            destination.mkdir()
            with self.assertRaisesRegex(ValueError, 'newly restored owned'):
                bundle.apply_overlay(root / 'absent', destination, 'unused')
            marker = destination / 'source-bundle-manifest.json'
            marker.write_text('different-base')
            archive = root / 'overlay.tar.gz'
            manifest = json.dumps({'schema_version': 1, 'kind': 'pi-source-overlay',
                                   'base_bundle_manifest_sha256': 'wrong', 'files': {}}).encode()
            with tarfile.open(archive, 'w:gz') as output:
                info = tarfile.TarInfo('overlay-manifest.json')
                info.size = len(manifest)
                output.addfile(info, io.BytesIO(manifest))
            with patch.object(bundle, 'runtime', return_value=Mock()):
                with self.assertRaisesRegex(ValueError, 'does not match'):
                    bundle.apply_overlay(archive, destination, hashlib.sha256(archive.read_bytes()).hexdigest())
            self.assertEqual(list(destination.iterdir()), [marker])


if __name__ == '__main__':
    unittest.main()
