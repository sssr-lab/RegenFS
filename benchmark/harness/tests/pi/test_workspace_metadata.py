"""Only mounted WORKDIR root metadata changes; host parents and payload stay private."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import workspace_metadata as metadata

class MetadataApplicationTests(unittest.TestCase):
    def test_owner_precedes_mode_and_stat_verification_and_reapply_is_idle(self):
        current = dict(uid=12, gid=13, mode=0o700)
        wanted = dict(uid=21, gid=22, mode=0o2751)
        calls = []
        def owner(path, uid, gid, **kwargs):
            self.assertFalse(kwargs['follow_symlinks'])
            calls.append('owner'); current.update(uid=uid, gid=gid, mode=0o700)
        def mode(path, value):
            calls.append('mode'); current['mode'] = value
        with patch.object(metadata, 'root_metadata', side_effect=lambda path: dict(current)), \
             patch.object(metadata.os, 'chown', side_effect=owner), patch.object(Path, 'chmod', mode):
            self.assertEqual(metadata.apply_root_metadata('/new-root', wanted), wanted)
            self.assertEqual(calls, ['owner', 'mode'])
            self.assertEqual(metadata.apply_root_metadata('/new-root', wanted), wanted)
            self.assertEqual(calls, ['owner', 'mode'])

    def test_silent_setattr_and_setting_errors_do_not_return_success(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp); path.chmod(0o700)
            wanted = dict(metadata.root_metadata(path), mode=0o775)
            with patch.object(Path, 'chmod'), self.assertRaisesRegex(ValueError, 'root metadata'):
                metadata.apply_root_metadata(path, wanted)
            with patch.object(Path, 'chmod', side_effect=PermissionError('setattr denied')), \
                 self.assertRaisesRegex(PermissionError, 'setattr denied'):
                metadata.apply_root_metadata(path, wanted)

    def test_a_root_mode_the_mount_cannot_represent_is_kept_only_when_allowed(self):
        # ContextFS on SWE-bench Verified: /testbed is 0777, the
        # mount root reports a fixed 0755 and chmod on it returns ENOENT.
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / 'source'; source.mkdir(); source.chmod(0o777)
            target = Path(temp) / 'mount'; target.mkdir(); target.chmod(0o755)
            original = Path.chmod
            def refuse(path, mode, *args, **kwargs):
                if Path(path) == target:
                    raise FileNotFoundError(2, 'No such file or directory', str(target))
                return original(path, mode, *args, **kwargs)
            with patch.object(Path, 'chmod', refuse):
                with self.assertRaises(FileNotFoundError):
                    metadata.preserve_root(source, target)
                kept = metadata.preserve_root(source, target, mode_deviation_allowed=True)
                self.assertEqual(kept['mode'], 0o755)
                # The owner must still match, and the staged source is still checked.
                real = metadata.root_metadata
                def foreign_owner(path):
                    return dict(real(path), uid=4242) if Path(path) == target else real(path)
                with patch.object(metadata, 'root_metadata', foreign_owner), patch.object(metadata.os, 'chown'):
                    with self.assertRaises(FileNotFoundError):
                        metadata.preserve_root(source, target, mode_deviation_allowed=True)
                drifted = dict(schema_version=1, uid=os.stat(source).st_uid, gid=os.stat(source).st_gid, mode=0o755)
                with self.assertRaisesRegex(ValueError, 'differs'):
                    metadata.preserve_root(source, target, expected=drifted, mode_deviation_allowed=True)

    def test_owner_error_does_not_attempt_mode(self):
        current = dict(uid=12, gid=13, mode=0o700)
        wanted = dict(uid=21, gid=22, mode=0o2751)
        with patch.object(metadata, 'root_metadata', return_value=current), \
             patch.object(metadata.os, 'chown', side_effect=PermissionError('owner denied')), \
             patch.object(Path, 'chmod') as chmod, self.assertRaisesRegex(PermissionError, 'owner denied'):
            metadata.apply_root_metadata('/new-root', wanted)
        chmod.assert_not_called()

    def test_crab_bound_source_check_still_precedes_copy(self):
        from methods.crab_task import CrabTaskPlan
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp); source = parent/'source'; source.mkdir(); source.chmod(0o700)
            spec = dict(workspace=str(source),workspace_metadata=dict(metadata.root_metadata(source),mode=0o755))
            with patch.object(metadata, 'copy_task_tree') as copy, \
                 self.assertRaisesRegex(ValueError, 'WORKDIR root metadata'):
                CrabTaskPlan(parent,parent/'output',spec,{},None)
            copy.assert_not_called()

    def test_copy_finishes_metadata_in_one_source_traversal_and_links_stay_in_copy(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp); parent.chmod(0o700)
            source = parent/'source'; source.mkdir(); source.chmod(0o775)
            nested = source/'nested'; nested.mkdir(); nested.chmod(0o751)
            (nested/'private').write_text('state'); (nested/'private').chmod(0o600)
            (nested/'program').write_text('executable'); (nested/'program').chmod(0o751)
            os.link(nested/'private', source/'hardlink')
            (source/'link').symlink_to('nested/private')
            alternate_gid = next((gid for gid in os.getgroups() if gid != os.getgid()), os.getgid())
            for path in (nested, nested/'private', nested/'program'):
                os.chown(path, os.getuid(), alternate_gid)
            target = parent/'copy'
            original_iterdir = Path.iterdir
            def source_only(path):
                if path == target or target in path.parents:
                    raise AssertionError('second destination metadata scan')
                return original_iterdir(path)
            with patch.object(Path, 'iterdir', source_only):
                metadata.copy_task_tree(source, target)
            for relative in ('', 'nested', 'nested/private', 'nested/program', 'link'):
                a, b = (source/relative).lstat(), (target/relative).lstat()
                self.assertEqual((a.st_uid, a.st_gid, a.st_mode), (b.st_uid, b.st_gid, b.st_mode))
            self.assertEqual((target/'link').readlink(), Path('nested/private'))
            self.assertEqual((target/'hardlink').stat().st_ino, (target/'nested/private').stat().st_ino)
            self.assertNotEqual((target/'hardlink').stat().st_ino, (source/'hardlink').stat().st_ino)
            self.assertEqual(parent.stat().st_mode & 0o7777, 0o700)

    def test_copy_retains_explicit_special_file_policy_and_merge_root_inode(self):
        import shutil
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp); source = parent/'source'; source.mkdir(); source.chmod(0o751)
            (source/'regular').write_text('public'); os.mkfifo(source/'live-pipe')
            target = parent/'copy'; target.mkdir(); inode = target.stat().st_ino
            skipped = []
            def copy(src, dst):
                if Path(src).name == 'live-pipe': skipped.append(str(src)); return dst
                return shutil.copy2(src, dst)
            metadata.copy_task_tree(source, target, dirs_exist_ok=True, copy_function=copy)
            self.assertEqual(target.stat().st_ino, inode)
            self.assertEqual(metadata.root_metadata(source), metadata.root_metadata(target))
            self.assertEqual(len(skipped), 1); self.assertFalse((target/'live-pipe').exists())

    def test_copy_never_follows_destination_symlink_or_silently_accepts_wrong_callback_type(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp); source = parent/'source'; source.mkdir(); (source/'file').write_text('state')
            outside = parent/'outside'; outside.mkdir(); target = parent/'copy'; target.symlink_to(outside)
            with self.assertRaises(ValueError): metadata.copy_task_tree(source, target, dirs_exist_ok=True)
            self.assertFalse((outside/'file').exists())
            target.unlink()
            with self.assertRaisesRegex(ValueError, 'entry type'):
                metadata.copy_task_tree(source, target, copy_function=lambda src,dst:Path(dst).mkdir())

class WorkspaceMetadataTests(unittest.TestCase):
    def test_copy_reapplies_only_original_root_and_keeps_private_parent_and_child(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp); parent.chmod(0o700)
            source = parent / 'source'; source.mkdir(); source.chmod(0o751)
            target = parent / 'target'; target.mkdir(); target.chmod(0o700)
            child = target / 'private'; child.write_text('payload'); child.chmod(0o600)
            result = metadata.preserve_root(source, target)
            self.assertEqual(result, dict(uid=os.getuid(), gid=os.getgid(), mode=0o751))
            self.assertEqual(target.stat().st_mode & 0o7777, 0o751)
            self.assertEqual(parent.stat().st_mode & 0o7777, 0o700)
            self.assertEqual(child.stat().st_mode & 0o7777, 0o600)
    def test_bound_source_metadata_drift_is_refused_without_widening(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / 'source'; source.mkdir(); source.chmod(0o700)
            target = Path(temp) / 'target'; target.mkdir(); target.chmod(0o700)
            expected = dict(uid=os.getuid(), gid=os.getgid(), mode=0o755)
            with self.assertRaisesRegex(ValueError, 'WORKDIR root metadata'):
                metadata.preserve_root(source, target, expected=expected)
            self.assertEqual(source.stat().st_mode & 0o7777, 0o700)
            self.assertEqual(target.stat().st_mode & 0o7777, 0o700)
    def test_binding_rejects_foreign_image_or_workdir_and_invalid_metadata(self):
        binding = dict(schema_version=1, image_id='sha256:'+'a'*64, workdir='/app', uid=0, gid=0, mode=0o755)
        self.assertEqual(metadata.validate_binding(binding, binding['image_id'], '/app'), binding)
        for update in (dict(image_id='sha256:'+'b'*64), dict(workdir='/other'), dict(uid=True), dict(mode=0o10000)):
            with self.subTest(update=update), self.assertRaises(ValueError):
                metadata.validate_binding(dict(binding, **update), binding['image_id'], '/app')

    def test_nocp_factory_preserves_workdir_under_private_trial_parent(self):
        from audited_runner import method_driver
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); root.chmod(0o700)
            source = root / 'source'; source.mkdir(); source.chmod(0o751)
            (source / 'public').write_text('original image input')
            trial = root / 'trial'; trial.mkdir(mode=0o700)
            binding = dict(schema_version=1, image_id='sha256:'+'a'*64, workdir='/app', **metadata.root_metadata(source))
            _, workspace, _, mounts, _, _, _ = method_driver(root, trial, dict(system='nocp', workspace=str(source), workdir='/app', workspace_metadata=binding), {}, None)
            self.assertEqual(metadata.root_metadata(workspace), dict(uid=os.getuid(), gid=os.getgid(), mode=0o751))
            self.assertEqual(trial.stat().st_mode & 0o7777, 0o700)
            self.assertIn((str(workspace), '/app', 'rw'), mounts)

    def test_crab_root_inode_and_original_root_mode_survive_materialization(self):
        from methods.crab_task import replace_public_workspace
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp); parent.chmod(0o700)
            source = parent / 'source'; source.mkdir(); source.chmod(0o751)
            rootfs = parent / 'rootfs'; target = rootfs / 'app'; target.mkdir(parents=True); target.chmod(0o700)
            inode = target.stat().st_ino
            replace_public_workspace(rootfs, '/app', source)
            self.assertEqual(target.stat().st_ino, inode)
            self.assertEqual(metadata.root_metadata(target), metadata.root_metadata(source))
            self.assertEqual(parent.stat().st_mode & 0o7777, 0o700)

    def test_native_observer_checks_guest_route_and_bound_root_without_changing_modes(self):
        import json
        from unittest.mock import patch
        from methods.crab_task import TEMPORARY_OBSERVER
        scope = {'__name__': 'observer_fixture'}; exec(TEMPORARY_OBSERVER, scope)
        with tempfile.TemporaryDirectory() as temp:
            host = Path(temp); host.chmod(0o700)
            guest = host / 'rootfs'; guest.mkdir(); guest.chmod(0o755)
            app = guest / 'app'; app.mkdir(); app.chmod(0o755)
            backing = app / '.agentsfs-tmp'; backing.mkdir(); backing.chmod(0o755)
            (guest / 'var').mkdir()
            for alias, leaf in (('tmp', 'tmp'), ('var/tmp', 'var-tmp')):
                target = backing / leaf; target.mkdir(); target.chmod(0o1777)
                (guest / alias).symlink_to('/app/.agentsfs-tmp/' + leaf)
            for relative in ('run', 'dev/shm', 'proc/self'):(guest / relative).mkdir(parents=True, exist_ok=True)
            (guest / 'proc/self/mountinfo').write_text('1 0 0:1 / /run rw - tmpfs tmpfs rw\n2 0 0:2 / /dev/shm rw - tmpfs tmpfs rw\n')
            profile = dict(id='workspace-temp-alias-v1', workdir='/app', aliases={'/tmp':'.agentsfs-tmp/tmp','/var/tmp':'.agentsfs-tmp/var-tmp'}, strict_empty_paths=['/run','/dev/shm'],
                workspace_metadata=dict(uid=0, gid=0, mode=0o755))
            real_stat = Path.stat
            def image_stat(path, *args, **kwargs):
                value = real_stat(path, *args, **kwargs)
                return type('Metadata', (), dict(st_mode=value.st_mode, st_uid=0, st_gid=0))()
            with patch.object(Path, 'stat', image_stat):
                self.assertTrue(scope['observe'](profile, guest)['strict_empty_paths_verified'])
                app.chmod(0o775)
                self.assertEqual(scope['observe'](profile, guest)['workspace_metadata']['mode'], 0o775)
                app.chmod(0o700)
                with self.assertRaisesRegex(RuntimeError, 'searchable'):
                    scope['observe'](profile, guest)
                app.chmod(0o755); backing.chmod(0o700)
                with self.assertRaisesRegex(RuntimeError, 'searchable'):
                    scope['observe'](profile, guest)
            self.assertEqual(backing.stat().st_mode & 0o7777, 0o700)
            self.assertEqual(host.stat().st_mode & 0o7777, 0o700)

    def test_original_root_binding_reaches_derived_receipt_and_scorer_layout(self):
        import json, hashlib
        from temporary_state import sandbox, prepare_spec, scorer_options
        root = Path(__file__).resolve().parents[4]
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            base = 'sha256:'+'a'*64; derived = 'sha256:'+'b'*64
            binding = dict(schema_version=1, image_id=base, workdir='/app', uid=0, gid=0, mode=0o755)
            state = dict(workdir='/app', roots=[], environment={'HOME':'/app'}, seed=dict(archive='task-state.tar', sha256=hashlib.sha256(b'fixture-seed').hexdigest()))
            (directory/'task-state.tar').write_bytes(b'fixture-seed')
            spec = dict(image=derived, verifier_image=base, workdir='/app', workspace_metadata=binding,
                environment={'HOME':'/app'}, task_state=state, task_state_profile=dict(id='workspace-home-alias-v1',backing_root='.agentsfs-state'),
                temporary_state_profile=dict(id='workspace-temp-alias-v1',backing_root='.agentsfs-tmp',base_image_id=base))
            receipt = dict(derived_image_id=derived,sandbox=sandbox(spec),task_state=state,
                base_execution_contract_preserved=True, rootfs_provenance=dict(complete_base_prefix_verified=True))
            path=directory/'profile.json';path.write_text(json.dumps(receipt))
            spec['temporary_image_receipt']=dict(path=str(path),sha256=hashlib.sha256(path.read_bytes()).hexdigest())
            prepared=prepare_spec(root,spec,directory/'unused')
            self.assertEqual(sandbox(prepared)['workspace_metadata'],binding)
            self.assertEqual(scorer_options(prepared)['public_layout']['workspace_metadata'],binding)
            prepared['workspace_metadata']=dict(binding,mode=0o700)
            with self.assertRaisesRegex(ValueError,'prepared public execution contract'):
                scorer_options(prepared)
            with self.assertRaisesRegex(ValueError,'receipt differs'):
                prepare_spec(root,prepared,directory/'unused')

    def test_retained_final_root_matches_immutable_actual_seal_not_initial_source(self):
        import hashlib, json
        from retained_grading import seal_candidate, sealed_workspace_root, RetainedGradingUnsupported
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); root.chmod(0o700)
            workspace = root/'work'; workspace.mkdir(); workspace.chmod(0o775)
            alternate_gid=next((gid for gid in os.getgroups() if gid!=os.getgid()),os.getgid())
            os.chown(workspace,os.getuid(),alternate_gid)
            manifest = root/'manifest.json'; manifest.write_text('original task identity')
            identity = dict(transport='docker')
            binding = dict(task_manifest_path=str(manifest), task_manifest_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(), environment_incarnation=identity)
            proof = dict(qualified=True)
            seal_candidate(workspace,root/'seal',identity=binding,drain=proof,publication=proof,channels=proof)
            seal = root/'seal/seal.json'; storage=root/'storage.json'; storage.write_text('sealed measurement')
            descriptor = dict(schema_version=1, identity=identity, binding=binding, terminal_seal=proof,
                pregrade_seal_path=str(seal), pregrade_seal_sha256=hashlib.sha256(seal.read_bytes()).hexdigest(),
                pregrade_candidate=str(root/'seal/candidate'), measurement_storage=dict(path=str(storage),sha256=hashlib.sha256(storage.read_bytes()).hexdigest()))
            self.assertEqual(sealed_workspace_root(descriptor,workspace),dict(uid=os.getuid(),gid=alternate_gid,mode=0o775))
            candidate = root/'seal/candidate'; candidate.chmod(0o755)
            with self.assertRaisesRegex(RetainedGradingUnsupported,'sealed.*WORKDIR'):
                sealed_workspace_root(descriptor,workspace)
            candidate.chmod(0o775); workspace.chmod(0o755)
            with self.assertRaisesRegex(RetainedGradingUnsupported,'sealed.*WORKDIR'):
                sealed_workspace_root(descriptor,workspace)
            workspace.chmod(0o775)
            with self.assertRaisesRegex(RetainedGradingUnsupported,'sealed.*WORKDIR'):
                sealed_workspace_root(dict(descriptor,pregrade_candidate=str(workspace)),workspace)
            self.assertEqual(root.stat().st_mode & 0o7777,0o700)
            seal.write_text(seal.read_text()+' ')
            with self.assertRaises(RetainedGradingUnsupported):
                sealed_workspace_root(descriptor,workspace)

    def test_original_shell_copy_preserves_actual_final_mode_and_group_before_grader(self):
        import json
        from unittest.mock import patch
        from workspace_metadata import root_metadata
        sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'tasks'))
        import run_verifier, materialize
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);root.chmod(0o700)
            workspace=root/'work';workspace.mkdir();workspace.chmod(0o775)
            alternate_gid=next((gid for gid in os.getgroups() if gid!=os.getgid()),os.getgid())
            os.chown(workspace,os.getuid(),alternate_gid)
            private=root/'private';private.mkdir();(private/'test.sh').write_text('original fixture')
            metadata=dict(identity='frontier-swe:fixture',private_verifier_dir=str(private),
                verifier_tree_sha256=materialize.tree_fingerprint(private),original_verifier_entry_sha256=materialize.hash_file(private/'test.sh'),
                declared_workdir='/app',declared_resources=dict(cpus=1,memory_mb=128),verifier_timeout_sec=60,
                scoring_contract=dict(kind='harbor_single_shell',adapter_status='supported_shape'))
            manifest=root/'manifest.json';manifest.write_text(json.dumps(metadata));output=root/'output';output.mkdir(mode=0o700)
            checked=run_verifier.checked
            def boundary(argv,**kwargs):
                if argv[0]=='cp':
                    import shutil
                    shutil.copytree(argv[2],argv[3],dirs_exist_ok=True)
                    return ''
                if argv[1:3]==['image','inspect']:return json.dumps([dict(Id='original',Config={})])
                return ''
            with patch.object(run_verifier,'checked',side_effect=boundary), patch.object(run_verifier.subprocess,'Popen',side_effect=RuntimeError('stop before original fixture')):
                result=run_verifier.verify(manifest,workspace,'original','none',output)
            actual=root_metadata(workspace)
            self.assertEqual(root_metadata(Path(result['run_dir'])/'verifier-workspace'),actual)
            self.assertEqual(actual,dict(uid=os.getuid(),gid=alternate_gid,mode=0o775))
            self.assertEqual(output.stat().st_mode & 0o7777,0o700)
            self.assertEqual(root.stat().st_mode & 0o7777,0o700)
