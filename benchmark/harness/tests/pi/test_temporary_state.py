"""Temporary profile provenance and required-payload contracts."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from temporary_state import prepare_spec, sandbox, require_profile, scorer_options

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'benchmark/harness/trace/tests'))
from temporary_seed_fixture import with_empty_tmp


class TemporaryProfileTests(unittest.TestCase):
    def test_install_directory_layout_requires_original_execution_authority_and_binds_scorer(self):
        from temporary_state import helpers
        import io, os, tarfile
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary); spec, receipt_path = self.spec_and_receipt(output)
            spec['task_state_profile'] = dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state',
                install_roots=dict(schema_version=1, paths=['/usr/local/bin']))
            with self.assertRaisesRegex(ValueError, 'execution_contract'):
                sandbox(spec)
            spec['identity'] = 'public-suite:original-task'
            source = dict(source_artifact_sha256='c' * 64, instruction_sha256='d' * 64,
                          definition_checksums={'environment/Dockerfile': 'e' * 64})
            spec['execution_contract'] = dict(identity=spec['identity'], source=source,
                contract_sha256='f' * 64, image=dict(id=spec['temporary_state_profile']['base_image_id']))
            # Only the previously-tested original source/permission boundary is
            # doubled; namespace binding, seed, receipt and scorer paths are real.
            with patch('task_preparation.execution_policy', return_value={}):
                from temporary_state import common_filesystem
                spec=common_filesystem(spec)
                declared = sandbox(spec)
                self.assertEqual(declared['task_state_source'], dict(identity=spec['identity'],
                    base_image_id=spec['temporary_state_profile']['base_image_id'],
                    execution_contract_sha256='f' * 64, source=source))
                module = helpers(ROOT)
                state = module.plan_task_state(declared, dict(User='', Env=['HOME=/root', 'PATH=/usr/local/bin:/usr/bin']),
                    'root:x:0:0::/root:/bin/sh\n', '')
                archives = {}
                for row in state['roots']:
                    payload = io.BytesIO()
                    with tarfile.open(fileobj=payload, mode='w') as archive:
                        member = tarfile.TarInfo(Path(row['path']).name); member.type = tarfile.DIRTYPE
                        member.uid, member.gid, member.mode = os.getuid(), os.getgid(), 0o755; archive.addfile(member)
                    archives[row['path']] = payload.getvalue()
                state = module.seal_task_seed(state, with_empty_tmp(state, archives), output / 'task-state.tar')
                spec['task_state'] = state
                receipt = json.loads(receipt_path.read_text()); receipt.update(sandbox=sandbox(spec), task_state=state,
                    scoring_image_id=spec['temporary_state_profile']['base_image_id'])
                declaration=dict(schema_version=1,source_image_id=spec['temporary_state_profile']['base_image_id'],
                    source_executable='/usr/bin/python3.13',sha256='a'*64,flags=['-S','-B'])
                receipt['control_python']=dict(declaration=declaration,origin='immutable-image',
                    artifact=dict(path='/usr/bin/python3.13',sha256='a'*64,bytes=1,mode=0o755))
                receipt_path.write_text(json.dumps(receipt)); spec['temporary_image_receipt']['sha256'] = hashlib.sha256(receipt_path.read_bytes()).hexdigest()
                prepared = prepare_spec(ROOT, spec, output / 'unused')
                self.assertEqual(prepared['required_persistent_paths'], ['.agentsfs-tmp'])
                explicit = prepare_spec(ROOT, dict(spec, required_persistent_paths=['.agentsfs-state/install-0', 'explicit-state']), output / 'unused')
                self.assertEqual(explicit['required_persistent_paths'], ['.agentsfs-state/install-0', '.agentsfs-tmp', 'explicit-state'])
                with self.assertRaisesRegex(ValueError, 'cannot overlap'):
                    prepare_spec(ROOT, dict(spec, required_persistent_paths=['explicit-state'], approved_regenerable_paths=['explicit-state/file']), output / 'unused')
                options = scorer_options(prepared)
                self.assertEqual(options['public_layout']['task_state']['roots'][-1],
                                 dict(path='/usr/local', relative='.agentsfs-state/install-0'))
                self.assertNotIn('PATH', options['public_environment'])
                for omitted in ('.agentsfs-state', '.agentsfs-state/install-0', '.agentsfs-state/install-0/tool'):
                    with self.subTest(omitted=omitted), self.assertRaisesRegex(ValueError, 'cannot overlap'):
                        prepare_spec(ROOT, dict(spec, approved_regenerable_paths=[omitted]), output / 'unused')
                prepared['execution_contract']['source']['instruction_sha256'] = '0' * 64
                with self.assertRaisesRegex(ValueError, 'scorer PATH differs'):
                    scorer_options(prepared)

    def test_home_environment_seed_and_scorer_share_one_receipt_without_home_pin(self):
        from temporary_state import helpers
        import io, os, tarfile
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary); spec, receipt_path = self.spec_and_receipt(output)
            spec['task_state_profile'] = dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state')
            module = helpers(ROOT)
            state = module.plan_task_state(sandbox(spec), {'User': '', 'Env': ['HOME=/root', 'CARGO_HOME=/root/.cargo']},
                'root:x:0:0::/root:/bin/sh\n', '')
            payload = io.BytesIO()
            with tarfile.open(fileobj=payload, mode='w') as archive:
                member = tarfile.TarInfo('root'); member.type = tarfile.DIRTYPE
                member.uid, member.gid, member.mode = os.getuid(), os.getgid(), 0o700; archive.addfile(member)
            state = module.seal_task_seed(state, with_empty_tmp(state, {'/root': payload.getvalue()}), output / 'task-state.tar')
            spec['task_state'] = state
            receipt = json.loads(receipt_path.read_text()); receipt.update(sandbox=sandbox(spec), task_state=state)
            receipt_path.write_text(json.dumps(receipt)); spec['temporary_image_receipt']['sha256'] = hashlib.sha256(receipt_path.read_bytes()).hexdigest()
            prepared = prepare_spec(ROOT, spec, output / 'unused')
            self.assertEqual(prepared['required_persistent_paths'], ['.agentsfs-tmp'])
            options = scorer_options(prepared)
            self.assertEqual(options['public_environment']['HOME'], '/root')
            self.assertEqual(options['public_environment']['CARGO_HOME'], '/root/.cargo')
            self.assertEqual(options['public_layout']['base_image_id'], spec['temporary_state_profile']['base_image_id'])
            self.assertEqual(options['public_layout']['preparation_receipt'], prepared['temporary_image_receipt'])
            self.assertEqual(options['public_layout']['task_state']['roots'], [dict(path='/root', relative='.agentsfs-state/home')])
            with self.assertRaisesRegex(ValueError, 'HOME/cache'):
                scorer_options(dict(prepared, environment=dict(prepared['environment'], HOME='/host/home')))

    def test_real_tasks_cannot_silently_use_the_fixture_ephemeral_profile(self):
        for spec in ({}, dict(filesystem_profile="fixture-tmpfs-v1", model=dict(allowAnonymous=True))):
            with self.assertRaisesRegex(ValueError, "requires explicit"):
                require_profile(spec)
        require_profile(dict(filesystem_profile="fixture-tmpfs-v1", model=dict(fixture=True)))
        require_profile(dict(temporary_state_profile={}))  # Full shape checked by original helper next.
    def spec_and_receipt(self, output):
        base, image = "sha256:" + "a" * 64, "sha256:" + "b" * 64
        spec = dict(image=image, workdir="/original/task", temporary_state_profile=dict(
            id="workspace-temp-alias-v1", backing_root=".agentsfs-tmp", base_image_id=base))
        receipt = dict(derived_image_id=image, sandbox=sandbox(spec), base_execution_contract_preserved=True,
                       rootfs_provenance=dict(complete_base_prefix_verified=True))
        path = output / "profile.json"
        path.write_text(json.dumps(receipt))
        spec["temporary_image_receipt"] = dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        return spec, path

    def test_exact_profile_receipt_adds_required_payload_without_changing_scoring_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            spec, path = self.spec_and_receipt(output)
            prepared = prepare_spec(ROOT, spec, output / "unused")
            self.assertEqual(prepared["required_persistent_paths"], [".agentsfs-tmp"])
            self.assertEqual(prepared["verifier_image"], spec["temporary_state_profile"]["base_image_id"])
            self.assertNotIn("required_persistent_paths", spec)
            with self.assertRaisesRegex(ValueError, "official scorer"):
                prepare_spec(ROOT, dict(spec, verifier_image=spec["image"]), output / "unused")

    def test_temp_payload_cannot_overlap_approved_omissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            spec, _ = self.spec_and_receipt(output)
            spec["approved_regenerable_paths"] = [".agentsfs-tmp/tmp"]
            with self.assertRaisesRegex(ValueError, "cannot overlap"):
                prepare_spec(ROOT, spec, output / "unused")

    def test_missing_derived_image_requires_explicit_setup_before_trial(self):
        spec = dict(image="sha256:" + "a" * 64, workdir="/app", temporary_state_profile=dict(
            id="workspace-temp-alias-v1", backing_root=".agentsfs-tmp", base_image_id="sha256:" + "a" * 64))
        with self.assertRaisesRegex(RuntimeError, "explicit --setup"):
            prepare_spec(ROOT, spec, Path("/unused"))


if __name__ == "__main__":
    unittest.main()
