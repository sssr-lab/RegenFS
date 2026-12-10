"""Retained scorer input comes from live state, without fresh-view preparation."""
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace as N
import unittest
from unittest.mock import patch

TASKS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TASKS))
sys.path.insert(0, str(TASKS.parent / 'harness'))
from materialize import hash_file, tree_fingerprint
import original_graders
import retained_grading
import run_verifier
import scoring_contract


class RetainedScorerBranchTests(unittest.TestCase):
    def scorer_case(self, frontier, archive, invalid_layout=None):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory).resolve()
            workspace = root / 'live'; workspace.mkdir(); workspace.chmod(0o775)
            (workspace / 'answer').write_text('live answer')
            for relative in ('home/.cache', 'install/share'):
                (workspace / '.agentsfs-state' / relative).mkdir(parents=True)
            (workspace / '.agentsfs-state/home/.cache/value').write_text('live cache')
            (workspace / '.agentsfs-state/install/share/value').write_text('live installed data')
            private = root / 'private'; private.mkdir(); (private / 'test.sh').write_text('original fixture')
            public = root / 'public'; public.mkdir()
            (public / 'task.toml').write_text('[verifier]\ntimeout_sec=900\n')
            (public / 'instruction.md').write_text('original task')
            metadata = dict(identity='frontier-swe:fixture' if frontier else 'terminal-bench:fixture', private_verifier_dir=str(private), public_dir=str(public),
                original_verifier_entry_sha256=hash_file(private / 'test.sh'), verifier_tree_sha256=tree_fingerprint(private),
                declared_workdir='/app', declared_resources=dict(cpus=1, memory_mb=128), verifier_timeout_sec=900,
                definition_checksums={'task.toml':hash_file(public / 'task.toml')},
                scoring_contract=scoring_contract.discover_scoring(
                    scoring_contract.parse_task_toml((public / 'task.toml').read_text()), 'terminal-bench'))
            manifest = root / 'task.json'; manifest.write_text(json.dumps(metadata))
            effective = dict(user='root', workdir='/app', env={}, network=dict(mode='public'),
                resources=dict(cpus=1, memory_mb=128), timeout_sec=900, command=['sleep', 'infinity'])
            phase = dict(effective=effective, stages=[])
            contract = dict(contract_sha256='bound', image=dict(config={}),
                phases=dict(agent=dict(effective=effective), scorer=phase))
            owner = dict(transport='docker', container_name='actual-retained')
            binding = dict(task_identity=metadata['identity'], task_manifest_path=str(manifest),
                task_manifest_sha256=hash_file(manifest), environment_incarnation=owner)
            proof = dict(qualified=True)
            retained_grading.seal_candidate(workspace, root / 'seal', identity=binding,
                drain=proof, publication=proof, channels=proof, archive_candidate=archive)
            seal = root / 'seal/seal.json'
            storage = root / 'storage.json'; storage.write_text('{}')
            descriptor = dict(schema_version=1, terminal_seal=proof, identity=owner, binding=binding,
                phase_contract_sha256='bound', pregrade_seal_path=str(seal), pregrade_seal_sha256=hash_file(seal),
                measurement_storage=dict(path=str(storage), sha256=hash_file(storage)))
            if archive:
                descriptor['pregrade_candidate'] = str(root / 'seal/candidate')
                (root / 'seal/candidate/answer').write_text('archived answer')
            else:
                self.assertFalse((root / 'seal/candidate').exists())
            # These are actual retained mappings, not exports a fresh scorer
            # should inspect. Deliberately absent export paths catch that branch.
            layout = dict(base_image_id='original', task_state=dict(workdir='/app', environment={},
                temporary_aliases={}, roots=[dict(path='/root', relative='.agentsfs-state/not-exported-home'),
                    dict(path='/usr/local', relative='.agentsfs-state/not-exported-install')]))
            if invalid_layout == 'image':
                layout['base_image_id'] = 'different-image'
            elif invalid_layout == 'workdir':
                layout['task_state']['workdir'] = '/different-workdir'
            transfers = []; commands = []; prepared = []
            def copy(handle, source, target, *, upload, **kwargs):
                self.assertIs(handle, descriptor)
                transfers.append((str(source), str(target), upload))
                if upload:
                    self.assertEqual(Path(source, 'test.sh').read_text(), 'original fixture')
                else:
                    self.assertEqual(source, '/logs/verifier/.')
                    (Path(target) / 'reward.txt').write_text('0')
            def execute(handle, command, **kwargs):
                self.assertIs(handle, descriptor); commands.append(command)
                self.assertEqual(kwargs['cwd'], '/app'); self.assertEqual(kwargs['user'], 'root')
                self.assertEqual((workspace / 'answer').read_text(), 'live answer')
                self.assertEqual((workspace / '.agentsfs-state/home/.cache/value').read_text(), 'live cache')
                self.assertEqual((workspace / '.agentsfs-state/install/share/value').read_text(), 'live installed data')
                return subprocess.CompletedProcess([], 0, b'live retained output', b'')
            transport = N(validate_descriptor=lambda *a, **k:None,
                require_phase_mapping=retained_grading.require_phase_mapping,
                prepare_private_roots=lambda *a, **k:prepared.append(True), private_exec=execute, private_copy=copy)
            def checked(argv, **kwargs):
                if argv[1:3] == ['image', 'inspect']:
                    return json.dumps([dict(Id='original', Config={})])
                self.fail('retained scorer attempted copy or fresh Docker operation: ' + repr(argv))
            stack.enter_context(patch.object(run_verifier, 'checked', side_effect=checked))
            stack.enter_context(patch.object(original_graders, 'retained_module', return_value=transport))
            stack.enter_context(patch.object(original_graders, 'scorer_policy', return_value=phase))
            stack.enter_context(patch.object(scoring_contract, 'validate_public_execution_source'))
            stack.enter_context(patch.object(run_verifier.verifier_bootstrap, 'resolve', return_value=None))
            stack.enter_context(patch.object(run_verifier.uuid, 'uuid4', side_effect=AssertionError('fresh scorer identity')))
            observer = N(docker_options=lambda *a:self.fail('fresh Docker options'))
            def invoke():
                return run_verifier.verify(manifest, workspace, 'original', 'bridge', root / 'out',
                execution_contract=contract, public_layout=layout, resource_observer=observer,
                retained_environment=descriptor)
            if invalid_layout:
                with self.assertRaisesRegex(ValueError, 'image/workdir'):
                    invoke()
                self.assertEqual(commands, []); self.assertEqual(transfers, []); self.assertEqual(prepared, [])
                return
            result = invoke()
            if frontier:
                self.assertTrue(result['qualified'], result)
            else:
                self.assertEqual(result['status'], 'failed', result)
                self.assertIsNone(result['argv'])
                self.assertIn('retained', result['public_task_layout']['export_views'])
            self.assertEqual(result['reward'], 0)
            self.assertEqual(result['verifier_workspace'], str(workspace))
            self.assertEqual(result['workspace_metadata']['mode'], 0o775)
            self.assertTrue(result['retained_owner_cleanup_required'])
            self.assertEqual(commands, ['/bin/bash /tests/test.sh'])
            self.assertEqual(prepared, [True]); self.assertEqual(len(transfers), 2)
            self.assertEqual([row[2] for row in transfers], [True, False])
            self.assertFalse((Path(result['run_dir']) / 'verifier-workspace').exists())

    def test_single_shell_and_frontier_score_live_state_with_or_without_an_archive(self):
        # Without an archive no fresh view is prepared (Frontier keeps its task paths and
        # private transport); with a differing archive the live state is still what is scored.
        for frontier in (False, True):
            for archive in (False, True):
                with self.subTest(frontier=frontier, archive=archive):
                    self.scorer_case(frontier=frontier, archive=archive)

    def test_retained_single_shell_and_frontier_still_reject_changed_layout_identity(self):
        for frontier in (False, True):
            for field in ('image', 'workdir'):
                with self.subTest(frontier=frontier, field=field):
                    self.scorer_case(frontier=frontier, archive=False, invalid_layout=field)


if __name__ == '__main__':
    unittest.main()
