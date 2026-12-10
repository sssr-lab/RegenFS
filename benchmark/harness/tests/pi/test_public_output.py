"""Bounded public observer output remains bounded and owns child cleanup."""
from pathlib import Path
import hashlib
import json
import copy
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from verification import bounded_command_output
from auditing import build_public_evidence, environment_plan
from auditing import core
from auditing.evidence import canonical_bytes, entries_only
from temporary_state import sandbox
import importlib.util
_common = importlib.util.spec_from_file_location('baseline_common_oracle', Path(__file__).resolve().parents[4] / 'baseline/harness/common.py')
_module = importlib.util.module_from_spec(_common); _common.loader.exec_module(_module)
workspace_oracle = _module.oracle


class PublicOutputTests(unittest.TestCase):
    def test_managed_runtime_cache_cannot_displace_project_results_or_classify_whole_project_as_home(self):
        for project_home in (False, True):
            with self.subTest(project_home=project_home), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                workspace = root/'workspace'
                workspace.mkdir()
                home_root = '.cache' if project_home else '.agentsfs-state/home'
                files = {'required-output': 'complete project result\n', 'continuation-proof': 'new tool succeeded\n',
                         '.agentsfs-project/actual-result': 'ordinary project directory\n'}
                files.update({f'.agentsfs-tmp/tmp/jiti/{index:02d}.mjs': 'runtime cache\n' for index in range(30)})
                files.update({f'{home_root}/cache/{index:02d}.json': '{"cache":true}\n' for index in range(30)})
                for name, content in files.items():
                    target = workspace/name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content)
                task_state = dict(roots=[] if project_home else [dict(path='/root', relative=home_root)],
                    managed_paths={'/app': '.', '/app/.cache': '.cache'} if project_home else {'/root': home_root},
                    environment=dict(API_KEY='fixture-layout-secret'), seed=dict(archive='/host/private/seed'))
                spec = dict(workdir='/app', image='sha256:'+'a'*64,
                    temporary_state_profile=dict(id='workspace-temp-alias-v1', backing_root='.agentsfs-tmp', base_image_id='sha256:'+'b'*64),
                    task_state_profile=dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state'), task_state=task_state,
                    environment=dict(API_KEY='fixture-layout-secret'))
                policy = dict(model=dict(key_env='AGENT_KEY'), max_total_output_tokens=100,
                    goal_capture=dict(enabled=True, max_rounds=2, auditor=dict(key_env='AUDIT_KEY', base_url_env='AUDIT_URL', max_output_tokens=20)))
                environment = environment_plan({'AGENT_KEY':'fixture-layout-secret'}, policy)
                evidence = build_public_evidence(root/'evidence', instruction='Original task', task_identity='project',
                    source_oracle={'entries':{}}, current_oracle=workspace_oracle(workspace), workspace=workspace, records=[],
                    round_record=dict(round_id='one',agent_exit_code=0,timed_out=False,started_monotonic_ns=0,completed_monotonic_ns=1),
                    environment=environment, task_layout=sandbox(spec))
                for name in ('required-output', 'continuation-proof', '.agentsfs-project/actual-result'):
                    self.assertEqual(evidence['changed_file_contents'][name]['text'], files[name])
                    self.assertEqual(evidence['evidence_roles']['file_excerpts'][name], 'application_workspace')
                self.assertEqual(evidence['evidence_roles']['temporary_backing_roots'], ['.agentsfs-tmp'])
                self.assertIn('required_temporary_workspace', evidence['evidence_roles']['file_excerpts'].values())
                self.assertIn('managed_home_cache_workspace', evidence['evidence_roles']['file_excerpts'].values())
                self.assertEqual(evidence['workspace_change_coverage']['total_changed_paths'], len(workspace_oracle(workspace)['entries']))
                self.assertEqual(evidence['changed_file_content_coverage']['total_changed_files'], 63)
                self.assertLessEqual(len(evidence['changed_file_contents']), 24)
                self.assertEqual(evidence['changed_file_content_coverage']['omitted_count'], 63-len(evidence['changed_file_contents']))
                self.assertEqual(evidence['source_integrity']['complete_current_oracle_sha256'], core.canonical_hash(entries_only(workspace_oracle(workspace))))
                exported = (root/'evidence/public-spec.json').read_text()
                self.assertNotIn('fixture-layout-secret', exported)
                self.assertNotIn('/host/private', exported)
                self.assertNotIn('environment', exported)
                self.assertLessEqual(core.evidence_wire_bytes(evidence), core.PUBLIC_EVIDENCE_WIRE_MAX_BYTES)
                for invalid in ('../escape', '/outside', 'a/../escape', 'a//cache'):
                    unsafe = sandbox(spec)
                    unsafe['task_state'] = dict(roots=[dict(path='/root', relative=invalid)])
                    with self.subTest(relative=invalid), self.assertRaisesRegex(ValueError, 'normalized guest'):
                        build_public_evidence(root/'unsafe', instruction='Original task', task_identity='project',
                            source_oracle={'entries': {}}, current_oracle=workspace_oracle(workspace), workspace=workspace,
                            records=[], round_record=dict(round_id='one', agent_exit_code=0, timed_out=False,
                                started_monotonic_ns=0, completed_monotonic_ns=1), environment=environment, task_layout=unsafe)
                    self.assertFalse((root/'unsafe').exists())


    def test_goal_evidence_excludes_independent_checker_receipts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            workspace.mkdir()
            policy = dict(model=dict(key_env="AGENT_KEY"), max_total_output_tokens=100,
                goal_capture=dict(enabled=True, max_rounds=2, auditor=dict(model="fixture", key_env="AUDIT_KEY",
                    base_url_env="AUDIT_URL", max_output_tokens=20)))
            environment = environment_plan({}, policy)
            arguments = dict(instruction="Original task", task_identity={"task": "one"},
                source_oracle={"entries": {}}, current_oracle={"entries": {}}, workspace=workspace, records=[],
                round_record=dict(round_id="pi-attempt-1", agent_exit_code=0, timed_out=False,
                    started_monotonic_ns="0", completed_monotonic_ns="1"), environment=environment)
            with self.assertRaisesRegex(TypeError, "public_validation"):
                build_public_evidence(root / "rejected", **arguments, public_validation=[])
            self.assertFalse((root / "rejected").exists())
            evidence = build_public_evidence(root / "evidence", **arguments)
            self.assertNotIn("independent_public_validation", evidence)
            self.assertNotIn("public_validation_coverage", evidence)
            self.assertNotIn("public_validation_source_sha256", evidence["source_integrity"])
            self.assertFalse((root / "evidence/recovery").exists())

    def test_real_output_overflow_stops_and_retains_only_bounded_prefix(self):
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / "observer.log"
            result = bounded_command_output([sys.executable, "-c", "import os; os.write(1,b'x'*2000000)"],
                                            log, timeout=3, maximum_bytes=65536)
            self.assertTrue(result["truncated"])
            self.assertEqual(log.stat().st_size, 65536)
            self.assertGreater(result["observed_bytes"], 65536)
            self.assertTrue(result["process_group_drain"]["drained"])

    def test_parent_exit_cannot_leave_a_writer_alive(self):
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "escaped.txt"
            child = "import time,pathlib;time.sleep(.3);pathlib.Path(" + repr(str(marker)) + ").write_text('late')"
            command = [sys.executable, "-c", "import subprocess,sys; subprocess.Popen([sys.executable,'-c'," + repr(child) + "])" ]
            result = bounded_command_output(command, Path(temporary) / "observer.log", timeout=3, maximum_bytes=65536)
            self.assertTrue(result["process_group_drain"]["residual_detected"])
            self.assertTrue(result["process_group_drain"]["drained"])
            time.sleep(.4)
            self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
