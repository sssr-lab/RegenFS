"""Common Pi task/monitor contracts; no native qualification is simulated."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from types import SimpleNamespace
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from events import atomic_json
from monitor import MonitorState
from task_preparation import exclude_expected_outputs, memory_bytes
from transport import Relay
from methods.container_worker import ContainerWorker
from events import EventLog
from audited_runner import policy_specification, validate_task
from goal import Budget
from fixtures.sdk_acceptance import run_owned_suite
from fixtures.common_acceptance import (credential_boundary, audit_evidence_receipt, verifier_acceptance, CONTROLS,
    FEEDBACK, REBUTTAL, MISTAKEN_FEEDBACK, REBUTTAL_ONLY, feedback_request_receipt)


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        # These tests isolate resolution/identity from original task/image loading;
        # ExecutionPolicyTests below exercise the real original-source validator.
        probe = patch('task_preparation.execution_policy', return_value=dict(timeout_sec=7200, execution_contract_sha256='a'*64))
        probe.start(); self.addCleanup(probe.stop)

    def spec(self, phase="formal"):
        return dict(execution_contract={'contract_sha256':'a'*64},
            budget_configuration={key:dict(value=value,source='research_condition') for key,value in
                (('max_requests',500),('max_output_tokens',1000000),('wall_seconds',7200))},
            model=dict(provider="deepseek", id="deepseek-flash", maxTokens=8000),
            max_model_requests=500, max_total_output_tokens=1000000, wall_seconds=7200,
            task_manifest="/owned/original/task.json", goal_capture=dict(enabled=True, max_rounds=3,
                auditor=dict(model="deepseek-flash", max_output_tokens=4000)),
            evaluation=dict(schema_version=1, phase=phase, purpose="timing",
                campaign_id="example", block_id="task-1", repeat=1, order_seed=41,
                model_release="DeepSeek-V4.1-Flash-1017"))

    def test_formal_identity_is_explicit_and_rejects_development_execution(self):
        from evaluation import validate_evaluation
        self.assertEqual(validate_evaluation({}, command="run", level="unit"), {})
        spec = self.spec()
        self.assertEqual(validate_evaluation(spec, command="experiment", level="unit"), spec["evaluation"])
        invalid = [dict(model=dict(spec["model"], fixture=True)),
            dict(model=dict(spec["model"], provider="recorded")),
            dict(official_score_policy="skip-bounded-pilot-v1"), dict(wall_seconds=None)]
        for override in invalid:
            with self.subTest(override=override), self.assertRaises(ValueError):
                validate_evaluation(dict(spec, **override), command="run", level="unit")
        for metadata in (dict(spec["evaluation"], typo=True), dict(spec["evaluation"], repeat=True),
                         dict(spec["evaluation"], phase="pilot"), dict(spec["evaluation"], schema_version=2)):
            with self.subTest(metadata=metadata), self.assertRaises(ValueError):
                validate_evaluation(dict(spec, evaluation=metadata), command="run", level="unit")
        with self.assertRaises(ValueError):
            validate_evaluation(spec, command="test", level="live")

    def test_live_run_and_experiment_share_run_spec_resolution(self):
        import cli
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            for command in ("test", "run", "experiment"):
                spec=self.spec("readiness" if command == "test" else "formal")
                if command == "test": spec["max_turns"]=2
                output=root/(command+"-output")
                args=[command, "--level", "live"] if command == "test" else [command]
                if command in ("run","experiment"):
                    from evaluation import materialize_plan
                    protocol=dict(evaluation=spec.pop("evaluation"))
                    plan=materialize_plan([dict(template="task",system="nocp",arm=None)],{"task":spec},protocol,root/(command+"-plan"))
                    path=Path(plan["trials"][0]["spec"])
                    spec=json.loads(path.read_text())
                else:
                    path=root/(command+".json"); atomic_json(path,spec)
                if command == "experiment":
                    args += ["--plan",str(root/(command+"-plan")/"plan.json")]
                else: args += ["--spec",str(path),"--output",str(output)]
                with patch.object(cli,"runtime",return_value={}), \
                        patch("temporary_state.prepare_spec",side_effect=lambda root,value,*a,**kw:value), \
                        patch("runner.run_trial",return_value=dict(acceptance="verified", runtime_cleanup=dict(state="confirmed"))) as trial, \
                        contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.main(args),0)
                resolved=trial.call_args.args[1]; budget=trial.call_args.args[4]
                self.assertEqual(resolved["evaluation"]["phase"],spec["evaluation"]["phase"])
                self.assertEqual(budget.max_turns,2 if command == "test" else None)
                if command == "experiment":
                    self.assertEqual(resolved["evaluation"]["trial_index"],0)
                    self.assertEqual(len(resolved["evaluation"]["plan_sha256"]),64)

    def test_whole_plan_rejects_bad_later_limits_and_goal_policy_before_any_preparation(self):
        import cli
        for bad in (dict(max_turns=0),dict(max_tools=False),dict(max_attempts=0),
                    dict(goal_capture=dict(enabled=True,max_rounds=0)),dict(max_total_output_tokens=0)):
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary)
                first=self.spec("readiness");second=dict(self.spec("readiness"),**bad)
                atomic_json(root/"one.json",first);atomic_json(root/"two.json",second)
                atomic_json(root/"plan.json",dict(trials=[dict(spec=str(root/(name+".json")),output=str(root/(name+"-out"))) for name in ("one","two")]))
                with patch.object(cli,"runtime",return_value={}) as runtime, patch("temporary_state.prepare_spec") as prepare, \
                        patch("runner.run_trial",return_value=dict(acceptance="verified")) as trial, self.assertRaises(ValueError):
                    cli.main(["experiment","--plan",str(root/"plan.json")])
                runtime.assert_not_called();prepare.assert_not_called();trial.assert_not_called()

    def test_frozen_formal_plan_rejects_content_tampering_and_global_overrides(self):
        import cli
        from evaluation import materialize_plan,plan_trials
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);spec=self.spec();protocol=dict(evaluation=spec.pop("evaluation"))
            plan=materialize_plan([dict(template="task",system="nocp",arm=None)],{"task":spec},protocol,root/"frozen")
            path=Path(plan["trials"][0]["spec"]);original=json.loads(path.read_text())
            first=plan_trials(root/"frozen/plan.json")
            self.assertEqual(first[0][0]["evaluation"],plan_trials(root/"frozen/plan.json")[0][0]["evaluation"])
            for argv in (["run","--wall-seconds","1"],["run","--arm","opt"]):
                with self.subTest(argv=argv),patch("temporary_state.prepare_spec") as prepare,patch("runner.run_trial") as trial,self.assertRaises(ValueError):
                    cli.run_spec(cli.parser().parse_args(argv),{},json.loads(path.read_text()),root/"run-output")
                prepare.assert_not_called();trial.assert_not_called()

            for override in (dict(wall_seconds=1),dict(model=dict(original["model"],maxTokens=1)),dict(system="contextfs"),dict(task_manifest="other-source.json")):
                with self.subTest(override=override):
                    atomic_json(path,dict(original,**override))
                    with self.assertRaises(ValueError): plan_trials(root/"frozen/plan.json")
            atomic_json(path,original)
            for flags in (["--wall-seconds","1"],["--max-requests","1"],["--system","contextfs"],["--arm","opt"]):
                with self.subTest(flags=flags), patch.object(cli,"runtime",return_value={}) as runtime, \
                        patch("temporary_state.prepare_spec") as prepare, patch("runner.run_trial") as trial, self.assertRaises(ValueError):
                    cli.main(["experiment","--plan",str(root/"frozen/plan.json"),*flags])
                runtime.assert_not_called();prepare.assert_not_called();trial.assert_not_called()

    def test_preflight_accepts_distinct_agent_api_key_alias_after_normalization(self):
        import cli
        from auditing.core import goal_policy
        spec=self.spec("readiness")
        spec["model"]["apiKeyEnv"]="CUSTOM_AGENT_KEY"
        spec["goal_capture"]["auditor"]["key_env"]="OPENAI_API_KEY"
        normalized,_,_=policy_specification(spec,Budget())
        self.assertIsNotNone(goal_policy(normalized))
        resolved,limits=cli.resolve_spec(cli.parser().parse_args(["experiment"]),spec)
        self.assertEqual(resolved["model"]["apiKeyEnv"],"CUSTOM_AGENT_KEY")
        self.assertEqual(limits["max_requests"],500)

    def test_disabled_or_missing_goal_does_not_require_audited_output_normalization(self):
        import cli
        for spec in ({},dict(goal_capture=dict(enabled=False))):
            with self.subTest(spec=spec),patch("audited_runner.policy_specification") as normalize:
                _,limits=cli.resolve_spec(cli.parser().parse_args(["experiment"]),spec)
            normalize.assert_not_called()
            self.assertEqual(limits["max_requests"],100)

    def test_shared_agent_api_key_alias_in_later_row_fails_before_any_preparation(self):
        import cli
        from auditing.core import goal_policy
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);bad=self.spec("readiness")
            bad["model"]["apiKeyEnv"]="SAME_AGENT_VERIFIER_KEY"
            bad["goal_capture"]["auditor"]["key_env"]="SAME_AGENT_VERIFIER_KEY"
            normalized,_,_=policy_specification(bad,Budget())
            with self.assertRaisesRegex(ValueError,"separate endpoint/key"):
                goal_policy(normalized)
            atomic_json(root/"one.json",self.spec("readiness"));atomic_json(root/"two.json",bad)
            atomic_json(root/"plan.json",dict(trials=[dict(spec=str(root/(name+".json")),output=str(root/(name+"-out"))) for name in ("one","two")]))
            with patch.object(cli,"runtime",return_value={}) as runtime,patch.object(cli,"setup_systems") as setup, \
                    patch("temporary_state.prepare_spec",side_effect=lambda root,value,*a,**kw:value) as prepare, \
                    patch("runner.run_trial",return_value=dict(acceptance="verified")) as trial, self.assertRaisesRegex(ValueError,"separate endpoint/key"):
                cli.main(["experiment","--setup","--plan",str(root/"plan.json")])
            runtime.assert_not_called();setup.assert_not_called();prepare.assert_not_called();trial.assert_not_called()

    def test_plan_rejects_invalid_global_budget_and_unfrozen_formal_before_runtime(self):
        import cli
        for phase, flags in (("readiness",["--max-tools","0"]),("formal",[])):
            with self.subTest(phase=phase),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);atomic_json(root/"spec.json",self.spec(phase))
                atomic_json(root/"plan.json",dict(trials=[dict(spec=str(root/"spec.json"),output=str(root/"out"))]))
                with patch.object(cli,"runtime",return_value={}) as runtime,patch("temporary_state.prepare_spec") as prepare,patch("runner.run_trial") as trial,self.assertRaises(ValueError):
                    cli.main(["experiment","--plan",str(root/"plan.json"),*flags])
                runtime.assert_not_called();prepare.assert_not_called();trial.assert_not_called()

    def test_plan_captures_effective_limits_and_files_once_before_execution(self):
        import cli
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            for name in ("one","two"): atomic_json(root/(name+".json"),self.spec("readiness"))
            atomic_json(root/"plan.json",dict(trials=[dict(spec=str(root/(name+".json")),output=str(root/(name+"-out"))) for name in ("one","two")]))
            seen=[]
            def execute(_root,spec,_runtime,output,budget,*,logging_command):
                self.assertEqual(logging_command,"experiment")
                seen.append((spec,budget.max_requests))
                if len(seen)==1: atomic_json(root/"two.json",dict(max_turns=0))
                return dict(acceptance="verified", runtime_cleanup=dict(state="confirmed"))
            with patch.object(cli,"runtime",return_value={}), \
                    patch("temporary_state.prepare_spec",side_effect=lambda root,value,*a,**kw:value), \
                    patch("runner.run_trial",side_effect=execute),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["experiment","--plan",str(root/"plan.json"),"--max-requests","7"]),0)
            self.assertEqual([limit for _,limit in seen],[7,7])
            self.assertEqual(seen[1][0]["model"]["id"],"deepseek-flash")
            self.assertNotEqual(seen[0][0]["evaluation"]["plan_sha256"],None)

    def test_formal_undeclared_caps_fail_before_preparation(self):
        import cli
        for field, flags in (("wall_seconds", []), ("max_model_requests", []), ("max_total_output_tokens", [])):
            spec=self.spec()
            if field:
                key={'max_model_requests':'max_requests','max_total_output_tokens':'max_output_tokens'}.get(field,field)
                spec['budget_configuration'][key]['source']='default' 
            args=cli.parser().parse_args(["run",*flags])
            with patch("temporary_state.prepare_spec") as prepare, patch("runner.run_trial") as trial, self.assertRaises(ValueError):
                cli.run_spec(args,{},spec,Path("unused-formal-output"))
            prepare.assert_not_called(); trial.assert_not_called()

    def test_materialized_plan_has_resolved_specs_and_no_ignored_row_overrides(self):
        from evaluation import materialize_plan
        spec=self.spec()
        protocol=dict(evaluation=spec.pop("evaluation"))
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary)/"plan"
            plan=materialize_plan([dict(template="task", system="nocp", arm=None)], {"task":spec}, protocol,output)
            self.assertEqual(set(plan),{"trials"})
            self.assertEqual(set(plan["trials"][0]),{"spec","output","spec_sha256"})
            resolved=json.loads(Path(plan["trials"][0]["spec"]).read_text())
            self.assertEqual(resolved["system"],"nocp")
            self.assertEqual(resolved["wall_seconds"],7200)
            self.assertIsNone(resolved["max_attempts"])
            self.assertEqual(resolved["budget_configuration"]["max_turns"],dict(value=None,source="not_limited"))
            self.assertEqual(resolved["evaluation"]["trial_index"],0)
            self.assertFalse(Path(plan["trials"][0]["output"]).exists())
        import cli
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); path=root/"spec.json"; atomic_json(path,self.spec())
            for override in (dict(system="crab"),dict(arm="opt"),dict(max_turns=1),dict(budget={})):
                plan=root/"bad.json"; atomic_json(plan,dict(trials=[dict(spec=str(path),output=str(root/"out"),**override)]))
                with patch.object(cli,"runtime",return_value={}), patch("runner.run_trial") as trial, self.assertRaises(ValueError):
                    cli.main(["experiment","--plan",str(plan)])
                trial.assert_not_called()


class CommonTaskTests(unittest.TestCase):
    def test_feedback_handoff_requires_latest_user_prompt_not_old_history(self):
        instruction = "Full original instruction\n"
        old = dict(role="user", content=instruction + FEEDBACK)
        request = dict(messages=[old, dict(role="assistant", content=FEEDBACK),
                                 dict(role="user", content="Continue without the original contract")])
        self.assertFalse(feedback_request_receipt(request, instruction, FEEDBACK)["qualified"])
        request["messages"][-1]["content"] = [dict(type="text", text=instruction + FEEDBACK)]
        self.assertTrue(feedback_request_receipt(request, instruction, FEEDBACK)["qualified"])

    def test_verifier_matrix_declares_serial_owned_case_directories(self):
        """Dispatch wiring only; target cases separately prove actual Pi execution."""
        cases = []
        def run_case(root, runtime, output, config, profile):
            cases.append((output.name, config, profile))
            return dict(status="passed")
        with tempfile.TemporaryDirectory() as temporary, patch("fixtures.common_acceptance.acceptance", side_effect=run_case):
            result = verifier_acceptance(Path(temporary), dict(artifact_id="fixture", manifest_sha256="fixture-hash"),
                Path(temporary) / "controls", dict(image="immutable-fixture"), "linux-criu")
        self.assertEqual(result["status"], "passed")
        self.assertEqual([case[0] for case in cases], list(CONTROLS))
        self.assertTrue(all(case[1]["verifier_control"] == case[0] and
                            case[2] == "linux-criu" for case in cases))

    def test_fixture_auditor_requires_actual_public_artifact_and_tool_evidence(self):
        import copy
        import hashlib
        instruction, identity = "Original exact task\n", {"task_id": "public"}
        for index, content in enumerate(("wrong\n", "correct\n")):
            evidence = dict(goal=instruction, task_identity=identity,
                latestAssistantText=REBUTTAL if index else "First final response.",
                previous_verdict=dict(achieved=False, feedback=FEEDBACK) if index else None,
                changed_file_contents={"answer.txt": dict(text=content, truncated=False)},
                workspace_changes={"answer.txt": dict(after=dict(type="file", sha256=hashlib.sha256(content.encode()).hexdigest()))},
                source_integrity=dict(instruction_sha256=hashlib.sha256(instruction.encode()).hexdigest()),
                native_transcript=[dict(event_type="tool_end", tool="write", arguments=dict(path="answer.txt", content=content),
                                        result=dict(isError=False), error=None)])
            self.assertEqual(audit_evidence_receipt(evidence, instruction, identity, index)["achieved"], bool(index))
            for key in ("changed_file_contents", "workspace_changes", "source_integrity", "native_transcript", *(("latestAssistantText", "previous_verdict") if index else ())):
                incomplete = copy.deepcopy(evidence)
                incomplete[key] = {} if key != "native_transcript" else []
                with self.assertRaises(ValueError):
                    audit_evidence_receipt(incomplete, instruction, identity, index)

    def test_task_credential_boundary_is_unverified_without_actual_successful_tool_end(self):
        self.assertFalse(credential_boundary([], "check") ["qualified"])
        rows = [dict(type="event", event="sdk", monotonicNs="1", native=dict(type="tool_execution_start",
                    toolCallId="tool", toolName="bash", args=dict(command="check"))),
                dict(type="event", event="sdk", monotonicNs="2", native=dict(type="tool_execution_end",
                    toolCallId="tool", toolName="bash", result=dict(structuredContent=dict(exit_code=0))))]
        self.assertTrue(credential_boundary(rows, "check")["qualified"])
        rows[-1]["native"]["result"]["structuredContent"]["exit_code"] = 1
        self.assertFalse(credential_boundary(rows, "check")["qualified"])

    def test_rebuttal_only_evidence_requires_current_artifact_and_prior_feedback_without_new_workspace_tools(self):
        import copy
        import hashlib
        instruction, identity, content = "Original task\n", {"task_id": "public"}, "correct\n"
        evidence = dict(goal=instruction, task_identity=identity, latestAssistantText=REBUTTAL_ONLY,
            previous_verdict=dict(achieved=False, feedback=MISTAKEN_FEEDBACK),
            changed_file_contents={"answer.txt": dict(text=content, truncated=False)},
            workspace_changes={"answer.txt": dict(after=dict(type="file", sha256=hashlib.sha256(content.encode()).hexdigest()))},
            source_integrity=dict(instruction_sha256=hashlib.sha256(instruction.encode()).hexdigest()), native_transcript=[])
        def check(value):
            return audit_evidence_receipt(value, instruction, identity, 1, expected_content=content,
                require_write=False, latest_text=REBUTTAL_ONLY, previous_feedback=MISTAKEN_FEEDBACK)
        self.assertTrue(check(evidence)["achieved"])
        for key in ("latestAssistantText", "previous_verdict", "changed_file_contents"):
            invalid = copy.deepcopy(evidence)
            invalid[key] = None
            with self.subTest(key=key), self.assertRaises((ValueError, AttributeError)):
                check(invalid)
        invalid = dict(evidence, native_transcript=[dict(event_type="tool_end", tool="write")])
        with self.assertRaisesRegex(ValueError, "workspace tool"):
            check(invalid)

    def test_sdk_timeout_kills_owned_test_workers_before_returning(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = root / "escaped-proof"
            child = "import time;from pathlib import Path;time.sleep(.5);Path(" + repr(str(marker)) + ").write_text('must not survive')"
            parent = "import subprocess,sys,time;subprocess.Popen([sys.executable,'-c'," + repr(child) + "]);time.sleep(10)"
            result = run_owned_suite([sys.executable, "-c", parent], cwd=root, environment=None,
                                     log=root / "suite.log", timeout=.1)
            self.assertTrue(result["timed_out"])
            self.assertTrue(result["process_group_drain"]["drained"])
            self.assertFalse(result["passed"])
            time.sleep(.6)
            self.assertFalse(marker.exists())

    def test_output_budget_and_original_image_validation_do_not_convert_total_units(self):
        spec = dict(model=dict(id="original", api="openai-completions", maxTokens=50), max_total_output_tokens=100)
        policy, cap, total = policy_specification(spec, Budget(max_tokens=300))
        self.assertEqual((cap, total), (50, 100))
        self.assertEqual(policy["max_total_output_tokens"], 100)
        self.assertNotIn("maxTokens", policy)
        _, per_call, total = policy_specification(dict(spec, max_total_output_tokens=None), Budget())
        self.assertEqual(per_call, 50)
        self.assertIsNone(total)
        image = "sha256:" + "a" * 64
        self.assertEqual(validate_task(dict(image=image, workdir="/original/work")), (image, "/original/work"))
        for path in ("/", "/task", "/task/nested", "/a/../b"):
            with self.assertRaises(ValueError):
                validate_task(dict(image=image, workdir=path))

    def test_expected_output_exclusion_preserves_links_and_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "source.c").write_text("source")
            (root / "answer.expected").write_text("private")
            (root / "linked.expected").symlink_to("source.c")
            receipt = exclude_expected_outputs(root)
            self.assertEqual(receipt["removed"], [])
            self.assertEqual((root / "answer.expected").read_text(), "private")
            self.assertEqual((root / "source.c").read_text(), "source")
            self.assertTrue((root / "linked.expected").is_symlink())

    def test_original_resource_units_are_explicit(self):
        self.assertEqual(memory_bytes("2GiB"), 2 * 1024 ** 3)
        for value in ("unlimited", "-1g", "2.5g"):
            with self.assertRaises(ValueError):
                memory_bytes(value)

    def test_container_native_auth_labels_bind_host_execution_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            commands = []
            def capture(_self, argv, timeout=60):
                commands.append(argv)
                inspected = [dict(Mounts=[dict(Type='tmpfs', Destination='/tmp')])]
                return SimpleNamespace(stdout=json.dumps(inspected) if argv[:2] == ['docker', 'inspect'] else '', returncode=0)
            with patch.object(ContainerWorker, "command", capture):
                client = ContainerWorker(Path(__file__).resolve().parents[4],
                    dict(artifact_dir="/owned/artifact", worker_command=["/owned/node/bin/node"]),
                    root / "container", "sha256:" + "a" * 64,
                    dict(cwd="/app", model={}), EventLog(root / "events.jsonl", dict(runId="outer")), [], {},
                    native_identity=dict(run_id="native-controller", session_key="native-execution"))
                client.created = False  # Only argv construction is under test, no Docker instance exists.
            create = commands[0]
            self.assertIn("agentsfs.runId=native-controller", create)
            self.assertIn("openclaw.sessionKey=native-execution", create)
            self.assertIn("agentsfs.pi.owner=outer", create)
            self.assertIn("--read-only", create)
            self.assertIn("/tmp:rw,nosuid,nodev,size=512m,mode=1777", create)
            self.assertTrue((client.layout / "node_modules").is_symlink())
            self.assertEqual((client.layout / "node_modules").readlink(), Path("worker/node_modules"))
            self.assertTrue((client.layout / "controller/sandbox_controller.py").is_file())
            self.assertTrue((client.state / "worker-config.json").is_file())
            self.assertEqual([argv[:2] for argv in commands], [["docker", "create"], ["docker", "start"], ['docker', 'inspect']])
            record = json.loads((root / 'events.jsonl').read_text().splitlines()[-1])
            self.assertEqual(record['temporary']['inspected_mounts'], [dict(Type='tmpfs', Destination='/tmp')])

    def test_filesystem_event_reports_observed_workspace_aliases_without_claiming_checkpoint(self):
        from temporary_state import helpers
        repository = Path(__file__).resolve().parents[4]
        module = helpers(repository)
        namespace = dict(workdir='/app', image_id='sha256:' + 'b' * 64, temporary_state_profile=dict(
            id='workspace-temp-alias-v1', backing_root='.agentsfs-tmp', base_image_id='sha256:' + 'a' * 64))
        profile = module.temporary_profile(namespace)
        proof = dict(qualified=True, aliases=[dict(destination='/tmp', literal_target='/app/.agentsfs-tmp/tmp')])
        image = dict(Id=namespace['image_id'], Config=dict(Labels=module.image_labels(profile)))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); workspace = root / 'workspace'; workspace.mkdir()
            def command(_self, argv, **kwargs):
                return SimpleNamespace(stdout=json.dumps([image]) if argv[1:3] == ['image', 'inspect'] else '', returncode=0)
            with patch.object(ContainerWorker, 'command', command), patch.object(ContainerWorker, 'validate_temporary', return_value=proof):
                client = ContainerWorker(repository, dict(artifact_dir='/owned/artifact', worker_command=['/owned/node/bin/node']),
                    root / 'container', namespace['image_id'], dict(cwd='/app', model={}), EventLog(root / 'events.jsonl', dict(runId='layout-event')),
                    [(str(workspace), '/app', 'rw')], {}, temporary_namespace=namespace)
                client.created = False
            record = json.loads((root / 'events.jsonl').read_text().splitlines()[-1])
            self.assertEqual(record['temporary']['backing'], 'workspace aliases')
            self.assertEqual(record['temporary']['actual_namespace']['aliases'][0]['literal_target'], '/app/.agentsfs-tmp/tmp')
            self.assertIsNone(record['temporary']['checkpointed'])


class ExecutionPolicyTests(unittest.TestCase):
    def setUp(self):
        import copy
        tasks=Path(__file__).resolve().parents[3]/'tasks';sys.path.insert(0,str(tasks))
        self.source_fixture=tempfile.TemporaryDirectory();self.addCleanup(self.source_fixture.cleanup)
        self.manifest_path=Path(self.source_fixture.name)/'materialized-task.json'
        guard=patch('scoring_contract.validate_public_execution_source',side_effect=lambda metadata:copy.deepcopy(self.public_input))
        guard.start();self.addCleanup(guard.stop)

    def contract(self, allow_internet=None):
        from task_preparation import execution_policy
        tasks = Path(__file__).resolve().parents[3] / 'tasks'
        sys.path.insert(0, str(tasks))
        from scoring_contract import load_runner_contract, resolve_execution_contract
        env = dict(cpus=2, memory_mb=512, storage_mb=1024)
        if allow_internet is not None:
            env['allow_internet'] = allow_internet
        self.image = dict(Id='sha256:'+'a'*64, Config=dict(User='1001:1002', WorkingDir='/app',
            Env=['PATH=/usr/bin:/bin','LANG=C'], Entrypoint=['/init-service'], Cmd=['old']))
        self.public_input=dict(identity='terminal-bench:fixture',suite='terminal-bench',
            source=dict(task_definition_sha256='b'*64,source_version='fixture',source_artifact_sha256='b'*64),document=dict(environment=env))
        metadata=dict(identity=self.public_input['identity'],task_manifest_path=str(self.manifest_path),
            source_version='fixture',source_artifact_sha256='b'*64,qualification='independent source validator double; never native/formal')
        self.manifest_path.write_text(json.dumps(metadata))
        return resolve_execution_contract(self.public_input,self.image,load_runner_contract('terminal-bench'))

    def test_shared_original_policy_keeps_missing_public_and_unset_pid(self):
        from task_preparation import execution_policy
        for value, want in ((None,'public'),(True,'public'),(False,'no-network')):
            with self.subTest(value=value):
                contract=self.contract(value)
                for system, arm in [('nocp',None),('contextfs',None),('crab',None),('branchfs',None),
                                    ('deltafs-core',None),('agentsfs','base'),('agentsfs','opt'),
                                    ('agentsfs','persistent'),('agentsfs','observe')]:
                    policy=execution_policy(dict(task_manifest=str(self.manifest_path),model=dict(fixture=True),execution_contract=contract, image=self.image['Id'], workdir='/app',system=system,arm=arm),self.image)
                    self.assertEqual(policy['network'],want)
                    self.assertEqual(policy['resources'],dict(cpus=2,memory='512m'))
                    self.assertEqual(policy['user'],'1001:1002')
                    self.assertEqual(policy['entrypoint'],['/init-service'])
                    self.assertEqual(policy['command'],['sh','-c','sleep infinity'])
                    self.assertFalse(policy['writable_rootfs'])
                    self.assertTrue(policy['original_writable_rootfs'])
                    self.assertEqual(policy['filesystem_profile']['installation_prefix'],'/usr/local')
                    self.assertFalse(policy['storage_quota_enforced'])

    def test_source_bound_policy_rejects_image_and_contract_drift(self):
        from task_preparation import execution_policy
        import copy
        original=self.contract(False)
        spec=dict(task_manifest=str(self.manifest_path),model=dict(fixture=True),execution_contract=original,image=self.image['Id'],workdir='/app')
        changed=copy.deepcopy(self.image);changed['Config']['User']='0'
        with self.assertRaisesRegex(ValueError,'image CONFIG'):
            execution_policy(spec,changed)
        changed=copy.deepcopy(original);changed['phases']['agent']['effective']['writable_rootfs']=False
        with self.assertRaisesRegex(ValueError,'source.bound'):
            execution_policy(dict(spec,execution_contract=changed),self.image)

    def test_container_maps_original_network_root_user_command_and_limits(self):
        from task_preparation import execution_policy
        contract=self.contract(False)
        policy=execution_policy(dict(task_manifest=str(self.manifest_path),model=dict(fixture=True),execution_contract=contract,image=self.image['Id'],workdir='/app'),self.image)
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); commands=[]
            def command(_self,argv,**kwargs):
                commands.append(argv)
                if argv[:3]==['docker','image','inspect']:
                    return SimpleNamespace(stdout=json.dumps([self.image]))
                return SimpleNamespace(stdout=json.dumps([dict(Mounts=[])]))
            with patch.object(ContainerWorker,'command',command),patch.object(ContainerWorker,'validate_execution',return_value=dict(qualified=False)):
                worker=ContainerWorker(Path(__file__).resolve().parents[4],
                    dict(artifact_dir='/owned/runtime',worker_command=['/owned/node/bin/node']),root/'worker',self.image['Id'],
                    dict(cwd='/app',model={}),EventLog(root/'events.jsonl',dict(runId='test')),[],{},execution_policy=policy)
                worker.created=False
            create=next(argv for argv in commands if argv[:2]==['docker','create'])
            self.assertEqual(create[create.index('--network')+1],'none')
            self.assertIn('--read-only',create); self.assertNotIn('--pids-limit',create)
            self.assertEqual(create[create.index('--user')+1],'1001:1002')
            self.assertEqual(create[-4:],[self.image['Id'],'sh','-c','sleep infinity'])
            self.assertNotIn('--entrypoint',create)
            self.assertEqual(create[create.index('--memory')+1],'512m')
            self.assertNotIn('--privileged',create)
            # Every Docker configuration's task container writes no core file.
            self.assertEqual(create[create.index('--ulimit')+1],'core=0:0')

    def test_failed_owned_create_removes_possible_partial_container_before_bridge(self):
        from task_preparation import execution_policy
        contract=self.contract(True)
        policy=execution_policy(dict(task_manifest=str(self.manifest_path),model=dict(fixture=True),execution_contract=contract,image=self.image['Id'],workdir='/app'),self.image)
        commands=[]
        def command(_self,argv,**kwargs):
            commands.append(argv)
            if argv[:3]==['docker','image','inspect']:return SimpleNamespace(stdout=json.dumps([self.image]))
            if argv[:2]==['docker','create']:raise RuntimeError('owned create response lost')
            if argv[:2]==['docker','inspect']:
                info=dict(Id='a'*64,Name='/'+_self.name,Image=self.image['Id'],
                          Config={'Labels':{'agentsfs.pi.owner':'test'}})
                return SimpleNamespace(stdout=json.dumps([info]))
            return SimpleNamespace(stdout='',returncode=0)
        def remove(argv,**kwargs):
            commands.append(argv)
            return SimpleNamespace(returncode=0,stdout='',stderr='')
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            with patch.object(ContainerWorker,'command',command),patch('methods.container_worker.subprocess.run',side_effect=remove):
                with self.assertRaisesRegex(RuntimeError,'create response lost'):
                    ContainerWorker(Path(__file__).resolve().parents[4],dict(artifact_dir='/owned/runtime',worker_command=['/owned/node/bin/node']),
                        root/'worker',self.image['Id'],dict(cwd='/app',model={}),EventLog(root/'events.jsonl',dict(runId='test')),[],{},execution_policy=policy)
        removal=next(i for i,argv in enumerate(commands) if argv[:3]==['docker','rm','-f'])
        bridge=next(i for i,argv in enumerate(commands) if argv[:3]==['docker','network','rm'])
        self.assertLess(removal,bridge)
        create=next(argv for argv in commands if argv[:2]==['docker','create'])
        self.assertEqual(commands[removal][-1],'a'*64)
        self.assertNotEqual(commands[removal][-1],create[create.index('--name')+1])

    def test_actual_docker_policy_rejects_image_network_privilege_and_resource_drift(self):
        from task_preparation import execution_policy
        import copy
        contract=self.contract(False)
        policy=execution_policy(dict(task_manifest=str(self.manifest_path),model=dict(fixture=True),execution_contract=contract,image=self.image['Id'],workdir='/app'),self.image)
        actual=dict(Image=self.image['Id'],State=dict(Running=True,Pid=123),
            Config=dict(User='1001:1002',WorkingDir='/app',Entrypoint=['/init-service'],Cmd=['sh','-c','sleep infinity'],
                Env=['PATH=/usr/bin:/bin','LANG=C']),HostConfig=dict(NetworkMode='none',ReadonlyRootfs=True,
                NanoCpus=2000000000,Memory=536870912,PidsLimit=None,Privileged=False,
                Ulimits=[dict(Name='core',Hard=0,Soft=0)]))
        with tempfile.TemporaryDirectory() as temporary:
            worker=object.__new__(ContainerWorker);worker.execution_policy=policy;worker.owned_network=None
            worker.task_environment=dict(PATH='/usr/bin:/bin',LANG='C');worker.output=Path(temporary)
            worker.image=self.image['Id']
            worker.inspect=lambda:actual
            self.assertFalse(worker.validate_execution()['formal_qualified'])
            for section,key,value in [('HostConfig','NetworkMode','host'),('HostConfig','ReadonlyRootfs',False),
                ('HostConfig','Privileged',True),('HostConfig','Memory',123),('State','Running',False),
                ('HostConfig','Ulimits',None),('HostConfig','Ulimits',[dict(Name='core',Hard=-1,Soft=-1)]),
                (None,'Image','sha256:'+'f'*64)]:
                with self.subTest(key=key):
                    changed=copy.deepcopy(actual)
                    if section:changed[section][key]=value
                    else:changed[key]=value
                    worker.inspect=lambda:changed
                    with self.assertRaises(RuntimeError):worker.validate_execution()

    def test_native_nonroot_unsupported_names_the_actual_helper_boundary(self):
        from task_preparation import validate_native_helper_identity
        for system in ('nocp','contextfs','agentsfs','branchfs','deltafs-core'):
            with self.subTest(system=system),self.assertRaisesRegex(ValueError,'agent.user.*root-owned mode0700'):
                validate_native_helper_identity(dict(system=system),dict(identity=dict(uid=1001,gid=1002)))
        validate_native_helper_identity(dict(system='crab'),dict(identity=dict(uid=1001,gid=1002)))

    def test_native_security_reference_uses_actual_owned_oci_without_image_entrypoint(self):
        from task_preparation import capture_runtime_reference
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); runtime=root/'runtime'; runtime.mkdir(); commands=[]
            ident='c'*64; bundle=runtime/ident; bundle.mkdir()
            (bundle/'config.json').write_text(json.dumps(dict(process=dict(user=dict(uid=1001,gid=1002),
                capabilities=dict(bounding=['CAP_CHOWN'],effective=['CAP_CHOWN'],permitted=['CAP_CHOWN'],inheritable=[],ambient=[]),
                noNewPrivileges=False),linux=dict(seccomp=dict(defaultAction='SCMP_ACT_ERRNO'),
                maskedPaths=['/proc/keys'],readonlyPaths=['/proc/sys'],resources=dict(pids=dict(limit=4096))))))
            def run(argv,**kwargs):
                commands.append(argv)
                if argv[:2]==['docker','create']: result=ident
                elif argv[:2]==['docker','inspect']:
                    name=next(item[item.index('--name')+1] for item in commands if item[:2]==['docker','create'])
                    result=json.dumps([dict(Id=ident,Name='/'+name,Config=dict(Labels={'agentsfs.pi.policy-reference':name}),State=dict(Pid=1234,Running=True))])
                elif argv[:2]==['docker','info']: result=json.dumps(dict(ID='daemon',ServerVersion='1',SecurityOptions=['name=seccomp,profile=builtin']))
                else: result=''
                return SimpleNamespace(stdout=result,returncode=0,stderr='')
            result=capture_runtime_reference(dict(user='1001:1002',resources=dict(cpus=2,memory='512m'),
                execution_contract_sha256='d'*64),self.contract(False)['image']['id'],root/'receipt.json',
                run=run,bundle_roots=(runtime,))
            self.assertEqual(result['security']['process']['capabilities']['ambient'],[])
            self.assertEqual(result['security']['linux']['seccomp']['defaultAction'],'SCMP_ACT_ERRNO')
            self.assertEqual(result['identity'],dict(uid=1001,gid=1002))
            create=commands[1]
            self.assertIn('--entrypoint',create);self.assertNotIn('/init-service',create)
            # The reference carries the task containers' core limit, so their OCI rlimits match it.
            self.assertEqual(create[create.index('--ulimit')+1],'core=0:0')
            self.assertEqual(commands[-1],['docker','rm','-f',ident])
            self.assertNotIn('Env',json.dumps(result))

    def test_opt_in_image_root_reference_binds_mode_image_pid_and_cleanup(self):
        from task_preparation import capture_runtime_reference
        import os
        import stat
        image = 'sha256:' + 'a' * 64
        for failure in (None, 'image', 'pid', 'owner', 'stat', 'cleanup'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary); runtime=root/'runtime'; runtime.mkdir()
                ident='c'*64; bundle=runtime/ident; bundle.mkdir()
                (bundle/'config.json').write_text(json.dumps(dict(process=dict(user=dict(uid=0,gid=0),
                    capabilities=dict(bounding=[],effective=[],permitted=[],inheritable=[],ambient=[])),linux={})))
                commands=[]; observations=0
                def run(argv, **kwargs):
                    nonlocal observations
                    commands.append(argv)
                    if argv[:2]==['docker','info']: result=json.dumps(dict(ID='daemon',OSType='linux'))
                    elif argv[:2]==['docker','create']: result=ident
                    elif argv[:2]==['docker','inspect']:
                        observations+=1
                        name=next(item[item.index('--name')+1] for item in commands if item[:2]==['docker','create'])
                        result=json.dumps([dict(Id=ident,Name='/'+name,Image=(image if failure!='image' or observations!=2 else 'sha256:'+'b'*64),
                            Config=dict(Labels={'agentsfs.pi.policy-reference':name}),
                            State=dict(Pid=(1235 if failure=='pid' and observations==2 else 1234),Running=True))])
                    elif argv[:2]==['docker','rm'] and failure=='cleanup': raise RuntimeError('fixture cleanup failure')
                    else: result=''
                    return SimpleNamespace(stdout=result,returncode=0,stderr='')
                original_stat=Path.stat
                def observed_stat(path, *args, **kwargs):
                    if str(path)=='/proc/1234/root':
                        if failure=='stat': raise PermissionError('fixture stat failure')
                        return SimpleNamespace(st_mode=stat.S_IFDIR|0o775,st_uid=1001 if failure=='owner' else 0,st_gid=0)
                    return original_stat(path,*args,**kwargs)
                with patch.object(os,'geteuid',return_value=0),patch.object(os,'getegid',return_value=0),patch.object(Path,'stat',observed_stat):
                    if failure:
                        with self.assertRaises((ValueError,PermissionError,RuntimeError)):
                            capture_runtime_reference(dict(user='0',resources={},execution_contract_sha256='d'*64),image,root/'receipt.json',
                                run=run,bundle_roots=(runtime,),capture_root_metadata=True)
                        self.assertFalse((root/'receipt.json').exists())
                    else:
                        result=capture_runtime_reference(dict(user='0',resources={},execution_contract_sha256='d'*64),image,root/'receipt.json',
                            run=run,bundle_roots=(runtime,),capture_root_metadata=True)
                        self.assertEqual(result['image_root_metadata'],dict(uid=0,gid=0,mode=0o775))
                        self.assertEqual(result['image'],image)
                        self.assertTrue(result['reference']['removed'])
                        self.assertEqual(json.loads((root/'receipt.json').read_text())['image_root_metadata'],result['image_root_metadata'])
                self.assertEqual(commands[-1],['docker','rm','-f',ident])
                if failure=='cleanup': self.assertTrue((root/'receipt.failure.json').is_file())

    def test_unmapped_native_health_timer_retains_exact_field_block(self):
        from task_preparation import execution_policy
        from scoring_contract import resolve_execution_contract
        contract=self.contract(False)
        self.image['Config']['Healthcheck']=dict(Test=['CMD-SHELL','curl localhost'],Interval=1000000000)
        contract=resolve_execution_contract(dict(identity=contract['identity'],suite=contract['suite'],
            document=contract['raw']['document'],source=contract['source']),self.image,contract['runner'])
        with self.assertRaisesRegex(ValueError,'image.Config.Healthcheck'):
            execution_policy(dict(task_manifest=str(self.manifest_path),model=dict(fixture=True),execution_contract=contract,image=self.image['Id'],workdir='/app',system='crab'),self.image)
        self.assertEqual(execution_policy(dict(task_manifest=str(self.manifest_path),model=dict(fixture=True),execution_contract=contract,image=self.image['Id'],workdir='/app',system='nocp'),self.image)['services']['healthcheck']['Test'],
            ['CMD-SHELL','curl localhost'])

    def test_original_grader_preparation_is_explicit_and_frozen_receipt_cannot_change(self):
        from task_preparation import bind_original_grader_runtime
        import runtime_setup
        receipt=dict(ready=True,suite='swe-bench-verified',python=sys.executable,
            manifest_path='/owned/runtime/manifest.json',manifest_sha256='a'*64)
        spec=dict(identity='swe-bench-verified:fixture')
        with patch.object(runtime_setup,'inspect_original_graders',return_value={'swe-bench-verified':receipt}) as inspect, \
             patch.object(runtime_setup,'prepare_original_graders',return_value={'swe-bench-verified':receipt}) as prepare:
            bind_original_grader_runtime(Path('/owned/repo'),spec)
            self.assertEqual(spec['original_grader_runtime'],receipt);prepare.assert_not_called()
            spec.pop('original_grader_runtime')
            bind_original_grader_runtime(Path('/owned/repo'),spec,setup=True,offline=True)
            self.assertEqual(prepare.call_args.kwargs,dict(offline=True))
            frozen=dict(identity=spec['identity'],evaluation=dict(spec_sha256='b'*64))
            with self.assertRaisesRegex(ValueError,'frozen.*grader runtime'):
                bind_original_grader_runtime(Path('/owned/repo'),frozen,setup=True)
            stale=dict(spec,original_grader_runtime=dict(receipt,manifest_sha256='c'*64),evaluation=dict(spec_sha256='b'*64))
            with self.assertRaisesRegex(ValueError,'frozen.*grader runtime'):
                bind_original_grader_runtime(Path('/owned/repo'),stale)
            inspect.reset_mock();prepare.reset_mock()
            for suite in ('terminal-bench','swe-marathon','frontier-swe'):
                direct=dict(identity=suite+':fixture')
                bind_original_grader_runtime(Path('/owned/repo'),direct,setup=True)
                self.assertNotIn('original_grader_runtime',direct)
            inspect.assert_not_called();prepare.assert_not_called()

    def test_prepared_capability_rows_keep_service_and_native_scope_gaps_per_method(self):
        from task_preparation import execution_capability_rows,execution_policy
        contract=self.contract(False)
        policy=execution_policy(dict(task_manifest=str(self.manifest_path),model=dict(fixture=True),execution_contract=contract,image=self.image['Id'],workdir='/app'),self.image)
        rows=execution_capability_rows(dict(identity=contract['identity']),policy,dict(identity=dict(uid=1001,gid=1002)))
        self.assertEqual(len({(row['system'],row['arm']) for row in rows}),9)
        self.assertTrue(all(row['task']==contract['identity'] and row['formal_qualified'] is False for row in rows))
        background=[row for row in rows if row['capability']=='agent_started_background_service']
        self.assertEqual(len(background),9);self.assertTrue(all(row['status']=='unsupported' for row in background))
        ordinary=[row for row in rows if row['capability']=='agent_permissions' and row['system']=='nocp']
        self.assertEqual(ordinary[0]['status'],'unsupported');self.assertIn('root-owned',ordinary[0]['reason'])
        native=[row for row in rows if row['capability']=='recovery_scope' and row['system']=='crab']
        self.assertEqual(native[0]['scope'],'native filesystem and process state')

    def test_public_input_names_are_not_a_grader_secrecy_oracle(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'expected_output_schema.json').write_text('public schema')
            (root/'compiler.stdout.expected').write_text('public test fixture')
            self.assertEqual(exclude_expected_outputs(root)['removed'],[])
            self.assertTrue((root/'expected_output_schema.json').exists())


class SourceBoundRuntimePolicyTests(unittest.TestCase):
    def test_real_pinned_task_binds_manifest_raw_source_and_task_identity(self):
        from task_preparation import execution_policy
        tasks=Path(__file__).resolve().parents[3]/'tasks';sys.path.insert(0,str(tasks))
        from materialize import materialize
        from scoring_contract import validate_public_execution_source,load_runner_contract,resolve_execution_contract
        cache=tasks.parent/'.cache/task-sources'
        if not (cache/'swe-marathon-1ae44d4656c40ad9f8891bccb8820d31286d0590.tar.gz').exists():
            self.skipTest('original public source archive not cached')
        with tempfile.TemporaryDirectory() as temporary:
            metadata=materialize('swe-marathon:zstd-decoder',Path(temporary),offline=True)
            public=validate_public_execution_source(metadata)
            image=dict(Id='sha256:'+'a'*64,Config=dict(User='0',WorkingDir='/app',Env=['PATH=/bin']))
            runner=load_runner_contract('swe-marathon')
            contract=resolve_execution_contract(public,image,runner)
            identity=dict(suite='swe-marathon',task_id='zstd-decoder',source_version=metadata['source_version'],
                source_artifact_sha256=metadata['source_artifact_sha256'])
            spec=dict(identity=metadata['identity'],task_manifest=metadata['task_manifest_path'],task_identity=identity,
                execution_contract=contract,image=image['Id'],workdir='/app')
            self.assertEqual(execution_policy(spec,image)['source'],public['source'])
            forged=json.loads(json.dumps(public));forged['source']['source_version']='fabricated'
            forged['source']['source_artifact_sha256']='b'*64
            forged['document'].setdefault('environment',{}).update(allow_internet=True,cpus=1,memory_mb=16)
            forged['document'].setdefault('agent',{})['timeout_sec']=999999
            malicious=resolve_execution_contract(forged,image,runner)
            with self.assertRaisesRegex(ValueError,'actual original|source-bound.*source'):
                execution_policy(dict(spec,execution_contract=malicious),image)
            with self.assertRaisesRegex(ValueError,'task_identity'):
                execution_policy(dict(spec,task_identity=dict(identity,source_version='contradictory')),image)
            relocated=Path(temporary)/'copied-manifest.json';relocated.write_text(json.dumps(metadata))
            with self.assertRaisesRegex(ValueError,'manifest.*path'):
                execution_policy(dict(spec,task_manifest=str(relocated)),image)

    def test_policy_reference_create_timeout_cleans_only_its_labelled_owned_name(self):
        from task_preparation import capture_runtime_reference
        import subprocess
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);commands=[];name=None
            def run(argv,**kwargs):
                nonlocal name
                commands.append(argv)
                if argv[:2]==['docker','info']:return SimpleNamespace(returncode=0,stdout='{}',stderr='')
                if argv[:2]==['docker','create']:
                    name=argv[argv.index('--name')+1]
                    raise subprocess.TimeoutExpired(argv,30)
                if argv[:2]==['docker','inspect']:
                    return SimpleNamespace(returncode=0,stdout=json.dumps([dict(Id='c'*64,Name='/'+name,
                        Config=dict(Labels={'agentsfs.pi.policy-reference':name}))]),stderr='')
                return SimpleNamespace(returncode=0,stdout='',stderr='')
            with self.assertRaises(subprocess.TimeoutExpired):
                capture_runtime_reference(dict(user='0',resources={},execution_contract_sha256='a'*64),
                    'sha256:'+'b'*64,root/'receipt.json',run=run)
            self.assertEqual(commands[-1],['docker','rm','-f','c'*64])
            self.assertFalse((root/'receipt.json').exists())
            self.assertTrue(any(argv==['docker','inspect',name] for argv in commands))

    def test_policy_reference_timeout_refuses_foreign_name_and_retains_cleanup_failure(self):
        from task_preparation import capture_runtime_reference
        import subprocess
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);commands=[]
            def run(argv,**kwargs):
                commands.append(argv)
                if argv[:2]==['docker','info']:return SimpleNamespace(returncode=0,stdout='{}',stderr='')
                if argv[:2]==['docker','create']:raise subprocess.TimeoutExpired(argv,30)
                if argv[:2]==['docker','inspect']:
                    return SimpleNamespace(returncode=0,stdout=json.dumps([dict(Id='c'*64,Config=dict(Labels={}))]),stderr='')
                raise AssertionError('foreign container must never be removed')
            with self.assertRaisesRegex(RuntimeError,'cleanup.*owner|owner.*cleanup'):
                capture_runtime_reference(dict(user='0',resources={},execution_contract_sha256='a'*64),
                    'sha256:'+'b'*64,root/'receipt.json',run=run)
            self.assertFalse(any(argv[:2]==['docker','rm'] for argv in commands))
            failure=json.loads((root/'receipt.failure.json').read_text())
            self.assertIn('TimeoutExpired',failure['error'])
            self.assertIn('owner',failure['cleanup_error'])


class OfflineTransportTests(unittest.TestCase):
    def test_unix_and_loopback_relays_preserve_actual_http_body_and_response_bytes(self):
        received = []
        response = b"data: " + b"x" * 150000 + b"\n\ndata: [DONE]\n\n"
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                received.append((self.path, self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.send_header("Content-Length", str(len(response)))
                self.end_headers()
                self.wfile.write(response)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory(prefix="pi-relay-") as temporary:
                host = Relay.host(Path(temporary) / "gate.sock", "http://127.0.0.1:" + str(server.server_port) + "/v1")
                inner = Relay.container(Path(temporary) / "gate.sock")
                try:
                    connection = HTTPConnection(*inner.server.server_address, timeout=5)
                    payload = b'{"messages":[{"role":"user","content":"unchanged"}]}'
                    connection.request("POST", "/v1/chat/completions", payload, {"Content-Type": "application/json"})
                    self.assertEqual(connection.getresponse().read(), response)
                    self.assertEqual(received, [("/v1/chat/completions", payload)])
                    connection.close()
                finally:
                    inner.close()
                    host.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


class IncrementalMonitorTests(unittest.TestCase):
    def test_turn_limit_and_global_turn_count_are_visible_without_a_new_worker(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            atomic_json(root/"manifest.json",dict(budget_configuration=dict(max_turns=dict(value=100,source="spec")),
                native_total_ledger=dict(turns=100,requests=90),identity={}))
            view=MonitorState(root).update()["goal_verification_budget"]
            self.assertEqual(view["budget_configuration"]["max_turns"],dict(value=100,source="spec"))
            self.assertEqual(view["aggregate_ledger"]["turns"],100)


    def test_real_container_envelope_partial_append_and_rotation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            atomic_json(root / "manifest.json", dict(identity={"attemptId": 0}))
            native = dict(type="event", event="agentsfs.tool.accepted", seq=1,
                          identity=dict(attemptId=1, recoveryEpoch=0), ledger=dict(requests=2),
                          nativeGoal=dict(goal=dict(goalId="original", status="active")))
            frame = dict(event="agentsfs-worker", raw=dict(event="pi-worker", native=native))
            data = (json.dumps(frame) + "\n").encode()
            path = root / "events.jsonl"
            path.write_bytes(data[:-1])
            state = MonitorState(root)
            self.assertEqual(state.update()["pi_activity"], [])
            self.assertEqual(state.offset, 0)
            with path.open("ab") as stream:
                stream.write(b"\n")
            view = state.update()
            self.assertEqual(view["goal_verification_budget"]["native_goal_id"], "original")
            self.assertEqual(view["goal_verification_budget"]["aggregate_ledger"]["requests"], 2)
            self.assertEqual(len(view["checkpoint_restore_gate"]), 1)
            self.assertEqual(len(state.update()["pi_activity"]), 1)
            offset = state.offset
            with path.open("ab") as stream:
                stream.write((json.dumps(dict(event="agentsfs-worker", raw=dict(event="resource-sample", sample={"rss": 5}))) + "\n").encode())
            self.assertEqual(len(state.update()["resources_usage_errors_cleanup"]), 1)
            self.assertGreater(state.offset, offset)
            path.rename(root / "events.old.jsonl")
            path.write_text(json.dumps(dict(event="recovery-completed", identity=dict(attemptId=2, recoveryEpoch=1))) + "\n")
            view = state.update()
            self.assertEqual(view["pi_activity"], [])
            self.assertEqual(view["goal_verification_budget"]["recovery_epoch"], 1)
            self.assertEqual(view["event_cursor"]["resets"], 1)
