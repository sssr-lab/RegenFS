"""Portable contracts. These tests do not claim native FUSE/CRIU acceptance."""
from contextlib import ExitStack, nullcontext
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import shlex
import threading
from unittest.mock import Mock, patch
from types import SimpleNamespace

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
from goal import Budget, BudgetExhausted, objective
from fixtures.scripted_provider import ScriptedProvider
from cli import report, parser
from events import EventLog, atomic_json
from methods.crab import Crab, control_snapshot, process_image_receipt
from fixtures.sandbox_controller import admitted_epoch
from fixtures.crab_acceptance import require_same_process_incarnation
from native_environment import pinned_image_packages, verify_installed_packages, prepare_crab_environment
from methods.contextfs import prepared_build
from process_profile import descriptor, install_linux_criu
from fixtures.native_gate import latest_armed, collect as collect_gate
from evidence import bind_sources, finish_export


class SWEPreparationEntryTests(unittest.TestCase):
    def test_run_and_live_test_share_swe_preparation_without_forcing_image_artifact(self):
        import cli
        for command in (['run'], ['test','--level','live']):
            with self.subTest(command=command),tempfile.TemporaryDirectory() as temporary:
                path=Path(temporary);template=path/'template.json';template.write_text(json.dumps({'max_turns':13}))
                prepared={'identity':'swe-bench-verified:pytest-dev__pytest-6197','max_turns':13}
                with patch('cli.runtime',return_value={'ready':True}),patch('task_preparation.prepare_task',return_value=prepared) as prepare,patch('cli.run_spec',return_value={'acceptance':'verified'}) as run,contextlib.redirect_stdout(io.StringIO()):
                    result=cli.main(command+['--spec',str(template),'--suite','swe-bench-verified','--task','pytest-dev__pytest-6197','--output',str(path/'run')])
                self.assertEqual(result,0);self.assertEqual(prepare.call_args.kwargs['image_artifact'],None)
                self.assertEqual(prepare.call_args.kwargs['template'],{'max_turns':13})
                self.assertEqual(run.call_args.args[2],prepared)

    def test_explicit_setup_prepares_swe_with_verified_donor_without_starting_trial(self):
        import cli
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary);template=path/'template.json';template.write_text('{}')
            with patch('cli.runtime',return_value={'ready':True}),patch('task_preparation.prepare_task',return_value={'identity':'swe-bench-verified:example'}) as prepare,patch('cli.run_spec') as run,contextlib.redirect_stdout(io.StringIO()):
                result=cli.main(['setup','--suite','swe-bench-verified','--task','pytest-dev__pytest-6197','--spec',str(template),'--output',str(path/'prepared'),'--swe-scorer-python','/owned/venv/bin/python','--source-cache',str(path/'cache')])
            self.assertEqual(result,0);run.assert_not_called()
            self.assertTrue(prepare.call_args.kwargs['setup'])
            self.assertEqual(prepare.call_args.kwargs['swe_scorer_python'],Path('/owned/venv/bin/python'))
            self.assertEqual(prepare.call_args.kwargs['source_cache'],path/'cache')
            self.assertEqual(prepare.call_args.kwargs['output'],path/'prepared')

    def test_non_swe_preparation_still_requires_bound_artifact_before_runtime(self):
        import cli
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary);template=path/'template.json';template.write_text('{}')
            with patch('cli.runtime') as runtime,patch('task_preparation.prepare_task') as prepare:
                with self.assertRaisesRegex(ValueError,'task-image-artifact'):
                    cli.main(['run','--spec',str(template),'--suite','terminal-bench','--task','example','--output',str(path/'result')])
                runtime.assert_not_called();prepare.assert_not_called()


    def test_experiment_checks_all_swe_rows_before_setup_and_never_prepares_frozen_rows(self):
        import cli
        receipt=dict(ready=True,suite='swe-bench-verified',python='/owned/venv/bin/python',manifest_sha256='a'*64)
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary);rows=[]
            for index,requests in enumerate((3,0)):
                spec=directory/(str(index)+'.json')
                spec.write_text(json.dumps(dict(identity='swe-bench-verified:example',max_model_requests=requests,
                    model=dict(fixture=True),original_grader_runtime=receipt)))
                rows.append(dict(spec=str(spec),output=str(directory/('run-'+str(index)))))
            plan=directory/'plan.json';plan.write_text(json.dumps(dict(trials=rows)))
            with patch('runtime_setup.inspect_original_graders',return_value={'swe-bench-verified':receipt}) as inspect,patch('runtime_setup.prepare_original_graders') as prepare,patch('cli.runtime') as runtime,patch('cli.run_spec') as run:
                with self.assertRaises(ValueError):cli.main(['experiment','--plan',str(plan),'--setup'])
                inspect.assert_called_once();prepare.assert_not_called();runtime.assert_not_called();run.assert_not_called()

    def test_donor_option_requires_explicit_setup_and_experiment_rows_stay_prepared(self):
        import cli
        for arguments,pattern in [(['run','--swe-scorer-python','/donor/python'],'explicit.*setup'),
                                  (['experiment','--suite','swe-bench-verified','--task','example'],'prepared.*frozen')]:
            with self.subTest(arguments=arguments),patch('cli.runtime') as runtime,patch('task_preparation.prepare_task') as prepare:
                with self.assertRaisesRegex(ValueError,pattern):cli.main(arguments)
                runtime.assert_not_called();prepare.assert_not_called()


class BudgetTests(unittest.TestCase):
    def test_original_agent_timeout_is_resolved_before_frozen_budget_identity(self):
        from cli import resolve_spec
        tasks=HARNESS.parent/'tasks';sys.path.insert(0,str(tasks))
        from scoring_contract import load_runner_contract,resolve_execution_contract
        image='sha256:'+'a'*64
        public=dict(identity='terminal-bench:fixture',suite='terminal-bench',source={},
            document=dict(environment=dict(cpus=2,memory_mb=512,storage_mb=1024),agent=dict(timeout_sec=60)))
        contract=resolve_execution_contract(public,dict(Id=image,Config=dict(WorkingDir='/app')),load_runner_contract('terminal-bench'))
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        manifest=Path(temporary.name)/'materialized-task.json'
        manifest.write_text(json.dumps(dict(identity=public['identity'],task_manifest_path=str(manifest),
            source_version='fixture',source_artifact_sha256='a'*64)))
        guard=patch('scoring_contract.validate_public_execution_source',return_value=public);guard.start();self.addCleanup(guard.stop)
        spec=dict(image=image,workdir='/app',execution_contract=contract,wall_seconds=120,task_manifest=str(manifest),model=dict(fixture=True))
        resolved,limits=resolve_spec(parser().parse_args(['run']),spec)
        self.assertEqual(limits['wall_seconds'],60);self.assertEqual(resolved['wall_seconds'],60)
        metadata=resolved['budget_configuration']['wall_seconds']
        self.assertEqual(metadata['source'],'spec_guard')
        self.assertEqual(metadata['original_task_timeout_sec'],60)
        self.assertEqual(metadata['requested_value'],120)
        repeated,again=resolve_spec(parser().parse_args(['run']),json.loads(json.dumps(resolved)))
        self.assertEqual(repeated,resolved);self.assertEqual(again['wall_seconds'],60)
        shorter=dict(spec,wall_seconds=30);shorter.pop('budget_configuration',None)
        self.assertEqual(resolve_spec(parser().parse_args(['run']),shorter)[1]['wall_seconds'],30)
        frozen=dict(spec,wall_seconds=120,evaluation=dict(spec_sha256='b'*64))
        with self.assertRaisesRegex(ValueError,'frozen.*original agent timeout'):
            resolve_spec(parser().parse_args(['run']),frozen)

    def test_outer_attempt_count_and_inner_continuations_are_distinct(self):
        budget = Budget(max_attempts=3, max_continuations=3)
        self.assertEqual(budget.max_attempts, 3)
        self.assertEqual(budget.worker_limits()["maxContinuations"], 3)
        self.assertNotIn("maxTokens", budget.worker_limits())

    def test_optional_turn_cap_is_global_and_does_not_replace_other_ledgers(self):
        self.assertNotIn("maxTurns", Budget().worker_limits())
        budget = Budget(max_turns=2)
        self.assertEqual(budget.worker_limits()["maxTurns"], 2)
        budget.observe(dict(turns=1, requests=1, continuations=0))
        self.assertEqual(budget.worker_limits()["maxTurns"], 2)
        with self.assertRaisesRegex(ValueError, "regressed: turns"):
            budget.observe(dict(turns=0))
        budget.observe(dict(turns=2))
        with self.assertRaisesRegex(BudgetExhausted, "turns"):
            budget.admit()
        for value in (0, -1, True, 1.5, float("inf")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                Budget(max_turns=value)

    def test_unknown_usage_never_becomes_zero_under_explicit_ceiling(self):
        budget = Budget(max_tokens=100)
        with self.assertRaises(BudgetExhausted):
            budget.observe(dict(requests=1, tokens=None, tools=0, continuations=0, turns=1))
        self.assertEqual(budget.ledger["tokens"], 0)
        self.assertGreater(budget.ledger["unknownUsage"], 0)
        with self.assertRaises(BudgetExhausted):
            budget.admit()

    def test_request_limit_and_deadline_apply_across_attempts(self):
        budget = Budget(max_requests=2)
        budget.observe(dict(requests=2, tokens=60, tools=0, continuations=0, turns=2))
        with self.assertRaises(BudgetExhausted):
            budget.admit()
        budget = Budget(wall_seconds=1, started=time.monotonic() - 2)
        with self.assertRaisesRegex(BudgetExhausted, "wall"):
            budget.worker_limits()

    def test_long_original_task_uses_document_reference_without_truncation(self):
        aim = objective("terminal-bench:example", "/outer/original-task.md", "a" * 64)
        self.assertIn("original-task.md", aim)
        self.assertIn("a" * 64, aim)
        with self.assertRaises(ValueError):
            objective("id", "/task.md", "b" * 64, "x" * 9000)


class NumericConfigurationTests(unittest.TestCase):
    def resolve_run(self, spec, *flags):
        from cli import run_spec
        args = parser().parse_args(["run", *flags])
        with tempfile.TemporaryDirectory() as temporary, \
                patch("temporary_state.prepare_spec", side_effect=lambda root, value, *a, **kw: value) as prepare, \
                patch("runner.run_trial", return_value={}) as trial:
            try:
                run_spec(args, {}, spec, Path(temporary) / "budget-output")
            except ValueError:
                prepare.assert_not_called()
                raise
        return trial.call_args.args[1], trial.call_args.args[4]

    def test_spec_turn_cap_resolves_with_explicit_provenance(self):
        resolved, budget = self.resolve_run(dict(max_turns=100))
        self.assertEqual(budget.worker_limits()["maxTurns"], 100)
        self.assertEqual(resolved["budget_configuration"]["max_turns"], dict(value=100, source="spec"))
        resolved, budget = self.resolve_run({})
        self.assertIsNone(budget.max_turns)
        self.assertNotIn("maxTurns", budget.worker_limits())
        for value in (None, 0, -1, True, 1.5):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.resolve_run(dict(max_turns=value))

    def test_cli_increases_old_template_without_changing_per_call_or_verifier(self):
        from audited_runner import policy_specification
        spec = dict(model=dict(maxTokens=5), max_model_requests=2, max_total_output_tokens=20,
                    goal_capture=dict(enabled=True, max_rounds=2))
        resolved, budget = self.resolve_run(spec, "--max-requests", "40", "--max-output-tokens", "800",
            "--max-tools", "700", "--max-tokens", "2000", "--max-continuations", "0")
        policy, cap, output = policy_specification(resolved, budget)
        self.assertEqual((policy["max_model_requests"], budget.worker_limits()["maxModelRequests"]), (40, 40))
        self.assertEqual((cap, output, budget.worker_limits()["maxTokens"]), (5, 800, 2000))
        self.assertEqual(budget.max_continuations, 0)
        self.assertEqual(policy["goal_capture"]["max_rounds"], 2)
        self.assertEqual(resolved["budget_configuration"]["max_requests"], dict(value=40, source="cli"))
        self.assertEqual(resolved["budget_configuration"]["max_output_tokens"], dict(value=800, source="cli"))

    def test_spec_then_finite_defaults_and_independent_experiment_resolution(self):
        spec = dict(max_attempts=5, max_continuations=0, max_model_requests=6,
                    max_tools=90, max_tokens=500, max_turns=100, wall_seconds=45, max_total_output_tokens=100)
        resolved, budget = self.resolve_run(spec)
        self.assertEqual((budget.max_attempts, budget.max_continuations, budget.max_requests,
            budget.max_tools, budget.max_tokens, budget.wall_seconds), (5, 0, 6, 90, 500, 45))
        self.assertTrue(all(row["source"] == "spec" for row in resolved["budget_configuration"].values()))
        resolved, budget = self.resolve_run({})
        self.assertEqual((budget.max_attempts, budget.max_continuations, budget.max_requests,
            budget.max_tools, budget.max_tokens, budget.wall_seconds), (3, 3, 100, 300, None, 1800))
        self.assertEqual(resolved["budget_configuration"]["max_requests"], dict(value=100, source="default"))
        self.assertNotIn("max_total_output_tokens", resolved)  # no invented aggregate allowance

    def test_invalid_resolved_numbers_fail_before_preparation(self):
        for key, values in {"max_model_requests": [True, 0, 1.5, float("inf")],
                            "max_tools": [False, -1], "max_tokens": [True, 0],
                            "max_attempts": [0], "max_continuations": [-1, True],
                            "wall_seconds": [True, 0, float("nan"), float("inf")],
                            "max_total_output_tokens": [True, None, 0, float("nan")]}.items():
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    self.resolve_run({key: value})
        for flags in (("--wall-seconds", "nan"), ("--wall-seconds", "inf"), ("--max-requests", "0")):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                self.resolve_run({}, *flags)

    def test_direct_budget_keeps_request_guard_and_expired_metadata_is_read_only(self):
        from audited_runner import policy_specification
        from goal import budget_configuration
        budget = Budget(max_requests=3, wall_seconds=1, started=time.monotonic()-2)
        spec = dict(model=dict(maxTokens=5), max_model_requests=30, max_total_output_tokens=60)
        self.assertEqual(policy_specification(spec, budget)[0]["max_model_requests"], 3)
        metadata = budget_configuration(budget, spec)
        self.assertEqual(metadata["max_requests"], dict(value=3, source="external_budget"))
        self.assertEqual(metadata["max_output_tokens"], dict(value=60, source="spec"))
        self.assertEqual(metadata["per_call_output_tokens"], dict(value=5, source="spec"))
        self.assertEqual(budget_configuration(budget, dict(spec, max_model_requests=2), max_requests=2)["max_requests"],
                         dict(value=2, source="spec_guard"))
        self.assertLess(budget.started, time.monotonic()-1)
        with self.assertRaises(BudgetExhausted):
            budget.worker_limits()


class HttpFixtureTests(unittest.TestCase):
    def request(self, provider, payload):
        request = urllib.request.Request(provider.base_url + "/chat/completions",
                                         data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
        return urllib.request.urlopen(request, timeout=3).read()

    def test_streaming_response_is_real_sse_tool_call(self):
        with ScriptedProvider([dict(tool="write", arguments=dict(path="artifact", content="real tool must write this"))]) as provider:
            wire = self.request(provider, dict(model="fixture", stream=True, messages=[])).decode()
            self.assertIn('"tool_calls"', wire)
            self.assertIn('"write"', wire)
            self.assertTrue(wire.endswith("data: [DONE]\n\n"))
            self.assertEqual(len(provider.requests), 1)

    def test_script_reset_preserves_global_admission_budget(self):
        with ScriptedProvider([dict(text="first")], max_requests=1) as provider:
            self.request(provider, dict(model="fixture", messages=[]))
            provider.reset([dict(text="second")])
            with self.assertRaises(urllib.error.HTTPError) as error:
                self.request(provider, dict(model="fixture", messages=[]))
            self.assertEqual(error.exception.code, 429)
            self.assertEqual(len(provider.requests), 2)
            self.assertEqual(provider.summary()["tokens"], 30)
            self.assertEqual(provider.summary()["rejected_requests"], 1)

    def test_replay_rejects_mismatching_request_content(self):
        payload = dict(model="fixture", messages=[])
        expected = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        with ScriptedProvider([dict(text="recorded", expected_request_sha256=expected)]) as provider:
            with self.assertRaises(urllib.error.HTTPError) as error:
                self.request(provider, dict(model="fixture", messages=[{"role": "user", "content": "changed"}]))
            self.assertEqual(error.exception.code, 409)
            self.assertEqual(provider.index, 0)
            self.assertIn(b"recorded", self.request(provider, payload))

    def test_exhausted_script_attempt_consumes_outer_admission_budget(self):
        with ScriptedProvider([], max_requests=1) as provider:
            with self.assertRaises(urllib.error.HTTPError) as first:
                self.request(provider, dict(model="fixture", messages=[]))
            self.assertEqual(first.exception.code, 409)
            provider.reset([dict(text="must not become free retry")])
            with self.assertRaises(urllib.error.HTTPError) as second:
                self.request(provider, dict(model="fixture", messages=[]))
            self.assertEqual(second.exception.code, 429)
            self.assertEqual(provider.summary()["requests"], 2)
            self.assertEqual(provider.summary()["tokens"], 0)
            self.assertEqual(provider.summary()["produced_responses"], 0)

    def test_cleanup_releases_declared_cancellation_without_refunding_http_attempt(self):
        held = threading.Event()
        finished = threading.Event()
        with ScriptedProvider([dict(hold=held, disconnect=True)]) as provider:
            def request():
                try:
                    self.request(provider, dict(model="fixture", messages=[]))
                except Exception:
                    pass
                finally:
                    finished.set()
            threading.Thread(target=request, daemon=True).start()
            deadline = time.monotonic() + 2
            while not provider.requests and time.monotonic() < deadline:
                time.sleep(.01)
            self.assertEqual(provider.summary()["requests"], 1)
        self.assertTrue(held.is_set())
        self.assertTrue(finished.wait(2))
        self.assertEqual(provider.summary()["requests"], 1)
        self.assertEqual(provider.summary()["tokens"], 0)


class GoalControllerTests(unittest.TestCase):
    """Exercise outer control decisions without containers or model transports."""

    def run_controller(self, decisions, *, max_rounds=3, worker_error=None, worker_stop=None, recovery_prefix=False,
                       output_ceiling=100, auditor_cap=5, goal_status="completed", settled=True, observation_error=None,
                       recovery_failure=None, restore_exhausts_wall=False, selected_boundary_pause=False,
                       restore_admission_failure=None, branchfs_view=False, turn_cap=None, original_score=False,
                       terminal_recovery=None, drain_qualified=True, seal_failure=False, attempt_cap=3, integrity_ack=True, lightweight=False, seeded_no_point=False, cleanup_interrupt=None, swe_score=False, event_payload=None, debug_logging=False, session_content=None, storage_trip=False, checkpoint_refused=None, unsettled_prompt=False, verifier_off=False, checkpoint_timeout=None, framework_fence=None, bridge_fence=None, seeded_resume=None):
        from audited_runner import run_trial
        from auditing.adapter import AuditDecision
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary)
            guard = SimpleNamespace(tripped=None, start=lambda: guard, close=lambda: None, release=Mock(),
                                    receipt=lambda: dict(tripped=guard.tripped))
            if storage_trip:
                stack.enter_context(patch("audited_runner.StorageGuard.for_row", return_value=guard))
            self.storage_guard, self.release_order, self.score_writes = guard, [], []
            guard.release.side_effect = lambda: self.release_order.append(time.monotonic_ns())
            import audited_runner as runner_module
            real_atomic = runner_module.atomic_json
            def recording_atomic(path, value):
                if Path(path).name == 'official-score.json':
                    self.score_writes.append(time.monotonic_ns())
                return real_atomic(path, value)
            stack.enter_context(patch("audited_runner.atomic_json", side_effect=recording_atomic))
            workspace = root / "workspace"
            workspace.mkdir()
            document = root / "instruction.md"
            document.write_text("Original public task.\n")
            trial = dict(identity="fixture:goal-control", workspace=str(workspace), task_document=str(document),
                image="sha256:" + "a" * 64, workdir="/app", system="branchfs" if branchfs_view else "nocp",
                model=dict(id="fixture", fixture=True, maxTokens=5), max_total_output_tokens=output_ceiling,
                goal_capture=dict(enabled=True, max_rounds=max_rounds, auditor=dict(max_output_tokens=auditor_cap)))
            if verifier_off:
                trial['goal_capture'] = dict(enabled=True, verifier=False)
            self.auditor_configured = False
            if debug_logging:
                trial.update(debug_logging=True)
            if lightweight:
                trial["evaluation"] = dict(purpose="timing")
            if seeded_no_point:
                from seeded_recovery import freeze_selection
                trial.update(system='branchfs',evaluation=dict(purpose='recovery'),
                    recovery=dict(enabled=True,boundary='tool',selection=dict(kind='seeded-progress',seed=42,
                        tool_window=[2,2],target='after-tool',max_restores=1)))
                freeze_selection(trial)
            if swe_score:
                trial["identity"] = "swe-bench-verified:fixture"
            if original_score:
                trial["task_manifest"] = "original-task-manifest.json"
                trial["execution_contract"] = dict(phases=dict(scorer=dict(effective=dict(timeout_sec=900))))
            worker, driver, gate = Mock(), SimpleNamespace(flush=Mock(), close=Mock()), Mock()
            if checkpoint_refused is not None:
                driver.native_checkpoint_failure = lambda: dict(kind='refused', error=checkpoint_refused)
            if checkpoint_timeout is not None:
                driver.native_checkpoint_failure = lambda: dict(kind='exceeded_bound', error=checkpoint_timeout, bound_s=600)
            if framework_fence is not None:
                driver.fenced = framework_fence
            if seeded_no_point:
                driver.receipt={}
            if cleanup_interrupt is not None:
                worker.close.side_effect = cleanup_interrupt
                driver.close.side_effect = RuntimeError('native cleanup failed')
            self.cleanup_worker, self.cleanup_driver = worker, driver
            worker.drain.return_value = dict(qualified=drain_qualified)
            gate.status.return_value = dict(state="frozen", inflight=0, admission_observer_failure=None)
            if branchfs_view:
                for name in ('run.py', '@active/run.py', '.branchfs_ctl', '.agentsfs-state/home/cache', '.agentsfs-tmp/tmp/cache'):
                    path = workspace / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text('task contents')
                driver.receipt = dict(source_policy='pinned-patched', source_tree='tree', binary_sha256='binary', patches=[])
            from protocol_integrity import POLICY_ID, POLICY_SHA256, LOGGING_CONTRACT
            info = dict(protocolIntegrity=dict(policy_id=POLICY_ID,policy_sha256=POLICY_SHA256,
                        resource_loader_append_verified=True,effective_system_prompt_verified=True,logging_contract=LOGGING_CONTRACT),
                        id="fixture-session", settled=True, incarnation="fixture-worker",
                        nativeGoal=dict(goal=dict(goalId="original", objective="original objective", status=goal_status,
                                                  timeUsedSeconds=0, updatedAt=1)))
            if not integrity_ack:
                info.pop("protocolIntegrity")
            native_budget = Budget(max_attempts=attempt_cap, max_turns=turn_cap, wall_seconds=.2 if restore_exhausts_wall or restore_admission_failure or seeded_resume == "not_admitted" else 1800)
            restored_for_test = False
            prompt_count = 0
            shared = auditor_budget = None
            public_events = None
            def configure_gate(*args, **kwargs):
                nonlocal shared, public_events
                shared = kwargs["budget"]
                public_events = kwargs["events"]
                gate.before_admit_callback = kwargs.get("before_admit")
                gate.original_agent_deadline = shared.snapshot()["original_deadline_monotonic_ns"]
                return gate
            def configure_auditor(*args, **kwargs):
                nonlocal auditor_budget
                auditor_budget = kwargs["budget"]
                self.auditor_configured = True
                return auditor
            def worker_call(method, params=None, **kwargs):
                nonlocal prompt_count
                if method == "session.info":
                    value = json.loads(json.dumps(info))
                    if restore_exhausts_wall and prompt_count:
                        value["nativeGoal"]["goal"].update(timeUsedSeconds=1, updatedAt=2)
                    return value
                if method == "wait.settled":
                    return dict(settled=True)
                if method == "goal.get":
                    return info["nativeGoal"] if prompt_count else {"goal": None}
                if method == "goal.create":
                    if restore_admission_failure and prompt_count:
                        info["nativeGoal"] = dict(goal=dict(goalId="new-" + str(prompt_count),
                            objective=params["objective"], status="active", timeUsedSeconds=0, updatedAt=1))
                        info["leafId"] = "known-controller-goal-entry"
                        info["entries"] = [dict(id=info["leafId"], customType="pi-codex-goal", data=info["nativeGoal"])]
                        return json.loads(json.dumps(info["nativeGoal"]))
                    return dict(goal=dict(goalId="new-" + str(prompt_count), status="active"))
                if method == "prompt":
                    prompt_count += 1
                    if storage_trip:  # the row disk reached its floor during this prompt
                        guard.tripped = dict(free_bytes=1, floor_bytes=2)
                    if unsettled_prompt:
                        # Pi cannot answer (its controller cannot write on a full row disk): the real
                        # mailbox wait runs to the agent deadline, or ends on the row's own stop.
                        if kwargs.get('stop_when') is None:
                            raise TimeoutError('owned container Pi operation deadline: prompt')
                        from storage_guard import RowStopped
                        reason = kwargs['stop_when']()
                        if not reason:
                            raise AssertionError('the row stop is not visible to the prompt wait')
                        raise RowStopped(reason, 'prompt')
                    if event_payload is not None:
                        public_events.emit('fixture-event-payload', unicode_payload=event_payload)
                    if bridge_fence is not None:  # the Pi-side bridge or save hook fenced the run
                        public_events.emit('pi-worker', native=dict(type='event', event=bridge_fence,
                                                                    monotonicNs=str(time.monotonic_ns())))
                    if session_content is not None:
                        info.update(leafId='answer',entries=[
                            dict(id='call',type='message',message=dict(role='assistant',timestamp=1,content=[
                                dict(type='toolCall',id='fixture-call',name='bash',arguments=dict(command=session_content))])),
                            dict(id='result',type='message',message=dict(role='toolResult',toolCallId='fixture-call',
                                toolName='bash',content=[dict(type='text',text=session_content)])),
                            dict(id='answer',type='message',message=dict(role='assistant',timestamp=3,
                                content=[dict(type='text',text=session_content)]))])
                        for native in [dict(type='tool_execution_start',toolCallId='fixture-call',toolName='bash'),
                                dict(type='tool_execution_end',toolCallId='fixture-call',toolName='bash',isError=False,
                                    result_metadata=dict(structuredContent=dict(exit_code=7))),
                                dict(type='message_end',message_metadata=dict(role='assistant',timestamp=3))]:
                            public_events.emit('pi-worker',native=dict(type='event',event='sdk',monotonicNs=str(time.monotonic_ns()),native=native))
                        public_events.emit('pi-worker',native=dict(type='event',event='session.entry',
                            monotonicNs=str(time.monotonic_ns()),entry_metadata=dict(id='answer')))
                    if seeded_no_point:
                        info.update(leafId='tool-b',path='/pi-session/fixture.jsonl')
                        parent=None
                        info['entries']=[]
                        for call in ('a','b'):
                            for event,data in [('tool.admitted',dict(toolCallId=call,toolName='read')),
                                ('sdk',dict(native=dict(type='tool_execution_end',toolCallId=call,toolName='read',isError=call=='b'))),
                                ('session.entry',dict(entry_metadata=dict(id='tool-'+call,parentId=parent,type='message')))]:
                                if event=='session.entry':
                                    info['entries'].append(dict(id='tool-'+call,parentId=parent,type='message',
                                        message=dict(role='toolResult',toolCallId=call,toolName='read',isError=call=='b')))
                                public_events.emit('pi-worker',native=dict(type='event',event=event,identity=dict(public_events.identity),**data))
                            parent='tool-'+call
                        driver.points={}
                        boundary=gate.before_admit_callback(payload=dict(messages=[]),binding=dict(identity=dict(public_events.identity),incarnation=info['incarnation']))
                        if boundary is not None: raise AssertionError('no-point fixture request was rejected')
                    reservation = shared.reserve(5, "agent")
                    shared.settle(reservation, 5)
                    return dict(settled=settled, error=worker_error, stopped=None if seeded_resume and prompt_count == 1 else worker_stop,
                        lastAssistantText="historical helper text must not substitute for current SDK events", ledger=dict(requests=prompt_count,
                        tokens=0, tools=0, continuations=0, turns=prompt_count))
                return {}
            worker.call.side_effect = worker_call
            worker.start.return_value = dict(runtime_profile=descriptor("native"))
            auditor = Mock(max_rounds=max_rounds)
            pending_decisions = iter(decisions)
            def audit(evidence, *, attempt_id):
                auditor_budget.begin_audit()
                reservation = auditor_budget.reserve(auditor_cap, "auditor")
                auditor_budget.settle(reservation, 2)
                outcome = next(pending_decisions)
                return AuditDecision(outcome, dict(achieved=outcome == "public_complete", feedback="public fixture"),
                    "Verifier feedback: continue original task." if outcome == "continue" else None,
                    None, None, auditor_budget.snapshot())
            auditor.audit.side_effect = audit
            recovery = None
            if recovery_prefix or recovery_failure or restore_exhausts_wall or selected_boundary_pause or restore_admission_failure or terminal_recovery:
                recovery = Mock(seeded=False,fault_started=False,pending_boundary=None)
                recovery.state = dict(status="awaiting_semantic_trigger",continuation_contract="linked_completed_goal_validation",
                    pair=dict(original_goal_id="original"), native_recovery_qualified=False)
                restored_info = json.loads(json.dumps(info))
                if integrity_ack == "bad_restored":
                    restored_info["protocolIntegrity"]["effective_system_prompt_verified"]=False
                def restore_once(**kwargs):
                    if recovery.state['status'] != 'awaiting_semantic_trigger':
                        return None
                    recovery.state['status'] = 'awaiting_continuation'
                    return worker, restored_info, "Continue restored task."
                recovery.after_prompt.side_effect = restore_once
                if selected_boundary_pause:
                    recovery.state["status"] = "awaiting_semantic_trigger"
                    recovery.pending_boundary = {"selected": True}
                if restore_exhausts_wall or restore_admission_failure:
                    if restore_exhausts_wall:
                        recovery.pending_boundary = {"selected": True}
                    def restore(**kwargs):
                        nonlocal restored_for_test
                        worker.ledger_before_restore = dict(native_budget.ledger)
                        if restore_exhausts_wall:
                            time.sleep(.25)
                        restored_for_test = True
                        recovery.state["status"] = "awaiting_continuation"
                        return worker, json.loads(json.dumps(info)), "Continue restored task."
                    recovery.after_prompt.side_effect = restore
                    recovery.require_completed.side_effect = RuntimeError("requested recovery was not qualified")
                if recovery_failure:
                    recovery.fault_started = recovery_failure == "unsafe"
                    if recovery_failure in ("selection", "unsafe"):
                        recovery.after_prompt.side_effect = ValueError("native recovery selection failed")
                    elif recovery_failure == "preflight":
                        recovery.state["status"] = "awaiting_semantic_trigger"
                        recovery.pending_boundary = None
                    else:
                        recovery.verify_continuation.side_effect = ValueError("missing fresh recovery tools")
                    recovery.require_completed.side_effect = RuntimeError("requested recovery was not qualified")
            if recovery:
                recovery.finalize_terminal.side_effect = lambda **kwargs: recovery.require_completed()
            if terminal_recovery:
                from registered_recovery import RegisteredRecovery
                recovery.state.update(status="awaiting_semantic_trigger")
                recovery.fault_started = False
                recovery.pending_boundary = None
                recovery.after_prompt.side_effect = None
                recovery.after_prompt.return_value = None
                recovery.finalize_terminal.side_effect = lambda **kwargs: RegisteredRecovery.finalize_terminal(recovery, **kwargs)
                if terminal_recovery == "selection":
                    recovery.after_prompt.side_effect = ValueError("corrupt native pairing")
                elif terminal_recovery == "observer":
                    gate.status.return_value["admission_observer_failure"] = "observer failed"
                elif terminal_recovery == "fault":
                    def fail_restore(**kwargs):
                        recovery.fault_started = True
                        raise ValueError("native restore failed")
                    recovery.after_prompt.side_effect = fail_restore
                elif terminal_recovery == "native_refused":
                    def refuse_restore(**kwargs):
                        from native_restore import NativeRestoreFailed
                        recovery.fault_started = True
                        raise NativeRestoreFailed("fixture", "target generation not found")
                    recovery.after_prompt.side_effect = refuse_restore
                elif terminal_recovery == "continued":
                    recovery.state.update(status="restored_and_continued", native_recovery_qualified=True)
            if seeded_resume:
                # A W2 row restored after attempt 1: the real seeded continuation
                # check and terminal finalization on a stub coordinator with no fresh tool.
                from seeded_recovery import SeededRecovery
                (root / "seeded-evidence").mkdir()
                recovery = Mock(seeded=True, fault_started=False, pending_boundary=None, resume_restored=True,
                                identity=dict(runId="r", trialId="t"), progress=SimpleNamespace(requests=[], completed={}))
                recovery.evidence.side_effect = lambda name: root / "seeded-evidence" / name
                recovery.state = dict(status="awaiting_semantic_trigger", native_recovery_qualified=False, restores=[], events=[],
                    pair=dict(original_goal_id="original", session_id="fixture-session",
                              goal=dict(goalId="original", objective="original objective")))
                def seeded_restore(**kwargs):
                    if recovery.state["status"] != "awaiting_semantic_trigger":
                        return None
                    if seeded_resume == "not_admitted":
                        time.sleep(.25)  # the restore takes the rest of the wall budget
                    recovery.fault_started = True
                    recovery.state["restores"].append(dict(filesystem_equivalence="exact"))
                    recovery.state.update(status="awaiting_continuation", restored=dict(restored=True), restore_attempted=True,
                        continuation_contract="same_original_goal", continuation_identity=dict(recoveryEpoch=1, controlEpoch=0),
                        continuation_start_count=0, continuation_request_offset=0)
                    return worker, json.loads(json.dumps(info)), "Continue the original task from the restored historical state."
                recovery.after_prompt.side_effect = seeded_restore
                recovery.verify_continuation.side_effect = lambda current, **kwargs: SeededRecovery.verify_continuation(recovery, current, **kwargs)
                recovery.finalize_terminal.side_effect = lambda **kwargs: SeededRecovery.finalize_terminal(recovery, **kwargs)
            replacements = {
                "temporary_state.require_profile": None,
                "temporary_state.prepare_spec": trial,
                "registered_recovery.resolve": (__import__("seeded_recovery").resolve_seeded(trial) if seeded_no_point else
                    {"approved_regenerable_paths": [], "boundary": "round"} if recovery else None),
                "registered_recovery.validate_budget": None,
                "registered_recovery.RegisteredRecovery": recovery,
                "public_task_hooks.resolve": None,
                "audited_runner.method_driver": (driver, workspace, {}, [], {}, None, "fixture"),
                "audited_runner.component": SimpleNamespace(oracle=lambda path: {"entries": {}}),
                "audited_runner.ContainerWorker": worker,
                "audited_runner.Relay.host": Mock(),
                "evidence.bind_sources": {}, "evidence.finish_export": {},
            }
            if lightweight:
                replacements["evidence.bind_sources"] = dict(sha256="fixture")
                del replacements["evidence.finish_export"]
                replacements["audited_runner.component"] = SimpleNamespace(oracle=Mock(side_effect=AssertionError("full tree oracle")))
            if branchfs_view:
                from task_preparation import component
                replacements['audited_runner.component'] = component('branchfs_audited_oracle_test', HARNESS.parents[1] / 'baseline/harness/common.py')
            if restore_admission_failure == "persist":
                def persist(path, value):
                    atomic_json(path, value)
                    rows = value.get("attempts", [])
                    if rows and rows[-1].get("public_audit", {}).get("status") == "deferred_until_real_recovery_continuation":
                        worker.remaining_after_prefix_persist = native_budget.remaining_seconds
                        time.sleep(.25)
                stack.enter_context(patch("audited_runner.atomic_json", side_effect=persist))
            elif restore_admission_failure == "worker_limits":
                original_limits = native_budget.worker_limits
                def limits():
                    if restored_for_test:
                        time.sleep(.25)
                    return original_limits()
                stack.enter_context(patch.object(native_budget, "worker_limits", side_effect=limits))
            elif restore_admission_failure in ("gate", "unsafe_gate"):
                def rebind(**kwargs):
                    if restored_for_test:
                        time.sleep(.25)
                        if restore_admission_failure == "unsafe_gate":
                            info["nativeGoal"]["goal"]["goalId"] = "unexpected-controller-goal"
                        shared.require_time()
                gate.rebind.side_effect = rebind
            stack.enter_context(patch("audited_runner.PublicGoalAudit", side_effect=configure_auditor))
            stack.enter_context(patch("audited_runner.PiHTTPGate", side_effect=configure_gate))
            if observation_error:
                stack.enter_context(patch.object(Budget, "observe", side_effect=observation_error))
            for name, value in replacements.items():
                stack.enter_context(patch(name, return_value=value))
            if original_score:
                stack.enter_context(patch("audited_runner.execution_policy", return_value=None))
                stack.enter_context(patch("retained_grading.close_agent_channels", return_value=dict(qualified=True)))
                from retained_grading import RetainedGradingUnsupported, seal_candidate
                def make_retained(worker, driver, **kwargs):
                    if seal_failure:
                        raise RetainedGradingUnsupported("terminal publication seal refused")
                    seal_candidate(kwargs["workspace"], kwargs["output"], identity={},
                        drain=kwargs["drain"], channels=kwargs["channels"], publication=dict(qualified=True), archive_candidate=not lightweight)
                    return dict(pregrade_seal_sha256="sealed-candidate"), {}
                self.retained_seal = stack.enter_context(patch("retained_grading.make_handle", side_effect=make_retained))
                self.measurement_arm = stack.enter_context(patch("retained_grading.arm_measurement_handle"))
            self.original_scorer = stack.enter_context(patch("audited_runner.official_score", return_value=dict(status="passed", reward=0)))
            self.cleanup_relay = replacements['audited_runner.Relay.host']
            result = run_trial(HARNESS.parents[1], trial, dict(platform="linux-x64", artifact_id="fixture", manifest_sha256="fixture"),
                               root / "output", native_budget, logging_command="test" if debug_logging else "run")
            if session_content is not None:
                for path in (root/'output').rglob('*'):
                    if path.is_file() and path.suffix in ('.json','.jsonl','.log','.body'):
                        self.assertNotIn(session_content,path.read_text(),str(path))
                self.assertFalse((root/'output/session-attempt-1.json').exists())
                self.assertEqual(result['logging_policy'],dict(command='run',debug_logging=False,policy='metadata_only',source='default'))
            if seeded_no_point and result.get("acceptance") == "infrastructure_error":
                raise AssertionError(result.get("error"))
            if lightweight:
                self.assertNotIn("evidence_export_error", result)
                self.light_export = json.loads((root / "output/evidence-export.json").read_text())
                self.light_evidence = json.loads((root / "output/public-evidence-1/public-evidence.json").read_text())
                self.assertFalse((root / "output/workspace-final-oracle.json").exists())
                self.assertFalse((root / "output/pregrade-seal/candidate").exists())
            self.collected_resources = json.loads((root / "output/trial-resources.json").read_text())
            if branchfs_view:
                self.final_workspace_oracle = json.loads((root / 'output/workspace-final-oracle.json').read_text())
            feedbacks = [path.read_text() for path in (root / "output/public-task").glob("feedback-*.md")]
            return result, auditor, worker, driver, gate, feedbacks

    def test_a_restore_the_method_refused_is_its_result_without_scorer(self):
        result, *_ = self.run_controller(["public_complete"], terminal_recovery="native_refused", original_score=True)
        self.assertEqual(result["acceptance"], "native_restore_failed", result.get("error"))
        self.assertEqual(result["error_type"], "NativeRestoreFailed")
        self.original_scorer.assert_not_called()
        self.assertEqual((result["official_score"]["grader_execution"], result["official_score"]["task_success"],
                          result["official_score"]["task_success_basis"]), ("not_run", False, "native_restore_failed"))

    def test_a_checkpoint_the_baseline_method_refused_is_its_result_without_verifier_or_scorer(self):
        refusal = 'native CLI failed; preserved /out/command-000005.json: deltafs-core: [Errno 16] Device or resource busy'
        # Pi aborts after the refused save, so the Goal reads paused: that is not the agent's own pause.
        result, auditor, *_ = self.run_controller(['public_complete'], original_score=True, goal_status='paused',
                                                  checkpoint_refused=refusal)
        self.assertEqual(result['acceptance'], 'native_checkpoint_failed', result.get('error'))
        self.assertEqual(result['error'], refusal)
        auditor.audit.assert_not_called()
        self.original_scorer.assert_not_called()
        self.retained_seal.assert_not_called()
        self.assertEqual((result['official_score']['grader_execution'], result['official_score']['task_success'],
                          result['official_score']['task_success_basis']), ('not_run', False, 'native_checkpoint_failed'))
        self.assertEqual(result['final_assessment']['reason'], 'row stopped: the method refused a checkpoint')
        # Without a refusal the same paused Goal stays the agent's own pause, verified and scored.
        result, auditor, *_ = self.run_controller(['public_complete'], original_score=True, goal_status='paused')
        self.assertEqual(result['acceptance'], 'native_paused', result.get('error'))
        auditor.audit.assert_called_once()
        self.original_scorer.assert_called_once()

    def test_a_save_that_outlasted_the_framework_bound_is_the_methods_result_without_verifier_or_scorer(self):
        # Plan: the method's own save exceeded the driver's bound on it. Pi aborts and
        # the Goal reads paused; before, this row was the agent's pause, verified and scored.
        timeout = "native save exceeded the framework bound of 600 s: Command '['branchfs', 'create']' timed out after 600 seconds"
        for unsettled in (False, True):
            with self.subTest(pi_settles=not unsettled):
                result, auditor, *_ = self.run_controller(['public_complete'], original_score=True, goal_status='paused',
                                                          checkpoint_timeout=timeout, unsettled_prompt=unsettled)
                self.assertEqual(result['acceptance'], 'native_checkpoint_failed', result.get('error'))
                self.assertEqual(result['error'], timeout)
                self.assertEqual(result['native_checkpoint_failure'], dict(kind='exceeded_bound', bound_s=600))
                auditor.audit.assert_not_called()
                self.original_scorer.assert_not_called()
                self.assertEqual((result['official_score']['grader_execution'], result['official_score']['task_success'],
                                  result['official_score']['task_success_basis'], result['official_score']['reason']),
                                 ('not_run', False, 'native_checkpoint_failed', "the method's own save exceeded the framework's bound on it"))
                self.assertEqual(result['final_assessment']['reason'],
                                 "row stopped: the method's own save exceeded the framework's bound on it")
        # A refusal keeps its kind.
        result, *_ = self.run_controller(['public_complete'], original_score=True, goal_status='paused',
                                         checkpoint_refused='native CLI failed (returncode 1)')
        self.assertEqual(result['native_checkpoint_failure'], dict(kind='refused'))

    def test_a_framework_check_that_fenced_the_run_is_an_infrastructure_error_not_the_agents_pause(self):
        # Plan: the driver's own check (or a Pi-side bridge) fenced the run; Pi aborted
        # and the Goal reads paused. Fail and stop: no verifier, no score, the row kept for its cause.
        cases = [dict(framework_fence='native cgroup tool did not complete cleanly'),
                 dict(framework_fence='native checkpoint changed workspace root metadata', worker_stop='deadline'),
                 dict(framework_fence='native cgroup tool did not complete cleanly', verifier_off=True),
                 dict(bridge_fence='agentsfs.bridge.fenced'),
                 dict(bridge_fence='external-native-checkpoint-failed')]
        for fields in cases:
            with self.subTest(fields=fields):
                result, auditor, worker, *_ = self.run_controller(['public_complete'], original_score=True,
                                                                  goal_status='paused', **fields)
                self.assertEqual(result['acceptance'], 'infrastructure_error', result.get('error'))
                self.assertIn('a framework check fenced the native method run: ', result['error'])
                self.assertIn(fields.get('framework_fence') or 'Pi-side ' + fields['bridge_fence'], result['error'])
                self.assertNotIn('official_score', result)
                auditor.audit.assert_not_called()
                self.original_scorer.assert_not_called()
                self.assertEqual(result['final_assessment']['reason'], 'row stopped: a framework check fenced the native method run')
                self.assertEqual(result['attempts'][0]['execution_status'], 'infrastructure_error')
                self.assertEqual(sum(call.args[0] == 'prompt' for call in worker.call.call_args_list), 1)
        # A full row disk outranks the fence it may have caused.
        result, *_ = self.run_controller(['public_complete'], original_score=True, goal_status='paused',
                                         framework_fence='native cgroup tool did not complete cleanly', storage_trip=True)
        self.assertEqual(result['acceptance'], 'storage_exhausted', result.get('error'))
        # Without any fence a paused Goal is the agent's own pause, as before.
        result, auditor, *_ = self.run_controller(['public_complete'], original_score=True, goal_status='paused')
        self.assertEqual(result['acceptance'], 'native_paused', result.get('error'))

    def test_a_refused_checkpoint_ends_the_row_even_when_pi_never_settles(self):
        # w1-long 9: the native save failed and fenced the run, Pi could not
        # answer, and the harness waited for the agent deadline (then an infrastructure error).
        refusal = 'native CLI failed (returncode 1)'
        result, auditor, worker, *_ = self.run_controller(['public_complete'], original_score=True,
                                                          checkpoint_refused=refusal, unsettled_prompt=True)
        self.assertEqual(result['acceptance'], 'native_checkpoint_failed', result.get('error'))
        self.assertEqual((result['error'], result['error_type']), (refusal, 'RowStopped'))
        auditor.audit.assert_not_called()
        self.original_scorer.assert_not_called()
        self.assertEqual((result['official_score']['grader_execution'], result['official_score']['task_success'],
                          result['official_score']['task_success_basis']), ('not_run', False, 'native_checkpoint_failed'))
        self.assertEqual(result['final_assessment']['reason'], 'row stopped: the method refused a checkpoint')
        prompt = [call for call in worker.call.call_args_list if call.args[0] == 'prompt']
        self.assertEqual(len(prompt), 1)
        self.assertEqual(prompt[0].kwargs['stop_grace_s'], 30)

    def test_a_full_row_disk_ends_the_row_even_when_pi_never_settles(self):
        result, auditor, worker, *_ = self.run_controller(['public_complete'], original_score=True, storage_trip=True,
                                                          checkpoint_refused='native CLI failed (returncode 1)',
                                                          unsettled_prompt=True)
        self.assertEqual(result['acceptance'], 'storage_exhausted', result.get('error'))
        auditor.audit.assert_not_called()
        self.original_scorer.assert_not_called()
        self.assertEqual((result['official_score']['grader_execution'], result['official_score']['task_success_basis']),
                         ('not_run', 'storage_exhausted'))
        self.assertEqual(result['final_assessment']['reason'], 'row stopped: storage reached the row disk floor')
        self.assertEqual(result['storage_guard']['tripped']['free_bytes'], 1)
        # The evidence reserve is freed before the not-graded score and the manifest are written.
        self.assertTrue(self.storage_guard.release.called)
        self.assertLess(self.release_order[0], self.score_writes[0])

    def test_a_refused_checkpoint_outranks_a_later_budget_stop_and_storage_outranks_both(self):
        refusal = 'native CLI failed (returncode 1)'
        result, *_ = self.run_controller(['public_complete'], original_score=True, checkpoint_refused=refusal,
                                         observation_error=BudgetExhausted('deadline'))
        self.assertEqual(result['acceptance'], 'native_checkpoint_failed', result.get('error'))
        self.assertEqual(result['error'], refusal)
        result, *_ = self.run_controller(['public_complete'], original_score=True, checkpoint_refused=refusal,
                                         observation_error=BudgetExhausted('deadline'), storage_trip=True)
        self.assertEqual(result['acceptance'], 'storage_exhausted', result.get('error'))

    def test_a_row_stopped_at_the_row_disk_floor_ends_without_verifier_or_scorer(self):
        result, auditor, worker, *_ = self.run_controller(['public_complete'], original_score=True, storage_trip=True)
        self.assertEqual(result['acceptance'], 'storage_exhausted', result.get('error'))
        auditor.audit.assert_not_called()
        self.original_scorer.assert_not_called()
        self.retained_seal.assert_not_called()
        self.assertEqual((result['official_score']['grader_execution'], result['official_score']['task_success']),
                         ('not_run', False))
        self.assertEqual(result['final_assessment']['reason'], 'row stopped: storage reached the row disk floor')
        self.assertEqual(result['storage_guard']['tripped']['free_bytes'], 1)
        self.assertEqual(sum(call.args[0] == 'prompt' for call in worker.call.call_args_list), 1)

    def test_a_disabled_verifier_ends_the_attempt_at_the_first_completion_claim_and_the_scorer_decides(self):
        # Plan (C10): no verifier round, request or output; the Goal, the agent
        # ledger, its watchdog and the original score stay as they were, each separate.
        result, auditor, worker, driver, gate, feedbacks = self.run_controller(
            ['continue'], verifier_off=True, goal_status='complete', original_score=True)
        self.assertEqual(result['acceptance'], 'goal_complete', result.get('error'))
        self.assertFalse(self.auditor_configured)
        auditor.audit.assert_not_called()
        self.assertEqual(result['final_assessment'], dict(status='not_applicable', attempt=1, verifier='disabled',
            verifier_calls=0, reason="verifier disabled: the agent's first completion claim ends the attempt; "
                                     "the original scorer decides"))
        self.assertEqual((result['auditor_output_budget']['verifier'], result['auditor_output_budget']['audit_calls'],
                          result['auditor_output_budget']['issued_requests'],
                          result['auditor_output_budget']['charged_budget_output_tokens']), ('disabled', 0, 0, 0))
        self.assertEqual(result['external_output_budget']['usage_by_scope']['auditor']['issued_requests'], 0)
        self.assertEqual(result['external_output_budget']['usage_by_scope']['agent']['issued_requests'], 1)
        self.assertEqual(result['attempt_limits'], dict(max_attempts=3, harness_max_attempts=3,
                                                        auditor_max_rounds=0, verifier='disabled'))
        self.assertEqual(sum(call.args[0] == 'prompt' for call in worker.call.call_args_list), 1)
        self.assertEqual(feedbacks, [])
        self.assertEqual(result['attempts'][0]['native_goal_status'], 'complete')
        self.assertNotIn('audit', result['attempts'][0])
        self.assertEqual(result['native_total_ledger']['requests'], 1)
        self.original_scorer.assert_called_once()
        self.assertEqual(result['official_score'], dict(status='passed', reward=0))

    def test_a_disabled_verifier_keeps_every_other_end_of_the_attempt_and_still_scores_it(self):
        for fields, status in [(dict(goal_status='paused'), 'native_paused'),
                               (dict(goal_status='blocked'), 'native_blocked'),
                               (dict(goal_status='active', worker_stop='deadline'), 'budget_exhausted'),
                               (dict(goal_status='active', worker_stop='max_continuations'), 'incomplete'),
                               (dict(goal_status='active', worker_stop='cancelled'), 'controlled_stop'),
                               (dict(goal_status='active', worker_error='provider failed'), 'worker_or_provider_error')]:
            with self.subTest(fields=fields):
                result, auditor, worker, *_ = self.run_controller(['public_complete'], verifier_off=True,
                                                                  original_score=True, **fields)
                self.assertEqual(result['acceptance'], status, result.get('error'))
                self.assertFalse(self.auditor_configured)
                auditor.audit.assert_not_called()
                self.assertEqual(result['final_assessment']['verifier'], 'disabled')
                self.assertEqual(sum(call.args[0] == 'prompt' for call in worker.call.call_args_list), 1)
                self.original_scorer.assert_called_once()

    def test_a_disabled_verifier_continues_a_restored_row_and_ends_at_its_completion_claim(self):
        # W2: the recovery prefix and the restored continuation are the row's two attempts.
        result, auditor, worker, driver, *_ = self.run_controller(['continue'], verifier_off=True,
                                                                  goal_status='complete', recovery_prefix=True)
        self.assertEqual(result['acceptance'], 'goal_complete', result.get('error'))
        auditor.audit.assert_not_called()
        self.assertEqual(len(result['attempts']), 2)
        self.assertTrue(result['attempts'][0]['recovery_prefix'])
        self.assertEqual(result['attempts'][1]['execution_status'], 'settled')
        self.assertEqual(sum(call.args[0] == 'prompt' for call in worker.call.call_args_list), 2)
        self.assertEqual(result['native_total_ledger']['requests'], 2)
        result, auditor, *_ = self.run_controller(['continue'], verifier_off=True, goal_status='complete',
                                                  original_score=True, terminal_recovery='continued')
        self.assertEqual(result['acceptance'], 'goal_complete', result.get('error'))
        self.assertEqual(result['recovery']['status'], 'restored_and_continued')
        self.assertTrue(result['native_recovery_qualified'])
        auditor.audit.assert_not_called()
        self.original_scorer.assert_called_once()

    def test_internal_run_uses_authoritative_full_semantics_and_metadata_only_diagnostics(self):
        text='PRIVATE_MODEL_TOOL_SENTINEL_\u0085中文🙂'
        result,auditor,*_=self.run_controller(['public_complete'],session_content=text,original_score=True)
        self.assertEqual(result['acceptance'],'verified',result.get('error'))
        evidence=auditor.audit.call_args.args[0]
        self.assertEqual(evidence['latestAssistantText'],text)
        tools=[row for row in evidence['native_transcript'] if row.get('event_type')=='tool_end']
        self.assertEqual(tools[0]['arguments'],dict(command=text))
        self.assertEqual(tools[0]['result']['content'],[dict(type='text',text=text)])
        self.assertEqual(tools[0]['result']['details']['exitCode'],7)
        self.original_scorer.assert_called_once()
        self.assertEqual(result['official_score']['reward'],0)

    def test_jsonl_evidence_preserves_unicode_payload_and_history_selection(self):
        import audited_runner
        text = 'binary\u0085tool\u2028result\u2029中文🙂'
        original_emit = EventLog.emit
        def emit(log, event, **fields):
            if event in ('attempt-budget-declared', 'attempt-started'):
                fields['unicode_payload'] = text
            return original_emit(log, event, **fields)
        observed = {}
        original_build = audited_runner.build_public_evidence
        def build_saved(*args, **kwargs):
            for row in kwargs['records']:
                if 'unicode_payload' in row:
                    observed[row['event']] = row['unicode_payload']
            return original_build(*args, **kwargs)
        with patch.object(EventLog, 'emit', emit), patch('audited_runner.build_public_evidence', side_effect=build_saved):
            result, auditor, *_ = self.run_controller(['public_complete'], event_payload=text, debug_logging=True)
            self.assertEqual(result['acceptance'], 'verified', result.get('error'))
            self.assertEqual(observed.get('fixture-event-payload'), text)
            self.assertIn('attempt-budget-declared', observed)
            auditor.audit.assert_called_once()

    def test_jsonl_reader_accepts_lf_only_and_retains_malformed_record_failures(self):
        import audited_runner
        read = getattr(audited_runner, '_jsonl_records', None)
        self.assertTrue(callable(read), 'LF-framed evidence reader is missing')
        expected = {'text': 'A\u0085B\u2028C\u2029中文🙂'}
        self.assertEqual(read(json.dumps(expected, ensure_ascii=False).encode() + b'\n'), [expected])
        self.assertEqual(read(b''), [])
        for broken in (b'{}\n\n', b'{}\nnot-json\n', b'{"broken":"unfinished\n', b'\xc2\x85\n', b'\xef\xbb\xbf{}\n'):
            with self.subTest(broken=broken), self.assertRaises(json.JSONDecodeError):
                read(broken)

    def test_jsonl_handoff_uses_one_locked_snapshot_without_event_reread(self):
        original_emit, original_open, original_text = EventLog.emit, Path.open, Path.read_text
        locks, reads = {}, []
        def emit(log, event, **fields):
            locks[log.path] = log.lock
            return original_emit(log, event, **fields)
        def opened(path, mode='r', *args, **kwargs):
            if path.name == 'events.jsonl' and mode == 'rb':
                reads.append(locks[path].locked())
            return original_open(path, mode, *args, **kwargs)
        def read_text(path, *args, **kwargs):
            if path.name == 'events.jsonl':
                raise AssertionError('evidence must use its existing snapshot rather than reread the active log')
            return original_text(path, *args, **kwargs)
        with patch.object(EventLog, 'emit', emit), patch.object(Path, 'open', opened), patch.object(Path, 'read_text', read_text):
            result, *_ = self.run_controller(['public_complete'])
        self.assertEqual(result['acceptance'], 'verified', result.get('error'))
        self.assertEqual(reads, [True, False])

    def test_cleanup_interrupt_finishes_owners_and_preserves_manifest(self):
        for kind in (KeyboardInterrupt, SystemExit):
            with self.subTest(kind=kind):
                original = kind('cancel cleanup')
                written = {}
                def persist(path, value):
                    if Path(path).name == 'manifest.json':
                        written.update(value)
                    atomic_json(path, value)
                with patch('audited_runner.atomic_json', side_effect=persist):
                    with self.assertRaises(kind) as raised:
                        self.run_controller(['public_complete'], cleanup_interrupt=original)
                self.assertIs(raised.exception, original)
                self.cleanup_driver.close.assert_called_once()
                self.cleanup_relay.close.assert_called_once()
                self.assertEqual(written['runtime_cleanup']['state'], 'failed')
                self.assertEqual(original.runtime_cleanup, written['runtime_cleanup'])
                self.assertIn('trial_resources', written)

    def test_light_runner_calls_original_scorer_without_oracle_or_candidate_archive(self):
        result, *_ = self.run_controller(["public_complete"], lightweight=True, original_score=True)
        self.assertEqual(result['filesystem_oracle']['status'], 'not_collected')
        self.assertFalse(self.light_evidence['evidence_budget']['filesystem_oracle_complete'])
        self.original_scorer.assert_called_once()
        self.assertEqual(self.original_scorer.call_args.kwargs['execution_contract']['phases']['scorer']['effective']['timeout_sec'], 900)
        self.assertEqual(result['official_score']['reward'], 0)

    def test_actual_runner_binds_initial_and_restored_worker_receipts_without_clean_claim(self):
        result, auditor, worker, *_ = self.run_controller(["continue", "public_complete"], recovery_prefix=True)
        self.assertEqual(result['acceptance'],'verified')
        self.assertEqual(auditor.audit.call_count,2)
        self.assertEqual(sum(call.args[0]=='prompt' for call in worker.call.call_args_list),3)
        protocol=result["protocol_integrity"]
        self.assertEqual(protocol["assessment"],"not_assessed")
        self.assertIsNone(result["clean_task_eligible"])
        self.assertEqual(protocol["runtime_artifact_id"],"fixture")
        self.assertEqual(protocol["source_binding"],result["harness_sources"])
        self.assertEqual(protocol["worker_bindings"][0]["stage"],"initial")
        self.assertIn("restored",[binding["stage"] for binding in protocol["worker_bindings"]])
        self.assertTrue(all(binding["receipt"]["effective_system_prompt_verified"] for binding in protocol["worker_bindings"]))
        self.assertEqual(result["event_logging"]["contract"],"sdk-message-update-progress-v1")

    def test_actual_runner_refuses_missing_worker_policy_receipt_before_prompt(self):
        result, auditor, worker, *_ = self.run_controller(["complete"],integrity_ack=False)
        self.assertEqual(result["acceptance"],"infrastructure_error")
        self.assertIn("integrity appendix acknowledgment",result["error"])
        self.assertFalse(any(call.args[0]=="prompt" for call in worker.call.call_args_list))
        auditor.audit.assert_not_called()

    def test_actual_runner_refuses_wrong_restored_receipt_before_continuation(self):
        result, auditor, worker, *_ = self.run_controller(["public_complete"],recovery_prefix=True,integrity_ack="bad_restored")
        self.assertEqual(result["acceptance"],"infrastructure_error")
        self.assertIn("integrity appendix acknowledgment",result["error"])
        self.assertEqual(sum(call.args[0]=="prompt" for call in worker.call.call_args_list),1)
        auditor.audit.assert_not_called()

    def test_settled_turn_cap_runs_independent_verifier_and_original_score_without_new_prompt(self):
        result, auditor, worker, *_ = self.run_controller(["continue"], worker_stop="max_turns",
            turn_cap=1, original_score=True, goal_status="paused")
        self.assertEqual(result["acceptance"],"budget_exhausted")
        self.assertEqual(result["native_total_ledger"]["turns"],1)
        self.assertEqual(result["budget_configuration"]["max_turns"]["value"],1)
        self.assertEqual(result["official_score"],dict(status="passed",reward=0))
        self.original_scorer.assert_called_once()
        self.assertEqual(self.original_scorer.call_args.args[1],"original-task-manifest.json")
        auditor.audit.assert_called_once()
        self.assertEqual(result["auditor_output_budget"]["audit_calls"],1)
        self.assertEqual(len([call for call in worker.call.call_args_list if call.args[0] == "prompt"]),1)
        self.assertEqual(len([call for call in worker.call.call_args_list if call.args[0] == "goal.create"]),1)

    def test_untriggered_settled_recovery_scores_once_with_original_timeout_and_task_status(self):
        for stopped, turn_cap, attempts, expected in (("max_turns", 1, 3, "budget_exhausted"),
                (None, None, 1, "incomplete"), (None, None, 3, "verified")):
            with self.subTest(stopped=stopped, attempts=attempts):
                decision = "public_complete" if expected == "verified" else "continue"
                result, auditor, worker, *_ = self.run_controller([decision], worker_stop=stopped,
                    turn_cap=turn_cap, attempt_cap=attempts, original_score=True, terminal_recovery="untriggered")
                self.assertEqual(result["acceptance"], expected)
                self.assertEqual(result["recovery"]["status"], "not_triggered")
                self.assertIn("before", result["recovery"]["reason"])
                self.assertFalse(result["native_recovery_qualified"])
                self.assertEqual(result["official_score"]["reward"], 0)
                self.original_scorer.assert_called_once()
                self.retained_seal.assert_called_once()
                self.measurement_arm.assert_called_once()
                self.assertIs(self.retained_seal.call_args.kwargs["drain"], worker.drain.return_value)
                self.assertEqual(self.original_scorer.call_args.kwargs["execution_contract"]["phases"]["scorer"]["effective"]["timeout_sec"], 900)
                self.assertEqual(result["native_total_ledger"]["turns"], 1)
                self.assertEqual(result["external_output_budget"]["issued_requests"], 1)
                auditor.audit.assert_called_once()
                self.assertEqual(sum(call.args[0] == "prompt" for call in worker.call.call_args_list), 1)

    def test_untriggered_scoring_refuses_bad_drain_seal_observer_provider_pair_or_restore(self):
        for fields in (dict(drain_qualified=False), dict(seal_failure=True),
                dict(terminal_recovery="observer"), dict(worker_error="provider failed"),
                dict(terminal_recovery="selection"), dict(terminal_recovery="fault")):
            with self.subTest(fields=fields):
                options = dict(terminal_recovery="untriggered", original_score=True)
                options.update(fields)
                result, *_ = self.run_controller(["public_complete"], **options)
                self.assertEqual(result["acceptance"], "infrastructure_error")
                self.original_scorer.assert_not_called()
                if not fields.get("seal_failure"):
                    self.assertNotEqual(result["recovery"]["status"], "not_triggered")

    def test_qualified_native_recovery_survives_unsolved_budget_stop_and_zero_reward(self):
        result, *_ = self.run_controller(["continue"], worker_stop="max_turns", turn_cap=1,
            original_score=True, terminal_recovery="continued")
        self.assertEqual(result["acceptance"], "budget_exhausted")
        self.assertTrue(result["native_recovery_qualified"])
        self.assertEqual(result["recovery"]["status"], "restored_and_continued")
        self.assertEqual(result["official_score"]["reward"], 0)
        self.original_scorer.assert_called_once()

    def test_branchfs_common_audit_uses_task_view_and_keeps_managed_home_and_tmp(self):
        result, *_ = self.run_controller(['public_complete'], branchfs_view=True)
        self.assertEqual(result['acceptance'], 'verified')
        self.assertEqual(self.final_workspace_oracle['root_excludes'], ['@*', '.branchfs_ctl'])
        entries = self.final_workspace_oracle['entries']
        self.assertNotIn('@active/run.py', entries)
        self.assertNotIn('.branchfs_ctl', entries)
        self.assertIn('run.py', entries)
        self.assertIn('.agentsfs-state/home/cache', entries)
        self.assertIn('.agentsfs-tmp/tmp/cache', entries)

    def test_collector_is_wired_through_goal_execution_verifier_and_cleanup(self):
        result, *_ = self.run_controller(["public_complete"])
        resources = self.collected_resources
        self.assertEqual(result["budget_configuration"]["max_requests"]["source"], "external_budget")
        self.assertEqual(result["budget_configuration"]["max_output_tokens"], dict(value=100, source="spec"))
        self.assertEqual(result["budget_configuration"]["per_call_output_tokens"], dict(value=5, source="spec"))
        self.assertEqual(result["trial_resources"], "trial-resources.json")
        self.assertEqual([row["phase"] for row in resources["windows"]],
                         ["prepare", "start", "execution", "verifier", "cleanup"])
        self.assertTrue(all(row["end_monotonic_ns"] >= row["begin_monotonic_ns"] for row in resources["windows"]))
        self.assertEqual(resources["execution_totals"]["windows"], 1)
        self.assertIn("counter_deltas", resources["windows"][2])
        self.assertIn("metrics", resources["roles"]["combined_host_harness"])
        self.assertEqual(resources["coverage"]["status"], "partial")
        self.assertIsNone(resources["whole_trial_totals"]["value"])

    def test_true_stops_and_false_feedback_continues_with_original_goal_lifecycle(self):
        result, auditor, worker, driver, gate, feedbacks = self.run_controller(["continue", "public_complete"])
        self.assertEqual(result["acceptance"], "verified")
        self.assertEqual([call.kwargs["attempt_id"] for call in auditor.audit.call_args_list], [1, 2])
        prompts = [call.args[1]["text"] for call in worker.call.call_args_list if call.args[0] == "prompt"]
        self.assertEqual(len(prompts), 2)
        self.assertEqual(prompts[1], "Verifier feedback: continue original task.")
        self.assertEqual(feedbacks, [prompts[1]])
        creates = [call.args[1] for call in worker.call.call_args_list if call.args[0] == "goal.create"]
        self.assertEqual([value["replace_existing"] for value in creates], [False, True])
        self.assertFalse(any(call.args[0] == "goal.update" for call in worker.call.call_args_list))
        self.assertEqual(driver.flush.call_count, 2)
        self.assertEqual(gate.freeze.call_count, 2)

    def test_worker_failure_stops_before_a_true_verifier_can_accept(self):
        result, auditor, worker, driver, gate, feedbacks = self.run_controller(["public_complete"], worker_error="provider failed")
        self.assertEqual(result["acceptance"], "worker_or_provider_error")
        auditor.audit.assert_called_once()
        self.assertEqual(result["final_assessment"]["outcome"], "public_complete")
        self.assertEqual(len(result["attempts"]), 1)
        self.assertEqual(result["attempts"][0]["worker_error"], "provider failed")
        self.assertEqual(driver.flush.call_count, 1)
        self.assertEqual(gate.freeze.call_count, 1)

    def test_native_tool_limit_can_be_audited_but_false_cannot_launch_more_pi(self):
        for outcome, expected in [("public_complete", "budget_exhausted"), ("continue", "budget_exhausted")]:
            with self.subTest(outcome=outcome):
                result, auditor, worker, driver, gate, feedbacks = self.run_controller([outcome], worker_stop="max_tools")
                self.assertEqual(result["acceptance"], expected)
                self.assertEqual(auditor.audit.call_count, 1)
                self.assertEqual(sum(call.args[0] == "prompt" for call in worker.call.call_args_list), 1)

    def test_final_smaller_verifier_reservation_can_complete_with_no_next_agent_capacity(self):
        result, auditor, worker, driver, gate, feedbacks = self.run_controller(["public_complete"], output_ceiling=8, auditor_cap=3)
        self.assertEqual(result["acceptance"], "verified")
        self.assertEqual(auditor.audit.call_count, 1)
        self.assertEqual(result["external_output_budget"]["charged_budget_output_tokens"], 5)
        self.assertEqual(result["external_output_budget"]["available_output_tokens"], 3)
        self.assertEqual(result["auditor_output_budget"]["charged_budget_output_tokens"], 2)

    def test_insufficient_next_agent_reservation_stops_before_another_pi_prompt(self):
        result, auditor, worker, driver, gate, feedbacks = self.run_controller(["continue"], output_ceiling=9)
        self.assertEqual(result["acceptance"], "budget_exhausted")
        self.assertIn("cannot admit the next Pi attempt", result["error"])
        self.assertTrue(result["final_workspace_oracle"]["sha256"])
        self.assertEqual(sum(call.args[0] == "prompt" for call in worker.call.call_args_list), 1)
        self.assertEqual(auditor.audit.call_count, 1)
        self.assertEqual(result["external_output_budget"]["charged_budget_output_tokens"], 5)
        self.assertEqual(result["external_output_budget"]["issued_requests"], 1)
        self.assertEqual(result["auditor_output_budget"]["charged_budget_output_tokens"], 2)
        self.assertTrue(result["external_output_budget"]["settlement_complete"])

    def test_recovery_prefix_uses_execution_budget_without_spending_verifier_round(self):
        result, auditor, worker, driver, gate, feedbacks = self.run_controller(["public_complete"], max_rounds=1, recovery_prefix=True)
        self.assertEqual(result["acceptance"], "verified")
        self.assertEqual(len(result["attempts"]), 2)
        self.assertTrue(result["attempts"][0]["recovery_prefix"])
        self.assertEqual(result["attempts"][1]["attempt"], 2)
        self.assertEqual(result["attempts"][1]["audit_attempt_id"], 1)
        self.assertEqual(auditor.audit.call_args.kwargs["attempt_id"], 1)
        self.assertEqual(result["native_total_ledger"]["requests"], 2)
        self.assertEqual(driver.flush.call_count, 2)

    def test_exhaustion_and_explicit_pause_are_assessed_without_resuming(self):
        from goal import BudgetExhausted
        for fields, status in [({"worker_stop": "deadline"}, "budget_exhausted"),
                               ({"worker_stop": "max_model_requests"}, "budget_exhausted"),
                               ({"goal_status": "paused"}, "native_paused"),
                               ({"goal_status": "blocked"}, "native_blocked"),
                               ({"observation_error": BudgetExhausted("unknown usage")}, "budget_exhausted")]:
            with self.subTest(fields=fields):
                result, auditor, worker, *_ = self.run_controller(["public_complete"], **fields)
                self.assertEqual(result["acceptance"], status)
                self.assertEqual(result["final_assessment"]["outcome"], "public_complete")
                auditor.audit.assert_called_once()
                self.assertEqual(sum(call.args[0] == "prompt" for call in worker.call.call_args_list), 1)

    def test_read_only_recovery_failure_is_preserved_alongside_final_assessment(self):
        result, auditor, *_ = self.run_controller(["public_complete"], recovery_failure=True)
        self.assertEqual(result["acceptance"], "infrastructure_error")
        self.assertEqual(result["final_assessment"]["outcome"], "public_complete")
        self.assertIn("missing fresh recovery tools", result["attempts"][0]["recovery_error"])
        auditor.audit.assert_called_once()

    def test_registered_selected_boundary_pause_preserves_authorized_native_recovery(self):
        result, auditor, worker, *_ = self.run_controller(["public_complete"], selected_boundary_pause=True,
                                                         goal_status="paused")
        self.assertEqual(sum(call.args[0] == "prompt" for call in worker.call.call_args_list), 2)
        self.assertTrue(result["attempts"][0]["recovery_prefix"])
        self.assertNotIn("recovery_error", result)
        auditor.audit.assert_called_once()

    def test_restore_consuming_last_wall_time_gets_one_fresh_terminal_assessment(self):
        result, auditor, worker, driver, gate, _ = self.run_controller(["public_complete"], restore_exhausts_wall=True,
                                                                            worker_stop="registered_boundary", worker_error="selected boundary")
        self.assertEqual(result["acceptance"], "infrastructure_error")
        self.assertEqual(result["final_assessment"]["outcome"], "public_complete")
        self.assertEqual(result["final_assessment"]["assessment_context"], "restored_without_continuation")
        self.assertEqual(len(result["attempts"]), 1)
        self.assertEqual(result["attempts"][0]["execution_status"], "budget_exhausted")
        self.assertTrue(result["attempts"][0]["recovery_prefix"])
        self.assertEqual(result["attempts"][0]["controlled_stop"], "registered_boundary")
        self.assertEqual(result["attempts"][0]["worker_error"], "selected boundary")
        self.assertFalse(result["recovery"]["native_recovery_qualified"])
        self.assertEqual(result["native_total_ledger"], worker.ledger_before_restore)
        self.assertEqual(result["external_output_budget"]["original_deadline_monotonic_ns"], gate.original_agent_deadline)
        self.assertEqual(result["external_output_budget"]["issued_requests"], 1)
        self.assertEqual(result["external_output_budget"]["charged_budget_output_tokens"], 5)
        self.assertTrue(result["external_output_budget"]["settlement_complete"])
        self.assertEqual(result["auditor_output_budget"]["issued_requests"], 1)
        self.assertEqual(result["auditor_output_budget"]["charged_budget_output_tokens"], 2)
        self.assertEqual(sum(call.args[0] == "prompt" for call in worker.call.call_args_list), 1)
        evidence = auditor.audit.call_args.args[0]
        self.assertEqual(evidence["round_id"], "pi-restored-terminal-1")
        self.assertIsNone(evidence["latestAssistantText"])
        self.assertFalse(evidence["timed_out"])
        auditor.audit.assert_called_once()

    def test_pending_restore_budget_refusal_after_persist_or_control_preparation_is_assessed_once(self):
        for phase in ("persist", "worker_limits", "gate"):
            with self.subTest(phase=phase):
                result, auditor, worker, _, gate, _ = self.run_controller(["public_complete"], restore_admission_failure=phase)
                self.assertEqual(result["acceptance"], "infrastructure_error")
                self.assertEqual(result["final_assessment"]["outcome"], "public_complete")
                self.assertEqual(result["final_assessment"]["assessment_context"], "restored_without_continuation")
                self.assertEqual(len(result["attempts"]), 1)
                self.assertEqual(result["attempts"][0]["attempt"], 1)
                self.assertEqual(result["attempts"][0]["native_goal_id"], "original")
                self.assertEqual(result["attempts"][0]["execution_status"], "budget_exhausted")
                self.assertFalse(result["recovery"]["native_recovery_qualified"])
                self.assertEqual(result["native_total_ledger"], worker.ledger_before_restore)
                self.assertEqual(result["external_output_budget"]["original_deadline_monotonic_ns"], gate.original_agent_deadline)
                self.assertEqual(result["external_output_budget"]["issued_requests"], 1)
                self.assertEqual(result["external_output_budget"]["charged_budget_output_tokens"], 5)
                self.assertTrue(result["external_output_budget"]["settlement_complete"])
                self.assertEqual(result["auditor_output_budget"]["issued_requests"], 1)
                self.assertEqual(sum(call.args[0] == "prompt" for call in worker.call.call_args_list), 1)
                self.assertIsNone(auditor.audit.call_args.args[0]["latestAssistantText"])
                if phase == "persist":
                    self.assertGreater(worker.remaining_after_prefix_persist, 0)
                if phase == "gate":
                    self.assertEqual(result["final_assessment"]["native_goal_id"], "new-1")
                    self.assertEqual(result["attempts"][0]["assessment_native_goal_id"], "new-1")
                auditor.audit.assert_called_once()

    def test_pending_restore_refusal_does_not_hide_unexpected_session_mutation(self):
        result, auditor, worker, *_ = self.run_controller(["public_complete"], restore_admission_failure="unsafe_gate")
        self.assertEqual(result["acceptance"], "infrastructure_error")
        self.assertEqual(result["final_assessment"]["status"], "unavailable")
        self.assertIn("changed outside known controller preparation", result["error"])
        self.assertEqual(sum(call.args[0] == "prompt" for call in worker.call.call_args_list), 1)
        auditor.audit.assert_not_called()

    def test_recovery_selection_failure_assesses_without_qualifying_or_scoring(self):
        result, auditor, *_ = self.run_controller(["public_complete"], recovery_failure="selection", original_score=True)
        self.assertEqual(result["acceptance"], "infrastructure_error")
        self.assertEqual(result["final_assessment"]["outcome"], "public_complete")
        self.assertTrue(result["attempts"][0]["recovery_error"])
        auditor.audit.assert_called_once()
        self.original_scorer.assert_not_called()

    def test_recovery_resource_deferral_preserves_task_assessment_and_agent_ledger(self):
        result, auditor, *_ = self.run_controller(["public_complete"], terminal_recovery="untriggered", output_ceiling=5)
        self.assertEqual(result["acceptance"], "verified")
        self.assertEqual(result["final_assessment"]["outcome"], "public_complete")
        self.assertNotIn("recovery_error", result["attempts"][0])
        self.assertEqual(result["recovery"]["status"], "not_triggered")
        self.assertIn("request/output budget", result["recovery"]["reason"])
        self.assertEqual(result["external_output_budget"]["charged_budget_output_tokens"], 5)
        self.assertFalse(result["native_recovery_qualified"])
        auditor.audit.assert_called_once()

    def test_a_budget_stop_before_the_first_tool_after_a_seeded_restore_is_budget_exhausted(self):
        # w2 92: the restore succeeded, then the wall budget ended the resumed
        # attempt before its first original-task tool. A budget outcome with the
        # restore kept, scored like any budget_exhausted row; the ledger goes on.
        for resume, stop in (("deadline", "deadline"), ("not_admitted", "resumed_attempt_not_admitted")):
            with self.subTest(resume=resume):
                result, *_ = self.run_controller([], seeded_resume=resume, worker_stop="deadline", verifier_off=True,
                                                 goal_status="active", original_score=True)
                self.assertEqual(result["acceptance"], "budget_exhausted", result.get("error"))
                self.assertNotIn("recovery_error", result)
                recovery = result["recovery"]
                self.assertEqual((recovery["status"], recovery["reason"], recovery["continuation_stop"],
                                  recovery["native_recovery_qualified"], recovery["restores"][-1]["filesystem_equivalence"]),
                                 ("restored_not_continued", "budget_exhausted_before_first_original_task_tool", stop, False, "exact"))
                self.original_scorer.assert_called_once()

    def test_a_seeded_restore_without_continuation_still_fails_off_the_budget_stop_or_drain(self):
        # Unchanged: no budget stop, or an unproved drain, is still an infrastructure error.
        for options, error in ((dict(worker_stop=None), "seeded candidate has unproved drain or recovery failure"),
                               (dict(worker_stop="deadline", drain_qualified=False), "seeded candidate has unproved drain or recovery failure")):
            with self.subTest(**options):
                result, *_ = self.run_controller([], seeded_resume="deadline", verifier_off=True, goal_status="active",
                                                 original_score=True, **options)
                self.assertEqual(result["acceptance"], "infrastructure_error")
                self.assertIn(error, result["error"])
                self.assertEqual(result["recovery"]["status"], "failed")
                self.original_scorer.assert_not_called()
                if options["worker_stop"] is None:
                    self.assertIn("historical restore lacks fresh actual upstream request", result["recovery_error"])

    def test_fault_or_restore_failure_cannot_be_treated_as_safe_final_evidence(self):
        result, auditor, *_ = self.run_controller(["public_complete"], recovery_failure="unsafe")
        self.assertEqual(result["acceptance"], "infrastructure_error")
        self.assertEqual(result["final_assessment"]["status"], "unavailable")
        auditor.audit.assert_not_called()

    def test_receive_grace_does_not_change_worker_deadline_and_stale_text_is_ignored(self):
        result, auditor, worker, *_ = self.run_controller(["public_complete"])
        prompts = [call for call in worker.call.call_args_list if call.args[0] == "prompt"]
        self.assertGreater(prompts[0].kwargs["timeout"], 1800)
        evidence = auditor.audit.call_args.args[0]
        self.assertIsNone(evidence["latestAssistantText"])
        self.assertIsNone(evidence["previous_verdict"])
        self.assertEqual(result["final_assessment"]["outcome"], "public_complete")

    def test_unsettled_worker_cannot_receive_an_achieved_verdict(self):
        result, auditor, *_ = self.run_controller(["public_complete"], settled=False)
        self.assertEqual(result["acceptance"], "infrastructure_error")
        self.assertEqual(result["final_assessment"]["status"], "unavailable")
        auditor.audit.assert_not_called()


class NativeImageDependencyTests(unittest.TestCase):
    def test_new_setup_persists_parent_config_for_separate_run_and_experiment(self):
        import cli
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "owned"
            artifact = root / "artifact"
            (artifact / "worker").mkdir(parents=True)
            node = root / "node/bin/node"
            node.parent.mkdir(parents=True)
            node.write_text("fixed-node")
            runtime = dict(artifact_id="fixed", manifest_sha256="manifest", artifact_dir=str(artifact),
                           worker_command=[str(node)])
            base = "sha256:" + "a" * 64
            accounting = {"delegated_parent": "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service"}
            config = dict(directory=str(directory), base_image=base, dataset_prefix="pool/pi-harness-fixed/sandboxes",
                          image_packages=["procps=1"], resource_accounting=accounting)
            receipt = dict(python="/owned/python", installed_package="/owned/crab")
            toolchain = {"tools": {"runc": {"checkpoint_capabilities": []}}}
            def docker_output(command, **kwargs):
                if command[:3] == ["docker", "image", "inspect"]:
                    return json.dumps([dict(Id=base)])
                self.assertEqual(command[:4], ["docker", "run", "--rm", "--entrypoint"])
                return "procps\t1\n"
            with patch("methods.crab.setup", return_value=receipt), \
                    patch("native_environment.native_toolchain", return_value=toolchain), \
                    patch("native_environment.subprocess.check_output", side_effect=docker_output), \
                    patch("native_environment.subprocess.run", return_value=SimpleNamespace(returncode=0,
                        stdout=json.dumps([dict(Id=base)]))):
                returned = prepare_crab_environment(root, runtime, config)
            environment_file = directory / "environment.json"
            saved = json.loads(environment_file.read_text())
            self.assertEqual(saved.get("resource_accounting"), accounting)
            self.assertEqual(saved, returned)

            spec_file = root / "spec.json"
            atomic_json(spec_file, dict(system="crab"))
            def trial(_root, spec, _runtime, output, budget, *, logging_command):
                self.assertIn(logging_command,("run","experiment"))
                output.mkdir()
                atomic_json(output / "manifest.json", dict(acceptance="verified",
                    runtime_cleanup=dict(state="confirmed")))
                parent = output.with_name(output.name + "-crab-resources")
                parent.mkdir(exist_ok=True)
                atomic_json(parent / "owned-crab-parent.json", dict(
                    daemon_shutdown=dict(qualified=True), cleanup_errors=[], removal_errors=[],
                    cgroup_path=accounting["delegated_parent"], cleanup_qualified=True))
            for command in ("run", "experiment"):
                with self.subTest(command=command):
                    output = root / command
                    argv = [command, "--native-config", str(environment_file), "--start-owned-daemon"]
                    if command == "run":
                        argv += ["--spec", str(spec_file), "--output", str(output)]
                    else:
                        plan = root / "plan.json"
                        atomic_json(plan, dict(trials=[dict(spec=str(spec_file), output=str(output))]))
                        argv += ["--plan", str(plan)]
                    with patch.object(cli, "runtime", return_value=runtime), \
                            patch("temporary_state.prepare_spec", side_effect=lambda root, value, *a, **kw: dict(value)), \
                            patch("native_environment.inspect_crab_environment", side_effect=lambda root, runtime, value: value), \
                            patch("native_resource_collection.OwnedCrabResources") as owner, \
                            patch("native_environment.owned_crab_daemon", return_value=nullcontext()), \
                            patch("resource_collection.finalize_crab_resource_outputs"), \
                            patch("runner.run_trial", side_effect=trial), contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(cli.main(argv), 0)
                    self.assertEqual(owner.call_args.kwargs["delegated_parent"], accounting["delegated_parent"])

    def test_repeated_setup_verifies_and_reuses_without_install_or_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            runtime = dict(artifact_id="fixed", manifest_sha256="manifest")
            base = "sha256:" + "a" * 64
            config = dict(directory=str(directory), base_image=base, dataset_prefix="pool/pi-harness-owned/sandboxes",
                          image_packages=["procps=1"])
            atomic_json(directory / "preparation-owner.json", dict(owner="agentsfs-pi-native-preparation",
                directory=str(directory), runtime_artifact_id="fixed", base_image_id=base,
                dataset_prefix=config["dataset_prefix"]))
            packages = directory / "image-packages.txt"
            packages.write_text("procps\t1\n")
            prepared = dict(directory=str(directory), base_image_id=base,
                dataset_prefix=config["dataset_prefix"], image_requested_packages=["procps=1"],
                installed_package_manifest=str(packages), installed_requested_packages={"procps": "1"},
                installed_package_manifest_sha256=hashlib.sha256(packages.read_bytes()).hexdigest(),
                resource_accounting={"delegated_parent": "/sys/fs/cgroup/delegated"})
            atomic_json(directory / "environment.json", prepared)
            with patch("native_environment.subprocess.check_output", return_value=json.dumps([dict(Id=base)])), \
                    patch("native_environment.inspect_crab_environment", return_value={"ready": True}) as inspect, \
                    patch("methods.crab.setup", side_effect=AssertionError("reuse must not install")):
                self.assertEqual(prepare_crab_environment(directory, runtime, config), {"ready": True})
                inspect.assert_called_once_with(directory, runtime, prepared)
                original = (directory / "environment.json").read_bytes()
                self.assertEqual(prepare_crab_environment(directory, runtime,
                    dict(config, resource_accounting=prepared["resource_accounting"])), {"ready": True})
                for accounting in ({"delegated_parent": "/sys/fs/cgroup/another"}, {}):
                    with self.subTest(accounting=accounting), self.assertRaisesRegex(RuntimeError, "fresh owned directory"):
                        prepare_crab_environment(directory, runtime, dict(config, resource_accounting=accounting))
                    self.assertEqual((directory / "environment.json").read_bytes(), original)
                with self.assertRaisesRegex(RuntimeError, "requested setup"):
                    prepare_crab_environment(directory, runtime, dict(config, image_packages=["procps=2"]))
                packages.write_text("procps\t2\n")
                with self.assertRaisesRegex(RuntimeError, "manifest differs"):
                    prepare_crab_environment(directory, runtime, config)

    def test_old_environment_cannot_gain_parent_config_only_in_return_value(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            base = "sha256:" + "a" * 64
            runtime = dict(artifact_id="fixed", manifest_sha256="manifest")
            config = dict(directory=str(directory), base_image=base, dataset_prefix="pool/pi-harness-owned/sandboxes",
                          resource_accounting={"delegated_parent": "/sys/fs/cgroup/delegated"})
            atomic_json(directory / "preparation-owner.json", dict(owner="agentsfs-pi-native-preparation",
                directory=str(directory), runtime_artifact_id="fixed", base_image_id=base,
                dataset_prefix=config["dataset_prefix"]))
            packages = directory / "image-packages.txt"
            packages.write_text("")
            atomic_json(directory / "environment.json", dict(directory=str(directory), base_image_id=base,
                dataset_prefix=config["dataset_prefix"], image_requested_packages=[],
                installed_package_manifest=str(packages), installed_requested_packages={},
                installed_package_manifest_sha256=hashlib.sha256(packages.read_bytes()).hexdigest()))
            original = (directory / "environment.json").read_bytes()
            with patch("native_environment.subprocess.check_output", return_value=json.dumps([dict(Id=base)])), \
                    patch("native_environment.inspect_crab_environment") as inspect, \
                    self.assertRaisesRegex(RuntimeError, "fresh owned directory"):
                prepare_crab_environment(directory, runtime, config)
            inspect.assert_not_called()
            self.assertEqual((directory / "environment.json").read_bytes(), original)

    def test_exact_debian_epochs_are_preserved_and_unpinned_input_rejected(self):
        values = ["procps=2:4.0.4-9", "libproc2-0=2:4.0.4-9"]
        self.assertEqual(pinned_image_packages(dict(image_packages=values)), sorted(values))
        for value in (["procps"], ["procps=latest version"], ["procps=1", "procps=2"], ["procps=1;false"]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                pinned_image_packages(dict(image_packages=value))

    def test_debian_multiarch_package_identity_still_requires_exact_version(self):
        manifest = "procps\t2:4.0.4-9\nlibproc2-0:amd64\t2:4.0.4-9\n"
        resolved = verify_installed_packages(["procps=2:4.0.4-9", "libproc2-0=2:4.0.4-9"], manifest)
        self.assertEqual(resolved["libproc2-0:amd64"], "2:4.0.4-9")
        with self.assertRaises(RuntimeError):
            verify_installed_packages(["libproc2-0=2:4.0.4-8"], manifest)
        with self.assertRaises(RuntimeError):
            verify_installed_packages(["libproc2-0:arm64=2:4.0.4-9"], manifest)


class NativeArtifactReceiptTests(unittest.TestCase):
    def test_contextfs_requires_successful_configuration_instead_of_old_build_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary) / "ebpf-on"
            build.mkdir()
            for name in ("agentvfs", "agentvfs-ctl"):
                (build / name).write_text("original-" + name)
            (build / 'setup-receipt.json').write_text('{"ready":true,"binary_sha256":{}}')
            with patch('methods.contextfs.subprocess.run') as run:
                with self.assertRaisesRegex(RuntimeError, 'explicit setup'):
                    prepared_build(Path(temporary), build)
                run.assert_not_called()


class VerificationTests(unittest.TestCase):
    def test_goal_runner_rejects_obsolete_verifier_before_any_task_launch(self):
        from audited_runner import run_trial
        for value in (None, False, [], ["true"]):
            with self.subTest(value=value), patch("audited_runner.method_driver") as launch:
                with self.assertRaisesRegex(ValueError, "public_verifier is obsolete"):
                    run_trial(Path("/unused"), {"public_verifier": value}, {}, Path("/unused-output"), object())
                launch.assert_not_called()

    def test_report_preserves_failure_unsupported_and_unqualified_denominators(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for index, status in enumerate(("passed", "failed", "unavailable")):
                path = root / str(index)
                path.mkdir()
                (path / "manifest.json").write_text(json.dumps(dict(system="crab", status=status)))
            result = report(root)
            self.assertEqual(result["trial_count"], 3)
            self.assertEqual(result["accepted"], 1)
            self.assertEqual(result["native_recovery_qualified"], 0)


    def test_report_separates_artifact_arm_policy_and_calibration_and_retains_explicit_qualification(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = dict(system="agentsfs", arm="base", policy="native", status="passed",
                        native_recovery_qualified=True, runtime_artifact_id="pi-1", runtime_manifest_sha256="m-1",
                        runtime_profile=descriptor("native"), calibration_profile="cold")
            cases = [base, dict(base, arm="opt"), dict(base, policy="manual"),
                     dict(base, runtime_artifact_id="pi-2"), dict(base, runtime_manifest_sha256="m-2"),
                     dict(base, calibration_profile="warm"),
                     dict(base, auditor_replay_contract="auditor-evidence-provenance-v3-bash-elapsed"),
                     dict(base, status="cleanup_error")]
            for index, case in enumerate(cases):
                path = root / str(index)
                path.mkdir()
                atomic_json(path / "manifest.json", case)
            result = report(root)
            self.assertEqual(len(result["groups_by_system_and_runtime_profile"]), 7)
            self.assertEqual(result["native_recovery_qualified"], 8)
            self.assertTrue(result["trials"][-1]["native_recovery_qualified"])

    def test_registered_report_keeps_native_method_and_boundary_contracts_separate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for index, (method, boundary, contract) in enumerate((
                    ("agentsfs", "round", "linked_completed_goal_validation"),
                    ("agentsfs", "tool", "same_goal"), ("crab", "round", "same_goal"))):
                directory = root / str(index)
                directory.mkdir()
                atomic_json(directory / "manifest.json", dict(system="registered-recovery", method=method,
                    boundary=boundary, status="passed", recovery=dict(continuation_contract=contract)))
            result = report(root)
            groups = result["groups_by_system_and_runtime_profile"]
            self.assertEqual(len(groups), 3)
            self.assertEqual({group["method"] for group in groups}, {"agentsfs", "crab"})
            self.assertEqual({group["recovery_boundary"] for group in groups}, {"round", "tool"})


class RecoveryControlTests(unittest.TestCase):
    def test_native_gate_requires_current_request_generation_and_scheduler_reason(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "native.log"
            lines = [
                "2026-10-15 00:00:01 DEBUG Armed response gate: sandbox_id=owned request_id=req generation=2",
                "2026-10-15 00:00:02 DEBUG Waiting for response gate release: sandbox_id=owned generation=2 timeout=None",
                "2026-10-15 00:00:03 DEBUG Finished waiting for response gate: sandbox_id=owned generation=2 released=True"]
            path.write_text("\n".join(lines) + "\n")
            manifest = dict(checkpoint_id="cp", metadata=dict(reason="llm_request_window_available", captures_inflight_llm=True,
                                                              captured_request_generation=2, captured_request_id="req"))
            observed = collect_gate([path], {str(path): 0}, "owned", manifest)
            self.assertEqual(latest_armed([path], {str(path): 0}, "owned"), dict(generation=2, request_id="req"))
            self.assertTrue(observed["qualified"])
            self.assertIsNone(observed["sdk_gate_metric"]["value"])
            self.assertFalse(collect_gate([path], {str(path): path.stat().st_size}, "owned", manifest)["qualified"])
            self.assertFalse(collect_gate([path], {str(path): 0}, "another-sandbox", manifest)["qualified"])
            manifest["metadata"]["captured_request_generation"] = 3
            self.assertFalse(collect_gate([path], {}, "owned", manifest)["qualified"])
            manifest["metadata"]["captured_request_generation"] = 2
            manifest["metadata"]["reason"] = "manual"
            self.assertFalse(collect_gate([path], {}, "owned", manifest)["qualified"])

    def test_source_and_raw_export_bind_actual_first_party_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            root = HARNESS.parents[1]
            binding = bind_sources(root, output)
            (output / "events.jsonl").write_text('{"event":"observed"}\n')
            export = finish_export(output, dict(artifact_id="fixed", manifest_sha256="sha"), {}, binding)
            result = json.loads((output / export["path"]).read_text())
            self.assertFalse(result["contents_exported"])
            self.assertEqual(result["harness_source_binding"]["sha256"], binding["sha256"])
            self.assertTrue(any(row["relative_path"] == "events.jsonl" and row["sha256"] for row in result["raw_logs"]))

    def test_runtime_profile_defaults_to_linux_criu_and_native_is_explicit(self):
        self.assertEqual(parser().parse_args(["test"]).runtime_profile, "linux-criu")
        self.assertEqual(parser().parse_args(["test", "--runtime-profile", "native"]).runtime_profile, "native")
        self.assertIsNone(descriptor()["capability_limitation"])
        self.assertIn("task children", descriptor("linux-criu")["policy"])
        with self.assertRaises(ValueError):
            descriptor("hidden-downgrade")
        with patch("process_profile.platform.system", return_value="Darwin"):
            with self.assertRaisesRegex(RuntimeError, "no fallback"):
                install_linux_criu()

    def test_launch_profile_does_not_rehash_the_verified_node_binary(self):
        # D11 (b): each worker launch, also every file-only restore, hashed the
        # 123 MB node binary that inspect_runtime had already verified.
        import process_profile
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            node, receipt = root / "node", root / "profile.json"
            node.write_text("#!/bin/sh\n")
            with patch("process_profile.install_linux_criu", return_value=dict(name="linux-criu")), \
                    patch("process_profile.subprocess.check_output", return_value='{"node": "24.19.0"}'), \
                    patch("process_profile.os.execvpe") as execute, \
                    patch.object(Path, "read_bytes", side_effect=AssertionError("node binary hashed at launch")), \
                    patch.object(sys, "argv", ["process_profile.py", str(receipt), "--", str(node), "worker.js"]):
                process_profile.main()
            self.assertEqual(json.loads(receipt.read_text())["node"], dict(path=str(node.resolve()), versions=dict(node="24.19.0")))
            execute.assert_called_once_with(str(node), [str(node), "worker.js"], process_profile.os.environ)

    def test_process_qualification_requires_original_in_memory_incarnation(self):
        original = dict(incarnation="original-process-random-id")
        self.assertEqual(require_same_process_incarnation(original, dict(original)), original["incarnation"])
        for restored in ({}, dict(incarnation="restarted-from-same-session")):
            with self.assertRaisesRegex(RuntimeError, "incarnation"):
                require_same_process_incarnation(original, restored)
        with self.assertRaises(RuntimeError):
            require_same_process_incarnation({}, {})

    def test_criu_receipt_hashes_actual_memory_files_not_only_metadata(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "process_checkpoint.json").write_text("{}")
            with self.assertRaisesRegex(RuntimeError, "image files"):
                process_image_receipt(root)
            for name in ("inventory.img", "pstree.img", "core-1.img", "pages-1.img"):
                (root / name).write_bytes(("native-test-artifact-" + name).encode())
            receipt = process_image_receipt(root)
            self.assertEqual(receipt["file_count"], 5)
            self.assertTrue(all(len(row["sha256"]) == 64 for row in receipt["files"]))
            (root / "parent").symlink_to(root)
            with self.assertRaisesRegex(RuntimeError, "indirect"):
                process_image_receipt(root)

    def test_failure_mailbox_snapshot_excludes_arguments_and_bounds_entries(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "inbox").mkdir()
            atomic_json(root / "epoch.json", dict(epoch=1))
            atomic_json(root / "inbox/request.json", dict(id="id", op="prompt", epoch=1,
                                                          args=dict(text="not diagnostic input")))
            result = control_snapshot(root)
            self.assertEqual(result["epoch"], dict(epoch=1))
            row = result["inbox"]["entries"][0]
            self.assertEqual(row["op"], "prompt")
            self.assertNotIn("args", row)

    def test_outer_epoch_refuses_stale_restored_mailbox_commands(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            atomic_json(root / "epoch.json", dict(epoch=0))
            self.assertEqual(admitted_epoch(root, 0, 0, "prompt"), 0)
            atomic_json(root / "epoch.json", dict(epoch=1))
            with self.assertRaisesRegex(RuntimeError, "stale"):
                admitted_epoch(root, 0, 0, "prompt")
            self.assertEqual(admitted_epoch(root, 0, 1, "abort"), 0)
            for op in ("prompt", "goal.create", "goal.update", "session.compact", "session.navigate"):
                with self.subTest(op=op), self.assertRaisesRegex(RuntimeError, "unbound"):
                    admitted_epoch(root, 0, 1, op)
            for op in ("session.info", "goal.get", "wait.settled", "shutdown"):
                self.assertEqual(admitted_epoch(root, 0, 1, op), 0)
            proposed = admitted_epoch(root, 0, 1, "control.rebind")
            self.assertEqual(proposed, 1)
            self.assertEqual(admitted_epoch(root, proposed, 1, "prompt"), 1)
            with self.assertRaisesRegex(RuntimeError, "unbound"):
                admitted_epoch(root, 1, 2, "prompt")

    def observer(self, root):
        bridge = Crab.__new__(Crab)  # Pure observer only; no SDK/runtime replacement.
        bridge.control = root / "outer-control"
        bridge.control.mkdir()
        bridge.events = EventLog(root / "events.jsonl", dict(recoveryEpoch=0))
        bridge.tail_lock = threading.Lock()
        bridge.tail_offset = 0
        bridge.epoch = 0
        return bridge

    def test_raw_history_survives_source_sequence_rollback_with_new_outer_epoch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bridge = self.observer(root)
            path = bridge.control / "worker-events.jsonl"
            path.write_text(json.dumps(dict(sequence=9, event="provider.request")) + "\n")
            bridge.drain_events()
            bridge.epoch = 1
            bridge.events.identity["recoveryEpoch"] = 1
            with path.open("a") as stream:
                stream.write(json.dumps(dict(sequence=9, event="provider.request")) + "\n")
            bridge.drain_events()
            values = [json.loads(line) for line in bridge.events.path.read_text().splitlines()]
            self.assertEqual([row["sequence"] for row in values], [1, 2])
            self.assertEqual([row["recovery_epoch"] for row in values], [0, 1])
            self.assertEqual([row["raw"]["sequence"] for row in values], [9, 9])
            self.assertLess(values[0]["source_byte_offset"], values[1]["source_byte_offset"])

    def test_partial_raw_frame_is_not_consumed_or_lost(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bridge = self.observer(root)
            path = bridge.control / "worker-events.jsonl"
            path.write_text('{"event":"tool')
            bridge.drain_events()
            self.assertEqual(bridge.tail_offset, 0)
            with path.open("a") as stream:
                stream.write('.end"}\n')
            bridge.drain_events()
            self.assertEqual(json.loads(bridge.events.path.read_text())["raw"]["event"], "tool.end")


if __name__ == "__main__":
    unittest.main()
