"""Nullable formal limits and safe terminal budget exhaustion; no model/native calls."""
import ast
import copy
from contextlib import nullcontext
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
import cli
from goal import Budget, BudgetExhausted
from auditing import core
from audited_runner import policy_specification
import registered_recovery as registered
from events import atomic_json


def formal():
    return dict(execution_contract={'contract_sha256': 'a'*64},
        model=dict(provider='deepseek', id='deepseek-flash', maxTokens=64), task_manifest='/public/task.json',
        goal_capture=dict(enabled=True, max_rounds=2, auditor=dict(model='deepseek-flash', max_output_tokens=32)),
        evaluation=dict(schema_version=1, phase='formal', purpose='timing',
            campaign_id='public', block_id='one', repeat=1, order_seed=1, model_release='DeepSeek-V4.1-Flash-1017'))


def policy(timeout):
    return patch('task_preparation.execution_policy', return_value=dict(timeout_sec=timeout, execution_contract_sha256='a'*64))


class FormalBudgetTests(unittest.TestCase):
    def test_formal_defaults_are_null_and_original_watchdog_survives_materialize(self):
        from evaluation import materialize_plan, plan_trials
        for wall in (900, None):
            with self.subTest(wall=wall), tempfile.TemporaryDirectory() as d, policy(wall):
                spec = formal(); protocol = dict(evaluation=spec.pop('evaluation'))
                materialize_plan([dict(template='t', system='nocp', arm=None)], {'t':spec}, protocol, Path(d)/'plan')
                spec, _, limits = plan_trials(Path(d)/'plan/plan.json')[0]
                self.assertEqual(limits['wall_seconds'], wall)
                for key in ('max_requests','max_tools','max_tokens','max_turns','max_continuations','max_attempts'):
                    self.assertIsNone(limits[key], key)
                self.assertIsNone(spec['max_total_output_tokens'])
                self.assertEqual(spec, plan_trials(Path(d)/'plan/plan.json')[0][0])

    def test_formal_does_not_accept_undeclared_template_or_cli_development_caps(self):
        for field in ('max_tools','max_model_requests','max_turns','max_total_output_tokens','max_continuations','max_continuations_per_attempt','max_attempts'):
            with self.subTest(field=field), policy(900):
                with self.assertRaises(ValueError): cli.resolve_spec(cli.parser().parse_args(['experiment']), dict(formal(), **{field:3}))
        with policy(900), self.assertRaises(ValueError):
            cli.resolve_spec(cli.parser().parse_args(['experiment','--max-tools','3']),formal())

    def test_explicit_research_condition_is_independent_and_default_provenance_is_not_upgraded(self):
        spec = formal(); spec.update(max_model_requests=4, max_total_output_tokens=None,
            budget_configuration=dict(max_requests=dict(value=4, source='research_condition')))
        with policy(900): resolved, limits = cli.resolve_spec(cli.parser().parse_args(['experiment']), spec)
        self.assertEqual(limits['max_requests'],4); self.assertIsNone(limits['max_tools'])
        normalized, cap, total = policy_specification(resolved, Budget(**limits))
        self.assertEqual(normalized['max_model_requests'],4); self.assertEqual(cap,64); self.assertIsNone(total)
        with policy(900), self.assertRaises(ValueError):
            cli.resolve_spec(cli.parser().parse_args(['experiment']),dict(formal(),max_model_requests=100,
                budget_configuration=dict(max_requests=dict(value=100,source='default'))))

    def test_missing_original_contract_fails_instead_of_becoming_unlimited(self):
        spec=formal();spec.pop('execution_contract')
        with self.assertRaises(ValueError): cli.resolve_spec(cli.parser().parse_args(['experiment']),spec)

    def test_budget_worker_omits_disabled_limits_and_preserves_unknown_usage(self):
        budget=Budget(max_attempts=None,max_continuations=None,max_requests=None,max_tools=None,max_recoveries=None,wall_seconds=None)
        budget.observe(dict(requests=7,tools=9,tokens=23,continuations=5,turns=8,unknownUsage=1))
        self.assertEqual(budget.worker_limits(),{})
        budget.bash_timeout_seconds=1800
        self.assertEqual(budget.worker_limits(),dict(bashTimeoutSeconds=1800))
        budget.admit(); self.assertEqual(budget.ledger['requests'],7)
        budget.max_tokens=100
        with self.assertRaises(BudgetExhausted): budget.admit()

    def test_core_independent_nullable_dimensions_keep_real_settlement(self):
        for wall, requests, total in ((None,None,None),(900,2,None),(None,None,64)):
            with self.subTest(wall=wall, requests=requests,total=total):
                budget=core.GlobalBudget(wall,requests,total)
                identity=budget.reserve(32,'agent');budget.settle(identity,None)
                snapshot=budget.snapshot();json.dumps(snapshot,allow_nan=False)
                self.assertEqual(snapshot['charged_budget_output_tokens'],32)
                self.assertEqual(snapshot['usage_by_scope']['agent']['conservative_settlements'],1)
                self.assertEqual(snapshot['max_requests'],requests)
                if wall is None: self.assertIsNone(snapshot['original_deadline_monotonic_ns']);self.assertIsNone(snapshot['remaining_wall_s'])
                if total is None:self.assertIsNone(snapshot['available_output_tokens'])
                else:
                    with self.assertRaises(core.BudgetExhausted):budget.reserve(33,'agent')

    def test_no_deadline_mailbox_can_complete_and_still_rejects_unbounded_control(self):
        from methods.container_worker import ContainerWorker
        from methods.crab import Crab
        for cls in (ContainerWorker, Crab):
            with self.subTest(cls=cls), tempfile.TemporaryDirectory() as d:
                worker=object.__new__(cls);worker.control=Path(d);worker.epoch=0
                # This original mailbox success test isolates IPC; exact owner
                # probes have separate direct fixtures in test_mailbox_liveness.
                worker._check_prompt_owner=lambda: None
                (worker.control/'inbox').mkdir();(worker.control/'outbox').mkdir()
                def respond():
                    while not list((worker.control/'inbox').glob('*.json')):time.sleep(.005)
                    path=next((worker.control/'inbox').glob('*.json')); request=json.loads(path.read_text())
                    atomic_json(worker.control/'outbox'/path.name,dict(ok=True,result={'settled':True},epoch=0,id=request['id']))
                thread=threading.Thread(target=respond,daemon=True);thread.start()
                try:self.assertEqual(worker.call('prompt',{'text':'public'},timeout=None),{'settled':True})
                finally:thread.join(timeout=1)
                with self.assertRaises(ValueError):worker.call('session.info',timeout=None)

    def test_globally_clipped_clean_hook_is_budget_but_own_timeout_bad_drain_and_output_stay_errors(self):
        for wall, exhausted, drain, truncated, wanted in ((.01,True,True,False,core.BudgetExhausted),
            (None,False,True,False,RuntimeError),(60,False,True,False,RuntimeError),
            (.01,True,False,False,RuntimeError),(.01,True,True,True,RuntimeError)):
            with self.subTest(wall=wall,drain=drain,truncated=truncated), tempfile.TemporaryDirectory() as d:
                now=[0.0]; coordinator=object.__new__(registered.RegisteredRecovery)
                coordinator.check_sources=lambda:None;coordinator.output=Path(d);coordinator.case={'hook_path':'public'}
                coordinator.state={'events':[]};coordinator.environment=SimpleNamespace(task={})
                coordinator.shared=core.GlobalBudget(wall,None,None,clock=lambda:now[0])
                def timeout(*a,**kw):
                    if exhausted:now[0]=1
                    return dict(exit_code=-9,timed_out=True,truncated=truncated,
                        process_group_drain=dict(drained=drain,residual_detected=False,observation_error=None))
                with patch.object(registered,'bounded_command_output',side_effect=timeout),self.assertRaises(wanted):
                    coordinator._probe('trigger',Path(d))

    def test_report_keeps_null_caps_and_provenance_without_filling_zero(self):
        from goal import budget_configuration
        from monitor import MonitorState
        spec=formal()
        with policy(None):spec,limits=cli.resolve_spec(cli.parser().parse_args(['experiment']),spec)
        config=budget_configuration(Budget(**limits),spec)
        self.assertEqual(config['max_output_tokens'],{'value':None,'source':'not_limited'})
        with tempfile.TemporaryDirectory() as d:
            atomic_json(Path(d)/'manifest.json',dict(budget_configuration=config,native_limits={},total_token_limit=None,
                external_output_budget=core.GlobalBudget(None,None,None).snapshot()))
            view=MonitorState(Path(d)).update()['goal_verification_budget']
            self.assertEqual(view['budget_configuration']['max_continuations'],{'value':None,'source':'not_limited'})
            self.assertIsNone(view['agent_external_output_budget']['counters']['remaining_wall_s'])
            self.assertIsNone(view['agent_external_output_budget']['counters']['max_requests'])

    def test_actual_short_hook_timeout_retains_source_and_drain_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);hook=root/'public.py';hook.write_text('import time\ntime.sleep(1)\n')
            coordinator=object.__new__(registered.RegisteredRecovery)
            coordinator.output=root;coordinator.case=dict(hook_path=str(hook),hook_sha256=registered.digest(hook))
            coordinator.state={'events':[]};coordinator.environment=SimpleNamespace(task={})
            coordinator.shared=core.GlobalBudget(.05,None,None)
            captured={};original=registered.bounded_command_output
            def capture(*a,**kw):
                value=original(*a,**kw);captured.update(value);return value
            with patch.object(registered,'bounded_command_output',side_effect=capture),self.assertRaises(core.BudgetExhausted):
                coordinator._probe('trigger',root)
            self.assertTrue(captured['timed_out']);self.assertLess(captured['exit_code'],0)
            self.assertTrue(captured['process_group_drain']['drained'])
            self.assertFalse(captured['process_group_drain']['residual_detected'])

    def test_actual_runner_selection_and_terminal_score_branches(self):
        # Execute original runner AST boundaries, not a hand-written copy of the catches.
        source=HARNESS/'audited_runner.py';tree=ast.parse(source.read_text())
        fn=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=='run_trial')
        def invokes(node,name):return isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr==name
        selection=next(x for x in ast.walk(fn) if isinstance(x,ast.Try) and any(invokes(n,'after_prompt') for n in ast.walk(x)) and
            any(isinstance(n,ast.Assign) and invokes(n.value,'after_prompt') for n in x.body))
        terminal=next(x for x in ast.walk(fn) if isinstance(x,ast.If) and any(isinstance(n,ast.Expr) and invokes(n.value,'finalize_terminal') for n in x.body))
        scoring=next(x for x in ast.walk(fn) if isinstance(x,ast.If) and any(isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='official_score' for n in ast.walk(x)))
        for exception in (BudgetExhausted,core.BudgetExhausted,RuntimeError):
            for unsafe in (None,'pending','fault','drain','restored','uncontinued','observer'):
                with self.subTest(exception=exception,unsafe=unsafe),tempfile.TemporaryDirectory() as d:
                    coordinator=object.__new__(registered.RegisteredRecovery)
                    coordinator.state=dict(status='restored' if unsafe=='restored' else 'awaiting_continuation' if unsafe=='uncontinued' else 'awaiting_semantic_trigger',native_recovery_qualified=False)
                    coordinator.pending_boundary={} if unsafe=='pending' else None
                    coordinator.fault_started=unsafe=='fault';coordinator.event=lambda *a,**kw:None
                    def fail(**kw):raise exception('controlled boundary')
                    coordinator.after_prompt=fail
                    scores=[]
                    def score(*a,**kw):scores.append(kw);return dict(status='completed',reward=0)
                    env=dict(recovery=coordinator,recovery_error=None,recovery_deferral=None,transition=None,
                        worker=None,driver=None,workspace=Path(d),gate=SimpleNamespace(status=lambda:dict(admission_observer_failure='bad' if unsafe=='observer' else None)),
                        identity={},result={},session={},attempt=1,max_attempts=3,launch_container=None,audit_core=core,NativeBudgetExhausted=BudgetExhausted,
                        manifest={},status='budget_exhausted',drain=dict(qualified=unsafe!='drain'),
                        spec=dict(identity='fixture:formal-budget',task_manifest='public'),skipped=None,retained=None,
                        resources=SimpleNamespace(window=lambda *a,**kw:nullcontext()),official_score=score,
                        root=Path(d),output=Path(d),image='public',scorer_options=lambda _: {},atomic_json=atomic_json,
                        events=SimpleNamespace(emit=lambda *a,**kw:None))
                    try:
                        for node in (selection,terminal,scoring):
                            if node is terminal and env['recovery_error'] is not None:
                                env['manifest']['recovery_error']=str(env['recovery_error'])
                            exec(compile(ast.Module(body=[node],type_ignores=[]),str(source),'exec'),env)
                    except (BudgetExhausted,core.BudgetExhausted,RuntimeError):
                        if exception in (BudgetExhausted,core.BudgetExhausted) and unsafe is None:
                            raise
                    safe=exception in (BudgetExhausted,core.BudgetExhausted) and unsafe is None
                    self.assertEqual(len(scores),1 if safe else 0)
                    if safe:self.assertEqual(coordinator.state['status'],'not_triggered')
