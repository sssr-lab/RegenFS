"""Registered public fault contracts; native restoration requires target tests."""
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditing import core, environment_plan
from events import EventLog
from goal import Budget
from registered_recovery import RegisteredRecovery, resolve, digest, successful_task_tool, validate_budget, replacement_ownership, observer_session
from task_preparation import component

ROOT = Path(__file__).resolve().parents[4]


def specification(**changes):
    value = dict(identity="acceptance:live-parity", system="agentsfs", recovery=dict(enabled=True),
        model=dict(key_env="AGENT_KEY", maxTokens=64), max_total_output_tokens=512,
        goal_capture=dict(enabled=True, max_rounds=3, auditor=dict(model="fixture", key_env="AUDIT_KEY",
            base_url_env="AUDIT_URL", max_output_tokens=32)))
    value.update(changes)
    return value


def public_session(tools):
    entries, parent = [], None
    for call_id, name, failed in tools:
        entry = dict(id="entry-" + call_id, parentId=parent, type="message",
            message=dict(role="toolResult", toolCallId=call_id, toolName=name, isError=failed))
        entries.append(entry)
        parent = entry["id"]
    return dict(id="session", leafId=parent, entries=entries, nativeGoal=dict(goal=dict(goalId="goal")))


def public_request(tools):
    messages = []
    for call_id, name, _ in tools:
        messages.extend([dict(role="assistant", tool_calls=[dict(id=call_id, type="function",
            function=dict(name=name, arguments="{}"))]), dict(role="tool", tool_call_id=call_id, content="result")])
    return dict(messages=messages)


def sdk_tool_frames(call_id, name, failed=False):
    result = dict(content=[dict(type="text", text="result")])
    if name == "bash":
        result["structuredContent"] = dict(exit_code=1 if failed else 0)
    return [dict(type="event", event="sdk", monotonicNs="1", identity=dict(controlEpoch=1), native=value)
        for value in (dict(type="tool_execution_start", toolCallId=call_id, toolName=name, args={}),
            dict(type="tool_execution_end", toolCallId=call_id, toolName=name, result=result, isError=failed))]


class RegisteredRecoveryTests(unittest.TestCase):
    def test_registered_layout_faults_bind_exact_home_xdg_tmp_paths_and_corrupt_real_files(self):
        from temporary_state import helpers
        from fixtures.agentsfs_acceptance import layout_paths
        declared = dict(workdir='/app', temporary_state_profile=dict(id='workspace-temp-alias-v1',
            backing_root='.agentsfs-tmp', base_image_id='sha256:' + 'a' * 64),
            task_state_profile=dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state'))
        state = helpers(ROOT).plan_task_state(declared, {'User': '', 'Env': ['HOME=/root']}, 'root:x:0:0::/root:/bin/sh\n', '')
        spec = specification(**declared, task_state=state)
        with tempfile.TemporaryDirectory() as temporary:
            coordinator, workspace = self.coordinator(Path(temporary))
            coordinator.case = resolve(ROOT, spec)
            rows = layout_paths(state)
            for row in rows:
                path = workspace / row['relative']; path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(row['content']); path.chmod(0o640)
            (workspace / 'required-output').write_bytes(b'LIVE_PARITY_REQUIRED_OK\n')
            (workspace / 'fixture-layout-paths.json').write_text(json.dumps([row['relative'] for row in rows]))
            before = coordinator.common.oracle(workspace)
            self.assertTrue(coordinator.probe('fault', workspace)['passed'])
            changed = coordinator.common.compare_oracles(before, coordinator.common.oracle(workspace))['changed']
            self.assertEqual(set(changed), set(coordinator.case['fault_paths']))
            self.assertEqual(len(changed), 7)
            self.assertTrue(coordinator.probe('negative', workspace)['passed'])
            for row in rows:
                self.assertEqual((workspace / row['relative']).read_bytes(), b'INTENTIONAL_LAYOUT_CORRUPTION\n')

    def admission_coordinator(self, root):
        coordinator, workspace = self.coordinator(root)
        coordinator.case["boundary"] = "tool"
        coordinator.workspace, coordinator.driver, coordinator.worker = workspace, Mock(), Mock()
        coordinator.identity = dict(runId="run", trialId="trial", attemptId=1, recoveryEpoch=0, controlEpoch=1)
        coordinator.eligible = Mock(return_value=True)
        coordinator.select_point = Mock(return_value=dict(checkpoint_id="actual-native-point"))
        return coordinator

    def test_failed_latest_session_tool_cannot_select_earlier_success_even_when_outer_event_is_late(self):
        for late_event_arrives in (False, True):
            with self.subTest(late_event_arrives=late_event_arrives), tempfile.TemporaryDirectory() as temporary:
                coordinator = self.admission_coordinator(Path(temporary))
                tools = [("old-write", "write", False), ("latest-bash", "bash", True)]
                coordinator.worker.call.return_value = public_session(tools)
                frames = sdk_tool_frames(*tools[0])
                coordinator.records = lambda: frames
                # Even a tail that is still stale after the barrier cannot
                # override the failed authoritative active-branch result.
                if late_event_arrives:
                    coordinator.worker.call.side_effect = lambda *args, **kwargs: (
                        frames.extend(sdk_tool_frames(*tools[1])) or public_session(tools))
                receipt = coordinator.before_admit(payload=public_request(tools), binding=dict(identity=coordinator.identity))
                self.assertIsNone(receipt)
                self.assertIsNone(coordinator.pending_boundary)
                self.assertIsNone(coordinator.boundary_receipt)
                coordinator.select_point.assert_not_called()
                coordinator.eligible.assert_not_called()

    def test_observer_rpc_timeout_is_separate_from_the_task_deadline(self):
        for system, wall, timeout in (('crab', None, 330), ('crab', 4, 4), ('crab', 900, 900),
                                      ('branchfs', None, 10), ('branchfs', 4, 4)):
            with self.subTest(system=system, wall=wall):
                shared = core.GlobalBudget(wall, None, None, clock=lambda: 0)
                worker = Mock()
                args = {'includeEntries': False}
                observer_session(worker, system, shared, args)
                worker.call.assert_called_once_with('session.info', args, timeout=timeout)
                self.assertEqual(shared.deadline, wall)

    def test_a_crab_session_read_waits_for_crabs_own_window_dump(self):
        # W4c depth x CRAB,: the CRAB worker answered only after
        # CRAB's 32.2 s dump of the first request window; a 10 s read failed the
        # observer. CRAB reads wait for the agent's own time, others keep 10 s.
        for system, longer in (("crab", True), ("branchfs", False)):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as temporary:
                coordinator = self.admission_coordinator(Path(temporary))
                coordinator.spec["system"] = system
                tools = [("fresh-write", "write", False)]
                coordinator.worker.call.return_value = public_session(tools)
                frames = sdk_tool_frames(*tools[0])
                coordinator.records = lambda: frames
                coordinator.before_admit(payload=public_request(tools), binding=dict(identity=coordinator.identity))
                timeout = coordinator.worker.call.call_args_list[0].kwargs["timeout"]
                self.assertEqual(timeout > 10, longer, timeout)

    def test_session_rpc_barrier_precedes_real_event_drain_and_selects_fresh_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            coordinator = self.admission_coordinator(Path(temporary))
            tools = [("old-failed-bash", "bash", True), ("fresh-write", "write", False)]
            order = []
            for frame in sdk_tool_frames(*tools[0]):
                coordinator.events.emit("pi-worker", native=frame)

            def session_barrier(*args, **kwargs):
                order.append("session.info")
                return public_session(tools)

            def drain_after_barrier():
                self.assertEqual(order, ["session.info"])
                order.append("drain")
                for frame in sdk_tool_frames(*tools[1]):
                    coordinator.events.emit("pi-worker", native=frame)

            coordinator.worker.call.side_effect = session_barrier
            coordinator.worker.drain_events.side_effect = drain_after_barrier
            receipt = coordinator.before_admit(payload=public_request(tools), binding=dict(identity=coordinator.identity))
            self.assertEqual(order, ["session.info", "drain"])
            self.assertEqual(receipt["call_id"], "fresh-write")
            self.assertEqual(coordinator.select_point.call_args.args[1]["call_id"], "fresh-write")
            self.assertEqual(coordinator.pending_boundary["leaf_id"], "entry-fresh-write")

    def test_latest_tool_requires_request_session_and_outer_event_agreement_on_active_branch(self):
        tools = [("older", "write", False), ("latest", "bash", False)]
        for mismatch in ("request-id", "request-name", "request-missing-call", "request-missing-result",
                         "outer-missing", "outer-name", "off-branch", "missing-parent", "cycle"):
            with self.subTest(mismatch=mismatch), tempfile.TemporaryDirectory() as temporary:
                coordinator = self.admission_coordinator(Path(temporary))
                session, request, frames = public_session(tools), public_request(tools), sdk_tool_frames(*tools[-1])
                if mismatch == "request-id":
                    request = public_request([tools[0]])
                elif mismatch == "request-name":
                    request["messages"][-2]["tool_calls"][0]["function"]["name"] = "write"
                elif mismatch == "request-missing-call":
                    del request["messages"][-2]
                elif mismatch == "request-missing-result":
                    del request["messages"][-1]
                elif mismatch == "outer-missing":
                    frames = sdk_tool_frames(*tools[0])
                elif mismatch == "outer-name":
                    frames = sdk_tool_frames("latest", "write")
                elif mismatch == "off-branch":
                    # A newer appended entry exists but the active leaf is
                    # still the older branch; list order is not authority.
                    session["entries"][-1]["parentId"] = None
                    session["leafId"] = "entry-older"
                elif mismatch == "missing-parent":
                    session["entries"][-1]["parentId"] = "missing"
                elif mismatch == "cycle":
                    session["entries"][0]["parentId"] = "entry-latest"
                coordinator.worker.call.return_value = session
                coordinator.records = lambda: frames
                self.assertIsNone(coordinator.before_admit(payload=request, binding=dict(identity=coordinator.identity)))
                self.assertIsNone(coordinator.pending_boundary)
                coordinator.select_point.assert_not_called()

    def test_public_boundary_stays_compact_while_binding_complete_private_native_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            coordinator, workspace = self.coordinator(Path(temporary))
            coordinator.case["boundary"] = "tool"
            coordinator.workspace, coordinator.driver = workspace, Mock()
            coordinator.identity = dict(runId="run", trialId="trial", attemptId=1, recoveryEpoch=0, controlEpoch=1)
            tool = dict(call_id="real-sdk-tool", tool="bash", result=dict(details=dict(exitCode=0)))
            coordinator.completed_tool = lambda: tool
            coordinator.eligible = lambda path: True
            coordinator.select_point = lambda driver, value: dict(native_manifest=dict(large_private_receipt="x" * 200000))
            coordinator.worker = Mock()
            tools = [(tool["call_id"], tool["tool"], False)]
            coordinator.worker.call.return_value = public_session(tools)
            receipt = coordinator.before_admit(payload=public_request(tools),
                binding=dict(identity=coordinator.identity))
            self.assertLess(len(json.dumps(receipt).encode()), 1024)
            self.assertNotIn("native_point", receipt)
            import hashlib
            self.assertEqual(receipt["selection_sha256"], hashlib.sha256(json.dumps(coordinator.pending_boundary,
                sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest())
            selection = coordinator.output / receipt["selection_file"]
            self.assertEqual(json.loads(selection.read_bytes()), coordinator.pending_boundary)
            self.assertEqual(digest(selection), receipt["selection_file_sha256"])
            self.assertEqual(selection.stat().st_mode & 0o777, 0o600)
            self.assertIn("x" * 200000, (coordinator.output / "state.json").read_text())
            selection.write_text('{}')
            coordinator.probe = Mock(side_effect=AssertionError("tampered selection must not reach task hook"))
            gate = Mock()
            gate.boundary = receipt
            with self.assertRaisesRegex(ValueError, "selection artifact.*fault not injected"):
                coordinator.after_prompt(worker=Mock(), driver=Mock(), workspace=workspace, gate=gate,
                    identity={}, result={}, attempt=1, max_attempts=3, launch=Mock())
            coordinator.probe.assert_not_called()

    def test_round_observer_failure_cannot_reclassify_a_provisional_candidate(self):
        with tempfile.TemporaryDirectory() as temporary:
            coordinator, workspace = self.coordinator(Path(temporary))
            coordinator.eligible = lambda path: True
            coordinator.completed_tool = lambda: dict(call_id="task", tool="write")
            coordinator.request_candidate = dict(point="private provisional point")
            worker, driver, launch = Mock(), Mock(), Mock()
            gate = Mock(status=Mock(return_value=dict(admission_observer_failure="OSError")))
            with self.assertRaisesRegex(RuntimeError, "observer failed.*cannot qualify"):
                coordinator.after_prompt(worker=worker, driver=driver, workspace=workspace, gate=gate,
                    identity={}, result={}, attempt=1, max_attempts=3, launch=launch)
            worker.call.assert_not_called()
            driver.restore.assert_not_called()
            launch.assert_not_called()

    def test_failed_gate_observer_cannot_turn_private_selection_into_a_fault(self):
        with tempfile.TemporaryDirectory() as temporary:
            coordinator, workspace = self.coordinator(Path(temporary))
            coordinator.case["boundary"] = "tool"
            coordinator.pending_boundary = dict(native_point="private selected point")
            coordinator.boundary_receipt = dict(contract="registered-task-tool-boundary-v1")
            coordinator.probe = Mock(side_effect=AssertionError("must not probe or mutate after observer failure"))
            gate = Mock()
            gate.boundary = None  # Real gate uses this for callback/receipt failures (503).
            with self.assertRaisesRegex(RuntimeError, "not accepted.*fault not injected"):
                coordinator.after_prompt(worker=Mock(), driver=Mock(), workspace=workspace, gate=gate,
                    identity={}, result=dict(error="admission_observer_failed"), attempt=1, max_attempts=3, launch=Mock())
            coordinator.probe.assert_not_called()

    def test_replacement_read_publication_failure_and_cancellation_always_close_the_new_owner(self):
        for failure in (RuntimeError("session.info failed"), ValueError("receipt write failed"), KeyboardInterrupt()):
            with self.subTest(failure=type(failure).__name__):
                worker = Mock()
                with self.assertRaises(type(failure)) as caught:
                    with replacement_ownership(worker):
                        raise failure
                self.assertIs(caught.exception, failure)
                worker.close.assert_called_once()
        worker = Mock()
        with replacement_ownership(worker):
            pass
        worker.close.assert_not_called()

    def test_exact_original_task_registration_preserves_default_and_explicit_boundaries(self):
        for boundary in (None, "tool"):
            spec = specification(identity="swe-bench-verified:pytest-dev__pytest-6197")
            if boundary:
                spec["recovery"]["boundary"] = boundary
            case = resolve(ROOT, spec)
            self.assertEqual(case["boundary"], boundary or "round")
            self.assertEqual(case["fault_paths"], ["src/_pytest/main.py", "src/_pytest/python.py"])
            self.assertEqual(case["hook_sha256"], digest(case["hook_path"]))
            self.assertEqual(case["validation_sha256"], digest(case["validation_path"]))
            self.assertNotIn("live/recovery.py", json.dumps(case))

    def test_unsupported_method_and_missing_case_are_rejected_before_launch(self):
        self.assertIsNone(resolve(ROOT, dict(recovery=dict(enabled=False))))
        for system in ("nocp", "deltabox"):
            with self.subTest(system=system), self.assertRaisesRegex(NotImplementedError, "native point/session"):
                resolve(ROOT, specification(system=system))
        with self.assertRaisesRegex(ValueError, "bounded regular"):
            resolve(ROOT, specification(identity="acceptance:not-registered"))

    def test_tool_boundary_with_native_total_ceiling_is_rejected_without_resetting_unknown_usage(self):
        case = resolve(ROOT, specification(recovery=dict(enabled=True, boundary="tool")))
        budget = Budget(max_tokens=1000)
        budget.ledger["unknownUsage"] = 1
        with self.assertRaisesRegex(NotImplementedError, "known zero external cost.*unknown"):
            validate_budget(case, budget)
        self.assertEqual(budget.ledger["unknownUsage"], 1)
        validate_budget(case, Budget())
        validate_budget(dict(case, boundary="round"), Budget(max_tokens=1000))
        crab = resolve(ROOT, specification(system="crab"))
        self.assertEqual(crab["boundary"], "round")
        with self.assertRaisesRegex(NotImplementedError, "native CRAB.*TOTAL"):
            validate_budget(crab, Budget(max_tokens=1000))
        validate_budget(crab, Budget())

    def coordinator(self, root, budget=None, system="agentsfs"):
        workspace = root / "workspace"
        workspace.mkdir()
        oracle = component("registered_test_original_oracle", ROOT / "baseline/harness/common.py").oracle
        source = oracle(workspace)
        spec = specification(system=system)
        environment = environment_plan({}, spec)
        shared = core.GlobalBudget(30, 20, 512)
        events = EventLog(root / "events.jsonl", dict(runId="test"))
        coordinator = RegisteredRecovery(ROOT, spec, root / "recovery", events, environment,
                                         budget or Budget(), shared, source)
        return coordinator, workspace

    def test_real_registered_hook_detects_new_output_and_exact_fault_without_legacy_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            coordinator, workspace = self.coordinator(Path(temporary))
            self.assertFalse(coordinator.eligible(workspace))
            target = workspace / "required-output"
            target.write_bytes(b"LIVE_PARITY_REQUIRED_OK\n")
            (workspace / "unrelated-required").write_text("preserve")
            self.assertTrue(coordinator.eligible(workspace))
            before = coordinator.common.oracle(workspace)
            self.assertTrue(coordinator.probe("fault", workspace)["passed"])
            difference = coordinator.common.compare_oracles(before, coordinator.common.oracle(workspace))
            self.assertEqual(difference["changed"], ["required-output"])
            self.assertTrue(coordinator.probe("negative", workspace)["passed"])
            self.assertEqual((workspace / "unrelated-required").read_text(), "preserve")

    def test_missing_real_cython_trigger_skips_unrelated_content_oracle(self):
        with tempfile.TemporaryDirectory() as temporary:
            coordinator, workspace = self.coordinator(Path(temporary))
            coordinator.case = resolve(ROOT, specification(identity="terminal-bench:build-cython-ext", system="contextfs",
                task_state_profile=dict(id="workspace-home-alias-v1", backing_root=".agentsfs-state",
                    install_roots=dict(schema_version=1, paths=["/usr/local"]))))
            (workspace / "pyknotid").mkdir()
            unrelated = workspace / "unrelated-content"
            unrelated.write_bytes(b"must not scan before installed targets exist")
            coordinator.oracle = Mock(side_effect=AssertionError("unexpected whole workspace content read"))
            self.assertFalse(coordinator.eligible(workspace))
            coordinator.oracle.assert_not_called()
            self.assertEqual(coordinator.state["events"][-1]["event"], "task-trigger")
            self.assertFalse(coordinator.state["events"][-1]["result"]["passed"])
            self.assertEqual(unrelated.read_bytes(), b"must not scan before installed targets exist")

    def test_real_cython_trigger_still_requires_actual_source_change(self):
        with tempfile.TemporaryDirectory() as temporary:
            coordinator, workspace = self.coordinator(Path(temporary))
            coordinator.case = resolve(ROOT, specification(identity="terminal-bench:build-cython-ext", system="contextfs",
                task_state_profile=dict(id="workspace-home-alias-v1", backing_root=".agentsfs-state",
                    install_roots=dict(schema_version=1, paths=["/usr/local"]))))
            (workspace / "pyknotid").mkdir()
            elf = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01' + b'\0' * 9,
                3, 62, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0) + b'\0' * 56
            for name in coordinator.case["fault_paths"]:
                target = workspace / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(elf)
            self.assertTrue(coordinator.eligible(workspace))
            self.assertTrue(coordinator.state["events"][-1]["result"]["passed"])
            coordinator.source_oracle = coordinator.oracle(workspace)
            self.assertFalse(coordinator.eligible(workspace))
            self.assertTrue(coordinator.state["events"][-1]["result"]["passed"])
            target.write_bytes(elf + b"actual installed artifact change")
            self.assertTrue(coordinator.eligible(workspace))
            self.assertIs(coordinator.fault_started, False)
            self.assertIsNone(coordinator.pending_boundary)

    def test_no_continuation_attempt_never_injects_fault_or_erases_spend(self):
        with tempfile.TemporaryDirectory() as temporary:
            coordinator, workspace = self.coordinator(Path(temporary), Budget(max_attempts=1))
            target = workspace / "required-output"
            target.write_bytes(b"LIVE_PARITY_REQUIRED_OK\n")
            coordinator.budget.observe(dict(requests=4, tokens=120, tools=3, continuations=0, turns=2, unknownUsage=1))
            coordinator.completed_tool = lambda: dict(call_id="actual-completed-tool")
            worker, driver = Mock(), Mock()
            with self.assertRaisesRegex(core.BudgetExhausted, "bounded continuation"):
                coordinator.after_prompt(worker=worker, driver=driver, workspace=workspace, gate=Mock(), identity={},
                    result={}, attempt=1, max_attempts=1, launch=Mock())
            self.assertEqual(target.read_bytes(), b"LIVE_PARITY_REQUIRED_OK\n")
            driver.restore.assert_not_called()
            worker.call.assert_not_called()
            self.assertEqual(coordinator.budget.ledger["requests"], 4)
            self.assertEqual(coordinator.budget.ledger["unknownUsage"], 1)
            self.assertIs(coordinator.fault_started, False)

    def test_branchfs_aliases_are_not_fault_targets_and_failed_difference_is_retained(self):
        import os
        for extra_mutation in (False, True):
            with self.subTest(extra_mutation=extra_mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                coordinator, workspace = self.coordinator(root, system='branchfs')
                target = workspace / 'required-output'; target.write_bytes(b'LIVE_PARITY_REQUIRED_OK\n')
                alias = workspace / '@active'; alias.mkdir(); os.link(target, alias / 'required-output')
                (workspace / '.branchfs_ctl').write_text('native virtual metadata')
                managed = workspace / '.agentsfs-state/home'; managed.mkdir(parents=True)
                (managed / 'cache').write_text('managed content')
                nested = workspace / 'project'; nested.mkdir(); (nested / '@ordinary').write_text('ordinary nested input')
                coordinator.eligible = lambda path: True
                coordinator.completed_tool = lambda: dict(call_id='real-tool')
                coordinator.select_point = lambda *args: dict(identifier='native-point')
                coordinator.public_copy = lambda *args: None
                session_file = root / 'session.jsonl'; session_file.write_text('authoritative session')
                session = dict(id='session', leafId='leaf', incarnation='worker', nativeGoal=dict(goal=dict(status='active', goalId='goal', objective='original')))
                worker = Mock(); worker.name = 'old-worker'; worker.session_path.return_value = session_file
                worker.call.side_effect = lambda method, *a, **kw: dict(settled=True) if method == 'wait.settled' else session if method == 'session.info' else {}
                phases = []
                def probe(phase, path):
                    phases.append(phase)
                    if phase == 'fault':
                        target.write_bytes(b'')
                        if extra_mutation: (managed / 'cache').write_text('unexpected mutation')
                    return dict(passed=True)
                coordinator.probe = probe
                driver = Mock(); driver.restore.side_effect = RuntimeError('restoration boundary reached')
                gate = Mock(status=Mock(return_value=dict(admission_observer_failure=None)))
                error = 'exactly its declared targets' if extra_mutation else 'restoration boundary reached'
                with self.assertRaisesRegex((ValueError, RuntimeError), error):
                    coordinator.after_prompt(worker=worker, driver=driver, workspace=workspace, gate=gate,
                        identity=dict(recoveryEpoch=0, controlEpoch=0), result={}, attempt=1, max_attempts=3, launch=Mock())
                faulty = json.loads((coordinator.output / 'workspace-after-fault.json').read_text())
                difference = json.loads((coordinator.output / 'fault-difference.json').read_text())
                self.assertEqual(faulty['root_excludes'], ['@*', '.branchfs_ctl'])
                self.assertNotIn('@active/required-output', faulty['entries'])
                self.assertIn('project/@ordinary', faulty['entries'])
                self.assertIn('.agentsfs-state/home/cache', faulty['entries'])
                want = ['.agentsfs-state/home/cache', 'required-output'] if extra_mutation else ['required-output']
                self.assertEqual(difference['changed'], want)
                self.assertEqual(phases, ['fault'] if extra_mutation else ['fault', 'negative'])

    def test_fault_phase_precedes_worker_close_and_fault_probe_even_on_failure(self):
        for failed_phase in ("close", "fault"):
            with self.subTest(failed_phase=failed_phase), tempfile.TemporaryDirectory() as temporary:
                coordinator, workspace = self.coordinator(Path(temporary))
                self.assertIs(coordinator.fault_started, False)
                (workspace / "required-output").write_bytes(b"LIVE_PARITY_REQUIRED_OK\n")
                coordinator.eligible = lambda path: True
                coordinator.completed_tool = lambda: dict(call_id="real-tool")
                coordinator.select_point = lambda *args: dict(checkpoint_id="native-point")
                coordinator.public_copy = lambda *args: None
                source = Path(temporary) / "session.jsonl"
                source.write_text("authoritative session\n")
                session = dict(id="session", leafId="leaf", incarnation="worker", nativeGoal=dict(
                    goal=dict(status="active", goalId="goal", objective="original")))
                worker = Mock(name="worker")
                worker.call.side_effect = lambda method, *args, **kwargs: (
                    dict(settled=True) if method == "wait.settled" else session if method == "session.info" else {})
                worker.session_path.return_value = source
                observed = []

                def close():
                    observed.append(("close", coordinator.fault_started))
                    if failed_phase == "close":
                        raise RuntimeError("worker close failed")

                def probe(phase, path):
                    observed.append((phase, coordinator.fault_started))
                    raise RuntimeError("fault probe failed")

                worker.close.side_effect = close
                coordinator.probe = probe
                gate = Mock(status=Mock(return_value=dict(admission_observer_failure=None)))
                with self.assertRaisesRegex(RuntimeError, "close failed|fault probe failed"):
                    coordinator.after_prompt(worker=worker, driver=Mock(), workspace=workspace,
                        gate=gate, identity={}, result={}, attempt=1, max_attempts=3, launch=Mock())
                self.assertIs(coordinator.fault_started, True)
                self.assertEqual(observed, [("close", True)] if failed_phase == "close" else
                                 [("close", True), ("fault", True)])

    def test_terminal_finalization_requires_untouched_state_and_actual_drain(self):
        for changes in ({}, dict(fault_started=True), dict(pending_boundary={"selected": True}),
                dict(state=dict(status="awaiting_continuation", native_recovery_qualified=False))):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as temporary:
                coordinator, _ = self.coordinator(Path(temporary))
                for key, value in changes.items():
                    setattr(coordinator, key, value)
                if changes:
                    with self.assertRaises(RuntimeError):
                        coordinator.finalize_terminal(terminal_status="budget_exhausted", drain=dict(qualified=True))
                    self.assertNotEqual(coordinator.state["status"], "not_triggered")
                else:
                    with self.assertRaisesRegex(RuntimeError, "drain"):
                        coordinator.finalize_terminal(terminal_status="budget_exhausted", drain=dict(qualified=False))
                    with self.assertRaisesRegex(RuntimeError, "observer"):
                        coordinator.finalize_terminal(terminal_status="budget_exhausted", drain=dict(qualified=True), error="observer failed")
                    coordinator.finalize_terminal(terminal_status="budget_exhausted", drain=dict(qualified=True))
                    state = json.loads((coordinator.output / "state.json").read_text())
                    self.assertEqual(state["status"], "not_triggered")
                    self.assertIn("budget_exhausted", state["reason"])
                    self.assertFalse(state["native_recovery_qualified"])
                    self.assertIs(coordinator.fault_started, False)
                    with self.assertRaisesRegex(RuntimeError, "not qualified"):
                        coordinator.require_completed()

    def test_terminal_finalization_preserves_successful_recovery_proof(self):
        with tempfile.TemporaryDirectory() as temporary:
            coordinator, _ = self.coordinator(Path(temporary))
            coordinator.fault_started = True
            coordinator.state.update(status="restored_and_continued", native_recovery_qualified=True,
                pair=dict(pi_session_id="original-session"), independent_oracle=dict(passed=True),
                continuation_tool_call_ids=["fresh-real-tool"])
            before = json.loads(json.dumps(coordinator.state))
            coordinator.finalize_terminal(terminal_status="budget_exhausted", drain=dict(qualified=True))
            self.assertEqual(coordinator.state, before)
            coordinator.require_completed()

    def test_untriggered_request_and_unexpected_provider_error_cannot_qualify(self):
        with tempfile.TemporaryDirectory() as temporary:
            coordinator, workspace = self.coordinator(Path(temporary))
            with self.assertRaisesRegex(RuntimeError, "not qualified.*awaiting_semantic_trigger"):
                coordinator.require_completed()
            with self.assertRaisesRegex(RuntimeError, "ordinary worker/provider"):
                coordinator.after_prompt(worker=Mock(), driver=Mock(), workspace=workspace, gate=Mock(), identity={},
                    result=dict(error="actual failure"), attempt=1, max_attempts=3, launch=Mock())

    def test_native_call_mapping_uses_the_actual_accepted_receipt_not_a_guessed_prefix(self):
        with tempfile.TemporaryDirectory() as temporary:
            coordinator, _ = self.coordinator(Path(temporary))
            tool = dict(call_id="sdk-tool", tool="read", result={})
            receipt = dict(native_call_id="actual-native-identity", completed_sequence=7)
            driver = Mock()
            driver.seal_recovery_point.return_value = receipt
            frame = dict(type="event", event="agentsfs.tool.accepted", toolCallId="sdk-tool",
                         callId="actual-native-identity", accepted=dict(sequence=7))
            coordinator.records = lambda: [dict(event="agentsfs-worker", raw=dict(event="pi-worker", native=frame))]
            selected = coordinator.select_point(driver, tool)
            self.assertEqual(selected["pi_native_tool_mapping"]["native_call_id"], "actual-native-identity")
            frame["callId"] = "a-guessed-but-wrong-native-prefix"
            with self.assertRaisesRegex(ValueError, "actual completed tool"):
                coordinator.select_point(driver, tool)

    def test_one_audit_round_and_output_cap_alias_still_allow_budgeted_recovery_continuation(self):
        with tempfile.TemporaryDirectory() as temporary:
            coordinator, workspace = self.coordinator(Path(temporary))
            coordinator.spec["model"] = dict(key_env="AGENT_KEY", max_output_tokens=64)
            coordinator.spec["goal_capture"]["max_rounds"] = 1
            (workspace / "required-output").write_bytes(b"LIVE_PARITY_REQUIRED_OK\n")
            coordinator.completed_tool = lambda: dict(call_id="completed-tool")
            worker = Mock()
            worker.call.side_effect = RuntimeError("entered explicit abort")
            with self.assertRaisesRegex(RuntimeError, "entered explicit abort"):
                coordinator.after_prompt(worker=worker, driver=Mock(), workspace=workspace,
                    gate=Mock(status=Mock(return_value=dict(admission_observer_failure=None))), identity={},
                    result={}, attempt=1, max_attempts=3, launch=Mock())
            self.assertEqual(coordinator.shared.snapshot()["issued_requests"], 0)

    def test_goal_bookkeeping_and_failed_bash_cannot_count_as_fresh_task_continuation(self):
        for tool in (dict(tool="update_goal", result={}), dict(tool="get_goal", result={}),
                     dict(tool="bash", result=dict(details=dict(exitCode=1))),
                     dict(tool="bash", result=dict(details=dict(exitCode=None))),
                     dict(tool="read", result=dict(isError=True))):
            self.assertFalse(successful_task_tool(tool))
        self.assertTrue(successful_task_tool(dict(tool="bash", result=dict(details=dict(exitCode=0)))))
        self.assertTrue(successful_task_tool(dict(tool="read", result={})))

    def test_completed_goal_link_is_explicit_and_cannot_reuse_the_terminal_goal_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            coordinator, _ = self.coordinator(Path(temporary))
            coordinator.state.update(continuation_contract="linked_completed_goal_validation",
                                     pair=dict(original_goal_id="completed-original"))
            for goal in (dict(goalId="completed-original", status="active", objective="Original task validation"),
                         dict(goalId="new-validation", status="complete", objective="Original task validation")):
                with self.assertRaisesRegex(ValueError, "new active identity"):
                    coordinator.link_validation_goal(dict(goal=goal))
            coordinator.link_validation_goal(dict(goal=dict(goalId="new-validation", status="active", objective="Original task validation")))
            mapping = coordinator.state["validation_goal"]
            self.assertEqual((mapping["source_goal_id"], mapping["goal_id"]), ("completed-original", "new-validation"))

    def test_public_example_uses_the_actual_policy_mapping_and_parser(self):
        from audited_runner import policy_specification
        from cli import parser
        from auditing.environment import HOST_GATE_TRANSPORT
        spec = json.loads((ROOT / "configs/pi/registered-recovery.template.json").read_text())
        policy, cap, ceiling = policy_specification(spec, Budget())
        self.assertEqual({name: policy["model"][name] for name in ("provider", "id", "api", "baseUrl", "apiKeyEnv", "key_env")},
                         dict(provider="deepseek", id="deepseek-flash", api="openai-completions",
                              baseUrl="https://api.deepseek.com/v1", apiKeyEnv="DEEPSEEK_API_KEY", key_env="DEEPSEEK_API_KEY"))
        auditor = policy["goal_capture"]["auditor"]
        self.assertEqual({name: auditor[name] for name in ("model", "key_env", "base_url_env", "thinking")},
                         dict(model="deepseek-flash", key_env="AGENTFS_DEEPSEEK_AUDITOR_API_KEY",
                              base_url_env="AGENTFS_DEEPSEEK_AUDITOR_BASE_URL", thinking="disabled"))
        audit_policy = core.goal_policy(policy)["auditor"]
        self.assertEqual(policy["credential_policy"], "shared-host-provider-v1")
        provider_environment = environment_plan({
            "DEEPSEEK_API_KEY": "official-fixture-key",
            "AGENTFS_DEEPSEEK_AUDITOR_API_KEY": "official-fixture-key",
            "AGENTFS_DEEPSEEK_AUDITOR_BASE_URL": "https://api.deepseek.com/v1",
            "AGENTFS_GOAL_AUDITOR_API_KEY": "stale-fixture-key",
            "AGENTFS_GOAL_AUDITOR_BASE_URL": "https://stale-relay.invalid/v1"},
            policy, provider_transport=HOST_GATE_TRANSPORT)
        for child in (provider_environment.worker, provider_environment.task):
            self.assertNotIn("DEEPSEEK_API_KEY", child)
            self.assertNotIn("AGENTFS_DEEPSEEK_AUDITOR_API_KEY", child)
            self.assertNotIn("AGENTFS_DEEPSEEK_AUDITOR_BASE_URL", child)
            self.assertNotIn("official-fixture-key", child.values())
            self.assertNotIn("stale-fixture-key", child.values())
        verifier = core.GoalAuditor(audit_policy, Mock(), Mock(), provider_environment.auditor)
        self.assertEqual((verifier.base, verifier.key),
                         ("https://api.deepseek.com/v1", "official-fixture-key"))
        self.assertEqual((cap, ceiling), (1600, 12000))
        self.assertEqual(resolve(ROOT, spec)["boundary"], "round")
        self.assertEqual(parser().parse_args(["run", "--recovery", "tool"]).recovery, "tool")
        plan = json.loads((ROOT / "configs/pi/registered-recovery-experiment.template.json").read_text())
        self.assertEqual(len(plan["trials"]), 2)


if __name__ == "__main__":
    unittest.main()
