"""Fixture-only HTTP auditors; no paid model calls or official-score feedback."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
from auditing import PublicGoalAudit, PiReservations, environment_plan, build_public_evidence, pi_transcript
from auditing import core
from auditing.evidence import canonical_bytes
from auditing.environment import HOST_GATE_TRANSPORT, SHARED_HOST_PROVIDER, credential_policy


class Events:
    def __init__(self):
        self.rows = []

    def emit(self, event, **fields):
        self.rows.append({"event": event, **fields})


def verdict(complete=False):
    return {"achieved": complete, "feedback": "Public task evidence supports completion." if complete else "Run public tests."}


def response(complete=False):
    return 200, {"usage": {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6},
                 "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(verdict(complete))}}]}, {}


def failure(code="rate_limit_exceeded", status=429):
    return status, {"error": {"code": code, "type": code, "message": "fixture"}}, {"Retry-After": "0"}


class HTTPFixture:
    def __init__(self, replies):
        self.replies = replies
        self.requests = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                owner.requests.append(raw)
                status, payload, headers = owner.replies[min(len(owner.requests) - 1, len(owner.replies) - 1)]
                encoded = json.dumps(payload).encode()
                time.sleep(float(headers.get("X-Fixture-Delay", "0")))
                self.send_response(status)
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Content-Type", "application/json")
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                try:
                    self.wfile.write(encoded)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.01), daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    @property
    def base(self):
        return "http://127.0.0.1:" + str(self.server.server_port) + "/v1"


def spec(retry=True):
    policy = {"key_env": "AUDIT_KEY", "base_url_env": "AUDIT_URL", "model": "fixture-auditor", "max_output_tokens": 5}
    if retry:
        policy["retry_policy"] = "bounded-transient-audit-v1"
    return {"model": {"key_env": "MODEL_KEY"}, "max_total_output_tokens": 100,
            "goal_capture": {"enabled": True, "max_rounds": 3, "auditor": policy}}


class AuditTests(unittest.TestCase):
    def setup_adapter(self, server, *, wall=10, retry=True):
        original = spec(retry)
        original["goal_capture"]["auditor"]["timeout_seconds"] = wall
        env = environment_plan({"MODEL_KEY": "fixture-model-secret", "AUDIT_KEY": "fixture-auditor-secret",
                                "AUDIT_URL": server.base, "HOME": "/fixture"}, original)
        policy = core.goal_policy(original)
        budget = core.AuditorBudget(policy["auditor"], policy["max_rounds"])
        events = Events()
        adapter = PublicGoalAudit(original, instruction="Original public task.\n", task_identity={"suite": "fixture", "id": "one"},
                                  budget=budget, events=events, environment=env)
        evidence = {"goal": "Original public task.\n", "task_identity": {"suite": "fixture", "id": "one"}, "proof": "public"}
        return adapter, budget, events, env, evidence

    def test_incomplete_audit_continues_original_task_then_complete_separate_from_score(self):
        with HTTPFixture([response(), response(True)]) as server:
            adapter, budget, events, env, evidence = self.setup_adapter(server)
            agent_budget = core.GlobalBudget(10, 1, 10)
            agent = PiReservations(agent_budget)
            agent.reserve("worker:1", 10)
            agent.settle("worker:1", {"output": 3, "input": 4, "totalTokens": 7})
            first = adapter.audit(evidence, attempt_id=1)
            self.assertEqual(first.outcome, "continue")
            self.assertIn("Original public task.\n", first.feedback)
            self.assertIn("execution budget and deadline have not reset", first.feedback)
            second = adapter.audit(evidence, attempt_id=2)
            self.assertEqual(second.outcome, "public_complete")
            self.assertEqual(second.budget["issued_requests"], 2)
            self.assertEqual(second.budget["charged_budget_output_tokens"], 4)
            self.assertEqual(second.budget["usage_by_scope"]["agent"]["issued_requests"], 0)
            self.assertEqual(agent_budget.snapshot()["charged_budget_output_tokens"], 3)
            self.assertEqual(second.budget["usage_by_scope"]["auditor"]["issued_requests"], 2)
            self.assertNotIn("official", json.loads(server.requests[0])["messages"][1]["content"])

    def test_classified_transient_is_exactly_one_retry_and_unknown_usage_charged(self):
        with HTTPFixture([failure(), failure(), response(True)]) as server:
            adapter, budget, events, env, evidence = self.setup_adapter(server)
            result = adapter.audit(evidence, attempt_id=1)
            self.assertEqual(result.outcome, "audit_error")
            self.assertIsNone(result.feedback)
            self.assertEqual(len(server.requests), 2)
            self.assertEqual(server.requests[0], server.requests[1])
            self.assertEqual(budget.snapshot()["charged_budget_output_tokens"], 10)
            self.assertTrue(budget.snapshot()["settlement_complete"])
            self.assertEqual(sum(row["event"] == "audit_retry_decision" for row in events.rows), 2)

    def test_transient_retry_then_success_keeps_original_deadline(self):
        with HTTPFixture([failure(), response()]) as server:
            adapter, budget, events, env, evidence = self.setup_adapter(server)
            result = adapter.audit(evidence, attempt_id=1)
            self.assertEqual(result.outcome, "continue")
            self.assertEqual(len(server.requests), 2)
            deadlines = [row["global_budget"]["audit_deadline_monotonic_ns"] for row in events.rows if row["event"] == "audit_request_start"]
            self.assertEqual(len(set(deadlines)), 1)
            self.assertEqual(budget.snapshot()["charged_budget_output_tokens"], 7)

    def test_quota_auth_invalid_verdict_are_not_retried(self):
        invalid = (200, {"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}]}, {})
        for failed in [failure("insufficient_quota"), failure("authentication_error", 401), invalid]:
            with self.subTest(failed=failed), HTTPFixture([failed, response(True)]) as server:
                adapter, _, _, _, evidence = self.setup_adapter(server)
                result = adapter.audit(evidence, attempt_id=1)
                self.assertEqual(result.outcome, "audit_error")
                self.assertEqual(len(server.requests), 1)

    def test_response_contract_is_exact_bounded_and_failures_never_complete(self):
        invalid = [
            {}, {"achieved": True}, {"achieved": 1, "feedback": "done"},
            {"achieved": True, "feedback": ""}, {"achieved": True, "feedback": "   "},
            {"achieved": True, "feedback": None},
            {"achieved": True, "feedback": "x" * (core.AUDITOR_FEEDBACK_MAX_CHARS + 1)},
            {"achieved": True, "feedback": "done", "verdict": "complete"},
            {"achieved": False, "feedback": "continue", "next_instructions": "extra"},
        ]
        for answer in invalid:
            with self.subTest(answer=answer):
                status, payload, headers = response(True)
                payload["choices"][0]["message"]["content"] = json.dumps(answer)
                with HTTPFixture([(status, payload, headers), response(True)]) as server:
                    adapter, budget, _, _, evidence = self.setup_adapter(server)
                    decision = adapter.audit(evidence, attempt_id=1)
                    self.assertEqual(decision.outcome, "audit_error")
                    self.assertIsNone(decision.verdict)
                    self.assertIsNone(decision.feedback)
                    self.assertEqual(len(server.requests), 1)
                    self.assertEqual(budget.snapshot()["charged_budget_output_tokens"], 2)
                    self.assertTrue(budget.snapshot()["settlement_complete"])

    def test_refusal_truncation_and_missing_finish_reason_never_complete(self):
        for finish, refusal, content in [("length", None, None), ("content_filter", None, None),
                                          (None, None, None), ("stop", "refused", None),
                                          ("stop", None, "not-json")]:
            with self.subTest(finish=finish, refusal=refusal, content=content):
                status, payload, headers = response(True)
                choice = payload["choices"][0]
                choice["finish_reason"] = finish
                choice["message"]["refusal"] = refusal
                if content is not None:
                    choice["message"]["content"] = content
                with HTTPFixture([(status, payload, headers), response(True)]) as server:
                    adapter, budget, _, _, evidence = self.setup_adapter(server)
                    decision = adapter.audit(evidence, attempt_id=1)
                    self.assertEqual(decision.outcome, "audit_error")
                    self.assertIsNone(decision.feedback)
                    self.assertEqual(len(server.requests), 1)
                    self.assertTrue(budget.snapshot()["settlement_complete"])

    def test_feedback_at_character_bound_is_accepted_and_last_false_is_incomplete(self):
        status, payload, headers = response()
        answer = {"achieved": False, "feedback": "x" * core.AUDITOR_FEEDBACK_MAX_CHARS}
        payload["choices"][0]["message"]["content"] = json.dumps(answer)
        with HTTPFixture([(status, payload, headers)]) as server:
            adapter, _, _, _, evidence = self.setup_adapter(server)
            result = adapter.audit(evidence, attempt_id=adapter.max_rounds)
            self.assertEqual(result.outcome, "incomplete")
            self.assertEqual(result.verdict, answer)
            self.assertIsNone(result.feedback)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                adapter.audit(evidence, attempt_id=adapter.max_rounds)

    def test_exhausted_agent_requests_output_and_deadline_do_not_admit_or_charge_verifier(self):
        for requests, tokens, wall in [(1, 100, 10), (6, 5, 10), (6, 100, .01)]:
            with self.subTest(limits=(requests, tokens, wall)), HTTPFixture([response(True)]) as server:
                adapter, budget, _, _, evidence = self.setup_adapter(server)
                agent_budget = core.GlobalBudget(wall, requests, tokens)
                agent = PiReservations(agent_budget)
                agent.reserve("worker:1", 5)
                agent.settle_unknown()
                if wall < 1:
                    time.sleep(.02)
                before = agent_budget.snapshot()
                result = adapter.audit(evidence, attempt_id=1)
                self.assertEqual(result.outcome, "public_complete")
                self.assertEqual(len(server.requests), 1)
                after = agent_budget.snapshot()
                for field in ("issued_requests", "charged_budget_output_tokens", "original_deadline_monotonic_ns"):
                    self.assertEqual(after[field], before[field])
                self.assertEqual(budget.snapshot()["charged_budget_output_tokens"], 2)

    def test_adapter_rejects_agent_ledger_instead_of_silently_sharing_it(self):
        with HTTPFixture([response()]) as server:
            _, _, events, env, _ = self.setup_adapter(server)
            with self.assertRaisesRegex(TypeError, "independent AuditorBudget"):
                PublicGoalAudit(spec(), instruction="original", task_identity="one", events=events,
                                environment=env, budget=core.GlobalBudget(10, 3, 100))

    def test_wire_limit_and_identity_rejected_before_reservation(self):
        with HTTPFixture([response()]) as server:
            adapter, budget, _, _, evidence = self.setup_adapter(server)
            for bad in [{**evidence, "proof": "\\\"" * 200000}, {**evidence, "goal": "different"}]:
                with self.assertRaises(ValueError):
                    adapter.audit(bad, attempt_id=1)
            self.assertEqual(budget.snapshot()["issued_requests"], 0)
            self.assertEqual(len(server.requests), 0)

    def test_secret_aliases_removed_and_redacted_without_touching_original_environment(self):
        source = {"MODEL_KEY": "model-fixture-secret", "AUDIT_KEY": "audit-fixture-secret", "AUDIT_URL": "http://127.0.0.1:1/v1",
                  "HARMLESS_ALIAS": "prefix-audit-fixture-secret-suffix", "OTHER": "model-fixture-secret", "KEEP": "public"}
        before = dict(source)
        env = environment_plan(source, spec())
        self.assertEqual(env.task, {"KEEP": "public"})
        self.assertEqual(env.worker, {"KEEP": "public", "MODEL_KEY": "model-fixture-secret"})
        self.assertNotIn("MODEL_KEY", env.auditor)
        self.assertEqual(source, before)
        self.assertNotIn("audit-fixture-secret", json.dumps(env.redact({"error": source})))
        with self.assertRaisesRegex(ValueError, "known credential"):
            env.assert_public("task contains model-fixture-secret")
        self.assertNotIn("model-fixture-secret", repr(env))
        self.assertNotIn("audit-fixture-secret", json.dumps(env.redact({"path-audit-fixture-secret": "public"})))
        with self.assertRaisesRegex(ValueError, "known credential"):
            env.assert_public({"path-audit-fixture-secret": "public"})

    def test_a_scripted_model_row_plans_without_goal_capture_or_credentials(self):
        source = {"KEEP": "public"}
        scripted = {"model": {"script": "/task/script.json"}, "goal_capture": {"enabled": False}}
        env = environment_plan(source, scripted, provider_transport=HOST_GATE_TRANSPORT)
        self.assertEqual((env.worker, env.task, env.auditor), (source, source, {}))
        with self.assertRaisesRegex(ValueError, "goal_capture.enabled=true"):
            environment_plan(source, {"model": {"key_env": "MODEL_KEY"}}, provider_transport=HOST_GATE_TRANSPORT)

    def test_shared_host_key_requires_explicit_policy_and_trusted_transport(self):
        source = {"MODEL_KEY": "shared-fixture-secret", "AUDIT_KEY": "shared-fixture-secret",
                  "AUDIT_URL": "http://127.0.0.1:1/v1"}
        with self.assertRaisesRegex(ValueError, "identical values"):
            environment_plan(source, spec(), provider_transport=HOST_GATE_TRANSPORT)
        declared = dict(spec(), credential_policy=SHARED_HOST_PROVIDER)
        with self.assertRaisesRegex(ValueError, "requires the common host HTTP gate"):
            environment_plan(source, declared)
        # A user-supplied transport assertion is not the trusted caller argument.
        with self.assertRaises(ValueError):
            environment_plan(source, dict(declared, provider_transport=HOST_GATE_TRANSPORT))
        for value in ("unknown", "", None, True, {}):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "unknown provider credential policy"):
                credential_policy(dict(spec(), credential_policy=value))

    def test_shared_host_key_is_absent_from_all_child_environments_and_exports(self):
        source = {"MODEL_KEY": "shared-fixture-secret", "AUDIT_KEY": "shared-fixture-secret",
                  "AUDIT_URL": "http://127.0.0.1:1/v1", "ALIAS": "prefix-shared-fixture-secret-suffix",
                  "KEEP": "public"}
        before = dict(source)
        env = environment_plan(source, dict(spec(), credential_policy=SHARED_HOST_PROVIDER),
                               provider_transport=HOST_GATE_TRANSPORT)
        self.assertEqual(env.credential_policy, SHARED_HOST_PROVIDER)
        self.assertEqual(env.worker, {"KEEP": "public"})
        self.assertEqual(env.task, env.worker)
        self.assertEqual(env.auditor, {"AUDIT_KEY": source["AUDIT_KEY"], "AUDIT_URL": source["AUDIT_URL"]})
        self.assertEqual(source, before)
        self.assertNotIn("shared-fixture-secret", repr(env))
        self.assertNotIn("shared-fixture-secret", json.dumps(env.redact({"argv": list(source.values()), "error": source})))
        with self.assertRaisesRegex(ValueError, "known credential"):
            env.assert_public({"task_environment": {"INNOCENT_ALIAS": source["MODEL_KEY"]}})

    def test_cancelled_agent_reservation_is_not_refunded_or_reset(self):
        budget = core.GlobalBudget(10, 2, 10)
        agent = PiReservations(budget)
        agent.reserve("worker:1", 5)
        with self.assertRaisesRegex(RuntimeError, "settled"):
            agent.require_settled()
        agent.settle_unknown()
        agent.require_settled()
        with self.assertRaises(ValueError):
            agent.reserve("worker:1", 5)
        self.assertEqual(budget.snapshot()["charged_budget_output_tokens"], 5)

    def test_container_event_envelope_is_translated_with_original_provenance(self):
        frame = {"type": "event", "event": "sdk", "monotonicNs": "5", "identity": {},
                 "native": {"type": "tool_execution_end", "toolName": "read", "toolCallId": "native-call",
                            "isError": False, "result": {"content": [{"type": "text", "text": "actual public content"}]}}}
        outer = {"event": "agentsfs-worker", "container": "actual-owned-container", "source_byte_offset": 17,
                 "recovery_epoch": 1, "monotonic_ns": 9,
                 "raw": {"event": "pi-worker", "monotonic_ns": 7, "native": frame}}
        rows, provenance = pi_transcript([outer])
        self.assertEqual(rows[0]["call_id"], "native-call")
        self.assertEqual(rows[0]["observed_monotonic_ns"], "9")
        self.assertEqual(rows[0]["source_envelope"], "agentsfs-worker/raw/pi-worker/native")
        self.assertEqual(provenance["source_envelopes"], {"agentsfs-worker/raw/pi-worker/native": 1})

    def test_crab_worker_envelope_preserves_real_source_and_restore_epoch(self):
        records = []
        identity = {"runId": "same-logical-run", "recoveryEpoch": 1, "controlEpoch": 2}
        native_events = [
            {"type": "tool_execution_start", "toolName": "bash", "toolCallId": "original-tool-call",
             "args": {"command": "printf actual-public-result"}},
            {"type": "tool_execution_end", "toolName": "bash", "toolCallId": "original-tool-call", "isError": False,
             "result": {"content": [{"type": "text", "text": "actual-public-result"}], "structuredContent": {"exit_code": 0}}},
        ]
        for index, native in enumerate(native_events):
            frame = {"type": "event", "event": "sdk", "monotonicNs": str(index + 1), "identity": identity, "native": native}
            records.append({"event": "crab-worker", "source_byte_offset": 17 + index * 20, "recovery_epoch": 1,
                            "monotonic_ns": 100 + index, "instrumentation_scope": "external /work control only",
                            "raw": {"event": "pi-worker", "monotonic_ns": index + 10, "native": frame}})
        rows, provenance = pi_transcript(records)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["arguments"], native_events[0]["args"])
        self.assertEqual(rows[0]["result"]["details"]["exitCode"], 0)
        self.assertEqual(rows[0]["observed_monotonic_ns"], "101")
        self.assertEqual(rows[0]["source_envelope"], "crab-worker/raw/pi-worker/native")
        self.assertEqual(provenance["source_envelopes"], {"crab-worker/raw/pi-worker/native": 2})
        expected = hashlib.sha256(b"".join(canonical_bytes(record) + b"\n" for record in records)).hexdigest()
        self.assertEqual(provenance["source_events_sha256"], expected)
        self.assertEqual(provenance["missing_tool_starts"], 0)

    def test_actual_serialized_request_limit_precedes_any_reservation(self):
        with HTTPFixture([response()]) as server:
            adapter, budget, _, _, _ = self.setup_adapter(server)
            with self.assertRaisesRegex(ValueError, "actual serialized auditor request"):
                adapter.auditor.audit({"proof": "x" * 384000}, audit_id="bounded", round_id="one")
            self.assertEqual(budget.snapshot()["issued_requests"], 0)
            self.assertEqual(len(server.requests), 0)

    def test_slow_http_uses_own_timeout_without_becoming_agent_exhaustion(self):
        status, payload, _ = response()
        with HTTPFixture([(status, payload, {"X-Fixture-Delay": ".2"})]) as server:
            adapter, budget, _, _, evidence = self.setup_adapter(server, wall=.05)
            result = adapter.audit(evidence, attempt_id=1)
            self.assertEqual(result.outcome, "audit_error")
            self.assertEqual(len(server.requests), 1)
            self.assertIn("verifier assessment timeout", result.error["message"])
            self.assertEqual(result.budget["charged_budget_output_tokens"], 5)
            self.assertTrue(result.budget["settlement_complete"])

    def test_payload_response_and_export_secrets_redacted_only_in_copies(self):
        status, payload, headers = response()
        answer = verdict()
        answer["feedback"] = "fixture-auditor-secret"
        payload["choices"][0]["message"]["content"] = json.dumps(answer)
        with HTTPFixture([(status, payload, headers)]) as server:
            adapter, _, events, env, evidence = self.setup_adapter(server)
            evidence["proof"] = "fixture-model-secret and fixture-auditor-secret"
            result = adapter.audit(evidence, attempt_id=1)
            combined = json.dumps(result.__dict__) + json.dumps(events.rows) + server.requests[0].decode()
            self.assertNotIn("fixture-auditor-secret", combined)
            self.assertNotIn("fixture-model-secret", combined)
            self.assertIn("fixture-auditor-secret", evidence["proof"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workspace = root / "workspace"
            workspace.mkdir()
            (workspace / "proof.txt").write_text("fixture-model-secret")
            evidence = build_public_evidence(root / "public", instruction="original", task_identity="one", source_oracle={"entries": {}},
                       current_oracle={"entries": {"proof.txt": {"type": "file", "size": 20}}}, workspace=workspace, records=[],
                       round_record={"round_id": "one", "agent_exit_code": 0, "timed_out": False,
                                     "started_monotonic_ns": 0, "completed_monotonic_ns": 1}, environment=env)
            self.assertNotIn("fixture-model-secret", (root / "public/public-evidence.json").read_text())
            self.assertEqual((workspace / "proof.txt").read_text(), "fixture-model-secret")

    def test_real_pi_event_shape_maps_only_structured_outcomes_and_assistant_text(self):
        def frame(event, stamp):
            return {"type": "event", "event": "sdk", "monotonicNs": str(stamp), "identity": {}, "native": event}
        records = [frame({"type": "tool_execution_start", "toolCallId": "t", "toolName": "bash", "args": {"command": "make test"}}, 1),
                   frame({"type": "tool_execution_end", "toolCallId": "t", "toolName": "bash", "isError": False,
                          "result": {"content": [{"type": "text", "text": "exit 0"}], "structuredContent": {"exit_code": 7}}}, 2),
                   frame({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "thinking", "thinking": "private"}, {"type": "text", "text": "done"}]}}, 3)]
        rows, provenance = pi_transcript(records)
        self.assertEqual(rows[0]["result"]["details"]["exitCode"], 7)
        self.assertEqual(rows[0]["arguments"], {"command": "make test"})
        self.assertNotIn("private", json.dumps(rows))
        self.assertEqual(provenance["missing_tool_starts"], 0)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workspace = root / "workspace"
            workspace.mkdir()
            (workspace / "changed.txt").write_text("public content")
            env = environment_plan({"AUDIT_KEY": "fixture", "AUDIT_URL": "http://127.0.0.1:1"}, spec())
            evidence = build_public_evidence(root / "projection", instruction="Original task", task_identity={"id": "one"},
                     source_oracle={"entries": {}, "official_reward": "hidden"},
                     current_oracle={"entries": {"changed.txt": {"type": "file", "size": 14, "official_reward": "hidden"}}, "official_reward": "hidden"},
                     workspace=workspace, records=records, round_record={"round_id": "one", "agent_exit_code": 0, "timed_out": False,
                     "started_monotonic_ns": 0, "completed_monotonic_ns": 4, "official_result": "hidden"}, environment=env)
            self.assertEqual(evidence["goal"], "Original task")
            self.assertEqual(evidence["transcript_coverage"]["observed_tool_outcome_counts"]["exit_code_nonzero"], 1)
            self.assertNotIn("hidden", json.dumps(evidence))
            self.assertLessEqual(core.evidence_wire_bytes(evidence), 320000)


if __name__ == "__main__":
    unittest.main()
