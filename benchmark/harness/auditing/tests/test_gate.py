"""Real localhost HTTP/SSE admission tests, with fixture-only credentials."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.client import HTTPConnection, IncompleteRead
import hashlib
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit
import unittest
from urllib import error, request

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
from auditing import environment_plan, PublicGoalAudit
from auditing.gate import PiHTTPGate
from auditing import core
from auditing.environment import HOST_GATE_TRANSPORT, SHARED_HOST_PROVIDER
from events import EventLog
from test_auditing import Events, HTTPFixture, response, spec


def wire(*, usage=True, text="public", newline="\r\n"):
    chunks = [{"id": "exact-model-id", "choices": [{"index": 0, "delta": {"role": "assistant", "content": text}, "finish_reason": None}]},
              {"id": "exact-model-id", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}]
    if usage:
        chunks.append({"id": "exact-model-id", "choices": [], "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}})
    return ("".join("data: " + json.dumps(chunk) + newline * 2 for chunk in chunks) + "data: [DONE]" + newline * 2).encode()


class Upstream:
    def __init__(self, body=None, hold=False, reset_after=None):
        self.body = wire() if body is None else body
        self.reset_after = reset_after
        self.requests = []
        self.authorization_valid = []
        self.received = threading.Event()
        self.release = threading.Event()
        if not hold:
            self.release.set()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                owner.requests.append(self.rfile.read(int(self.headers["Content-Length"])))
                owner.authorization_valid.append(self.headers.get("Authorization") == "Bearer fixture-model-secret")
                owner.received.set()
                owner.release.wait(5)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                body = owner.body if owner.reset_after is None else owner.body[:owner.reset_after]
                try:
                    # Deliberate split through arbitrary JSON/SSE boundaries.
                    for start in range(0, len(body), 17):
                        self.wfile.write(body[start:start + 17])
                        self.wfile.flush()
                    if owner.reset_after is not None:
                        # The provider's connection drops mid-stream: let the gate
                        # read what was sent, then reset (RST) instead of closing.
                        time.sleep(.3)
                        self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                        self.connection.close()
                        self.close_connection = True
                except (BrokenPipeError, ConnectionResetError):
                    pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.01), daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_args):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    @property
    def base(self):
        return "http://127.0.0.1:" + str(self.server.server_port) + "/v1"


class GateTests(unittest.TestCase):
    def test_explicit_shared_host_key_keeps_roles_on_independent_budgets(self):
        with tempfile.TemporaryDirectory() as output, Upstream() as upstream, HTTPFixture([response()]) as auditor:
            declared = dict(spec(), credential_policy=SHARED_HOST_PROVIDER)
            key = "fixture-model-secret"
            env = environment_plan({"MODEL_KEY": key, "AUDIT_KEY": key, "AUDIT_URL": auditor.base}, declared,
                                   provider_transport=HOST_GATE_TRANSPORT)
            self.assertEqual(env.worker, {})
            self.assertEqual(env.task, {})
            budget, events = core.GlobalBudget(10, 2, 10), Events()
            gate = PiHTTPGate(base_url=upstream.base, api_key=key, model="fixture", max_output_tokens=5,
                              budget=budget, events=events, environment=env, output=Path(output) / "wire", fixture=True)
            try:
                base = gate.start()
                gate.rebind(epoch=0, incarnation="worker-1", identity={})
                self.assertEqual(self.send(base), upstream.body)
                gate.freeze(reason="public auditor handoff")
                audit = PublicGoalAudit(declared, instruction="Original public task.", task_identity={"id": "one"},
                                        budget=core.AuditorBudget(core.goal_policy(declared)["auditor"], 3), events=events, environment=env)
                decision = audit.audit({"goal": "Original public task.", "task_identity": {"id": "one"}}, attempt_id=1)
                self.assertEqual(decision.outcome, "continue")
                self.assertEqual(decision.budget["issued_requests"], 1)
                self.assertEqual(decision.budget["charged_budget_output_tokens"], 2)
                self.assertEqual(budget.snapshot()["issued_requests"], 1)
                self.assertEqual(budget.snapshot()["charged_budget_output_tokens"], 2)
                self.assertEqual(decision.budget["inflight_reserved_output_tokens"], 0)
                self.assertEqual(decision.budget["usage_by_scope"]["agent"]["issued_requests"], 0)
                self.assertEqual(decision.budget["usage_by_scope"]["auditor"]["issued_requests"], 1)
                self.assertEqual(upstream.authorization_valid, [True])
                self.assertEqual(len(auditor.requests), 1)
                self.assertNotIn(key, json.dumps(events.rows))
                self.assertFalse(any(key.encode() in path.read_bytes() for path in Path(output).rglob("*") if path.is_file()))
            finally:
                gate.close()

    def test_actual_event_log_preserves_outer_identity_through_real_gate_request(self):
        with tempfile.TemporaryDirectory() as output, Upstream() as upstream:
            root = Path(output)
            outer_identity = {"runId": "authoritative-run", "trialId": "authoritative-trial"}
            binding_identity = {"runId": "binding-run", "attemptId": 1, "controlEpoch": 0}
            events = EventLog(root / "outer-events.jsonl", outer_identity)
            environment = environment_plan({"MODEL_KEY": "fixture-model-secret", "AUDIT_KEY": "fixture-audit-secret",
                                            "AUDIT_URL": "http://127.0.0.1:1/v1"}, spec())
            gate = PiHTTPGate(base_url=upstream.base, api_key="fixture-model-secret", model="fixture", max_output_tokens=5,
                              budget=core.GlobalBudget(10, 5, 100), events=events, environment=environment,
                              output=root / "wire", fixture=True)
            try:
                base = gate.start()
                gate.rebind(epoch=0, incarnation="worker-1", identity=binding_identity)
                self.assertEqual(self.send(base), upstream.body)
                gate.freeze(reason="outer audit handoff")
            finally:
                gate.close()
            records = [json.loads(line) for line in events.path.read_text().splitlines()]
            rebound = next(record for record in records if record["event"] == "pi-gate-rebound")
            self.assertEqual(rebound["binding_identity"], binding_identity)
            self.assertTrue(records)
            self.assertTrue(all(record["identity"] == outer_identity for record in records))
            self.assertEqual(len(upstream.requests), 1)

    def gate(self, output, upstream, auditor=None, *, requests=10, tokens=100, before_admit=None, debug_logging=True):
        budget = core.GlobalBudget(10, requests, tokens)
        environment = environment_plan({"MODEL_KEY": "fixture-model-secret", "AUDIT_KEY": "fixture-audit-secret",
                                        "AUDIT_URL": auditor.base if auditor else "http://127.0.0.1:1/v1"}, spec())
        events = Events()
        gate = PiHTTPGate(base_url=upstream.base, api_key="fixture-model-secret", model="fixture", max_output_tokens=5,
                          budget=budget, events=events, environment=environment, output=Path(output) / "wire", fixture=True, before_admit=before_admit, debug_logging=debug_logging)
        base = gate.start()
        return gate, base, budget, events, environment

    def send(self, base, incarnation="worker-1", payload=None, route="/chat/completions", control_epoch=0):
        payload = payload or b'{ "model": "fixture", "stream": true, "max_tokens": 5, "messages": [] }'
        req = request.Request(base + route, payload, headers={"Content-Type": "application/json",
                              "Authorization": "Bearer client-anonymous", "x-agentsfs-incarnation": incarnation, **({"x-agentsfs-control-epoch": str(control_epoch)} if control_epoch is not None else {})}, method="POST")
        with request.urlopen(req, timeout=5) as response:
            return response.read()

    def test_declared_boundary_is_before_reservation_and_stays_frozen_until_rebind(self):
        calls = []
        receipt = {"trigger": "public_output", "source_identity": {"attemptId": 1}, "native_point": "existing-point"}

        def observe(**arguments):
            calls.append(arguments)
            return receipt if len(calls) == 1 else None

        with tempfile.TemporaryDirectory() as output, Upstream() as upstream:
            gate, base, budget, events, _ = self.gate(output, upstream, before_admit=observe)
            try:
                gate.rebind(epoch=0, incarnation="worker-1", identity={"attemptId": 1})
                with self.assertRaises(error.HTTPError) as rejected:
                    self.send(base)
                self.assertEqual(rejected.exception.code, 409)
                self.assertEqual(json.load(rejected.exception)["error"]["type"], "recovery_boundary")
                self.assertEqual(gate.state, "frozen")
                self.assertEqual(gate.boundary, receipt)
                gate.boundary["native_point"] = "cannot mutate gate receipt"
                self.assertEqual(gate.status()["boundary"], receipt)
                self.assertEqual(calls[0]["payload"]["model"], "fixture")
                self.assertEqual(calls[0]["binding"]["identity"], {"attemptId": 1})
                receipt["native_point"] = "caller cannot mutate gate receipt"
                self.assertEqual(gate.boundary["native_point"], "existing-point")
                with self.assertRaises(error.HTTPError):
                    self.send(base)
                self.assertEqual(len(calls), 1)
                self.assertEqual(budget.snapshot()["issued_requests"], 0)
                self.assertEqual(upstream.requests, [])
                boundary = next(row for row in events.rows if row["event"] == "pi-gate-boundary")
                self.assertFalse(boundary["reservation_created"])
                self.assertFalse(boundary["upstream_sent"])
                gate.freeze(reason="host drains before recovery")
                gate.rebind(epoch=1, incarnation="worker-1", identity={"attemptId": 2})
                self.assertIsNone(gate.boundary)
                self.assertEqual(self.send(base, control_epoch=1), upstream.body)
                gate.freeze(reason="settle continuation")
                self.assertEqual(len(calls), 2)
                self.assertEqual(len(upstream.requests), 1)
                self.assertEqual(budget.snapshot()["issued_requests"], 1)
            finally:
                gate.close()

    def test_invalid_and_stale_requests_cannot_invoke_boundary_observer(self):
        calls = []
        with tempfile.TemporaryDirectory() as output, Upstream() as upstream:
            gate, base, budget, _, _ = self.gate(output, upstream, before_admit=lambda **value: calls.append(value))
            try:
                gate.rebind(epoch=1, incarnation="worker-1", identity={"controlEpoch": 1})
                cases = [dict(control_epoch=0), dict(control_epoch=None), dict(control_epoch="01"),
                         dict(control_epoch=1, incarnation="stale-worker"),
                         dict(control_epoch=1, payload=b'{"model":"fixture","stream":true,"max_tokens":6}'),
                         dict(control_epoch=1, payload=b'{"model":"fixture","stream":true,"max_tokens":5,"max_tokens":5}'),
                         dict(control_epoch=1, route="/messages"),
                         dict(control_epoch=1, payload=b'{"model":"fixture-model-secret","stream":true,"max_tokens":5}')]
                for case in cases:
                    with self.subTest(case=case), self.assertRaises(error.HTTPError):
                        self.send(base, **case)
                self.assertEqual(calls, [])
                self.assertEqual(upstream.requests, [])
                self.assertEqual(budget.snapshot()["issued_requests"], 0)
            finally:
                gate.close()

    def test_observer_error_or_invalid_receipt_fences_without_reservation(self):
        def failing(**_arguments):
            raise RuntimeError("fixture-model-secret must never escape error")

        def rpc_timeout(**_arguments):
            raise TimeoutError("session.info did not finish")

        for observer in (failing, rpc_timeout, lambda **_: [], lambda **_: {"unsafe": "fixture-model-secret"},
                         lambda **_: {"not_json": float("nan")}, lambda **_: {"large": "x" * 65536}):
            with self.subTest(observer=observer), tempfile.TemporaryDirectory() as output, Upstream() as upstream:
                gate, base, budget, events, _ = self.gate(output, upstream, before_admit=observer)
                try:
                    gate.rebind(epoch=0, incarnation="worker-1", identity={})
                    with self.assertRaises(error.HTTPError) as rejected:
                        self.send(base)
                    self.assertEqual(rejected.exception.code, 503)
                    self.assertEqual(json.load(rejected.exception)["error"]["type"], "admission_observer_failed")
                    self.assertEqual(gate.state, "frozen")
                    self.assertIsNone(gate.boundary)
                    self.assertIsNotNone(gate.status()["admission_observer_failure"])
                    self.assertEqual(upstream.requests, [])
                    self.assertEqual(budget.snapshot()["issued_requests"], 0)
                    self.assertNotIn("fixture-model-secret", json.dumps(events.rows))
                finally:
                    gate.close()

    def test_observer_watchdog_exhaustion_is_normal_pre_reservation_rejection(self):
        for raises_in_observer in (False, True, "native"):
            with self.subTest(raises_in_observer=raises_in_observer), tempfile.TemporaryDirectory() as output, Upstream() as upstream:
                calls, now = [], [time.monotonic()]

                def observe(**_arguments):
                    calls.append(True)
                    now[0] = budget.deadline + 1
                    if raises_in_observer == 'native':
                        from goal import BudgetExhausted
                        raise BudgetExhausted('enabled native quota reached during read-only observation')
                    if raises_in_observer:
                        budget.require_time()

                gate, base, budget, events, _ = self.gate(output, upstream, before_admit=observe)
                try:
                    budget.clock = lambda: now[0]
                    gate.rebind(epoch=0, incarnation="worker-1", identity={})
                    with self.assertRaises(error.HTTPError) as rejected:
                        self.send(base)
                    rejected.exception.close()
                    self.assertEqual(rejected.exception.code, 409)
                    self.assertIsNone(gate.status()["admission_observer_failure"])
                    self.assertIsNone(gate.boundary)
                    self.assertEqual(budget.snapshot()["issued_requests"], 0)
                    self.assertEqual(budget.reservations, {})
                    self.assertEqual(upstream.requests, [])
                    self.assertEqual(gate.active, {})
                    self.assertFalse(any(row["event"] == "pi-gate-observer-failed" for row in events.rows))
                    denied = next(row for row in events.rows if row["event"] == "pi-gate-rejected")
                    self.assertEqual(denied["reason"], "BudgetExhausted")
                    self.assertFalse(denied["upstream_sent"])
                    with self.assertRaises(error.HTTPError) as still_expired:
                        self.send(base)
                    still_expired.exception.close()
                    # A later arrival is denied at the existing request-body
                    # deadline check, before the observer is invoked again.
                    self.assertEqual(still_expired.exception.code, 408)
                    self.assertEqual(calls, [True])
                    self.assertEqual(upstream.requests, [])
                finally:
                    gate.close()

    def test_admission_observer_call_is_recorded_on_its_request(self):
        # The recovery oracle runs here on the request path; its call interval,
        # start to return, is reported so that it is not counted as method hold.
        inside = []

        def observe(**_arguments):
            inside.append(time.monotonic_ns())
            time.sleep(.02)
            inside.append(time.monotonic_ns())

        for observer in (observe, None):
            with tempfile.TemporaryDirectory() as output, Upstream() as upstream:
                gate, base, _, events, _ = self.gate(output, upstream, before_admit=observer)
                try:
                    gate.rebind(epoch=0, incarnation="worker-1", identity={"attemptId": 1})
                    self.send(base)
                    gate.freeze(reason="inspect the admission interval")
                finally:
                    gate.close()
                sent = next(row for row in events.rows if row["event"] == "pi-gate-request")
                if observer is None:
                    self.assertNotIn("admission_observer_started_monotonic_ns", sent)
                    continue
                started = sent["admission_observer_started_monotonic_ns"]
                returned = sent["admission_observer_returned_monotonic_ns"]
                self.assertLessEqual(sent["received_monotonic_ns"], started)
                self.assertLessEqual(started, inside[0])
                self.assertLessEqual(inside[1], returned)
                self.assertGreaterEqual(returned - started, 20_000_000)
                self.assertEqual(gate.admission_observed, {})

    def test_observer_copies_cannot_rewrite_forwarded_request_or_binding(self):
        def observe(*, payload, binding):
            payload["model"] = "changed-by-observer"
            binding["identity"]["attemptId"] = 999
            binding["epoch"] = 999

        with tempfile.TemporaryDirectory() as output, Upstream() as upstream:
            gate, base, _, _, _ = self.gate(output, upstream, before_admit=observe)
            try:
                gate.rebind(epoch=0, incarnation="worker-1", identity={"attemptId": 1})
                body = b'{ "model": "fixture", "stream": true, "max_tokens": 5, "messages": [] }'
                self.send(base, payload=body)
                gate.freeze(reason="inspect original request binding")
                self.assertEqual(upstream.requests, [body])
                metadata = json.loads(next((Path(output) / "wire").glob("*/metadata.json")).read_text())
                self.assertEqual(metadata["binding"]["epoch"], 0)
                self.assertEqual(metadata["binding"]["identity"]["attemptId"], 1)
            finally:
                gate.close()

    def test_original_body_sse_recording_and_shared_auditor_budget(self):
        with tempfile.TemporaryDirectory() as output, Upstream() as upstream, HTTPFixture([response()]) as auditor:
            gate, base, budget, events, environment = self.gate(output, upstream, auditor)
            try:
                gate.rebind(epoch=0, incarnation="worker-1", identity={"runId": "run", "attemptId": 1})
                body = b'{ "model":"fixture", "stream":true, "max_completion_tokens":5, "messages": [] }'
                actual = self.send(base, payload=body)
                self.assertEqual(upstream.requests, [body])
                self.assertEqual(upstream.authorization_valid, [True])
                self.assertEqual(actual, upstream.body)
                gate.freeze(reason="audit handoff")
                directory = next((Path(output) / "wire").iterdir())
                self.assertEqual((directory / "request.body").read_bytes(), body)
                self.assertEqual((directory / "response.body").read_bytes(), actual)
                metadata = json.loads((directory / "metadata.json").read_text())
                self.assertEqual(metadata["request_sha256"], hashlib.sha256(body).hexdigest())
                self.assertEqual(metadata["binding"]["epoch"], 0)
                self.assertLessEqual(metadata["received_monotonic_ns"], metadata["upstream_send_monotonic_ns"])
                self.assertTrue(metadata["chunks"])
                audit = PublicGoalAudit(spec(), instruction="Original task", task_identity="one",
                                        budget=core.AuditorBudget(core.goal_policy(spec())["auditor"], 3),
                                        events=events, environment=environment)
                result = audit.audit({"goal": "Original task", "task_identity": "one"}, attempt_id=1)
                self.assertEqual(result.outcome, "continue")
                self.assertEqual(result.budget["issued_requests"], 1)
                self.assertEqual(result.budget["charged_budget_output_tokens"], 2)
                combined = b"".join(path.read_bytes() for path in Path(output).rglob("*") if path.is_file()) + json.dumps(events.rows).encode()
                self.assertNotIn(b"fixture-model-secret", combined)
                self.assertNotIn(b"fixture-audit-secret", combined)
            finally:
                gate.close()

    def test_frozen_and_stale_epoch_requests_never_reach_upstream(self):
        with tempfile.TemporaryDirectory() as output, Upstream() as upstream:
            gate, base, budget, _, _ = self.gate(output, upstream)
            try:
                with self.assertRaises(error.HTTPError):
                    self.send(base)
                self.assertEqual(budget.snapshot()["issued_requests"], 0)
                gate.rebind(epoch=0, incarnation="worker-1", identity={})
                self.send(base)
                gate.freeze(reason="restore")
                with self.assertRaises(error.HTTPError):
                    self.send(base)
                with self.assertRaises(ValueError):
                    gate.rebind(epoch=0, incarnation="worker-1", identity={})
                gate.rebind(epoch=1, incarnation="worker-2", identity={"recoveryEpoch": 1})
                with self.assertRaises(error.HTTPError):
                    self.send(base)
                self.send(base, incarnation="worker-2", control_epoch=1)
                gate.freeze(reason="check settlement")
                self.assertEqual(len(upstream.requests), 2)
                self.assertEqual(budget.snapshot()["issued_requests"], 2)
            finally:
                gate.close()

    def test_late_inflight_settles_without_reopening_frozen_gate(self):
        with tempfile.TemporaryDirectory() as output, Upstream(hold=True) as upstream:
            gate, base, budget, _, _ = self.gate(output, upstream)
            result = []
            try:
                gate.rebind(epoch=0, incarnation="worker-1", identity={})
                client = threading.Thread(target=lambda: result.append(self.send(base)))
                client.start()
                self.assertTrue(upstream.received.wait(2))
                with self.assertRaises(TimeoutError):
                    gate.freeze(reason="native restore", timeout_s=.02)
                with self.assertRaises(RuntimeError):
                    gate.rebind(epoch=1, incarnation="worker-1", identity={})
                with self.assertRaises(error.HTTPError):
                    self.send(base)
                upstream.release.set()
                client.join(timeout=5)
                gate.freeze(reason="settle")
                self.assertEqual(result, [upstream.body])
                self.assertEqual(gate.state, "frozen")
                self.assertEqual(budget.snapshot()["charged_budget_output_tokens"], 2)
                self.assertEqual(len(upstream.requests), 1)
                with self.assertRaises(error.HTTPError):
                    self.send(base)
                gate.rebind(epoch=1, incarnation="worker-1", identity={"recoveryEpoch": 1})
                self.send(base, control_epoch=1)
            finally:
                upstream.release.set()
                gate.close()

    def test_final_drain_after_expired_agent_deadline_never_reopens_admission(self):
        with tempfile.TemporaryDirectory() as output, Upstream(hold=True) as upstream:
            gate, base, budget, _, _ = self.gate(output, upstream)
            now = [budget.started]
            budget.clock = lambda: now[0]
            results = []
            def send():
                try:
                    results.append(self.send(base))
                except error.HTTPError as failed:
                    results.append(failed.code)
            try:
                gate.rebind(epoch=0, incarnation="worker-1", identity={})
                client = threading.Thread(target=send)
                client.start()
                self.assertTrue(upstream.received.wait(2))
                now[0] = budget.deadline + 1
                release = threading.Timer(.03, upstream.release.set)
                release.start()
                gate.freeze(reason="final assessment", timeout_s=1, drain_after_deadline=True)
                client.join(timeout=2)
                release.join()
                self.assertEqual(gate.state, "frozen")
                self.assertTrue(budget.snapshot()["settlement_complete"])
                self.assertEqual(budget.snapshot()["issued_requests"], 1)
                self.assertEqual(budget.snapshot()["charged_budget_output_tokens"], 5)
                with self.assertRaises(error.HTTPError):
                    self.send(base)
                with self.assertRaises(core.BudgetExhausted):
                    gate.rebind(epoch=1, incarnation="worker-1", identity={})
                self.assertEqual(len(upstream.requests), 1)
            finally:
                upstream.release.set()
                gate.close()

    def test_missing_usage_is_full_reservation_not_zero(self):
        with tempfile.TemporaryDirectory() as output, Upstream(wire(usage=False)) as upstream:
            gate, base, budget, _, _ = self.gate(output, upstream)
            try:
                gate.rebind(epoch=0, incarnation="worker-1", identity={})
                self.assertEqual(self.send(base), upstream.body)
                gate.freeze(reason="check")
                snapshot = budget.snapshot()
                self.assertEqual(snapshot["charged_budget_output_tokens"], 5)
                self.assertEqual(snapshot["usage_by_scope"]["agent"]["conservative_settlements"], 1)
            finally:
                gate.close()

    def test_unsupported_protocol_invalid_cap_and_secret_body_do_not_reserve(self):
        with tempfile.TemporaryDirectory() as output, Upstream() as upstream:
            gate, base, budget, _, _ = self.gate(output, upstream)
            try:
                gate.rebind(epoch=0, incarnation="worker-1", identity={})
                cases = [("/messages", {"model": "fixture", "stream": True, "max_tokens": 5}),
                         ("/chat/completions", {"model": "fixture", "stream": True, "max_tokens": 6}),
                         ("/chat/completions", {"model": "fixture", "stream": True, "max_tokens": 5, "messages": ["fixture-model-secret"]})]
                for route, payload in cases:
                    with self.assertRaises(error.HTTPError):
                        self.send(base, route=route, payload=json.dumps(payload).encode())
                self.assertEqual(len(upstream.requests), 0)
                self.assertEqual(budget.snapshot()["issued_requests"], 0)
            finally:
                gate.close()

    def test_request_body_started_before_freeze_cannot_enter_new_epoch(self):
        with tempfile.TemporaryDirectory() as output, Upstream() as upstream:
            gate, base, budget, events, _ = self.gate(output, upstream)
            endpoint = urlsplit(base)
            connection = HTTPConnection(endpoint.hostname, endpoint.port, timeout=5)
            try:
                gate.rebind(epoch=0, incarnation="worker-1", identity={})
                body = b'{"model":"fixture","stream":true,"max_tokens":5}'
                connection.putrequest("POST", "/v1/chat/completions")
                connection.putheader("Content-Length", str(len(body)))
                connection.putheader("x-agentsfs-incarnation", "worker-1")
                connection.putheader("x-agentsfs-control-epoch", "0")
                connection.endheaders()
                connection.send(body[:10])
                deadline = time.monotonic() + 2
                while not any(row["event"] == "pi-gate-arrived" for row in events.rows):
                    if time.monotonic() >= deadline:
                        self.fail("request arrival was not observed")
                    time.sleep(.005)
                gate.freeze(reason="restore")
                gate.rebind(epoch=1, incarnation="worker-1", identity={"controlEpoch": 1})
                connection.send(body[10:])
                response = connection.getresponse()
                response.read()
                self.assertEqual(response.status, 409)
                self.assertEqual(upstream.requests, [])
                self.assertEqual(budget.snapshot()["issued_requests"], 0)
            finally:
                connection.close()
                gate.close()

    def test_old_missing_malformed_and_duplicate_epoch_arriving_after_same_incarnation_rebind_never_admit(self):
        with tempfile.TemporaryDirectory() as output, Upstream() as upstream:
            gate, base, budget, events, _ = self.gate(output, upstream)
            try:
                gate.rebind(epoch=0, incarnation="same-criu-incarnation", identity={"controlEpoch": 0})
                gate.freeze(reason="native restore")
                gate.rebind(epoch=1, incarnation="same-criu-incarnation", identity={"controlEpoch": 1})
                for value in (None, "0", "00", "-1", "1.0", "1,0", "9007199254740992"):
                    with self.subTest(wire_epoch=value), self.assertRaises(error.HTTPError):
                        self.send(base, incarnation="same-criu-incarnation", control_epoch=value)
                endpoint = urlsplit(base)
                connection = HTTPConnection(endpoint.hostname, endpoint.port, timeout=5)
                try:
                    body = b'{"model":"fixture","stream":true,"max_tokens":5}'
                    connection.putrequest("POST", "/v1/chat/completions")
                    connection.putheader("Content-Length", str(len(body)))
                    connection.putheader("x-agentsfs-incarnation", "same-criu-incarnation")
                    connection.putheader("x-agentsfs-control-epoch", "1")
                    connection.putheader("x-agentsfs-control-epoch", "0")
                    connection.endheaders(body)
                    response = connection.getresponse()
                    response.read()
                    self.assertEqual(response.status, 409)
                finally:
                    connection.close()
                self.assertEqual(upstream.requests, [])
                self.assertEqual(budget.snapshot()["issued_requests"], 0)
                rejected = [row for row in events.rows if row["event"] == "pi-gate-rejected"]
                self.assertEqual(len(rejected), 8)
                old = next(row for row in rejected if row["request_control_epoch"] == 0)
                self.assertEqual(old["epoch"], 1)
                self.assertTrue(all(not row["upstream_sent"] for row in rejected))
                self.send(base, incarnation="same-criu-incarnation", control_epoch=1)
                gate.freeze(reason="qualified current epoch only")
                metadata = json.loads(next((Path(output) / "wire").glob("*/metadata.json")).read_text())
                self.assertEqual(metadata["binding"]["request_control_epoch"], 1)
                self.assertEqual(metadata["binding"]["admission_contract"], "incarnation-control-epoch-v1")
                self.assertEqual(budget.snapshot()["issued_requests"], 1)
            finally:
                gate.close()

    def test_upstream_echo_of_key_is_never_captured_and_fences_gate(self):
        with tempfile.TemporaryDirectory() as output, Upstream(wire(text="fixture-model-secret")) as upstream:
            gate, base, budget, events, _ = self.gate(output, upstream)
            try:
                gate.rebind(epoch=0, incarnation="worker-1", identity={})
                with self.assertRaises(IncompleteRead) as cut:  # the client sees the transfer fail
                    self.send(base)
                gate.freeze(reason="check")
                self.assertNotIn(b"fixture-model-secret", cut.exception.partial)
                self.assertEqual(list((Path(output) / "wire").iterdir()), [])
                self.assertEqual(budget.snapshot()["charged_budget_output_tokens"], 5)
                self.assertNotIn("fixture-model-secret", json.dumps(events.rows))
            finally:
                gate.close()



    def test_upstream_reset_after_headers_reaches_pi_as_an_incomplete_response(self):
        # W2 76: DeepSeek reset the connection mid-stream. A clean end
        # of the relayed body left a cut SSE event, which Pi's SDK reports as
        # malformed JSON, a non-retryable error; an incomplete transfer is what
        # the upstream itself would have shown, and Pi retries it.
        body = wire()
        with tempfile.TemporaryDirectory() as output, Upstream(body, reset_after=60) as upstream:
            gate, base, budget, events, _ = self.gate(output, upstream)
            try:
                gate.rebind(epoch=0, incarnation="worker-1", identity={})
                with self.assertRaises(IncompleteRead) as cut:
                    self.send(base)
                self.assertTrue(body.startswith(cut.exception.partial))
                gate.freeze(reason="check")
                settled = [row for row in events.rows if row["event"] == "pi-gate-settled"]
                self.assertEqual([row["failure"] for row in settled], ["ConnectionResetError"])
                metadata = json.loads(next((Path(output) / "wire").glob("*/metadata.json")).read_text())
                self.assertEqual((metadata["status"], metadata["failure"], metadata["usage"]), (200, "ConnectionResetError", None))
            finally:
                gate.close()

    def test_complete_response_is_one_chunked_body_with_its_terminator(self):
        with tempfile.TemporaryDirectory() as output, Upstream() as upstream:
            gate, base, _, _, _ = self.gate(output, upstream)
            try:
                gate.rebind(epoch=0, incarnation="worker-1", identity={})
                connection = HTTPConnection(urlsplit(base).hostname, urlsplit(base).port, timeout=5)
                connection.request("POST", "/v1/chat/completions", b'{ "model": "fixture", "stream": true, "max_tokens": 5, "messages": [] }',
                                   {"Content-Type": "application/json", "x-agentsfs-incarnation": "worker-1", "x-agentsfs-control-epoch": "0"})
                response = connection.getresponse()
                self.assertEqual(response.getheader("Transfer-Encoding"), "chunked")
                self.assertEqual(response.read(), upstream.body)
                connection.close()
            finally:
                gate.close()

    def test_default_metadata_keeps_exact_forwarding_usage_and_no_wire_bodies(self):
        sentinel = 'PRIVATE_WIRE_SENTINEL'
        with tempfile.TemporaryDirectory() as output, Upstream(wire(text=sentinel)) as upstream:
            gate, base, budget, events, _ = self.gate(output, upstream, debug_logging=False)
            try:
                gate.rebind(epoch=0, incarnation='worker-1', identity={})
                payload = json.dumps(dict(model='fixture', stream=True, max_tokens=5,
                    messages=[dict(role='user',content=sentinel)])).encode()
                self.assertEqual(self.send(base,payload=payload),upstream.body)
                gate.freeze(reason='fixture')
                self.assertEqual(budget.snapshot()['charged_budget_output_tokens'],2)
                files=list((Path(output)/'wire').rglob('*'))
                self.assertFalse(any(path.suffix=='.body' for path in files))
                for path in files:
                    if path.is_file():self.assertNotIn(sentinel,path.read_text())
                self.assertNotIn(sentinel,json.dumps(events.rows))
                metadata=json.loads(next((Path(output)/'wire').glob('*/metadata.json')).read_text())
                self.assertEqual(metadata['chunks'],[])
                self.assertEqual(metadata['sse_events'],[])
                self.assertEqual(metadata['response_bytes'],len(upstream.body))
            finally:gate.close()


if __name__ == "__main__":
    unittest.main()
