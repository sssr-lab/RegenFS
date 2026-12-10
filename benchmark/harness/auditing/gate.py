"""External raw ChatCompletions admission gate; keys never enter the tool worker.

This host process, its reservation ledger and epoch authority must stay outside
all filesystem/process checkpoints. It forwards original body/SSE bytes and only
observes protocol/usage; it never creates responses, tool calls or tool results.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.client import HTTPConnection, HTTPSConnection
from dataclasses import replace
import hashlib
import json
import math
import os
from pathlib import Path
import re
import threading
import time
from urllib.parse import urlsplit
from goal import BudgetExhausted as NativeBudgetExhausted

from .environment import RedactedEvents
from . import core

MAX_REQUEST = 32 * 1024 * 1024
MAX_RESPONSE = 32 * 1024 * 1024
ADMISSION_CONTRACT = "incarnation-control-epoch-v1"
MAX_BOUNDARY_RECEIPT = 64 * 1024


class RecoveryBoundary(Exception):
    """A trusted host observer stopped admission before any reservation."""


class AdmissionObserverFailure(Exception):
    """The optional host observer failed; admission remains frozen."""


def wire_control_epoch(headers):
    """One canonical safe integer header; malformed input is never logged raw."""
    values = headers.get_all("x-agentsfs-control-epoch", [])
    if len(values) != 1:
        return None, "missing" if not values else "duplicate"
    value = values[0]
    if not re.fullmatch(r"0|[1-9][0-9]{0,15}", value) or int(value) > 9007199254740991:
        return None, "malformed"
    return int(value), "ok"


def strict_json(payload):
    def unique(pairs):
        value = {}
        for name, item in pairs:
            if name in value:
                raise ValueError("ambiguous duplicate JSON key")
            value[name] = item
        return value

    def invalid_constant(_value):
        raise ValueError("nonfinite JSON value")

    return json.loads(payload, object_pairs_hook=unique, parse_constant=invalid_constant)


class ChatUsageObserver:
    """Incremental SSE metadata observer; original bytes remain untouched."""

    def __init__(self, *, diagnostics=False):
        self.diagnostics = diagnostics
        self.buffer = b""
        self.usage = None
        self.usage_count = 0
        self.done_count = 0
        self.finish_reasons = []
        self.errors = []
        self.events = []

    def feed(self, chunk, observed_ns):
        self.buffer += chunk
        while True:
            separator = re.search(rb"\r?\n\r?\n", self.buffer)
            if separator is None:
                return
            # Delimiters are observed only; forwarded/recorded bytes are exact.
            frame, self.buffer = self.buffer[:separator.start()], self.buffer[separator.end():]
            payload = b"\n".join(line[5:].lstrip() for line in frame.splitlines() if line.startswith(b"data:"))
            if not payload:
                continue
            if payload == b"[DONE]":
                self.done_count += 1
                continue
            if self.done_count:
                if "data_after_done" not in self.errors:
                    self.errors.append("data_after_done")
            try:
                value = strict_json(payload)
                if not isinstance(value, dict) or not isinstance(value.get("choices"), list):
                    raise ValueError("invalid ChatCompletions event")
                usage = value.get("usage")
                if usage is not None:
                    self.usage_count += 1
                    if not isinstance(usage, dict):
                        raise ValueError("invalid usage object")
                    self.usage = usage
                for choice in value["choices"]:
                    if not isinstance(choice, dict):
                        raise ValueError("invalid choice")
                    if choice.get("finish_reason") is not None:
                        if len(self.finish_reasons) < 2:
                            self.finish_reasons.append(choice["finish_reason"])
                if self.diagnostics:
                    self.events.append({"observed_monotonic_ns": observed_ns,
                                        "event_sha256": hashlib.sha256(payload).hexdigest()})
            except (ValueError, TypeError):
                if "malformed_chat_event" not in self.errors:
                    self.errors.append("malformed_chat_event")

    def finish(self, status):
        if self.buffer.strip():
            self.errors.append("unterminated_sse_frame")
        if self.done_count != 1:
            self.errors.append("missing_or_duplicate_done")
        if len(self.finish_reasons) != 1 or self.finish_reasons[0] not in {"stop", "tool_calls", "length", "content_filter", "function_call"}:
            self.errors.append("missing_or_ambiguous_finish_reason")
        if self.usage_count != 1:
            self.errors.append("missing_or_ambiguous_usage")
        usage = self.usage or {}
        known = status == 200 and not self.errors
        normalized = {"output_tokens": usage.get("completion_tokens"), "input_tokens": usage.get("prompt_tokens"),
                      "total_tokens": usage.get("total_tokens"), "output_tokens_details": {key:value for key,value in (usage.get("completion_tokens_details") or {}).items() if type(value) in (int,float)} if isinstance(usage.get("completion_tokens_details"),dict) else None}
        return normalized if known else None


class PiHTTPGate:
    def __init__(self, *, base_url, api_key, model, max_output_tokens, budget, events, environment,
                 output, fixture=False, timeout_s=180, max_response_bytes=MAX_RESPONSE, before_admit=None, debug_logging=False):
        if not isinstance(budget, core.GlobalBudget) or budget.native_accounting:
            raise TypeError("HTTP gate requires the same bounded external GlobalBudget as the auditor")
        parsed = urlsplit(base_url)
        loopback = parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
        if not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment or not (parsed.scheme == "https" or fixture and loopback):
            raise ValueError("gate upstream requires credential-free HTTPS or explicit loopback fixture")
        if not api_key or not model or type(max_output_tokens) is not int or max_output_tokens <= 0:
            raise ValueError("gate requires explicit credential, model and output cap")
        if before_admit is not None and not callable(before_admit):
            raise TypeError("before_admit must be a trusted callable or None")
        self.debug_logging = debug_logging
        self.before_admit = before_admit
        self._boundary = None
        self.admission_observer_failure = None
        self.base_url, self.api_key, self.model = base_url.rstrip("/"), api_key, model
        if type(max_response_bytes) is not int or max_response_bytes <= 0 or not isinstance(timeout_s, (int, float)) or not math.isfinite(timeout_s) or timeout_s <= 0:
            raise ValueError("gate response/deadline bounds must be finite and positive")
        self.max_output_tokens, self.budget = max_output_tokens, budget
        self.secrets = tuple(dict.fromkeys((api_key, *environment.secrets)))
        self.environment = replace(environment, secrets=self.secrets)
        self.events = RedactedEvents(events, self.environment)
        self.output = Path(output).resolve()
        self.output.mkdir(parents=True, mode=0o700, exist_ok=False)
        self.timeout_s, self.max_response_bytes = timeout_s, max_response_bytes
        self.condition = threading.Condition(threading.RLock())
        self.state, self.epoch, self.incarnation = "frozen", -1, None
        self.binding = {}
        self.active = {}
        # The admission observer interval (start to return) of each admitted
        # request, reported on its pi-gate-request.
        self.admission_observed = {}
        self.server = self.thread = None

    def start(self):
        gate = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                pass

            def fail(self, status, message, error_type="external_admission_rejected"):
                encoded = json.dumps({"error": {"type": error_type, "message": message}}).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Connection", "close")
                self.close_connection = True
                self.end_headers()
                self.wfile.write(encoded)

            def do_POST(self):
                gate._handle(self)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.01), daemon=True)
        self.thread.start()
        return "http://127.0.0.1:" + str(self.server.server_port) + "/v1"

    def rebind(self, *, epoch, incarnation, identity):
        """Trusted host API only. No HTTP route can reopen a frozen gate."""
        with self.condition:
            if self.state == "closed" or self.active:
                raise RuntimeError("cannot rebind a closed gate or unsettled inflight requests")
            if type(epoch) is not int or epoch <= self.epoch or not isinstance(incarnation, str) or not incarnation:
                raise ValueError("host epoch must strictly advance with an explicit worker incarnation")
            if not isinstance(identity, dict) or "controlEpoch" in identity and identity["controlEpoch"] != epoch:
                raise ValueError("host binding identity controlEpoch differs from admission epoch")
            self.budget.require_time()
            self.environment.assert_public(identity)
            self.epoch, self.incarnation = epoch, incarnation
            self.binding = json.loads(json.dumps(identity))
            self._boundary = None
            self.admission_observer_failure = None
            self.state = "open"
            self.events.emit("pi-gate-rebound", epoch=epoch, incarnation=incarnation, binding_identity=self.binding,
                             global_budget=self.budget.snapshot())

    def freeze(self, *, reason, timeout_s=10, drain_after_deadline=False):
        """Fence first, then drain existing reservations; never admit more work.

        Final verification may need a bounded cleanup interval after the agent's
        execution deadline. This changes only waiting, never request admission.
        """
        with self.condition:
            if self.state == "closed":
                return
            self.state = "frozen"
            self.events.emit("pi-gate-frozen", epoch=self.epoch, reason=reason, inflight=len(self.active))
            allowance = timeout_s if drain_after_deadline else min(timeout_s, self.budget.remaining_s())
            deadline = time.monotonic() + allowance
            while self.active:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("gate remains frozen with inflight requests; recovery rebind forbidden")
                self.condition.wait(min(.05, remaining))

    @property
    def boundary(self):
        """Copied current declared receipt; event history survives host rebind."""
        with self.condition:
            return json.loads(json.dumps(self._boundary))

    def _admit(self, incarnation, cap, arrival_epoch, request_epoch, payload, request_sha256):
        with self.condition:
            if self.state != "open" or incarnation != self.incarnation or arrival_epoch != self.epoch or request_epoch != self.epoch:
                raise ValueError("gate frozen or request arrival epoch/incarnation is not host-authorized")
            binding = {"epoch": self.epoch, "incarnation": incarnation, "identity": dict(self.binding),
                       "request_control_epoch": request_epoch, "admission_contract": ADMISSION_CONTRACT}
            self.budget.require_time()
            observed = {}
            if self.before_admit is not None:
                # The trusted callback is synchronous and bounded by its own
                # host operations. It must not wait for this request/prompt or
                # perform restoration. Copies cannot rewrite forwarded bytes
                # or the authority used by the reservation. Its call interval,
                # start to return, is time of the recovery oracle on the path
                # of this request: oracle cost, never part of the method hold.
                started = time.monotonic_ns()
                try:
                    try:
                        receipt = self.before_admit(
                            payload=json.loads(json.dumps(payload)),
                            binding=json.loads(json.dumps(binding)))
                    finally:
                        observed = dict(admission_observer_started_monotonic_ns=started,
                                        admission_observer_returned_monotonic_ns=time.monotonic_ns())
                    self.budget.require_time()
                    if receipt is not None:
                        if not isinstance(receipt, dict) or not receipt:
                            raise ValueError("boundary receipt must be a nonempty public JSON object")
                        self.environment.assert_public(receipt)
                        encoded = json.dumps(receipt, allow_nan=False).encode()
                        if len(encoded) > MAX_BOUNDARY_RECEIPT:
                            raise ValueError("boundary receipt exceeds its public evidence bound")
                        self._boundary = strict_json(encoded)
                        self.state = "frozen"
                        self.events.emit("pi-gate-boundary", receipt=self._boundary, binding=binding,
                                         request_sha256=request_sha256, reservation_created=False,
                                         upstream_sent=False, **observed)
                        raise RecoveryBoundary()
                except (RecoveryBoundary, core.BudgetExhausted, NativeBudgetExhausted):
                    # The original watchdog can expire during observation or
                    # its post-check. Deny admission without blaming the observer.
                    raise
                except Exception as exc:
                    self.state = "frozen"
                    self._boundary = None
                    self.admission_observer_failure = type(exc).__name__
                    self.events.emit("pi-gate-observer-failed", reason=type(exc).__name__, binding=binding,
                                     request_sha256=request_sha256, reservation_created=False,
                                     upstream_sent=False, **observed)
                    raise AdmissionObserverFailure() from None
            if self.state != "open" or self.epoch != binding["epoch"] or self.incarnation != incarnation:
                raise ValueError("host authority changed during admission observation")
            identity = self.budget.reserve(cap, "agent")
            self.active[identity] = binding
            self.admission_observed[identity] = observed
            return identity, binding

    def _secret_free(self, blob):
        return not any(secret.encode() in blob for secret in self.secrets if secret)

    def _record(self, call_id, payload, response, metadata):
        # Persist exact bytes only if known credentials are absent. No auth
        # headers, command-line secrets or raw exception strings are recorded.
        if self.debug_logging and (not self._secret_free(payload) or not self._secret_free(response)):
            raise ValueError("wire recording contains known credential bytes")
        directory = self.output / call_id
        directory.mkdir(mode=0o700)
        for name, value in ([("request.body", payload), ("response.body", response)] if self.debug_logging else []):
            descriptor = os.open(directory / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(value)
        descriptor = os.open(directory / "metadata.json", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            json.dump(self.environment.redact(metadata), stream, ensure_ascii=False, indent=2)
            stream.write("\n")

    def _handle(self, handler):
        received = time.monotonic_ns()
        with self.condition:
            arrival_epoch = self.epoch if self.state == "open" else None
        request_epoch, epoch_status = wire_control_epoch(handler.headers)
        self.events.emit("pi-gate-arrived", arrival_epoch=arrival_epoch, request_control_epoch=request_epoch,
                         request_control_epoch_status=epoch_status, received_monotonic_ns=received)
        if handler.path not in {"/v1/chat/completions", "/chat/completions"}:
            return handler.fail(404, "only native ChatCompletions is qualified")
        length = handler.headers.get("Content-Length", "")
        if not length.isdigit() or not 0 < int(length) <= MAX_REQUEST:
            return handler.fail(400, "invalid request length")
        try:
            handler.connection.settimeout(min(self.timeout_s, self.budget.require_time()))
            payload = handler.rfile.read(int(length))
            if len(payload) != int(length):
                raise ValueError("incomplete request body")
        except Exception:
            return handler.fail(408, "request body exceeded the original deadline")
        try:
            parsed = strict_json(payload)
            if not isinstance(parsed, dict) or parsed.get("model") != self.model or parsed.get("stream") is not True:
                raise ValueError("request must use the configured streaming ChatCompletions model")
            caps = [parsed[key] for key in ("max_tokens", "max_completion_tokens") if key in parsed]
            if len(caps) != 1 or type(caps[0]) is not int or not 0 < caps[0] <= self.max_output_tokens:
                raise ValueError("request must contain exactly one valid output cap")
            if type(parsed.get("n", 1)) is not int or parsed.get("n", 1) != 1:
                raise ValueError("multiple model choices are not qualified")
            if not self._secret_free(payload):
                raise ValueError("model body contains known credential material")
            call_id, binding = self._admit(handler.headers.get("x-agentsfs-incarnation"), caps[0], arrival_epoch, request_epoch,
                                           parsed, hashlib.sha256(payload).hexdigest())
        except RecoveryBoundary:
            return handler.fail(409, "host declared a recovery boundary before reservation", "recovery_boundary")
        except AdmissionObserverFailure:
            return handler.fail(503, "host admission observer failed; gate remains frozen", "admission_observer_failed")
        except Exception as exc:
            self.events.emit("pi-gate-rejected", reason=type(exc).__name__, epoch=self.epoch,
                             request_control_epoch=request_epoch, request_control_epoch_status=epoch_status,
                             request_sha256=hashlib.sha256(payload).hexdigest(), upstream_sent=False)
            return handler.fail(409, "request rejected before upstream admission")
        response = None
        connection = None
        sent_headers = False
        usage = None
        chunks = []
        response_digest = hashlib.sha256()
        chunk_timing = []
        observed_bytes = 0
        observer = ChatUsageObserver(diagnostics=self.debug_logging)
        status = None
        content_type = None
        pending_forward = b""
        secret_overlap = max((len(secret.encode()) for secret in self.secrets if secret), default=1) - 1
        failure = None
        sent = None
        try:
            timeout = min(self.timeout_s, self.budget.require_time())
            endpoint = urlsplit(self.base_url + ("/chat/completions" if self.base_url.endswith("/v1") else "/v1/chat/completions"))
            connection_type = HTTPSConnection if endpoint.scheme == "https" else HTTPConnection
            connection = connection_type(endpoint.hostname, endpoint.port, timeout=timeout)
            # TCP/TLS connection establishment sends no model body or provider
            # credential. The final authority check precedes the actual send.
            connection.connect()
            with self.condition:
                if self.state != "open" or self.epoch != binding["epoch"] or self.incarnation != binding["incarnation"]:
                    raise RuntimeError("host froze gate before upstream send")
                remaining = self.budget.require_time()
                connection.sock.settimeout(min(self.timeout_s, remaining))
                self.events.emit("pi-gate-request", call_id=call_id, binding=binding,
                                 request_sha256=hashlib.sha256(payload).hexdigest(), received_monotonic_ns=received,
                                 **self.admission_observed.pop(call_id, {}),
                                 api="openai-completions", **(dict(payload=self.environment.redact(parsed)) if self.debug_logging else {}))
                headers = {"Authorization": "Bearer " + self.api_key, "Content-Type": "application/json", "Accept-Encoding": "identity"}
                for name in ("Accept", "User-Agent", "OpenAI-Beta"):
                    if handler.headers.get(name):
                        headers[name] = handler.headers[name]
                sent = time.monotonic_ns()
                # Lock covers the send, not the response wait. freeze atomically
                # excludes new sends and can await/charge this existing request.
                connection.request("POST", endpoint.path, body=payload, headers=headers)
            response = connection.getresponse()
            status = response.status
            content_type = response.headers.get("Content-Type", "application/octet-stream")
            handler.connection.settimeout(min(self.timeout_s, self.budget.require_time()))
            handler.send_response(status)
            handler.send_header("Content-Type", content_type)
            # Chunked framing: only a complete transfer ends with the zero-length
            # chunk. A failure after these headers (upstream reset, capture ceiling,
            # credential echo) closes the connection without it, so Pi sees an
            # incomplete response as it would from the upstream itself, not the
            # clean end of a cut event stream that its SDK reads as malformed JSON.
            handler.send_header("Transfer-Encoding", "chunked")
            handler.send_header("Connection", "close")
            handler.end_headers()
            handler.close_connection = True
            sent_headers = True
            while True:
                remaining = self.budget.require_time()
                sock = core.GoalAuditor._response_socket(response)
                if sock is not None:
                    sock.settimeout(min(self.timeout_s, remaining))
                chunk = response.read1(65536)
                if not chunk:
                    break
                stamp = time.monotonic_ns()
                observed_bytes += len(chunk)
                if observed_bytes > self.max_response_bytes:
                    raise ValueError("raw response exceeds capture ceiling")
                response_digest.update(chunk)
                if self.debug_logging:
                    chunks.append(chunk)
                    chunk_timing.append({"observed_monotonic_ns": stamp, "offset": observed_bytes - len(chunk), "bytes": len(chunk)})
                if status == 200 and content_type.split(";", 1)[0].strip().lower() == "text/event-stream":
                    observer.feed(chunk, stamp)
                pending_forward += chunk
                if not self._secret_free(pending_forward):
                    raise ValueError("upstream response contains credential material")
                if len(pending_forward) > secret_overlap:
                    forward = pending_forward[:-secret_overlap] if secret_overlap else pending_forward
                    pending_forward = pending_forward[-secret_overlap:] if secret_overlap else b""
                    handler.connection.settimeout(min(self.timeout_s, self.budget.require_time()))
                    handler.wfile.write(b"%x\r\n%s\r\n" % (len(forward), forward))
                    handler.wfile.flush()
            handler.connection.settimeout(min(self.timeout_s, self.budget.require_time()))
            if pending_forward:
                handler.wfile.write(b"%x\r\n%s\r\n" % (len(pending_forward), pending_forward))
            handler.wfile.write(b"0\r\n\r\n")
            handler.wfile.flush()
            usage = observer.finish(status) if content_type.split(";", 1)[0].strip().lower() == "text/event-stream" else None
        except Exception as exc:
            failure = type(exc).__name__
            if not sent_headers:
                try:
                    handler.fail(502, "upstream transport or admission failed")
                except OSError:
                    pass
        finally:
            if response is not None:
                response.close()
            if connection is not None:
                connection.close()
            completed = time.monotonic_ns()
            raw_response = b"".join(chunks)
            metadata = {"schema_version": 1, "call_id": call_id, "binding": binding, "api": "openai-completions",
                        "request_sha256": hashlib.sha256(payload).hexdigest(), "response_sha256": response_digest.hexdigest(),
                        "received_monotonic_ns": received, "upstream_send_monotonic_ns": sent,
                        "completed_monotonic_ns": completed, "chunks": chunk_timing, "sse_events": observer.events,
                        "status": status, "content_type": content_type, "protocol_errors": observer.errors, "failure": failure,
                        "usage": usage, "response_bytes": observed_bytes, "debug_logging": self.debug_logging,
                        "capture_scope": "exact bytes explicit debug" if self.debug_logging else "request/response metadata only"}
            try:
                self._record(call_id, payload, raw_response, metadata)
            except Exception as exc:
                failure = type(exc).__name__
                with self.condition:
                    if self.state != "closed":
                        self.state = "frozen"
                self.events.emit("pi-gate-capture-failed", call_id=call_id, reason=failure)
            with self.condition:
                charge = self.budget.settle(call_id, (usage or {}).get("output_tokens"), usage)
                self.active.pop(call_id)
                self.admission_observed.pop(call_id, None)
                self.events.emit("pi-gate-settled", call_id=call_id, binding=binding, failure=failure,
                                 charged_output_tokens=charge, usage=usage, global_budget=self.budget.snapshot())
                self.condition.notify_all()

    def status(self):
        with self.condition:
            return {"state": self.state, "epoch": self.epoch, "incarnation": self.incarnation,
                    "inflight": len(self.active), "boundary": self.boundary,
                    "admission_observer_failure": self.admission_observer_failure,
                    "global_budget": self.budget.snapshot()}

    def close(self, *, timeout_s=10):
        try:
            self.freeze(reason="host close", timeout_s=timeout_s)
        finally:
            with self.condition:
                self.state = "closed"
            if self.server is not None:
                self.server.shutdown()
                self.server.server_close()
                self.thread.join(timeout=5)
