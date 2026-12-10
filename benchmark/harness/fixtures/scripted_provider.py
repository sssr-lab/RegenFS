"""Real OpenAI Chat Completions HTTP/SSE fixture; never calls a paid upstream.

Scripts are responses, not recorded tool output: Pi executes every tool itself.
An exhausted script returns 409 so accidental continuation cannot silently pass.
"""
from __future__ import annotations

import json
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import math
import threading
import time

SCRIPT_SCHEMA = "agentsfs-w4-script-v1"


def validate_script(script):
    """An open-loop W4 script: steps by model turn, optional branches by recovery epoch.

    Each step is one response, a tool call or a text; no step reads a tool result.
    """
    def steps(value):
        if not isinstance(value, list) or not all(
                isinstance(step, dict) and set(step) <= {"tool", "arguments", "text"} and
                (isinstance(step.get("tool"), str) and isinstance(step.get("arguments", {}), dict) and "text" not in step
                 or set(step) == {"text"} and isinstance(step["text"], str)) for step in value):
            raise ValueError("script steps are tool calls or texts")
        return value

    if not isinstance(script, dict) or script.get("schema") != SCRIPT_SCHEMA or \
            set(script) - {"schema", "delay_seconds", "steps", "branches"}:
        raise ValueError("unknown W4 script format")
    delay = script.get("delay_seconds", 0)
    if isinstance(delay, bool) or not isinstance(delay, (int, float)) or not math.isfinite(delay) or delay < 0:
        raise ValueError("script delay must be finite and nonnegative")
    branches = script.get("branches", {})
    if not isinstance(branches, dict) or not all(
            key.isdigit() and int(key) > 0 and isinstance(branch, dict) and set(branch) == {"start", "steps"} and
            type(branch["start"]) is int and branch["start"] >= 0 for key, branch in branches.items()):
        raise ValueError("script branches map a recovery epoch to a start turn and steps")
    return dict(schema=SCRIPT_SCHEMA, delay_seconds=delay, steps=steps(script.get("steps")),
                branches={key: dict(start=branch["start"], steps=steps(branch["steps"])) for key, branch in branches.items()})


class ScriptedProvider:
    def __init__(self, steps=(), host="127.0.0.1", port=0, events=None, max_requests=100, wall_seconds=600, script=None):
        if script is not None and steps:
            raise ValueError("a W4 script replaces the ordered steps")
        self.script = None if script is None else validate_script(script)
        self.steps = list(steps)
        self.index = 0
        self.lock = threading.Lock()
        self.requests = []
        self.attempts = []
        self.responses = []
        self.held_responses = []
        self.events = events
        self.max_requests = max_requests
        self.script_exhausted = False  # a request arrived after the last scripted step: the workload is done
        self.deadline = time.monotonic() + wall_seconds
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                size = int(self.headers.get("Content-Length", "0"))
                invalid = None
                if size <= 0 or size > 16 * 1024 * 1024:
                    request = {}
                    invalid = (413, "invalid fixture request size")
                else:
                    try:
                        request = json.loads(self.rfile.read(size))
                        if not isinstance(request, dict):
                            raise ValueError("request must be an object")
                    except (ValueError, json.JSONDecodeError):
                        request = {}
                        invalid = (400, "invalid fixture JSON")
                with owner.lock:
                    # Every real HTTP attempt is observed before any admission,
                    # script, replay or epoch rejection. Reset never rewinds it.
                    owner.requests.append(request)
                    request_id = "fixture-" + str(len(owner.requests))
                    actual = hashlib.sha256(json.dumps(request, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                    epoch = owner.events.identity.get("recoveryEpoch", 0) if owner.events else 0
                    attempt = dict(request_id=request_id, path=self.path, epoch=epoch,
                                   received_ns=time.time_ns(), request_sha256=actual,
                                   admission="rejected", produced_tokens=0, usage_known=True)
                    owner.attempts.append(attempt)
                    denial = invalid
                    step = None
                    if len(owner.requests) > owner.max_requests or time.monotonic() >= owner.deadline:
                        denial = (429, "outer fixture admission budget exhausted")
                    elif self.path != "/v1/chat/completions":
                        denial = (404, "unsupported fixture protocol path")
                    elif denial is None and owner.script is not None:
                        step = owner.keyed(epoch, request)
                        if step is None:
                            denial = (409, "script exhausted")
                            owner.script_exhausted = True
                        else:
                            attempt["admission"] = "accepted"
                    elif denial is None and owner.index >= len(owner.steps):
                        denial = (409, "script exhausted")
                        owner.script_exhausted = True
                    elif denial is None:
                        step = owner.steps[owner.index]
                        expected = step.get("expected_request_sha256")
                        if expected is not None and expected != actual:
                            denial = (409, "recorded request content/state mismatch")
                        else:
                            owner.index += 1
                            attempt["admission"] = "accepted"
                    if denial:
                        attempt["rejection_reason"] = denial[1]
                if owner.events:
                    owner.events.emit("fixture-request", request_id=request_id,
                                      path=self.path, protocol="openai-completions", epoch=epoch,
                                      request_sha256=actual, admission=attempt["admission"],
                                      rejection_reason=attempt.get("rejection_reason"))
                if denial:
                    self.send_error(*denial)
                    return
                if step.get("delay_seconds", 0):
                    time.sleep(min(float(step["delay_seconds"]), max(0, owner.deadline - time.monotonic())))
                if step.get("hold") is not None:
                    with owner.lock:
                        owner.held_responses.append(step["hold"])
                    if not step["hold"].wait(timeout=max(0, owner.deadline - time.monotonic())):
                        self.send_error(504, "fixture held response deadline")
                        return
                if step.get("disconnect"):
                    # A declared cancellation fixture produces no model output;
                    # the accepted HTTP attempt remains counted, with known
                    # zero fixture-produced tokens rather than guessed usage.
                    self.close_connection = True
                    if owner.events:
                        owner.events.emit("fixture-response-disconnected", request_id=request_id, epoch=epoch,
                                          produced_tokens=0, reason="declared cancellation boundary")
                    return
                delta = {"role": "assistant"}
                finish = "stop"
                if "tool" in step:
                    delta["tool_calls"] = [dict(index=0, id=request_id + "-tool", type="function",
                        function=dict(name=step["tool"], arguments=json.dumps(step.get("arguments", {}))))]
                    finish = "tool_calls"
                else:
                    delta["content"] = step.get("text", "Fixture turn complete.")
                with owner.lock:
                    attempt["produced_tokens"] = 30
                    response = dict(request_id=request_id, epoch=epoch, input_tokens=20,
                                    output_tokens=10, total_tokens=30, produced_ns=time.time_ns(), delivered=False)
                    owner.responses.append(response)
                if owner.events:
                    owner.events.emit("fixture-response-available", **response)
                if request.get("stream"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    chunks = [dict(id=request_id, object="chat.completion.chunk", created=int(time.time()),
                                   model="fixture", choices=[dict(index=0, delta=delta, finish_reason=None)]),
                              dict(id=request_id, object="chat.completion.chunk", created=int(time.time()),
                                   model="fixture", choices=[dict(index=0, delta={}, finish_reason=finish)],
                                   usage=dict(prompt_tokens=20, completion_tokens=10, total_tokens=30))]
                    for chunk in chunks:
                        self.wfile.write(("data: " + json.dumps(chunk) + "\n\n").encode())
                    self.wfile.write(b"data: [DONE]\n\n")
                else:
                    delta.pop("role", None)
                    message = dict(role="assistant", **delta)
                    payload = json.dumps(dict(id=request_id, object="chat.completion", created=int(time.time()),
                                              model="fixture", choices=[dict(index=0, message=message,
                                              finish_reason=finish)], usage=dict(prompt_tokens=20,
                                              completion_tokens=10, total_tokens=30))).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                self.wfile.flush()
                with owner.lock:
                    response["delivered"] = True
                if owner.events:
                    owner.events.emit("fixture-response-delivered", request_id=request_id, epoch=epoch)

        self.server = ThreadingHTTPServer((host, port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base_url(self):
        host, port = self.server.server_address
        return f"http://{host}:{port}/v1"

    def model(self):
        return dict(provider="agentsfs-fixture", id="fixture", api="openai-completions",
                    baseUrl=self.base_url, contextWindow=32000, maxTokens=1000, fixture=True)

    def reset(self, steps):
        with self.lock:
            self.steps, self.index = list(steps), 0

    def keyed(self, epoch, request):
        """The scripted response at this point of the session.

        The point is the number of model turns already in the request, so a
        restored, shorter session continues from where it was restored; an
        epoch's branch replaces the steps from its start turn on.
        """
        messages = request.get("messages")
        if not isinstance(messages, list):
            return None
        turn = sum(isinstance(message, dict) and message.get("role") == "assistant" for message in messages)
        branch = self.script["branches"].get(str(epoch))
        steps, start = (branch["steps"], branch["start"]) if branch and turn >= branch["start"] else (self.script["steps"], 0)
        if not 0 <= turn - start < len(steps):
            return None
        return dict(steps[turn - start], delay_seconds=self.script["delay_seconds"])

    def summary(self):
        with self.lock:
            return dict(requests=len(self.requests), accepted_requests=sum(row["admission"] == "accepted" for row in self.attempts),
                        produced_responses=len(self.responses), tokens=sum(row["total_tokens"] for row in self.responses),
                        rejected_requests=sum(row["admission"] == "rejected" for row in self.attempts),
                        usage_source="fixture response production; rejected-before-model attempts have known zero tokens",
                        attempts=[dict(row) for row in self.attempts], responses=[dict(row) for row in self.responses])

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        with self.lock:
            for held in self.held_responses:
                held.set()
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()


def goal_script(path, content):
    return [dict(tool="write", arguments=dict(path=path, content=content)),
            dict(tool="update_goal", arguments=dict(status="complete")),
            dict(text="Completed the requested fixture artifact.")]
