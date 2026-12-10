"""Real production Pi worker + builtin bash + HTTP model; no paid endpoint."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import unittest

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
from auditing import environment_plan, build_public_evidence, PiHTTPGate
from auditing import core
from test_auditing import spec, Events
from managed_runtime import selected_runtime


class RealPiEvidenceTests(unittest.TestCase):
    def test_actual_sdk_tool_transcript_enters_unchanged_public_evidence(self):
        runtime = selected_runtime(HARNESS)
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                steps = [("bash", {"command": "printf public-proof"}), ("update_goal", {"status": "complete"}), None]
                step = steps[min(len(requests) - 1, 2)]
                delta = {"role": "assistant"}
                if step:
                    delta["tool_calls"] = [{"index": 0, "id": "real-tool-" + str(len(requests)), "type": "function",
                                            "function": {"name": step[0], "arguments": json.dumps(step[1])}}]
                else:
                    delta["content"] = "Public proof produced."
                base = {"id": "fixture-" + str(len(requests)), "object": "chat.completion.chunk", "created": 1, "model": "fixture"}
                chunks = [{"choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
                          {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls" if step else "stop"}],
                           "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}}]
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                for chunk in chunks:
                    self.wfile.write(("data: " + json.dumps({**base, **chunk}) + "\n\n").encode())
                self.wfile.write(b"data: [DONE]\n\n")

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=.01), daemon=True)
        thread.start()
        process = None
        gate = None
        try:
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                workspace = root / "workspace"
                workspace.mkdir()
                environment = environment_plan({"AUDIT_KEY": "fixture-auditor-secret", "AUDIT_URL": "http://127.0.0.1:1/v1"}, spec())
                budget = core.GlobalBudget(30, 5, 100)
                gate = PiHTTPGate(base_url="http://127.0.0.1:" + str(server.server_port) + "/v1", api_key="fixture-host-only-key",
                                  model="fixture", max_output_tokens=5, budget=budget, events=Events(), environment=environment,
                                  output=root / "host-wire", fixture=True, debug_logging=True)  # exact wire bodies: read below
                gate_base = gate.start()
                config = {"cwd": str(workspace), "sessionDir": str(root / "session"),
                          "goalExtensionPath": runtime["goal_extension_path"],
                          "model": {"provider": "fixture", "id": "fixture", "api": "openai-completions", "fixture": True,
                                    "baseUrl": gate_base, "maxTokens": 5},
                          "limits": {"maxModelRequests": 5, "maxContinuations": 0},
                          # The transcript below is built from the raw SDK frames, which carry tool arguments and
                          # results only with the explicit test diagnostics (the default projection is metadata-only).
                          "debugLogging": True}
                config_path = root / "config.json"
                config_path.write_text(json.dumps(config))
                process = subprocess.Popen([*runtime["worker_command"], "--config", str(config_path)],
                                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                           text=True, env={"PATH": "/usr/bin:/bin", "HOME": str(root)})
                frames = []
                incoming = queue.Queue()

                def reader():
                    for line in process.stdout:
                        incoming.put(json.loads(line))
                    incoming.put({"type": "closed"})

                observer = threading.Thread(target=reader, daemon=True)
                observer.start()

                def until(kind, identity=None):
                    while True:
                        frame = incoming.get(timeout=15)
                        frames.append(frame)
                        if frame["type"] == "closed":
                            self.fail("Pi worker closed: " + process.stderr.read())
                        if frame["type"] == kind and (identity is None or frame.get("id") == identity):
                            return frame

                until("ready")
                initialized = next(frame for frame in frames if frame.get("event") == "worker.initialized")
                gate.rebind(epoch=0, incarnation=initialized["incarnation"], identity={"runId": "actual-pi-fixture"})
                for identity, op, args in [(1, "goal.create", {"objective": "Produce public shell proof"}),
                                           (2, "prompt", {"text": "Produce the requested proof."}), (3, "shutdown", {})]:
                    process.stdin.write(json.dumps({"id": identity, "op": op, "args": args}) + "\n")
                    process.stdin.flush()
                    response = until("response", identity)
                    self.assertTrue(response["ok"], response)
                process.wait(timeout=10)
                self.assertEqual(len(requests), 3)
                gate.freeze(reason="public audit handoff")
                self.assertEqual(budget.snapshot()["issued_requests"], 3)
                self.assertEqual(budget.snapshot()["charged_budget_output_tokens"], 15)
                wire_directories = sorted((root / "host-wire").iterdir())
                self.assertEqual(len(wire_directories), 3)
                self.assertIn(b"real-tool-1", (wire_directories[0] / "response.body").read_bytes())
                stamps = [int(frame["monotonicNs"]) for frame in frames if frame.get("type") == "event"]
                evidence = build_public_evidence(root / "public", instruction="Produce public shell proof", task_identity="original-fixture",
                        source_oracle={"entries": {}}, current_oracle={"entries": {}}, workspace=workspace, records=frames,
                        round_record={"round_id": "actual-pi", "agent_exit_code": process.returncode, "timed_out": False,
                                      "started_monotonic_ns": min(stamps), "completed_monotonic_ns": max(stamps)}, environment=environment)
                bash = next(row for row in evidence["native_transcript"] if row.get("tool") == "bash")
                self.assertEqual(bash["arguments"]["command"], "printf public-proof")
                self.assertEqual(bash["result"]["details"]["exitCode"], 0)
                self.assertIn("public-proof", json.dumps(bash))
                self.assertEqual(evidence["task_identity"], "original-fixture")
                self.assertTrue((root / "public/pi-transcript-provenance.json").is_file())
                observer.join(timeout=1)
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=10)
                for stream in [process.stdin, process.stdout, process.stderr]:
                    stream.close()
            if gate is not None:
                gate.close()
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
