"""Current completed response is explicit evidence, independent of tail sampling."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditing import build_public_evidence, environment_plan
from auditing import core
from auditing.evidence import canonical_bytes, pi_transcript, verifier_context


def assistant(content, stamp, *, envelope="worker-jsonl"):
    frame = {"type": "event", "event": "sdk", "monotonicNs": str(stamp),
             "identity": {"sessionId": "session-one", "goalId": "original-goal"},
             "native": {"type": "message_end", "message": {"role": "assistant", "content": content}}}
    if envelope == "pi-worker":
        return {"event": "pi-worker", "monotonic_ns": str(stamp), "native": frame}
    if envelope in {"agentsfs-worker", "crab-worker"}:
        return {"event": envelope, "monotonic_ns": str(stamp),
                "raw": {"event": "pi-worker", "native": frame}}
    return frame


ROUND = dict(round_id="attempt-two", agent_exit_code=0, timed_out=False,
             started_monotonic_ns="10", completed_monotonic_ns="20")
PREVIOUS = {"achieved": False, "feedback": "The result is missing a cancellation proof.\n"}


class VerifierContextTests(unittest.TestCase):
    def test_latest_completed_message_preserves_all_text_and_source_binding(self):
        text = "  Rebuttal:\nThe cancellation test passes.\n\n"
        for envelope in ("worker-jsonl", "pi-worker", "agentsfs-worker", "crab-worker"):
            with self.subTest(envelope=envelope):
                latest = assistant([{"type": "thinking", "thinking": "private"},
                                    {"type": "text", "text": text[:7]},
                                    {"type": "toolCall", "id": "t"},
                                    {"type": "text", "text": text[7:]}], 18, envelope=envelope)
                records = [assistant("stale earlier attempt", 9), assistant("earlier answer", 11),
                           latest, assistant("next attempt", 21)]
                rows, _ = pi_transcript(records)
                context, provenance = verifier_context(rows, ROUND, previous_verdict=PREVIOUS,
                                                       latest_assistant_text=text)
                self.assertEqual(context, {"latestAssistantText": text, "previous_verdict": PREVIOUS})
                self.assertEqual(provenance["source_event_sha256"], hashlib.sha256(canonical_bytes(latest)).hexdigest())
                self.assertEqual(provenance["text_sha256"], hashlib.sha256(text.encode()).hexdigest())
                self.assertEqual(provenance["round_id"], ROUND["round_id"])
                self.assertNotIn("private", json.dumps(context))

    def test_error_only_final_message_and_absence_do_not_reuse_old_text(self):
        rows, _ = pi_transcript([assistant("old answer", 11), assistant([], 20)])
        context, provenance = verifier_context(rows, ROUND)
        self.assertEqual(context, {"latestAssistantText": "", "previous_verdict": None})
        self.assertIsNotNone(provenance)
        rows, _ = pi_transcript([assistant("prior attempt", 9)])
        context, provenance = verifier_context(rows, ROUND)
        self.assertEqual(context, {"latestAssistantText": None, "previous_verdict": None})
        self.assertIsNone(provenance)
        with self.assertRaisesRegex(ValueError, "does not match"):
            verifier_context(rows, ROUND, latest_assistant_text="prior attempt")

    def test_previous_verdict_is_exact_and_bounded(self):
        invalid = [{"achieved": 1, "feedback": "claim"}, {"achieved": False, "feedback": " "},
                   {"achieved": False, "feedback": "x" * 4097},
                   {**PREVIOUS, "official_reward": 1}, {"feedback": "missing achieved"}]
        for verdict in invalid:
            with self.subTest(verdict=verdict):
                with self.assertRaisesRegex(ValueError, "previous verifier verdict"):
                    verifier_context([], ROUND, previous_verdict=verdict)
        prior = {"achieved": True, "feedback": "x" * 4096}
        context, _ = verifier_context([], ROUND, previous_verdict=prior)
        prior["feedback"] = "changed"
        self.assertEqual(len(context["previous_verdict"]["feedback"]), 4096)

    def build(self, directory, text):
        root = Path(directory)
        workspace = root / "workspace"
        workspace.mkdir(exist_ok=True)
        policy = {"model": {"key_env": "AGENT_KEY"}, "max_total_output_tokens": 100,
                  "goal_capture": {"enabled": True, "max_rounds": 2, "auditor": {
                      "model": "fixture", "key_env": "AUDIT_KEY", "base_url_env": "AUDIT_URL", "max_output_tokens": 20}}}
        return build_public_evidence(root / "public", debug_logging=True, instruction="Original unchanged goal", task_identity={"id": "one"},
            source_oracle={"entries": {}}, current_oracle={"entries": {}}, workspace=workspace,
            records=[assistant(text, 18)], round_record=ROUND, environment=environment_plan({}, policy),
            previous_verdict=PREVIOUS)

    def test_full_latest_response_survives_generic_transcript_excerpt(self):
        text = "rebuttal\n" + ("complete evidence claim\n" * 400)
        with tempfile.TemporaryDirectory() as directory:
            evidence = self.build(directory, text)
            self.assertEqual(evidence["latestAssistantText"], text)
            self.assertEqual(evidence["previous_verdict"], PREVIOUS)
            output = Path(directory) / "public"
            context = json.loads((output / "verifier-context.json").read_text())
            self.assertEqual(context, {"latestAssistantText": text, "previous_verdict": PREVIOUS})
            self.assertEqual(evidence["source_integrity"]["verifier_context_sha256"],
                             hashlib.sha256((output / "verifier-context.json").read_bytes()).hexdigest())
            self.assertEqual(evidence["goal"], "Original unchanged goal")
            self.assertLessEqual(core.evidence_wire_bytes(evidence), core.PUBLIC_EVIDENCE_WIRE_MAX_BYTES)

    def test_oversized_priority_response_fails_without_silent_truncation(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "bounded|allowance|wire"):
                self.build(directory, "x" * core.AUDITOR_REQUEST_MAX_BYTES)
            context = json.loads((Path(directory) / "public/verifier-context.json").read_text())
            self.assertEqual(len(context["latestAssistantText"]), core.AUDITOR_REQUEST_MAX_BYTES)
            self.assertFalse((Path(directory) / "public/public-evidence.json").exists())


if __name__ == "__main__":
    unittest.main()
