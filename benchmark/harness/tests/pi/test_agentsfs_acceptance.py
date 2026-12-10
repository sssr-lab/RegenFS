"""Portable P4 contracts; native kernel/container acceptance is target-side."""
import hashlib
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
from events import atomic_json
from fixtures.agentsfs_acceptance import require_original_goal, tree_oracle, selective_routes, actual_spill
from fixtures.agentsfs_timeline import timeline, continuation_checkpoint
from methods.container_worker import ContainerWorker
from evidence import bind_sources, finish_export
from fixtures.namespace_probe import probe


class AgentSfsAcceptanceContracts(unittest.TestCase):
    def test_continuation_requires_new_completed_native_point_bound_to_fresh_tool(self):
        original = dict(generation=3, owner_epoch=0)
        session = dict(id='same-session', incarnation='restored-worker')
        point = dict(generation=4, owner_epoch=1, native_call_id='native-fresh', completed_sequence=2,
            native_tool_end_decision_monotonic_ns=119,
            native_tool_end_accepted_monotonic_ns=120, native_save_started_monotonic_ns=121,
            native_save_completed_monotonic_ns=125)
        identity = dict(recoveryEpoch=1)
        records = [dict(type='event', event='agentsfs.tool.accepted', identity=identity,
            toolCallId='fresh', callId='native-fresh', accepted=dict(sequence=2))]
        for kind in ('tool_execution_start', 'tool_execution_end'):
            records.append(dict(type='event', event='sdk', monotonicNs='130', identity=identity,
                native=dict(type=kind, toolCallId='fresh', toolName='bash', args={}, isError=False,
                    result=dict(structuredContent=dict(exit_code=0)))))
        self.assertFalse(continuation_checkpoint(original, original, records, session, session, 100, 1)['qualified'])
        proof = continuation_checkpoint(original, point, records, session, session, 100, 1)
        self.assertTrue(proof['qualified'])
        self.assertEqual(proof['tool_call_id'], 'fresh')
        # The real worker may start saving before the request thread appends
        # tool_end_accepted; the validated decision still precedes job visibility.
        for appended_at in (122, 126):
            point['native_tool_end_accepted_monotonic_ns'] = appended_at
            self.assertTrue(continuation_checkpoint(original, point, records, session, session, 100, 1)['qualified'])
        for change in (dict(native_tool_end_decision_monotonic_ns=99),
                       dict(native_tool_end_decision_monotonic_ns=122),
                       dict(native_tool_end_decision_monotonic_ns=None),
                       dict(native_tool_end_accepted_monotonic_ns=118),
                       dict(native_save_completed_monotonic_ns=None), dict(generation=3), dict(owner_epoch=0),
                       dict(native_call_id='unrelated'), dict(completed_sequence=1)):
            with self.subTest(change=change):
                self.assertFalse(continuation_checkpoint(original, dict(point, **change), records,
                                                         session, session, 100, 1)['qualified'])
        stale = copy.deepcopy(records)
        for row in stale:
            row['identity'] = dict(recoveryEpoch=0)
        self.assertFalse(continuation_checkpoint(original, point, stale, session, session, 100, 1)['qualified'])
        failed = copy.deepcopy(records)
        failed[-1]['native']['isError'] = True
        self.assertFalse(continuation_checkpoint(original, point, failed, session, session, 100, 1)['qualified'])
        for changed_session in (dict(session, id='different'), dict(session, incarnation='different')):
            self.assertFalse(continuation_checkpoint(original, point, records, session, changed_session, 100, 1)['qualified'])
        records[0]['identity'] = dict(recoveryEpoch=0)
        self.assertFalse(continuation_checkpoint(original, point, records, session, session, 100, 1)['qualified'])

    def test_explicit_artifact_inventory_is_separate_from_directory_listing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "generated.o").write_bytes(b"actual object")
            observed = probe(root, "generated.o")
            self.assertTrue(observed["directory_listing"]["contains_artifact"])
            self.assertTrue(observed["direct_lookup"]["exists"])
            self.assertFalse(observed["listing_lookup_disagree"])
            self.assertEqual(observed["direct_lookup"]["sha256"], hashlib.sha256(b"actual object").hexdigest())
            (root / "generated.o").unlink()
            self.assertFalse(probe(root, "generated.o")["direct_lookup"]["exists"])
    def test_spill_qualification_requires_native_truncated_bash_result_and_declared_alias(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            native = dict(type="tool_execution_end", toolName="bash", result=dict(details=dict(
                truncation=dict(truncated=True), fullOutputPath="/tmp/pi-bash-real.log")))
            row = dict(event="agentsfs-worker", raw=dict(event="pi-worker", native=dict(event="sdk", native=native)))
            path.write_text(json.dumps(row) + "\n")
            self.assertEqual(actual_spill(path)["path"], "/tmp/pi-bash-real.log")
            native["result"]["details"]["fullOutputPath"] = "/outside/lost.log"
            path.write_text(json.dumps(row) + "\n")
            with self.assertRaisesRegex(RuntimeError, "escaped"):
                actual_spill(path)
            path.write_text(json.dumps(dict(text="Full output: /tmp/fake")) + "\n")
            with self.assertRaisesRegex(RuntimeError, "did not expose"):
                actual_spill(path)

    def test_dynamic_qualification_requires_actual_native_add_for_the_compiled_artifact(self):
        artifact = "build/native-compiled/generated.o"
        pin = dict(operation="pin", scope="subtree", path="required")
        self.assertFalse(selective_routes([pin], artifact, "base")["selection_qualified"])
        self.assertFalse(selective_routes([dict(operation="add", scope="subtree", path="build-other")], artifact, "opt")["selection_qualified"])
        exact = dict(operation="add", scope="exact", path=artifact)
        self.assertTrue(selective_routes([pin, exact], artifact, "base")["selection_qualified"])
        self.assertTrue(selective_routes([dict(operation="add", scope="subtree", path="build")], artifact, "opt")["selection_qualified"])
        self.assertFalse(selective_routes([exact], artifact, "observe")["selection_qualified"])
        self.assertTrue(selective_routes([], artifact, "persistent")["selection_qualified"])

    def test_new_process_keeps_original_goal_and_authoritative_logical_session(self):
        before = dict(id="logical-session", incarnation="old-process", nativeGoal=dict(goal=dict(goalId="goal", objective="original", status="paused")))
        after = dict(before, incarnation="new-process")
        self.assertEqual(require_original_goal(before, after, status={"paused"})["goalId"], "goal")
        changed = dict(after, nativeGoal=dict(goal=dict(goalId="new-goal", objective="original", status="paused")))
        with self.assertRaises(RuntimeError):
            require_original_goal(before, changed, status={"paused"})

    def test_original_full_tree_oracle_detects_source_change_not_only_markers(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            (workspace / "source.c").write_text("original source\n")
            first = tree_oracle(HARNESS.parents[1], workspace)
            (workspace / "source.c").write_text("changed source\n")
            second = tree_oracle(HARNESS.parents[1], workspace)
            self.assertNotEqual(first["entries"]["source.c"], second["entries"]["source.c"])

    def test_observed_overlap_uses_current_owner_and_actual_http_clock(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            native = root / "native.jsonl"
            events = root / "outer.jsonl"
            rows = [dict(event="save_started", owner_id="owner1", sequence=1, at_ns=100),
                    dict(event="save_completed", owner_id="owner1", sequence=1, at_ns=200)]
            native.write_text("".join(json.dumps(row) + "\n" for row in rows))
            events.write_text(json.dumps(dict(event="fixture-request", admission="accepted", request_id="request", monotonic_ns=150, epoch=0)) + "\n")
            self.assertTrue(timeline(native, events, "opt")["qualified"])
            self.assertFalse(timeline(native, events, "base")["qualified"])
            events.write_text(json.dumps(dict(event="fixture-request", admission="accepted", request_id="request", monotonic_ns=250, epoch=0)) + "\n")
            self.assertFalse(timeline(native, events, "opt")["qualified"])
            self.assertTrue(timeline(native, events, "base")["qualified"])
            rows[-1]["owner_id"] = "new-owner"
            native.write_text("".join(json.dumps(row) + "\n" for row in rows))
            self.assertFalse(timeline(native, events, "base")["qualified"])

    def test_public_session_path_cannot_escape_explicit_session_mount(self):
        client = ContainerWorker.__new__(ContainerWorker)  # Path contract, no native runtime replacement.
        client.sessions = Path("/outer/sessions")
        self.assertEqual(client.session_path(dict(path="/pi-session/native.jsonl")), Path("/outer/sessions/native.jsonl"))
        with self.assertRaises(RuntimeError):
            client.session_path(dict(path="/another/session.jsonl"))

    def test_command_failure_retains_stderr_exit_and_redacts_environment_arguments(self):
        with tempfile.TemporaryDirectory() as temporary:
            client = ContainerWorker.__new__(ContainerWorker)  # Owned subprocess transport contract only.
            client.output, client.name = Path(temporary), "unit-command-contract"
            client.debug_logging = True  # This fixture explicitly verifies diagnostic retention.
            with self.assertRaisesRegex(RuntimeError, "actual diagnostic"):
                client.command([sys.executable, "-c", "import sys;print('actual diagnostic',file=sys.stderr);sys.exit(7)",
                                "--env", "API_KEY=must-not-be-recorded"])
            raw = (client.output / "command-failures.jsonl").read_text()
            self.assertNotIn("must-not-be-recorded", raw)
            row = json.loads(raw)
            self.assertEqual(row["exit_code"], 7)
            self.assertIn("actual diagnostic", row["stderr"])
            self.assertEqual(row["argv"][-1], "API_KEY=<redacted>")

    def test_export_hashes_context_session_oracles_and_p4_source_closure(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            binding = bind_sources(HARNESS.parents[1], output)
            sources = json.loads((output / binding["path"]).read_text())
            names = {row["path"] for row in sources["files"]}
            self.assertIn("baseline/harness/common.py", names)
            self.assertIn("benchmark/harness/agentsfs/driver.py", names)
            for name in ("session-before-recovery.json", "session-after-recovery.json"):
                atomic_json(output / name, dict(authoritative=True))
            exported = finish_export(output, {}, {}, binding)
            rows = json.loads((output / exported["path"]).read_text())["raw_logs"]
            self.assertTrue(all(any(row["relative_path"] == name and row["sha256"] for row in rows)
                                for name in ("session-before-recovery.json", "session-after-recovery.json")))


if __name__ == "__main__":
    unittest.main()
