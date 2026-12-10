"""RegenFS aggregate exception preservation obligations."""
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "vm-scripts" / "agentfs-sidecar-controller.py"
SPEC = importlib.util.spec_from_file_location("exception_controller_under_test", SCRIPT)
m = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = m
SPEC.loader.exec_module(m)


class ExceptionControllerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.controller = m.Controller(self.tmp.name)
        self.controller.session_id = 91
        self.controller.observation_epoch = 1
        self.controller._committed_routes["build"] = {
            "operation": "add", "owner": "sidecar", "path": "build",
            "request_id": "0000000000000001", "scope": "subtree",
        }
        self.controller.roots["build"] = m.RootState(
            path="build", scope="subtree", root_id=10,
            flags=m.EVIDENCE_COMPLETE, physical_owner="sidecar",
            desired_owner="sidecar",
        )

    @staticmethod
    def exception(path="build/a.o", number=1, sequence=7):
        return {
            "exception_id": number,
            "aggregate_root_id": 10,
            "mutation_seq": sequence,
            "writer_policy_version": 3,
            "scope": 1,
            "flags": 1,
            "path": path,
            "path_hex": path.encode().hex(),
        }

    def test_exception_emits_only_exact_child_pin_without_tainting_parent(self):
        self.controller.consume_exceptions([self.exception()])

        self.assertFalse(self.controller.roots["build"].tainted)
        self.assertEqual(
            [(item["operation"], item["scope"], item["path"],
              item["expected_summary_seq"], item["expected_root_id"])
             for item in self.controller.pending_delta()],
            [("pin", "file", "build/a.o", 7, 1)],
        )
        self.assertNotIn("build/a.o", self.controller.roots)

    def test_pending_child_pin_does_not_discharge_exception(self):
        self.controller.consume_exceptions([self.exception()])
        delta = self.controller.pending_delta()
        self.controller._journal_pending_delta(delta)

        self.assertEqual(len(self.controller.exceptions), 1)
        self.assertEqual(self.controller.pending_delta()[0]["path"], "build/a.o")

    def test_unrelated_pin_does_not_discharge_exception(self):
        self.controller.consume_exceptions([self.exception()])
        self.controller._committed_routes["build/b.o"] = {
            "operation": "pin", "owner": "upper", "path": "build/b.o",
            "request_id": "0000000000000002", "scope": "file",
        }
        self.controller._drop_covered_exceptions()

        self.assertEqual(list(self.controller.exceptions), [1])
        self.assertEqual(
            [(item["path"], item["expected_summary_seq"],
              item["expected_root_id"])
             for item in self.controller.pending_delta()],
            [("build/a.o", 7, 1)],
        )

    def test_repeated_exception_mutation_replaces_stale_pin_identity(self):
        self.controller.consume_exceptions([self.exception(sequence=7)])
        stale = self.controller.pending_delta()[0]
        self.controller.consume_exceptions([self.exception(sequence=8)])
        current = self.controller.pending_delta()[0]

        self.assertNotEqual(stale["request_id"], current["request_id"])
        self.assertEqual(
            (current["expected_summary_seq"], current["expected_root_id"]),
            (8, 1),
        )

    def test_only_accepted_covering_pin_discharges_exception(self):
        self.controller.consume_exceptions([self.exception()])
        delta = self.controller.pending_delta()
        self.controller._journal_pending_delta(delta)
        request = delta[0]

        self.controller.record_policy_outcome(1, {
            "session_id": 91,
            "policy_epoch": 1,
            "results": [{"request_id": request["request_id"], "result": 2}],
        })
        self.assertEqual(len(self.controller.exceptions), 1)

        retry = self.controller.pending_delta()[0]
        self.controller._journal_pending_delta([retry])
        self.controller.record_policy_outcome(2, {
            "session_id": 91,
            "policy_epoch": 2,
            "results": [{"request_id": retry["request_id"], "result": 1}],
        })
        self.assertEqual(self.controller.exceptions, {})

    def test_exception_obligation_survives_state_restart(self):
        self.controller.consume_exceptions([self.exception()])
        self.controller._save()

        restarted = m.Controller(self.tmp.name)
        self.assertEqual(restarted.pending_delta()[0]["path"], "build/a.o")
        self.assertEqual(list(restarted.exceptions), [1])

    def test_whole_range_fallback_pins_admitted_parent(self):
        self.controller.roots["build"].flags |= m.EVIDENCE_PRESERVE_RANGE

        self.assertEqual(
            [(item["operation"], item["scope"], item["path"])
             for item in self.controller.pending_delta()],
            [("pin", "subtree", "build")],
        )

    def test_route_capacity_makes_parent_fallback_mandatory(self):
        for number in range(127):
            path = f"other-{number}"
            self.controller._committed_routes[path] = {
                "operation": "pin", "owner": "upper", "path": path,
                "request_id": f"{number + 2:016x}", "scope": "file",
            }
        self.controller.consume_exceptions([self.exception()])

        self.assertEqual(
            [(item["operation"], item["scope"], item["path"])
             for item in self.controller.pending_delta()],
            [("pin", "subtree", "build")],
        )

    def test_journal_snapshot_recovers_exception_if_state_write_was_interrupted(self):
        self.controller._save()
        self.controller.consume_exceptions([self.exception()], persist=False)

        restarted = m.Controller(self.tmp.name)

        self.assertEqual(list(restarted.exceptions), [1])
        self.assertEqual(restarted.pending_delta()[0]["path"], "build/a.o")


if __name__ == "__main__":
    unittest.main()
