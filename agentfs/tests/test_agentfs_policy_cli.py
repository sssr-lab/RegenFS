#!/usr/bin/env python3
import json
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "agentfs" / "tools"
BIN = TOOLS / "agentfs-policy"


class AgentFSPolicyCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["make", "-C", str(TOOLS), "agentfs-policy"], check=True)

    def run_cli(self, *args):
        return subprocess.run(
            [str(BIN), *args], text=True, capture_output=True, check=False
        )

    def run_recover_manifest(self, manifest, *, session="91"):
        with tempfile.TemporaryDirectory() as td:
            manifest_path = Path(td) / "manifest.json"
            if isinstance(manifest, str):
                manifest_path.write_text(manifest, encoding="utf-8")
            else:
                manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            return self.run_cli(
                "recover", "--manifest", str(manifest_path),
                "--session", session, "--dry-run"
            )

    def test_dry_run_add_file_encodes_relative_exact_rule(self):
        result = self.run_cli("--dry-run", "add", "--file", "build/app.o")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["operation"], "add")
        self.assertEqual(payload["kind"], "file")
        self.assertEqual(payload["path"], "build/app.o")
        self.assertEqual(payload["desired_owner"], "sidecar")

    def test_dry_run_add_subtree_and_pin(self):
        result = self.run_cli("--dry-run", "add", "--subtree", "build")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["kind"], "subtree")
        self.assertEqual(payload["path"], "build")

        result = self.run_cli("--dry-run", "pin", "build/app.o")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["operation"], "pin")
        self.assertEqual(payload["desired_owner"], "upper")

    def test_rejects_absolute_and_parent_paths(self):
        for args in (("--dry-run", "add", "--file", "/tmp/out"),
                     ("--dry-run", "add", "--subtree", "build/../src"),
                     ("--dry-run", "pin", "")):
            result = self.run_cli(*args)
            self.assertNotEqual(result.returncode, 0, args)
            self.assertIn("relative", result.stderr)

    def test_query_dry_run_has_wire_fields(self):
        result = self.run_cli("--dry-run", "query", "build")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        for field in ("state", "desired_owner", "physical_owner", "epoch", "pinned"):
            self.assertIn(field, payload)

    def test_status_dry_run_exposes_mount_session(self):
        result = self.run_cli("--dry-run", "status")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload, {
            "session_id": 0,
            "policy_epoch": 0,
            "nr_rules": 0,
            "recovery_required": 0,
        })

    def test_retired_observation_commands_rejected(self):
        for command in ('stats', 'watch-begin', 'summary',
                        'scope-begin-v2', 'scope-end-v2', 'scope-ack-v2',
                        'scope-begin-v22', 'scope-end-v22', 'scope-ack-v22'):
            with self.subTest(command=command):
                result = self.run_cli('--dry-run', command)
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_caps_propagates_ioctl_failure(self):
        result = self.run_cli('caps', '/tmp')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('evidence capabilities:', result.stderr)

    def test_evidence_has_no_reset_control(self):
        result = self.run_cli('caps', '--reset', '/tmp')
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_manifest_validates_writer_identities(self):
        result = self.run_cli('manifest', '1', '--writer', '8:1:123',
                              '--writer', '0:42:999', '/tmp')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('evidence capabilities:', result.stderr)
        invalid_writer_lists = [
            ['invalid'], ['8:1:0'], [f'{1 << 32}:1:123'],
            [f'8:{1 << 32}:123'], [f'8:1:{1 << 64}'], ['8:1'],
            ['8:1:123:4'], ['8:1:123', '8:1:123'],
            [f'8:1:{index + 1}' for index in range(33)],
        ]
        for identities in invalid_writer_lists:
            writers = [value for identity in identities
                       for value in ('--writer', identity)]
            result = self.run_cli('manifest', '1', *writers, '/tmp')
            self.assertEqual(result.returncode, 2, result.stderr)

    def test_evidence_commands_accept_identity(self):
        for args in (('writer-scope-begin', '9', '1', '--cgroup', '17'),
                     ('writer-scope-end', '9', '1'), ('writer-scope-ack', '9', '1'),
                     ('manifest-register', '1'),
                     ('scope-begin', '9', '1', '1', '--cgroup', '17'),
                     ('scope-end', '9', '1', '1'), ('scope-ack', '9', '1', '1'),
                     ('evidence', '--cursor', '7'), ('telemetry', '--cursor', '0')):
            with self.subTest(command=args[0]):
                result = self.run_cli(*args, '--session', '91', '--epoch', '2', '/tmp')
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn('evidence capabilities:', result.stderr)

    def test_paged_export_is_bounded_and_only_for_exports(self):
        for op in ('evidence', 'exceptions'):
            with self.subTest(op=op):
                result = self.run_cli(op, '--cursor', '0', '--pages', '4113', '/tmp')
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn('evidence capabilities:', result.stderr)
                for pages in ('0', '4114'):
                    self.assertEqual(self.run_cli(op, '--pages', pages, '/tmp').returncode, 2)
        self.assertEqual(self.run_cli('telemetry', '--pages', '2', '/tmp').returncode, 2)

    def test_query_encodes_mount_session(self):
        result = self.run_cli(
            "--dry-run", "query", "--file", "build", "--session", "91"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["session_id"], 91)

    def test_session_option_rejects_zero_and_overflow(self):
        invalid = ("0", str(1 << 64))
        for value in invalid:
            with self.subTest(value=value):
                result = self.run_cli(
                    "--dry-run", "query", "--file", "build", "--session", value
                )
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("session must be a nonzero", result.stderr)

    def test_batch_rejects_ambiguous_duplicate_session(self):
        result = self.run_cli(
            "--dry-run", "batch",
            "--session", "91", "--session", "92",
            "--entry", "add", "--subtree", "build", "7", "11", "a1",
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_batch_dry_run_preserves_incremental_entries(self):
        result = self.run_cli(
            "--dry-run", "batch", "--session", "91", "--expected-epoch", "9",
            "--entry", "add", "--subtree", "build", "7", "11", "a1",
            "--entry", "pin", "--subtree", "logs", "8", "12", "b2",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["expected_session_id"], 91)
        self.assertEqual(payload["expected_policy_epoch"], 9)
        self.assertEqual(
            [(entry["operation"], entry["path"], entry["expected_summary_seq"])
             for entry in payload["entries"]],
            [("add", "build", 7), ("pin", "logs", 8)],
        )

    def test_batch_dry_run_carries_request_identity(self):
        result = self.run_cli(
            "--dry-run", "batch", "--expected-epoch", "9",
            "--entry", "add", "--subtree", "build", "7", "11", "0xdeadbeef",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["entries"][0]["request_id"], "00000000deadbeef")

    def test_batch_rejects_missing_or_zero_request_identity(self):
        for args in (
            ("--dry-run", "batch", "--entry", "add", "--subtree", "build", "7", "11"),
            ("--dry-run", "batch", "--entry", "add", "--subtree", "build", "7", "11", "0"),
            ("--dry-run", "batch", "--entry", "add", "--subtree", "build", "7", "11", "-1"),
            ("--dry-run", "batch", "--entry", "add", "--subtree", "build", "7", "11", "+1"),
            ("--dry-run", "batch", "--entry", "add", "--subtree", "build", "7", "11", " 1"),
        ):
            result = self.run_cli(*args)
            self.assertNotEqual(result.returncode, 0, args)

    def test_recover_dry_run_preserves_committed_routes_and_transition(self):
        manifest = {
            "complete": False,
            "session_id": 44,
            "epoch": 9,
            "committed_routes": [
                {
                    "operation": "add",
                    "owner": "sidecar",
                    "path": "build",
                    "request_id": "00000000000000a1",
                    "scope": "subtree",
                },
                {
                    "operation": "add",
                    "owner": "sidecar",
                    "path": "logs/result.txt",
                    "request_id": "00000000000000b2",
                    "scope": "file",
                },
            ],
            "unresolved_intents": [
                {
                    "operation": "pin",
                    "scope": "file",
                    "path": "logs/result.txt",
                    "request_id": "00000000000000c3",
                    "expected_summary_seq": 12,
                    "expected_root_id": 7,
                }
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            manifest_path = Path(td) / "manifest.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            result = self.run_cli(
                "recover", "--manifest", str(manifest_path),
                "--session", "91", "--dry-run"
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["session_id"], 91)
        self.assertEqual(payload["manifest_session_id"], 44)
        self.assertEqual(payload["prior_policy_epoch"], 9)
        self.assertEqual(payload["nr_entries"], 2)
        self.assertEqual(payload["entries"], [
            {
                "scope": "subtree",
                "owner": "sidecar",
                "state": "admitted",
                "pinned": False,
                "path": "build",
            },
            {
                "scope": "file",
                "owner": "sidecar",
                "state": "admitted",
                "pinned": False,
                "path": "logs/result.txt",
                "unresolved": {
                    "request_id": "00000000000000c3",
                    "from_owner": "sidecar",
                    "to_owner": "upper",
                },
            },
        ])

    def test_recover_dry_run_accepts_empty_fresh_manifest(self):
        manifest = {
            "complete": True,
            "session_id": 0,
            "epoch": 0,
            "committed_routes": [],
            "unresolved_intents": [],
        }
        with tempfile.TemporaryDirectory() as td:
            manifest_path = Path(td) / "manifest.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            result = self.run_cli(
                "recover", "--manifest", str(manifest_path),
                "--session", "91", "--dry-run"
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "session_id": 91,
            "manifest_session_id": 0,
            "prior_policy_epoch": 0,
            "nr_entries": 0,
            "entries": [],
        })

    def test_recover_rejects_invalid_json_literal(self):
        raw_manifest = (
            '{"complete":tru,"session_id":44,"epoch":9,'
            '"committed_routes":[],"unresolved_intents":[]}'
        )
        with tempfile.TemporaryDirectory() as td:
            manifest_path = Path(td) / "manifest.json"
            manifest_path.write_text(raw_manifest, encoding="utf-8")
            result = self.run_cli(
                "recover", "--manifest", str(manifest_path),
                "--session", "91", "--dry-run"
            )

        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("invalid recovery manifest", result.stderr)

    def test_recover_derives_pin_remove_and_unresolved_add_states(self):
        manifest = {
            "complete": False,
            "session_id": 44,
            "epoch": 9,
            "committed_routes": [
                {
                    "operation": "pin", "owner": "upper",
                    "path": "keep/important.txt", "request_id": "a1",
                    "scope": "file",
                },
                {
                    "operation": "remove", "owner": "upper",
                    "path": "old-cache", "request_id": "b2",
                    "scope": "subtree",
                },
            ],
            "unresolved_intents": [
                {
                    "operation": "add", "scope": "subtree",
                    "path": "target/😀", "request_id": "c3",
                    "expected_summary_seq": 0, "expected_root_id": 0,
                },
            ],
        }
        result = self.run_recover_manifest(manifest)

        self.assertEqual(result.returncode, 0, result.stderr)
        entries = json.loads(result.stdout)["entries"]
        self.assertEqual(entries[0], {
            "scope": "file", "owner": "upper", "state": "pinned",
            "pinned": True, "path": "keep/important.txt",
        })
        self.assertEqual(entries[1], {
            "scope": "subtree", "owner": "upper", "state": "none",
            "pinned": False, "path": "old-cache",
        })
        self.assertEqual(entries[2]["unresolved"], {
            "request_id": "00000000000000c3",
            "from_owner": "upper", "to_owner": "sidecar",
        })

    def test_recover_rejects_inconsistent_or_unbounded_manifests(self):
        base = {
            "complete": True,
            "session_id": 44,
            "epoch": 9,
            "committed_routes": [],
            "unresolved_intents": [],
        }
        invalid = []
        invalid.append({**base, "committed_routes": [{
            "operation": "add", "owner": "upper", "path": "build",
            "request_id": "a1", "scope": "subtree",
        }]})
        duplicate = {
            "operation": "add", "owner": "sidecar", "path": "build",
            "request_id": "a1", "scope": "subtree",
        }
        invalid.append({**base, "committed_routes": [
            duplicate, {**duplicate, "request_id": "b2"},
        ]})
        invalid.append({**base, "committed_routes": [duplicate],
                        "unresolved_intents": [{
                            "operation": "add", "scope": "subtree",
                            "path": "build", "request_id": "c3",
                            "expected_summary_seq": 0,
                            "expected_root_id": 0,
                        }]})
        invalid.append({**base, "unresolved_intents": [{
            "operation": "remove", "scope": "subtree", "path": "build",
            "request_id": "c3", "expected_summary_seq": 0,
            "expected_root_id": 0,
        }]})
        invalid.append({**base, "unresolved_intents": [{
            "operation": "add", "scope": "subtree", "path": "../build",
            "request_id": "c3", "expected_summary_seq": 0,
            "expected_root_id": 0,
        }]})
        for unsafe_path in ('quoted/"name"', "back\\slash", "line\nbreak"):
            invalid.append({**base, "unresolved_intents": [{
                "operation": "add", "scope": "file", "path": unsafe_path,
                "request_id": "c3", "expected_summary_seq": 0,
                "expected_root_id": 0,
            }]})
        invalid.append({**base, "unresolved_intents": [{
            "operation": "add", "scope": "subtree", "path": "build",
            "request_id": "0", "expected_summary_seq": 0,
            "expected_root_id": 0,
        }]})
        invalid.append({**base, "committed_routes": [
            {
                "operation": "add", "owner": "sidecar",
                "path": f"root-{index}", "request_id": f"{index + 1:x}",
                "scope": "subtree",
            }
            for index in range(129)
        ]})

        for manifest in invalid:
            with self.subTest(manifest=manifest):
                result = self.run_recover_manifest(manifest)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("invalid recovery manifest", result.stderr)

    def test_recover_requires_current_session_and_complete_json_document(self):
        manifest = (
            '{"complete":true,"session_id":44,"epoch":9,'
            '"committed_routes":[],"unresolved_intents":[]}'
        )
        for raw, session in (
            (manifest, "0"),
            (manifest + " trailing", "91"),
            (manifest.replace('"epoch":9', '"epoch":18446744073709551616'),
             "91"),
            (manifest.replace('"epoch":9,', ""), "91"),
        ):
            with self.subTest(raw=raw, session=session):
                result = self.run_recover_manifest(raw, session=session)
                self.assertNotEqual(result.returncode, 0, result.stdout)


if __name__ == "__main__":
    unittest.main()
