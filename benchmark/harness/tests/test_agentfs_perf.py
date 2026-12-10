"""Pure unit coverage for the AgentFS kernel phase-timing harness."""

import importlib.util
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "perf" / "agentfs_perf.py"
SPEC = importlib.util.spec_from_file_location("agentfs_perf_under_test", SCRIPT)
perf = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = perf
SPEC.loader.exec_module(perf)


class WorkloadMatrixTests(unittest.TestCase):
    def test_custom_matrix_preserves_declared_order(self):
        workloads = perf.build_workload_matrix({
            "layouts": ["subtree", "exact"],
            "populations": [16, 0],
        })

        self.assertEqual(
            [(item.layout, item.population) for item in workloads],
            [("subtree", 16), ("subtree", 0),
             ("exact", 16), ("exact", 0)],
        )

    def test_matrix_rejects_unknown_layouts_and_negative_populations(self):
        for matrix in (
            {"layouts": ["directory"], "populations": [1]},
            {"layouts": ["exact"], "populations": [-1]},
            {"layouts": [], "populations": [1]},
        ):
            with self.subTest(matrix=matrix), self.assertRaises(ValueError):
                perf.build_workload_matrix(matrix)


class ResultAggregationTests(unittest.TestCase):
    def test_aggregate_samples_reports_nearest_rank_distribution(self):
        self.assertEqual(perf.aggregate_samples([1, 2, 3, 4, 100]), {
            "samples": 5,
            "median_ns": 3,
            "p95_ns": 100,
            "p99_ns": 100,
            "max_ns": 100,
        })

    def test_aggregate_samples_represents_no_observations(self):
        self.assertEqual(perf.aggregate_samples([]), {
            "samples": 0,
            "median_ns": None,
            "p95_ns": None,
            "p99_ns": None,
            "max_ns": None,
        })


class ProbeOffsetTests(unittest.TestCase):
    def test_offsets_are_derived_from_current_disassembly_and_source_line(self):
        disassembly = """
0000000000001000 <agentfs_dynamic_note>:
    1000: push %rbp
    1010: call 2000 <down_write>
    1015: mov %rax,%rbx
    1020: call 3000 <up_write>
"""
        line_disassembly = """
/build/linux/fs/overlayfs/agentfs_evidence.c:42
    1030: test %eax,%eax
    1034: jne 1040 <agentfs_dynamic_note+0x40>
"""

        self.assertEqual(
            perf.parse_probe_offsets(disassembly, line_disassembly, 42),
            {
                "entry": 0,
                "lock_pre": 0x10,
                "lock_post": 0x15,
                "path_done": 0x30,
                "unlock": 0x20,
            },
        )

    def test_offsets_reject_ambiguous_lock_landmarks(self):
        disassembly = """
0000000000001000 <agentfs_dynamic_note>:
    1000: call 2000 <down_write>
    1005: call 2000 <down_write>
    1010: call 3000 <up_write>
"""
        with self.assertRaisesRegex(ValueError, "down_write"):
            perf.parse_probe_offsets(disassembly, "source.c:4\n1015: ret", 4)

    def test_source_newer_than_vmlinux_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "agentfs_evidence.c"
            vmlinux = root / "vmlinux"
            source.write_text("source")
            vmlinux.write_bytes(b"elf")
            os.utime(vmlinux, ns=(1_000_000_000, 1_000_000_000))
            os.utime(source, ns=(2_000_000_000, 2_000_000_000))

            with self.assertRaisesRegex(RuntimeError, "newer than vmlinux"):
                perf.validate_source_timestamp(source, vmlinux)

    def test_running_kernel_note_build_id_is_parsed_and_compared(self):
        name = b"GNU\0"
        build_id = bytes.fromhex("00112233445566778899aabbccddeeff")
        note = struct.pack("=III", len(name), len(build_id), 3)
        note += name + build_id

        self.assertEqual(perf.parse_running_build_id(note), build_id.hex())
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            perf.validate_build_ids(build_id.hex(), "ff" * len(build_id))


class TraceValidationTests(unittest.TestCase):
    @staticmethod
    def line(pid, timestamp, event):
        return f"worker-{pid} [000] d..2 {timestamp}: {event}:"

    def test_complete_trace_requires_ordered_nondecreasing_phases(self):
        trace = "\n".join([
            self.line(10, "1.000001", "entry"),
            self.line(10, "1.000002", "lock_pre"),
            self.line(10, "1.000003", "lock_post"),
            self.line(10, "1.000006", "path_done"),
            self.line(10, "1.000009", "unlock"),
        ])

        capture = perf.parse_trace(trace)

        self.assertEqual(capture["complete_samples"], 1)
        self.assertEqual(capture["early_exit_samples"], 0)
        self.assertEqual(capture["phases"]["total_hook"]["median_ns"], 8000)
        perf.require_trace_samples(capture, complete=1, early_exit=0)

    def test_zero_population_early_exit_is_explicit(self):
        trace = "\n".join([
            self.line(10, "1.000001", "entry"),
            self.line(10, "1.000002", "lock_pre"),
            self.line(10, "1.000003", "lock_post"),
            self.line(10, "1.000004", "unlock"),
        ])

        capture = perf.parse_trace(trace, allow_early_exit=True)

        self.assertEqual(capture["complete_samples"], 0)
        self.assertEqual(capture["early_exit_samples"], 1)
        perf.require_trace_samples(capture, complete=0, early_exit=1)

    def test_out_of_order_or_extra_events_are_rejected(self):
        trace = "\n".join([
            self.line(10, "1.000001", "entry"),
            self.line(10, "1.000003", "lock_post"),
        ])
        with self.assertRaisesRegex(ValueError, "out of order"):
            perf.parse_trace(trace)

        valid = {"complete_samples": 2, "early_exit_samples": 0}
        with self.assertRaisesRegex(ValueError, "sample count"):
            perf.require_trace_samples(valid, complete=1, early_exit=0)


class TraceSetupTests(unittest.TestCase):
    def test_tracefs_commands_use_unbuffered_append_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            dynamic_events = Path(directory) / "dynamic_events"
            dynamic_events.write_bytes(b"first\n")

            perf.append_tracefs_command(dynamic_events, "second")

            self.assertEqual(dynamic_events.read_bytes(), b"first\nsecond\n")

    def test_partial_probe_installation_rolls_back(self):
        installed = []

        def add(name, offset):
            if name == "lock_post":
                raise OSError("rejected probe")
            installed.append((name, offset))

        def remove(name):
            installed[:] = [item for item in installed if item[0] != name]

        with self.assertRaisesRegex(OSError, "rejected probe"):
            perf.install_probe_set(
                {name: index for index, name in enumerate(perf.PROBE_ORDER)},
                add,
                remove,
            )
        self.assertEqual(installed, [])


class OutputTests(unittest.TestCase):
    def test_complete_marker_hashes_the_json_markdown_pair(self):
        distribution = {
            "samples": 1, "median_ns": 1000, "p95_ns": 1000,
            "p99_ns": 1000, "max_ns": 1000,
        }
        phases = {name: dict(distribution) for name in perf.PHASES}
        metadata = {
            "label": "test", "kernel": "kernel", "kernel_build": "build",
            "vmlinux": "/vmlinux", "vmlinux_sha256": "0" * 64,
            "source": "/agentfs_evidence.c", "source_sha256": "1" * 64,
            "vmlinux_build_id": "2" * 40,
            "running_kernel_build_id": "2" * 40,
            "generated_at": "2026-09-13T00:00:00+0000",
            "probe_offsets": dict.fromkeys(perf.PROBE_ORDER, 0),
            "samples_per_case": 1,
            "results": [{
                "layout": "exact", "population": 1, "hit": phases,
                "miss": phases, "export_full_all": distribution,
                "write_throughput_per_sec": 1.0,
            }],
        }
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory) / "run"
            json_path, markdown_path = perf.write_outputs(prefix, metadata)
            marker = Path(str(prefix) + ".complete.json")
            manifest = json.loads(marker.read_text())

            self.assertEqual(
                manifest["sha256"][json_path.name],
                hashlib.sha256(json_path.read_bytes()).hexdigest(),
            )
            self.assertEqual(
                manifest["sha256"][markdown_path.name],
                hashlib.sha256(markdown_path.read_bytes()).hexdigest(),
            )
            self.assertIn("Verified GNU build ID", markdown_path.read_text())


if __name__ == "__main__":
    unittest.main()
