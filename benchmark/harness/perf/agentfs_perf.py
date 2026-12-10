#!/usr/bin/env python3
"""Measure AgentFS evidence hot-path phases with tracefs kprobes."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from decimal import Decimal
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Iterable, Mapping, Sequence


DEFAULT_WORKLOAD_MATRIX = {
    "layouts": ("exact", "subtree"),
    "populations": (0, 1, 16, 128, 1024, 4096, 8192),
}
PROBE_ORDER = ("entry", "lock_pre", "lock_post", "path_done", "unlock")
PHASES = (
    "executable_identity",
    "lock_wait",
    "path_resolution_validation",
    "match_update",
    "lock_hold",
    "total_hook",
)
EVENT_RE = re.compile(
    r"^\s*(?P<comm>.+)-(?P<pid>\d+)\s+\[(?P<cpu>\d+)]\s+"
    r"(?:\S+\s+)?(?P<time>\d+\.\d+):\s+(?P<event>[\w:]+):"
)
INSTRUCTION_RE = re.compile(r"^\s*(?P<address>[0-9a-fA-F]+):\s+(?P<body>.+)$")
FUNCTION_RE = re.compile(
    r"^\s*(?P<address>[0-9a-fA-F]+)\s+<agentfs_dynamic_note>:$"
)


@dataclass(frozen=True)
class Workload:
    """One population/layout cell in the maintained benchmark matrix."""

    layout: str
    population: int


def build_workload_matrix(matrix: Mapping[str, Sequence[Any]]) -> list[Workload]:
    """Validate declarative matrix data and expand it in layout-major order."""

    layouts = list(matrix.get("layouts", ()))
    populations = list(matrix.get("populations", ()))
    if not layouts or not populations:
        raise ValueError("workload layouts and populations must be non-empty")
    if len(set(layouts)) != len(layouts) or any(
            layout not in {"exact", "subtree"} for layout in layouts):
        raise ValueError("workload layouts must be unique exact/subtree values")
    if len(set(populations)) != len(populations) or any(
            type(population) is not int or population < 0
            for population in populations):
        raise ValueError("workload populations must be unique non-negative integers")
    return [Workload(layout, population)
            for layout in layouts for population in populations]


def percentile(values: Sequence[int], fraction: float) -> int | None:
    """Return the prototype-compatible nearest indexed percentile."""

    ordered = sorted(values)
    if not ordered:
        return None
    index = int((len(ordered) - 1) * fraction + 0.5)
    return ordered[max(0, min(len(ordered) - 1, index))]


def aggregate_samples(values: Iterable[int]) -> dict[str, int | None]:
    """Aggregate nanosecond samples into the persisted distribution shape."""

    samples = list(values)
    return {
        "samples": len(samples),
        "median_ns": round(statistics.median(samples)) if samples else None,
        "p95_ns": percentile(samples, 0.95),
        "p99_ns": percentile(samples, 0.99),
        "max_ns": max(samples) if samples else None,
    }


def parse_probe_offsets(
    disassembly: str,
    line_disassembly: str,
    path_validated_line: int,
) -> dict[str, int]:
    """Derive semantic probe offsets from one built function's disassembly."""

    start_match = None
    for line in disassembly.splitlines():
        start_match = FUNCTION_RE.match(line)
        if start_match:
            break
    if start_match is None:
        raise ValueError("agentfs_dynamic_note symbol is absent from vmlinux")
    start = int(start_match.group("address"), 16)
    instructions = [
        (int(match.group("address"), 16), match.group("body"))
        for line in disassembly.splitlines()
        if (match := INSTRUCTION_RE.match(line))
    ]
    down_indexes = [index for index, (_, body) in enumerate(instructions)
                    if re.search(r"\bcall\S*\s+.*<down_write>", body)]
    up_addresses = [address for address, body in instructions
                    if re.search(r"\bcall\S*\s+.*<up_write>", body)]
    if len(down_indexes) != 1:
        raise ValueError("expected exactly one down_write call landmark")
    if len(up_addresses) != 1:
        raise ValueError("expected exactly one up_write call landmark")
    down_index = down_indexes[0]
    if down_index + 1 == len(instructions):
        raise ValueError("down_write has no following instruction")

    source_marker = re.compile(
        rf"agentfs_evidence\.c:{path_validated_line}(?:\s|\(|$)"
    )
    lines = line_disassembly.splitlines()
    marker_indexes = [index for index, line in enumerate(lines)
                      if source_marker.search(line)]
    path_addresses = []
    for marker_index in marker_indexes:
        for line in lines[marker_index + 1:]:
            match = INSTRUCTION_RE.match(line)
            if match:
                path_addresses.append(int(match.group("address"), 16))
                break
            if re.search(r"agentfs_evidence\.c:\d+", line):
                break
    path_addresses = sorted(set(path_addresses))
    if len(path_addresses) != 1:
        raise ValueError("expected one validated-path source landmark")

    offsets = {
        "entry": 0,
        "lock_pre": instructions[down_index][0] - start,
        "lock_post": instructions[down_index + 1][0] - start,
        "path_done": path_addresses[0] - start,
        "unlock": up_addresses[0] - start,
    }
    if any(offset < 0 for offset in offsets.values()) or len(set(offsets.values())) != 5:
        raise ValueError(f"invalid or overlapping probe offsets: {offsets}")
    return offsets


def path_validated_source_line(kernel_tree: Path) -> int:
    """Locate the first post-path-validation branch in the current source."""

    source = kernel_tree / "fs/overlayfs/agentfs_evidence.c"
    matches = [number for number, line in enumerate(source.read_text().splitlines(), 1)
               if line.strip() == "if (events & AGENTFS_EVENT_LOST) {"]
    if len(matches) != 1:
        raise ValueError(f"expected one path-validation landmark in {source}")
    return matches[0]


def validate_source_timestamp(source: Path, vmlinux: Path) -> None:
    """Reject source modified after the image that supplies its DWARF lines."""

    if source.stat().st_mtime_ns > vmlinux.stat().st_mtime_ns:
        raise RuntimeError(f"{source} is newer than vmlinux {vmlinux}")


def parse_running_build_id(notes: bytes) -> str:
    """Extract the GNU build ID from the running kernel's raw ELF notes."""

    offset = 0
    while offset + 12 <= len(notes):
        name_size, description_size, note_type = struct.unpack_from(
            "=III", notes, offset
        )
        offset += 12
        name_end = offset + name_size
        if name_end > len(notes):
            break
        name = notes[offset:name_end].rstrip(b"\0")
        offset = (name_end + 3) & ~3
        description_end = offset + description_size
        if description_end > len(notes):
            break
        description = notes[offset:description_end]
        offset = (description_end + 3) & ~3
        if name == b"GNU" and note_type == 3 and description:
            return description.hex()
    raise ValueError("running kernel GNU build ID is absent from notes")


def parse_readelf_build_id(output: str) -> str:
    """Extract one normalized GNU build ID from readelf note output."""

    matches = re.findall(r"^\s*Build ID:\s*([0-9a-fA-F]+)\s*$", output, re.M)
    if len(matches) != 1:
        raise ValueError("expected exactly one GNU build ID in vmlinux")
    return matches[0].lower()


def validate_build_ids(vmlinux_build_id: str, running_build_id: str) -> None:
    """Require the supplied vmlinux to be the image booted by the guest."""

    if vmlinux_build_id != running_build_id:
        raise RuntimeError(
            "vmlinux GNU build ID does not match the running kernel: "
            f"{vmlinux_build_id} != {running_build_id}"
        )


def derive_probe_offsets(
    vmlinux: Path,
    kernel_tree: Path,
    objdump: str,
) -> dict[str, int]:
    """Disassemble the supplied current build and derive all probe offsets."""

    source = kernel_tree / "fs/overlayfs/agentfs_evidence.c"
    validate_source_timestamp(source, vmlinux)
    basic_result = subprocess.run(
        [objdump, "-d", "--no-show-raw-insn",
         "--disassemble=agentfs_dynamic_note", str(vmlinux)],
        check=True, capture_output=True, text=True,
    )
    line_result = subprocess.run(
        [objdump, "-dSl", "--no-show-raw-insn",
         "--disassemble=agentfs_dynamic_note", str(vmlinux)],
        check=True, capture_output=True, text=True,
    )
    diagnostics = "\n".join(
        text.strip() for text in (basic_result.stderr, line_result.stderr)
        if text.strip()
    )
    if diagnostics:
        raise RuntimeError(f"objdump rejected for probe derivation:\n{diagnostics}")
    return parse_probe_offsets(
        basic_result.stdout, line_result.stdout,
        path_validated_source_line(kernel_tree),
    )


def verified_build_identity(
    vmlinux: Path,
    kernel_tree: Path,
    readelf: str,
    running_notes: Path,
) -> dict[str, Any]:
    """Verify source/image/runtime identity before any tracefs mutation."""

    source = kernel_tree / "fs/overlayfs/agentfs_evidence.c"
    validate_source_timestamp(source, vmlinux)
    readelf_result = subprocess.run(
        [readelf, "-n", str(vmlinux)],
        check=True, capture_output=True, text=True,
    )
    if readelf_result.stderr.strip():
        raise RuntimeError(
            f"readelf rejected for build identity:\n{readelf_result.stderr.strip()}"
        )
    vmlinux_build_id = parse_readelf_build_id(readelf_result.stdout)
    running_build_id = parse_running_build_id(running_notes.read_bytes())
    validate_build_ids(vmlinux_build_id, running_build_id)
    return {
        "vmlinux_build_id": vmlinux_build_id,
        "running_kernel_build_id": running_build_id,
        "source": str(source.resolve()),
        "source_sha256": sha256_file(source),
        "source_mtime_ns": source.stat().st_mtime_ns,
        "vmlinux_mtime_ns": vmlinux.stat().st_mtime_ns,
        "path_validated_source_line": path_validated_source_line(kernel_tree),
    }


TEST_API = Path(__file__).resolve().parents[3] / "agentfs/tests/kernel/agentfs-test-api.py"


def load_api(kernel_tree: Path):
    """Load the direct ABI fixture kept with the RegenFS kernel regressions."""

    source = TEST_API
    spec = importlib.util.spec_from_file_location("agentfs_perf_api", source)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load AgentFS test API from {source}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def sha256_file(path: Path) -> str:
    """Hash the exact vmlinux used to generate offsets."""

    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def current_cgroup(cgroup_root: Path) -> Path:
    """Resolve this process's unified cgroup so cleanup can move it back."""

    for line in Path("/proc/self/cgroup").read_text().splitlines():
        hierarchy, controllers, relative = line.split(":", 2)
        if hierarchy == "0" and not controllers:
            return cgroup_root / relative.lstrip("/")
    raise RuntimeError("a unified cgroup v2 hierarchy is required")


def move_self(cgroup: Path) -> None:
    """Move the benchmark process to a selected cgroup."""

    (cgroup / "cgroup.procs").write_text(str(os.getpid()))


def write_once(path: Path) -> None:
    """Append one byte through the measured OverlayFS path."""

    fd = os.open(path, os.O_WRONLY | os.O_APPEND)
    try:
        os.write(fd, b"x")
    finally:
        os.close(fd)


def create_once(path: Path, *, directory: bool = False) -> None:
    """Create one workload record without overwriting an existing object."""

    if directory:
        path.mkdir()
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, b"x")
    finally:
        os.close(fd)


def install_probe_set(
    offsets: Mapping[str, int],
    add_probe: Callable[[str, int], None],
    remove_probe: Callable[[str], None],
) -> list[str]:
    """Install all probes transactionally and roll back a partial set."""

    installed = []
    try:
        for name in PROBE_ORDER:
            add_probe(name, offsets[name])
            installed.append(name)
    except BaseException as install_error:
        cleanup_errors = []
        for name in reversed(installed):
            try:
                remove_probe(name)
            except OSError as cleanup_error:
                cleanup_errors.append(f"{name}: {cleanup_error}")
        if cleanup_errors:
            raise RuntimeError(
                "probe installation failed and rollback was incomplete: "
                + "; ".join(cleanup_errors)
            ) from install_error
        raise
    return installed


def append_tracefs_command(path: Path, command: str) -> None:
    """Append one tracefs command without buffered append-mode seeking."""

    payload = (command + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND)
    try:
        written = os.write(fd, payload)
    finally:
        os.close(fd)
    if written != len(payload):
        raise OSError(f"short tracefs command write: {written}/{len(payload)}")


class TraceSession:
    """Own an isolated trace buffer and a uniquely named dynamic probe group."""

    def __init__(self, tracefs: Path, offsets: Mapping[str, int]):
        unique = f"{os.getpid()}-{time.monotonic_ns()}"
        self.tracefs = tracefs
        self.offsets = offsets
        self.group = f"agentfs_perf_{unique.replace('-', '_')}"
        self.instance = tracefs / "instances" / f"agentfs-perf-{unique}"
        self.installed: list[str] = []
        self.closed = False

    @property
    def event_enable(self) -> Path:
        return self.instance / "events" / self.group / "enable"

    def _append_dynamic_event(self, definition: str) -> None:
        append_tracefs_command(self.tracefs / "dynamic_events", definition)

    def _add_probe(self, name: str, offset: int) -> None:
        suffix = "" if offset == 0 else f"+0x{offset:x}"
        self._append_dynamic_event(
            f"p:{self.group}/{name} agentfs_dynamic_note{suffix}"
        )

    def _remove_probe(self, name: str) -> None:
        self._append_dynamic_event(f"-:{self.group}/{name}")

    def __enter__(self) -> "TraceSession":
        try:
            self.instance.mkdir()
            self.installed = install_probe_set(
                self.offsets, self._add_probe, self._remove_probe
            )
            if not self.event_enable.exists():
                raise RuntimeError("trace instance did not expose the probe group")
            self.event_enable.write_text("0")
            (self.instance / "tracing_on").write_text("0")
            (self.instance / "trace").write_text("")
            return self
        except BaseException as enter_error:
            try:
                self.close()
            except BaseException as cleanup_error:
                raise RuntimeError(
                    f"trace setup failed and cleanup failed: {cleanup_error}"
                ) from enter_error
            raise

    def capture(self, path: Path, count: int) -> tuple[int, str]:
        """Trace a bounded append loop inside this session's private buffer."""

        trace = self.instance / "trace"
        tracing_on = self.instance / "tracing_on"
        trace.write_text("")
        self.event_enable.write_text("1")
        tracing_on.write_text("1")
        started = time.perf_counter_ns()
        try:
            for _ in range(count):
                write_once(path)
            elapsed = time.perf_counter_ns() - started
        finally:
            tracing_on.write_text("0")
            self.event_enable.write_text("0")
        return elapsed, trace.read_text()

    def close(self) -> None:
        """Remove every owned probe and verify the trace instance is gone."""

        if self.closed:
            return
        errors = []
        for path in (self.instance / "tracing_on", self.event_enable):
            if path.exists():
                try:
                    path.write_text("0")
                except OSError as error:
                    errors.append(f"disable {path}: {error}")
        for name in reversed(self.installed):
            try:
                self._remove_probe(name)
            except OSError as error:
                errors.append(f"remove probe {name}: {error}")
        self.installed.clear()
        for event_path in (
            self.tracefs / "events" / self.group,
            self.instance / "events" / self.group,
        ):
            if event_path.exists():
                errors.append(f"probe group remains: {event_path}")
        if self.instance.exists():
            try:
                self.instance.rmdir()
            except OSError as error:
                errors.append(f"remove trace instance {self.instance}: {error}")
        if self.instance.exists():
            errors.append(f"trace instance remains: {self.instance}")
        self.closed = not errors
        if errors:
            raise RuntimeError("trace cleanup failed: " + "; ".join(errors))

    def __exit__(self, exc_type, exc, traceback) -> bool:
        try:
            self.close()
        except BaseException as cleanup_error:
            if exc is not None:
                raise RuntimeError(str(cleanup_error)) from exc
            raise
        return False


def parse_trace(
    data: str,
    *,
    allow_early_exit: bool = False,
) -> dict[str, Any]:
    """Pair strict per-PID event sequences and aggregate valid samples."""

    pending: dict[int, list[tuple[str, int]]] = {}
    complete: list[dict[str, int]] = []
    early_exit_samples = 0
    for line in data.splitlines():
        match = EVENT_RE.match(line)
        if not match:
            continue
        event = match.group("event").rsplit(":", 1)[-1]
        if event not in PROBE_ORDER:
            continue
        pid = int(match.group("pid"))
        stamp = int(Decimal(match.group("time")) * 1_000_000_000)
        if event == "entry":
            if pid in pending:
                raise ValueError(f"duplicate entry for pid {pid}")
            pending[pid] = [(event, stamp)]
            continue
        if pid not in pending:
            raise ValueError(f"{event} without entry for pid {pid}")
        state = pending[pid]
        if stamp < state[-1][1]:
            raise ValueError(f"decreasing trace timestamp for pid {pid}")
        names = [name for name, _ in state]
        if (allow_early_exit and event == "unlock" and
                names == list(PROBE_ORDER[:3])):
            early_exit_samples += 1
            pending.pop(pid)
            continue
        expected = PROBE_ORDER[len(state)] if len(state) < len(PROBE_ORDER) else None
        if event != expected:
            raise ValueError(
                f"trace event out of order for pid {pid}: "
                f"expected {expected}, got {event}"
            )
        state.append((event, stamp))
        if event == "unlock":
            complete.append(dict(state))
            pending.pop(pid)
    if pending:
        raise ValueError(
            "incomplete trace samples for pids: "
            + ",".join(str(pid) for pid in sorted(pending))
        )
    samples: dict[str, list[int]] = {phase: [] for phase in PHASES}
    for sample in complete:
        samples["executable_identity"].append(
            sample["lock_pre"] - sample["entry"]
        )
        samples["lock_wait"].append(
            sample["lock_post"] - sample["lock_pre"]
        )
        samples["path_resolution_validation"].append(
            sample["path_done"] - sample["lock_post"]
        )
        samples["match_update"].append(
            sample["unlock"] - sample["path_done"]
        )
        samples["lock_hold"].append(
            sample["unlock"] - sample["lock_post"]
        )
        samples["total_hook"].append(
            sample["unlock"] - sample["entry"]
        )
    return {
        "phases": {phase: aggregate_samples(values)
                   for phase, values in samples.items()},
        "complete_samples": len(complete),
        "early_exit_samples": early_exit_samples,
    }


def require_trace_samples(
    capture: Mapping[str, Any],
    *,
    complete: int,
    early_exit: int,
) -> None:
    """Require exact capture cardinality before a result can be published."""

    actual = (capture.get("complete_samples"), capture.get("early_exit_samples"))
    expected = (complete, early_exit)
    if actual != expected:
        raise ValueError(
            "trace sample count mismatch: "
            f"expected complete/early={expected}, got {actual}"
        )


def time_calls(callable_: Callable[[], Any], repetitions: int) -> dict[str, int | None]:
    """Aggregate wall-clock durations for a local callable."""

    values = []
    for _ in range(repetitions):
        started = time.perf_counter_ns()
        callable_()
        values.append(time.perf_counter_ns() - started)
    return aggregate_samples(values)


def full_export(api: Any, flags: int) -> tuple[int, int]:
    """Traverse a complete evidence export while enforcing cursor progress."""

    cursor = records = calls = 0
    while True:
        page = api.evidence(cursor, maximum=16, flags=flags)
        calls += 1
        records += page.returned
        if not page.returned:
            return records, calls
        if page.next_cursor <= cursor:
            raise RuntimeError("evidence cursor stalled")
        cursor = page.next_cursor


def mount_case(
    api_module: Any,
    root: Path,
    cgroup: Path,
    workload: Workload,
    samples: int,
    trace_session: TraceSession,
) -> dict[str, Any]:
    """Measure one real-mount workload cell."""

    case = root / f"{workload.layout}-{workload.population}"
    for name in ("lower", "upper", "work", "sidecar", "sidecar-work", "mnt"):
        (case / name).mkdir(parents=True)
    options = ",".join(
        f"{key}={case / value}" for key, value in (
            ("lowerdir", "lower"), ("upperdir", "upper"),
            ("workdir", "work"), ("sidecar", "sidecar"),
            ("sidecar_workdir", "sidecar-work"),
        )
    )
    mount = case / "mnt"
    subprocess.run(
        ["mount", "-t", "overlay", "overlay", "-o", options, str(mount)],
        check=True,
    )
    scope = cgroup / "scope"
    sibling = cgroup / "sibling"
    try:
        api = api_module.API(mount)
        api.enable()
        api.writer_manifest(1, ["/proc/self/exe"])
        api.writer_scope("begin", 1, cgroup=scope.stat().st_ino)
        records = mount / "records"
        records.mkdir()
        move_self(scope)
        target = None
        for index in range(workload.population):
            target = records / f"item-{index:05d}"
            create_once(target, directory=workload.layout == "subtree")
        move_self(sibling)
        caps = api.caps()
        if caps.nr_optional != workload.population:
            raise AssertionError(
                (workload.layout, workload.population, caps.nr_optional)
            )
        result: dict[str, Any] = {
            "population": workload.population,
            "layout": workload.layout,
            "nr_optional": caps.nr_optional,
            "optional_allocated": caps.optional_allocated,
        }
        if target is not None:
            move_self(scope)
            if workload.layout == "subtree":
                target = target / "payload"
                create_once(target)
            elapsed, trace = trace_session.capture(target, samples)
            capture = parse_trace(trace)
            require_trace_samples(capture, complete=samples, early_exit=0)
            result["hit"] = capture["phases"]
            result["write_throughput_per_sec"] = (
                samples * 1_000_000_000 / elapsed
            )
        else:
            result["hit"] = None
            result["write_throughput_per_sec"] = None
        move_self(sibling)
        miss = records / "no-such-record"
        create_once(miss)
        elapsed, trace = trace_session.capture(miss, samples)
        early_exit = workload.population == 0
        capture = parse_trace(trace, allow_early_exit=early_exit)
        require_trace_samples(
            capture,
            complete=0 if early_exit else samples,
            early_exit=samples if early_exit else 0,
        )
        result["miss"] = capture["phases"]
        result["miss_write_throughput_per_sec"] = (
            samples * 1_000_000_000 / elapsed
        )
        result["export_page_all"] = time_calls(
            lambda: api.evidence(0, flags=1), 31
        )
        result["export_page_mutation"] = time_calls(
            lambda: api.evidence(0, flags=0), 31
        )
        result["export_full_all"] = time_calls(
            lambda: full_export(api, 1), 3
        )
        result["export_full_mutation"] = time_calls(
            lambda: full_export(api, 0), 3
        )
        result["export_shape_all"] = full_export(api, 1)
        result["export_shape_mutation"] = full_export(api, 0)
        api.writer_scope("end", 1)
        api.writer_scope("ack", 1)
        move_self(sibling)
    except BaseException as measurement_error:
        unmount = subprocess.run(
            ["umount", str(mount)], check=False, capture_output=True, text=True
        )
        if unmount.returncode:
            raise RuntimeError(
                f"measurement failed and {mount} could not be unmounted: "
                f"{unmount.stderr.strip()}"
            ) from measurement_error
        raise
    else:
        unmount = subprocess.run(
            ["umount", str(mount)], check=False, capture_output=True, text=True
        )
        if unmount.returncode:
            raise RuntimeError(
                f"completed measurement mount could not be unmounted: {mount}: "
                f"{unmount.stderr.strip()}"
            )
    return result


def format_scaled(value: int | float | None, divisor: int) -> str:
    """Format an optional nanosecond value for Markdown output."""

    if value is None:
        return "—"
    return f"{value / divisor:,.3f}"


def render_markdown(metadata: Mapping[str, Any]) -> str:
    """Render a human-readable companion to the complete JSON artifact."""

    offsets = metadata["probe_offsets"]
    lines = [
        "# AgentFS kernel phase-timing measurements",
        "",
        f"Label: `{metadata['label']}`  ",
        f"Kernel: `{metadata['kernel']}` (`{metadata['kernel_build']}`)  ",
        f"vmlinux: `{metadata['vmlinux']}`  ",
        f"vmlinux SHA-256: `{metadata['vmlinux_sha256']}`  ",
        f"Source: `{metadata['source']}`  ",
        f"Source SHA-256: `{metadata['source_sha256']}`  ",
        f"Verified GNU build ID: `{metadata['vmlinux_build_id']}`  ",
        f"Generated: `{metadata['generated_at']}`",
        "",
        "Probe offsets were derived from this vmlinux:",
        "",
        *[f"- `{name}`: `+0x{offsets[name]:x}`" for name in PROBE_ORDER],
        "",
        f"Each hot-path cell contains {metadata['samples_per_case']} traced writes. "
        "Single-page exports use 31 calls and full exports use three traversals.",
        "",
        "| Layout | Records | Hit median µs | Hit p95 µs | Hit p99 µs | "
        "Hit max µs | Miss median µs | Full export median ms | Hit writes/s |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for result in metadata["results"]:
        hit = result["hit"]["total_hook"] if result["hit"] else {}
        miss = result["miss"]["total_hook"]
        throughput = result["write_throughput_per_sec"]
        lines.append(
            f"| {result['layout']} | {result['population']:,} | "
            f"{format_scaled(hit.get('median_ns'), 1_000)} | "
            f"{format_scaled(hit.get('p95_ns'), 1_000)} | "
            f"{format_scaled(hit.get('p99_ns'), 1_000)} | "
            f"{format_scaled(hit.get('max_ns'), 1_000)} | "
            f"{format_scaled(miss.get('median_ns'), 1_000)} | "
            f"{format_scaled(result['export_full_all']['median_ns'], 1_000_000)} | "
            f"{'—' if throughput is None else f'{throughput:,.0f}'} |"
        )
    lines.extend([
        "",
        "The JSON artifact contains every phase distribution, export distribution, "
        "throughput value, workload cell, and build identity used by this report.",
        "",
    ])
    return "\n".join(lines)


def write_outputs(prefix: Path, metadata: Mapping[str, Any]) -> tuple[Path, Path]:
    """Publish a checksummed JSON/Markdown pair with a final completion marker."""

    json_path = Path(str(prefix) + ".json")
    markdown_path = Path(str(prefix) + ".md")
    marker_path = Path(str(prefix) + ".complete.json")
    json_path.parent.mkdir(parents=True, exist_ok=True)
    contents = {
        json_path: (json.dumps(metadata, indent=2) + "\n").encode(),
        markdown_path: render_markdown(metadata).encode(),
    }
    temporaries = {
        path: path.with_name(f"{path.name}.tmp.{os.getpid()}")
        for path in contents
    }
    marker_temporary = marker_path.with_name(
        f"{marker_path.name}.tmp.{os.getpid()}"
    )
    marker_path.unlink(missing_ok=True)
    try:
        for path, content in contents.items():
            temporaries[path].write_bytes(content)
        for path in contents:
            os.replace(temporaries[path], path)
        marker = {
            "schema_version": 1,
            "files": [json_path.name, markdown_path.name],
            "sha256": {
                path.name: hashlib.sha256(content).hexdigest()
                for path, content in contents.items()
            },
        }
        marker_temporary.write_text(json.dumps(marker, indent=2) + "\n")
        os.replace(marker_temporary, marker_path)
    except BaseException:
        marker_path.unlink(missing_ok=True)
        raise
    finally:
        for temporary in [*temporaries.values(), marker_temporary]:
            temporary.unlink(missing_ok=True)
    return json_path, markdown_path


def parse_csv_matrix(populations: str, layouts: str) -> dict[str, Sequence[Any]]:
    """Convert CLI matrix overrides into the same declarative data shape."""

    try:
        population_values = [int(value) for value in populations.split(",")]
    except ValueError as exc:
        raise ValueError("populations must be comma-separated integers") from exc
    return {
        "populations": population_values,
        "layouts": [value for value in layouts.split(",") if value],
    }


def validate_prerequisites(args: argparse.Namespace) -> None:
    """Fail before mutation when required kernel and tracing inputs are absent."""

    if os.geteuid() != 0:
        raise SystemExit("run as root")
    if not args.vmlinux.is_file():
        raise SystemExit(f"vmlinux not found: {args.vmlinux}")
    if not TEST_API.is_file():
        raise SystemExit(f"AgentFS ABI fixture is missing: {TEST_API}")
    for name in ("dynamic_events", "instances"):
        if not (args.tracefs / name).exists():
            raise SystemExit(f"tracefs is not mounted at {args.tracefs}")
    if not args.running_kernel_notes.is_file():
        raise SystemExit(
            f"running kernel notes are unavailable: {args.running_kernel_notes}"
        )
    if not (args.cgroup_root / "cgroup.controllers").exists():
        raise SystemExit(f"cgroup v2 is not mounted at {args.cgroup_root}")
    if args.samples <= 0:
        raise SystemExit("--samples must be positive")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse the maintained command-line interface."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", required=True)
    parser.add_argument("--output-prefix", required=True, type=Path)
    parser.add_argument("--kernel-tree", required=True, type=Path)
    parser.add_argument("--vmlinux", required=True, type=Path)
    parser.add_argument("--objdump", default="objdump")
    parser.add_argument("--readelf", default="readelf")
    parser.add_argument(
        "--running-kernel-notes",
        type=Path,
        default=Path("/sys/kernel/notes"),
    )
    parser.add_argument("--tracefs", type=Path, default=Path("/sys/kernel/tracing"))
    parser.add_argument("--work-root", type=Path, default=Path("/mnt/fs"))
    parser.add_argument("--cgroup-root", type=Path, default=Path("/sys/fs/cgroup"))
    parser.add_argument("--samples", type=int, default=101)
    parser.add_argument(
        "--populations",
        default=",".join(str(value)
                         for value in DEFAULT_WORKLOAD_MATRIX["populations"]),
    )
    parser.add_argument(
        "--layouts",
        default=",".join(DEFAULT_WORKLOAD_MATRIX["layouts"]),
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the full privileged matrix and publish both output formats."""

    args = parse_args(argv)
    validate_prerequisites(args)
    workloads = build_workload_matrix(
        parse_csv_matrix(args.populations, args.layouts)
    )
    build_identity = verified_build_identity(
        args.vmlinux, args.kernel_tree, args.readelf,
        args.running_kernel_notes,
    )
    offsets = derive_probe_offsets(args.vmlinux, args.kernel_tree, args.objdump)
    api_module = load_api(args.kernel_tree)
    original_cgroup = current_cgroup(args.cgroup_root)
    cgroup = args.cgroup_root / f"agentfs-perf-{os.getpid()}"
    root = None
    cgroup_created = False
    created_children: list[Path] = []
    results = []
    try:
        root = Path(tempfile.mkdtemp(prefix="agentfs-perf.", dir=args.work_root))
        cgroup.mkdir()
        cgroup_created = True
        for name in ("scope", "sibling"):
            child = cgroup / name
            child.mkdir()
            created_children.append(child)
        with TraceSession(args.tracefs, offsets) as trace_session:
            for workload in workloads:
                print(
                    f"measure {args.label}: {workload.layout} "
                    f"population={workload.population}",
                    flush=True,
                )
                results.append(mount_case(
                    api_module, root, cgroup, workload, args.samples,
                    trace_session,
                ))
        metadata = {
            "schema_version": 1,
            "label": args.label,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "kernel": os.uname().release,
            "kernel_build": os.uname().version,
            "cpus": os.cpu_count(),
            "kernel_tree": str(args.kernel_tree.resolve()),
            "vmlinux": str(args.vmlinux.resolve()),
            "vmlinux_sha256": sha256_file(args.vmlinux),
            **build_identity,
            "probe_offsets": offsets,
            "samples_per_case": args.samples,
            "workload_matrix": [asdict(workload) for workload in workloads],
            "results": results,
        }
        json_path, markdown_path = write_outputs(args.output_prefix, metadata)
        print(f"JSON: {json_path}")
        print(f"Markdown: {markdown_path}")
        print(f"Complete: {args.output_prefix}.complete.json")
        return 0
    finally:
        active_error = sys.exc_info()[1]
        cleanup_errors = []
        try:
            move_self(original_cgroup)
        except OSError as error:
            cleanup_errors.append(f"return to {original_cgroup}: {error}")
        if root is not None:
            for mount in root.glob("*/mnt"):
                if not os.path.ismount(mount):
                    continue
                unmount = subprocess.run(
                    ["umount", "-l", str(mount)], check=False,
                    capture_output=True, text=True,
                )
                if unmount.returncode or os.path.ismount(mount):
                    cleanup_errors.append(
                        f"unmount {mount}: {unmount.stderr.strip()}"
                    )
            try:
                shutil.rmtree(root)
            except OSError as error:
                cleanup_errors.append(f"remove work tree {root}: {error}")
        for child in reversed(created_children):
            try:
                child.rmdir()
            except OSError as error:
                cleanup_errors.append(f"remove cgroup {child}: {error}")
        if cgroup_created:
            try:
                cgroup.rmdir()
            except OSError as error:
                cleanup_errors.append(f"remove cgroup {cgroup}: {error}")
        remaining = [path for path in [*created_children, cgroup]
                     if path.exists() and (cgroup_created or path != cgroup)]
        if remaining:
            cleanup_errors.append(
                "cgroups remain: " + ", ".join(map(str, remaining))
            )
        if cleanup_errors:
            Path(str(args.output_prefix) + ".complete.json").unlink(
                missing_ok=True
            )
            cleanup_failure = RuntimeError(
                "benchmark cleanup failed: " + "; ".join(cleanup_errors)
            )
            if active_error is not None:
                raise cleanup_failure from active_error
            raise cleanup_failure


if __name__ == "__main__":
    raise SystemExit(main())
