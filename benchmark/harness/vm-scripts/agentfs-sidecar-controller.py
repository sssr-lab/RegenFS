#!/usr/bin/env python3
"""Deterministic dynamic-sidecar controller.

Admission uses only fresh, complete kernel evidence from a successful sealed
scope. Native writer policy is container-wide; shell text grants no authority.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import functools
import base64
import binascii
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable


EVIDENCE_BORN = 1 << 6
EVIDENCE_COMPLETE = 1 << 7
EVIDENCE_PRESERVE_RANGE = 1 << 9
EVIDENCE_UNKNOWN = 1 << 2
EVIDENCE_GAP = 1 << 5
SUMMARY_FOREIGN = 1 << 0
SUMMARY_UNSUPPORTED = 1 << 3
SUMMARY_TAINTED = 1 << 1
SUMMARY_AMBIGUOUS = 1 << 4
SUMMARY_PAGE_SIZE = 16
# An evidence-decision names at most this many roots that this tool end left
# tainted or preserving their range (and counts them all).
MAX_DECISION_TAINTED = 64
MAX_SCOPE_WRITERS = 32
MAX_MUTATION_METADATA_LENGTH = 4096
DIRECT_MUTATION_TOOLS = frozenset({"write", "edit", "apply_patch"})
GENERATION_MANIFEST_VERSION = 3
CONTROLLER_STATE_VERSION = 7
CONTROLLER_JOURNAL_VERSION = 4
U64_MAX = (1 << 64) - 1
TELEMETRY_FIELDS = (
    "tool_end_count",
    "summary_entries_consumed",
    "changed_root_events",
    "controller_analysis_ns_total",
    "controller_analysis_ns_max",
    "policy_delta_entries",
)
EVIDENCE_REJECT = (SUMMARY_FOREIGN | SUMMARY_TAINTED | EVIDENCE_UNKNOWN |
                   SUMMARY_UNSUPPORTED | SUMMARY_AMBIGUOUS | EVIDENCE_GAP)
# What a legal rebirth replaces (agentfs_evidence.c, EVIDENCE_DELETION_BAD):
# the unknown history of the incarnation before the interval and its deletion.
EVIDENCE_DELETION = EVIDENCE_UNKNOWN | SUMMARY_FOREIGN | SUMMARY_TAINTED
WRITER_MANIFEST_VERSION = 1
MAX_ROUTES = 128
# An exact file of at most SMALL_ROUTE_BYTES allocated gets a route only while more
# than SMALL_ROUTE_RESERVE routes are free; an empty file never gets one.
SMALL_ROUTE_BYTES = 8192
SMALL_ROUTE_RESERVE = 64
# The same rule for a subtree route, by everything it holds (its directories
# included): cargo's .fingerprint/<crate>-<hash>/ directories are 12-20 KiB.
SMALL_SUBTREE_BYTES = 32768
# Route replacement. Each committed ADD route keeps two EWMAs (weight
# REPLACE_ALPHA per save) of the allocated bytes its saves rewrite: the mean m
# and the mean absolute deviation d from it, updated first (as TCP's RTTVAR).
# A candidate larger than SMALL_ROUTE_BYTES that finds no free route evicts the
# routes of least loss, (m + k d) x horizon plus the bytes they hold now (which
# go to the checkpoint), when its value, its bytes now plus max(0, m - k d) x
# horizon of its siblings' means, is larger; k = REPLACE_DEVIATIONS. Both sides
# are pessimistic bounds: a burst every sibling shared (a rebuild) leaves d as
# large as m and earns a new name nothing, while siblings rewritten steadily
# keep their credit. An evicted name is admitted again with its next producer
# birth. A dead route (its root deleted) is evicted too.
REPLACE_ALPHA = 0.3
REPLACE_HORIZON = 10
REPLACE_DEVIATIONS = 2.0
# The route-policy experiment swaps which route goes and whether it
# does, over the same admission, safety limits, dead-route reclaim and EVICT:
# m2 above (what RegenFS ships); none, no live route is replaced; fifo, the
# route admitted first, and lru, the route a producer rewrote longest ago (not
# read access), both when the candidate holds more bytes than the routes it
# takes; lru-write uses that write-recency order without the size gate.
# The experiment can also lower the table below the kernel's MAX_ROUTES;
# a required PIN still gets a route.
REPLACEMENT_POLICIES = ("m2", "none", "fifo", "lru", "lru-write")
REPLACEMENT_STATISTICS = ("route_ewma", "route_dev", "route_admitted_at", "route_written_at")
# A summary record's presence (uapi OVL_AGENTFS_PRESENT / OVL_AGENTFS_ABSENT);
# 0 means no presence was established.
PRESENCE_PRESENT = 1
PRESENCE_ABSENT = 2
# The codes of commit.results[i]. ACCEPTED (1) took effect; so did an EVICT's
# ACCEPTED_MASKED (7), which also wrote a whiteout over a persistent name. 2
# REJECTED; an EVICT may also get 3 REJECTED_LIVE, 4 REJECTED_UNDETERMINED or
# 5 REJECTED_ALIASED. Every refusal leaves the rule as it was.
POLICY_RESULTS = {
    "add": frozenset({1, 2}), "pin": frozenset({1, 2}), "remove": frozenset({1, 2}),
    "evict": frozenset({1, 2, 3, 4, 5, 7}),
}


def route_covers(root: str, scope: str, path: str) -> bool:
    """An exact route owns its name; a subtree also owns its descendants."""
    return path == root or (scope == "subtree" and path.startswith(root + "/"))


def policy_effective(outcome: dict[str, Any]) -> bool:
    return outcome["result"] == 1 or (outcome["operation"] == "evict" and outcome["result"] == 7)
# Bounds on what writer provenance reads inside a container root.
PROVENANCE_FILE_BYTES = 1 << 20
PROVENANCE_DPKG_LISTS = 4096
MAX_EVIDENCE_RECORDS = 65536 + 256
MAX_EVIDENCE_PAGES = MAX_EVIDENCE_RECORDS // SUMMARY_PAGE_SIZE + 1
MAX_EVIDENCE_EXCEPTIONS = 1024
CAP_RECOVERY_DESCRIPTOR = 1 << 4
CAP_INTERVAL_BOUNDARY = 1 << 5
CAP_EXCEPTIONS = 1 << 6
CAP_MANIFEST_REGISTRY = 1 << 7
# K1 (kernel 0008, OVL_AGENTFS_CAP_EVICT): the policy commit takes EVICT and
# POLICY_RECOVER settles an unresolved one. Without it the controller frees no
# route and replaces none, so an older kernel never sees op 5.
CAP_EVICT = 1 << 8
# K2 (kernel 0009, OVL_AGENTFS_CAP_ALIAS_GROUPS): the commit moves all names of a
# multi-name object together, only when one batch holds every one of them.
CAP_ALIAS_GROUPS = 1 << 9
MAX_ALIAS_GROUP = 16
# D40 III (kernel 0012, OVL_AGENTFS_CAP_ALIAS_GROUP_IDS): the names of an object
# admitted whole stay one alias group in the rule table, so a producer links
# them to each other again without EXDEV; a multi-name object is admitted only
# then. Kernel 0013 releases an admitted exact-file route that holds no object
# when a producer links an upper object at it: the record's routing state
# becomes RELEASED, and the controller admits the name again or evicts its
# rule before the next checkpoint, which the kernel refuses until then.
CAP_ALIAS_GROUP_IDS = 1 << 10
POLICY_RELEASED = 3
MAX_INCARNATIONS = 16
REQUIRED_EVIDENCE_CAPABILITIES = (
    15 | CAP_RECOVERY_DESCRIPTOR | CAP_INTERVAL_BOUNDARY | CAP_EXCEPTIONS |
    CAP_MANIFEST_REGISTRY
)
STATUS_RECOVERY_FENCED = 1 << 3
MAX_RECOVERY_DESCRIPTOR_BYTES = 64 * 1024
POLICY_STATS_FIELDS = ("session_id", "policy_epoch", "mutation_seq", "health_seq",
                       "nr_rules", "scope_active", "pending_entries", "recovery_required")


def _empty_telemetry() -> dict[str, int]:
    return {field: 0 for field in TELEMETRY_FIELDS}


def _load_telemetry(value: Any, *, required: bool) -> dict[str, int]:
    if value is None and not required:
        return _empty_telemetry()
    if not isinstance(value, dict) or set(value) != set(TELEMETRY_FIELDS):
        raise ValueError("dynamic controller telemetry is invalid")
    telemetry: dict[str, int] = {}
    for field in TELEMETRY_FIELDS:
        item = value[field]
        if type(item) is not int or item < 0 or item > U64_MAX:
            raise ValueError("dynamic controller telemetry is invalid")
        telemetry[field] = item
    return telemetry


def route_configuration(policy: str | None, limit: str | int | None) -> tuple[str, int]:
    """The replacement policy and route table size; unset means what ships."""
    policy = "m2" if policy in (None, "") else policy
    if policy not in REPLACEMENT_POLICIES:
        raise ValueError(f"unknown replacement policy: {policy}")
    try:
        routes = MAX_ROUTES if limit in (None, "") else int(limit)
    except (TypeError, ValueError) as error:
        raise ValueError(f"invalid route limit: {limit}") from error
    # The harness PIN takes one route; a table without another has no replacement to study.
    if not 2 <= routes <= MAX_ROUTES:
        raise ValueError(f"route limit out of range: {limit}")
    return policy, routes


def normalize_policy_mode(value: str | None) -> str:
    mode = "dynamic" if value is None else str(value).strip().lower()
    if mode not in {"persistent", "observe", "dynamic"}:
        raise ValueError("dynamic policy mode must be persistent, observe, or dynamic")
    return mode


def owner_name(value: Any, fallback: str = "upper") -> str:
    if isinstance(value, str):
        if value not in {"upper", "sidecar"}:
            raise ValueError("invalid physical owner")
        return value
    return {1: "upper", 2: "sidecar"}.get(int(value or 0), fallback)


@dataclass
class RootState:
    path: str
    scope: str = "subtree"
    root_id: int = 0
    summary_seq: int = 0
    flags: int = 0
    physical_owner: str = "upper"
    desired_owner: str = "upper"
    incarnation: int = 0
    birth_scope: int = 0
    writer_policy_version: int = 0
    last_producer_seq: int = 0
    last_producer_scope: int = 0
    health_seq: int = 0
    presence: int = 0
    first_foreign_seq: int = 0
    first_foreign_reason: int = 0
    first_foreign_writer: dict[str, int] = field(default_factory=dict)
    policy_dirty: bool = False
    content_dirty: bool = False
    tainted: bool = False
    generation: int = 0
    # Route replacement: the EWMAs of the allocated bytes saves rewrite under
    # this committed ADD route and of their absolute deviation from it, and a
    # pending eviction ("dead" or "replaced").
    route_ewma: float = 0.0
    route_dev: float = 0.0
    evict: str = ""
    # The fifo and lru policies' order: the number of the tool end that admitted
    # the route and of the last that a producer rewrote it (this one's counter
    # moves after its decisions). m2 and none leave them at 0.
    route_admitted_at: int = 0
    route_written_at: int = 0
    # The kernel released this committed ADD route (D40 III, POLICY_RELEASED):
    # the name is in upper until a commit admits it again or evicts the rule.
    released: bool = False
    # Negative evidence the controller holds on its own authority: the faults
    # it raised (identity mismatch, replayed retry PIN, incomplete export, a
    # PIN outcome or override), the decision a taint took for a routed name
    # and kernel negatives of an identity no current record answers for.
    # `flags` and `tainted` always include it, and no kernel record clears
    # it, not even a legal rebirth (consume_summaries).
    controller_flags: int = 0
    controller_tainted: bool = False

    @classmethod
    def from_json(cls, value: dict[str, Any]) -> "RootState":
        if any(key in value for key in ("contract", "trusted_roots", "trusted_files")):
            raise ValueError("legacy authority fields are forbidden")
        if "scope" not in value:
            raise ValueError("dynamic controller root scope is missing")
        state = cls(**{
            key: value[key]
            for key in cls.__dataclass_fields__
            if key in value
        })
        if state.scope not in {"file", "subtree"}:
            raise ValueError("dynamic controller root scope is invalid")
        if "controller_tainted" not in value:
            # A state saved before the controller kept its own negative
            # evidence apart cannot tell it from the kernel's: all of it stays.
            state.controller_flags = state.flags & EVIDENCE_REJECT
            state.controller_tainted = state.tainted
        return state

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

    def hold_taint(self, flags: int = 0) -> None:
        """Taint the root on the controller's own authority (sticky)."""
        self.controller_flags |= flags
        self.controller_tainted = True
        self.flags |= flags
        self.tainted = True


@dataclass(frozen=True)
class ExceptionState:
    exception_id: int
    aggregate_root_id: int
    mutation_seq: int
    writer_policy_version: int
    health_seq: int
    path: str
    scope: str = "file"
    flags: int = 1
    reason: int = 0
    foreign_writer: dict[str, int] = field(default_factory=dict)

    @classmethod
    def from_json(cls, value: dict[str, Any]) -> "ExceptionState":
        if not isinstance(value, dict):
            raise ValueError("dynamic controller exception is invalid")
        try:
            exception_id = int(value.get("exception_id", 0))
            aggregate_root_id = int(value.get("aggregate_root_id", 0))
            mutation_seq = int(value.get("mutation_seq", 0))
            writer_policy_version = int(value.get("writer_policy_version", 0))
            health_seq = int(value.get("health_seq", 0))
            flags = int(value.get("flags", 0))
            reason = int(value.get("reason", 0))
        except (TypeError, ValueError) as exc:
            raise ValueError("dynamic controller exception is invalid") from exc
        path = validate_root(str(value.get("path", "")))
        raw_scope = value.get("scope", "file")
        scope = {1: "file", 2: "subtree"}.get(raw_scope, raw_scope)
        foreign_writer = value.get("foreign_writer", {})
        if (exception_id <= 0 or aggregate_root_id <= 0 or mutation_seq <= 0 or
                writer_policy_version < 0 or health_seq < 0 or
                scope != "file" or flags != 1 or reason < 0 or
                not isinstance(foreign_writer, dict)):
            raise ValueError("dynamic controller exception is invalid")
        normalized_writer: dict[str, int] = {}
        for key in ("dev_major", "dev_minor", "inode"):
            item = foreign_writer.get(key, 0)
            if type(item) is not int or item < 0 or item > U64_MAX:
                raise ValueError("dynamic controller exception writer is invalid")
            normalized_writer[key] = item
        return cls(
            exception_id=exception_id,
            aggregate_root_id=aggregate_root_id,
            mutation_seq=mutation_seq,
            writer_policy_version=writer_policy_version,
            health_seq=health_seq,
            path=path,
            scope=scope,
            flags=flags,
            reason=reason,
            foreign_writer=normalized_writer,
        )

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


MAKE_OPTIONAL_WRITERS = (
    "gcc", "g++", "cc", "c++", "clang", "clang++",
    "as", "ld", "ld.bfd", "ld.gold", "ar", "ranlib", "strip", "objcopy",
)

CARGO_OPTIONAL_WRITERS = (
    "cc", "gcc", "clang", "ld", "ld.bfd", "ld.gold", "ld.lld", "lld",
    "ar", "ranlib", "strip", "objcopy",
)


def validate_root(path: str) -> str:
    if not path or path.startswith("/") or any(ord(ch) < 0x20 for ch in path):
        raise ValueError("root must be a non-empty relative path")
    parts = path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError("root must not contain '.', '..', or empty components")
    return path


def _mount_relative_output(path: str, workspace_root: str, mount: str) -> str:
    """Map a workspace-relative output to the OverlayFS mount namespace."""
    path = validate_root(path)
    if not os.path.isabs(workspace_root) or not os.path.isabs(mount):
        raise ValueError("workspace root and mount must be absolute")
    normalized_mount = os.path.normpath(mount)
    normalized_workspace = os.path.normpath(workspace_root)
    try:
        prefix = os.path.relpath(normalized_workspace, normalized_mount)
    except ValueError as exc:
        raise ValueError("workspace root is outside overlay mount") from exc
    if prefix == os.pardir or prefix.startswith(os.pardir + os.sep):
        raise ValueError("workspace root is outside overlay mount")
    if prefix == os.curdir:
        return path
    return validate_root(f"{prefix.replace(os.sep, '/')}/{path}")


def _mutation_metadata(params: dict[str, Any]) -> dict[str, str]:
    metadata: dict[str, str] = {}
    for key in ("path", "workdir", "cwd"):
        value = params.get(key)
        if isinstance(value, str) and len(value) <= MAX_MUTATION_METADATA_LENGTH:
            metadata[key] = value
    return metadata


def _load_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def _docker_get(path: str, timeout: float = 2) -> bytes:
    """GET from the local Docker Engine API over its unix socket."""
    host = os.environ.get("DOCKER_HOST", "unix:///var/run/docker.sock")
    if not host.startswith("unix://"):
        raise RuntimeError("Docker Engine API requires a local unix socket")
    connection = http.client.HTTPConnection("localhost", timeout=timeout)
    connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        connection.sock.settimeout(timeout)
        connection.sock.connect(host[len("unix://"):])
        connection.request("GET", path)
        response = connection.getresponse()
        body = response.read()
    except http.client.HTTPException as exc:
        raise RuntimeError(f"Docker Engine API {path}: {exc}") from exc
    finally:
        connection.close()
    if response.status != 200:
        raise RuntimeError(f"Docker Engine API {path}: HTTP {response.status}")
    return body


# Per-thread cost of one service operation: wall time, thread CPU time,
# fsyncs and calls of each leaf step. Diagnostic only; never an authority.
_COSTS = threading.local()


def _cost_steps() -> dict[str, list[int]]:
    if not hasattr(_COSTS, "steps"):
        _COSTS.steps, _COSTS.fsyncs = {}, 0
    return _COSTS.steps


@contextmanager
def _cost(name: str):
    steps = _cost_steps()
    wall, cpu, syncs = time.perf_counter_ns(), time.thread_time_ns(), _COSTS.fsyncs
    try:
        yield
    finally:
        totals = steps.setdefault(name, [0, 0, 0, 0])
        totals[0] += time.perf_counter_ns() - wall
        totals[1] += time.thread_time_ns() - cpu
        totals[2] += _COSTS.fsyncs - syncs
        totals[3] += 1


def _costed(name: str):
    def decorate(function):
        @functools.wraps(function)
        def costed(*args, **kwargs):
            with _cost(name):
                return function(*args, **kwargs)
        return costed
    return decorate


def _fsync(fd: int) -> None:
    _cost_steps()
    os.fsync(fd)
    _COSTS.fsyncs += 1


def _take_costs() -> dict[str, Any]:
    """Return and reset the calling thread's step costs."""
    steps = _cost_steps()
    result = {"fsyncs": _COSTS.fsyncs, "steps": {
        name: {"wall_ns": wall, "cpu_ns": cpu, "fsyncs": syncs, "calls": calls}
        for name, (wall, cpu, syncs, calls) in steps.items()}}
    _COSTS.steps, _COSTS.fsyncs = {}, 0
    return result


class Controller:
    def __init__(
        self,
        state_dir: str | os.PathLike[str],
        *,
        mode: str | None = None,
        proc_root: Path = Path("/proc"),
        cgroup_root: Path = Path("/sys/fs/cgroup"),
        scope_control_root: Path | None = None,
        resident: bool = False,
    ):
        self.resident = resident
        # Attach publication must finish before the final scope observation is
        # consumed. A preflight rejection never publishes a PID handshake.
        self._attach_workers: dict[str, tuple[threading.Thread, threading.Event]] = {}
        self._attach_workers_lock = threading.Lock()
        # Raw monotonic stamps of each bash call's process boundary.
        # In memory only: they add no write to the tool's path.
        self._scope_boundary: dict[str, dict[str, Any]] = {}
        # Tentative per-call observations are never checkpoint acknowledgements.
        self._prefetched: dict[str, dict[str, Any]] = {}
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.mode = normalize_policy_mode(
            os.environ.get("AGENTFS_DYNAMIC_POLICY_MODE")
            if mode is None else mode
        )
        self.replacement_policy, self.route_limit = route_configuration(
            os.environ.get("AGENTFS_REPLACEMENT_POLICY"), os.environ.get("AGENTFS_ROUTE_LIMIT"))
        self.proc_root = Path(proc_root)
        self.cgroup_root = Path(cgroup_root)
        configured_control = os.environ.get("AGENTFS_SCOPE_CONTROL_HOST", "").strip()
        self.scope_control_root = (
            Path(scope_control_root) if scope_control_root is not None else
            (Path(configured_control) if configured_control else None)
        )
        self.state_file = self.state_dir / "controller.json"
        # Last snapshot written by this process, and whether its rename still
        # awaits the containing directory fsync (see _save).
        self._written_state: str | None = None
        self._state_rename_pending = False
        self.journal_file = self.state_dir / "controller.journal"
        self._journal_unsynced = False
        saved = _load_json(self.state_file, {})
        state_exists = self.state_file.exists()
        if state_exists:
            if (not isinstance(saved, dict) or
                    type(saved.get("v")) is not int or
                    saved["v"] != CONTROLLER_STATE_VERSION):
                raise ValueError("unsupported dynamic controller state version")
            if saved.get("mode") != self.mode:
                raise ValueError("dynamic controller mode does not match saved state")
        self.cursor = int(saved.get("cursor", 0))
        self.confirmed_cursor = int(saved.get("confirmed_cursor", 0))
        self.epoch = int(saved.get("epoch", 0))
        self.session_id = int(saved.get("session_id", 0))
        self.recovery_required = bool(saved.get("recovery_required", False))
        pending_restore = int(saved.get("pending_restore_generation", 0) or 0)
        self.pending_restore_generation = pending_restore or None
        self.telemetry = _load_telemetry(
            saved.get("telemetry"), required=state_exists
        )
        self.observation_epoch = int(saved.get("observation_epoch", 0))
        self.health_seq = int(saved.get("health_seq", 0))
        self.admission_disabled = bool(saved.get("admission_disabled", False))
        self.controller_admission_loss = bool(saved.get("controller_admission_loss", False))
        self.writer_policy_version = int(saved.get("writer_policy_version", 0))
        self.next_scope_id = int(saved.get("next_scope_id", 0))
        # An ID the last durable ACK snapshot, or the owner's startup snapshot,
        # reserved for the next scope; in memory only, so a restarted owner
        # allocates past it.
        self._reserved_scope_id: int | None = None
        self.sealed_scope = saved.get("sealed_scope")
        self.pending_boundary_generation = saved.get("pending_boundary_generation")
        self.discovery = saved.get("discovery", {})
        self._manifest_cache = None  # Never reuse inode authority after owner restart.
        self._export_pages: dict[tuple, dict[str, Any]] = {}
        self._registered_manifest = saved.get("registered_manifest")
        self.incarnations = {
            key: {**value, "validated": False}
            for key, value in saved.get("incarnations", {}).items()
            if isinstance(key, str) and isinstance(value, dict)
        }
        self._evidence_enabled = False
        # Set from the kernel's capabilities by ensure_evidence (CAP_EVICT,
        # CAP_ALIAS_GROUPS).
        self._evict_supported = False
        self._alias_groups_supported = False
        self._alias_group_ids_supported = False
        # One lstat per path within a _stat_scope (a tool end's allocation, or
        # one pending_delta), and the committed routes' units once per scope.
        self._stat_cache: dict[str, os.stat_result | None] | None = None
        self._route_units_memo: list[list[RootState]] | None = None
        self._owner_restarted = state_exists
        self._mount = os.environ.get("AGENTFS_MNT", "/mnt/overlay")
        self.recovery_descriptor_generation = saved.get("recovery_descriptor_generation")
        self.live_kernel_recovery_descriptor = saved.get("live_kernel_recovery_descriptor")
        self.restored_mutation_baseline = saved.get("restored_mutation_baseline")
        self._summary_complete = True
        self._saved_journal_seq = int(saved.get("journal_seq", 0))
        self.journal_seq = self._saved_journal_seq
        self._restore_reset_after_state = False
        self._routing_recovery_after_state = False
        self._incarnation_revocation_after_state = False
        self._replayed_retry_pins: set[str] = set()
        self._replayed_policy_outcome_ids: list[str] = []
        self._journaled_requests: set[str] = set()
        self._policy_intents: dict[str, dict[str, Any]] = {}
        self._policy_outcomes: dict[str, dict[str, Any]] = {}
        self._committed_routes: dict[str, dict[str, Any]] = {}
        self.exceptions = self._normalize_exception_snapshot(
            saved.get("exceptions", [])
        )
        self._recovery_complete = True
        self._replay_journal()
        self.roots = {
            path: RootState.from_json(value)
            for path, value in saved.get("roots", {}).items()
        }
        if self._restore_reset_after_state:
            # A restore reset was journaled after the last durable state
            # snapshot.  The snapshot's root map may therefore describe the
            # pre-restore session and must not authorize post-rewind policy.
            self.roots.clear()
        if self._routing_recovery_after_state:
            self.roots = self._roots_for_recovered_routes(
                self._committed_routes, self._replayed_retry_pins
            )
            self.observation_epoch = 0
            self.health_seq = 0
            self.sealed_scope = None
            self._registered_manifest = None
            self.live_kernel_recovery_descriptor = None
            if self.recovery_descriptor_generation and self.recovery_descriptor_generation > 0:
                manifest = self._generation_recovery_manifest(self.recovery_descriptor_generation)
                self.controller_admission_loss = manifest["controller_admission_loss"]
        if self._incarnation_revocation_after_state:
            self._invalidate_admission()
        self._apply_policy_outcomes(
            self._policy_outcomes[request_id]
            for request_id in self._replayed_policy_outcome_ids
            if request_id in self._policy_outcomes
        )
        self._drop_covered_exceptions()
        # A reconciled rename may prove that a required PIN never left the
        # sidecar.  Applying the prior committed ADD route above must not erase
        # that sticky retry requirement when rebuilding from the journal.
        for path in self._replayed_retry_pins:
            state = self.roots.get(path) or RootState(
                path=path, physical_owner="sidecar", desired_owner="sidecar"
            )
            state.desired_owner = "upper"
            state.policy_dirty = True
            state.hold_taint(SUMMARY_AMBIGUOUS | SUMMARY_TAINTED)
            self.roots[path] = state
        if self._owner_restarted or self._routing_recovery_after_state:
            self.admission_disabled = True
            for state in self.roots.values():
                if state.physical_owner != "sidecar" and state.desired_owner == "sidecar":
                    state.desired_owner = "upper"
                    state.policy_dirty = False
        self._validate_mode_state()

    @staticmethod
    def take_costs() -> dict[str, Any]:
        return _take_costs()

    def _validate_mode_state(self) -> None:
        if self.mode == "dynamic":
            return
        has_sidecar_authority = (
            bool(self._policy_intents) or
            bool(self._policy_outcomes) or
            bool(self._committed_routes) or
            bool(self.exceptions) or
            bool(self._replayed_retry_pins) or
            any(
                state.physical_owner == "sidecar" or
                state.desired_owner == "sidecar"
                for state in self.roots.values()
            )
        )
        if has_sidecar_authority:
            raise ValueError(
                "non-dynamic controller state contains sidecar authority"
            )

    def _replay_journal(self) -> None:
        """Recover monotonic protocol progress from a complete journal line.

        The state file remains the authoritative root map.  Journal replay is
        deliberately limited to monotonic epoch/cursor values and request
        identities, so a torn final line cannot invent a route or resurrect
        an old root after restore.
        """
        try:
            with self.journal_file.open("r+b") as journal:
                data = journal.read()
                complete_end = data.rfind(b"\n") + 1
                if complete_end != len(data):
                    # LF commits a frame. Discard an interrupted append before
                    # any later record can be concatenated with its suffix.
                    journal.truncate(complete_end)
                    journal.flush()
                    _fsync(journal.fileno())
        except FileNotFoundError:
            return
        lines = data[:complete_end].split(b"\n")[:-1]
        for line_number, line in enumerate(lines, 1):
            try:
                event = json.loads(line.decode("utf-8"))
            except (TypeError, ValueError):
                # A malformed complete frame is corruption, not a torn tail.
                # Keep its bytes and recover usable records without granting
                # a complete recovery manifest.
                self._recovery_complete = False
                continue
            if not isinstance(event, dict):
                self._recovery_complete = False
                continue
            if (type(event.get("v")) is not int or
                    event["v"] != CONTROLLER_JOURNAL_VERSION):
                self._recovery_complete = False
                continue
            try:
                event_seq = int(event.get("seq", line_number) or line_number)
            except (TypeError, ValueError):
                # A torn/hand-edited sequence is not safe to order relative
                # to the state snapshot, so quarantine that record too.
                self._recovery_complete = False
                continue
            self.journal_seq = max(self.journal_seq, event_seq)
            event_name = event.get("event")
            if event_name == "boundary-pending":
                if event_seq > self._saved_journal_seq:
                    self.pending_boundary_generation = int(event["generation"])
            elif event_name == "scope-ack":
                if (event_seq > self._saved_journal_seq and self.sealed_scope and
                        event.get("scope_id") == self.sealed_scope.get("scope_id") and
                        event.get("writer_policy_version") == self.sealed_scope.get("writer_policy_version")):
                    self.sealed_scope = None
            elif event_name == "policy-commit":
                self.epoch = max(self.epoch, int(event.get("epoch", 0)))
            elif event_name == "checkpoint-ack":
                self.epoch = max(self.epoch, int(event.get("epoch", 0)))
                cursor = int(event.get("summary_cursor", 0) or 0)
                self.cursor = max(self.cursor, cursor)
                self.confirmed_cursor = max(self.confirmed_cursor, cursor)
                self._journaled_requests.update(
                    str(item) for item in event.get("request_ids", []) if item
                )
            elif event_name == "policy-intent":
                try:
                    cursor = int(event.get("cursor", 0) or 0)
                except (TypeError, ValueError):
                    self._recovery_complete = False
                    continue
                delta = event.get("delta", [])
                if cursor < 0 or not isinstance(delta, list):
                    self._recovery_complete = False
                    continue
                self.cursor = max(self.cursor, cursor)
                for item in delta:
                    if not isinstance(item, dict):
                        self._recovery_complete = False
                        continue
                    try:
                        self._remember_policy_intent(item)
                    except ValueError:
                        self._recovery_complete = False
            elif event_name == "policy-outcome":
                try:
                    epoch = int(event.get("epoch", 0))
                except (TypeError, ValueError):
                    self._recovery_complete = False
                    continue
                if epoch < 0:
                    self._recovery_complete = False
                    continue
                outcomes = event.get("outcomes", [])
                if not isinstance(outcomes, list):
                    self._recovery_complete = False
                    continue
                for outcome in outcomes:
                    try:
                        if epoch == 0 and outcome.get("result") != 2:
                            raise ValueError("epoch zero cannot contain accepted routes")
                        normalized = self._remember_policy_outcome(outcome)
                        # A refused EVICT also changes the root state: its
                        # eviction is no longer pending.
                        if (event_seq > self._saved_journal_seq and
                                (normalized["result"] == 1 or normalized["operation"] == "evict")):
                            self._replayed_policy_outcome_ids.append(
                                normalized["request_id"]
                            )
                    except (TypeError, ValueError):
                        self._recovery_complete = False
                self.epoch = max(self.epoch, epoch)
            elif event_name == "exception-snapshot":
                if event_seq <= self._saved_journal_seq:
                    continue
                try:
                    if (int(event.get("session_id", 0)) != self.session_id or
                            int(event.get("observation_epoch", 0)) !=
                            self.observation_epoch):
                        raise ValueError("stale exception snapshot")
                    self.exceptions = self._normalize_exception_snapshot(
                        event.get("exceptions", [])
                    )
                except (TypeError, ValueError):
                    self._recovery_complete = False
            elif event_name == "incarnation-revoked":
                session_id = event.get("session_id")
                incarnation = self.incarnations.get(session_id)
                if not isinstance(session_id, str) or incarnation is None:
                    self._recovery_complete = False
                    continue
                if event_seq > self._saved_journal_seq:
                    incarnation["revoked"] = True
                    incarnation["validated"] = False
                    self._incarnation_revocation_after_state = True
            elif event_name == "restore-reset":
                self.restored_mutation_baseline = None
                # Restore starts a fresh observation incarnation.  Do not
                # let pre-reset policy commits leak into the new epoch
                # namespace; the first post-restore update intentionally
                # omits an epoch precondition until the kernel replies.
                self.epoch = int(event.get("epoch", 0) or 0)
                self.cursor = 0
                self.confirmed_cursor = 0
                self._journaled_requests.clear()
                self._policy_intents.clear()
                self._policy_outcomes.clear()
                self._committed_routes.clear()
                self._replayed_policy_outcome_ids.clear()
                self._replayed_retry_pins.clear()
                self.exceptions.clear()
                self._routing_recovery_after_state = False
                self.pending_restore_generation = None
                if event_seq > self._saved_journal_seq:
                    self.pending_boundary_generation = None
                    self.telemetry = _empty_telemetry()
                    self._restore_reset_after_state = True
                    self.recovery_descriptor_generation = -1
                    self.live_kernel_recovery_descriptor = None
            elif event_name == "restore-begin":
                self.restored_mutation_baseline = None
                try:
                    generation = int(event.get("generation", 0))
                    if generation <= 0:
                        raise ValueError
                except (TypeError, ValueError):
                    self._recovery_complete = False
                    continue
                self.pending_restore_generation = generation
                self.recovery_required = True
            elif event_name == "routing-recovery":
                self.restored_mutation_baseline = None
                try:
                    session_id = int(event.get("session_id", 0))
                    epoch = int(event.get("epoch", -1))
                    raw_routes = event.get("committed_routes", [])
                    raw_retry_pins = event.get("retry_pins", [])
                    if (session_id <= 0 or epoch < 0 or
                            not isinstance(raw_routes, list) or
                            not isinstance(raw_retry_pins, list)):
                        raise ValueError("invalid routing recovery record")
                    routes = {
                        route["path"]: route
                        for route in (
                            self._normalize_committed_route(item)
                            for item in raw_routes
                        )
                    }
                    if len(routes) != len(raw_routes):
                        raise ValueError("duplicate recovered route")
                    retry_pins = {validate_root(str(path)) for path in raw_retry_pins}
                    if len(retry_pins) != len(raw_retry_pins):
                        raise ValueError("duplicate recovered pin")
                except (TypeError, ValueError):
                    self._recovery_complete = False
                    continue
                self.session_id = session_id
                self.epoch = epoch
                self.cursor = 0
                self.confirmed_cursor = 0
                self.recovery_required = False
                self._journaled_requests.clear()
                self._policy_intents.clear()
                self._policy_outcomes.clear()
                self._committed_routes = routes
                self._replayed_policy_outcome_ids.clear()
                self._replayed_retry_pins = retry_pins
                self.exceptions.clear()
                self.pending_restore_generation = None
                self._restore_reset_after_state = False
                if event_seq > self._saved_journal_seq:
                    self.pending_boundary_generation = None
                    self._routing_recovery_after_state = True
                    self.recovery_descriptor_generation = event.get("generation") or -1
            elif event_name == "generation-recovery-baseline":
                receipt = {key: event.get(key) for key in
                           ("generation", "session_id", "observation_epoch", "mutation_seq")}
                if not self._valid_restored_baseline(receipt):
                    self._recovery_complete = False
                    continue
                self.restored_mutation_baseline = receipt

    @staticmethod
    def _normalize_exception_snapshot(value: Any) -> dict[int, ExceptionState]:
        if not isinstance(value, list) or len(value) > MAX_EVIDENCE_EXCEPTIONS:
            raise ValueError("dynamic controller exception snapshot is invalid")
        exceptions: dict[int, ExceptionState] = {}
        paths: set[str] = set()
        for raw in value:
            exception = ExceptionState.from_json(raw)
            if exception.exception_id in exceptions or exception.path in paths:
                raise ValueError("duplicate dynamic controller exception")
            exceptions[exception.exception_id] = exception
            paths.add(exception.path)
        return exceptions

    @staticmethod
    def _pin_covers(route: dict[str, Any], path: str) -> bool:
        return (
            route.get("operation") == "pin" and
            (route.get("path") == path or
             (route.get("scope") == "subtree" and
              path.startswith(str(route.get("path")) + "/")))
        )

    def _drop_covered_exceptions(self) -> None:
        self.exceptions = {
            number: exception
            for number, exception in self.exceptions.items()
            if not any(
                self._pin_covers(route, exception.path)
                for route in self._committed_routes.values()
            )
        }

    def consume_exceptions(self, values: Iterable[dict[str, Any]], *,
                           persist: bool = True) -> int:
        """Replace the live obligation mirror with one complete kernel export.

        The journal record precedes the state snapshot. A crash at either side
        of that write therefore retains the kernel-authoritative obligations;
        proposed PINs never remove them.
        """
        snapshot = self._normalize_exception_snapshot(list(values))
        snapshot = {
            number: exception for number, exception in snapshot.items()
            if not any(
                self._pin_covers(route, exception.path)
                for route in self._committed_routes.values()
            )
        }
        changed = snapshot != self.exceptions
        if changed:
            self._journal(
                "exception-snapshot",
                session_id=self.session_id,
                observation_epoch=self.observation_epoch,
                exceptions=[
                    snapshot[number].to_json() for number in sorted(snapshot)
                ],
            )
        self.exceptions = snapshot
        if persist:
            self._save()
        return int(changed)

    @staticmethod
    def _normalize_policy_intent(item: dict[str, Any]) -> dict[str, Any]:
        request_id = str(item.get("request_id", ""))
        operation = str(item.get("operation", ""))
        scope = str(item.get("scope", ""))
        path = validate_root(str(item.get("path", "")))
        if not request_id:
            raise ValueError("policy intent requires a request ID")
        if operation not in {"add", "pin", "remove", "evict"}:
            raise ValueError("policy intent has an invalid operation")
        if scope not in {"file", "subtree"}:
            raise ValueError("policy intent has an invalid scope")
        try:
            expected_summary_seq = int(item.get("expected_summary_seq", 0))
            expected_root_id = int(item.get("expected_root_id", 0))
        except (TypeError, ValueError) as exc:
            raise ValueError("policy intent has an invalid identity") from exc
        if expected_summary_seq < 0 or expected_root_id < 0:
            raise ValueError("policy intent identities must be non-negative")
        result = {
            "request_id": request_id,
            "operation": operation,
            "scope": scope,
            "path": path,
            "expected_summary_seq": expected_summary_seq,
            "expected_root_id": expected_root_id,
        }
        if "from_owner" in item:
            if operation != "pin" or item["from_owner"] not in {"upper", "sidecar"}:
                raise ValueError("invalid PIN source owner")
            result["from_owner"] = item["from_owner"]
        return result

    def _remember_policy_intent(self, item: dict[str, Any]) -> dict[str, Any]:
        intent = self._normalize_policy_intent(item)
        request_id = intent["request_id"]
        prior = self._policy_intents.get(request_id)
        if prior is not None and prior != intent:
            raise ValueError("request ID reused with a different policy intent")
        self._policy_intents[request_id] = intent
        self._journaled_requests.add(request_id)
        return intent

    def _normalize_policy_outcome(self, item: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(item, dict):
            raise TypeError("policy outcome must be an object")
        request_id = str(item.get("request_id", ""))
        intent = self._policy_intents.get(request_id)
        if intent is None:
            raise ValueError("policy outcome has no matching durable intent")
        try:
            result = int(item.get("result", 0))
        except (TypeError, ValueError) as exc:
            raise ValueError("policy outcome has an invalid result") from exc
        if result not in POLICY_RESULTS[intent["operation"]]:
            raise ValueError("policy outcome result is not one its operation returns")
        for field in ("operation", "scope", "path"):
            if field in item and str(item[field]) != intent[field]:
                raise ValueError("policy outcome does not match its intent")
        owner = "sidecar" if intent["operation"] == "add" else "upper"
        outcome = {
            **intent,
            "result": result,
            "owner": owner,
        }
        prior = self._policy_outcomes.get(request_id)
        if prior is not None and policy_effective(prior) and prior != outcome:
            raise ValueError("accepted policy outcome cannot be replaced")
        return outcome

    def _remember_policy_outcome(self, item: dict[str, Any]) -> dict[str, Any]:
        outcome = self._normalize_policy_outcome(item)
        request_id = outcome["request_id"]
        intent = self._policy_intents[request_id]
        self._policy_outcomes[request_id] = outcome
        if intent["operation"] == "evict":
            # An effective EVICT moved the route's objects back to upper (or,
            # for a dead route, found nothing or masked a persistent name)
            # and removed the rule: the route no longer exists.
            route = self._committed_routes.get(intent["path"])
            if policy_effective(outcome) and route is not None and route["operation"] == "add":
                del self._committed_routes[intent["path"]]
            return outcome
        if outcome["result"] == 1:
            if intent["operation"] == "add" and any(
                route["operation"] == "pin" and
                (route["path"] == intent["path"] or
                 (route["scope"] == "subtree" and
                  intent["path"].startswith(route["path"] + "/")))
                for route in self._committed_routes.values()
            ):
                return outcome
            self._committed_routes[intent["path"]] = {
                "operation": intent["operation"],
                "owner": outcome["owner"],
                "path": intent["path"],
                "request_id": request_id,
                "scope": intent["scope"],
            }
            if intent["operation"] == "pin":
                self._replayed_retry_pins = {
                    path for path in self._replayed_retry_pins
                    if path != intent["path"] and not (
                        intent["scope"] == "subtree" and
                        path.startswith(intent["path"] + "/"))
                }
                self._drop_covered_exceptions()
        return outcome

    def _apply_policy_outcomes(self, outcomes: Iterable[dict[str, Any]]) -> None:
        for outcome in outcomes:
            if outcome["operation"] == "evict":
                self._apply_eviction_outcome(outcome)
                continue
            if outcome["result"] != 1:
                intent = self._policy_intents[outcome["request_id"]]
                state = self.roots.get(intent["path"])
                if (intent["operation"] == "add" and state is not None and
                        state.physical_owner == "upper"):
                    state.desired_owner = "upper"
                    state.policy_dirty = False
                continue
            intent = self._policy_intents[outcome["request_id"]]
            path = intent["path"]
            state = self.roots.get(path)
            if state is None:
                state = RootState(
                    path=path,
                    scope=intent["scope"],
                    root_id=intent["expected_root_id"],
                    summary_seq=intent["expected_summary_seq"],
                )
                self.roots[path] = state
            elif state.scope != intent["scope"]:
                raise ValueError("policy outcome scope disagrees with root state")
            for candidate in self.roots.values():
                if not route_covers(path, intent["scope"], candidate.path):
                    continue
                if outcome["owner"] == "sidecar" and (
                    any(route["operation"] == "pin" and
                        route_covers(route["path"], route["scope"], candidate.path)
                        for route in self._committed_routes.values()) or
                    any(pin.desired_owner == "upper" and
                        (pin.tainted or pin.policy_dirty) and
                        route_covers(pin.path, pin.scope, candidate.path)
                        for pin in self.roots.values())
                ):
                    continue
                if intent["operation"] == "pin":
                    candidate.hold_taint()
                candidate.physical_owner = outcome["owner"]
                candidate.desired_owner = outcome["owner"]
                candidate.policy_dirty = False
                if candidate.path == path:
                    candidate.released = False

    def _apply_eviction_outcome(self, outcome: dict[str, Any]) -> None:
        """An effective EVICT leaves the name, and for a subtree everything
        under it, owned by upper; a refusal leaves the route in place. Either
        way the eviction is no longer pending, and a refused dead route is
        tried again at the next tool end."""
        intent = self._policy_intents[outcome["request_id"]]
        path = intent["path"]
        state = self.roots.get(path)
        if not policy_effective(outcome):
            if state is not None:
                state.evict = ""
            return
        for candidate in self.roots.values():
            if route_covers(path, intent["scope"], candidate.path):
                candidate.physical_owner = "upper"
                candidate.desired_owner = "upper"
                candidate.policy_dirty = False
                candidate.evict = ""
                candidate.released = False
                candidate.route_ewma = candidate.route_dev = 0.0

    def record_policy_outcome(self, epoch: int, result: dict[str, Any]) -> None:
        if not isinstance(result, dict) or epoch < 0:
            raise ValueError("policy outcome requires a nonnegative epoch and object")
        try:
            result_epoch = int(result.get("policy_epoch", epoch))
        except (TypeError, ValueError) as exc:
            raise ValueError("policy outcome has an invalid epoch") from exc
        if result_epoch != epoch:
            raise ValueError("policy outcome epoch mismatch")
        try:
            result_session = int(result.get("session_id", 0))
        except (TypeError, ValueError) as exc:
            raise ValueError("policy outcome has an invalid session") from exc
        if self.session_id and result_session != self.session_id:
            raise ValueError("policy outcome session mismatch")
        raw_outcomes = result.get("results")
        if not isinstance(raw_outcomes, list) or not raw_outcomes:
            raise ValueError("policy outcome requires per-root results")
        normalized: list[dict[str, Any]] = []
        seen: set[str] = set()
        for raw in raw_outcomes:
            if not isinstance(raw, dict):
                raise ValueError("policy outcome entry must be an object")
            if epoch == 0 and raw.get("result") != 2:
                raise ValueError("epoch zero cannot contain accepted routes")
            request_id = str(raw.get("request_id", ""))
            if not request_id or request_id in seen:
                raise ValueError("policy outcome request IDs must be unique")
            seen.add(request_id)
            intent = self._policy_intents.get(request_id)
            if intent is None:
                raise ValueError("policy outcome has no matching durable intent")
            candidate = {**intent, "result": raw.get("result", 0)}
            for field in ("operation", "path"):
                if field in raw:
                    candidate[field] = raw[field]
            normalized.append(self._normalize_policy_outcome(candidate))

        # Persist the authoritative per-root result before changing the state
        # snapshot.  If the following save is interrupted, journal replay can
        # still reconstruct the owner selected by the kernel.
        self._journal("policy-outcome", session_id=self.session_id,
                      epoch=epoch, outcomes=normalized)
        for outcome in normalized:
            self._remember_policy_outcome(outcome)
        self.epoch = max(self.epoch, epoch)
        self._apply_policy_outcomes(normalized)
        self._save()

    def recovery_manifest(self) -> dict[str, Any]:
        unresolved = [
            intent for request_id, intent in self._policy_intents.items()
            if request_id not in self._policy_outcomes
        ]
        return {
            "complete": self._recovery_complete and not self.recovery_required,
            "session_id": self.session_id,
            "epoch": self.epoch,
            "committed_routes": sorted(
                self._committed_routes.values(),
                key=lambda item: (item["path"], item["request_id"]),
            ),
            "unresolved_intents": sorted(
                unresolved,
                key=lambda item: (item["path"], item["request_id"]),
            ),
        }

    @staticmethod
    def _normalize_committed_route(value: Any) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise ValueError("committed route must be an object")
        operation = str(value.get("operation", ""))
        owner = str(value.get("owner", ""))
        scope = str(value.get("scope", ""))
        path = validate_root(str(value.get("path", "")))
        request_id = str(value.get("request_id", ""))
        if operation not in {"add", "pin", "remove"}:
            raise ValueError("committed route has an invalid operation")
        if owner not in {"upper", "sidecar"}:
            raise ValueError("committed route has an invalid owner")
        if ((operation == "add" and owner != "sidecar") or
                (operation != "add" and owner != "upper")):
            raise ValueError("committed route operation and owner disagree")
        if scope not in {"file", "subtree"}:
            raise ValueError("committed route has an invalid scope")
        if re.fullmatch(r"[0-9a-fA-F]{16}", request_id) is None:
            raise ValueError("committed route has an invalid request ID")
        return {
            "operation": operation,
            "owner": owner,
            "path": path,
            "request_id": request_id.lower(),
            "scope": scope,
        }

    @staticmethod
    def _roots_for_recovered_routes(
        routes: dict[str, dict[str, Any]], retry_pins: set[str]
    ) -> dict[str, RootState]:
        roots: dict[str, RootState] = {}
        for path, route in routes.items():
            owner = route["owner"]
            roots[path] = RootState(
                path=path,
                scope=route["scope"],
                physical_owner=owner,
                desired_owner=owner,
                flags=EVIDENCE_COMPLETE,
            )
        for path in retry_pins:
            state = roots.get(path) or RootState(
                path=path, physical_owner="sidecar", desired_owner="sidecar"
            )
            state.desired_owner = "upper"
            state.policy_dirty = True
            state.hold_taint(SUMMARY_AMBIGUOUS | SUMMARY_TAINTED)
            roots[path] = state
        for path, state in roots.items():
            if any(route["operation"] == "pin" and
                   (pin == path or (route["scope"] == "subtree" and path.startswith(pin + "/")))
                   for pin, route in routes.items()):
                state.physical_owner = state.desired_owner = "upper"
        return roots

    @staticmethod
    def _fsync_directory(path: Path) -> None:
        directory_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            _fsync(directory_fd)
        finally:
            os.close(directory_fd)

    def _write_generation_manifest(self, generation: int,
                                   payload: dict[str, Any]) -> None:
        if generation <= 0:
            raise ValueError("generation must be positive")
        self._sync_journal()
        directory = self.state_dir / "generations"
        directory_existed = directory.exists()
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not directory_existed:
            self._fsync_directory(self.state_dir)
        destination = directory / f"{generation}.json"
        serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        if destination.exists():
            try:
                current = json.dumps(
                    json.loads(destination.read_text(encoding="utf-8")),
                    sort_keys=True, separators=(",", ":"),
                )
            except (OSError, TypeError, ValueError) as exc:
                raise ValueError("generation manifest is corrupt") from exc
            if current != serialized:
                raise ValueError("generation already has different routing")
            # A prior attempt may have renamed successfully, then failed its
            # directory fsync. A retry still needs the durability barrier.
            self._fsync_directory(directory)
            return
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{generation}.", suffix=".tmp", dir=directory
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(serialized + "\n")
                stream.flush()
                _fsync(stream.fileno())
            os.replace(temporary, destination)
            self._fsync_directory(directory)
        finally:
            temporary.unlink(missing_ok=True)

    def _generation_recovery_manifest(self, generation: int) -> dict[str, Any]:
        if generation <= 0:
            raise ValueError("generation must be positive")
        path = self.state_dir / "generations" / f"{generation}.json"
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ValueError(f"generation manifest not found: {generation}") from exc
        except (OSError, TypeError, ValueError) as exc:
            raise ValueError(f"generation manifest is invalid: {generation}") from exc
        if not isinstance(value, dict):
            raise ValueError("generation manifest must be an object")
        try:
            version = int(value.get("v", 0))
            recorded_generation = int(value.get("generation", 0))
            session_id = int(value.get("session_id", 0))
            epoch = int(value.get("policy_epoch", -1))
            confirmed_cursor = int(value.get("confirmed_cursor", -1))
        except (TypeError, ValueError) as exc:
            raise ValueError("generation manifest metadata is invalid") from exc
        raw_routes = value.get("committed_routes")
        if (version != GENERATION_MANIFEST_VERSION or
                recorded_generation != generation or session_id <= 0 or
                epoch < 0 or confirmed_cursor < 0 or
                not isinstance(raw_routes, list)):
            raise ValueError("generation manifest metadata is invalid")
        routes = [self._normalize_committed_route(item) for item in raw_routes]
        if len({route["path"] for route in routes}) != len(routes):
            raise ValueError("generation manifest has duplicate routes")
        return {
            "complete": True,
            "session_id": session_id,
            "epoch": epoch,
            "committed_routes": sorted(
                routes, key=lambda item: (item["path"], item["request_id"])
            ),
            "unresolved_intents": [],
            "kernel_recovery_descriptor": value.get("kernel_recovery_descriptor"),
            "controller_admission_loss": bool(value.get("controller_admission_loss", False)),
        }

    def begin_restore(self, generation: int) -> dict[str, Any]:
        """Durably fence normal startup before persistent rewind begins."""
        manifest = self._generation_recovery_manifest(generation)
        if self.pending_restore_generation is not None:
            if self.pending_restore_generation != generation:
                raise ValueError("another generation restore is already pending")
            return manifest
        self._journal("restore-begin", generation=generation,
                      session_id=self.session_id, epoch=self.epoch)
        self.pending_restore_generation = generation
        self.restored_mutation_baseline = None
        self.recovery_required = True
        self._save()
        return manifest

    @_costed("policy_call")
    def _policy_status(self, mount: str) -> dict[str, int]:
        tool = os.environ.get("AGENTFS_POLICY_TOOL", "agentfs-policy")
        try:
            result = subprocess.run(
                [tool, "status", mount], check=False, capture_output=True,
                text=True, timeout=5,
            )
            if result.returncode != 0:
                raise RuntimeError("policy status failed")
            status = json.loads(result.stdout)
            if not isinstance(status, dict):
                raise ValueError
            normalized = {
                "session_id": int(status.get("session_id", 0)),
                "policy_epoch": int(status.get("policy_epoch", -1)),
                "nr_rules": int(status.get("nr_rules", -1)),
                "recovery_required": int(status.get("recovery_required", -1)),
            }
        except (OSError, TypeError, ValueError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError("policy status failed") from exc
        if (normalized["session_id"] <= 0 or
                normalized["policy_epoch"] < 0 or
                normalized["nr_rules"] < 0 or
                normalized["recovery_required"] not in {0, 1}):
            raise RuntimeError("policy status is invalid")
        return normalized

    def recover_mount(self, mount: str, generation: int | None = None) -> dict[str, Any]:
        """Install one bounded routing snapshot before the sandbox can run."""
        if generation is None:
            if self.pending_restore_generation is not None:
                raise RuntimeError(
                    f"restore of generation {self.pending_restore_generation} is pending"
                )
            if not self._recovery_complete:
                raise RuntimeError("controller journal is incomplete")
            manifest = self.recovery_manifest()
        else:
            if self.pending_restore_generation is None:
                raise RuntimeError("generation recovery requires a restore intent")
            if self.pending_restore_generation != generation:
                raise RuntimeError("recovery generation does not match pending restore")
            manifest = self._generation_recovery_manifest(generation)
        status = self._policy_status(mount)
        live_session = status["session_id"]
        routes = {
            route["path"]: self._normalize_committed_route(route)
            for route in manifest["committed_routes"]
        }
        unresolved = {
            intent["path"]: self._normalize_policy_intent(intent)
            for intent in manifest["unresolved_intents"]
        }
        if len(unresolved) != len(manifest["unresolved_intents"]):
            raise RuntimeError("recovery manifest has overlapping intents")

        expected_rules = sum(route["operation"] != "remove"
                             for route in routes.values())
        if generation is None:
            if not self.session_id and not routes and not unresolved:
                if (status["policy_epoch"] != 0 or status["nr_rules"] != 0 or
                        status["recovery_required"]):
                    raise RuntimeError("non-empty mount has no recovery manifest")
                self.session_id = live_session
                self.epoch = 0
                self.cursor = 0
                self.confirmed_cursor = 0
                self.recovery_required = False
                self._save()
                return {**status, "results": [], "recovered": False}
            if (live_session == self.session_id and
                    status["policy_epoch"] == self.epoch and
                    status["nr_rules"] == expected_rules and
                    not status["recovery_required"] and
                    not self.recovery_required and not unresolved):
                return {**status, "results": [], "recovered": False}

        self.recovery_required = True
        self._save()
        tool = os.environ.get("AGENTFS_POLICY_TOOL", "agentfs-policy")
        fd, manifest_name = tempfile.mkstemp(
            prefix="recovery-", suffix=".json", dir=self.state_dir
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                # The routing CLI accepts a bounded routing document. Kernel
                # descriptor bytes and controller negatives have separate consumers.
                routing_manifest = {key: manifest[key] for key in (
                    "session_id", "epoch", "committed_routes", "unresolved_intents")}
                json.dump(routing_manifest, stream, sort_keys=True)
                stream.write("\n")
            # Read once by the CLI below and unlinked after it; recovery never
            # reads it, so the page cache serves it and it is not fsynced.
            try:
                result = subprocess.run(
                    [tool, "recover", "--manifest", manifest_name,
                     "--session", str(live_session), "--mount", mount],
                    check=False, capture_output=True, text=True, timeout=30,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise RuntimeError("policy recovery failed") from exc
            if result.returncode != 0:
                stderr = getattr(result, "stderr", "") or ""
                raise RuntimeError(
                    "policy recovery failed" +
                    (f": {stderr.strip()}" if stderr else "")
                )
            try:
                response = json.loads(result.stdout)
                if not isinstance(response, dict):
                    raise ValueError
                response_session = int(response.get("session_id", 0))
                response_epoch = int(response.get("policy_epoch", -1))
                response_rules = int(response.get("nr_rules", -1))
                # Diagnostic receipt of the CLI's bounded EBUSY retry; never
                # an input to recovery. Missing or malformed values stay null.
                busy = {}
                for key in ("busy_retries", "busy_wait_ns"):
                    value = response.get(key)
                    busy[key] = value if type(value) is int and value >= 0 else None
                raw_results = response.get("results")
                if not isinstance(raw_results, list):
                    raise ValueError
            except (AttributeError, TypeError, ValueError) as exc:
                raise RuntimeError("policy recovery returned invalid JSON") from exc
        finally:
            Path(manifest_name).unlink(missing_ok=True)

        expected_paths = set(routes) | set(unresolved)
        results_by_path: dict[str, dict[str, str]] = {}
        for item in raw_results:
            if not isinstance(item, dict):
                raise RuntimeError("policy recovery returned an invalid result")
            path = str(item.get("path", ""))
            result_name = str(item.get("result", ""))
            physical_owner = str(item.get("physical_owner", ""))
            if (path not in expected_paths or path in results_by_path or
                    result_name not in {"installed", "source_present",
                                        "destination_present", "absent", "removed"} or
                    physical_owner not in {"none", "upper", "sidecar"}):
                raise RuntimeError("policy recovery returned an invalid result")
            results_by_path[path] = {
                "result": result_name, "physical_owner": physical_owner
            }
        if set(results_by_path) != expected_paths:
            raise RuntimeError("policy recovery result set is incomplete")
        if response_session != live_session or response_epoch != manifest["epoch"] + 1:
            raise RuntimeError("policy recovery returned stale session or epoch")

        retry_pins: set[str] = set()
        for path, intent in unresolved.items():
            result_name = results_by_path[path]["result"]
            physical_owner = results_by_path[path]["physical_owner"]
            if intent["operation"] == "evict":
                # K1 judges by where the objects are: back in upper, the EVICT
                # took effect and left no rule ("removed"); still in the
                # sidecar ("source_present") or nowhere (a dead route, whose
                # eviction moves nothing: "absent"), the committed route is
                # reinstalled and the next tool end decides again.
                if result_name == "removed" and physical_owner == "upper":
                    routes.pop(path, None)
                elif not (path in routes and routes[path]["operation"] == "add" and (
                        result_name == "source_present" and physical_owner == "sidecar" or
                        result_name == "absent" and physical_owner == "none")):
                    raise RuntimeError("policy recovery result contradicts intent")
                continue
            if result_name == "removed":
                raise RuntimeError("policy recovery result contradicts intent")
            source_owner = intent.get("from_owner", "upper" if intent["operation"] == "add" else "sidecar")
            destination_owner = "sidecar" if intent["operation"] == "add" else "upper"
            if result_name == "destination_present":
                if physical_owner != destination_owner:
                    raise RuntimeError("policy recovery destination owner disagrees")
                owner = destination_owner
                routes[path] = {
                    "operation": intent["operation"],
                    "owner": owner,
                    "path": path,
                    "request_id": intent["request_id"].lower(),
                    "scope": intent["scope"],
                }
            elif intent["operation"] == "pin" and result_name == "source_present":
                if physical_owner != source_owner:
                    raise RuntimeError("policy recovery source owner disagrees")
                retry_pins.add(path)
                routes.setdefault(path, {
                    "operation": "add",
                    "owner": "sidecar",
                    "path": path,
                    "request_id": intent["request_id"].lower(),
                    "scope": intent["scope"],
                })
            elif result_name == "source_present":
                if physical_owner != source_owner:
                    raise RuntimeError("policy recovery source owner disagrees")
            elif result_name == "absent":
                if physical_owner != "none":
                    raise RuntimeError("policy recovery absent owner disagrees")
                if intent["operation"] == "pin" and source_owner == "upper":
                    routes[path] = {
                        "operation": "pin", "owner": "upper", "path": path,
                        "request_id": intent["request_id"].lower(), "scope": intent["scope"],
                    }
            else:
                raise RuntimeError("policy recovery result contradicts intent")
        for path, route in list(routes.items()):
            if path in unresolved:
                continue
            result_name = results_by_path[path]["result"]
            physical_owner = results_by_path[path]["physical_owner"]
            if (result_name == "removed" and physical_owner == "upper" and
                    route["operation"] == "add" and route["scope"] == "file"):
                # D40 III: a released route whose settling commit never
                # came; the name stays in upper and the route is gone.
                routes.pop(path)
                continue
            expected_owner = "upper" if any(
                pin_route["operation"] == "pin" and
                (pin == path or (pin_route["scope"] == "subtree" and path.startswith(pin + "/")))
                for pin, pin_route in routes.items()
            ) else route["owner"]
            if result_name == "installed" and physical_owner != expected_owner:
                raise RuntimeError("policy recovery installed owner disagrees")
            if result_name == "absent" and physical_owner != "none":
                raise RuntimeError("policy recovery absent owner disagrees")
            if result_name not in {"installed", "absent"}:
                raise RuntimeError("policy recovery result contradicts route")
        final_rule_count = sum(route["operation"] != "remove"
                               for route in routes.values())
        if response_rules != final_rule_count:
            raise RuntimeError("policy recovery returned the wrong rule count")

        sorted_routes = sorted(
            routes.values(), key=lambda item: (item["path"], item["request_id"])
        )
        self._journal(
            "routing-recovery", session_id=live_session, epoch=response_epoch,
            generation=generation, committed_routes=sorted_routes,
            retry_pins=sorted(retry_pins), **busy,
        )
        self.session_id = live_session
        self.observation_epoch = 0
        self.health_seq = 0
        self.admission_disabled = True
        self.controller_admission_loss = bool(manifest.get("controller_admission_loss",
                                                          self.controller_admission_loss))
        self.recovery_descriptor_generation = generation or -1
        self.pending_boundary_generation = None
        self.live_kernel_recovery_descriptor = None
        self.sealed_scope = None
        self._manifest_cache = None
        self._registered_manifest = None
        self._evidence_enabled = False
        self.epoch = response_epoch
        self.cursor = 0
        self.confirmed_cursor = 0
        self.recovery_required = False
        self.pending_restore_generation = None
        self.restored_mutation_baseline = None
        self._journaled_requests.clear()
        self._policy_intents.clear()
        self._policy_outcomes.clear()
        self._committed_routes = routes
        self.roots = self._roots_for_recovered_routes(routes, retry_pins)
        self._routing_recovery_after_state = False
        self._restore_reset_after_state = False
        for marker in self.state_dir.glob("scope-*.json"):
            marker.unlink(missing_ok=True)
        imports = (generation is not None and
                   manifest.get("kernel_recovery_descriptor") is not None)
        # The fsynced routing-recovery record rebuilds this snapshot on replay.
        # When the selected generation is imported next, ensure_evidence ends
        # with the durable snapshot that also commits this rename.
        self._save(durable=not imports)
        if imports:
            # Routing recovery starts a new observation binding. CAPS must run
            # before importing the selected generation into that binding.
            try:
                self.ensure_evidence(mount)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                self.admission_disabled = True
                self._save()
        response["recovered"] = True
        return response

    @staticmethod
    def _container_path_parts(path: str) -> list[str]:
        if not path or not path.startswith("/") or "\x00" in path:
            raise ValueError("container path must be absolute")
        parts: list[str] = []
        for part in path.split("/"):
            if part in {"", "."}:
                continue
            if part == "..":
                if parts:
                    parts.pop()
                continue
            parts.append(part)
        return parts

    @classmethod
    def _resolve_container_executable(
        cls,
        container_root: Path,
        container_path: str,
        container_workspace: str,
        external_mounts: Iterable[str] = (),
    ) -> os.stat_result | None:
        resolved = cls._resolve_container_executable_path(
            container_root, container_path, container_workspace, external_mounts)
        return None if resolved is None else resolved[1]

    @classmethod
    def _resolve_container_executable_path(
        cls,
        container_root: Path,
        container_path: str,
        container_workspace: str,
        external_mounts: Iterable[str] = (),
    ) -> tuple[str, os.stat_result] | None:
        """Resolve a container path without following absolute links on the host.

        ``Path.resolve()`` is unsuitable here: an absolute symlink below
        ``/proc/<pid>/root`` would restart resolution at the controller's host
        root.  Resolve each link as a container path instead, bounded by the
        kernel's usual symlink traversal limit.
        """
        pending = cls._container_path_parts(container_path)
        resolved: list[str] = []
        link_count = 0
        while pending:
            part = pending.pop(0)
            if part in {"", "."}:
                continue
            if part == "..":
                if resolved:
                    resolved.pop()
                continue
            candidate = container_root.joinpath(*resolved, part)
            try:
                metadata = candidate.lstat()
            except (FileNotFoundError, NotADirectoryError):
                return None
            if not stat.S_ISLNK(metadata.st_mode):
                resolved.append(part)
                continue
            link_count += 1
            if link_count > 40:
                raise ValueError("too many executable symlinks")
            try:
                target = os.readlink(candidate)
            except OSError as exc:
                raise ValueError("cannot read executable symlink") from exc
            if "\x00" in target:
                raise ValueError("invalid executable symlink")
            target_parts = target.split("/")
            if target.startswith("/"):
                resolved = []
            pending = target_parts + pending

        final_path = "/" + "/".join(resolved)
        forbidden_roots = [container_workspace, *external_mounts]
        for forbidden in forbidden_roots:
            forbidden_path = "/" + "/".join(
                cls._container_path_parts(forbidden)
            )
            if (forbidden_path == "/" or final_path == forbidden_path or
                    final_path.startswith(forbidden_path + "/")):
                raise ValueError(
                    "external-mount executables cannot be trusted writers"
                )
        # A reviewed driver name must not become an interpreter identity via
        # a symlink (for example gcc -> python3). Actual scripts execute under
        # their unregistered interpreter and therefore remain foreign too.
        if re.fullmatch(r"(?:node(?:js)?|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|java|"
                        r"sh|bash|dash|zsh|ksh|fish|busybox)", os.path.basename(final_path)):
            return None
        target = container_root.joinpath(*resolved)
        try:
            metadata = target.lstat()
        except (FileNotFoundError, NotADirectoryError):
            return None
        if not stat.S_ISREG(metadata.st_mode) or not metadata.st_mode & 0o111:
            return None
        return final_path, metadata

    @classmethod
    def _container_regular_path(cls, container_root: Path, container_path: str,
                                directory: bool = False) -> Path | None:
        """The host path of a container path whose every component is a real
        directory (and the last a regular file or, with `directory`, a
        directory): no symlink is followed at all, so nothing can lead outside
        the container root. None when that does not hold."""
        try:
            parts = cls._container_path_parts(container_path)
        except ValueError:
            return None
        current = container_root
        for index, part in enumerate(parts):
            current = current / part
            try:
                metadata = current.lstat()
            except OSError:
                return None
            last = index == len(parts) - 1
            if stat.S_ISLNK(metadata.st_mode):
                return None
            if not last and not stat.S_ISDIR(metadata.st_mode):
                return None
            if last and not (stat.S_ISDIR(metadata.st_mode) if directory else stat.S_ISREG(metadata.st_mode)):
                return None
        return current

    @classmethod
    def _container_file_lines(cls, container_root: Path, container_path: str) -> list[str] | None:
        path = cls._container_regular_path(container_root, container_path)
        if path is None:
            return None
        try:
            with path.open("rb") as stream:
                data = stream.read(PROVENANCE_FILE_BYTES + 1)
        except OSError:
            return None
        if len(data) > PROVENANCE_FILE_BYTES:
            return None
        return data.decode("utf-8", "replace").splitlines()

    @classmethod
    def executable_provenance(cls, container_root: Path, final_path: str) -> tuple[str, str] | None:
        """Where an executable, already resolved to `final_path` in the
        container, comes from: ("rust-installer", component) when a component
        manifest in <prefix>/lib/rustlib lists it, as `file:<final_path>`
        (install.sh writes absolute paths) or `file:bin/<name>` (rustup's
        toolchains); ("dpkg", package) when a dpkg file list names it; None
        otherwise. Every file read is a regular file reached through real
        directories."""
        name = os.path.basename(final_path)
        bin_dir = os.path.dirname(final_path)
        if os.path.basename(bin_dir) == "bin":
            rustlib = os.path.dirname(bin_dir).rstrip("/") + "/lib/rustlib"
            components = cls._container_file_lines(container_root, rustlib + "/components") or []
            for component in components:
                component = component.strip()
                if not re.fullmatch(r"[A-Za-z0-9._-]+", component):
                    continue
                manifest = cls._container_file_lines(container_root, rustlib + "/manifest-" + component) or []
                if {"file:" + final_path, "file:bin/" + name} & {line.strip() for line in manifest}:
                    return ("rust-installer", component)
        info = cls._container_regular_path(container_root, "/var/lib/dpkg/info", directory=True)
        if info is not None:
            aliases = {final_path}
            if final_path.startswith("/usr/"):
                aliases.add(final_path[len("/usr"):])  # merged-/usr lists
            else:
                aliases.add("/usr" + final_path)
            try:
                lists = sorted(entry.name for entry in info.iterdir() if entry.name.endswith(".list"))
            except OSError:
                return None
            for list_name in lists[:PROVENANCE_DPKG_LISTS]:
                lines = cls._container_file_lines(container_root, "/var/lib/dpkg/info/" + list_name) or []
                if aliases & {line.strip() for line in lines}:
                    return ("dpkg", list_name[:-len(".list")])
        return None

    @classmethod
    def _standalone_rust_writers(
        cls,
        container_root: Path,
        search_path: list[str],
        required_names: Iterable[str],
        optional_names: Iterable[str],
        container_workspace: str,
        external_mounts: Iterable[str],
    ) -> list[os.stat_result] | None:
        """A Rust toolchain installed without rustup (its official installer or
        a distribution package): its optional writers, or None when the required
        ones cannot be proven. Each required name must resolve on PATH to a
        regular ELF file of exactly that name, all in one <prefix>/bin, no two
        to the same inode (a rustup proxy is one binary under many names), each
        with a provenance record."""
        found: dict[str, tuple[str, os.stat_result]] = {}
        for name in required_names:
            resolved = None
            for directory in search_path:
                resolved = cls._resolve_container_executable_path(
                    container_root, directory.rstrip("/") + "/" + name,
                    container_workspace, external_mounts)
                if resolved is not None:
                    break
            if resolved is None or os.path.basename(resolved[0]) != name:
                return None
            found[name] = resolved
        if not found:
            return None
        if len({(m.st_dev, m.st_ino) for _, m in found.values()}) != len(found):
            return None
        bin_dirs = {os.path.dirname(path) for path, _ in found.values()}
        if len(bin_dirs) != 1:
            return None
        for path, _ in found.values():
            host_path = cls._container_regular_path(container_root, path)
            if host_path is None:
                return None
            try:
                with host_path.open("rb") as stream:
                    magic = stream.read(4)
            except OSError:
                return None
            if magic != b"\x7fELF" or cls.executable_provenance(container_root, path) is None:
                return None
        extras: list[os.stat_result] = []
        rustlib = os.path.dirname(bin_dirs.pop()).rstrip("/") + "/lib/rustlib"
        directory = cls._container_regular_path(container_root, rustlib, directory=True)
        targets = []
        if directory is not None:
            try:
                targets = sorted(entry.name for entry in directory.iterdir() if entry.is_dir() and not entry.is_symlink())
            except OSError:
                targets = []
        for name in optional_names:
            for target in targets[:MAX_SCOPE_WRITERS]:
                resolved = cls._resolve_container_executable_path(
                    container_root, rustlib + "/" + target + "/bin/" + name,
                    container_workspace, external_mounts)
                if resolved is not None:
                    extras.append(resolved[1])
        return extras

    @_costed("writer_resolution")
    def resolve_writer_identities(
        self,
        container_name: str,
        required_writer_names: Iterable[str],
        container_workspace: str,
        explicit_paths: Iterable[str] = (),
        optional_writer_names: Iterable[str] = (),
        required_rustup_writer_names: Iterable[str] = (),
        optional_rustup_writer_names: Iterable[str] = (),
        *, container_inspect: dict[str, Any] | None = None,
        name_cache: dict[tuple[Any, ...], Any] | None = None,
    ) -> list[tuple[int, int, int]] | None:
        """Resolve a bounded, immutable writer set for one tool scope.

        ``name_cache`` is shared only by the family resolutions of one check,
        which see the same container root, PATH and mounts at the same moment;
        a name's result, or the error it raised, is reused only under that key.
        """
        if (not container_name or
                not re.fullmatch(r"[A-Za-z0-9_.-]+", container_name)):
            return None
        try:
            container = (container_inspect if container_inspect is not None
                         else self._inspect_container(container_name))
            pid = int(container["State"]["Pid"])
            environment = container["Config"]["Env"]
            host_config = container["HostConfig"]
            if host_config["ReadonlyRootfs"] is not True:
                return None
            tmpfs_mounts = host_config.get("Tmpfs")
            mounts = container["Mounts"]
            if pid <= 0 or not isinstance(environment, list) or any(
                    not isinstance(item, str) for item in environment):
                return None
            if not isinstance(mounts, list):
                return None
            external_mounts: list[str] = []
            for mount in mounts:
                if (not isinstance(mount, dict) or
                        not isinstance(mount.get("Destination"), str) or
                        not isinstance(mount.get("RW"), bool)):
                    return None
                self._container_path_parts(mount["Destination"])
                external_mounts.append(mount["Destination"])
            if tmpfs_mounts is None:
                tmpfs_mounts = {}
            if not isinstance(tmpfs_mounts, dict) or any(
                    not isinstance(path, str) for path in tmpfs_mounts):
                return None
            for path in tmpfs_mounts:
                self._container_path_parts(path)
                external_mounts.append(path)
            path_values = [
                item.split("=", 1)[1] for item in environment
                if item.startswith("PATH=")
            ]
            if len(path_values) != 1:
                return None
            search_path = path_values[0].split(":")
            if (not search_path or any(
                    not item or not item.startswith("/") for item in search_path)):
                return None
            container_root = self.proc_root / str(pid) / "root"
            identities: set[tuple[int, int, int]] = set()

            def add_identity(writer_metadata: os.stat_result) -> bool:
                identities.add((
                    os.major(writer_metadata.st_dev),
                    os.minor(writer_metadata.st_dev),
                    int(writer_metadata.st_ino),
                ))
                return len(identities) <= MAX_SCOPE_WRITERS

            def resolve_name(name: str) -> os.stat_result | None:
                if (not isinstance(name, str) or not name or "/" in name or
                        name in {".", ".."}):
                    raise ValueError("invalid writer name")
                key = (str(container_root), tuple(search_path), container_workspace,
                       tuple(external_mounts), name)
                if name_cache is not None and key in name_cache:
                    cached = name_cache[key]
                    if isinstance(cached, Exception):
                        raise cached
                    return cached
                writer_metadata = None
                try:
                    for directory in search_path:
                        writer_metadata = self._resolve_container_executable(
                            container_root, directory.rstrip("/") + "/" + name,
                            container_workspace, external_mounts,
                        )
                        if writer_metadata is not None:
                            break
                except (OSError, ValueError) as error:
                    if name_cache is not None:
                        name_cache[key] = error
                    raise
                if name_cache is not None:
                    name_cache[key] = writer_metadata
                return writer_metadata

            for name in required_writer_names:
                writer_metadata = resolve_name(name)
                if writer_metadata is None:
                    return None
                if not add_identity(writer_metadata):
                    return None
            for name in optional_writer_names:
                writer_metadata = resolve_name(name)
                if writer_metadata is None:
                    continue
                if not add_identity(writer_metadata):
                    return None
            required_rustup_names = tuple(required_rustup_writer_names)
            optional_rustup_names = tuple(optional_rustup_writer_names)
            rustup_names = required_rustup_names + optional_rustup_names
            if rustup_names:
                if len(rustup_names) > MAX_SCOPE_WRITERS:
                    return None
                if any(
                    not isinstance(name, str) or not name or "/" in name or
                    name in {".", ".."}
                    for name in rustup_names
                ):
                    return None
                rustup_values = [
                    item.split("=", 1)[1] for item in environment
                    if item.startswith("RUSTUP_HOME=")
                ]
                if len(rustup_values) > 1:
                    return None
                rustup_explicit = bool(rustup_values)
                rustup_home = rustup_values[0] if rustup_values else "/root/.rustup"
                if not rustup_home.startswith("/") or rustup_home == "/":
                    return None
                rustup_parts = self._container_path_parts(rustup_home)
                rustup_home = "/" + "/".join(rustup_parts)
                for forbidden in (container_workspace, *external_mounts):
                    forbidden_path = "/" + "/".join(
                        self._container_path_parts(forbidden)
                    )
                    if (
                        forbidden_path == "/" or
                        rustup_home == forbidden_path or
                        rustup_home.startswith(forbidden_path + "/")
                    ):
                        return None
                toolchains_dir = container_root.joinpath(
                    *rustup_parts, "toolchains"
                )
                try:
                    toolchains_metadata = toolchains_dir.lstat()
                except (FileNotFoundError, NotADirectoryError):
                    if rustup_explicit:
                        return None
                    if required_rustup_names:
                        # No rustup: the toolchain may come from its official
                        # installer or a distribution package, with provenance.
                        standalone = self._standalone_rust_writers(
                            container_root, search_path, required_rustup_names,
                            optional_rustup_names, container_workspace,
                            external_mounts)
                        if standalone is None:
                            return None
                        for writer_metadata in standalone:
                            if not add_identity(writer_metadata):
                                return None
                    toolchains_metadata = None
                if toolchains_metadata is not None:
                    if not stat.S_ISDIR(toolchains_metadata.st_mode):
                        return None
                    toolchain_names: list[str] = []
                    rustlib_targets: dict[str, list[str]] = {}
                    rustlib_target_count = 0
                    for entry in toolchains_dir.iterdir():
                        metadata = entry.lstat()
                        if not stat.S_ISDIR(metadata.st_mode):
                            return None
                        bin_dir = entry / "bin"
                        try:
                            bin_metadata = bin_dir.lstat()
                        except (FileNotFoundError, NotADirectoryError):
                            continue
                        if not stat.S_ISDIR(bin_metadata.st_mode):
                            return None
                        toolchain_names.append(entry.name)
                        if len(toolchain_names) > MAX_SCOPE_WRITERS:
                            return None
                        target_names: list[str] = []
                        rustlib_dir = entry / "lib" / "rustlib"
                        try:
                            rustlib_metadata = rustlib_dir.lstat()
                        except (FileNotFoundError, NotADirectoryError):
                            rustlib_metadata = None
                        if rustlib_metadata is not None:
                            if not stat.S_ISDIR(rustlib_metadata.st_mode):
                                return None
                            for target in rustlib_dir.iterdir():
                                target_metadata = target.lstat()
                                if not stat.S_ISDIR(target_metadata.st_mode):
                                    continue
                                target_names.append(target.name)
                                rustlib_target_count += 1
                                if (
                                    rustlib_target_count >
                                    MAX_SCOPE_WRITERS
                                ):
                                    return None
                        target_names.sort()
                        rustlib_targets[entry.name] = target_names
                    toolchain_names.sort()
                    for name in required_rustup_names:
                        found = False
                        for toolchain_name in toolchain_names:
                            candidate = (
                                rustup_home.rstrip("/") + "/toolchains/" +
                                toolchain_name + "/bin/" + name
                            )
                            writer_metadata = self._resolve_container_executable(
                                container_root, candidate, container_workspace,
                                external_mounts,
                            )
                            if writer_metadata is None:
                                continue
                            found = True
                            if not add_identity(writer_metadata):
                                return None
                        if not found:
                            return None
                    for name in optional_rustup_names:
                        for toolchain_name in toolchain_names:
                            candidates = [
                                rustup_home.rstrip("/") + "/toolchains/" +
                                toolchain_name + "/bin/" + name
                            ]
                            candidates.extend(
                                rustup_home.rstrip("/") + "/toolchains/" +
                                toolchain_name + "/lib/rustlib/" + target +
                                "/bin/" + name
                                for target in rustlib_targets[toolchain_name]
                            )
                            for candidate in candidates:
                                writer_metadata = (
                                    self._resolve_container_executable(
                                        container_root, candidate,
                                        container_workspace,
                                        external_mounts,
                                    )
                                )
                                if writer_metadata is None:
                                    continue
                                if not add_identity(writer_metadata):
                                    return None
            for path in explicit_paths:
                writer_metadata = self._resolve_container_executable(
                    container_root, path, container_workspace, external_mounts,
                )
                if writer_metadata is None:
                    return None
                if not add_identity(writer_metadata):
                    return None
            if not identities or len(identities) > MAX_SCOPE_WRITERS:
                return None
            return sorted(identities)
        except (KeyError, OSError, TypeError, ValueError,
                subprocess.SubprocessError):
            return None

    @staticmethod
    def _v2_cgroup_relative_for_pid(pid: str, proc_root: Path) -> str | None:
        if not pid.isdigit() or int(pid) <= 0:
            return None
        try:
            for line in (proc_root / pid / "cgroup").read_text(
                    encoding="utf-8").splitlines():
                fields = line.split(":", 2)
                if len(fields) != 3 or fields[0] != "0" or fields[1] != "":
                    continue
                relative = fields[2].lstrip("/")
                parts = Path(relative).parts
                if not relative or any(part in {"", ".", ".."} for part in parts):
                    return None
                return relative
        except OSError:
            return None
        return None

    @classmethod
    def resolve_container_cgroup_relative(
        cls,
        container_name: str,
        *,
        proc_root: Path = Path("/proc"),
        container_inspect: dict[str, Any] | None = None,
    ) -> str | None:
        if (not container_name or
                not re.fullmatch(r"[A-Za-z0-9_.-]+", container_name)):
            return None
        try:
            if container_inspect is not None:
                return cls._v2_cgroup_relative_for_pid(
                    str(container_inspect["State"]["Pid"]), proc_root
                )
            inspected = subprocess.run(
                ["docker", "inspect", "--format", "{{.State.Pid}}", container_name],
                check=False, capture_output=True, text=True, timeout=2,
            )
            if inspected.returncode != 0:
                return None
            return cls._v2_cgroup_relative_for_pid(
                inspected.stdout.strip(), proc_root
            )
        except (KeyError, TypeError, OSError, subprocess.TimeoutExpired):
            return None

    def _cgroup_path(self, relative: str) -> Path:
        path = Path(relative)
        if (path.is_absolute() or not path.parts or
                any(part in {"", ".", ".."} for part in path.parts)):
            raise ValueError("invalid cgroup-relative path")
        return self.cgroup_root.joinpath(*path.parts)

    def _control_path(self, key: str) -> Path:
        if (self.scope_control_root is None or
                not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", key)):
            raise ValueError("invalid scope control key")
        return self.scope_control_root / key

    @_costed("observation_write")
    def _write_observation(self, call_id: str, observation: dict[str, Any]) -> None:
        """Atomically replace one per-call marker; no durability barrier.

        A marker coordinates this owner's threads (attach, drain, tool end)
        and gates checkpoint wait; recovery never reads one. A controller
        process crash keeps the page cache, so the last marker stays visible
        in program order. A guest crash loses the mount and its random
        session: recover_mount then rebuilds routes from the journal or a
        generation manifest and deletes every marker. The writes and their
        order are unchanged; the tool-start journal record still precedes
        the tool, and observe_end still unlinks after a durable snapshot.
        """
        target = self._scope_path(call_id)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=self.state_dir,
            prefix=f".{target.name}.", delete=False,
        ) as pending:
            pending.write(json.dumps(observation, sort_keys=True))
            pending_path = Path(pending.name)
        os.replace(pending_path, target)

    @staticmethod
    def _write_control_signal(directory: Path, name: str, token: str) -> None:
        pending = directory / f".{name}.{os.getpid()}"
        pending.write_text(token + "\n", encoding="utf-8")
        os.replace(pending, directory / name)

    def _mark_scope_boundary(self, call_id: str, name: str) -> None:
        timing = self._scope_boundary.get(call_id)
        if timing is not None:
            timing[name] = time.monotonic_ns()

    def take_scope_boundary(self, call_id: str) -> dict[str, Any] | None:
        """The call's process-boundary stamps, once, after its tool end.

        prep_ns holds the intervals of the generic boundary set-up. Everything
        native between them (the observation, the kernel evidence scope) is
        outside them, so nothing here is ever subtracted from scope_setup_ns."""
        return self._scope_boundary.pop(call_id, None)

    def _start_attach_worker(self, call_id: str) -> None:
        if self.resident:
            cancel = threading.Event()
            worker = threading.Thread(target=self.attach_tool_scope, args=(call_id,),
                                      kwargs={"cancel_event": cancel},
                                      name="agentfs-attach", daemon=True)
            with self._attach_workers_lock:
                if call_id in self._attach_workers:
                    raise RuntimeError("scope attach worker already exists")
                self._attach_workers[call_id] = (worker, cancel)
            try:
                worker.start()
            except BaseException:
                with self._attach_workers_lock:
                    self._attach_workers.pop(call_id, None)
                raise
            return
        subprocess.Popen(
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "--state-dir", str(self.state_dir),
                "attach-scope", "--call-id", call_id,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )

    @contextmanager
    def _attach_publication_lock(self, call_id: str):
        """Serialize standalone attach publication with final scope closing.

        The lock file stays outside the measured workspace. Retaining its inode
        avoids replacing a lock while a standalone worker still holds it.
        """
        self._scope_path(call_id)  # Validate the ID before creating anything.
        path = self.state_dir / (".scope-attach-" + hashlib.sha256(call_id.encode()).hexdigest() + ".lock")
        with path.open("a+b") as guard:
            fcntl.flock(guard.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(guard.fileno(), fcntl.LOCK_UN)

    def _attach_observation_current(self, call_id: str, observation: dict[str, Any]) -> bool:
        current = _load_json(self._scope_path(call_id), None)
        return (isinstance(current, dict) and not current.get("scope_attach_closed") and
                current.get("scope_control_token") == observation.get("scope_control_token") and
                current.get("scope_control_key") == observation.get("scope_control_key"))

    def _close_attach_worker(self, call_id: str, *, expected_token: str | None = None) -> None:
        # Never hold the publication lock while joining: the worker may be
        # finishing an attach/publication under the same lock.
        with self._attach_publication_lock(call_id):
            current = _load_json(self._scope_path(call_id), None)
            if expected_token is not None and (not isinstance(current, dict) or
                    current.get("scope_control_token") != expected_token):
                return
            if isinstance(current, dict) and current.get("scope_control_key") and not current.get("scope_attach_closed"):
                current["scope_attach_closed"] = True
                self._write_observation(call_id, current)
        with self._attach_workers_lock:
            active = self._attach_workers.get(call_id)
        if active is not None:
            worker, cancel = active
            cancel.set()
            worker.join(timeout=5.0)
            if worker.is_alive():
                raise RuntimeError("scope attach worker did not stop before final observation")
            with self._attach_workers_lock:
                self._attach_workers.pop(call_id, None)

    def _setup_per_tool_scope(
        self,
        call_id: str,
        sandbox_container: str,
        scope_id: int,
        observation: dict[str, Any],
        *, container_inspect: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        if self.scope_control_root is None:
            return None
        prep_started_ns = time.monotonic_ns()
        parent_relative = self.resolve_container_cgroup_relative(
            sandbox_container, proc_root=self.proc_root,
            container_inspect=container_inspect
        )
        if parent_relative is None:
            return None
        self._cgroup_path(parent_relative)
        key = (
            f"tool-{hashlib.sha256(call_id.encode()).hexdigest()[:12]}-"
            f"{secrets.token_hex(4)}"
        )
        child_relative = str(Path(parent_relative) / key)
        child = self._cgroup_path(child_relative)
        control = self._control_path(key)
        token = secrets.token_hex(16)
        scope_started = False
        try:
            child.mkdir(mode=0o700)
            control.mkdir(mode=0o700, parents=False)
            observation.update({
                "sandbox_cgroup_relative": parent_relative,
                "scope_cgroup_relative": child_relative,
                "scope_cgroup_id": int(child.stat().st_ino),
                "scope_control_key": key,
                "scope_control_token": token,
                "scope_attached": False,
            })
            timing = self._scope_boundary[call_id] = {
                "prep_ns": [[prep_started_ns, time.monotonic_ns()]]}
            self._write_observation(call_id, observation)
            self._begin_evidence_scope(observation)
            scope_started = bool(observation.get("kernel_scope_started"))
            thread_started_ns = time.monotonic_ns()
            self._start_attach_worker(call_id)
            timing["prep_ns"].append([thread_started_ns, time.monotonic_ns()])
            return {
                "scope_control_key": key,
                "scope_control_token": token,
            }
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            self._scope_boundary.pop(call_id, None)
            observation["scope_attach_failed"] = True
            self._write_observation(call_id, observation)
            return None
        finally:
            if any(observation.get(key) for key in (
                    "kernel_scope_failed", "scope_attach_failed")):
                self._write_observation(call_id, observation)
                if scope_started:
                    if self._policy_call(["writer-scope-end", str(scope_id), str(self.writer_policy_version)]):
                        observation["kernel_scope_started"] = False
                        self._write_observation(call_id, observation)
                shutil.rmtree(control, ignore_errors=True)
                try:
                    child.rmdir()
                except OSError:
                    pass

    def _namespace_pid_candidates(
        self, namespace_pid: int, parent_relative: str
    ) -> list[int]:
        candidates: list[int] = []
        # Only direct members of the container cgroup can match, so read
        # their PIDs instead of every process in /proc.
        try:
            members = (self._cgroup_path(parent_relative) / "cgroup.procs").read_text(
                encoding="utf-8").split()
        except (OSError, ValueError):
            return candidates
        for entry in (self.proc_root / member for member in members):
            if not entry.name.isdigit():
                continue
            try:
                nspid_line = next(
                    line for line in (entry / "status").read_text(
                        encoding="utf-8").splitlines()
                    if line.startswith("NSpid:")
                )
                namespace_ids = [int(item) for item in nspid_line.split()[1:]]
            except (OSError, StopIteration, ValueError):
                continue
            if (not namespace_ids or namespace_ids[-1] != namespace_pid or
                    self._v2_cgroup_relative_for_pid(entry.name, self.proc_root) !=
                    parent_relative):
                continue
            candidates.append(int(entry.name))
        return candidates

    def attach_tool_scope(self, call_id: str, timeout_ms: int = 4000, *,
                          cancel_event: threading.Event | None = None) -> bool:
        observation_path = self._scope_path(call_id)
        observation = _load_json(observation_path, None)
        if observation is None:
            return False
        key = str(observation.get("scope_control_key", ""))
        token = str(observation.get("scope_control_token", ""))
        try:
            control = self._control_path(key)
            child = self._cgroup_path(str(observation["scope_cgroup_relative"]))
            parent_relative = str(observation["sandbox_cgroup_relative"])
        except (KeyError, ValueError):
            return False
        deadline = time.monotonic() + max(0, timeout_ms) / 1000.0
        failure = "scope handshake timed out"
        while time.monotonic() <= deadline:
            if ((cancel_event is not None and cancel_event.is_set()) or
                    not self._attach_observation_current(call_id, observation)):
                return False
            try:
                fields = (control / "pid").read_text(encoding="utf-8").split()
            except OSError:
                if cancel_event is None:
                    time.sleep(0.01)
                else:
                    cancel_event.wait(0.01)
                continue
            if len(fields) != 2 or fields[1] != token or not fields[0].isdigit():
                failure = "invalid scope handshake"
                break
            self._mark_scope_boundary(call_id, "pid_read_ns")
            namespace_pid = int(fields[0])
            candidates = self._namespace_pid_candidates(namespace_pid, parent_relative)
            if len(candidates) != 1:
                failure = "scope namespace PID is not unique in the container cgroup"
                break
            host_pid = candidates[0]
            self._mark_scope_boundary(call_id, "pid_matched_ns")
            try:
                with self._attach_publication_lock(call_id):
                    if not self._attach_observation_current(call_id, observation):
                        return False
                    (child / "cgroup.procs").write_text(f"{host_pid}\n", encoding="utf-8")
                    attached_pids = {
                        int(value) for value in (child / "cgroup.procs").read_text(
                            encoding="utf-8").split() if value.isdigit()
                    }
                    if host_pid not in attached_pids:
                        raise OSError("cgroup attachment did not take effect")
                    self._mark_scope_boundary(call_id, "attached_ns")
                    observation["scope_host_pid"] = host_pid
                    observation["scope_attached"] = True
                    observation.pop("scope_attach_failed", None)
                    # The controller's own record, nested in the handshake: native.
                    self._mark_scope_boundary(call_id, "observation_write_started_ns")
                    self._write_observation(call_id, observation)
                    self._mark_scope_boundary(call_id, "observation_write_completed_ns")
                    self._write_control_signal(control, "ready", token)
                    self._mark_scope_boundary(call_id, "ready_ns")
                    return True
            except OSError as exc:
                failure = str(exc)
                break
        observation["scope_attach_failed"] = True
        observation["scope_attach_error"] = failure
        with self._attach_publication_lock(call_id):
            if not self._attach_observation_current(call_id, observation):
                return False
            self._write_observation(call_id, observation)
            try:
                self._write_control_signal(control, "abort", token)
            except OSError:
                pass
        return False

    def drain_tool_scope(self, observation: dict[str, Any]) -> bool:
        if observation.get("scope_external"):
            return True
        if not observation.get("scope_attached"):
            return False
        try:
            child = self._cgroup_path(str(observation["scope_cgroup_relative"]))
            procs = child / "cgroup.procs"
            pids = [int(item) for item in procs.read_text(
                encoding="utf-8").split() if item.isdigit()]
        except (KeyError, OSError, ValueError):
            return False
        if not pids:
            return True

        # A process remaining after docker exec returned is killed before the
        # final summary read. Once the scope is drained, and before it is sealed,
        # what the killed processes wrote belongs to this scope like the
        # foreground's, so the kill is recorded, not a violation. A
        # scope that cannot be drained stays a violation (fail closed).
        drained = False
        try:
            kill_file = child / "cgroup.kill"
            # Supported cgroup-v2 kernels provide cgroup.kill.  Do not fall
            # back to signalling numeric PIDs: a PID can be reused after the
            # membership read and accidentally target an unrelated process.
            if not kill_file.exists():
                observation["scope_background_violation"] = True
                observation["scope_kill_unsupported"] = True
                observation["scope_drain_blocked"] = True
                return False
            kill_file.write_text("1\n", encoding="utf-8")
            deadline = time.monotonic() + 2.0
            while time.monotonic() <= deadline:
                if not procs.read_text(encoding="utf-8").split():
                    drained = True
                    break
                time.sleep(0.01)
        except OSError:
            pass
        if drained:
            observation["scope_background_killed"] = len(pids)
            return True
        observation["scope_background_violation"] = True
        observation["scope_drain_blocked"] = True
        return False

    def drain_cancelled_tool(self, call_id: str) -> bool:
        """Drain a tool Pi aborted, before its end is observed, through its own scope.

        The result is persisted on the tool's observation: a residual writer
        killed here remains a background-writer violation at observe_tool_end.
        """
        self._close_attach_worker(call_id)
        observation = _load_json(self._scope_path(call_id), None)
        if observation is None:
            raise ValueError(f"unknown call id: {call_id}")
        drained = bool(observation.get("mutation_boundary")) or self.drain_tool_scope(observation)
        if not drained:
            observation["scope_drain_failed"] = True
        self._write_observation(call_id, observation)
        return drained

    def _cleanup_tool_scope(self, observation: dict[str, Any]) -> None:
        call_id = observation.get("call_id")
        if isinstance(call_id, str):
            self._close_attach_worker(call_id, expected_token=observation.get("scope_control_token"))
        key = observation.get("scope_control_key")
        if isinstance(key, str) and self.scope_control_root is not None:
            try:
                shutil.rmtree(self._control_path(key), ignore_errors=True)
            except ValueError:
                pass
        relative = observation.get("scope_cgroup_relative")
        if isinstance(relative, str):
            try:
                self._cgroup_path(relative).rmdir()
            except (OSError, ValueError):
                pass

    def _scope_path(self, call_id: str) -> Path:
        """Return a marker path without allowing call-id path components."""
        if (not call_id or len(call_id) > 200 or call_id in {".", ".."} or
                Path(call_id).name != call_id or
                any(ord(char) < 0x20 for char in call_id)):
            raise ValueError("call_id must be a safe marker name")
        return self.state_dir / f"scope-{call_id}.json"

    @_costed("state_save")
    def _save(self, durable: bool = True, *, reserve_scope: bool = False) -> None:
        """Atomically replace the controller snapshot.

        The snapshot is fsynced before its rename, so any crash leaves the
        prior or the new complete snapshot, and journal records it covers are
        fsynced first. ``durable`` also fsyncs the directory, committing the
        rename. Only tool start's evidence check, the scope-end and
        boundary-completion snapshots skip it: they follow kernel calls
        whose effects live in the mount session's memory, which a guest crash
        discards before recover_mount resets the same fields; a checkpoint
        still ends committed (see acknowledge). A scope ID is committed before
        its SCOPE_BEGIN, by the previous ACK snapshot that reserved it or at
        allocation. Tool end's snapshot (before any checkpoint or policy batch)
        and every other save stay durable and commit them too.

        ``reserve_scope`` (the owner's startup snapshot): a durable snapshot
        that is written anyway also reserves the next scope ID, as the ACK
        snapshot does, so the first tool after an owner start commits none.
        A snapshot that would not be written reserves nothing: no fsync is
        added for it.
        """
        payload = {
            "v": CONTROLLER_STATE_VERSION,
            "mode": self.mode,
            "cursor": self.cursor,
            "confirmed_cursor": self.confirmed_cursor,
            "epoch": self.epoch,
            "session_id": self.session_id,
            "recovery_required": self.recovery_required,
            "pending_restore_generation": self.pending_restore_generation,
            "journal_seq": self.journal_seq,
            "telemetry": dict(self.telemetry),
            "observation_epoch": self.observation_epoch,
            "health_seq": self.health_seq,
            "admission_disabled": self.admission_disabled,
            "controller_admission_loss": self.controller_admission_loss,
            "recovery_descriptor_generation": self.recovery_descriptor_generation,
            "live_kernel_recovery_descriptor": self.live_kernel_recovery_descriptor,
            "writer_policy_version": self.writer_policy_version,
            "registered_manifest": self._registered_manifest,
            "incarnations": self.incarnations,
            "restored_mutation_baseline": self.restored_mutation_baseline,
            "next_scope_id": self.next_scope_id,
            "sealed_scope": self.sealed_scope,
            "pending_boundary_generation": self.pending_boundary_generation,
            "discovery": self.discovery,
            "roots": {path: state.to_json() for path, state in self.roots.items()},
            "exceptions": [
                self.exceptions[number].to_json()
                for number in sorted(self.exceptions)
            ],
        }
        serialized = json.dumps(payload, sort_keys=True)
        reserve = (reserve_scope and durable and self._reserved_scope_id is None and
                   serialized != self._written_state)
        if reserve:
            self.next_scope_id += 1
            payload["next_scope_id"] = self.next_scope_id
            serialized = json.dumps(payload, sort_keys=True)
        if serialized != self._written_state:
            # Never name a journal sequence before its record is durable.
            self._sync_journal()
            tmp = self.state_file.with_suffix(".tmp")
            with tmp.open("w", encoding="utf-8") as state:
                state.write(serialized)
                state.flush()
                _fsync(state.fileno())
            os.replace(tmp, self.state_file)
            self._written_state = serialized
            self._state_rename_pending = True
        if durable and self._state_rename_pending:
            # The marker used by checkpoint wait is removed only after this
            # rename.  Flush the containing directory too so a crash cannot make
            # the marker disappear while the replacement state is still missing.
            directory_fd = os.open(self.state_dir, os.O_RDONLY | os.O_DIRECTORY)
            try:
                _fsync(directory_fd)
            finally:
                os.close(directory_fd)
            self._state_rename_pending = False
        if reserve:
            # Committed: SCOPE_BEGIN may use it without a commit of its own.
            self._reserved_scope_id = self.next_scope_id

    @_costed("journal")
    def _journal(self, event: str, **payload: Any) -> None:
        self._append_journal(event, payload, sync=True)

    @_costed("journal")
    def _journal_deferred(self, event: str, **payload: Any) -> None:
        """Append a record that the next journal fsync or snapshot commits.

        Only for a record no effect depends on before that commit: the next
        _journal fsync covers the whole file, and _save and generation
        manifests fsync a pending record first.
        """
        self._append_journal(event, payload, sync=False)

    def _append_journal(self, event: str, payload: dict[str, Any], *, sync: bool) -> None:
        self.journal_seq += 1
        record = {
            "v": CONTROLLER_JOURNAL_VERSION,
            "event": event,
            "seq": self.journal_seq,
            **payload,
        }
        with self.journal_file.open("a", encoding="utf-8") as journal:
            journal.write(json.dumps(record, sort_keys=True) + "\n")
            journal.flush()
            if sync:
                _fsync(journal.fileno())
        # One fsync of the file commits every earlier append too.
        self._journal_unsynced = not sync

    def _sync_journal(self) -> None:
        if not self._journal_unsynced:
            return
        descriptor = os.open(self.journal_file, os.O_RDONLY)
        try:
            _fsync(descriptor)
        finally:
            os.close(descriptor)
        self._journal_unsynced = False

    def _journal_pending_delta(self, delta: list[dict[str, Any]]) -> None:
        pending = [
            {
                "request_id": str(item.get("request_id", "")),
                "operation": str(item.get("operation", "")),
                "scope": str(item.get("scope", "subtree")),
                "path": str(item.get("path", "")),
                "expected_summary_seq": int(item.get("expected_summary_seq", 0)),
                "expected_root_id": int(item.get("expected_root_id", 0)),
                **({"from_owner": item["from_owner"]} if "from_owner" in item else {}),
            }
            for item in delta
            if item.get("request_id") and str(item["request_id"]) not in self._journaled_requests
        ]
        if not pending:
            return
        requests = {item["request_id"] for item in pending}
        moves = [self._pin_move(item) for item in delta
                 if item.get("operation") == "pin" and str(item.get("request_id")) in requests and
                 self._committed_routes.get(item.get("path"), {}).get("operation") == "add"]
        self._journal("policy-intent", session_id=self.session_id,
                      epoch=self.epoch, cursor=self.cursor, delta=pending,
                      **({"pin_moves": moves} if moves else {}))
        for item in pending:
            self._remember_policy_intent(item)

    def _pin_move(self, item: dict[str, Any]) -> dict[str, Any]:
        """What a PIN of an admitted route will move back to upper: the bytes
        its name holds at this intent, not a measured migration. One lstat, in
        the journal record the intent writes anyway; one lstat cannot measure a
        subtree, and a name that is gone has no size, so those stay unknown."""
        move = {"path": item["path"], "scope": item.get("scope")}
        if item.get("scope") != "file":
            return {**move, "held": None, "unknown": "subtree"}
        metadata = self._lstat(item["path"])
        if metadata is None:
            return {**move, "held": None, "unknown": "absent"}
        return {**move, "held": metadata.st_blocks * 512,
                **({"group": f"{metadata.st_dev}:{metadata.st_ino}"} if metadata.st_nlink > 1 else {})}

    def _policy_call(self, args: list[str]) -> bool:
        try:
            self._evidence_call(args)
            return True
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            return False

    @_costed("policy_call")
    def _evidence_call(self, args: list[str], mount: str | None = None) -> dict[str, Any]:
        tool = os.environ.get("AGENTFS_POLICY_TOOL", "agentfs-policy")
        mount = mount or self._mount
        # A full export reads all its pages in one process. The reader still
        # requests and validates each page; a later page is served once, to the
        # request naming its cursor, and any other request discards the rest.
        key = (tuple(args), mount, self.session_id, self.observation_epoch)
        if key in self._export_pages:
            return self._export_pages.pop(key)
        self._export_pages.clear()
        paged = "--cursor" in args and (args[0] == "exceptions" or
                                        args[0] == "evidence" and "--all" in args)
        command = [tool, *args, *(("--pages", str(MAX_EVIDENCE_PAGES)) if paged else ())]
        if self.session_id:
            command.extend(("--session", str(self.session_id)))
        if self.observation_epoch:
            command.extend(("--epoch", str(self.observation_epoch)))
        command.extend(("--mount", mount))
        # A recovery descriptor export or import also writes or reads its file and
        # fsyncs it and its directory on the row disk. Under a writeback backlog that
        # alone took more than 5 s, and the owner refused the
        # save; it gets the paged calls' bound.
        slow = paged or args[0] in ("recovery-export", "recovery-import")
        result = subprocess.run(command, check=False, capture_output=True, text=True,
                                timeout=60 if slow else 5)
        if result.returncode:
            raise RuntimeError(f"evidence {args[0]} failed: {result.stderr.strip()}")
        payloads = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
        if not payloads:
            raise ValueError("evidence response must be an object")
        for payload in payloads:
            if not isinstance(payload, dict):
                raise ValueError("evidence response must be an object")
            if (self.session_id and payload.get("session_id") != self.session_id or
                    self.observation_epoch and payload.get("observation_epoch") != self.observation_epoch):
                raise ValueError("evidence response has stale session or observation epoch")
        if paged:
            position = args.index("--cursor") + 1
            for previous, payload in zip(payloads, payloads[1:]):
                following = [*args[:position], str(previous["next_cursor"]), *args[position + 1:]]
                self._export_pages[(tuple(following), mount, self.session_id,
                                    self.observation_epoch)] = payload
        return payloads[0]

    def ensure_evidence(self, mount: str, *, durable: bool = True,
                        reserve_scope: bool = False) -> None:
        """reserve_scope: the owner's start (agentfs_controller_service.serve);
        the snapshot that ends it then also reserves the next scope ID (_save)."""
        self._mount = mount
        owner_restart = self._owner_restarted
        caps = self._evidence_call(["caps"], mount)
        if (caps.get("version") != 2 or
                caps.get("capabilities", 0) & REQUIRED_EVIDENCE_CAPABILITIES !=
                REQUIRED_EVIDENCE_CAPABILITIES):
            raise RuntimeError("dynamic/observe mode requires the current exception evidence ABI")
        self.observation_epoch = int(caps["observation_epoch"])
        self.admission_disabled |= bool(int(caps["status"]) & 1)
        self._evict_supported = bool(int(caps.get("capabilities", 0)) & CAP_EVICT)
        self._alias_groups_supported = bool(int(caps.get("capabilities", 0)) & CAP_ALIAS_GROUPS)
        self._alias_group_ids_supported = bool(int(caps.get("capabilities", 0)) & CAP_ALIAS_GROUP_IDS)
        if not caps["enabled"]:
            self._evidence_call(["enable"], mount)
        self._evidence_enabled = True
        self._apply_restored_baseline(caps)
        if self.pending_boundary_generation is not None:
            self._complete_interval_boundary()
            caps = self._evidence_call(["caps"], mount)
        if self.sealed_scope and self.sealed_scope.get("checkpointed"):
            if caps["status"] & 2:
                raise RuntimeError("checkpointed scope unexpectedly active")
            sealed = self.sealed_scope
            if caps["status"] & 4:
                self._evidence_call(self._scope_ack_args(sealed), mount)
            # CAPS proves ACK already happened if no result is sealed. This
            # also closes the ioctl-success / journal-fsync crash window.
            self._journal("scope-ack", **sealed)
            self.sealed_scope = None
        if (self._owner_restarted or self.recovery_descriptor_generation is not None):
            self._recover_descriptor(caps, mount)
        if owner_restart:
            self._summary_complete = True
            exceptions = self.read_exception_pages(mount)
            if not self._summary_complete:
                raise RuntimeError("kernel exception obligations are incomplete")
            self.consume_exceptions(exceptions, persist=False)
        self._save(durable=durable, reserve_scope=reserve_scope)

    @staticmethod
    def _valid_restored_baseline(receipt: Any) -> bool:
        return (isinstance(receipt, dict) and
                all(type(receipt.get(key)) is int and 0 <= receipt[key] <= U64_MAX for key in
                    ("generation", "session_id", "observation_epoch", "mutation_seq")) and
                all(receipt[key] > 0 for key in ("generation", "session_id", "observation_epoch")))

    def _apply_restored_baseline(self, caps: dict[str, Any]) -> bool:
        receipt = self.restored_mutation_baseline
        if (self.pending_restore_generation is not None or self.recovery_required or
                not self._valid_restored_baseline(receipt) or
                any(type(caps.get(key)) is not int for key in ("session_id", "observation_epoch", "mutation_seq")) or
                caps.get("session_id") != receipt["session_id"] or
                caps.get("observation_epoch") != receipt["observation_epoch"] or
                type(caps.get("mutation_seq")) is not int or caps["mutation_seq"] < receipt["mutation_seq"]):
            return False
        # This is a floor attested by an already completed selected-generation
        # import, never a claim that later mutations or exceptions were consumed.
        self.cursor = max(self.cursor, receipt["mutation_seq"])
        if self.recovery_descriptor_generation == receipt["generation"]:
            # A durable receipt closes the ioctl-success/state-fsync crash gap.
            # Cold owners still perform ordinary gen0 recovery, which retains
            # current interval records rather than jumping to their high water.
            self.recovery_descriptor_generation = None
        return True

    @staticmethod
    def _recovery_blob(descriptor: Any, generation: int) -> bytes:
        if not isinstance(descriptor, dict) or descriptor.get("generation") != generation:
            raise ValueError("negative descriptor generation is invalid")
        encoded = descriptor.get("blob_base64")
        if not isinstance(encoded, str) or len(encoded) > (MAX_RECOVERY_DESCRIPTOR_BYTES + 2) // 3 * 4:
            raise ValueError("negative descriptor size is invalid")
        try:
            blob = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("negative descriptor encoding is invalid") from exc
        if not blob or len(blob) > MAX_RECOVERY_DESCRIPTOR_BYTES or descriptor.get("data_size") != len(blob):
            raise ValueError("negative descriptor size is invalid")
        return blob

    def _recovery_result(self, result: dict[str, Any], generation: int,
                       size: int) -> None:
        for key in ("session_id", "observation_epoch", "generation", "status",
                    "mutation_seq", "health_seq", "data_size"):
            if type(result.get(key)) is not int or not 0 <= result[key] <= U64_MAX:
                raise ValueError("negative descriptor response metadata is invalid")
        if (result["generation"] != generation or result["data_size"] != size or
                result["session_id"] != self.session_id or
                result["observation_epoch"] != self.observation_epoch):
            raise ValueError("negative descriptor response binding is invalid")

    def _export_recovery_descriptor(self, generation: int) -> dict[str, Any]:
        fd, name = tempfile.mkstemp(prefix="recovery-export-", dir=self.state_dir)
        os.close(fd)
        path = Path(name)
        try:
            result = self._evidence_call(["recovery-export", "--generation", str(generation),
                                    "--file", name])
            if not 0 < path.stat().st_size <= MAX_RECOVERY_DESCRIPTOR_BYTES:
                raise ValueError("negative descriptor size is invalid")
            blob = path.read_bytes()
            self._recovery_result(result, generation, len(blob))
            return {**result, "blob_base64": base64.b64encode(blob).decode("ascii")}
        finally:
            path.unlink(missing_ok=True)

    def _recover_descriptor(self, caps: dict[str, Any], mount: str) -> None:
        # A failed selected-generation recovery must never fall through to a
        # fresh live export, even after another controller owner restart.
        self.admission_disabled = True
        if not int(caps.get("capabilities", 0)) & CAP_RECOVERY_DESCRIPTOR:
            return
        generation = self.recovery_descriptor_generation
        if generation == -1 or self.pending_restore_generation is not None:
            return
        if generation is None and int(caps["status"]) & STATUS_RECOVERY_FENCED:
            return
        try:
            if generation is not None:
                descriptor = self._generation_recovery_manifest(generation).get("kernel_recovery_descriptor")
            else:
                generation = 0
                if self.live_kernel_recovery_descriptor is None:
                    self.live_kernel_recovery_descriptor = self._export_recovery_descriptor(0)
                    self._save()  # fsync bytes and containing directory before import.
                descriptor = self.live_kernel_recovery_descriptor
            blob = self._recovery_blob(descriptor, generation)
            fd, name = tempfile.mkstemp(prefix="recovery-import-", dir=self.state_dir)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(blob)
                result = self._evidence_call(["recovery-import", "--generation", str(generation),
                                        "--file", name], mount)
                self._recovery_result(result, generation, len(blob))
            finally:
                Path(name).unlink(missing_ok=True)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            return  # Preservation and required PIN remain available.
        if generation > 0:
            receipt = {key: result[key] for key in
                       ("generation", "session_id", "observation_epoch", "mutation_seq")}
            if not self._valid_restored_baseline(receipt):
                return
            # The kernel authenticated the physical generation anchor/routes,
            # discarded old interval records, and returned its installed M.
            # confirmed_cursor remains unchanged until a real checkpoint ACK.
            self._journal("generation-recovery-baseline", **receipt)
            self.restored_mutation_baseline = receipt
            self.cursor = max(self.cursor, result["mutation_seq"])
        self.admission_disabled = (self.controller_admission_loss or
                                   bool(result["status"] & (1 | STATUS_RECOVERY_FENCED)))
        # Generation restore allocates new IDs; live recovery expires positive
        # proof while preserving kernel records. Reconcile even without new M.
        self.health_seq = 0
        for state in self.roots.values():
            state.root_id = 0
            state.summary_seq = 0
            state.birth_scope = 0
            state.writer_policy_version = 0
            state.last_producer_seq = 0
            state.last_producer_scope = 0
            state.flags &= ~(EVIDENCE_BORN | EVIDENCE_COMPLETE)
        self.sealed_scope = None  # Import discards sealed positive proof.
        self._prefetched.clear()
        self.recovery_descriptor_generation = None
        self.live_kernel_recovery_descriptor = None
        self._owner_restarted = False

    @staticmethod
    def _immutable_mount_layout(mountinfo: str, workspace: str) -> list[str]:
        layout = []
        for line in mountinfo.splitlines():
            fields = line.split()
            if len(fields) < 7 or "-" not in fields:
                raise ValueError("invalid container mount layout")
            if fields[4] == workspace:
                # Checkpoint switches change only workspace backing stack
                # options. Preserve mount/root identity and propagation flags;
                # this mount never supplies trusted executable identities.
                separator = fields.index("-")
                fields = fields[:separator + 3]
            layout.append(" ".join(fields))
        return layout

    @staticmethod
    @_costed("docker_inspect")
    def _inspect_container(container_name: str) -> dict[str, Any]:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", container_name):
            raise ValueError("invalid container identity")
        # The Engine API returns the object that `docker inspect` prints,
        # without starting the CLI for every tool.
        data = json.loads(_docker_get(f"/containers/{container_name}/json"))
        if not isinstance(data, dict):
            raise ValueError("ambiguous container identity")
        if int(data["State"]["Pid"]) <= 0:
            raise ValueError("container is not running")
        return data

    @_costed("proc_identity")
    def _container_incarnation(self, container_name: str, container_workspace: str,
                               *, container_inspect: dict[str, Any] | None = None) -> str:
        # Keep full identity validation on every call. A cgroup can survive an
        # init restart and its inode alone cannot attest immutable mount layout.
        container = (container_inspect if container_inspect is not None
                     else self._inspect_container(container_name))
        if container["HostConfig"]["ReadonlyRootfs"] is not True:
            raise ValueError("writer manifest requires immutable container root")
        proc = self.proc_root / str(int(container["State"]["Pid"]))
        start = proc.joinpath("stat").read_text().rsplit(")", 1)[1].split()[19]
        root = proc.joinpath("root").stat()
        identity = {
            "id": container["Id"], "pid": container["State"]["Pid"], "start": start,
            "namespace": proc.joinpath("ns/mnt").stat().st_ino,
            "root": [root.st_dev, root.st_ino],
            "cgroup": proc.joinpath("cgroup").read_text(),
            "mountinfo": self._immutable_mount_layout(proc.joinpath("mountinfo").read_text(),
                                                       container_workspace),
            "mounts": sorted(container["Mounts"], key=lambda item: item["Destination"]),
            # Only configuration used to attest executable immutability belongs
            # here. Links/resources/network state can change independently.
            "host_config": {key: container["HostConfig"].get(key)
                            for key in ("ReadonlyRootfs", "Tmpfs")},
            "environment": container["Config"]["Env"],
            "manifest": WRITER_MANIFEST_VERSION,
        }
        self._identity_components = {key: hashlib.sha256(
            json.dumps(value, sort_keys=True).encode()).hexdigest() for key, value in identity.items()}
        return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()

    @staticmethod
    def _normalized_mounts(container: dict[str, Any]) -> list[dict[str, Any]]:
        normalized = []
        for mount in container.get("Mounts", []):
            normalized.append({
                "type": mount.get("Type", "bind"),
                "source": os.path.realpath(str(mount.get("Source", ""))),
                "destination": os.path.normpath(str(mount.get("Destination", ""))),
                "rw": mount.get("RW") is True,
                "propagation": mount.get("Propagation", ""),
            })
        return sorted(normalized, key=lambda value: (
            value["destination"], value["source"], value["type"]))

    def register_incarnation(self, session_id: str, spawner_session_id: str | None,
                             container_name: str, workspace_root: str,
                             container_workspace: str, *,
                             container_inspect: dict[str, Any] | None = None) -> dict[str, Any]:
        """Authenticate one explicit OpenClaw sandbox registration.

        Durable membership never implies live validation: every cold-loaded
        entry is fully re-inspected before it can be selected by a tool scope.
        """
        if session_id not in self.incarnations and len(self.incarnations) >= MAX_INCARNATIONS:
            raise RuntimeError("incarnation registry capacity exceeded")
        expected_image = os.environ.get("AGENTFS_EXPECTED_IMAGE_ID", "").strip()
        expected_run = os.environ.get("AGENTFS_CONTROLLER_RUN_ID", "").strip()
        if not expected_image or not expected_run:
            raise RuntimeError("controller image/run identity configuration missing")
        container = (container_inspect if container_inspect is not None
                     else self._inspect_container(container_name))
        labels = container.get("Config", {}).get("Labels") or {}
        if container.get("Image") != expected_image:
            raise ValueError("sandbox image ID does not match controller expectation")
        if labels.get("agentsfs.runId") != expected_run:
            raise ValueError("sandbox run label does not match authenticated RPC")
        identity_profile = os.environ.get("AGENTFS_OPENCLAW_SANDBOX_IDENTITY_PROFILE", "session-key-v1")
        if identity_profile == "session-key-v1":
            expected_session_label = session_id
        elif identity_profile == "session-workspace-2026.10.3-v1":
            if not os.path.isabs(workspace_root):
                raise ValueError("candidate sandbox workspace must be absolute")
            if (container.get("HostConfig", {}).get("Init") is not False or
                    labels.get("agentsfs.sandboxInitProfile") != "single-process-v1"):
                raise ValueError("native sandbox init profile differs from actual Docker runtime")
            # Match upstream path.resolve; realpath would change a symlink's
            # ownership namespace. Mount validation below still proves the tree.
            digest = hashlib.sha256(os.path.abspath(workspace_root).encode("utf-8")).hexdigest()[:32]
            expected_session_label = session_id + ":workspace:" + digest
        else:
            raise ValueError("unsupported OpenClaw sandbox identity profile")
        if labels.get("openclaw.sessionKey") != expected_session_label:
            raise ValueError("sandbox session label does not match authenticated RPC")
        workspace = os.path.realpath(workspace_root)
        matching = [mount for mount in self._normalized_mounts(container)
                    if mount["destination"] == os.path.normpath(container_workspace)]
        if len(matching) != 1 or matching[0]["source"] != workspace or not matching[0]["rw"]:
            raise ValueError("sandbox workspace mount does not match registration")
        fingerprint = self._container_incarnation(
            container_name, container_workspace, container_inspect=container)
        families = (
            ("make", ("make",), MAKE_OPTIONAL_WRITERS, (), ()),
            ("gcc", ("gcc", "as"), MAKE_OPTIONAL_WRITERS, (), ()),
            ("clang", ("clang",), MAKE_OPTIONAL_WRITERS, (), ()),
            ("cargo", ("cargo", "rustc"), CARGO_OPTIONAL_WRITERS,
             ("cargo", "rustc"), ("rust-lld",)),
            ("ninja", ("ninja",), MAKE_OPTIONAL_WRITERS, (), ()),
        )
        identities, supported = set(), []
        name_cache: dict[tuple[Any, ...], Any] = {}
        for family, required, optional, rust_required, rust_optional in families:
            writers = self.resolve_writer_identities(
                container_name, required, container_workspace,
                optional_writer_names=optional,
                required_rustup_writer_names=rust_required,
                optional_rustup_writer_names=rust_optional,
                container_inspect=container, name_cache=name_cache)
            if writers:
                identities.update(writers)
                supported.append(family)
        if len(identities) > MAX_SCOPE_WRITERS:
            identities.clear()
            supported.clear()
        writers = [list(value) for value in sorted(identities)]
        prior = self.incarnations.get(session_id)
        assertion = dict(session_id=session_id, spawner_session_id=spawner_session_id,
                         container_name=container_name, container_id=container["Id"],
                         container_workspace=container_workspace,
                         workspace_root=workspace, fingerprint=fingerprint,
                         components=getattr(self, "_identity_components", {}),
                         writers=writers, families=supported)
        if prior:
            if prior.get("revoked"):
                raise RuntimeError("sandbox incarnation authority was revoked")
            for key in ("spawner_session_id", "container_name", "container_id",
                        "container_workspace", "workspace_root", "fingerprint", "writers"):
                if prior.get(key) != assertion[key]:
                    self._invalidate_admission()
                    prior["revoked"] = True
                    prior["validated"] = False
                    self._journal("incarnation-revoked", session_id=session_id, reason=key)
                    self._save()
                    raise RuntimeError("registered sandbox incarnation changed")
        # Restore resets the kernel's manifest registry and observation epoch.
        # Recovery/owner-start preparation must finish before publishing fresh
        # positive writer authority; a durable inode tuple alone is not a live
        # kernel manifest binding.
        if (not self._evidence_enabled or self._owner_restarted or
                self.recovery_descriptor_generation is not None):
            self.ensure_evidence(workspace)
        if prior and self._incarnation_manifest_current(prior):
            # Revalidation of an unchanged incarnation changes no durable state.
            self._manifest_cache = prior
            return {key: prior[key] for key in
                    ("incarnation_id", "manifest_id", "manifest_version")}
        reused = next((value for value in self.incarnations.values()
                       if self._incarnation_manifest_current(value) and value.get("writers") == writers), None)
        if reused:
            manifest_id = int(reused["manifest_id"])
            manifest_version = int(reused["manifest_version"])
            manifest_session = reused["manifest_session_id"]
            manifest_epoch = reused["manifest_observation_epoch"]
        else:
            manifest_version = max(
                [int(value.get("manifest_version", 0)) for value in self.incarnations.values()],
                default=0) + 1
            args = ["manifest-register", str(manifest_version)]
            for identity in sorted(identities):
                args.extend(("--writer", ":".join(map(str, identity))))
            response = self._evidence_call(args)
            manifest_id = int(response["manifest_id"])
            manifest_session = response.get("session_id")
            manifest_epoch = response.get("observation_epoch")
            if (manifest_id <= 0 or int(response["manifest_version"]) != manifest_version or
                    type(manifest_session) is not int or manifest_session != self.session_id or
                    type(manifest_epoch) is not int or manifest_epoch != self.observation_epoch):
                raise RuntimeError("invalid kernel manifest registration")
        incarnation_id = prior["incarnation_id"] if prior else max(
            [int(value.get("incarnation_id", 0)) for value in self.incarnations.values()],
            default=0) + 1
        self.incarnations[session_id] = {
            **assertion, "incarnation_id": incarnation_id,
            "manifest_id": manifest_id, "manifest_version": manifest_version,
            "manifest_session_id": manifest_session, "manifest_observation_epoch": manifest_epoch,
            "validated": True, "revoked": False,
        }
        self._manifest_cache = self.incarnations[session_id]
        self._journal("incarnation-registered", **self.incarnations[session_id])
        self._save()
        return dict(incarnation_id=incarnation_id, manifest_id=manifest_id,
                    manifest_version=manifest_version)

    def _incarnation_manifest_current(self, incarnation: dict[str, Any]) -> bool:
        return (incarnation.get("validated") is True and not incarnation.get("revoked") and
                self.session_id > 0 and self.observation_epoch > 0 and
                incarnation.get("manifest_session_id") == self.session_id and
                incarnation.get("manifest_observation_epoch") == self.observation_epoch)

    def revalidate_incarnation(self, session_id: str, container_name: str,
                               workspace_root: str,
                               container_workspace: str) -> dict[str, Any]:
        incarnation = self.incarnations.get(session_id)
        if not incarnation:
            raise RuntimeError("sandbox incarnation is not registered")
        container = None
        try:
            container = self._inspect_container(container_name)
            refreshed = self.register_incarnation(
                session_id, incarnation.get("spawner_session_id"), container_name,
                workspace_root, container_workspace, container_inspect=container)
            return {**refreshed, "persistent_only": False,
                    "_container_inspect": container}
        except (OSError, KeyError, TypeError, ValueError, RuntimeError,
                subprocess.SubprocessError) as exc:
            if not incarnation.get("revoked"):
                self._invalidate_admission()
                incarnation["revoked"] = True
                incarnation["validated"] = False
                self._journal("incarnation-revoked", session_id=session_id,
                              reason=str(exc))
                self._save()
            result = {
                **{key: incarnation[key] for key in
                   ("incarnation_id", "manifest_id", "manifest_version")},
                "persistent_only": True,
            }
            if container is not None:
                result["_container_inspect"] = container
            return result

    def _fence_writer_manifest(self, **diagnostic: Any) -> bool:
        # One immutable manifest per mount session. Discard cached authority,
        # retain negative history and required PINs, and keep saving available.
        self._invalidate_admission()
        self._journal("manifest-invalidation", **diagnostic)
        self._manifest_cache = None
        self._save()
        return False

    def register_writer_manifest(self, container_name: str | None,
                                 container_workspace: str, *,
                                 container_inspect: dict[str, Any] | None = None) -> bool:
        """Resolve reviewed native families once, before releasing any task scope.

        Reuse requires identical process, namespace, root and immutable mount
        layout. A changed incarnation fences ADD for this task; it cannot erase
        negative history. False means drain-only execution remains available.
        Missing/unsafe families contribute no identities.
        """
        if self.controller_admission_loss:
            return False
        if container_name and container_inspect is None:
            container_inspect = self._inspect_container(container_name)
        fingerprint = (self._container_incarnation(
            container_name, container_workspace, container_inspect=container_inspect
        ) if container_name else None)
        if self._manifest_cache and self._manifest_cache["fingerprint"] == fingerprint:
            return True
        if self._manifest_cache:
            return self._fence_writer_manifest(changed_components=[
                key for key, value in self._identity_components.items()
                if self._manifest_cache.get("components", {}).get(key) != value])
        families = (
            ("make", ("make",), MAKE_OPTIONAL_WRITERS, (), ()),
            ("gcc", ("gcc", "as"), MAKE_OPTIONAL_WRITERS, (), ()),
            ("clang", ("clang",), MAKE_OPTIONAL_WRITERS, (), ()),
            ("cargo", ("cargo", "rustc"), CARGO_OPTIONAL_WRITERS,
             ("cargo", "rustc"), ("rust-lld",)),
            ("ninja", ("ninja",), MAKE_OPTIONAL_WRITERS, (), ()),
        )
        identities = set()
        supported = []
        name_cache: dict[tuple[Any, ...], Any] = {}
        for name, required, optional, rust_required, rust_optional in families:
            writers = (self.resolve_writer_identities(
                container_name, required, container_workspace,
                optional_writer_names=optional,
                required_rustup_writer_names=rust_required,
                optional_rustup_writer_names=rust_optional,
                container_inspect=container_inspect, name_cache=name_cache,
            ) if container_name else None)
            if writers:
                identities.update(writers)
                supported.append(name)
        overflow = len(identities) > MAX_SCOPE_WRITERS
        if overflow:
            # Do not silently truncate a family/backend set.
            identities.clear()
            supported.clear()
        if self._registered_manifest:
            registered = self._registered_manifest
            if (registered.get("session_id") != self.session_id or
                    registered.get("fingerprint") != fingerprint or
                    registered.get("writers") != [list(item) for item in sorted(identities)]):
                return self._fence_writer_manifest(reason="live manifest revalidation failed")
            # Stage 1 has no manifest replacement ioctl. Re-resolve every
            # identity after owner restart, then reuse only the identical set.
            self._manifest_cache = registered
            self._journal("writer-manifest-revalidated", writer_policy_version=self.writer_policy_version)
            self._save()
            return True
        self.writer_policy_version += 1
        args = ["manifest", str(self.writer_policy_version)]
        for identity in sorted(identities):
            args.extend(("--writer", ":".join(map(str, identity))))
        self._evidence_call(args)
        self._manifest_cache = {"fingerprint": fingerprint, "families": supported,
                                "writers": sorted(identities),
                                "container_name": container_name,
                                "container_id": container_inspect["Id"] if container_inspect else None,
                                "container_workspace": container_workspace,
                                "components": getattr(self, "_identity_components", {})}
        self._registered_manifest = {**self._manifest_cache, "session_id": self.session_id,
                                     "writers": [list(item) for item in sorted(identities)]}
        self._journal("writer-manifest", writer_policy_version=self.writer_policy_version,
                      manifest_version=WRITER_MANIFEST_VERSION, **self._manifest_cache,
                      capacity_exceeded=overflow)
        self._save()
        return True

    def _begin_evidence_scope(self, observation: dict[str, Any]) -> None:
        if observation.get("persistent_only"):
            # Still attach and drain the actual tool cgroup. A sibling or a
            # fenced incarnation must never receive the cached writer authority.
            return
        scope_id = int(observation["scope_id"])
        if observation.get("manifest_id"):
            result = self._evidence_call(["scope-begin", str(scope_id),
                str(observation["manifest_id"]), str(observation["manifest_version"]),
                "--cgroup", str(observation["scope_cgroup_id"])])
        else:
            result = self._evidence_call(["writer-scope-begin", str(scope_id),
                str(self.writer_policy_version), "--cgroup",
                str(observation["scope_cgroup_id"])])
        if (result.get("scope_id") != scope_id or
                (observation.get("manifest_id") and
                 (result.get("manifest_id") != observation["manifest_id"] or
                  result.get("manifest_version") != observation["manifest_version"])) or
                (not observation.get("manifest_id") and
                 result.get("writer_policy_version") != self.writer_policy_version) or
                result.get("baseline") != result.get("mutation_seq")):
            raise ValueError("invalid atomic scope baseline")
        self.admission_disabled |= bool(int(result["status"]) & 1)
        observation.update(result)
        observation["kernel_scope_started"] = True
        self._write_observation(observation["call_id"], observation)
        # An audit record of the kernel's scope baseline: replay ignores it and
        # a guest crash discards the scope with the mount session. Tool end's
        # first snapshot fsyncs it with the journal; nothing changed here needs
        # a snapshot before the tool runs.
        self._journal_deferred("scope-begin", **result, call_id=observation["call_id"])

    def _end_evidence_scope(self, observation: dict[str, Any]) -> None:
        if observation.get("manifest_id"):
            self._evidence_call(["scope-end", str(observation["scope_id"]),
                           str(observation["manifest_id"]),
                           str(observation["manifest_version"])])
        else:
            self._evidence_call(["writer-scope-end", str(observation["scope_id"]),
                           str(observation["writer_policy_version"])])
        self.sealed_scope = {"scope_id": observation["scope_id"],
                             "writer_policy_version": observation.get(
                                 "manifest_version", observation["writer_policy_version"]),
                             **({"manifest_id": observation["manifest_id"],
                                 "manifest_version": observation["manifest_version"]}
                                if observation.get("manifest_id") else {})}
        self._save(durable=False)

    @staticmethod
    def _scope_ack_args(sealed: dict[str, Any]) -> list[str]:
        if sealed.get("manifest_id"):
            return ["scope-ack", str(sealed["scope_id"]),
                    str(sealed["manifest_id"]), str(sealed["manifest_version"])]
        return ["writer-scope-ack", str(sealed["scope_id"]),
                str(sealed["writer_policy_version"])]

    def ensure_mount_session(self, mount: str) -> bool:
        """Bind a fresh controller or detect that cold recovery is required."""
        if not self._recovery_complete:
            if not self.recovery_required:
                self.recovery_required = True
                self._save()
            return False
        tool = os.environ.get("AGENTFS_POLICY_TOOL", "agentfs-policy")
        try:
            with _cost("policy_call"):
                result = subprocess.run(
                    [tool, "status", mount], check=False,
                    capture_output=True, text=True, timeout=5,
                )
            if result.returncode != 0:
                return False
            status = json.loads(result.stdout)
            if not isinstance(status, dict):
                return False
            live_session = int(status.get("session_id", 0))
            live_epoch = int(status.get("policy_epoch", -1))
            live_rules = int(status.get("nr_rules", -1))
            kernel_recovery = int(status.get("recovery_required", 0))
            if (live_session <= 0 or live_epoch < 0 or live_rules < 0 or
                    kernel_recovery not in {0, 1}):
                return False
        except (OSError, TypeError, ValueError, subprocess.TimeoutExpired):
            return False

        if not self.session_id:
            clean = (
                self.epoch == 0 and live_epoch == 0 and live_rules == 0 and
                not kernel_recovery and not self.roots and
                not self._policy_intents and not self._committed_routes
            )
            if not clean:
                self.recovery_required = True
                self._save()
                return False
            self.session_id = live_session
            self.recovery_required = False
            self._save()
            return True

        expected_rules = sum(
            route.get("operation") != "remove"
            for route in self._committed_routes.values()
        )
        if (live_session != self.session_id or live_epoch != self.epoch or
                live_rules != expected_rules or kernel_recovery or
                self.recovery_required):
            if not self.recovery_required:
                self.recovery_required = True
                self._save()
            return False
        return True

    def observe_start(self, call_id: str, cwd: str, argv: list[str],
                      roots: list[str] = (), root_scopes=None, *, plan=None) -> None:
        """Legacy diagnostic entry point has no scope/baseline admission authority."""
        self._write_observation(call_id, {"call_id": call_id, "cwd": cwd,
                                         "argv": argv})

    def observe_tool_start(self, call_id: str, tool_name: str,
                           params: dict[str, Any], workspace_root: str,
                           container_workspace: str, sandbox_container: str | None = None,
                           scope_control_enabled: bool = True,
                           session_id: str | None = None,
                           incarnation_selection: dict[str, Any] | None = None) -> dict[str, Any]:
        if tool_name not in DIRECT_MUTATION_TOOLS and tool_name != "exec":
            return {"ok": True, "ignored": True}
        mount = os.environ.get("AGENTFS_MNT", "/mnt/overlay")
        # Validate namespace containment independently of command text.
        _mount_relative_output("validation", workspace_root, mount)
        observation = {"call_id": call_id, "tool_name": tool_name,
                       "workspace_root": workspace_root,
                       "container_workspace": container_workspace,
                       "sandbox_container": sandbox_container,
                       "metadata": _mutation_metadata(params)}
        if tool_name in DIRECT_MUTATION_TOOLS:
            observation["mutation_boundary"] = True
        self._write_observation(call_id, observation)
        if not self.ensure_mount_session(mount):
            observation["mount_session_unavailable"] = True
            self._write_observation(call_id, observation)
            return {"ok": False, "error": "mount session recovery required", "recovery_required": True}
        try:
            self.ensure_evidence(mount, durable=False)
            if self.sealed_scope:
                raise RuntimeError("previous sealed scope has not been durably acknowledged")
            if tool_name in DIRECT_MUTATION_TOOLS:
                return {"ok": True}
            if session_id is None:
                # Standalone diagnostic/controller callers retain the
                # one-shot manifest ABI. The authenticated common service
                # always supplies a session and cannot take this path.
                container_inspect = (self._inspect_container(sandbox_container)
                                     if sandbox_container else None)
                manifest_valid = self.register_writer_manifest(
                    sandbox_container, container_workspace,
                    container_inspect=container_inspect)
                observation["persistent_only"] = not manifest_valid
                observation["scope_id"] = self._allocate_scope_id()
                observation["writer_policy_version"] = self.writer_policy_version
                self._write_observation(call_id, observation)
                if sandbox_container and self.scope_control_root is not None and scope_control_enabled:
                    configured = self._setup_per_tool_scope(
                        call_id, sandbox_container, self.next_scope_id, observation,
                        container_inspect=container_inspect)
                    if configured is not None:
                        return {"ok": True, "scope_id": self.next_scope_id,
                                "persistent_only": observation["persistent_only"],
                                **configured}
                raise RuntimeError("per-tool cgroup handshake unavailable")
            selection = incarnation_selection or self.revalidate_incarnation(
                session_id or "", sandbox_container or "", workspace_root,
                container_workspace)
            container_inspect = selection.get("_container_inspect")
            if container_inspect is None and sandbox_container:
                container_inspect = self._inspect_container(sandbox_container)
            observation.update({key: value for key, value in selection.items()
                                if not key.startswith("_")})
            observation["writer_policy_version"] = observation["manifest_version"]
            observation["scope_id"] = self._allocate_scope_id()
            self._write_observation(call_id, observation)
            if sandbox_container and self.scope_control_root is not None and scope_control_enabled:
                configured = self._setup_per_tool_scope(call_id, sandbox_container,
                                                        self.next_scope_id, observation,
                                                        container_inspect=container_inspect)
                if configured is not None:
                    return {"ok": True, "scope_id": self.next_scope_id,
                            "persistent_only": observation["persistent_only"], **configured}
            raise RuntimeError("per-tool cgroup handshake unavailable")
        except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            observation["kernel_scope_failed"] = True
            self._write_observation(call_id, observation)
            return {"ok": False, "error": f"AgentFS execution scope unavailable: {exc}"}

    def _allocate_scope_id(self) -> int:
        """Return the next scope ID; SCOPE_BEGIN must never reuse one.

        The previous checkpoint's durable ACK snapshot normally reserved it,
        and that checkpoint ended with every snapshot committed, so only state
        changed since then is written here, without a commit of its own.
        Otherwise the new ID is committed before SCOPE_BEGIN.
        """
        reserved = self._reserved_scope_id
        self._reserved_scope_id = None
        if reserved is not None and reserved == self.next_scope_id:
            self._save(durable=False)
        else:
            self.next_scope_id += 1
            self._save()
        return self.next_scope_id

    def pin_roots_before_tools(self, mount: str, roots: Iterable[str]) -> None:
        """Apply controller-owned persistent exceptions before tools can run."""
        if self.mode != "dynamic":
            return
        paths = sorted({validate_root(path) for path in roots})
        if len(paths) > 128:
            raise ValueError("too many persistent root overrides")
        for path in paths:
            inherited_owner = "upper"
            for route in self._committed_routes.values():
                if route["operation"] == "add" and (route["path"] == path or
                    (route["scope"] == "subtree" and path.startswith(route["path"] + "/"))):
                    inherited_owner = "sidecar"
            covered_pin = any(
                route["operation"] == "pin" and (route["path"] == path or
                (route["scope"] == "subtree" and path.startswith(route["path"] + "/")))
                for route in self._committed_routes.values()
            )
            if covered_pin or any(path.startswith(parent + "/") for parent in paths if parent != path):
                continue
            state = self.roots.get(path) or RootState(
                path=path, physical_owner=inherited_owner, desired_owner=inherited_owner)
            if state.scope != "subtree":
                raise ValueError("persistent root override conflicts with exact-file rule")
            if self._committed_routes.get(path, {}).get("operation") == "pin":
                continue
            state.desired_owner = "upper"
            state.policy_dirty = True
            state.hold_taint()
            self.roots[path] = state
        delta = self.pending_delta()
        if any(item["operation"] != "pin" for item in delta):
            raise RuntimeError("startup PIN cannot apply unrelated ADD intents")
        tool = os.environ.get("AGENTFS_POLICY_TOOL", "agentfs-policy")
        for index in range(0, len(delta), 16):
            batch = delta[index:index + 16]
            self._journal_pending_delta(batch)
            command = [tool, "batch", "--session", str(self.session_id),
                       "--expected-epoch", str(self.epoch)]
            for item in batch:
                command += ["--entry", "pin", "--subtree", item["path"],
                            str(item["expected_summary_seq"]), str(item["expected_root_id"]),
                            item["request_id"]]
            command += ["--mount", mount]
            result = subprocess.run(command, check=True, capture_output=True, text=True)
            outcome = json.loads(result.stdout)
            self.record_policy_outcome(int(outcome["policy_epoch"]), outcome)
            if any(item["result"] != 1 for item in outcome["results"]):
                raise RuntimeError("required startup PIN was rejected")

    def invalidate_prefetch(self, call_id: str) -> None:
        """Retain paging uncertainty until the authoritative tool-end pass."""
        batch = self._prefetched.setdefault(call_id, {
            "session_id": self.session_id, "cursor": self.cursor,
            "entries": {}, "complete": False,
        })
        batch["complete"] = False

    def prefetch_active_tool(self, call_id: str) -> dict[str, Any]:
        observation = _load_json(self._scope_path(call_id), None)
        if not observation or not self.session_id:
            return {"read_cursor": self.cursor, "changed_roots": 0, "complete": True}
        batch = self._prefetched.setdefault(call_id, {
            "session_id": self.session_id, "cursor": self.cursor,
            "entries": {}, "complete": True,
        })
        self._summary_complete = True
        pages = self.read_summary_pages(os.environ.get("AGENTFS_MNT", "/mnt/overlay"),
                                        cursor=batch["cursor"], max_pages=1)
        batch["complete"] &= self._summary_complete and batch["session_id"] == self.session_id
        for item in pages:
            if len(batch["entries"]) >= MAX_EVIDENCE_RECORDS and item["root_id"] not in batch["entries"]:
                batch["complete"] = False
                break
            batch["entries"][item["root_id"]] = item
            batch["cursor"] = max(batch["cursor"], item["last_mutation_seq"])
        return {"read_cursor": batch["cursor"], "changed_roots": len(pages),
                "complete": batch["complete"]}

    def observe_tool_end(self, call_id: str, success: bool) -> dict[str, Any]:
        self._close_attach_worker(call_id)
        observation = _load_json(self._scope_path(call_id), None)
        if observation is None:
            raise ValueError(f"unknown call id: {call_id}")
        mount = os.environ.get("AGENTFS_MNT", "/mnt/overlay")
        self._summary_complete = True
        prefetched = self._prefetched.pop(call_id, None)
        if prefetched and (not prefetched["complete"] or prefetched["session_id"] != self.session_id):
            self._summary_complete = False
        self._mark_scope_boundary(call_id, "drain_started_ns")
        drained = bool(observation.get("mutation_boundary")) or self.drain_tool_scope(observation)
        self._mark_scope_boundary(call_id, "drain_completed_ns")
        # A cancelled tool was drained before its end (drain_cancelled_tool):
        # the background-writer violation recorded then still stands.
        if observation.get("scope_background_violation"):
            drained = False
        if not drained:
            observation["scope_drain_failed"] = True
            self._summary_complete = False
        # Seal first. Final export then sees the scope's definitive health and
        # no longer mistakes an asynchronous completion for producer evidence.
        if observation.get("kernel_scope_started"):
            try:
                self._end_evidence_scope(observation)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                observation["kernel_scope_end_failed"] = True
                self._summary_complete = False
        self._write_observation(call_id, observation)
        analysis_started_ns = time.monotonic_ns()
        # Full stable-ID export includes zero-mutation health invalidations and
        # tombstones. Prefetch is tentative only, never a substitute for this.
        summaries = self.read_summary_pages(mount, export_all=True)
        exceptions = self.read_exception_pages(mount)
        if observation.get("kernel_scope_started"):
            self.read_discovery(mount, int(observation["scope_id"]))
        self._mark_scope_boundary(call_id, "cleanup_started_ns")
        self._cleanup_tool_scope(observation)
        self._mark_scope_boundary(call_id, "cleanup_completed_ns")
        boundary = self._scope_boundary.get(call_id)
        if boundary is not None:
            boundary.update(attached=bool(observation.get("scope_attached")),
                            attach_error=observation.get("scope_attach_error"),
                            background_violation=bool(observation.get("scope_background_violation")),
                            background_killed=int(observation.get("scope_background_killed", 0)))
        return self.observe_end(call_id, 0 if success else 1, summaries,
                                exceptions=exceptions,
                                summary_complete=self._summary_complete and drained,
                                _analysis_started_ns=analysis_started_ns)

    def read_summary_pages(self, mount: str, *, cursor: int | None = None,
                           max_pages: int = MAX_EVIDENCE_PAGES, export_all: bool = False) -> list[dict[str, Any]]:
        """Read the evidence ABI, including a full ID export whenever health changes.

        Only the final quiescent export grants authority. Repeated IDs from
        concurrent mutation paging replace older positive fields; negatives
        remain sticky when merged into state, short of a legal rebirth
        (consume_summaries).
        """
        records = {}
        cursor = (0 if export_all else self.cursor) if cursor is None else cursor
        seen_health = None
        for _ in range(max_pages):
            try:
                payload = self._evidence_call(["evidence", "--cursor", str(cursor),
                                        *(["--all"] if export_all else [])], mount)
                health = int(payload["health_seq"])
                self.admission_disabled |= bool(int(payload["status"]) & 1)
                if not export_all and health != self.health_seq and max_pages != 1:
                    return self.read_summary_pages(mount, export_all=True)
                if seen_health is not None and health != seen_health:
                    raise ValueError("evidence health changed during export")
                seen_health = health
                page = payload["entries"]
                if not isinstance(page, list) or len(page) > SUMMARY_PAGE_SIZE:
                    raise ValueError("invalid evidence page")
                page_cursor = cursor
                for item in page:
                    if "path_hex" in item:
                        item["path"] = os.fsdecode(bytes.fromhex(item["path_hex"]))
                    validate_root(item["path"])
                    for key in ("root_id", "incarnation", "birth_scope", "writer_policy_version",
                                "last_mutation_seq", "last_producer_seq", "last_producer_scope",
                                "health_seq", "flags", "presence", "type"):
                        if type(item.get(key)) is not int or not 0 <= item[key] <= U64_MAX:
                            raise ValueError("invalid evidence record")
                    if item["root_id"] <= 0 or item["type"] not in (1, 2):
                        raise ValueError("invalid evidence identity/type")
                    position = item["root_id"] if export_all else item["last_mutation_seq"]
                    if position <= page_cursor:
                        raise ValueError("evidence cursor is not increasing")
                    page_cursor = position
                    records[item["root_id"]] = item
                next_cursor = int(payload["next_cursor"])
                if next_cursor != page_cursor:
                    raise ValueError("evidence cursor skips records")
                cursor = next_cursor
                if len(records) > MAX_EVIDENCE_RECORDS:
                    raise ValueError("evidence capacity exceeded")
                if len(page) < SUMMARY_PAGE_SIZE:
                    if export_all:
                        self.health_seq = health
                    break
            except (OSError, KeyError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
                self._summary_complete = False
                break
        else:
            if max_pages != 1:
                self._summary_complete = False
        return sorted(records.values(), key=lambda item: (item["last_mutation_seq"], item["root_id"]))

    def read_exception_pages(self, mount: str, *, max_pages: int = 65) -> list[dict[str, Any]]:
        """Read one complete stable-ID snapshot of preservation obligations."""
        records: dict[int, dict[str, Any]] = {}
        cursor = 0
        seen_mutation = None
        seen_health = None
        for _ in range(max_pages):
            try:
                payload = self._evidence_call(
                    ["exceptions", "--cursor", str(cursor)], mount
                )
                mutation = int(payload["mutation_seq"])
                health = int(payload["health_seq"])
                self.admission_disabled |= bool(int(payload["status"]) & 1)
                if ((seen_mutation is not None and mutation != seen_mutation) or
                        (seen_health is not None and health != seen_health)):
                    raise ValueError("exception export changed during paging")
                seen_mutation, seen_health = mutation, health
                page = payload["entries"]
                if not isinstance(page, list) or len(page) > SUMMARY_PAGE_SIZE:
                    raise ValueError("invalid exception page")
                page_cursor = cursor
                for raw in page:
                    item = dict(raw)
                    if "path_hex" in item:
                        item["path"] = os.fsdecode(bytes.fromhex(item["path_hex"]))
                    exception = ExceptionState.from_json(item)
                    if exception.exception_id <= page_cursor:
                        raise ValueError("exception cursor is not increasing")
                    if (exception.exception_id in records and
                            records[exception.exception_id] != exception.to_json()):
                        raise ValueError("exception identity changed during export")
                    page_cursor = exception.exception_id
                    records[exception.exception_id] = exception.to_json()
                next_cursor = int(payload["next_cursor"])
                if next_cursor != page_cursor:
                    raise ValueError("exception cursor skips records")
                cursor = next_cursor
                if len(records) > MAX_EVIDENCE_EXCEPTIONS:
                    raise ValueError("exception capacity exceeded")
                if len(page) < SUMMARY_PAGE_SIZE:
                    break
            except (OSError, KeyError, ValueError, TypeError, RuntimeError,
                    subprocess.SubprocessError):
                self._summary_complete = False
                break
        else:
            self._summary_complete = False
        return [records[number] for number in sorted(records)]

    def read_discovery(self, mount: str, scope_id: int) -> None:
        """Export coverage only. Telemetry loss never changes admission evidence."""
        buckets = []
        cursor = 0
        try:
            for _ in range(5):
                payload = self._evidence_call(["telemetry", "--cursor", str(cursor)], mount)
                if payload["scope_id"] != scope_id or not 0 <= payload["nr_buckets"] <= 64:
                    raise ValueError("invalid discovery scope/capacity")
                page = payload["buckets"]
                if not isinstance(page, list) or len(page) > 16:
                    raise ValueError("invalid discovery page")
                buckets.extend(page)
                next_cursor = int(payload["next_cursor"])
                if next_cursor != cursor + len(page):
                    raise ValueError("invalid discovery cursor")
                if next_cursor == payload["nr_buckets"]:
                    self.discovery = {**payload, "buckets": buckets, "complete": True,
                                      "admission_input": False}
                    break
                if next_cursor <= cursor:
                    raise ValueError("discovery cursor did not advance")
                cursor = next_cursor
            else:
                raise ValueError("discovery export exceeded capacity")
        except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            self.discovery = {"scope_id": scope_id, "complete": False,
                              "loss": str(exc), "admission_input": False}
        self._journal_deferred("discovery", **self.discovery)

    def read_policy_stats(self, mount: str) -> dict[str, int]:
        caps = self._evidence_call(["caps"], mount)
        status = self._policy_status(mount)
        self.admission_disabled |= bool(int(caps["status"]) & 1)
        return {**caps, **status, "scope_active": bool(caps["status"] & 2),
                "pending_entries": int(status.get("pending_entries", 0))}

    def checkpoint_reconcile(self, mount: str) -> dict[str, Any]:
        """Late reconciliation is PIN-only, including H changes with no new M."""
        if not self.ensure_mount_session(mount):
            raise RuntimeError("mount policy session requires recovery")
        stats = self.read_policy_stats(mount)
        if stats["scope_active"] or stats["pending_entries"] or stats["recovery_required"]:
            raise RuntimeError("dynamic policy is not quiescent")
        if stats["mutation_seq"] < self.cursor:
            self.recovery_required = True
            self._save()
            raise RuntimeError("kernel mutation sequence is behind controller cursor")
        changed = stats["mutation_seq"] != self.cursor or stats["health_seq"] != self.health_seq
        if changed:
            self._summary_complete = True
            records = self.read_summary_pages(mount, export_all=True)
            exceptions = self.read_exception_pages(mount)
            if not self._summary_complete:
                self._invalidate_admission()
                self._save()
                raise RuntimeError("kernel evidence gap was not consumed completely")
            high_water = max([self.cursor, *(r["last_mutation_seq"] for r in records)])
            if high_water != stats["mutation_seq"]:
                raise RuntimeError("kernel evidence gap was not consumed completely")
            consumed, paths = self.consume_summaries(records, persist=False)
            self.consume_exceptions(exceptions, persist=False)
            self._add_telemetry("summary_entries_consumed", consumed)
            self._add_telemetry("changed_root_events", len(paths))
            self._save()
        return {"ok": True, "reconciled": changed, "cursor": self.cursor,
                # summary_seq is the existing resident save interface, now M.
                "summary_seq": stats["mutation_seq"],
                "mutation_seq": stats["mutation_seq"], "stats": stats}

    def wait_for_idle(self, timeout_ms: int) -> bool:
        """Wait until asynchronous tool-end workers have consumed scopes.

        A scope file is created before tool execution and is removed only
        after its summary and controller state have been durably saved. The
        checkpoint hook uses this marker as the completion token, so it never
        needs to rescan the workspace or guess whether a worker is still
        publishing a policy delta.
        """
        timeout_ms = max(0, int(timeout_ms))
        deadline = time.monotonic() + timeout_ms / 1000.0
        while True:
            markers = list(self.state_dir.glob("scope-*.json"))
            for marker in markers:
                observation = _load_json(marker, None)
                if (not isinstance(observation, dict) or
                        not observation.get("scope_drain_blocked")):
                    continue
                if not self.drain_tool_scope(observation):
                    continue
                self._cleanup_tool_scope(observation)
                marker.unlink(missing_ok=True)
            if not any(self.state_dir.glob("scope-*.json")):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)

    def _invalidate_admission(self) -> None:
        self.admission_disabled = True
        self.controller_admission_loss = True
        for state in self.roots.values():
            state.hold_taint(SUMMARY_AMBIGUOUS | SUMMARY_TAINTED)
            if state.physical_owner == "sidecar":
                state.desired_owner = "upper"
                state.policy_dirty = True
            elif state.desired_owner == "sidecar":
                state.desired_owner = "upper"
                state.policy_dirty = False

    def _pending_evictions(self) -> list[RootState]:
        """Committed ADD routes marked for eviction, by path; none unless the
        kernel takes EVICT (CAP_EVICT)."""
        if not self._evict_supported:
            return []
        return sorted(
            (self.roots[path] for path, route in self._committed_routes.items()
             if route["operation"] == "add" and path in self.roots and self.roots[path].evict and
             not self.roots[path].tainted and self.roots[path].desired_owner == "sidecar" and
             not self.roots[path].released),
            key=lambda state: state.path)

    def _update_route_ewma(self, changed: set[str], allocated) -> None:
        """One save: each committed ADD route's EWMAs take the allocated bytes
        it holds now if its summary changed in this tool, and 0 otherwise; the
        deviation from the mean before the mean moves."""
        for path, route in self._committed_routes.items():
            state = self.roots.get(path)
            if route["operation"] != "add" or state is None:
                continue
            written = max(0, allocated(state)) * 512 if path in changed else 0
            if written and self.replacement_policy in ("lru", "lru-write"):
                state.route_written_at = self.telemetry["tool_end_count"] + 1
            state.route_dev = (REPLACE_ALPHA * abs(written - state.route_ewma) +
                               (1 - REPLACE_ALPHA) * state.route_dev)
            state.route_ewma = REPLACE_ALPHA * written + (1 - REPLACE_ALPHA) * state.route_ewma

    def _mark_dead_routes(self) -> list[dict[str, Any]]:
        """Mark for eviction each committed ADD route whose root the kernel
        reports absent and the mount confirms gone. The kernel checks again:
        EVICT moves live objects back, and for a dead route verifies the
        persistent layers, masking a visible older name."""
        marked = []
        for path, route in sorted(self._committed_routes.items()):
            state = self.roots.get(path)
            if (route["operation"] != "add" or state is None or state.evict or state.tainted or
                    state.policy_dirty or state.desired_owner != "sidecar" or
                    state.presence != PRESENCE_ABSENT or state.released):
                continue
            if route["scope"] == "subtree" and any(
                    other.startswith(path + "/") and other_route["operation"] != "pin"
                    for other, other_route in self._committed_routes.items()):
                continue
            try:
                os.lstat(os.path.join(self._mount, path))
                continue
            except (FileNotFoundError, NotADirectoryError):
                pass
            except OSError:
                continue
            state.evict = "dead"
            marked.append({"path": path, "reason": "dead"})
        return marked

    @contextmanager
    def _stat_scope(self):
        """Within it, each path in the mount is lstat'ed once (_lstat)."""
        if self._stat_cache is not None:
            yield
            return
        self._stat_cache, self._route_units_memo = {}, None
        try:
            yield
        finally:
            self._stat_cache, self._route_units_memo = None, None

    def _lstat(self, path: str) -> os.stat_result | None:
        cache = self._stat_cache
        if cache is not None and path in cache:
            return cache[path]
        try:
            metadata = os.lstat(os.path.join(self._mount, path))
        except OSError:
            metadata = None
        if cache is not None:
            cache[path] = metadata
        return metadata

    def _object_identity(self, path: str) -> tuple[int, int, int] | None:
        """(st_dev, st_ino, st_nlink) of a regular file in the mount, or None."""
        metadata = self._lstat(path)
        if metadata is None or not stat.S_ISREG(metadata.st_mode):
            return None
        return metadata.st_dev, metadata.st_ino, metadata.st_nlink

    def _allocate(self, eligible: list[RootState], allocated, changed: set[str],
                  candidates: list[dict[str, Any]], evictions: list[dict[str, Any]]) -> None:
        """A tool end's route decisions: dead routes, then the eligible
        candidates largest first, replacing routes when the table is full."""
        replacing = self.mode == "dynamic" and self._evict_supported
        if replacing:
            measured: dict[str, int] = {}
            measure = allocated

            def allocated(state: RootState) -> int:  # once per path and tool end
                if state.path not in measured:
                    measured[state.path] = measure(state)
                return measured[state.path]
            self._update_route_ewma(changed, allocated)
            if not self.admission_disabled:
                evictions += self._mark_dead_routes()
        # A pending EVICT is committed before every ADD: its route counts free,
        # as does a released route's (D40 III: admitted again, or evicted).
        slots = self.route_limit - len(self._committed_routes) + len(self._pending_evictions())
        slots += sum(1 for path, route in self._committed_routes.items()
                     if route["operation"] == "add" and path in self.roots and self.roots[path].released)
        small_reserve = self.route_limit * SMALL_ROUTE_RESERVE // MAX_ROUTES
        selected_subtrees = []
        pending_pins = [x for x in self.pending_delta() if x["operation"] == "pin"]
        covering_pins = pending_pins + [
            route for route in self._committed_routes.values() if route["operation"] == "pin"
        ]
        slots -= sum(pin["path"] not in self._committed_routes for pin in pending_pins)
        sizes = {state.path: allocated(state) for state in eligible}
        # A multi-name object is one unit, or none (_candidate_units).
        units = self._candidate_units(eligible)
        for members in sorted(units, key=lambda u: (-sizes[u[0].path], u[0].path.count("/"), u[0].path)):
            state = members[0]
            if any(member.path.startswith(root + "/")
                   for member in members for root in selected_subtrees):
                continue
            if any(pin["path"] == member.path or pin["scope"] == "subtree" and
                   member.path.startswith(pin["path"] + "/")
                   for member in members for pin in covering_pins):
                continue
            if any(member.path in self._committed_routes and not member.released
                   for member in members):
                continue
            # An empty file saves nothing; a small file or subtree gets a route
            # only while the table has room to spare. An unreadable size (-1)
            # is no evidence of either and keeps the order alone.
            small = SMALL_ROUTE_BYTES if state.scope == "file" else SMALL_SUBTREE_BYTES
            if state.scope == "file" and sizes[state.path] == 0:
                continue
            if 0 < sizes[state.path] * 512 <= small and slots <= small_reserve:
                continue
            if slots < len(members):
                # A full table: a candidate above the small size may take the
                # routes whose loss is smallest, if it is worth more.
                if (not replacing or self.replacement_policy == "none" or self.admission_disabled or
                        sizes[state.path] * 512 <= small):
                    continue
                victims = self._replacement_victims(
                    members, max(0, sizes[state.path]) * 512, len(members) - slots, allocated)
                if victims is None:
                    continue
                evictions.extend(victims)
                slots += len(victims)
            slots -= len(members)
            for member in members:
                candidate = {"operation": "add", "scope": member.scope, "path": member.path,
                             "expected_summary_seq": member.summary_seq,
                             "expected_root_id": member.root_id}
                if self.mode == "dynamic":
                    member.desired_owner = "sidecar"
                    member.policy_dirty = True
                    member.evict = ""
                    # The birth that admits it is the route's first rewrite,
                    # from a mean of 0: the deviation starts equal to the mean.
                    member.route_ewma = member.route_dev = REPLACE_ALPHA * max(0, sizes[member.path]) * 512
                    if self.replacement_policy in ("fifo", "lru", "lru-write"):
                        member.route_admitted_at = member.route_written_at = self.telemetry["tool_end_count"] + 1
                    candidates.append(candidate)
                if member.scope == "subtree":
                    selected_subtrees.append(member.path)


    def _groups(self, states: Iterable[RootState]) -> list[list[RootState]]:
        """States as units: each exact file of one name alone; with
        CAP_ALIAS_GROUPS, the k names of a multi-name object together, but only
        when all k are among `states` and k <= MAX_ALIAS_GROUP. A name of an
        incomplete group (or of any multi-name object without the capability)
        is in no unit: the kernel moves a group whole or not at all."""
        if not self._alias_groups_supported:
            return [[state] for state in states]
        units: list[list[RootState]] = []
        objects: dict[tuple[int, int], tuple[int, list[RootState]]] = {}
        for state in states:
            identity = self._object_identity(state.path) if state.scope == "file" else None
            if identity is None or identity[2] <= 1:
                units.append([state])
                continue
            objects.setdefault(identity[:2], (identity[2], []))[1].append(state)
        for nlink, members in objects.values():
            if len(members) == nlink <= MAX_ALIAS_GROUP:
                units.append(sorted(members, key=lambda state: state.path))
        return units

    def _candidate_units(self, eligible: list[RootState]) -> list[list[RootState]]:
        """The units a tool end may admit. With CAP_ALIAS_GROUP_IDS (D40 III)
        every unit of _groups(): a multi-name object is admitted whole, and
        the kernel keeps its names one alias group, so a tool that links its
        outputs again on every build (cargo's uplift of target/debug/<bin>
        from deps/) links them inside the sidecar, and a link of a new upper
        object at a name whose route holds no object releases that route
        (_released_evictions). Without it only one-name objects (D40 A, which
        III supersedes on such a kernel): there the names would become routes
        of their own, ovl_link() refuses (EXDEV) a later link between two
        routes or from an upper object onto a route, and such a tool copies
        each file whole. _groups() keeps the names of an object routed
        together for PIN and EVICT either way."""
        units = self._groups(eligible)
        if self._alias_group_ids_supported:
            return units
        return [unit for unit in units if len(unit) == 1]

    def _replacement_victims(self, members: list[RootState], size: int, need: int,
                             allocated) -> list[dict[str, Any]] | None:
        """Online replacement: the committed ADD routes of least loss, whole
        groups at a time, until `need` routes are free, marked for eviction
        when the candidate is worth more than all of them together. The fifo
        and lru policies order the routes by age instead and compare bytes.
        lru-write uses the same write-recency ordering without that byte gate."""
        measured: dict[str, int] = {}

        def held(unit: list[RootState]) -> int:
            # The names of one object hold its bytes once. A subtree's are a
            # walk: measured once per decision.
            if unit[0].path not in measured:
                measured[unit[0].path] = max(0, allocated(unit[0])) * 512
            return measured[unit[0].path]

        def loss(unit: list[RootState]) -> float:
            if self.replacement_policy in ("fifo", "lru", "lru-write"):
                return held(unit)
            return (max(state.route_ewma + REPLACE_DEVIATIONS * state.route_dev for state in unit) *
                    REPLACE_HORIZON + held(unit))

        def order(unit: list[RootState]) -> tuple[Any, str]:
            if self.replacement_policy == "fifo":
                return min(state.route_admitted_at for state in unit), unit[0].path
            if self.replacement_policy in ("lru", "lru-write"):
                return max(state.route_written_at for state in unit), unit[0].path
            return loss(unit), unit[0].path

        def eligible_victim(state: RootState) -> bool:
            route = self._committed_routes.get(state.path)
            if (route is None or route["operation"] != "add" or state.evict or state.tainted or
                    state.policy_dirty or state.desired_owner != "sidecar" or state.released):
                return False
            if any(state.path.startswith(member.path + "/") or member.path.startswith(state.path + "/")
                   for member in members):
                return False
            return not (route["scope"] == "subtree" and any(
                other.startswith(state.path + "/") for other in self._committed_routes))
        if self._route_units_memo is None:
            self._route_units_memo = self._groups(
                self.roots[path] for path, route in self._committed_routes.items()
                if route["operation"] == "add" and path in self.roots)
        pool = sorted((unit for unit in self._route_units_memo if all(map(eligible_victim, unit))), key=order)
        chosen, freed, total = [], 0, 0.0
        for unit in pool:
            if freed >= need:
                break
            chosen.append(unit)
            freed += len(unit)
            total += loss(unit)
        if freed < need:
            return None
        # The candidate's rate: its siblings' (same directory and extension)
        # mean and deviation, lowered by k deviations.
        directory, extension = os.path.dirname(members[0].path), os.path.splitext(members[0].path)[1]
        siblings = [state for unit in pool for state in unit
                    if os.path.dirname(state.path) == directory and
                    os.path.splitext(state.path)[1] == extension and state.route_ewma > 0]
        prior = sum(state.route_ewma for state in siblings) / len(siblings) if siblings else 0.0
        deviation = sum(state.route_dev for state in siblings) / len(siblings) if siblings else 0.0
        value = size + max(0.0, prior - REPLACE_DEVIATIONS * deviation) * REPLACE_HORIZON
        if self.replacement_policy in ("fifo", "lru", "lru-write"):
            value = size
        if self.replacement_policy != "lru-write" and value <= total:
            return None
        victims = []
        for unit in chosen:
            for state in unit:
                state.evict = "replaced"
                # held is what the route holds at this decision, for every
                # policy; each name of an object carries all of it, with its group.
                victims.append({"path": state.path, "reason": "replaced", "for": members[0].path,
                                "loss": int(loss(unit)), "value": int(value), "held": held(unit),
                                **({"group": unit[0].path} if len(unit) > 1 else {})})
        return victims

    def observe_end(self, call_id: str, exit_code: int,
                    summaries: Iterable[dict[str, Any]] = (), *,
                    exceptions: Iterable[dict[str, Any]] | None = None,
                    summary_complete: bool = True,
                    _analysis_started_ns: int | None = None) -> dict[str, Any]:
        started = time.monotonic_ns() if _analysis_started_ns is None else _analysis_started_ns
        observation_path = self._scope_path(call_id)
        observation = _load_json(observation_path, None)
        if observation is None:
            raise ValueError(f"unknown call id: {call_id}")
        records = list(summaries)
        prior_delta_ids = {item["request_id"] for item in self.pending_delta()}
        consumed, changed = self.consume_summaries(records, persist=False)
        if exceptions is not None:
            self.consume_exceptions(exceptions, persist=False)
        if not summary_complete:
            self._invalidate_admission()
        scope_failed = any(observation.get(key) for key in (
            "mount_session_unavailable", "scope_cgroup_unresolved", "kernel_scope_failed",
            "kernel_scope_end_failed", "scope_attach_failed", "scope_drain_failed",
            "scope_background_violation"))
        eligible = []
        if (exit_code == 0 and summary_complete and not scope_failed and
                not self.admission_disabled and observation.get("kernel_scope_started") and
                observation.get("session_id") == self.session_id and
                observation.get("observation_epoch") == self.observation_epoch):
            for record in records:
                state = self.roots[record["path"]]
                if (record["last_producer_scope"] == observation["scope_id"] and
                        record["last_producer_seq"] > observation["baseline"] and
                        record["birth_scope"] == observation["scope_id"] and
                        record["writer_policy_version"] == observation["writer_policy_version"] and
                        record["presence"] == 1 and record["incarnation"] > 0 and
                        record["flags"] & (EVIDENCE_BORN | EVIDENCE_COMPLETE) ==
                            EVIDENCE_BORN | EVIDENCE_COMPLETE and
                        not state.tainted and not record["flags"] & EVIDENCE_REJECT and
                        state.physical_owner != "sidecar"):
                    eligible.append(state)
        # Coalesce only a kernel birth-complete subtree. Existing parents are
        # never inferred from path prefixes or discovery bucket counts. Their
        # unknown metadata/membership leaves exact children as individual routes.
        # The route table is bounded: when eligible outputs outnumber the free
        # slots, the largest take them (an incremental build relinks a few large
        # executables beside many small objects). Size orders only; it grants
        # no authority. A subtree counts all it holds, so it still precedes its
        # descendants; ties keep the shallower path first. An unreadable size
        # orders last. Size also decides two things: an empty exact file gets
        # no route, and one of at most SMALL_ROUTE_BYTES gets one only while
        # more than SMALL_ROUTE_RESERVE routes are free.
        def allocated(state: RootState) -> int:
            root = os.path.join(self._mount, state.path)
            metadata = self._lstat(state.path)
            if metadata is None:
                return -1
            total = metadata.st_blocks
            if state.scope == "subtree":
                for directory, dirs, files in os.walk(root):
                    for name in dirs + files:
                        try:
                            total += os.lstat(os.path.join(directory, name)).st_blocks
                        except OSError:
                            pass
            return total
        candidates = []
        evictions: list[dict[str, Any]] = []
        with self._stat_scope():
            self._allocate(eligible, allocated, changed, candidates, evictions)
        elapsed = max(0, time.monotonic_ns() - started)
        self._add_telemetry("tool_end_count", 1)
        self._add_telemetry("summary_entries_consumed", consumed)
        self._add_telemetry("changed_root_events", len(changed))
        self._add_telemetry("controller_analysis_ns_total", elapsed)
        self.telemetry["controller_analysis_ns_max"] = min(U64_MAX, max(
            self.telemetry["controller_analysis_ns_max"], elapsed))
        current_delta_ids = {item["request_id"] for item in self.pending_delta()}
        self._add_telemetry("policy_delta_entries", len(current_delta_ids - prior_delta_ids))
        # The roots this tool end's summaries left tainted or preserving their
        # range, with the kernel's flags and the controller's: why a PIN follows.
        kernel_flags = {record["path"]: int(record["flags"]) for record in records}
        tainted = [{"path": path, "flags": kernel_flags.get(path, 0), "state_flags": self.roots[path].flags,
                    "root_id": self.roots[path].root_id}
                   for path in sorted(changed)
                   if self.roots[path].tainted or self.roots[path].flags & EVIDENCE_PRESERVE_RANGE]
        self._journal("evidence-decision", call_id=call_id, scope_id=observation.get("scope_id"),
                      baseline=observation.get("baseline"), health_seq=self.health_seq,
                      success=exit_code == 0, complete=summary_complete,
                      admission_disabled=self.admission_disabled,
                      eligible=[r.path for r in eligible], candidates=candidates,
                      evictions=evictions, tainted=tainted[:MAX_DECISION_TAINTED],
                      tainted_total=len(tainted))
        self._save()
        if not observation.get("scope_drain_blocked"):
            observation_path.unlink(missing_ok=True)
        return {"call_id": call_id, "candidates": candidates, "cursor": self.cursor}

    def consume_summaries(self, summaries: Iterable[dict[str, Any]], *,
                          root_scopes=None, persist: bool = True) -> tuple[int, set[str]]:
        consumed = 0
        changed = set()
        for value in summaries:
            seq = int(value["last_mutation_seq"])
            path = validate_root(value["path"])
            scope = {1: "file", 2: "subtree"}[value["type"]]
            state = self.roots.get(path) or RootState(path=path, scope=scope)
            # EXPORT_ALL can return a health-only update at the same M, including
            # reserved zero-sequence records and absent rejection tombstones.
            if seq < state.summary_seq:
                continue
            root_id, record_flags = int(value["root_id"]), int(value["flags"])
            if (state.scope != scope or state.root_id and state.root_id != root_id):
                state.hold_taint(SUMMARY_AMBIGUOUS)
            if state.root_id != root_id:
                # Negative evidence consumed under another identity, or one a
                # recovery expired, is not this record's to replace.
                state.controller_flags |= state.flags & EVIDENCE_REJECT
                state.controller_tainted |= state.tainted
            # A legal rebirth (agentfs_evidence.c, `reborn`): the kernel dropped
            # the old incarnation's unknown history and deletion and gave the
            # same exact-file object a new incarnation born complete in a scope.
            # Only such a record replaces the deletion bits consumed from that
            # object, as the kernel does; every other record merges them, and
            # any other negative bit and the controller's own stay.
            reborn = (scope == "file" and state.scope == "file" and
                      state.root_id == root_id != 0 and seq > state.summary_seq and
                      int(value.get("incarnation", 0)) > state.incarnation and
                      int(value.get("presence", 0)) == PRESENCE_PRESENT and
                      int(value.get("birth_scope", 0)) != 0 and
                      record_flags & (EVIDENCE_BORN | EVIDENCE_COMPLETE) ==
                          EVIDENCE_BORN | EVIDENCE_COMPLETE and
                      not record_flags & EVIDENCE_REJECT)
            negative = state.flags & EVIDENCE_REJECT & ~(EVIDENCE_DELETION if reborn else 0)
            previous = state.to_json()
            state.root_id = root_id
            state.summary_seq = seq
            state.flags = record_flags | negative | state.controller_flags
            for key in ("incarnation", "birth_scope", "writer_policy_version", "last_producer_seq",
                        "last_producer_scope", "health_seq", "presence", "first_foreign_seq"):
                setattr(state, key, int(value.get(key, 0)))
            if value.get("first_foreign_seq"):
                state.first_foreign_reason = int(value.get("first_foreign_reason", 0))
                state.first_foreign_writer = dict(value.get("first_foreign_writer", {}))
            state.physical_owner = owner_name(value.get("physical_owner"), state.physical_owner)
            route = self._committed_routes.get(path, {})
            released = (int(value.get("routing_state", 0) or 0) == POLICY_RELEASED and
                        route.get("operation") == "add")
            if released and not state.released:
                self._journal_deferred("route-released", path=path,
                                       request_id=route.get("request_id"))
            state.released = released
            if self.mode != "dynamic" and state.physical_owner == "sidecar":
                self.recovery_required = True
                self._save()
                raise RuntimeError("non-dynamic observation found unexpected sidecar authority")
            # What the controller holds and the negative bits now in flags; a
            # taint that no rebirth answered stays, as it always did.
            state.tainted = (state.controller_tainted or bool(state.flags & EVIDENCE_REJECT) or
                             state.tainted and not reborn)
            if state.tainted:
                # A committed ADD route is pinned even when its object is
                # already in upper (an unprovable rename into the routed name
                # lands there): the rule must not keep naming the sidecar.
                # A released route's name is in upper already: its rule is
                # evicted instead (_released_evictions).
                if (state.physical_owner == "sidecar" or
                        self._committed_routes.get(path, {}).get("operation") == "add" and
                        not state.released):
                    state.desired_owner = "upper"
                    state.policy_dirty = True
                elif state.desired_owner == "sidecar":
                    state.desired_owner = "upper"
                    state.policy_dirty = False
                # What the taint decided for a routed name (its PIN, a released
                # rule's EVICT, or the PIN already there) is the controller's:
                # no later rebirth takes it back.
                if state.physical_owner == "sidecar" or route:
                    state.controller_tainted = True
            state.content_dirty |= seq > previous["summary_seq"]
            self.roots[path] = state
            self.cursor = max(self.cursor, seq)
            if previous != state.to_json():
                consumed += 1
                changed.add(path)
        if persist:
            self._save()
        return consumed, changed

    def _add_telemetry(self, field: str, value: int) -> None:
        self.telemetry[field] = min(
            U64_MAX, self.telemetry[field] + max(0, int(value))
        )

    def pending_delta(self) -> list[dict[str, Any]]:
        with self._stat_scope():
            return self._pending_delta()

    def _pending_delta(self) -> list[dict[str, Any]]:
        if self.mode != "dynamic":
            return []
        result = []
        selected: list[tuple[str, RootState | ExceptionState, str, str]] = []
        # A child PIN is an exception, not a request to discard the parent ADD.
        states = sorted(
            (state for state in self.roots.values()
             if state.policy_dirty or state.flags & EVIDENCE_PRESERVE_RANGE),
            key=lambda state: (state.path.count("/"), state.path),
        )
        pins = [state for state in self.roots.values()
                if ((state.desired_owner == "upper" and state.policy_dirty) or
                    state.flags & EVIDENCE_PRESERVE_RANGE or
                 self._committed_routes.get(state.path, {}).get("operation") == "pin")]
        ambiguous_pin_targets = set()
        for exception in sorted(
                self.exceptions.values(), key=lambda item: item.path):
            if any(
                    self._pin_covers(route, exception.path)
                    for route in self._committed_routes.values()):
                continue
            selected.append(("pin", exception, exception.path, exception.scope))
        for state in states:
            wants_upper = (state.desired_owner == "upper" or
                           bool(state.flags & EVIDENCE_PRESERVE_RANGE))
            if not wants_upper:
                continue
            if any(p.path != state.path and p.scope == "subtree" and
                   state.path.startswith(p.path + "/") for p in pins):
                continue
            selected.append(("pin", state, state.path, state.scope))
            if state.flags & SUMMARY_AMBIGUOUS:
                ambiguous_pin_targets.add(state.path)
        for state in states:
            if (state.desired_owner == "upper" or
                    state.flags & EVIDENCE_PRESERVE_RANGE):
                continue
            if any(route_covers(p.path, p.scope, state.path) for p in pins):
                continue
            if any(operation == "add" and scope == "subtree" and
                   state.path.startswith(path + "/")
                   for operation, _target, path, scope in selected):
                continue
            selected.append(("add", state, state.path, state.scope))
        pinned = {path for operation, _target, path, _scope in selected if operation == "pin"}
        if self._alias_groups_supported and any(
                self._committed_routes.get(path, {}).get("operation") == "add" and
                self._committed_routes[path]["scope"] == "file" for path in pinned):
            # A PIN of one name of an admitted multi-name object pins the whole
            # group: one object cannot live in both upper and the sidecar.
            routes = [self.roots[path] for path, route in self._committed_routes.items()
                      if route["operation"] == "add" and route["scope"] == "file" and path in self.roots]
            for group in self._groups(routes):
                if len(group) > 1 and pinned & {state.path for state in group}:
                    for state in group:
                        if state.path not in pinned:
                            selected.append(("pin", state, state.path, "file"))
                            pinned.add(state.path)

        evictions = self._pending_evictions()
        bounded = []
        # A released route's rule frees its slot either way (re-admitted or evicted).
        released = sum(1 for path, route in self._committed_routes.items()
                       if route["operation"] == "add" and path in self.roots and
                       self.roots[path].released)
        # Every EVICT is committed before the first ADD or PIN. A lowered table
        # limits ADDs only: a required PIN may use every route the kernel has.
        slots = MAX_ROUTES - len(self._committed_routes) + len(evictions) + released
        add_slots = self.route_limit - len(self._committed_routes) + len(evictions) + released
        for operation, state, path, scope in selected:
            if operation == "add" and self.admission_disabled:
                continue
            if path not in self._committed_routes or path in self.roots and self.roots[path].released:
                if operation == "add" and add_slots <= 0:
                    continue
                if slots <= 0:
                    if operation == "add":
                        continue
                    owners = [r for r in self._committed_routes.values()
                              if r["operation"] == "add" and r["scope"] == "subtree"
                              and path.startswith(r["path"] + "/")]
                    if not owners:
                        raise RuntimeError("required PIN exceeds routing capacity")
                    owner = max(owners, key=lambda r: len(r["path"]))
                    path, scope = owner["path"], owner["scope"]
                    state = self.roots.get(path) or RootState(
                        path=path, scope=scope,
                        physical_owner="sidecar", desired_owner="sidecar",
                    )
                    ambiguous_pin_targets.add(path)
                else:
                    slots -= 1
                    add_slots -= 1
            if not any(item[2] == path for item in bounded):
                bounded.append((operation, state, path, scope))
        # Once a parent subtree must fall back, no descendant PIN consumes a
        # route slot or constitutes separate authority in the same batch.
        bounded = [
            item for item in bounded
            if not any(
                other[0] == "pin" and other[3] == "subtree" and
                other[2] != item[2] and item[2].startswith(other[2] + "/")
                for other in bounded
            )
        ]
        for operation, state, path, scope in bounded:
            if isinstance(state, ExceptionState):
                expected_summary_seq = state.mutation_seq
                expected_root_id = state.exception_id
                identity_seq = state.mutation_seq
            else:
                expected_summary_seq = state.summary_seq
                expected_root_id = state.root_id
                identity_seq = state.summary_seq
            if operation == "pin" and (
                    path in ambiguous_pin_targets or
                    isinstance(state, RootState) and
                    state.flags & SUMMARY_AMBIGUOUS):
                # The summary that caused this mandatory promotion was not
                # read successfully.  Let the kernel capture the current
                # root identity/sequence while holding its switch lock;
                # carrying an old pair would cause an otherwise safe pin to
                # fail forever when no later tool produces a new summary.
                expected_summary_seq = 0
                expected_root_id = 0
            result.append({
                "request_id": hashlib.sha256(
                    f"{path}:{scope}:{identity_seq}:{operation}".encode()
                ).hexdigest()[:16],
                "operation": operation,
                "scope": scope,
                "path": path,
                "expected_summary_seq": expected_summary_seq,
                "expected_root_id": expected_root_id,
            })
            if (operation == "pin" and isinstance(state, RootState) and
                    state.physical_owner == "upper"):
                result[-1]["from_owner"] = "upper"
        # An EVICT does not depend on the route's content version: 0 skips the
        # kernel's identity check. The ADD's request ID makes each eviction of
        # a name readmitted later its own request.
        entries = [{
            "request_id": hashlib.sha256(
                f"{state.path}:{self._committed_routes[state.path]['scope']}:"
                f"{self._committed_routes[state.path]['request_id']}:evict".encode()
            ).hexdigest()[:16],
            "operation": "evict",
            "scope": self._committed_routes[state.path]["scope"],
            "path": state.path,
            "expected_summary_seq": 0,
            "expected_root_id": 0,
        } for state in evictions] + self._released_evictions(result) + result
        return self._cluster_groups(entries) if self._alias_groups_supported else entries

    def _released_evictions(self, result: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """An EVICT of each released route (D40 III) that `result` does not
        admit again: the kernel drops the rule alone, the name stays in upper,
        and the checkpoint the kernel refuses meanwhile can go ahead."""
        readmitted = {item["path"] for item in result if item["operation"] == "add"}
        return [{
            "request_id": hashlib.sha256(
                f"{path}:{route['scope']}:{route['request_id']}:released".encode()
            ).hexdigest()[:16],
            "operation": "evict",
            "scope": route["scope"],
            "path": path,
            "expected_summary_seq": 0,
            "expected_root_id": 0,
        } for path, route in sorted(self._committed_routes.items())
            if route["operation"] == "add" and path in self.roots and
            self.roots[path].released and path not in readmitted]

    def released_delta(self) -> list[dict[str, Any]]:
        """The EVICTs of the released routes still standing after a policy
        batch (a refused re-admission): the save commits them before its
        checkpoint (agentfs_checkpoint)."""
        with self._stat_scope():
            return self._released_evictions([])

    def _cluster_groups(self, entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Tag each entry naming a multi-name object with its group and keep
        the entries of one group and operation together, where the first of
        them stands, so a batch carries a group whole (agentfs_checkpoint)."""
        tagged = []
        for entry in entries:
            identity = self._object_identity(entry["path"]) if entry["scope"] == "file" else None
            if identity is not None and identity[2] > 1:
                entry = {**entry, "group": f"{identity[0]}:{identity[1]}"}
            tagged.append(entry)
        clustered, placed = [], set()
        for index, entry in enumerate(tagged):
            if index in placed:
                continue
            clustered.append(entry)
            placed.add(index)
            if "group" in entry:
                for other in range(index + 1, len(tagged)):
                    if (other not in placed and tagged[other].get("group") == entry["group"] and
                            tagged[other]["operation"] == entry["operation"]):
                        clustered.append(tagged[other])
                        placed.add(other)
        return clustered

    def acknowledge(self, epoch: int, paths: Iterable[str],
                    summary_cursor: int | None = None,
                    generation: int | None = None) -> None:
        paths = list(paths)
        if summary_cursor is not None and summary_cursor > self.cursor:
            raise ValueError("cannot confirm an unread summary cursor")
        next_epoch = max(self.epoch, epoch)
        next_confirmed_cursor = self.confirmed_cursor
        if summary_cursor is not None:
            next_confirmed_cursor = max(next_confirmed_cursor, summary_cursor)
        if (self.pending_boundary_generation is not None and
                generation != self.pending_boundary_generation):
            raise RuntimeError("another checkpoint boundary is pending")
        if generation is not None:
            descriptor = (self._export_recovery_descriptor(generation)
                      if self.observation_epoch else None)
            routes = sorted(
                (self._normalize_committed_route(route)
                 for route in self._committed_routes.values()),
                key=lambda item: (item["path"], item["request_id"]),
            )
            self._write_generation_manifest(generation, {
                "v": GENERATION_MANIFEST_VERSION,
                "generation": generation,
                "session_id": self.session_id,
                "policy_epoch": next_epoch,
                "confirmed_cursor": next_confirmed_cursor,
                "committed_routes": routes,
                "observation_epoch": self.observation_epoch,
                "health_seq": descriptor["health_seq"] if descriptor else self.health_seq,
                "admission_disabled": bool(descriptor["status"] & 1) if descriptor else self.admission_disabled,
                **({"kernel_recovery_descriptor": descriptor,
                    "controller_admission_loss": self.controller_admission_loss}
                   if self.observation_epoch else {}),
            })
            if descriptor is not None:
                # Publication is already complete, but optional mirrors remain
                # live until a durable descriptor and generation-bound ACK.
                # The checkpoint-ack record below commits this record, and its
                # durable snapshot records the pending boundary, before
                # boundary-ack; nothing between them reaches the kernel.
                self._journal_deferred("boundary-pending", generation=generation)
                self.pending_boundary_generation = generation
        acknowledged_delta = self.pending_delta()
        acknowledged_requests = [
            item["request_id"] for item in acknowledged_delta
            if item["path"] in paths
        ]
        acknowledged_by_path = {
            item["path"]: item for item in acknowledged_delta
            if item["path"] in paths
        }
        # ``PIN`` may target an admitted ancestor whose own desired_owner is
        # still ``sidecar`` (the pin can have originated from a tainted child).
        # Capture the operation before clearing policy_dirty so that the
        # in-memory owner state reflects the kernel's completed migration.
        pin_paths = {
            item["path"] for item in acknowledged_delta
            if item["operation"] == "pin"
        }
        self.epoch = next_epoch
        for path in paths:
            # A V1 migration is a complete containing-root operation.  Clear
            # descendant pending state as well, otherwise a successful
            # PIN(build) would leave a stale PIN(build/child) to be retried on
            # every checkpoint.
            root = self.roots.get(path)
            if root is None:
                continue
            acknowledged = acknowledged_by_path.get(path)
            if acknowledged is None:
                continue
            final_owner = "upper" if path in pin_paths else root.desired_owner
            for state in self.roots.values():
                if not route_covers(path, acknowledged["scope"], state.path):
                    continue
                state.policy_dirty = False
                if state.path == path:
                    state.physical_owner = final_owner
                    state.desired_owner = final_owner
                else:
                    state.physical_owner = "upper" if final_owner == "upper" else state.desired_owner
                    state.desired_owner = state.physical_owner
                state.generation += 1
        if summary_cursor is not None:
            self.confirmed_cursor = next_confirmed_cursor
        self._journal("checkpoint-ack", epoch=epoch,
                      session_id=self.session_id, paths=list(paths),
                      summary_cursor=summary_cursor,
                      request_ids=acknowledged_requests,
                      generation=generation)
        if self.sealed_scope and summary_cursor is not None:
            self.sealed_scope["checkpointed"] = True
        # Reserve the next tool's scope ID in this durable snapshot, so the
        # tool start need not commit one on the agent's critical path.
        reserve = self._reserved_scope_id is None
        if reserve:
            self.next_scope_id += 1
        self._save()
        if reserve:
            self._reserved_scope_id = self.next_scope_id
        if self.pending_boundary_generation is not None:
            self._complete_interval_boundary()
        if self.sealed_scope and summary_cursor is not None:
            # Durable checkpoint, routing outcome and telemetry
            # precede ACK. Failure keeps the barrier closed and result retained.
            sealed = self.sealed_scope
            self._evidence_call(self._scope_ack_args(sealed))
            self._journal("scope-ack", **sealed, generation=generation)
            self.sealed_scope = None
            self._save()
        # The reserved ID's tool start commits nothing, so the checkpoint
        # leaves its last snapshot (the boundary refresh) committed.
        if self._state_rename_pending:
            self._save()

    def _complete_interval_boundary(self) -> None:
        generation = self.pending_boundary_generation
        if generation is None:
            return
        manifest = self._generation_recovery_manifest(generation)
        descriptor = manifest.get("kernel_recovery_descriptor")
        self._recovery_blob(descriptor, generation)
        result = self._evidence_call(["boundary-ack", "--generation", str(generation)])
        for key in ("generation", "mutation_seq", "health_seq", "status"):
            if type(result.get(key)) is not int or not 0 <= result[key] <= U64_MAX:
                raise ValueError("boundary response metadata is invalid")
        if (result["generation"] != generation or
                result["mutation_seq"] != descriptor["mutation_seq"] or
                result["health_seq"] != descriptor["health_seq"]):
            raise ValueError("boundary response does not match durable generation")
        self.admission_disabled |= bool(result["status"] & (1 | STATUS_RECOVERY_FENCED))
        if self.sealed_scope:
            caps = self._evidence_call(["caps"])
            if caps["status"] & 2:
                raise RuntimeError("checkpoint boundary has an active scope")
            sealed = self.sealed_scope
            if caps["status"] & 4:
                self._evidence_call(self._scope_ack_args(sealed))
            self._journal("scope-ack", **sealed, generation=generation)
            self.sealed_scope = None
        # Postpublication events belong to the next interval. Start from the
        # routing baseline and then consume every current kernel record, even
        # zero-sequence protected sentinels. Old IDs and sticky history cannot
        # be merged into this fresh baseline. Keep the old map on export loss.
        self._prefetched.clear()
        self._summary_complete = True
        records = self.read_summary_pages(self._mount, export_all=True)
        exceptions = self.read_exception_pages(self._mount)
        if not self._summary_complete:
            self._save()
            raise RuntimeError("boundary evidence/exception refresh is incomplete")
        # The kernel's evidence starts over at the boundary; the replacement
        # statistics of a route that is still an ADD do not. Only a recovery
        # starts them over, so a discarded branch's rewrites never come back.
        statistics = {path: {name: getattr(self.roots[path], name) for name in REPLACEMENT_STATISTICS}
                      for path, route in self._committed_routes.items()
                      if route["operation"] == "add" and path in self.roots}
        self.roots = self._roots_for_recovered_routes(self._committed_routes, set())
        for path, values in statistics.items():
            for name, value in values.items():
                setattr(self.roots[path], name, value)
        self.consume_summaries(records, persist=False)
        self.consume_exceptions(exceptions, persist=False)
        self.pending_boundary_generation = None
        try:
            self._save(durable=False)
        except BaseException:
            self.pending_boundary_generation = generation
            raise

    def reset_session(self) -> None:
        """Discard post-rewind analysis and start a new policy incarnation."""
        old_epoch = self.epoch
        self.restored_mutation_baseline = None
        self._replayed_retry_pins.clear()
        self._routing_recovery_after_state = False
        self._journaled_requests.clear()
        self._policy_intents.clear()
        self._policy_outcomes.clear()
        self._committed_routes.clear()
        self._replayed_policy_outcome_ids.clear()
        self.exceptions.clear()
        self.cursor = 0
        self.confirmed_cursor = 0
        # A restored mount has a new policy incarnation.  Zero means the next
        # PREPARE omits an epoch precondition until the first live commit is
        # observed, avoiding a stale post-rewind request deadlock.
        self.epoch = 0
        self.session_id = 0
        self.recovery_required = False
        self.pending_restore_generation = None
        self.pending_boundary_generation = None
        self.roots.clear()
        self.observation_epoch = 0
        self.health_seq = 0
        self.admission_disabled = True
        self.recovery_descriptor_generation = -1
        self.live_kernel_recovery_descriptor = None
        self.sealed_scope = None
        self._manifest_cache = None
        self._registered_manifest = None
        self.incarnations.clear()
        self.discovery = {}
        self.telemetry = _empty_telemetry()
        self._journal("restore-reset", previous_epoch=old_epoch, epoch=self.epoch)
        self._save()

    def record_policy_commit(self, epoch: int) -> None:
        self.epoch = max(self.epoch, epoch)
        self._journal("policy-commit", session_id=self.session_id,
                      epoch=self.epoch)
        self._save()


def main(argv: list[str] | None = None, *, controller: Controller | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", default=os.environ.get("AGENTFS_CONTROLLER_STATE", "/tmp/agentfs-controller"))
    parser.add_argument(
        "--mode",
        choices=("persistent", "observe", "dynamic"),
        default=os.environ.get("AGENTFS_DYNAMIC_POLICY_MODE", "dynamic"),
    )
    sub = parser.add_subparsers(dest="command", required=True)
    start = sub.add_parser("observe-start")
    start.add_argument("--call-id", required=True)
    start.add_argument("--cwd", required=True)
    start.add_argument("--argv-json", required=True)
    start.add_argument("--root", action="append", default=[])
    tool_start = sub.add_parser("observe-tool-start")
    tool_start.add_argument("--call-id", required=True)
    tool_start.add_argument("--tool-name", required=True)
    tool_start.add_argument("--params-json", required=True)
    tool_start.add_argument("--workspace-root", required=True)
    tool_start.add_argument("--container-workspace", default="/app")
    tool_start.add_argument("--sandbox-container")
    tool_start.add_argument("--scope-control-enabled", action="store_true")
    end = sub.add_parser("observe-end")
    end.add_argument("--call-id", required=True)
    end.add_argument("--exit-code", type=int, required=True)
    end.add_argument("--summaries-json", default="[]")
    tool_end = sub.add_parser("observe-tool-end")
    tool_end.add_argument("--call-id", required=True)
    tool_end.add_argument("--success", choices=["true", "false"], required=True)
    attach_scope = sub.add_parser("attach-scope")
    attach_scope.add_argument("--call-id", required=True)
    attach_scope.add_argument("--timeout-ms", type=int, default=4000)
    sub.add_parser("delta")
    wait = sub.add_parser("wait")
    wait.add_argument("--timeout-ms", type=int, default=5000)
    ack = sub.add_parser("ack")
    ack.add_argument("--epoch", type=int, required=True)
    ack.add_argument("--path", action="append", default=[])
    ack.add_argument("--cursor", type=int)
    ack.add_argument("--generation", type=int)
    policy_commit = sub.add_parser("policy-commit")
    policy_commit.add_argument("--epoch", type=int, required=True)
    policy_outcome = sub.add_parser("policy-outcome")
    policy_outcome.add_argument("--epoch", type=int, required=True)
    policy_outcome.add_argument("--result-json", required=True)
    restore_begin = sub.add_parser("restore-begin")
    restore_begin.add_argument("--generation", type=int, required=True)
    recover = sub.add_parser("recover")
    recover.add_argument("--mount", required=True)
    recover.add_argument("--generation", type=int)
    reconcile = sub.add_parser("checkpoint-reconcile")
    reconcile.add_argument("--mount", required=True)
    sub.add_parser("reset")
    args = parser.parse_args(argv)
    controller = controller if controller is not None else Controller(args.state_dir, mode=args.mode)
    if args.command == "observe-start":
        controller.observe_start(args.call_id, args.cwd, json.loads(args.argv_json), args.root)
        print(json.dumps({"ok": True}))
    elif args.command == "observe-tool-start":
        result = controller.observe_tool_start(
            args.call_id, args.tool_name, json.loads(args.params_json),
            args.workspace_root, args.container_workspace,
            args.sandbox_container,
            args.scope_control_enabled,
        )
        print(json.dumps(result))
    elif args.command == "observe-end":
        print(json.dumps(controller.observe_end(args.call_id, args.exit_code, json.loads(args.summaries_json))))
    elif args.command == "observe-tool-end":
        print(json.dumps(controller.observe_tool_end(args.call_id, args.success == "true")))
    elif args.command == "attach-scope":
        attached = controller.attach_tool_scope(args.call_id, args.timeout_ms)
        print(json.dumps({"ok": attached, "attached": attached}))
        return 0 if attached else 1
    elif args.command == "ack":
        controller.acknowledge(
            args.epoch, args.path, args.cursor, generation=args.generation
        )
        print(json.dumps({"ok": True, "epoch": controller.epoch,
                          "confirmed_cursor": controller.confirmed_cursor}))
    elif args.command == "wait":
        idle = controller.wait_for_idle(args.timeout_ms)
        print(json.dumps({"ok": idle, "idle": idle}))
        return 0 if idle else 1
    elif args.command == "policy-commit":
        controller.record_policy_commit(args.epoch)
        print(json.dumps({"ok": True, "epoch": controller.epoch}))
    elif args.command == "policy-outcome":
        controller.record_policy_outcome(args.epoch, json.loads(args.result_json))
        print(json.dumps({"ok": True, "epoch": controller.epoch}))
    elif args.command == "restore-begin":
        manifest = controller.begin_restore(args.generation)
        print(json.dumps({"ok": True, "generation": args.generation,
                          "committed_routes": manifest["committed_routes"]}))
    elif args.command == "recover":
        print(json.dumps(controller.recover_mount(
            args.mount, generation=args.generation
        )))
    elif args.command == "checkpoint-reconcile":
        print(json.dumps(controller.checkpoint_reconcile(args.mount)))
    elif args.command == "reset":
        controller.reset_session()
        print(json.dumps({"ok": True, "epoch": controller.epoch, "cursor": controller.cursor}))
    else:
        mount = os.environ.get("AGENTFS_MNT", "/mnt/overlay")
        if not controller.ensure_mount_session(mount):
            print("mount policy session requires recovery", file=sys.stderr)
            return 2
        delta = controller.pending_delta()
        controller._journal_pending_delta(delta)
        print(json.dumps({"session_id": controller.session_id,
                          "epoch": controller.epoch, "cursor": controller.cursor,
                          "confirmed_cursor": controller.confirmed_cursor,
                          "telemetry": dict(controller.telemetry),
                          "delta": delta}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
