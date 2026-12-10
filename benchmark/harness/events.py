"""Append-only outer evidence; never placed in a restored workspace."""
from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path


# Content containers are rejected before descent: never scan cumulative contexts
# or delta strings in order to decide whether a diagnostic should be written.
_CONTENT = frozenset({"content", "text", "thinking", "reasoning", "delta", "partial", "context", "contextEntries",
    "contextMessages", "llmMessages", "messages", "message", "entries", "entry", "args", "arguments", "payload",
    "request", "response", "body", "prompt", "instruction", "objective", "feedback", "lastAssistantText",
    "latestAssistantText", "response_error_body", "errorMessage", "error", "stderr", "stdout", "output", "input"})
_META_TEXT = frozenset({"type", "event", "name", "tool", "toolName", "role", "status", "state", "phase", "stage",
    "backing", "literal_target", "destination", "Type", "Destination", "Source", "Propagation", "Mode",
    "api", "provider", "model", "system", "arm", "stopReason", "outcome", "contract", "scope", "source",
    "path", "artifact", "clock", "clockDomain", "incarnation", "failure", "error_type", "errorType", "resource", "classification", "category", "operation", "op", "boundary",
    "runId", "trialId", "attemptId", "toolCallId", "requestId", "call_id", "id", "parentId", "leafId", "nativeGoalId",
    "monotonicNs", "observed_monotonic_ns", "timestamp", "projection", "format", "mode", "sha256", "acceptance", "policy", "unit", "units", "source_runtime", "source_format", "source_envelope",
    "logging_contract", "identifier", "trigger", "method", "kind", "backend", "generation", "sequence", "operation_name", "qualification", "durability", "process_role", "runtime_profile", "paid_model", "cleanup_operation"})
_META_SUFFIX = re.compile(r"(?:[Ii]d|_id|_sha256|Ns|_ns|_path|_artifact|_contract|_scope|_status|_state|_source|_policy)$")


def metadata_fields(value, key=""):
    """Project diagnostic metadata; full values remain with functional callers."""
    if key in _CONTENT and not (key in ("input", "output") and type(value) in (int, float)):
        return None
    if value is None or type(value) in (bool, int, float):
        return value
    if isinstance(value, str):
        if key == 'reason' or key.endswith('_reason'):
            return value if value in {'deadline','max_model_requests','max_tokens','max_tools','max_turns',
                'max_continuations','usage_unknown_with_token_limit','provider_error_or_abort_usage_unconfirmed',
                'TimeoutError','ValueError','RuntimeError','ConnectionError','OSError','BudgetExhausted'} else None
        # Source-bound digests are metadata even in a path-to-digest map.
        digest = len(value) == 64 and re.fullmatch('[0-9a-f]{64}', value) is not None
        return value if digest or key in _META_TEXT or _META_SUFFIX.search(key) else None
    if isinstance(value, dict):
        return {name: projected for name, child in value.items() if (name not in _CONTENT or name in ("input", "output") and type(child) in (int, float))
                and ((projected := metadata_fields(child, name)) is not None or child is None)}
    if isinstance(value, (list, tuple)):
        return [metadata_fields(child, key) for child in value if not isinstance(child, str) or key in _META_TEXT]
    return None


def projected_from(observed, full):
    """Whether a logged value can be the metadata-only projection of `full`.

    The worker's and this log's projections drop text fields and text list
    items and keep every other value unchanged; a debug log keeps `full`.
    """
    if isinstance(full, dict):
        return isinstance(observed, dict) and all(key in full and projected_from(value, full[key]) for key, value in observed.items())
    if isinstance(full, (list, tuple)):
        kept = [child for child in full if not isinstance(child, str)]
        return isinstance(observed, list) and any(len(observed) == len(children) and all(map(projected_from, observed, children))
                                                  for children in (list(full), kept))
    return type(observed) is type(full) and observed == full


def logging_policy(spec, *, command="run", experiment=False):
    debug = spec.get("debug_logging", False)
    if type(debug) is not bool:
        raise ValueError("debug_logging must be a boolean")
    if debug and (command != "test" or experiment or "evaluation" in spec or spec.get("experiment")):
        raise ValueError("debug_logging requires explicit test command and is forbidden for experiments, including internal runs")
    return dict(command=command, debug_logging=debug, policy="debug" if debug else "metadata_only",
                source="spec.debug_logging" if "debug_logging" in spec else "default")


def event_prefix(path, lock):
    """Capture only the complete LF-committed EOF under the writer lock."""
    with lock:
        with Path(path).open("rb") as stream:
            end = stream.seek(0, 2)
            cursor = end
            while cursor:
                start = max(0, cursor - 65536)
                stream.seek(start)
                tail = stream.read(cursor - start)
                lf = tail.rfind(b"\n")
                if lf >= 0:
                    return start + lf + 1
                cursor = start
            return 0


def jsonl_prefix(path, start, end):
    """Decode a fixed LF prefix outside the writer lock with bounded reads.

    One record can exceed a read buffer. Memory is bounded by the largest
    individual record, independent of the number of records in the file.
    """
    with Path(path).open("rb") as stream:
        stream.seek(start)
        pending = bytearray()
        remaining = end - start
        while remaining:
            chunk = stream.read(min(65536, remaining))
            if not chunk:
                raise ValueError("event prefix truncated after boundary capture")
            remaining -= len(chunk)
            offset = 0
            while True:
                lf = chunk.find(b"\n", offset)
                if lf < 0:
                    pending.extend(chunk[offset:])
                    break
                pending.extend(chunk[offset:lf])
                yield json.loads(pending.decode("utf-8"))
                pending.clear()
                offset = lf + 1
        if pending:
            raise ValueError("event prefix is not LF committed")


class EventLog:
    def __init__(self, path: Path, identity: dict, *, debug_logging=False):
        self.debug_logging = debug_logging
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.identity = dict(identity)
        self.sequence = 0
        self.lock = threading.Lock()
        self.observers = []
        self.observer_errors = []

    def emit(self, event: str, **data):
        with self.lock:
            self.sequence += 1
            record = dict(schema_version=1, event=event, sequence=self.sequence,
                          timestamp_ns=time.time_ns(), monotonic_ns=time.monotonic_ns(),
                          identity=dict(self.identity), **data)
            with self.path.open("a") as stream:
                stream.write(json.dumps(record if self.debug_logging else metadata_fields(record), ensure_ascii=False) + "\n")
        for observe in tuple(self.observers):
            try:
                observe(record)
            except Exception as error:
                self.observer_errors.append(type(error).__name__ + ": " + str(error))
        return record


# A native method's run fenced: the driver of an external method, the Pi-side
# save hook of an external method, or the Pi-side bridge of RegenFS.
FENCE_EVENTS = frozenset({"external-native-fenced", "external-native-checkpoint-failed", "agentsfs.bridge.fenced"})


def fence_event(records):
    """The name of the first native fence in the event records, or None."""
    for record in records:
        frame = record
        if frame.get("event") in ("agentsfs-worker", "crab-worker"):
            frame = frame.get("raw") or {}
        if frame.get("event") == "pi-worker":
            frame = frame.get("native") or {}
        if isinstance(frame, dict) and frame.get("event") in FENCE_EVENTS:
            return frame["event"]
    return None


def atomic_json(path: Path, value, *, durable=False):
    """Replace the file with the whole value; durable also fsyncs the data
    before the rename and the directory after it."""
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")
    if durable:
        _fsync(temporary)
    temporary.replace(path)
    if durable:
        _fsync(path.parent)


def _fsync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _sync_file_range():
    try:
        import ctypes
        function = ctypes.CDLL(None, use_errno=True).sync_file_range
    except (AttributeError, OSError):
        return None  # not Linux: nothing to start
    function.argtypes = (ctypes.c_int, ctypes.c_int64, ctypes.c_int64, ctypes.c_uint)
    function.restype = ctypes.c_int
    return function


_START_WRITEBACK = _sync_file_range()
SYNC_FILE_RANGE_WRITE = 2


def append_jsonl(path: Path, value):
    """Append one record as a line and start its writeback without waiting.

    A record file of a growing run is appended to instead of being rewritten
    whole on every change. The whole rewrite (atomic_json over an existing
    file) made ext4 start writeback of the new file at the rename
    (auto_da_alloc); a plain append would stay in delayed allocation until the
    dirty expiry. sync_file_range(WRITE) starts the same writeback for the
    appended bytes alone, so a crash keeps what it kept before: every record up
    to the last journal commit, here at most a torn last line, which
    read_jsonl ignores.
    """
    data = (json.dumps(value, ensure_ascii=False) + "\n").encode("utf-8")
    with Path(path).open("ab") as stream:
        stream.write(data)
        stream.flush()
        if _START_WRITEBACK is not None:
            end = stream.tell()
            _START_WRITEBACK(stream.fileno(), end - len(data), len(data), SYNC_FILE_RANGE_WRITE)


def read_jsonl(path: Path):
    """The LF-terminated records of an append_jsonl file; a torn last line is ignored."""
    data = Path(path).read_bytes()
    return [json.loads(line) for line in data[:data.rfind(b"\n") + 1].splitlines() if line.strip()]


def seal_jsonl(journal: Path, path: Path, value):
    """Write the run's whole record once as the JSON file its readers expect,
    durably, then drop the append journal that held it during the run."""
    atomic_json(path, value, durable=True)
    Path(journal).unlink(missing_ok=True)
