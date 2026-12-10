"""Known source-only metadata redactions for auditor provenance contract v2.

No marker is allowed in the selected semantic projection. Every permitted
source locator is recorded, tied to the complete source digest and regenerated
on validation. This never restores or guesses a redacted value.
"""
from __future__ import annotations

import hashlib
import re

from .evidence import canonical_bytes, pi_transcript
from .gate import ADMISSION_CONTRACT


def sha256(blob):
    return hashlib.sha256(blob).hexdigest()


POLICY = "selected-semantic-complete-known-source-metadata-v1"
PROVIDER_RESPONSE_FIELDS = {"type", "event", "seq", "timestampMs", "monotonicNs", "identity", "status", "headers"}
# pi/src/worker.ts event(): one Node randomUUID() clock identity per worker.
WORKER_CLOCK_DOMAIN = re.compile(r"pi-worker-hrtime:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
GOAL_SCHEMA = {
    "name": "create_goal",
    "description": "Create a Codex-style long-running goal for this pi session.",
    "parameters": {"type": "object", "required": ["objective"], "properties": {
        "objective": {"type": "string", "description": "Concrete objective to pursue until completion."},
        "token_budget": "[REDACTED]",
        "replace_existing": {"type": "boolean", "description":
            "Replace an existing non-complete goal. Use only when the user explicitly asks to set a new goal over the current one."}}},
}


def markers(value, path=()):
    if isinstance(value, dict):
        return [item for key, child in value.items() for item in markers(child, (*path, key))]
    if isinstance(value, list):
        return [item for index, child in enumerate(value) for item in markers(child, (*path, index))]
    return [path] if isinstance(value, str) and "[REDACTED" in value else []


def frame_of(outer):
    if outer.get("event") in {"agentsfs-worker", "crab-worker"}:
        raw = outer.get("raw", {})
        return (raw.get("native"), ("raw", "native")) if raw.get("event") == "pi-worker" else (None, ())
    if outer.get("event") == "pi-worker":
        return outer.get("native"), ("native",)
    return (outer, ()) if outer.get("type") in {"event", "response"} else (None, ())


def tool_paths(tools, path, *, provider=False):
    allowed = set()
    if not isinstance(tools, list):
        return allowed
    names = [(tool.get("function", {}) if provider else tool).get("name") for tool in tools if isinstance(tool, dict)]
    if names.count("create_goal") > 1:
        raise ValueError("unknown duplicate Goal tool schema in source metadata")
    for index, tool in enumerate(tools):
        if not isinstance(tool, dict):
            continue
        candidate = tool.get("function") if provider else tool
        if candidate == GOAL_SCHEMA and (not provider or set(tool) == {"type", "function"} and tool["type"] == "function"):
            suffix = ("function",) if provider else ()
            allowed.add((*path, index, *suffix, "parameters", "properties", "token_budget"))
    return allowed


def system_paths(message, path):
    if (not isinstance(message, dict) or set(message) != {"role", "content", "sections", "timestamp", "toolsAdded"}
            or message["role"] != "system" or not isinstance(message["content"], str)
            or not isinstance(message["sections"], dict) or not all(isinstance(value, str) for value in message["sections"].values())
            or type(message["timestamp"]) is not int):
        return set()
    return tool_paths(message["toolsAdded"], (*path, "toolsAdded"))


def message_paths(messages, path):
    if not isinstance(messages, list):
        return set()
    return set().union(*(system_paths(message, (*path, index)) for index, message in enumerate(messages)))


def entry_paths(entries, path):
    if not isinstance(entries, list):
        return set()
    allowed = set()
    for index, entry in enumerate(entries):
        if isinstance(entry, dict) and set(entry) == {"type", "id", "parentId", "timestamp", "message"} and entry["type"] == "message":
            allowed.update(system_paths(entry["message"], (*path, index, "message")))
    return allowed


def session_paths(session, path):
    if (not isinstance(session, dict) or not {"id", "leafId", "incarnation", "path", "entries"} <= set(session)
            or not all(isinstance(session[name], str) for name in ("id", "leafId", "incarnation", "path"))):
        return set()
    return entry_paths(session["entries"], (*path, "entries"))


def known_paths(frame, prefix):
    allowed = set()
    event, native = frame.get("event"), frame.get("native", {})
    if event == "provider.payload" and isinstance(frame.get("payload"), dict):
        allowed.update(tool_paths(frame["payload"].get("tools"), (*prefix, "payload", "tools"), provider=True))
    elif event in {"sdk", "extension.event"} and isinstance(native, dict):
        kind = native.get("type")
        base = (*prefix, "native")
        if event == "sdk" and kind in {"message_start", "message_end"}:
            allowed.update(system_paths(native.get("message"), (*base, "message")))
        if kind == "agent_end":
            allowed.update(message_paths(native.get("messages"), (*base, "messages")))
        if event == "extension.event" and kind == "turn_end":
            context = native.get("context", {})
            if isinstance(context, dict):
                for name in ("contextMessages", "llmMessages"):
                    allowed.update(message_paths(context.get(name), (*base, "context", name)))
                for index, entry in enumerate(context.get("contextEntries", [])):
                    if isinstance(entry, dict) and set(entry) == {"sourceEntry", "messages"}:
                        entry_base = (*base, "context", "contextEntries", index)
                        source = entry["sourceEntry"]
                        # Reuse the strict entry validator without changing its
                        # actual source path (the singleton list is local only).
                        for path in entry_paths([source], ()):
                            allowed.add((*entry_base, "sourceEntry", *path[1:]))
                        allowed.update(message_paths(entry["messages"], (*entry_base, "messages")))
    elif event == "session.entry":
        for path in entry_paths([frame.get("entry")], ()):
            allowed.add((*prefix, "entry", *path[1:]))
    elif event == "attempt.handoff":
        allowed.update(session_paths(frame.get("session"), (*prefix, "session")))
    elif frame.get("type") == "response" and frame.get("ok") is True:
        result = frame.get("result", {})
        allowed.update(session_paths(result, (*prefix, "result")))
        if isinstance(result, dict):
            allowed.update(session_paths(result.get("session"), (*prefix, "result", "session")))
    return allowed


def coverage(records):
    rows, provenance = pi_transcript(records)
    if markers(rows):
        raise ValueError("selected semantic native projection contains ambiguous redaction")
    transport_facts = []
    for outer in records:
        event = outer.get("event")
        if event == "pi-gate-settled":
            usage, binding = outer.get("usage"), outer.get("binding", {})
            if (outer.get("failure") is None and isinstance(usage, dict) and type(usage.get("output_tokens")) is int
                    and usage["output_tokens"] >= 0 and binding.get("admission_contract") == ADMISSION_CONTRACT):
                transport_facts.append({"kind": event, "call_id": outer["call_id"], "status": 200,
                                        "source_sha256": sha256(canonical_bytes(outer))})
    entries, responses = [], []
    for index, outer in enumerate(records):
        allowed = set()
        frame, prefix = frame_of(outer)
        if isinstance(frame, dict):
            allowed.update(known_paths(frame, prefix))
            if (frame.get("type") == "event" and frame.get("event") == "provider.response"
                    and (set(frame) == PROVIDER_RESPONSE_FIELDS
                         or set(frame) == PROVIDER_RESPONSE_FIELDS | {"clockDomain"}
                         and isinstance(frame["clockDomain"], str) and WORKER_CLOCK_DOMAIN.fullmatch(frame["clockDomain"]))
                    and frame["status"] == 200 and frame["headers"] == "[REDACTED]"):
                path = (*prefix, "headers")
                allowed.add(path)
                responses.append({"row": index, "path": list(path)})
        if outer.get("event") == "pi-gate-request" and isinstance(outer.get("payload"), dict):
            allowed.update(tool_paths(outer["payload"].get("tools"), ("payload", "tools"), provider=True))
        for path in markers(outer):
            if path not in allowed:
                raise ValueError("unknown source redaction locator outside declared schema")
            entries.append({"row": index, "path": list(path), "source_sha256": sha256(canonical_bytes(outer)),
                            "scope": "known source-only metadata; no selected semantic value omitted"})
    if responses and len(responses) != len(transport_facts):
        raise ValueError("redacted filtered diagnostic headers lack independent clean transport facts")
    return {"policy": POLICY, "source_events_sha256": provenance["source_events_sha256"],
            "complete_semantic_projection_sha256": sha256(canonical_bytes(rows)), "allowed_redactions": entries,
            "filtered_diagnostic_responses": responses, "independent_transport_facts": transport_facts}
