"""Public execution evidence and complete current-response verifier context."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath

from . import core


def canonical_bytes(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def pi_transcript(records):
    """Translate SDK events only; never manufacture OpenClaw session state.

    Input is WorkerClient's outer event records or raw worker JSONL frames.
    The compatibility field names are solely the original evidence API's input
    format. Each row retains its real Pi source digest and event type on disk.
    """
    pending = {}
    rows = []
    source_digest = hashlib.sha256()
    missing_starts = 0
    envelope_counts = {}
    for outer in records:
        source_digest.update(canonical_bytes(outer) + b"\n")
        envelope = "worker-jsonl"
        observed = outer
        if outer.get("event") in {"agentsfs-worker", "crab-worker"}:
            observed = outer.get("raw")
            if not isinstance(observed, dict) or observed.get("event") != "pi-worker":
                continue
            frame = observed.get("native")
            envelope = outer["event"] + "/raw/pi-worker/native"
        elif outer.get("event") == "pi-worker":
            frame = outer.get("native")
            envelope = "pi-worker/native"
        else:
            frame = outer
        if not isinstance(frame, dict) or frame.get("type") != "event" or frame.get("event") != "sdk":
            continue
        event = frame.get("native")
        if not isinstance(event, dict):
            raise ValueError("malformed Pi SDK event")
        envelope_counts[envelope] = envelope_counts.get(envelope, 0) + 1
        stamp = outer.get("monotonic_ns", observed.get("monotonic_ns", frame.get("monotonicNs")))
        if stamp is None or not str(stamp).isdigit():
            raise ValueError("Pi evidence lacks an observed monotonic timestamp")
        identity = (json.dumps(frame.get("identity", {}), sort_keys=True), event.get("toolCallId"))
        kind = event.get("type")
        if kind == "tool_execution_start":
            pending[identity] = event
            continue
        common = {"observed_monotonic_ns": str(stamp), "source_runtime": "pi-sdk",
                  "source_event_type": kind, "source_envelope": envelope, "source_event_sha256": hashlib.sha256(canonical_bytes(outer)).hexdigest()}
        if kind == "tool_execution_end":
            start = pending.pop(identity, None)
            if start is None:
                missing_starts += 1
            result = event.get("result")
            result = dict(result) if isinstance(result, dict) else {"content": result}
            details = dict(result.get("details")) if isinstance(result.get("details"), dict) else {}
            structured = result.get("structuredContent")
            code = structured.get("exit_code") if isinstance(structured, dict) else None
            # Explicit projection for original public_evidence's exit-code key.
            # A textual claim 'exit 0' is never an execution receipt.
            details["exitCode"] = code if type(code) is int else None
            result.update(details=details, isError=event.get("isError") is True or result.get("isError") is True)
            rows.append({**common, "event_type": "tool_end", "call_id": event.get("toolCallId"),
                         "tool": event.get("toolName"), "arguments": start.get("args", {}) if start else {},
                         "result": result, "error": None,
                         "translation_warning": "missing_tool_start" if start is None else None})
        elif kind == "message_end":
            message = event.get("message")
            if isinstance(message, dict) and message.get("role") == "assistant":
                text = message.get("content")
                if isinstance(text, list):
                    text = [block for block in text if isinstance(block, dict) and block.get("type") == "text"]
                rows.append({**common, "event_type": "session_message",
                             "hook_event": {"message": {"role": "assistant", "content": text}}})
        elif kind == "agent_end":
            rows.append({**common, "event_type": "agent_end",
                         "active_call_ids": [key[1] for key in pending], "capture_error": None})
    return rows, {"schema_version": 1, "source_format": "real Pi SDK JSONL events",
                  "projection": "public-evidence compatibility rows; no OpenClaw session synthesized",
                  "source_events_sha256": source_digest.hexdigest(), "translated_rows": len(rows),
                  "missing_tool_starts": missing_starts, "unclosed_tool_starts": len(pending), "source_envelopes": envelope_counts}


def session_transcript(records, session, round_record):
    """Join fixed-prefix metadata boundaries to the existing settled session.

    Content is read only from the authoritative SessionManager result and never
    stored in diagnostic events. The iterator can be revisited without copying
    the session or materializing a second full transcript.
    """
    from .source_redaction import frame_of
    start, end = (int(round_record[key]) for key in ("started_monotonic_ns", "completed_monotonic_ns"))
    boundaries, completions, committed_entries = {}, {}, set()
    digest = hashlib.sha256()
    count = 0
    for outer in records:
        digest.update(canonical_bytes(outer) + b"\n")
        count += 1
        frame, _ = frame_of(outer)
        if not isinstance(frame, dict):
            continue
        stamp = int(outer.get('monotonic_ns', frame.get('monotonicNs', 0)))
        if not start <= stamp <= end:
            continue
        if frame.get('event') == 'session.entry':
            entry = frame.get('entry_metadata', frame.get('entry', {}))
            if isinstance(entry.get('id'), str):
                committed_entries.add(entry['id'])
            continue
        if frame.get('event') != 'sdk':
            continue
        native = frame.get('native', {})
        common = dict(observed_monotonic_ns=str(stamp),source_runtime='pi-session',
            source_event_type=native.get('type'),source_event_sha256=hashlib.sha256(canonical_bytes(outer)).hexdigest(),
            source_envelope='authoritative session joined to metadata boundary')
        if native.get('type') == 'tool_execution_end':
            boundaries[native.get('toolCallId')] = (native, common)
        elif native.get('type') == 'message_end':
            message = native.get('message_metadata', native.get('message', {}))
            if message.get('role') == 'assistant':
                completions.setdefault(message.get('timestamp'), []).append(common)
    def rows():
        arguments = {}
        completion_order = {stamp: iter(values) for stamp, values in completions.items()}
        for entry in session.get('entries', []):
            message = entry.get('message', {})
            if message.get('role') == 'assistant':
                for block in message.get('content', []) if isinstance(message.get('content'), list) else []:
                    if isinstance(block, dict) and block.get('type') == 'toolCall' and block.get('id') in boundaries:
                        arguments[block['id']] = block.get('arguments', {})
                common = (next(completion_order.get(message.get('timestamp'), iter(())), None)
                    if entry.get('id') in committed_entries else None)
                if common is not None:
                    text = message.get('content')
                    if isinstance(text, list):
                        text = [block for block in text if isinstance(block, dict) and block.get('type') == 'text']
                    yield {**common, 'event_type':'session_message','session_entry_id':entry.get('id'),
                        'hook_event':{'message':{'role':'assistant','content':text}}}
            elif message.get('role') == 'toolResult' and message.get('toolCallId') in boundaries:
                call = message['toolCallId']
                native, common = boundaries[call]
                result = dict(message)
                details = dict(result.get('details') or {})
                structured = result.get('structuredContent') or {}
                code = structured.get('exit_code')
                # SessionManager retains the original result details; SDK-only
                # exit metadata is an independent boundary observation.
                if type(code) is not int:
                    code = (native.get('result_metadata', {}).get('structuredContent') or {}).get('exit_code')
                details['exitCode'] = code if type(code) is int else None
                result.update(details=details,isError=native.get('isError') is True or message.get('isError') is True)
                yield {**common,'event_type':'tool_end','call_id':call,'tool':message.get('toolName',native.get('toolName')),
                    'arguments':arguments.pop(call, {}),'result':result,'error':None}
    return rows, dict(schema_version=1, source_format='metadata events plus authoritative Pi session at settled handoff',
        projection='original session semantics joined by message timestamp/tool call identity; no event-body archive',
        source_events_sha256=digest.hexdigest(),source_records=count,session_id=session.get('id'),session_leaf_id=session.get('leafId'))


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
    path.chmod(0o600)


def verifier_context(rows, round_record, *, previous_verdict=None, latest_assistant_text=None):
    """Keep the latest completed response outside sampled transcript selection.

    A final error-only assistant message has empty text; it must not expose an
    earlier answer as the current response. No completed message means null.
    The optional worker text is a cross-check, never an alternate text source.
    """
    if previous_verdict is not None:
        if (not isinstance(previous_verdict, dict) or set(previous_verdict) != {"achieved", "feedback"} or
                type(previous_verdict["achieved"]) is not bool or not isinstance(previous_verdict["feedback"], str) or
                not previous_verdict["feedback"].strip() or
                len(previous_verdict["feedback"]) > core.AUDITOR_FEEDBACK_MAX_CHARS):
            raise ValueError("previous verifier verdict must contain exactly achieved and nonempty bounded feedback")
        previous_verdict = dict(previous_verdict)
    start = int(round_record["started_monotonic_ns"])
    end = int(round_record["completed_monotonic_ns"])
    latest = None
    for row in rows:
        if row["event_type"] == "session_message" and start <= int(row["observed_monotonic_ns"]) <= end:
            latest = row
    text = None
    provenance = None
    if latest is not None:
        content = latest["hook_event"]["message"]["content"]
        if isinstance(content, str):
            text = content
        elif content is None:
            text = ""
        elif isinstance(content, list):
            pieces = [block.get("text") for block in content]
            if any(not isinstance(piece, str) for piece in pieces):
                raise ValueError("completed assistant response contains malformed text")
            text = "".join(pieces)
        else:
            raise ValueError("completed assistant response content must be text or blocks")
        provenance = {"round_id": round_record["round_id"],
                      "source_event_sha256": latest["source_event_sha256"],
                      "observed_monotonic_ns": latest["observed_monotonic_ns"],
                      "text_sha256": hashlib.sha256(text.encode()).hexdigest()}
    if latest_assistant_text is not None and latest_assistant_text != text:
        raise ValueError("worker assistant text does not match the latest completed response in this attempt")
    return {"latestAssistantText": text, "previous_verdict": previous_verdict}, provenance


def entries_only(oracle):
    entries = oracle.get("entries")
    if not isinstance(entries, dict):
        raise ValueError("public workspace oracle requires entries")
    metadata_fields = {"type", "mode", "size", "sha256", "target", "hardlink_group", "file_type", "rdev"}
    safe_entries = {}
    for name, metadata in entries.items():
        path = Path(name)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("public workspace oracle contains an unsafe path")
        if not isinstance(metadata, dict):
            raise ValueError("public workspace oracle metadata must be a mapping")
        safe_entries[name] = {key: value for key, value in metadata.items() if key in metadata_fields}
    # Preserve declared inventory exclusions/semantics, discard scoring fields.
    safe = {key: oracle[key] for key in ("schema_version", "root_excludes", "compared", "not_compared") if key in oracle}
    if 'root_metadata' in oracle:
        root = oracle['root_metadata']
        if (not isinstance(root, dict) or set(root) != {'uid', 'gid', 'mode'} or
                any(type(value) is not int or value < 0 for value in root.values())):
            raise ValueError('public workspace root metadata is invalid')
        safe['root_metadata'] = dict(root)
    safe["entries"] = safe_entries
    return safe


def public_task_layout(layout):
    """Only declarative guest paths needed for evidence roles; no host/env data."""
    if layout is None or layout.get('temporary_state_profile') is None:
        return {}
    selected = dict(workdir=layout['workdir'], temporary_state_profile={name: layout['temporary_state_profile'][name]
        for name in ('id', 'backing_root', 'base_image_id')})
    if layout.get('task_state_profile') is not None:
        selected['task_state_profile'] = {name: layout['task_state_profile'][name] for name in ('id', 'backing_root')}
    if layout.get('task_state') is not None:
        state = layout['task_state']
        roots = [{name: row[name] for name in ('path', 'relative')} for row in state.get('roots', [])]
        managed = dict(state.get('managed_paths', {}))
        for path, relative in [*((row['path'], row['relative']) for row in roots), *managed.items()]:
            if (not isinstance(path, str) or not path.startswith('/') or '..' in PurePosixPath(path).parts
                    or not isinstance(relative, str) or not relative or PurePosixPath(relative).is_absolute()
                    or '..' in PurePosixPath(relative).parts or str(PurePosixPath(relative)) != relative):
                raise ValueError('public managed layout requires normalized guest and workspace-relative paths')
        selected['task_state'] = dict(roots=roots, managed_paths=managed)
    core.temporary_profile(selected)
    return selected


def build_public_evidence(output, *, instruction, task_identity, source_oracle, current_oracle,
                          workspace, records, round_record, environment, public_task_patterns=None,
                          previous_verdict=None, latest_assistant_text=None, task_layout=None, complete_filesystem=True,
                          session=None, debug_logging=False):
    """Create a new exported projection outside authoritative session/workspace.

    No official verifier result parameter exists. round_record is whitelisted.
    Original instruction and task identity are checked, then preserved verbatim.
    """
    output = Path(output).resolve()
    workspace = Path(workspace).resolve(strict=True)
    if output == workspace or output in workspace.parents or workspace in output.parents:
        raise ValueError("public audit projection must be outside the recoverable workspace")
    environment.assert_public({"instruction": instruction, "task_identity": task_identity})
    if complete_filesystem:
        environment.assert_public(entries_only(source_oracle))
    elif source_oracle is not None or current_oracle is not None:
        raise ValueError("bounded evidence must not imply a complete oracle")
    layout = public_task_layout(task_layout)
    environment.assert_public(layout)
    fields = ("round_id", "agent_exit_code", "timed_out", "started_monotonic_ns", "completed_monotonic_ns")
    record = {key: round_record[key] for key in fields}
    record["log_artifact"] = "public-agent.log"
    if int(record["completed_monotonic_ns"]) < int(record["started_monotonic_ns"]):
        raise ValueError("invalid public attempt interval")
    if session is not None:
        row_factory, provenance = session_transcript(records, session, record)
    else:
        rows, provenance = pi_transcript(records)
        row_factory = lambda: iter(rows)
    context, provenance["latest_assistant"] = verifier_context(row_factory(), record,
        previous_verdict=previous_verdict, latest_assistant_text=latest_assistant_text)
    # Priority evidence is complete or rejected, never silently redacted/truncated.
    environment.assert_public(context)
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    if debug_logging:
        (output / "instruction.md").write_text(instruction)
        (output / "instruction.md").chmod(0o600)
    write_json(output / "public-spec.json", {"task": task_identity, **({'sandbox': layout} if layout else {})})
    if complete_filesystem:
        write_json(output / "source-oracle.json", entries_only(source_oracle))
    safe_rows = lambda: (environment.redact(row) for row in row_factory())
    if debug_logging:
        write_json(output / "verifier-context.json", context)
        native = output / "native-events.jsonl"
        with native.open('w') as stream:
            for row in safe_rows():
                stream.write(json.dumps(row, ensure_ascii=False) + "\n")
        native.chmod(0o600)
    write_json(output / "pi-transcript-provenance.json", provenance)
    candidates = []
    if not complete_filesystem:
        workdir = PurePosixPath((task_layout or {}).get('workdir', '/'))
        # Only actual path-bearing tools; shell strings and directory discovery
        # cannot expand this sample. Cap before touching the filesystem.
        for row in safe_rows():
            if row.get('event_type') != 'tool_end' or row.get('tool') not in ('read', 'write', 'edit'):
                continue
            args = row.get('arguments')
            name = args.get('path') if isinstance(args, dict) else None
            if not isinstance(name, str) or not name or len(name) > 4096:
                continue
            path = PurePosixPath(name)
            if '..' in path.parts:
                continue
            if path.is_absolute():
                try: path = path.relative_to(workdir)
                except ValueError: continue
            name = str(path)
            if name not in ('.', ''):
                if name in candidates:
                    candidates.remove(name)
                elif len(candidates) == 16:
                    candidates.pop(0)
                candidates.append(name)
        candidates.reverse()
    evidence = core.public_evidence(output, record, entries_only(current_oracle) if complete_filesystem else None,
        workspace=workspace, public_task_patterns=public_task_patterns,
        candidate_paths=None if complete_filesystem else candidates,
        transcript_rows=safe_rows(), verifier_context=context, instruction_text=instruction)
    evidence = environment.redact(evidence)
    evidence["pi_transcript_provenance"] = {"artifact": "pi-transcript-provenance.json",
                                           "sha256": hashlib.sha256((output / "pi-transcript-provenance.json").read_bytes()).hexdigest()}
    if core.evidence_wire_bytes(evidence) > core.PUBLIC_EVIDENCE_WIRE_MAX_BYTES:
        raise ValueError("Pi provenance exceeds fixed public evidence wire allowance")
    # The legacy field was calculated before adding explicit source provenance.
    evidence["evidence_budget"]["serialized_wire_bytes"] = 0
    while evidence["evidence_budget"]["serialized_wire_bytes"] != core.evidence_wire_bytes(evidence):
        evidence["evidence_budget"]["serialized_wire_bytes"] = core.evidence_wire_bytes(evidence)
    if core.evidence_wire_bytes(evidence) > core.PUBLIC_EVIDENCE_WIRE_MAX_BYTES:
        raise ValueError("final public evidence wire allowance exceeded")
    from events import metadata_fields
    write_json(output / "public-evidence.json", evidence if debug_logging else metadata_fields(evidence))
    return evidence
