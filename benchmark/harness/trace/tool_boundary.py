"""Explicit local recovery stop and persisted native tool-history proof.

No model response, tool result or provider terminal is produced here.
"""
from __future__ import annotations
import hashlib
import json
import os
import re
from pathlib import Path
import time

PROTOCOL = 'persisted-tool-boundary-v1'

class LocalBoundaryStop(ValueError):
    """Local pre-reservation veto; never a provider/budget rejection."""
    def __init__(self, reason, marker=None):
        super().__init__(reason)
        self.marker = Path(marker) if marker is not None else None


class BoundaryIneligible(ValueError):
    """Proven ordinary work that cannot supply an exact restore boundary."""
    def __init__(self, receipt):
        super().__init__('verified ordinary native history is not an exact recovery candidate: ' + receipt['reason'])
        self.receipt = receipt


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()


def normalized(identity):
    if not isinstance(identity, str) or not identity:
        raise ValueError('tool boundary lacks actual call identity')
    return identity.split('|', 1)[0]


# Source-bound to OpenClaw bdf16c2, embedded-agent-helpers/openai.ts:
# normalizeOpenAIResponsesIdPart / normalizeOpenAIResponsesToolCallIds.
OPENAI_RESPONSES_ID_MAPPING = 'openclaw-bdf16c2-openai-responses-id-v1'
UUID_FC_REDACTION_MAPPING = 'openclaw-bdf16c2-transcript-uuid-fc-redaction-v1'


def uuid_fc_redacted_identity(identity):
    """Derive only the pinned redactor's accidental final UUID-segment mask.

    bdf16c2 transcript-redact.ts recursively redacts string fields, including
    toolCall.id/toolCallId, via logging/redact.ts's `(fc-[A-Za-z0-9]{10,})`
    default pattern. Its maskToken replaces matches shorter than 18 with ***.
    A UUID final segment has 12 hex digits, so `fc-` + that segment is 15.
    This loses identity information and can only disqualify recovery, never
    establish a persisted checkpoint identity or reverse the redaction.
    """
    if not isinstance(identity, str) or not re.fullmatch(
            r'call_[A-Za-z0-9_]{1,59}\|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-'
            r'[0-9a-fA-F]{4}-[0-9a-fA-F]{2}[fF][cC]-[0-9a-fA-F]{12}', identity):
        return None
    return identity[:-15] + '***'


def candidate_native_history_shape(rows):
    """Failure-time structural transcript snapshot, without argument/text data."""
    messages = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or row.get('type') != 'message':
            continue
        message = row.get('message')
        if not isinstance(message, dict):
            messages.append({'index': index, 'message_kind': type(message).__name__, 'message_sha256': digest(message)})
            continue
        content = message.get('content')
        blocks = content if isinstance(content, list) else []
        def bounded(value, limit=256):
            return value if isinstance(value, str) and len(value) <= limit else None
        calls = [block for block in blocks if isinstance(block, dict) and block.get('type') == 'toolCall']
        messages.append({'index': index, 'row_id': bounded(row.get('id')), 'parent_id': bounded(row.get('parentId')),
            'row_timestamp': bounded(row.get('timestamp'), 64), 'message_sha256': digest(message),
            'role': bounded(message.get('role'), 32), 'stop_reason': bounded(message.get('stopReason'), 32),
            'provider': bounded(message.get('provider'), 64), 'api': bounded(message.get('api'), 64),
            'model': bounded(message.get('model'), 128), 'tool_call_id': bounded(message.get('toolCallId')),
            'content_kind': type(content).__name__, 'content_block_count': len(blocks),
            'tool_call_count': len(calls), 'tool_calls': [{'id': bounded(call.get('id')),
                'identity_sha256': digest(call.get('id')), 'name': bounded(call.get('name'), 64),
                'arguments_sha256': digest(call.get('arguments'))} for call in calls[:16]],
            'tool_calls_truncated': len(calls) > 16})
    return {'schema_version': 1, 'native_row_count': len(rows), 'native_message_count': len(messages),
        'messages': messages[-128:], 'messages_truncated': len(messages) > 128,
        'arguments_or_output_text_retained': False}


def openai_responses_wire_call_id(identity):
    """Exact native replay normalizer, then provider pairing split.

    Source: OpenClaw bdf16c2c3fb434e03bf4a3fa7f6935a35d435f9e,
    src/agents/embedded-agent-helpers/openai.ts:79-139. Replay history and
    sanitizeOpenAIResponsesReplayForStream invoke it before SDK serialization.
    This derives one expected identity. It never searches by arguments/output.
    """
    if not isinstance(identity, str) or not identity:
        raise ValueError('native Responses normalization lacks actual identity')
    separator = identity.find('|')
    call_part = identity[:separator] if 0 < separator < len(identity) - 1 else identity
    return _normalize_responses_call_part(call_part)


def _normalize_responses_call_part(call_part):
    # ECMAScript String.trim whitespace, rather than Python's wider strip set.
    whitespace = '\u0009\u000a\u000b\u000c\u000d\u0020\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff'
    trimmed = call_part.strip(whitespace)
    if re.fullmatch(r'call_[A-Za-z0-9_-]{1,59}', trimmed):
        return trimmed
    raw_tail = trimmed[5:] if trimmed.startswith('call_') else trimmed
    hash_input = (trimmed or 'call_').encode('utf-16-le', errors='surrogatepass').decode('utf-16-le', errors='replace').encode('utf-8')
    short_hash = hashlib.sha256(hash_input).hexdigest()[:10]
    # JS's non-Unicode regexp replaces each UTF-16 code unit independently.
    units = raw_tail.encode('utf-16-le', errors='surrogatepass')
    safe_tail = ''.join(chr(unit) if (65 <= unit <= 90 or 97 <= unit <= 122 or 48 <= unit <= 57 or unit in (45, 95)) else '_'
                        for unit in (int.from_bytes(units[n:n + 2], 'little') for n in range(0, len(units), 2))).strip('_')
    clipped = safe_tail[:48]
    return 'call_' + (clipped or 'id') + '_' + short_hash


NATIVE_RESPONSES_ID_MAPPING = 'openclaw-v2026.10.3-composite-response-id-v1'


def native_openai_responses_wire_call_id(identity):
    """Source v2026.10.3 tool-call-id-shape + embedded replay resolver.

    Native replay keeps valid call_/fc_ pairs. For a noncanonical pair it hashes
    the complete pairing, retaining ownership across colliding call prefixes.
    The HTTP serializer splits the normalized pairing back into call and item.
    """
    if not isinstance(identity, str) or not identity:
        raise ValueError('native Responses normalization lacks actual identity')
    separator = identity.find('|')
    if 0 < separator < len(identity)-1:
        call, item = identity[:separator], identity[separator+1:]
        if re.fullmatch(r'call_[A-Za-z0-9_-]{1,59}', call) and re.fullmatch(r'fc_[A-Za-z0-9_-]{1,61}', item):
            return call
        return _normalize_responses_call_part(identity)
    return _normalize_responses_call_part(identity)


def text_content(content):
    if not isinstance(content, list) or any(not isinstance(block, dict) or block.get('type') != 'text' or not isinstance(block.get('text'), str) for block in content):
        raise ValueError('tool boundary requires actual text-only serialized tool output')
    return '\n'.join(block['text'] for block in content)


def candidate_history_shape(payload, tool):
    """Bounded structural diagnostics; never retain arguments/output text."""
    history = payload.get('input') if isinstance(payload, dict) else None
    counts, items = {}, []
    if isinstance(history, list):
        for index, item in enumerate(history):
            kind = item.get('type') if isinstance(item, dict) else None
            key = kind if kind in ('message', 'function_call', 'function_call_output', 'reasoning', 'item_reference') else 'other'
            counts[key] = counts.get(key, 0) + 1
            if len(items) >= 128 or key not in ('function_call', 'function_call_output'):
                continue
            output, arguments = item.get('output'), item.get('arguments')
            raw_id = item.get('call_id')
            items.append({'index': index, 'type': key,
                'call_id': raw_id if isinstance(raw_id, str) and len(raw_id) <= 256 else None,
                'call_id_sha256': digest(raw_id),
                'item_id': item.get('id') if isinstance(item.get('id'), str) and len(item['id']) <= 256 else None,
                'name': item.get('name') if isinstance(item.get('name'), str) and len(item['name']) <= 64 else None,
                'arguments_kind': type(arguments).__name__, 'arguments_sha256': digest(arguments),
                'output_kind': type(output).__name__, 'output_sha256': digest(output),
                'output_length': len(output) if isinstance(output, (str, list, dict)) else None})
    return {'schema_version': 1, 'protocol': PROTOCOL, 'request_payload_sha256': digest(payload),
            'request_model': payload.get('model') if isinstance(payload, dict) else None,
            'selected_native_call_id': tool.get('call_id'), 'input_kind': type(history).__name__,
            'input_count': len(history) if isinstance(history, list) else None,
            'input_type_counts': counts, 'tool_items': items,
            'tool_items_truncated': sum(counts.get(key, 0) for key in ('function_call', 'function_call_output')) > len(items),
            'arguments_or_output_text_retained': False}


def completed_serial_batch_ineligible(messages, assistant_index, assistant, selected_id, completed_tools):
    """Classify only an exact, fully completed serial batch as ordinary work.

    This does not qualify a checkpoint or conversation restore. Missing,
    duplicate, reordered, unknown or mismatched native messages still fail.
    """
    calls = [block for block in assistant['content'] if isinstance(block, dict) and block.get('type') == 'toolCall']
    ids = [block.get('id') for block in calls]
    if (any(not isinstance(identity, str) or not identity for identity in ids) or len(ids) != len(set(ids))
            or ids[-1] != selected_id):
        raise ValueError('serial batch has duplicate/invalid identities or selected tool is not last')
    suffix = [message for index, message in messages if index > assistant_index]
    if (len(suffix) != len(calls) or any(not isinstance(message, dict) or message.get('role') != 'toolResult' for message in suffix)
            or [message.get('toolCallId') for message in suffix] != ids):
        raise ValueError('serial batch lacks exact ordered terminal native tool results')
    if not isinstance(completed_tools, list) or len(completed_tools) < len(calls):
        raise ValueError('serial batch lacks actual completed native tool-end evidence')
    ends = completed_tools[-len(calls):]
    if [end.get('call_id') for end in ends] != ids or any(sum(end.get('call_id') == identity for end in completed_tools) != 1 for identity in ids):
        raise ValueError('serial batch actual tool-end identities/order are missing or duplicated')
    for call, result, end in zip(calls, suffix, ends):
        identity = call['id']
        history_calls = [block for _, message in messages if isinstance(message, dict) and message.get('role') == 'assistant'
            for block in message.get('content', []) if isinstance(block, dict) and block.get('type') == 'toolCall' and block.get('id') == identity]
        history_results = [message for _, message in messages if isinstance(message, dict) and message.get('role') == 'toolResult' and message.get('toolCallId') == identity]
        actual = end.get('result')
        if len(history_calls) != 1 or len(history_results) != 1:
            raise ValueError('serial batch native history duplicates a call or result identity')
        if (end.get('error') or end.get('redacted_paths') or end.get('result_redacted_paths') or result.get('isError') is True
                or not isinstance(actual, dict) or end.get('tool') != call.get('name') or result.get('toolName') != call.get('name')
                or end.get('arguments') != call.get('arguments') or actual.get('content') != result.get('content')
                or 'details' in result and result['details'] != actual.get('details')):
            raise ValueError('serial batch persisted call/result differs from safe actual native tool-end')
    raise BoundaryIneligible({'schema_version': 1, 'protocol': PROTOCOL,
        'reason': 'completed_serial_multi_tool_envelope', 'actual_call_ids': ids,
        'assistant_sha256': digest(assistant), 'terminal_results_sha256': digest(suffix),
        'actual_completed_serial_batch_verified': True, 'recovery_qualified': False,
        'request_admission_continues': True})


def persisted_tool_boundary(rows, payload, tool, *, completed_tools=None, native_mapping=False,
                            argument_binding=None, native_authority=None):
    """Require the last native message to be the exact selected tool result.

    Metadata/usage records may follow it. An assistant response or another
    message may not. Responses history must carry matching call and output.
    A narrowly source-verified lossy UUID mask can only raise typed ineligible;
    it never supplies the exact persisted identity required by a passed proof.
    """
    call_id = tool.get('call_id')
    normalized_id = normalized(call_id)
    messages = [(index, row.get('message')) for index, row in enumerate(rows) if row.get('type') == 'message']
    matches = [(index, message) for index, message in messages if isinstance(message, dict) and
               message.get('role') == 'toolResult' and message.get('toolCallId') == call_id]
    persisted_id, redacted_id = call_id, None
    if not matches and not native_mapping:
        redacted_id = uuid_fc_redacted_identity(call_id)
        if redacted_id is not None:
            persisted_id = redacted_id
            matches = [(index, message) for index, message in messages if isinstance(message, dict) and
                       message.get('role') == 'toolResult' and message.get('toolCallId') == persisted_id]
    if len(matches) != 1 or not messages or messages[-1] != matches[0]:
        raise ValueError('selected tool result is not the unique persisted terminal native message')
    result_index, result = matches[0]
    assistants = [(index, message, block) for index, message in messages if index < result_index and isinstance(message, dict)
        and message.get('role') == 'assistant' for block in message.get('content', []) if isinstance(block, dict)
        and block.get('type') == 'toolCall' and block.get('id') == persisted_id]
    if len(assistants) != 1:
        raise ValueError('persisted native assistant lacks unique selected real tool call')
    assistant_index, assistant, call = assistants[0]
    if redacted_id is not None:
        if (assistant.get('provider') != 'openai' or assistant.get('api') != 'openai-responses' or
                assistant.get('model') != payload.get('model')):
            raise ValueError('redacted UUID candidate lacks the supported pinned Responses provider/model')
        # Complete actual observations must retain the original identity. Reject
        # the irreversible redactor's collisions rather than selecting by output.
        if (not isinstance(completed_tools, list) or not completed_tools or completed_tools[-1] != tool or
                any(not isinstance(end, dict) for end in completed_tools) or
                sum(end.get('call_id') == call_id for end in completed_tools) != 1):
            raise ValueError('redacted identity lacks unique selected actual completed tool-end evidence')
        for end in completed_tools:
            identity = end.get('call_id')
            if identity != call_id and (identity == redacted_id or uuid_fc_redacted_identity(identity) == redacted_id or
                                        openai_responses_wire_call_id(identity) == openai_responses_wire_call_id(call_id)):
                raise ValueError('completed native tools have colliding redacted UUID identities')
        all_calls = [block for _, message in messages if isinstance(message, dict) and message.get('role') == 'assistant'
            for block in message.get('content', []) if isinstance(block, dict) and block.get('type') == 'toolCall'
            and block.get('id') in (call_id, persisted_id)]
        if len(all_calls) != 1:
            raise ValueError('redacted identity has duplicate or mixed persisted native calls')
    if sum(isinstance(block, dict) and block.get('type') == 'toolCall' for block in assistant['content']) != 1:
        if redacted_id is not None:
            raise ValueError('redacted identity is unsupported in a multi-tool native envelope')
        completed_serial_batch_ineligible(messages, assistant_index, assistant, call_id, completed_tools)
    if any(index > assistant_index and index < result_index for index, _ in messages):
        raise ValueError('native selected assistant/tool result history has an intervening message')
    if tool.get('tool') != call.get('name') or result.get('toolName') != call.get('name'):
        raise ValueError('native transcript tool name differs from actual completed tool')
    actual = tool.get('result')
    if tool.get('error') or tool.get('redacted_paths') or tool.get('result_redacted_paths') or not isinstance(actual, dict) or result.get('isError') is True:
        raise ValueError('tool boundary requires safe actual successful native result')
    if result.get('content') != actual.get('content') or ('details' in result and result['details'] != actual.get('details')):
        raise ValueError('persisted native result differs from actual tool_end result')
    if redacted_id is not None and result.get('isError', False) != actual.get('isError', False):
        raise ValueError('redacted UUID candidate has inconsistent actual/persisted error status')
    if redacted_id is not None and 'arguments' not in tool:
        raise ValueError('redacted UUID candidate lacks actual executed arguments')
    binding_proof = None
    if argument_binding is not None:
        from native_argument_binding import validate_binding
        if not native_mapping or native_authority is None:
            raise ValueError('native argument binding requires actual native SQLite authority')
        binding_proof = validate_binding(argument_binding['native_events'], payload, tool, assistant, call,
                                         native_authority, argument_binding)
    elif 'arguments' in tool and call.get('arguments') != tool['arguments']:
        raise ValueError('persisted native arguments differ from actual tool execution')
    history = payload.get('input')
    if not isinstance(history, list):
        raise ValueError('boundary request lacks explicit real Responses history')
    mapping = 'native-composite-prefix'
    if assistant.get('api') == 'openai-responses':
        if assistant.get('provider') != 'openai' or assistant.get('model') != payload.get('model'):
            raise ValueError('tool boundary does not support a changed Responses provider/model replay mapping')
        wire_id = native_openai_responses_wire_call_id if native_mapping else openai_responses_wire_call_id
        normalized_id = wire_id(call_id)
        mapping = NATIVE_RESPONSES_ID_MAPPING if native_mapping else OPENAI_RESPONSES_ID_MAPPING
        aliases = {}
        for _, message in messages:
            if not isinstance(message, dict) or message.get('role') != 'assistant':
                continue
            for block in message.get('content', []) if isinstance(message.get('content'), list) else []:
                if not isinstance(block, dict) or block.get('type') != 'toolCall':
                    continue
                identity = block.get('id')
                alias = wire_id(identity)
                if alias in aliases and aliases[alias] != identity:
                    raise ValueError('native history has colliding canonical Responses call identities')
                aliases[alias] = identity
        match_id = lambda identity: identity
    else:
        match_id = normalized
    calls = [item for item in history if isinstance(item, dict) and item.get('type') == 'function_call'
             and match_id(item.get('call_id')) == normalized_id]
    outputs = [item for item in history if isinstance(item, dict) and item.get('type') == 'function_call_output'
               and match_id(item.get('call_id')) == normalized_id]
    if len(calls) != 1 or len(outputs) != 1 or history.index(calls[0]) >= history.index(outputs[0]):
        raise ValueError('boundary request lacks unique ordered selected call/output history')
    arguments = calls[0].get('arguments')
    if isinstance(arguments, str):
        arguments = json.loads(arguments)
    expected_arguments = tool['arguments'] if binding_proof is not None else call.get('arguments')
    if calls[0].get('name') != call.get('name') or arguments != expected_arguments or outputs[0].get('output') != text_content(result['content']):
        raise ValueError('incoming Responses selected call/output differs from persisted native conversation')
    if any(isinstance(item, dict) and item.get('type') in ('function_call', 'function_call_output') for item in history[history.index(outputs[0]) + 1:]):
        raise ValueError('incoming history contains a following tool response')
    if redacted_id is not None:
        raise BoundaryIneligible({'schema_version': 1, 'protocol': PROTOCOL,
            'reason': 'source_verified_redacted_uuid_tool_identity', 'source_redaction_mapping': UUID_FC_REDACTION_MAPPING,
            'actual_call_id': call_id, 'persisted_call_id': persisted_id, 'derived_request_call_id': normalized_id,
            'call_id_mapping': mapping, 'assistant_sha256': digest(assistant), 'tool_result_sha256': digest(result),
            'request_payload_sha256': digest(payload), 'source_identity_redaction_verified': True,
            'actual_tool_result_matches': True, 'request_history_matches': True,
            'recovery_qualified': False, 'request_admission_continues': True})
    return {'passed': True, **({'native_argument_binding': binding_proof} if binding_proof is not None else {}),
            'call_id': call_id, 'request_call_id': calls[0]['call_id'],
            'call_id_mapping': mapping, 'derived_request_call_id': normalized_id,
            'assistant_row_index': assistant_index, 'tool_result_row_index': result_index,
            'assistant_sha256': digest(assistant), 'tool_result_sha256': digest(result),
            'request_payload_sha256': digest(payload), 'no_following_native_message': True,
            'actual_tool_result_matches': True, 'request_history_matches': True}


def publish_stop(path, proof):
    value = {'schema_version': 1, 'protocol': PROTOCOL, 'producer': 'live_recovery',
             'category': 'local_recovery_boundary', 'observed_monotonic_ns': str(time.monotonic_ns()),
             'stopped_before_reservation': True, 'stopped_before_upstream_send': True, **proof}
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, 'w') as stream:
        json.dump(value, stream, ensure_ascii=False)
        stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
    return value


def read_stop(path):
    path = Path(path)
    if not path.exists():
        return None
    if path.is_symlink() or not path.is_file():
        raise ValueError('local recovery marker must be an owned regular file')
    value = json.loads(path.read_text())
    if (value.get('schema_version') != 1 or value.get('protocol') != PROTOCOL or value.get('producer') != 'live_recovery'
            or value.get('category') != 'local_recovery_boundary' or value.get('stopped_before_reservation') is not True
            or value.get('stopped_before_upstream_send') is not True):
        raise ValueError('invalid local recovery stop marker')
    return value
