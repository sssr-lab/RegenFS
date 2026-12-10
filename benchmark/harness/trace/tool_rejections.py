"""Validate native pre-execution veto/actual SDK blocked-result receipt pairs."""
from __future__ import annotations
from capture_common import canonical_hash, result_fingerprint


def validate_rejected_results(rows):
    if not isinstance(rows, (list, tuple)) or any(not isinstance(row, dict) for row in rows):
        raise ValueError('native rejection evidence must contain object rows')
    receipts, seen = [], set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError('native rejection evidence row is not an object')
        if row.get('event_type') != 'tool_rejected_result':
            continue
        identity = (row.get('round_id'), row.get('call_id'))
        if not isinstance(identity[1], str) or not identity[1] or identity[0] is not None and not isinstance(identity[0], str):
            raise ValueError('native rejection call/round identity is invalid')
        proof = row.get('pre_execution_rejection', {})
        if not isinstance(proof, dict):
            raise ValueError('native pre-execution rejection proof is not an object')
        before = [candidate for candidate in rows if candidate.get('round_id') == identity[0]
                  and candidate.get('call_id') == identity[1]
                  and candidate.get('event_type') == 'tool_execution_fenced']
        if len(before) != 1 or not identity[1] or identity in seen:
            raise ValueError('SDK rejected result lacks unique pre-execution veto identity')
        source = before[0]
        expected = dict(proof)
        expected.pop('passed', None)
        result = row.get('result', {})
        if not isinstance(result, dict):
            raise ValueError('SDK rejected result is not an object')
        details = result.get('details', {})
        if not isinstance(details, dict):
            raise ValueError('SDK rejected result details are not an object')
        try:
            for value in (source['observed_monotonic_ns'], row['observed_monotonic_ns']):
                if isinstance(value, bool) or not isinstance(value, (int, str)) or not str(value).isascii() or not str(value).isdigit():
                    raise ValueError('invalid native rejected callback timestamp')
            source_stamp, result_stamp = int(source['observed_monotonic_ns']), int(row['observed_monotonic_ns'])
        except (ValueError, TypeError, KeyError) as exc:
            raise ValueError('native rejected callback timestamps are unavailable') from exc
        if type(source.get('sequence')) is not int or type(row.get('sequence')) is not int or source['sequence'] >= row['sequence']:
            raise ValueError('native rejected callback sequence is not after its source veto')
        if (source.get('sequence') != row.get('rejection_sequence')
                or proof.get('passed') is not True or expected != source.get('pre_execution_rejection')
                or proof.get('call_id') != identity[1] or proof.get('round_id') != identity[0]
                or proof.get('session_key') != row.get('session_key') or row.get('session_key') != source.get('session_key')
                or row.get('tool') != 'exec' or row.get('tool') != source.get('tool') or row.get('tool') != proof.get('tool')
                or not isinstance(row.get('arguments'), dict)
                or row.get('arguments') != source.get('arguments')
                or proof.get('arguments_sha256') != canonical_hash(row.get('arguments'))
                or proof.get('execution_body_entered') is not False or proof.get('checkpoint_created') is not False
                or proof.get('plugin_tool_end_created') is not False
                or details.get('status') != 'blocked' or details.get('deniedReason') != 'plugin-before-tool-call'
                or details.get('reason') != proof.get('block_reason') or details.get('exitCode') is not None
                or row.get('error') or row.get('result_redacted_paths') or row.get('redacted_paths') or source.get('redacted_paths')
                or row.get('raw_result_sha256') != canonical_hash(result)
                or row.get('result_fingerprint') != result_fingerprint(result, row.get('error'))
                or source_stamp >= result_stamp
                or any(candidate.get('call_id') == identity[1] and candidate.get('round_id') == identity[0]
                       and (candidate.get('event_type') == 'tool_end' or candidate.get('event_type') == 'tool_start'
                            and not candidate.get('policy_rejection')) for candidate in rows)):
            raise ValueError('SDK rejected result differs from actual pre-execution veto or executed call')
        seen.add(identity)
        receipts.append({**proof, 'rejection_sequence': source['sequence'], 'result_sequence': row['sequence']})
    return receipts
