"""Join actual native saver and actual fixture admission in one kernel clock."""
import json
from pathlib import Path


def continuation_checkpoint(original, point, records, restored, final, restored_at, epoch):
    """Bind an already-completed resident point to the new worker's real tool."""
    from auditing import pi_transcript
    from registered_recovery import worker_frames, successful_task_tool
    rows, _ = pi_transcript(records)
    tools = {row['call_id'] for row in rows if row.get('event_type') == 'tool_end' and successful_task_tool(row)}
    mappings = [frame for frame, _ in worker_frames(records) if frame.get('event') == 'agentsfs.tool.accepted'
        and frame.get('identity', {}).get('recoveryEpoch') == epoch and frame.get('toolCallId') in tools
        and frame.get('callId') == point.get('native_call_id')
        and frame.get('accepted', {}).get('sequence') == point.get('completed_sequence')]
    decision, accepted, started, completed = [point.get(key) for key in (
        'native_tool_end_decision_monotonic_ns', 'native_tool_end_accepted_monotonic_ns',
        'native_save_started_monotonic_ns', 'native_save_completed_monotonic_ns')]
    qualified = (len(mappings) == 1 and point.get('generation') != original.get('generation')
        and point.get('owner_epoch') != original.get('owner_epoch')
        and all(type(value) is int for value in (decision, accepted, started, completed))
        # The validated decision is captured before enqueue. The accepted event
        # is appended by another scheduling path and may follow save_started.
        and restored_at <= decision <= started <= completed and decision <= accepted and epoch > 0
        and bool(restored.get('id')) and restored.get('id') == final.get('id')
        and bool(restored.get('incarnation')) and restored.get('incarnation') == final.get('incarnation'))
    return dict(qualified=qualified, original_point=original, subsequent_point=point, recovery_epoch=epoch,
        restored_monotonic_ns=restored_at, session_id=final.get('id'), incarnation=final.get('incarnation'),
        tool_call_id=mappings[0]['toolCallId'] if len(mappings) == 1 else None,
        authority='actual new resident generation/owner, SDK success and native accepted-tool mapping; no added save')


def timeline(service_events, outer_events, arm):
    native = [json.loads(line) for line in Path(service_events).read_text().splitlines()]
    outer = [json.loads(line) for line in Path(outer_events).read_text().splitlines()]
    starts = {(row.get('owner_id'), row.get('sequence')): row for row in native if row.get('event') == 'save_started'}
    intervals = []
    for row in native:
        key = (row.get('owner_id'), row.get('sequence'))
        if row.get('event') == 'save_completed' and key in starts:
            start = starts[key]
            intervals.append(dict(owner_id=key[0], sequence=key[1], call_id=start.get('call_id'),
                                  started_monotonic_ns=start['at_ns'], completed_monotonic_ns=row['at_ns']))
    requests = []
    for row in outer:
        if row.get('event') != 'fixture-request' or row.get('admission') != 'accepted':
            continue
        at = row['monotonic_ns']
        overlapping = [value for value in intervals if value['started_monotonic_ns'] <= at < value['completed_monotonic_ns']]
        requests.append(dict(request_id=row['request_id'], recovery_epoch=row.get('epoch'),
                             admitted_monotonic_ns=at, overlapping_saves=overlapping))
    overlaps = [row for row in requests if row['overlapping_saves']]
    qualified = bool(intervals and requests) and (bool(overlaps) if arm == 'opt' else not overlaps)
    return dict(qualified=qualified, schedule='opt' if arm == 'opt' else 'base',
                clock_domain='same Linux kernel CLOCK_MONOTONIC, host provider and native controller',
                actual_save_intervals=intervals, actual_http_admissions=requests,
                requests_during_native_save=len(overlaps),
                scope='observed admission/save ordering; no inferred configured overlap or native gate duration')
