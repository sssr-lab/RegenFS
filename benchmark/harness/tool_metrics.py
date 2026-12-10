"""Read-only tool/save projection without execution side effects.

Only producer timestamps time an interval. Worker wrapper receive times serve
one check: per worker clock and recovery epoch, receipt minus emission on the
host clock must be non-negative with a minimum of at most 10 ms. Worker, relay
and host read one kernel CLOCK_MONOTONIC, so the offset is zero; the check
catches a shifted clock such as a restored time namespace, and only a worker
clock that passes it is used together with the host clock (the gate events of
call blocking). CRIU restores the CRAB process tree in a time namespace whose
CLOCK_MONOTONIC continues from the dump: a constant shift by the dump-to-restore
interval, while CLOCK_REALTIME is never namespaced. A frame relayed inside the
worker namespace and wrapped on the host therefore measures that shift, and an
epoch whose frames all measure one shift is checked again with it removed.
Explicit clockDomain identities may
be shared; legacy wrapped worker clocks are local to one container/attempt/epoch
and never compared with native/host clocks.
Sizes mean UTF-8 canonical JSON bytes, not file IO or provider token usage.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
import re

SCOPE = ('runId', 'trialId', 'attemptId', 'recoveryEpoch', 'controlEpoch')
GOAL = ('create_goal', 'get_goal', 'update_goal')
PAIRING_BOUND_NS = 10_000_000
# A frame's receipt is stamped when the harness reader drains the worker's frame file, every 100 ms (methods/crab.py,
# methods/container_worker.py), so receipt minus emission spreads evenly from 0 to the period. Two clocks agree when the
# smallest of them is within one period and a margin for a late reader. Measured over 1565 rows: the clocks only this
# bound lets through keep their largest delay within 100.8 ms and a shift measured from each frame's own two records of
# under 1 ms in the median; a CRIU-restored clock is at least 3.2 s off until that shift is removed.
RECEIPT_BOUND_NS = 150_000_000


def _number(value):
    if isinstance(value, bool):
        return None
    try:
        result = float(value)
        return result if math.isfinite(result) and result >= 0 else None
    except (TypeError, ValueError, OverflowError):
        return None


def _ns(value):
    # Preserve integer ns without passing large clock values through float.
    if isinstance(value, bool):
        return None
    try:
        result = int(value)
        return result if result >= 0 and str(value) == str(result) else None
    except (TypeError, ValueError, OverflowError):
        return None


def _scope(event):
    identity = event.get('identity') or {}
    return tuple(identity.get(k) for k in SCOPE)


def _scoped(scope):
    return all(value is not None for value in scope)


def _encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf8')


def _size(value):
    if value is None:
        return None
    encoded = _encoded(value)
    return None if b'[REDACTED]' in encoded else len(encoded)


def _metric(value=None, *, clock=None, reason='missing_boundary', basis=None):
    return dict(value_ns=value, unit='nanoseconds', clock_domain=clock,
                reason=None if value is not None else reason, basis=basis)


def _edge(events, name):
    rows = events.get(name, [])
    return rows[0] if len(rows) == 1 else None


def _span(events, start, end):
    if len(events.get(start, [])) > 1 or len(events.get(end, [])) > 1:
        return _metric(reason='conflicting_boundary')
    a, b = _edge(events, start), _edge(events, end)
    if not a or not b:
        return _metric()
    if not a['_clock'] or not b['_clock']:
        return _metric(reason='source_clock_unavailable')
    if a['_clock'] != b['_clock']:
        return _metric(reason='clock_domain_mismatch')
    if a['_at'] is None or b['_at'] is None:
        return _metric(clock=a['_clock'], reason='source_timestamp_unavailable')
    if b['_at'] < a['_at']:
        return _metric(clock=a['_clock'], reason='negative_source_interval')
    return _metric(b['_at'] - a['_at'], clock=a['_clock'], basis=start + ' -> ' + end)


def _interval(event, start='startedMonotonicNs', end='completedMonotonicNs'):
    a, b = _ns(event.get(start)), _ns(event.get(end))
    value = b - a if a is not None and b is not None and b >= a else None
    return _metric(value, clock=event['_clock'], reason='missing_or_invalid_source_interval', basis=start + ' -> ' + end)


def _clock_pairing(rows):
    """Host receipt minus worker emission per worker clock and receipt epoch.

    The receipt epoch is the recovery epoch of the host when it received the
    frame, as the CRAB wrapper records it: a restored process first speaks
    under the identity its checkpoint captured, on its restored clock. An epoch
    that fails the check is checked again with its measured clock shift
    removed, only when every frame measured the shift and the shifts agree
    within the bound; clock_shift_ns is the worker clock minus the host clock.
    The check is on the smallest receipt delay, and the reader's period sets how
    small it can be expected to get (RECEIPT_BOUND_NS): a bound under the period
    fails a clock that agrees whenever no frame happens to land just before a read,
    which takes few frames, as in the restored epoch of a script or a short row.
    """
    groups = defaultdict(list)
    for row in rows:
        clock = row['_clock']
        if (row['_received_at'] is not None and row['_at'] is not None and clock
                and not clock.startswith(('artifact:', 'legacy-worker:'))):
            groups[(clock, row['_receipt_epoch'])].append(row)
    result = []
    for (clock, epoch), members in sorted(groups.items(), key=repr):
        shift, values = 0, sorted(row['_received_at'] - row['_at'] for row in members)
        shifts = sorted(row['_clock_shift'] for row in members if row['_clock_shift'] is not None)
        if (not 0 <= values[0] <= RECEIPT_BOUND_NS and len(shifts) == len(members)
                and shifts[-1] - shifts[0] <= PAIRING_BOUND_NS):
            shifted = sorted(row['_received_at'] - (row['_at'] - shifts[len(shifts) // 2]) for row in members)
            if 0 <= shifted[0] <= RECEIPT_BOUND_NS:
                shift, values = shifts[len(shifts) // 2], shifted
        result.append(dict(worker_clock=clock, recovery_epoch=epoch, frames=len(values), min_ns=values[0],
                           median_ns=values[len(values) // 2], max_ns=values[-1], negative=sum(v < 0 for v in values),
                           qualified=0 <= values[0] <= RECEIPT_BOUND_NS, clock_shift_ns=shift,
                           clock_shift_basis=None if not shift else
                           'median over frames of relay (monotonic - realtime) minus host (monotonic - realtime); '
                           'receipts checked after removing it'))
    return result


def _execution(row, paired):
    """The inner tool execute(): for bash, from the command reaching the attached
    shell to the shell's exit on every path, so attachment and drain are never
    execution; otherwise the bridge interval for RegenFS, else SDK durationMs."""
    durations = row['durations']
    visible_clock = durations['visible']['clock_domain']
    if row['tool'] == 'bash':
        command = durations['command']
        if command['value_ns'] is not None and command['clock_domain'] != visible_clock:
            return _metric(reason='command_clock_differs_from_tool_clock')
        return command
    if durations['execute']['value_ns'] is not None:
        if durations['execute']['clock_domain'] != visible_clock and not {visible_clock, durations['execute']['clock_domain']} <= paired:
            return _metric(reason='execute_clock_not_paired')
        return durations['execute']
    reported = durations['sdk_reported']
    if reported['value_ns'] is None:
        return _metric(reason='execution_duration_unavailable')
    return _metric(reported['value_ns'], clock=visible_clock, basis='SDK durationMs around tool.execute()')


def match_harness_handshakes(calls, handshakes, pairing):
    """Pair host handshake intervals with emitted tool intervals, one to one.

    ``calls`` contains (full tool key, source boundaries) pairs. Worker receipt
    times only qualify its clock; batched delivery must not move a tool's
    interval. The native RegenFS scope setup is a different measurement.
    """
    results, consumers = {}, defaultdict(list)
    for key, boundaries in calls:
        key = tuple(key)
        result = _metric(reason='handshake_not_recorded')
        results[key] = result
        start, end = _edge(boundaries, 'start'), _edge(boundaries, 'end')
        span = _span(boundaries, 'start', 'end')
        if span['value_ns'] is None:
            result['reason'] = span['reason']
            continue
        scope = key[:-1]
        clocks = [p for p in pairing if p['worker_clock'] == start['_clock']
                  and p['recovery_epoch'] == scope[3] and p['qualified']]
        if (len(clocks) != 1 or any(edge.get('_receipt_epoch', scope[3]) != scope[3]
                                    for edge in (start, end))):
            result['reason'] = 'handshake_clock_not_paired'
            continue
        shift = clocks[0].get('clock_shift_ns', 0)
        lower, upper = start['_at'] - shift, end['_at'] - shift
        candidates, incomplete = [], False
        for index, handshake in enumerate(handshakes):
            if tuple(handshake['scope']) != scope:
                continue
            a, b = handshake['started_ns'], handshake['ready_ns']
            if a is None or b is None or b < a:
                at = handshake.get('completed_ns')
                incomplete |= at is not None and lower <= at <= upper
            elif lower <= a <= b <= upper:
                candidates.append(index)
        if len(candidates) == 1:
            index = candidates[0]
            handshake = handshakes[index]
            results[key] = dict(_metric(handshake['ready_ns'] - handshake['started_ns'],
                clock='harness monotonic', basis='host ready_ns - started_ns; uniquely enclosed by '
                'the emitted SDK tool interval on a qualified host/worker clock'),
                kind='harness_cgroup', receipt_index=index,
                started_ns=handshake['started_ns'], ready_ns=handshake['ready_ns'])
            consumers[index].append(key)
        elif candidates:
            result['reason'] = 'ambiguous_handshake_receipts'
        elif incomplete:
            result['reason'] = 'handshake_timing_incomplete'
    for keys in consumers.values():
        if len(keys) > 1:
            for key in keys:
                results[key] = _metric(reason='handshake_shared_by_multiple_tools')
    return results


BOUNDARY_BASIS = ('framework boundary set-up plus the shell spawn returning -> command released, '
                  'less the native write nested in it; intervals on one clock, never summed step costs')
# Stamps a boundary keeps in order between the shell's spawn and the command's release.
BOUNDARY_CHAIN = ('pid_read_ns', 'pid_matched_ns', 'attached_ns', 'ready_ns')


def _boundary_parts(spawned, released, prep, stamps, excluded):
    """The boundary's parts on the host clock. spawned_to_pid_read stands alone: it
    holds RegenFS's shell bootstrap, so a report can say what deducting it changes."""
    read, matched = stamps.get('pid_read_ns'), stamps.get('pid_matched_ns')
    attached, ready = stamps.get('attached_ns'), stamps.get('ready_ns')
    return dict(prep_ns=prep, spawned_to_pid_read_ns=read - spawned if read is not None else None,
                pid_match_ns=matched - read if read is not None and matched is not None else None,
                attach_ns=(attached if attached is not None else ready) - matched if matched is not None and ready is not None else None,
                # A receipt written before attached_ns holds the signal inside attach_ns.
                ready_signal_ns=ready - attached - excluded if attached is not None and ready is not None else None,
                release_ns=released - ready if ready is not None else None)


def _ordered(values):
    return all(value is not None for value in values) and all(a <= b for a, b in zip(values, values[1:]))


def _framework_boundary(row, matched, handshakes, native, sharers, pairing, system):
    """What the framework's process boundary added to this bash call.
    One rule on every path: the generic set-up, plus the interval from the shell's
    spawn returning to the command's release, less the native write nested in it.
    Only explicit intervals count, so asynchronous and nested work is never added
    twice. RegenFS's scope_setup_ns and costs.steps stay native: steps are totals
    without timestamps and can nest. A value is given only when every stamp lies in
    order inside the call's own tool interval. Not counted on any path: RegenFS's
    docker_inspect (its writer attestation needs it) and every tool's drain and
    scope teardown, kept in raw as a record.
    """
    identity = dict(row['identity'], tool_call_id=row['tool_call_id'], native_call_id=row['native_call_id'])
    if row['tool'] != 'bash':
        return dict(_metric(0, basis='this tool has no process boundary'), kind='no_process_boundary', identity=identity)
    def result(kind, reason, **fields):
        return dict(_metric(reason=reason), kind=kind, identity=identity, **fields)
    if system == 'crab':
        # Not a missing measurement: CRAB's bash has no cgroup handshake to deduct.
        return result('not_applicable', 'no_cgroup_handshake_path')
    boundaries = row['_boundaries']
    if system == 'agentsfs' or row['native_call_id'] or 'spawned' in boundaries:
        # RegenFS's worker path: the boundary is set up before the shell is spawned.
        records = native.get(row['native_call_id'], [])
        if not records:
            return result('agentsfs_native_path', 'boundary_not_measured')
        if len(records) > 1 or sharers.get(row['native_call_id'], 1) > 1:
            return result(records[0]['path'], 'boundary_shared_by_multiple_tools')
        record = records[0]
        kind, spawned, released = record['path'], _edge(boundaries, 'spawned'), _edge(boundaries, 'command')
        stamps = {name: _ns(record.get(name)) for name in BOUNDARY_CHAIN}
        intervals = [[_ns(a), _ns(b)] for a, b in record.get('prep_ns') or []]
        before_spawn, after_spawn = [edge for pair in intervals for edge in pair], []
        written = [_ns(record.get('observation_write_started_ns')), _ns(record.get('observation_write_completed_ns'))]
        failed = record.get('attach_error')
        raw = {name: value for name, value in record.items() if name != 'path'}
        keep = dict(background_violation=record.get('background_violation') is True,
                    # Plan D42: processes killed and drained at the tool's end, listed, not a violation.
                    **({'background_killed': record['background_killed']} if 'background_killed' in record else {}))
    else:
        # The generic path: the whole interval from spawn to release is the boundary's.
        kind, metric = 'harness_cgroup', matched.get(tuple(row['key']), _metric(reason='handshake_not_recorded'))
        if metric['value_ns'] is None:
            return result(kind, metric['reason'])
        receipt = handshakes[metric['receipt_index']]
        spawned, released = row.get('_process_edges', (None, None))
        timing = receipt.get('timing') or {}
        stamps = {name: _ns(timing.get(name)) for name in BOUNDARY_CHAIN}
        started, created = _ns(timing.get('started_ns')), _ns(timing.get('scope_created_ns'))
        intervals, before_spawn, after_spawn = [], [], [started, created]
        written, failed = [None, None], None
        raw = dict(timing, finish=receipt.get('finish'))
        # D19's view of the generic handshake stays reproducible.
        keep = dict(background_violation=receipt.get('background_violation') is True, ready_minus_started_ns=metric['value_ns'])
    raw.update(spawned_worker_ns=(spawned or {}).get('_at'), command_sent_worker_ns=(released or {}).get('_at'))
    keep['raw'] = raw
    if not released or stamps['ready_ns'] is None or failed:
        return result(kind, 'boundary_not_released', **keep)
    if not spawned:
        return result(kind, 'spawn_not_recorded', **keep)
    start, end = _edge(boundaries, 'start'), _edge(boundaries, 'end')
    if not start or not end or {spawned['_clock'], released['_clock'], end['_clock']} != {start['_clock']}:
        return result(kind, 'boundary_clock_not_paired', **keep)
    epoch = row['key'][3]
    clocks = [p for p in pairing if p['worker_clock'] == start['_clock'] and p['recovery_epoch'] == epoch and p['qualified']]
    if len(clocks) != 1 or any(edge.get('_receipt_epoch', epoch) != epoch for edge in (start, end)):
        return result(kind, 'boundary_clock_not_paired', **keep)
    shift = clocks[0].get('clock_shift_ns', 0)
    raw.update(tool_start_worker_ns=start['_at'], tool_end_worker_ns=end['_at'], worker_clock=start['_clock'], clock_shift_ns=shift)
    lower, spawn, release, upper = (edge['_at'] - shift for edge in (start, spawned, released, end))
    steps = [stamps[name] for name in BOUNDARY_CHAIN if stamps[name] is not None or name != 'attached_ns']
    ordered = _ordered([lower, *before_spawn, spawn, *after_spawn, *steps, release, upper])
    if kind != 'harness_cgroup' and not intervals:
        ordered = False
    excluded = 0
    if ordered and (written[0] is not None or written[1] is not None):
        ordered = _ordered([stamps['attached_ns'], *written, stamps['ready_ns']])
        excluded = written[1] - written[0] if ordered else 0
    if not ordered:
        return result(kind, 'boundary_outside_tool_interval', **keep)
    set_up = sum(b - a for a, b in intervals)
    parts = _boundary_parts(spawn, release, after_spawn[1] - after_spawn[0] if after_spawn else set_up, stamps, excluded)
    return dict(_metric(set_up + release - spawn - excluded, clock='harness monotonic', basis=BOUNDARY_BASIS), kind=kind,
                identity=identity, parts=parts, excluded_native=dict(observation_write_ns=excluded), **keep)


def _deductible(row, in_tool):
    """The boundary as a deduction from this call's wait: it must lie within in_tool."""
    boundary = row['durations'].get('framework_boundary') or _metric(reason='boundary_record_missing')
    value = boundary['value_ns']
    if value is None:
        return dict(_metric(reason=boundary['reason']), kind=boundary.get('kind'))
    if value == 0 and boundary.get('kind') == 'no_process_boundary':
        return dict(_metric(0, basis=boundary['basis']), kind=boundary['kind'])
    if in_tool['value_ns'] is None:
        return dict(_metric(reason='in_tool_unavailable'), kind=boundary.get('kind'))
    if value > in_tool['value_ns']:
        return dict(_metric(reason='boundary_exceeds_in_tool'), kind=boundary.get('kind'))
    return dict(_metric(value, clock=boundary['clock_domain'], basis=boundary['basis']), kind=boundary.get('kind'))


def _call_blocking(tool_rows, providers, model_gate, pairing, oracle_waits=None):
    """Each tool call's time outside model inference and the inner execute().

    in_tool is the visible tool interval minus execution; after_tool runs from
    the tool's end to the next tool start or model request; request_hold is,
    for a following model request, the time before its upstream send plus any
    time between upstream settlement and the worker's end of that request.
    On a restore row the independent oracle runs at the gate (before_admit)
    on the request path; that interval is oracle cost, excluded from
    request_hold and reported apart (oracle_admission).
    Pi runs tools sequentially; an overlap leaves the call unavailable.
    """
    paired = {(row['worker_clock'], row['recovery_epoch']): row['clock_shift_ns'] for row in pairing if row['qualified']}
    clocks = {clock for clock, _ in paired}
    oracle_waits = oracle_waits or {}
    calls = defaultdict(list)
    for row in tool_rows:
        start, end = _edge(row['_boundaries'], 'start'), _edge(row['_boundaries'], 'end')
        if start and end and start['_at'] is not None and end['_at'] is not None and start['_clock'] == end['_clock']:
            calls[tuple(row['key'][:-1])].append((start['_at'], 'tool', row, start, end))
    for key, boundaries in providers.items():
        request, end = _edge(boundaries, 'request'), _edge(boundaries, 'end')
        if request and request['_at'] is not None:
            calls[tuple(key[:-1])].append((request['_at'], 'request', key, request, end))
    gates = defaultdict(list)
    for (scope, _), edges in model_gate.items():
        if 'pi-gate-request' in edges:
            gates[scope].append(edges)
    for row in tool_rows:
        row['call_blocking'] = dict(total=_metric(reason='tool_boundaries_unavailable'))
    for scope, items in calls.items():
        items.sort(key=lambda item: item[0])
        for index, (_, kind, row, start, end) in enumerate(items):
            if kind != 'tool':
                continue
            execution = _execution(row, clocks)
            visible = row['durations']['visible']
            in_tool = (_metric(visible['value_ns'] - execution['value_ns'], clock=visible['clock_domain'],
                               basis='visible tool interval minus inner execute()')
                       if execution['value_ns'] is not None else _metric(reason=execution['reason']))
            after, hold, following = _metric(reason='no_following_call'), _metric(0, basis='next call is a tool'), None
            if index + 1 < len(items):
                _, following, _, next_start, next_end = items[index + 1]
                if next_start['_at'] < end['_at']:
                    after = _metric(reason='overlapping_calls')
                elif next_start['_clock'] != end['_clock']:
                    after = _metric(reason='clock_domain_mismatch')
                else:
                    after = _metric(next_start['_at'] - end['_at'], clock=end['_clock'],
                                    basis='tool end -> next tool start or model request')
                if following == 'request':
                    hold = _request_hold(next_start, next_end, gates.get(scope, []), paired, oracle_waits.get(scope, []))
            parts = dict(in_tool=in_tool, after_tool=after, request_hold=hold)
            missing = [name for name, value in parts.items() if value['value_ns'] is None]
            total = (_metric(reason=parts[missing[0]]['reason']) if missing else
                     _metric(sum(value['value_ns'] for value in parts.values()), clock=visible['clock_domain'],
                             basis='in_tool + after_tool + request_hold'))
            row['call_blocking'] = dict(total=total, next_call=following, execution=execution,
                                        handshake=row['durations'].get('handshake', _metric(reason='handshake_not_recorded')),
                                        framework_deductible=_deductible(row, in_tool), **parts)
    observed = [interval for interval in (_admission_observer(edges['pi-gate-request']) for edges in model_gate.values()
                                          if 'pi-gate-request' in edges) if interval]
    return _blocking_summary(tool_rows, pairing, observed)


def _admission_observer(gate):
    """The gate's before_admit call, start to return, inside its request window."""
    start = _ns(gate.get('admission_observer_started_monotonic_ns'))
    end = _ns(gate.get('admission_observer_returned_monotonic_ns'))
    received = _ns(gate.get('received_monotonic_ns'))
    if start is None or end is None or received is None or gate['_at'] is None:
        return None
    return (start, end) if received <= start <= end <= gate['_at'] else None


def _request_hold(request, end, gates, paired, oracle_waits=()):
    def host(frame):  # the frame time on the host clock, or None when unpaired
        shift = paired.get((frame['_clock'], frame['_receipt_epoch']))
        return frame['_at'] - shift if shift is not None and frame['_at'] is not None else None
    sent = host(request)
    if sent is None:
        return _metric(reason='worker_clock_not_paired_with_host')
    finished = host(end) if end is not None and end['_at'] is not None else None
    if end is not None and end['_at'] is not None and finished is None:
        return _metric(reason='worker_clock_not_paired_with_host')
    candidates = [edges for edges in gates
                  if _ns(edges['pi-gate-request'].get('received_monotonic_ns')) is not None
                  and _ns(edges['pi-gate-request']['received_monotonic_ns']) >= sent - PAIRING_BOUND_NS
                  and (finished is None or edges['pi-gate-request']['_at'] <= finished)]
    if not candidates:
        return _metric(reason='gate_request_unmatched')
    edges = min(candidates, key=lambda edges: _ns(edges['pi-gate-request']['received_monotonic_ns']))
    settled = edges.get('pi-gate-settled')
    if finished is None or settled is None or settled['_at'] is None:
        return _metric(reason='request_settlement_unavailable')
    before = edges['pi-gate-request']['_at'] - sent
    # The recovery oracle runs at the gate between receipt and upstream send
    # (before_admit); the gate records that call, start to return, and it
    # contains any oracle save wait. Older rows lack it: there only the
    # RegenFS save wait was recorded, and only it is excluded.
    gate = edges['pi-gate-request']
    if any(name in gate for name in ('admission_observer_started_monotonic_ns', 'admission_observer_returned_monotonic_ns')):
        observed = _admission_observer(gate)
        if observed is None:
            return _metric(reason='oracle_admission_interval_outside_request_window')
        oracle, excluded = observed[1] - observed[0], 'recovery oracle admission interval (gate before_admit) excluded'
    else:
        received = _ns(gate['received_monotonic_ns'])
        oracle = sum(finish - start for start, finish in oracle_waits if received <= start <= finish <= gate['_at'])
        excluded = 'recovery oracle save wait excluded'
    return _metric(before - oracle + max(0, finished - settled['_at']), clock=request['_clock'],
                   basis='request -> upstream send, plus upstream settlement -> worker request end; ' + excluded +
                         ('; worker times on the host clock after removing the restored clock shift'
                          if sent != request['_at'] else ''))


def _blocking_summary(tool_rows, pairing, observed=()):
    measured = [row['call_blocking'] for row in tool_rows if row['call_blocking']['total']['value_ns'] is not None]
    values = sorted(part['total']['value_ns'] for part in measured)
    def total(name):
        return _metric(sum(part[name]['value_ns'] for part in measured) if measured else None,
                       reason='no_measured_tool_call', basis='sum over measured tool calls')
    shakes = [row['durations']['handshake']['value_ns'] for row in tool_rows
              if (row['durations'].get('handshake') or {}).get('value_ns') is not None]
    # Coverage of the deduction over bash calls: a missing value is never read as 0.
    bash = [row['call_blocking'].get('framework_deductible') or
            dict(_metric(reason=row['call_blocking']['total']['reason']), kind=None)
            for row in tool_rows if row['tool'] == 'bash']
    deducted = [item for item in bash if item['value_ns'] is not None]
    return dict(tool_calls=len(tool_rows), measured=len(measured), total=total('total'),
                median=_metric(values[len(values) // 2] if values else None, reason='no_measured_tool_call'),
                mean=_metric(sum(values) // len(values) if values else None, reason='no_measured_tool_call'),
                components={name: total(name) for name in ('in_tool', 'after_tool', 'request_hold')},
                framework_deductible=_metric(sum(item['value_ns'] for item in deducted) if deducted else None,
                                             reason='no_framework_deductible', basis='sum over bash calls with a value'),
                framework_deductible_coverage=dict(
                    bash_calls=len(bash), deducted=len(deducted),
                    by_kind=dict(sorted(Counter(str(item['kind']) for item in bash).items())),
                    missing_reasons=dict(sorted(Counter(item['reason'] for item in bash if item['value_ns'] is None).items()))),
                handshake=_metric(sum(shakes) if shakes else None, reason='no_handshake_recorded',
                                  basis='sum over bash calls with a recorded process-boundary handshake; part of in_tool; '
                                        'CRAB attaches no cgroup and records none'),
                handshake_calls=len(shakes),
                oracle_admission=_metric(sum(end - start for start, end in observed) if observed else None,
                                         reason='no_admission_observer_interval',
                                         basis='recovery oracle at the gate (before_admit), start to return, summed over '
                                               'admitted requests; oracle cost, excluded from request_hold'),
                oracle_admission_requests=len(observed),
                clock_pairing=pairing,
                scope='time outside model inference and the inner tool execute(); harness overhead included, '
                      'reported beside NoCP and never subtracted')


PYTHON_CALL = re.compile(r'\bpython(?:3(?:\.\d+)?)?\b')


def _harness_python(args):
    """Whether a call names the harness's control Python, or runs any Python.

    The in-container controller needs a Python; for an image without one the
    harness supplies it (apt closure on PATH, or a lower-layer copy mounted at
    /opt/agentsfs-pi). Both counts are for review; they never change a row.
    """
    text = json.dumps(args) if args is not None else ''
    return dict(path_reference='/opt/agentsfs-pi' in text, python_invocation=bool(PYTHON_CALL.search(text)))


def command_label(name, args):
    if name in ('edit', 'write'):
        return 'edit'
    if name != 'bash' or not isinstance(args, dict):
        return 'unknown'
    command = args.get('command', '')
    if not isinstance(command, str):
        return 'unknown'
    labels = set()
    if re.search(r'\b(pytest|ctest|unittest|jest|vitest)\b|\b(npm|cargo|go)\s+test\b', command):
        labels.add('test')
    if re.search(r'\b(make|cmake|ninja|gcc|clang|rustc)\b|\b(npm|cargo|go)\s+build\b', command):
        labels.add('build')
    if re.search(r'\b(sed\s+-i|apply_patch|patch)\b|(?:>|>>)', command):
        labels.add('edit')
    # Shell snippets contain arbitrary code; retain uncertainty for unrecognized
    # compound segments rather than treating a single keyword as whole workload.
    segments = re.split(r'&&|\|\||[;\n|]', command)
    unknown = any(segment.strip() and not re.search(
        r'^\s*cd\s|\b(pytest|ctest|unittest|jest|vitest|make|cmake|ninja|gcc|clang|rustc|apply_patch|patch)\b|\b(npm|cargo|go)\s+(test|build)\b|\bsed\s+-i|(?:>|>>)', segment)
        for segment in segments)
    if len(labels) > 1 or (labels and unknown):
        return 'mixed'
    return next(iter(labels)) if labels else 'unknown'


def _unwrap(event, source, *, native_artifact=False):
    container = event.get('container')
    wrapped = False
    outer = relay = event
    received = _ns(event.get('monotonic_ns'))  # the outermost record's host clock
    # Only CRAB restores the worker process itself; its wrapper names the host
    # recovery epoch at receipt. Other wrappers relay a worker that lives on.
    receipt_epoch = event.get('recovery_epoch') if event.get('event') == 'crab-worker' else None
    while event.get('event') in ('agentsfs-worker', 'crab-worker', 'pi-worker'):
        wrapped = True
        relay = event
        child = event.get('raw') if event.get('event') in ('agentsfs-worker', 'crab-worker') else event.get('native')
        if not isinstance(child, dict):
            break
        event = child
    # The innermost wrapper is written beside the worker. With a separate host
    # record around it, their (monotonic - realtime) differ by the clock shift
    # of the worker namespace (CLOCK_REALTIME is not namespaced).
    readings = [_ns(record.get(name)) for record in (relay, outer) for name in ('monotonic_ns', 'timestamp_ns')]
    shift = ((readings[0] - readings[1]) - (readings[2] - readings[3])
             if relay is not outer and None not in readings else None)
    row = dict(event)
    scope = _scope(row)
    worker = 'monotonicNs' in row or row.get('type') == 'event'
    clock = row.get('clockDomain')
    if not clock:
        if worker and wrapped and container and _scoped(scope):
            clock = 'legacy-worker:' + json.dumps([container, *scope], separators=(',', ':'))
        elif not worker:
            # Local artifact clock only. Its name does not assert alignment with
            # another file, even if both producers happen to use CLOCK_MONOTONIC.
            clock = 'artifact:' + source
    row.update(_scope=scope, _clock=clock, _native_artifact=native_artifact,
               _at=_ns(row.get('monotonicNs') if worker else row.get('at_ns', row.get('monotonic_ns'))),
               _received_at=received if wrapped and not native_artifact else None,
               _receipt_epoch=receipt_epoch if type(receipt_epoch) is int and not native_artifact else scope[3],
               _clock_shift=shift if wrapped and not native_artifact else None)
    return row



CRAB_DURATION_SCOPES = {
    'checkpoint.flow.duration_ms': 'scheduler query, job wait and completion; automatic ends before later resume, manual includes its pause/resume path',
    'checkpoint.process.duration_ms': 'original process worker checkpoint',
    'checkpoint.filesystem.duration_ms': 'original filesystem worker checkpoint; may overlap process',
    'checkpoint.persist_artifacts.duration_ms': 'original artifact persistence',
    'checkpoint.persist_manifest.duration_ms': 'original manifest persistence including nested write/retention',
    'checkpoint.write_manifest.duration_ms': 'original manifest write',
    'checkpoint.retention_policy.duration_ms': 'original retention policy',
    'executor.job.duration_ms': 'original executor job including worker and persistence work',
}


def _crab_native_costs(inventories):
    """Join explicit original elapsed metrics; never infer absolute clock bounds."""
    operations, drops = {}, []
    duplicates = foreign = malformed = inventory_gaps = 0
    for source, document in inventories:
        sandbox = document.get('sandbox_id')
        telemetry = document.get('telemetry') or {}
        if not isinstance(telemetry, dict):
            malformed += 1
            continue
        if document.get('status') != 'observed' or document.get('errors') or telemetry.get('status') != 'observed':
            inventory_gaps += 1
        records = telemetry.get('records', [])
        if not isinstance(records, list):
            malformed += 1
            continue
        for index, record in enumerate(records):
            if not isinstance(record, dict):
                malformed += 1
                continue
            name, kind = record.get('name'), record.get('kind')
            attrs = record.get('attributes') or {}
            if not isinstance(attrs, dict):
                malformed += 1
                continue
            reference = dict(artifact=source, telemetry_source=telemetry.get('source'),
                source_line=record.get('source_line'), source_line_sha256=record.get('source_line_sha256'))
            if name == 'telemetry.writer.dropped' and kind == 'event':
                drops.append(dict(source=reference, counts={key:attrs.get(key) for key in
                    ('dropped_event_records', 'dropped_metric_records')}, scope='shared native sink; sandbox attribution unavailable'))
                continue
            if not isinstance(name, str):
                malformed += 1
                continue
            metric = kind == 'metric' and name in CRAB_DURATION_SCOPES
            finish = kind == 'event' and name.endswith('.finish') and name[:-7]+'.duration_ms' in CRAB_DURATION_SCOPES
            if not metric and not finish:
                continue
            if not isinstance(sandbox, str) or attrs.get('sandbox_id') != sandbox:
                foreign += 1
                continue
            operation = name[:-12] if metric else name[:-7]
            op_id = attrs.get('op_id')
            key = (sandbox, operation, op_id if isinstance(op_id, str) and op_id else (source, index))
            item = operations.setdefault(key, dict(metrics={}, finishes={}, references=[], inventories=[], op_id=op_id))
            payload = dict(attributes=attrs, **({'value':record.get('value')} if metric else {}))
            signature = _encoded(payload)
            bucket = item['metrics' if metric else 'finishes']
            if signature in bucket: duplicates += 1
            else: bucket[signature] = payload
            if reference not in item['references']: item['references'].append(reference)
            if document not in item['inventories']: item['inventories'].append(document)
    costs, unavailable = [], 0
    for (sandbox, operation, _), item in operations.items():
        # Finish-only records do not invent a zero duration.
        if not item['metrics']:
            unavailable += 1
            continue
        metric = next(iter(item['metrics'].values()))
        attrs, value = metric['attributes'], metric.get('value')
        milliseconds = _number(value) if type(value) in (int, float) else None
        reason = None
        if len(item['metrics']) != 1 or len(item['finishes']) > 1:
            reason = 'conflicting_native_operation_records'
        elif milliseconds is None or not math.isfinite(milliseconds * 1000000):
            reason = 'invalid_source_duration'
        elif not isinstance(item['op_id'], str) or not item['op_id']:
            reason = 'operation_id_missing'
        elif not item['finishes']:
            reason = 'operation_finish_missing'
        else:
            finish_attrs = next(iter(item['finishes'].values()))['attributes']
            if attrs.get('status') != 'succeeded' or finish_attrs.get('status') != 'succeeded':
                reason = 'operation_not_succeeded'
            elif any(attrs.get(key) != finish_attrs.get(key) for key in
                    ('checkpoint_id', 'job_id', 'reason', 'policy', 'request_id', 'request_generation')):
                reason = 'operation_finish_identity_mismatch'
        checkpoint = attrs.get('checkpoint_id')
        if reason is None:
            for document in item['inventories']:
                recorded_points = document.get('points')
                points = [p for p in (recorded_points if isinstance(recorded_points, list) else []) if isinstance(p, dict) and
                    p.get('checkpoint_id') == checkpoint and p.get('sandbox_id') == sandbox]
                completed = document.get('completed_checkpoint_ids')
                if (not isinstance(checkpoint, str) or not checkpoint or not isinstance(completed, list) or
                        completed.count(checkpoint) != 1 or len(points) != 1 or points[0].get('completion_status') != 'completed'):
                    reason = 'checkpoint_not_completed'
                    break
        costs.append(dict(kind='crab-native-duration', system='crab', operation=operation,
            sandbox_id=sandbox, op_id=item['op_id'], checkpoint_id=checkpoint, job_id=attrs.get('job_id'),
            status=attrs.get('status'), reason=attrs.get('reason'), policy=attrs.get('policy'),
            request_id=attrs.get('request_id'), request_generation=attrs.get('request_generation'),
            qualified=reason is None, source_duration=dict(value=value if milliseconds is not None else None, unit='milliseconds'),
            duration=_metric(round(milliseconds*1000000) if reason is None else None,
                reason=reason or 'unavailable', basis='original TelemetryOperation perf_counter_ns elapsed reported in ms; rounded to ns'),
            source_records=item['references'], scope=CRAB_DURATION_SCOPES[operation+'.duration_ms'],
            clock_scope='producer elapsed duration only; no absolute bounds or cross-clock overlap'))
    partial = bool(drops or foreign or malformed or inventory_gaps or unavailable or any(not r['qualified'] for r in costs))
    quality = dict(status='partial' if partial else 'observed' if costs else 'unavailable',
        duplicate_records=duplicates, foreign_records=foreign, malformed_records=malformed,
        inventory_gaps=inventory_gaps, drop_records=drops, finish_without_duration=unavailable,
        duration_records=len(costs), qualified_records=sum(r['qualified'] for r in costs),
        scope='only explicitly supplied native inventory; unknown/failed operations are not zero-cost saves')
    return costs, quality

def _load_json(path):
    """A JSON artifact; RegenFS's metrics.json with the journal its owner left
    when it did not close (since the whole document is written at
    the owner's close) reads as that whole document."""
    path = Path(path)
    if path.name == 'metrics.json' and path.with_suffix('.jsonl').is_file():
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            'tool_metrics_agentfs_metrics', Path(__file__).with_name('vm-scripts') / 'agentfs_checkpoint.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.read_metrics(path)
    return json.loads(path.read_text())


def _read(path):
    path = Path(path)
    if path.suffix == '.jsonl':
        with path.open() as stream:
            return [json.loads(line) for line in stream if line.strip(' \t\r\n')]
    value = _load_json(path)
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return value.get('events', value.get('checkpoint_events', []))
    return []


def _contextfs_durations(metrics, points):
    """ContextFS records only each checkpoint's start (Date.now() in the worker).

    Its pre-tool checkpoint runs in the tool_call hook before the harness admits
    the tool, and its turn checkpoint ("tool") in the turn_end hook before the
    harness records turn_end. A checkpoint lasts from its start to the end of
    that hook, both on the worker's wall clock in ms; the hook's monotonic
    interval bounds it from above. Resume checkpoints precede any tool. The
    extension's metadata file keeps only its newest 50 checkpoints per session
    (DEFAULT_MAX_CHECKPOINTS); the inventory takes older ones from their Pi
    session entries.
    """
    calls = []
    for row in metrics.get('tools', []):
        edges = {name: values[0] for name, values in row.get('source_boundaries', {}).items() if len(values) == 1}
        if all(edges.get(name, {}).get('timestamp_ms') is not None for name in ('start', 'admitted', 'end')):
            calls.append(edges)
    turn_ends = [row for row in metrics.get('turn_ends', []) if row.get('timestamp_ms') is not None]
    durations, bounds, unbracketed, per_trigger = [], [], [], defaultdict(int)
    for point in points:
        receipt = point.get('native_receipt') or {}
        trigger, started = receipt.get('trigger'), receipt.get('timestamp')
        if trigger not in ('pre-tool', 'tool'):
            continue
        hook = None
        if trigger == 'pre-tool':
            hook = next(((call['start'], call['admitted']) for call in calls
                         if call['start']['timestamp_ms'] <= started <= call['admitted']['timestamp_ms']), None)
        else:
            end = next((row for row in turn_ends if row['timestamp_ms'] >= started), None)
            before = [call['end'] for call in calls if call['end']['timestamp_ms'] <= started]
            if end and before:
                hook = (max(before, key=lambda edge: edge['timestamp_ms']), end)
        if hook is None or type(started) is not int:
            unbracketed.append(dict(checkpoint_id=point.get('checkpoint_id'), trigger=trigger))
            continue
        value = (hook[1]['timestamp_ms'] - started) * 1_000_000
        durations.append(value); per_trigger[trigger] += value
        if hook[0]['clock_domain'] == hook[1]['clock_domain']:
            bounds.append(hook[1]['monotonic_ns'] - hook[0]['monotonic_ns'])
    basis = 'checkpoint start to the end of its hook, worker wall clock in ms'
    complete = bool(durations) and not unbracketed
    values = sorted(durations)
    return dict(duration=_metric(sum(durations) if complete else None, basis=basis,
                    reason='unbracketed_tool_boundary_checkpoints' if unbracketed else 'no_tool_boundary_checkpoints'),
                bracketed=dict(count=len(durations), unbracketed=unbracketed,
                    median=_metric(values[len(values) // 2] if values else None, basis=basis, reason='no_bracketed_checkpoint'),
                    triggers={name: _metric(per_trigger[name] if complete else None, basis=basis,
                                            reason='incomplete_bracketing') for name in ('pre-tool', 'tool')},
                    hook_upper_bound=_metric(sum(bounds) if complete and len(bounds) == len(durations) else None,
                        basis='monotonic hook intervals containing each checkpoint', reason='incomplete_bracketing')))


def checkpoint_cost_summary(metrics, system, inventory=None):
    """Independent projections of retained records, never a total CP count.

    CRAB component durations overlap. ContextFS's final inventory includes
    resume points, and lacks saves older than its newest 50 when the Pi session
    was not read. Neither is save-service work.
    """
    def count(value=None, *, applicable=True, scope):
        return dict(value=value if applicable else None, unit='count',
            status=('not_applicable' if not applicable else 'ok' if value is not None else 'unavailable'),
            reason=None if applicable and value is not None else
                'method_has_no_such_operation' if not applicable else 'retained_records_unavailable', scope=scope)

    costs = metrics.get('native_costs', [])
    flows = [row for row in costs if row.get('kind') == 'crab-native-duration'
             and row.get('operation') == 'checkpoint.flow']
    qualified = [row for row in flows if row.get('qualified') is True]
    flow_ns = [row['duration']['value_ns'] for row in qualified]
    flow_scope = 'qualified unique original checkpoint.flow operations; component/executor durations excluded'
    crab = dict(count=count(len(qualified) if flows else None, applicable=system == 'crab', scope=flow_scope),
        observed_operation_count=len(flows) if flows else None,
        duration=_metric(sum(flow_ns) if flows and len(qualified) == len(flows) else None,
            reason='complete_qualified_flow_durations_unavailable', basis=flow_scope),
        component_records=sum(row.get('kind') == 'crab-native-duration' for row in costs),
        triggers={trigger: sum(row.get('reason') == trigger for row in qualified)
                  for trigger in sorted({row.get('reason') for row in qualified if isinstance(row.get('reason'), str)})})

    unique, duplicates, conflicts = {}, 0, 0
    # Other methods' inventories have other keys; only ContextFS's is read here.
    if isinstance(inventory, list) and system == 'contextfs':
        for point in inventory:
            key = point.get('checkpoint_id') if isinstance(point, dict) else None
            if not isinstance(key, str) or not key:
                conflicts += 1
            elif key in unique:
                if point == unique[key]: duplicates += 1
                else: conflicts += 1
            else:
                unique[key] = point
    known = (bool(unique) and not conflicts and all(point.get('completion_status') == 'completed'
        and point.get('retention_state') == 'retained' for point in unique.values()))
    retained_scope = 'completed retained checkpoints in observed final inventory; not cumulative save executions'
    triggers = defaultdict(int)
    for point in unique.values():
        receipt = point.get('native_receipt')
        trigger = receipt.get('trigger') if isinstance(receipt, dict) else None
        triggers[trigger if trigger in ('tool', 'pre-tool', 'resume') else 'unknown'] += 1
    context = dict(count=count(len(unique) if known else None, applicable=system == 'contextfs', scope=retained_scope),
        triggers={name: count(triggers[name] if known else None, applicable=system == 'contextfs', scope=retained_scope)
                  for name in ('tool', 'pre-tool', 'resume', 'unknown')},
        duplicate_records=duplicates, conflicting_records=conflicts,
        **_contextfs_durations(metrics, unique.values() if known else ()))

    saves = metrics.get('saves', [])
    durations = [row['duration']['value_ns'] for row in saves if row['duration']['value_ns'] is not None]
    save_scope = 'observed native save-service intervals including publication; not pure operation or tool blocking'
    service = dict(count=count(len(saves) if saves else None,
        applicable=system not in ('nocp', 'contextfs', 'crab'), scope=save_scope),
        completed_count=count(sum(row.get('status') == 'completed' for row in saves) if saves else None,
            applicable=system not in ('nocp', 'contextfs', 'crab'), scope=save_scope),
        measured_duration_count=len(durations) if saves else None,
        duration=_metric(sum(durations) if saves and len(durations) == len(saves) else None,
            reason='complete_save_service_durations_unavailable', basis=save_scope),
        scope=save_scope)
    for group in (crab, context, service):
        if group['count']['status'] == 'not_applicable':
            group['duration'].update(value_ns=None, status='not_applicable', reason='method_has_no_such_operation')
    return dict(crab_unique_flow=crab, contextfs_retained=context, save_service=service,
        additive=False, scope='independent native scopes; missing records never imply zero operations')


def collect_tool_metrics(events_path, native_artifacts=(), commands=None, system=None):
    """Project explicit retained events; native_artifacts is paths or event dicts.

    Missing files are recorded as unavailable. Malformed JSON is recorded rather
    than silently treated as an empty successful run. No artifact is modified.
    """
    rows, sources, errors, phase_windows, native_costs = [], [], [], [], []
    crab_inventories = []
    paths = [events_path] if events_path is not None else []
    for item in native_artifacts or ():
        if isinstance(item, dict):
            rows.append(_unwrap(item, 'native-inline', native_artifact=True))
        else:
            paths.append(item)
    for index, path in enumerate(paths):
        try:
            records = _read(path)
            if Path(path).suffix == '.json':
                document = _load_json(path)
                if isinstance(document, dict):
                    if document.get('system') == 'crab':
                        crab_inventories.append((str(Path(path)), document))
                    for window in document.get('windows', []):
                        source = dict(window, _clock='artifact:' + str(Path(path)))
                        duration = _interval(source, 'begin_monotonic_ns', 'end_monotonic_ns')
                        phase_windows.append(dict(phase=window.get('phase'), status=window.get('status'),
                            started_ns=_ns(window.get('begin_monotonic_ns')), completed_ns=_ns(window.get('end_monotonic_ns')),
                            duration=duration))
                    for cost in document.get('checkpoint_events', []):
                        native_costs.append(dict(generation=cost.get('generation'), index=cost.get('index'),
                            save_operation=_metric(_ns(cost.get('latency_ns')), clock='artifact:' + str(Path(path)), basis='native monotonic latency_ns'),
                            collection=_metric(_ns(cost.get('size_stats_ns')), clock='artifact:' + str(Path(path)), basis='native monotonic size_stats_ns'),
                            wall_clock_started_at_ns=cost.get('started_at_ns'), wall_clock_finished_at_ns=cost.get('finished_at_ns'),
                            wall_clock_duration=_metric(reason='wall_clock_can_jump_use_native_monotonic_latency'),
                            scope='native operation latency excludes later size accounting; distinct from full save publication service'))
            sources.append(dict(name=Path(path).name, events=len(records)))
            rows.extend(_unwrap(e, str(Path(path)), native_artifact=index > 0 or events_path is None) for e in records if isinstance(e, dict))
        except (OSError, ValueError) as error:
            errors.append(dict(name=Path(path).name, reason=type(error).__name__))
    crab_costs, crab_quality = _crab_native_costs(crab_inventories)
    native_costs.extend(crab_costs)
    # ExternalFS emits an observation copy after writing its native timeline.
    # Prefer the retained producer artifact, including incomplete/failed edges.
    native_external = {(r.get('system'), r.get('identifier'), r.get('event')) for r in rows
                       if r['_native_artifact'] and r.get('event') in ('external-save-started', 'external-save-completed')}
    observer_copies = sum(not r['_native_artifact'] and (r.get('system'), r.get('identifier'), r.get('event')) in native_external for r in rows)
    rows = [r for r in rows if r['_native_artifact'] or (r.get('system'), r.get('identifier'), r.get('event')) not in native_external]
    pairing = _clock_pairing(rows)
    unique, seen, duplicates = [], set(), 0
    for row in rows:
        fingerprint = _encoded({key: value for key, value in row.items() if key not in ('_native_artifact', '_received_at', '_receipt_epoch', '_clock_shift')})
        if fingerprint in seen:
            duplicates += 1
        else:
            seen.add(fingerprint)
            unique.append(row)
    tools, providers, saves, gates, drains, controls = {}, {}, {}, [], {}, []
    handshakes, native_handshakes = [], {}
    native_boundaries = defaultdict(list)
    model_gate = defaultdict(dict)
    oracle_waits = defaultdict(list)
    turn_ends = []
    unscoped = 0
    for row in unique:
        kind, scope = row.get('event'), row['_scope']
        if kind == 'extension.event' and (row.get('native') or {}).get('type') == 'turn_end':
            turn_ends.append(dict(monotonic_ns=row['_at'], clock_domain=row['_clock'], timestamp_ms=row.get('timestampMs')))
        if kind in ('pi-gate-request', 'pi-gate-settled') and row.get('call_id') and _scoped(scope):
            model_gate[(scope, row['call_id'])][kind] = row
        if kind == 'seeded-oracle-save-wait' and _scoped(scope):
            start, finish = _ns(row.get('started_monotonic_ns')), _ns(row.get('finished_monotonic_ns'))
            if start is not None and finish is not None:
                oracle_waits[scope].append((start, finish))
        native = row.get('native') or {}
        call = row.get('toolCallId')
        if kind == 'sdk' and native.get('type') in ('tool_execution_start', 'tool_execution_end'):
            call = native.get('toolCallId')
            boundary = 'start' if native['type'] == 'tool_execution_start' else 'end'
        elif kind == 'tool.admitted':
            boundary = 'admitted'
        elif kind in ('agentsfs.tool.executed', 'agentsfs.tool.accepted'):
            boundary = kind.rsplit('.', 1)[1]
        elif kind == 'agentsfs.bash.spawned' and call:
            boundary = 'spawned'
        elif kind in ('bash.command.sent', 'bash.process.exited') and call:
            # The RegenFS bash backend names its call; the default one has a pid.
            boundary = 'command' if kind == 'bash.command.sent' else 'exited'
        else:
            boundary = None
        if boundary:
            if not call or not _scoped(scope):
                unscoped += 1
                continue
            key = (*scope, call)
            tool = tools.setdefault(key, defaultdict(list))
            tool[boundary].append(row)
        if kind in ('provider.request', 'provider.end', 'provider.error') and row.get('requestId') and _scoped(scope):
            providers.setdefault((*scope, row['requestId']), defaultdict(list))[kind.split('.')[-1]].append(row)
        if kind == 'goal.receipt':
            controls.append(dict(identity=dict(zip(SCOPE, scope)), tool=row.get('tool'),
                                 result_bytes=_size(row.get('result')), execution_timing=_metric(reason='control_goal_start_not_recorded')))
        if kind in ('save_started', 'save_completed', 'save_failed'):
            # Sequence may restart with another controller owner. Never infer
            # an epoch from arrival order or reuse an unowned sequence.
            key = (scope, row.get('run_id'), row.get('owner_id'), row.get('sequence'), row['_clock'])
            if key[2] is not None and key[3] is not None:
                saves.setdefault(key, defaultdict(list))[kind].append(row)
        if kind in ('external-save-started', 'external-save-completed'):
            key = (scope, row.get('run_id'), 'external', row.get('identifier'), row['_clock'])
            if key[3] is not None:
                saves.setdefault(key, defaultdict(list))['save_started' if kind.endswith('started') else 'save_completed'].append(row)
        if kind in ('agentsfs.inference.gate.open', 'agentsfs.inference.overlap.admitted', 'before_tool_wait_finished'):
            gates.append(dict(identity=dict(zip(SCOPE, scope)), run_id=row.get('run_id'), owner_id=row.get('owner_id'),
                kind=kind, call_id=row.get('call_id'),
                duration=_metric(_ns(row.get('full_wait_ns')), clock=row['_clock'], basis='native full_wait_ns') if kind == 'before_tool_wait_finished' else _interval(row),
                blocking=_metric(_ns(row.get('condition_wait_ns')), clock=row['_clock'], basis='native condition_wait_ns') if kind == 'before_tool_wait_finished' else _metric(reason='condition_wait_not_recorded'),
                scope='observed gate call; native condition wait only establishes actual blocking'))
        if (kind in ('bash.spawn', 'bash.drain.started', 'bash.drain.completed') or
                kind == 'bash.command.sent' and not call) and _scoped(scope):
            key = (scope, row['_clock'], row.get('pid'))
            drains.setdefault(key, defaultdict(list))[kind].append(row)
        if kind == 'external-bash-cgroup-drained' and _scoped(scope) and row['_at'] is not None:
            # The harness cgroup/PID handshake of one bash call, on the harness clock.
            timing = (row.get('receipt') or {}).get('handshake_monotonic_ns') or {}
            started, ready = _ns(timing.get('started_ns')), _ns(timing.get('ready_ns'))
            receipt = row.get('receipt') or {}
            handshakes.append(dict(scope=scope, completed_ns=row['_at'], started_ns=started, ready_ns=ready, timing=timing,
                                   finish=receipt.get('finish_monotonic_ns'), background_violation=receipt.get('background_violation')))
        if kind == 'discovery_metrics' and row.get('call_id') and isinstance(row.get('scope_boundary'), dict):
            native_boundaries[row['call_id']].append(dict(row['scope_boundary'], path='agentsfs_native_path',
                                                          owner_id=row.get('owner_id'), run_id=row.get('run_id')))
        if kind == 'agentsfs.persistent.scope' and row.get('call_id'):
            # Persistent's boundary is the generic scope, reached through RegenFS's worker path.
            receipt = row.get('receipt') or {}
            timing = receipt.get('handshake_monotonic_ns') or {}
            native_boundaries[row['call_id']].append(dict(timing, path='persistent_cgroup',
                prep_ns=[[timing.get('started_ns'), timing.get('scope_created_ns')]], attached=receipt.get('attached'),
                attach_error=receipt.get('attach_error'), background_violation=receipt.get('background_violation'),
                finish=receipt.get('finish_monotonic_ns')))
        if kind == 'tool_start' and row.get('call_id') and _ns(row.get('scope_setup_ns')) is not None:
            native_handshakes[row['call_id']] = _ns(row['scope_setup_ns'])  # the RegenFS controller's scope setup
    tool_rows, links = [], defaultdict(list)
    for key, boundaries in sorted(tools.items(), key=lambda item: repr(item[0])):
        start, end = _edge(boundaries, 'start'), _edge(boundaries, 'end')
        first = start or _edge(boundaries, 'admitted') or _edge(boundaries, 'executed') or _edge(boundaries, 'accepted') or end or next(iter(boundaries.values()))[0]
        data = first.get('native', {}) if first.get('event') == 'sdk' else first
        ending = (end or {}).get('native', {})
        name = data.get('toolName', ending.get('toolName', 'unknown'))
        success = not ending['isError'] if type(ending.get('isError')) is bool else None
        result = ending.get('result')
        outcome = result if isinstance(result, dict) else ending.get('result_metadata')
        structured = outcome.get('structuredContent') if isinstance(outcome, dict) else None
        exit_code = structured.get('exit_code') if isinstance(structured, dict) else None
        if name == 'bash' and type(exit_code) is int and exit_code != 0:
            success = False
        args = data.get('args')
        executed = _edge(boundaries, 'executed')
        accepted = _edge(boundaries, 'accepted')
        duration = _number(ending.get('durationMs'))
        known = (commands or {}).get(key[-1]) or {}
        row = dict(key=list(key), identity=dict(zip(SCOPE, key[:-1])), tool_call_id=key[-1], tool=name,
            category='goal' if name in GOAL else name if name in ('read', 'write', 'edit', 'bash') else 'other',
            success=success, arguments_bytes=_size(args), result_bytes=_size(result),
            # The exact command identifies a bash call across methods. Events carry no arguments:
            # the guest's protocol review exports the digest and label of each committed bash
            # command (protocol-integrity.json).
            passive_label=(known['label'] if known.get('label') and not isinstance(args, dict) else command_label(name, args)),
            command_sha256=(hashlib.sha256(args['command'].encode()).hexdigest()
                            if name == 'bash' and isinstance(args, dict) and isinstance(args.get('command'), str)
                            else known.get('command_sha256')),
            harness_python=_harness_python(args),
            durations=dict(visible=_span(boundaries, 'start', 'end'), admission_to_end=_span(boundaries, 'admitted', 'end'),
                sdk_reported=_metric(round(duration * 1000000) if duration is not None else None, clock=(end or {}).get('_clock'), basis='SDK durationMs; distinct scope from event-visible interval'),
                execute=_interval(executed) if executed else _metric(reason='execute_start_not_recorded'),
                command=(_span(boundaries, 'command', 'exited') if 'command' in boundaries or 'exited' in boundaries
                         else _metric(reason='command_sent_not_recorded')),
                drain=_metric(reason='correlated_drain_not_recorded'), accepted_after_execute=_span(boundaries, 'executed', 'accepted')))
        row['native_call_id'] = (accepted or executed or {}).get('callId')
        if row['native_call_id']:
            links[row['native_call_id']].append(row)
        row['_boundaries'] = boundaries
        tool_rows.append(row)
    for gate in gates:
        matches = [t for t in links.get(gate['call_id'], [])
                   if gate['run_id'] is None or gate['run_id'] == t['identity']['runId']]
        gate['tool_key'] = matches[0]['key'] if len(matches) == 1 else None
    drain_rows = []
    for (scope, clock, pid), boundaries in drains.items():
        spawn, end = _edge(boundaries, 'bash.spawn'), _edge(boundaries, 'bash.drain.completed')
        candidates = []
        if spawn and end and spawn['_at'] is not None and end['_at'] is not None:
            for tool in tool_rows:
                a, b = _edge(tool['_boundaries'], 'start'), _edge(tool['_boundaries'], 'end')
                if tool['tool'] == 'bash' and tuple(tool['key'][:-1]) == scope and a and b and a['_clock'] == clock == b['_clock'] and a['_at'] is not None and b['_at'] is not None and a['_at'] <= spawn['_at'] <= end['_at'] <= b['_at']:
                    candidates.append(tool)
        timing = _span(boundaries, 'bash.drain.started', 'bash.drain.completed')
        if len(candidates) == 1:
            candidates[0]['durations']['drain'] = timing
            candidates[0]['_process_edges'] = (spawn, _edge(boundaries, 'bash.command.sent'))
            if 'bash.command.sent' in boundaries:
                candidates[0]['durations']['command'] = _span(boundaries, 'bash.command.sent', 'bash.drain.started')
        drain_rows.append(dict(identity=dict(zip(SCOPE, scope)), pid=pid, duration=timing,
            tool_key=candidates[0]['key'] if len(candidates) == 1 else None,
            correlation='unique enclosing SDK bash interval in same source clock' if len(candidates) == 1 else 'unavailable_or_ambiguous',
            process_interval=_span(boundaries, 'bash.spawn', 'bash.drain.started'),
            process_interval_scope='spawn through shell exit observation; includes attachment and command dispatch'))
    provider_rows = []
    for key, boundaries in providers.items():
        # A restored CRAB process ends the request its checkpoint captured once
        # more, under the identity of that request, after the host advanced the
        # epoch; the end of the request itself is the one received in its epoch.
        for name in ('end', 'error'):
            own = [row for row in boundaries.get(name, []) if row['_receipt_epoch'] == key[3]]
            if len(boundaries.get(name, [])) > 1 and len(own) == 1:
                boundaries[name] = own
        if not boundaries.get('end') and boundaries.get('error'):
            boundaries['end'] = boundaries['error']
        a, b = _edge(boundaries, 'request'), _edge(boundaries, 'end')
        provider_rows.append(dict(key=list(key), duration=_span(boundaries, 'request', 'end'),
            started_ns=(a or {}).get('_at'), completed_ns=(b or {}).get('_at'),
            scope='transport.streamSimple invocation through stream.result settlement; not HTTP first byte'))
    # Host/worker delivery can be batched. Match producer intervals, never the
    # outer wrapper's receipt interval. Keep native scope setup distinguishable.
    matched = match_harness_handshakes(
        [(row['key'], row['_boundaries']) for row in tool_rows if row['tool'] == 'bash'],
        handshakes, pairing)
    for row in tool_rows:
        metric = _metric(reason='handshake_not_recorded')
        if row['tool'] == 'bash':
            metric = matched[tuple(row['key'])]
            if metric['value_ns'] is None and row['native_call_id'] in native_handshakes:
                metric = dict(_metric(native_handshakes[row['native_call_id']], clock='harness monotonic',
                    basis='RegenFS native scope_setup_ns, including evidence-scope setup; '
                    'not the complete cgroup/PID handshake'), kind='agentsfs_native_scope_setup')
        row['durations']['handshake'] = metric
    sharers = {call: len(rows) for call, rows in links.items()}
    for row in tool_rows:
        row['durations']['framework_boundary'] = _framework_boundary(row, matched, handshakes, native_boundaries, sharers, pairing, system)
    call_blocking = _call_blocking(tool_rows, providers, model_gate, pairing, oracle_waits)
    save_rows = []
    for key, boundaries in saves.items():
        start, end = _edge(boundaries, 'save_started'), _edge(boundaries, 'save_completed')
        call = (start or {}).get('call_id')
        matches = links.get(call, [])
        # Native call IDs include bridge incarnation; still require the native
        # run_id to match when present and reject ambiguous mappings.
        matches = [t for t in matches
                   if (key[1] is None or key[1] == t['identity']['runId'])
                   and all(known is None or known == actual for known, actual in zip(key[0], t['key'][:-1]))]
        duration = _span(boundaries, 'save_started', 'save_completed')
        save_rows.append(dict(identity=dict(zip(SCOPE, key[0])), run_id=key[1], owner_id=key[2], sequence=key[3], call_id=call,
            tool_key=matches[0]['key'] if len(matches) == 1 else None, duration=duration,
            started_ns=(start or {}).get('_at'), completed_ns=(end or {}).get('_at'),
            status='failed' if boundaries.get('save_failed') else 'completed' if end else 'incomplete',
            scope='native save service including publication; not pure ioctl or tool blocking'))
    overlaps, overlap_scope_rejections = [], []
    for si, save in enumerate(save_rows):
        for provider in provider_rows:
            save_scope = tuple(save['identity'].get(k) for k in SCOPE)
            provider_scope = tuple(provider['key'][:-1])
            reason = None
            if ((save['run_id'] is not None and save['run_id'] != provider_scope[0])
                    or any(known is not None and known != actual for known, actual in zip(save_scope, provider_scope))):
                reason = 'scope_conflict'
            elif not _scoped(save_scope):
                if save['tool_key'] is None:
                    reason = 'incomplete_save_scope_without_unique_native_call_mapping'
                elif tuple(save['tool_key'][:-1]) != provider_scope:
                    reason = 'scope_conflict'
            if reason:
                overlap_scope_rejections.append(dict(save_index=si, provider_key=provider['key'], reason=reason))
                continue
            clock = save['duration']['clock_domain']
            if save['duration']['value_ns'] is None or provider['duration']['value_ns'] is None or not clock or clock != provider['duration']['clock_domain']:
                continue
            amount = max(0, min(save['completed_ns'], provider['completed_ns']) - max(save['started_ns'], provider['started_ns']))
            overlaps.append(dict(save_index=si, provider_key=provider['key'], value_ns=amount, clock_domain=clock,
                                 scope='interval intersection; never added to independent duration totals'))
    groups = {}
    for name in ('read', 'write', 'edit', 'bash', *GOAL, 'other'):
        subset = [t for t in tool_rows if (t['tool'] == name if name != 'other' else t['category'] == 'other')]
        measured = [t['durations']['visible']['value_ns'] for t in subset if t['durations']['visible']['value_ns'] is not None]
        succeeded, failed = sum(t['success'] is True for t in subset), sum(t['success'] is False for t in subset)
        groups[name] = dict(count=len(subset), succeeded=succeeded, failed=failed, unknown_outcome=len(subset)-succeeded-failed,
            success_rate=succeeded/(succeeded+failed) if succeeded+failed else None, success_rate_denominator=succeeded+failed,
            visible_measured_count=len(measured), visible_sum_ns=sum(measured) if measured else None,
            argument_bytes_unavailable=sum(t['arguments_bytes'] is None for t in subset),
            result_bytes_unavailable=sum(t['result_bytes'] is None for t in subset),
            argument_bytes_known=sum(t['arguments_bytes'] for t in subset if t['arguments_bytes'] is not None),
            result_bytes_known=sum(t['result_bytes'] for t in subset if t['result_bytes'] is not None),
            passive_labels={label: sum(t['passive_label'] == label for t in subset) for label in ('build', 'edit', 'test', 'mixed', 'unknown')})
    valid_windows = [w for w in phase_windows if w['duration']['value_ns'] is not None]
    clocks = {w['duration']['clock_domain'] for w in valid_windows}
    e2e = _metric(reason='complete_prepare_through_cleanup_boundaries_not_recorded')
    envelope = _metric(reason='phase_window_boundaries_unavailable')
    if valid_windows and len(clocks) == 1:
        clock = next(iter(clocks))
        begin, end = min(w['started_ns'] for w in valid_windows), max(w['completed_ns'] for w in valid_windows)
        envelope = _metric(end-begin, clock=clock, basis='earliest phase begin to latest phase end; gaps retained')
        prepare = [w for w in valid_windows if w['phase'] == 'prepare']
        cleanup = [w for w in valid_windows if w['phase'] == 'cleanup']
        if len(prepare) == len(cleanup) == 1 and cleanup[0]['completed_ns'] >= prepare[0]['started_ns']:
            e2e = _metric(cleanup[0]['completed_ns']-prepare[0]['started_ns'], clock=clock,
                basis='trial prepare begin through cleanup completion; includes scorer, sampling, gaps and failed phases; not whole process lifetime')
    for row in tool_rows:
        row['source_boundaries'] = {name: [dict(monotonic_ns=e['_at'], clock_domain=e['_clock'], timestamp_ms=e.get('timestampMs'),
            received_monotonic_ns=e.get('_received_at'), source_sequence=e.get('seq', e.get('sequence'))) for e in observations]
            for name, observations in row['_boundaries'].items()}
        del row['_boundaries']
        row.pop('_process_edges', None)
    return dict(schema_version=1, status='partial' if errors or not tool_rows else 'observed', tools=tool_rows,
        groups=groups, call_blocking=call_blocking, turn_ends=sorted(turn_ends, key=lambda row: row['monotonic_ns'] or 0),
        providers=provider_rows, saves=save_rows, gates=gates, drains=drain_rows,
        overlaps=overlaps, control_goal_calls=controls, sources=sources, native_costs=native_costs,
        timing=dict(e2e=e2e, observed_phase_envelope=envelope, phases=phase_windows,
                    scope='complete trial prepare-through-cleanup when recorded; independent phases may overlap, never subtract to invent tool-only E2E'),
        quality=dict(crab_native_durations=crab_quality, overlap_scope_rejections=overlap_scope_rejections, duplicate_events=duplicates, superseded_observer_copies=observer_copies, unscoped_tool_events=unscoped, source_errors=errors,
            limitations=['cross_clock_overlap_unavailable', 'independent_duration_sums_are_not_E2E_decomposition',
                         'passive_labels_are_heuristics_and_do_not_change_execution',
                         'sizes_are_retained_canonical_JSON_UTF8_bytes_not_file_IO_redactions_unavailable',
                         'legacy_worker_clock_is_local_to_container_and_control_scope']))
