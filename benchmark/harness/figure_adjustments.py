"""Presentation projection of measured framework time; archived reports stay immutable.

Call deductions are applied before row/group statistics. Recovery deductions use
figures.net_restore's measured split (owner process start, bridge rebind, drain,
worker rebind, session navigation). Operation-native
times, command execution, space, scores and selection are left intact.
"""
from collections import Counter

BASIS = 'measured framework intervals deducted; native work retained'


def _subtract(metric, ns):
    result = dict(metric or {})
    if ns is None or result.get('value_ns') is None:
        result.update(value_ns=None, status='unavailable', reason='framework deduction unavailable')
    else:
        result['value_ns'] -= ns
    return result


def adjust_row(row):
    import figures as f
    if row.get('_framework_adjusted'):
        raise ValueError('framework time already deducted from this row')
    data = dict(row.get('data') or {})
    tm = dict(data.get('tool_metrics') or {})
    reasons = Counter()
    counts = dict(calls=0, covered_calls=0, not_applicable_calls=0, missing_calls=0,
                  deducted_ns=0, negative_calls=0, restores=0, restore_deducted_ns=0,
                  restore_missing=0, restore_not_applicable=0)
    projected, after = [], []
    for tool in tm.get('tools') or []:
        ns, kind, reason = f.deduction(tool)
        counts['calls'] += 1
        if kind == 'not_applicable' and ns is None:
            ns = 0
        if kind == 'not_applicable':
            counts['not_applicable_calls'] += 1
        if ns is None:
            counts['missing_calls'] += 1
            reasons[reason or 'no_record'] += 1
        else:
            counts['covered_calls'] += 1
            counts['deducted_ns'] += ns
        t = dict(tool)
        block = dict(tool.get('call_blocking') or {})
        durations = dict(tool.get('durations') or {})
        for name in ('total', 'in_tool'):
            block[name] = _subtract(block.get(name), ns)
        durations['visible'] = _subtract(durations.get('visible'), ns)
        # The projection is already net: diagnostics must use the source row.
        block['framework_deductible'] = dict(status='ok' if ns is not None else 'unavailable',
                                             value_ns=0 if ns is not None else None,
                                             kind='already_deducted', reason=reason)
        t.update(call_blocking=block, durations=durations, _raw_wait_ns=f.wait(tool))
        projected.append(t)
        if f.wait(t) is not None and f.wait(t) < 0:
            counts['negative_calls'] += 1
        if ((tool.get('identity') or {}).get('recoveryEpoch') or 0) >= 1:
            after.append(ns)
    tm['tools'] = projected
    # Execution phases include the same tools and restores as the total row.
    recovery = dict(data.get('recovery') or {})
    restores = []
    for restore in recovery.get('restores') or []:
        entry = dict(restore)
        result = f.net_restore(row['system'], restore)
        framework, net, status, _, reason = result
        counts['restores'] += 1
        if status == 'ok':
            counts['restore_deducted_ns'] += framework
            entry['restore_ns'] = net
            entry['resumption_ns'] = restore['resumption_ns'] - framework if type(restore.get('resumption_ns')) is int else None
        elif status == 'missing':
            counts['restore_missing'] += 1
            reasons[reason] += 1
            entry.update(restore_ns=None, resumption_ns=None)
        else:
            counts['restore_not_applicable'] += 1
        # Keep the original decomposition so net_restore cannot deduct twice.
        entry['_framework_net_restore'] = result
        restores.append(entry)
    recovery['restores'] = restores
    if 'recovery' in data:
        data['recovery'] = recovery
    no_call_records = not projected and (data.get('native_total_ledger') or {}).get('tools', 0) not in (None, 0)
    if no_call_records:
        reasons['no tool records for a nonempty ledger'] += 1
    total = None if no_call_records or counts['missing_calls'] or counts['restore_missing'] else counts['deducted_ns'] + counts['restore_deducted_ns']
    data['tool_metrics'] = tm
    adjusted = dict(row, data=data, _framework_adjusted=True,
                    _framework_total_ns=total,
                    _framework_after_restore_ns=None if None in after else sum(after))
    audit = dict(cohort=row.get('evaluation_campaign_id'), row=row.get('index'),
                 task=row.get('identity'), method=f.method(row) if 'system' in row else None, **counts,
                 missing_reasons='; '.join('%s: %s' % item for item in sorted(reasons.items())),
                 basis=BASIS)
    return adjusted, audit


# Match rows by identity, never by measured values or by their positions in a table.
KEYS = {
    'fig1': ('group', 'method'), 'fig2': ('project', 'method', 'step', 'point'),
    'fig3': ('panel', 'x', 'method', 'source', 'path'), 'fig6': ('panel', 'method', 'path', 'segment', 'task', 'repeat', 'field'),
    'table1': ('task', 'repeat'), 'table3': ('method',), 'table3_detail': ('line', 'method'),
    'table3_tasks': ('task', 'method'), 'table4a': ('project', 'method', 'metric'),
    'table4c': ('group', 'method', 'metric'), 'restores': ('group', 'source', 'task', 'repeat', 'ledger', 'method', 'stop', 'target'),
    'restore_parts': ('workload', 'method'), 'restore_compare': ('method', 'workload'),
    'w4m': ('item', 'method', 'path', 'size'), 'w4m_runs': ('item', 'path', 'size', 'output'),
}


def merge_tables(raw, adjusted, coverage):
    result = dict(raw)
    for name, keys in KEYS.items():
        before = {tuple(r.get(k) for k in keys): r for r in raw[name]}
        after = {tuple(r.get(k) for k in keys): r for r in adjusted[name]}
        if len(before) != len(raw[name]) or len(after) != len(adjusted[name]):
            raise ValueError('ambiguous table row identity: ' + name)
        rows = []
        for key in dict.fromkeys([*before, *after]):
            old, new = before.get(key, {}), after.get(key)
            # A group with no measured adjusted observations stays explicitly missing.
            if new is None:
                new = dict(old)
                for k in ('median', 'q1', 'q3', 'min', 'max', 'value', 'seconds', 'mean_seconds',
                          'median_ratio', 'ratio_to_nocp', 'ci_low', 'ci_high', 'within_threshold'):
                    if k in new:
                        new[k] = None
                if 'n' in new:
                    new['n'] = 0
            if name == 'table4a' and old.get('metric') in ('framework_boundary_ms', 'framework_missing_calls'):
                new = old
            rows.append(dict(new, **{'raw_' + k: v for k, v in old.items() if k not in keys},
                             time_basis=BASIS))
        result[name] = rows
    # This table explicitly compares raw and adjusted observations.
    result['wait_breakdown'] = raw['wait_breakdown']
    # Counts, completion rates, tool counts and bytes retain their original values.
    result['framework_coverage'] = coverage
    return result
