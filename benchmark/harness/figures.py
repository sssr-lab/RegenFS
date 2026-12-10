#!/usr/bin/env python3
"""The paper's figures and tables from report.json files.
Every figure is a CSV, recomputable from the reports `benchmark/run.sh report` wrote;
plots/ draws the figures from these CSVs. Nothing here reads raw row artifacts. Rows of
a pilot cohort are left out unless --include-pilot names them compilation tasks. Missing or unqualified values stay
missing: no row contributes a zero it did not measure.
"""
import argparse
import collections
import csv
import json
from pathlib import Path
import random
import re
import statistics

import experiments
from reporting import initial_point, restore_part_names, resumption_part_status, resumption_path, unattributed_retained

ROOT = Path(__file__).resolve().parents[2]
# W1 task group by batch (experiments.batch_name), and the prefix of its batches' names before, which still
# places a recorded rerun batch no catalog name covers (a dated fix cohort) as it always did. The groups are named by what
# their tasks do; the batches keep their names.
GROUPS = (('w1-short', 'compilation', 'w1-main'), ('w1-medium', 'maintenance', 'w1-medium'), ('w1-long', 'greenfield', 'w1-long'),
          ('w1-control', 'interpreted', 'w1-control'))
W1_GROUPS = ('compilation', 'maintenance', 'greenfield', 'interpreted')
# Each group's name before: a CSV written before then (the W1 reference, results/tables/w1_task_outcomes.csv) holds
# it, and table5.csv keeps it as its columns' prefix (short_rate, medium_tasks, ...).
OLD_GROUP_NAMES = {'compilation': 'short', 'maintenance': 'medium', 'greenfield': 'long', 'interpreted': 'control'}
METHODS = {('nocp', None): 'NoCP', ('branchfs', None): 'BranchFS', ('deltafs-core', None): 'DeltaFS-core',
           ('contextfs', None): 'ContextFS', ('crab', None): 'CRAB', ('agentsfs', 'base'): 'RegenFS-Base',
           ('agentsfs', 'opt'): 'RegenFS-Opt', ('agentsfs', 'persistent'): 'RegenFS persistent',
           ('agentsfs', 'observe'): 'RegenFS observe'}
MAIN = ['NoCP', 'BranchFS', 'DeltaFS-core', 'ContextFS', 'CRAB', 'RegenFS-Base', 'RegenFS-Opt']
ARMS = ['NoCP', 'RegenFS persistent', 'RegenFS observe', 'RegenFS-Base', 'RegenFS-Opt']
TASK_TOOLS = ('read', 'write', 'edit', 'bash')  # seeded_recovery.TOOLS: what K and j count
ROLLBACK_FIELDS = ('rollback_tool_calls', 'rollback_model_requests', 'rollback_discarded_checkpoints')
PERSISTENT = 'RegenFS persistent'
AGENTSFS = ('RegenFS-Base', 'RegenFS-Opt')
# RegenFS's own gate records of the wait for its save (tool_metrics.gates), by
# the field that holds it: a synchronous arm's model gate opens once the save
# is done (the gate call's duration), an asynchronous arm's next tool waits for
# it (the native condition wait).
SAVE_WAITS = {'agentsfs.inference.gate.open': 'duration', 'before_tool_wait_finished': 'blocking'}
DRAWS, SEED = 2000, 0


def value(metric, key='value_ns'):
    if isinstance(metric, dict) and metric.get('status', 'ok') == 'ok':
        return metric.get(key, metric.get('value'))
    return None


def quantile(values, q):
    """Linear interpolation between order statistics; None when empty."""
    values = sorted(values)
    if not values:
        return None
    position = (len(values) - 1) * q
    low, high = int(position), min(int(position) + 1, len(values) - 1)
    return values[low] + (values[high] - values[low]) * (position - low)


def bootstrap(clusters, statistic, draws=DRAWS, seed=SEED):
    """(statistic, low, high): the 95% percentile interval of a statistic of
    resampled clusters (the plan's cluster bootstrap; tasks or pairs)."""
    if not clusters:
        return None, None, None
    generator = random.Random(seed)
    samples = sorted(statistic(generator.choices(clusters, k=len(clusters))) for _ in range(draws))
    return statistic(clusters), samples[int(draws * 0.025)], samples[int(draws * 0.975) - 1]


def method(row):
    return METHODS.get((row['system'], row.get('arm')), row['system'] + ('-' + row['arm'] if row.get('arm') else ''))


def counted_cohort(row):
    """The batch a row ran in, by the catalog's name (experiments.batch_name: a formal round's date dropped, a name of
    before renamed): what the workload groups and Fig 3's sources read. evaluation_campaign_id keeps what the
    run recorded, which locates it in the raw data."""
    return experiments.batch_name(row.get('evaluation_campaign_id') or '')


def row_key(row):
    """A run's entry (its selection run record), or its batch and row number without one."""
    return (row.get('run') or {}).get('entry') or (row.get('evaluation_campaign_id'), row.get('index'))


def group(row, include_pilot=False):
    batch = counted_cohort(row)
    if include_pilot and batch.startswith('pilot'):
        return 'compilation'
    return next((name for new, name, old in GROUPS if batch == new or batch.startswith(old)), None)


# Workload families by batch, and the prefix of their batches' names before (see GROUPS).
W4C = ('w4c-depth', 'w4s-bytes', 'w4s-files', 'w4s-inplace', 'w4s-fixed-total', 'w4s-restore-bytes', 'w4s-restore-files',
       'w4s-distance', 'w4s-growth')
FAMILIES = (('w2', ('w2-short', 'w2-medium', 'w2-control'), 'w2-rollback'), ('w4a', ('w4a-build',), 'w4-timing'),
            ('w4b', ('w4b-io',), None), ('w4c', W4C, 'w4-scale'), ('rollback', ('rollback-ops', 'rollback-build', 'rollback-sidecar'), 'w4-e3a'))


def family(row):
    batch = counted_cohort(row)
    return next((name for name, batches, old in FAMILIES if batch in batches or (old and batch.startswith(old))), None)


# W2 per W1 task group: w2-short holds the compilation tasks (and the earlier w2-rollback-<date> cohort),
# w2-medium and w2-control the maintenance and interpreted tasks. Table 5, its blocks and Fig 6 keep to the compilation tasks
# as published; table5_recovery_groups gives every group.
W2_GROUPS = (('w2-medium', 'maintenance'), ('w2-control', 'interpreted'), ('w2-short', 'compilation'))


def w2_group(row):
    """The W1 task group of a W2 row's batch, None for any other row."""
    return dict(W2_GROUPS).get(counted_cohort(row))


def source(row):
    """A row's batch by the catalog's name: what a Fig 3 panel never pools across."""
    return counted_cohort(row)


def ran(row):
    """Whether the row executed: a batch report also lists the rows it planned
    and never ran (another ledger's, or not reached), without data."""
    return bool(row.get('data')) and row.get('attempted') is not False


def upstream_degraded(row):
    """Whether the row's agent met a failing or stalled upstream model
    (reporting.upstream_degraded): it counts in no completion rate, not in the
    end-to-end ratio, and not in what follows a restore (the tools after it,
    the redo cost ratio, the time to the end); its per-call metrics, its
    restore's oracle verdict and the restore's own parts stand."""
    return ((row.get('data') or {}).get('upstream_degraded') or {}).get('flagged') is True


def infrastructure_error(row):
    """Whether the run ended in an infrastructure error: it counts in no table
    or figure (select_reruns)."""
    return row.get('acceptance') == 'infrastructure_error'


def select_reruns(rows):
    """(rows, replacements): when an entry ran more than once (row_key) and some
    of its runs met a degraded upstream and some did not, the degraded runs are
    left out, each with the run that replaces it. Runs that all met it, or none,
    all stay. A run that ended in an infrastructure error never counts
    : any other run of its entry replaces it, and without one it is
    left out with None in its place, its entry with it. The selection
    (selection.py) gives each entry one valid run and only the runs this accounts for."""
    runs, dropped, replacements = {}, set(), []
    for row in rows:
        if ran(row) or infrastructure_error(row):
            runs.setdefault(row_key(row), []).append(row)
    for key, every in sorted(runs.items(), key=repr):
        same = [r for r in every if not infrastructure_error(r)]
        clean = [r for r in same if not upstream_degraded(r)]
        for row in every:
            if infrastructure_error(row):
                dropped.add(id(row))
                replacements.append((row, (clean or same or [None])[0]))
        if clean and len(clean) < len(same):
            for row in same:
                if upstream_degraded(row):
                    dropped.add(id(row))
                    replacements.append((row, clean[0]))
    return [r for r in rows if id(r) not in dropped], replacements


def reruns(rows, replacements):
    """Every run that met a degraded upstream or ended in an infrastructure
    error, and the run that replaced it."""
    replacing = {id(old): new for old, new in replacements}
    def use(row):
        if replacing.get(id(row)) is not None:
            return 'replaced by the rerun'
        return ('left out: no other run of this row' if infrastructure_error(row) else
                'kept; left out of completion rates and Table 3')
    return [dict(evaluation_campaign_id=row.get('evaluation_campaign_id'), index=row.get('index'), identity=row['identity'],
                 method=method(row), output=row.get('output'), acceptance=row.get('acceptance'),
                 kinds=' '.join('%s:%d' % (k['kind'], k['count']) for k in degraded.get('kinds') or []),
                 max_request_seconds=degraded.get('max_request_seconds'),
                 replaced_by=(replacing.get(id(row)) or {}).get('output'), use=use(row))
            for row in rows if infrastructure_error(row) or ran(row) and upstream_degraded(row)
            for degraded in [(row.get('data') or {}).get('upstream_degraded') or {}]]


def repeated_rows(rows):
    """The entries that count more than once in what select_reruns kept: it keeps
    every run when all are clean, or all met a degraded upstream, so a run passed
    twice and two valid runs look the same, and a panel's n grows without a word.
    same_run says the same output came in more than once. Nothing is left out here:
    this only names them."""
    runs = {}
    for row in rows:
        if ran(row):
            runs.setdefault(row_key(row), []).append(row)
    return [dict(evaluation_campaign_id=every[0].get('evaluation_campaign_id'), index=every[0].get('index'), identity=every[0]['identity'],
                 method=method(every[0]), runs=len(every), same_run=len({row.get('output') for row in every}) < len(every),
                 outputs=' '.join(str(row.get('output')) for row in every))
            for _, every in sorted(runs.items(), key=repr) if len(every) > 1]


# Poco's first window joins the W4a timing block as the project 'poco', and the
# scripted rollback block as the same project by its rollback task.
TIMING_POCO = 'w4:w4d-poco-w1'
ROLLBACK_POCO = 'w4:w4d-poco-w1-rollback'


def timing_project(row):
    """A W4a timing or rollback row's project (a row or its task identity): the W4a project of a w4a-<project> task,
    'poco' for Poco's first window and its rollback task, else None."""
    identity = row if isinstance(row, str) else (row.get('identity') or '')
    return 'poco' if identity in (TIMING_POCO, ROLLBACK_POCO) else w4a_project(dict(identity=identity))


def w4a_project(row):
    """The W4a project of a row, from its task name w4a-<project>: a project a
    W4a cohort adds is found without naming it here."""
    identity = row.get('identity') or ''
    return (identity[len('w4:w4a-'):] or None) if identity.startswith('w4:w4a-') else None


def tools(row, epoch=0):
    """The row's tool calls of one recovery epoch (None: all), in start order."""
    rows = (row['data'].get('tool_metrics') or {}).get('tools') or []
    rows = [t for t in rows if epoch is None or (t.get('identity') or {}).get('recoveryEpoch') == epoch]
    def start(tool):
        marks = (tool.get('source_boundaries') or {}).get('start') or [{}]
        return marks[0].get('monotonic_ns') or 0
    return sorted(rows, key=start)


def wait(tool):
    return value((tool.get('call_blocking') or {}).get('total'))


def exec_time(tool):
    return value((tool.get('durations') or {}).get('command'))


def tool_time(tool):
    """Visible interval plus the wait after it and the request hold: the
    call's whole non-model time."""
    parts = [value((tool.get('durations') or {}).get('visible'))] + [
        value((tool.get('call_blocking') or {}).get(name)) for name in ('after_tool', 'request_hold')]
    return None if any(part is None for part in parts) else sum(parts)


def duration_seconds(row):
    timing = row['data'].get('whole_trial_timing') or {}
    begin, end = timing.get('begin_monotonic_ns'), timing.get('end_monotonic_ns')
    if not isinstance(begin, int) or not isinstance(end, int):
        return None
    deduction_ns = row.get('_framework_total_ns', 0)
    return (end - begin - deduction_ns) / 1e9 if deduction_ns is not None else None


def checkpoints(row):
    inventory = (row['data'].get('storage') or {}).get('checkpoint_inventory')
    return len(inventory) if isinstance(inventory, list) else None


def extra_bytes(row):
    return value(((row['data'].get('storage') or {}).get('per_run_growth') or {}).get('total_retained_bytes'), 'value')


def task_tool_count(row):
    """The row's task tool calls, all recovery epochs: the denominator of
    cross-method space. Not its checkpoints: ContextFS takes one
    before and one after each tool, plus its initial point."""
    return sum(t.get('tool') in TASK_TOOLS for t in tools(row, None))


def w1_long_space(rows):
    """tables/w1_long_space.csv: each run of the greenfield group (batch w1-long) that stands (select_reruns), its tool calls,
    retained growth in GB and growth per call in MB, in the input's order. space.csv gives only the group's medians and
    table5_long.csv only the scores."""
    kept, _ = select_reruns(rows)
    result = []
    for row in kept:
        if group(row) == 'greenfield':
            calls, extra = task_tool_count(row), extra_bytes(row)
            result.append(dict(method=method(row), task=row['identity'], calls=calls, total_gb=None if extra is None else extra / 1e9,
                               per_call_mb=None if extra is None or not calls else extra / calls / 1e6))
    return result


def w4_meta(identity):
    """A W4 task's w4.json, under the catalog's name of a task renamed since its run (experiments.task_name)."""
    path = ROOT / 'benchmark/w4/tasks' / experiments.task_name(identity).split(':', 1)[1] / 'w4.json'
    return json.loads(path.read_text()) if path.is_file() else {}


def initial(row, base_in_first=None):
    storage = row['data'].get('storage') or {}
    return initial_point(storage.get('checkpoint_growth'), storage.get('checkpoint_tools'),
                         (storage.get('initial') or {}).get('total_retained_bytes'), row.get('system'), base_in_first)


def cumulative_space(row, tool_counts, base_in_first=None):
    """Cumulative extra bytes at each tool count: the last checkpoint that
    completed after no more tools than the count had ended (B7 alignment),
    counted from the initial tree (reporting.initial_point: what ContextFS and
    CRAB capture before the first tool, or DeltaFS-core's first checkpoint
    references as its base, and per_run_growth's begin already held). The
    curve ends with cumulative_space_end, its separately labelled point.
    base_in_first counts every method from the base its first checkpoint holds
    (Fig 3(c))."""
    storage = row['data'].get('storage') or {}
    series = (storage.get('checkpoint_growth') or {}).get('series') or []
    # The growth series is in native creation order; the inventory (and so the
    # alignment rows) need not be: join by checkpoint id.
    ended = {str(align.get('checkpoint_id')): align.get('tools_ended')
             for align in (storage.get('checkpoint_tools') or {}).get('rows') or []}
    zero = value(initial(row, base_in_first)['initial_tree_bytes'], 'value')
    result = []
    for count in tool_counts:
        last = None
        for entry in series:
            tools = ended.get(str(entry.get('checkpoint_id')))
            if tools is not None and tools <= count:
                last = value(entry.get('cumulative_bytes'), 'value')
        result.append(None if last is None or zero is None else last - zero)
    return result


def cumulative_process(row, tool_counts):
    """CRAB's process-image bytes at each tool count: the sum of the native receipts'
    process_checkpoint_size_bytes over the checkpoints that ended after no more tools
    than the count (the alignment of cumulative_space). None at every count when a
    retained checkpoint's receipt does not state its process images."""
    storage = row['data'].get('storage') or {}
    ended = {str(align.get('checkpoint_id')): align.get('tools_ended')
             for align in (storage.get('checkpoint_tools') or {}).get('rows') or []}
    sizes = []
    for point in storage.get('checkpoint_inventory') or []:
        if point.get('retention_state') not in (None, 'retained'):
            continue
        size = ((point.get('native_receipt') or {}).get('metadata') or {}).get('process_checkpoint_size_bytes')
        if type(size) is not int:
            return [None] * len(tool_counts)
        sizes.append((ended.get(str(point.get('checkpoint_id'))), size))
    if not sizes:
        return [None] * len(tool_counts)
    return [sum(size for tools, size in sizes if tools is not None and tools <= count) for count in tool_counts]


def cumulative_space_end(row, base_in_first=None):
    """The end point after a curve's last checkpoint ( (a),
    ): (unattributed, end). unattributed is what the row retained
    but credited to no checkpoint (reporting.unattributed_retained: per_run_growth
    minus the curve end; ContextFS's unreclaimed CAS, RegenFS's shared
    sidecar, BranchFS's current branch); end is the curve end plus its signed
    difference, the row's extra space. Both missing when either side is."""
    storage = row['data'].get('storage') or {}
    point = unattributed_retained(storage.get('checkpoint_growth'), initial(row, base_in_first), storage.get('per_run_growth'),
                                  (storage.get('initial') or {}).get('total_retained_bytes'))
    gap = value(point['unattributed_retained_bytes'], 'value')
    signed = point['unattributed_retained_bytes'].get('signed_value', gap)
    return (None, None) if gap is None else (gap, value(point['curve_end_bytes'], 'value') + signed)


def med(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


# ---- figures -------------------------------------------------------------

def fig1(rows, include_pilot=False):
    """Per-call system wait and per-call extra space by task group (W1)."""
    waits, spaces, totals = {}, {}, {}
    for row in rows:
        g = group(row, include_pilot)
        if g is None:
            continue
        key = (g, method(row))
        waits.setdefault(key, []).extend(w for w in map(wait, tools(row, None)) if w is not None)
        calls, extra = task_tool_count(row), extra_bytes(row)
        if row['system'] != 'nocp' and calls and extra is not None:
            spaces.setdefault(key, []).append(extra / calls)
            totals.setdefault(key, []).append(extra)
    return [dict(group=g, method=m, calls=len(waits.get((g, m), [])),
                 median_wait_ms=(quantile(waits.get((g, m), []), 0.5) or 0) / 1e6 if waits.get((g, m)) else None,
                 p95_wait_ms=(quantile(waits.get((g, m), []), 0.95) or 0) / 1e6 if waits.get((g, m)) else None,
                 rows_with_space=len(spaces.get((g, m), [])),
                 median_space_per_call_mb=(med(spaces.get((g, m), [])) or 0) / 1e6 if spaces.get((g, m)) else None,
                 median_row_extra_mb=(med(totals.get((g, m), [])) or 0) / 1e6 if totals.get((g, m)) else None)
            for g in W1_GROUPS for m in MAIN if (g, m) in waits or (g, m) in spaces]


def deduction(tool):
    """A call's framework boundary as a deduction from its wait:
    (nanoseconds, kind, reason). No value is never read as 0: a call with no
    process boundary carries an explicit 0, and CRAB's bash has no such boundary
    on its path (kind not_applicable)."""
    metric = (tool.get('call_blocking') or {}).get('framework_deductible')
    if not isinstance(metric, dict):
        return None, None, 'no_record'
    return value(metric), metric.get('kind'), metric.get('reason')


def shell_bootstrap(tool):
    """RegenFS's shell bootstrap inside the boundary (spawned to pid read), if measured."""
    boundary = (tool.get('durations') or {}).get('framework_boundary') or {}
    return (boundary.get('parts') or {}).get('spawned_to_pid_read_ns')


def wait_breakdown(rows, include_pilot=False):
    """The wait per call of each workload and method, whole and by part (plan
    D19), and less the framework's process boundary.
    The deduction is per call: covered_* and net_* are over one set of calls, those
    with a value, so they compare; two groups' medians are never subtracted. A bash
    call with no value stays out, and deductible_missing says why; bash_deducted of
    bash_calls is its coverage. CRAB's bash has no such boundary, a different tool
    path from NoCP's: nothing to deduct, so its net is its wait, not a measurement
    (bash_not_applicable). mean_handshake_ms is each path's own record, RegenFS's
    native scope set-up against the generic ready - started: it does not compare
    across paths, mean_bash_framework_ms does; it is the one to compare, since 10 ms
    polling leaves the boundary's distribution bimodal. keep_bootstrap is RegenFS's
    sensitivity view: the shell's bootstrap left in the wait. A deduction above its
    call's wait means the boundary was not inside the wait or the clocks disagree:
    tool_metrics refuses one above in_tool, so none should reach here. Such a call
    keeps its negative net in the statistics, and net_negative_calls counts it."""
    table = {}
    for row in rows:
        workload = group(row, include_pilot) or (family(row) + ' ' + experiments.task_name(row['identity']) if family(row) else None)
        if workload is None or not ran(row):
            continue
        entry = table.setdefault((workload, method(row)), dict(rows=0, calls=[]))
        entry['rows'] += 1
        entry['calls'] += [(t, row['system']) for t in tools(row, None) if wait(t) is not None]

    def ms(ns):
        return None if ns is None else ns / 1e6

    def mean(values):
        return sum(values) / len(values) if values else None
    result = []
    for (workload, m), entry in sorted(table.items(), key=repr):
        calls = [t for t, _ in entry['calls']]
        waits = [wait(t) for t in calls]
        def part(name):
            return [v for v in (value((t.get('call_blocking') or {}).get(name)) for t in calls) if v is not None]
        bash = [t for t in calls if t.get('tool') == 'bash']
        marks = [deduction(t) for t in bash]
        covered, net, keep, boots = [], [], [], []
        for t, system in entry['calls']:
            ns, kind, _ = deduction(t)
            ns = 0 if ns is None and kind == 'not_applicable' else ns
            if ns is None:
                continue
            covered.append(wait(t))
            net.append(wait(t) - ns)
            boot = 0 if t.get('tool') != 'bash' else shell_bootstrap(t)
            if system == 'agentsfs' and boot is not None:
                keep.append(wait(t) - ns + boot)
                if t.get('tool') == 'bash':
                    boots.append(boot)
        shakes = part('handshake')
        result.append(dict(
            workload=workload, method=m, rows=entry['rows'], calls=len(calls),
            median_wait_ms=ms(quantile(waits, 0.5)), p95_wait_ms=ms(quantile(waits, 0.95)), mean_wait_ms=ms(mean(waits)),
            mean_in_tool_ms=ms(mean(part('in_tool'))), mean_after_tool_ms=ms(mean(part('after_tool'))),
            mean_request_hold_ms=ms(mean(part('request_hold'))), handshake_calls=len(shakes), mean_handshake_ms=ms(mean(shakes)),
            bash_calls=len(bash), bash_deducted=sum(ns is not None for ns, _, _ in marks),
            bash_not_applicable=sum(kind == 'not_applicable' for _, kind, _ in marks),
            deductible_kinds=tally(str(kind) for _, kind, _ in marks),
            deductible_missing=tally(reason for ns, kind, reason in marks if ns is None and kind != 'not_applicable'),
            covered_calls=len(covered), covered_median_wait_ms=ms(quantile(covered, 0.5)), covered_p95_wait_ms=ms(quantile(covered, 0.95)),
            covered_mean_wait_ms=ms(mean(covered)), net_median_wait_ms=ms(quantile(net, 0.5)), net_p95_wait_ms=ms(quantile(net, 0.95)),
            net_mean_wait_ms=ms(mean(net)), net_negative_calls=sum(v < 0 for v in net),
            mean_bash_framework_ms=ms(mean([ns for ns, _, _ in marks if ns is not None])),
            bootstrap_calls=len(boots), mean_shell_bootstrap_ms=ms(mean(boots)),
            net_median_keep_bootstrap_ms=ms(quantile(keep, 0.5)), net_p95_keep_bootstrap_ms=ms(quantile(keep, 0.95))))
    return result


def space(rows, include_pilot=False):
    """Extra space per workload and method, a report product: the
    whole row, per task tool call (the cross-method unit) and per checkpoint
    (each method's own unit; ContextFS takes two per tool). A W1 workload is
    its task group, any other one its family and task."""
    table = {}
    for row in rows:
        workload = group(row, include_pilot) or (family(row) + ' ' + experiments.task_name(row['identity']) if family(row) else None)
        extra, calls, count = extra_bytes(row), task_tool_count(row), checkpoints(row)
        if workload is None or row['system'] == 'nocp' or extra is None:
            continue
        entry = table.setdefault((workload, method(row)), dict(calls=[], checkpoints=[], extra=[], per_call=[], per_checkpoint=[]))
        entry['calls'].append(calls)
        entry['checkpoints'].append(count)
        entry['extra'].append(extra)
        entry['per_call'].append(extra / calls if calls else None)
        entry['per_checkpoint'].append(extra / count if count else None)
    def mb(v):
        return v / 1e6 if v is not None else None
    return [dict(workload=w, method=m, rows=len(e['extra']), median_tool_calls=med(e['calls']),
                 median_checkpoints=med(e['checkpoints']), median_row_extra_mb=mb(med(e['extra'])),
                 median_space_per_call_mb=mb(med(e['per_call'])), median_space_per_checkpoint_mb=mb(med(e['per_checkpoint'])))
            for (w, m), e in sorted(table.items(), key=repr)]


def domain_growth(row, *names):
    """A CRAB row's growth in named native domain components, final less initial."""
    domains = (row['data'].get('storage') or {}).get('native_domains') or {}
    parts = [((domains.get(w) or {}).get('components') or {}) for w in ('final', 'initial')]
    values = [[value(part.get(name), 'value') for name in names] for part in parts]
    return None if any(v is None for side in values for v in side) else sum(values[0]) - sum(values[1])


def median_stack(observations):
    """Pick an actual run by total, breaking ties by its stable run identity."""
    if not observations:
        return None
    return sorted(observations, key=lambda obs: (obs['total'], obs['id']))[(len(observations) - 1) // 2]


def space_parts(rows, include_pilot=False):
    """A row's retained growth in three parts: the total, what the current state
    alone holds, and what is retained beyond it, the history. Each is the median over rows of
    that row's value, so history is not the difference of the other two columns. BranchFS and
    ContextFS cannot measure their current state physically: their current is logical, and
    their history a physical total less a logical current (basis logical); it may come out
    negative, and stays so. CRAB's total also holds its process images, which no other method
    saves: process and filesystem split it. The stack_* columns instead select one
    actual lower-median-total row and retain all its components and identity.
    Workloads as in space()."""
    table = {}
    for row in rows:
        workload = group(row, include_pilot) or (family(row) + ' ' + experiments.task_name(row['identity']) if family(row) else None)
        total, calls = extra_bytes(row), task_tool_count(row)
        if workload is None or total is None:
            continue
        growth = (row['data'].get('storage') or {}).get('per_run_growth') or {}
        physical = value(growth.get('current_state_only_bytes'), 'value')
        current = physical if physical is not None else value(growth.get('logical_current_state_only_bytes'), 'value')
        entry = table.setdefault((workload, method(row)), dict(total=[], current=[], history=[], process=[], filesystem=[], stack=[], stack_per_call=[], bases=set()))
        entry['total'].append((total, calls))
        if current is not None:
            entry['bases'].add('physical' if physical is not None else 'logical')
            entry['current'].append((current, calls))
            entry['history'].append((total - current, calls))
        process, filesystem, other = 0, total, 0
        if row['system'] == 'crab':
            process = domain_growth(row, 'e_process')
            filesystem = domain_growth(row, 'z_current', 'z_history')
            other = total - process - filesystem if process is not None and filesystem is not None else None
            if process is not None and filesystem is not None:
                entry['process'].append((process, calls))
                entry['filesystem'].append((filesystem, calls))
        if workload in W1_GROUPS or (workload.startswith('w4a ') and timing_project(workload.split(' ', 1)[1])):
            # A lower median per call may be a different run from the lower median per row.
            path = Path(row.get('output') or '').parts
            run_id = (path[-4] if len(path) >= 4 else '', row.get('evaluation_campaign_id') or '',
                      row.get('index') if row.get('index') is not None else -1)
            components = dict(total=total, filesystem=filesystem, process=process, metadata=other,
                              current=current, history=total-current if current is not None else None)
            for key, divisor in (('stack', 1), ('stack_per_call', calls)):
                if divisor:
                    entry[key].append(dict(id=run_id, task=row.get('identity'), repeat=row.get('repeat'),
                                           current_basis='physical' if physical is not None else 'logical' if current is not None else None,
                                           **{k: v / divisor if v is not None else None for k, v in components.items()}))

    def mb(pairs, per_call=False):
        values = [v / c if per_call else v for v, c in pairs if not per_call or c]
        return med(values) / 1e6 if values else None
    result = [dict(workload=w, method=m, rows=len(e['total']), current_basis=' and '.join(sorted(e['bases'])) or None,
                 rows_history=len(e['history']), rows_negative_history=sum(v < 0 for v, _ in e['history']), **{
                     '%s%s_mb' % (name, suffix): mb(e[name], suffix == '_per_call') for name in ('total', 'current', 'history', 'process', 'filesystem') for suffix in ('', '_per_call')})
            for (w, m), e in sorted(table.items(), key=repr)]
    paired = {g: paired_task(table, g) for g in W1_GROUPS}
    for row in result:
        entry = table[(row['workload'], row['method'])]
        if not entry['stack']:
            continue
        task = paired.get(row['workload'])
        for key, suffix in (('stack', ''), ('stack_per_call', '_per_call')):
            # A W1 group compares every method on the same task: the group's
            # paired task, then the lower-median repeat of that task.
            observations = [o for o in entry[key] if task is None or o['task'] == task]
            chosen = median_stack(observations) or {}
            for name in ('total', 'filesystem', 'process', 'metadata', 'current', 'history'):
                v = chosen.get(name)
                row['stack_' + name + suffix + '_mb'] = v / 1e6 if v is not None else None
            if chosen:
                ledger, cohort, index = chosen['id']
                row.update({key + '_ledger': ledger, key + '_cohort': cohort, key + '_row': index,
                            key + '_task': chosen['task'], key + '_repeat': chosen['repeat'],
                            key + '_current_basis': chosen['current_basis']})
        row['stack_basis'] = ('one observed lower-median-total run of the group\'s paired task (%s); components and identity from that run' % task
                              if task else 'one observed lower-median-total row; components and identity from that row')
    return result


def paired_task(table, workload):
    """The one task every method of a W1 group is shown on: among the tasks all main methods ran,
    the lower-median one by NoCP's own retained growth per tool call (the workload's own writes,
    independent of any checkpoint method); ties by task name. None when no task is common."""
    tasks = None
    for m in MAIN:
        mine = {o['task'] for o in (table.get((workload, m)) or {}).get('stack_per_call', [])}
        tasks = mine if tasks is None else tasks & mine
    if not tasks:
        return None
    nocp = (table.get((workload, 'NoCP')) or {}).get('stack_per_call', [])
    def own(task):
        values = sorted(o['total'] for o in nocp if o['task'] == task)
        return values[(len(values) - 1) // 2]
    ranked = sorted(tasks, key=lambda task: (own(task), task))
    return ranked[(len(ranked) - 1) // 2]


def steps(rows, methods, campaign='w4a'):
    """Cumulative tool time and extra space per W4a step, median over repeats;
    then each curve's end point (step None, point 'unattributed end'): the
    median row extra space and, separately, the median unattributed part."""
    times, spaces, ends, without = {}, {}, {}, {}
    for row in rows:
        if family(row) != campaign or not timing_project(row) or method(row) not in methods or not ran(row):
            continue
        counts = (w4_meta(row['identity']).get('provenance') or {}).get('tools_after_step') or []
        project, m = timing_project(row), method(row)
        calls = tools(row)
        per_call = [tool_time(t) for t in calls]
        for step, count in enumerate(counts, 1):
            window = per_call[:count]
            total = None if len(window) < count or any(t is None for t in window) else sum(window)
            times.setdefault((project, m, step), []).append(total)
        cumulative = cumulative_space(row, counts)
        for step, space in enumerate(cumulative, 1):
            spaces.setdefault((project, m, step), []).append(space)
        if row['system'] == 'crab':
            # CRAB keeps its runtime (process-image) snapshots with its filesystem snapshots: the
            # curve without them is each run's own total less its own process images.
            for step, (space, process) in enumerate(zip(cumulative, cumulative_process(row, counts)), 1):
                without.setdefault((project, m, step), []).append(
                    None if space is None or process is None else space - process)
        if counts:
            ends.setdefault((project, m), []).append(cumulative_space_end(row))
    def mb(values):
        return med(values) / 1e6 if med(values) is not None else None
    return [dict(project=project, method=m, step=step, rows=sum(t is not None for t in times[(project, m, step)]),
                 cumulative_tool_seconds=(med(times[(project, m, step)]) or 0) / 1e9 if med(times[(project, m, step)]) is not None else None,
                 cumulative_extra_mb=(med(spaces.get((project, m, step), [])) or 0) / 1e6 if med(spaces.get((project, m, step), [])) is not None else None,
                 **({'cumulative_extra_without_process_mb': mb(without[(project, m, step)])} if (project, m, step) in without else {}))
            for project, m, step in sorted(times)] + [
        dict(project=project, method=m, step=None, rows=len(values), cumulative_tool_seconds=None,
             cumulative_extra_mb=mb([end for _, end in values]), point='unattributed end',
             unattributed_extra_mb=mb([gap for gap, _ in values]))
        for (project, m), values in sorted(ends.items())]


def step_coverage(rows, methods, campaign='w4a'):
    """How far each W4a curve goes and how it built: the curves are not the same work
    where one stops early or builds serially (design audit, section 3)."""
    reached = {}
    for row in rows:
        if family(row) != campaign or not timing_project(row) or method(row) not in methods or not ran(row):
            continue
        counts = (w4_meta(row['identity']).get('provenance') or {}).get('tools_after_step') or []
        if not counts:
            continue
        calls = tools(row)
        per_call = [tool_time(t) for t in calls]
        last = sum(len(per_call[:count]) == count and all(t is not None for t in per_call[:count]) for count in counts)
        entry = reached.setdefault((timing_project(row), method(row)), dict(
            last=0, steps=len(counts), acceptance=set(), serial=0, runs=0, failed_runs=0, failed_calls=0, failed_steps=set(), error_tools=set()))
        entry.update(last=max(entry['last'], last))
        entry['acceptance'].add(str(row.get('acceptance')))
        entry['serial'] += fell_back_to_serial(row)
        failed = [(i, t) for i, t in enumerate(calls, 1) if t.get('success') is False]
        entry['runs'] += 1
        entry['failed_runs'] += bool(failed)
        entry['failed_calls'] += len(failed)
        entry['error_tools'].update(t['tool'] for _, t in failed)
        entry['failed_steps'].update(next((step for step, end in enumerate(counts, 1) if i <= end), 0) for i, _ in failed)
    return [dict(project=project, method=m, step=None, point='coverage', last_step=e['last'], steps=e['steps'],
                 acceptance=' '.join(sorted(e['acceptance'])), serial_rows=e['serial'], runs=e['runs'],
                 runs_with_tool_failure=e['failed_runs'], failed_calls=e['failed_calls'],
                 failed_steps=' '.join(map(str, sorted(e['failed_steps']))), error_tools=' '.join(sorted(e['error_tools'])))
            for (project, m), e in sorted(reached.items())]


def fig2(rows):
    """Fig 2 (W4a): the seven methods, and RegenFS persistent for the space
    row's reference line (the same workload with everything saved)."""
    return steps(rows, MAIN + [PERSISTENT]) + step_coverage(rows, MAIN + [PERSISTENT])


# Plan E1b,. T_wait comes only from the sweep's rows without a rollback or an
# oracle: on the others the request hold deducts CRAB's dump. CRAB's growth comes from a row
# that keeps its snapshots: the frozen depth row's rollback destroys them. Restore against
# distance comes from one history per distance. fig3.csv holds only what a panel uses: no
# wait panel from another source, no CRAB growth from the depth row.
WAIT_SOURCES = ('w4s-bytes', 'w4s-files', 'w4s-inplace', 'w4s-fixed-total')
GROWTH_SOURCE = 'w4s-growth'
DISTANCE_SOURCE = 'w4s-distance'
# ContextFS's extension gives agentvfs-ctl 30 s, then abandons the save and records no checkpoint: a wait that reaches it
# is what the agent waited, measured, while the save itself needed at least 30 s.
CONTEXTFS_TIMEOUT_NS = 30_000_000_000
RESTORE_PARTS = (('restore', 'restore_ns'), ('restore_native', 'native_restore_ns'), ('restore_resumption', 'resumption_ns'))


def fig3(rows):
    """Scale sweep (W4c): per-step wait by swept value, cumulative space by
    step of the depth row (one tool call each; ), restore latency by
    rollback distance (W4 and W2 restores): end to end, the method's own
    restore and the agent's resumption. Every value keeps its source:
    no panel pools cohorts (WAIT_SOURCES and the two after it say which feeds what)."""
    panels, restores, failed, bounded = {}, {}, {}, {}
    for row in rows:
        f, src = family(row), source(row)
        if f == 'w4c':
            scale = w4_meta(row['identity']).get('scale') or {}
            calls = tools(row)
            wait_panel = str(scale.get('variable'))
            levels, timeout_levels = {}, set()
            for swept, tool in zip(scale.get('values', []) if src in WAIT_SOURCES else [], calls):
                if swept is not None:
                    levels.setdefault(swept, []).append(wait(tool))
                    observed = tool.get('_raw_wait_ns', wait(tool))
                    if row['system'] == 'contextfs' and observed is not None and observed >= CONTEXTFS_TIMEOUT_NS:
                        timeout_levels.add(swept)
            # One value per row: the steps of a row are not independent samples (the sweep
            # design, 2.4). The first step of a level is reported apart from the later ones.
            for swept, waits in levels.items():
                measured = [w for w in waits if w is not None]
                if measured:
                    panels.setdefault((wait_panel, swept, method(row), src), []).append(quantile(measured, 0.5))
                if swept in timeout_levels:
                    bounded[(wait_panel, swept, method(row), src)] = bounded.get((wait_panel, swept, method(row), src), 0) + 1
                later = [w for w in waits[1:] if w is not None]
                if waits[0] is not None:
                    panels.setdefault(('first_step:' + wait_panel, swept, method(row), src), []).append(waits[0])
                if later:
                    panels.setdefault(('later_steps:' + wait_panel, swept, method(row), src), []).append(quantile(later, 0.5))
            # CRAB's growth comes from GROWTH_SOURCE: the depth row's restore destroys its snapshots.
            if scale.get('variable') == 'depth' and (method(row) != 'CRAB' or src == GROWTH_SOURCE):
                # By step, not by checkpoint: ContextFS takes two per step. Every method counts
                # from what its first checkpoint holds: the row restores
                # to step 1 at its end (200 -> 1), so the growth series credits the registered
                # recovery's records (the Pi session file and recovery pair, 0.28 MB) to that
                # checkpoint as it credits DeltaFS-core's base, and BASE_IN_FIRST_CHECKPOINT left
                # them at step 1 for RegenFS and BranchFS (: RegenFS 299,008 B
                # there, then 20 KiB a step). The end point, the row's extra space, is unchanged.
                counts = range(1, len(calls) + 1)
                curve = cumulative_space(row, counts, base_in_first=True)
                for step, cumulative in enumerate(curve, 1):
                    if cumulative is not None:
                        panels.setdefault(('cumulative_bytes', step, method(row), src), []).append(cumulative)
                if method(row) == 'CRAB':
                    # As in Fig 2: CRAB's growth without its runtime (process-image) snapshots, each run's own total less its own images.
                    for step, (cumulative, process) in enumerate(zip(curve, cumulative_process(row, counts)), 1):
                        if cumulative is not None and process is not None:
                            panels.setdefault(('cumulative_bytes_without_process', step, method(row), src), []).append(cumulative - process)
                # The curve's end point after its last step: the row's extra space,
                # and separately what no checkpoint is credited with.
                gap, end = cumulative_space_end(row, base_in_first=True)
                if gap is not None:
                    panels.setdefault(('cumulative_bytes_unattributed_end', len(calls), method(row), src), []).append(end)
                    panels.setdefault(('unattributed_bytes', len(calls), method(row), src), []).append(gap)
        if f in ('w4c', 'rollback', 'w2'):
            recovery = row['data'].get('recovery') or {}
            if recovery.get('status') == 'failed' and not recovery.get('restores'):
                # No record to draw: the restore failed at this distance, which is no gap in the sweep.
                gone = (recovery.get('stop_tool_count') or 0) - (recovery.get('target_tool_count') or 0)
                failed[(gone, method(row), src)] = failed.get((gone, method(row), src), 0) + 1
            for restore in recovery.get('restores') or []:
                distance = restore.get('stop_tool_count', 0) - restore.get('target_tool_count', 0)
                # A file-only method's restore resumed in process or by relaunch
                # (reporting.resumption_path); the two are never pooled.
                path = resumption_path(row['system'], restore)
                for panel, key in RESTORE_PARTS:
                    if restore.get(key) is not None and distance > 0:
                        restores.setdefault((panel, distance, method(row), path, src), []).append(restore[key])
                # Each timed part of the resumption, only from records that list
                # their parts: an older record's parts stay unavailable.
                for key in restore_part_names(restore):
                    if type(restore.get(key)) is int and distance > 0:
                        restores.setdefault(('restore_part:' + key, distance, method(row), path, src), []).append(restore[key])
    def summary(values):
        return dict(n=len(values), median=quantile(values, 0.5), q1=quantile(values, 0.25), q3=quantile(values, 0.75), min=min(values), max=max(values))
    result = [dict(panel=variable, x=swept, method=m, source=src, **summary(values), rows_at_timeout=bounded.get((variable, swept, m, src), 0),
                   unit='bytes' if variable in ('cumulative_bytes', 'cumulative_bytes_without_process', 'cumulative_bytes_unattributed_end', 'unattributed_bytes') else 'ns')
              for (variable, swept, m, src), values in sorted(panels.items(), key=repr)]
    result += [dict(panel=panel, x=distance, method=m, path=path, source=src, **summary(values), unit='ns')
               for (panel, distance, m, path, src), values in sorted(restores.items(), key=repr)]
    result += [dict(panel='restore_failed', x=gone, method=m, source=src, n=count, median=None, q1=None, q3=None, min=None, max=None, unit='ns')
               for (gone, m, src), count in sorted(failed.items(), key=repr)]
    return result


# What of a restore is the framework's (user; worker rebind and the Pi session's navigation added
# ). The rule is one for every method. Of the owner's restart only the process start counts: recovering its
# mount, its evidence and its PIN roots are the mechanism and stay in the restore. Handing the running Pi worker the new
# epoch and moving its session to the target leaf are the harness's and Pi's, the same for every in-process method.
# The net is an estimate of what a resident controller might save; none was measured.
OWNER_IMPLEMENTATION = ('owner_start_launch_ns', 'owner_start_import_ns', 'owner_start_controller_load_ns', 'owner_start_controller_init_ns',
                        'owner_start_serve_ns', 'owner_start_notify_ns')
OWNER_MECHANISM = ('owner_start_recover_ns', 'owner_start_evidence_ns', 'owner_start_pin_ns')
FRAMEWORK_RESTORE_PARTS = (('owner process start', 'owner_restart_ns'), ('bridge rebind', 'bridge_rebind_ns'), ('drain', 'container_drain_ns'),
                           ('worker rebind', 'worker_rebind_ns'), ('session navigation', 'session_ns'))


def owner_parts(restore):
    """(implementation ns, mechanism ns) of an owner restart, from the parts its record lists; an arm without a
    step lists no part for it (persistent has five). None for a restart not divided: agentsfs.driver.owner_start
    returned None, or the launch has no timeline and all of it reads as the notice's delivery."""
    parts = (restore.get('segments') or {}).get('owner_ready_ns') if isinstance(restore, dict) else None
    if not parts or OWNER_IMPLEMENTATION[0] not in parts or any(type(restore.get(p)) is not int or p not in OWNER_IMPLEMENTATION + OWNER_MECHANISM for p in parts):
        return None
    return sum(restore[p] for p in parts if p in OWNER_IMPLEMENTATION), sum(restore[p] for p in parts if p in OWNER_MECHANISM)


def net_restore(system, restore):
    """A restore less its framework parts, this restore's own (never a median less a median):
    (framework ns, net ns, status, basis, reason). A part the method does not have counts 0, and the basis says
    which. A restore that does not go through the in-process parts has no such split: not_applicable, not 0
    (ContextFS and CRAB restore their own agent state; a relaunch has other parts). A part the record should have
    and lacks, or an owner restart not divided, leaves the net empty with the reason: it is not estimated, and the
    whole restart is not taken instead. A negative net stays."""
    if '_framework_net_restore' in restore:
        return restore['_framework_net_restore']
    path = resumption_path(system, restore)
    if path != 'in_process':
        return None, None, 'not_applicable', None, ('the method restores its own agent state: no in-process parts' if path is None else 'a relaunch: no in-process parts')
    status = resumption_part_status(system, restore)
    lacking = [key for _, key in FRAMEWORK_RESTORE_PARTS if status[key] == 'unavailable']
    if type(restore.get('restore_ns')) is not int:
        lacking.insert(0, 'restore_ns')
    basis = '; '.join(filter(None, (
        'measured: ' + ', '.join(name for name, key in FRAMEWORK_RESTORE_PARTS if status[key] == 'measured'),
        ('the method has none, counted 0: ' + ', '.join(name for name, key in FRAMEWORK_RESTORE_PARTS if status[key] == 'not_applicable'))
        if any(status[key] == 'not_applicable' for _, key in FRAMEWORK_RESTORE_PARTS) else None)))
    if lacking:
        return None, None, 'missing', basis, 'the restore record has no ' + ', '.join(lacking)
    divided = owner_parts(restore)
    if status['owner_restart_ns'] == 'measured' and divided is None:
        return None, None, 'missing', basis, 'the owner restart is not divided (no timeline): not estimated'
    framework = sum(restore[key] for _, key in FRAMEWORK_RESTORE_PARTS[1:] if status[key] == 'measured') + (divided[0] if status['owner_restart_ns'] == 'measured' else 0)
    return framework, restore['restore_ns'] - framework, 'ok', basis, None


def anchor_level(identity):
    """(level, what it counts) of a sweep's rollback anchor. These tasks carry no scale, so
    that they stay out of T_wait; the first step, which sets the level up, names it."""
    task = identity.split(':', 1)[-1]
    if not task.startswith(('w4s-rsize-', 'w4s-rfiles-')):
        return None, None
    path = ROOT / 'benchmark/w4/tasks' / task / 'script.json'
    found = re.search(r'--(target-bytes|files) (\d+)', json.loads(path.read_text())['steps'][0]['arguments']['command']) if path.is_file() else None
    return (int(found.group(2)), 'bytes' if found.group(1) == 'target-bytes' else 'files') if found else (None, None)


def restore_rows(rows):
    """One line per restore. W4c, E3A and W2 are different workloads: distance
    is confounded with tree size and bytes across them, so each is drawn apart and a line
    keeps its source, task, repeat, ledger (whose name has the host), the bytes its row wrote
    and the tree's entries. The entries come from the restore's oracle, in reports written
    with them; without them the column stays empty."""
    result = []
    for row in rows:
        group = {'w2': 'W2', 'rollback': 'Rollback', 'w4c': 'W4c'}.get(family(row))
        if group is None or not ran(row):
            continue
        disk = ((row['data'].get('trial_resources') or {}).get('execution_totals') or {}).get('working_disk') or {}
        level, counts = anchor_level(row['identity'])
        parts = Path(row.get('output') or '').parts
        for restore in (row['data'].get('recovery') or {}).get('restores') or []:
            stop, target = restore.get('stop_tool_count', 0), restore.get('target_tool_count', 0)
            framework, net, net_status, basis, reason = net_restore(row['system'], restore)
            owner = owner_parts(restore)
            result.append(dict(group=group, source=source(row), task=row['identity'], repeat=row.get('repeat'), ledger=parts[-4] if len(parts) >= 4 else None,
                               method=method(row), path=resumption_path(row['system'], restore), stop=stop, target=target, distance=stop - target,
                               level=level, level_counts=counts, native_ns=restore.get('native_restore_ns'), restore_ns=restore.get('restore_ns'),
                               resumption_ns=restore.get('resumption_ns'), equivalence=restore.get('filesystem_equivalence'),
                               write_bytes=value(disk.get('write_bytes'), 'value'), expected_entries=restore.get('oracle_expected_entries'),
                               owner_impl_ms=owner[0] / 1e6 if owner else None, owner_mechanism_ms=owner[1] / 1e6 if owner else None,
                               owner_start_persist_ms=restore['owner_start_persist_ns'] / 1e6 if type(restore.get('owner_start_persist_ns')) is int else None,
                               framework_restore_ms=framework / 1e6 if framework is not None else None, net_restore_ms=net / 1e6 if net is not None else None,
                               net_status=net_status, net_basis=basis, net_reason=reason, output=row.get('output')))
    return result


RESTORE_BREAKDOWN = (('end_to_end', 'restore_ns'), ('native', 'native_restore_ns'), ('resumption', 'resumption_ns'), ('owner_restart', 'owner_restart_ns'),
                     ('bridge_rebind', 'bridge_rebind_ns'), ('drain', 'container_drain_ns'), ('session', 'session_ns'))


def restore_parts(rows):
    """A restore's median parts in ms, per method and workload (design audit, section 3): not
    every method takes the same path. RegenFS alone restarts its owner and rebinds a bridge,
    and CRAB and ContextFS have no in-process parts: an empty cell is a part the method lacks.
    E3A and W2 also count together, the scripted and the real rollback of one kind of restore."""
    table = {}
    for row in rows:
        group = {'w2': 'W2', 'rollback': 'Rollback', 'w4c': 'W4c'}.get(family(row))
        if group is None or not ran(row):
            continue
        for restore in (row['data'].get('recovery') or {}).get('restores') or []:
            for name in (group, 'Rollback+W2') if group != 'W4c' else (group,):
                entry = table.setdefault((name, method(row)), dict(rows=0, parts={}, framework=[], net=[], bases=set(), reasons=set(), missing=0, not_applicable=0, impl=[], mechanism=[], persist=[]))
                entry['rows'] += 1
                owner = owner_parts(restore)
                if owner:
                    entry['impl'].append(owner[0]); entry['mechanism'].append(owner[1])
                if type(restore.get('owner_start_persist_ns')) is int:
                    entry['persist'].append(restore['owner_start_persist_ns'])
                framework, net, net_status, basis, reason = net_restore(row['system'], restore)
                entry['missing'] += net_status == 'missing'
                entry['not_applicable'] += net_status == 'not_applicable'
                if net_status == 'ok':
                    entry['framework'].append(framework); entry['net'].append(net)
                    entry['bases'].add(basis)
                elif net_status == 'missing':
                    entry['reasons'].add(reason)
                for part, key in RESTORE_BREAKDOWN:
                    if type(restore.get(key)) is int:
                        entry['parts'].setdefault(part, []).append(restore[key])
    return [dict(workload=w, method=m, restores=e['rows'], **{part + '_ms': quantile(e['parts'][part], 0.5) / 1e6 if part in e['parts'] else None for part, _ in RESTORE_BREAKDOWN},
                 owner_impl_ms=quantile(e['impl'], 0.5) / 1e6 if e['impl'] else None, owner_mechanism_ms=quantile(e['mechanism'], 0.5) / 1e6 if e['mechanism'] else None,
                 owner_start_persist_ms=quantile(e['persist'], 0.5) / 1e6 if e['persist'] else None,
                 # Each the median of the restores' own values: net_restore_ms is not end_to_end_ms less framework_restore_ms.
                 framework_restore_ms=quantile(e['framework'], 0.5) / 1e6 if e['framework'] else None, net_restore_ms=quantile(e['net'], 0.5) / 1e6 if e['net'] else None,
                 net_restores=len(e['net']), net_negative=sum(v < 0 for v in e['net']), net_missing=e['missing'], net_not_applicable=e['not_applicable'],
                 net_missing_reason=' | '.join(sorted(e['reasons'])) or None, net_basis=' | '.join(sorted(e['bases'])) or None)
            for (w, m), e in sorted(table.items(), key=repr)]


def restore_compare(rows):
    """Restores across methods: one line per method on the net restore (user), over E3A and W2, the
    scripted and the real rollbacks of the same kind of restore. The net is an estimate. A method without the in-process
    parts has no net: basis not_applicable, and its end to end, given beside, is not on the same basis."""
    parts = {r['method']: r for r in restore_parts(rows) if r['workload'] == 'Rollback+W2'}
    result = []
    for m in [m for m in dict.fromkeys(MAIN[1:] + ARMS[1:]) if m in parts]:
        r = parts[m]
        none = not r['net_restores'] and r['net_not_applicable'] > 0
        result.append(dict(method=m, workload='Rollback+W2', net_restore_ms=r['net_restore_ms'], end_to_end_ms=r['end_to_end_ms'], framework_restore_ms=r['framework_restore_ms'], native_ms=r['native_ms'],
                           restores=r['restores'], net_restores=r['net_restores'], net_missing=r['net_missing'], net_not_applicable=r['net_not_applicable'], net_negative=r['net_negative'],
                           basis='not_applicable' if none else r['net_basis'],
                           note='end to end is not on the same basis: no in-process parts' if none else None))
    return result


def current_restore_rows(rows):
    """Restore rows of Fig 6: a method whose restores resumed in process is
    drawn with those only; its relaunch rows stay in the CSV. Fig 3(d) draws
    each path on its own and does not use this."""
    in_process = {r['method'] for r in rows if r.get('path') == 'in_process'}
    return [r for r in rows if not (r.get('path') == 'relaunch' and r['method'] in in_process)]


# The W4b rows that count (the sweep design, section 6): the frozen W4b has the same item
# names, and its fio shares one file and differs in cache state between methods.
W4B_SOURCE = 'w4b-io'
BLOCK_UNITS = {'k': 1024, 'M': 1024 ** 2}


def fell_back_to_serial(row):
    """Whether a row's build fell back to -j1: GNU make found no jobserver FIFO."""
    return any(k.get('kind') == 'make_jobserver_unavailable_serial' for k in (row.get('data') or {}).get('degraded_execution') or [])


def w4b_rows(w4b):
    """The rows of W4B_SOURCE. load() tags a report's rows with their cohort: two cohorts
    share item names, and the report read last would otherwise replace the other's."""
    return [r for r in w4b or [] if r.get('source') in (None, W4B_SOURCE)]


def w4b_note(w4b):
    """What a CSV says when its reports hold W4b rows, none of them W4B_SOURCE's."""
    return 'only %s counts; these reports have none' % W4B_SOURCE if w4b and not w4b_rows(w4b) else None


def stopped_passes(r):
    """A W4b item's passes whose tests timed out or failed, as the report gives them (none: {})."""
    return {key: r[key] for key in ('status', 'passes', 'timed_out_passes', 'failed_passes', 'failed_tests', 'baseline_timed_out_passes')
            if r.get(key) is not None}


def stopped_note(stops):
    """Table 4b's note on those passes: timed-out ones did not complete, failed ones are timed as usual."""
    notes = []
    if stops.get('timed_out_passes'):
        notes.append('tests timed out in %d of %d passes; %s' % (stops['timed_out_passes'], stops['passes'],
                                                                  'no value' if stops.get('status') else 'no interval'))
    if stops.get('failed_passes'):
        notes.append('tests failed in %d of %d passes%s, timed as usual' % (
            stops['failed_passes'], stops['passes'], ' (%s)' % stops['failed_tests'] if stops.get('failed_tests') else ''))
    if stops.get('baseline_timed_out_passes'):
        notes.append('NoCP tests timed out in %d passes' % stops['baseline_timed_out_passes'])
    return '; '.join(notes) or None


def fig5(w4b, rows=()):
    """File path overhead (W4b): fio bandwidth by block size, small-file
    throughput by count, build ratios by project, from the report's w4b rows.
    Everything is the report's median over all repeats, never a single repeat: the
    first write of a row, always 1 MiB, opens it cold (trial: 568 MB/s
    against 2600). What a method lacks and another measured is listed with the
    acceptance of its row (panel missing); `rows` gives that and the serial builds."""
    if w4b_note(w4b):
        return [dict(panel='note', reason=w4b_note(w4b))]
    table = {(r['item'], METHODS.get((r['system'], r.get('arm')), r['system'])): r for r in w4b_rows(w4b)}
    accepted, serial = {}, {}
    for row in rows:
        identity = experiments.task_name(str(row.get('identity')))
        if identity.startswith('w4:w4b-') and ran(row):
            accepted.setdefault((identity, method(row)), set()).add(str(row.get('acceptance')))
            if fell_back_to_serial(row):
                serial[method(row)] = serial.get(method(row), 0) + 1
    result = []
    for (item, m), r in sorted(table.items(), key=repr):
        if item.startswith('fio-'):
            _, series, size = item.split('-', 2)
            common = dict(panel='fio', x=size, x_bytes=int(size[:-1]) * BLOCK_UNITS[size[-1]], method=m, n=r.get('rows'), ci_low=None, ci_high=None, unit='bytes/s')
            result.append(dict(common, series=series, value=r.get('median_bw_bytes'), low=r.get('bw_row_min'), high=r.get('bw_row_max'),
                               ratio_to_nocp=r.get('ratio_to_nocp'), ratio_ci95_low=r.get('ratio_ci95_low'), ratio_ci95_high=r.get('ratio_ci95_high')))
            if r.get('median_synced_bw_bytes') is not None:
                result.append(dict(common, series=series + ' + sync', value=r['median_synced_bw_bytes']))
        elif item.endswith('-full'):
            # Passes whose tests timed out or failed: their counts, and the status of an item without a value.
            result.append(dict(panel='build', x=item.split('-')[0], series='build+test', method=m, n=r.get('rows'), value=r.get('ratio_to_nocp'),
                               ci_low=r.get('ratio_ci95_low'), ci_high=r.get('ratio_ci95_high'), serial_rows=serial.get(m, 0), unit='ratio to NoCP',
                               **stopped_passes(r)))
        elif item in ('traverse', 'git-status'):
            result.append(dict(panel='walk', x=item, series='seconds', method=m, n=r.get('rows'), value=r.get('ratio_to_nocp'),
                               ci_low=r.get('ratio_ci95_low'), ci_high=r.get('ratio_ci95_high'), seconds=r.get('median_seconds'), unit='ratio to NoCP'))
    counts = {int(item.rsplit('-', 1)[1]) for item, _ in table if item.startswith('small-create-')}
    for count in sorted(counts):
        for m in sorted({m for _, m in table}):
            found = [table.get(('small-%s-%d' % (op, count), m), {}) for op in ('create', 'stat', 'delete')]
            seconds = [r.get('median_seconds') for r in found]
            if all(s is not None for s in seconds) and sum(seconds) > 0:
                result.append(dict(panel='small', x=count, series='create+stat+delete', method=m, n=min(r.get('rows') or 0 for r in found),
                                   value=3 * count / sum(seconds), ci_low=None, ci_high=None, unit='ops/s'))

    def task(item):
        return 'w4:w4b-fio' if item.startswith('fio-') else 'w4:w4b-small' if item.startswith('small-') else 'w4:w4b-build'
    grid = sorted(item for item in {item for item, _ in table} if item.startswith(('fio-', 'small-')) or item.endswith('-full'))
    for item in grid:
        for m in sorted({m for _, m in table} | {m for _, m in accepted}):
            if (item, m) not in table:
                result.append(dict(panel='missing', x=item, series=task(item)[3:], method=m, n=0, value=None,
                                   reason=', '.join(sorted(accepted.get((task(item), m), {'no row'})))))
    return result


def rate(clusters):
    """Completion rate: the mean over tasks of each task's mean over its rows."""
    return statistics.mean(statistics.mean(values) for values in clusters)


def completion(rows):
    """(method, rate, low, high, rows, tasks) with the cluster bootstrap over tasks."""
    by_method = {}
    for row in rows:
        if row.get('task_success') in (True, False) and not upstream_degraded(row):
            by_method.setdefault(method(row), {}).setdefault(row['identity'], []).append(1.0 if row['task_success'] else 0.0)
    result = []
    for m, tasks in sorted(by_method.items()):
        center, low, high = bootstrap(list(tasks.values()), rate)
        result.append(dict(method=m, rate=center, ci_low=low, ci_high=high, rows=sum(map(len, tasks.values())), tasks=len(tasks)))
    return result



def restored(row):
    return bool((row['data'].get('recovery') or {}).get('restored'))


# A restore's oracle verdict (seeded_recovery.compare_restored) settles the
# sidecar question for two of its values: 'exact' has no missing path,
# 'exact_except_sidecar' has missing paths and all of them are sidecar paths.
# 'differs' may have some or none, and 'not_assessed' had no oracle.
VERDICT_SIDECAR_ABSENT = {'exact': False, 'exact_except_sidecar': True}


def sidecar_absent(recovery):
    """Whether the oracle found RegenFS sidecar paths absent after the row's
    (last) restore: (True or False, None), or (None, reason) when the report
    cannot tell. The restore's count (reporting.oracle_sidecar_absent)
    decides; a report written before it has only the verdict string."""
    restores = [r for r in recovery.get('restores') or [] if isinstance(r, dict)]
    last = restores[-1] if restores else {}
    field = last.get('sidecar_absent')
    if isinstance(field, dict):
        count = value(field, 'value')
        return (count > 0, None) if count is not None else (None, field.get('reason') or 'sidecar_absent unavailable')
    verdict = last.get('filesystem_equivalence', recovery.get('filesystem_equivalence'))
    if isinstance(verdict, str) and verdict in VERDICT_SIDECAR_ABSENT:
        return VERDICT_SIDECAR_ABSENT[verdict], None
    return None, 'the report has no sidecar_absent count and the oracle verdict %r does not tell' % (verdict,)


# The window after a restore in which RegenFS rebuilds its sidecar artifacts
#  from the first tool after the restore to the
# first passing test. Every build-type or compound ('mixed') call in it counts,
# a build after the agent edits code included. The rebuild's upper bound is the
# T_exec these calls sum to, its lower bound the longest one; its steps, their
# number. A report keeps one label per command (the guest exports a command's
# digest and label, never its text), and a compound command reads 'mixed'
# whether or not it runs tests. So the window's end is bracketed: at the
# earliest the first successful test or mixed call, at the latest the first
# successful test call, else the row's end. The lower bounds take the earliest
# window, the upper bounds the latest, and both stay bounds of the window's.
REBUILD_CALLS, WINDOW_END_EARLIEST, WINDOW_END_LATEST = ('build', 'mixed'), ('test', 'mixed'), ('test',)


def rebuild_window(row):
    """dict(lower, upper, lower_steps, upper_steps, window, reason) of a
    restored row: RegenFS's artifact rebuild after its restore when the
    oracle found sidecar paths absent (sidecar_absent), else all 0; missing,
    with the reason, when the report cannot tell. Other methods: 0."""
    nothing = dict(lower=0.0, upper=0.0, lower_steps=0, upper_steps=0, window=None, reason=None)
    if row.get('system') != 'agentsfs':
        return nothing
    absent, reason = sidecar_absent(row['data'].get('recovery') or {})
    if absent is None:
        return dict(nothing, lower=None, upper=None, lower_steps=None, upper_steps=None, reason=reason)
    if not absent:
        return nothing
    # The task tools after the restore, in order (K and j count no Goal tools).
    after = [t for t in tools(row, None) if ((t.get('identity') or {}).get('recoveryEpoch') or 0) >= 1 and t.get('tool') in TASK_TOOLS]

    def window(ends):
        end = next((i for i, t in enumerate(after) if t.get('passive_label') in ends and t.get('success') is True), None)
        calls = [t for t in (after if end is None else after[:end + 1]) if t.get('passive_label') in REBUILD_CALLS]
        return calls, end
    early, _ = window(WINDOW_END_EARLIEST)
    late, end = window(WINDOW_END_LATEST)
    times = [exec_time(t) for t in early], [exec_time(t) for t in late]
    if any(t is None for t in times[0] + times[1]):
        return dict(nothing, lower=None, upper=None, lower_steps=len(early), upper_steps=len(late),
                    reason='a build or mixed call in the window has no command duration')
    return dict(lower=max(times[0], default=0) / 1e9, upper=sum(times[1]) / 1e9, lower_steps=len(early), upper_steps=len(late),
                window='to the first passing test call' if end is not None else 'to the end of the row (no test call passed)',
                reason=None)


def redo(row):
    """(tools after the restore, lost tools, rebuild steps lower, upper, reason)
    of a restored row: the rebuild steps are RegenFS's build and
    mixed calls in its rebuild window (rebuild_window); other methods have no
    sidecar: 0."""
    recovery = row['data'].get('recovery') or {}
    stop, target = recovery.get('stop_tool_count'), recovery.get('target_tool_count')
    # K and j count only task tools (seeded recovery's TOOLS), not Goal tools.
    after = [t for t in tools(row, None) if ((t.get('identity') or {}).get('recoveryEpoch') or 0) >= 1 and t.get('tool') in TASK_TOOLS]
    if stop is None or target is None or stop <= target:
        return None
    rebuild = rebuild_window(row)
    return len(after), stop - target, rebuild['lower_steps'], rebuild['upper_steps'], rebuild['reason']


def first_build(row):
    """The first build-type call after the row's restore, or None: its T_exec is
    the rebuild after a scripted W4a rollback (E3A), where the build is a bash
    call of its own."""
    return next((t for t in tools(row, None) if ((t.get('identity') or {}).get('recoveryEpoch') or 0) >= 1
                 and t.get('passive_label') == 'build'), None)


def after_restore_seconds(row):
    """(seconds, reason): the restored run from its first tool or model request
    to the end of its last one, on that run's worker clock (Fig 6's light
    reference part, mostly model time). A W2 row restores once: recovery epoch 1
    on. Missing without such an event, or with events on more than one clock."""
    points = []
    for t in tools(row, None):
        if ((t.get('identity') or {}).get('recoveryEpoch') or 0) >= 1:
            for name in ('start', 'end'):
                mark = ((t.get('source_boundaries') or {}).get(name) or [{}])[0]
                points.append((mark.get('clock_domain'), mark.get('monotonic_ns')))
    for request in (row['data'].get('tool_metrics') or {}).get('providers') or []:
        key = request.get('key') or []
        if len(key) > 3 and isinstance(key[3], int) and key[3] >= 1:
            clock = (request.get('duration') or {}).get('clock_domain')
            points += [(clock, request.get('started_ns')), (clock, request.get('completed_ns'))]
    points = [(clock, at) for clock, at in points if isinstance(at, int)]
    if not points:
        return None, 'no tool call or model request after the restore'
    if len({clock for clock, _ in points}) != 1:
        return None, 'the events after the restore are on more than one clock'
    overhead = row.get('_framework_after_restore_ns', 0)
    if overhead is None:
        return None, 'a post-restore call has no measured framework boundary'
    return (max(at for _, at in points) - min(at for _, at in points) - overhead) / 1e9, None


# The cost of one restore: its parts in order, each a
# median over the method's W2 restores; the rebuild has a lower and an upper
# bound (rebuild_window).
COST_SEGMENTS = ('native_restore', 'resumption', 'rebuild', 'rebuild_upper', 'after_restore')


def fig6(rows):
    """The cost of one restore (W2), per method: the method's own restore, the
    agent's resumption, RegenFS's artifact rebuild and, as a reference, the
    time from the restore to the end of the run; each the median over the
    method's restores, missing parts with their reason, never 0 for unknown. A
    file-only method's in-process and relaunch restores are never pooled
    (reporting.resumption_path). Report products beside it: each restore's
    parts, each RegenFS row's rebuild steps and what each restore crossed."""
    w2 = [r for r in rows if w2_group(r) == 'compilation' and ran(r)]
    samples, reasons, result, rebuilds, left_out, framework_statuses = {}, {}, [], [], {}, {}
    for row in w2:
        if not restored(row):
            continue
        restore = ([r for r in (row['data'].get('recovery') or {}).get('restores') or [] if isinstance(r, dict)] or [{}])[-1]
        m, path = method(row), resumption_path(row['system'], restore)
        framework_statuses.setdefault((m, path), set()).add(net_restore(row['system'], restore)[2])
        parts = {segment: (restore[key] / 1e9, None) if type(restore.get(key)) is int else (None, 'the restore record has no ' + key)
                 for segment, key in (('native_restore', 'native_restore_ns'), ('resumption', 'resumption_ns'))}
        rebuild = rebuild_window(row)
        parts.update(rebuild=(rebuild['lower'], rebuild['reason']), rebuild_upper=(rebuild['upper'], rebuild['reason']),
                     after_restore=after_restore_seconds(row))
        # The medians of the parts do not add up to the median of the sum.
        known = [parts['native_restore'][0], parts['resumption'][0]]
        parts['restore_total'] = (sum(known), None) if None not in known else (None, 'a part of the restore is missing')
        degraded = upstream_degraded(row)
        for segment, (seconds, reason) in parts.items():
            if degraded and segment == 'after_restore':
                # The upstream, not the method, set how long the rest of the run took.
                left_out[(m, path)] = left_out.get((m, path), 0) + 1
                continue
            samples.setdefault((m, path, segment), []).append(seconds)
            if seconds is None:
                reasons.setdefault((m, path, segment), reason)
        result.append(dict(panel='restore', method=m, path=path, task=row['identity'], repeat=row.get('repeat'),
                           **{segment + '_seconds': seconds for segment, (seconds, _) in parts.items()},
                           **({'upstream_degraded': True} if degraded else {})))
        if row['system'] == 'agentsfs' and redo(row):
            after, lost, steps, more, reason = redo(row)
            rebuilds.append(dict(panel='rebuild', task=row['identity'], repeat=row.get('repeat'), method=m, tools_after=after,
                                 rollback_tool_calls=lost, rebuild_steps=steps, rebuild_seconds=rebuild['lower'], reason=reason,
                                 rebuild_steps_upper=more, rebuild_seconds_upper=rebuild['upper'], window=rebuild['window']))
    cost = []
    for m in MAIN[1:]:
        for path in sorted({p for (mm, p, _) in samples if mm == m}, key=str) or [None]:
            for segment in COST_SEGMENTS + ('restore_total',):
                values = samples.get((m, path, segment), [])
                known = [v for v in values if v is not None]
                reason = reasons.get((m, path, segment))
                note = ('no restored W2 row' if not values else reason if not known else
                        '%d of %d restores missing: %s' % (len(values) - len(known), len(values), reason) if reason else None)
                if segment == 'after_restore' and left_out.get((m, path)):
                    extra = '%d restore(s) of rows that met a degraded upstream left out' % left_out[(m, path)]
                    note = '; '.join(n for n in (note, extra) if n) if values else extra
                cost.append(dict(panel='cost', method=m, path=path, segment=segment, n=len(known), missing=len(values) - len(known),
                                 median=quantile(known, 0.5), q1=quantile(known, 0.25), q3=quantile(known, 0.75), unit='s', note=note,
                                 framework_status=' '.join(sorted(framework_statuses.get((m, path), ()))),
                                 above_zero=sum(v > 0 for v in known), max=max(known) if known else None))
    # What each W2 restore crossed, per method: K - j' and the
    # agent's model requests over it follow one rule for every method; the
    # discarded checkpoints are a method result that does not compare across them.
    crossed = {}
    for row in w2:
        for restore in (row['data'].get('recovery') or {}).get('restores') or []:
            for name in ROLLBACK_FIELDS:
                if isinstance(restore.get(name), dict):
                    crossed.setdefault((method(row), name), []).append(value(restore[name], 'value'))
    spans = []
    for (m, name), values in sorted(crossed.items()):
        known = [v for v in values if v is not None]
        spans.append(dict(panel='rollback', method=m, field=name, rows=len(known), missing=len(values) - len(known),
                          median=quantile(known, 0.5), q1=quantile(known, 0.25), q3=quantile(known, 0.75)))
    return cost + result + sorted(rebuilds, key=lambda r: (r['method'], r['task'], r['repeat'] or 0)) + spans


# ---- tables --------------------------------------------------------------

def table1(rows):
    """Each W1 task's repeat-1 NoCP row of the formal runs: tool calls and
    duration. User decision: the
    formal row, on the final code with the verifier off, not the probe rows of
    , which ran on older code with the verifier on. rows are the
    selection's after select_reruns, so a rerun row stands in its row's place.
    A row a report planned and never ran is left out; a task none of whose such
    rows ran stays, once, marked not run, with no values. NoCP rows of other
    repeats, of a pilot or of a W4 cohort are not this table's."""
    nocp = [r for r in rows if r['system'] == 'nocp' and r.get('repeat', 1) == 1 and group(r)]
    ran = [r for r in nocp if r.get('attempted', True)]
    lines = [dict(task=r['identity'], repeat=r.get('repeat'), status=r.get('execution_state'),
                  tools=(r['data'].get('native_total_ledger') or {}).get('tools'),
                  seconds=duration_seconds(r), task_success=r.get('task_success')) for r in ran]
    lines += [dict(task=task, repeat=None, status='not run', tools=None, seconds=None, task_success=None)
              for task in {r['identity'] for r in nocp} - {r['identity'] for r in ran}]
    return sorted(lines, key=lambda line: (line['task'], line['repeat'] or 0))


def table3(rows, include_pilot=False):
    """Execution time ratio to NoCP per method: the agent's run alone (execution_seconds),
    without the setup before it (a CRAB sandbox's rootfs copy) or the scorer and cleanup
    after it, which initialize and close a trial; each task's
    mean over repeats, the ratio per task, the cluster bootstrap over tasks."""
    per_task = {}
    for row in rows:
        if group(row, include_pilot) and execution_seconds(row) is not None and not upstream_degraded(row):
            per_task.setdefault(row['identity'], {}).setdefault(method(row), []).append(execution_seconds(row))
    result = []
    for m in MAIN[1:]:
        ratios = [statistics.mean(methods[m]) / statistics.mean(methods['NoCP'])
                  for methods in per_task.values() if m in methods and 'NoCP' in methods]
        center, low, high = bootstrap(ratios, statistics.median)
        result.append(dict(method=m, tasks=len(ratios), median_ratio=center, ci_low=low, ci_high=high,
                           within_threshold=None if high is None else high <= 1.15))
    return result


def execution_seconds(row):
    """The agent's run alone: the execution phase, without the setup, scorer and
    cleanup that duration_seconds holds. None when the row has no such phase."""
    phases = ((row['data'].get('tool_metrics') or {}).get('timing') or {}).get('phases') or []
    spans = [value(phase.get('duration')) for phase in phases if phase.get('phase') == 'execution']
    overhead = row.get('_framework_total_ns', 0)
    return (sum(spans) - overhead) / 1e9 if spans and None not in spans and overhead is not None else None


def table3_detail(rows, include_pilot=False):
    """What Table 3's ratio rests on. Per method: the ratio on the whole
    trial, which also holds the setup before the run and the scorer and cleanup
    after it, and how many rows a budget or a
    disk ended, which cuts their time short. Then NoCP against itself on Table 3's
    execution time, each repeat over the mean of the others: how far the same
    configuration moves, which is what the frozen 1.15 line has to be read against.
    The frozen judgement stays in table3.csv."""
    whole, running, ends = {}, {}, {}
    for row in rows:
        if not group(row, include_pilot) or not ran(row) or upstream_degraded(row):
            continue
        m = method(row)
        ends.setdefault(m, []).append(row.get('acceptance'))
        if duration_seconds(row) is not None:
            whole.setdefault(row['identity'], {}).setdefault(m, []).append(duration_seconds(row))
        if execution_seconds(row) is not None:
            running.setdefault(row['identity'], {}).setdefault(m, []).append((row.get('repeat') or 0, execution_seconds(row)))
    result = []
    for m in MAIN[1:]:
        ratios = [statistics.mean(methods[m]) / statistics.mean(methods['NoCP']) for methods in whole.values() if m in methods and 'NoCP' in methods]
        center, low, high = bootstrap(ratios, statistics.median)
        result.append(dict(line='method', method=m, tasks=len(ratios), whole_median_ratio=center, whole_ci_low=low, whole_ci_high=high,
                           rows=len(ends.get(m, [])), budget_ended_rows=ends.get(m, []).count('budget_exhausted'),
                           storage_ended_rows=ends.get(m, []).count('storage_exhausted'),
                           note=None if ratios else 'no whole-trial timing in these rows'))
    repeats = [[seconds for _, seconds in sorted(methods['NoCP'], key=lambda item: item[0])] for methods in running.values() if len(methods.get('NoCP', [])) >= 3]
    for index in range(3):
        ratios = [values[index] / statistics.mean(values[:index] + values[index + 1:]) for values in repeats]
        center, low, high = bootstrap(ratios, statistics.median)
        result.append(dict(line='NoCP against itself', method='NoCP repeat %d over the others' % (index + 1), tasks=len(ratios), median_ratio=center, ci_low=low, ci_high=high))
    spread = [statistics.pstdev(values) / statistics.mean(values) for values in repeats]
    result.append(dict(line='NoCP against itself', method='NoCP spread within a task', tasks=len(spread), row_cv_median=statistics.median(spread) if spread else None))
    return result


def table3_tasks(rows, include_pilot=False):
    """Each task's ratio behind Table 3's median (its execution time), and how its
    rows ended: a greenfield task the disk ended early and one that ran on to its budget
    make a ratio of their stopping points, not of the method's speed."""
    table = {}
    for row in rows:
        g = group(row, include_pilot)
        if g and ran(row) and not upstream_degraded(row) and execution_seconds(row) is not None:
            entry = table.setdefault((row['identity'], method(row)), dict(group=g, seconds=[], ends=[]))
            entry['seconds'].append(execution_seconds(row))
            entry['ends'].append(row.get('acceptance') or 'no acceptance')
    result = []
    for (task, m), entry in sorted(table.items()):
        reference = table.get((task, 'NoCP'))
        mean = statistics.mean(entry['seconds'])
        result.append(dict(task=task, group=entry['group'], method=m, rows=len(entry['seconds']), mean_seconds=mean,
                           ratio_to_nocp=mean / statistics.mean(reference['seconds']) if reference and m != 'NoCP' else None,
                           row_ends=' '.join('%s:%d' % item for item in sorted(collections.Counter(entry['ends']).items()))))
    return result


# Table 4a: one block per W4a project, the cumulative ablation rows
# in ARMS order, each cell the median over repeats and its change from the row
# above. The last three come from the project's E3A rollback (step 10 to 5).
TABLE4A = (('wait_median_ms', 'ms'), ('wait_p95_ms', 'ms'), ('checkpoint_blocking_ms', 'ms'), ('handshake_ms', 'ms'),
           ('framework_boundary_ms', 'ms'), ('framework_missing_calls', 'calls'), ('gate_hold_ms', 'ms'), ('background_median_ms', 'ms'), ('save_max_ms', 'ms'), ('extra_mb', 'MB'), ('written_mb', 'MB'),
           ('cpu_seconds', 's'), ('tool_seconds', 's'), ('restore_native_ms', 'ms'), ('restore_ms', 'ms'), ('rebuild_seconds', 's'))
E3A_METRICS = ('restore_native_ms', 'restore_ms', 'rebuild_seconds')
CHECKPOINT_METRICS = ('checkpoint_blocking_ms', 'background_median_ms', 'save_max_ms') + E3A_METRICS
# handshake_ms is each path's own record: ready - started on NoCP's generic path, the
# controller's scope_setup_ns on RegenFS's. framework_boundary_ms compares across them.
HANDSHAKE_PATHS = {'NoCP': 'generic path: ready - started',
                   'RegenFS': "RegenFS's native scope_setup_ns, not the generic handshake: compare framework_boundary_ms"}


def call_waits(row, epoch=0):
    """A row's measured calls (per-call wait known) and, over them, the totals
    of the wait's parts: the request held at the gate
    (request_hold), the process-boundary handshake (bash calls; inside in_tool)
    and the wait for the method's own save from RegenFS's gate records
    (SAVE_WAITS: a synchronous arm's model gate opens after the save, within the
    request hold; an asynchronous arm's next tool waits for it, within in_tool).
    The save wait is None, with the reason, without such records or values."""
    calls = [t for t in tools(row, epoch) if wait(t) is not None]
    hold = sum(value((t.get('call_blocking') or {}).get('request_hold')) or 0 for t in calls)
    shake = sum(value((t.get('call_blocking') or {}).get('handshake')) or 0 for t in calls)
    gates = [(g, SAVE_WAITS[g['kind']]) for g in (row['data'].get('tool_metrics') or {}).get('gates') or [] if g.get('kind') in SAVE_WAITS]
    unknown = [g['kind'] for g, key in gates if value(g.get(key)) is None]
    save, reason = ((None, 'no RegenFS gate record (no save on the call path)') if not gates else
                    (None, 'a gate record without its value: ' + unknown[0]) if unknown else
                    (sum(value(g[key]) for g, key in gates), None))
    # Bash calls only: a call of another tool has no boundary, and its explicit 0
    # would make the mean follow the mix of tools.
    deductions = [deduction(t) for t in calls if t.get('tool') == 'bash']
    boundary = [ns for ns, _, _ in deductions if ns is not None]
    absent = collections.Counter(reason for ns, kind, reason in deductions if ns is None and kind != 'not_applicable')
    return dict(waits=[wait(t) for t in calls], hold=hold, handshake=shake, save=save, save_reason=reason,
                boundary=boundary, boundary_absent=absent)


def ablation_values(row):
    """One W4a timing row's Table 4a values: {metric: (value, reason)}. The
    three parts of the wait are means per measured call (total / calls)."""
    data, parts = row['data'], call_waits(row)
    calls, waits = len(parts['waits']), parts['waits']
    execution = (data.get('trial_resources') or {}).get('execution_totals') or {}
    saves = [d for d in (value(save.get('duration')) for save in (data.get('tool_metrics') or {}).get('saves') or []) if d is not None]
    written = value((execution.get('working_disk') or {}).get('write_bytes'), 'value')
    cpu = value((execution.get('guest') or {}).get('busy_seconds'), 'value')
    times = [tool_time(t) for t in tools(row)]
    extra = extra_bytes(row)

    def scaled(v, scale, reason):
        return (v / scale, None) if v is not None else (None, reason)

    def per_call(total, reason):
        if not calls:
            return None, 'no measured tool call'
        return scaled(total / calls if total is not None else None, 1e6, reason)
    return dict(wait_median_ms=scaled(quantile(waits, 0.5), 1e6, 'no measured tool call'),
                wait_p95_ms=scaled(quantile(waits, 0.95), 1e6, 'no measured tool call'),
                checkpoint_blocking_ms=per_call(parts['save'], parts['save_reason']),
                handshake_ms=per_call(parts['handshake'], None), gate_hold_ms=per_call(parts['hold'], None),
                # One rule on every path: the mean over the bash calls that have a value.
                framework_boundary_ms=scaled(sum(parts['boundary']) / len(parts['boundary']) if parts['boundary'] else None, 1e6,
                                             'no framework boundary in the row: it predates D16 or has no measured call'),
                framework_missing_calls=(sum(parts['boundary_absent'].values()), ' '.join(
                    '%s:%d' % item for item in sorted(parts['boundary_absent'].items())) or None),
                background_median_ms=scaled(quantile(saves, 0.5), 1e6, 'no native save record'),
                # The longest save: S-B's migration into the sidecar lands in one.
                save_max_ms=scaled(max(saves) if saves else None, 1e6, 'no native save record'),
                extra_mb=scaled(extra, 1e6, 'per_run_growth unavailable'),
                written_mb=scaled(written, 1e6, 'working_disk write_bytes unavailable'),
                cpu_seconds=scaled(cpu, 1, 'guest busy_seconds unavailable'),
                tool_seconds=scaled(sum(times) if times and None not in times else None, 1e9,
                                    'no tool call' if not times else 'a tool call without its visible interval or wait'))


def rollback_values(row):
    """One E3A W4a rollback row's Table 4a values: the method's own restore and
    end to end and the rebuild, the first build-type call's T_exec."""
    recovery = row['data'].get('recovery') or {}
    restore = ([r for r in recovery.get('restores') or [] if isinstance(r, dict)] or [None])[0]
    if restore is None:
        reason = 'no restore in the row (recovery %s)' % recovery.get('status')
        return {metric: (None, reason) for metric in E3A_METRICS}
    build = first_build(row)
    build = exec_time(build) / 1e9 if build and exec_time(build) is not None else None
    return dict(restore_native_ms=(restore['native_restore_ns'] / 1e6, None) if type(restore.get('native_restore_ns')) is int
                else (None, 'the restore record has no native_restore_ns'),
                restore_ms=(restore['restore_ns'] / 1e6, None) if type(restore.get('restore_ns')) is int
                else (None, 'the restore record has no restore_ns'),
                rebuild_seconds=(build, None) if build is not None else (None, 'no build-type call with a command duration after the restore'))


def table4a(rows):
    """The cumulative ablation per W4a project: NoCP, then
    persistent, + observe, + sidecar (base), + asynchrony (opt). Each cell is
    the median over the configuration's rows with its change in percent from
    the row above; a missing cell, or a change without both values, carries the
    reason. Projects are the w4a-<project> tasks found among the rows, and Poco's first window (poco)."""
    families = ('w4a', 'rollback')
    projects = sorted({timing_project(r) for r in rows if family(r) in families and timing_project(r)})
    samples, reasons, present = {}, {}, set()
    for row in rows:
        project, f, m = timing_project(row), family(row), method(row)
        if not project or f not in families or m not in ARMS or not ran(row):
            continue
        present.add((project, m, f))
        for metric, (v, reason) in (ablation_values(row) if f == 'w4a' else rollback_values(row)).items():
            samples.setdefault((project, m, metric), []).append(v)
            if reason and (v is None or metric == 'framework_missing_calls'):
                reasons.setdefault((project, m, metric), reason)
    result = []
    for project in projects:
        above = {}
        for index, m in enumerate(ARMS):
            for metric, unit in TABLE4A:
                known = [v for v in samples.get((project, m, metric), []) if v is not None]
                v = med(known)
                f = 'rollback' if metric in E3A_METRICS else 'w4a'
                if metric == 'framework_missing_calls':
                    note = reasons.get((project, m, metric))
                elif v is not None:
                    note = None
                elif m == 'NoCP' and metric in CHECKPOINT_METRICS:
                    note = 'not applicable: NoCP takes no checkpoint'
                elif (project, m, f) not in present:
                    note = 'no scripted rollback row (step 10 to step 5) of this configuration' if f == 'rollback' else \
                        'no W4a timing row of this configuration'
                else:
                    note = reasons.get((project, m, metric), 'unavailable in the report')
                change, change_note = None, None
                if index == 0:
                    change_note = 'reference row'
                elif metric == 'handshake_ms' and index == 1:
                    change_note = 'no change: the row above is another path'
                elif metric == 'framework_missing_calls':
                    pass
                elif v is not None:
                    previous = above.get(metric)
                    if previous is None:
                        change_note = 'no change: the row above (%s) has no value' % ARMS[index - 1]
                    elif previous == 0:
                        change_note = 'no change: the row above is 0'
                    else:
                        change = (v - previous) / previous * 100
                detail = (HANDSHAKE_PATHS['NoCP' if m == 'NoCP' else 'RegenFS'] if metric == 'handshake_ms' and v is not None else
                          'mean over the bash calls with a value' if metric == 'framework_boundary_ms' and v is not None else
                          'one restore: a single observation, not a median of repeats' if metric in E3A_METRICS and len(known) == 1 else None)
                result.append(dict(project=project, method=m, metric=metric, unit=unit, rows=len(known), value=v,
                                   change_pct=change, note='; '.join(n for n in (note, detail, change_note) if n) or None))
                above[metric] = v
    return result


def table4b(w4b):
    """The observation hook's resident cost: for the four
    RegenFS arms, each project's build plus tests over NoCP (the report's
    ratio and row-bootstrap CI) and each small-file create and delete over
    RegenFS persistent (a ratio of the report's medians: the report keeps no
    per-repeat samples, so it has no CI)."""
    if w4b_note(w4b):
        return [dict(note=w4b_note(w4b))]
    table = {(METHODS.get((r['system'], r.get('arm')), r['system']), r['item']): r for r in w4b_rows(w4b)}
    items = {item for _, item in table}
    builds = sorted(i for i in items if i.endswith('-full'))
    small = sorted((i for i in items if i.startswith(('small-create-', 'small-delete-'))),
                   key=lambda i: (int(i.rsplit('-', 1)[1]), i))
    result = []
    for m in ARMS[1:]:
        for item in builds:
            r = table.get((m, item))
            stops = stopped_passes(r or {})
            note = ('no W4b row of this configuration' if r is None else
                    stopped_note(stops) or ('no NoCP W4b row in the same report' if r.get('ratio_to_nocp') is None else None))
            result.append(dict(method=m, item=item, basis='ratio to NoCP', value=(r or {}).get('ratio_to_nocp'),
                               ci_low=(r or {}).get('ratio_ci95_low'), ci_high=(r or {}).get('ratio_ci95_high'), note=note, **stops))
        for item in small:
            r, reference = table.get((m, item)), table.get((PERSISTENT, item))
            seconds, base = (r or {}).get('median_seconds'), (reference or {}).get('median_seconds')
            note = ('no W4b row of this configuration' if r is None else
                    'no RegenFS persistent W4b row' if reference is None else 'zero persistent median' if not base else None)
            result.append(dict(method=m, item=item, basis='ratio to RegenFS persistent',
                               value=seconds / base if note is None and seconds is not None else None, ci_low=None, ci_high=None,
                               note=note or 'no CI: the report keeps no per-repeat samples'))
    return result


NATIVE_SHARE, PROXY_SHARE = 'native layer counts', 'unattributed_retained over per_run_growth'


def sidecar_share(row):
    """(share, sidecar bytes, basis, reason) at the row's end.    The native layer counts give sidecar bytes over sidecar plus persistent
    layer bytes; an experiment row collects only aggregate boundaries and has
    none. Then the share is the row's retained space that no checkpoint
    references (storage.unattributed_retained: for RegenFS the sidecar's
    current content, plus a little metadata no checkpoint lists, such as the
    overlay work directories and the controller's state) over the row's
    retained space (per_run_growth: the checkpoints' frozen layers, their
    generation manifests and that remainder). Signed as measured."""
    storage = row['data'].get('storage') or {}
    metrics = storage.get('metrics') or {}
    sidecar, persistent = (metrics.get('final.native.' + name) for name in ('sidecar_bytes', 'persistent_layers_bytes'))
    s, p = value(sidecar, 'value'), value(persistent, 'value')
    if s is not None and p is not None:
        return (s / (s + p), s, NATIVE_SHARE, None) if s + p else (None, s, NATIVE_SHARE, 'no sidecar or persistent layer bytes')
    native = 'final.native.%s %s (%s)' % (('sidecar_bytes', (sidecar or {}).get('status', 'absent'), (sidecar or {}).get('reason_code'))
                                          if s is None else ('persistent_layers_bytes', (persistent or {}).get('status', 'absent'),
                                                             (persistent or {}).get('reason_code')))
    remainder = value((storage.get('unattributed_retained') or {}).get('unattributed_retained_bytes'), 'value')
    total = value((storage.get('per_run_growth') or {}).get('total_retained_bytes'), 'value')
    if remainder is None or not total:
        return None, None, None, native + '; unattributed_retained or per_run_growth unavailable'
    return remainder / total, remainder, PROXY_SHARE, None


def migrations(row):
    """The objects the kernel moved for the row's policies, from its checkpoints'
    receipts; None when no checkpoint has a receipt."""
    inventory = (row['data'].get('storage') or {}).get('checkpoint_inventory') or []
    moved = [(entry.get('native_receipt') or {}).get('policy_migrated') for entry in inventory]
    moved = [value for value in moved if type(value) is int]
    return sum(moved) if moved else None


def table4c(rows, include_pilot=False):
    """Real tasks: RegenFS-Base against opt per task group.    The waits pool the group's calls as Fig 1 does; the checkpoint blocking and
    the gate hold are means per measured call over the group (call_waits); the
    sidecar share and the extra space per call are medians over its rows.

    Whether the sidecar did anything: rows_with_migration counts the rows whose
    policies moved any object, of the rows with a receipt, and migrated_objects is
    the median over those. W1 has no persistent arm, so nothing here says what the
    sidecar saved, and base against opt in extra space per call is two model runs."""
    pooled, per_row, reasons = {}, {}, {}
    for row in rows:
        g, m = group(row, include_pilot), method(row)
        if g is None or m not in AGENTSFS or not ran(row):
            continue
        parts, entry = call_waits(row, None), pooled.setdefault((g, m), dict(waits=[], calls=0, hold=0, save=0, save_reason=None))
        entry['waits'] += parts['waits']
        entry['calls'] += len(parts['waits'])
        entry['hold'] += parts['hold']
        if parts['save'] is None:
            entry['save'], entry['save_reason'] = None, entry['save_reason'] or parts['save_reason']
        elif entry['save'] is not None:
            entry['save'] += parts['save']
        moved = migrations(row)
        if moved is not None:
            entry['receipts'] = entry.get('receipts', 0) + 1
            if moved:
                entry.setdefault('moved', []).append(moved)
        share, sidecar, basis, reason = sidecar_share(row)
        if basis:
            entry.setdefault('bases', set()).add(basis)
        calls, extra = task_tool_count(row), extra_bytes(row)
        for metric, v, why in (('sidecar_share', share, reason), ('sidecar_mb', sidecar / 1e6 if sidecar is not None else None, reason),
                               ('extra_per_call_mb', extra / calls / 1e6 if calls and extra is not None else None,
                                'per_run_growth unavailable' if extra is None else 'no task tool call')):
            per_row.setdefault((g, m, metric), []).append(v)
            if v is None:
                reasons.setdefault((g, m, metric), why)
    result = []
    for g in W1_GROUPS:
        for m in AGENTSFS:
            entry = pooled.get((g, m))
            if entry is None:
                for metric, unit in (('sidecar_share', 'ratio'), ('sidecar_mb', 'MB'), ('extra_per_call_mb', 'MB'),
                                     ('rows_with_migration', 'rows'), ('migrated_objects', 'objects'), ('wait_median_ms', 'ms'),
                                     ('wait_p95_ms', 'ms'), ('checkpoint_blocking_ms', 'ms'), ('gate_hold_ms', 'ms')):
                    result.append(dict(group=g, method=m, metric=metric, unit=unit, rows=0, value=None, note='no W1 row of this configuration in the group'))
                continue
            for metric, unit in (('sidecar_share', 'ratio'), ('sidecar_mb', 'MB'), ('extra_per_call_mb', 'MB')):
                known = [v for v in per_row.get((g, m, metric), []) if v is not None]
                # The share's basis: the native layer counts, or the proxy when a row has none.
                basis = 'basis: ' + ' and '.join(sorted(entry.get('bases', ()))) if metric.startswith('sidecar') and known else None
                trajectory = 'base and opt are different model runs: their difference here is not the asynchrony' if metric == 'extra_per_call_mb' and known else None
                result.append(dict(group=g, method=m, metric=metric, unit=unit, rows=len(known), value=med(known),
                                   note=basis or trajectory if known else reasons.get((g, m, metric))))
            moved, receipts = entry.get('moved', []), entry.get('receipts', 0)
            missing = None if receipts else 'no checkpoint receipt in the rows'
            result.append(dict(group=g, method=m, metric='rows_with_migration', unit='rows', rows=receipts, value=len(moved) if receipts else None,
                               note=missing or 'W1 has no persistent arm: this says the sidecar worked, not what it saved'))
            result.append(dict(group=g, method=m, metric='migrated_objects', unit='objects', rows=len(moved), value=med(moved),
                               note=missing or (None if moved else 'no row moved an object')))
            calls = entry['calls']
            for metric, v, why in (('wait_median_ms', quantile(entry['waits'], 0.5), 'no measured tool call'),
                                   ('wait_p95_ms', quantile(entry['waits'], 0.95), 'no measured tool call'),
                                   ('checkpoint_blocking_ms', entry['save'] / calls if calls and entry['save'] is not None else None,
                                    entry['save_reason'] or 'no measured tool call'),
                                   ('gate_hold_ms', entry['hold'] / calls if calls else None, 'no measured tool call')):
                result.append(dict(group=g, method=m, metric=metric, unit='ms', rows=calls, value=v / 1e6 if v is not None else None,
                                   note=None if v is not None else why))
    return result


# W4m: the path microbenchmark's cells. The engine's items come from the run's
# record (reporting.w4m_run, attached by load); the per-call ones from the row's calls, steps by the task's table.
W4M_TASK, W4M_UPDATE_TASK = 'w4:w4m-paths', 'w4:w4m-update'
W4M_PATHS, W4M_SIZES = ('data', 'build'), ('4k', '1m')
W4M_UPDATE_SIZES = ('4k', '1m', '32m', '256m')    # the update task's: the tables' two sizes, then two only in the CSV
W4M_ITEMS = (('seq_write', 'data', 'MB/s'), ('write_sync', 'data', 'MB/s'), ('rand_write', 'data', 'MB/s'), ('seq_read', 'data', 'MB/s'),
             ('rand_read', 'data', 'MB/s'), ('fsync', 'data', 'ms'), ('sync', 'data', 'ms'),
             ('create', 'metadata', 'µs'), ('stat', 'metadata', 'µs'), ('unlink', 'metadata', 'µs'),
             ('overwrite', 'history', 'µs'), ('rename_over', 'history', 'µs'), ('rename', 'history', 'µs'), ('unlink_captured', 'history', 'µs'),
             ('save_wait', 'history', 'ms'), ('save_wait_rename', 'history', 'ms'), ('save_wait_unlink', 'history', 'ms'),
             ('save_wait_gate', 'history', 'ms'), ('retained_per_overwrite', 'history', 'KiB'), ('background_save', 'history', 'ms'),
             ('update', 'history', 'µs'), ('save_wait_update', 'history', 'ms'), ('save_wait_gate_update', 'history', 'ms'),
             ('retained_per_update', 'history', 'KiB'), ('background_save_update', 'history', 'ms'))
W4M_UPDATE_ITEMS = ('update', 'save_wait_update', 'save_wait_gate_update', 'retained_per_update', 'background_save_update')
W4M_WAITS = {'save_wait': 'overwrite', 'save_wait_rename': 'rename', 'save_wait_unlink': 'unlink', 'save_wait_update': 'update'}
# The per-call items, each with the op of the calls it is measured on; they need a checkpoint.
W4M_CALL_ITEMS = dict(W4M_WAITS, save_wait_gate='overwrite', retained_per_overwrite='overwrite', background_save='overwrite',
                      save_wait_gate_update='update', retained_per_update='update', background_save_update='update')
W4M_NO_CHECKPOINT = tuple(W4M_CALL_ITEMS)
W4M_ENGINE = tuple(item for item, _, _ in W4M_ITEMS if item not in W4M_NO_CHECKPOINT)    # the engine's own, from the run's record
# A save wait is the wait for the call's own save: on a synchronous configuration the call's call_blocking (its save
# lies in it, or in the request window after it), on Opt the next call's wait at RegenFS's gate for this call's save.
W4M_OPT_WAIT = "Opt's next call's wait at the RegenFS gate for this call's save (before_tool_wait), not this call's call_blocking"
W4M_NOTES = {
    **{('BranchFS', item): "BranchFS copies the whole tree at each save: the checkpoint's whole growth over the files"
       for item in ('retained_per_overwrite', 'retained_per_update')},
    **{('RegenFS-Opt', item): W4M_OPT_WAIT for item in W4M_WAITS},
}
W4M_FIXED = "includes each generation's fixed part (result file, directory blocks, RegenFS generation manifest)"


def w4m_scope(item):
    """(task, sizes) of a W4m item (or its engine_check): the update task's for its items, the paths task's for the rest."""
    return (W4M_UPDATE_TASK, W4M_UPDATE_SIZES) if item.split('.')[-1] in W4M_UPDATE_ITEMS else (W4M_TASK, W4M_SIZES)


def checkpointed_calls(row):
    """The calls a checkpoint was taken after (each checkpoint's tools_ended)."""
    return {align.get('tools_ended') for align in ((row['data'].get('storage') or {}).get('checkpoint_tools') or {}).get('rows') or []}


def w4m_unheld(row):
    """{(path, size): why} of an update run's files that an update found without a checkpoint holding them: no checkpoint
    after the call that last wrote them (call 1, then the update of the same path and size in the previous pass) and
    before the update, since no call between them touches these files. The update's time then does not measure files a
    checkpoint holds, so the run's value of that path and size is left out. Empty for NoCP, which takes no checkpoint, and
    off the update task."""
    if row.get('identity') != W4M_UPDATE_TASK or method(row) == 'NoCP':
        return {}
    ended, last, missing = checkpointed_calls(row), {}, {}
    for step in (w4_meta(row['identity']).get('w4m') or {}).get('steps') or []:
        if step['op'] != 'update':
            continue
        key = (step['path'], step['size'])
        writer = last.get(key, 1)
        if not any(call in ended for call in range(writer, step['step'])):
            missing.setdefault(key, 'no checkpoint between call %d, which wrote the files, and call %d, which updates them' % (writer, step['step']))
        last[key] = step['step']
    return missing


def w4m_verified(row):
    """Whether a W4m run's sidecar cells count: its route check passed (reporting.w4m_routes); None without one."""
    routes = (row.get('w4m') or {}).get('routes')
    return None if routes is None else routes.get('verified') is True


def w4m_complete(row):
    """Whether a W4m run counts in a cell at all: its verifier found every step's record and every step succeeded."""
    return (row.get('w4m') or {}).get('complete') is True


def w4m_calls(row):
    """{(item, path, size): (value or None, pass values, why)} of one run's per-call items, in each item's unit."""
    steps = (w4_meta(row['identity']).get('w4m') or {}).get('steps') or []
    calls, data = tools(row, 0), row['data']
    m, result = method(row), {}
    # More calls than steps: not this task's script, so no call is known to be a step's.
    surplus = '%d tool calls for %d steps' % (len(calls), len(steps)) if len(calls) > len(steps) else None
    calls = [] if surplus else calls
    gates = [g for g in (data.get('tool_metrics') or {}).get('gates') or [] if g.get('kind') == 'before_tool_wait_finished']
    saves = (data.get('tool_metrics') or {}).get('saves') or []
    opened = (row.get('w4m') or {}).get('gate_opens')
    ended = checkpointed_calls(row)

    def mine(record, tool):
        """Whether a gate or save record is the tool call's: by its tool key, or by the native call id both carry (the
        controller service's run id is not the harness run id, so tool_metrics leaves the key empty for these)."""
        return record.get('tool_key') is not None and record.get('tool_key') == tool.get('key') or \
            tool.get('native_call_id') is not None and record.get('call_id') == tool['native_call_id']

    def gate(number):
        """The wait at RegenFS's gate for the save after call NUMBER: Opt's next call waits for it before it starts; a
        synchronous arm's model gate opens after the call (reporting.w4m_gate_opens orders the gates among the calls)."""
        if m == 'RegenFS-Opt':
            following = calls[number] if number < len(calls) else None
            found = [value(g['blocking']) for g in gates if following and mine(g, following)]
            return (found[0], None) if len(found) == 1 and found[0] is not None else (None, 'no gate record of the next call')
        if opened is None:
            return None, 'no model gate order in the run record'
        ns = opened.get(str(number))
        return (ns, None) if ns is not None else (None, 'no model gate opened after the call')

    def per_call(step):
        number, tool = step['step'], calls[step['step'] - 1] if step['step'] <= len(calls) else None
        out = {}
        if tool is None:
            return {item: (None, surplus or 'the run ended before call %d' % number)
                    for item, op in W4M_CALL_ITEMS.items() if op == step['op']}
        ns, why = gate(number) if m.startswith('RegenFS') else (None, None)
        for item, op in W4M_WAITS.items():
            if op == step['op'] and m == 'RegenFS-Opt':
                out[item] = (ns / 1e6 if ns is not None else None, why)
            elif op == step['op']:
                out[item] = (wait(tool) / 1e6, None) if wait(tool) is not None else (None, "the call's wait is unavailable")
        if step['op'] not in ('overwrite', 'update'):
            return out
        suffix = '' if step['op'] == 'overwrite' else '_update'
        out['save_wait_gate' + suffix] = (ns / 1e6 if ns is not None else None, why)
        own = [value(record.get('duration')) for record in saves if mine(record, tool)]
        out['background_save' + suffix] = ((sum(own) / 1e6, None) if own and None not in own else
                                           (None, 'no native save record of the call' if not own else 'a save of the call has no duration'))
        retained = 'retained_per_' + step['op']
        if number not in ended or number - 1 not in ended:
            out[retained] = (None, 'no checkpoint %s the call' % ('after' if number not in ended else 'before'))
        else:
            before, after = cumulative_space(row, [number - 1, number])
            out[retained] = ((after - before) / step['files'] / 1024, None) if None not in (before, after) else \
                (None, 'checkpoint growth unavailable')
        return out
    for step in steps:
        if step['op'] == 'setup':
            continue
        for item, (v, why) in per_call(step).items():
            entry = result.setdefault((item, step['path'], step['size']), [[], []])
            entry[0].append(v)
            if why:
                entry[1].append(why)
    return {key: (med(values), values, '; '.join(dict.fromkeys(whys)) or None) for key, (values, whys) in result.items()}


def w4m_values(row):
    """{(item, path, size): (value or None, pass values, why)} of one W4m run: the engine's items, then its calls'."""
    found = {(i['item'], i['path'], i['size']): (i['value'], i['passes'], None if i['value'] is not None else 'no successful pass')
             for i in (row.get('w4m') or {}).get('items') or []}
    for (path, size), why in w4m_unheld(row).items():
        if ('update', path, size) in found:
            found['update', path, size] = (None, found['update', path, size][1], why)
    return {**found, **w4m_calls(row)}


def w4m(rows):
    """(w4m.csv, w4m_runs.csv): every item, configuration, path and size of the W4m runs. A run's
    value is the median of its passes (data path, per call) or of its pooled samples (per file, reporting.w4m_run); a cell is
    the median over its runs, with their min, max and count and the passes behind it. The sidecar path of RegenFS-Base and
    opt counts only runs whose route check passed (verified_rows). NoCP's history cells that need a checkpoint are not
    applicable, and so is the gate wait off RegenFS. engine_check is each run's build over data value: on a configuration
    without a sidecar the two engines should not differ. A run counts in no cell unless it is complete (w4m_complete); the
    cell says how many were left out, and w4m_runs.csv keeps every run with its completeness and successful steps. Each
    item comes from one task (w4m_scope): the in-place update's from the update task's runs, over its four sizes, the
    rest from the paths task's; a task without runs has no cells."""
    runs = [row for row in rows if row.get('identity') in (W4M_TASK, W4M_UPDATE_TASK) and ran(row)]
    if not runs:
        return [], []
    present = {row['identity'] for row in runs}
    values = [(row, w4m_values(row)) for row in runs]
    units = {item: (section, unit) for item, section, unit in W4M_ITEMS}
    per_run, cells = [], []
    for row, found in values:
        m, verified, record = method(row), w4m_verified(row), row.get('w4m') or {}
        for (item, path, size), (v, passes, why) in sorted(found.items(), key=repr):
            per_run.append(dict(item=item, section=units[item][0], method=m, path=path, size=size, unit=units[item][1], value=v,
                                passes=sum(p is not None for p in passes or []), pass_values=' '.join('' if p is None else '%.6g' % p for p in passes or []),
                                verified=verified, complete=record.get('complete'), steps=record.get('steps'), note=why, repeat=row.get('repeat'),
                                entry=(row.get('run') or {}).get('entry'), campaign=row.get('evaluation_campaign_id'), index=row.get('index'),
                                host=(row.get('run') or {}).get('host'), output=row.get('output')))
    values = [(row, found) for row, found in values if w4m_complete(row)]

    def cell(item, m, path, size, observed, fixed=None, task=W4M_TASK):
        known = [(v, passes) for v, passes, _ in observed if v is not None]
        whys = [why for v, _, why in observed if v is None and why]
        mine = [row for row in runs if method(row) == m and row['identity'] == task]
        left = [str((row.get('w4m') or {}).get('steps', 0)) for row in mine if not w4m_complete(row)]
        verified = sum(w4m_verified(row) is True and w4m_complete(row) for row in mine) if m.startswith('RegenFS') else None
        if m == 'NoCP' and item in W4M_NO_CHECKPOINT:
            note = 'not applicable: NoCP takes no checkpoint'
        elif item in ('save_wait_gate', 'save_wait_gate_update') and not m.startswith('RegenFS'):
            note = 'not applicable: an RegenFS gate record'
        elif item in ('background_save', 'background_save_update') and not m.startswith('RegenFS'):
            note = 'not applicable: no asynchronous save of its own'
        elif not mine:
            note = 'no W4m run of this configuration'
        elif len(left) == len(mine):
            note = 'no complete W4m run'
        elif not known:
            note = '; '.join(dict.fromkeys(whys)) or 'no run measured it'
        else:
            note = None
        incomplete = '%d incomplete run%s left out (successful steps: %s)' % (len(left), 's' * (len(left) > 1), ', '.join(left)) if left else None
        notes = [n for n in (note, incomplete, fixed, W4M_NOTES.get((m, item))) if n]
        return dict(item=item, section=units.get(item, ('calibration',))[0], method=m, path=path, size=size,
                    unit=units.get(item, (None, 'ratio'))[1], value=med([v for v, _ in known]) if not note else None,
                    rows=len(known) if not note else 0, row_min=min(v for v, _ in known) if known and not note else None,
                    row_max=max(v for v, _ in known) if known and not note else None,
                    passes=sum(sum(p is not None for p in passes or []) for _, passes in known) if not note else 0,
                    verified_rows=verified, note='; '.join(notes) or None)
    for item, _, _ in W4M_ITEMS:
        task, sizes = w4m_scope(item)
        if task not in present:
            continue
        for m in METHODS.values():
            for path in W4M_PATHS:
                sidecar = m in AGENTSFS and path == 'build'
                for size in sizes:
                    observed = [found.get((item, path, size), (None, [], 'no value in the run')) if not sidecar or w4m_verified(row)
                                else (None, [], 'route check failed: %s' % ((row['w4m'].get('routes') or {}).get('reason') if row.get('w4m') else 'no W4m record'))
                                for row, found in values if method(row) == m and row['identity'] == task]
                    fixed = W4M_FIXED if sidecar and item in ('retained_per_overwrite', 'retained_per_update') else None
                    cells.append(cell(item, m, path, size, observed, fixed, task))
    for item in W4M_ENGINE:
        task, sizes = w4m_scope(item)
        if task not in present:
            continue
        for m in METHODS.values():
            for size in sizes:
                observed = []
                for row, found in values:
                    if method(row) != m or row['identity'] != task:
                        continue
                    data, build = (found.get((item, path, size), (None,))[0] for path in W4M_PATHS)
                    usable = m not in AGENTSFS or w4m_verified(row)
                    observed.append((build / data, [1], None) if usable and build is not None and data else
                                    (None, [], 'route check failed' if not usable else 'a path without its value'))
                cells.append(cell('engine_check.' + item, m, 'build/data', size, observed,
                                  'sidecar path over persistent path, not a calibration' if m in AGENTSFS else None, task))
    return cells, per_run


VERDICTS = ('exact', 'exact_except_sidecar', 'differs')


def table5(rows, include_pilot=False, left_out=()):
    """Task outcome and rollback per method. W1
    completion per task group with the cluster bootstrap over tasks and the
    NoCP -5 point line; W2 completion after one restore against W1 on the same
    tasks with the -10 point line; the oracle verdicts of every W2 restore (all
    three task groups) and every scripted rollback; the tools after a W2 restore and the redo cost ratio (tools after
    the restore over the tools it rolled back, rollback_tool_calls = K - j'),
    with RegenFS's ratio less its rebuild steps beside it. A row restored and
    not continued (the budget ended it before its first original-task tool
    after the restore) has no redo to measure: it is left out
    of the redo statistics and counted apart (redo_not_continued); its
    restore's verdict and its completion count as any restored row's.
    left_out: the (run, replacement or None) pairs of the runs that ended in an
    infrastructure error (select_reruns), counted per method and cohort."""
    w1 = [r for r in rows if group(r, include_pilot)]
    w2 = [r for r in rows if w2_group(r) == 'compilation']
    by_group = {g: {e['method']: e for e in completion([r for r in w1 if group(r, include_pilot) == g])}
                for g in W1_GROUPS}
    recovery_tasks = {r['identity'] for r in w2}
    same = {e['method']: e for e in completion([r for r in w1 if r['identity'] in recovery_tasks])}
    after_one = {e['method']: e for e in completion([r for r in w2 if restored(r)])}
    verdicts, failed, skipped, redo_rows, not_continued = {}, {}, {}, {}, {}
    for row in rows:
        # The file check covers every restore: each W2 task group and the scripted rollbacks. Completion
        # after the restore and the redo cost stay on the compilation tasks, which W1 pairs with in this table.
        if (w2_group(row) is None and family(row) != 'rollback') or not ran(row):
            continue
        m = method(row)
        failed[m] = failed.get(m, 0) + (row.get('acceptance') == 'native_restore_failed')
        for restore in (row['data'].get('recovery') or {}).get('restores') or []:
            verdict = restore.get('filesystem_equivalence') if isinstance(restore, dict) else None
            name = verdict if verdict in VERDICTS else 'other:%s' % verdict
            verdicts.setdefault(m, {})[name] = verdicts.get(m, {}).get(name, 0) + 1
        if w2_group(row) == 'compilation':
            status = (row['data'].get('recovery') or {}).get('status')
            skipped[m] = skipped.get(m, 0) + (status == 'not_triggered')
            not_continued[m] = not_continued.get(m, 0) + (status == 'restored_not_continued')
            if restored(row) and redo(row) and not upstream_degraded(row) and status != 'restored_not_continued':
                redo_rows.setdefault(m, []).append(redo(row))
    result = []
    for m in MAIN:
        line, notes = dict(method=m), []
        for g, entries in by_group.items():
            entry, reference = entries.get(m), entries.get('NoCP')
            delta = round((entry['rate'] - reference['rate']) * 100, 9) if entry and reference else None
            column = OLD_GROUP_NAMES[g]    # the columns keep their names (short_rate, ...)
            line.update({column + '_rate': (entry or {}).get('rate'), column + '_ci_low': (entry or {}).get('ci_low'),
                         column + '_ci_high': (entry or {}).get('ci_high'), column + '_tasks': (entry or {}).get('tasks', 0),
                         column + '_delta_pp': delta if m != 'NoCP' else None,
                         column + '_within_5pp': None if delta is None or m == 'NoCP' else delta >= -5})
            if entry is None:
                notes.append('%s: no scored W1 row' % g)
            elif reference is None and m != 'NoCP':
                notes.append('%s: no scored NoCP row to compare with' % g)
        entry, reference = after_one.get(m), same.get(m)
        delta = round((entry['rate'] - reference['rate']) * 100, 9) if entry and reference else None
        line.update(w2_rate=(entry or {}).get('rate'), w2_ci_low=(entry or {}).get('ci_low'), w2_ci_high=(entry or {}).get('ci_high'),
                    w2_rows=(entry or {}).get('rows', 0), w2_not_triggered=skipped.get(m, 0) if m != 'NoCP' else None,
                    w1_same_rate=(reference or {}).get('rate'), w1_same_ci_low=(reference or {}).get('ci_low'),
                    w1_same_ci_high=(reference or {}).get('ci_high'), w2_delta_pp=delta,
                    w2_within_10pp=None if delta is None else delta >= -10)
        if m == 'NoCP':
            notes.append('W2: not applicable (NoCP takes no checkpoint)')
        elif entry is None:
            notes.append('W2: no scored restored row')
        counts = verdicts.get(m, {})
        line.update({name: counts.get(name, 0) for name in VERDICTS},
                    other=sum(n for name, n in counts.items() if name not in VERDICTS),
                    restore_failed=failed.get(m, 0))
        others = ['%s %d' % (name[len('other:'):], n) for name, n in sorted(counts.items()) if name not in VERDICTS]
        if others:
            notes.append('other verdicts: ' + ', '.join(others))
        redo_values = redo_rows.get(m, [])
        ratios = [after / lost for after, lost, _, _, _ in redo_values]
        light = [(after - steps) / lost for after, lost, steps, _, _ in redo_values if steps is not None]
        lighter = [(after - steps) / lost for after, lost, _, steps, _ in redo_values if steps is not None]
        line.update(after_tools_median=quantile([after for after, _, _, _, _ in redo_values], 0.5),
                    redo_ratio_median=quantile(ratios, 0.5), redo_rows=len(ratios),
                    redo_ratio_without_rebuild_median=quantile(light, 0.5) if m.startswith('RegenFS') else None,
                    redo_without_rebuild_missing=len(redo_values) - len(light) if m.startswith('RegenFS') else None,
                    # Less the upper bound of the rebuild steps (rebuild_window): every build and mixed call in the latest window.
                    redo_ratio_without_rebuild_upper_median=quantile(lighter, 0.5) if m.startswith('RegenFS') else None)
        line['redo_not_continued'] = not_continued.get(m, 0) if m != 'NoCP' else None
        if m != 'NoCP' and not redo_values:
            notes.append('redo: no restored W2 row with K and j\'')
        if not_continued.get(m):
            notes.append('redo: %d restored W2 row(s) not continued (the budget ended the row before its first tool '
                         'after the restore) left out' % not_continued[m])
        infra = {}
        for old, new in left_out:
            if method(old) == m:
                counts = infra.setdefault(old.get('evaluation_campaign_id'), [0, 0])
                counts[0] += 1
                counts[1] += new is None
        line['infrastructure_error_left_out'] = sum(n for n, _ in infra.values())
        if infra:
            notes.append('infrastructure_error runs left out: ' + ', '.join(
                '%s %d (%d with no other run)' % (campaign, n, alone) for campaign, (n, alone) in sorted(infra.items(), key=repr)))
        line['note'] = '; '.join(notes) or None
        result.append(line)
    return result


def tally(items):
    return ' '.join('%s:%d' % item for item in sorted(collections.Counter(items).items()))


def outcomes(rows):
    """Per method: the rows a completion rate counts and those it cannot. A row
    that met a degraded upstream, or has no pass or fail (the budget or the disk
    ended it, or a score with no threshold), is counted apart, never as a failure."""
    table = {}
    for row in rows:
        entry = table.setdefault(method(row), dict(rows=0, success=0, failed=0, unknown=0, upstream_degraded=0, tasks=set(), why=[]))
        entry['rows'] += 1
        entry['tasks'].add(row['identity'])
        if upstream_degraded(row):
            entry['upstream_degraded'] += 1
        elif row.get('task_success') in (True, False):
            entry['success' if row['task_success'] else 'failed'] += 1
        else:
            entry['unknown'] += 1
            entry['why'].append(row.get('acceptance') or 'no acceptance')
    return table


# task_success is the report's field: a run the disk ended is a failure and one the
# budget ended is unknown, though neither finished. The rates keep it; this says so.
LONG_RATE_NOTE = 'a run the disk ended counts as failed and one the budget ended counts as unknown, though neither finished; greenfield rates are not compared across methods; see table5_long and delta_same_tasks_pp.'


def same_task_delta(after_rows, before_rows):
    """One completion rate against a baseline's, in percentage points, over the
    tasks with a known outcome on both sides, with the cluster bootstrap over those
    tasks: W2 against W1, where table5's w1_same_rate also holds tasks that
    never restored, or a method against NoCP."""
    def known(rows):
        table = {}
        for row in rows:
            if row.get('task_success') in (True, False) and not upstream_degraded(row):
                table.setdefault(row['identity'], []).append(1.0 if row['task_success'] else 0.0)
        return table
    after, before = known(after_rows), known(before_rows)
    pairs = [(after[task], before[task]) for task in sorted(after) if task in before]
    center, low, high = bootstrap(pairs, lambda sample: (rate([a for a, _ in sample]) - rate([b for _, b in sample])) * 100)
    return dict(tasks_compared=len(pairs), baseline_rate_same_tasks=rate([b for _, b in pairs]) if pairs else None, delta_same_tasks_pp=center,
                delta_ci_low=low, delta_ci_high=high, within_10pp_ci=None if low is None else low >= -10)


def table5_blocks(rows, lines, include_pilot=False):
    """Table 5 split into what it mixes: task completion, the restore's
    correctness and the cost of going on after it. The rates, intervals, verdicts
    and redo ratios are table5's own lines; each block adds what they rest on:
    success, failure and unknown counts, tasks and rows that actually restored.
    NoCP takes no checkpoint: the last two blocks mark it not applicable.

    The -10 point line: within_10pp is the plan's judgement on the point estimate
    against W1 on all the recovery tasks; within_10pp_ci asks the interval of the
    difference on the tasks that restored. The last row of table5_recovery pools the
    six methods; the per-method intervals retain their actual task coverage."""
    lines = {line['method']: line for line in lines}
    done = [row for row in rows if ran(row)]
    w2 = [row for row in done if w2_group(row) == 'compilation']
    empty = dict(rows=0, success=0, failed=0, unknown=0, upstream_degraded=0, tasks=(), why=())
    completed, correct, going_on = [], [], []
    no_restore = [row for row in done if group(row, include_pilot)]
    for g in W1_GROUPS:
        counts = outcomes([row for row in done if group(row, include_pilot) == g])
        column = OLD_GROUP_NAMES[g]    # the group's columns in table5 (short_rate, ...)
        for m in MAIN:
            line, c = lines[m], counts.get(m, empty)
            own = [row for row in done if group(row, include_pilot) == g and method(row) == m]
            nocp = [row for row in done if group(row, include_pilot) == g and method(row) == 'NoCP']
            same = same_task_delta(own, nocp) if m != 'NoCP' else {}
            differ = bool(same) and same['tasks_compared'] not in (0, line[column + '_tasks']) or (m != 'NoCP' and line[column + '_tasks'] != lines['NoCP'][column + '_tasks'])
            completed.append(dict(group=g, method=m, rows=c['rows'], success=c['success'], failed=c['failed'], unknown=c['unknown'],
                                  unknown_outcomes=tally(c['why']), upstream_degraded=c['upstream_degraded'], tasks=line[column + '_tasks'],
                                  tasks_with_rows=len(c['tasks']), rate=line[column + '_rate'], ci_low=line[column + '_ci_low'], ci_high=line[column + '_ci_high'],
                                  delta_pp=line[column + '_delta_pp'], within_5pp=line[column + '_within_5pp'],
                                  tasks_compared=same.get('tasks_compared'), baseline_rate_same_tasks=same.get('baseline_rate_same_tasks'),
                                  delta_same_tasks_pp=same.get('delta_same_tasks_pp'),
                                  note='; '.join(n for n in (LONG_RATE_NOTE if g == 'greenfield' else None,
                                                             'the rates hold different tasks than NoCP: read delta_same_tasks_pp' if differ else None) if n) or None))
    for m in MAIN:
        line, own = lines[m], [row for row in w2 if method(row) == m]
        if m == 'NoCP':
            na = 'not applicable: NoCP takes no checkpoint'
            correct.append(dict(method=m, applicable=False, note=na))
            going_on.append(dict(method=m, applicable=False, note=na))
            continue
        statuses = collections.Counter((row['data'].get('recovery') or {}).get('status') for row in own)
        back = [row for row in own if restored(row)]
        c = outcomes(back).get(m, empty)
        known = {row['identity'] for row in back if row.get('task_success') in (True, False) and not upstream_degraded(row)}
        verdicts = {name: line[name] for name in VERDICTS}
        delta = same_task_delta(back, [row for row in no_restore if method(row) == m])
        # RegenFS's restores that left its sidecar outputs out (sidecar_absent), and how those rows ended: the rows where
        # the sidecar could cost the task something. Other methods have no sidecar: not applicable.
        absent = [(row, sidecar_absent(row['data'].get('recovery') or {})[0]) for row in back]
        dropped = outcomes([row for row, gone in absent if gone]).get(m, empty)
        sidecar = (dict(sidecar_dropped_rows=dropped['rows'], sidecar_dropped_success=dropped['success'],
                        sidecar_dropped_failed=dropped['failed'], sidecar_dropped_unknown=dropped['unknown'] + dropped['upstream_degraded'],
                        sidecar_untold=sum(gone is None for _, gone in absent))
                   if m.startswith('RegenFS') else dict.fromkeys(('sidecar_dropped_rows', 'sidecar_dropped_success', 'sidecar_dropped_failed',
                                                                   'sidecar_dropped_unknown', 'sidecar_untold')))
        correct.append(dict(method=m, applicable=True, w2_rows=len(own), restored_rows=len(back), not_triggered=statuses['not_triggered'],
                            not_triggered_tasks=tally(row['identity'] for row in own if not restored(row)),
                            restored_not_continued=statuses['restored_not_continued'], other_status=tally(
                                str(status) for status, n in statuses.items() for _ in range(n)
                                if status not in ('restored_and_continued', 'restored_not_continued', 'not_triggered')),
                            success=c['success'], failed=c['failed'], unknown=c['unknown'], unknown_outcomes=tally(c['why']),
                            upstream_degraded=c['upstream_degraded'], tasks=len(known), rate=line['w2_rate'], ci_low=line['w2_ci_low'],
                            ci_high=line['w2_ci_high'], w1_same_rate=line['w1_same_rate'], w1_same_ci_low=line['w1_same_ci_low'],
                            w1_same_ci_high=line['w1_same_ci_high'], delta_pp=line['w2_delta_pp'], within_10pp=line['w2_within_10pp'], **delta,
                            restores=sum(verdicts.values()) + line['other'], **verdicts, other=line['other'], restore_failed=line['restore_failed'],
                            **sidecar))
        measured = [(row, redo(row)) for row in back if redo(row) and not upstream_degraded(row)
                    and (row['data'].get('recovery') or {}).get('status') != 'restored_not_continued']
        going_on.append(dict(method=m, applicable=True, redo_rows=line['redo_rows'], tools_to_row_end_median=line['after_tools_median'],
                             lost_tools_median=quantile([value[1] for _, value in measured], 0.5), redo_ratio_median=line['redo_ratio_median'],
                             redo_ratio_without_rebuild_median=line['redo_ratio_without_rebuild_median'],
                             redo_ratio_without_rebuild_upper_median=line['redo_ratio_without_rebuild_upper_median'],
                             redo_without_rebuild_missing=line['redo_without_rebuild_missing'], restored_not_continued=line['redo_not_continued'],
                             not_triggered=line['w2_not_triggered'], row_ends=tally(row.get('acceptance') or 'no acceptance' for row, _ in measured)))
    every = [row for row in w2 if restored(row) and method(row) in MAIN[1:]]
    pool = outcomes([dict(row, system='pooled', arm=None) for row in every]).get('pooled', empty)
    correct.append(dict(method='all six methods', applicable=True, w2_rows=sum(method(row) in MAIN[1:] for row in w2), restored_rows=len(every),
                        success=pool['success'], failed=pool['failed'], unknown=pool['unknown'], upstream_degraded=pool['upstream_degraded'],
                        **same_task_delta(every, [row for row in no_restore if method(row) in MAIN[1:]])))
    return dict(table5_completion=completed, table5_recovery=correct, table5_resume=going_on)


def table5_long(everything, rows, include_pilot=False):
    """Each greenfield task, run by run: how the run ended and its raw score as
    the scorer gave it, with no threshold of our own: Lua's score is continuous and
    has no pass or fail, and a run the disk or the budget ended may have no score.
    counted says whether the tables use the run (select_reruns). A configuration
    with no run gets a row saying so, and comparable says whether every method has a
    pass or fail on the task, the only case where their completion rates share a task."""
    counted = {id(row) for row in rows}
    runs = [row for row in everything if group(row, include_pilot) == 'greenfield' and (ran(row) or infrastructure_error(row))]
    result = []
    for task in sorted({row['identity'] for row in runs}):
        own = [row for row in runs if row['identity'] == task]
        known = {method(row) for row in own if id(row) in counted and row.get('task_success') in (True, False)}
        for m in MAIN:
            lines = [row for row in own if method(row) == m]
            for row in sorted(lines, key=lambda r: (r.get('repeat') or 0, id(r) not in counted)):
                result.append(dict(task=task, method=m, repeat=row.get('repeat'), cohort=row.get('evaluation_campaign_id'), row=row.get('index'),
                                   counted=id(row) in counted, acceptance=row.get('acceptance'), score_status=row.get('score_status'),
                                   raw_score=row.get('score_raw_reward'), task_success=row.get('task_success'),
                                   comparable=known >= set(MAIN), note=None))
            if not lines:
                result.append(dict(task=task, method=m, comparable=known >= set(MAIN), counted=False, note='no run of this configuration'))
    return result


# What Table 5's columns mean. Each entry names its table and column,
# and a test keeps them real. "To the row's end": a row ends at its goal, its budget
# or its disk; row_ends says which, so no count here is a count to success.
TABLE5_LEGEND = (
    ('table5_completion', 'rate', "The mean over tasks of each task's mean over its rows, over the rows with a pass or fail and no degraded upstream."),
    ('table5_completion', 'ci_low', 'The 95% percentile interval of a cluster bootstrap that resamples tasks, not rows (2000 draws, fixed seed). With at most 11 tasks in a group it is wide.'),
    ('table5_completion', 'delta_pp', "Percentage points: this rate minus NoCP's, each over its own tasks. Not a percent change."),
    ('table5_completion', 'within_5pp', 'The frozen line: delta_pp is at least -5, on the point estimate alone.'),
    ('table5_completion', 'delta_same_tasks_pp', 'The same difference over the tasks where both this method and NoCP have a pass or fail. It differs from delta_pp when a method has a result on fewer tasks.'),
    ('table5_completion', 'baseline_rate_same_tasks', "NoCP's rate over those same tasks."),
    ('table5_completion', 'unknown', 'Rows with no pass or fail, whatever ended them: not counted as failures, and not in rate.'),
    ('table5_recovery', 'rate', 'As above, over the W2 rows that actually restored. A row that never reached its restore point is not_triggered and is not in it.'),
    ('table5_recovery', 'w1_same_rate', "W1's rate for this method on all the compilation tasks, including tasks that never restored for it."),
    ('table5_recovery', 'delta_pp', "This rate minus w1_same_rate, in percentage points."),
    ('table5_recovery', 'within_10pp', 'The frozen line: delta_pp is at least -10, on the point estimate alone.'),
    ('table5_recovery', 'delta_same_tasks_pp', 'W2 minus W1 over the tasks with a result on both sides, the tasks this method actually restored.'),
    ('table5_recovery', 'baseline_rate_same_tasks', "W1's rate over those same tasks."),
    ('table5_recovery', 'within_10pp_ci', 'Whether the interval of delta_same_tasks_pp stays above -10. Not the frozen line: it says whether the data can tell.'),
    ('table5_recovery', 'exact', 'After the restore the whole compared tree equals the one recorded at the target tool count.'),
    ('table5_recovery', 'restores', 'The restores checked file by file against their target: every W2 task group (compilation, maintenance, interpreted) and the scripted rollbacks, so exact, exact_except_sidecar, differs, other and restore_failed count them all; the rows, outcomes and rates are the W2 compilation runs.'),
    ('table5_recovery', 'exact_except_sidecar', 'The only difference is paths that the target generation routed to the RegenFS sidecar and that are absent by design: outputs the task must build again. Anything else missing, extra or changed makes it differs.'),
    ('table5_recovery', 'differs', 'The restored tree differs from the recorded one in some other way.'),
    ('table5_recovery', 'sidecar_dropped_rows', "RegenFS's restored W2 rows whose restore left sidecar outputs out (the oracle found sidecar paths absent): the rows that had to build them again. Empty for a method without a sidecar."),
    ('table5_recovery', 'sidecar_dropped_success', 'Of those rows, the ones that passed; _failed and _unknown as in outcomes (unknown includes a degraded upstream).'),
    ('table5_recovery', 'sidecar_untold', "Restored rows whose report cannot tell whether sidecar outputs were left out (a 'differs' verdict without a count)."),
    ('table5_rebuild', 'first_build_s', 'The T_exec of the first build-type call after a scripted rollback of the W4a project: the median over its rows, min and max beside it (first_build_n says how many). An in-command time: no harness interval to deduct.'),
    ('table5_rebuild', 'passed', 'Rows that passed: the rollback script builds and runs the tests after the restore, so a pass says the rebuilt tree works.'),
    ('table5_rebuild', 'exact_except_sidecar', 'Restores whose only difference from the checkpoint is RegenFS sidecar outputs left out by design; differs is any other mismatch.'),
    ('table5_recovery_groups', 'group', "table5_recovery per W1 task group of the W2 runs (w2_group: the batch w2-short, w2-medium or w2-control); the other columns as in table5_recovery, against the method's W1 runs of the group's W2 tasks."),
    ('table5_recovery_groups', 'w1_source', "Where the W1 side comes from: 'selection' (this selection's W1 runs), 'reference' (results/tables/w1_task_outcomes.csv, the published W1 runs, possibly of another source version than the W2 runs), or both."),
    ('w1_task_outcomes', 'rows', 'Per W1 group, task and method: the runs, and how they ended (success, failed, unknown; upstream_degraded apart), as outcomes counts them.'),
    ('table5_resume', 'tools_to_row_end_median', "Task tools after the restore, to the row's end. Not to success: row_ends says how the rows ended."),
    ('table5_resume', 'lost_tools_median', 'Task tools the restore rolled back, the stop count minus the target, per row: the denominator of the redo ratio.'),
    ('table5_resume', 'redo_ratio_median', "The median over rows of each row's tools to its end over its own lost tools. A row that ended on its budget counts with the tools it had reached."),
    ('table5_resume', 'redo_ratio_without_rebuild_median', "The same less RegenFS's rebuild steps, at their lower bound; the _upper_ column takes their upper bound."),
    ('table5_resume', 'row_ends', 'How the rows behind the redo ratio ended.'),
    ('table5_long', 'raw_score', "The scorer's own score, or empty when it gave none. No threshold is applied to it."),
    ('table5_long', 'comparable', 'Every method has a pass or fail on the task, so their completion rates can share it.'))


# The first build after a scripted W4a rollback (E3A) for every method that restores, beside RegenFS's configurations
#  RegenFS leaves its sidecar outputs out of a checkpoint, so its first build after a rollback rebuilds
# them, where a method that restores the build outputs builds incrementally. Observe is RegenFS without the sidecar.
REBUILD_METHODS = ('BranchFS', 'DeltaFS-core', 'ContextFS', 'CRAB', 'RegenFS persistent', 'RegenFS observe', 'RegenFS-Base', 'RegenFS-Opt')


def table5_rebuild(rows):
    """Per W4a project (Poco included) and method, its E3A rollback rows: the first build-type call's T_exec after the
    restore (rollback_values: an in-command time, nothing to deduct), how the row ended (the script builds and tests after
    the restore; Poco's builds its testsuite runners without running them) and the restore's oracle verdicts."""
    cells = {}
    for row in rows:
        project, m = timing_project(row), method(row)
        if family(row) == 'rollback' and project and m in REBUILD_METHODS and ran(row):
            cells.setdefault((project, m), []).append(row)
    empty = dict(rows=0, success=0, failed=0, unknown=0, upstream_degraded=0)
    result = []
    for project in sorted({p for p, _ in cells}):
        for m in REBUILD_METHODS:
            own = cells.get((project, m), [])
            builds = [rollback_values(row)['rebuild_seconds'] for row in own]
            values = [v for v, _ in builds if v is not None]
            verdicts = collections.Counter(restore.get('filesystem_equivalence') for row in own
                                           for restore in (row['data'].get('recovery') or {}).get('restores') or [] if isinstance(restore, dict))
            c = outcomes(own).get(m, empty)
            notes = (['no scripted rollback row'] if not own else
                     ['one restore: a single observation, not a median of repeats'] if len(values) == 1 else [])
            notes += sorted({reason for v, reason in builds if v is None and reason})
            others = ['%s %d' % (name, n) for name, n in sorted(verdicts.items(), key=repr) if name not in VERDICTS]
            if others:
                notes.append('other verdicts: ' + ', '.join(others))
            result.append(dict(project=project, method=m, rows=len(own), first_build_s=quantile(values, 0.5), first_build_n=len(values),
                               first_build_min=min(values, default=None), first_build_max=max(values, default=None),
                               passed=c['success'], failed=c['failed'], unknown=c['unknown'] + c['upstream_degraded'],
                               **{name: verdicts.get(name, 0) for name in VERDICTS}, note='; '.join(notes) or None))
    return result


W1_OUTCOME_COLUMNS = ('rows', 'success', 'failed', 'unknown', 'upstream_degraded')
# The published W1 runs' per-task outcomes: the W1 side of the
# W2 pairs for tasks whose W1 runs are not in the selection.
W1_REFERENCE = ROOT / 'results/tables/w1_task_outcomes.csv'


def w1_task_outcomes(rows, include_pilot=False):
    """Per W1 group, task and method, how its W1 runs ended (outcomes): the W1 side of each W2 pair of
    table5_recovery_groups, in W1_GROUPS, task and MAIN order."""
    cells = {}
    for row in rows:
        g = group(row, include_pilot)
        if g and ran(row):
            cells.setdefault((g, row['identity'], method(row)), []).append(row)
    order = {g: i for i, g in enumerate(W1_GROUPS)}
    rank = {m: i for i, m in enumerate(MAIN)}
    result = []
    for (g, task, m), own in sorted(cells.items(), key=lambda kv: (order[kv[0][0]], kv[0][1], rank.get(kv[0][2], len(MAIN)), kv[0][2])):
        c = outcomes(own)[m]
        result.append(dict(group=g, task=task, method=m, **{key: c[key] for key in W1_OUTCOME_COLUMNS}))
    return result


def table5_recovery_groups(rows, w1_tasks, reference=()):
    """table5_recovery per W2 task group, with its column names: the W2 rows of the group
    against the method's W1 runs of the same tasks. A group's W1 side is its tasks' per-method outcomes (w1_task_outcomes)
    from the selection's own W1 runs, and for a task the selection has no W1 run of, from the reference (results/tables/
    w1_task_outcomes.csv: the published W1 runs, which may come from another source version than the W2 runs; w1_source
    says which). Rates, the same-task difference and its task bootstrap are table5's (completion, same_task_delta), the
    outcomes and sidecar counts table5_recovery's. Only groups with W2 rows have lines. A reference written before
     names its groups by their old names (OLD_GROUP_NAMES), read as the current ones."""
    done = [row for row in rows if ran(row) and w2_group(row)]
    current = {old: new for new, old in OLD_GROUP_NAMES.items()}
    reference = [dict(line, group=current.get(line['group'], line['group'])) for line in reference]
    own_tasks = {(line['group'], line['task']) for line in w1_tasks}
    lines = list(w1_tasks) + [line for line in reference if (line['group'], line['task']) not in own_tasks]
    source = {(line['group'], line['task']): 'selection' if (line['group'], line['task']) in own_tasks else 'reference' for line in lines}

    def w1_rows(g, m, tasks):
        """A known outcome per W1 run of the method on the group's W2 tasks, as rows completion and same_task_delta read."""
        found = []
        for line in lines:
            if line['group'] == g and line['method'] == m and line['task'] in tasks:
                found += [dict(identity=line['task'], system='w1', task_success=True)] * int(line['success'] or 0)
                found += [dict(identity=line['task'], system='w1', task_success=False)] * int(line['failed'] or 0)
        return found
    empty = dict(rows=0, success=0, failed=0, unknown=0, upstream_degraded=0, tasks=(), why=())
    result = []
    for g in W1_GROUPS:
        mine = [row for row in done if w2_group(row) == g]
        if not mine:
            continue
        tasks = {row['identity'] for row in mine}
        sources = sorted({source.get((g, task), 'none') for task in tasks})
        for m in MAIN:
            if m == 'NoCP':
                result.append(dict(method=m, group=g, applicable=False, note='not applicable: NoCP takes no checkpoint'))
                continue
            own = [row for row in mine if method(row) == m]
            statuses = collections.Counter((row['data'].get('recovery') or {}).get('status') for row in own)
            back = [row for row in own if restored(row)]
            c = outcomes(back).get(m, empty)
            known = {row['identity'] for row in back if row.get('task_success') in (True, False) and not upstream_degraded(row)}
            before = w1_rows(g, m, tasks)
            after = (completion(back) or [{}])[0]
            reference_rate = (completion(before) or [{}])[0]
            delta = round((after['rate'] - reference_rate['rate']) * 100, 9) if after.get('rate') is not None and reference_rate.get('rate') is not None else None
            verdicts = collections.Counter(restore.get('filesystem_equivalence') for row in own if ran(row)
                                           for restore in (row['data'].get('recovery') or {}).get('restores') or [] if isinstance(restore, dict))
            absent = [(row, sidecar_absent(row['data'].get('recovery') or {})[0]) for row in back]
            dropped = outcomes([row for row, gone in absent if gone]).get(m, empty)
            sidecar = (dict(sidecar_dropped_rows=dropped['rows'], sidecar_dropped_success=dropped['success'],
                            sidecar_dropped_failed=dropped['failed'], sidecar_dropped_unknown=dropped['unknown'] + dropped['upstream_degraded'],
                            sidecar_untold=sum(gone is None for _, gone in absent))
                       if m.startswith('RegenFS') else dict.fromkeys(('sidecar_dropped_rows', 'sidecar_dropped_success', 'sidecar_dropped_failed',
                                                                       'sidecar_dropped_unknown', 'sidecar_untold')))
            notes = [] if before else ['no W1 run of the same tasks: no pair']
            result.append(dict(method=m, group=g, applicable=True, note='; '.join(notes) or None, w2_rows=len(own), restored_rows=len(back),
                               not_triggered=statuses['not_triggered'], not_triggered_tasks=tally(row['identity'] for row in own if not restored(row)),
                               restored_not_continued=statuses['restored_not_continued'], other_status=tally(
                                   str(status) for status, n in statuses.items() for _ in range(n)
                                   if status not in ('restored_and_continued', 'restored_not_continued', 'not_triggered')),
                               success=c['success'], failed=c['failed'], unknown=c['unknown'], unknown_outcomes=tally(c['why']),
                               upstream_degraded=c['upstream_degraded'], tasks=len(known), rate=after.get('rate'), ci_low=after.get('ci_low'),
                               ci_high=after.get('ci_high'), w1_same_rate=reference_rate.get('rate'), w1_same_ci_low=reference_rate.get('ci_low'),
                               w1_same_ci_high=reference_rate.get('ci_high'), delta_pp=delta, within_10pp=None if delta is None else delta >= -10,
                               **same_task_delta(back, before), restores=sum(verdicts.values()), **{name: verdicts.get(name, 0) for name in VERDICTS},
                               other=sum(n for name, n in verdicts.items() if name not in VERDICTS),
                               restore_failed=sum(row.get('acceptance') == 'native_restore_failed' for row in own), **sidecar,
                               w1_source='+'.join(sources)))
    return result


def table5_legend():
    return [dict(table=table, column=column, meaning=meaning) for table, column, meaning in TABLE5_LEGEND]


# ---- output --------------------------------------------------------------

def load(paths):
    """(rows, w4b) of report files; a W4m run's record (reporting.w4m_run) rides on its row as row['w4m']."""
    rows, w4b = [], []
    for path in paths:
        report = json.loads(Path(path).read_text())
        runs = {run.get('output'): run for run in (report.get('w4') or {}).get('w4m') or []}
        for trial in report.get('trials') or []:
            if trial.get('output') in runs:
                trial['w4m'] = runs[trial['output']]
        rows += report.get('trials') or []
        cohort = source(next(iter(report.get('trials') or []), {}))
        w4b += [dict(r, source=cohort) for r in (report.get('w4') or {}).get('w4b') or []]
    return rows, w4b


def write(out, name, table):
    out.mkdir(parents=True, exist_ok=True)
    fields = []
    for row in table:
        fields += [key for key in row if key not in fields]
    with (out / (name + '.csv')).open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator='\n')
        writer.writeheader()
        writer.writerows(table)


def tables(rows, w4b, include_pilot=False, framework_adjusted=False, w1_reference=()):
    if framework_adjusted:
        from figure_adjustments import adjust_row, merge_tables
        raw = tables(rows, w4b, include_pilot, w1_reference=w1_reference)
        projected = [adjust_row(row) for row in rows]
        adjusted = tables([row for row, _ in projected], w4b, include_pilot, w1_reference=w1_reference)
        selected, _ = select_reruns(rows)
        selected_ids = {id(row) for row in selected}
        coverage = [audit for source, (_, audit) in zip(rows, projected) if id(source) in selected_ids]
        return merge_tables(raw, adjusted, coverage)
    # A run that met a degraded upstream gives way to its rerun, and one that ended
    # in an infrastructure error never counts (select_reruns).
    everything, (rows, replacements) = rows, select_reruns(rows)
    left_out = [(old, new) for old, new in replacements if infrastructure_error(old)]
    five = table5(rows, include_pilot, left_out)
    w1_tasks = w1_task_outcomes(rows, include_pilot)
    return {'fig1': fig1(rows, include_pilot), 'fig2': fig2(rows), 'fig3': fig3(rows), 'restores': restore_rows(rows), 'restore_parts': restore_parts(rows), 'restore_compare': restore_compare(rows),
            'fig5': fig5(w4b, rows), 'fig6': fig6(rows), 'space': space(rows, include_pilot), 'space_parts': space_parts(rows, include_pilot),
            'wait_breakdown': wait_breakdown(rows, include_pilot),
            'table1': table1(rows), 'table3': table3(rows, include_pilot), 'table3_detail': table3_detail(rows, include_pilot), 'table3_tasks': table3_tasks(rows, include_pilot), 'table4a': table4a(rows), 'table4b': table4b(w4b),
            'table4c': table4c(rows, include_pilot), **dict(zip(('w4m', 'w4m_runs'), w4m(rows))), 'table5': five, **table5_blocks(rows, five, include_pilot), 'table5_rebuild': table5_rebuild(rows), 'table5_recovery_groups': table5_recovery_groups(rows, w1_tasks, w1_reference), 'w1_task_outcomes': w1_tasks, 'table5_long': table5_long(everything, rows, include_pilot), 'table5_legend': table5_legend(), 'reruns': reruns(everything, replacements), 'repeated_rows': repeated_rows(rows)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', action='append', default=[],
                        help='a report.json of a cohort (repeatable; none, as for a selection of route-policy runs only, gives empty tables)')
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--include-pilot', action='store_true', help='count pilot rows as compilation tasks (rehearsals only)')
    parser.add_argument('--w1-reference', type=Path, default=W1_REFERENCE,
                        help="per-task W1 outcomes for W2 tasks this selection has no W1 run of (default: %(default)s, the published runs'; "
                             "'' for none)")
    args = parser.parse_args(argv)
    rows, w4b = load(args.report)
    reference = []
    if str(args.w1_reference) and args.w1_reference.is_file():
        with args.w1_reference.open(newline='') as stream:
            reference = list(csv.DictReader(stream))
    data = tables(rows, w4b, args.include_pilot, framework_adjusted=True, w1_reference=reference)
    for name, table in data.items():
        write(args.out, name, table)
        print('%s: %d rows' % (name, len(table)))
    if data['repeated_rows']:
        print('WARNING: %d rows count more than once, %d of them the same run: repeated_rows.csv' % (
            len(data['repeated_rows']), sum(r['same_run'] for r in data['repeated_rows'])))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
