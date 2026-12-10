#!/usr/bin/env python3
"""Route replacement of RegenFS rows, per policy, route limit, project and repeat.
Reads, and never writes, a ledger's results/<cohort>/<row>/ (native/controller/
controller.journal and generations/*.json, native/metrics.json, storage-metrics.json,
manifest.json) and report/<cohort>/report.json. A row without a report keeps its
replacement columns; its cost columns stay empty. With --selected it reads a
selection's report.json files instead (selection.py's out/): the runs that stand there,
each from its own row directory.

What the rows cannot say, so no column claims it:

- A measured migration. moved_back_evict_mb and moved_back_pin_mb are the bytes the
  routes held at the decision (st_blocks x 512 of the name; a multi-name object once),
  over the EVICTs and PINs of admitted routes the kernel accepted. A PIN of a subtree, or
  of a name already gone, has no such figure: pin_moves_unknown counts those moves and
  moved_back_pin_mb covers the rest. Rows older than the held field: fifo's and lru's
  loss is the same figure, though it counts a multi-name object once per name; m2's adds
  the predicted rewrites, so its column stays empty, and so does a PIN's.
- Peak space. The checkpoints' curve only grows and the sidecar is measured once, at the
  end of the row, so the row's peak is at least extra_mb and no more can be said.
"""
import argparse
import collections
import csv
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
import figures  # noqa: E402
import reporting  # noqa: E402

NO_PRESSURE = 'no capacity pressure'
EVICT_EFFECTIVE = (1, 7)  # agentfs_checkpoint.POLICY_EFFECTIVE
REPLACEMENT = ('policy', 'route_limit', 'project', 'arm', 'repeat', 'capacity', 'routes_max', 'replaced', 'replaced_saves',
               'replaced_max_per_save', 'replaced_by_generation', 'readmitted', 'evicted_more_than_once', 'top_evicted',
               'dead_reclaimed', 'evict_results', 'pin_moves', 'pins_rejected', 'required_pin_kept', 'moved_back_evict_mb',
               'moved_back_pin_mb', 'pin_moves_unknown')
COSTS = ('policy', 'route_limit', 'project', 'arm', 'repeat', 'wait_p50_ms', 'wait_p95_ms', 'tool_seconds', 'background_median_ms',
         'background_max_ms', 'controller_analysis_s', 'policy_apply_s', 'written_mb', 'extra_mb', 'curve_end_mb', 'sidecar_end_mb', 'raw_wait_p50_ms', 'raw_wait_p95_ms', 'raw_tool_seconds', 'framework_missing_calls', 'time_basis')
OTHER = ('cohort', 'row', 'configuration', 'acceptance', 'score', 'restores', 'admission_disabled_tools', 'routes_over_limit',
         'routes_full_generation', 'adds', 'eligible', 'candidates', 'background_total_s')


def read_journal(path):
    """The controller's replacement decisions and the kernel's answers, in journal order."""
    decided, pending, moves, adds, evicted, pinned = [], [], {}, set(), set(), set()
    out, results = collections.Counter(), collections.Counter()
    with open(path, errors='replace') as stream:
        for line in stream:
            event = json.loads(line)
            kind = event.get('event')
            if kind == 'evidence-decision':
                out['eligible'] += len(event.get('eligible') or [])
                out['candidates'] += len(event.get('candidates') or [])
                out['admission_disabled_tools'] += bool(event.get('admission_disabled'))
                for eviction in event.get('evictions') or []:
                    if eviction.get('reason') == 'replaced':
                        pending.append(dict(eviction, accepted=False))
                    else:
                        out['dead_reclaimed'] += 1
            elif kind == 'policy-intent':
                moves.update((move['path'], move) for move in event.get('pin_moves') or [])
            elif kind == 'policy-outcome':
                for outcome in event.get('outcomes') or []:
                    operation, target, result = outcome['operation'], outcome['path'], outcome['result']
                    if operation == 'evict':
                        results[result] += 1
                        if result in EVICT_EFFECTIVE:
                            adds.discard(target)
                            evicted.add(target)
                            for eviction in pending:
                                eviction['accepted'] |= eviction['path'] == target
                    elif operation == 'add' and result == 1:
                        out['adds'] += 1
                        adds.add(target)
                        out['readmitted'] += target in evicted
                        evicted.discard(target)
                    elif operation == 'pin':
                        if result != 1:
                            out['pins_rejected'] += 1
                        elif target in adds:
                            adds.discard(target)
                            out['pin_moves'] += 1
                            move = moves.get(target) or {}
                            if move.get('held') is None:
                                out['pin_moves_unknown'] += 1
                            elif move.get('group') is None or move['group'] not in pinned:
                                pinned.add(move.get('group'))
                                out['pin_held'] += move['held']
            elif kind in ('boundary-pending', 'checkpoint-ack'):
                decided += [dict(eviction, generation=event.get('generation')) for eviction in pending]
                pending = []
                pinned.clear()
            elif kind == 'restore-begin':
                out['restores'] += 1
                evicted.clear()
            elif kind == 'routing-recovery':
                adds = {route['path'] for route in event.get('committed_routes') or [] if route.get('operation') == 'add'}
    decided += [dict(eviction, generation=None) for eviction in pending]
    return dict(out, replacements=decided, evict_results=results)


def replacement_columns(journal, policy):
    replaced = journal['replacements']
    per_save = collections.Counter(item['generation'] for item in replaced)
    paths = collections.Counter(item['path'] for item in replaced)
    held, seen = 0, set()
    for item in replaced:
        # Each name of a multi-name object carries the object's bytes: count them once.
        key = (item['generation'], item.get('group') or item['path'])
        if not item['accepted'] or key in seen:
            continue
        seen.add(key)
        value = item.get('held', item.get('loss') if policy in ('fifo', 'lru') else None)
        held = None if held is None or value is None else held + value
    moves, unknown = journal.get('pin_moves', 0), journal.get('pin_moves_unknown', 0)
    return dict(replaced=len(replaced), replaced_saves=len(per_save), replaced_max_per_save=max(per_save.values(), default=0),
                replaced_by_generation=' '.join('%s:%d' % item for item in per_save.items()),
                evicted_more_than_once=sum(count > 1 for count in paths.values()),
                top_evicted=' '.join('%s*%d' % (path, count) for path, count in paths.most_common(3)),
                moved_back_evict_mb=None if held is None else held / 1e6,
                moved_back_pin_mb=None if moves and unknown == moves else journal.get('pin_held', 0) / 1e6,
                evict_results=' '.join('%s:%d' % item for item in sorted(journal['evict_results'].items())),
                **{name: journal.get(name, 0) for name in ('readmitted', 'dead_reclaimed', 'pin_moves', 'pin_moves_unknown', 'pins_rejected',
                                                           'restores', 'adds', 'eligible', 'candidates', 'admission_disabled_tools')})


def route_columns(directory, limit, required):
    """The route table of each retained generation."""
    routes_max, full, kept = 0, None, True
    paths = sorted(directory.glob('*.json'), key=lambda path: int(path.stem)) if directory.is_dir() else []
    for path in paths:
        routes = json.loads(path.read_text()).get('committed_routes') or []
        routes_max = max(routes_max, len(routes))
        if full is None and len(routes) >= limit:
            full = int(path.stem)
        pinned = {route['path'] for route in routes if route.get('operation') == 'pin'}
        kept &= set(required) <= pinned
    return dict(routes_max=routes_max, routes_full_generation=full, routes_over_limit=max(routes_max - limit, 0),
                capacity='full at generation %d' % full if full is not None else NO_PRESSURE, required_pin_kept=kept and bool(paths))


def cost_columns(trial, native):
    """Table 4a's own definitions (figures.ablation_values); none depends on the order of tool_metrics.tools."""
    analysis = (native.get('latest_controller_telemetry') or {}).get('controller_analysis_ns_total')
    applied = [value for value in native.get('policy_apply_ns') or [] if value is not None]
    row = dict(controller_analysis_s=analysis / 1e9 if analysis is not None else None,
               policy_apply_s=sum(applied) / 1e9 if applied else None)
    if trial is None:
        return row
    from figure_adjustments import adjust_row, BASIS
    values = figures.ablation_values(trial)
    adjusted, coverage = adjust_row(trial)
    net = figures.ablation_values(adjusted)
    for output, metric in (('wait_p50_ms', 'wait_median_ms'), ('wait_p95_ms', 'wait_p95_ms'), ('tool_seconds', 'tool_seconds')):
        row['raw_' + output] = values[metric][0]
        values[metric] = net[metric]
    row.update(time_basis=BASIS, framework_missing_calls=coverage['missing_calls'])
    pick = dict(wait_p50_ms='wait_median_ms', wait_p95_ms='wait_p95_ms', tool_seconds='tool_seconds', background_median_ms='background_median_ms',
                background_max_ms='save_max_ms', written_mb='written_mb', extra_mb='extra_mb')
    row.update((name, values[source][0]) for name, source in pick.items())
    saves = [figures.value(save.get('duration')) for save in (trial['data'].get('tool_metrics') or {}).get('saves') or []]
    saves = [save for save in saves if save is not None]
    row['background_total_s'] = sum(saves) / 1e9 if saves else None
    sidecar, end = figures.cumulative_space_end(trial)
    if sidecar is not None:
        row.update(sidecar_end_mb=sidecar / 1e6, curve_end_mb=(end - sidecar) / 1e6)
    return row


def summarize_row(directory, cohort, trial):
    manifest = json.loads((directory / 'manifest.json').read_text())
    storage = json.loads((directory / 'storage-metrics.json').read_text())
    actual = (storage.get('identity') or {}).get('actual_configuration') or {}
    policy, limit = actual.get('agentfs_replacement_policy'), actual.get('agentfs_route_limit')
    configuration = 'recorded' if policy else 'not recorded: what shipped'
    frozen = (trial or {}).get('route_policy')
    if frozen and (frozen.get('policy', 'm2'), frozen.get('route_limit', 128)) != (policy, limit):
        configuration = 'MISMATCH: planned %s' % json.dumps(frozen, sort_keys=True)
    policy, limit = policy or 'm2', limit or 128
    task = (manifest.get('task') or {}).get('identity')
    task = (task.get('task_id') if isinstance(task, dict) else task) or (trial or {}).get('identity') or '?'
    native_path = directory / 'native/metrics.json'
    native = json.loads(native_path.read_text()) if native_path.is_file() else {}
    growth = (storage.get('per_run_growth') or {}).get('total_retained_bytes') or {}
    row = dict(policy=policy, route_limit=limit, project=str(task).split(':')[-1].removeprefix('w4a-'), arm=manifest.get('arm'),
               repeat=(manifest.get('evaluation') or {}).get('repeat'), cohort=cohort, row=int(directory.name), configuration=configuration,
               acceptance=manifest.get('acceptance'), score=(manifest.get('official_score') or {}).get('status'),
               extra_mb=growth['value'] / 1e6 if growth.get('value') is not None else None)
    row.update(replacement_columns(read_journal(directory / 'native/controller/controller.journal'), policy))
    row.update(route_columns(directory / 'native/controller/generations', limit, actual.get('required_persistent_paths') or ()))
    row.update(cost_columns(trial, native))
    return row


def collect(work, report='report', cohorts=(), arm=None):
    rows = []
    for cohort_dir in sorted((Path(work) / 'results').iterdir()):
        if not cohort_dir.is_dir() or (cohorts and not any(name in cohort_dir.name for name in cohorts)):
            continue
        report_path = Path(work) / report / cohort_dir.name / 'report.json'
        trials = {}
        if report_path.is_file():
            trials = {trial['index']: trial for trial in json.loads(report_path.read_text())['trials']}
        for directory in cohort_dir.iterdir():
            if not directory.name.isdigit() or not (directory / 'native/controller/controller.journal').is_file():
                continue
            manifest = json.loads((directory / 'manifest.json').read_text())
            if manifest.get('system') == 'agentsfs' and (arm is None or manifest.get('arm') == arm):
                rows.append(summarize_row(directory, cohort_dir.name, trials.get(int(directory.name))))
    return sorted(rows, key=order)


def order(row):
    return row['project'], -row['route_limit'], row['policy'], str(row['arm']), row['repeat'] or 0, row['cohort'], row['row']


def collect_selected(reports, cohorts=(), arm=None):
    """The route-policy rows of a selection (selection.py): figures.select_reruns keeps the runs that stand,
    of a route-policy batch (policy-..., which the published runs recorded as w4d6-... and Poco's w4p-..., or a historical w4-d33-...). Each is read from its own row directory
    (reporting.row_directory); a standing run without one is an error, never left out."""
    trials = [trial for path in reports for trial in json.loads(Path(path).read_text()).get('trials') or []]
    rows, missing = [], []
    for trial in figures.select_reruns(trials)[0]:
        if (not figures.ran(trial) or trial.get('system') != 'agentsfs' or not figures.source(trial).startswith(('w4-d33-', 'policy-'))
                or (cohorts and not any(name in str(trial.get('evaluation_campaign_id')) for name in cohorts))
                or (arm is not None and trial.get('arm') != arm)):
            continue
        directory = reporting.row_directory(trial)
        if not (directory / 'native/controller/controller.journal').is_file():
            missing.append(str(directory))
            continue
        rows.append(summarize_row(directory, trial['evaluation_campaign_id'], trial))
    if missing:
        raise SystemExit('%d selected route-policy runs have no row directory with a controller journal: %s' % (len(missing), ', '.join(missing[:3])))
    return sorted(rows, key=order)


def cell(value):
    return '' if value is None else '%.1f' % value if isinstance(value, float) else str(value)


def table(rows, columns):
    lines = ['| ' + ' | '.join(columns) + ' |', '|' + '---|' * len(columns)]
    lines += ['| ' + ' | '.join(cell(row.get(name)) for name in columns) + ' |' for row in rows]
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('work', nargs='*', type=Path, help='a ledger: holds results/ and report/')
    parser.add_argument('--selected', action='append', type=Path, default=[],
                        help="a report.json of a selection (selection.py's out/; repeatable), in place of ledgers")
    parser.add_argument('--report', default='report', help='the directory under the ledger that holds the reports')
    parser.add_argument('--cohort', action='append', default=[], help='only cohorts whose name holds this')
    parser.add_argument('--arm', help='only this arm')
    parser.add_argument('--csv', type=Path, help='also write every column here')
    args = parser.parse_args(argv)
    if not args.work and not args.selected:
        parser.error('give ledgers or --selected reports')
    rows = [row for work in args.work for row in collect(work, args.report, args.cohort, args.arm)]
    rows += collect_selected(args.selected, args.cohort, args.arm) if args.selected else []
    print(table(rows, REPLACEMENT))
    print()
    print(table(rows, COSTS))
    if args.csv:
        names = list(dict.fromkeys(REPLACEMENT + COSTS + OTHER))
        with args.csv.open('w', newline='') as stream:
            writer = csv.DictWriter(stream, names)
            writer.writeheader()
            writer.writerows({name: cell(row.get(name)) for name in names} for row in rows)
    return 0


if __name__ == '__main__':
    sys.exit(main())
