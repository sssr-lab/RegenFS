#!/usr/bin/env python3
"""Recompute the CSVs of all figures and tables from the reports of a selection; plots/ draws the figures from them.

    make-figures.py --selection DIR --out DIR [--archive A]... [--allow-dirty]

The selection is selection.py's out/. Its reports.txt and
reports-policy.txt list the selection's report.json files, relative to DIR (the
route-policy rows of the second, the catalog's policy block, stay out of the main figures:
they are RegenFS-Opt on the W4a projects and Poco's first window). Into --out, a new
directory, this writes:

- figures.py's CSVs, from the reports of reports.txt. Table 1 takes the
  selection's own repeat-1 NoCP rows of the W1 cohorts.- policy_runs.csv and policy_runs.md, the route replacement and its costs per run, from
  scripts/policy-summary.py --selected over reports-policy.txt, each run read from its own
  row directory (reporting.row_directory: in a raw root under --archive).
- policy_points.csv: every route-policy observation of that list (release policy).
  Pairs need the same host and source commit (the run records), not one ledger.
- policy_native.csv: per observation, policy-summary.py's summarize_row over its row
  directory with the observation's own time columns (results-final-3's 52 columns).
- w1_long_space.csv: each W1-long run that stands, its calls, GB and MB per call.
- selection/, a copy of the selection's own tables.
- outputs.manifest (JSON): the checkout's commit, the command, and every input and output
  file with its sha256 and size.

Report recomputation requires a clean checkout, submodules aside; --allow-dirty
records a dirty one instead.
"""
import argparse
import collections
import contextlib
import csv
import datetime
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
sys.path.insert(0, str(ROOT))
import experiments  # noqa: E402
import figures  # noqa: E402
import reporting  # noqa: E402
# The route-policy observations are those the figures show: their projects, Poco's window and policies.
from plots.policy import POLICY_POCO, POLICY_PROJECTS, POLICY_STYLES  # noqa: E402

SELECTION_TABLES = ('selection.tsv', 'coverage.tsv', 'groups.tsv', 'fixes.tsv', 'summary.tsv', 'inputs.tsv')
# The policy block's batches, policy-<policy>-c<limit>, by figures.counted_cohort: the published runs recorded them as
# w4d6-<policy>-r<limit> and Poco's as w4p-... and w4p1-... (experiments.batch_name reads them so).
POLICY_BATCH = 'policy-'


def policy_project(row):
    """A route-policy row's project: the W4a project (by the catalog's task name: zstd's earlier w4a-zstd-v2 is zstd), the
    Poco window (poco-w1), or None."""
    identity = experiments.task_name(row.get('identity') or '')
    if identity.startswith('w4:w4d-poco-'):
        return identity[len('w4:w4d-'):]
    return figures.w4a_project(dict(identity=identity))


def policy_report_rows(paths, historical=True):
    """Keep only timing observations; scale/long-task reports can be gigabytes."""
    rows = []
    for path in paths:
        if not historical or path.parent.name.startswith(('w4-timing', 'w4-d33-')):    # the historical release's recorded batches
            document = json.loads(path.read_text())
            rows.extend(r for r in document.get('trials') or [] if r.get('system') == 'agentsfs' and r.get('arm') == 'opt' and policy_project(r))
    return rows


def policy_observations(rows, release):
    """One record per actual Opt timing run, including default W4a M2/128.

    This reads report observations, never Table 4a medians. E3A has a different
    purpose and is excluded. Releases are explicit so fresh runs never fill
    missing historical cells, or vice versa.
    """
    from figure_adjustments import adjust_row, BASIS

    result, seen = [], set()
    for row in figures.select_reruns(rows)[0]:
        display_project = policy_project(row)
        recorded = row.get('evaluation_campaign_id') or ''    # the historical release reads the batches its runs recorded
        eligible = recorded.startswith(('w4-timing-', 'w4-d33-')) and '-e3a-' not in recorded
        if release != 'historical':
            eligible = figures.counted_cohort(row).startswith(POLICY_BATCH)
        if not eligible or not figures.ran(row) or row.get('system') != 'agentsfs' or row.get('arm') != 'opt' or not display_project:
            continue
        if display_project not in POLICY_PROJECTS + POLICY_POCO:
            continue
        policy = row.get('route_policy') or {}
        policy, slots = policy.get('policy', 'm2'), policy.get('route_limit', 128)
        if policy not in POLICY_STYLES:
            raise ValueError('unknown route policy: ' + str(policy))
        identity = (release, display_project, slots, policy, row.get('repeat'))
        if identity in seen:
            raise ValueError('duplicate route-policy observation: ' + repr(identity))
        seen.add(identity)
        calls = figures.tools(row)
        counts = (figures.w4_meta(row['identity']).get('provenance') or {}).get('tools_after_step') or []
        failures = [i for i, t in enumerate(calls, 1) if t.get('success') is False]
        tool_counts, failed_ordinals = collections.Counter(), []
        for i, tool in enumerate(calls, 1):
            tool_counts[tool['tool']] += 1
            if i in failures:
                failed_ordinals.append(f"{tool['tool']}#{tool_counts[tool['tool']]}")
        failed_steps = sorted({next((step for step, end in enumerate(counts, 1) if i <= end), 0) for i in failures})
        expected = counts[-1] if counts else None
        adjusted, coverage = adjust_row(row)
        raw, net = figures.ablation_values(row), figures.ablation_values(adjusted)
        if failures:
            status = 'tool failure'
        elif expected is None:
            status = 'step coverage unknown'
        elif len(calls) != expected:
            status = 'incomplete calls'
        elif any(t.get('success') is not True for t in calls):
            status = 'tool outcome unknown'
        elif row.get('task_success') is not True:
            status = 'outcome unqualified'
        else:
            status = 'measured'
        entry = dict(release=release, project=display_project, task=('w4:w4d-' if display_project in POLICY_POCO else 'w4:w4a-') + display_project,
                     recorded_task=row['identity'], slots=slots, policy=policy,
                     repeat=row.get('repeat'), cohort=row.get('evaluation_campaign_id'), row=row.get('index'),
                     ledger=Path(row['output']).parents[2].name if row.get('output') else None,
                     host=(row.get('run') or {}).get('host'), started=(row.get('run') or {}).get('started'),
                     source_commit=(row.get('run') or {}).get('source_commit'),
                     origin='W4a default Opt' if recorded.startswith('w4-timing-') else 'policy',
                     acceptance=row.get('acceptance'), task_success=row.get('task_success'), status=status,
                     calls=len(calls), expected_calls=expected, failed_calls=len(failures),
                     failed_tool_indices=' '.join(map(str, failures)),
                     error_tools=' '.join(calls[i-1]['tool'] for i in failures), failed_steps=' '.join(map(str, failed_steps)),
                     failed_tool_ordinals=' '.join(failed_ordinals),
                     framework_missing_calls=coverage['missing_calls'], time_basis=BASIS)
        for label, metric in (('space_mb', 'extra_mb'), ('tool_s', 'tool_seconds'), ('wait_p95_ms', 'wait_p95_ms'), ('written_mb', 'written_mb')):
            entry[label], entry['raw_' + label] = net[metric][0], raw[metric][0]
        result.append(entry)
    return sorted(result, key=lambda r: (r['project'], r['slots'], r['policy'], r['repeat'] or 0))


def same_run_conditions(a, b):
    """Whether two route-policy runs pair: the same host and source commit, from their run records (selection.py), whatever
    ledgers they ran in; rows without run records pair within one ledger."""
    if a.get('host') or b.get('host'):
        return (a.get('host'), a.get('source_commit')) == (b.get('host'), b.get('source_commit'))
    return a.get('ledger') == b.get('ledger')


def policy_paired_change(rows, project, slots, policy, metric):
    """Percent difference against None within one host, repeat and capacity."""
    reference = {r['repeat']: r for r in rows
                 if r['project'] == project and r['slots'] == slots and r['policy'] == 'none'}
    result = []
    for row in rows:
        if (row['project'], row['slots'], row['policy']) != (project, slots, policy):
            continue
        base = reference.get(row['repeat'])
        if base is None or any(r.get(metric) is None or r.get('status') not in ('measured', None)
                               for r in (base, row)) or base[metric] <= 0:
            continue
        if not same_run_conditions(base, row):
            raise ValueError('a route-policy comparison requires the same host, source commit and repeat: %s %s %s repeat %s' % (project, slots, policy, row['repeat']))
        # Storage uses savings (positive means less); time uses cost (positive means slower).
        sign = -1 if metric == 'space_mb' else 1
        result.append(sign * 100 * (row[metric] / base[metric] - 1))
    return result


def policy_summary():
    spec = importlib.util.spec_from_file_location('policy_summary', ROOT / 'scripts/policy-summary.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# tables/policy_native.csv: one row per six-slot observation, policy-summary.py's summarize_row over the run's row directory with
# the observation's release, task, project and time columns (adjusted and raw), in results-final-3's 52 columns.
POLICY_NATIVE_COLUMNS = (
    'policy', 'route_limit', 'project', 'arm', 'repeat', 'cohort', 'row', 'configuration', 'acceptance', 'score', 'extra_mb', 'replaced',
    'replaced_saves', 'replaced_max_per_save', 'replaced_by_generation', 'evicted_more_than_once', 'top_evicted', 'moved_back_evict_mb',
    'moved_back_pin_mb', 'evict_results', 'readmitted', 'dead_reclaimed', 'pin_moves', 'pin_moves_unknown', 'pins_rejected', 'restores', 'adds',
    'eligible', 'candidates', 'admission_disabled_tools', 'routes_max', 'routes_full_generation', 'routes_over_limit', 'capacity',
    'required_pin_kept', 'controller_analysis_s', 'policy_apply_s', 'wait_p50_ms', 'wait_p95_ms', 'tool_seconds', 'background_median_ms',
    'background_max_ms', 'written_mb', 'background_total_s', 'sidecar_end_mb', 'curve_end_mb', 'release', 'task', 'recorded_task',
    'raw_wait_p95_ms', 'raw_tool_seconds', 'time_basis')
POLICY_NATIVE_FROM_POINT = {'release': 'release', 'task': 'task', 'recorded_task': 'recorded_task', 'project': 'project',
                         'wait_p95_ms': 'wait_p95_ms', 'tool_seconds': 'tool_s', 'raw_wait_p95_ms': 'raw_wait_p95_ms',
                         'raw_tool_seconds': 'raw_tool_s', 'time_basis': 'time_basis'}


def policy_native(points, trials, summarize=None):
    """The policy_native rows of the observations, in their order: each observation's run (the trial of its batch, row, ledger and
    host) through policy-summary.py's summarize_row over its row directory (reporting.row_directory), then the observation's own
    columns over it. A run its directory says ran another policy, capacity or repeat stops it."""
    summarize = summarize or policy_summary().summarize_row
    runs = {(t.get('evaluation_campaign_id'), t.get('index'), Path(t['output']).parents[2].name if t.get('output') else None,
             (t.get('run') or {}).get('host')): t for t in trials}
    rows, wrong = [], []
    for point in points:
        key = (point['cohort'], int(point['row']), point['ledger'], point.get('host') or None)
        trial = runs.get(key)
        if trial is None:
            raise SystemExit('policy_native: no run for the observation %s row %s in %s' % key[:3])
        native = summarize(reporting.row_directory(trial), point['cohort'], trial)
        differs = [mine for mine, theirs in (('policy', 'policy'), ('route_limit', 'slots'), ('repeat', 'repeat'))
                   if str(native.get(mine)) != str(point[theirs])]
        if differs:
            wrong.append('%s row %s: %s' % (point['cohort'], point['row'], ', '.join(differs)))
        native.update({column: point.get(field) for column, field in POLICY_NATIVE_FROM_POINT.items()})
        rows.append({column: native.get(column) for column in POLICY_NATIVE_COLUMNS})
    if wrong:
        raise SystemExit('policy_native: the row directory disagrees with the observation: ' + '; '.join(wrong[:12]))
    return rows


def checkout_state():
    """(commit, dirty) of this checkout; changes inside submodules do not count."""
    commit = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True, text=True, check=True).stdout.strip()
    status = subprocess.run(['git', '-C', str(ROOT), 'status', '--porcelain', '--untracked-files=no', '--ignore-submodules=all'],
                            capture_output=True, text=True, check=True).stdout
    return commit, bool(status.strip())


def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def listed(selection, name, required):
    """The report paths a list file of the selection names, relative to the selection."""
    path = selection / name
    if not path.is_file():
        if required:
            raise SystemExit('%s has no %s' % (selection, name))
        return None
    paths = [(selection / line.strip()).resolve() for line in path.read_text().splitlines() if line.strip()]
    missing = [str(p) for p in paths if not p.is_file()]
    if missing:
        raise SystemExit('%s names reports that do not exist: %s' % (name, ', '.join(missing)))
    return paths


def include_policy_coverage(out, paths):
    """Include selected route-policy runs outside the main report list exactly once. One batch's row numbers repeat on
    every host that ran part of it, so a policy run is its host and output directory; a batch and row of the main list
    is not added again."""
    from figure_adjustments import adjust_row

    with (out / 'framework_coverage.csv').open(newline='') as stream:
        coverage = list(csv.DictReader(stream))
    main = {(r['cohort'], str(r['row'])) for r in coverage}
    added = set()
    for path in paths:
        rows = json.loads(path.read_text()).get('trials') or []
        for row in figures.select_reruns(rows)[0]:
            key = (row.get('evaluation_campaign_id'), str(row.get('index')))
            run = ((row.get('run') or {}).get('host'), row['output']) if row.get('output') else key
            if figures.ran(row) and key not in main and run not in added:
                coverage.append(adjust_row(row)[1])
                added.add(run)
    figures.write(out, 'framework_coverage', coverage)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--selection', type=Path, required=True, help="recompute from selection.py's out/ directory (benchmark/run.sh select)")
    parser.add_argument('--out', type=Path, required=True, help='a new directory for the outputs')
    parser.add_argument('--archive', type=Path, action='append', default=[], help='a root of collected ledgers, for raw row files')
    parser.add_argument('--allow-dirty', action='store_true', help='record a dirty checkout instead of refusing it')
    args = parser.parse_args(argv)
    out = args.out.resolve()
    if out.exists():
        raise SystemExit('%s exists: use a new directory' % out)
    selection = args.selection.resolve()
    commit, dirty = checkout_state()
    if dirty and not args.allow_dirty:
        raise SystemExit('the checkout has uncommitted changes (submodules aside): commit them, or pass --allow-dirty')
    reporting.ARCHIVES[:] = [str(a.resolve()) for a in args.archive]
    reports = listed(selection, 'reports.txt', True)
    # The policy block (the W4a projects and Poco's first window) is one six-slot release.
    six = listed(selection, 'reports-policy.txt', False) or []
    notes = []
    out.mkdir(parents=True)

    # The figures and tables.
    command = [arg for path in reports for arg in ('--report', str(path))]
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        figures.main(command + ['--out', str(out)])
    (out / 'figures.out').write_text(printed.getvalue())

    # Route policies: the route replacement of each run (its raw controller journal) and every observation.
    if not six:
        notes.append('policy: the selection lists no route-policy report, so no route-policy output')
    else:
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            policy_summary().main([arg for path in six for arg in ('--selected', str(path))] + ['--csv', str(out / 'policy_runs.csv')])
        (out / 'policy_runs.md').write_text(printed.getvalue())
        include_policy_coverage(out, six)
        rows = policy_report_rows(six, historical=False)
        points = policy_observations(rows, 'policy')
        if points:
            figures.write(out, 'policy_points', points)
            figures.write(out, 'policy_native', policy_native(points, figures.select_reruns(rows)[0]))

    # W1-long's runs one by one, which the group medians of space.csv leave out.
    long_rows = [trial for path in reports if path.parent.name.startswith('w1')
                 for trial in json.loads(path.read_text()).get('trials') or [] if figures.ran(trial) or figures.infrastructure_error(trial)]
    long_table = figures.w1_long_space(long_rows)
    if long_table:
        figures.write(out, 'w1_long_space', long_table)

    # The selection's own tables, and its selected runs per cohort and layer, for the figure notes.
    present = [name for name in SELECTION_TABLES if (selection / name).is_file()]
    if present:
        (out / 'selection').mkdir()
        for name in present:
            shutil.copyfile(selection / name, out / 'selection' / name)

    inputs = [selection / name for name in ('reports.txt', 'reports-policy.txt') if (selection / name).is_file()]
    inputs += sorted(set(reports + six) | {selection / name for name in present})
    outputs = sorted(path for path in out.rglob('*') if path.is_file())
    manifest = dict(
        commit=commit, dirty=dirty, created=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
        command=[Path(sys.argv[0]).name] + list(argv if argv is not None else sys.argv[1:]), selection=str(selection), notes=notes,
        inputs=[dict(path=str(path), sha256=sha256(path), bytes=path.stat().st_size) for path in inputs],
        outputs=[dict(path=str(path.relative_to(out)), sha256=sha256(path), bytes=path.stat().st_size) for path in outputs])
    (out / 'outputs.manifest').write_text(json.dumps(manifest, indent=2) + '\n')
    for note in notes:
        print('note:', note)
    print('%d outputs in %s; manifest outputs.manifest (commit %s%s)' % (len(outputs), out, commit[:12], ', dirty' if dirty else ''))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
