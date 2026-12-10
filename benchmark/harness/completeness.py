#!/usr/bin/env python3
"""Whether a selection holds what the figures should count (benchmark/run.sh check; also run by csv and all), as maincheck did for the
cohorts: over the runs figures.select_reruns keeps from the selection's report lists,

1. each catalog entry of the selection's scope counts exactly once: none missing (how many of those only met an infrastructure error is
   said), none counted twice (the same run listed twice, or two runs that select_reruns both keeps);
2. each counted run is a run of its entry: its run record names a catalog entry of the scope, and its recorded task, method (system and
   arm), repeat and route policy are the entry's;
3. no counted run's cleanup is unconfirmed;
4. Fig 3(a)(b), from figures.fig3 itself: each swept level and method of w4s-bytes and w4s-files has its runs (3 for the whole
   block) less those lost to an infrastructure error. A run that met a degraded upstream and has no other run stays in T_wait (its
   per-call metrics stand), so it may count or not, never more.

Exit 0 when all hold; 5 otherwise (the faults and the counts are printed)."""
import argparse
import collections
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import experiments  # noqa: E402
import figures  # noqa: E402

LISTS = ('reports.txt', 'reports-policy.txt')
CURVES = {'w4s-bytes': 'bytes', 'w4s-files': 'files'}    # Fig 3(a)(b): batch (experiments.batch_name) -> fig3 panel
CLEANUP_OK = (None, 'confirmed', 'isolated')
SHOWN = 12
FAILED = 5


def light(row):
    """What select_reruns, fig3 and the checks read: the tool metrics only for Fig 3(a)(b)'s batches."""
    data = row.get('data') or {}
    kept = {key: row.get(key) for key in ('evaluation_campaign_id', 'index', 'identity', 'system', 'arm', 'repeat', 'route_policy', 'output',
                                          'acceptance', 'attempted', 'cleanup_state', 'run')}
    tools = (data.get('tool_metrics') or {}).get('tools') or [] if experiments.batch_name(row.get('evaluation_campaign_id')) in CURVES else []
    kept['data'] = data and dict(upstream_degraded=data.get('upstream_degraded'), tool_metrics=dict(tools=tools))
    return kept


def check(selection, catalog_path=None, out=print):
    """The faults of a selection directory (select's output), [] when it is complete; the counts go to out."""
    selection = Path(selection)
    used = json.loads((selection / 'selection.json').read_text()) if (selection / 'selection.json').is_file() else {}
    catalog = experiments.Catalog(catalog_path or used.get('catalog') or experiments.CATALOG)
    with open(selection / 'selection.tsv', newline='') as stream:
        listed = [line.split('\t')[0] for line in stream.read().splitlines()[1:] if line]
    scope = [entry for entry in dict.fromkeys(listed) if entry in catalog.entries]
    faults = []
    def fail(line):
        faults.append(line)
        out('FAIL ' + line)
    paths = [selection / line.strip() for name in LISTS if (selection / name).is_file()
             for line in (selection / name).read_text().splitlines() if line.strip()]
    for path, count in collections.Counter(paths).items():
        if count > 1:
            fail('listed %d times: %s' % (count, path.relative_to(selection)))
    rows = [light(r) for path in paths for r in json.loads(path.read_text()).get('trials') or [] if figures.ran(r) or figures.infrastructure_error(r)]
    kept, replacements = figures.select_reruns(rows)
    counted, lost = collections.defaultdict(list), collections.Counter()
    for row in kept:
        counted[(row.get('run') or {}).get('entry')].append(row)
    for old, new in replacements:
        if new is None:
            lost[(old.get('run') or {}).get('entry')] += 1
    out('selection: %d entries in scope, %d report files, %d runs, %d counted' % (len(scope), len(paths), len(rows), len(kept)))

    # 1. Each entry of the scope exactly once.
    missing = [e for e in scope if not counted.get(e)]
    repeated = [e for e in scope if len(counted.get(e) or ()) > 1]
    out('entries: %d once, %d missing (%d only an infrastructure error), %d counted more than once'
        % (len(scope) - len(missing) - len(repeated), len(missing), sum(1 for e in missing if lost[e]), len(repeated)))
    if missing:
        fail('%d entries have no counted run: %s' % (len(missing), ' '.join(missing[:SHOWN])))
    for entry in repeated[:SHOWN]:
        outputs = [r.get('output') for r in counted[entry]]
        fail('%s counted %d times (%s): %s' % (entry, len(outputs), 'the same run' if len(set(outputs)) < len(outputs) else 'separate runs',
                                              ' '.join(map(str, outputs))))
    if len(repeated) > SHOWN:
        fail('%d more entries counted more than once' % (len(repeated) - SHOWN))

    # 2. Each counted run is its entry's.
    unrecorded = counted.pop(None, [])
    if unrecorded:
        fail('%d counted runs carry no run record (not from select): %s' % (len(unrecorded), ' '.join(str(r.get('output')) for r in unrecorded[:3])))
    outside = sorted(e for e in counted if e not in scope)
    if outside:
        fail('%d counted runs of entries outside the scope or the catalog: %s' % (sum(len(counted[e]) for e in outside), ' '.join(outside[:SHOWN])))
    wrong = []
    for entry in scope:
        e = catalog.entries[entry]
        planned = (e['task'], e['system'], e['arm'], e['repeat'], dict(policy=e['policy'], route_limit=e['capacity']) if e['policy'] else None)
        for r in counted.get(entry) or ():
            if (experiments.task_name(r.get('identity')), r.get('system'), r.get('arm'), r.get('repeat'), r.get('route_policy') or None) != planned:
                wrong.append(entry)
    out('counted runs that are not their entry: %d' % len(wrong))
    if wrong:
        fail('%d counted runs differ from their entry in task, method, repeat or route policy: %s' % (len(wrong), ' '.join(wrong[:SHOWN])))

    # 3. Cleanup confirmed.
    unconfirmed = [r for r in kept if r.get('cleanup_state') not in CLEANUP_OK]
    out('cleanup not confirmed: %d runs' % len(unconfirmed))
    if unconfirmed:
        fail('%d counted runs whose cleanup was not confirmed: %s' % (len(unconfirmed), ' '.join(str(r.get('output')) for r in unconfirmed[:3])))

    # 4. Fig 3(a)(b), as fig3 draws it.
    cells = {}
    for entry in scope:
        e = catalog.entries[entry]
        if e['batch'] in CURVES:
            scale = figures.w4_meta(e['task']).get('scale') or {}
            for level in {v for v in scale.get('values', []) if v is not None}:
                cells.setdefault((CURVES[e['batch']], level, figures.method(e['row']), e['batch']), []).append(entry)
    drawn = {(r['panel'], r['x'], r['method'], r['source']): r['n']
             for r in figures.fig3([r for r in kept if experiments.batch_name(r.get('evaluation_campaign_id')) in CURVES]) if r['panel'] in CURVES.values()}
    sizes = collections.Counter()
    for key, entries in sorted(cells.items(), key=repr):
        n = drawn.get(key, 0)
        sizes[n] += 1
        infra = sum(1 for e in entries if not counted.get(e) and lost[e])
        flagged = sum(figures.upstream_degraded(r) for e in entries for r in counted.get(e) or ())
        top = len(entries) - infra
        if n > top:
            fail('Fig 3 %s %s %s: n=%d over %d: %s' % (key[0], key[1], key[2], n, top, ' '.join(e for e in entries if len(counted.get(e) or ()) > 1)))
        elif n < top - flagged:
            fail('Fig 3 %s %s %s: n=%d under %d (%d lost to an infrastructure error, %d met a degraded upstream): %s'
                 % (key[0], key[1], key[2], n, top - flagged, infra, flagged, ' '.join(entries)))
    out('Fig 3(a)(b): %d cells, n: %s' % (len(cells), dict(sorted(sizes.items()))))
    out(('FAIL %d problems' % len(faults)) if faults else 'OK %d entries counted once; Fig 3(a)(b) complete' % len(scope))
    return faults


def main(argv=None):
    parser = argparse.ArgumentParser(prog='benchmark/run.sh check', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--input', type=Path, required=True, help="a selection directory (select's --output)")
    parser.add_argument('--catalog', type=Path, help="the experiment catalog (default: the selection's own, from selection.json)")
    args = parser.parse_args(argv)
    return FAILED if check(args.input, args.catalog) else 0


if __name__ == '__main__':
    sys.exit(main())
