#!/usr/bin/env python3
"""Typeset manuscript tables from the public results. No raw run directories needed."""
import argparse
import collections
import csv
from dataclasses import dataclass
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARMS = ['NoCP', 'RegenFS persistent', 'RegenFS observe', 'RegenFS-Base', 'RegenFS-Opt']
# The W1 groups as the CSVs name them, and their names in the tables.
GROUPS = ['compilation', 'maintenance', 'greenfield', 'interpreted']
GROUP_NAMES = {'compilation': 'Compilation', 'maintenance': 'Maintenance', 'greenfield': 'Greenfield', 'interpreted': 'Interpreted'}
NA = '—'


class Absent(dict):
    """A cell a partial package (csv --only, or a sample of the catalog) has no row for: every field reads as empty and
    typesets as NA."""
    def __missing__(self, key):
        return ''


def cells(pairs):
    """A table's rows by key, where a key the CSV lacks reads as an Absent row."""
    return collections.defaultdict(Absent, pairs)


@dataclass
class Panel:
    """A tabular. A row of one cell is a group heading across the table; header holds the levels above columns, each a
    list of (label, columns it spans)."""
    title: str
    columns: list
    rows: list
    header: list = None


@dataclass
class Table:
    number: str
    title: str
    panels: list
    note: str


def number(value, places=1, scale=1):
    return NA if value in (None, '') else f'{float(value)*scale:,.{places}f}'


def interval(r, lo='ci_low', hi='ci_high', scale=1, places=2):
    if not r[lo] or not r[hi]:
        return NA
    return f"[{number(r[lo], places, scale)}, {number(r[hi], places, scale)}]"


def sidecar_table(data):
    cells = {(r['group'], r['method'], r['metric']): r for r in data}
    rows = []
    for group in GROUPS:
        for arm in ARMS[-2:]:
            def val(metric, places=1, scale=1):
                return number(cells.get((group, arm, metric), {}).get('value'), places, scale)
            moved = cells.get((group, arm, 'rows_with_migration'), {})
            receipts = moved.get('rows')
            migration = f"{moved['value']}/{receipts}" if moved.get('value') not in (None, '') and int(receipts or 0) else NA
            rows.append([GROUP_NAMES[group] if arm==ARMS[-2] else '', arm.split()[-1].title(), val('wait_median_ms'), val('wait_p95_ms'),
                         val('sidecar_share', scale=100), migration, val('sidecar_mb'), val('extra_per_call_mb', 2)])
    basis = 'Sidecar' if any('native layer counts' in (r.get('note') or '') for r in data) else 'Proxy'
    return Table('4c', 'Sidecar storage and tool waiting on real tasks', [
        Panel('', ['Group','Arm','P50 (ms)','P95 (ms)',f'{basis} share (%)','Migrated / receipts',f'{basis} (MB)','MB/call'], rows)],
        'P50/P95 pool measured calls within each W1 group. Migrated / receipts counts runs with at least one object moved among runs with a checkpoint receipt. '
        'Share is the median per-run fraction. Where native layer counts are unavailable, the proxy uses retained growth unattributed to checkpoints and includes metadata. '
        'It can be positive without a migration and does not measure space saved. MB/call is the median across runs; Fig. 1 uses an observed central run. '
        'Greenfield has two tasks, one run each per method.')


# W4m: the rows of Tables M4a and M4b, by group, from tables/w4m.csv; the columns are a configuration, path and size.
W4M_PANELS = (
    ('Data path (MB/s, ↑)', (('seq_write', 'Sequential write'), ('write_sync', 'Write + sync'), ('rand_write', 'Random write'),
                             ('seq_read', 'Sequential read (warm)'), ('rand_read', 'Random read (warm)'))),
    ('Metadata (µs per file, ↓)', (('create', 'Create'), ('stat', 'Stat'), ('unlink', 'Unlink'))),
    ('History: files an earlier checkpoint holds (↓)', (('save_wait', 'Save wait per call (ms)'), ('overwrite', 'Overwrite (µs)'),
                                              ('update', 'In-place update (µs)'),
                                              ('rename_over', 'Rename onto (µs)'), ('unlink_captured', 'Unlink (µs)'),
                                              ('retained_per_overwrite', 'Retained per overwrite (KiB)'),
                                              ('background_save', 'Background save, Opt (ms)'))))
W4M_SIZES = (('4k', '4 KiB'), ('1m', '1 MiB'))
W4M_BASELINES = ('NoCP', 'BranchFS', 'DeltaFS-core', 'ContextFS', 'CRAB')
W4M_STATISTICS = ('Each cell is the median over three complete repeats of a run\'s value (three significant digits): per-file times pool '
                  'every sample of the run\'s three passes, rates and per-call values take the median of its passes. Rates are 1e6 B/s over '
                  'a 32 MiB file in blocks of the column\'s size; write + sync is the sequential write, its fsync and a sync(2) together, since '
                  'a FUSE file system without fsync (BranchFS) reports success (w4m.csv also times fsync and sync apart). Metadata creates, '
                  'stats and unlinks 1,000 files of 4 KiB or 64 of 1 MiB; the history rows overwrite (open with truncation, the whole '
                  'file written), update in place (open without truncation, 4 KiB written at offset 0), rename onto or unlink 256 files of '
                  '4 KiB or 16 of 1 MiB that the checkpoint after an earlier call holds. The in-place update runs as a task of its own '
                  '(w4m-update: one call writes the files, then three passes update them, per path and size), on the same hosts, '
                  'one host per repeat; w4m.csv adds files of 32 and 256 MiB and its save wait and retained growth. Save wait is the wait for that call\'s own save: on a '
                  'synchronous configuration the call\'s own wait outside the model (in the tool, after it and in the request window, the '
                  'measured harness intervals deducted), where the method\'s save falls; on Opt the next call\'s wait at the RegenFS gate for '
                  'this call\'s save. Retained is the checkpoint growth over the call divided by its files. '
                  'n/a: not applicable; –: not measured (w4m.csv gives the reason).')


def significant(value, digits=3):
    """A number to DIGITS significant digits, with thousands separators: 0.172, 11.3, 1,830."""
    import math
    value = float(value)
    if not value:
        return '0'
    exponent = math.floor(math.log10(abs(value)))
    rounded = round(value, digits - 1 - exponent)
    if math.floor(math.log10(abs(rounded))) > exponent:    # 9.996 -> 10.0
        exponent += 1
    return f'{rounded:,.{max(0, digits - 1 - exponent)}f}'


def w4m_tables(root):
    """Tables M4a and M4b (the evaluation page's Table 4a and 4b) from tables/w4m.csv; none while it has no rows."""
    path = root / 'tables/w4m.csv'
    if not path.is_file():
        return []
    with path.open(newline='') as fp:
        cells = {(r['item'], r['method'], r['path'], r['size']): r for r in csv.DictReader(fp)}
    if not cells:
        return []

    def cell(item, method, where, size):
        r = cells.get((item, method, where, size))
        if r is None or r['value'] in (None, ''):
            return 'n/a' if r and (r.get('note') or '').startswith('not applicable') else '–'
        return significant(r['value']) + MARKS.get((item, method), '')

    # Footnote marks: Opt's zero save wait is measured, and CRAB's workspace is on another file system.
    MARKS = {('save_wait', 'RegenFS-Opt'): '¹'}

    def panels(columns, header, shown=lambda item, method: True):
        """One tabular: a group heading row per W4M_PANELS group, then its items; the block size is the lowest header level."""
        rows = []
        for title, items in W4M_PANELS:
            rows.append([title])
            rows += [[label] + [cell(item, *key) if shown(item, key[0]) else 'n/a' for key in columns]
                     for item, label in items if any(shown(item, key[0]) for key in columns)]
        return [Panel('', ['Item'] + [dict(W4M_SIZES)[size] for *_, size in columns], rows, header)]
    baselines = [(m, 'data', size) for m in W4M_BASELINES for size, _ in W4M_SIZES]
    agentsfs = [(arm, where, size) for arm in ('RegenFS-Base', 'RegenFS-Opt') for where in ('data', 'build') for size, _ in W4M_SIZES]
    paths = {'data': 'Persistent path data/', 'build': 'Sidecar path build/'}
    return [
        Table('M4a', 'Path microbenchmark: unprotected execution and the baselines',
              panels(baselines, [[('', 1)] + [(m + ('¹' if m == 'CRAB' else ''), len(W4M_SIZES)) for m in W4M_BASELINES]],
                     lambda item, m: item != 'background_save'),
              'W4m runs one engine operation per tool call. NoCP and the four baselines write through the persistent path data/. '
              + W4M_STATISTICS + ' BranchFS copies the whole tree at each save, so its retained bytes are that checkpoint\'s whole growth over the '
              'files. NoCP takes no checkpoint. Opt\'s background save is in Table M4b. ¹ CRAB\'s workspace is a ZFS dataset (compression '
              'off, 128 KiB records) on a file vdev, while NoCP writes to ext4 directly. A control run without checkpoints between the '
              'steps reproduces CRAB\'s faster 1 MiB writes, creates, unlinks, overwrites and rename-overs, so these cells reflect the '
              'file system, not CRAB\'s checkpointing: on ext4 a truncating overwrite or a rename over an existing file costs 0.3–0.5 ms '
              'more (auto_da_alloc), which ZFS does not show. CRAB\'s write + sync, in contrast, includes flushing the write-back its '
              'checkpoints between calls leave behind, which sync(2) covers.'),
        Table('M4b', 'Path microbenchmark: RegenFS on the persistent and the sidecar path',
              panels(agentsfs, [[('', 1), ('Base: synchronous save', 2 * len(W4M_SIZES)), ('Opt: asynchronous save, the full system', 2 * len(W4M_SIZES))],
                                [('', 1)] + [(paths[where], len(W4M_SIZES)) for _ in ('base', 'opt') for where in ('data', 'build')]],
                     lambda item, m: item != 'background_save' or m == 'RegenFS-Opt'),
              'data/ is the persistent path: a standalone engine, a writer RegenFS does not trust. build/ is the sidecar path: the same engine '
              'loaded into GNU make, a registered writer; make creates build/ in the first call and RegenFS admits it as one subtree route, so '
              'this rests on code make loads counting as make. Sidecar cells count only runs whose route check passed (build/ one subtree ADD in '
              'every generation, no PIN, no migration after the first call). ' + W4M_STATISTICS + ' Retained on the sidecar path includes each '
              'generation\'s fixed part (result file, directory blocks, generation manifest). Background save is the time of Opt\'s own save '
              'of the overwrite call, which runs during the model\'s turn (Base\'s is in the CSV). ¹ Measured, not missing: each of Opt\'s '
              'saves takes about as long as Base\'s (its background save row against Base\'s save wait), but it finished during the '
              'model\'s turn, so the next call never waited for it.'),
    ]


# Table M5 (the evaluation page's Table 5): one column per method that restores (RegenFS-Base and Opt); each measure
# followed by its breakdown in indented rows. Whether the restored tree matches the checkpoint is stated in
# the text, not in the table.
M5_METHODS = (('BranchFS', 'BranchFS'), ('DeltaFS-core', 'DeltaFS-core'), ('ContextFS', 'ContextFS'), ('CRAB', 'CRAB'),
              ('RegenFS-Base', 'RegenFS-Base'), ('RegenFS-Opt', 'RegenFS-Opt'))
# Poco's first window joins the scripted rollbacks as the fifth project; it shows once table5_rebuild has it.
M5_PROJECTS = ('fmt', 'git', 'ripgrep', 'zstd', 'poco')
M5_PROJECT_NAMES = {'poco': 'Poco'}
M5_GROUPS = tuple((g, GROUP_NAMES[g]) for g in ('compilation', 'maintenance', 'interpreted'))
# Builds that are slow before the rollback as well: BranchFS's git, ContextFS's zstd.
M5_SLOW_BUILDS = {('git', 'BranchFS'), ('zstd', 'ContextFS')}
SUB = '  '    # a row label that starts with it is indented under the row above


def seconds(value):
    """Seconds as the table shows them: two decimals below 1 s, else three significant digits."""
    return NA if value in (None, '') else number(value, 2) if float(value) < 1 else significant(value)


def count_words(n):
    """A small count in words, as the notes write it."""
    words = ('no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten', 'eleven', 'twelve')
    return words[n] if 0 <= n < len(words) else f'{n:,}'


def brief(value):
    """A build time: one decimal below 10 s, whole seconds above."""
    return NA if value in (None, '') else f'{float(value):.1f}' if float(value) < 10 else f'{float(value):,.0f}'


def middle_restore(restores, method):
    """(total s, the method's own restore s) of the method's middle scripted-rollback or W2 restore by its time until the agent resumes (the lower
    middle of an even count, as Fig 1 picks its run), so that the two parts of one restore add up to its total. The total is the
    restore less its measured harness and Pi intervals where the method has them (net_restore_ms: the drain, the owner's process
    start, the bridge's rebind, the worker's rebind and the session's navigation), else the restore as
    recorded. The method's own restore is its native restore, as Fig 3(d) draws it."""
    own = []
    for r in restores:
        if r['method'] == method and r['group'] in ('Rollback', 'W2') and r['native_ns']:
            total = float(r['net_restore_ms']) if r['net_status'] == 'ok' else int(r['restore_ns']) / 1e6
            own.append((total / 1000, int(r['native_ns']) / 1e9))
    own.sort()
    return own[(len(own) - 1) // 2] if own else None


def recovery_table(root):
    """Table M5. How long until the agent resumes after a rollback (the middle restore: the method's own restore plus resuming the
    agent)? What does the first build after the scripted rollback of each W4a project take? How often does the task complete without a
    rollback (W1, per group) and after one (W2, against the method's own W1 runs of the same tasks; how the rollback runs ended;
    RegenFS's rollbacks that left sidecar outputs out)?"""
    def read(name, folder='tables'):
        path = root / folder / (name + '.csv')
        if not path.is_file():
            return []
        with path.open(newline='') as fp:
            return list(csv.DictReader(fp))
    rec = {r['method']: r for r in read('table5_recovery')}
    timing = {r['method']: r for r in read('restore_compare') if r['workload'] == 'Rollback+W2'}
    rebuild = {(r['project'], r['method']): r for r in read('table5_rebuild')}
    completion = {(r['group'], r['method']): r for r in read('table5_completion')}
    # W2 on the maintenance and interpreted tasks, when it has run: table5_recovery's columns per group.
    by_group = {(r['group'], r['method']): r for r in read('table5_recovery_groups') if r.get('applicable') == 'True'}
    restores = read('restores', 'figures')
    methods = [m for m, _ in M5_METHODS]

    def per(f):
        return [f(m) for m in methods]
    rows = []
    # CRAB's mismatched restores: the zstd ones carry note ³.
    crab_differs = [r for r in restores if r.get('method') == 'CRAB' and r.get('equivalence') == 'differs']
    zstd_differs = [r for r in crab_differs if r.get('task') == 'w4:w4a-zstd']
    middle = {m: middle_restore(restores, m) for m in methods}
    if all(middle.values()):
        # Rounded once, so that the shown parts add up to the shown total.
        shown = {m: (round(total, 2), round(own, 2)) for m, (total, own) in middle.items()}
        dagger = lambda m: '†' if timing.get(m, {}).get('basis') == 'not_applicable' else ''
        rows += [['Until the agent resumes, s (the middle restore)'] + per(lambda m: f'{shown[m][0]:.2f}' + dagger(m)),
                 [SUB + "the method's own restore"] + per(lambda m: f'{shown[m][1]:.2f}'),
                 [SUB + 'resuming the agent'] + per(lambda m: f'{shown[m][0] - shown[m][1]:.2f}')]
    projects = [p for p in M5_PROJECTS if p != 'poco' or any(project == p for project, _ in rebuild)]
    if rebuild:
        def build(project, m):
            r = rebuild.get((project, m))
            mark = ('¹' if (project, m) in M5_SLOW_BUILDS else '') + ('³' if zstd_differs and (project, m) == ('zstd', 'CRAB') else '')
            return brief(r['first_build_s']) + mark if r else NA

        def span(m):
            values = [float(rebuild[p, m]['first_build_s']) for p in projects if (p, m) in rebuild and rebuild[p, m]['first_build_s']]
            return (f'{brief(min(values))}–{brief(max(values))}' + ('²' if m.startswith('RegenFS') else '')) if values else NA
        rows.append(['First build after a W4a rollback, s'] + per(span))
        rows += [[SUB + M5_PROJECT_NAMES.get(project, project)] + per(lambda m, p=project: build(p, m)) for project in projects]
    if completion:
        rows.append(['Completion without a rollback, W1 (%)'])
        for group, label in M5_GROUPS:
            nocp = completion.get((group, 'NoCP'), {})
            line = completion.get((group, methods[0]), {})
            rows.append([SUB + f"{label} ({line.get('tasks', '?')} tasks × {int(line.get('rows') or 0) // max(int(line.get('tasks') or 1), 1)} runs; "
                         f"NoCP {number(nocp.get('rate'), 1, 100)})"] + per(lambda m, g=group: number(completion.get((g, m), {}).get('rate'), 1, 100)))

    def before_after(r):
        if not r or r.get('baseline_rate_same_tasks') in (None, '') or r.get('delta_same_tasks_pp') in (None, ''):
            return NA
        before, change = float(r['baseline_rate_same_tasks']) * 100, float(r['delta_same_tasks_pp'])
        return f'{before:.1f} → {before + change:.1f}'

    def dropped(r):
        if not r or r.get('sidecar_dropped_rows') in (None, ''):
            return NA
        unknown = int(r['sidecar_dropped_unknown'] or 0)
        return f"{r['sidecar_dropped_success']}/{r['sidecar_dropped_rows']}" + (f' ({unknown} unknown)' if unknown else '')

    def w2_rows(label, lines, planned):
        """A group's W2 lines (one per method): without → after it, how the rollback runs ended, RegenFS's sidecar."""
        found = [SUB + f'{label} ({planned}): without → after it'] + per(lambda m: before_after(lines.get(m)))
        def ended(r):
            # A run whose model provider degraded upstream has no outcome; it is shown, so the four add up to the planned runs.
            degraded = int(r.get('upstream_degraded') or 0)
            return f"{r['success']}/{r['failed']}/{r['not_triggered']}" + (f' +{degraded}⁴' if degraded else '')
        found = [found, [SUB * 2 + 'rollback runs: passed / failed / not triggered'] + per(lambda m: ended(lines[m]) if m in lines else NA)]
        if any('sidecar_dropped_rows' in r for r in lines.values()):
            found.append([SUB * 2 + 'of which left sidecar outputs out: passed'] + per(lambda m: dropped(lines.get(m))))
        return found
    plan = rec[methods[0]]
    # W2 per task group: compilation from table5_recovery, maintenance and interpreted from
    # table5_recovery_groups once they have run, n/a until then.
    size = {g: completion.get((g, methods[0]), {}).get('tasks') for g, _ in M5_GROUPS}
    rows.append(['Completion after one rollback, W2 (%)'])
    rows += w2_rows(GROUP_NAMES['compilation'], rec, f"{size['compilation'] or plan['tasks_compared']} tasks, {plan['w2_rows']} planned rollbacks")
    ran_groups, reference = [], False
    for group in ('maintenance', 'interpreted'):
        lines = {m: r for (g, m), r in by_group.items() if g == group}
        if lines and any(int(r.get('w2_rows') or 0) for r in lines.values()):
            first = lines.get(methods[0]) or next(iter(lines.values()))
            rows += w2_rows(GROUP_NAMES[group], lines, f"{size[group] or '?'} tasks, {first['w2_rows']} planned rollbacks")
            ran_groups.append(group)
            reference = reference or any('reference' in (r.get('w1_source') or '') for r in lines.values())
        else:
            rows.append([SUB + f"{GROUP_NAMES[group]} ({size[group] or '?'} tasks): without → after it"] + ['n/a'] * len(methods))
    tasks = sorted({rec[m]['tasks_compared'] for m in methods}, key=int)
    # The paired task counts of every group that ran: compilation's alone reads as if they were all.
    paired = [('compilation', tasks)] + [(g, sorted({r['tasks_compared'] for (h, _), r in by_group.items() if h == g and r.get('tasks_compared')}, key=int))
                                         for g in ran_groups]
    pairs = ('–'.join(dict.fromkeys(tasks)) if not ran_groups else
             ', '.join(GROUP_NAMES[g] + ' ' + '–'.join(dict.fromkeys(t)) for g, t in paired if t)) + ' tasks'
    mismatch = ('' if not crab_differs else ', apart from ' + count_words(len(crab_differs)) + ' CRAB restore'
                + ('s' if len(crab_differs) > 1 else '') + (' of zstd³' if zstd_differs and len(zstd_differs) == len(crab_differs) else ''))
    note = ('Every restore operation of every method returned success. Checked file by file against its target checkpoint, '
            'every restored tree matched' + mismatch + '; RegenFS\'s differed only in sidecar outputs, which checkpoints leave out by '
            'design. The restore time is that of the '
            'middle scripted-rollback or W2 restore of each method, so its two parts add up: the method\'s own restore, then resuming the agent '
            'until it can call its next tool. The harness\'s and Pi\'s own parts are deducted (the drain, the controller\'s process start, the '
            'bridge\'s rebind, the worker\'s rebind and the session\'s navigation); what remains of resuming is RegenFS\'s controller restart '
            '(its mount and evidence recovery). † ContextFS and CRAB have '
            'no in-process parts to deduct, so their time is the restore as recorded. ')
    if rebuild:
        counts = sorted({int(r.get('first_build_n') or 0) for r in rebuild.values()} - {0})
        per_cell = ('one restore per cell' if counts == [1] else f'the median of {counts[0]} repeats per cell (min–max in table5_rebuild)'
                    if len(counts) == 1 else 'the median of each cell\'s ' + '–'.join(map(str, counts)) + ' repeats (min–max in table5_rebuild)'
                    if counts else '')
        poco = 'poco' in projects
        note += ('The first build follows the scripted rollback of each W4a project' + (', Poco included' if poco else '') +
                 ' (step 10 back to step 5)' + (', ' + per_cell if per_cell else '') + '; after it the tests passed for every method and project'
                 + (' (Poco builds its testsuite runners without running them)' if poco else '') + '. ¹ As slow before the rollback: on BranchFS every git build '
                 'took 74–1,013 s and on ContextFS every zstd build 21–28 s, since both run make serially (no FIFO for its jobserver) '
                 'and BranchFS slows as its checkpoints accumulate. ² RegenFS regenerates the sidecar outputs (object files, '
                 'libraries, linked programs) that the checkpoint left out; without the sidecar (Observe) the same build takes '
                 + '/'.join(brief(rebuild.get((p, 'RegenFS observe'), {}).get('first_build_s')) for p in projects) + ' s'
                 + (' (' + '/'.join(M5_PROJECT_NAMES.get(p, p) for p in projects) + ')' if poco else '') + '. ')
        if zstd_differs:
            calls = sorted({(r['stop'], r['target']) for r in zstd_differs})
            span_calls = (f' (from tool call {calls[0][0]} back to call {calls[0][1]})' if len(calls) == 1 else '')
            stop, target = (f'call {calls[0][0]}', f'call {calls[0][1]}') if len(calls) == 1 else ('the stop', 'the target call')
            n = len(zstd_differs)
            subject = ("³ It is CRAB's rollback" if n == 1 and len(crab_differs) == 1 else
                       '³ All ' + count_words(n) + " are CRAB's rollbacks" if n == len(crab_differs) else
                       '³ ' + count_words(n).capitalize() + (" of them is CRAB's rollback" if n == 1 else " of them are CRAB's rollbacks"))
            note += (subject + ' of the zstd project' + span_calls + (', in which eight source files came back' if n == 1 else
                     ', and each time the same eight source files came back') + ' '
                     'wrong (lib/zstd.h, programs/fileio.c and six others). CRAB restores a checkpoint by rolling its ZFS dataset back '
                     'while the dataset stays mounted. OpenZFS then resets each file\'s size to the snapshot\'s but keeps the file pages '
                     'it has cached, and on ZFS only files read through mmap have such pages. zstd is built with clang, which maps '
                     'source files of 16 KiB or more. The eight files are exactly those clang had mapped and that the steps after '
                     + target + ' rewrote in place. Each came back with its size at ' + target + ' but its bytes at ' + stop + ': cut short '
                     'where the file had grown, zero-filled where it had shrunk. Smaller sources and files clang does not read came back intact, '
                     'as did every file in the other projects, whose compilers (gcc, g++, rustc) read sources with read(). The tests still '
                     'passed because the snapshot also restored the files\' modification times, so make did not recompile them. ')
    waiting = [GROUP_NAMES[g] for g in ('maintenance', 'interpreted') if g not in ran_groups]
    so_far = ('on the Compilation, Maintenance and Interpreted tasks' if not waiting else
              'so far on the ' + ' and '.join(GROUP_NAMES[g] for g in ['compilation'] + ran_groups) + ' tasks; ' + ' and '.join(waiting)
              + (' are' if len(waiting) > 1 else ' is') + ' n/a until ' + ('they run' if len(waiting) > 1 else 'it runs'))
    note += ('Completion is the official verifier\'s pass or fail of each real task the LLM agent worked on. W1 runs every task without '
             'a rollback; W2 rolls back once, at a planned tool call (' + so_far + '), and pairs those runs with the method\'s own W1 '
             'runs of the same tasks (' + pairs + '). A rollback not triggered is a run that ended '
             'before its planned call, not a failed restore' + ('; ⁴ +n counts runs whose model provider degraded upstream, which have no '
             'outcome and stay out of the rates' if any(int(r.get('upstream_degraded') or 0) for r in list(rec.values()) + list(by_group.values())) else '')
             + '. Rates average the runs within a task, then the tasks; the differences and their task-bootstrap '
             'intervals, and the Greenfield tasks, are in the full Table 5.'
             + (' The Maintenance and Interpreted W2 runs pair with the published W1 runs of their tasks, which ran on an earlier source version.'
                if reference else ' The Maintenance and Interpreted W2 runs ran on a later source version than the W1 runs they pair with.'
                if ran_groups else ''))
    return Table('M5', 'Rollback: how long until the agent resumes, what the next build costs, and whether the task completes',
                 [Panel('', ['Measure'] + [label for _, label in M5_METHODS], rows)], note)


def tables(root):
    def read(name):
        with (root / 'tables' / (name+'.csv')).open(newline='') as fp:
            return list(csv.DictReader(fp))

    task_groups = collections.defaultdict(str, {r['task']:r['group'] for r in read('table3_tasks')})
    tasks = read('table1')
    sources = ['Terminal-Bench', 'SWE-bench Verified; SWE-Marathon', 'SWE-Marathon; Frontier-SWE', 'SWE-bench Verified']
    def recorded(rows):
        return sum(int(r['w2_rows']) for r in rows if r['method'] != 'all six methods' and r['w2_rows'])
    w2 = f"{recorded(read('table5_recovery'))} recorded runs across 6 methods"
    if (root / 'tables/table5_recovery_groups.csv').exists():    # W2 also on the maintenance and interpreted tasks 
        groups = read('table5_recovery_groups')
        counts = [(g, recorded([r for r in groups if r['group'] == g])) for g in ('compilation', 'maintenance', 'interpreted')]
        w2 = f'{sum(n for _, n in counts)} recorded runs across 6 methods (' + ', '.join(f'{GROUP_NAMES[g]} {n}' for g, n in counts if n) + ')'
    workload = []
    for group, source in zip(GROUPS, sources):
        group_rows = [r for r in tasks if task_groups[r['task']] == group]
        def span(key, scale=1):
            values = [float(r[key])*scale for r in group_rows if r[key]]
            return f'{min(values):.0f}–{max(values):.0f}' if values else NA
        workload.append([GROUP_NAMES[group], source, len(group_rows), span('tools'), span('seconds',1/60)])
    yield Table('1','Workloads and measurement scale',[
        Panel('Real tasks (W1)', ['Group','Task source','Tasks','Calls','Time (min)'],workload),
        Panel('Controlled workloads', ['Set','Unit of comparison','Design'],[
            ['W2','Seeded rollback in a real task',w2],
            ['W4a','Edit, incremental build, test','4 projects × 15 steps and Poco × 40 commits; 9 configurations × 3 runs'],
            ['W4b','File I/O, small files, clean builds','3 workloads × 9 configurations × 3 runs'],
            ['W4m','Data path, metadata and checkpointed-file history on persistent and sidecar paths','2 tasks of 49 and 25 calls × 9 configurations × 3 runs'],
            ['W4c','Write size, file count, history and rollback distance','Parameter sweeps; 3 timing repeats'],
            ['Rollback','Scripted restore and continuation','18 cases × 8 configurations; the 4 build cases 3 times']])],
        'W1 calls and time are the range across tasks on the first selected NoCP repetition; time excludes measured harness intervals. Compilation tasks deliver natively compiled code or binaries; Maintenance tasks fix or extend existing projects; Greenfield tasks implement a compiled program from scratch; Interpreted comprises three Python projects without native extensions: pytest, SymPy and Pylint. The 25 individual task measurements and workload definitions accompany the artifact.')

    yield Table('2','What each method saves and when it can resume',[
        Panel('', ['Method','Save trigger and scheduling','Retained state and native restore'],[
            ['NoCP','Unprotected execution','Reference execution'],
            ['BranchFS','After each mutating tool','Copy visible tree; copy target tree on restore'],
            ['DeltaFS-core','After each mutating tool; wait for quiescence and pending work','Retain overlay layers; switch to target stack'],
            ['ContextFS','Before a mutating tool, at the end of a mutating turn, and on resume','Content-addressed files; navigate using extension metadata'],
            ['CRAB','Inspector and scheduler select changed request windows','ZFS snapshots and CRIU process images; restore both'],
            ['RegenFS-Base','After each mutating tool; save before next model request','Switch persistent layers; discard rebuildable sidecar history'],
            ['RegenFS-Opt','Overlap save with inference; gate the next tool','Same state and restore semantics as Base']])],
        'A mutating tool is bash, write or edit. ContextFS keeps metadata for the most recent 50 checkpoints; CAS objects have their own lifetime. Its logical current view differs from physical retained bytes. CRAB accounts for both its file and process domains.')

    yield Table('3','End-to-end time relative to unprotected execution',[
        Panel('', ['Method','Paired tasks','Time / NoCP','95% CI'],[
            [r['method'],r['tasks'],number(r['median_ratio'],2),interval(r)] for r in read('table3')])],
        'Within each task we divide mean method time by mean NoCP time; the table gives the median task ratio and task-bootstrap interval. The frozen overhead criterion requires the upper limit to be at most 1.15. The time is the agent\'s run: the setup before it (such as CRAB\'s sandbox copy) and the scoring and cleanup after it are left out, and measured harness intervals are deducted; model time remains.')

    a = collections.defaultdict(str, {(r['project'],r['method'],r['metric']):r['value'] for r in read('table4a')})
    ablation=[]
    for project in sorted({p for p,_,_ in a}, key=lambda p: (p == 'poco', p)):    # Poco (W4d's first window) last, as in Fig 2
        for arm in ARMS:
            def val(key,places=1,scale=1):return number(a[project,arm,key],places,scale)
            ablation.append([('Poco' if project == 'poco' else project) if arm==ARMS[0] else '',arm.removeprefix('RegenFS ').title() if arm!='NoCP' else arm,
                val('wait_median_ms'),val('wait_p95_ms'),val('extra_mb',3,0.001),val('tool_seconds'),val('rebuild_seconds')])
    yield Table('4a','Incremental-build ablation: retention, waiting and rebuild cost',[
        Panel('', ['Project','Configuration','P50 (ms)','P95 (ms)','Space (GB)','Tools (s)','Rebuild (s)'],ablation)],
        'P50/P95 refer to tool-call waiting; W4a reports three timing repeats per configuration. Rebuild is the first build after the separate scripted rollback. Persistent saves all file history; Observe adds writer observation, Base adds sidecar routing, and Opt overlaps saving with inference.')

    b=cells(((r['method'],r['item']),r) for r in read('table4b'))
    builds=[]
    # Poco joined W4b's build task on: its row appears once the CSVs hold it.
    for project in ('git','rg','fmt','zstd')+(('poco',) if any(item=='poco-full' for _,item in b) else ()):
        vals=[b[arm,project+'-full'] for arm in ARMS[1:]]
        # Tests that timed out in at least half of the passes: the status, not a ratio.
        builds.append([{'rg':'ripgrep','poco':'Poco'}.get(project,project)]+[r.get('status') or f"{number(r['value'],2)} {interval(r)}" for r in vals])
    small=[]
    for count in (1000,10000,100000):
        for op in ('create','delete'):
            small.append([f'{count//1000}k',op]+[number(b[arm,f'small-{op}-{count}']['value'],2) for arm in ARMS[1:]])
    yield Table('4b','In-command overhead on controlled file paths',[
        Panel('Clean build + test: time / NoCP [95% CI]', ['Project','Persistent','Observe','Base','Opt'],builds),
        Panel('Small-file operation: time / Persistent',['Files','Operation','Persistent','Observe','Base','Opt'],small)],
        'Each build and its tests run within a single tool call. Small-file ratios divide reported medians; per-repeat samples for their intervals are unavailable. The CSV also includes the 3k and 30k sweep points.')

    yield sidecar_table(read('table4c'))

    completion=cells(((r['method'],r['group']),r) for r in read('table5_completion'))
    rec=read('table5_recovery')
    methods=[r['method'] for r in rec if r['method']!='all six methods']
    resume={r['method']:r for r in read('table5_resume')}
    long=cells(((r['method'],r['task'].split(':')[-1]),r) for r in read('table5_long') if r['counted']=='True')
    w1=[]
    for m in methods:
        def direct(g):
            r=completion[m,g]
            return f"{number(r['rate'],1,100)} {interval(r,scale=100,places=1)}"
        def score(task):
            r=long[m,task]
            return number(r['raw_score'],3) if r['raw_score'] else {'storage_exhausted':'Disk limit','budget_exhausted':'Budget'}.get(r['acceptance'],NA)
        w1.append([m,direct('compilation'),direct('maintenance'),direct('interpreted'),score('zstd-decoder'),score('lua-native-compiler')])
    paired=[];oracle=[]
    for r in rec:
        m=r['method']
        if m=='NoCP':
            paired.append([m]+[NA]*6);oracle.append([m]+[NA]*6);continue
        if r['baseline_rate_same_tasks'] and r['delta_same_tasks_pp']:
            baseline=float(r['baseline_rate_same_tasks'])*100;delta=float(r['delta_same_tasks_pp'])
            rates=[f'{baseline:.1f}',f'{baseline+delta:.1f}',f'{delta:+.1f}']
        else:    # no task with a known outcome on both sides (a partial package)
            rates=[NA]*3
        paired.append([m,r['tasks_compared'],f"{r['restored_rows']}/{r['w2_rows']}",*rates,interval(r,'delta_ci_low','delta_ci_high',places=1)])
        if m in resume:
            u=resume[m];oracle.append([m,r['exact'],r['exact_except_sidecar'],r['differs'],u['redo_rows'],number(u['tools_to_row_end_median'],1),number(u['redo_ratio_median'],2)])
    yield Table('5','Task completion, file-state recovery and work after rollback',[
        Panel('A. Direct execution (W1): completion % [95% CI]; Greenfield task scores on their original scales',
              ['Method']+[GROUP_NAMES[g] for g in ('compilation','maintenance','interpreted')]+['zstd','Lua'],w1),
        Panel('B. Matched W1 and W2 Compilation tasks: completion after one triggered rollback',
              ['Method','Tasks','Restored / planned','Direct (%)','Rollback (%)','Diff. (pp)','95% CI (pp)'],paired),
        Panel('C. File check of every restore (all W2 groups and the scripted rollbacks); work after the rollback (W2 Compilation runs)',
              ['Method','Exact','Except sidecar','Differs','Redo n','Calls to end','Redo ratio'],oracle)],
        'Rates first average known outcomes within task, then across tasks. B uses the intersection of tasks with known outcomes on both sides; intervals on differences resample tasks. The pooled row groups observations by task across methods. Lua has a continuous score; disk exhaustion has no official score. In C, except sidecar means exact persistent state with permitted rebuildable omissions; differs is an observed mismatch. Calls to end and redo ratio are medians; redo divides subsequent calls by lost calls. A task score and a file oracle qualify different outcomes.')


def storage_table(root):
    with (root/'figures/space_parts.csv').open(newline='') as fp:
        selected=cells(((r['workload'].split('w4a-',1)[1],r['method']),r) for r in csv.DictReader(fp)
                       if r['workload'].startswith('w4a w4:w4a-'))
    rows=[]
    for project in sorted({p for p,_ in selected}):
        crab=selected[project,'CRAB']
        fs,process,meta,total=[float(crab['stack_'+k+'_mb']) if crab['stack_'+k+'_mb'] else None for k in ('filesystem','process','metadata','total')]
        if total is not None and abs(fs+process+meta-total)>1e-6:raise ValueError(f'Inconsistent CRAB stack: {project}')
        # Percent and metadata remain available in the plot data; the four columns
        # answer the two cross-method questions at filesystem and full-system scope.
        rows.append([project,number(selected[project,'RegenFS persistent']['stack_total_mb'],3,.001),
                     number(selected[project,'RegenFS-Opt']['stack_total_mb'],3,.001),
                     number(fs,3,.001),number(process,3,.001),number(total,3,.001)])
    return Table('S','End-of-run storage on incremental builds (GB)',[
        Panel('', ['Project','Persistent','Opt','CRAB files','CRAB processes','CRAB total'],rows)],
        'Companion to Fig. 2. Each method contributes the observed middle run by total retained growth, among three repeats. CRAB files measure ZFS dataset and snapshot growth; process images measure external CRIU storage. CRAB total includes metadata (0.002–0.004 GB after rounding). Persistent and Opt report RegenFS file storage.')

def depth(label):
    """How far a row label is indented: one level per SUB it starts with."""
    label=str(label)
    return (len(label)-len(label.lstrip(' ')))//len(SUB)


def render_html(t):
    s=f'<section class="manuscript" id="table{t.number}"><h2>Table {t.number}. {escape(t.title)}</h2>'
    if t.number=='S':s=s.replace('Table S.','Fig. 2 companion.')
    for p in t.panels:
        if p.title:s+=f'<h3>{escape(p.title)}</h3>'
        s+='<div class="tablewrap"><table><thead>'
        for level in p.header or []:
            assert sum(span for _,span in level)==len(p.columns), t.number
            s+='<tr class="span">'+''.join(f'<th colspan="{span}">{escape(label)}</th>' if span>1 else f'<th>{escape(label)}</th>' for label,span in level)+'</tr>'
        s+='<tr>'+''.join(f'<th>{escape(h)}</th>' for h in p.columns)+'</tr></thead><tbody>'
        for r in p.rows:
            if len(r)==1:    # a group heading across the table
                s+=f'<tr class="group"><th colspan="{len(p.columns)}">{escape(r[0])}</th></tr>'
                continue
            assert len(r)==len(p.columns), t.number
            level=depth(r[0])
            first=f'<td class="sub{level if level>1 else ""}">{escape(r[0].strip())}</td>' if level else f'<td>{escape(str(r[0]))}</td>'
            s+='<tr>'+first+''.join(f'<td>{escape(str(v))}</td>' for v in r[1:])+'</tr>'
        s+='</tbody></table></div>'
    return s+f'<p class="tnote">{escape(t.note)}</p></section>'


def tex(s):
    return ''.join({'&':r'\&','%':r'\%','_':r'\_','#':r'\#','—':'---','–':'--','×':r'$\times$','µ':r'$\mu$','†':r'$^{\dagger}$','→':r'$\rightarrow$','↑':r'$\uparrow$','↓':r'$\downarrow$','¹':r'$^{1}$','²':r'$^{2}$','³':r'$^{3}$','⁴':r'$^{4}$'}.get(ch,ch) for ch in str(s))


def render_tex(t):
    lines=[r'\begin{table*}[t]',r'\centering\small',r'\caption*{\textbf{Table '+t.number+'.} '+tex(t.title)+'}']
    for p in t.panels:
        if p.title:lines.append(r'\par\smallskip\textit{'+tex(p.title)+r'}\par')
        # Full-width flexible prose columns keep mechanism descriptions inside the measure.
        specs=('lXX' if t.number=='2' or t.number=='1' and len(p.columns)==3 else
               'lXrrr' if t.number=='1' else 'X'+'r'*(len(p.columns)-1))
        lines.extend([r'\begingroup\setlength{\tabcolsep}{3pt}',
                      r'\begin{tabularx}{\textwidth}{@{}'+specs+r'@{}}\toprule'])
        for level in p.header or []:
            cells,rules,first=[],[],1
            for label,span in level:
                cells.append(r'\multicolumn{%d}{c}{%s}'%(span,tex(label)) if span>1 else tex(label))
                if label and span>1:rules.append(r'\cmidrule(lr){%d-%d}'%(first,first+span-1))
                first+=span
            lines.append(' & '.join(cells)+r' \\ '+' '.join(rules))
        lines.append(' & '.join(map(tex,p.columns))+r' \\ \midrule')
        for i,r in enumerate(p.rows):
            if len(r)==1:    # a group heading across the table
                lines.append((r'\addlinespace ' if i else '')+r'\multicolumn{%d}{@{}l}{\textit{%s}} \\'%(len(p.columns),tex(r[0])))
            else:
                label=(r'\quad '*depth(r[0]))+tex(r[0].strip())
                lines.append(' & '.join([label]+[tex(v) for v in r[1:]])+r' \\')
        lines.extend([r'\bottomrule\end{tabularx}\endgroup\par'])
    if t.number=='S':lines[2]=lines[2].replace('Table S.', 'Fig. 2 companion.')
    return '\n'.join(lines+[r'\smallskip\begin{minipage}{\textwidth}\footnotesize '+tex(t.note)+r'\end{minipage}',r'\end{table*}',''])


CSS = """body{max-width:960px;margin:1.5rem auto;padding:0 1rem;color:#172621;background:white;font:16px Georgia,serif}
nav{display:flex;flex-wrap:wrap;gap:1rem}a{color:#165b4b}.manuscript{margin:2.2rem 0 3rem}.manuscript h2{font:600 1.18rem Georgia,serif;margin:.8rem 0}.manuscript h3{font:italic 1rem Georgia,serif;margin:.9rem 0 .3rem}
.tablewrap{overflow-x:auto}.manuscript table{border-collapse:collapse;width:100%;border-top:1.8px solid;border-bottom:1.8px solid;font: .91rem/1.32 Georgia,serif;font-variant-numeric:tabular-nums}
.manuscript td,.manuscript th{padding:.25rem .5rem;text-align:right;white-space:normal;border:0}.manuscript thead{border-bottom:1px solid}
.manuscript th:first-child,.manuscript td:first-child,#table2 td,#table2 th,#table1 td:nth-child(2){text-align:left}
.manuscript tr:nth-child(even),.manuscript th{background:transparent}.tnote{font-size:.85rem;line-height:1.4;margin:.6rem 0 0}
.manuscript tr.group th{text-align:left;font-style:italic;padding-top:.6rem}.manuscript td.sub{padding-left:1.6rem}.manuscript td.sub2{padding-left:3.2rem}.manuscript tr.span th{text-align:center}
@page{size:A4;margin:16mm}@media print{body{max-width:none;margin:0;padding:0;font-size:10pt}nav,header{display:none}.manuscript{break-before:page;margin:0}.manuscript:first-of-type{break-before:auto}.manuscript table{font-size:9pt}.manuscript td,.manuscript th{padding:2.5pt 3pt}.tnote{font-size:8pt}.tablewrap{overflow:visible}}"""


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--results',type=Path,default=ROOT/'results')
    parser.add_argument('--out',type=Path,required=True)
    a=parser.parse_args();a.out.mkdir(exist_ok=True,parents=True)
    measures=list(tables(a.results))
    # W4m's tables follow Table 4c when tables/w4m.csv has rows.
    place=next(i for i,t in enumerate(measures) if t.number=='4c')+1
    measures[place:place]=w4m_tables(a.results)
    # Table M5 (the page's Table 5) follows the full Table 5.
    measures.insert(next(i for i,t in enumerate(measures) if t.number=='5')+1, recovery_table(a.results))
    measures.append(storage_table(a.results))
    markup='\n'.join(map(render_html,measures))
    nav=' '.join(f"<a href='#table{t.number}'>{'Storage' if t.number=='S' else 'Table '+t.number}</a>"  for t in measures)
    (a.out/'tables.html').write_text('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RegenFS evaluation tables</title><style>'+CSS+'</style><header><h1>RegenFS evaluation tables</h1><p>Complete original tables.</p></header><nav>'+nav+'</nav><main>'+markup+'</main></html>')
    for t in measures:(a.out/f'table{t.number}.tex').write_text(render_tex(t))


if __name__=='__main__':
    main()
