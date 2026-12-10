#!/usr/bin/env python3
"""W4m path microbenchmark: one step per tool call, the step tables, the summary.
Every count and size of the benchmark is here, and generate.py writes each task's table into its w4.json. Two tasks
share the engine and this driver:

paths (w4m-paths): call 1 builds two identical trees, data/ with the standalone engine (/opt/w4/w4m-io, a foreign
writer: the persistent path) and build/ with the same engine loaded into GNU make (/opt/w4/w4m.mk, make a registered
writer: RegenFS admits the directory make created as one subtree route, the sidecar path). Then three passes of
sixteen calls, each on one path and one size: data path and metadata (dpmd), then overwrite, rename onto and unlink
of files the checkpoint after an earlier call holds (hist). The paths swap their order every pass.

update (w4m-update): call 1 builds the two trees of the update files the same way (both engines, make creating
build/), then three passes of eight calls, each on one path and one size: an in-place update of every file of that
size (opened read-write without truncation, 4 KiB written at offset 0). Every file was written by an earlier call
(call 1, then the same path and size of the previous pass), so the checkpoint after that call holds it.

A step writes its result to /app/w4m/results/NN.json; `summary` prints them all as one W4M_RESULTS line for the
verifier log and fails when a step is missing or failed.

    w4m.py [--table paths|update] step N
    w4m.py [--table paths|update] summary
"""
import argparse
import json
from pathlib import Path
import subprocess

APP = Path('/app')
ENGINE = '/opt/w4/w4m-io'
MAKEFILE = '/opt/w4/w4m.mk'
PATHS = ('data', 'build')    # data/: the standalone engine (persistent path); build/: make's loaded engine (sidecar path)
SIZES = {'1m': 1 << 20, '4k': 4096}    # a block of the data path, a file of metadata and history; the steps' order
DATA_BYTES = 32 << 20    # F: the data path's file
METADATA_FILES = {'4k': 1000, '1m': 64}
HISTORY_FILES = {'4k': 256, '1m': 16}
HISTORY_OPS = ('overwrite', 'rename', 'unlink')
SETS = ('o', 'r', 'u1', 'u2', 'u3')    # per size: overwritten, renamed onto, unlinked in pass 1, 2, 3
PASSES = 3
# The update task: the history sizes, then two larger ones (CSV only) to show whether the time grows with the file.
UPDATE_SIZES = {'1m': 1 << 20, '4k': 4096, '32m': 32 << 20, '256m': 256 << 20}    # the steps' order
UPDATE_FILES = {'4k': 256, '1m': 16, '32m': 4, '256m': 2}
UPDATE_BYTES = 4096    # what an update writes, at offset 0
UPDATE_SET = 'p'
TABLES = ('paths', 'update')
CALLS = {'paths': 49, 'update': 25}    # the tool calls of each table


def order(number):
    """The paths of a pass: data first in odd passes, build first in even ones."""
    return PATHS if number % 2 else PATHS[::-1]


def steps(table='paths'):
    """The tool calls of TABLE: the setup, then per pass its measurements (paths: dpmd for each size and path, then
    each history op; update: the update of each size and path); files is the metadata, history or update files a call
    writes or removes."""
    rows = [dict(step=1, label='setup', group='setup', op='setup', path=None, size=None, files=None, **{'pass': 0})]
    for number in range(1, PASSES + 1):
        if table == 'update':
            work = [('hist', 'update', size, path) for size in UPDATE_SIZES for path in order(number)]
        else:
            work = [('dpmd', 'dpmd', size, path) for size in SIZES for path in order(number)]
            work += [('hist', op, size, path) for op in HISTORY_OPS for size in SIZES for path in order(number)]
        for group, op, size, path in work:
            label = '.'.join(([group] if group != op else []) + [op, path, size, 'p%d' % number])
            files = UPDATE_FILES[size] if op == 'update' else (METADATA_FILES if group == 'dpmd' else HISTORY_FILES)[size]
            rows.append(dict(step=len(rows) + 1, label=label, group=group, op=op, path=path, size=size, files=files, **{'pass': number}))
    return rows


def writer(table, entry):
    """The earlier call that last wrote the files ENTRY changes: call 1 for the first pass, otherwise the call of the
    previous pass on the same set (overwrite, rename onto and update reuse their files; unlink takes a set no call
    has touched since call 1)."""
    if entry['op'] in ('setup', 'dpmd'):
        return None
    if entry['op'] == 'unlink' or entry['pass'] == 1:
        return 1
    same = [e['step'] for e in steps(table) if (e['op'], e['path'], e['size'], e['pass']) == (entry['op'], entry['path'], entry['size'], entry['pass'] - 1)]
    return same[0]


def check(table):
    """The table's counts and order, or ValueError: the calls of CALLS, every measurement on its path and size once
    per pass, and every changed file written by an earlier call."""
    rows = steps(table)
    if len(rows) != CALLS[table] or [e['step'] for e in rows] != list(range(1, len(rows) + 1)):
        raise ValueError('w4m %s: %d calls, expected %d' % (table, len(rows), CALLS[table]))
    measured = [(e['op'], e['path'], e['size'], e['pass']) for e in rows[1:]]
    if len(set(measured)) != len(measured):
        raise ValueError('w4m %s: a measurement repeats in a pass' % table)
    for entry in rows[1:]:
        earlier = writer(table, entry)
        if earlier is not None and not 1 <= earlier < entry['step']:
            raise ValueError('w4m %s: call %d changes files no earlier call wrote' % (table, entry['step']))
    return rows


def arguments(entry, path, table='paths'):
    """The engine's command line for one path of a step."""
    root, size, number = APP / path, entry['size'], entry['pass']
    if entry['op'] == 'setup' and table == 'update':
        groups = ','.join('h%s:%d:%d' % (size, UPDATE_FILES[size], UPDATE_SIZES[size]) for size in ('4k', '1m', '32m', '256m'))
        return ['setup', str(root), UPDATE_SET, groups]
    if entry['op'] == 'setup':
        groups = ','.join('h%s:%d:%d' % (size, HISTORY_FILES[size], SIZES[size]) for size in ('4k', '1m'))
        return ['setup', str(root), ','.join(SETS), groups]
    if entry['op'] == 'dpmd':
        return ['dpmd', str(root), str(SIZES[size]), str(DATA_BYTES), str(entry['files']), str(SIZES[size]), str(number)]
    if entry['op'] == 'update':
        directory = root / ('h' + size) / UPDATE_SET
        return ['update', str(directory), str(entry['files']), str(UPDATE_BYTES), str(UPDATE_SIZES[size]), str(number)]
    directory = root / ('h' + size) / ({'overwrite': 'o', 'rename': 'r'}.get(entry['op']) or 'u%d' % number)
    return [entry['op'], str(directory), str(entry['files'])] + ([] if entry['op'] == 'unlink' else [str(SIZES[size])]) + [str(number)]


def engine(entry, path, table='paths'):
    """One engine run: data/ with the standalone engine, build/ through make. Its JSON line, with the path and exit."""
    args = arguments(entry, path, table)
    command = (['make', '-s', '--no-print-directory', '-f', MAKEFILE, 'W4M=' + ' '.join(args)] if path == 'build'
               else [ENGINE] + args)
    done = subprocess.run(command, cwd=APP, capture_output=True, text=True)
    lines = [line for line in done.stdout.splitlines() if line.startswith('{')]
    try:
        result = json.loads(lines[-1]) if lines else {}
    except ValueError:
        result = {}
    result.update(path=path, exit=done.returncode,
                  ok=done.returncode == 0 and result.get('schema') == 'w4m-io-v1' and result.get('errors') == 0)
    if not result['ok']:
        result['stderr'] = done.stderr[-2000:]
    return result


def step(number, table='paths'):
    rows = steps(table)
    if not 1 <= number <= len(rows):
        raise SystemExit('w4m: no step %d (1-%d)' % (number, len(rows)))
    entry = rows[number - 1]
    results = [engine(entry, path, table) for path in (PATHS if entry['op'] == 'setup' else [entry['path']])]
    record = dict(entry, schema='w4m-step-v1', results=results, ok=all(r['ok'] for r in results))
    directory = APP / 'w4m/results'
    directory.mkdir(parents=True, exist_ok=True)
    temporary = directory / ('%02d.json.tmp' % number)
    temporary.write_text(json.dumps(record, separators=(',', ':')) + '\n')
    temporary.replace(directory / ('%02d.json' % number))
    print('W4M step %d %s: %s' % (number, entry['label'], 'ok' if record['ok'] else 'FAILED ' + '; '.join(
        '%s exit %s %s' % (r['path'], r['exit'], r.get('error') or r.get('stderr', '').strip()[-200:]) for r in results if not r['ok'])))
    return 0 if record['ok'] else 1


def summary(table='paths'):
    """Every step's record in one W4M_RESULTS line; exit 1 when one is missing, another step's or failed."""
    found = []
    for entry in steps(table):
        path = APP / 'w4m/results' / ('%02d.json' % entry['step'])
        record = json.loads(path.read_text()) if path.is_file() else dict(entry, results=[], ok=False, missing=True)
        found.append(record if record.get('label') == entry['label'] else dict(entry, results=[], ok=False, mismatch=True))
    complete = all(record['ok'] for record in found)
    print('W4M_RESULTS ' + json.dumps(dict(schema='w4m-v1', steps=found, complete=complete), separators=(',', ':')))
    return 0 if complete else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--table', choices=TABLES, default='paths')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('step').add_argument('number', type=int)
    commands.add_parser('summary')
    args = parser.parse_args(argv)
    return step(args.number, args.table) if args.command == 'step' else summary(args.table)


if __name__ == '__main__':
    raise SystemExit(main())
