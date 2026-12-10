#!/usr/bin/env python3
"""The experiment catalog (configs/experiments.json by default, any file with --catalog): what the evaluation runs.

A block is a matrix of tasks x methods x repeats, and for a route-policy experiment x policies x capacities. Each
combination is one entry, one run, named by the block's id template, for example w1.sqlite-with-gcov.crab.r2 or
d33.ripgrep.m2.c48.r1. {task} is the task's name in "task_names" (Poco's first window, w4:w4d-poco-w1, is poco), else
the task identity after its suite, without the block's strip prefix.

Entries are in run order: block by block, repeat by repeat, task by task (capacity by capacity), and within that the
methods (and policies) in the order the seed gives (sha256 of seed|task|repeat|system|arm[|policy|capacity]), as the
formal W1 and W4 rows always ran. A block's comparison group holds its group dimensions fixed; the others vary in it.

At run time the entries are rows of batches: one batch per block, and per policy and capacity for a policy block,
named by the block's campaign (w1-short, w4a-build, policy-m2-c48, ...), the name figures.py groups by. A batch's rows
share the block's purpose, recovery, template and route policy (evaluation.materialize_plan); the guest builds them
from this file in the committed source and the entry ids it is sent (vm_batch_prepare).

The file: "methods" (token -> [system, arm]); "templates" (the directory of the templates and profiles it names,
relative to the file); "task_options" (task identity prefix -> preparation options); "task_names" (task identity ->
its name in entry ids, for a task the strip prefixes do not name well); "blocks", each with name, campaign,
id, purpose, tasks, methods, repeats, group and optionally policies and capacities, strip, recovery (a scripted one
takes each task's restores from benchmark/w4), template (default default.template.json), evaluation_execution,
bash_timeout_seconds, evaluation (extra evaluation metadata, e.g. a test phase), order_seed, minutes (plan's estimate
per entry: a number, or {id glob: minutes} where the first glob that matches an entry's id gives its estimate, '*' the
rest), work_disk_slot (true: the block's rows borrow the host's fixed work-disk file, run --work-disk-slot; a
ledger holds such entries only or none) and reports (which CSV step list its batches go to: main or policy).
"renamed" maps the names runs recorded before to the catalog's: batches (w4-scale-rb -> w4s-distance; a
dated formal cohort loses its date), entry ids by prefix (e3a. -> rollback.) and task identities (w4:w4b2-fio ->
w4:w4b-fio); batch_name, entry_name and task_name apply it, and raw data keep what they recorded.

usage: experiments.py [--catalog FILE] [--filter GLOB]... [--ids FILE] [--groups]
"""
import argparse
import fnmatch
import functools
import hashlib
import json
import re
import sys
from collections import OrderedDict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / 'configs/experiments.json'
W4_TASKS = ROOT / 'benchmark/w4/catalog.json'
DEFAULT_TEMPLATE = 'default.template.json'
ORDER_SEED = 20261025
NAME_LIMIT = 22    # a batch name and a row number fit BranchFS's daemon socket path (sockaddr_un, 107 bytes)
DIMENSIONS = ('task', 'method', 'policy', 'capacity', 'repeat')
DATED = re.compile(r'-\d{8}-\d+$')    # a formal round's cohort: <batch>-<date>-<k>


@functools.lru_cache(maxsize=None)
def renames(path=CATALOG):
    """(batches, entries, tasks, route-policy campaigns, policies) of a catalog file's "renamed" and policy blocks."""
    data = json.loads(Path(path).read_text())
    renamed, policy = data.get('renamed') or {}, [b for b in data['blocks'] if b.get('policies')]
    return (renamed.get('batches') or {}, renamed.get('entries') or {}, renamed.get('tasks') or {},
            frozenset(b['campaign'] for b in policy), tuple(sorted({p for b in policy for p in b['policies']}, key=len, reverse=True)))


@functools.lru_cache(maxsize=None)
def batch_name(recorded, path=CATALOG):
    """The catalog's name of the batch a run recorded (its evaluation campaign id): without a formal round's date
    (w1-main-20261026-1 -> w1-short), under its new name where "renamed" gives one (w4-scale-rb -> w4s-distance), a
    route-policy batch as <campaign>-<policy>-c<limit> (w4d6-m2-r48 -> policy-m2-c48). Any other name stays as it is."""
    batches, _, _, campaigns, policies = renames(str(path))
    name = DATED.sub('', recorded or '')
    if name in batches:
        return batches[name]
    for policy in policies:
        found = re.fullmatch(r'(.+)-%s-[rc](\d+)' % re.escape(policy), name)
        if found and batches.get(found[1], found[1]) in campaigns:
            return '%s-%s-c%s' % (batches.get(found[1], found[1]), policy, found[2])
    return name


def entry_name(recorded, path=CATALOG):
    """The catalog's id of an entry id a run recorded (e3a.git.crab.r1 -> rollback.git.crab.r1)."""
    _, entries, _, _, _ = renames(str(path))
    old = next((o for o in sorted(entries, key=len, reverse=True) if (recorded or '').startswith(o)), None)
    return entries[old] + recorded[len(old):] if old else recorded


def task_name(recorded, path=CATALOG):
    """The catalog's identity of a task a run recorded (w4:w4b2-fio -> w4:w4b-fio)."""
    return renames(str(path))[2].get(recorded, recorded)


def order_key(seed, task, repeat, system, arm, policy=None, capacity=None):
    text = '%d|%s|%d|%s|%s' % (seed, task, repeat, system, arm or '')
    if policy is not None:
        text += '|%s|%d' % (policy, capacity)
    return hashlib.sha256(text.encode()).hexdigest()


def read_ids(path):
    """The ids or globs of a list file, one a line; # starts a comment; order and repeats are kept."""
    return [line.split('#', 1)[0].strip() for line in Path(path).read_text().splitlines() if line.split('#', 1)[0].strip()]


class Catalog:
    def __init__(self, path=CATALOG):
        self.path = Path(path).resolve()
        data = json.loads(self.path.read_text())
        self.methods = {name: (value[0], value[1]) for name, value in data['methods'].items()}
        self.templates = self.path.parent / data['templates']    # where its templates and profiles are
        self.task_options = data.get('task_options') or {}
        self.task_names = data.get('task_names') or {}
        self.blocks, self.entries, campaigns = OrderedDict(), OrderedDict(), set()
        for block in data['blocks']:
            for key in ('name', 'campaign', 'id', 'purpose', 'tasks', 'methods', 'repeats', 'group'):
                if key not in block:
                    raise ValueError('block %s has no %s' % (block.get('name'), key))
            if block['name'] in self.blocks or block['campaign'] in campaigns:
                raise ValueError('block %s: its name or campaign is used twice' % block['name'])
            if bool(block.get('policies')) != bool(block.get('capacities')):
                raise ValueError('block %s: policies and capacities go together' % block['name'])
            if not isinstance(block.get('work_disk_slot', False), bool):
                raise ValueError('block %s: work_disk_slot is true or false' % block['name'])
            unknown = [m for m in block['methods'] if m not in self.methods]
            if unknown or set(block['group']) - set(DIMENSIONS):
                raise ValueError('block %s: unknown method or group dimension: %s' % (block['name'], unknown or block['group']))
            self.blocks[block['name']] = block
            campaigns.add(block['campaign'])
            for entry in self.expand(block):
                if entry['id'] in self.entries:
                    raise ValueError('entry %s is in two blocks' % entry['id'])
                if len(entry['batch']) > NAME_LIMIT:
                    raise ValueError('batch name %s is longer than %d characters' % (entry['batch'], NAME_LIMIT))
                self.entries[entry['id']] = entry

    @staticmethod
    def minutes(block, entry):
        """The plan's estimate for one entry of the block: its minutes, or the first of its {glob: minutes} the id matches."""
        value = block.get('minutes', 30)
        if not isinstance(value, dict):
            return value
        found = next((m for glob, m in value.items() if fnmatch.fnmatchcase(entry, glob)), None)
        if found is None:
            raise ValueError('block %s: no minutes for %s (give "*")' % (block['name'], entry))
        return found

    def token(self, block, task):
        if task in self.task_names:
            return self.task_names[task]
        name = task.split(':', 1)[1]
        for prefix in block.get('strip') or ():
            if name.startswith(prefix):
                return name[len(prefix):]
        return name

    def expand(self, block):
        seed = block.get('order_seed', ORDER_SEED)
        for repeat in block['repeats']:
            for task in block['tasks']:
                for capacity in block.get('capacities') or [None]:
                    cell = []
                    for policy in block.get('policies') or [None]:
                        for method in block['methods']:
                            system, arm = self.methods[method]
                            if policy and system != 'agentsfs':
                                raise ValueError('block %s: a route policy applies to RegenFS only' % block['name'])
                            cell.append((order_key(seed, task, repeat, system, arm, policy, capacity), method, system, arm, policy))
                    for _, method, system, arm, policy in sorted(cell):
                        values = dict(task=self.token(block, task), method=method, policy=policy, capacity=capacity, repeat=repeat)
                        group = dict(values, **{k: '*' for k in values if k not in block['group']})
                        name = block['id'].format(**values)
                        yield dict(id=name, block=block['name'], task=task, method=method, system=system, arm=arm,
                                   policy=policy, capacity=capacity, repeat=repeat, group=block['id'].format(**group),
                                   batch=block['campaign'] + ('-%s-c%d' % (policy, capacity) if policy else ''),
                                   minutes=self.minutes(block, name),
                                   slot=block.get('work_disk_slot', False),
                                   row=dict(template=task.split(':', 1)[1] + '__' + system + ('-' + arm if arm else ''), system=system,
                                            arm=arm, block_id=task, repeat=repeat, order_seed=seed))

    def select(self, filters=(), ids=None):
        """The entries --filter and --ids name: the filters' in catalog order, then the list's in its own order with its
        repeats. A list line that names nothing is an error."""
        chosen = [i for i in self.entries if any(fnmatch.fnmatchcase(i, g) for g in filters)]
        for line in read_ids(ids) if ids else ():
            found = [i for i in self.entries if fnmatch.fnmatchcase(i, line)]
            if not found:
                raise ValueError('%s: %s names no entry of %s' % (ids, line, self.path))
            chosen += found
        return chosen

    def cohort(self, batch, ids):
        """(rows, protocol, template, task options) of one batch: what evaluation.materialize_plan and the task
        preparation take (vm_batch_prepare). Every id must be an entry of that batch."""
        entries = [self.entries[i] for i in ids]
        if not entries or any(e['batch'] != batch for e in entries):
            raise ValueError('batch %s: its entries must all belong to it' % batch)
        block = self.blocks[entries[0]['block']]
        protocol = dict(evaluation=dict(block.get('evaluation') or {}, campaign_id=batch, purpose=block['purpose']))
        recovery = block.get('recovery')
        if recovery and recovery['selection'].get('kind') == 'scripted' and 'task_restores' not in recovery['selection']:
            restores = {'w4:' + t['task_id']: t['restores'] for t in json.loads(W4_TASKS.read_text())['tasks']}
            tasks = sorted({e['task'] for e in entries})
            recovery = dict(recovery, selection=dict(recovery['selection'], task_restores={t: restores[t] for t in tasks}))
        if recovery:
            protocol['recovery'] = recovery
        for key in ('evaluation_execution', 'bash_timeout_seconds'):
            if key in block:
                protocol[key] = block[key]
        if entries[0]['policy']:
            protocol['agentfs_route_policy'] = dict(policy=entries[0]['policy'], route_limit=entries[0]['capacity'])
        load = lambda name: json.loads((self.templates / name).read_text())
        options = {}
        for e in entries:
            task = dict(crab=dict(dataset_prefix='afsexperiment/pi-harness-base/%s' % e['task'].split(':', 1)[1]))
            for prefix, value in self.task_options.items():
                if e['task'].startswith(prefix):
                    task.update({k: load(v) if k in ('template', 'execution_profile') else v for k, v in value.items()})
            options[e['task']] = task
        return [dict(e['row']) for e in entries], protocol, load(block.get('template', DEFAULT_TEMPLATE)), options

    def slot_refusal(self, ids, slot):
        """Why a queue cannot run with (slot) or without the host's fixed work-disk file, or None: the entries of a
        work_disk_slot block run on it only, every other entry on a new disk each row, so a ledger holds one kind."""
        marked = {}
        for i in ids:
            marked.setdefault(self.entries[i]['slot'], i)
        if len(marked) > 1:
            return ('%s borrows the host\'s fixed work-disk file (catalog work_disk_slot) and %s does not: run them in '
                    'separate ledgers' % (marked[True], marked[False]))
        if True in marked and not slot:
            return '%s borrows the host\'s fixed work-disk file (catalog work_disk_slot): add --work-disk-slot DIR' % marked[True]
        if False in marked and slot:
            return '%s makes a new work disk each row: run it without --work-disk-slot' % marked[False]
        return None

    def batches(self, ids):
        """{batch: [ids in queue order]} of a queue; a row's number is its place in its batch."""
        found = OrderedDict()
        for i in ids:
            found.setdefault(self.entries[i]['batch'], []).append(i)
        return found


def main(argv=None):
    parser = argparse.ArgumentParser(prog='benchmark/run.sh list', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--catalog', type=Path, default=CATALOG, help='the experiment catalog (default: configs/experiments.json)')
    parser.add_argument('--filter', action='append', default=[], help='an entry id glob (repeatable); without --filter or --ids, every entry')
    parser.add_argument('--ids', type=Path, help='a file of entry ids or globs, one a line')
    parser.add_argument('--groups', action='store_true', help='print id, block, batch and comparison group, tab-separated')
    args = parser.parse_args(argv)
    catalog = Catalog(args.catalog)
    ids = catalog.select(args.filter, args.ids) if args.filter or args.ids else list(catalog.entries)
    for i in ids:
        e = catalog.entries[i]
        print('\t'.join((i, e['block'], e['batch'], e['group'])) if args.groups else i)
    return 0


if __name__ == '__main__':
    sys.exit(main())
