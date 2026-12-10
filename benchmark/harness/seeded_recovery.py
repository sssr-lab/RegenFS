"""One seeded historical restore at an existing native boundary.

Host counters/receipts are outside restored task state. This path never invokes
registered task hooks or caller-generated checkpoints. Its independent oracle
records the workspace at the request boundary where a restore target's tools
had completed and compares the restored tree with it.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import random
import shutil
import threading
import time

from events import append_jsonl, atomic_json, seal_jsonl

TOOLS = frozenset(('read', 'write', 'edit', 'bash'))
# The methods that restore only files. After their native restore the agent
# resumes either in place, in the same Pi worker and task container, or, as
# before, by relaunching both (`relaunch`, kept for comparisons and
# as the fallback when the task container is not drained).
FILE_ONLY = ('agentsfs', 'branchfs', 'deltafs-core')
WORKER_RESUMPTIONS = ('in_process', 'relaunch')


def native_restore_ns(system, receipt):
    """The method's own restore time, from its receipt: RegenFS's
    managed restore command, the BranchFS daemon request, the DeltaFS-core
    restore command, CRAB's SDK restore, ContextFS's public tree navigation."""
    if system == 'agentsfs':
        return receipt.get('duration_ns')
    if system in ('branchfs', 'deltafs-core'):
        return (receipt.get('native') or {}).get('elapsed_ns')
    if system == 'crab':
        return (receipt.get('native_restore') or {}).get('elapsed_ns')
    return receipt.get('elapsed_ns')


def unattributed_part(parent):
    """The field of the remainder of one divided part of a restore's latency."""
    return 'unattributed_ns' if parent == 'restore_ns' else parent[:-len('_ns')] + '_unattributed_ns'


def restore_parts(started_ns, restored_ns, native, phases=None, timelines=None, values=None):
    """One restore's latency and its parts, every part the difference
    of two marks of the same monotonic clock: restore_ns = resumption_ns +
    native_restore_ns. phases: when each top-level part of a file-only method's
    restore ended, in order. timelines: the parts a driver timed itself within
    one part, {part: [[name, start_ns, end_ns], ...]}, a part possibly divided
    again. Every divided part equals the parts that segments lists for it plus
    its unattributed remainder, the gaps between them (unattributed_part).
    values: other measurements a driver took within a part (its fsyncs, say),
    kept beside the parts and never summed with them."""
    parts = dict(restore_ns=restored_ns-started_ns, native_restore_ns=native,
                 resumption_ns=restored_ns-started_ns-native if native is not None else None)
    if not phases:
        return parts
    timelines, segments = timelines or {}, {}

    def divide(parent, start, end, rows):
        previous, names = start, []
        for name, first, last in rows:
            if not (type(first) is int and type(last) is int and previous <= first <= last <= end):
                raise RuntimeError('restore part %s lies outside or out of order within %s' % (name, parent))
            if name == 'native_restore_ns':
                # The method's own restore, timed by its driver on this clock.
                if last - first != native:
                    raise RuntimeError("timed native restore differs from the method's receipt")
            elif name in parts:
                raise RuntimeError('restore part %s is timed twice' % name)
            else:
                parts[name] = last - first
            names.append(name)
            previous = last
            if name in timelines:
                divide(name, first, last, timelines[name])
        segments[parent] = names
        parts[unattributed_part(parent)] = (end - start) - sum(parts[name] for name in names)

    rows, previous = [], started_ns
    for name, mark in phases.items():
        rows.append([name, previous, mark])
        previous = mark
    divide('restore_ns', started_ns, restored_ns, rows)
    if set(timelines) - set(segments):
        raise RuntimeError('restore timeline divides no timed part: %s' % sorted(set(timelines) - set(segments)))
    for name, value in (values or {}).items():
        if name in parts:
            raise RuntimeError('restore value %s is also a part' % name)
        parts[name] = value
    parts['segments'] = segments
    return parts


def driver_timeline(timelines, part, result, values=None):
    """Record the parts a driver timed within one part of a restore, its own
    call being 'call' in the driver's result, and its other measurements."""
    timeline = result.get('timeline') if isinstance(result, dict) else None
    if timeline:
        timeline = dict(timeline)
        timelines[part] = timeline.pop('call')
        timelines.update(timeline)
        if values is not None and isinstance(result.get('values'), dict):
            values.update(result['values'])


def freeze_selection(spec):
    recovery = spec.get('recovery') or {}
    if 'selection' not in recovery:
        return spec
    selection = recovery['selection']
    if (set(recovery) - {'worker_resumption'} != {'enabled', 'boundary', 'selection'} or recovery['enabled'] is not True or
            recovery['boundary'] != 'tool' or not isinstance(selection, dict)):
        raise ValueError('invalid seeded-progress recovery selection')
    if recovery.get('worker_resumption', 'in_process') not in WORKER_RESUMPTIONS:
        raise ValueError('worker_resumption is in_process or relaunch')
    if selection.get('kind') == 'scripted':
        # A W4 script fixes every tool, so a restore is named by tool counts:
        # after the k-th completed tool, back to the point after the j-th.
        # Counts run on across restores, so each stop is after the previous one.
        if 'task_restores' in selection:
            # A cohort gives each task its own restores; the frozen row keeps its own.
            table = selection['task_restores']
            if set(selection) != {'kind', 'task_restores'} or not isinstance(table, dict) or spec.get('identity') not in table:
                raise ValueError('scripted task_restores must replace restores and name this task')
            selection = dict(kind='scripted', restores=table[spec['identity']])
            spec['recovery'] = dict(recovery, selection=selection)
        restores = selection.get('restores')
        if (set(selection) != {'kind', 'restores'} or not isinstance(restores, list) or not restores or
                any(not isinstance(pair, list) or len(pair) != 2 or any(type(value) is not int for value in pair) or
                    not 1 <= pair[1] < pair[0] for pair in restores) or
                any(earlier[0] >= later[0] for earlier, later in zip(restores, restores[1:]))):
            raise ValueError('scripted recovery restores are [after_tool, target_tool] pairs with increasing stops')
        return spec
    if (set(selection) - {'kind','seed','tool_window','tool_windows','target','max_restores','tool_count','target_tool_count'} or
            selection.get('kind') != 'seeded-progress' or selection.get('target') != 'after-tool' or
            type(selection.get('max_restores')) is not int or selection['max_restores'] != 1):
        raise ValueError('invalid seeded-progress recovery selection')
    identity, repeat = spec.get('identity'), spec.get('evaluation', {}).get('repeat', 1)
    if not isinstance(identity, str) or not identity or type(repeat) is not int or repeat < 1:
        raise ValueError('seeded-progress requires original task identity and repeat')
    selection = dict(selection)
    if 'tool_windows' in selection:
        # A cohort gives each task its own window; the frozen row keeps its own.
        windows = selection.pop('tool_windows')
        if 'tool_window' in selection or not isinstance(windows, dict) or identity not in windows:
            raise ValueError('seeded-progress tool_windows must replace tool_window and name this task')
        selection['tool_window'] = windows[identity]
    seed, window = selection.get('seed'), selection.get('tool_window')
    if (type(seed) is not int or not isinstance(window, list) or len(window) != 2 or
            any(type(value) is not int for value in window) or not 2 <= window[0] <= window[1]):
        raise ValueError('seeded-progress requires integer seed and an inclusive tool_window starting at 2 or later')
    def draw(name):
        key = json.dumps([name, seed, identity, repeat], separators=(',', ':')).encode()
        return int.from_bytes(hashlib.sha256(key).digest(), 'big')
    # Both draws exclude the method, so every method of a (task, repeat) block
    # stops at the same K and restores to the point after the same tool j,
    # losing the same stretch of work.
    stop = random.Random(draw('seeded-progress-v1')).randint(*window)
    # j comes from [max(2, ceil(K/4)), K-1]: a target before the
    # first mutating tool leaves RegenFS, BranchFS and DeltaFS-core no point to
    # pair while CRAB and ContextFS restore, so the methods would restore
    # different rows. Like the cohort's K window, the lower bound yields to the
    # hard one, j < K, when nothing is left: K = 2 keeps j = 1, as before.
    low = min(max(2, -(-stop // 4)), stop - 1)
    frozen = dict(tool_count=stop, target_tool_count=random.Random(draw('seeded-target-v2')).randint(low, stop - 1))
    for name, value in frozen.items():
        if name in selection and (type(selection[name]) is not int or selection[name] != value):
            raise ValueError('seeded-progress frozen ' + name + ' differs')
    spec['recovery'] = dict(recovery, selection=dict(selection, **frozen))
    return spec


def resolve_seeded(spec):
    canonical = freeze_selection(deepcopy(spec))
    if canonical['recovery'] != spec['recovery']:
        raise ValueError('seeded-progress selection must be materialized before execution')
    if spec.get('evaluation', {}).get('purpose') != 'recovery':
        raise ValueError('seeded-progress requires evaluation purpose=recovery')
    # A W4 script has no verifier; its restores are named by the script.
    scripted = canonical['recovery']['selection']['kind'] == 'scripted'
    if scripted != bool(spec.get('model', {}).get('script')):
        raise ValueError('scripted recovery belongs to, and only to, a W4 script row')
    if spec.get('goal_capture', {}).get('enabled') is not True and not scripted:
        raise ValueError('seeded-progress requires native Goal capture')
    if spec.get('system') not in ('nocp','agentsfs','branchfs','deltafs-core','contextfs','crab'):
        raise ValueError('unknown seeded-progress method')
    selection = canonical['recovery']['selection']
    return dict(selection=selection, identity=spec['identity'], boundary='tool',
                worker_resumption=canonical['recovery'].get('worker_resumption', 'in_process'),
                system=spec['system'], approved_regenerable_paths=[],
                max_restores=len(selection['restores']) if scripted else 1)


class Progress:
    """One selection index plus cumulative host evidence; no per-CP copies."""
    def __init__(self):
        self.count = 0
        self.source_cursor = 0
        self.goal_prefix, self.count_prefix, self.call_entries, self.context_entries = {}, {}, {}, {}
        self.admitted, self.completed, self.entries = {}, {}, {}
        self.history, self.seen_points = [], set()
        self.replies = set()  # model reply (assistant message) entries
        self.carried = set()
        self.native_calls, self.external_points = {}, {}
        self.requests = []
        self.selection_sealed = False

    def frame(self, frame):
        epoch = (frame.get('identity') or {}).get('recoveryEpoch', 0)
        event = frame.get('event')
        if self.selection_sealed and event in ('session.entry','agentsfs.tool.accepted','external-native-tool-checkpoint'):
            return  # Once selected/restored, metadata has no further selection consumer.
        if event == 'tool.admitted' and frame.get('toolName') in TOOLS:
            self.admitted[(epoch, frame['toolCallId'])] = frame['toolName']
        elif event == 'sdk':
            native = frame.get('native') or {}
            key = (epoch, native.get('toolCallId'))
            if (native.get('type') == 'tool_execution_end' and key in self.admitted and
                    native.get('toolName') == self.admitted[key] and key not in self.completed):
                self.count += 1
                self.completed[key] = dict(count=self.count, tool=native['toolName'], is_error=native.get('isError'),
                    control_epoch=(frame.get('identity') or {}).get('controlEpoch'), host_sequence=frame.get('_host_sequence'))
        elif event == 'session.entry':
            self.entry(frame['entry'])
        elif event == 'agentsfs.tool.accepted':
            self.native_calls[frame['callId']] = (epoch, frame['toolCallId'], (frame.get('accepted') or {}).get('sequence'))
        elif event == 'external-native-tool-checkpoint':
            point = (frame.get('receipt') or {}).get('checkpoint')
            if isinstance(point, dict) and point.get('identifier'):
                self.external_points[point['identifier']] = (epoch, frame['toolCallId'], point)

    def entry(self, entry):
        identifier = entry.get('id')
        if not isinstance(identifier, str) or not identifier or 'parentId' not in entry:
            raise ValueError('historical session entry lacks identity/parent')
        message = entry.get('message') or {}
        small = dict(id=identifier, parentId=entry['parentId'], type=entry.get('type'))
        if message.get('role') == 'toolResult':
            small['message'] = {k: message.get(k) for k in ('role','toolName','toolCallId','isError')}
        if entry.get('customType') in ('pi-codex-goal', 'agentvfs_checkpoint'):
            small.update(customType=entry['customType'], data=deepcopy(entry.get('data') or {}))
        if identifier in self.entries and self.entries[identifier] != small:
            raise ValueError('public session entry identity was rewritten')
        if identifier in self.entries:
            return
        parent = small['parentId']
        if parent is not None and parent not in self.entries:
            raise ValueError('public session entry precedes its parent')
        goal, reference = self.goal_prefix.get(parent, (None,None))
        data = small.get('data') or {}
        if small.get('customType') == 'pi-codex-goal':
            if data.get('kind') == 'set' and isinstance(data.get('goal'), dict):
                goal, reference = deepcopy(data['goal']), identifier
            elif data.get('kind') == 'clear':
                goal, reference = None, identifier
            elif data.get('kind') == 'usage' and goal and data.get('goalId') == goal.get('goalId'):
                goal = dict(goal, **{k:data[k] for k in ('status','usage','updatedAt') if k in data})
                reference = identifier
        count = self.count_prefix.get(parent,0)
        if message.get('role') == 'toolResult':
            call = message.get('toolCallId')
            count = max([count]+[row['count'] for (_epoch,key),row in self.completed.items() if key==call])
            self.call_entries.setdefault(call,[]).append(identifier)
        self.entries[identifier] = small
        if message.get('role') == 'assistant':
            self.replies.add(identifier)
        if small.get('customType')=='agentvfs_checkpoint':
            self.context_entries[identifier]=small
        self.goal_prefix[identifier] = (goal,reference)
        self.count_prefix[identifier] = count

    def branch(self, leaf):
        result, seen = [], set()
        while leaf is not None:
            if leaf in seen or leaf not in self.entries:
                raise ValueError('historical session parent chain is missing/cyclic')
            seen.add(leaf)
            result.append(self.entries[leaf]); leaf = result[-1]['parentId']
        return list(reversed(result))

    def goal_at(self, leaf):
        if leaf not in self.goal_prefix:
            raise ValueError('historical Goal leaf was not observed')
        return self.goal_prefix[leaf]

    def capture(self, identifier, point, session, *, leaf=None, count=None, goal=None):
        if identifier in self.seen_points:
            return
        leaf = leaf or session['leafId']
        persistent_goal, reference = self.goal_at(leaf)
        if not persistent_goal or persistent_goal.get('status') not in ('active','paused','complete'):
            self.seen_points.add(identifier)
            return
        if goal is not None and any(goal.get(k) != persistent_goal.get(k) for k in ('goalId','objective')):
            raise ValueError('native point Goal and persistent session reference disagree')
        pair = dict(point_id=identifier, native_point=deepcopy(point), session_id=session['id'], leaf_id=leaf,
            goal=deepcopy(goal or persistent_goal), goal_entry_id=reference,
            tool_count=self.count if count is None else count, session_path=session['path'],
            source_worker_incarnation=session['incarnation'], event_byte_cursor=self.source_cursor)
        self.history.append(pair)
        self.seen_points.add(identifier)

    def carry(self, pair, session, count):
        """The same native point paired again at a later count and leaf of its
        branch: only read-only tools ran after it, so the tree is unchanged."""
        leaf = session['leafId']
        if (pair['point_id'], count) in self.carried:
            return
        persistent_goal, reference = self.goal_at(leaf)
        if not persistent_goal or persistent_goal.get('status') not in ('active','paused','complete'):
            return
        if any(pair['goal'].get(k) != persistent_goal.get(k) for k in ('goalId','objective')):
            return
        self.history.append(dict(deepcopy(pair), leaf_id=leaf, goal=deepcopy(persistent_goal), goal_entry_id=reference,
            tool_count=count, event_byte_cursor=self.source_cursor, carried_from_tool_count=pair['tool_count']))
        self.carried.add((pair['point_id'], count))

    def select(self, stop, target):
        """The first pair on the stop's branch taken after the target tool and
        before the next model reply: the point after that tool completed. A later
        pair at the same count was taken after a restore. The next tool's pre-tool
        point (ContextFS) has that count too, but its session already holds the
        next reply, past the request boundary that ends the target (j')."""
        branch = self.branch(stop['leafId'])
        positions = {entry['id']: index for index, entry in enumerate(branch)}
        end = min(self.reply_after(branch, target), len(branch) - 1)
        for pair in self.history:
            at = positions.get(pair['leaf_id'])
            if (pair['session_id'] == stop['id'] and at is not None and at < end
                    and pair['tool_count'] == target < self.count):
                return deepcopy(pair)
        return None

    def reply_after(self, branch, target):
        """The position on the branch of the first model reply after tool `target` completed."""
        done = next((i for i, entry in enumerate(branch) if self.count_prefix[entry['id']] >= target), len(branch))
        return next((i for i in range(done, len(branch)) if branch[i]['id'] in self.replies), len(branch))

    def dropped_after(self, stop, target):
        """Only pairs past the next reply hold the target count: the method kept
        the next tool's pre-tool point but lost its own point after the target
        tool (W4, w4e164b scale 33: ContextFS's 30 s control
        timeout during a 100000-file commit)."""
        branch = self.branch(stop['leafId'])
        positions = {entry['id']: index for index, entry in enumerate(branch)}
        end = self.reply_after(branch, target)
        return any(pair['session_id'] == stop['id'] and positions.get(pair['leaf_id'], -1) >= end
                   and pair['tool_count'] == target < self.count for pair in self.history)


class SeededRecovery:
    """Safe host handoff shared by the six unchanged native mechanisms."""
    seeded = True

    def __init__(self, root, spec, output, events, environment, budget, shared, source_oracle=None):
        self.spec, self.case = spec, resolve_seeded(spec)
        self.output, self.events, self.environment = Path(output), events, environment
        self.output.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.budget, self.shared = budget, shared
        self.progress, self.lock, self.cursor = Progress(), threading.RLock(), 0
        self.pending_boundary, self.fault_started = None, False
        self.resume_restored = True
        self.state = dict(status='awaiting_semantic_trigger', selection=self.case['selection'], boundary='tool',
            native_recovery_qualified=False, filesystem_equivalence='not_assessed',
            scope='seeded historical native restore; independent full-tree oracle at the restore target request boundary; '
                  'no task hook or added caller checkpoint', events=[], restores=[])
        self.number = 1  # the restore whose evidence is being written
        self.worker = self.driver = None
        self.native_request = None
        self.crab_windows = set()
        self.first_request = None  # tool calls to check in the first request after a restore
        if spec['system'] == 'crab':
            from methods.crab_recovery import NativeRequestRecovery
            self.native_request = NativeRequestRecovery(spec['native_environment'], budget, events)
        self.evidence_artifacts = [self.output / name for name in
            ('state.json','history.json','history.jsonl','recovery-pair.json','session-original.json','session-restored.json',
             'session-final.json','workspace-before-recovery.json','workspace-after-recovery.json','independent-recovery-oracle.json')]
        from task_preparation import component
        self.common = component('pi_seeded_recovery_oracle', Path(root)/'baseline/harness/common.py')
        self.scanner, self.manifests, self.oracle = None, {}, None
        self.history_written, self.history_sealed = 0, False
        if spec['system']=='nocp':
            self.state.update(status='not_applicable',reason='NoCP has no native checkpoint')
        self.persist()

    def persist(self):
        self.state['completed_tool_count'] = self.progress.count
        atomic_json(self.output/'state.json', self.state)
        # history.json was rewritten whole at every request, each pair with its
        # native receipt (DeltaFS-core: 3 MB at depth 200, flushed by the
        # method's own fsync on the same disk). Pairs are only ever appended:
        # they go to history.jsonl until seal_history() writes history.json.
        history = self.progress.history
        if self.history_sealed:
            atomic_json(self.output/'history.json', history)
        else:
            for pair in history[self.history_written:]:
                append_jsonl(self.output/'history.jsonl', pair)
        self.history_written = len(history)

    def seal_history(self):
        """history.json, byte for byte what the per-request rewrite left; once,
        durably, at terminal finalization, after the last restore."""
        started = time.monotonic_ns()
        seal_jsonl(self.output/'history.jsonl', self.output/'history.json', self.progress.history)
        self.history_sealed = True
        self.events.emit('seeded-recovery-history-sealed', started_monotonic_ns=started, finished_monotonic_ns=time.monotonic_ns(),
                         bytes=(self.output/'history.json').stat().st_size)

    def event(self, name, **fields):
        self.state['events'].append(dict(event=name, **fields))
        self.events.emit('seeded-recovery-'+name, **fields)
        self.persist()

    def bind(self, *, worker, driver, workspace, identity, attempt):
        self.worker, self.driver, self.workspace = worker, driver, Path(workspace)
        if self.output==self.workspace or self.output.is_relative_to(self.workspace) or self.workspace.is_relative_to(self.output):
            raise ValueError('host recovery history must remain outside restored task state')
        self.identity, self.attempt = dict(identity), attempt
        if self.spec['system']!='nocp':
            from workspace_manifest import ManifestScanner
            excludes=()
            if self.spec['system']=='branchfs':
                from methods.branchfs import BranchFS
                excludes=BranchFS.oracle_excludes
            self.scanner=ManifestScanner(self.workspace,excludes)
            (self.output/'manifests').mkdir(mode=0o700,exist_ok=True)

    def remaining(self):
        """A scripted row still has restores to make."""
        return len(self.state['restores']) < self.case['max_restores'] and self.case['selection']['kind'] == 'scripted'

    def stop_count(self):
        selection = self.case['selection']
        if selection['kind'] == 'scripted':
            return selection['restores'][len(self.state['restores'])][0]
        return selection['tool_count']

    def select(self, session):
        selection = self.case['selection']
        if selection['kind'] != 'scripted':
            target = self.state.get('target_boundary_tool_count')
            return None if target is None else self.progress.select(session, target)
        # A restore discards everything after its target: like a seeded one, a
        # scripted target is the point after that tool on the current branch.
        return self.progress.select(session, selection['restores'][len(self.state['restores'])][1])

    def drawn_target(self):
        """The drawn j: seeded from the selection, scripted from the next restore pair."""
        selection = self.case['selection']
        if selection['kind'] != 'scripted':
            return selection['target_tool_count']
        return selection['restores'][len(self.state['restores'])][1]

    def target_counts(self):
        selection = self.case['selection']
        if selection['kind'] == 'scripted':
            return {pair[1] for pair in selection['restores']}
        return {self.state.get('target_boundary_tool_count')}

    def carry_past_reads(self, session):
        """RegenFS, BranchFS and DeltaFS-core checkpoint after a mutating tool
        only. When just read-only tools ran between their latest paired point
        and a target boundary, that point holds the target's tree: pair it at
        the boundary (W2, w2j row 13: tools 3-7 were five
        reads in one turn ending at j'=7; BranchFS's last point was after tool 2).
        ContextFS's extension also skips a turn without a mutating tool: its
        turn_end checkpoint is written only when the turn had write/edit/bash
        (pi-agentvfs-rewind index.ts), so a read-only turn ending at j' has no
        point of its own (W2, w2j176 row 14 and w2j177
        row 78: tools 3-7 were reads, j'=7, while the other methods carried).
        Its tree navigation to the boundary's leaf restores the latest
        checkpoint entry on that branch, the same carried point."""
        count = self.progress.count
        if self.spec['system'] not in ('agentsfs','branchfs','deltafs-core','contextfs') or count not in self.target_counts():
            return
        branch = self.progress.branch(session['leafId'])
        positions = {entry['id']: index for index, entry in enumerate(branch)}
        on_branch = [pair for pair in self.progress.history
                     if pair['session_id'] == session['id'] and pair['leaf_id'] in positions]
        if not on_branch or any(pair['tool_count'] == count for pair in on_branch):
            return
        latest = max(on_branch, key=lambda pair: (pair['tool_count'], positions[pair['leaf_id']]))
        tail = self._tail(session['leafId'], latest['leaf_id'])
        if tail is None or any((entry.get('message') or {}).get('toolName') in ('bash','write','edit') for entry in tail):
            return
        self.progress.carry(latest, session, count)

    def no_target_reason(self, session=None):
        selection = self.case['selection']
        if selection['kind'] != 'scripted' and self.state.get('target_boundary_tool_count') is None:
            # Tools j to K ran without a request boundary between them.
            return 'no_request_boundary_between_target_and_stop'
        target = (selection['restores'][len(self.state['restores'])][1] if selection['kind'] == 'scripted'
                  else self.state['target_boundary_tool_count'])
        if session is not None and self.progress.dropped_after(session, target):
            return 'method_dropped_point_after_target'
        return 'no_available_earlier_paired_native_point'

    def evidence(self, name):
        """A later restore of a scripted row keeps its own copy of each file."""
        path = self.output / name
        if self.number > 1:
            path = path.with_stem(path.stem + '-' + str(self.number))
        if path not in self.evidence_artifacts:
            self.evidence_artifacts.append(path)
        return path

    def record_manifest(self):
        """The workspace once a restore target's number of tools has completed.

        Only a target count is compared after a restore, so only a target count
        is scanned. A scan runs on the agent's path and inside its wall budget;
        on BranchFS, which numbers every path afresh after each checkpoint, each
        scan rehashed the whole tree.        """
        selection=self.case['selection']
        if selection['kind']!='scripted':
            # A model turn can run several tools, and only a request boundary
            # has a native point for every method (CRAB checkpoints a request
            # window) and this tree. The seeded target is the first boundary at
            # or after tool j, before the stop: the end of the turn holding j.
            if ('target_boundary_tool_count' not in self.state and
                    selection['target_tool_count']<=self.progress.count<selection['tool_count']):
                self.state['target_boundary_tool_count']=self.progress.count
        if self.scanner is None or self.progress.count in self.manifests or self.progress.count not in self.target_counts():
            return
        started=time.monotonic_ns()
        # A restore is compared with this tree: hash every file. The cache keys
        # on timestamps, which ContextFS reports as 0, so it misses an in-place
        # rewrite that keeps the size.
        self.scanner.digests={}
        if self.spec['system']=='agentsfs':
            # An Opt save overlaps the next request; scanning the live overlay
            # while it switches layers made the switch fail with EBUSY (W4
            # ). Wait (bounded, read-only) for it first: the wait is
            # oracle cost, excluded from the method's request hold.
            waited=self.driver.wait_native_save_idle()
            if waited:
                self.state['oracle_save_wait_ns']=self.state.get('oracle_save_wait_ns',0)+waited
                self.events.emit('seeded-oracle-save-wait',started_monotonic_ns=started,
                                 finished_monotonic_ns=started+waited,waited_ns=waited)
        manifest=self.scanner.scan()
        digest=hashlib.sha256(json.dumps(manifest,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        path=self.output/'manifests'/(digest+'.json')
        if not path.exists():
            atomic_json(path,manifest)
        self.manifests[self.progress.count]=digest
        # The scan runs at a request boundary, on the agent's path: report its cost.
        self.state['oracle_scan_ns']=self.state.get('oracle_scan_ns',0)+time.monotonic_ns()-started
        self.state['workspace_manifests']={str(count):value for count,value in self.manifests.items()}

    def compare_restored(self, target):
        """The restored tree against the one recorded at the target's tool count.

        RegenFS sidecar products are absent after restore by design; a missing
        path is reported apart only when the target generation routed it to the
        sidecar. The persistent policy routes nothing to the sidecar and
        publishes no generation manifest. Every other missing, extra or changed
        path is a difference.
        """
        digest=self.manifests.get(target['tool_count'])
        if digest is None:
            return 'not_assessed'
        expected=json.loads((self.output/'manifests'/(digest+'.json')).read_text())
        self.scanner.digests={}  # rehash the whole restored tree once
        actual=self.scanner.scan()
        result=self.common.compare_oracles(expected,actual)
        before,after=expected['entries'],actual['entries']
        result['changed_attributes']={path:sorted(key for key in set(before[path])|set(after[path])
            if before[path].get(key)!=after[path].get(key)) for path in result['changed']}
        routes=[]
        if self.spec['system']=='agentsfs' and getattr(self.driver.adapter,'policy_mode',None)!='persistent':
            generation=target['native_point']['generation']
            routes=[route for route in json.loads((Path(self.driver.adapter.state)/'generations'/(str(generation)+'.json')).read_text())
                ['committed_routes'] if route['operation']=='add']
        def sidecar(path):
            return any(path==route['path'] or route['scope']=='subtree' and path.startswith(route['path']+'/') for route in routes)
        result['sidecar_absent']=[path for path in result['missing'] if sidecar(path)]
        result['unexpected_missing']=[path for path in result['missing'] if not sidecar(path)]
        exact=result['passed']
        result.update(exact=exact,passed=result['root_metadata_qualified'] and not (result['unexpected_missing'] or
            result['extra'] or result['changed'] or result['root_metadata_changed']),
            target_tool_count=target['tool_count'],compared=expected['compared'],not_compared=expected['not_compared'])
        atomic_json(self.evidence('workspace-before-recovery.json'),expected)
        atomic_json(self.evidence('workspace-after-recovery.json'),actual)
        atomic_json(self.evidence('independent-recovery-oracle.json'),result)
        self.oracle=result
        return 'exact' if exact else 'exact_except_sidecar' if result['passed'] else 'differs'

    def ingest(self):
        from registered_recovery import worker_frames
        self.worker.drain_events()
        if not self.events.path.exists():
            return
        with self.events.path.open('rb') as stream:
            stream.seek(self.cursor)
            while True:
                line = stream.readline()
                if not line or not line.endswith(b'\n'):
                    break
                self.cursor = stream.tell()
                self.progress.source_cursor = self.cursor
                record = json.loads(line)
                for frame, _digest in worker_frames([record]):
                    if frame.get('event') == 'session.entry' and 'entry_metadata' in frame:
                        pending = getattr(self, '_pending_entry_ids', None)
                        if pending is None:
                            self._pending_entry_ids = pending = []
                        identifier = frame['entry_metadata']['id']
                        if identifier not in self.progress.entries and identifier not in pending:
                            pending.append(identifier)
                    else:
                        self.progress.frame(dict(frame, _host_sequence=record['sequence']))
                if record.get('event') in ('pi-gate-request','pi-gate-settled'):
                    self.progress.requests.append({k:record.get(k) for k in
                        ('event','sequence','binding','call_id','failure')})

    def session_read(self, args):
        from registered_recovery import observer_session
        return observer_session(self.worker, self.spec['system'], self.shared, args)

    def session(self):
        pending = getattr(self, '_pending_entry_ids', [])
        session = self.session_read(dict(includeEntries=bool(pending), entryIds=list(pending)))
        if pending:
            entries = {entry['id']: entry for entry in session.get('entries', [])}
            if any(identifier not in entries for identifier in pending):
                raise ValueError('authoritative session lacks observed recovery entries')
            for identifier in pending:
                self.progress.entry(entries[identifier])
            pending.clear()
        # The snapshot can be ahead of the drained entry events: an entry appended
        # while this request was being held is its leaf before its event arrives.
        # Fetch that leaf's unobserved ancestry from the same authoritative session
        # (parents first) so no walk starts from an unknown entry.
        leaf, missing = session.get('leafId'), []
        while leaf is not None and leaf not in self.progress.entries:
            if len(missing) >= 64:
                raise ValueError('authoritative session leaf ancestry is not observed')
            fetched = self.session_read(dict(includeEntries=True, entryIds=[leaf]))
            entry = next((item for item in fetched.get('entries', []) if item.get('id') == leaf), None)
            if entry is None or fetched.get('id') != session.get('id'):
                raise ValueError('authoritative session lacks its current leaf entry')
            missing.append(entry)
            leaf = entry.get('parentId')
        for entry in reversed(missing):
            self.progress.entry(entry)
        # Full selected entries remain in functional Progress only, never a
        # duplicate session snapshot in the controller's persisted diagnostics.
        session.pop('entries', None)
        return session

    def _tail(self, leaf, ancestor):
        tail,seen=[],set()
        while leaf is not None:
            if leaf==ancestor:
                return tail
            if leaf in seen or leaf not in self.progress.entries:
                raise ValueError('native point session ancestry is missing/cyclic')
            seen.add(leaf);entry=self.progress.entries[leaf]
            tail.append(entry);leaf=entry['parentId']
        return None

    def _call_leaf(self, call_id, session):
        for leaf in reversed(self.progress.call_entries.get(call_id,[])):
            if self._tail(session['leafId'],leaf) is not None:
                return leaf
        return None

    def _capture_tool_point(self, point_id, point, key, session):
        if point_id in self.progress.seen_points:
            return
        completed = self.progress.completed.get(key)
        leaf = self._call_leaf(key[1], session)
        if not completed or not leaf:
            return
        after=self._tail(session['leafId'],leaf)
        writes=[e for e in after if (e.get('message') or {}).get('toolName') in ('bash','write','edit')]
        if writes and not self._saved_before(point, key[0], writes):
            # Async saves are never paired retrospectively across later writes,
            # unless the native before-tool wait shows each later write began
            # after this save completed (RegenFS-Opt overlaps its save with the
            # next inference, so the save completes only after that request).
            return
        self.progress.capture(point_id, point, session, leaf=leaf, count=completed['count'])

    def _saved_before(self, point, epoch, writes):
        if self.spec['system'] != 'agentsfs':
            return False
        calls = []
        for entry in writes:
            tool_call = entry['message'].get('toolCallId')
            native = [call for call, (at, identifier, _sequence) in self.progress.native_calls.items()
                      if at == epoch and identifier == tool_call]
            if len(native) != 1:
                return False
            calls.append(native[0])
        return self.driver.saved_before_tools(point, calls)

    def observe_points(self, session, *, request_window=False):
        self.record_manifest()
        system = self.spec['system']
        if system == 'agentsfs':
            for point in self.driver.completed_recovery_points():
                key = self.progress.native_calls.get(point['native_call_id'])
                if key is not None and key[2]==point['completed_sequence']:
                    self._capture_tool_point(point['id'], point, key[:2], session)
        elif system in ('branchfs','deltafs-core'):
            from events import projected_from
            for identifier, (epoch, call, point) in self.progress.external_points.items():
                # The worker frame is metadata-only; restore needs the driver's own record.
                recorded = self.driver.points.get(identifier)
                if recorded is not None and projected_from(point, recorded):
                    self._capture_tool_point(identifier, recorded, (epoch,call), session)
        if system in ('agentsfs','branchfs','deltafs-core'):
            self.carry_past_reads(session)
        elif system == 'contextfs':
            path = self.context_metadata_path()
            if not path.is_file():
                return
            metadata = self.context_metadata()
            if metadata.get('sessionId') != session['id']:
                raise ValueError('ContextFS native session metadata differs')
            for entry in self.progress.context_entries.values():
                data = entry['data']; identifier = data.get('checkpointId')
                if identifier in self.progress.seen_points or self._tail(session['leafId'],entry['id']) is None:
                    continue
                matches = [cp for cp in metadata['checkpoints'] if cp.get('id') == identifier and
                    all(cp.get(k) == data.get(k) for k in ('commitHash','trigger','turnIndex','timestamp'))]
                if len(matches) != 1:
                    continue
                commit = matches[0].get('commitHash')
                import re
                if not isinstance(commit,str) or re.fullmatch('[0-9a-f]{64}',commit) is None:
                    raise ValueError('ContextFS native commit identity is malformed')
                artifact = Path(self.driver.store)/'objects'/commit[:2]/commit
                import stat
                status = artifact.lstat()
                if not stat.S_ISREG(status.st_mode) or not 0 < status.st_size <= 1024*1024:
                    raise ValueError('ContextFS commit metadata is not a bounded regular object')
                witness=dict(path=str(artifact),size_bytes=status.st_size,sha256=hashlib.sha256(artifact.read_bytes()).hexdigest())
                self.progress.capture(identifier, dict(native=matches[0], artifact=witness), session,
                    leaf=entry['id'], count=self.progress.count_prefix[entry['id']])
            self.carry_past_reads(session)
        elif system == 'crab' and request_window and self.progress.count in self.target_counts():
            # Pairing waits, request held, until CRAB's checkpoint of this window
            # appears. Only the target boundary's point can be selected, so only
            # it is waited for here. Every boundary before the restore still waits
            # for CRAB's own dump of its window: the session read above
            # (session.info, the barrier for this boundary's tool count) goes
            # through the CRAB worker's mailbox, which answers only once the dump
            # thaws the sandbox, about 0.5-0.7 s a request (W2, 
            # w2k row 28). Oracle cost, excluded from the call's request hold but
            # inside the agent's wall budget.
            from methods.crab_gate import latest_armed
            try:
                held = latest_armed(self.native_request.logs,self.native_request.starts,self.worker.name)
            except RuntimeError as error:
                # Without a native request witness there is no eligible pair.
                # Observation never manufactures/holds another request window.
                self.state['point_observation_unavailable']=str(error)
                self.persist()
                return
            key = (held['request_id'],held['generation'])
            if key not in self.crab_windows:
                self.crab_windows.add(key)
                point = self.native_request.select(self.worker, metadata_only=True)
                if point:
                    captured = point['registered_boundary']['session']
                    # Same held request: no tool/model work may cross capture.
                    if any(captured.get(k) != session.get(k) for k in ('id','leafId','incarnation')):
                        raise ValueError('CRAB held request changed during native point capture')
                    manifest = point['native_manifest']
                    metadata = manifest.get('metadata') or {}
                    if (point.get('scope') != 'filesystem+process' or point.get('sandbox_id') != self.worker.name or
                            manifest.get('sandbox_id') != point['sandbox_id'] or
                            manifest.get('checkpoint_id') != point['checkpoint_id'] or
                            metadata.get('reason') != 'llm_request_window_available' or
                            metadata.get('captures_inflight_llm') is not True or
                            metadata.get('captured_request_id') != held['request_id'] or
                            metadata.get('captured_request_generation') != held['generation']):
                        raise RuntimeError('CRAB native point differs from the current armed request window')
                    # select(metadata_only=True) already validates the actual full
                    # manifest. The current upstream is still before admission:
                    # its response wait/release cannot yet have completed.
                    self.progress.capture(point['checkpoint_id'],point,captured,
                        goal=(captured.get('nativeGoal') or {}).get('goal'))
        self.persist()

    def context_metadata_path(self):
        key=hashlib.sha256(self.spec['workdir'].encode()).hexdigest()[:16]
        return Path(self.driver.state)/'pi-agentvfs-rewind'/('checkpoints-'+key+'.json')

    def context_metadata(self):
        path=self.context_metadata_path()
        if path.is_symlink() or path.stat().st_size > 16*1024*1024:
            raise ValueError('ContextFS checkpoint metadata exceeds original bounded scope')
        value=json.loads(path.read_text())
        if value.get('version') != 1 or value.get('workspace') != self.spec['workdir'] or not isinstance(value.get('checkpoints'),list):
            raise ValueError('ContextFS checkpoint metadata schema differs')
        return value

    def before_admit(self, *, payload, binding):
        with self.lock:
            if self.state['status'] == 'awaiting_continuation' and self.first_request is not None:
                self.check_first_request(payload, binding)
            if self.state['status'] == 'awaiting_continuation' and self.remaining():
                # A scripted row's next stop can come within this continuation.
                self.verify_continuation(self.worker, required=False)
            if self.state['status'] != 'awaiting_semantic_trigger' or self.pending_boundary:
                return None
            if any(binding['identity'].get(k) != self.identity.get(k) for k in
                   ('runId','trialId','attemptId','recoveryEpoch','controlEpoch')):
                raise ValueError('seeded observer belongs to another admission identity')
            self.shared.require_time()
            self.ingest()
            session=self.session()
            self.ingest()  # session.info may flush already-public Goal entries
            self.observe_points(session,request_window=True)
            if self.spec['system']=='nocp' or self.progress.count < self.stop_count():
                return None
            # Decide no-pair at the natural barrier without rejecting the current
            # original request. Never search a later, more convenient boundary.
            target=self.select(session)
            self.state['stop_tool_count']=self.progress.count
            if target is None:
                return self.not_triggered(self.no_target_reason(session))
            if target['goal']['status']=='complete':
                return self.not_triggered('historical_original_Goal_already_complete')
            if not self.point_available(target):
                return self.not_triggered('historical_native_point_no_longer_available')
            self.pending_boundary=dict(session_id=session['id'],leaf_id=session['leafId'],stop_count=self.progress.count,
                target=target, reservation_created=False,upstream_sent=False)
            self.state['stop_tool_count']=self.progress.count
            self.event('boundary-selected', boundary={k:v for k,v in self.pending_boundary.items() if k!='target'})
            return dict(contract='seeded-historical-boundary-v1',stop_tool_count=self.progress.count,
                reservation_created=False,upstream_sent=False)

    def not_triggered(self, reason):
        if self.pending_boundary and self.pending_boundary.get('reservation_created') is False and self.pending_boundary.get('upstream_sent') is False:
            self.state['trusted_controlled_boundary']=True
        self.pending_boundary=None
        self.state.update(status='not_triggered',reason=reason,native_recovery_qualified=False)
        self.event('not-triggered',reason=reason)
        return None

    def continue_intact(self, reason, *, worker, gate, attempt, max_attempts):
        """One ordinary continuation after an already-rejected safe handoff.

        No native restore, Goal rewrite, recovery budget spend or verifier round.
        A metadata-only no-pair decision made before admission needs no handoff.
        """
        self.not_triggered(reason)
        if self.state.get('trusted_controlled_boundary') is not True:
            return None
        from goal import BudgetExhausted as NativeBudgetExhausted
        from auditing.core import BudgetExhausted
        try:
            self.budget.admit();self.shared.require_time()
            cap=self.spec['model'].get('maxTokens',self.spec['model'].get('max_output_tokens'))
            if attempt>=max_attempts or not self.shared.request_available() or not self.shared.output_available(cap):
                return None
        except (NativeBudgetExhausted,BudgetExhausted):
            return None
        worker.call('abort',dict(reason='seeded_intact_handoff'),timeout=min(30,self.shared.require_time()))
        if worker.call('wait.settled',timeout=min(30,self.shared.require_time())).get('settled') is not True:
            raise RuntimeError('unrestored task handoff did not settle')
        self.assert_fenced(gate)
        worker.validate_temporary(record_payload=True)
        current=self.session()
        if current.get('settled') is not True:
            raise RuntimeError('unrestored task handoff lost settlement')
        goal=(current.get('nativeGoal') or {}).get('goal') or {}
        if goal.get('status') not in ('active','paused'):
            return None
        self.resume_restored=False
        self.state['transition_kind']='unchanged_task_continuation'
        self.event('intact-continuation',reason=reason)
        return worker,current,('/goal resume' if goal['status']=='paused' else 'Continue the SAME original task from its unchanged current state.')

    def after_prompt(self, *, worker, driver, workspace, gate, identity, result, attempt, max_attempts, launch, settled_session=None):
        with self.lock:
            self.ingest()
            if self.state['status'] != 'awaiting_semantic_trigger':
                self.persist()
                return None
            if self.spec['system']=='nocp':
                return self.not_triggered('not_applicable: NoCP has no native checkpoint')
            session=self.session(); self.ingest()
            self.observe_points(session)
            if self.pending_boundary is None:
                if self.progress.count < self.stop_count():
                    # A verifier retry can continue the same host-global count.
                    # Only terminal finalization classifies early finish.
                    self.persist()
                    return None
                self.pending_boundary=dict(session_id=session['id'],leaf_id=session['leafId'],stop_count=self.progress.count,
                    target=self.select(session))
                self.state['stop_tool_count']=self.progress.count
            target=self.pending_boundary['target']
            if result.get('error') and self.pending_boundary.get('reservation_created') is not False:
                raise RuntimeError('ordinary worker/provider failure cannot qualify a seeded boundary')
            if not target:
                return self.continue_intact(self.no_target_reason(session),worker=worker,gate=gate,attempt=attempt,max_attempts=max_attempts)
            if not self.point_available(target):
                return self.continue_intact('historical_native_point_no_longer_available',worker=worker,gate=gate,attempt=attempt,max_attempts=max_attempts)
            if target['goal']['status']=='complete':
                return self.continue_intact('historical_original_Goal_already_complete',worker=worker,gate=gate,attempt=attempt,max_attempts=max_attempts)
            # Exhaustion before mutation may settle and score the intact candidate.
            from goal import BudgetExhausted as NativeBudgetExhausted
            from auditing.core import BudgetExhausted
            try:
                self.budget.admit(); self.shared.require_time()
                cap=self.spec['model'].get('maxTokens',self.spec['model'].get('max_output_tokens'))
                if (attempt>=max_attempts or not self.shared.request_available() or not self.shared.output_available(cap) or
                        self.budget.max_recoveries is not None and self.budget.ledger['recoveries']>=self.budget.max_recoveries):
                    raise BudgetExhausted('no remaining original continuation allowance')
            except (NativeBudgetExhausted,BudgetExhausted):
                return self.continue_intact('original_budget_unavailable_before_restore',worker=worker,gate=gate,attempt=attempt,max_attempts=max_attempts)
            worker.call('abort',dict(reason='seeded_historical_boundary'),timeout=min(30,self.shared.require_time()))
            if worker.call('wait.settled',timeout=min(30,self.shared.require_time())).get('settled') is not True:
                raise RuntimeError('seeded boundary did not settle')
            gate.freeze(reason='seeded historical restore',timeout_s=min(30,self.shared.require_time()))
            self.assert_fenced(gate)
            current=self.session(); self.ingest()
            if (current['id'] != self.pending_boundary['session_id'] or
                    self.progress.count != self.pending_boundary['stop_count'] or self.select(current)!=target):
                raise RuntimeError('seeded historical pair/stop changed before restore')
            if not self.point_available(target):
                return self.continue_intact('historical_native_point_no_longer_available_after_drain',worker=worker,gate=gate,attempt=attempt,max_attempts=max_attempts)
            if hasattr(driver,'flush'):
                driver.flush()  # original stop drain; never used to create/select a target
            temporary=worker.validate_temporary(record_payload=True)
            if self.native_request:
                # This selected historical request has now completed. Keep the
                # original complete gate-chain check before native mutation.
                self.native_request.validate_prefix(target['native_point'],current)
            stop_ledger=dict(self.budget.ledger); spent=self.shared.snapshot()
            self.number=len(self.state['restores'])+1
            self.state['pair']=dict(target,pi_session_id=target['session_id'],original_goal_id=target['goal']['goalId'],
                objective=target['goal']['objective'],native_point=target['native_point'])
            # target_tool_count is the count restored to (j', the end of the turn
            # holding j); drawn_target_tool_count is j, the same for every method.
            drawn=self.drawn_target()
            self.state.update(target_tool_count=target['tool_count'],drawn_target_tool_count=drawn,
                rollback_tool_distance=self.progress.count-target['tool_count'])
            atomic_json(self.evidence('recovery-pair.json'),self.state['pair'])
            # Only one full session copy, at actual restore. No per-CP hash/copy.
            atomic_json(self.evidence('session-original.json'),current)
            paired=None
            if self.spec['system'] in ('agentsfs','branchfs','deltafs-core'):
                paired=self.evidence(Path(current['path']).name)
                shutil.copyfile(worker.session_path(current),paired)
                paired.chmod(0o600)
                # Storage collection retains this copy under the digest the pair declares.
                self.state['pair']['session_sha256']=hashlib.sha256(paired.read_bytes()).hexdigest()
                atomic_json(self.evidence('recovery-pair.json'),self.state['pair'])
            self.fault_started=True  # includes teardown; any subsequent failure is unsafe
            started_ns=time.monotonic_ns()  # restore latency: from here until the restored workspace is usable
            phases={}  # file-only restores: when each part ended (timestamps only)
            timelines={}  # within a part, the parts its driver timed (restore_parts)
            timed_values={}  # and its other measurements there
            fallback=None  # why an in-place restore relaunched instead
            self.budget.ledger['recoveries']+=1
            if self.native_request:
                self.state['restore_attempted']=True; self.persist()
                reopened,receipt=self.native_request.restore(worker,target['native_point'],gate=gate,budget=self.budget,
                    identity=identity,restore_hold=True,historical_leaf=True)
                reopened=worker.call('session.info')
                new_worker=worker
            else:
                identity.update(controlEpoch=identity['controlEpoch']+1)
                if self.spec['system']!='contextfs':
                    identity['recoveryEpoch']+=1
                self.events.identity.update(identity)
                if self.spec['system']=='contextfs':
                    # The same controller stays alive during public FS navigation.
                    # Preserve its exact liveness binding until native restore succeeds.
                    controller_before=getattr(worker,'_controller_process',None)
                    worker.call('control.rebind',dict(identity=identity,ledger=self.budget.ledger,
                        limits=self.budget.worker_limits(),restoreHold=True))
                    from registered_recovery_contextfs import restore_historical
                    self.state['restore_attempted']=True; self.persist()
                    navigated=time.monotonic_ns()
                    reopened=restore_historical(worker,target,self.context_metadata,timeout=min(90,self.shared.require_time()))
                    elapsed=time.monotonic_ns()-navigated
                    receipt=dict(native_tree_restore=self.context_metadata().get('lastTreeRestore'),elapsed_ns=elapsed)
                    identity.update(recoveryEpoch=identity['recoveryEpoch']+1,controlEpoch=identity['controlEpoch']+1)
                    self.events.identity.update(identity)
                    worker.epoch=identity['recoveryEpoch']
                    worker._liveness_rebind_epoch=worker.epoch
                    atomic_json(worker.control/'epoch.json',dict(epoch=worker.epoch))
                    worker.call('control.rebind',dict(identity=identity,ledger=self.budget.ledger,limits=self.budget.worker_limits(),restoreHold=True))
                    reopened=worker.call('session.info')
                    if controller_before is not None and getattr(worker,'_controller_process',None)!=controller_before:
                        raise RuntimeError('ContextFS navigation replaced its existing controller')
                    new_worker=worker
                else:
                    if self.case['worker_resumption']=='in_process':
                        restored=self.restore_in_place(worker,driver,target,identity,current,phases,temporary,
                                                       timelines=timelines,values=timed_values)
                        if isinstance(restored,str):
                            fallback=restored
                        else:
                            receipt,reopened=restored
                            new_worker=worker
                    if self.case['worker_resumption']=='relaunch' or fallback is not None:
                        receipt,new_worker,reopened=self.restore_relaunch(worker,driver,target,identity,paired,launch,phases)
            from registered_recovery import replacement_ownership
            with replacement_ownership(new_worker):
                self.assert_fenced(gate)
                goal=(reopened.get('nativeGoal') or {}).get('goal') or {}
                resident=self.spec['system'] in ('contextfs','crab')
                in_place=self.spec['system'] in FILE_ONLY and new_worker is worker
                if (not isinstance(reopened.get('incarnation'),str) or not reopened['incarnation'] or
                        (reopened['incarnation']!=target['source_worker_incarnation'] if resident else
                         reopened['incarnation']!=current['incarnation'] if in_place else
                         reopened['incarnation']==target['source_worker_incarnation'] or new_worker.name==worker.name)):
                    raise RuntimeError('historical restore returned the wrong native worker incarnation')
                if (reopened.get('id')!=target['session_id'] or reopened.get('leafId')!=target['leaf_id'] or
                        (reopened.get('restoreHold') or {}).get('active') is not True or
                        any(goal.get(k)!=target['goal'].get(k) for k in ('goalId','objective','status'))):
                    raise RuntimeError('native restore did not retain exact historical session/Goal/leaf under hold')
                if any(self.budget.ledger[k]!=v for k,v in stop_ledger.items() if k!='recoveries'):
                    # CRAB may conservatively retain newly unknown abort usage.
                    if not self.native_request or any(self.budget.ledger[k]!=v for k,v in stop_ledger.items() if k not in ('recoveries','unknownUsage')):
                        raise RuntimeError('historical restore changed authoritative external ledger')
                after=self.shared.snapshot()
                if any(after[k]!=spent[k] for k in ('issued_requests','charged_budget_output_tokens','original_deadline_monotonic_ns')):
                    raise RuntimeError('historical restore changed external spend/deadline')
                # All target/native/Goal/spend guards passed. After the last
                # restore only cumulative events are needed; a scripted row
                # keeps pairing points for its next restore.
                self.progress.selection_sealed=self.number==self.case['max_restores']
                restored_ns=time.monotonic_ns()
                # End to end = the method's own restore + the agent's resumption
                # until the restored worker is usable.
                native=native_restore_ns(self.spec['system'],receipt)
                if self.spec['system']=='agentsfs' and 'worker_launch_ns' in phases:
                    timed_values['native_restore_ns_undivided']='relaunch_path_not_divided'
                # Read after the last mark: reading it is no part of the restore.
                if 'bridge_rebind_ns' in phases and hasattr(driver,'bridge_rebind_timeline'):
                    rebind=driver.bridge_rebind_timeline(phases['owner_restart_ns'],phases['bridge_rebind_ns'])
                    driver_timeline(timelines,'bridge_rebind_ns',rebind,timed_values)
                    if rebind.get('missing'):
                        timed_values['bridge_rebind_ns_undivided']=rebind['missing']
                parts=restore_parts(started_ns,restored_ns,native,phases,timelines,timed_values)
                # The marks themselves, with whose restore they are.
                parts['raw_timeline']=dict(started_ns=started_ns,restored_ns=restored_ns,phases=dict(phases),
                    parts=timelines,identity=dict(identity))
                if self.spec['system'] in FILE_ONLY:
                    parts['resumption_path']='in_process' if in_place else 'relaunch'
                    if fallback is not None:
                        parts['fallback_reason']=fallback
                    if 'container_drain_ns' in phases:
                        parts['drain_evidence']=self.evidence('restore-drain.json').name
                    # Either path: what the agent resumes from is the target branch.
                    parts['restored_context']=self.check_context(new_worker,target)
                    self.first_request=self.context_tool_calls(current['leafId'],target['leaf_id'])
                self.state['filesystem_equivalence']=self.compare_restored(target)
                self.state['restores'].append(dict(stop_tool_count=self.pending_boundary['stop_count'],target_tool_count=target['tool_count'],
                    drawn_target_tool_count=drawn,
                    point_id=target['point_id'],filesystem_equivalence=self.state['filesystem_equivalence'],**parts))
                self.worker=new_worker; self.ingest()
                self.state.update(status='awaiting_continuation',restored=receipt,continuation_contract='same_original_goal',
                    restored_monotonic_ns=restored_ns,continuation_start_count=self.progress.count,
                    continuation_identity=dict(identity), continuation_request_offset=len(self.progress.requests))
                atomic_json(self.evidence('session-restored.json'),reopened)
                self.event('restored',point_id=target['point_id'])
                return new_worker,reopened,('/goal resume' if goal['status']=='paused' else
                    'Continue the original task from the restored historical state. Perform the remaining real task work.')

    def native_target(self, target):
        return target['point_id'] if self.spec['system']=='agentsfs' else target['native_point']

    def navigate(self, worker, target):
        """session.info, the public tree navigation to the target leaf under the
        Goal restore hold, session.info again."""
        reopened=worker.call('session.info')
        if reopened['id']!=target['session_id']:
            raise RuntimeError('reopened historical session identity differs')
        response=worker.call('session.navigate',dict(targetId=target['leaf_id'],restoreHold=True))
        if response.get('cancelled') is not False:
            raise RuntimeError('historical session navigation cancelled')
        return worker.call('session.info')

    def check_context(self, worker, target):
        """The model context the worker holds is the target branch read anew from
        the session file: nothing of the discarded branch stays in memory."""
        context=worker.call('session.context')
        if (context.get('leafId')!=target['leaf_id'] or not context.get('agentContextSha256') or
                context['agentContextSha256']!=context.get('fileBranchContextSha256')):
            raise RuntimeError('restored model context differs from the target branch of the session file')
        return context

    def context_tool_calls(self, stop_leaf, target_leaf):
        """The tool calls of the target branch and of the discarded one, for the
        first request of the continuation (check_first_request)."""
        def calls(entries):
            return {entry['message']['toolCallId'] for entry in entries
                    if (entry.get('message') or {}).get('role')=='toolResult'}
        return dict(target=calls(self.progress.branch(target_leaf)),discarded=calls(self._tail(stop_leaf,target_leaf) or []))

    def check_first_request(self, payload, binding):
        """The first model request of the restored continuation carries tool calls
        of the target branch only, none of the discarded one: what the agent
        resumes from is the target state, in its model context too."""
        identity,expected=binding.get('identity') or {},self.state['continuation_identity']
        if identity.get('recoveryEpoch')!=expected['recoveryEpoch'] or identity.get('controlEpoch',-1)<=expected['controlEpoch']:
            return
        sent=set()
        for message in payload.get('messages') or []:
            if message.get('role')=='tool' and isinstance(message.get('tool_call_id'),str):
                sent.add(message['tool_call_id'])
            sent.update(call['id'] for call in message.get('tool_calls') or [] if isinstance(call,dict) and isinstance(call.get('id'),str))
        calls,self.first_request=self.first_request,None
        record=dict(target_branch_tool_calls=len(calls['target']),target_branch_in_request=len(sent&calls['target']),
            discarded_tool_calls=len(calls['discarded']),discarded_in_request=len(sent&calls['discarded']),
            outside_target_branch=len(sent-calls['target']))
        self.state['restores'][-1]['first_request_context']=record
        self.persist()
        if record['discarded_in_request'] or record['outside_target_branch']:
            raise RuntimeError('the first request after the restore carries tool calls outside the target branch')

    def restore_relaunch(self, worker, driver, target, identity, paired, launch, phases):
        """The file-only restore as it was before: remove the Pi worker
        with its task container, restore, launch a new worker on the paired
        session copy and navigate it."""
        worker.close()
        phases['worker_close_ns']=time.monotonic_ns()
        self.state['restore_attempted']=True; self.persist()
        receipt=driver.restore(self.native_target(target))
        phases['native_call_ns']=time.monotonic_ns()
        if self.spec['system']=='agentsfs':
            driver.restart_after_restore()
            phases['owner_restart_ns']=time.monotonic_ns()
        new_worker=launch(identity['recoveryEpoch'],paired,restore_hold=True)
        phases['worker_launch_ns']=time.monotonic_ns()
        from registered_recovery import replacement_ownership
        with replacement_ownership(new_worker):
            reopened=self.navigate(new_worker,target)
            phases['session_ns']=time.monotonic_ns()
        return receipt,new_worker,reopened

    def restore_in_place(self, worker, driver, target, identity, current, phases, temporary=None, timelines=None, values=None):
        """The file-only restore inside the running Pi worker and task container,
        as ContextFS restores inside its worker: hand the worker over to the new
        epoch, prove the task container drained, let the method restore the
        files, navigate the same session to the target leaf. Returns (receipt,
        session), or, before any native change, the reason the container was
        not drained: the caller then relaunches, as before."""
        # ContextFS's epoch handover: every late effect of the stopped epoch is denied from here.
        worker.epoch=identity['recoveryEpoch']
        worker._liveness_rebind_epoch=worker.epoch
        atomic_json(worker.control/'epoch.json',dict(epoch=worker.epoch))
        worker.call('control.rebind',dict(identity=dict(identity),ledger=self.budget.ledger,
            limits=self.budget.worker_limits(),restoreHold=True))
        phases['worker_rebind_ns']=time.monotonic_ns()
        from methods.mount_references import RestoreDrainRefused
        evidence=self.evidence('restore-drain.json')
        timelines=timelines if timelines is not None else {}
        drain_started=time.monotonic_ns()
        try:
            drained=worker.drain_for_restore(self.workspace)
            drain_proved=time.monotonic_ns()
            if hashlib.sha256(worker.session_path(current).read_bytes()).hexdigest()!=self.state['pair']['session_sha256']:
                raise RestoreDrainRefused('the session file changed after the restore pair was taken',drained)
            if (temporary or {}).get('uncheckpointed_payload'):
                # The relaunch discards what the container keeps outside its checkpointed workspace; in place it would stay.
                raise RestoreDrainRefused('the task container holds uncheckpointed temporary payload in '+
                    ', '.join(row['path'] for row in temporary['uncheckpointed_payload']),
                    dict(drained,uncheckpointed_payload=temporary['uncheckpointed_payload']))
        except RestoreDrainRefused as refused:
            atomic_json(evidence,dict(refused.receipt,refused=str(refused)))
            phases['container_drain_ns']=time.monotonic_ns()
            self.event('in-place-fallback',reason=str(refused))
            return str(refused)
        drain_checked=time.monotonic_ns()
        atomic_json(evidence,drained)
        drain_recorded=time.monotonic_ns()
        agentsfs=self.spec['system']=='agentsfs'
        if agentsfs:
            # Its native restore stops the owner: no request leaves this bridge incarnation any more.
            worker.call('bridge.rebind',dict(phase='retire'))
        phases['container_drain_ns']=time.monotonic_ns()
        timelines['container_drain_ns']=[['drain_proof_ns',drain_started,drain_proved],
            ['drain_session_check_ns',drain_proved,drain_checked],['drain_record_ns',drain_checked,drain_recorded],
            *([['bridge_retire_ns',drain_recorded,phases['container_drain_ns']]] if agentsfs else [])]
        self.state['restore_attempted']=True; self.persist()
        receipt=driver.restore(self.native_target(target),drained=drained)
        phases['native_call_ns']=time.monotonic_ns()
        driver_timeline(timelines,'native_call_ns',receipt,values)
        if agentsfs:
            restarted=driver.restart_owner_after_restore()
            phases['owner_restart_ns']=time.monotonic_ns()
            driver_timeline(timelines,'owner_restart_ns',restarted,values)
            # Registration with the restarted owner, the same bound as a worker launch that registers it.
            from worker_client import READINESS_TIMEOUT_S
            worker.call('bridge.rebind',dict(phase='register',timeoutMs=int(READINESS_TIMEOUT_S*1000)),timeout=READINESS_TIMEOUT_S+30)
            phases['bridge_rebind_ns']=time.monotonic_ns()
        reopened=self.navigate(worker,target)
        phases['session_ns']=time.monotonic_ns()
        return receipt,reopened

    def point_available(self, pair):
        point=pair['native_point']; system=self.spec['system']
        if system in ('branchfs','deltafs-core'):
            return self.driver.points.get(pair['point_id'])==point and not getattr(self.driver,'fenced',None)
        if system=='agentsfs':
            return self.driver.adapter.points.get(pair['point_id'])==point['generation'] and Path(point['artifact']).is_file()
        if system=='contextfs':
            # The metadata file keeps only the newest 50 checkpoints; the live
            # extension still restores older ones, and restore_historical
            # confirms the exact checkpoint it restored.
            artifact=point['artifact']; path=Path(artifact['path'])
            return (not path.is_symlink() and path.is_file() and path.stat().st_size==artifact['size_bytes'] and
                    hashlib.sha256(path.read_bytes()).hexdigest()==artifact['sha256'])
        if system=='crab':
            path=Path(point['manifest'])
            return (not path.is_symlink() and path.is_file() and path.stat().st_size<=1024*1024 and
                json.loads(path.read_text())==point['native_manifest'] and
                any(row.get('checkpoint_id')==pair['point_id'] for row in self.worker.bridge.sandbox.checkpoints.list()))
        return False

    def assert_fenced(self, gate):
        status=gate.status()
        if (status.get('state')!='frozen' or status.get('inflight') or
                status.get('admission_observer_failure') is not None or not self.shared.snapshot()['settlement_complete']):
            raise RuntimeError('historical restore requires frozen, drained, settled admission')

    def verify_continuation(self, worker, *, required=True, budget_stop=None):
        """Without required, a continuation that has not yet done its work waits.

        budget_stop names the budget stop that ended the resumed attempt (Pi's
        controlled stop, or the admission that refused to start it). When it
        ended the attempt before any original-task tool completed, on the
        paired session and Goal, the restore stands without a continuation:
        restored_not_continued, a budget outcome. Every other
        missing continuation still fails."""
        if self.state['status']!='awaiting_continuation':
            return
        self.worker=worker; self.ingest()
        epoch=self.state['continuation_identity']['recoveryEpoch']
        control=self.state['continuation_identity']['controlEpoch']
        fresh={row['call_id']:row for row in self.progress.requests[self.state['continuation_request_offset']:]
            if row['event']=='pi-gate-request' and
            all((row.get('binding') or {}).get('identity',{}).get(k)==self.identity.get(k) for k in ('runId','trialId')) and
            (row.get('binding') or {}).get('identity',{}).get('recoveryEpoch')==epoch and
            (row.get('binding') or {}).get('identity',{}).get('controlEpoch',-1)>control}
        settled={row['call_id'] for row in self.progress.requests[self.state['continuation_request_offset']:]
            if row['event']=='pi-gate-settled' and row.get('failure') is None and row['call_id'] in fresh}
        tools=[call for (event_epoch,call),row in self.progress.completed.items() if event_epoch==epoch and
            row['count']>self.state['continuation_start_count'] and row.get('control_epoch',-1)>control and
            any(row.get('host_sequence',-1)>fresh[request]['sequence'] for request in settled)]
        if not required and (not settled or not tools):
            return
        current=worker.call('session.info',dict(includeEntries=False))
        goal=(current.get('nativeGoal') or {}).get('goal') or {}
        pair=self.state['pair']
        paired=(current.get('id')==pair['session_id'] and goal.get('goalId')==pair['goal']['goalId'] and
                goal.get('objective')==pair['goal']['objective'])
        if budget_stop and paired and not tools:
            requests=sorted(settled)
            self.state.update(status='restored_not_continued',reason='budget_exhausted_before_first_original_task_tool',
                continuation_stop=budget_stop,same_goal_continued=False,continuation_request_ids=requests)
            self.state['restores'][-1].update(continuation_stop=budget_stop,continuation_tool_call_ids=[],
                continuation_request_ids=requests)
            atomic_json(self.evidence('session-final.json'),current)
            self.event('not-continued',stop=budget_stop,request_ids=requests)
            return
        if not settled or not tools or not paired:
            raise RuntimeError('historical restore lacks fresh actual upstream request and completed original-task tool')
        self.state.update(status='restored_and_continued',native_recovery_qualified=True,
            same_goal_continued=True,continuation_tool_call_ids=tools,continuation_request_ids=sorted(settled))
        self.state['restores'][-1].update(continuation_tool_call_ids=tools,continuation_request_ids=sorted(settled))
        atomic_json(self.evidence('session-final.json'),current)
        self.event('continued',tool_call_ids=tools,request_ids=sorted(settled))
        if self.remaining():
            # The next scripted stop is armed only after this one continued.
            self.pending_boundary=None
            self.state['status']='awaiting_semantic_trigger'
            self.persist()

    def finalize_terminal(self, *, terminal_status, drain, error=None, reason=None):
        if drain.get('qualified') is not True or error is not None:
            raise RuntimeError('seeded candidate has unproved drain or recovery failure')
        if (self.state['status']=='awaiting_semantic_trigger' and (not self.fault_started or self.remaining()) and
                self.pending_boundary is None):
            # A scripted row whose script ended before its next stop keeps the
            # restores it made in state['restores'].
            self.not_triggered(reason or 'early_finish_before_K_or_usable_native_point')
        if self.state['status'] in ('not_applicable','not_triggered','restored_and_continued','restored_not_continued'):
            self.ingest();self.persist();self.seal_history()
            return
        raise RuntimeError('historical recovery did not complete safely: '+self.state['status'])
