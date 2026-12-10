"""Public host recovery contracts; native success requires separate Linux proof."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from evaluation import resolve_execution
from registered_recovery import resolve
ROOT = Path(__file__).resolve().parents[4]


def spec(system='contextfs', arm='base', repeat=1):
    return dict(identity='terminal-bench:public-task', system=system, arm=arm,
        evaluation=dict(purpose='recovery', repeat=repeat), goal_capture=dict(enabled=True),
        recovery=dict(enabled=True, boundary='tool', selection=dict(kind='seeded-progress', seed=42,
            tool_window=[2, 4], target='after-tool', max_restores=1)))


def context(session):
    """A worker's session.context: its model context equal to the branch it reads anew from the file."""
    return dict(leafId=session['leafId'],messages=3,agentContextSha256='same',fileBranchContextSha256='same')


class SelectionTests(unittest.TestCase):
    def test_materialize_freezes_method_independent_K_and_rejects_tampering(self):
        rows = [resolve_execution(spec(system, arm)) for system, arm in
                [('agentsfs','base'), ('agentsfs','opt'), ('contextfs','base'), ('nocp','base')]]
        selections = [row['recovery']['selection'] for row in rows]
        self.assertTrue(all('tool_count' in value for value in selections), 'K must freeze before execution')
        self.assertTrue(all(value == selections[0] for value in selections))
        changed = copy.deepcopy(rows[0]); changed['recovery']['selection']['tool_count'] += 1
        with self.assertRaises(ValueError): resolve_execution(changed)

    def test_cohort_windows_freeze_per_task_with_one_method_independent_target_tool(self):
        declared = spec()
        selection = declared['recovery']['selection']
        del selection['tool_window']
        selection['tool_windows'] = {'terminal-bench:public-task': [5, 5], 'terminal-bench:other': [9, 9]}
        frozen = [resolve_execution(dict(copy.deepcopy(declared), system=system))['recovery']['selection']
                  for system in ('agentsfs', 'crab')]
        self.assertEqual(frozen[0], frozen[1])
        self.assertEqual((frozen[0]['tool_window'], frozen[0]['tool_count']), ([5, 5], 5))
        self.assertNotIn('tool_windows', frozen[0])
        # The target is the point after tool j, max(2, ceil(K/4)) <= j < K, the same for every method.
        self.assertTrue(2 <= frozen[0]['target_tool_count'] < 5)
        other = copy.deepcopy(declared)
        other['recovery']['selection']['tool_windows'] = {'terminal-bench:other': [9, 9]}
        with self.assertRaises(ValueError): resolve_execution(other)
        changed = resolve_execution(copy.deepcopy(declared))
        changed['recovery']['selection']['target_tool_count'] += 1
        with self.assertRaises(ValueError): resolve_execution(changed)
        early = copy.deepcopy(declared)
        early['recovery']['selection']['tool_windows'] = {'terminal-bench:public-task': [1, 3]}
        with self.assertRaises(ValueError): resolve_execution(early)  # K = 1 leaves no earlier tool

    def test_target_tool_is_drawn_from_a_quarter_of_K_on_and_is_the_same_for_every_method(self):
        # Plan E3B: j comes from [max(2, ceil(K/4)), K-1]. Before, j came
        # from [1, K-1]: w2fa 31 (AgentSFS opt, gpt2-codegolf, repeat 1) drew K=21,
        # j=1, before the first mutating tool, so AgentSFS had no point to pair
        # (not_triggered) while CRAB restored the same block.
        methods = [('agentsfs', 'base'), ('agentsfs', 'opt'), ('branchfs', 'base'), ('deltafs-core', 'base'),
                   ('contextfs', 'base'), ('crab', 'base'), ('nocp', 'base')]
        def frozen(identity, repeat, window, seed=42):
            values = []
            for system, arm in methods:
                declared = spec(system, arm, repeat)
                declared['identity'] = identity
                declared['recovery']['selection'].update(seed=seed, tool_window=window)
                selection = resolve_execution(declared)['recovery']['selection']
                values.append((selection['tool_count'], selection['target_tool_count']))
            self.assertEqual(len(set(values)), 1, (identity, repeat, window))
            return values[0]
        low = lambda K: max(2, -(-K // 4))
        offsets = set()
        for K in range(3, 61):
            for repeat in (1, 2):
                for identity in ('terminal-bench:public-task', 'terminal-bench:other'):
                    stop, target = frozen(identity, repeat, [K, K])
                    self.assertEqual(stop, K)
                    self.assertTrue(low(K) <= target <= K - 1, (identity, repeat, K, target))
                    offsets.update({('low', target - low(K)), ('high', K - 1 - target)})
        # Both ends of the interval are drawn.
        self.assertTrue({('low', 0), ('high', 0)} <= offsets)
        # Small K: K=2 leaves no j >= 2 below K, so the bound yields to j < K (j=1,
        # as before); K=3 has only j=2; up to K=8 the bound is 2, from K=9 it is ceil(K/4).
        self.assertEqual(frozen('terminal-bench:public-task', 1, [2, 2]), (2, 1))
        self.assertEqual(frozen('terminal-bench:public-task', 1, [3, 3]), (3, 2))
        self.assertEqual({frozen('terminal-bench:public-task', repeat, [4, 4])[1] for repeat in range(1, 30)}, {2, 3})
        self.assertEqual(min(frozen('terminal-bench:public-task', repeat, [9, 9])[1] for repeat in range(1, 60)), 3)
        # The W2 block of that row: K is drawn as before (21), j is no longer before ceil(21/4) = 6.
        stop, target = frozen('terminal-bench:gpt2-codegolf', 1, [15, 24], seed=20261025)
        self.assertEqual(stop, 21)
        self.assertTrue(6 <= target <= 20, target)
        # Every task and repeat of the catalog's W2 block, for every method.
        sys.path.insert(0, str(ROOT / 'benchmark/harness'))
        from experiments import Catalog
        catalog = Catalog()
        selection = catalog.blocks['w2-short']['recovery']['selection']
        for identity, repeat in sorted({(e['task'], e['repeat']) for e in catalog.entries.values() if e['block'] == 'w2-short'}):
            window = selection['tool_windows'][identity]
            stop, target = frozen(identity, repeat, window, seed=selection['seed'])
            self.assertTrue(window[0] <= stop <= window[1])
            self.assertTrue(low(stop) <= target <= stop - 1, (identity, repeat, stop, target))

    def test_scripted_restores_freeze_per_task_and_belong_only_to_a_script_row(self):
        def scripted(selection, **fields):
            declared = spec('agentsfs')
            declared.update(recovery=dict(enabled=True, boundary='tool', selection=selection),
                            model=dict(script='/task/script.json'), goal_capture=dict(enabled=False), **fields)
            return declared
        table = {'terminal-bench:public-task': [[4, 2], [7, 5]], 'terminal-bench:other': [[3, 1]]}
        frozen = resolve_execution(scripted(dict(kind='scripted', task_restores=table)))
        self.assertEqual(frozen['recovery']['selection'], dict(kind='scripted', restores=[[4, 2], [7, 5]]))
        case = resolve(ROOT, frozen)
        self.assertEqual((case['max_restores'], case['approved_regenerable_paths']), (2, []))
        self.assertEqual(resolve(ROOT, resolve_execution(spec()))['max_restores'], 1)
        for broken in ([[4, 4]], [[4, 2], [4, 1]], [[4, 2], [3, 1]], [], [[4, 2, 1]], [[4, True]]):
            with self.subTest(restores=broken), self.assertRaisesRegex(ValueError, 'increasing stops'):
                resolve_execution(scripted(dict(kind='scripted', restores=broken)))
        with self.assertRaisesRegex(ValueError, 'name this task'):
            resolve_execution(scripted(dict(kind='scripted', task_restores={'terminal-bench:other': [[3, 1]]})))
        # Restores named by tool counts mean nothing without a fixed script.
        unscripted = resolve_execution(scripted(dict(kind='scripted', restores=[[4, 2]])))
        del unscripted['model']['script']
        with self.assertRaisesRegex(ValueError, 'W4 script row'):
            resolve(ROOT, unscripted)
        seeded_script = resolve_execution(dict(spec(), model=dict(script='/task/script.json')))
        with self.assertRaisesRegex(ValueError, 'W4 script row'):
            resolve(ROOT, seeded_script)

    def test_seeded_does_not_load_registered_task_hook_and_nocp_is_explicit(self):
        for method in ['nocp', 'agentsfs', 'branchfs', 'deltafs-core', 'contextfs', 'crab']:
            declared = resolve_execution(spec(method))
            case = resolve(ROOT, declared)
            self.assertEqual(case['selection']['kind'], 'seeded-progress')
            self.assertNotIn('hook_path', case)
            self.assertEqual(case['approved_regenerable_paths'], [])


class ProgressTests(unittest.TestCase):
    def test_unique_admitted_completed_includes_errors_and_survives_epoch(self):
        from seeded_recovery import Progress
        progress = Progress()
        def event(name, **data):
            progress.frame(dict(type='event', event=name, identity=dict(recoveryEpoch=0), **data))
        event('tool.admitted', toolCallId='bad', toolName='bash')
        event('sdk', native=dict(type='tool_execution_end', toolCallId='bad', toolName='bash', isError=True))
        event('sdk', native=dict(type='tool_execution_end', toolCallId='bad', toolName='bash', isError=True))
        event('sdk', native=dict(type='tool_execution_end', toolCallId='unadmitted', toolName='write'))
        event('tool.admitted', toolCallId='goal', toolName='get_goal')
        event('sdk', native=dict(type='tool_execution_end', toolCallId='goal', toolName='get_goal'))
        self.assertEqual(progress.count, 1)
        progress.frame(dict(event='tool.admitted', identity=dict(recoveryEpoch=1), toolCallId='bad', toolName='bash'))
        progress.frame(dict(event='sdk', identity=dict(recoveryEpoch=1), native=dict(type='tool_execution_end', toolCallId='bad', toolName='bash', isError=False)))
        self.assertEqual(progress.count, 2)
        # Replayed historical events cannot decrease or re-add spend.
        event('sdk', native=dict(type='tool_execution_end', toolCallId='bad', toolName='bash', isError=True))
        self.assertEqual(progress.count, 2)

    def test_history_requires_capture_goal_ancestor_and_completed_progress(self):
        from seeded_recovery import Progress
        progress = Progress()
        goal = dict(goalId='g', objective='original', status='active')
        entries = [dict(id='g',parentId=None,type='custom',customType='pi-codex-goal',data=dict(kind='set',goal=goal)),
            dict(id='a',parentId='g',type='message',message=dict(role='toolResult',toolName='bash',toolCallId='a',isError=True)),
            dict(id='b',parentId='a',type='message',message=dict(role='toolResult',toolName='read',toolCallId='b',isError=False))]
        for e in entries: progress.entry(e)
        progress.count=1
        progress.completed[(0,'a')]=dict(count=1, tool='bash')
        session=dict(id='s',leafId='a',path='/pi-session/s.jsonl',incarnation='worker')
        progress.capture('cp1',dict(identifier='cp1'), session)
        self.assertEqual(progress.history[0]['goal'], goal)
        progress.count=2; progress.completed[(0,'b')]=dict(count=2,tool='read')
        self.assertEqual(progress.select(dict(session,leafId='b'),1)['point_id'],'cp1')
        self.assertIsNone(progress.select(session,1))  # the pair's own leaf is the stop: nothing to roll back
        progress.entry(dict(id='other',parentId='g',type='message',message=dict(role='toolResult',toolName='read',toolCallId='other')))
        self.assertIsNone(progress.select(dict(session,leafId='other'),1))
        # A newly observed old CP cannot be silently bound to a later stop.
        progress.capture('cp1',dict(identifier='cp1'),dict(session,leafId='b'))
        self.assertEqual(progress.history[0]['leaf_id'],'a')

    def test_target_is_the_first_pair_after_tool_j(self):
        from seeded_recovery import Progress
        progress = Progress()
        goal = dict(goalId='g', objective='original', status='active')
        progress.entry(dict(id='g',parentId=None,type='custom',customType='pi-codex-goal',data=dict(kind='set',goal=goal)))
        session=dict(id='s',path='/pi-session/s.jsonl',incarnation='worker')
        for count, parent in enumerate(['g','t1','t2','t3'], 1):
            call='t%d' % count
            progress.entry(dict(id=call,parentId=parent,type='message',message=dict(role='toolResult',toolName='write',toolCallId=call)))
            progress.count=count; progress.completed[(0,call)]=dict(count=count,tool='write')
            progress.capture('cp%d' % count,dict(identifier='cp%d' % count),dict(session,leafId=call),count=count)
            if count == 2:  # a pre-tool point of tool 3 carries the same count and comes later
                progress.capture('pre3',dict(identifier='pre3'),dict(session,leafId=call),count=count)
        stop = dict(session, leafId='t4')
        self.assertEqual([progress.select(stop, j)['point_id'] for j in (1, 2, 3)], ['cp1', 'cp2', 'cp3'])
        self.assertIsNone(progress.select(stop, 4))  # the stop itself is not a target
        self.assertIsNone(progress.select(stop, 9))  # no point after that tool: not triggered

    def test_a_target_inside_a_model_turn_is_the_boundary_that_ends_the_turn(self):
        # W2: the model ran tools j and j+1
        # in one turn. No request boundary followed tool j, so CRAB had no point
        # there, BranchFS/DeltaFS-core did not pair theirs, and the oracle had no
        # tree to compare a ContextFS restore with. The target is the boundary
        # that ends the turn holding tool j, the same rule for every method.
        from seeded_recovery import Progress, SeededRecovery
        import workspace_manifest
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); workspace = root/'app'; workspace.mkdir(); (root/'manifests').mkdir()
            progress = Progress()
            goal = dict(goalId='g', objective='original', status='active')
            progress.entry(dict(id='g',parentId=None,type='custom',customType='pi-codex-goal',data=dict(kind='set',goal=goal)))
            session = dict(id='s',path='/pi-session/s.jsonl',incarnation='worker')
            recovery = object.__new__(SeededRecovery)
            recovery.scanner, recovery.manifests, recovery.state = workspace_manifest.ManifestScanner(workspace), {}, {}
            recovery.output, recovery.progress, recovery.spec = root, progress, dict(system='crab')
            recovery.case = dict(selection=dict(kind='seeded-progress', tool_count=6, target_tool_count=3))
            parent = 'g'
            for turn in (['t1', 't2'], ['t3', 't4'], ['t5', 't6']):  # two tools a turn, j=3 inside the second
                for call in turn:
                    progress.entry(dict(id=call,parentId=parent,type='message',message=dict(role='toolResult',toolName='write',toolCallId=call)))
                    progress.count += 1; progress.completed[(0,call)] = dict(count=progress.count,tool='write'); parent = call
                (workspace/'f').write_text(call)
                recovery.record_manifest()  # the request boundary after the turn
                progress.capture('cp-'+call,dict(identifier='cp-'+call),dict(session,leafId=call),count=progress.count)
            stop = dict(session, leafId='t6')
            self.assertEqual(recovery.state['target_boundary_tool_count'], 4)  # j=3 inside the turn: j'=4
            self.assertEqual(sorted(recovery.manifests), [4])
            self.assertEqual(recovery.select(stop)['point_id'], 'cp-t4')
            # Tools j to K in one turn: no boundary between, a distinct not-triggered reason.
            recovery.state, recovery.manifests = {}, {}
            recovery.case = dict(selection=dict(kind='seeded-progress', tool_count=6, target_tool_count=5))
            for count in (2, 4, 6):
                progress.count = count; recovery.record_manifest()
            self.assertIsNone(recovery.select(stop))
            self.assertEqual(recovery.no_target_reason(), 'no_request_boundary_between_target_and_stop')
            # j at the end of a turn is unchanged: j'=j.
            recovery.state, recovery.manifests = {}, {}
            recovery.case = dict(selection=dict(kind='seeded-progress', tool_count=6, target_tool_count=4))
            for count in (2, 4, 6):
                progress.count = count; recovery.record_manifest()
            self.assertEqual((recovery.state['target_boundary_tool_count'], sorted(recovery.manifests)), (4, [4]))
            self.assertEqual(recovery.select(stop)['point_id'], 'cp-t4')
            self.assertEqual(recovery.drawn_target(), 4)

    def test_a_point_before_read_only_tools_is_the_target_after_them(self):
        # W2: tools 3-7 were reads in one
        # turn and j'=7; BranchFS, DeltaFS-core and AgentSFS checkpoint after a
        # mutating tool only, so their last point (after tool 2) holds the tree
        # at 7. It is paired at the target boundary with that boundary's leaf;
        # a mutating tool in between, or a method with its own point there, is not.
        from seeded_recovery import Progress, SeededRecovery
        for system, tools, expected in (
                ('branchfs', ['write', 'bash', 'read', 'read', 'read'], ('cp-t2', 5, 't5', 2)),
                ('agentsfs', ['write', 'bash', 'read', 'read', 'read'], ('cp-t2', 5, 't5', 2)),
                ('contextfs', ['write', 'bash', 'read', 'read', 'read'], ('cp-t2', 5, 't5', 2)),  # no turn_end point for a read-only turn
                ('deltafs-core', ['write', 'bash', 'read', 'bash', 'read'], None),  # tool 4 changed the tree
                ('crab', ['write', 'bash', 'read', 'read', 'read'], None)):          # its own point at every boundary
            with self.subTest(system=system):
                progress = Progress()
                goal = dict(goalId='g', objective='original', status='active')
                progress.entry(dict(id='g',parentId=None,type='custom',customType='pi-codex-goal',data=dict(kind='set',goal=goal)))
                session = dict(id='s',path='/pi-session/s.jsonl',incarnation='worker')
                parent = 'g'
                for count, name in enumerate(tools, 1):
                    call = 't%d' % count
                    progress.entry(dict(id=call,parentId=parent,type='message',message=dict(role='toolResult',toolName=name,toolCallId=call)))
                    progress.count = count; progress.completed[(0,call)] = dict(count=count,tool=name); parent = call
                    if count == 2:  # the method's point after its last mutating tool before the reads
                        progress.capture('cp-t2',dict(identifier='cp-t2'),dict(session,leafId=call),count=count)
                recovery = object.__new__(SeededRecovery)
                recovery.progress, recovery.spec = progress, dict(system=system)
                recovery.case = dict(selection=dict(kind='seeded-progress', tool_count=7, target_tool_count=4))
                recovery.state = dict(target_boundary_tool_count=5)  # the boundary after tool 5
                recovery.carry_past_reads(dict(session, leafId='t5'))
                recovery.carry_past_reads(dict(session, leafId='t5'))  # once only
                stop = dict(session, leafId='t5')
                progress.entry(dict(id='t6',parentId='t5',type='message',message=dict(role='toolResult',toolName='bash',toolCallId='t6')))
                progress.count = 6
                pair = progress.select(dict(session, leafId='t6'), 5)
                self.assertEqual(None if pair is None else (pair['point_id'], pair['tool_count'], pair['leaf_id'],
                                 pair['carried_from_tool_count']), expected)
                self.assertEqual(len([p for p in progress.history if p['tool_count'] == 5]), 0 if expected is None else 1)

    def test_a_restore_discards_its_later_points_for_every_later_selection(self):
        # A, B, back to A, C, D: B went with its branch, so no later restore,
        # seeded or scripted, can return to it.
        from seeded_recovery import Progress, SeededRecovery
        progress = Progress()
        goal = dict(goalId='g', objective='original', status='active')
        progress.entry(dict(id='g',parentId=None,type='custom',customType='pi-codex-goal',data=dict(kind='set',goal=goal)))
        session=dict(id='s',path='/pi-session/s.jsonl',incarnation='worker')
        def tool(call, parent, count):
            progress.entry(dict(id=call,parentId=parent,type='message',message=dict(role='toolResult',toolName='write',toolCallId=call)))
            progress.count=count; progress.completed[(0,call)]=dict(count=count,tool='write')
            progress.capture('cp-'+call,dict(identifier='cp-'+call),dict(session,leafId=call),count=count)
        tool('a','g',1); tool('b','a',2)
        tool('c','a',3); tool('d','c',4)  # continued from A after the first restore
        stop=dict(session,leafId='d')
        self.assertEqual([progress.select(stop,j)['point_id'] for j in (1,3)],['cp-a','cp-c'])
        self.assertIsNone(progress.select(stop,2))
        recovery=object.__new__(SeededRecovery)
        recovery.case=dict(selection=dict(kind='scripted',restores=[[2,1],[4,2]]))
        recovery.state=dict(restores=[dict()])
        recovery.progress=progress
        self.assertIsNone(recovery.select(stop))
        recovery.case['selection']['restores'][1]=[4,3]
        self.assertEqual(recovery.select(stop)['point_id'],'cp-c')

    def test_the_next_tools_pre_tool_point_is_not_the_point_after_tool_j(self):
        # W4 ( w4e164b scale 33, ContextFS x files-100000 on a
        # slow disk): the extension's 30 s control timeout lost its point after
        # tool 1, so the only pair at count 1 was tool 2's pre-tool point, taken
        # after the next model reply. Restoring it put that reply in the session
        # and the open-loop script answered the next turn with its closing step.
        # The point after tool j precedes the next reply (the j' request
        # boundary): with none the row is not triggered, naming the lost point.
        from seeded_recovery import Progress, SeededRecovery
        def contextfs(lost):
            progress = Progress()
            goal = dict(goalId='g', objective='original', status='active')
            session = dict(id='s', path='/pi-session/s.jsonl', incarnation='worker')
            leaf = [None]
            def append(identifier, **fields):
                progress.entry(dict(id=identifier, parentId=leaf[0], **fields)); leaf[0] = identifier
            def point(identifier, trigger):
                append(identifier, type='custom', customType='agentvfs_checkpoint',
                       data=dict(checkpointId=identifier, trigger=trigger))
                progress.capture(identifier, dict(id=identifier), dict(session, leafId=identifier),
                                 count=progress.count_prefix[identifier])
            append('g', type='custom', customType='pi-codex-goal', data=dict(kind='set', goal=goal))
            append('u', type='message', message=dict(role='user'))
            for tool in (1, 2, 3, 4):  # one bash a reply, as in a W4 script
                call = 't%d' % tool
                append('a%d' % tool, type='message', message=dict(role='assistant'))
                point('pre%d' % tool, 'pre-tool')  # count tool-1, after reply `tool`
                progress.count = tool; progress.completed[(0, call)] = dict(count=tool, tool='bash')
                append(call, type='message', message=dict(role='toolResult', toolName='bash', toolCallId=call))
                if not (lost and tool == 1):
                    point('post%d' % tool, 'tool')  # count tool, before the next reply
            return progress, dict(session, leafId=leaf[0])
        def recovery(progress, selection, state):
            value = object.__new__(SeededRecovery)
            value.progress, value.spec, value.case, value.state = progress, dict(system='contextfs'), dict(selection=selection), state
            return value
        scripted, seeded = dict(kind='scripted', restores=[[4, 1]]), dict(kind='seeded-progress', tool_count=4, target_tool_count=1)
        # Its point after tool 1 present: that point, as before.
        progress, stop = contextfs(lost=False)
        self.assertEqual([progress.select(stop, j)['point_id'] for j in (1, 2, 3)], ['post1', 'post2', 'post3'])
        self.assertEqual(recovery(progress, scripted, dict(restores=[])).select(stop)['point_id'], 'post1')
        # Lost: tool 2's pre-tool point is not tool 1's; later targets are unchanged.
        progress, stop = contextfs(lost=True)
        self.assertEqual([p['point_id'] for p in progress.history if p['tool_count'] == 1], ['pre2'])
        self.assertIsNone(progress.select(stop, 1))
        self.assertEqual([progress.select(stop, j)['point_id'] for j in (2, 3)], ['post2', 'post3'])
        for selection, state in ((scripted, dict(restores=[])), (seeded, dict(restores=[], target_boundary_tool_count=1))):
            with self.subTest(kind=selection['kind']):
                value = recovery(progress, selection, state)
                self.assertIsNone(value.select(stop))
                self.assertEqual(value.no_target_reason(stop), 'method_dropped_point_after_target')
        # No pair at all at that count keeps the general reason.
        progress.history = [p for p in progress.history if p['point_id'] != 'pre2']
        self.assertEqual(recovery(progress, scripted, dict(restores=[])).no_target_reason(stop),
                         'no_available_earlier_paired_native_point')
        # The carry rule pairs the point before reads at the boundary's own leaf,
        # before the next reply: unchanged when the session holds the replies.
        progress = Progress()
        goal = dict(goalId='g', objective='original', status='active')
        session = dict(id='s', path='/pi-session/s.jsonl', incarnation='worker')
        progress.entry(dict(id='g', parentId=None, type='custom', customType='pi-codex-goal', data=dict(kind='set', goal=goal)))
        parent = 'g'
        for count, name in enumerate(['write', 'read', 'read', 'bash'], 1):
            call = 't%d' % count
            progress.entry(dict(id='a%d' % count, parentId=parent, type='message', message=dict(role='assistant')))
            progress.count = count; progress.completed[(0, call)] = dict(count=count, tool=name)
            progress.entry(dict(id=call, parentId='a%d' % count, type='message',
                                message=dict(role='toolResult', toolName=name, toolCallId=call)))
            parent = call
            if count == 1:
                progress.capture('cp-t1', dict(identifier='cp-t1'), dict(session, leafId=call), count=count)
            if count == 3:  # the target boundary after the reads
                value = recovery(progress, scripted, dict(restores=[]))
                value.spec = dict(system='branchfs'); value.case = dict(selection=dict(kind='scripted', restores=[[4, 3]]))
                value.carry_past_reads(dict(session, leafId=call))
        pair = progress.select(dict(session, leafId='t4'), 3)
        self.assertEqual((pair['point_id'], pair['leaf_id'], pair['carried_from_tool_count']), ('cp-t1', 't3', 1))

class ManifestScannerTests(unittest.TestCase):
    def test_scanner_matches_the_shared_oracle_and_rehashes_only_changed_files(self):
        import os
        from unittest.mock import patch
        from task_preparation import component
        import workspace_manifest
        common = component('test_seeded_common_oracle', ROOT/'baseline/harness/common.py')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'a').write_text('a'); (root/'d').mkdir(); (root/'d/b').write_text('b')
            os.link(root/'a', root/'d/hard'); os.symlink('a', root/'link')
            scanner = workspace_manifest.ManifestScanner(root)
            self.assertEqual(scanner.scan(), common.oracle(root))
            (root/'d/b').write_text('changed')
            with patch('workspace_manifest.file_sha256', wraps=workspace_manifest.file_sha256) as hashed:
                self.assertEqual(scanner.scan(), common.oracle(root))
            self.assertEqual(hashed.call_count, 1)

    def test_a_target_count_is_hashed_in_full_on_a_filesystem_without_timestamps(self):
        # ContextFS's Linux getattr reports every timestamp as 0 and keeps the
        # inode across writes: a same-size in-place rewrite keeps the cache key.
        import os
        from unittest.mock import patch
        from seeded_recovery import SeededRecovery, Progress
        import workspace_manifest
        class ZeroTimes:
            def __init__(self, entry): self.entry, self.name, self.path = entry, entry.name, entry.path
            def stat(self, follow_symlinks=True):
                st = self.entry.stat(follow_symlinks=follow_symlinks)
                return SimpleNamespace(st_mode=st.st_mode, st_dev=st.st_dev, st_ino=st.st_ino, st_size=st.st_size,
                                       st_mtime_ns=0, st_ctime_ns=0, st_rdev=st.st_rdev)
        scandir = os.scandir
        with tempfile.TemporaryDirectory() as temporary, \
             patch('workspace_manifest.os.scandir', lambda path: [ZeroTimes(entry) for entry in scandir(path)]):
            root = Path(temporary); workspace = root/'app'; workspace.mkdir(); (root/'manifests').mkdir()
            recovery = object.__new__(SeededRecovery)
            recovery.scanner, recovery.manifests, recovery.state = workspace_manifest.ManifestScanner(workspace), {}, {}
            recovery.output, recovery.progress = root, Progress()
            recovery.spec = dict(system='contextfs')
            recovery.case = dict(selection=dict(kind='seeded-progress', tool_count=3, target_tool_count=2))
            def recorded(count):
                recovery.progress.count = count; recovery.record_manifest()
                return json.loads((root/'manifests'/(recovery.manifests[count]+'.json')).read_text())['entries']['f']['sha256']
            (workspace/'f').write_text('aaaa'); recovery.scanner.scan()  # a warm cache, e.g. an earlier compare
            (workspace/'f').write_text('bbbb'); recovery.scanner.scan()
            (workspace/'f').write_text('cccc')
            self.assertEqual(recorded(2), workspace_manifest.file_sha256(workspace/'f'))

    def test_only_a_restore_target_count_is_scanned(self):
        # W2: a scan at every request boundary ran
        # on the agent's path; BranchFS numbers every path afresh after each
        # checkpoint, so each scan rehashed the tree (14 s a request, 320 of the
        # 900 s budget) and the row ran out of time before its stop. Only the
        # target count is compared, so only it is scanned, once and in full.
        from seeded_recovery import SeededRecovery, Progress
        import workspace_manifest
        for selection, targets in ((dict(kind='seeded-progress', tool_count=5, target_tool_count=3), {3}),
                                   (dict(kind='scripted', restores=[[2, 1], [5, 4]]), {1, 4})):
            with self.subTest(kind=selection['kind']), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); workspace = root/'app'; workspace.mkdir(); (root/'manifests').mkdir()
                (workspace/'f').write_text('a')
                recovery = object.__new__(SeededRecovery)
                recovery.scanner, recovery.manifests, recovery.state = workspace_manifest.ManifestScanner(workspace), {}, {}
                recovery.output, recovery.progress = root, Progress()
                recovery.spec, recovery.case = dict(system='branchfs'), dict(selection=selection)
                scanned = []
                scan = recovery.scanner.scan
                recovery.scanner.scan = lambda: (scanned.append(recovery.progress.count), scan())[1]
                for count in range(7):
                    recovery.progress.count = count
                    recovery.record_manifest(); recovery.record_manifest()
                self.assertEqual(scanned, sorted(targets))
                self.assertEqual(sorted(map(int, recovery.state['workspace_manifests'])), sorted(targets))


class NativeProjectionTests(unittest.TestCase):
    def agentsfs_projection(self, root):
        from agentsfs.driver import AgentSfsDriver as Driver
        (root/'generations').mkdir()
        (root/'generations/7.json').write_text('{"committed_routes":[]}')
        # Native checkpoint fields are Unix epoch; service events are monotonic.
        epoch = 1_790_000_000_000_000_000
        mono = 3_260_000_000_000_000
        checkpoint = dict(generation=7,executor='resident',hot_success=True,
            started_at_ns=epoch+12,finished_at_ns=epoch+15)
        (root/'metrics.json').write_text(json.dumps(dict(checkpoint_events=[checkpoint])))
        rows = [
            dict(event='tool_end_accepted',sequence=2,call_id='n',at_ns=mono+10),
            dict(event='save_started',sequence=2,call_id='n',at_ns=mono+11),
            dict(event='save_completed',sequence=2,at_ns=mono+16),
            # Metrics may arrive after save_completed without delaying admission.
            dict(event='checkpoint_timing',sequence=2,at_ns=mono+20,**checkpoint)]
        for row in rows:
            row.update(owner_id='owner',run_id='run')
        adapter=SimpleNamespace(state=root,root=root,metrics=root/'metrics.json',points={},
            owner_epoch=1,owner_event_offset=0,run_id='run',process=SimpleNamespace(poll=lambda:None),
            _rpc=Mock(return_value=dict(owner_id='owner',run_id='run',completed_sequence=2)))
        driver=Driver.__new__(Driver); driver.adapter=adapter
        return driver, rows

    def write_service_rows(self, root, rows):
        (root/'service-events.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in rows))

    def test_agentsfs_completed_projection_never_flushes_or_waits(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); driver,rows=self.agentsfs_projection(root)
            self.write_service_rows(root,rows)
            points=driver.completed_recovery_points()
            self.assertEqual([p['generation'] for p in points],[7])
            self.assertEqual(points[0]['native_call_id'],'n')
            self.assertEqual(points[0]['completed_sequence'],2)
            self.assertEqual(driver.adapter._rpc.call_args_list,[unittest.mock.call('status')])
            self.assertEqual(driver.adapter.points[points[0]['id']],7)

    def test_agentsfs_projection_requires_exact_owner_sequence_generation_and_completion(self):
        for mismatch in ['owner','run','sequence','generation','checkpoint_fields','incomplete',
                         'missing_start','missing_end','wrong_call','duplicate_timing']:
            with self.subTest(mismatch=mismatch), tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary); driver,rows=self.agentsfs_projection(root)
                timing=rows[-1]
                if mismatch=='owner': timing['owner_id']='other'
                elif mismatch=='run': timing['run_id']='other'
                elif mismatch=='sequence':
                    # A completed sequence without this accepted call cannot borrow
                    # sequence 2's admission, even with matching native timing.
                    timing['sequence']=3
                    rows.extend([dict(row,sequence=3,call_id='unrelated') for row in rows[1:3]])
                    driver.adapter._rpc.return_value['completed_sequence']=3
                elif mismatch=='generation': timing['generation']=8
                elif mismatch=='checkpoint_fields': timing['finished_at_ns']+=1
                elif mismatch=='incomplete': driver.adapter._rpc.return_value['completed_sequence']=1
                elif mismatch=='missing_start': rows.pop(1)
                elif mismatch=='missing_end': rows.pop(2)
                elif mismatch=='wrong_call': rows[0]['call_id']='other'
                elif mismatch=='duplicate_timing': rows.append(dict(timing))
                self.write_service_rows(root,rows)
                self.assertEqual(driver.completed_recovery_points(),[])
                self.assertEqual(driver.adapter.points,{})
                self.assertEqual(driver.adapter._rpc.call_args_list,[unittest.mock.call('status')])

    def test_agentsfs_projection_uses_late_timing_without_wait_or_new_save(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); driver,rows=self.agentsfs_projection(root)
            self.write_service_rows(root,rows[:-1])
            self.assertEqual(driver.completed_recovery_points(),[])
            self.assertEqual(driver.adapter.points,{})
            with (root/'service-events.jsonl').open('a') as stream:
                stream.write(json.dumps(rows[-1])+'\n')
            self.assertEqual([p['generation'] for p in driver.completed_recovery_points()],[7])
            self.assertEqual(driver.adapter._rpc.call_args_list,[unittest.mock.call('status')]*2)

    def test_agentsfs_before_tool_wait_proves_a_save_precedes_later_tools(self):
        # AgentSFS Opt: the next tool waited natively until the earlier save
        # completed; that passed wait row is the proof, nothing else is.
        for case in ['passed','missing','not_passed','earlier_sequence','other_owner','duplicate','no_calls']:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary); driver,rows=self.agentsfs_projection(root)
                wait=dict(event='before_tool_wait_finished',call_id='m',status='passed',
                    completed_save_sequence_after_wait=2,owner_id='owner',run_id='run')
                if case=='not_passed': wait['status']='timed_out'
                elif case=='earlier_sequence': wait['completed_save_sequence_after_wait']=1
                elif case=='other_owner': wait['owner_id']='other'
                extra=[] if case=='missing' else [wait]*(2 if case=='duplicate' else 1)
                self.write_service_rows(root,rows+extra)
                point=driver.completed_recovery_points()[0]
                calls=[] if case=='no_calls' else ['m']
                self.assertEqual(driver.saved_before_tools(point,calls),case=='passed')
                self.assertEqual(driver.adapter._rpc.call_args_list,[unittest.mock.call('status')])

    def test_agentsfs_save_wait_polls_status_until_idle_and_is_bounded(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); driver,rows=self.agentsfs_projection(root)
            now=[0]
            def clock(): return now[0]
            def sleep(seconds): now[0]+=int(seconds*1e9)
            busy=dict(owner_id='owner',run_id='run',sequence=3,completed_sequence=2,saving=True)
            idle=dict(busy,completed_sequence=3,saving=False)
            driver.adapter._rpc=Mock(side_effect=[busy,busy,idle])
            self.assertEqual(driver.wait_native_save_idle(clock=clock,sleep=sleep),40_000_000)
            self.assertEqual(driver.adapter._rpc.call_count,3)
            driver.adapter._rpc=Mock(return_value=busy)
            with self.assertRaisesRegex(TimeoutError,'still in flight'):
                driver.wait_native_save_idle(timeout_s=1,clock=clock,sleep=sleep)
            driver.adapter.process=None
            driver.adapter._rpc=Mock(side_effect=AssertionError('no owner, no status'))
            self.assertEqual(driver.wait_native_save_idle(clock=clock,sleep=sleep),0)

    def test_context_navigation_remains_target_and_rejects_cancelled(self):
        from registered_recovery_contextfs import restore_historical
        pair=dict(leaf_id='old',session_id='s',goal=dict(goalId='g',objective='original',status='active'),
            native_point=dict(native=dict(commitHash='a'*64,id='cp')))
        metadata=dict(lastTreeRestore=dict(targetId='old',commitHash='a'*64,mode='entry',checkpointId='cp'),
            checkpoints=[dict(id='cp',commitHash='a'*64)])
        worker=Mock(); worker.call.side_effect=[dict(cancelled=False),dict(id='s',leafId='old',settled=True,restoreHold=dict(active=True),nativeGoal=dict(goal=pair['goal']))]
        metadata['redoStack']=[dict(trigger='before-tree-restore',sessionId='s')]
        snapshots=iter([{},metadata])
        result=restore_historical(worker,pair,lambda:next(snapshots),timeout=10)
        self.assertEqual(result['leafId'],'old')
        self.assertEqual(worker.call.call_args_list[0].args,('session.navigate',dict(targetId='old',restoreHold=True)))
        self.assertEqual(sum(c.args[0]=='session.navigate' for c in worker.call.call_args_list),1)
        worker.call.side_effect=[dict(cancelled=True),result]
        snapshots=iter([{},metadata])
        with self.assertRaises(ValueError): restore_historical(worker,pair,lambda:next(snapshots),timeout=10)

class NativeRestoreReceiptTests(unittest.TestCase):
    def test_native_restore_time_comes_from_each_methods_receipt(self):
        from seeded_recovery import native_restore_ns
        receipts = dict(agentsfs=dict(generation=3, duration_ns=560_000_000),
            branchfs=dict(identifier='p', native=dict(elapsed_ns=370_000_000, current_branch='b')),
            **{'deltafs-core': dict(identifier='p', native=dict(result=dict(operation_ns=1), elapsed_ns=240_000_000))},
            crab=dict(native_restore=dict(elapsed_ns=880_000_000), checkpoint_ledger={}),
            contextfs=dict(native_tree_restore=dict(mode='entry'), elapsed_ns=110_000_000))
        self.assertEqual({system: native_restore_ns(system, receipt) for system, receipt in receipts.items()},
            dict(agentsfs=560_000_000, branchfs=370_000_000, crab=880_000_000, contextfs=110_000_000,
                 **{'deltafs-core': 240_000_000}))
        # A receipt without the method's own time leaves the split unknown, never 0.
        self.assertIsNone(native_restore_ns('deltafs-core', dict(native=dict(result=dict(operation_ns=1)))))


class CoordinatorTests(unittest.TestCase):
    def test_a_leaf_appended_while_the_request_is_held_is_fetched_before_any_walk(self):
        # W4 E3A on ContextFS: the first request's session snapshot named an entry
        # appended after the last drained event, and the point walk raised
        # ValueError ('native point session ancestry is missing/cyclic').
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,driver,gate,session,events,frame=self.coordinator(Path(temporary))
            held=dict(id='c',parentId='b',type='message',message=dict(role='user',content='continue'))
            fetched=[]
            def call(op,args=None,**_):
                value=dict(copy.deepcopy(session),leafId='c')
                if args and args.get('includeEntries'):
                    fetched.append(list(args.get('entryIds',[])))
                    value['entries']=[held] if 'c' in args.get('entryIds',[]) else []
                return value
            worker.call=call
            current=recovery.session()
            self.assertEqual((current['leafId'],fetched),('c',[['c']]))
            self.assertEqual(recovery._tail('c','b'),[recovery.progress.entries['c']])
            self.assertIsNone(recovery._tail('c','not-an-ancestor'))
            def lost(op,args=None,**_):  # a leaf the authoritative session cannot return is refused
                return dict(copy.deepcopy(session),leafId='d',entries=[])
            worker.call=lost
            with self.assertRaisesRegex(ValueError,'current leaf entry'):
                recovery.session()

    def test_a_crab_session_read_waits_for_crabs_own_window_dump(self):
        # W4c depth x CRAB,: CRAB's dump of the first request
        # window took 32.2 s on a slow disk; the observer's session.info gave up
        # after 10 s (+10 s mailbox grace) and the row paused as an
        # infrastructure error. The read waits as long as the agent's own time.
        for system, longer in (('crab', True), ('branchfs', False)):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as temporary:
                recovery,worker,driver,gate,session,events,frame=self.coordinator(Path(temporary))
                recovery.spec['system']=system
                timeouts=[]
                def call(op,args=None,timeout=None,**_):
                    timeouts.append(timeout)
                    return copy.deepcopy(session)
                worker.call=call
                recovery.session()
                self.assertEqual(len(timeouts),1)
                self.assertEqual(timeouts[0] > 10, longer, timeouts)
                self.assertLessEqual(timeouts[0], recovery.shared.remaining_s() + 1)
        with tempfile.TemporaryDirectory() as temporary:
            from auditing import core
            recovery,worker,driver,gate,session,events,frame=self.coordinator(Path(temporary))
            recovery.spec['system']='crab'
            def expire(op,args=None,timeout=None,**_):  # the dump outlasts the agent's own deadline
                recovery.shared.remaining_s=lambda:0
                raise TimeoutError('rootfs Pi mailbox operation deadline: session.info')
            worker.call=expire
            with self.assertRaises(core.BudgetExhausted):
                recovery.session()

    def coordinator(self, root, system='branchfs', selection=None, one_turn=False, resumption='relaunch'):
        from seeded_recovery import SeededRecovery
        from events import EventLog
        from auditing import core
        from goal import Budget
        declared=spec(system); declared['recovery']['selection']['tool_window']=[2,2]
        declared['recovery']['worker_resumption']=resumption
        declared['model']=dict(maxTokens=32); declared['workdir']='/app'
        if selection:  # a W4 script row: restores named by the script, no verifier
            declared['recovery']['selection']=selection
            declared.update(model=dict(maxTokens=32,script='/task/script.json'),goal_capture=dict(enabled=False))
        resolve_execution(declared)
        events=EventLog(root/'events.jsonl',dict(runId='r',trialId='t',attemptId=1,recoveryEpoch=0,controlEpoch=1),debug_logging=True)
        budget=Budget(max_attempts=4,wall_seconds=30)
        shared=core.GlobalBudget(30,20,1000)
        recovery=SeededRecovery(ROOT,declared,root/'recovery',events,SimpleNamespace(redact=lambda x:x),budget,shared)
        goal=dict(goalId='g',objective='original',status='active')
        entries=[dict(id='g',parentId=None,type='custom',customType='pi-codex-goal',data=dict(kind='set',goal=goal)),
            dict(id='a',parentId='g',type='message',message=dict(role='toolResult',toolName='write',toolCallId='a',isError=False)),
            dict(id='b',parentId='a',type='message',message=dict(role='toolResult',toolName='read',toolCallId='b',isError=True))]
        path=root/'s.jsonl'; path.write_text('\n'.join(json.dumps(e) for e in entries)+'\n')
        session=dict(id='s',leafId='b',incarnation='old',path='/pi-session/s.jsonl',nativeGoal=dict(goal=goal),settled=True,ledger=dict(budget.ledger))
        class Worker:
            name='old'; closed=False
            def drain_events(self): pass
            def validate_temporary(self, **_): return None
            def session_path(self,_session): return path
            def close(self): self.closed=True
            def call(self,op,args=None,**_):
                if op=='session.info': return copy.deepcopy(session)
                if op in ('abort','wait.settled'): return dict(settled=True)
                if op=='session.context': return context(session)
                raise AssertionError(op)
        worker=Worker(); driver=SimpleNamespace(points={},restore=Mock(return_value=dict(restored=True)),
            wait_native_save_idle=lambda:0)
        workspace=root/'workspace';workspace.mkdir()
        recovery.bind(worker=worker,driver=driver,workspace=workspace,identity=events.identity,attempt=1)
        def frame(event,**data):
            events.emit('pi-worker',native=dict(type='event',event=event,identity=dict(events.identity),**data))
        for call,name,entry in [('a','write',entries[1]),('b','read',entries[2])]:
            frame('tool.admitted',toolCallId=call,toolName=name)
            frame('sdk',native=dict(type='tool_execution_end',toolCallId=call,toolName=name,isError=call=='b'))
            for e in ([entries[0],entry] if call=='a' else [entry]): frame('session.entry',entry=e)
            recovery.ingest()
            if call=='a' and not selection and not one_turn:
                recovery.record_manifest()  # the request boundary after tool a, the drawn target
        point=dict(identifier='cp1',native=dict(checkpoint='native-1'))
        driver.points['cp1']=point
        recovery.progress.capture('cp1',point,dict(session,leafId='a'),count=1)
        gate=SimpleNamespace(status=lambda:dict(state='frozen',inflight=[],admission_observer_failure=None),freeze=lambda **kw:None)
        return recovery,worker,driver,gate,session,events,frame

    def test_stop_in_the_turn_holding_j_is_not_triggered_with_its_reason(self):
        # K=2, j=1: tools 1 and 2 ran in one model turn, so no request boundary
        # came between j and K; the drawn j and no j' are both on record.
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,driver,gate,session,events,frame=self.coordinator(Path(temporary),one_turn=True)
            self.assertIsNone(recovery.before_admit(payload={},binding=dict(identity=dict(events.identity))))
            self.assertEqual((recovery.state['status'],recovery.state['reason'],recovery.state['stop_tool_count']),
                             ('not_triggered','no_request_boundary_between_target_and_stop',2))
            self.assertEqual((recovery.state['selection']['target_tool_count'],recovery.state.get('target_boundary_tool_count')),(1,None))
            self.assertEqual(recovery.manifests,{})

    def test_metadata_only_external_receipt_pairs_the_drivers_own_point(self):
        # Experiment logs are metadata-only: the logged receipt lacks native
        # text such as BranchFS's current_branch, which restore compares.
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,driver,gate,session,events,frame=self.coordinator(Path(temporary))
            point=dict(identifier='tool-000001',native=dict(backend='branchfs',operation='save',id='tool-000001',
                artifact='main',ok=True,elapsed_ns=7,current_branch='eval_00000002'),scope='s',
                workspace_root_metadata=dict(uid=0,gid=0,mode=493),session_pair_committed=False,policy='p')
            driver.points['tool-000001']=point
            frame('tool.admitted',toolCallId='c',toolName='bash')
            frame('sdk',native=dict(type='tool_execution_end',toolCallId='c',toolName='bash',isError=False))
            frame('session.entry',entry=dict(id='c',parentId='b',type='message',
                message=dict(role='toolResult',toolName='bash',toolCallId='c',isError=False)))
            events.debug_logging=False
            frame('external-native-tool-checkpoint',toolCallId='c',toolName='bash',
                receipt=dict(ok=True,toolCallId='c',checkpoint=copy.deepcopy(point)))
            recovery.ingest()
            logged=recovery.progress.external_points['tool-000001'][2]
            self.assertNotIn('current_branch',logged['native'])
            recovery.observe_points(dict(session,leafId='c'))
            pair=next(p for p in recovery.progress.history if p['point_id']=='tool-000001')
            self.assertEqual((pair['native_point'],pair['tool_count']),(point,3))
            self.assertTrue(recovery.point_available(pair))

    def test_opt_point_completed_after_the_next_request_pairs_through_the_before_tool_wait(self):
        # W4 E3A/W4c AgentSFS Opt: the save after tool c overlaps the
        # next inference, so it is first seen completed at the following request,
        # after tool d already wrote. Every Opt row ended not_triggered.
        for proven in (True, False):
            with self.subTest(proven=proven), tempfile.TemporaryDirectory() as temporary:
                recovery,worker,driver,gate,session,events,frame=self.coordinator(Path(temporary),system='agentsfs')
                point=dict(id='seeded-owner-1-generation-3',generation=3,native_call_id='n-c',completed_sequence=3,
                    owner_id='owner',artifact=str(Path(temporary)/'3.json'))
                driver.completed_recovery_points=lambda:[point]
                driver.saved_before_tools=Mock(return_value=proven)
                driver.wait_native_save_idle=Mock(return_value=0)
                parent='b'
                for call,sequence in (('c',3),('d',4)):
                    frame('tool.admitted',toolCallId=call,toolName='bash')
                    frame('sdk',native=dict(type='tool_execution_end',toolCallId=call,toolName='bash',isError=False))
                    frame('agentsfs.tool.accepted',toolCallId=call,callId='n-'+call,accepted=dict(sequence=sequence))
                    frame('session.entry',entry=dict(id=call,parentId=parent,type='message',
                        message=dict(role='toolResult',toolName='bash',toolCallId=call,isError=False)))
                    parent=call
                recovery.ingest()
                recovery.observe_points(dict(session,leafId='d'))
                pairs=[p for p in recovery.progress.history if p['point_id']==point['id']]
                driver.saved_before_tools.assert_called_once_with(point,['n-d'])
                self.assertEqual([(p['tool_count'],p['leaf_id']) for p in pairs],[(3,'c')] if proven else [])

    def test_agentsfs_scan_waits_for_the_in_flight_save_and_counts_it_as_oracle_cost(self):
        # W4: the scan raced an Opt layer switch (EBUSY). The scan now
        # starts only after the in-flight save completed.
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,driver,gate,session,events,frame=self.coordinator(Path(temporary),system='agentsfs')
            order=[]
            def wait():
                import time
                time.sleep(0.005); order.append('save completed'); return 5_000_000
            driver.wait_native_save_idle=wait
            scan=recovery.scanner.scan
            recovery.scanner.scan=lambda:(order.append('scan'),scan())[1]
            recovery.manifests.clear()
            recovery.progress.count=1  # the target: only it is scanned
            recovery.record_manifest()
            self.assertEqual(order,['save completed','scan'])
            self.assertEqual(recovery.state['oracle_save_wait_ns'],5_000_000)
            self.assertGreaterEqual(recovery.state['oracle_scan_ns'],5_000_000)
            logged=[json.loads(line) for line in (Path(temporary)/'events.jsonl').read_text().splitlines()]
            waits=[e for e in logged if e['event']=='seeded-oracle-save-wait']
            self.assertEqual([w['waited_ns'] for w in waits],[5_000_000])
            self.assertEqual(waits[0]['finished_monotonic_ns']-waits[0]['started_monotonic_ns'],5_000_000)

    def test_restore_uses_history_copy_once_hold_and_preserves_ledger(self):
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,driver,gate,session,events,frame=self.coordinator(Path(temporary))
            budget_before=copy.deepcopy(recovery.budget.ledger)
            launched=[]
            class Replacement:
                name='new'
                def drain_events(self): pass
                def close(self): self.closed=True
                def call(self,op,args=None,**kw):
                    if op=='session.navigate':
                        session['leafId']=args['targetId']; return dict(cancelled=False)
                    if op=='session.info': return dict(session,incarnation='new',restoreHold=dict(active=True))
                    if op=='session.context': return context(session)
                    raise AssertionError(op)
            def launch(epoch,source,*,restore_hold):
                self.assertTrue(worker.closed)
                self.assertEqual(source.read_bytes(),(Path(temporary)/'s.jsonl').read_bytes())
                launched.append((epoch,restore_hold)); return Replacement()
            result=recovery.after_prompt(worker=worker,driver=driver,workspace=temporary,gate=gate,
                identity=events.identity,result={},attempt=1,max_attempts=4,launch=launch)
            self.assertEqual(launched,[(1,True)])
            self.assertEqual(result[1]['leafId'],'a')
            self.assertEqual(recovery.state['target_tool_count'],1)
            self.assertEqual(recovery.state['stop_tool_count'],2)
            # The drawn j and the restored j' (here the same: tool 1 ended its turn).
            self.assertEqual((recovery.state['drawn_target_tool_count'],recovery.state['target_boundary_tool_count'],
                              recovery.state['restores'][0]['drawn_target_tool_count']),(1,1,1))
            self.assertEqual(recovery.budget.ledger,dict(budget_before,recoveries=1))
            self.assertEqual(driver.restore.call_args.args, (driver.points['cp1'],))
            # Storage collection retains the paired copy under the digest the pair declares.
            import hashlib
            pair=json.loads((recovery.output/'recovery-pair.json').read_text())
            self.assertEqual(pair['session_sha256'],hashlib.sha256((recovery.output/'s.jsonl').read_bytes()).hexdigest())
            # Replayed old tools and old provider records cannot qualify continuation.
            with self.assertRaises(RuntimeError): recovery.verify_continuation(result[0])
            events.identity['controlEpoch']+=1
            binding=dict(identity=dict(events.identity))
            events.emit('pi-gate-request',call_id='fresh',binding=binding)
            events.emit('pi-gate-settled',call_id='fresh',binding=binding,failure=None)
            frame('tool.admitted',toolCallId='continued-error',toolName='bash')
            frame('sdk',native=dict(type='tool_execution_end',toolCallId='continued-error',toolName='bash',isError=True))
            recovery.verify_continuation(result[0])
            self.assertTrue(recovery.state['native_recovery_qualified'])
            recovery.finalize_terminal(terminal_status='incomplete',drain=dict(qualified=True))

    def restored(self, root):
        """The coordinator after its restore: (recovery, restored worker, session, events, frame)."""
        recovery,worker,driver,gate,session,events,frame=self.coordinator(root)
        class Replacement:
            name='new'
            def drain_events(self): pass
            def close(self): self.closed=True
            def call(self,op,args=None,**kw):
                if op=='session.navigate':
                    session['leafId']=args['targetId']; return dict(cancelled=False)
                if op=='session.info': return dict(session,incarnation='new',restoreHold=dict(active=True))
                if op=='session.context': return context(session)
                raise AssertionError(op)
        result=recovery.after_prompt(worker=worker,driver=driver,workspace=root,gate=gate,identity=events.identity,
            result={},attempt=1,max_attempts=4,launch=lambda epoch,source,*,restore_hold:Replacement())
        self.assertEqual(recovery.state['status'],'awaiting_continuation')
        events.identity['controlEpoch']+=1
        binding=dict(identity=dict(events.identity))
        events.emit('pi-gate-request',call_id='fresh',binding=binding)
        events.emit('pi-gate-settled',call_id='fresh',binding=binding,failure=None)
        return recovery,result[0],session,events,frame

    def test_a_budget_stop_before_the_first_original_tool_keeps_the_restore_not_continued(self):
        # w2 92: the restore succeeded and the wall budget ended the resumed
        # attempt before any original-task tool completed: restored_not_continued,
        # a budget outcome with the restore kept, finalized like any terminal row.
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,session,events,frame=self.restored(Path(temporary))
            recovery.verify_continuation(worker,budget_stop='deadline')
            state=recovery.state
            self.assertEqual((state['status'],state['reason'],state['continuation_stop'],state['native_recovery_qualified'],
                              state['same_goal_continued'],state['continuation_request_ids']),
                             ('restored_not_continued','budget_exhausted_before_first_original_task_tool','deadline',False,False,['fresh']))
            self.assertTrue(state['restored']); self.assertTrue(state['restore_attempted'])
            restore=state['restores'][-1]
            self.assertEqual((restore['filesystem_equivalence'],restore['continuation_stop'],restore['continuation_tool_call_ids']),
                             (state['filesystem_equivalence'],'deadline',[]))
            self.assertEqual(json.loads((recovery.output/'session-final.json').read_text())['id'],'s')
            self.assertEqual(state['events'][-1],dict(event='not-continued',stop='deadline',request_ids=['fresh']))
            recovery.finalize_terminal(terminal_status='budget_exhausted',drain=dict(qualified=True))
            self.assertTrue(recovery.history_sealed)

    def test_a_restore_without_continuation_still_fails_off_the_budget_stop(self):
        # Unchanged: without a budget stop, off the paired session, or with an
        # unproved drain or a recovery error, a missing continuation still fails.
        for case in ('no_stop','other_session','drain','error'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                recovery,worker,session,events,frame=self.restored(Path(temporary))
                if case in ('no_stop','other_session'):
                    if case=='other_session': session['id']='other'
                    with self.assertRaisesRegex(RuntimeError,'fresh actual upstream'):
                        if case=='no_stop': recovery.verify_continuation(worker)
                        else: recovery.verify_continuation(worker,budget_stop='deadline')
                    self.assertEqual(recovery.state['status'],'awaiting_continuation')
                    with self.assertRaisesRegex(RuntimeError,'did not complete safely'):
                        recovery.finalize_terminal(terminal_status='budget_exhausted',drain=dict(qualified=True))
                    continue
                recovery.verify_continuation(worker,budget_stop='deadline')
                with self.assertRaisesRegex(RuntimeError,'unproved drain or recovery failure'):
                    recovery.finalize_terminal(terminal_status='budget_exhausted',drain=dict(qualified=case!='drain'),
                                               error='observer failed' if case=='error' else None)
                self.assertFalse(getattr(recovery,'history_sealed',False))

    def test_a_budget_stop_after_a_completed_original_tool_is_a_continuation(self):
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,session,events,frame=self.restored(Path(temporary))
            frame('tool.admitted',toolCallId='continued',toolName='bash')
            frame('sdk',native=dict(type='tool_execution_end',toolCallId='continued',toolName='bash',isError=False))
            recovery.verify_continuation(worker,budget_stop='deadline')
            self.assertEqual((recovery.state['status'],recovery.state['native_recovery_qualified']),('restored_and_continued',True))

    def test_restore_record_splits_the_methods_own_restore_from_the_agents_resumption(self):
        # D11: restore_ns of the file-only methods is mostly the
        # harness closing and relaunching the Pi worker, not the native restore.
        from unittest.mock import patch
        for system in ('branchfs', 'agentsfs'):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as temporary:
                recovery,worker,driver,gate,session,events,frame=self.coordinator(Path(temporary),system=system)
                clock=SimpleNamespace(now=1_000)
                def tick(ns, value=None):
                    clock.now+=ns
                    return value
                if system=='agentsfs':
                    artifact=Path(temporary)/'1.json'; artifact.write_text('{}')
                    recovery.progress.history[0]['native_point'].update(generation=1,artifact=str(artifact))
                    driver.adapter=SimpleNamespace(points={'cp1':1},policy_mode='persistent')  # no sidecar routes to read
                    driver.completed_recovery_points=lambda:[]
                    driver.restore=lambda point:tick(200,dict(id=point,generation=1,duration_ns=150))
                    driver.restart_after_restore=lambda:tick(50)
                else:
                    driver.restore=lambda point:tick(200,dict(identifier='cp1',native=dict(elapsed_ns=150)))
                worker.close=lambda:tick(100)
                class Replacement:
                    name='new'
                    def drain_events(self): pass
                    def close(self): pass
                    def call(self,op,args=None,**kw):
                        tick(10)
                        if op=='session.navigate':
                            session['leafId']=args['targetId']; return dict(cancelled=False)
                        if op=='session.context': return context(session)
                        return dict(session,incarnation='new',restoreHold=dict(active=True))
                with patch('time.monotonic_ns',lambda:clock.now):
                    recovery.after_prompt(worker=worker,driver=driver,workspace=temporary,gate=gate,
                        identity=events.identity,result={},attempt=1,max_attempts=4,
                        launch=lambda epoch,source,*,restore_hold:tick(300,Replacement()))
                record=recovery.state['restores'][0]
                owner=dict(owner_restart_ns=50) if system=='agentsfs' else {}
                total=100+200+300+30+sum(owner.values())
                self.assertEqual({k:v for k,v in record.items() if k.endswith('_ns')},
                    dict(restore_ns=total,native_restore_ns=150,resumption_ns=total-150,
                         worker_close_ns=100,native_call_ns=200,**owner,worker_launch_ns=300,session_ns=30,unattributed_ns=0))
                self.assertEqual(record['segments'],dict(restore_ns=['worker_close_ns','native_call_ns',*owner,'worker_launch_ns','session_ns']))

    def scripted_first_restore(self, root):
        """Restores [[2,1],[4,3]]: tools a, b, back to a, then c, d and back to c."""
        recovery,worker,driver,gate,session,events,frame=self.coordinator(
            root,selection=dict(kind='scripted',restores=[[2,1],[4,3]]))
        class Replacement:
            def __init__(self,name): self.name=name; self.closed=False
            def drain_events(self): pass
            def validate_temporary(self, **_): return None
            def session_path(self,_session): return root/'s.jsonl'
            def close(self): self.closed=True
            def call(self,op,args=None,**kw):
                if op=='session.navigate':
                    session['leafId']=args['targetId']; return dict(cancelled=False)
                if op=='session.info': return dict(copy.deepcopy(session),incarnation=self.name,restoreHold=dict(active=True))
                if op in ('abort','wait.settled'): return dict(settled=True)
                if op=='session.context': return context(session)
                raise AssertionError(op)
        launched=[]
        def launch(epoch,source,*,restore_hold):
            launched.append((epoch,source.name)); return Replacement('new'+str(epoch))
        first=recovery.after_prompt(worker=worker,driver=driver,workspace=root,gate=gate,
            identity=events.identity,result={},attempt=1,max_attempts=3,launch=launch)[0]
        self.assertEqual((recovery.state['status'],recovery.progress.selection_sealed),('awaiting_continuation',False))
        self.continue_attempt(recovery,first,driver,events,2,'fresh')
        for call,parent in [('c','a'),('d','c')]:
            frame('tool.admitted',toolCallId=call,toolName='write')
            frame('sdk',native=dict(type='tool_execution_end',toolCallId=call,toolName='write',isError=False))
            frame('session.entry',entry=dict(id=call,parentId=parent,type='message',
                message=dict(role='toolResult',toolName='write',toolCallId=call,isError=False)))
            recovery.ingest()
            if call=='c':
                recovery.record_manifest()
                point=dict(identifier='cp3',native=dict(checkpoint='native-3'))
                driver.points['cp3']=point
                recovery.progress.capture('cp3',point,dict(first.call('session.info'),leafId='c'),count=3)
        session['leafId']='d'
        return recovery,first,driver,gate,session,events,frame,launch,launched

    def continue_attempt(self, recovery, worker, driver, events, attempt, request):
        """The runner's next attempt after a restore, then one settled request."""
        events.identity.update(attemptId=attempt,controlEpoch=events.identity['controlEpoch']+1)
        recovery.bind(worker=worker,driver=driver,workspace=recovery.workspace,identity=events.identity,attempt=attempt)
        binding=dict(identity=dict(events.identity))
        # The first continuation request has done no work yet: no next stop.
        self.assertIsNone(recovery.before_admit(payload={},binding=binding))
        self.assertEqual(recovery.state['status'],'awaiting_continuation')
        events.emit('pi-gate-request',call_id=request,binding=binding)
        events.emit('pi-gate-settled',call_id=request,binding=binding,failure=None)
        return binding

    def test_scripted_row_restores_twice_with_its_own_evidence_each_time(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            recovery,first,driver,gate,session,events,frame,launch,launched=self.scripted_first_restore(root)
            # The stop after tool 4 first records that the restore continued.
            receipt=recovery.before_admit(payload={},binding=dict(identity=dict(events.identity)))
            self.assertEqual(recovery.state['status'],'awaiting_semantic_trigger')
            self.assertEqual(receipt['stop_tool_count'],4)
            self.assertEqual(recovery.state['restores'][0]['continuation_request_ids'],['fresh'])
            second=recovery.after_prompt(worker=first,driver=driver,workspace=root,gate=gate,
                identity=events.identity,result={},attempt=2,max_attempts=3,launch=launch)[0]
            self.assertEqual(launched,[(1,'s.jsonl'),(2,'s-2.jsonl')])
            self.assertEqual(driver.restore.call_args.args,(driver.points['cp3'],))
            self.assertEqual(session['leafId'],'c')
            self.assertEqual([(row['stop_tool_count'],row['target_tool_count']) for row in recovery.state['restores']],
                             [(2,1),(4,3)])
            # No manifest was recorded at the first target; the second compares.
            self.assertEqual([row['filesystem_equivalence'] for row in recovery.state['restores']],['not_assessed','exact'])
            self.assertTrue(recovery.progress.selection_sealed)
            for name in ('recovery-pair','session-original','session-restored','session-final'):
                self.assertTrue((root/'recovery'/(name+'.json')).is_file(),name)
            for name in ('recovery-pair','session-original','session-restored','independent-recovery-oracle'):
                self.assertTrue((root/'recovery'/(name+'-2.json')).is_file(),name)
            self.assertIn(root/'recovery'/'s-2.jsonl',recovery.evidence_artifacts)
            self.continue_attempt(recovery,second,driver,events,3,'last')
            frame('tool.admitted',toolCallId='e',toolName='bash')
            frame('sdk',native=dict(type='tool_execution_end',toolCallId='e',toolName='bash',isError=False))
            recovery.verify_continuation(second)
            self.assertEqual((recovery.state['status'],recovery.state['native_recovery_qualified']),('restored_and_continued',True))
            self.assertTrue((root/'recovery/session-final-2.json').is_file())
            recovery.finalize_terminal(terminal_status='script_completed',drain=dict(qualified=True))

    def test_script_ending_before_the_next_stop_keeps_the_restores_it_made(self):
        with tempfile.TemporaryDirectory() as temporary:
            recovery,first,*_=self.scripted_first_restore(Path(temporary))
            recovery.verify_continuation(first)
            self.assertEqual(recovery.state['status'],'awaiting_semantic_trigger')
            recovery.finalize_terminal(terminal_status='script_completed',drain=dict(qualified=True))
            self.assertEqual((recovery.state['status'],len(recovery.state['restores'])),('not_triggered',1))
            self.assertFalse(recovery.state['native_recovery_qualified'])

    def test_oracle_compares_the_restored_tree_with_the_target_count_and_reports_sidecar_apart(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            recovery,*_=self.coordinator(root,system='agentsfs')
            workspace=root/'workspace'
            (workspace/'src.c').write_text('one'); (workspace/'build').mkdir(); (workspace/'build/a.o').write_text('obj')
            recovery.manifests.clear(); recovery.progress.count=1; recovery.record_manifest()  # the files are written after the fixture boundary
            (workspace/'src.c').write_text('two'); recovery.progress.count=2; recovery.record_manifest()
            self.assertEqual(sorted(recovery.state['workspace_manifests']),['1'])  # the target only
            # Restored to the first count, with the sidecar object gone.
            (workspace/'src.c').write_text('one'); (workspace/'build/a.o').unlink()
            state=root/'native'; (state/'generations').mkdir(parents=True)
            (state/'generations/7.json').write_text(json.dumps(dict(committed_routes=[
                dict(path='build',scope='subtree',operation='add',owner='sidecar')])))
            recovery.driver=SimpleNamespace(adapter=SimpleNamespace(state=state))
            target=dict(tool_count=1,native_point=dict(generation=7))
            self.assertEqual(recovery.compare_restored(target),'exact_except_sidecar')
            oracle=json.loads((root/'recovery/independent-recovery-oracle.json').read_text())
            self.assertEqual((oracle['sidecar_absent'],oracle['unexpected_missing'],oracle['passed']),(['build/a.o'],[],True))
            (workspace/'src.c').write_text('uno')
            self.assertEqual(recovery.compare_restored(target),'differs')
            oracle=json.loads((root/'recovery/independent-recovery-oracle.json').read_text())
            self.assertEqual(oracle['changed_attributes'],{'src.c':['sha256']})
            self.assertEqual(recovery.compare_restored(dict(target,tool_count=5)),'not_assessed')

    def test_oracle_on_the_persistent_policy_needs_no_generation_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            recovery,*_=self.coordinator(root,system='agentsfs')
            workspace=root/'workspace'
            (workspace/'src.c').write_text('one'); (workspace/'build').mkdir(); (workspace/'build/a.o').write_text('obj')
            recovery.manifests.clear(); recovery.progress.count=1; recovery.record_manifest()
            # The persistent policy publishes layers without generation manifests.
            recovery.driver=SimpleNamespace(adapter=SimpleNamespace(state=root/'native',policy_mode='persistent'))
            target=dict(tool_count=1,native_point=dict(generation=7))
            self.assertEqual(recovery.compare_restored(target),'exact')
            (workspace/'build/a.o').unlink()
            self.assertEqual(recovery.compare_restored(target),'differs')
            oracle=json.loads((root/'recovery/independent-recovery-oracle.json').read_text())
            self.assertEqual((oracle['sidecar_absent'],oracle['unexpected_missing']),([],['build/a.o']))

    def test_no_point_and_budget_unavailable_are_safe_not_triggered(self):
        for reason in ('no-point','budget'):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as temporary:
                recovery,worker,driver,gate,session,events,_=self.coordinator(Path(temporary))
                if reason=='no-point': recovery.progress.history=[]
                else: recovery.shared.deadline_ns=0
                recovery.after_prompt(worker=worker,driver=driver,workspace=temporary,gate=gate,
                    identity=events.identity,result={},attempt=1,max_attempts=1 if reason=='budget' else 4,launch=Mock())
                self.assertEqual(recovery.state['status'],'not_triggered')
                self.assertFalse(worker.closed); driver.restore.assert_not_called()
                recovery.finalize_terminal(terminal_status='budget_exhausted',drain=dict(qualified=True))

    def test_unsafe_restore_or_drain_never_finalizes_for_score(self):
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,driver,gate,session,events,_=self.coordinator(Path(temporary))
            driver.restore.side_effect=RuntimeError('native failure')
            with self.assertRaisesRegex(RuntimeError,'native failure'):
                recovery.after_prompt(worker=worker,driver=driver,workspace=temporary,gate=gate,
                    identity=events.identity,result={},attempt=1,max_attempts=4,launch=Mock())
            self.assertTrue(recovery.fault_started)
            with self.assertRaises(RuntimeError): recovery.finalize_terminal(terminal_status='error',drain=dict(qualified=True))
            recovery.state['status']='not_triggered'
            with self.assertRaises(RuntimeError): recovery.finalize_terminal(terminal_status='error',drain=dict(qualified=False))

class HostProtocolTests(unittest.TestCase):
    def test_legacy_crab_fixture_continuations_release_hold_explicitly(self):
        import ast
        for name in ['crab_acceptance.py','common_crab_recovery.py']:
            with self.subTest(name=name):
                tree=ast.parse((ROOT/'benchmark/harness/fixtures'/name).read_text())
                rebound=[node for node in ast.walk(tree) if isinstance(node,ast.Call) and
                    isinstance(node.func,ast.Attribute) and node.func.attr=='call' and node.args and
                    isinstance(node.args[0],ast.Constant) and node.args[0].value=='control.rebind']
                self.assertTrue(rebound)
                self.assertTrue(all(any(k.arg=='restoreHold' and isinstance(k.value,ast.Constant) and k.value.value is True
                    for k in call.args[1].keywords) for call in rebound), 'real restored fixture rebinds must enter hold')
                released=[node for node in ast.walk(tree) if isinstance(node,ast.Call) and
                    isinstance(node.func,ast.Attribute) and node.func.attr=='call' and node.args and
                    isinstance(node.args[0],ast.Constant) and node.args[0].value=='prompt' and
                    len(node.args)>1 and isinstance(node.args[1],ast.Call) and any(k.arg=='resumeRestored' for k in node.args[1].keywords)]
                self.assertEqual(len(released),len(rebound),'each native restore has one explicit held resume')

class CrabControlTailTests(unittest.TestCase):
    def test_only_control_abort_tail_can_return_to_captured_leaf(self):
        from methods.crab_recovery import restore_control_tail
        goal=dict(goalId='g',objective='original',status='active')
        boundary=dict(id='s',leafId='target',incarnation='same',ledger=dict(tools=2),nativeGoal=dict(goal=goal))
        restored=dict(boundary,leafId='abort',settled=True,entries=[dict(id='target',parentId=None,type='message'),
            dict(id='abort',parentId='target',type='message',message=dict(role='assistant',stopReason='aborted'))])
        worker=Mock(); worker.call.side_effect=[dict(cancelled=False),dict(boundary,settled=True,restoreHold=dict(active=True))]
        checked=restore_control_tail(worker,boundary,boundary,restored,[],timeout=10)
        self.assertEqual(checked['leafId'],'target')
        self.assertEqual(worker.call.call_args_list[0].args,('session.navigate',dict(targetId='target',restoreHold=True)))
        worker.call.reset_mock()
        with self.assertRaises(RuntimeError):
            restore_control_tail(worker,boundary,boundary,dict(restored,ledger=dict(tools=3)),[],timeout=10)
        with self.assertRaises(RuntimeError):
            restore_control_tail(worker,boundary,boundary,restored,[dict(event='pi-gate-request')],timeout=10)
        with self.assertRaises(RuntimeError):
            restore_control_tail(worker,boundary,boundary,dict(restored,entries=[dict(id='target',parentId=None,type='message'),
                dict(id='abort',parentId='target',type='message',message=dict(role='toolResult',toolName='write'))]),[],timeout=10)
        worker.call.assert_not_called()

class ReportTests(unittest.TestCase):
    def test_conditional_binding_preserves_legacy_shape_and_planned_denominator(self):
        from batch import Batch
        from reporting import batch_report
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); plan=root/'plan.json';plan.write_text('{"trials":[]}')
            old=dict(identity='public',system='nocp',evaluation={})
            selected=resolve_execution(spec('nocp'))
            batch=Batch(plan,root/'state.json',[(old,root/'old',{}),(selected,root/'new',{})],{})
            self.assertNotIn('recovery',batch.binding['rows'][0])
            self.assertEqual(batch.binding['rows'][1]['recovery'],selected['recovery'])
            with batch:
                report=batch_report(ROOT,batch.path)
            self.assertEqual(report['trial_count'],2)
            self.assertEqual(sum(g['planned'] for g in report['groups']),2)
            self.assertEqual(len(report['groups']),2)
            self.assertTrue(all(r['score_reward'] is None for r in report['trials']))
            self.assertTrue(all(r['restore_attempted'] is None for r in report['trials']))

    def test_a_restore_not_continued_counts_as_restored_without_a_fresh_continuation(self):
        # w2 92: restored, then the budget ended the row before its first original-task tool.
        from unittest.mock import patch
        from batch import OWNER
        from reporting import batch_report
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);trial=root/'trial';trial.mkdir();(trial/'manifest.json').write_text('{}')
            fixed=dict(index=0,output=str(trial),spec_sha256='a'*64,system='deltafs-core',evaluation_execution={})
            saved=dict(fixed,execution_state='completed',acceptance='budget_exhausted')
            path=root/'state.json';path.write_text(json.dumps(dict(owner=OWNER,state='completed',binding=dict(rows=[fixed],execution={}),rows=[saved])))
            recovery=dict(status='restored_not_continued',reason='budget_exhausted_before_first_original_task_tool',
                          restore_attempted=True,restored=True,native_recovery_qualified=False)
            with patch('reporting.trial_data',return_value=dict(recovery=recovery)):
                report=batch_report(ROOT,path)
            self.assertEqual(report['trials'][0]['recovery_status'],'restored_not_continued')
            group=report['groups'][0]
            self.assertEqual({name:group[name] for name in ('restore_attempted','native_restore_returned','fresh_continuation_qualified',
                                                            'recovery_not_triggered','recovery_restored_not_continued')},
                             dict(restore_attempted=1,native_restore_returned=1,fresh_continuation_qualified=0,
                                  recovery_not_triggered=0,recovery_restored_not_continued=1))

    def test_original_execution_witness_overrides_only_report_projection_not_raw(self):
        from reporting import score_coverage
        score=dict(status='passed',reward=1,qualified=None,verifier_execution=dict(qualified=True,integrity_unchanged=True,
            report=dict(passed=True,executed_tests=6,passed_tests=6)))
        raw=copy.deepcopy(score)
        result=score_coverage(score)
        self.assertTrue(result['qualified']); self.assertEqual(result['reward'],1)
        self.assertEqual(score,raw)
        score['verifier_execution']['integrity_unchanged']=False
        self.assertFalse(score_coverage(score)['qualified'])
        self.assertIsNone(score_coverage(dict(status='passed',reward=None))['qualified'])
        self.assertIsNone(score_coverage(dict(status='passed',reward=None))['reward'])
        self.assertTrue(score_coverage(dict(status='completed',qualified=True,grader_execution='completed',reward=0))['qualified'])

class RetryTests(unittest.TestCase):
    coordinator = CoordinatorTests.coordinator
    def test_before_K_attempt_return_keeps_counter_for_retry(self):
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,driver,gate,session,events,frame=self.coordinator(Path(temporary))
            recovery.case['selection']['tool_count']=3
            recovery.after_prompt(worker=worker,driver=driver,workspace=temporary,gate=gate,
                identity=events.identity,result={},attempt=1,max_attempts=4,launch=Mock())
            self.assertEqual(recovery.state['status'],'awaiting_semantic_trigger')
            self.assertEqual(recovery.progress.count,2)
            recovery.bind(worker=worker,driver=driver,workspace=Path(temporary)/'workspace',identity=dict(events.identity,attemptId=2),attempt=2)
            recovery.ingest()
            self.assertEqual(recovery.progress.count,2)
            recovery.finalize_terminal(terminal_status='incomplete',drain=dict(qualified=True))
            self.assertEqual(recovery.state['status'],'not_triggered')


class IntactContinuationTests(unittest.TestCase):
    coordinator=CoordinatorTests.coordinator

    def test_no_history_at_K_keeps_original_gate_request_admissible(self):
        from auditing.gate import PiHTTPGate
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,driver,_gate,session,events,_=self.coordinator(Path(temporary))
            recovery.progress.history=[]
            from auditing.environment import EnvironmentPlan
            environment=EnvironmentPlan({}, {}, {}, ())
            gate=PiHTTPGate(base_url='http://127.0.0.1:1/v1',api_key='public-fixture',model='fixture',
                max_output_tokens=32,budget=recovery.shared,events=events,environment=environment,
                output=Path(temporary)/'wire',fixture=True,before_admit=recovery.before_admit)
            gate.rebind(epoch=1,incarnation='old',identity=events.identity)
            reservation,binding=gate._admit('old',32,1,1,dict(messages=[]),'a'*64)
            self.assertEqual(recovery.state['status'],'not_triggered')
            self.assertIsNone(gate.boundary)
            self.assertIsNone(gate.admission_observer_failure)
            self.assertEqual(recovery.shared.snapshot()['issued_requests'],1)
            recovery.shared.settle(reservation,1);gate.active.pop(reservation)
            recovery.finalize_terminal(terminal_status='verified',drain=dict(qualified=True))
            self.assertFalse(recovery.fault_started)

    def test_point_lost_after_selected_stop_resumes_intact_task_without_restore(self):
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,driver,gate,session,events,_=self.coordinator(Path(temporary))
            target=recovery.select(session)
            recovery.pending_boundary=dict(target=target,session_id='s',leaf_id='b',stop_count=2,
                reservation_created=False,upstream_sent=False)
            driver.points.clear()
            transition=recovery.after_prompt(worker=worker,driver=driver,workspace=temporary,gate=gate,
                identity=events.identity,result=dict(error='controlled 409'),attempt=1,max_attempts=4,launch=Mock())
            self.assertIs(transition[0],worker)
            self.assertFalse(recovery.resume_restored)
            self.assertEqual(recovery.state['status'],'not_triggered')
            self.assertEqual(recovery.state['transition_kind'],'unchanged_task_continuation')
            self.assertFalse(worker.closed);driver.restore.assert_not_called()
            self.assertEqual(recovery.budget.ledger['recoveries'],0)


class CrabWindowTimingTests(unittest.TestCase):
    class RestoreReached(Exception):pass

    def window(self, root):
        from methods.crab_recovery import NativeRequestRecovery
        recovery,worker,driver,gate,session,events,_=CoordinatorTests().coordinator(root)
        recovery.spec['system']='crab'
        recovery.progress.history=[];recovery.progress.seen_points=set();recovery.progress.count=1
        captured=dict(session,leafId='a')
        log=root/'native.log'
        log.write_text('Armed response gate: sandbox_id=old request_id=request-1 generation=1\n')
        manifest=dict(sandbox_id='old',checkpoint_id='native-cp',metadata=dict(
            captured_request_id='request-1',captured_request_generation=1,
            reason='llm_request_window_available',captures_inflight_llm=True))
        path=root/'manifest.json';path.write_text(json.dumps(manifest))
        point=dict(checkpoint_id='native-cp',sandbox_id='old',scope='filesystem+process',
            manifest=str(path),native_manifest=manifest,registered_boundary=dict(session=captured))
        native=NativeRequestRecovery.__new__(NativeRequestRecovery)
        native.logs=[log];native.starts={str(log):0};native.budget=recovery.budget;native.events=events
        native.select=Mock(return_value=point)
        native.restore=Mock(side_effect=self.RestoreReached('native restore reached'))
        recovery.native_request=native
        worker.bridge=SimpleNamespace(sandbox=SimpleNamespace(checkpoints=SimpleNamespace(
            list=Mock(return_value=[dict(checkpoint_id='native-cp')]))))
        return recovery,worker,driver,gate,session,events,captured,point,log

    def call_stop(self, values):
        recovery,worker,driver,gate,session,events,*_=values
        recovery.progress.count=2
        recovery.after_prompt(worker=worker,driver=driver,workspace=recovery.workspace,gate=gate,
            identity=events.identity,result={},attempt=1,max_attempts=4,launch=Mock())

    def test_current_arm_only_pairs_then_completed_history_passes_original_collect(self):
        from methods.crab_gate import collect
        with tempfile.TemporaryDirectory() as temporary:
            values=self.window(Path(temporary))
            recovery,worker,driver,gate,session,events,captured,point,log=values
            self.assertFalse(collect([log],recovery.native_request.starts,'old',point['native_manifest'])['qualified'])
            recovery.observe_points(captured,request_window=True)
            self.assertEqual([p['point_id'] for p in recovery.progress.history],['native-cp'])
            self.assertFalse(recovery.fault_started)
            self.assertEqual(recovery.budget.ledger['recoveries'],0)
            with log.open('a') as stream:
                stream.write('Waiting for response gate release: sandbox_id=old generation=1 timeout=None\n')
                stream.write('Finished waiting for response gate: sandbox_id=old generation=1 released=True\n')
            self.assertTrue(collect([log],recovery.native_request.starts,'old',point['native_manifest'])['qualified'])
            with self.assertRaises(self.RestoreReached):self.call_stop(values)
            recovery.native_request.restore.assert_called_once()
            driver.restore.assert_not_called()
            self.assertEqual(recovery.native_request.select.call_count,1)

    def test_only_the_target_boundary_waits_for_a_crab_window_point(self):
        # W2: the oracle held every request about
        # 1 s for CRAB's window checkpoint (30.8 s of a 219 s row, in the agent's
        # wall budget), although only the target boundary's point can be selected.
        with tempfile.TemporaryDirectory() as temporary:
            values=self.window(Path(temporary))
            recovery,worker,driver,gate,session,events,captured,point,log=values
            self.assertEqual(recovery.state['target_boundary_tool_count'],1)
            recovery.progress.count=2  # a later boundary: no hold, no pair
            recovery.observe_points(dict(captured,leafId='b'),request_window=True)
            recovery.native_request.select.assert_not_called()
            self.assertEqual(recovery.progress.history,[])
            recovery.progress.count=1  # the target boundary
            recovery.observe_points(captured,request_window=True)
            self.assertEqual(recovery.native_request.select.call_count,1)
            self.assertEqual([p['point_id'] for p in recovery.progress.history],['native-cp'])

    def test_missing_historical_release_rejects_before_native_mutation(self):
        with tempfile.TemporaryDirectory() as temporary:
            values=self.window(Path(temporary))
            recovery,worker,driver,gate,session,events,captured,point,log=values
            recovery.observe_points(captured,request_window=True)
            with log.open('a') as stream:
                stream.write('Waiting for response gate release: sandbox_id=old generation=1 timeout=None\n')
                stream.write('Finished waiting for response gate: sandbox_id=old generation=1 released=False\n')
            with self.assertRaisesRegex(RuntimeError,'exact original response-gate arm/wait/release chain'):
                self.call_stop(values)
            recovery.native_request.restore.assert_not_called();driver.restore.assert_not_called()
            self.assertFalse(recovery.fault_started)
            self.assertEqual(recovery.budget.ledger['recoveries'],0)

    def test_current_window_rejects_wrong_request_generation_scope_or_goal(self):
        for mismatch in ('request','generation','scope','goal','incarnation'):
            with self.subTest(mismatch=mismatch),tempfile.TemporaryDirectory() as temporary:
                values=self.window(Path(temporary))
                recovery,worker,driver,gate,session,events,captured,point,log=values
                if mismatch=='request':point['native_manifest']['metadata']['captured_request_id']='another'
                if mismatch=='generation':point['native_manifest']['metadata']['captured_request_generation']=2
                if mismatch=='scope':point['scope']='incomplete'
                if mismatch=='goal':point['registered_boundary']['session']=dict(captured,
                    nativeGoal=dict(goal=dict(goalId='another',objective='original',status='active')))
                if mismatch=='incarnation':point['registered_boundary']['session']=dict(captured,incarnation='another')
                with self.assertRaises((RuntimeError,ValueError)):
                    recovery.observe_points(captured,request_window=True)
                self.assertEqual(recovery.progress.history,[])
                recovery.native_request.restore.assert_not_called()


class SeededRunnerTests(unittest.TestCase):
    def test_real_runner_no_pair_does_not_truncate_and_scores_original_once(self):
        from test_orchestration import GoalControllerTests
        controller=GoalControllerTests()
        result,auditor,worker,*_=controller.run_controller(['public_complete'],
            original_score=True,lightweight=True,seeded_no_point=True)
        self.assertEqual(result['acceptance'],'verified')
        self.assertEqual(result['recovery']['status'],'not_triggered')
        self.assertEqual(result['recovery']['completed_tool_count'],2)
        self.assertFalse(result['native_recovery_qualified'])
        self.assertEqual(result['external_output_budget']['issued_requests'],1)
        controller.original_scorer.assert_called_once()
        self.assertEqual(controller.original_scorer.call_args.kwargs['execution_contract']['phases']['scorer']['effective']['timeout_sec'],900)
        self.assertFalse(any(c.args[0]=='abort' for c in worker.call.call_args_list))


class RestorePartsTests(unittest.TestCase):
    """seeded_recovery.restore_parts: every part is the difference of two marks
    of one clock; every divided part sums exactly with its own remainder."""

    def test_top_level_parts_and_the_remainder_after_the_last_one(self):
        from seeded_recovery import restore_parts
        parts=restore_parts(1000,1040,15,dict(a_ns=1010,b_ns=1030))
        self.assertEqual({k:v for k,v in parts.items() if k!='segments'},
            dict(restore_ns=40,native_restore_ns=15,resumption_ns=25,a_ns=10,b_ns=20,unattributed_ns=10))
        self.assertEqual(parts['segments'],dict(restore_ns=['a_ns','b_ns']))
        # A method without file-only phases keeps the three totals only.
        self.assertEqual(restore_parts(1000,1040,15),dict(restore_ns=40,native_restore_ns=15,resumption_ns=25))

    def test_a_part_divided_twice_keeps_each_remainder_apart(self):
        from seeded_recovery import restore_parts
        timelines=dict(call_ns=[['x_ns',1012,1015],['y_ns',1016,1025],['native_restore_ns',1025,1028]],
                       y_ns=[['y1_ns',1016,1020]])
        parts=restore_parts(1000,1050,3,dict(a_ns=1010,call_ns=1030,b_ns=1040),timelines)
        self.assertEqual({k:parts[k] for k in ('call_ns','x_ns','y_ns','y1_ns','call_unattributed_ns','y_unattributed_ns','unattributed_ns')},
            dict(call_ns=20,x_ns=3,y_ns=9,y1_ns=4,call_unattributed_ns=20-3-9-3,y_unattributed_ns=5,unattributed_ns=10))
        self.assertEqual(parts['segments'],dict(restore_ns=['a_ns','call_ns','b_ns'],call_ns=['x_ns','y_ns','native_restore_ns'],y_ns=['y1_ns']))

    def test_marks_outside_their_part_or_a_native_span_off_the_receipt_fail(self):
        from seeded_recovery import restore_parts
        phases=dict(call_ns=1030)
        for timeline,error in (([['x_ns',1012,1035]],'outside or out of order'),
                               ([['x_ns',1015,1020],['z_ns',1012,1014]],'outside or out of order'),
                               ([['native_restore_ns',1010,1012]],'differs from'),
                               ([['call_ns',1010,1012]],'timed twice')):
            with self.subTest(timeline=timeline):
                with self.assertRaisesRegex(RuntimeError,error):
                    restore_parts(1000,1040,3,phases,dict(call_ns=timeline))
        with self.assertRaisesRegex(RuntimeError,'divides no timed part'):
            restore_parts(1000,1040,3,phases,dict(other_ns=[]))


class InPlaceRestoreTests(unittest.TestCase):
    """: a file-only method's restore keeps the Pi worker and its task
    container, as ContextFS restores inside its worker; the relaunch it replaces
    stays the fallback when the container is not drained."""

    def restore(self, root, system, *, refuse=None, mismatch=False, payload=None, timed=False, native_rows=None, rebind=None):
        from unittest.mock import patch
        recovery,worker,driver,gate,session,events,frame=CoordinatorTests().coordinator(root,system=system,resumption='in_process')
        if payload:
            worker.validate_temporary=lambda **_:dict(uncheckpointed_payload=payload)
        clock=SimpleNamespace(now=1_000); calls=[]
        def tick(ns, value=None):
            clock.now+=ns
            return value
        worker.control=root/'control'; worker.control.mkdir(); worker.epoch=0
        worker.close=Mock(side_effect=lambda:tick(100))
        drained=dict(contract='in-place-restore-drain-v1',mountpoint=str(recovery.workspace),container_id='c1')
        def drain_for_restore(workspace):
            calls.append(('drain',str(workspace))); tick(20)
            if refuse:
                from methods.mount_references import RestoreDrainRefused
                raise RestoreDrainRefused(refuse,dict(drained,strays=[dict(pid=150,comm='server')]))
            return drained
        worker.drain_for_restore=drain_for_restore
        original=worker.call
        def call(op,args=None,**kw):
            calls.append((op,(args or {}).get('phase')))
            if op=='control.rebind': return tick(5,{})
            if op=='bridge.rebind': return tick(40 if args['phase']=='register' else 1,dict(phase=args['phase']))
            if op=='session.navigate':
                session['leafId']=args['targetId']; return tick(10,dict(cancelled=False))
            if op=='session.info': return tick(10,dict(copy.deepcopy(session),restoreHold=dict(active=True)))
            if op=='session.context':
                return dict(context(session),**(dict(fileBranchContextSha256='discarded') if mismatch else {}))
            return original(op,args,**kw)
        worker.call=call
        if system=='agentsfs':
            artifact=root/'1.json'; artifact.write_text('{}')
            recovery.progress.history[0]['native_point'].update(generation=1,artifact=str(artifact))
            driver.adapter=SimpleNamespace(points={'cp1':1},policy_mode='persistent')
            driver.completed_recovery_points=lambda:[]
            def restore(point,drained=None):
                calls.append(('restore',drained))
                if not timed:
                    return tick(200,dict(id=point,generation=1,duration_ns=150))
                # The driver's own marks on the same clock: a gap of 2 before the
                # check, 5 between stop and the native command, 8 after it.
                entered=clock.now; tick(2); checking=clock.now; tick(3); stopping=clock.now; tick(30)
                stopped=clock.now; tick(5); started=clock.now; tick(150); finished=clock.now; tick(10)
                receipt=dict(id=point,generation=1,duration_ns=finished-started,timeline=dict(call=[
                    ['mount_check_ns',checking,stopping],['owner_stop_ns',stopping,stopped],['native_restore_ns',started,finished]]))
                return native_rows(receipt) if native_rows else receipt
            driver.restore=restore
            if rebind:
                driver.bridge_rebind_timeline=rebind
            def restart():
                calls.append(('owner',None))
                if not timed:
                    return tick(50)
                # 1 before the spawn, 40 until the ready line (launch 10, controller 25,
                # notify 5), 9 for the status replies after it.
                tick(1); spawned=clock.now; tick(10); started=clock.now; tick(25); ready=clock.now; tick(5); received=clock.now; tick(9)
                return dict(owner_epoch=2,timeline=dict(call=[['owner_ready_ns',spawned,received]],owner_ready_ns=[
                    ['owner_start_launch_ns',spawned,started],['owner_start_serve_ns',started,ready],['owner_start_notify_ns',ready,received]]),
                    values=dict(owner_start_fsyncs=3,owner_start_persist_ns=7))
            driver.restart_owner_after_restore=restart
            driver.restart_after_restore=lambda:(calls.append(('owner+proxy',None)),tick(50))[1]
        else:
            driver.restore=lambda point,drained=None:(calls.append(('restore',drained)),tick(200,dict(identifier='cp1',native=dict(elapsed_ns=150))))[1]
        class Replacement:
            name='new'
            def drain_events(self): pass
            def close(self): pass
            def call(self,op,args=None,**kw):
                calls.append(('new:'+op,None))
                if op=='session.navigate':
                    session['leafId']=args['targetId']; return tick(10,dict(cancelled=False))
                if op=='session.context': return context(session)
                return tick(10,dict(session,incarnation='new',restoreHold=dict(active=True)))
        launch=Mock(side_effect=lambda epoch,source,*,restore_hold:tick(300,Replacement()))
        with patch('time.monotonic_ns',lambda:clock.now):
            result=recovery.after_prompt(worker=worker,driver=driver,workspace=root,gate=gate,
                identity=events.identity,result={},attempt=1,max_attempts=4,launch=launch)
        return recovery,worker,events,calls,launch,result

    def test_file_only_methods_restore_in_the_same_worker_and_time_each_part(self):
        for system in ('branchfs','deltafs-core','agentsfs'):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary)
                recovery,worker,events,calls,launch,result=self.restore(root,system)
                launch.assert_not_called(); worker.close.assert_not_called()
                self.assertIs(result[0],worker)
                record=recovery.state['restores'][0]
                agentsfs=dict(owner_restart_ns=50,bridge_rebind_ns=40) if system=='agentsfs' else {}
                total=5+20+(1 if agentsfs else 0)+200+sum(agentsfs.values())+30
                self.assertEqual({k:v for k,v in record.items() if k.endswith('_ns')},
                    dict(restore_ns=total,native_restore_ns=150,resumption_ns=total-150,worker_rebind_ns=5,
                         container_drain_ns=20+(1 if agentsfs else 0),native_call_ns=200,**agentsfs,session_ns=30,unattributed_ns=0,
                         drain_proof_ns=20,drain_session_check_ns=0,drain_record_ns=0,container_drain_unattributed_ns=0,
                         **(dict(bridge_retire_ns=1) if agentsfs else {})))
                self.assertEqual(record['segments']['container_drain_ns'],['drain_proof_ns','drain_session_check_ns','drain_record_ns',
                                                                           *(['bridge_retire_ns'] if agentsfs else [])])
                # The marks themselves stay, with whose restore they are.
                raw=record['raw_timeline']
                self.assertEqual((raw['identity']['recoveryEpoch'],raw['phases']['session_ns']-raw['started_ns']),(1,total))
                self.assertEqual(raw['parts']['container_drain_ns'][0][0],'drain_proof_ns')
                self.assertEqual((record['resumption_path'],record['drain_evidence']),('in_process','restore-drain.json'))
                self.assertNotIn('fallback_reason',record)
                self.assertEqual(record['restored_context']['agentContextSha256'],record['restored_context']['fileBranchContextSha256'])
                # The worker took the new epoch before the drain; the method got the drain receipt.
                self.assertEqual((worker.epoch,json.loads((worker.control/'epoch.json').read_text())),(1,dict(epoch=1)))
                order=[name for name,_ in calls if name in ('control.rebind','drain','restore','owner','bridge.rebind','session.navigate')]
                self.assertEqual(order,['control.rebind','drain']+(['bridge.rebind'] if agentsfs else [])+['restore']+
                                 (['owner','bridge.rebind'] if agentsfs else [])+['session.navigate'])
                self.assertEqual([phase for name,phase in calls if name=='bridge.rebind'],['retire','register'] if agentsfs else [])
                self.assertEqual([value for name,value in calls if name=='restore'][0]['contract'],'in-place-restore-drain-v1')
                self.assertTrue((recovery.output/'restore-drain.json').is_file())

    def test_the_drivers_own_marks_divide_its_call_and_every_part_sums_exactly(self):
        #  AgentSFS's call holds the mount check and the owner stop
        # beside the managed restore; each is timed on the harness clock, the
        # gaps between them are the call's remainder, never folded into a part.
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,events,calls,launch,result=self.restore(Path(temporary),'agentsfs',timed=True)
            record=recovery.state['restores'][0]
            self.assertEqual({k:record[k] for k in ('native_call_ns','mount_check_ns','owner_stop_ns','native_restore_ns',
                                                   'native_call_unattributed_ns')},
                             dict(native_call_ns=200,mount_check_ns=3,owner_stop_ns=30,native_restore_ns=150,
                                  native_call_unattributed_ns=2+5+10))
            self.assertEqual({k:record[k] for k in ('owner_restart_ns','owner_ready_ns','owner_restart_unattributed_ns',
                    'owner_start_launch_ns','owner_start_serve_ns','owner_start_notify_ns','owner_ready_unattributed_ns',
                    'owner_start_fsyncs','owner_start_persist_ns')},
                dict(owner_restart_ns=50,owner_ready_ns=40,owner_restart_unattributed_ns=10,owner_start_launch_ns=10,
                     owner_start_serve_ns=25,owner_start_notify_ns=5,owner_ready_unattributed_ns=0,
                     owner_start_fsyncs=3,owner_start_persist_ns=7))
            self.assertEqual(record['segments'],dict(
                restore_ns=['worker_rebind_ns','container_drain_ns','native_call_ns','owner_restart_ns','bridge_rebind_ns','session_ns'],
                container_drain_ns=['drain_proof_ns','drain_session_check_ns','drain_record_ns','bridge_retire_ns'],
                native_call_ns=['mount_check_ns','owner_stop_ns','native_restore_ns'],owner_restart_ns=['owner_ready_ns'],
                owner_ready_ns=['owner_start_launch_ns','owner_start_serve_ns','owner_start_notify_ns']))
            self.assertEqual(sum(record[k] for k in record['segments']['restore_ns'])+record['unattributed_ns'],record['restore_ns'])
            self.assertEqual(record['restore_ns'],record['resumption_ns']+record['native_restore_ns'])

    def test_the_native_restore_and_the_bridge_rebind_are_divided_when_their_marks_exist(self):
        # Plan D16: the managed restore's own marks and the owner's registration stamps.
        with tempfile.TemporaryDirectory() as temporary:
            def divide(rows):
                def receipt(result):
                    started,finished=next(row[1:] for row in result['timeline']['call'] if row[0]=='native_restore_ns')
                    middle=started+60
                    return dict(result,timeline=dict(result['timeline'],native_restore_ns=[['native_launch_ns',started,middle],['native_exit_ns',middle,finished]]),
                                values=dict(native_restore_costs=dict(fsyncs=4)))
                return receipt
            recovery,worker,events,calls,launch,result=self.restore(Path(temporary),'agentsfs',timed=True,native_rows=divide(None),
                rebind=lambda first,last:dict(timeline=dict(call=[['bridge_rebind_request_ns',first,first+10],['bridge_rebind_register_ns',first+10,last-5],
                                                                  ['bridge_rebind_reply_ns',last-5,last]]),values=dict(bridge_rebind_register_costs=dict(fsyncs=2))))
            record=recovery.state['restores'][0]
            self.assertEqual(record['segments']['native_restore_ns'],['native_launch_ns','native_exit_ns'])
            self.assertEqual((record['native_launch_ns'],record['native_exit_ns'],record['native_restore_unattributed_ns'],record['native_restore_costs']),
                             (60,90,0,dict(fsyncs=4)))
            self.assertEqual(record['segments']['bridge_rebind_ns'],['bridge_rebind_request_ns','bridge_rebind_register_ns','bridge_rebind_reply_ns'])
            self.assertEqual((record['bridge_rebind_request_ns'],record['bridge_rebind_register_ns'],record['bridge_rebind_reply_ns'],
                              record['bridge_rebind_unattributed_ns'],record['bridge_rebind_register_costs']),(10,25,5,0,dict(fsyncs=2)))
            self.assertEqual(record['native_restore_ns'],150)
        # Without the owner's stamps the part stays whole, with the reason; the restore is untouched.
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,events,calls,launch,result=self.restore(Path(temporary),'agentsfs',timed=True,
                rebind=lambda first,last:dict(missing='registration_event_missing'))
            record=recovery.state['restores'][0]
            self.assertEqual((record['bridge_rebind_ns'],record['bridge_rebind_ns_undivided']),(40,'registration_event_missing'))
            self.assertNotIn('bridge_rebind_ns',record['segments'])
            self.assertIs(result[0],worker)

    def test_an_undrained_container_falls_back_to_the_relaunch_with_its_reason_and_receipt(self):
        for system in ('branchfs','agentsfs'):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary)
                recovery,worker,events,calls,launch,result=self.restore(root,system,refuse='process server(150) still runs')
                launch.assert_called_once(); worker.close.assert_called_once()
                record=recovery.state['restores'][0]
                self.assertEqual((record['resumption_path'],record['fallback_reason']),('relaunch','process server(150) still runs'))
                self.assertEqual([k for k in record if k.endswith('_ns') and k not in ('restore_ns','native_restore_ns','resumption_ns')],
                    ['worker_rebind_ns','container_drain_ns','worker_close_ns','native_call_ns']+
                    (['owner_restart_ns'] if system=='agentsfs' else [])+['worker_launch_ns','session_ns','unattributed_ns'])
                evidence=json.loads((recovery.output/record['drain_evidence']).read_text())
                self.assertEqual((evidence['refused'],evidence['strays']),('process server(150) still runs',[dict(pid=150,comm='server')]))
                # Nothing native happened before the fallback; the relaunch restores exactly as before.
                self.assertNotIn('bridge.rebind',[name for name,_ in calls])
                self.assertEqual([value for name,value in calls if name=='restore'],[None])
                self.assertEqual([name for name,_ in calls if name.startswith('owner')],['owner+proxy'] if system=='agentsfs' else [])
                self.assertEqual(result[0].name,'new')

    def test_uncheckpointed_temporary_payload_falls_back_since_only_the_relaunch_discards_it(self):
        # /run and /dev/shm are outside the checkpointed workspace: a new container
        # starts them empty, the kept one would carry the discarded branch's payload.
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,events,calls,launch,result=self.restore(Path(temporary),'branchfs',
                payload=[dict(path='/run',evidence='/run/agent.pid')])
            launch.assert_called_once()
            record=recovery.state['restores'][0]
            self.assertEqual((record['resumption_path'],record['fallback_reason']),
                             ('relaunch','the task container holds uncheckpointed temporary payload in /run'))
            evidence=json.loads((recovery.output/record['drain_evidence']).read_text())
            self.assertEqual(evidence['uncheckpointed_payload'],[dict(path='/run',evidence='/run/agent.pid')])

    def test_a_model_context_not_from_the_target_branch_fails_the_restore(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(RuntimeError,'restored model context differs'):
                self.restore(Path(temporary),'branchfs',mismatch=True)

    def test_the_first_request_after_the_restore_carries_only_target_branch_tool_calls(self):
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,events,calls,launch,result=self.restore(Path(temporary),'deltafs-core')
            events.identity.update(attemptId=2,controlEpoch=events.identity['controlEpoch']+1)
            binding=dict(identity=dict(events.identity))
            # Tool a is on the target branch; b, after the target, was discarded.
            target=dict(messages=[dict(role='assistant',tool_calls=[dict(id='a')]),dict(role='tool',tool_call_id='a')])
            self.assertIsNone(recovery.before_admit(payload=target,binding=binding))
            self.assertEqual(recovery.state['restores'][0]['first_request_context'],
                dict(target_branch_tool_calls=1,target_branch_in_request=1,discarded_tool_calls=1,discarded_in_request=0,outside_target_branch=0))
            self.assertIsNone(recovery.first_request)  # checked once
        with tempfile.TemporaryDirectory() as temporary:
            recovery,worker,events,calls,launch,result=self.restore(Path(temporary),'deltafs-core')
            stale=dict(identity=dict(events.identity))  # the restore's own epoch: not yet the continuation's request
            discarded=dict(messages=[dict(role='tool',tool_call_id='a'),dict(role='tool',tool_call_id='b')])
            self.assertIsNone(recovery.before_admit(payload=discarded,binding=stale))
            events.identity.update(controlEpoch=events.identity['controlEpoch']+1)
            with self.assertRaisesRegex(RuntimeError,'outside the target branch'):
                recovery.before_admit(payload=discarded,binding=dict(identity=dict(events.identity)))
            self.assertEqual(recovery.state['restores'][0]['first_request_context']['discarded_in_request'],1)

    def test_worker_resumption_freezes_with_the_row_and_only_its_two_paths(self):
        for value in ('in_process','relaunch'):
            declared=spec('branchfs'); declared['recovery']['worker_resumption']=value
            frozen=resolve_execution(declared)
            from seeded_recovery import resolve_seeded
            self.assertEqual(resolve_seeded(frozen)['worker_resumption'],value)
        self.assertEqual(resolve_seeded(resolve_execution(spec('branchfs')))['worker_resumption'],'in_process')
        declared=spec('branchfs'); declared['recovery']['worker_resumption']='restart'
        with self.assertRaisesRegex(ValueError,'in_process or relaunch'):
            resolve_execution(declared)


if __name__ == '__main__': unittest.main()
