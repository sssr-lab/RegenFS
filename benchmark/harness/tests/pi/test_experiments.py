"""The experiment catalog (configs/experiments.json, experiments.py): entries, their run order and ids, comparison groups,
batches and what a batch gives the task preparation."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
import experiments  # noqa: E402

CATALOG = experiments.Catalog()


def write(directory, blocks, **extra):
    path = Path(directory) / 'catalog.json'
    path.write_text(json.dumps(dict(dict(methods={'nocp': ['nocp', None], 'opt': ['agentsfs', 'opt']}, templates='.', blocks=blocks), **extra)))
    return path


class Catalog(unittest.TestCase):
    def test_the_evaluation_and_its_readable_ids(self):
        self.assertEqual(len(CATALOG.entries), 4516)
        blocks = {}
        for e in CATALOG.entries.values():
            blocks[e['block']] = blocks.get(e['block'], 0) + 1
        # (user): Poco's first window is the fifth project of w4a-build (W4a timing) and of policy (route policies);
        # a block's name is its batch's (campaign's) name. (user): w4c-depth keeps its depth row only. (user):
        # W4m's in-place update is a task of its own, w4m-update, on the nine configurations x 3. (user): Poco's first
        # window is the fifth project of rollback-build.
        self.assertEqual(blocks, {'w1-short': 231, 'w1-medium': 189, 'w1-long': 14, 'w1-control': 63, 'w2-short': 132, 'w2-medium': 108,
                                  'w2-control': 36, 'w4a-build': 135, 'w4b-io': 81, 'w4m-paths': 27, 'w4m-update': 27, 'w4c-depth': 18, 'w4s-bytes': 900,
                                  'w4s-files': 900, 'w4s-inplace': 180, 'w4s-fixed-total': 144, 'w4s-restore-bytes': 180, 'w4s-restore-files': 162,
                                  'w4s-distance': 288, 'w4s-growth': 3, 'rollback-ops': 112, 'rollback-build': 120, 'rollback-sidecar': 16,
                                  'policy': 450})
        self.assertEqual([b['name'] for b in CATALOG.blocks.values()], [b['campaign'] for b in CATALOG.blocks.values()])
        for i in ('w1.sqlite-with-gcov.crab.r2', 'w4a.ripgrep.agentsfs-opt.r1', 'policy.ripgrep.m2.c48.r1', 'policy.poco.lru-write.c64.r2',
                  'w4s.size-37.deltafs.r3', 'rollback.chain.agentsfs-observe.r1', 'w2.fix-ocaml-gc.crab.r2', 'w1.lua-native-compiler.nocp.r1',
                  'rollback.git.branchfs.r1', 'rollback.zstd.agentsfs-observe.r3', 'w2.astropy__astropy-13579.crab.r2',
                  'w2.sympy__sympy-21930.agentsfs-opt.r1', 'w4b.fio.crab.r1'):
            self.assertIn(i, CATALOG.entries)
        self.assertEqual([i for i in CATALOG.entries if i.startswith(('e3a.', 'd33.', 'poco.', 'w4b2.'))], [])
        self.assertNotIn('w1.lua-native-compiler.nocp.r2', CATALOG.entries)    # W1-long runs once 
        # Poco keeps its first window only, with its rollback task in rollback-build.
        self.assertEqual({e['task'] for e in CATALOG.entries.values() if e['task'].startswith('w4:w4d-poco-')},
                         {'w4:w4d-poco-w1', 'w4:w4d-poco-w1-rollback'})
        self.assertEqual(sorted(i for i in CATALOG.entries if i.startswith('rollback.poco.')),
                         sorted('rollback.poco.%s.r%d' % (m, r) for m in ('branchfs', 'deltafs', 'contextfs', 'crab', 'agentsfs-base',
                                                                          'agentsfs-opt', 'agentsfs-persistent', 'agentsfs-observe')
                                for r in (1, 2, 3)))

    def test_entries_run_in_the_seeds_order_as_the_formal_rows_always_did(self):
        # Repeat by repeat, task by task, the methods of each in the order sha256(seed|task|repeat|system|arm) gives.
        first = [e['method'] for e in list(CATALOG.entries.values())[:7]]
        self.assertEqual(first, ['branchfs', 'agentsfs-base', 'crab', 'contextfs', 'deltafs', 'nocp', 'agentsfs-opt'])
        self.assertTrue(all(e['row']['order_seed'] == 20261025 for e in CATALOG.entries.values()))
        self.assertEqual(CATALOG.entries['w1.build-cython-ext.crab.r1']['row'], dict(
            template='build-cython-ext__crab', system='crab', arm=None, block_id='terminal-bench:build-cython-ext', repeat=1, order_seed=20261025))
        policy = [i for i in CATALOG.entries if i.startswith('policy.git.') and i.endswith('.c48.r1')]
        self.assertEqual(sorted(policy), sorted('policy.git.%s.c48.r1' % p for p in ('none', 'fifo', 'lru', 'lru-write', 'm2')))
        order = list(CATALOG.entries)
        self.assertEqual(max(map(order.index, policy)) - min(map(order.index, policy)), 4)    # a comparison group runs together

    def test_groups_hold_their_dimensions_fixed(self):
        group = lambda i: [e['id'] for e in CATALOG.entries.values() if e['group'] == CATALOG.entries[i]['group']]
        self.assertEqual(len(group('w1.sqlite-with-gcov.crab.r2')), 7)
        self.assertEqual(len(group('w4a.ripgrep.agentsfs-opt.r1')), 27)
        self.assertEqual(len(group('policy.ripgrep.m2.c48.r1')), 5)
        self.assertEqual(CATALOG.entries['policy.poco.lru-write.c64.r2']['group'], 'policy.poco.*.c64.r2')
        self.assertEqual(CATALOG.entries['w4a.git.nocp.r2']['group'], 'w4a.git.*.r*')

    def test_batches_and_what_one_gives_the_task_preparation(self):
        queue = ['policy.git.m2.c48.r2', 'w4a.git.nocp.r1', 'policy.git.m2.c48.r1', 'w4a.git.nocp.r1']
        self.assertEqual(dict(CATALOG.batches(queue)), {'policy-m2-c48': ['policy.git.m2.c48.r2', 'policy.git.m2.c48.r1'],
                                                        'w4a-build': ['w4a.git.nocp.r1', 'w4a.git.nocp.r1']})
        rows, protocol, template, tasks = CATALOG.cohort('policy-m2-c48', ['policy.git.m2.c48.r2', 'policy.git.m2.c48.r1'])
        self.assertEqual([r['repeat'] for r in rows], [2, 1])
        self.assertEqual(protocol, dict(evaluation=dict(campaign_id='policy-m2-c48', purpose='timing'),
                                        agentfs_route_policy=dict(policy='m2', route_limit=48)))
        self.assertTrue(tasks['w4:w4a-git']['template']['model']['fixture'])
        self.assertEqual(tasks['w4:w4a-git']['crab'], dict(dataset_prefix='afsexperiment/pi-harness-base/w4a-git'))
        _, protocol, _, _ = CATALOG.cohort('w4c-depth', ['w4c.depth.crab.r1'])
        self.assertEqual(set(protocol['recovery']['selection']['task_restores']), {'w4:w4c-depth'})
        _, _, _, tasks = CATALOG.cohort('w1-medium', ['w1.astropy__astropy-13579.nocp.r1'])
        self.assertEqual(tasks['swe-bench-verified:astropy__astropy-13579']['execution_profile'],
                         json.loads((experiments.ROOT / 'configs/pi/evaluation/swe.profile.json').read_text()))
        with self.assertRaisesRegex(ValueError, 'must all belong'):
            CATALOG.cohort('w4a-build', ['policy.git.m2.c48.r1'])

    def test_pocos_first_window_runs_in_the_w4a_timing_configurations(self):
        # User,: every method and AgentSFS arm, three repeats, as each W4a project, in the order the seed gives,
        # as the cohort w4-timing-poco-20261115-1 (cb8c11b) ran it. Since (user) it is the w4a-build block's fifth
        # project, in its batch w4a-build (figures.py counts it in the W4a timing family, project poco).
        ids = CATALOG.select(['w4a.poco.*'])
        self.assertEqual(len(ids), 27)
        self.assertEqual([CATALOG.entries[i]['method'] for i in ids[:9]], ['contextfs', 'agentsfs-observe', 'agentsfs-opt', 'deltafs', 'branchfs',
                                                                          'crab', 'agentsfs-persistent', 'agentsfs-base', 'nocp'])
        self.assertEqual({(CATALOG.entries[i]['block'], CATALOG.entries[i]['batch'], CATALOG.entries[i]['minutes']) for i in ids},
                         {('w4a-build', 'w4a-build', 100)})
        self.assertEqual(CATALOG.entries['w4a.git.nocp.r2']['minutes'], 35)
        self.assertEqual(CATALOG.entries['w4a.poco.nocp.r2']['group'], 'w4a.poco.*.r*')
        rows, protocol, _, tasks = CATALOG.cohort('w4a-build', ids)
        self.assertEqual(protocol, dict(evaluation=dict(campaign_id='w4a-build', purpose='timing')))
        self.assertEqual(rows[0], dict(template='w4d-poco-w1__contextfs', system='contextfs', arm=None, block_id='w4:w4d-poco-w1',
                                       repeat=1, order_seed=20261025))
        self.assertTrue(tasks['w4:w4d-poco-w1']['template']['model']['fixture'])

    def test_pocos_route_policy_replays_are_the_policy_blocks_fifth_project(self):
        # (user): the former block poco (ids poco.p1.*, batches w4p-<policy>-r<limit>) is the policy block's fifth
        # project; its ids read policy.poco.* (the catalog's task_names), its rows run in the policy batches, a group per
        # capacity and repeat.
        ids = CATALOG.select(['policy.poco.*'])
        self.assertEqual(len(ids), 90)
        self.assertEqual({CATALOG.entries[i]['task'] for i in ids}, {'w4:w4d-poco-w1'})
        self.assertEqual(({CATALOG.entries[i]['minutes'] for i in ids}, CATALOG.entries['policy.git.m2.c48.r1']['minutes']), ({100}, 35))
        self.assertEqual(CATALOG.entries['policy.poco.m2.c48.r1']['batch'], 'policy-m2-c48')
        self.assertEqual(sorted(i for i, e in CATALOG.entries.items() if e['group'] == 'policy.poco.*.c48.r1'),
                         sorted('policy.poco.%s.c48.r1' % p for p in ('none', 'fifo', 'lru', 'lru-write', 'm2')))
        self.assertEqual([i for i in CATALOG.entries if i.startswith('poco.')], [])
        rows, protocol, _, _ = CATALOG.cohort('policy-m2-c48', ['policy.poco.m2.c48.r1', 'policy.git.m2.c48.r1'])
        self.assertEqual([r['block_id'] for r in rows], ['w4:w4d-poco-w1', 'w4:w4a-git'])
        self.assertEqual(protocol['agentfs_route_policy'], dict(policy='m2', route_limit=48))
        self.assertEqual(max(len(e['batch']) for e in CATALOG.entries.values()), len('policy-lru-write-c128'))

    def test_w4m_runs_each_repeat_of_the_nine_configurations_as_one_group(self):
        # User,: the path microbenchmark's 27 runs; each repeat's nine go to one host (plan), in one batch w4m-paths,
        # whose campaign figures.family keeps out of the W4a timing family.
        # (user): the in-place update's 27 runs, w4m.update.*, likewise in their own batch w4m-update.
        both = CATALOG.select(['w4m.*'])
        self.assertEqual(len(both), 54)
        groups = {}
        for i in both:
            groups.setdefault(CATALOG.entries[i]['group'], []).append(i)
        self.assertEqual({g: len(members) for g, members in groups.items()},
                         {'w4m.*.r1': 9, 'w4m.*.r2': 9, 'w4m.*.r3': 9, 'w4m.update.*.r1': 9, 'w4m.update.*.r2': 9, 'w4m.update.*.r3': 9})
        update = CATALOG.select(['w4m.update.*'])
        self.assertEqual({CATALOG.entries[i]['batch'] for i in update}, {'w4m-update'})
        self.assertEqual({CATALOG.entries[i]['task'] for i in update}, {'w4:w4m-update'})
        ids = [i for i in both if i not in update]
        self.assertEqual(len(ids), 27)
        self.assertEqual({CATALOG.entries[i]['batch'] for i in ids}, {'w4m-paths'})
        self.assertLessEqual(len('w4m-paths'), experiments.NAME_LIMIT)
        self.assertIn('w4m.agentsfs-persistent.r2', ids)
        rows, protocol, _, tasks = CATALOG.cohort('w4m-paths', ids[:9])
        self.assertEqual(protocol, dict(evaluation=dict(campaign_id='w4m-paths', purpose='timing')))
        self.assertEqual({r['repeat'] for r in rows}, {1})
        self.assertEqual(rows[0]['template'].split('__')[0], 'w4m-paths')
        self.assertTrue(tasks['w4:w4m-paths']['template']['model']['fixture'])
        import figures
        for campaign in ('w4m-paths', 'w4m', 'w4m-update'):
            self.assertIsNone(figures.family(dict(evaluation_campaign_id=campaign)))

    def test_the_w4a_projects_rollbacks_rerun_three_times_with_the_ids_they_had(self):
        # User,: the four W4a projects' scripted rollbacks run three times on all eight configurations, in their own
        # batch; the r1 ids are the ones the single runs had (e3a.git.branchfs.r1, now rollback.git.branchfs.r1: experiments.
        # entry_name), so a new run supersedes the old by entry.
        ids = CATALOG.select(['rollback.git.*', 'rollback.ripgrep.*', 'rollback.fmt.*', 'rollback.zstd.*'])
        self.assertEqual(len(ids), 96)
        self.assertEqual({CATALOG.entries[i]['batch'] for i in ids}, {'rollback-build'})
        self.assertEqual({CATALOG.entries[i]['repeat'] for i in ids}, {1, 2, 3})
        self.assertEqual(CATALOG.entries['rollback.git.branchfs.r2']['group'], 'rollback.git.*.r2')    # eight configurations of one repeat together
        self.assertIn(experiments.entry_name('e3a.git.branchfs.r1'), ids)
        _, protocol, _, tasks = CATALOG.cohort('rollback-build', ids)
        self.assertEqual(protocol['recovery']['selection']['kind'], 'scripted')
        self.assertEqual(set(protocol['recovery']['selection']['task_restores']), {'w4:w4a-git', 'w4:w4a-ripgrep', 'w4:w4a-fmt', 'w4:w4a-zstd'})
        self.assertEqual(protocol['evaluation'], dict(campaign_id='rollback-build', purpose='recovery'))

    def test_recorded_names_map_to_the_catalogs(self):
        # (user): runs recorded before the rename keep their names in the raw data; the catalog's "renamed" maps
        # them: a formal round's cohort loses its date, a batch, an entry id prefix and a task identity take their new names.
        for recorded, name in (('w1-main-20261026-1', 'w1-short'), ('w1-main', 'w1-short'), ('w2-rollback-medium-20261116-1', 'w2-medium'),
                               ('w4-timing-poco-20261115-1', 'w4a-build'), ('w4-timing-b2', 'w4b-io'), ('w4m', 'w4m-paths'),
                               ('w4-scale-rb-20261105-1', 'w4s-distance'), ('w4-e3a-sc', 'rollback-sidecar'),
                               ('w4d6-lru-write-r16-20261111-1', 'policy-lru-write-c16'), ('w4p1-m2-r128-20261114-1', 'policy-m2-c128'),
                               ('w4p-none-r32', 'policy-none-c32'), ('policy-m2-c48', 'policy-m2-c48'), ('w4a-build', 'w4a-build'),
                               ('w4-d33-fifo-r128-20261105-1', 'w4-d33-fifo-r128'), ('w4-e3a-fz-20261103-1', 'rollback-build'), ('', '')):
            with self.subTest(recorded=recorded):
                self.assertEqual(experiments.batch_name(recorded), name)
        for recorded, name in (('e3a.git.crab.r1', 'rollback.git.crab.r1'), ('d33.git.m2.c48.r1', 'policy.git.m2.c48.r1'),
                               ('poco.p1.m2.c16.r1', 'policy.poco.m2.c16.r1'), ('w4b2.fio.crab.r2', 'w4b.fio.crab.r2'),
                               ('w4a.git.nocp.r1', 'w4a.git.nocp.r1'), ('rollback.git.crab.r1', 'rollback.git.crab.r1')):
            with self.subTest(recorded=recorded):
                self.assertEqual(experiments.entry_name(recorded), name)
                self.assertIn(name, CATALOG.entries)
        for recorded, name in (('w4:w4b2-fio', 'w4:w4b-fio'), ('w4:w4b2-build', 'w4:w4b-build'), ('w4:w4b2-small', 'w4:w4b-small'),
                               ('w4:w4a-zstd-v2', 'w4:w4a-zstd'), ('w4:e3a-chain', 'w4:e3a-chain'), ('w4:w4d-poco-w1', 'w4:w4d-poco-w1')):
            with self.subTest(recorded=recorded):
                self.assertEqual(experiments.task_name(recorded), name)

    def test_minutes_can_be_given_per_entry_by_glob(self):
        # plan balances hosts by these estimates: BranchFS's git rollback runs about three hours, ContextFS's git and zstd about one.
        minutes = {i: CATALOG.entries[i]['minutes'] for i in ('rollback.git.branchfs.r1', 'rollback.git.contextfs.r3', 'rollback.zstd.contextfs.r2',
                                                               'rollback.fmt.branchfs.r1', 'rollback.chain.crab.r1', 'w2.sympy__sympy-21930.crab.r1')}
        self.assertEqual(minutes, {'rollback.git.branchfs.r1': 165, 'rollback.git.contextfs.r3': 45, 'rollback.zstd.contextfs.r2': 45,
                                   'rollback.fmt.branchfs.r1': 20, 'rollback.chain.crab.r1': 10, 'w2.sympy__sympy-21930.crab.r1': 45})
        block = dict(name='b', campaign='c', id='{task}.{method}.r{repeat}', purpose='timing', tasks=['t:a'], methods=['nocp', 'opt'],
                     repeats=[1], group=['task'], minutes={'a.nocp.*': 7, '*': 3})
        with tempfile.TemporaryDirectory() as directory:
            catalog = experiments.Catalog(write(directory, [block]))
            self.assertEqual({i: e['minutes'] for i, e in catalog.entries.items()}, {'a.nocp.r1': 7, 'a.opt.r1': 3})
            with self.assertRaisesRegex(ValueError, 'no minutes for a.opt.r1'):
                experiments.Catalog(write(directory, [dict(block, minutes={'a.nocp.*': 7})]))

    def test_the_policy_block_runs_on_the_hosts_fixed_work_disk_and_a_ledger_holds_one_kind_of_entry(self):
        self.assertEqual(sorted(i for i, e in CATALOG.entries.items() if e['slot']), sorted(CATALOG.select(['policy.*'])))
        policy, other = ['policy.poco.none.c32.r2', 'policy.git.m2.c16.r1'], ['w4a.git.nocp.r1']
        self.assertEqual([CATALOG.slot_refusal(policy, 'slot'), CATALOG.slot_refusal(other, None)], [None, None])
        for ids, slot, said in ((policy, None, r'^policy\.poco\.none\.c32\.r2 borrows .*add --work-disk-slot DIR$'),
                                (other, 'slot', r'^w4a\.git\.nocp\.r1 makes a new work disk each row'),
                                (policy + other, 'slot', r'run them in separate ledgers$')):
            self.assertRegex(CATALOG.slot_refusal(ids, slot), said)
        block = dict(name='b', campaign='c', id='{task}.{method}.r{repeat}', purpose='timing', tasks=['t:a'], methods=['nocp'],
                     repeats=[1], group=['task'], work_disk_slot='yes')
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(ValueError, 'work_disk_slot is true or false'):
            experiments.Catalog(write(directory, [block]))

    def test_w2_medium_and_control_take_the_short_tasks_recovery_with_windows_from_the_published_first_repeat(self):
        # User,: the six checkpointing methods x 2 repeats on the 9 medium and 3 control tasks, seeded-progress with the
        # short tasks' seed; each window [max(2, floor(0.4n)), max(low, ceil(0.6n))] of n, the median task tool count of the task's
        # published first-repeat W1 runs over the seven methods (configs/pi/evaluation/w1-first-repeat-tool-counts.csv).
        import csv, math, statistics
        blocks = {b['name']: b for b in json.loads(experiments.CATALOG.read_text())['blocks']}
        calibration = experiments.ROOT / 'configs/pi/evaluation/w1-first-repeat-tool-counts.csv'
        if not calibration.exists():
            self.skipTest("Historical W1 measurements are omitted from the source-only artifact")
        with open(experiments.ROOT / 'configs/pi/evaluation/w1-first-repeat-tool-counts.csv', newline='') as fp:
            counts = list(csv.DictReader(fp))
        samples = {}
        for line in counts:
            samples.setdefault(line['task'], []).append(int(line['tool_count']))
        self.assertEqual(sorted(map(len, samples.values())), [7] * 12)
        for name, w1 in (('w2-medium', 'w1-medium'), ('w2-control', 'w1-control')):
            block, short = blocks[name], blocks['w2-short']
            self.assertEqual(block['tasks'], blocks[w1]['tasks'])
            self.assertEqual((block['methods'], block['repeats'], block['group'], block['purpose']), (short['methods'], [1, 2], short['group'], 'recovery'))
            windows = block['recovery']['selection'].pop('tool_windows')
            expected = {task: [max(2, math.floor(0.4 * statistics.median(samples[task]))),
                               max(max(2, math.floor(0.4 * statistics.median(samples[task]))), math.ceil(0.6 * statistics.median(samples[task])))]
                        for task in block['tasks']}
            self.assertEqual(windows, expected)
            self.assertEqual(block['recovery']['selection'], {k: v for k, v in short['recovery']['selection'].items() if k != 'tool_windows'})
        self.assertEqual(len(CATALOG.select(['w2.*'])) - 132, 144)
        self.assertEqual({CATALOG.entries[i]['batch'] for i in CATALOG.select(['w2.*'])}, {'w2-short', 'w2-medium', 'w2-control'})

    def test_filters_and_id_lists(self):
        self.assertEqual(CATALOG.select(['w4a.git.nocp.*']), ['w4a.git.nocp.r1', 'w4a.git.nocp.r2', 'w4a.git.nocp.r3'])
        with tempfile.TemporaryDirectory() as directory:
            ids = Path(directory) / 'queue.ids'
            ids.write_text('# a queue\nw4a.git.nocp.r2\npolicy.poco.*.c16.r1  # five\nw4a.git.nocp.r2\n')
            self.assertEqual(CATALOG.select([], ids), ['w4a.git.nocp.r2'] + CATALOG.select(['policy.poco.*.c16.r1']) + ['w4a.git.nocp.r2'])
            ids.write_text('w4a.nothing.r1\n')
            with self.assertRaisesRegex(ValueError, 'names no entry'):
                CATALOG.select([], ids)
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                experiments.main(['--filter', 'policy.git.m2.c48.r1', '--groups'])
            self.assertEqual(printed.getvalue(), 'policy.git.m2.c48.r1\tpolicy\tpolicy-m2-c48\tpolicy.git.*.c48.r1\n')

    def test_every_w4_task_of_the_catalog_is_a_task_of_the_suite(self):
        # benchmark/w4/catalog.json is what the suite generates and a base prepares: a catalog task it lacks (Poco W2 and W3
        # left it on ) could not run.
        suite = {'w4:' + t['task_id'] for t in json.loads(experiments.W4_TASKS.read_text())['tasks']}
        tasks = {e['task'] for e in CATALOG.entries.values() if e['task'].startswith('w4:')}
        self.assertLessEqual(tasks, suite)
        self.assertIn('w4:w4d-poco-w1', tasks)

    def test_a_catalog_is_checked_when_it_is_read(self):
        block = dict(name='b', campaign='c', id='{task}.{method}.r{repeat}', purpose='timing', tasks=['t:a'], methods=['nocp'],
                     repeats=[1], group=['task'])
        with tempfile.TemporaryDirectory() as directory:
            for blocks, message in (([block, dict(block, name='b2')], 'used twice'), ([dict(block, methods=['x'])], 'unknown method'),
                                    ([block, dict(block, name='b2', campaign='c2')], 'in two blocks'),
                                    ([dict(block, policies=['m2'], capacities=[32])], 'AgentSFS only'),
                                    ([dict(block, policies=['m2'])], 'go together'), ([dict(block, campaign='x' * 23)], 'longer than')):
                with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                    experiments.Catalog(write(directory, blocks))


if __name__ == '__main__':
    unittest.main()
