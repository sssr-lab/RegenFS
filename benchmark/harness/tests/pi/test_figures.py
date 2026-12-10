"""The paper figure tables: reductions over report rows."""
import contextlib
import io
import json
import re
from pathlib import Path
import statistics
import sys
import tempfile
import unittest

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
import figures  # noqa: E402
sys.path.insert(0, str(HARNESS.parents[1]))
from plots import main_figures  # noqa: E402


def metric(value, key='value_ns'):
    return {key: value, 'status': 'ok'}


def tool(start, wait=None, command=None, label='unknown', epoch=0, visible=None, after=0, hold=0, name='bash', shake=None):
    return dict(tool=name, identity=dict(recoveryEpoch=epoch), passive_label=label,
                source_boundaries=dict(start=[dict(monotonic_ns=start)]),
                durations=dict(command=metric(command) if command is not None else {'status': 'unavailable'},
                               visible=metric(visible) if visible is not None else {'status': 'unavailable'}),
                call_blocking=dict(total=metric(wait) if wait is not None else {'status': 'unavailable'},
                                   after_tool=metric(after), request_hold=metric(hold),
                                   handshake=metric(shake) if shake is not None else {'status': 'unavailable'}))


def row(campaign, identity, system, arm=None, repeat=1, success=True, tools=(), seconds=100.0, inventory=0, extra=None, recovery=None,
        execution=None):
    data = dict(tool_metrics=dict(tools=list(tools), **({} if execution is None else
                                                        dict(timing=dict(phases=[dict(phase='execution', duration=metric(int(execution * 1e9)))])))),
                whole_trial_timing=dict(begin_monotonic_ns=0, end_monotonic_ns=int(seconds * 1e9)),
                storage=dict(checkpoint_inventory=[dict(checkpoint_id=i) for i in range(inventory)],
                             per_run_growth=dict(total_retained_bytes=metric(extra, 'value') if extra is not None else {'status': 'unavailable'})),
                recovery=recovery or {})
    return dict(evaluation_campaign_id=campaign, identity=identity, system=system, arm=arm, repeat=repeat, task_success=success, data=data)


class FigureTests(unittest.TestCase):
    def test_interpreted_and_maintenance_have_separate_waits_and_task_denominators(self):
        ms = 1_000_000
        rows = [row('w1-medium-20261026-1', 'swe:' + str(i), 'agentsfs', 'base',
                    tools=[tool(i, wait=wait * ms)]) for i, wait in enumerate((10, 20, 30))]
        rows.append(row('w1-control-20261026-1', 'swe:python', 'agentsfs', 'base',
                        tools=[tool(3, wait=1000 * ms)], success=False))
        waits = {r['group']: (r['calls'], r['median_wait_ms']) for r in figures.fig1(rows)}
        self.assertEqual(waits, {'maintenance': (3, 20), 'interpreted': (1, 1000)})
        line = next(r for r in figures.table5(rows) if r['method'] == 'RegenFS-Base')
        # table5's columns keep their names of before the groups' rename: medium_*, control_*.
        self.assertEqual((line['medium_tasks'], line['medium_rate']), (3, 1))
        self.assertEqual((line['control_tasks'], line['control_rate']), (1, 0))

    def test_fig1_groups_calls_by_cohort_and_divides_extra_space_by_task_tool_calls(self):
        rows = [row('w1-main-20261026-1', 'tb:a', 'nocp', tools=[tool(1, wait=100), tool(2, wait=300)]),
                row('w1-main-20261026-1', 'tb:a', 'agentsfs', 'opt', tools=[tool(1, wait=1000), tool(2, wait=1000),
                    tool(3, name='get_goal')], inventory=4, extra=8_000_000),
                row('w1-medium-20261026-1', 'swe:b', 'agentsfs', 'opt', tools=[tool(1, wait=2000)], inventory=2, extra=2_000_000),
                row('pilot-20261025-1', 'tb:a', 'crab', tools=[tool(1, wait=5)])]
        table = {(r['group'], r['method']): r for r in figures.fig1(rows)}
        self.assertEqual(set(table), {('compilation', 'NoCP'), ('compilation', 'RegenFS-Opt'), ('maintenance', 'RegenFS-Opt')})
        self.assertEqual((table[('compilation', 'NoCP')]['calls'], table[('compilation', 'NoCP')]['median_wait_ms']), (2, 0.0002))
        # Two task tools (a Goal tool is not one), four checkpoints: 8 MB / 2, not / 4.
        self.assertEqual((table[('compilation', 'RegenFS-Opt')]['median_space_per_call_mb'],
                          table[('compilation', 'RegenFS-Opt')]['median_row_extra_mb']), (4.0, 8.0))
        self.assertIsNone(table[('compilation', 'NoCP')]['median_space_per_call_mb'])
        self.assertIn(('compilation', 'CRAB'), {(r['group'], r['method']) for r in figures.fig1(rows, include_pilot=True)})

    def test_fig3_restore_latency_by_distance_keeps_end_to_end_and_its_two_parts(self):
        restore = dict(stop_tool_count=24, target_tool_count=23, restore_ns=6_500, native_restore_ns=900, resumption_ns=5_600)
        rows = [row('w2-rollback-20261030-1', 'tb:a', 'branchfs', recovery=dict(restores=[restore])),
                row('w2-rollback-20261030-1', 'tb:b', 'branchfs', recovery=dict(restores=[dict(restore, restore_ns=6_100,
                    native_restore_ns=400, resumption_ns=5_700)])),
                # A row restored before D11 has only the end-to-end value.
                row('w4-e3a-20261028-1', 'w4:x', 'contextfs', recovery=dict(restores=[dict(stop_tool_count=3, target_tool_count=2, restore_ns=400)]))]
        table = {(r['panel'], r['method']): (r['x'], r['n'], r['median']) for r in figures.fig3(rows)}
        self.assertEqual(table, {('restore', 'BranchFS'): (1, 2, 6_300), ('restore_native', 'BranchFS'): (1, 2, 650),
                                 ('restore_resumption', 'BranchFS'): (1, 2, 5_650), ('restore', 'ContextFS'): (1, 1, 400)})

    def test_fig3_never_pools_in_process_and_relaunch_restores_and_draws_the_in_process_ones(self):
        #  a file-only method's restore resumes in the same Pi worker; a
        # report written before has no path field, and its restores relaunched.
        restore = dict(stop_tool_count=24, target_tool_count=23, restore_ns=6_500, native_restore_ns=400, resumption_ns=6_100)
        rows = [row('w2-rollback-20261030-1', 'tb:a', 'branchfs', recovery=dict(restores=[restore])),
                row('w2-rollback-20261030-1', 'tb:b', 'branchfs', recovery=dict(restores=[dict(restore, restore_ns=700,
                    resumption_ns=300, resumption_path='in_process')])),
                row('w2-rollback-20261030-1', 'tb:c', 'deltafs-core', recovery=dict(restores=[dict(restore, resumption_path='relaunch')])),
                row('w2-rollback-20261030-1', 'tb:d', 'contextfs', recovery=dict(restores=[dict(restore, restore_ns=500)]))]
        table = {(r['panel'], r['method'], r['path']): r['median'] for r in figures.fig3(rows)}
        self.assertEqual({key: value for key, value in table.items() if key[0] == 'restore_resumption'},
                         {('restore_resumption', 'BranchFS', 'relaunch'): 6_100, ('restore_resumption', 'BranchFS', 'in_process'): 300,
                          ('restore_resumption', 'DeltaFS-core', 'relaunch'): 6_100, ('restore_resumption', 'ContextFS', None): 6_100})
        drawn = {(r['method'], r['path']) for r in figures.current_restore_rows(figures.fig3(rows))}
        self.assertEqual(drawn, {('BranchFS', 'in_process'), ('DeltaFS-core', 'relaunch'), ('ContextFS', None)})

    def test_fig3_draws_each_timed_part_only_from_records_that_list_their_parts(self):
        #  an older record has no segments; its parts are not drawn,
        # so old and new records never share a part's panel.
        restore = dict(stop_tool_count=4, target_tool_count=3, restore_ns=1_000, native_restore_ns=200, resumption_ns=800,
                       resumption_path='in_process', native_call_ns=600, session_ns=300, unattributed_ns=100,
                       mount_check_ns=50, owner_stop_ns=300, native_call_unattributed_ns=50,
                       segments=dict(restore_ns=['native_call_ns', 'session_ns'],
                                     native_call_ns=['mount_check_ns', 'owner_stop_ns', 'native_restore_ns']))
        old = {key: value for key, value in restore.items() if key not in ('segments', 'mount_check_ns', 'owner_stop_ns',
                                                                           'native_call_unattributed_ns', 'unattributed_ns')}
        rows = [row('w4-e3a-20261028-1', 'w4:a', 'agentsfs', 'base', recovery=dict(restores=[restore])),
                row('w4-e3a-20261028-1', 'w4:b', 'agentsfs', 'base', recovery=dict(restores=[dict(old, native_call_ns=900)]))]
        table = {r['panel']: (r['n'], r['median']) for r in figures.fig3(rows) if r['panel'].startswith('restore_part:')}
        self.assertEqual(table, {'restore_part:native_call_ns': (1, 600), 'restore_part:session_ns': (1, 300),
                                 'restore_part:unattributed_ns': (1, 100), 'restore_part:mount_check_ns': (1, 50),
                                 'restore_part:owner_stop_ns': (1, 300), 'restore_part:native_call_unattributed_ns': (1, 50)})

    def test_space_per_tool_call_does_not_halve_a_method_that_checkpoints_twice_per_tool(self):
        # D12: ContextFS 165 checkpoints over 82 tools,
        # 6.93 GB retained; RegenFS-Base one checkpoint per tool, 4.06 GB.
        rows = [row('w4-timing-20261028-1', 'w4:w4a-ripgrep', 'contextfs', tools=[tool(i) for i in range(82)],
                    inventory=165, extra=6_930_000_000),
                row('w4-timing-20261028-1', 'w4:w4a-ripgrep', 'agentsfs', 'base', tools=[tool(i) for i in range(82)],
                    inventory=82, extra=4_060_000_000),
                row('w4-timing-20261028-1', 'w4:w4a-ripgrep', 'nocp', tools=[tool(i) for i in range(82)])]
        table = {r['method']: r for r in figures.space(rows)}
        self.assertEqual(set(table), {'ContextFS', 'RegenFS-Base'})
        context, base = table['ContextFS'], table['RegenFS-Base']
        self.assertEqual((context['workload'], context['median_tool_calls'], context['median_checkpoints']),
                         ('w4a w4:w4a-ripgrep', 82, 165))
        self.assertEqual(context['median_space_per_checkpoint_mb'], 42.0)
        self.assertAlmostEqual(context['median_space_per_call_mb'], 6930 / 82)  # 84.5 MB, not 42
        self.assertAlmostEqual(base['median_space_per_call_mb'], 4060 / 82)
        self.assertEqual((context['median_row_extra_mb'], base['median_row_extra_mb']), (6930.0, 4060.0))

    def test_fig3_counts_every_method_from_what_its_first_checkpoint_holds(self):
        #, RegenFS-Base on w4c-depth: the row restores to step 1 at its end, so its first checkpoint
        # also carries the registered recovery's session file and pair (299,008 B, then 20 KiB a step), as DeltaFS-core's
        # carries its base; both start Fig 3(c) at zero, and the end point is still the row's extra space.
        r = row('w4-scale-20261028-1', 'w4:w4c-depth', 'agentsfs', 'base', tools=[tool(1), tool(2), tool(3)])
        r['data']['storage'].update(
            checkpoint_growth=dict(series=[dict(index=i + 1, checkpoint_id=i + 1, cumulative_bytes=metric(b, 'value'))
                                           for i, b in enumerate((299008, 319488, 339968))]),
            checkpoint_tools=dict(rows=[dict(checkpoint_id=i + 1, tools_ended=i + 1) for i in range(3)]),
            initial=dict(total_retained_bytes=metric(434176, 'value')), per_run_growth=dict(total_retained_bytes=metric(6742016, 'value')))
        table = {(r['panel'], r['x']): r['median'] for r in figures.fig3([r])}
        self.assertEqual([table[('cumulative_bytes', step)] for step in (1, 2, 3)], [0, 20480, 40960])
        self.assertEqual((table[('cumulative_bytes_unattributed_end', 3)], table[('unattributed_bytes', 3)]), (6742016, 6742016 - 40960))
        # Elsewhere RegenFS keeps its first checkpoint (BASE_IN_FIRST_CHECKPOINT is DeltaFS-core's and ContextFS's).
        self.assertEqual(figures.cumulative_space(r, [1, 3]), [299008, 339968])

    def test_fig3_takes_t_wait_only_from_the_sweep_rows_without_a_rollback(self):
        #  the frozen w4-scale and the sweep share a family. The frozen depth row's request hold deducts
        # CRAB's dump (16-20 ms), the growth row is drawn for its space only, and rollback rows carry no scale: none
        # may reach panels (a)(b). (user): fig3.csv no longer keeps their waits under 'unused:' either.
        frozen = row('w4-scale-20261028-1', 'w4:w4c-depth', 'crab', tools=[tool(i, wait=18_000_000) for i in range(5)])
        growth = row('w4-scale-gr-20261105-1', 'w4:w4s-depth-growth', 'crab', tools=[tool(i, wait=18_000_000) for i in range(5)])
        sweep = row('w4-scale-size-20261105-1', 'w4:w4s-size-44', 'crab',
                    tools=[tool(i, wait=w) for i, w in enumerate((9, 2_000_000_000, 4_000_000_000, 6_000_000_000, 7))])
        rollback = [row('w4-scale-rs-20261105-1', 'w4:w4s-rsize-08', 'crab', tools=[tool(i, wait=5) for i in range(5)]),
                    row('w4-scale-rb-20261105-1', 'w4:w4s-rb-d002', 'crab', tools=[tool(i, wait=5) for i in range(203)])]
        table = figures.fig3([frozen, growth, sweep] + rollback)
        self.assertEqual([(r['x'], r['method'], r['n'], r['median']) for r in table if r['panel'] == 'bytes'],
                         [(268435456, 'CRAB', 1, 4_000_000_000)])
        # Every wait in fig3.csv is the sweep row's: nothing from the depth, growth or rollback rows, under any panel.
        self.assertEqual({(r['panel'], r['source']) for r in table if r['unit'] == 'ns'},
                         {('bytes', 'w4s-bytes'), ('first_step:bytes', 'w4s-bytes'), ('later_steps:bytes', 'w4s-bytes')})
        self.assertFalse([r for r in table if r['panel'].startswith('unused:')])

    def test_fig3_counts_rows_not_steps_and_reports_the_first_step_apart(self):
        # The sweep design, 2.4: three steps of a row are not three samples. By step
        # these nine values read n=9 with quartiles 3 and 100.
        rows = [row('w4-scale-size-20261105-1', 'w4:w4s-size-44', 'crab', repeat=i + 1,
                    tools=[tool(0, wait=9)] + [tool(j + 1, wait=w * 10 ** i) for j, w in enumerate((1, 2, 3))] + [tool(4, wait=9)]) for i in range(3)]
        table = {r['panel']: r for r in figures.fig3(rows)}
        main = table['bytes']
        self.assertEqual((main['x'], main['n'], main['median'], main['q1'], main['q3']), (268435456, 3, 20, 11, 110))
        self.assertEqual((main['min'], main['max']), (2, 200))
        self.assertEqual(set(table), {'bytes', 'first_step:bytes', 'later_steps:bytes'})
        self.assertEqual((table['first_step:bytes']['n'], table['first_step:bytes']['median']), (3, 10))
        self.assertEqual((table['later_steps:bytes']['n'], table['later_steps:bytes']['median']), (3, 25))

    def test_fig3_keeps_the_anchors_in_their_own_panels(self):
        rows = [row('w4-scale-ip-20261105-1', 'w4:w4s-ip-00', 'branchfs', tools=[tool(i, wait=10 + i) for i in range(5)]),
                row('w4-scale-ft-20261105-1', 'w4:w4s-ft-00', 'branchfs', tools=[tool(i, wait=20 + i) for i in range(5)]),
                row('w4-scale-files-20261105-1', 'w4:w4s-files-00', 'branchfs', tools=[tool(i, wait=30 + i) for i in range(5)])]
        self.assertEqual({(r['panel'], r['x']): r['median'] for r in figures.fig3(rows) if ':' not in r['panel']},
                         {('overwrite_bytes', 4096): 12, ('files_fixed_total', 10): 22, ('files', 10): 32})

    def test_fig3_draws_crab_growth_from_the_row_that_keeps_its_snapshots(self):
        def depth(campaign, identity, system, sizes):
            r = row(campaign, identity, system, tools=[tool(i, wait=5) for i in range(len(sizes))])
            r['data']['storage'].update(
                checkpoint_growth=dict(series=[dict(index=i + 1, checkpoint_id=i, cumulative_bytes=metric(b, 'value') if b is not None else {'status': 'unavailable'})
                                               for i, b in enumerate(sizes)]),
                checkpoint_tools=dict(rows=[dict(checkpoint_id=i, tools_ended=i + 1) for i in range(len(sizes))]),
                initial=dict(total_retained_bytes=metric(0, 'value')))    # nothing at begin: the curves count from zero
            return r
        # w4c-depth's restore destroyed CRAB's later snapshots: one value left, which must not pool with the growth row's.
        rows = [depth('w4-scale-20261028-1', 'w4:w4c-depth', 'crab', [700, None, None]),
                depth('w4-scale-20261028-1', 'w4:w4c-depth', 'branchfs', [10, 20, 30]),
                depth('w4-scale-gr-20261105-1', 'w4:w4s-depth-growth', 'crab', [100, 200, 300])]
        table = figures.fig3(rows)
        # Pooled, step 1 of CRAB reads n=2, median 400.
        self.assertEqual({(r['x'], r['method']): (r['n'], r['median']) for r in table if r['panel'] == 'cumulative_bytes'},
                         {(1, 'CRAB'): (1, 100), (2, 'CRAB'): (1, 200), (3, 'CRAB'): (1, 300),
                          (1, 'BranchFS'): (1, 10), (2, 'BranchFS'): (1, 20), (3, 'BranchFS'): (1, 30)})
        # (user): CRAB's depth-row curve is left out of fig3.csv, not kept under 'unused:'; BranchFS's stays.
        self.assertEqual({(r['method'], r['source']) for r in table}, {('CRAB', 'w4s-growth'), ('BranchFS', 'w4c-depth')})
        self.assertFalse([r for r in table if r['panel'].startswith('unused:')])
        # Only its space: neither row's wait is a T_wait point in fig3.csv.
        self.assertEqual({(r['panel'], r['source']) for r in table if r['unit'] == 'ns'}, set())

    def test_fig3_draws_crab_growth_with_and_without_its_process_image_snapshots(self):
        #  Fig 3(c) as Fig 2, the growth rows (w4-scale-gr, run again as w4g-crab-20261114-1) less their own process images.
        def depth(campaign, identity, system, sizes, processes=()):
            r = row(campaign, identity, system, tools=[tool(i, wait=5) for i in range(len(sizes))])
            r['data']['storage'].update(
                checkpoint_growth=dict(series=[dict(index=i + 1, checkpoint_id=i, cumulative_bytes=metric(b, 'value')) for i, b in enumerate(sizes)]),
                checkpoint_tools=dict(rows=[dict(checkpoint_id=i, tools_ended=i + 1) for i in range(len(sizes))]),
                checkpoint_inventory=[dict(checkpoint_id=i, retention_state='retained', native_receipt=dict(metadata=dict(process_checkpoint_size_bytes=p)))
                                      for i, p in enumerate(processes)],
                initial=dict(total_retained_bytes=metric(0, 'value')))    # nothing at begin: the curves count from zero
            return r
        mb = 1_000_000
        rows = [depth('w4-scale-gr-20261105-1', 'w4:w4s-depth-growth', 'crab', [100 * mb, 250 * mb, 400 * mb], [40 * mb] * 3),
                depth('w4-scale-gr-20261105-1', 'w4:w4s-depth-growth', 'crab', [120 * mb, 280 * mb, 450 * mb], [50 * mb] * 3),
                depth('w4-scale-20261028-1', 'w4:w4c-depth', 'crab', [700 * mb, 800 * mb, 900 * mb], [mb] * 3),
                depth('w4-scale-20261028-1', 'w4:w4c-depth', 'branchfs', [10 * mb, 20 * mb, 30 * mb])]
        table = figures.fig3(rows)
        # The median of each run's own total less its own images up to the step: (60, 70), (170, 180), (280, 300) MB.
        bare = [r for r in table if r['panel'] == 'cumulative_bytes_without_process']
        self.assertEqual({r['x']: (r['n'], r['median'], r['source'], r['unit']) for r in bare},
                         {1: (2, 65 * mb, 'w4s-growth', 'bytes'), 2: (2, 175 * mb, 'w4s-growth', 'bytes'), 3: (2, 290 * mb, 'w4s-growth', 'bytes')})
        self.assertEqual({r['method'] for r in bare}, {'CRAB'})
        drawn = self.drawn_figures(figures.tables(rows, []))['fig3.pdf']
        c = drawn.axes[2]
        (line,) = [line for line in c.get_lines() if line.get_label() == 'CRAB without process images']
        self.assertEqual((line.get_linestyle(), list(line.get_ydata())), ('--', [65.0, 175.0, 290.0]))
        # (user): no key entry; an arrow at the middle step spans the gap to CRAB's line and names it.
        self.assertNotIn('CRAB without process images', [t.get_text() for legend in drawn.legends for t in legend.get_texts()])
        self.assertIn('process-image\nstorage', [t.get_text() for t in c.texts])
        (arrow,) = [t for t in c.texts if type(t).__name__ == 'Annotation' and t.get_text() == '']
        self.assertEqual((arrow.xy[0], arrow.xyann[0]), (2, 2))    # steps 1-3: the middle one
        (full,) = [l for l in c.get_lines() if l.get_label() == 'CRAB']
        at = dict(zip(full.get_xdata(), full.get_ydata()))[2]
        self.assertEqual((arrow.xy[1], arrow.xyann[1]), (at * 0.8, 175.0 * 1.25))    # from just under CRAB to just over the dashed line

    def test_fig3_never_pools_restores_of_different_cohorts_and_marks_a_failed_restore(self):
        # Trial: at distance 2 one w4-scale-rb row pooled with 18 anchor rows of up to 1 GiB (n=19).
        def restore(stop, target, native):
            return dict(stop_tool_count=stop, target_tool_count=target, restore_ns=native + 100, native_restore_ns=native, resumption_ns=100)
        rows = [row('w4-scale-rb-20261105-1', 'w4:w4s-rb-d002', 'crab', recovery=dict(status='restored_and_continued', restores=[restore(202, 200, 3_000)])),
                row('w4-scale-rs-20261105-1', 'w4:w4s-rsize-09', 'crab', recovery=dict(restores=[restore(4, 2, 70_000)])),
                row('w4-scale-rf-20261105-1', 'w4:w4s-rfiles-08', 'crab', recovery=dict(restores=[restore(4, 2, 50_000)])),
                row('w2-rollback-20261030-1', 'tb:a', 'crab', recovery=dict(restores=[restore(4, 2, 90_000)])),
                row('w4-scale-rb-20261105-1', 'w4:w4s-rb-d064', 'deltafs-core', recovery=dict(status='failed', stop_tool_count=202, target_tool_count=138))]
        table = figures.fig3(rows)
        at_two = [r for r in table if r['panel'] == 'restore_native' and r['x'] == 2]
        # Pooled, these four records read as one row: n=4, median 60,000.
        self.assertEqual(sorted((r['n'], r['median']) for r in at_two), [(1, 3_000), (1, 50_000), (1, 70_000), (1, 90_000)])
        self.assertEqual({r['source']: r['median'] for r in at_two}, {'w4s-distance': 3_000, 'w4s-restore-bytes': 70_000, 'w4s-restore-files': 50_000, 'w2-short': 90_000})
        self.assertEqual([(r['x'], r['method'], r['source'], r['n'], r['median']) for r in table if r['panel'] == 'restore_failed'],
                         [(64, 'DeltaFS-core', 'w4s-distance', 1, None)])

    def test_fig3_plot_draws_panel_d_from_the_distance_rows_only_and_says_when_a_panel_has_no_rows(self):
        try:
            import matplotlib
            matplotlib.use('Agg')
            from matplotlib.figure import Figure
        except ImportError:
            self.skipTest('matplotlib is not installed')
        from unittest import mock
        import tempfile
        import warnings

        def restore(native, path=None):
            return dict(stop_tool_count=202, target_tool_count=200, restore_ns=native + 100_000_000, native_restore_ns=native, resumption_ns=100_000_000, resumption_path=path)
        rows = [row('w4-scale-rb-20261105-1', 'w4:w4s-rb-d002', 'branchfs', recovery=dict(restores=[restore(3_000_000_000, 'in_process')])),
                row('w4-scale-rb-20261105-1', 'w4:w4s-rb-d002', 'crab', recovery=dict(restores=[restore(5_000_000_000)])),
                row('w4-scale-rb-20261105-1', 'w4:w4s-rb-d064', 'deltafs-core', recovery=dict(status='failed', stop_tool_count=202, target_tool_count=138)),
                row('w4-scale-rs-20261105-1', 'w4:w4s-rsize-09', 'branchfs', recovery=dict(restores=[dict(restore(70_000, 'in_process'), stop_tool_count=4, target_tool_count=2)])),
                row('w4-scale-20261028-1', 'w4:w4c-depth', 'branchfs', tools=[tool(i, wait=18_000_000) for i in range(5)])]
        drawn = {}
        data = figures.tables(rows, [])
        with tempfile.TemporaryDirectory() as out, warnings.catch_warnings(), \
                mock.patch.object(Figure, 'savefig', autospec=True, side_effect=lambda figure, path, **_: drawn.setdefault(Path(path).name, figure)):
            warnings.simplefilter('ignore')
            main_figures.plot(Path(out), data)
        a, b, c, d = drawn['fig3.pdf'].axes
        self.assertEqual({line.get_label(): list(line.get_ydata()) for line in d.get_lines() if len(line.get_ydata()) and line.get_marker() != 'x' and not line.get_label().startswith('_')},
                         {'BranchFS (in_process)': [3.0], 'CRAB': [5.0], 'BranchFS end to end': [3.1], 'CRAB end to end': [5.1]})
        #  one paper column; short bold titles, row counts in fig3.csv, every key above the panels.
        self.assertEqual((d.get_ylabel(), a.get_ylabel(), c.get_ylabel()), ('', '', ''))
        self.assertEqual(d.get_title(), '(d) rollback distance')
        self.assertIsNone(d.get_legend())
        self.assertIn('x: restore failed, no value', [t.get_text() for legend in drawn['fig3.pdf'].legends for t in legend.get_texts()])
        self.assertEqual([list(line.get_xdata()) for line in d.get_lines() if line.get_marker() == 'x' and len(line.get_xdata())], [[64]])
        self.assertIn('no rows from w4s-bytes', [t.get_text() for t in a.texts])
        self.assertFalse(list(a.get_lines()))
        self.assertIn('no rows from w4s-files', [t.get_text() for t in b.texts])
        self.assertEqual([t.get_text() for t in drawn['fig3_side.pdf'].axes[0].texts], ['no rows from w4s-inplace'])

    def test_fig3_plot_keeps_the_x_axis_of_a_panel_with_one_level_and_draws_the_spread_across_rows(self):
        try:
            import matplotlib
            matplotlib.use('Agg')
            from matplotlib.figure import Figure
        except ImportError:
            self.skipTest('matplotlib is not installed')
        from unittest import mock
        import tempfile
        import warnings
        # Three rows of one level: a band needs two levels, so the spread is a vertical line.
        rows = [row('w4-scale-files-20261105-1', 'w4:w4s-files-00', 'branchfs', repeat=i + 1, tools=[tool(j, wait=w * 1_000_000) for j in range(5)])
                for i, w in enumerate((10, 20, 40))]
        drawn = {}
        data = figures.tables(rows, [])
        with tempfile.TemporaryDirectory() as out, warnings.catch_warnings(), \
                mock.patch.object(Figure, 'savefig', autospec=True, side_effect=lambda figure, path, **_: drawn.setdefault(Path(path).name, figure)):
            warnings.simplefilter('ignore')
            main_figures.plot(Path(out), data)
        b = drawn['fig3.pdf'].axes[1]
        low, high = b.get_xlim()
        self.assertGreater(high / low, 10)
        (spread,) = [line for line in b.get_lines() if line.get_label() == '_spread']
        self.assertEqual(list(spread.get_ydata()), [15, 30])
        self.assertNotIn('rows per point', b.get_title())

    def test_restores_keep_their_workload_task_ledger_bytes_and_entries(self):
        # Plan D20: at d=10 the old curve mixed 315 to 6044 ms from one workload family alone.
        r = row('w4-scale-rs-20261105-1', 'w4:w4s-rsize-09', 'branchfs', repeat=2, recovery=dict(restores=[
            dict(stop_tool_count=4, target_tool_count=2, restore_ns=900, native_restore_ns=600, resumption_ns=300, resumption_path='in_process',
                 filesystem_equivalence='exact', oracle_expected_entries=65)]))
        r['output'] = '/home/reviewer/project/results/w4-scale-rs-20261105-1/7'
        r['data']['trial_resources'] = dict(execution_totals=dict(working_disk=dict(write_bytes=metric(1234, 'value'))))
        e3a = row('w4-e3a-fz-20261103-1', 'w4:w4a-fmt', 'crab', recovery=dict(restores=[dict(stop_tool_count=98, target_tool_count=41, native_restore_ns=5, filesystem_equivalence='differs')]))
        w2 = row('w2-rollback-20261030-1', 'tb:a', 'crab', recovery=dict(restores=[dict(stop_tool_count=9, target_tool_count=3, native_restore_ns=6)]))
        other = row('w1-main-20261026-1', 'tb:a', 'crab', recovery=dict(restores=[dict(stop_tool_count=9, target_tool_count=3, native_restore_ns=7)]))
        first, second, third = figures.restore_rows([r, e3a, w2, other])
        self.assertEqual({key: first[key] for key in ('group', 'source', 'task', 'repeat', 'ledger', 'method', 'path', 'distance', 'level', 'level_counts', 'native_ns', 'restore_ns', 'resumption_ns', 'equivalence', 'write_bytes', 'expected_entries')},
                         dict(group='W4c', source='w4s-restore-bytes', task='w4:w4s-rsize-09', repeat=2, ledger='workspace176-w4', method='BranchFS', path='in_process', distance=2, level=1 << 30, level_counts='bytes',
                              native_ns=600, restore_ns=900, resumption_ns=300, equivalence='exact', write_bytes=1234, expected_entries=65))
        self.assertEqual((second['group'], second['source'], second['distance'], second['level'], second['write_bytes'], second['expected_entries']), ('Rollback', 'rollback-build', 57, None, None, None))
        self.assertEqual((third['group'], third['distance']), ('W2', 6))

    def test_restore_figures_keep_the_workloads_apart_and_connect_only_the_sweep(self):
        try:
            import matplotlib
            matplotlib.use('Agg')
            from matplotlib.figure import Figure
        except ImportError:
            self.skipTest('matplotlib is not installed')
        from unittest import mock
        import tempfile
        import warnings

        def restore(stop, target, native, verdict='exact'):
            return dict(stop_tool_count=stop, target_tool_count=target, native_restore_ns=native, restore_ns=native + 1_000_000_000, resumption_ns=1_000_000_000, filesystem_equivalence=verdict)
        rows = [row('w4-scale-rs-20261105-1', 'w4:w4s-rsize-09', 'crab', recovery=dict(restores=[restore(4, 2, 2_000_000_000)])),
                row('w4-scale-rf-20261105-1', 'w4:w4s-rfiles-08', 'crab', recovery=dict(restores=[restore(4, 2, 3_000_000_000)])),
                row('w2-rollback-20261030-1', 'tb:a', 'crab', recovery=dict(restores=[restore(9, 3, 4_000_000_000)])),
                row('w4-e3a-fz-20261103-1', 'w4:w4a-zstd', 'crab', recovery=dict(restores=[restore(98, 41, 5_000_000_000, 'differs')]))]
        drawn = {}
        data = figures.tables(rows, [])
        with tempfile.TemporaryDirectory() as out, warnings.catch_warnings(), \
                mock.patch.object(Figure, 'savefig', autospec=True, side_effect=lambda figure, path, **_: drawn.setdefault(Path(path).name, figure)):
            warnings.simplefilter('ignore')
            main_figures.plot(Path(out), data)
        rs, rf, rb, frozen, e3a, w2 = drawn['fig3_restore.pdf'].axes

        def ys(axis):
            return [float(y) for line in axis.get_lines() for y in line.get_ydata()]
        self.assertEqual(set(ys(rs)), {2.0})
        self.assertEqual(list(next(l for l in rs.get_lines() if l.get_label() == 'CRAB').get_xdata()), [1 << 30])
        self.assertEqual(list(next(l for l in rf.get_lines() if l.get_label() == 'CRAB').get_xdata()), [100000])
        self.assertEqual(ys(w2), [4.0])
        self.assertEqual(ys(e3a), [5.0])
        # Unconnected, and a state that differs is hollow.
        (point,) = e3a.get_lines()
        self.assertEqual((point.get_linestyle(), point.get_markerfacecolor()), ('None', 'none'))
        self.assertEqual([t.get_text() for t in rb.texts], ['no rows from w4s-distance'])
        self.assertEqual([t.get_text() for t in frozen.texts], ['no rows from w4c-depth'])
        self.assertIn('two scheduling configurations', drawn['fig3_restore.pdf']._suptitle.get_text())
        # The other figure is end to end.
        self.assertEqual(set(ys(drawn['fig3_restore_e2e.pdf'].axes[0])), {3.0})
        self.assertIn('End to end', drawn['fig3_restore_e2e.pdf']._suptitle.get_text())

    def space_row(self, system, arm, total, current=None, logical=None, components=None, tools_=2):
        r = row('w1-main-20261026-1', 'tb:a', system, arm, tools=[tool(i) for i in range(tools_)], extra=total)
        unavailable = dict(status='unavailable', reason='current view allocation is synthesized')
        r['data']['storage']['per_run_growth'].update(
            current_state_only_bytes=metric(current, 'value') if current is not None else unavailable,
            logical_current_state_only_bytes=metric(logical, 'value') if logical is not None else unavailable)
        if components:
            r['data']['storage']['native_domains'] = {side: dict(components={k: metric(v, 'value') for k, v in values.items()}) for side, values in components.items()}
        return r

    def test_space_parts_splits_total_current_and_history_with_their_basis(self):
        # Plan D17, on the numbers of a CRAB row of:
        # 409.6 MB of file system and 11434.5 MB of external state make its 11844.1 MB total.
        crab = self.space_row('crab', None, 11_844_099_072, current=169_452_544, components=dict(
            initial=dict(z_current=80_274_944, z_history=0, e_process=0),
            final=dict(z_current=249_727_488, z_history=240_162_816, e_process=11_432_607_744)))
        table = {r['method']: r for r in figures.space_parts([
            crab, self.space_row('agentsfs', 'base', 674_590_720, current=397_193_216, logical=382_866_316),
            self.space_row('branchfs', None, 8_349_167_616, logical=182_424_266),
            # A logical current can exceed the physical total, and the sign stays.
            self.space_row('contextfs', None, 100_000_000, logical=120_000_000),
            self.space_row('nocp', None, 712_744_960, current=712_744_960)])}
        def mb(method, name):
            return round(table[method][name], 1)
        self.assertEqual((mb('CRAB', 'total_mb'), mb('CRAB', 'current_mb'), mb('CRAB', 'history_mb'), mb('CRAB', 'process_mb'), mb('CRAB', 'filesystem_mb')),
                         (11844.1, 169.5, 11674.6, 11432.6, 409.6))
        self.assertEqual(mb('CRAB', 'total_per_call_mb'), 5922.0)
        # The physical current wins where both exist.
        self.assertEqual((mb('RegenFS-Base', 'current_mb'), mb('RegenFS-Base', 'history_mb'), table['RegenFS-Base']['current_basis']), (397.2, 277.4, 'physical'))
        self.assertEqual((mb('BranchFS', 'current_mb'), mb('BranchFS', 'history_mb'), table['BranchFS']['current_basis']), (182.4, 8166.7, 'logical'))
        self.assertEqual((mb('ContextFS', 'history_mb'), table['ContextFS']['rows_negative_history'], table['ContextFS']['rows_history']), (-20.0, 1, 1))
        self.assertEqual((mb('NoCP', 'history_mb'), table['NoCP']['process_mb']), (0.0, None))
        self.assertIsNone(table['BranchFS']['filesystem_mb'])

    def test_space_parts_takes_the_median_of_each_rows_own_history(self):
        # Not the difference of the two medians, which here would be 3 - 3 = 0.
        rows = [self.space_row('agentsfs', 'opt', total * 1_000_000, current=current * 1_000_000) for total, current in ((3, 1), (3, 3), (9, 3))]
        (only,) = figures.space_parts(rows)
        self.assertEqual((only['total_mb'], only['current_mb'], only['history_mb'], only['rows']), (3.0, 3.0, 2.0, 3))

    def test_space_representatives_follow_the_displayed_total_and_keep_identity(self):
        rows = [self.space_row('agentsfs', 'opt', total * 1_000_000, current=current * 1_000_000, tools_=calls)
                for total, current, calls in ((10, 1, 1), (20, 9, 10), (30, 3, 5))]
        for index, r in enumerate(rows):
            r.update(index=index, repeat=index+1, output='/archive/ledger/results/cohort/' + str(index))
        (part,) = figures.space_parts(rows)
        self.assertEqual((part['stack_row'], part['stack_total_mb'], part['stack_current_mb'], part['stack_history_mb']),
                         (1, 20, 9, 11))
        self.assertEqual((part['stack_per_call_row'], part['stack_total_per_call_mb'], part['stack_current_per_call_mb'], part['stack_history_per_call_mb']),
                         (2, 6, 0.6, 5.4))
        self.assertEqual(part['stack_ledger'], 'ledger')

    def test_fig1_space_shows_every_method_on_one_paired_task_chosen_by_nocp(self):
        #  with two greenfield tasks each method's lower-median run was a different task.
        def entry(*task_totals):
            return dict(stack_per_call=[dict(task=t, total=v) for t, v in task_totals])
        table = {('greenfield', m): entry(('lua', 5.0), ('zstd', 1.0)) for m in figures.MAIN}
        table[('greenfield', 'NoCP')] = entry(('lua', 2.0), ('zstd', 9.0))   # the workload's own writes pick lua
        self.assertEqual(figures.paired_task(table, 'greenfield'), 'lua')
        del table[('greenfield', 'CRAB')]['stack_per_call'][0]                 # lua no longer common to every method
        self.assertEqual(figures.paired_task(table, 'greenfield'), 'zstd')
        table[('greenfield', 'CRAB')]['stack_per_call'].clear()
        self.assertIsNone(figures.paired_task(table, 'greenfield'))

    def test_fig1_space_bars_are_group_medians_and_agentsfs_the_smaller_of_base_and_opt(self):
        # (user): each bar is the median over all the group's rows, not one paired task's run;
        # RegenFS is the smaller of Base's and Opt's medians, with no configuration mark on the bar (the caption says so); a tie shows Opt.
        data = figures.tables([], [])
        values = {('compilation', 'RegenFS-Base'): 1.0, ('compilation', 'RegenFS-Opt'): 3.0, ('compilation', 'DeltaFS-core'): 2.0,
                  ('maintenance', 'RegenFS-Base'): 0.5, ('maintenance', 'RegenFS-Opt'): 0.5, ('maintenance', 'DeltaFS-core'): 0.7}
        data['space_parts'] = [dict(workload=g, method=m, total_per_call_mb=v, stack_total_per_call_mb=100.0, current_per_call_mb=None,
                                    history_per_call_mb=None, rows_negative_history=0, rows_history=0) for (g, m), v in values.items()]
        _, space = self.drawn_figures(data)['fig1.pdf'].axes
        heights = lambda label: [c[0].get_height() for c in space.containers if c.get_label() == label]    # a container per bar
        self.assertEqual(heights('RegenFS'), [1.0, 0.5])
        self.assertEqual(len(space.texts), 0)
        self.assertEqual(heights('DeltaFS-core'), [2.0, 0.7])

    def test_fig1_space_draws_three_parts_and_marks_what_is_logical(self):
        try:
            import matplotlib
            matplotlib.use('Agg')
            from matplotlib.figure import Figure
        except ImportError:
            self.skipTest('matplotlib is not installed')
        from unittest import mock
        import tempfile
        import warnings
        crab = self.space_row('crab', None, 4_000_000, current=1_000_000, components=dict(
            initial=dict(z_current=0, z_history=0, e_process=0), final=dict(z_current=500_000, z_history=500_000, e_process=2_500_000)))
        rows = [crab, self.space_row('crab', None, 3_000_000, current=2_800_000),
                self.space_row('crab', None, 5_000_000, current=3_800_000),
                self.space_row('agentsfs', 'base', 9_000_000, current=1_000_000),
                self.space_row('agentsfs', 'opt', 6_000_000, current=1_000_000),
                self.space_row('branchfs', None, 8_000_000, logical=2_000_000),
                self.space_row('contextfs', None, 1_000_000, logical=3_000_000)]
        drawn = {}
        data = figures.tables(rows, [])
        with tempfile.TemporaryDirectory() as out, warnings.catch_warnings(), \
                mock.patch.object(Figure, 'savefig', autospec=True, side_effect=lambda figure, path, **_: drawn.setdefault(Path(path).name, figure)):
            warnings.simplefilter('ignore')
            main_figures.plot(Path(out), data)
        total, current, history = drawn['fig1_space.pdf'].axes
        for axis in (*drawn['fig1.pdf'].axes, *drawn['fig1_space.pdf'].axes):
            self.assertEqual([tick.get_text() for tick in axis.get_xticklabels()], ['Comp.', 'Maint.', 'Green.', 'Interp.'])
        def bar(axis, label):
            return next(c for c in axis.containers if c.get_label() == label)[0]
        main_space = drawn['fig1.pdf'].axes[1]
        self.assertEqual([c[0].get_height() for c in main_space.containers if c.get_label() == 'RegenFS'], [3.0])
        self.assertEqual(len(main_space.texts), 0)
        self.assertEqual(bar(main_space, 'CRAB (filesystem)').get_height(), 0.5)
        combined = bar(main_space, 'CRAB (process image)')
        self.assertEqual(combined.get_height(), 1.5)
        self.assertEqual(combined.get_y(), 0.5)
        self.assertTrue(combined.get_hatch())
        # Keys show the display name; the bars keep the method identity.
        self.assertEqual([t.get_text() for t in main_space.get_legend().get_texts()],
                         ['BranchFS', 'DeltaFS', 'ContextFS', 'CRAB (filesystem)',
                          'CRAB (process image)', 'RegenFS'])
        self.assertIn('RegenFS-Base', [t.get_text() for t in drawn['fig1.pdf'].axes[0].get_legend().get_texts()])
        self.assertEqual(bar(total, 'RegenFS-Base').get_height(), 4.5)
        self.assertEqual(bar(total, 'RegenFS-Opt').get_height(), 3.0)
        self.assertEqual(bar(total, 'CRAB (filesystem)').get_height(), 0.5)
        self.assertEqual(bar(total, 'CRAB (process image)').get_height(), 1.25)
        self.assertEqual(bar(total, 'CRAB (process image)').get_y(), 0.5)
        self.assertEqual(bar(total, 'CRAB (metadata)').get_height(), 0.25)
        self.assertEqual(bar(current, 'BranchFS').get_height(), 1.0)
        for axis in (current, history):
            for method in ('BranchFS', 'ContextFS'):
                self.assertIsNone(bar(axis, method).get_hatch())
        self.assertTrue(bar(total, 'CRAB (process image)').get_hatch())
        self.assertIsNone(bar(current, 'CRAB').get_hatch())
        self.assertEqual(bar(current, 'CRAB').get_height(), 0.5)
        self.assertEqual(bar(history, 'CRAB').get_height(), 1.5)
        self.assertEqual(bar(history, 'BranchFS').get_height(), 3.0)
        self.assertIn('selected value <= 0: ContextFS', history.get_title())
        # D17: the negative rows are counted on the figure, and the note names the quantity.
        self.assertEqual([t.get_text() for t in history.texts], ['1/1 < 0'])
        self.assertTrue(any('BranchFS and ContextFS use logical bytes' in t.get_text() and 'one observed' in t.get_text()
                            for t in drawn['fig1_space.pdf'].texts))

    def drawn_figures(self, data):
        try:
            import matplotlib
            matplotlib.use('Agg')
            from matplotlib.figure import Figure
        except ImportError:
            self.skipTest('matplotlib is not installed')
        from unittest import mock
        import tempfile
        import warnings
        drawn = {}
        with tempfile.TemporaryDirectory() as out, warnings.catch_warnings(), \
                mock.patch.object(Figure, 'savefig', autospec=True, side_effect=lambda figure, path, **_: drawn.setdefault(Path(path).name, figure)):
            warnings.simplefilter('ignore')
            main_figures.plot(Path(out), data)
        return drawn

    def test_fig1_draws_the_reported_p95_as_a_light_bar_behind_the_matching_median_bar(self):
        data = figures.tables([], [])
        data['fig1'] = [dict(group='interpreted', method='RegenFS-Opt', median_wait_ms=2.0, p95_wait_ms=9.0)]
        wait, _ = self.drawn_figures(data)['fig1.pdf'].axes
        index = next(i for i, c in enumerate(wait.containers) if c.get_label() == 'RegenFS-Opt')
        bar, back = wait.containers[index][-1], wait.containers[index - 1]
        self.assertEqual(back.get_label(), '_p95_wait_ms')
        p95 = back[-1]
        self.assertEqual((p95.get_x(), p95.get_width(), p95.get_height()), (bar.get_x(), bar.get_width(), 9.0))
        self.assertEqual(p95.get_facecolor()[:3], bar.get_facecolor()[:3])
        self.assertLess(p95.get_alpha(), 1)
        self.assertFalse(wait.lines)

    def test_fig2_gives_each_panel_its_own_log_range_and_leaves_a_zero_out(self):
        # Plan D36. A zero has no place on a log axis: it must not be clipped to a false small value.
        data = figures.tables([], [])
        data['fig2'] = [dict(project=p, method='DeltaFS-core', step=step, rows=3, cumulative_tool_seconds=step * scale, cumulative_extra_mb=0.0 if step == 1 else step * scale)
                        for p, scale in (('git', 1.0), ('fmt', 100.0)) for step in (1, 2)]
        fmt_time, fmt_space, git_time, git_space = self.drawn_figures(data)['fig2.pdf'].axes    # a row per project 
        self.assertEqual({axis.get_yscale() for axis in (fmt_time, git_time, fmt_space, git_space)}, {'log'})
        self.assertFalse(fmt_time.get_shared_y_axes().joined(fmt_time, git_time))
        self.assertFalse(fmt_space.get_shared_y_axes().joined(fmt_space, git_space))
        self.assertNotEqual(fmt_space.get_ylim(), git_space.get_ylim())
        self.assertNotEqual(float(fmt_space.yaxis.get_transform().transform([0.0])[0]), -1000.0)
        self.assertEqual((fmt_time.get_ylabel(), git_time.get_ylabel()), ('fmt', 'git'))

    def test_fig2_counts_only_the_rows_that_reached_a_step(self):
        # A report lists the rows of other ledgers without data: on the reports of
        # five hosts each step read 15 rows for its 3 repeats. A row out of budget stops counting.
        from unittest import mock
        def timed(calls):
            return row('w4-timing-20261103-1', 'w4:w4a-git', 'branchfs', tools=[tool(i, visible=1_000_000_000) for i in range(calls)])
        planned = dict(timed(0), data={}, attempted=False)
        with mock.patch.object(figures, 'w4_meta', return_value=dict(provenance=dict(tools_after_step=[1, 2]))):
            table = figures.steps([timed(2), timed(2), timed(1), planned], ['BranchFS'])
        self.assertEqual([(r['step'], r['rows']) for r in table if r.get('step')], [(1, 3), (2, 2)])

    def test_fig2_coverage_keeps_a_failed_edit_even_when_the_row_score_passed(self):
        from unittest import mock
        calls = [dict(tool(i, visible=1_000_000_000, name='edit'), success=i != 2) for i in range(1, 4)]
        r = dict(row('w4-timing-fz-20261103-1', 'w4:w4a-zstd', 'agentsfs', 'opt', tools=calls), acceptance='script_completed')
        with mock.patch.object(figures, 'w4_meta', return_value=dict(provenance=dict(tools_after_step=[1, 2, 3]))):
            coverage, = figures.step_coverage([r], figures.MAIN)
            self.assertEqual(coverage.get('failed_steps'), '2')
            self.assertEqual((coverage['runs_with_tool_failure'], coverage['failed_calls'], coverage['error_tools']), (1, 1, 'edit'))
            data = figures.tables([r], [])
            axes = self.drawn_figures(data)['fig2.pdf'].axes
        # The coverage stays in fig2.csv and the caption; the axis keeps its plain label.
        self.assertEqual(axes[1].get_xlabel(), 'step')

    def test_a_long_curve_keeps_every_point_and_thins_only_its_markers(self):
        data = figures.tables([], [])
        data['fig3'] = [dict(panel='cumulative_bytes', x=step, method='CRAB', source='w4-scale-gr', n=3, median=step * 1_000_000, q1=step, q3=step, min=step, max=step, unit='bytes') for step in range(1, 201)] + [
            dict(panel='bytes', x=4096 * 4 ** i, method='CRAB', source='w4-scale-size', n=3, median=5_000_000, q1=1, q3=2, min=1, max=2, unit='ns') for i in range(3)]
        drawn = self.drawn_figures(data)['fig3.pdf']
        a, b, c, d = drawn.axes
        (curve,) = [line for line in c.get_lines() if line.get_label() == 'CRAB']
        self.assertEqual((len(curve.get_ydata()), curve.get_markevery()), (200, 16))
        (short,) = [line for line in a.get_lines() if line.get_label() == 'CRAB']
        self.assertIsNone(short.get_markevery())
        # The key sits outside the axes, and (a)(b) share their range.
        self.assertIsNone(a.get_legend())
        self.assertEqual([t.get_text() for legend in drawn.legends for t in legend.get_texts()], ['CRAB'])
        self.assertTrue(a.get_shared_y_axes().joined(a, b))

    def test_fig3_rings_a_wait_at_contextfs_timeout(self):
        # Design audit, section 3: 32766 ms on the frozen W4c is ContextFS's 30 s timeout, not a latency.
        rows = [row('w4-scale-files-20261105-1', 'w4:w4s-files-00', 'contextfs', tools=[tool(i, wait=w) for i, w in enumerate((1, 32_766_000_000, 30_230_000_000, 500_000_000, 1))]),
                row('w4-scale-files-20261105-1', 'w4:w4s-files-01', 'contextfs', tools=[tool(i, wait=1_000_000) for i in range(5)]),
                row('w4-scale-files-20261105-1', 'w4:w4s-files-00', 'branchfs', tools=[tool(i, wait=31_000_000_000) for i in range(5)])]
        table = {(r['x'], r['method']): r['rows_at_timeout'] for r in figures.fig3(rows) if r['panel'] == 'files'}
        self.assertEqual(table, {(10, 'ContextFS'): 1, (12, 'ContextFS'): 0, (10, 'BranchFS'): 0})
        b = self.drawn_figures(figures.tables(rows, []))['fig3.pdf'].axes[1]
        (ring,) = [line for line in b.get_lines() if line.get_label() == '_timeout']
        self.assertEqual(list(ring.get_xdata()), [10])
        self.assertEqual(b.get_title(), '(b) files')

    def test_fig2_spreads_fmt_and_zstd_late_steps_in_linear_insets(self):
        #  fmt's and zstd's time curves run together on the log axis; an inset on a linear axis of its own redraws
        # steps 10-15 (fmt's inset the taller); zstd's leaves out ContextFS and BranchFS, and git has none.
        data = figures.tables([], [])
        data['fig2'] = [dict(project=p, method=m, step=step, rows=3, cumulative_tool_seconds=step * 40.0 * scale + k, cumulative_extra_mb=float(step))
                        for p in ('fmt', 'git', 'zstd') for k, (m, scale) in enumerate((('NoCP', 1.0), ('ContextFS', 1.0), ('BranchFS', 1.5))) for step in range(1, 16)]
        fmt_time, fmt_space, git_time, git_space, zstd_time, zstd_space = self.drawn_figures(data)['fig2.pdf'].axes
        heights = []
        for axis, shown in ((fmt_time, ('NoCP', 'ContextFS', 'BranchFS')), (zstd_time, ('NoCP',))):
            inset, = axis.child_axes
            self.assertEqual(inset.get_yscale(), 'linear')
            self.assertEqual([[int(x) for x in line.get_xdata()] for line in inset.lines], [list(range(10, 16))] * len(shown))
            self.assertEqual([line.get_color() for line in inset.lines], [line.get_color() for line in axis.lines if line.get_label() in shown])
            place, frame = inset.get_position(), axis.get_position()
            self.assertGreaterEqual((place.y0 - frame.y0) / frame.height, 0.15)    # tick labels stay inside the panel
            self.assertEqual(list(inset.texts), [])
            heights.append(inset.get_position().height)
        self.assertGreater(heights[0], heights[1])
        self.assertEqual((git_time.child_axes, fmt_space.child_axes, git_space.child_axes, zstd_space.child_axes), ([], [], [], []))

    def test_fig2_key_lists_every_method_not_only_the_first_panels(self):
        #  the first project had no RegenFS row yet, and its methods fell off the key.
        data = figures.tables([], [])
        data['fig2'] = [dict(project=p, method=m, step=1, rows=3, cumulative_tool_seconds=1.0, cumulative_extra_mb=1.0) for p, m in (('fmt', 'CRAB'), ('git', 'RegenFS-Opt'))]
        drawn = self.drawn_figures(data)['fig2.pdf']
        self.assertEqual([t.get_text() for legend in drawn.legends for t in legend.get_texts()], ['CRAB', 'RegenFS-Opt'])

    def test_fig2_csv_says_where_a_curve_stops_and_which_builds_were_serial(self):
        # Design audit, section 3: BranchFS on git hits its budget at 127 of 150 tools.
        from unittest import mock
        def timed(system, calls, acceptance, serial=False):
            r = dict(row('w4-timing-20261103-1', 'w4:w4a-git', system, tools=[tool(i, visible=1_000_000_000) for i in range(calls)]), acceptance=acceptance)
            r['data']['degraded_execution'] = [dict(kind='make_jobserver_unavailable_serial', count=1)] if serial else []
            return r
        rows = [timed('branchfs', 1, 'budget_exhausted', True), timed('contextfs', 2, 'script_completed', True), timed('deltafs-core', 2, 'script_completed')]
        with mock.patch.object(figures, 'w4_meta', return_value=dict(provenance=dict(tools_after_step=[1, 2]))):
            data = figures.tables(rows, [])
            axes = self.drawn_figures(data)['fig2.pdf'].axes
        self.assertEqual([(r['method'], r['last_step'], r['steps'], r['acceptance'], r['serial_rows']) for r in data['fig2'] if r.get('point') == 'coverage'],
                         [('BranchFS', 1, 2, 'budget_exhausted', 1), ('ContextFS', 2, 2, 'script_completed', 1), ('DeltaFS-core', 2, 2, 'script_completed', 0)])
        self.assertEqual(axes[1].get_xlabel(), 'step')

    def test_restore_parts_keeps_what_only_one_method_has(self):
        def restore(**parts):
            return dict(stop_tool_count=4, target_tool_count=2, **parts)
        base = dict(restore_ns=1_265_000_000, native_restore_ns=458_000_000, resumption_ns=803_000_000, owner_restart_ns=311_000_000, bridge_rebind_ns=152_000_000, container_drain_ns=82_000_000, session_ns=154_000_000)
        delta = dict(restore_ns=472_000_000, native_restore_ns=199_000_000, resumption_ns=242_000_000, container_drain_ns=30_000_000, session_ns=155_000_000)
        rows = [row('w2-rollback-20261030-1', 'tb:a', 'agentsfs', 'base', recovery=dict(restores=[restore(**base)])),
                row('w4-e3a-20261028-1', 'w4:x', 'agentsfs', 'base', recovery=dict(restores=[restore(**dict(base, owner_restart_ns=411_000_000))])),
                row('w2-rollback-20261030-1', 'tb:a', 'deltafs-core', recovery=dict(restores=[restore(**delta)])),
                row('w4-scale-rs-20261105-1', 'w4:w4s-rsize-00', 'crab', recovery=dict(restores=[restore(restore_ns=9_000_000, native_restore_ns=8_000_000, resumption_ns=1_000_000)]))]
        table = {(r['workload'], r['method']): r for r in figures.restore_parts(rows)}
        self.assertEqual(set(table), {('W2', 'RegenFS-Base'), ('Rollback', 'RegenFS-Base'), ('Rollback+W2', 'RegenFS-Base'), ('W2', 'DeltaFS-core'),
                                      ('Rollback+W2', 'DeltaFS-core'), ('W4c', 'CRAB')})
        both = table[('Rollback+W2', 'RegenFS-Base')]
        self.assertEqual((both['restores'], both['end_to_end_ms'], both['owner_restart_ms'], both['bridge_rebind_ms']), (2, 1265.0, 361.0, 152.0))
        self.assertIsNone(table[('W2', 'DeltaFS-core')]['owner_restart_ms'])
        self.assertEqual(table[('W2', 'DeltaFS-core')]['drain_ms'], 30.0)

    def test_fig6_names_the_rebuilds_a_median_of_zero_hides_and_gives_the_median_of_the_sum(self):
        # Design audit, section 3: the median rebuild is 0 for every method; RegenFS rebuilt in 5 of 21 rows.
        from unittest import mock
        cost = [dict(panel='cost', method='RegenFS-Base', path='in_process', segment=segment, n=21, missing=0, median=value_, q1=value_, q3=value_, unit='s', note=None, above_zero=above, max=longest)
                for segment, value_, above, longest in (('native_restore', 0.5, 21, 1.0), ('resumption', 0.8, 21, 1.0), ('rebuild', 0.0, 5, 2.1), ('rebuild_upper', 0.0, 9, 127.7), ('after_restore', 300.0, 21, 400.0), ('restore_total', 1.4, 21, 2.0))]
        data = figures.tables([], [])
        data['fig6'] = cost + [dict(panel='restore', method='RegenFS-Base', path='in_process', rebuild_seconds=2.1, rebuild_upper_seconds=127.7)]
        native, ready, total_axis, rebuild, far = self.drawn_figures(data)['fig6.pdf'].axes
        self.assertFalse(native.containers or ready.containers or total_axis.containers)
        (total,) = [line for line in total_axis.get_lines() if line.get_label() == '_median']
        self.assertEqual(list(total.get_xdata()), [1.4])
        self.assertIn('5/21 lower · 9/21 upper', [t.get_text() for t in rebuild.texts])
        self.assertIn([2.1, 127.7], [list(line.get_xdata()) for line in rebuild.get_lines()])
        self.assertIn('context', far.get_title())

    def test_fig6_table_takes_the_median_of_each_restores_sum(self):
        def restored_row(native, resumption):
            return row('w2-rollback-20261030-1', 'tb:a', 'deltafs-core', recovery=dict(restored=True, restores=[
                dict(stop_tool_count=9, target_tool_count=3, native_restore_ns=native, resumption_ns=resumption, resumption_path='in_process')]))
        # Each part's median is 2 s, which add up to 4; the restores' own sums are 11, 4 and 11.
        rows = [restored_row(1_000_000_000, 10_000_000_000), restored_row(2_000_000_000, 2_000_000_000), restored_row(10_000_000_000, 1_000_000_000)]
        cost = {r['segment']: r for r in figures.fig6(rows) if r['panel'] == 'cost' and r['method'] == 'DeltaFS-core'}
        self.assertEqual(cost['native_restore']['median'] + cost['resumption']['median'], 4.0)
        self.assertEqual(cost['restore_total']['median'], 11.0)

    def test_fig6_marks_unpartitioned_raw_references_from_the_cell_scope(self):
        data = figures.tables([], [])
        data['fig1'] = [dict(group='compilation', method='NoCP', median_wait_ms=1, p95_wait_ms=2, time_basis='adjusted')]
        data['fig6'] = [dict(panel='cost', method='CRAB', path=None, segment=segment, median=1.0,
                            q1=0.5, q3=2, framework_status='not_applicable')
                        for segment in ('native_restore', 'resumption', 'restore_total', 'after_restore')]
        axes = self.drawn_figures(data)['fig6.pdf'].axes
        medians = [next(line for line in axis.lines if line.get_label() == '_median') for axis in (axes[0], axes[1], axes[2])]
        self.assertNotEqual(medians[0].get_markerfacecolor(), 'none')
        self.assertEqual([line.get_markerfacecolor() for line in medians[1:]], ['none', 'none'])

    def owner(self, launch=50, import_=20, load=30, init=10, recover=40, evidence=100, pin=5, serve=7, notify=3):
        """An owner restart with all its parts, in ms."""
        parts = dict(owner_start_launch_ns=launch, owner_start_import_ns=import_, owner_start_controller_load_ns=load, owner_start_controller_init_ns=init,
                     owner_start_recover_ns=recover, owner_start_evidence_ns=evidence, owner_start_pin_ns=pin, owner_start_serve_ns=serve, owner_start_notify_ns=notify)
        return dict({k: v * 1_000_000 for k, v in parts.items()}, owner_restart_ns=sum(parts.values()) * 1_000_000, segments=dict(owner_ready_ns=list(parts)))

    def test_net_restore_takes_off_the_owners_process_start_and_keeps_its_mechanism(self):
        # User: implementation 50+20+30+10+7+3 = 120 ms, mechanism 40+100+5 = 145 ms. The worker's rebind and
        # the session's navigation are the harness's and Pi's too: 120 + 152 + 82 + 51 + 160 = 565 ms.
        base = dict(self.owner(), restore_ns=1_265_000_000, bridge_rebind_ns=152_000_000, container_drain_ns=82_000_000, worker_rebind_ns=51_000_000,
                    session_ns=160_000_000, resumption_path='in_process')
        self.assertEqual(figures.owner_parts(base), (120_000_000, 145_000_000))
        self.assertEqual(figures.net_restore('agentsfs', base)[:3], (565_000_000, 700_000_000, 'ok'))
        self.assertEqual(figures.net_restore('agentsfs', base)[3], 'measured: owner process start, bridge rebind, drain, worker rebind, session navigation')
        # An arm without a step lists no part for it: persistent has five.
        persistent = dict(self.owner(), restore_ns=500_000_000, bridge_rebind_ns=51_000_000, container_drain_ns=82_000_000, worker_rebind_ns=51_000_000,
                          session_ns=160_000_000, resumption_path='in_process')
        kept = ['owner_start_launch_ns', 'owner_start_import_ns', 'owner_start_controller_load_ns', 'owner_start_serve_ns', 'owner_start_notify_ns']
        for name in ('owner_start_controller_init_ns', 'owner_start_recover_ns', 'owner_start_evidence_ns', 'owner_start_pin_ns'):
            del persistent[name]
        persistent['segments'] = dict(owner_ready_ns=kept)
        self.assertEqual(figures.owner_parts(persistent), (110_000_000, 0))
        self.assertEqual(figures.net_restore('agentsfs', persistent)[:3], (454_000_000, 46_000_000, 'ok'))
        # No owner or bridge counts 0, and the basis says so.
        delta = dict(restore_ns=472_000_000, container_drain_ns=30_000_000, worker_rebind_ns=51_000_000, session_ns=164_000_000, resumption_path='in_process')
        framework, net, status, basis, reason = figures.net_restore('deltafs-core', delta)
        self.assertEqual((framework, net, status, reason), (245_000_000, 227_000_000, 'ok', None))
        self.assertEqual(basis, 'measured: drain, worker rebind, session navigation; the method has none, counted 0: owner process start, bridge rebind')
        # Not 0: there is no such split.
        for system in ('contextfs', 'crab'):
            self.assertEqual(figures.net_restore(system, dict(restore_ns=5))[:3], (None, None, 'not_applicable'))
        self.assertEqual(figures.net_restore('branchfs', dict(restore_ns=5, resumption_path='relaunch'))[:3], (None, None, 'not_applicable'))
        # A part the record should have is not taken as 0.
        lacking = {k: v for k, v in base.items() if k != 'bridge_rebind_ns'}
        self.assertEqual(figures.net_restore('agentsfs', lacking)[:3], (None, None, 'missing'))
        self.assertEqual(figures.net_restore('agentsfs', lacking)[4], 'the restore record has no bridge_rebind_ns')
        unnavigated = {k: v for k, v in delta.items() if k != 'session_ns'}
        self.assertEqual(figures.net_restore('deltafs-core', unnavigated)[:3], (None, None, 'missing'))
        self.assertEqual(figures.net_restore('deltafs-core', unnavigated)[4], 'the restore record has no session_ns')
        # An owner restart not divided is neither estimated nor taken whole: an old row, and a launch without a timeline.
        old = dict(base); del old['segments']
        no_timeline = dict(base, segments=dict(owner_ready_ns=['owner_start_notify_ns']))
        for record in (old, no_timeline):
            self.assertIsNone(figures.owner_parts(record))
            self.assertEqual(figures.net_restore('agentsfs', record)[:3], (None, None, 'missing'))
            self.assertEqual(figures.net_restore('agentsfs', record)[4], 'the owner restart is not divided (no timeline): not estimated')
        # A negative stays.
        self.assertEqual(figures.net_restore('agentsfs', dict(base, restore_ns=300_000_000))[1], -265_000_000)

    def test_restore_tables_carry_the_net_restore_and_take_the_median_of_each_restores_own(self):
        def restore(total, launch, **more):
            return dict(self.owner(launch=launch, import_=0, load=0, init=0, serve=0, notify=0, recover=7, evidence=0, pin=0), stop_tool_count=4, target_tool_count=2, restore_ns=total * 1_000_000,
                        bridge_rebind_ns=0, container_drain_ns=0, worker_rebind_ns=0, session_ns=0, resumption_path='in_process', owner_start_persist_ns=3_000_000, **more)
        def w2(system, arm, *records):
            return row('w2-rollback-20261030-1', 'tb:a', system, arm, recovery=dict(restores=list(records)))
        not_divided = dict(restore(1000, 10)); del not_divided['segments']
        rows = [w2('agentsfs', 'base', restore(1000, 900)), w2('agentsfs', 'base', restore(2000, 100)), w2('agentsfs', 'base', restore(3000, 500)),
                w2('agentsfs', 'base', restore(100, 200)), w2('agentsfs', 'base', not_divided),
                w2('contextfs', None, dict(stop_tool_count=4, target_tool_count=2, restore_ns=7_000_000))]
        lines = figures.restore_rows(rows)
        self.assertEqual([(r['framework_restore_ms'], r['net_restore_ms'], r['net_status']) for r in lines],
                         [(900.0, 100.0, 'ok'), (100.0, 1900.0, 'ok'), (500.0, 2500.0, 'ok'), (200.0, -100.0, 'ok'), (None, None, 'missing'), (None, None, 'not_applicable')])
        self.assertEqual([(r['owner_impl_ms'], r['owner_mechanism_ms'], r['owner_start_persist_ms']) for r in lines[:1]], [(900.0, 7.0, 3.0)])
        self.assertEqual((lines[4]['owner_impl_ms'], lines[4]['owner_mechanism_ms'], lines[5]['owner_impl_ms']), (None, None, None))
        # The raw values stay as they were.
        self.assertEqual(lines[0]['restore_ns'], 1_000_000_000)
        table = {(r['workload'], r['method']): r for r in figures.restore_parts(rows)}
        base = table[('W2', 'RegenFS-Base')]
        # Own values 100, 1900, 2500, -100: median 1000. The medians' difference would be 1000 - 350 = 650.
        self.assertEqual((base['end_to_end_ms'], base['framework_restore_ms'], base['net_restore_ms']), (1000.0, 350.0, 1000.0))
        self.assertEqual((base['owner_impl_ms'], base['owner_mechanism_ms'], base['owner_start_persist_ms']), (350.0, 7.0, 3.0))
        self.assertEqual((base['restores'], base['net_restores'], base['net_negative'], base['net_missing'], base['net_not_applicable']), (5, 4, 1, 1, 0))
        self.assertEqual(base['net_missing_reason'], 'the owner restart is not divided (no timeline): not estimated')
        self.assertEqual(base['net_basis'], 'measured: owner process start, bridge rebind, drain, worker rebind, session navigation')
        context = table[('W2', 'ContextFS')]
        self.assertEqual((context['net_restore_ms'], context['net_restores'], context['net_not_applicable'], context['net_missing'], context['owner_impl_ms']), (None, 0, 1, 0, None))

    def test_restore_compare_gives_one_line_per_method_and_no_net_where_there_is_no_split(self):
        def rollback(campaign, identity, system, arm, record):
            return row(campaign, identity, system, arm, recovery=dict(restores=[dict(record, stop_tool_count=4, target_tool_count=2, native_restore_ns=300_000_000)]))
        base = dict(self.owner(), restore_ns=1_000_000_000, bridge_rebind_ns=150_000_000, container_drain_ns=80_000_000, worker_rebind_ns=0, session_ns=0, resumption_path='in_process')
        delta = dict(restore_ns=400_000_000, container_drain_ns=30_000_000, worker_rebind_ns=0, session_ns=0, resumption_path='in_process')
        rows = [rollback('w2-rollback-20261030-1', 'tb:a', 'agentsfs', 'base', base),
                rollback('w4-e3a-20261028-1', 'w4:x', 'agentsfs', 'base', dict(base, restore_ns=2_000_000_000)),
                rollback('w2-rollback-20261030-1', 'tb:a', 'deltafs-core', None, delta),
                rollback('w2-rollback-20261030-1', 'tb:a', 'crab', None, dict(restore_ns=3_000_000_000)),
                # The sweep's restores vary one thing on purpose: they are not in this comparison.
                rollback('w4-scale-rs-20261105-1', 'w4:w4s-rsize-09', 'deltafs-core', None, dict(delta, restore_ns=9_000_000_000))]
        table = {r['method']: r for r in figures.restore_compare(rows)}
        self.assertEqual(list(table), ['DeltaFS-core', 'CRAB', 'RegenFS-Base'])
        # Implementation 120 ms + bridge 150 + drain 80 = 350 off 1000 and 2000: own values 650 and 1650.
        self.assertEqual((table['RegenFS-Base']['net_restore_ms'], table['RegenFS-Base']['end_to_end_ms'], table['RegenFS-Base']['framework_restore_ms'], table['RegenFS-Base']['native_ms'],
                          table['RegenFS-Base']['restores']), (1150.0, 1500.0, 350.0, 300.0, 2))
        self.assertEqual(table['RegenFS-Base']['basis'], 'measured: owner process start, bridge rebind, drain, worker rebind, session navigation')
        self.assertIsNone(table['RegenFS-Base']['note'])
        self.assertEqual((table['DeltaFS-core']['net_restore_ms'], table['DeltaFS-core']['end_to_end_ms'], table['DeltaFS-core']['restores']), (370.0, 400.0, 1))
        crab = table['CRAB']
        self.assertEqual((crab['net_restore_ms'], crab['framework_restore_ms'], crab['end_to_end_ms'], crab['basis']), (None, None, 3000.0, 'not_applicable'))
        self.assertIn('not on the same basis', crab['note'])

    def test_the_comparison_figure_keeps_a_method_without_a_net_off_the_net_curves(self):
        def anchor(system, native, **more):
            return row('w4-scale-rs-20261105-1', 'w4:w4s-rsize-09', system, recovery=dict(restores=[dict(stop_tool_count=4, target_tool_count=2, native_restore_ns=native, restore_ns=native + 1_000_000_000, **more)]))
        rows = [anchor('deltafs-core', 2_000_000_000, container_drain_ns=1_000_000_000, worker_rebind_ns=0, session_ns=0, resumption_path='in_process'), anchor('crab', 5_000_000_000)]
        drawn = self.drawn_figures(figures.tables(rows, []))
        rs = drawn['fig3_restore_net.pdf'].axes[0]
        lines = {line.get_label(): [float(y) for y in line.get_ydata()] for line in rs.get_lines() if line.get_label() != '_point'}
        self.assertEqual(lines, {'DeltaFS-core': [2.0], 'CRAB end to end, not the same basis': [6.0]})
        (reference,) = [line for line in rs.get_lines() if line.get_label().startswith('CRAB')]
        self.assertEqual(reference.get_linestyle(), ':')
        self.assertNotIn('CRAB', [line.get_label() for line in rs.get_lines()])
        self.assertIn('not the same basis', [t.get_text() for legend in drawn['fig3_restore_net.pdf'].legends for t in legend.get_texts()][-1])
        # The figures that were there stay as they were: no reference line there, CRAB on its own curve.
        self.assertIn('CRAB', [line.get_label() for line in drawn['fig3_restore_e2e.pdf'].axes[0].get_lines()])
        self.assertFalse([line for line in drawn['fig3_restore_e2e.pdf'].axes[0].get_lines() if 'not the same basis' in line.get_label()])

    def test_the_net_restore_has_its_own_figure_and_the_others_stay_as_they_were(self):
        def restore(system, **more):
            return row('w2-rollback-20261030-1', 'tb:a', system, recovery=dict(restores=[dict(stop_tool_count=9, target_tool_count=3, native_restore_ns=2_000_000_000, restore_ns=3_000_000_000, **more)]))
        rows = [restore('deltafs-core', container_drain_ns=1_000_000_000, worker_rebind_ns=0, session_ns=0, resumption_path='in_process'), restore('crab')]
        drawn = self.drawn_figures(figures.tables(rows, []))
        def ys(name):
            return {line.get_label(): [float(y) for y in line.get_ydata()] for line in drawn[name].axes[5].get_lines()}
        net = [float(y) for line in drawn['fig3_restore_net.pdf'].axes[5].get_lines() for y in line.get_ydata()]
        self.assertEqual(net, [2.0])       # only DeltaFS-core: CRAB has no net, and it is not drawn as 0
        title = drawn['fig3_restore_net.pdf']._suptitle.get_text()
        self.assertIn('less the owner process start, bridge rebind, drain, worker rebind and session navigation', title)
        self.assertIn('evidence and mount recovery not deducted', title)
        self.assertIn('no resident controller was measured', title)
        self.assertEqual(sorted(y for line in drawn['fig3_restore_e2e.pdf'].axes[5].get_lines() for y in line.get_ydata()), [3.0, 3.0])
        self.assertEqual(sorted(y for line in drawn['fig3_restore.pdf'].axes[5].get_lines() for y in line.get_ydata()), [2.0, 2.0])

    def test_wait_breakdown_deducts_per_call_over_one_set_of_calls_and_marks_what_it_lacks(self):
        def call(wait, ns=None, kind='harness_cgroup', reason=None, name='bash', boot=None, **parts):
            t = tool(wait, wait=wait, name=name, **parts)
            mark = {'value_ns': ns, 'kind': kind, 'reason': reason}
            t['call_blocking']['framework_deductible'] = mark if ns is not None else dict(mark, status='unavailable')
            t['durations']['framework_boundary'] = dict(parts=dict(spawned_to_pid_read_ns=boot))
            return t
        campaign = 'w1-main-20261026-1'
        nocp = row(campaign, 'tb:a', 'nocp', tools=[
            call(100, 40), call(300, 60), call(500, 40, shake=30), call(700, 0, 'no_process_boundary', name='read'),
            call(900, None, 'harness_cgroup', 'handshake_not_recorded'), call(11, None, 'harness_cgroup', 'handshake_not_recorded')])
        crab = row(campaign, 'tb:a', 'crab', tools=[call(1000, None, 'not_applicable', 'no_cgroup_handshake_path'), call(2000, 0, 'no_process_boundary', name='read')])
        agent = row(campaign, 'tb:a', 'agentsfs', 'opt', tools=[call(1000, 400, 'agentsfs_native_path', boot=100), call(2000, 600, 'agentsfs_native_path', boot=None)])
        old = row(campaign, 'tb:a', 'branchfs', tools=[tool(1, wait=50), tool(2, wait=70)])
        table = {r['method']: r for r in figures.wait_breakdown([nocp, crab, agent, old])}
        n = table['NoCP']
        self.assertEqual((n['calls'], n['bash_calls'], n['bash_deducted'], n['bash_not_applicable'], n['covered_calls']), (6, 5, 3, 0, 4))
        self.assertEqual(n['deductible_kinds'], 'harness_cgroup:5')
        self.assertEqual(n['deductible_missing'], 'handshake_not_recorded:2')
        # The calls without a value stay out of both sides: the medians of one set of calls.
        self.assertEqual((n['covered_median_wait_ms'], n['net_median_wait_ms']), (400 / 1e6, (240 + 460) / 2 / 1e6))
        self.assertEqual(n['mean_bash_framework_ms'], 140 / 3 / 1e6)
        self.assertEqual((n['covered_mean_wait_ms'], n['net_mean_wait_ms']), (400 / 1e6, 365 / 1e6))
        self.assertEqual(n['median_wait_ms'], 400 / 1e6)  # all the measured calls, as Fig 1
        self.assertEqual((n['handshake_calls'], n['mean_handshake_ms']), (1, 30 / 1e6))
        # CRAB: nothing to deduct on its path, so its net is its wait, and it says so.
        c = table['CRAB']
        self.assertEqual((c['bash_deducted'], c['bash_not_applicable'], c['deductible_missing'], c['covered_calls']), (0, 1, '', 2))
        self.assertEqual(c['net_median_wait_ms'], c['median_wait_ms'])
        # The sensitivity view keeps RegenFS's shell bootstrap, only where it was measured.
        a = table['RegenFS-Opt']
        self.assertEqual((a['net_median_wait_ms'], a['bootstrap_calls'], a['mean_shell_bootstrap_ms'], a['net_median_keep_bootstrap_ms']),
                         ((600 + 1400) / 2 / 1e6, 1, 100 / 1e6, 700 / 1e6))
        # Rows from before the deduction: no number, and the reason.
        b = table['BranchFS']
        self.assertEqual((b['net_median_wait_ms'], b['covered_calls'], b['bash_deducted'], b['deductible_missing']), (None, 0, 0, 'no_record:2'))
        self.assertEqual(b['median_wait_ms'], 60 / 1e6)

    def test_a_deduction_above_the_wait_keeps_its_negative_net_and_is_counted(self):
        def call(wait, ns):
            t = tool(wait, wait=wait)
            t['call_blocking']['framework_deductible'] = {'value_ns': ns, 'kind': 'harness_cgroup', 'reason': None}
            return t
        rows = [row('w1-main-20261026-1', 'tb:a', 'nocp', tools=[call(100, 150), call(300, 100), call(500, 100)])]
        line = figures.wait_breakdown(rows)[0]
        self.assertEqual(line['net_negative_calls'], 1)
        self.assertEqual(line['net_median_wait_ms'], 200 / 1e6)  # -50, 200, 400: it stays in
        self.assertEqual(line['net_mean_wait_ms'], 550 / 3 / 1e6)
        rows = [row('w1-main-20261026-1', 'tb:a', 'nocp', tools=[call(100, 100)])]
        self.assertEqual(figures.wait_breakdown(rows)[0]['net_negative_calls'], 0)

    def test_fig1b_is_drawn_with_or_without_the_deduction(self):
        try:
            import matplotlib
            matplotlib.use('Agg')
        except ImportError:
            self.skipTest('matplotlib is not installed')
        import tempfile
        import warnings
        rows = [row('w1-main-20261026-1', 'tb:a', 'nocp', tools=[tool(1, wait=10), tool(2, wait=20)])]
        with tempfile.TemporaryDirectory() as out, warnings.catch_warnings():
            warnings.simplefilter('ignore')
            main_figures.plot(Path(out), figures.tables(rows, []))
            self.assertGreater((Path(out) / 'fig1b.pdf').stat().st_size, 0)
            self.assertFalse((Path(out) / 'fig4.pdf').exists())

    def test_wait_breakdown_does_not_depend_on_the_order_of_the_tools(self):
        calls = [tool(i, wait=w) for i, w in enumerate((5, 1, 9, 3))]
        one = row('w1-main-20261026-1', 'tb:a', 'nocp', tools=calls)
        other = row('w1-main-20261026-1', 'tb:a', 'nocp', tools=calls[::-1])
        self.assertEqual(figures.wait_breakdown([one]), figures.wait_breakdown([other]))

    def test_table5_blocks_keep_table5s_numbers_and_show_what_they_rest_on(self):
        w1, w2 = 'w1-main-20261026-1', 'w2-rollback-20261030-1'

        def back(identity, system, arm=None, success=True, status='restored_and_continued', verdict='exact', stop=10, target=6, after=2, acceptance='goal_complete'):
            recovery = dict(restored=status != 'not_triggered', status=status, stop_tool_count=stop, target_tool_count=target,
                            restores=[dict(filesystem_equivalence=verdict)] if status != 'not_triggered' else [])
            r = row(w2, identity, system, arm, success=success, recovery=recovery, tools=[tool(i, epoch=1) for i in range(after)])
            r['acceptance'] = acceptance
            return r
        rows = [row(w1, 'tb:a', 'nocp', success=True), row(w1, 'tb:b', 'nocp', success=False),
                row(w1, 'tb:a', 'crab', success=True), row(w1, 'tb:b', 'crab', success=None), row(w1, 'tb:b', 'crab', repeat=2, success=True),
                back('tb:a', 'crab', after=8), back('tb:a', 'crab', success=False, verdict='differs', after=4, acceptance='budget_exhausted'),
                back('tb:b', 'crab', success=None, status='restored_not_continued', after=0, acceptance='budget_exhausted'),
                back('tb:b', 'crab', success=None, status='not_triggered', acceptance='goal_complete')]
        rows[3]['acceptance'] = 'storage_exhausted'
        data = figures.tables(rows, [])
        old = {line['method']: line for line in data['table5']}
        done = {(r['group'], r['method']): r for r in data['table5_completion']}
        crab = done[('compilation', 'CRAB')]
        self.assertEqual((crab['rows'], crab['success'], crab['failed'], crab['unknown'], crab['unknown_outcomes'], crab['tasks'], crab['tasks_with_rows']),
                         (3, 2, 0, 1, 'storage_exhausted:1', 2, 2))
        self.assertEqual((crab['rate'], crab['delta_pp'], crab['within_5pp']), (old['CRAB']['short_rate'], old['CRAB']['short_delta_pp'], old['CRAB']['short_within_5pp']))
        self.assertEqual(done[('maintenance', 'CRAB')]['rows'], 0)
        recovered = {r['method']: r for r in data['table5_recovery']}
        c = recovered['CRAB']
        self.assertEqual((c['w2_rows'], c['restored_rows'], c['not_triggered'], c['restored_not_continued'], c['other_status']), (4, 3, 1, 1, ''))
        self.assertEqual((c['success'], c['failed'], c['unknown'], c['tasks'], c['restores'], c['exact'], c['differs']), (1, 1, 1, 1, 3, 2, 1))
        self.assertEqual((c['rate'], c['delta_pp'], c['within_10pp']), (old['CRAB']['w2_rate'], old['CRAB']['w2_delta_pp'], old['CRAB']['w2_within_10pp']))
        self.assertEqual((recovered['NoCP']['applicable'], recovered['NoCP']['note']), (False, 'not applicable: NoCP takes no checkpoint'))
        going = {r['method']: r for r in data['table5_resume']}['CRAB']
        # The row that was not continued has no redo; each row's own denominator, and how the rows ended.
        self.assertEqual((going['redo_rows'], going['tools_to_row_end_median'], going['lost_tools_median'], going['redo_ratio_median']), (2, 6.0, 4.0, 1.5))
        self.assertEqual((going['restored_not_continued'], going['not_triggered'], going['row_ends']), (1, 1, 'budget_exhausted:1 goal_complete:1'))

    def test_table5_recovery_compares_on_the_tasks_that_restored_with_an_interval_over_them(self):
        w1, w2 = 'w1-main-20261026-1', 'w2-rollback-20261030-1'

        def back(identity, system, success, status='restored_and_continued'):
            recovery = dict(restored=status != 'not_triggered', status=status, stop_tool_count=10, target_tool_count=6,
                            restores=[dict(filesystem_equivalence='exact')] if status != 'not_triggered' else [])
            return row(w2, identity, system, success=success, recovery=recovery)
        rows = [row(w1, 'tb:a', 'crab', success=True), row(w1, 'tb:a', 'crab', repeat=2, success=True),
                row(w1, 'tb:b', 'crab', success=False), row(w1, 'tb:c', 'crab', success=True),  # c never restored
                back('tb:a', 'crab', True), back('tb:a', 'crab', False), back('tb:b', 'crab', True), back('tb:c', 'crab', None, 'not_triggered'),
                row(w1, 'tb:a', 'branchfs', success=True), row(w1, 'tb:b', 'branchfs', success=True), back('tb:a', 'branchfs', True), back('tb:b', 'branchfs', True)]
        table = {r['method']: r for r in figures.tables(rows, [])['table5_recovery']}
        crab = table['CRAB']
        # W2 (0.5 + 1) / 2 against W1 (1 + 0) / 2 on tasks a and b; table5's own W1 rate keeps c.
        self.assertEqual((crab['tasks_compared'], crab['baseline_rate_same_tasks'], crab['delta_same_tasks_pp']), (2, 0.5, 25.0))
        self.assertAlmostEqual(crab['w1_same_rate'], 2 / 3)
        # Only a, or only b, in a draw: -50 and +100 points.
        self.assertEqual((crab['delta_ci_low'], crab['delta_ci_high'], crab['within_10pp_ci']), (-50.0, 100.0, False))
        self.assertTrue(crab['within_10pp'])  # the point judgement alone would pass it
        self.assertEqual(crab['not_triggered_tasks'], 'tb:c:1')
        self.assertEqual(table['BranchFS']['delta_same_tasks_pp'], 0.0)
        self.assertIs(table['BranchFS']['within_10pp_ci'], True)
        pooled = table['all six methods']
        # By task over both methods: a W2 2/3 against W1 3/3; b W2 2/2 against W1 1/2.
        self.assertEqual((pooled['restored_rows'], pooled['success'], pooled['failed'], pooled['tasks_compared']), (5, 4, 1, 2))
        self.assertAlmostEqual(pooled['delta_same_tasks_pp'], ((2 / 3 + 1) / 2 - (1 + 0.5) / 2) * 100)

    def test_table5_long_keeps_each_runs_score_and_how_it_ended_with_no_threshold_of_its_own(self):
        campaign = 'w1-long-20261026-1'

        def run(identity, system, arm=None, success=None, acceptance='budget_exhausted', raw=None, status='completed', index=1):
            r = row(campaign, identity, system, arm, success=success)
            r.update(acceptance=acceptance, score_raw_reward=raw, score_status=status, index=index)
            return r
        rows = [run('f:lua', 'nocp', success=False, acceptance='storage_exhausted', status='not_graded', index=1),
                run('f:lua', 'agentsfs', 'opt', raw=0.96, index=2), run('f:lua', 'agentsfs', 'base', raw=0.81, index=3)]
        for index, m in enumerate(('nocp', 'branchfs', 'deltafs-core', 'contextfs', 'crab'), 10):
            rows.append(run('f:zstd', m, success=True, acceptance='goal_complete', raw=1.0, index=index))
        rows += [run('f:zstd', 'agentsfs', arm, success=True, acceptance='goal_complete', raw=1.0, index=15 + i) for i, arm in enumerate(('base', 'opt'))]
        data = figures.tables(rows, [])
        table = {(r['task'], r['method']): r for r in data['table5_long']}
        opt = table[('f:lua', 'RegenFS-Opt')]
        self.assertEqual((opt['raw_score'], opt['acceptance'], opt['task_success'], opt['counted']), (0.96, 'budget_exhausted', None, True))
        self.assertEqual((table[('f:lua', 'NoCP')]['raw_score'], table[('f:lua', 'NoCP')]['score_status']), (None, 'not_graded'))
        # A configuration with no run says so; a task where not every method has a pass or fail is not comparable.
        self.assertEqual(table[('f:lua', 'CRAB')]['note'], 'no run of this configuration')
        self.assertFalse(opt['comparable'])
        self.assertTrue(table[('f:zstd', 'NoCP')]['comparable'])
        # NoCP has a result on two tasks and opt on one: the delta of the rates compares different tasks.
        done = {(r['group'], r['method']): r for r in data['table5_completion']}[('greenfield', 'RegenFS-Opt')]
        self.assertEqual((done['tasks'], done['delta_pp']), (1, 50.0))
        self.assertEqual((done['tasks_compared'], done['baseline_rate_same_tasks'], done['delta_same_tasks_pp']), (1, 1.0, 0.0))
        self.assertIn('different tasks', done['note'])
        # Disk and budget are both unfinished, and the note says the greenfield rates do not compare: on greenfield rows only.
        lines = data['table5_completion']
        self.assertTrue(all(figures.LONG_RATE_NOTE in (r['note'] or '') for r in lines if r['group'] == 'greenfield'))
        self.assertFalse(any(figures.LONG_RATE_NOTE in (r['note'] or '') for r in lines if r['group'] != 'greenfield'))
        self.assertIn('table5_long', figures.LONG_RATE_NOTE)
        same = {(r['group'], r['method']): r for r in data['table5_completion']}[('greenfield', 'BranchFS')]
        self.assertEqual((same['tasks'], same['tasks_compared']), (1, 1))

    def test_table5_legend_explains_columns_that_exist_and_never_says_to_completion(self):
        w1, w2 = 'w1-main-20261026-1', 'w2-rollback-20261030-1'
        recovery = dict(restored=True, status='restored_and_continued', stop_tool_count=10, target_tool_count=6, restores=[dict(filesystem_equivalence='exact')])
        rows = [row(w1, 'tb:a', 'nocp'), row(w1, 'tb:a', 'crab'), row('w1-long-20261026-1', 'f:lua', 'crab'),
                row(w2, 'tb:a', 'crab', recovery=recovery, tools=[tool(1, epoch=1)]),
                row('w4-e3a-20261103-1', 'w4:w4a-git', 'crab', recovery=recovery, tools=[tool(1), tool(2, epoch=1, label='build', command=5)])]
        data = figures.tables(rows, [])
        columns = {name: {key for line in data[name] for key in line}
                   for name in ('table5_completion', 'table5_recovery', 'table5_resume', 'table5_long', 'table5_rebuild', 'table5_recovery_groups',
                                'w1_task_outcomes')}
        for line in data['table5_legend']:
            with self.subTest(column=line['column']):
                self.assertIn(line['column'], columns[line['table']])
                self.assertNotIn('to completion', line['meaning'])
        explained = {(line['table'], line['column']) for line in data['table5_legend']}
        for needed in (('table5_completion', 'ci_low'), ('table5_completion', 'delta_pp'), ('table5_recovery', 'exact_except_sidecar'), ('table5_resume', 'lost_tools_median')):
            self.assertIn(needed, explained)

    def test_w2_groups_follow_the_batch_and_only_compilation_feeds_table5_and_fig6(self):
        #  W2 on the maintenance and interpreted tasks (batches w2-medium, w2-control; first recorded as w2-rollback-medium,
        # -control) has its own table, table5_recovery_groups; Table 5's completion and redo, its resume block and Fig 6 keep to the
        # compilation tasks. The file check counts every restore, each group's included.
        self.assertEqual([figures.w2_group(dict(evaluation_campaign_id=c)) for c in
                          ('w2-rollback', 'w2-rollback-20261030-1', 'w2-rollback-medium', 'w2-rollback-control', 'w2-repair-20261110-1', 'w1-main',
                           'w2-short', 'w2-medium', 'w2-control', 'w1-short')],
                         ['compilation', 'compilation', 'maintenance', 'interpreted', None, None, 'compilation', 'maintenance', 'interpreted', None])
        recovery = dict(restored=True, status='restored_and_continued', stop_tool_count=10, target_tool_count=6,
                        restores=[dict(filesystem_equivalence='exact', native_restore_ns=10**9, resumption_ns=10**9)])
        compilation = row('w2-rollback', 'tb:a', 'crab', recovery=recovery, tools=[tool(1, epoch=1)])
        maintenance = row('w2-rollback-medium', 'swe:m', 'crab', recovery=recovery, tools=[tool(1, epoch=1)])
        for r in (compilation, maintenance):
            r['attempted'] = True
        with_maintenance, without = figures.tables([compilation, maintenance], []), figures.tables([compilation], [])
        for name in ('table5_resume', 'fig6'):
            self.assertEqual(with_maintenance[name], without[name], name)
        checked = ('exact', 'exact_except_sidecar', 'differs', 'other', 'restore_failed', 'restores')
        for name in ('table5', 'table5_recovery'):
            plain = lambda table: [{k: v for k, v in r.items() if k not in checked} for r in table]
            self.assertEqual(plain(with_maintenance[name]), plain(without[name]), name)
            crab = lambda table: next(r for r in table if r['method'] == 'CRAB')
            self.assertEqual((crab(with_maintenance[name])['exact'], crab(without[name])['exact']), (2, 1), name)
        self.assertEqual([(r['group'], r['method'], r['w2_rows']) for r in with_maintenance['table5_recovery_groups'] if r['applicable']],
                         [('compilation', m, 1 if m == 'CRAB' else 0) for m in figures.MAIN[1:]] + [('maintenance', m, 1 if m == 'CRAB' else 0) for m in figures.MAIN[1:]])

    def test_table5_recovery_groups_pairs_each_groups_w2_runs_with_the_w1_runs_of_its_tasks(self):
        def w2(task, system, arm=None, success=True, recovery_status='restored_and_continued', absent=None):
            restore = dict(filesystem_equivalence='exact_except_sidecar' if absent else 'exact')
            if absent is not None:
                restore['sidecar_absent'] = metric(absent, 'value')
            recovery = dict(restored=recovery_status != 'not_triggered', status=recovery_status, restores=[restore] if recovery_status != 'not_triggered' else [])
            r = row('w2-rollback-medium', task, system, arm, success=success, recovery=recovery)
            r['attempted'] = True
            return r
        rows = [w2('swe:a', 'crab'), w2('swe:a', 'crab', success=False), w2('swe:b', 'crab', recovery_status='not_triggered'),
                w2('swe:a', 'agentsfs', 'opt', absent=3), w2('swe:b', 'agentsfs', 'opt', success=False, absent=0)]
        # The published W1 runs of the same tasks (results/tables/w1_task_outcomes.csv): a passes 3 of 3, b 1 of 3.
        reference = [dict(group='maintenance', task=t, method=m, rows='3', success=s, failed=f, unknown='0', upstream_degraded='0')
                     for t, s, f in (('swe:a', '3', '0'), ('swe:b', '1', '2')) for m in ('CRAB', 'RegenFS-Opt')]
        lines = {(r['group'], r['method']): r for r in figures.table5_recovery_groups(rows, [], reference)}
        self.assertEqual(sorted({g for g, _ in lines}), ['maintenance'])
        self.assertEqual(lines[('maintenance', 'NoCP')]['applicable'], False)
        crab, opt = lines[('maintenance', 'CRAB')], lines[('maintenance', 'RegenFS-Opt')]
        self.assertEqual({k: crab[k] for k in ('w2_rows', 'restored_rows', 'not_triggered', 'success', 'failed', 'tasks', 'tasks_compared', 'w1_source')},
                         dict(w2_rows=3, restored_rows=2, not_triggered=1, success=1, failed=1, tasks=1, tasks_compared=1, w1_source='reference'))
        self.assertAlmostEqual(crab['baseline_rate_same_tasks'], 1.0)    # the restored task a, whose W1 runs all passed
        self.assertAlmostEqual(crab['delta_same_tasks_pp'], -50.0)
        self.assertEqual((crab['exact'], crab['sidecar_dropped_rows']), (2, None))
        self.assertEqual({k: opt[k] for k in ('restored_rows', 'success', 'failed', 'tasks_compared', 'sidecar_dropped_rows', 'sidecar_dropped_success')},
                         dict(restored_rows=2, success=1, failed=1, tasks_compared=2, sidecar_dropped_rows=1, sidecar_dropped_success=1))
        self.assertAlmostEqual(opt['baseline_rate_same_tasks'], (1.0 + 1 / 3) / 2)
        # This selection's own W1 runs of a task stand before the reference's.
        own = [dict(row('w1-medium', 'swe:a', 'crab', success=False), attempted=True)]
        tasks = figures.w1_task_outcomes(own)
        self.assertEqual(tasks, [dict(group='maintenance', task='swe:a', method='CRAB', rows=1, success=0, failed=1, unknown=0, upstream_degraded=0)])
        crab = {(r['group'], r['method']): r for r in figures.table5_recovery_groups(rows + own, tasks, reference)}[('maintenance', 'CRAB')]
        self.assertEqual((crab['w1_source'], crab['baseline_rate_same_tasks']), ('reference+selection', 0.0))
        # A reference written before the groups' rename names the group medium: it is read as maintenance.
        old = [dict(line, group='medium') for line in reference]
        self.assertEqual(figures.table5_recovery_groups(rows, [], old), figures.table5_recovery_groups(rows, [], reference))
        self.assertEqual(figures.table5_recovery_groups(rows + own, tasks, old), figures.table5_recovery_groups(rows + own, tasks, reference))
        # Without a W1 run of its tasks, a group has no pair.
        alone = {(r['group'], r['method']): r for r in figures.table5_recovery_groups(rows, [], [])}[('maintenance', 'CRAB')]
        self.assertEqual((alone['tasks_compared'], alone['note'], alone['w1_source']), (0, 'no W1 run of the same tasks: no pair', 'none'))

    def test_the_csvs_name_the_groups_by_what_their_tasks_do_and_table5_keeps_its_column_names(self):
        # (user): compilation, maintenance, greenfield and interpreted, in that order, for the batches w1-short,
        # w1-medium, w1-long and w1-control (W2: w2-short, w2-medium, w2-control); the batches, the CSV files' names and
        # their columns keep their names.
        import csv
        new, old = ['compilation', 'maintenance', 'greenfield', 'interpreted'], {'short', 'medium', 'long', 'control'}
        self.assertEqual(list(figures.W1_GROUPS), new)
        recovery = dict(restored=True, status='restored_and_continued', stop_tool_count=10, target_tool_count=6,
                        restores=[dict(filesystem_equivalence='exact', native_restore_ns=10**9, resumption_ns=10**9)])
        rows = [row(batch, 'task:' + batch, system, arm, tools=[tool(1, wait=1000)], extra=1_000_000, execution=10.0)
                for batch in ('w1-short', 'w1-medium', 'w1-long', 'w1-control') for system, arm in (('nocp', None), ('agentsfs', 'opt'))]
        rows += [row(batch, 'task:' + batch.replace('w2', 'w1'), 'crab', recovery=recovery, tools=[tool(1, epoch=1)])
                 for batch in ('w2-short', 'w2-medium', 'w2-control')]
        for r in rows:
            r['attempted'] = True
        self.assertEqual([figures.group(r) for r in rows[::2][:4]], new)
        self.assertEqual([figures.w2_group(r) for r in rows[-3:]], ['compilation', 'maintenance', 'interpreted'])
        columns = {'fig1': 'group', 'table5_completion': 'group', 'table4c': 'group', 'w1_task_outcomes': 'group', 'table3_tasks': 'group',
                   'table5_recovery_groups': 'group', 'space': 'workload', 'space_parts': 'workload', 'wait_breakdown': 'workload'}
        with tempfile.TemporaryDirectory() as out:
            for name, table in figures.tables(rows, []).items():
                figures.write(Path(out), name, table)

            def read(name):
                with (Path(out) / (name + '.csv')).open(newline='') as stream:
                    return list(csv.DictReader(stream))
            for name, column in columns.items():
                values = [r[column] for r in read(name) if r[column] in new or r[column] in old]
                self.assertTrue(values, name)
                self.assertFalse(set(values) & old, name)
                # In the groups' order wherever a table follows it.
                if name in ('fig1', 'table5_completion', 'table4c', 'w1_task_outcomes'):
                    self.assertEqual(list(dict.fromkeys(values)), new, name)
            self.assertEqual(list(dict.fromkeys(r['group'] for r in read('table5_recovery_groups'))), ['compilation', 'maintenance', 'interpreted'])
            header = list(read('table5')[0])
            self.assertTrue({g + '_rate' for g in old} <= set(header))
            self.assertFalse(any(h.startswith(tuple(new)) for h in header))
            note = next(r['note'] for r in read('table5_completion') if r['group'] == 'greenfield')
            self.assertIn('greenfield rates', note)

    def test_table3_reads_the_execution_phase_and_its_detail_the_whole_trial_and_nocp_against_itself(self):
        campaign = 'w1-main-20261026-1'

        def timed(identity, system, seconds, execution, repeat=1, acceptance='goal_complete'):
            r = row(campaign, identity, system, repeat=repeat, seconds=seconds)
            r['acceptance'] = acceptance
            r['data']['tool_metrics']['timing'] = dict(phases=[dict(phase='scorer', duration=metric(99)), dict(phase='execution', duration=metric(int(execution * 1e9)))])
            return r
        rows = [timed('tb:a', 'nocp', 100, 50, 1), timed('tb:a', 'nocp', 200, 100, 2), timed('tb:a', 'nocp', 300, 150, 3),
                timed('tb:a', 'crab', 400, 100, 1, 'budget_exhausted'), timed('tb:a', 'crab', 400, 100, 2, 'storage_exhausted'), timed('tb:a', 'crab', 400, 100, 3)]
        data = figures.tables(rows, [])
        detail = data['table3_detail']
        crab = next(r for r in detail if r['method'] == 'CRAB')
        # The execution phase says 1.0, table3's own; the whole trial, with its setup, scorer and cleanup, says 2.0.
        self.assertEqual(next(r for r in data['table3'] if r['method'] == 'CRAB')['median_ratio'], 1.0)
        self.assertEqual((crab['whole_median_ratio'], crab['budget_ended_rows'], crab['storage_ended_rows'], crab['rows']), (2.0, 1, 1, 3))
        # NoCP against itself on the execution phase (50, 100, 150 s), table3's measure.
        selves = {r['method']: r for r in detail if r['line'] == 'NoCP against itself'}
        self.assertEqual(selves['NoCP repeat 1 over the others']['median_ratio'], 50 / 125)
        self.assertEqual(selves['NoCP repeat 3 over the others']['median_ratio'], 150 / 75)
        self.assertAlmostEqual(selves['NoCP spread within a task']['row_cv_median'], statistics.pstdev([50, 100, 150]) / 100)
        tasks = {(r['task'], r['method']): r for r in data['table3_tasks']}
        self.assertEqual((tasks[('tb:a', 'CRAB')]['ratio_to_nocp'], tasks[('tb:a', 'CRAB')]['mean_seconds']), (1.0, 100))
        self.assertEqual(tasks[('tb:a', 'CRAB')]['row_ends'], 'budget_exhausted:1 goal_complete:1 storage_exhausted:1')
        self.assertIsNone(tasks[('tb:a', 'NoCP')]['ratio_to_nocp'])

    def test_table3_leaves_out_rows_without_an_execution_phase_and_its_detail_needs_three_nocp_repeats(self):
        rows = [row('w1-main-20261026-1', 'tb:a', 'nocp', seconds=100), row('w1-main-20261026-1', 'tb:a', 'crab', seconds=200)]
        crab = next(r for r in figures.table3(rows) if r['method'] == 'CRAB')
        self.assertEqual((crab['tasks'], crab['median_ratio']), (0, None))
        detail = figures.table3_detail(rows)
        crab = next(r for r in detail if r['method'] == 'CRAB')
        self.assertEqual((crab['tasks'], crab['whole_median_ratio'], crab['note']), (1, 2.0, None))
        self.assertEqual(next(r for r in detail if r['method'] == 'BranchFS')['note'], 'no whole-trial timing in these rows')
        self.assertEqual(next(r for r in detail if r['method'] == 'NoCP spread within a task')['tasks'], 0)

    def test_table4c_says_how_many_rows_the_sidecar_worked_in(self):
        campaign = 'w1-main-20261026-1'

        def receipts(arm, moved, repeat=1, extra=None):
            r = row(campaign, 'tb:a', 'agentsfs', arm, repeat=repeat, tools=[tool(1, wait=10, visible=5)], extra=extra)
            r['data']['storage']['checkpoint_inventory'] = [dict(checkpoint_id=i, native_receipt=dict(policy_migrated=n)) for i, n in enumerate(moved)]
            return r
        rows = [receipts('base', [0, 0], extra=100), receipts('base', [2, 0, 1], repeat=2, extra=100), receipts('base', [4], repeat=3, extra=100),
                row(campaign, 'tb:a', 'agentsfs', 'opt', tools=[tool(1, wait=10, visible=5)])]
        cell = {(r['method'], r['metric']): r for r in figures.table4c(rows) if r['group'] == 'compilation'}
        base = cell[('RegenFS-Base', 'rows_with_migration')]
        self.assertEqual((base['value'], base['rows']), (2, 3))
        self.assertIn('no persistent arm', base['note'])
        # The median over the rows that moved anything, each row's own total.
        self.assertEqual((cell[('RegenFS-Base', 'migrated_objects')]['value'], cell[('RegenFS-Base', 'migrated_objects')]['rows']), (3.5, 2))
        self.assertIn('different model runs', cell[('RegenFS-Base', 'extra_per_call_mb')]['note'])
        # No receipt is not zero.
        opt = cell[('RegenFS-Opt', 'rows_with_migration')]
        self.assertEqual((opt['value'], opt['rows'], opt['note']), (None, 0, 'no checkpoint receipt in the rows'))
        self.assertEqual({(r['method'], r['value']) for r in figures.table4c(rows) if r['group'] == 'maintenance' and r['metric'] == 'rows_with_migration'},
                         {('RegenFS-Base', None), ('RegenFS-Opt', None)})

    def test_table5_completion_uses_task_clusters_and_judges_the_frozen_lines(self):
        def scored(campaign, identity, system, arm=None, results=(), recovery=None):
            return [row(campaign, identity, system, arm, repeat=i + 1, success=s, recovery=recovery) for i, s in enumerate(results)]
        w1 = 'w1-main-20261026-1'
        rows = (scored(w1, 'tb:a', 'nocp', results=(True, True)) + scored(w1, 'tb:b', 'nocp', results=(True,)) +
                # CRAB: task a 1 of 2, task b 1 of 1: the mean over tasks is 0.75, not 2 of 3.
                scored(w1, 'tb:a', 'crab', results=(True, False)) + scored(w1, 'tb:b', 'crab', results=(True,)) +
                # BranchFS: 0.9 and 1.0, a rate of exactly NoCP - 5 points (0.95 - 1.0 is not -0.05 in floats).
                scored(w1, 'tb:a', 'branchfs', results=(True,) * 9 + (False,)) + scored(w1, 'tb:b', 'branchfs', results=(True,)) +
                scored(w1, 'tb:a', 'agentsfs', 'opt', results=(True,)) + scored(w1, 'tb:a', 'deltafs-core', results=(True,)) +
                scored('w1-medium-20261026-1', 'swe:c', 'crab', results=(True,)))
        restored = dict(restored=True, status='restored_and_continued', restores=[dict(filesystem_equivalence='exact')])
        w2 = 'w2-rollback-20261101-1'
        rows += (scored(w2, 'tb:a', 'agentsfs', 'opt', results=(True, False), recovery=restored) +
                 # DeltaFS-core 0.9 after one restore against 1.0 in W1: exactly -10 points.
                 scored(w2, 'tb:a', 'deltafs-core', results=(True,) * 9 + (False,), recovery=restored) +
                 scored(w2, 'tb:a', 'crab', results=(False,), recovery=dict(status='not_triggered')))
        table = {r['method']: r for r in figures.table5(rows)}
        self.assertEqual([r['method'] for r in figures.table5(rows)], figures.MAIN)
        crab, branch, nocp = table['CRAB'], table['BranchFS'], table['NoCP']
        self.assertEqual((crab['short_rate'], crab['short_tasks'], crab['short_delta_pp'], crab['short_within_5pp']), (0.75, 2, -25.0, False))
        self.assertTrue(crab['short_ci_low'] <= crab['short_rate'] <= crab['short_ci_high'])
        center, low, high = figures.bootstrap([[1.0, 0.0], [1.0]], figures.rate)
        self.assertEqual((crab['short_rate'], crab['short_ci_low'], crab['short_ci_high']), (center, low, high))
        self.assertEqual((branch['short_delta_pp'], branch['short_within_5pp']), (-5.0, True))
        self.assertEqual((nocp['short_rate'], nocp['short_ci_low'], nocp['short_ci_high'], nocp['short_within_5pp']), (1.0, 1.0, 1.0, None))
        # CRAB's maintenance row has no NoCP row to compare with: no judgement, and the note says why.
        self.assertEqual((crab['medium_rate'], crab['medium_within_5pp']), (1.0, None))
        self.assertIn('maintenance: no scored NoCP row to compare with', crab['note'])
        self.assertIn('greenfield: no scored W1 row', crab['note'])
        opt, delta = table['RegenFS-Opt'], table['DeltaFS-core']
        self.assertEqual((opt['w2_rate'], opt['w2_rows'], opt['w1_same_rate'], opt['w2_delta_pp'], opt['w2_within_10pp']), (0.5, 2, 1.0, -50.0, False))
        self.assertEqual((delta['w2_delta_pp'], delta['w2_within_10pp']), (-10.0, True))
        self.assertEqual((crab['w2_rate'], crab['w2_not_triggered']), (None, 1))
        self.assertIn('W2: no scored restored row', crab['note'])
        self.assertEqual((nocp['w2_rate'], nocp['w2_within_10pp'], nocp['w2_not_triggered']), (None, None, None))
        self.assertIn('W2: not applicable', nocp['note'])

    def test_table5_counts_the_oracle_verdicts_of_every_w2_group_and_e3a_restore_per_method(self):
        def restored(*verdicts):
            return dict(restored=True, restores=[dict(filesystem_equivalence=v) for v in verdicts])
        rows = [row('w2-rollback-20261101-1', 'tb:a', 'agentsfs', 'opt', recovery=restored('exact_except_sidecar')),
                row('w2-rollback-20261101-1', 'tb:b', 'agentsfs', 'opt', recovery=restored('differs')),
                # An E3A chain row restores twice; a restore without an oracle is neither verdict.
                row('w4-e3a-20261028-1', 'w4:e3a-chain', 'agentsfs', 'opt', recovery=restored('exact', 'not_assessed')),
                # The ablation arms are not among the seven methods.
                row('w4-e3a-20261028-1', 'w4:w4a-git', 'agentsfs', 'persistent', recovery=restored('exact')),
                row('w1-main-20261026-1', 'tb:a', 'agentsfs', 'opt', recovery=restored('exact')),
                # Every W2 task group is checked file by file, not only the compilation tasks.
                row('w2-medium', 'swe:m', 'agentsfs', 'opt', recovery=restored('exact')),
                row('w2-control', 'swe:c', 'agentsfs', 'opt', recovery=restored('exact_except_sidecar'))]
        failed = row('w2-rollback-20261101-1', 'tb:a', 'crab', recovery=dict(status='native_restore_failed'))
        failed['acceptance'] = 'native_restore_failed'
        # A row the report only planned (another ledger's) counts nothing.
        planned = dict(evaluation_campaign_id='w4-e3a-20261028-1', identity='w4:e3a-chain', system='crab', arm=None,
                       repeat=1, attempted=False, data={})
        table = {r['method']: r for r in figures.table5(rows + [failed, planned])}
        opt = table['RegenFS-Opt']
        self.assertEqual((opt['exact'], opt['exact_except_sidecar'], opt['differs'], opt['other'], opt['restore_failed']), (2, 2, 1, 1, 0))
        self.assertIn('other verdicts: not_assessed 1', opt['note'])
        self.assertEqual((table['CRAB']['exact'], table['CRAB']['restore_failed']), (0, 1))
        self.assertEqual(table['RegenFS-Base']['exact'], 0)

    def test_table5_redo_ratio_and_rebuild_steps_come_from_the_oracle_sidecar_count_not_from_the_verdict_string(self):
        # A report keeps each restore's oracle verdict as a string; the absent
        # sidecar paths are listed only in the row's independent-recovery-oracle.json,
        # which the report carries into the restore record as a count.
        def recovery(stop, target, verdict, count=None):
            restore = dict(stop_tool_count=stop, target_tool_count=target, filesystem_equivalence=verdict,
                           point_id='seeded-owner-1-generation-%d' % (target - 1))
            if count == 'no oracle':
                restore['sidecar_absent'] = dict(status='unavailable', value=None, scope='sidecar paths',
                                                 reason='independent recovery oracle absent (no comparison for this restore)')
            elif count is not None:
                restore['sidecar_absent'] = dict(value=count, unit='paths', status='ok', reason=None, scope='sidecar paths')
            return dict(status='restored_and_continued', restored=True, stop_tool_count=stop, target_tool_count=target,
                        filesystem_equivalence=verdict, selection=dict(kind='seeded-progress', tool_count=stop), restores=[restore])

        def after(count, build=None):
            return [tool(100 + i, epoch=1, label='build' if i + 1 == build else 'unknown', command=(i + 1) * 1_000_000_000)
                    for i in range(count)]

        w2 = 'w2-rollback-20261030-1'
        cmhc, cython, sqlite = 'terminal-bench:custom-memory-heap-crash', 'terminal-bench:build-cython-ext', 'terminal-bench:sqlite-with-gcov'
        # The W2 final reports ( w2j174 row 18, w2j179 rows 1, 5,
        # 6, w2j175 row 89), written before the count: the verdict alone. Three
        # rows restored with sidecar paths absent and built again (K, j', tools after,
        # the first build); one did not build again; one had nothing absent.
        final = [row(w2, cmhc, 'agentsfs', 'base', recovery=recovery(31, 13, 'exact_except_sidecar'), tools=after(32, build=27)),
                 row(w2, cython, 'agentsfs', 'base', recovery=recovery(37, 25, 'exact_except_sidecar'), tools=after(28, build=12)),
                 row(w2, cython, 'agentsfs', 'opt', recovery=recovery(37, 25, 'exact_except_sidecar'), tools=after(66, build=41)),
                 row(w2, cmhc, 'agentsfs', 'opt', repeat=2, recovery=recovery(33, 25, 'exact_except_sidecar'), tools=after(5)),
                 row(w2, sqlite, 'agentsfs', 'base', recovery=recovery(24, 7, 'exact'), tools=after(65)),
                 # Other methods have no sidecar: no ratio without rebuild, no rebuild steps.
                 row(w2, cython, 'crab', recovery=recovery(37, 25, 'differs'), tools=after(20, build=3))]
        upper = {(r['task'], r['method'], r['repeat']): (r['rebuild_steps_upper'], r['rebuild_seconds_upper'])
                 for r in figures.fig6(final) if r['panel'] == 'rebuild'}
        # One build call and no passing test: both windows run to the row's end and hold that call only.
        self.assertEqual(upper, {(cmhc, 'RegenFS-Base', 1): (1, 27.0), (cython, 'RegenFS-Base', 1): (1, 12.0),
                                 (cython, 'RegenFS-Opt', 1): (1, 41.0), (cmhc, 'RegenFS-Opt', 2): (0, 0.0),
                                 (sqlite, 'RegenFS-Base', 1): (0, 0.0)})
        steps = {(r['task'], r['method'], r['repeat']): (r['rebuild_steps'], r['rebuild_seconds'], r['reason'])
                 for r in figures.fig6(final) if r['panel'] == 'rebuild'}
        # The rebuild time is the first build-type call's T_exec (here its index in seconds).
        self.assertEqual(steps, {(cmhc, 'RegenFS-Base', 1): (1, 27.0, None), (cython, 'RegenFS-Base', 1): (1, 12.0, None),
                                 (cython, 'RegenFS-Opt', 1): (1, 41.0, None), (cmhc, 'RegenFS-Opt', 2): (0, 0.0, None),
                                 (sqlite, 'RegenFS-Base', 1): (0, 0.0, None)})
        table = {r['method']: r for r in figures.table5(final)}
        # Every RegenFS row, and less its rebuild steps: base 32/18, 28/12, 65/17.
        base, opt, crab = table['RegenFS-Base'], table['RegenFS-Opt'], table['CRAB']
        self.assertEqual((base['redo_rows'], base['redo_ratio_median'], base['redo_ratio_without_rebuild_median']), (3, 28 / 12, 27 / 12))
        self.assertEqual(base['redo_ratio_without_rebuild_upper_median'], 27 / 12)
        self.assertAlmostEqual(opt['redo_ratio_without_rebuild_upper_median'], (65 / 12 + 5 / 8) / 2)
        self.assertIsNone(crab['redo_ratio_without_rebuild_upper_median'])
        self.assertEqual((base['after_tools_median'], base['redo_without_rebuild_missing']), (32, 0))
        self.assertEqual(opt['redo_rows'], 2)
        self.assertAlmostEqual(opt['redo_ratio_median'], (66 / 12 + 5 / 8) / 2)
        self.assertAlmostEqual(opt['redo_ratio_without_rebuild_median'], (65 / 12 + 5 / 8) / 2)
        self.assertEqual((crab['redo_rows'], crab['redo_ratio_median'], crab['redo_ratio_without_rebuild_median']), (1, 20 / 12, None))
        self.assertEqual(table['ContextFS']['redo_rows'], 0)
        self.assertIn("redo: no restored W2 row with K and j'", table['ContextFS']['note'])

        # With the count, it decides whatever the verdict; a restore without an
        # oracle, or a verdict that does not tell, has unknown steps: missing, not 0.
        counted = [row(w2, cython, 'agentsfs', 'base', recovery=recovery(37, 25, 'exact_except_sidecar', 8), tools=after(28, build=12)),
                   row(w2, cython, 'agentsfs', 'opt', recovery=recovery(37, 25, 'differs', 0), tools=after(66, build=41)),
                   row(w2, cmhc, 'agentsfs', 'base', recovery=recovery(31, 13, 'not_assessed', 'no oracle'), tools=after(32, build=27)),
                   row(w2, cmhc, 'agentsfs', 'opt', recovery=recovery(31, 12, 'differs'), tools=after(22))]
        steps = {(r['task'], r['method']): (r['rebuild_steps'], r['rebuild_seconds'], r['reason'])
                 for r in figures.fig6(counted) if r['panel'] == 'rebuild'}
        self.assertEqual(steps[(cython, 'RegenFS-Base')], (1, 12.0, None))
        self.assertEqual(steps[(cython, 'RegenFS-Opt')], (0, 0.0, None))
        self.assertEqual(steps[(cmhc, 'RegenFS-Base')], (None, None, 'independent recovery oracle absent (no comparison for this restore)'))
        self.assertEqual(steps[(cmhc, 'RegenFS-Opt')][:2], (None, None))
        self.assertIn("'differs' does not tell", steps[(cmhc, 'RegenFS-Opt')][2])
        table = {r['method']: r for r in figures.table5(counted)}
        self.assertEqual((table['RegenFS-Base']['redo_rows'], table['RegenFS-Base']['redo_without_rebuild_missing']), (2, 1))
        self.assertEqual((table['RegenFS-Opt']['redo_rows'], table['RegenFS-Opt']['redo_without_rebuild_missing']), (2, 1))

    def test_table5_leaves_a_restore_not_continued_out_of_the_redo_statistics_and_counts_it(self):
        # Plan: restored, then the budget ended the row before
        # its first tool after the restore. No redo to measure: out of the redo median,
        # counted apart; its verdict and its (failed) completion count as before.
        def recovery(status, stop, target):
            return dict(status=status, restored=True, stop_tool_count=stop, target_tool_count=target,
                        restores=[dict(stop_tool_count=stop, target_tool_count=target, filesystem_equivalence='exact')])

        def after(count):
            return [tool(100 + i, epoch=1) for i in range(count)]

        w2 = 'w2-rollback-20261030-1'
        rows = [row(w2, 'tb:a', 'deltafs-core', recovery=recovery('restored_and_continued', 20, 10), tools=after(15)),
                row(w2, 'tb:b', 'deltafs-core', recovery=recovery('restored_and_continued', 20, 12), tools=after(4)),
                row(w2, 'tb:c', 'deltafs-core', success=False, recovery=recovery('restored_not_continued', 23, 12)),
                row(w2, 'tb:a', 'crab', recovery=recovery('restored_and_continued', 20, 10), tools=after(5))]
        table = {r['method']: r for r in figures.table5(rows)}
        delta = table['DeltaFS-core']
        self.assertEqual((delta['redo_rows'], delta['after_tools_median'], delta['redo_ratio_median'], delta['redo_not_continued']),
                         (2, 9.5, 1.0, 1))
        self.assertIn('redo: 1 restored W2 row(s) not continued', delta['note'])
        # Its restore's verdict and its completion stay: three restored rows, one failed.
        self.assertEqual((delta['exact'], delta['w2_rows'], delta['w2_not_triggered']), (3, 3, 0))
        self.assertAlmostEqual(delta['w2_rate'], 2 / 3)
        self.assertEqual((table['CRAB']['redo_rows'], table['CRAB']['redo_not_continued']), (1, 0))
        self.assertNotIn('not continued', table['CRAB']['note'] or '')
        self.assertIsNone(table['NoCP']['redo_not_continued'])

    def test_fig6_splits_each_restore_into_its_parts_and_keeps_unknown_parts_missing(self):
        s = 1_000_000_000

        def timed(t, begin, end, clock='worker-1'):
            t['source_boundaries'] = dict(start=[dict(monotonic_ns=begin, clock_domain=clock)], end=[dict(monotonic_ns=end, clock_domain=clock)])
            return t

        def restored(system, arm=None, restore=None, tools=(), requests=(), absent=None, task='tb:a'):
            record = dict(stop_tool_count=10, target_tool_count=4, filesystem_equivalence='exact', **(restore or {}))
            if absent is not None:
                record['sidecar_absent'] = (dict(value=absent, unit='paths', status='ok') if absent != 'no oracle' else
                                            dict(value=None, status='unavailable', reason='independent recovery oracle absent'))
            r = row('w2-rollback-20261101-1', task, system, arm, recovery=dict(restored=True, stop_tool_count=10, target_tool_count=4,
                    restores=[record]), tools=list(tools))
            r['data']['tool_metrics']['providers'] = [dict(key=['run', 'trial', 1, epoch, 2, 'x'], duration=dict(clock_domain=clock),
                                                           started_ns=a, completed_ns=b) for epoch, clock, a, b in requests]
            return r

        parts = dict(native_restore_ns=600_000_000, resumption_ns=1_000_000_000, resumption_path='in_process')
        rows = [
            # RegenFS-Base: sidecar paths absent, the first build-type call after the restore takes 13 s; the
            # restored run spans from its first request (100 s) to its last tool's end (400 s).
            restored('agentsfs', 'base', parts, absent=8, tools=[
                timed(tool(1, command=50 * s), 10 * s, 60 * s),                            # before the restore: not counted
                timed(tool(2, epoch=1, label='mixed', command=2 * s), 110 * s, 113 * s),
                timed(tool(3, epoch=1, label='build', command=13 * s), 120 * s, 134 * s),
                timed(tool(4, epoch=1, label='build', command=40 * s), 300 * s, 400 * s)],
                requests=[(0, 'worker-1', 1 * s, 9 * s), (1, 'worker-1', 100 * s, 105 * s), (1, 'worker-1', 200 * s, 250 * s)]),
            # RegenFS-Opt: one restore without an oracle (rebuild unknown), one with nothing absent.
            restored('agentsfs', 'opt', parts, absent='no oracle', requests=[(1, 'worker-2', 0, 60 * s)]),
            restored('agentsfs', 'opt', parts, absent=0, task='tb:b', requests=[(1, 'worker-3', 0, 120 * s)]),
            # DeltaFS-core: no sidecar, so no rebuild; its relaunched restore is not pooled with the in-process one.
            restored('deltafs-core', None, dict(parts, native_restore_ns=200_000_000), requests=[(1, 'worker-4', 0, 30 * s)]),
            restored('deltafs-core', None, dict(parts, native_restore_ns=900_000_000, resumption_path='relaunch'),
                     requests=[(1, 'worker-5', 0, 30 * s)]),
            # CRAB: a record without the method's own restore; events after the restore on two clocks.
            restored('crab', None, dict(resumption_ns=1_100_000_000), requests=[(1, 'worker-6', 0, 10 * s), (1, 'worker-7', 20 * s, 30 * s)]),
            row('w2-rollback-20261101-1', 'tb:a', 'contextfs', recovery=dict(status='not_triggered'))]
        table = figures.fig6(rows)
        cost = {(r['method'], r['path'], r['segment']): (r['n'], r['missing'], r['median'], r['note']) for r in table if r['panel'] == 'cost'}
        self.assertEqual(cost[('RegenFS-Base', 'in_process', 'native_restore')], (1, 0, 0.6, None))
        self.assertEqual(cost[('RegenFS-Base', 'in_process', 'resumption')], (1, 0, 1.0, None))
        # No test passed after the restore: the window runs to the row's end and holds the mixed call
        # and both builds (2, 13 and 40 s): the longest is the lower bound, their sum the upper.
        self.assertEqual(cost[('RegenFS-Base', 'in_process', 'rebuild')], (1, 0, 40.0, None))
        self.assertEqual(cost[('RegenFS-Base', 'in_process', 'rebuild_upper')], (1, 0, 55.0, None))
        self.assertEqual(cost[('RegenFS-Base', 'in_process', 'after_restore')], (1, 0, 300.0, None))
        self.assertEqual(cost[('RegenFS-Opt', 'in_process', 'rebuild')],
                         (1, 1, 0.0, '1 of 2 restores missing: independent recovery oracle absent'))
        self.assertEqual(cost[('RegenFS-Opt', 'in_process', 'after_restore')][:3], (2, 0, 90.0))
        self.assertEqual(cost[('DeltaFS-core', 'in_process', 'native_restore')][2], 0.2)
        self.assertEqual(cost[('DeltaFS-core', 'relaunch', 'native_restore')][2], 0.9)
        self.assertEqual(cost[('DeltaFS-core', 'in_process', 'rebuild')], (1, 0, 0.0, None))
        self.assertEqual(cost[('CRAB', None, 'native_restore')], (0, 1, None, 'the restore record has no native_restore_ns'))
        self.assertEqual(cost[('CRAB', None, 'after_restore')], (0, 1, None, 'the events after the restore are on more than one clock'))
        for segment in figures.COST_SEGMENTS:
            self.assertEqual(cost[('ContextFS', None, segment)], (0, 0, None, 'no restored W2 row'))
        # The bar of a method that resumed in process is drawn from those restores only.
        drawn = {(r['method'], r['path']) for r in figures.current_restore_rows([r for r in table if r['panel'] == 'cost'])}
        self.assertNotIn(('DeltaFS-core', 'relaunch'), drawn)
        restores = [r for r in table if r['panel'] == 'restore']
        self.assertEqual(len(restores), 6)

    def test_the_rebuild_window_runs_to_the_first_passing_test_and_brackets_what_a_label_cannot_tell(self):
        # fw166a W2 1: eight sidecar paths
        # absent after the restore; the rebuild ran in a compound command of 34.4 s. A compound
        # call reads 'mixed' whether or not it tests, so the window's end is bracketed: at the
        # earliest the first successful test or mixed call, at the latest the first successful test.
        s = 1_000_000_000
        def call(label, ok, seconds, name='bash'):
            t = tool(0, epoch=1, label=label, command=int(seconds * s) if seconds is not None else None, name=name)
            t['success'] = ok
            return t
        def restored(calls, absent=8):
            restore = dict(stop_tool_count=38, target_tool_count=25, filesystem_equivalence='exact_except_sidecar',
                           sidecar_absent=dict(value=absent, unit='paths', status='ok'))
            r = row('w2-rollback-20261030-1', 'tb:a', 'agentsfs', 'base', recovery=dict(restored=True, stop_tool_count=38,
                    target_tool_count=25, restores=[restore]), tools=[])
            for i, t in enumerate(calls):
                t['source_boundaries']['start'][0]['monotonic_ns'] = 100 + i
            r['data']['tool_metrics']['tools'] = calls
            return r
        calls = [call('mixed', False, 0.79), call('unknown', True, 0.01), call('mixed', True, 0.87), call('edit', True, None, 'edit'),
                 call('mixed', True, 34.39), call('mixed', True, 3.07), call('test', True, 5.0), call('mixed', True, 49.38)]
        window = figures.rebuild_window(restored(calls))
        self.assertEqual((window['lower'], window['lower_steps']), (0.87, 2))           # the earliest window: up to the first ok mixed
        self.assertAlmostEqual(window['upper'], 0.79 + 0.87 + 34.39 + 3.07)            # the latest: up to the passing test
        self.assertEqual((window['upper_steps'], window['window']), (4, 'to the first passing test call'))
        self.assertTrue(window['lower'] <= 34.39 <= window['upper'])
        # Without a passing test the window runs to the row's end, the later build included.
        window = figures.rebuild_window(restored(calls[:6] + calls[7:]))
        self.assertAlmostEqual(window['upper'], 0.79 + 0.87 + 34.39 + 3.07 + 49.38)
        self.assertEqual((window['upper_steps'], window['window']), (5, 'to the end of the row (no test call passed)'))
        # No sidecar path absent: nothing to rebuild; a call without its duration: missing, not 0.
        self.assertEqual(figures.rebuild_window(restored(calls, absent=0))['upper'], 0.0)
        broken = figures.rebuild_window(restored([call('mixed', True, None)] + calls))
        self.assertEqual((broken['lower'], broken['upper'], broken['reason']),
                         (None, None, 'a build or mixed call in the window has no command duration'))
        # Eight task tools after the restore, thirteen rolled back (K 38, j' 25); two and four rebuild steps.
        self.assertEqual(figures.redo(restored(calls)), (8, 13, 2, 4, None))

    def test_fig6_rollback_panel_gives_each_method_the_distribution_of_what_its_restores_crossed(self):
        def span(calls, asked, discarded):
            ok = lambda value: dict(value=value, unit='count', status='ok') if value is not None else \
                dict(value=None, status='unavailable', reason="j' is not a request boundary of the stop epoch")
            return dict(rollback_tool_calls=ok(calls), rollback_model_requests=ok(asked), rollback_discarded_checkpoints=ok(discarded))
        w2 = [row('w2-rollback-20261101-1', 'tb:a', 'crab', recovery=dict(restored=True, restores=[span(3, 3, 3)])),
              row('w2-rollback-20261101-1', 'tb:b', 'crab', recovery=dict(restored=True, restores=[span(5, None, 4)])),
              row('w2-rollback-20261101-1', 'tb:a', 'contextfs', recovery=dict(restored=True, restores=[span(3, 3, 6)])),
              row('w2-rollback-20261101-1', 'tb:c', 'contextfs', recovery=dict(status='not_triggered'))]
        table = {(r['method'], r['field']): (r['rows'], r['missing'], r['median']) for r in figures.fig6(w2) if r['panel'] == 'rollback'}
        self.assertEqual(table, {('CRAB', 'rollback_tool_calls'): (2, 0, 4.0), ('CRAB', 'rollback_model_requests'): (1, 1, 3),
                                 ('CRAB', 'rollback_discarded_checkpoints'): (2, 0, 3.5),
                                 ('ContextFS', 'rollback_tool_calls'): (1, 0, 3), ('ContextFS', 'rollback_model_requests'): (1, 0, 3),
                                 ('ContextFS', 'rollback_discarded_checkpoints'): (1, 0, 6)})

    def test_the_timing_block_takes_pocos_first_window_as_project_poco(self):
        #  Poco's first window joins the W4a timing block (w4-timing-poco-...): Fig 2 draws it as the last row,
        # Table 4a gives it a column; the other Poco windows and the route-policy replays are no timing project.
        # The catalog's former block w4a-poco ran as the batch w4-timing-poco (no date); since Poco is a task of
        # the w4a-build block and runs in its batch w4a-build: the same project, the same family, whichever batch a run holds.
        from unittest import mock
        first_fig2 = None
        for poco in ('w4-timing-poco-20261115-1', 'w4-timing-poco', 'w4-timing', 'w4a-build'):
            with self.subTest(batch=poco):
                def timed(identity, system, arm=None, campaign=poco):
                    return dict(row(campaign, identity, system, arm, tools=[tool(i, wait=10, visible=1_000_000_000) for i in range(6)], extra=50_000_000),
                                acceptance='script_completed', attempted=True)
                rows = [timed('w4:w4d-poco-w1', 'nocp'), timed('w4:w4d-poco-w1', 'agentsfs', 'opt'), timed('w4:w4d-poco-w1', 'agentsfs', 'persistent'),
                        timed('w4:w4a-git', 'agentsfs', 'opt', campaign='w4-timing-20261028-1'),
                        timed('w4:w4d-poco-w2', 'agentsfs', 'opt'), timed('w4:w4d-poco-w1', 'agentsfs', 'opt', campaign='w4p1-m2-r128-20261114-1')]
                self.assertEqual([figures.timing_project(r) for r in rows], ['poco', 'poco', 'poco', 'git', None, 'poco'])
                with mock.patch.object(figures, 'w4_meta', return_value=dict(provenance=dict(tools_after_step=[3, 6]))):
                    data = figures.tables(rows, [])
                    # Every batch gives Fig 2 the same rows, so drawing them once covers all four.
                    first_fig2 = data['fig2'] if first_fig2 is None else first_fig2
                    self.assertEqual(data['fig2'], first_fig2)
                    if poco == 'w4a-build':
                        axes = self.drawn_figures(data)['fig2.pdf'].axes
                        self.assertEqual([axis.get_ylabel() for axis in axes[0::2]], ['git', 'Poco'])
                steps = {(r['project'], r['method']) for r in data['fig2'] if r.get('step')}
                self.assertEqual(steps, {('poco', 'NoCP'), ('poco', 'RegenFS-Opt'), ('poco', figures.PERSISTENT), ('git', 'RegenFS-Opt')})
                self.assertIn('poco', {r['project'] for r in figures.table4a(rows)})

    def test_w1_long_space_lists_each_standing_long_run_with_its_calls_and_growth(self):
        # tables/w1_long_space.csv (results-final-3): the W1-long runs that stand after select_reruns, in the input's order;
        # an infrastructure error and the other groups stay out.
        def run(campaign, identity, system, calls, extra, **fields):
            return dict(row(campaign, identity, system, tools=[tool(i, name='edit') for i in range(calls)], extra=extra), attempted=True, **fields)
        rows = [run('w1-long', 'frontier-swe:lua', 'crab', 4, 2_000_000_000), run('w1-long', 'swe-marathon:zstd', 'nocp', 0, None),
                run('w1-long', 'frontier-swe:lua', 'branchfs', 5, 1, acceptance='infrastructure_error'),
                run('w1-main', 'terminal-bench:a', 'crab', 3, 9)]
        self.assertEqual(figures.w1_long_space(rows), [
            dict(method='CRAB', task='frontier-swe:lua', calls=4, total_gb=2.0, per_call_mb=500.0),
            dict(method='NoCP', task='swe-marathon:zstd', calls=0, total_gb=None, per_call_mb=None)])

    def test_table4a_finds_every_w4a_project_and_gives_each_cell_its_change_from_the_row_above(self):
        timing, e3a = 'w4-timing-20261103-1', 'w4-e3a-20261103-1'

        def timed(project, system, arm=None, repeat=1, extra=None):
            return row(timing, 'w4:w4a-' + project, system, arm, repeat=repeat, tools=[tool(1, wait=10, visible=5)], extra=extra)

        def rolled(project, arm, native, rebuild):
            restore = dict(stop_tool_count=10, target_tool_count=5, native_restore_ns=native, restore_ns=native + 1_000_000_000)
            return row(e3a, 'w4:w4a-' + project, 'agentsfs', arm, recovery=dict(restored=True, restores=[restore]),
                       tools=[tool(1), tool(2, epoch=1, label='edit'), tool(3, epoch=1, label='build', command=rebuild)])
        rows = [timed('fzf', 'nocp', extra=100_000_000), timed('fzf', 'agentsfs', 'persistent', extra=200_000_000),
                timed('fzf', 'agentsfs', 'base', extra=150_000_000)]
        rows += [timed('fzf', 'agentsfs', 'opt', repeat=r, extra=e) for r, e in ((1, 100_000_000), (2, 300_000_000), (3, 200_000_000))]
        rows += [rolled('fzf', 'persistent', 400_000_000, 0), rolled('fzf', 'base', 500_000_000, 2_000_000_000),
                 rolled('fzf', 'opt', 450_000_000, 3_000_000_000)]
        # A project the report only planned (another ledger's row) is found, and all of it is missing;
        # a W4b row is not a W4a project.
        rows += [dict(evaluation_campaign_id=timing, identity='w4:w4a-fmt', system='agentsfs', arm='opt', repeat=1, attempted=False, data={}),
                 row(timing, 'w4:w4b-paths', 'agentsfs', 'opt', tools=[tool(1, wait=10, visible=5)], extra=1)]
        table = figures.table4a(rows)
        self.assertEqual(sorted({r['project'] for r in table}), ['fmt', 'fzf'])
        cell = {(r['project'], r['method'], r['metric']): r for r in table}
        self.assertEqual([r['method'] for r in table if r['project'] == 'fzf' and r['metric'] == 'extra_mb'], figures.ARMS)
        self.assertEqual([r['metric'] for r in table if r['project'] == 'fzf' and r['method'] == 'NoCP'], [m for m, _ in figures.TABLE4A])
        extra = {m: (cell[('fzf', m, 'extra_mb')]['value'], cell[('fzf', m, 'extra_mb')]['change_pct']) for m in figures.ARMS}
        self.assertEqual(extra['NoCP'], (100.0, None))
        self.assertEqual(extra['RegenFS persistent'], (200.0, 100.0))
        self.assertEqual(extra['RegenFS observe'], (None, None))
        self.assertEqual(cell[('fzf', 'RegenFS observe', 'extra_mb')]['note'], 'no W4a timing row of this configuration')
        # No change across a missing row: each step adds one factor.
        self.assertEqual(extra['RegenFS-Base'], (150.0, None))
        self.assertEqual(cell[('fzf', 'RegenFS-Base', 'extra_mb')]['note'], 'no change: the row above (RegenFS observe) has no value')
        # The median over the three repeats, then its change from base.
        self.assertEqual(cell[('fzf', 'RegenFS-Opt', 'extra_mb')]['rows'], 3)
        self.assertEqual(extra['RegenFS-Opt'][0], 200.0)
        self.assertAlmostEqual(extra['RegenFS-Opt'][1], 100 / 3)
        self.assertEqual(cell[('fzf', 'NoCP', 'restore_native_ms')]['note'], 'not applicable: NoCP takes no checkpoint; reference row')
        self.assertEqual((cell[('fzf', 'RegenFS-Base', 'restore_native_ms')]['value'], cell[('fzf', 'RegenFS-Base', 'restore_native_ms')]['change_pct']),
                         (500.0, None))
        self.assertIn('the row above (RegenFS observe) has no value', cell[('fzf', 'RegenFS-Base', 'restore_native_ms')]['note'])
        self.assertEqual((cell[('fzf', 'RegenFS-Opt', 'restore_native_ms')]['value'], cell[('fzf', 'RegenFS-Opt', 'restore_native_ms')]['change_pct']),
                         (450.0, -10.0))
        self.assertEqual(cell[('fzf', 'RegenFS-Opt', 'restore_ms')]['value'], 1450.0)
        self.assertEqual(cell[('fzf', 'RegenFS persistent', 'rebuild_seconds')]['value'], 0.0)
        self.assertEqual(cell[('fzf', 'RegenFS-Opt', 'rebuild_seconds')]['change_pct'], 50.0)
        self.assertEqual(cell[('fzf', 'RegenFS persistent', 'restore_native_ms')]['note'],
                         'one restore: a single observation, not a median of repeats; no change: the row above (NoCP) has no value')
        self.assertEqual(cell[('fzf', 'RegenFS persistent', 'wait_median_ms')]['value'], 0.00001)
        self.assertEqual(cell[('fmt', 'RegenFS-Opt', 'wait_median_ms')]['note'], 'no W4a timing row of this configuration')
        self.assertEqual(cell[('fmt', 'RegenFS-Opt', 'rebuild_seconds')]['note'], 'no scripted rollback row (step 10 to step 5) of this configuration')
        self.assertTrue(all(r['value'] is None for r in table if r['project'] == 'fmt'))

    def test_table4a_compares_the_framework_boundary_across_paths_and_not_the_handshake(self):
        timing = 'w4-timing-20261103-1'

        def call(wait, ns, kind='harness_cgroup', reason=None, shake=None, name='bash'):
            t = tool(wait, wait=wait, visible=wait, shake=shake, name=name)
            mark = {'value_ns': ns, 'kind': kind, 'reason': reason}
            t['call_blocking']['framework_deductible'] = mark if ns is not None else dict(mark, status='unavailable')
            return t
        rows = [row(timing, 'w4:w4a-git', 'nocp', tools=[call(100, 40_000_000, shake=30_000_000), call(100, 60_000_000, shake=30_000_000)]),
                row(timing, 'w4:w4a-git', 'agentsfs', 'persistent', tools=[call(100, 50_000_000, 'persistent_cgroup', shake=1000), call(100, 0, 'no_process_boundary', name='read')]),
                row(timing, 'w4:w4a-git', 'agentsfs', 'base', tools=[call(100, 60_000_000, 'agentsfs_native_path', shake=4_000_000),
                                                                      call(100, None, 'agentsfs_native_path', 'boundary_clock_not_paired', shake=4_000_000)]),
                row(timing, 'w4:w4a-git', 'agentsfs', 'opt', tools=[tool(1, wait=100, visible=100, shake=8_000_000)])]
        cell = {(r['method'], r['metric']): r for r in figures.table4a(rows)}
        boundary = {m: cell[(m, 'framework_boundary_ms')]['value'] for m in ('NoCP', 'RegenFS persistent', 'RegenFS-Base', 'RegenFS-Opt')}
        # Means over the bash calls with a value: a read's explicit 0 does not move them, so
        # a change is the boundary's and not the mix of tools.
        self.assertEqual(boundary, {'NoCP': 50.0, 'RegenFS persistent': 50.0, 'RegenFS-Base': 60.0, 'RegenFS-Opt': None})
        self.assertEqual(cell[('RegenFS persistent', 'framework_boundary_ms')]['change_pct'], 0.0)
        self.assertIn('bash calls', cell[('NoCP', 'framework_boundary_ms')]['note'])
        # A call without a value is counted with its reason, and a row from before D16 says so.
        missing = cell[('RegenFS-Base', 'framework_missing_calls')]
        self.assertEqual((missing['value'], missing['note'], missing['change_pct']), (1, 'boundary_clock_not_paired:1', None))
        self.assertEqual(cell[('NoCP', 'framework_missing_calls')]['value'], 0)
        self.assertIn('predates D16', cell[('RegenFS-Opt', 'framework_boundary_ms')]['note'])
        # The handshake stays each path's record: no change from NoCP's to RegenFS's, and it says which.
        first = cell[('RegenFS persistent', 'handshake_ms')]
        self.assertIsNone(first['change_pct'])
        self.assertIn('another path', first['note'])
        self.assertIn('scope_setup_ns', first['note'])
        self.assertIn('ready - started', cell[('NoCP', 'handshake_ms')]['note'])
        self.assertAlmostEqual(cell[('RegenFS-Opt', 'handshake_ms')]['value'], 8.0)

    def test_table5_rebuild_gives_every_method_its_first_build_after_a_w4a_rollback_and_how_the_row_ended(self):
        def rollback(identity, system, arm=None, verdict='exact', build=None, success=True, campaign='w4-e3a-20261103-1'):
            restore = dict(stop_tool_count=10, target_tool_count=5, filesystem_equivalence=verdict)
            calls = [tool(1)] + ([tool(2, epoch=1, label='build', command=build)] if build is not None else [tool(2, epoch=1, label='test', command=5)])
            return row(campaign, identity, system, arm, success=success, recovery=dict(restored=True, restores=[restore]), tools=calls)
        git, zstd = 'w4:w4a-git', 'w4:w4a-zstd'
        rows = [rollback(git, 'crab', build=350_000_000),
                rollback(git, 'agentsfs', 'base', 'exact_except_sidecar', build=15_300_000_000),
                rollback(git, 'agentsfs', 'observe', build=340_000_000),
                rollback(git, 'deltafs-core'),                                    # no build call after the restore
                rollback(zstd, 'crab', verdict='differs', build=920_000_000, success=True, campaign='w4-e3a-fz-20261103-1'),
                rollback('w4:e3a-chain', 'crab', build=1),                         # not a W4a project
                row('w2-rollback-20261030-1', git, 'crab', recovery=dict(restored=True, restores=[dict(filesystem_equivalence='exact')]))]
        cell = {(r['project'], r['method']): r for r in figures.tables(rows, [])['table5_rebuild']}
        self.assertEqual(sorted({p for p, _ in cell}), ['git', 'zstd'])
        self.assertEqual([m for p, m in cell if p == 'git'], list(figures.REBUILD_METHODS))
        base = cell[('git', 'RegenFS-Base')]
        self.assertEqual((base['rows'], base['first_build_s'], base['first_build_n'], base['passed'], base['exact_except_sidecar']), (1, 15.3, 1, 1, 1))
        self.assertIn('single observation', base['note'])
        self.assertEqual((cell[('git', 'CRAB')]['first_build_s'], cell[('git', 'RegenFS observe')]['first_build_s']), (0.35, 0.34))
        delta = cell[('git', 'DeltaFS-core')]
        self.assertEqual((delta['rows'], delta['first_build_s'], delta['first_build_n']), (1, None, 0))
        self.assertIn('no build-type call', delta['note'])
        self.assertEqual((cell[('git', 'BranchFS')]['rows'], cell[('git', 'BranchFS')]['note']), (0, 'no scripted rollback row'))
        crab = cell[('zstd', 'CRAB')]    # a mismatch still counted, and its tests passed
        self.assertEqual((crab['differs'], crab['passed'], crab['first_build_s']), (1, 1, 0.92))
        # Poco's first window joins by its rollback task as the project poco; its timing task is no rollback row.
        rows += [rollback(figures.ROLLBACK_POCO, 'agentsfs', 'base', 'exact_except_sidecar', build=600_000_000_000, campaign='rollback-build'),
                 rollback(figures.TIMING_POCO, 'crab', build=1, campaign='w4a-build')]
        cell = {(r['project'], r['method']): r for r in figures.tables(rows, [])['table5_rebuild']}
        self.assertEqual(sorted({p for p, _ in cell}), ['git', 'poco', 'zstd'])
        self.assertEqual((cell[('poco', 'RegenFS-Base')]['first_build_s'], cell[('poco', 'CRAB')]['rows']), (600.0, 0))

    def test_table5_recovery_counts_the_agentsfs_rollbacks_that_left_sidecar_outputs_out_and_how_they_ended(self):
        w2 = 'w2-rollback-20261030-1'

        def back(identity, system, arm=None, verdict='exact', success=True):
            recovery = dict(restored=True, status='restored_and_continued', stop_tool_count=10, target_tool_count=6,
                            restores=[dict(filesystem_equivalence=verdict)])
            return row(w2, identity, system, arm, success=success, recovery=recovery)
        rows = [back('tb:a', 'agentsfs', 'base', 'exact_except_sidecar', True), back('tb:b', 'agentsfs', 'base', 'exact_except_sidecar', False),
                back('tb:c', 'agentsfs', 'base', 'exact_except_sidecar', None), back('tb:d', 'agentsfs', 'base', 'exact', True),
                back('tb:e', 'agentsfs', 'base', 'differs', True), back('tb:a', 'crab', 'exact', True)]
        table = {r['method']: r for r in figures.tables(rows, [])['table5_recovery']}
        base = table['RegenFS-Base']
        self.assertEqual((base['sidecar_dropped_rows'], base['sidecar_dropped_success'], base['sidecar_dropped_failed'],
                          base['sidecar_dropped_unknown'], base['sidecar_untold']), (3, 1, 1, 1, 1))
        # A method without a sidecar: not applicable, not zero.
        self.assertIsNone(table['CRAB']['sidecar_dropped_rows'])

    def test_table4a_splits_the_wait_into_the_save_wait_the_handshake_and_the_request_hold(self):
        ms = 1_000_000
        timing = 'w4-timing-20261103-1'

        def timed(arm, calls, gates=(), saves=()):
            r = row(timing, 'w4:w4a-git', 'agentsfs' if arm else 'nocp', arm,
                    tools=[tool(i, wait=w * ms, hold=h * ms, shake=s * ms if s else None, visible=1) for i, (w, h, s) in enumerate(calls)])
            r['data']['tool_metrics'].update(gates=[dict(kind=kind, duration=metric(d * ms) if d is not None else {'status': 'unavailable'},
                                                         blocking=metric(b * ms) if b is not None else {'status': 'unavailable'})
                                                    for kind, d, b in gates],
                                             saves=[dict(duration=metric(d * ms)) for d in saves])
            return r
        rows = [timed(None, [(30, 10, 8), (20, 12, None)]),
                # base: the model gate opens after the save (its call's duration; no condition wait is recorded).
                timed('base', [(600, 590, None), (50, 10, 20)], gates=[('agentsfs.inference.gate.open', 2, None),
                      ('agentsfs.inference.gate.open', 580, None), ('before_tool_wait_finished', 1, 0),
                      ('before_tool_wait_finished', 1, 0)], saves=(400, 900)),
                # opt: the next tool waits for the save (the condition wait); the overlap admissions are not a wait.
                timed('opt', [(40, 10, None), (60, 12, 18)], gates=[('agentsfs.inference.overlap.admitted', 0, None),
                      ('before_tool_wait_finished', 31, 30), ('before_tool_wait_finished', 52, 50)], saves=(600, 700)),
                # observe: a gate record without its value leaves the save wait unknown.
                timed('observe', [(40, 10, None)], gates=[('before_tool_wait_finished', 5, None)])]
        cell = {(r['method'], r['metric']): r for r in figures.table4a(rows)}
        def values(m):
            return tuple(cell[(m, name)]['value'] for name in ('wait_median_ms', 'wait_p95_ms', 'checkpoint_blocking_ms', 'handshake_ms',
                                                               'gate_hold_ms', 'background_median_ms', 'save_max_ms'))
        self.assertEqual(values('RegenFS-Base'), (325.0, 572.5, 291.0, 10.0, 300.0, 650.0, 900.0))
        self.assertEqual(values('RegenFS-Opt'), (50.0, 59.0, 40.0, 9.0, 11.0, 650.0, 700.0))
        self.assertEqual(values('NoCP'), (25.0, 29.5, None, 4.0, 11.0, None, None))
        self.assertEqual(cell[('NoCP', 'checkpoint_blocking_ms')]['note'], 'not applicable: NoCP takes no checkpoint; reference row')
        self.assertEqual(cell[('RegenFS observe', 'checkpoint_blocking_ms')]['note'],
                         'a gate record without its value: before_tool_wait_finished')
        self.assertEqual(cell[('RegenFS observe', 'background_median_ms')]['note'], 'no native save record')
        self.assertAlmostEqual(cell[('RegenFS-Opt', 'checkpoint_blocking_ms')]['change_pct'], (40 - 291) / 291 * 100)

    def fig5_axes(self, w4b, rows=()):
        try:
            import matplotlib
            matplotlib.use('Agg')
            from matplotlib.figure import Figure
        except ImportError:
            self.skipTest('matplotlib is not installed')
        from unittest import mock
        import tempfile
        import warnings
        drawn = {}
        data = figures.tables(list(rows), w4b)
        with tempfile.TemporaryDirectory() as out, warnings.catch_warnings(), \
                mock.patch.object(Figure, 'savefig', autospec=True, side_effect=lambda figure, path, **_: drawn.setdefault(Path(path).name, figure)):
            warnings.simplefilter('ignore')
            main_figures.plot(Path(out), data)
        return drawn['fig5.pdf'].axes

    def test_fig5_plot_takes_block_sizes_and_projects_from_the_data(self):
        #  W4b2's sizes crashed plot (TypeError: '<' not supported between
        # int and str): only 4k, 64k and 1M were mapped to numbers, git and rg were fixed.
        def fio(item, bw, system='nocp', arm=None, **more):
            return dict(item=item, system=system, arm=arm, rows=3, median_seconds=1.0, median_bw_bytes=bw, ratio_to_nocp=1.0, ratio_ci95_low=1.0, ratio_ci95_high=1.0, **more)
        w4b = [fio('fio-write-1M', 3_000_000_000, bw_row_min=2_000_000_000, bw_row_max=4_000_000_000, median_synced_bw_bytes=150_000_000),
               fio('fio-write-128k', 1_000_000_000), fio('fio-randread-1M', 7_000_000_000),
               dict(fio('fmt-full', None), ratio_to_nocp=1.2, ratio_ci95_low=1.1, ratio_ci95_high=1.4), dict(fio('zstd-full', None), ratio_to_nocp=0.9)]
        axes = self.fig5_axes(w4b)
        write, synced, randread = axes[0], axes[1], axes[2]
        (line,) = [l for l in write.get_lines() if l.get_label() == 'NoCP']
        self.assertEqual((list(line.get_xdata()), list(line.get_ydata())), ([131072, 1048576], [1000.0, 3000.0]))
        self.assertEqual([t.get_text() for t in write.get_xticklabels()], ['128k', '1M'])
        self.assertEqual([list(l.get_ydata()) for l in write.get_lines() if l.get_label() == '_spread'], [[2000.0, 4000.0]])
        self.assertEqual(list(next(l for l in synced.get_lines() if l.get_label() == 'NoCP').get_ydata()), [150.0])
        self.assertEqual(list(next(l for l in randread.get_lines() if l.get_label() == 'NoCP').get_ydata()), [7000.0])
        build = axes[4]
        self.assertEqual([t.get_text() for t in build.get_xticklabels()], ['fmt', 'zstd'])
        self.assertEqual(build.get_yscale(), 'log')
        self.assertIn([1.1, 1.4], [list(l.get_ydata()) for l in build.get_lines() if l.get_label() == '_spread'])
        self.assertNotIn('rows per point', write.get_title())
        self.assertEqual(len([l for l in write.get_lines() if l.get_label() == 'NoCP']), 1)

    def test_fig4e_breaks_its_axis_when_a_few_ratios_lie_far_above_the_rest(self):
        # (user): the FUSE methods' serial builds (4-9x) pressed the others onto NoCP's line. When a ratio passes 2
        # the axis breaks at 1.5: the ratios up to 1.5 below, the far ones above; the units sit on the y axes.
        def build(item, system, ratio, arm=None):
            return dict(item=item, system=system, arm=arm, rows=3, median_seconds=1.0, median_bw_bytes=None,
                        ratio_to_nocp=ratio, ratio_ci95_low=ratio * 0.98, ratio_ci95_high=ratio * 1.02)
        w4b = [build('git-full', 'nocp', 1.0), build('git-full', 'deltafs-core', 1.01), build('git-full', 'agentsfs', 1.17, 'opt'),
               build('git-full', 'branchfs', 4.32), build('git-full', 'contextfs', 8.72), build('rg-full', 'crab', 1.32),
               build('rg-full', 'branchfs', 2.07)]
        axes = self.fig5_axes(w4b)
        far, near = axes[4], axes[5]
        self.assertEqual(far.get_title(), '(e) full build and tests')
        self.assertIn('ratio to NoCP', [t.get_text() for t in far.texts])
        self.assertLess(near.get_ylim()[1], 2.07)
        self.assertLess(far.get_ylim()[0], 2.07)
        self.assertGreater(near.get_ylim()[1], 1.32)
        self.assertIn('MB/s', [t.get_text() for t in axes[0].texts])

    def test_fig4e_marks_tests_that_timed_out_at_the_top_instead_of_a_value(self):
        # (user): ContextFS's Poco tests ran past ctest's 1500 s. From half of the passes timed out on the item
        # has no value: an open mark at the top of the upper part, its status written up beside it; below half, the point
        # with its count and no interval. Table 4b writes the status in the cell. A pass where a test failed is timed as
        # usual and only Table 4b's note names the failed case. (user): Poco's points are drawn without an
        # interval, which fig5.csv and Table 4b keep.
        def build(item, system, ratio, arm=None, **more):
            return dict(item=item, system=system, arm=arm, rows=3, median_seconds=1.0, median_bw_bytes=None,
                        ratio_to_nocp=ratio, ratio_ci95_low=ratio and ratio * 0.98, ratio_ci95_high=ratio and ratio * 1.02, **more)
        w4b = [build('poco-full', 'nocp', 1.0), build('poco-full', 'deltafs-core', 1.05), build('git-full', 'branchfs', 4.3),
               dict(build('poco-full', 'contextfs', None, status='timeout', passes=9, timed_out_passes=9, failed_passes=0),
                    median_seconds=None, ratio_ci95_low=None, ratio_ci95_high=None),
               dict(build('poco-full', 'branchfs', 3.1, passes=9, timed_out_passes=2, failed_passes=0), ratio_ci95_low=None, ratio_ci95_high=None),
               dict(build('poco-full', 'agentsfs', None, 'opt', status='timeout', passes=3, timed_out_passes=3, failed_passes=0),
                    median_seconds=None, ratio_ci95_low=None, ratio_ci95_high=None),
               build('poco-full', 'crab', 1.2, passes=9, timed_out_passes=0, failed_passes=2, failed_tests='FileChannelTest.testFlushing'),
               # Table 4b's configurations: RegenFS's.
               dict(build('poco-full', 'agentsfs', 1.3, 'base', passes=3, timed_out_passes=1, failed_passes=0), ratio_ci95_low=None, ratio_ci95_high=None),
               build('poco-full', 'agentsfs', 1.2, 'observe', passes=3, timed_out_passes=0, failed_passes=2, failed_tests='FileChannelTest.testFlushing')]
        points = {r['method']: r for r in figures.fig5(w4b) if r['panel'] == 'build' and r['x'] == 'poco'}
        self.assertEqual((points['ContextFS']['value'], points['ContextFS']['status'], points['ContextFS']['timed_out_passes']), (None, 'timeout', 9))
        self.assertNotIn('status', points['DeltaFS-core'])
        self.assertNotIn('ContextFS', {r['method'] for r in figures.fig5(w4b) if r['panel'] == 'missing' and r['x'] == 'poco-full'})
        axes = self.fig5_axes(w4b)
        far, near = axes[4], axes[5]
        marks = [l for l in far.get_lines() if l.get_label() == '_stopped']
        self.assertEqual(len(marks), 2)
        self.assertEqual({(l.get_ydata()[0], l.get_markerfacecolor()) for l in marks}, {(0.8, 'white')})
        self.assertEqual(sorted(t.get_text() for t in far.texts if t.get_label() == '_stopped'), ['2/9 timeout', 'timeout', 'timeout'])
        spreads = [list(l.get_ydata()) for l in far.get_lines() + near.get_lines() if l.get_label() == '_spread']
        self.assertEqual(spreads, [[4.3 * 0.98, 4.3 * 1.02]])
        self.assertEqual(points['CRAB']['ci_low'], 1.2 * 0.98)
        cells = {r['method']: r for r in figures.table4b(w4b) if r['item'] == 'poco-full'}
        self.assertEqual((cells['RegenFS-Opt']['value'], cells['RegenFS-Opt']['status']), (None, 'timeout'))
        self.assertEqual(cells['RegenFS-Opt']['note'], 'tests timed out in 3 of 3 passes; no value')
        self.assertEqual((cells['RegenFS-Base']['ci_low'], cells['RegenFS-Base']['note']), (None, 'tests timed out in 1 of 3 passes; no interval'))
        self.assertEqual((cells['RegenFS observe']['value'], cells['RegenFS observe']['ci_low'], cells['RegenFS observe']['note']),
                         (1.2, 1.2 * 0.98, 'tests failed in 2 of 3 passes (FileChannelTest.testFlushing), timed as usual'))
        # Fig 4(e)'s points carry the same counts in its CSV, for its caption.
        self.assertEqual((points['CRAB']['failed_passes'], points['CRAB']['failed_tests']), (2, 'FileChannelTest.testFlushing'))

    def test_fig4_draws_agentsfs_opt_only_and_writes_contextfs_range_a_decade_below_the_rest(self):
        # (user): as the plan's chart table says, Fig 4 keeps Opt for RegenFS; Persistent, Observe and Base
        # go to Table 4b. Where ContextFS lies over a decade below every other method at each block size, its range is
        # written at the panel's foot instead of stretching the log axis.
        def fio(item, system, arm, bw, synced=None):
            return dict(item=item, system=system, arm=arm, rows=3, median_seconds=1.0, median_bw_bytes=bw, median_synced_bw_bytes=synced,
                        ratio_to_nocp=1.0, ratio_ci95_low=1.0, ratio_ci95_high=1.0)
        w4b = [fio('fio-write-64k', 'nocp', None, 3_000_000_000, 150_000_000), fio('fio-write-1M', 'nocp', None, 3_500_000_000, 150_000_000),
               fio('fio-write-64k', 'agentsfs', 'persistent', 3_000_000_000), fio('fio-write-64k', 'agentsfs', 'base', 3_000_000_000),
               fio('fio-write-64k', 'agentsfs', 'opt', 2_900_000_000, 140_000_000), fio('fio-write-1M', 'agentsfs', 'opt', 3_400_000_000, 140_000_000),
               fio('fio-write-64k', 'contextfs', None, 1_300_000, 20_000_000), fio('fio-write-1M', 'contextfs', None, 10_000_000, 9_000_000),
               fio('fio-randread-64k', 'nocp', None, 10_000_000_000), fio('fio-randread-64k', 'contextfs', None, 2_000_000_000)]
        write, synced, randread = self.fig5_axes(w4b)[:3]
        labels = {l.get_label() for l in write.get_lines()}
        self.assertIn('RegenFS', labels)    # Opt, RegenFS's only configuration here, named plain RegenFS
        self.assertTrue(labels.isdisjoint({'RegenFS-Opt', 'RegenFS persistent', 'RegenFS observe', 'RegenFS-Base', 'ContextFS'}))
        (agentsfs,) = [l for l in write.get_lines() if l.get_label() == 'RegenFS']
        self.assertEqual(list(agentsfs.get_ydata()), [2900.0, 3400.0])
        self.assertIn('ContextFS:\n1.3–10 MB/s ↓', [t.get_text() for t in write.texts])
        # With sync, ContextFS's 20 MB/s at 64k is not a decade under 140 MB/s: drawn as usual. Random read is always drawn.
        self.assertIn('ContextFS', {l.get_label() for l in synced.get_lines()})
        self.assertFalse([t for t in synced.texts if t.get_text().startswith('ContextFS')])
        self.assertIn('ContextFS', {l.get_label() for l in randread.get_lines()})

    def test_fig5_and_table4b_take_the_b2_cohort_whatever_the_order_of_the_reports(self):
        # The frozen W4b has the same item names: whichever report came last replaced the other's.
        import json
        import tempfile
        def report(campaign, bw, ratio):
            return dict(trials=[dict(evaluation_campaign_id=campaign, identity='w4:x', system='nocp')],
                        w4=dict(w4b=[dict(item='fio-write-1M', system='nocp', arm=None, rows=3, median_bw_bytes=bw, median_seconds=1.0),
                                     dict(item='git-full', system='agentsfs', arm='base', rows=3, median_seconds=1.0, ratio_to_nocp=ratio, ratio_ci95_low=ratio, ratio_ci95_high=ratio)]))
        with tempfile.TemporaryDirectory() as temporary:
            old, new = Path(temporary) / 'old.json', Path(temporary) / 'new.json'
            old.write_text(json.dumps(report('w4-timing-20261028-1', 100, 9.0)))
            new.write_text(json.dumps(report('w4-timing-b2-20261105-1', 200, 1.5)))
            for order in ([old, new], [new, old]):
                _, w4b = figures.load(order)
                self.assertEqual([r['value'] for r in figures.fig5(w4b) if r['panel'] == 'fio'], [200])
                self.assertEqual([r['value'] for r in figures.table4b(w4b) if r['item'] == 'git-full' and r['method'] == 'RegenFS-Base'], [1.5])
            # Without W4b's batch (w4b-io, recorded as w4-timing-b2) the CSVs say why they are empty, and the plot does not break on the note.
            _, w4b = figures.load([old])
            self.assertEqual(figures.fig5(w4b), [dict(panel='note', reason='only w4b-io counts; these reports have none')])
            self.assertEqual(figures.table4b(w4b), [dict(note='only w4b-io counts; these reports have none')])
            self.assertIn('no rows from w4b-io', [t.get_text() for t in self.fig5_axes(w4b)[0].texts])

    def test_fig5_says_what_a_method_did_not_measure_and_why_and_which_builds_fell_back(self):
        # Trial: ContextFS's fio row hit its 7200 s budget after two block sizes.
        def fio(item, system, bw=1_000_000_000):
            return dict(item=item, system=system, arm=None, rows=1, median_seconds=1.0, median_bw_bytes=bw, ratio_to_nocp=1.0, ratio_ci95_low=1.0, ratio_ci95_high=1.0)
        w4b = [fio('fio-write-1M', 'nocp'), fio('fio-write-64k', 'nocp'), fio('fio-write-64k', 'contextfs', 863_112), dict(fio('git-full', 'contextfs', None), ratio_to_nocp=8.1)]
        rows = [dict(row('w4-timing-b2-20261105-1', 'w4:w4b2-fio', 'contextfs'), acceptance='budget_exhausted'),
                # A row of the batch that never ran says nothing about why.
                dict(row('w4-timing-b2-20261105-1', 'w4:w4b2-fio', 'contextfs'), acceptance=None, attempted=False),
                dict(row('w4-timing-b2-20261105-1', 'w4:w4b2-build', 'contextfs'), acceptance='script_completed')]
        rows[2]['data']['degraded_execution'] = [dict(kind='make_jobserver_unavailable_serial', count=1)]
        table = figures.fig5(w4b, rows)
        # The rows recorded the task as w4:w4b2-fio; the catalog's name, w4:w4b-fio, finds their reason.
        self.assertEqual([(r['x'], r['series'], r['method'], r['reason']) for r in table if r['panel'] == 'missing'],
                         [('fio-write-1M', 'w4b-fio', 'ContextFS', 'budget_exhausted'), ('git-full', 'w4b-build', 'NoCP', 'no row')])
        self.assertEqual([r['serial_rows'] for r in table if r['panel'] == 'build'], [1])
        #  one paper column with five panels and no notes panel; what was not measured and the -j1 builds
        # stay in fig5.csv (above) and the caption.
        axes = self.fig5_axes(w4b, rows)
        self.assertEqual(len(axes), 5)
        self.assertIn('no rows from a report that keeps the sync', [t.get_text() for t in axes[1].texts])

    def test_table4b_takes_build_ratios_to_nocp_and_small_file_ratios_to_persistent(self):
        def item(name, arm, seconds, ratio=None, low=None, high=None):
            return dict(item=name, system='agentsfs', arm=arm, rows=3, median_seconds=seconds, ratio_to_nocp=ratio,
                        ratio_ci95_low=low, ratio_ci95_high=high)
        w4b = [item('git-full', 'persistent', 100, 1.02, 1.0, 1.05), item('git-full', 'observe', 104, 1.04, 1.01, 1.08),
               item('small-create-1000', 'persistent', 2.0), item('small-create-1000', 'observe', 2.5),
               item('small-delete-10000', 'opt', 3.0), item('fio-write-4k', 'opt', 1.0),
               dict(item='git-full', system='nocp', arm=None, rows=3, median_seconds=98, ratio_to_nocp=1.0)]
        table = figures.table4b(w4b)
        self.assertEqual(sorted({r['method'] for r in table}, key=figures.ARMS.index), figures.ARMS[1:])
        self.assertEqual([r['item'] for r in table if r['method'] == 'RegenFS observe'], ['git-full', 'small-create-1000', 'small-delete-10000'])
        cell = {(r['method'], r['item']): r for r in table}
        self.assertEqual([cell[('RegenFS observe', 'git-full')][k] for k in ('basis', 'value', 'ci_low', 'ci_high', 'note')],
                         ['ratio to NoCP', 1.04, 1.01, 1.08, None])
        self.assertEqual([cell[('RegenFS observe', 'small-create-1000')][k] for k in ('basis', 'value', 'ci_low', 'note')],
                         ['ratio to RegenFS persistent', 1.25, None, 'no CI: the report keeps no per-repeat samples'])
        self.assertEqual(cell[('RegenFS persistent', 'small-create-1000')]['value'], 1.0)
        self.assertEqual((cell[('RegenFS-Opt', 'small-delete-10000')]['value'], cell[('RegenFS-Opt', 'small-delete-10000')]['note']),
                         (None, 'no RegenFS persistent W4b row'))
        self.assertEqual((cell[('RegenFS-Base', 'git-full')]['value'], cell[('RegenFS-Base', 'git-full')]['note']),
                         (None, 'no W4b row of this configuration'))
        self.assertEqual(figures.table4b([]), [])

    def test_table4c_compares_base_and_opt_per_group_with_the_native_sidecar_share(self):
        ms = 1_000_000

        def real(arm, campaign='w1-main-20261026-1', sidecar=None, persistent=None, calls=(), gates=(), extra=None):
            r = row(campaign, 'tb:a', 'agentsfs', arm, tools=[tool(i, wait=w * ms, hold=h * ms) for i, (w, h) in enumerate(calls)], extra=extra)
            native = lambda v: dict(status='ok', value=v, unit='bytes') if v is not None else \
                dict(status='unavailable', value=None, unit='bytes', reason_code='source_counter_unavailable_or_unit_mismatch')
            r['data']['storage']['metrics'] = {'final.native.sidecar_bytes': native(sidecar), 'final.native.persistent_layers_bytes': native(persistent)}
            r['data']['tool_metrics']['gates'] = [dict(kind=k, duration=metric(d * ms), blocking=metric(b * ms)) for k, d, b in gates]
            return r
        rows = [real('base', sidecar=300, persistent=700, calls=[(500, 490), (100, 90)], extra=4_000_000,
                     gates=[('agentsfs.inference.gate.open', 480, 0), ('agentsfs.inference.gate.open', 80, 0)]),
                real('base', sidecar=100, persistent=100, calls=[(300, 290)], extra=1_000_000, gates=[('agentsfs.inference.gate.open', 280, 0)]),
                real('opt', calls=[(40, 10), (80, 12)], extra=2_000_000, gates=[('before_tool_wait_finished', 30, 30)]),
                real('base', 'w1-control-20261026-1', calls=[(10, 5)]),
                row('w1-main-20261026-1', 'tb:a', 'nocp', tools=[tool(1, wait=1)])]
        table = figures.table4c(rows)
        self.assertEqual({r['method'] for r in table}, set(figures.AGENTSFS))
        cell = {(r['group'], r['method'], r['metric']): r for r in table}
        self.assertEqual((cell[('compilation', 'RegenFS-Base', 'sidecar_share')]['value'], cell[('compilation', 'RegenFS-Base', 'sidecar_share')]['rows']), (0.4, 2))
        self.assertAlmostEqual(cell[('compilation', 'RegenFS-Base', 'sidecar_mb')]['value'], 0.0002)   # median of 300 and 100 bytes
        self.assertEqual(cell[('compilation', 'RegenFS-Base', 'sidecar_share')]['note'], 'basis: native layer counts')
        self.assertEqual(cell[('compilation', 'RegenFS-Opt', 'sidecar_share')]['note'],
                         'final.native.sidecar_bytes unavailable (source_counter_unavailable_or_unit_mismatch); '
                         'unattributed_retained or per_run_growth unavailable')
        self.assertEqual(cell[('compilation', 'RegenFS-Base', 'extra_per_call_mb')]['value'], 1.5)   # median of 4 MB / 2 and 1 MB / 1
        # The waits pool the group's calls, as Fig 1 does; the parts are means per call over the group.
        self.assertEqual([cell[('compilation', 'RegenFS-Base', name)]['value'] for name in ('wait_median_ms', 'wait_p95_ms', 'checkpoint_blocking_ms', 'gate_hold_ms')],
                         [300.0, 480.0, 280.0, 290.0])
        self.assertEqual([cell[('compilation', 'RegenFS-Opt', name)]['value'] for name in ('checkpoint_blocking_ms', 'gate_hold_ms')], [15.0, 11.0])
        self.assertEqual(cell[('interpreted', 'RegenFS-Base', 'checkpoint_blocking_ms')]['note'], 'no RegenFS gate record (no save on the call path)')
        self.assertEqual(cell[('maintenance', 'RegenFS-Opt', 'wait_median_ms')]['note'], 'no W1 row of this configuration in the group')

    def test_table4c_falls_back_to_the_unattributed_share_without_native_layer_counts(self):
        # An experiment row collects aggregate boundaries only (RegenFS-Opt,
        # portfolio-optimization): no native layer counts.
        # build-cython-ext: bytes credited to no checkpoint.
        def real(arm, unattributed, per_run, native=None):
            r = row('w1-main-20261026-1', 'tb:a', 'agentsfs', arm, tools=[tool(1, wait=1)], extra=per_run)
            unavailable = dict(status='unavailable', value=None, unit='bytes', reason_code='source_counter_unavailable_or_unit_mismatch')
            r['data']['storage']['metrics'] = {
                'final.native.sidecar_bytes': dict(status='ok', value=native[0], unit='bytes') if native else unavailable,
                'final.native.persistent_layers_bytes': dict(status='ok', value=native[1], unit='bytes') if native else unavailable}
            if unattributed is not None:
                r['data']['storage']['unattributed_retained'] = dict(unattributed_retained_bytes=metric(unattributed, 'value'))
            return r
        rows = [real('opt', 16_515_072, 264_978_432), real('opt', 61_440, 1_228_800),
                real('base', 1_118_208, 263_974_912), real('base', None, 1_000, native=(300, 700))]
        cell = {(r['method'], r['metric']): r for r in figures.table4c(rows) if r['group'] == 'compilation'}
        self.assertAlmostEqual(cell[('RegenFS-Opt', 'sidecar_share')]['value'], (16_515_072 / 264_978_432 + 61_440 / 1_228_800) / 2)
        self.assertEqual(cell[('RegenFS-Opt', 'sidecar_share')]['note'], 'basis: unattributed_retained over per_run_growth')
        self.assertAlmostEqual(cell[('RegenFS-Opt', 'sidecar_mb')]['value'], (16.515072 + 0.06144) / 2)
        # A row with the native counts uses them; a group whose rows mix the two says so.
        self.assertEqual(cell[('RegenFS-Base', 'sidecar_share')]['rows'], 2)
        self.assertEqual(cell[('RegenFS-Base', 'sidecar_share')]['note'],
                         'basis: native layer counts and unattributed_retained over per_run_growth')
        self.assertEqual(figures.sidecar_share(rows[3])[:3], (0.3, 300, figures.NATIVE_SHARE))

    def test_fig2_draws_crab_with_and_without_its_process_image_snapshots(self):
        try:
            import matplotlib
            matplotlib.use('Agg')
            from matplotlib.figure import Figure
        except ImportError:
            self.skipTest('matplotlib is not installed')
        from unittest import mock
        import tempfile
        import warnings

        def crab(sizes, processes):
            r = row('w4-timing-20261028-1', 'w4:w4a-git', 'crab', tools=[tool(1, visible=1), tool(2, visible=1)], extra=sizes[-1] + 1)
            r['data']['storage'].update(
                checkpoint_growth=dict(series=[dict(index=i + 1, checkpoint_id=i, cumulative_bytes=metric(b, 'value')) for i, b in enumerate(sizes)]),
                checkpoint_tools=dict(rows=[dict(checkpoint_id=i, tools_ended=i + 1) for i in range(len(sizes))]),
                checkpoint_inventory=[dict(checkpoint_id=i, retention_state='retained',
                                           native_receipt=dict(metadata=dict(process_checkpoint_size_bytes=p)))
                                      for i, p in enumerate(processes)])
            return r
        rows = [crab([50_000_000, 120_000_000], [40_000_000, 40_000_000]), crab([60_000_000, 130_000_000], [45_000_000, 45_000_000])]
        self.assertEqual(figures.cumulative_process(rows[0], [1, 2]), [40_000_000, 80_000_000])
        unknown = crab([1, 2], [1, 2])
        del unknown['data']['storage']['checkpoint_inventory'][1]['native_receipt']
        self.assertEqual(figures.cumulative_process(unknown, [1, 2]), [None, None])
        with mock.patch.object(figures, 'w4_meta', return_value=dict(provenance=dict(tools_after_step=[1, 2]))):
            data = figures.tables(rows, [])
        curve = {r['step']: r for r in data['fig2'] if r.get('step') and r['method'] == 'CRAB'}
        # The median of each run's own difference: (10, 15) MB at step 1 and (40, 40) MB at step 2.
        self.assertEqual((curve[1]['cumulative_extra_without_process_mb'], curve[2]['cumulative_extra_without_process_mb']), (12.5, 40.0))
        drawn = {}
        with tempfile.TemporaryDirectory() as out, warnings.catch_warnings(), \
                mock.patch.object(Figure, 'savefig', autospec=True, side_effect=lambda figure, path, **_: drawn.setdefault(Path(path).name, figure)):
            warnings.simplefilter('ignore')
            main_figures.plot(Path(out), data)
        _, space = drawn['fig2.pdf'].axes
        (bare,) = [line for line in space.get_lines() if line.get_label() == 'CRAB without process images']
        self.assertEqual((bare.get_linestyle(), list(bare.get_ydata())), ('--', [12.5, 40.0]))
        # (user): as in Fig 3, no key entry; one arrow names the gap to CRAB's line as process-image storage.
        self.assertNotIn('CRAB without process images', [t.get_text() for legend in drawn['fig2.pdf'].legends for t in legend.get_texts()])
        self.assertIn('process-image\nstorage', [t.get_text() for t in space.texts])

    def test_fig2_draws_agentsfs_persistent_as_a_thin_dashed_reference_in_the_space_row(self):
        try:
            import matplotlib
            matplotlib.use('Agg')
            from matplotlib.figure import Figure
        except ImportError:
            self.skipTest('matplotlib is not installed')
        from unittest import mock
        import tempfile
        import warnings

        def timed(arm, sizes):
            r = row('w4-timing-20261103-1', 'w4:w4a-git', 'agentsfs', arm, tools=[tool(1, visible=1), tool(2, visible=1)],
                    extra=sizes[-1] + 1)
            r['data']['storage'].update(
                checkpoint_growth=dict(series=[dict(index=i + 1, checkpoint_id=i, cumulative_bytes=metric(b, 'value')) for i, b in enumerate(sizes)]),
                checkpoint_tools=dict(rows=[dict(checkpoint_id=i, tools_ended=i + 1) for i in range(len(sizes))]))
            return r
        rows = [timed('persistent', [40_000_000, 90_000_000]), timed('base', [10_000_000, 25_000_000])]
        drawn = {}
        with mock.patch.object(figures, 'w4_meta', return_value=dict(provenance=dict(tools_after_step=[1, 2]))):
            data = figures.tables(rows, [])
        self.assertEqual({r['method'] for r in data['fig2'] if r.get('step')}, {'RegenFS persistent', 'RegenFS-Base'})
        self.assertNotIn('fig7', data)
        with tempfile.TemporaryDirectory() as out, warnings.catch_warnings(), \
                mock.patch.object(Figure, 'savefig', autospec=True, side_effect=lambda figure, path, **_: drawn.setdefault(Path(path).name, figure)):
            warnings.simplefilter('ignore')   # the other figures have no data here: empty axes
            main_figures.plot(Path(out), data)
        self.assertNotIn('fig7.pdf', drawn)
        top, space = drawn['fig2.pdf'].axes
        label = 'RegenFS persistent (saves everything)'
        (reference,) = [line for line in space.get_lines() if line.get_label() == label]
        self.assertEqual((reference.get_linestyle(), reference.get_marker()), ('--', 'None'))
        self.assertLess(reference.get_linewidth(), max(line.get_linewidth() for line in top.get_lines()))
        self.assertEqual(list(reference.get_ydata()), [40.0, 90.0])
        # One key for the whole figure, outside the axes.
        self.assertIsNone(space.get_legend())
        self.assertIn('RegenFS (no sidecar)', [text.get_text() for legend in drawn['fig2.pdf'].legends for text in legend.get_texts()])
        self.assertNotIn(label, [line.get_label() for line in top.get_lines()])

    def test_a_row_that_still_counts_twice_is_named_and_stays_counted(self):
        # select_reruns keeps two clean runs of a row (the test below): a report passed twice looks the same.
        def run(index, output, flagged=False, identity='w4:w4s-size-00'):
            r = row('w4-scale-size-20261105-1', identity, 'agentsfs', arm='opt', tools=[tool(i, wait=10) for i in range(4)])
            r.update(index=index, output=output)
            r['data']['upstream_degraded'] = dict(flagged=flagged, kinds=[])
            return r
        rows = [run(0, 'a/0'), run(1, 'a/1'), run(1, 'b/1'), run(2, 'a/2', flagged=True), run(2, 'b/2', flagged=True),
                run(3, 'a/3', flagged=True), run(3, 'b/3'), run(4, 'a/4'), run(4, 'a/4')]
        kept, replacements = figures.select_reruns(rows)
        self.assertEqual([(old['output'], new['output']) for old, new in replacements], [('a/3', 'b/3')])
        self.assertEqual(len(kept), len(rows) - 1)
        listed = figures.repeated_rows(kept)
        self.assertEqual([(r['index'], r['runs'], r['same_run'], r['outputs']) for r in listed],
                         [(1, 2, False, 'a/1 b/1'), (2, 2, False, 'a/2 b/2'), (4, 2, True, 'a/4 a/4')])
        self.assertEqual(listed[0]['method'], 'RegenFS-Opt')
        data = figures.tables(rows, [])
        self.assertEqual(data['repeated_rows'], listed)
        # Only named: the panel still counts them, which is what the warning is about.
        self.assertEqual(next(r['n'] for r in data['fig3'] if r['panel'] == 'bytes'), 8)
        # A row that ran once, or never, is not listed.
        once = run(0, 'a/0'); never = dict(run(0, 'other/0'), data={}, attempted=False)
        self.assertEqual(figures.repeated_rows([once, never]), [])
        self.assertEqual(figures.tables([once, never], [])['repeated_rows'], [])
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / 'report.json'
            report.write_text(json.dumps(dict(trials=[once])))
            for paths, warned in (([report], False), ([report, report], True)):
                printed = io.StringIO()
                with contextlib.redirect_stdout(printed):
                    self.assertEqual(figures.main([arg for path in paths for arg in ('--report', str(path))] + ['--out', str(Path(directory) / 'out')]), 0)
                self.assertEqual('WARNING: 1 rows count more than once, 1 of them the same run: repeated_rows.csv' in printed.getvalue(), warned)
            # A selection of route-policy runs only gives figures.py no report: empty tables, among them the
            # framework_coverage.csv that make-figures.py then extends with the policy runs.
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(figures.main(['--out', str(Path(directory) / 'none')]), 0)
            self.assertEqual((Path(directory) / 'none' / 'framework_coverage.csv').read_text().count('\n'), 1)

    def test_a_row_that_met_a_degraded_upstream_counts_in_no_completion_rate_and_gives_way_to_its_rerun(self):
        #  seven W1 rows ended after three 503s in a row, an eighth after a
        # 639 s request.
        def run(identity, system, index, success, seconds, flagged, output, campaign='w1-main-20261026-1', waits=(10,)):
            r = row(campaign, identity, system, success=success, seconds=seconds, execution=seconds, tools=[tool(i, wait=w) for i, w in enumerate(waits)])
            r.update(index=index, output=output)
            r['data']['upstream_degraded'] = dict(flagged=flagged, kinds=[dict(kind='upstream_http_5xx', count=3)] if flagged else [],
                                                  max_request_seconds=0.2 if flagged else 9.0)
            return r
        rows = [run('tb:a', 'nocp', 0, True, 100, False, 'w/0'), run('tb:b', 'nocp', 1, True, 100, False, 'w/1'),
                # CRAB on tb:a met the 503s; its rerun in a new ledger passed.
                run('tb:a', 'crab', 2, False, 20, True, 'w/2', waits=(7, 7)), run('tb:a', 'crab', 2, True, 150, False, 'rerun/2'),
                # CRAB on tb:b met them too and has no rerun yet: kept, but in no rate and not in Table 3.
                run('tb:b', 'crab', 3, False, 30, True, 'w/3', waits=(5,)),
                # Two clean runs of one row, or two degraded ones, all stay.
                run('tb:a', 'branchfs', 4, True, 120, False, 'w/4'), run('tb:a', 'branchfs', 4, False, 140, False, 'again/4'),
                run('tb:b', 'deltafs-core', 5, False, 10, True, 'w/5'), run('tb:b', 'deltafs-core', 5, False, 11, True, 'again/5')]
        kept, replacements = figures.select_reruns(rows)
        self.assertEqual([(old['output'], new['output']) for old, new in replacements], [('w/2', 'rerun/2')])
        self.assertEqual(len(kept), len(rows) - 1)
        data = figures.tables(rows, [])
        crab = next(r for r in data['table5'] if r['method'] == 'CRAB')
        self.assertEqual((crab['short_rate'], crab['short_tasks']), (1.0, 1))   # the rerun only; tb:b's degraded run is left out
        self.assertEqual(next(r for r in data['table5'] if r['method'] == 'BranchFS')['short_rate'], 0.5)
        self.assertIsNone(next(r for r in data['table5'] if r['method'] == 'DeltaFS-core')['short_rate'])
        table3 = {r['method']: (r['tasks'], r['median_ratio']) for r in data['table3']}
        self.assertEqual(table3['CRAB'], (1, 1.5))                            # tb:a's rerun over NoCP; tb:b's run is not in it
        # Per-call metrics keep the degraded run that has no rerun (model time is not in them).
        self.assertEqual(next(r for r in data['fig1'] if r['method'] == 'CRAB')['calls'], 2)
        reruns = {r['output']: (r['replaced_by'], r['use']) for r in data['reruns']}
        self.assertEqual(reruns, {'w/2': ('rerun/2', 'replaced by the rerun'),
                                  'w/3': (None, 'kept; left out of completion rates and Table 3'),
                                  'w/5': (None, 'kept; left out of completion rates and Table 3'),
                                  'again/5': (None, 'kept; left out of completion rates and Table 3')})
        # Without the field (a report written before it), nothing changes.
        for r in rows:
            del r['data']['upstream_degraded']
        self.assertEqual(figures.select_reruns(rows), (rows, []))
        self.assertEqual(figures.tables(rows, [])['reruns'], [])

    def test_a_w2_row_that_met_a_degraded_upstream_keeps_its_verdict_and_restore_parts_but_not_what_followed(self):
        s = 1_000_000_000
        def restored(task, flagged, after, verdict='exact'):
            restore = dict(stop_tool_count=10, target_tool_count=4, filesystem_equivalence=verdict, native_restore_ns=s // 2,
                           resumption_ns=s, resumption_path='in_process')
            r = row('w2-rollback-20261101-1', task, 'deltafs-core', success=True,
                    recovery=dict(restored=True, stop_tool_count=10, target_tool_count=4, restores=[restore]),
                    tools=[tool(100 + i, epoch=1) for i in range(after)])
            for t in r['data']['tool_metrics']['tools']:
                t['source_boundaries'] = dict(start=[dict(monotonic_ns=s, clock_domain='w')], end=[dict(monotonic_ns=2 * s, clock_domain='w')])
            r['data']['tool_metrics']['providers'] = [dict(key=['run', 'trial', 1, 1, 2, 'x'], duration=dict(clock_domain='w'),
                                                           started_ns=0, completed_ns=after * 10 * s)]
            r['data']['upstream_degraded'] = dict(flagged=flagged, kinds=[])
            return r
        rows = [restored('tb:a', False, 12), restored('tb:b', False, 18, verdict='differs'), restored('tb:c', True, 3)]
        five = next(r for r in figures.table5(rows) if r['method'] == 'DeltaFS-core')
        # The verdict is the method's: all three count. What followed the restore is the upstream's: two.
        self.assertEqual((five['exact'], five['differs']), (2, 1))
        self.assertEqual((five['redo_rows'], five['after_tools_median'], five['redo_ratio_median']), (2, 15.0, 2.5))
        self.assertEqual(five['w2_rows'], 2)
        cost = {r['segment']: r for r in figures.fig6(rows) if r['panel'] == 'cost' and r['method'] == 'DeltaFS-core'}
        self.assertEqual([cost[seg]['n'] for seg in figures.COST_SEGMENTS], [3, 3, 3, 3, 2])
        self.assertEqual(cost['after_restore']['median'], 150.0)
        self.assertEqual(cost['after_restore']['note'], '1 restore(s) of rows that met a degraded upstream left out')
        restore_rows = [r for r in figures.fig6(rows) if r['panel'] == 'restore']
        self.assertEqual([r.get('upstream_degraded') for r in restore_rows], [None, None, True])

    def test_an_infrastructure_error_run_counts_nowhere_and_gives_way_to_any_other_run_of_its_row(self):
        #, shaped like: w2 92 (DeltaFS-core x pytorch-model-cli r2)
        # restored exactly, then ended in an infrastructure error (run174w1b) and was
        # rerun (run174w1c); a second restored row ended in one and has no rerun.
        s, w2, task = 1_000_000_000, 'w2-rollback-20261030-1', 'terminal-bench:pytorch-model-cli'
        def run(system, index, output, acceptance, success, status, after):
            restore = dict(stop_tool_count=23, target_tool_count=12, filesystem_equivalence='exact', restore_ns=s,
                           native_restore_ns=s // 2, resumption_ns=s // 2, resumption_path='in_process')
            r = row(w2, task, system, repeat=2, success=success, tools=[tool(100 + i, epoch=1) for i in range(after)],
                    recovery=dict(status=status, restored=True, stop_tool_count=23, target_tool_count=12, restores=[restore]))
            r.update(index=index, output=output, acceptance=acceptance)
            return r
        failed = run('deltafs-core', 92, 'run174w1b/92', 'infrastructure_error', None, 'failed', 0)
        rerun = run('deltafs-core', 92, 'run174w1c/92', 'budget_exhausted', False, 'restored_and_continued', 10)
        alone = run('contextfs', 93, 'run174w1c/93', 'infrastructure_error', None, 'failed', 0)
        rows = [failed, rerun, alone]
        kept, replacements = figures.select_reruns(rows)
        self.assertEqual(kept, [rerun])
        self.assertEqual([(old['output'], (new or {}).get('output')) for old, new in replacements],
                         [('run174w1b/92', 'run174w1c/92'), ('run174w1c/93', None)])
        data = figures.tables(rows, [])
        five = {r['method']: r for r in data['table5']}
        delta, context = five['DeltaFS-core'], five['ContextFS']
        # One exact verdict and one redo point (10 tools over 11), not the failed run's 0-tool one.
        self.assertEqual((delta['exact'], delta['redo_rows'], delta['after_tools_median'], delta['redo_ratio_median'], delta['w2_rows']),
                         (1, 1, 10, 10 / 11, 1))
        self.assertEqual((context['exact'], context['redo_rows'], context['w2_rows']), (0, 0, 0))
        self.assertEqual((delta['infrastructure_error_left_out'], context['infrastructure_error_left_out']), (1, 1))
        self.assertIn('infrastructure_error runs left out: %s 1 (0 with no other run)' % w2, delta['note'])
        self.assertIn('infrastructure_error runs left out: %s 1 (1 with no other run)' % w2, context['note'])
        self.assertEqual(five['CRAB']['infrastructure_error_left_out'], 0)
        # Fig 3 and Fig 6 hold the rerun's restore only.
        self.assertEqual({(r['method'], r['n']) for r in data['fig3'] if r['panel'] == 'restore'}, {('DeltaFS-core', 1)})
        cost = {(r['method'], r['segment']): r['n'] for r in data['fig6'] if r['panel'] == 'cost'}
        self.assertEqual((cost[('DeltaFS-core', 'native_restore')], cost[('ContextFS', 'native_restore')]), (1, 0))
        reruns = {r['output']: (r['replaced_by'], r['use']) for r in data['reruns']}
        self.assertEqual(reruns, {'run174w1b/92': ('run174w1c/92', 'replaced by the rerun'),
                                  'run174w1c/93': (None, 'left out: no other run of this row')})

    def test_table1_lists_the_nocp_rows_that_ran_and_marks_a_task_without_one_not_run(self):
        # A W1 cohort report lists every planned row; here only NoCP repeat 1 ran, and
        # gpt2-codegolf's ran on another ledger.
        def planned(identity, repeat, system='nocp'):
            return dict(evaluation_campaign_id='w1-main-20261026-1', identity=identity, system=system, arm=None, repeat=repeat,
                        execution_state='planned', attempted=False, task_success=None, report_error='manifest_not_written', data={})
        probe = row('w1-main-20261026-1', 'terminal-bench:build-cython-ext', 'nocp', seconds=465.0)
        probe.update(execution_state='completed', attempted=True)
        probe['data']['native_total_ledger'] = dict(tools=78)
        trials = [probe, planned('terminal-bench:build-cython-ext', 2), planned('terminal-bench:build-cython-ext', 3),
                  planned('terminal-bench:build-cython-ext', 1, 'crab')] + [planned('terminal-bench:gpt2-codegolf', r) for r in (1, 2, 3)]
        table = figures.table1(trials)
        self.assertEqual(len(table), 2)  # not one line per NoCP row: four of the six never ran
        self.assertEqual([(r['task'], r['repeat'], r['status'], r['tools'], r['seconds'], r['task_success']) for r in table],
                         [('terminal-bench:build-cython-ext', 1, 'completed', 78, 465.0, True),
                          ('terminal-bench:gpt2-codegolf', None, 'not run', None, None, None)])
        # A NoCP row of another repeat that did run is not this table's.
        other = row('w1-main-20261026-1', 'terminal-bench:build-cython-ext', 'nocp', repeat=2, seconds=500.0)
        other.update(execution_state='completed', attempted=True)
        self.assertEqual([(r['task'], r['repeat']) for r in figures.table1(trials + [other])],
                         [('terminal-bench:build-cython-ext', 1), ('terminal-bench:gpt2-codegolf', None)])
        # Nor are a pilot's NoCP row and a W4 cohort's.
        pilot = row('pilot-20261025-1', 'terminal-bench:build-cython-ext', 'nocp', seconds=470.0)
        w4 = row('w4-timing-20261028-1', 'w4:w4a-git', 'nocp', seconds=900.0)
        for extra in (pilot, w4):
            extra.update(execution_state='completed', attempted=True)
        self.assertEqual(figures.table1(trials + [pilot, w4]), table)

    def test_table1_takes_each_w1_tasks_formal_nocp_row_that_stands_in_the_selection(self):
        # User decision: the formal runs, not the probe rows: a W1 task's repeat-1 NoCP run.
        lua = row('w1-long', 'fs:lua', 'nocp', seconds=8978.0)
        lua.update(index=3, output='w/3', run=dict(entry='w1.lua.nocp.r1'))
        others = [row('w1-main', 'tb:a', 'nocp', repeat=2), row('w4-timing', 'w4:w4a-git', 'nocp')]
        self.assertEqual([(r['task'], r['repeat'], r['seconds']) for r in figures.tables([lua] + others, [])['table1']],
                         [('fs:lua', 1, 8978.0)])

    def test_rows_are_known_by_their_entry_whatever_their_batch_and_row_number(self):
        # Two entries that ran as row 0 of a batch in two ledgers are two rows; two runs of one entry are one.
        first, second = row('w1-main', 'tb:a', 'nocp'), row('w1-main', 'tb:b', 'nocp')
        first.update(index=0, output='a/0', run=dict(entry='w1.a.nocp.r1'))
        second.update(index=0, output='b/0', run=dict(entry='w1.b.nocp.r1'))
        self.assertEqual(figures.repeated_rows([first, second]), [])
        again = dict(second, output='c/0', acceptance='infrastructure_error')
        kept, replacements = figures.select_reruns([first, second, again])
        self.assertEqual(([r['output'] for r in kept], [(old['output'], new['output']) for old, new in replacements]),
                         (['a/0', 'b/0'], [('c/0', 'b/0')]))

    def test_table3_ratio_per_task_then_bootstrap_over_tasks(self):
        rows = [row('w1-main-20261026-1', 'tb:a', 'nocp', seconds=900, execution=100), row('w1-main-20261026-1', 'tb:a', 'nocp', repeat=2, seconds=900, execution=300),
                row('w1-main-20261026-1', 'tb:a', 'crab', seconds=900, execution=400), row('w1-main-20261026-1', 'tb:b', 'crab', seconds=900, execution=1)]
        table = {r['method']: r for r in figures.table3(rows)}
        self.assertEqual((table['CRAB']['tasks'], table['CRAB']['median_ratio'], table['CRAB']['within_threshold']), (1, 2.0, False))
        self.assertEqual(table['BranchFS']['tasks'], 0)

    def test_cumulative_space_takes_the_last_checkpoint_that_ended_within_the_count(self):
        storage = dict(checkpoint_growth=dict(series=[dict(index=1, checkpoint_id='x', cumulative_bytes=metric(10, 'value')),
                                                      dict(index=2, checkpoint_id='y', cumulative_bytes=metric(25, 'value')),
                                                      dict(index=3, checkpoint_id='z', cumulative_bytes={'status': 'unavailable'})]),
                       # inventory order differs from creation order (CRAB, ContextFS)
                       checkpoint_tools=dict(rows=[dict(checkpoint_id='z', tools_ended=3), dict(checkpoint_id='x', tools_ended=1),
                                                   dict(checkpoint_id='y', tools_ended=2)]))
        r = dict(data=dict(storage=storage))
        self.assertEqual(figures.cumulative_space(r, [0, 1, 2, 3]), [None, 10, 25, None])

    def test_cumulative_space_counts_from_the_initial_point(self):
        # W2 row 14: the
        # resume point and tool 1's pre-tool point completed before any tool
        # ended; the resume point references the whole imported initial tree.
        # (tools ended, new bytes) in creation order; points without new bytes
        # after the first tool are left out (they do not move the sum).
        mib = 1024 * 1024
        contextfs = [(0, 129736704), (0, 4096), (1, 4096), (2, 4096), (7, 4096), (8, 3366912), (9, 90112), (9, 4096),
                     (10, 4096), (11, 4096), (13, 4096), (14, 20480), (15, 12288), (15, 4096), (15, 4096), (16, 155648),
                     (16, 4096), (17, 45056), (17, 4096), (18, 20480), (19, 12288), (19, 4096), (20, 4472832), (20, 4096),
                     (21, 94208), (21, 4096), (22, 4096), (22, 4096), (23, 4096), (23, 4096), (24, 20480), (24, 4096),
                     (25, 20480), (25, 4096), (26, 172032), (26, 4096), (27, 4096), (27, 4096), (28, 4096), (29, 4096),
                     (30, 4096)]
        # W2 row 32 (CRAB, gpt2-codegolf, not restored): the first snapshot, at
        # request 0, after the begin boundary (684505600 bytes: the rootfs dataset;
        # no CRIU namespace yet). It holds the rootfs and the first CRIU dump.
        crab = [(0, 899267584), (2, 215183360), (4, 124577792), (6, 124796928), (7, 126129152), (8, 130344448),
                (9, 130543616), (10, 130945536)]
        # W2 row 26 (DeltaFS-core, pytorch-model-cli): every lower chain ends in the
        # init base, so the first checkpoint (after tool 1) is credited with it.
        deltafs = [(1, 37072896), (3, 802816), (4, 548864), (6, 5148672), (7, 4096), (8, 4096), (9, 4096), (10, 4096),
                   (11, 16384), (12, 98304), (13, 4096), (14, 4096), (15, 4096), (16, 47099904), (17, 4096), (18, 395485184),
                   (19, 122880), (20, 4096), (21, 4096), (22, 4096), (23, 122880), (24, 4096), (25, 4096), (26, 4096),
                   (27, 4096), (28, 4096), (29, 4096), (30, 73728), (31, 20946944), (32, 90112), (33, 4096), (34, 4096),
                   (35, 4096), (36, 180224), (37, 16384), (38, 10530816), (39, 4096), (40, 79024128), (41, 4096), (42, 8192),
                   (43, 4096), (44, 20480), (45, 335872), (46, 16384), (47, 6766592), (48, 4096), (49, 4096), (51, 4096),
                   (52, 35557376)]
        branchfs = [(1, 300000), (3, 499000000), (5, 499000000)]   # first point after tool 1
        agentsfs = [(2, 300000), (4, 100000), (6, 5000000)]       # first point after tool 2

        def storage(points, unavailable_from=None, begin=None):
            series, total = [], 0
            for index, (_, new) in enumerate(points):
                total += new
                cumulative = metric(total, 'value') if unavailable_from is None or index < unavailable_from else {'status': 'unavailable'}
                series.append(dict(index=index + 1, checkpoint_id='c%d' % index, new_bytes=metric(new, 'value'), cumulative_bytes=cumulative))
            return dict(checkpoint_growth=dict(series=series),
                        checkpoint_tools=dict(rows=[dict(checkpoint_id='c%d' % i, tools_ended=e) for i, (e, _) in enumerate(points)]),
                        **({} if begin is None else dict(initial=dict(total_retained_bytes=metric(begin, 'value')))))

        def curve(points, counts, system=None, **kwargs):
            return figures.cumulative_space(dict(system=system, data=dict(storage=storage(points, **kwargs))), counts)

        # The curve ends at the row's extra space (per_run_growth 9486336), within
        # the I2 reconciliation tolerance; it used to end at 138350592.
        per_run, begin = 9486336, 260648960   # ContextFS imported its tree before begin
        (end,) = curve(contextfs, [30], begin=begin)
        self.assertLessEqual(abs(end - per_run), max(8 * mib, per_run // 100))
        self.assertEqual(curve(contextfs, [0, 1, 8, 30], begin=begin), [0, 4096, 3379200, 8609792])
        # CRAB: only what begin already held (the rootfs) is the zero; the first
        # CRIU dump, made after begin, stays a checkpoint cost, as in per_run_growth
        # (1197604864). Taking the whole first snapshot ended 215 MB short.
        (end,) = curve(crab, [10], begin=684505600)
        self.assertLessEqual(abs(end - 1197604864), max(8 * mib, 1197604864 // 100))
        self.assertEqual(curve(crab, [0, 2, 7], begin=684505600), [214761984, 429945344, 805449216])
        self.assertEqual(curve(crab, [0, 2, 7], unavailable_from=2, begin=684505600), [214761984, 429945344, None])

        # DeltaFS-core: the base in its first checkpoint is the zero (per_run_growth 604258304);
        # it used to end at 640192512.
        (end,) = curve(deltafs, [52], system='deltafs-core', begin=37113856)
        self.assertLessEqual(abs(end - 604258304), max(8 * mib, 604258304 // 100))
        self.assertEqual(curve(deltafs, [0, 1, 3], system='deltafs-core', begin=37113856), [None, 0, 802816])

        def point_of(points, begin=None, system=None):
            from reporting import initial_point
            st = storage(points, begin=begin)
            return initial_point(st['checkpoint_growth'], st['checkpoint_tools'], (st.get('initial') or {}).get('total_retained_bytes'), system)

        point = point_of(contextfs, begin)
        self.assertEqual((point['checkpoint_ids'], point['initial_point_bytes']['value'], point['initial_tree_bytes']['value']),
                         (['c0', 'c1'], 129740800, 129740800))
        point = point_of(crab, 684505600)
        self.assertEqual((point['initial_point_bytes']['value'], point['initial_tree_bytes']['value']), (899267584, 684505600))
        point = point_of(deltafs, 37113856, 'deltafs-core')
        self.assertEqual((point['checkpoint_ids'], point['initial_point_bytes']['value'], point['initial_tree_bytes']['value']),
                         (['c0'], 37072896, 37072896))
        # The same points under another method keep their first checkpoint as growth.
        self.assertEqual(curve(deltafs, [1, 3], begin=37113856), [37072896, 37875712])
        # Without a begin total the zero of a non-empty initial point is unknown: missing.
        self.assertEqual(curve(crab, [0, 2]), [None, None])
        # Methods whose first point follows a tool: no initial point, the curve as before.
        for points in (branchfs, agentsfs):
            point = point_of(points)
            self.assertEqual((point['checkpoint_ids'], point['initial_point_bytes']['value'], point['initial_tree_bytes']['value']), ([], 0, 0))
            counts = [0, 1, 2, 3, 4, 5, 6]
            raw = [max((sum(n for _, n in points[:i + 1]) for i, (e, _) in enumerate(points) if e <= c), default=None) for c in counts]
            self.assertEqual(curve(points, counts), raw)
        # An initial point after a later one in creation order is not a zero: missing.
        self.assertEqual(curve([(1, 10), (0, 20), (2, 30)], [1, 2]), [None, None])

    def test_contextfs_without_its_session_start_point_counts_from_its_first_point(self):
        # W1 medium 51: the extension's
        # session-start checkpoint timed out (agentvfs-ctl, 30 s) and was dropped; the
        # first tool was read-only, so the first point is tool 2's pre-tool point
        # (tools ended 1), and it references the whole imported tree.
        points = [(1, 151212032), (2, 4096), (2, 4096), (4, 4096), (5, 4096), (6, 368640), (6, 4096), (7, 102400),
                  (7, 4096), (8, 4096), (8, 4096), (9, 417792), (9, 4096), (10, 4096), (10, 4096), (11, 45056),
                  (11, 4096), (12, 45056), (12, 4096), (13, 3026944), (13, 4096), (14, 4096), (14, 4096), (15, 36864),
                  (15, 4096), (16, 311296), (17, 32768), (17, 4096), (18, 4096), (18, 4096), (19, 2670592), (19, 4096),
                  (20, 4096), (22, 4096), (23, 217088)]
        begin, per_run = 303681536, 7872512
        series, total = [], 0
        for index, (_, new) in enumerate(points):
            total += new
            series.append(dict(index=index + 1, checkpoint_id='c%d' % index, new_bytes=metric(new, 'value'),
                               cumulative_bytes=metric(total, 'value')))
        storage = dict(checkpoint_growth=dict(series=series),
                       checkpoint_tools=dict(rows=[dict(checkpoint_id='c%d' % i, tools_ended=e) for i, (e, _) in enumerate(points)]),
                       initial=dict(total_retained_bytes=metric(begin, 'value')))
        from reporting import initial_point
        point = initial_point(storage['checkpoint_growth'], storage['checkpoint_tools'],
                              storage['initial']['total_retained_bytes'], 'contextfs')
        self.assertEqual((point['checkpoint_ids'], point['initial_point_bytes']['value'], point['initial_tree_bytes']['value']),
                         (['c0'], 151212032, 151212032))
        # The curve ends at the row's extra space; it used to end at 158580736.
        (end,) = figures.cumulative_space(dict(system='contextfs', data=dict(storage=storage)), [23])
        self.assertLessEqual(abs(end - per_run), max(8 * 1024 * 1024, per_run // 100))
        self.assertEqual(figures.cumulative_space(dict(system='contextfs', data=dict(storage=storage)), [0, 1, 6]),
                         [None, 0, 389120])

    def test_curve_ends_at_the_row_extra_space_with_a_separate_unattributed_point(self):
        # W1 long 3: the resume point
        # holds the imported tree (2920448), the series ends at 191467520, so the
        # curve ends at 188547072, but the row retained 5963505664: what tools
        # wrote and removed went into the CAS, which no point references and
        # ContextFS does not reclaim during a run.
        def contextfs(per_run, begin=5894144):
            points = [(0, 2920448), (1, 4096), (94, 188542976)]
            series, total = [], 0
            for index, (_, new) in enumerate(points):
                total += new
                series.append(dict(index=index + 1, checkpoint_id='c%d' % index, cumulative_bytes=metric(total, 'value')))
            storage = dict(checkpoint_growth=dict(series=series),
                           checkpoint_tools=dict(rows=[dict(checkpoint_id='c%d' % i, tools_ended=e) for i, (e, _) in enumerate(points)]),
                           initial=dict(total_retained_bytes=metric(begin, 'value')),
                           per_run_growth=dict(total_retained_bytes=metric(per_run, 'value') if per_run is not None else {'status': 'unavailable'}))
            return dict(system='contextfs', data=dict(storage=storage))

        r = contextfs(5963505664)
        (curve_end,) = figures.cumulative_space(r, [125])
        self.assertEqual(curve_end, 188547072)              # the curve alone: 30 times short
        self.assertEqual(figures.cumulative_space_end(r), (5774958592, 5963505664))
        # RegenFS: no initial point; the shared
        # sidecar (112.6 MB) is in the row total and in no checkpoint.
        series = [dict(index=1, checkpoint_id='a', cumulative_bytes=metric(300000, 'value')),
                  dict(index=2, checkpoint_id='b', cumulative_bytes=metric(827400000, 'value'))]
        agentsfs = dict(system='agentsfs', arm='base', data=dict(storage=dict(
            checkpoint_growth=dict(series=series),
            checkpoint_tools=dict(rows=[dict(checkpoint_id='a', tools_ended=1), dict(checkpoint_id='b', tools_ended=52)]),
            per_run_growth=dict(total_retained_bytes=metric(940000000, 'value')))))
        self.assertEqual(figures.cumulative_space(agentsfs, [1, 52]), [300000, 827400000])
        self.assertEqual(figures.cumulative_space_end(agentsfs), (112600000, 940000000))
        # A row whose curve already ends at its extra space: the curve is
        # unchanged and its end point adds nothing.
        r = contextfs(188547072)
        self.assertEqual(figures.cumulative_space(r, [0, 1, 125]), [0, 4096, 188547072])
        self.assertEqual(figures.cumulative_space_end(r), (0, 188547072))
        # A curve end above the row total by no more than the begin bytes outside
        # the curve's zero (5894144 - 2920448) reads as 0: the curve may credit
        # begin-time inodes too. A larger excess stays signed. The end point is
        # the row's extra space either way.
        self.assertEqual(figures.cumulative_space_end(contextfs(188000000)), (0, 188000000))
        self.assertEqual(figures.cumulative_space_end(contextfs(188000000, begin=3000000)), (-547072, 188000000))
        # Without per_run_growth, or without the curve's zero, the point is missing; the curve is unchanged.
        r = contextfs(None)
        self.assertEqual(figures.cumulative_space(r, [0, 1, 125]), [0, 4096, 188547072])
        self.assertEqual(figures.cumulative_space_end(r), (None, None))
        r = contextfs(5963505664)
        del r['data']['storage']['initial']
        self.assertEqual(figures.cumulative_space_end(r), (None, None))
        nocp = row('w1-main-20261026-1', 'tb:x', 'nocp', extra=1000)
        self.assertEqual(figures.cumulative_space_end(nocp), (None, None))   # no curve, no end point

        # The report field: the same numbers, separately named, never a zero it did not measure.
        from reporting import unattributed_retained, initial_point
        st = contextfs(5963505664)['data']['storage']
        field = unattributed_retained(st['checkpoint_growth'], initial_point(st['checkpoint_growth'], st['checkpoint_tools'],
                                      st['initial']['total_retained_bytes'], 'contextfs'), st['per_run_growth'])
        self.assertEqual((field['curve_end_bytes']['value'], field['unattributed_retained_bytes']['value']), (188547072, 5774958592))
        field = unattributed_retained(st['checkpoint_growth'], dict(initial_tree_bytes=metric(2920448, 'value')), {})
        self.assertEqual((field['curve_end_bytes']['value'], field['unattributed_retained_bytes']['status']), (188547072, 'unavailable'))
        self.assertIsNone(field['unattributed_retained_bytes']['value'])
        self.assertEqual(unattributed_retained(None, None, None)['curve_end_bytes']['status'], 'unavailable')
        # A difference short by begin-time inodes the curve also credits reads as 0;
        # the end point stays the row's extra space.
        short = contextfs(5963505664)
        short['data']['storage']['per_run_growth']['total_retained_bytes'] = metric(188547072 - 4096, 'value')
        gap, end = figures.cumulative_space_end(short)
        self.assertEqual((gap, end), (0, 188547072 - 4096))

        # Fig 3 (W4c depth): the end point is its own panel, after the last step.
        depth = row('w4-scale-20261028-1', 'w4:w4c-depth', 'contextfs', tools=[tool(1), tool(2)])
        depth['data']['storage'].update(
            checkpoint_growth=dict(series=[dict(index=i + 1, checkpoint_id=c, cumulative_bytes=metric(b, 'value'))
                                           for i, (c, b) in enumerate((('p1', 0), ('a1', 10), ('p2', 10), ('a2', 25)))]),
            checkpoint_tools=dict(rows=[dict(checkpoint_id='p1', tools_ended=0), dict(checkpoint_id='a1', tools_ended=1),
                                        dict(checkpoint_id='p2', tools_ended=1), dict(checkpoint_id='a2', tools_ended=2)]),
            per_run_growth=dict(total_retained_bytes=metric(40, 'value')))
        table = {(r['panel'], r['x']): (r['median'], r['unit']) for r in figures.fig3([depth])}
        self.assertEqual(table[('cumulative_bytes', 2)], (25, 'bytes'))
        self.assertEqual(table[('cumulative_bytes_unattributed_end', 2)], (40, 'bytes'))
        self.assertEqual(table[('unattributed_bytes', 2)], (15, 'bytes'))
        depth['data']['storage']['per_run_growth'] = {}
        self.assertEqual({r['panel'] for r in figures.fig3([depth])}, {'cumulative_bytes'})

        # Fig 2 (W4a): after the steps, one end row per curve, labelled.
        from unittest import mock
        steps = row('w4-timing-20261028-1', 'w4:w4a-git', 'contextfs', tools=[tool(1, visible=1), tool(2, visible=1)])
        steps['data']['storage'] = dict(depth['data']['storage'], per_run_growth=dict(total_retained_bytes=metric(40_000_000, 'value')))
        steps['data']['storage']['checkpoint_growth'] = dict(series=[
            dict(index=i + 1, checkpoint_id=c, cumulative_bytes=metric(b, 'value'))
            for i, (c, b) in enumerate((('p1', 0), ('a1', 10_000_000), ('p2', 10_000_000), ('a2', 25_000_000)))])
        with mock.patch.object(figures, 'w4_meta', return_value=dict(provenance=dict(tools_after_step=[1, 2]))):
            table = figures.fig2([steps])
        self.assertEqual([(r['step'], r['cumulative_extra_mb']) for r in table if r.get('point') != 'coverage'], [(1, 10.0), (2, 25.0), (None, 40.0)])
        end = [r for r in table if r.get('point') == 'unattributed end'][-1]
        self.assertEqual(end['unattributed_extra_mb'], 15.0)
        self.assertTrue(all('point' not in r for r in [r for r in table if r.get('point') != 'coverage'][:-1]))

    def test_bootstrap_interval_covers_the_statistic(self):
        center, low, high = figures.bootstrap([1.0, 2.0, 3.0, 4.0], figures.statistics.median)
        self.assertEqual(center, 2.5)
        self.assertTrue(low <= center <= high)
        self.assertEqual(figures.bootstrap([], figures.statistics.median), (None, None, None))


W4M_STEPS = figures.w4_meta(figures.W4M_TASK)['w4m']['steps']
MS = 1_000_000


def w4m_row(system, arm=None, repeat=1, verified=True, scale=1.0, wait_ms=10.0, deduct_ms=2.0, growth=None, gates=None, saves=None, ended=None,
            complete=True, gate_opens=None, task=figures.W4M_TASK):
    """A W4m run of TASK: the engine's items of that task scaled by SCALE (build at 1.5 x data), a call per step with its wait
    and deduction, a checkpoint after every call growing by GROWTH(step) bytes, and RegenFS gate and save records."""
    steps = figures.w4_meta(task)['w4m']['steps']
    items = [dict(item=item, path=path, size=size, unit=unit, value=10.0 * scale * (1.5 if path == 'build' else 1.0),
                  passes=[1.0, 2.0, 3.0], samples=3)
             for item, _, unit in figures.W4M_ITEMS if item in figures.W4M_ENGINE and figures.w4m_scope(item)[0] == task
             for path in ('data', 'build') for size in figures.w4m_scope(item)[1]]
    calls = [dict(tool='bash', key=['s', n], native_call_id='pi-c3-%d-fixture-1-tool' % n, identity=dict(recoveryEpoch=0),
                  source_boundaries=dict(start=[dict(monotonic_ns=n)]),
                  call_blocking=dict(total=metric(int(wait_ms * MS)), framework_deductible=dict(status='ok', value_ns=int(deduct_ms * MS), kind='x')),
                  durations={}) for n in range(1, len(steps) + 1)]
    growth = growth or (lambda step: 4096 * step['files'] if step['op'] in ('overwrite', 'update') and step['path'] == 'data' else 1024)
    total, series, rows = 0, [], []
    for step in steps:
        total += growth(step)
        if ended is None or step['step'] in ended:
            series.append(dict(checkpoint_id=step['step'], cumulative_bytes=metric(total, 'value')))
            rows.append(dict(checkpoint_id=step['step'], tools_ended=step['step']))
    data = dict(tool_metrics=dict(tools=calls, gates=gates or [], saves=saves or []),
                storage=dict(checkpoint_growth=dict(series=series), checkpoint_tools=dict(rows=rows)))
    return dict(evaluation_campaign_id='w4m' if task == figures.W4M_TASK else 'w4m-update', identity=task, system=system, arm=arm,
                repeat=repeat, index=repeat, output='/raw/%s-%s-%d%s' % (system, arm, repeat, '' if task == figures.W4M_TASK else 'u'),
                attempted=True, data=data, w4m=dict(items=items, complete=complete, steps=len(steps) if complete else 30, gate_opens=gate_opens,
                         routes=dict(verified=verified, reason=None if verified else 'call 3: build tainted') if system == 'agentsfs' else None))


class W4mFigureTests(unittest.TestCase):
    """W4m's cells: medians over repeats, route-checked sidecar cells, per-call values."""

    def cells(self, rows, **options):
        summary, runs = figures.tables(rows, [], **options)['w4m'], figures.tables(rows, [], **options)['w4m_runs']
        return {(r['item'], r['method'], r['path'], r['size']): r for r in summary}, runs

    def test_a_cell_is_the_median_over_repeats_with_their_spread_and_nocp_needs_no_checkpoint(self):
        rows = [w4m_row('nocp', repeat=n, scale=scale) for n, scale in ((1, 1.0), (2, 2.0), (3, 4.0))]
        cells, runs = self.cells(rows)
        seq = cells['seq_write', 'NoCP', 'data', '4k']
        self.assertEqual((seq['value'], seq['row_min'], seq['row_max'], seq['rows'], seq['passes'], seq['unit'], seq['section']),
                         (20.0, 10.0, 40.0, 3, 9, 'MB/s', 'data'))
        for item in ('save_wait', 'retained_per_overwrite', 'background_save', 'save_wait_gate'):
            self.assertEqual((cells[item, 'NoCP', 'data', '1m']['value'], cells[item, 'NoCP', 'data', '1m']['note']),
                             (None, 'not applicable: NoCP takes no checkpoint'))
        self.assertEqual(cells['overwrite', 'NoCP', 'data', '4k']['value'], 20.0)
        self.assertEqual(cells['seq_write', 'CRAB', 'data', '4k']['note'], 'no W4m run of this configuration')
        self.assertEqual(cells['save_wait_gate', 'CRAB', 'data', '4k']['note'], 'not applicable: an RegenFS gate record')
        # Only the paths task ran: no cell of the in-place update's task.
        own = [item for item, _, _ in figures.W4M_ITEMS if figures.w4m_scope(item)[0] == figures.W4M_TASK]
        self.assertEqual(len(cells), (len(own) * 4 + len([i for i in figures.W4M_ENGINE if i in own]) * 2) * 9)
        self.assertNotIn(('update', 'NoCP', 'data', '4k'), cells)
        check = cells['engine_check.seq_write', 'NoCP', 'build/data', '4k']
        self.assertEqual((check['value'], check['rows'], check['unit'], check['section']), (1.5, 3, 'ratio', 'calibration'))
        run = next(r for r in runs if (r['item'], r['path'], r['size'], r['repeat']) == ('seq_write', 'data', '4k', 2))
        self.assertEqual((run['value'], run['passes'], run['pass_values'], run['campaign'], run['index'], run['output'], run['complete'], run['steps']),
                         (20.0, 3, '1 2 3', 'w4m', 2, '/raw/nocp-None-2', True, 49))
        self.assertEqual((cells['sync', 'NoCP', 'data', '1m']['unit'], cells['write_sync', 'NoCP', 'data', '1m']['unit']), ('ms', 'MB/s'))

    def test_a_run_whose_route_check_failed_stays_out_of_the_sidecar_cells_only(self):
        rows = [w4m_row('agentsfs', 'base', repeat=n, scale=n, verified=n != 3) for n in (1, 2, 3)]
        cells, runs = self.cells(rows)
        build, data = cells['overwrite', 'RegenFS-Base', 'build', '4k'], cells['overwrite', 'RegenFS-Base', 'data', '4k']
        self.assertEqual((build['rows'], build['row_max'], build['verified_rows']), (2, 30.0, 2))
        self.assertEqual((data['rows'], data['row_max'], data['verified_rows']), (3, 30.0, 2))
        self.assertEqual(cells['engine_check.overwrite', 'RegenFS-Base', 'build/data', '4k']['rows'], 2)
        self.assertIn('not a calibration', cells['engine_check.overwrite', 'RegenFS-Base', 'build/data', '4k']['note'])
        self.assertEqual({r['verified'] for r in runs if r['repeat'] == 3}, {False})
        cells, _ = self.cells([w4m_row('agentsfs', 'opt', verified=False)])
        self.assertEqual(cells['create', 'RegenFS-Opt', 'build', '1m']['note'], 'route check failed: call 3: build tainted')
        self.assertEqual(cells['create', 'RegenFS-Opt', 'data', '1m']['rows'], 1)

    def test_the_save_wait_is_the_deducted_wait_with_the_raw_one_beside_it(self):
        cells, runs = self.cells([w4m_row('branchfs', repeat=n, wait_ms=10.0 * n) for n in (1, 2, 3)], framework_adjusted=True)
        wait = cells['save_wait', 'BranchFS', 'data', '4k']
        self.assertEqual((wait['value'], wait['raw_value'], wait['unit'], wait['rows'], wait['passes']), (18.0, 20.0, 'ms', 3, 9))
        self.assertEqual(cells['save_wait_unlink', 'BranchFS', 'build', '1m']['value'], 18.0)
        self.assertIn('copies the whole tree', cells['retained_per_overwrite', 'BranchFS', 'data', '4k']['note'])
        run = next(r for r in runs if (r['item'], r['path'], r['size'], r['repeat']) == ('save_wait', 'data', '4k', 1))
        self.assertEqual((run['value'], run['raw_value']), (8.0, 10.0))

    def test_retained_bytes_are_the_growth_over_each_overwrite_between_the_checkpoints_around_it(self):
        values = figures.w4m_values(w4m_row('crab'))
        # data 4k: 256 files of 4096 B each pass, 4 KiB per overwrite; build: the 1 KiB a call adds besides, over 16 files.
        self.assertEqual(values['retained_per_overwrite', 'data', '4k'][:2], (4.0, [4.0, 4.0, 4.0]))
        self.assertEqual(values['retained_per_overwrite', 'build', '1m'][0], 1024 / 16 / 1024)
        overwrite = [s['step'] for s in W4M_STEPS if (s['op'], s['path'], s['size']) == ('overwrite', 'data', '4k')]
        missing = figures.w4m_values(w4m_row('crab', ended=set(range(1, 50)) - {overwrite[1]}))
        self.assertEqual(missing['retained_per_overwrite', 'data', '4k'], (4.0, [4.0, None, 4.0], 'no checkpoint after the call'))
        crab = [r for r in figures.tables([w4m_row('crab', ended=set(range(1, 50)) - {overwrite[1]})], [])['w4m_runs']
                if (r['item'], r['path'], r['size']) == ('retained_per_overwrite', 'data', '4k')]
        self.assertEqual([(r['value'], r['passes'], r['pass_values'], r['note']) for r in crab], [(4.0, 2, '4  4', 'no checkpoint after the call')])
        before = figures.w4m_values(w4m_row('crab', ended=set(range(1, 50)) - {overwrite[0] - 1}))
        self.assertEqual(before['retained_per_overwrite', 'data', '4k'][2], 'no checkpoint before the call')
        cells, _ = self.cells([w4m_row('agentsfs', 'opt')])
        self.assertIn("includes each generation's fixed part", cells['retained_per_overwrite', 'RegenFS-Opt', 'build', '4k']['note'])
        self.assertIsNone(cells['retained_per_overwrite', 'RegenFS-Opt', 'data', '4k']['note'])

    def test_the_in_place_update_comes_from_its_own_task_over_four_sizes(self):
        # (user): W4m's in-place update is the task w4m-update; its cells take only that task's runs, over 4 KiB,
        # 1 MiB, 32 MiB and 256 MiB, and every other item only the paths task's.
        update = figures.W4M_UPDATE_TASK
        copy = lambda step: (268435456 if step['size'] == '256m' else 4096) * step['files'] if step['op'] == 'update' and step['path'] == 'data' else 1024
        rows = [w4m_row('crab', repeat=n) for n in (1, 2, 3)] + \
               [w4m_row('crab', repeat=n, scale=n, task=update, growth=copy, wait_ms=5.0 * n) for n in (1, 2, 3)]
        cells, runs = self.cells(rows)
        self.assertEqual((cells['update', 'CRAB', 'data', '256m']['value'], cells['update', 'CRAB', 'data', '256m']['rows']), (20.0, 3))
        self.assertEqual(cells['update', 'CRAB', 'build', '4k']['value'], 30.0)
        self.assertEqual(cells['overwrite', 'CRAB', 'data', '4k']['value'], 10.0)    # the paths runs alone
        self.assertNotIn(('overwrite', 'CRAB', 'data', '32m'), cells)
        self.assertEqual(cells['engine_check.update', 'CRAB', 'build/data', '32m']['value'], 1.5)
        self.assertEqual((cells['save_wait_update', 'CRAB', 'data', '256m']['value'], cells['save_wait_update', 'CRAB', 'data', '256m']['unit']), (10.0, 'ms'))
        self.assertEqual(cells['save_wait', 'CRAB', 'data', '4k']['value'], 10.0)
        self.assertEqual(cells['retained_per_update', 'CRAB', 'data', '256m']['value'], 262144.0)
        self.assertEqual(cells['retained_per_update', 'CRAB', 'data', '4k']['value'], 4.0)
        self.assertEqual(cells['save_wait_gate_update', 'CRAB', 'data', '1m']['note'], 'not applicable: an RegenFS gate record')
        self.assertEqual(cells['update', 'BranchFS', 'data', '4k']['note'], 'no W4m run of this configuration')
        mine = [r for r in runs if (r['item'], r['path'], r['size'], r['repeat']) == ('update', 'data', '32m', 2)]
        self.assertEqual([(r['value'], r['campaign'], r['steps']) for r in mine], [(20.0, 'w4m-update', 25)])
        nocp, = [w4m_row('nocp', task=update)]
        cells, _ = self.cells([nocp])
        self.assertEqual((cells['update', 'NoCP', 'data', '256m']['value'], cells['retained_per_update', 'NoCP', 'data', '256m']['note']),
                         (10.0, 'not applicable: NoCP takes no checkpoint'))

    def test_an_update_counts_only_when_a_checkpoint_after_the_call_that_wrote_its_files_holds_them(self):
        update = figures.W4M_UPDATE_TASK
        steps = figures.w4_meta(update)['w4m']['steps']
        number = lambda path, size, n: next(s['step'] for s in steps if (s['op'], s['path'], s['size'], s['pass']) == ('update', path, size, n))
        # No checkpoint after call 1 (a save given up, say): an update right after it finds its files unheld; the later ones
        # are held by the checkpoint after call 2, since no call between touches their files.
        values = figures.w4m_values(w4m_row('contextfs', task=update, ended=set(range(2, 26))))
        self.assertEqual(number('data', '1m', 1), 2)
        self.assertEqual(values['update', 'data', '1m'], (None, [1.0, 2.0, 3.0], 'no checkpoint between call 1, which wrote the files, and call 2, which updates them'))
        self.assertEqual((values['update', 'build', '1m'][0], values['update', 'data', '256m'][0]), (15.0, 10.0))
        self.assertIsNone(figures.w4m_values(w4m_row('contextfs', task=update, ended=set(range(3, 26))))['update', 'build', '1m'][0])
        # No checkpoint after the first pass's update of data/256m nor after the call that follows it: that path and size's
        # next update is unheld, the others are not.
        first, second = number('data', '256m', 1), number('data', '256m', 2)
        gone = set(range(first, second))
        values = figures.w4m_values(w4m_row('contextfs', task=update, ended=set(range(1, 26)) - gone))
        self.assertEqual(values['update', 'data', '256m'][2], 'no checkpoint between call %d, which wrote the files, and call %d, which updates them' % (first, second))
        self.assertEqual(values['update', 'data', '32m'][0], 10.0)
        self.assertEqual(figures.w4m_values(w4m_row('contextfs', task=update, ended=set(range(1, 26)) - {first}))['update', 'data', '256m'][0], 10.0)
        cells, runs = self.cells([w4m_row('contextfs', task=update, ended=set(range(1, 26)) - gone)])
        self.assertTrue(cells['update', 'ContextFS', 'data', '256m']['note'].startswith('no checkpoint between call %d' % first))
        self.assertIsNone(cells['engine_check.update', 'ContextFS', 'build/data', '256m']['value'])
        self.assertEqual(figures.w4m_unheld(w4m_row('nocp', task=update, ended=set())), {})    # NoCP takes none
        self.assertEqual(figures.w4m_unheld(w4m_row('contextfs', ended=set())), {})    # the paths task has no update

    def test_an_incomplete_run_stays_out_of_every_cell_and_in_the_runs_table(self):
        rows = [w4m_row('crab', repeat=1, scale=1.0), w4m_row('crab', repeat=2, scale=2.0), w4m_row('crab', repeat=3, scale=100.0, complete=False)]
        cells, runs = self.cells(rows)
        seq = cells['seq_write', 'CRAB', 'data', '4k']
        self.assertEqual((seq['value'], seq['rows'], seq['row_max']), (15.0, 2, 20.0))
        self.assertIn('1 incomplete run left out (successful steps: 30)', seq['note'])
        self.assertEqual(cells['save_wait', 'CRAB', 'data', '4k']['rows'], 2)
        self.assertEqual({(r['complete'], r['steps']) for r in runs if r['repeat'] == 3}, {(False, 30)})
        cells, _ = self.cells([w4m_row('crab', complete=False)])
        self.assertTrue(cells['stat', 'CRAB', 'build', '1m']['note'].startswith('no complete W4m run'))
        self.assertIsNone(cells['stat', 'CRAB', 'build', '1m']['value'])

    def test_opt_waits_for_a_save_in_the_next_call_a_synchronous_arm_at_the_following_gate(self):
        overwrite = next(s['step'] for s in W4M_STEPS if (s['op'], s['path'], s['size']) == ('overwrite', 'build', '1m'))
        # As in the pilot: the controller service's run id is not the harness's, so tool_metrics left every
        # gate's and save's tool_key empty; each record still carries its call's native call id.
        opt = w4m_row('agentsfs', 'opt', gates=[dict(kind='before_tool_wait_finished', run_id='56f6eb23-1006', tool_key=None,
                                                     call_id='pi-c3-%d-fixture-1-tool' % (n + 1), blocking=metric(n * MS)) for n in range(1, 49)]
                      + [dict(kind='agentsfs.inference.overlap.admitted', call_id=None, tool_key=None, duration=metric(1))],
                      saves=[dict(run_id='56f6eb23-1006', tool_key=None, call_id='pi-c3-%d-fixture-1-tool' % n, duration=metric(100 * n * MS))
                             for n in range(1, 50)])
        values = figures.w4m_values(opt)
        self.assertEqual(values['save_wait_gate', 'build', '1m'][1][0], overwrite)    # the gate of call overwrite + 1
        self.assertEqual(values['background_save', 'build', '1m'][1][0], 100.0 * overwrite)
        keyed = w4m_row('agentsfs', 'opt', saves=[dict(tool_key=['s', n], call_id=None, duration=metric(n * MS)) for n in range(1, 50)])
        self.assertEqual(figures.w4m_values(keyed)['background_save', 'build', '1m'][1][0], 1.0 * overwrite)    # a tool key still counts
        # A synchronous arm: the gate that opened after each call, as reporting.w4m_gate_opens placed it (call 49's too; the
        # gate before call 1 and the one of a second prompt belong to no call).
        base = w4m_row('agentsfs', 'base', saves=[dict(tool_key=None, call_id='pi-c3-%d-fixture-1-tool' % n, duration=metric(MS)) for n in range(1, 50)],
                       gate_opens={str(n): n * MS for n in range(1, 50)})
        self.assertEqual(figures.w4m_values(base)['save_wait_gate', 'build', '1m'][1][0], overwrite)
        self.assertEqual(figures.w4m_values(base)['background_save', 'build', '1m'][1][0], 1.0)
        short = figures.w4m_values(w4m_row('agentsfs', 'base', gate_opens={'1': 5}))
        self.assertEqual(short['save_wait_gate', 'build', '1m'][2], 'no model gate opened after the call')
        self.assertEqual(figures.w4m_values(w4m_row('agentsfs', 'base'))['save_wait_gate', 'build', '1m'][2], 'no model gate order in the run record')
        self.assertEqual(figures.w4m_values(w4m_row('agentsfs', 'opt'))['background_save', 'data', '4k'][2], 'no native save record of the call')
        cells, _ = self.cells([w4m_row('crab'), w4m_row('contextfs')])
        for m in ('CRAB', 'ContextFS'):
            self.assertEqual((cells['background_save', m, 'data', '4k']['value'], cells['background_save', m, 'data', '4k']['note']),
                             (None, 'not applicable: no asynchronous save of its own'))
        # Opt's save wait is that gate wait for the call's own save, not the call's call_blocking (10 ms, the previous save's).
        self.assertEqual(values['save_wait', 'build', '1m'][1][0], overwrite)
        rename = next(s['step'] for s in W4M_STEPS if (s['op'], s['path'], s['size']) == ('rename', 'data', '4k'))
        self.assertEqual(values['save_wait_rename', 'data', '4k'][1][0], rename)
        self.assertEqual(figures.w4m_values(base)['save_wait', 'build', '1m'][1][0], 10.0)    # base: the call's own wait
        cells, _ = self.cells([opt], framework_adjusted=True)
        self.assertIn("Opt's next call's wait at the RegenFS gate", cells['save_wait', 'RegenFS-Opt', 'data', '4k']['note'])
        wait = cells['save_wait', 'RegenFS-Opt', 'build', '1m']
        self.assertEqual((wait['value'], wait['raw_value']), (statistics.median(values['save_wait', 'build', '1m'][1]),) * 2)

    def test_load_puts_each_run_record_on_its_row_and_no_run_makes_no_cells(self):
        row = w4m_row('nocp')
        record = dict(row.pop('w4m'), output=row['output'])
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'report.json'
            path.write_text(json.dumps(dict(trials=[row, dict(row, output='/raw/other')], w4=dict(w4m=[record]))))
            rows, _ = figures.load([path])
        self.assertEqual(rows[0]['w4m'], record)
        self.assertNotIn('w4m', rows[1])
        self.assertEqual(figures.w4m([dict(row, identity='w4:w4b2-fio')]), ([], []))
        self.assertEqual(figures.tables([], [])['w4m'], [])


if __name__ == '__main__':
    unittest.main()
