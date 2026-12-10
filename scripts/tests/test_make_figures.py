"""scripts/make-figures.py on a tiny selection: what it writes, and what it refuses."""
import contextlib
import csv
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
import warnings
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / 'make-figures.py'
spec = importlib.util.spec_from_file_location('make_figures', SCRIPT)
make = importlib.util.module_from_spec(spec)
spec.loader.exec_module(make)
from plots import draw, policy as policy_plots  # noqa: E402  (make-figures.py puts the checkout on the path)
COMMIT = '1234567890abcdef1234567890abcdef12345678'


def planned(cohort, index, identity, system):
    return dict(evaluation_campaign_id=cohort, index=index, identity=identity, system=system, arm=None, repeat=1,
                execution_state='planned', attempted=False, task_success=None, data={})


def report(path, *trials):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(dict(trials=list(trials))))


def native(directory, cohort, trial):
    """A stand-in for policy-summary.py's summarize_row: what the row directory would say of the run."""
    return dict(policy=trial['route_policy']['policy'], route_limit=trial['route_policy']['route_limit'], repeat=trial['repeat'], cohort=cohort,
                row=int(Path(directory).name), extra_mb=1.5, tool_seconds=99.0, raw_wait_p50_ms=1.0)


class MakeFigures(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.selection = self.root / 'selection' / 'out'
        report(self.selection / 'w1-main-20261026-1/report.json', planned('w1-main-20261026-1', 0, 'terminal-bench:a', 'nocp'))
        (self.selection / 'reports.txt').write_text('w1-main-20261026-1/report.json\n')
        (self.selection / 'selection.tsv').write_text(
            'cohort\trow\tmethod\tledger\tdecision\treason\tlayer\tsource_commit\n'
            'w1-main-20261026-1\t0\tNoCP\tfr174w1\tselected\tlatest approved run\tL1\t12345678\n'
            'w1-main-20261026-1\t0\tNoCP\tfr174w1b\tsuperseded\tsuperseded by run174w1\tL1\t12345678\n')
        state = mock.patch.object(make, 'checkout_state', return_value=(COMMIT, False))
        state.start()
        self.addCleanup(state.stop)

    def make(self, *extra, out='figures'):
        with contextlib.redirect_stdout(io.StringIO()):
            return make.main(['--selection', str(self.selection), '--out', str(self.root / out), *extra])

    def test_redraw_reads_plot_values_without_loading_reports(self):
        source = self.root / 'csv'
        source.mkdir()
        for name in ('fig1', 'fig2', 'fig3', 'fig5', 'fig6', 'restores', 'wait_breakdown', 'space_parts'):
            (source / (name + '.csv')).write_text('method,n,median,q1,x\nNoCP,3,0.0,,128k\n')
        (source / 'policy_points.csv').write_text('release,project,slots,policy,repeat,space_mb,tool_s\nhistorical,git,128,m2,3,25,700\n')
        with mock.patch.object(draw.main_figures, 'plot') as main, mock.patch.object(draw.policy, 'plot_policy') as draw_policy:
            draw.redraw(source, self.root / 'pdf')
        out, tables = main.call_args.args
        self.assertTrue(out.is_dir())
        self.assertEqual(tables['fig5'], [dict(method='NoCP', n=3, median=0.0, q1=None, x='128k')])
        self.assertTrue(draw_policy.called)
        self.assertEqual(draw_policy.call_args.args[1], [dict(release='historical', project='git', slots=128, policy='m2', repeat=3, space_mb=25, tool_s=700)])

    def test_the_selection_entry_writes_csvs_only(self):
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                make.main(['--csv-dir', str(self.root), '--out', str(self.root / 'pdf')])
        self.assertEqual(self.make(), 0)
        self.assertEqual([p.name for p in (self.root / 'figures').rglob('*') if p.suffix in ('.pdf', '.svg')], [])

    def test_policy_points_are_actual_runs_with_release_and_tool_failure_identity(self):
        def timed(cohort, task, success, index=0, **fields):
            run = planned(cohort, index, 'w4:w4a-' + task, 'agentsfs')
            run.update(arm='opt', attempted=True, acceptance='script_completed', task_success=True,
                       data=dict(tool_metrics=dict(tools=[dict(tool='edit', success=success, identity=dict(recoveryEpoch=0))])), **fields)
            return run
        failed = timed('w4d6-m2-r48', 'zstd', False, route_policy=dict(policy='m2', route_limit=48))
        measured = timed('w4d6-fifo-r16', 'git', True, index=3, route_policy=dict(policy='fifo', route_limit=16))
        timing = timed('w4-timing', 'git', True)    # a W4a timing run is not a route-policy point
        with mock.patch.object(make.figures, 'w4_meta', return_value=dict(provenance=dict(tools_after_step=[1]))):
            points = make.policy_observations([failed, measured, timing], 'v2')
        self.assertEqual([(r['release'], r['project'], r['slots'], r['policy'], r['repeat'], r['status']) for r in points],
                         [('v2', 'git', 16, 'fifo', 1, 'measured'), ('v2', 'zstd', 48, 'm2', 1, 'tool failure')])
        self.assertEqual((points[1]['error_tools'], points[1]['failed_steps']), ('edit', '1'))
        self.assertIsNone(points[0]['tool_s'])
        self.assertEqual((points[0]['task'], points[0]['cohort'], points[0]['row']), ('w4:w4a-git', 'w4d6-fifo-r16', 3))

    def test_policy_plot_keeps_release_gaps_and_uses_mean_only_for_six_slots(self):
        try:
            from matplotlib.figure import Figure
        except ImportError:
            self.skipTest('matplotlib is not installed')
        rows = [dict(release=release, project='git', slots=slots, policy='m2', repeat=repeat,
                     space_mb=space, tool_s=space*10, status='measured')
                for release, slots, repeat, space in [('historical', 32, 1, 77), ('historical', 64, 1, 88), ('historical', 128, 1, 99), ('policy', 16, 1, 2),
                    ('policy', 16, 2, 3), ('policy', 16, 3, 7), ('policy', 48, 1, 8)]]
        rows.extend(dict(release='policy', project='git', slots=16, policy='none', repeat=i,
                         space_mb=v, tool_s=v*10, status='measured') for i, v in enumerate((10,12,14),1))
        drawn = {}
        with warnings.catch_warnings(), mock.patch.object(Figure, 'savefig', autospec=True,
                side_effect=lambda figure, path, **_: drawn.setdefault(Path(path).name, figure)):
            warnings.simplefilter('ignore')
            policy_plots.plot_policy(self.root, rows)
        self.assertEqual(set(drawn), {'policy-historical.pdf', 'policy-historical.svg', 'policy.pdf', 'policy.svg'})
        old, = [line for line in drawn['policy-historical.pdf'].axes[1].lines if line.get_label() == 'M2']    # fmt, git, ripgrep, zstd
        self.assertEqual(list(old.get_xdata()), [32, 64, 128])
        self.assertGreater(drawn['policy-historical.pdf'].axes[1].get_ylim()[1], 99)
        fresh = drawn['policy.pdf'].axes
        # A row per project (fmt, git, ripgrep, zstd): tool time against None, then retained space.
        self.assertEqual(len(fresh), 8)
        timing, = [line for line in fresh[2].lines if line.get_label() == 'M2']    # a row per project (fmt, git, ...): time, then space
        line, = [line for line in fresh[3].lines if line.get_label() == 'M2']
        nudge = (3 - 1.5) * policy_plots.POLICY_NUDGE    # M2 is the fourth of four policies here, set a little to the right
        self.assertEqual([round(x - nudge, 6) for x in line.get_xdata()], [16, 32, 48, 64, 80, 128])
        self.assertAlmostEqual(list(line.get_ydata())[0], .004)
        # M2's tool times 20, 30, 70 s over None's 100, 120, 140 s of the same repeats: ratios 0.2, 0.25, 0.5.
        mean = (0.2 + 0.25 + 0.5) / 3
        self.assertAlmostEqual(list(timing.get_ydata())[0], mean)
        self.assertTrue(all(str(timing.get_ydata()[i]) == 'nan' for i in range(1, 6)))    # 48 slots has no None
        self.assertTrue(all(str(line.get_ydata()[i]) == 'nan' for i in (1, 3, 4, 5)))
        # Time linear, space log.
        self.assertEqual([axis.get_yscale() for axis in fresh], ['linear', 'log'] * 4)
        # git's range spans its own ratios, M2's mean and None's 1, with a margin of 8% of the span on either side.
        self.assertEqual(tuple(round(v, 9) for v in fresh[2].get_ylim()), (round(mean - 0.08 * (1 - mean), 9), round(1 + 0.08 * (1 - mean), 9)))
        # Four policy means a panel and no zero reference, per-point bars or repeat-spread bar.
        policy_lines = lambda axis: [line for line in axis.lines if not line.get_label().startswith('_')]
        self.assertTrue(all(len(policy_lines(axis)) == 4 for axis in fresh))
        self.assertNotIn('_spread', [line.get_label() for axis in fresh for line in axis.lines])
        self.assertTrue(all(not axis.collections for axis in fresh))

    def test_six_capacity_release_draws_pocos_first_window_with_five_policies(self):
        #  Fig 5 adds the Poco replays (w4d6-poco/; window k is P<k> in the figure, W<k> names workloads) and
        # LRU-write; the pilot is no cell. The CSV keeps the task's own name.
        try:
            from matplotlib.figure import Figure
        except ImportError:
            self.skipTest('matplotlib is not installed')
        def timed(cohort, identity, policy):
            r = planned(cohort, 0, identity, 'agentsfs')
            r.update(arm='opt', attempted=True, acceptance='script_completed', task_success=True, output='/a/p179a/results/%s/0' % cohort,
                     route_policy=dict(policy=policy, route_limit=16),
                     data=dict(tool_metrics=dict(tools=[dict(tool='edit', success=True, identity=dict(recoveryEpoch=0))])))
            return r
        policies = ('none', 'fifo', 'lru', 'lru-write', 'm2')
        rows = [timed('w4p1-%s-r16-20261114-1' % p, 'w4:w4d-poco-w1', p) for p in policies] + [
            timed('w4p3-m2-r16-20261114-1', 'w4:w4d-poco-w3', 'm2'), timed('w4pp-m2-r128-20261114-1', 'w4:w4d-poco-w1', 'm2'),
            timed('w4d6-lru-write-r16-20261111-1', 'w4:w4a-git', 'lru-write')]
        with mock.patch.object(make.figures, 'w4_meta', return_value=dict(provenance=dict(tools_after_step=[1]))):
            points = make.policy_observations(rows, 'policy')
        self.assertEqual(sorted((p['project'], p['task'], p['policy'], p['cohort'], p['status']) for p in points), sorted(
            [('poco-w1', 'w4:w4d-poco-w1', p, 'w4p1-%s-r16-20261114-1' % p, 'measured') for p in policies]
            + [('git', 'w4:w4a-git', 'lru-write', 'w4d6-lru-write-r16-20261111-1', 'measured')]))    # w4p3- is no cell since 
        for point in points:
            point['space_mb'] = 1000.0
        drawn = {}
        with warnings.catch_warnings(), mock.patch.object(Figure, 'savefig', autospec=True,
                side_effect=lambda figure, path, **_: drawn.setdefault(Path(path).name, figure)):
            warnings.simplefilter('ignore')
            policy_plots.plot_policy(self.root, points)
        axes = drawn['policy.pdf'].axes
        # A row per project: the four W4a projects, then Poco (its first window); each panel draws the five policies.
        self.assertEqual([axes[2 * i].get_ylabel().split('\n')[0] for i in range(5)], ['fmt', 'git', 'ripgrep', 'zstd', 'Poco'])
        self.assertEqual(len(axes), 10)
        self.assertEqual([line.get_label() for line in axes[8].lines], ['None', 'FIFO', 'LRU', 'LRU-size', 'M2'])
        self.assertEqual([line.get_ydata()[0] for line in axes[9].lines if line.get_label() == 'LRU'], [1.0])

    def test_six_capacity_figure_draws_time_against_none_and_absolute_space_in_fig2s_style_and_order(self):
        # (user): the tool time as the ratio to None of the same capacity and repeat on the linear range of
        # its own ratios, the retained space in absolute values on its own log range as in Fig 2; the key reads None,
        # FIFO, LRU, LRU-size, M2.
        try:
            from matplotlib.figure import Figure
        except ImportError:
            self.skipTest('matplotlib is not installed')
        space = dict(none=100.0, fifo=99.0, lru=99.5, m2=98.0)
        rows = [dict(release='policy', project='git', slots=slots, policy=policy, repeat=repeat, ledger='sx173a',
                     space_mb=space.get(policy, 300.0), tool_s=100.0 + repeat, status='measured')
                for slots in policy_plots.POLICY_SLOTS for policy in policy_plots.POLICY_STYLES for repeat in (1, 2, 3)]
        drawn = {}
        with warnings.catch_warnings(), mock.patch.object(Figure, 'savefig', autospec=True,
                side_effect=lambda figure, path, **_: drawn.setdefault(Path(path).name, figure)):
            warnings.simplefilter('ignore')
            policy_plots.plot_policy(self.root, rows)
        figure = drawn['policy.pdf']
        timed, spaced = figure.axes[2], figure.axes[3]    # git's row (after fmt's): tool time, then retained growth
        self.assertEqual((timed.get_yscale(), spaced.get_yscale()), ('linear', 'log'))
        self.assertEqual({round(y, 6) for line in timed.lines if not line.get_label().startswith('_') for y in line.get_ydata()}, {1.0})
        self.assertEqual([line for line in timed.lines if line.get_label().startswith('_')], [])    # no repeat-spread bar
        self.assertEqual({line.get_label(): line.get_ydata()[0] for line in spaced.lines if not line.get_label().startswith('_')}, {'None': 0.1, 'FIFO': 0.099, 'LRU': spaced.get_ylim()[1], 'LRU-size': 0.0995, 'M2': 0.098})    # LRU: at the top edge, see below
        # git's retained growth gets a linear inset over 48-128 slots without LRU, every policy point beside the
        # capacity included; the tool time gets none.
        inset, = spaced.child_axes
        self.assertEqual(timed.child_axes, [])
        self.assertEqual(sorted(line.get_ydata()[0] for line in inset.lines), [0.098, 0.099, 0.0995, 0.1])
        # (user): each curve is drawn whole and cut at the inset's frame, so its line comes in from 32 slots;
        # the inset itself still shows 48, 64, 80 and 128.
        self.assertTrue(all(len(line.get_xdata()) == len(policy_plots.POLICY_SLOTS) for line in inset.lines))
        self.assertEqual([round(x, 1) for x in inset.get_xlim()], [40.1, 131.9])    # five slots towards 32, none past 128
        self.assertEqual(list(inset.get_xticks()), [48, 64, 80, 128])
        # LRU's 0.3 GB stands far above the rest (0.1 GB): the axis keeps to the rest and marks it at the top with its value.
        self.assertLess(spaced.get_ylim()[1], 0.3)
        # (user): the rest fills the panel under the room the arrows and values take, on a few plain ticks.
        low, high = spaced.get_ylim()
        self.assertTrue(0.0975 < low < 0.098 and 0.1 < high < 0.101)
        self.assertEqual([t.get_text() for t in spaced.get_yticklabels() if low <= t.get_position()[1] <= high], ['0.098', '0.099', '0.100'])
        self.assertIn('0.3', [t.get_text() for t in spaced.texts])
        self.assertEqual([t.get_text() for t in figure.legends[0].get_texts()], ['None', 'FIFO', 'LRU', 'LRU-size', 'M2'])
        self.assertEqual([line.get_linestyle() for line in spaced.lines if not line.get_label().startswith('_')], ['--', '-.', '--', ':', '-'])

    def test_the_tool_time_axis_breaks_over_an_empty_band_between_two_groups_of_curves(self):
        # (user): git's LRU runs 8-11% above the other policies and the empty band between them took most
        # of the panel, so the axis breaks over it. A curve that crosses the band keeps the axis whole.
        try:
            from matplotlib.figure import Figure
        except ImportError:
            self.skipTest('matplotlib is not installed')

        def timed(lru):
            # None at 100 s, LRU as given, the other policies within 1 s of None.
            seconds = lambda policy, k: {'none': 100.0, 'lru-write': lru[k]}.get(policy, 99.0 + k % 3)
            rows = [dict(release='policy', project='git', slots=slots, policy=policy, repeat=repeat, ledger='sx173a',
                         space_mb=100.0, tool_s=seconds(policy, k), status='measured')
                    for k, slots in enumerate(policy_plots.POLICY_SLOTS) for policy in policy_plots.POLICY_STYLES for repeat in (1, 2, 3)]
            drawn = {}
            with warnings.catch_warnings(), mock.patch.object(Figure, 'savefig', autospec=True,
                    side_effect=lambda figure, path, **_: drawn.setdefault(Path(path).name, figure)):
                warnings.simplefilter('ignore')
                policy_plots.plot_policy(self.root, rows)
            return drawn['policy.pdf'].axes[2]    # git's tool time

        broken = timed([108.0, 109.0, 110.0, 109.0, 108.0, 111.0])
        self.assertEqual(broken.get_yscale(), 'function')
        low, high = broken.get_ylim()
        self.assertTrue(low < 0.99 and high > 1.11)    # both groups on the axis, with a margin
        self.assertTrue(all(t < 1.02 or t > 1.07 for t in broken.get_yticks()))    # no tick in the band
        place = lambda y: broken.transAxes.inverted().transform(broken.transData.transform((16, y)))[1]
        self.assertLess(place(1.08) - place(1.01), 0.3)    # the band 1.01..1.08, 58% of the range, on under 30% of the axis
        self.assertEqual(len([line for line in broken.lines if line.get_label() == '_break']), 6)    # either side: the open frame, two marks
        crossing = timed([108.0, 100.0, 110.0, 109.0, 108.0, 111.0])    # LRU at None's time once: its curve crosses the band
        self.assertEqual(crossing.get_yscale(), 'linear')
        self.assertEqual([line for line in crossing.lines if line.get_label().startswith('_')], [])

    def test_fmts_inset_spreads_64_and_80_slots_without_lru_and_the_panel_writes_no_equal_tail(self):
        # (user): at 64 slots the policies but LRU lie within 0.3 MB of the 80-slot value; an inset over 64-80 only.
        # (user): the panel no longer writes that every policy retains the same from 80 slots on.
        try:
            from matplotlib.figure import Figure
        except ImportError:
            self.skipTest('matplotlib is not installed')
        at_64 = dict(none=57.26, fifo=57.26, lru=57.26, m2=57.11, **{'lru-write': 65.72})
        rows = [dict(release='policy', project='fmt', slots=slots, policy=policy, repeat=repeat, ledger='sx173a',
                     space_mb=200.0 - slots if slots < 64 else at_64[policy] if slots == 64 else 56.96, tool_s=500.0, status='measured')
                for slots in policy_plots.POLICY_SLOTS for policy in policy_plots.POLICY_STYLES for repeat in (1, 2, 3)]
        drawn = {}
        with warnings.catch_warnings(), mock.patch.object(Figure, 'savefig', autospec=True,
                side_effect=lambda figure, path, **_: drawn.setdefault(Path(path).name, figure)):
            warnings.simplefilter('ignore')
            policy_plots.plot_policy(self.root, rows)
        spaced = drawn['policy.pdf'].axes[1]    # fmt's row: tool time, then retained growth
        inset, = spaced.child_axes
        at = policy_plots.POLICY_SLOTS.index(64)
        self.assertEqual(sorted(round(line.get_ydata()[at], 5) for line in inset.lines), [0.05711, 0.05726, 0.05726, 0.05726])    # no LRU
        self.assertEqual(list(spaced.texts), [])
        # (user): a curve's line comes in from its 48-slot point, far above the inset's range, and leaves
        # towards 128 slots; the inset's range stays that of the points at 64 and 80 slots.
        self.assertTrue(all(len(line.get_xdata()) == len(policy_plots.POLICY_SLOTS) for line in inset.lines))
        self.assertEqual([round(x, 1) for x in inset.get_xlim()], [56.1, 87.9])    # five slots towards 48 and towards 128
        low, high = inset.get_ylim()
        self.assertTrue(0.0569 < low < 0.05696 and 0.05726 < high < 0.0574)
        # The two capacities are ticks; their labels are set against the inset's sides, inside its width.
        self.assertEqual(list(inset.get_xticks()), [64, 80])
        self.assertEqual([t.get_text() for t in inset.get_xticklabels()], ['', ''])
        self.assertEqual([(t.get_text(), t.xy, t.get_horizontalalignment()) for t in inset.texts], [('64', (0, 0), 'left'), ('80', (1, 0), 'right')])
        # The zoomed box lies below the inset and ends left of its right side: one connector, to the lower left corner,
        # where no tick label of the inset lies.
        self.assertEqual([c.get_visible() for c in inset.zoom_marks.connectors], [True, False, False, False])

    def test_the_insets_tick_labels_lie_on_no_curve_of_their_panel_and_inside_its_frame(self):
        # (user): git's and zstd's inset labels lay on the panels' curves, ripgrep's on the frame. With the
        # published points: every label of an inset is clear of its panel's lines and markers and inside the panel.
        try:
            from matplotlib.backends.backend_agg import FigureCanvasAgg
            from matplotlib.figure import Figure
            import numpy
        except ImportError:
            self.skipTest('matplotlib is not installed')
        with (SCRIPT.parents[1] / 'results/figures/policy_points.csv').open(newline='') as stream:
            rows = [{k: draw.plot_value(v) for k, v in r.items()} for r in csv.DictReader(stream)]
        drawn = {}
        with warnings.catch_warnings(), mock.patch.object(Figure, 'savefig', autospec=True,
                side_effect=lambda figure, path, **_: drawn.setdefault(Path(path).name, figure)):
            warnings.simplefilter('ignore')
            policy_plots.plot_policy(self.root, rows)
        figure = drawn['policy.pdf']
        canvas = FigureCanvasAgg(figure)    # the figure was closed after its save
        canvas.draw()
        renderer, point = canvas.get_renderer(), figure.dpi / 72
        insets = [(panel, inset) for panel in figure.axes for inset in panel.child_axes]
        self.assertEqual(len(insets), len(policy_plots.POLICY_SPACE_INSETS))
        for panel, inset in insets:
            frame = panel.get_window_extent(renderer)
            path = []    # (x, y, half width) along every line of the panel, and at its markers
            for line in panel.lines:
                at = line.get_transform().transform(numpy.column_stack([numpy.asarray(line.get_xdata(), float), numpy.asarray(line.get_ydata(), float)]))
                for a, b in zip(at[:-1], at[1:]):
                    if numpy.isfinite(a).all() and numpy.isfinite(b).all():
                        path += [(*(a + t * (b - a)), line.get_linewidth() / 2 * point) for t in numpy.linspace(0, 1, 200)]
                path += [(x, y, (line.get_markersize() / 2 + line.get_markeredgewidth()) * point) for x, y in at if numpy.isfinite((x, y)).all()]
            low, high = inset.get_ylim()
            labels = [t for t in inset.get_xticklabels() + inset.texts if t.get_text()]
            labels += [t for t in inset.get_yticklabels() if t.get_text() and low <= t.get_position()[1] <= high]
            self.assertGreater(len(labels), 3)
            for label in labels:
                box = label.get_window_extent(renderer)
                clear = min(numpy.hypot(max(box.x0 - x, 0, x - box.x1), max(box.y0 - y, 0, y - box.y1)) - half for x, y, half in path)
                self.assertGreater(clear, 0.5 * point, label.get_text())
                self.assertTrue(frame.x0 < box.x0 and box.x1 < frame.x1 and frame.y0 < box.y0 and box.y1 < frame.y1, label.get_text())

    def test_a_ratio_to_none_pairs_the_same_repeat_host_and_source_and_skips_flagged_runs(self):
        row = lambda policy, repeat, tool, host='cs1', status='measured': dict(project='git', slots=16, policy=policy, repeat=repeat,
                                                                             tool_s=tool, host=host, source_commit='a' * 40, status=status)
        own = [row('none', 1, 100.0), row('none', 2, 200.0), row('none', 3, 50.0, status='tool failure'),
               row('m2', 1, 110.0), row('m2', 2, 180.0), row('m2', 3, 60.0), row('m2', 4, 60.0)]
        self.assertEqual(policy_plots.policy_time_ratios(own, 'm2', 16), [1.1, 0.9])    # repeat 3's None is flagged, 4 has none
        self.assertEqual(policy_plots.policy_time_ratios(own, 'none', 16), [1.0, 1.0])
        self.assertEqual(policy_plots.policy_time_ratios(own, 'm2', 32), [])
        own.append(row('fifo', 1, 100.0, host='cs2'))
        with self.assertRaisesRegex(ValueError, 'same host and source commit'):
            policy_plots.policy_time_ratios(own, 'fifo', 16)

    def test_policy_coverage_counts_each_run_once_when_hosts_share_a_batch_and_its_row_numbers(self):
        # One batch run on two hosts numbers its rows from 0 on each: both runs count, a run listed twice once, and a
        # batch and row of the main list never again.
        def ran_row(cohort, index, host, ledger):
            row = planned(cohort, index, 'w4:w4a-git', 'agentsfs')
            row.update(attempted=True, data=dict(tool_metrics={}), run=dict(host=host, ledger=ledger),
                       output='/w/%s/results/%s/%d' % (ledger, cohort, index))
            return row
        a, b = ran_row('policy-none-c16', 0, 'cs1', 'l1'), ran_row('policy-none-c16', 0, 'cs2', 'l2')
        report(self.root / 'p/one.json', a, b, planned('policy-none-c16', 1, 'w4:w4a-git', 'agentsfs'))
        report(self.root / 'p/two.json', a, ran_row('w1-main-20261026-1', 0, 'cs3', 'l3'))
        out = self.root / 'coverage'
        out.mkdir()
        (out / 'framework_coverage.csv').write_text('cohort,row,task,method\nw1-main-20261026-1,0,terminal-bench:a,NoCP\n')
        audit = lambda row: (row, dict(cohort=row['evaluation_campaign_id'], row=row['index'], task=row['identity'], method='RegenFS-Opt'))
        with mock.patch('figure_adjustments.adjust_row', side_effect=audit):
            make.include_policy_coverage(out, [self.root / 'p/one.json', self.root / 'p/two.json'])
        with (out / 'framework_coverage.csv').open() as fp:
            rows = [(r['cohort'], r['row']) for r in csv.DictReader(fp)]
        self.assertEqual(rows, [('w1-main-20261026-1', '0'), ('policy-none-c16', '0'), ('policy-none-c16', '0')])

    def test_six_slot_reports_of_the_selection_write_only_actual_points_with_their_run_records(self):
        # The six-capacity rows run as their reruns (d33-six-fair), each in its d33-six row's place.
        run = planned('w4d6-none-r16', 0, 'w4:w4a-git', 'agentsfs')
        run.update(arm='opt', attempted=True, task_success=False, route_policy=dict(policy='none', route_limit=16), output='/w/l9/results/w4d6-none-r16/0',
                   run=dict(entry='policy.git.none.c16.r1', host='cs9', ledger='l9', started='2026-11-14T00:00:00+00:00', source_commit='a' * 40),
                   data=dict(tool_metrics=dict(tools=[dict(tool='edit', success=False, identity=dict(recoveryEpoch=0))])))
        report(self.selection / 'w4d6-none-r16/report.json', run)
        (self.selection / 'reports-policy.txt').write_text('w4d6-none-r16/report.json\n')
        with mock.patch.object(make, 'policy_summary') as summary, mock.patch.object(make, 'include_policy_coverage'):
            summary.return_value.summarize_row.side_effect = native
            self.assertEqual(self.make(), 0)
        with (self.root / 'figures/policy_points.csv').open() as fp:
            point, = list(csv.DictReader(fp))
        self.assertEqual((point['release'], point['project'], point['slots'], point['status'], point['host']),
                         ('policy', 'git', '16', 'tool failure', 'cs9'))
        self.assertEqual(point['tool_s'], '')
        # policy_native.csv: the run's row directory through summarize_row, with the observation's own columns over it.
        with (self.root / 'figures/policy_native.csv').open() as fp:
            reader = csv.DictReader(fp)
            self.assertEqual(tuple(reader.fieldnames), make.POLICY_NATIVE_COLUMNS)
            row, = list(reader)
        self.assertEqual((row['cohort'], row['row'], row['policy'], row['extra_mb'], row['release'], row['task'], row['tool_seconds']),
                         ('w4d6-none-r16', '0', 'none', '1.5', 'policy', 'w4:w4a-git', ''))
        self.assertEqual(summary.return_value.summarize_row.call_args.args[0], Path('/w/l9/results/w4d6-none-r16/0'))

    def test_pocos_route_policy_runs_are_six_slot_points_beside_the_w4a_projects(self):
        # Poco's first window is a six-slot cell beside the W4a projects. Since (user) the catalog's policy block holds
        # it (batches policy-<policy>-c<limit>); the published runs ran in the batches w4d6-<policy>-r<limit> and Poco's own
        # w4p-<policy>-r<limit>, and select gives them the catalog's entry ids. select lists all in reports-policy.txt, the one
        # list the route-policy summary reads.
        def run(batch, identity, policy, entry):
            r = planned(batch, 0, identity, 'agentsfs')
            r.update(arm='opt', attempted=True, acceptance='script_completed', task_success=True, route_policy=dict(policy=policy, route_limit=16),
                     output='/w/l9/results/%s/0' % batch,
                     run=dict(entry=entry, host='cs9', ledger='l9', started='2026-11-16T00:00:00+00:00', source_commit='a' * 40),
                     data=dict(tool_metrics=dict(tools=[dict(tool='edit', success=True, identity=dict(recoveryEpoch=0))])))
            return r
        report(self.selection / 'w4d6-none-r16/report.json', run('w4d6-none-r16', 'w4:w4a-git', 'none', 'policy.git.none.c16.r1'))
        report(self.selection / 'w4p-lru-write-r16/report.json', run('w4p-lru-write-r16', 'w4:w4d-poco-w1', 'lru-write', 'policy.poco.lru-write.c16.r1'))
        report(self.selection / 'policy-m2-c16/report.json', run('policy-m2-c16', 'w4:w4d-poco-w1', 'm2', 'policy.poco.m2.c16.r1'))
        (self.selection / 'reports-policy.txt').write_text('w4d6-none-r16/report.json\nw4p-lru-write-r16/report.json\npolicy-m2-c16/report.json\n')
        with mock.patch.object(make, 'policy_summary') as summary, mock.patch.object(make, 'include_policy_coverage') as coverage, \
                mock.patch.object(make.figures, 'w4_meta', return_value=dict(provenance=dict(tools_after_step=[1]))):
            summary.return_value.summarize_row.side_effect = native
            self.assertEqual(self.make(), 0)
        with (self.root / 'figures/policy_native.csv').open() as fp:
            self.assertEqual(sorted((r['project'], r['cohort']) for r in csv.DictReader(fp)),
                             [('git', 'w4d6-none-r16'), ('poco-w1', 'policy-m2-c16'), ('poco-w1', 'w4p-lru-write-r16')])
        batches = ['w4d6-none-r16', 'w4p-lru-write-r16', 'policy-m2-c16']
        argv = summary.return_value.main.call_args.args[0]
        self.assertEqual([Path(argv[i + 1]).parent.name for i, a in enumerate(argv) if a == '--selected'], batches)
        self.assertEqual([path.parent.name for path in coverage.call_args.args[1]], batches)
        with (self.root / 'figures/policy_points.csv').open() as fp:
            points = list(csv.DictReader(fp))
        self.assertEqual(sorted((p['release'], p['project'], p['task'], p['policy'], p['cohort'], p['status']) for p in points),
                         [('policy', 'git', 'w4:w4a-git', 'none', 'w4d6-none-r16', 'measured'),
                          ('policy', 'poco-w1', 'w4:w4d-poco-w1', 'lru-write', 'w4p-lru-write-r16', 'measured'),
                          ('policy', 'poco-w1', 'w4:w4d-poco-w1', 'm2', 'policy-m2-c16', 'measured')])
        manifest = json.loads((self.root / 'figures/outputs.manifest').read_text())
        self.assertIn(str(self.selection / 'reports-policy.txt'), [entry['path'] for entry in manifest['inputs']])

    def test_the_catalogs_route_policy_entries_are_the_published_six_slot_grid(self):
        # The policy block is the 450 cells of the six-slot release: W4a's four projects and Poco's first window (one block since
        # ), six capacities, five policies, three repeats, as results/figures/policy_points.csv holds them.
        import experiments
        cells = {(make.policy_project(dict(identity=e['task'])), e['capacity'], e['policy'], e['repeat'])
                 for e in experiments.Catalog().entries.values() if e['block'] == 'policy'}
        with (SCRIPT.parents[1] / 'results/figures/policy_points.csv').open(newline='') as fp:
            published = {(r['project'], int(r['slots']), r['policy'], int(r['repeat'])) for r in csv.DictReader(fp) if r['release'] == 'policy'}
        self.assertEqual(len(cells), 450)
        self.assertEqual(cells, published)
        self.assertTrue(all(project in make.POLICY_PROJECTS + make.POLICY_POCO for project, *_ in cells))

    def test_policy_native_takes_each_observations_run_and_stops_on_a_run_it_cannot_place(self):
        def trial(cohort, host, policy='m2'):
            return dict(evaluation_campaign_id=cohort, index=3, repeat=2, route_policy=dict(policy=policy, route_limit=48),
                        output='/w/l1/results/%s/3' % cohort, run=dict(host=host))
        point = dict(cohort='w4d6-m2-r48', row=3, ledger='l1', host='cs8', policy='m2', slots=48, repeat=2, release='policy', task='w4:w4a-git',
                     recorded_task='w4:w4a-git', project='git', wait_p95_ms=4.0, tool_s=20.0, raw_wait_p95_ms=5.0, raw_tool_s=21.0, time_basis='adjusted')
        # The run of the observation's host, though another host's run has the same batch, row and ledger name.
        rows = make.policy_native([point], [trial('w4d6-m2-r48', 'cs9'), trial('w4d6-m2-r48', 'cs8')], summarize=native)
        self.assertEqual(list(rows[0]), list(make.POLICY_NATIVE_COLUMNS))
        self.assertEqual({k: rows[0][k] for k in ('cohort', 'row', 'extra_mb', 'tool_seconds', 'raw_tool_seconds', 'wait_p95_ms', 'project', 'routes_max')},
                         dict(cohort='w4d6-m2-r48', row=3, extra_mb=1.5, tool_seconds=20.0, raw_tool_seconds=21.0, wait_p95_ms=4.0, project='git', routes_max=None))
        self.assertNotIn('raw_wait_p50_ms', rows[0])    # summarize_row gives more than the table keeps
        with self.assertRaisesRegex(SystemExit, 'no run for the observation'):
            make.policy_native([dict(point, host='cs7')], [trial('w4d6-m2-r48', 'cs8')], summarize=native)
        with self.assertRaisesRegex(SystemExit, 'disagrees with the observation: w4d6-m2-r48 row 3: policy'):
            make.policy_native([point], [trial('w4d6-m2-r48', 'cs8', policy='fifo')], summarize=native)

    def test_the_w1_long_runs_of_the_selection_are_a_table(self):
        report(self.selection / 'w1-long/report.json', dict(planned('w1-long', 0, 'frontier-swe:lua', 'nocp'), attempted=True, data=dict(x=1)))
        report(self.selection / 'w4-timing/report.json', planned('w4-timing', 0, 'w4:w4a-git', 'nocp'))
        (self.selection / 'reports.txt').write_text('w1-main-20261026-1/report.json\nw1-long/report.json\nw4-timing/report.json\n')
        with mock.patch.object(make.figures, 'main'), \
                mock.patch.object(make.figures, 'w1_long_space', return_value=[dict(method='NoCP', task='frontier-swe:lua', calls=4, total_gb=2.0, per_call_mb=500.0)]) as table:
            self.assertEqual(self.make(), 0)
        self.assertEqual([(r['evaluation_campaign_id'], r['index']) for r in table.call_args.args[0]], [('w1-long', 0)])    # the runs of the W1 reports
        self.assertEqual((self.root / 'figures/w1_long_space.csv').read_text(), 'method,task,calls,total_gb,per_call_mb\nNoCP,frontier-swe:lua,4,2.0,500.0\n')

    def test_six_slot_pairs_need_one_host_and_source_not_one_ledger(self):
        def point(policy, ledger, host='cs9', commit='a'):
            return dict(project='git', slots=16, policy=policy, repeat=1, status='measured', space_mb=10.0 if policy == 'none' else 9.0,
                        ledger=ledger, host=host, source_commit=commit)
        self.assertAlmostEqual(*make.policy_paired_change([point('none', 'l1'), point('m2', 'l2')], 'git', 16, 'm2', 'space_mb'), 10.0)
        for other in (point('m2', 'l1', host='cs8'), point('m2', 'l1', commit='b')):
            with self.assertRaisesRegex(ValueError, 'same host, source commit and repeat'):
                make.policy_paired_change([point('none', 'l1'), other], 'git', 16, 'm2', 'space_mb')
        unrecorded = lambda policy, ledger: dict(point(policy, ledger), host=None, source_commit=None)
        with self.assertRaisesRegex(ValueError, 'same host'):
            make.policy_paired_change([unrecorded('none', 'l1'), unrecorded('m2', 'l2')], 'git', 16, 'm2', 'space_mb')

    def test_it_writes_the_tables_the_selections_own_tables_and_a_manifest_of_every_input_and_output(self):
        self.assertEqual(self.make(), 0)
        out = self.root / 'figures'
        self.assertTrue((out / 'table3.csv').is_file())
        self.assertEqual((out / 'selection/selection.tsv').read_bytes(), (self.selection / 'selection.tsv').read_bytes())
        self.assertFalse((out / 'layers.csv').exists())
        manifest = json.loads((out / 'outputs.manifest').read_text())
        self.assertEqual((manifest['commit'], manifest['dirty']), (COMMIT, False))
        inputs = {Path(entry['path']).relative_to(self.selection.resolve()).as_posix(): entry['sha256'] for entry in manifest['inputs']}
        self.assertEqual(set(inputs), {'reports.txt', 'w1-main-20261026-1/report.json', 'selection.tsv'})
        self.assertEqual(inputs['w1-main-20261026-1/report.json'],
                         hashlib.sha256((self.selection / 'w1-main-20261026-1/report.json').read_bytes()).hexdigest())
        outputs = {entry['path']: entry['sha256'] for entry in manifest['outputs']}
        self.assertEqual(outputs['table3.csv'], hashlib.sha256((out / 'table3.csv').read_bytes()).hexdigest())
        self.assertNotIn('outputs.manifest', outputs)
        self.assertEqual(manifest['notes'], ['policy: the selection lists no route-policy report, so no route-policy output'])

    def test_table1_and_the_policy_reports_come_from_the_selection(self):
        # User decision: Table 1 is the selection's own repeat-1 NoCP rows of W1.
        ran = planned('w1-main-20261026-1', 5, 'terminal-bench:b', 'nocp')
        ran.update(execution_state='completed', attempted=True, task_success=True,
                   data=dict(native_total_ledger=dict(tools=7), whole_trial_timing=dict(begin_monotonic_ns=0, end_monotonic_ns=3 * 10**9)))
        report(self.selection / 'w1-main-20261026-1/report.json', planned('w1-main-20261026-1', 0, 'terminal-bench:a', 'nocp'), ran)
        report(self.selection / 'w4d6-lru-r128/report.json', planned('w4d6-lru-r128', 0, 'w4:w4a-git', 'agentsfs'))
        (self.selection / 'reports-policy.txt').write_text('w4d6-lru-r128/report.json\n')
        self.assertEqual(self.make(), 0)
        out = self.root / 'figures'
        with (out / 'table1.csv').open() as stream:
            entries = list(csv.DictReader(stream))
        self.assertEqual([(r['task'], r['status'], r['seconds'], r['raw_seconds']) for r in entries],
                         [('terminal-bench:a', 'not run', '', ''),
                          ('terminal-bench:b', 'completed', '', '3.0')])
        self.assertTrue(all('measured framework' in r['time_basis'] for r in entries))
        self.assertTrue((out / 'policy_runs.csv').is_file() and (out / 'policy_runs.md').is_file())
        manifest = json.loads((out / 'outputs.manifest').read_text())
        self.assertEqual(manifest['notes'], [])

    def test_an_empty_policy_list_is_a_note(self):
        (self.selection / 'reports-policy.txt').write_text('')
        self.assertEqual(self.make(), 0)
        manifest = json.loads((self.root / 'figures/outputs.manifest').read_text())
        self.assertEqual(manifest['notes'], ['policy: the selection lists no route-policy report, so no route-policy output'])

    def test_it_refuses_an_existing_output_a_missing_report_and_a_dirty_checkout(self):
        (self.root / 'figures').mkdir()
        with self.assertRaisesRegex(SystemExit, 'use a new directory'):
            self.make()
        (self.selection / 'reports.txt').write_text('w1-main-20261026-1/report.json\nw1-gone/report.json\n')
        with self.assertRaisesRegex(SystemExit, 'names reports that do not exist'):
            self.make(out='other')
        (self.selection / 'reports.txt').write_text('w1-main-20261026-1/report.json\n')
        with mock.patch.object(make, 'checkout_state', return_value=(COMMIT, True)):
            with self.assertRaisesRegex(SystemExit, 'uncommitted changes'):
                self.make(out='third')
            self.assertEqual(self.make('--allow-dirty', out='fourth'), 0)
        self.assertIs(json.loads((self.root / 'fourth/outputs.manifest').read_text())['dirty'], True)


if __name__ == '__main__':
    unittest.main()
