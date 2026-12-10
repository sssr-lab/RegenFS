"""Fig 5 of the paper (file policy) and the historical route-policy figure (policy-historical), from policy_points.csv:
plot_policy(out, rows). The projects, capacities and policies here, in the figures' order and names, are also the
route-policy observations scripts/make-figures.py writes."""
import collections
import math
import statistics

from . import common

POLICY_PROJECTS = ('fmt', 'git', 'ripgrep', 'zstd')    # the figures' order, then Poco
# The Poco replays (in the catalog's policy block since, batches policy-<policy>-c<limit>; the published runs ran
# as w4p-<policy>-r<limit> and before that w4p<window>-*; the pilot w4pp-* is no cell). The figure names window 1 Poco;
# the CSV keeps the task's name (poco-w1).
POLICY_POCO = ('poco-w1',)    # only Poco's first window is a cell; w4p2-/w4p3- runs are left out
POLICY_LABELS = {'poco-w1': 'Poco'}
POLICY_SLOTS = (16, 32, 48, 64, 80, 128)
# In the figures' order and names: None, FIFO, LRU (policy lru-write: most recent producer write first),
# LRU-size (policy lru: the same order, admitting a candidate only when it is larger than its victims), M2. Each keeps its own line style.
# The colours are the main figures': M2 in RegenFS's teal, None in NoCP's grey, the others in the
# baselines' blue, purple and amber.
POLICY_STYLES = {'none': (common.COLOURS['NoCP'], 'o', 'None'), 'fifo': (common.COLOURS['BranchFS'], 's', 'FIFO'),
              'lru-write': (common.COLOURS['CRAB'], 'v', 'LRU'), 'lru': (common.COLOURS['ContextFS'], '^', 'LRU-size'),
              'm2': (common.COLOURS['RegenFS-Opt'], 'D', 'M2')}
POLICY_LINES = {'none': '--', 'fifo': '-.', 'lru-write': '--', 'lru': ':', 'm2': '-'}


POLICY_NUDGE = 1.4    # slots between neighbouring policies' points at one capacity
# The shares of a panel's height that policy_clip_outliers leaves above the points it keeps on the scale, for the
# arrow and the value of a point it does not, and below them.
CLIP_ROOM, CLIP_FOOT = 0.2, 0.06


def policy_clip_outliers(ax, drawn, jump=1.3):
    """When one or two points of a panel stand far above the rest (above jump times the next value), the axis
    keeps to the rest: each such point is drawn at the top edge with an arrow and its own value, not on the
    axis' scale. The rest fills the panel, under the room the arrow and the value take: the
    marked point says where its curve goes, so the others need no inset to be told apart. The point's curve runs
    to its arrow: on its true slope it entered the panel far from the arrow, across the value. True when it
    marked a point. drawn: [(x, y, colour, marker)]."""
    values = sorted({d[1] for d in drawn}, reverse=True)
    top = next((k for k in (1, 2) if len(values) > k and values[k - 1] > jump * values[k]), None)
    if top is None:
        return False
    rest = [v for v in values[top:] if v > 0]
    height = (math.log(rest[0] / rest[-1]) or 0.01) / (1 - CLIP_ROOM - CLIP_FOOT)    # of the panel, on its log scale
    cap = rest[0] * math.exp(CLIP_ROOM * height)
    ax.set_ylim(rest[-1] / math.exp(CLIP_FOOT * height), cap)
    for line in ax.get_lines():
        over = [k for k, y in enumerate(line.get_ydata()) if y > cap]
        if over:    # to the arrow, without the curve's own marker under it
            line.set_ydata([min(y, cap) if y == y else y for y in line.get_ydata()])
            line.set_markevery([k for k in range(len(line.get_ydata())) if k not in over])
    for x, y, colour, marker in drawn:
        if y > cap:
            ax.plot([x], [cap], marker=r'$\uparrow$', color=colour, markersize=5, clip_on=False, label='_clipped')
            ax.annotate('%.3g' % y, (x, cap), xytext=(4, -2), textcoords='offset points', ha='left', va='top',
                        fontsize=common.TEXT['note'], color=colour)
    return True


def policy_plain_ticks(ax):
    """A few plain ticks with labels of equal length (0.0425, 0.0430, 0.0435) on a log panel that spans less than a
    doubling, where the log ticks came one per label width and of unequal lengths (0.043 beside 0.0428)."""
    from matplotlib.ticker import MaxNLocator, NullLocator, ScalarFormatter
    low, high = ax.get_ylim()
    if high < 2 * low:
        ax.yaxis.set_major_locator(MaxNLocator(3, steps=[1, 2, 2.5, 5, 10]))
        ax.yaxis.set_major_formatter(ScalarFormatter(useOffset=False))
        ax.yaxis.set_minor_locator(NullLocator())


# Retained growth runs together at the larger capacities: a linear inset (as in Fig 2) spreads the policies over
# first..last slots, placed in the panel's empty corner. project: (first, last, bounds, curves left in the panel).
# fmt's covers 64-80 slots only: at 64 the policies but LRU lie within 0.3 MB of the 80-slot value,
# and from 80 slots on they retain byte-identical growth (the routes all fit), which the paper's text says: the panel
# no longer writes it.
# zstd has none: with LRU's 16-slot point marked at the top edge, the panel's own range parts
# the policies. A linear axis from zero left the panel empty but for one flat line, and was taken back
# the same day (user).
# Each inset is small enough, and far enough from the panel's curves and frame, that its tick labels lie on neither
#.
POLICY_SPACE_INSETS = {'fmt': (64, 80, (0.69, 0.52, 0.28, 0.43), ('LRU',)),
                    'git': (48, 128, (0.42, 0.26, 0.55, 0.285), ('LRU',)),
                    'ripgrep': (64, 128, (0.53, 0.45, 0.44, 0.5), ('None',))}

# A tool-time panel whose curves fall into two groups with an empty band between them (git: LRU 8-11% above the
# rest) breaks its axis over the band: drawn whole, the band took most of the panel.
# The band must take more than BREAK_SHARE of the panel's range. BREAK_PAD is the margin on either side of each part,
# and BREAK_WIDTH what the band keeps on the axis, both as shares of the range the two parts span together.
BREAK_SHARE, BREAK_PAD, BREAK_WIDTH = 0.5, 0.12, 0.1


def policy_time_gap(ax):
    """The empty band (low, high) a tool-time panel breaks its axis over, or None: the widest gap between its points,
    when it takes more than BREAK_SHARE of their range, no curve crosses it, and either side holds a range of its
    own (more than one value)."""
    curves = [[y for y in line.get_ydata() if y == y] for line in ax.get_lines() if not line.get_label().startswith('_')]
    values = sorted({y for curve in curves for y in curve})
    if len(values) < 4:
        return None
    low, high = max(zip(values, values[1:]), key=lambda pair: pair[1] - pair[0])
    whole = all(max(curve) <= low or min(curve) >= high for curve in curves if curve)
    ranged = values[0] < low and high < values[-1]
    return (low, high) if whole and ranged and high - low > BREAK_SHARE * (values[-1] - values[0]) else None


def policy_break_axis(ax, low, high):
    """Draw a tool-time panel with its axis broken over low..high: one linear scale for the two parts, the band
    between them squeezed to BREAK_WIDTH, a few ticks on either part, and the break marked on both sides of the
    frame as in Fig 4(e)."""
    import numpy as np
    from matplotlib.ticker import FixedLocator, MaxNLocator, NullLocator
    values = [y for line in ax.get_lines() if not line.get_label().startswith('_') for y in line.get_ydata() if y == y]
    bottom, top = min(values), max(values)
    kept = (low - bottom) + (top - high)
    pad, width = BREAK_PAD * kept, BREAK_WIDTH * kept
    cut = (low + pad, high - pad)    # what the axis leaves out; the gap is wider than the two margins (BREAK_SHARE)
    squeeze = width / (cut[1] - cut[0])

    def forward(y):
        y = np.asarray(y, dtype=float)
        return np.where(y <= cut[0], y, np.where(y >= cut[1], y - (cut[1] - cut[0]) + width, cut[0] + (y - cut[0]) * squeeze))

    def inverse(v):
        v = np.asarray(v, dtype=float)
        return np.where(v <= cut[0], v, np.where(v >= cut[0] + width, v + (cut[1] - cut[0]) - width, cut[0] + (v - cut[0]) / squeeze))

    ax.set_yscale('function', functions=(forward, inverse))
    ax.set_ylim(bottom - pad, top + pad)
    parts = ((bottom - pad, cut[0]), cut[1:] + (top + pad,))
    ticks = [t for part in parts for t in MaxNLocator(2, steps=[1, 2, 2.5, 5, 10]).tick_values(*part) if part[0] <= t <= part[1]]
    ax.yaxis.set_major_locator(FixedLocator(ticks))
    ax.yaxis.set_minor_locator(NullLocator())
    ax.ticklabel_format(axis='y', style='plain', useOffset=False)
    # The break: the frame is open over the band, short diagonals mark its two edges.
    span = float(forward(top + pad) - forward(bottom - pad))
    edges = [float(forward(y) - forward(bottom - pad)) / span for y in cut]
    for x in (0, 1):
        ax.plot([x, x], edges, transform=ax.transAxes, color='white', linewidth=1.6, solid_capstyle='butt', clip_on=False, zorder=4, label='_break')
        for y in edges:
            ax.plot([x - 0.02, x + 0.02], [y - 0.025, y + 0.025], transform=ax.transAxes, color='0.3', linewidth=0.6, clip_on=False, zorder=5, label='_break')


# Slots an inset shows beyond its first and last capacity when the curves go on there: a line that came in over
# one slot read as a curve that began at the inset's first point.
POLICY_THROUGH = 5
# An inset lower than this share of its panel has no room for a label at each of three ticks: it labels every other.
POLICY_SHORT_INSET = 0.3


def policy_space_inset(ax, first, last, bounds, leave_out):
    """common.zoom_inset over first..last capacities, taking each policy's point beside the capacity too. A curve's
    line comes in from its point at the capacity before first and leaves towards the one after last, cut at the
    inset's frame: a line that began at first read as a curve with no smaller capacity."""
    edge = 2 * POLICY_NUDGE + 0.1
    inset = common.zoom_inset(ax, first - edge, last + edge, bounds, leave_out, through=True)
    if inset is None:
        return None
    from matplotlib.ticker import MaxNLocator
    shown, labelled = [s for s in POLICY_SLOTS if first <= s <= last], []
    for s in shown:    # a tick at each capacity; labels more than a third of the range apart, the last always
        if not labelled or s - labelled[-1] > (last - first) / 3:
            labelled.append(s)
    if labelled[-1] != last:
        labelled[-1] = last
    # Room beside the first and the last capacity for the lines that come in from, and leave towards, the next one.
    inset.set_xlim(first - edge - (POLICY_THROUGH if first > POLICY_SLOTS[0] else 1), last + edge + (POLICY_THROUGH if last < POLICY_SLOTS[-1] else 1))
    # The first and the last label are set against the inset's sides, not centred under their ticks beside them:
    # centred, they reached past its corners, onto the panel's frame and the zoom connectors.
    ends = {labelled[0]: (0, 'left', 1), labelled[-1]: (1, 'right', -1)}
    inset.set_xticks(shown, [str(s) if s in labelled and s not in ends else '' for s in shown])
    below = sum(inset.xaxis.get_tick_params()[k] for k in ('length', 'pad'))    # where a tick label begins
    for capacity, (side, align, inwards) in ends.items():
        inset.annotate(str(capacity), (side, 0), xycoords='axes fraction', xytext=(inwards, -below), textcoords='offset points',
                       ha=align, va='top', fontsize=common.TEXT['note'])
    inset.yaxis.set_major_locator(MaxNLocator(3, steps=[1, 2, 5, 10]))    # short labels: 0.0425, not 0.04255
    inset.ticklabel_format(axis='y', useOffset=False)
    if bounds[3] < POLICY_SHORT_INSET:
        low, high = inset.get_ylim()
        ticks = [t for t in inset.get_yticks() if low <= t <= high]
        if len(ticks) > 2:    # every other tick, the highest always
            names = inset.yaxis.get_major_formatter().format_ticks(ticks)
            inset.set_yticks(ticks, [name if (len(ticks) - 1 - k) % 2 == 0 else '' for k, name in enumerate(names)])
    policy_zoom_connectors(ax, inset, bounds)
    return inset


def policy_zoom_connectors(ax, inset, bounds):
    """Draw the zoom connectors that reach the inset from outside its tick labels: from the zoomed box below it to
    its lower left corner when the box begins left of the inset, and to its lower right corner when the box ends
    right of it. Matplotlib chooses its two from where the inset would lie as an axes of the figure, not from where
    it lies in the panel, and so drew them across the inset's labels."""
    lower_left, upper_left, lower_right, upper_right = inset.zoom_marks.connectors    # also sets the box to the inset's limits
    box = inset.zoom_marks.rectangle.get_bbox().transformed(ax.transData + ax.transAxes.inverted())
    left, bottom, width, _ = bounds
    below = box.y1 <= bottom
    lower_left.set_visible(below and box.x0 <= left)
    lower_right.set_visible(below and box.x1 >= left + width)
    upper_left.set_visible(not below and box.x0 <= left)
    upper_right.set_visible(not below and box.x1 >= left + width)


def figure_name(release):
    """The file of a release's figure: policy for the route-policy release, policy-<release> for an earlier one."""
    return 'policy' if release == 'policy' else 'policy-' + release


def policy_pairs_alike(a, b):
    """Whether two runs pair: the same host and source commit (their run records), else the same ledger, as
    scripts/make-figures.py pairs them for the CSV's changes against None."""
    if a.get('host') or b.get('host'):
        return (a.get('host'), a.get('source_commit')) == (b.get('host'), b.get('source_commit'))
    return a.get('ledger') == b.get('ledger')


def policy_time_ratios(own, policy, slot):
    """Each measured repeat's tool time over None's at the same capacity and repeat (None's own are 1). The figure draws
    the tool time so: the five policies of a capacity ran on one host and source, each capacity on its
    own host, so the ratio removes the host's offset that absolute times keep."""
    usable = lambda r: r.get('tool_s') is not None and r.get('status') in ('measured', None)
    reference = {r['repeat']: r for r in own if r['slots'] == slot and r['policy'] == 'none' and usable(r)}
    ratios = []
    for row in own:
        if (row['slots'], row['policy']) != (slot, policy) or not usable(row):
            continue
        base = reference.get(row['repeat'])
        if base is None or base['tool_s'] <= 0:
            continue
        if not policy_pairs_alike(base, row):
            raise ValueError('a ratio to None needs the same host and source commit: %s %s, %s slots, repeat %s'
                             % (row['project'], policy, slot, row['repeat']))
        ratios.append(row['tool_s'] / base['tool_s'])
    return ratios


def plot_policy_paired(out, table, release):
    """Fig 5 in Fig 2's style, one paper column: a row per project, the tool time (left) and the retained space
    (right) at each capacity, over the three repeats. The tool time is the mean ratio to None of the same capacity and
    repeat, each panel on the linear range of its own ratios (None's 1 among them), broken over an empty band that
    parts its curves (policy_time_gap). The retained space is the arithmetic mean in GB, each panel on its own log
    range; a far outlier is marked at the top edge with its value, and where the policies run together a linear inset
    spreads them."""
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D
    from matplotlib.ticker import MaxNLocator

    policies = {key: style for key, style in POLICY_STYLES.items()
                if key != 'lru-write' or any(r['policy'] == key for r in table)}
    def look(policy, colour, marker):
        # Fig 2's single-column scale: thin lines, the method of the paper (M2 here) heavier, filled markers.
        return dict(linestyle=POLICY_LINES[policy], color=colour, marker=marker, markersize=2.4, markeredgewidth=.5,
                    linewidth=1.3 if policy == 'm2' else .85)
    projects = POLICY_PROJECTS + tuple(p for p in POLICY_POCO if any(r['project'] == p for r in table))
    height = 1.1 * len(projects) + 0.63    # the key 5 pt nearer the panels 
    fig, axes = plt.subplots(len(projects), 2, figsize=(3.45, height), squeeze=False)
    for i, project in enumerate(projects):
        own = [r for r in table if r['project'] == project]
        ratios = {(policy, slot): policy_time_ratios(own, policy, slot) for policy in policies for slot in POLICY_SLOTS}
        for col, metric in enumerate(('tool_s', 'space_mb')):
            ax = axes[i, col]
            drawn = []
            for k, (policy, (colour, marker, name)) in enumerate(policies.items()):
                if metric == 'tool_s':
                    means = [statistics.mean(ratios[policy, slot]) if ratios[policy, slot] else float('nan') for slot in POLICY_SLOTS]
                else:
                    samples = [[r[metric] for r in own if r['slots'] == slot and r['policy'] == policy and r.get(metric) is not None]
                               for slot in POLICY_SLOTS]
                    means = [statistics.mean(v) / 1000 if v else float('nan') for v in samples]
                # Each policy a little to the side of the capacity, so points that coincide stay visible.
                nudge = (k - (len(policies) - 1) / 2) * POLICY_NUDGE
                ax.plot([slot + nudge for slot in POLICY_SLOTS], means, label=name, **look(policy, colour, marker))
                drawn += [(slot + nudge, m, colour, marker) for slot, m in zip(POLICY_SLOTS, means) if m == m]
            clipped = False
            if metric == 'space_mb':
                # A zero or a negative is left out of the line, never clipped to a false small value. Each panel keeps
                # its own range, so close policies stay apart.
                ax.set_yscale('log', nonpositive='mask')
                clipped = policy_clip_outliers(ax, drawn)
            ax.set_xticks(POLICY_SLOTS, [str(x) for x in POLICY_SLOTS] if i == len(projects) - 1 else [])
            ax.set_xlim(10, 134)
            ax.grid(axis='y', alpha=.16)    # a full frame on every panel, as in Fig 2 
            ax.tick_params(labelsize=common.TEXT['tick'], pad=1, length=2)
            gap = policy_time_gap(ax) if metric == 'tool_s' else None
            if gap:
                policy_break_axis(ax, *gap)
            elif metric == 'tool_s':
                shown = [d[1] for d in drawn] or [1.0]
                pad = 0.08 * (max(shown) - min(shown)) or 0.005
                ax.set_ylim(min(shown) - pad, max(shown) + pad)
                ax.yaxis.set_major_locator(MaxNLocator(4, steps=[1, 2, 2.5, 5, 10]))
                ax.ticklabel_format(axis='y', style='plain', useOffset=False)
            else:
                common.own_log_ticks(ax)
                if clipped:
                    policy_plain_ticks(ax)
                if project in POLICY_SPACE_INSETS:
                    policy_space_inset(ax, *POLICY_SPACE_INSETS[project])
        counts = collections.Counter((r['slots'], r['policy']) for r in own)
        n = sorted(set(counts.values()))
        flagged = sum(r.get('status') not in ('measured', None) for r in own)
        note = ('n=' + '/'.join(map(str, n)) + ' runs/cell' if n != [3] else '') if n else 'not measured'
        note += (('; ' if note else '') + f'{flagged} flagged') if flagged else ''
        axes[i, 0].set_ylabel(POLICY_LABELS.get(project, project) + ('\n' + note if note else ''), fontsize=common.TEXT['label'], fontweight='bold')
    axes[0, 0].set_title('normalized tool time', fontsize=common.TEXT['title'], fontweight='bold')
    axes[0, 1].set_title('retained space (GB)', fontsize=common.TEXT['title'], fontweight='bold')
    for ax in axes[-1]:
        ax.set_xlabel('route capacity (slots)', fontsize=common.TEXT['label'])
    handles = [Line2D([], [], label=name, **look(p, c, m)) for p, (c, m, name) in policies.items()]
    common.readable_key(fig.legend(handles=handles, loc='upper center', ncol=len(policies), prop=dict(size=common.TEXT['key']),
                                   **common.KEY_LAYOUT))
    common.layout_under_key(fig, pad=common.COLUMN_PAD, h_pad=0.3, w_pad=0.4)    # as Fig 2
    if common.ONLY is None or figure_name(release) in common.ONLY:
        for suffix in common.FORMATS:
            fig.savefig(out / f'{figure_name(release)}.{suffix}')
    plt.close(fig)


def plot_policy(out, rows):
    """Render six-slot means and the separate historical repeat-range figure."""
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.transforms import ScaledTranslation

    for release in sorted({r['release'] for r in rows}):
        table = [r for r in rows if r['release'] == release]
        if release == 'policy':
            plot_policy_paired(out, table, release)
            continue
        policies = {key: style for key, style in POLICY_STYLES.items()
                    if key != 'lru-write' or any(r['policy'] == key for r in table)}
        figure, axes = plt.subplots(2, 4, figsize=(12, 5.2), sharex='col', squeeze=False)
        for column, project in enumerate(POLICY_PROJECTS):
            project_rows = [r for r in table if r['project'] == project]
            for row_index, (key, label) in enumerate((('space_mb', 'extra retained space (MB)'), ('tool_s', 'tool time less framework (s)'))):
                axis = axes[row_index, column]
                for policy_index, (policy, (colour, marker, name)) in enumerate(policies.items()):
                    points = [r for r in project_rows if r['policy'] == policy]
                    slots = sorted({r['slots'] for r in points if r.get(key) is not None})
                    values = [[r[key] for r in points if r['slots'] == slot and r.get(key) is not None] for slot in slots]
                    # Historical projects had different measured grids. Only the
                    # fresh release plans all six capacities; missing planned
                    # cells remain gaps within that release's own grid.
                    grid = sorted({r['slots'] for r in project_rows}) if release == 'historical' else sorted(set(POLICY_SLOTS) | set(slots))
                    transform = axis.transData + ScaledTranslation((policy_index - 1.5) * 2 / 72, 0, figure.dpi_scale_trans)
                    medians = {slot: statistics.median(v) for slot, v in zip(slots, values)}
                    axis.plot(grid, [medians.get(slot, float('nan')) for slot in grid], color=colour, linewidth=1,
                              label=name, transform=transform)
                    for slot in slots:
                        flagged = any(r.get('status') not in ('measured', None) for r in points if r['slots'] == slot)
                        axis.plot(slot, medians[slot], marker=marker, color=colour, linestyle='none', markersize=2.7,
                                  markerfacecolor='none' if flagged else colour, transform=transform)
                    for slot, samples in zip(slots, values):
                        axis.plot([slot, slot], [min(samples), max(samples)], color=colour, linewidth=1, transform=transform)
                        for r in (r for r in points if r['slots'] == slot and r.get(key) is not None):
                            flagged = r.get('status') not in ('measured', None)
                            axis.plot(slot, r[key], marker=marker, linestyle='none', color=colour, alpha=0.65,
                                      markerfacecolor='none' if flagged else colour, markersize=1.8, label='_sample', transform=transform)
                # Display translations are outside transData, so Matplotlib
                # cannot infer their data limits. Use the actual coordinates.
                measured = [(r['slots'], r[key]) for r in project_rows if r.get(key) is not None]
                if measured:
                    axis.update_datalim(measured)
                    axis.autoscale_view(scalex=False)
                axis.set_xticks(POLICY_SLOTS, [str(x) for x in POLICY_SLOTS], fontsize=8)
                axis.set_xlim(10, 134)
                axis.ticklabel_format(axis='y', style='plain', useOffset=False)
                if row_index == 0:
                    # Leave marker room after including zero: a singleton
                    # capacity can have an extremely narrow observed range.
                    values = [v for _, v in measured]
                    if values and max(values) > 0:
                        axis.set_ylim(min(0, min(values)) * 1.08, max(values) * 1.08)
                    else:
                        axis.set_ylim(bottom=0)
                axis.grid(alpha=0.2)
                axis.spines[['top', 'right']].set_visible(False)
                if column == 0:
                    axis.set_ylabel(label, fontsize=9)
                if not project_rows:
                    axis.text(0.5, 0.5, 'not measured', transform=axis.transAxes, ha='center', fontsize=8)
                if row_index == 1:
                    axis.set_xlabel('route capacity (slots)', fontsize=9)
            flagged = [r for r in project_rows if r.get('status') not in ('measured', None)]
            counts = collections.Counter((r['slots'], r['policy']) for r in project_rows)
            n = sorted(set(counts.values()))
            note = 'n=' + '/'.join(map(str, n)) + ' actual runs/cell' if n else 'no observations'
            if flagged:
                note += f"\n{len(flagged)}/{len(project_rows)} flagged runs"
                failed_calls = sorted({str(r['failed_tool_indices']) for r in flagged if r.get('failed_tool_indices')})
                if failed_calls:
                    note += '; tool #' + ', '.join(failed_calls)
            axes[0, column].set_title(project + '\n' + note, fontsize=8)
        figure.legend(handles=[plt.Line2D([], [], color=colour, marker=marker, markersize=4, label=name)
                               for colour, marker, name in policies.values()], ncol=len(policies), loc='upper center', fontsize=8)
        figure.text(0.5, 0.01, f'{release}: points are actual runs; line = median, range = min–max (not a confidence interval).\n'
                    'Unmeasured cells stay empty; policies have small display offsets at each capacity. Hollow: flagged tool coverage. None keeps sidecar routing.',
                    ha='center', va='bottom', fontsize=7)
        figure.tight_layout(rect=(0, 0.1, 1, 0.93))
        if common.ONLY is None or figure_name(release) in common.ONLY:
            for suffix in common.FORMATS:
                figure.savefig(out / f'{figure_name(release)}.{suffix}')
        plt.close(figure)
