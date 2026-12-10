"""Fig 1 to Fig 4 (files fig1, fig2, fig3, fig5) and Fig 6 of the paper, with their companions, from the CSVs that
benchmark/harness/figures.py writes: one function, plot(out, data), over {table name: rows}."""
import collections

from . import common
from .common import (AGENTSFS, COLUMN_PAD, DISTANCE_SOURCE, KEY_LAYOUT, MAIN, PERSISTENT, TEXT, W1_GROUPS, W4B_SOURCE,
                     current_restore_rows, group_label, layout_under_key, own_log_ticks, quantile, readable_key, save_figure,
                     timing_project, zoom_inset)

# Fig 4's build projects as the other figures name them; fig5.csv keeps rg and poco.
BUILD_LABELS = {'rg': 'ripgrep', 'poco': 'Poco'}


def crab_image_arrow(axis, colour, where=0.5, lift=0.5, fontsize=None):
    """CRAB's dashed line (without its process images) has no key entry in Fig 2 and Fig 3: a
    double arrow spans the gap to CRAB's own line and names it, the process images' storage. where places the arrow
    along the steps both lines share (0 the first, 1 the last), lift its label between the two lines on the log axis
    (0 at the dashed line, 1 at CRAB's), so the label stays inside the panel and off the other curves; fontsize (the note
    size by default) lets a narrow gap take a smaller label. True when drawn."""
    full = [line for line in axis.get_lines() if line.get_label() == 'CRAB']
    bare = [line for line in axis.get_lines() if line.get_label() == 'CRAB without process images']
    if not (full and bare):
        return False
    full, bare = dict(zip(full[0].get_xdata(), full[0].get_ydata())), dict(zip(bare[0].get_xdata(), bare[0].get_ydata()))
    common = sorted(x for x in full if x in bare and bare[x] > 0 and full[x] > bare[x])
    if not common:
        return False
    at = min(common, key=lambda x: abs(x - (common[0] + where * (common[-1] - common[0]))))
    axis.annotate('', xy=(at, full[at] * 0.8), xytext=(at, bare[at] * 1.25),
                  arrowprops=dict(arrowstyle='<->', color=colour, linewidth=0.6, shrinkA=0, shrinkB=0, mutation_scale=5))
    axis.text(at + (common[-1] - common[0]) * 0.03, bare[at] ** (1 - lift) * full[at] ** lift, 'process-image\nstorage',
              ha='left', va='center', fontsize=fontsize or TEXT['note'], color=colour, linespacing=0.95)
    return True


# Fig 4's fio series where ContextFS lies over a decade under every other method (0.2-11 MB/s): drawn there, it
# stretches the log axis over five decades and the others run together, so its range is written at the panel's foot.
FIO_OFF_SCALE = {'write': 'ContextFS', 'write + sync': 'ContextFS'}


def plot(out, data):
    """One PDF per figure with the plan's fixed encoding (NoCP grey dashed,
    RegenFS-Opt dark red, base light red, baselines one colour each)."""
    adjusted = any(r.get('time_basis') for r in data.get('fig1', []) + data.get('fig3', []))
    # The time basis (framework intervals deducted) is stated in the captions, not on the axes.
    wait_label = 'system wait per call (ms)'
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.ticker import NullLocator
    # Each method's colour (common.COLOURS), line and marker.
    looks = {'NoCP': ('--', 'x'), 'BranchFS': ('-', 'o'), 'DeltaFS-core': ('-', 's'), 'ContextFS': ('-', '^'), 'CRAB': ('-', 'D'),
             'RegenFS-Base': ('-', 'v'), 'RegenFS-Opt': ('-', '*'), 'RegenFS persistent': (':', 'p'), 'RegenFS observe': ('-.', 'h')}
    style = {m: (common.COLOURS[m],) + look for m, look in looks.items()}
    CRAB_BARE = common.CRAB_BARE
    GAP = 0.86   # a bar fills this share of its slot: a thin surface gap between neighbours

    def bars(axis, table, x_values, x_key, y_key, methods, log=False, faint=None):
        """Grouped bars; with faint, that column is drawn first in the same colour, light, behind each bar."""
        width = 0.8 / max(1, len(methods))
        for index, m in enumerate(methods):
            colour = style.get(m, ('0.3',))[0]
            xs = [i + index * width for i in range(len(x_values))]
            if faint:
                back = [next((r.get(faint) for r in table if r[x_key] == x and r['method'] == m), None) for x in x_values]
                axis.bar(xs, [float('nan') if y is None else y for y in back], width * GAP, color=colour, alpha=0.3,
                         linewidth=0, label='_' + faint)
            ys = [next((r[y_key] for r in table if r[x_key] == x and r['method'] == m), None) for x in x_values]
            axis.bar(xs, [float('nan') if y is None else y for y in ys], width * GAP, label=m, color=colour, linewidth=0)
            for i, y in enumerate(ys):
                if adjusted and y is None and 'wait' in y_key:
                    axis.text(i + index * width, 0.01, 'missing', transform=axis.get_xaxis_transform(),
                              rotation=90, ha='center', fontsize=5)
        axis.set_xticks([i + 0.4 - width / 2 for i in range(len(x_values))], [group_label(x) for x in x_values])
        if log:
            if not any(r.get(y_key) is not None and r[y_key] > 0 for r in table):
                axis.set_ylim(0.1, 1)  # plotting limits for an empty log panel, not data
            axis.set_yscale('log')

    # Native storage components measured on the same run; the final segment is
    # the remaining allocator/metadata charge after filesystem and process growth.
    from matplotlib.patches import Patch
    crab_parts = [('filesystem', 'filesystem', CRAB_BARE, ''), ('process', 'process image', style['CRAB'][0], '///'),
                  ('metadata', 'metadata', common.CRAB_METADATA, '...')]
    # Keys read CRAB (filesystem) and CRAB (process image); Fig 1's upper segment also holds the small metadata charge.
    crab_handles = [Patch(facecolor=c, hatch=h, edgecolor='white', label='CRAB (%s)' % label)
                    for _, label, c, h in crab_parts]
    crab_combined_handles = [crab_handles[0], Patch(facecolor=style['CRAB'][0], hatch='///', edgecolor='white',
                                                  label='CRAB (process image)')]

    def draw_crab(axis, x, width, row, suffix, total, *, combine_process_metadata=False):
        values = [row.get('stack_' + key + suffix + '_mb') for key, *_ in crab_parts]
        width *= GAP
        if any(v is None or v < 0 for v in values):
            axis.bar(x, total, width, color=style['CRAB'][0])
            axis.annotate('split unavailable', (x, total), xytext=(0, 2), textcoords='offset points',
                          rotation=90, ha='center', fontsize=5)
            return
        if abs(sum(values) - total) > max(1e-8, abs(total) * 1e-9):
            raise ValueError('CRAB stack does not sum to the displayed total')
        parts = crab_parts
        if combine_process_metadata:
            values = [values[0], values[1] + values[2]]
            parts = [crab_parts[0], ('process_metadata', 'process image', style['CRAB'][0], '///')]
        bottom = 0
        for v, (_, label, colour, hatch) in zip(values, parts):
            axis.bar(x, v, width, bottom=bottom, color=colour, hatch=hatch, edgecolor='white',
                     linewidth=0.3, label='CRAB (%s)' % label)
            bottom += v

    def draw_crab_median(axis, x, width, row, total):
        """CRAB's group-median bar: its filesystem part's median below, the rest of its median total
        (process images and metadata) above. Medians do not add up, so only the total is a median of totals."""
        filesystem = row.get('filesystem_per_call_mb')
        width *= GAP
        if filesystem is None or filesystem < 0:
            axis.bar(x, total, width, color=style['CRAB'][0])
            axis.annotate('split unavailable', (x, total), xytext=(0, 2), textcoords='offset points',
                          rotation=90, ha='center', fontsize=5)
            return
        filesystem = min(filesystem, total)
        axis.bar(x, filesystem, width, color=crab_parts[0][2], edgecolor='white', linewidth=0.3, label='CRAB (filesystem)')
        axis.bar(x, total - filesystem, width, bottom=filesystem, color=style['CRAB'][0], hatch='///', edgecolor='white',
                 linewidth=0.3, label='CRAB (process image)')

    def space_bars(axis, parts, groups, *, combine_agentsfs=False):
        """Fig 1 (combine_agentsfs) draws each method's median over all the group's rows of retained
        growth per tool call and one RegenFS bar, the smaller of Base's and
        Opt's medians, unmarked: the caption states the rule. The companion keeps the
        paired task's one lower-median run with its components (stack_*)."""
        methods = ([m for m in MAIN[1:] if m not in AGENTSFS] + ['RegenFS']
                   if combine_agentsfs else MAIN[1:])
        key = 'total_per_call_mb' if combine_agentsfs else 'stack_total_per_call_mb'
        width = 0.8 / len(methods)
        lookup = {(r['workload'], r['method']): r for r in parts}
        for j, m in enumerate(methods):
            for i, g in enumerate(groups):
                display = m
                if m == 'RegenFS':
                    # The smaller median; a tie shows Opt, the evaluated system.
                    found = [(lookup.get((g, a), {}).get(key), a != 'RegenFS-Opt', a) for a in ('RegenFS-Base', 'RegenFS-Opt')]
                    found = [f for f in found if f[0] is not None]
                    if not found:
                        continue
                    display = min(found)[2]
                row = lookup.get((g, display), {})
                total = row.get(key)
                if total is None:
                    continue
                x = i + j * width
                if m == 'CRAB' and combine_agentsfs:
                    draw_crab_median(axis, x, width, row, total)
                elif m == 'CRAB':
                    draw_crab(axis, x, width, row, '_per_call', total)
                else:
                    colour = style['RegenFS-Opt'][0] if m == 'RegenFS' else style[display][0]
                    axis.bar(x, total, width * GAP, color=colour, label=m, linewidth=0)
        axis.set_xticks([i + 0.4 - width / 2 for i in range(len(groups))], [group_label(g) for g in groups])
        if not any((r.get(key) or 0) > 0 for r in parts if r['workload'] in groups):
            axis.set_ylim(0.1, 1)
        axis.set_yscale('log')
        if combine_agentsfs:
            return ([Patch(facecolor=style[m][0], label=m) for m in methods if m not in ('CRAB', 'RegenFS')]
                    + crab_combined_handles + [Patch(facecolor=style['RegenFS-Opt'][0], label='RegenFS')])
        return [Patch(facecolor=style[m][0], label=m) for m in MAIN[1:] if m != 'CRAB'] + crab_handles

    def lines(axis, table, x_key, y_key, methods, selector=lambda r: True, log_x=False, log_y=False, dash=None, suffix='', scale=1.0, weight=None):
        for m in methods:
            points = sorted((r[x_key], r[y_key]) for r in table if r['method'] == m and selector(r) and r[y_key] is not None)
            if points:
                colour, own, marker = style.get(m, ('0.3', '-', 'o'))
                # Every point is measured and stays on the line; only its marker thins out on a long curve.
                axis.plot([p[0] for p in points], [p[1] for p in points], dash or own, marker=marker,
                          markersize=scale * (3.2 if marker == '*' else 2.4), markeredgewidth=0.55 * scale,
                          color=colour, label=m + suffix, linewidth=(weight or scale) * (1.4 if m == 'RegenFS-Opt' else 0.9),
                          markevery=len(points) // 12 if len(points) > 60 else None,
                          # NoCP is dashed and drawn last: where a curve coincides with it, both stay visible.
                          zorder=3 if m == 'NoCP' else 2)
        if log_x:
            axis.set_xscale('log')
        if log_y:
            # A zero or a negative is left out of the line, never clipped to a false small value.
            axis.set_yscale('log', nonpositive='mask')

    def ends(axis, curve, end_rows, x_key, y_key, methods, legend=True, scale=1.0):
        """Each curve's unattributed end point, apart from its checkpoints:
        hollow, half a step after the last one, joined by a dotted line. The
        legend key, which the caller places itself when legend is False."""
        drawn = False
        for m in methods:
            points = sorted((r[x_key], r[y_key]) for r in curve if r['method'] == m and r[y_key] is not None)
            end = next((r[y_key] for r in end_rows if r['method'] == m and r[y_key] is not None), None)
            if points and end is not None:
                colour, _, marker = style.get(m, ('0.3', '-', 'o'))
                axis.plot([points[-1][0], points[-1][0] + 0.5], [points[-1][1], end], ':', color=colour, linewidth=scale)
                axis.plot([points[-1][0] + 0.5], [end], marker, color=colour, markerfacecolor='none',
                          markersize=3.0 * scale, markeredgewidth=0.6 * scale)
                drawn = True
        if drawn:
            key, = axis.plot([], [], ':o', color='0.3', markerfacecolor='none', markersize=3.0 * scale, markeredgewidth=0.6 * scale,
                             label='end, incl. unreferenced')
            if legend:
                axis.legend(handles=[key], fontsize=6, loc='upper left')
            return key
        return None

    def scaled(panel, divisor, table=None):
        return [dict(r, **{key: r[key] / divisor for key in ('median', 'q1', 'q3', 'min', 'max') if r.get(key) is not None})
                for r in (data['fig3'] if table is None else table) if r['panel'] == panel]

    def spread(axis, table):
        for m in MAIN[1:]:
            points = sorted((r['x'], r['q1'], r['q3']) for r in table if r['method'] == m and r['q1'] is not None)
            colour = style.get(m, ('0.3',))[0]
            if len(points) > 1:
                axis.fill_between([p[0] for p in points], [p[1] for p in points], [p[2] for p in points], color=colour, alpha=0.18, linewidth=0)
            elif points:
                # A line, not vlines: on a log axis a collection at one x collapses the x range.
                axis.plot([points[0][0]] * 2, points[0][1:], color=colour, linewidth=1, label='_spread')

    def samples(table, key='median'):
        counts = sorted({r['n'] for r in table if r[key] is not None})
        if not counts:
            return ''
        return '\nrows per point: %s' % (counts[0] if len(counts) == 1 else '%d to %d' % (counts[0], counts[-1]))

    def outside(figure, candidates, where='upper center', ncol=None, fontsize=TEXT['key'], bold=False):
        """The methods' key outside the axes: inside, it covers data. One entry per label, markers at a readable size."""
        keys = {line.get_label(): line for line in candidates if not line.get_label().startswith('_')}
        if keys:
            readable_key(figure.legend(handles=list(keys.values()), loc=where, ncol=ncol or len(keys),
                                       prop=dict(size=fontsize, weight='bold' if bold else 'normal'), **KEY_LAYOUT))

    def no_rows(axis, cohort):
        if not axis.get_lines():
            axis.text(0.5, 0.5, 'no rows from ' + cohort, transform=axis.transAxes, ha='center', fontsize=7, color='0.3')

    def byte_ticks(axis):
        axis.set_xticks([4096, 65536, 2 ** 20, 2 ** 24, 2 ** 30], ['4 KiB', '64 KiB', '1 MiB', '16 MiB', '1 GiB'])
        axis.xaxis.set_minor_locator(NullLocator())

    groups = list(W1_GROUPS)
    # One paper column: the wait above, the space below, each with its key under it.
    figure, axes = plt.subplots(2, 1, figsize=(3.45, 3.38))    # 0.9 of the earlier 3.75 in 
    # P95 as a light bar of the same colour behind each P50 bar.
    bars(axes[0], data['fig1'], groups, 'group', 'median_wait_ms', MAIN, log=True, faint='p95_wait_ms')
    axes[0].set_ylabel(wait_label, fontsize=TEXT['label'])
    axes[0].set_title('(a) wait per call: P50 solid, P95 light', fontsize=TEXT['title'], fontweight='bold')
    space_handles = space_bars(axes[1], data['space_parts'], groups, combine_agentsfs=True)
    axes[1].set_ylabel('retained space per call (MB)', fontsize=TEXT['label'])
    axes[1].set_title('(b) retained space per tool call', fontsize=TEXT['title'], fontweight='bold')
    # Bar keys need no long handle: short ones keep four columns within the figure at the key size.
    key = dict(loc='upper center', bbox_to_anchor=(0.5, -0.11), prop=dict(size=TEXT['key']), frameon=False,
               handlelength=1.0, handletextpad=0.3, columnspacing=0.6)
    axes[0].legend(ncol=4, **key)
    axes[1].legend(handles=space_handles, ncol=3, **key)
    for axis in axes:
        axis.tick_params(labelsize=TEXT['tick'], pad=1, length=2)
    figure.subplots_adjust(left=0.15, right=0.98, top=0.94, bottom=0.135, hspace=0.70)
    save_figure(figure, out / 'fig1.pdf'); plt.close(figure)
    # Fig 1's wait, by part and less the framework's boundary (plans D19, D16).
    waits = [r for r in data['wait_breakdown'] if r['workload'] in groups]
    figure, axes = plt.subplots(2, 3, figsize=(16, 6.5))
    for axis, column, label in ((axes[0][0], 'median_wait_ms', 'raw median wait (ms)'), (axes[1][0], 'p95_wait_ms', 'raw P95 wait (ms)'),
                                (axes[0][1], 'net_median_wait_ms', 'median wait less the boundary (ms)'),
                                (axes[1][1], 'net_p95_wait_ms', 'P95 wait less the boundary (ms)'),
                                (axes[0][2], 'mean_wait_ms', 'raw mean wait (ms)')):
        bars(axis, waits, groups, 'workload', column, MAIN, log=True)
        axis.set_ylabel(label)
        if not any(r[column] for r in waits):
            axis.text(0.5, 0.5, 'not measured in these rows', transform=axis.transAxes, ha='center')
    # One bar per method, a gap between groups, each group's name once above its bars.
    stacked = [(index * (len(MAIN) + 1) + place, g, m) for index, g in enumerate(groups) for place, m in enumerate(MAIN)]
    bottom = [0.0] * len(stacked)
    for column, label in (('mean_in_tool_ms', 'in tool'), ('mean_after_tool_ms', 'after tool'), ('mean_request_hold_ms', 'request hold')):
        heights = [next((r[column] or 0 for r in waits if (r['workload'], r['method']) == (g, m)), 0) for _, g, m in stacked]
        axes[1][2].bar([x for x, _, _ in stacked], heights, bottom=bottom, label=label)
        bottom = [a + b for a, b in zip(bottom, heights)]
    axes[1][2].set_xticks([x for x, _, _ in stacked], [m for _, _, m in stacked], rotation=90, fontsize=5)
    for index, g in enumerate(groups):
        axes[1][2].text(index * (len(MAIN) + 1) + (len(MAIN) - 1) / 2, 1.0, group_label(g), transform=axes[1][2].get_xaxis_transform(), ha='center', va='bottom', fontsize=7)
    axes[1][2].set_ylabel('raw mean wait by part (ms)'); axes[1][2].legend(fontsize=7)
    # The methods' legend outside the axes: inside, it covered the tallest bars.
    handles, labels = axes[0][0].get_legend_handles_labels()
    figure.legend(handles, labels, loc='upper center', ncol=len(MAIN), fontsize=7)
    figure.tight_layout(rect=(0, 0, 1, 0.96)); save_figure(figure, out / 'fig1b.pdf'); plt.close(figure)
    # Fig 1's space in its parts, per tool call as in Fig 1(b).
    parts = [dict(r, group=r['workload']) for r in data['space_parts'] if r['workload'] in groups]
    figure, axes = plt.subplots(1, 3, figsize=(15, 3.8), sharey=True)
    kinds = MAIN[1:]
    space_handles = space_bars(axes[0], parts, groups)
    parts = [dict(r, **{kind + '_per_call_mb': r.get('stack_' + kind + '_per_call_mb', r[kind + '_per_call_mb'])
                       for kind in ('current', 'history')}) for r in parts]
    bars(axes[1], parts, groups, 'group', 'current_per_call_mb', kinds, log=True)
    bars(axes[2], parts, groups, 'group', 'history_per_call_mb', kinds, log=True)
    # D17: above each history bar, or at its foot when it has none, how many of its rows have a negative history.
    width = 0.8 / max(1, len(kinds))
    for r in parts:
        if r['method'] in kinds and r['rows_negative_history']:
            x, top = groups.index(r['group']) + kinds.index(r['method']) * width, r['history_per_call_mb']
            label = '%d/%d < 0' % (r['rows_negative_history'], r['rows_history'])
            if top is not None and top > 0:
                axes[2].annotate(label, (x, top), xytext=(0, 2), textcoords='offset points', rotation=90, ha='center', va='bottom', fontsize=5)
            else:
                axes[2].text(x, 0.01, label, transform=axes[2].get_xaxis_transform(), rotation=90, ha='center', va='bottom', fontsize=5)
    negative = sorted({r['method'] for r in parts if r['method'] in kinds and r['history_per_call_mb'] is not None and r['history_per_call_mb'] <= 0})
    axes[0].set_ylabel('per tool call (MB)')
    axes[0].set_title('total retained growth\nCRAB: filesystem + process images (hatched) + metadata', fontsize=7)
    axes[1].set_title('current state growth', fontsize=7)
    axes[2].set_title('history growth: total minus current' +
                      ('\nselected value <= 0: ' + ', '.join(negative) if negative else ''), fontsize=7)
    figure.legend(handles=space_handles, fontsize=7, loc='lower center', bbox_to_anchor=(0.5, 0.048), ncol=len(space_handles))
    figure.text(0.5, 0.005, "All three panels use one observed lower-median-total-per-call row per group and method.\n"
                "BranchFS and ContextFS use logical bytes for current growth. History is total minus current; k/n < 0 counts runs with negative history.",
                ha='center', va='bottom', fontsize=6)
    figure.tight_layout(rect=(0, 0.1, 1, 1)); save_figure(figure, out / 'fig1_space.pdf'); plt.close(figure)
    # Fig 2, one paper column: a row per W4a project found, tool time left and extra space right,
    # each panel on its own log range. The space panel also draws RegenFS persistent, thin and dashed, as the
    # reference of everything saved, and leaves out RegenFS-Base where Opt is drawn: the two space curves coincide
    # (same sidecar admission). Early stops, tool failures and serial builds stay in fig2.csv and the caption.
    table = [r for r in data['fig2'] if r.get('step')]
    projects = sorted({r['project'] for r in table}, key=lambda p: (p == 'poco', p)) or ['git', 'ripgrep']    # Poco last
    small, thin = 1.0, 0.9    # marker and line scale for a single column 
    # Rows 0.95 of their earlier 1.2 in, and the key 5 pt nearer the panels.
    height = 1.14 * len(projects) + 0.78
    figure, axes = plt.subplots(len(projects), 2, figsize=(3.45, height), squeeze=False)
    extra_keys, split = [], False
    for row, project in enumerate(projects):
        mine = (lambda r, p=project: r['project'] == p)
        time_axis, space_axis = axes[row]
        has_opt = any(r['method'] == 'RegenFS-Opt' and r['cumulative_extra_mb'] is not None for r in table if mine(r))
        space_methods = [m for m in MAIN if not (has_opt and m == 'RegenFS-Base')]
        lines(time_axis, table, 'step', 'cumulative_tool_seconds', MAIN, mine, log_y=True, scale=small, weight=thin)
        lines(space_axis, table, 'step', 'cumulative_extra_mb', space_methods, mine, log_y=True, scale=small, weight=thin)
        # CRAB with and without its runtime (process-image) snapshots: same colour, the second dashed.
        bare = sorted((r['step'], r['cumulative_extra_without_process_mb']) for r in table
                      if r['method'] == 'CRAB' and mine(r) and r.get('cumulative_extra_without_process_mb') is not None)
        if bare:
            marker = style['CRAB'][2]
            space_axis.plot([p[0] for p in bare], [p[1] for p in bare], '--', marker=marker, color=CRAB_BARE,
                            markerfacecolor='white', markersize=2.4 * small, markeredgewidth=0.55 * small,
                            linewidth=0.9 * thin, label='CRAB without process images')
            split = True
        points = sorted((r['step'], r['cumulative_extra_mb']) for r in table
                        if r['method'] == PERSISTENT and mine(r) and r['cumulative_extra_mb'] is not None)
        reference = space_axis.plot([p[0] for p in points], [p[1] for p in points], '--', color='0.15', linewidth=0.8 * thin,
                                    label=PERSISTENT + ' (saves everything)') if points else []
        key = ends(space_axis, [r for r in table if r['project'] == project],
                   [r for r in data['fig2'] if r.get('point') == 'unattributed end' and r['project'] == project],
                   'step', 'cumulative_extra_mb', space_methods, legend=False, scale=small)
        extra_keys += reference + ([key] if key else [])
        time_axis.set_ylabel('Poco' if project == 'poco' else project, fontsize=TEXT['label'], fontweight='bold')
        for axis in (time_axis, space_axis):
            axis.tick_params(labelsize=TEXT['tick'], pad=1, length=2)
            if row == len(projects) - 1:
                axis.set_xlabel('step', fontsize=TEXT['label'])
    # Both columns are cumulative, as the caption says: at the title size "cumulative" no longer fits a column.
    axes[0][0].set_title('tool time (s)', fontsize=TEXT['title'], fontweight='bold')
    axes[0][1].set_title('retained space (MB)' if split else 'retained space (MB), CRAB with images', fontsize=TEXT['title'], fontweight='bold')
    for axis in axes.flat:
        own_log_ticks(axis)
    # fmt's and zstd's time curves run together on their log axes: a linear inset spreads steps 10-15, high enough
    # in the panel that its tick labels stay inside. zstd's leaves out ContextFS and BranchFS, far above the rest.
    # Each inset and its tick labels stand 2 pt or more clear of the panel's curves at the rows' height
    #  zstd's taller one touched them, its "300" within half a point of the lowest curves.
    for project, bounds, leave_out in (('fmt', (0.435, 0.18, 0.53, 0.45), ()), ('zstd', (0.54, 0.18, 0.42, 0.32), ('ContextFS', 'BranchFS'))):
        if project in projects:
            zoom_inset(axes[projects.index(project)][0], 10, 15, bounds, leave_out)
    # CRAB's dashed line is named by one arrow, not a key entry: in git's panel, where no other
    # curve lies between CRAB's two lines; otherwise the first panel that can take it.
    # A third of the way along, in a smaller type: at the middle and the note size, the label ran past the panel's
    # right edge and onto the curves above and below it, which lie only a decade apart here.
    for project in sorted(projects, key=lambda p: p != 'git'):
        if crab_image_arrow(axes[projects.index(project)][1], style['CRAB'][0], where=0.3, lift=0.72, fontsize=5.4):
            break
    outside(figure, [line for axis in axes[:, 0] for line in axis.get_lines()] + extra_keys, ncol=3)
    # The project names stand at the figure's left edge and the right panels end at its right edge, as the column
    # of the paper does: under the default margin (1.08 of the 10 pt font, on every side) the
    # names stood 11 pt inside the column, which read as the panels pushed to the right.
    layout_under_key(figure, pad=COLUMN_PAD, w_pad=0.3, h_pad=0.3); save_figure(figure, out / 'fig2.pdf'); plt.close(figure)
    # Companion to Fig 2: endpoint storage with an additive CRAB decomposition.
    endpoints = [r for r in data['space_parts'] if r['workload'].startswith('w4a ') and timing_project(r['workload'].split(' ', 1)[1])]
    if endpoints:
        projects = sorted({timing_project(r['workload'].split(' ', 1)[1]) for r in endpoints}, key=lambda p: (p == 'poco', p))
        figure, axes = plt.subplots(1, len(projects), figsize=(4.3 * len(projects), 4.8), squeeze=False, sharey=True)
        endpoint_methods = MAIN[1:] + [PERSISTENT]
        for axis, project in zip(axes[0], projects):
            for i, method in enumerate(endpoint_methods):
                row = next((r for r in endpoints if r['method'] == method and timing_project(r['workload'].split(' ', 1)[1]) == project), None)
                if not row or row.get('stack_total_mb') is None:
                    continue
                total = row['stack_total_mb']
                if method == 'CRAB':
                    draw_crab(axis, i, 0.8, row, '', total)
                    process = row.get('stack_process_mb')
                    if total > 0 and process is not None:
                        axis.annotate('%.1f%% process' % (100 * process / total), (i, total),
                                      xytext=(0, 3), textcoords='offset points', ha='center', fontsize=6)
                else:
                    axis.bar(i, total, color=style[method][0])
                coverage = next((r for r in data['fig2'] if r.get('point') == 'coverage' and
                                 (r['project'], r['method']) == (project, method)), None)
                if coverage and coverage['last_step'] < coverage['steps']:
                    axis.annotate('%d/%d steps' % (coverage['last_step'], coverage['steps']), (i, total),
                                  xytext=(0, 4), textcoords='offset points', ha='center', fontsize=6)
            axis.set_yscale('log')
            axis.set_xticks(range(len(endpoint_methods)), endpoint_methods, rotation=45, ha='right', fontsize=7)
            axis.set_title(project, fontsize=9)
        axes[0][0].set_ylabel('retained growth at row end (MB)')
        figure.legend(handles=crab_handles, loc='lower center', ncol=3, fontsize=8)
        figure.suptitle('W4a endpoint storage: one observed lower-median-total run per method', fontsize=10)
        figure.tight_layout(rect=(0, 0.045, 1, 0.99)); save_figure(figure, out / 'fig2_space.pdf', bbox_inches='tight'); plt.close(figure)

    # Fig 3, in ms, MB and s, sized for one paper column in Fig 1/2's style: bold short panel
    # titles, the key above in bold, each log panel its own range. A point is the median across
    # rows, its band the quartiles across rows; fig3.csv keeps the row counts and the extremes, and
    # the caption says what the ring, the dotted lines and the crosses mean.
    small, thin = 1.0, 0.9    # marker and line scale for a single column 
    # Panels in Fig 4's proportions: height 0.65 of width, under the key and KEY_GAP.
    figure, axes = plt.subplots(2, 2, figsize=(3.45, 3.45))
    axes[0][1].sharey(axes[0][0])
    def subtitle(axis, text):
        # What the y axis measures, under the panel title instead of a rotated label: the panels keep their width.
        axis.text(0.5, 1.015, text, transform=axis.transAxes, ha='center', va='bottom', fontsize=TEXT['note'], color='0.2')

    for axis, panel, label, cohort, title in (
            (axes[0][0], 'bytes', 'bytes changed per step', 'w4s-bytes', '(a) bytes per step'),
            (axes[0][1], 'files', 'files rewritten', 'w4s-files', '(b) files'),
            (axes[1][0], 'cumulative_bytes', 'steps', 'w4c-depth or w4s-growth', '(c) history depth')):
        table = scaled(panel, 1e6)
        lines(axis, table, 'x', 'median', MAIN[1:], log_x=panel != 'cumulative_bytes', log_y=True, scale=small, weight=thin)
        spread(axis, table)
        at_timeout = [r for r in table if r.get('rows_at_timeout')]
        if at_timeout:
            axis.plot([r['x'] for r in at_timeout], [r['median'] for r in at_timeout], 'o', markersize=4, markeredgewidth=0.5, markerfacecolor='none', color='black', label='_timeout')
        axis.set_xlabel(label, fontsize=TEXT['label']); axis.set_title(title, fontsize=TEXT['title'], fontweight='bold', pad=9); no_rows(axis, cohort)
    axes[0][0].set_xticks([4096, 2 ** 20, 2 ** 30], ['4 KiB', '1 MiB', '1 GiB']); axes[0][0].xaxis.set_minor_locator(NullLocator())
    end_key = ends(axes[1][0], scaled('cumulative_bytes', 1e6), scaled('cumulative_bytes_unattributed_end', 1e6), 'x', 'median', MAIN[1:], legend=False, scale=small)
    # CRAB with and without its runtime (process-image) snapshots, as in Fig 2: same colour, the second dashed.
    lines(axes[1][0], scaled('cumulative_bytes_without_process', 1e6), 'x', 'median', ['CRAB'], log_y=True, dash='--', suffix=' without process images', scale=small, weight=thin)
    crab_bare = [line for line in axes[1][0].get_lines() if line.get_label() == 'CRAB without process images']
    for line in crab_bare:
        line.set_color(CRAB_BARE); line.set_markerfacecolor('white')
    # Left of the middle, clear of the right edge, and in Fig 2's smaller type now that the flatter panel narrows
    # the gap between CRAB's two lines.
    crab_image_arrow(axes[1][0], style['CRAB'][0], where=0.3, lift=0.6, fontsize=5.4)
    # (d): one history per distance, by resumption path. The method's own restore solid, end to
    # end (with the agent's resumption) dotted; a failed restore marked at the foot of the axis.
    distance = [r for r in data['fig3'] if r.get('source') == DISTANCE_SOURCE]
    own, whole = scaled('restore_native', 1e9, distance), scaled('restore', 1e9, distance)
    for path in sorted({r.get('path') for r in own}, key=repr):
        lines(axes[1][1], own, 'x', 'median', MAIN[1:], lambda r, p=path: r.get('path') == p, log_x=True, log_y=True, suffix=' (%s)' % path if path else '', scale=small, weight=thin)
    spread(axes[1][1], own)
    for path in sorted({r.get('path') for r in whole}, key=repr):
        lines(axes[1][1], whole, 'x', 'median', MAIN[1:], lambda r, p=path: r.get('path') == p, log_x=True, log_y=True, dash=':', suffix=' adjusted / reference' if adjusted else ' end to end', scale=small, weight=thin)
    no_rows(axes[1][1], DISTANCE_SOURCE)
    keys = []
    if own or whole:
        # The caption says what the whole restore leaves out; the key stays within the column.
        keys += axes[1][1].plot([], [], ':', color='0.3', linewidth=thin, label='dotted: whole restore')
    failed = [r for r in distance if r['panel'] == 'restore_failed']
    for r in failed:
        axes[1][1].plot([r['x']], [0.02], 'x', markersize=3, transform=axes[1][1].get_xaxis_transform(), color=style.get(r['method'], ('0.3',))[0], clip_on=False)
    if failed:
        keys += axes[1][1].plot([], [], 'x', markersize=3, color='0.3', label='x: restore failed, no value')
    axes[1][1].set_xlabel('rollback distance (tools)', fontsize=TEXT['label'])
    axes[1][1].set_title('(d) rollback distance', fontsize=TEXT['title'], fontweight='bold', pad=9)
    axes[0][1].tick_params(labelleft=False)
    for axis, text in ((axes[0][0], 'wait per call (ms)'), (axes[0][1], 'wait per call (ms)'), (axes[1][0], 'retained space (MB)'), (axes[1][1], 'restore (s)')):
        subtitle(axis, text)
    for axis in axes.flat:
        axis.tick_params(labelsize=TEXT['tick'], pad=1, length=2)
        own_log_ticks(axis)
    candidates = [line for axis in axes[0] for line in axis.get_lines()] + ([end_key] if end_key else []) + keys
    keyed = {line.get_label(): line for line in candidates if not line.get_label().startswith('_')}
    if keyed:
        readable_key(figure.legend(handles=list(keyed.values()), loc='upper center', ncol=3, prop=dict(size=TEXT['key']),
                                   labelspacing=0.3, borderaxespad=0.2, **KEY_LAYOUT))
    layout_under_key(figure, w_pad=0.5, h_pad=0.6); save_figure(figure, out / 'fig3.pdf'); plt.close(figure)
    # Beside the main curves: the anchors, with the main curve thin dotted, and each
    # level's first step, with its later steps dotted.
    figure, axes = plt.subplots(2, 2, figsize=(11, 7.4))
    axes[0][1].sharey(axes[0][0]); axes[1][1].sharey(axes[1][0])
    for axis, panel, main, label, cohort, title in (
            (axes[0][0], 'overwrite_bytes', 'bytes', 'bytes overwritten in place per step', 'w4s-inplace', 'in-place overwrite (w4s-inplace); dotted: whole-file rewrite (w4s-bytes)'),
            (axes[0][1], 'files_fixed_total', 'files', 'files', 'w4s-fixed-total', 'total 400 MiB (w4s-fixed-total); dotted: file size fixed (w4s-files)')):
        table = scaled(panel, 1e6)
        lines(axis, table, 'x', 'median', MAIN[1:], log_x=True, log_y=True)
        spread(axis, table)
        no_rows(axis, cohort)
        lines(axis, scaled(main, 1e6), 'x', 'median', MAIN[1:], log_x=True, log_y=True, dash=':', suffix=' main curve')
        axis.set_xlabel(label); axis.set_title(title + samples(table), fontsize=7)
    byte_ticks(axes[0][0])
    for axis, panel, label, cohort in ((axes[1][0], 'bytes', 'bytes changed per step', 'w4s-bytes'), (axes[1][1], 'files', 'files', 'w4s-files')):
        table = scaled('first_step:' + panel, 1e6)
        lines(axis, table, 'x', 'median', MAIN[1:], log_x=True, log_y=True)
        lines(axis, scaled('later_steps:' + panel, 1e6), 'x', 'median', MAIN[1:], log_x=True, log_y=True, dash=':', suffix=' later steps')
        no_rows(axis, cohort)
        axis.set_xlabel(label); axis.set_title('first step of a level; dotted: median of its later steps' + samples(table), fontsize=7)
    byte_ticks(axes[1][0])
    axes[0][0].set_ylabel('T_wait less framework (ms)' if adjusted else 'T_wait per step (ms)'); axes[1][0].set_ylabel('T_wait less framework (ms)' if adjusted else 'T_wait per step (ms)')
    outside(figure, [line for axis in axes[0] for line in axis.get_lines() if not line.get_label().endswith(' main curve')])
    figure.tight_layout(rect=(0, 0, 1, 0.96)); save_figure(figure, out / 'fig3_side.pdf'); plt.close(figure)
    # Restores by workload, the method's own in one figure, end to end in the other,
    # one point per restore. The sweep's three cohorts vary one thing each and get a median
    # line; the depth row has one distance, drawn on the distance panel's range, and Rollback
    # and W2 mix workloads, so their points stay unconnected.
    for name, key, per_second, what in (('fig3_restore.pdf', 'native_ns', 1e9, "The method's own restore"),
                                        ('fig3_restore_e2e.pdf', 'raw_restore_ns' if adjusted else 'restore_ns', 1e9, "End to end (raw reference): the method's own restore plus agent resumption"),
                                        ('fig3_restore_net.pdf', 'net_restore_ms', 1e3, 'For comparing methods: end to end less the owner process start, bridge rebind, drain, worker rebind and session navigation, restore by restore; evidence and mount recovery not deducted.\nAn estimate: no resident controller was measured. ContextFS and CRAB have no such split: dotted, end to end, not the same basis')):
        figure, axes = plt.subplots(2, 3, figsize=(15, 7.4), sharey=True)
        for axis, label, x_key, xlabel, title, line, chosen in (
                (axes[0][0], 'w4s-restore-bytes', 'level', 'bytes changed per step', 'W4c, restore 2 steps back (w4s-restore-bytes)', True, lambda r: r['source'] == 'w4s-restore-bytes'),
                (axes[0][1], 'w4s-restore-files', 'level', 'files', 'W4c, restore 2 steps back (w4s-restore-files)', True, lambda r: r['source'] == 'w4s-restore-files'),
                (axes[0][2], 'w4s-distance', 'distance', 'rollback distance (tools)', 'W4c, one history per distance (w4s-distance)', True, lambda r: r['source'] == DISTANCE_SOURCE),
                (axes[1][0], 'w4c-depth', 'distance', 'rollback distance (tools)', 'W4c depth row (w4c-depth): restore 199 steps back', False, lambda r: r['source'] == 'w4c-depth'),
                (axes[1][1], 'rollback', 'distance', 'rollback distance (tools)', 'Rollback: distance mixes file operations and four projects', False, lambda r: r['group'] == 'Rollback'),
                (axes[1][2], 'w2', 'distance', 'rollback distance (tools)', 'W2: real tasks, distance mixes tree size', False, lambda r: r['group'] == 'W2')):
            table = [r for r in data['restores'] if chosen(r) and r[key] is not None and r[x_key] and r[x_key] > 0]
            for index, m in enumerate(MAIN[1:]):
                mine = [r for r in table if r['method'] == m]
                colour, _, marker = style.get(m, ('0.3', '-', 'o'))
                # Side by side at one x, on a log axis; the CSV keeps the true x.
                nudge = 1 if line else 1 + 0.04 * (index - 2.5)
                for failed, face in ((False, colour), (True, 'none')):
                    points = [r for r in mine if (r['equivalence'] == 'differs') == failed]
                    if points:
                        axis.plot([r[x_key] * nudge for r in points], [r[key] / per_second for r in points], marker, linestyle='none', color=colour, markerfacecolor=face,
                                  markersize=3, alpha=0.7, label='_point')
                if line and mine:
                    levels = sorted({r[x_key] for r in mine})
                    axis.plot(levels, [quantile([r[key] / per_second for r in mine if r[x_key] == x], 0.5) for x in levels], '-', color=colour, linewidth=2 if m == 'RegenFS-Opt' else 1, label=m)
                # Beside the net, a method without one is only a reference, end to end and marked so: never on the net's curve.
                reference = [r for r in data['restores'] if chosen(r) and r['method'] == m and r['net_status'] == 'not_applicable' and r['restore_ns'] is not None and r[x_key] and r[x_key] > 0]
                if key == 'net_restore_ms' and line and reference:
                    levels = sorted({r[x_key] for r in reference})
                    axis.plot(levels, [quantile([r['restore_ns'] / 1e9 for r in reference if r[x_key] == x], 0.5) for x in levels], ':', color=colour, linewidth=1, label=m + ' end to end, not the same basis')
            axis.set_xscale('log'); axis.set_yscale('log', nonpositive='mask')
            if x_key == 'level' and label == 'w4s-restore-bytes':
                byte_ticks(axis)
            no_rows(axis, label)
            axis.set_xlabel(xlabel); axis.set_ylabel('restore less measured framework (s)' if key == 'net_restore_ms' else 'restore (s)'); axis.set_title('%s\n%d restores' % (title, len(table)), fontsize=7)
        # The depth row restores at one distance (199): on its own a log axis would zoom to that point and crowd its
        # ticks, so it takes the distance panel's range.
        axes[1][0].set_xlim(axes[0][2].get_xlim())
        outside(figure, [line_ for axis in axes[0] for line_ in axis.get_lines()], 'lower center')
        negative = sum(r[key] is not None and r[key] <= 0 for r in data['restores'])
        figure.suptitle(what + '.\nA point is one restore; hollow: the state differs from the target. '
                        'RegenFS-Base and opt, the two reds, are two scheduling configurations.' +
                        (' %d not above zero, not drawn on this axis.' % negative if negative else ''), fontsize=8)
        figure.tight_layout(rect=(0, 0.04, 1, 1)); save_figure(figure, out / name); plt.close(figure)
    # Fig 4 (file fig5), from W4b2 only (fig5, W4B_SOURCE), in Fig 2's style for one paper column:
    # fio's three series, the small-file sweep and every method's build+test time against NoCP. As the plan's chart
    # table says, RegenFS is Opt only; its Persistent, Observe and Base arms go to Table 4b (fio's stay in fig5.csv).
    # Each panel keeps its own log range and names its unit at the top of its y axis; a vertical line is
    # the spread across rows, or the report's CI for a ratio. What was not measured and the builds that fell back to
    # -j1 stay in fig5.csv and the caption. Block sizes, file counts and projects come from the data.
    small_scale, thin = 1.0, 0.9    # markers 2.4 pt 
    figure = plt.figure(figsize=(3.45, 4.4))    # 4.7 in less the 21 pt the key stood too far above the panels
    grid = figure.add_gridspec(3, 2)
    panels = [figure.add_subplot(grid[0, 0]), figure.add_subplot(grid[0, 1]), figure.add_subplot(grid[1, 0]),
              figure.add_subplot(grid[1, 1])]
    methods = [m for m in MAIN if m != 'RegenFS-Base']
    colour_of = lambda m: style.get(m, ('0.3',))[0]
    def subtitle(axis, text):
        axis.text(0.5, 1.015, text, transform=axis.transAxes, ha='center', va='bottom', fontsize=TEXT['note'], color='0.2')
    def unit(axis, text):
        # The y axis's unit at its top, under the title; what is measured stays centred.
        axis.text(0, 1.015, text, transform=axis.transAxes, ha='left', va='bottom', fontsize=TEXT['note'], color='0.2')
    for axis, series, title in ((panels[0], 'write', '(a) sequential write'), (panels[1], 'write + sync', '(b) write + sync'),
                                (panels[2], 'randread', '(c) random read')):
        table = [dict(r, value=r['value'] / 1e6, low=r['low'] / 1e6 if r.get('low') is not None else None, high=r['high'] / 1e6 if r.get('high') is not None else None)
                 for r in data['fig5'] if r['panel'] == 'fio' and r['series'] == series and r['value'] is not None]
        off = FIO_OFF_SCALE.get(series)
        off_points = {r['x_bytes']: r['value'] for r in table if r['method'] == off}
        floor = {}
        for r in table:
            if r['method'] != off:
                floor[r['x_bytes']] = min(floor.get(r['x_bytes'], r['value']), r['value'])
        if not off_points or any(x not in floor or value * 10 > floor[x] for x, value in off_points.items()):
            off_points = {}    # not a decade below every other method at each block size: drawn as usual
        if off_points:
            # (user): the others spread over the panel; the arrow and the range say where ContextFS lies.
            table = [r for r in table if r['method'] != off]
            axis.annotate('%s:\n%.2g–%.2g MB/s ↓' % (off, min(off_points.values()), max(off_points.values())), (0.97, 0.04),
                          xycoords='axes fraction', ha='right', va='bottom', fontsize=TEXT['note'], color=colour_of(off), fontweight='bold',
                          linespacing=0.95)
        lines(axis, table, 'x_bytes', 'value', methods, log_x=True, log_y=True, scale=small_scale, weight=thin)
        for r in table:
            if r['low'] is not None:
                axis.plot([r['x_bytes']] * 2, [r['low'], r['high']], color=colour_of(r['method']), linewidth=0.6, label='_spread')
        sizes = sorted({(r['x_bytes'], r['x']) for r in table})
        if sizes:
            # Every block size has a tick; past five, every other one a label, or they run together at this width.
            axis.set_xticks([size[0] for size in sizes], [size[1] if len(sizes) <= 5 or i % 2 == 0 else '' for i, size in enumerate(sizes)])
            axis.xaxis.set_minor_locator(NullLocator())
        # A report written before it kept the sync has the rows but not this series.
        no_rows(axis, 'a report that keeps the sync' if series.endswith('sync') and any(r['panel'] == 'fio' for r in data['fig5']) else W4B_SOURCE)
        axis.set_xlabel('I/O block size', fontsize=TEXT['label']); axis.set_title(title, fontsize=TEXT['title'], fontweight='bold', pad=9); unit(axis, 'MB/s')
    small = [r for r in data['fig5'] if r['panel'] == 'small']
    lines(panels[3], small, 'x', 'value', methods, log_x=True, log_y=True, scale=small_scale, weight=thin)
    if small:
        counts = sorted({r['x'] for r in small})
        panels[3].set_xticks(counts, ['%gk' % (x / 1000) if x >= 1000 else str(x) for x in counts]); panels[3].xaxis.set_minor_locator(NullLocator())
    no_rows(panels[3], W4B_SOURCE)
    # What is timed goes under the axis: beside the unit at the top it no longer fits the panel at the note size.
    panels[3].set_xlabel('files (create + stat + delete)', fontsize=TEXT['label'])
    panels[3].set_title('(d) small files', fontsize=TEXT['title'], fontweight='bold', pad=9)
    unit(panels[3], 'ops/s')
    builds = [r for r in data['fig5'] if r['panel'] == 'build' and r['value'] is not None]
    # Tests that timed out in at least half of a method's passes: no value, a mark at the top.
    stops = [r for r in data['fig5'] if r['panel'] == 'build' and r['value'] is None and r.get('status')]
    projects = sorted({r['x'] for r in builds + stops}, key=lambda p: (p == 'poco', p))    # Poco last, as in Tables 4a and 4b
    shown = [m for m in methods if any(r['method'] == m for r in builds + stops)]
    # A few ratios far above the rest (the FUSE methods' serial builds) would press the others onto NoCP's line: when one
    # passes 2, the axis breaks at 1.5, the ratios up to 1.5 below and the rest above, each part with its own range
    #.
    values = sorted(r['value'] for r in builds)
    near_values, far_values = [v for v in values if v <= 1.5], [v for v in values if v > 1.5]
    cut = (near_values[-1], far_values[0]) if near_values and far_values and far_values[-1] > 2 else None
    if cut:
        band = grid[2, :].subgridspec(2, 1, height_ratios=(1, 1.6), hspace=0.08)
        far = figure.add_subplot(band[0]); near = figure.add_subplot(band[1], sharex=far)
        build_axes = [far, near]
    else:
        near = far = figure.add_subplot(grid[2, :])
        build_axes = [near]

    def spread(r):
        # Poco's points are drawn without an interval; fig5.csv and Table 4b keep it.
        return None if r['x'] == 'poco' or r['ci_low'] is None else (r['ci_low'], r['ci_high'])

    for index, m in enumerate(shown):
        marker = style.get(m, ('0.3', '-', 'o'))[2]
        # A star draws smaller than a circle or a triangle of the same size: one visual size for every method.
        size = 4.2 if marker == '*' else 3
        for r in (r for r in builds + stops if r['method'] == m):
            x = projects.index(r['x']) + (index - (len(shown) - 1) / 2) * 0.8 / len(shown)
            if r['value'] is None:
                # At the top of the upper part, open, its status written up beside it: a place, not a value.
                from matplotlib.transforms import blended_transform_factory
                on_top = blended_transform_factory(far.transData, far.transAxes)
                far.plot([x], [0.8], marker, color=colour_of(m), markersize=size, markerfacecolor='white',
                         transform=on_top, clip_on=False, label='_stopped')
                # Written level, to the mark's left: upright at the note size it ran past the top of the panel.
                far.text(x - 0.08, 0.8, r['status'], transform=on_top, ha='right', va='center', fontsize=TEXT['note'],
                         color=colour_of(m), label='_stopped')
                continue
            # Each point and its interval on its own part only: drawn on both, a point near the break left a clipped
            # piece of its marker or line on the other part.
            axis = far if cut and r['value'] > cut[0] else near
            if spread(r):
                axis.plot([x, x], spread(r), color=colour_of(m), linewidth=0.7, label='_spread')
            axis.plot([x], [r['value']], marker, color=colour_of(m), markersize=size, label='_point')
            if r.get('timed_out_passes'):
                # Fewer than half of its passes timed out: the median, shown without an interval. A pass where a test
                # failed is timed as usual and only noted in Table 4b.
                axis.text(x + 0.05, r['value'], '%d/%d timeout' % (r['timed_out_passes'], r['passes']),
                          ha='left', va='center', fontsize=TEXT['note'], color=colour_of(m), label='_stopped')
    if builds:
        for axis in build_axes:
            axis.set_yscale('log')
        near.axhline(1, color='0.3', linewidth=0.5)
        near.set_xticks(range(len(projects)), [BUILD_LABELS.get(p, p) for p in projects])
    else:
        near.text(0.5, 0.5, 'no rows from ' + W4B_SOURCE, transform=near.transAxes, ha='center', fontsize=7, color='0.3')
    far.set_title('(e) full build and tests', fontsize=TEXT['title'], fontweight='bold', pad=9)
    unit(far, 'ratio to NoCP')
    panels += build_axes
    for axis in panels:
        axis.tick_params(labelsize=TEXT['tick'], pad=1, length=2)
        own_log_ticks(axis)
        low, high = axis.get_ylim()
        if axis.get_yscale() == 'log' and 0 < low and high < 3 * low:
            # Under a factor of three (write + sync without ContextFS, 87-187 MB/s): 1, 2 and 5 leave one label.
            from matplotlib.ticker import MaxNLocator
            axis.yaxis.set_major_locator(MaxNLocator(4, steps=[1, 2, 2.5, 5, 10]))
    if builds:
        from matplotlib.ticker import FixedLocator, FuncFormatter, LogLocator
        plain = FuncFormatter(lambda v, _: '%g' % round(v, 2))
        if cut:
            lows = [(spread(r) or [r['value']])[0] for r in builds if r['value'] <= cut[0]] + [1.0]
            highs = [(spread(r) or [r['value']])[-1] for r in builds if r['value'] <= cut[0]]
            bottom, top = min(lows) * 0.98, min(max(highs + [cut[0]]) * 1.02, (cut[0] * cut[1]) ** 0.5)
            near.set_ylim(bottom, top)
            near.yaxis.set_major_locator(FixedLocator([v / 10 for v in range(1, 100) if bottom <= v / 10 <= top]))
            highest = max((spread(r) or [r['value']])[-1] for r in builds)
            # Room for a whole marker at either end, and above the highest value for the marks of tests that did not complete.
            far.set_ylim(cut[1] / 1.3, highest * (2.2 if stops else 1.3))
            far.yaxis.set_major_locator(LogLocator(base=10, subs=(1.0, 2.0, 5.0)))
            for axis in build_axes:
                axis.yaxis.set_major_formatter(plain); axis.yaxis.set_minor_locator(NullLocator())
            # The break: the facing spines go, short diagonals mark it.
            far.spines['bottom'].set_visible(False); near.spines['top'].set_visible(False)
            far.tick_params(labelbottom=False, bottom=False)
            for axis, y in ((far, 0), (near, 1)):
                for x in (0, 1):
                    axis.plot([x - 0.012, x + 0.012], [y - 0.04, y + 0.04], transform=axis.transAxes, color='0.3', linewidth=0.6, clip_on=False, label='_break')
        else:
            # The ratios span about one decade: label 1, 2 and 5 of each, as plain numbers.
            if stops:
                low, high = near.get_ylim()
                near.set_ylim(low, high * 1.8)
            near.yaxis.set_major_locator(LogLocator(base=10, subs=(1.0, 2.0, 5.0)))
            near.yaxis.set_major_formatter(plain)
    # Opt is RegenFS's only configuration here: named plain RegenFS, as in Fig 1's space panel.
    for line in (line for axis in panels for line in axis.get_lines() if line.get_label() == 'RegenFS-Opt'):
        line.set_label('RegenFS')
    # The key in the methods' order, RegenFS last: in the panels' order ContextFS, which the
    # first two panels name in words, came after it.
    rank = {m: k for k, m in enumerate(methods + ['RegenFS'])}
    outside(figure, sorted((line for axis in panels[:3] for line in axis.get_lines()), key=lambda line: rank.get(line.get_label(), len(rank))), ncol=3)
    layout_under_key(figure, w_pad=0.5, h_pad=0.6); save_figure(figure, out / 'fig5.pdf'); plt.close(figure)
    plot_recovery_cost(plt, out, data['fig6'], style, adjusted)


def plot_recovery_cost(plt, out, table, style, adjusted):
    """Fig 6: independent point estimates, with rebuild after readiness."""
    cost = {(r['method'], r.get('path'), r['segment']): r
            for r in current_restore_rows([r for r in table if r['panel'] == 'cost'])}
    observations = collections.defaultdict(list)
    for r in table:
        if r['panel'] == 'restore':
            observations[r['method'], r.get('path')].append(r)
    groups = [(m, p) for m in MAIN[1:] for p in sorted({p for mm, p, _ in cost if mm == m}, key=str)]
    figure, axes = plt.subplots(1, 5, figsize=(12, max(3.2, 1.6 + 0.27 * len(groups))), sharey=True,
                                gridspec_kw=dict(width_ratios=(1, 1, 1, 2, 1.2)))
    native, ready, total, rebuild, later = axes
    ready.sharex(native)
    total.sharex(native)
    columns = [(native, 'native_restore', 'Native restore', 1), (ready, 'resumption', 'Resumption', 1),
               (total, 'restore_total', 'Total to readiness', 1), (later, 'after_restore', 'Later session\n(context)', 60)]
    for axis, _, title, divisor in columns:
        axis.set_title(title, fontsize=9)
        axis.set_xlabel('minutes' if divisor == 60 else 'seconds')
    rebuild.set_title('Post-restore rebuild window', fontsize=9)
    rebuild.set_xlabel('seconds (log scale)')
    rebuild.set_xscale('log')
    has_bounds = False
    labels = []
    path_label = {'in_process': 'in process', 'relaunch': 'relaunch', None: 'method path'}
    for y, (m, path) in enumerate(groups):
        labels.append(f'{m} · {path_label.get(path, path)}')
        colour, _, marker = style[m]
        for axis, segment, _, divisor in columns:
            cell = cost.get((m, path, segment), {})
            median = cell.get('median')
            if median is None:
                axis.text(0.5, y, 'missing', transform=axis.get_yaxis_transform(), ha='center', va='center', fontsize=7, color='0.4')
                continue
            if cell.get('q1') is not None and cell.get('q3') is not None:
                axis.plot([cell['q1'] / divisor, cell['q3'] / divisor], [y, y], color=colour, linewidth=1, alpha=0.6)
            status = cell.get('framework_status')
            # Old CSVs predate per-cell status. Their path contract makes CRAB,
            # ContextFS and legacy relaunch totals unpartitioned raw references.
            unpartitioned = status == 'not_applicable' if status else m in ('CRAB', 'ContextFS') or path == 'relaunch'
            raw_reference = adjusted and unpartitioned and segment in ('resumption', 'restore_total')
            axis.plot(median / divisor, y, marker, color=colour, markerfacecolor='none' if raw_reference else colour,
                      markersize=3.4, markeredgewidth=0.65, label='_median')

        if m not in AGENTSFS:
            rebuild.text(0.5, y, '—', transform=rebuild.get_yaxis_transform(), ha='center', va='center', color='0.4')
            continue
        lower = cost.get((m, path, 'rebuild'), {})
        upper = cost.get((m, path, 'rebuild_upper'), {})
        def frequency(cell):
            count = (cell.get('n') or 0) + (cell.get('missing') or 0)
            text = f"{cell.get('above_zero', 0)}/{count}" if count else 'N/A'
            return text + (f" ({cell['missing']} unknown)" if cell.get('missing') else '')
        rebuild.text(0.03, y - 0.14, frequency(lower) + ' lower · ' + frequency(upper) + ' upper',
                     transform=rebuild.get_yaxis_transform(), va='bottom', color=colour, fontsize=7)
        bounds = [(r.get('rebuild_seconds'), r.get('rebuild_upper_seconds')) for r in observations[m, path]
                  if (r.get('rebuild_upper_seconds') or 0) > 0]
        for i, (lo, hi) in enumerate(sorted(bounds, key=lambda p: (p[1], p[0] or 0))):
            has_bounds = True
            lane = y - 0.06 + 0.42 * (i + 0.5) / len(bounds)
            if lo is not None and lo > 0:
                rebuild.plot([lo, hi], [lane, lane], color=colour, alpha=0.7, linewidth=1)
                rebuild.plot(lo, lane, '|', color=colour, markersize=4)
            rebuild.plot(hi, lane, '|', color=colour, markersize=4)
    if not has_bounds:
        rebuild.set_xlim(1, 10)  # Empty log panel; no synthetic observations.
    native.set_yticks(range(len(groups)), labels, fontsize=8)
    native.set_ylim(len(groups) - 0.5 if groups else 0.5, -0.5)
    for axis in axes:
        axis.grid(axis='x', alpha=0.2)
        for y in range(len(groups) - 1):
            axis.axhline(y + 0.5, color='0.9', linewidth=0.6)
        axis.spines[['top', 'right']].set_visible(False)
    scope = ('Resumption and total deduct measured owner start, bridge rebind, drain, worker rebind and session navigation. Open markers are raw: no applicable split.\n'
             if adjusted else '')
    figure.text(0.5, 0.01, scope + 'Points / IQRs use all known restores per method/path. Total uses each restore’s measured parts; independent medians are never added.\n'
                'Later time includes model work and excludes degraded upstream rows.\n'
                'Rebuild: positive bounds / restores; one interval per run with a positive upper bound. Lower = longest build/mixed call; upper = sum.',
                ha='center', va='bottom', fontsize=7)
    figure.tight_layout(rect=(0, 0.19 if adjusted else 0.14, 1, 1))
    save_figure(figure, out / 'fig6.pdf')
    plt.close(figure)
