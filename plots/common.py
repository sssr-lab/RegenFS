"""What every figure shares: the CSVs' vocabulary, the output formats and the figures' display names, and two axis helpers.

The method names, their order and the cohort names are the statistics' own (benchmark/harness/figures.py, which writes the
CSVs and needs only the standard library), so a figure names what its CSV names. Matplotlib is imported only when drawing.
"""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / 'benchmark/harness'
if str(HARNESS) not in sys.path:
    sys.path.insert(0, str(HARNESS))
from figures import (AGENTSFS, DISTANCE_SOURCE, MAIN, PERSISTENT, W1_GROUPS, W4B_SOURCE,  # noqa: E402,F401
                     current_restore_rows, quantile, timing_project)

# What the figures save: the formats, and only the figures named (None: every figure); draw.redraw sets them.
FORMATS, ONLY = ('pdf', 'svg'), None

# Names shown in the figures; the CSVs and the code keep the method identities.
DISPLAY_NAMES = (('RegenFS persistent (saves everything)', 'RegenFS (no sidecar)'),
                 ('RegenFS persistent', 'RegenFS (no sidecar)'), ('DeltaFS-core', 'DeltaFS'))
# The W1 groups as the figures label them; the CSVs and the tables keep the full names.
GROUP_LABELS = {'compilation': 'Comp.', 'maintenance': 'Maint.', 'greenfield': 'Green.', 'interpreted': 'Interp.'}


# The methods' colours. RegenFS is teal, a fresh, calm colour: Opt the teal itself, Base its
# mint; they took the place of a dark red and a pink that read as an alarm. The baselines keep the clear hues they
# had (blue, amber, purple), DeltaFS gives its green up for a coral so that no green stands beside the teal, and
# NoCP is a lighter grey, since under red-green colour blindness the teal is a grey of the earlier one's lightness.
# The sources are the palettes papers use: the teal and mint are close to those of the Nature (NPG) palette in
# ggsci, the coral is Tableau 10's red. Every pair of the seven is 7.5 or more apart (OKLab distance x100) under
# deuteranopia and protanopia and 10.9 or more in normal vision; the earlier palette's closest pairs were 3.6 and
# 10.5 apart. Earth colours (rust, olive, mustard) separated better still and were rejected as ugly.
COLOURS = {'NoCP': '#a8a7a2', 'BranchFS': '#3b8be0', 'DeltaFS-core': '#e15759', 'ContextFS': '#eda100', 'CRAB': '#6250d6',
           'RegenFS-Base': '#91d1c2', 'RegenFS-Opt': '#009b82', 'RegenFS persistent': '#a07f52', 'RegenFS observe': '#c98a4b'}
# CRAB's parts: its filesystem part (and CRAB without its process images, in Fig 2 and Fig 3) lighter, its metadata darker.
CRAB_BARE, CRAB_METADATA = '#b5acf0', '#3b2e8f'


# Text sizes (pt) of the paper's single-column figures: fig1, fig2, fig3, fig5 and policy. LaTeX scales their
# 3.45 in to the 3.33 in column (x0.97), so ticks, keys and labels print at 6.5 pt or more and notes, insets
# included, at 6 pt.
TEXT = dict(title=7.2, label=7, tick=6.7, key=6.7, note=6.2)
# The margin (in 10 pt font sizes) around a single-column figure whose rows are named at its left edge: the figure
# is set at the column's width, so a wider margin shows as the names and panels standing inside the column.
COLUMN_PAD = 0.25
# The distance (pt) from a figure's key at its top to the panels and their titles under it: the
# key's own padding adds 3 pt, so the two stand about a line of the key apart, where a share of the figure's
# height set aside for the key left up to 24 pt.
KEY_GAP = 3
# One readable size for every key marker, whatever its curve's: the single-column curves draw small markers.
KEY_MARKER, KEY_STAR, KEY_EDGE = 3.6, 4.4, 0.9
# A key's layout: lines long enough to show their dash pattern, normal weight so the key fits the column.
KEY_LAYOUT = dict(handlelength=2.4, handletextpad=0.4, columnspacing=0.8, frameon=False)


def readable_key(legend):
    """Draw a legend's markers at KEY_MARKER (a star at KEY_STAR), with strokes wide enough for x and hollow markers."""
    for handle in legend.legend_handles:
        marker = handle.get_marker() if hasattr(handle, 'get_marker') else None
        if marker not in (None, 'None', '', ' '):
            handle.set_markersize(KEY_STAR if marker == '*' else KEY_MARKER)
            handle.set_markeredgewidth(KEY_EDGE)
    return legend


def layout_under_key(figure, pad=1.08, gap=KEY_GAP, **spacing):
    """Lay the figure's panels out (tight_layout, with its pad and spacing) so that the highest of them, its
    title included, ends gap pt under the figure's key, the legend at its top; without a key, under the top edge."""
    top = 1
    if figure.legends:
        point = figure.dpi / 72
        foot = min(legend.get_window_extent(figure.canvas.get_renderer()).y0 for legend in figure.legends)
        # tight_layout keeps the panels pad font sizes (of the default 10 pt) inside the rectangle it is given.
        top = (foot - gap * point + pad * 10 * point) / figure.bbox.height
    figure.tight_layout(pad=pad, rect=(0, 0, 1, top), **spacing)


def group_label(group):
    """A W1 group's label in a figure; anything else as it is."""
    return GROUP_LABELS.get(group, str(group))


def display_names(figure):
    """Rewrite every text of a figure (keys, ticks, titles) to its display name."""
    from matplotlib.text import Text
    for text in figure.findobj(Text):
        shown = original = text.get_text()
        for name, display in DISPLAY_NAMES:
            shown = shown.replace(name, display)
        if shown != original:
            text.set_text(shown)


def save_figure(figure, path, **kwargs):
    """Use the same render for print and the offline vector preview, in every format of FORMATS."""
    if ONLY is not None and path.stem not in ONLY:
        return
    display_names(figure)
    for suffix in FORMATS:
        figure.savefig(path.with_suffix('.' + suffix), **kwargs)


def own_log_ticks(axis):
    """A log panel's own range: label decades only; one showing fewer than two decade
    ticks also labels 2x and 5x as plain numbers, never the minor ticks."""
    import math
    from matplotlib.ticker import FuncFormatter, LogLocator, NullFormatter
    low, high = axis.get_ylim()
    if axis.get_yscale() == 'log' and low > 0 and math.floor(math.log10(high)) - math.ceil(math.log10(low)) < 1:
        axis.yaxis.set_major_locator(LogLocator(base=10, subs=(1.0, 2.0, 5.0)))
        axis.yaxis.set_major_formatter(FuncFormatter(lambda v, _: '%g' % v))
    axis.yaxis.set_minor_formatter(NullFormatter())


# How many times the usual room a through inset leaves on the side its curves come in from: a quarter of the
# range of the points inside, so that a line that comes in steeply still shows a length of itself.
THROUGH_ROOM = 6


def zoom_inset(axis, first, last, bounds=(0.47, 0.16, 0.5, 0.46), leave_out=(), through=False):
    """The axis's labelled curves over first <= x <= last again, on a linear y axis of their
    own, in an inset at bounds (axes fraction), with the zoomed box marked on the axis; the
    curves named in leave_out stay in the panel only, so the others fill the inset. None
    when fewer than two points of a curve fall in the range. With through, a curve that goes
    on outside the range is drawn whole and cut at the inset's frame, so its line comes in
    from, and leaves towards, its neighbouring points instead of starting at its first point
    inside; the inset's own range stays that of the points inside."""
    curves = []
    for line in axis.get_lines():
        kept = [(x, y) for x, y in zip(line.get_xdata(), line.get_ydata()) if first <= x <= last and y == y]
        if not line.get_label().startswith('_') and line.get_label() not in leave_out and len(kept) > 1:
            curves.append((line, kept))
    if not curves:
        return None
    inset = axis.inset_axes(bounds)
    for line, kept in curves:
        xs, ys = (line.get_xdata(), line.get_ydata()) if through else zip(*kept)
        inset.plot(xs, ys, linestyle=line.get_linestyle(), color=line.get_color(),
                   marker=line.get_marker(), markersize=line.get_markersize() * 0.8, markeredgewidth=line.get_markeredgewidth(),
                   markerfacecolor=line.get_markerfacecolor(), linewidth=line.get_linewidth() * 0.8, zorder=line.get_zorder())
    values = [p[1] for _, kept in curves for p in kept]
    pad = 0.04 * ((max(values) - min(values)) or abs(max(values)) or 1)
    # With through, more room on the side where a curve's points outside the range lie, so that its line shows there.
    beyond = [y for line, _ in curves for y in line.get_ydata() if y == y] if through else []
    inset.set_xlim(first - 0.3, last + 0.3)
    inset.set_ylim(min(values) - pad * (THROUGH_ROOM if min(beyond, default=min(values)) < min(values) else 1),
                   max(values) + pad * (THROUGH_ROOM if max(beyond, default=max(values)) > max(values) else 1))
    # A narrow inset labels its ends only; a wider one ticks every step and labels every other one and the last, so
    # the labels stay apart at TEXT['note'].
    if bounds[2] < 0.5:
        ticks, labelled = [first, last], {first, last}
    else:
        ticks = list(range(int(first), int(last) + 1, 5 if last - first > 6 else 1))
        labelled = set(ticks[::2]) | {ticks[-1]}
        if len(ticks) > 2 and ticks[-2] in labelled:    # the last label and its neighbour would run together
            labelled.discard(ticks[-2])
    inset.set_xticks(ticks, ['%g' % t if t in labelled else '' for t in ticks])
    inset.tick_params(labelsize=TEXT['note'], pad=1, length=1.5)
    inset.grid(axis='y', alpha=0.2)
    # A thinner frame than the panel's, and dashed lines from the zoomed box to it.
    for spine in inset.spines.values():
        spine.set_linewidth(0.5)
    indicator = axis.indicate_inset_zoom(inset, edgecolor='0.35', linewidth=0.5, alpha=0.8)
    for connector in indicator.connectors:
        connector.set_linestyle((0, (3, 2)))
    inset.zoom_marks = indicator    # for a caller that moves the inset's limits and chooses the connectors itself
    return inset
