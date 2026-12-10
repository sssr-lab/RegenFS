"""Draw the paper's figures from their CSVs into a new directory, as PDF and SVG.

    python -m plots --input results/figures --output DIR [--figures fig1,fig5] [--format pdf]

Every figure whose CSVs are among the inputs is drawn: the main figures (main_figures.py) from the PLOT_TABLES, a missing
one reading as no rows, and the route-policy figures (policy.py) from policy_points.csv. benchmark/run.sh plot calls redraw().
"""
import argparse
import csv
import importlib.util
from pathlib import Path
import sys

from . import common, main_figures, policy

PLOT_TABLES = ('fig1', 'fig2', 'fig3', 'fig5', 'fig6', 'restores', 'wait_breakdown', 'space_parts')
FORMATS = ('pdf', 'svg', 'png')


def plot_value(value):
    """Read a number, a missing measurement or a label from a plot table."""
    if value == '':
        return None
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value


def plot_inputs(inputs):
    """{table name: CSV path} of the given CSV files and directories (searched recursively); the first of a name wins."""
    found = {}
    for item in map(Path, inputs):
        for path in ([item] if item.is_file() else sorted(item.rglob('*.csv'))):
            found.setdefault(path.stem, path)
    return found


def redraw(inputs, out, only=None, formats=('pdf', 'svg')):
    """Draw every figure whose CSVs are among the inputs (CSV files or directories) into out, a new directory: the main
    figures from the PLOT_TABLES (a missing one reads as no rows), the route-policy figures from policy_points.csv. only names the
    figures to write (None: all), formats their formats."""
    common.FORMATS, common.ONLY = tuple(formats), (set(only) if only else None)
    inputs = inputs if isinstance(inputs, (list, tuple)) else [inputs]
    files = plot_inputs(inputs)
    data = {}
    for name in PLOT_TABLES:
        if name in files:
            with files[name].open(newline='') as stream:
                data[name] = [{key: plot_value(value) for key, value in row.items()} for row in csv.DictReader(stream)]
    if not data and 'policy_points' not in files:
        raise SystemExit('no plotting CSV among %s (%s, policy_points)' % (', '.join(map(str, inputs)), ', '.join(PLOT_TABLES)))
    out.mkdir(parents=True)
    if data:
        main_figures.plot(out, {name: data.get(name, []) for name in PLOT_TABLES})
    if 'policy_points' in files:
        with files['policy_points'].open(newline='') as stream:
            policy.plot_policy(out, [{k: plot_value(v) for k, v in r.items()} for r in csv.DictReader(stream)])


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m plots', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--input', type=Path, action='append', required=True, help='a plotting CSV or a directory of them (repeatable)')
    parser.add_argument('--output', type=Path, required=True, help='a new directory for the figures')
    parser.add_argument('--figures', help='comma-separated figure names to write (fig1,fig2,fig3_restore,policy,...)')
    parser.add_argument('--format', action='append', choices=FORMATS, help='a figure format (repeatable; default pdf and svg)')
    args = parser.parse_args(argv)
    if importlib.util.find_spec('matplotlib') is None:
        raise SystemExit('drawing needs Matplotlib, which %s lacks: pip install -r plots/requirements.txt' % sys.executable)
    if args.output.exists():
        raise SystemExit('%s exists: use a new directory' % args.output)
    redraw(args.input, args.output, args.figures.split(',') if args.figures else None, args.format or ('pdf', 'svg'))
    written = sorted(p.name for p in args.output.iterdir())
    print('%d files in %s' % (len(written), args.output))
    return 0
