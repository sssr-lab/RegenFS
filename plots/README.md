# Figure plotting code

This directory draws every figure from the published CSVs in
`results/figures/`, writing each one as PDF and SVG. It needs only those CSVs
and Matplotlib: no raw run data, virtual machine or the rest of the experiment
environment.

## Drawing

From the repository root:

```sh
python3.13 -m venv .venv-plots
.venv-plots/bin/pip install -r plots/requirements.txt
.venv-plots/bin/python -m plots --input results/figures --output figs/
```

- `--output` must be a new directory that does not exist yet.
- `--figures fig1,fig5` draws only the named figures (the name is the output
  file name without its suffix); `--format pdf` writes one format only (may be
  repeated; PDF and SVG by default, PNG optional).
- `--input` takes a directory (CSVs found recursively) or a single CSV file,
  and may be repeated. A missing main-figure CSV leaves that part as an empty
  panel; `policy_points.csv` enables the replacement-policy figure `policy`.

`benchmark/run.sh plot` in the experiment pipeline calls the same code with the
same arguments:

```sh
AGENTSFS_PYTHON=$PWD/.venv-plots/bin/python benchmark/run.sh plot --input results/figures --output figs/
```

## Versions

`requirements.txt` pins Matplotlib and all of its dependencies as used to draw
the published figures. All text uses Matplotlib's bundled DejaVu Sans, never a
system font.

To compare two runs byte for byte, fix SVG's random ids and PDF's creation
time: set `MPLCONFIGDIR` to a directory holding a `matplotlibrc` with only
`svg.hashsalt : agentsfs`, and set `SOURCE_DATE_EPOCH=0`.

## Files

| File | Contents |
|---|---|
| `draw.py` | entry point: reads the CSVs (empty values read as missing), dispatches by name to the two modules below, writes the output directory |
| `main_figures.py` | `fig1`–`fig3`, `fig5` (body Fig 4), `fig6` and their companions |
| `policy.py` | the replacement-policy figure `policy` (body Fig 5) |
| `common.py` | shared parts: output formats, displayed names (e.g. DeltaFS-core shown as DeltaFS), ticks and zoom insets |

Method names, order and cohort names come from the reporting code
[`benchmark/harness/figures.py`](../benchmark/harness/figures.py) (which writes
these CSVs using only the Python standard library), so the figures match the
CSVs. `policy.py` defines the replacement-policy projects, capacities and
policy names; `scripts/make-figures.py` selects observations by the same
definitions when it writes `policy_points.csv`.
