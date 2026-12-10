# Run an evaluation

Use [README.md](README.md) and [DEV.md](DEV.md) to prepare the anonymous source
checkout and fixed dependencies. Run commands on the Linux x86_64/KVM host
that owns the experiment VMs. Every work and output directory is supplied by
the operator; select a fresh output directory for a new run.

## Select entries

The executable evaluation catalog is `configs/experiments.json`. List it before
running; each entry identifies a workload, method, configuration, and repeat:

```sh
./benchmark/run.sh list
./benchmark/run.sh list --filter 'w4a.git.nocp.*'
```

`--ids FILE` selects explicit entry identifiers, one per line. `--filter GLOB`
can be repeated. Use `benchmark/run.sh <command> --help` for command-specific
options, resource checks, and path requirements.

## Execute

```sh
./benchmark/run.sh run --filter 'w4a.git.nocp.*' \
  --work <new-work-directory> --output <new-raw-directory>
```

The driver builds the dependency snapshot and fresh row VMs, runs the selected
entries, and exports their evidence. The [VM guide](debian13-qemu/README.md)
describes storage planning and explicit `vm build`, `vm smoke`, and `vm check`
commands. Native methods require the prepared kernel and their original
filesystem facilities; successful source checks alone do not establish native
qualification.

Real-model tasks require the operator's own provider credentials. The driver
uses an external private credential file at the documented ignored location;
this source distribution includes no credentials. W4 uses scripted workload
inputs, without paid model calls.

## Derive fresh results

```sh
./benchmark/run.sh all --input <new-raw-directory> --output <new-derived-directory>
```

The same steps are individually available as `report`, `select`, `check`, `csv`,
and `plot`. Selection takes the latest valid run for each entry. Preserve failed
evidence; use `select --since` or `--exclude` when deliberately changing which
new runs count. Outputs from different native implementations or incompatible
runtime configurations need separate interpretation.

The package contains reporting and drawing code, with no precomputed paper
measurements. To draw from newly generated plotting CSVs:

```sh
python3 -m plots --input <new-csv-directory> --output <new-figure-directory>
```

Plotting dependencies are pinned in `plots/requirements.txt`. The table and page
generators in `scripts/` also consume newly generated results.
