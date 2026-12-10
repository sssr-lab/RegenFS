# RegenFS benchmark

[`benchmark/run.sh`](run.sh) is the common entry. `run` runs entries of the [experiment catalog](../configs/experiments.json) on one host, each row in a fresh VM, and packs the raw data; `report`, `select`, `check`, `csv` and `plot` (or `all`) turn raw data into the results, and `publish` writes them into `results/`. [usage.md](../usage.md#running-an-evaluation) covers every command; the [VM guide](../debian13-qemu/README.md#disposable-evaluation-rows) the VM steps.

- [Task registry](tasks/README.md): pinned public inputs, materialization and original scoring.
- [Experiment catalog](../configs/experiments.json) and its [templates](../configs/pi/evaluation/README.md): W1 real tasks, W2 seeded recovery, W4 scripted comparisons, route policies.
- [W4 workloads](w4/README.md): builds, storage sweeps, scripted restore checks and route policies.
- [Experiment plan](../docs/experiment-plan.md): frozen definitions, current selection and reporting rules.
- [Harness guide](../docs/pi-harness-implementation.md): setup, development fixtures, monitoring and reports.
