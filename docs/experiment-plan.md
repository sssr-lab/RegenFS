# Evaluation configuration

The executable experiment definition is
[`configs/experiments.json`](../configs/experiments.json). Its blocks expand
into individual task, method, configuration, and repeat identifiers through
`benchmark/harness/experiments.py`. This document describes those source inputs;
it contains no historical measurements or execution ledger.

## Methods

| Method | Checkpoint policy | Recovery scope |
| --- | --- | --- |
| NoCP | No checkpoints | None |
| BranchFS | Included caller adapter and pinned repair series | Files |
| DeltaFS-core | First-party OverlayFS layered checkpoint implementation | Files |
| ContextFS | Public Pi extension and pinned repair series | Files |
| CRAB | Original scheduler, Inspector, and gate | Files and processes |
| RegenFS-Base | Save after a modifying tool, then request inference | Files |
| RegenFS-Opt | Overlap save with inference; gate the next tool | Files |

RegenFS sidecar data is omitted from checkpoints and dropped on restore; the
next build recreates those outputs. The `persistent`, `observe`, `base`, and
`opt` arms isolate observation, sidecar routing, and asynchronous scheduling.
Public sources and exact versions are recorded in
[`SOURCE-MODULES.json`](../SOURCE-MODULES.json).

## Workload inputs

- W1 uses pinned public coding tasks with original task instructions and scorers.
- W2 uses the registered recovery configuration and frozen tool windows in the catalog.
- W4 uses deterministic scripted workloads under `benchmark/w4/`, including
  code-change replay, builds, storage sweeps, recovery, and route-policy comparisons.
- Task selection rules and their deterministic intermediate selections remain
  under `benchmark/tasks/`; they are inputs to reproducing the selected cohort.

The W4 response interval and W2 windows are explicit frozen parameters. Their
original calibration measurements are omitted. W4 source replay archives are
public code diffs and executable workload inputs, rather than run outputs.

## Metrics and validity

The collectors record checkpoint/restore time, space and write volume, tool and
task execution time, framework overhead, recovery correctness, and original
task scores. Report per-checkpoint and per-task costs with their separate
denominators. A method retains its native checkpoint trigger and recovery scope.

Native operation, public Goal state, advisory verifier decisions, and original
scorer results are separate qualifications. Preserve failures and unavailable
measurements. Report task counts and native resource configuration alongside
comparisons; source or fixture checks do not establish native acceptance.

The [runtime guide](pi-harness-implementation.md) describes instrumentation,
source guards, and recovery protocols. [usage.md](../usage.md) describes how to
run entries and derive fresh results. Historical evidence, selection ledgers,
and precomputed paper tables are not part of this source distribution.
