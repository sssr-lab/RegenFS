# Baseline adapters

First-party adapters and shared helpers used by the Pi harness under
`benchmark/harness/` to drive the pinned baselines. They do not modify the
baseline sources under `baseline/{branchfs,contextfs,crab,deltabox}`.

| File | Role |
|---|---|
| `adapters_branch_context.py` | BranchFS adapter |
| `adapter_agentsfs.py` | RegenFS resident adapter |
| `common.py` | Shared helpers: filesystem oracle and storage collection |

The current evaluation is defined in [the experiment plan](../../docs/experiment-plan.md)
and runs through [`benchmark/run.sh`](../../benchmark/run.sh).
