# Evaluation templates and locks

What the evaluation runs is the experiment catalog [`configs/experiments.json`](../../experiments.json):
blocks of tasks × methods × repeats that expand to entries with readable ids, each block's comparison
groups and batch name (`benchmark/run.sh list`; [usage.md](../../../usage.md#running-an-evaluation)). The
catalog's `"templates": "pi/evaluation"` points here: this directory holds the files its blocks and
task options name.

| File | Role |
|---|---|
| `default.template.json` | Shared spec template: model, credential policy, the native Goal with its verifier disabled: the agent's first completion claim ends its attempt and the original scorer decides |
| `verifier.template.json` | The same with the LLM Goal verifier on (three rounds); a block selects it with `"template"` |
| `w4.template.json` | W4 task template: the scripted fixture model, no Goal verifier (see [`benchmark/w4`](../../../benchmark/w4/README.md)); the catalog's `task_options` give it to every `w4:` task |
| `swe.profile.json` | SWE-bench Verified declares no resources or agent time limit; preparation requires that to be stated explicitly. The profile sets none and keeps the official scorer limit and network; the catalog gives it to every `swe-bench-verified:` task |
| `original-runners.lock.json`, `swe-runtime.*`, `public-contract-source/` | Pinned original benchmark runners and scorer sources |

## How a catalog block becomes rows

At run time the entries of one block (and, for a route-policy block, of one policy and capacity)
form a batch named by the block's `campaign` (`w1-short`, `w4a-build`, `policy-m2-c48`, ...). The guest
builds the batch's rows from the committed catalog and the entry ids it is sent
(`experiments.Catalog.cohort`, `vm_batch_prepare.load_batch`): each row names its spec template
(`<task>__<system>[-<arm>]`), system and arm, task (`block_id`), repeat and order seed; the batch
gives every row the block's purpose and, when the block sets them:

- `recovery`: one registered recovery for every row of a `recovery` block (a scripted one takes each
  task's restores from `benchmark/w4/catalog.json`; W2's seeded windows are written out in its block).
  Its optional `worker_resumption` (`in_process`, the default, or `relaunch`) selects how a file-only
  method resumes after its restore;
- `evaluation_execution`: the measurement controls (`collection_enabled`, `resource_sampling_interval_s`,
  `checkpoint_storage_scan`); a template that declares them as well is refused;
- `policies` and `capacities`: the sidecar's replacement policy (`m2`, what ships, or `none`, `fifo`,
  `lru` (shown as LRU-size: write recency plus the size gate) and `lru-write` (shown as LRU: without the size gate)) and route limit (2 to 128)
  of every AgentSFS row;
- `bash_timeout_seconds`: the limit on one bash call (default 1800 s for real-model rows);
- `template`: another template file of this directory (all batches of one base use the same one).

Task options (`task_options` in the catalog, by task identity prefix) are merged over the default CRAB
`dataset_prefix` (`afsexperiment/pi-harness-base/<task>`); `template` and `execution_profile` name a
file here. One base may hold several batches; they must agree on template and task options.

## Defaults by use

| Setting | Experiment (`vm`, `run`, `experiment`) | Development (`test`) |
|---|---|---|
| Phase | `formal` | `readiness` |
| Agent budget | Original task contract; no added caps, recorded as `not_limited`; the original agent watchdog is bound at preparation | 3 attempts, 3 continuations, 100 requests, 300 tools, 1800 s, overridable with `--max-*` / `--wall-seconds` |
| Original scorer | Always runs | Always runs |
| Collection | On, 0.25 s resource sampling, begin/end storage | On |
| Per-checkpoint storage scan | Off | Off |
| Runtime profile | `linux-criu` | `linux-criu` (`--runtime-profile native` to opt out) |
| Debug logging | Forbidden | `--debug-logging` |

Only a deliberate measurement study changes the collection defaults, through `evaluation_execution`
in a template or a block. A finite added agent cap in a formal spec needs an explicit
`research_condition` entry in `budget_configuration`.

Formal validation requires the `deepseek-flash` agent (and verifier, when a template enables it), a
native Goal row and the original task scorer; a W4 row instead requires its fixture script with digest
and no Goal. `evaluation` metadata defaults `schema_version`,
`model_release` and `phase`; a batch declares `campaign_id` and `purpose` (a block may add `evaluation`
metadata, such as a test phase).

## Freezing

Preparation materializes complete spec files and a `trials` plan. Each spec records the SHA256 of its
effective resolved content (task/source fields, model, system/arm, limits and their provenance), its
trial index and the plan SHA256. Formal `run`/`experiment` refuse a spec whose content no longer
matches its digest; change the catalog or a template and build a new base instead.

## Original tasks

Marathon/Frontier tasks use their unchanged original `test.sh` and scoring programs; SWE uses its
official runtime and harness. Rewards keep their original direction and range (no reward-one success
rule, no null-to-zero conversion). When an original Debian/Ubuntu task image lacks `python3`, setup
locks its Debian package closure once and installs only those sealed `.deb` files with network
disabled; the original image remains the scorer binding.

Historical W1 calibration measurements are omitted. The derived W2 recovery windows remain explicit in `configs/experiments.json`; their measurement-dependent regression skips when the calibration CSV is absent.
