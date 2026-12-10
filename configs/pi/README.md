# Fixed Pi runtime and deployment

The harness builds the official, unmodified Pi source cohort and loads the
fixed Goal extension through that same SDK. These versions are build inputs;
a runtime artifact does not by itself qualify a native recovery result.

| Component | Fixed version / authority |
| --- | --- |
| Pi | v1.2.0, commit `06a466935536f8c9bcacb2d5efc0fc021be1bdff` |
| Goal | `pi-codex-goal@0.6.1`, source commit and npm integrity in the runtime lock |
| Toolchain | Node `24.19.0`, npm `12.2.0`, TypeScript `7.0.2` |
| Host schema package | TypeBox `1.3.27`, verified at actual extension resolution |

[`runtime.lock.json`](runtime.lock.json) binds source, toolchain archives,
platforms and the model catalog. [`source-packages.lock.json`](source-packages.lock.json)
binds the ten Pi source-built packages. The upstream and worker dependency
locks define one coherent cohort; registry Pi packages cannot substitute for it.
The four external filesystem source trees and their pins remain unchanged.

Every one of the ten source-built TGZs must match its original common SHA-512
and the SHA-256 of its complete uncompressed raw tar stream before any package
is published for worker consumption. No extraction, repacking or member
normalization contributes to that comparison. The seven installed worker Pi
packages use the unchanged canonical worker lock, with all ten local overrides
and the complete source cohort still required. No platform hash fallback exists.

Public source restore/overlay and fixed Pi/worker build child processes use
umask 0022 so tracked and generated public files retain reproducible modes.
The setup guard and control parent retain their private mask. The public worker
bind root is 0755 and its three public package/config JSON files are 0644; private
sessions, credentials and control files are not broadened. Raw build TGZs,
the upstream manifest and a separate validation receipt are retained on mismatch.
Setup checks complete installed bytes, toolchain, ABI and SDK/Goal separately;
package byte identity does not transfer native/task qualification.

## Local preparation

From the AgentSFS root, initialize missing public sources, then prepare or
inspect the managed runtime:

```sh
./start.sh
python3 scripts/pi-runtime.py verify-sources
./benchmark/run.sh setup --systems nocp
python3 scripts/pi-runtime.py inspect
# Requires a complete verified cache; no online fallback:
./benchmark/run.sh setup --offline --systems nocp
```

Setup rejects dirty or patched public source, builds the complete Pi cohort
with its frozen locks and pinned catalog, compiles the worker, and checks actual
SDK/Goal/TypeBox resolution. Dependency lifecycle scripts are disabled where
the build contract requires them. Goal is consumed as its published TypeScript
extension; its development dependencies are not installed. Build output goes to
stderr and the setup receipt goes to stdout as JSON.

Normal setup uses owned caches. It does not build or install a kernel, reboot
or provision a VM, or install global dependencies. Missing native prerequisites
fail explicitly. Kernel maintenance is separate in [DEV.md](../../DEV.md).

## Local execution

Copy the whole repository to the Linux experiment host and run it there; there
is no cross-host dispatch. Arbitrary local model/auth/task JSON is not a
source-bundle input.

```sh
./benchmark/run.sh test --setup --systems nocp --level integration \
  --runtime-profile linux-criu --output /mnt/fs/pi-harness-results/nocp-example-1
```

Use a new output directory for each test. After setup, an ordinary command
without `--setup` verifies the runtime without installing or repairing anything.
Source changes require another setup.

Only explicitly allowlisted public examples accompany the source, including
AgentSFS/CRAB native setup inputs and registered recovery templates. Credentials
are supplied through declared environment names. Fixture commands use local,
finite HTTP providers; an arbitrary run specification may call its configured
paid provider.

The registered-recovery template declares Pi `deepseek-flash` with
`DEEPSEEK_API_KEY` at `https://api.deepseek.com/v1`, plus verifier `deepseek-flash`
using `AGENTFS_DEEPSEEK_AUDITOR_API_KEY` and `AGENTFS_DEEPSEEK_AUDITOR_BASE_URL`.
On the Linux host, bind these dedicated verifier names to the existing official
DeepSeek key and endpoint:

```sh
export AGENTFS_DEEPSEEK_AUDITOR_API_KEY="$DEEPSEEK_API_KEY"
export AGENTFS_DEEPSEEK_AUDITOR_BASE_URL=https://api.deepseek.com/v1
```

The policy requires separate environment names for the two roles; the key value
may be the same under the template's existing `shared-host-provider-v1`
credential policy, which requires the common host HTTP gate; task and worker
children receive neither credential. Verifier `thinking` is explicitly `disabled`
for its JSON verdict; agent reasoning and the two budgets are unchanged.
The verifier reads only its selected names, so stale
`AGENTFS_GOAL_AUDITOR_*` relay settings do not override them. Agent and verifier
retain independent finite budgets. No key is shipped. Its small finite
limits are examples. CLI numeric flags override corresponding spec values, then
existing defaults apply; effective values and sources appear in the run manifest.
Provider per-call OUTPUT, aggregate agent OUTPUT and optional native TOTAL retain
different units. See the [numeric option table](../../docs/pi-harness-implementation.md#run-tasks-and-experiments).

## Goal verifier policy

`max_model_requests` and `max_total_output_tokens` bound agent requests and OUTPUT
tokens, including reasoning. Native TOTAL-token accounting is separate. The
auxiliary verifier has its own ledger: `goal_capture.max_rounds` bounds actual
assessments, and `goal_capture.auditor.max_output_tokens` bounds each transport's
output reservation. An explicit `bounded-transient-audit-v1` retry permits at most
two transports per assessment; without it there is one. These finite counts
determine the verifier's aggregate request/output ceilings and never reserve agent
capacity. `goal_capture.auditor.timeout_seconds` sets a positive per-assessment
timeout (default 180 seconds), including any permitted retry.

The original agent execution watchdog includes elapsed assessment time between
attempts. A final assessment can run after that watchdog expires, but no further
Pi execution can be admitted. The controller does not force Pi to yield for a
verifier call. `max_continuations=0` disables automatic Goal restarts; it does not
interrupt the current model/tool loop.

Verifier protocol `goal-independent-verifier-v2` retains the response contract
`{"achieved": boolean, "feedback": string}`. `verifier-context.json` binds the
full latest completed assistant text and previous verdict. See the [operational guide](../../docs/pi-harness-implementation.md) for method
commands and limitations. New builds require source and native qualification on
the target host. Source transport uses the fixed clean-source policy.

Normal BranchFS setup uses the sole `branchfs` method: it applies
`patches/branchfs/series` in `baseline/branchfs` on `agentsfs-series` and runs
Cargo `--locked` into its ignored `target/`. ContextFS applies its series the same
way and builds with CMake and a static control tool in `build-ebpf-on|off/`
(DEV.md, Patched submodules). Successful setup publishes
minimal ready paths/profiles; failed replacement cannot select old artifacts.
The redundant BranchFS build-proof lock and native multi-hash receipts are retired;
Pi/Goal locks above are unchanged. Native recovery still needs actual Linux
acceptance. See [patch maintenance](../../baseline/patch-workflow.md).
