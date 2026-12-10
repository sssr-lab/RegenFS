# Pi harness operational guide

Use [usage.md](../usage.md#running-an-evaluation) for the formal workflow: running catalog entries, then report, select, check, csv, plot and publish. The [evaluation plan](experiment-plan.md) defines the cohorts, resource budgets, measurements and selection rules. The commands below prepare individual tasks, exercise the native method adapters and inspect trial evidence.

## Prepare once, inspect on ordinary runs

```sh
./start.sh
./scripts/setup-environment.sh --preflight
./benchmark/run.sh setup --systems nocp
./scripts/setup-environment.sh --check
./benchmark/run.sh test --level unit
```

Setup validates clean pinned inputs, prepares the exact platform toolchain and
complete Pi package cohort, compiles the worker, verifies dependency/file hashes
and publishes an owned artifact. A matching fixed source-package cache is reused
only after lock/cohort and compressed/complete-tar byte verification, including
the original schema1 public bundle shape; only the changed first-party worker
needs rebuilding. Present corrupt cache fails without a silent Pi rebuild or
manifest rewrite. `--offline` requires a complete verified cache.
Ordinary runs never install dependencies. Missing prerequisites fail explicitly;
setup does not install packages globally, rebuild the kernel or reboot a VM.

Native tests require Linux. Copy the whole repository to the experiment host
and run every command there; there is no cross-host dispatch. The experiment
guest supplies FUSE, the existing RegenFS/DeltaFS kernel, Docker, delegated
cgroup-v2, runc, ZFS, CRIU and method build dependencies.

For CRAB use `--runtime-profile linux-criu`; use that same profile for comparable
NoCP/ContextFS/RegenFS trials. It runs the unchanged Node binary under a scoped
seccomp filter denying `io_uring_setup` with `ENOSYS`, plus `no_new_privs`.
Task children inherit these declared restrictions. The `native` profile has no
such filter. Receipts bind the launcher, kernel, libseccomp and actual Node
maps/fds. No global syscall setting or Node/baseline patch is used.

## Optional no-paid developer regressions

Select a new output directory for every invocation. These examples execute real
Pi HTTP/tools/Goal and native mechanisms with finite local scripted providers;
these are developer regressions, not real LLM readiness or formal evaluation.
Use `test --level live --spec ...` for real task readiness, with explicit budgets
and the original scorer.

```sh
./benchmark/run.sh test --setup \
  --systems nocp,contextfs,common --level integration \
  --native-config configs/pi/agentsfs.example.json \
  --runtime-profile linux-criu --output /mnt/fs/pi-harness-deployment/results/core-new-1
```

For the bounded auxiliary verifier controls, use a new output directory:

```sh
./benchmark/run.sh test --setup \
  --systems goal-verifier --level integration \
  --native-config configs/pi/agentsfs.example.json \
  --runtime-profile linux-criu \
  --output /mnt/fs/pi-harness-deployment/results/goal-verifier-new-1
```

`goal-verifier` runs nine serial finite controls, including final verification
after the original execution watchdog expires. Its SDK/fixture provider calls are
not paid-model or official benchmark acceptance. Replace the example output with an unused path.

Registered recovery uses the same aliases with the method selected by its checked
native config. Run ContextFS and CRAB sequentially; do not overlap owned native
resources. CRAB records immutable image/package/tool and kernel identities.
Select an owned CRAB runtime and dataset prefix on the host running the fixture. Supply their paths through the native configuration.

```sh
./benchmark/run.sh test --setup \
  --systems registered-recovery-round,registered-recovery-tool --level integration \
  --native-config configs/pi/contextfs-registered.example.json \
  --runtime-profile linux-criu --output /mnt/fs/pi-harness-deployment/results/context-rr-new-1

./benchmark/run.sh test --setup \
  --systems registered-recovery-round,registered-recovery-tool --level integration \
  --native-config /path/to/crab-native-config.json \
  --start-owned-daemon \
  --runtime-profile linux-criu --output /mnt/fs/pi-harness-deployment/results/crab-rr-new-1
```

Other focused selections are `agentsfs-temp` with `--variants persistent,observe,base,opt`,
`branchfs`, `deltafs-core`, `common`, `common-crab`, `common-crab-pending`
and `crab --crab-policy both`. Native methods use their own
policies; there is no forced common save schedule. A failed/partial method remains
failed/partial in the combined result. Singular `--system` and plural `--systems`
select the same method in setup and dispatch.
Normal `branchfs` and `contextfs` setup apply their `patches/<method>/series`
inside the submodule (`git am` on the local branch `agentsfs-series`, see DEV.md)
and build in the directory the upstream already ignores (BranchFS `target/`,
ContextFS `build-ebpf-on|off/`). BranchFS keeps Cargo `--locked`; ContextFS keeps its selected
eBPF profile and static control. Successful setup publishes ready paths/profile;
a failed replacement does not select an old artifact. No redundant native build
identity is required by checkpoints or report grouping. The original checkouts,
Pi/Goal pins, checkpoint/session identities and historical results remain intact.
BranchFS recovery uses fresh children of saved parents within the same online
daemon, with current root metadata on save and target metadata on restore. It
provides no daemon restart or process restore. See [patch maintenance](../baseline/patch-workflow.md)
for implementation and qualification boundaries.

## Explicit execution dependencies for original tasks

Tasks keep their original instruction, source/vendor and scoring image. If that
image lacks build tools, declare setup-time dependencies rather than installing
packages during Pi execution. The resolver requires an explicit network opt-in
and a fresh owned output; it records the complete downloaded deb closure with
versions, architectures and hashes:

```sh
python3 benchmark/harness/execution_dependencies.py \
  --image sha256:EXACT_ORIGINAL_IMAGE_ID \
  --package gcc --package make --package binutils --package libc6-dev \
  --package python3 --package tcl --allow-network \
  --output /owned/new/dependencies > /owned/dependency-reference.json
```

Put the emitted `{"manifest":"/owned/new/dependencies/dependencies.json","sha256":"EXACT_SHA"}`
under spec `execution_dependencies`; optional `workspace_bin=".local/bin"` only
appends `/app/.local/bin` to the original image PATH. It does not seed an executable.
Normal task preparation/`--setup` consumes that lock in an offline derived-image
build (`--network none`, local debs, `--no-download`, absolute APT archive cache),
verifies exact installed versions and retains the complete original layer prefix.
The original scoring image and private test script remain unchanged; the scorer
accepts only that source-bound appended PATH, not arbitrary environment values.
Lock/deb/profile/installed-version drift fails before model work. No global package
installation or task answer is introduced.

## Run tasks and experiments

Start from [the task template](../configs/pi/registered-recovery.template.json)
and [experiment template](../configs/pi/registered-recovery-experiment.template.json).
Replace target-side paths and original instruction/workspace/image identity.
The public example selects Pi `deepseek-flash` at `https://api.deepseek.com/v1`
with `DEEPSEEK_API_KEY`, and verifier `deepseek-flash` with
`AGENTFS_DEEPSEEK_AUDITOR_API_KEY` / `AGENTFS_DEEPSEEK_AUDITOR_BASE_URL`.
Bind the verifier key alias to the same official `DEEPSEEK_API_KEY` value and its
endpoint variable to `https://api.deepseek.com/v1` on the Linux host; the
[template setup](../configs/pi/README.md) shows the exports. Dedicated names satisfy
the existing policy guard and prevent stale `AGENTFS_GOAL_AUDITOR_*` relay settings
from selecting the endpoint. The template declares existing
`shared-host-provider-v1` for the common host HTTP gate, permitting the same key
value while keeping credentials out of task/worker children. Verifier `thinking`
is `disabled` for JSON verdicts; agent reasoning and independent budgets remain.
Credentials
come only from the Linux host environment. Endpoint/model availability still
requires a bounded request on that target; configured IDs alone establish no
provider qualification. The bundled `acceptance:live-parity` template is synthetic; use
`--suite`, `--task`, `--task-image-artifact` and `--source-cache` for the original
checksum-bound task materializer. The spec still supplies model/auditor policy.
Do not substitute the fixture image for an original benchmark task image.

```sh
./benchmark/run.sh run --setup --system agentsfs --arm observe \
  --spec /owned/task-spec.json --runtime-profile linux-criu \
  --max-attempts 3 --max-continuations 3 --max-requests 30 \
  --max-output-tokens 12000 --wall-seconds 900 --output /owned/new-trial
./benchmark/run.sh experiment --setup --systems agentsfs \
  --plan /owned/experiment.json --runtime-profile linux-criu
```

The finite numbers above are development/readiness examples. Formal plans must
first resolve and freeze their original execution contract and any explicit
research conditions; flags do not silently import development caps into a formal
row or override an already frozen plan. Readiness also may exercise this formal
contract and is not automatically assigned a smaller budget.

| CLI / spec | Development default | Formal absent value / scope |
| --- | --- | --- |
| `--max-attempts` / `max_attempts` | 3 execution attempts | null optional attempt quota; verifier rounds and at most one recovery prefix still bound controller segments |
| `--max-continuations` / `max_continuations` | 3 | null; explicit value is cumulative across attempts, Goal replacement and restore; zero is valid |
| `--max-requests` / `max_model_requests` | 100 | null; cumulative agent requests |
| Spec `max_turns` | none | null; cumulative admitted Pi turns |
| `--max-tools` / `max_tools` | 300 | null; cumulative admitted agent tools |
| `--wall-seconds` / `wall_seconds` | 1800 seconds before original-contract validation | original validated agent watchdog, including null only when original is null |
| `--max-output-tokens` / `max_total_output_tokens` | explicit audited-task allowance | null; cumulative agent OUTPUT including reasoning |
| `--max-tokens` / `max_tokens` | none | null; native TOTAL (input + output), separate from OUTPUT |

Formal non-null research caps require matching `budget_configuration` entries
with `source=research_condition`; original watchdog derivation is `spec_guard`.
For example, original agent 900 stays 900, original null stays null, and an
unresolved/missing original execution contract fails. Original scorer 900, when
that task declares it, is an independent complete grading allowance; agent caps
never clip it. Old frozen specs require explicit rematerialization, not mutation.
The retired `max_continuations_per_attempt` field/flag is rejected.

Outside frozen formal plans, explicit CLI values win over spec values and then
development defaults. Aggregate quota increases never increase `model.maxTokens`
(or `model.max_output_tokens`), which is a finite per-call OUTPUT reservation.
Verifier output/round/time allowances remain independently finite. Enabled quotas
must be valid finite integers (wall is positive finite); continuation zero is
valid. Null disables only an optional aggregate dimension: counters, unknown usage,
conservative OUTPUT settlement and provenance remain recorded. Snapshots show
null cap/remaining/deadline instead of fake zero or JSON infinity. No counters or
original deadlines reset on restore. Direct Python `Budget` callers retain their
request guard; non-audited/replay callers reject unsupported nullable policies.

Explicitly select the methods to prepare; an experiment plan contains `trials`
with target-side `spec` and fresh `output` paths. The size of that list determines
a small pilot versus a full experiment. Neither command silently expands a matrix.
Model/auditor credentials are read from declared environment names; values never
enter argv, public config, task environment, image or receipts.

Default credential policy is `distinct-provider-credentials-v1`. If the two
roles deliberately use one provider credential, the spec must explicitly select
`credential_policy="shared-host-provider-v1"`; only the common host HTTP gate
accepts it. The roles retain independent finite ledgers, and credentials
and aliases remain absent from worker/task/public-verifier environments.

A safely sealed candidate can receive its original score after the agent budget expires. Storage exhaustion ends the row before grading.

`goal_capture.enabled=true` selects the common audited controller. The original
instruction stays read-only at `/task/instruction.md`; task tools use the declared
image and temporary profile. Source-bound task hooks retain sandbox environment,
passive command patterns for bounded transcript selection and the official scorer
network. The version 2 preparation contract contains no checker definitions or
retry summaries; version 1 artifacts fail explicitly and require preparation.
The auxiliary LLM verifier uses the original instruction, latest completed
assistant response, previous verdict and bounded Goal/execution evidence,
returning exactly `achieved` and nonblank `feedback` (at most 4096 characters). Normal Goal
verification runs no public-progress checker container and applies no per-task
correctness veto. The original private scorer/image/network contract remains
independent; official score is never completion-verifier feedback. NoCP host
mechanism probes alone do not qualify the container task path or fairness of a
formal comparison.

The native Goal, outer completion decision and official score are separate.
Agent requests and **OUTPUT tokens including reasoning** use the outside-recovery
agent ledger. Native Pi **TOTAL tokens** and unknown usage remain separate;
neither is converted or reset to make a trial pass. The verifier uses an independent
ledger: its finite request/output ceilings are the declared round count times
allowed transport attempts and each transport's output cap. The optional transient
retry allows at most two transports per assessment. Each assessment receives a
fresh `goal_capture.auditor.timeout_seconds` bound (default 180 seconds), including
retries. No agent quota is reserved for verification and Pi's internal execution
is not interrupted to solicit a verdict.

After a settled Pi attempt finishes, stops or exhausts its allowance, the
controller performs final assessment with the independent verifier allowance.
The original agent execution watchdog still includes elapsed verification between
attempts; it is neither reset nor extended. Final verification may outlast it,
and cannot admit more Pi work. This watchdog is not a whole-process wall-time cap.
Continuation ceilings are cumulative across attempts, replacement Goals and
restore; `max_continuations=0` limits automatic Goal restarts, not the current
model/tool loop. An explicit attempt quota is separate from verifier rounds. The verifier-round ceiling counts actual assessments.
A registered recovery prefix can therefore use one execution attempt and continue
with `max_rounds=1` when the original agent execution/request/tool/output/watchdog/
recovery budgets permit. User-paused or blocked Goals are not automatically resumed.

`verifier-context.json` exports `latestAssistantText` and `previous_verdict`.
The former contains every text block of the latest completed assistant SDK
message in the current attempt, concatenated without trimming. No completed
assistant message yields `null`; a final message without text yields `""`, rather
than a stale earlier answer. The latter is the previous exact `{achieved, feedback}`
verdict or `null`. Original task identity, context and selected source event are
hash-bound. Priority text remains complete or the bounded request fails explicitly.
Other transcript evidence is sampled within the current attempt. Strict checks
measure workspace changes against the original source oracle; lightweight runs
use at most16 actual read/write/edit paths, at most4096 bytes each /65536 total,
with unknown global change counts and no prior whole-tree scan. The verifier does
not receive the whole conversation history.

An `achieved=false` assessment supplies the full original instruction and feedback
to an eligible next outer prompt. The agent may correct the work or explain why
the verdict is mistaken. The next verifier evaluates that rebuttal against the
original requirements, current artifacts and actual execution evidence, and may
reverse its earlier decision. A completion claim alone is insufficient. No original requirement may be waived
because core behavior works or most work is done; missing/insufficient evidence
requires false with feedback, while omitted samples alone do not prove failure.
This advisory model can still err. Native execution stops, recovery qualification
and official score remain separate from
the recorded assessment. New recordings bind protocol `goal-independent-verifier-v2`;
old contracts are rejected rather than normalized.

## Purpose, lightweight evidence and historical restore

Purpose/recovery selection, not `phase` or optional collection configuration,
selects the extra first-party content checks. `purpose=timing` is lightweight and
rejects enabled registered recovery. `purpose=recovery` with explicit
`selection.kind=seeded-progress` uses the same lightweight branch. Legacy
registered faults remain strict. Ablation without
a validated frozen timing-storage/recovery-off declaration also stays strict.

Lightweight runs do not generate source/current/final complete oracles, copy/hash
a whole candidate, archive whole sessions or run Docker diff. Fields say
not_collected/unknown rather than empty entries or zero changes. The original
live owner/drain/publication/closed-channel/root metadata seal still guards both
original grader consumers. Initial managed state copy, native CAS/snapshots,
begin/end declared-root statistics and complete original scoring are preserved.
The independent `checkpoint_storage_scan` flag remains off by default and does
not turn on a full content oracle. Known producer artifacts replace recursive
output discovery; failures and partial cleanup retain their own evidence.

Seeded recovery selects a previously paired point using the frozen task/repeat seed. Host ledgers and the execution deadline continue across restore.

The declaration alone grants no native qualification:

```json
{"enabled": true, "boundary": "tool", "selection": {
  "kind": "seeded-progress", "seed": 42, "tool_window": [40, 60],
  "target": "after-tool", "max_restores": 1
}}
```

The frozen task/repeat seed excludes method identity. It draws the stop K from
`tool_window` and the target tool j from [max(2, ⌈K/4⌉), K−1]. Host cumulative
completed read/write/edit/bash count (including errors) crosses K, then stops at
the first existing safe boundary. The restore goes to the checkpoint after tool j,
paired with its session/leaf/Goal (moved to the next request boundary j′ < K when
tool j shares a reply with later tools). Do not
create a checkpoint for pairing or change native triggers/CRAB scheduler. A
method without a point there, early finish or unavailable continuation budget is
explicitly not_triggered with its reason. NoCP is not_applicable; it is not a
restore success. A W4 script row instead uses `"kind": "scripted"` with
`restores` (or per-task `task_restores`): `[after tool k, back to after tool j]` pairs.

Restore uses the target Goal/session and native point, while host ledger/time
never roll back. Config/session.open/session.navigate/control.rebind may enter
`restoreHold:true`; ready/session.info expose its small state. Only a host-verified
new-controlEpoch `prompt.resumeRestored:true` releases one explicit continuation,
with old automatic delivery discarded. Paused uses original `/goal resume`;
complete is not reopened. ContextFS must stay at the older target rather than
reuse the strict double-navigation round trip below; CRAB uses an actual retained
process/request point. A linked validation Goal does not count as original-task
continuation. Report native return, fresh provider/tool activity, task score and
cleanup separately; strict complete-tree equivalence is not_assessed here. Keep
all planned rows in the intention-to-treat denominator, plus a distinct triggered
subset and same-method no-restore controls; LLM workload differences are not pure
restore overhead. Worker/local fixtures alone do not qualify this protocol.

## Registered task recovery contract

`"recovery":{"enabled":true}` or `--recovery round` preserves the completed-round
default. `"boundary":"tool"` / `--recovery tool` selects the explicit boundary
before the next upstream reservation after a persisted successful real task tool.
Source-bound registered `.recovery.json/.py/.sh` sources own artifact trigger, fault,
negative check and allowed regeneration. Missing/ineligible/untriggered recovery
fails explicitly. It cannot silently become a fault-qualified verified task.
Candidate correctness is independent of fault eligibility: a syntactically valid
but incomplete candidate may be recovered. For cancel-async-tasks, the declared
fault still truncates exactly `run.py`, with no regenerable omissions and no
sandbox semantic checker. Full-tree/session/Goal restoration and a fresh task
tool remain required. Approved omissions in other registrations still require
their independent self-contained regeneration/validation script; recovery does
not import Goal task definitions into that script.

The coordinator selects an existing native point, proves unchanged task bytes,
injects exactly the declared fault, runs independent native/full-tree and optional
scratch validation, then requires fresh successful task tools and original-task
public auditing. It consumes the next bounded attempt and preserves all budgets.
Active/paused restored Goals resume the same ID. An already-completed restored
Goal remains exact and terminal, then an explicitly linked public validation Goal
is created. This branch is not called same-Goal continuation.

RegenFS/external FS methods reopen a paired authoritative session in a new worker.
ContextFS keeps its worker and invokes both original public tree hooks, including
native safety saves. Its first hop uses an existing resume checkpoint before every
Goal entry and verifies that no Goal is present there; the second returns to the
exact original leaf/Goal. Both hops must settle without any ledger change, and
the final native CAS and full-tree oracle must match. CRAB uses its actual
captured process/session/Goal, never overlays a later exported session, and proves
the same process incarnation. If the checkpoint Goal was active but the later
round completed, the captured active Goal is the restore authority.

The host admission gate stays frozen while external recovery authority advances,
restored work aborts/drains, counters are refenced and public state is verified.
It opens last. A real accepted compact gate receipt is mandatory for tool-boundary
faults; observer/transport failure cannot substitute for it. Private selection JSON
is 0600, with exact-file and canonical hashes rechecked before fault injection.
Tool-boundary and registered CRAB recovery reject finite native TOTAL ceilings;
interrupted native usage stays unknown. The agent OUTPUT ceiling is supported.
Fault coordination cost is reported separately; ordinary trials install no observer.

## Original scoring

Preparation binds the immutable task image, instruction and scorer. SWE projects the tracked and new project changes into the official grading environment. Single-shell suites execute the original scoring script in the owned task environment, including its services and paths outside the work directory. The result preserves the task’s reward scale, direction and success semantics.

At the end of agent execution the harness drains the owner, closes model and tool channels and seals the candidate before private grading begins. Scoring has its own resource and timeout allowance. The ledger records execution qualification, score and cleanup separately.

## Four monitoring views

```sh
./benchmark/run.sh monitor --run /owned/new-trial --follow
./benchmark/run.sh monitor --run /owned/new-trial --tmux
```

Monitoring works without a TTY and offers `pi_activity`, `goal_verification_budget`,
`checkpoint_restore_gate`, and `resources_usage_errors_cleanup`. Follow mode reads
incrementally and handles partial records/rotation. Views project safe metadata;
private model bodies and audit feedback remain in original evidence files.

## Report

```sh
./benchmark/run.sh report --run /owned/experiment-results --output /owned/report
```

Reports select the shallowest canonical trial/fixture manifests, excluding sealed
bundle/auditor artifacts and duplicate inner trials. Groups separate runtime,
profile, method/arm/policy, calibration, recovery boundary and auditor contract.
JSON/CSV preserve attempts, scores, distinct budget units and actual resource scope.
Directory reports label their top/group count `accepted`: acceptance or fixture
status only, not original task success. Run CLI exit0 means acceptance verified;
exit0 does not establish original task success. Preserve the scorer task_success,
including explicit null. Formal ledger reports
keep scoring coverage over all rows; task-success rate uses only scored rows
with an original boolean outcome, with known/unknown counts and null when none
are known. Continuous null outcomes never become binary failures.
Docker task cgroups include descendants; CRAB preserves actual runc segments and
only aggregates continuous domains/counters. Changed domains, controller/auditor
CPU, absent storage and unmeasured whole-trial totals remain null with reasons.

Normal evaluation storage uses `storage-boundary-v1`: metadata totals at preparation
and after settlement before scoring, over the existing declared current and retained
roots. Managed task state and required Pi/Goal/config metadata keep their symmetric
scope. Identical views reuse one walk; inode unions deduplicate hardlinks but do not
claim exclusive shared extents. Missing declared roots remain unavailable, including
required children of another declared root. Root declarations are not lexically
folded across symlink ancestors.

The normal path does not walk output/candidate/scorer trees, expand ContextFS CAS
graphs, or collect purpose/per-checkpoint/RegenFS partition byte attribution. It
keeps checkpoint IDs, native clocks, completion/retention status and receipts;
unassessed graph or per-checkpoint bytes are marked not-collected. CRAB retains
canonical owned-leaf ZFS counters and disjoint external roots, without per-snapshot
byte queries. Projected current views stay distinct from native whole-rootfs
accounting and are never added again to the retained backing union.

The existing `StorageSampler` detailed mode remains available to explicit local
diagnostics; `TrialResources.begin_storage(..., aggregate_only=False)` opts into
that historical diagnostic path. The production default is aggregate-only, with
no event scans even if a legacy verification profile is selected. Collection mode
and accounting revision are exported with report rows. Old raw reports/readers
remain intact. Storage medians from different accounting revisions, modes or
comparison kinds must not be pooled. No scorer, Goal, checkpoint schedule or restoration
semantics change with this accounting mode.

Exports bind harness sources and immutable prefixes of the declared event
representation after owned writers settle. The `sdk-message-update-progress-v1`
contract projects nine known streaming-update schemas, omitting both cumulative
snapshots without scanning them. Exact retained progress fields, final messages,
tool start/end/arguments/results, SessionManager/Goal records and provider wire are
preserved. Unknown schemas retain raw fallback. Transient snapshot-only diagnostics
and redaction markers are neither inspected nor archived; this is not a verbatim
SDK snapshot archive. Historical logs and hashes retain their original contract.
Native process proof includes actual CRIU images and ZFS snapshot identity;
JSON references alone are not a durable backup. Normal owned sandbox cleanup can
destroy the live dataset/snapshots. Failures and cleanup errors remain separate,
and cleanup observation errors cannot mask the primary trial outcome. No global
cleanup, historical dataset removal or baseline/kernel repair is part of this entry.


### Optional directory observation before checkpoints

`evaluation_execution.checkpoint_storage_scan` is a boolean, default false,
declared in the template before a plan is frozen. `collection_enabled=false`
rejects it.

With the switch off, storage observes only the existing prepared/final
boundaries. With it on, a small observer records the live task WORKDIR's
logical bytes, inode-deduplicated reported allocation and collection duration
before each native save attempt. Managed task state already inside WORKDIR is
included; checkpoint stores, scorer copies and entire output trees are not
scanned by this observer. Samples are explicit append-only ledgers listed in
`manifest.checkpoint_storage`; reports expose their metrics and separate on/off
groups. Missing/failed observations stay unavailable. NoCP is not applicable.
These measurements are not exclusive physical bytes, successful-checkpoint
receipts, or proof of an atomic/quiescent snapshot.

BranchFS/Delta use the existing native-save lock, and RegenFS-Base/Opt use the
resident save owner. ContextFS's original extension calls an optional readonly
PATH shim using the verified Node runtime, which observes then invokes the
unchanged absolute native CLI once. Startup checkpoints are recorded before
`begin_storage`; the original 30-second CLI timeout remains and includes the
observer delay. CRAB requires a fresh `--start-owned-daemon`: its actual
checkpoint worker is observed before the original composite call; scheduler,
Inspector, restore worker and native policy are unchanged. The external-daemon
path remains available with the switch off. Collection elapsed is reported
separately; tool/gate/E2E elapsed includes its real delay, so enabled and
disabled runs are different measurement configurations.
