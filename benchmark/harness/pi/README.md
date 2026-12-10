# Pi worker control protocol

The worker embeds the public Pi 1.2.0 SDK and loads exactly pi-codex-goal 0.6.1.
Production dependencies resolve to the source-built local package cohort installed
by `runtime_setup.py`. The source-review cache is not the production runtime.

Run the compiled artifact with `node dist/worker.js --config FILE`. Standard
output contains JSONL frames only; extension diagnostics go to standard error.
The host receives `{type:"ready",protocol:1,pid}` after loading extensions and
binding their native session lifecycle hooks. No model call is authorized until
an explicit `prompt` command.

Configuration is JSON:

```json
{
  "cwd": "/task/workspace",
  "sessionDir": "/task/state/pi",
  "agentDir": "/task/state/pi/profile",
  "model": {
    "provider": "local-fixture",
    "id": "fixture-model",
    "api": "openai-completions",
    "baseUrl": "http://127.0.0.1:8000/v1",
    "apiKeyEnv": "MODEL_API_KEY"
  },
  "extensions": ["/runtime/contextfs/extensions/pi/src/index.ts"],
  "identity": {"runId":"run", "trialId":"trial", "attemptId":"1", "recoveryEpoch":0},
  "limits": {"maxModelRequests":100, "maxTools":100, "maxTurns":100, "maxContinuations":3, "deadlineMs":1792080000000},
  "ledger": {"requests":0,"tokens":0,"tools":0,"turns":0,"continuations":0,"unknownUsage":0}
}
```

`deadlineMs` is an absolute Unix timestamp in milliseconds.
`limits.bashTimeoutSeconds` caps the timeout of each model shell call (real-model
rows: 1800 s by default); `maxTokens` and `settleTimeoutMs` are optional.
`sessionFile` opens
an existing authoritative Pi SessionManager file; it does not rebuild context
by assigning the in-memory message list. `goalExtensionPath` can explicitly
select the verified installed Goal extension. Model catalog refresh and prompt,
skill and ambient extension discovery are disabled. Explicit extensions are
loaded unmodified. Credentials are environment references, never frame fields.

Commands have `{id,op,args}`. Responses have
`{type:"response",id,ok,result}` or `{type:"response",id,ok:false,error}`.
The input loop remains responsive while a prompt is running.

| Operation | Arguments / result |
| --- | --- |
| `goal.create` | `{objective,token_budget?,replace_existing?}`; exact loaded `create_goal` tool contract |
| `goal.get` | exact loaded `get_goal` receipt |
| `goal.update` | `{status:"complete" or "blocked",reason?}`; exact loaded `update_goal` contract |
| `prompt` | `{text,resumeRestored?:true}`; a held restore releases only after a newer verified controlEpoch; returns nativeGoal, stopped reason, settled, ledger, authoritative session, lastAssistantText |
| `abort` | `{reason?}`; fences new requests, clears queues, awaits native cancellation with bounded wait |
| `wait.settled` | bounded SDK wait; not an independent continuation-limit mechanism |
| `session.info` | `{includeEntries?:boolean}`; path/id/leafId/nativeGoal/ledger/settled/restoreHold; entries included by default, omitted only for explicit false |
| `session.navigate` | `{targetId,restoreHold?:true}`; public `navigateTree(...,{summarize:false})`, including native ContextFS before/after-tree hooks |
| `ready` | ready/protocol/restoreHold; readiness does not release held delivery |
| `session.open` / `session.new` | `{path,restoreHold?:true}` / `{restoreHold?:true}`; requires stopped/drained work, preserves external ledger |
| `control.rebind` | `{identity,ledger,limits?,restoreHold?:true}`; advances control authority, never refunds spend or opens provider admission |
| `session.context` | `{}`; leafId, messages, agentContextSha256, fileBranchContextSha256 (context equals the reread branch after a restore) |
| `bridge.rebind` | `{phase,timeoutMs?}`; idle only; a method bridge re-registers with a restarted native owner; returns its receipt |
| `session.compact` | `{instructions?}`; public compact API, requests pass the same admission ledger |
| `shutdown` | awaited session_shutdown flush, then dispose |

Underscore aliases `goal_create`, `goal_get`, `goal_update`, `session_snapshot`,
`session_restore` and `wait_settled` support Python integration. Navigation means
Pi's native session-tree navigation. In seeded recovery the file-only methods
(AgentSFS, BranchFS, DeltaFS-core) restore inside the running worker by default:
`control.rebind` hands it the new epoch, a drain proof precedes the method's file
restore (AgentSFS re-registers its bridge with the restarted owner through
`bridge.rebind`), and `session.navigate` moves to the target leaf. Relaunch, which
stops/drains the previous worker and launches a new one with `sessionFile`, the
original artifact, a new epoch and the current external ledger, is the fallback
when the drain proof fails, the choice of a row frozen with
`recovery.worker_resumption=relaunch`, and the path of registered fault recovery.
Native process restoration must follow the method's
own contract instead of overwriting its process with a session-only restore.

Events include source sequence, wall timestamp, monotonic nanoseconds, identity,
raw SDK/extension events, new native SessionManager entries, Goal receipts,
request/response/stream/usage, tool admission and shell process-group drain.
`provider.request` IDs include worker incarnation plus monotonically counted
request index. Compaction and SDK retries pass the same documented provider
registration. That provider delegates the unchanged transcript/options to a
separate native Pi transport runtime. It retains actual Chat Completions or
Anthropic HTTP/SSE and does not emulate a model stream. Provider transport
retries are zero; session retries re-enter admission. Canceled/error usage is
null with a reason; unknown usage is never silently treated as zero.

The Goal extension owns all goal transitions and native accounting. Control
calls invoke its registered public tool definitions and SDK extension context;
they never rewrite private entries. A completed native goal returns
`verificationStatus:"pending_external_verifier"`. External verification may
then authorize a new `goal.create`; the external request/token/tool ledger
survives replacement and session rollback. An enabled continuation ceiling is
cumulative across outer attempts, Goal replacement and restore; omitted formal
ceilings are disabled, while observed global counts remain monotonic. Goal continuation
messages are recognized by their native `details.kind`, capped before another
request, and all delayed/queued work is fenced after handoff. `agent_end` alone
is never treated as handoff.

Token admission stops subsequent requests after measured total tokens reach
the limit and caps requested output by the remaining allowance. Native input
usage is known only after a response, so one request can overshoot an aggregate
input+output threshold. Unknown usage under a token limit stops further model
requests. External accounting must preserve that uncertainty and any overshoot;
this is not a prepaid provider-side exact token quota.

The shell tool uses Pi's public builtin definition with a pluggable
`BashOperations` backend. Formatting, truncation, overflow artifacts and output
updates remain Pi behavior. The backend starts a separate POSIX process group,
provides an awaited `beforeStart(pid)` seam before submitting task bytes, awaits
all writable group members after shell exit, then drains output before the tool
completes. Timeout/cancel kills the group. An expired descendant-drain timeout
kills residual children and reports a failed tool. `afterGroupDrain` can attach
a method's actual cgroup/controller receipt. Group scope does not cover children
that deliberately escape through a new process group. AgentSFS attaches each
tool to its native cgroup through its own tool factory and scope proxy (see
`../agentsfs/`). The worker
never labels a process-group receipt as a cgroup receipt or creates duplicate
ContextFS checkpoints.

`npm run build` typechecks against the source-built dependency cohort.
`npm test` uses a localhost scripted HTTP SSE server, actual public SDK, actual
builtin tool execution and native Goal extension. No paid model is contacted.

`session.new` gracefully shuts down the current extension lifecycle, creates a
new authoritative manager and rebinds fresh loaded extensions. `session.open`
accepts `{path}` and reconstructs the selected file through the SDK; both retain
the current external ledger and leave provider admission closed. A failed native
restore/open must be treated as infrastructure failure by the supervisor.

For native process guarantees configure:

```json
{"processBoundary":{"modulePath":"/runtime/agentfs-boundary.mjs","requireCgroupDrain":true,"drainTimeoutMs":5000}}
```

The explicitly selected external module exports
`async createBoundary({cwd,identity,event})` returning
`{beforeStart:async(pid)=>...,afterGroupDrain:async(pid)=>receipt}`. The first
hook runs while the shell is blocked on stdin, before task command bytes are
submitted. The second returns the native controller's actual receipt. Required
cgroup mode rejects missing hooks before running and rejects a result lacking
`{scope:"cgroup",drained:true}`. This validates the bridge contract, while the
method driver must verify the receipt against its actual controller, cgroup and
owner identities. It does not infer a native cgroup from a POSIX process group.

Custom HTTP endpoints require `model.apiKeyEnv`, `model.fixture:true`, or explicit
`model.allowAnonymous:true`. The fixture flag selects only an explicitly declared
no-secret fixture credential; a custom live endpoint never silently receives it.

`control.rebind` takes `{identity:{recoveryEpoch:NEW_EPOCH,...},ledger:FULL_LEDGER}`.
It fences admission, aborts/drains active work, strictly advances the epoch and
merges every external counter monotonically. Admission remains closed until a
new explicit prompt. Same/older epoch commands are rejected. This is a necessary
control handshake, not a substitute for an external persistent network gate:
CRIU can resume an already-admitted in-flight socket before a JSONL rebind can
arrive. Full process recovery therefore requires the CRAB driver to hold that
external request/response gate across restore, synchronize the external ledger,
rebind the worker and then release eligible traffic. A process snapshot with
only process-local counters does not qualify as safe native recovery.

Outer attempts can keep their real recovery epoch while advancing a separate
`identity.controlEpoch`. A rebind with controlEpoch requires that generation to
strictly advance and recoveryEpoch to stay monotonic. Without controlEpoch,
recoveryEpoch itself must strictly advance. Optional `limits` in rebind can only
tighten existing absolute ceilings; a later attempt cannot reset them upward.

The optional `recoveryAuthorityFile` is an explicit host-owned JSON file with
exact schema `{"epoch": N}`. Its mount must remain outside every native process
and filesystem checkpoint. The worker compares its fresh contents with
`identity.recoveryEpoch` during initialization, prompt/provider admission,
public tool calls, direct read/write/edit operations, and Bash spawn and command
delivery after native attachment. Missing, malformed or stale authority fences
execution and emits `recovery.authority.denied` with phase, boundary and
expected/observed epochs. Each asynchronous request/effect keeps its immutable
original recovery epoch, so delayed old work cannot borrow a later rebind even
after a new prompt opens. This protects against a buffered response executing a
tool before the host's abort reaches a restored process. The host advances the
authority before restore and uses `control.rebind` before authorized continuation.
Unconfigured local fixtures do not require a fictitious authority file.

Each provider request also carries immutable `x-agentsfs-incarnation` and
`x-agentsfs-control-epoch` headers. The host HTTP gate validates both before
reservation or upstream send, including requests that arrive after a same-process
rebind. This wire fence and the external tool authority have different roles;
process-local counters and incarnation alone do not provide either guarantee.

The worker binds a public headless `ExtensionUIContext`. This lets untouched
ContextFS hooks that require `ctx.hasUI` run during explicitly requested native
session-tree navigation. Notifications, status and text widgets become structured
events; selection, confirmation, input and custom interactive components reject
as unsupported. No checkpoint is selected implicitly. A stub-ctl protocol test
invokes the original unmodified `handleTreeRestore` and verifies its native safety
checkpoint and rollback calls, separately from real Linux FUSE acceptance.

A controlled continuation abort can make the original Goal extension persist
`paused`. To continue that same goal after restoring/rebinding, explicitly send
`prompt` with `{text:"/goal resume"}`. If restore delivery is held, first validate
the target/session/Goal and frozen external ledger, advance controlEpoch through
`control.rebind`, then send that prompt with `resumeRestored:true`. Old queued
continuations remain discarded; a normal prompt cannot bypass the hold. This
uses the extension's own public command,
retains the original goal ID and runs through the same request admission. A
completed goal still requires `create_goal` for a new outer attempt.

For AgentSFS, set `methodToolFactory` to the absolute path of
`benchmark/harness/agentsfs/pi-extension.ts` and supply its explicit
`AGENTFS_PI_BRIDGE_JSON` environment configuration. This public extension must
exclusively register read/bash/write/edit; the worker validates registration
ownership and omits its default bash backend. Adapter receipts from the public
`agentsfs:receipt` event bus enter the same JSONL event stream. The ordinary tool
factory remains the default when this option is absent. Native qualification requires the documented target environment and tests.
