# Public Pi audit and admission contracts

The common audited runner uses this directory's `PiHTTPGate`, `PublicGoalAudit`
and real Pi evidence projection. The direct neutral `auditing.core` API contains
the verifier, independent agent/verifier ledgers, public evidence selection,
environment helpers, wire limits and classified retry behavior.
Operation is in `docs/pi-harness-implementation.md`. The tests here use local HTTP fixtures and the verified selected Pi SDK;
they do not establish paid-model or native recovery acceptance.

## Public evidence and audit

`environment_plan(environment, spec)` requires the original explicit
`goal_capture.enabled=true` policy (a W4 script row, which sets
`goal_capture.enabled=false`, excepted). It returns separate `worker`, `task` and
`auditor` environments and private redaction values.
Formal real-model rows set `goal_capture.verifier=false`: Pi's
first completion claim ends the attempt, the row declares no verifier rounds or
auditor (its `auditor` environment is empty), and the original scorer decides.
`configs/pi/evaluation/verifier.template.json` keeps the verifier on.
`model.key_env` selects the provider credential; the common runner also maps
Pi's `model.apiKeyEnv` to that name. The unchanged `child_environment` removes
provider/auditor credentials, sensitive names, the auditor endpoint and value
aliases from task children. Auditor key and endpoint remain
host-only. The default `distinct-provider-credentials-v1` policy rejects
identical provider/auditor key values. A public spec may explicitly declare
`"credential_policy": "shared-host-provider-v1"` for the common audited
runner's host HTTP gate and host auditor. The trusted caller must also select
`provider_transport="host-http-gate-v1"`; a spec field cannot grant that
transport authority. This policy gives the worker and task
only sanitized child environments, including removal of secret-valued aliases.
The host gate and auditor may use the same key under their separate declared
environment names while retaining independent request/output ledgers. Unknown policies
and shared credentials on other transports fail closed. Trial manifests
retain the declared policy.
Plan repr omits environment values; events/errors use `RedactedEvents`.

Every trial invokes the unchanged original scorer (`original-task-v1`) with its
separately declared timeout; there is no skip policy.

`goal_capture.auditor.thinking` optionally accepts `"enabled"` or `"disabled"`.
Only an explicit value adds the provider's top-level `thinking.type` field;
omission preserves the previous payload, with no fallback. Verifier request and OUTPUT ceilings,
including reasoning tokens, use its independent ledger.

For custom Pi models, optional boolean `model.reasoning` declares model
capability and defaults to false. The worker keeps its existing session thinking
level off. With DeepSeek capability explicitly true, the unmodified Pi SDK emits
`thinking.type="disabled"`; this does not enable thinking. Audited execution
forwards the capability.

```python
plan = environment_plan(host_environment, explicit_goal_policy_spec)
evidence = build_public_evidence(
    new_export_directory,
    instruction=original_instruction, task_identity=original_identity,
    source_oracle=initial_oracle, current_oracle=current_oracle,
    workspace=workspace, records=actual_event_records,
    round_record=attempt_record, environment=plan,
    previous_verdict=prior_verdict_or_none,
)
audit = PublicGoalAudit(
    explicit_goal_policy_spec, instruction=original_instruction,
    task_identity=original_identity,  # Creates an independent AuditorBudget.
    events=events, environment=plan,
)
decision = audit.audit(evidence, attempt_id=attempt_id)
```

`build_public_evidence` accepts actual worker frames, `pi-worker.native` EventLog
records, and the container envelopes `agentsfs-worker.raw` or `crab-worker.raw` → sandbox EventLog
`pi-worker.native` → worker frame. Original envelope names, source offsets,
event clocks and hashes remain in provenance. The caller retains the full
original EventLog; bounded public projection does not replace it.

The projection includes real SDK tool arguments/results and assistant text,
excluding thinking/reasoning blocks. Exit status requires structured
`exit_code`; text claiming success is insufficient. Public filesystem metadata
and attempt fields are whitelisted, then the preserved `core.public_evidence`
performs bounded selection. Original task bytes and JSON identity stay intact.
No official-score input exists. Native Goal completion still requires outer
public verification; a subsequent attempt creates a new native Goal if the
prior complete Goal cannot resume.

`verifier-context.json` carries the complete `latestAssistantText` and exact
two-field `previous_verdict` or `null`. Current-attempt SDK `message_end` events
are authoritative: text blocks concatenate verbatim; no completed assistant
message yields `null`, and a final message without text yields `""`. The SDK's
trimmed/session-wide convenience value is not substituted. Context and selected
source event hashes bind this priority evidence independently of transcript
sampling. Current-attempt transcript excerpts remain bounded; workspace changes
are cumulative against the original source oracle, not full conversation history.
Priority context that cannot fit the request fails explicitly.

`AuditDecision` is `continue`, `public_complete`, `incomplete`, `audit_error` or
`budget_exhausted`. The response is exactly `{achieved, feedback}`, with boolean
`achieved` and nonblank feedback of at most 4096 characters. Incomplete verdicts
send the full original instruction and feedback to an eligible next outer prompt;
an agent rebuttal is assessed against task requirements, artifacts and actual
tools, and may justify reversing the earlier verdict. A completion claim alone
is insufficient. The controller does not interrupt Pi's internal execution.
Transport errors and invalid verdicts produce no fabricated continuation.
Audit attempt IDs cannot repeat or exceed the verifier-round cap. No executable
public-progress hook or per-task correctness override is part of verification.

Exports use a new private directory outside the workspace. Known secrets in
original task/identity/source metadata reject projection before writing.
Tool output and excerpts are redacted in exported copies. Authoritative Pi
sessions, databases, WALs and checkpoint images are never sanitized or rewritten.
The escaped public user content remains capped at 320000 bytes; the actual
complete serialized auditor request remains capped at 384000 bytes before budget
reservation. Pi provenance cannot enlarge either bound.

## Independent budgets and HTTP admission

The agent uses an externally owned, bounded original `GlobalBudget`.
Its token unit is **output including reasoning**. The common
`goal.Budget.max_tokens`/CLI `--max-tokens` unit is **total tokens**; the separate
CLI `--max-output-tokens` ceiling is explicit. These ceilings are not converted
or substituted. The ledger must remain outside all filesystem/process recovery
scopes. The verifier uses `AuditorBudget`: aggregate request/output ceilings derive
from finite `max_rounds`, allowed transport attempts and each transport output cap.
`timeout_seconds` bounds each assessment including its retry (default 180 seconds).
It reserves no agent capacity. A final assessment can run after the agent stops
or exhausts its allowance. Elapsed verification between attempts still counts
against the original agent execution watchdog; final verification cannot extend
that watchdog or admit more Pi work. It is not a whole-process wall-time cap.
The optional retry policy allows at most one explicitly classified transient
retry per assessment. Quota, billing, auth,
permission, policy, malformed, refusal and unknown-network failures do not gain
an unconditional retry.

```python
agent_budget = core.GlobalBudget(wall_seconds, max_requests, max_output_tokens)
gate = PiHTTPGate(
    base_url=provider_url, api_key=host_only_key, model=model_id,
    max_output_tokens=per_request_cap, budget=agent_budget,
    events=events, environment=plan, output=outside_all_recovery / "wire",
)
base_url = gate.start()  # initially frozen
# Pi receives anonymous proxy configuration, without provider/auditor keys.
gate.rebind(epoch=0, incarnation=actual_worker_incarnation, identity=outer_identity)
gate.freeze(reason="native restore", timeout_s=10)
# After settled requests and host validation of restored state:
gate.rebind(epoch=1, incarnation=restored_incarnation, identity=new_outer_identity)
```

The constructor, `rebind`, `freeze`, `status` and `close` are trusted host APIs;
there is no HTTP authority-control route. The worker's actual
`x-agentsfs-incarnation` and `x-agentsfs-control-epoch` headers bind requests to the host-authorized process incarnation and control epoch. Each request captures its immutable command identity before SDK asynchronous work; an old request arriving only after a same-incarnation rebind is rejected without reservation or upstream traffic. Missing, duplicate, malformed, and stale epoch headers fail closed.
The separate admission/control epoch strictly advances on outer attempts, even
when recovery retains the same worker incarnation. Recovery epoch counts actual
restores. A matching incarnation never opens a frozen gate.

Before actual send, the gate reserves from the agent ledger and rechecks
state/epoch/incarnation under its authority lock. TCP/TLS establishment sends no
key or model body. The arrival epoch is captured before reading the request
body, so a partial old request cannot enter a rebound epoch. `freeze` closes
admission first and then waits for active reservations; timeout leaves admission
closed and prevents rebind until settlement. Late responses settle once without
reopening. Cleanup failures remain explicit.

An optional trusted `before_admit(payload=..., binding=...)` callback observes
validated requests before budget reservation. It receives copies with no transport
credential. Return `None` to continue or a nonempty public JSON receipt (at most
64 KiB) to declare a recovery boundary. The latter freezes admission, returns
HTTP 409 with error type `recovery_boundary`, and records `pi-gate-boundary`
without reservation or upstream traffic. `gate.boundary` returns a copy of that
receipt; only a later trusted, strictly newer `rebind` clears it. Callback errors
or invalid receipts freeze admission and return the distinct
`admission_observer_failed` response, without fabricating a boundary. The
callback must use bounded host observations and existing native checkpoints;
it must not create a checkpoint, restore, or wait for this prompt to settle.
The host coordinator performs drain/recovery after receiving the rejection.
Stale or invalid requests never invoke this observer.

Current wire scope is streaming raw ChatCompletions, one choice, and exactly one
explicit `max_tokens` or `max_completion_tokens`. Anthropic `/messages` and
Responses are unsupported. CRAB's native interceptor/response gate is independent;
external budget qualification requires preserving this protocol and placing the
host authority outside the actual recovery scope.

The host gate replaces incoming anonymous authorization with the upstream key
and does not record authorization headers. Successful request and SSE bytes pass
unchanged. Unique valid usage/finish/[DONE] settles actual completion tokens;
missing or ambiguous usage, malformed/truncated streams and cancellation charge
the original full output reservation. The gate hides no retry.
`PiReservations` is the alternative direct-transport API for reserving before
send and settling Pi usage; do not also reserve a gated request through it.

Provider/auditor keys stay outside task containers in the common gated launch.
The compatibility `plan.worker` environment alone is not a task security
boundary: same-UID processes and `/proc` can expose in-process secrets. Never put
key values in Docker arguments, logs, image layers or exported configuration.
The existing `openclaw.sandbox` label remains a firstparty controller identity
coupling pending a generic public identity contract.

## Test entry points and scope

`./benchmark/run.sh test --level unit` includes source-only audit/gate contracts.
The common `test --level integration` SDK fixture runs the actual audit SDK
module `test_real_pi` with `PI_TEST_RUNTIME_JSON` from `inspect_runtime`; metadata must
match the verified managed artifact, worker command and Goal extension. There
is no development `dist/`, registry probe or global Node fallback. Standalone
SDK modules explicitly skip if metadata is absent; the common integration
fixture rejects skipped or missing selected tests.

Local fixtures cover audit incomplete→next-attempt behavior, wire ceilings,
classified one-retry policy, conservative separate accounting, secret aliases,
epoch fencing and real Pi tool evidence. The recorded-replay subsystem and its
tests are not part of this distribution.
