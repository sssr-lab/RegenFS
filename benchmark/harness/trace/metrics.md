# Resource and storage measurement contract

The collectors `resource_metrics.py` and `storage_metrics.py` expose
single-use `begin()`, `event(...)`, and idempotent `end()` APIs. They do not create
cgroups, migrate processes, change affinity, reset counters, call sync, drop
caches, drain tools, or collect model usage. The common runner (`resource_collection.py`) owns lifecycle,
identity qualification, operation timers, quiescence and artifact writing. Normal
sampling is read-only. The explicit fresh-domain helper and exec wrapper below
create a cgroup and attach the newly launched wrapper when invoked by the caller.

Every measured field uses `{status, value, unit, reason}`. Available zero is a
measured zero; unavailable fields always have `value: null` and a reason. Do not
coerce null to zero or treat an unavailable field as passing a budget or
qualification gate. No source is substituted silently for another.

An independent `whole_guest` diagnostic scope now samples aggregate `/proc/stat`
CPU counters, guest `MemTotal/MemAvailable`, and optional global ZFS ARC `size`.
It includes instrumentation, daemons, kernel workers and unrelated guest work;
never add it to or subtract it from component counters. Busy CPU excludes idle,
iowait and steal; guest/guest_nice are already included in user/nice. Guest
memory uses a sampled `MemTotal-MemAvailable` pressure estimate, not RSS. ARC is
a separate global gauge, not an additional amount to add to guest memory.
Origin/read failures, counter regression, changed boot/CPU identity or memory
resize invalidate the affected fields. `host_isolation_qualified` and
`observer_calibration_qualified` remain false. This diagnostic is useful for
ZFS/CRAB cache and kernel-worker effects, but does not establish isolated system
cost. 

## Resource scopes and validity

`ResourceSampler(scopes, *, exclude_pids=None, exclude_cgroup_paths=(),
interval_sec=0.25, profile="timing")` accepts a mapping such as:

```python
scopes = {
    "native_daemon": {"root_pids": [daemon_host_pid]},
    "controller": {"root_pids": [controller_host_pid]},
    "task": {"cgroup_paths": [session_container_cgroup], "isolated": True},
}
```

Use Linux host/guest-host PIDs visible in the collector's `/proc`, not container
namespace PIDs. Select actual session containers using verified run/session
identity. Do not pass a system Docker service ancestor or use process names to
guess ownership. Roots must exist at initial sampling; a missing initial root
invalidates that scope. An empty named scope is permitted for discovery and
reports unavailable until `update_scopes(mapping)` appends real roots/domains.
Update before workload execution where possible. For successive processes of one
role (a restarted native daemon), append each actual PID; updates preserve accumulated usage from exited
processes. Explicitly registering a reused PID binds its new start time.

The process tree is rebuilt from `/proc/PID/stat`; identities use PID and
starttime. Observed descendants remain tracked after reparenting. Root PID reuse
cannot silently adopt an unrelated process. Process CPU accumulates only sampled
utime+stime differences per identity, avoiding child/waited-child double
counting. A new process's first observed CPU is its baseline: it might have done
work outside the scope before discovery. Processes that appear and exit between
samples can be missed completely. CPU is a sampled lower bound, not complete
accounting. Migration outside a PID-root scope cannot be detected as ownership
transfer; retained descendant ownership is part of this contract.

`sampled_peak_process_rss_bytes` is the maximum sampled simultaneous sum of RSS
pages, converted with the host page size. It can miss transient peaks and sums
shared resident pages once per process. It is neither PSS nor a sum of
per-process high-water marks. Sampling interval, actual maximum sample gap,
sample count and collector wall time are recorded. A proc read permission or
parse failure invalidates process totals conservatively; concurrent process exit
is tolerated. `/proc` absence and unresolved scopes produce unavailable values.

When all declared domains are isolated and every live root and previously
observed process is covered by their current recursive `cgroup.procs` membership,
sampling reads the union of those PIDs plus instrumentation identities directly;
it does not traverse all host `/proc` entries. Empty discovery scopes also avoid
a global scan. `read_processes(proc_root, pids=...)` exposes this bounded read
path. Membership is cached within each sample so selection and domain exclusion
use the same observed PID set. Root-only scopes, known processes outside domain
membership, unreadable membership and nonisolated domains retain global process
discovery; missing membership remains an explicit error. A new child must be
observed in its declared domain or global root-tree fallback to be tracked;
unobserved escapes can be missed as part of the sampled CPU/RSS lower bound.
Native hierarchical domain CPU retains short-lived child usage independently.

`sampling.scoped_pid_sample_count` and `global_proc_sample_count` expose the
actual path used. `collector_sampling_cpu_ns` sums per-sample **thread** CPU time
for proc/cgroup reads and accounting; `collector_wall_ns` measures their elapsed
wall time. Sampling CPU excludes event report serialization and other recorder
work, so the integrator must also report its full recorder process CPU. No
observer overhead is subtracted from workload counters. `interval_sec` remains
configurable; record it and the actual `max_observed_gap_ns` when comparing runs.

Named scopes can overlap: never add native daemon/controller/task totals. `combined`
deduplicates process identities and hierarchical cgroup paths. Parent+child
cgroup counters are read from the parent only for combined accounting. Domain
CPU covers declared isolated cgroups; PID trees outside those domains are not
included in the cgroup CPU field. Ordinary domains must exist at begin and stay
alive through end, even after their last child exits, to retain CPU evidence from
short-lived shells/compiler/test processes. A late ordinary domain's full-run
`cgroup_cpu_seconds` is unavailable because its initial counter was not recorded.
`cgroups[path].sampled_interval_cpu_seconds` separately reports the observed
first-to-last native counter delta, with counter/identity failures still making
it unavailable. This interval delta omits earlier work and must not be presented
as complete run CPU. The qualified Docker lifetime path below is separate.

For domains unavailable until discovery, the supported complete-accounting path
is `resources.create_cgroup_scope(name, delegated_parent)` after resource begin
and **before launching workload**. The helper creates a unique child directory,
reads empty membership plus actual zero CPU/memory counters, and registers those
measured baselines. Nonzero initial counters reject the origin; isolation alone
never implies zero. Parent CPU/memory delegation must already exist; the helper
does not modify parent controller setup. Failed domains are retained for diagnosis,
and callers remove successful domains only after resource end and process drain.

For a native host child, launch through the attach-before-exec wrapper:

```python
domain = resources.create_cgroup_scope("controller", delegated_parent)
child = subprocess.Popen([sys.executable, str(trace_dir / "resource_metrics.py"),
                          "exec-in-cgroup", str(domain), "--", *controller_argv])
```

The wrapper writes its own PID to `cgroup.procs` then `execvpe`s the exact argv,
without shell expansion or `preexec_fn` in a threaded collector. CPU after attach
includes launcher exec overhead as part of workload launch. A host wrapper
launching `docker exec/run` only contains that client: Docker daemon-created task
processes do not inherit the client's cgroup. Use the owned-container lifetime
API below for Docker task CPU. The collector does not change Docker configuration,
move an existing container init, or infer a zero run baseline.

### Owned new Docker container lifetimes

The sampler can discover a worker root cgroup after container bootstrap and
still recover CPU before discovery from its native cumulative counter, provided
creation and ownership are proved. This is **owned-container-lifetime** CPU and
memory, distinct from begin/end interval deltas and host PID sampling:

```python
resources.begin()  # before Docker creates any session sandbox
# Integrator discovers the complete exact-session full-ID set with --no-trunc,
# then inspects the selected actual container. No guessed paths are passed.
proof = resources.register_owned_container(
    "tool_sandbox", actual_docker_inspect_record, expected_session_key,
    matching_container_ids=complete_exact_session_full_ids,
)
```

The inspect record must contain `Id`, `Created`,
`Config.Labels["openclaw.sessionKey"]`, and `State.Pid`. Registration requires:

- Full 64-character Docker ID and exactly one matching full ID from the complete
  expected-session discovery result; label equality is exact.
- UTC RFC3339 `Created` at or after `resources.started_wall_ns`, captured by
  `begin()`, and no later than current wall time; nanoseconds are retained.
- A live actual host init PID with stable `/proc/PID/stat` start time. The sampler
  reads `/proc/PID/cgroup` itself and requires the actual v2 root's last component
  to be the full container ID or `docker-<full-ID>.scope`, under its configured
  cgroup root. Caller-provided guessed paths, abbreviated IDs, service ancestors
  and tool child scopes cannot qualify the Docker root.
- Stable cgroup device/inode through qualification and subsequent native reads,
  monotonically nondecreasing CPU/peak counters, and no excluded instrumentation
  PID or cgroup within the hierarchical accounting domain.

Registration is once per full container ID/incarnation. The return contains
`status: ok|unavailable`, a reason, actual path, init PID/starttime and cgroup
identity; failure does not substitute a PID estimate or zero. Registering an
already registered ID again permanently invalidates its lifetime ownership.
An old `Created`, wrong/nonunique session, init migration/reuse, replaced cgroup,
missing native file or reset counter leaves affected lifetime evidence unknown.
Ordinary late `update_scopes` registration never supplies lifetime proof.

Native DeltaFS uses an explicit, one-use same-CID restart permit at its real
checkpoint boundary. The prior incarnation must have a proven drain, frozen
final native sample and authenticated Docker stopped state. The next start
must retain the exact CID, Created, image, Config, HostConfig and mount
declarations while providing a new actual PID/start and cgroup inode.
Docker inspect may reorder its mount list: comparison sorts the complete
mount objects by unique absolute Destination, retaining every Source, RW,
Type, Mode, Propagation and additional field; duplicates or changed fields
remain failures. Stop uses zero grace only after the exact recursive drain,
matching the previous immediate sandbox removal boundary.
Unknown prior evidence, an altered container or a reused permit remains a failure.
Ordinary duplicate registration still invalidates the current lifetime.

For a permitted restart, the first `containers` key remains the full CID; later
keys append an incarnation suffix and retain the same `container_id` field.
Each record binds its immutable `domain_key`; old records and frozen domains
stay intact. Scope cgroup reports include both historical and current domains,
with their actual `path` recorded separately. `container_count` counts distinct
CIDs and `incarnation_count` counts lifetimes. CPU can be added only across the
strict stopped-predecessor chain; each native memory peak remains separate,
and multiple incarnation peaks have no aggregate peak. Docker Created proves
container ownership; new lifetime counter origin comes from the actual new
PID/start and cgroup identity, without resetting counters.

`scopes[name].owned_container_lifetime.containers[Id].cpu_seconds` is the
actual latest `cpu.stat` cumulative `usage_usec / 1e6`, **without subtracting a
guessed or sampled creation baseline**. For example, first discovery at 5 ms
and final native usage at 17 ms yields 17 ms lifetime CPU and 12 ms sampled
interval CPU. `memory_peak_bytes` is the actual native `memory.peak` for this
new owned cgroup, including charged cache/kernel memory; `memory_current_bytes`
is separate. Native hierarchical root counters include short-lived children
and deleted tool subgroups; do not separately add those child counters.

The scope and `combined` lifetime CPU sum disjoint qualified container roots,
including successive sandboxes created during a trial. An overlapping-root proof
invalidates the sum. Their lifetime peaks remain per-container; the aggregate
peak is unavailable when there is more than one container, because distinct
peaks need not occur simultaneously. Host daemon/controller PID trees and
unproven ordinary cgroups are outside this lifetime total.

After workload drain, preserve counters **before Docker stop/removal**:

```python
resources.finalize_owned_container(full_id)  # before retiring this incarnation
# Only now may the integrator remove its owned Docker sandbox.
# At final run cleanup, resources.end() finalizes all still-observing containers
# before the integrator removes any remaining sandbox/controller/cgroup.
report = resources.end()
```

Finalization freezes a native snapshot and marks `completion:
"final_sample_preserved"`; subsequent removal does not erase it. The boundary
is caller-owned: drain first and never resume work in a finalized domain.
If a domain disappears or becomes unprovable before this final read, completion
is `incomplete`, numeric lifetime fields are unavailable, and
`last_observed_native_counters` retains diagnostic evidence rather than claiming
complete usage. This is measured usage through the quiescent final boundary;
container teardown after it is outside the measurement. Historical inclusion of
already-exited excluded helpers cannot be inferred from current membership:
integrators must keep instrumentation outside the container throughout its
lifetime, and the unique expected session must be owned exclusively by this run.

`isolated: True` is the integrator's explicit assertion that a cgroup has only
this scope's workload. False or missing assertions make cgroup counters and
cgroup-derived process totals unavailable. Counter resets, directory replacement,
missing files, negative and malformed counters invalidate affected fields.

`cgroups[path].memory_peak_bytes` reads native `memory.peak` and is labelled as a
**cgroup lifetime peak**, including charged file cache and kernel memory. Its
begin value is also recorded: a previously used domain's high-water mark is not
this run's peak, and subtracting peak values does not recover a run peak. Use a
fresh workload cgroup if a run-scoped native peak is needed. `memory.current` is
kept separate. Peaks of disjoint cgroups are not summed because their peaks need
not be simultaneous. These properties follow the
[Linux cgroup v2 interface](https://docs.kernel.org/admin-guide/cgroup-v2.html).

The collector's own PID is always excluded. `exclude_pids` excludes exact PIDs;
it does not recursively exclude every child, because the runner may launch
the workload itself. List additional measurement helpers explicitly or place
them in a dedicated instrumentation cgroup supplied in
`exclude_cgroup_paths`. Those paths exclude all their process members. The
collector also checks its own cgroup membership. A measured hierarchical domain
that contains instrumentation cannot provide separable CPU/memory counters and
reports unavailable; no subtraction of memory peaks is attempted. Keep metrics
and verifier helpers outside workload domains throughout the run, including
before begin. PID exclusions cannot retrospectively detect already-exited helpers
in reused cgroups. Dedicated fresh domains are the reliable contract.

## Storage accounting and retention

`StorageSampler(logical_roots, allocated_roots, *, zfs_dataset=None,
isolated_domain=False, profile="timing", exclude_paths=())` keeps these bases
separate:

| Field | Basis and interpretation |
|---|---|
| `logical_tree.logical_content_bytes` | Regular-file `st_size` summed per pathname; hardlinks count as multiple logical names; sparse holes contribute logical bytes |
| `allocated_domain.inode_allocated_bytes` | `st_blocks * 512`, deduplicated globally by `(st_dev, st_ino)` across declared roots, including directory and symlink inode allocation |
| `zfs.properties.*` | Native `zfs get -Hp` byte counters, including `used`, `referenced`, logical properties and used-by breakdown |
| `exclusive_physical_bytes` | Always unavailable for tree scans and generic ZFS dataset accounting |

Tree traversal does not follow symlinks or read file contents. Overlapping paths
are visited once. Missing/unreadable roots or malformed metadata invalidate the
totals rather than publishing partial sizes. So does an inode reached at a second
pathname with different `st_blocks` (`inode allocation changed within boundary
snapshot`); that walk then records `inode_allocation_changes`: the number of such
sightings and, for the first 32, the device/inode and both sightings' declared
root, root-relative path, file type, `st_size`, `st_blocks` and `st_nlink` from
`lstat` alone. Walks without such a sighting omit the key. Declare actual retained backing
storage as allocated roots; do not add a merged view to its backing layers and
call the result exclusive storage. Keep controller state included only when it
belongs in the evaluated storage contract. Explicitly exclude trace logs and
measurement artifacts or place them outside the roots.

The current RegenFS adapter declares `workspace-state/`, `controller/` and
`scope-control/` as its allocated roots. This is **retained implementation-domain
storage**, including layers plus generation/recovery/controller/scope state;
it is not checkpoint-file bytes alone. It explicitly excludes the native
append-only `controller/service-events.jsonl` observation timeline through
`storage_excluded_paths`, used by both the snapshot collector and
`StorageSampler` in the runner. The observer's causal timeline, oracle files,
raw trace logs and copied runtime lie outside these declared roots. Other
controller state remains included. The native journal is still produced and
retained as timing evidence, and its runtime write cost is not removed from
RegenFS latency. Older artifacts made before this exclusion include that
journal; retain their original scope and do not combine them with revised runs
as a matched storage comparison. Backend roots differ by implementation, so
report their declared roots and metadata/retention scope alongside the value.

Hardlink deduplication does **not** deduplicate reflinks, snapshots, shared extents
or compressed blocks. These values are inode allocated bytes, never exclusive
physical bytes. `du` is not used. Native ZFS properties and inode counters keep
their original bases. Add them only for proved disjoint owned allocations: the
CRAB leaf rootfs dataset and its external native process/metadata ledger. Dataset
current files and bind aliases must never enter the external operand. ZFS `used` includes snapshots, children and reservation accounting,
subject to the semantics in the
[OpenZFS property reference](https://openzfs.github.io/openzfs-docs/man/master/7/zfsprops.7.html).
The collector does not claim exclusive device-sector ownership even for a
dedicated dataset. Missing `zfs` or unsupported properties produce explicit
unavailable envelopes without falling back to a tree size. ZFS publishes a
dataset's space properties only when a transaction group syncs, so each boundary
first runs `zpool sync` on the dataset's pool; otherwise writes made just before
it (CRAB copies the image rootfs into a fresh dataset seconds before begin) read
as absent. The sync writes back everything still dirty in the pool (at begin,
what preparation left), so it runs outside the measured window under the
caller's preparation bound (600 s), not a fixed short timeout: on a slow disk it
can take minutes. A sync without a bound, or one that fails or runs past it,
leaves that boundary's properties unavailable, and the reason names it.

Initial/final deltas are signed net changes, allowing deletion and GC to reduce
usage. `isolated_domain_inode_allocated_delta_bytes` and native ZFS deltas require
`isolated_domain=True`: the integrator asserts that roots/dataset belong to this
run and no unrelated writer affects them. This assertion does not prove exclusive
extents. Plain observed tree deltas remain available without attribution. A net
change is not bytes written, checkpoint bytes copied, or cumulative write I/O.

`state` at each boundary must carry backend observations under `retention`,
`depth`, and `gc`. Examples include retained generation IDs/policy, retained
layer count, and GC disabled/pending/completed plus backend evidence. Missing
state fields remain unavailable; the collector does not infer GC completion from
a successful save, elapsed delay or a smaller directory. For asynchronous ZFS
reclamation, establish the backend's completion contract before the final query
and record its state; the collector does not wait for it. Preserve equal
retention policy and restore/GC schedule when comparing backends.

## Timing and verification profiles

Storage `begin()` and `end()` collect boundary tree/native samples. In `timing`,
`event()` records only state/timestamps and never traverses trees or queries ZFS.
Run boundary collection outside the operation latency window. Begin scans still
warm caches and consume I/O, so their position/cache policy must be equal across
backends. Resource events scan procfs/cgroup metadata and impose measurable
overhead even though they do not read workspace trees. Threads share host CPU
and caches; excluding the collector's accounting does not remove perturbation.

`verification` additionally collects storage at events. Use it for accounting
and equivalence evidence in a separate run; its per-boundary traversals can
change checkpoint/tool latency. Profile names alone do not establish warm/cold
cache conditions. Record the profile, sampling interval, artifact exclusion,
boundary collector wall times, durability/drain/GC state, and workload identity.
Avoid full-tree equivalence/oracle scans inside a timing run as well.

## Integration example

```python
from resource_metrics import ResourceSampler
from storage_metrics import StorageSampler

storage = StorageSampler([merged_workspace], retained_backing_roots,
                         isolated_domain=True, profile="timing",
                         exclude_paths=[trace_artifact_dir])
resources = ResourceSampler({"native_daemon": {}, "controller": {},
                             "task": {"cgroup_paths": [fresh_task_cgroup],
                                      "isolated": True}}, profile="timing",
                            exclude_cgroup_paths=[instrumentation_cgroup])
storage.begin(state=backend_observed_state())  # outside operation timers
resources.begin()                           # cgroup exists before tools
try:
    resources.update_scopes({"native_daemon": {"root_pids": [daemon_host_pid]},
                             "controller": {"root_pids": [controller_host_pid]}})
    started_ns = time.monotonic_ns()
    outcome = run_foreground_tool_and_drain()
    elapsed_ns = time.monotonic_ns() - started_ns
    resources.event("tool_end", {"call_id": call_id, "elapsed_ns": elapsed_ns})
    storage.event("tool_end", state=backend_observed_state())  # no tree scan
finally:
    resource_report = resources.end()  # preserve failures/partial outcomes too
    storage_report = storage.end(state=backend_observed_state())
```

For runner integration, run resource begin before starting controller,
native daemon and task work. Register roots immediately once spawned, before making
work available. Finish counters before removing cgroups, containers or retained
backing paths. Ensure both reports survive a failed operation; wrap each cleanup
in the integrator's error-handling policy. Write artifact files only after
measurement or outside measured domains. Collector output does not by itself
qualify a trace, prove task correctness, or establish source/runtime identity.

## Tests and Linux probes

From the RegenFS root:

```sh
python3 -m unittest discover -s benchmark/harness/trace/tests -p 'test_metrics.py' -v
```

The fixtures emulate Linux proc stat and cgroup-v2 files and verify scope
overlap, PID reuse/reparenting, late discovery, exclusion, missing data, cgroup
CPU increments without observable child PIDs, native cache-inclusive peaks,
sparse/hardlinked trees, strict ZFS fields and scan-free timing events. Fixture
passes on macOS are not Linux measurement evidence.

Fresh-domain fixtures also verify that baseline zero is actually read before
short-lived CPU increments, nonzero origins are rejected, attach precedes exec,
argv is preserved and cgroup directory replacement invalidates counters.

On an idle Linux VM, root should run a local probe using a fresh delegated
cgroup-v2 domain, keeping the collector outside it. Begin sampling its empty
domain before launching one synchronous CPU-bound child; attach the workload
before exec through the established harness, wait/reap it, and sample end before
removing the domain. Check that native CPU delta is positive even when a child
finishes between 250 ms samples at the default interval. Add a second process tree and ensure combined
RSS/PID accounting is deduplicated, then supply a measured parent containing an
excluded helper cgroup and require unavailable cgroup counters. Record raw
cpu.stat/memory.current/memory.peak and the collector output together. A fresh
cgroup native memory peak can exceed summed RSS because cache/kernel charges
are included; this is not an error or an RSS comparison.

For storage, create a sparse file and hardlink in a dedicated temporary domain,
compare allocated output against unique inode `stat` blocks, verify excluded
artifacts do not contribute, delete data under explicit retention/GC state, and
check signed initial/final deltas. If ZFS is installed, use a dedicated throwaway
dataset, preserve raw `zfs get -Hp` properties at both boundaries, and verify
native deltas independently of inode allocation. Do not provision ZFS solely to
make an unavailable field green. These probes require no model calls or paid
services.

### Measurement drain during cgroup retirement

Measurement uses the same live init identity and recursive cgroup membership
proof for every method. A known child cgroup can disappear while the native
controller retires an empty tool scope. Only a proved child disappearance with
ENOENT/ESRCH permits a complete inventory restart: at most three attempts, with
1 ms between attempts. Each attempt rechecks the root/init incarnation, and a
successful inventory must still contain only the proved init. No partial scan
is accepted and no missing child is simply skipped. Added/replaced children,
permissions, missing native files in an existing cgroup, remaining processes,
and root/init changes fail closed. The proof records attempts, retries and
disappearance paths; this observer work remains included in measured wall time.

Resource sampling uses a separate bounded whole-walk retry in
`ResourceSampler.cgroup_pids`: at most three full recursive membership attempts,
with 1 ms between attempts. Only an already observed child that is proved absent
with ENOENT/ESRCH allows restarting. Every partial PID set is discarded; root
identity is checked before/after each attempt, and observed child identities are
checked through successful completion. Permissions, replaced roots/children,
missing files in an existing cgroup and unknown errors remain failures rather
than an empty membership result. A prior artifact whose sampled RSS became
unavailable stays unavailable; functional replay success does not imply complete
metric availability, and a new source version requires its own measurement.


The `storage-direct-v3` accounting revision separates purpose observations from
storage domains. Project files include inherited inputs and files created by any
tool; initial/final sizes and signed growth remain available. Managed HOME/cache/
tmp subgroups reuse the task-state mapping. Pi session/Goal and authoritative
paired history, filesystem payload (including RegenFS sidecar file data), CRIU
process payload, current/historical native metadata, and harness records retain
separate labels. Absent categories are not applicable; missing required paths are
unavailable. Directory purpose observations are nonadditive with native totals.
The retained purpose inode ledger records every purpose reference for a shared
inode while charging that inode once. Equal bytes in different files/domains
remain separate allocations. Final harness files are sampled before writing the
small storage/report artifacts; those new files are never recursively remeasured.

`native-accounted-current` compares a proved native current subset with its
retained domain. For CRAB's owned leaf dataset, one canonical property observation
must satisfy `used = usedbydataset + usedbysnapshots + usedbyrefreservation` and
`usedbychildren = 0`. Reserved capacity is reported separately, excluded from
occupied bytes. Let `Zc=usedbydataset`, `Zh=usedbysnapshots`, `Er` be the external
native inode union and `Ec` its current-metadata membership subset. The full method
pair is `T=Zc+Zh+Er`, `C=Zc+Ec`; filesystem-only `T=Zc+Zh`, `C=Zc` stays separately
scoped. Process images, work files and checkpoint manifests are retained-only.
GUID, mount/source/device, clone origin and bounded observation times qualify
ownership; replacement, nested unknown mounts, unsupported child layouts or
inconsistent counters retain raw evidence and block aggregation. A clone's
shared immutable origin is excluded consistently; a private rootfs copy remains
included in both operands. The narrower managed project/session/config view is
observed directly for logical and reported allocation diagnostics and is never
substituted for whole-rootfs native current storage. CRAB storage inventory verifies
native manifests and process metadata owner/checkpoint/path binding. It validates
the actual image directory identity and takes image sizes from the final reference
ledger; it does not read/hash CRIU payload. The actual restore path retains its
existing integrity checks. Authoritative filesystem-recovery session files are
bound by existing pairing metadata and regular-file presence for storage; storage
does not rehash those session payloads.

`retained-vs-current-view-reference` compares the declared retained native inode
union against the same run's directly observed current effective view. The current
allocation basis is `current_view_reported_inode_allocation`: `st_blocks*512`
reported by that mounted filesystem, deduplicated by device/inode. This can be
synthetic: the fixed BranchFS FUSE implementation derives blocks from file length.
It is a reference footprint, not physical no-history storage or storage after
checkpoint deletion. Logical regular-file bytes retain their separate per-pathname
basis; hardlinks count each logical pathname but one allocated inode, while actual
copies count as separate allocations even if their bytes match. The collector
never reads payload to deduplicate content.

`T/C` and signed `T-C` are numeric reference comparisons when the same boundary,
run/state identity, declared scope and valid operands are available. They include
representation/native metadata differences and are not causal checkpoint write
traffic or physical amplification. Neither value is clamped; positive current
bytes are required for a ratio. Root/stat/read/identity or settlement failures
invalidate the values that require them. Complete xattr/content/restore equivalence
is outside storage collection and does not gate byte coverage. No workspace copies,
content hashes or independent observers are created by ordinary storage collection.

The existing reference groups share same-view current/purpose/retained/checkpoint
walks when exclusions agree. Missing reference roots stay unavailable. Nested
purpose roots with different root-name exclusions keep their necessary separate
view; native mount/device validation remains on the external native ledger. Final
checkpoint contributions are references at the final boundary, not allocations
written at checkpoint creation. Sharing, first-reference contributions and the
additive-safe flag use the explicit checkpoint cohort; purpose/current/process-image
classification labels preserve size and inode membership without becoming additional
checkpoint references. Generic collect_tree callers retain all-reference contribution
semantics unless they explicitly select a cohort. Purpose and checkpoint subtotals may overlap and
are not additive with native totals.

Timing-profile checkpoint events retain counters and native timing without tree
walks or sync. Begin/end boundary scans and final checkpoint reference sizes remain.
`post_run_storage_collection` and `collection_wall_ns` retain collection costs
outside checkpoint timing and inside actual complete-run/teardown elapsed time.

`exact_physical=false` remains separate from comparison validity. Comparison kind,
accounting revision, operand bases and state scope survive JSON/CSV/report grouping.
Native current, direct-view reference and historical `storage-domains-v2` /
`retained-vs-materialized-current` results are separate populations; historical
receipts keep their original measurements and labels.
