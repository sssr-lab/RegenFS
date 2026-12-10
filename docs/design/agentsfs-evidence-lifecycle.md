# RegenFS evidence lifecycle: checkpoint as the evidence boundary

A completed save and durable generation ACK close one evidence interval. The kernel records producer writes, namespace changes and reference hazards in the active scope. The controller admits complete new outputs; writes of unknown or foreign provenance create a persistence obligation. After a cut, a fresh producer birth may qualify at a previously rejected name.

A producer can publish by rename using a clean range, alias group, inode provenance or an exact record (patch 0008). A producer unlink followed by a complete new birth, or a foreign unlink of the previous incarnation followed by such a birth, can qualify when the deletion is the only negative evidence. The rule distinguishes replacing an object from modifying existing bytes. Rename preparation and the final note recheck provenance under their respective locks; an ambiguous result on a routed name requires PIN before save.

Whole-object migration is atomic at the policy boundary: the controller groups names by device/inode, requires every hard link, and fits each group in one batch of at most 16. Patch 0012 preserves the identity of admitted groups for later links. If a producer links a new upper object at an empty exact route, patch 0013 marks the route released. The controller settles it by re-admission or eviction before publishing the next checkpoint. Recovery reconstructs the target generation’s groups and outstanding obligations.

## Current semantics

The current implementation couples this interval and ACK state machine with
four additional constraints:

- a birth that races checkpoint publication is assigned atomically to one side
  of the cut; it cannot borrow producer completeness from the other interval;
- a foreign write to one regular child of an admitted aggregate creates an
  exact exception obligation. Only an accepted covering PIN with the current
  exception ID and mutation sequence discharges it. Repeated mutation advances
  the sequence; capacity/allocation failure widens to whole-parent preservation;
- up to 16 authenticated sandbox incarnations may register manifests of up to
  32 native writer identities. Each scope selects one manifest. Revalidation
  failure permanently revokes only that incarnation and forces persistent-only
  execution plus required PIN handling;
- agentfs_evidence_index.c provides exact, containing-prefix, mutation-order and
  stable-ID lookup. The interval semantics and bounded quotas do not change.

## State machine

1. **Observing.** Mutation-born optional records accumulate interval-local
   negatives. Installed ADD and PIN routes have protected records. A producer
   must match the immutable writer manifest and active scope cgroup. Foreign
   or uncertain effects on effective sidecar ranges taint their records.
2. **Sealed.** Tool descendants/effects drain, producer scope ends, and the
   controller consumes final evidence. A successful clean birth may request
   ADD. A tainted sidecar route requires PIN before a successful save. Ordinary
   scope ACK expires optional positive proof; it does not erase negatives.
3. **Saving.** Existing save guards and transition checks remain. The kernel
   constructs the generation recovery descriptor and fsyncs its digest anchor
   on the frozen directory before the point of no return. Failure does not
   reclaim optional records. Required-PIN failure or transition uncertainty
   prevents successful completion. A VFS reader gate excludes lookup, inode
   creation, root operations, live sidecar operations and stack/config readers
   through pivot and old-layer cleanup. The write side is try-only: an active
   reader makes the control operation retry with EBUSY, avoiding a queued writer
   deadlocking nested VFS readers. Successful quiescence also drains pre-existing
   RCU pathname walks before replacing layers, while the write gate forces
   their callbacks to leave RCU and retry. A pre-pivot abort restores the prior
   recovery-required value while retaining actual admission/evidence loss.
   An uncertain committed cut drops its retained descriptor, removes and fsyncs
   its anchor and revokes its in-memory generation tag. Anchor I/O failure is
   logged and the mount stays fenced; the failed ioctl is never acknowledged.
4. **Published, awaiting durable ACK.** After the layer/upper switch, under
   `dynamic_policy.lock`, the kernel advances H, moves optional records to a
   retired list, compacts protected records into clean route sentinels, and
   ends transition mode. This is the observation cut. Sentinel IDs and route
   coverage remain continuous; old birth/incarnation/foreign samples and
   producer sequences are zeroed. Sentinel COMPLETE denotes observation
   coverage, not new admission proof. Retired allocations remain charged to
   the original optional quota and are no longer exported as current proof.
   A matching mutation during publication-to-ACK allocates new current
   records for every affected retired path, including children of namespace
   ancestors; it never updates the closed interval. New scope, another save, and
   scope ACK are blocked while generation ACK is pending.
5. **Durably acknowledged.** Userspace exports the opaque descriptor, fsyncs
   the generation manifest and its recovery bookkeeping, then calls
   `boundary-ack --generation G`. The kernel verifies session, observation
   epoch, latest published generation and retained snapshot. It releases only
   retired records. It does not change current records, routing, M, or health.
   Retrying ACK for the same retained generation is idempotent. ACK returns
   immutable cut M/H, even when live M/H has advanced. The controller expires
   its old optional/root proof mirrors coherently and consumes a full current
   evidence export before admitting another managed tool.

Record IDs are never reused; mount M stays monotonic. A post-publication
foreign mutation, including a health-only notification, belongs to the next
interval. ACK must never clear it. Raw ioctl users must perform the explicit
export/durable-publication/generation-ACK sequence too; scope ACK is not a
substitute for generation ACK.

## Health is not pathname memory

`admission_disabled` records unresolved observation uncertainty: allocation or
path-resolution loss, unsupported async effects, and writable mapping
incompleteness. Reclaiming storage and completing a checkpoint do not prove
that such effects are drained. The current lifecycle retains the health fence across both ACKs
and valid recovery. Tainted unpinned routes block save; PINning every affected
route can permit preservation, while new admission remains disabled.

For a resolved pathname, allocation/async/mmap gaps taint only potentially
intersecting protected routes; unrelated complete-history routes do not require
PIN merely because admission is disabled. Optional proof still expires globally.
A path that cannot be resolved within the bounded buffer/retry budget can
intersect any route, so that case retains conservative all-route taint. Treating
such a path as unrelated to all routes would silently lose foreign sidecar
writes. The evidence index covers every resolved path, but an actually unresolved path still
has no safe prefix to scope; it therefore retains the all-route fence. Neither
indexing nor boundary ACK clears admission loss.

There is no new automatic health-reset API. Existing explicit, validated
restore selects the target generation's health baseline after the managed
restore drain/cleanup boundary. A live controller restart cannot substitute an
old generation or a clean descriptor for its current unresolved effects.

## Recovery descriptor and visibility

The opaque descriptor uses wire-format magic 2 and capability bit 5,
`OVL_AGENTFS_CAP_INTERVAL_BOUNDARY`. The recovery export/import ioctls and JSON
`kernel_recovery_descriptor` field transport it. It contains no per-path
negatives. The 112-byte fixed header contains source session
and observation epoch, generation, policy epoch, cut M/H, admission health,
route count, live interrupted-boundary generation, and SHA-256 digest.
Each route is 264 bytes: type, owner, and bounded mount-relative path. Owner
encodes ADD or PIN. The maximum 128-route descriptor is 33,904 bytes; its ioctl
transport cap is 64 KiB.

Generation routes are also the visibility authority: target ADD ranges minus
target PIN exceptions determine restore invalidation. The generation-correct
restore path still materializes real persistent whiteouts and PIN scaffolding
from the target routes before switching; frozen historical layers are not
edited. The kernel requires descriptor routes to match the recovered table
exactly before installing clean protected sentinels and lifting the recovery
fence. Hot restore additionally retains a SHA-256 digest of the semantic routes
used to materialize masks at pivot. Import must match that digest as well as
the generation anchor. Canonical pathname ordering makes caller route ordering
irrelevant; scope and owner changes still reject with ESTALE. This binding
survives POLICY_RECOVER and is reset only by another restore. Optional tombstones are not reconstructed. Missing/stale/corrupt
headers, wrong generation, wrong route table, intervening mutations, or unsafe
cold upper contents remain fail-closed. Generation import additionally requires
an empty sidecar, including after raw hot restore: saved metadata never blesses
unsaved surviving bytes. Cold import performs full quiescence and constructs
the same target-route masks in its pristine upper before lifting the fence;
lookup and readdir cannot expose old omitted lower content.

Route removal. A policy commit may also carry REMOVE_CHECKED and
EVICT entries, applied before its ADD and PIN entries; every new rule takes a
free slot before its object moves, so a refused deletion frees none and the
table never overflows.
- REMOVE_CHECKED removes a dead route (no object in the sidecar) only after
  the persistent stack proves that the path stays absent: the current upper,
  the frozen generations and the lower layers, walked as overlay lookup walks
  them, never the sidecar. A whiteout, an opaque directory or a non-directory
  on the path stops the walk; restore invalidation is such a whiteout and
  never reads as an absent entry. A visible older entry gets a whiteout in
  the current upper, under a parent that must already be there
  (ACCEPTED_MASKED). Redirects, metacopy, lookup errors and a missing parent
  reject the entry (UNDETERMINED) and keep the route. A whiteout that the
  sidecar held for the path is then removed.
- EVICT moves a live route's object back to the current upper, as PIN does,
  and removes the route without pinning it. A dead route goes as by
  REMOVE_CHECKED; a PIN fails the whole commit; an object with more than one
  link is refused (ALIASED).
- Both clear the record's routing state, so a later admission needs a new
  producer birth. Their results enter the completed-request table, and a
  replay returns them without a new policy epoch. The next generation's
  descriptor omits the route: a restore to it shows the path absent
  (REMOVE_CHECKED) or the object (EVICT); an earlier generation masks it as
  before. REMOVE_SIDECAR keeps its old behaviour and does not check the
  persistent stack, so the controller does not reclaim with it.
- A controller that crashed between such a commit and its outcome record
  passes the removal to POLICY_RECOVER as a pending intent (SIDECAR to
  NONE). POLICY_RECOVER runs only on a new mount or after a restore (a
  mount that ran a scope or a transaction refuses it with EBUSY), so the
  physical state decides: an object back in the upper layer with none in
  the sidecar is a completed EVICT and the route stays out (REMOVED); an
  object in the sidecar keeps the route; a dead route moves nothing, so the
  route comes back for the controller to remove again, any whiteout the
  removal wrote keeping the path absent. The capability bit
  OVL_AGENTFS_CAP_EVICT (bit 8) announces all of this.

Generation zero is a live restart token, bound to live M/H/session/epoch/routes
and interrupted-boundary state. Its successful import invalidates positive
proof in the existing in-memory interval. It does not replace those records,
clear their taint, or reset health. This is distinct from explicit restore to a
completed generation, which discards the unsaved interval and reconstructs
that generation's boundary baseline. Durable policy intent/outcome and restore
journaling remain controller responsibilities.

## Storage removed and retained

An earlier format serialized a 104-byte header plus one 400-byte UAPI record
for every optional or protected record, including absent-path tombstones, old
incarnations, first-foreign writer tuples and sequences. The current format
serializes only the 112-byte header and 264 bytes per installed route. For
8,192 optional records and no routes, the blob falls from 3,276,904 bytes to
112 bytes. At the earlier format's advertised 8,448-record maximum it was
3,379,304 bytes; the current maximum is 33,904 bytes.
These are serialized sizes; allocator and JSON/base64 overhead are separate.

Live records remain 400-byte UAPI data plus list linkage and allocator rounding.
Optional records and required reservations have separate capacity limits.
Retired records and new post-cut records share the optional quota; rollover
never doubles that quota or evicts negatives to recover capacity. After ACK,
only current-interval optional records and bounded route sentinels remain.
Controller live state still retains current taint and interrupted transactions;
completed generation manifests omit the old controller `negative_ledger` map.

## Policy examples

| Sequence | Current outcome |
|---|---|
| Foreign file, delete, save/ACK, clean producer birth | May ADD after ordinary freshness/success/migration gates |
| Foreign file, save/ACK, producer append/truncate/overwrite | Reject: existing object has no clean birth |
| Observed foreign file, delete/rebuild, scope ACK without checkpoint | Reject: the foreign creation keeps the interval sticky |
| Earlier incarnation (lower or saved), producer or foreign delete, producer birth, same interval | May ADD; restore under the route hides the older version, before the route shows it |
| Earlier incarnation, foreign write, delete, producer birth, same interval | Reject: only a deletion may precede a rebirth |
| Admitted route, save/ACK, first out-of-scope write | Capture immediately; PIN before next successful save |
| Clean producer deletes an admitted file in scope | Deletion alone supplies no freshness and requires no PIN |
| Foreign writer deletes an admitted file | Taint and PIN the deletion mask before save |
| Foreign writer deletes an admitted file, producer rebuilds it in the same interval | Fresh birth: no taint, no PIN, stays in the sidecar |
| Mapping incompleteness, PIN, save/ACK | Preserve content; admission health fence remains |
| Continue after G versus restore G, then fresh absent-path birth | Same admission policy; restore rebuilds G's route baseline |

The accepted output-writer limitations remain: omission does not prove
rebuild success, complete retained inputs, semantic equivalence, byte
reproducibility, or code integrity inside a trusted native executable.

## Compatibility and recovery limits

Matched kernel/CLI/controller are required. The foundational ABI remains wire
version 2 with additive capability bits; controller state, journal, and
generation schemas are 7, 4, and 3.
Old descriptor magic and historical state schemas are rejected rather than
silently converted. Managed restore continues to supply target-generation routes;
an enabled dynamic-policy mount rejects unflagged raw restore with EINVAL.
Raw restore with observation disabled retains legacy current-route semantics;
managed restore always supplies the explicit target table, including an empty
one. Direct backing-upper/sidecar changes remain outside the provenance model:
restore, cleanup, routing recovery and descriptor import must run under one
exclusive workspace/backing-directory barrier. Failed cold mask preparation
requires a new mount with fresh directories; partial preparation is fail-closed.

If descriptor export or manifest publication fails before `boundary-pending` is
durable, the kernel retains the pending boundary and retired allocations. New
scopes/checkpoints remain blocked. Automatic controller startup cannot discover
that published generation; a caller retaining the generation can repair storage
and retry acknowledgement. This is fail-closed recovery, not transparent retry.
After the pending marker is durable, ACK/scope-ACK/refresh retries are idempotent
and retain new-interval events.
