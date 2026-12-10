/* SPDX-License-Identifier: GPL-2.0-only */
/* Small privileged client for the AgentFS dynamic sidecar policy ABI. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/ioctl.h>
#include <linux/types.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* BEGIN GENERATED OVERLAYFS UAPI
 * Snapshot of linux-6.12/include/uapi/linux/overlayfs.h. Keep this CLI
 * self-contained: guest deployment copies only C sources and Makefile.
 * Refresh this block from the kernel header when changing the wire ABI.
 */
/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_OVERLAYFS_H
#define _UAPI_LINUX_OVERLAYFS_H

#include <linux/types.h>
#include <linux/ioctl.h>

#define OVL_IOC_MAGIC 0xF5

/*
 * Hot-switch the overlay layer stack without unmounting.
 * Caller must hold CAP_SYS_ADMIN and open the overlay mount root directory.
 *
 * Userspace prepares new upper/work/lower directories, then calls this ioctl
 * to atomically switch the overlay's internal layer stack.
 *
 * All path strings are NUL-terminated and concatenated in the payload
 * immediately following this struct. lowerdir uses colon-separated paths.
 */
struct ovl_ioc_switch_stack {
	__u64 flags;
	__u64 generation;	/* output: new generation after switch */

	__u32 upperdir_len;	/* length of upperdir string (incl NUL) */
	__u32 workdir_len;	/* length of workdir string (incl NUL) */
	__u32 lowerdir_len;	/* length of lowerdir string (incl NUL) */
	__u32 payload_len;	/* total payload length (sum of above) */
};

#define OVL_IOC_SWITCH_STACK _IOWR(OVL_IOC_MAGIC, 1, struct ovl_ioc_switch_stack)

/*
 * Incremental checkpoint: freeze current upper as a new lower layer,
 * pivot to a fresh empty upper/workdir. O(1) in VFS operations.
 *
 * Userspace renames current upper to frozen_path, mkdir's new upper/work,
 * then calls this ioctl. Kernel validates frozen_path matches current upper
 * dentry and performs the layer rotation.
 *
 * Payload follows header: [upperdir\0][workdir\0][frozen_path\0]
 *
 * Semantics:
 *  - On success, generation is written back. If put_user fails (-EFAULT)
 *    AFTER the layer stack has been committed, the kernel state HAS changed.
 *  - After /proc/mounts will show lowerdir+ (per-layer) format.
 */
struct ovl_ioc_checkpoint {
	__u32 flags;		/* must be 0 */
	__u32 payload_len;	/* upperdir_len + workdir_len + frozen_path_len */
	__u32 upperdir_len;	/* including NUL */
	__u32 workdir_len;	/* including NUL */
	__u32 frozen_path_len;	/* including NUL */
	__u32 padding;
	__u64 generation;	/* output: new generation after checkpoint */
};

#define OVL_IOC_CHECKPOINT _IOWR(OVL_IOC_MAGIC, 2, struct ovl_ioc_checkpoint)

/*
 * Lightweight restore: roll back to a previous checkpoint generation.
 * Truncates the layer stack to the target generation and pivots to
 * a fresh empty upper/workdir. Discarded layers' mounts are released.
 *
 * Userspace mkdir's new upper/work, then calls this ioctl with the
 * target_gen returned by a previous CHECKPOINT call.
 *
 * Payload follows header: [upperdir\0][workdir\0]
 *
 * Semantics:
 *  - target_gen MUST be a generation returned by OVL_IOC_CHECKPOINT.
 *    The generation returned by OVL_IOC_RESTORE itself is NOT a valid
 *    restore target — it is only a monotonic epoch counter. Only
 *    CHECKPOINT creates restorable snapshots (tags a frozen lower layer).
 *  - target_gen is matched against the in-memory checkpoint_gen tags.
 *    These tags are NOT persisted across unmount/remount or SWITCH_STACK.
 *    For cross-restart restore, use OVL_IOC_SWITCH_STACK to rebuild the
 *    full layer stack from paths.
 *  - On success, generation is written back. If put_user fails (-EFAULT)
 *    AFTER the layer stack has been committed, the kernel state HAS changed.
 *    Userspace should query current state rather than assume rollback.
 *  - After /proc/mounts will show lowerdir+ (per-layer) format rather than
 *    colon-joined lowerdir= if the initial mount used the legacy format.
 */
/* With TARGET_ROUTES, append nr_routes ovl_ioc_restore_route records after
 * the two path strings. An empty table is explicit and never uses live routes.
 * Without the flag, retain the legacy current-route invalidation behavior.
 * Userspace supplies the complete routing snapshot belonging to target_gen.
 */
#define OVL_RESTORE_TARGET_ROUTES (1ULL << 0)
#define OVL_RESTORE_MAX_ROUTES 128

struct ovl_ioc_restore {
	__u64 flags;
	__u64 target_gen;	/* input: CHECKPOINT generation to restore to */
	__u64 generation;	/* output: new epoch (NOT a valid restore target) */
	__u32 upperdir_len;	/* including NUL */
	__u32 workdir_len;	/* including NUL */
	__u32 payload_len;	/* strings plus optional route array */
	__u32 nr_routes;	/* zero without TARGET_ROUTES; formerly padding */
};

#define OVL_IOC_RESTORE _IOWR(OVL_IOC_MAGIC, 3, struct ovl_ioc_restore)

struct ovl_ioc_restore_route {
	__u32 op;	/* ADD_SIDECAR or PIN_PERSISTENT; REMOVE has no route */
	__u32 scope;	/* enum ovl_agentfs_policy_scope */
	__u32 path_len;	/* including NUL */
	__u32 reserved;	/* must be zero */
	char path[256];
};

/*
 * Dynamic AgentFS sidecar policy.  Paths are root-relative and include the
 * terminating NUL.  A policy transaction replaces no committed state until
 * OVL_IOC_POLICY_COMMIT is called.
 */
#define OVL_AGENTFS_POLICY_PATH_MAX 256
#define OVL_AGENTFS_POLICY_MAX_ENTRIES 16

enum ovl_agentfs_policy_op {
	OVL_AGENTFS_POLICY_ADD_SIDECAR = 1,
	OVL_AGENTFS_POLICY_REMOVE_SIDECAR = 2,
	OVL_AGENTFS_POLICY_PIN_PERSISTENT = 3,
	/* Remove a dead route (no object in the sidecar). The persistent
	 * stack is checked first: a visible older entry gets a whiteout in
	 * the current upper so that it cannot reappear; an undecidable path
	 * is rejected and keeps the route. */
	OVL_AGENTFS_POLICY_REMOVE_CHECKED = 4,
	/* Move a live route's object back to the current upper and remove the
	 * route without pinning it; a dead route is removed as by
	 * REMOVE_CHECKED. A PIN is never evicted. */
	OVL_AGENTFS_POLICY_EVICT = 5,
};

enum ovl_agentfs_policy_scope {
	OVL_AGENTFS_POLICY_EXACT_FILE = 1,
	OVL_AGENTFS_POLICY_SUBTREE = 2,
};

enum ovl_agentfs_policy_state {
	OVL_AGENTFS_POLICY_NONE = 0,
	OVL_AGENTFS_POLICY_ADMITTED = 1,
	OVL_AGENTFS_POLICY_PINNED = 2,
};

enum ovl_agentfs_policy_result {
	OVL_AGENTFS_POLICY_RESULT_NONE = 0,
	OVL_AGENTFS_POLICY_RESULT_ACCEPTED = 1,
	OVL_AGENTFS_POLICY_RESULT_REJECTED = 2,
	/* REMOVE_CHECKED and EVICT: the rule is unchanged unless noted. */
	OVL_AGENTFS_POLICY_RESULT_REJECTED_LIVE = 3,	/* object in the sidecar */
	OVL_AGENTFS_POLICY_RESULT_REJECTED_UNDETERMINED = 4,
	OVL_AGENTFS_POLICY_RESULT_REJECTED_ALIASED = 5,	/* more than one link */
	/* 6 is unused: a stale expectation fails the whole commit (EAGAIN). */
	OVL_AGENTFS_POLICY_RESULT_ACCEPTED_MASKED = 7,	/* removed, whiteout written */
};

struct ovl_ioc_policy_entry {
	__u32 op;       /* enum ovl_agentfs_policy_op */
	__u32 scope;    /* enum ovl_agentfs_policy_scope */
	__u32 path_len; /* including NUL */
	__u32 flags;    /* must be zero */
	__u64 expected_summary_seq; /* legacy spelling: expected mutation M; zero omits */
	__u64 expected_root_id; /* zero to omit root identity validation */
	/* Nonzero controller idempotency key.  Zero disables replay for
	 * compatibility with one-shot debug operations. */
	__u64 request_id;
	char path[OVL_AGENTFS_POLICY_PATH_MAX];
};

struct ovl_ioc_policy_prepare {
	__u32 flags;    /* must be zero */
	__u32 nr_entries;
	__u64 transaction_id; /* output */
	__u64 expected_session_id; /* zero for one-shot compatibility */
	__u64 expected_policy_epoch; /* zero or caller's last committed epoch */
	struct ovl_ioc_policy_entry entries[OVL_AGENTFS_POLICY_MAX_ENTRIES];
};

#define OVL_IOC_POLICY_PREPARE \
	_IOWR(OVL_IOC_MAGIC, 4, struct ovl_ioc_policy_prepare)

struct ovl_ioc_policy_commit {
	__u64 transaction_id;
	__u64 session_id; /* output */
	__u64 policy_epoch; /* output */
	__u32 migrated;
	__u32 rejected;
	/* One result per prepared entry.  This lets a batched userspace
	 * controller acknowledge only roots whose migration completed. */
	__u32 results[OVL_AGENTFS_POLICY_MAX_ENTRIES];
};

#define OVL_IOC_POLICY_COMMIT \
	_IOWR(OVL_IOC_MAGIC, 5, struct ovl_ioc_policy_commit)

struct ovl_ioc_policy_abort {
	__u64 transaction_id;
};

#define OVL_IOC_POLICY_ABORT \
	_IOW(OVL_IOC_MAGIC, 6, struct ovl_ioc_policy_abort)

struct ovl_ioc_policy_query {
	__u32 scope;
	__u32 path_len;
	__u32 flags;
	__u32 state;
	__u32 desired_owner;
	__u32 physical_owner;
	__u32 pinned;
	__u32 group; /* alias group of an admitted exact-file route, or zero */
	__u64 policy_epoch;
	__u64 root_id; /* matching evidence record, if any */
	/* Input/output mount identity.  Zero permits one-shot compatibility. */
	__u64 session_id;
	__u32 tainted; /* sticky evidence taint for that root */
	__u32 reserved2;
	char path[OVL_AGENTFS_POLICY_PATH_MAX];
};

#define OVL_IOC_POLICY_QUERY \
	_IOWR(OVL_IOC_MAGIC, 7, struct ovl_ioc_policy_query)

/* Mutation notification flags; these are not v2 record flags. */
#define OVL_AGENTFS_SUMMARY_NAMESPACE_DIRTY (1U << 2)
#define OVL_AGENTFS_SUMMARY_UNSUPPORTED   (1U << 3)
#define OVL_AGENTFS_SUMMARY_AMBIGUOUS     (1U << 5)
#define OVL_AGENTFS_SUMMARY_CONTENT_DIRTY (1U << 6)

#define OVL_AGENTFS_SCOPE_MAX_WRITERS 32

struct ovl_agentfs_writer_identity {
	__u32 dev_major;
	__u32 dev_minor;
	__u64 inode;
};

/* Retired v1 ioctl numbers 8 (scope begin), 9 (end), 10 (watch),
 * 11 (summary), and 14 (watch statistics) must not be reused. */

struct ovl_ioc_policy_status {
	__u64 session_id;
	__u64 policy_epoch;
	__u32 nr_rules;
	__u32 recovery_required;
};

#define OVL_IOC_POLICY_STATUS \
	_IOR(OVL_IOC_MAGIC, 12, struct ovl_ioc_policy_status)

/*
 * Cold-start reconstruction is deliberately bounded independently from the
 * normal 16-entry policy delta.  It is used once per remount/restore and does
 * not run from lookup or mutation paths.
 */
#define OVL_AGENTFS_RECOVER_MAX_ENTRIES 128

enum ovl_agentfs_policy_owner {
	OVL_AGENTFS_OWNER_NONE = 0,
	OVL_AGENTFS_OWNER_UPPER = 1,
	OVL_AGENTFS_OWNER_SIDECAR = 2,
};

enum ovl_agentfs_recover_result {
	OVL_AGENTFS_RECOVER_RESULT_NONE = 0,
	OVL_AGENTFS_RECOVER_RESULT_INSTALLED = 1,
	OVL_AGENTFS_RECOVER_RESULT_SOURCE_PRESENT = 2,
	OVL_AGENTFS_RECOVER_RESULT_DESTINATION_PRESENT = 3,
	OVL_AGENTFS_RECOVER_RESULT_ABSENT = 4,
	OVL_AGENTFS_RECOVER_RESULT_CONFLICT = 5,
	/* A removal intent that took effect: the route is not installed. */
	OVL_AGENTFS_RECOVER_RESULT_REMOVED = 6,
	/* A sidecar object with more names than the routes recovered for it
	 * (a multi-name move whose undo failed left names in both layers):
	 * the whole recovery fails, as for a conflict; restore instead. */
	OVL_AGENTFS_RECOVER_RESULT_SPLIT_ALIAS = 7,
};

struct ovl_ioc_policy_recover_entry {
	__u32 scope; /* enum ovl_agentfs_policy_scope */
	__u32 owner; /* last durably committed owner */
	__u32 state; /* last durably committed policy state */
	__u32 pinned;
	__u32 path_len; /* including NUL */
	__u32 flags; /* must be zero */
	__u32 unresolved; /* one unacknowledged transition intent follows */
	__u32 reserved;
	__u64 request_id;
	/* UPPER -> UPPER denotes a route-only persistent PIN, including absence.
	 * SIDECAR -> NONE is a REMOVE_CHECKED or EVICT of an admitted route. */
	__u32 from_owner;
	__u32 to_owner;
	__u32 reserved2[2];
	char path[OVL_AGENTFS_POLICY_PATH_MAX];
};

struct ovl_ioc_policy_recover_result {
	__u32 result; /* enum ovl_agentfs_recover_result */
	__u32 physical_owner; /* owner found after reconciliation */
	__u64 request_id; /* nonzero only for an unresolved entry */
};

struct ovl_ioc_policy_recover {
	__u64 session_id; /* current mount session, never the journaled session */
	__u64 prior_policy_epoch;
	__aligned_u64 entries_ptr;
	__aligned_u64 results_ptr;
	__u64 policy_epoch; /* output live epoch */
	__u32 nr_entries;
	__u32 nr_rules; /* output installed rules */
	__u32 flags; /* must be zero */
	__u32 reserved;
};

#define OVL_IOC_POLICY_RECOVER \
	_IOWR(OVL_IOC_MAGIC, 13, struct ovl_ioc_policy_recover)

/*
 * Cold-path snapshot of the bounded dynamic-policy control plane.  These
 * values describe already allocated state; collecting them must not add
 * counters or allocations to OverlayFS mutation paths.
 */
/*
 * The evidence ABI replaces retired watch provenance. CONFIG opts into mutation-born candidate
 * discovery. Privileged routing operations remain storage-control operations.
 * All requests require version == 2, size == sizeof(request), zero flags and
 * reserved fields unless documented. After CAPS, bind every request to the
 * returned nonzero session AND observation epoch; mismatches return ESTALE.
 * Integers/cursors are unsigned 64-bit values, including in JSON clients.
 */
#define OVL_AGENTFS_VERSION 2
#define OVL_AGENTFS_PROTECTED_MAX 256
#define OVL_AGENTFS_OPTIONAL_MAX 65536
#define OVL_AGENTFS_OPTIONAL_BYTES (32U * 1024 * 1024)
#define OVL_AGENTFS_PROTECTED_BYTES (1024U * 1024)
#define OVL_AGENTFS_PAGE_MAX 16
#define OVL_AGENTFS_EXCEPTION_PER_AGGREGATE_MAX 64
#define OVL_AGENTFS_EXCEPTION_MAX 1024
#define OVL_AGENTFS_EXCEPTION_BYTES (512U * 1024)
#define OVL_AGENTFS_CAP_FOUNDATION (1ULL << 0)
#define OVL_AGENTFS_CAP_MUTATION_BASELINE (1ULL << 1)
#define OVL_AGENTFS_CAP_REFERENCE_FREE (1ULL << 2)
#define OVL_AGENTFS_ENABLE 1U
#define OVL_AGENTFS_ADMISSION_DISABLED (1U << 0)
#define OVL_AGENTFS_SCOPE_ACTIVE (1U << 1)
#define OVL_AGENTFS_SCOPE_SEALED (1U << 2)
#define OVL_AGENTFS_RECOVERY_FENCED (1U << 3)

#define OVL_AGENTFS_FOREIGN (1U << 0)
#define OVL_AGENTFS_TAINTED (1U << 1)
#define OVL_AGENTFS_UNKNOWN (1U << 2)
#define OVL_AGENTFS_UNSUPPORTED (1U << 3)
#define OVL_AGENTFS_AMBIGUOUS (1U << 4)
#define OVL_AGENTFS_GAP (1U << 5)
#define OVL_AGENTFS_BORN (1U << 6)
#define OVL_AGENTFS_COMPLETE (1U << 7)
#define OVL_AGENTFS_PROTECTED (1U << 8)
#define OVL_AGENTFS_PRESERVE_RANGE (1U << 9)
#define OVL_AGENTFS_EXPORT_ALL 1U /* cursor/next_cursor are stable IDs */
#define OVL_AGENTFS_PRESENT 1U
#define OVL_AGENTFS_ABSENT 2U

struct ovl_agentfs_header {
	__u32 version;
	__u32 size;
	__u64 session_id;
	__u64 observation_epoch;
};

/* CAPS accepts zero session/epoch for initial discovery; it never enables evidence collection. */
struct ovl_ioc_caps {
	struct ovl_agentfs_header hdr;
	__u64 capabilities;
	__u32 path_max;
	__u32 protected_max;
	__u32 optional_max;
	__u32 writers_max;
	__u32 page_max;
	__u32 routes_max;
	__u32 record_size;
	__u32 status;
	__u64 optional_budget;
	__u64 protected_budget;
	__u64 optional_allocated;
	__u64 protected_allocated;
	__u64 mutation_seq;
	__u64 health_seq;
	__u32 nr_optional;
	__u32 nr_protected;
	__u32 enabled;
	__u32 reserved;
};

/* ENABLE only on a fresh, quiescent mount, without static classification. */
struct ovl_ioc_config {
	struct ovl_agentfs_header hdr;
	__u32 flags;
	__u32 reserved;
};

/* The privileged controller validates immutable executable provenance.
 * Registration supplies identities, never output paths; duplicates are errors.
 * policy_version must increase; changing it invalidates positive history (H).
 */
struct ovl_ioc_manifest {
	struct ovl_agentfs_header hdr;
	__u64 writer_policy_version;
	__u32 nr_writers;
	__u32 flags;
	struct ovl_agentfs_writer_identity writers[OVL_AGENTFS_SCOPE_MAX_WRITERS];
};

/* BEGIN atomically returns B/M/H before releasing the producer cgroup.
 * END seals without changing M or B. ACK explicitly expires unadmitted proof
 * and releases the sole sealed result. Scope IDs must increase within epoch.
 */
struct ovl_ioc_writer_scope {
	struct ovl_agentfs_header hdr;
	__u64 scope_id;
	__u64 cgroup_id;
	__u64 writer_policy_version;
	__u64 baseline;
	__u64 mutation_seq;
	__u64 health_seq;
	__u32 flags;
	__u32 status;
};

/* Stable path identity survives removal/recreation. Incarnation increments on
 * successful birth at that exact path; BORN is never inferred from first sight.
 * COMPLETE applies only to this birth scope, and is revoked across gaps/loss.
 * A subtree observes all descendants; exact-file type never expands on reuse.
 * No dentry, inode pointer or routing-array index is part of this identity.
 */
struct ovl_agentfs_record {
	struct ovl_agentfs_header hdr;
	__u64 root_id;
	__u64 incarnation;
	__u64 birth_scope;
	__u64 writer_policy_version;
	__u64 last_mutation_seq;
	__u64 last_producer_seq;
	__u64 last_producer_scope;
	__u64 health_seq;
	__u64 first_foreign_seq;
	struct ovl_agentfs_writer_identity first_foreign_writer;
	__u32 type; /* enum ovl_agentfs_policy_scope */
	__u32 flags;
	__u32 presence;
	__u32 routing_state;
	__u32 physical_owner; /* NONE means not established by evidence */
	__u32 first_foreign_reason;
	__u32 path_len;
	__u32 reserved;
	char path[OVL_AGENTFS_POLICY_PATH_MAX];
};

/* Nondestructive mutation-ordered paging, not a snapshot across pages. Re-read
 * from cursor zero whenever H changes, even when cursor == M. A concurrent
 * update can repeat a stable ID on a later page; merge by ID and sequence.
 * EXPORT_ALL enumerates stable IDs including zero-mutation reserved records;
 * use it after H changes and when persisting recovery state.
 * No control operation changes M. END + drain permits a stable final export.
 */
struct ovl_ioc_evidence {
	struct ovl_agentfs_header hdr;
	__u64 cursor;
	__u64 next_cursor;
	__u64 mutation_seq;
	__u64 health_seq;
	__u32 max_entries;
	__u32 returned;
	__u32 flags;
	__u32 status;
	struct ovl_agentfs_record entries[OVL_AGENTFS_PAGE_MAX];
};

#define OVL_IOC_CAPS _IOWR(OVL_IOC_MAGIC, 15, struct ovl_ioc_caps)
#define OVL_IOC_CONFIG _IOWR(OVL_IOC_MAGIC, 16, struct ovl_ioc_config)
#define OVL_IOC_MANIFEST _IOWR(OVL_IOC_MAGIC, 17, struct ovl_ioc_manifest)
#define OVL_IOC_WRITER_SCOPE_BEGIN _IOWR(OVL_IOC_MAGIC, 18, struct ovl_ioc_writer_scope)
#define OVL_IOC_WRITER_SCOPE_END _IOWR(OVL_IOC_MAGIC, 19, struct ovl_ioc_writer_scope)
#define OVL_IOC_EVIDENCE _IOWR(OVL_IOC_MAGIC, 20, struct ovl_ioc_evidence)
#define OVL_IOC_WRITER_SCOPE_ACK _IOWR(OVL_IOC_MAGIC, 21, struct ovl_ioc_writer_scope)

/* Scope telemetry is never admission proof. Counters saturate at U64_MAX;
 * flags bit 0 means at least one counter is a lower bound. Rename endpoints
 * are separate notifications. A sealed result is immutable until scope ACK. */
#define OVL_AGENTFS_BUCKET_MAX 64
#define OVL_AGENTFS_CAP_TELEMETRY (1ULL << 3)
struct ovl_agentfs_counts {
	__u64 total;
	__u64 producer;
	__u64 foreign;
	__u64 unresolved;
};
struct ovl_agentfs_bucket {
	char name[OVL_AGENTFS_POLICY_PATH_MAX];
	struct ovl_agentfs_counts counts;
};
struct ovl_ioc_telemetry {
	struct ovl_agentfs_header hdr;
	__u64 scope_id;
	struct ovl_agentfs_counts totals;
	struct ovl_agentfs_counts root_files;
	struct ovl_agentfs_counts unrepresented;
	struct ovl_agentfs_counts unresolved_paths;
	__u32 cursor;
	__u32 next_cursor;
	__u32 returned;
	__u32 nr_buckets;
	__u32 flags;
	__u32 reserved;
	struct ovl_agentfs_bucket buckets[OVL_AGENTFS_PAGE_MAX];
};
#define OVL_IOC_TELEMETRY _IOWR(OVL_IOC_MAGIC, 22, struct ovl_ioc_telemetry)

/* Interval recovery descriptors. Generation zero binds existing live evidence
 * for owner restart; a nonzero generation contains routes and health at the
 * last checkpoint boundary, without optional pathname negative history.
 * Query with data_size == 0, then supply a buffer of the returned size. Import
 * is atomic and never restores positive proof. All flags must be zero.
 * Snapshot bytes are opaque, bounded, and tied to this ABI's byte order.
 */
#define OVL_AGENTFS_CAP_RECOVERY_DESCRIPTOR (1ULL << 4)
#define OVL_AGENTFS_CAP_INTERVAL_BOUNDARY (1ULL << 5)
#define OVL_AGENTFS_CAP_EXCEPTIONS (1ULL << 6)
#define OVL_AGENTFS_CAP_MANIFEST_REGISTRY (1ULL << 7)
/* REMOVE_CHECKED, EVICT and their recovery: a controller removes routes only
 * when this bit is set. */
#define OVL_AGENTFS_CAP_EVICT (1ULL << 8)
/* An object with more than one name (a producer's hard link of a clean
 * object) can be admitted, evicted and pinned as a whole: every one of its
 * names an entry of the same operation in one commit. A controller groups
 * the names only when this bit is set. */
#define OVL_AGENTFS_CAP_ALIAS_GROUPS (1ULL << 9)
#define OVL_AGENTFS_MANIFEST_MAX 16
#define OVL_AGENTFS_RECOVERY_DESCRIPTOR_MAX_BYTES (64U * 1024)
struct ovl_ioc_recovery_descriptor {
	struct ovl_agentfs_header hdr;
	__u64 generation;
	__u64 data_ptr;
	__u64 data_size;
	__u64 mutation_seq;
	__u64 health_seq;
	__u32 flags;
	__u32 status;
};
#define OVL_IOC_RECOVERY_EXPORT _IOWR(OVL_IOC_MAGIC, 23, struct ovl_ioc_recovery_descriptor)
#define OVL_IOC_RECOVERY_IMPORT _IOWR(OVL_IOC_MAGIC, 24, struct ovl_ioc_recovery_descriptor)
/* Durable generation ACK; no data buffer. Returns immutable cut M/H. */
#define OVL_IOC_BOUNDARY_ACK _IOWR(OVL_IOC_MAGIC, 25, struct ovl_ioc_recovery_descriptor)

/* Live aggregate exceptions are preservation obligations, not generation
 * authority. Only a committed covering PIN discharges an entry. Stable IDs
 * make full export/restart merge deterministic; paths remain reference-free.
 */
#define OVL_AGENTFS_EXCEPTION_ACTIVE 1U
struct ovl_agentfs_exception {
	struct ovl_agentfs_header hdr;
	__u64 exception_id;
	__u64 aggregate_root_id;
	__u64 mutation_seq;
	__u64 writer_policy_version;
	__u64 health_seq;
	struct ovl_agentfs_writer_identity foreign_writer;
	__u32 scope;
	__u32 flags;
	__u32 reason;
	__u32 path_len;
	char path[OVL_AGENTFS_POLICY_PATH_MAX];
};

struct ovl_ioc_exceptions {
	struct ovl_agentfs_header hdr;
	__u64 cursor;
	__u64 next_cursor;
	__u64 mutation_seq;
	__u64 health_seq;
	__u32 max_entries;
	__u32 returned;
	__u32 status;
	__u32 reserved;
	struct ovl_agentfs_exception entries[OVL_AGENTFS_PAGE_MAX];
};

#define OVL_IOC_EXCEPTIONS _IOWR(OVL_IOC_MAGIC, 26, struct ovl_ioc_exceptions)

/* The current manifest registry keeps the one-shot writer-manifest ABI for
 * compatibility while adding a bounded set of immutable writer sets. A scope
 * selects exactly one entry;
 * registration never forms a union of authority across entries.
 */
struct ovl_ioc_manifest_register {
	struct ovl_agentfs_header hdr;
	__u64 manifest_id; /* input zero; kernel returns a nonzero stable ID */
	__u64 manifest_version;
	__u32 nr_writers;
	__u32 flags;
	struct ovl_agentfs_writer_identity writers[OVL_AGENTFS_SCOPE_MAX_WRITERS];
};

struct ovl_ioc_scope {
	struct ovl_agentfs_header hdr;
	__u64 scope_id;
	__u64 cgroup_id;
	__u64 manifest_id;
	__u64 manifest_version;
	__u64 baseline;
	__u64 mutation_seq;
	__u64 health_seq;
	__u32 flags;
	__u32 status;
};

#define OVL_IOC_MANIFEST_REGISTER _IOWR(OVL_IOC_MAGIC, 27, struct ovl_ioc_manifest_register)
#define OVL_IOC_SCOPE_BEGIN _IOWR(OVL_IOC_MAGIC, 28, struct ovl_ioc_scope)
#define OVL_IOC_SCOPE_END _IOWR(OVL_IOC_MAGIC, 29, struct ovl_ioc_scope)
#define OVL_IOC_SCOPE_ACK _IOWR(OVL_IOC_MAGIC, 30, struct ovl_ioc_scope)

#endif /* _UAPI_LINUX_OVERLAYFS_H */
/* END GENERATED OVERLAYFS UAPI */
#define OVL_AGENTFS_RECOVER_MANIFEST_MAX (1024U * 1024U)
enum { OWNER_NONE = 0, OWNER_UPPER = 1, OWNER_SIDECAR = 2 };
enum { RECOVER_INSTALLED = 1, RECOVER_SOURCE_PRESENT = 2,
       RECOVER_DESTINATION_PRESENT = 3, RECOVER_ABSENT = 4,
       RECOVER_CONFLICT = 5, RECOVER_REMOVED = 6, RECOVER_SPLIT_ALIAS = 7 };

struct recovery_manifest {
    __u64 session_id;
    __u64 manifest_session_id;
    __u64 prior_policy_epoch;
    __u32 nr_entries;
    struct ovl_ioc_policy_recover_entry
        entries[OVL_AGENTFS_RECOVER_MAX_ENTRIES];
};

static void usage(const char *p)
{
    fprintf(stderr, "Usage: %s add|pin|remove|remove-checked|evict|query (--file|--subtree) PATH [MOUNT]\n"
        "  status [MOUNT]; recover --manifest FILE --session SESSION [--mount MOUNT]\n"
        "  batch [--session SESSION] [--expected-epoch EPOCH] --entry OP TYPE PATH SEQ ROOT REQUEST_ID ... [--mount MOUNT]\n"
        "  caps|enable [MOUNT]\n"
        "  manifest VERSION [--writer MAJOR:MINOR:INODE]... [MOUNT]\n"
        "  manifest-register VERSION [--writer MAJOR:MINOR:INODE]... [MOUNT]\n"
        "  writer-scope-begin|writer-scope-end|writer-scope-ack ID VERSION [--cgroup ID] [MOUNT]\n"
        "  scope-begin|scope-end|scope-ack ID MANIFEST_ID VERSION [--cgroup ID] [MOUNT]\n"
        "  telemetry [--cursor BUCKET_OFFSET] [MOUNT]\n"
        "  evidence [--all] [--cursor M_OR_ID] [--page-size N] [MOUNT]\n"
        "  exceptions [--cursor ID] [--page-size N] [MOUNT]\n"
        "  boundary-ack --generation G --session S --epoch E [--mount MOUNT]\n"
        "  recovery-export|recovery-import --generation G --file PATH --session S --epoch E [--mount MOUNT]\n"
        "  All evidence commands accept --session ID --epoch ID to require an existing identity.\n", p);
}

static int valid_path(const char *path)
{
    const char *p;
    size_t len;

    if (!path || !*path || path[0] == '/')
        return 0;
    len = strlen(path);
    if (len >= OVL_AGENTFS_POLICY_PATH_MAX || path[len - 1] == '/')
        return 0;
    for (p = path; *p;) {
        const char *slash = strchr(p, '/');
        size_t n = slash ? (size_t)(slash - p) : strlen(p);

        if (!n || (n == 1 && p[0] == '.') ||
            (n == 2 && p[0] == '.' && p[1] == '.'))
            return 0;
        for (size_t j = 0; j < n; j++)
            if (p[j] == '"' || p[j] == '\\' ||
                (unsigned char)p[j] < 0x20)
                return 0;
        if (!slash)
            break;
        p = slash + 1;
    }
    return 1;
}

static const char *owner_name(__u32 owner)
{
    if (owner == OWNER_SIDECAR)
        return "sidecar";
    if (owner == OWNER_UPPER)
        return "upper";
    return "none";
}

static int parse_scope(const char *arg, __u32 *scope)
{
    if (!strcmp(arg, "--file")) {
        *scope = OVL_AGENTFS_POLICY_EXACT_FILE;
        return 0;
    }
    if (!strcmp(arg, "--subtree")) {
        *scope = OVL_AGENTFS_POLICY_SUBTREE;
        return 0;
    }
    return -1;
}

static int open_mount(const char *mount)
{
    int fd = open(mount, O_RDONLY | O_DIRECTORY | O_CLOEXEC);

    if (fd < 0)
        fprintf(stderr, "open mount %s: %s\n", mount, strerror(errno));
    return fd;
}

static int apply_one(const char *mount, __u32 op, __u32 scope,
                     const char *path)
{
    struct ovl_ioc_policy_prepare prep = {0};
    struct ovl_ioc_policy_commit commit = {0};
    int fd, ret;

    fd = open_mount(mount);
    if (fd < 0)
        return 1;
    prep.nr_entries = 1;
    prep.entries[0].op = op;
    prep.entries[0].scope = scope;
    prep.entries[0].path_len = (__u32)strlen(path) + 1;
    memcpy(prep.entries[0].path, path, prep.entries[0].path_len);
    if (getenv("AGENTFS_POLICY_EXPECTED_EPOCH"))
        prep.expected_policy_epoch = strtoull(
            getenv("AGENTFS_POLICY_EXPECTED_EPOCH"), NULL, 10);
    if (getenv("AGENTFS_POLICY_EXPECTED_SEQ"))
        prep.entries[0].expected_summary_seq = strtoull(
            getenv("AGENTFS_POLICY_EXPECTED_SEQ"), NULL, 10);
    if (getenv("AGENTFS_POLICY_EXPECTED_ROOT_ID"))
        prep.entries[0].expected_root_id = strtoull(
            getenv("AGENTFS_POLICY_EXPECTED_ROOT_ID"), NULL, 10);
    ret = ioctl(fd, OVL_IOC_POLICY_PREPARE, &prep);
    if (ret < 0) {
        fprintf(stderr, "policy prepare failed: %s\n", strerror(errno));
        close(fd);
        return 1;
    }
    commit.transaction_id = prep.transaction_id;
    ret = ioctl(fd, OVL_IOC_POLICY_COMMIT, &commit);
    if (ret < 0) {
        struct ovl_ioc_policy_abort abort = {
            .transaction_id = prep.transaction_id,
        };
        (void)ioctl(fd, OVL_IOC_POLICY_ABORT, &abort);
        fprintf(stderr, "policy commit failed: %s\n", strerror(errno));
        close(fd);
        return 1;
    }
    printf("{\"transaction_id\":%llu,\"session_id\":%llu,"
           "\"policy_epoch\":%llu,"
           "\"migrated\":%u,\"rejected\":%u,\"result\":%u,\"path\":\"%s\"}\n",
           (unsigned long long)prep.transaction_id,
           (unsigned long long)commit.session_id,
           (unsigned long long)commit.policy_epoch,
           commit.migrated, commit.rejected, commit.results[0], path);
    close(fd);
    return commit.rejected ? 1 : 0;
}

struct batch_entry {
    __u32 op;
    __u32 scope;
    __u64 expected_summary_seq;
    __u64 expected_root_id;
    __u64 request_id;
    const char *path;
};

static const char *operation_name(__u32 op)
{
    if (op == OVL_AGENTFS_POLICY_ADD_SIDECAR)
        return "add";
    if (op == OVL_AGENTFS_POLICY_REMOVE_SIDECAR)
        return "remove";
    if (op == OVL_AGENTFS_POLICY_REMOVE_CHECKED)
        return "remove-checked";
    if (op == OVL_AGENTFS_POLICY_EVICT)
        return "evict";
    return "pin";
}

static int parse_operation(const char *arg, __u32 *op)
{
    if (!strcmp(arg, "add"))
        *op = OVL_AGENTFS_POLICY_ADD_SIDECAR;
    else if (!strcmp(arg, "remove"))
        *op = OVL_AGENTFS_POLICY_REMOVE_SIDECAR;
    else if (!strcmp(arg, "pin"))
        *op = OVL_AGENTFS_POLICY_PIN_PERSISTENT;
    else if (!strcmp(arg, "remove-checked"))
        *op = OVL_AGENTFS_POLICY_REMOVE_CHECKED;
    else if (!strcmp(arg, "evict"))
        *op = OVL_AGENTFS_POLICY_EVICT;
    else
        return -1;
    return 0;
}

static int parse_u64(const char *arg, __u64 *value)
{
    char *end;

    if (!arg || !*arg || strspn(arg, "0123456789") != strlen(arg))
        return -1;
    errno = 0;
    *value = strtoull(arg, &end, 10);
    return errno || !end || *end ? -1 : 0;
}

static int parse_session(const char *arg, __u64 *value)
{
    if (parse_u64(arg, value) || !*value) {
        fprintf(stderr,
                "session must be a nonzero unsigned 64-bit integer\n");
        return -1;
    }
    return 0;
}

static int parse_request_id(const char *arg, __u64 *value)
{
    const char *digits;
    char *end;
    size_t len;

    if (!arg || !*arg)
        return -1;
    digits = arg;
    if (digits[0] == '0' && (digits[1] == 'x' || digits[1] == 'X'))
        digits += 2;
    len = strlen(digits);
    if (!len || len > 16 ||
        strspn(digits, "0123456789abcdefABCDEF") != len)
        return -1;
    errno = 0;
    *value = strtoull(digits, &end, 16);
    return errno || !end || *end || !*value ? -1 : 0;
}

struct json_cursor {
    const char *data;
    size_t len;
    size_t pos;
    unsigned int depth;
};

static void json_skip_ws(struct json_cursor *json)
{
    while (json->pos < json->len &&
           strchr(" \t\r\n", json->data[json->pos]))
        json->pos++;
}

static int json_expect(struct json_cursor *json, char expected)
{
    json_skip_ws(json);
    if (json->pos >= json->len || json->data[json->pos] != expected)
        return -1;
    json->pos++;
    return 0;
}

static int json_hex4(struct json_cursor *json, unsigned int *value)
{
    unsigned int result = 0;
    int i;

    if (json->len - json->pos < 4)
        return -1;
    for (i = 0; i < 4; i++) {
        unsigned char c = json->data[json->pos++];
        unsigned int digit;

        if (c >= '0' && c <= '9')
            digit = c - '0';
        else if (c >= 'a' && c <= 'f')
            digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F')
            digit = c - 'A' + 10;
        else
            return -1;
        result = result * 16 + digit;
    }
    *value = result;
    return 0;
}

static int json_emit_utf8(char *out, size_t cap, size_t *used,
                          unsigned int codepoint)
{
    unsigned char encoded[4];
    size_t count;

    if (!codepoint || codepoint > 0x10ffff ||
        (codepoint >= 0xd800 && codepoint <= 0xdfff))
        return -1;
    if (codepoint <= 0x7f) {
        encoded[0] = codepoint;
        count = 1;
    } else if (codepoint <= 0x7ff) {
        encoded[0] = 0xc0 | (codepoint >> 6);
        encoded[1] = 0x80 | (codepoint & 0x3f);
        count = 2;
    } else if (codepoint <= 0xffff) {
        encoded[0] = 0xe0 | (codepoint >> 12);
        encoded[1] = 0x80 | ((codepoint >> 6) & 0x3f);
        encoded[2] = 0x80 | (codepoint & 0x3f);
        count = 3;
    } else {
        encoded[0] = 0xf0 | (codepoint >> 18);
        encoded[1] = 0x80 | ((codepoint >> 12) & 0x3f);
        encoded[2] = 0x80 | ((codepoint >> 6) & 0x3f);
        encoded[3] = 0x80 | (codepoint & 0x3f);
        count = 4;
    }
    if (!out || *used + count >= cap)
        return -1;
    memcpy(out + *used, encoded, count);
    *used += count;
    return 0;
}

static int json_string(struct json_cursor *json, char *out, size_t cap)
{
    size_t used = 0;

    if (!out || !cap || json_expect(json, '"'))
        return -1;
    while (json->pos < json->len) {
        unsigned char c = json->data[json->pos++];

        if (c == '"') {
            out[used] = '\0';
            return 0;
        }
        if (c < 0x20)
            return -1;
        if (c != '\\') {
            if (used + 1 >= cap)
                return -1;
            out[used++] = c;
            continue;
        }
        if (json->pos >= json->len)
            return -1;
        c = json->data[json->pos++];
        if (c == '"' || c == '\\' || c == '/') {
            if (used + 1 >= cap)
                return -1;
            out[used++] = c;
        } else if (c == 'b' || c == 'f' || c == 'n' ||
                   c == 'r' || c == 't') {
            static const char escaped[] = "\b\f\n\r\t";
            static const char names[] = "bfnrt";
            const char *match = strchr(names, c);

            if (used + 1 >= cap)
                return -1;
            out[used++] = escaped[match - names];
        } else if (c == 'u') {
            unsigned int codepoint, low;

            if (json_hex4(json, &codepoint))
                return -1;
            if (codepoint >= 0xd800 && codepoint <= 0xdbff) {
                if (json->len - json->pos < 6 ||
                    json->data[json->pos] != '\\' ||
                    json->data[json->pos + 1] != 'u')
                    return -1;
                json->pos += 2;
                if (json_hex4(json, &low) || low < 0xdc00 || low > 0xdfff)
                    return -1;
                codepoint = 0x10000 + ((codepoint - 0xd800) << 10) +
                    (low - 0xdc00);
            }
            if (json_emit_utf8(out, cap, &used, codepoint))
                return -1;
        } else {
            return -1;
        }
    }
    return -1;
}

static int json_u64(struct json_cursor *json, __u64 *value)
{
    __u64 result = 0;
    size_t start;

    json_skip_ws(json);
    start = json->pos;
    if (start >= json->len || json->data[start] < '0' ||
        json->data[start] > '9')
        return -1;
    if (json->data[start] == '0' && start + 1 < json->len &&
        json->data[start + 1] >= '0' && json->data[start + 1] <= '9')
        return -1;
    while (json->pos < json->len && json->data[json->pos] >= '0' &&
           json->data[json->pos] <= '9') {
        unsigned int digit = json->data[json->pos++] - '0';

        if (result > (UINT64_MAX - digit) / 10)
            return -1;
        result = result * 10 + digit;
    }
    *value = result;
    return 0;
}

static int json_skip_value(struct json_cursor *json);

static int json_skip_string(struct json_cursor *json)
{
    char scratch[OVL_AGENTFS_POLICY_PATH_MAX];

    return json_string(json, scratch, sizeof(scratch));
}

static int json_skip_compound(struct json_cursor *json, char open, char close)
{
    bool first = true;

    if (json->depth++ >= 32 || json_expect(json, open))
        return -1;
    json_skip_ws(json);
    if (json->pos < json->len && json->data[json->pos] == close) {
        json->pos++;
        json->depth--;
        return 0;
    }
    while (json->pos < json->len) {
        if (!first && json_expect(json, ','))
            return -1;
        if (open == '{') {
            if (json_skip_string(json) || json_expect(json, ':'))
                return -1;
        }
        if (json_skip_value(json))
            return -1;
        json_skip_ws(json);
        if (json->pos < json->len && json->data[json->pos] == close) {
            json->pos++;
            json->depth--;
            return 0;
        }
        first = false;
    }
    return -1;
}

static int json_skip_value(struct json_cursor *json)
{
    size_t start;
    const char *literal = NULL;
    size_t literal_len = 0;

    json_skip_ws(json);
    if (json->pos >= json->len)
        return -1;
    if (json->data[json->pos] == '"')
        return json_skip_string(json);
    if (json->data[json->pos] == '{')
        return json_skip_compound(json, '{', '}');
    if (json->data[json->pos] == '[')
        return json_skip_compound(json, '[', ']');
    if (!strncmp(json->data + json->pos, "true",
                 json->len - json->pos < 4 ? json->len - json->pos : 4)) {
        literal = "true";
        literal_len = 4;
    } else if (!strncmp(json->data + json->pos, "false",
                        json->len - json->pos < 5 ? json->len - json->pos : 5)) {
        literal = "false";
        literal_len = 5;
    } else if (!strncmp(json->data + json->pos, "null",
                        json->len - json->pos < 4 ? json->len - json->pos : 4)) {
        literal = "null";
        literal_len = 4;
    }
    if (literal) {
        if (json->len - json->pos < literal_len ||
            memcmp(json->data + json->pos, literal, literal_len))
            return -1;
        json->pos += literal_len;
        return 0;
    }

    start = json->pos;
    if (json->data[json->pos] == '-')
        json->pos++;
    if (json->pos >= json->len || json->data[json->pos] < '0' ||
        json->data[json->pos] > '9')
        return -1;
    if (json->data[json->pos] == '0') {
        json->pos++;
    } else {
        while (json->pos < json->len && json->data[json->pos] >= '0' &&
               json->data[json->pos] <= '9')
            json->pos++;
    }
    if (json->pos < json->len && json->data[json->pos] == '.') {
        json->pos++;
        if (json->pos >= json->len || json->data[json->pos] < '0' ||
            json->data[json->pos] > '9')
            return -1;
        while (json->pos < json->len && json->data[json->pos] >= '0' &&
               json->data[json->pos] <= '9')
            json->pos++;
    }
    if (json->pos < json->len &&
        (json->data[json->pos] == 'e' || json->data[json->pos] == 'E')) {
        json->pos++;
        if (json->pos < json->len &&
            (json->data[json->pos] == '+' || json->data[json->pos] == '-'))
            json->pos++;
        if (json->pos >= json->len || json->data[json->pos] < '0' ||
            json->data[json->pos] > '9')
            return -1;
        while (json->pos < json->len && json->data[json->pos] >= '0' &&
               json->data[json->pos] <= '9')
            json->pos++;
    }
    return json->pos > start ? 0 : -1;
}

static int json_object_next(struct json_cursor *json, bool *first,
                            char *key, size_t key_cap)
{
    json_skip_ws(json);
    if (json->pos < json->len && json->data[json->pos] == '}') {
        json->pos++;
        return 0;
    }
    if (!*first && json_expect(json, ','))
        return -1;
    if (json_string(json, key, key_cap) || json_expect(json, ':'))
        return -1;
    *first = false;
    return 1;
}

static int recover_entry_compare(const void *left, const void *right)
{
    const struct ovl_ioc_policy_recover_entry *a = left;
    const struct ovl_ioc_policy_recover_entry *b = right;
    int result = strcmp(a->path, b->path);

    return result ? result : (int)a->scope - (int)b->scope;
}

static struct ovl_ioc_policy_recover_entry *recovery_find(
    struct recovery_manifest *manifest, const char *path)
{
    __u32 i;

    for (i = 0; i < manifest->nr_entries; i++)
        if (!strcmp(manifest->entries[i].path, path))
            return &manifest->entries[i];
    return NULL;
}

static struct ovl_ioc_policy_recover_entry *recovery_add(
    struct recovery_manifest *manifest, const char *path, __u32 scope)
{
    struct ovl_ioc_policy_recover_entry *entry;

    if (manifest->nr_entries == OVL_AGENTFS_RECOVER_MAX_ENTRIES)
        return NULL;
    entry = &manifest->entries[manifest->nr_entries++];
    memset(entry, 0, sizeof(*entry));
    entry->scope = scope;
    memcpy(entry->path, path, strlen(path) + 1);
    entry->path_len = (__u32)strlen(path) + 1;
    return entry;
}

static int parse_named_scope(const char *name, __u32 *scope)
{
    if (!strcmp(name, "file"))
        *scope = OVL_AGENTFS_POLICY_EXACT_FILE;
    else if (!strcmp(name, "subtree"))
        *scope = OVL_AGENTFS_POLICY_SUBTREE;
    else
        return -1;
    return 0;
}

static int parse_named_owner(const char *name, __u32 *owner)
{
    if (!strcmp(name, "upper"))
        *owner = OWNER_UPPER;
    else if (!strcmp(name, "sidecar"))
        *owner = OWNER_SIDECAR;
    else
        return -1;
    return 0;
}

static int parse_committed_route(struct json_cursor *json,
                                 struct recovery_manifest *manifest)
{
    char key[64], operation[16] = {}, owner_name_buf[16] = {};
    char scope_name[16] = {}, path[OVL_AGENTFS_POLICY_PATH_MAX] = {};
    char request_name[32] = {};
    bool first = true;
    unsigned int seen = 0;
    __u32 operation_id, owner, scope;
    __u64 request_id;
    struct ovl_ioc_policy_recover_entry *entry;
    int more;

    if (json_expect(json, '{'))
        return -1;
    while ((more = json_object_next(json, &first, key, sizeof(key))) > 0) {
        if (!strcmp(key, "operation")) {
            if ((seen & 1) || json_string(json, operation, sizeof(operation)))
                return -1;
            seen |= 1;
        } else if (!strcmp(key, "owner")) {
            if ((seen & 2) || json_string(json, owner_name_buf,
                                           sizeof(owner_name_buf)))
                return -1;
            seen |= 2;
        } else if (!strcmp(key, "path")) {
            if ((seen & 4) || json_string(json, path, sizeof(path)))
                return -1;
            seen |= 4;
        } else if (!strcmp(key, "request_id")) {
            if ((seen & 8) || json_string(json, request_name,
                                           sizeof(request_name)))
                return -1;
            seen |= 8;
        } else if (!strcmp(key, "scope")) {
            if ((seen & 16) || json_string(json, scope_name,
                                            sizeof(scope_name)))
                return -1;
            seen |= 16;
        } else if (json_skip_value(json)) {
            return -1;
        }
    }
    if (more < 0 || seen != 31 || parse_operation(operation, &operation_id) ||
        parse_named_owner(owner_name_buf, &owner) ||
        parse_named_scope(scope_name, &scope) ||
        parse_request_id(request_name, &request_id) || !valid_path(path) ||
        recovery_find(manifest, path))
        return -1;
    if ((operation_id == OVL_AGENTFS_POLICY_ADD_SIDECAR &&
         owner != OWNER_SIDECAR) ||
        (operation_id != OVL_AGENTFS_POLICY_ADD_SIDECAR &&
         owner != OWNER_UPPER))
        return -1;
    entry = recovery_add(manifest, path, scope);
    if (!entry)
        return -1;
    entry->owner = owner;
    if (operation_id == OVL_AGENTFS_POLICY_ADD_SIDECAR) {
        entry->state = 1;
    } else if (operation_id == OVL_AGENTFS_POLICY_PIN_PERSISTENT) {
        entry->state = 2;
        entry->pinned = 1;
    }
    return 0;
}

static int parse_unresolved_intent(struct json_cursor *json,
                                   struct recovery_manifest *manifest)
{
    char key[64], operation[16] = {}, scope_name[16] = {};
    char path[OVL_AGENTFS_POLICY_PATH_MAX] = {}, request_name[32] = {};
    char source_owner_name[16] = {};
    bool first = true, source_seen = false;
    unsigned int seen = 0;
    __u32 operation_id, scope, from_owner, to_owner;
    __u64 request_id;
    struct ovl_ioc_policy_recover_entry *entry;
    int more;

    if (json_expect(json, '{'))
        return -1;
    while ((more = json_object_next(json, &first, key, sizeof(key))) > 0) {
        if (!strcmp(key, "operation")) {
            if ((seen & 1) || json_string(json, operation, sizeof(operation)))
                return -1;
            seen |= 1;
        } else if (!strcmp(key, "scope")) {
            if ((seen & 2) || json_string(json, scope_name,
                                           sizeof(scope_name)))
                return -1;
            seen |= 2;
        } else if (!strcmp(key, "path")) {
            if ((seen & 4) || json_string(json, path, sizeof(path)))
                return -1;
            seen |= 4;
        } else if (!strcmp(key, "request_id")) {
            if ((seen & 8) || json_string(json, request_name,
                                           sizeof(request_name)))
                return -1;
            seen |= 8;
        } else if (!strcmp(key, "from_owner")) {
            if (source_seen || json_string(json, source_owner_name, sizeof(source_owner_name)))
                return -1;
            source_seen = true;
        } else if (json_skip_value(json)) {
            return -1;
        }
    }
    if (more < 0 || seen != 15 || parse_operation(operation, &operation_id) ||
        operation_id == OVL_AGENTFS_POLICY_REMOVE_SIDECAR ||
        parse_named_scope(scope_name, &scope) ||
        parse_request_id(request_name, &request_id) || !valid_path(path))
        return -1;
    if (operation_id == OVL_AGENTFS_POLICY_ADD_SIDECAR) {
        from_owner = OWNER_UPPER;
        to_owner = OWNER_SIDECAR;
    } else if (operation_id == OVL_AGENTFS_POLICY_REMOVE_CHECKED ||
               operation_id == OVL_AGENTFS_POLICY_EVICT) {
        /* A pending removal of an admitted route. */
        from_owner = OWNER_SIDECAR;
        to_owner = OWNER_NONE;
    } else {
        from_owner = OWNER_SIDECAR;
        to_owner = OWNER_UPPER;
    }
    if (source_seen &&
        (operation_id != OVL_AGENTFS_POLICY_PIN_PERSISTENT ||
         parse_named_owner(source_owner_name, &from_owner)))
        return -1;
    entry = recovery_find(manifest, path);
    if (!entry) {
        entry = recovery_add(manifest, path, scope);
        if (!entry)
            return -1;
        entry->owner = from_owner;
        entry->state = from_owner == OWNER_SIDECAR ? 1 : 0;
    }
    if (entry->scope != scope || entry->owner != from_owner ||
        entry->unresolved)
        return -1;
    entry->unresolved = 1;
    entry->from_owner = from_owner;
    entry->to_owner = to_owner;
    entry->request_id = request_id;
    return 0;
}

static int parse_recovery_array(struct json_cursor *json,
                                struct recovery_manifest *manifest,
                                bool unresolved)
{
    bool first = true;

    if (json_expect(json, '['))
        return -1;
    json_skip_ws(json);
    if (json->pos < json->len && json->data[json->pos] == ']') {
        json->pos++;
        return 0;
    }
    while (json->pos < json->len) {
        if (!first && json_expect(json, ','))
            return -1;
        if ((unresolved ? parse_unresolved_intent(json, manifest) :
                          parse_committed_route(json, manifest)))
            return -1;
        json_skip_ws(json);
        if (json->pos < json->len && json->data[json->pos] == ']') {
            json->pos++;
            return 0;
        }
        first = false;
    }
    return -1;
}

static int parse_recovery_manifest(const char *data, size_t len,
                                   __u64 current_session,
                                   struct recovery_manifest *manifest)
{
    struct json_cursor json = { .data = data, .len = len };
    char key[64];
    bool first = true;
    unsigned int seen = 0;
    int more;

    memset(manifest, 0, sizeof(*manifest));
    manifest->session_id = current_session;
    if (json_expect(&json, '{'))
        return -1;
    while ((more = json_object_next(&json, &first, key, sizeof(key))) > 0) {
        if (!strcmp(key, "session_id")) {
            if ((seen & 1) || json_u64(&json,
                                       &manifest->manifest_session_id))
                return -1;
            seen |= 1;
        } else if (!strcmp(key, "epoch")) {
            if ((seen & 2) || json_u64(&json,
                                       &manifest->prior_policy_epoch))
                return -1;
            seen |= 2;
        } else if (!strcmp(key, "committed_routes")) {
            if ((seen & 4) || parse_recovery_array(&json, manifest, false))
                return -1;
            seen |= 4;
        } else if (!strcmp(key, "unresolved_intents")) {
            if ((seen & 8) || parse_recovery_array(&json, manifest, true))
                return -1;
            seen |= 8;
        } else if (json_skip_value(&json)) {
            return -1;
        }
    }
    json_skip_ws(&json);
    if (more < 0 || seen != 15 || !manifest->session_id ||
        json.pos != json.len)
        return -1;
    qsort(manifest->entries, manifest->nr_entries,
          sizeof(manifest->entries[0]), recover_entry_compare);
    return 0;
}

static char *read_manifest(const char *path, size_t *length)
{
    FILE *stream;
    char *data;
    long size;

    stream = fopen(path, "rb");
    if (!stream)
        return NULL;
    if (fseek(stream, 0, SEEK_END) || (size = ftell(stream)) <= 0 ||
        size > OVL_AGENTFS_RECOVER_MANIFEST_MAX ||
        fseek(stream, 0, SEEK_SET)) {
        fclose(stream);
        errno = EINVAL;
        return NULL;
    }
    data = malloc((size_t)size + 1);
    if (!data) {
        fclose(stream);
        return NULL;
    }
    if (fread(data, 1, (size_t)size, stream) != (size_t)size ||
        ferror(stream)) {
        free(data);
        fclose(stream);
        errno = EIO;
        return NULL;
    }
    fclose(stream);
    data[size] = '\0';
    *length = (size_t)size;
    return data;
}

static void print_recovery_manifest(const struct recovery_manifest *manifest)
{
    __u32 i;

    printf("{\"session_id\":%llu,\"manifest_session_id\":%llu,"
           "\"prior_policy_epoch\":%llu,\"nr_entries\":%u,\"entries\":[",
           (unsigned long long)manifest->session_id,
           (unsigned long long)manifest->manifest_session_id,
           (unsigned long long)manifest->prior_policy_epoch,
           manifest->nr_entries);
    for (i = 0; i < manifest->nr_entries; i++) {
        const struct ovl_ioc_policy_recover_entry *entry =
            &manifest->entries[i];

        printf("%s{\"scope\":\"%s\",\"owner\":\"%s\","
               "\"state\":\"%s\",\"pinned\":%s,\"path\":\"%s\"",
               i ? "," : "",
               entry->scope == OVL_AGENTFS_POLICY_SUBTREE ?
                   "subtree" : "file",
               owner_name(entry->owner),
               entry->state == 2 ? "pinned" :
                   (entry->state == 1 ? "admitted" : "none"),
               entry->pinned ? "true" : "false", entry->path);
        if (entry->unresolved)
            printf(",\"unresolved\":{\"request_id\":\"%016llx\","
                   "\"from_owner\":\"%s\",\"to_owner\":\"%s\"}",
                   (unsigned long long)entry->request_id,
                   owner_name(entry->from_owner),
                   owner_name(entry->to_owner));
        putchar('}');
    }
    puts("]}");
}

static const char *recover_result_name(__u32 result)
{
    switch (result) {
    case RECOVER_INSTALLED:
        return "installed";
    case RECOVER_SOURCE_PRESENT:
        return "source_present";
    case RECOVER_DESTINATION_PRESENT:
        return "destination_present";
    case RECOVER_ABSENT:
        return "absent";
    case RECOVER_CONFLICT:
        return "conflict";
    case RECOVER_REMOVED:
        return "removed";
    case RECOVER_SPLIT_ALIAS:
        return "split_alias";
    default:
        return "none";
    }
}

/* Policy recovery keeps overlay operations out of its backing work and,
 * like a checkpoint, only tries to: it returns EBUSY while one is in flight.
 * Retry that for a bounded time (5 s); a lasting EBUSY, such as an open
 * writer scope, still fails. Both outcomes report the retries and the
 * monotonic time from the first attempt to the last one. */
#define RECOVER_BUSY_RETRIES 500

static unsigned long long elapsed_ns(const struct timespec *from,
                                     const struct timespec *to)
{
    return (unsigned long long)(to->tv_sec - from->tv_sec) * 1000000000ULL +
           (unsigned long long)to->tv_nsec - (unsigned long long)from->tv_nsec;
}

static int recover_one(const char *mount, struct recovery_manifest *manifest)
{
    const struct timespec busy_interval = { .tv_nsec = 10 * 1000 * 1000 };
    struct ovl_ioc_policy_recover_result *results = NULL;
    struct ovl_ioc_policy_recover recover = {
        .session_id = manifest->session_id,
        .prior_policy_epoch = manifest->prior_policy_epoch,
        .entries_ptr = (__u64)(uintptr_t)manifest->entries,
        .nr_entries = manifest->nr_entries,
    };
    struct timespec first, last;
    int fd, ret, attempt;
    __u32 i;

    if (manifest->nr_entries) {
        results = calloc(manifest->nr_entries, sizeof(*results));
        if (!results) {
            fprintf(stderr, "allocate recovery results: %s\n",
                    strerror(errno));
            return 1;
        }
        recover.results_ptr = (__u64)(uintptr_t)results;
    }
    fd = open_mount(mount);
    if (fd < 0) {
        free(results);
        return 1;
    }
    clock_gettime(CLOCK_MONOTONIC, &first);
    last = first;
    for (attempt = 0;; attempt++) {
        if (attempt)
            clock_gettime(CLOCK_MONOTONIC, &last);
        ret = ioctl(fd, OVL_IOC_POLICY_RECOVER, &recover);
        if (ret == 0 || errno != EBUSY || attempt == RECOVER_BUSY_RETRIES)
            break;
        nanosleep(&busy_interval, NULL);
    }
    if (ret < 0) {
        int error = errno;

        fprintf(stderr, "policy recovery failed: %s "
                "(busy_retries=%d busy_wait_ns=%llu)\n", strerror(error),
                attempt, elapsed_ns(&first, &last));
        /* A refused recovery names the entries that refused it. */
        for (i = 0; error == EUCLEAN && results && i < manifest->nr_entries; i++)
            if (results[i].result == RECOVER_CONFLICT ||
                results[i].result == RECOVER_SPLIT_ALIAS)
                fprintf(stderr, "policy recovery %s: %s\n",
                        manifest->entries[i].path,
                        recover_result_name(results[i].result));
        close(fd);
        free(results);
        return 1;
    }
    printf("{\"session_id\":%llu,\"policy_epoch\":%llu,"
           "\"nr_rules\":%u,\"busy_retries\":%d,\"busy_wait_ns\":%llu,"
           "\"results\":[",
           (unsigned long long)recover.session_id,
           (unsigned long long)recover.policy_epoch, recover.nr_rules,
           attempt, elapsed_ns(&first, &last));
    for (i = 0; i < manifest->nr_entries; i++) {
        printf("%s{\"path\":\"%s\",\"result\":\"%s\","
               "\"physical_owner\":\"%s\"}",
               i ? "," : "", manifest->entries[i].path,
               recover_result_name(results[i].result),
               owner_name(results[i].physical_owner));
    }
    puts("]}");
    close(fd);
    free(results);
    return 0;
}

static int apply_batch(const char *mount, __u64 expected_session,
                       __u64 expected_epoch,
                       struct batch_entry *entries, int nr_entries)
{
    struct ovl_ioc_policy_prepare prep = {0};
    struct ovl_ioc_policy_commit commit = {0};
    int fd, ret, i;

    if (nr_entries <= 0 || nr_entries > OVL_AGENTFS_POLICY_MAX_ENTRIES)
        return 2;
    fd = open_mount(mount);
    if (fd < 0)
        return 1;
    prep.nr_entries = (__u32)nr_entries;
    prep.expected_session_id = expected_session;
    prep.expected_policy_epoch = expected_epoch;
    for (i = 0; i < nr_entries; i++) {
        struct ovl_ioc_policy_entry *entry = &prep.entries[i];
        size_t len = strlen(entries[i].path) + 1;

        entry->op = entries[i].op;
        entry->scope = entries[i].scope;
        entry->path_len = (__u32)len;
        entry->expected_summary_seq = entries[i].expected_summary_seq;
        entry->expected_root_id = entries[i].expected_root_id;
        entry->request_id = entries[i].request_id;
        memcpy(entry->path, entries[i].path, len);
    }
    ret = ioctl(fd, OVL_IOC_POLICY_PREPARE, &prep);
    if (ret < 0) {
        fprintf(stderr, "policy batch prepare failed: %s\n", strerror(errno));
        close(fd);
        return 1;
    }
    commit.transaction_id = prep.transaction_id;
    ret = ioctl(fd, OVL_IOC_POLICY_COMMIT, &commit);
    if (ret < 0) {
        struct ovl_ioc_policy_abort abort = {
            .transaction_id = prep.transaction_id,
        };
        (void)ioctl(fd, OVL_IOC_POLICY_ABORT, &abort);
        fprintf(stderr, "policy batch commit failed: %s\n", strerror(errno));
        close(fd);
        return 1;
    }
    printf("{\"transaction_id\":%llu,\"session_id\":%llu,"
           "\"policy_epoch\":%llu,"
           "\"migrated\":%u,\"rejected\":%u,\"results\":[",
           (unsigned long long)prep.transaction_id,
           (unsigned long long)commit.session_id,
           (unsigned long long)commit.policy_epoch,
           commit.migrated, commit.rejected);
    for (i = 0; i < nr_entries; i++)
        printf("%s{\"operation\":\"%s\",\"path\":\"%s\","
               "\"request_id\":\"%016llx\",\"result\":%u}",
               i ? "," : "", operation_name(entries[i].op), entries[i].path,
               (unsigned long long)entries[i].request_id, commit.results[i]);
    puts("]}");
    close(fd);
    return 0;
}

static int status_one(const char *mount)
{
    struct ovl_ioc_policy_status status = {0};
    int fd, ret;

    fd = open_mount(mount);
    if (fd < 0)
        return 1;
    ret = ioctl(fd, OVL_IOC_POLICY_STATUS, &status);
    if (ret < 0) {
        fprintf(stderr, "policy status failed: %s\n", strerror(errno));
        close(fd);
        return 1;
    }
    printf("{\"session_id\":%llu,\"policy_epoch\":%llu,"
           "\"nr_rules\":%u,\"recovery_required\":%u}\n",
           (unsigned long long)status.session_id,
           (unsigned long long)status.policy_epoch,
           status.nr_rules, status.recovery_required);
    close(fd);
    return 0;
}

static int query_one(const char *mount, __u32 scope, const char *path,
                     __u64 session_id)
{
    struct ovl_ioc_policy_query query = {0};
    int fd, ret;

    fd = open_mount(mount);
    if (fd < 0)
        return 1;
    query.scope = scope;
    query.session_id = session_id;
    query.path_len = (__u32)strlen(path) + 1;
    memcpy(query.path, path, query.path_len);
    ret = ioctl(fd, OVL_IOC_POLICY_QUERY, &query);
    if (ret < 0) {
        fprintf(stderr, "policy query failed: %s\n", strerror(errno));
        close(fd);
        return 1;
    }
    printf("{\"state\":%u,\"desired_owner\":\"%s\","
           "\"physical_owner\":\"%s\",\"epoch\":%llu,\"pinned\":%u,"
           "\"group\":%u,\"root_id\":%llu,\"tainted\":%u,"
           "\"session_id\":%llu}\n",
           query.state, owner_name(query.desired_owner),
           owner_name(query.physical_owner),
           (unsigned long long)query.policy_epoch, query.pinned,
           query.group, (unsigned long long)query.root_id, query.tainted,
           (unsigned long long)query.session_id);
    close(fd);
    return 0;
}

static int parse_writer(const char *arg,
                        struct ovl_agentfs_writer_identity *writer)
{
    unsigned long long values[3];
    const unsigned long long limits[3] = { UINT32_MAX, UINT32_MAX, UINT64_MAX };
    const char *cursor = arg;
    char *end;
    int i;

    if (!arg || !*arg)
        return -1;
    for (i = 0; i < 3; i++) {
        if (!*cursor || *cursor < '0' || *cursor > '9')
            return -1;
        errno = 0;
        values[i] = strtoull(cursor, &end, 10);
        if (errno || end == cursor || values[i] > limits[i])
            return -1;
        if (i < 2) {
            if (*end != ':')
                return -1;
            cursor = end + 1;
        } else if (*end) {
            return -1;
        }
    }
    if (!values[2])
        return -1;
    writer->dev_major = (__u32)values[0];
    writer->dev_minor = (__u32)values[1];
    writer->inode = (__u64)values[2];
    return 0;
}

static void v2_string(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    putchar('"');
    for (; *p; p++) {
        if (*p == '"' || *p == '\\') printf("\\%c", *p);
        else if (*p < 32) printf("\\u%04x", *p);
        else if (*p < 128) putchar(*p);
        else {
            unsigned n = *p >= 0xc2 && *p <= 0xdf ? 2 :
                         *p >= 0xe0 && *p <= 0xef ? 3 :
                         *p >= 0xf0 && *p <= 0xf4 ? 4 : 0;
            unsigned k;
            for (k = 1; k < n && p[k] && (p[k] & 0xc0) == 0x80; k++);
            if (n && k == n &&
                !(p[0] == 0xe0 && p[1] < 0xa0) &&
                !(p[0] == 0xed && p[1] >= 0xa0) &&
                !(p[0] == 0xf0 && p[1] < 0x90) &&
                !(p[0] == 0xf4 && p[1] >= 0x90)) {
                fwrite(p, 1, n, stdout);
                p += n - 1;
            } else {
                /* Display replacement only; path_hex is the exact byte key. */
                fputs("\\ufffd", stdout);
            }
        }
    }
    putchar('"');
}

static void evidence_counts(const struct ovl_agentfs_counts *c)
{
    printf("{\"total\":%llu,\"producer\":%llu,\"foreign\":%llu,\"unresolved\":%llu}",
           c->total, c->producer, c->foreign, c->unresolved);
}

/* Read a single bounded regular file; reject observed concurrent replacement
 * of its contents rather than importing a silently truncated snapshot. */
static void *read_recovery_descriptor(const char *path, __u64 *size)
{
    struct stat before, after;
    char *data = NULL, extra;
    size_t offset = 0;
    ssize_t count;
    int saved, fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);

    if (fd < 0)
        return NULL;
    if (fstat(fd, &before))
        goto fail;
    if (!S_ISREG(before.st_mode) || before.st_size <= 0 ||
        before.st_size > OVL_AGENTFS_RECOVERY_DESCRIPTOR_MAX_BYTES) {
        errno = EINVAL;
        goto fail;
    }
    data = malloc(before.st_size);
    if (!data)
        goto fail;
    while (offset < (size_t)before.st_size) {
        count = read(fd, data + offset, before.st_size - offset);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            if (!count)
                errno = EIO;
            goto fail;
        }
        offset += count;
    }
    do {
        count = read(fd, &extra, 1);
    } while (count < 0 && errno == EINTR);
    if (count < 0 || fstat(fd, &after))
        goto fail;
    if (count || before.st_size != after.st_size ||
        before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
        before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
        before.st_ctim.tv_sec != after.st_ctim.tv_sec ||
        before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) {
        errno = EAGAIN;
        goto fail;
    }
    if (close(fd)) {
        free(data);
        return NULL;
    }
    *size = offset;
    return data;
fail:
    saved = errno;
    close(fd);
    free(data);
    errno = saved;
    return NULL;
}

/* Publish only after the entire snapshot is on disk. rename replaces a final
 * symlink itself; it never opens or writes the symlink's target. */
static int write_recovery_descriptor(const char *path, const void *data, size_t size)
{
    char *directory = strdup(path), *temporary = NULL, *slash;
    size_t offset = 0;
    int fd = -1, dirfd = -1, ret = -1, saved;
    bool created = false;

    if (!directory)
        return -1;
    slash = strrchr(directory, '/');
    if (!slash)
        strcpy(directory, ".");
    else if (slash == directory)
        slash[1] = '\0';
    else
        *slash = '\0';
    dirfd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0)
        goto out;
    if (asprintf(&temporary, "%s/.agentfs-recovery.XXXXXX", directory) < 0) {
        temporary = NULL;
        goto out;
    }
    fd = mkostemp(temporary, O_CLOEXEC);
    if (fd < 0)
        goto out;
    created = true;
    while (offset < size) {
        ssize_t count = write(fd, (const char *)data + offset, size - offset);

        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            if (!count)
                errno = EIO;
            goto out;
        }
        offset += count;
    }
    if (fsync(fd))
        goto out;
    if (close(fd)) {
        fd = -1;
        goto out;
    }
    fd = -1;
    if (rename(temporary, path))
        goto out;
    created = false;
    if (fsync(dirfd))
        goto out;
    ret = 0;
out:
    saved = errno;
    if (fd >= 0)
        close(fd);
    if (created)
        unlink(temporary);
    if (dirfd >= 0)
        close(dirfd);
    free(temporary);
    free(directory);
    errno = saved;
    return ret;
}

static int recovery_command(const char *op, int argc, char **argv)
{
    struct ovl_ioc_caps caps = {
        .hdr = { .version = 2, .size = sizeof(caps) },
    };
    struct ovl_ioc_recovery_descriptor descriptor = {0};
    const char *path = NULL, *mount = "/mnt/overlay";
    bool generation_seen = false, session_seen = false, epoch_seen = false;
    bool mount_seen = false, importing = !strcmp(op, "recovery-import");
    bool ack = !strcmp(op, "boundary-ack");
    void *data = NULL;
    __u64 capacity;
    int fd = -1, ret = 1;

    for (int i = 0; i < argc; i += 2) {
        const char *option = argv[i];

        if (i + 1 == argc || !*argv[i + 1])
            return 2;
        if (!strcmp(option, "--generation")) {
            if (generation_seen || parse_u64(argv[i + 1], &descriptor.generation))
                return 2;
            generation_seen = true;
        } else if (!strcmp(option, "--session")) {
            if (session_seen || parse_session(argv[i + 1], &caps.hdr.session_id))
                return 2;
            session_seen = true;
        } else if (!strcmp(option, "--epoch")) {
            if (epoch_seen || parse_u64(argv[i + 1], &caps.hdr.observation_epoch) ||
                !caps.hdr.observation_epoch)
                return 2;
            epoch_seen = true;
        } else if (!strcmp(option, "--file")) {
            if (path)
                return 2;
            path = argv[i + 1];
        } else if (!strcmp(option, "--mount")) {
            if (mount_seen)
                return 2;
            mount = argv[i + 1];
            mount_seen = true;
        } else {
            return 2;
        }
    }
    if (!generation_seen || (!ack && !path) ||
        (ack && (path || !descriptor.generation)) ||
        !session_seen || !epoch_seen)
        return 2;
    if (importing) {
        data = read_recovery_descriptor(path, &descriptor.data_size);
        if (!data) {
            fprintf(stderr, "read recovery descriptor %s: %s\n", path,
                    strerror(errno));
            goto out;
        }
    }
    fd = open_mount(mount);
    if (fd < 0)
        goto out;
    if (ioctl(fd, OVL_IOC_CAPS, &caps)) {
        fprintf(stderr, "evidence capabilities: %s\n", strerror(errno));
        goto out;
    }
    if (!(caps.capabilities & OVL_AGENTFS_CAP_RECOVERY_DESCRIPTOR)) {
        errno = EOPNOTSUPP;
        goto ioctl_error;
    }
    descriptor.hdr = caps.hdr;
    descriptor.hdr.size = sizeof(descriptor);
    if (ack) {
        if (!(caps.capabilities & OVL_AGENTFS_CAP_INTERVAL_BOUNDARY)) {
            errno = EOPNOTSUPP;
            goto ioctl_error;
        }
        if (ioctl(fd, OVL_IOC_BOUNDARY_ACK, &descriptor))
            goto ioctl_error;
        goto result;
    }
    if (!importing) {
        if (ioctl(fd, OVL_IOC_RECOVERY_EXPORT, &descriptor))
            goto ioctl_error;
        if (!descriptor.data_size ||
            descriptor.data_size > OVL_AGENTFS_RECOVERY_DESCRIPTOR_MAX_BYTES) {
            errno = EOVERFLOW;
            goto ioctl_error;
        }
        data = malloc(descriptor.data_size);
        if (!data)
            goto ioctl_error;
    }
    capacity = descriptor.data_size;
    descriptor.data_ptr = (uintptr_t)data;
    if (ioctl(fd, importing ? OVL_IOC_RECOVERY_IMPORT : OVL_IOC_RECOVERY_EXPORT,
              &descriptor))
        goto ioctl_error;
    if (!descriptor.data_size || descriptor.data_size > capacity) {
        errno = EOVERFLOW;
        goto ioctl_error;
    }
    if (!importing &&
        write_recovery_descriptor(path, data, descriptor.data_size)) {
        fprintf(stderr, "write recovery descriptor %s: %s\n", path,
                strerror(errno));
        goto out;
    }
result:
    printf("{\"generation\":%llu,\"data_size\":%llu,\"session_id\":%llu,"
           "\"observation_epoch\":%llu,\"status\":%u,\"mutation_seq\":%llu,"
           "\"health_seq\":%llu}\n", descriptor.generation,
           descriptor.data_size, descriptor.hdr.session_id,
           descriptor.hdr.observation_epoch, descriptor.status,
           descriptor.mutation_seq, descriptor.health_seq);
    ret = 0;
    goto out;
ioctl_error:
    fprintf(stderr, "%s: %s\n", op, strerror(errno));
out:
    if (fd >= 0)
        close(fd);
    free(data);
    return ret;
}

/* Bounds one paged export: the optional and protected records plus one. */
#define EVIDENCE_PAGES_MAX ((OVL_AGENTFS_OPTIONAL_MAX + OVL_AGENTFS_PROTECTED_MAX) / OVL_AGENTFS_PAGE_MAX + 1)

static int evidence_command(const char *op, int argc, char **argv)
{
    struct ovl_ioc_caps caps = {
        .hdr = { .version = 2, .size = sizeof(caps) },
    };
    struct ovl_ioc_manifest manifest = {0};
    struct ovl_ioc_writer_scope scope = {0};
    struct ovl_ioc_manifest_register registration = {0};
    struct ovl_ioc_scope manifest_scope = {0};
    struct ovl_ioc_evidence evidence = {0};
    struct ovl_ioc_exceptions exceptions = {0};
    struct ovl_ioc_telemetry telemetry = {0};
    struct ovl_ioc_config config = { .flags = OVL_AGENTFS_ENABLE };
    struct ovl_agentfs_header *hdr;
    const char *mount = "/mnt/overlay";
    __u64 session = 0, epoch = 0, value, pages = 1;
    unsigned long cmd;
    size_t size;
    void *request;
    int i = 0, fd, ret;
    bool writer_scoped = !strncmp(op, "writer-scope-", 13);
    bool manifest_scoped = !strncmp(op, "scope-", 6);

    if (!strcmp(op, "manifest-register")) {
        if (!argc || parse_u64(argv[i++], &registration.manifest_version) ||
            !registration.manifest_version) return 2;
    } else if (!strcmp(op, "manifest")) {
        if (!argc || parse_u64(argv[i++], &manifest.writer_policy_version) ||
            !manifest.writer_policy_version) return 2;
    } else if (manifest_scoped) {
        if (argc < 3 || parse_u64(argv[i++], &manifest_scope.scope_id) ||
            parse_u64(argv[i++], &manifest_scope.manifest_id) ||
            parse_u64(argv[i++], &manifest_scope.manifest_version) ||
            !manifest_scope.scope_id || !manifest_scope.manifest_id || !manifest_scope.manifest_version) return 2;
    } else if (writer_scoped) {
        if (argc < 2 || parse_u64(argv[i++], &scope.scope_id) ||
            parse_u64(argv[i++], &scope.writer_policy_version) ||
            !scope.scope_id || !scope.writer_policy_version) return 2;
    }
    while (i < argc) {
        const char *option = argv[i++];
        if (!strcmp(option, "--all") && !strcmp(op, "evidence")) {
            evidence.flags = OVL_AGENTFS_EXPORT_ALL;
        } else if (!strcmp(option, "--pages") &&
                   (!strcmp(op, "evidence") || !strcmp(op, "exceptions"))) {
            /* One JSON line per page, continuing after every full page. */
            if (i == argc || parse_u64(argv[i++], &pages) || !pages ||
                pages > EVIDENCE_PAGES_MAX) return 2;
        } else if (!strcmp(option, "--writer")) {
            struct ovl_agentfs_writer_identity *writers;
            __u32 *nr_writers;
            if (!strcmp(op, "manifest")) {
                writers = manifest.writers;
                nr_writers = &manifest.nr_writers;
            } else if (!strcmp(op, "manifest-register")) {
                writers = registration.writers;
                nr_writers = &registration.nr_writers;
            } else return 2;
            if (i == argc || *nr_writers == OVL_AGENTFS_SCOPE_MAX_WRITERS ||
                parse_writer(argv[i++], &writers[*nr_writers])) return 2;
            for (unsigned j = 0; j < *nr_writers; j++)
                if (!memcmp(&writers[j], &writers[*nr_writers], sizeof(writers[0]))) return 2;
            (*nr_writers)++;
        } else if (!strcmp(option, "--session") || !strcmp(option, "--epoch") ||
                   !strcmp(option, "--cursor") || !strcmp(option, "--page-size") ||
                   !strcmp(option, "--cgroup")) {
            if (i == argc || parse_u64(argv[i++], &value)) return 2;
            if (!strcmp(option, "--session")) session = value;
            else if (!strcmp(option, "--epoch")) epoch = value;
            else if (!strcmp(option, "--cursor")) {
                evidence.cursor = value;
                exceptions.cursor = value;
                if (!strcmp(op, "telemetry") && value > UINT32_MAX) return 2;
                telemetry.cursor = value;
            }
            else if (!strcmp(option, "--cgroup")) {
                scope.cgroup_id = value;
                manifest_scope.cgroup_id = value;
            }
            else {
                if (value > OVL_AGENTFS_PAGE_MAX) return 2;
                evidence.max_entries = value;
                exceptions.max_entries = value;
            }
        } else if (!strcmp(option, "--mount")) {
            if (i == argc) return 2;
            mount = argv[i++];
        } else if (option[0] != '-') mount = option;
        else return 2;
    }
    fd = open_mount(mount);
    if (fd < 0) return 1;
    caps.hdr.session_id = session;
    caps.hdr.observation_epoch = epoch;
    if (ioctl(fd, OVL_IOC_CAPS, &caps)) {
        fprintf(stderr, "evidence capabilities: %s\n", strerror(errno));
        close(fd); return 1;
    }
    if (!strcmp(op, "caps")) {
        printf("{\"version\":2,\"session_id\":%llu,\"observation_epoch\":%llu,"
               "\"capabilities\":%llu,\"mutation_seq\":%llu,\"health_seq\":%llu,"
               "\"status\":%u,\"enabled\":%u,\"protected_max\":%u,\"optional_max\":%u,"
               "\"writers_max\":%u,\"page_max\":%u,\"routes_max\":%u,\"path_max\":%u,"
               "\"record_size\":%u,\"nr_optional\":%u,\"nr_protected\":%u,"
               "\"optional_budget\":%llu,\"protected_budget\":%llu,"
               "\"optional_allocated\":%llu,\"protected_allocated\":%llu}\n",
               caps.hdr.session_id, caps.hdr.observation_epoch, caps.capabilities,
               caps.mutation_seq, caps.health_seq, caps.status, caps.enabled,
               caps.protected_max, caps.optional_max, caps.writers_max, caps.page_max,
               caps.routes_max, caps.path_max, caps.record_size, caps.nr_optional,
               caps.nr_protected, caps.optional_budget, caps.protected_budget,
               caps.optional_allocated, caps.protected_allocated);
        close(fd); return 0;
    }
    if (!strcmp(op, "enable")) {
        request = &config; size = sizeof(config); cmd = OVL_IOC_CONFIG;
    } else if (!strcmp(op, "manifest")) {
        request = &manifest; size = sizeof(manifest); cmd = OVL_IOC_MANIFEST;
    } else if (!strcmp(op, "manifest-register")) {
        request = &registration; size = sizeof(registration); cmd = OVL_IOC_MANIFEST_REGISTER;
    } else if (!strcmp(op, "telemetry")) {
        request = &telemetry; size = sizeof(telemetry); cmd = OVL_IOC_TELEMETRY;
    } else if (!strcmp(op, "evidence")) {
        request = &evidence; size = sizeof(evidence); cmd = OVL_IOC_EVIDENCE;
    } else if (!strcmp(op, "exceptions")) {
        if (!(caps.capabilities & OVL_AGENTFS_CAP_EXCEPTIONS)) {
            fprintf(stderr, "exceptions: unsupported by kernel\n");
            close(fd); return 1;
        }
        request = &exceptions; size = sizeof(exceptions); cmd = OVL_IOC_EXCEPTIONS;
    } else if (manifest_scoped) {
        request = &manifest_scope; size = sizeof(manifest_scope);
        cmd = !strcmp(op, "scope-begin") ? OVL_IOC_SCOPE_BEGIN :
              !strcmp(op, "scope-end") ? OVL_IOC_SCOPE_END : OVL_IOC_SCOPE_ACK;
    } else {
        request = &scope; size = sizeof(scope);
        cmd = !strcmp(op, "writer-scope-begin") ? OVL_IOC_WRITER_SCOPE_BEGIN :
              !strcmp(op, "writer-scope-end") ? OVL_IOC_WRITER_SCOPE_END : OVL_IOC_WRITER_SCOPE_ACK;
    }
next_page:
    hdr = request;
    *hdr = caps.hdr;
    hdr->size = size;
    ret = ioctl(fd, cmd, request);
    if (ret) fprintf(stderr, "%s: %s\n", op, strerror(errno));
    else if (!strcmp(op, "manifest-register")) {
        printf("{\"session_id\":%llu,\"observation_epoch\":%llu,"
               "\"manifest_id\":%llu,\"manifest_version\":%llu,\"nr_writers\":%u}\n",
               hdr->session_id, hdr->observation_epoch, registration.manifest_id,
               registration.manifest_version, registration.nr_writers);
    } else if (manifest_scoped) {
        printf("{\"session_id\":%llu,\"observation_epoch\":%llu,\"scope_id\":%llu,"
               "\"manifest_id\":%llu,\"manifest_version\":%llu,\"cgroup_id\":%llu,"
               "\"baseline\":%llu,\"mutation_seq\":%llu,\"health_seq\":%llu,\"status\":%u}\n",
               hdr->session_id, hdr->observation_epoch, manifest_scope.scope_id,
               manifest_scope.manifest_id, manifest_scope.manifest_version, manifest_scope.cgroup_id,
               manifest_scope.baseline, manifest_scope.mutation_seq, manifest_scope.health_seq, manifest_scope.status);
    } else if (writer_scoped) {
        printf("{\"session_id\":%llu,\"observation_epoch\":%llu,\"scope_id\":%llu,"
               "\"writer_policy_version\":%llu,\"cgroup_id\":%llu,\"baseline\":%llu,"
               "\"mutation_seq\":%llu,\"health_seq\":%llu,\"status\":%u}\n",
               hdr->session_id, hdr->observation_epoch, scope.scope_id,
               scope.writer_policy_version, scope.cgroup_id, scope.baseline,
               scope.mutation_seq, scope.health_seq, scope.status);
    } else if (!strcmp(op, "telemetry")) {
        printf("{\"session_id\":%llu,\"observation_epoch\":%llu,\"scope_id\":%llu,"
               "\"cursor\":%u,\"next_cursor\":%u,\"nr_buckets\":%u,\"flags\":%u,\"totals\":",
               hdr->session_id, hdr->observation_epoch, telemetry.scope_id,
               telemetry.cursor, telemetry.next_cursor, telemetry.nr_buckets, telemetry.flags);
        evidence_counts(&telemetry.totals); fputs(",\"root_files\":", stdout);
        evidence_counts(&telemetry.root_files); fputs(",\"unrepresented\":", stdout);
        evidence_counts(&telemetry.unrepresented); fputs(",\"unresolved_paths\":", stdout);
        evidence_counts(&telemetry.unresolved_paths); fputs(",\"buckets\":[", stdout);
        for (unsigned j = 0; j < telemetry.returned; j++) {
            if (j) putchar(',');
            fputs("{\"name\":", stdout); v2_string(telemetry.buckets[j].name);
            fputs(",\"counts\":", stdout); evidence_counts(&telemetry.buckets[j].counts);
            putchar('}');
        }
        puts("]}");
    } else if (!strcmp(op, "evidence")) {
        printf("{\"session_id\":%llu,\"observation_epoch\":%llu,\"cursor\":%llu,"
               "\"next_cursor\":%llu,\"mutation_seq\":%llu,\"health_seq\":%llu,"
               "\"status\":%u,\"entries\":[", hdr->session_id, hdr->observation_epoch,
               evidence.cursor, evidence.next_cursor, evidence.mutation_seq,
               evidence.health_seq, evidence.status);
        for (unsigned j = 0; j < evidence.returned; j++) {
            struct ovl_agentfs_record *r = &evidence.entries[j];
            printf("%s{\"root_id\":%llu,\"incarnation\":%llu,\"birth_scope\":%llu,"
                   "\"writer_policy_version\":%llu,\"last_mutation_seq\":%llu,"
                   "\"last_producer_seq\":%llu,\"last_producer_scope\":%llu,"
                   "\"health_seq\":%llu,\"type\":%u,\"flags\":%u,\"presence\":%u,"
                   "\"routing_state\":%u,\"physical_owner\":%u,\"first_foreign_seq\":%llu,"
                   "\"first_foreign_reason\":%u,\"first_foreign_writer\":{\"dev_major\":%u,"
                   "\"dev_minor\":%u,\"inode\":%llu},\"path\":",
                   j ? "," : "", r->root_id, r->incarnation, r->birth_scope,
                   r->writer_policy_version, r->last_mutation_seq, r->last_producer_seq,
                   r->last_producer_scope, r->health_seq, r->type, r->flags, r->presence,
                   r->routing_state, r->physical_owner, r->first_foreign_seq,
                   r->first_foreign_reason, r->first_foreign_writer.dev_major,
                   r->first_foreign_writer.dev_minor, r->first_foreign_writer.inode);
            v2_string(r->path);
            fputs(",\"path_hex\":\"", stdout);
            for (unsigned k = 0; k + 1 < r->path_len; k++)
                printf("%02x", (unsigned char)r->path[k]);
            fputs("\"}", stdout);
        }
        puts("]}");
        if (--pages && evidence.returned ==
            (evidence.max_entries ? evidence.max_entries : caps.page_max)) {
            evidence.cursor = evidence.next_cursor;
            goto next_page;
        }
    } else if (!strcmp(op, "exceptions")) {
        printf("{\"session_id\":%llu,\"observation_epoch\":%llu,\"cursor\":%llu,"
               "\"next_cursor\":%llu,\"mutation_seq\":%llu,\"health_seq\":%llu,"
               "\"status\":%u,\"entries\":[", hdr->session_id,
               hdr->observation_epoch, exceptions.cursor, exceptions.next_cursor,
               exceptions.mutation_seq, exceptions.health_seq, exceptions.status);
        for (unsigned j = 0; j < exceptions.returned; j++) {
            struct ovl_agentfs_exception *e = &exceptions.entries[j];

            printf("%s{\"exception_id\":%llu,\"aggregate_root_id\":%llu,"
                   "\"mutation_seq\":%llu,\"writer_policy_version\":%llu,"
                   "\"health_seq\":%llu,\"scope\":%u,\"flags\":%u,\"reason\":%u,"
                   "\"foreign_writer\":{\"dev_major\":%u,\"dev_minor\":%u,"
                   "\"inode\":%llu},\"path\":", j ? "," : "", e->exception_id,
                   e->aggregate_root_id, e->mutation_seq, e->writer_policy_version,
                   e->health_seq, e->scope, e->flags, e->reason,
                   e->foreign_writer.dev_major, e->foreign_writer.dev_minor,
                   e->foreign_writer.inode);
            v2_string(e->path);
            fputs(",\"path_hex\":\"", stdout);
            for (unsigned k = 0; k + 1 < e->path_len; k++)
                printf("%02x", (unsigned char)e->path[k]);
            fputs("\"}", stdout);
        }
        puts("]}");
        if (--pages && exceptions.returned ==
            (exceptions.max_entries ? exceptions.max_entries : caps.page_max)) {
            exceptions.cursor = exceptions.next_cursor;
            goto next_page;
        }
    } else printf("{\"session_id\":%llu,\"observation_epoch\":%llu,\"ok\":true}\n",
                  hdr->session_id, hdr->observation_epoch);
    close(fd);
    return ret != 0;
}


int main(int argc, char **argv)
{
    int dry_run = 0, i = 1;
    const char *operation, *path, *mount = "/mnt/overlay";
    __u64 query_session = 0;
    __u32 scope, op;
    int query_session_seen = 0, mount_seen = 0;

    if (i < argc && !strcmp(argv[i], "--dry-run")) {
        dry_run = 1;
        i++;
    }
    if (argc - i < 1) {
        usage(argv[0]);
        return 2;
    }
    operation = argv[i++];
    if (!strcmp(operation, "recovery-export") || !strcmp(operation, "recovery-import") ||
        !strcmp(operation, "boundary-ack")) {
        if (dry_run) return 2;
        return recovery_command(operation, argc - i, argv + i);
    }
    if (!strcmp(operation, "recover")) {
        struct recovery_manifest manifest;
        const char *manifest_path = NULL;
        __u64 session_id = 0;
        char *manifest_data;
        size_t manifest_len;
        int manifest_seen = 0, session_seen = 0, recover_mount_seen = 0;

        while (i < argc) {
            if (!strcmp(argv[i], "--manifest")) {
                if (manifest_seen || ++i >= argc || !*argv[i])
                    return 2;
                manifest_path = argv[i++];
                manifest_seen = 1;
                continue;
            }
            if (!strcmp(argv[i], "--session")) {
                if (session_seen || ++i >= argc ||
                    parse_session(argv[i++], &session_id))
                    return 2;
                session_seen = 1;
                continue;
            }
            if (!strcmp(argv[i], "--mount")) {
                if (recover_mount_seen || ++i >= argc || !*argv[i])
                    return 2;
                mount = argv[i++];
                recover_mount_seen = 1;
                continue;
            }
            if (!strcmp(argv[i], "--dry-run")) {
                if (dry_run)
                    return 2;
                dry_run = 1;
                i++;
                continue;
            }
            return 2;
        }
        if (!manifest_seen || !session_seen)
            return 2;
        manifest_data = read_manifest(manifest_path, &manifest_len);
        if (!manifest_data) {
            fprintf(stderr, "read recovery manifest %s: %s\n",
                    manifest_path, strerror(errno));
            return 1;
        }
        if (parse_recovery_manifest(manifest_data, manifest_len, session_id,
                                    &manifest)) {
            fprintf(stderr, "invalid recovery manifest\n");
            free(manifest_data);
            return 2;
        }
        free(manifest_data);
        if (dry_run) {
            print_recovery_manifest(&manifest);
            return 0;
        }
        return recover_one(mount, &manifest);
    }
    if (!strcmp(operation, "status")) {
        if (argc - i == 1)
            mount = argv[i++];
        if (i != argc)
            return 2;
        if (dry_run) {
            puts("{\"session_id\":0,\"policy_epoch\":0,"
                 "\"nr_rules\":0,\"recovery_required\":0}");
            return 0;
        }
        return status_one(mount);
    }
    if (!strcmp(operation, "caps") || !strcmp(operation, "enable") ||
        !strcmp(operation, "manifest") || !strcmp(operation, "evidence") ||
        !strcmp(operation, "manifest-register") ||
        !strcmp(operation, "exceptions") ||
        !strcmp(operation, "telemetry") ||
        !strcmp(operation, "writer-scope-begin") || !strcmp(operation, "writer-scope-end") ||
        !strcmp(operation, "writer-scope-ack") ||
        !strcmp(operation, "scope-begin") || !strcmp(operation, "scope-end") ||
        !strcmp(operation, "scope-ack")) {
        if (dry_run) return 2;
        return evidence_command(operation, argc - i, argv + i);
    }
    if (!strcmp(operation, "batch")) {
        struct batch_entry entries[OVL_AGENTFS_POLICY_MAX_ENTRIES] = {};
        __u64 expected_session = 0, expected_epoch = 0, value;
        int nr_entries = 0, session_seen = 0;

        while (i < argc) {
            if (!strcmp(argv[i], "--session")) {
                if (session_seen || ++i >= argc ||
                    parse_session(argv[i++], &expected_session))
                    return 2;
                session_seen = 1;
                continue;
            }
            if (!strcmp(argv[i], "--expected-epoch")) {
                if (++i >= argc || parse_u64(argv[i++], &expected_epoch))
                    return 2;
                continue;
            }
            if (!strcmp(argv[i], "--mount")) {
                if (++i >= argc || !*argv[i])
                    return 2;
                mount = argv[i++];
                continue;
            }
            if (strcmp(argv[i++], "--entry") ||
                nr_entries == OVL_AGENTFS_POLICY_MAX_ENTRIES ||
                i + 5 >= argc)
                return 2;
            if (parse_operation(argv[i++], &entries[nr_entries].op) ||
                parse_scope(argv[i++], &entries[nr_entries].scope) ||
                !valid_path(argv[i]) ||
                strlen(argv[i]) >= OVL_AGENTFS_POLICY_PATH_MAX ||
                parse_u64(argv[i + 1], &value) ||
                parse_u64(argv[i + 2], &entries[nr_entries].expected_root_id) ||
                parse_request_id(argv[i + 3], &entries[nr_entries].request_id))
                return 2;
            entries[nr_entries].path = argv[i++];
            entries[nr_entries].expected_summary_seq = value;
            i += 3;
            nr_entries++;
        }
        if (!nr_entries)
            return 2;
        if (dry_run) {
            int j;

            printf("{\"expected_session_id\":%llu,"
                   "\"expected_policy_epoch\":%llu,\"entries\":[",
                   (unsigned long long)expected_session,
                   (unsigned long long)expected_epoch);
            for (j = 0; j < nr_entries; j++)
                printf("%s{\"operation\":\"%s\",\"scope\":\"%s\","
                       "\"path\":\"%s\",\"expected_summary_seq\":%llu,"
                       "\"expected_root_id\":%llu,\"request_id\":\"%016llx\"}",
                       j ? "," : "", operation_name(entries[j].op),
                       entries[j].scope == OVL_AGENTFS_POLICY_SUBTREE ?
                           "subtree" : "file",
                       entries[j].path,
                       (unsigned long long)entries[j].expected_summary_seq,
                       (unsigned long long)entries[j].expected_root_id,
                       (unsigned long long)entries[j].request_id);
            puts("]}");
            return 0;
        }
        return apply_batch(mount, expected_session, expected_epoch,
                           entries, nr_entries);
    }
    if (strcmp(operation, "add") && strcmp(operation, "remove") &&
        strcmp(operation, "pin") && strcmp(operation, "query") &&
        strcmp(operation, "remove-checked") && strcmp(operation, "evict")) {
        usage(argv[0]);
        return 2;
    }
    if (argc - i < 1) {
        usage(argv[0]);
        return 2;
    }
    if (!parse_scope(argv[i], &scope))
        i++;
    else if (!strcmp(operation, "pin") || !strcmp(operation, "query"))
        scope = OVL_AGENTFS_POLICY_EXACT_FILE;
    else {
        usage(argv[0]);
        return 2;
    }
    if (i >= argc) {
        usage(argv[0]);
        return 2;
    }
    path = argv[i++];
    while (i < argc) {
        if (!strcmp(operation, "query") && !strcmp(argv[i], "--session")) {
            if (query_session_seen || ++i >= argc ||
                parse_session(argv[i++], &query_session))
                return 2;
            query_session_seen = 1;
            continue;
        }
        if (!mount_seen && *argv[i]) {
            mount = argv[i++];
            mount_seen = 1;
            continue;
        }
        return 2;
    }
    if (i != argc || !valid_path(path)) {
        fprintf(stderr, "path must be a non-empty relative path without '.', '..', or trailing slash\n");
        return 2;
    }
    if (!strcmp(operation, "add"))
        op = OVL_AGENTFS_POLICY_ADD_SIDECAR;
    else if (!strcmp(operation, "pin"))
        op = OVL_AGENTFS_POLICY_PIN_PERSISTENT;
    else if (parse_operation(operation, &op))
        op = OVL_AGENTFS_POLICY_REMOVE_SIDECAR;
    if (dry_run) {
        if (!strcmp(operation, "query"))
            printf("{\"state\":0,\"desired_owner\":\"upper\","
                   "\"physical_owner\":\"none\",\"epoch\":0,"
                   "\"pinned\":0,\"root_id\":0,\"tainted\":0,"
                   "\"session_id\":%llu}\n",
                   (unsigned long long)query_session);
        else
            printf("{\"operation\":\"%s\",\"kind\":\"%s\",\"path\":\"%s\",\"desired_owner\":\"%s\"}\n",
                   operation, scope == OVL_AGENTFS_POLICY_SUBTREE ? "subtree" : "file",
                   path, op == OVL_AGENTFS_POLICY_ADD_SIDECAR ? "sidecar" : "upper");
        return 0;
    }
    if (!strcmp(operation, "query"))
        return query_one(mount, scope, path, query_session);
    return apply_one(mount, op, scope, path);
}
