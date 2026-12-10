// SPDX-License-Identifier: GPL-2.0-only
/* Userspace fixtures for the actual C walk callers, included from walks.h. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint16_t u16;
typedef uint32_t u32;
#define AGENTFS_DYNAMIC_MAX_COMPONENTS 64
#define OVL_AGENTFS_POLICY_EXACT_FILE 1
#define OVL_AGENTFS_POLICY_SUBTREE 2
#define OVL_AGENTFS_POLICY_ADMITTED 1
#define AGENTFS_CLASS_PERSISTENT 1
#define AGENTFS_CLASS_REPRODUCIBLE 2
#define AGENTFS_OWNER_UPPER 0
#define AGENTFS_OWNER_SIDECAR 1
#define U16_MAX UINT16_MAX
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define unlikely(x) (x)
#define min_t(t, x, y) ((t)(x) < (t)(y) ? (t)(x) : (t)(y))
#define OVL_FS(sb) ((sb)->ofs)
#define OVL_I(inode) (inode)
struct qstr { const char *name; unsigned int len; };
struct inode { bool agentfs_policy_valid; };
struct super_block { struct dentry *s_root; struct ovl_fs *ofs; };
struct dentry {
    struct super_block *d_sb;
    struct dentry *d_parent;
    struct inode *inode;
    struct qstr d_name;
    int d_lock, d_lockref;
};
struct name_snapshot { struct qstr name; };
struct agentfs_dynamic_rule {
    const char *path;
    u32 path_len;
    unsigned int scope, owner;
    bool pinned;
    unsigned int state;
    u16 group;
};
struct ovl_fs {
    struct {
        int lock;
        unsigned int nr_rules;
        struct agentfs_dynamic_rule rules[2];
    } dynamic_policy;
};
struct agentfs_policy_result {
    unsigned int cls, owner, skeleton_owner, best_score, best_index;
};
static int rename_lock, rcu_depth, refs, snapshots, cache_writes;
static unsigned int attempts, invalidate;
static bool stale_first;
static struct ovl_fs fs;
static struct inode ino, outside_ino;
static struct super_block sb;
static struct dentry root, routed, file, outside;

static void rcu_read_lock(void) { assert(!rcu_depth); rcu_depth++; }
static void rcu_read_unlock(void) { assert(rcu_depth == 1); rcu_depth--; }
static void down_read(int *lock) { assert(!rcu_depth); }
static void up_read(int *lock) { assert(!rcu_depth); }
static void spin_lock(int *lock) {}
static void spin_unlock(int *lock) {}
static struct inode *d_inode(struct dentry *d) { return d->inode; }
static bool d_is_dir(struct dentry *d) { return d != &file; }
static bool lockref_get_not_dead(int *ref) { (*ref)++; refs++; return true; }
static void dput(struct dentry *d) {
    if (d) { assert(d->d_lockref > 0); d->d_lockref--; refs--; }
}
static struct dentry *dget_parent(struct dentry *d) {
    lockref_get_not_dead(&d->d_parent->d_lockref);
    return d->d_parent;
}
static void take_dentry_name_snapshot(struct name_snapshot *n, struct dentry *d) {
    n->name = d->d_name; snapshots++;
}
static void release_dentry_name_snapshot(struct name_snapshot *n) { snapshots--; }
/* An attempt sees a consistent name locally but is rejected by the final
 * sequence check. This also invalidates checks within ancestor walkers. */
static unsigned int read_seqbegin(int *lock) {
    ++attempts;
    if (stale_first)
        routed.d_name = (struct qstr){attempts == 1 ? "route" : "other", 5};
    return attempts;
}
static bool read_seqretry(int *lock, unsigned int seq) {
    return seq <= invalidate;
}
static void agentfs_policy_root(struct ovl_fs *ofs, struct agentfs_policy_result *res) {
    *res = (struct agentfs_policy_result){.cls = AGENTFS_CLASS_PERSISTENT};
}
static void agentfs_apply_policy(struct inode *inode, const struct agentfs_policy_result *res) {
    assert(!rcu_depth && !refs && !snapshots);
    cache_writes++;
}
static void agentfs_policy_from_inode(struct inode *inode, struct agentfs_policy_result *res) {
    assert(!"fixture must not take the cached path");
}
static void agentfs_classify_path(struct ovl_fs *ofs, struct dentry *parent,
                                const struct qstr *name, struct agentfs_policy_result *res) {
    agentfs_policy_root(ofs, res);
    res->cls = AGENTFS_CLASS_REPRODUCIBLE;
    res->owner = res->skeleton_owner = AGENTFS_OWNER_SIDECAR;
}
static void agentfs_classify_child(struct ovl_fs *ofs, struct dentry *parent,
                                 const struct qstr *name, struct agentfs_policy_result *res) {
    agentfs_classify_path(ofs, parent, name, res);
}
/* agentfs_dynamic_contains_rules() frees a dead route's directories only on a
 * sidecar mount, and these fixtures have none: its retry decision is what is
 * tested here. */
static bool ovl_has_sidecar(struct ovl_fs *ofs) { return false; }
static unsigned int ovl_dentry_owner(struct ovl_fs *ofs, struct dentry *d) {
    assert(!"fixture has no sidecar");
    return AGENTFS_OWNER_UPPER;
}
static int agentfs_release_dead_skeleton(struct ovl_fs *ofs, struct dentry *d) {
    assert(!"fixture has no sidecar");
    return 0;
}
#include "walks.h"

static void setup(unsigned int failures) {
    assert(!rcu_depth && !refs && !snapshots);
    memset(&fs, 0, sizeof(fs));
    ino = (struct inode){};
    sb = (struct super_block){&root, &fs};
    root = (struct dentry){.d_sb = &sb, .d_parent = &root, .inode = &ino};
    routed = (struct dentry){.d_sb = &sb, .d_parent = &root,
                             .inode = &ino, .d_name = {"route", 5}};
    file = (struct dentry){.d_sb = &sb, .d_parent = &routed,
                          .inode = &ino, .d_name = {"file", 4}};
    outside = (struct dentry){.d_sb = &sb, .d_parent = &root,
                             .inode = &outside_ino, .d_name = {"outside", 7}};
    fs.dynamic_policy.rules[0] = (struct agentfs_dynamic_rule){
        .path = "route", .path_len = 5, .scope = OVL_AGENTFS_POLICY_SUBTREE,
        .owner = AGENTFS_OWNER_SIDECAR};
    attempts = cache_writes = 0;
    invalidate = failures;
    stale_first = false;
}

int main(void) {
    struct agentfs_policy_result res;
    setbuf(stdout, NULL);
    /* Shared callers: stable first try; recovery after 1, 2, 3 invalidations; exhaustion.
     * The final case must never reach a fifth attempt. */
    for (unsigned int failures = 0; failures <= 4; failures++) {
        unsigned int expected_attempts = failures < 4 ? failures + 1 : 4;
        bool exhausted = failures == 4;
        setup(failures);
        fs.dynamic_policy.nr_rules = 1;
        assert(agentfs_dynamic_link_same_root(&file, &routed) == !exhausted);
        assert(attempts == expected_attempts);

        /* Different independently routed ranges must never become linkable,
         * whether a stable decision is reached or the retry budget expires. */
        setup(failures);
        fs.dynamic_policy.nr_rules = 1;
        assert(!agentfs_dynamic_link_same_root(&file, &outside));
        assert(attempts == expected_attempts);

        setup(failures);
        fs.dynamic_policy.nr_rules = 1;
        assert(agentfs_dynamic_contains_rules(&outside) == exhausted);
        assert(attempts == expected_attempts);

        setup(failures);
        fs.dynamic_policy.nr_rules = 1;
        agentfs_policy_root(&fs, &res);
        agentfs_dynamic_apply(&fs, &routed, &file.d_name, &res);
        assert(res.owner == (exhausted ? AGENTFS_OWNER_UPPER : AGENTFS_OWNER_SIDECAR));
        assert(attempts == expected_attempts);

        setup(failures);
        assert(agentfs_policy_for_dentry(&fs, &file, &res) == !exhausted);
        assert(res.owner == (exhausted ? AGENTFS_OWNER_UPPER : AGENTFS_OWNER_SIDECAR));
        assert(cache_writes == !exhausted && attempts == expected_attempts);

        setup(failures);
        agentfs_classify_dentry(&fs, &file, &res);
        assert(res.owner == (exhausted ? AGENTFS_OWNER_UPPER : AGENTFS_OWNER_SIDECAR));
        assert(cache_writes == !exhausted && attempts == expected_attempts);

        printf("PASS: all callers, %u invalidations (%s)\n", failures,
               exhausted ? "fail closed at four attempts" : "valid classification preserved");
    }
    setup(1);
    stale_first = true;
    fs.dynamic_policy.nr_rules = 1;
    agentfs_policy_root(&fs, &res);
    agentfs_dynamic_apply(&fs, &routed, &file.d_name, &res);
    assert(res.owner == AGENTFS_OWNER_UPPER); /* discard stale winning rule */
    assert(attempts == 2);

    /* An invalid first attempt finds a nested route, but the stable retry
     * sees the renamed sibling and must discard the stale containment hit. */
    setup(1);
    stale_first = true;
    fs.dynamic_policy.nr_rules = 1;
    fs.dynamic_policy.rules[0].path = "route/nested";
    fs.dynamic_policy.rules[0].path_len = sizeof("route/nested");
    assert(!agentfs_dynamic_contains_rules(&routed));
    assert(attempts == 2);

    assert(!rcu_depth && !refs && !snapshots);
    puts("PASS: failed attempts leave no stale matches, winners or references");
    return 0;
}
