// SPDX-License-Identifier: GPL-2.0
/*
 * Hide /data/adb and its children from ordinary apps.
 *
 * Rules (uid < 10000 always keeps full access, so root, shell, system_server,
 * zygote and vendor services are never affected):
 *   - /data/adb:      apps may only traverse (MAY_EXEC) and resolve "ksu";
 *   - /data/adb/ksu:  apps may only traverse and resolve "bin", which keeps
 *                     .../ksu/bin/su executable without exposing logs/rules;
 *   - modules*:       apps get -ENOENT for everything.
 *
 * Allowlisted apps need the execute-only path for su; every other app is
 * rejected at /data/adb, which also defeats positive dentries cached by root.
 * The manager appid is allowed when known, and hiding stays fully transparent
 * until it is known so the manager cannot lock itself out of root.
 *
 * New files and directories are covered automatically: resolving them always
 * goes through the patched parent lookup/permission callbacks.
 */

#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/version.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
#include <linux/mnt_idmapping.h>
#endif

#include "feature/hide_adb.h"
#include "klog.h"
#include "manager/manager_identity.h"
#include "policy/allowlist.h"

enum hide_adb_kind {
    HIDE_ADB_ROOT,
    HIDE_ADB_KSU,
    HIDE_ADB_MODULES,
    HIDE_ADB_KIND_COUNT,
};

struct hide_adb_spec {
    const char *path;
    enum hide_adb_kind kind;
};

static const struct hide_adb_spec hide_adb_specs[] = {
    { "/data/adb", HIDE_ADB_ROOT },
    { "/data/adb/ksu", HIDE_ADB_KSU },
    { "/data/adb/modules", HIDE_ADB_MODULES },
    { "/data/adb/modules_update", HIDE_ADB_MODULES },
    { "/data/adb/metamodule", HIDE_ADB_MODULES },
};

#define KSU_HIDE_ADB_TARGETS ARRAY_SIZE(hide_adb_specs)

struct hide_adb_target {
    struct path path;
    struct inode *inode;
    enum hide_adb_kind kind;
    const struct inode_operations *orig_iop;
    struct inode_operations *iop;
    struct dentry *(*orig_lookup)(struct inode *, struct dentry *, unsigned int);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
    int (*orig_permission)(struct mnt_idmap *, struct inode *, int);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
    int (*orig_permission)(struct user_namespace *, struct inode *, int);
#else
    int (*orig_permission)(struct inode *, int);
#endif
};

static struct hide_adb_target hide_adb_targets[KSU_HIDE_ADB_TARGETS];
static DEFINE_MUTEX(hide_adb_lock);

static bool hide_adb_is_privileged(void)
{
    uid_t uid = current_uid().val;

    if (uid < 10000)
        return true;

    return ksu_is_manager_appid_valid() && is_uid_manager(uid);
}

static bool hide_adb_is_exec_only(void)
{
    return ksu_is_allow_uid(current_uid().val);
}

static struct hide_adb_target *hide_adb_target_for(struct inode *inode)
{
    int i;

    for (i = 0; i < KSU_HIDE_ADB_TARGETS; i++) {
        if (hide_adb_targets[i].inode == inode)
            return &hide_adb_targets[i];
    }

    return NULL;
}

static bool hide_adb_name_is(const struct qstr *name, const char *value)
{
    size_t len = strlen(value);

    return name->len == len && !memcmp(name->name, value, len);
}

static struct dentry *hide_adb_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
    struct hide_adb_target *t = hide_adb_target_for(dir);

    if (!t)
        return ERR_PTR(-ENOENT);

    /* Never hide before the manager identity is known. */
    if (!ksu_is_manager_appid_valid() || hide_adb_is_privileged())
        return t->orig_lookup(dir, dentry, flags);

    if (t->kind != HIDE_ADB_MODULES && hide_adb_is_exec_only()) {
        if (t->kind == HIDE_ADB_ROOT && hide_adb_name_is(&dentry->d_name, "ksu"))
            return t->orig_lookup(dir, dentry, flags);
        if (t->kind == HIDE_ADB_KSU && hide_adb_name_is(&dentry->d_name, "bin"))
            return t->orig_lookup(dir, dentry, flags);
    }

    return ERR_PTR(-ENOENT);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int hide_adb_call_permission(struct hide_adb_target *t, struct mnt_idmap *mnt_userns, struct inode *inode,
                                    int mask)
{
    return t->orig_permission ? t->orig_permission(mnt_userns, inode, mask) :
                                generic_permission(mnt_userns, inode, mask);
}

static int hide_adb_permission(struct mnt_idmap *mnt_userns, struct inode *inode, int mask)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int hide_adb_call_permission(struct hide_adb_target *t, struct user_namespace *mnt_userns, struct inode *inode,
                                    int mask)
{
    return t->orig_permission ? t->orig_permission(mnt_userns, inode, mask) :
                                generic_permission(mnt_userns, inode, mask);
}

static int hide_adb_permission(struct user_namespace *mnt_userns, struct inode *inode, int mask)
#else
static int hide_adb_call_permission(struct hide_adb_target *t, struct inode *inode, int mask)
{
    return t->orig_permission ? t->orig_permission(inode, mask) : generic_permission(inode, mask);
}

static int hide_adb_permission(struct inode *inode, int mask)
#endif
{
    struct hide_adb_target *t = hide_adb_target_for(inode);

    if (!t)
        return 0;

    /* Never hide before the manager identity is known. */
    if (!ksu_is_manager_appid_valid() || hide_adb_is_privileged())
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
        return hide_adb_call_permission(t, mnt_userns, inode, mask);
#else
        return hide_adb_call_permission(t, inode, mask);
#endif

    /* Allowlisted apps only need execute permission to reach su. */
    if (t->kind != HIDE_ADB_MODULES && hide_adb_is_exec_only() && (mask & ~MAY_EXEC) == 0)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
        return hide_adb_call_permission(t, mnt_userns, inode, mask);
#else
        return hide_adb_call_permission(t, inode, mask);
#endif

    return -ENOENT;
}

static int hide_adb_patch(const struct hide_adb_spec *spec, struct hide_adb_target *t)
{
    struct inode *inode;
    int ret;

    ret = kern_path(spec->path, LOOKUP_FOLLOW, &t->path);
    if (ret)
        return ret;

    inode = t->path.dentry->d_inode;
    if (!inode || !S_ISDIR(inode->i_mode)) {
        ret = -ENOTDIR;
        goto put_path;
    }
    if (!inode->i_op || !inode->i_op->lookup) {
        ret = -EOPNOTSUPP;
        goto put_path;
    }

    t->iop = kmemdup(inode->i_op, sizeof(*t->iop), GFP_KERNEL);
    if (!t->iop) {
        ret = -ENOMEM;
        goto put_path;
    }

    t->inode = inode;
    t->kind = spec->kind;
    t->orig_iop = inode->i_op;
    t->orig_lookup = inode->i_op->lookup;
    t->orig_permission = inode->i_op->permission;
    t->iop->lookup = hide_adb_lookup;
    t->iop->permission = hide_adb_permission;
    inode->i_op = t->iop;

    pr_info("hide_adb: hiding %s\n", spec->path);
    return 0;

put_path:
    path_put(&t->path);
    return ret;
}

void ksu_hide_adb_init(void)
{
    int i;

    mutex_lock(&hide_adb_lock);

    for (i = 0; i < KSU_HIDE_ADB_TARGETS; i++) {
        int ret;

        if (hide_adb_targets[i].inode)
            continue;

        ret = hide_adb_patch(&hide_adb_specs[i], &hide_adb_targets[i]);
        if (ret)
            pr_info("hide_adb: %s not ready: %d\n", hide_adb_specs[i].path, ret);
    }

    mutex_unlock(&hide_adb_lock);
}

void ksu_hide_adb_exit(void)
{
    int i;

    mutex_lock(&hide_adb_lock);

    for (i = 0; i < KSU_HIDE_ADB_TARGETS; i++) {
        struct hide_adb_target *t = &hide_adb_targets[i];

        if (!t->inode)
            continue;

        t->inode->i_op = t->orig_iop;
        kfree(t->iop);
        path_put(&t->path);
        memset(t, 0, sizeof(*t));
    }

    mutex_unlock(&hide_adb_lock);
}
