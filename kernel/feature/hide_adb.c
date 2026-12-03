// SPDX-License-Identifier: GPL-2.0
/*
 * Hide /data/adb and its children from an explicit uid list only.
 *
 * The list is empty by default, so nothing is hidden and no app (including
 * every process Zygisk/LSPosed injects into) is affected. UIDs are added by
 * the manager through KSU_IOCTL_SET_HIDE_ADB_UIDS.
 *
 * This cannot be a blanket uid >= 10000 rule: Zygisk and LSPosed inject code
 * into ordinary app processes, and that code reads /data/adb/modules as the
 * app uid. Hiding it from all apps breaks every injected process.
 *
 * The directory inodes get a private copy of i_op; lookup and permission
 * answer -ENOENT for listed uids. Both callbacks are needed because lookup
 * alone is bypassed by the dentry cache populated by root.
 */

#include <linux/bitmap.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/version.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
#include <linux/mnt_idmapping.h>
#endif

#include "feature/hide_adb.h"
#include "klog.h"

#define HIDE_ADB_UID_RANGE 100000
#define HIDE_ADB_BITS HIDE_ADB_UID_RANGE

static const char *hide_adb_paths[] = {
    "/data/adb",
    "/data/adb/ksu",
    "/data/adb/modules",
    "/data/adb/modules_update",
    "/data/adb/metamodule",
};

#define KSU_HIDE_ADB_TARGETS ARRAY_SIZE(hide_adb_paths)

struct hide_adb_target {
    struct path path;
    struct inode *inode;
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
static unsigned long *hide_adb_uids __rcu;

static bool hide_adb_uid_listed(void)
{
    unsigned long *map;
    bool listed = false;
    u32 uid = current_uid().val % HIDE_ADB_UID_RANGE;

    if (!rcu_access_pointer(hide_adb_uids))
        return false;

    rcu_read_lock();
    map = rcu_dereference(hide_adb_uids);
    if (map)
        listed = test_bit(uid, map);
    rcu_read_unlock();

    return listed;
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

static struct dentry *hide_adb_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
    struct hide_adb_target *t = hide_adb_target_for(dir);

    if (!t)
        return ERR_PTR(-ENOENT);

    if (hide_adb_uid_listed())
        return ERR_PTR(-ENOENT);

    return t->orig_lookup(dir, dentry, flags);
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

    if (hide_adb_uid_listed())
        return -ENOENT;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
    return hide_adb_call_permission(t, mnt_userns, inode, mask);
#else
    return hide_adb_call_permission(t, inode, mask);
#endif
}

static int hide_adb_patch(const char *name, struct hide_adb_target *t)
{
    struct inode *inode;
    int ret;

    ret = kern_path(name, LOOKUP_FOLLOW, &t->path);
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
    t->orig_iop = inode->i_op;
    t->orig_lookup = inode->i_op->lookup;
    t->orig_permission = inode->i_op->permission;
    t->iop->lookup = hide_adb_lookup;
    t->iop->permission = hide_adb_permission;
    inode->i_op = t->iop;

    pr_info("hide_adb: patched %s\n", name);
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

        ret = hide_adb_patch(hide_adb_paths[i], &hide_adb_targets[i]);
        if (ret)
            pr_info("hide_adb: %s not ready: %d\n", hide_adb_paths[i], ret);
    }

    mutex_unlock(&hide_adb_lock);
}

int ksu_hide_adb_set_uids(const __u32 *uids, __u32 count)
{
    unsigned long *new_map = NULL;
    unsigned long *old_map;
    __u32 i;

    if (count > 64)
        return -EINVAL;

    if (count) {
        new_map = bitmap_zalloc(HIDE_ADB_BITS, GFP_KERNEL);
        if (!new_map)
            return -ENOMEM;

        for (i = 0; i < count; i++)
            set_bit(uids[i] % HIDE_ADB_UID_RANGE, new_map);
    }

    mutex_lock(&hide_adb_lock);
    old_map = rcu_replace_pointer(hide_adb_uids, new_map, true);
    mutex_unlock(&hide_adb_lock);

    synchronize_rcu();
    bitmap_free(old_map);

    pr_info("hide_adb: uid list updated (%u entries)\n", count);
    return 0;
}

void ksu_hide_adb_exit(void)
{
    unsigned long *map;
    int i;

    mutex_lock(&hide_adb_lock);
    map = rcu_replace_pointer(hide_adb_uids, NULL, true);
    mutex_unlock(&hide_adb_lock);
    synchronize_rcu();
    bitmap_free(map);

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
