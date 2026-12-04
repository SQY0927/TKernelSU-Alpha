// SPDX-License-Identifier: GPL-2.0
/*
 * Hide LSPosed's sepolicy.rule files from app uids.
 *
 * The detector reads this file's policy type / content. Answering -ENOENT
 * makes the file look absent to apps while ksud (uid 0) still reads it to
 * apply the rules. Root is exempt, so hiding never blocks rule injection.
 *
 * Only sepolicy.rule files are filtered, never modules/ or the module
 * directory itself: Zygisk/LSPosed injected code keeps traversing
 * /data/adb/modules, which is what broke every app when the whole directory
 * was hidden.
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

#include "feature/hide_lsposed.h"
#include "klog.h"

#define LSP_RULE_NAME "sepolicy.rule"

struct hide_lsposed_spec {
    const char *dir;
    const char *file;
};

static const struct hide_lsposed_spec hide_lsposed_specs[] = {
    { "/data/adb/modules/zygisk_lsposed", "/data/adb/modules/zygisk_lsposed/sepolicy.rule" },
    { "/data/adb/modules/lsposed", "/data/adb/modules/lsposed/sepolicy.rule" },
    { "/data/adb/modules_update/zygisk_lsposed", "/data/adb/modules_update/zygisk_lsposed/sepolicy.rule" },
    { "/data/adb/modules_update/lsposed", "/data/adb/modules_update/lsposed/sepolicy.rule" },
};

#define HIDE_LSPOSED_TARGETS (ARRAY_SIZE(hide_lsposed_specs) * 2)

struct hide_lsposed_target {
    struct path path;
    struct inode *inode;
    const struct inode_operations *orig_iop;
    struct inode_operations *iop;
    bool is_dir;
    struct dentry *(*orig_lookup)(struct inode *, struct dentry *, unsigned int);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
    int (*orig_permission)(struct mnt_idmap *, struct inode *, int);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
    int (*orig_permission)(struct user_namespace *, struct inode *, int);
#else
    int (*orig_permission)(struct inode *, int);
#endif
};

static struct hide_lsposed_target hide_lsposed_targets[HIDE_LSPOSED_TARGETS];
static DEFINE_MUTEX(hide_lsposed_lock);

static bool hide_lsposed_app(void)
{
    return current_uid().val >= 10000;
}

static bool hide_lsposed_rule_name(const struct qstr *name)
{
    return name->len == sizeof(LSP_RULE_NAME) - 1 &&
           !memcmp(name->name, LSP_RULE_NAME, sizeof(LSP_RULE_NAME) - 1);
}

static struct hide_lsposed_target *hide_lsposed_find(struct inode *inode)
{
    int i;

    for (i = 0; i < HIDE_LSPOSED_TARGETS; i++) {
        if (hide_lsposed_targets[i].inode == inode)
            return &hide_lsposed_targets[i];
    }

    return NULL;
}

static struct dentry *hide_lsposed_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
    struct hide_lsposed_target *t = hide_lsposed_find(dir);

    if (!t)
        return ERR_PTR(-ENOENT);

    if (hide_lsposed_app() && hide_lsposed_rule_name(&dentry->d_name))
        return ERR_PTR(-ENOENT);

    return t->orig_lookup(dir, dentry, flags);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int hide_lsposed_permission(struct mnt_idmap *mnt_userns, struct inode *inode, int mask)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int hide_lsposed_permission(struct user_namespace *mnt_userns, struct inode *inode, int mask)
#else
static int hide_lsposed_permission(struct inode *inode, int mask)
#endif
{
    struct hide_lsposed_target *t = hide_lsposed_find(inode);

    if (!t)
        return -ENOENT;

    if (hide_lsposed_app())
        return -ENOENT;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
    return t->orig_permission ? t->orig_permission(mnt_userns, inode, mask) :
                                generic_permission(mnt_userns, inode, mask);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
    return t->orig_permission ? t->orig_permission(mnt_userns, inode, mask) :
                                generic_permission(mnt_userns, inode, mask);
#else
    return t->orig_permission ? t->orig_permission(inode, mask) : generic_permission(inode, mask);
#endif
}

static int hide_lsposed_patch(const char *path, struct hide_lsposed_target *t, bool is_dir)
{
    struct inode *inode;
    int ret;

    ret = kern_path(path, LOOKUP_FOLLOW, &t->path);
    if (ret)
        return ret;

    inode = t->path.dentry->d_inode;
    if (!inode || !inode->i_op) {
        ret = -EOPNOTSUPP;
        goto put_path;
    }

    if (is_dir && !inode->i_op->lookup) {
        ret = -EOPNOTSUPP;
        goto put_path;
    }
    if (!is_dir && !S_ISREG(inode->i_mode)) {
        ret = -EINVAL;
        goto put_path;
    }

    t->iop = kmemdup(inode->i_op, sizeof(*t->iop), GFP_KERNEL);
    if (!t->iop) {
        ret = -ENOMEM;
        goto put_path;
    }

    t->inode = inode;
    t->is_dir = is_dir;
    t->orig_iop = inode->i_op;
    if (is_dir) {
        t->orig_lookup = inode->i_op->lookup;
        t->iop->lookup = hide_lsposed_lookup;
    } else {
        t->orig_permission = inode->i_op->permission;
        t->iop->permission = hide_lsposed_permission;
    }
    inode->i_op = t->iop;

    pr_info("hide_lsposed: patched %s\n", path);
    return 0;

put_path:
    path_put(&t->path);
    return ret;
}

void ksu_hide_lsposed_init(void)
{
    int i;

    mutex_lock(&hide_lsposed_lock);

    for (i = 0; i < ARRAY_SIZE(hide_lsposed_specs); i++) {
        struct hide_lsposed_target *dir = &hide_lsposed_targets[i * 2];
        struct hide_lsposed_target *file = &hide_lsposed_targets[i * 2 + 1];
        int ret;

        if (!dir->inode) {
            ret = hide_lsposed_patch(hide_lsposed_specs[i].dir, dir, true);
            if (ret) {
                pr_info("hide_lsposed: %s not ready: %d\n", hide_lsposed_specs[i].dir, ret);
                continue;
            }
        }

        if (!file->inode) {
            ret = hide_lsposed_patch(hide_lsposed_specs[i].file, file, false);
            if (ret)
                pr_info("hide_lsposed: %s not ready: %d\n", hide_lsposed_specs[i].file, ret);
        }
    }

    mutex_unlock(&hide_lsposed_lock);
}

void ksu_hide_lsposed_exit(void)
{
    int i;

    mutex_lock(&hide_lsposed_lock);

    for (i = 0; i < HIDE_LSPOSED_TARGETS; i++) {
        struct hide_lsposed_target *t = &hide_lsposed_targets[i];

        if (!t->inode)
            continue;

        t->inode->i_op = t->orig_iop;
        kfree(t->iop);
        path_put(&t->path);
        memset(t, 0, sizeof(*t));
    }

    mutex_unlock(&hide_lsposed_lock);
}
