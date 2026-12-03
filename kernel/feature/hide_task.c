#include <linux/cache.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/magic.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/path.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/security.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/workqueue.h>

#include "arch.h"
#include "hook/lsm_hook.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep
#include "objsec.h"
#include "selinux/selinux.h"

/*
 * Hide ksu-domain tasks from non-ksu callers at the LSM layer.
 *
 * The direction is always "make it look like the task does not exist":
 *   - scheduling / nice / kill: -ESRCH, same as a vanished pid;
 *   - procfs path access: -ENOENT, same as a missing /proc/<pid>. The
 *     inode_getattr/inode_permission/readlink/getxattr hooks answer this
 *     before SELinux runs, so stat/open/readlink of a ksu task's /proc entry
 *     neither succeeds nor emits an AVC record that names the ksu context;
 *   - /proc listings: proc_pid_readdir's filldir is wrapped, so the pid
 *     entries of ksu tasks are not written to getdents buffers at all;
 *   - ptrace_access_check: only used to suppress the SELinux audit that
 *     hidepid causes. It cannot produce ESRCH (ptrace_may_access collapses
 *     the LSM result to a bool), so it must never be the sole hiding point.
 *
 * hidepid is a per-superblock procfs mount option and differs across devices.
 * We detect it at runtime from /proc/self/mountinfo:
 *   - hidepid=2 (or ptraceable): installing ptrace_access_check makes
 *     has_pid_permissions() false, so readdir/stat/open all agree on ENOENT.
 *   - hidepid=0: procfs never consults ptrace for visibility, so ptrace can
 *     be installed without creating a readdir/open disagreement.
 *   - hidepid=1: procfs lists the pid and stat works, but open goes through
 *     ptrace. Installing ptrace here would create a stable
 *     "listed but EPERM" contradiction, so it is deliberately skipped until
 *     the getdents filter from the next stage exists.
 *   - unknown / not ready: no hooks at all, feature stays inert.
 *
 * Every hook is fail-open: a missing original handler or a failed install
 * never blocks an app; the feature is simply not active.
 */

#define HIDE_TASK_RETRY_MS 3000
#define HIDE_TASK_MAX_TRIES 20
#define HIDE_TASK_MOUNTINFO_MAX 32768
#define HIDE_TASK_CORE_HOOKS 3

enum hide_task_hidepid {
    HIDE_TASK_HIDEPID_UNKNOWN = -1,
    HIDE_TASK_HIDEPID_OFF = 0,
    HIDE_TASK_HIDEPID_NO_ACCESS = 1,
    HIDE_TASK_HIDEPID_INVISIBLE = 2,
    HIDE_TASK_HIDEPID_NOT_PTRACEABLE = 3,
};

static bool ksu_hide_task_enabled = true;
module_param_named(hide_task, ksu_hide_task_enabled, bool, 0);

static u32 hide_task_ksu_sid __read_mostly;
static bool hide_task_done __read_mostly;
static int hide_task_tries;
static struct delayed_work hide_task_work;

typedef int (*hide_task_setscheduler_fn)(struct task_struct *p);
typedef int (*hide_task_setnice_fn)(struct task_struct *p, int nice);
typedef int (*hide_task_kill_fn)(struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred);
typedef int (*hide_task_ptrace_fn)(struct task_struct *child, unsigned int mode);
typedef int (*hide_task_inode_permission_fn)(struct inode *inode, int mask);
typedef int (*hide_task_inode_getattr_fn)(const struct path *path);
typedef int (*hide_task_inode_dentry_fn)(struct dentry *dentry);
typedef int (*hide_task_inode_getxattr_fn)(struct dentry *dentry, const char *name);

static int __nocfi hide_task_setscheduler(struct task_struct *p);
static int __nocfi hide_task_setnice(struct task_struct *p, int nice);
static int __nocfi hide_task_kill(struct task_struct *p, struct kernel_siginfo *info, int sig,
                                  const struct cred *cred);
static int __nocfi hide_task_ptrace_access_check(struct task_struct *child, unsigned int mode);
static int __nocfi hide_task_inode_permission(struct inode *inode, int mask);
static int __nocfi hide_task_inode_getattr(const struct path *path);
static int __nocfi hide_task_inode_readlink(struct dentry *dentry);
static int __nocfi hide_task_inode_listxattr(struct dentry *dentry);
static int __nocfi hide_task_inode_getxattr(struct dentry *dentry, const char *name);

static struct ksu_lsm_hook hide_task_setscheduler_hook =
    KSU_LSM_HOOK_INIT(task_setscheduler, "selinux_task_setscheduler", hide_task_setscheduler, 0);
static struct ksu_lsm_hook hide_task_setnice_hook =
    KSU_LSM_HOOK_INIT(task_setnice, "selinux_task_setnice", hide_task_setnice, 0);
static struct ksu_lsm_hook hide_task_kill_hook =
    KSU_LSM_HOOK_INIT(task_kill, "selinux_task_kill", hide_task_kill, 0);
static struct ksu_lsm_hook hide_task_ptrace_hook =
    KSU_LSM_HOOK_INIT(ptrace_access_check, "selinux_ptrace_access_check", hide_task_ptrace_access_check, 0);

/*
 * procfs inode hooks. Kept out of hide_task_hooks[] because they are optional:
 * a kernel without the selinux_inode_getattr/inode_permission symbols still
 * keeps the task-level hiding above instead of losing everything.
 */
static struct ksu_lsm_hook hide_task_inode_permission_hook =
    KSU_LSM_HOOK_INIT(inode_permission, "selinux_inode_permission", hide_task_inode_permission, 0);
static struct ksu_lsm_hook hide_task_inode_getattr_hook =
    KSU_LSM_HOOK_INIT(inode_getattr, "selinux_inode_getattr", hide_task_inode_getattr, 0);
static struct ksu_lsm_hook hide_task_inode_readlink_hook =
    KSU_LSM_HOOK_INIT(inode_readlink, "selinux_inode_readlink", hide_task_inode_readlink, 0);
static struct ksu_lsm_hook hide_task_inode_listxattr_hook =
    KSU_LSM_HOOK_INIT(inode_listxattr, "selinux_inode_listxattr", hide_task_inode_listxattr, 0);
static struct ksu_lsm_hook hide_task_inode_getxattr_hook =
    KSU_LSM_HOOK_INIT(inode_getxattr, "selinux_inode_getxattr", hide_task_inode_getxattr, 0);

static struct ksu_lsm_hook *const hide_task_hooks[] = {
    &hide_task_setscheduler_hook,
    &hide_task_setnice_hook,
    &hide_task_kill_hook,
    &hide_task_ptrace_hook,
};

static bool hide_task_cred_is_ksu(const struct cred *cred)
{
    u32 ksu_sid = READ_ONCE(hide_task_ksu_sid);
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    const struct task_security_struct *tsec;
#else
    const struct cred_security_struct *tsec;
#endif

    if (!cred || !ksu_sid)
        return false;

    tsec = selinux_cred(cred);
    return tsec && tsec->sid == ksu_sid;
}

static bool hide_task_task_is_ksu(struct task_struct *p)
{
    bool ret;

    rcu_read_lock();
    ret = hide_task_cred_is_ksu(__task_cred(p));
    rcu_read_unlock();

    return ret;
}

static bool hide_task_caller_exempt(void)
{
    /* Kernel threads and init keep the stock view. */
    if (current->flags & PF_KTHREAD)
        return true;
    if (task_pid_nr(current) == 1)
        return true;

    /* Root callers (including su sessions outside the ksu domain). */
    if (current_uid().val == 0)
        return true;

    /* adb shell keeps the stock view for debugging. */
    if (current_uid().val == 2000)
        return true;

    /* su itself must behave like the system view. */
    return hide_task_cred_is_ksu(current_cred());
}

static bool hide_task_should_hide(struct task_struct *p)
{
    if (!p || p == current)
        return false;
    if (!READ_ONCE(hide_task_ksu_sid))
        return false;
    if (hide_task_caller_exempt())
        return false;

    return hide_task_task_is_ksu(p);
}

/*
 * A ksu task's /proc/<pid> inode inherits the task's SID (u:r:ksu:s0), so the
 * inode SID alone identifies the proc entry. Only procfs is matched: other
 * filesystems keep their normal permission behaviour.
 */
static bool hide_task_inode_is_ksu_proc(const struct inode *inode)
{
    struct inode_security_struct *isec;
    u32 ksu_sid = READ_ONCE(hide_task_ksu_sid);

    if (!inode || !ksu_sid)
        return false;
    if (!inode->i_sb || inode->i_sb->s_magic != PROC_SUPER_MAGIC)
        return false;

    isec = ksu_selinux_inode(inode);
    if (!isec || IS_ERR(isec))
        return false;

    return READ_ONCE(isec->sid) == ksu_sid;
}

static bool hide_task_proc_inode_should_hide(const struct inode *inode)
{
    return hide_task_inode_is_ksu_proc(inode) && !hide_task_caller_exempt();
}

static int __nocfi hide_task_setscheduler(struct task_struct *p)
{
    hide_task_setscheduler_fn orig;

    if (hide_task_should_hide(p))
        return -ESRCH;

    orig = (hide_task_setscheduler_fn)READ_ONCE(hide_task_setscheduler_hook.original);
    return orig ? orig(p) : 0;
}

static int __nocfi hide_task_setnice(struct task_struct *p, int nice)
{
    hide_task_setnice_fn orig;

    if (hide_task_should_hide(p))
        return -ESRCH;

    orig = (hide_task_setnice_fn)READ_ONCE(hide_task_setnice_hook.original);
    return orig ? orig(p, nice) : 0;
}

static int __nocfi hide_task_kill(struct task_struct *p, struct kernel_siginfo *info, int sig,
                                  const struct cred *cred)
{
    hide_task_kill_fn orig;

    if (hide_task_should_hide(p))
        return -ESRCH;

    orig = (hide_task_kill_fn)READ_ONCE(hide_task_kill_hook.original);
    return orig ? orig(p, info, sig, cred) : 0;
}

static int __nocfi hide_task_ptrace_access_check(struct task_struct *child, unsigned int mode)
{
    hide_task_ptrace_fn orig;

    if (hide_task_should_hide(child))
        return -EACCES;

    orig = (hide_task_ptrace_fn)READ_ONCE(hide_task_ptrace_hook.original);
    return orig ? orig(child, mode) : 0;
}

static int __nocfi hide_task_inode_permission(struct inode *inode, int mask)
{
    hide_task_inode_permission_fn orig;

    if (hide_task_proc_inode_should_hide(inode))
        return -ENOENT;

    orig = (hide_task_inode_permission_fn)READ_ONCE(hide_task_inode_permission_hook.original);
    return orig ? orig(inode, mask) : 0;
}

static int __nocfi hide_task_inode_getattr(const struct path *path)
{
    hide_task_inode_getattr_fn orig;
    struct inode *inode = NULL;

    if (path && path->dentry)
        inode = d_inode(path->dentry);

    if (hide_task_proc_inode_should_hide(inode))
        return -ENOENT;

    orig = (hide_task_inode_getattr_fn)READ_ONCE(hide_task_inode_getattr_hook.original);
    return orig ? orig(path) : 0;
}

static int __nocfi hide_task_inode_readlink(struct dentry *dentry)
{
    hide_task_inode_dentry_fn orig;
    struct inode *inode = dentry ? d_inode(dentry) : NULL;

    if (hide_task_proc_inode_should_hide(inode))
        return -ENOENT;

    orig = (hide_task_inode_dentry_fn)READ_ONCE(hide_task_inode_readlink_hook.original);
    return orig ? orig(dentry) : 0;
}

static int __nocfi hide_task_inode_listxattr(struct dentry *dentry)
{
    hide_task_inode_dentry_fn orig;
    struct inode *inode = dentry ? d_inode(dentry) : NULL;

    if (hide_task_proc_inode_should_hide(inode))
        return -ENOENT;

    orig = (hide_task_inode_dentry_fn)READ_ONCE(hide_task_inode_listxattr_hook.original);
    return orig ? orig(dentry) : 0;
}

static int __nocfi hide_task_inode_getxattr(struct dentry *dentry, const char *name)
{
    hide_task_inode_getxattr_fn orig;
    struct inode *inode = dentry ? d_inode(dentry) : NULL;

    if (hide_task_proc_inode_should_hide(inode))
        return -ENOENT;

    orig = (hide_task_inode_getxattr_fn)READ_ONCE(hide_task_inode_getxattr_hook.original);
    return orig ? orig(dentry, name) : 0;
}

/* ---- /proc readdir filter ---- */

#define HIDE_TASK_READDIR_SLOTS 32
#define HIDE_TASK_READDIR_STALE_MS 10000
#define HIDE_TASK_READDIR_MAX_ACTIVE 64

/* filldir_t answers "keep going" with 0 before 6.1 and true afterwards. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
typedef bool hide_task_filldir_ret_t;
#define HIDE_TASK_FILLDIR_GO true
#else
typedef int hide_task_filldir_ret_t;
#define HIDE_TASK_FILLDIR_GO 0
#endif

struct hide_task_readdir_slot {
    struct dir_context *ctx;
    filldir_t orig;
    unsigned long stamp;
};

static DEFINE_SPINLOCK(hide_task_readdir_lock);
static struct hide_task_readdir_slot hide_task_readdir_slots[HIDE_TASK_READDIR_SLOTS];
static bool hide_task_readdir_registered __read_mostly;

static bool hide_task_readdir_hides_name(const char *name, int namlen)
{
    char buf[12];
    unsigned long pid;
    struct task_struct *task;
    bool hidden = false;

    if (!READ_ONCE(hide_task_ksu_sid))
        return false;
    if (namlen <= 0 || namlen >= (int)sizeof(buf))
        return false;
    if (hide_task_caller_exempt())
        return false;

    memcpy(buf, name, namlen);
    buf[namlen] = '\0';
    if (kstrtoul(buf, 10, &pid))
        return false;

    rcu_read_lock();
    task = find_task_by_vpid((pid_t)pid);
    if (task)
        hidden = hide_task_task_is_ksu(task);
    rcu_read_unlock();

    return hidden;
}

static hide_task_filldir_ret_t __nocfi hide_task_readdir_filldir(struct dir_context *ctx,
                                                                const char *name, int namlen,
                                                                loff_t offset, u64 ino,
                                                                unsigned int d_type)
{
    filldir_t orig = NULL;
    unsigned long flags;
    int i;

    spin_lock_irqsave(&hide_task_readdir_lock, flags);
    for (i = 0; i < (int)ARRAY_SIZE(hide_task_readdir_slots); i++) {
        if (hide_task_readdir_slots[i].ctx == ctx) {
            orig = hide_task_readdir_slots[i].orig;
            break;
        }
    }
    spin_unlock_irqrestore(&hide_task_readdir_lock, flags);

    if (hide_task_readdir_hides_name(name, namlen))
        return HIDE_TASK_FILLDIR_GO;

    /* Without the original actor the entry cannot be emitted; hide it. */
    if (!orig)
        return HIDE_TASK_FILLDIR_GO;

    return orig(ctx, name, namlen, offset, ino, d_type);
}

static int hide_task_readdir_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct dir_context *ctx;
    unsigned long flags;
    int i, slot_index = -1;

    *(int *)ri->data = -1;

    /* Without a resolved ksu SID every entry is passed through; skip the lock. */
    if (!READ_ONCE(hide_task_ksu_sid))
        return 1;

    if (!regs)
        return 1;

    ctx = (struct dir_context *)PT_REGS_PARM2(regs);
    if (!ctx || !ctx->actor || ctx->actor == (filldir_t)hide_task_readdir_filldir)
        return 1;

    if (hide_task_caller_exempt())
        return 1;

    spin_lock_irqsave(&hide_task_readdir_lock, flags);

    for (i = 0; i < (int)ARRAY_SIZE(hide_task_readdir_slots); i++) {
        struct hide_task_readdir_slot *slot = &hide_task_readdir_slots[i];

        if (slot->ctx == ctx) {
            slot->orig = ctx->actor;
            slot->stamp = jiffies;
            ctx->actor = (filldir_t)hide_task_readdir_filldir;
            slot_index = i;
            break;
        }
        if (!slot->ctx) {
            if (slot_index < 0)
                slot_index = i;
            continue;
        }
        if (time_after(jiffies, slot->stamp + msecs_to_jiffies(HIDE_TASK_READDIR_STALE_MS)) &&
            slot_index < 0)
            slot_index = i;
    }

    if (slot_index < 0) {
        spin_unlock_irqrestore(&hide_task_readdir_lock, flags);
        return 1;
    }

    hide_task_readdir_slots[slot_index].ctx = ctx;
    hide_task_readdir_slots[slot_index].orig = ctx->actor;
    hide_task_readdir_slots[slot_index].stamp = jiffies;
    ctx->actor = (filldir_t)hide_task_readdir_filldir;
    *(int *)ri->data = slot_index;

    spin_unlock_irqrestore(&hide_task_readdir_lock, flags);
    return 0;
}

static int hide_task_readdir_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    unsigned long flags;
    int slot_index = *(int *)ri->data;

    (void)regs;

    if (slot_index < 0 || slot_index >= (int)ARRAY_SIZE(hide_task_readdir_slots))
        return 0;

    spin_lock_irqsave(&hide_task_readdir_lock, flags);
    hide_task_readdir_slots[slot_index].ctx = NULL;
    hide_task_readdir_slots[slot_index].orig = NULL;
    hide_task_readdir_slots[slot_index].stamp = 0;
    spin_unlock_irqrestore(&hide_task_readdir_lock, flags);

    return 0;
}

static struct kretprobe hide_task_readdir_krp = {
    .entry_handler = hide_task_readdir_entry,
    .handler = hide_task_readdir_return,
    .data_size = sizeof(int),
    .maxactive = HIDE_TASK_READDIR_MAX_ACTIVE,
};

static int hide_task_install_readdir(void)
{
    const char *names[1] = { "proc_pid_readdir" };
    unsigned long addr = 0;
    int ret;

    if (ksu_lookup_kernel_symbols(names, &addr, 1) <= 0 || !addr)
        return -ENOENT;

    hide_task_readdir_krp.kp.addr = (kprobe_opcode_t *)addr;
    ret = register_kretprobe(&hide_task_readdir_krp);
    if (ret)
        return ret;

    WRITE_ONCE(hide_task_readdir_registered, true);

#ifdef MODULE
    /*
     * proc_pid_readdir hands ctx->actor over to our filldir; if the module
     * were unloaded while a readdir is still in flight, the next actor call
     * would jump into freed code. Keep a reference for the lifetime of the
     * hook so rmmod fails instead of crashing.
     */
    if (!try_module_get(THIS_MODULE))
        pr_warn("hide_task: cannot pin module, readdir hook is unsafe to unload\n");
#endif

    return 0;
}

static int hide_task_parse_hidepid(const char *options)
{
    const char *p = options;

    while (p && *p) {
        const char *hit = strstr(p, "hidepid=");
        const char *value;

        if (!hit)
            break;

        value = hit + strlen("hidepid=");
        if (hit != options && hit[-1] != ',') {
            p = value;
            continue;
        }

        if (value[0] == '0' && (value[1] == 0 || value[1] == ','))
            return HIDE_TASK_HIDEPID_OFF;
        if (value[0] == '1' && (value[1] == 0 || value[1] == ','))
            return HIDE_TASK_HIDEPID_NO_ACCESS;
        if (value[0] == '2' && (value[1] == 0 || value[1] == ','))
            return HIDE_TASK_HIDEPID_INVISIBLE;
        if (!strncmp(value, "ptraceable", strlen("ptraceable")) &&
            (value[strlen("ptraceable")] == 0 || value[strlen("ptraceable")] == ','))
            return HIDE_TASK_HIDEPID_NOT_PTRACEABLE;

        p = value;
    }

    return -1;
}

static int hide_task_detect_hidepid(void)
{
    struct file *f;
    char *buf;
    ssize_t n;
    loff_t pos = 0;
    char *line;
    char *next;
    int result = HIDE_TASK_HIDEPID_UNKNOWN;

    f = filp_open("/proc/self/mountinfo", O_RDONLY, 0);
    if (IS_ERR(f))
        return HIDE_TASK_HIDEPID_UNKNOWN;

    buf = kmalloc(HIDE_TASK_MOUNTINFO_MAX, GFP_KERNEL);
    if (!buf) {
        filp_close(f, NULL);
        return HIDE_TASK_HIDEPID_UNKNOWN;
    }

    n = kernel_read(f, buf, HIDE_TASK_MOUNTINFO_MAX - 1, &pos);
    filp_close(f, NULL);
    if (n <= 0)
        goto out;

    buf[n] = 0;
    for (line = buf; line && *line; line = next) {
        char *tokens[64];
        int nt = 0;
        int sep = -1;
        int value = -1;
        int i;
        char *p;

        next = strchr(line, '\n');
        if (next)
            *next++ = 0;

        p = line;
        while (nt < (int)ARRAY_SIZE(tokens) && *p) {
            while (*p == ' ')
                p++;
            if (!*p)
                break;
            tokens[nt++] = p;
            while (*p && *p != ' ')
                p++;
            if (*p)
                *p++ = 0;
        }

        if (nt < 7)
            continue;
        if (strcmp(tokens[4], "/proc"))
            continue;

        for (i = 5; i < nt; i++) {
            if (!strcmp(tokens[i], "-")) {
                sep = i;
                break;
            }
        }
        if (sep < 0 || sep + 1 >= nt || strcmp(tokens[sep + 1], "proc"))
            continue;

        /* Per-mount options, then the superblock options after "- proc src". */
        for (i = 5; i < nt && value < 0; i++) {
            if (i == sep || i == sep + 1 || i == sep + 2)
                continue;
            value = hide_task_parse_hidepid(tokens[i]);
        }

        result = value < 0 ? HIDE_TASK_HIDEPID_OFF : value;
        break;
    }

out:
    kfree(buf);
    return result;
}

static int hide_task_install(int hidepid)
{
    struct ksu_lsm_hook *installed[ARRAY_SIZE(hide_task_hooks)];
    int n = 0;
    int i;
    int ret;

    for (i = 0; i < HIDE_TASK_CORE_HOOKS; i++) {
        ret = ksu_lsm_hook(hide_task_hooks[i]);
        if (ret)
            goto rollback;
        installed[n++] = hide_task_hooks[i];
    }

    if (hidepid != HIDE_TASK_HIDEPID_NO_ACCESS) {
        ret = ksu_lsm_hook(&hide_task_ptrace_hook);
        if (ret)
            goto rollback;
        installed[n++] = &hide_task_ptrace_hook;
    }

    /*
     * Optional: answer ENOENT before SELinux's inode hooks ever run, so
     * stat/open/readlink/getxattr of a ksu task's /proc entry produce neither
     * a success nor an AVC record. Failure only loses this extra layer.
     */
    ret = ksu_lsm_hook(&hide_task_inode_getattr_hook);
    if (ret)
        pr_warn("hide_task: inode_getattr hook unavailable: %d\n", ret);
    ret = ksu_lsm_hook(&hide_task_inode_permission_hook);
    if (ret)
        pr_warn("hide_task: inode_permission hook unavailable: %d\n", ret);
    ret = ksu_lsm_hook(&hide_task_inode_readlink_hook);
    if (ret)
        pr_warn("hide_task: inode_readlink hook unavailable: %d\n", ret);
    ret = ksu_lsm_hook(&hide_task_inode_listxattr_hook);
    if (ret)
        pr_warn("hide_task: inode_listxattr hook unavailable: %d\n", ret);
    ret = ksu_lsm_hook(&hide_task_inode_getxattr_hook);
    if (ret)
        pr_warn("hide_task: inode_getxattr hook unavailable: %d\n", ret);

    ret = hide_task_install_readdir();
    if (ret)
        pr_warn("hide_task: proc_pid_readdir hook unavailable: %d\n", ret);

    return 0;

rollback:
    for (i = n - 1; i >= 0; i--)
        ksu_lsm_unhook(installed[i]);

    return ret;
}

static void hide_task_uninstall(void)
{
    unsigned long flags;
    int i;

    if (READ_ONCE(hide_task_readdir_registered)) {
        unregister_kretprobe(&hide_task_readdir_krp);
        WRITE_ONCE(hide_task_readdir_registered, false);
    }

    spin_lock_irqsave(&hide_task_readdir_lock, flags);
    memset(hide_task_readdir_slots, 0, sizeof(hide_task_readdir_slots));
    spin_unlock_irqrestore(&hide_task_readdir_lock, flags);

    ksu_lsm_unhook(&hide_task_inode_getxattr_hook);
    ksu_lsm_unhook(&hide_task_inode_listxattr_hook);
    ksu_lsm_unhook(&hide_task_inode_readlink_hook);
    ksu_lsm_unhook(&hide_task_inode_permission_hook);
    ksu_lsm_unhook(&hide_task_inode_getattr_hook);

    for (i = ARRAY_SIZE(hide_task_hooks) - 1; i >= 0; i--)
        ksu_lsm_unhook(hide_task_hooks[i]);
}

static void hide_task_workfn(struct work_struct *work)
{
    u32 sid = 0;
    int hidepid;
    int ret;

    (void)work;

    if (READ_ONCE(hide_task_done))
        return;

    hidepid = hide_task_detect_hidepid();
    if (hidepid == HIDE_TASK_HIDEPID_UNKNOWN)
        goto retry;

    if (security_secctx_to_secid(KERNEL_SU_CONTEXT, strlen(KERNEL_SU_CONTEXT), &sid) || !sid)
        goto retry;

    WRITE_ONCE(hide_task_ksu_sid, sid);

    ret = hide_task_install(hidepid);
    if (ret) {
        pr_err("hide_task: hook install failed: %d, feature inert\n", ret);
        WRITE_ONCE(hide_task_done, true);
        return;
    }

    WRITE_ONCE(hide_task_done, true);
    if (hidepid == HIDE_TASK_HIDEPID_NO_ACCESS)
        pr_info("hide_task: hidepid=1, task hooks installed; ptrace deferred (listing/open would disagree)\n");
    else
        pr_info("hide_task: hidepid=%d, task hooks and ptrace hook installed\n", hidepid);
    return;

retry:
    if (++hide_task_tries >= HIDE_TASK_MAX_TRIES) {
        WRITE_ONCE(hide_task_done, true);
        pr_warn("hide_task: hidepid/sid not ready after %d tries, feature inert\n", hide_task_tries);
        return;
    }

    schedule_delayed_work(&hide_task_work, msecs_to_jiffies(HIDE_TASK_RETRY_MS));
}

void __init ksu_hide_task_init(void)
{
    INIT_DELAYED_WORK(&hide_task_work, hide_task_workfn);

    if (!ksu_hide_task_enabled) {
        pr_info("hide_task: disabled by module parameter\n");
        return;
    }

    schedule_delayed_work(&hide_task_work, msecs_to_jiffies(HIDE_TASK_RETRY_MS));
    pr_info("hide_task: hidepid detection scheduled\n");
}

void __exit ksu_hide_task_exit(void)
{
    cancel_delayed_work_sync(&hide_task_work);
    hide_task_uninstall();
    WRITE_ONCE(hide_task_done, true);
}
