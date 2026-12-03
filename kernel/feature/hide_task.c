#include <linux/cache.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/security.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/workqueue.h>

#include "hook/lsm_hook.h"
#include "klog.h" // IWYU pragma: keep
#include "objsec.h"
#include "selinux/selinux.h"

/*
 * Hide ksu-domain tasks from non-ksu callers at the LSM layer.
 *
 * The direction is always "make it look like the task does not exist":
 *   - scheduling / nice / kill: -ESRCH, same as a vanished pid;
 *   - procfs path access: -ENOENT, same as a missing /proc/<pid>;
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

static int __nocfi hide_task_setscheduler(struct task_struct *p);
static int __nocfi hide_task_setnice(struct task_struct *p, int nice);
static int __nocfi hide_task_kill(struct task_struct *p, struct kernel_siginfo *info, int sig,
                                  const struct cred *cred);
static int __nocfi hide_task_ptrace_access_check(struct task_struct *child, unsigned int mode);

static struct ksu_lsm_hook hide_task_setscheduler_hook =
    KSU_LSM_HOOK_INIT(task_setscheduler, "selinux_task_setscheduler", hide_task_setscheduler, 0);
static struct ksu_lsm_hook hide_task_setnice_hook =
    KSU_LSM_HOOK_INIT(task_setnice, "selinux_task_setnice", hide_task_setnice, 0);
static struct ksu_lsm_hook hide_task_kill_hook =
    KSU_LSM_HOOK_INIT(task_kill, "selinux_task_kill", hide_task_kill, 0);
static struct ksu_lsm_hook hide_task_ptrace_hook =
    KSU_LSM_HOOK_INIT(ptrace_access_check, "selinux_ptrace_access_check", hide_task_ptrace_access_check, 0);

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

    return 0;

rollback:
    for (i = n - 1; i >= 0; i--)
        ksu_lsm_unhook(installed[i]);

    return ret;
}

static void hide_task_uninstall(void)
{
    int i;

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
        pr_info("hide_task: hidepid=1, task hooks installed; ptrace deferred until the readdir filter exists\n");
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
