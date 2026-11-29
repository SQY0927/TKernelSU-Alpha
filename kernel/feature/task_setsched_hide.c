#include <linux/atomic.h>
#include <linux/cache.h>
#include <linux/capability.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/types.h>

#include "feature/task_setsched_hide.h"
#include "hook/lsm_hook.h"
#include "manager/manager_identity.h"
#include "policy/feature.h"
#include "selinux/selinux.h"

#include "klog.h" // IWYU pragma: keep

/*
 * 挂两个 LSM hook，共用同一套来源判定。
 *
 * - task_setscheduler（进程类）：目标是 ksu 域进程，且来源是“看不见别家
 *   进程”的普通第三方应用时，返回 -ESRCH（无此进程），不进入 SELinux
 *   判定，因此不产生 AVC。
 * - getprocattr（文件类）：读 /proc/<pid>/attr/* 这组标签文件（进程标签、
 *   带标签的进程列表 ps -Z 背后的读取）时，目标同样是 ksu 域进程，来源
 *   同样看不见别家进程，就返回 -ENOENT（无此文件），不进判定、不产生 AVC。
 *   只有参数本身非法时才回 -EINVAL。
 * - 能看见别家进程的来源（按 SELinux 域判断：system_app、priv_app、
 *   platform_app、vendor_*、hal_*、shell、system_server、init 等）、管理器、
 *   root、ksu 域自身：
 *   调用原 SELinux 钩子，照常走策略判定；若被拒绝，AVC 原文由用户态守护
 *   进程从内核日志抓取并写入 /data/adb 下的独立日志。
 * - uid 与 CAP_SYS_PTRACE 只在域名字符串无法识别时作为兜底。
 *
 * 其它类别这次不处理。
 */
#define KSU_APP_UID_START 10000

struct sched_attr;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
typedef int (*ksu_task_setscheduler_fn)(struct task_struct *p, int policy,
                                        const struct sched_attr *attr);
static int ksu_task_setscheduler(struct task_struct *p, int policy,
                                 const struct sched_attr *attr);
#else
typedef int (*ksu_task_setscheduler_fn)(struct task_struct *p);
static int ksu_task_setscheduler(struct task_struct *p);
#endif

static struct ksu_lsm_hook ksu_task_setsched_hook =
    KSU_LSM_HOOK_INIT(task_setscheduler, "selinux_task_setscheduler",
                      ksu_task_setscheduler, 0);

typedef int (*ksu_getprocattr_fn)(struct task_struct *p, const char *name, char **value);
static int ksu_getprocattr(struct task_struct *p, const char *name, char **value);

static struct ksu_lsm_hook ksu_getprocattr_hook =
    KSU_LSM_HOOK_INIT(getprocattr, "selinux_getprocattr", ksu_getprocattr, 0);

static bool ksu_task_setsched_hide_enabled __read_mostly = true;

#define KSU_DOMAIN_TYPE_MAX 64

static bool ksu_domain_is(const char *domain, const char *name)
{
    return !strcmp(domain, name);
}

static bool ksu_domain_has_prefix(const char *domain, const char *prefix)
{
    return !strncmp(domain, prefix, strlen(prefix));
}

/*
 * 来源判定。
 *
 * 按域名给出的结论只取决于 SELinux 域类型，因此可以按 SID 缓存；
 * 认不出来的域会退回 uid / CAP_SYS_PTRACE 兜底，兜底还依赖调用者的
 * uid 与能力，不做缓存（*cacheable 保持 false）。
 */
static bool ksu_source_can_see_others_classify(bool *cacheable)
{
    uid_t uid = current_uid().val;
    char domain[KSU_DOMAIN_TYPE_MAX];

    *cacheable = false;

    /* 管理器、root、ksu 域自身固定放行 */
    if (uid == 0 || is_manager() || is_task_ksu_domain(current_cred()))
        return true;

    /* 域名能认出来时以域为准：普通第三方应用看不见别家进程 */
    if (ksu_current_domain_type(domain, sizeof(domain)) == 0) {
        if (ksu_domain_is(domain, "untrusted_app") ||
            ksu_domain_has_prefix(domain, "untrusted_app_") ||
            ksu_domain_is(domain, "isolated_app") ||
            ksu_domain_has_prefix(domain, "isolated_app_")) {
            *cacheable = true;
            return false;
        }

        if (ksu_domain_is(domain, "system_app") || ksu_domain_is(domain, "priv_app") ||
            ksu_domain_is(domain, "platform_app") || ksu_domain_has_prefix(domain, "vendor_") ||
            ksu_domain_has_prefix(domain, "hal_") || ksu_domain_is(domain, "shell") ||
            ksu_domain_is(domain, "system_server") || ksu_domain_is(domain, "init") ||
            ksu_domain_is(domain, "ksu")) {
            *cacheable = true;
            return true;
        }
    }

    /* 域认不出来时的兜底：系统侧 uid 或具备 ptrace 能力 */
    if (uid < KSU_APP_UID_START)
        return true;
    if (capable(CAP_SYS_PTRACE))
        return true;
    return false;
}

/*
 * 判定结果按 SID 缓存，避免在 sched_setscheduler / getprocattr 热路径上
 * 反复做 security_secid_to_secctx 的字符串分配与解析（可观测的额外时延）。
 *
 * SID 在策略生命周期内稳定（与 selinux.c 里缓存的 SID 前提相同），
 * 把 (sid, 结果) 打包成一个 64 位值原子读写：要么整对有效，要么当未命中。
 */
#define KSU_DOMAIN_CACHE_SIZE 8

static atomic64_t ksu_domain_cache[KSU_DOMAIN_CACHE_SIZE];

static bool ksu_source_can_see_others(void)
{
    u32 sid = ksu_current_sid();
    u64 entry = 0;
    bool can_see, cacheable;

    if (likely(sid != 0))
        entry = atomic64_read(&ksu_domain_cache[sid % KSU_DOMAIN_CACHE_SIZE]);
    if (likely(sid != 0 && (u32)(entry >> 32) == sid))
        return entry & 1;

    can_see = ksu_source_can_see_others_classify(&cacheable);
    if (sid != 0 && cacheable)
        atomic64_set(&ksu_domain_cache[sid % KSU_DOMAIN_CACHE_SIZE],
                     ((u64)sid << 32) | (can_see ? 1ULL : 0ULL));
    return can_see;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
static int ksu_task_setscheduler(struct task_struct *p, int policy,
                                 const struct sched_attr *attr)
#else
static int ksu_task_setscheduler(struct task_struct *p)
#endif
{
    ksu_task_setscheduler_fn original =
        (ksu_task_setscheduler_fn)ksu_task_setsched_hook.original;
    const struct cred *tcred;
    bool target_ksu;

    if (!READ_ONCE(ksu_task_setsched_hide_enabled) || !p)
        goto pass;

    tcred = get_task_cred(p);
    if (!tcred)
        goto pass;
    target_ksu = is_task_ksu_domain(tcred);
    put_cred(tcred);

    if (!target_ksu)
        goto pass;

    if (ksu_source_can_see_others())
        goto pass;

    return -ESRCH;

pass:
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    return original(p, policy, attr);
#else
    return original(p);
#endif
}

static int ksu_getprocattr(struct task_struct *p, const char *name, char **value)
{
    ksu_getprocattr_fn original = (ksu_getprocattr_fn)ksu_getprocattr_hook.original;
    const struct cred *tcred;
    bool target_ksu;

    if (!READ_ONCE(ksu_task_setsched_hide_enabled) || !p)
        goto pass;

    tcred = get_task_cred(p);
    if (!tcred)
        goto pass;
    target_ksu = is_task_ksu_domain(tcred);
    put_cred(tcred);

    if (!target_ksu)
        goto pass;

    if (ksu_source_can_see_others())
        goto pass;

    /* 文件类：看不见别家进程的来源按“没有这个文件”处理 */
    return -ENOENT;

pass:
    return original(p, name, value);
}

static int task_setsched_hide_feature_get(u64 *value)
{
    *value = READ_ONCE(ksu_task_setsched_hide_enabled) ? 1 : 0;
    return 0;
}

static int task_setsched_hide_feature_set(u64 value)
{
    bool enable = value != 0;

    WRITE_ONCE(ksu_task_setsched_hide_enabled, enable);
    pr_info("task_setsched_hide: set to %d\n", enable);
    return 0;
}

static const struct ksu_feature_handler task_setsched_hide_handler = {
    .feature_id = KSU_FEATURE_TASK_SETSCHED_HIDE,
    .name = "task_setsched_hide",
    .get_handler = task_setsched_hide_feature_get,
    .set_handler = task_setsched_hide_feature_set,
};

void __init ksu_task_setsched_hide_init(void)
{
    if (ksu_register_feature_handler(&task_setsched_hide_handler))
        pr_err("task_setsched_hide: failed to register feature handler\n");

    if (ksu_lsm_hook(&ksu_task_setsched_hook))
        pr_err("task_setsched_hide: failed to hook task_setscheduler\n");

    if (ksu_lsm_hook(&ksu_getprocattr_hook))
        pr_err("task_setsched_hide: failed to hook getprocattr\n");
}

void __exit ksu_task_setsched_hide_exit(void)
{
    ksu_unregister_feature_handler(KSU_FEATURE_TASK_SETSCHED_HIDE);
    ksu_lsm_unhook(&ksu_getprocattr_hook);
    ksu_lsm_unhook(&ksu_task_setsched_hook);
}
