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
#include "feature/domain_hide.h"
#include "feature/hide_policy.h"
#include "hook/lsm_hook.h"
#include "manager/manager_identity.h"
#include "policy/feature.h"
#include "selinux/selinux.h"

#include "klog.h" // IWYU pragma: keep

/*
 * 挂两个 LSM hook，共用同一套来源判定。
 *
 * - task_setscheduler（进程类）：目标是隐藏域进程（ksu / su / zygisk 及
 *   其可见性闭包后代），且来源是“看不见别家进程”的普通第三方应用时，
 *   返回 -ESRCH（无此进程），不进入 SELinux 判定，因此不产生 AVC。
 * - getprocattr（文件类）：读 /proc/<pid>/attr/ 这组标签文件（进程标签、
 *   带标签的进程列表 ps -Z 背后的读取）时，目标同样是隐藏域进程，来源
 *   同样看不见别家进程，就返回 -ENOENT（无此文件），不进判定、不产生 AVC。
 *   只有参数本身非法时才回 -EINVAL。
 * - 能看见别家进程的来源（uid < 10000 的系统身份/系统应用，以及管理器、
 *   root、ksu 域自身）：
 *   调用原 SELinux 钩子，照常走策略判定；若被拒绝，AVC 原文由用户态守护
 *   进程从内核日志抓取并写入 /data/adb 下的独立日志。
 *
 * 其它类别这次不处理。
 */
typedef int (*ksu_task_setscheduler_fn)(struct task_struct *p);
static int ksu_task_setscheduler(struct task_struct *p);

static struct ksu_lsm_hook ksu_task_setsched_hook =
    KSU_LSM_HOOK_INIT(task_setscheduler, "selinux_task_setscheduler",
                      ksu_task_setscheduler, 0);

typedef int (*ksu_getprocattr_fn)(struct task_struct *p, const char *name, char **value);
static int ksu_getprocattr(struct task_struct *p, const char *name, char **value);

static struct ksu_lsm_hook ksu_getprocattr_hook =
    KSU_LSM_HOOK_INIT(getprocattr, "selinux_getprocattr", ksu_getprocattr, 0);

static bool ksu_task_setsched_hide_enabled __read_mostly = true;

/*
 * 来源判定统一按 uid，不再使用域字符串白名单：
 *   root / 管理器 / ksu 域任务        -> 能看见
 *   uid >= 10000 的普通应用           -> 看不见（返回 ESRCH/ENOENT）
 *   uid < 10000 的系统身份/系统应用   -> 能看见
 * 结果只依赖 uid 与内核身份，不缓存，避免 SID 与 uid 分类不一致。
 */
static bool ksu_source_can_see_others_classify(bool *cacheable)
{
    *cacheable = false;
    return !ksu_hide_source_is_app();
}

/*
 * 判定结果按 SID 缓存，避免在 sched_setscheduler / getprocattr 热路径上
 * 反复做 security_secid_to_secctx 的字符串分配与解析（可观测的额外时延）。
 *
 * SID 在策略生命周期内稳定（与 selinux.c 里缓存的 SID 前提相同），
 * 把 (sid, 结果) 打包成一个 64 位值原子读写：要么整对有效，要么当未命中。
 */
#define KSU_DOMAIN_CACHE_SIZE 8
#define KSU_DOMAIN_CACHE_GEN_BITS 24
#define KSU_DOMAIN_CACHE_GEN_MASK ((1ULL << KSU_DOMAIN_CACHE_GEN_BITS) - 1)
#define KSU_DOMAIN_CACHE_VALID (1ULL << 1)
#define KSU_DOMAIN_CACHE_RESULT (1ULL << 0)

static atomic64_t ksu_domain_cache[KSU_DOMAIN_CACHE_SIZE];

static bool ksu_source_can_see_others(void)
{
    u32 sid = ksu_current_sid();
    u32 generation = ksu_selinux_current_policy_generation();
    u64 entry = 0;
    bool can_see, cacheable;

    if (current_uid().val == 0 || is_manager() || is_task_ksu_domain(current_cred()))
        return true;

    if (likely(sid != 0))
        entry = atomic64_read(&ksu_domain_cache[sid % KSU_DOMAIN_CACHE_SIZE]);
    if (likely(sid != 0 && (u32)(entry >> 32) == sid && (entry & KSU_DOMAIN_CACHE_VALID) &&
               ((entry >> 8) & KSU_DOMAIN_CACHE_GEN_MASK) == generation))
        return entry & KSU_DOMAIN_CACHE_RESULT;

    can_see = ksu_source_can_see_others_classify(&cacheable);
    if (sid != 0 && cacheable)
        atomic64_set(&ksu_domain_cache[sid % KSU_DOMAIN_CACHE_SIZE],
                     ((u64)sid << 32) |
                         ((generation & KSU_DOMAIN_CACHE_GEN_MASK) << 8) |
                         KSU_DOMAIN_CACHE_VALID | (can_see ? KSU_DOMAIN_CACHE_RESULT : 0ULL));
    return can_see;
}

static int ksu_task_setscheduler(struct task_struct *p)
{
    ksu_task_setscheduler_fn original =
        (ksu_task_setscheduler_fn)ksu_task_setsched_hook.original;
    const struct cred *tcred;
    bool target_ksu;

    if (!p)
        goto pass;
    /* 进程自身永远可见：App 启动/线程调度会操作自己，不能被自己挡住。 */
    if (same_thread_group(p, current))
        goto pass;
    /* 系统身份不参与这套过滤，直接走原钩子。 */
    if (!ksu_hide_source_is_app())
        goto pass;
    if (ksu_domain_hide_blocks_task(p, KSU_DOMAIN_HIDE_TASKS))
        return -ESRCH;
    if (!READ_ONCE(ksu_task_setsched_hide_enabled))
        goto pass;

    tcred = get_task_cred(p);
    if (!tcred)
        goto pass;
    target_ksu = is_task_hidden_domain_slow(tcred);
    put_cred(tcred);

    if (!target_ksu)
        goto pass;

    if (ksu_source_can_see_others())
        goto pass;

    return -ESRCH;

pass:
    return original(p);
}

static int ksu_getprocattr(struct task_struct *p, const char *name, char **value)
{
    ksu_getprocattr_fn original = (ksu_getprocattr_fn)ksu_getprocattr_hook.original;
    const struct cred *tcred;
    bool target_ksu;

    if (!p)
        goto pass;
    /*
     * 自身永远可见：selinux_android_setcontext() 里的 getcon() 会读
     * /proc/self/attr/current，任何情况下都不能返回 ENOENT。
     */
    if (same_thread_group(p, current))
        goto pass;
    /* 系统身份不参与这套过滤，直接走原钩子。 */
    if (!ksu_hide_source_is_app())
        goto pass;
    if (ksu_domain_hide_blocks_task(p, KSU_DOMAIN_HIDE_PROC_ATTR))
        return -ENOENT;
    if (!READ_ONCE(ksu_task_setsched_hide_enabled))
        goto pass;

    tcred = get_task_cred(p);
    if (!tcred)
        goto pass;
    target_ksu = is_task_hidden_domain_slow(tcred);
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
    if (ksu_lsm_hook(&ksu_task_setsched_hook)) {
        pr_err("task_setsched_hide: failed to hook task_setscheduler\n");
        return;
    }

    if (ksu_lsm_hook(&ksu_getprocattr_hook)) {
        pr_err("task_setsched_hide: failed to hook getprocattr\n");
        ksu_lsm_unhook(&ksu_task_setsched_hook);
        return;
    }

    if (ksu_register_feature_handler(&task_setsched_hide_handler)) {
        pr_err("task_setsched_hide: failed to register feature handler\n");
        ksu_lsm_unhook(&ksu_getprocattr_hook);
        ksu_lsm_unhook(&ksu_task_setsched_hook);
    }
}

void __exit ksu_task_setsched_hide_exit(void)
{
    ksu_unregister_feature_handler(KSU_FEATURE_TASK_SETSCHED_HIDE);
    ksu_lsm_unhook(&ksu_getprocattr_hook);
    ksu_lsm_unhook(&ksu_task_setsched_hook);
}
