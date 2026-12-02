#include "selinux.h"
#include "linux/atomic.h"
#include "linux/cred.h"
#include "linux/err.h"
#include "linux/errno.h"
#include "linux/kernel.h"
#include "linux/rcupdate.h"
#include "linux/sched.h"
#include "linux/string.h"
#include "objsec.h"
#include <security.h>
#include "linux/version.h"
#include "klog.h" // IWYU pragma: keep
#include "ksu.h"

/*
 * SID 快速缓存开关。默认开启；编译为 0 时不保存任何 SID 缓存，相关判定
 * 退回按上下文类型字符串比较（功能正确，只是更慢）。RCU/原子路径上的
 * 祖先闭包判定无法做 secctx 转换，关闭缓存时只能按“未缓存”处理。
 */
#ifndef KSU_SELINUX_SID_CACHE
#define KSU_SELINUX_SID_CACHE 1
#endif

/*
 * Cached SID values for frequently checked contexts.
 * These are resolved once at init and used for fast u32 comparison
 * instead of expensive string operations on every check.
 *
 * A value of 0 means "no cached SID is available" for that context.
 * This covers both the initial "not yet cached" state and any case
 * where resolving the SID (e.g. via security_secctx_to_secid) failed.
 * In all such cases we intentionally fall back to the slower
 * string-based comparison path; this degrades performance only and
 * does not cause a functional failure.
 */
static u32 cached_su_sid __read_mostly = 0;
static u32 cached_root_su_sid __read_mostly __maybe_unused = 0;
static u32 cached_zygote_sid __read_mostly = 0;
static u32 cached_init_sid __read_mostly = 0;
static u32 cached_adbd_sid __read_mostly = 0;
/*
 * Zygisk Next 的守护进程域由外部模块提供，类型名随版本变化，因此这里只做
 * 已知上下文的 SID 缓存；未知变体在 is_task_hidden_domain() 里按类型前缀
 * "zygisk" 兜底。
 */
static const char *const hidden_daemon_contexts[] __maybe_unused = {
    "u:r:zygisk:s0",
    "u:r:zygiskd:s0",
    "u:r:zygisk_64:s0",
    "u:r:zygisk32:s0",
    "u:r:zygisk64:s0",
};
static u32 cached_hidden_daemon_sids[ARRAY_SIZE(hidden_daemon_contexts)] __read_mostly __maybe_unused;
u32 ksu_file_sid __read_mostly = 0;
static atomic_t ksu_selinux_policy_generation = ATOMIC_INIT(0);

#if KSU_SELINUX_SID_CACHE
/*
 * 建立缓存时的 live policy 指针。非 KSU 发起的 load_policy 会替换
 * selinux_state.policy，SID 编号随之改变；在缓存重建完成前必须视为失效，
 * 否则旧的 cached_su_sid 可能恰好等于某个普通 App 的新 SID，被误判成 ksu
 * 域（例如 setprocattr 硬拦截返回 -EINVAL，导致 App 启动失败）。
 */
static struct selinux_policy *cached_policy_ptr __read_mostly;

/*
 * 纯指针比较，不解引用，可在 RCU/原子上下文使用。
 * 只有“缓存指针 == 当前 live policy”时才允许信任各 cached_*_sid。
 */
static bool sid_cache_policy_current(void)
{
    struct selinux_policy *policy = rcu_dereference_raw(selinux_state.policy);
    struct selinux_policy *cached = smp_load_acquire(&cached_policy_ptr);

    return cached && policy && cached == policy;
}
#endif

/*
 * 前缀兜底命中的“未知 zygisk 变体”域：首次见到时记下 SID，之后祖先闭包
 * 的 cached 快速判定也能命中。条目编码为 (generation << 32 | sid)，策略
 * 重载后 generation 变化，旧条目自动失效，不会误伤新策略里的其它进程。
 */
#define KSU_HIDDEN_SID_DYNAMIC_MAX 16
static atomic64_t cached_dynamic_hidden_sids[KSU_HIDDEN_SID_DYNAMIC_MAX];

static bool __maybe_unused hidden_sid_dynamic_cached(u32 sid, u32 generation)
{
    int i;

    if (!sid)
        return false;
    for (i = 0; i < KSU_HIDDEN_SID_DYNAMIC_MAX; i++) {
        u64 value = atomic64_read(&cached_dynamic_hidden_sids[i]);

        if (value && (u32)(value >> 32) == generation && (u32)value == sid)
            return true;
    }
    return false;
}

static void hidden_sid_dynamic_remember(u32 sid, u32 generation)
{
    u64 want;
    int i;

    if (!sid)
        return;
    want = ((u64)generation << 32) | sid;
    for (i = 0; i < KSU_HIDDEN_SID_DYNAMIC_MAX; i++) {
        u64 cur = atomic64_read(&cached_dynamic_hidden_sids[i]);

        if (cur == want)
            return;
        /* 空槽或旧世代条目可直接覆盖；并发冲突则留待下次重试 */
        if (!cur || (u32)(cur >> 32) != generation) {
            atomic64_cmpxchg(&cached_dynamic_hidden_sids[i], cur, want);
            return;
        }
    }
}

void ksu_selinux_policy_changed(u32 generation)
{
    atomic_set(&ksu_selinux_policy_generation, generation);
}

u32 ksu_selinux_current_policy_generation(void)
{
    return atomic_read(&ksu_selinux_policy_generation);
}

static int transive_to_domain(const char *domain, struct cred *cred, bool clear_exec_sid)
{
    u32 sid = 0;
    int error;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    struct task_security_struct *tsec;
#else
    struct cred_security_struct *tsec;
#endif
    tsec = selinux_cred(cred);
    if (!tsec) {
        pr_err("tsec == NULL!\n");
        return -1;
    }
    error = security_secctx_to_secid(domain, strlen(domain), &sid);
    if (error) {
        pr_info("security_secctx_to_secid %s -> sid: %d, error: %d\n", domain, sid, error);
    }
    if (!error) {
        tsec->sid = sid;
        tsec->create_sid = 0;
        tsec->keycreate_sid = 0;
        tsec->sockcreate_sid = 0;
        if (clear_exec_sid) {
            tsec->exec_sid = 0;
        }
    }
    return error;
}

void setup_selinux(const char *domain, struct cred *cred)
{
    if (transive_to_domain(domain, cred, false)) {
        pr_err("transive domain failed.\n");
        return;
    }
}

void setup_ksu_cred(void)
{
    if (transive_to_domain(KERNEL_SU_CONTEXT, ksu_cred, false)) {
        pr_err("setup ksu cred failed.\n");
    }
}

void setenforce(bool enforce)
{
#ifdef CONFIG_SECURITY_SELINUX_DEVELOP
    selinux_state.enforcing = enforce;
#endif
}

bool getenforce(void)
{
#ifdef CONFIG_SECURITY_SELINUX_DISABLE
    if (selinux_state.disabled) {
        return false;
    }
#endif

#ifdef CONFIG_SECURITY_SELINUX_DEVELOP
    return selinux_state.enforcing;
#else
    return true;
#endif
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 14, 0)
struct lsm_context {
    char *context;
    u32 len;
};

static int __security_secid_to_secctx(u32 secid, struct lsm_context *cp)
{
    return security_secid_to_secctx(secid, &cp->context, &cp->len);
}
static void __security_release_secctx(struct lsm_context *cp)
{
    security_release_secctx(cp->context, cp->len);
}
#else
#define __security_secid_to_secctx security_secid_to_secctx
#define __security_release_secctx security_release_secctx
#endif

/*
 * Initialize cached SID values for frequently checked SELinux contexts.
 * Called once after SELinux policy is loaded (post-fs-data).
 * This eliminates expensive string comparisons in hot paths.
 */
static void cache_sid_values(void)
{
#if KSU_SELINUX_SID_CACHE
    int err;
    int i;

    /* 先声明缓存失效，全部 SID 就绪后再发布 policy 指针（release 语义）。 */
    smp_store_release(&cached_policy_ptr, NULL);

    err = security_secctx_to_secid(KERNEL_SU_CONTEXT, strlen(KERNEL_SU_CONTEXT), &cached_su_sid);
    if (err) {
        pr_warn("Failed to cache kernel su domain SID: %d\n", err);
        cached_su_sid = 0;
    } else {
        pr_info("Cached su SID: %u\n", cached_su_sid);
    }

    err = security_secctx_to_secid(KERNEL_SU_SU_CONTEXT, strlen(KERNEL_SU_SU_CONTEXT),
                                   &cached_root_su_sid);
    if (err) {
        pr_info("Failed to cache root su SID (not present in policy): %d\n", err);
        cached_root_su_sid = 0;
    } else {
        pr_info("Cached root su SID: %u\n", cached_root_su_sid);
    }

    err = security_secctx_to_secid(ZYGOTE_CONTEXT, strlen(ZYGOTE_CONTEXT), &cached_zygote_sid);
    if (err) {
        pr_warn("Failed to cache zygote SID: %d\n", err);
        cached_zygote_sid = 0;
    } else {
        pr_info("Cached zygote SID: %u\n", cached_zygote_sid);
    }

    err = security_secctx_to_secid(INIT_CONTEXT, strlen(INIT_CONTEXT), &cached_init_sid);
    if (err) {
        pr_warn("Failed to cache init SID: %d\n", err);
        cached_init_sid = 0;
    } else {
        pr_info("Cached init SID: %u\n", cached_init_sid);
    }

    err = security_secctx_to_secid(ADBD_CONTEXT, strlen(ADBD_CONTEXT), &cached_adbd_sid);
    if (err) {
        pr_warn("Failed to cache adbd SID: %d\n", err);
        cached_adbd_sid = 0;
    } else {
        pr_info("Cached adbd SID: %u\n", cached_adbd_sid);
    }

    err = security_secctx_to_secid(KSU_FILE_CONTEXT, strlen(KSU_FILE_CONTEXT), &ksu_file_sid);
    if (err) {
        pr_warn("Failed to cache ksu_file SID: %d\n", err);
        ksu_file_sid = 0;
    } else {
        pr_info("Cached ksu_file SID: %u\n", ksu_file_sid);
    }

    for (i = 0; i < ARRAY_SIZE(hidden_daemon_contexts); i++) {
        err = security_secctx_to_secid(hidden_daemon_contexts[i], strlen(hidden_daemon_contexts[i]),
                                       &cached_hidden_daemon_sids[i]);
        if (err) {
            cached_hidden_daemon_sids[i] = 0;
            pr_info("Hidden daemon context %s not present: %d\n", hidden_daemon_contexts[i], err);
        } else {
            pr_info("Cached hidden daemon SID %s: %u\n", hidden_daemon_contexts[i],
                    cached_hidden_daemon_sids[i]);
        }
    }

    smp_store_release(&cached_policy_ptr, rcu_dereference_raw(selinux_state.policy));
#else
    /* 缓存关闭：不做任何缓存，判定走按上下文类型字符串比较。 */
#endif
}

void cache_sid(void)
{
    ksu_selinux_policy_changed(0);
    cache_sid_values();
}

/*
 * SELinux 策略在运行期被替换（越狱/迟载入的 sepolicy 批次）后，sidtab 的
 * 数字 SID 可能不再对应原来的上下文。这里先把全部缓存清零：清窗期内各判定
 * 自动退回字符串比较（fail-open，不会把普通文件误判成 ksu/ksu_file），
 * 等策略替换完成后再用新策略重算。
 */
void ksu_sid_cache_invalidate(void)
{
#if KSU_SELINUX_SID_CACHE
    int i;

    smp_store_release(&cached_policy_ptr, NULL);
    WRITE_ONCE(cached_su_sid, 0);
    WRITE_ONCE(cached_root_su_sid, 0);
    WRITE_ONCE(cached_zygote_sid, 0);
    WRITE_ONCE(cached_init_sid, 0);
    WRITE_ONCE(cached_adbd_sid, 0);
    WRITE_ONCE(ksu_file_sid, 0);
    for (i = 0; i < ARRAY_SIZE(cached_hidden_daemon_sids); i++)
        WRITE_ONCE(cached_hidden_daemon_sids[i], 0);
#endif
}

void ksu_sid_cache_refresh(void)
{
    cache_sid_values();
}

static bool sid_context_type_matches(const char *context, size_t len, const char *name, bool prefix);

#if !KSU_SELINUX_SID_CACHE
/*
 * 缓存关闭时的慢速等价实现：把 SID 转成上下文再比较类型字段。
 * 仅用于进程上下文的判定；RCU/原子路径不会走到这里（见各调用点的守卫）。
 */
static bool sid_matches_context_type(u32 sid, const char *name)
{
    struct lsm_context ctx;
    bool result;

    if (!sid || !name)
        return false;
    if (__security_secid_to_secctx(sid, &ctx))
        return false;
    result = sid_context_type_matches(ctx.context, ctx.len, name, false);
    __security_release_secctx(&ctx);
    return result;
}
#endif

/*
 * Fast path: compare task's SID directly against cached value.
 * Falls back to string comparison if cache is not initialized.
 */
static bool is_sid_match(const struct cred *cred, u32 cached_sid, const char *fallback_context)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    const struct task_security_struct *tsec;
#else
    const struct cred_security_struct *tsec;
#endif

    if (!cred)
        return false;
#if KSU_SELINUX_SID_CACHE
    /*
     * 缓存-only：该函数会被 task_kill 等 RCU 路径间接调用，绝不能在这里
     * 做 secctx 转换/分配。缓存未就绪时视为“不匹配”。
     */
    (void)fallback_context;
    if (!sid_cache_policy_current())
        return false;
    tsec = selinux_cred(cred);
    if (!tsec)
        return false;
    return cached_sid != 0 && tsec->sid == cached_sid;
#else
    (void)cached_sid;
    tsec = selinux_cred(cred);
    if (!tsec)
        return false;
    return sid_matches_context_type(tsec->sid, fallback_context);
#endif
}

bool is_sid_ksu(u32 sid)
{
    /*
     * 缓存-only：inode/task 判定路径上不允许做 secctx 转换或分配。
     * 策略替换后旧 SID 可能碰撞到普通 App，必须先校验缓存仍对应当前
     * live policy，否则 fail-open（由调用方走字符串兜底）。
     */
#if KSU_SELINUX_SID_CACHE
    return sid != 0 && sid_cache_policy_current() && cached_su_sid != 0 && sid == cached_su_sid;
#else
    return sid != 0 && sid_matches_context_type(sid, KERNEL_SU_DOMAIN);
#endif
}

/*
 * 只比较“类型”字段（u:r:<type>:...）。
 *
 * ksu 域的 SID 可能带不同的 MLS/MCS 类别（例如 u:r:ksu:s0:c0），数值上不再是
 * cached_su_sid，但进程域仍然等于 ksu。域切换闸门必须按类型判定，否则可通过
 * 追加类别绕过。
 */
static bool sid_context_type_matches(const char *context, size_t len, const char *name, bool prefix)
{
    const char *p;
    const char *end;
    const char *type = NULL;
    size_t type_len = 0;
    size_t name_len;
    int field = 0;

    if (!context || !len || !name)
        return false;
    p = context;
    end = context + len;

    while (p < end) {
        const char *q = p;

        while (q < end && *q != ':')
            q++;
        field++;
        if (field == 3) {
            type = p;
            type_len = (size_t)(q - p);
            break;
        }
        if (q >= end)
            break;
        p = q + 1;
    }

    name_len = strlen(name);
    if (!type || !name_len)
        return false;
    if (prefix)
        return type_len >= name_len && !memcmp(type, name, name_len);
    return type_len == name_len && !memcmp(type, name, name_len);
}

static bool sid_context_type_is_ksu(const char *context, size_t len)
{
    return sid_context_type_matches(context, len, KERNEL_SU_DOMAIN, false);
}

bool is_sid_ksu_type(u32 sid)
{
    struct lsm_context ctx;
    bool result;

    if (is_sid_ksu(sid))
        return true;
    if (!sid)
        return false;
    if (__security_secid_to_secctx(sid, &ctx))
        return false;
    result = sid_context_type_is_ksu(ctx.context, ctx.len);
    __security_release_secctx(&ctx);
    return result;
}

/*
 * 目标 SID 是否属于 ksu / su / 隐藏守护域。
 *
 * setprocattr 硬拦截专用：命中时必须直接 -EINVAL，绝不能回落原生实现。
 * 因为 KSU 策略对所有 domain 放行了 ksu 域，回落原生等于把提权入口交出去。
 * 这里先做无分配的缓存比较，未命中再按上下文类型字符串判定（进程上下文）。
 */
bool is_sid_hidden_type(u32 sid)
{
    struct lsm_context ctx;
    bool result;
#if KSU_SELINUX_SID_CACHE
    int i;

    if (!sid)
        return false;
    if (sid_cache_policy_current()) {
        if (cached_su_sid && sid == cached_su_sid)
            return true;
        if (cached_root_su_sid && sid == cached_root_su_sid)
            return true;
        for (i = 0; i < ARRAY_SIZE(cached_hidden_daemon_sids); i++) {
            if (cached_hidden_daemon_sids[i] && sid == cached_hidden_daemon_sids[i])
                return true;
        }
    }
#else
    if (!sid)
        return false;
#endif
    if (__security_secid_to_secctx(sid, &ctx))
        return false;
    result = sid_context_type_matches(ctx.context, ctx.len, KERNEL_SU_DOMAIN, false) ||
             sid_context_type_matches(ctx.context, ctx.len, KERNEL_SU_SU_DOMAIN, false) ||
             sid_context_type_matches(ctx.context, ctx.len, "zygisk", true);
    __security_release_secctx(&ctx);
    return result;
}

bool is_task_ksu_type(const struct cred *cred)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    const struct task_security_struct *tsec;
#else
    const struct cred_security_struct *tsec;
#endif

    if (!cred)
        return false;
    tsec = selinux_cred(cred);
    return tsec && is_sid_ksu_type(tsec->sid);
}

bool ksu_inode_is_ksu(const struct inode *inode)
{
    struct inode_security_struct *security;

    if (!inode)
        return false;
    security = ksu_selinux_inode(inode);
    if (IS_ERR(security) || !security)
        return false;
    return is_sid_ksu(security->sid);
}

/* 文件标签 ksu_file：与进程域 ksu 是两回事，路径别名下用它对整个 inode 兜底 */
bool ksu_inode_is_ksu_file(const struct inode *inode)
{
    struct inode_security_struct *security;
    u32 sid = READ_ONCE(ksu_file_sid);

    if (!inode || !sid)
        return false;
    security = ksu_selinux_inode(inode);
    if (IS_ERR(security) || !security)
        return false;
    return security->sid == sid;
}

bool is_task_ksu_domain(const struct cred *cred)
{
    return is_sid_match(cred, cached_su_sid, KERNEL_SU_CONTEXT);
}

/*
 * 迟载入守护进程/avclogd 从 adb root shell 继承 u:r:su:s0，不在 ksu 域内。
 * 它们同样是 ksu 的常驻进程，必须按 ksu 目标一并隐藏；只做一次缓存的 SID
 * 比较，保证 /proc 热路径不引入可观测时延。
 */
bool is_task_su_domain(const struct cred *cred)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    const struct task_security_struct *tsec;
#else
    const struct cred_security_struct *tsec;
#endif

    if (!cred)
        return false;
    tsec = selinux_cred(cred);
    if (!tsec)
        return false;
#if KSU_SELINUX_SID_CACHE
    if (!cached_root_su_sid || !sid_cache_policy_current())
        return false;
    return tsec->sid == cached_root_su_sid;
#else
    return sid_matches_context_type(tsec->sid, KERNEL_SU_SU_CONTEXT);
#endif
}

bool is_task_ksu_or_su_domain(const struct cred *cred)
{
    return is_task_ksu_domain(cred) || is_task_su_domain(cred);
}

/*
 * su 域常驻守护进程：只有 uid==0 才按隐藏目标处理。
 * 普通应用即使运行期继承了 su 标签（迟载入/越狱流程），也不能被当成隐藏域，
 * 否则 App 启动阶段读取 /proc/self/attr/current 会被误挡。
 */
bool is_task_su_daemon(const struct cred *cred)
{
    return cred && cred->uid.val == 0 && is_task_su_domain(cred);
}

/*
 * 仅使用已缓存 SID 的快速判定，可安全用于 RCU 临界区或祖先遍历。
 * 注意：这里不包含 u:r:su:s0，su 守护进程只在其作为“被访问目标”时单独判定，
 * 避免带 su 标签的 zygote 通过祖先闭包把所有 App 一起判成隐藏域。
 */
bool is_task_hidden_domain_cached(const struct cred *cred)
{
#if KSU_SELINUX_SID_CACHE
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    const struct task_security_struct *tsec;
#else
    const struct cred_security_struct *tsec;
#endif
    u32 sid;
    int i;

    if (!cred)
        return false;
    if (!sid_cache_policy_current())
        return false;
    tsec = selinux_cred(cred);
    if (!tsec)
        return false;
    sid = tsec->sid;
    if (cached_su_sid && sid == cached_su_sid)
        return true;
    for (i = 0; i < ARRAY_SIZE(cached_hidden_daemon_sids); i++) {
        if (cached_hidden_daemon_sids[i] && sid == cached_hidden_daemon_sids[i])
            return true;
    }
    return hidden_sid_dynamic_cached(sid, ksu_selinux_current_policy_generation());
#else
    (void)cred;
    /* 缓存关闭：RCU/原子路径不允许 secctx 转换，按未缓存处理。 */
    return false;
#endif
}

/*
 * RCU 安全：只使用已缓存的 SID/动态缓存。task_kill 等原子路径会走到这里，
 * 不能在函数内做 secctx 转换/分配。未知 root 域的进程名兜底由调用方完成。
 */
bool is_task_hidden_domain(const struct cred *cred)
{
    if (!cred)
        return false;
    return is_task_hidden_domain_cached(cred);
}

/*
 * 慢路径：允许 secctx 转换并学习未知 zygisk 变体的 SID。只允许在进程
 * 上下文（getprocattr、调度设置等）调用，不能用于 RCU/原子路径。
 */
bool is_task_hidden_domain_slow(const struct cred *cred)
{
    struct lsm_context ctx;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    const struct task_security_struct *tsec;
#else
    const struct cred_security_struct *tsec;
#endif
    u32 sid;
    bool hidden;

    if (!cred)
        return false;
    if (is_task_hidden_domain_cached(cred))
        return true;
    if (cred->uid.val != 0)
        return false;
    tsec = selinux_cred(cred);
    if (!tsec)
        return false;
    sid = tsec->sid;
    if (!sid || __security_secid_to_secctx(sid, &ctx))
        return false;
    hidden = sid_context_type_matches(ctx.context, ctx.len, KERNEL_SU_DOMAIN, true) ||
             sid_context_type_matches(ctx.context, ctx.len, KERNEL_SU_SU_DOMAIN, false) ||
             sid_context_type_matches(ctx.context, ctx.len, "zygisk", true);
    if (hidden)
        hidden_sid_dynamic_remember(sid, ksu_selinux_current_policy_generation());
    __security_release_secctx(&ctx);
    return hidden;
}

bool is_ksu_domain(void)
{
    return is_task_ksu_domain(current_cred());
}

bool is_zygote(const struct cred *cred)
{
    return is_sid_match(cred, cached_zygote_sid, ZYGOTE_CONTEXT);
}

bool is_init(const struct cred *cred)
{
    return is_sid_match(cred, cached_init_sid, INIT_CONTEXT);
}

bool is_adbd(const struct cred *cred)
{
    return is_sid_match(cred, cached_adbd_sid, ADBD_CONTEXT);
}

u32 ksu_current_sid(void)
{
    return current_sid();
}

int ksu_current_domain_type(char *buf, size_t size)
{
    struct lsm_context ctx;
    const char *role_end;
    const char *type_start;
    const char *level_start;
    size_t type_len;
    int rc = 0;

    if (!buf || !size)
        return -EINVAL;
    if (__security_secid_to_secctx(current_sid(), &ctx))
        return -EINVAL;

    role_end = strchr(ctx.context, ':');
    type_start = role_end ? strchr(role_end + 1, ':') : NULL;
    level_start = type_start ? strchr(type_start + 1, ':') : NULL;
    if (!level_start) {
        rc = -EINVAL;
        goto out;
    }

    type_len = (size_t)(level_start - (type_start + 1));
    if (type_len >= size) {
        rc = -ERANGE;
        goto out;
    }
    memcpy(buf, type_start + 1, type_len);
    buf[type_len] = '\0';

out:
    __security_release_secctx(&ctx);
    return rc;
}

void escape_to_root_for_adb_root(void)
{
    struct cred *cred = prepare_creds();
    if (!cred) {
        pr_err("Failed to prepare adbd's creds!\n");
        return;
    }

    if (transive_to_domain(KERNEL_SU_CONTEXT, cred, true)) {
        pr_err("transive domain failed.\n");
        abort_creds(cred);
        return;
    }
    commit_creds(cred);
}
