#include <asm/barrier.h>
#include <linux/atomic.h>
#include <linux/kconfig.h>
#include <linux/percpu.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/types.h>
#include <linux/uidgid.h>
#include <linux/version.h>

#include "policy/allowlist.h"
#include "policy/perm_cache.h"

/*
 * 标记是 64 位，布局如下：
 *
 *   63..56  魔数（0x4B）
 *   55..52  格式版本（当前为 2）
 *   51      授权结论（1 = 允许）
 *   50      纪元位（代数每越过 2^18 次翻转一次）
 *   49..32  代数（18 位）
 *   31..0   uid
 *
 * 魔数与版本同时用于"占用判断"：只有全零或魔数+版本都匹配的槽位才允许写入，
 * 其他模块写进去的值一律当真、绝不覆盖，此时退回 per-CPU 缓存。
 */
#define KSU_PERM_MAGIC 0x4BU
#define KSU_PERM_FORMAT 2U
#define KSU_PERM_FORMAT_MASK 0xFU
#define KSU_PERM_ALLOWED_SHIFT 51
#define KSU_PERM_GEN_BITS 18
#define KSU_PERM_GEN_MASK ((1U << KSU_PERM_GEN_BITS) - 1U)
#define KSU_PERM_GEN_FIELD_MASK ((1U << (KSU_PERM_GEN_BITS + 1)) - 1U)
#define KSU_PERM_GEN_SHIFT 32

/*
 * 已按 GKI 源码核对 struct task_struct 与 android_kabi.h（aosp-mirror/kernel_common）：
 *
 *   android12-5.10 / android13-5.10 : reserved2..8，字段名 android_kabi_reservedN
 *                                    （1 号被 ANDROID_KABI_USE 的 pf_io_worker 占用）
 *   android13-5.15 / android14-5.15 : reserved1..8，字段名 android_kabi_reservedN
 *   android14-6.1                   : reserved3..8，字段名 android_kabi_reservedN
 *   android15-6.6                   : reserved2..8，字段名 android_kabi_reservedN
 *   android16-6.12                  : reserved1..8，但字段名改为 __kabi_reservedN
 *   android17-6.18                  : task_struct 已无 ANDROID_KABI_RESERVE 字段
 *
 * 因此 6.18 及以上不启用 kabi 路径，全部退回 per-CPU 缓存；其余版本按上表选择
 * 确实存在、且尽量靠后的槽位。构建时还可用 -DKSU_PERM_KABI_SLOT_DISABLE
 * 强制关闭 kabi 路径。
 */
#if IS_ENABLED(CONFIG_ANDROID_KABI_RESERVE) && !defined(KSU_PERM_KABI_SLOT_DISABLE) && \
    LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
#define KSU_PERM_KABI_CACHE 1
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#define KSU_PERM_KABI_FIELD __kabi_reserved8
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define KSU_PERM_KABI_FIELD android_kabi_reserved8
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
#define KSU_PERM_KABI_FIELD android_kabi_reserved6
#else
#define KSU_PERM_KABI_FIELD android_kabi_reserved4
#endif
#else
#define KSU_PERM_KABI_CACHE 0
#endif

static atomic_t ksu_perm_generation = ATOMIC_INIT(0);

void ksu_perm_cache_bump_generation(void)
{
    /*
     * 先建立屏障，保证调用者在白名单/开关上的改动先于代数递增可见；
     * 读者在重算前再执行一次 smp_mb()，因此"看到新代数"必然"看到新状态"。
     */
    smp_mb();
    atomic_inc(&ksu_perm_generation);
}

/*
 * 19 位字段 = 18 位代数 + 1 位纪元。计数器每越过 2^18 次，纪元位翻转，
 * 上一纪元写下的标记全部失配，必须重算；不会出现"代数回绕后旧标记又对上"
 * 的短周期 ABA。
 */
static __always_inline u32 ksu_perm_generation_bits(u32 counter)
{
    u32 gen = counter & KSU_PERM_GEN_MASK;
    u32 epoch = (counter >> KSU_PERM_GEN_BITS) & 1U;

    return (epoch << KSU_PERM_GEN_BITS) | gen;
}

static __always_inline u64 ksu_perm_marker_encode(uid_t uid, bool allowed, u32 generation)
{
    return ((u64)KSU_PERM_MAGIC << 56) | ((u64)KSU_PERM_FORMAT << 52) |
           ((u64)(allowed ? 1 : 0) << KSU_PERM_ALLOWED_SHIFT) |
           ((u64)ksu_perm_generation_bits(generation) << KSU_PERM_GEN_SHIFT) | (u64)(u32)uid;
}

static __always_inline bool ksu_perm_marker_decode(u64 marker, uid_t uid, u32 generation, bool *allowed)
{
    if ((marker >> 56) != KSU_PERM_MAGIC)
        return false;
    if (((marker >> 52) & KSU_PERM_FORMAT_MASK) != KSU_PERM_FORMAT)
        return false;
    if (((marker >> KSU_PERM_GEN_SHIFT) & KSU_PERM_GEN_FIELD_MASK) !=
        ksu_perm_generation_bits(generation))
        return false;
    if ((u32)marker != (u32)uid)
        return false;

    *allowed = (marker >> KSU_PERM_ALLOWED_SHIFT) & 1ULL;
    return true;
}

static __always_inline bool ksu_perm_marker_cacheable(uid_t uid)
{
    /*
     * uid 0 的结论取决于 SELinux 域（is_ksu_domain()），而域可以在 exec 时
     * 变化；uid 2000 的结论取决于祖先链和 shell_su_adb_only 开关。这两类
     * 调用都很少，直接走完整判定，避免留下任何可能陈旧的结论。
     */
    return uid != 0 && uid != 2000;
}

/*
 * per-CPU 槽位始终存在：它既是非 GKI 内核的替代方案，也是 kabi 槽位被其他
 * 模块占用时的退路。
 */
struct ksu_perm_cpu_cache {
    u64 marker;
};

static DEFINE_PER_CPU(struct ksu_perm_cpu_cache, ksu_perm_cache);

static __always_inline u64 ksu_perm_cpu_read(void)
{
    u64 marker;

    preempt_disable();
    marker = this_cpu_read(ksu_perm_cache.marker);
    preempt_enable();

    return marker;
}

static __always_inline void ksu_perm_cpu_write(u64 marker)
{
    preempt_disable();
    this_cpu_write(ksu_perm_cache.marker, marker);
    preempt_enable();
}

#if KSU_PERM_KABI_CACHE

static __always_inline u64 ksu_perm_marker_read(void)
{
    return current->KSU_PERM_KABI_FIELD;
}

static __always_inline bool ksu_perm_marker_is_ours(u64 marker)
{
    return (marker >> 56) == KSU_PERM_MAGIC &&
           ((marker >> 52) & KSU_PERM_FORMAT_MASK) == KSU_PERM_FORMAT;
}

static __always_inline bool ksu_perm_marker_claimable(u64 marker)
{
    return marker == 0 || ksu_perm_marker_is_ours(marker);
}

/*
 * 用 cmpxchg 回填：只有槽位仍保持我们读到的那个值时才写入。若其他模块在
 * 这中间抢写了该槽位，比较失败，本次不缓存，绝不覆盖别人的值。
 */
static __always_inline void ksu_perm_marker_write(u64 marker)
{
    u64 old = ksu_perm_marker_read();

    if (!ksu_perm_marker_claimable(old))
        return;

    atomic64_cmpxchg((atomic64_t *)&current->KSU_PERM_KABI_FIELD, old, marker);
}

#endif

/*
 * 代数与标记成对读取：先读代数、再读标记、再读一次代数，两次代数不一致说明
 * 中途发生过失效，重来。这样不会拿"旧代数的标记"配上"新读到的代数"。
 */
static __always_inline void ksu_perm_cpu_snapshot(u64 *marker, u32 *generation)
{
    u32 before, after;

    do {
        before = (u32)atomic_read(&ksu_perm_generation);
        *marker = ksu_perm_cpu_read();
        after = (u32)atomic_read(&ksu_perm_generation);
    } while (before != after);

    *generation = before;
}

#if KSU_PERM_KABI_CACHE
static __always_inline void ksu_perm_kabi_snapshot(u64 *marker, u32 *generation)
{
    u32 before, after;

    do {
        before = (u32)atomic_read(&ksu_perm_generation);
        *marker = ksu_perm_marker_read();
        after = (u32)atomic_read(&ksu_perm_generation);
    } while (before != after);

    *generation = before;
}
#endif

bool ksu_is_allow_uid_for_current_cached(uid_t uid)
{
    u32 generation;
    bool allowed;
    u64 marker;

#if KSU_PERM_KABI_CACHE
    ksu_perm_kabi_snapshot(&marker, &generation);
    if (ksu_perm_marker_claimable(marker)) {
        if (ksu_perm_marker_decode(marker, uid, generation, &allowed))
            return allowed;

        smp_mb();
        allowed = __ksu_is_allow_uid_for_current(uid);

        /*
         * 重算期间若发生失效，这次写下的标记必然立刻过期，直接跳过写入。
         */
        if (ksu_perm_marker_cacheable(uid) &&
            (u32)atomic_read(&ksu_perm_generation) == generation)
            ksu_perm_marker_write(ksu_perm_marker_encode(uid, allowed, generation));

        return allowed;
    }
    /*
     * 槽位已被其他模块占用：不改写它，退回 per-CPU 缓存。
     * 这是每个任务都会经过的只读判断，代价是一次 64 位读取。
     */
#endif

    ksu_perm_cpu_snapshot(&marker, &generation);
    if (ksu_perm_marker_decode(marker, uid, generation, &allowed))
        return allowed;

    smp_mb();
    allowed = __ksu_is_allow_uid_for_current(uid);

    if (ksu_perm_marker_cacheable(uid) &&
        (u32)atomic_read(&ksu_perm_generation) == generation)
        ksu_perm_cpu_write(ksu_perm_marker_encode(uid, allowed, generation));

    return allowed;
}
