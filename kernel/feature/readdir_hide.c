// SPDX-License-Identifier: GPL-2.0
/*
 * /proc 根目录的 readdir 过滤（VFS 层）。
 *
 * 之前只在 getdents syscall 表上过滤，io_uring 的 IORING_OP_GETDENTS 直接走
 * iterate_dir()，绕过了 syscall 钩子。这里把过滤下沉到 VFS：替换
 * proc_root_operations.iterate_shared，在迭代期间把 dir_context->actor 换成
 * 我们的回调，隐藏 PID 条目直接跳过。getdents 与 io_uring 两条路都被覆盖。
 *
 * 性能约定：不新增 syscall 钩子；只在模块 init 解析一次符号，运行期零
 * kallsyms。只在 /proc 根目录迭代时生效，其它文件系统/目录完全不受影响。
 *
 * dir_context 的 actor 与原回调通过“每个任务一个槽位”的表关联：actor 回调
 * 必须用同一个 ctx 指针调用原回调（getdents 会 container_of(ctx)），因此
 * 不能复制 ctx，只能用 (current, ctx) 找回原始 actor。
 */

#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>

#include "feature/domain_hide.h"
#include "feature/hide_policy.h"
#include "feature/hide_syms.h"
#include "feature/readdir_hide.h"
#include "hook/patch_memory.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep

#define KSU_READDIR_TRAMP_MAX 32

struct ksu_readdir_tramp {
    struct task_struct *task;
    struct dir_context *ctx;
    filldir_t orig_actor;
};

static struct ksu_readdir_tramp ksu_readdir_tramps[KSU_READDIR_TRAMP_MAX];
static DEFINE_SPINLOCK(ksu_readdir_lock);

typedef int (*ksu_iterate_fn)(struct file *, struct dir_context *);

/*
 * filldir 回调在不同内核上不一样：
 *   5.10–6.x：int 返回，dir_emit 用 "actor(...) == 0" 判定继续；
 *   较新内核：bool 返回，dir_emit 直接把 actor 结果当返回值。
 * 用成员类型推导返回值类型，避免写死版本边界；继续值也按类型选择。
 */
typedef typeof(((struct dir_context *)0)->actor((struct dir_context *)0, (const char *)0, 0,
                                                (loff_t)0, (u64)0, 0U)) ksu_filldir_ret_t;

static ksu_filldir_ret_t ksu_dir_continue(void)
{
    return __builtin_types_compatible_p(ksu_filldir_ret_t, bool) ? (ksu_filldir_ret_t)1
                                                                 : (ksu_filldir_ret_t)0;
}

static ksu_iterate_fn ksu_orig_root_iterate;
static ksu_iterate_fn *ksu_root_iterate_slot;

/*
 * 通过函数指针调用原始回调；间接调用点所在函数标记 __nocfi 并 noinline，
 * 避免把未校验的间接调用内联进被 CFI 检查的函数。
 */
static noinline int __nocfi ksu_call_iterate(ksu_iterate_fn iterate, struct file *file,
                                             struct dir_context *ctx)
{
    return iterate(file, ctx);
}

static noinline ksu_filldir_ret_t __nocfi ksu_call_actor(filldir_t actor, struct dir_context *ctx,
                                                         const char *name, int namlen,
                                                         loff_t offset, u64 ino, unsigned int d_type)
{
    return actor(ctx, name, namlen, offset, ino, d_type);
}

/* "/proc" 根目录里纯数字的条目就是 pid */
static bool ksu_name_is_hidden_pid(const char *name, size_t len)
{
    unsigned long nr = 0;
    size_t i;

    if (!name || !len)
        return false;
    for (i = 0; i < len; i++) {
        if (name[i] < '0' || name[i] > '9' || nr > 10000000)
            return false;
        nr = nr * 10 + (unsigned long)(name[i] - '0');
    }
    if (!nr || nr > INT_MAX)
        return false;
    return ksu_domain_hide_proc_pid_hidden((pid_t)nr);
}

static ksu_filldir_ret_t ksu_root_actor(struct dir_context *ctx, const char *name, int namlen,
                                        loff_t offset, u64 ino, unsigned int d_type)
{
    struct ksu_readdir_tramp *tramp = NULL;
    filldir_t orig;
    int i;

    for (i = 0; i < KSU_READDIR_TRAMP_MAX; i++) {
        if (READ_ONCE(ksu_readdir_tramps[i].task) == current &&
            READ_ONCE(ksu_readdir_tramps[i].ctx) == ctx) {
            tramp = &ksu_readdir_tramps[i];
            break;
        }
    }
    /* 找不到对应槽位时理论不可达；跳过该条而不是调用错误函数 */
    if (!tramp)
        return ksu_dir_continue();

    if (namlen > 0 && ksu_name_is_hidden_pid(name, (size_t)namlen))
        return ksu_dir_continue(); /* 隐藏：不交给原 actor，迭代继续 */

    /* /proc/sched_debug 会打印 runnable task 的 comm+pid，连同目录项一起隐藏 */
    if (namlen == 11 && !memcmp(name, "sched_debug", 11))
        return ksu_dir_continue();

    orig = READ_ONCE(tramp->orig_actor);
    return ksu_call_actor(orig, ctx, name, namlen, offset, ino, d_type);
}

/*
 * io_uring 的 GETDENTS 可能在 io-wq 内核线程里执行，此时 current 不是打开
 * 文件的 App。优先按 current 走完整策略；current 与打开者不一致时，退化为
 * 按 file->f_cred 的 uid 判定（仍保证普通 App 被过滤）。
 */
static bool ksu_readdir_should_hide(struct file *file)
{
    uid_t uid = current_uid().val;

    if (file && file->f_cred && file->f_cred->uid.val != uid)
        return file->f_cred->uid.val >= KSU_HIDE_UID_APP_START;
    return ksu_hide_should_hide(KSU_HIDE_CAT_PROC, "pid", "readdir");
}

static int ksu_root_iterate(struct file *file, struct dir_context *ctx)
{
    struct ksu_readdir_tramp *tramp = NULL;
    filldir_t orig_actor;
    unsigned long flags;
    int i, ret;

    if (!ctx || !ksu_readdir_should_hide(file))
        return ksu_call_iterate(ksu_orig_root_iterate, file, ctx);

    orig_actor = READ_ONCE(ctx->actor);

    spin_lock_irqsave(&ksu_readdir_lock, flags);
    for (i = 0; i < KSU_READDIR_TRAMP_MAX; i++) {
        if (!ksu_readdir_tramps[i].task) {
            ksu_readdir_tramps[i].task = current;
            ksu_readdir_tramps[i].ctx = ctx;
            ksu_readdir_tramps[i].orig_actor = orig_actor;
            tramp = &ksu_readdir_tramps[i];
            break;
        }
    }
    spin_unlock_irqrestore(&ksu_readdir_lock, flags);

    /* 槽位耗尽时透传，宁可少隐藏也不能影响读取 */
    if (!tramp) {
        pr_warn_once("readdir_hide: trampoline table full, pass through\n");
        return ksu_call_iterate(ksu_orig_root_iterate, file, ctx);
    }

    smp_wmb();
    WRITE_ONCE(ctx->actor, ksu_root_actor);
    ret = ksu_call_iterate(ksu_orig_root_iterate, file, ctx);
    WRITE_ONCE(ctx->actor, orig_actor);

    spin_lock_irqsave(&ksu_readdir_lock, flags);
    tramp->task = NULL;
    tramp->ctx = NULL;
    tramp->orig_actor = NULL;
    spin_unlock_irqrestore(&ksu_readdir_lock, flags);
    return ret;
}

void __init ksu_readdir_hide_init(void)
{
    const struct ksu_hide_symbols *syms = ksu_hide_symbols();
    struct file_operations *ops;
    unsigned long addr = syms->proc_root_operations;
    ksu_iterate_fn cur;
    ksu_iterate_fn fn = ksu_root_iterate;

    if (!addr)
        addr = ksu_lookup_fops_by_path("/proc");
    if (!addr) {
        pr_err("readdir_hide: proc root file_operations unavailable\n");
        return;
    }

    ops = (struct file_operations *)addr;
    if (!ops->iterate_shared) {
        pr_warn("readdir_hide: iterate_shared missing, skipped\n");
        return;
    }

    /* 先发布 original 再替换槽位 */
    cur = READ_ONCE(ops->iterate_shared);
    ksu_orig_root_iterate = cur;
    if (ksu_patch_text(&ops->iterate_shared, &fn, sizeof(fn), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
        pr_err("readdir_hide: patch iterate_shared failed\n");
        ksu_orig_root_iterate = NULL;
        return;
    }
    ksu_root_iterate_slot = &ops->iterate_shared;

    pr_info("readdir_hide: enabled (VFS /proc root)\n");
}

void __exit ksu_readdir_hide_exit(void)
{
    if (!ksu_root_iterate_slot || !ksu_orig_root_iterate)
        return;
    if (ksu_patch_text(ksu_root_iterate_slot, &ksu_orig_root_iterate,
                       sizeof(ksu_orig_root_iterate), KSU_PATCH_TEXT_FLUSH_DCACHE))
        pr_err("readdir_hide: restore iterate_shared failed\n");
    ksu_root_iterate_slot = NULL;
}
