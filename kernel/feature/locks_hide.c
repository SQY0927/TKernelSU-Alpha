// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/locks 的持有者 PID 过滤。
 *
 * 每行格式为 "<id>: <flags...> <TYPE> <pid> <dev>:<ino> <range>"，其中 pid
 * 是记录持有者。隐藏进程如果持有文件锁，App 读 /proc/locks 就能看到它的 PID
 * （再拿去做探活）。这里替换 locks_seq_operations->show：解析出 pid 并命中
 * 隐藏进程时整条丢弃。
 *
 * 性能约定：不新增 syscall 钩子；只在 init 解析一次符号，运行期零 kallsyms。
 * 只对普通应用（uid>=10000）生效。
 */

#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/printk.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/version.h>

#include "feature/domain_hide.h"
#include "feature/hide_policy.h"
#include "feature/hide_syms.h"
#include "feature/locks_hide.h"
#include "hook/patch_memory.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 13, 0)

typedef int (*ksu_show_fn)(struct seq_file *, void *);

static ksu_show_fn *ksu_locks_show_slot;
static ksu_show_fn ksu_orig_locks_show;

static noinline int __nocfi ksu_call_show(ksu_show_fn show, struct seq_file *m, void *v)
{
    return show(m, v);
}

/* io_uring 读取可能在 worker 里执行，此时以打开者 uid 为准 */
static bool ksu_read_uid_is_app(struct seq_file *m)
{
    uid_t uid = current_uid().val;

    if (m->file && m->file->f_cred && m->file->f_cred->uid.val != uid)
        uid = m->file->f_cred->uid.val;
    return uid >= KSU_HIDE_UID_APP_START;
}

/*
 * "dev:ino" / "<none>:0" 之前的最后一个纯数字 token 就是持有者 pid。
 * 换行会重置上个 token，避免跨行误判。
 */
static bool ksu_lock_line_hidden(const char *buf, size_t len)
{
    size_t i = 0;
    unsigned long prev = 0;
    bool have_prev = false;

    while (i < len) {
        size_t start;
        unsigned long val = 0;
        bool digits = true;
        bool colon = false;

        while (i < len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\n')) {
            if (buf[i] == '\n')
                have_prev = false;
            i++;
        }
        start = i;
        while (i < len && buf[i] != ' ' && buf[i] != '\t' && buf[i] != '\n') {
            char c = buf[i];

            if (c == ':')
                colon = true;
            if (c < '0' || c > '9')
                digits = false;
            else if (val <= 10000000)
                val = val * 10 + (unsigned long)(c - '0');
            i++;
        }
        if (i == start)
            break;

        if (colon && have_prev && prev > 0 && prev <= INT_MAX &&
            ksu_domain_hide_proc_pid_hidden((pid_t)prev))
            return true;

        if (digits) {
            prev = val;
            have_prev = true;
        } else {
            have_prev = false;
        }
    }
    return false;
}

static int __nocfi ksu_filter_locks(struct seq_file *m, void *v, ksu_show_fn orig)
{
    size_t start;
    int ret;

    if (!m || !ksu_read_uid_is_app(m))
        return ksu_call_show(orig, m, v);

    start = m->count;
    ret = ksu_call_show(orig, m, v);
    if (ret)
        return ret; /* SEQ_SKIP / 错误：字节由 seq 层处理 */
    if (seq_has_overflowed(m))
        return 0;
    if (m->count > start && ksu_lock_line_hidden(m->buf + start, m->count - start))
        m->count = start;

    return 0;
}

static int __nocfi ksu_hooked_locks_show(struct seq_file *m, void *v)
{
    return ksu_filter_locks(m, v, READ_ONCE(ksu_orig_locks_show));
}

static bool ksu_ops_is_sane(const struct seq_operations *ops)
{
    return ops && ops->start && ops->next && ops->stop && ops->show;
}

void __init ksu_locks_hide_init(void)
{
    const struct ksu_hide_symbols *syms = ksu_hide_symbols();
    struct seq_operations *ops;
    ksu_show_fn cur;
    ksu_show_fn fn = ksu_hooked_locks_show;

    if (!syms->locks_seq_operations) {
        pr_warn("locks_hide: locks_seq_operations not found, skipped\n");
        return;
    }

    ops = (struct seq_operations *)syms->locks_seq_operations;
    if (!ksu_ops_is_sane(ops)) {
        pr_warn("locks_hide: seq_operations layout mismatch, skipped\n");
        return;
    }

    cur = READ_ONCE(ops->show);
    ksu_orig_locks_show = cur;
    if (ksu_patch_text(&ops->show, &fn, sizeof(fn), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
        pr_err("locks_hide: patch show failed\n");
        ksu_orig_locks_show = NULL;
        return;
    }
    ksu_locks_show_slot = &ops->show;

    pr_info("locks_hide: enabled\n");
}

void __exit ksu_locks_hide_exit(void)
{
    if (!ksu_locks_show_slot || !ksu_orig_locks_show)
        return;
    if (ksu_patch_text(ksu_locks_show_slot, &ksu_orig_locks_show, sizeof(ksu_orig_locks_show),
                       KSU_PATCH_TEXT_FLUSH_DCACHE))
        pr_err("locks_hide: restore show failed\n");
    ksu_locks_show_slot = NULL;
}

#else /* LINUX_VERSION_CODE >= 6.13 */

void __init ksu_locks_hide_init(void)
{
    pr_warn("locks_hide: unsupported seq_file layout (>= 6.13), skipped\n");
}

void __exit ksu_locks_hide_exit(void)
{
}

#endif
