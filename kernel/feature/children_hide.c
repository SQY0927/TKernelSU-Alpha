// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/<pid>/task/<tid>/children 的 PID 过滤。
 *
 * init 的直接子进程里包含 ksud / zygiskd；App 只要能读 children 文件就能拿到
 * 这些 PID，再去 /proc/<pid> 全部 ENOENT —— “有孩子但孩子不存在”是很强的
 * 判定信号。这里与 maps 隐藏同一套路：只替换内核里 children_seq_ops 的
 * ->show，原 show 先输出 "123 "，命中隐藏 PID 就回退 m->count 删掉该条。
 *
 * 性能约定：不新增 syscall 钩子；只在模块 init 解析一次符号，运行期零
 * kallsyms。只对普通应用（uid>=10000）生效。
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

#include "feature/children_hide.h"
#include "feature/domain_hide.h"
#include "feature/hide_policy.h"
#include "feature/hide_syms.h"
#include "hook/patch_memory.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep

/* seq_file 布局在 5.10–6.18 一致（m->buf / m->count / seq_has_overflowed） */

typedef int (*ksu_show_fn)(struct seq_file *, void *);

static ksu_show_fn *ksu_children_show_slot;
static ksu_show_fn ksu_orig_children_show;

typedef int (*ksu_proc_open_fn)(struct inode *, struct file *);

/* 备用：children_seq_ops 解析不到时挂全局 proc_tid_children_operations.open */
static struct seq_operations ksu_children_ops_copy;
static ksu_proc_open_fn ksu_orig_children_open_fn;
static ksu_proc_open_fn *ksu_children_open_slot;

static noinline int __nocfi ksu_call_show(ksu_show_fn show, struct seq_file *seq, void *v)
{
    return show(seq, v);
}

static bool ksu_children_reader_is_app(struct seq_file *m)
{
    uid_t uid = current_uid().val;

    if (m->file && m->file->f_cred && m->file->f_cred->uid.val != uid)
        uid = m->file->f_cred->uid.val;
    return uid >= KSU_HIDE_UID_APP_START;
}

static int __nocfi ksu_filter_children(struct seq_file *seq, void *v, ksu_show_fn orig)
{
    size_t start;
    const char *p;
    const char *end;
    unsigned long nr = 0;
    int ret;

    /* 只处理普通应用；root/系统身份保持真实视图 */
    if (!seq || !ksu_children_reader_is_app(seq))
        return ksu_call_show(orig, seq, v);

    start = seq->count;
    ret = ksu_call_show(orig, seq, v);
    if (ret)
        return ret; /* SEQ_SKIP / 错误：字节由 seq 层处理 */
    if (seq_has_overflowed(seq))
        return 0;
    if (seq->count <= start)
        return 0;

    /* 记录格式为 "<pid> "，pid 不在读者命名空间时输出 0 */
    p = seq->buf + start;
    end = seq->buf + seq->count;
    while (p < end && (*p == ' ' || *p == '\t'))
        p++;
    if (p >= end || *p < '0' || *p > '9')
        return 0;
    while (p < end && *p >= '0' && *p <= '9') {
        nr = nr * 10 + (unsigned long)(*p - '0');
        if (nr > INT_MAX)
            break;
        p++;
    }
    if (nr > 0 && nr <= INT_MAX && ksu_domain_hide_proc_pid_hidden((pid_t)nr))
        seq->count = start; /* 整条删除 */

    return 0;
}

static int __nocfi ksu_hooked_children_show(struct seq_file *seq, void *v)
{
    return ksu_filter_children(seq, v, READ_ONCE(ksu_orig_children_show));
}

static bool ksu_ops_is_sane(const struct seq_operations *ops)
{
    return ops && ops->start && ops->next && ops->stop && ops->show;
}

static int ksu_install_ops(struct file *file, struct seq_operations *copy, ksu_show_fn filter,
                           ksu_show_fn *orig)
{
    struct seq_file *m = file ? file->private_data : NULL;
    struct seq_operations *src;

    if (!m || !m->op)
        return -EINVAL;
    src = (struct seq_operations *)m->op;
    if (!src->start || !src->next || !src->stop || !src->show)
        return -EINVAL;

    /* 静态副本只需初始化一次；原 show 可能已由首选路径解析到 */
    if (!copy->start) {
        copy->start = src->start;
        copy->next = src->next;
        copy->stop = src->stop;
        copy->show = filter;
        smp_wmb();
    }
    if (!*orig)
        *orig = src->show;
    if (*orig != src->show)
        return -EINVAL;
    m->op = copy;
    return 0;
}

static bool ksu_file_reader_is_app(struct file *file)
{
    uid_t uid = current_uid().val;

    if (file && file->f_cred && file->f_cred->uid.val != uid)
        uid = file->f_cred->uid.val;
    return uid >= KSU_HIDE_UID_APP_START;
}

static int __nocfi ksu_children_open_shim(struct inode *inode, struct file *file)
{
    int ret = ksu_orig_children_open_fn(inode, file);

    if (!ret && ksu_file_reader_is_app(file) &&
        ksu_install_ops(file, &ksu_children_ops_copy, ksu_hooked_children_show,
                        &ksu_orig_children_show))
        pr_warn_once("children_hide: open fallback failed\n");
    return ret;
}

static int ksu_patch_fops_open(struct file_operations *ops, ksu_proc_open_fn fn,
                               ksu_proc_open_fn **slot_out, ksu_proc_open_fn *orig_out,
                               const char *name)
{
    ksu_proc_open_fn cur;

    if (!ops || !ops->open)
        return -ENOENT;
    cur = ops->open;
    *orig_out = cur;
    if (ksu_patch_text(&ops->open, &fn, sizeof(fn), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
        pr_err("children_hide: patch %s.open failed\n", name);
        *orig_out = NULL;
        return -EFAULT;
    }
    *slot_out = &ops->open;
    pr_info("children_hide: hooked %s.open (fallback)\n", name);
    return 0;
}

void __init ksu_children_hide_init(void)
{
    const struct ksu_hide_symbols *syms = ksu_hide_symbols();
    struct seq_operations *ops;
    ksu_show_fn cur;
    ksu_show_fn fn = ksu_hooked_children_show;

    /* 首选：替换 priv 静态 seq_operations 的 show */
    if (syms->children_seq_ops) {
        ops = (struct seq_operations *)syms->children_seq_ops;
        if (ksu_ops_is_sane(ops)) {
            cur = READ_ONCE(ops->show);
            ksu_orig_children_show = cur;
            if (!ksu_patch_text(&ops->show, &fn, sizeof(fn), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
                ksu_children_show_slot = &ops->show;
                pr_info("children_hide: enabled\n");
                return;
            }
            ksu_orig_children_show = NULL;
            pr_err("children_hide: patch show failed, trying open fallback\n");
        } else {
            pr_warn("children_hide: seq_operations layout mismatch, trying open fallback\n");
        }
    }

    /* 备用：挂全局 proc_tid_children_operations.open，逐文件替换 m->op */
    if (ksu_patch_fops_open((struct file_operations *)(syms->proc_tid_children_operations
                                                          ?: ksu_lookup_fops_by_path("/proc/self/children")),
                            ksu_children_open_shim, &ksu_children_open_slot,
                            &ksu_orig_children_open_fn, "proc_tid_children_operations")) {
        pr_err("children_hide: no usable entry\n");
        return;
    }

    pr_info("children_hide: enabled (open fallback)\n");
}

void __exit ksu_children_hide_exit(void)
{
    if (ksu_children_open_slot && ksu_orig_children_open_fn) {
        ksu_patch_text(ksu_children_open_slot, &ksu_orig_children_open_fn,
                       sizeof(ksu_orig_children_open_fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
        ksu_children_open_slot = NULL;
    }
    if (!ksu_children_show_slot || !ksu_orig_children_show)
        return;
    if (ksu_patch_text(ksu_children_show_slot, &ksu_orig_children_show,
                       sizeof(ksu_orig_children_show), KSU_PATCH_TEXT_FLUSH_DCACHE))
        pr_err("children_hide: restore show failed\n");
    ksu_children_show_slot = NULL;
}
