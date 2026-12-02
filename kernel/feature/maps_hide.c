// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/<pid>/maps 与 /proc/<pid>/smaps 的记录级过滤。
 *
 * 与 /proc/modules 的隐藏方式一致：解析内核里的静态 seq_operations
 * （proc_pid_maps_op / proc_pid_smaps_op），只替换它的 ->show。原 show 先
 * 正常渲染一条 vma 记录，命中 /data/adb、kernelsu、magisk、zygisk 等标记
 * 就把 m->count 回退到记录起点，等同整条删除。
 *
 * 性能约定：不新增任何 syscall 钩子；符号只在模块 init 时解析一次，运行期
 * 零 kallsyms。过滤只对普通应用（uid>=10000）生效，root/系统进程零影响。
 *
 * 局限：模块文件被 bind mount 到 /system/... 时，maps 里显示的是挂载点
 * 路径（形如 /system/etc/hosts），看不到 /data/adb 源路径，因此这类记录
 * 与原生设备不可区分，不需要也不应该过滤。
 */

#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/types.h>

#include "feature/hide_policy.h"
#include "feature/hide_syms.h"
#include "feature/maps_hide.h"
#include "hook/patch_memory.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep

/* seq_file 布局在 5.10–6.18 一致（m->buf / m->count / seq_has_overflowed） */

typedef int (*ksu_show_fn)(struct seq_file *, void *);

static ksu_show_fn *ksu_maps_show_slot;
static ksu_show_fn *ksu_smaps_show_slot;
static ksu_show_fn ksu_orig_maps_show;
static ksu_show_fn ksu_orig_smaps_show;

/*
 * 备用入口：priv 的静态 seq_operations 解析不到时，改挂全局
 * proc_pid_{maps,smaps}_operations.open，在本次 open 上把 m->op 换成我们
 * 的静态副本（seq_release 不释放 m->op，不会泄漏）。
 */
typedef int (*ksu_proc_open_fn)(struct inode *, struct file *);

static struct seq_operations ksu_maps_ops_copy;
static struct seq_operations ksu_smaps_ops_copy;
static ksu_proc_open_fn ksu_orig_maps_open_fn;
static ksu_proc_open_fn ksu_orig_smaps_open_fn;
static ksu_proc_open_fn *ksu_maps_open_slot;
static ksu_proc_open_fn *ksu_smaps_open_slot;

/*
 * 只会出现在 root 方案映射里的标记（路径大小写不敏感匹配）。
 * maps 里打印的是命名空间绝对路径（/data/adb/...），不会出现挂载根相对
 * 形式，所以不放 "/adb/"：那个子串在 /vendor/etc/adb/ 之类路径上会误伤。
 */
static const char *const ksu_map_markers[] = {
    "/data/adb",
    "kernelsu",
    "magisk",
    "zygisk",
    "shamiko",
};

static bool ksu_region_contains(const char *hay, size_t hlen, const char *needle, size_t nlen)
{
    size_t i, j;

    if (!nlen)
        return true;
    if (!hay || nlen > hlen)
        return false;
    for (i = 0; i + nlen <= hlen; i++) {
        for (j = 0; j < nlen; j++) {
            char a = hay[i + j];
            char b = needle[j];

            if (a >= 'A' && a <= 'Z')
                a += 'a' - 'A';
            if (b >= 'A' && b <= 'Z')
                b += 'a' - 'A';
            if (a != b)
                break;
        }
        if (j == nlen)
            return true;
    }
    return false;
}

static bool ksu_region_has_marker(const char *buf, size_t len)
{
    size_t i;

    if (!buf || !len)
        return false;
    for (i = 0; i < ARRAY_SIZE(ksu_map_markers); i++) {
        if (ksu_region_contains(buf, len, ksu_map_markers[i], strlen(ksu_map_markers[i])))
            return true;
    }
    return false;
}

/*
 * 通过函数指针调用原始 show；CFI 要求间接调用点所在函数标记 __nocfi，
 * 并单独放在 noinline 函数里，避免把间接调用内联进被 CFI 检查的函数。
 */
static noinline int __nocfi ksu_call_show(ksu_show_fn show, struct seq_file *m, void *v)
{
    return show(m, v);
}

static bool ksu_maps_reader_is_app(struct seq_file *m)
{
    uid_t uid = current_uid().val;

    if (m->file && m->file->f_cred && m->file->f_cred->uid.val != uid)
        uid = m->file->f_cred->uid.val;
    return uid >= KSU_HIDE_UID_APP_START;
}

static int __nocfi ksu_filter_map_record(struct seq_file *m, void *v, ksu_show_fn orig)
{
    size_t start;
    int ret;

    /* 只处理普通应用；root/系统身份保持真实视图 */
    if (!m || !ksu_maps_reader_is_app(m))
        return ksu_call_show(orig, m, v);

    start = m->count;
    ret = ksu_call_show(orig, m, v);
    if (ret)
        return ret; /* SEQ_SKIP / 错误：字节由 seq 层处理 */
    if (seq_has_overflowed(m))
        return 0; /* 记录被截断，seq 扩容后会重试，下轮再判 */
    if (m->count > start && ksu_region_has_marker(m->buf + start, m->count - start))
        m->count = start; /* 整条记录清零 */

    return 0;
}

static int __nocfi ksu_hooked_maps_show(struct seq_file *m, void *v)
{
    return ksu_filter_map_record(m, v, READ_ONCE(ksu_orig_maps_show));
}

static int __nocfi ksu_hooked_smaps_show(struct seq_file *m, void *v)
{
    return ksu_filter_map_record(m, v, READ_ONCE(ksu_orig_smaps_show));
}

static bool ksu_ops_is_sane(const struct seq_operations *ops)
{
    return ops && ops->start && ops->next && ops->stop && ops->show;
}

static int ksu_replace_show(struct seq_operations *ops, ksu_show_fn new_show,
                            ksu_show_fn **slot_out, ksu_show_fn *orig_out, const char *name)
{
    ksu_show_fn cur;
    ksu_show_fn fn = new_show;

    if (!ksu_ops_is_sane(ops))
        return -ENOENT;

    cur = READ_ONCE(ops->show);
    /* 先发布 original 再替换槽位：补丁写入后其它 CPU 可能立刻进入新 show */
    *orig_out = cur;
    if (ksu_patch_text(&ops->show, &fn, sizeof(fn), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
        pr_err("maps_hide: patch %s.show failed\n", name);
        *orig_out = NULL;
        return -EFAULT;
    }
    *slot_out = &ops->show;
    pr_info("maps_hide: hooked %s.show\n", name);
    return 0;
}

static void ksu_unpatch_show(ksu_show_fn **slot, ksu_show_fn *orig, const char *name)
{
    if (!*slot || !*orig)
        return;
    if (ksu_patch_text(*slot, orig, sizeof(*orig), KSU_PATCH_TEXT_FLUSH_DCACHE))
        pr_err("maps_hide: restore %s.show failed\n", name);
    *slot = NULL;
}

/* 备用：在本次 open 上把 seq_operations 换成我们的静态副本 */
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

static int __nocfi ksu_maps_open_shim(struct inode *inode, struct file *file)
{
    int ret = ksu_orig_maps_open_fn(inode, file);

    if (!ret && ksu_file_reader_is_app(file) &&
        ksu_install_ops(file, &ksu_maps_ops_copy, ksu_hooked_maps_show, &ksu_orig_maps_show))
        pr_warn_once("maps_hide: maps open fallback failed\n");
    return ret;
}

static int __nocfi ksu_smaps_open_shim(struct inode *inode, struct file *file)
{
    int ret = ksu_orig_smaps_open_fn(inode, file);

    if (!ret && ksu_file_reader_is_app(file) &&
        ksu_install_ops(file, &ksu_smaps_ops_copy, ksu_hooked_smaps_show, &ksu_orig_smaps_show))
        pr_warn_once("maps_hide: smaps open fallback failed\n");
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
        pr_err("maps_hide: patch %s.open failed\n", name);
        *orig_out = NULL;
        return -EFAULT;
    }
    *slot_out = &ops->open;
    pr_info("maps_hide: hooked %s.open (fallback)\n", name);
    return 0;
}

void __init ksu_maps_hide_init(void)
{
    const struct ksu_hide_symbols *syms = ksu_hide_symbols();
    unsigned long maps_fops;
    unsigned long smaps_fops;

    /* 首选：直接替换 priv 静态 seq_operations 的 show */
    if (syms->proc_pid_maps_op && syms->proc_pid_smaps_op) {
        if (ksu_replace_show((struct seq_operations *)syms->proc_pid_maps_op, ksu_hooked_maps_show,
                             &ksu_maps_show_slot, &ksu_orig_maps_show, "maps")) {
            pr_warn("maps_hide: primary maps hook failed, trying open fallback\n");
        } else if (ksu_replace_show((struct seq_operations *)syms->proc_pid_smaps_op,
                                    ksu_hooked_smaps_show, &ksu_smaps_show_slot,
                                    &ksu_orig_smaps_show, "smaps")) {
            ksu_unpatch_show(&ksu_maps_show_slot, &ksu_orig_maps_show, "maps");
            pr_warn("maps_hide: primary smaps hook failed, trying open fallback\n");
        } else {
            pr_info("maps_hide: enabled (2/2)\n");
            return;
        }
    }

    /* 备用：挂全局 fops 的 .open，在本次 open 上替换 m->op */
    maps_fops = syms->proc_pid_maps_operations;
    smaps_fops = syms->proc_pid_smaps_operations;
    if (!maps_fops)
        maps_fops = ksu_lookup_fops_by_path("/proc/self/maps");
    if (!smaps_fops)
        smaps_fops = ksu_lookup_fops_by_path("/proc/self/smaps");
    if (ksu_patch_fops_open((struct file_operations *)maps_fops, ksu_maps_open_shim,
                            &ksu_maps_open_slot, &ksu_orig_maps_open_fn,
                            "proc_pid_maps_operations")) {
        pr_err("maps_hide: no usable entry for maps\n");
        return;
    }
    if (ksu_patch_fops_open((struct file_operations *)smaps_fops, ksu_smaps_open_shim,
                            &ksu_smaps_open_slot, &ksu_orig_smaps_open_fn,
                            "proc_pid_smaps_operations")) {
        if (ksu_maps_open_slot && ksu_orig_maps_open_fn) {
            ksu_patch_text(ksu_maps_open_slot, &ksu_orig_maps_open_fn,
                           sizeof(ksu_orig_maps_open_fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
            ksu_maps_open_slot = NULL;
        }
        pr_err("maps_hide: no usable entry for smaps\n");
        return;
    }

    pr_info("maps_hide: enabled (2/2, open fallback)\n");
}

void __exit ksu_maps_hide_exit(void)
{
    if (ksu_smaps_open_slot && ksu_orig_smaps_open_fn) {
        ksu_patch_text(ksu_smaps_open_slot, &ksu_orig_smaps_open_fn,
                       sizeof(ksu_orig_smaps_open_fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
        ksu_smaps_open_slot = NULL;
    }
    if (ksu_maps_open_slot && ksu_orig_maps_open_fn) {
        ksu_patch_text(ksu_maps_open_slot, &ksu_orig_maps_open_fn,
                       sizeof(ksu_orig_maps_open_fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
        ksu_maps_open_slot = NULL;
    }
    ksu_unpatch_show(&ksu_smaps_show_slot, &ksu_orig_smaps_show, "smaps");
    ksu_unpatch_show(&ksu_maps_show_slot, &ksu_orig_maps_show, "maps");
}
