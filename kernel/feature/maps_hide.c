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
#include <linux/version.h>

#include "feature/hide_policy.h"
#include "feature/hide_syms.h"
#include "feature/maps_hide.h"
#include "hook/patch_memory.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep

/* seq_file 在 6.13 改为内嵌 seq_buf，超出版本直接不启用 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 13, 0)

typedef int (*ksu_show_fn)(struct seq_file *, void *);

static ksu_show_fn *ksu_maps_show_slot;
static ksu_show_fn *ksu_smaps_show_slot;
static ksu_show_fn ksu_orig_maps_show;
static ksu_show_fn ksu_orig_smaps_show;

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

static int __nocfi ksu_filter_map_record(struct seq_file *m, void *v, ksu_show_fn orig)
{
    size_t start;
    int ret;

    /* 只处理普通应用；root/系统身份保持真实视图 */
    if (!m || current_uid().val < KSU_HIDE_UID_APP_START)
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

void __init ksu_maps_hide_init(void)
{
    const struct ksu_hide_symbols *syms = ksu_hide_symbols();

    if (!syms->proc_pid_maps_op || !syms->proc_pid_smaps_op) {
        pr_warn("maps_hide: seq_operations unresolved, skipped\n");
        return;
    }

    if (ksu_replace_show((struct seq_operations *)syms->proc_pid_maps_op, ksu_hooked_maps_show,
                         &ksu_maps_show_slot, &ksu_orig_maps_show, "maps")) {
        pr_warn("maps_hide: disabled, maps stay unfiltered\n");
        return;
    }
    if (ksu_replace_show((struct seq_operations *)syms->proc_pid_smaps_op, ksu_hooked_smaps_show,
                         &ksu_smaps_show_slot, &ksu_orig_smaps_show, "smaps")) {
        ksu_unpatch_show(&ksu_maps_show_slot, &ksu_orig_maps_show, "maps");
        pr_warn("maps_hide: disabled, both maps/smaps stay unfiltered\n");
        return;
    }

    pr_info("maps_hide: enabled (2/2)\n");
}

void __exit ksu_maps_hide_exit(void)
{
    ksu_unpatch_show(&ksu_smaps_show_slot, &ksu_orig_smaps_show, "smaps");
    ksu_unpatch_show(&ksu_maps_show_slot, &ksu_orig_maps_show, "maps");
}

#else /* LINUX_VERSION_CODE >= 6.13 */

void __init ksu_maps_hide_init(void)
{
    pr_warn("maps_hide: unsupported seq_file layout (>= 6.13), skipped\n");
}

void __exit ksu_maps_hide_exit(void)
{
}

#endif
