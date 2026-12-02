// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/{mounts,mountinfo,mountstats} 视图过滤（按读者身份）。
 *
 * 只对普通应用（uid>=10000 且未授权）生效：在该文件 .open 时把它的
 * proc_mounts->show 换成过滤版本。原 show 先正常渲染一条记录，若记录
 * 文本命中 ksu/adb/magisk/zygisk 标记，或该挂载的真实根 dentry 位于
 * /data/adb（bind mount 的源子树），就把 m->count 回退到记录起点，等同
 * 整条删除。三个文件共用同一套判定，因此视图之间不会出现差异。
 *
 * 设计上不 umount、不改命名空间、不动 Groups 行：这些做法本身都是
 * 原生设备不存在的偏差，反而会成为新的指纹。kernel_umount 的私有
 * 命名空间卸载保持原样，本过滤器是补充层。
 */

#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/gfp.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/path.h>
#include <linux/printk.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/types.h>

#include "feature/hide_policy.h"
#include "feature/hide_syms.h"
#include "feature/mount_hide.h"
#include "hook/patch_memory.h"
#include "infra/symbol_resolver.h"
#include "policy/allowlist.h"
#include "klog.h" // IWYU pragma: keep

/* seq_file 布局在 5.10–6.18 一致（m->buf / m->count / seq_has_overflowed） */

struct mnt_namespace;

/* fs/mount.h 中 struct proc_mounts 的头部，ns/root/show 三字段 ABI 稳定 */
struct ksu_proc_mounts {
    struct mnt_namespace *ns;
    struct path root;
    int (*show)(struct seq_file *, struct vfsmount *);
};

typedef int (*ksu_proc_open_fn)(struct inode *, struct file *);
typedef int (*ksu_show_fn)(struct seq_file *, struct vfsmount *);

static ksu_proc_open_fn *ksu_mounts_open_slot;
static ksu_proc_open_fn *ksu_mountinfo_open_slot;
static ksu_proc_open_fn *ksu_mountstats_open_slot;

static ksu_proc_open_fn ksu_orig_mounts_open;
static ksu_proc_open_fn ksu_orig_mountinfo_open;
static ksu_proc_open_fn ksu_orig_mountstats_open;
static ksu_show_fn ksu_orig_show_vfsmnt;
static ksu_show_fn ksu_orig_show_mountinfo;
static ksu_show_fn ksu_orig_show_vfsstat;

/*
 * 只在 root 方案下才会出现在挂载记录里的标记。"/adb/" 是数据分区挂载根
 * 的相对形式，也是 overlay lowerdir 里出现的形态；"/data/adb" 覆盖没有
 * 尾斜杠的挂载点。大小写不敏感，与检测方的匹配方式一致。
 */
static const char *const ksu_mount_markers[] = {
    "/adb/", "/data/adb", "kernelsu", "magisk", "zygisk", "/debug_ramdisk",
};

/* 在非 NUL 结尾的区间内做大小写不敏感子串查找 */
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
    for (i = 0; i < ARRAY_SIZE(ksu_mount_markers); i++) {
        if (ksu_region_contains(buf, len, ksu_mount_markers[i], strlen(ksu_mount_markers[i])))
            return true;
    }
    return false;
}

/*
 * 与输出格式无关的兜底：模块 bind mount 的文本里可能只有块设备名，看不到
 * /data/adb；直接看挂载的真实根 dentry 路径即可。整文件挂载的 mnt_root
 * 就是文件系统根（IS_ROOT），必然是原生挂载，直接跳过，避免热路径上
 * 每次都算路径。
 */
static bool ksu_mnt_root_hidden(struct vfsmount *mnt)
{
    char *buf;
    const char *path;
    bool hit = false;

    if (!mnt || !mnt->mnt_root || IS_ROOT(mnt->mnt_root))
        return false;

    buf = (char *)__get_free_page(GFP_KERNEL);
    if (!buf)
        return false;

    path = dentry_path_raw(mnt->mnt_root, buf, PAGE_SIZE);
    if (!IS_ERR(path))
        hit = ksu_region_has_marker(path, strlen(path));

    free_page((unsigned long)buf);
    return hit;
}

/* 读者是否需要过滤：普通应用且未授权（与 kernel_umount 的判定保持一致） */
static bool ksu_should_hide_mount_view(void)
{
    uid_t uid = current_uid().val;

    if (!ksu_hide_should_hide(KSU_HIDE_CAT_FILE, "mounts", "read"))
        return false;
    /*
     * 已授权 App / 管理器需要真实挂载视图（模块管理、卸载等），与
     * kernel_umount 不为其卸载模块挂载的策略一致。
     */
    if (is_appuid(uid) && !ksu_uid_should_umount(uid))
        return false;
    return true;
}

static int __nocfi ksu_filter_show(struct seq_file *m, struct vfsmount *mnt, ksu_show_fn orig)
{
    size_t start;
    int ret;

    if (!m)
        return orig(m, mnt);

    start = m->count;
    ret = orig(m, mnt);
    if (ret)
        return ret; /* SEQ_SKIP / 错误：交给 seq 层处理 */
    if (seq_has_overflowed(m))
        return 0; /* 记录被截断，seq 会扩容后重试，下轮再判 */
    if (m->count <= start)
        return 0;

    if (ksu_region_has_marker(m->buf + start, m->count - start) || ksu_mnt_root_hidden(mnt))
        m->count = start; /* 整条记录清零 */

    return 0;
}

static int __nocfi ksu_show_vfsmnt(struct seq_file *m, struct vfsmount *mnt)
{
    return ksu_filter_show(m, mnt, ksu_orig_show_vfsmnt);
}

static int __nocfi ksu_show_mountinfo(struct seq_file *m, struct vfsmount *mnt)
{
    return ksu_filter_show(m, mnt, ksu_orig_show_mountinfo);
}

static int __nocfi ksu_show_vfsstat(struct seq_file *m, struct vfsmount *mnt)
{
    return ksu_filter_show(m, mnt, ksu_orig_show_vfsstat);
}

/*
 * .open 包装：先调用原始 open（它会把 kernel 的 show 写进本次 open 的
 * proc_mounts），确认槽位里确实是解析到的原始函数后再换成过滤器。
 * 该结构是每次 open 单独 kmalloc 的，改动不涉及只读段。
 */
static int __nocfi ksu_install_filter(struct file *file, ksu_show_fn expected, ksu_show_fn filter)
{
    struct seq_file *m;
    struct ksu_proc_mounts *p;

    if (!file)
        return 0;
    m = file->private_data;
    if (!m || !m->private)
        return 0;
    p = (struct ksu_proc_mounts *)m->private;
    if (p->show != expected) {
        pr_warn_once("mount_hide: proc_mounts layout mismatch, not filtering\n");
        return 0;
    }
    p->show = filter;
    return 0;
}

/* show 符号解析不到时，从本次 open 的 proc_mounts 里捕获原始 show */
static void ksu_capture_show(struct file *file, ksu_show_fn *orig)
{
    struct seq_file *m;
    struct ksu_proc_mounts *p;

    if (!orig || *orig || !file)
        return;
    m = file->private_data;
    if (!m || !m->private)
        return;
    p = (struct ksu_proc_mounts *)m->private;
    if (p->show)
        *orig = p->show;
}

static int __nocfi ksu_mounts_open(struct inode *inode, struct file *file)
{
    int ret = ksu_orig_mounts_open(inode, file);

    if (!ret && ksu_should_hide_mount_view()) {
        ksu_capture_show(file, &ksu_orig_show_vfsmnt);
        if (ksu_orig_show_vfsmnt)
            ksu_install_filter(file, ksu_orig_show_vfsmnt, ksu_show_vfsmnt);
    }
    return ret;
}

static int __nocfi ksu_mountinfo_open(struct inode *inode, struct file *file)
{
    int ret = ksu_orig_mountinfo_open(inode, file);

    if (!ret && ksu_should_hide_mount_view()) {
        ksu_capture_show(file, &ksu_orig_show_mountinfo);
        if (ksu_orig_show_mountinfo)
            ksu_install_filter(file, ksu_orig_show_mountinfo, ksu_show_mountinfo);
    }
    return ret;
}

static int __nocfi ksu_mountstats_open(struct inode *inode, struct file *file)
{
    int ret = ksu_orig_mountstats_open(inode, file);

    if (!ret && ksu_should_hide_mount_view()) {
        ksu_capture_show(file, &ksu_orig_show_vfsstat);
        if (ksu_orig_show_vfsstat)
            ksu_install_filter(file, ksu_orig_show_vfsstat, ksu_show_vfsstat);
    }
    return ret;
}

static int ksu_patch_open(struct file_operations *ops, ksu_proc_open_fn newfn, ksu_proc_open_fn **slot_out,
                          ksu_proc_open_fn *orig_out, const char *name)
{
    ksu_proc_open_fn *slot;
    ksu_proc_open_fn fn = newfn;
    int ret;

    if (!ops)
        return -ENOENT;
    slot = &ops->open;
    if (!*slot)
        return -ENOENT;

    *orig_out = *slot;
    ret = ksu_patch_text(slot, &fn, sizeof(fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
    if (ret) {
        pr_err("mount_hide: patch %s.open failed: %d\n", name, ret);
        *orig_out = NULL;
        return ret;
    }
    *slot_out = slot;
    pr_info("mount_hide: hooked %s.open\n", name);
    return 0;
}

static void ksu_unpatch_open(ksu_proc_open_fn **slot, ksu_proc_open_fn *orig, const char *name)
{
    if (!*slot || !*orig)
        return;
    if (ksu_patch_text(*slot, orig, sizeof(*orig), KSU_PATCH_TEXT_FLUSH_DCACHE))
        pr_err("mount_hide: restore %s.open failed\n", name);
    *slot = NULL;
    /* 已打开的文件其 proc_mounts->show 仍可能指向本模块，保留 orig 指针 */
}

static void ksu_mount_hide_unhook(void)
{
    ksu_unpatch_open(&ksu_mountstats_open_slot, &ksu_orig_mountstats_open, "proc_mountstats_operations");
    ksu_unpatch_open(&ksu_mountinfo_open_slot, &ksu_orig_mountinfo_open, "proc_mountinfo_operations");
    ksu_unpatch_open(&ksu_mounts_open_slot, &ksu_orig_mounts_open, "proc_mounts_operations");
}

static int __init ksu_mount_hide_enable(void)
{
    const struct ksu_hide_symbols *syms = ksu_hide_symbols();
    unsigned long fops_mounts = syms->proc_mounts_operations;
    unsigned long fops_mountinfo = syms->proc_mountinfo_operations;
    unsigned long fops_mountstats = syms->proc_mountstats_operations;

    /* 符号解析不到时按真实路径取 file_operations（仅 init 阶段，可 sleep） */
    if (!fops_mounts)
        fops_mounts = ksu_lookup_fops_by_path("/proc/self/mounts");
    if (!fops_mountinfo)
        fops_mountinfo = ksu_lookup_fops_by_path("/proc/self/mountinfo");
    if (!fops_mountstats)
        fops_mountstats = ksu_lookup_fops_by_path("/proc/self/mountstats");
    if (!fops_mounts || !fops_mountinfo || !fops_mountstats) {
        pr_err("mount_hide: file_operations unavailable\n");
        return -ENOENT;
    }

    /*
     * show 函数解析不到也不影响功能：第一次 open 时从 proc_mounts->show
     * 现场捕获原始指针（见 ksu_capture_show）。
     */
    ksu_orig_show_vfsmnt = (ksu_show_fn)syms->show_vfsmnt;
    ksu_orig_show_mountinfo = (ksu_show_fn)syms->show_mountinfo;
    ksu_orig_show_vfsstat = (ksu_show_fn)syms->show_vfsstat;

    /* 三个文件必须同时成功，否则视图不一致本身就是指纹 */
    if (ksu_patch_open((struct file_operations *)fops_mounts, ksu_mounts_open,
                       &ksu_mounts_open_slot, &ksu_orig_mounts_open, "proc_mounts_operations"))
        return -EFAULT;
    if (ksu_patch_open((struct file_operations *)fops_mountinfo, ksu_mountinfo_open,
                       &ksu_mountinfo_open_slot, &ksu_orig_mountinfo_open, "proc_mountinfo_operations"))
        goto fail;
    if (ksu_patch_open((struct file_operations *)fops_mountstats, ksu_mountstats_open,
                       &ksu_mountstats_open_slot, &ksu_orig_mountstats_open, "proc_mountstats_operations"))
        goto fail;

    pr_info("mount_hide: enabled (3/3)\n");
    return 0;

fail:
    ksu_mount_hide_unhook();
    return -EFAULT;
}

void __init ksu_mount_hide_init(void)
{
    if (ksu_mount_hide_enable())
        pr_warn("mount_hide: disabled, mount views stay unfiltered\n");
}

void __exit ksu_mount_hide_exit(void)
{
    ksu_mount_hide_unhook();
}
