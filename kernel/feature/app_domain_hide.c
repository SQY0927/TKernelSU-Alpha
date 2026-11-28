#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/ptrace.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <asm/unistd.h>

#include "arch.h"
#include "klog.h" // IWYU pragma: keep
#include "feature/app_domain_hide.h"
#include "hook/syscall_hook.h"
#include "manager/manager_identity.h"

/*
 * 6.12 起 struct fd 不再暴露 file 成员，改为 fd_empty() / fd_file()。
 * 旧内核仍按 f.file 取，保证 5.10/5.15/6.1/6.6 可编译。
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#define app_hide_fd_file(f) fd_file(f)
#define app_hide_fd_empty(f) fd_empty(f)
#else
#define app_hide_fd_file(f) ((f).file)
#define app_hide_fd_empty(f) (!(f).file)
#endif

/*
 * 应用域目录隐藏：除 root（uid 0）、shell（uid 2000）以及内核已登记的
 * 管理器 appid 外，其他进程访问固定的 /data/adb 前缀时，直接在 syscall
 * 入口返回 -ENOENT，不进入路径解析，也就不会触发 SELinux denial。
 * 管理器豁免只比较内核登记的 appid，不做包名/cmdline 字符串比较。
 *
 * 只做固定前缀比较，不解析 ..、符号链接，也不拼接 dfd 相对路径。
 *
 * 这些入口无法走 dispatcher：dispatcher 只对打了 tracepoint 标记的进程生效，
 * 而普通应用不在标记范围内。因此这里直接替换 sys_call_table 的表项，并
 * 在模块退出时由 syscall_hook 框架恢复。
 */

#define APP_HIDE_PATH "/data/adb"
#define APP_HIDE_PATH_LEN (sizeof(APP_HIDE_PATH) - 1)
#define APP_HIDE_UID_ROOT 0
#define APP_HIDE_UID_SHELL 2000

static syscall_fn_t app_hide_orig_openat;
#ifdef __NR_openat2
static syscall_fn_t app_hide_orig_openat2;
#endif
static syscall_fn_t app_hide_orig_newfstatat;
#ifdef __NR_stat
static syscall_fn_t app_hide_orig_stat;
#endif
#ifdef __NR_getdents
static syscall_fn_t app_hide_orig_getdents;
#endif
#ifdef __NR_getdents64
static syscall_fn_t app_hide_orig_getdents64;
#endif

/* 第一道：uid。只放 root、shell 和内核已登记的管理器 appid。 */
static bool app_hide_should_skip(void)
{
    uid_t uid = current_uid().val;

    if (uid == APP_HIDE_UID_ROOT || uid == APP_HIDE_UID_SHELL)
        return true;

    /* 管理器 appid 由内核登记（与 uid 0/2000 并列放行） */
    if (is_manager())
        return true;

    return false;
}

/* 第二、三道：只读固定长度的用户路径，然后做前缀 + 边界比较。 */
static bool app_hide_path_match(const char __user *filename_user)
{
    char buf[APP_HIDE_PATH_LEN + 2];
    unsigned long addr;
    long ret;

    if (!filename_user)
        return false;

    addr = untagged_addr((unsigned long)filename_user);
    memset(buf, 0, sizeof(buf));
    ret = strncpy_from_user_nofault(buf, (const char __user *)addr, sizeof(buf) - 1);
    if (ret < 0)
        return false;

    if (memcmp(buf, APP_HIDE_PATH, APP_HIDE_PATH_LEN))
        return false;

    /* /data/adb 本身或 /data/adb/ 下的任何路径 */
    return buf[APP_HIDE_PATH_LEN] == '\0' || buf[APP_HIDE_PATH_LEN] == '/';
}

/*
 * getdents 只有目录 fd，没有用户路径。只判断固定两层名字
 * （data/adb），不向上遍历完整路径。
 */
static bool app_hide_fd_is_adb_dir(unsigned int fd)
{
    struct fd f = fdget(fd);
    struct dentry *dentry;
    struct dentry *parent;
    bool match = false;

    if (app_hide_fd_empty(f))
        goto out;

    dentry = app_hide_fd_file(f)->f_path.dentry;
    if (!dentry || dentry->d_name.len != 3 || memcmp(dentry->d_name.name, "adb", 3))
        goto out;

    parent = dentry->d_parent;
    if (parent && parent != dentry && parent->d_name.len == 4 &&
        !memcmp(parent->d_name.name, "data", 4))
        match = true;

out:
    fdput(f);
    return match;
}

static long __nocfi app_hide_openat(const struct pt_regs *regs)
{
    if (!app_hide_should_skip() &&
        app_hide_path_match((const char __user *)PT_REGS_PARM2(regs)))
        return -ENOENT;

    return app_hide_orig_openat(regs);
}

#ifdef __NR_openat2
static long __nocfi app_hide_openat2(const struct pt_regs *regs)
{
    if (!app_hide_should_skip() &&
        app_hide_path_match((const char __user *)PT_REGS_PARM2(regs)))
        return -ENOENT;

    return app_hide_orig_openat2(regs);
}
#endif

static long __nocfi app_hide_newfstatat(const struct pt_regs *regs)
{
    if (!app_hide_should_skip() &&
        app_hide_path_match((const char __user *)PT_REGS_PARM2(regs)))
        return -ENOENT;

    return app_hide_orig_newfstatat(regs);
}

#ifdef __NR_stat
static long __nocfi app_hide_stat(const struct pt_regs *regs)
{
    if (!app_hide_should_skip() &&
        app_hide_path_match((const char __user *)PT_REGS_PARM1(regs)))
        return -ENOENT;

    return app_hide_orig_stat(regs);
}
#endif

#ifdef __NR_getdents
static long __nocfi app_hide_getdents(const struct pt_regs *regs)
{
    if (!app_hide_should_skip() &&
        app_hide_fd_is_adb_dir((unsigned int)PT_REGS_PARM1(regs)))
        return -ENOENT;

    return app_hide_orig_getdents(regs);
}
#endif

#ifdef __NR_getdents64
static long __nocfi app_hide_getdents64(const struct pt_regs *regs)
{
    if (!app_hide_should_skip() &&
        app_hide_fd_is_adb_dir((unsigned int)PT_REGS_PARM1(regs)))
        return -ENOENT;

    return app_hide_orig_getdents64(regs);
}
#endif

void __init ksu_app_domain_hide_init(void)
{
    if (!ksu_syscall_table)
        return;

    ksu_syscall_table_hook(__NR_openat, (syscall_fn_t)app_hide_openat,
                           &app_hide_orig_openat);
#ifdef __NR_openat2
    ksu_syscall_table_hook(__NR_openat2, (syscall_fn_t)app_hide_openat2,
                           &app_hide_orig_openat2);
#endif
    ksu_syscall_table_hook(__NR_newfstatat, (syscall_fn_t)app_hide_newfstatat,
                           &app_hide_orig_newfstatat);
#ifdef __NR_stat
    ksu_syscall_table_hook(__NR_stat, (syscall_fn_t)app_hide_stat, &app_hide_orig_stat);
#endif
#ifdef __NR_getdents
    ksu_syscall_table_hook(__NR_getdents, (syscall_fn_t)app_hide_getdents,
                           &app_hide_orig_getdents);
#endif
#ifdef __NR_getdents64
    ksu_syscall_table_hook(__NR_getdents64, (syscall_fn_t)app_hide_getdents64,
                           &app_hide_orig_getdents64);
#endif

    pr_info("app_domain_hide: installed, path %s\n", APP_HIDE_PATH);
}

void __exit ksu_app_domain_hide_exit(void)
{
    if (!ksu_syscall_table)
        return;

    ksu_syscall_table_unhook(__NR_openat);
#ifdef __NR_openat2
    ksu_syscall_table_unhook(__NR_openat2);
#endif
    ksu_syscall_table_unhook(__NR_newfstatat);
#ifdef __NR_stat
    ksu_syscall_table_unhook(__NR_stat);
#endif
#ifdef __NR_getdents
    ksu_syscall_table_unhook(__NR_getdents);
#endif
#ifdef __NR_getdents64
    ksu_syscall_table_unhook(__NR_getdents64);
#endif

    pr_info("app_domain_hide: uninstalled\n");
}
