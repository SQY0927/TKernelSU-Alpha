#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <asm/unistd.h>

#include "arch.h"
#include "feature/app_domain_hide.h"
#include "feature/domain_hide.h"
#include "feature/hide_policy.h"
#include "hook/lsm_hook.h"
#include "hook/syscall_hook.h"
#include "klog.h" // IWYU pragma: keep

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#define app_hide_fd_file(f) fd_file(f)
#define app_hide_fd_empty(f) fd_empty(f)
#else
#define app_hide_fd_file(f) ((f).file)
#define app_hide_fd_empty(f) (!(f).file)
#endif

#define APP_HIDE_PATH "/data/adb"
#define APP_HIDE_PATH_LEN (sizeof(APP_HIDE_PATH) - 1)
#define APP_HIDE_MAX_COMP 10

/*
 * x86_64 的 gki_defconfig 打开 -Wframe-larger-than=2048 且 -Werror。
 * PATH_MAX(4096) 的栈缓冲会把帧撑爆，这里缩到 1KB：隐藏目标的解析路径
 * 都很短；用户态超长路径只按头部组件判定（绝对路径）或直接放行（相对
 * 路径），最终由 LSM 侧按解析后的 dentry 路径兜底，不会形成泄漏。
 */
#define KSU_APP_HIDE_PATH_BUF 1024U
#define KSU_APP_HIDE_USER_BUF 512U

struct app_hide_comp {
    const char *p;
    size_t len;
};

static syscall_fn_t app_hide_orig_openat;
#ifdef __NR_openat2
static syscall_fn_t app_hide_orig_openat2;
#endif
static syscall_fn_t app_hide_orig_newfstatat;
#ifdef __NR_stat
static syscall_fn_t app_hide_orig_stat;
#endif
#ifdef __NR_statx
static syscall_fn_t app_hide_orig_statx;
#endif
#ifdef __NR_faccessat
static syscall_fn_t app_hide_orig_faccessat;
#endif
#ifdef __NR_faccessat2
static syscall_fn_t app_hide_orig_faccessat2;
#endif
static syscall_fn_t app_hide_orig_readlinkat;
#ifdef __NR_readlink
static syscall_fn_t app_hide_orig_readlink;
#endif
static syscall_fn_t app_hide_orig_execveat;
#ifdef __NR_execve
static syscall_fn_t app_hide_orig_execve;
#endif
#ifdef __NR_getdents
static syscall_fn_t app_hide_orig_getdents;
#endif
#ifdef __NR_getdents64
static syscall_fn_t app_hide_orig_getdents64;
#endif

/*
 * 路径规范化后按组件比较，处理 . / .. / 多重斜杠。隐藏规则只关心前几段，
 * 因此最多保留 APP_HIDE_MAX_COMP 段。
 */
static size_t app_hide_components(const char *path, struct app_hide_comp *out, size_t max)
{
    size_t n = 0;
    const char *p = path;

    if (!p)
        return 0;
    while (*p) {
        const char *part;
        size_t len;

        while (*p == '/')
            p++;
        if (!*p)
            break;
        part = p;
        while (*p && *p != '/')
            p++;
        len = p - part;

        if (len == 1 && part[0] == '.')
            continue;
        if (len == 2 && part[0] == '.' && part[1] == '.') {
            if (n)
                n--;
            continue;
        }
        if (n >= max)
            break;
        out[n].p = part;
        out[n].len = len;
        n++;
    }
    return n;
}

static bool app_hide_comp_eq(const struct app_hide_comp *c, const char *s)
{
    size_t len = strlen(s);

    return c->len == len && !memcmp(c->p, s, len);
}

static bool app_hide_comp_prefix(const struct app_hide_comp *c, const char *s)
{
    size_t len = strlen(s);

    return c->len >= len && !memcmp(c->p, s, len);
}

/*
 * 返回命中的对象名（规则表/审计表用），未命中返回 NULL。
 * kmsg 属于 dmesg 类别，其余都属于 file 类别。
 */
static noinline const char *app_hide_normalized_path_obj(const char *path)
{
    struct app_hide_comp c[APP_HIDE_MAX_COMP];
    size_t n = app_hide_components(path, c, APP_HIDE_MAX_COMP);

    if (n >= 2 && app_hide_comp_eq(&c[0], "data") && app_hide_comp_eq(&c[1], "adb"))
        return "adb";
    if (n >= 3 && app_hide_comp_eq(&c[0], "system") && app_hide_comp_eq(&c[1], "bin") &&
        app_hide_comp_prefix(&c[2], "ksu"))
        return "ksud";
    if (n >= 3 && app_hide_comp_eq(&c[0], "system") && app_hide_comp_eq(&c[1], "xbin") &&
        app_hide_comp_prefix(&c[2], "ksu"))
        return "ksud";
    if (n >= 2 && app_hide_comp_eq(&c[0], "sbin") && app_hide_comp_prefix(&c[1], "ksu"))
        return "ksud";
    if (n >= 3 && app_hide_comp_eq(&c[0], "vendor") && app_hide_comp_eq(&c[1], "bin") &&
        app_hide_comp_prefix(&c[2], "ksu"))
        return "ksud";
    if (n == 2 && app_hide_comp_eq(&c[0], "dev") && app_hide_comp_eq(&c[1], "kmsg"))
        return "kmsg";
    if (n >= 3 && app_hide_comp_eq(&c[0], "sys") && app_hide_comp_eq(&c[1], "module") &&
        (app_hide_comp_prefix(&c[2], "kernelsu") || app_hide_comp_eq(&c[2], "ksu")))
        return "sys_module";
    /*
     * 模块 BTF：/sys/kernel/btf/<模块名> 是 0444 文件，内容含全部 ksu_* 类型
     * 与函数名；kobject_del() 只删 /sys/module，不影响这一份。
     */
    if (n >= 4 && app_hide_comp_eq(&c[0], "sys") && app_hide_comp_eq(&c[1], "kernel") &&
        app_hide_comp_eq(&c[2], "btf") &&
        (app_hide_comp_prefix(&c[3], "kernelsu") || app_hide_comp_eq(&c[3], "ksu")))
        return "sys_btf";
    /* /proc/sched_debug 会打印 runnable task 的 comm+pid，整文件对外隐藏 */
    if (n >= 2 && app_hide_comp_eq(&c[0], "proc") && app_hide_comp_eq(&c[1], "sched_debug"))
        return "proc_sched";

    /*
     * dentry_path_raw() 给的是相对文件系统根的路径：/data、/system 等是
     * 独立挂载点，因此这里同时接受去掉挂载点前缀的形式。
     */
    if (n >= 1 && app_hide_comp_eq(&c[0], "adb"))
        return "adb";
    if (n >= 2 && app_hide_comp_eq(&c[0], "bin") && app_hide_comp_prefix(&c[1], "ksu"))
        return "ksud";
    if (n >= 1 && app_hide_comp_eq(&c[0], "kmsg"))
        return "kmsg";
    if (n >= 2 && app_hide_comp_eq(&c[0], "module") &&
        (app_hide_comp_prefix(&c[1], "kernelsu") || app_hide_comp_eq(&c[1], "ksu")))
        return "sys_module";
    /* sysfs 独立挂载，dentry 路径形如 /kernel/btf/kernelsu */
    if (n >= 3 && app_hide_comp_eq(&c[0], "kernel") && app_hide_comp_eq(&c[1], "btf") &&
        (app_hide_comp_prefix(&c[2], "kernelsu") || app_hide_comp_eq(&c[2], "ksu")))
        return "sys_btf";
    return NULL;
}

static bool app_hide_should_hide_obj(const char *obj, const char *op)
{
    enum ksu_hide_cat cat = KSU_HIDE_CAT_FILE;

    if (!obj)
        return false;
    if (!strcmp(obj, "kmsg"))
        cat = KSU_HIDE_CAT_DMESG;
    return ksu_hide_should_hide(cat, obj, op);
}

static const char *app_hide_path_obj(const struct path *path)
{
    char buf[KSU_APP_HIDE_PATH_BUF];
    const char *raw;

    if (!path || !path->dentry)
        return NULL;
    raw = dentry_path_raw(path->dentry, buf, sizeof(buf));
    if (IS_ERR(raw))
        return NULL;
    return app_hide_normalized_path_obj(raw);
}

static bool app_hide_proc_root_file_hidden(const struct path *path);

bool ksu_app_domain_hide_inode_hidden(struct inode *inode)
{
    struct dentry *aliases[KSU_ALIAS_MAX];
    unsigned int count, i;
    bool hidden = false;

    if (!inode || !ksu_hide_source_is_app())
        return false;

    count = ksu_domain_hide_get_aliases(inode, aliases, ARRAY_SIZE(aliases));
    for (i = 0; i < count && !hidden; i++) {
        char buf[KSU_APP_HIDE_PATH_BUF];
        const char *raw = dentry_path_raw(aliases[i], buf, sizeof(buf));

        if (!IS_ERR(raw)) {
            const char *obj = app_hide_normalized_path_obj(raw);

            if (obj && app_hide_should_hide_obj(obj, "read"))
                hidden = true;
            else if (inode->i_sb && inode->i_sb->s_magic == PROC_SUPER_MAGIC &&
                     !strcmp(raw, "/sched_debug") &&
                     app_hide_should_hide_obj("proc_sched", "read"))
                hidden = true;
        }
        dput(aliases[i]);
    }
    return hidden;
}

bool ksu_app_domain_hide_path_hidden(const struct path *path)
{
    if (!ksu_hide_source_is_app())
        return false;
    if (app_hide_proc_root_file_hidden(path))
        return true;
    return app_hide_should_hide_obj(app_hide_path_obj(path), "read");
}

static bool app_hide_pid_name_hidden(const char *name, size_t len)
{
    unsigned long value = 0;
    size_t i;

    if (!name || !len)
        return false;
    for (i = 0; i < len; i++) {
        if (name[i] < '0' || name[i] > '9' || value > 10000000)
            return false;
        value = value * 10 + (unsigned long)(name[i] - '0');
    }
    if (!value || !ksu_hide_should_hide(KSU_HIDE_CAT_PROC, "pid", "read"))
        return false;
    return ksu_domain_hide_proc_pid_hidden((pid_t)value);
}

/*
 * 规范化用户态字符串后判断是否为 /proc/<pid>（pid 属于 ksu 域）。
 * 处理 . / .. / 多重斜杠，与 /data/adb 的判定方式保持一致。
 */
static noinline bool app_hide_normalized_proc_pid_hidden(const char *path)
{
    struct app_hide_comp c[APP_HIDE_MAX_COMP];
    size_t n = app_hide_components(path, c, APP_HIDE_MAX_COMP);

    return n >= 2 && app_hide_comp_eq(&c[0], "proc") &&
           app_hide_pid_name_hidden(c[1].p, c[1].len);
}

/* 路径本身就是 procfs 时，第一段即为 pid。 */
static bool app_hide_first_component_pid_hidden(const char *path)
{
    const char *p = path;
    size_t len = 0;

    if (!p)
        return false;
    while (*p == '/')
        p++;
    while (p[len] && p[len] != '/')
        len++;
    return app_hide_pid_name_hidden(p, len);
}

static bool app_hide_path_is_procfs(const struct path *path)
{
    return path && path->dentry && path->dentry->d_inode &&
           path->dentry->d_inode->i_sb &&
           path->dentry->d_inode->i_sb->s_magic == PROC_SUPER_MAGIC;
}

/*
 * procfs 根目录下需要整文件隐藏的调试文件。dentry_path_raw 相对 procfs
 * 挂载根，所以 /proc/sched_debug 在这里是 "/sched_debug"。
 */
static bool app_hide_proc_root_file_hidden(const struct path *path)
{
    char buf[64];
    const char *raw;

    if (!app_hide_path_is_procfs(path))
        return false;
    raw = dentry_path_raw(path->dentry, buf, sizeof(buf));
    if (IS_ERR(raw))
        return false;
    if (!strcmp(raw, "/sched_debug"))
        return app_hide_should_hide_obj("proc_sched", "read");
    return false;
}

/* dfd 已确认在 procfs 上：相对路径首段就是根目录文件名 */
static noinline bool app_hide_proc_root_name_hidden(const char *path)
{
    struct app_hide_comp c[APP_HIDE_MAX_COMP];
    size_t n = app_hide_components(path, c, APP_HIDE_MAX_COMP);

    if (n >= 1 && app_hide_comp_eq(&c[0], "sched_debug"))
        return app_hide_should_hide_obj("proc_sched", "read");
    return false;
}

/*
 * 单次解析同时判定 /data/adb 与 /proc/<ksu pid>，避免热路径上重复做
 * fdget + dentry_path_raw。
 */
static bool app_hide_user_path_match(int dfd, const char __user *filename_user)
{
    char user_path[KSU_APP_HIDE_USER_BUF];
    long len;
    struct path base;
    const char *base_path;
    char base_buf[KSU_APP_HIDE_PATH_BUF];
    size_t base_len, user_len;
    const char *obj;
    bool hidden;

    if (!filename_user)
        return false;

    /*
     * 必须用会缺页的 strncpy_from_user：nofault 在页不在内存时直接失败，
     * 会让我们判定“不隐藏”，而原 syscall 随后把页 fault 进来并成功执行，
     * 形成可绕过隐藏的口子。这里在进程上下文，允许缺页/睡眠。
     */
    len = strncpy_from_user(user_path, filename_user, sizeof(user_path) - 1);
    if (len < 0)
        return false;

    if (user_path[0] == '/') {
        /*
         * 绝对路径被截断只影响尾部，头部组件仍完整，可以直接判定；
         * 相对路径被截断则无法可靠拼接，交给 LSM 侧的 dentry 路径兜底。
         */
        obj = app_hide_normalized_path_obj(user_path);
        return app_hide_should_hide_obj(obj, "access") ||
               app_hide_normalized_proc_pid_hidden(user_path);
    }
    if (len >= (long)sizeof(user_path) - 1)
        return false;

    if (dfd == AT_FDCWD) {
        /* get_fs_pwd() 在所有目标内核里都返回 void，current->fs 必然存在 */
        get_fs_pwd(current->fs, &base);
    } else {
        struct fd f = fdget(dfd);

        if (app_hide_fd_empty(f))
            return false;
        base = app_hide_fd_file(f)->f_path;
        path_get(&base);
        fdput(f);
    }

    /*
     * dfd 本身在 procfs 上：相对路径的第一段就是 pid（或落在已被隐藏的
     * 目录里，例如 app 先 chdir 到 /proc/<ksu pid>）。
     */
    if (app_hide_path_is_procfs(&base)) {
        hidden = ksu_domain_hide_path_hidden(&base) ||
                 app_hide_first_component_pid_hidden(user_path) ||
                 app_hide_proc_root_name_hidden(user_path);
        path_put(&base);
        return hidden;
    }

    base_path = dentry_path_raw(base.dentry, base_buf, sizeof(base_buf));
    if (IS_ERR(base_path)) {
        path_put(&base);
        return false;
    }

    base_len = strlen(base_path);
    user_len = strlen(user_path);
    if (!base_len || base_len + 1 + user_len + 1 > sizeof(base_buf)) {
        path_put(&base);
        return false;
    }
    memmove(base_buf + base_len + 1, user_path, user_len + 1);
    base_buf[base_len] = '/';
    path_put(&base);

    obj = app_hide_normalized_path_obj(base_buf);
    return app_hide_should_hide_obj(obj, "access") ||
           app_hide_normalized_proc_pid_hidden(base_buf);
}

bool ksu_app_domain_hide_blocks_path(int dfd, const char __user *filename)
{
    if (!ksu_hide_source_is_app())
        return false;
    return app_hide_user_path_match(dfd, filename);
}

static bool app_hide_readlink_result_hidden(int dfd, const char __user *filename_user,
                                            char __user *user_buf, long ret)
{
    char *target;
    char *full_path;
    const char *parent;
    struct path link_path;
    size_t parent_len, target_len;
    bool hidden = false;

    if (ret <= 0 || ret >= PATH_MAX)
        return false;
    target = kmalloc(PATH_MAX, GFP_KERNEL);
    full_path = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!target || !full_path) {
        kfree(target);
        kfree(full_path);
        return true;
    }
    if (copy_from_user(target, user_buf, (size_t)ret)) {
        kfree(target);
        kfree(full_path);
        return true;
    }
    target[ret] = '\0';

    if (user_path_at(dfd, filename_user, &link_path, 0)) {
        hidden = true;
        goto out;
    }

    if (ksu_app_domain_hide_inode_hidden(link_path.dentry->d_inode) ||
        ksu_app_domain_hide_inode_hidden(link_path.dentry->d_parent->d_inode)) {
        path_put(&link_path);
        hidden = true;
        goto out;
    }

    if (target[0] == '/') {
        hidden = app_hide_should_hide_obj(app_hide_normalized_path_obj(target), "access");
        path_put(&link_path);
        goto out;
    }

    parent = dentry_path_raw(link_path.dentry->d_parent, full_path, PATH_MAX);
    if (IS_ERR(parent)) {
        path_put(&link_path);
        goto out;
    }
    parent_len = strlen(parent);
    target_len = strlen(target);
    if (parent_len && parent_len + 1 + target_len + 1 <= PATH_MAX) {
        memmove(full_path + parent_len + 1, target, target_len + 1);
        full_path[parent_len] = '/';
        hidden = app_hide_should_hide_obj(app_hide_normalized_path_obj(full_path), "access");
    }
    path_put(&link_path);

out:
    kfree(target);
    kfree(full_path);
    return hidden;
}

enum ksu_app_hide_dir ksu_app_domain_hide_dir_kind(unsigned int fd)
{
    struct fd f = fdget(fd);
    char buf[KSU_APP_HIDE_PATH_BUF];
    const char *raw;
    const char *obj;
    enum ksu_app_hide_dir kind = KSU_APP_HIDE_DIR_NONE;

    if (app_hide_fd_empty(f))
        return KSU_APP_HIDE_DIR_NONE;
    raw = dentry_path_raw(app_hide_fd_file(f)->f_path.dentry, buf, sizeof(buf));
    if (!IS_ERR(raw)) {
        if (!strcmp(raw, "/data") || !strcmp(raw, "/"))
            kind = KSU_APP_HIDE_DIR_DATA;
        else if (!strcmp(raw, "/sys/module") || !strcmp(raw, "/module"))
            kind = KSU_APP_HIDE_DIR_SYS_MODULE;
        else if (!strcmp(raw, "/sys/kernel/btf") || !strcmp(raw, "/kernel/btf"))
            kind = KSU_APP_HIDE_DIR_SYS_BTF;
        else {
            obj = app_hide_normalized_path_obj(raw);
            if (obj && !strcmp(obj, "adb"))
                kind = KSU_APP_HIDE_DIR_ADB;
        }
    }
    fdput(f);
    return kind;
}

bool ksu_app_domain_hide_dirent_by_kind(enum ksu_app_hide_dir kind, const char *name, size_t len)
{
    if (!name || !len)
        return false;
    switch (kind) {
    case KSU_APP_HIDE_DIR_DATA:
        if (len == 3 && !memcmp(name, "adb", 3))
            return ksu_hide_should_hide(KSU_HIDE_CAT_FILE, "adb", "readdir");
        return false;
    case KSU_APP_HIDE_DIR_SYS_MODULE: {
        struct app_hide_comp c = { .p = name, .len = len };

        if (app_hide_comp_prefix(&c, "kernelsu") || app_hide_comp_eq(&c, "ksu"))
            return ksu_hide_should_hide(KSU_HIDE_CAT_FILE, "sys_module", "readdir");
        return false;
    }
    case KSU_APP_HIDE_DIR_SYS_BTF: {
        struct app_hide_comp c = { .p = name, .len = len };

        if (app_hide_comp_prefix(&c, "kernelsu") || app_hide_comp_eq(&c, "ksu"))
            return ksu_hide_should_hide(KSU_HIDE_CAT_FILE, "sys_btf", "readdir");
        return false;
    }
    case KSU_APP_HIDE_DIR_ADB:
        return ksu_hide_should_hide(KSU_HIDE_CAT_FILE, "adb", "readdir");
    default:
        return false;
    }
}

bool ksu_app_domain_hide_dirent_hidden(unsigned int fd, const char *name, size_t len)
{
    if (!name || !len || !ksu_hide_source_is_app())
        return false;
    return ksu_app_domain_hide_dirent_by_kind(ksu_app_domain_hide_dir_kind(fd), name, len);
}

bool ksu_app_domain_hide_fd_needs_filter(unsigned int fd)
{
    if (!ksu_hide_source_is_app())
        return false;
    return ksu_app_domain_hide_dir_kind(fd) != KSU_APP_HIDE_DIR_NONE;
}

static bool app_hide_fd_is_hidden_dir(unsigned int fd)
{
    return ksu_app_domain_hide_dir_kind(fd) == KSU_APP_HIDE_DIR_ADB;
}

static long __nocfi app_hide_openat(const struct pt_regs *regs)
{
    if (ksu_app_domain_hide_blocks_path((int)PT_REGS_PARM1(regs),
                                       (const char __user *)PT_REGS_PARM2(regs)))
        return -ENOENT;
    return app_hide_orig_openat(regs);
}

#ifdef __NR_openat2
static long __nocfi app_hide_openat2(const struct pt_regs *regs)
{
    if (ksu_app_domain_hide_blocks_path((int)PT_REGS_PARM1(regs),
                                       (const char __user *)PT_REGS_PARM2(regs)))
        return -ENOENT;
    return app_hide_orig_openat2(regs);
}
#endif

static long __nocfi app_hide_newfstatat(const struct pt_regs *regs)
{
    if (ksu_app_domain_hide_blocks_path((int)PT_REGS_PARM1(regs),
                                       (const char __user *)PT_REGS_PARM2(regs)))
        return -ENOENT;
    return app_hide_orig_newfstatat(regs);
}

#ifdef __NR_stat
static long __nocfi app_hide_stat(const struct pt_regs *regs)
{
    if (ksu_app_domain_hide_blocks_path(AT_FDCWD, (const char __user *)PT_REGS_PARM1(regs)))
        return -ENOENT;
    return app_hide_orig_stat(regs);
}
#endif

#ifdef __NR_statx
static long __nocfi app_hide_statx(const struct pt_regs *regs)
{
    if (ksu_app_domain_hide_blocks_path((int)PT_REGS_PARM1(regs),
                                       (const char __user *)PT_REGS_PARM2(regs)))
        return -ENOENT;
    return app_hide_orig_statx(regs);
}
#endif

#ifdef __NR_faccessat
static long __nocfi app_hide_faccessat(const struct pt_regs *regs)
{
    if (ksu_app_domain_hide_blocks_path((int)PT_REGS_PARM1(regs),
                                       (const char __user *)PT_REGS_PARM2(regs)))
        return -ENOENT;
    return app_hide_orig_faccessat(regs);
}
#endif

#ifdef __NR_faccessat2
static long __nocfi app_hide_faccessat2(const struct pt_regs *regs)
{
    if (ksu_app_domain_hide_blocks_path((int)PT_REGS_PARM1(regs),
                                       (const char __user *)PT_REGS_PARM2(regs)))
        return -ENOENT;
    return app_hide_orig_faccessat2(regs);
}
#endif

static long __nocfi app_hide_readlinkat(const struct pt_regs *regs)
{
    long ret;
    int dfd = (int)PT_REGS_PARM1(regs);
    const char __user *filename = (const char __user *)PT_REGS_PARM2(regs);
    char __user *user_buf = (char __user *)PT_REGS_PARM3(regs);

    if (ksu_app_domain_hide_blocks_path(dfd, filename))
        return -ENOENT;
    ret = app_hide_orig_readlinkat(regs);
    if (ret > 0 && ksu_hide_source_is_app() &&
        app_hide_readlink_result_hidden(dfd, filename, user_buf, ret)) {
        (void)clear_user(user_buf, (size_t)ret);
        return -ENOENT;
    }
    return ret;
}

#ifdef __NR_readlink
static long __nocfi app_hide_readlink(const struct pt_regs *regs)
{
    long ret;
    const char __user *filename = (const char __user *)PT_REGS_PARM1(regs);
    char __user *user_buf = (char __user *)PT_REGS_PARM2(regs);

    if (ksu_app_domain_hide_blocks_path(AT_FDCWD, filename))
        return -ENOENT;
    ret = app_hide_orig_readlink(regs);
    if (ret > 0 && ksu_hide_source_is_app() &&
        app_hide_readlink_result_hidden(AT_FDCWD, filename, user_buf, ret)) {
        (void)clear_user(user_buf, (size_t)ret);
        return -ENOENT;
    }
    return ret;
}
#endif

static long __nocfi app_hide_execveat(const struct pt_regs *regs)
{
    if (ksu_app_domain_hide_blocks_path((int)PT_REGS_PARM1(regs),
                                       (const char __user *)PT_REGS_PARM2(regs)))
        return -ENOENT;
    return app_hide_orig_execveat(regs);
}

#ifdef __NR_execve
static long __nocfi app_hide_execve(const struct pt_regs *regs)
{
    if (ksu_app_domain_hide_blocks_path(AT_FDCWD, (const char __user *)PT_REGS_PARM1(regs)))
        return -ENOENT;
    return app_hide_orig_execve(regs);
}
#endif

static long __nocfi app_hide_filter_getdents(const struct pt_regs *regs,
                                             syscall_fn_t original,
                                             enum ksu_getdents_format format,
                                             unsigned int fd, void __user *dirp)
{
    long ret, filtered;
    void *scratch = NULL;
    int ret_prep;

    if (!ksu_hide_source_is_app())
        return original(regs);

    ret_prep = ksu_domain_hide_prepare_getdents(fd, (size_t)PT_REGS_PARM3(regs), &scratch);
    if (ret_prep)
        return ret_prep;

    if (ksu_hide_source_is_app() && app_hide_fd_is_hidden_dir(fd)) {
        kfree(scratch);
        return -ENOENT;
    }

    do {
        ret = original(regs);
        filtered = ksu_domain_hide_filter_getdents(fd, dirp, ret, format, scratch);
    } while (ret > 0 && filtered == 0);

    kfree(scratch);
    return filtered;
}

#ifdef __NR_getdents
static long __nocfi app_hide_getdents(const struct pt_regs *regs)
{
    return app_hide_filter_getdents(regs, app_hide_orig_getdents, KSU_GETDENTS_NATIVE,
                                    (unsigned int)PT_REGS_SYSCALL_PARM1(regs),
                                    (void __user *)PT_REGS_PARM2(regs));
}
#endif

#ifdef __NR_getdents64
static long __nocfi app_hide_getdents64(const struct pt_regs *regs)
{
    return app_hide_filter_getdents(regs, app_hide_orig_getdents64, KSU_GETDENTS_64,
                                    (unsigned int)PT_REGS_SYSCALL_PARM1(regs),
                                    (void __user *)PT_REGS_PARM2(regs));
}
#endif

#if (defined(__aarch64__) && defined(CONFIG_COMPAT)) || \
    (defined(__x86_64__) && defined(CONFIG_IA32_EMULATION))
/*
 * These are the 32-bit (compat) syscall numbers, taken from
 * arch/arm/tools/syscall.tbl for aarch64 and
 * arch/x86/entry/syscalls/syscall_32.tbl for x86_64. They differ from the
 * native numbers and must not be confused with them.
 */
#define KSU_APP_HIDE_COMPAT_GETDENTS 141
#if defined(__aarch64__)
#define KSU_APP_HIDE_COMPAT_GETDENTS64 217
#define KSU_APP_HIDE_COMPAT_READLINK 85
#define KSU_APP_HIDE_COMPAT_READLINKAT 332
#else
#define KSU_APP_HIDE_COMPAT_GETDENTS64 220
#define KSU_APP_HIDE_COMPAT_READLINK 85
#define KSU_APP_HIDE_COMPAT_READLINKAT 305
#define KSU_APP_HIDE_COMPAT_READDIR 89
#endif
static syscall_fn_t app_hide_orig_compat_getdents;

/*
 * x86_64 的 IA32 compat 参数按 i386 布局放在 bx/cx/dx/si，不能用原生
 * di/si/dx 读取；aarch64 的 AArch32 参数仍在 regs[0..]。
 */
#if defined(__x86_64__)
#define APP_HIDE_COMPAT_PARM1(x) ((unsigned long)(x)->bx)
#define APP_HIDE_COMPAT_PARM2(x) ((unsigned long)(x)->cx)
#define APP_HIDE_COMPAT_PARM3(x) ((unsigned long)(x)->dx)
#else
#define APP_HIDE_COMPAT_PARM1(x) ((unsigned long)PT_REGS_SYSCALL_PARM1(x))
#define APP_HIDE_COMPAT_PARM2(x) ((unsigned long)PT_REGS_PARM2(x))
#define APP_HIDE_COMPAT_PARM3(x) ((unsigned long)PT_REGS_PARM3(x))
#endif
static syscall_fn_t app_hide_orig_compat_getdents64;
static syscall_fn_t app_hide_orig_compat_readlink;
static syscall_fn_t app_hide_orig_compat_readlinkat;
#if defined(__x86_64__)
static syscall_fn_t app_hide_orig_compat_readdir;
#endif

static long __nocfi app_hide_compat_getdents(const struct pt_regs *regs)
{
    return app_hide_filter_getdents(regs, app_hide_orig_compat_getdents, KSU_GETDENTS_COMPAT,
                                    (unsigned int)APP_HIDE_COMPAT_PARM1(regs),
                                    (void __user *)APP_HIDE_COMPAT_PARM2(regs));
}

static long __nocfi app_hide_compat_getdents64(const struct pt_regs *regs)
{
    return app_hide_filter_getdents(regs, app_hide_orig_compat_getdents64, KSU_GETDENTS_64,
                                    (unsigned int)APP_HIDE_COMPAT_PARM1(regs),
                                    (void __user *)APP_HIDE_COMPAT_PARM2(regs));
}

static long __nocfi app_hide_compat_readlinkat(const struct pt_regs *regs)
{
    long ret;
    int dfd = (int)APP_HIDE_COMPAT_PARM1(regs);
    const char __user *filename = (const char __user *)APP_HIDE_COMPAT_PARM2(regs);
    char __user *user_buf = (char __user *)APP_HIDE_COMPAT_PARM3(regs);

    if (ksu_app_domain_hide_blocks_path(dfd, filename))
        return -ENOENT;
    ret = app_hide_orig_compat_readlinkat(regs);
    if (ret > 0 && ksu_hide_source_is_app() &&
        app_hide_readlink_result_hidden(dfd, filename, user_buf, ret)) {
        (void)clear_user(user_buf, (size_t)ret);
        return -ENOENT;
    }
    return ret;
}

static long __nocfi app_hide_compat_readlink(const struct pt_regs *regs)
{
    long ret;
    const char __user *filename = (const char __user *)APP_HIDE_COMPAT_PARM1(regs);
    char __user *user_buf = (char __user *)APP_HIDE_COMPAT_PARM2(regs);

    if (ksu_app_domain_hide_blocks_path(AT_FDCWD, filename))
        return -ENOENT;
    ret = app_hide_orig_compat_readlink(regs);
    if (ret > 0 && ksu_hide_source_is_app() &&
        app_hide_readlink_result_hidden(AT_FDCWD, filename, user_buf, ret)) {
        (void)clear_user(user_buf, (size_t)ret);
        return -ENOENT;
    }
    return ret;
}

#if defined(__x86_64__)
struct app_hide_compat_old_dirent {
    u32 d_ino;
    u32 d_offset;
    u16 d_namlen;
} __packed;

static long __nocfi app_hide_compat_readdir(const struct pt_regs *regs)
{
    unsigned int fd = (unsigned int)APP_HIDE_COMPAT_PARM1(regs);
    char __user *dirp = (char __user *)APP_HIDE_COMPAT_PARM2(regs);

    if (ksu_hide_source_is_app() && app_hide_fd_is_hidden_dir(fd))
        return -ENOENT;
    if (!ksu_domain_hide_fd_needs_filter(fd))
        return app_hide_orig_compat_readdir(regs);

    for (;;) {
        struct app_hide_compat_old_dirent head;
        char name[256];
        long ret = app_hide_orig_compat_readdir(regs);

        if (ret != 1)
            return ret;
        if (copy_from_user(&head, dirp, sizeof(head)))
            return -EFAULT;
        if (head.d_namlen >= sizeof(name))
            return -EIO;
        if (copy_from_user(name, dirp + sizeof(head), head.d_namlen + 1))
            return -EFAULT;
        if (!ksu_domain_hide_dirent_name_hidden(fd, name, head.d_namlen))
            return ret;
        (void)clear_user(dirp, sizeof(head) + head.d_namlen + 1);
    }
}
#endif
#endif

typedef int (*app_hide_file_open_fn)(struct file *);
static int app_hide_file_open(struct file *file);

static struct ksu_lsm_hook app_hide_file_open_hook =
    KSU_LSM_HOOK_INIT(file_open, "selinux_file_open", app_hide_file_open, 0);

static int app_hide_file_open(struct file *file)
{
    app_hide_file_open_fn original = (app_hide_file_open_fn)app_hide_file_open_hook.original;

    if (file && (ksu_domain_hide_path_hidden(&file->f_path) ||
                 ksu_app_domain_hide_path_hidden(&file->f_path) ||
                 ksu_app_domain_hide_inode_hidden(file_inode(file))))
        return -ENOENT;
    return original(file);
}

void __init ksu_app_domain_hide_init(void)
{
    if (ksu_lsm_hook(&app_hide_file_open_hook))
        pr_err("app_domain_hide: failed to hook file_open, using syscall checks only\n");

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
#ifdef __NR_statx
    ksu_syscall_table_hook(__NR_statx, (syscall_fn_t)app_hide_statx, &app_hide_orig_statx);
#endif
#ifdef __NR_faccessat
    ksu_syscall_table_hook(__NR_faccessat, (syscall_fn_t)app_hide_faccessat,
                           &app_hide_orig_faccessat);
#endif
#ifdef __NR_faccessat2
    ksu_syscall_table_hook(__NR_faccessat2, (syscall_fn_t)app_hide_faccessat2,
                           &app_hide_orig_faccessat2);
#endif
    ksu_syscall_table_hook(__NR_readlinkat, (syscall_fn_t)app_hide_readlinkat,
                           &app_hide_orig_readlinkat);
#ifdef __NR_readlink
    ksu_syscall_table_hook(__NR_readlink, (syscall_fn_t)app_hide_readlink,
                           &app_hide_orig_readlink);
#endif
    ksu_syscall_table_hook(__NR_execveat, (syscall_fn_t)app_hide_execveat,
                           &app_hide_orig_execveat);
#ifdef __NR_execve
    ksu_syscall_table_hook(__NR_execve, (syscall_fn_t)app_hide_execve,
                           &app_hide_orig_execve);
#endif
#ifdef __NR_getdents
    ksu_syscall_table_hook(__NR_getdents, (syscall_fn_t)app_hide_getdents,
                           &app_hide_orig_getdents);
#endif
#ifdef __NR_getdents64
    ksu_syscall_table_hook(__NR_getdents64, (syscall_fn_t)app_hide_getdents64,
                           &app_hide_orig_getdents64);
#endif

#if (defined(__aarch64__) && defined(CONFIG_COMPAT)) || \
    (defined(__x86_64__) && defined(CONFIG_IA32_EMULATION))
    if (ksu_compat_syscall_table_hook(KSU_APP_HIDE_COMPAT_GETDENTS,
                                      (syscall_fn_t)app_hide_compat_getdents,
                                      &app_hide_orig_compat_getdents))
        pr_warn("app_domain_hide: compat getdents hook unavailable\n");
    if (ksu_compat_syscall_table_hook(KSU_APP_HIDE_COMPAT_GETDENTS64,
                                      (syscall_fn_t)app_hide_compat_getdents64,
                                      &app_hide_orig_compat_getdents64))
        pr_warn("app_domain_hide: compat getdents64 hook unavailable\n");
    if (ksu_compat_syscall_table_hook(KSU_APP_HIDE_COMPAT_READLINK,
                                      (syscall_fn_t)app_hide_compat_readlink,
                                      &app_hide_orig_compat_readlink))
        pr_warn("app_domain_hide: compat readlink hook unavailable\n");
    if (ksu_compat_syscall_table_hook(KSU_APP_HIDE_COMPAT_READLINKAT,
                                      (syscall_fn_t)app_hide_compat_readlinkat,
                                      &app_hide_orig_compat_readlinkat))
        pr_warn("app_domain_hide: compat readlinkat hook unavailable\n");
#if defined(__x86_64__)
    if (ksu_compat_syscall_table_hook(KSU_APP_HIDE_COMPAT_READDIR,
                                      (syscall_fn_t)app_hide_compat_readdir,
                                      &app_hide_orig_compat_readdir))
        pr_warn("app_domain_hide: compat readdir hook unavailable\n");
#endif
#endif

    pr_info("app_domain_hide: installed, path %s\n", APP_HIDE_PATH);
}

void __exit ksu_app_domain_hide_exit(void)
{
    ksu_lsm_unhook(&app_hide_file_open_hook);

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
#ifdef __NR_statx
    ksu_syscall_table_unhook(__NR_statx);
#endif
#ifdef __NR_faccessat
    ksu_syscall_table_unhook(__NR_faccessat);
#endif
#ifdef __NR_faccessat2
    ksu_syscall_table_unhook(__NR_faccessat2);
#endif
    ksu_syscall_table_unhook(__NR_readlinkat);
#ifdef __NR_readlink
    ksu_syscall_table_unhook(__NR_readlink);
#endif
    ksu_syscall_table_unhook(__NR_execveat);
#ifdef __NR_execve
    ksu_syscall_table_unhook(__NR_execve);
#endif
#ifdef __NR_getdents
    ksu_syscall_table_unhook(__NR_getdents);
#endif
#ifdef __NR_getdents64
    ksu_syscall_table_unhook(__NR_getdents64);
#endif
#if (defined(__aarch64__) && defined(CONFIG_COMPAT)) || \
    (defined(__x86_64__) && defined(CONFIG_IA32_EMULATION))
    ksu_compat_syscall_table_unhook(KSU_APP_HIDE_COMPAT_GETDENTS);
    ksu_compat_syscall_table_unhook(KSU_APP_HIDE_COMPAT_GETDENTS64);
    ksu_compat_syscall_table_unhook(KSU_APP_HIDE_COMPAT_READLINK);
    ksu_compat_syscall_table_unhook(KSU_APP_HIDE_COMPAT_READLINKAT);
#if defined(__x86_64__)
    ksu_compat_syscall_table_unhook(KSU_APP_HIDE_COMPAT_READDIR);
#endif
#endif

    pr_info("app_domain_hide: uninstalled\n");
}
