#include <linux/atomic.h>
#include <linux/binfmts.h>
#include <linux/capability.h>
#ifdef CONFIG_COMPAT
#include <linux/compat.h>
#endif
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/dirent.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/pid.h>
#include <linux/proc_fs.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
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
#include "manager/manager_identity.h"
#include "policy/allowlist.h"
#include "policy/feature.h"
#include "selinux/selinux.h"

#define KSU_GETDENTS_PREALLOC_MAX (1024U * 1024U)
/*
 * x86_64 的 gki_defconfig 打开 -Wframe-larger-than=2048 且 -Werror，栈上的
 * PATH_MAX(4096) 缓冲会直接编译失败。隐藏目标（/proc/<pid>、/data/adb、
 * 系统 ksu 二进制、/sys/module、/sys/kernel/btf）解析后的路径都远短于此；
 * 超长路径由 syscall 侧的用户态字符串判定兜底，不会形成泄漏。
 */
#define KSU_HIDE_PATH_BUF 1024U
/* selinuxfs 超级块 magic（security/selinux/selinuxfs.c，未导出） */
#define KSU_SELINUXFS_MAGIC 0xf97cff8c
/* 5.10 等内核只把 PROC_ROOT_INO 放在 fs/proc/internal.h，这里补一个兜底 */
#ifndef PROC_ROOT_INO
#define PROC_ROOT_INO 1
#endif

/*
 * fs/readdir.c 里的 struct linux_dirent / struct compat_dirent 是文件内私有
 * 结构，内核头文件并不导出。这里按 ABI 复刻，仅用于取字段偏移：
 *   linux_dirent        : unsigned long d_ino, d_off; unsigned short d_reclen; char d_name[]
 *   compat_dirent (32bit): u32 d_ino, d_off; u16 d_reclen; char d_name[256]
 */
struct ksu_linux_dirent {
    unsigned long d_ino;
    unsigned long d_off;
    unsigned short d_reclen;
    char d_name[];
};

struct ksu_compat_dirent {
    u32 d_ino;
    u32 d_off;
    u16 d_reclen;
    char d_name[256];
};

/*
 * inode->i_dentry 的增删由 dcache 在 i_lock 下用普通 hlist 操作完成，纯 RCU
 * 遍历并不安全（hlist_add_head/hlist_del_init 都不是 RCU 版本）。这里在
 * i_lock 下取出带引用的别名 dentry，调用者逐个 dput()。
 */
unsigned int ksu_domain_hide_get_aliases(struct inode *inode, struct dentry **out,
                                         unsigned int max)
{
    struct dentry *alias;
    unsigned int n = 0;

    if (!inode || !out || !max)
        return 0;

    spin_lock(&inode->i_lock);
    hlist_for_each_entry(alias, &inode->i_dentry, d_u.d_alias) {
        if (n >= max)
            break;
        dget(alias);
        out[n++] = alias;
    }
    spin_unlock(&inode->i_lock);
    return n;
}

/*
 * proc 可见性判定：普通应用（uid>=10000）强制隐藏；uid<10000 的系统身份
 * 默认放行，只有 hide_proc 类别开关或规则表明确 deny 时才隐藏。
 */
static bool domain_hide_source_is_app(void)
{
    return ksu_hide_should_hide(KSU_HIDE_CAT_PROC, "proc", "read");
}

bool ksu_domain_hide_source_is_app(void)
{
    return ksu_hide_source_is_app();
}

static bool task_comm_is_hidden(const struct task_struct *p)
{
    /* comm 是定长 NUL 结尾字段，探测用途下无需加锁。 */
    return !strncmp(p->comm, "ksud", 4) || !strncmp(p->comm, "zygisk", 6) ||
           !strncmp(p->comm, "zn-", 3) || !strcmp(p->comm, "avclogd");
}

static bool task_self_hidden(struct task_struct *p)
{
    const struct cred *cred;
    bool hidden;

    /* 内核线程数量多且永远不属于隐藏域，跳过可避免逐条做上下文转换。 */
    if (p->flags & PF_KTHREAD)
        return false;

    cred = get_task_cred(p);
    if (!cred)
        return false;
    hidden = is_task_hidden_domain(cred);
    if (!hidden && cred->uid.val == 0)
        hidden = task_comm_is_hidden(p);
    put_cred(cred);
    return hidden;
}

/* RCU 安全版本：只用缓存 SID 和进程名，供祖先闭包遍历使用。 */
static bool task_self_hidden_cached(struct task_struct *p)
{
    const struct cred *cred;
    bool hidden;

    if (p->flags & PF_KTHREAD)
        return false;

    cred = get_task_cred(p);
    if (!cred)
        return false;
    hidden = is_task_hidden_domain_cached(cred);
    if (!hidden && cred->uid.val == 0)
        hidden = task_comm_is_hidden(p);
    put_cred(cred);
    return hidden;
}

/*
 * su 域常驻守护进程（uid==0）。只用于“被他人访问的目标”判定，
 * 不参与祖先闭包，也不能作用于 current 自身。
 */
static bool task_self_su_daemon(struct task_struct *p)
{
    const struct cred *cred;
    bool su;

    if (p->flags & PF_KTHREAD)
        return false;

    cred = get_task_cred(p);
    if (!cred)
        return false;
    su = is_task_su_daemon(cred);
    put_cred(cred);
    return su;
}

static bool task_has_hidden_ancestor(struct task_struct *p)
{
    struct task_struct *parent;
    int depth;
    bool hidden = false;

    rcu_read_lock();
    parent = rcu_dereference(p->real_parent);
    for (depth = 0; parent && depth < 8; depth++) {
        if (task_self_hidden_cached(parent)) {
            hidden = true;
            break;
        }
        parent = rcu_dereference(parent->real_parent);
    }
    rcu_read_unlock();
    return hidden;
}

static bool task_domain_hidden(struct task_struct *p)
{
    /*
     * 进程自身永远可见：App 启动时 selinux_android_setcontext() 会读
     * /proc/self/attr/current，若把自身判成隐藏域会直接导致所有 App 起不来。
     * su 守护进程只在被其它来源访问时才按隐藏目标处理，且不进入祖先闭包。
     */
    if (same_thread_group(p, current))
        return task_self_hidden(p);
    if (task_self_su_daemon(p))
        return true;
    if (task_self_hidden(p))
        return true;
    return task_has_hidden_ancestor(p);
}

static bool task_is_hidden(struct task_struct *p, u64 feature_bit)
{
    /*
     * 可见性硬规则：不再受 domain_hide 位掩码控制。feature_bit 仅为兼容
     * 既有调用方保留，任何开关都关不掉“看不到隐藏域任务”。
     */
    (void)feature_bit;
    if (!p || !domain_hide_source_is_app())
        return false;
    return task_domain_hidden(p);
}

bool ksu_domain_hide_blocks_task(struct task_struct *p, u64 feature_bit)
{
    return task_is_hidden(p, feature_bit);
}

/*
 * ptrace 类访问：PTRACE_ATTACH/PTRACE_PEEKDATA、process_vm_readv/writev、
 * /proc/<pid>/mem、kcmp 等都会落到这里。普通应用对 ksu 域任务一律当作
 * “无此进程”，既不进 SELinux 判定也不产生 AVC。
 */
typedef int (*domain_hide_ptrace_access_check_fn)(struct task_struct *, unsigned int);
static int domain_hide_ptrace_access_check(struct task_struct *child, unsigned int mode);

static struct ksu_lsm_hook domain_hide_ptrace_hook =
    KSU_LSM_HOOK_INIT(ptrace_access_check, "selinux_ptrace_access_check",
                      domain_hide_ptrace_access_check, 0);

static int domain_hide_ptrace_access_check(struct task_struct *child, unsigned int mode)
{
    domain_hide_ptrace_access_check_fn original =
        (domain_hide_ptrace_access_check_fn)domain_hide_ptrace_hook.original;

    if (task_is_hidden(child, KSU_DOMAIN_HIDE_TASKS))
        return -ESRCH;
    return original(child, mode);
}

/*
 * exec 域切换闸门：SELinux 在 selinux_bprm_creds_for_exec() 里算出目标域并
 * 写进 bprm->cred，这里在原始实现返回后再复核一次。来源是受限应用、且
 * 即将进入的域是 ksu 时直接拒绝。
 *
 * 合法 su 流程不受影响：sucompat 在真正 execveat(ksud) 之前已经通过
 * escape_with_root_profile() 把 current（含 bprm->cred）切到 ksu，此时来源
 * 判定为“已授权”，不会命中这里。
 */
typedef int (*domain_hide_bprm_creds_for_exec_fn)(struct linux_binprm *);
static int domain_hide_bprm_creds_for_exec(struct linux_binprm *bprm);

static struct ksu_lsm_hook domain_hide_bprm_hook =
    KSU_LSM_HOOK_INIT(bprm_creds_for_exec, "selinux_bprm_creds_for_exec",
                      domain_hide_bprm_creds_for_exec, 0);

static int domain_hide_bprm_creds_for_exec(struct linux_binprm *bprm)
{
    domain_hide_bprm_creds_for_exec_fn original =
        (domain_hide_bprm_creds_for_exec_fn)domain_hide_bprm_hook.original;
    int ret;

    if (!bprm)
        return 0;
    ret = original(bprm);
    if (ret)
        return ret;
    if (!bprm->cred)
        return 0;
    if (ksu_hide_source_is_app() && is_task_ksu_type(bprm->cred)) {
        pr_info("domain_hide: block app exec into ksu domain\n");
        return -EPERM;
    }
    return 0;
}

static bool inode_is_hidden(const struct inode *inode)
{
    uid_t uid;

    if (!inode)
        return false;
    if (!ksu_hide_should_hide(KSU_HIDE_CAT_FILE, "ksu", "read"))
        return false;
    if (ksu_inode_is_ksu(inode))
        return true;
    if (!ksu_inode_is_ksu_file(inode))
        return false;
    /*
     * ksu_file 标签也用于 file_wrapper 向已授权进程投递 fd；已授权 App
     * 必须保留访问，普通 App 对任何 ksu_file inode 一律当作不存在。
     */
    uid = current_uid().val;
    if (is_appuid(uid) && !ksu_uid_should_umount(uid))
        return false;
    return true;
}

static bool proc_dir_is_hidden(struct inode *inode);
static bool proc_dentry_hidden(const struct dentry *dentry);
static bool selinuxfs_inode_is_hidden(struct inode *inode);

typedef int (*domain_hide_task_kill_fn)(struct task_struct *, struct kernel_siginfo *, int,
                                        const struct cred *);
static int domain_hide_task_kill(struct task_struct *p, struct kernel_siginfo *info, int sig,
                                 const struct cred *cred);

typedef int (*domain_hide_inode_permission_fn)(struct inode *, int);
static int domain_hide_inode_permission(struct inode *inode, int mask);

/*
 * inode_setattr 的 LSM 签名跨版本不一致：
 *   5.10–6.6 : int (struct dentry *, struct iattr *)
 *   6.12+    : int (struct mnt_idmap *, struct dentry *, struct iattr *)
 * 个别厂商树可能用 user_namespace 版本。三个 shim 都定义出来，init 时按
 * 成员真实类型选择，避免写死版本边界。
 */
struct mnt_idmap;
struct user_namespace;

typedef typeof(((union security_list_options *)0)->inode_setattr) domain_hide_inode_setattr_fn;
typedef int (*domain_hide_setattr_plain_fn)(struct dentry *, struct iattr *);
typedef int (*domain_hide_setattr_ns_fn)(struct user_namespace *, struct dentry *, struct iattr *);
typedef int (*domain_hide_setattr_idmap_fn)(struct mnt_idmap *, struct dentry *, struct iattr *);

static int domain_hide_inode_setattr_plain(struct dentry *dentry, struct iattr *attr);
static int domain_hide_inode_setattr_ns(struct user_namespace *mnt_userns, struct dentry *dentry,
                                        struct iattr *attr);
static int domain_hide_inode_setattr_idmap(struct mnt_idmap *idmap, struct dentry *dentry,
                                           struct iattr *attr);

typedef int (*domain_hide_inode_getattr_fn)(const struct path *);
static int domain_hide_inode_getattr(const struct path *path);

typedef int (*domain_hide_file_permission_fn)(struct file *, int);
static int domain_hide_file_permission(struct file *file, int mask);

/*
 * xattr / inotify / fanotify 探测：这些接口在 LSM 层统一为 dentry 或 path
 * 输入，命中隐藏对象时直接当作“不存在”，避免普通应用借此枚举 ksu 痕迹。
 */
typedef int (*domain_hide_inode_getxattr_fn)(struct dentry *, const char *);
static int domain_hide_inode_getxattr(struct dentry *dentry, const char *name);

typedef int (*domain_hide_inode_listxattr_fn)(struct dentry *);
static int domain_hide_inode_listxattr(struct dentry *dentry);

typedef int (*domain_hide_path_notify_fn)(const struct path *, u64, unsigned int);
static int domain_hide_path_notify(const struct path *path, u64 mask, unsigned int obj_type);

static struct ksu_lsm_hook domain_hide_kill_hook =
    KSU_LSM_HOOK_INIT(task_kill, "selinux_task_kill", domain_hide_task_kill, 0);
static struct ksu_lsm_hook domain_hide_inode_permission_hook =
    KSU_LSM_HOOK_INIT(inode_permission, "selinux_inode_permission", domain_hide_inode_permission, 0);
static struct ksu_lsm_hook domain_hide_inode_setattr_hook =
    KSU_LSM_HOOK_INIT(inode_setattr, "selinux_inode_setattr", domain_hide_inode_setattr_plain, 0);
static struct ksu_lsm_hook domain_hide_inode_getattr_hook =
    KSU_LSM_HOOK_INIT(inode_getattr, "selinux_inode_getattr", domain_hide_inode_getattr, 0);
static struct ksu_lsm_hook domain_hide_file_permission_hook =
    KSU_LSM_HOOK_INIT(file_permission, "selinux_file_permission", domain_hide_file_permission, 0);
static struct ksu_lsm_hook domain_hide_inode_getxattr_hook =
    KSU_LSM_HOOK_INIT(inode_getxattr, "selinux_inode_getxattr", domain_hide_inode_getxattr, 0);
static struct ksu_lsm_hook domain_hide_inode_listxattr_hook =
    KSU_LSM_HOOK_INIT(inode_listxattr, "selinux_inode_listxattr", domain_hide_inode_listxattr, 0);
static struct ksu_lsm_hook domain_hide_path_notify_hook =
    KSU_LSM_HOOK_INIT(path_notify, "selinux_path_notify", domain_hide_path_notify, 0);

static int domain_hide_task_kill(struct task_struct *p, struct kernel_siginfo *info, int sig,
                                 const struct cred *cred)
{
    domain_hide_task_kill_fn original =
        (domain_hide_task_kill_fn)domain_hide_kill_hook.original;

    if (task_is_hidden(p, KSU_DOMAIN_HIDE_TASKS))
        return -ESRCH;
    return original(p, info, sig, cred);
}

/*
 * inode_permission() 在 RCU 路径遍历（mask 含 MAY_NOT_BLOCK）下不能做别名
 * 遍历/dput。这里缓存别名解析结果：首次 miss 返回 -ECHILD 让 VFS 退回
 * ref-walk 做一次解析并写入缓存，之后 RCU 命中缓存直接给出结论，不再遍历。
 *
 * 缓存键用 (inode 指针, i_ino, i_sb, i_mode) 四重校验；类别开关与模块挂载
 * 时整体清空，避免别名变化后沿用旧结论。
 */
#define KSU_INODE_CACHE_SIZE 1024
enum ksu_inode_cache_state {
    KSU_INODE_CACHE_NONE = 0,
    KSU_INODE_CACHE_NOT_HIDDEN,
    KSU_INODE_CACHE_HIDDEN,
};

struct ksu_inode_cache_entry {
    struct inode *inode;
    unsigned long ino;
    struct super_block *sb;
    umode_t mode;
    u8 state;
};

static struct ksu_inode_cache_entry domain_hide_inode_cache[KSU_INODE_CACHE_SIZE];
static DEFINE_SPINLOCK(domain_hide_inode_cache_lock);

static unsigned int domain_hide_inode_cache_slot(struct inode *inode)
{
    return ((unsigned long)inode >> 4) & (KSU_INODE_CACHE_SIZE - 1);
}

static enum ksu_inode_cache_state domain_hide_inode_cache_lookup(struct inode *inode)
{
    struct ksu_inode_cache_entry *e;
    unsigned long flags;
    enum ksu_inode_cache_state state = KSU_INODE_CACHE_NONE;

    spin_lock_irqsave(&domain_hide_inode_cache_lock, flags);
    e = &domain_hide_inode_cache[domain_hide_inode_cache_slot(inode)];
    if (e->state && e->inode == inode && e->ino == inode->i_ino &&
        e->sb == inode->i_sb && e->mode == inode->i_mode)
        state = (enum ksu_inode_cache_state)e->state;
    spin_unlock_irqrestore(&domain_hide_inode_cache_lock, flags);
    return state;
}

static void domain_hide_inode_cache_store(struct inode *inode,
                                          enum ksu_inode_cache_state state)
{
    struct ksu_inode_cache_entry *e;
    unsigned long flags;

    spin_lock_irqsave(&domain_hide_inode_cache_lock, flags);
    e = &domain_hide_inode_cache[domain_hide_inode_cache_slot(inode)];
    e->inode = inode;
    e->ino = inode->i_ino;
    e->sb = inode->i_sb;
    e->mode = inode->i_mode;
    e->state = (u8)state;
    spin_unlock_irqrestore(&domain_hide_inode_cache_lock, flags);
}

void domain_hide_flush_inode_cache(void)
{
    unsigned long flags;
    unsigned int i;

    spin_lock_irqsave(&domain_hide_inode_cache_lock, flags);
    for (i = 0; i < ARRAY_SIZE(domain_hide_inode_cache); i++)
        domain_hide_inode_cache[i].state = KSU_INODE_CACHE_NONE;
    spin_unlock_irqrestore(&domain_hide_inode_cache_lock, flags);
}

/*
 * 该 inode 是否可能需要别名解析才能判定隐藏。
 * 普通应用（uid>=10000）对任意 inode 都可能通过别名命中隐藏对象；
 * 非 App 来源已在调用方提前放行。具体结论交给 ref-walk 解析并缓存。
 */
static bool domain_hide_inode_may_hide_alias(struct inode *inode)
{
    if (!inode || !inode->i_sb)
        return false;
    return ksu_hide_source_is_app();
}

static int domain_hide_inode_permission(struct inode *inode, int mask)
{
    domain_hide_inode_permission_fn original =
        (domain_hide_inode_permission_fn)domain_hide_inode_permission_hook.original;
    enum ksu_inode_cache_state state;

    if (!inode)
        return original(inode, mask);
    /* 系统身份 / 管理器 / root / ksu 域：所有隐藏判定恒为假，直接透传。 */
    if (!ksu_hide_source_is_app())
        return original(inode, mask);

    /* 纯 SID 判定，无别名遍历，RCU 安全。 */
    if (inode_is_hidden(inode))
        return -ENOENT;

    state = domain_hide_inode_cache_lookup(inode);
    if (state == KSU_INODE_CACHE_HIDDEN)
        return -ENOENT;
    if (state == KSU_INODE_CACHE_NOT_HIDDEN)
        return original(inode, mask);

    if (mask & MAY_NOT_BLOCK) {
        /*
         * RCU 路径遍历：禁止别名遍历/dput。需要解析才能判定时返回
         * -ECHILD，让 VFS 退回 ref-walk 做一次解析并写入缓存。
         */
        if (!domain_hide_inode_may_hide_alias(inode))
            return original(inode, mask);
        return -ECHILD;
    }

    if (proc_dir_is_hidden(inode) || ksu_app_domain_hide_inode_hidden(inode)) {
        domain_hide_inode_cache_store(inode, KSU_INODE_CACHE_HIDDEN);
        return -ENOENT;
    }
    if (selinuxfs_inode_is_hidden(inode))
        return -EACCES;

    domain_hide_inode_cache_store(inode, KSU_INODE_CACHE_NOT_HIDDEN);
    return original(inode, mask);
}

/*
 * chmod/chown/truncate/utimensat 这类路径只有 dentry（可能不经过
 * inode_permission），统一在这里按路径判定。三个签名变体共享同一判定。
 */
static int domain_hide_inode_setattr_plain(struct dentry *dentry, struct iattr *attr)
{
    domain_hide_setattr_plain_fn original =
        (domain_hide_setattr_plain_fn)domain_hide_inode_setattr_hook.original;

    if (proc_dentry_hidden(dentry))
        return -ENOENT;
    return original(dentry, attr);
}

static int domain_hide_inode_setattr_ns(struct user_namespace *mnt_userns, struct dentry *dentry,
                                        struct iattr *attr)
{
    domain_hide_setattr_ns_fn original =
        (domain_hide_setattr_ns_fn)domain_hide_inode_setattr_hook.original;

    if (proc_dentry_hidden(dentry))
        return -ENOENT;
    return original(mnt_userns, dentry, attr);
}

static int domain_hide_inode_setattr_idmap(struct mnt_idmap *idmap, struct dentry *dentry,
                                           struct iattr *attr)
{
    domain_hide_setattr_idmap_fn original =
        (domain_hide_setattr_idmap_fn)domain_hide_inode_setattr_hook.original;

    if (proc_dentry_hidden(dentry))
        return -ENOENT;
    return original(idmap, dentry, attr);
}

static int domain_hide_inode_getattr(const struct path *path)
{
    domain_hide_inode_getattr_fn original =
        (domain_hide_inode_getattr_fn)domain_hide_inode_getattr_hook.original;

    if (path && (ksu_domain_hide_path_hidden(path) ||
                 ksu_app_domain_hide_path_hidden(path) ||
                 ksu_app_domain_hide_inode_hidden(path->dentry->d_inode) ||
                 inode_is_hidden(path->dentry->d_inode)))
        return -ENOENT;
    return original(path);
}

static int domain_hide_file_permission(struct file *file, int mask)
{
    domain_hide_file_permission_fn original =
        (domain_hide_file_permission_fn)domain_hide_file_permission_hook.original;

    if (file && (ksu_domain_hide_path_hidden(&file->f_path) ||
                 inode_is_hidden(file_inode(file)) ||
                 ksu_app_domain_hide_inode_hidden(file_inode(file)) ||
                 ksu_app_domain_hide_path_hidden(&file->f_path)))
        return -ENOENT;
    return original(file, mask);
}

/*
 * xattr / path_notify 共用：按 dentry 做一次路径解析即可，绝不同时走
 * alias 遍历和 path 解析两条路，保证每次调用只有一次解析开销。
 * procfs 只做 pid 判定，其它文件系统只做 ksu 路径对象判定。
 */
static bool domain_hide_dentry_is_hidden(const struct dentry *dentry)
{
    struct inode *inode;
    struct path path = { .dentry = (struct dentry *)dentry };

    if (!dentry)
        return false;
    inode = dentry->d_inode;
    if (!inode)
        return false;
    if (inode_is_hidden(inode) || selinuxfs_inode_is_hidden(inode))
        return true;
    if (inode->i_sb && inode->i_sb->s_magic == PROC_SUPER_MAGIC)
        return proc_dentry_hidden(dentry);
    return ksu_app_domain_hide_path_hidden(&path);
}

static int domain_hide_inode_getxattr(struct dentry *dentry, const char *name)
{
    domain_hide_inode_getxattr_fn original =
        (domain_hide_inode_getxattr_fn)domain_hide_inode_getxattr_hook.original;

    if (domain_hide_dentry_is_hidden(dentry))
        return -ENOENT;
    return original(dentry, name);
}

static int domain_hide_inode_listxattr(struct dentry *dentry)
{
    domain_hide_inode_listxattr_fn original =
        (domain_hide_inode_listxattr_fn)domain_hide_inode_listxattr_hook.original;

    if (domain_hide_dentry_is_hidden(dentry))
        return -ENOENT;
    return original(dentry);
}

static int domain_hide_path_notify(const struct path *path, u64 mask, unsigned int obj_type)
{
    domain_hide_path_notify_fn original =
        (domain_hide_path_notify_fn)domain_hide_path_notify_hook.original;

    if (domain_hide_dentry_is_hidden(path ? path->dentry : NULL))
        return -ENOENT;
    return original(path, mask, obj_type);
}

static bool fd_is_proc_root(unsigned int fd)
{
    struct fd f = fdget(fd);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    struct file *file = fd_empty(f) ? NULL : fd_file(f);
#else
    struct file *file = f.file;
#endif
    bool match = file && file_inode(file)->i_sb->s_magic == PROC_SUPER_MAGIC &&
                 file_inode(file)->i_ino == PROC_ROOT_INO &&
                 file->f_path.dentry == file->f_path.mnt->mnt_root;

    fdput(f);
    return match;
}

static bool dirent_pid_is_hidden(const char *name, size_t name_len);

bool ksu_domain_hide_fd_needs_filter(unsigned int fd)
{
    if (!ksu_hide_source_is_app())
        return false;
    return fd_is_proc_root(fd) || ksu_app_domain_hide_fd_needs_filter(fd);
}

bool ksu_domain_hide_dirent_name_hidden(unsigned int fd, const char *name, size_t name_len)
{
    if (!name || !name_len || !ksu_hide_source_is_app())
        return false;
    if (ksu_app_domain_hide_dirent_hidden(fd, name, name_len))
        return true;
    return fd_is_proc_root(fd) && dirent_pid_is_hidden(name, name_len);
}

static bool dirent_pid_is_hidden(const char *name, size_t name_len)
{
    unsigned long value = 0;
    struct pid *pid_nr;
    struct task_struct *p;
    size_t i;

    if (!name_len || !ksu_hide_should_hide(KSU_HIDE_CAT_PROC, "pid", "readdir"))
        return false;
    for (i = 0; i < name_len; i++) {
        if (name[i] < '0' || name[i] > '9' || value > 10000000)
            return false;
        value = value * 10 + (unsigned long)(name[i] - '0');
    }
    if (!value || value > INT_MAX)
        return false;

    rcu_read_lock();
    pid_nr = find_vpid((pid_t)value);
    p = pid_nr ? get_pid_task(pid_nr, PIDTYPE_PID) : NULL;
    rcu_read_unlock();
    if (!p)
        return false;

    {
        bool hidden = task_domain_hidden(p);

        put_task_struct(p);
        return hidden;
    }
}

/*
 * procfs 里的 /proc/<pid> 及其所有子项：首段是十进制 pid。若该 pid 解析到
 * ksu 域任务，则整棵子树对普通应用不可见（目录、status、cmdline、maps、
 * attrs、exe 等都返回 ENOENT）。
 *
 * 路径来自 dentry_path_raw()，相对 procfs 自身根（挂载点无关），因此
 * bind mount / 不同挂载命名空间下同样成立。
 */
static bool proc_path_first_pid_hidden(const char *path)
{
    const char *p = path;
    size_t len = 0;

    if (!p)
        return false;
    while (*p == '/')
        p++;
    while (p[len] && p[len] != '/')
        len++;
    if (!len)
        return false;
    return dirent_pid_is_hidden(p, len);
}

bool ksu_domain_hide_path_hidden(const struct path *path)
{
    struct inode *inode;
    char buf[KSU_HIDE_PATH_BUF];
    const char *raw;

    if (!path || !path->dentry)
        return false;
    if (!domain_hide_source_is_app())
        return false;
    inode = path->dentry->d_inode;
    if (!inode || !inode->i_sb || inode->i_sb->s_magic != PROC_SUPER_MAGIC)
        return false;
    raw = dentry_path_raw(path->dentry, buf, sizeof(buf));
    if (IS_ERR(raw))
        return false;
    return proc_path_first_pid_hidden(raw);
}

/*
 * inode_permission() 只有 inode 没有 path：借助 dentry 别名把 procfs 目录
 * （pid 目录）还原成路径再判断。只对 procfs 目录生效，普通文件的权限检查
 * 仍走原有路径。
 *
 * 路径遍历时 /proc 的每一级目录都会做 MAY_EXEC 检查，因此命中 pid 目录后，
 * 对 /proc/<pid>/status、maps、fd/... 等子项的访问会在 lookup 阶段就以
 * ENOENT 失败，无需逐个文件类型去挂钩子。
 */
static bool proc_dir_is_hidden(struct inode *inode)
{
    struct dentry *aliases[KSU_ALIAS_MAX];
    unsigned int count, i;
    bool hidden = false;

    if (!inode || !S_ISDIR(inode->i_mode) || !inode->i_sb ||
        inode->i_sb->s_magic != PROC_SUPER_MAGIC)
        return false;
    if (!domain_hide_source_is_app())
        return false;

    count = ksu_domain_hide_get_aliases(inode, aliases, ARRAY_SIZE(aliases));
    for (i = 0; i < count && !hidden; i++) {
        char buf[KSU_HIDE_PATH_BUF];
        const char *raw = dentry_path_raw(aliases[i], buf, sizeof(buf));

        if (!IS_ERR(raw))
            hidden = proc_path_first_pid_hidden(raw);
        dput(aliases[i]);
    }
    return hidden;
}

/* 只有 dentry 时（如 inode_setattr）用的简化入口。 */
static bool proc_dentry_hidden(const struct dentry *dentry)
{
    struct inode *inode;

    if (!dentry)
        return false;
    inode = dentry->d_inode;
    if (!inode || !inode->i_sb || inode->i_sb->s_magic != PROC_SUPER_MAGIC)
        return false;
    if (!domain_hide_source_is_app())
        return false;
    {
        char buf[KSU_HIDE_PATH_BUF];
        const char *raw = dentry_path_raw((struct dentry *)dentry, buf, sizeof(buf));

        if (IS_ERR(raw))
            return false;
        return proc_path_first_pid_hidden(raw);
    }
}

/*
 * selinuxfs 上的策略/上下文查询接口是普通 app 直接判断“ksu 域类型是否
 * 存在”的通道：写 context/access（security_check_context /
 * security_compute_av）、读 policy（策略二进制）、读 user（用户上下文）。
 * 对受限来源直接拒绝，且不经过 SELinux，不产生 AVC 噪声。
 */
static bool selinuxfs_inode_is_hidden(struct inode *inode)
{
    static const char *const names[] = {
        "policy",
        "context",
        "access",
        "user",
    };
    struct dentry *aliases[KSU_ALIAS_MAX];
    unsigned int count, i;
    bool hidden = false;

    if (!inode || !S_ISREG(inode->i_mode) || !inode->i_sb ||
        inode->i_sb->s_magic != KSU_SELINUXFS_MAGIC)
        return false;
    if (!domain_hide_source_is_app())
        return false;

    count = ksu_domain_hide_get_aliases(inode, aliases, ARRAY_SIZE(aliases));
    for (i = 0; i < count && !hidden; i++) {
        unsigned int j;

        for (j = 0; j < ARRAY_SIZE(names); j++) {
            if (strlen(names[j]) == aliases[i]->d_name.len &&
                !memcmp(aliases[i]->d_name.name, names[j], aliases[i]->d_name.len)) {
                hidden = true;
                break;
            }
        }
        dput(aliases[i]);
    }
    return hidden;
}

/*
 * 按 pid 判定目标是否为不可见的 ksu 域任务。用于没有任何“路径/LSM 对象”
 * 可查的探活类 syscall（pidfd_open、sched_get*、getsid/getpgid 等）。
 */
bool ksu_domain_hide_pid_hidden(pid_t nr)
{
    if (nr <= 0)
        return false;
    if (!ksu_hide_should_hide(KSU_HIDE_CAT_PROBE, "pid", "probe"))
        return false;
    return ksu_domain_hide_proc_pid_hidden(nr);
}

/* 路径类 /proc/<pid> 判定，走 proc 类别而不是探活类别。 */
bool ksu_domain_hide_proc_pid_hidden(pid_t nr)
{
    struct pid *pid_nr;
    struct task_struct *p;
    bool hidden;

    if (nr <= 0)
        return false;
    /* 只对普通 app 隐藏 pid；系统身份保持真实视图。 */
    if (!ksu_hide_source_is_app())
        return false;

    rcu_read_lock();
    pid_nr = find_vpid(nr);
    p = pid_nr ? get_pid_task(pid_nr, PIDTYPE_PID) : NULL;
    rcu_read_unlock();
    if (!p)
        return false;

    hidden = task_domain_hidden(p);
    put_task_struct(p);
    return hidden;
}

static size_t dirent_name_offset(enum ksu_getdents_format format)
{
    switch (format) {
    case KSU_GETDENTS_64:
        return offsetof(struct linux_dirent64, d_name);
    case KSU_GETDENTS_COMPAT:
#ifdef CONFIG_COMPAT
        return offsetof(struct ksu_compat_dirent, d_name);
#else
        return 0;
#endif
    default:
        return offsetof(struct ksu_linux_dirent, d_name);
    }
}

static size_t dirent_reclen_offset(enum ksu_getdents_format format)
{
    switch (format) {
    case KSU_GETDENTS_64:
        return offsetof(struct linux_dirent64, d_reclen);
    case KSU_GETDENTS_COMPAT:
#ifdef CONFIG_COMPAT
        return offsetof(struct ksu_compat_dirent, d_reclen);
#else
        return 0;
#endif
    default:
        return offsetof(struct ksu_linux_dirent, d_reclen);
    }
}

int ksu_domain_hide_prepare_getdents(unsigned int fd, size_t size, void **scratch)
{
    *scratch = NULL;
    if (!size || !ksu_hide_source_is_app())
        return 0;
    if (!ksu_domain_hide_fd_needs_filter(fd))
        return 0;
    if (size > KSU_GETDENTS_PREALLOC_MAX)
        return 0;

    *scratch = kmalloc(size, GFP_KERNEL);
    return *scratch ? 0 : -ENOMEM;
}

long ksu_domain_hide_filter_getdents(unsigned int fd, void __user *dirp, long ret,
                                     enum ksu_getdents_format format, void *scratch)
{
    size_t name_off = dirent_name_offset(format);
    size_t reclen_off = dirent_reclen_offset(format);
    size_t min_len = name_off + 2;
    unsigned char *buf, *out;
    size_t pos = 0, used = 0;
    long result = ret;
    bool allocated = false;
    bool filter_proc;
    enum ksu_app_hide_dir dir_kind;

    if (ret <= 0 || !ksu_hide_source_is_app())
        return ret;
    filter_proc = fd_is_proc_root(fd);
    dir_kind = ksu_app_domain_hide_dir_kind(fd);
    if (!filter_proc && dir_kind == KSU_APP_HIDE_DIR_NONE)
        return ret;

    buf = scratch;
    if (!buf) {
        buf = kmalloc((size_t)ret, GFP_KERNEL);
        if (!buf)
            return -ENOMEM;
        allocated = true;
    }
    if (copy_from_user(buf, dirp, (size_t)ret)) {
        if (allocated)
            kfree(buf);
        return -EFAULT;
    }
    out = buf;

    while (pos < (size_t)ret) {
        unsigned short reclen;
        size_t name_len;

        if ((size_t)ret - pos < name_off + sizeof(unsigned short))
            break;
        memcpy(&reclen, buf + pos + reclen_off, sizeof(reclen));
        if (reclen < min_len || reclen > (size_t)ret - pos)
            break;

        name_len = strnlen((char *)buf + pos + name_off, reclen - name_off);
        if (!((filter_proc &&
               dirent_pid_is_hidden((char *)buf + pos + name_off, name_len)) ||
              ksu_app_domain_hide_dirent_by_kind(dir_kind,
                                                 (char *)buf + pos + name_off,
                                                 name_len))) {
            if (used != pos)
                memmove(out, buf + pos, reclen);
            out += reclen;
            used += reclen;
        }
        pos += reclen;
    }

    if (used != (size_t)ret) {
        if (clear_user(dirp, (size_t)ret)) {
            if (allocated)
                kfree(buf);
            return -EFAULT;
        }
        if (used && copy_to_user(dirp, buf, used)) {
            if (allocated)
                kfree(buf);
            return -EFAULT;
        }
    }
    result = (long)used;
    if (allocated)
        kfree(buf);
    return result;
}

/*
 * ---- 探活类 syscall ----
 *
 * 这些接口没有任何可挂 LSM 的对象（会直接按 pid 去找 task 并成功/失败），
 * 普通应用借此可以绕过 /proc 的隐藏来判断某个 pid 是否存在。统一在原生
 * syscall 表上直接挂（覆盖未打 ksu 标记的普通应用；32 位 compat 见文档）。
 */
#define KSU_PRIO_PROCESS 0
#define KSU_IOPRIO_WHO_PROCESS 1

static syscall_fn_t domain_hide_orig_chdir;
#ifdef __NR_pidfd_open
static syscall_fn_t domain_hide_orig_pidfd_open;
#endif
#ifdef __NR_sched_getaffinity
static syscall_fn_t domain_hide_orig_sched_getaffinity;
#endif
#ifdef __NR_sched_getscheduler
static syscall_fn_t domain_hide_orig_sched_getscheduler;
#endif
#ifdef __NR_sched_getparam
static syscall_fn_t domain_hide_orig_sched_getparam;
#endif
#ifdef __NR_sched_rr_get_interval
static syscall_fn_t domain_hide_orig_sched_rr_get_interval;
#endif
#ifdef __NR_sched_getattr
static syscall_fn_t domain_hide_orig_sched_getattr;
#endif
#ifdef __NR_getsid
static syscall_fn_t domain_hide_orig_getsid;
#endif
#ifdef __NR_getpgid
static syscall_fn_t domain_hide_orig_getpgid;
#endif
#ifdef __NR_getpriority
static syscall_fn_t domain_hide_orig_getpriority;
#endif
#ifdef __NR_ioprio_get
static syscall_fn_t domain_hide_orig_ioprio_get;
#endif
/*
 * set 侧探活：这些入口没有 LSM 钩子，进程不存在返回 ESRCH、存在但不是自己的
 * 返回 EPERM，本身就是一个 PID 存在性 oracle，必须在 syscall 层统一成 ESRCH。
 */
#ifdef __NR_sched_setaffinity
static syscall_fn_t domain_hide_orig_sched_setaffinity;
#endif
#ifdef __NR_setpriority
static syscall_fn_t domain_hide_orig_setpriority;
#endif
#ifdef __NR_ioprio_set
static syscall_fn_t domain_hide_orig_ioprio_set;
#endif
#ifdef __NR_setpgid
static syscall_fn_t domain_hide_orig_setpgid;
#endif
#ifdef __NR_unlinkat
static syscall_fn_t domain_hide_orig_unlinkat;
#endif
#ifdef __NR_renameat2
static syscall_fn_t domain_hide_orig_renameat2;
#endif
#ifdef __NR_statfs
static syscall_fn_t domain_hide_orig_statfs;
#endif
#ifdef __NR_syslog
static syscall_fn_t domain_hide_orig_syslog;
#endif

static long __nocfi domain_hide_chdir(const struct pt_regs *regs)
{
    if (ksu_app_domain_hide_blocks_path(AT_FDCWD, (const char __user *)PT_REGS_SYSCALL_PARM1(regs)))
        return -ENOENT;
    return domain_hide_orig_chdir(regs);
}

#ifdef __NR_syslog
/* dmesg(8) 与 logcat 的 -b kernel 最终都落到 syslog(2) 的读动作。 */
static long __nocfi domain_hide_syslog(const struct pt_regs *regs)
{
    if (ksu_hide_should_hide(KSU_HIDE_CAT_DMESG, "dmesg", "read"))
        return -EPERM;
    return domain_hide_orig_syslog(regs);
}
#endif

#ifdef __NR_pidfd_open
static long __nocfi domain_hide_pidfd_open(const struct pt_regs *regs)
{
    if (ksu_domain_hide_pid_hidden((pid_t)PT_REGS_SYSCALL_PARM1(regs)))
        return -ESRCH;
    return domain_hide_orig_pidfd_open(regs);
}
#endif

#define KSU_DEFINE_PID_PROBE(name)                                                       \
    static long __nocfi domain_hide_##name(const struct pt_regs *regs)                    \
    {                                                                                     \
        if (ksu_domain_hide_pid_hidden((pid_t)PT_REGS_SYSCALL_PARM1(regs)))                       \
            return -ESRCH;                                                                \
        return domain_hide_orig_##name(regs);                                             \
    }

#ifdef __NR_sched_getaffinity
KSU_DEFINE_PID_PROBE(sched_getaffinity)
#endif
#ifdef __NR_sched_getscheduler
KSU_DEFINE_PID_PROBE(sched_getscheduler)
#endif
#ifdef __NR_sched_getparam
KSU_DEFINE_PID_PROBE(sched_getparam)
#endif
#ifdef __NR_sched_rr_get_interval
KSU_DEFINE_PID_PROBE(sched_rr_get_interval)
#endif
#ifdef __NR_sched_getattr
KSU_DEFINE_PID_PROBE(sched_getattr)
#endif
#ifdef __NR_getsid
KSU_DEFINE_PID_PROBE(getsid)
#endif
#ifdef __NR_getpgid
KSU_DEFINE_PID_PROBE(getpgid)
#endif

#ifdef __NR_getpriority
static long __nocfi domain_hide_getpriority(const struct pt_regs *regs)
{
    if ((unsigned long)PT_REGS_SYSCALL_PARM1(regs) == KSU_PRIO_PROCESS &&
        ksu_domain_hide_pid_hidden((pid_t)PT_REGS_PARM2(regs)))
        return -ESRCH;
    return domain_hide_orig_getpriority(regs);
}
#endif

#ifdef __NR_ioprio_get
static long __nocfi domain_hide_ioprio_get(const struct pt_regs *regs)
{
    if ((unsigned long)PT_REGS_SYSCALL_PARM1(regs) == KSU_IOPRIO_WHO_PROCESS &&
        ksu_domain_hide_pid_hidden((pid_t)PT_REGS_PARM2(regs)))
        return -ESRCH;
    return domain_hide_orig_ioprio_get(regs);
}
#endif

#ifdef __NR_sched_setaffinity
KSU_DEFINE_PID_PROBE(sched_setaffinity)
#endif

#ifdef __NR_setpriority
static long __nocfi domain_hide_setpriority(const struct pt_regs *regs)
{
    if ((unsigned long)PT_REGS_SYSCALL_PARM1(regs) == KSU_PRIO_PROCESS &&
        ksu_domain_hide_pid_hidden((pid_t)PT_REGS_PARM2(regs)))
        return -ESRCH;
    return domain_hide_orig_setpriority(regs);
}
#endif

#ifdef __NR_ioprio_set
static long __nocfi domain_hide_ioprio_set(const struct pt_regs *regs)
{
    if ((unsigned long)PT_REGS_SYSCALL_PARM1(regs) == KSU_IOPRIO_WHO_PROCESS &&
        ksu_domain_hide_pid_hidden((pid_t)PT_REGS_PARM2(regs)))
        return -ESRCH;
    return domain_hide_orig_ioprio_set(regs);
}
#endif

#ifdef __NR_setpgid
KSU_DEFINE_PID_PROBE(setpgid)
#endif

/*
 * 目录项本身的存在性探测：unlink/rmdir、rename、statfs 不会对“/proc/<pid>”
 * 这个 inode 走 inode_permission（只看父目录），无法由上面的目录遍历拦截
 * 覆盖，单独按路径判定。
 */
#ifdef __NR_unlinkat
static long __nocfi domain_hide_unlinkat(const struct pt_regs *regs)
{
    if (ksu_app_domain_hide_blocks_path((int)PT_REGS_SYSCALL_PARM1(regs),
                                        (const char __user *)PT_REGS_PARM2(regs)))
        return -ENOENT;
    return domain_hide_orig_unlinkat(regs);
}
#endif

#ifdef __NR_renameat2
static long __nocfi domain_hide_renameat2(const struct pt_regs *regs)
{
    if (ksu_app_domain_hide_blocks_path((int)PT_REGS_SYSCALL_PARM1(regs),
                                        (const char __user *)PT_REGS_PARM2(regs)) ||
        ksu_app_domain_hide_blocks_path((int)PT_REGS_PARM3(regs),
                                        (const char __user *)PT_REGS_SYSCALL_PARM4(regs)))
        return -ENOENT;
    return domain_hide_orig_renameat2(regs);
}
#endif

#ifdef __NR_statfs
static long __nocfi domain_hide_statfs(const struct pt_regs *regs)
{
    if (ksu_app_domain_hide_blocks_path(AT_FDCWD, (const char __user *)PT_REGS_SYSCALL_PARM1(regs)))
        return -ENOENT;
    return domain_hide_orig_statfs(regs);
}
#endif

#if (defined(__aarch64__) && defined(CONFIG_COMPAT)) || \
    (defined(__x86_64__) && defined(CONFIG_IA32_EMULATION))
/*
 * 32 位 compat：32 位 app 同样可以用 errno 探测任意 pid 是否存在。
 * chdir(12) 与 pidfd_open(434) 在 arm EABI 与 i386 上编号一致；
 * 其余编号来自 arch/arm/tools/syscall.tbl 与
 * arch/x86/entry/syscalls/syscall_32.tbl，两套并不完全相同。
 */
#define KSU_DOMAIN_HIDE_COMPAT_CHDIR 12
#define KSU_DOMAIN_HIDE_COMPAT_PIDFD_OPEN 434
/* syslog(2) 在 arm EABI 与 i386 上同为 103。 */
#define KSU_DOMAIN_HIDE_COMPAT_SYSLOG 103

#if defined(__aarch64__)
#define KSU_C32_GETPRIORITY 96
#define KSU_C32_SETPRIORITY 97
#define KSU_C32_SETPGID 57
#define KSU_C32_GETPGID 132
#define KSU_C32_GETSID 147
#define KSU_C32_SCHED_GETPARAM 155
#define KSU_C32_SCHED_GETSCHEDULER 157
#define KSU_C32_SCHED_RR_GET_INTERVAL 161
#define KSU_C32_SCHED_SETAFFINITY 241
#define KSU_C32_SCHED_GETAFFINITY 242
#define KSU_C32_IOPRIO_SET 314
#define KSU_C32_IOPRIO_GET 315
#define KSU_C32_SCHED_GETATTR 381
#else
#define KSU_C32_GETPRIORITY 96
#define KSU_C32_SETPRIORITY 97
#define KSU_C32_SETPGID 57
#define KSU_C32_GETPGID 132
#define KSU_C32_GETSID 147
#define KSU_C32_SCHED_GETPARAM 155
#define KSU_C32_SCHED_GETSCHEDULER 157
#define KSU_C32_SCHED_RR_GET_INTERVAL 161
#define KSU_C32_SCHED_SETAFFINITY 241
#define KSU_C32_SCHED_GETAFFINITY 242
#define KSU_C32_IOPRIO_SET 289
#define KSU_C32_IOPRIO_GET 290
#define KSU_C32_SCHED_GETATTR 352
#endif

static syscall_fn_t domain_hide_orig_compat_chdir;
static syscall_fn_t domain_hide_orig_compat_pidfd_open;
static syscall_fn_t domain_hide_orig_compat_syslog;

/*
 * x86_64 的 IA32 compat 系统调用参数按 i386 布局放在 bx/cx/dx/si/di/bp，
 * 不能用原生 di/si/dx 读取；aarch64 的 AArch32 参数仍在 regs[0..]。
 */
#if defined(__x86_64__)
#define KSU_COMPAT_PARM1(x) ((unsigned long)(x)->bx)
#define KSU_COMPAT_PARM2(x) ((unsigned long)(x)->cx)
#else
#define KSU_COMPAT_PARM1(x) ((unsigned long)PT_REGS_SYSCALL_PARM1(x))
#define KSU_COMPAT_PARM2(x) ((unsigned long)PT_REGS_PARM2(x))
#endif

static long __nocfi domain_hide_compat_chdir(const struct pt_regs *regs)
{
    if (ksu_app_domain_hide_blocks_path(AT_FDCWD, (const char __user *)KSU_COMPAT_PARM1(regs)))
        return -ENOENT;
    return domain_hide_orig_compat_chdir(regs);
}

static long __nocfi domain_hide_compat_pidfd_open(const struct pt_regs *regs)
{
    if (ksu_domain_hide_pid_hidden((pid_t)KSU_COMPAT_PARM1(regs)))
        return -ESRCH;
    return domain_hide_orig_compat_pidfd_open(regs);
}

static long __nocfi domain_hide_compat_syslog(const struct pt_regs *regs)
{
    if (ksu_hide_should_hide(KSU_HIDE_CAT_DMESG, "dmesg", "read"))
        return -EPERM;
    return domain_hide_orig_compat_syslog(regs);
}

#define KSU_DEFINE_COMPAT_PID_PROBE(name, nr)                                         \
    static syscall_fn_t domain_hide_orig_c##name;                                     \
    static long __nocfi domain_hide_c##name(const struct pt_regs *regs)               \
    {                                                                                 \
        if (ksu_domain_hide_pid_hidden((pid_t)KSU_COMPAT_PARM1(regs)))                  \
            return -ESRCH;                                                            \
        return domain_hide_orig_c##name(regs);                                        \
    }                                                                                 \
    static void __init domain_hide_hook_c##name(void)                                 \
    {                                                                                 \
        ksu_compat_syscall_table_hook((nr), (syscall_fn_t)domain_hide_c##name,        \
                                      &domain_hide_orig_c##name);                     \
    }

KSU_DEFINE_COMPAT_PID_PROBE(sched_getaffinity, KSU_C32_SCHED_GETAFFINITY)
KSU_DEFINE_COMPAT_PID_PROBE(sched_getscheduler, KSU_C32_SCHED_GETSCHEDULER)
KSU_DEFINE_COMPAT_PID_PROBE(sched_getparam, KSU_C32_SCHED_GETPARAM)
KSU_DEFINE_COMPAT_PID_PROBE(sched_rr_get_interval, KSU_C32_SCHED_RR_GET_INTERVAL)
KSU_DEFINE_COMPAT_PID_PROBE(sched_getattr, KSU_C32_SCHED_GETATTR)
KSU_DEFINE_COMPAT_PID_PROBE(getsid, KSU_C32_GETSID)
KSU_DEFINE_COMPAT_PID_PROBE(getpgid, KSU_C32_GETPGID)
KSU_DEFINE_COMPAT_PID_PROBE(sched_setaffinity, KSU_C32_SCHED_SETAFFINITY)
KSU_DEFINE_COMPAT_PID_PROBE(setpgid, KSU_C32_SETPGID)

static syscall_fn_t domain_hide_orig_cgetpriority;
static long __nocfi domain_hide_cgetpriority(const struct pt_regs *regs)
{
    if ((unsigned long)KSU_COMPAT_PARM1(regs) == KSU_PRIO_PROCESS &&
        ksu_domain_hide_pid_hidden((pid_t)KSU_COMPAT_PARM2(regs)))
        return -ESRCH;
    return domain_hide_orig_cgetpriority(regs);
}

static void __init domain_hide_hook_cgetpriority(void)
{
    ksu_compat_syscall_table_hook(KSU_C32_GETPRIORITY, (syscall_fn_t)domain_hide_cgetpriority,
                                  &domain_hide_orig_cgetpriority);
}

static syscall_fn_t domain_hide_orig_cioprio_get;
static long __nocfi domain_hide_cioprio_get(const struct pt_regs *regs)
{
    if ((unsigned long)KSU_COMPAT_PARM1(regs) == KSU_IOPRIO_WHO_PROCESS &&
        ksu_domain_hide_pid_hidden((pid_t)KSU_COMPAT_PARM2(regs)))
        return -ESRCH;
    return domain_hide_orig_cioprio_get(regs);
}

static void __init domain_hide_hook_cioprio_get(void)
{
    ksu_compat_syscall_table_hook(KSU_C32_IOPRIO_GET, (syscall_fn_t)domain_hide_cioprio_get,
                                  &domain_hide_orig_cioprio_get);
}

static syscall_fn_t domain_hide_orig_csetpriority;
static long __nocfi domain_hide_csetpriority(const struct pt_regs *regs)
{
    if ((unsigned long)KSU_COMPAT_PARM1(regs) == KSU_PRIO_PROCESS &&
        ksu_domain_hide_pid_hidden((pid_t)KSU_COMPAT_PARM2(regs)))
        return -ESRCH;
    return domain_hide_orig_csetpriority(regs);
}

static void __init domain_hide_hook_csetpriority(void)
{
    ksu_compat_syscall_table_hook(KSU_C32_SETPRIORITY, (syscall_fn_t)domain_hide_csetpriority,
                                  &domain_hide_orig_csetpriority);
}

static syscall_fn_t domain_hide_orig_cioprio_set;
static long __nocfi domain_hide_cioprio_set(const struct pt_regs *regs)
{
    if ((unsigned long)KSU_COMPAT_PARM1(regs) == KSU_IOPRIO_WHO_PROCESS &&
        ksu_domain_hide_pid_hidden((pid_t)KSU_COMPAT_PARM2(regs)))
        return -ESRCH;
    return domain_hide_orig_cioprio_set(regs);
}

static void __init domain_hide_hook_cioprio_set(void)
{
    ksu_compat_syscall_table_hook(KSU_C32_IOPRIO_SET, (syscall_fn_t)domain_hide_cioprio_set,
                                  &domain_hide_orig_cioprio_set);
}
#endif

static void __init ksu_domain_hide_syscall_hooks_init(void)
{
    if (!ksu_syscall_table)
        return;

#ifdef __NR_chdir
    ksu_syscall_table_hook(__NR_chdir, (syscall_fn_t)domain_hide_chdir, &domain_hide_orig_chdir);
#endif
#ifdef __NR_pidfd_open
    ksu_syscall_table_hook(__NR_pidfd_open, (syscall_fn_t)domain_hide_pidfd_open,
                           &domain_hide_orig_pidfd_open);
#endif
#ifdef __NR_sched_getaffinity
    ksu_syscall_table_hook(__NR_sched_getaffinity, (syscall_fn_t)domain_hide_sched_getaffinity,
                           &domain_hide_orig_sched_getaffinity);
#endif
#ifdef __NR_sched_getscheduler
    ksu_syscall_table_hook(__NR_sched_getscheduler, (syscall_fn_t)domain_hide_sched_getscheduler,
                           &domain_hide_orig_sched_getscheduler);
#endif
#ifdef __NR_sched_getparam
    ksu_syscall_table_hook(__NR_sched_getparam, (syscall_fn_t)domain_hide_sched_getparam,
                           &domain_hide_orig_sched_getparam);
#endif
#ifdef __NR_sched_rr_get_interval
    ksu_syscall_table_hook(__NR_sched_rr_get_interval, (syscall_fn_t)domain_hide_sched_rr_get_interval,
                           &domain_hide_orig_sched_rr_get_interval);
#endif
#ifdef __NR_sched_getattr
    ksu_syscall_table_hook(__NR_sched_getattr, (syscall_fn_t)domain_hide_sched_getattr,
                           &domain_hide_orig_sched_getattr);
#endif
#ifdef __NR_getsid
    ksu_syscall_table_hook(__NR_getsid, (syscall_fn_t)domain_hide_getsid, &domain_hide_orig_getsid);
#endif
#ifdef __NR_getpgid
    ksu_syscall_table_hook(__NR_getpgid, (syscall_fn_t)domain_hide_getpgid, &domain_hide_orig_getpgid);
#endif
#ifdef __NR_sched_setaffinity
    ksu_syscall_table_hook(__NR_sched_setaffinity, (syscall_fn_t)domain_hide_sched_setaffinity,
                           &domain_hide_orig_sched_setaffinity);
#endif
#ifdef __NR_setpriority
    ksu_syscall_table_hook(__NR_setpriority, (syscall_fn_t)domain_hide_setpriority,
                           &domain_hide_orig_setpriority);
#endif
#ifdef __NR_ioprio_set
    ksu_syscall_table_hook(__NR_ioprio_set, (syscall_fn_t)domain_hide_ioprio_set,
                           &domain_hide_orig_ioprio_set);
#endif
#ifdef __NR_setpgid
    ksu_syscall_table_hook(__NR_setpgid, (syscall_fn_t)domain_hide_setpgid,
                           &domain_hide_orig_setpgid);
#endif
#ifdef __NR_getpriority
    ksu_syscall_table_hook(__NR_getpriority, (syscall_fn_t)domain_hide_getpriority,
                           &domain_hide_orig_getpriority);
#endif
#ifdef __NR_ioprio_get
    ksu_syscall_table_hook(__NR_ioprio_get, (syscall_fn_t)domain_hide_ioprio_get,
                           &domain_hide_orig_ioprio_get);
#endif
#ifdef __NR_unlinkat
    ksu_syscall_table_hook(__NR_unlinkat, (syscall_fn_t)domain_hide_unlinkat,
                           &domain_hide_orig_unlinkat);
#endif
#ifdef __NR_renameat2
    ksu_syscall_table_hook(__NR_renameat2, (syscall_fn_t)domain_hide_renameat2,
                           &domain_hide_orig_renameat2);
#endif
#ifdef __NR_statfs
    ksu_syscall_table_hook(__NR_statfs, (syscall_fn_t)domain_hide_statfs, &domain_hide_orig_statfs);
#endif
#ifdef __NR_syslog
    ksu_syscall_table_hook(__NR_syslog, (syscall_fn_t)domain_hide_syslog, &domain_hide_orig_syslog);
#endif

#if (defined(__aarch64__) && defined(CONFIG_COMPAT)) || \
    (defined(__x86_64__) && defined(CONFIG_IA32_EMULATION))
    ksu_compat_syscall_table_hook(KSU_DOMAIN_HIDE_COMPAT_CHDIR, (syscall_fn_t)domain_hide_compat_chdir,
                                  &domain_hide_orig_compat_chdir);
    ksu_compat_syscall_table_hook(KSU_DOMAIN_HIDE_COMPAT_PIDFD_OPEN,
                                  (syscall_fn_t)domain_hide_compat_pidfd_open,
                                  &domain_hide_orig_compat_pidfd_open);
    ksu_compat_syscall_table_hook(KSU_DOMAIN_HIDE_COMPAT_SYSLOG,
                                  (syscall_fn_t)domain_hide_compat_syslog,
                                  &domain_hide_orig_compat_syslog);
    domain_hide_hook_csched_getaffinity();
    domain_hide_hook_csched_getscheduler();
    domain_hide_hook_csched_getparam();
    domain_hide_hook_csched_rr_get_interval();
    domain_hide_hook_csched_getattr();
    domain_hide_hook_cgetsid();
    domain_hide_hook_cgetpgid();
    domain_hide_hook_cgetpriority();
    domain_hide_hook_cioprio_get();
    domain_hide_hook_csched_setaffinity();
    domain_hide_hook_csetpgid();
    domain_hide_hook_csetpriority();
    domain_hide_hook_cioprio_set();
#endif
}

static int domain_hide_feature_get(u64 *value)
{
    /* 可见性拦截不可关闭，始终上报全量。 */
    *value = KSU_DOMAIN_HIDE_ALL;
    return 0;
}

static int domain_hide_feature_set(u64 value)
{
    if (value & ~KSU_DOMAIN_HIDE_ALL) {
        pr_warn("domain_hide: unsupported flags 0x%llx\n", value);
        return -EINVAL;
    }
    /*
     * 兼容管理器的写入口，但不再生效：任何写入都不能关闭对 ksu 域的隐藏。
     */
    if ((value & KSU_DOMAIN_HIDE_ALL) != KSU_DOMAIN_HIDE_ALL)
        pr_warn("domain_hide: hiding is mandatory, ignore flags 0x%llx\n", value);
    return 0;
}

static const struct ksu_feature_handler domain_hide_handler = {
    .feature_id = KSU_FEATURE_DOMAIN_HIDE,
    .name = "domain_hide",
    .get_handler = domain_hide_feature_get,
    .set_handler = domain_hide_feature_set,
};

void __init ksu_domain_hide_init(void)
{
    /*
     * 域切换闸门优先安装：即使后续可见性钩子因内核差异装不上，也必须保证
     * 普通应用无法 exec 进 ksu 域。
     */
    if (ksu_lsm_hook(&domain_hide_bprm_hook))
        pr_err("domain_hide: failed to hook bprm_creds_for_exec, ksu transition guard unavailable\n");
    if (ksu_lsm_hook(&domain_hide_ptrace_hook))
        pr_err("domain_hide: failed to hook ptrace_access_check\n");

    ksu_domain_hide_syscall_hooks_init();

    if (ksu_lsm_hook(&domain_hide_kill_hook)) {
        pr_err("domain_hide: failed to hook task_kill\n");
        return;
    }
    if (ksu_lsm_hook(&domain_hide_inode_permission_hook)) {
        pr_err("domain_hide: failed to hook inode_permission\n");
        ksu_lsm_unhook(&domain_hide_kill_hook);
        return;
    }
    /*
     * inode_setattr 的成员签名随内核版本变化，按真实类型选择 shim：
     * 6.12+ 是 mnt_idmap 3 参，个别厂商树是 user_namespace，其余是 2 参。
     */
    if (__builtin_types_compatible_p(domain_hide_inode_setattr_fn,
                                     domain_hide_setattr_idmap_fn))
        domain_hide_inode_setattr_hook.replacement = (void *)domain_hide_inode_setattr_idmap;
    else if (__builtin_types_compatible_p(domain_hide_inode_setattr_fn,
                                          domain_hide_setattr_ns_fn))
        domain_hide_inode_setattr_hook.replacement = (void *)domain_hide_inode_setattr_ns;
    else
        domain_hide_inode_setattr_hook.replacement = (void *)domain_hide_inode_setattr_plain;

    if (ksu_lsm_hook(&domain_hide_inode_setattr_hook)) {
        pr_warn("domain_hide: failed to hook inode_setattr, chmod/truncate probe may leak\n");
    }
    if (ksu_lsm_hook(&domain_hide_inode_getattr_hook)) {
        pr_err("domain_hide: failed to hook inode_getattr\n");
        ksu_lsm_unhook(&domain_hide_inode_permission_hook);
        ksu_lsm_unhook(&domain_hide_kill_hook);
        return;
    }
    if (ksu_lsm_hook(&domain_hide_file_permission_hook)) {
        pr_err("domain_hide: failed to hook file_permission\n");
        ksu_lsm_unhook(&domain_hide_inode_getattr_hook);
        ksu_lsm_unhook(&domain_hide_inode_permission_hook);
        ksu_lsm_unhook(&domain_hide_kill_hook);
        return;
    }
    /* 三条为尽力而为：装不上只影响对应探测面，不阻断整体功能。 */
    if (ksu_lsm_hook(&domain_hide_inode_getxattr_hook))
        pr_warn("domain_hide: failed to hook inode_getxattr, xattr probe may leak\n");
    if (ksu_lsm_hook(&domain_hide_inode_listxattr_hook))
        pr_warn("domain_hide: failed to hook inode_listxattr, xattr listing may leak\n");
    if (ksu_lsm_hook(&domain_hide_path_notify_hook))
        pr_warn("domain_hide: failed to hook path_notify, inotify/fanotify may leak\n");

    if (ksu_register_feature_handler(&domain_hide_handler)) {
        pr_err("domain_hide: failed to register feature handler\n");
        ksu_lsm_unhook(&domain_hide_path_notify_hook);
        ksu_lsm_unhook(&domain_hide_inode_listxattr_hook);
        ksu_lsm_unhook(&domain_hide_inode_getxattr_hook);
        ksu_lsm_unhook(&domain_hide_file_permission_hook);
        ksu_lsm_unhook(&domain_hide_inode_getattr_hook);
        ksu_lsm_unhook(&domain_hide_inode_setattr_hook);
        ksu_lsm_unhook(&domain_hide_inode_permission_hook);
        ksu_lsm_unhook(&domain_hide_kill_hook);
    }
}

void __exit ksu_domain_hide_exit(void)
{
    ksu_lsm_unhook(&domain_hide_path_notify_hook);
    ksu_lsm_unhook(&domain_hide_inode_listxattr_hook);
    ksu_lsm_unhook(&domain_hide_inode_getxattr_hook);
    ksu_lsm_unhook(&domain_hide_file_permission_hook);
    ksu_lsm_unhook(&domain_hide_inode_getattr_hook);
    ksu_lsm_unhook(&domain_hide_inode_setattr_hook);
    ksu_lsm_unhook(&domain_hide_inode_permission_hook);
    ksu_lsm_unhook(&domain_hide_kill_hook);
    ksu_lsm_unhook(&domain_hide_ptrace_hook);
    ksu_lsm_unhook(&domain_hide_bprm_hook);
    /*
     * syscall 表项由 ksu_syscall_hook_exit() 统一还原（它在本函数之前执行），
     * 这里不再逐个 unhook，避免对已清空的追踪表产生噪声告警。
     */
    ksu_unregister_feature_handler(KSU_FEATURE_DOMAIN_HIDE);
}
