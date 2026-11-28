#include "linux/file.h"
#include "linux/fcntl.h"
#include "linux/namei.h"
#include <linux/compiler_types.h>
#include <linux/preempt.h>
#include <linux/printk.h>
#include <linux/mm.h>
#include <linux/pgtable.h>
#include <linux/uaccess.h>
#include <asm/current.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/jump_label.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/sched/task_stack.h>
#include <linux/ptrace.h>

#include "arch.h"
#include "policy/allowlist.h"
#include "policy/feature.h"
#include "policy/perm_cache.h"
#include "klog.h" // IWYU pragma: keep
#include "runtime/ksud.h"
#include "feature/sucompat.h"
#include "policy/app_profile.h"
#include "hook/syscall_hook.h"
#include "supercall/supercall.h"
#include "sulog/event.h"
#include "ksu.h"
#include "util.h"

#define SU_PATH "/system/bin/su"
#define SH_PATH "/system/bin/sh"

bool ksu_su_compat_enabled __read_mostly = true;

static int su_compat_feature_get(u64 *value)
{
    *value = ksu_su_compat_enabled ? 1 : 0;
    return 0;
}

static int su_compat_feature_set(u64 value)
{
    bool enable = value != 0;
    ksu_su_compat_enabled = enable;
    /* 开关变化后让所有已缓存的授权结论失效，下一次调用时重算。 */
    ksu_perm_cache_bump_generation();
    pr_info("su_compat: set to %d\n", enable);
    return 0;
}

static const struct ksu_feature_handler su_compat_handler = {
    .feature_id = KSU_FEATURE_SU_COMPAT,
    .name = "su_compat",
    .get_handler = su_compat_feature_get,
    .set_handler = su_compat_feature_set,
};

/*
 * Path masquerade is a separate concern from execve redirection: it rewrites
 * statx()/faccessat()/faccessat2()/newfstatat() for /system/bin/su so a PATH
 * lookup finds it. Each syscall entry has its own static key, so every entry
 * can be switched independently.
 *
 * The hooks are registered once at hook-manager init and never unregistered:
 * disabling a toggle only flips its static key, which makes an in-flight call
 * fall back to the original syscall immediately while the hook structure stays
 * alive for any CPU that may still be executing it.
 */
DEFINE_STATIC_KEY_FALSE(ksu_su_compat_statx_key);
DEFINE_STATIC_KEY_FALSE(ksu_su_compat_faccessat_key);
DEFINE_STATIC_KEY_FALSE(ksu_su_compat_faccessat2_key);
DEFINE_STATIC_KEY_FALSE(ksu_su_compat_newfstatat_key);

static int su_compat_path_key_get(struct static_key_false *key, u64 *value)
{
    *value = static_branch_unlikely(key) ? 1 : 0;
    return 0;
}

static int su_compat_path_key_set(struct static_key_false *key, const char *name, u64 value)
{
    bool enable = value != 0;

    if (enable == static_branch_unlikely(key))
        return 0;

    if (enable)
        static_branch_enable(key);
    else
        static_branch_disable(key);

    /* 开关变化后让所有已缓存的授权结论失效，下一次调用时重算。 */
    ksu_perm_cache_bump_generation();

    pr_info("%s: set to %d\n", name, enable);
    return 0;
}

static int su_compat_statx_feature_get(u64 *value)
{
    return su_compat_path_key_get(&ksu_su_compat_statx_key, value);
}

static int su_compat_statx_feature_set(u64 value)
{
    return su_compat_path_key_set(&ksu_su_compat_statx_key, "su_compat_path_statx", value);
}

static int su_compat_faccessat_feature_get(u64 *value)
{
    return su_compat_path_key_get(&ksu_su_compat_faccessat_key, value);
}

static int su_compat_faccessat_feature_set(u64 value)
{
    return su_compat_path_key_set(&ksu_su_compat_faccessat_key, "su_compat_path_faccessat", value);
}

static int su_compat_faccessat2_feature_get(u64 *value)
{
    return su_compat_path_key_get(&ksu_su_compat_faccessat2_key, value);
}

static int su_compat_faccessat2_feature_set(u64 value)
{
    return su_compat_path_key_set(&ksu_su_compat_faccessat2_key, "su_compat_path_faccessat2", value);
}

static int su_compat_newfstatat_feature_get(u64 *value)
{
    return su_compat_path_key_get(&ksu_su_compat_newfstatat_key, value);
}

static int su_compat_newfstatat_feature_set(u64 value)
{
    return su_compat_path_key_set(&ksu_su_compat_newfstatat_key, "su_compat_path_newfstatat", value);
}

static const struct ksu_feature_handler su_compat_statx_handler = {
    .feature_id = KSU_FEATURE_SU_COMPAT_PATH_STATX,
    .name = "su_compat_path_statx",
    .get_handler = su_compat_statx_feature_get,
    .set_handler = su_compat_statx_feature_set,
};

static const struct ksu_feature_handler su_compat_faccessat_handler = {
    .feature_id = KSU_FEATURE_SU_COMPAT_PATH_FACCESSAT,
    .name = "su_compat_path_faccessat",
    .get_handler = su_compat_faccessat_feature_get,
    .set_handler = su_compat_faccessat_feature_set,
};

static const struct ksu_feature_handler su_compat_faccessat2_handler = {
    .feature_id = KSU_FEATURE_SU_COMPAT_PATH_FACCESSAT2,
    .name = "su_compat_path_faccessat2",
    .get_handler = su_compat_faccessat2_feature_get,
    .set_handler = su_compat_faccessat2_feature_set,
};

static const struct ksu_feature_handler su_compat_newfstatat_handler = {
    .feature_id = KSU_FEATURE_SU_COMPAT_PATH_NEWFSTATAT,
    .name = "su_compat_path_newfstatat",
    .get_handler = su_compat_newfstatat_feature_get,
    .set_handler = su_compat_newfstatat_feature_set,
};

static char __user *ksud_user_path(void)
{
    static const char ksud_path[] = KSUD_PATH;

    return userspace_stack_buffer(ksud_path, sizeof(ksud_path));
}

static char __user *empty_user_path(void)
{
    return userspace_stack_buffer("", sizeof(""));
}

static const char su_path[] = SU_PATH;

static bool is_ksud_exists()
{
    struct path path;

    if (kern_path(KSUD_PATH, 0, &path) < 0) {
        return false;
    }
    path_put(&path);
    return true;
}

/*
 * Generic path masquerade shared by statx/faccessat/faccessat2.
 *
 * The uid check is the first thing that runs: a non-allowlisted process pays
 * one allowlist lookup and immediately returns through the original syscall,
 * without reading or copying the user path. `filename_user` points at the
 * pt_regs slot that holds the user path. Unmatched paths, NULL pointers and a
 * missing ksud also fall back to the untouched syscall, keeping its errno.
 */
long ksu_handle_path_sucompat(int orig_nr, struct pt_regs *regs,
                              const char __user **filename_user)
{
    const char __user *orig_filename;
    const struct cred *old_cred;
    char path[sizeof(su_path) + 1];
    long ret;

    if (!ksu_is_allow_uid_for_current_cached(current_uid().val))
        goto do_orig;

    if (!filename_user || !*filename_user)
        goto do_orig;

    memset(path, 0, sizeof(path));
    strncpy_from_user_nofault(path,
                              (const char __user *)untagged_addr((unsigned long)*filename_user),
                              sizeof(path));
    if (memcmp(path, su_path, sizeof(su_path)))
        goto do_orig;

    old_cred = override_creds(ksu_cred);
    if (!is_ksud_exists()) {
        revert_creds(old_cred);
        goto do_orig;
    }

    orig_filename = *filename_user;
    *filename_user = ksud_user_path();
    ret = ksu_syscall_table[orig_nr](regs);
    *filename_user = orig_filename;
    revert_creds(old_cred);
    return ret;

do_orig:
    return ksu_syscall_table[orig_nr](regs);
}

static long ksu_handle_execve_sucompat_common(const char __user **filename_user,
                                              const char __user *const __user *argv_user, unsigned long envp,
                                              bool execveat, int orig_nr, struct pt_regs *regs)
{
    const char __user *fn;
    struct ksu_sulog_pending_event *pending_sucompat = NULL;
    char path[sizeof(su_path) + 1];
    long ret, orig_regs[5];
    unsigned long addr;
    int su_fd = -1;
    int tmp_fd;
    struct file *ksud_file;
    const struct cred *old_cred;

    if (execveat && ((int)PT_REGS_SYSCALL_PARM1(regs) != AT_FDCWD || (int)PT_REGS_PARM5(regs) != 0))
        goto do_orig_execve;

    if (unlikely(!filename_user))
        goto do_orig_execve;

    if (!ksu_is_allow_uid_for_current_cached(current_uid().val))
        goto do_orig_execve;

    addr = untagged_addr((unsigned long)*filename_user);
    fn = (const char __user *)addr;
    memset(path, 0, sizeof(path));

    ret = strncpy_from_user(path, fn, sizeof(path));

    if (ret < 0) {
        pr_warn("Access filename when execve failed: %ld", ret);
        goto do_orig_execve;
    }

    if (likely(memcmp(path, su_path, sizeof(su_path))))
        goto do_orig_execve;

    pr_info("sys_execve su found\n");

    tmp_fd = get_unused_fd_flags(O_CLOEXEC);
    if (tmp_fd < 0) {
        pr_err("alloc tmp fd err: %d\n", tmp_fd);
        goto do_orig_execve;
    }

    old_cred = override_creds(ksu_cred);
    ksud_file = filp_open(KSUD_PATH, O_PATH, 0);
    revert_creds(old_cred);
    if (IS_ERR(ksud_file)) {
        pr_err("open ksud err: %ld\n", PTR_ERR(ksud_file));
        put_unused_fd(tmp_fd);
        goto do_orig_execve;
    }

    fd_install(tmp_fd, ksud_file);

    pending_sucompat = ksu_sulog_capture_sucompat(*filename_user, argv_user, GFP_KERNEL);
    // execve(file, argv, environ)
    // execveat(fd, file, argv, environ, flags)
    orig_regs[0] = PT_REGS_SYSCALL_PARM1(regs);
    orig_regs[1] = regs->__PT_PARM2_REG;
    orig_regs[2] = regs->__PT_PARM3_REG;
    orig_regs[3] = regs->__PT_SYSCALL_PARM4_REG;
    orig_regs[4] = regs->__PT_PARM5_REG;
    regs->__PT_PARM5_REG = AT_EMPTY_PATH;
    regs->__PT_SYSCALL_PARM4_REG = envp;
    regs->__PT_PARM3_REG = (unsigned long)argv_user;
    regs->__PT_PARM2_REG = empty_user_path();
    PT_REGS_SYSCALL_PARM1(regs) = tmp_fd;

    ret = escape_with_root_profile();
    if (ret) {
        pr_err("escape_with_root_profile failed: %ld\n", ret);
    }
    ksu_sulog_emit_pending(pending_sucompat, ret, GFP_KERNEL);

    ret = ksu_syscall_table[__NR_execveat](regs);
    if (ret < 0) {
        ksu_close_fd(tmp_fd);
        PT_REGS_SYSCALL_PARM1(regs) = orig_regs[0];
        regs->__PT_PARM2_REG = orig_regs[1];
        regs->__PT_PARM3_REG = orig_regs[2];
        regs->__PT_SYSCALL_PARM4_REG = orig_regs[3];
        regs->__PT_PARM5_REG = orig_regs[4];
    } else {
        // Only grant the scoped driver capability after the selected root
        // profile has been applied successfully.
        su_fd = ksu_install_su_fd();
        if (su_fd < 0) {
            pr_warn("install su session fd failed: %d\n", su_fd);
        }
    }
    return ret;

do_orig_execve:
    return ksu_syscall_table[orig_nr](regs);
}

long ksu_handle_execve_sucompat(const char __user **filename_user, int orig_nr, struct pt_regs *regs)
{
    return ksu_handle_execve_sucompat_common(filename_user, (const char __user *const __user *)PT_REGS_PARM2(regs),
                                             PT_REGS_PARM3(regs), false, orig_nr, regs);
}

long ksu_handle_execveat_sucompat(const char __user **filename_user, int orig_nr, struct pt_regs *regs)
{
    return ksu_handle_execve_sucompat_common(filename_user, (const char __user *const __user *)PT_REGS_PARM3(regs),
                                             PT_REGS_SYSCALL_PARM4(regs), true, orig_nr, regs);
}

// sucompat: permitted process can execute 'su' to gain root access.
void __init ksu_sucompat_init()
{
    if (ksu_register_feature_handler(&su_compat_handler)) {
        pr_err("Failed to register su_compat feature handler\n");
    }
    if (ksu_register_feature_handler(&su_compat_statx_handler)) {
        pr_err("Failed to register su_compat_path_statx feature handler\n");
    }
    if (ksu_register_feature_handler(&su_compat_faccessat_handler)) {
        pr_err("Failed to register su_compat_path_faccessat feature handler\n");
    }
    if (ksu_register_feature_handler(&su_compat_faccessat2_handler)) {
        pr_err("Failed to register su_compat_path_faccessat2 feature handler\n");
    }
    if (ksu_register_feature_handler(&su_compat_newfstatat_handler)) {
        pr_err("Failed to register su_compat_path_newfstatat feature handler\n");
    }
}

void __exit ksu_sucompat_exit()
{
    ksu_unregister_feature_handler(KSU_FEATURE_SU_COMPAT_PATH_NEWFSTATAT);
    ksu_unregister_feature_handler(KSU_FEATURE_SU_COMPAT_PATH_FACCESSAT2);
    ksu_unregister_feature_handler(KSU_FEATURE_SU_COMPAT_PATH_FACCESSAT);
    ksu_unregister_feature_handler(KSU_FEATURE_SU_COMPAT_PATH_STATX);
    ksu_unregister_feature_handler(KSU_FEATURE_SU_COMPAT);
}
