#ifndef __KSU_UAPI_FEATURE_H
#define __KSU_UAPI_FEATURE_H

enum ksu_feature_id {
    KSU_FEATURE_SU_COMPAT = 0,
    KSU_FEATURE_KERNEL_UMOUNT = 1,
    KSU_FEATURE_SULOG = 2,
    KSU_FEATURE_ADB_ROOT = 3,
    KSU_FEATURE_SELINUX_HIDE = 4,
    // 5 was webview_zygote_umount (v3.3.0), keep it unused so stale configs don't apply
    KSU_FEATURE_SHELL_SU_ADB_ONLY = 6,
    KSU_FEATURE_HIDE_KALLSYMS = 7,
    KSU_FEATURE_SU_COMPAT_PATH = 8,
    // 9 was hide_cmdline (this branch); removed in favour of SUSFS. Keep the
    // number unused so it is not recycled.
    KSU_FEATURE_HIDE_PROC_MODULES = 10,
    KSU_FEATURE_AVC_SILENT = 11,
    // Per-entry toggles replacing the single su_compat_path switch (id 8).
    KSU_FEATURE_SU_COMPAT_PATH_STATX = 12,
    KSU_FEATURE_SU_COMPAT_PATH_FACCESSAT = 13,
    KSU_FEATURE_SU_COMPAT_PATH_FACCESSAT2 = 14,
    KSU_FEATURE_SU_COMPAT_PATH_NEWFSTATAT = 15,
    // 固定路径 allow 清单：内核只保存开关，用户态负责读取/解析/应用
    KSU_FEATURE_SEPOLICY_RULES = 16,
    // task_setscheduler 窄路隐藏：普通应用访问 ksu 域进程/标签时按对象返回无此进程/无此文件
    KSU_FEATURE_TASK_SETSCHED_HIDE = 17,
    // 普通应用看不到 ksu 域任务、proc 文件与目录项，分别返回 ESRCH/ENOENT
    KSU_FEATURE_DOMAIN_HIDE = 18,
    // 分类隐藏开关：只影响 uid<10000 的系统身份，普通应用始终强制隐藏
    KSU_FEATURE_HIDE_PROC = 19,
    KSU_FEATURE_HIDE_FILE = 20,
    KSU_FEATURE_HIDE_PROBE = 21,
    KSU_FEATURE_HIDE_DMESG = 22,
    // 审计表开关：被隐藏的访问写入 /data/adb/ksu/hide_audit_<cat>.log，重启归零
    KSU_FEATURE_HIDE_AUDIT = 23,
    KSU_FEATURE_MAX = 24
};

#endif
