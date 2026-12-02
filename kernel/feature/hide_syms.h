#ifndef __KSU_HIDE_SYMS_H
#define __KSU_HIDE_SYMS_H

#include <linux/init.h>
#include <linux/types.h>

/*
 * 隐藏类特性共用的内核符号表。所有这些符号在模块 init 时用一次
 * ksu_lookup_kernel_symbols() 批量解析：5.10/5.15 上 kallsyms 是线性遍历，
 * 分模块各自解析会开机多走好几遍；6.1+ 虽然是索引查找，合并也没有坏处。
 */
struct ksu_hide_symbols {
    unsigned long show_vfsmnt;
    unsigned long show_mountinfo;
    unsigned long show_vfsstat;
    unsigned long proc_mounts_operations;
    unsigned long proc_mountinfo_operations;
    unsigned long proc_mountstats_operations;
    unsigned long proc_pid_maps_op;
    unsigned long proc_pid_smaps_op;
    unsigned long children_seq_ops;
    unsigned long proc_root_operations;
    unsigned long locks_seq_operations;
    unsigned long saved_command_line;
    unsigned long saved_boot_config;
    unsigned long init_uts_ns;
    /* 备用入口：priv 静态 seq_operations 解析不到时改用全局 fops 的 .open */
    unsigned long proc_pid_maps_operations;
    unsigned long proc_pid_smaps_operations;
    unsigned long proc_tid_children_operations;
    /* /proc/locks 的 seq_operations 可能被改名，保留一个旧名别名 */
    unsigned long locks_seq_ops;
};

/* 必须在各隐藏特性 init 之前调用一次；失败时各字段为 0，特性自行降级 */
void __init ksu_hide_syms_init(void);
const struct ksu_hide_symbols *ksu_hide_symbols(void);

/*
 * 符号解析不到时的兜底：打开一次真实路径，取 file->f_op。
 * 只应在 init 阶段、且对应符号为 0 时调用（内核上下文可 sleep）。
 */
unsigned long ksu_lookup_fops_by_path(const char *path);

#endif
