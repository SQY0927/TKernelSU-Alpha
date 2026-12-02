// SPDX-License-Identifier: GPL-2.0
/*
 * 隐藏类特性共用的符号解析入口。
 *
 * 把 mount/maps/children/readdir/locks/cmdline/uts 需要的 14 个符号放进
 * 一次 ksu_lookup_kernel_symbols() 批量解析。5.10/5.15 上该函数对每次调用
 * 做一次 kallsyms 线性遍历，合并后开机少走 7 遍。
 *
 * 只跑一次，运行期零 kallsyms。
 */

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/types.h>

#include "feature/hide_syms.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep

static struct ksu_hide_symbols hide_syms;

const struct ksu_hide_symbols *ksu_hide_symbols(void)
{
    return &hide_syms;
}

void __init ksu_hide_syms_init(void)
{
    static const char *const names[] = {
        "show_vfsmnt",
        "show_mountinfo",
        "show_vfsstat",
        "proc_mounts_operations",
        "proc_mountinfo_operations",
        "proc_mountstats_operations",
        "proc_pid_maps_op",
        "proc_pid_smaps_op",
        "children_seq_ops",
        "proc_root_operations",
        "locks_seq_operations",
        "saved_command_line",
        "saved_boot_config",
        "init_uts_ns",
    };
    unsigned long addrs[ARRAY_SIZE(names)] = { 0 };
    int ret;

    ret = ksu_lookup_kernel_symbols(names, addrs, ARRAY_SIZE(names));
    if (ret < 0) {
        pr_err("hide_syms: batch lookup error %d\n", ret);
        return;
    }

    hide_syms.show_vfsmnt = addrs[0];
    hide_syms.show_mountinfo = addrs[1];
    hide_syms.show_vfsstat = addrs[2];
    hide_syms.proc_mounts_operations = addrs[3];
    hide_syms.proc_mountinfo_operations = addrs[4];
    hide_syms.proc_mountstats_operations = addrs[5];
    hide_syms.proc_pid_maps_op = addrs[6];
    hide_syms.proc_pid_smaps_op = addrs[7];
    hide_syms.children_seq_ops = addrs[8];
    hide_syms.proc_root_operations = addrs[9];
    hide_syms.locks_seq_operations = addrs[10];
    hide_syms.saved_command_line = addrs[11];
    hide_syms.saved_boot_config = addrs[12];
    hide_syms.init_uts_ns = addrs[13];

    pr_info("hide_syms: resolved %d/%zu symbols\n", ret, ARRAY_SIZE(names));
}
