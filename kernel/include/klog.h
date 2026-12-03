#ifndef __KSU_H_KLOG
#define __KSU_H_KLOG

#include <linux/compiler.h>
#include <linux/printk.h>
#include <linux/types.h>

/*
 * Kernel log is a detection channel: every line stays in the ring buffer and
 * is readable by anything with CAP_SYSLOG (or on ROMs that left dmesg
 * unrestricted). All KernelSU messages therefore go through the wrappers
 * below and are dropped unless explicitly enabled at load time:
 *   built-in: kernelsu.ksu_debug_log=1 on the kernel command line
 *   module:   insmod kernelsu.ko ksu_debug_log=1
 *   late-load: create /data/adb/ksu/debug_log before jailbreaking; ksud passes
 *              ksu_debug_log=1 because the module kobject is deleted in LKM
 *              builds, so /sys/module parameters are unavailable.
 */
extern bool ksu_debug_log;

#undef pr_info
#define pr_info(fmt, ...)                                                                  \
    do {                                                                                   \
        if (READ_ONCE(ksu_debug_log))                                                      \
            printk(KERN_INFO pr_fmt(fmt), ##__VA_ARGS__);                                  \
    } while (0)

#undef pr_warn
#define pr_warn(fmt, ...)                                                                  \
    do {                                                                                   \
        if (READ_ONCE(ksu_debug_log))                                                      \
            printk(KERN_WARNING pr_fmt(fmt), ##__VA_ARGS__);                               \
    } while (0)

#undef pr_err
#define pr_err(fmt, ...)                                                                   \
    do {                                                                                   \
        if (READ_ONCE(ksu_debug_log))                                                      \
            printk(KERN_ERR pr_fmt(fmt), ##__VA_ARGS__);                                   \
    } while (0)

#undef pr_alert
#define pr_alert(fmt, ...)                                                                 \
    do {                                                                                   \
        if (READ_ONCE(ksu_debug_log))                                                      \
            printk(KERN_ALERT pr_fmt(fmt), ##__VA_ARGS__);                                 \
    } while (0)

#undef pr_info_ratelimited
#define pr_info_ratelimited(fmt, ...)                                                      \
    do {                                                                                   \
        if (READ_ONCE(ksu_debug_log))                                                      \
            printk_ratelimited(KERN_INFO pr_fmt(fmt), ##__VA_ARGS__);                      \
    } while (0)

#undef pr_warn_ratelimited
#define pr_warn_ratelimited(fmt, ...)                                                      \
    do {                                                                                   \
        if (READ_ONCE(ksu_debug_log))                                                      \
            printk_ratelimited(KERN_WARNING pr_fmt(fmt), ##__VA_ARGS__);                   \
    } while (0)

#endif
