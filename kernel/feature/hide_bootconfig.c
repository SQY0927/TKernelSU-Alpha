#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#include "feature/hide_bootconfig.h"
#include "hook/patch_memory.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep

/*
 * /proc/bootconfig is backed by the global saved_boot_config pointer in
 * init/main.c (bootconfig is parsed early; the pointer stays live for procfs).
 * Unlike /proc/cmdline we cannot rewrite in place: bootconfig content is
 * multiline and its length is part of the format, so we publish a duplicate
 * of the stock text and restore the original pointer on exit. The duplicate
 * is intentionally not freed: procfs readers may still hold it, and a few KB
 * leaked at module unload is safer than a use-after-free.
 *
 * Pass the stock content through spoof_bootconfig. Since module parameters
 * are single-line, "\n" is decoded to a real newline before publishing.
 */

#define SPOOF_BOOTCONFIG_MAX 32768

static char spoof_bootconfig[SPOOF_BOOTCONFIG_MAX] = "";
module_param_string(spoof_bootconfig, spoof_bootconfig, sizeof(spoof_bootconfig), 0);

static bool ksu_hide_bootconfig_enabled = true;
module_param_named(hide_bootconfig, ksu_hide_bootconfig_enabled, bool, 0444);

static unsigned long bootconfig_slot; /* saved_boot_config 符号地址，非缓冲区地址 */
static char *orig_boot_config;
static bool bootconfig_armed;

static char *bootconfig_decode(const char *src)
{
    size_t len = strlen(src);
    char *out;
    size_t i, j = 0;

    out = kvmalloc(len + 1, GFP_KERNEL);
    if (!out)
        return NULL;

    for (i = 0; i < len; i++) {
        if (src[i] == '\\' && i + 1 < len && src[i + 1] == 'n') {
            out[j++] = '\n';
            i++;
        } else {
            out[j++] = src[i];
        }
    }
    out[j] = '\0';
    return out;
}

/*
 * 与 hide_cmdline 相同的只读校验：沿 init_mm 页表翻译，不解引用目标地址。
 * virt_addr_valid() 在 5.10/6.x 的 arm64 定义不一致，这里不依赖它。
 */
static bool bootconfig_va_valid(const void *addr)
{
    int err = 0;

    if (!addr)
        return false;
    phys_from_virt((unsigned long)addr, &err);
    return !err;
}

void __init ksu_hide_bootconfig_init(void)
{
    const char *names[1] = { "saved_boot_config" };
    unsigned long sym = 0;
    char *dup;
    int ret;

    if (!ksu_hide_bootconfig_enabled) {
        pr_info("hide_bootconfig: disabled by module parameter\n");
        return;
    }

    if (!spoof_bootconfig[0]) {
        pr_info("hide_bootconfig: spoof_bootconfig empty, feature inert\n");
        return;
    }

    if (ksu_lookup_kernel_symbols(names, &sym, 1) || !sym) {
        pr_warn("hide_bootconfig: saved_boot_config unavailable, feature inert\n");
        return;
    }

    if (copy_from_kernel_nofault(&orig_boot_config, (void *)sym,
                                 sizeof(orig_boot_config)) ||
        !orig_boot_config || !bootconfig_va_valid(orig_boot_config)) {
        pr_warn("hide_bootconfig: saved_boot_config is not a valid char *, feature inert\n");
        return;
    }

    dup = bootconfig_decode(spoof_bootconfig);
    if (!dup) {
        pr_warn("hide_bootconfig: allocation failed, feature inert\n");
        return;
    }

    ret = copy_to_kernel_nofault((void *)sym, &dup, sizeof(dup));
    if (ret || READ_ONCE(*(char **)sym) != dup) {
        pr_warn("hide_bootconfig: publish failed: %d, feature inert\n", ret);
        kvfree(dup);
        return;
    }

    bootconfig_slot = sym;
    bootconfig_armed = true;
    pr_info("hide_bootconfig: published stock bootconfig (%zu bytes)\n",
            strlen(dup));
}

void __exit ksu_hide_bootconfig_exit(void)
{
    if (bootconfig_armed) {
        if (copy_to_kernel_nofault((void *)bootconfig_slot, &orig_boot_config,
                                   sizeof(orig_boot_config)))
            pr_err("hide_bootconfig: restore failed\n");
        bootconfig_armed = false;
    }
}
