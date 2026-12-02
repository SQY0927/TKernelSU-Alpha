// SPDX-License-Identifier: GPL-2.0
/*
 * 从内核 utsname 里抹掉构建串中的 ksu 标记。
 *
 * /proc/version、/proc/sys/kernel/osrelease、/proc/sys/kernel/version 以及
 * uname() 都读 init_uts_ns.name.{release,version}。如果编译时把 -KernelSU
 * 之类写进了 LOCALVERSION，普通 App 一眼就能看到。这里在模块 init 时把
 * release/version 里的 kernelsu / ksu 标记原地删掉（含大小写变体），
 * 让这些接口与一次“没有 ksu 字样的普通构建”不可区分。
 *
 * 性能约定：不新增 syscall 钩子；只在 init 解析一次符号，运行期零 kallsyms。
 */

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/utsname.h>

#include "feature/hide_syms.h"
#include "feature/uts_spoof.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep

static const char *const ksu_uts_markers[] = { "kernelsu", "ksu" };

static char ksu_ascii_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static char *ksu_find_ci(char *hay, const char *needle)
{
    size_t nlen = strlen(needle);
    char *p;

    if (!nlen)
        return NULL;
    for (p = hay; *p; p++) {
        size_t i;

        for (i = 0; i < nlen; i++) {
            if (!p[i])
                return NULL;
            if (ksu_ascii_lower(p[i]) != ksu_ascii_lower(needle[i]))
                break;
        }
        if (i == nlen)
            return p;
    }
    return NULL;
}

/* 原地删除所有标记，返回删除次数；顺便取消重复/尾部分隔符 */
static int ksu_scrub_markers(char *buf)
{
    int hits = 0;
    size_t i;

    for (i = 0; i < ARRAY_SIZE(ksu_uts_markers); i++) {
        const char *marker = ksu_uts_markers[i];
        size_t mlen = strlen(marker);
        char *p;

        while (mlen && (p = ksu_find_ci(buf, marker)) != NULL) {
            memmove(p, p + mlen, strlen(p + mlen) + 1);
            hits++;
            /* "a-KernelSU-b" 删完会留下 "a--b"，合并成一个分隔符 */
            if (p > buf && (*p == '-' || *p == '_' || *p == '.') &&
                (p[-1] == '-' || p[-1] == '_' || p[-1] == '.'))
                memmove(p, p + 1, strlen(p + 1) + 1);
        }
    }

    while (hits) {
        size_t len = strlen(buf);
        char *end;

        if (!len)
            break;
        end = buf + len - 1;
        if (*end == '-' || *end == '_' || *end == '.' || *end == ' ') {
            *end = '\0';
            continue;
        }
        break;
    }
    return hits;
}

void __init ksu_uts_spoof_init(void)
{
#ifdef CONFIG_UTS_NS
    const struct ksu_hide_symbols *syms = ksu_hide_symbols();
    struct uts_namespace *ns;
    int hits;

    if (!syms->init_uts_ns) {
        pr_warn("uts_spoof: init_uts_ns not found, skipped\n");
        return;
    }

    ns = (struct uts_namespace *)syms->init_uts_ns;
    hits = ksu_scrub_markers(ns->name.release);
    hits += ksu_scrub_markers(ns->name.version);
    pr_info("uts_spoof: removed %d marker(s) from utsname\n", hits);
#else
    /* 无 UTS namespace 时结构体不完整；Android 内核恒为 y，这里只做兜底 */
#endif
}
