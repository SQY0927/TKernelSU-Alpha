// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/cmdline 与 /proc/bootconfig 中的解锁状态伪装。
 *
 * 只在“迟载入”（init 已经解析完 cmdline/bootconfig 之后）执行：原地改写
 * saved_command_line / saved_boot_config 两个内核字符串里的已知键值，
 * 让直接读这两个文件的检测看不到 orange/unlocked/0。
 *
 * 性能约定：不新增任何 syscall 钩子，也没有运行时开销；只在内核模块
 * init 时做一次批量符号解析（不是热路径 kallsyms 查询）。
 *
 * 局限（必须知道）：
 *   1. init 早已按原始值设置了 ro.boot.* 属性，getprop 读到的仍是真实值；
 *      KeyStore/Play Integrity 不受影响。本模块只对付“直接读 proc 文件”的检测。
 *   2. 早期（ksuinit 在 init 之前加载模块）改写会让 init 看到伪造值，可能
 *      改变 init 的启动分支，因此这里只在 ksu_late_loaded 时执行。
 */

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/types.h>

#include "feature/cmdline_spoof.h"
#include "feature/hide_syms.h"
#include "infra/symbol_resolver.h"
#include "ksu.h"
#include "klog.h" // IWYU pragma: keep

/*
 * 同一键可能以不同前缀出现：androidboot.<key>（bootloader 标准写法）或
 * 裸 key。两种都覆盖，最长匹配放前面。
 */
struct ksu_spoof_value {
    const char *key;
    const char *from;
    const char *to;
};

static const struct ksu_spoof_value ksu_spoof_values[] = {
    { "androidboot.verifiedbootstate", "orange", "green" },
    { "androidboot.verifiedbootstate", "yellow", "green" },
    { "androidboot.vbmeta.device_state", "unlocked", "locked" },
    { "androidboot.flash.locked", "0", "1" },
    { "androidboot.warranty_bit", "1", "0" },
    { "androidboot.secureboot", "0", "1" },
    { "androidboot.veritymode", "disabled", "enforcing" },
    { "flash.locked", "0", "1" },
};

static size_t ksu_value_token_len(const char *p)
{
    size_t n = 0;

    while (p[n] && p[n] != ' ' && p[n] != '\t' && p[n] != '\n')
        n++;
    return n;
}

/* cmdline 是空格分隔的 token：key=value，原地改写，长度不变 */
static int ksu_spoof_cmdline(char *cmd)
{
    int hits = 0;
    size_t i;

    for (i = 0; i < ARRAY_SIZE(ksu_spoof_values); i++) {
        const struct ksu_spoof_value *v = &ksu_spoof_values[i];
        size_t key_len = strlen(v->key);
        size_t from_len = strlen(v->from);
        size_t to_len = strlen(v->to);
        char *p = cmd;

        while ((p = strstr(p, v->key)) != NULL) {
            char *val;
            size_t val_len;

            /* 必须是 token 起点，避免命中 androidboot.flash.locked 里的 flash.locked */
            if (p != cmd && p[-1] != ' ') {
                p++;
                continue;
            }
            val = p + key_len;
            if (*val != '=') {
                p++;
                continue;
            }
            val++;
            val_len = ksu_value_token_len(val);
            if (val_len == from_len && !memcmp(val, v->from, from_len) && to_len <= val_len) {
                memcpy(val, v->to, to_len);
                memset(val + to_len, ' ', val_len - to_len);
                hits++;
            }
            p = val + val_len;
        }
    }
    return hits;
}

/*
 * bootconfig 每行形如 `key = "value"`。替换值只会变短或等长，因此直接把
 * 行尾（含后续所有行）memmove 左移，缓冲区尾部留出空白，内容保持自洽。
 */
static int ksu_spoof_bootconfig(char *buf)
{
    int hits = 0;
    char *line = buf;

    while (*line) {
        char *nl = strchr(line, '\n');
        size_t delta = 0;
        size_t i;

        for (i = 0; i < ARRAY_SIZE(ksu_spoof_values); i++) {
            const struct ksu_spoof_value *v = &ksu_spoof_values[i];
            size_t key_len = strlen(v->key);
            size_t from_len = strlen(v->from);
            size_t to_len = strlen(v->to);
            char *q;
            size_t val_len;

            if (strncmp(line, v->key, key_len) != 0)
                continue;
            q = line + key_len;
            while (*q == ' ')
                q++;
            if (*q != '=')
                continue;
            q++;
            while (*q == ' ')
                q++;
            if (*q != '"')
                continue;
            q++;
            val_len = strcspn(q, "\"");
            if (val_len != from_len || memcmp(q, v->from, from_len) != 0 || to_len > val_len)
                continue;

            delta = val_len - to_len;
            memmove(q + to_len, q + val_len, strlen(q + val_len) + 1);
            memcpy(q, v->to, to_len);
            hits++;
            break; /* 一行只改一个键 */
        }

        if (!nl)
            break;
        line = nl - delta + 1;
    }
    return hits;
}

/*
 * 判断从 saved_command_line / saved_boot_config 读出的指针是否像内核地址：
 * 64 位内核空间地址最高位为 1（兼容 x86_64 5 级页表 0xff11... 与 arm64
 * 0xffff...）；从别的符号误读出来的 ASCII 垃圾最高位为 0，会被拒绝。
 */
static bool ksu_kernel_string_ptr(char *p)
{
    return p && ((unsigned long)p >> (BITS_PER_LONG - 1));
}

void __init ksu_cmdline_spoof_init(void)
{
    const struct ksu_hide_symbols *syms = ksu_hide_symbols();
    char *cmd = NULL;
    char *bootconfig = NULL;

    /* 早期改写会改变 init 的视图，只处理迟载入场景 */
    if (!ksu_late_loaded)
        return;

    if (syms->saved_command_line)
        cmd = *(char **)syms->saved_command_line;
    if (ksu_kernel_string_ptr(cmd))
        pr_info("cmdline_spoof: %d cmdline value(s) rewritten\n", ksu_spoof_cmdline(cmd));

    if (syms->saved_boot_config)
        bootconfig = *(char **)syms->saved_boot_config;
    if (ksu_kernel_string_ptr(bootconfig))
        pr_info("cmdline_spoof: %d bootconfig value(s) rewritten\n",
                ksu_spoof_bootconfig(bootconfig));
}
