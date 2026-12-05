#include <linux/cache.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/printk.h>
#include <linux/ptrace.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/types.h>

#include "arch.h"
#include "infra/symbol_resolver.h"
#include "hook/patch_memory.h"
#include "klog.h" // IWYU pragma: keep
#include "selinux/selinux.h"

/*
 * Mask ksu / injection-library pathnames in /proc/<pid>/maps and smaps.
 *
 * Deleting the line is not an option here: dropping a VMA line creates an
 * address hole, and in smaps it also leaves the Size/Rss/Pss detail block
 * without a header. Instead the kernel-rendered line is kept verbatim and
 * only the pathname field is replaced with a plausible path of equal or
 * shorter length. The address range, permissions, offset, device and inode
 * fields stay in place, so the field count and separators are unchanged and
 * there is no artificial gap.
 *
 * show_map_vma() renders the header line for both maps and smaps;
 * show_smap() renders the same header followed by the smaps detail lines.
 * Hooking both covers kernels where show_smap() does not call show_map_vma().
 * The second pass sees the already-replaced path and does nothing.
 *
 * Only non-root, non-ksu readers are affected. Symbol/registration failure
 * rolls back both hooks; per-line parse or replacement failure leaves the
 * original line untouched.
 */

#define HIDE_MAPS_MAX_PATTERNS 16
#define HIDE_MAPS_MAX_ACTIVE 128

static char ksu_hide_maps_patterns_buf[512] =
    "/data/adb/modules,/data/adb/modules_update,/data/adb/ksu,libksu.so,"
    "KernelSU,kernelsu,lsposed,zygisk,riru";
module_param_string(hide_maps_patterns, ksu_hide_maps_patterns_buf,
                    sizeof(ksu_hide_maps_patterns_buf), 0);

/* Empty means auto: choose libc.so (lib/lib64) or [anon] from the path. */
static char ksu_hide_maps_replacement[128] = "";
module_param_string(hide_maps_replacement, ksu_hide_maps_replacement,
                    sizeof(ksu_hide_maps_replacement), 0);

static bool ksu_hide_maps_enabled = true;
module_param_named(hide_maps, ksu_hide_maps_enabled, bool, 0444);

static char *ksu_hide_maps_patterns[HIDE_MAPS_MAX_PATTERNS];
static int ksu_hide_maps_pattern_count;
static bool ksu_hide_maps_registered;

struct hide_maps_ctx {
    struct seq_file *m;
    size_t start;
};

static bool hide_maps_reader_exempt(void)
{
    if (current_euid().val == 0)
        return true;

    return is_ksu_domain();
}

static bool hide_maps_path_matches(const char *path, size_t len)
{
    int i;

    for (i = 0; i < ksu_hide_maps_pattern_count; i++) {
        if (strnstr(path, ksu_hide_maps_patterns[i], len))
            return true;
    }

    return false;
}

static const char *hide_maps_auto_replacement(const char *path, size_t len)
{
    if (path[0] == '[' || strnstr(path, "memfd:", len) || strnstr(path, "/dev/", len))
        return "[anon]";

    if (strnstr(path, "/lib64/", len))
        return "/system/lib64/libc.so";

    if (strnstr(path, "/lib/", len))
        return "/system/lib/libc.so";

    return "/system/lib64/libc.so";
}

static const char *hide_maps_choose_replacement(const char *path, size_t path_len,
                                                size_t *repl_len)
{
    const char *repl;
    size_t n;

    if (path[0] == '[') {
        repl = "[anon]";
        n = strlen(repl);
        if (n <= path_len) {
            *repl_len = n;
            return repl;
        }
        return NULL;
    }

    repl = ksu_hide_maps_replacement[0] ? ksu_hide_maps_replacement
                                        : hide_maps_auto_replacement(path, path_len);
    n = strlen(repl);
    if (n && n <= path_len && !strchr(repl, '\n')) {
        *repl_len = n;
        return repl;
    }

    repl = "[anon]";
    n = strlen(repl);
    if (n <= path_len) {
        *repl_len = n;
        return repl;
    }

    return NULL;
}

static bool hide_maps_rewrite(struct seq_file *m, size_t start)
{
    char *buf = m->buf;
    size_t total = m->count;
    size_t i;
    size_t nl;
    size_t path_start = 0;
    size_t path_len;
    size_t repl_len = 0;
    size_t tail_len;
    size_t shrink;
    const char *repl;
    int spaces = 0;
    bool found = false;

    if (!buf || total <= start)
        return false;

    for (nl = start; nl < total; nl++) {
        if (buf[nl] == '\n')
            break;
    }
    if (nl >= total)
        return false;

    for (i = start; i < nl; i++) {
        if (buf[i] != ' ')
            continue;
        if (++spaces != 5)
            continue;

        path_start = i + 1;
        while (path_start < nl && buf[path_start] == ' ')
            path_start++;
        found = true;
        break;
    }

    if (!found || path_start >= nl)
        return false;

    path_len = nl - path_start;
    if (!path_len || !hide_maps_path_matches(buf + path_start, path_len))
        return false;

    repl = hide_maps_choose_replacement(buf + path_start, path_len, &repl_len);
    if (!repl)
        return false;

    tail_len = total - (nl + 1);
    shrink = path_len - repl_len;

    if (tail_len && shrink)
        memmove(buf + path_start + repl_len + 1, buf + nl + 1, tail_len);

    memcpy(buf + path_start, repl, repl_len);
    buf[path_start + repl_len] = '\n';
    m->count = total - shrink;

    return true;
}

typedef int (*hide_maps_show_fn)(struct seq_file *m, void *v);

static hide_maps_show_fn orig_maps_show, orig_smaps_show, orig_smaps_rollup_show;
static void **maps_show_slot, **smaps_show_slot, **smaps_rollup_show_slot;

static int hide_maps_show_common(struct seq_file *m, void *v, hide_maps_show_fn orig)
{
    size_t start = m ? m->count : 0;
    int ret = orig(m, v);

    if (!ret && m && m->count > start && !hide_maps_reader_exempt())
        (void)hide_maps_rewrite(m, start);
    return ret;
}

static int my_show_map_vma(struct seq_file *m, void *v)
{
    return hide_maps_show_common(m, v, orig_maps_show);
}

static int my_show_smap(struct seq_file *m, void *v)
{
    return hide_maps_show_common(m, v, orig_smaps_show);
}

static int hide_maps_patch_show(const char *ops_name, const char *show_name, hide_maps_show_fn replacement,
                                hide_maps_show_fn *orig, void ***slot)
{
    unsigned long ops_addr = find_kernel_symbol_exact(ops_name);
    unsigned long show_addr = find_kernel_symbol_exact(show_name);
    void **show_slot;
    hide_maps_show_fn current;

    if (!ops_addr || !show_addr)
        return -ENOENT;

    show_slot = (void **)(ops_addr + offsetof(struct seq_operations, show));
    current = (hide_maps_show_fn)READ_ONCE(*show_slot);
    if (current != (hide_maps_show_fn)show_addr)
        return -EINVAL;

    /* Publish the original before the slot starts pointing at our wrapper. */
    *orig = current;
    *slot = show_slot;
    if (ksu_patch_text(show_slot, &replacement, sizeof(replacement), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
        *orig = NULL;
        *slot = NULL;
        return -EFAULT;
    }
    smp_wmb();
    return 0;
}

static int hide_maps_install_show(void)
{
    int ret;

    ret = hide_maps_patch_show("proc_pid_maps_op", "show_map_vma", my_show_map_vma, &orig_maps_show, &maps_show_slot);
    if (ret)
        return ret;

    ret = hide_maps_patch_show("proc_pid_smaps_op", "show_smap", my_show_smap, &orig_smaps_show, &smaps_show_slot);
    if (ret) {
        hide_maps_show_fn orig;

        if (maps_show_slot && orig_maps_show) {
            orig = orig_maps_show;
            ksu_patch_text(maps_show_slot, &orig, sizeof(orig), KSU_PATCH_TEXT_FLUSH_DCACHE);
            maps_show_slot = NULL;
            orig_maps_show = NULL;
        }
        return ret;
    }

    /*
     * smaps_rollup shares show_smap; the old kretprobe covered it as well.
     * It is optional: older kernels may not export the ops symbol.
     */
    (void)hide_maps_patch_show("proc_pid_smaps_rollup_op", "show_smap", my_show_smap, &orig_smaps_rollup_show,
                               &smaps_rollup_show_slot);
    return 0;
}

static void hide_maps_uninstall_show(void)
{
    hide_maps_show_fn orig;

    if (smaps_rollup_show_slot && orig_smaps_rollup_show) {
        orig = orig_smaps_rollup_show;
        ksu_patch_text(smaps_rollup_show_slot, &orig, sizeof(orig), KSU_PATCH_TEXT_FLUSH_DCACHE);
        smaps_rollup_show_slot = NULL;
        orig_smaps_rollup_show = NULL;
    }
    if (smaps_show_slot && orig_smaps_show) {
        orig = orig_smaps_show;
        ksu_patch_text(smaps_show_slot, &orig, sizeof(orig), KSU_PATCH_TEXT_FLUSH_DCACHE);
        smaps_show_slot = NULL;
        orig_smaps_show = NULL;
    }
    if (maps_show_slot && orig_maps_show) {
        orig = orig_maps_show;
        ksu_patch_text(maps_show_slot, &orig, sizeof(orig), KSU_PATCH_TEXT_FLUSH_DCACHE);
        maps_show_slot = NULL;
        orig_maps_show = NULL;
    }
}

static int hide_maps_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct hide_maps_ctx *ctx = (struct hide_maps_ctx *)ri->data;
    struct seq_file *m;

    if (!regs)
        return 0;

    m = (struct seq_file *)PT_REGS_PARM1(regs);
    ctx->m = m;
    ctx->start = m ? m->count : 0;
    return 0;
}

static int hide_maps_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct hide_maps_ctx *ctx = (struct hide_maps_ctx *)ri->data;
    struct seq_file *m = ctx->m;

    if (!m || m->count <= ctx->start)
        return 0;

    if (regs_return_value(regs) != 0)
        return 0;

    if (hide_maps_reader_exempt())
        return 0;

    (void)hide_maps_rewrite(m, ctx->start);
    return 0;
}

static struct kretprobe hide_maps_vma_krp = {
    .entry_handler = hide_maps_entry,
    .handler = hide_maps_return,
    .data_size = sizeof(struct hide_maps_ctx),
    .maxactive = HIDE_MAPS_MAX_ACTIVE,
};

static struct kretprobe hide_maps_smap_krp = {
    .entry_handler = hide_maps_entry,
    .handler = hide_maps_return,
    .data_size = sizeof(struct hide_maps_ctx),
    .maxactive = HIDE_MAPS_MAX_ACTIVE,
};

static int hide_maps_install_one(struct kretprobe *krp, const char *name)
{
    const char *names[1] = { name };
    unsigned long addr = 0;

    if (ksu_lookup_kernel_symbols(names, &addr, 1) || !addr)
        return -ENOENT;

    krp->kp.addr = (kprobe_opcode_t *)addr;
    return register_kretprobe(krp);
}

static void hide_maps_parse_patterns(void)
{
    char *p = ksu_hide_maps_patterns_buf;
    char *token;

    ksu_hide_maps_pattern_count = 0;

    while ((token = strsep(&p, ",")) != NULL) {
        while (*token == ' ' || *token == '\t')
            token++;

        if (!*token)
            continue;

        if (ksu_hide_maps_pattern_count >= HIDE_MAPS_MAX_PATTERNS) {
            pr_warn("hide_maps: more than %d patterns, extra entries ignored\n",
                    HIDE_MAPS_MAX_PATTERNS);
            break;
        }

        ksu_hide_maps_patterns[ksu_hide_maps_pattern_count++] = token;
    }
}

void __init ksu_hide_maps_init(void)
{
    int ret;

    if (!ksu_hide_maps_enabled) {
        pr_info("hide_maps: disabled by module parameter\n");
        return;
    }

    hide_maps_parse_patterns();
    if (!ksu_hide_maps_pattern_count) {
        pr_warn("hide_maps: no patterns configured, feature inert\n");
        return;
    }

    if (ksu_hide_maps_replacement[0] &&
        strchr(ksu_hide_maps_replacement, '\n')) {
        pr_warn("hide_maps: replacement contains newline, feature inert\n");
        return;
    }

    ret = hide_maps_install_show();
    if (ret) {
        pr_warn("hide_maps: seq_ops patch failed: %d, fallback to kretprobe\n", ret);

        ret = hide_maps_install_one(&hide_maps_vma_krp, "show_map_vma");
        if (ret) {
            pr_warn("hide_maps: show_map_vma unavailable: %d, feature inert\n", ret);
            return;
        }

        ret = hide_maps_install_one(&hide_maps_smap_krp, "show_smap");
        if (ret) {
            pr_warn("hide_maps: show_smap unavailable: %d, feature inert\n", ret);
            unregister_kretprobe(&hide_maps_vma_krp);
            return;
        }
    }

    WRITE_ONCE(ksu_hide_maps_registered, true);
    pr_info("hide_maps: active (%d patterns)\n", ksu_hide_maps_pattern_count);
}

void __exit ksu_hide_maps_exit(void)
{
    if (READ_ONCE(ksu_hide_maps_registered)) {
        if (maps_show_slot || smaps_show_slot || smaps_rollup_show_slot) {
            hide_maps_uninstall_show();
        } else {
            unregister_kretprobe(&hide_maps_smap_krp);
            unregister_kretprobe(&hide_maps_vma_krp);
        }
        WRITE_ONCE(ksu_hide_maps_registered, false);
    }
}
