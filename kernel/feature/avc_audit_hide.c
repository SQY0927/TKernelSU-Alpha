#include <linux/compiler.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/printk.h>
#include <linux/ptrace.h>
#include <linux/security.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/workqueue.h>

#include "arch.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep
#include "selinux/selinux.h"

/*
 * Audit-only fallback for denials that mention our own SIDs.
 *
 * The permission decision has already been made when slow_avc_audit() runs;
 * this hook only rewrites the ssid/tsid arguments used to render the record.
 * Nothing here touches avc_has_perm(), the avtab, or the enforcing state.
 *
 * SIDs are matched against our ksu domain, the classic su domain (used by
 * other root solutions) and our ksu_file type. Both the source and target are
 * rewritten because:
 *   - target ksu/ksu_file: hides which object was probed;
 *   - source ksu in permissive mode: dontaudit cannot suppress the record,
 *     so the only safe option is to make the rendered scontext generic.
 *
 * The replacement is priv_app, which is a normal Android app domain and does
 * not imply any special privilege. If any of the SIDs or the kprobe target
 * cannot be resolved, the feature stays inert; it never changes a denial into
 * an allow and never affects app startup.
 *
 * slow_avc_audit ABI:
 *   < 6.4 : (state, ssid, tsid, ...) -> PARM2/PARM3
 *   >= 6.4: (ssid, tsid, ...)        -> PARM1/PARM2
 */

#define AVC_AUDIT_HIDE_RETRY_MS 3000
#define AVC_AUDIT_HIDE_MAX_TRIES 20

static bool ksu_avc_audit_hide_enabled = true;
module_param_named(avc_audit_hide, ksu_avc_audit_hide_enabled, bool, 0);

static u32 avc_audit_hide_ksu_sid __read_mostly;
static u32 avc_audit_hide_su_sid __read_mostly;
static u32 avc_audit_hide_ksu_file_sid __read_mostly;
static u32 avc_audit_hide_replacement_sid __read_mostly;
static u32 avc_audit_hide_replacement_file_sid __read_mostly;

static bool avc_audit_hide_done __read_mostly;
static bool avc_audit_hide_registered __read_mostly;
static int avc_audit_hide_tries;
static struct delayed_work avc_audit_hide_work;
static unsigned long avc_audit_hide_symbol;
static struct kprobe avc_audit_hide_kp;
static const char *avc_audit_hide_target_name __read_mostly;

/*
 * ssid_arg is the zero-based index of ssid in the target's prototype:
 *   slow_avc_audit: (state, ssid, tsid, ...) before 6.4, (ssid, tsid, ...) after
 *   avc_audit:      (ssid, tsid, ...) in every version
 */
struct avc_audit_hide_target {
    const char *name;
    int ssid_arg;
};

static const struct avc_audit_hide_target avc_audit_hide_targets[] = {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
    { "slow_avc_audit", 0 },
#else
    { "slow_avc_audit", 1 },
#endif
    /* If LTO inlined slow_avc_audit, the helper it was folded into may remain. */
    { "avc_audit", 0 },
};

static int avc_audit_hide_ssid_arg __read_mostly;

static bool avc_audit_hide_sid_matches(u32 sid)
{
    if (!sid)
        return false;
    if (sid == READ_ONCE(avc_audit_hide_ksu_sid))
        return true;

    /* Other root solutions / stock policy still use the classic su domain. */
    if (sid == READ_ONCE(avc_audit_hide_su_sid))
        return true;

    return READ_ONCE(avc_audit_hide_ksu_file_sid) != 0 &&
           sid == READ_ONCE(avc_audit_hide_ksu_file_sid);
}

static unsigned long avc_audit_hide_get_arg(struct pt_regs *regs, int index)
{
    switch (index) {
    case 0:
        return PT_REGS_PARM1(regs);
    case 1:
        return PT_REGS_PARM2(regs);
    case 2:
        return PT_REGS_PARM3(regs);
    default:
        return 0;
    }
}

static void avc_audit_hide_set_arg(struct pt_regs *regs, int index, unsigned long value)
{
    switch (index) {
    case 0:
        PT_REGS_PARM1(regs) = value;
        break;
    case 1:
        PT_REGS_PARM2(regs) = value;
        break;
    case 2:
        PT_REGS_PARM3(regs) = value;
        break;
    }
}

static int avc_audit_hide_pre(struct kprobe *p, struct pt_regs *regs)
{
    u32 ssid;
    u32 tsid;
    u32 replacement;
    int index = READ_ONCE(avc_audit_hide_ssid_arg);
    bool changed = false;

    (void)p;

    ssid = (u32)avc_audit_hide_get_arg(regs, index);
    tsid = (u32)avc_audit_hide_get_arg(regs, index + 1);

    replacement = READ_ONCE(avc_audit_hide_replacement_sid);
    if (!replacement)
        return 0;

    if (avc_audit_hide_sid_matches(ssid)) {
        /* scontext is always a domain, even if the id accidentally matches. */
        ssid = replacement;
        changed = true;
    }
    if (avc_audit_hide_sid_matches(tsid)) {
        if (tsid == READ_ONCE(avc_audit_hide_ksu_file_sid) &&
            READ_ONCE(avc_audit_hide_replacement_file_sid))
            tsid = READ_ONCE(avc_audit_hide_replacement_file_sid);
        else
            tsid = replacement;
        changed = true;
    }

    if (changed) {
        avc_audit_hide_set_arg(regs, index, ssid);
        avc_audit_hide_set_arg(regs, index + 1, tsid);
    }

    return 0;
}

static int avc_audit_hide_resolve(const char *ctx, u32 *sid)
{
    return security_secctx_to_secid(ctx, strlen(ctx), sid);
}

static bool avc_audit_hide_resolve_first(const char *const *contexts, u32 count, u32 *sid)
{
    u32 i;

    for (i = 0; i < count; i++) {
        u32 value = 0;

        if (!avc_audit_hide_resolve(contexts[i], &value) && value) {
            *sid = value;
            return true;
        }
    }

    return false;
}

static int avc_audit_hide_resolve_sids(void)
{
    static const char *const replacement_contexts[] = {
        "u:r:priv_app:s0:c512,c768",
        "u:r:priv_app:s0",
        "u:r:untrusted_app:s0:c512,c768",
        "u:r:untrusted_app:s0",
    };
    u32 sid = 0;

    if (avc_audit_hide_resolve(KERNEL_SU_CONTEXT, &sid) || !sid)
        return -EAGAIN;
    WRITE_ONCE(avc_audit_hide_ksu_sid, sid);

    /* Optional: classic su domain used by other root solutions. */
    sid = 0;
    if (!avc_audit_hide_resolve("u:r:su:s0", &sid) && sid)
        WRITE_ONCE(avc_audit_hide_su_sid, sid);

    /*
     * ksu_file is only an additional target. Its context is created by our own
     * policy injection, which can be missing on some devices; the ksu domain
     * rewrite must still work in that case instead of going inert as a whole.
     */
    sid = 0;
    if (!avc_audit_hide_resolve(KSU_FILE_CONTEXT, &sid) && sid)
        WRITE_ONCE(avc_audit_hide_ksu_file_sid, sid);

    sid = READ_ONCE(avc_audit_hide_replacement_sid);
    if (!sid) {
        if (!avc_audit_hide_resolve_first(replacement_contexts,
                                          ARRAY_SIZE(replacement_contexts), &sid))
            return -EAGAIN;
        WRITE_ONCE(avc_audit_hide_replacement_sid, sid);
    }

    /* A process context on a file-class audit is itself a fingerprint. */
    sid = 0;
    if (avc_audit_hide_resolve("u:object_r:app_data_file:s0", &sid) || !sid)
        sid = READ_ONCE(avc_audit_hide_replacement_sid);
    WRITE_ONCE(avc_audit_hide_replacement_file_sid, sid);

    return 0;
}

static int avc_audit_hide_install(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(avc_audit_hide_targets); i++) {
        const struct avc_audit_hide_target *target = &avc_audit_hide_targets[i];
        const char *names[1] = { target->name };
        unsigned long addr = 0;
        int ret;

        if (ksu_lookup_kernel_symbols(names, &addr, 1) <= 0 || !addr)
            continue;

        memset(&avc_audit_hide_kp, 0, sizeof(avc_audit_hide_kp));
        avc_audit_hide_kp.pre_handler = avc_audit_hide_pre;
        avc_audit_hide_kp.addr = (kprobe_opcode_t *)addr;

        ret = register_kprobe(&avc_audit_hide_kp);
        if (ret) {
            pr_warn("avc_audit_hide: register kprobe on %s failed: %d\n", target->name, ret);
            continue;
        }

        WRITE_ONCE(avc_audit_hide_symbol, addr);
        WRITE_ONCE(avc_audit_hide_target_name, target->name);
        WRITE_ONCE(avc_audit_hide_ssid_arg, target->ssid_arg);
        WRITE_ONCE(avc_audit_hide_registered, true);
        return 0;
    }

    return -ENOENT;
}

static void avc_audit_hide_workfn(struct work_struct *work)
{
    int ret;

    (void)work;

    if (READ_ONCE(avc_audit_hide_done))
        return;

    ret = avc_audit_hide_resolve_sids();
    if (ret == -EAGAIN)
        goto retry;

    if (ret) {
        pr_warn("avc_audit_hide: replacement SID unavailable, feature inert\n");
        WRITE_ONCE(avc_audit_hide_done, true);
        return;
    }

    ret = avc_audit_hide_install();
    if (ret) {
        pr_warn("avc_audit_hide: no audit hook point available: %d, feature inert\n", ret);
        WRITE_ONCE(avc_audit_hide_done, true);
        return;
    }

    WRITE_ONCE(avc_audit_hide_done, true);
    pr_info("avc_audit_hide: audit rewrite active on %s @0x%lx (ssid arg %d), su target %s, ksu_file target %s\n",
            READ_ONCE(avc_audit_hide_target_name), READ_ONCE(avc_audit_hide_symbol),
            READ_ONCE(avc_audit_hide_ssid_arg),
            READ_ONCE(avc_audit_hide_su_sid) ? "yes" : "no",
            READ_ONCE(avc_audit_hide_ksu_file_sid) ? "yes" : "no");
    return;

retry:
    if (++avc_audit_hide_tries >= AVC_AUDIT_HIDE_MAX_TRIES) {
        WRITE_ONCE(avc_audit_hide_done, true);
        pr_warn("avc_audit_hide: SID/symbol not ready after %d tries, feature inert\n",
                avc_audit_hide_tries);
        return;
    }

    schedule_delayed_work(&avc_audit_hide_work, msecs_to_jiffies(AVC_AUDIT_HIDE_RETRY_MS));
}

void __init ksu_avc_audit_hide_init(void)
{
    INIT_DELAYED_WORK(&avc_audit_hide_work, avc_audit_hide_workfn);

    if (!ksu_avc_audit_hide_enabled) {
        pr_info("avc_audit_hide: disabled by module parameter\n");
        return;
    }

    schedule_delayed_work(&avc_audit_hide_work, msecs_to_jiffies(AVC_AUDIT_HIDE_RETRY_MS));
    pr_info("avc_audit_hide: SID/kprobe detection scheduled\n");
}

void __exit ksu_avc_audit_hide_exit(void)
{
    cancel_delayed_work_sync(&avc_audit_hide_work);

    if (READ_ONCE(avc_audit_hide_registered)) {
        unregister_kprobe(&avc_audit_hide_kp);
        WRITE_ONCE(avc_audit_hide_registered, false);
    }

    WRITE_ONCE(avc_audit_hide_done, true);
}
