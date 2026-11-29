#include <linux/cache.h>
#include <linux/compiler.h>
#include <linux/init.h>
#include <linux/types.h>

#include "feature/sepolicy_rules.h"
#include "policy/feature.h"

#include "klog.h" // IWYU pragma: keep

/*
 * 固定路径允许清单的用户态入口开关。
 *
 * 列表本身由 ksud 读取、逐行解析并在用户态校验（只接受 allow），再通过
 * 既有的 set_sepolicy 通道在运行期补进 avtab；内核这里只保存开关状态，
 * 不读文件、不解析规则、不改审计路径，也不依赖 permissive。
 *
 * 关闭后只停止后续应用，已补进当前策略的 allow 记录会保留到下次重启，
 * 因为移除它们需要写 deny，与“只做允许”的约定冲突。
 */
static bool ksu_sepolicy_rules_enabled __read_mostly = true;

static int sepolicy_rules_feature_get(u64 *value)
{
    *value = READ_ONCE(ksu_sepolicy_rules_enabled) ? 1 : 0;
    return 0;
}

static int sepolicy_rules_feature_set(u64 value)
{
    bool enable = value != 0;

    WRITE_ONCE(ksu_sepolicy_rules_enabled, enable);
    if (enable)
        pr_info("sepolicy_rules: enabled, userspace applies the allow list\n");
    else
        pr_info("sepolicy_rules: disabled, already applied allows stay until reboot\n");

    return 0;
}

static const struct ksu_feature_handler sepolicy_rules_handler = {
    .feature_id = KSU_FEATURE_SEPOLICY_RULES,
    .name = "sepolicy_rules",
    .get_handler = sepolicy_rules_feature_get,
    .set_handler = sepolicy_rules_feature_set,
};

void __init ksu_sepolicy_rules_init(void)
{
    if (ksu_register_feature_handler(&sepolicy_rules_handler))
        pr_err("sepolicy_rules: failed to register feature handler\n");
}

void __exit ksu_sepolicy_rules_exit(void)
{
    ksu_unregister_feature_handler(KSU_FEATURE_SEPOLICY_RULES);
}
