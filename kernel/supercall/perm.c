#include <linux/cred.h>
#include <linux/types.h>

#include "supercall/internal.h"
#include "manager/manager_identity.h"
#include "policy/allowlist.h"
#include "selinux/selinux.h"

/*
 * 谁能触达 ksu 驱动/超级调用：root、shell(2000)、管理器（内核侧 uid 认证）、
 * 以及 ksu 域任务本身。普通 app/进程（含 uid>=10000 的任何域）一律拒绝，
 * 否则它们可以用 reboot 魔数 + GET_INFO 直接确认 root 存在。
 */
bool ksu_supercall_source_trusted(void)
{
    uid_t uid = current_uid().val;

    if (uid == 0 || uid == 2000 || is_manager())
        return true;
    return is_task_ksu_domain(current_cred());
}

bool only_manager(void)
{
    return is_manager();
}

bool only_root(void)
{
    return current_uid().val == 0;
}

bool manager_or_root(void)
{
    return current_uid().val == 0 || is_manager();
}

bool always_allow(void)
{
    return true;
}

bool allowed_for_su(void)
{
    return is_manager() || ksu_is_allow_uid_for_current(current_uid().val);
}
