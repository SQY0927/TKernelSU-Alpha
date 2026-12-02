#ifndef __KSU_HIDE_POLICY_H
#define __KSU_HIDE_POLICY_H

#include <linux/init.h>
#include <linux/types.h>

/*
 * 隐藏类别。每个类别独立一张“规则表”和一张“审计表”：
 *   规则表  /data/adb/ksu/hide_rules_<cat>.conf
 *   审计表  /data/adb/ksu/hide_audit_<cat>.log
 * 审计表在每次开机时截断（post-fs-data），因此重启即归零。
 */
enum ksu_hide_cat {
    KSU_HIDE_CAT_PROC = 0,
    KSU_HIDE_CAT_FILE,
    KSU_HIDE_CAT_PROBE,
    KSU_HIDE_CAT_KALLSYMS,
    KSU_HIDE_CAT_DMESG,
    KSU_HIDE_CAT_MAX,
};

#define KSU_HIDE_UID_APP_START 10000

/*
 * 来源分类（统一按 uid，不再使用域字符串白名单）：
 *   root / 管理器 / ksu 域任务            -> 永不隐藏
 *   uid >= 10000 的普通应用              -> 强制隐藏
 *   uid < 10000 的系统身份/系统应用      -> 仅当对应类别开关打开时隐藏
 * 规则表可按 uid x 对象 x 操作显式 allow/deny 覆盖以上默认值。
 *
 * 规则文件行格式（每行一条，# 后为注释）：
 *   uid <uid> obj <对象|*> op <操作|*> allow|deny
 * 例：uid 10050 obj adb op readdir allow
 * 常用对象名：adb / ksud / kmsg / sys_module / proc / pid / kallsyms / dmesg
 * 常用操作名：read / readdir / access / probe / open
 */
bool ksu_hide_source_exempt(void);
bool ksu_hide_source_is_app(void);

/*
 * 查询某次访问是否应当对当前来源隐藏。
 * obj/op 是简短的符号名（如 "adb"、"sys_module"、"kmsg"、"read"），
 * 既用于规则表匹配，也写进审计表，便于用户态定位。
 */
bool ksu_hide_should_hide(enum ksu_hide_cat cat, const char *obj, const char *op);

/* KALLSYMS 类别由既有 hide_kallsyms 特性驱动，其它类别由本模块自管。 */
void ksu_hide_set_category(enum ksu_hide_cat cat, bool enabled);
bool ksu_hide_category_enabled(enum ksu_hide_cat cat);

/* 供 syscall 钩子/路径钩子写入审计环形缓冲；不落盘、不睡眠。 */
void ksu_hide_audit(enum ksu_hide_cat cat, const char *obj, const char *op);

/* 重新读取全部规则表；返回解析到的规则条数，负数表示错误。 */
int ksu_hide_reload_rules(void);
/* 截断全部审计表，实现“重启归零”。 */
void ksu_hide_reset_audit(void);
/* post-fs-data 阶段调用：重载规则 + 截断审计。 */
void ksu_hide_on_post_fs_data(void);

void __init ksu_hide_policy_init(void);
void __exit ksu_hide_policy_exit(void);

#endif // __KSU_HIDE_POLICY_H
