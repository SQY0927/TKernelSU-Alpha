#ifndef __KSU_DOMAIN_HIDE_H
#define __KSU_DOMAIN_HIDE_H

#include <linux/init.h>
#include <linux/types.h>

struct task_struct;
struct path;
struct inode;
struct dentry;

enum ksu_getdents_format {
    KSU_GETDENTS_NATIVE,
    KSU_GETDENTS_64,
    KSU_GETDENTS_COMPAT,
};

#define KSU_DOMAIN_HIDE_TASKS (1ULL << 0)
#define KSU_DOMAIN_HIDE_PROCFS (1ULL << 1)
#define KSU_DOMAIN_HIDE_PROC_ATTR (1ULL << 2)
#define KSU_DOMAIN_HIDE_ALL (KSU_DOMAIN_HIDE_TASKS | KSU_DOMAIN_HIDE_PROCFS | KSU_DOMAIN_HIDE_PROC_ATTR)

bool ksu_domain_hide_source_is_app(void);

/*
 * 在 i_lock 下取 inode 的别名 dentry（带引用），最多 max 个；调用者负责
 * 逐个 dput()。供 proc/selinuxfs 与 /data/adb 的 inode 判定共用。
 */
#define KSU_ALIAS_MAX 16U
unsigned int ksu_domain_hide_get_aliases(struct inode *inode, struct dentry **out,
                                         unsigned int max);

bool ksu_domain_hide_blocks_task(struct task_struct *p, u64 feature_bit);
bool ksu_domain_hide_path_hidden(const struct path *path);
bool ksu_domain_hide_pid_hidden(pid_t nr);
bool ksu_domain_hide_proc_pid_hidden(pid_t nr);
bool ksu_domain_hide_fd_needs_filter(unsigned int fd);
bool ksu_domain_hide_dirent_name_hidden(unsigned int fd, const char *name, size_t name_len);
int ksu_domain_hide_prepare_getdents(unsigned int fd, size_t size, void **scratch);
long ksu_domain_hide_filter_getdents(unsigned int fd, void __user *dirp, long ret,
                                     enum ksu_getdents_format format, void *scratch);

/* 类别开关/规则重载后调用：作废 inode “不隐藏”缓存。 */
void domain_hide_flush_inode_cache(void);

void __init ksu_domain_hide_init(void);
void __exit ksu_domain_hide_exit(void);

#endif
