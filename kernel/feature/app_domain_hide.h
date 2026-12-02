#ifndef __KSU_H_APP_DOMAIN_HIDE
#define __KSU_H_APP_DOMAIN_HIDE

#include <linux/compiler.h>
#include <linux/init.h>
#include <linux/types.h>

struct inode;
struct path;

/* getdents 目标目录种类；解析一次后批量过滤，避免逐条目做路径解析。 */
enum ksu_app_hide_dir {
    KSU_APP_HIDE_DIR_NONE = 0,
    KSU_APP_HIDE_DIR_DATA,
    KSU_APP_HIDE_DIR_ADB,
    KSU_APP_HIDE_DIR_SYS_MODULE,
    KSU_APP_HIDE_DIR_SYS_BTF,
};

bool ksu_app_domain_hide_inode_hidden(struct inode *inode);
bool ksu_app_domain_hide_fd_needs_filter(unsigned int fd);
bool ksu_app_domain_hide_path_hidden(const struct path *path);
bool ksu_app_domain_hide_blocks_path(int dfd, const char __user *filename);
bool ksu_app_domain_hide_dirent_hidden(unsigned int fd, const char *name, size_t len);
enum ksu_app_hide_dir ksu_app_domain_hide_dir_kind(unsigned int fd);
bool ksu_app_domain_hide_dirent_by_kind(enum ksu_app_hide_dir kind, const char *name,
                                       size_t len);

void __init ksu_app_domain_hide_init(void);
void __exit ksu_app_domain_hide_exit(void);

#endif // __KSU_H_APP_DOMAIN_HIDE
