#ifndef __KSU_H_SELINUX
#define __KSU_H_SELINUX

#include <linux/types.h>
#include <linux/version.h>
#include <linux/cred.h>

#define KERNEL_SU_DOMAIN "ksu"
#define KERNEL_SU_FILE "ksu_file"
/* 迟载入/avclogd 等常驻进程从 adb root shell 启动，停在 u:r:su:s0。 */
#define KERNEL_SU_SU_DOMAIN "su"

#define KERNEL_SU_CONTEXT "u:r:" KERNEL_SU_DOMAIN ":s0"
#define KERNEL_SU_SU_CONTEXT "u:r:" KERNEL_SU_SU_DOMAIN ":s0"
#define KSU_FILE_CONTEXT "u:object_r:" KERNEL_SU_FILE ":s0"
#define ZYGOTE_CONTEXT "u:r:zygote:s0"
#define INIT_CONTEXT "u:r:init:s0"
#define ADBD_CONTEXT "u:r:adbd:s0"

void setup_selinux(const char *, struct cred *);

void setenforce(bool);

bool getenforce();

void cache_sid(void);
/* 策略替换前后调用：先失效，替换完成后重算。 */
void ksu_sid_cache_invalidate(void);
void ksu_sid_cache_refresh(void);

void ksu_selinux_policy_changed(u32 generation);
u32 ksu_selinux_current_policy_generation(void);

bool is_task_ksu_domain(const struct cred *cred);

/* u:r:su:s0（迟载入守护进程及其子进程）按 ksu 目标一并隐藏。 */
bool is_task_su_domain(const struct cred *cred);
bool is_task_ksu_or_su_domain(const struct cred *cred);
/*
 * su 域常驻守护进程判定：uid==0 且域为 su。
 * 只用于“被他人访问的目标”场景（kill/ptrace/proc/getprocattr），
 * 绝不能用于祖先闭包或 App 自身，否则 su 标签下的 App 启动会被自己挡住。
 */
bool is_task_su_daemon(const struct cred *cred);

/* 普通应用需要不可见的常驻域：ksu / zygisk / zygiskd（不含 su）。 */
bool is_task_hidden_domain_cached(const struct cred *cred);
bool is_task_hidden_domain(const struct cred *cred);
/* 进程上下文专用：允许 secctx 转换并学习未知 zygisk 变体。 */
bool is_task_hidden_domain_slow(const struct cred *cred);

bool is_sid_ksu(u32 sid);

/* 按上下文类型判定（忽略 MLS/MCS 类别差异），用于域切换闸门。 */
bool is_sid_ksu_type(u32 sid);
bool is_task_ksu_type(const struct cred *cred);
/*
 * 目标 SID 是否属于 ksu / su / 隐藏守护域。
 * setprocattr 硬拦截用：命中必须直接拒绝，不能回落原生（否则可借原生
 * 策略里的 ksu 放行规则提权）。
 */
bool is_sid_hidden_type(u32 sid);

bool is_ksu_domain();

bool is_zygote(const struct cred *cred);

bool is_init(const struct cred *cred);

bool is_adbd(const struct cred *cred);

/*
 * 取当前任务的 SELinux SID（未启用 SELinux 或尚未初始化时返回 0）。
 */
u32 ksu_current_sid(void);

/*
 * 取当前任务的 SELinux 域类型（u:r:<type>:s0[:cats] 里的 <type>）。
 * 成功返回 0；域名无法解析或缓冲区不足时返回负错误码。
 */
int ksu_current_domain_type(char *buf, size_t size);

void apply_kernelsu_rules();

int handle_sepolicy(void __user *user_data, u64 data_len);

void setup_ksu_cred();

void escape_to_root_for_adb_root();

struct inode;
struct inode_security_struct;
struct inode_security_struct *ksu_selinux_inode(const struct inode *inode);
bool ksu_inode_is_ksu(const struct inode *inode);
bool ksu_inode_is_ksu_file(const struct inode *inode);

struct super_block;
struct superblock_security_struct;
struct superblock_security_struct *ksu_selinux_superblock(const struct super_block *sb);

#if defined(MODULE) && defined(CONFIG_DEBUG_INFO_BTF)
int __init ksu_selinux_inode_init(void);
#else
static inline int ksu_selinux_inode_init(void)
{
    return 0;
}
#endif

#if defined(MODULE) && defined(CONFIG_DEBUG_INFO_BTF) && LINUX_VERSION_CODE >= KERNEL_VERSION(5, 13, 0)
int ksu_selinux_superblock_init(void);
#else
static inline int ksu_selinux_superblock_init(void)
{
    return 0;
}
#endif

extern u32 ksu_file_sid;

#endif
