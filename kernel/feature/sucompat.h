#ifndef __KSU_H_SUCOMPAT
#define __KSU_H_SUCOMPAT
#include <asm/ptrace.h>
#include <linux/jump_label.h>
#include <linux/types.h>

extern bool ksu_su_compat_enabled;
extern struct static_key_false ksu_su_compat_statx_key;
extern struct static_key_false ksu_su_compat_faccessat_key;
extern struct static_key_false ksu_su_compat_faccessat2_key;
extern struct static_key_false ksu_su_compat_newfstatat_key;

void ksu_sucompat_init(void);
void ksu_sucompat_exit(void);

// Handler functions exported for hook_manager
long ksu_handle_path_sucompat(int orig_nr, struct pt_regs *regs,
                              const char __user **filename_user);
long ksu_handle_execve_sucompat(const char __user **filename_user, int orig_nr, struct pt_regs *regs);
long ksu_handle_execveat_sucompat(const char __user **filename_user, int orig_nr, struct pt_regs *regs);

#endif
