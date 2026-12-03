#ifndef __KSU_HIDE_ADB_H
#define __KSU_HIDE_ADB_H

#include <linux/types.h>

void ksu_hide_adb_init(void);
void ksu_hide_adb_exit(void);
int ksu_hide_adb_set_uids(const __u32 *uids, __u32 count);

#endif // __KSU_HIDE_ADB_H
