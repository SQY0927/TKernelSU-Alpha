#ifndef __KSU_HIDE_LIST_H
#define __KSU_HIDE_LIST_H

#include <linux/init.h>
#include <linux/types.h>

void __init ksu_hide_list_init(void);
bool ksu_hide_extra_module_name(const char *name, size_t len);
bool ksu_hide_extra_symbol_name(const char *name, size_t len);

#endif
