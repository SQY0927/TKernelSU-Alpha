#ifndef __KSU_H_PERM_CACHE
#define __KSU_H_PERM_CACHE

#include <linux/types.h>
#include <linux/uidgid.h>

/*
 * 每个任务缓存"当前 uid 的授权结论"，避免 statx/faccessat/execve 等热路径
 * 每次都查白名单哈希。白名单或相关开关变化时只把代数加一，旧标记自然失效，
 * 不需要遍历任何进程。
 */
void ksu_perm_cache_bump_generation(void);

/*
 * 与 __ksu_is_allow_uid_for_current() 结果完全一致：命中标记时跳过哈希查询，
 * 未命中时走原路径并回填。标记只影响判定速度，不改变任何返回值或副作用。
 */
bool ksu_is_allow_uid_for_current_cached(uid_t uid);

#endif // __KSU_H_PERM_CACHE
