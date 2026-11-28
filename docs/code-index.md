# 代码索引（TKernelSU 本分支）

> 目的：按子系统快速定位文件、职责与关键函数，并给出调用方向和本次改动范围。
> 路径均相对仓库根目录。

## 0. 全局入口

| 入口 | 位置 | 说明 |
| --- | --- | --- |
| 内核模块初始化 | `kernel/core/init.c` → `kernelsu_init()` | 加载白名单、feature、hook、manager 观察者等 |
| 内核模块卸载 | `kernel/core/init.c` → `kernelsu_exit()` | 逆序注销 |
| supercall 分发 | `kernel/supercall/dispatch.c`、`supercall.c` | 用户态 `ksu_supercall()` 的唯一入口 |
| syscall 钩子 | `kernel/hook/arm64/syscall_hook.c` → `ksu_syscall_dispatcher()` | tracepoint 把 syscall 重定向到 dispatcher |
| ksud CLI | `userspace/ksud/src/main.rs` → `cli::run()` / `cli_non_android::run()` | 设备侧与主机侧命令 |
| 管理器 UI | `manager/.../ui/navigation3/*` → `Route.Settings` | 设置页 |

## 1. 内核核心

| 文件 | 职责 | 关键函数 |
| --- | --- | --- |
| `kernel/core/init.c` | 模块初始化/退出、`allow_shell` 等模块参数 | `kernelsu_init`、`kernelsu_exit`、`allow_shell` |
| `kernel/include/ksu.h` | 内核内部公共声明 | `extern bool allow_shell` |
| `kernel/include/uapi/ksu.h` | supercall 命令号与结构 | `KSU_*` 定义 |
| `kernel/supercall/supercall.c` | supercall 外层封装 | `ksu_supercall` |
| `kernel/supercall/dispatch.c` | 按命令号分发 | `ksu_handle_*` 分发表 |
| `kernel/supercall/perm.c` | 调用者权限校验 | 管理/授权判定 |
| `kernel/runtime/ksud_integration.c` | ksud 生命周期、init.rc 注入等 | `ksu_execve_hook_ksud`、`ksu_execveat_hook_ksud` |
| `kernel/runtime/boot_event.c` | 开机完成事件 | boot completed 回调 |
| `kernel/infra/symbol_resolver.c` | 符号解析 | `ksu_resolve_symbol_for_functable_hook` |
| `kernel/infra/file_wrapper.c` | 内核态文件读写封装 | `kernel_read`/`kernel_write` 包装 |
| `kernel/infra/event_queue.c` | 用户态事件队列 | 事件入队/出队 |
| `kernel/infra/seccomp_cache.c` | seccomp 相关缓存 | 缓存查询 |
| `kernel/infra/su_mount_ns.c` | su 挂载命名空间 | `ksu_su_mount_ns_*` |
| `kernel/manager/throne_tracker.c` | 管理器包名/uid 追踪 | 管理器变更通知 |
| `kernel/manager/apk_sign.c` | 管理器签名校验 | APK 证书校验 |
| `kernel/manager/manager_identity.h` | 管理器 appid 判定 | `is_uid_manager`、`ksu_set_manager_appid`、`ksu_invalidate_manager_uid` |
| `kernel/selinux/*.c` | SELinux 规则、sepolicy 备份、inode 处理 | `is_ksu_domain`、`is_adbd`、`is_task_ksu_domain` |
| `kernel/preinit/preinit.c` | init 阶段 execve 预处理 | `ksu_preinit_handle_execve` |

## 2. hook 子系统

| 文件 | 职责 | 关键函数 |
| --- | --- | --- |
| `kernel/hook/syscall_hook_manager.c` | 注册所有 syscall 钩子、sys_enter tracepoint、kretprobe | `ksu_syscall_hook_manager_init`、`ksu_sys_enter_handler` |
| `kernel/hook/syscall_event_bridge.c` | 每个 syscall 的桥接处理（sucompat、adb root、sulog） | `ksu_hook_execve`、`ksu_hook_execveat`、`ksu_hook_statx`、`ksu_hook_faccessat*`、`ksu_hook_newfstatat`、`ksu_hook_setresuid` |
| `kernel/hook/arm64/syscall_hook.c` | 平台相关：dispatcher、sys_call_table 修补、注册表 | `ksu_syscall_dispatcher`、`ksu_register_syscall_hook`、`ksu_syscall_table_hook` |
| `kernel/hook/riscv64/syscall_hook.c`、`hook/x86_64/syscall_hook.c` | 同上，其他架构 | 同 arm64 |
| `kernel/hook/tp_marker.c` | TIF_SYSCALL_TRACEPOINT 标记管理 | `ksu_mark_running_process_locked`、`ksu_tp_marker_*` |
| `kernel/hook/setuid_hook.c` | setresuid 后的状态刷新 | `ksu_handle_setresuid` |
| `kernel/hook/lsm_hook.c` | LSM 钩子 | LSM 回调 |
| `kernel/hook/arm64/patch_memory.c` | 内核文本热修补 | `ksu_patch_text` |

调用方向：`ksu_syscall_hook_manager_init()` → `ksu_register_syscall_hook()`（写 `syscall_hooks[]`）→ sys_enter tracepoint 命中后把 `syscallno` 改为 dispatcher → `ksu_syscall_dispatcher()` → `syscall_hooks[orig_nr]`（即 `syscall_event_bridge.c` 中各 `ksu_hook_*`）→ 业务处理或 `ksu_syscall_table[orig_nr](regs)` 回落原 syscall。

## 3. feature 子系统

| 文件 | 职责 | 关键函数 |
| --- | --- | --- |
| `kernel/include/uapi/feature.h` | feature id 枚举（与 ksud 共享） | `enum ksu_feature_id` |
| `kernel/policy/feature.h` | 内核侧 handler 结构与接口 | `struct ksu_feature_handler`、`ksu_get_feature`、`ksu_set_feature` |
| `kernel/policy/feature.c` | handler 注册表、`force_feature` 模块参数、forced 应用 | `ksu_register_feature_handler`、`ksu_get_feature`、`ksu_set_feature`、`ksu_feature_apply_forced` |
| `kernel/feature/sucompat.c` | su_compat 开关 + 四个路径伪装静态键 + 路径替换/execve 重定向 | `ksu_handle_path_sucompat`、`ksu_handle_execve_sucompat`、`ksu_sucompat_init` |
| `kernel/feature/shell_su_adb_only.c` | shell uid 仅允许 adbd/ksu 祖先 | `ksu_shell_su_allowed_for_current` |
| `kernel/feature/adb_root.c` | adb root | `ksu_adb_root_handle_execve*` |
| `kernel/feature/selinux_hide.c` | SELinux 结果隐藏 | `ksu_selinux_hide_*` |
| `kernel/feature/hide_kallsyms.c` | /proc/kallsyms 隐藏 | 读取过滤 |
| `kernel/feature/hide_proc_modules.c` | /proc/modules 过滤 | 读取过滤 |
| `kernel/feature/hide_cmdline.c` | cmdline 隐藏 | 读取过滤 |
| `kernel/feature/avc_silent.c` | AVC 日志静默/拦截 | `ksu_avc_silent_*` |
| `kernel/feature/kernel_umount.c` | 模块自动卸载 | umount 回调 |
| `kernel/feature/module_blacklist.c` | 模块黑名单 | 黑名单匹配 |
| `kernel/feature/sulog.c` | sulog 事件内核侧 | `ksu_sulog_*` |
| `kernel/feature/spoof_uname.c` | uname 伪装 | uname 替换 |
| `userspace/ksud/src/feature_id.rs` | FeatureId 枚举、名称/描述、名字↔id | `FeatureId::ALL`、`parse_feature_id` |
| `userspace/ksud/src/feature.rs` | ksud `feature get/set/check/list/save` 实现 | `check_feature`、`set_feature`、`save_config`、`init_features` |

调用方向：管理器 → `ksud feature set/check/save` → `ksucalls::set_feature()` → supercall → `ksu_set_feature()` → 具体 handler（如 `su_compat_feature_set()`）。

## 4. policy / 白名单

| 文件 | 职责 | 关键函数 |
| --- | --- | --- |
| `kernel/policy/allowlist.c` | 白名单哈希表、持久化、裁剪 | `ksu_set_app_profile`、`__ksu_is_allow_uid`、`ksu_is_uid_granted_root`、`__ksu_is_allow_uid_for_current`、`ksu_prune_allowlist`、`ksu_load_allow_list` |
| `kernel/policy/allowlist.h` | 白名单接口、appuid 判定 | `is_appuid`、`is_isolated_process` |
| `kernel/policy/app_profile.c` | 应用 profile 解析/应用 | `ksu_get_root_profile` 等 |
| `kernel/include/uapi/app_profile.h` | profile 二进制格式 | `struct app_profile` |
| `kernel/policy/perm_cache.c` | per-task 授权结论缓存（kabi 槽位 + per-CPU 退路） | `ksu_is_allow_uid_for_current_cached`、`ksu_perm_cache_bump_generation` |
| `kernel/policy/perm_cache.h` | 缓存接口 | 同上声明 |

调用方向：`sucompat`/`execve` 路径 → `ksu_is_allow_uid_for_current_cached()` → 命中标记直接返回；未命中 → `__ksu_is_allow_uid_for_current()` → `ksu_is_uid_granted_root()` → `__ksu_is_allow_uid()`（allowlist 哈希）。
失效方向：白名单变更、`su_compat`、四个路径键、`shell_su_adb_only`、管理器 appid 变化 → `ksu_perm_cache_bump_generation()`。

## 5. su 兼容与路径伪装

| 文件 | 职责 | 关键函数 |
| --- | --- | --- |
| `kernel/feature/sucompat.c` | execve/execveat 的 su 重定向；statx/faccessat/faccessat2/newfstatat 的 `/system/bin/su` 伪装 | `ksu_handle_path_sucompat`、`ksu_handle_execve_sucompat_common` |
| `kernel/feature/sucompat.h` | 静态键与 handler 声明 | `ksu_su_compat_*_key` |
| `kernel/hook/syscall_event_bridge.c` | 四个路径 syscall 的入口与静态键判断 | `ksu_hook_statx` 等 |
| `kernel/hook/syscall_hook_manager.c` | 注册上述四个 syscall（常驻不注销） | `ksu_syscall_hook_manager_init` |

## 6. ksud 其他模块

| 文件 | 职责 | 关键函数 |
| --- | --- | --- |
| `userspace/ksud/src/main.rs` | 模块声明与平台分发 | `main` |
| `userspace/ksud/src/ksucalls.rs` | supercall 封装 | `set_feature`、`get_feature` 等 |
| `userspace/ksud/src/module.rs` | 模块管理 | `get_managed_features`、模块启停 |
| `userspace/ksud/src/module_config.rs` | 模块配置 | 配置读写 |
| `userspace/ksud/src/su.rs` | su 会话 | su 处理 |
| `userspace/ksud/src/sulog.rs` | sulog 守护 | `ensure_sulogd_running` |
| `userspace/ksud/src/boot_patch.rs` | 仅保留 `boot-info` 用的 KMI/分区/槽位探测（刷写入口已移除） | `get_current_kmi`、`choose_boot_partition`、`get_slot_suffix`、`list_available_partitions` |
| `userspace/ksud/src/boot_header.rs` | repack 后 boot header 校验与 `kernel_size` 回填 | `finalize()`、`check_padding()`、`align_up()` |
| `userspace/ksud/src/cli.rs` / `cli_non_android.rs` | 命令装配（`feature`、`module`、`boot-info` 等） | `run()` |
| `userspace/ksud/src/assets.rs` | 内嵌资产读取 | `get_asset`、`get_asset_data`、`ensure_binaries` |
| `userspace/ksud/src/defs.rs` | 路径与常量 | `WORKING_DIR`、`BINARY_DIR` |
| `userspace/ksud/src/utils.rs` | 通用工具 | `ensure_dir_exists` 等 |

## 7. 管理器

| 文件 | 职责 | 关键函数 |
| --- | --- | --- |
| `manager/.../ui/util/KsuCli.kt` | ksud 调用、feature 查询、模块安装与卸载命令拼装 | `execKsud`、`getFeatureStatus`、`getFeaturePersistValue`、`flashModule` |
| `manager/.../ui/screen/settings/SettingsEntries.kt` | 两套 UI 共用的设置条目定义 | `SettingsSwitchEntry`、`summaryText`、`handleToggle`、`settingsEntriesFor` |
| `manager/.../ui/screen/settings/SettingsScreen.kt` | 设置容器、子页切换、首进说明弹窗 | `SettingPager`、`SettingsPageIntroDialog` |
| `manager/.../ui/screen/settings/SettingsMaterial.kt` | Material 渲染 | `SettingPagerMaterial`、`SettingsEntryItem` |
| `manager/.../ui/screen/settings/SettingsMiuix.kt` | Miuix 渲染 | `SettingPagerMiuix`、`SettingsEntryItem` |
| `manager/.../ui/screen/settings/SettingsUiState.kt` | UI 状态与 actions 结构 | `SettingsUiState`、`SettingsScreenActions`、`FEATURE_*` 常量 |
| `manager/.../ui/viewmodel/SettingsViewModel.kt` | 设置页状态加载与写入 | `refresh`、`setSuCompatEnabled`、`setPathEntrance`、`setSelinuxHideEnabled` |
| `manager/.../data/repository/SettingsRepository.kt` | 设置仓库接口 | 全部 get/set |
| `manager/.../data/repository/SettingsRepositoryImpl.kt` | prefs + ksud + Natives 实现 | `applyFeatureToggle`、`getFeature*` |

## 8. 工作流与脚本

| 文件 | 职责 | 关键内容 |
| --- | --- | --- |
| `.github/workflows/build-manager.yml` | 构建 LKM/ksud/管理器并重打包 | `repack_apk.py` |
| `.github/workflows/release.yml` | 手动发布链 | 收集各 artifact、生成 `SHA256SUMS` 并上传 release |
| `.github/workflows/build-lkm.yml`、`ddk-lkm.yml` | LKM 构建 | 复用 workflow |
| `.github/workflows/ksud.yml`、`ksud-extra.yml` | ksud 构建 | 复用 workflow |
| `repack_apk.py` | 重打包并重签名 APK（保留 assets） | `repack` 子命令 |

## 9. 本次改动清单

| 文件 | 改动 |
| --- | --- |
| `kernel/policy/perm_cache.c` / `.h` | 新增 per-task 授权结论缓存：kabi 槽位（魔数+格式版本+纪元+18 位代数+uid）、占用检测与 cmpxchg、per-CPU 退路、代数递增接口 |
| `kernel/Kbuild` | 加入 `policy/perm_cache.o` |
| `kernel/feature/sucompat.c` | 四个路径 syscall 拆成独立静态键与独立 feature；开关变化时 bump 代数；入口改用缓存判定 |
| `kernel/feature/sucompat.h` | 导出四个静态键 |
| `kernel/feature/shell_su_adb_only.c` | 开关变化时 bump 代数 |
| `kernel/policy/allowlist.c` | 白名单写入/裁剪后 bump 代数 |
| `kernel/manager/manager_identity.h` | 管理器 appid 变更/失效后 bump 代数 |
| `kernel/hook/syscall_event_bridge.c` / `.h` | 新增 statx/faccessat/faccessat2/newfstatat 桥接；execve 分流 |
| `kernel/hook/syscall_hook_manager.c` | 常驻注册四个路径 syscall 钩子；退出时注销 |
| `kernel/include/uapi/feature.h` | 新增 4 个路径 feature id（12–15），保留 8 号不复用 |
| `kernel/policy/feature.c` | 注册 `feature_names` 与 forced 机制（含新增名称） |
| `userspace/ksud/src/feature_id.rs` | FeatureId 枚举与解析补齐 12–15 |
| `userspace/ksud/src/boot_patch.rs` | 移除 `--inject-*` 参数与注入分支，仅保留 boot 信息探测 |
| `userspace/ksud/src/boot_header.rs` | repack 后 header 校验与 `kernel_size` 回填 |
| `manager/.../ui/util/KsuCli.kt` | 移除注入探测与 `boot-patch` 注入调用 |
| `userspace/ksud/src/cli.rs`、`cli_non_android.rs` | 移除刷写/还原命令变体与分发 |
| `manager/.../ui/screen/flash/*`、`ui/component/uninstalldialog/*` | 移除镜像刷入（`FlashBoot`/`DownloadBoot`/`FlashRestore`、`RESTORE_STOCK_IMAGE`），仅保留模块 zip 安装与卸载 |
| `manager/.../ui/screen/install/*`、`ui/navigation3/Routes.kt`、`MainActivity.kt` | 删除安装页、`Route.Install` 与入口 |
| `manager/.../ui/screen/home/*` | 移除安装/内核更新入口，保留越狱与软重启 |
| `userspace/ksud/src/utils.rs` | `uninstall` 不再恢复/刷写 boot 镜像 |
| `manager/.../ui/screen/settings/*.kt` | 设置拆子分页、两套 UI 共用条目、首进说明弹窗、四个路径开关 |
| `manager/.../ui/viewmodel/SettingsViewModel.kt` | 新增四个路径开关的状态加载与写入 |
| `manager/.../data/repository/SettingsRepository*.kt` | 新增 `queryFeature*`/`applyFeatureToggle` 等接口 |
| `.github/workflows/build-manager.yml` | 移除注入资产下载与 `build-injection` 调用 |
| 其余工作流 | 触发方式统一为 `workflow_dispatch`（被调用者保留 `workflow_call`） |
| `manager/.../res/values/strings.xml`、`values-zh-rCN/strings.xml` | 新增 `feature_status_error_summary`（特性状态读取失败的提示） |
| `docs/code-index.md` | 本文件 |

## 10. 任务 → 文件对照

| 想改什么 | 看哪些文件 |
| --- | --- |
| 路径伪装（statx/faccessat/faccessat2/newfstatat） | `kernel/feature/sucompat.c`、`kernel/hook/syscall_event_bridge.c`、`kernel/hook/syscall_hook_manager.c`、`kernel/include/uapi/feature.h`、`userspace/ksud/src/feature_id.rs`、`manager/.../SettingsEntries.kt` |
| su 权限判定 / 白名单 | `kernel/policy/allowlist.c`、`kernel/policy/perm_cache.c`、`kernel/feature/sucompat.c`、`kernel/manager/manager_identity.h` |
| 缓存失效点 | `kernel/policy/perm_cache.c` 的 `ksu_perm_cache_bump_generation()` 所有调用点 |
| feature 新增/改名 | `kernel/include/uapi/feature.h`、`kernel/policy/feature.c`、`userspace/ksud/src/feature_id.rs`、`manager/.../SettingsUiState.kt`、`SettingsEntries.kt` |
| syscall 钩子注册 | `kernel/hook/syscall_hook_manager.c`、`kernel/hook/arm64/syscall_hook.c` |
| 设置页结构与弹窗 | `manager/.../SettingsScreen.kt`、`SettingsEntries.kt`、`SettingsMaterial.kt`、`SettingsMiuix.kt` |
| 设置项读写与落盘 | `manager/.../SettingsViewModel.kt`、`SettingsRepository.kt`、`SettingsRepositoryImpl.kt`、`userspace/ksud/src/feature.rs` |
| boot 信息探测 | `userspace/ksud/src/boot_patch.rs`、`manager/.../KsuCli.kt` |
