package hanasakikoi.tklsu.moe.ui.screen.settings

import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.ui.res.stringResource
import hanasakikoi.tklsu.moe.R
import hanasakikoi.tklsu.moe.ui.UiMode

/**
 * Material 与 Miuix 两套界面共用的设置条目定义。
 *
 * 这里只描述"有哪些条目、属于哪个子页、标题/摘要是什么、状态从哪里取、
 * 切换时调用哪个 action"，不包含任何具体 UI 组件。两套界面各自按
 * [SettingsPage] 取出条目并渲染，新增或调整条目时只需要改这一个文件。
 */

/** 条目图标只存一个键，具体图形由各界面自行映射（填充/圆角）。 */
enum class SettingsIconKey {
    DisplaySettings,
    Palette,
    AdminPanelSettings,
    Adb,
    VerifiedUser,
    Search,
    FindInPage,
    Visibility,
    Article,
    LayersClear,
    Security,
    Lock,
    VisibilityOff,
    DeveloperMode,
    RestartAlt,
    Rule,
    FlashOn,
    BugReport,
    Info,
}

/** 子分页。requiresKernel 为 true 的页面只在 KernelSU 可用时展示。 */
enum class SettingsPage(
    @StringRes val titleRes: Int,
    @StringRes val introRes: Int,
    val requiresKernel: Boolean,
) {
    General(R.string.settings_page_general, R.string.settings_page_general_intro, false),
    Privilege(R.string.settings_page_privilege, R.string.settings_page_privilege_intro, true),
    Compatibility(R.string.settings_page_compatibility, R.string.settings_page_compatibility_intro, true),
    Hide(R.string.settings_page_hide, R.string.settings_page_hide_intro, true),
    Advanced(R.string.settings_page_advanced, R.string.settings_page_advanced_intro, true),
    About(R.string.settings_page_about, R.string.settings_page_about_intro, false),
}

/** 子页入口图标沿用所属页面的代表图标。 */
val SettingsPage.icon: SettingsIconKey
    get() = when (this) {
        SettingsPage.General -> SettingsIconKey.DisplaySettings
        SettingsPage.Privilege -> SettingsIconKey.AdminPanelSettings
        SettingsPage.Compatibility -> SettingsIconKey.FindInPage
        SettingsPage.Hide -> SettingsIconKey.VisibilityOff
        SettingsPage.Advanced -> SettingsIconKey.DeveloperMode
        SettingsPage.About -> SettingsIconKey.Info
    }

sealed interface SettingsEntry {
    val id: String
    val page: SettingsPage
    val titleRes: Int
    val icon: SettingsIconKey
}

@Immutable
data class SettingsSwitchEntry(
    override val id: String,
    override val page: SettingsPage,
    override val titleRes: Int,
    override val icon: SettingsIconKey,
    @StringRes val summaryRes: Int,
    val statusOf: (SettingsUiState) -> String = { "supported" },
    val checkedOf: (SettingsUiState) -> Boolean,
    val enabledOf: (SettingsUiState) -> Boolean = { true },
    /** 摘要是否按 feature 状态（unsupported/managed/forced）替换。 */
    val featureStatusSummary: Boolean = true,
    /** 不支持时保持可点，点击弹 Toast 说明而不是置灰。 */
    val toastWhenUnsupported: Boolean = false,
    /** 摘要含一个字符串占位符时，返回该占位符的资源 id。 */
    val summaryArgResOf: ((SettingsUiState) -> Int)? = null,
    val onToggle: (SettingsScreenActions, Boolean) -> Unit,
) : SettingsEntry

@Immutable
data class SettingsActionEntry(
    override val id: String,
    override val page: SettingsPage,
    override val titleRes: Int,
    override val icon: SettingsIconKey,
    @StringRes val summaryRes: Int? = null,
    val onClick: (SettingsScreenActions) -> Unit,
) : SettingsEntry

@Immutable
data class SettingsDropdownEntry(
    override val id: String,
    override val page: SettingsPage,
    override val titleRes: Int,
    override val icon: SettingsIconKey,
    @StringRes val summaryRes: Int,
    val items: List<String>,
    val selectedIndexOf: (SettingsUiState) -> Int,
    val onSelected: (SettingsScreenActions, Int) -> Unit,
) : SettingsEntry

private val allSettingsEntries: List<SettingsEntry> = listOf(
    // ---- General ----
    SettingsDropdownEntry(
        id = "ui_mode",
        page = SettingsPage.General,
        titleRes = R.string.settings_ui_mode,
        icon = SettingsIconKey.DisplaySettings,
        summaryRes = R.string.settings_ui_mode_summary,
        items = UiMode.entries.map { it.name },
        selectedIndexOf = { if (it.uiMode == UiMode.Material.value) 1 else 0 },
        onSelected = { actions, index -> actions.onSetUiModeIndex(index) },
    ),
    SettingsActionEntry(
        id = "theme",
        page = SettingsPage.General,
        titleRes = R.string.settings_theme,
        icon = SettingsIconKey.Palette,
        summaryRes = R.string.settings_theme_summary,
        onClick = { it.onOpenTheme() },
    ),

    // ---- Privilege ----
    SettingsSwitchEntry(
        id = "su_compat",
        page = SettingsPage.Privilege,
        titleRes = R.string.settings_sucompat_execve,
        icon = SettingsIconKey.AdminPanelSettings,
        summaryRes = R.string.settings_sucompat_execve_summary,
        statusOf = { it.suCompatStatus },
        checkedOf = { it.isSuEnabled },
        toastWhenUnsupported = true,
        onToggle = { actions, value -> actions.onSetSuCompatEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "adb_root",
        page = SettingsPage.Privilege,
        titleRes = R.string.settings_adb_root,
        icon = SettingsIconKey.Adb,
        summaryRes = R.string.settings_adb_root_summary,
        statusOf = { it.adbRootStatus },
        checkedOf = { it.isAdbRootEnabled },
        enabledOf = { it.adbRootStatus == "supported" },
        onToggle = { actions, value -> actions.onSetAdbRootEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "shell_su_adb_only",
        page = SettingsPage.Privilege,
        titleRes = R.string.settings_shell_su_adb_only,
        icon = SettingsIconKey.VerifiedUser,
        summaryRes = R.string.settings_shell_su_adb_only_summary,
        statusOf = { it.shellSuAdbOnlyStatus },
        checkedOf = { it.isShellSuAdbOnlyEnabled },
        enabledOf = { it.shellSuAdbOnlyStatus == "supported" },
        onToggle = { actions, value -> actions.onSetShellSuAdbOnlyEnabled(value) },
    ),

    // ---- Compatibility ----
    SettingsSwitchEntry(
        id = "path_statx",
        page = SettingsPage.Compatibility,
        titleRes = R.string.settings_sucompat_path_statx,
        icon = SettingsIconKey.Search,
        summaryRes = R.string.settings_sucompat_path_statx_summary,
        statusOf = { it.statx.status },
        checkedOf = { it.statx.enabled },
        toastWhenUnsupported = true,
        onToggle = { actions, value -> actions.onSetStatxEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "path_faccessat",
        page = SettingsPage.Compatibility,
        titleRes = R.string.settings_sucompat_path_faccessat,
        icon = SettingsIconKey.FindInPage,
        summaryRes = R.string.settings_sucompat_path_faccessat_summary,
        statusOf = { it.faccessat.status },
        checkedOf = { it.faccessat.enabled },
        toastWhenUnsupported = true,
        onToggle = { actions, value -> actions.onSetFaccessatEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "path_faccessat2",
        page = SettingsPage.Compatibility,
        titleRes = R.string.settings_sucompat_path_faccessat2,
        icon = SettingsIconKey.Visibility,
        summaryRes = R.string.settings_sucompat_path_faccessat2_summary,
        statusOf = { it.faccessat2.status },
        checkedOf = { it.faccessat2.enabled },
        toastWhenUnsupported = true,
        onToggle = { actions, value -> actions.onSetFaccessat2Enabled(value) },
    ),
    SettingsSwitchEntry(
        id = "path_newfstatat",
        page = SettingsPage.Compatibility,
        titleRes = R.string.settings_sucompat_path_newfstatat,
        icon = SettingsIconKey.Article,
        summaryRes = R.string.settings_sucompat_path_newfstatat_summary,
        statusOf = { it.newfstatat.status },
        checkedOf = { it.newfstatat.enabled },
        toastWhenUnsupported = true,
        onToggle = { actions, value -> actions.onSetNewfstatatEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "kernel_umount",
        page = SettingsPage.Compatibility,
        titleRes = R.string.settings_kernel_umount,
        icon = SettingsIconKey.LayersClear,
        summaryRes = R.string.settings_kernel_umount_summary,
        statusOf = { it.kernelUmountStatus },
        checkedOf = { it.isKernelUmountEnabled },
        enabledOf = { it.kernelUmountStatus == "supported" },
        onToggle = { actions, value -> actions.onSetKernelUmountEnabled(value) },
    ),

    // ---- Hide ----
    SettingsSwitchEntry(
        id = "selinux_hide",
        page = SettingsPage.Hide,
        titleRes = R.string.settings_selinux_hide,
        icon = SettingsIconKey.Security,
        summaryRes = R.string.settings_selinux_hide_summary,
        statusOf = { it.selinuxHideStatus },
        checkedOf = { it.isSelinuxHideEnabled },
        enabledOf = { it.selinuxHideStatus == "supported" },
        onToggle = { actions, value -> actions.onSetSelinuxHideEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "hide_kallsyms",
        page = SettingsPage.Hide,
        titleRes = R.string.settings_hide_kallsyms,
        icon = SettingsIconKey.VisibilityOff,
        summaryRes = R.string.settings_hide_kallsyms_summary,
        statusOf = { it.hideKallsymsStatus },
        checkedOf = { it.isHideKallsymsEnabled },
        toastWhenUnsupported = true,
        onToggle = { actions, value -> actions.onSetHideKallsymsEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "task_setsched_hide",
        page = SettingsPage.Hide,
        titleRes = R.string.settings_task_setsched_hide,
        icon = SettingsIconKey.Visibility,
        summaryRes = R.string.settings_task_setsched_hide_summary,
        statusOf = { it.taskSchedHide.status },
        checkedOf = { it.taskSchedHide.enabled },
        toastWhenUnsupported = true,
        onToggle = { actions, value -> actions.onSetTaskSchedHideEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "domain_hide",
        page = SettingsPage.Hide,
        titleRes = R.string.settings_domain_hide,
        icon = SettingsIconKey.VisibilityOff,
        summaryRes = R.string.settings_domain_hide_summary,
        statusOf = { it.domainHide.status },
        checkedOf = { it.domainHide.enabled },
        toastWhenUnsupported = true,
        onToggle = { actions, value -> actions.onSetDomainHideEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "hide_proc",
        page = SettingsPage.Hide,
        titleRes = R.string.settings_hide_proc,
        icon = SettingsIconKey.VisibilityOff,
        summaryRes = R.string.settings_hide_proc_summary,
        statusOf = { it.hideProc.status },
        checkedOf = { it.hideProc.enabled },
        toastWhenUnsupported = true,
        onToggle = { actions, value -> actions.onSetHideProcEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "hide_file",
        page = SettingsPage.Hide,
        titleRes = R.string.settings_hide_file,
        icon = SettingsIconKey.VisibilityOff,
        summaryRes = R.string.settings_hide_file_summary,
        statusOf = { it.hideFile.status },
        checkedOf = { it.hideFile.enabled },
        toastWhenUnsupported = true,
        onToggle = { actions, value -> actions.onSetHideFileEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "hide_probe",
        page = SettingsPage.Hide,
        titleRes = R.string.settings_hide_probe,
        icon = SettingsIconKey.VisibilityOff,
        summaryRes = R.string.settings_hide_probe_summary,
        statusOf = { it.hideProbe.status },
        checkedOf = { it.hideProbe.enabled },
        toastWhenUnsupported = true,
        onToggle = { actions, value -> actions.onSetHideProbeEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "hide_dmesg",
        page = SettingsPage.Hide,
        titleRes = R.string.settings_hide_dmesg,
        icon = SettingsIconKey.VisibilityOff,
        summaryRes = R.string.settings_hide_dmesg_summary,
        statusOf = { it.hideDmesg.status },
        checkedOf = { it.hideDmesg.enabled },
        toastWhenUnsupported = true,
        onToggle = { actions, value -> actions.onSetHideDmesgEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "hide_audit",
        page = SettingsPage.Hide,
        titleRes = R.string.settings_hide_audit,
        icon = SettingsIconKey.VisibilityOff,
        summaryRes = R.string.settings_hide_audit_summary,
        statusOf = { it.hideAudit.status },
        checkedOf = { it.hideAudit.enabled },
        toastWhenUnsupported = true,
        onToggle = { actions, value -> actions.onSetHideAuditEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "selinux_mode",
        page = SettingsPage.Hide,
        titleRes = R.string.settings_selinux_mode,
        icon = SettingsIconKey.Lock,
        summaryRes = R.string.settings_selinux_mode_summary,
        featureStatusSummary = false,
        summaryArgResOf = { state ->
            when (state.globalSelinuxMode) {
                "Enforcing" -> R.string.selinux_status_enforcing
                "Permissive" -> R.string.selinux_status_permissive
                "Disabled" -> R.string.selinux_status_disabled
                else -> R.string.selinux_status_unknown
            }
        },
        checkedOf = { it.globalSelinuxMode == "Enforcing" },
        enabledOf = {
            (it.globalSelinuxMode == "Enforcing" || it.globalSelinuxMode == "Permissive") &&
                !it.isGlobalSelinuxUpdating
        },
        onToggle = { actions, value -> actions.onSetGlobalSelinuxEnforcing(value) },
    ),

    // ---- Advanced ----
    SettingsSwitchEntry(
        id = "sulog",
        page = SettingsPage.Advanced,
        titleRes = R.string.settings_sulog,
        icon = SettingsIconKey.Article,
        summaryRes = R.string.settings_sulog_summary,
        statusOf = { it.sulogStatus },
        checkedOf = { it.isSulogEnabled },
        enabledOf = { it.sulogStatus == "supported" },
        onToggle = { actions, value -> actions.onSetSulogEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "sepolicy_rules",
        page = SettingsPage.Advanced,
        titleRes = R.string.settings_sepolicy_rules,
        icon = SettingsIconKey.Rule,
        summaryRes = R.string.settings_sepolicy_rules_summary,
        statusOf = { it.sepolicyRules.status },
        checkedOf = { it.sepolicyRules.enabled },
        toastWhenUnsupported = true,
        onToggle = { actions, value -> actions.onSetSepolicyRulesEnabled(value) },
    ),
    SettingsSwitchEntry(
        id = "umount_modules_default",
        page = SettingsPage.Advanced,
        titleRes = R.string.settings_umount_modules_default,
        icon = SettingsIconKey.Rule,
        summaryRes = R.string.settings_umount_modules_default_summary,
        featureStatusSummary = false,
        checkedOf = { it.isDefaultUmountModules },
        onToggle = { actions, value -> actions.onSetDefaultUmountModules(value) },
    ),
    SettingsSwitchEntry(
        id = "soft_reboot",
        page = SettingsPage.Advanced,
        titleRes = R.string.settings_soft_reboot,
        icon = SettingsIconKey.RestartAlt,
        summaryRes = R.string.settings_soft_reboot_summary,
        featureStatusSummary = false,
        checkedOf = { it.isLateLoadMode || it.useSoftReboot },
        enabledOf = { !it.isLateLoadMode },
        onToggle = { actions, value -> actions.onSetUseSoftReboot(value) },
    ),
    SettingsSwitchEntry(
        id = "web_debugging",
        page = SettingsPage.Advanced,
        titleRes = R.string.enable_web_debugging,
        icon = SettingsIconKey.DeveloperMode,
        summaryRes = R.string.enable_web_debugging_summary,
        featureStatusSummary = false,
        checkedOf = { it.enableWebDebugging },
        onToggle = { actions, value -> actions.onSetEnableWebDebugging(value) },
    ),
    SettingsSwitchEntry(
        id = "auto_jailbreak",
        page = SettingsPage.Advanced,
        titleRes = R.string.settings_auto_jailbreak,
        icon = SettingsIconKey.FlashOn,
        summaryRes = R.string.settings_auto_jailbreak_summary,
        featureStatusSummary = false,
        checkedOf = { it.autoJailbreak },
        enabledOf = { it.isLateLoadMode },
        onToggle = { actions, value -> actions.onSetAutoJailbreak(value) },
    ),

    // ---- About ----
    SettingsActionEntry(
        id = "send_log",
        page = SettingsPage.About,
        titleRes = R.string.send_log,
        icon = SettingsIconKey.BugReport,
        onClick = { it.onOpenSendLog() },
    ),
    SettingsActionEntry(
        id = "about",
        page = SettingsPage.About,
        titleRes = R.string.about,
        icon = SettingsIconKey.Info,
        onClick = { it.onOpenAbout() },
    ),
)

/** 取某个子页的条目，顺序与定义顺序一致。 */
fun settingsEntriesFor(page: SettingsPage): List<SettingsEntry> =
    allSettingsEntries.filter { it.page == page }

/** 条目摘要；feature 类条目在 unsupported/managed/forced 时替换为对应提示。 */
@Composable
fun SettingsSwitchEntry.summaryText(uiState: SettingsUiState): String {
    if (featureStatusSummary) {
        when (statusOf(uiState)) {
            "unsupported" -> return stringResource(R.string.feature_status_unsupported_summary)
            "error" -> return stringResource(R.string.feature_status_error_summary)
            "managed" -> return stringResource(R.string.feature_status_managed_summary)
            "forced" -> return stringResource(R.string.feature_status_forced_summary)
        }
    }
    val argRes = summaryArgResOf?.invoke(uiState)
    return if (argRes != null) {
        stringResource(summaryRes, stringResource(argRes))
    } else {
        stringResource(summaryRes)
    }
}

/** 两套界面共用的切换逻辑：不支持时按需提示，否则在可用时切换。 */
fun SettingsSwitchEntry.handleToggle(
    actions: SettingsScreenActions,
    uiState: SettingsUiState,
    onUnsupported: () -> Unit,
) {
    if (toastWhenUnsupported && statusOf(uiState) != "supported") {
        onUnsupported()
        return
    }
    if (!enabledOf(uiState)) return
    onToggle(actions, !checkedOf(uiState))
}
