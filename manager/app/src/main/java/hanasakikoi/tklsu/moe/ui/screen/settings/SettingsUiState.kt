package hanasakikoi.tklsu.moe.ui.screen.settings

import androidx.compose.runtime.Immutable
import com.materialkolor.PaletteStyle
import com.materialkolor.dynamiccolor.ColorSpec
import hanasakikoi.tklsu.moe.ui.UiMode

const val FEATURE_SU_COMPAT_PATH_STATX = "su_compat_path_statx"
const val FEATURE_SU_COMPAT_PATH_FACCESSAT = "su_compat_path_faccessat"
const val FEATURE_SU_COMPAT_PATH_FACCESSAT2 = "su_compat_path_faccessat2"
const val FEATURE_SU_COMPAT_PATH_NEWFSTATAT = "su_compat_path_newfstatat"
const val FEATURE_TASK_SETSCHED_HIDE = "task_setsched_hide"
const val FEATURE_SEPOLICY_RULES = "sepolicy_rules"
const val FEATURE_DOMAIN_HIDE = "domain_hide"
const val FEATURE_HIDE_PROC = "hide_proc"
const val FEATURE_HIDE_FILE = "hide_file"
const val FEATURE_HIDE_PROBE = "hide_probe"
const val FEATURE_HIDE_DMESG = "hide_dmesg"
const val FEATURE_HIDE_AUDIT = "hide_audit"

/** 单个 feature 的开关状态：feature 状态 + 当前是否开启（syscall 入口与内核特性共用）。 */
@Immutable
data class PathEntranceState(
    val status: String = "",
    val enabled: Boolean = false,
    /** 原始 feature 值；domain_hide 为位掩码，不能压成布尔值。 */
    val value: Long? = null,
)

@Immutable
data class SettingsUiState(
    val uiMode: String = UiMode.DEFAULT_VALUE,
    val themeMode: Int = 0,
    val miuixMonet: Boolean = false,
    val keyColor: Int = 0,
    val colorStyle: String = PaletteStyle.TonalSpot.name,
    val colorSpec: String = ColorSpec.SpecVersion.SPEC_2025.name,
    val enablePredictiveBack: Boolean = false,
    val enableSwipeDismiss: Boolean = true,
    val pagerInterceptionMode: Int = 1,
    val enableBlur: Boolean = true,
    val enableFloatingBottomBar: Boolean = false,
    val enableFloatingBottomBarBlur: Boolean = false,
    val enableNavigationBadge: Boolean = true,
    val pageScale: Float = 1.0f,
    val moduleDescriptionMaxLines: Int = 4,
    val enableWebDebugging: Boolean = false,

    // Su Compat
    val suCompatStatus: String = "",
    val isSuEnabled: Boolean = false,

    // Su Compat Path: one independent toggle per syscall entry
    val statx: PathEntranceState = PathEntranceState(),
    val faccessat: PathEntranceState = PathEntranceState(),
    val faccessat2: PathEntranceState = PathEntranceState(),
    val newfstatat: PathEntranceState = PathEntranceState(),

    // Kernel Umount
    val kernelUmountStatus: String = "",
    val isKernelUmountEnabled: Boolean = false,

    // SELinux Hide
    val selinuxHideStatus: String = "",
    val isSelinuxHideEnabled: Boolean = false,

    // Global SELinux mode: Enforcing / Permissive / Disabled / Unknown
    val globalSelinuxMode: String = "",
    // 写入 enforce 并回读校准期间置灰，防止连点重入
    val isGlobalSelinuxUpdating: Boolean = false,

    // SU Log
    val sulogStatus: String = "",
    val isSulogEnabled: Boolean = false,

    // Umount Modules
    val isDefaultUmountModules: Boolean = false,

    // ADB Root
    val adbRootStatus: String = "",
    val isAdbRootEnabled: Boolean = false,

    // Shell SU ADB Only
    val shellSuAdbOnlyStatus: String = "",
    val isShellSuAdbOnlyEnabled: Boolean = false,

    // Hide Kallsyms
    val hideKallsymsStatus: String = "",
    val isHideKallsymsEnabled: Boolean = false,

    // Task Scheduler Hide（窄路隐藏：sched_setscheduler + getprocattr）
    val taskSchedHide: PathEntranceState = PathEntranceState(),

    // Sepolicy Rules（外置允许清单 /data/adb/ksu/sepolicy.rules）
    val sepolicyRules: PathEntranceState = PathEntranceState(),

    // Domain Hide（ksu 域任务、proc 文件与目录项）；value 保留完整位掩码。
    val domainHide: PathEntranceState = PathEntranceState(),

    // 分类隐藏开关：只扩展 uid<10000 的系统身份，普通应用始终强制隐藏。
    val hideProc: PathEntranceState = PathEntranceState(),
    val hideFile: PathEntranceState = PathEntranceState(),
    val hideProbe: PathEntranceState = PathEntranceState(),
    val hideDmesg: PathEntranceState = PathEntranceState(),
    // 审计日志开关：被隐藏访问写入 /data/adb/ksu/hide_audit_<cat>.log，重启归零。
    val hideAudit: PathEntranceState = PathEntranceState(),

    val isLateLoadMode: Boolean = false,

    // Auto Jailbreak
    val autoJailbreak: Boolean = false,

    // Soft Reboot
    val useSoftReboot: Boolean = false
)

@Immutable
data class SettingsScreenActions(
    val onOpenTheme: () -> Unit,
    val onSetUiModeIndex: (Int) -> Unit,
    val onSetSuCompatEnabled: (Boolean) -> Unit,
    val onSetStatxEnabled: (Boolean) -> Unit,
    val onSetFaccessatEnabled: (Boolean) -> Unit,
    val onSetFaccessat2Enabled: (Boolean) -> Unit,
    val onSetNewfstatatEnabled: (Boolean) -> Unit,
    val onSetKernelUmountEnabled: (Boolean) -> Unit,
    val onSetSelinuxHideEnabled: (Boolean) -> Unit,
    val onSetGlobalSelinuxEnforcing: (Boolean) -> Unit,
    val onSetSulogEnabled: (Boolean) -> Unit,
    val onSetAdbRootEnabled: (Boolean) -> Unit,
    val onSetShellSuAdbOnlyEnabled: (Boolean) -> Unit,
    val onSetHideKallsymsEnabled: (Boolean) -> Unit,
    val onSetTaskSchedHideEnabled: (Boolean) -> Unit,
    val onSetSepolicyRulesEnabled: (Boolean) -> Unit,
    val onSetDomainHideEnabled: (Boolean) -> Unit,
    val onSetHideProcEnabled: (Boolean) -> Unit,
    val onSetHideFileEnabled: (Boolean) -> Unit,
    val onSetHideProbeEnabled: (Boolean) -> Unit,
    val onSetHideDmesgEnabled: (Boolean) -> Unit,
    val onSetHideAuditEnabled: (Boolean) -> Unit,
    val onSetDefaultUmountModules: (Boolean) -> Unit,
    val onSetEnableWebDebugging: (Boolean) -> Unit,
    val onSetAutoJailbreak: (Boolean) -> Unit,
    val onSetUseSoftReboot: (Boolean) -> Unit,
    val onOpenSendLog: () -> Unit,
    val onOpenAbout: () -> Unit,
)
