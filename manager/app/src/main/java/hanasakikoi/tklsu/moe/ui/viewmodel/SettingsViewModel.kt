package hanasakikoi.tklsu.moe.ui.viewmodel

import android.system.OsConstants
import android.widget.Toast
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import hanasakikoi.tklsu.moe.Natives
import hanasakikoi.tklsu.moe.R
import hanasakikoi.tklsu.moe.data.repository.SettingsRepository
import hanasakikoi.tklsu.moe.data.repository.SettingsRepositoryImpl
import hanasakikoi.tklsu.moe.ksuApp
import hanasakikoi.tklsu.moe.ui.screen.settings.FEATURE_DOMAIN_HIDE
import hanasakikoi.tklsu.moe.ui.screen.settings.FEATURE_HIDE_AUDIT
import hanasakikoi.tklsu.moe.ui.screen.settings.FEATURE_HIDE_DMESG
import hanasakikoi.tklsu.moe.ui.screen.settings.FEATURE_HIDE_FILE
import hanasakikoi.tklsu.moe.ui.screen.settings.FEATURE_HIDE_PROC
import hanasakikoi.tklsu.moe.ui.screen.settings.FEATURE_HIDE_PROBE
import hanasakikoi.tklsu.moe.ui.screen.settings.FEATURE_SEPOLICY_RULES
import hanasakikoi.tklsu.moe.ui.screen.settings.FEATURE_SU_COMPAT_PATH_FACCESSAT
import hanasakikoi.tklsu.moe.ui.screen.settings.FEATURE_SU_COMPAT_PATH_FACCESSAT2
import hanasakikoi.tklsu.moe.ui.screen.settings.FEATURE_SU_COMPAT_PATH_NEWFSTATAT
import hanasakikoi.tklsu.moe.ui.screen.settings.FEATURE_SU_COMPAT_PATH_STATX
import hanasakikoi.tklsu.moe.ui.screen.settings.FEATURE_TASK_SETSCHED_HIDE
import hanasakikoi.tklsu.moe.ui.screen.settings.PathEntranceState
import hanasakikoi.tklsu.moe.ui.screen.settings.SettingsUiState
import hanasakikoi.tklsu.moe.ui.theme.ColorMode
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class SettingsViewModel(
    private val repo: SettingsRepository = SettingsRepositoryImpl()
) : ViewModel() {

    private val _uiState = MutableStateFlow(SettingsUiState())
    val uiState: StateFlow<SettingsUiState> = _uiState.asStateFlow()

    /** 刷新一次要跑十余次 root 查询，页面切换/回前台时避免重复触发。 */
    private var refreshJob: Job? = null
    private val refreshGeneration = AtomicInteger(0)
    private val pendingRefresh = AtomicBoolean(false)

    companion object {
        private const val SELINUX_UPDATE_TIMEOUT_MS = 15_000L
    }

    init {
        refresh()
    }

    fun refresh() {
        if (refreshJob?.isActive == true) {
            // 多次请求合并为一次补跑，避免回前台/切页时重复执行 root 查询。
            pendingRefresh.set(true)
            return
        }
        val generation = refreshGeneration.get()
        // 一次刷新包含 SharedPreferences 首次读取与十余次 root 查询，整体放到 IO 线程
        refreshJob = viewModelScope.launch(Dispatchers.IO) {
            try {
            val themeMode = repo.themeMode
            val miuixMonet = repo.miuixMonet
            val keyColor = repo.keyColor
            val enablePredictiveBack = repo.enablePredictiveBack
            val enableSwipeDismiss = repo.enableSwipeDismiss
            val pagerInterceptionMode = repo.pagerInterceptionMode
            val enableBlur = repo.enableBlur
            val enableFloatingBottomBar = repo.enableFloatingBottomBar
            val enableFloatingBottomBarBlur = repo.enableFloatingBottomBarBlur
            val enableNavigationBadge = repo.enableNavigationBadge
            val pageScale = repo.pageScale
            val moduleDescriptionMaxLines = repo.moduleDescriptionMaxLines
            val enableWebDebugging = repo.enableWebDebugging
            val colorStyle = repo.colorStyle
            val colorSpec = repo.colorSpec

            // Async loading for natives/features
            val suCompatStatus = repo.getSuCompatStatus()
            val isSuEnabled = if (suCompatStatus == "forced") {
                repo.isSuEnabled()
            } else {
                (repo.getSuCompatPersistValue() ?: if (repo.isSuEnabled()) 1L else 0L) != 0L
            }
            val statx = loadPathEntrance(FEATURE_SU_COMPAT_PATH_STATX)
            val faccessat = loadPathEntrance(FEATURE_SU_COMPAT_PATH_FACCESSAT)
            val faccessat2 = loadPathEntrance(FEATURE_SU_COMPAT_PATH_FACCESSAT2)
            val newfstatat = loadPathEntrance(FEATURE_SU_COMPAT_PATH_NEWFSTATAT)

            val kernelUmountStatus = repo.getKernelUmountStatus()
            val isKernelUmountEnabled = repo.isKernelUmountEnabled()
            val selinuxHideStatus = repo.getSelinuxHideStatus()
            val isSelinuxHideEnabled = repo.isSelinuxHideEnabled()
            val globalSelinuxMode = repo.getGlobalSelinuxMode()
            val sulogStatus = repo.getSulogStatus()
            val isSulogEnabled = loadFeatureValue("sulog", 0L, sulogStatus) != 0L
            val adbRootStatus = repo.getAdbRootStatus()
            val isAdbRootEnabled = loadFeatureValue("adb_root", 0L, adbRootStatus) != 0L
            val shellSuAdbOnlyStatus = repo.getShellSuAdbOnlyStatus()
            val isShellSuAdbOnlyEnabled = loadFeatureValue("shell_su_adb_only", 0L, shellSuAdbOnlyStatus) != 0L
            val hideKallsymsStatus = repo.getHideKallsymsStatus()
            val isHideKallsymsEnabled = loadFeatureValue("hide_kallsyms", 0L, hideKallsymsStatus) != 0L
            val taskSchedHide = loadPathEntrance(FEATURE_TASK_SETSCHED_HIDE)
            val sepolicyRules = loadPathEntrance(FEATURE_SEPOLICY_RULES)
            val domainHideStatus = repo.queryFeatureStatus(FEATURE_DOMAIN_HIDE)
            val domainHideValue = loadFeatureValue(FEATURE_DOMAIN_HIDE, 7L, domainHideStatus)
            val domainHide = PathEntranceState(domainHideStatus, domainHideValue != 0L, domainHideValue)
            val hideProc = loadPathEntrance(FEATURE_HIDE_PROC)
            val hideFile = loadPathEntrance(FEATURE_HIDE_FILE)
            val hideProbe = loadPathEntrance(FEATURE_HIDE_PROBE)
            val hideDmesg = loadPathEntrance(FEATURE_HIDE_DMESG)
            val hideAudit = loadPathEntrance(FEATURE_HIDE_AUDIT)
            val isDefaultUmountModules = repo.isDefaultUmountModules()
            val uiMode = repo.uiMode
            val autoJailbreak = repo.autoJailbreak
            val useSoftReboot = repo.useSoftReboot
            val isLateLoadMode = Natives.isLateLoadMode

            if (generation != refreshGeneration.get()) return@launch
            _uiState.update {
                if (generation != refreshGeneration.get()) it else it.copy(
                    uiMode = uiMode,
                    themeMode = themeMode,
                    miuixMonet = miuixMonet,
                    keyColor = keyColor,
                    enablePredictiveBack = enablePredictiveBack,
                    enableSwipeDismiss = enableSwipeDismiss,
                    pagerInterceptionMode = pagerInterceptionMode,
                    enableBlur = enableBlur,
                    enableFloatingBottomBar = enableFloatingBottomBar,
                    enableFloatingBottomBarBlur = enableFloatingBottomBarBlur,
                    enableNavigationBadge = enableNavigationBadge,
                    pageScale = pageScale,
                    moduleDescriptionMaxLines = moduleDescriptionMaxLines,
                    enableWebDebugging = enableWebDebugging,
                    colorStyle = colorStyle,
                    colorSpec = colorSpec,
                    suCompatStatus = suCompatStatus,
                    isSuEnabled = isSuEnabled,
                    statx = statx,
                    faccessat = faccessat,
                    faccessat2 = faccessat2,
                    newfstatat = newfstatat,
                    adbRootStatus = adbRootStatus,
                    isAdbRootEnabled = isAdbRootEnabled,
                    shellSuAdbOnlyStatus = shellSuAdbOnlyStatus,
                    isShellSuAdbOnlyEnabled = isShellSuAdbOnlyEnabled,
                    hideKallsymsStatus = hideKallsymsStatus,
                    isHideKallsymsEnabled = isHideKallsymsEnabled,
                    taskSchedHide = taskSchedHide,
                    sepolicyRules = sepolicyRules,
                    domainHide = domainHide,
                    hideProc = hideProc,
                    hideFile = hideFile,
                    hideProbe = hideProbe,
                    hideDmesg = hideDmesg,
                    hideAudit = hideAudit,
                    kernelUmountStatus = kernelUmountStatus,
                    isKernelUmountEnabled = isKernelUmountEnabled,
                    selinuxHideStatus = selinuxHideStatus,
                    isSelinuxHideEnabled = isSelinuxHideEnabled,
                    globalSelinuxMode = globalSelinuxMode,
                    sulogStatus = sulogStatus,
                    isSulogEnabled = isSulogEnabled,
                    isDefaultUmountModules = isDefaultUmountModules,
                    autoJailbreak = autoJailbreak,
                    useSoftReboot = useSoftReboot,
                    isLateLoadMode = isLateLoadMode,
                )
            }
            } finally {
                withContext(Dispatchers.Main) {
                    refreshJob = null
                    if (pendingRefresh.getAndSet(false)) refresh()
                }
            }
        }
    }

    /** 写入成功即更新 UI；保存失败仅影响下次开机，不影响本次开机已生效的状态。 */
    private suspend fun writeFeature(write: () -> Boolean): Boolean {
        try {
            if (!write()) {
                showToast(R.string.settings_feature_write_failed)
                return false
            }
            if (!repo.execKsudFeatureSave()) {
                showToast(R.string.settings_feature_save_failed)
            }
            return true
        } finally {
            refreshGeneration.incrementAndGet()
        }
    }

    private suspend fun showToast(messageRes: Int) {
        withContext(Dispatchers.Main) {
            Toast.makeText(ksuApp, messageRes, Toast.LENGTH_LONG).show()
        }
    }

    fun setUiMode(mode: String) {
        val oldMode = repo.uiMode
        val currentThemeMode = repo.themeMode

        val newThemeMode = when (oldMode) {
            "material" if mode == "miuix" -> {
                val colorMode = ColorMode.fromValue(currentThemeMode)
                val baseMode = if (colorMode == ColorMode.DARK_AMOLED) 2 else currentThemeMode
                if (repo.miuixMonet && !colorMode.isMonet) {
                    ColorMode.fromValue(baseMode).toMonetMode()
                } else if (!repo.miuixMonet && colorMode.isMonet) {
                    ColorMode.fromValue(baseMode).toNonMonetMode()
                } else baseMode
            }

            "miuix" if mode == "material" -> {
                val colorMode = ColorMode.fromValue(currentThemeMode)
                if (colorMode.isMonet) {
                    colorMode.toNonMonetMode()
                } else currentThemeMode
            }

            else -> currentThemeMode
        }

        repo.uiMode = mode
        repo.themeMode = newThemeMode
        _uiState.update { it.copy(uiMode = mode, themeMode = newThemeMode) }
    }

    fun setThemeMode(mode: Int) {
        val currentUiMode = repo.uiMode
        val effectiveMode = if (currentUiMode == "miuix" && _uiState.value.miuixMonet) {
            mode + 3
        } else {
            mode
        }
        repo.themeMode = effectiveMode
        _uiState.update { it.copy(themeMode = effectiveMode) }
    }

    fun setColorMode(mode: ColorMode) {
        repo.themeMode = mode.value
        _uiState.update { it.copy(themeMode = mode.value) }
    }

    fun setMiuixMonet(enabled: Boolean) {
        val currentThemeMode = repo.themeMode
        val colorMode = ColorMode.fromValue(currentThemeMode)
        val newThemeMode = if (enabled) {
            if (!colorMode.isMonet) colorMode.toMonetMode() else currentThemeMode
        } else {
            if (colorMode.isMonet) colorMode.toNonMonetMode() else currentThemeMode
        }
        repo.miuixMonet = enabled
        repo.themeMode = newThemeMode
        _uiState.update { it.copy(miuixMonet = enabled, themeMode = newThemeMode) }
    }

    fun setKeyColor(color: Int) {
        repo.keyColor = color
        _uiState.update { it.copy(keyColor = color) }
    }

    fun setColorStyle(style: String) {
        repo.colorStyle = style
        _uiState.update { it.copy(colorStyle = style) }
    }

    fun setColorSpec(spec: String) {
        repo.colorSpec = spec
        _uiState.update { it.copy(colorSpec = spec) }
    }

    fun setEnablePredictiveBack(enabled: Boolean) {
        repo.enablePredictiveBack = enabled
        _uiState.update { it.copy(enablePredictiveBack = enabled) }
    }

    fun setEnableSwipeDismiss(enabled: Boolean) {
        repo.enableSwipeDismiss = enabled
        _uiState.update { it.copy(enableSwipeDismiss = enabled) }
    }

    fun setPagerInterceptionMode(mode: Int) {
        repo.pagerInterceptionMode = mode
        _uiState.update { it.copy(pagerInterceptionMode = mode.coerceIn(0, 2)) }
    }

    fun setEnableBlur(enabled: Boolean) {
        repo.enableBlur = enabled
        _uiState.update { it.copy(enableBlur = enabled) }
    }

    fun setEnableFloatingBottomBar(enabled: Boolean) {
        repo.enableFloatingBottomBar = enabled
        _uiState.update { it.copy(enableFloatingBottomBar = enabled) }
    }

    fun setEnableFloatingBottomBarBlur(enabled: Boolean) {
        repo.enableFloatingBottomBarBlur = enabled
        _uiState.update { it.copy(enableFloatingBottomBarBlur = enabled) }
    }

    fun setEnableNavigationBadge(enabled: Boolean) {
        repo.enableNavigationBadge = enabled
        _uiState.update { it.copy(enableNavigationBadge = enabled) }
    }

    fun setPageScale(scale: Float) {
        repo.pageScale = scale
        _uiState.update { it.copy(pageScale = scale) }
    }

    fun setModuleDescriptionMaxLines(lines: Int) {
        repo.moduleDescriptionMaxLines = lines
        _uiState.update { it.copy(moduleDescriptionMaxLines = lines) }
    }

    fun setEnableWebDebugging(enabled: Boolean) {
        repo.enableWebDebugging = enabled
        _uiState.update { it.copy(enableWebDebugging = enabled) }
    }

    fun setSuCompatEnabled(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            if (writeFeature { repo.setSuEnabled(enabled) }) {
                _uiState.update { it.copy(isSuEnabled = enabled) }
            }
        }
    }

    fun setStatxEnabled(enabled: Boolean) =
        setPathEntrance(FEATURE_SU_COMPAT_PATH_STATX, enabled) { s, value -> s.copy(statx = s.statx.copy(enabled = enabled, value = value)) }

    fun setFaccessatEnabled(enabled: Boolean) =
        setPathEntrance(FEATURE_SU_COMPAT_PATH_FACCESSAT, enabled) { s, value -> s.copy(faccessat = s.faccessat.copy(enabled = enabled, value = value)) }

    fun setFaccessat2Enabled(enabled: Boolean) =
        setPathEntrance(FEATURE_SU_COMPAT_PATH_FACCESSAT2, enabled) { s, value -> s.copy(faccessat2 = s.faccessat2.copy(enabled = enabled, value = value)) }

    fun setNewfstatatEnabled(enabled: Boolean) =
        setPathEntrance(FEATURE_SU_COMPAT_PATH_NEWFSTATAT, enabled) { s, value -> s.copy(newfstatat = s.newfstatat.copy(enabled = enabled, value = value)) }

    private fun setPathEntrance(feature: String, enabled: Boolean, apply: (SettingsUiState, Long) -> SettingsUiState) {
        viewModelScope.launch(Dispatchers.IO) {
            val value = if (enabled) 1L else 0L
            if (writeFeature { repo.applyFeatureValue(feature, value) }) {
                _uiState.update { apply(it, value) }
            }
        }
    }

    private suspend fun loadPathEntrance(feature: String): PathEntranceState {
        val status = repo.queryFeatureStatus(feature)
        val defaultValue = if (
            feature == FEATURE_TASK_SETSCHED_HIDE || feature == FEATURE_SEPOLICY_RULES
        ) 1L else 0L
        val value = loadFeatureValue(feature, defaultValue, status)
        return PathEntranceState(status, value != 0L, value)
    }

    private suspend fun loadFeatureValue(feature: String, defaultValue: Long, status: String): Long {
        if (status != "forced") {
            repo.queryFeaturePersistValue(feature)?.let { return it }
        }
        // 持久化值缺失时回退内核当前值，仍读取失败才使用内核默认值。
        return repo.queryFeatureValue(feature) ?: defaultValue
    }

    fun setKernelUmountEnabled(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            if (writeFeature { repo.setKernelUmountEnabled(enabled) }) {
                _uiState.update { it.copy(isKernelUmountEnabled = enabled) }
            }
        }
    }

    fun setSelinuxHideEnabled(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val status = repo.setSelinuxHideEnabled(enabled)
                if (status == 0 || status == -OsConstants.EAGAIN) {
                    // 成功或需要重启生效：内核侧已接受写入，界面跟随新值。
                    _uiState.update { it.copy(isSelinuxHideEnabled = enabled) }
                    if (!repo.execKsudFeatureSave()) {
                        showToast(R.string.settings_feature_save_failed)
                    }
                }
                when (status) {
                    0 -> {}
                    -OsConstants.EAGAIN -> showToast(R.string.settings_selinux_hide_reboot_required)
                    else -> {
                        // 写入失败时保持界面与内核一致，不做乐观更新。
                        withContext(Dispatchers.Main) {
                            Toast.makeText(ksuApp, ksuApp.getString(R.string.settings_selinux_hide_failed, status),
                                Toast.LENGTH_LONG).show()
                        }
                    }
                }
            } finally {
                refreshGeneration.incrementAndGet()
            }
        }
    }

    fun setGlobalSelinuxEnforcing(enforcing: Boolean) {
        if (_uiState.value.isGlobalSelinuxUpdating) return
        _uiState.update { it.copy(isGlobalSelinuxUpdating = true) }
        // 兜底：root shell 是阻塞调用、可能不响应取消，超时后强制恢复可点
        val watchdog = viewModelScope.launch {
            delay(SELINUX_UPDATE_TIMEOUT_MS)
            _uiState.update { it.copy(isGlobalSelinuxUpdating = false) }
        }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val written = repo.setGlobalSelinuxEnforcing(enforcing)
                val mode = repo.getGlobalSelinuxMode()
                _uiState.update { it.copy(globalSelinuxMode = mode) }
                val expected = if (enforcing) "Enforcing" else "Permissive"
                if (!written || mode != expected) {
                    withContext(Dispatchers.Main) {
                        Toast.makeText(ksuApp, R.string.settings_selinux_mode_failed, Toast.LENGTH_LONG).show()
                    }
                }
            } finally {
                watchdog.cancel()
                _uiState.update { it.copy(isGlobalSelinuxUpdating = false) }
            }
        }
    }

    fun setAutoJailbreak(enabled: Boolean) {
        repo.autoJailbreak = enabled
        _uiState.update { it.copy(autoJailbreak = enabled) }
    }

    fun setUseSoftReboot(enabled: Boolean) {
        repo.useSoftReboot = enabled
        _uiState.update { it.copy(useSoftReboot = enabled) }
    }

    fun setSulogEnabled(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            if (writeFeature { repo.setSulogEnabled(enabled) }) {
                _uiState.update { it.copy(isSulogEnabled = enabled) }
            }
        }
    }

    fun setShellSuAdbOnlyEnabled(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            if (writeFeature { repo.setShellSuAdbOnlyEnabled(enabled) }) {
                _uiState.update { it.copy(isShellSuAdbOnlyEnabled = enabled) }
            }
        }
    }

    fun setHideKallsymsEnabled(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            if (writeFeature { repo.setHideKallsymsEnabled(enabled) }) {
                _uiState.update { it.copy(isHideKallsymsEnabled = enabled) }
            }
        }
    }

    fun setTaskSchedHideEnabled(enabled: Boolean) =
        setPathEntrance(FEATURE_TASK_SETSCHED_HIDE, enabled) { s, value ->
            s.copy(taskSchedHide = s.taskSchedHide.copy(enabled = enabled, value = value))
        }

    fun setSepolicyRulesEnabled(enabled: Boolean) =
        setPathEntrance(FEATURE_SEPOLICY_RULES, enabled) { s, value ->
            s.copy(sepolicyRules = s.sepolicyRules.copy(enabled = enabled, value = value))
        }

    fun setDomainHideEnabled(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            val value = if (enabled) 7L else 0L
            if (writeFeature { repo.applyFeatureValue(FEATURE_DOMAIN_HIDE, value) }) {
                _uiState.update {
                    it.copy(
                        domainHide = it.domainHide.copy(enabled = enabled, value = value),
                    )
                }
            }
        }
    }

    fun setHideProcEnabled(enabled: Boolean) =
        setPathEntrance(FEATURE_HIDE_PROC, enabled) { s, value ->
            s.copy(hideProc = s.hideProc.copy(enabled = enabled, value = value))
        }

    fun setHideFileEnabled(enabled: Boolean) =
        setPathEntrance(FEATURE_HIDE_FILE, enabled) { s, value ->
            s.copy(hideFile = s.hideFile.copy(enabled = enabled, value = value))
        }

    fun setHideProbeEnabled(enabled: Boolean) =
        setPathEntrance(FEATURE_HIDE_PROBE, enabled) { s, value ->
            s.copy(hideProbe = s.hideProbe.copy(enabled = enabled, value = value))
        }

    fun setHideDmesgEnabled(enabled: Boolean) =
        setPathEntrance(FEATURE_HIDE_DMESG, enabled) { s, value ->
            s.copy(hideDmesg = s.hideDmesg.copy(enabled = enabled, value = value))
        }

    fun setHideAuditEnabled(enabled: Boolean) =
        setPathEntrance(FEATURE_HIDE_AUDIT, enabled) { s, value ->
            s.copy(hideAudit = s.hideAudit.copy(enabled = enabled, value = value))
        }

    fun setAdbRootEnabled(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            if (writeFeature { repo.setAdbRootEnabled(enabled) }) {
                _uiState.update { it.copy(isAdbRootEnabled = enabled) }
            }
        }
    }

    fun setDefaultUmountModules(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            if (repo.setDefaultUmountModules(enabled)) {
                _uiState.update { it.copy(isDefaultUmountModules = enabled) }
            }
        }
    }
}
