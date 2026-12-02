package hanasakikoi.tklsu.moe.ui.screen.settings

import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import hanasakikoi.tklsu.moe.ui.LocalUiMode
import hanasakikoi.tklsu.moe.ui.UiMode
import hanasakikoi.tklsu.moe.ui.component.dialog.PermissiveWarningDialog
import hanasakikoi.tklsu.moe.ui.navigation3.Navigator
import hanasakikoi.tklsu.moe.ui.navigation3.Route
import hanasakikoi.tklsu.moe.ui.theme.isInDarkTheme
import hanasakikoi.tklsu.moe.ui.viewmodel.SettingsViewModel

private const val SETTINGS_PREFS = "settings"
private const val INTRO_SEEN_PREFIX = "settings_page_intro_seen_"

@Composable
fun SettingPager(
    navigator: Navigator,
    bottomInnerPadding: Dp,
    isCurrentPage: Boolean = true,
) {
    val viewModel = viewModel<SettingsViewModel>()
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val latestIsCurrentPage by rememberUpdatedState(isCurrentPage)
    val initialResumeHandled = rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(isCurrentPage) {
        if (isCurrentPage) {
            viewModel.refresh()
        }
    }

    LifecycleResumeEffect(Unit) {
        if (initialResumeHandled.value && latestIsCurrentPage) {
            viewModel.refresh()
        }
        initialResumeHandled.value = true
        onPauseOrDispose { }
    }

    val context = LocalContext.current

    // 当前子页；null 表示设置首页（子页入口列表）。
    var currentPageName by rememberSaveable { mutableStateOf<String?>(null) }
    val currentPage = currentPageName?.let { name ->
        runCatching { SettingsPage.valueOf(name) }.getOrNull()
    }

    var showPermissiveWarning by remember { mutableStateOf(false) }
    var showSendLog by remember { mutableStateOf(false) }
    var introPage by remember { mutableStateOf<SettingsPage?>(null) }

    // 每个子页只在第一次进入时弹一次说明，按页名持久化。
    LaunchedEffect(currentPage) {
        val page = currentPage ?: return@LaunchedEffect
        val prefs = context.getSharedPreferences(SETTINGS_PREFS, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(INTRO_SEEN_PREFIX + page.name, false)) {
            introPage = page
        }
    }

    // 两套界面共用同一份 action 集合；remember 后重组不再重建整组 lambda，避免整页连锁重组
    val actions = remember(viewModel, navigator) {
        SettingsScreenActions(
            onOpenTheme = { navigator.push(Route.ColorPalette) },
            onSetUiModeIndex = { index ->
                viewModel.setUiMode(if (index == 0) UiMode.Miuix.value else UiMode.Material.value)
            },
            onSetSuCompatEnabled = viewModel::setSuCompatEnabled,
            onSetStatxEnabled = viewModel::setStatxEnabled,
            onSetFaccessatEnabled = viewModel::setFaccessatEnabled,
            onSetFaccessat2Enabled = viewModel::setFaccessat2Enabled,
            onSetNewfstatatEnabled = viewModel::setNewfstatatEnabled,
            onSetKernelUmountEnabled = viewModel::setKernelUmountEnabled,
            onSetSelinuxHideEnabled = viewModel::setSelinuxHideEnabled,
            onSetGlobalSelinuxEnforcing = { enforcing ->
                if (enforcing) {
                    viewModel.setGlobalSelinuxEnforcing(true)
                } else {
                    // 切到宽松模式必须先确认，弹窗本身不做任何切换
                    showPermissiveWarning = true
                }
            },
            onSetSulogEnabled = viewModel::setSulogEnabled,
            onSetAdbRootEnabled = viewModel::setAdbRootEnabled,
            onSetShellSuAdbOnlyEnabled = viewModel::setShellSuAdbOnlyEnabled,
            onSetHideKallsymsEnabled = viewModel::setHideKallsymsEnabled,
            onSetTaskSchedHideEnabled = viewModel::setTaskSchedHideEnabled,
            onSetSepolicyRulesEnabled = viewModel::setSepolicyRulesEnabled,
            onSetDomainHideEnabled = viewModel::setDomainHideEnabled,
            onSetHideProcEnabled = viewModel::setHideProcEnabled,
            onSetHideFileEnabled = viewModel::setHideFileEnabled,
            onSetHideProbeEnabled = viewModel::setHideProbeEnabled,
            onSetHideDmesgEnabled = viewModel::setHideDmesgEnabled,
            onSetHideAuditEnabled = viewModel::setHideAuditEnabled,
            onSetDefaultUmountModules = viewModel::setDefaultUmountModules,
            onSetEnableWebDebugging = viewModel::setEnableWebDebugging,
            onSetAutoJailbreak = viewModel::setAutoJailbreak,
            onSetUseSoftReboot = viewModel::setUseSoftReboot,
            onOpenSendLog = { showSendLog = true },
            onOpenAbout = { navigator.push(Route.About) },
        )
    }

    if (showPermissiveWarning) {
        PermissiveWarningDialog(
            onConfirm = {
                showPermissiveWarning = false
                viewModel.setGlobalSelinuxEnforcing(false)
            },
            onCancel = { showPermissiveWarning = false },
        )
    }

    introPage?.let { page ->
        SettingsPageIntroDialog(
            page = page,
            onDismiss = {
                context.getSharedPreferences(SETTINGS_PREFS, Context.MODE_PRIVATE)
                    .edit()
                    .putBoolean(INTRO_SEEN_PREFIX + page.name, true)
                    .apply()
                introPage = null
            },
        )
    }

    val onOpenPage: (SettingsPage) -> Unit = { currentPageName = it.name }
    val onBack: () -> Unit = { currentPageName = null }

    when (LocalUiMode.current) {
        UiMode.Miuix -> SettingPagerMiuix(
            uiState = uiState,
            actions = actions,
            bottomInnerPadding = bottomInnerPadding,
            currentPage = currentPage,
            onOpenPage = onOpenPage,
            onBack = onBack,
            showSendLog = showSendLog,
            onDismissSendLog = { showSendLog = false },
        )

        UiMode.Material -> SettingPagerMaterial(
            uiState = uiState,
            actions = actions,
            bottomInnerPadding = bottomInnerPadding,
            currentPage = currentPage,
            onOpenPage = onOpenPage,
            onBack = onBack,
            showSendLog = showSendLog,
            onDismissSendLog = { showSendLog = false },
        )
    }
}

/** 子页首次进入时的一次性说明弹窗。 */
@Composable
private fun SettingsPageIntroDialog(
    page: SettingsPage,
    onDismiss: () -> Unit,
) {
    val dark = isInDarkTheme()
    val cardColor = if (dark) Color(0xFF1F1F1F) else Color(0xFFFFFFFF)
    val titleColor = if (dark) Color(0xFFF2F2F2) else Color(0xFF1A1A1A)
    val bodyColor = if (dark) Color(0xFFBDBDBD) else Color(0xFF616161)
    val accentColor = if (dark) Color(0xFF90CAF9) else Color(0xFF1976D2)

    Dialog(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(24.dp))
                .background(cardColor)
                .padding(24.dp),
        ) {
            Text(
                text = stringResource(page.titleRes),
                color = titleColor,
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
            )
            Spacer(Modifier.height(10.dp))
            Text(
                text = stringResource(page.introRes),
                color = bodyColor,
                fontSize = 14.sp,
                lineHeight = 20.sp,
            )
            Spacer(Modifier.height(20.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .background(accentColor)
                        .clickable(onClick = onDismiss)
                        .padding(horizontal = 22.dp, vertical = 10.dp),
                ) {
                    Text(
                        text = stringResource(hanasakikoi.tklsu.moe.R.string.settings_page_intro_confirm),
                        color = Color.White,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
        }
    }
}
