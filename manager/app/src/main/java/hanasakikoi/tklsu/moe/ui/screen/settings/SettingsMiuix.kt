package hanasakikoi.tklsu.moe.ui.screen.settings

import android.widget.Toast
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.add
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.Article
import androidx.compose.material.icons.automirrored.rounded.Rule
import androidx.compose.material.icons.rounded.Adb
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.DeveloperMode
import androidx.compose.material.icons.rounded.DisplaySettings
import androidx.compose.material.icons.rounded.FindInPage
import androidx.compose.material.icons.rounded.FlashOn
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.LayersClear
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import hanasakikoi.tklsu.moe.R
import hanasakikoi.tklsu.moe.ui.component.KsuIsValid
import hanasakikoi.tklsu.moe.ui.component.dialog.rememberLoadingDialog
import hanasakikoi.tklsu.moe.ui.component.miuix.SendLogDialog
import hanasakikoi.tklsu.moe.ui.theme.LocalEnableBlur
import hanasakikoi.tklsu.moe.ui.util.BlurredBar
import hanasakikoi.tklsu.moe.ui.util.rememberBlurBackdrop
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.blur.layerBackdrop
import top.yukonga.miuix.kmp.preference.ArrowPreference
import top.yukonga.miuix.kmp.preference.OverlayDropdownPreference
import top.yukonga.miuix.kmp.preference.SwitchPreference
import top.yukonga.miuix.kmp.theme.MiuixTheme.colorScheme
import top.yukonga.miuix.kmp.utils.overScrollVertical
import top.yukonga.miuix.kmp.utils.scrollEndHaptic

/**
 * @author weishu
 * @date 2023/1/1.
 */
@Composable
fun SettingPagerMiuix(
    uiState: SettingsUiState,
    actions: SettingsScreenActions,
    bottomInnerPadding: Dp,
    currentPage: SettingsPage?,
    onOpenPage: (SettingsPage) -> Unit,
    onBack: () -> Unit,
    showSendLog: Boolean,
    onDismissSendLog: () -> Unit,
) {
    val scrollBehavior = MiuixScrollBehavior()
    val enableBlur = LocalEnableBlur.current
    val backdrop = rememberBlurBackdrop(enableBlur)
    val blurActive = backdrop != null
    val barColor = if (blurActive) Color.Transparent else colorScheme.surface
    val loadingDialog = rememberLoadingDialog()

    Scaffold(
        topBar = {
            BlurredBar(backdrop) {
                TopAppBar(
                    color = barColor,
                    title = currentPage?.let { stringResource(it.titleRes) } ?: stringResource(R.string.settings),
                    scrollBehavior = scrollBehavior
                )
            }
        },
        popupHost = { },
        contentWindowInsets = WindowInsets.systemBars.add(WindowInsets.displayCutout).only(WindowInsetsSides.Horizontal),
    ) { innerPadding ->
        Box(modifier = if (backdrop != null) Modifier.layerBackdrop(backdrop) else Modifier) {
            LazyColumn(
                modifier = Modifier
                    .fillMaxHeight()
                    .scrollEndHaptic()
                    .overScrollVertical()
                    .nestedScroll(scrollBehavior.nestedScrollConnection)
                    .padding(horizontal = 12.dp),
                contentPadding = innerPadding,
                overscrollEffect = null,
            ) {
                if (currentPage == null) {
                    item {
                        Card(
                            modifier = Modifier
                                .padding(top = 12.dp)
                                .fillMaxWidth(),
                        ) {
                            SettingsPage.entries
                                .filter { !it.requiresKernel && it != SettingsPage.About }
                                .forEach { page -> SettingsPageItem(page, onOpenPage) }
                        }
                    }
                    item {
                        KsuIsValid {
                            Card(
                                modifier = Modifier
                                    .padding(top = 12.dp)
                                    .fillMaxWidth(),
                            ) {
                                SettingsPage.entries
                                    .filter { it.requiresKernel }
                                    .forEach { page -> SettingsPageItem(page, onOpenPage) }
                            }
                        }
                    }
                    item {
                        Card(
                            modifier = Modifier
                                .padding(top = 12.dp)
                                .fillMaxWidth(),
                        ) {
                            SettingsPageItem(SettingsPage.About, onOpenPage)
                        }
                    }
                } else {
                    item {
                        val page = currentPage
                        if (page.requiresKernel) {
                            KsuIsValid {
                                SettingsPageCard(page, uiState, actions, onBack)
                            }
                        } else {
                            SettingsPageCard(page, uiState, actions, onBack)
                        }
                    }
                }
                item {
                    Spacer(Modifier.height(bottomInnerPadding))
                }
            }

            SendLogDialog(
                show = showSendLog,
                onDismissRequest = onDismissSendLog,
                loadingDialog = loadingDialog
            )
        }
    }
}

@Composable
private fun SettingsPageItem(
    page: SettingsPage,
    onOpenPage: (SettingsPage) -> Unit,
) {
    ArrowPreference(
        title = stringResource(page.titleRes),
        startAction = {
            Icon(
                page.icon.miuixIcon(),
                modifier = Modifier.padding(end = 6.dp),
                contentDescription = stringResource(page.titleRes),
                tint = colorScheme.onBackground
            )
        },
        onClick = { onOpenPage(page) },
    )
}

@Composable
private fun SettingsPageCard(
    page: SettingsPage,
    uiState: SettingsUiState,
    actions: SettingsScreenActions,
    onBack: () -> Unit,
) {
    Card(
        modifier = Modifier
            .padding(top = 12.dp)
            .fillMaxWidth(),
    ) {
        ArrowPreference(
            title = stringResource(R.string.settings_page_back),
            startAction = {
                Icon(
                    Icons.AutoMirrored.Rounded.ArrowBack,
                    modifier = Modifier.padding(end = 6.dp),
                    contentDescription = stringResource(R.string.settings_page_back),
                    tint = colorScheme.onBackground
                )
            },
            onClick = onBack,
        )
        settingsEntriesFor(page).forEach { entry ->
            SettingsEntryItem(entry, uiState, actions)
        }
    }
}

@Composable
private fun SettingsEntryItem(
    entry: SettingsEntry,
    uiState: SettingsUiState,
    actions: SettingsScreenActions,
) {
    val context = LocalContext.current

    when (entry) {
        is SettingsSwitchEntry -> {
            val summary = entry.summaryText(uiState)
            SwitchPreference(
                title = stringResource(entry.titleRes),
                summary = summary,
                startAction = {
                    Icon(
                        entry.icon.miuixIcon(),
                        modifier = Modifier.padding(end = 6.dp),
                        contentDescription = stringResource(entry.titleRes),
                        tint = colorScheme.onBackground
                    )
                },
                checked = entry.checkedOf(uiState),
                enabled = entry.enabledOf(uiState),
                onCheckedChange = {
                    entry.handleToggle(actions, uiState) {
                        Toast.makeText(context, summary, Toast.LENGTH_SHORT).show()
                    }
                }
            )
        }

        is SettingsActionEntry -> {
            val summaryRes = entry.summaryRes
            ArrowPreference(
                title = stringResource(entry.titleRes),
                summary = if (summaryRes != null) stringResource(summaryRes) else null,
                startAction = {
                    Icon(
                        entry.icon.miuixIcon(),
                        modifier = Modifier.padding(end = 6.dp),
                        contentDescription = stringResource(entry.titleRes),
                        tint = colorScheme.onBackground
                    )
                },
                onClick = { entry.onClick(actions) },
            )
        }

        is SettingsDropdownEntry -> {
            OverlayDropdownPreference(
                title = stringResource(entry.titleRes),
                summary = stringResource(entry.summaryRes),
                items = entry.items,
                startAction = {
                    Icon(
                        entry.icon.miuixIcon(),
                        modifier = Modifier.padding(end = 6.dp),
                        contentDescription = stringResource(entry.titleRes),
                        tint = colorScheme.onBackground
                    )
                },
                selectedIndex = entry.selectedIndexOf(uiState),
                onSelectedIndexChange = { index -> entry.onSelected(actions, index) }
            )
        }
    }
}

/** 图标键到 Miuix（圆角）图标的映射。 */
private fun SettingsIconKey.miuixIcon(): ImageVector = when (this) {
    SettingsIconKey.DisplaySettings -> Icons.Rounded.DisplaySettings
    SettingsIconKey.Palette -> Icons.Rounded.Palette
    SettingsIconKey.AdminPanelSettings -> Icons.Rounded.AdminPanelSettings
    SettingsIconKey.Adb -> Icons.Rounded.Adb
    SettingsIconKey.VerifiedUser -> Icons.Rounded.VerifiedUser
    SettingsIconKey.Search -> Icons.Rounded.Search
    SettingsIconKey.FindInPage -> Icons.Rounded.FindInPage
    SettingsIconKey.Visibility -> Icons.Rounded.Visibility
    SettingsIconKey.Article -> Icons.AutoMirrored.Rounded.Article
    SettingsIconKey.LayersClear -> Icons.Rounded.LayersClear
    SettingsIconKey.Security -> Icons.Rounded.Security
    SettingsIconKey.Lock -> Icons.Rounded.Lock
    SettingsIconKey.VisibilityOff -> Icons.Rounded.VisibilityOff
    SettingsIconKey.DeveloperMode -> Icons.Rounded.DeveloperMode
    SettingsIconKey.RestartAlt -> Icons.Rounded.RestartAlt
    SettingsIconKey.Rule -> Icons.AutoMirrored.Rounded.Rule
    SettingsIconKey.FlashOn -> Icons.Rounded.FlashOn
    SettingsIconKey.BugReport -> Icons.Rounded.BugReport
    SettingsIconKey.Info -> Icons.Rounded.Info
}
