package hanasakikoi.tklsu.moe.ui.screen.settings

import android.widget.Toast
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Article
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.filled.Rule
import androidx.compose.material.icons.filled.Adb
import androidx.compose.material.icons.filled.AdminPanelSettings
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.DeveloperMode
import androidx.compose.material.icons.filled.DisplaySettings
import androidx.compose.material.icons.filled.FindInPage
import androidx.compose.material.icons.filled.FlashOn
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.LayersClear
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Icon
import androidx.compose.material3.LargeFlexibleTopAppBar
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.TopAppBarScrollBehavior
import androidx.compose.material3.rememberTopAppBarState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import hanasakikoi.tklsu.moe.R
import hanasakikoi.tklsu.moe.ui.component.KsuIsValid
import hanasakikoi.tklsu.moe.ui.component.material.ExpressiveScaffold
import hanasakikoi.tklsu.moe.ui.component.material.SegmentedColumn
import hanasakikoi.tklsu.moe.ui.component.material.SegmentedDropdownItem
import hanasakikoi.tklsu.moe.ui.component.material.SegmentedListItem
import hanasakikoi.tklsu.moe.ui.component.material.SegmentedSwitchItem
import hanasakikoi.tklsu.moe.ui.component.material.SendLogBottomSheet
import hanasakikoi.tklsu.moe.ui.component.material.SnackBarHost
import hanasakikoi.tklsu.moe.ui.component.material.expressiveTopAppBarColors

/**
 * @author weishu
 * @date 2023/1/1.
 */
@Composable
fun SettingPagerMaterial(
    uiState: SettingsUiState,
    actions: SettingsScreenActions,
    bottomInnerPadding: Dp,
    currentPage: SettingsPage?,
    onOpenPage: (SettingsPage) -> Unit,
    onBack: () -> Unit,
    showSendLog: Boolean,
    onDismissSendLog: () -> Unit,
) {
    val scrollBehavior = TopAppBarDefaults.exitUntilCollapsedScrollBehavior(rememberTopAppBarState())
    val snackBarHost = remember { SnackbarHostState() }

    ExpressiveScaffold(
        topBar = {
            TopBar(scrollBehavior = scrollBehavior, page = currentPage)
        },
        snackbarHost = { SnackBarHost(hostState = snackBarHost, modifier = Modifier.padding(bottom = bottomInnerPadding)) },
        contentWindowInsets = WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal)
    ) { paddingValues ->
        Column(
            modifier = Modifier
                .padding(paddingValues)
                .nestedScroll(scrollBehavior.nestedScrollConnection)
                .verticalScroll(rememberScrollState())
        ) {
            if (currentPage == null) {
                SettingsHubMaterial(onOpenPage = onOpenPage)
            } else {
                SettingsPageMaterial(
                    page = currentPage,
                    uiState = uiState,
                    actions = actions,
                    onBack = onBack,
                )
            }

            Spacer(modifier = Modifier.height(8.dp))

            if (showSendLog) {
                SendLogBottomSheet(
                    onDismiss = onDismissSendLog,
                    snackbarHostState = snackBarHost,
                )
            }
            Spacer(modifier = Modifier.height(bottomInnerPadding))
        }
    }
}

/** 设置首页：子分页入口。非内核页面始终显示，内核页面受 KsuIsValid 约束。 */
@Composable
private fun SettingsHubMaterial(
    onOpenPage: (SettingsPage) -> Unit,
) {
    SegmentedColumn(
        modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 13.dp),
        content = buildList {
            SettingsPage.entries
                .filter { !it.requiresKernel && it != SettingsPage.About }
                .forEach { page -> add { SettingsPageItem(page, onOpenPage) } }
        }
    )

    KsuIsValid {
        SegmentedColumn(
            modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 13.dp),
            content = buildList {
                SettingsPage.entries
                    .filter { it.requiresKernel }
                    .forEach { page -> add { SettingsPageItem(page, onOpenPage) } }
            }
        )
    }

    SegmentedColumn(
        modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 13.dp),
        content = listOf(
            {
                SettingsPageItem(SettingsPage.About, onOpenPage)
            }
        )
    )
}

@Composable
private fun SettingsPageItem(
    page: SettingsPage,
    onOpenPage: (SettingsPage) -> Unit,
) {
    SegmentedListItem(
        onClick = { onOpenPage(page) },
        headlineContent = { Text(stringResource(page.titleRes)) },
        leadingContent = {
            Icon(
                imageVector = page.icon.materialIcon(),
                contentDescription = stringResource(page.titleRes)
            )
        },
        trailingContent = {
            Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null)
        }
    )
}

@Composable
private fun SettingsPageMaterial(
    page: SettingsPage,
    uiState: SettingsUiState,
    actions: SettingsScreenActions,
    onBack: () -> Unit,
) {
    SegmentedColumn(
        modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 13.dp),
        content = listOf(
            {
                SegmentedListItem(
                    onClick = onBack,
                    headlineContent = { Text(stringResource(R.string.settings_page_back)) },
                    leadingContent = {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.settings_page_back))
                    },
                )
            }
        )
    )

    val entries = settingsEntriesFor(page)
    val content: @Composable () -> Unit = {
        SegmentedColumn(
            modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 13.dp),
            content = buildList {
                entries.forEach { entry ->
                    add { SettingsEntryItem(entry, uiState, actions) }
                }
            }
        )
    }

    if (page.requiresKernel) {
        KsuIsValid { content() }
    } else {
        content()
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
            SegmentedSwitchItem(
                icon = entry.icon.materialIcon(),
                title = stringResource(entry.titleRes),
                summary = summary,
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
            val supporting: @Composable (() -> Unit)? = if (summaryRes != null) {
                { Text(stringResource(summaryRes)) }
            } else {
                null
            }
            SegmentedListItem(
                onClick = { entry.onClick(actions) },
                headlineContent = { Text(stringResource(entry.titleRes)) },
                supportingContent = supporting,
                leadingContent = {
                    Icon(
                        imageVector = entry.icon.materialIcon(),
                        contentDescription = stringResource(entry.titleRes)
                    )
                },
                trailingContent = {
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null)
                }
            )
        }

        is SettingsDropdownEntry -> {
            SegmentedDropdownItem(
                icon = entry.icon.materialIcon(),
                title = stringResource(entry.titleRes),
                summary = stringResource(entry.summaryRes),
                items = entry.items,
                selectedIndex = entry.selectedIndexOf(uiState),
                onItemSelected = { index -> entry.onSelected(actions, index) }
            )
        }
    }
}

@Composable
private fun TopBar(
    scrollBehavior: TopAppBarScrollBehavior? = null,
    page: SettingsPage?,
) {
    LargeFlexibleTopAppBar(
        title = {
            Text(page?.let { stringResource(it.titleRes) } ?: stringResource(R.string.settings))
        },
        colors = expressiveTopAppBarColors(),
        windowInsets = WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal),
        scrollBehavior = scrollBehavior
    )
}

/** 图标键到 Material 图标的映射。 */
private fun SettingsIconKey.materialIcon(): ImageVector = when (this) {
    SettingsIconKey.DisplaySettings -> Icons.Filled.DisplaySettings
    SettingsIconKey.Palette -> Icons.Filled.Palette
    SettingsIconKey.AdminPanelSettings -> Icons.Filled.AdminPanelSettings
    SettingsIconKey.Adb -> Icons.Filled.Adb
    SettingsIconKey.VerifiedUser -> Icons.Filled.VerifiedUser
    SettingsIconKey.Search -> Icons.Filled.Search
    SettingsIconKey.FindInPage -> Icons.Filled.FindInPage
    SettingsIconKey.Visibility -> Icons.Filled.Visibility
    SettingsIconKey.Article -> Icons.AutoMirrored.Filled.Article
    SettingsIconKey.LayersClear -> Icons.Filled.LayersClear
    SettingsIconKey.Security -> Icons.Filled.Security
    SettingsIconKey.Lock -> Icons.Filled.Lock
    SettingsIconKey.VisibilityOff -> Icons.Filled.VisibilityOff
    SettingsIconKey.DeveloperMode -> Icons.Filled.DeveloperMode
    SettingsIconKey.RestartAlt -> Icons.Filled.RestartAlt
    SettingsIconKey.Rule -> Icons.AutoMirrored.Filled.Rule
    SettingsIconKey.FlashOn -> Icons.Filled.FlashOn
    SettingsIconKey.BugReport -> Icons.Filled.BugReport
    SettingsIconKey.Info -> Icons.Filled.Info
}

