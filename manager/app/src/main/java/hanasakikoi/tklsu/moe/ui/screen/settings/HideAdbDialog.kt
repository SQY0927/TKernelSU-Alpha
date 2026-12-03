package hanasakikoi.tklsu.moe.ui.screen.settings

import android.content.pm.ApplicationInfo
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import hanasakikoi.tklsu.moe.R
import hanasakikoi.tklsu.moe.ui.component.AppIconImage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val KSUD = "/data/adb/ksu/bin/ksud"

private data class HideAdbApp(
    val uid: Int,
    val label: String,
    val packageName: String,
    val applicationInfo: ApplicationInfo,
)

private fun runRoot(command: String): String = try {
    val process = Runtime.getRuntime().exec(arrayOf("su", "-c", command))
    val output = process.inputStream.bufferedReader().use { it.readText() }
    process.waitFor()
    output
} catch (_: Exception) {
    ""
}

@Composable
fun HideAdbDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var apps by remember { mutableStateOf<List<HideAdbApp>>(emptyList()) }
    var selected by remember { mutableStateOf<Set<Int>>(emptySet()) }
    var query by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(true) }
    var saving by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val appList = pm.getInstalledPackages(0)
                .asSequence()
                .mapNotNull { pkg ->
                    val ai = pkg.applicationInfo ?: return@mapNotNull null
                    if (pkg.packageName == context.packageName) return@mapNotNull null
                    if ((ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0) return@mapNotNull null
                    if ((ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0) return@mapNotNull null
                    if ((ai.flags and ApplicationInfo.FLAG_HAS_CODE) == 0) return@mapNotNull null
                    HideAdbApp(
                        uid = ai.uid,
                        label = pm.getApplicationLabel(ai).toString(),
                        packageName = pkg.packageName,
                        applicationInfo = ai,
                    )
                }
                .distinctBy { it.uid }
                .sortedBy { it.label.lowercase() }
                .toList()

            val current = runRoot("$KSUD hide-adb list")
                .lineSequence()
                .mapNotNull { it.trim().toIntOrNull() }
                .toSet()

            withContext(Dispatchers.Main) {
                apps = appList
                selected = current.intersect(appList.map { it.uid }.toSet())
                loading = false
            }
        }
    }

    val filtered = remember(apps, query) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) {
            apps
        } else {
            apps.filter {
                it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q)
            }
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(modifier = Modifier.fillMaxSize()) {
            Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = stringResource(R.string.settings_hide_adb),
                        style = MaterialTheme.typography.titleLarge,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = onDismiss) {
                        Text(stringResource(R.string.settings_hide_adb_cancel))
                    }
                }

                Text(
                    text = stringResource(R.string.settings_hide_adb_summary),
                    style = MaterialTheme.typography.bodySmall,
                )

                Spacer(modifier = Modifier.height(8.dp))

                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    singleLine = true,
                    placeholder = { Text(stringResource(R.string.settings_hide_adb_search)) },
                    modifier = Modifier.fillMaxWidth(),
                )

                Spacer(modifier = Modifier.height(8.dp))

                if (loading) {
                    CircularProgressIndicator(
                        modifier = Modifier.align(Alignment.CenterHorizontally).padding(24.dp),
                    )
                } else if (filtered.isEmpty()) {
                    Text(
                        text = stringResource(R.string.settings_hide_adb_empty),
                        modifier = Modifier.padding(24.dp),
                    )
                } else {
                    LazyColumn(modifier = Modifier.weight(1f)) {
                        items(filtered, key = { it.uid }) { app ->
                            val checked = app.uid in selected
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        selected = if (checked) {
                                            selected - app.uid
                                        } else {
                                            selected + app.uid
                                        }
                                    }
                                    .padding(vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Checkbox(
                                    checked = checked,
                                    onCheckedChange = {
                                        selected = if (checked) {
                                            selected - app.uid
                                        } else {
                                            selected + app.uid
                                        }
                                    },
                                )
                                AppIconImage(
                                    modifier = Modifier.size(40.dp),
                                    applicationInfo = app.applicationInfo,
                                    label = app.label,
                                )
                                Spacer(modifier = Modifier.width(12.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = app.label,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        text = app.packageName,
                                        style = MaterialTheme.typography.bodySmall,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                ) {
                    TextButton(onClick = onDismiss) {
                        Text(stringResource(R.string.settings_hide_adb_cancel))
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Button(
                        enabled = !saving,
                        onClick = {
                            saving = true
                            scope.launch {
                                val uids = selected.sorted()
                                val command = if (uids.isEmpty()) {
                                    "$KSUD hide-adb clear"
                                } else {
                                    "$KSUD hide-adb set ${uids.joinToString(" ")}"
                                }
                                withContext(Dispatchers.IO) { runRoot(command) }
                                saving = false
                                onDismiss()
                            }
                        },
                    ) {
                        Text(stringResource(R.string.settings_hide_adb_save))
                    }
                }
            }
        }
    }
}
