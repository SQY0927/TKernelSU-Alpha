package hanasakikoi.tklsu.moe.ui.component.uninstalldialog

import androidx.compose.runtime.Composable
import hanasakikoi.tklsu.moe.ui.LocalUiMode
import hanasakikoi.tklsu.moe.ui.UiMode

@Composable
fun UninstallDialog(
    show: Boolean,
    onDismissRequest: () -> Unit
) {
    when (LocalUiMode.current) {
        UiMode.Miuix -> UninstallDialogMiuix(show, onDismissRequest)
        UiMode.Material -> UninstallDialogMaterial(show, onDismissRequest)
    }
}
