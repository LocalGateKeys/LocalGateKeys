package app.localgatekeys.android.ui.settings

import androidx.activity.compose.BackHandler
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.outlined.AutoAwesome
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.FileDownload
import androidx.compose.material.icons.outlined.Flight
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Pin
import androidx.compose.material.icons.outlined.PanTool
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Sync
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.localgatekeys.android.R
import app.localgatekeys.android.settings.AutofillStatusModel
import app.localgatekeys.android.settings.WhatsNew
import app.localgatekeys.android.ui.theme.LgkTheme
import kotlinx.coroutines.launch

/**
 * The "What's new" page (ios WhatsNewSheet): after an update (RootScaffold) and from Settings › About › What's new.
 * [onClose] runs for Continue, Done and Back alike.
 */
@Composable
fun WhatsNewPage(onClose: () -> Unit) {
    val c = LgkTheme.colors
    BackHandler(onBack = onClose)
    Page(stringResource(R.string.whats_new_title, WhatsNew.VERSION), "whats-new", onBack = onClose, doneLabel = stringResource(R.string.common_done)) {
        Column(Modifier.fillMaxSize()) {
            Column(
                Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState()).padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(18.dp),
            ) {
                for (item in WhatsNew.items) {
                    val title = stringResource(item.title)
                    val detail = stringResource(item.detail)
                    // One element for TalkBack: the title, then the detail.
                    Row(Modifier.fillMaxWidth().semantics(mergeDescendants = true) {}, verticalAlignment = Alignment.Top) {
                        Icon(iconOf(item.icon), null, tint = c.accentText, modifier = Modifier.size(28.dp))
                        Spacer(Modifier.width(14.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(title, color = c.text, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                            Text(detail, color = c.secondaryText, style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                }
            }
            Button(
                onClick = onClose,
                colors = ButtonDefaults.buttonColors(containerColor = c.accent, contentColor = Color.White),
                modifier = Modifier.fillMaxWidth().padding(start = 20.dp, end = 20.dp, top = 10.dp, bottom = 12.dp).testTag("whats-new-continue"),
            ) {
                Text(stringResource(R.string.common_continue), modifier = Modifier.padding(vertical = 6.dp))
            }
        }
    }
}

private fun iconOf(icon: WhatsNew.Icon): ImageVector = when (icon) {
    WhatsNew.Icon.SHIELD -> Icons.Outlined.Shield
    WhatsNew.Icon.SELECT -> Icons.Outlined.CheckCircle
    WhatsNew.Icon.HISTORY -> Icons.Outlined.History
    WhatsNew.Icon.RULES -> Icons.Outlined.PanTool
    WhatsNew.Icon.TRAVEL -> Icons.Outlined.Flight
    WhatsNew.Icon.CLEANUP -> Icons.Outlined.AutoAwesome
    WhatsNew.Icon.CODES -> Icons.Outlined.Pin
    WhatsNew.Icon.IMPORT -> Icons.Outlined.FileDownload
    WhatsNew.Icon.SYNC -> Icons.Outlined.Sync
}

/**
 * Settings › Autofill › Set up Autofill (ios AutoFillSetupView, adapted to Android): the status with a check mark once
 * LocalGateKeys is the autofill service (re-checked when the app comes back, through Settings' resume refresh), the
 * steps while it is off, the button to the system setting, and the Chrome setting that lets Chrome use it.
 */
@Composable
fun AutofillSetupPage(model: AutofillStatusModel, onBack: () -> Unit) {
    val c = LgkTheme.colors
    val scope = rememberCoroutineScope()
    val enabled by model.enabled.collectAsStateWithLifecycle()
    val error by model.openError.collectAsStateWithLifecycle()
    LaunchedEffect(model) { model.refresh() }
    BackHandler(onBack = onBack)
    Page(stringResource(R.string.autofill_setup_title), "autofill-setup", onBack = onBack, doneLabel = stringResource(R.string.common_back)) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(20.dp)) {
            val checking = stringResource(R.string.autofill_setup_checking)
            Section(null, footer = if (enabled == true) stringResource(R.string.autofill_setup_done) else null, tag = "autofill-setup-status") {
                Row(Modifier.fillMaxWidth().padding(vertical = 10.dp).semantics(mergeDescendants = true) {}, verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        if (enabled == true) Icons.Filled.CheckCircle else Icons.Outlined.Key, null,
                        tint = if (enabled == true) c.success else c.accentText, modifier = Modifier.size(32.dp),
                    )
                    Spacer(Modifier.width(12.dp))
                    when (enabled) {
                        null -> CircularProgressIndicator(Modifier.size(24.dp).semantics { contentDescription = checking }, strokeWidth = 2.dp)
                        else -> Text(
                            stringResource(if (enabled == true) R.string.autofill_setup_on else R.string.vault_autofill_banner_title),
                            color = c.text, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            }
            if (enabled != true) {
                Section(null, tag = "autofill-setup-steps") {
                    Step(1, stringResource(R.string.autofill_setup_step_open))
                    Step(2, stringResource(R.string.autofill_setup_step_choose))
                    Step(3, stringResource(R.string.autofill_setup_step_return))
                }
            }
            Section(null, tag = "autofill-setup-actions") {
                RowButton(stringResource(R.string.settings_open_autofill), "autofill-setup-open", divider = false) { scope.launch { model.openSettings() } }
                error?.let { Text(it, color = c.danger, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(bottom = 8.dp)) }
            }
            Section(stringResource(R.string.autofill_setup_chrome_title), tag = "autofill-setup-chrome") {
                Step(1, stringResource(R.string.autofill_setup_chrome_step1))
                Step(2, stringResource(R.string.autofill_setup_chrome_step2))
            }
            Spacer(Modifier.height(8.dp))
        }
    }
}

/** One numbered step, read as one element. */
@Composable
private fun Step(n: Int, text: String) {
    val c = LgkTheme.colors
    Row(Modifier.fillMaxWidth().padding(vertical = 8.dp).semantics(mergeDescendants = true) {}) {
        Text("$n.", color = c.accentText, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.width(12.dp))
        Text(text, color = c.text, style = MaterialTheme.typography.bodyLarge)
    }
}

/** Import & Export › Export as CSV: the flow (made per export), the save picker's lock allowance, and the clock. */
class CsvExportSeams(
    val flow: () -> app.localgatekeys.android.backup.CsvExportFlow,
    val now: () -> Long,
    val onPickerOpen: () -> Unit,
    val onPickerClose: () -> Boolean,
) {
    override fun toString(): String = "CsvExportSeams"
}

/**
 * Settings › Sync & data › Import & Export (the iPhone's page): Import (Import from a file, Restore from a backup) and
 * Export (Export encrypted backup, Export as CSV). Each row opens its own page or dialog; this page stays under it.
 */
@Composable
fun ImportExportPage(
    onImport: (() -> Unit)?,
    onRestore: () -> Unit,
    onExport: () -> Unit,
    csv: CsvExportSeams?,
    importFooter: String,
    exportFooter: String,
    onBack: () -> Unit,
) {
    BackHandler(onBack = onBack)
    Page(stringResource(R.string.settings_import_export), "import-export", onBack = onBack, doneLabel = stringResource(R.string.common_back)) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(20.dp)) {
            Section(stringResource(R.string.settings_import_header), footer = importFooter, tag = "settings-import") {
                if (onImport != null) RowButton(stringResource(R.string.import_button), "settings-import-file", divider = false, onClick = onImport)
                RowButton(stringResource(R.string.settings_restore_backup), "settings-restore", divider = onImport != null, onClick = onRestore)
            }
            Section(stringResource(R.string.settings_export_header), footer = exportFooter, tag = "settings-backup") {
                RowButton(stringResource(R.string.settings_export_encrypted), "settings-export", divider = false, onClick = onExport)
                if (csv != null) CsvExportRow(csv)
            }
            Spacer(Modifier.height(8.dp))
        }
    }
}

/** "Export as CSV": the warning first (as the iPhone's alert), then the owner check, then the save picker. */
@Composable
private fun CsvExportRow(seams: CsvExportSeams) {
    val c = LgkTheme.colors
    val scope = rememberCoroutineScope()
    val flow = androidx.compose.runtime.remember { seams.flow() }
    val state by flow.state.collectAsStateWithLifecycle()
    val documents = rememberBackupDocuments(seams.onPickerOpen, seams.onPickerClose)
    var confirming by androidx.compose.runtime.saveable.rememberSaveable { androidx.compose.runtime.mutableStateOf(false) }
    // Leaving the page (or an activity recreated while the picker is open) drops the job: zero the bytes it held.
    androidx.compose.runtime.DisposableEffect(flow) { onDispose { flow.clear() } }
    RowButton(stringResource(R.string.settings_export_csv), "settings-export-csv", enabled = !state.working) { confirming = true }
    state.message?.let { Text(it, color = c.secondaryText, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(bottom = 8.dp).testTag("settings-export-csv-message")) }
    if (confirming) {
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { confirming = false },
            title = { Text(stringResource(R.string.csv_export_confirm)) },
            text = {
                Text(
                    stringResource(R.string.csv_export_warning) + "\n\n" +
                        stringResource(R.string.csv_export_spreadsheet_warning) + "\n\n" +
                        stringResource(R.string.csv_export_passkeys),
                )
            },
            confirmButton = {
                androidx.compose.material3.TextButton(
                    onClick = {
                        confirming = false
                        scope.launch {
                            val bytes = flow.make() ?: return@launch
                            documents.save(
                                app.localgatekeys.android.backup.CsvExport.fileName(seams.now()), bytes,
                                done = { ok -> flow.written(ok) }, cancelled = { flow.cancelled() },
                            )
                        }
                    },
                    modifier = Modifier.testTag("settings-export-csv-confirm"),
                ) { Text(stringResource(R.string.settings_export_header), color = c.danger) }
            },
            dismissButton = {
                androidx.compose.material3.TextButton({ confirming = false }) { Text(stringResource(R.string.common_cancel), color = c.accentText) }
            },
        )
    }
}

/** Lock & security › "Lock 2FA codes with a separate password" opens this page, titled "2FA lock" (as the iPhone's). */
@Composable
fun TotpLockPage(settings: app.localgatekeys.android.settings.AppSettings, onBack: () -> Unit) {
    BackHandler(onBack = onBack)
    Page(stringResource(R.string.totp_lock_section), "totp-lock-page", onBack = onBack, doneLabel = stringResource(R.string.common_back)) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
            // The page title already says "2FA lock".
            TotpLockSection(settings, titled = false)
            Spacer(Modifier.height(8.dp))
        }
    }
}
