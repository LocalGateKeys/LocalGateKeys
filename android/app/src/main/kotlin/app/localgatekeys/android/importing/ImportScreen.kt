package app.localgatekeys.android.importing
import androidx.compose.ui.res.stringResource

import app.localgatekeys.android.R
import app.localgatekeys.android.i18n.Txt
import app.localgatekeys.android.i18n.rememberTxt
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Icon
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import app.localgatekeys.android.ui.vault.KindStyle
import app.localgatekeys.android.vault.SiteLogoImages
import app.localgatekeys.android.vault.SiteLogos
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.localgatekeys.android.ui.settings.RowButton
import app.localgatekeys.android.ui.theme.AuroraBackground
import app.localgatekeys.android.ui.theme.GlassBackdropHost
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.ui.theme.lgkGroupSurface
import app.localgatekeys.android.unlock.LocalActivityMonitor
import app.localgatekeys.core.importing.GenericCsvMapping
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The system "open" picker for an export file (`ACTION_OPEN_DOCUMENT`): its bytes ([ImportRead]: 8 MiB + 1 for text
 * exports, 64 MB + 1 for zip archives) and display name.
 */
fun interface ImportDocuments {
    fun open(done: (ByteArray?, String) -> Unit)
}

/**
 * The real [ImportDocuments]. [onOpen] runs just before the picker opens and [onClose] when it returns, answering
 * whether the vault is still unlocked (the lock's system-screen allowance); a pick that returns after a lock is dropped
 * unread. Only the chosen document is read, never written.
 */
@Composable
fun rememberImportDocuments(onOpen: () -> Unit, onClose: () -> Boolean): ImportDocuments {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val open by rememberUpdatedState(onOpen)
    val close by rememberUpdatedState(onClose)
    val pending = remember { arrayOfNulls<(ByteArray?, String) -> Unit>(1) }
    val opener = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val done = pending[0]
        pending[0] = null
        val stillUnlocked = close()
        if (done == null || !stillUnlocked || uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val (bytes, name) = withContext(Dispatchers.IO) { read(context, uri) }
            done(bytes, name)
        }
    }
    return remember(opener) {
        ImportDocuments { done ->
            if (pending[0] != null) return@ImportDocuments
            pending[0] = done
            open()
            try {
                opener.launch(arrayOf("*/*"))
            } catch (e: Exception) {
                pending[0] = null
                close()
            }
        }
    }
}

private fun read(context: Context, uri: Uri): Pair<ByteArray?, String> {
    val name = try {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    } catch (e: Exception) {
        null
    } ?: ""
    val bytes = try {
        context.contentResolver.openInputStream(uri)?.use { input -> ImportRead.read(input) }
    } catch (e: Exception) {
        null
    }
    return bytes to name
}

/** Import from a file: choose, password or columns where needed, review, Import; the result shows what was done. */
@Composable
fun ImportScreen(flow: ImportFlow, documents: ImportDocuments, onClose: () -> Unit, onUpgrade: (() -> Unit)? = null) {
    val txt = rememberTxt()
    val c = LgkTheme.colors
    val state by flow.state.collectAsStateWithLifecycle()
    val password by flow.password.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    val close: () -> Unit = { flow.reset(); onClose() }
    // The journal may have expired (or been used) since this page was last open.
    androidx.compose.runtime.LaunchedEffect(flow) { flow.refreshUndo() }
    val choose: () -> Unit = { documents.open { bytes, name -> scope.launch { flow.chose(bytes, name) } } }
    val openIt: () -> Unit = { scope.launch { flow.open() } }
    val action: Pair<String, () -> Unit>? = when (state.step) {
        ImportFlow.Step.PASSWORD -> txt.s(ImportText.CONTINUE) to openIt
        ImportFlow.Step.MAPPING -> txt.s(ImportText.CONTINUE) to { scope.launch { flow.applyMapping() } }
        ImportFlow.Step.REVIEW -> txt.s(ImportText.IMPORT) to { scope.launch { flow.commit() } }
        else -> null
    }
    val enabled = !state.working && (state.step != ImportFlow.Step.REVIEW || state.canImport)
    val review = state.step == ImportFlow.Step.REVIEW
    // The conflicts' pages over the review: -1 the "Needs your choice" list, 0.. the chooser of that group.
    var conflictPage by remember { mutableStateOf<Int?>(null) }
    val page = conflictPage?.takeIf { review && state.conflicts.isNotEmpty() && it < state.conflicts.size }
    if (page != null) {
        if (page < 0) ConflictList(state, flow, onBack = { conflictPage = null }, onOpen = { conflictPage = it })
        else ConflictChooser(state, flow, page, onBack = { conflictPage = -1 }, onNext = { conflictPage = if (page + 1 < state.conflicts.size) page + 1 else -1 })
        return
    }
    // The review rows are a lazy list (a 20,000-row import must not compose every row at once); what follows them on the
    // page (the review's notes, the progress line and the error) goes below them.
    val footer: @Composable () -> Unit = {
        if (review) ReviewIssues(state)
        if (state.working) Working(if (review) txt.s(ImportText.SAVING) else txt.s(ImportText.OPENING))
        state.error?.let { Text(it, color = c.danger, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("import-error")) }
    }
    Page(txt.s(ImportText.TITLE), "import", close, action, enabled, rows = { if (review) reviewRows(state, flow) }, footer = footer) {
        state.format?.let { if (state.step != ImportFlow.Step.CHOOSE) Footnote(ImportText.detected(state.formatLabel ?: it.label, txt)) }
        when (state.step) {
            ImportFlow.Step.CHOOSE -> {
                Footnote(txt.s(ImportText.CHOOSE_HINT))
                Group { RowButton(txt.s(ImportText.CHOOSE), "import-choose", divider = false, onClick = choose) }
                Footnote(txt.s(ImportText.FOOTER))
                // The last import stays undoable from here for 7 days after leaving its Done page (contract section 6.1).
                if (state.canUndo) {
                    Group { RowButton(stringResource(R.string.import_undo), "import-undo-last", divider = false, onClick = { scope.launch { flow.undo() } }) }
                }
                state.undone?.let { Text(it, color = c.success, modifier = Modifier.testTag("import-undone")) }
            }
            ImportFlow.Step.PASSWORD -> {
                state.format?.let { Footnote(ImportText.passwordPrompt(it, txt)) }
                Group { PasswordField(password, stringResource(ImportText.passwordLabel(state.format)), "import-password", flow::updatePassword, onDone = openIt) }
                // A KeePass database may also (or only) need its key file, as on the PC.
                if (state.format?.acceptsKeyFile == true) {
                    val keyName = state.keyFileName
                    if (keyName == null) {
                        Group {
                            RowButton(txt.s(ImportText.CHOOSE_KEY_FILE), "import-keyfile", divider = false, onClick = {
                                documents.open { bytes, name -> flow.choseKeyFile(bytes, name) }
                            })
                        }
                    } else {
                        Footnote(ImportText.keyFileChosen(keyName, txt))
                        Group { RowButton(txt.s(ImportText.REMOVE_KEY_FILE), "import-keyfile-remove", divider = false, onClick = flow::removeKeyFile) }
                    }
                }
            }
            ImportFlow.Step.MAPPING -> {
                Footnote(txt.s(ImportText.MAPPING_HINT))
                Group { Mapping(state.header, state.mapping, flow::choose) }
            }
            ImportFlow.Step.REVIEW -> Review(state, flow, onConflicts = { conflictPage = -1 })
            ImportFlow.Step.DONE -> {
                val report = state.report
                if (report != null) {
                    Text(report.summary(txt), color = c.success, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.testTag("import-done"))
                    Report(report, state.issues)
                    // Contract 2026-12-01 L9: what arrived waiting for Pro, with the upgrade action next to it.
                    report.waitingLine(txt)?.let { line ->
                        Group(Modifier.testTag("import-report-waiting")) {
                            Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Filled.Lock, null, tint = c.secondaryText, modifier = Modifier.padding(end = 8.dp))
                                Text(line, color = c.text, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                                if (onUpgrade != null) {
                                    TextButton(onUpgrade, Modifier.testTag("import-report-upgrade")) { Text(stringResource(R.string.settings_upgrade), color = c.accentText) }
                                }
                            }
                        }
                    }
                } else {
                    state.outcome?.let {
                        Text(it.notice(txt), color = c.success, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.testTag("import-done"))
                    }
                }
                Footnote(stringResource(R.string.import_report_check_hint))
                // Audit M8: only while rows were held back (no waiting list) is the file needed for a second import;
                // items waiting for Pro are in the vault already, so the file can go (contract 2026-12-01 L9).
                val held = (state.outcome?.limited ?: 0) > 0
                Footnote(stringResource(if (held) R.string.import_keep_export_note else R.string.import_delete_export_note))
                if (state.canUndo) {
                    val scope = androidx.compose.runtime.rememberCoroutineScope()
                    TextButton({ scope.launch { flow.undo() } }, Modifier.testTag("import-undo")) { Text(stringResource(R.string.import_undo), color = c.accentText) }
                }
                state.undone?.let { Text(it, color = c.success, modifier = Modifier.testTag("import-undone")) }
            }
        }
    }
}

/**
 * The review's header: the conflicts card ("2 logins have different passwords", opens [onConflicts]), the summary and
 * the buttons for every existing item (the rows follow in [reviewRows]).
 */
@Composable
private fun Review(state: ImportFlow.State, flow: ImportFlow, onConflicts: () -> Unit) {
    val c = LgkTheme.colors
    if (state.conflicts.isNotEmpty()) {
        val n = state.conflicts.size
        Row(
            Modifier.fillMaxWidth().lgkGroupSurface().clickable(role = Role.Button, onClick = onConflicts)
                .padding(horizontal = 16.dp, vertical = 12.dp).testTag("import-conflicts-card"),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(pluralStringResource(R.plurals.import_conflicts_card_title, n, n), color = c.text, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
                Text(stringResource(R.string.import_conflicts_card_subtitle), color = c.secondaryText, style = MaterialTheme.typography.bodySmall)
            }
            Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null, tint = c.secondaryText)
        }
    }
    Text(state.summary, color = c.text, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("import-summary"))
    if (state.rows.any { it.conflict == null && (it.base == ImportRowStatus.CONFLICT || it.base == ImportRowStatus.DUPLICATE && it.targetId != null) }) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton({ flow.setAllExisting(ImportDecision.SKIP) }, Modifier.testTag("import-skip-existing")) { Text(stringResource(R.string.import_skip_duplicates), color = c.accentText) }
            TextButton({ flow.setAllExisting(ImportDecision.REPLACE) }, Modifier.testTag("import-replace-existing")) { Text(stringResource(R.string.import_replace_all), color = c.accentText) }
        }
    }
}

/**
 * The review rows, one lazy item each (same row, same order, keyed by the row id), drawn as one group: the first item
 * carries the group's top corners, the last its bottom corners.
 */
private fun LazyListScope.reviewRows(state: ImportFlow.State, flow: ImportFlow) {
    // Logins with different passwords are decided per group on the conflict pages, not here.
    val shown = if (state.conflicts.isEmpty()) state.rows else state.rows.filter { it.conflict == null }
    val last = shown.lastIndex
    itemsIndexed(shown, key = { _, row -> row.id }) { i, row ->
        val c = LgkTheme.colors
        val top = if (i == 0) 22.dp else 0.dp
        val bottom = if (i == last) 22.dp else 0.dp
        Column(
            Modifier.padding(top = if (i == 0) 12.dp else 0.dp).fillMaxWidth()
                .background(c.groupSurface, RoundedCornerShape(topStart = top, topEnd = top, bottomStart = bottom, bottomEnd = bottom))
                .padding(start = 16.dp, end = 16.dp, top = if (i == 0) 6.dp else 0.dp, bottom = if (i == last) 6.dp else 0.dp)
                .testTag("import-rows"),
        ) {
            if (i > 0) HorizontalDivider(thickness = 0.5.dp, color = c.separator)
            ReviewRow(row) { flow.set(it, row.id) }
        }
    }
}

/** The review's notes about the file (below the rows). */
@Composable
private fun ReviewIssues(state: ImportFlow.State) {
    val c = LgkTheme.colors
    if (state.issues.isNotEmpty()) {
        Group(Modifier.testTag("import-issues")) {
            state.issues.forEach { Text(it, color = c.secondaryText, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(vertical = 4.dp)) }
        }
    }
}

/** The switch report (contract section 6.1, Windows `SwitchReport.svelte`): kinds, updated, passkeys, fields, duplicates, not imported. */
@Composable
private fun Report(report: SwitchReport, notes: List<String>) {
    val c = LgkTheme.colors
    val txt = rememberTxt()
    @Composable
    fun Line(label: String, value: String?, tag: String) {
        Row(Modifier.fillMaxWidth().padding(vertical = 6.dp).testTag(tag), verticalAlignment = Alignment.CenterVertically) {
            Text(label, color = c.text, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
            if (value != null) Text(value, color = c.text, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
        }
    }
    Text(
        stringResource(R.string.import_report_title), color = c.secondaryText, style = MaterialTheme.typography.labelLarge,
        modifier = Modifier.padding(start = 4.dp).semantics { heading() },
    )
    Group(Modifier.testTag("import-report-kinds")) {
        if (report.kinds.isEmpty()) Line(stringResource(R.string.import_report_nothing_added), null, "import-report-nothing")
        report.kinds.forEach { Line(SwitchReport.countLine(it, txt), null, "import-report-kind-${it.kind}") }
        if (report.updated > 0) Line(stringResource(R.string.import_report_updated), report.updated.toString(), "import-report-updated")
        report.conflictLine(txt)?.let { Line(it, null, "import-report-conflicts") }
    }
    Group(Modifier.testTag("import-report-details")) {
        if (report.passkeys.total > 0) {
            Line(stringResource(R.string.import_report_passkeys), stringResource(R.string.import_report_passkeys_counts, report.passkeys.imported, report.passkeys.skipped), "import-report-passkeys")
        }
        Line(stringResource(R.string.import_report_fields), report.fieldsKept.toString(), "import-report-fields")
        Line(stringResource(R.string.import_report_duplicates), report.duplicates.toString(), "import-report-duplicates")
    }
    if (report.skipped > 0) {
        Text(
            androidx.compose.ui.res.pluralStringResource(R.plurals.import_report_skipped, report.skipped, report.skipped), color = c.secondaryText,
            style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(start = 4.dp).semantics { heading() }.testTag("import-report-skipped"),
        )
        Group(Modifier.testTag("import-report-not-carried")) {
            report.notCarried.forEachIndexed { i, row ->
                if (i > 0) HorizontalDivider(thickness = 0.5.dp, color = c.separator)
                Row(Modifier.fillMaxWidth().padding(vertical = 6.dp).testTag("import-report-row-${row.row}"), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        row.name.ifEmpty { stringResource(R.string.import_row_n, row.row) }, color = c.text, style = MaterialTheme.typography.bodyMedium,
                        maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f),
                    )
                    Text(SwitchReport.reasonText(row.reason, txt), color = c.secondaryText, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(start = 8.dp))
                }
            }
            if (report.unreadableRows > 0) {
                if (report.notCarried.isNotEmpty()) HorizontalDivider(thickness = 0.5.dp, color = c.separator)
                Line(SwitchReport.reasonText(SwitchReport.SkipReason.UNREADABLE, txt), report.unreadableRows.toString(), "import-report-unreadable")
            }
        }
    }
    if (notes.isNotEmpty()) {
        Group(Modifier.testTag("import-report-notes")) {
            notes.forEach { Text(it, color = c.secondaryText, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(vertical = 4.dp)) }
        }
    }
}

private fun kindLabel(k: ImportDraft.Kind, t: Txt) = t.s(
    when (k) {
        ImportDraft.Kind.LOGIN -> R.string.import_kind_login
        ImportDraft.Kind.NOTE -> R.string.import_kind_note
        ImportDraft.Kind.CARD -> R.string.import_kind_card
        ImportDraft.Kind.IDENTITY -> R.string.import_kind_identity
        ImportDraft.Kind.PASSKEY -> R.string.new_item_passkey
    },
)

private fun statusLabel(r: ImportRow, t: Txt) = t.s(
    when (r.base) {
        ImportRowStatus.NEW -> R.string.import_status_new
        ImportRowStatus.DUPLICATE -> if (r.targetId == null) R.string.import_status_repeated else R.string.import_status_saved
        ImportRowStatus.CONFLICT -> R.string.import_status_conflict
        ImportRowStatus.SKIPPED_SOURCE -> R.string.import_status_cannot
    },
)

/** Title, what it is and where it goes; the decision button opens the row's choices. Never shows a password. */
@Composable
private fun ReviewRow(row: ImportRow, onDecide: (ImportDecision) -> Unit) {
    val txt = rememberTxt()
    val c = LgkTheme.colors
    var menu by remember { mutableStateOf(false) }
    Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(row.title, color = c.text, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
            val detail = listOf(kindLabel(row.kind, txt), row.origin.removePrefix("https://"), row.draft.username).filter { it.isNotEmpty() }.joinToString(" · ")
            Text(detail, color = c.secondaryText, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(row.reason ?: statusLabel(row, txt), color = c.secondaryText, style = MaterialTheme.typography.bodySmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
        Box {
            val choices = row.choices
            Row(
                Modifier.clickable(enabled = choices.size > 1, role = Role.Button) { menu = true }
                    .padding(horizontal = 8.dp, vertical = 10.dp).testTag("import-row-${row.id}"),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                // A row past the free places is imported and waits for Pro: the lock icon goes with "Waits for Pro".
                if (row.waiting) Icon(Icons.Filled.Lock, null, tint = c.secondaryText, modifier = Modifier.padding(end = 4.dp).size(16.dp))
                Text(
                    row.stateLabel(txt),
                    color = when {
                        row.limited -> c.danger
                        row.waiting -> c.secondaryText
                        else -> c.accentText
                    },
                    style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold,
                )
            }
            DropdownMenu(menu, onDismissRequest = { menu = false }) {
                for (d in choices) DropdownMenuItem(text = { Text(txt.s(d.label)) }, onClick = { menu = false; onDecide(d) })
            }
        }
    }
}

/** The site as shown: the origin without `https://`. */
private fun siteOf(origin: String) = origin.removePrefix("https://")

/** "Your vault and Bitwarden": where an option's password was found. */
private fun sourcesText(o: ConflictOption, sourceName: String, t: Txt): String {
    val names = ArrayList<String>()
    if (o.vault) names.add(t.s(R.string.import_conflict_your_vault))
    if (o.rowIds.isNotEmpty()) names.add(sourceName)
    return when (names.size) {
        0 -> ""
        1 -> names[0]
        else -> t.s(R.string.import_conflict_and, names.dropLast(1).joinToString(", "), names.last())
    }
}

/** "Bitwarden · changed 3 Mar 2026" or "Bitwarden · no date in export". */
private fun optionLine(o: ConflictOption, sourceName: String, t: Txt): String {
    val sources = sourcesText(o, sourceName, t)
    val date = o.date ?: return t.s(R.string.import_conflict_no_date, sources)
    return t.s(R.string.import_conflict_changed, sources, java.text.DateFormat.getDateInstance(java.text.DateFormat.MEDIUM).format(java.util.Date(date * 1000L)))
}

/** The site's bundled brand logo (as [app.localgatekeys.android.ui.vault.ItemAvatar] draws it), else the login symbol. */
@Composable
private fun SiteAvatar(origin: String, size: Dp) {
    val c = LgkTheme.colors
    val context = LocalContext.current
    val shape = RoundedCornerShape(size * 0.29f)
    val logo = remember(origin) { SiteLogos.shared(context).logoFor(origin) }
    val drawable = logo?.let { SiteLogoImages.ids[it.slug] }
    if (logo != null && drawable != null) {
        Box(Modifier.size(size).background(Color(0xFF000000 or logo.rgb.toLong()), shape), contentAlignment = Alignment.Center) {
            Icon(painterResource(drawable), null, Modifier.size(size).padding(size * 0.24f), tint = if (logo.isLight) Color.Black else Color.White)
        }
    } else {
        val tint = KindStyle.tint("web", c)
        Box(Modifier.size(size).background(tint.copy(alpha = 0.14f), shape), contentAlignment = Alignment.Center) {
            Icon(KindStyle.icon("web"), null, Modifier.size(size * 0.5f), tint = tint)
        }
    }
}

/** "Needs your choice": one row per conflict group (site, "username · N passwords"), then "Use newest for all". */
@Composable
private fun ConflictList(state: ImportFlow.State, flow: ImportFlow, onBack: () -> Unit, onOpen: (Int) -> Unit) {
    val c = LgkTheme.colors
    Page(stringResource(R.string.import_conflicts_list_title), "import-conflicts", onBack, action = null, actionEnabled = false) {
        Group(Modifier.testTag("import-conflicts-list")) {
            state.conflicts.forEachIndexed { i, g ->
                if (i > 0) HorizontalDivider(thickness = 0.5.dp, color = c.separator)
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 56.dp).clickable(role = Role.Button) { onOpen(i) }.padding(vertical = 8.dp)
                        .testTag("import-conflict-${g.id}"),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    SiteAvatar(g.origin, 36.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(siteOf(g.origin), color = c.text, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        val count = pluralStringResource(R.plurals.import_conflicts_passwords, g.options.size, g.options.size)
                        Text(
                            listOf(g.username, count).filter { it.isNotEmpty() }.joinToString(" · "), color = c.secondaryText,
                            style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis,
                        )
                    }
                    if (g.decided) Icon(Icons.Filled.Check, null, tint = c.accentText, modifier = Modifier.size(20.dp))
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null, tint = c.secondaryText)
                }
            }
        }
        Group { RowButton(stringResource(R.string.import_conflict_use_newest), "import-conflicts-newest", divider = false, onClick = flow::useNewestForAll) }
    }
}

/**
 * "Which password is current?" for conflict [index]: the site, a group of option rows (masked password, sources · date,
 * a check mark on the selected one), the note, Keep this one, Keep both, Skip (vault groups) and "1 of N". Passwords
 * show masked until Reveal; they are never logged.
 */
@Composable
private fun ConflictChooser(state: ImportFlow.State, flow: ImportFlow, index: Int, onBack: () -> Unit, onNext: () -> Unit) {
    val c = LgkTheme.colors
    val txt = rememberTxt()
    val g = state.conflicts[index]
    var selected by remember(g.id) { mutableStateOf(g.picked) }
    var revealed by remember(g.id) { mutableStateOf(false) }
    val title = stringResource(R.string.import_conflict_position, index + 1, state.conflicts.size)
    Page(title, "import-conflict-page", onBack, action = null, actionEnabled = false) {
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
            SiteAvatar(g.origin, 64.dp)
            Spacer(Modifier.height(8.dp))
            Text(siteOf(g.origin), color = c.text, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
            if (g.username.isNotEmpty()) Text(g.username, color = c.secondaryText, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
        }
        Text(
            stringResource(R.string.import_conflict_heading), color = c.secondaryText, style = MaterialTheme.typography.labelLarge,
            modifier = Modifier.padding(start = 4.dp).semantics { heading() },
        )
        Group(Modifier.testTag("import-conflict-options")) {
            g.options.forEachIndexed { i, o ->
                if (i > 0) HorizontalDivider(thickness = 0.5.dp, color = c.separator)
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 56.dp).clickable(role = Role.RadioButton) { selected = i }.padding(vertical = 8.dp)
                        .testTag("import-conflict-option-$i"),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(if (revealed) o.password else o.masked, color = c.text, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(optionLine(o, state.sourceName, txt), color = c.secondaryText, style = MaterialTheme.typography.bodySmall)
                    }
                    if (selected == i) Icon(Icons.Filled.Check, null, tint = c.accentText, modifier = Modifier.size(22.dp))
                }
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.import_conflict_note), color = c.secondaryText, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f).padding(start = 4.dp))
            TextButton({ revealed = !revealed }, Modifier.testTag("import-conflict-reveal")) {
                Text(stringResource(if (revealed) R.string.common_hide else R.string.common_reveal), color = c.accentText)
            }
        }
        Button(
            { flow.pick(g.id, selected); onNext() },
            colors = ButtonDefaults.buttonColors(containerColor = c.accent, contentColor = Color.White),
            modifier = Modifier.fillMaxWidth().testTag("import-conflict-keep"),
        ) { Text(stringResource(R.string.import_conflict_keep_this), fontWeight = FontWeight.SemiBold) }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
            TextButton({ flow.setConflict(g.id, ConflictDecision.KEEP_BOTH); onNext() }, Modifier.testTag("import-conflict-keep-both")) {
                Text(stringResource(R.string.incoming_sheet_keep_both), color = c.accentText)
            }
            if (g.hasVault) {
                TextButton({ flow.setConflict(g.id, ConflictDecision.SKIP); onNext() }, Modifier.testTag("import-conflict-skip")) {
                    Text(stringResource(R.string.import_decision_skip), color = c.accentText)
                }
            }
        }
    }
}

private data class MapTarget(val tag: String, @androidx.annotation.StringRes val label: Int, val value: Int?, val set: (Int?) -> GenericCsvMapping)

@Composable
private fun Mapping(header: List<String>, mapping: GenericCsvMapping, onChange: (GenericCsvMapping) -> Unit) {
    val c = LgkTheme.colors
    // The tag keeps the fixed English name (an id); only the shown label is localized.
    val targets: List<MapTarget> = listOf(
        MapTarget("Title", R.string.import_map_title, mapping.title) { v -> mapping.copy(title = v) },
        MapTarget("Website", R.string.import_map_website, mapping.url) { v -> mapping.copy(url = v) },
        MapTarget("Username", R.string.import_map_username, mapping.username) { v -> mapping.copy(username = v) },
        MapTarget("Password", R.string.import_map_password, mapping.password) { v -> mapping.copy(password = v) },
        MapTarget("Notes", R.string.import_map_notes, mapping.notes) { v -> mapping.copy(notes = v) },
        MapTarget("2FA secret", R.string.import_map_totp, mapping.totp) { v -> mapping.copy(totp = v) },
    )
    targets.forEachIndexed { i, (tagName, labelRes, value, set) ->
        if (i > 0) HorizontalDivider(thickness = 0.5.dp, color = c.separator)
        var menu by remember { mutableStateOf(false) }
        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(labelRes), color = c.text, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
            Box {
                Text(
                    value?.let { header.getOrNull(it)?.ifEmpty { stringResource(R.string.import_column_n, it + 1) } } ?: stringResource(R.string.common_none),
                    color = c.accentText, style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.clickable(role = Role.Button) { menu = true }.padding(8.dp).testTag("import-map-$tagName"),
                )
                DropdownMenu(menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(text = { Text(stringResource(R.string.common_none)) }, onClick = { menu = false; onChange(set(null)) })
                    header.forEachIndexed { k, h ->
                        DropdownMenuItem(text = { Text(h.ifEmpty { stringResource(R.string.import_column_n, k + 1) }) }, onClick = { menu = false; onChange(set(k)) })
                    }
                }
            }
        }
    }
}

@Composable
private fun Page(
    title: String,
    tag: String,
    onClose: () -> Unit,
    action: Pair<String, () -> Unit>?,
    actionEnabled: Boolean,
    /** Lazy items between [content] and [footer] (the review rows). */
    rows: LazyListScope.() -> Unit = {},
    footer: @Composable () -> Unit = {},
    content: @Composable () -> Unit,
) {
    val c = LgkTheme.colors
    BackHandler(onBack = onClose)
    Box(Modifier.fillMaxSize().pointerInput(Unit) { awaitPointerEventScope { while (true) awaitPointerEvent() } }.testTag(tag)) {
        GlassBackdropHost(Modifier.fillMaxSize()) { AuroraBackground() }
        Column(Modifier.fillMaxSize().statusBarsPadding()) {
            Row(Modifier.fillMaxWidth().height(64.dp).padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                TextButton(onClose, modifier = Modifier.testTag("$tag-close")) { Text(stringResource(if (action == null) R.string.common_done else R.string.common_cancel), color = c.accentText) }
                Text(
                    title, color = c.text, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
                    textAlign = TextAlign.Center, modifier = Modifier.weight(1f).semantics { heading() },
                )
                if (action != null) {
                    Button(
                        action.second,
                        enabled = actionEnabled,
                        colors = ButtonDefaults.buttonColors(containerColor = c.accent, contentColor = Color.White),
                        modifier = Modifier.padding(end = 4.dp).testTag("$tag-action"),
                    ) { Text(action.first, fontWeight = FontWeight.SemiBold) }
                } else {
                    Spacer(Modifier.width(72.dp))
                }
            }
            LazyColumn(Modifier.fillMaxSize().navigationBarsPadding().imePadding(), contentPadding = PaddingValues(16.dp)) {
                item { Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(12.dp)) { content() } }
                rows()
                item { Column(Modifier.fillMaxWidth().padding(top = 12.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) { footer() } }
            }
        }
    }
}

@Composable
private fun Group(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Column(modifier.fillMaxWidth().lgkGroupSurface().padding(horizontal = 16.dp, vertical = 6.dp)) { content() }
}

@Composable
private fun Footnote(text: String) {
    Text(text, color = LgkTheme.colors.secondaryText, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(horizontal = 4.dp))
}

@Composable
private fun Working(text: String) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(horizontal = 4.dp)) {
        CircularProgressIndicator(Modifier.size(18.dp), color = LgkTheme.colors.secondaryText, strokeWidth = 2.dp)
        Spacer(Modifier.width(10.dp))
        Text(text, color = LgkTheme.colors.secondaryText, style = MaterialTheme.typography.bodyMedium)
    }
}

/** A masked password field: password keyboard, no capitals, no autocorrect or suggestions; the value only in memory. */
@Composable
private fun PasswordField(value: String, label: String, tag: String, onChange: (String) -> Unit, onDone: (() -> Unit)?) {
    val c = LgkTheme.colors
    val monitor = LocalActivityMonitor.current
    BasicTextField(
        value = value,
        onValueChange = { monitor?.textChanged(); onChange(it) },
        textStyle = MaterialTheme.typography.bodyLarge.copy(color = c.text),
        cursorBrush = SolidColor(c.accent),
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(
            KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Password,
            imeAction = if (onDone != null) ImeAction.Done else ImeAction.Next,
        ),
        keyboardActions = KeyboardActions(onDone = { onDone?.invoke() }),
        modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp).testTag(tag).semantics { contentDescription = label },
        decorationBox = { inner ->
            Box {
                if (value.isEmpty()) Text(label, color = c.secondaryText, style = MaterialTheme.typography.bodyLarge)
                inner()
            }
        },
    )
}
