package app.localgatekeys.android.ui.editor
import app.localgatekeys.android.R
import app.localgatekeys.android.ui.collections.CollectionPicker
import androidx.compose.ui.res.stringResource

import app.localgatekeys.android.i18n.rememberTxt
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.Cancel
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DatePicker
import androidx.compose.material3.DatePickerDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberDatePickerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.localgatekeys.android.editor.IdnSuggestion
import app.localgatekeys.android.editor.CustomFieldProblem
import app.localgatekeys.android.editor.CustomFieldRow
import app.localgatekeys.android.editor.CustomFields
import app.localgatekeys.android.editor.EditorDraftStore
import app.localgatekeys.android.editor.EditorKind
import app.localgatekeys.android.editor.EditorModel
import app.localgatekeys.android.editor.EditorScreenText
import app.localgatekeys.android.editor.IsoDate
import app.localgatekeys.android.editor.SaveResult
import app.localgatekeys.android.pro.ProFeatures
import app.localgatekeys.android.ui.theme.AuroraBackground
import app.localgatekeys.android.trash.PhoneTrash
import app.localgatekeys.android.trash.UndoToast
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.ui.theme.warningText
import app.localgatekeys.android.ui.theme.lgkSwitchColors
import app.localgatekeys.android.unlock.LocalActivityMonitor
import app.localgatekeys.core.primitives.RandomSource
import app.localgatekeys.core.primitives.SystemRandomSource
import app.localgatekeys.core.primitives.UnixClock
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.android.generator.GeneratedHistory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** What the editor screens need from the rest of the app (per unlock: the open vault's store). */
class EditorSeams(
    val store: ItemStore,
    val random: RandomSource = SystemRandomSource(),
    /** After a save or delete changed the store (sync's noteLocalEdit, Task 10); the list reload is RootScaffold's. */
    val onLocalEdit: () -> Unit = {},
    /**
     * Opens the password generator and hands back the chosen password. Null here: RootScaffold supplies its generator
     * sheet ([withGenerate]); a screen shown without one has no wand button.
     */
    val onGenerate: ((onPassword: (String) -> Unit) -> Unit)? = null,
    /**
     * Opens the 2FA QR scanner: the scanned text, or null when the camera is unavailable. Null here: RootScaffold supplies
     * its scanner ([withScanTotp]); a screen shown without one has no scan button.
     */
    val onScanTotp: ((onResult: (String?) -> Unit) -> Unit)? = null,
    /** The unsaved-draft file for this unlock (Task 6); null: no drafts are kept. */
    val drafts: EditorDraftStore? = null,
    /** Recently deleted for this unlock (UX workstream 3): deletes keep the item on this phone. Null: deletes are immediate. */
    val trash: PhoneTrash? = null,
    /** The Undo toast shown after a delete that went to Recently deleted (null: none). */
    val undo: UndoToast? = null,
) {
    /** After a delete that saved: "Moved to Recently deleted" with Undo (when both are set). */
    fun offerUndo() {
        val t = trash ?: return
        undo?.let { t.offerUndo(it) }
    }

    /**
     * Recently generated passwords of this unlock's vault (contract 2026-12-01), in the same local data as Recently
     * deleted; null when there is none. Blocking: use off the main thread.
     */
    val generatedHistory: GeneratedHistory? by lazy { trash?.local?.let { GeneratedHistory(it, store, random) } }

    /** The same seams with [onGenerate] set (unless one was already given). */
    fun withGenerate(open: (onPassword: (String) -> Unit) -> Unit): EditorSeams =
        if (onGenerate != null) this else EditorSeams(store, random, onLocalEdit, open, onScanTotp, drafts, trash, undo)

    /** The same seams with [onScanTotp] set (unless one was already given): RootScaffold's QR scanner. */
    fun withScanTotp(open: (onResult: (String?) -> Unit) -> Unit): EditorSeams =
        if (onScanTotp != null) this else EditorSeams(store, random, onLocalEdit, onGenerate, open, drafts, trash, undo)

    override fun toString(): String = "EditorSeams"
}

/**
 * Create or edit one item (port of `ios/App/Editor/EditorView.swift`): the kind's fields with masked secrets, inline
 * errors, Delete item when editing. [onDone] gets SAVED (the store changed: reload and close) or UNCHANGED (close);
 * [onUpgrade] runs when saving needs Pro (`totp` true: the 2FA rule, false: the item limit).
 */
@Composable
fun EditorScreen(
    model: EditorModel,
    clock: UnixClock,
    seams: EditorSeams,
    onDone: (SaveResult) -> Unit,
    onCancel: () -> Unit,
    onUpgrade: (totp: Boolean) -> Unit,
) {
    val txt = rememberTxt()
    // Task 6: leaving the app with the editor open keeps the form as an encrypted draft. This activity's ON_STOP comes
    // before the process ON_STOP that locks (and zeroes the key), so the key is taken while the vault is open; the
    // sealing and the file write run off the main thread (EditorDraftStore.saveLater). Save, Delete and Cancel (the
    // editor's Discard) delete it. The same draft brings the form back when the activity is recreated (dark mode,
    // language, font size) or the process was killed (RootScaffold).
    val drafts = seams.drafts
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val currentModel by rememberUpdatedState(model)
    DisposableEffect(lifecycle, drafts) {
        val observer = LifecycleEventObserver { _, e ->
            if (e == Lifecycle.Event.ON_STOP && drafts != null) drafts.saveLater(currentModel.draft(clock.now))
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }
    val finish: (SaveResult) -> Unit = { r -> drafts?.delete(); onDone(r) }
    val discard: () -> Unit = { drafts?.delete(); onCancel() }
    val c = LgkTheme.colors
    val state by model.state.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }
    // Back and Cancel with unsaved edits ask first; the draft is deleted only once the person chooses Discard.
    var confirmDiscard by remember { mutableStateOf(false) }
    val leave: () -> Unit = { if (model.hasChanges) confirmDiscard = true else discard() }
    // Collections (sub-plan 07): read once, off the main thread; typed items get the picker.
    val collections by model.collections.collectAsStateWithLifecycle()
    var picking by remember { mutableStateOf(false) }
    LaunchedEffect(model) { withContext(Dispatchers.IO) { model.loadCollections() } }
    BackHandler(onBack = leave)

    fun save() {
        if (busy) return
        busy = true
        scope.launch {
            val r = withContext(Dispatchers.IO) {
                // G2: a login saved with a recently generated password takes it off the list.
                model.save().also { if (it == SaveResult.SAVED) seams.generatedHistory?.pruneSaved() }
            }
            busy = false
            when (r) {
                SaveResult.SAVED, SaveResult.UNCHANGED -> finish(r)
                SaveResult.NEEDS_PRO -> if (model.showUpgrade) {
                    model.dismissUpgrade()
                    onUpgrade(model.totpErrorIsPro)
                }
                else -> Unit
            }
        }
    }

    fun delete() {
        if (busy) return
        busy = true
        scope.launch {
            val r = withContext(Dispatchers.IO) { model.delete(seams.trash?.mover) }
            busy = false
            if (r == SaveResult.SAVED) {
                seams.offerUndo()
                finish(SaveResult.SAVED)
            }
        }
    }

    Box(Modifier.fillMaxSize().testTag("editor")) {
        AuroraBackground()
        Column(Modifier.fillMaxSize().statusBarsPadding().imePadding()) {
            SheetHeader(EditorScreenText.title(model.kind, model.isNew, txt), leave, ::save, saveEnabled = !busy)
            // A save error ("Title can't be empty") shows above the form and the form scrolls up to it, so it is
            // never left below the fold (pending check 2026-11-18).
            val formScroll = rememberScrollState()
            LaunchedEffect(state.error) { if (state.error != null) formScroll.animateScrollTo(0) }
            Column(
                Modifier.fillMaxSize().verticalScroll(formScroll).navigationBarsPadding()
                    .padding(start = 16.dp, end = 16.dp, bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                state.error?.let { error ->
                    Text(
                        error, color = c.danger, style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(22.dp)).background(c.groupSurface)
                            .padding(16.dp).testTag("editor-error"),
                    )
                }
                if (state.staleEdits) {
                    // The item changed under the editor: the typed changes stay on screen and can be put on top of it.
                    TextButton(
                        {
                            if (!busy) {
                                busy = true
                                scope.launch {
                                    withContext(Dispatchers.IO) { model.keepMyEdits() }
                                    busy = false
                                }
                            }
                        },
                        enabled = !busy, modifier = Modifier.testTag("editor-keep-edits"),
                    ) { Text(stringResource(R.string.editor_keep_my_edits), color = c.accentText) }
                }
                state.notice?.let { notice ->
                    Text(
                        notice, color = c.secondaryText, style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp).testTag("editor-notice"),
                    )
                }
                Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(22.dp)).background(c.groupSurface)) {
                    val fields = model.kind.fields
                    fields.forEachIndexed { index, field ->
                        FieldRow(model, field, state.values[field.key] ?: "", clock, seams)
                        if (index != fields.lastIndex) Separator()
                    }
                }
                CustomFieldsSection(model, state)
                if (model.offersCollections) {
                    val summary = collections.pickedNames.map { app.localgatekeys.android.collections.collectionDisplayName(it) }.joinToString(", ").ifEmpty { stringResource(R.string.common_none) }
                    Row(
                        Modifier.fillMaxWidth().clip(RoundedCornerShape(22.dp)).background(c.groupSurface)
                            .clickable(enabled = !busy && !collections.isReadOnly, role = Role.Button) { picking = true }
                            .padding(horizontal = 16.dp, vertical = 14.dp).testTag("editor-collections"),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(stringResource(R.string.collections_title), color = c.text, style = MaterialTheme.typography.bodyLarge)
                        Spacer(Modifier.width(12.dp))
                        Text(
                            summary, color = c.secondaryText, style = MaterialTheme.typography.bodyLarge, maxLines = 1,
                            overflow = TextOverflow.Ellipsis, textAlign = TextAlign.End, modifier = Modifier.weight(1f),
                        )
                    }
                }
                if (collections.isReadOnly && state.error == null) {
                    Text(
                        stringResource(R.string.collections_read_only_item), color = c.secondaryText, style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp).testTag("editor-read-only"),
                    )
                }
                if (!model.isNew) {
                    TextButton(
                        { confirmDelete = true }, enabled = !busy,
                        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(22.dp)).background(c.groupSurface),
                    ) { Text(txt.s(EditorScreenText.DELETE_ITEM), color = c.danger) }
                }
            }
        }
    }
    if (picking) {
        CollectionPicker(
            collections.collections, collections.readOnly, collections.picked,
            onDone = { picking = false; model.setPicked(it) }, onDismiss = { picking = false },
        )
    }
    if (confirmDelete) {
        val days = seams.trash?.retentionDays
        ConfirmDelete(
            txt.s(EditorScreenText.DELETE_TITLE), EditorScreenText.deleteMessage(txt, days), onDismiss = { confirmDelete = false },
            confirmLabel = EditorScreenText.deleteButton(txt, days),
        ) {
            confirmDelete = false
            delete()
        }
    }
    if (confirmDiscard) {
        ConfirmDiscard(onDismiss = { confirmDiscard = false }) {
            confirmDiscard = false
            discard()
        }
    }
    if (state.alreadyRemoved) {
        AlertDialog(
            onDismissRequest = { model.clearAlreadyRemoved(); finish(SaveResult.SAVED) },
            // The list reloads (the item is gone) and the editor closes.
            confirmButton = { TextButton({ model.clearAlreadyRemoved(); finish(SaveResult.SAVED) }) { Text(stringResource(R.string.common_ok)) } },
            title = { Text(txt.s(EditorScreenText.ALREADY_REMOVED)) },
        )
    }
}

@Composable
internal fun SheetHeader(title: String, onCancel: () -> Unit, onSave: () -> Unit, saveEnabled: Boolean) {
    val c = LgkTheme.colors
    Row(Modifier.fillMaxWidth().height(64.dp).padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        TextButton(onCancel) { Text(stringResource(R.string.common_cancel), color = c.accentText) }
        Text(
            title, color = c.text, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
            maxLines = 1, overflow = TextOverflow.Ellipsis, textAlign = TextAlign.Center,
            modifier = Modifier.weight(1f).semantics { heading() },
        )
        TextButton(onSave, enabled = saveEnabled) { Text(stringResource(R.string.common_save), color = c.accentText, fontWeight = FontWeight.SemiBold) }
    }
}

@Composable
internal fun ConfirmDelete(
    title: String,
    message: String,
    onDismiss: () -> Unit,
    /** The button's verb: "Delete forever" when nothing keeps the item (default "Delete"); always the error colour. */
    confirmLabel: String? = null,
    onDelete: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = {
            TextButton(onDelete, Modifier.testTag("confirm-delete")) {
                Text(confirmLabel ?: stringResource(R.string.common_delete), color = LgkTheme.colors.danger)
            }
        },
        dismissButton = { TextButton(onDismiss) { Text(stringResource(R.string.common_cancel)) } },
        title = { Text(title) },
        text = { Text(message) },
    )
}

/** "Discard your changes?" before unsaved edits are thrown away (Back or Cancel); Discard in the error colour. */
@Composable
internal fun ConfirmDiscard(onDismiss: () -> Unit, onDiscard: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = {
            TextButton(onDiscard, Modifier.testTag("confirm-discard")) {
                Text(stringResource(R.string.draft_discard), color = LgkTheme.colors.danger)
            }
        },
        dismissButton = { TextButton(onDismiss, Modifier.testTag("keep-editing")) { Text(stringResource(R.string.editor_keep_editing)) } },
        title = { Text(stringResource(R.string.editor_discard_title)) },
        text = { Text(stringResource(R.string.editor_discard_message)) },
    )
}

@Composable
private fun Separator() {
    Box(Modifier.padding(start = 16.dp).fillMaxWidth().height(1.dp).background(LgkTheme.colors.separator))
}

@Composable
private fun FieldRow(model: EditorModel, field: EditorKind.Field, value: String, clock: UnixClock, seams: EditorSeams) {
    val txt = rememberTxt()
    val c = LgkTheme.colors
    val monitor = LocalActivityMonitor.current
    val set: (String) -> Unit = { monitor?.textChanged(); model.set(field.key, it) }
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp).testTag("editor-field-${field.key}")) {
        when (val control = field.control) {
            EditorKind.Control.Toggle -> Row(verticalAlignment = Alignment.CenterVertically) {
                Text(field.label(txt), color = c.text, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                Switch(
                    value == "true", { set(if (it) "true" else "false") },
                    colors = lgkSwitchColors(),
                    modifier = Modifier.semantics { contentDescription = field.label(txt) },
                )
            }
            is EditorKind.Control.Choice -> ChoiceRow(field.label(txt), value, control.options, set)
            EditorKind.Control.Date -> DateRow(field.label(txt), value, clock, set)
            EditorKind.Control.Text, EditorKind.Control.Amount -> TextRow(model, field, value, seams, set)
        }
    }
}

/**
 * Custom fields (contract 2026-11-18 F4), below the kind's own fields on every kind: name, value, a Hidden switch (on for
 * a new row), Remove; no reordering. A hidden value is masked with Reveal, unless the login's secrets are view only on
 * phones (then it can be replaced but neither revealed nor unhidden, exactly like the password).
 */
@Composable
private fun CustomFieldsSection(model: EditorModel, state: app.localgatekeys.android.editor.EditorState) {
    val txt = rememberTxt()
    val c = LgkTheme.colors
    val monitor = LocalActivityMonitor.current
    Column(Modifier.fillMaxWidth().testTag("editor-custom-fields")) {
        Text(
            stringResource(R.string.custom_fields_title), color = c.secondaryText, style = MaterialTheme.typography.titleSmall,
            modifier = Modifier.padding(start = 4.dp, bottom = 6.dp).semantics { heading() },
        )
        Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(22.dp)).background(c.groupSurface)) {
            state.customFields.forEachIndexed { index, row ->
                CustomFieldEditorRow(model, row, index, state.customFieldErrors[row.key]) { monitor?.textChanged() }
                Separator()
            }
            if (model.canAddCustomField) {
                TextButton(
                    { model.addCustomField() },
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp).testTag("editor-custom-add"),
                ) { Text(stringResource(R.string.custom_fields_add), color = c.accentText) }
            } else {
                Text(
                    txt.s(R.string.custom_fields_limit, CustomFields.MAX_ROWS), color = c.secondaryText, style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(16.dp).testTag("editor-custom-limit"),
                )
            }
        }
        if (state.customFieldsTooMany) {
            Footnote(txt.s(R.string.custom_fields_limit, CustomFields.MAX_ROWS), "editor-custom-too-many", c.danger)
        }
    }
}

@Composable
private fun CustomFieldEditorRow(model: EditorModel, row: CustomFieldRow, index: Int, problem: CustomFieldProblem?, typed: () -> Unit) {
    val txt = rememberTxt()
    val c = LgkTheme.colors
    var revealed by remember(row.key) { mutableStateOf(false) }
    val nameLabel = stringResource(R.string.custom_fields_name)
    val valueLabel = txt.s(R.string.custom_fields_value_of, row.name.trim().ifEmpty { txt.s(R.string.detail_field) })
    val masked = row.hidden && !revealed
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp).testTag("editor-custom-field-$index")) {
        Caption(nameLabel)
        BasicTextField(
            value = row.name,
            onValueChange = { typed(); model.setCustomField(row.key, name = it) },
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyLarge.copy(color = c.text),
            cursorBrush = SolidColor(c.accent),
            keyboardOptions = KeyboardOptions(capitalization = androidx.compose.ui.text.input.KeyboardCapitalization.Sentences),
            modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp).testTag("editor-custom-name-$index")
                .semantics { contentDescription = nameLabel },
            decorationBox = { inner ->
                Box {
                    if (row.name.isEmpty()) Text(nameLabel, color = c.secondaryText.copy(alpha = 0.6f), style = MaterialTheme.typography.bodyLarge)
                    inner()
                }
            },
        )
        Caption(stringResource(R.string.custom_fields_value))
        Row(verticalAlignment = Alignment.CenterVertically) {
            BasicTextField(
                value = row.value,
                onValueChange = { typed(); model.setCustomField(row.key, value = it) },
                singleLine = masked,
                maxLines = if (masked) 1 else 6,
                textStyle = MaterialTheme.typography.bodyLarge.copy(color = c.text, fontFamily = if (row.hidden) FontFamily.Monospace else null),
                cursorBrush = SolidColor(c.accent),
                visualTransformation = if (masked) PasswordVisualTransformation() else VisualTransformation.None,
                keyboardOptions = if (row.hidden) {
                    KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false)
                } else {
                    KeyboardOptions.Default
                },
                modifier = Modifier.weight(1f).padding(vertical = 6.dp).testTag("editor-custom-value-$index")
                    .semantics { contentDescription = valueLabel },
                decorationBox = { inner ->
                    Box {
                        if (row.value.isEmpty()) Text(stringResource(R.string.custom_fields_value), color = c.secondaryText.copy(alpha = 0.6f), style = MaterialTheme.typography.bodyLarge)
                        inner()
                    }
                },
            )
            if (row.hidden && !model.secretsViewOnly) {
                val revealLabel = stringResource(if (revealed) R.string.common_hide else R.string.common_reveal)
                IconButton(
                    { revealed = !revealed },
                    Modifier.testTag("editor-custom-reveal-$index").semantics { contentDescription = "$revealLabel: $valueLabel" },
                ) { Icon(if (revealed) Icons.Filled.VisibilityOff else Icons.Filled.Visibility, null, tint = c.accentText) }
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            val hiddenLabel = stringResource(R.string.custom_fields_hidden)
            Text(hiddenLabel, color = c.text, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
            Switch(
                row.hidden, { model.setCustomField(row.key, hidden = it) },
                // A view-only login cannot show a hidden value by unticking Hidden either.
                enabled = !(model.secretsViewOnly && row.hidden),
                colors = lgkSwitchColors(),
                modifier = Modifier.testTag("editor-custom-hidden-$index").semantics { contentDescription = "$hiddenLabel: $valueLabel" },
            )
            val removeLabel = stringResource(R.string.custom_fields_remove)
            IconButton(
                { model.removeCustomField(row.key) },
                Modifier.testTag("editor-custom-remove-$index").semantics { contentDescription = "$removeLabel: $valueLabel" },
            ) { Icon(Icons.Filled.Cancel, null, tint = c.danger) }
        }
        problem?.let { Footnote(customFieldProblemText(it, txt), "editor-custom-error-$index", c.danger) }
    }
}

private fun customFieldProblemText(p: CustomFieldProblem, txt: app.localgatekeys.android.i18n.Txt): String = when (p) {
    CustomFieldProblem.NAME_REQUIRED -> txt.s(R.string.custom_fields_name_required)
    CustomFieldProblem.NAME_TOO_LONG -> txt.s(R.string.custom_fields_name_too_long, CustomFields.MAX_NAME)
    CustomFieldProblem.VALUE_TOO_LONG -> txt.s(R.string.custom_fields_value_too_long, CustomFields.MAX_VALUE)
}

@Composable
private fun Caption(text: String) {
    Text(text, color = LgkTheme.colors.secondaryText, style = MaterialTheme.typography.labelMedium)
}

@Composable
private fun Footnote(text: String, tag: String, color: androidx.compose.ui.graphics.Color = LgkTheme.colors.secondaryText) {
    Text(text, color = color, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 4.dp).testTag(tag))
}

/**
 * Audit M6: an address with letters outside A to Z. Shows the form browsers use and fills it in only when the user taps
 * "Use this address" ([IdnSuggestion]); [fallback] when it cannot be converted.
 */
@Composable
private fun IdnFootnote(value: String, fallback: String, tag: String, set: (String) -> Unit) {
    val c = LgkTheme.colors
    val suggestion = remember(value) { IdnSuggestion.suggest(value) }
    if (suggestion == null) {
        Footnote(fallback, tag, c.warningText)
        return
    }
    Footnote(stringResource(R.string.editor_idn_suggestion, suggestion), tag, c.warningText)
    TextButton({ set(suggestion) }, Modifier.testTag("$tag-use")) {
        Text(stringResource(R.string.editor_idn_use), color = c.accentText)
    }
}

@Composable
private fun TextRow(model: EditorModel, field: EditorKind.Field, value: String, seams: EditorSeams, set: (String) -> Unit) {
    val scope = rememberCoroutineScope()
    val txt = rememberTxt()
    val c = LgkTheme.colors
    val state by model.state.collectAsStateWithLifecycle()
    var revealed by remember { mutableStateOf(false) }
    Caption(field.label(txt))
    Spacer(Modifier.height(2.dp))
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.weight(1f)) {
            if (field.secret && field.multiline && !revealed) {
                Text(
                    if (value.isEmpty()) txt.s(EditorScreenText.SECRET_EMPTY) else EditorScreenText.hiddenLines(value, txt),
                    color = c.secondaryText, style = MaterialTheme.typography.bodyLarge,
                    modifier = Modifier.testTag("editor-value-${field.key}"),
                )
            } else {
                val mono = field.secret
                BasicTextField(
                    value = value,
                    onValueChange = set,
                    singleLine = !field.multiline,
                    minLines = if (field.multiline) 3 else 1,
                    maxLines = if (field.multiline) (if (field.secret) 12 else 10) else 1,
                    textStyle = MaterialTheme.typography.bodyLarge.copy(
                        color = c.text, fontFamily = if (mono) FontFamily.Monospace else null,
                    ),
                    cursorBrush = SolidColor(c.accent),
                    visualTransformation =
                        if (field.secret && !field.multiline && !revealed) PasswordVisualTransformation() else VisualTransformation.None,
                    keyboardOptions = EditorKeyboard.options(field),
                    modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp).testTag("editor-value-${field.key}")
                        .semantics { contentDescription = field.label(txt) },
                    decorationBox = { inner ->
                        Box {
                            if (value.isEmpty()) Text(field.label(txt), color = c.secondaryText.copy(alpha = 0.6f), style = MaterialTheme.typography.bodyLarge)
                            inner()
                        }
                    },
                )
            }
        }
        if (field.secret && !model.secretsViewOnly) {
            val revealLabel = stringResource(if (revealed) R.string.common_hide else R.string.common_reveal)
            IconButton(
                { revealed = !revealed },
                Modifier.testTag("editor-reveal-${field.key}").semantics { contentDescription = revealLabel },
            ) {
                Icon(if (revealed) Icons.Filled.VisibilityOff else Icons.Filled.Visibility, null, tint = c.accentText)
            }
        }
        val generate = seams.onGenerate
        if (field.key == "password" && generate != null) {
            val generateLabel = stringResource(R.string.editor_generate_password)
            IconButton({
                generate { v ->
                    model.set(field.key, v)
                    // G3: "Use this password" is a take, labelled with the draft's title.
                    val label = model.value(model.titleKey)
                    seams.generatedHistory?.let { h -> scope.launch(Dispatchers.IO) { h.record(v, label = label) } }
                }
            }, Modifier.semantics { contentDescription = generateLabel }) {
                Icon(Icons.Filled.AutoFixHigh, null, tint = c.accentText)
            }
        }
        val scan = seams.onScanTotp
        if (field.key == "totp" && scan != null) {
            val scanLabel = stringResource(R.string.editor_scan_qr)
            IconButton(
                { scan { code -> if (code == null) model.totpCameraUnavailable() else model.scanTotp(code) } },
                Modifier.semantics { contentDescription = scanLabel },
            ) { Icon(Icons.Filled.QrCodeScanner, null, tint = c.accentText) }
        }
    }
    field.hint(txt)?.let { Footnote(it, "editor-hint-${field.key}") }
    if (field.control == EditorKind.Control.Amount) state.amountError?.let { Footnote(it, "editor-amount-error", c.danger) }
    if (field.key == "url" && state.needsPunycode) IdnFootnote(value, txt.s(EditorScreenText.URL_PUNYCODE), "editor-url-punycode", set)
    if (field.key == "totp") {
        // 2FA lock: a sealed secret is never shown; it stays unless a new one is typed or it is removed.
        if (state.totpSealedKept && value.isEmpty()) {
            Row(Modifier.fillMaxWidth().testTag("editor-totp-sealed"), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    stringResource(R.string.editor_totp_locked_set), color = c.secondaryText,
                    style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f),
                )
                TextButton({ model.removeSealedTotp() }, modifier = Modifier.testTag("editor-totp-sealed-remove")) {
                    Text(stringResource(R.string.editor_totp_remove), color = c.danger)
                }
            }
        }
        if (state.totpNeedsUnlock) {
            // Spec section 8: the prompt asks for each needed lock in turn (a shared collection's names it).
            val needed = state.totpUnlockScopes.firstOrNull() ?: app.localgatekeys.android.vault.TotpScope.Personal
            androidx.compose.runtime.key(needed) {
                app.localgatekeys.android.ui.settings.TotpLockedRow(Modifier.fillMaxWidth(), scope = needed) { model.totpUnlocked() }
            }
        }
        val totpError = state.totpError
        if (totpError != null) {
            Footnote(totpError, "editor-totp-error", c.danger)
        } else if (model.totpNeedsPro) {
            Footnote(ProFeatures.totpMessage(txt), "editor-totp-pro")
        }
    }
    if (field.key == "origin") {
        state.websiteError?.let { Footnote(it, "editor-website-error", c.danger) }
        if (state.needsPunycode) IdnFootnote(value, txt.s(EditorScreenText.ORIGIN_PUNYCODE), "editor-origin-punycode", set)
    }
}

@Composable
private fun ChoiceRow(label: String, value: String, options: List<String>, set: (String) -> Unit) {
    val txt = rememberTxt()
    val c = LgkTheme.colors
    var open by remember { mutableStateOf(false) }
    val choiceDescription = txt.s(R.string.editor_choice_description, label, EditorKind.choiceLabel(value, txt))
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(label, color = c.text, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
        Box {
            TextButton({ open = true }, Modifier.semantics { contentDescription = choiceDescription }) {
                Text(EditorKind.choiceLabel(value, txt), color = c.accentText)
            }
            DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                for (option in options) {
                    DropdownMenuItem(text = { Text(EditorKind.choiceLabel(option, txt)) }, onClick = { open = false; set(option) })
                }
            }
        }
    }
}

/**
 * An optional ISO date: "Add" sets today, tapping the date opens the picker, the cross clears it. A stored value in
 * another ISO form (a week date from the desktop, say) stays editable as text.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DateRow(label: String, value: String, clock: UnixClock, set: (String) -> Unit) {
    val c = LgkTheme.colors
    val day = IsoDate.parse(value)
    var picking by remember { mutableStateOf(false) }
    val addLabel = stringResource(R.string.editor_add_field, label)
    val clearLabel = stringResource(R.string.editor_clear_field, label)
    when {
        value.isEmpty() -> Row(verticalAlignment = Alignment.CenterVertically) {
            Text(label, color = c.text, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
            TextButton({ set(IsoDate.today(clock)) }, Modifier.semantics { contentDescription = addLabel }) {
                Text(stringResource(R.string.common_add), color = c.accentText)
            }
        }
        day != null -> Row(verticalAlignment = Alignment.CenterVertically) {
            Text(label, color = c.text, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
            TextButton({ picking = true }) { Text(value, color = c.accentText) }
            IconButton({ set("") }, Modifier.semantics { contentDescription = clearLabel }) {
                Icon(Icons.Filled.Cancel, null, tint = c.secondaryText)
            }
        }
        else -> {
            Caption(label)
            BasicTextField(
                value = value, onValueChange = set, singleLine = true,
                textStyle = MaterialTheme.typography.bodyLarge.copy(color = c.text),
                cursorBrush = SolidColor(c.accent),
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Ascii),
                modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp).semantics { contentDescription = label },
                decorationBox = { inner ->
                    Box {
                        if (value.isEmpty()) Text("YYYY-MM-DD", color = c.secondaryText, style = MaterialTheme.typography.bodyLarge)
                        inner()
                    }
                },
            )
        }
    }
    if (picking && day != null) {
        val pickerState = rememberDatePickerState(initialSelectedDateMillis = IsoDate.utcMillis(day))
        DatePickerDialog(
            onDismissRequest = { picking = false },
            confirmButton = {
                TextButton({
                    pickerState.selectedDateMillis?.let { set(IsoDate.fromUtcMillis(it)) }
                    picking = false
                }) { Text(stringResource(R.string.common_ok)) }
            },
            dismissButton = { TextButton({ picking = false }) { Text(stringResource(R.string.common_cancel)) } },
        ) { DatePicker(pickerState) }
    }
}
