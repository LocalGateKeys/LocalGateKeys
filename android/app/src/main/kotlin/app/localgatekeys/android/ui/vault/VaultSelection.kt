package app.localgatekeys.android.ui.vault

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.FileUpload
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.StarBorder
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.localgatekeys.android.R
import app.localgatekeys.android.collections.collectionDisplayName
import app.localgatekeys.core.sync.CollectionCatalog
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.ui.theme.lgkGlass
import app.localgatekeys.android.vault.VaultItem
import kotlinx.coroutines.launch

/**
 * The vault header's buttons while items are selected, as on the iPhone: Select all / Deselect all over the items the
 * list shows ([allSelected]: every listed item is ticked) and Done (leaves selection). The title stays.
 */
@Composable
fun VaultSelectionHeader(allSelected: Boolean, onDone: () -> Unit, onSelectAll: (Boolean) -> Unit, modifier: Modifier = Modifier) {
    val c = LgkTheme.colors
    Row(modifier.lgkGlass(RoundedCornerShape(24.dp)).heightIn(min = 48.dp).padding(horizontal = 4.dp).testTag("vault-selection-header"), verticalAlignment = Alignment.CenterVertically) {
        TextButton({ onSelectAll(!allSelected) }, modifier = Modifier.testTag("vault-selection-all")) {
            Text(
                stringResource(if (allSelected) R.string.vault_selection_deselect_all else R.string.vault_selection_select_all),
                color = c.accentText,
            )
        }
        TextButton(onDone, modifier = Modifier.testTag("vault-selection-done")) {
            Text(stringResource(R.string.common_done), color = c.accentText, fontWeight = FontWeight.SemiBold)
        }
    }
}

/**
 * The bottom bar while items are selected: Delete (asks first; to Recently deleted with Undo when the phone has it),
 * Move to collection (one tap on a collection, then a question), Favourite / Unfavourite (Unfavourite when every selected item is a favourite) and Export (the CXF
 * export limited to the selection). An action the [seams] do not offer is not shown. [onDone] leaves selection.
 */
@Composable
fun VaultSelectionBar(
    selected: List<VaultItem>,
    collections: List<CollectionCatalog.Collection>,
    seams: VaultSeams,
    onDone: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val scope = rememberCoroutineScope()
    var confirmDelete by rememberSaveable { mutableStateOf(false) }
    var picker by rememberSaveable { mutableStateOf(false) }
    // Every bulk action asks first, as on the iPhone: the tapped collection (id, name) waiting for "Move n items to …?",
    // the pending Favourite (true) / Unfavourite (false), and Export.
    var confirmMove by remember { mutableStateOf<Pair<String, String>?>(null) }
    var confirmFavorite by rememberSaveable { mutableStateOf<Boolean?>(null) }
    var confirmExport by rememberSaveable { mutableStateOf(false) }
    var working by remember { mutableStateOf(false) }
    val none = selected.isEmpty() || working
    val hasTrash = remember { seams.deleteRetentionDays() != null }
    val allFavorite = selected.isNotEmpty() && selected.all { it.favorite }
    // Runs a bulk action; selection ends only when [block] says so (as on the iPhone: after a delete, or a move with
    // nothing refused; Favourite keeps the selection).
    val run: (suspend () -> Boolean) -> Unit = { block ->
        working = true
        scope.launch {
            // A failure keeps the selection (the action's own message says what went wrong); never a crash.
            val end = try {
                block()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                false
            } finally {
                working = false
            }
            if (end) onDone()
        }
    }
    val count = selected.size
    // As on the iPhone: "n selected" above the actions.
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
    Text(
        pluralStringResource(R.plurals.vault_selection_count, count, count), color = LgkTheme.colors.secondaryText,
        style = MaterialTheme.typography.bodySmall,
        modifier = Modifier.padding(bottom = 6.dp).semantics { liveRegion = LiveRegionMode.Polite }.testTag("vault-selection-count"),
    )
    Row(
        Modifier.fillMaxWidth()
            .shadow(16.dp, BarShape, ambientColor = Color.Black.copy(alpha = 0.12f), spotColor = Color.Black.copy(alpha = 0.12f))
            // A solid surface under the glass, like the tab bar pill: rows never show through the bar.
            .background(LgkTheme.colors.background, BarShape)
            .lgkGlass(BarShape)
            .padding(horizontal = 8.dp, vertical = 3.dp).testTag("vault-selection-bar"),
        horizontalArrangement = Arrangement.SpaceEvenly,
    ) {
        seams.onDeleteItems?.let {
            // As on the iPhone: no Recently deleted, no bulk Delete (never deleted for good from here).
            BarAction(Icons.Filled.Delete, stringResource(R.string.vault_selection_delete), !none && hasTrash, "vault-selection-delete") { confirmDelete = true }
        }
        if (seams.onMoveToCollection != null) {
            BarAction(Icons.Filled.Folder, stringResource(R.string.vault_selection_move), !none && collections.isNotEmpty(), "vault-selection-move") {
                picker = true
            }
        }
        seams.onSetFavorites?.let { set ->
            BarAction(
                if (allFavorite) Icons.Filled.StarBorder else Icons.Filled.Star,
                stringResource(if (allFavorite) R.string.vault_selection_unfavorite else R.string.vault_selection_favorite),
                !none, "vault-selection-favorite",
            ) { confirmFavorite = !allFavorite }
        }
        seams.onExportItems?.let {
            BarAction(Icons.Filled.FileUpload, stringResource(R.string.vault_selection_export), !none, "vault-selection-export") {
                confirmExport = true
            }
        }
    }
    }
    if (confirmDelete) {
        val delete = seams.onDeleteItems
        val days = remember { seams.deleteRetentionDays() }
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text(pluralStringResource(R.plurals.vault_selection_delete_title, count, count)) },
            text = {
                if (days != null) Text(pluralStringResource(R.plurals.vault_selection_delete_text, days, days))
            },
            confirmButton = {
                TextButton(
                    {
                        confirmDelete = false
                        if (delete != null) run { delete(selected) > 0 }
                    },
                    Modifier.testTag("vault-selection-confirm-delete"),
                ) { Text(stringResource(R.string.common_delete), color = LgkTheme.colors.danger) }
            },
            dismissButton = { TextButton({ confirmDelete = false }) { Text(stringResource(R.string.common_cancel)) } },
        )
    }
    if (picker) {
        // As on the iPhone: a one-tap list of the collections; the tap asks "Move n items to <name>?".
        AlertDialog(
            onDismissRequest = { picker = false },
            title = { Text(stringResource(R.string.vault_selection_move)) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()).testTag("vault-selection-move-list")) {
                    collections.forEach { col ->
                        val name = collectionDisplayName(col.name)
                        Text(
                            name, color = LgkTheme.colors.text, style = MaterialTheme.typography.bodyLarge,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                                .clickable(role = Role.Button) { picker = false; confirmMove = col.id to name }
                                .padding(vertical = 12.dp).testTag("vault-selection-move-${col.id}"),
                        )
                    }
                }
            },
            confirmButton = {},
            dismissButton = { TextButton({ picker = false }) { Text(stringResource(R.string.common_cancel)) } },
        )
    }
    confirmMove?.let { (id, name) ->
        ConfirmDialog(
            pluralStringResource(R.plurals.vault_selection_move_title, count, count, name),
            stringResource(R.string.vault_selection_move_confirm), "vault-selection-confirm-move",
            onDismiss = { confirmMove = null },
        ) { confirmMove = null; seams.onMoveToCollection?.let { move -> run { move(selected, id) == selected.size } } }
    }
    confirmFavorite?.let { fav ->
        ConfirmDialog(
            pluralStringResource(if (fav) R.plurals.vault_selection_favorite_title else R.plurals.vault_selection_unfavorite_title, count, count),
            stringResource(if (fav) R.string.vault_selection_favorite else R.string.vault_selection_unfavorite), "vault-selection-confirm-favorite",
            onDismiss = { confirmFavorite = null },
        ) { confirmFavorite = null; seams.onSetFavorites?.let { set -> run { set(selected, fav); false } } }
    }
    if (confirmExport) {
        ConfirmDialog(
            pluralStringResource(R.plurals.vault_selection_export_title, count, count),
            stringResource(R.string.vault_selection_export), "vault-selection-confirm-export",
            onDismiss = { confirmExport = false },
        ) {
            confirmExport = false
            // As on the iPhone the selection stays: Back from the export returns to it.
            val ids = selected.map { it.id }.toSet()
            seams.onExportItems?.invoke(ids)
        }
    }
}

private val BarShape = RoundedCornerShape(31.dp)

/** A bulk action's question: [title], Cancel and [confirm]. */
@Composable
private fun ConfirmDialog(title: String, confirm: String, tag: String, onDismiss: () -> Unit, onConfirm: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        confirmButton = { TextButton(onConfirm, Modifier.testTag(tag)) { Text(confirm, color = LgkTheme.colors.accentText) } },
        dismissButton = { TextButton(onDismiss) { Text(stringResource(R.string.common_cancel)) } },
    )
}

@Composable
private fun BarAction(icon: ImageVector, label: String, enabled: Boolean, tag: String, onClick: () -> Unit) {
    val c = LgkTheme.colors
    val tint = if (enabled) c.text else c.secondaryText
    // Icon only, as on the iPhone; the label is the TalkBack description.
    Box(
        Modifier.size(56.dp).clickable(enabled = enabled, role = Role.Button, onClickLabel = label, onClick = onClick).testTag(tag),
        contentAlignment = Alignment.Center,
    ) { Icon(icon, label, Modifier.size(26.dp), tint = tint) }
}
