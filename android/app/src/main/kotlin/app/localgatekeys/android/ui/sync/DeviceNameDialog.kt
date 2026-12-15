package app.localgatekeys.android.ui.sync

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.localgatekeys.android.R
import app.localgatekeys.android.sync.DeviceNames
import app.localgatekeys.android.ui.theme.LgkTheme

/** "Device name  <name>": a list row that opens [DeviceNameDialog] (Settings and the Sync screen). */
@Composable
internal fun DeviceNameRow(name: String, tag: String, divider: Boolean = true, onClick: () -> Unit) {
    val c = LgkTheme.colors
    if (divider) HorizontalDivider(thickness = 0.5.dp, color = c.separator)
    Row(
        Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable(role = Role.Button, onClick = onClick).testTag(tag),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(stringResource(R.string.device_name_title), color = c.text, style = MaterialTheme.typography.bodyLarge)
        // A long name gives way to the label: it takes the rest of the row and ends in "…".
        Text(
            name, color = c.secondaryText, style = MaterialTheme.typography.bodyLarge, maxLines = 1,
            overflow = TextOverflow.Ellipsis, textAlign = TextAlign.End,
            modifier = Modifier.weight(1f).padding(start = 16.dp).testTag("$tag-value"),
        )
    }
}

/**
 * A name dialog: a text field, Save, Cancel and [clearLabel] (saves a blank name: back to the default). [onSave] gets
 * the trimmed text, "" for blank; an invalid name is refused here (1..64 UTF-8 bytes, no control characters). Test
 * tags: `[tag]`, `[tag]-field`, `[tag]-save`, `[tag]-clear`, `[tag]-error`.
 */
@Composable
internal fun DeviceNameDialog(
    title: String,
    initial: String,
    hint: String,
    clearLabel: String,
    tag: String,
    onDismiss: () -> Unit,
    onSave: (String) -> Unit,
) {
    val c = LgkTheme.colors
    var text by remember { mutableStateOf(initial) }
    var invalid by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag(tag),
        title = { Text(title) },
        text = {
            Column {
                OutlinedTextField(
                    text, { text = it; invalid = false }, singleLine = true, isError = invalid,
                    modifier = Modifier.fillMaxWidth().testTag("$tag-field"),
                )
                Text(hint, color = c.secondaryText, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 6.dp))
                if (invalid) {
                    Text(
                        stringResource(R.string.device_name_invalid), color = c.danger, style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(top = 6.dp).testTag("$tag-error"),
                    )
                }
                TextButton({ onSave("") }, Modifier.testTag("$tag-clear")) { Text(clearLabel, color = c.accentText) }
            }
        },
        confirmButton = {
            TextButton({
                if (DeviceNames.acceptable(text)) onSave(DeviceNames.clean(text) ?: "") else invalid = true
            }, Modifier.testTag("$tag-save")) { Text(stringResource(R.string.common_save), color = c.accentText) }
        },
        dismissButton = { TextButton(onDismiss) { Text(stringResource(R.string.common_cancel), color = c.accentText) } },
    )
}
