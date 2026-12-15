package app.localgatekeys.android.ui.sync

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import app.localgatekeys.android.R
import app.localgatekeys.android.backup.BackupPasswordCheck
import app.localgatekeys.android.i18n.rememberTxt
import app.localgatekeys.android.sync.SyncCoordinator
import app.localgatekeys.android.sync.SyncWording
import app.localgatekeys.android.ui.theme.AuroraBackground
import app.localgatekeys.android.ui.theme.GlassBackdropHost
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.ui.theme.lgkGroupSurface
import app.localgatekeys.android.unlock.LocalActivityMonitor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * "Remove…" on one device (spec 2026-11-26, the desktop's still-have dialog): first "Do you still have [deviceId]?".
 * Yes: plain removal, no new password (the device keeps what it has; a cloud-folder group gets the hint to choose lost
 * or stolen instead). No: in a cloud-folder group a NEW sync password twice (the desktop rule, checked with
 * [BackupPasswordCheck]) and who keeps the new key; in a Wi-Fi-only group the same plain removal. After the lost path
 * the checklist follows. [onRemove] gets (lost, keep ids, password) and answers whether it worked. A refusal stays in
 * [error] (the coordinator's `actionError`). The passwords live in this composable only and are gone with it.
 * [busy]: a sync action is running.
 */
@Composable
fun RemoveDeviceSheet(
    membership: SyncCoordinator.Membership,
    deviceId: String,
    busy: Boolean,
    error: String?,
    onCancel: () -> Unit,
    onRemove: suspend (Boolean, List<String>, String) -> Boolean,
    onClose: () -> Unit,
) {
    val txt = rememberTxt()
    val c = LgkTheme.colors
    val words = remember(txt) { SyncWording(txt) }
    val scope = rememberCoroutineScope()
    var step by remember { mutableStateOf(RemovalText.FIRST_STEP) }
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var problem by remember { mutableStateOf<String?>(null) }
    var working by remember { mutableStateOf(false) }
    val folder = membership.hasFolder
    // Nicknames win (design 2026-11-27 B).
    val name: (String) -> String = { words.deviceLabel(it, membership.allNames()) }
    val shown = name(deviceId)
    val unconfirmed = membership.unconfirmed.toSet()
    val needsPassword = RemovalText.needsPassword(step, folder)
    val submits = step == RemoveStep.PLAIN || step == RemoveStep.LOST
    val canRemove = submits && !busy && !working && (!needsPassword || (password.isNotEmpty() && confirm.isNotEmpty()))
    val remove: () -> Unit = {
        if (canRemove) {
            scope.launch {
                working = true
                try {
                    // The strength estimate can take a moment: never on Main.
                    val bad = if (!needsPassword) null else withContext(Dispatchers.Default) { BackupPasswordCheck.problem(password, confirm, txt) }
                    problem = bad
                    val keep = RemovalText.keeperIds(membership.members, setOf(deviceId), unconfirmed)
                    if (bad == null && onRemove(step == RemoveStep.LOST, keep, if (needsPassword) password else "")) {
                        password = ""
                        confirm = ""
                        val next = RemovalText.afterRemove(step)
                        if (next == null) onClose() else step = next
                    }
                } finally {
                    working = false
                }
            }
        }
    }
    val checklist = step == RemoveStep.CHECKLIST
    BackHandler(onBack = { if (!working) (if (checklist) onClose else onCancel)() })
    Box(Modifier.fillMaxSize().pointerInput(Unit) { awaitPointerEventScope { while (true) awaitPointerEvent() } }.testTag("remove-device")) {
        GlassBackdropHost(Modifier.fillMaxSize()) { AuroraBackground() }
        Column(Modifier.fillMaxSize().statusBarsPadding()) {
            Row(Modifier.fillMaxWidth().height(64.dp).padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                if (checklist) {
                    Box(Modifier.width(88.dp))
                } else {
                    TextButton(onCancel, enabled = !working) { Text(txt.s(R.string.common_cancel), color = c.accentText) }
                }
                Text(
                    RemovalText.title(step, shown, folder, txt), color = c.text, style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center, modifier = Modifier.weight(1f).semantics { heading() },
                )
                when {
                    checklist -> TextButton(onClose, modifier = Modifier.testTag("remove-device-done")) {
                        Text(txt.s(R.string.common_done), color = c.accentText, fontWeight = FontWeight.SemiBold)
                    }
                    submits -> Button(
                        remove,
                        enabled = canRemove,
                        colors = ButtonDefaults.buttonColors(containerColor = c.danger, contentColor = Color.White),
                        modifier = Modifier.padding(end = 4.dp).testTag("remove-device-confirm"),
                    ) {
                        Text(
                            if (working) txt.s(R.string.sync_removing) else RemovalText.submitLabel(step, folder, txt),
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    else -> Box(Modifier.width(88.dp))
                }
            }
            Column(
                Modifier.fillMaxSize().verticalScroll(rememberScrollState()).navigationBarsPadding().imePadding().padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                when (step) {
                    RemoveStep.STILL -> {
                        if (deviceId in unconfirmed) Body(txt.s(R.string.sync_unconfirmed_detail))
                        Button(
                            { step = RemovalText.afterAnswer(stillHave = true) }, enabled = !busy,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("remove-device-still-have"),
                        ) { Text(txt.s(R.string.sync_still_have_yes)) }
                        Button(
                            { step = RemovalText.afterAnswer(stillHave = false) }, enabled = !busy,
                            colors = ButtonDefaults.buttonColors(containerColor = c.danger, contentColor = Color.White),
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("remove-device-lost"),
                        ) { Text(txt.s(R.string.sync_still_have_no_lost)) }
                    }
                    RemoveStep.PLAIN, RemoveStep.LOST -> {
                        RemovalText.text(step, shown, folder, txt)?.let { Body(it) }
                        RemovalText.hint(step, shown, folder, txt)?.let {
                            Text(it, color = c.secondaryText, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(horizontal = 4.dp))
                        }
                        if (needsPassword) {
                            Body(txt.s(R.string.sync_enter_new_sync_password))
                            Column(Modifier.fillMaxWidth().lgkGroupSurface().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                SecretField(password, { password = it; problem = null }, txt.s(R.string.folder_sync_password), "remove-device-password", ImeAction.Next)
                                SecretField(confirm, { confirm = it; problem = null }, txt.s(R.string.backup_confirm), "remove-device-confirm-field", ImeAction.Done)
                            }
                            // Wi-Fi-only peers that stay take the new key over Wi-Fi (desktop `rotation_plan`).
                            val wifi = membership.lanPeers.filter { !it.revoked && it.deviceId != deviceId && it.deviceId !in membership.members }
                                .map { name(it.deviceId) }
                            Body(RemovalText.keepText(membership.members, setOf(deviceId), unconfirmed, txt.s(R.string.sync_this_device), txt, name, wifi))
                        }
                    }
                    RemoveStep.CHECKLIST -> Column(verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.testTag("remove-device-checklist")) {
                        for (id in RemovalText.checklist(folder)) {
                            Row {
                                Text("•", color = c.secondaryText, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(end = 8.dp))
                                Text(txt.s(id), color = c.text, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                            }
                        }
                    }
                }
                if (!checklist) {
                    (problem ?: error)?.let {
                        Text(it, color = c.danger, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("remove-device-error"))
                    }
                }
            }
        }
    }
}

@Composable
private fun Body(text: String, strong: Boolean = false) {
    Text(
        text, color = LgkTheme.colors.text, style = MaterialTheme.typography.bodyMedium,
        fontWeight = if (strong) FontWeight.SemiBold else null, modifier = Modifier.padding(horizontal = 4.dp),
    )
}

/** A masked password field like the folder join sheet's: password keyboard, no suggestions, no autocorrect. */
@Composable
private fun SecretField(value: String, onChange: (String) -> Unit, label: String, tag: String, ime: ImeAction) {
    val c = LgkTheme.colors
    val monitor = LocalActivityMonitor.current
    BasicTextField(
        value = value,
        onValueChange = { monitor?.textChanged(); onChange(it) },
        textStyle = MaterialTheme.typography.bodyLarge.copy(color = c.text),
        cursorBrush = SolidColor(c.accent),
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Password, imeAction = ime),
        modifier = Modifier.fillMaxWidth().heightIn(min = 32.dp).testTag(tag).semantics { contentDescription = label },
        decorationBox = { inner ->
            Box {
                if (value.isEmpty()) Text(label, color = c.secondaryText, style = MaterialTheme.typography.bodyLarge)
                inner()
            }
        },
    )
}
