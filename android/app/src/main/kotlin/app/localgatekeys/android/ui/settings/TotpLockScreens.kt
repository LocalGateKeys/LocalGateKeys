package app.localgatekeys.android.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import app.localgatekeys.android.R
import app.localgatekeys.android.detail.SystemClipboardSink
import app.localgatekeys.android.i18n.Txt
import app.localgatekeys.android.i18n.rememberTxt
import app.localgatekeys.android.settings.AppSettings
import app.localgatekeys.android.settings.TotpUnlockTime
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.ui.unlock.AppPasswordField
import app.localgatekeys.android.vault.TotpEnableResult
import app.localgatekeys.android.vault.TotpLockVault
import app.localgatekeys.android.vault.TotpLockVaultException
import app.localgatekeys.android.vault.TotpScope
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.totp.TotpLock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The 2FA lock's messages (spec 2026-12-02); never names a password, a recovery code or a secret. */
object TotpLockText {
    /** [recovering]: the recovery dialog, where a wrong try means the recovery code (as on iPhone). */
    fun message(e: Throwable, t: Txt, recovering: Boolean = false): String {
        if (recovering && (e as? TotpLockVaultException)?.kind == TotpLockVaultException.Kind.WRONG_PASSWORD) {
            val wait = e.waitSeconds
            val wrong = t.s(R.string.totp_lock_err_wrong_recovery)
            return if (wait > 0) wrong + " " + t.s(R.string.totp_lock_err_wait, wait) else wrong
        }
        return messageFor(e, t)
    }

    private fun messageFor(e: Throwable, t: Txt): String = when ((e as? TotpLockVaultException)?.kind) {
        TotpLockVaultException.Kind.TOO_SHORT -> t.s(R.string.totp_lock_err_short)
        TotpLockVaultException.Kind.MISMATCH -> t.s(R.string.totp_lock_err_mismatch)
        TotpLockVaultException.Kind.SAME_AS_MASTER -> t.s(R.string.totp_lock_err_master)
        TotpLockVaultException.Kind.WRONG_PASSWORD -> {
            val wait = (e as TotpLockVaultException).waitSeconds
            if (wait > 0) t.s(R.string.totp_lock_err_wrong) + " " + t.s(R.string.totp_lock_err_wait, wait) else t.s(R.string.totp_lock_err_wrong)
        }
        TotpLockVaultException.Kind.THROTTLED -> t.s(R.string.totp_lock_err_wait, (e as TotpLockVaultException).waitSeconds)
        TotpLockVaultException.Kind.LOCKED -> t.s(R.string.totp_lock_needs_unlock)
        TotpLockVaultException.Kind.SAVE_FAILED -> t.s(R.string.totp_lock_err_save)
        TotpLockVaultException.Kind.RECOVERY_FORMAT -> t.s(R.string.totp_lock_err_recovery_format)
        TotpLockVaultException.Kind.NO_RECOVERY -> t.s(R.string.totp_lock_err_no_recovery)
        TotpLockVaultException.Kind.NOT_OWNER -> t.s(R.string.totp_lock_err_not_owner)
        TotpLockVaultException.Kind.SHARE_MULTI -> t.s(R.string.totp_lock_share_multi)
        TotpLockVaultException.Kind.ALREADY_ON, TotpLockVaultException.Kind.NOT_ON, null -> t.s(R.string.totp_lock_err_generic)
    }
}

/**
 * The 2FA password prompt the detail screen, the codes, Settings and the share screen share: one password, Unlock.
 * The prompt is for [scope], or for the lock that seals [record]'s 2FA setup key (a shared collection's lock names the
 * collection). Runs off the main thread (Argon2id); [onUnlocked] once codes are open. Nothing shows without a vault.
 */
@Composable
internal fun TotpUnlockDialog(
    onDismiss: () -> Unit,
    record: Map<String, JsonValue>? = null,
    scope: TotpScope? = null,
    onUnlocked: () -> Unit,
) {
    val c = LgkTheme.colors
    val txt = rememberTxt()
    val coroutines = rememberCoroutineScope()
    var password by remember { mutableStateOf("") }
    var problem by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var target by remember { mutableStateOf(scope) }
    var name by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(record, scope) {
        val vault = TotpLockVault.current ?: return@LaunchedEffect
        val resolved = scope ?: try {
            withContext(Dispatchers.IO) { vault.unlockScopeFor(record?.let { TotpLock.totpOf(it) }) }
        } catch (e: Exception) {
            TotpScope.Personal
        }
        target = resolved
        name = (resolved as? TotpScope.Share)?.let { s -> try { withContext(Dispatchers.IO) { vault.collectionName(s.collectionId) } } catch (e: Exception) { null } }
    }
    fun submit() {
        val vault = TotpLockVault.current ?: return onDismiss()
        if (busy || password.isEmpty()) return
        busy = true
        val s = target ?: TotpScope.Personal
        coroutines.launch {
            problem = try {
                withContext(Dispatchers.Default) { vault.unlock(s, password) }
                null
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                TotpLockText.message(e, txt)
            }
            password = ""
            busy = false
            if (problem == null) onUnlocked()
        }
    }
    val title = if (target is TotpScope.Share) {
        stringResource(R.string.totp_lock_unlock_share_title, name ?: "")
    } else {
        stringResource(R.string.totp_lock_unlock_title)
    }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(title, modifier = Modifier.testTag("totp-unlock-title")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                AppPasswordField(password, { password = it; problem = null }, stringResource(R.string.totp_lock_password), "totp-unlock-password", onDone = { submit() }, isError = problem != null)
                if (busy) CircularProgressIndicator()
                problem?.let { Text(it, color = c.danger, modifier = Modifier.testTag("totp-unlock-problem")) }
            }
        },
        confirmButton = {
            TextButton(enabled = !busy && password.isNotEmpty(), onClick = { submit() }, modifier = Modifier.testTag("totp-unlock-confirm")) {
                Text(stringResource(R.string.totp_lock_unlock_button), color = c.accentText)
            }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text(stringResource(R.string.common_cancel), color = c.accentText) } },
    )
}

/** "2FA locked" with an Unlock button (opens [TotpUnlockDialog] for [record]'s lock); never a code. */
@Composable
internal fun TotpLockedRow(
    modifier: Modifier = Modifier,
    record: Map<String, JsonValue>? = null,
    /** The lock to ask for (the editor knows it); null: the one sealing [record]. */
    scope: TotpScope? = null,
    onUnlocked: () -> Unit,
) {
    val c = LgkTheme.colors
    var asking by remember { mutableStateOf(false) }
    Row(modifier.testTag("totp-locked"), verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(R.string.totp_locked), color = c.secondaryText, modifier = Modifier.weight(1f))
        TextButton({ asking = true }, modifier = Modifier.testTag("totp-locked-unlock")) {
            Text(stringResource(R.string.totp_lock_unlock_button), color = c.accentText)
        }
    }
    if (asking) TotpUnlockDialog(onDismiss = { asking = false }, record = record, scope = scope) {
        asking = false
        onUnlocked()
    }
}

/** What [TotpLockControls] shows for one scope. */
private data class ScopeView(
    val enabled: Boolean,
    val unlocked: Boolean,
    /** Personal, or the owner of a shared collection: may turn on / off, change, recover. */
    val manages: Boolean,
    val recovery: Boolean,
    val footer: String,
    /** A locked share's plain items the owner can still lock. */
    val plain: Int = 0,
)

/**
 * Settings > Lock & security > "Lock 2FA codes with a separate password" (spec 2026-12-02 sections 2 and 7): turn on
 * (the recovery code is shown once), the unlock time, Unlock / Lock 2FA now, change the password, the recovery code,
 * turn off and "Forgot 2FA password" (the recovery code sets a new one; removing the locked secrets is the last
 * resort). Every change rewrites the records through the store, so it syncs.
 */
@Composable
internal fun TotpLockSection(settings: AppSettings, titled: Boolean = true) = TotpLockControls(TotpScope.Personal, settings, titled)

/**
 * A shared collection's share screen (section 8): the owner locks the collection's 2FA codes with their own password
 * (and manages it); a member unlocks them. Nothing shows while no vault is open.
 */
@Composable
fun TotpShareLockSection(collectionId: String) = TotpLockControls(TotpScope.Share(collectionId), null)

@Composable
private fun TotpLockControls(scope: TotpScope, settings: AppSettings?, titled: Boolean = true) {
    val vault = TotpLockVault.current ?: return
    val txt = rememberTxt()
    val share = scope as? TotpScope.Share
    var view by remember { mutableStateOf<ScopeView?>(null) }
    var reload by remember { mutableIntStateOf(0) }
    var dialog by remember { mutableStateOf<String?>(null) }
    var message by remember { mutableStateOf<String?>(null) }
    // The recovery code on screen lives in memory until dismissed (never in saved state), so a rotation keeps it.
    val shown = app.localgatekeys.android.vault.ShownRecoveryCodes.codes
    val code = shown[scope.stateKey]
    var time by remember { mutableStateOf(settings?.totpUnlockTime ?: TotpUnlockTime.FIVE_MINUTES) }
    LaunchedEffect(vault, reload) {
        view = try {
            withContext(Dispatchers.IO) {
                if (share == null) {
                    val s = vault.status()
                    val footer = when {
                        !s.enabled -> txt.s(R.string.totp_lock_footer_off)
                        s.mixed -> txt.s(R.string.totp_lock_mixed)
                        s.unlocked -> txt.s(R.string.totp_lock_status_unlocked)
                        else -> txt.s(R.string.totp_lock_status_locked)
                    }.let {
                        // Section 8: shared items without a share lock; their collection's share settings lock them.
                        if (s.sharedPlain > 0) it + "\n\n" + txt.plural(R.plurals.totp_lock_shared_plain, s.sharedPlain, s.sharedPlain) else it
                    }
                    ScopeView(s.enabled, s.unlocked, manages = true, recovery = s.recovery, footer = footer)
                } else {
                    val s = vault.shareStatus(share.collectionId)
                    val footer = when {
                        !s.enabled && s.owner -> txt.s(R.string.totp_lock_share_footer_off)
                        !s.enabled -> null
                        !s.owner -> txt.s(R.string.totp_lock_share_member)
                        s.unlocked -> txt.s(R.string.totp_lock_status_unlocked)
                        else -> txt.s(R.string.totp_lock_status_locked)
                    }?.let {
                        if (s.enabled && s.plain > 0) it + "\n\n" + txt.plural(R.plurals.totp_lock_share_plain, s.plain, s.plain) else it
                    }
                    // A member sees nothing until the owner turns the lock on.
                    footer?.let { ScopeView(s.enabled, s.unlocked, manages = s.owner, recovery = s.recovery, footer = it, plain = s.plain) }
                }
            }
        } catch (e: Exception) {
            null
        }
    }
    val s = view ?: return
    val title = stringResource(if (share == null) R.string.totp_lock_section else R.string.totp_lock_share_section)
    val tag = if (share == null) "settings-totp" else "share-totp"
    Section(title.takeIf { titled }, footer = message ?: s.footer, tag = if (share == null) "settings-totp-lock" else "share-totp-lock") {
        if (!s.enabled) {
            val label = stringResource(if (share == null) R.string.totp_lock_turn_on else R.string.totp_lock_share_turn_on)
            RowButton(label, if (share == null) "settings-totp-lock-on" else "share-totp-lock-on", divider = false) { dialog = "on" }
        } else {
            var first = true
            fun divider(): Boolean = !first.also { first = false }
            if (settings != null) {
                TimePicker(time, divider = divider()) {
                    settings.totpUnlockTime = it
                    time = it
                    app.localgatekeys.android.vault.TotpLockState.shared.retime(it)
                    reload++
                }
            }
            if (s.unlocked) {
                RowButton(stringResource(R.string.totp_lock_lock_now), "$tag-lock-now", divider = divider()) {
                    if (share == null) vault.lockNow() else vault.shareLockNow(share.collectionId)
                    message = null
                    reload++
                }
            } else {
                RowButton(stringResource(R.string.totp_lock_unlock), if (share == null) "settings-totp-unlock" else "share-totp-unlock", divider = divider()) { dialog = "unlock" }
            }
            if (s.manages) {
                if (share != null && s.unlocked && s.plain > 0) {
                    RowButton(stringResource(R.string.totp_lock_share_seal_plain), "share-totp-seal-plain", divider = divider()) { dialog = "seal" }
                }
                RowButton(stringResource(R.string.totp_lock_change), "$tag-change", divider = divider()) { dialog = "change" }
                RowButton(
                    stringResource(if (s.recovery) R.string.totp_lock_recovery_new else R.string.totp_lock_recovery_create),
                    "$tag-recovery-new", divider = divider(),
                ) { dialog = "newcode" }
                RowButton(stringResource(R.string.totp_lock_turn_off), "$tag-off", divider = divider()) { dialog = "off" }
                RowButton(stringResource(R.string.totp_lock_forgot), "$tag-forgot", destructive = true, divider = divider()) {
                    dialog = if (s.recovery) "recover" else if (share == null) "forgot" else "recover"
                }
            }
        }
    }
    val done: (String) -> Unit = { text -> dialog = null; message = text; reload++ }
    val turnedOn: (TotpEnableResult) -> Unit = { r -> dialog = null; shown[scope.stateKey] = r.recoveryCode; message = txt.s(R.string.totp_lock_turned_on); reload++ }
    when (dialog) {
        "unlock" -> TotpUnlockDialog(onDismiss = { dialog = null }, scope = scope) { dialog = null; message = null; reload++ }
        "on" -> PasswordsDialog(
            title = stringResource(if (share == null) R.string.totp_lock_section else R.string.totp_lock_share_turn_on),
            note = (if (share == null) stringResource(R.string.totp_lock_warning) + "\n\n" else stringResource(R.string.totp_lock_share_footer_off) + "\n\n") +
                stringResource(R.string.totp_lock_no_recovery),
            labels = listOf(stringResource(R.string.totp_lock_password), stringResource(R.string.totp_lock_confirm)),
            confirm = stringResource(R.string.totp_lock_turn_on), tag = "totp-on",
            withTime = settings != null, initialTime = time,
            onDismiss = { dialog = null },
        ) { values, chosen ->
            if (settings != null) {
                settings.totpUnlockTime = chosen
                time = chosen
            }
            val r = withContext(Dispatchers.Default) {
                if (share == null) vault.enable(values[0], values[1]) else vault.shareEnable(share.collectionId, values[0], values[1])
            }
            turnedOn(r)
        }
        "change" -> PasswordsDialog(
            title = stringResource(R.string.totp_lock_change), note = null,
            labels = listOf(stringResource(R.string.totp_lock_current), stringResource(R.string.totp_lock_new), stringResource(R.string.totp_lock_confirm)),
            confirm = stringResource(R.string.totp_lock_change), tag = "totp-change", onDismiss = { dialog = null },
        ) { values, _ ->
            withContext(Dispatchers.Default) {
                if (share == null) vault.change(values[0], values[1], values[2]) else vault.shareChange(share.collectionId, values[0], values[1], values[2])
            }
            done(txt.s(R.string.totp_lock_changed))
        }
        "off" -> PasswordsDialog(
            title = stringResource(R.string.totp_lock_turn_off), note = stringResource(R.string.totp_lock_turn_off_text),
            labels = listOf(stringResource(R.string.totp_lock_password)),
            confirm = stringResource(R.string.totp_lock_turn_off), tag = "totp-off", onDismiss = { dialog = null },
        ) { values, _ ->
            withContext(Dispatchers.Default) { if (share == null) vault.disable(values[0]) else vault.shareDisable(share.collectionId, values[0]) }
            done(txt.s(R.string.totp_lock_turned_off))
        }
        "recover" -> RecoverDialog(
            onDismiss = { dialog = null },
            onNoCode = if (share == null) ({ dialog = "forgot" }) else null,
        ) { typed, new, confirm ->
            withContext(Dispatchers.Default) {
                if (share == null) vault.recover(typed, new, confirm) else vault.shareRecover(share.collectionId, typed, new, confirm)
            }
            done(txt.s(R.string.totp_lock_recovered))
        }
        "newcode" -> ConfirmDialog(
            title = stringResource(if (s.recovery) R.string.totp_lock_recovery_new else R.string.totp_lock_recovery_create),
            text = stringResource(if (s.recovery) R.string.totp_lock_recovery_new_text else R.string.totp_lock_recovery_create_text),
            confirm = stringResource(if (s.recovery) R.string.totp_lock_recovery_new else R.string.totp_lock_recovery_create),
            tag = "totp-newcode", onDismiss = { dialog = null },
        ) {
            val fresh = withContext(Dispatchers.Default) {
                if (share == null) vault.newRecoveryCode() else vault.shareNewRecoveryCode(share.collectionId)
            }
            dialog = null
            shown[scope.stateKey] = fresh
            message = null
            reload++
        }
        "seal" -> ConfirmDialog(
            title = stringResource(R.string.totp_lock_share_seal_plain), text = txt.plural(R.plurals.totp_lock_share_plain, s.plain, s.plain),
            confirm = stringResource(R.string.totp_lock_share_seal_plain), tag = "totp-seal", onDismiss = { dialog = null },
        ) {
            withContext(Dispatchers.Default) { vault.shareSealPlain(share!!.collectionId) }
            done(txt.s(R.string.totp_lock_status_unlocked))
        }
        "forgot" -> ForgotDialog(onDismiss = { dialog = null }) {
            withContext(Dispatchers.Default) { vault.forget() }
            done(txt.s(R.string.totp_lock_removed))
        }
    }
    code?.let { c -> RecoveryCodeDialog(c) { shown.remove(scope.stateKey) } }
}

/**
 * Section 7: the recovery code, shown once (turn on, a new code). Copy puts it on the clipboard as sensitive; Done
 * needs "I saved my recovery code" ticked. The code is never stored by the app outside the sealed `lock`.
 */
@Composable
private fun RecoveryCodeDialog(code: String, onDone: () -> Unit) {
    val c = LgkTheme.colors
    val context = LocalContext.current
    var saved by remember { mutableStateOf(false) }
    var copied by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = {},
        title = { Text(stringResource(R.string.totp_lock_recovery_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(stringResource(R.string.totp_lock_recovery_text), color = c.secondaryText)
                SelectionContainer {
                    // Shown as five space-separated groups, so lines wrap only between groups; Copy keeps the hyphen form.
                    Text(code.replace('-', ' '), color = c.text, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.titleMedium, modifier = Modifier.testTag("totp-recovery-code"))
                }
                TextButton({
                    // The app's one secret clipboard: cleared after the copy time and at lock, like every other copy.
                    runCatching {
                        val shared = (context.applicationContext as? app.localgatekeys.android.LgkApp)?.clipboard
                        if (shared != null) shared.copy(code) else SystemClipboardSink.of(context).set(code, sensitive = true)
                    }
                    copied = true
                }, modifier = Modifier.testTag("totp-recovery-copy")) {
                    Text(stringResource(if (copied) R.string.totp_lock_recovery_copied else R.string.totp_lock_recovery_copy), color = c.accentText)
                }
                // The whole row ticks the box, not just the small checkbox.
                Row(
                    Modifier.toggleable(value = saved, role = Role.Checkbox, onValueChange = { saved = it }).testTag("totp-recovery-saved"),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Checkbox(saved, null)
                    Text(stringResource(R.string.totp_lock_recovery_saved), color = c.text)
                }
            }
        },
        confirmButton = {
            TextButton(enabled = saved, onClick = onDone, modifier = Modifier.testTag("totp-recovery-done")) {
                // An explicit colour would hide the disabled look: dim it until the box is ticked.
                Text(stringResource(R.string.common_done), color = if (saved) c.accentText else c.secondaryText)
            }
        },
    )
}

/** Forgot the 2FA password: the recovery code and a new password; [onNoCode] (personal) leads to removing the keys. */
@Composable
private fun RecoverDialog(onDismiss: () -> Unit, onNoCode: (() -> Unit)?, submit: suspend (String, String, String) -> Unit) {
    val c = LgkTheme.colors
    val txt = rememberTxt()
    val scope = rememberCoroutineScope()
    var typed by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var problem by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(stringResource(R.string.totp_lock_forgot)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.totp_lock_recover_text), color = c.secondaryText)
                OutlinedTextField(
                    typed, { typed = it; problem = null }, singleLine = true, label = { Text(stringResource(R.string.totp_lock_recovery_code)) },
                    modifier = Modifier.fillMaxWidth().testTag("totp-recover-code"),
                )
                AppPasswordField(new, { new = it; problem = null }, stringResource(R.string.totp_lock_new), "totp-recover-field-0")
                AppPasswordField(confirm, { confirm = it; problem = null }, stringResource(R.string.totp_lock_confirm), "totp-recover-field-1")
                if (busy) CircularProgressIndicator()
                problem?.let { Text(it, color = c.danger, modifier = Modifier.testTag("totp-recover-problem")) }
                if (onNoCode != null) {
                    TextButton(enabled = !busy, onClick = onNoCode, modifier = Modifier.testTag("totp-recover-no-code")) {
                        Text(stringResource(R.string.totp_lock_recover_no_code), color = c.danger)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy && typed.isNotBlank() && new.isNotEmpty() && confirm.isNotEmpty(),
                onClick = {
                    busy = true
                    scope.launch {
                        problem = try {
                            submit(typed, new, confirm)
                            null
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            TotpLockText.message(e, txt, recovering = true)
                        }
                        new = ""
                        confirm = ""
                        if (problem == null) typed = ""
                        busy = false
                    }
                },
                modifier = Modifier.testTag("totp-recover-confirm"),
            ) { Text(stringResource(R.string.totp_lock_recover_button), color = c.accentText) }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text(txt.s(R.string.common_cancel), color = c.accentText) } },
    )
}

/** A confirm-or-cancel dialog whose [submit] runs off the main thread and shows its error. */
@Composable
private fun ConfirmDialog(title: String, text: String, confirm: String, tag: String, onDismiss: () -> Unit, submit: suspend () -> Unit) {
    val c = LgkTheme.colors
    val txt = rememberTxt()
    val scope = rememberCoroutineScope()
    var problem by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(text, color = c.secondaryText)
                if (busy) CircularProgressIndicator()
                problem?.let { Text(it, color = c.danger, modifier = Modifier.testTag("$tag-problem")) }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy,
                onClick = {
                    busy = true
                    scope.launch {
                        problem = try {
                            submit()
                            null
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            TotpLockText.message(e, txt)
                        }
                        busy = false
                    }
                },
                modifier = Modifier.testTag("$tag-confirm"),
            ) { Text(confirm, color = c.accentText) }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text(txt.s(R.string.common_cancel), color = c.accentText) } },
    )
}

@Composable
private fun TimePicker(selected: TotpUnlockTime, divider: Boolean = true, onPick: (TotpUnlockTime) -> Unit) {
    val txt = rememberTxt()
    val c = LgkTheme.colors
    var open by remember { mutableStateOf(false) }
    Box(Modifier.fillMaxWidth()) {
        RowButton(
            stringResource(R.string.common_label_value, stringResource(R.string.totp_lock_time_picker), selected.label(txt)),
            "settings-totp-time", divider = divider,
        ) { open = true }
        DropdownMenu(open, onDismissRequest = { open = false }) {
            for (t in TotpUnlockTime.entries) {
                DropdownMenuItem(text = { Text(t.label(txt), color = c.text) }, onClick = { open = false; onPick(t) })
            }
        }
    }
}

/** Password fields ([labels]), optionally the unlock time; [submit] throws to show its message, returns when done. */
@Composable
private fun PasswordsDialog(
    title: String,
    note: String?,
    labels: List<String>,
    confirm: String,
    tag: String,
    withTime: Boolean = false,
    initialTime: TotpUnlockTime = TotpUnlockTime.FIVE_MINUTES,
    onDismiss: () -> Unit,
    submit: suspend (List<String>, TotpUnlockTime) -> Unit,
) {
    val c = LgkTheme.colors
    val txt = rememberTxt()
    val scope = rememberCoroutineScope()
    var values by remember { mutableStateOf(List(labels.size) { "" }) }
    var time by remember { mutableStateOf(initialTime) }
    var problem by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                note?.let { Text(it, color = c.secondaryText, modifier = Modifier.testTag("$tag-note")) }
                labels.forEachIndexed { i, label ->
                    AppPasswordField(values[i], { v -> values = values.toMutableList().also { it[i] = v }; problem = null }, label, "$tag-field-$i")
                }
                if (withTime) TimePicker(time, divider = false) { time = it }
                if (busy) CircularProgressIndicator()
                problem?.let { Text(it, color = c.danger, modifier = Modifier.testTag("$tag-problem")) }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy && values.all { it.isNotEmpty() },
                onClick = {
                    busy = true
                    scope.launch {
                        problem = try {
                            submit(values, time)
                            null
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            TotpLockText.message(e, txt)
                        }
                        values = List(labels.size) { "" }
                        busy = false
                    }
                },
                modifier = Modifier.testTag("$tag-confirm"),
            ) { Text(confirm, color = c.accentText) }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text(txt.s(R.string.common_cancel), color = c.accentText) } },
    )
}

/** "Remove 2FA secrets" (last resort): the word shown must be typed before anything is removed (it cannot be undone). */
@Composable
private fun ForgotDialog(onDismiss: () -> Unit, submit: suspend () -> Unit) {
    val c = LgkTheme.colors
    val txt = rememberTxt()
    val scope = rememberCoroutineScope()
    val word = stringResource(R.string.totp_lock_forgot_word)
    var typed by remember { mutableStateOf("") }
    var problem by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(stringResource(R.string.totp_lock_forgot_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.totp_lock_forgot_text, word), color = c.secondaryText)
                OutlinedTextField(typed, { typed = it; problem = null }, singleLine = true, modifier = Modifier.fillMaxWidth().padding(top = 4.dp).testTag("totp-forgot-word"))
                if (busy) CircularProgressIndicator()
                problem?.let { Text(it, color = c.danger) }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy && typed.trim() == word,
                onClick = {
                    busy = true
                    scope.launch {
                        problem = try {
                            submit()
                            null
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            TotpLockText.message(e, txt)
                        }
                        busy = false
                    }
                },
                modifier = Modifier.testTag("totp-forgot-confirm"),
            ) { Text(stringResource(R.string.totp_lock_remove), color = c.danger) }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text(txt.s(R.string.common_cancel), color = c.accentText) } },
    )
}
