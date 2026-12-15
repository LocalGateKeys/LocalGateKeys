package app.localgatekeys.android.ui.settings

import app.localgatekeys.android.i18n.Txt
import androidx.compose.ui.res.stringResource
import app.localgatekeys.android.R
import app.localgatekeys.android.i18n.rememberTxt
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import app.localgatekeys.android.ui.theme.AuroraBackground
import app.localgatekeys.android.ui.theme.GlassBackdropHost
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.draw.shadow
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.Image
import app.localgatekeys.android.settings.AppPasswordSeams
import app.localgatekeys.android.settings.AppPasswordText
import app.localgatekeys.android.ui.recovery.EmergencyKitPrint
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.ui.unlock.AppPasswordField
import app.localgatekeys.android.unlock.AppLockModel
import app.localgatekeys.core.crypto.AppPasswordRecord
import app.localgatekeys.core.primitives.SystemRandomSource
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

/** What a failed app-password action says (never the password). */
private fun failure(e: Exception, t: Txt): String = AppLockModel.message(e, t) ?: t.s(R.string.error_cancelled)

/**
 * Settings > Security > Master password: the fingerprint-or-face shortcut switch (set up at the end of the master
 * password setup when the phone has a biometric; turned off or on again here),
 * Change master password and the blank recovery kit. There is no off switch: the master password is required.
 * [refresh] bumps when another Security section changed something.
 */
@Composable
internal fun AppPasswordSection(seams: AppPasswordSeams, refresh: Int) {
    val txt = rememberTxt()
    val context = LocalContext.current
    val appPw = AppPasswordText(rememberTxt())
    val scope = rememberCoroutineScope()
    var on by remember { mutableStateOf(false) }
    var bio by remember { mutableStateOf(false) }
    var changing by remember { mutableStateOf(false) }
    // Recovery words: ask (password) -> shown, or none kept -> make new (password again) -> shown.
    var wordsAsk by remember { mutableStateOf(false) }
    var wordsNone by remember { mutableStateOf(false) }
    var wordsNew by remember { mutableStateOf(false) }
    var shownWords by remember { mutableStateOf<List<String>?>(null) }
    var message by remember { mutableStateOf<String?>(null) }
    var reload by remember { mutableIntStateOf(0) }
    LaunchedEffect(refresh, reload) {
        on = seams.isOn()
        bio = on && seams.biometricOn()
    }
    if (!on) return
    Section(appPw.section, footer = message ?: appPw.footerOn, tag = "settings-app-password") {
        if (seams.biometricAvailable() || bio) {
            Toggle(appPw.biometricToggle, bio) { want ->
                scope.launch {
                    message = try {
                        seams.setBiometric(want); null
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        failure(e, txt)
                    }
                    reload++
                }
            }
        }
        RowButton(appPw.change, "settings-app-password-change") { changing = true }
        RowButton(txt.s(R.string.recovery_words_button), "settings-recovery-words") { wordsAsk = true }
        RowButton(txt.s(R.string.recovery_words_new), "settings-recovery-words-new") { wordsNew = true }
        RowButton(txt.s(R.string.kit_print_blank), "settings-app-password-kit") { EmergencyKitPrint.print(context, txt, null) }
    }
    if (changing) {
        PasswordDialog(
            title = appPw.change,
            text = txt.s(R.string.app_password_change_text),
            confirmLabel = txt.s(R.string.common_change),
            withNew = true,
            onDismiss = { changing = false },
        ) { current, new ->
            try {
                seams.change(current, new); changing = false; message = txt.s(R.string.app_password_changed); null
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                failure(e, txt)
            }
        }
    }
    if (wordsAsk) {
        PasswordDialog(
            title = txt.s(R.string.recovery_words_button),
            text = txt.s(R.string.recovery_words_ask),
            confirmLabel = txt.s(R.string.recovery_words_show_button),
            withNew = false,
            onDismiss = { wordsAsk = false },
        ) { current, _ ->
            try {
                val phrase = seams.words(current)
                wordsAsk = false
                if (phrase == null) wordsNone = true else shownWords = phrase.split(" ")
                null
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                failure(e, txt)
            }
        }
    }
    if (wordsNone) {
        AlertDialog(
            onDismissRequest = { wordsNone = false },
            title = { Text(txt.s(R.string.recovery_words_button)) },
            text = { Text(txt.s(R.string.recovery_words_none)) },
            confirmButton = {
                TextButton(onClick = { wordsNone = false; wordsNew = true }, modifier = Modifier.testTag("recovery-words-none-make")) {
                    Text(txt.s(R.string.recovery_words_make_button), color = LgkTheme.colors.accentText)
                }
            },
            dismissButton = { TextButton(onClick = { wordsNone = false }) { Text(txt.s(R.string.common_cancel), color = LgkTheme.colors.accentText) } },
        )
    }
    if (wordsNew) {
        PasswordDialog(
            title = txt.s(R.string.recovery_words_new),
            text = txt.s(R.string.recovery_words_new_ask),
            confirmLabel = txt.s(R.string.recovery_words_make_button),
            withNew = false,
            onDismiss = { wordsNew = false },
        ) { current, _ ->
            try {
                shownWords = seams.newWords(current).split(" "); wordsNew = false; null
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                failure(e, txt)
            }
        }
    }
    shownWords?.let { words ->
        // The words live only in this dialog's state and go when it closes.
        AlertDialog(
            onDismissRequest = { shownWords = null },
            title = { Text(stringResource(R.string.app_password_phrase_title)) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(txt.s(R.string.recovery_words_show), color = LgkTheme.colors.text)
                    Text(
                        words.mapIndexed { i, w -> "${i + 1}. $w" }.chunked(3).joinToString("\n") { it.joinToString("    ") },
                        color = LgkTheme.colors.text, fontFamily = FontFamily.Monospace,
                        modifier = Modifier.testTag("recovery-words-list"),
                    )
                    TextButton(onClick = { EmergencyKitPrint.print(context, txt, words) }, modifier = Modifier.testTag("recovery-words-print")) {
                        Text(txt.s(R.string.kit_print_with_phrase), color = LgkTheme.colors.accentText)
                    }
                }
            },
            confirmButton = { TextButton(onClick = { shownWords = null }) { Text(txt.s(R.string.common_close), color = LgkTheme.colors.accentText) } },
        )
    }
}

/** The current password (and with [withNew] a new one twice). [submit] returns the problem to show, null when done. */
@Composable
private fun PasswordDialog(
    title: String,
    text: String,
    confirmLabel: String,
    withNew: Boolean,
    onDismiss: () -> Unit,
    submit: suspend (current: String, new: String) -> String?,
) {
    val c = LgkTheme.colors
    val txt = rememberTxt()
    val appPw = AppPasswordText(txt)
    val scope = rememberCoroutineScope()
    var current by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var problem by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(text)
                AppPasswordField(current, { current = it; problem = null }, stringResource(R.string.app_password_current), "app-password-current")
                if (withNew) {
                    AppPasswordField(new, { new = it; problem = null }, stringResource(R.string.app_password_new), "app-password-new")
                    AppPasswordField(confirm, { confirm = it; problem = null }, stringResource(R.string.app_password_confirm_new), "app-password-confirm")
                    if (new.isNotEmpty()) Text(stringResource(R.string.backup_strength, appPw.label(new)), color = c.secondaryText)
                }
                if (busy) CircularProgressIndicator()
                problem?.let { Text(it, color = c.danger) }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy && current.isNotEmpty(),
                onClick = {
                    if (withNew) appPw.problem(new, confirm)?.let { problem = it; return@TextButton }
                    busy = true
                    scope.launch {
                        problem = submit(current, new)
                        current = ""
                        busy = false
                    }
                },
            ) { Text(confirmLabel, color = c.accentText) }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text(stringResource(R.string.common_cancel), color = c.accentText) } },
    )
}

/**
 * The one-time "Create your master password" screen (required: no Cancel, no Skip). Shown by MainActivity while the lock
 * model holds the vault in SETUP: on a new install right after the vault is made, and on an install from before the
 * master password after the first unlock the old way. The password twice with the strength check, the 24 words, three
 * of them typed back, then the password file is written and checked ([AppPasswordSeams.commit]); until then nothing
 * changes on disk and the old unlock keeps working. Last, when the phone has a strong biometric, the fingerprint-or-face
 * shortcut is turned on when the first page's switch is on (on by default, one prompt; a cancel or failure leaves it off, Settings can change it).
 * [newInstall] picks the first page's wording; [onDone] opens the vault. [phrase]: the print allowance and the memory
 * that an earlier, unfinished setup already showed a phrase (gap fix 2026-11-18).
 */
@Composable
internal fun MasterPasswordSetup(
    seams: AppPasswordSeams,
    newInstall: Boolean,
    onDone: () -> Unit,
    phrase: SetupPhraseSeams = SetupPhraseSeams(),
) {
    val c = LgkTheme.colors
    val txt = rememberTxt()
    val context = LocalContext.current
    val appPw = AppPasswordText(txt)
    val scope = rememberCoroutineScope()
    var step by remember { mutableIntStateOf(0) }
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var created by remember { mutableStateOf<AppPasswordRecord.Created?>(null) }
    var problem by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    // The fingerprint-or-face switch under the password fields, as on the Mac (on by default); the last page uses it.
    val offerBiometric = remember { seams.biometricAvailable() }
    var useBiometric by rememberSaveable { mutableStateOf(true) }
    // Recreated after the password was already set (rotation on the last page): straight to the last page.
    LaunchedEffect(seams) { if (seams.isOn()) step = 3 }
    // A phrase shown before (an earlier setup that locked or was closed, or Back to the first page) is void now: the
    // phrase page says so, so nobody keeps a printed or written phrase that does not open this vault. Once per phrase.
    var earlierVoid by remember { mutableStateOf(false) }
    LaunchedEffect(created) {
        if (created == null) return@LaunchedEffect
        earlierVoid = phrase.earlierShown()
        phrase.shown(true)
    }
    // Back goes one step back (never past the first page, and not once the password is set).
    BackHandler(enabled = !busy && step == 1) { problem = null; step = 0 }
    Box(Modifier.fillMaxSize().testTag("master-password-setup")) {
        GlassBackdropHost(Modifier.fillMaxSize()) { AuroraBackground() }
        Column(
            Modifier.fillMaxSize().systemBarsPadding().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // The brand header, as on the unlock screen: logo and name at the top, the setup below it.
            Column(
                Modifier.fillMaxWidth().padding(top = 32.dp, bottom = 20.dp).testTag("setup-brand"),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Image(
                    painterResource(R.drawable.brand_mark), contentDescription = null,
                    modifier = Modifier.size(80.dp)
                        .shadow(16.dp, RoundedCornerShape(18.dp), ambientColor = Color.Black.copy(alpha = 0.25f), spotColor = Color.Black.copy(alpha = 0.25f)),
                )
                Text("LocalGateKeys", color = c.text, fontSize = 26.sp, fontWeight = FontWeight.Bold)
            }
            Text(
                stringResource(if (step == 3) R.string.master_password_done_title else R.string.master_password_create_title),
                color = c.text, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold,
                modifier = Modifier.semantics { heading() }.testTag("master-password-title"),
            )
            when (step) {
                0 -> {
                    Text(
                        stringResource(if (newInstall) R.string.master_password_new_text else R.string.master_password_upgrade_text),
                        color = c.text,
                    )
                    AppPasswordField(password, { password = it; problem = null }, stringResource(R.string.app_password_field), "setup-password", ImeAction.Next)
                    AppPasswordField(confirm, { confirm = it; problem = null }, stringResource(R.string.app_password_confirm), "setup-confirm")
                    if (password.isNotEmpty()) Text(stringResource(R.string.backup_strength, appPw.label(password)), color = c.secondaryText)
                    if (offerBiometric) {
                        Row(
                            Modifier.fillMaxWidth().toggleable(value = useBiometric, role = Role.Switch, onValueChange = { useBiometric = it })
                                .testTag("setup-biometric-toggle"),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(stringResource(R.string.app_password_biometric), color = c.text, modifier = Modifier.weight(1f))
                            Switch(checked = useBiometric, onCheckedChange = null)
                        }
                    }
                    Text(stringResource(R.string.master_password_separate_note), color = c.secondaryText)
                    Next(txt.s(R.string.common_continue), enabled = !busy) {
                        val p = appPw.problem(password, confirm)
                        if (p != null) { problem = p; return@Next }
                        busy = true
                        scope.launch {
                            try {
                                created = seams.prepare(password)
                                password = ""; confirm = ""
                                step = 1
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Exception) {
                                problem = failure(e, txt)
                            } finally {
                                busy = false
                            }
                        }
                    }
                }
                1 -> {
                    // Leaving this page ends a print allowance that never left the app.
                    DisposableEffect(Unit) { onDispose { phrase.pageLeft() } }
                    Text(stringResource(R.string.app_password_phrase_title), color = c.text, style = MaterialTheme.typography.titleMedium)
                    if (earlierVoid) {
                        Text(
                            stringResource(R.string.master_password_new_phrase_note), color = c.danger, fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }.testTag("setup-phrase-replaced"),
                        )
                    }
                    Text(appPw.phraseWarning, color = c.danger)
                    val words = created?.phrase?.split(" ").orEmpty()
                    Text(
                        words.mapIndexed { i, w -> "${i + 1}. $w" }.chunked(3).joinToString("\n") { it.joinToString("    ") },
                        color = c.text,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier.testTag("setup-phrase"),
                    )
                    // The words go straight to the print job; nothing is stored, and the adapter drops them when it finishes.
                    TextButton(
                        onClick = {
                            // The print screen stops the app: that one trip must not lock the setup (a new phrase would
                            // then replace the one being printed).
                            phrase.willPrint()
                            EmergencyKitPrint.print(context, txt, words)
                        },
                        modifier = Modifier.fillMaxWidth().testTag("setup-print-kit"),
                    ) { Text(txt.s(R.string.kit_print_with_phrase), color = c.accentText) }
                    // No words typed back (owner UX 2026-11-27): saving the words sets the password.
                    Next(txt.s(R.string.app_password_wrote_down), enabled = !busy) {
                        val made = created ?: return@Next
                        busy = true
                        scope.launch {
                            try {
                                // The password alone first; the fingerprint shortcut is the last page's own step.
                                seams.commit(made, false)
                                // This phrase is the vault's now: a later setup (after an erase) starts clean.
                                phrase.shown(false)
                                created = null
                                step = 3
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Exception) {
                                problem = failure(e, txt)
                            } finally {
                                busy = false
                            }
                        }
                    }
                }
                else -> {
                    val turnOn = offerBiometric && useBiometric
                    Text(stringResource(R.string.master_password_done_text), color = c.text)
                    Text(
                        stringResource(if (turnOn) R.string.master_password_biometric_next else R.string.master_password_biometric_later),
                        color = c.secondaryText,
                    )
                    Next(txt.s(R.string.common_continue), enabled = !busy) {
                        if (!turnOn) { onDone(); return@Next }
                        busy = true
                        scope.launch {
                            // The fingerprint-or-face shortcut is on by default: one prompt. A cancel, no biometric or
                            // any failure leaves it off without a message; the master password is never undone for it.
                            try {
                                seams.setBiometric(true)
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Exception) {
                                // off; Settings > Security can turn it on later
                            } finally {
                                busy = false
                            }
                            onDone()
                        }
                    }
                }
            }
            if (busy) CircularProgressIndicator()
            problem?.let {
                Text(
                    it, color = c.danger,
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Assertive }.testTag("master-password-problem"),
                )
            }
        }
    }
}

/**
 * The setup screen's phrase hooks (MainActivity: the lock model and [app.localgatekeys.android.settings.AppSettings]).
 * [willPrint] before the print screen opens; [pageLeft] when the phrase page goes away; [earlierShown] / [shown]: an
 * unfinished setup already showed a phrase (kept across a lock or a restart of the app).
 */
internal class SetupPhraseSeams(
    val willPrint: () -> Unit = {},
    val pageLeft: () -> Unit = {},
    val earlierShown: () -> Boolean = { false },
    val shown: (Boolean) -> Unit = {},
)

@Composable
private fun Next(label: String, enabled: Boolean = true, onClick: () -> Unit) {
    val c = LgkTheme.colors
    Button(
        onClick = onClick,
        enabled = enabled,
        colors = ButtonDefaults.buttonColors(containerColor = c.accent, contentColor = Color.White),
        modifier = Modifier.fillMaxWidth().testTag("setup-next"),
    ) { Text(label, modifier = Modifier.padding(vertical = 6.dp)) }
}
