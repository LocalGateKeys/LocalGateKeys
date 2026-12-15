package app.localgatekeys.android.ui.unlock
import androidx.compose.ui.res.stringResource

import app.localgatekeys.android.i18n.rememberTxt
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.Checkbox
import androidx.compose.runtime.mutableStateOf
import app.localgatekeys.android.R
import app.localgatekeys.android.unlock.AppLockModel
import app.localgatekeys.android.unlock.KeyFileRef
import app.localgatekeys.android.unlock.OpenKeyFile
import app.localgatekeys.core.crypto.FactorKind
import app.localgatekeys.android.ui.theme.AuroraBackground
import app.localgatekeys.android.ui.theme.LgkTheme

/** The unlock screen for [model]; [onUnlock] and [onStartFresh] launch the model's suspend calls. */
@Composable
fun UnlockScreen(
    model: AppLockModel,
    onUnlock: () -> Unit,
    onStartFresh: () -> Unit,
    onPassword: (String) -> Unit = {},
    onRecover: (String, String) -> Unit = { _, _ -> },
    biometricShortcut: () -> Boolean = { false },
    /** Task 9: a picked key file's name (no grant is persisted here: only after it worked); null: no picker here. */
    describeKeyFile: ((uri: android.net.Uri) -> KeyFileRef)? = null,
) {
    val needsPassword by model.needsPassword.collectAsStateWithLifecycle()
    val factorSpecs by model.factorSpecs.collectAsStateWithLifecycle()
    val keyFile by model.keyFile.collectAsStateWithLifecycle()
    val yubiKeyPrompt by model.yubiKeyPrompt.collectAsStateWithLifecycle()
    // Follows Settings: with "Don't remember" the box is not offered and nothing is remembered.
    val canRemember = model.remembersKeyFile()
    var rememberKeyFile by rememberSaveable { mutableStateOf(canRemember) }
    val picker = rememberLauncherForActivityResult(OpenKeyFile()) { uri ->
        val describe = describeKeyFile
        if (uri != null && describe != null) model.chooseKeyFile(describe(uri), rememberKeyFile && canRemember)
    }
    val state by model.state.collectAsStateWithLifecycle()
    val errorMessage by model.errorMessage.collectAsStateWithLifecycle()
    val offersStartFresh by model.offersStartFresh.collectAsStateWithLifecycle()
    // "Forgot master password?": the recovery form replaces the password field.
    var recovering by rememberSaveable { mutableStateOf(false) }
    val unlocking = state == AppLockModel.State.UNLOCKING
    UnlockContent(
        unlocking = state == AppLockModel.State.UNLOCKING,
        errorMessage = errorMessage,
        offersStartFresh = offersStartFresh,
        onUnlock = onUnlock,
        onStartFresh = onStartFresh,
        passwordPanel = if (!needsPassword) null else {
            {
                AppPasswordUnlockPanel(
                    unlocking = state == AppLockModel.State.UNLOCKING,
                    error = errorMessage,
                    biometric = biometricShortcut(),
                    onPassword = onPassword,
                    onBiometric = onUnlock,
                    onRecover = onRecover,
                    recovering = recovering,
                    onRecovering = { recovering = it },
                    factorRows = if (factorSpecs.isEmpty()) null else {
                        {
                            FactorUnlockRows(
                                needsKeyFile = factorSpecs.any { it.kind == FactorKind.KEYFILE },
                                keyFile = keyFile,
                                remember = rememberKeyFile,
                                onRemember = if (canRemember) ({ rememberKeyFile = it }) else null,
                                canPick = describeKeyFile != null && state != AppLockModel.State.UNLOCKING,
                                onPick = {
                                    model.willOpenLockedPicker()
                                    picker.launch(arrayOf("*/*"))
                                },
                                yubiKeyPrompt = yubiKeyPrompt,
                                onCancelYubiKey = { model.cancelYubiKey() },
                            )
                        }
                    },
                )
            }
        },
        footer = if (!needsPassword || recovering) null else {
            { ForgotPasswordLink(enabled = !unlocking) { recovering = true } }
        },
        recovering = needsPassword && recovering,
    )
}

/**
 * Port of `ios/App/Unlock/UnlockView.swift`: aurora, brand mark, title, the last error, "Start fresh anyway" when
 * offered (two confirmations), and the Unlock button. Both buttons are disabled while unlocking.
 */
@Composable
fun UnlockContent(
    unlocking: Boolean,
    errorMessage: String?,
    offersStartFresh: Boolean,
    onUnlock: () -> Unit,
    onStartFresh: () -> Unit,
    /** Task 7: shown instead of the Unlock button while the master password is needed (it shows the error itself). */
    passwordPanel: (@Composable () -> Unit)? = null,
    /** At the bottom of the screen: "Forgot master password?". */
    footer: (@Composable () -> Unit)? = null,
    /** The recovery form is open: no "Welcome back" above it (as iOS). */
    recovering: Boolean = false,
) {
    val txt = rememberTxt()
    val colors = LgkTheme.colors
    // "Start fresh anyway": 0 none, 1 first confirmation, 2 second.
    var freshStep by rememberSaveable { mutableIntStateOf(0) }
    BoxWithConstraints(Modifier.fillMaxSize()) {
        AuroraBackground()
        // Measured inside the system bars and the keyboard, so "Forgot master password?" at the bottom stays on screen.
        BoxWithConstraints(Modifier.fillMaxSize().systemBarsPadding().imePadding()) {
        // Landscape, the largest font or the keyboard: the logo and tagline go and everything scrolls, so the field and
        // the Unlock button stay reachable (audit M1).
        val compact = maxHeight < 560.dp
        val minHeight = maxHeight
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        ) {
            // 2026-11-28 redesign (as iOS): the controls sit under the title instead of in the middle, and "Forgot
            // master password?" stays at the bottom.
            Column(
                Modifier.fillMaxWidth().heightIn(min = minHeight).padding(top = if (compact) 16.dp else 40.dp, bottom = 16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                if (!compact) {
                    Image(
                        painterResource(R.drawable.brand_mark),
                        contentDescription = null,
                        modifier = Modifier
                            .size(84.dp)
                            .shadow(16.dp, RoundedCornerShape(20.dp), ambientColor = Color.Black.copy(alpha = 0.25f), spotColor = Color.Black.copy(alpha = 0.25f))
                            .testTag("brandMark"),
                    )
                    Spacer(Modifier.height(16.dp))
                }
                Text(
                    "LocalGateKeys", color = colors.text, fontSize = if (compact) 22.sp else 28.sp, fontWeight = FontWeight.Bold,
                    modifier = Modifier.semantics { heading() },
                )
                if (!compact && !recovering) {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        // With the password: the welcome-back line (as iOS); otherwise the Windows tagline (unlock.tagline).
                        stringResource(if (passwordPanel != null) R.string.unlock_welcome_back else R.string.unlock_tagline),
                        color = colors.secondaryText,
                        fontSize = 15.sp,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.padding(horizontal = 32.dp),
                    )
                }
                // With the password panel the error shows under the password field (the panel draws it).
                if (errorMessage != null && passwordPanel == null) {
                    Spacer(Modifier.height(16.dp))
                    UnlockError(errorMessage)
                }
                if (offersStartFresh) {
                    Spacer(Modifier.height(8.dp))
                    TextButton(onClick = { freshStep = 1 }, enabled = !unlocking) {
                        Text(stringResource(R.string.unlock_start_fresh_anyway), color = if (unlocking) colors.secondaryText else colors.danger)
                    }
                }
                Spacer(Modifier.height(if (compact) 16.dp else 32.dp))
                if (passwordPanel != null) {
                    passwordPanel()
                } else Box(Modifier.padding(horizontal = 24.dp)) {
                    UnlockPrimaryButton(stringResource(R.string.unlock_button), onUnlock, !unlocking, "unlock-button", Icons.Filled.Lock)
                }
                Spacer(Modifier.weight(1f).heightIn(min = 24.dp))
                footer?.invoke()
            }
        }
        }
    }
    if (freshStep == 1) {
        AlertDialog(
            onDismissRequest = { freshStep = 0 },
            text = { Text(txt.s(AppLockModel.START_FRESH_CONFIRM_1)) },
            confirmButton = { TextButton(onClick = { freshStep = 2 }) { Text(stringResource(R.string.unlock_start_fresh), color = colors.danger) } },
            dismissButton = { TextButton(onClick = { freshStep = 0 }) { Text(stringResource(R.string.common_cancel)) } },
        )
    }
    if (freshStep == 2) {
        AlertDialog(
            onDismissRequest = { freshStep = 0 },
            text = { Text(txt.s(AppLockModel.START_FRESH_CONFIRM_2)) },
            confirmButton = {
                TextButton(onClick = {
                    freshStep = 0
                    onStartFresh()
                }) { Text(stringResource(R.string.unlock_start_fresh_now), color = colors.danger) }
            },
            dismissButton = { TextButton(onClick = { freshStep = 0 }) { Text(stringResource(R.string.common_cancel)) } },
        )
    }
}

/** "Forgot master password?" at the bottom of the lock screen: opens the recovery form. */
@Composable
internal fun ForgotPasswordLink(enabled: Boolean, onClick: () -> Unit) {
    TextButton(onClick = onClick, enabled = enabled, modifier = Modifier.testTag("unlock-forgot")) {
        Text(stringResource(R.string.app_password_forgot), color = LgkTheme.colors.accentText, fontSize = 15.sp)
    }
}

/**
 * An unlock error: the error colour, announced by TalkBack as soon as it appears (audit H4), next to what it is about.
 */
@Composable
internal fun UnlockError(message: String, modifier: Modifier = Modifier) {
    Text(
        message,
        color = LgkTheme.colors.danger,
        fontSize = 16.sp,
        textAlign = TextAlign.Center,
        modifier = modifier.fillMaxWidth().padding(horizontal = 32.dp)
            .semantics { liveRegion = LiveRegionMode.Assertive }
            .testTag("unlock-error"),
    )
}

/**
 * Task 9: under the master password field, the key file ("Key file: name" or "No key file chosen", Choose key file… and
 * Remember this key file on this phone) and, while a YubiKey is awaited, what to do with it and Cancel.
 */
@Composable
private fun FactorUnlockRows(
    needsKeyFile: Boolean,
    keyFile: KeyFileRef?,
    remember: Boolean,
    /** Null with "Don't remember" (no box). */
    onRemember: ((Boolean) -> Unit)?,
    canPick: Boolean,
    onPick: () -> Unit,
    yubiKeyPrompt: AppLockModel.YubiKeyPrompt?,
    onCancelYubiKey: () -> Unit,
) {
    val colors = LgkTheme.colors
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        if (needsKeyFile) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    if (keyFile != null) stringResource(R.string.factors_prompt_keyfile, keyFile.name) else stringResource(R.string.factors_prompt_no_keyfile),
                    color = colors.secondaryText,
                    modifier = Modifier.weight(1f).testTag("unlock-keyfile-name"),
                )
                TextButton(onClick = onPick, enabled = canPick, modifier = Modifier.testTag("unlock-keyfile-choose")) {
                    Text(stringResource(R.string.factors_prompt_choose), color = colors.accentText)
                }
            }
            if (onRemember != null) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = remember, onCheckedChange = onRemember, modifier = Modifier.testTag("unlock-keyfile-remember"))
                    Text(stringResource(R.string.factors_prompt_remember), color = colors.secondaryText)
                }
            }
        }
        if (yubiKeyPrompt != null) {
            Text(
                if (yubiKeyPrompt.again) stringResource(R.string.factors_yubikey_removed)
                else stringResource(R.string.factors_prompt_yubikey, yubiKeyPrompt.slot),
                color = colors.text,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth().testTag("unlock-yubikey-prompt"),
            )
            TextButton(onClick = onCancelYubiKey, modifier = Modifier.fillMaxWidth().testTag("unlock-yubikey-cancel")) {
                Text(stringResource(R.string.common_cancel), color = colors.accentText)
            }
        }
    }
}
