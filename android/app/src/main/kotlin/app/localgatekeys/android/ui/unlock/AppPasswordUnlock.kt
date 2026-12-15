package app.localgatekeys.android.ui.unlock
import app.localgatekeys.android.R
import androidx.compose.ui.res.stringResource

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.ui.Alignment
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import app.localgatekeys.android.i18n.rememberTxt
import app.localgatekeys.android.settings.AppPasswordText
import app.localgatekeys.android.ui.theme.LgkTheme

/** A masked password field (no autocorrect, no suggestions, no autofill save). */
@Composable
internal fun AppPasswordField(
    value: String,
    onChange: (String) -> Unit,
    label: String,
    tag: String,
    imeAction: ImeAction = ImeAction.Done,
    onDone: () -> Unit = {},
    /** The field is marked as in error (red outline, and TalkBack says so). */
    isError: Boolean = false,
    /** The lock screen's look: a rounded glass field with the label as a placeholder. */
    glass: Boolean = false,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = if (glass) null else ({ Text(label) }),
        placeholder = if (glass) ({ Text(label) }) else null,
        singleLine = true,
        isError = isError,
        shape = if (glass) GlassFieldShape else OutlinedTextFieldDefaults.shape,
        colors = if (glass) glassFieldColors() else OutlinedTextFieldDefaults.colors(),
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false, imeAction = imeAction),
        keyboardActions = KeyboardActions(onDone = { onDone() }, onGo = { onDone() }),
        modifier = Modifier.fillMaxWidth().then(if (glass) Modifier.heightIn(min = 58.dp) else Modifier).testTag(tag),
    )
}

private val GlassFieldShape = RoundedCornerShape(16.dp)

@Composable
private fun glassFieldColors() = LgkTheme.colors.let { c ->
    OutlinedTextFieldDefaults.colors(
        focusedContainerColor = c.glassFill, unfocusedContainerColor = c.glassFill, errorContainerColor = c.glassFill,
        focusedBorderColor = c.accent, unfocusedBorderColor = c.glassBorder,
        focusedTextColor = c.text, unfocusedTextColor = c.text,
        focusedPlaceholderColor = c.secondaryText, unfocusedPlaceholderColor = c.secondaryText,
        cursorColor = c.accent,
    )
}

/** The master password field on the lock screen (2026-11-28 redesign, as iOS): tall, glass, with a show/hide eye. */
@Composable
private fun UnlockPasswordField(value: String, onChange: (String) -> Unit, isError: Boolean, onGo: () -> Unit) {
    val c = LgkTheme.colors
    var revealed by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        placeholder = { Text(stringResource(R.string.app_password_field), fontSize = 17.sp) },
        singleLine = true,
        isError = isError,
        shape = GlassFieldShape,
        colors = glassFieldColors(),
        textStyle = androidx.compose.ui.text.TextStyle(fontSize = 17.sp),
        visualTransformation = if (revealed) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false, imeAction = ImeAction.Go),
        keyboardActions = KeyboardActions(onGo = { revealed = false; onGo() }, onDone = { revealed = false; onGo() }),
        trailingIcon = {
            IconButton(onClick = { revealed = !revealed }, modifier = Modifier.testTag("unlock-app-password-eye")) {
                Icon(
                    if (revealed) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                    contentDescription = stringResource(if (revealed) R.string.common_hide else R.string.common_reveal),
                    tint = c.secondaryText,
                )
            }
        },
        modifier = Modifier.fillMaxWidth().heightIn(min = 58.dp).testTag("unlock-app-password"),
    )
}

/** The lock screen's main button: a filled capsule. */
@Composable
internal fun UnlockPrimaryButton(text: String, onClick: () -> Unit, enabled: Boolean, tag: String, icon: ImageVector? = null) {
    val c = LgkTheme.colors
    Button(
        onClick = onClick,
        enabled = enabled,
        shape = CircleShape,
        colors = ButtonDefaults.buttonColors(
            containerColor = c.accent, contentColor = Color.White,
            disabledContainerColor = c.accent.copy(alpha = 0.45f), disabledContentColor = Color.White.copy(alpha = 0.7f),
        ),
        modifier = Modifier.fillMaxWidth().heightIn(min = 54.dp).testTag(tag),
    ) { ButtonContent(text, icon) }
}

/** The lock screen's other button: a glass outline capsule. */
@Composable
private fun UnlockOutlineButton(text: String, onClick: () -> Unit, enabled: Boolean, tag: String) {
    val c = LgkTheme.colors
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        shape = CircleShape,
        border = BorderStroke(1.dp, c.glassBorder),
        colors = ButtonDefaults.outlinedButtonColors(
            containerColor = c.glassFill, contentColor = c.accentText,
            disabledContainerColor = c.glassFill.copy(alpha = c.glassFill.alpha * 0.5f), disabledContentColor = c.accentText.copy(alpha = 0.45f),
        ),
        modifier = Modifier.fillMaxWidth().heightIn(min = 54.dp).testTag(tag),
    ) { ButtonContent(text, null) }
}

@Composable
private fun ButtonContent(text: String, icon: ImageVector?) {
    if (icon != null) {
        Icon(icon, contentDescription = null, modifier = Modifier.size(22.dp))
        Spacer(Modifier.width(8.dp))
    }
    Text(text, fontSize = 17.sp, fontWeight = androidx.compose.ui.text.font.FontWeight.SemiBold)
}

/** "or" between the biometric button and the password field. */
@Composable
private fun OrDivider() {
    val c = LgkTheme.colors
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(vertical = 4.dp)) {
        HorizontalDivider(Modifier.weight(1f), color = c.glassBorder)
        Text(stringResource(R.string.unlock_or), color = c.secondaryText, fontSize = 13.sp, modifier = Modifier.padding(horizontal = 12.dp))
        HorizontalDivider(Modifier.weight(1f), color = c.glassBorder)
    }
}

/**
 * Task 7: the unlock screen's master password part. 2026-11-28 redesign (as iOS): "Unlock with fingerprint or face" is
 * the main button when the shortcut is set up, then "or", the password field with a show/hide eye, and Unlock.
 * [recovering] shows the recovery form (24 words + a new password, checked like Settings); the screen draws "Forgot
 * master password?" at the bottom. The typed text lives only in this composition and is cleared after each try.
 */
@Composable
fun AppPasswordUnlockPanel(
    unlocking: Boolean,
    /** The last unlock error, shown under the field (and in the recovery form) in the error colour. */
    error: String? = null,
    biometric: Boolean,
    onPassword: (String) -> Unit,
    onBiometric: () -> Unit,
    onRecover: (phrase: String, newPassword: String) -> Unit,
    recovering: Boolean,
    onRecovering: (Boolean) -> Unit,
    /** Task 9: the key file row and the YubiKey prompt, under the password field. */
    factorRows: (@Composable () -> Unit)? = null,
) {
    val c = LgkTheme.colors
    val appPw = AppPasswordText(rememberTxt())
    var password by remember { mutableStateOf("") }
    var phrase by remember { mutableStateOf("") }
    var newPassword by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var problem by remember { mutableStateOf<String?>(null) }
    Column(
        Modifier.fillMaxWidth().padding(horizontal = 24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        if (!recovering) {
            val submit = {
                if (password.isNotEmpty() && !unlocking) {
                    onPassword(password)
                    password = ""
                }
            }
            if (biometric) {
                UnlockPrimaryButton(
                    stringResource(R.string.app_password_biometric), onBiometric, !unlocking, "unlock-biometric", Icons.Filled.Fingerprint,
                )
                OrDivider()
            }
            UnlockPasswordField(password, { password = it }, isError = error != null, onGo = submit)
            if (error != null) UnlockError(error, Modifier.padding(horizontal = 0.dp))
            factorRows?.invoke()
            val unlockText = stringResource(R.string.unlock_button)
            val canUnlock = !unlocking && password.isNotEmpty()
            if (biometric) UnlockOutlineButton(unlockText, submit, canUnlock, "unlock-app-password-button")
            else UnlockPrimaryButton(unlockText, submit, canUnlock, "unlock-app-password-button")
        } else {
            Text(stringResource(R.string.app_password_recover_blurb), color = c.secondaryText)
            OutlinedTextField(
                value = phrase,
                onValueChange = { phrase = it },
                placeholder = { Text(stringResource(R.string.unlock_recovery_phrase_hint)) },
                shape = GlassFieldShape,
                colors = glassFieldColors(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password, capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false,
                ),
                modifier = Modifier.fillMaxWidth().heightIn(min = 96.dp).testTag("unlock-recovery-phrase"),
            )
            AppPasswordField(newPassword, { newPassword = it; problem = null }, stringResource(R.string.app_password_new), "unlock-recovery-new", ImeAction.Next, glass = true)
            AppPasswordField(confirm, { confirm = it; problem = null }, stringResource(R.string.app_password_confirm_new), "unlock-recovery-confirm", glass = true)
            (problem ?: error)?.let { UnlockError(it) }
            UnlockPrimaryButton(
                stringResource(R.string.app_password_unlock_and_set),
                onClick = {
                    val p = appPw.problem(newPassword, confirm)
                    if (p != null) {
                        problem = p
                    } else {
                        onRecover(phrase, newPassword)
                        phrase = ""; newPassword = ""; confirm = ""
                    }
                },
                enabled = !unlocking && phrase.isNotBlank() && newPassword.isNotEmpty(),
                tag = "unlock-recovery-button",
            )
            TextButton(onClick = { onRecovering(false); problem = null }, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.common_back), color = c.accentText)
            }
        }
    }
}
