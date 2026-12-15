package app.localgatekeys.android.unlock

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.ui.unlock.AppPasswordUnlockPanel
import app.localgatekeys.android.ui.unlock.ForgotPasswordLink
import app.localgatekeys.android.ui.unlock.UnlockContent
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

/**
 * The lock screen with the master password (2026-11-28 redesign, as iOS): "Unlock with fingerprint or face" first when
 * the shortcut is on, "or", the password field with its eye, Unlock, and "Forgot master password?" at the bottom.
 */
class AppPasswordUnlockScreenTest {
    @get:Rule val rule = createComposeRule()

    private var biometricTaps = 0
    private val passwords = mutableListOf<String>()
    private var recovering by mutableStateOf(false)

    private fun show(biometric: Boolean) {
        rule.setContent {
            LgkTheme {
                UnlockContent(
                    unlocking = false, errorMessage = null, offersStartFresh = false, onUnlock = {}, onStartFresh = {},
                    passwordPanel = {
                        AppPasswordUnlockPanel(
                            unlocking = false, biometric = biometric,
                            onPassword = { passwords += it }, onBiometric = { biometricTaps++ }, onRecover = { _, _ -> },
                            recovering = recovering, onRecovering = { recovering = it },
                        )
                    },
                    footer = if (recovering) null else ({ ForgotPasswordLink(enabled = true) { recovering = true } }),
                    recovering = recovering,
                )
            }
        }
    }

    @Test fun biometric_first_then_the_password() {
        show(biometric = true)
        rule.onNodeWithText("Welcome back").assertIsDisplayed()
        rule.onNodeWithTag("unlock-biometric").assertIsDisplayed().performClick()
        assertEquals(1, biometricTaps)
        rule.onNodeWithText("or").assertIsDisplayed()
        rule.onNodeWithTag("unlock-app-password-button").assertIsNotEnabled()
        rule.onNodeWithTag("unlock-app-password").performTextInput("Test-Harbour")
        rule.onNodeWithTag("unlock-app-password-button").assertIsEnabled().performClick()
        assertEquals(listOf("Test-Harbour"), passwords)
    }

    @Test fun without_the_shortcut_there_is_no_biometric_button() {
        show(biometric = false)
        rule.onNodeWithTag("unlock-biometric").assertDoesNotExist()
        rule.onNodeWithText("or").assertDoesNotExist()
        rule.onNodeWithTag("unlock-app-password").assertIsDisplayed()
    }

    @Test fun the_eye_shows_and_hides_the_password() {
        show(biometric = true)
        val field = rule.onNodeWithTag("unlock-app-password")
        field.performTextInput("Test-Harbour")
        field.assertTextEquals("•".repeat(12))
        rule.onNodeWithTag("unlock-app-password-eye").performClick()
        field.assertTextEquals("Test-Harbour")
        rule.onNodeWithTag("unlock-app-password-eye").performClick()
        field.assertTextEquals("•".repeat(12))
    }

    @Test fun forgot_opens_the_recovery_form_and_back_returns() {
        show(biometric = true)
        rule.onNodeWithTag("unlock-forgot").performClick()
        rule.onNodeWithTag("unlock-recovery-phrase").assertIsDisplayed()
        rule.onNodeWithTag("unlock-forgot").assertDoesNotExist()
        rule.onNodeWithText("Welcome back").assertDoesNotExist()
        rule.onNodeWithText("Back").performClick()
        rule.onNodeWithTag("unlock-app-password").assertIsDisplayed()
        rule.onNodeWithTag("unlock-forgot").assertIsDisplayed()
    }
}
