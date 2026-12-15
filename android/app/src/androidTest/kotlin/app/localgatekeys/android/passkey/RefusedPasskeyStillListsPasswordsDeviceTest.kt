package app.localgatekeys.android.passkey

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.util.Log
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.PublicKeyCredentialEntry
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.Configurator
import androidx.test.uiautomator.UiDevice
import app.localgatekeys.android.LgkApp
import app.localgatekeys.android.MainActivity
import app.localgatekeys.android.unlock.AppLockModel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import kotlinx.coroutines.launch

/**
 * Pending check (docs/PENDING.md, Android 14+): a sign-in that sends passkey + password options where the passkey's
 * rpId is refused still lists vault passwords. No caller app exists on the emulator, so this test calls the provider's
 * own [ProviderEntries.begin] with the request Credential Manager would hand it: Chrome (a privileged browser, with its
 * real signing certificate) on https://fakeshop.example, asking for a password and for a passkey of rpId
 * "elsewhere.example" (not the page's domain, so refused).
 *
 * Needs what the person running it prepared: a vault with a login for fakeshop.example, Chrome installed, and a PIN
 * master password as instrumentation argument `password`. Skipped otherwise.
 * Run it by class name only; it is not meant for the unattended suite.
 */
class RefusedPasskeyStillListsPasswordsDeviceTest {
    private val inst = InstrumentationRegistry.getInstrumentation()
    private val device = UiDevice.getInstance(inst)
    private val context: Context = inst.targetContext
    private val app = context.applicationContext as LgkApp

    /** Instrumentation argument `password`: the master password of the throwaway vault. */
    private fun unlock() {
        inst.runOnMainSync { app.lock } // created lazily, and it observes the process lifecycle (main thread only)
        if (app.lock.state.value == AppLockModel.State.UNLOCKED) return
        val password = InstrumentationRegistry.getArguments().getString("password") ?: error("pass -e password <master password>")
        // The lock model observes the process lifecycle: unlock from the main thread, as the unlock screen does.
        app.appScope.launch(kotlinx.coroutines.Dispatchers.Main) { app.lock.unlockWithPassword(password) }
        val end = SystemClock.uptimeMillis() + 60_000
        while (SystemClock.uptimeMillis() < end && app.lock.state.value != AppLockModel.State.UNLOCKED) SystemClock.sleep(250)
        assertEquals("vault unlocked", AppLockModel.State.UNLOCKED, app.lock.state.value)
    }

    @Test fun refusedPasskeyRpIdStillListsPasswords() {
        assumeTrue("live check: pass -e lgkLive 1", InstrumentationRegistry.getArguments().getString("lgkLive") == "1")
        assumeTrue("Android 14+ only", Build.VERSION.SDK_INT >= 34)
        val chrome = try {
            context.packageManager.getPackageInfo("com.android.chrome", PackageManager.GET_SIGNING_CERTIFICATES)
        } catch (e: PackageManager.NameNotFoundException) {
            null
        }
        assumeTrue("Chrome is not installed", chrome?.signingInfo != null)
        unlock()

        val info = CallingAppInfo("com.android.chrome", chrome!!.signingInfo!!, "https://fakeshop.example/")
        val password = BeginGetPasswordOption(emptySet(), Bundle(), "password")
        val requestJson = """{"challenge":"AAAAAAAAAAAAAAAAAAAAAA","rpId":"elsewhere.example","allowCredentials":[],"userVerification":"required"}"""
        val passkey = BeginGetPublicKeyCredentialOption(Bundle(), "passkey", requestJson, ByteArray(32))

        val alone = ProviderEntries.begin(context, app, BeginGetCredentialRequest(listOf(password), info))
        val both = ProviderEntries.begin(context, app, BeginGetCredentialRequest(listOf(passkey, password), info))
        val aloneNames = alone.credentialEntries.filterIsInstance<PasswordCredentialEntry>().map { it.username.toString() }
        val bothNames = both.credentialEntries.filterIsInstance<PasswordCredentialEntry>().map { it.username.toString() }
        Log.i("LGKCHECK", "password only: $aloneNames; passkey(refused)+password: $bothNames; passkeys: " +
            both.credentialEntries.filterIsInstance<PublicKeyCredentialEntry>().size)
        assumeTrue("no vault login for fakeshop.example: nothing to compare", aloneNames.isNotEmpty())
        assertEquals("the refused passkey removes no password", aloneNames, bothNames)
        assertTrue("no passkey offered for a refused rpId", both.credentialEntries.none { it is PublicKeyCredentialEntry })
    }
}
