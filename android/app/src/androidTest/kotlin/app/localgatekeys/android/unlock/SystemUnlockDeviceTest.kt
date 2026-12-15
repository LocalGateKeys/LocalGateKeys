package app.localgatekeys.android.unlock

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import app.localgatekeys.android.DeviceTestGate
import app.localgatekeys.android.LgkApp
import app.localgatekeys.android.MainActivity
import app.localgatekeys.android.unlock.AppLockModel.State
import app.localgatekeys.android.vault.KeystoreVaultKey
import app.localgatekeys.core.crypto.AppPasswordRecord
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeFalse
import org.junit.Before
import org.junit.Test

/**
 * The real first run and the unlocks after it, on the debug app's own vault paths.
 *
 * Since "New installs: no fingerprint / Face ID prompt before Create your master password" (VaultOpener
 * `newVaultNeedsPassword`), a new install asks for NO system prompt: the new local key stays in memory for the one-time
 * setup screen and nothing is written for it until the master password file is. This test proves that on a device that
 * HAS a screen lock (the old first run prompted for it there): no system credential window, no Keystore key and no
 * `vault-key.bin`; a first run left half way writes nothing, so the next start is a first run again with a new key;
 * the master password set through the app's own controller then opens the same vault, with no system prompt, also
 * after the screen lock is removed (the vault no longer depends on it).
 *
 * Sets PIN 1234 itself (refuses to run on a device that already has a screen lock) and removes it afterwards.
 * Erased before and after: runs on an emulator, or on a phone only with `-e lgkErase 1`.
 */
class SystemUnlockDeviceTest {
    private val inst = InstrumentationRegistry.getInstrumentation()
    private val device = UiDevice.getInstance(inst)
    private val context: Context = inst.targetContext
    private val app = context.applicationContext as LgkApp
    private var pinSet = false
    /** The test passed its assumption and owns the debug app's vault until tearDown. */
    private var owned = false

    private fun keyguardSecure() = (context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager).isDeviceSecure

    private fun erase() = runBlocking {
        VaultEraser(app.dirs, KeystoreVaultKey.production(context), app.settings, appPassword = app.appPasswordLock).erase()
    }

    @Before fun setUp() {
        // Erases the installed debug app's vault: never on a person's phone unless they ask for it.
        DeviceTestGate.emulatorOrOptIn("lgkErase", "erases the debug app's vault")
        assumeFalse("this device already has a screen lock: not touching it", keyguardSecure())
        owned = true
        device.executeShellCommand("locksettings set-pin $PIN")
        pinSet = true
        waitFor("screen lock set") { keyguardSecure() }
        device.wakeUp()
        // An earlier test in this process may have left the lock model open (SETUP shows the master-password setup
        // fields, which are EditTexts of ours): start from LOCKED.
        inst.runOnMainSync { app.lock.lock() }
        erase()
    }

    @After fun tearDown() {
        try {
            if (owned) {
                inst.runOnMainSync { app.lock.lock() }
                erase()
            }
        } finally {
            if (pinSet) device.executeShellCommand("locksettings clear --old $PIN")
            device.pressHome()
        }
    }

    @Test fun first_run_opens_setup_without_a_prompt_then_the_master_password_opens() {
        assertTrue("the app requires the master password", app.lock.setupPending())
        context.startActivity(Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        device.wait(Until.hasObject(By.pkg(context.packageName)), 10_000)
        // First run: the activity start may already have begun it; asking again while one is in flight returns at once.
        inst.runOnMainSync { app.appScope.launch { app.lock.unlock() } }
        waitFor("vault opened for setup (first run)", ::lockDetail) { app.lock.state.value == State.SETUP }
        assertNoSystemPrompt()
        assertNull("SETUP serves no vault", app.lock.vault.value)
        assertFalse("no vault-key.bin before the master password", app.dirs.wrappedKey.exists())
        assertFalse("no Keystore key before the master password", KeystoreVaultKey.production(context).exists())
        val first = app.lock.setupVault.value
        assertNotNull(first)
        assertEquals(0L, first!!.store.load().revision)
        val k1 = first.localKey.copyOf()

        // Setup left half way: locking zeroes the held key, and since nothing was written for it, the next start is a
        // first run again, still without a prompt, with a NEW local key.
        inst.runOnMainSync { app.lock.lock() }
        assertNull(app.lock.setupVault.value)
        assertTrue("lock zeroed the key copy", first.localKey.all { it == 0.toByte() })
        assertFalse(app.dirs.wrappedKey.exists())
        inst.runOnMainSync { app.appScope.launch { app.lock.unlock() } }
        waitFor("vault opened for setup (second first run)", ::lockDetail) { app.lock.state.value == State.SETUP }
        assertNoSystemPrompt()
        val second = app.lock.setupVault.value!!
        assertFalse("a first run left half way keeps no key", k1.contentEquals(second.localKey))
        assertFalse(KeystoreVaultKey.production(context).exists())
        val k2 = second.localKey.copyOf()

        // The setup screen's two steps through the app's own controller (the same calls its seams make).
        runBlocking {
            val created = app.appPassword.prepare(second.localKey.copyOf(), AppPasswordRecord.passwordBytes(PASSWORD))
            app.appPassword.commit(created, second.localKey.copyOf(), biometric = false)
        }
        inst.runOnMainSync { app.lock.masterPasswordSet() }
        assertEquals(State.UNLOCKED, app.lock.state.value)
        assertFalse("setup done", app.lock.setupPending())
        assertFalse(app.dirs.wrappedKey.exists())
        assertFalse(KeystoreVaultKey.production(context).exists())

        // The next start: no fingerprint shortcut was chosen, so no prompt at all; the password field is the way in.
        inst.runOnMainSync { app.lock.lock() }
        inst.runOnMainSync { app.appScope.launch { app.lock.unlock() } }
        waitFor("asked for the master password", ::lockDetail) { app.lock.state.value == State.LOCKED && app.lock.needsPassword.value }
        assertNoSystemPrompt()
        runBlocking(kotlinx.coroutines.Dispatchers.Main) { app.lock.unlockWithPassword(PASSWORD) }
        waitFor("opened with the master password", ::lockDetail) { app.lock.state.value == State.UNLOCKED }
        assertArrayEquals("the same vault key", k2, app.lock.vault.value!!.localKey)

        // The screen lock is removed: the vault does not depend on it any more and still opens with the password.
        inst.runOnMainSync { app.lock.lock() }
        device.executeShellCommand("locksettings clear --old $PIN")
        pinSet = false
        waitFor("screen lock removed") { !keyguardSecure() }
        runBlocking(kotlinx.coroutines.Dispatchers.Main) { app.lock.unlockWithPassword(PASSWORD) }
        waitFor("opened with the master password, no screen lock", ::lockDetail) { app.lock.state.value == State.UNLOCKED }
        assertArrayEquals(k2, app.lock.vault.value!!.localKey)
        Log.i(TAG, "first run without a prompt, then the master password (API ${Build.VERSION.SDK_INT})")
    }

    /** No system credential window (SystemUI on API 30+, Settings on API 29) shows up within a few seconds. */
    private fun assertNoSystemPrompt() {
        val field = device.wait(Until.findObject(By.clazz("android.widget.EditText").pkg(SYSTEM_CREDENTIAL_PKG)), 3_000)
        assertNull("a system credential prompt appeared in ${field?.applicationPackage}", field)
    }

    private fun waitFor(what: String, detail: () -> String = { "" }, condition: () -> Boolean) {
        val deadline = SystemClock.uptimeMillis() + 20_000
        while (!condition()) {
            if (SystemClock.uptimeMillis() > deadline) fail("timed out: $what ${detail()}")
            SystemClock.sleep(100)
        }
    }

    private fun lockDetail() = "(state ${app.lock.state.value}, error ${app.lock.errorMessage.value})"

    private companion object {
        const val PIN = "1234"
        const val PASSWORD = "first run test password"
        const val TAG = "SystemUnlockDeviceTest"
        val SYSTEM_CREDENTIAL_PKG: java.util.regex.Pattern = java.util.regex.Pattern.compile("""com\.android\.(systemui|settings)""")
    }
}
