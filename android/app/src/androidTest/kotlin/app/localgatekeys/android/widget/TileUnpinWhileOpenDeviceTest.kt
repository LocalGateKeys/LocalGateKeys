package app.localgatekeys.android.widget

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.Configurator
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import app.localgatekeys.android.DeviceTestGate
import app.localgatekeys.android.LgkApp
import app.localgatekeys.android.MainActivity
import app.localgatekeys.android.codes.PinResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/**
 * Pending manual check (docs/PENDING.md, Quick Settings tile): "unpin while the panel is open, then tap: nothing
 * copied". The open panel covers the app, so a hand cannot reach the item's "Show in widget" switch on a phone; this
 * test makes the same call the switch makes (`pinnedCodes.pin`, as `MainActivity` wires it) while the panel is open.
 *
 * It does not create or erase anything. It needs what the person running it prepared: a vault with one pinned code,
 * the tile added to Quick Settings (`cmd statusbar add-tile`), and somebody to answer the system unlock prompt (on an
 * emulator `adb -e emu finger touch 1`) when the test taps Unlock. Without a pinned code it is skipped. The pin is put
 * back at the end. Run it by class name with `-e lgkLive 1`; the unattended suite skips it.
 */
class TileUnpinWhileOpenDeviceTest {
    private val inst = InstrumentationRegistry.getInstrumentation()
    private val device = UiDevice.getInstance(inst)
    private val context: Context = inst.targetContext
    private val app = context.applicationContext as LgkApp
    private val clipboard get() = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager

    private fun log(text: String) = Log.i(TAG, text)

    private fun waitFor(what: String, timeoutMs: Long, check: () -> Boolean) {
        val end = SystemClock.uptimeMillis() + timeoutMs
        while (SystemClock.uptimeMillis() < end) {
            if (check()) return
            SystemClock.sleep(250)
        }
        throw AssertionError("timed out waiting for: $what")
    }

    private fun clipText(): String? {
        var text: String? = null
        inst.runOnMainSync { text = clipboard.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString() }
        return text
    }

    private fun tileTexts(): List<String> =
        device.findObjects(By.pkg("com.android.systemui").clazz("android.widget.Button"))
            .mapNotNull { it.text }.filter { TILE_WORDS.any { w -> it.contains(w) } || it.contains(shownTitle) }

    private var shownTitle = "\u0000"

    @Test fun unpinWhileThePanelIsOpenThenTapCopiesNothing() {
        // Needs a person and a prepared vault; it repins the code and overwrites the clipboard: opt-in only.
        DeviceTestGate.optIn("lgkLive", "live check with a person at the device")
        val pinned = app.pinnedCodes.ids()
        assumeTrue("no pinned code in this vault: nothing to check", pinned.isNotEmpty())
        val id = pinned.first()

        // The vault list animates (the code's countdown), so never wait for an idle screen.
        Configurator.getInstance().setWaitForIdleTimeout(0)
        device.executeShellCommand("cmd statusbar collapse")
        context.startActivity(Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        // The process is new, so the vault is locked: tap Unlock when it shows; the person answers the system prompt.
        waitFor("the vault to be unlocked (answer the system prompt)", 120_000) {
            // Not while the system prompt is up: a tap outside its sheet cancels it.
            if (!device.hasObject(By.pkg("com.android.systemui").text("Use PIN"))) {
                device.findObject(By.pkg(context.packageName).text("Unlock"))?.click()
            }
            SystemClock.sleep(3000)
            val now = System.currentTimeMillis() / 1000
            val deadline = app.vaultLockDeadline()
            deadline != null && now < deadline && app.pinnedCodes.codes(now).all { it.code != null }
        }
        log("vault unlocked; pinned codes readable")
        device.wait(Until.hasObject(By.pkg(context.packageName)), 10_000)
        SystemClock.sleep(1500)

        inst.runOnMainSync { clipboard.setPrimaryClip(ClipData.newPlainText("marker", MARKER)) }
        SystemClock.sleep(500)
        assertEquals("the marker is on the clipboard before the check", MARKER, clipText())

        var restored = false
        try {
            device.executeShellCommand("cmd statusbar expand-settings")
            val shown = device.wait(Until.hasObject(By.textContains("Tap to copy")), 60_000)
            if (!shown) log("tile never showed a title; panel buttons: " +
                device.findObjects(By.pkg("com.android.systemui").clazz("android.widget.Button")).mapNotNull { it.text })
            assertTrue("the tile shows a pinned title (Tap to copy)", shown)
            val before = device.findObjects(By.pkg("com.android.systemui").clazz("android.widget.Button"))
                .mapNotNull { it.text }.first { it.contains("Tap to copy") }
            shownTitle = before.substringBefore(",")
            log("tile before unpin: [$before]")

            // The switch's own call, while the panel is open.
            assertEquals(PinResult.UNPINNED, app.pinnedCodes.pin(id, app.pro.isPro))
            app.codesWidget.request()
            log("unpinned $id while the panel is open; pins now ${app.pinnedCodes.ids().size}")

            val tile = device.findObject(By.pkg("com.android.systemui").textContains("Tap to copy"))
            assertNotNull("the tile still shows the title it had when the panel opened", tile)
            tile.click()
            SystemClock.sleep(3000)
            log("tile after tap: ${tileTexts()}")
            assertFalse("the tile must not say Copied", device.hasObject(By.textContains("Copied")))

            // The clipboard can be read once this app has the focus again (the tap opens the app when nothing is pinned).
            device.executeShellCommand("cmd statusbar collapse")
            context.startActivity(Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            device.wait(Until.hasObject(By.pkg(context.packageName)), 10_000)
            SystemClock.sleep(2000)
            val after = clipText()
            log("clipboard after tap is the marker: ${after == MARKER}; looks like a code: ${after?.matches(Regex("\\d{6,8}")) == true}")
            assertEquals("nothing was copied: the clipboard still holds the marker", MARKER, after)
        } finally {
            if (!app.pinnedCodes.isPinned(id)) {
                restored = app.pinnedCodes.pin(id, app.pro.isPro) == PinResult.PINNED
                app.codesWidget.request()
            }
            log("pin put back: $restored")
            device.executeShellCommand("cmd statusbar collapse")
        }
    }

    private companion object {
        const val TAG = "LGKCHECK"
        const val MARKER = "LGK-MARKER-NOT-A-CODE"
        val TILE_WORDS = listOf("Tap to copy", "Copied", "Copy code", "Locked", "Pin a code", "Unlock to copy")
    }
}
