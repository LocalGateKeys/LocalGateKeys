package app.localgatekeys.android.unlock

import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import app.localgatekeys.android.DeviceTestGate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Ruling 21: the real `ACTION_SCREEN_OFF` receiver reports the screen turning off, and nothing after [stop]. */
class ScreenOffReceiverTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val watcher = ScreenOffReceiver(instrumentation.targetContext)

    private fun shell(cmd: String) {
        val pfd: ParcelFileDescriptor = instrumentation.uiAutomation.executeShellCommand(cmd)
        ParcelFileDescriptor.AutoCloseInputStream(pfd).use { it.readBytes() }
    }

    private val keyguard get() = instrumentation.targetContext.getSystemService(android.app.KeyguardManager::class.java)

    /**
     * The PIN typed to clear the lock screen: `-e lgkTestPin <pin>`, else on an emulator the test PIN (1234, the one
     * `SystemUnlockDeviceTest` and the README use). Never guessed on a real phone: a wrong PIN there counts as a failed
     * unlock attempt (lockout, or a wipe-after-failures policy).
     */
    private val testPin: String? = DeviceTestGate.arg("lgkTestPin") ?: if (DeviceTestGate.isEmulator) EMULATOR_PIN else null

    /** Wakes the screen and clears the lock screen. Turning the screen off locks a device that has a PIN;
     *  `dismiss-keyguard` alone cannot pass a PIN, so every later test that shows a screen would fail with
     *  "No compose hierarchies found". */
    private fun wake() {
        shell("input keyevent KEYCODE_WAKEUP")
        shell("wm dismiss-keyguard")
        Thread.sleep(500)
        val pin = testPin
        if (pin != null && keyguard.isKeyguardLocked && keyguard.isDeviceSecure) {
            shell("input text $pin")
            shell("input keyevent KEYCODE_ENTER")
            val until = System.currentTimeMillis() + 5_000
            while (keyguard.isKeyguardLocked && System.currentTimeMillis() < until) Thread.sleep(200)
        }
    }

    private companion object {
        const val EMULATOR_PIN = "1234"
    }

    @After fun tearDown() {
        instrumentation.runOnMainSync { watcher.stop() }
        wake()
    }

    @Test fun screen_off_is_reported_while_watching_only() {
        // Turning the screen off locks a phone with a screen lock: only where the lock screen can be cleared again.
        assumeTrue("a phone with a screen lock: pass -e lgkTestPin <its PIN>", testPin != null || !keyguard.isDeviceSecure)
        wake()
        val calls = AtomicInteger()
        val first = CountDownLatch(1)
        instrumentation.runOnMainSync {
            watcher.start {
                calls.incrementAndGet()
                first.countDown()
            }
        }
        shell("input keyevent KEYCODE_SLEEP")
        assertTrue("screen-off not reported", first.await(10, TimeUnit.SECONDS))
        assertEquals(1, calls.get())

        wake()
        instrumentation.runOnMainSync { watcher.stop() }
        shell("input keyevent KEYCODE_SLEEP")
        Thread.sleep(2000)
        assertEquals(1, calls.get()) // stopped: nothing more
    }
}
