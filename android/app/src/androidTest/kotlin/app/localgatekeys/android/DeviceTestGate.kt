package app.localgatekeys.android

import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assume.assumeTrue

/**
 * Device tests that touch what a person may own on a real phone (its lock screen, the debug app's vault, a pinned code,
 * the clipboard) run on an emulator, or on a phone only when the person running them opts in with an instrumentation
 * argument (`-e <name> <value>`, or `-Pandroid.testInstrumentationRunnerArguments.<name>=<value>` through Gradle).
 */
object DeviceTestGate {
    /** The instrumentation argument [name], or null when it was not given. */
    fun arg(name: String): String? = InstrumentationRegistry.getArguments().getString(name)

    /** An Android emulator (the goldfish / ranchu virtual hardware, or an SDK system image). */
    val isEmulator: Boolean
        get() = Build.HARDWARE == "ranchu" || Build.HARDWARE == "goldfish" || Build.FINGERPRINT.startsWith("generic") ||
            Build.PRODUCT.startsWith("sdk_") || Build.PRODUCT.contains("_sdk_")

    /** Skips the test unless it runs on an emulator or [optIn] is passed as `1`. */
    fun emulatorOrOptIn(optIn: String, what: String) {
        assumeTrue("$what: runs on an emulator, or pass -e $optIn 1", isEmulator || arg(optIn) == "1")
    }

    /** Skips the test unless [optIn] is passed as `1` (checks that need a person or a prepared vault). */
    fun optIn(optIn: String, what: String) {
        assumeTrue("$what: pass -e $optIn 1", arg(optIn) == "1")
    }
}
