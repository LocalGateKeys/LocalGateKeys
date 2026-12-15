package app.localgatekeys.android.ui.generator

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.platform.app.InstrumentationRegistry
import app.localgatekeys.android.detail.ClipboardSink
import app.localgatekeys.android.detail.SecretClipboard
import app.localgatekeys.android.generator.GeneratedHistory
import app.localgatekeys.android.generator.GeneratorDefaults
import app.localgatekeys.android.generator.GeneratorModel
import app.localgatekeys.android.generator.PassphraseWordlist
import app.localgatekeys.android.i18n.appTxt
import app.localgatekeys.android.settings.AppSettings
import app.localgatekeys.android.settings.MemoryStore
import app.localgatekeys.android.trash.PhoneLocalData
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.unlock.LockScheduler
import app.localgatekeys.android.unlock.LockTimer
import app.localgatekeys.core.primitives.SystemRandomSource
import app.localgatekeys.core.primitives.UnixClock
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.Rule
import java.io.File

/**
 * Recently generated (contract 2026-12-01 G10): generate and copy, lock (the local data and its key are dropped),
 * unlock (the encrypted local data file is opened again), open the generator: the entry is there, masked; Show reveals
 * it; Clear all empties the list.
 */
class GeneratedHistoryDeviceTest {
    @get:Rule val rule = createComposeRule()

    private object NoSink : ClipboardSink {
        override fun set(text: String, sensitive: Boolean) {}
        override fun current(): String? = null
        override fun clear() {}
    }

    private object NoTimers : LockScheduler {
        override fun schedule(afterSeconds: Long, action: () -> Unit): LockTimer = object : LockTimer { override fun cancel() {} }
    }

    private object EmptyStore : ItemStore {
        override fun load(): StoreSnapshot = StoreSnapshot()
        override fun commit(change: StoreChange) = error("read only")
    }

    @Test fun copy_lock_unlock_shows_the_entry_masked_reveal_and_clear_all() {
        val dir = File(InstrumentationRegistry.getInstrumentation().targetContext.cacheDir, "gen-history-test").apply { deleteRecursively(); mkdirs() }
        val key = ByteArray(32) { (it + 1).toByte() }
        val settings = AppSettings(MemoryStore())
        val clock = object : UnixClock { override val now get() = System.currentTimeMillis() / 1000 }
        val clipboard = SecretClipboard(NoSink, settings, NoTimers, clock)
        fun model(local: PhoneLocalData) = GeneratorModel(
            GeneratorDefaults(settings), SystemRandomSource(), clipboard, PassphraseWordlist.FALLBACK, post = { it() }, t = appTxt(),
            history = GeneratedHistory(local, EmptyStore, SystemRandomSource()), io = { it() },
        )

        // Unlocked: generate and copy.
        var current by mutableStateOf(model(PhoneLocalData(dir, key.copyOf(), SystemRandomSource())))
        rule.setContent { LgkTheme { GeneratorSheet(current, onCancel = {}, onUse = {}) } }
        rule.waitForIdle()
        val generated = current.value
        rule.onNodeWithTag("generator-hero").performClick()
        rule.waitForIdle()
        rule.onAllNodesWithTag("generator-recent-row", useUnmergedTree = true).assertCountEquals(1)

        // Lock: the in-memory local data goes with the vault. Unlock: the file is read again with the same key.
        val reopened = PhoneLocalData(dir, key.copyOf(), SystemRandomSource())
        assertEquals(1, reopened.localData!!.generatedHistory.size)
        rule.runOnIdle { current = model(reopened) }
        rule.waitForIdle()
        rule.onNodeWithTag("generator-recent-masked", useUnmergedTree = true).performScrollTo()
        rule.onAllNodesWithTag("generator-recent-value", useUnmergedTree = true).assertCountEquals(0)

        // Show reveals the value.
        rule.onNodeWithTag("generator-recent-reveal").performScrollTo().performClick()
        rule.waitForIdle()
        val shown = rule.onNodeWithTag("generator-recent-value", useUnmergedTree = true).fetchSemanticsNode()
            .config[androidx.compose.ui.semantics.SemanticsProperties.Text].joinToString("") { it.text }
        assertEquals(generated, shown)

        // Clear all, confirmed: the list is gone, on screen and in the file.
        rule.onNodeWithTag("generator-recent-clear").performScrollTo().performClick()
        rule.onNodeWithTag("generator-recent-clear-confirm").performClick()
        rule.waitForIdle()
        rule.onAllNodesWithTag("generator-recent-row", useUnmergedTree = true).assertCountEquals(0)
        assertEquals(0, PhoneLocalData(dir, key.copyOf(), SystemRandomSource()).localData!!.generatedHistory.size)
        assertNull(rule.onAllNodesWithTag("generator-recent").fetchSemanticsNodes().firstOrNull())
        dir.deleteRecursively()
    }
}
