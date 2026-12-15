package app.localgatekeys.android.ui.detail

import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.hasTestTag
import app.localgatekeys.android.detail.ClipboardSink
import app.localgatekeys.android.detail.SecretClipboard
import app.localgatekeys.android.settings.AppSettings
import app.localgatekeys.android.settings.ClipboardExpiry
import app.localgatekeys.android.settings.MemoryStore
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.unlock.LockScheduler
import app.localgatekeys.android.unlock.LockTimer
import app.localgatekeys.android.vault.VaultItem
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.json.JsonValue.Obj
import app.localgatekeys.core.json.JsonValue.Str
import app.localgatekeys.core.primitives.UnixClock
import app.localgatekeys.core.sync.ItemIcons
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test

/** Contract 2026-11-30 I6: tapping the detail avatar opens the picker; a symbol, a logo, then the automatic icon save. */
class ItemIconPickerDeviceTest {
    @get:Rule val rule = createComposeRule()

    private class FixedClock(override var now: Long) : UnixClock
    private class MemorySink : ClipboardSink {
        var text: String? = null
        override fun set(text: String, sensitive: Boolean) { this.text = text }
        override fun current(): String? = text
        override fun clear() { text = null }
    }
    private object NoTimers : LockScheduler {
        override fun schedule(afterSeconds: Long, action: () -> Unit): LockTimer = object : LockTimer { override fun cancel() {} }
    }

    private val clock = FixedClock(1_790_000_500)
    private val clipboard = SecretClipboard(MemorySink(), AppSettings(MemoryStore()), NoTimers, clock).also { it.focusChanged(true) }
    private val toast = CopyToast(CopyToast.showsOwnMessage(Build.VERSION.SDK_INT))
    private val web = Obj(mapOf(
        "id" to Str("w1"), "kind" to Str("web"), "label" to Str("Example account"), "username" to Str("sam@example.com"),
        "password" to Str("Maple-Orbit-7731"), "scope" to Obj(mapOf("origin" to Str("https://accounts.example.com"))),
        "updated_at" to JsonValue.Int(20),
    ))

    @Test fun the_avatar_picks_a_symbol_then_a_logo_then_the_automatic_icon() {
        var item by mutableStateOf(VaultItem.of("w1", web)!!)
        val saved = mutableListOf<ItemIcons.Choice?>()
        val icons = IconSeams(save = { it, choice ->
            saved += choice
            item = it.copy(icon = choice)
            IconSaveResult.SAVED
        })
        rule.setContent {
            LgkTheme {
                CopyToastHost(toast) {
                    ItemDetailScreen(item, clock, true, ClipboardExpiry.SIXTY_SECONDS, DetailSeams(clipboard, toast, icons = icons), onBack = {})
                }
            }
        }

        rule.onNodeWithTag("detail-avatar-icon").performClick()
        rule.onNodeWithTag("icon-picker").assertIsDisplayed()
        rule.onNodeWithTag("icon-picker").performScrollToNode(hasTestTag("icon-picker-glyph-key"))
        rule.onNodeWithTag("icon-picker-glyph-key").performClick()
        rule.onNodeWithTag("icon-picker-glyph-key").assertIsSelected()
        rule.onNodeWithTag("icon-picker-save").performClick()
        rule.waitForIdle()
        rule.onNodeWithTag("icon-picker").assertDoesNotExist()
        assertEquals(ItemIcons.Choice.Glyph("key"), item.icon)

        rule.onNodeWithTag("detail-avatar-icon").performClick()
        rule.onNodeWithTag("icon-picker").performScrollToNode(hasTestTag("icon-picker-search"))
        rule.onNodeWithTag("icon-picker-search").performTextInput("github")
        rule.onNodeWithTag("icon-picker").performScrollToNode(hasTestTag("icon-picker-logo-github"))
        rule.onNodeWithTag("icon-picker-logo-github").performClick()
        rule.onNodeWithTag("icon-picker-save").performClick()
        rule.waitForIdle()
        rule.onNodeWithTag("icon-picker").assertDoesNotExist()
        assertEquals(ItemIcons.Choice.Logo("github"), item.icon)

        rule.onNodeWithTag("detail-avatar-icon").performClick()
        rule.onNodeWithTag("icon-picker").performScrollToNode(hasTestTag("icon-picker-automatic"))
        rule.onNodeWithTag("icon-picker-automatic").performClick()
        rule.onNodeWithTag("icon-picker-save").performClick()
        rule.waitForIdle()
        rule.onNodeWithTag("icon-picker").assertDoesNotExist()
        assertNull(item.icon)
        assertEquals(3, saved.size)
    }
}
