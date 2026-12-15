package app.localgatekeys.android.ui.vault

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.vault.Copier
import app.localgatekeys.android.vault.VaultItem
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.UnixClock
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

/** The vault row's copy button (as on iPhone): with a username it asks which to copy; without, it copies the password. */
class VaultRowCopyButtonTest {
    @get:Rule val rule = createComposeRule()

    private val copied = mutableListOf<String>()
    private val copier = Copier { text, _ -> copied += text }
    private val clock = object : UnixClock { override val now = 1_800_000_000L }

    private fun login(username: String, password: String, locked: Boolean = false): VaultItem {
        val s = { v: String -> JsonValue.Str(v) }
        return VaultItem(
            "id1", "web", "Example", username, "example.com", null, emptyList(), false, 0L,
            record = mapOf("id" to s("id1"), "kind" to s("web"), "username" to s(username), "password" to s(password)),
            locked = locked,
        )
    }

    private fun show(item: VaultItem) = rule.setContent {
        LgkTheme { VaultRow(item, first = true, last = true, onOpen = {}, clipboard = copier, clock = clock) }
    }

    @Test fun with_a_username_the_button_asks_and_copies_the_username() {
        show(login("octo", "s3cret"))
        rule.onNodeWithTag("row-copy-password").performClick()
        rule.onNodeWithTag("row-copy-choice-username").performClick()
        rule.waitForIdle()
        assertEquals(listOf("octo"), copied)
    }

    @Test fun with_a_username_the_button_asks_and_copies_the_password() {
        show(login("octo", "s3cret"))
        rule.onNodeWithTag("row-copy-password").performClick()
        rule.onNodeWithTag("row-copy-choice-password").performClick()
        rule.waitForIdle()
        assertEquals(listOf("s3cret"), copied)
    }

    @Test fun without_a_username_the_button_copies_the_password_at_once() {
        show(login("", "s3cret"))
        rule.onNodeWithTag("row-copy-password").performClick()
        rule.waitForIdle()
        rule.onAllNodesWithTag("row-copy-choice-username").assertCountEquals(0)
        assertEquals(listOf("s3cret"), copied)
    }

    @Test fun a_waiting_item_has_no_copy_button() {
        show(login("octo", "s3cret", locked = true))
        rule.onAllNodesWithTag("row-copy-password").assertCountEquals(0)
    }
}
