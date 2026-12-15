package app.localgatekeys.android.ui.unlock

import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import app.localgatekeys.android.ui.theme.LgkTheme
import org.junit.Rule
import org.junit.Test

/** TalkBack check: the unlock error is an assertive live region, announced as soon as it appears (audit H4). */
class UnlockErrorLiveRegionTest {
    @get:Rule val rule = createComposeRule()

    @Test fun the_unlock_error_is_an_assertive_live_region() {
        rule.setContent { LgkTheme { UnlockError("Unlock was cancelled.") } }
        rule.onNodeWithTag("unlock-error").assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Assertive))
    }
}
