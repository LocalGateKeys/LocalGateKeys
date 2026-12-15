package app.localgatekeys.android.ui.vault

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CodeStripAndWaitingRowTest {
    @Test fun blurFromAndroid12_placeholderBefore() {
        assertEquals(WaitingRowStyle.Mode.BLUR, WaitingRowStyle.modeFor(31))
        assertEquals(WaitingRowStyle.Mode.BLUR, WaitingRowStyle.modeFor(36))
        assertEquals(WaitingRowStyle.Mode.PLACEHOLDER, WaitingRowStyle.modeFor(30))
        assertEquals(WaitingRowStyle.Mode.PLACEHOLDER, WaitingRowStyle.modeFor(29))
        assertEquals(WaitingRowStyle.Mode.PLACEHOLDER, WaitingRowStyle.modeFor(26))
    }

    @Test fun threeCardsAndTwoGapsFillTheStrip() {
        for (w in listOf(420f, 500f, 600f, 900f)) {
            val card = CodeStrip.cardWidth(w)
            assertEquals(w, 3 * card + 2 * CodeStrip.GAP_DP + 2 * CodeStrip.EDGE_DP, 0.01f)
        }
        assertEquals(200f, CodeStrip.cardWidth(3 * 200f + 2 * 12f + 2 * 14f), 0.01f)
    }

    @Test fun wideStripKeepsFullPaddingAndFont() {
        val t = CodeStrip.twoPaneTile(700f)
        assertEquals(CodeStrip.PADDING_DP, t.padding, 0.01f)
        assertEquals(CodeStrip.CODE_SP, t.codeSp, 0.01f)
    }

    @Test fun narrowestPaneShrinksPaddingBeforeFont() {
        // 840 dp window: the 200 dp sidebar, then a 319 dp list pane, less the list's own margins.
        val t = CodeStrip.twoPaneTile(287f)
        assertTrue(t.padding < CodeStrip.PADDING_DP)
        assertTrue(t.padding >= CodeStrip.MIN_PADDING_DP)
        assertTrue(t.codeSp >= CodeStrip.MIN_CODE_SP)
        // Still readable: about 16 sp, over the app's caption size.
        assertTrue("code ${t.codeSp} sp", t.codeSp >= 15f)
        // The code fits inside the padded card.
        assertTrue(7 * 0.6f * t.codeSp <= t.width - 2 * t.padding + 0.01f)
    }

    @Test fun largeFontNeverGoesBelowMinimum() {
        val t = CodeStrip.twoPaneTile(420f, fontScale = 2f)
        assertEquals(CodeStrip.MIN_PADDING_DP, t.padding, 0.01f)
        assertTrue(t.codeSp >= CodeStrip.MIN_CODE_SP)
        assertTrue(t.codeSp < CodeStrip.CODE_SP)
    }

    @Test fun the_pro_required_pill_spans_most_of_the_row_up_to_a_cap() {
        assertEquals(180f, WaitingRowStyle.pillWidth(300f), 0.01f)
        assertEquals(WaitingRowStyle.PILL_MAX_DP, WaitingRowStyle.pillWidth(900f), 0.01f)
        assertEquals(0f, WaitingRowStyle.pillWidth(-5f), 0.01f)
    }
}
