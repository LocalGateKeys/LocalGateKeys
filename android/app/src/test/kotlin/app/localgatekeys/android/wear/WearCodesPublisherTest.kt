package app.localgatekeys.android.wear

import app.localgatekeys.android.codes.PinnedCode
import app.localgatekeys.core.wear.WearCodes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WearCodesPublisherTest {
    private val now = 1_790_000_010_250L // 250 ms into a second
    private val deadline = now / 1000 + 300

    @Test fun locked_or_unread_sends_a_forget() {
        assertTrue(WearCodesPublisher.plan(null, null, now, false).message(1) is WearCodes.Forget)
        assertEquals(WearCodes.Forget(2, immediately = true), WearCodesPublisher.plan(null, null, now, true).message(2))
        val unread = listOf(PinnedCode("a", "A", "123456", 20), PinnedCode("b", "", null, 0))
        assertTrue(WearCodesPublisher.plan(unread, deadline, now, false).message(3) is WearCodes.Forget)
        // Past the deadline counts as locked.
        val open = listOf(PinnedCode("a", "A", "123456", 20))
        val late = WearCodesPublisher.plan(open, now / 1000, now, false)
        assertTrue(late.message(4) is WearCodes.Forget)
        assertNull(late.nextDelayMillis)
    }

    @Test fun codes_carry_titles_and_validity_never_past_the_period_or_deadline() {
        val shown = listOf(PinnedCode("a", "GitHub", "123456", 20), PinnedCode("b", "Bank", "654321", 50), PinnedCode("c", "Odd", "", 0))
        val plan = WearCodesPublisher.plan(shown, now / 1000 + 30, now, false)
        val sent = (plan.message(9) as WearCodes.Replace).codes
        assertEquals(listOf("GitHub", "Bank", "Odd"), sent.map { it.title })
        assertEquals(listOf("123456", "654321", ""), sent.map { it.code })
        assertEquals(19_750L, sent[0].millisRemaining) // 20 s left in whole seconds, 250 ms already gone
        assertEquals(29_750L, sent[1].millisRemaining) // capped at the auto-lock deadline
        assertEquals(0L, sent[2].millisRemaining)
        assertEquals(19_850L, plan.nextDelayMillis) // just after the earliest boundary
    }

    @Test fun nothing_pinned_sends_an_empty_list_without_a_timer() {
        val plan = WearCodesPublisher.plan(emptyList(), deadline, now, false)
        assertEquals(WearCodes.Replace(5, emptyList(), now), plan.message(5))
        assertNull(plan.nextDelayMillis)
    }

    @Test fun at_most_four_codes_are_sent() {
        val shown = (1..6).map { PinnedCode("$it", "T$it", "123456", 10) }
        assertEquals(WearCodes.MAX_CODES, (WearCodesPublisher.plan(shown, deadline, now, false).message(1) as WearCodes.Replace).codes.size)
    }
}
