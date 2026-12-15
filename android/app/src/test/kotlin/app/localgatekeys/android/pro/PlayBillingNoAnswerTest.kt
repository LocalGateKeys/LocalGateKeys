package app.localgatekeys.android.pro

import com.android.billingclient.api.Purchase.PurchaseState
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test

/** A purchase sheet Play never answers lets go of the purchase lock and reads the purchases instead. */
class PlayBillingNoAnswerTest {
    @Test fun no_answer_and_nothing_owned_is_cancelled_and_the_next_buy_runs() = runBlocking {
        val play = FakePlayStore().apply { sheet = null }
        val store = PlayBillingPurchases(play, answerTimeoutMs = 50L)
        assertEquals(PurchaseOutcome.CANCELLED, store.purchase())
        assertEquals(PurchaseOutcome.CANCELLED, store.purchase())
        assertEquals(2, play.launchCalls)
    }

    @Test fun no_answer_but_owned_is_purchased() = runBlocking {
        val play = FakePlayStore().apply { sheet = null }
        play.own(PlayPurchase(listOf(PlayBillingPurchases.PRODUCT_ID), PurchaseState.PURCHASED, acknowledged = false, token = "tok-2"))
        val store = PlayBillingPurchases(play, answerTimeoutMs = 50L)
        assertEquals(PurchaseOutcome.PURCHASED, store.purchase())
        assertEquals(listOf("tok-2"), play.acknowledged)
    }
}
