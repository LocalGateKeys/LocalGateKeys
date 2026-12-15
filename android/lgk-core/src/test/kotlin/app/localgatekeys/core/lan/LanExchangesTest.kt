package app.localgatekeys.core.lan

import app.localgatekeys.core.primitives.SystemClock
import app.localgatekeys.core.primitives.SystemRandomSource
import app.localgatekeys.core.support.MemoryCounterStore
import app.localgatekeys.core.support.MemoryStore
import app.localgatekeys.core.support.SyncFixtures
import app.localgatekeys.core.sync.StoreSnapshot
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** One Wi-Fi exchange at a time per pair of devices ([LanExchanges]; desktop tests/test_lan_exchanges.py). */
class LanExchangesTest {
    @Test
    fun rules() {
        var now = 100_000L
        val ex = LanExchanges(monotonic = { now })
        assertTrue(ex.begin("me", "x"))
        assertFalse(ex.serve("me", "x"))
        assertTrue(ex.serve("me", "y"))
        assertFalse(ex.begin("me", "x"))
        ex.end("me", "x")
        assertTrue(ex.serve("me", "x"))
        assertFalse(ex.begin("me", "x"))
        now += LanExchanges.SERVE_QUIET_MILLIS + 1
        assertTrue(ex.begin("me", "x"))
        assertTrue(ex.begin("other-vault", "x"))
    }

    @Test
    fun the_host_answers_busy_while_its_own_exchange_is_in_flight() {
        val base = LanPeers.createWifiGroup("android-install-0001", SystemRandomSource())
        val i = SyncFixtures.identity("A")
        val a = LanPeer(i.deviceId, base.groupId, null, null, i.signingPublicKey, i.exchangePublicKey)
        val store = MemoryStore(StoreSnapshot(sync = base.copy(lanPeers = listOf(a))))
        val ex = LanExchanges()
        val svc = LanHostService(
            store, "android-install-0001", HelloCounterSource(MemoryCounterStore(), SystemClock()), SystemRandomSource(),
            SystemClock(), ownName = { "Pixel" }, exchanges = ex,
        )
        val msg = LanMessages.encode(LanMessage.Name(a.deviceId, "X"))
        assertTrue(ex.begin(base.deviceId, a.deviceId))
        assertEquals(LanMessage.Error(LanExchanges.BUSY_REASON), LanMessages.parse(svc.serve(a, msg)))
        ex.end(base.deviceId, a.deviceId)
        assertEquals(LanMessage.Name(base.deviceId, "Pixel"), LanMessages.parse(svc.serve(a, msg)))
        assertFalse(ex.begin(base.deviceId, a.deviceId))
    }
}
