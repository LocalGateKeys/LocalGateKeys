package app.localgatekeys.wear

import app.localgatekeys.core.wear.WearCodes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** A forget relayed from a node that is not nearby clears the codes but never lowers the stored order. */
class WatchCodesOrderTest {
    private class MemPrefs : WatchPrefs {
        val strings = mutableMapOf<String, String>()
        val longs = mutableMapOf<String, Long>()
        override fun getString(key: String) = strings[key]
        override fun getLong(key: String) = longs[key]
        override fun edit(strings: Map<String, String?>, longs: Map<String, Long?>) {
            strings.forEach { (k, v) -> if (v == null) this.strings.remove(k) else this.strings[k] = v }
            longs.forEach { (k, v) -> if (v == null) this.longs.remove(k) else this.longs[k] = v }
        }
    }

    private class Clock(var wall: Long, var elapsed: Long) : WatchClock {
        override fun wallMillis() = wall
        override fun elapsedMillis() = elapsed
    }

    private val t0 = 1_790_000_000_000L
    private val clock = Clock(t0, 50_000)
    private val store = WatchCodesStore(MemPrefs(), clock)

    private fun replace(seq: Long) = WearCodes.Replace(seq, listOf(WearCodes.Code("Site", "123456", 20_000)), clock.wall)

    @Before fun freshProcess() = WatchCodesStore.dropMemory()

    @Test fun a_late_relayed_forget_does_not_let_an_older_replace_back_in() {
        assertTrue(store.apply(replace(t0 + 10)))
        assertTrue(store.apply(WearCodes.Forget(t0 + 1), nearby = false))
        assertEquals(TileInput.Locked(immediately = false), store.input())
        assertFalse("older than the last replace", store.apply(replace(t0 + 5)))
        assertTrue(store.apply(replace(t0 + 11)))
    }

    @Test fun a_nearby_forget_still_sets_the_order() {
        assertTrue(store.apply(replace(t0 + 10)))
        assertTrue(store.apply(WearCodes.Forget(t0 + 1)))
        assertTrue(store.apply(replace(t0 + 5)))
    }
}
