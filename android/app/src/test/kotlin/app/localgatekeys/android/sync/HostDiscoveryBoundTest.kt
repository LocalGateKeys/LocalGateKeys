package app.localgatekeys.android.sync

import org.junit.Assert.assertEquals
import org.junit.Test

/** The services waiting to be resolved stay bounded, and the newest ones are kept. */
class HostDiscoveryBoundTest {
    @Test fun a_full_map_drops_its_oldest_entry_and_a_known_key_keeps_its_place() {
        val map = LinkedHashMap<String, Int>()
        for (n in 1..5) NsdServiceBrowser.keepNewest(map, "s$n", n, max = 3)
        assertEquals(listOf("s3", "s4", "s5"), map.keys.toList())
        NsdServiceBrowser.keepNewest(map, "s4", 40, max = 3)
        assertEquals(listOf(3, 4, 5), map.values.toList())
    }
}
