package app.localgatekeys.android.settings

import app.localgatekeys.android.BuildConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** "What's new" (as ios WhatsNew.swift) and the Play Store listing behind Rate LocalGateKeys. */
class WhatsNewTest {
    @Test fun shows_once_per_version_on_a_vault_with_items_and_never_over_the_setup_pages() {
        assertTrue(WhatsNew.shouldShow(seen = "", itemCount = 3, setupPagesOpen = false))
        assertTrue(WhatsNew.shouldShow(seen = "1.0", itemCount = 1, setupPagesOpen = false))
        assertFalse(WhatsNew.shouldShow(seen = WhatsNew.VERSION, itemCount = 3, setupPagesOpen = false))
        assertFalse(WhatsNew.shouldShow(seen = "", itemCount = 3, setupPagesOpen = true))
        assertFalse(WhatsNew.shouldShow(seen = "", itemCount = 0, setupPagesOpen = false))
    }

    @Test fun a_new_vault_skips_this_version_for_good() {
        assertTrue(WhatsNew.skipsForever(seen = "", itemCount = 0))
        assertFalse(WhatsNew.skipsForever(seen = WhatsNew.VERSION, itemCount = 0))
        assertFalse(WhatsNew.skipsForever(seen = "", itemCount = 2))
    }

    @Test fun check_marks_an_empty_vault_seen_and_leaves_the_mark_to_the_page_otherwise() {
        val empty = AppSettings(MemoryStore())
        assertFalse(WhatsNew.check(empty, itemCount = 0, setupPagesOpen = false))
        assertEquals(WhatsNew.VERSION, empty.whatsNewSeen)
        // Items added later: this version's page never shows.
        assertFalse(WhatsNew.check(empty, itemCount = 5, setupPagesOpen = false))

        val used = AppSettings(MemoryStore())
        assertFalse(WhatsNew.check(used, itemCount = 5, setupPagesOpen = true))
        assertEquals("", used.whatsNewSeen)
        assertTrue(WhatsNew.check(used, itemCount = 5, setupPagesOpen = false))
        // Seen only once the page closes (RootScaffold sets it).
        assertEquals("", used.whatsNewSeen)
        used.whatsNewSeen = WhatsNew.VERSION
        assertFalse(WhatsNew.check(used, itemCount = 5, setupPagesOpen = false))
    }

    @Test fun the_seen_version_is_stored_under_the_iphone_key_and_cleared_by_erase() {
        val store = MemoryStore()
        val s = AppSettings(store)
        assertEquals("", s.whatsNewSeen)
        s.whatsNewSeen = "1.3"
        assertEquals("1.3", store.getString("settings.whatsNewSeenVersion"))
        s.eraseAllExceptPending()
        assertEquals("", s.whatsNewSeen)
    }

    @Test fun the_page_lists_each_item_once() {
        assertEquals(9, WhatsNew.items.size)
        assertEquals(WhatsNew.items.size, WhatsNew.items.map { it.title }.toSet().size)
        assertEquals(WhatsNew.items.size, WhatsNew.items.map { it.icon }.toSet().size)
    }

    @Test fun rate_opens_the_release_apps_listing() {
        assertEquals(BuildConfig.APPLICATION_ID.removeSuffix(".debug"), StoreListing.PACKAGE)
        assertEquals("market://details?id=app.localgatekeys.android", StoreListing.MARKET_URL)
        assertEquals("https://play.google.com/store/apps/details?id=app.localgatekeys.android", StoreListing.WEB_URL)
    }
}
