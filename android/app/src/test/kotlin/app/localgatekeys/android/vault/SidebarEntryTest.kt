package app.localgatekeys.android.vault

import app.localgatekeys.android.i18n.EnglishTxt
import app.localgatekeys.core.json.JsonValue
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The tablet sidebar's rows (the iPad's `SidebarEntry`): keys, the chosen row, and the items each row lists. */
class SidebarEntryTest {
    private val totp: Map<String, JsonValue> = mapOf("totp" to JsonValue.Obj(mapOf("secret" to JsonValue.Str("JBSWY3DPEHPK3PXP"))))

    private fun item(id: String, kind: String, favorite: Boolean = false, code: Boolean = false, locked: Boolean = false) = VaultItem(
        id = id, kind = kind, title = id, username = "", target = "", cardSummary = null, tags = emptyList(),
        favorite = favorite, updatedAt = 1, record = if (code) totp else emptyMap(), locked = locked,
    )

    private val web = item("w", "web", favorite = true)
    private val webCode = item("wc", "web", code = true)
    private val note = item("n", "note")
    private val waitingCode = item("wl", "web", favorite = true, code = true, locked = true)
    private val all = listOf(web, webCode, note, waitingCode)

    @Test fun keys_round_trip_and_unknown_keys_are_all_items() {
        val entries = listOf(
            SidebarEntry.All, SidebarEntry.Favorites, SidebarEntry.Codes, SidebarEntry.Kind("web"), SidebarEntry.Collection("c-1:x"),
            SidebarEntry.Sync, SidebarEntry.Security, SidebarEntry.Settings,
        )
        for (e in entries) assertEquals(e, SidebarEntry.parse(e.key))
        assertEquals(SidebarEntry.All, SidebarEntry.parse(null))
        assertEquals(SidebarEntry.All, SidebarEntry.parse("kind:"))
        assertEquals(SidebarEntry.All, SidebarEntry.parse("something"))
        assertTrue(SidebarEntry.Settings.isScreen && SidebarEntry.Sync.isScreen && SidebarEntry.Security.isScreen)
        assertFalse(SidebarEntry.Codes.isScreen || SidebarEntry.Kind("web").isScreen)
    }

    @Test fun type_rows_follow_the_search_filters_order() {
        assertEquals(listOf("web", "note"), SidebarEntry.kinds(all, EnglishTxt()))
        assertEquals(emptyList<String>(), SidebarEntry.kinds(emptyList(), EnglishTxt()))
    }

    @Test fun the_collections_filter_is_the_chosen_row() {
        val kinds = listOf("web", "note")
        assertEquals(SidebarEntry.Collection("c"), SidebarEntry.current(SidebarEntry.Favorites, "c", kinds))
        assertEquals(SidebarEntry.All, SidebarEntry.current(SidebarEntry.Collection("c"), null, kinds))
        assertEquals(SidebarEntry.Kind("web"), SidebarEntry.current(SidebarEntry.Kind("web"), null, kinds))
        // A type no longer in the vault falls back to All items.
        assertEquals(SidebarEntry.All, SidebarEntry.current(SidebarEntry.Kind("card"), null, kinds))
        assertEquals(SidebarEntry.Codes, SidebarEntry.current(SidebarEntry.Codes, null, kinds))
        assertEquals(SidebarEntry.All, SidebarEntry.current(SidebarEntry.Settings, null, kinds))
    }

    @Test fun each_row_lists_its_items_and_codes_never_lists_one_waiting_for_pro() {
        assertEquals(all, SidebarEntry.items(SidebarEntry.All, all, null))
        // A waiting item stays under Favourites and its type (blurred, with the pill), never under 2FA codes.
        assertEquals(listOf(web, waitingCode), SidebarEntry.items(SidebarEntry.Favorites, all, null))
        assertEquals(listOf(webCode), SidebarEntry.items(SidebarEntry.Codes, all, null))
        assertEquals(listOf(web, webCode, waitingCode), SidebarEntry.items(SidebarEntry.Kind("web"), all, null))
        assertEquals(listOf(note), SidebarEntry.items(SidebarEntry.Kind("note"), all, null))
        assertEquals(listOf(webCode, note), SidebarEntry.items(SidebarEntry.Collection("c"), all, setOf("wc", "n")))
        // 2FA codes lists every code, whatever collection the list had.
        assertEquals(listOf(webCode), SidebarEntry.items(SidebarEntry.Codes, all, setOf("n")))
    }

    @Test fun the_codes_strip_shows_above_all_items_and_favourites_only() {
        assertTrue(SidebarEntry.showsCodesStrip(SidebarEntry.All))
        assertTrue(SidebarEntry.showsCodesStrip(SidebarEntry.Favorites))
        assertFalse(SidebarEntry.showsCodesStrip(SidebarEntry.Codes))
        assertFalse(SidebarEntry.showsCodesStrip(SidebarEntry.Kind("web")))
        assertFalse(SidebarEntry.showsCodesStrip(SidebarEntry.Collection("c")))
    }
}
