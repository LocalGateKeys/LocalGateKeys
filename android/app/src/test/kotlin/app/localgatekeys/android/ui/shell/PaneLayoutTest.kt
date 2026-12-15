package app.localgatekeys.android.ui.shell

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PaneLayoutTest {
    @Test
    fun width_classes_follow_the_material_breakpoints() {
        assertEquals(PaneLayout.Width.COMPACT, PaneLayout.widthClass(0))
        assertEquals(PaneLayout.Width.COMPACT, PaneLayout.widthClass(411))
        assertEquals(PaneLayout.Width.COMPACT, PaneLayout.widthClass(599))
        assertEquals(PaneLayout.Width.MEDIUM, PaneLayout.widthClass(600))
        assertEquals(PaneLayout.Width.MEDIUM, PaneLayout.widthClass(839))
        assertEquals(PaneLayout.Width.EXPANDED, PaneLayout.widthClass(840))
        assertEquals(PaneLayout.Width.EXPANDED, PaneLayout.widthClass(1280))
    }

    @Test
    fun the_sidebar_and_two_panes_only_on_an_expanded_window_outside_search() {
        assertTrue(PaneLayout.sidebar(840, searching = false))
        assertTrue(PaneLayout.sidebar(1280, searching = false))
        assertFalse(PaneLayout.sidebar(839, searching = false))
        assertFalse(PaneLayout.sidebar(1280, searching = true))
        assertTrue(PaneLayout.twoPane(840, vaultTab = true, searching = false))
        assertFalse(PaneLayout.twoPane(839, vaultTab = true, searching = false))
        assertFalse(PaneLayout.twoPane(411, vaultTab = true, searching = false))
        // Sync, Security and Settings: the sidebar and the screen, no list.
        assertFalse(PaneLayout.twoPane(1280, vaultTab = false, searching = false))
        assertFalse(PaneLayout.twoPane(1280, vaultTab = true, searching = true))
    }

    @Test
    fun back_on_a_type_row_returns_to_all_items_before_leaving() {
        assertTrue(PaneLayout.backToAllItems(twoPane = true, itemOpen = false, allItems = false))
        // All items already: Back leaves as before; an open item closes first (its own Back).
        assertFalse(PaneLayout.backToAllItems(twoPane = true, itemOpen = false, allItems = true))
        assertFalse(PaneLayout.backToAllItems(twoPane = true, itemOpen = true, allItems = false))
        // A phone or another tab: unchanged (another tab's Back returns to the Vault tab).
        assertFalse(PaneLayout.backToAllItems(twoPane = false, itemOpen = false, allItems = false))
    }

    @Test
    fun the_sidebar_narrows_below_1000_dp() {
        assertEquals(200, PaneLayout.sidebarWidthDp(840))
        assertEquals(200, PaneLayout.sidebarWidthDp(999))
        assertEquals(300, PaneLayout.sidebarWidthDp(1000))
        assertEquals(300, PaneLayout.sidebarWidthDp(1280))
        assertEquals(639, PaneLayout.contentWidthDp(840))
        assertEquals(979, PaneLayout.contentWidthDp(1280))
    }

    @Test
    fun list_and_detail_split_what_is_right_of_the_sidebar() {
        assertEquals(319, PaneLayout.listWidthDp(PaneLayout.contentWidthDp(840)))
        assertEquals(349, PaneLayout.listWidthDp(PaneLayout.contentWidthDp(1000)))
        assertEquals(489, PaneLayout.listWidthDp(PaneLayout.contentWidthDp(1280)))
        // The detail pane gets the rest less the 1 dp separator: never more than 2 dp apart; the list stays phone-sized
        // (at least 319 dp, so an item row and three code cards fit).
        for (w in PaneLayout.EXPANDED_DP..2560) {
            val content = PaneLayout.contentWidthDp(w)
            val list = PaneLayout.listWidthDp(content)
            val detail = content - list - 1
            assertTrue("window $w: list $list, detail $detail", kotlin.math.abs(list - detail) <= 2)
            assertTrue("window $w: list $list", list >= 319)
        }
    }
}
