package app.localgatekeys.android.ui.shell

import android.os.Build
import android.view.View
import androidx.activity.findViewTreeOnBackPressedDispatcherOwner
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.LayoutDirection
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotSelected
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.getBoundsInRoot
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isHeading
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeLeft
import androidx.compose.ui.test.then
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import app.localgatekeys.android.detail.ClipboardSink
import app.localgatekeys.android.detail.SecretClipboard
import app.localgatekeys.android.i18n.appTxt
import app.localgatekeys.android.security.SecurityCheckModel
import app.localgatekeys.android.security.SecurityPrefs
import app.localgatekeys.android.settings.Acknowledgement
import app.localgatekeys.android.settings.AppSettings
import app.localgatekeys.android.settings.AutofillStatusModel
import app.localgatekeys.android.settings.MemoryStore
import app.localgatekeys.android.ui.detail.CopyToast
import app.localgatekeys.android.ui.detail.DetailSeams
import app.localgatekeys.android.ui.detail.ItemCollections
import app.localgatekeys.android.ui.editor.EditorSeams
import app.localgatekeys.android.ui.settings.SettingsSeams
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.ui.vault.CodeStrip
import app.localgatekeys.android.ui.vault.VaultSeams
import app.localgatekeys.android.unlock.LockScheduler
import app.localgatekeys.android.unlock.LockTimer
import app.localgatekeys.android.vault.Copier
import app.localgatekeys.android.vault.VaultItem
import app.localgatekeys.android.vault.VaultListModel
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.json.JsonValue.Obj
import app.localgatekeys.core.json.JsonValue.Str
import app.localgatekeys.core.primitives.UnixClock
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.Wrapper
import app.localgatekeys.core.sync.CollectionStates
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/**
 * The vault on a tablet (UX audit M13, three columns 2026-12-01): from 840 dp the iPad's regular-width layout (sidebar,
 * list, detail; Sync, Security and Settings in place of the list and detail; no tab bar), the phone layout below it.
 */
class TwoPaneLayoutTest {
    @get:Rule val rule = createComposeRule()

    private class FixedClock(override var now: Long) : UnixClock
    private class MemorySink : ClipboardSink {
        var text: String? = null
        override fun set(text: String, sensitive: Boolean) { this.text = text }
        override fun current(): String? = text
        override fun clear() { text = null }
    }
    private object NoTimers : LockScheduler {
        override fun schedule(afterSeconds: Long, action: () -> Unit): LockTimer = object : LockTimer { override fun cancel() {} }
    }
    private class Store(@Volatile var snapshot: StoreSnapshot) : ItemStore {
        override fun load() = snapshot
        @Synchronized override fun commit(change: StoreChange) {
            check(change.baseRevision == snapshot.revision)
            snapshot = StoreSnapshot(change.records, change.meta, change.sync, snapshot.revision + 1, snapshot.shares)
        }
    }

    private val clock = FixedClock(1_790_000_500)
    private val txt = appTxt()
    private val settings = AppSettings(MemoryStore())
    private val clipboard = SecretClipboard(MemorySink(), settings, NoTimers, clock).also { it.focusChanged(true) }
    private val toast = CopyToast(CopyToast.showsOwnMessage(Build.VERSION.SDK_INT))

    private var size by mutableStateOf(DpSize(1280.dp, 800.dp))
    private var rtl = false
    private var view: View? = null

    /** A canonical item id from a short name (collection memberships need real UUIDs). */
    private fun uuid(short: String) = "00000000-0000-4000-8000-" + short.toByteArray().joinToString("") { "%02x".format(it) }.padStart(12, '0')

    private fun web(short: String, title: String, user: String, favorite: Boolean = false, updated: Long = 20) = uuid(short).let { id -> id to Wrapper.make(
        Namespace.ENTRY,
        Obj(mapOf(
            "id" to Str(id), "kind" to Str("web"), "label" to Str(title), "username" to Str(user), "url" to Str("https://$short.example.com"),
            "password" to Str("Maple-Orbit-7731"), "favorite" to JsonValue.Bool(favorite), "updated_at" to JsonValue.Int(updated),
        )),
    ) }

    private fun code(short: String, title: String, updated: Long) = uuid(short).let { id -> id to Wrapper.make(
        Namespace.ITEM,
        Obj(mapOf(
            "id" to Str(id), "kind" to Str("note"), "title" to Str(title),
            "totp" to Obj(mapOf("secret" to Str("JBSWY3DPEHPK3PXP"))), "updated_at" to JsonValue.Int(updated),
        )),
    ) }

    private fun collection(id: String, name: String) =
        CollectionStates.CATALOG_PREFIX + id to CollectionStates.wrapper(CollectionStates.catalog(id, name, "", 1_700_000_000, 1_700_000_000))

    /** A favourite web login, a note with a 2FA code, and the Work collection holding the note. */
    private fun mixed(): Store {
        val store = Store(StoreSnapshot(mapOf(
            web("w1", "Example account", "sam@example.com", favorite = true), code("n1", "Garage code", 5), collection(WORK, "Work"),
        )))
        assertEquals(1, ItemCollections.commitAll(store, VaultItem.items(store.snapshot).filter { it.id == uuid("n1") }, setOf(WORK)))
        return store
    }

    private fun settingsSeams() = SettingsSeams(
        lockNow = {}, noteActivity = {}, appearance = {}, erase = {},
        autofill = AutofillStatusModel(isEnabled = { true }, open = {}, t = txt),
        acknowledgements = { listOf(Acknowledgement("ZXing", "Apache-2.0", "text")) },
        version = "0.4.14 (1)", openUrl = {}, confirmOwner = { true },
    )

    private fun show(store: Store, initial: DpSize, waitTag: String = "vault-row") {
        size = initial
        val model = VaultListModel(store, txt)
        val seams = VaultSeams(clipboard = Copier { _, _ -> }, clock = clock)
        val security = SecurityCheckModel(store, SecurityPrefs(MemoryStore()), clock, CoroutineScope(SupervisorJob()), { 4 })
        val direction = if (rtl) androidx.compose.ui.unit.LayoutDirection.Rtl else androidx.compose.ui.unit.LayoutDirection.Ltr
        rule.setContent {
            view = LocalView.current
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(size) then DeviceConfigurationOverride.LayoutDirection(direction)) {
                LgkTheme {
                    RootScaffold(
                        model, settings, seams, DetailSeams(clipboard, toast), EditorSeams(store),
                        settingsSeams = settingsSeams(), security = security, securityPrefs = SecurityPrefs(MemoryStore()),
                    )
                }
            }
        }
        rule.waitUntil(5_000) { rule.onAllNodesWithTag(waitTag).fetchSemanticsNodes().isNotEmpty() }
    }

    private fun show(initial: DpSize) = show(mixed(), initial)

    /** System back, through the activity's dispatcher (what the back gesture or key calls). */
    private fun systemBack() {
        rule.runOnUiThread { view!!.findViewTreeOnBackPressedDispatcherOwner()!!.onBackPressedDispatcher.onBackPressed() }
        rule.waitForIdle()
    }

    private fun gone(tag: String) = rule.onAllNodesWithTag(tag).fetchSemanticsNodes().isEmpty()

    private fun width(tag: String) = rule.onNodeWithTag(tag).getBoundsInRoot().let { (it.right - it.left).value }

    private fun row(title: String) = rule.onNode(hasTestTag("vault-row") and hasText(title, substring = true))

    /** The titles of the listed rows (of this test's two items). */
    private fun rowTitles(): Set<String> = listOf("Example account", "Garage code")
        .filter { rule.onAllNodes(hasTestTag("vault-row") and hasText(it, substring = true)).fetchSemanticsNodes().isNotEmpty() }
        .toSet()

    private fun rowCount() = rule.onAllNodesWithTag("vault-row").fetchSemanticsNodes().size

    /** A sidebar row; the sidebar scrolls when its rows are taller than the window. */
    private fun choose(tag: String) {
        rule.onNodeWithTag(tag).performScrollTo().performClick()
        rule.waitForIdle()
    }

    @Test fun expanded_width_shows_the_sidebar_list_and_detail_and_no_tab_bar() {
        show(DpSize(1280.dp, 800.dp))
        rule.onNodeWithTag("sidebar").assertIsDisplayed()
        assertTrue("no tab bar beside the sidebar", gone("tab-bar"))
        rule.onNodeWithTag("sidebar-all").assertIsSelected()
        rule.onNodeWithTag("list-pane").assertIsDisplayed()
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.PaneTitle, "All items"))
        rule.onNodeWithTag("detail-empty").assertIsDisplayed()
        rule.onNodeWithTag("detail-pane").assert(SemanticsMatcher.expectValue(SemanticsProperties.PaneTitle, "Item details"))
        row("Example account").performClick()
        rule.onNodeWithTag("item-detail").assertIsDisplayed()
        row("Example account").assertIsDisplayed().assert(SemanticsMatcher.expectValue(SemanticsProperties.Selected, true))
        assertTrue(gone("detail-empty"))
        // Back on the detail closes it; the list stays.
        rule.onNodeWithContentDescription("Back").performClick()
        rule.onNodeWithTag("detail-empty").assertIsDisplayed()
        rule.onNodeWithTag("sidebar").assertIsDisplayed()
    }

    /** 840-999 dp: a 200 dp sidebar; from 1000 dp: 300 dp. The list and the detail split the rest half and half. */
    @Test fun the_sidebar_width_and_the_panes_split_the_rest() {
        show(DpSize(840.dp, 800.dp))
        assertColumns(840)
        row("Example account").performClick()
        rule.onNodeWithTag("item-detail").assertIsDisplayed()
        assertColumns(840)
        size = DpSize(1280.dp, 800.dp)
        rule.waitForIdle()
        assertColumns(1280)
    }

    private fun assertColumns(window: Int) {
        assertEquals("sidebar at $window dp", PaneLayout.sidebarWidthDp(window).toFloat(), width("sidebar"), 1f)
        val list = width("list-pane")
        val detail = width("detail-pane")
        assertEquals("list pane at $window dp", PaneLayout.listWidthDp(PaneLayout.contentWidthDp(window)).toFloat(), list, 1f)
        assertTrue("list $list and detail $detail differ by at most 2 dp", kotlin.math.abs(list - detail) <= 2.5f)
    }

    @Test fun medium_width_keeps_the_phone_layout() {
        show(DpSize(700.dp, 900.dp))
        assertTrue(gone("sidebar"))
        assertTrue(gone("list-detail-panes"))
        rule.onNodeWithTag("tab-bar").assertIsDisplayed()
        row("Example account").performClick()
        rule.onNodeWithTag("item-detail").assertIsDisplayed()
        assertTrue(gone("vault-row"))
    }

    @Test fun compact_width_keeps_the_phone_layout() {
        show(DpSize(400.dp, 800.dp))
        assertTrue(gone("sidebar"))
        assertTrue(gone("list-detail-panes"))
        rule.onNodeWithTag("tab-bar").assertIsDisplayed()
        assertEquals(2, rowCount())
        row("Example account").performClick()
        rule.onNodeWithTag("item-detail").assertIsDisplayed()
        assertTrue(gone("vault-row"))
        rule.onNodeWithContentDescription("Back").performClick()
        rule.waitForIdle()
        assertEquals(2, rowCount())
        assertTrue(gone("item-detail"))
    }

    @Test fun each_sidebar_row_filters_the_list() {
        show(DpSize(1280.dp, 800.dp))
        assertEquals(setOf("Example account", "Garage code"), rowTitles())
        assertTrue("the codes strip above All items", !gone("codes-row"))
        choose("sidebar-favorites")
        rule.onNodeWithTag("sidebar-favorites").assertIsSelected()
        rule.onNodeWithTag("sidebar-all").assertIsNotSelected()
        rule.onNodeWithTag("list-pane").assert(SemanticsMatcher.expectValue(SemanticsProperties.PaneTitle, "Favorites"))
        assertEquals(1, rowCount())
        assertEquals(setOf("Example account"), rowTitles())
        assertTrue("the codes strip above Favourites", !gone("codes-row"))
        choose("sidebar-codes")
        assertEquals(1, rowCount())
        assertTrue("2FA codes lists the codes itself", gone("codes-row"))
        assertEquals(setOf("Garage code"), rowTitles())
        choose("sidebar-kind-web")
        assertEquals(setOf("Example account"), rowTitles())
        assertEquals(1, rowCount())
        assertTrue(gone("codes-row"))
        choose("sidebar-kind-note")
        assertEquals(setOf("Garage code"), rowTitles())
        assertEquals(1, rowCount())
        choose("sidebar-collection-$WORK")
        rule.onNodeWithTag("sidebar-collection-$WORK").assertIsSelected()
        rule.onNodeWithTag("list-pane").assert(SemanticsMatcher.expectValue(SemanticsProperties.PaneTitle, "Work"))
        assertEquals(setOf("Garage code"), rowTitles())
        assertEquals(1, rowCount())
        assertTrue("no chip: the collection is the chosen row", gone("collection-filter-chip"))
        choose("sidebar-all")
        assertEquals(2, rowCount())
        // Manage collections opens Vault › Collections over the layout; Back returns.
        choose("sidebar-manage-collections")
        assertTrue(gone("sidebar-layout"))
        systemBack()
        rule.onNodeWithTag("sidebar").assertIsDisplayed()
    }

    @Test fun a_row_with_nothing_in_it_says_so() {
        show(Store(StoreSnapshot(mapOf(code("n1", "Garage code", 5)))), DpSize(1280.dp, 800.dp))
        choose("sidebar-favorites")
        assertTrue(gone("vault-row"))
        rule.onNodeWithTag("section-empty").assertIsDisplayed()
        // No web login: no Browser type row.
        assertTrue(gone("sidebar-kind-web"))
    }

    @Test fun sync_security_and_settings_replace_the_list_and_the_detail() {
        show(DpSize(1280.dp, 800.dp))
        row("Example account").performClick()
        rule.onNodeWithTag("item-detail").assertIsDisplayed()
        choose("sidebar-settings")
        rule.onNodeWithTag("sidebar-settings").assertIsSelected()
        rule.onNodeWithTag("sidebar-all").assertIsNotSelected()
        assertTrue(gone("list-pane"))
        assertTrue(gone("item-detail"))
        rule.onNodeWithTag("screen-pane").assertIsDisplayed()
        rule.onNodeWithTag("settings-list").assertIsDisplayed()
        assertTrue("no tab bar under Settings either", gone("tab-bar"))
        assertEquals(PaneLayout.contentWidthDp(1280).toFloat(), width("screen-pane"), 1f)
        choose("sidebar-sync")
        rule.onNodeWithTag("sidebar-sync").assertIsSelected()
        assertTrue(gone("settings-list"))
        rule.onNode(isHeading() and hasText("Sync")).assertIsDisplayed()
        choose("sidebar-security")
        rule.onNodeWithTag("security-check").assertIsDisplayed()
        assertTrue(gone("list-pane"))
        // Back to the vault: the open item comes back beside the list (the iPad keeps it).
        choose("sidebar-all")
        rule.onNodeWithTag("list-pane").assertIsDisplayed()
        rule.onNodeWithTag("item-detail").assertIsDisplayed()
    }

    @Test fun back_closes_the_item_first_and_a_screen_returns_to_the_vault() {
        show(DpSize(1280.dp, 800.dp))
        choose("sidebar-favorites")
        row("Example account").performClick()
        rule.onNodeWithTag("item-detail").assertIsDisplayed()
        choose("sidebar-settings")
        rule.onNodeWithTag("settings-list").assertIsDisplayed()
        // Back on Settings: the vault, with the chosen row and the open item.
        systemBack()
        rule.onNodeWithTag("sidebar-favorites").assertIsSelected()
        rule.onNodeWithTag("item-detail").assertIsDisplayed()
        // Back again: the item closes first, the list and its row stay.
        systemBack()
        rule.onNodeWithTag("detail-empty").assertIsDisplayed()
        rule.onNodeWithTag("sidebar-favorites").assertIsSelected()
        assertEquals(setOf("Example account"), rowTitles())
    }

    /** A tablet turned between landscape (sidebar) and portrait (phone layout) keeps the open item and the chosen row. */
    @Test fun resizing_keeps_the_open_item_and_the_chosen_row() {
        show(DpSize(1280.dp, 800.dp))
        choose("sidebar-favorites")
        row("Example account").performClick()
        rule.onNodeWithTag("item-detail").assertIsDisplayed()
        size = DpSize(800.dp, 1280.dp)
        rule.waitForIdle()
        assertTrue(gone("sidebar"))
        assertTrue(gone("list-detail-panes"))
        rule.onNodeWithTag("item-detail").assertIsDisplayed()
        size = DpSize(1280.dp, 800.dp)
        rule.waitForIdle()
        rule.onNodeWithTag("item-detail").assertIsDisplayed()
        rule.onNodeWithTag("sidebar-favorites").assertIsSelected()
        row("Example account").assertIsDisplayed().assert(SemanticsMatcher.expectValue(SemanticsProperties.Selected, true))
        // A screen row too: Settings on the tablet is the Settings tab on the phone layout, and back.
        choose("sidebar-settings")
        size = DpSize(800.dp, 1280.dp)
        rule.waitForIdle()
        rule.onNodeWithTag("tab-settings").assertIsSelected()
        size = DpSize(1280.dp, 800.dp)
        rule.waitForIdle()
        rule.onNodeWithTag("sidebar-settings").assertIsSelected()
        rule.onNodeWithTag("settings-list").assertIsDisplayed()
    }

    @Test fun the_sidebar_reads_as_tabs_with_headings() {
        show(DpSize(1280.dp, 800.dp))
        val tab = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab)
        for (tag in listOf("sidebar-all", "sidebar-favorites", "sidebar-codes", "sidebar-kind-web", "sidebar-sync", "sidebar-settings")) {
            rule.onNodeWithTag(tag).assert(tab)
        }
        rule.onNodeWithTag("sidebar-manage-collections").assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Button))
        for (heading in listOf("Types", "Collections")) rule.onNode(isHeading() and hasText(heading)).assertIsDisplayed()
        rule.onNodeWithTag("sidebar").assert(SemanticsMatcher.expectValue(SemanticsProperties.PaneTitle, "Vault"))
    }

    @Test fun right_to_left_puts_the_sidebar_on_the_right() {
        rtl = true
        show(DpSize(1280.dp, 800.dp))
        val sidebar = rule.onNodeWithTag("sidebar").getBoundsInRoot()
        val list = rule.onNodeWithTag("list-pane").getBoundsInRoot()
        val detail = rule.onNodeWithTag("detail-pane").getBoundsInRoot()
        assertTrue("sidebar $sidebar right of list $list", sidebar.left >= list.right)
        assertTrue("list $list right of detail $detail", list.left >= detail.right)
    }

    private fun codes(n: Int): Store = Store(StoreSnapshot((1..n).associate { i -> code("t$i", "Token $i", i.toLong()) }))

    private fun showCodes(n: Int, at: DpSize) = show(codes(n), at, waitTag = "code-tile")

    /** Each composed code tile's bounds in dp (ForcedSize may change the density, so never raw pixels). */
    private fun tileBounds(): List<androidx.compose.ui.geometry.Rect> {
        val all = rule.onAllNodesWithTag("code-tile")
        return (0 until all.fetchSemanticsNodes().size).map { i ->
            all[i].getBoundsInRoot().let { androidx.compose.ui.geometry.Rect(it.left.value, it.top.value, it.right.value, it.bottom.value) }
        }
    }

    /** The tokens whose card shows (wholly or partly) in the strip. */
    private fun shownTitles(): Set<String> {
        val all = rule.onAllNodesWithTag("code-tile")
        return all.fetchSemanticsNodes().indices.filter { i -> all[i].getBoundsInRoot().let { (it.right - it.left).value > 0.5f } }
            .map { i -> all[i].fetchSemanticsNode().config[SemanticsProperties.ContentDescription].joinToString().substringBefore(",") }.toSet()
    }

    /**
     * How many tiles show at least partly, and how many show whole. Semantics bounds are clipped to the strip, so a
     * cut-off card is narrower than the others.
     */
    private fun visibleTiles(): Pair<Int, Int> {
        val strip = rule.onNodeWithTag("codes-strip").getBoundsInRoot()
        val card = CodeStrip.cardWidth(strip.right.value - strip.left.value + 2 * CodeStrip.EDGE_DP)
        val shown = tileBounds().filter { it.width > 0.5f }
        return shown.size to shown.count { it.width >= card - 1f }
    }

    @Test fun three_columns_show_exactly_three_code_cards_and_a_swipe_reveals_the_fourth() {
        // The narrowest three-column window: 840 dp, a 200 dp sidebar and a 319 dp list pane.
        val w = 840.dp
        showCodes(5, DpSize(w, 900.dp))
        assertEquals("partly or wholly visible at $w: ${tileBounds()}", 3 to 3, visibleTiles())
        // Equal widths, and the cards stay readable (over 70 dp each).
        val tiles = tileBounds()
        assertTrue(tiles.map { it.width }.distinct().let { ws -> ws.max() - ws.min() < 1f })
        assertTrue("cards ${tiles.map { it.width }}", tiles.all { it.width > 70f })
        assertCodesNotClipped()
        val before = shownTitles()
        assertEquals(3, before.size)
        rule.onNodeWithTag("codes-strip").performTouchInput { swipeLeft() }
        rule.waitForIdle()
        val after = shownTitles()
        assertTrue("a fourth card shows after the swipe: $before -> $after", (after - before).isNotEmpty())
        // The fling snaps to a card edge: again three whole cards.
        assertEquals("after the swipe at $w", 3 to 3, visibleTiles())
    }

    /** Every code's digits fit their card on one line (the text never overflows its width). */
    private fun assertCodesNotClipped() {
        val codes = rule.onAllNodesWithTag("code-text", useUnmergedTree = true)
        val n = codes.fetchSemanticsNodes().size
        assertTrue(n > 0)
        for (i in 0 until n) {
            val results = ArrayList<androidx.compose.ui.text.TextLayoutResult>()
            codes[i].fetchSemanticsNode().config[androidx.compose.ui.semantics.SemanticsActions.GetTextLayoutResult].action!!.invoke(results)
            assertTrue("code $i overflows its card", !results.single().didOverflowWidth)
        }
    }

    @Test fun three_columns_with_two_codes_keep_the_three_card_width_from_the_leading_edge() {
        showCodes(2, DpSize(1280.dp, 900.dp))
        val strip = rule.onNodeWithTag("codes-strip").getBoundsInRoot()
        val tiles = tileBounds().sortedBy { it.left }
        val expected = CodeStrip.cardWidth(strip.right.value - strip.left.value + 2 * CodeStrip.EDGE_DP)
        assertEquals(2, tiles.size)
        for (t in tiles) assertEquals(expected, t.width, 1f)
        assertEquals(strip.left.value, tiles[0].left, 1f)
    }

    @Test fun the_phone_layout_keeps_its_code_strip() {
        showCodes(5, DpSize(420.dp, 900.dp))
        assertTrue(gone("codes-strip"))
        // The first card is whole; the phone strip still lets the next card peek in at 160 dp each.
        assertEquals(160f, tileBounds().minBy { it.left }.width, 1f)
    }

    // Proof screenshots (docs/reports/screens-2026-12-01). Run on an emulator set to the same size in dp (adb shell wm
    // size 2560x1600 and wm density 320 for 1280x800; 1680x2400 at 320 for 840x1200) so each capture is 1:1.

    /** A vault worth looking at: logins, codes, a favourite and two collections. */
    private fun showcase(): Store {
        val family = "f0000000-0000-4000-8000-000000000003"
        val store = Store(StoreSnapshot(mapOf(
            web("w1", "Example account", "sam@example.com", favorite = true, updated = 30),
            web("w2", "Bank of Example", "sam.lee", updated = 29),
            web("w3", "Mail", "sam@example.org", updated = 28),
            web("w4", "Photo library", "samlee", updated = 27),
            code("c1", "Cloud console", 26), code("c2", "Code host", 25), code("c3", "VPN", 24), code("c4", "Router", 23),
            collection(WORK, "Work"), collection(family, "Family"),
        )))
        ItemCollections.commitAll(store, VaultItem.items(store.snapshot).filter { it.id in setOf("w2", "c1", "c3").map(::uuid) }, setOf(WORK))
        ItemCollections.commitAll(store, VaultItem.items(store.snapshot).filter { it.id == uuid("w4") }, setOf(family))
        return store
    }

    private fun shot(name: String) {
        rule.waitForIdle()
        val bmp = rule.onRoot().captureToImage().asAndroidBitmap()
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        java.io.File(ctx.filesDir, "screens").apply { mkdirs() }.resolve(name).outputStream()
            .use { bmp.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it) }
    }

    @Test fun screenshot_three_column_selected() {
        show(showcase(), DpSize(1280.dp, 800.dp))
        row("Example account").performClick()
        rule.waitUntil(5_000) { !gone("item-detail") }
        assertEquals(3 to 3, visibleTiles())
        shot("android-tablet-three-column.png")
    }

    @Test fun screenshot_three_column_empty() {
        show(showcase(), DpSize(1280.dp, 800.dp))
        rule.onNodeWithTag("detail-empty").assertIsDisplayed()
        shot("android-tablet-three-column-empty.png")
    }

    @Test fun screenshot_settings() {
        show(showcase(), DpSize(1280.dp, 800.dp))
        choose("sidebar-settings")
        rule.onNodeWithTag("settings-list").assertIsDisplayed()
        shot("android-tablet-settings.png")
    }

    @Test fun screenshot_840_wide() {
        show(showcase(), DpSize(840.dp, 1200.dp))
        row("Example account").performClick()
        rule.waitUntil(5_000) { !gone("item-detail") }
        assertEquals(3 to 3, visibleTiles())
        assertCodesNotClipped()
        shot("android-tablet-three-column-840.png")
    }

    private companion object {
        const val WORK = "f0000000-0000-4000-8000-000000000002"
    }
}
