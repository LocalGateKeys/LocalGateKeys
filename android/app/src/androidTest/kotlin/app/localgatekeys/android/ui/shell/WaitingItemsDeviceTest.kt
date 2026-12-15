package app.localgatekeys.android.ui.shell

import android.graphics.Bitmap
import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import app.localgatekeys.android.editor.SaveResult
import app.localgatekeys.android.pro.FreePlace
import app.localgatekeys.android.trash.PhoneTrash
import app.localgatekeys.android.ui.detail.ItemDetailScreen
import app.localgatekeys.android.ui.detail.WaitingSeams
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.getBoundsInRoot
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import app.localgatekeys.android.detail.ClipboardSink
import app.localgatekeys.android.detail.SecretClipboard
import app.localgatekeys.android.history.FeatureSeams
import app.localgatekeys.android.history.HistoryRecorder
import app.localgatekeys.android.i18n.appTxt
import app.localgatekeys.android.importing.ImportReview
import app.localgatekeys.android.pro.LocalWaitingList
import app.localgatekeys.android.pro.WaitingItems
import app.localgatekeys.android.settings.AppSettings
import app.localgatekeys.android.settings.MemoryStore
import app.localgatekeys.android.trash.LocalData
import app.localgatekeys.android.trash.LocalDataHosting
import app.localgatekeys.android.ui.detail.CopyToast
import app.localgatekeys.android.ui.detail.DetailSeams
import app.localgatekeys.android.ui.editor.EditorSeams
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.ui.vault.VaultSeams
import app.localgatekeys.android.ui.vault.WaitingRowStyle
import app.localgatekeys.android.unlock.LockScheduler
import app.localgatekeys.android.unlock.LockTimer
import app.localgatekeys.android.vault.Copier
import app.localgatekeys.android.vault.VaultItem
import app.localgatekeys.android.vault.VaultListModel
import app.localgatekeys.core.importing.ImportFormat
import app.localgatekeys.core.importing.ImportSource
import app.localgatekeys.core.pro.LockedItems
import app.localgatekeys.core.primitives.SystemRandomSource
import app.localgatekeys.core.primitives.UnixClock
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import java.io.File
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Items waiting for Pro on the device (contract 2026-12-01 L8): a 30-login import on a free vault lists 7 usable items
 * and 23 with the blurred "Pro required" row, a waiting item's detail shows no secret and offers Delete and the free place
 * state, deleting a usable item frees a place that "Use this item" takes, and Pro makes every item usable.
 */
class WaitingItemsDeviceTest {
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
    private class Store : ItemStore {
        @Volatile var snapshot = StoreSnapshot()
        override fun load() = snapshot
        @Synchronized override fun commit(change: StoreChange) {
            check(change.baseRevision == snapshot.revision)
            snapshot = StoreSnapshot(change.records, change.meta, change.sync, snapshot.revision + 1, snapshot.shares)
        }
    }

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val dir = File(context.cacheDir, "waiting-device-test")

    /** Local data in memory that tells the registry about every write, as `PhoneLocalData` does. */
    private inner class Local : LocalDataHosting {
        var data: LocalData = LocalData.EMPTY
        override val localData: LocalData get() = data
        override fun commitLocalData(data: LocalData) {
            this.data = data
            WaitingItems.written(dir, data.lockedItems)
        }
        init { WaitingItems.opened(dir, emptyList()) }
    }

    private val clock = FixedClock(1_800_000_000)
    private val settings = AppSettings(MemoryStore())
    private val clipboard = SecretClipboard(MemorySink(), settings, NoTimers, clock).also { it.focusChanged(true) }
    private val toast = CopyToast(CopyToast.showsOwnMessage(Build.VERSION.SDK_INT))
    private val txt = appTxt()

    @Before fun reset() {
        WaitingItems.closed()
        WaitingItems.isPro = { false }
    }

    @After fun clean() {
        WaitingItems.closed()
        WaitingItems.isPro = { false }
    }

    private fun csv(n: Int): ByteArray {
        val b = StringBuilder("name,url,username,password\n")
        for (i in 1..n) b.append("Site ${"%02d".format(i)},https://site$i.example.com,user$i@example.com,Secret-pw-$i\n")
        return b.toString().toByteArray()
    }

    private fun waitingBadges() = rule.onAllNodesWithTag("vault-row-waiting", useUnmergedTree = true).fetchSemanticsNodes().size

    private fun shot(name: String) {
        val bmp = rule.onRoot().captureToImage().asAndroidBitmap()
        File(context.filesDir, "screens").apply { mkdirs() }.resolve(name).outputStream().use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    @Test fun a_thirty_login_import_lists_seven_usable_and_twenty_three_waiting_and_pro_frees_them() {
        val store = Store()
        val local = Local()
        val list = LocalWaitingList(local)
        // The import the Import screen runs: the list first, then the records (ImportReview.commit).
        val review = ImportReview(
            ImportSource.candidates(csv(30), ImportFormat.CHROME), store.load(), false, clock, SystemRandomSource(), txt,
            ImportFormat.CHROME, waitingList = list,
        )
        val out = review.commit(store)
        assertEquals(30, out.created)
        assertEquals(30 - LockedItems.FREE_LIMIT, out.waiting)
        val all = VaultItem.items(store.snapshot)
        val usable = all.filter { !it.locked }
        val waiting = all.filter { it.locked }
        assertEquals(LockedItems.FREE_LIMIT, usable.size)
        assertEquals(30 - LockedItems.FREE_LIMIT, waiting.size)

        val model = VaultListModel(store, txt)
        val seams = VaultSeams(clipboard = Copier { _, _ -> }, clock = clock, isPro = { WaitingItems.isPro() })
        val features = FeatureSeams(local, HistoryRecorder(local, { false }, clock), { false }, { true }, {})
        rule.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(420.dp, 3400.dp))) {
                LgkTheme {
                    RootScaffold(model, settings, seams, DetailSeams(clipboard, toast), editor = EditorSeams(store), featurePack = features)
                }
            }
        }
        rule.waitUntil(5_000) { model.items.value.size == 30 && rule.onAllNodesWithTag("vault-row").fetchSemanticsNodes().isNotEmpty() }
        assertEquals(30 - LockedItems.FREE_LIMIT, model.waitingCount.value)
        val rows = rule.onAllNodesWithTag("vault-row").fetchSemanticsNodes().size
        assertEquals("rows shown: $rows", 30, rows)
        assertEquals(30 - LockedItems.FREE_LIMIT, waitingBadges())
        rule.onNodeWithTag("vault-waiting-line").assertIsDisplayed()
            .assert(hasText("23", substring = true))
        shot("android-waiting-list.png")

        // A waiting item: the banner, no secret, no copy, Delete in the toolbar, and no free place to use it.
        val first = waiting.first()
        rule.onNode(hasTestTag("vault-row") and hasContentDescription("${first.title}, Pro required")).performClick()
        rule.onNodeWithTag("detail-waiting-banner").assertIsDisplayed()
        rule.onNodeWithTag("detail-delete").assertIsDisplayed()
        rule.onNodeWithTag("detail-favorite").assertDoesNotExist()
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("detail-no-free-place").fetchSemanticsNodes().isNotEmpty() }
        rule.onNodeWithTag("detail-use-item").assertDoesNotExist()
        rule.onAllNodes(hasContentDescription("Copy", substring = true)).assertCountEquals(0)
        rule.onAllNodes(hasText("Secret-pw", substring = true)).assertCountEquals(0)
        rule.onAllNodes(hasContentDescription("Reveal", substring = true)).assertCountEquals(0)
        shot("android-waiting-detail.png")
        // Delete works on a waiting item: the record goes; nothing usable changes.
        rule.onNodeWithTag("detail-delete").performClick()
        rule.onNodeWithTag("confirm-delete").performClick()
        rule.waitUntil(5_000) { model.items.value.size == 29 && rule.onAllNodesWithTag("vault-row").fetchSemanticsNodes().isNotEmpty() }
        assertTrue(store.snapshot.records[first.id] == null)
        rule.waitUntil(5_000) { waitingBadges() == 22 }

        // Delete a usable item (the editor's delete, as the Edit screen runs it): one free place opens, and
        // "Use this item" takes it (the record, then the list).
        val gone = usable.first()
        assertEquals(SaveResult.SAVED, PhoneTrash.deleteItem(gone.id, store, clock, null))
        model.reload()
        rule.waitUntil(5_000) { model.items.value.size == 28 && rule.onAllNodesWithTag("vault-row").fetchSemanticsNodes().isNotEmpty() }
        val second = waiting[1]
        rule.onNode(hasTestTag("vault-row") and hasContentDescription("${second.title}, Pro required")).performClick()
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("detail-use-item").fetchSemanticsNodes().isNotEmpty() }
        rule.onNodeWithTag("detail-free-places").assertIsDisplayed()
        rule.onNodeWithTag("detail-use-item").performScrollTo().performClick()
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("detail-waiting").fetchSemanticsNodes().isEmpty() }
        assertTrue(second.id !in local.data.lockedItems)
        assertEquals(LockedItems.FREE_LIMIT, VaultItem.items(store.snapshot).count { !it.locked })
        // Now usable: its password shows a Copy action.
        rule.onAllNodes(hasContentDescription("Copy", substring = true)).fetchSemanticsNodes().let { assertTrue("copy shown", it.isNotEmpty()) }
        rule.onNodeWithContentDescription("Back").performClick()
        rule.waitUntil(5_000) { waitingBadges() == 21 }

        // Pro: the list is cleared once and every item is usable; nothing waits.
        WaitingItems.isPro = { true }
        assertTrue(list.clear())
        model.reload()
        rule.waitUntil(5_000) { waitingBadges() == 0 }
        rule.onNodeWithTag("vault-waiting-line").assertDoesNotExist()
        assertEquals(28, VaultItem.items(store.snapshot).count { !it.locked })
    }

    /** The waiting detail's actions: Export this item and, with no free place, Upgrade; "Use this item" with one. */
    @Test fun a_waiting_detail_offers_export_and_upgrade_and_use_when_a_place_is_free() {
        val store = Store()
        val local = Local()
        val review = ImportReview(
            ImportSource.candidates(csv(8), ImportFormat.CHROME), store.load(), false, clock, SystemRandomSource(), txt,
            ImportFormat.CHROME, waitingList = LocalWaitingList(local),
        )
        review.commit(store)
        val item = VaultItem.items(store.snapshot).single { it.locked }
        var places by mutableStateOf(0)
        var exported: String? = null
        var upgraded = 0
        val waitingSeams = WaitingSeams(
            freePlaces = { places },
            use = { FreePlace.Result(FreePlace.Outcome.USED, it.title) },
            export = { exported = it.id },
            upgrade = { upgraded++ },
        )
        rule.setContent {
            LgkTheme {
                key(places) {
                    ItemDetailScreen(item, clock, true, settings.clipboardExpiry, DetailSeams(clipboard, toast, waiting = waitingSeams), onBack = {})
                }
            }
        }
        rule.onNodeWithTag("detail-waiting-banner").assertIsDisplayed()
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("detail-waiting-upgrade").fetchSemanticsNodes().isNotEmpty() }
        rule.onNodeWithTag("detail-no-free-place").assertIsDisplayed()
        rule.onNodeWithTag("detail-waiting-upgrade").performClick()
        assertEquals(1, upgraded)
        rule.onNodeWithTag("detail-export-item").performScrollTo().performClick()
        assertEquals(item.id, exported)
        rule.onAllNodes(hasContentDescription("Copy", substring = true)).assertCountEquals(0)
        // One free place: "Use this item" with the count under it, and no upgrade.
        places = 1
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("detail-use-item").fetchSemanticsNodes().isNotEmpty() }
        rule.onNodeWithTag("detail-free-places").assertIsDisplayed()
        rule.onNodeWithTag("detail-waiting-upgrade").assertDoesNotExist()
    }

    /**
     * Three columns at 840 dp (the narrowest): the waiting detail fits its 319 dp pane (banner, actions and fields inside
     * it, nothing clipped).
     */
    @Test fun the_waiting_detail_fits_the_narrowest_detail_pane() {
        val store = Store()
        val local = Local()
        ImportReview(
            ImportSource.candidates(csv(8), ImportFormat.CHROME), store.load(), false, clock, SystemRandomSource(), txt,
            ImportFormat.CHROME, waitingList = LocalWaitingList(local),
        ).commit(store)
        val item = VaultItem.items(store.snapshot).single { it.locked }
        val model = VaultListModel(store, txt)
        val seams = VaultSeams(clipboard = Copier { _, _ -> }, clock = clock)
        rule.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(840.dp, 900.dp))) {
                LgkTheme { RootScaffold(model, settings, seams, DetailSeams(clipboard, toast), editor = EditorSeams(store)) }
            }
        }
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("vault-row").fetchSemanticsNodes().isNotEmpty() }
        rule.onNode(hasTestTag("vault-row") and hasContentDescription("${item.title}, Pro required")).performClick()
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("detail-no-free-place").fetchSemanticsNodes().isNotEmpty() }
        val pane = rule.onNodeWithTag("detail-pane").getBoundsInRoot()
        val content = PaneLayout.contentWidthDp(840)
        assertEquals((content - PaneLayout.listWidthDp(content) - 1).toFloat(), (pane.right - pane.left).value, 2.5f)
        for (tag in listOf("detail-waiting", "detail-waiting-banner", "detail-no-free-place", "detail-delete")) {
            val b = rule.onNodeWithTag(tag).getBoundsInRoot()
            assertTrue("$tag inside the detail pane: $b in $pane", b.left >= pane.left && b.right <= pane.right + 0.5.dp)
            assertTrue("$tag has room", (b.right - b.left).value > 0f && (b.bottom - b.top).value > 0f)
        }
        rule.onNodeWithTag("detail-waiting-banner").assertIsDisplayed()
    }

    private fun csvWithCodes(n: Int): ByteArray {
        val b = StringBuilder("name,url,username,password,totp\n")
        for (i in 1..n) b.append("Site ${"%02d".format(i)},https://site$i.example.com,user$i@example.com,Secret-pw-$i,JBSWY3DPEHPK3PXP\n")
        return b.toString().toByteArray()
    }

    /**
     * The tablet sidebar (iPad parity): 2FA codes never lists an item waiting for Pro; the type row and All items still
     * list it, blurred under its pill.
     */
    @Test fun the_sidebar_codes_row_never_lists_a_waiting_item() {
        val store = Store()
        val local = Local()
        ImportReview(
            ImportSource.candidates(csvWithCodes(8), ImportFormat.CHROME), store.load(), false, clock, SystemRandomSource(), txt,
            ImportFormat.CHROME, waitingList = LocalWaitingList(local),
        ).commit(store)
        val all = VaultItem.items(store.snapshot)
        val waiting = all.single { it.locked }
        val kind = waiting.kind
        val model = VaultListModel(store, txt)
        val seams = VaultSeams(clipboard = Copier { _, _ -> }, clock = clock)
        rule.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(1280.dp, 1400.dp))) {
                LgkTheme { RootScaffold(model, settings, seams, DetailSeams(clipboard, toast), editor = EditorSeams(store)) }
            }
        }
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("vault-row").fetchSemanticsNodes().size == 8 }
        assertEquals(1, waitingBadges())
        rule.onNodeWithTag("sidebar-codes").performClick()
        rule.waitForIdle()
        assertEquals(0, waitingBadges())
        rule.onAllNodes(hasTestTag("vault-row") and hasContentDescription("${waiting.title}, Pro required")).assertCountEquals(0)
        assertEquals(all.count { it.hasTotp }, rule.onAllNodesWithTag("vault-row").fetchSemanticsNodes().size)
        rule.onNodeWithTag("sidebar-kind-$kind").performClick()
        rule.waitForIdle()
        assertEquals(1, waitingBadges())
        rule.onNode(hasTestTag("vault-row") and hasContentDescription("${waiting.title}, Pro required")).assertIsDisplayed()
    }

    /**
     * A waiting row: one "Pro required" pill over hidden content (blurred from Android 12, placeholder bars before),
     * announced once as "<title>, Pro required", same height as a usable row, and a tap opens its detail.
     */
    @Test fun a_waiting_row_is_hidden_under_one_pill_and_opens_its_detail() {
        val store = Store()
        val local = Local()
        ImportReview(
            ImportSource.candidates(csv(8), ImportFormat.CHROME), store.load(), false, clock, SystemRandomSource(), txt,
            ImportFormat.CHROME, waitingList = LocalWaitingList(local),
        ).commit(store)
        val all = VaultItem.items(store.snapshot)
        val item = all.single { it.locked }
        val normal = all.first { !it.locked }
        val model = VaultListModel(store, txt)
        val seams = VaultSeams(clipboard = Copier { _, _ -> }, clock = clock)
        rule.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(DpSize(420.dp, 1400.dp))) {
                LgkTheme { RootScaffold(model, settings, seams, DetailSeams(clipboard, toast), editor = EditorSeams(store)) }
            }
        }
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("vault-row").fetchSemanticsNodes().size == 8 }
        assertEquals(1, waitingBadges())
        val row = rule.onNode(hasTestTag("vault-row") and hasContentDescription("${item.title}, Pro required"))
        row.assertIsDisplayed()
        // Announced once: the merged row carries the label and no readable title or username text.
        val merged = row.fetchSemanticsNode().config
        assertEquals(listOf("${item.title}, Pro required"), merged.getOrNull(SemanticsProperties.ContentDescription))
        assertTrue(merged.getOrNull(SemanticsProperties.Text).isNullOrEmpty())
        rule.onAllNodes(hasText(item.username, substring = true)).assertCountEquals(0)
        // Placeholder bars only where blur is not available.
        val bars = rule.onAllNodesWithTag("vault-row-placeholder", useUnmergedTree = true).fetchSemanticsNodes().size
        if (WaitingRowStyle.current() == WaitingRowStyle.Mode.BLUR) assertEquals(0, bars) else assertEquals(2, bars)
        // A usable row: no pill, its own text, and the same height.
        val usable = rule.onNode(hasTestTag("vault-row") and hasText(normal.title, substring = true))
        usable.assertIsDisplayed()
        val h1 = row.getBoundsInRoot().let { it.bottom - it.top }
        val h2 = usable.getBoundsInRoot().let { it.bottom - it.top }
        assertEquals(h2.value, h1.value, 0.5f)
        shot(if (WaitingRowStyle.current() == WaitingRowStyle.Mode.BLUR) "waiting-row.png" else "android-waiting-list-api29.png")
        row.performClick()
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("detail-waiting-banner").fetchSemanticsNodes().isNotEmpty() }
        rule.onAllNodes(hasText(item.title, substring = true)).fetchSemanticsNodes().let { assertTrue("title in detail", it.isNotEmpty()) }
    }
}
