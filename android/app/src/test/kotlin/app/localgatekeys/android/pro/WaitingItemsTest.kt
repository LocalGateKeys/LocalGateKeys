package app.localgatekeys.android.pro

import app.localgatekeys.android.autofill.FillIndex
import app.localgatekeys.android.autofill.FillMatcher
import app.localgatekeys.android.autofill.FillTarget
import app.localgatekeys.android.autofill.SaveDecision
import app.localgatekeys.android.autofill.testRules
import app.localgatekeys.android.backup.CxfExportFlow
import app.localgatekeys.android.codes.PinResult
import app.localgatekeys.android.codes.PinnedCodes
import app.localgatekeys.android.collections.CollectionsModel
import app.localgatekeys.android.detail.ItemDetailModel
import app.localgatekeys.android.editor.CountingStore
import app.localgatekeys.android.editor.EditorKind
import app.localgatekeys.android.editor.EditorModel
import app.localgatekeys.android.editor.SaveResult
import app.localgatekeys.android.editor.numberedNotes
import app.localgatekeys.android.history.CleanUpModel
import app.localgatekeys.android.history.FeatureSeams
import app.localgatekeys.android.i18n.EnglishTxt
import app.localgatekeys.android.importing.ImportReview
import app.localgatekeys.android.reminders.Reminders
import app.localgatekeys.android.security.SecurityCheckModel
import app.localgatekeys.android.settings.AppSettings
import app.localgatekeys.android.settings.MemoryStore
import app.localgatekeys.android.share.ItemSharing
import app.localgatekeys.android.trash.LocalData
import app.localgatekeys.android.trash.LocalDataHosting
import app.localgatekeys.android.unlock.CountingRandom
import app.localgatekeys.android.unlock.TestClock
import app.localgatekeys.android.vault.QuickActions
import app.localgatekeys.android.vault.VaultItem
import app.localgatekeys.android.vault.card
import app.localgatekeys.android.vault.rec
import app.localgatekeys.android.vault.s
import app.localgatekeys.android.vault.snapshot
import app.localgatekeys.android.vault.webLogin
import app.localgatekeys.core.importing.ImportFormat
import app.localgatekeys.core.importing.ImportSource
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.pro.LockedItems
import app.localgatekeys.core.primitives.SystemRandomSource
import app.localgatekeys.core.records.UrlMatcher
import app.localgatekeys.core.share.ShareException
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import java.io.File
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/**
 * Items waiting for Pro (contract 2026-12-01 "free-import-locked-items") on Android: the local-data list, the registry
 * every gate reads, each gate at its call site, the walk over every public entry point that takes an item id, import
 * overflow, "Use this item", Pro clearing the list once, and an existing over-limit vault staying usable.
 */
class WaitingItemsTest {
    private val now = 1_800_000_000L
    private val dir = File("waiting-items-test-vault").absoluteFile
    private val txt = EnglishTxt()

    /** Local data in memory that tells the registry about every write, as `PhoneLocalData` does. */
    private inner class Local(start: List<String> = emptyList()) : LocalDataHosting {
        var data: LocalData = LocalData.EMPTY.withLockedItems(start)
        var failSaves = false
        override val localData: LocalData get() = data

        override fun commitLocalData(data: LocalData) {
            if (failSaves) throw java.io.IOException("save failed")
            this.data = data.validated()
            WaitingItems.written(dir, this.data.lockedItems)
        }

        init {
            WaitingItems.opened(dir, start)
        }
    }

    @Before fun reset() {
        WaitingItems.closed()
        WaitingItems.isPro = { false }
    }

    @After fun clean() {
        WaitingItems.closed()
        WaitingItems.isPro = { false }
    }

    private fun login(id: String, extra: Map<String, JsonValue> = emptyMap()): JsonValue.Obj =
        JsonValue.Obj(webLogin.fields + mapOf("id" to s(id), "label" to s("Site $id"), "scope" to rec("origin" to s("https://$id.example.com"))) + extra)

    private fun logins(n: Int, prefix: String = "l") = (1..n).map { login("$prefix$it") }

    private fun recordOf(store: CountingStore, id: String): Map<String, JsonValue> =
        ((store.snapshot.records[id] as JsonValue.Obj).fields["record"] as JsonValue.Obj).fields

    // ---- L1: the list in the local data ----

    @Test fun local_data_round_trips_the_list_and_old_or_damaged_files_read_empty() {
        val d = LocalData.EMPTY.withLockedItems(listOf("b", "a", "b"))
        assertEquals(listOf("b", "a"), d.lockedItems)
        val back = LocalData.decode(LocalData.encode(d))
        assertEquals(listOf("b", "a"), back.lockedItems)
        // A file written before the key existed: empty, and writing it again keeps it absent.
        val old = LocalData.decode(LocalData.encode(LocalData.EMPTY))
        assertEquals(emptyList<String>(), old.lockedItems)
        assertFalse(String(LocalData.encode(old), Charsets.UTF_8).contains(LocalData.LOCKED_ITEMS))
        // The stored form is the contract's `{"schema":1,"ids":[...]}`.
        assertTrue(String(LocalData.encode(d), Charsets.UTF_8).contains("\"locked_items\":{\"ids\":[\"b\",\"a\"],\"schema\":1}"))
        // A damaged value reads as no list (fail open), never as an error.
        val damaged = String(LocalData.encode(d), Charsets.UTF_8).replace("\"schema\":1", "\"schema\":9")
        assertEquals(emptyList<String>(), LocalData.decode(damaged.toByteArray()).lockedItems)
    }

    @Test fun the_local_list_prunes_ids_that_are_neither_live_nor_in_recently_deleted() {
        val d = LocalData.EMPTY.withLockedItems(listOf("gone", "live"))
        assertEquals(listOf("live"), d.withLockedPruned(listOf("live")).lockedItems)
    }

    @Test fun the_waiting_list_adds_arrivals_removes_and_clears_once() {
        val local = Local()
        val list = LocalWaitingList(local)
        list.arrive(listOf("x", "y"), live = emptyList())
        assertEquals(listOf("x", "y"), list.ids)
        assertTrue(WaitingItems.isWaiting("x"))
        // An earlier attempt's stray id is pruned on the next arrival (not live, not in Recently deleted).
        list.arrive(listOf("z"), live = listOf("x", "y"))
        assertEquals(listOf("x", "y", "z"), list.ids)
        list.remove(listOf("y"))
        assertEquals(listOf("x", "z"), list.ids)
        assertFalse(WaitingItems.isWaiting("y"))
        // L3: cleared the first time Pro is seen, then there is nothing left to clear.
        assertTrue(list.clear())
        assertFalse(list.clear())
        assertEquals(emptyList<String>(), local.data.lockedItems)
    }

    @Test fun an_arrival_that_cannot_be_saved_throws_so_nothing_is_written() {
        val local = Local()
        local.failSaves = true
        try {
            LocalWaitingList(local).arrive(listOf("x"), emptyList())
            fail("expected a failure")
        } catch (e: java.io.IOException) {
            // the caller writes nothing
        }
        assertEquals(emptyList<String>(), local.data.lockedItems)
    }

    // ---- the registry ----

    @Test fun pro_makes_everything_usable_and_losing_pro_later_locks_nothing() {
        val local = Local(listOf("l1"))
        assertTrue(WaitingItems.isWaiting("l1"))
        WaitingItems.isPro = { true }
        assertFalse(WaitingItems.isWaiting("l1"))
        assertEquals(emptySet<String>(), WaitingItems.ids)
        // The app clears the list the first time it sees Pro (MainActivity L3) ...
        assertTrue(LocalWaitingList(local).clear())
        // ... so a refund or expiry later locks nothing.
        WaitingItems.isPro = { false }
        assertFalse(WaitingItems.isWaiting("l1"))
        assertEquals(LockedItems.FREE_LIMIT + 3, ItemLimit.usableCount(snapshot(logins(LockedItems.FREE_LIMIT + 3))))
    }

    @Test fun a_pro_check_that_throws_counts_as_free() {
        Local(listOf("l1"))
        WaitingItems.isPro = { throw IllegalStateException("billing gone") }
        assertTrue(WaitingItems.isWaiting("l1"))
    }

    @Test fun locking_the_vault_drops_the_list() {
        Local(listOf("l1"))
        WaitingItems.closed()
        assertEquals(emptySet<String>(), WaitingItems.stored)
    }

    // ---- an existing vault never becomes waiting ----

    @Test fun an_existing_vault_over_the_limit_stays_usable() {
        // 12 items, no list (an older build, a refund): every item is usable; only new items are refused.
        val snap = snapshot(logins(LockedItems.FREE_LIMIT + 5))
        val items = VaultItem.items(snap)
        assertTrue(items.none { it.locked })
        assertTrue(items.all { it.copyablePassword != null })
        assertEquals(LockedItems.FREE_LIMIT + 5, ItemLimit.usableCount(snap))
        assertFalse(ItemLimit.allows(ItemLimit.Action.CREATE, snap, isPro = false))
        assertEquals(LockedItems.FREE_LIMIT + 5, FillIndex.build(snap).entries.size)
    }

    // ---- each gate at its call site, and the walk over every entry point that takes an id ----

    @Test fun every_public_entry_point_refuses_a_waiting_item() {
        val waitingLogin = login("w1")
        val usableLogin = login("u1")
        val snap = snapshot(listOf(waitingLogin, usableLogin, card))
        Local(listOf("w1", "c1"))
        // The vault list: metadata only, no secret.
        val items = VaultItem.items(snap).associateBy { it.id }
        val w = items.getValue("w1")
        assertTrue(w.locked)
        assertNull(w.copyablePassword)
        assertFalse(w.hasTotp)
        assertNull(w.openableUrl)
        assertEquals("Sample.User@example.com", w.username)
        assertFalse(items.getValue("u1").locked)
        // Long-press quick actions and the codes row.
        assertEquals(emptyList<Any>(), QuickActions.forItem(w))
        assertTrue(QuickActions.forItem(items.getValue("u1")).isNotEmpty())
        // Autofill datasets: the index and the matcher leave it out (also a stored index read while locked).
        val index = FillIndex.build(snap)
        assertEquals(listOf("u1"), index.entries.map { it.id })
        val unfiltered = FillIndex.build(snap, waiting = { false })
        val matcher = FillMatcher(UrlMatcher(testRules))
        assertTrue(matcher.match(unfiltered, FillTarget.Web("https://w1.example.com", "com.android.chrome")).isEmpty())
        // Autofill save: a waiting login is never the one updated.
        val save = SaveDecision.decide(snap, FillTarget.Web("https://w1.example.com", "com.android.chrome"), "Sample.User@example.com", "new-pass", true, matcher, unfiltered)
        assertEquals(SaveDecision.New, save)
        // Widget and tile codes: a waiting login cannot be pinned.
        val pins = PinnedCodes(AppSettings(MemoryStore()), { snap })
        assertEquals(PinResult.NEEDS_PRO, pins.pin("w1", isPro = false))
        // Share: never sealed.
        assertFalse(ItemSharing.canShare(w))
        try {
            ItemSharing.prepare(w, TestClock(now), CountingRandom())
            fail("a waiting item was sealed")
        } catch (e: ShareException) {
            assertEquals("waiting", e.code)
        }
        // Detail: metadata only, every copy refused.
        val sink = app.localgatekeys.android.detail.FakeClipboardSink()
        val clock = TestClock(now)
        val clip = app.localgatekeys.android.detail.SecretClipboard(sink, AppSettings(MemoryStore()), app.localgatekeys.android.unlock.ManualScheduler(clock), clock)
            .also { it.focusChanged(true) }
        val detail = ItemDetailModel(w, clock, clip, txt)
        assertTrue(detail.waiting)
        assertTrue(detail.fields.none { it.isSecret })
        assertTrue(detail.fields.none { it.value == "Maple-Orbit-7731" })
        detail.fields.forEach { detail.copy(it) }
        assertEquals(0, sink.history.size)
        assertFalse(detail.copyTotp())
        val cardDetail = ItemDetailModel(items.getValue("c1"), TestClock(now), clip, txt)
        assertTrue(cardDetail.fields.none { it.value.contains("4111") })
        // Editor: opening shows nothing to change and saving is refused.
        val store = CountingStore(snap)
        val editor = EditorModel(store, w, EditorKind.WEB, { false }, TestClock(now), CountingRandom(), txt)
        assertEquals(SaveResult.NEEDS_PRO, editor.save())
        assertEquals(0, store.commits)
        // Security check: not checked, and its password never reaches a breach check.
        assertEquals(listOf("u1"), SecurityCheckModel.healthLogins(VaultItem.items(snap)).map { it.id })
        // Clean-up: no finding or merge names it.
        // History restore: refused.
        val row = app.localgatekeys.core.history.ItemHistory.Row("h1", "w1", "entry", now - 10, "update", waitingLogin.fields)
        assertEquals(SaveResult.FAILED, FeatureSeams.restoreField(store, "w1", row, "password", TestClock(now)))
        // Reminders: none for a waiting typed item.
        assertFalse(Reminders.canHaveReminder(items.getValue("c1")))
        // Export: allowed by design (the CXF list includes it).
        assertTrue(CxfExportFlow.choices(snap, emptySet()).any { it.id == "w1" })
    }

    @Test fun clean_up_leaves_waiting_items_out_of_every_pair() {
        val a = login("a1")
        val b = login("b1", mapOf("scope" to rec("origin" to s("https://a1.example.com"))))
        val store = CountingStore(snapshot(listOf(a, b)))
        val model = CleanUpModel(store, null, TestClock(now), isPro = { true }, baseDomainOf = { it })
        assertEquals(2, model.records(store.snapshot).size)
        Local(listOf("b1"))
        assertEquals(listOf("a1"), model.records(store.snapshot).map { (it["id"] as JsonValue.Str).v })
        assertTrue(model.merge("a1", "b1") is CleanUpModel.Result.Refused)
    }

    @Test fun a_waiting_item_never_joins_a_shared_collection() {
        Local(listOf("w1"))
        val snap = snapshot(listOf(login("w1")))
        // No shared collection: personal moves are fine.
        assertFalse(CollectionsModel.refusesWaiting("w1", setOf("personal"), snap))
        assertFalse(CollectionsModel.refusesWaiting("u1", setOf("anything"), snap))
        // A shared collection (a `csl:` link to it): the waiting item is refused, an item not waiting is not.
        val family = "f0000000-0000-4000-8000-000000000001"
        val link = app.localgatekeys.core.sync.CollectionStates.LINK_PREFIX + family to
            app.localgatekeys.core.sync.CollectionStates.wrapper(app.localgatekeys.core.sync.CollectionStates.link(family, "edit", "owner"))
        val shared = snapshot(listOf(login("w1"), login("u1"))).let { it.copy(records = it.records + link) }
        assertTrue(CollectionsModel.refusesWaiting("w1", setOf(family), shared))
        assertTrue(CollectionsModel.refusesWaiting("w1", setOf("personal", family), shared))
        assertFalse(CollectionsModel.refusesWaiting("u1", setOf(family), shared))
        // Through the model: refused with the waiting message, and nothing is written.
        val store = CountingStore(shared)
        val model = CollectionsModel(store, null, TestClock(now), EnglishTxt())
        assertFalse(model.setMemberships("w1", "web", setOf(family)))
        assertEquals(EnglishTxt().s(app.localgatekeys.android.R.string.locked_item_waits), model.state.value.message)
        assertEquals(0, store.commits)
        assertEquals(shared, store.snapshot)
    }

    // ---- arrivals: import overflow and its report ----

    private fun csv(n: Int): ByteArray {
        val b = StringBuilder("name,url,username,password\n")
        for (i in 1..n) b.append("Site $i,https://site$i.example.com,user$i@example.com,pw-$i\n")
        return b.toString().toByteArray()
    }

    /** The store checks at each commit that the waiting ids it writes were stored first (list first, then records). */
    private class OrderedStore(val inner: CountingStore, val listNow: () -> List<String>) : ItemStore by inner {
        var waitingAtCommit: List<String>? = null
        override fun commit(change: StoreChange) {
            waitingAtCommit = listNow()
            inner.commit(change)
        }
    }

    @Test fun a_thirty_login_import_on_a_free_vault_gives_seven_usable_and_the_rest_waiting() {
        val local = Local()
        val list = LocalWaitingList(local)
        val base = CountingStore()
        val store = OrderedStore(base) { local.data.lockedItems }
        val r = ImportReview(ImportSource.candidates(csv(30), ImportFormat.CHROME), base.load(), false, TestClock(now), SystemRandomSource(), txt, waitingList = list)
        assertEquals(LockedItems.FREE_LIMIT, r.freeSlots)
        assertEquals(30 - LockedItems.FREE_LIMIT, r.rows.count { it.waiting })
        assertTrue(r.rows.none { it.limited })
        assertTrue(r.limitNote.contains("wait for Pro"))
        val out = r.commit(store)
        assertEquals(30, out.created)
        assertEquals(30 - LockedItems.FREE_LIMIT, out.waiting)
        assertEquals(0, out.limited)
        assertEquals(30, base.snapshot.records.size)
        assertEquals(30 - LockedItems.FREE_LIMIT, local.data.lockedItems.size)
        assertEquals("the list was written before the records", local.data.lockedItems, store.waitingAtCommit)
        val items = VaultItem.items(base.snapshot)
        assertEquals(LockedItems.FREE_LIMIT, items.count { !it.locked })
        assertEquals(LockedItems.FREE_LIMIT, ItemLimit.usableCount(base.snapshot))
        // The report after the import.
        assertTrue(out.notice(txt).isNotEmpty())
        // A second import arrives fully waiting; nothing already usable changes.
        val usableBefore = items.filter { !it.locked }.map { it.id }.toSet()
        val r2 = ImportReview(ImportSource.candidates(csv(3).toString(Charsets.UTF_8).replace("Site", "Other").replace("site", "other").toByteArray(), ImportFormat.CHROME), base.load(), false, TestClock(now), SystemRandomSource(), txt, waitingList = list)
        assertEquals(0, r2.freeSlots)
        assertEquals(3, r2.commit(base).waiting)
        assertEquals(usableBefore, VaultItem.items(base.snapshot).filter { !it.locked }.map { it.id }.toSet())
    }

    @Test fun an_import_whose_list_cannot_be_saved_writes_nothing() {
        val local = Local()
        local.failSaves = true
        val store = CountingStore()
        val r = ImportReview(ImportSource.candidates(csv(10), ImportFormat.CHROME), store.load(), false, TestClock(now), SystemRandomSource(), txt, waitingList = LocalWaitingList(local))
        try {
            r.commit(store)
            fail("the import went on without its waiting list")
        } catch (e: java.io.IOException) {
            // ImportFlow reports it as a failed import
        }
        assertEquals(0, store.commits)
        assertEquals(0, store.snapshot.records.size)
    }

    @Test fun waiting_rows_keep_their_two_factor_key_and_usable_rows_get_the_hidden_field() {
        val local = Local()
        val b = StringBuilder("Title,URL,Username,Password,Notes,OTPAuth\n")
        for (i in 1..LockedItems.FREE_LIMIT + 1) b.append("Site $i,https://site$i.example.com,u$i,pw-$i,,otpauth://totp/S$i?secret=JBSWY3DPEHPK3PXP\n")
        val store = CountingStore()
        val r = ImportReview(ImportSource.candidates(b.toString().toByteArray(), ImportFormat.APPLE_CSV), store.load(), false, TestClock(now), SystemRandomSource(), txt, waitingList = LocalWaitingList(local))
        r.commit(store)
        val waitingId = local.data.lockedItems.single()
        val waitingRecord = recordOf(store, waitingId)
        assertNotNull(waitingRecord["totp"])
        val usable = store.snapshot.records.keys.filter { it != waitingId }
        assertEquals(LockedItems.FREE_LIMIT, usable.size)
        for (id in usable) {
            val rr = recordOf(store, id)
            assertNull(rr["totp"])
            assertTrue((rr["custom_fields"] as JsonValue.Arr).items.any { ((it as JsonValue.Obj).fields["name"] as JsonValue.Str).v == ImportReview.TOTP_FIELD })
        }
    }

    // ---- "Use this item" ----

    @Test fun use_this_item_takes_a_free_place_and_turns_the_two_factor_key_into_the_hidden_field() {
        // Six usable items and one waiting login with a 2FA key.
        val snap = snapshot(numberedNotes(LockedItems.FREE_LIMIT - 1) + login("w1"))
        val store = CountingStore(snap)
        val local = Local(listOf("w1"))
        assertEquals(1, FreePlace.left(snap, isPro = false))
        assertTrue(FreePlace.mayUse("w1", snap, isPro = false))
        val r = FreePlace.use("w1", store, LocalWaitingList(local), isPro = false, TestClock(now))
        assertEquals(FreePlace.Outcome.USED, r.outcome)
        assertEquals("Site w1", r.name)
        assertTrue(r.converted)
        assertEquals(emptyList<String>(), local.data.lockedItems)
        val rec = recordOf(store, "w1")
        assertNull(rec["totp"])
        val field = (rec["custom_fields"] as JsonValue.Arr).items.single().let { (it as JsonValue.Obj).fields }
        assertEquals(ImportReview.TOTP_FIELD, (field["name"] as JsonValue.Str).v)
        assertEquals(JsonValue.Bool(true), field["hidden"])
        assertTrue((field["value"] as JsonValue.Str).v.startsWith("otpauth://totp/"))
        assertTrue((field["value"] as JsonValue.Str).v.contains("secret=JBSWY3DPEHPK3PXP"))
        assertEquals(now, (rec["updated_at"] as JsonValue.Int).v)
        assertFalse(VaultItem.items(store.snapshot).single { it.id == "w1" }.locked)
        assertEquals(0, FreePlace.left(store.snapshot, isPro = false))
    }

    @Test fun use_this_item_is_refused_when_every_free_place_is_used_and_after_a_delete_it_works() {
        val snap = snapshot(numberedNotes(LockedItems.FREE_LIMIT) + login("w1") + login("w2"))
        val store = CountingStore(snap)
        val local = Local(listOf("w1", "w2"))
        val list = LocalWaitingList(local)
        assertEquals(FreePlace.Outcome.NO_PLACE, FreePlace.use("w1", store, list, false, TestClock(now)).outcome)
        assertEquals(0, store.commits)
        assertEquals(listOf("w1", "w2"), local.data.lockedItems)
        // A usable item is deleted: one place frees, one waiting item takes it, the other still waits.
        assertEquals(SaveResult.SAVED, EditorModel.delete("00000000-0000-4000-8000-000000000000", store, TestClock(now)))
        assertEquals(FreePlace.Outcome.USED, FreePlace.use("w2", store, list, false, TestClock(now)).outcome)
        assertEquals(listOf("w1"), local.data.lockedItems)
        assertEquals(FreePlace.Outcome.NO_PLACE, FreePlace.use("w1", store, list, false, TestClock(now)).outcome)
        // Not waiting, or Pro: there is no such action.
        assertEquals(FreePlace.Outcome.NOT_WAITING, FreePlace.use("w2", store, list, false, TestClock(now)).outcome)
        assertEquals(FreePlace.Outcome.NOT_WAITING, FreePlace.use("w1", store, list, true, TestClock(now)).outcome)
    }

    @Test fun use_this_item_keeps_the_key_of_a_login_with_the_most_custom_fields() {
        val full = JsonValue.Arr((0 until ImportReview.MAX_FIELDS).map { JsonValue.Obj(mapOf("name" to s("F$it"), "value" to s("v"), "hidden" to JsonValue.Bool(false))) })
        val store = CountingStore(snapshot(listOf(login("w1", mapOf("custom_fields" to full)))))
        val local = Local(listOf("w1"))
        val r = FreePlace.use("w1", store, LocalWaitingList(local), false, TestClock(now))
        assertEquals(FreePlace.Outcome.USED, r.outcome)
        assertFalse(r.converted)
        assertNotNull(recordOf(store, "w1")["totp"])
    }

    // ---- delete and export of waiting items ----

    @Test fun a_waiting_item_can_be_deleted_and_exported() {
        val store = CountingStore(snapshot(listOf(login("w1"), card)))
        Local(listOf("w1", "c1"))
        assertTrue(CxfExportFlow.choices(store.snapshot, emptySet()).map { it.id }.contains("w1"))
        assertEquals(SaveResult.SAVED, EditorModel.delete("w1", store, TestClock(now)))
        assertTrue(VaultItem.items(store.snapshot).none { it.id == "w1" })
    }
}
