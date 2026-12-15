package app.localgatekeys.android.backup

import app.localgatekeys.android.editor.CountingStore
import app.localgatekeys.android.editor.PHONE_DEVICE
import app.localgatekeys.android.editor.syncState
import app.localgatekeys.android.pro.ItemLimit
import app.localgatekeys.android.pro.LicenseKeys
import app.localgatekeys.android.sync.GatedStore
import app.localgatekeys.android.sync.LockedStore
import app.localgatekeys.android.sync.SessionGate
import app.localgatekeys.android.unlock.TestClock
import app.localgatekeys.android.vault.rec
import app.localgatekeys.android.vault.s
import app.localgatekeys.android.vault.webLogin
import app.localgatekeys.core.backup.PhoneBackupFormat
import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.sync.SyncRunner
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Desktop `sync/phone_restore.py` rules on the phone (Ruling B: two-factor keys are restored as they are). */
class PhoneRestoreTest {
    private val now = 1_800_000_000L

    private fun restorer(store: ItemStore, isPro: Boolean = false) =
        PhoneRestore(store, { isPro }, TestClock(now), installId = { INSTALL_ID })

    private fun joined(vararg states: Pair<JsonValue.Obj, Map<String, Long>>): CountingStore {
        val records = LinkedHashMap<String, JsonValue>()
        val meta = LinkedHashMap<String, SyncMeta>()
        for ((r, vv) in states) {
            val id = (r.fields["id"] as JsonValue.Str).v
            records[id] = wrap(r)
            meta[id] = SyncMeta.live(records.getValue(id), vv)
        }
        return CountingStore(StoreSnapshot(records, meta, syncState()))
    }

    private fun title(store: CountingStore, id: String): String? =
        (((store.snapshot.records[id] as? JsonValue.Obj)?.fields?.get("record") as? JsonValue.Obj)?.fields?.get("title") as? JsonValue.Str)?.v

    @Test fun restore_into_an_empty_store_brings_every_item_with_its_vectors() {
        val store = CountingStore()
        val states = (1..3).map { live(noteRecord(noteId(it), "Note $it", 1_799_000_000L + it), mapOf(OTHER_PHONE to it.toLong())) }
        val r = restorer(store, isPro = false)
        val plan = r.plan(backupOf(states))
        assertEquals(3, plan.new); assertEquals(0, plan.updated); assertEquals(0, plan.unchanged); assertEquals(0, plan.heldBack)
        assertEquals("the plan reads only", 0, store.commits)
        assertEquals("RestorePlan(new=3, updated=0, unchanged=0, heldBack=0, skipped=0, deleted=0, files=0, filesMissing=0, own=null, waiting=0)", plan.toString())
        val report = r.restore(plan)
        assertNull(report.failure)
        assertEquals(3, report.new); assertEquals(0, report.updated); assertEquals(0, report.heldBack)
        assertEquals(1, store.commits)
        assertEquals((1..3).map { noteId(it) }.toSet(), store.snapshot.records.keys)
        // Entered through the merge as remote state: the backup's vectors are what this phone now knows.
        assertEquals(mapOf(OTHER_PHONE to 2L), store.snapshot.meta.getValue(noteId(2)).vv)
        // A second restore changes nothing.
        val again = r.plan(backupOf(states))
        assertEquals(0, again.new); assertEquals(0, again.updated); assertEquals(3, again.unchanged)
        assertEquals(0, r.restore(again).new)
    }

    @Test fun a_restore_forgets_the_removal_watch() {
        val store = CountingStore()
        var forgotten = 0
        val r = PhoneRestore(store, { false }, TestClock(now), installId = { INSTALL_ID }, onRestored = { forgotten++ })
        val states = listOf(live(noteRecord(noteId(1), "Note 1", 1_799_000_000L), mapOf(OTHER_PHONE to 1L)))
        r.restore(r.plan(backupOf(states)))
        assertEquals("an old removal notice must not erase the restored vault", 1, forgotten)
    }

    @Test fun a_backup_never_overwrites_a_newer_version() {
        val mine = noteRecord(noteId(1), "Newer here", 1_799_900_000)
        val store = joined(mine to mapOf("desk" to 5L))
        val older = live(noteRecord(noteId(1), "Older in the backup", 1_799_000_000), mapOf("desk" to 3L))
        val plan = restorer(store).plan(backupOf(listOf(older)))
        assertEquals(0, plan.updated); assertEquals(1, plan.unchanged); assertEquals(0, plan.new)
        restorer(store).restore(plan)
        assertEquals("Newer here", title(store, noteId(1)))

        // The other way round the backup's newer version is taken, and never counts against the free plan.
        val store2 = joined(noteRecord(noteId(1), "Old here", 1_799_000_000) to mapOf("desk" to 3L))
        val newer = live(noteRecord(noteId(1), "Newer in the backup", 1_799_900_000), mapOf("desk" to 5L))
        val plan2 = restorer(store2).plan(backupOf(listOf(newer)))
        assertEquals(1, plan2.updated); assertEquals(0, plan2.heldBack)
        val report = restorer(store2).restore(plan2)
        assertEquals(1, report.updated); assertEquals(0, report.new)
        assertEquals("Newer in the backup", title(store2, noteId(1)))
    }

    @Test fun free_plan_keeps_the_newest_new_items_and_holds_back_the_rest() {
        val store = CountingStore(StoreSnapshot(sync = syncState()))
        val free = ItemLimit.FREE_ITEMS
        val states = (1..free + 2).map { live(noteRecord(noteId(it), "Note $it", 1_799_000_000L + it), mapOf(OTHER_PHONE to 1L)) }
        val plan = restorer(store).plan(backupOf(states))
        assertEquals(free, plan.new); assertEquals(2, plan.heldBack)
        val report = restorer(store).restore(plan)
        assertEquals(free, report.new); assertEquals(2, report.heldBack)
        assertEquals((3..free + 2).map { noteId(it) }.toSet(), store.snapshot.records.keys)
        // Pro: no cap.
        val pro = CountingStore()
        val all = restorer(pro, isPro = true).plan(backupOf(states))
        assertEquals(free + 2, all.new); assertEquals(0, all.heldBack)
    }

    /** Contract 2026-12-01 L7: with a waiting list nothing is held back; the oldest new items arrive waiting for Pro. */
    @Test fun free_plan_restores_everything_and_the_overflow_waits_for_pro() {
        val local = app.localgatekeys.android.trash.InMemoryLocalData()
        val list = app.localgatekeys.android.pro.LocalWaitingList(local)
        val store = CountingStore(StoreSnapshot(sync = syncState()))
        val free = ItemLimit.FREE_ITEMS
        val states = (1..free + 2).map { live(noteRecord(noteId(it), "Note $it", 1_799_000_000L + it), mapOf(OTHER_PHONE to 1L)) }
        val r = PhoneRestore(store, { false }, TestClock(now), installId = { INSTALL_ID }, waitingList = list)
        val plan = r.plan(backupOf(states))
        assertEquals(free + 2, plan.new); assertEquals(0, plan.heldBack); assertEquals(2, plan.waiting)
        val report = r.restore(plan)
        assertNull(report.failure)
        assertEquals(free + 2, report.new); assertEquals(2, report.waiting); assertEquals(0, report.heldBack)
        assertEquals(free + 2, store.snapshot.records.size)
        // The two oldest wait; the newest take the free places.
        assertEquals(setOf(noteId(1), noteId(2)), list.ids.toSet())
        assertEquals(free, ItemLimit.usableCount(store.snapshot, list.ids))
        // Restoring the same backup again changes nothing and adds nothing to the list (I1).
        val again = r.restore(r.plan(backupOf(states)))
        assertEquals(0, again.new); assertEquals(0, again.waiting)
        assertEquals(setOf(noteId(1), noteId(2)), list.ids.toSet())
    }

    @Test fun a_restore_whose_waiting_list_cannot_be_saved_writes_nothing() {
        val local = app.localgatekeys.android.trash.InMemoryLocalData().also { it.failSaves = true }
        val store = CountingStore(StoreSnapshot(sync = syncState()))
        val states = (1..ItemLimit.FREE_ITEMS + 1).map { live(noteRecord(noteId(it), "Note $it", 1_799_000_000L + it), mapOf(OTHER_PHONE to 1L)) }
        val r = PhoneRestore(store, { false }, TestClock(now), installId = { INSTALL_ID }, waitingList = app.localgatekeys.android.pro.LocalWaitingList(local))
        val report = r.restore(r.plan(backupOf(states)))
        assertEquals("local-data", report.failure)
        assertEquals(0, store.commits)
    }

    @Test fun ties_on_the_stamp_keep_the_lower_id() {
        val store = CountingStore(StoreSnapshot(records = (100 until 100 + ItemLimit.FREE_ITEMS - 1).associate { noteId(it) to wrap(noteRecord(noteId(it), "Mine $it", 1)) }))
        val states = (1..3).map { live(noteRecord(noteId(it), "Same $it", 1_799_000_000), mapOf(OTHER_PHONE to 1L)) }
        val plan = restorer(store).plan(backupOf(states))
        assertEquals(1, plan.new); assertEquals(2, plan.heldBack)
        restorer(store).restore(plan)
        assertTrue(noteId(1) in store.snapshot.records)
        assertTrue(noteId(2) !in store.snapshot.records)
    }

    @Test fun conflict_copies_take_free_slots_after_plain_new_items() {
        fun setup(localNotes: Int): Pair<CountingStore, List<ItemState>> {
            val mine = noteRecord(noteId(1), "Edited here", 1_799_500_000)
            val pairs = mutableListOf(mine to mapOf(PHONE_DEVICE to 1L))
            for (k in 0 until localNotes - 1) pairs += noteRecord(noteId(20 + k), "Local $k", 1) to mapOf(PHONE_DEVICE to 1L)
            val store = joined(*pairs.toTypedArray())
            // Edited concurrently on the other phone (neither vector dominates): the merge keeps one, copies the other.
            val theirs = live(noteRecord(noteId(1), "Edited there", 1_799_400_000), mapOf(OTHER_PHONE to 1L))
            val fresh = (2..3).map { live(noteRecord(noteId(it), "New $it", 1_799_000_000L + it), mapOf(OTHER_PHONE to 1L)) }
            return store to (fresh + theirs)
        }
        // Two free slots: both new items fit, the copy does not, so the concurrent state is held back (ours stays).
        val (tight, states) = setup(localNotes = ItemLimit.FREE_ITEMS - 2)
        val plan = restorer(tight).plan(backupOf(states))
        assertEquals(2, plan.new); assertEquals(1, plan.heldBack)
        restorer(tight).restore(plan)
        assertEquals(ItemLimit.FREE_ITEMS, tight.snapshot.records.size)
        assertEquals("Edited here", title(tight, noteId(1)))
        // Three free slots: the copy fits too and counts as a new item.
        val (roomy, states2) = setup(localNotes = ItemLimit.FREE_ITEMS - 3)
        val plan2 = restorer(roomy).plan(backupOf(states2))
        assertEquals(3, plan2.new); assertEquals(0, plan2.heldBack)
        val report = restorer(roomy).restore(plan2)
        assertEquals(3, report.new)
        assertEquals(ItemLimit.FREE_ITEMS, roomy.snapshot.records.size)
        assertTrue(roomy.snapshot.records.values.any { it.toString().contains("(sync conflict)") })
    }

    @Test fun items_the_phone_deleted_are_deleted_here() {
        val store = joined(noteRecord(noteId(1), "Doomed", 1_799_000_000) to mapOf("desk" to 3L))
        val plan = restorer(store).plan(backupOf(listOf(tomb(noteId(1), mapOf("desk" to 3L, OTHER_PHONE to 1L), 1_799_100_000))))
        assertEquals(1, plan.deleted)
        val report = restorer(store).restore(plan)
        assertEquals(1, report.deleted)
        assertTrue(store.snapshot.records.isEmpty())
        assertTrue(store.snapshot.meta.getValue(noteId(1)).deleted)
    }

    @Test fun this_phones_own_backup_into_an_empty_vault_restores_everything() {
        val alone = CountingStore()
        val own = BackupDevice.id(alone.snapshot) { INSTALL_ID }
        val states = (1..3).map { live(noteRecord(noteId(it), "Note $it", 1_799_000_000L + it), mapOf(own to it.toLong())) }
        val r = restorer(alone, isPro = true)
        val plan = r.plan(backupOf(states, device = own))
        assertEquals(3, plan.new); assertNull(plan.own)
        val report = r.restore(plan)
        assertNull(report.failure); assertEquals(3, report.new); assertNull(report.own)
        assertEquals((1..3).map { noteId(it) }.toSet(), alone.snapshot.records.keys)
    }

    @Test fun this_phones_own_backup_into_a_vault_with_data_adds_only_what_is_missing() {
        val same = noteRecord(noteId(1), "Same", 1_799_000_001)
        val edited = noteRecord(noteId(2), "Edited here", 1_799_000_900)
        val store = joined(same to mapOf(PHONE_DEVICE to 1L), edited to mapOf(PHONE_DEVICE to 3L))
        // Note 3 was deleted here after the backup; note 5 is a deletion in the backup that must not come back.
        val deletedHere = noteRecord(noteId(3), "Deleted since", 1_799_000_003)
        store.snapshot = store.snapshot.copy(meta = store.snapshot.meta + (noteId(3) to SyncMeta.tomb(mapOf(PHONE_DEVICE to 2L), 1_799_500_000)))
        val backup = backupOf(listOf(
            live(same, mapOf(PHONE_DEVICE to 1L)),
            live(noteRecord(noteId(2), "Old copy", 1_799_000_002), mapOf(PHONE_DEVICE to 1L)),
            live(deletedHere, mapOf(PHONE_DEVICE to 1L)),
            live(noteRecord(noteId(4), "Never here", 1_799_000_004), mapOf(PHONE_DEVICE to 1L)),
            tomb(noteId(5), mapOf(PHONE_DEVICE to 1L), 1_799_000_005),
        ), device = PHONE_DEVICE)
        val r = restorer(store, isPro = true)
        val plan = r.plan(backup)
        assertEquals(2, plan.new); assertEquals(0, plan.updated); assertEquals(0, plan.deleted)
        assertEquals(OwnBackupCounts(alreadyHere = 1, keptLocal = 1), plan.own)
        val report = r.restore(plan)
        assertNull(report.failure)
        assertEquals(2, report.new); assertEquals(0, report.updated)
        assertEquals(OwnBackupCounts(1, 1), report.own)
        assertEquals("Edited here", title(store, noteId(2)))
        assertEquals("Deleted since", title(store, noteId(3)))
        assertEquals("Never here", title(store, noteId(4)))
        assertTrue(noteId(5) !in store.snapshot.records)
        assertEquals(setOf(noteId(1), noteId(2), noteId(3), noteId(4)), store.snapshot.records.keys)
        // A second restore adds nothing.
        val again = r.plan(backup)
        assertEquals(0, again.new); assertEquals(OwnBackupCounts(alreadyHere = 3, keptLocal = 1), again.own)
    }

    @Test fun this_phones_own_backup_keeps_the_free_plan_cap() {
        val store = joined(noteRecord(noteId(100), "Here", 1_799_000_000) to mapOf(PHONE_DEVICE to 1L))
        val states = (1..ItemLimit.FREE_ITEMS + 1).map { live(noteRecord(noteId(it), "Note $it", 1_799_000_000L + it), mapOf(PHONE_DEVICE to 1L)) }
        val plan = restorer(store, isPro = false).plan(backupOf(states, device = PHONE_DEVICE))
        assertEquals(ItemLimit.FREE_ITEMS - 1, plan.new)
        assertEquals(2, plan.heldBack)
    }

    /**
     * This phone's own backup brings back an item deleted here (it sits in Recently deleted): the delete removed its
     * record, so the merge creates it again and it is a new item like any other (desktop `_tally`: absent or deleted
     * here). On a full free vault it therefore arrives waiting for Pro, never usable without a free place.
     */
    @Test fun an_own_backup_bringing_back_an_item_deleted_here_into_a_full_free_vault_makes_it_wait() {
        val local = app.localgatekeys.android.trash.InMemoryLocalData()
        val list = app.localgatekeys.android.pro.LocalWaitingList(local)
        val full = (100 until 100 + ItemLimit.FREE_ITEMS).map { noteRecord(noteId(it), "Mine $it", 1_799_000_000L + it) to mapOf(PHONE_DEVICE to 1L) }
        val store = joined(*full.toTypedArray())
        val deletedHere = noteRecord(noteId(3), "Deleted since", 1_799_000_003)
        store.snapshot = store.snapshot.copy(meta = store.snapshot.meta + (noteId(3) to SyncMeta.tomb(mapOf(PHONE_DEVICE to 2L), 1_799_500_000)))
        assertEquals(ItemLimit.FREE_ITEMS, ItemLimit.usableCount(store.snapshot, list.ids))
        val r = PhoneRestore(store, { false }, TestClock(now), installId = { INSTALL_ID }, waitingList = list)
        val plan = r.plan(backupOf(listOf(live(deletedHere, mapOf(PHONE_DEVICE to 1L))), device = PHONE_DEVICE))
        assertEquals(1, plan.new); assertEquals(1, plan.waiting); assertEquals(0, plan.heldBack)
        val report = r.restore(plan)
        assertNull(report.failure)
        assertEquals(1, report.new); assertEquals(1, report.waiting)
        assertEquals("Deleted since", title(store, noteId(3)))
        assertEquals(listOf(noteId(3)), list.ids)
        assertEquals(ItemLimit.FREE_ITEMS, ItemLimit.usableCount(store.snapshot, list.ids))
    }

    @Test fun two_factor_keys_are_restored_as_they_are_even_on_the_free_plan() {
        val store = CountingStore()
        val login = rec(*(webLogin.fields.entries.map { it.key to it.value } + ("id" to s("11111111-0000-4000-8000-000000000001"))).toTypedArray())
        val plan = restorer(store, isPro = false).plan(backupOf(listOf(live(login, mapOf(OTHER_PHONE to 1L)))))
        assertEquals(1, plan.new)
        restorer(store).restore(plan)
        val stored = store.snapshot.records.getValue("11111111-0000-4000-8000-000000000001")
        assertEquals(wrap(login), stored) // byte for byte, totp included
    }

    @Test fun unreadable_states_are_skipped_and_take_no_free_slot() {
        val store = CountingStore()
        // A wrapper of a newer schema: the bridge refuses it (update-needed).
        val newer = JsonValue.Obj((wrap(noteRecord(noteId(1), "Future", 1_799_900_000)) as JsonValue.Obj).fields + ("schema" to JsonValue.Int(99)))
        val states = listOf(ItemState(noteId(1), mapOf(OTHER_PHONE to 1L), false, null, newer)) +
            (2..5).map { live(noteRecord(noteId(it), "Note $it", 1_799_000_000L + it), mapOf(OTHER_PHONE to 1L)) }
        assertTrue(SyncRunner.check(states[0], LicenseKeys.production) != null)
        val plan = restorer(store).plan(backupOf(states))
        assertEquals(1, plan.skipped); assertEquals(4, plan.new); assertEquals(0, plan.heldBack)
        val report = restorer(store).restore(plan)
        assertEquals(1, report.skipped); assertEquals(4, report.new)
    }

    // Desktop test_phone_backup_with_poisoned_vectors_is_skipped (audit M-6)
    @Test fun states_with_an_implausible_version_vector_are_skipped_and_take_no_free_slot() {
        val store = CountingStore(StoreSnapshot(sync = syncState().copy(members = listOf(PHONE_DEVICE, "desk-member"))))
        val max = (1L shl 53) - 1
        val bad = live(noteRecord(noteId(1), "Poisoned", 1_799_900_000), mapOf(OTHER_PHONE to max, "desk-id" to max))
        // 2^30: past the bound of an unknown device (2^20), within that of a known one (2^40).
        val unknownBig = live(noteRecord(noteId(2), "Unknown big", 1_799_800_000), mapOf("stranger" to (1L shl 30)))
        val memberBig = live(noteRecord(noteId(3), "Member big", 1_799_000_003), mapOf("desk-member" to (1L shl 30)))
        val peerBig = live(noteRecord(noteId(4), "Paired big", 1_799_000_004), mapOf("wifi-pc" to (1L shl 30)))
        val states = listOf(bad, unknownBig, memberBig, peerBig) +
            (5..6).map { live(noteRecord(noteId(it), "Note $it", 1_799_000_000L + it), mapOf(OTHER_PHONE to 1L)) }
        val r = PhoneRestore(store, { false }, TestClock(now), installId = { INSTALL_ID }, pairedPeerId = { "wifi-pc" })
        val plan = r.plan(backupOf(states))
        assertEquals(2, plan.skipped); assertEquals(4, plan.new); assertEquals(0, plan.heldBack)
        // Without the pairing that device is unknown: its state is left out too.
        assertEquals(3, restorer(store).plan(backupOf(states)).skipped)
        val report = r.restore(plan)
        assertNull(report.failure)
        assertEquals(2, report.skipped); assertEquals(4, report.new); assertEquals(0, report.heldBack)
        assertEquals(setOf(noteId(3), noteId(4), noteId(5), noteId(6)), store.snapshot.records.keys)
    }

    @Test fun lock_during_restore_writes_nothing() {
        val states = (1..3).map { live(noteRecord(noteId(it), "Note $it", 1_799_000_000L + it), mapOf(OTHER_PHONE to 1L)) }
        // Locked while the restore reads: refused before anything is written.
        val gate = SessionGate()
        val base = LockedStore(StoreSnapshot(sync = syncState()))
        val r = restorer(GatedStore(base, gate), isPro = true)
        val plan = r.plan(backupOf(states))
        base.onLoad = { gate.close() }
        try {
            r.restore(plan)
            fail("a locked restore must not finish")
        } catch (e: PhoneRestoreException) {
            assertEquals(PhoneRestoreException.LOCKED, e.reason)
        }
        assertEquals(0, base.commits)
        // Locked between the plan and the restore: refused too.
        val gate2 = SessionGate()
        val base2 = LockedStore(StoreSnapshot(sync = syncState()))
        val r2 = restorer(GatedStore(base2, gate2), isPro = true)
        val plan2 = r2.plan(backupOf(states))
        gate2.close()
        try {
            r2.restore(plan2)
            fail("locked")
        } catch (e: PhoneRestoreException) {
            assertEquals(PhoneRestoreException.LOCKED, e.reason)
        }
        assertEquals(0, base2.commits)
        assertTrue(base2.snapshot.records.isEmpty())
    }

    @Test fun a_store_that_changed_since_the_merge_is_reported_and_left_alone() {
        val store = object : ItemStore {
            var snap = StoreSnapshot(sync = syncState())
            override fun load() = snap
            override fun commit(change: app.localgatekeys.core.sync.StoreChange) =
                throw app.localgatekeys.android.vault.LocalStoreException(app.localgatekeys.android.vault.LocalStoreException.Kind.STALE, "stale")
        }
        val r = restorer(store, isPro = true)
        val report = r.restore(r.plan(backupOf(listOf(live(noteRecord(noteId(1), "x", 1), mapOf(OTHER_PHONE to 1L))))))
        assertEquals("busy", report.failure)
        assertEquals(0, report.new)
    }

    @Test fun restoring_the_android_vector_into_an_empty_store_yields_its_live_items() {
        val repo = File(System.getProperty("lgk.repoRoot") ?: error("lgk.repoRoot not set"))
        val bytes = File(repo, "tests/vectors/backup/from_android/backup.lgkm").readBytes()
        val backup = PhoneBackupFormat.read(bytes, "correct horse battery staple 42")
        val store = CountingStore()
        val r = restorer(store, isPro = true)
        val plan = r.plan(backup)
        val live = backup.states.filter {
            !it.deleted && SyncRunner.check(it, LicenseKeys.production) == null &&
                ((it.item as JsonValue.Obj).fields["ns"] as JsonValue.Str).v in setOf("entry", "item")
        }
        assertTrue(live.size >= 2)
        assertEquals(live.size, plan.new); assertEquals(0, plan.heldBack); assertEquals(0, plan.skipped)
        // tests/test_backup_from_android.py: the web login and the passkey created on Android are among them.
        assertTrue(setOf("f1050000-0000-4000-8000-000000000201", "f1050000-0000-4000-8000-000000000202").all { id -> live.any { it.itemId == id } })
        val report = r.restore(plan)
        assertNull(report.failure)
        assertEquals(live.size, report.new)
        assertEquals(live.map { it.itemId }.toSet(), store.snapshot.records.keys)
        for (s in live) assertEquals(s.item, store.snapshot.records[s.itemId])
        assertEquals(0, r.restore(r.plan(backup)).new)
    }
}
