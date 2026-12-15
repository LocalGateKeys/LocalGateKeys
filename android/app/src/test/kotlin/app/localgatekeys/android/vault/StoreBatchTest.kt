package app.localgatekeys.android.vault

import app.localgatekeys.android.collections.CollectionsModel
import app.localgatekeys.android.editor.CountingStore
import app.localgatekeys.android.editor.EditorModel
import app.localgatekeys.android.editor.NOW
import app.localgatekeys.android.editor.SaveResult
import app.localgatekeys.android.editor.numberedNotes
import app.localgatekeys.android.editor.pairedSnapshot
import app.localgatekeys.android.i18n.EnglishTxt
import app.localgatekeys.android.trash.InMemoryLocalData
import app.localgatekeys.android.trash.PhoneTrash
import app.localgatekeys.android.ui.detail.ItemCollections
import app.localgatekeys.android.unlock.TestClock
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.sync.CollectionCatalog
import app.localgatekeys.core.sync.CollectionStates
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Bulk Move to collection, Favourite and Delete write the whole selection in ONE store commit, all or nothing, with
 * the same per-item results as the single-item path (view-only items refused, tombstones, Recently deleted rows).
 */
class StoreBatchTest {
    private val clock = TestClock(NOW)
    private val txt = EnglishTxt()

    /** A [CountingStore] whose commit can be made to fail. */
    private class FailingStore(snap: StoreSnapshot) : ItemStore {
        val inner = CountingStore(snap)
        var fail = false
        override fun load() = inner.load()
        override fun commit(change: StoreChange) {
            if (fail) throw IllegalStateException("disk full")
            inner.commit(change)
        }
    }

    private fun idOf(o: JsonValue.Obj) = (o.fields["id"] as JsonValue.Str).v

    /** [n] notes; note 0 is in collection Family, which another device shares with this vault as view only. */
    private fun vault(n: Int, readOnly: Boolean = true): StoreSnapshot {
        val notes = numberedNotes(n)
        val base = pairedSnapshot(notes)
        val records = LinkedHashMap(base.records)
        records[CollectionStates.CATALOG_PREFIX + FAMILY] = CollectionStates.wrapper(CollectionStates.catalog(FAMILY, "Family", "", NOW - 10, NOW - 10))
        records[CollectionStates.CATALOG_PREFIX + WORK] = CollectionStates.wrapper(CollectionStates.catalog(WORK, "Work", "", NOW - 10, NOW - 10))
        records[CollectionStates.MEMBERSHIP_PREFIX + idOf(notes[0])] = CollectionStates.wrapper(CollectionStates.membership(idOf(notes[0]), listOf(FAMILY)))
        if (readOnly) records[CollectionStates.LINK_PREFIX + FAMILY] = CollectionStates.wrapper(CollectionStates.link(FAMILY, "read", "member"))
        return base.copy(records = records)
    }

    private fun ids(snap: StoreSnapshot) = VaultItem.items(snap).map { it.id }

    @Test fun moving_300_items_is_one_commit_with_the_single_path_results() {
        val snap = vault(300)
        val single = CountingStore(snap)
        val expected = VaultItem.items(snap).count { ItemCollections.commit(single, it, setOf(WORK)) }
        val store = CountingStore(snap)
        val moved = ItemCollections.commitAll(store, VaultItem.items(snap), setOf(WORK))
        assertEquals(expected, moved)
        assertEquals(1, store.commits)
        assertEquals(single.snapshot.records, store.snapshot.records)
        assertEquals(single.snapshot.meta, store.snapshot.meta)
        assertEquals(299, CollectionCatalog.items(WORK, store.snapshot).size)
        // The view-only item stays where it was.
        val first = VaultItem.items(snap).first { CollectionsModel.itemIsReadOnly(it.id, snap) }
        assertEquals(listOf(FAMILY), CollectionCatalog.memberships(first.id, store.snapshot))
    }

    @Test fun a_failed_commit_writes_nothing_and_counts_nothing() {
        val snap = vault(20)
        val store = FailingStore(snap).apply { fail = true }
        assertEquals(0, ItemCollections.commitAll(store, VaultItem.items(snap), setOf(WORK)))
        assertEquals(List(20) { SaveResult.FAILED }, VaultListModel.setFavorites(store, ids(snap), true, clock))
        assertEquals(0, EditorModel.deleteAll(ids(snap), store, clock))
        assertSame(snap, store.inner.snapshot)
        assertEquals(0, store.inner.commits)
    }

    @Test fun favourites_are_one_commit_and_refusals_still_counted() {
        val snap = vault(50)
        val single = CountingStore(snap)
        val list = ids(snap)
        val expected = list.map { VaultListModel.setFavorite(single, it, true, clock) }
        val store = CountingStore(snap)
        val results = VaultListModel.setFavorites(store, list, true, clock)
        assertEquals(expected, results)
        assertEquals(1, results.count { it == SaveResult.INVALID }) // the view-only one
        assertEquals(49, results.count { it == SaveResult.SAVED })
        assertEquals(1, store.commits)
        assertEquals(single.snapshot.records, store.snapshot.records)
        // Nothing to change: no commit at all.
        assertEquals(List(49) { SaveResult.UNCHANGED }, VaultListModel.setFavorites(store, results.indices.filter { results[it] == SaveResult.SAVED }.map { list[it] }, true, clock))
        assertEquals(1, store.commits)
    }

    @Test fun delete_without_recently_deleted_is_one_commit_with_tombstones() {
        val snap = vault(40)
        val single = CountingStore(snap)
        val expected = ids(snap).count { EditorModel.delete(it, single, clock) == SaveResult.SAVED }
        val store = CountingStore(snap)
        assertEquals(expected, EditorModel.deleteAll(ids(snap), store, clock))
        assertEquals(39, expected)
        assertEquals(1, store.commits)
        assertEquals(single.snapshot.records, store.snapshot.records)
        assertEquals(single.snapshot.meta, store.snapshot.meta)
        assertTrue(store.snapshot.meta.values.count { it.deleted } == 39)
    }

    @Test fun delete_into_recently_deleted_is_one_commit_one_local_write_and_undoable() {
        val snap = vault(30)
        val singleLocal = InMemoryLocalData()
        val single = CountingStore(snap)
        val singleTrash = PhoneTrash(singleLocal, single, { false }, clock, txt, null, io = kotlinx.coroutines.Dispatchers.Unconfined)
        val expected = ids(snap).count { singleTrash.moveToTrash(it) == SaveResult.SAVED }

        val local = CountingLocal()
        val store = CountingStore(snap)
        val trash = PhoneTrash(local, store, { false }, clock, txt, null, io = kotlinx.coroutines.Dispatchers.Unconfined)
        assertEquals(expected, trash.moveAllToTrash(ids(snap)))
        assertEquals(29, expected)
        assertEquals(1, store.commits)
        assertEquals(1, local.writes)
        assertEquals(single.snapshot.records, store.snapshot.records)
        assertEquals(single.snapshot.meta, store.snapshot.meta)
        assertEquals(singleLocal.localData!!.trash.size, local.localData!!.trash.size)
        assertEquals(29, trash.rows.value.size)
        // Undo brings them all back.
        assertEquals(PhoneTrash.RestoreOutcome.Restored, trash.undoLastBatch(isPro = true))
        assertEquals(30, VaultItem.items(store.snapshot).size)
    }

    @Test fun a_failed_trash_commit_takes_the_rows_back_and_moves_nothing() {
        val snap = vault(10)
        val local = CountingLocal()
        val store = FailingStore(snap).apply { fail = true }
        val trash = PhoneTrash(local, store, { false }, clock, txt, null, io = kotlinx.coroutines.Dispatchers.Unconfined)
        assertEquals(0, trash.moveAllToTrash(ids(snap)))
        assertSame(snap, store.inner.snapshot)
        assertTrue(local.localData!!.trash.isEmpty())
        assertTrue(trash.rows.value.isEmpty())
        assertNull(trash.lastDeleted)
    }

    @Test fun a_store_changed_meanwhile_is_refused_as_a_whole() {
        val snap = vault(5, readOnly = false)
        val store = CountingStore(snap)
        val moved = StoreBatch.run(store) { batch ->
            val r = ItemCollections.commitAll(batch, VaultItem.items(snap), setOf(WORK))
            // Another writer commits to the real store while the batch is open.
            VaultListModel.setFavorite(store, ids(snap).first(), true, clock)
            r
        }
        assertNull(moved)
        assertEquals(1, store.commits) // only the other writer's
        assertEquals(1, CollectionCatalog.items(FAMILY, store.snapshot).size)
        assertTrue(CollectionCatalog.items(WORK, store.snapshot).isEmpty())
    }

    /** In-memory local data that counts its writes. */
    private class CountingLocal : app.localgatekeys.android.trash.LocalDataHosting {
        private val inner = InMemoryLocalData()
        var writes = 0
        override val localData get() = inner.localData
        override fun commitLocalData(data: app.localgatekeys.android.trash.LocalData) {
            writes++
            inner.commitLocalData(data)
        }
    }

    private companion object {
        const val FAMILY = "f0000000-0000-4000-8000-000000000001"
        const val WORK = "f0000000-0000-4000-8000-000000000002"
    }
}
