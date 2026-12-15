package app.localgatekeys.android.pro

import app.localgatekeys.android.trash.LocalDataHosting
import app.localgatekeys.core.pro.LockedItems

/**
 * The writes to the list of items waiting for Pro (contract 2026-12-01 L1 and I1/I2): ids join it only through
 * [arrive] (an import or a phone-backup restore, in the same write as the records they name, and BEFORE those records),
 * and leave it only through [remove] (an import undo, "Use this item"), [clear] (the first time Pro is seen, L3) and
 * pruning (ids that are neither live nor in Recently deleted).
 */
interface WaitingList {
    /** The waiting ids as stored now, whatever the plan. */
    val ids: List<String>

    /**
     * Stores [arrived] as waiting, before the records that carry them are written (list first: an interrupted write
     * leaves stray ids, which are pruned, never usable arrivals). [live] is the vault's live item ids, used to prune
     * stray ids of an earlier attempt. Throws when it cannot be saved; the caller then writes nothing.
     */
    fun arrive(arrived: List<String>, live: Collection<String>)

    /** The list without [gone] (an undone import's trashed items, a waiting item taking a free place). */
    fun remove(gone: Collection<String>)

    /** L3: deletes the list for good (Pro was seen). True when there was something to delete. */
    fun clear(): Boolean
}

/** [WaitingList] kept in the vault's never-synced local data ([LocalDataHosting], key `locked_items`). */
class LocalWaitingList(private val host: LocalDataHosting) : WaitingList {
    override val ids: List<String> get() = host.localData?.lockedItems ?: WaitingItems.stored.toList()

    override fun arrive(arrived: List<String>, live: Collection<String>) {
        if (arrived.isEmpty()) return
        synchronized(host) {
            val d = host.localData ?: throw IllegalStateException("the vault's local data is not open")
            val pruned = d.withLockedPruned(live)
            host.commitLocalData(pruned.withLockedItems(LockedItems.addArrivals(pruned.lockedItems, arrived)))
        }
    }

    override fun remove(gone: Collection<String>) {
        if (gone.isEmpty()) return
        synchronized(host) {
            val d = host.localData ?: throw IllegalStateException("the vault's local data is not open")
            val kept = LockedItems.removeIds(d.lockedItems, gone)
            if (kept != d.lockedItems) host.commitLocalData(d.withLockedItems(kept))
        }
    }

    override fun clear(): Boolean = synchronized(host) {
        val d = host.localData ?: return false
        if (d.lockedItems.isEmpty()) return false
        host.commitLocalData(d.withLockedItems(emptyList()))
        true
    }

    override fun toString(): String = "LocalWaitingList(${ids.size})"
}
