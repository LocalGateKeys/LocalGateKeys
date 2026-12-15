package app.localgatekeys.android.sync

import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.primitives.Scalars
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.recovery.Heir
import app.localgatekeys.core.sync.CollectionShares
import app.localgatekeys.core.sync.Documents
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.sync.SyncGroupState
import kotlin.coroutines.cancellation.CancellationException

/**
 * Saves the meta [SyncMeta.localView] builds for [snapshot] (each local edit's vector bump and each delete's tombstone;
 * records and group state unchanged) under the snapshot's revision, before the view is sent anywhere (desktop
 * `_local_view`; mobile sync review H-1). Returns the snapshot to send and merge from: [snapshot] itself when the view
 * changes no meta, else the reloaded store. Null when a local save got in between (the commit lost the base-revision
 * race, or the store changed again before the reload): the run stops with `busy` and nothing is sent. A view that
 * cannot be built throws (`local-data`).
 */
internal fun saveLocalView(
    store: ItemStore,
    snapshot: StoreSnapshot,
    device: String,
    now: Long,
    collections: Boolean = false,
    shares: CollectionShares = CollectionShares.NONE,
    icons: Boolean = false,
): StoreSnapshot? {
    val view = SyncMeta.localView(snapshot.records, snapshot.meta, device, now, collections, shares, icons)
    if (view.meta == snapshot.meta) return snapshot
    try {
        store.commit(StoreChange(snapshot.revision, snapshot.records, view.meta, snapshot.sync))
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        return null
    }
    val saved = store.load()
    // Another save landed between the commit and the reload: its own bumps are not saved yet, so this run stops.
    if (saved.records != snapshot.records || saved.meta != view.meta || saved.sync != snapshot.sync) return null
    return saved
}

/**
 * What one Wi-Fi run offers [peerId]: this store's local view, documents only when [documents], and the emergency
 * access plan only to a peer that answered `heir-hello` (desktop `heir_peers`); collection states only with
 * [collections] (sub-plan 07), [shares] naming the links this device speaks for; custom icon states only with [icons].
 */
internal fun lanLocalView(
    snapshot: StoreSnapshot,
    state: SyncGroupState,
    peerId: String,
    documents: Boolean,
    now: Long,
    collections: Boolean = false,
    shares: CollectionShares = CollectionShares.NONE,
    icons: Boolean = false,
): List<ItemState> =
    Heir.publishable(
        Documents.publishable(
            SyncMeta.localView(snapshot.records, snapshot.meta, state.deviceId, now, collections, shares, icons).states.values
                .sortedWith { a, b -> Scalars.compare(a.itemId, b.itemId) },
            documents,
        ),
        peerId in state.heirPeers,
    )
