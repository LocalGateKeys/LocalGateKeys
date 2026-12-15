package app.localgatekeys.core.sync

import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Identifier
import app.localgatekeys.core.records.SyncMeta

/**
 * Custom item icon sync (contract 2026-11-30, I3/I4; desktop `vault_bridge` "Custom item icons"). The store holds the
 * `ic:` states as records ([ItemIcons]), so, as for collection memberships ([CollectionSync]):
 *
 * - Published ([addStates]): the icon of every live item (`ns` `item` or `entry`), stored bytes as they are (a received
 *   picture is never re-encoded). An icon this device no longer has, or whose item is gone, becomes a tombstone; an
 *   unreadable record is left alone (no state, meta untouched). Icon states never push the view past the record cap:
 *   then none is published and their meta stays.
 * - Applied ([Applier]), after the items: an upsert waits (no meta) while its item is not live here; a delete removes
 *   the icon (or only writes the tombstone meta); the engine's conflict copy of an icon is never stored and never
 *   counted as a conflict (the winner was applied).
 */
internal object IconSync {
    private const val PREFIX = IconStates.PREFIX

    /** An icon state, or a conflict copy of one (its id is a plain uuid). */
    fun isIconState(state: ItemState): Boolean =
        IconStates.isStateId(state.itemId) || (state.item as? JsonValue.Obj)?.fields?.get("ns") == JsonValue.Str(IconStates.NAMESPACE)

    /** Adds the icon states to [states] and returns the meta to keep: [meta] as it was when the view would exceed the cap. */
    fun addStates(
        records: Map<String, JsonValue>,
        skipped: Map<String, String>,
        meta: Map<String, SyncMeta>,
        states: MutableMap<String, ItemState>,
        device: String,
        now: Long,
    ): Map<String, SyncMeta> {
        val own = LinkedHashMap<String, JsonValue>()
        val quiet = HashSet<String>() // unreadable here: no state, meta untouched
        for ((id, wrapper) in records) {
            if (!IconStates.isStateId(id)) continue
            if (IconStates.checked(id, wrapper) == null || skipped.containsKey(id.substring(PREFIX.length))) {
                quiet.add(id)
                continue
            }
            // The icon of an item that is not live here (deleted) is not published: it counts as absent.
            if (CollectionSync.isLiveItem(id.substring(PREFIX.length), records)) own[id] = wrapper
        }
        val work = LinkedHashMap(meta)
        val found = LinkedHashMap<String, ItemState>()
        for ((id, wrapper) in own) {
            var m = work[id]
            val d = SyncMeta.digest(wrapper)
            if (m == null || m.deleted || m.digest != d) {
                val vv = SyncMeta.bumped(m?.vv ?: emptyMap(), device) ?: continue
                m = SyncMeta.live(wrapper, vv)
                work[id] = m
            }
            found[id] = ItemState(id, m.vv, false, null, wrapper)
        }
        for ((id, m) in work.entries.toList()) {
            if (!IconStates.isStateId(id) || own.containsKey(id) || id in quiet || !Identifier.isValid(id)) continue
            var t = m
            if (!m.deleted) {
                val vv = SyncMeta.bumped(m.vv, device) ?: continue
                t = SyncMeta.tomb(vv, now)
                work[id] = t
            }
            found[id] = ItemState(id, t.vv, true, t.deletedAt, null)
        }
        if (states.size + found.size > SyncMeta.MAX_RECORDS || work.size > SyncMeta.MAX_RECORDS) return meta
        states.putAll(found)
        return work
    }

    /** Applies the icon states of one personal-group outcome, in place on [SyncMeta.applyRemote]'s working maps. */
    class Applier(
        val records: MutableMap<String, JsonValue>,
        val meta: MutableMap<String, SyncMeta>,
    ) {
        private fun room(id: String): Boolean = meta.containsKey(id) || meta.size < SyncMeta.MAX_RECORDS

        /** What this device publishes now for [id]: its stored icon while the item is live. */
        private fun current(id: String): JsonValue? {
            val w = records[id] ?: return null
            if (IconStates.checked(id, w) == null || !CollectionSync.isLiveItem(id.substring(PREFIX.length), records)) return null
            return w
        }

        /** A stored icon this device cannot read: incoming states for it are left out. */
        fun unreadable(id: String): Boolean {
            val w = records[id] ?: return false
            return IconStates.checked(id, w) == null
        }

        /** `vault-changed` when the icon [id] changed since the view was taken. */
        fun checkFresh(id: String) {
            val m = meta[id]
            val published = current(id)
            val fresh = if (m == null || m.deleted) published == null else published != null && SyncMeta.digest(published) == m.digest
            if (!fresh) {
                throw app.localgatekeys.core.records.RecordException(
                    "vault-changed", id, "The vault changed since the sync view was taken; sync again",
                )
            }
        }

        /** Stores [s] (checked by [IconStates.unwrap]) verbatim; it waits while its item is not live here. */
        fun upsert(s: ItemState): Boolean {
            val sid = s.itemId
            if (!CollectionSync.isLiveItem(sid.substring(PREFIX.length), records) || !room(sid)) return false
            val stored = s.item ?: return false
            val before = records[sid]
            records[sid] = stored
            meta[sid] = SyncMeta.live(stored, s.vv)
            return before == null || SyncMeta.digest(before) != SyncMeta.digest(stored)
        }

        /** The icon goes back to automatic (if nothing is stored, only the tombstone meta is written). */
        fun delete(s: ItemState, at: Long): Boolean {
            val sid = s.itemId
            if (!room(sid)) return false
            val changed = records.remove(sid) != null
            meta[sid] = SyncMeta.tomb(s.vv, at)
            return changed
        }
    }
}
