package app.localgatekeys.core.sync

import app.localgatekeys.core.engine.VersionVector
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.SyncMeta

/**
 * An item's custom icon in the store (contract 2026-11-30, I2/I3): the `ic:<item id>` record holding the icon wrapper
 * ([IconStates]). An icon belongs to a live item: for an item that is not stored (deleted, in Recently deleted) it
 * counts as absent. Pure: [set] returns the [StoreChange] to commit (records only), or null when nothing changes.
 */
object ItemIcons {
    /** What an item shows instead of its automatic icon. */
    sealed interface Choice {
        val key: String
        val value: String

        /** A picture: canonical base64 of PNG bytes that passed [IconStates.pngBytesOk]. */
        data class Png(override val value: String) : Choice {
            override val key: String get() = "png"

            /** The checked bytes (null if the text is not a valid icon picture). */
            fun bytes(): ByteArray? = IconStates.pngBytes(value)
        }

        /** A bundled logo slug (one this build does not know draws as automatic). */
        data class Logo(override val value: String) : Choice {
            override val key: String get() = "logo"
        }

        /** A built-in symbol name ([IconStates.GLYPHS]; an unknown one draws as automatic). */
        data class Glyph(override val value: String) : Choice {
            override val key: String get() = "glyph"
        }
    }

    enum class Failure(val code: String) {
        /** No such live item. */
        NOT_FOUND("not-found"),

        /** A reserved id (collection or icon state) where an item id was expected. */
        RESERVED("reserved"),

        /** A malformed choice, or an item id that is not a canonical UUID. */
        INVALID("invalid"),

        /** [IconStates.MAX_PICTURES] picture icons already. */
        TOO_MANY_PICTURES("too-many-pictures"),
    }

    class IconException(val failure: Failure) : Exception(failure.code)

    private fun fail(f: Failure): Nothing = throw IconException(f)

    private fun isLive(itemId: String, snapshot: StoreSnapshot): Boolean =
        CollectionSync.isLiveItem(itemId, snapshot.records) && snapshot.meta[itemId]?.deleted != true

    private fun choiceOf(r: Map<String, JsonValue>): Choice? {
        for (key in IconStates.CHOICE_KEYS) {
            val v = (r[key] as? JsonValue.Str)?.v ?: continue
            return when (key) {
                "png" -> Choice.Png(v)
                "logo" -> Choice.Logo(v)
                else -> Choice.Glyph(v)
            }
        }
        return null
    }

    /** The custom icon of the live item [itemId], or null (automatic). */
    fun choice(itemId: String, snapshot: StoreSnapshot): Choice? {
        if (!isLive(itemId, snapshot)) return null
        val sid = IconStates.PREFIX + itemId
        val r = IconStates.checked(sid, snapshot.records[sid] ?: return null) ?: return null
        return choiceOf(r)
    }

    /** Every live item's custom icon: item id -> choice. */
    fun choices(snapshot: StoreSnapshot): Map<String, Choice> {
        val out = LinkedHashMap<String, Choice>()
        for ((id, wrapper) in snapshot.records) {
            if (!IconStates.isStateId(id)) continue
            val item = id.substring(IconStates.PREFIX.length)
            if (!isLive(item, snapshot)) continue
            val r = IconStates.checked(id, wrapper) ?: continue
            choiceOf(r)?.let { out[item] = it }
        }
        return out
    }

    /** Picture icons stored for live items (the cap counts these). */
    fun pictureCount(snapshot: StoreSnapshot): Int = choices(snapshot).values.count { it is Choice.Png }

    /**
     * Sets (or with null clears) the icon of the live item [itemId] in one store change. `updated_at` is
     * `max(now, previous + 1)`; a new picture past [IconStates.MAX_PICTURES] is refused. Null when nothing changes.
     */
    fun set(itemId: String, choice: Choice?, snapshot: StoreSnapshot, now: Long): StoreChange? {
        if (CollectionStates.isStateId(itemId) || IconStates.isStateId(itemId)) fail(Failure.RESERVED)
        val item = snapshot.records[itemId]
        if (item == null || CollectionStates.isReserved(itemId, item) || !isLive(itemId, snapshot)) fail(Failure.NOT_FOUND)
        val ns = SyncMeta.nsName(item)
        if (ns != Namespace.ITEM.wire && ns != Namespace.ENTRY.wire) fail(Failure.NOT_FOUND)
        val sid = IconStates.PREFIX + itemId
        val stored = snapshot.records[sid]
        val prev = stored?.let { IconStates.checked(sid, it) }
        val current = prev?.let { choiceOf(it) }
        if (current == choice && (choice != null || stored == null)) return null
        val records = LinkedHashMap(snapshot.records)
        if (choice == null) {
            records.remove(sid)
            return StoreChange(snapshot.revision, records, snapshot.meta, snapshot.sync)
        }
        if (choice is Choice.Png && current !is Choice.Png && pictureCount(snapshot) >= IconStates.MAX_PICTURES) {
            fail(Failure.TOO_MANY_PICTURES)
        }
        val before = (prev?.get("updated_at") as? JsonValue.Int)?.v ?: -1L
        val at = minOf(maxOf(now, before + 1), VersionVector.MAX_COUNTER)
        val record = IconStates.record(itemId, choice.key, choice.value, at)
        try {
            IconStates.checkRecord(sid, record)
        } catch (e: Exception) {
            fail(Failure.INVALID)
        }
        records[sid] = IconStates.wrapper(record)
        return StoreChange(snapshot.revision, records, snapshot.meta, snapshot.sync)
    }
}
