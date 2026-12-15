package app.localgatekeys.core.sync

import app.localgatekeys.core.engine.Engine
import app.localgatekeys.core.engine.FieldMerge
import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Identifier
import app.localgatekeys.core.primitives.Scalars
import app.localgatekeys.core.records.SyncMeta

/**
 * The sync base store of the personal group (contract 2026-12-01, section F3; desktop `vault_bridge_bases`).
 *
 * It remembers, per synced id, the synced wrappers this device held together with the exact version vectors it held
 * them at. [app.localgatekeys.core.engine.Engine.merge] looks up the one wrapper held at `meet(local.vv, remote.vv)`
 * and merges two concurrent edits unit by unit over it. The store is device-local: it lives only in the sealed store
 * state ([StoreSnapshot.bases]), never in a view, a backup or an export. Every rule fails soft: a store or entry that
 * is malformed, missing or pruned only means "no base", which is today's merge, never a wrong merge.
 *
 * Format (the store state key `sync_bases`):
 * ```
 * {"version": 1, "items": {<id>: [<entry>, ...]}}        // at most MAX_ENTRIES per id, newest first
 * <entry> = {"digest": sha256 hex of the canonical wrapper, "wrapper": <synced wrapper>,
 *            "vvs": [<vector>, ...],                       // 1..MAX_VVS, newest first, no zero counters
 *            "at": <int seconds, local clock, when last touched>}
 * ```
 * Feeding (F3.2): [capture] runs at every store commit (R1, a published version a commit replaces; R2, a vector-only
 * change) and [rememberPairs] after each sync apply (R3, both sides of every merged or conflicting pair). Pruning
 * (F3.3) runs at every capture. Share groups keep no base store (their runs merge by today's rule).
 */
object SyncBases {
    const val STORE_VERSION = 1L
    const val MAX_ENTRIES = 4
    const val MAX_VVS = 4
    const val MAX_AGE_DAYS = 90L
    const val MAX_BYTES = 4 * 1024 * 1024
    private const val MAX_RECORDS = 20_000
    private const val MAX_INT53: Long = (1L shl 53) - 1
    private val ENTRY_KEYS = setOf("digest", "wrapper", "vvs", "at")

    class Entry(val digest: String, val wrapper: JsonValue.Obj, val vvs: List<Map<String, Long>>, val at: Long)

    /** id -> entries, newest first. */
    class Items internal constructor(internal val map: LinkedHashMap<String, MutableList<Entry>> = LinkedHashMap()) {
        val ids: Set<String> get() = map.keys
        fun entries(id: String): List<Entry> = map[id] ?: emptyList()
        fun isEmpty(): Boolean = map.isEmpty()
    }

    private fun isNs(w: JsonValue?): Boolean {
        val ns = (w as? JsonValue.Obj)?.fields?.get("ns")
        return ns == JsonValue.Str("entry") || ns == JsonValue.Str("item")
    }

    private fun validVv(vv: Map<String, Long>): Map<String, Long>? {
        if (vv.isEmpty()) return null
        for ((dev, n) in vv) if (!Identifier.isValid(dev) || n < 1 || n > MAX_INT53) return null
        return vv
    }

    private fun parseVv(v: JsonValue): Map<String, Long>? {
        val f = (v as? JsonValue.Obj)?.fields ?: return null
        val out = HashMap<String, Long>()
        for ((k, n) in f) out[k] = (n as? JsonValue.Int)?.v ?: return null
        return validVv(out)
    }

    private fun parseEntry(v: JsonValue, checkDigests: Boolean): Entry? {
        val f = (v as? JsonValue.Obj)?.fields ?: return null
        if (f.keys != ENTRY_KEYS) return null
        val wrapper = f["wrapper"] as? JsonValue.Obj ?: return null
        if (!isNs(wrapper)) return null
        val digest = (f["digest"] as? JsonValue.Str)?.v ?: return null
        if (digest.length != 64) return null
        val rawVvs = (f["vvs"] as? JsonValue.Arr)?.items ?: return null
        if (rawVvs.isEmpty() || rawVvs.size > MAX_VVS) return null
        val vvs = rawVvs.map { parseVv(it) ?: return null }
        val at = (f["at"] as? JsonValue.Int)?.v ?: return null
        if (at < 0 || at > MAX_INT53) return null
        if (checkDigests) {
            val ok = try {
                Engine.sha256Hex(wrapper) == digest
            } catch (e: Exception) {
                false
            }
            if (!ok) return null
        }
        return Entry(digest, wrapper, vvs, at)
    }

    /** The entries of a raw store; a malformed store gives no entries (dropped), a bad entry is left out. */
    fun load(raw: JsonValue?, checkDigests: Boolean = true): Items {
        val o = (raw as? JsonValue.Obj)?.fields ?: return Items()
        if (o["version"] != JsonValue.Int(STORE_VERSION) || o.keys != setOf("version", "items")) return Items()
        val items = (o["items"] as? JsonValue.Obj)?.fields ?: return Items()
        if (items.size > MAX_RECORDS) return Items()
        val out = LinkedHashMap<String, MutableList<Entry>>()
        for (id in items.keys.sortedWith { a, b -> Scalars.compare(a, b) }) {
            val entries = (items.getValue(id) as? JsonValue.Arr)?.items
            if (!Identifier.isValid(id) || entries == null) return Items()
            val kept = ArrayList<Entry>()
            for (e in entries.take(MAX_ENTRIES)) parseEntry(e, checkDigests)?.let { kept.add(it) }
            if (kept.isNotEmpty()) out[id] = kept
        }
        return Items(out)
    }

    private fun encodeVv(vv: Map<String, Long>): JsonValue = JsonValue.Obj(vv.mapValues { JsonValue.Int(it.value) })

    private fun encodeEntry(e: Entry): JsonValue = JsonValue.Obj(
        mapOf(
            "digest" to JsonValue.Str(e.digest),
            "wrapper" to e.wrapper,
            "vvs" to JsonValue.Arr(e.vvs.map { encodeVv(it) }),
            "at" to JsonValue.Int(e.at),
        ),
    )

    /** The raw store of [items]; null when it holds nothing (the key is then left out of the store state). */
    fun encode(items: Items): JsonValue? {
        if (items.isEmpty()) return null
        val out = LinkedHashMap<String, JsonValue>()
        for ((id, entries) in items.map) out[id] = JsonValue.Arr(entries.map { encodeEntry(it) })
        return JsonValue.Obj(mapOf("version" to JsonValue.Int(STORE_VERSION), "items" to JsonValue.Obj(out)))
    }

    /** id -> one (vector, wrapper) candidate per vector of every entry ([Engine.merge] bases). */
    fun candidates(items: Items): Map<String, List<Pair<Map<String, Long>, JsonValue?>>> =
        items.map.mapValues { (_, entries) -> entries.flatMap { e -> e.vvs.map { vv -> vv to (e.wrapper as JsonValue?) } } }

    /** F3.2 `remember`: [wrapper] held at [vv]; whether the store gained an entry or a vector. */
    fun remember(items: Items, itemId: String, wrapper: JsonValue?, vv: Map<String, Long>, now: Long): Boolean {
        val vector = validVv(FieldMerge.canonicalVv(vv)) ?: return false
        if (!Identifier.isValid(itemId) || wrapper !is JsonValue.Obj || !isNs(wrapper)) return false
        val digest = Engine.sha256Hex(wrapper)
        val entries = items.map.getOrPut(itemId) { ArrayList() }
        val found = entries.firstOrNull { it.digest == digest }
        val grew = found == null || vector !in found.vvs
        if (found != null) entries.remove(found)
        val vvs = (listOf(vector) + (found?.vvs ?: emptyList()).filter { it != vector }).take(MAX_VVS)
        entries.add(0, Entry(digest, found?.wrapper ?: wrapper, vvs, now))
        while (entries.size > MAX_ENTRIES) entries.removeAt(entries.size - 1)
        return grew
    }

    /** F3.3 age and liveness pruning: entries older than the age limit; ids [keep] refuses. */
    fun prune(items: Items, now: Long, keep: (String) -> Boolean) {
        val cutoff = now - MAX_AGE_DAYS * 86400
        for (id in items.map.keys.toList()) {
            if (!keep(id)) {
                items.map.remove(id)
                continue
            }
            val kept = items.map.getValue(id).filter { it.at >= cutoff }
            if (kept.isEmpty()) items.map.remove(id) else items.map[id] = ArrayList(kept)
        }
    }

    internal fun entrySize(e: Entry): Int = CanonicalJson.encode(encodeEntry(e), Dialect.UTF8).size

    /** While the store exceeds [limit] bytes, drop the entry with the smallest `(at, id, digest)`. */
    fun enforceBytes(items: Items, limit: Int = MAX_BYTES) {
        class Row(val at: Long, val id: String, val digest: String, val size: Int)
        val rows = ArrayList<Row>()
        var total = 0L
        for ((id, entries) in items.map) {
            for (e in entries) {
                val size = entrySize(e)
                total += size
                rows.add(Row(e.at, id, e.digest, size))
            }
        }
        if (total <= limit) return
        rows.sortWith { a, b ->
            when {
                a.at != b.at -> a.at.compareTo(b.at)
                a.id != b.id -> Scalars.compare(a.id, b.id)
                a.digest != b.digest -> a.digest.compareTo(b.digest)
                else -> a.size.compareTo(b.size)
            }
        }
        for (r in rows) {
            if (total <= limit) break
            val entries = items.map[r.id] ?: emptyList()
            val kept = entries.filter { !(it.digest == r.digest && it.at == r.at) }
            if (kept.isEmpty()) items.map.remove(r.id) else items.map[r.id] = ArrayList(kept)
            total -= r.size
        }
    }

    private fun publishedMeta(m: SyncMeta): Boolean =
        !m.deleted && m.digest != null && validVv(m.vv) != null

    /**
     * R1 and R2 for one commit from the old store content to the new one, then pruning; returns the new raw store.
     *
     * For every id the old meta lists as live, when the record or its meta changes in this commit and the old record
     * is exactly the wrapper the meta says was published, that wrapper is remembered at the old vector. No meta after
     * the commit (left the group, reset sync): no bases. [raw] is the store before the capture (with this commit's R3).
     * Throws only on a bug; the caller drops the store then.
     */
    fun capture(
        oldRecords: Map<String, JsonValue>,
        oldMeta: Map<String, SyncMeta>,
        newRecords: Map<String, JsonValue>,
        newMeta: Map<String, SyncMeta>,
        raw: JsonValue?,
        now: Long,
    ): JsonValue? {
        if (newMeta.isEmpty()) return null
        val items = load(raw, checkDigests = false)
        var grew = false
        for ((id, m) in oldMeta) {
            if (!publishedMeta(m)) continue
            val record = oldRecords[id] ?: continue
            val after = newRecords[id]
            if (after != null && after == record && newMeta[id] == m) continue // neither the record nor its meta changed
            if (!isNs(record)) continue
            val digest = try {
                SyncMeta.digest(record)
            } catch (e: Exception) {
                continue // a record that cannot be encoded simply has no base
            }
            if (digest != m.digest) continue // not what was published (a second edit since the last sync)
            grew = remember(items, id, record, m.vv, now) || grew
        }
        prune(items, now) { id ->
            val m = newMeta[id]
            newRecords[id] != null && m != null && !m.deleted
        }
        if (grew) enforceBytes(items)
        return encode(items)
    }

    /** R3: both live sides of every merged or conflicting pair, each at its own vector. Never throws: a failure drops the store. */
    fun rememberPairs(raw: JsonValue?, pairs: List<Pair<ItemState, ItemState>>, now: Long): JsonValue? = try {
        val items = load(raw, checkDigests = false)
        var grew = false
        for ((loc, remote) in pairs) {
            for (side in listOf(loc, remote)) {
                if (!side.deleted && isNs(side.item)) grew = remember(items, side.itemId, side.item, side.vv, now) || grew
            }
        }
        if (grew) enforceBytes(items)
        encode(items)
    } catch (e: Exception) {
        null
    }
}
