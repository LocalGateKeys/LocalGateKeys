package app.localgatekeys.core.sync

import app.localgatekeys.core.engine.ConflictCopy
import app.localgatekeys.core.engine.Engine
import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.engine.MergeOutcome
import app.localgatekeys.core.engine.PeerView
import app.localgatekeys.core.engine.VersionVector
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Identifier
import app.localgatekeys.core.primitives.Scalars
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.records.ConflictSuffix
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.Wrapper

/**
 * Exact local witnesses for a live/live sync conflict. The sidecar is sealed with the vault and never appears in a
 * sync view, backup or export. Every read is fail-soft: damaged metadata only disables sibling recovery.
 */
object SyncSiblings {
    const val STORE_VERSION = 1L
    const val MAX_BYTES = 4 * 1024 * 1024
    const val MAX_AGE_SECONDS = 90L * 86400
    private const val MAX_RECORDS = 20_000
    private const val MAX_INT53: Long = (1L shl 53) - 1
    private val WITNESS_KEYS = setOf(
        "id", "joined_vv", "joined_digest", "winner_vv", "winner_digest", "loser_vv", "loser_digest",
        "loser_item", "copy_id", "copy_vv", "copy_item_digest", "physical_copy", "at",
    )

    data class PhysicalCopy(val vv: Map<String, Long>, val digest: String)

    data class Witness(
        val id: String,
        val joinedVv: Map<String, Long>,
        val joinedDigest: String,
        val winnerVv: Map<String, Long>,
        val winnerDigest: String,
        val loserVv: Map<String, Long>,
        val loserDigest: String,
        val loserItem: JsonValue.Obj,
        val copyId: String,
        val copyVv: Map<String, Long>,
        val copyItemDigest: String,
        val physicalCopy: PhysicalCopy,
        val at: Long,
    ) {
        override fun toString(): String = "Witness(id=$id, copyId=$copyId, payload=<redacted>)"
    }

    data class Update(val changed: Boolean, val value: JsonValue?) {
        override fun toString(): String = "Update(changed=$changed, value=<redacted>)"
    }

    private fun validVv(vv: Map<String, Long>): Boolean = vv.isNotEmpty() &&
        vv.all { (device, counter) -> Identifier.isValid(device) && counter in 1..MAX_INT53 }

    private fun parseVv(value: JsonValue?): Map<String, Long>? {
        val fields = (value as? JsonValue.Obj)?.fields ?: return null
        if (fields.isEmpty()) return null
        val vv = LinkedHashMap<String, Long>()
        for ((device, raw) in fields) {
            val counter = (raw as? JsonValue.Int)?.v ?: return null
            if (!Identifier.isValid(device) || counter !in 1..MAX_INT53) return null
            vv[device] = counter
        }
        return try {
            ItemState("sibling-check", vv, false, null, JsonValue.Obj(emptyMap())).vv
        } catch (e: Exception) {
            null
        }
    }

    private fun digest(value: JsonValue): String = Engine.sha256Hex(value)

    private fun hexDigest(value: JsonValue?): String? = (value as? JsonValue.Str)?.v?.takeIf {
        it.length == 64 && it.all { c -> c in '0'..'9' || c in 'a'..'f' }
    }

    private fun maxVv(a: Map<String, Long>, b: Map<String, Long>): Map<String, Long> = VersionVector.max(a, b)

    private fun parseWitness(value: JsonValue, persisted: Boolean): Witness? {
      return try {
        val fields = (value as? JsonValue.Obj)?.fields ?: return null
        if (fields.keys != WITNESS_KEYS) return null
        val id = (fields["id"] as? JsonValue.Str)?.v ?: return null
        val copyId = (fields["copy_id"] as? JsonValue.Str)?.v ?: return null
        if (!Identifier.isValid(id) || !Identifier.isValid(copyId) || id == copyId) return null
        val joined = parseVv(fields["joined_vv"]) ?: return null
        val winner = parseVv(fields["winner_vv"]) ?: return null
        val loser = parseVv(fields["loser_vv"]) ?: return null
        val copyVv = parseVv(fields["copy_vv"]) ?: return null
        if (joined != maxVv(winner, loser) || copyVv != loser) return null
        if (VersionVector.compare(winner, loser) !in setOf(VersionVector.Relation.EQUAL, VersionVector.Relation.CONCURRENT)) return null
        val joinedDigest = hexDigest(fields["joined_digest"]) ?: return null
        val winnerDigest = hexDigest(fields["winner_digest"]) ?: return null
        val loserDigest = hexDigest(fields["loser_digest"]) ?: return null
        val copyItemDigest = hexDigest(fields["copy_item_digest"]) ?: return null
        if (winnerDigest != joinedDigest) return null
        val loserItem = fields["loser_item"] as? JsonValue.Obj ?: return null
        ItemState(id, loser, false, null, loserItem)
        if (digest(loserItem) != loserDigest) return null
        val copyItem = JsonValue.Obj(loserItem.fields.filterKeys { it != "id" } + ("id" to JsonValue.Str(copyId)))
        if (digest(copyItem) != copyItemDigest) return null
        if (ConflictCopy.id(id, ConflictCopy.contentDigest(loserItem)) != copyId) return null
        val physicalFields = (fields["physical_copy"] as? JsonValue.Obj)?.fields ?: return null
        if (physicalFields.keys != setOf("vv", "digest")) return null
        val physicalVv = parseVv(physicalFields["vv"]) ?: return null
        val physicalDigest = hexDigest(physicalFields["digest"]) ?: return null
        val at = (fields["at"] as? JsonValue.Int)?.v ?: return null
        if (at !in 0..MAX_INT53 || (persisted && physicalDigest.isBlank())) return null
        Witness(
            id, joined, joinedDigest, winner, winnerDigest, loser, loserDigest, loserItem, copyId, copyVv,
            copyItemDigest, PhysicalCopy(physicalVv, physicalDigest), at,
        )
      } catch (e: Exception) {
        null
      }
    }

    /** Tracks witnesses through the same ordered fold as the merge, including same-run deletes. */
    class Fold(raw: JsonValue?, private val now: Long) : Engine.FoldObserver {
        private val initial = load(raw, now)
        private val witnessed = LinkedHashMap<String, Witness>()
        val added = LinkedHashMap<String, Witness>()
        val removed = HashSet<String>()
        private val promoted = HashSet<String>()
        override fun reset() {
            witnessed.clear()
            witnessed.putAll(initial)
            added.clear()
            removed.clear()
            promoted.clear()
        }

        override fun beforeMerge(trial: MutableMap<String, ItemState>, view: PeerView) {
            promoted.clear()
            val peer = view.states.associateBy { it.itemId }
            for (tomb in view.states) {
                val w = witnessed[tomb.itemId] ?: continue
                if (!tomb.deleted) continue
                val current = trial[w.id] ?: continue
                val copy = trial[w.copyId] ?: peer[w.copyId] ?: continue
                // Let the engine resolve a still-pending in-memory clash. It can retire the
                // generated copy before the fold publishes it. Persisted copies use this witness.
                if (current.clashEvidence != null && copy.generatedCopyFor == w.id && peer[w.copyId] == null) continue
                if (current.deleted || current.item == null || copy.deleted || copy.item == null ||
                    current.vv != w.joinedVv || digest(current.item) != w.joinedDigest) continue
                val physical = w.physicalCopy
                if (copy.vv != physical.vv || digest(copy.item) != physical.digest) continue
                val peerCopy = peer[w.copyId]
                if (peerCopy != null && (peerCopy.deleted || peerCopy.vv != copy.vv || peerCopy.item != copy.item)) continue
                if (digest(w.loserItem) != w.loserDigest ||
                    VersionVector.compare(tomb.vv, w.winnerVv) != VersionVector.Relation.A ||
                    VersionVector.compare(tomb.vv, w.loserVv) != VersionVector.Relation.CONCURRENT) continue
                trial[w.id] = ItemState(w.id, w.loserVv, false, null, w.loserItem)
                promoted.add(w.id)
            }
        }

        override fun merged(trial: Map<String, ItemState>, view: PeerView, outcome: MergeOutcome) {
            for ((local, remote) in outcome.conflicts) {
                val l = local.item as? JsonValue.Obj ?: continue
                val r = remote.item as? JsonValue.Obj ?: continue
                val ns = (l.fields["ns"] as? JsonValue.Str)?.v
                if (ns !in setOf("entry", "item") || r.fields["ns"] != l.fields["ns"]) continue
                val joined = trial[local.itemId] ?: continue
                val joinedItem = joined.item ?: continue
                if (joined.deleted) continue
                val (winner, loser) = when (digest(joinedItem)) {
                    digest(l) -> local to remote
                    digest(r) -> remote to local
                    else -> continue
                }
                val loserItem = loser.item as? JsonValue.Obj ?: continue
                val cid = ConflictCopy.id(local.itemId, ConflictCopy.contentDigest(loserItem))
                val copy = outcome.copies.firstOrNull { it.itemId == cid && !it.deleted } ?: continue
                val copyItem = copy.item ?: continue
                val w = Witness(local.itemId, joined.vv, digest(joinedItem), winner.vv, digest(winner.item!!),
                    loser.vv, digest(loserItem), loserItem, cid, copy.vv, digest(copyItem),
                    PhysicalCopy(copy.vv, digest(copyItem)), now)
                val valid = parseWitness(encodeWitness(w), persisted = true) ?: continue
                witnessed[w.id] = valid
                added[w.id] = valid
            }
            for (id in promoted) {
                witnessed.remove(id)
                added.remove(id)
                removed.add(id)
            }
            promoted.clear()
        }
    }

    /** Bind a candidate to the physical wrappers actually stored by apply. */
    fun verified(candidates: Collection<Witness>, records: Map<String, JsonValue>, meta: Map<String, SyncMeta>): List<Witness> =
        candidates.mapNotNull { w ->
            val original = records[w.id] ?: return@mapNotNull null
            val copy = records[w.copyId] ?: return@mapNotNull null
            val om = meta[w.id] ?: return@mapNotNull null
            val cm = meta[w.copyId] ?: return@mapNotNull null
            if (om.deleted || cm.deleted || om.vv != w.joinedVv || digest(original) != w.joinedDigest ||
                om.digest != w.joinedDigest || cm.digest != digest(copy)) return@mapNotNull null
            // Apply adds a suffix and rewraps the losing record. A later peer may have edited or deleted
            // the copy during this fold; never bind a witness to that different physical record.
            val expected = try {
                val fields = w.loserItem.fields
                val ns = when (fields["ns"]) {
                    JsonValue.Str("entry") -> Namespace.ENTRY
                    JsonValue.Str("item") -> Namespace.ITEM
                    else -> return@mapNotNull null
                }
                val record = (fields["record"] as? JsonValue.Obj)?.fields ?: return@mapNotNull null
                val field = if (ns == Namespace.ENTRY) "label" else "title"
                val text = (record[field] as? JsonValue.Str)?.v ?: return@mapNotNull null
                var wrapper = Wrapper.make(ns, JsonValue.Obj(record + ("id" to JsonValue.Str(w.copyId)) +
                    (field to JsonValue.Str(ConflictSuffix.apply(text)))))
                fields["attachment"]?.let { wrapper = JsonValue.Obj((wrapper as JsonValue.Obj).fields + ("attachment" to it)) }
                wrapper
            } catch (e: Exception) {
                return@mapNotNull null
            }
            if (copy != expected) return@mapNotNull null
            w.copy(physicalCopy = PhysicalCopy(cm.vv, digest(copy)))
        }

    /** Drop witnesses whose stored original or physical copy was edited or deleted. */
    fun capture(raw: JsonValue?, records: Map<String, JsonValue>, meta: Map<String, SyncMeta>, now: Long): JsonValue? {
        val items = load(raw, now)
        val kept = items.filterValues { w ->
            val original = records[w.id]
            val copy = records[w.copyId]
            val om = meta[w.id]
            val cm = meta[w.copyId]
            original != null && copy != null && om != null && cm != null && !om.deleted && !cm.deleted &&
                om.vv == w.joinedVv && om.digest == w.joinedDigest && digest(original) == w.joinedDigest &&
                cm.vv == w.physicalCopy.vv && cm.digest == w.physicalCopy.digest && digest(copy) == w.physicalCopy.digest
        }
        return encodeItems(kept)
    }

    /** Share wrappers are projected from personal records. Invalidate conservatively when either source changes. */
    fun unchangedShares(
        stores: Map<String, JsonValue>, before: Map<String, JsonValue>, after: Map<String, JsonValue>, now: Long,
    ): Map<String, JsonValue> = stores.mapNotNull { (scope, raw) ->
        val kept = load(raw, now).filterValues { w ->
            listOf(w.id, w.copyId, CollectionStates.MEMBERSHIP_PREFIX + w.id,
                CollectionStates.MEMBERSHIP_PREFIX + w.copyId).all { before[it] == after[it] } &&
                before[w.id] != null && before[w.copyId] != null
        }
        encodeItems(kept)?.let { scope to it }
    }.toMap()

    private fun encodeVv(vv: Map<String, Long>): JsonValue =
        JsonValue.Obj(vv.mapValues { JsonValue.Int(it.value) })

    private fun encodeWitness(w: Witness): JsonValue = JsonValue.Obj(
        mapOf(
            "id" to JsonValue.Str(w.id),
            "joined_vv" to encodeVv(w.joinedVv),
            "joined_digest" to JsonValue.Str(w.joinedDigest),
            "winner_vv" to encodeVv(w.winnerVv),
            "winner_digest" to JsonValue.Str(w.winnerDigest),
            "loser_vv" to encodeVv(w.loserVv),
            "loser_digest" to JsonValue.Str(w.loserDigest),
            "loser_item" to w.loserItem,
            "copy_id" to JsonValue.Str(w.copyId),
            "copy_vv" to encodeVv(w.copyVv),
            "copy_item_digest" to JsonValue.Str(w.copyItemDigest),
            "physical_copy" to JsonValue.Obj(
                mapOf("vv" to encodeVv(w.physicalCopy.vv), "digest" to JsonValue.Str(w.physicalCopy.digest)),
            ),
            "at" to JsonValue.Int(w.at),
        ),
    )

    private fun encodeItems(items: Map<String, Witness>): JsonValue? {
        if (items.isEmpty()) return null
        val sorted = LinkedHashMap<String, JsonValue>()
        for (id in items.keys.sortedWith { a, b -> Scalars.compare(a, b) }) {
            sorted[id] = JsonValue.Arr(listOf(encodeWitness(items.getValue(id))))
        }
        return JsonValue.Obj(mapOf("version" to JsonValue.Int(STORE_VERSION), "items" to JsonValue.Obj(sorted)))
    }

    /** Strict, age-bounded, fail-soft load of the device-local sidecar. */
    fun load(raw: JsonValue?, now: Long): Map<String, Witness> {
        if (now !in 0..MAX_INT53) return emptyMap()
        if (raw != null && safeEncodedSize(raw) > MAX_BYTES) return emptyMap()
        val fields = (raw as? JsonValue.Obj)?.fields ?: return emptyMap()
        if (fields.keys != setOf("version", "items") || fields["version"] != JsonValue.Int(STORE_VERSION)) return emptyMap()
        val entries = (fields["items"] as? JsonValue.Obj)?.fields ?: return emptyMap()
        if (entries.size > MAX_RECORDS) return emptyMap()
        val cutoff = now - MAX_AGE_SECONDS
        val out = LinkedHashMap<String, Witness>()
        for (id in entries.keys.sortedWith { a, b -> Scalars.compare(a, b) }) {
            if (!Identifier.isValid(id)) return emptyMap()
            val list = (entries.getValue(id) as? JsonValue.Arr)?.items ?: return emptyMap()
            if (list.size != 1) return emptyMap()
            val witness = parseWitness(list.single(), persisted = true) ?: continue
            if (witness.id == id && witness.at in cutoff..now) out[id] = witness
        }
        return out
    }

    /** Bound all device-local sidecars together. Records are never discarded to meet this limit. */
    fun boundedStores(own: JsonValue?, shares: Map<String, JsonValue>, now: Long): Pair<JsonValue?, Map<String, JsonValue>> {
        val keptOwn = own?.takeIf { load(it, now).isNotEmpty() }
        var bytes = (keptOwn?.let { safeEncodedSize(it) } ?: 0).toLong() + 2 // share object braces
        val kept = LinkedHashMap<String, JsonValue>()
        for (id in shares.keys.sorted()) {
            if (!Identifier.isValid(id)) continue
            val value = shares.getValue(id)
            if (load(value, now).isEmpty()) continue
            val entryBytes = safeEncodedSize(JsonValue.Obj(mapOf(id to value))).toLong() - 2
            val next = bytes + entryBytes + if (kept.isEmpty()) 0 else 1
            if (next > MAX_BYTES) continue
            kept[id] = value
            bytes = next
        }
        return keptOwn to kept
    }

    /**
     * Add the run's verified witnesses and remove consumed ids. A metadata size/bound failure simply retains the old
     * sidecar; records and conflict copies are never affected.
     */
    fun update(
        raw: JsonValue?,
        add: Collection<Witness>,
        remove: Set<String>,
        now: Long,
    ): Update {
        val items = LinkedHashMap(load(raw, now))
        var size = encodedSize(items)
        var changed = false
        for (id in remove) if (items.remove(id) != null) changed = true
        if (changed) size = encodedSize(items)
        for (candidate in add) {
            val stamped = candidate.copy(at = now)
            val encoded = encodeWitness(stamped)
            val validated = parseWitness(encoded, persisted = true) ?: continue
            val before = items[validated.id]
            val nextSize = if (items.isEmpty()) encodedSize(mapOf(validated.id to validated))
                else size - (before?.let { entrySize(it) } ?: 0) + entrySize(validated) + (if (before == null) 1 else 0)
            if ((before == null && items.size >= MAX_RECORDS) || nextSize > MAX_BYTES) continue
            items[validated.id] = validated
            size = nextSize
            if (before != validated) changed = true
        }
        if (!changed) return Update(false, raw)
        val encoded = encodeItems(items)
        // The size check above is per insertion. Also keep the final top-level serialization under the hard cap.
        if (encoded != null && safeEncodedSize(encoded) > MAX_BYTES) return Update(false, raw)
        return Update(encoded != raw, encoded)
    }

    private fun encodedSize(items: Map<String, Witness>): Int {
        val encoded = encodeItems(items) ?: return 0
        return safeEncodedSize(encoded)
    }

    private fun entrySize(w: Witness): Int =
        safeEncodedSize(JsonValue.Obj(mapOf(w.id to JsonValue.Arr(listOf(encodeWitness(w)))))) - 2

    private fun safeEncodedSize(value: JsonValue): Int = try {
        CanonicalJson.encode(value, Dialect.UTF8).size
    } catch (e: Exception) {
        MAX_BYTES + 1
    }
}
