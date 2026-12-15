package app.localgatekeys.android.sync

import app.localgatekeys.core.engine.ConflictCopy
import app.localgatekeys.core.engine.FieldMerge
import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.engine.VersionVector
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.records.ConflictSuffix
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.sync.CollectionStates
import app.localgatekeys.core.sync.IconStates

/**
 * What a Wi-Fi host combined for this phone in one exchange. The host merges the phone's view with its own and answers
 * with the result, so the phone's own merge of that answer finds nothing to combine: every changed state already
 * includes the phone's version. The Sync screen's "combined" and conflict counters would stay 0 although the host
 * counted them.
 *
 * An item counts when the phone published a new version of it in this run (its own counter rose in this run's local
 * view, so the host cannot have seen it before) and the host's answer is strictly newer than that version while
 * knowing a change the phone did not: the two edits were concurrent and the host combined them. The answer is a
 * conflict when the host made a conflict copy for it (a state the phone did not know whose id is the copy id of the
 * item and the losing version, see [isCopyOf]) or one side was deleted; otherwise a field merge, unless the two versions differ only in timestamps (not counted,
 * as on the host). Pairs the phone merges itself (concurrent answers) are left to its own merge, so nothing is counted
 * twice. A version first published by an earlier run (a folder run before this one, an exchange that failed after
 * its local view was saved) is not counted: the counters may then say less, never more.
 */
internal object HostMerges {
    data class Counts(val merged: Int = 0, val conflicts: Int = 0)

    fun infer(device: String, before: Map<String, SyncMeta>, sent: List<ItemState>, answer: List<ItemState>): Counts {
        val sentById = sent.associateBy { it.itemId }
        val answered = answer.associateBy { it.itemId }
        // Live states new to this phone: the conflict copies the host may have made in this exchange.
        val newCopies = answer.filter {
            !it.deleted && it.item != null && it.itemId !in sentById && it.itemId !in before && !synthetic(it)
        }
        var merged = 0
        var conflicts = 0
        for ((id, local) in sentById) {
            if (synthetic(local)) continue
            val r = answered[id] ?: continue
            val own = local.vv[device] ?: 0L
            if (own <= (before[id]?.vv?.get(device) ?: 0L)) continue // not a version first published in this run
            val rel = try {
                VersionVector.compare(local.vv, r.vv)
            } catch (e: Exception) {
                continue
            }
            if (rel != VersionVector.Relation.B) continue
            if ((r.vv[device] ?: 0L) != own) continue
            val copied = newCopies.any { c -> isCopyOf(id, local.item, c) }
            when {
                copied -> conflicts++
                local.deleted && r.deleted -> {}
                local.deleted || r.deleted -> conflicts++
                FieldMerge.metadataMerge(local.item, r.item, r.item) != null -> {} // only timestamps differ
                else -> merged++
            }
        }
        return Counts(merged, conflicts)
    }

    /**
     * Whether [copy] is the conflict copy of item [id] that a merge with the phone's version [sent] makes. The copy id
     * is the item id and the loser's content digest (desktop `conflict_copy_id`), but the host answers from its vault,
     * which stores the copy under its own id with " (sync conflict)" added to the label or title, so the content the
     * phone receives is not the loser's. The loser is rebuilt from it (record id back to [id], the suffix taken off,
     * or kept when the loser's own text already ended with it); when the phone's version lost, it is [sent] itself.
     */
    private fun isCopyOf(id: String, sent: JsonValue?, copy: ItemState): Boolean {
        val candidates = mutableListOf<JsonValue>()
        if (sent != null) candidates += sent
        copy.item?.let { candidates += it } // the engine's own copy, as a merge makes it
        val wrapper = copy.item as? JsonValue.Obj
        val record = wrapper?.fields?.get("record") as? JsonValue.Obj
        if (wrapper != null && record != null && record.fields["id"] == JsonValue.Str(copy.itemId)) {
            val key = if (wrapper.fields["ns"] == JsonValue.Str("entry")) "label" else "title"
            val restored = record.fields + ("id" to JsonValue.Str(id))
            val text = (record.fields[key] as? JsonValue.Str)?.v
            candidates += JsonValue.Obj(wrapper.fields + ("record" to JsonValue.Obj(restored)))
            if (text != null && text.endsWith(ConflictSuffix.SUFFIX)) {
                val plain = restored + (key to JsonValue.Str(text.removeSuffix(ConflictSuffix.SUFFIX)))
                candidates += JsonValue.Obj(wrapper.fields + ("record" to JsonValue.Obj(plain)))
            }
        }
        return candidates.any { loser ->
            try {
                ConflictCopy.id(id, ConflictCopy.contentDigest(loser)) == copy.itemId
            } catch (e: Exception) {
                false
            }
        }
    }

    /** A collection or icon state, or a conflict copy of one (never counted, as on the host). */
    private fun synthetic(s: ItemState): Boolean {
        val ns = (s.item as? JsonValue.Obj)?.fields?.get("ns")
        return CollectionStates.isStateId(s.itemId) || IconStates.isStateId(s.itemId) ||
            ns == JsonValue.Str(CollectionStates.NAMESPACE) || ns == JsonValue.Str(IconStates.NAMESPACE)
    }
}
