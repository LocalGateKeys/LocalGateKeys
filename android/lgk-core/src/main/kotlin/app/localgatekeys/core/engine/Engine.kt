package app.localgatekeys.core.engine

import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonException
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Hex
import app.localgatekeys.core.primitives.Identifier
import java.security.MessageDigest

data class MergeOutcome(
    val upserts: List<ItemState>,
    val deletes: List<ItemState>,
    /** (local, remote) pairs. */
    val conflicts: List<Pair<ItemState, ItemState>>,
    /** Conflict copies not already held locally or in the remote batch. */
    val copies: List<ItemState>,
    /** (local, remote) pairs whose concurrent versions were field merged without a clash (no conflict copy). */
    val merged: List<Pair<ItemState, ItemState>> = emptyList(),
    /** Exact generated copies made redundant by a promotion. Only fold-local copies may be discarded. */
    val retiredCopies: List<ItemState> = emptyList(),
)

/**
 * Field merge inputs of a fold (contract 2026-12-01): [bases] are the base store's candidates (id -> (vector,
 * wrapper) pairs), [deviceId] this device, [accept] whether apply stores a merged wrapper byte for byte.
 */
class FieldMergeInputs(
    val bases: Map<String, List<Pair<Map<String, Long>, JsonValue?>>>,
    val deviceId: String,
    val accept: ((JsonValue) -> Boolean)? = null,
)

/** A peer's states, as decoded from its view. */
data class PeerView(val deviceId: String, val states: List<ItemState>)

/** A peer record left out of a fold: [reason] is what the record check returned. */
data class FoldQuarantine(val device: String, val item: String, val reason: String)

data class FoldResult(
    /** Combined outcome against the original local map (sorted by id within each list). */
    val outcome: MergeOutcome,
    /** Peer records removed and reported once each. */
    val quarantined: List<FoldQuarantine>,
    /** Device ids of views dropped as a whole (`"?"` for an invalid device id). */
    val badViews: List<String>,
)

/** Pure version-vector merge engine; mirrors `localvault.sync.engine` and `runner.run_merge`. */
object Engine {
    /** Per-fold observer. A rejected view never reaches [merged], and retries start with [reset]. */
    interface FoldObserver {
        fun reset()
        fun beforeMerge(trial: MutableMap<String, ItemState>, view: PeerView)
        fun merged(trial: Map<String, ItemState>, view: PeerView, outcome: MergeOutcome)
    }
    internal fun sha256Hex(v: JsonValue): String =
        Hex.lower(MessageDigest.getInstance("SHA-256").digest(CanonicalJson.encode(v, Dialect.UTF8)))

    private fun canonical(v: JsonValue): ByteArray = CanonicalJson.encode(v, Dialect.UTF8)

    private fun identical(a: ItemState, b: ItemState): Boolean {
        if (a.deleted || b.deleted) return a.deleted && b.deleted
        return canonical(a.item!!).contentEquals(canonical(b.item!!))
    }

    private fun updatedAt(item: JsonValue): Long {
        val n = (item as? JsonValue.Obj)?.fields?.get("updated_at") as? JsonValue.Int ?: return 0L
        return if (n.v in 0..VersionVector.MAX_COUNTER) n.v else 0L
    }

    /** True when [r] outranks [l]: larger updated_at, then larger sha256 hex of the canonical item. */
    private fun outranks(r: ItemState, l: ItemState): Boolean {
        val ur = updatedAt(r.item!!)
        val ul = updatedAt(l.item!!)
        if (ur != ul) return ur > ul
        return sha256Hex(r.item) > sha256Hex(l.item)
    }

    /**
     * Decide what to apply locally given remote states. Pure; the order of [remote] does not matter.
     *
     * States of one id that arrive over separate calls can keep other content in another arrival order (a known v1
     * limitation); the merged vector is the same in every order.
     *
     * Field merge (contract 2026-12-01): with [bases] and [deviceId] given, two concurrent live states of namespace
     * `entry`/`item` are merged unit by unit over the base held at exactly `meet(local.vv, remote.vv)`; a copy is made
     * only when a unit clashed. [accept] (default: always true) may refuse a merged wrapper, which falls back to
     * today's rule. With [bases] or [deviceId] null the result is exactly today's.
     */
    fun merge(
        local: Map<String, ItemState>,
        remote: List<ItemState>,
        bases: Map<String, List<Pair<Map<String, Long>, JsonValue?>>>? = null,
        deviceId: String? = null,
        accept: ((JsonValue) -> Boolean)? = null,
    ): MergeOutcome {
        for ((key, st) in local) {
            if (st.itemId != key) throw EngineException("local state keyed $key is inconsistent")
        }
        val seen = HashSet<String>()
        for (r in remote) {
            if (!seen.add(r.itemId)) throw EngineException("duplicate remote item id: ${r.itemId}")
        }
        val upserts = ArrayList<ItemState>()
        val deletes = ArrayList<ItemState>()
        val copies = ArrayList<ItemState>()
        val conflicts = ArrayList<Pair<ItemState, ItemState>>()
        val mergedPairs = ArrayList<Pair<ItemState, ItemState>>()
        val retired = ArrayList<ItemState>()
        val fieldOn = bases != null && deviceId != null

        val remoteById = remote.associateBy { it.itemId }
        val promotions = HashMap<String, ItemState>()
        val skippedCopies = HashSet<String>()
        for (r in remote) {
            val loc = local[r.itemId] ?: continue
            val projected = if (loc.deleted) r else loc
            val tombstone = if (loc.deleted) loc else r
            val evidence = projected.clashEvidence ?: continue
            if (projected.deleted || !tombstone.deleted || !evidence.matches(projected) ||
                VersionVector.compare(tombstone.vv, evidence.winner.vv) != VersionVector.Relation.A ||
                VersionVector.compare(tombstone.vv, evidence.loser.vv) != VersionVector.Relation.CONCURRENT
            ) continue
            val cid = evidence.copyId
            val held = local[cid]
            val incoming = remoteById[cid]
            if (held == null && incoming == null) continue
            if (held != null && !evidence.matchingCopy(held)) continue
            if (incoming != null && !evidence.matchingCopy(incoming)) continue
            promotions[r.itemId] = evidence.loser.with(VersionVector.max(loc.vv, r.vv), null)
            skippedCopies.add(cid)
            if (held != null) retired.add(held)
        }

        // Ids are ASCII, so String ordering equals Python's code point ordering.
        for (r in remote.sortedBy { it.itemId }) {
            if (r.itemId in skippedCopies) continue
            val promotion = promotions[r.itemId]
            if (promotion != null) {
                upserts.add(promotion)
                continue
            }
            val loc = local[r.itemId]
            if (loc == null) {
                if (r.deleted) deletes.add(r) else upserts.add(r)
                continue
            }
            val rel = VersionVector.compare(loc.vv, r.vv)
            if (rel == VersionVector.Relation.A) continue
            if (rel == VersionVector.Relation.B) {
                if (r.deleted) deletes.add(r) else upserts.add(r)
                continue
            }
            val merged = VersionVector.max(loc.vv, r.vv)
            if (loc.deleted && r.deleted) {
                val at = listOfNotNull(loc.deletedAt, r.deletedAt).maxOrNull()
                if (rel != VersionVector.Relation.EQUAL || at != loc.deletedAt) deletes.add(r.with(merged, at))
                continue
            }
            val same = identical(loc, r)
            if (rel == VersionVector.Relation.EQUAL && same) continue
            if (same) {
                upserts.add(r.with(merged, null))
            } else if (loc.deleted || r.deleted) {
                val live = if (r.deleted) loc else r
                // Equal vectors and the local live state wins: the upsert would be a no-op that
                // repeats on every round, so nothing is reported (merge stays idempotent).
                if (live === r || rel != VersionVector.Relation.EQUAL) {
                    upserts.add(live.with(merged, null))
                    conflicts.add(loc to r)
                }
            } else {
                val (win, lose) = if (outranks(r, loc)) r to loc else loc to r
                if (fieldOn) {
                    val done = fieldMergePair(loc, r, rel, win, lose, merged, bases!!, deviceId!!, accept, local, seen)
                    if (done != null) {
                        upserts.addAll(done.upserts)
                        copies.addAll(done.copies)
                        if (done.clash) conflicts.add(loc to r) else if (done.counted) mergedPairs.add(loc to r)
                        continue
                    }
                }
                var changed = win === r || rel != VersionVector.Relation.EQUAL
                val track = rel == VersionVector.Relation.CONCURRENT &&
                    loc.clashEvidence == null && r.clashEvidence == null
                if (changed) upserts.add(win.with(merged, null))
                val cid = ConflictCopy.id(r.itemId, ConflictCopy.contentDigest(lose.item!!))
                if (local[cid] == null && cid !in seen) {
                    val body = (lose.item as? JsonValue.Obj) ?: throw EngineException("item must be a dict")
                    val copy = ItemState(cid, lose.vv, false, null, JsonValue.Obj(body.fields + ("id" to JsonValue.Str(cid))))
                    copies.add(if (track) copy.asGeneratedCopyFor(r.itemId) else copy)
                    if (track && changed) {
                        val projection = upserts.last()
                        projection.withClashEvidence(ClashEvidence(StateKey.of(projection), win, lose))
                    }
                    changed = true
                }
                if (changed) conflicts.add(loc to r)
            }
        }
        return MergeOutcome(upserts, deletes, conflicts, copies, mergedPairs, retired)
    }

    private class PairResult(val upserts: List<ItemState>, val copies: List<ItemState>, val clash: Boolean, val counted: Boolean)

    private fun loserCopy(r: ItemState, lose: ItemState, local: Map<String, ItemState>, seen: Set<String>): ItemState? {
        val cid = ConflictCopy.id(r.itemId, ConflictCopy.contentDigest(lose.item!!))
        if (local[cid] != null || cid in seen) return null
        val body = (lose.item as? JsonValue.Obj) ?: throw EngineException("item must be a dict")
        return ItemState(cid, lose.vv, false, null, JsonValue.Obj(body.fields + ("id" to JsonValue.Str(cid))))
    }

    private fun accepted(accept: ((JsonValue) -> Boolean)?, wrapper: JsonValue): Boolean = try {
        accept?.invoke(wrapper) ?: true
    } catch (e: Exception) {
        false // a failing check means today's rule, never a crash
    }

    /** F4.2 for two live, differing states (desktop `_field_merge_pair`); null means today's rule applies. */
    private fun fieldMergePair(
        loc: ItemState,
        r: ItemState,
        rel: VersionVector.Relation,
        win: ItemState,
        lose: ItemState,
        joined: Map<String, Long>,
        bases: Map<String, List<Pair<Map<String, Long>, JsonValue?>>>,
        deviceId: String,
        accept: ((JsonValue) -> Boolean)?,
        local: Map<String, ItemState>,
        seen: Set<String>,
    ): PairResult? {
        // The peer knows a later change by this device than this device holds: this vault was rolled back (a restored
        // backup, a lost save). A bump now could reuse a counter already published with other content, so this pair
        // merges by today's rule, which never bumps.
        if ((r.vv[deviceId] ?: 0L) > (loc.vv[deviceId] ?: 0L)) return null
        val lItem = loc.item as? JsonValue.Obj ?: return null
        val rItem = r.item as? JsonValue.Obj ?: return null
        val wItem = win.item as? JsonValue.Obj ?: return null
        val ns = (lItem.fields["ns"] as? JsonValue.Str)?.v
        if ((ns != "entry" && ns != "item") || rItem.fields["ns"] != JsonValue.Str(ns)) return null
        var result: Triple<JsonValue, Boolean, Boolean>? = null
        if (rel == VersionVector.Relation.CONCURRENT) {
            val base = FieldMerge.findBase(bases[r.itemId], loc.vv, r.vv)
            if (base != null) {
                val fm = FieldMerge.merge(base, lItem, rItem, wItem)
                if (fm != null && accepted(accept, fm.wrapper)) result = Triple(fm.wrapper, fm.clash, false)
            }
        }
        if (result == null) {
            val mm = FieldMerge.metadataMerge(lItem, rItem, wItem)
            if (mm != null && accepted(accept, mm)) result = Triple(mm, false, true)
        }
        if (result == null) return null
        val (mItem, clash, metadataOnly) = result
        val mBytes = canonical(mItem)
        val vv = if (mBytes.contentEquals(canonical(wItem))) {
            joined
        } else {
            try {
                VersionVector.bump(joined, deviceId)
            } catch (e: EngineException) {
                return null // overflow: today's rule for this item
            }
        }
        val state = try {
            ItemState(r.itemId, vv, false, null, mItem)
        } catch (e: EngineException) {
            return null
        }
        val upserts = if (rel == VersionVector.Relation.EQUAL && win === loc && mBytes.contentEquals(canonical(lItem))) {
            emptyList()
        } else {
            listOf(state)
        }
        val copies = if (clash) listOfNotNull(loserCopy(r, lose, local, seen)) else emptyList()
        return PairResult(upserts, copies, clash, !clash && !metadataOnly)
    }

    /**
     * Merge peer views one after another into [local], mirroring desktop `runner.run_merge`.
     *
     * Views are merged in device-id order (stable). A conflict copy made earlier in the fold that a
     * later view carries is replaced by that view's version before it merges. A view the engine
     * rejects is dropped (`badViews`). [check] plays the vault bridge's role: a non-null reason for a
     * changed state quarantines the peer record that caused it (or drops the view when the same
     * record fails again) and the fold restarts without it. Views from [ownDeviceId] are ignored.
     *
     * With [fieldMerge] (desktop `_combine(bases=, device_id=, accept=)`), each merge gets as base candidates of an id
     * the store's, the state of [local] and every live state the fold held for the id before that view; ids for which
     * a view holds a later change by this device than [local] does merge by today's rule (a rolled-back vault).
     */
    fun fold(
        local: Map<String, ItemState>,
        views: List<PeerView>,
        ownDeviceId: String? = null,
        fieldMerge: FieldMergeInputs? = null,
        observer: FoldObserver? = null,
        check: (ItemState) -> String? = { null },
    ): FoldResult {
        val bad = ArrayList<String>()
        var peers = ArrayList<PeerView>()
        for (v in views) {
            if (!Identifier.isValid(v.deviceId)) bad.add("?") else if (v.deviceId != ownDeviceId) peers.add(v)
        }
        peers = ArrayList(peers.sortedBy { it.deviceId }) // stable

        val quarantined = ArrayList<FoldQuarantine>()
        val seenQuarantine = HashSet<Pair<String, String>>()
        while (true) {
            observer?.reset()
            val combined = combine(local, peers, bad, fieldMerge, observer)
            peers = ArrayList(combined.used)
            val outcome = combined.outcome
            var failing: Pair<ItemState, String>? = null
            for (s in outcome.upserts + outcome.deletes + outcome.copies) {
                val r = check(s)
                if (r != null) {
                    failing = s to r
                    break
                }
            }
            val origin = failing?.let { combined.origin[it.first.itemId] }
            if (failing == null || origin == null) return FoldResult(outcome, quarantined, bad)
            val (dev, recordId) = origin
            val reason = failing.second
            var removed = false
            peers = ArrayList(
                peers.map { v ->
                    if (v.deviceId != dev) {
                        v
                    } else {
                        val kept = v.states.filter { it.itemId != recordId }
                        if (kept.size != v.states.size) removed = true
                        PeerView(v.deviceId, kept)
                    }
                },
            )
            if (removed && seenQuarantine.add(dev to recordId)) {
                quarantined.add(FoldQuarantine(dev, recordId, reason))
            } else {
                bad.add(dev)
                peers.removeAll { it.deviceId == dev }
            }
        }
    }

    private class Combined(val outcome: MergeOutcome, val origin: Map<String, Pair<String, String>>, val used: List<PeerView>)

    /** Ids for which some view holds a later change by [deviceId] than [local] does (a rolled-back vault). */
    internal fun rolledBackIds(local: Map<String, ItemState>, views: List<PeerView>, deviceId: String): Set<String> {
        val out = HashSet<String>()
        for (view in views) {
            for (state in view.states) {
                val mine = local[state.itemId]?.vv?.get(deviceId) ?: 0L
                if ((state.vv[deviceId] ?: 0L) > mine) out.add(state.itemId)
            }
        }
        return out
    }

    /**
     * [accept], refusing every merged record of [ids]: those merge by today's rule, which never bumps. After a rollback
     * this device's counters for those ids are behind what it already published; a field merge bump could reuse one
     * with other content, and a later view of the same fold would then look dominated and be dropped.
     */
    internal fun refuseRolledBack(ids: Set<String>, accept: ((JsonValue) -> Boolean)?): ((JsonValue) -> Boolean)? {
        if (ids.isEmpty()) return accept
        return { wrapper ->
            val record = (wrapper as? JsonValue.Obj)?.fields?.get("record") as? JsonValue.Obj
            val id = record?.fields?.get("id")
            if (record == null || (id is JsonValue.Str && id.v in ids)) false else accept?.invoke(wrapper) ?: true
        }
    }

    /** Base candidates of the ids of one view: the store, the run's start state and the fold's states. */
    internal fun candidates(
        store: Map<String, List<Pair<Map<String, Long>, JsonValue?>>>,
        local: Map<String, ItemState>,
        held: Map<String, List<Pair<Map<String, Long>, JsonValue?>>>,
        states: List<ItemState>,
    ): Map<String, List<Pair<Map<String, Long>, JsonValue?>>> {
        val out = HashMap<String, List<Pair<Map<String, Long>, JsonValue?>>>()
        for (state in states) {
            val id = state.itemId
            val found = ArrayList(store[id] ?: emptyList())
            val start = local[id]
            if (start != null && !start.deleted) found.add(start.vv to start.item)
            held[id]?.let { found.addAll(it) }
            if (found.isNotEmpty()) out[id] = found
        }
        return out
    }

    private fun combine(local: Map<String, ItemState>, views: List<PeerView>, bad: MutableList<String>, fm: FieldMergeInputs?, observer: FoldObserver?): Combined {
        var working: Map<String, ItemState> = local
        var pending: Set<String> = emptySet()
        val origin = HashMap<String, Pair<String, String>>()
        val conflicts = ArrayList<Pair<ItemState, ItemState>>()
        val mergedPairs = ArrayList<Pair<ItemState, ItemState>>()
        val used = ArrayList<PeerView>()
        val held = HashMap<String, MutableList<Pair<Map<String, Long>, JsonValue?>>>()
        val accept = if (fm != null) refuseRolledBack(rolledBackIds(local, views, fm.deviceId), fm.accept) else null
        for (view in views) {
            val dev = view.deviceId
            val trial = HashMap(working)
            val trialPending = HashSet(pending)
            for (id in view.states.map { it.itemId }.toSet().intersect(trialPending)) {
                trial.remove(id)
                trialPending.remove(id)
            }
            observer?.beforeMerge(trial, view)
            val out: MergeOutcome
            val copyCause = HashMap<String, String>()
            try {
                // Peer-supplied copies are physical data, even if a caller passed an in-memory
                // state carrying a local generation marker. Wire decoding also strips it.
                val peerStates = view.states.map { s ->
                    if (s.generatedCopyFor == null) s else ItemState(s.itemId, s.vv, s.deleted, s.deletedAt, s.item)
                }
                out = if (fm != null) {
                    merge(trial, peerStates, candidates(fm.bases, local, held, view.states), fm.deviceId, accept)
                } else {
                    merge(trial, peerStates)
                }
                for ((loc, remote) in out.conflicts) {
                    for (side in listOf(loc, remote)) {
                        val item = side.item
                        if (item != null) {
                            copyCause[ConflictCopy.id(remote.itemId, ConflictCopy.contentDigest(item))] = remote.itemId
                        }
                    }
                }
            } catch (e: EngineException) {
                bad.add(dev)
                continue
            } catch (e: JsonException) {
                bad.add(dev)
                continue
            }
            // Only a copy generated during this fold and still unchanged may be discarded.
            // A copy received from a peer or already present in the vault remains visible.
            for (s in out.retiredCopies) {
                if (s.itemId in trialPending && trial[s.itemId] == s) {
                    trial.remove(s.itemId)
                    trialPending.remove(s.itemId)
                    origin.remove(s.itemId)
                }
            }
            for (s in out.upserts + out.deletes) {
                trial[s.itemId] = s
                trialPending.remove(s.itemId)
                origin[s.itemId] = dev to s.itemId
            }
            for (s in out.copies) {
                trial[s.itemId] = s
                trialPending.add(s.itemId)
                origin[s.itemId] = dev to (copyCause[s.itemId] ?: s.itemId)
            }
            observer?.merged(trial, view, out)
            working = trial
            pending = trialPending
            conflicts.addAll(out.conflicts)
            mergedPairs.addAll(out.merged)
            if (fm != null) {
                for (s in out.upserts) if (!s.deleted) held.getOrPut(s.itemId) { ArrayList() }.add(s.vv to s.item)
            }
            used.add(view)
        }
        val upserts = ArrayList<ItemState>()
        val deletes = ArrayList<ItemState>()
        val copies = ArrayList<ItemState>()
        for (id in working.keys.sorted()) {
            val s = working.getValue(id)
            if (local[id] == s) continue
            if (id in pending) copies.add(s) else if (s.deleted) deletes.add(s) else upserts.add(s)
        }
        return Combined(MergeOutcome(upserts, deletes, conflicts, copies, mergedPairs), origin, used)
    }
}
