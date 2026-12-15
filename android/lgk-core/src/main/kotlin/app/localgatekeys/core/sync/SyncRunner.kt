package app.localgatekeys.core.sync

import app.localgatekeys.core.engine.Engine
import app.localgatekeys.core.engine.FieldMerge
import app.localgatekeys.core.engine.FieldMergeInputs
import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.engine.MergeOutcome
import app.localgatekeys.core.engine.PeerView
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Identifier
import app.localgatekeys.core.primitives.Scalars
import app.localgatekeys.core.recovery.Heir
import app.localgatekeys.core.recovery.HeirException
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.Normalise
import app.localgatekeys.core.records.RecordException
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.records.Wrapper

/**
 * One sync run shared by every transport: local view -> fold peer views -> one apply (desktop `runner.run_merge`).
 *
 * Pure: it never touches the store. The returned report carries the new `records` and `meta`, which the
 * transport commits only once every read and check has succeeded.
 */
object SyncRunner {
    /**
     * Folds [views] into the local view of [store] and applies the outcome.
     *
     * - A peer state whose version vector is implausible next to the local state of that id
     *   ([Plausibility.implausibleVv]; audit M-6) is quarantined before the fold (`implausible-vv`, detail
     *   `<device>:<item>`). Known devices: [device], the views' devices and [known].
     * - A view the engine rejects as a whole is dropped (`bad-peer-data`).
     * - A single peer record that cannot be stored is quarantined (`bad-peer-record`, or `update-needed`
     *   for a newer wrapper schema; detail `<device>:<item>`); the rest of that view merges.
     * - An apply that still fails gives `apply-failed`; nothing is applied but `ownStates` carries the local view.
     * - A store that cannot be read for sync gives `local-data` and no `ownStates` (publish nothing).
     * - Personal collections (sub-plan 07 Task 5j, desktop `run_merge(collections=)`): with [collections] (every peer of
     *   the run reads them: a folder member's signed `.lgkcol`, a Wi-Fi peer's `features`) the collection states are
     *   merged and published too ([CollectionSync]); without, the peers' collection states are dropped before the merge
     *   and none of this device's are built or tombstoned. [shares] (this device's share records) applies in both:
     *   read-only share items are never changed here by another of this person's devices.
     * - Custom icons (contract 2026-11-30): [icons] works the same way for the `ic:` states ([IconSync]); every peer of
     *   the run reads them (a folder member's signed `.lgkicon`, a Wi-Fi peer's `features` naming `icons`).
     * - Field merge (contract 2026-12-01, desktop `run_merge(field_merge=)`): with [fieldMerge] (and [FieldMerge.ENABLED])
     *   two concurrent edits of one entry or item merge unit by unit over the base the store's [StoreSnapshot.bases]
     *   (or the fold) holds at their meet; off while a rollback is suspected (`rollbackSuspected`), when every pair
     *   merges by today's rule. The report carries the [RunReport.merged] count and the base store to commit
     *   ([RunReport.bases], R3). Share group runs pass false: they keep no base store.
     */
    fun run(
        store: StoreSnapshot,
        views: List<PeerView>,
        device: String,
        now: Long,
        licenseKeys: Map<String, ByteArray> = emptyMap(),
        known: Set<String> = emptySet(),
        documents: ((AttachmentRef) -> Boolean)? = null,
        collections: Boolean = false,
        shares: CollectionShares = CollectionShares.NONE,
        icons: Boolean = false,
        fieldMerge: Boolean = true,
    ): RunReport {
        val issues = ArrayList<SyncIssue>()
        val local = try {
            SyncMeta.localView(store.records, store.meta, device, now, collections, shares, icons)
        } catch (e: Exception) {
            issues.add(SyncIssue("local-data", (e.message ?: e.toString())))
            return RunReport(issues = issues)
        }
        val localSkipped = local.skipped.entries.sortedWith { a, b -> Scalars.compare(a.key, b.key) }.map { it.key to it.value }
        val knownAll = known + device + views.map { it.deviceId }
        val plausible = views.map { view ->
            // A run without collections strips the peers' collection states (live or tombstone) before the merge, so they
            // never touch the stored ones (desktop `run_merge(collections=False)`).
            val kept = view.states.filter { s ->
                if (!collections && CollectionStates.isStateId(s.itemId)) return@filter false
                // Without icons, icon states (an `ic:` id, or a wrapper of namespace `icon`) are dropped without a word (I4).
                if (!icons && IconSync.isIconState(s)) return@filter false
                val why = Plausibility.implausibleVv(s.vv, local.states[s.itemId]?.vv, knownAll)
                if (why != null) issues.add(SyncIssue("implausible-vv", "${view.deviceId}:${s.itemId}"))
                why == null
            }
            if (kept.size == view.states.size) view else PeerView(view.deviceId, kept)
        }
        val heirLocal = store.records[Heir.STATE_ID].takeIf { store.meta[Heir.STATE_ID]?.deleted != true }
            ?.let { (it as? JsonValue.Obj)?.fields?.get("record") }
        val keepBases = fieldMerge && FieldMerge.ENABLED
        val fm = if (keepBases) fieldMergeInputs(store, device, licenseKeys, documents, collections, shares, heirLocal, icons) else null
        val siblings = SyncSiblings.Fold(store.siblings, now)
        val fold = Engine.fold(local.states, plausible, device, fm, siblings) { state -> check(state, licenseKeys, documents, collections, heirLocal, icons) }
        for (dev in fold.badViews) issues.add(SyncIssue("bad-peer-data", dev))
        for (q in fold.quarantined) {
            val kind = when (q.reason) {
                "update-needed", "attachment-missing" -> q.reason
                else -> "bad-peer-record"
            }
            issues.add(SyncIssue(kind, "${q.device}:${q.item}"))
        }
        val applied = try {
            SyncMeta.applyRemote(fold.outcome, store.records, local.meta, device, now, licenseKeys, documents, collections, shares, icons)
        } catch (e: Exception) {
            issues.add(SyncIssue("apply-failed", (e.message ?: e.toString())))
            return RunReport(
                skipped = localSkipped, issues = issues, ownStates = sorted(local.states),
                records = store.records, meta = local.meta,
            )
        }
        // R3 (field merge): both sides of every merged or conflicting entry/item pair are remembered as bases.
        var bases: StoreChange.Bases = StoreChange.Bases.Keep
        if (keepBases) {
            val pairs = (fold.outcome.merged + fold.outcome.conflicts).filter { !isSynthetic(it.second) }
            if (pairs.isNotEmpty()) bases = StoreChange.Bases.Replace(SyncBases.rememberPairs(store.bases, pairs, now))
        }
        val final = try {
            SyncMeta.localView(applied.records, applied.meta, device, now, collections, shares, icons)
        } catch (e: Exception) {
            issues.add(SyncIssue("local-data", (e.message ?: e.toString())))
            return RunReport(skipped = localSkipped, issues = issues)
        }
        val skipped = (localSkipped + final.skipped.entries.map { it.key to it.value }).toSet()
            .sortedWith { a, b ->
                val c = Scalars.compare(a.first, b.first)
                if (c != 0) c else Scalars.compare(a.second, b.second)
            }
        val verified = SyncSiblings.verified(siblings.added.values, applied.records, final.meta)
        val siblingUpdate = SyncSiblings.update(store.siblings, verified, siblings.removed, now)
        return RunReport(
            applied = applied.applied, deleted = applied.deleted, conflicts = applied.conflicts,
            skipped = skipped, issues = issues, ownStates = sorted(final.states),
            licenses = applied.licenses, records = applied.records, meta = final.meta,
            merged = mergedCount(fold.outcome), bases = bases,
            siblings = if (siblingUpdate.changed) StoreChange.Siblings.Replace(siblingUpdate.value) else StoreChange.Siblings.Keep,
        )
    }

    /**
     * The field merge inputs of a run on [store]: its base candidates and [accept]; null while a rollback is suspected
     * (desktop `_rollback_suspected`: a rolled-back vault's counters are behind what it already published).
     */
    private fun fieldMergeInputs(
        store: StoreSnapshot,
        device: String,
        licenseKeys: Map<String, ByteArray>,
        documents: ((AttachmentRef) -> Boolean)?,
        collections: Boolean,
        shares: CollectionShares,
        heirLocal: JsonValue?,
        icons: Boolean,
    ): FieldMergeInputs? {
        if ((store.sync?.rollbackSuspected ?: 0L) > 0L) return null
        // A store that cannot be read means no base, never a failed run.
        val bases = try {
            SyncBases.candidates(SyncBases.load(store.bases))
        } catch (e: Exception) {
            emptyMap()
        }
        return FieldMergeInputs(bases, device) { wrapper -> accept(wrapper, store, licenseKeys, documents, collections, shares, heirLocal, icons) }
    }

    /**
     * [Engine.merge] of [states] into [local] as a run on [store] merges them (desktop `phone_restore._tally`): with field
     * merge, the store's candidates plus the local state of each id, so a restore preview matches the restore.
     */
    fun previewMerge(
        store: StoreSnapshot,
        local: Map<String, ItemState>,
        states: List<ItemState>,
        device: String,
        licenseKeys: Map<String, ByteArray> = emptyMap(),
        documents: ((AttachmentRef) -> Boolean)? = null,
        fieldMerge: Boolean = true,
    ): MergeOutcome {
        if (!fieldMerge || !FieldMerge.ENABLED) return Engine.merge(local, states)
        val heirLocal = store.records[Heir.STATE_ID].takeIf { store.meta[Heir.STATE_ID]?.deleted != true }
            ?.let { (it as? JsonValue.Obj)?.fields?.get("record") }
        val fm = fieldMergeInputs(store, device, licenseKeys, documents, false, CollectionShares.NONE, heirLocal, false)
            ?: return Engine.merge(local, states)
        val accept = Engine.refuseRolledBack(Engine.rolledBackIds(local, listOf(PeerView(device, states)), device), fm.accept)
        return Engine.merge(local, states, Engine.candidates(fm.bases, local, emptyMap(), states), device, accept)
    }

    /** A collection or icon state: never a base, never counted. */
    private fun isSynthetic(s: ItemState): Boolean = CollectionSync.isCollectionState(s) || IconSync.isIconState(s)

    /** Distinct entries and items of [outcome] merged from two versions without a conflict copy (desktop `_merged_count`). */
    internal fun mergedCount(outcome: MergeOutcome): Int {
        val clashed = outcome.conflicts.map { it.second.itemId }.toSet()
        return outcome.merged.map { it.second }.filter { it.itemId !in clashed && !isSynthetic(it) }.map { it.itemId }.toSet().size
    }

    /**
     * F4.1 `accept` (desktop `vault_bridge_bases.accept_merged`, Swift `SyncRunner.acceptMerged`): whether
     * [SyncMeta.applyRemote] stores a merged [wrapper] exactly as it is and every device would publish that same wrapper
     * for its record. The phone stores a remote upsert verbatim once it passes [check] (desktop `check_remote_state`), so
     * the wrapper must pass it as a state of its record's id; it must be an `entry` or `item`, be exactly what
     * [Wrapper.make] builds for its record (schema and rank; a document's `attachment` aside), and its record must be a
     * fixed point of the record normaliser ([Normalise.normalForm]). The last rule refuses a union over a cap (more than
     * 20 tags, more than 50 custom fields) or one the normaliser rewrites (an item's tags `Work` and `work`): the desktop
     * would refuse or rewrite it, and the devices would stay different. A record the phone cannot normalise (a desktop
     * login, a document), an item this device holds read-only in a share (apply would republish this device's copy),
     * anything else, or any failure refuses the merged record and today's rule applies.
     */
    internal fun accept(
        wrapper: JsonValue,
        store: StoreSnapshot,
        licenseKeys: Map<String, ByteArray>,
        documents: ((AttachmentRef) -> Boolean)?,
        collections: Boolean,
        shares: CollectionShares,
        heirLocal: JsonValue?,
        icons: Boolean,
    ): Boolean = try {
        val w = (wrapper as? JsonValue.Obj)?.fields
        val record = w?.get("record") as? JsonValue.Obj
        val id = (record?.fields?.get("id") as? JsonValue.Str)?.v
        if (w == null || id == null || !Identifier.isValid(id)) {
            false
        } else if (shares.readOnly.isNotEmpty() && CollectionCatalog.memberships(id, store.records).any { it in shares.readOnly }) {
            false
        } else {
            val state = ItemState(id, emptyMap(), false, null, wrapper)
            if (check(state, licenseKeys, documents, collections, heirLocal, icons) != null) {
                false
            } else {
                val (ns, unwrapped) = Wrapper.unwrap(state, false, licenseKeys, documents)
                if (ns != Namespace.ENTRY && ns != Namespace.ITEM) {
                    false
                } else {
                    var rebuilt = Wrapper.make(ns, unwrapped) as JsonValue.Obj
                    w["attachment"]?.let { rebuilt = JsonValue.Obj(rebuilt.fields + ("attachment" to it)) }
                    sameBytes(rebuilt, wrapper) && sameBytes(Normalise.normalForm(ns, unwrapped), unwrapped)
                }
            }
        }
    } catch (e: Exception) {
        false
    }

    private fun sameBytes(a: JsonValue, b: JsonValue): Boolean =
        CanonicalJson.encode(a, Dialect.UTF8).contentEquals(CanonicalJson.encode(b, Dialect.UTF8))

    internal fun sorted(states: Map<String, ItemState>): List<ItemState> = states.values.sortedWith { a, b -> Scalars.compare(a.itemId, b.itemId) }

    /**
     * The bridge's refusal for a state the fold wants to store, or null (plays the desktop per-record apply check,
     * `vault_bridge.check_remote_state`; phone restore uses it to leave unreadable backup states out before the free cap).
     * With [collections], a collection state (or the engine's conflict copy of one) is checked as one
     * ([CollectionStates.unwrap]); without, it is refused like any record under a reserved id. [icons] does the same
     * for an icon state ([IconStates.unwrap]).
     */
    fun check(
        state: ItemState,
        licenseKeys: Map<String, ByteArray>,
        documents: ((AttachmentRef) -> Boolean)? = null,
        collections: Boolean = false,
        /** This phone's stored emergency access plan record: a remote plan that re-keys it is quarantined. */
        heirLocal: JsonValue? = null,
        icons: Boolean = false,
    ): String? {
        if (state.deleted) return null
        val item = state.item ?: return null
        if (icons && IconSync.isIconState(state)) {
            // A state under an `ic:` id is never a copy (a stray `id` is refused); a copy of one is checked by its record.
            val isCopy = (item as? JsonValue.Obj)?.fields?.get("id") != null && !IconStates.isStateId(state.itemId)
            return try {
                IconStates.unwrap(state, isCopy)
                null
            } catch (e: RecordException) {
                e.reason ?: "bad-remote"
            } catch (e: Exception) {
                "bad-remote"
            }
        }
        if (collections && CollectionSync.isCollectionState(state)) {
            // A state under a `col:`/`cm:`/`csl:` id is never a copy: a stray `id` is checked (and refused) as what the
            // apply unwraps, so it is quarantined alone (desktop `check_remote_state`, `is_copy=False`).
            val isCopy = (item as? JsonValue.Obj)?.fields?.get("id") != null && !CollectionStates.isStateId(state.itemId)
            return try {
                CollectionStates.unwrap(state, isCopy)
                null
            } catch (e: RecordException) {
                e.reason ?: "bad-remote"
            } catch (e: Exception) {
                "bad-remote"
            }
        }
        val isCopy: Boolean
        if (item is JsonValue.Obj) {
            // applyRemote drops these without a word: a licence this build cannot verify, or a licence conflict copy.
            // (a copy never carries a `lic:` id; a `lic:` state with a top-level id is refused below).
            isCopy = item.fields["id"] != null && !Wrapper.isLicenseId(state.itemId)
            if (item.fields["ns"] == JsonValue.Str(Namespace.LICENSE.wire) && (licenseKeys.isEmpty() || isCopy)) return null
        } else {
            isCopy = false
        }
        return try {
            val (ns, record) = Wrapper.unwrap(state, isCopy, licenseKeys, documents)
            if (ns == Namespace.HEIR && !isCopy) {
                try {
                    Heir.mergeSynced(heirLocal, record)
                } catch (e: HeirException) {
                    return "bad-remote" // another device cannot silently re-key the plan
                }
            }
            null
        } catch (e: RecordException) {
            e.reason ?: "bad-remote"
        } catch (e: Exception) {
            "bad-remote"
        }
    }
}
