package app.localgatekeys.core.records

import app.localgatekeys.core.engine.Engine
import app.localgatekeys.core.engine.EngineException
import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.engine.MergeOutcome
import app.localgatekeys.core.engine.VersionVector
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonException
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Identifier
import app.localgatekeys.core.recovery.Heir
import app.localgatekeys.core.recovery.HeirException
import app.localgatekeys.core.sync.AttachmentRef
import app.localgatekeys.core.sync.CollectionCatalog
import app.localgatekeys.core.sync.CollectionShares
import app.localgatekeys.core.sync.CollectionStates
import app.localgatekeys.core.sync.CollectionSync
import app.localgatekeys.core.sync.IconStates
import app.localgatekeys.core.sync.IconSync

/**
 * Per-id sync metadata (desktop `payload["sync_meta"]["items"][id]`): what this device last published.
 *
 * The phone stores each record as its synced wrapper (`records`: id -> wrapper JSON). A record the phone
 * does not edit is kept exactly as received, so its digest matches its meta and it is republished
 * byte for byte with an unchanged vector.
 */
data class SyncMeta(
    /** sha256 hex of the canonical wrapper; null for a tombstone. */
    val digest: String?,
    /** The same without `record.updated_at` and the wrapper rank; null for a tombstone. */
    val body: String?,
    /** The published `record.updated_at` (when it is an int). */
    val updatedAt: Long?,
    val vv: Map<String, Long>,
    val deleted: Boolean,
    val deletedAt: Long?,
) {
    data class LocalViewResult(
        val states: Map<String, ItemState>,
        val meta: Map<String, SyncMeta>,
        /** Stored records that cannot be published (id -> reason); their meta is untouched. */
        val skipped: Map<String, String>,
    )

    data class ApplyResult(
        val records: Map<String, JsonValue>,
        val meta: Map<String, SyncMeta>,
        val applied: Int,
        val deleted: Int,
        val conflicts: Int,
        /** Licence bundles received in this apply that verified (stored or already known). */
        val licenses: List<JsonValue>,
    )

    companion object {
        const val TOMBSTONE_MAX_AGE_DAYS: Long = 365
        const val MAX_SYNC_LICENSES = 16
        internal const val MAX_RECORDS = 20_000

        // MARK: digests

        private fun hex(v: JsonValue): String = Engine.sha256Hex(v)

        /** sha256 hex of the canonical JSON of a wrapper (desktop `wrapper_digest`). */
        fun digest(wrapper: JsonValue): String = hex(wrapper)

        /** Digest of `{"ns", "record" minus updated_at}` (desktop `_body_digest`). */
        fun bodyDigest(wrapper: JsonValue): String {
            val w = (wrapper as? JsonValue.Obj)?.fields
            val r = (w?.get("record") as? JsonValue.Obj)?.fields ?: throw RecordException(null, null, "not a wrapper")
            return hex(JsonValue.Obj(mapOf("ns" to (w["ns"] ?: JsonValue.Null), "record" to JsonValue.Obj(r - "updated_at"))))
        }

        fun live(wrapper: JsonValue, vv: Map<String, Long>): SyncMeta {
            val r = ((wrapper as? JsonValue.Obj)?.fields?.get("record") as? JsonValue.Obj)?.fields
            val stamp = (r?.get("updated_at") as? JsonValue.Int)?.v
            return SyncMeta(digest(wrapper), bodyDigest(wrapper), stamp, vv, false, null)
        }

        fun tomb(vv: Map<String, Long>, deletedAt: Long): SyncMeta = SyncMeta(null, null, null, vv, true, deletedAt)

        /** Drops tombstones deleted more than 365 days before [now]. */
        fun prune(meta: Map<String, SyncMeta>, now: Long): Map<String, SyncMeta> {
            val cutoff = now - TOMBSTONE_MAX_AGE_DAYS * 86400
            return meta.filterValues { !(it.deleted && (it.deletedAt ?: cutoff) < cutoff) }
        }

        private fun checkCall(device: String, now: Long) {
            if (!Identifier.isValid(device)) throw RecordException(null, null, "Sync device id is malformed")
            if (now < 0 || now > VersionVector.MAX_COUNTER) throw RecordException(null, null, "Sync clock value is malformed")
        }

        /** `LocalViewResult.skipped` reason of a record whose stored vector cannot be bumped (audit M-6). */
        const val COUNTER_OVERFLOW = "version counter overflow"

        /** `bump(vv, device)`, or null when this device's counter would overflow (desktop `_bumped`). */
        internal fun bumped(vv: Map<String, Long>, device: String): Map<String, Long>? =
            if ((vv[device] ?: 0L) >= VersionVector.MAX_COUNTER) null else VersionVector.bump(vv, device)

        internal fun nsName(wrapper: JsonValue): String? = ((wrapper as? JsonValue.Obj)?.fields?.get("ns") as? JsonValue.Str)?.v

        private fun recordOf(wrapper: JsonValue?): JsonValue? = (wrapper as? JsonValue.Obj)?.fields?.get("record")

        /** A stored plan wrapper is published only when it is exactly the synced wrapper of a valid plan. */
        private fun heirReadable(wrapper: JsonValue): Boolean = try {
            val synced = Heir.syncedRecord(recordOf(wrapper))
            digest(Wrapper.make(Namespace.HEIR, synced)) == digest(wrapper)
        } catch (e: HeirException) {
            false
        } catch (e: JsonException) {
            false
        }

        // MARK: local view

        /**
         * Engine states for every stored record and tombstone (desktop `local_view`), plus the updated meta.
         *
         * A record whose digest differs from its meta (or that has none) is a local edit: its vector is
         * bumped once for [device]. An id in meta that is no longer stored becomes a tombstone at [now]
         * with a bumped vector; licence ids never do (a licence no longer stored just goes quiet).
         *
         * Collection states ([CollectionStates.isReserved]) are left out of the loop above. Without [collections] they are
         * never published or tombstoned, their meta untouched (desktop `local_view(collections=False)`, what every peer
         * that does not read them gets). With it (every peer of the run reads them) they are added by
         * [CollectionSync.addStates]; [shares] names the links this device speaks for. Item states are the same either way.
         * Custom icon states (`ic:`, also reserved) follow the same rule with [icons] ([IconSync.addStates]).
         */
        fun localView(
            records: Map<String, JsonValue>,
            meta: Map<String, SyncMeta>,
            device: String,
            now: Long,
            collections: Boolean = false,
            shares: CollectionShares = CollectionShares.NONE,
            icons: Boolean = false,
        ): LocalViewResult {
            checkCall(device, now)
            val work = LinkedHashMap(prune(meta, now))
            var metaOut: Map<String, SyncMeta> = work
            val states = LinkedHashMap<String, ItemState>()
            val skipped = LinkedHashMap<String, String>()
            try {
                for ((id, wrapper) in records) {
                    if (CollectionStates.isReserved(id, wrapper)) continue
                    val isLicense = nsName(wrapper) == Namespace.LICENSE.wire
                    val isHeir = nsName(wrapper) == Namespace.HEIR.wire
                    if (!Identifier.isValid(id) || Wrapper.isLicenseId(id) != isLicense || Wrapper.isHeirId(id) != isHeir) {
                        skipped[id] = "invalid-id"
                        continue
                    }
                    if (isHeir && !heirReadable(wrapper)) {
                        skipped[id] = "The emergency access plan is damaged" // never published, nor deleted elsewhere
                        continue
                    }
                    var m = work[id]
                    val d = try {
                        digest(wrapper)
                    } catch (e: JsonException) {
                        skipped[id] = "unencodable"
                        continue
                    }
                    if (m == null || m.deleted || m.digest != d) {
                        // A vector stored before the plausibility rule: skip only this record.
                        val vv = bumped(m?.vv ?: emptyMap(), device)
                        if (vv == null) {
                            skipped[id] = COUNTER_OVERFLOW
                            continue
                        }
                        m = live(wrapper, vv)
                        work[id] = m
                    }
                    states[id] = ItemState(id, m.vv, false, null, wrapper)
                }
                for ((id, m) in work.entries.toList()) {
                    if (records.containsKey(id)) continue
                    if (Wrapper.isLicenseId(id) || !Identifier.isValid(id) || CollectionStates.isStateId(id) || IconStates.isStateId(id)) continue
                    var t = m
                    if (!m.deleted) {
                        // The delete cannot be recorded without an overflow: publish nothing for it.
                        t = tomb(bumped(m.vv, device) ?: continue, now)
                        work[id] = t
                    }
                    states[id] = ItemState(id, t.vv, true, t.deletedAt, null)
                }
                if (collections) {
                    metaOut = CollectionSync.addStates(records, skipped, work, states, device, now, shares)
                }
                if (icons) {
                    metaOut = IconSync.addStates(records, skipped, metaOut, states, device, now)
                }
            } catch (e: EngineException) {
                throw RecordException(null, null, "Vault content cannot be synced: ${e.message}")
            }
            if (metaOut.size > MAX_RECORDS) throw RecordException(null, null, "Sync metadata exceeds its bound")
            return LocalViewResult(states, metaOut, skipped)
        }

        // MARK: apply

        private inline fun <T> blame(id: String, body: () -> T): T {
            try {
                return body()
            } catch (e: RecordException) {
                if (e.reason != null) throw e
                throw RecordException("bad-remote", id, e.detail)
            } catch (e: Exception) {
                throw RecordException("bad-remote", id, "Merge outcome cannot be applied: ${e.message ?: e.toString()}")
            }
        }

        /**
         * Applies a merge outcome to the stored records (desktop `apply`); pure, so a throw leaves the caller's
         * store untouched. Remote records are stored exactly as received (never normalised); a conflict copy
         * gets the copy id and the `" (sync conflict)"` suffix. A remote tombstone's `deleted_at` is capped at
         * [now]; one older than 365 days is ignored. Licences are verified with [licenseKeys], only ever added,
         * and dropped without a word when this build knows no licence keys or as a conflict copy.
         * Throws [RecordException] `vault-changed` when a record changed since its meta was written, and
         * `bad-remote` / `update-needed` naming the first remote state that cannot be stored.
         *
         * Personal collections (sub-plan 07 Task 5j): collection states (and the engine's conflict copies of them) are
         * never stored as records. With [collections] they are applied by [CollectionSync.Applier] (catalog rows before the
         * items, memberships and links after) and are not counted as conflicts; without, they are dropped without a word.
         * A removed item's membership record goes with it (the app's Recently deleted row keeps its collections).
         * [shares] `readOnly`, in every run: a remote edit or delete of an item in a collection this device holds
         * read-only is refused and this device's version is republished above it (desktop `_Applier.protected`).
         *
         * Custom icons (contract 2026-11-30): icon states (and their conflict copies) are never stored through the record
         * paths either. With [icons] they are applied by [IconSync.Applier] after the items (an upsert waits while its
         * item is not live) and their copies are dropped without being counted; without, they are dropped without a word.
         * A removed item's icon goes with it.
         */
        fun applyRemote(
            full: MergeOutcome,
            records: Map<String, JsonValue>,
            meta: Map<String, SyncMeta>,
            device: String,
            now: Long,
            licenseKeys: Map<String, ByteArray>,
            documents: ((AttachmentRef) -> Boolean)? = null,
            collections: Boolean = false,
            shares: CollectionShares = CollectionShares.NONE,
            icons: Boolean = false,
        ): ApplyResult {
            checkCall(device, now)
            val all = full.upserts + full.deletes + full.copies
            val ids = all.map { it.itemId }
            if (ids.toSet().size != ids.size) throw RecordException(null, null, "Merge outcome names a record more than once")
            if ((full.upserts + full.copies).any { it.deleted } || !full.deletes.all { it.deleted }) {
                throw RecordException(null, null, "Merge outcome is malformed")
            }
            val cutoff = now - TOMBSTONE_MAX_AGE_DAYS * 86400
            // Collection states are taken out first: they never go through the record paths below.
            val isCol: (ItemState) -> Boolean = CollectionSync::isCollectionState
            val colUpserts = if (collections) full.upserts.filter(isCol) else emptyList()
            val colDeletes = ArrayList<Pair<ItemState, Long>>()
            if (collections) {
                for (s in full.deletes) {
                    if (!CollectionStates.isStateId(s.itemId)) continue
                    val at = minOf(s.deletedAt ?: now, now)
                    if (at >= cutoff) colDeletes.add(s to at)
                }
            }
            val colCopies = if (collections) full.copies.filter(isCol) else emptyList()
            // Icon states likewise (their copies are dropped: the newest icon was applied).
            val isIcon: (ItemState) -> Boolean = IconSync::isIconState
            val iconUpserts = if (icons) full.upserts.filter(isIcon) else emptyList()
            val iconDeletes = ArrayList<Pair<ItemState, Long>>()
            if (icons) {
                for (s in full.deletes) {
                    if (!IconStates.isStateId(s.itemId)) continue
                    val at = minOf(s.deletedAt ?: now, now)
                    if (at >= cutoff) iconDeletes.add(s to at)
                }
            }
            val conflicts = full.conflicts.count { !isCol(it.second) && !isIcon(it.second) }
            val outcome = MergeOutcome(
                full.upserts.filter { !isCol(it) && !isIcon(it) },
                full.deletes.filter { !CollectionStates.isStateId(it.itemId) && !IconStates.isStateId(it.itemId) },
                full.conflicts, full.copies.filter { !isCol(it) && !isIcon(it) },
            )
            var deletes = ArrayList<Pair<ItemState, Long>>()
            for (s in outcome.deletes) {
                val at = minOf(s.deletedAt ?: now, now)
                if (at >= cutoff) deletes.add(s to at)
            }
            val stale = HashSet(outcome.deletes.map { it.itemId })
            stale.removeAll(deletes.map { it.first.itemId }.toSet())
            val published = records.filter { Wrapper.isLicenseId(it.key) && nsName(it.value) == Namespace.LICENSE.wire }
            for ((s, _) in deletes) if (Wrapper.isLicenseId(s.itemId) && published[s.itemId] == null) stale.add(s.itemId)
            if (licenseKeys.isEmpty()) {
                for (s in outcome.upserts) if (Wrapper.isLicenseId(s.itemId)) stale.add(s.itemId)
            }
            for (s in outcome.copies) if (s.item?.let { nsName(it) } == Namespace.LICENSE.wire) stale.add(s.itemId)
            // A conflict copy of the emergency access plan is never stored; its refused ids join the local plan.
            val heirCopies = outcome.copies.filter { s -> s.item?.let { nsName(it) } == Namespace.HEIR.wire }
            stale.addAll(heirCopies.map { it.itemId })
            deletes = ArrayList(deletes.filter { it.first.itemId !in stale })
            val liveIds = (outcome.upserts + outcome.deletes + outcome.copies).map { it.itemId }.filter { it !in stale }

            val recs = LinkedHashMap(records)
            val metaOut = LinkedHashMap(meta)
            // Refuse to apply over a local change that the merged view did not include.
            for (id in liveIds) {
                if (Wrapper.isLicenseId(id)) continue
                val m = metaOut[id]
                val current = recs[id]
                val fresh = if (m == null || m.deleted) current == null else current != null && digest(current) == m.digest
                if (!fresh) throw RecordException("vault-changed", id, "The vault changed since the sync view was taken; sync again")
            }
            val col = CollectionSync.Applier(recs, metaOut, device, now, shares)
            // A stored catalog row or membership this device cannot read is left alone (like an unreadable item).
            val colSkipped = HashSet<String>()
            for (s in colUpserts + colDeletes.map { it.first }) {
                if (!CollectionStates.isStateId(s.itemId)) continue
                if (col.unreadable(s.itemId)) colSkipped.add(s.itemId) else col.checkFresh(s.itemId)
            }
            val ico = IconSync.Applier(recs, metaOut)
            // A stored icon this device cannot read is left alone too.
            val iconSkipped = HashSet<String>()
            for (s in iconUpserts + iconDeletes.map { it.first }) {
                if (!IconStates.isStateId(s.itemId)) continue
                if (ico.unreadable(s.itemId)) iconSkipped.add(s.itemId) else ico.checkFresh(s.itemId)
            }
            var applied = 0
            var deleted = 0
            val received = ArrayList<JsonValue>()
            fun isCatalog(s: ItemState): Boolean = s.itemId.startsWith(CollectionStates.CATALOG_PREFIX)
            // Catalog rows first: memberships below may name a new collection.
            col.incomingLinks = colUpserts.filter { it.itemId.startsWith(CollectionStates.LINK_PREFIX) }
                .map { it.itemId.substring(CollectionStates.LINK_PREFIX.length) }.toSet()
            for ((s, at) in colDeletes) {
                if (!isCatalog(s) || s.itemId in colSkipped) continue
                if (blame(s.itemId) { col.catalogDelete(s, at) }) applied++
            }
            for (s in colUpserts) {
                if (!isCatalog(s) || s.itemId in colSkipped) continue
                if (blame(s.itemId) { col.catalogUpsert(s, CollectionStates.unwrap(s, isCopy = false)) }) applied++
            }
            val readOnly = shares.readOnly

            /** A live item in a collection this device holds read-only: another of this person's devices cannot change it. */
            fun isProtected(id: String): Boolean {
                if (readOnly.isEmpty()) return false
                val w = recs[id] ?: return false
                if (CollectionStates.isReserved(id, w)) return false
                return CollectionCatalog.memberships(id, recs).any { it in readOnly }
            }
            for ((s, at) in deletes) {
                if (Wrapper.isLicenseId(s.itemId)) {
                    // A licence is republished above the tombstone; an overflowing bump refuses only this state.
                    metaOut[s.itemId] = blame(s.itemId) { live(published.getValue(s.itemId), VersionVector.bump(s.vv, device)) }
                    continue
                }
                val mine = recs[s.itemId]
                if (mine != null && isProtected(s.itemId)) {
                    // In a read-only share on this device: only the owner removes it (through the share).
                    metaOut[s.itemId] = blame(s.itemId) { live(mine, VersionVector.bump(s.vv, device)) }
                    continue
                }
                if (recs.remove(s.itemId) != null) {
                    deleted++
                    recs.remove(CollectionStates.MEMBERSHIP_PREFIX + s.itemId) // the trash row keeps its collections
                    recs.remove(IconStates.PREFIX + s.itemId) // a restored item has the automatic icon
                }
                metaOut[s.itemId] = tomb(s.vv, at)
            }
            for (s in outcome.upserts) {
                if (s.itemId in stale) continue
                blame(s.itemId) {
                    val (ns, record) = Wrapper.unwrap(s, false, licenseKeys, documents)
                    if (ns == Namespace.LICENSE) {
                        val wrapper = Wrapper.make(Namespace.LICENSE, record)
                        val known = recs[s.itemId]
                        if (known != null) {
                            val k = (known as? JsonValue.Obj)?.fields
                            if (k == null || !CanonicalJson.encode(k["record"] ?: JsonValue.Null, Dialect.UTF8)
                                    .contentEquals(CanonicalJson.encode(record, Dialect.UTF8))
                            ) {
                                throw RecordException(null, null, "Licence state differs from the licence stored under that id")
                            }
                        } else {
                            if (recs.keys.count { Wrapper.isLicenseId(it) } >= MAX_SYNC_LICENSES) {
                                throw RecordException(null, null, "The vault holds as many synced licences as it keeps")
                            }
                            recs[s.itemId] = wrapper
                        }
                        metaOut[s.itemId] = live(wrapper, s.vv)
                        received.add(record)
                        return@blame
                    }
                    if (ns == Namespace.HEIR) {
                        // The same plan merges with this phone's (denies union, stale either side's); a merged result
                        // that differs from the remote is a local edit, so it travels back.
                        val current = recs[s.itemId]
                        if (current != null && nsName(current) != Namespace.HEIR.wire) {
                            throw RecordException(null, null, "Record id is used by a different kind of record")
                        }
                        val stored = try {
                            Wrapper.make(Namespace.HEIR, Heir.mergeSynced(recordOf(current), record))
                        } catch (e: HeirException) {
                            throw RecordException("bad-remote", s.itemId, "The emergency access plan cannot be merged")
                        }
                        if ((current?.let { digest(it) }) != digest(stored)) applied++
                        recs[s.itemId] = stored
                        val vv = if (digest(stored) == digest(s.item!!)) s.vv else bumped(s.vv, device)
                        metaOut[s.itemId] = live(stored, vv ?: throw RecordException(null, null, COUNTER_OVERFLOW))
                        return@blame
                    }
                    // The state was checked against Wrapper's rules, so its item is the wrapper itself:
                    // store it verbatim so it is republished byte for byte.
                    val stored = s.item!!
                    val current = recs[s.itemId]
                    if (current != null && isProtected(s.itemId) && digest(current) != digest(stored)) {
                        // Read-only share: another of this person's devices cannot change it here; this device's copy
                        // (the owner's version) is republished above it.
                        metaOut[s.itemId] = live(current, VersionVector.bump(s.vv, device))
                        return@blame
                    }
                    if (current != null && nsName(current) != ns.wire) {
                        throw RecordException(null, null, "Record id is used by a different kind of record")
                    }
                    if ((current?.let { digest(it) }) != digest(stored)) applied++
                    recs[s.itemId] = stored
                    metaOut[s.itemId] = live(stored, s.vv)
                }
            }
            for (s in outcome.copies) {
                if (s.itemId in stale || recs[s.itemId] != null) continue
                blame(s.itemId) {
                    val (ns, record) = Wrapper.unwrap(s, true, licenseKeys, documents)
                    val r = LinkedHashMap((record as? JsonValue.Obj)?.fields ?: throw RecordException(null, null, "malformed copy"))
                    val field = if (ns == Namespace.ENTRY) "label" else "title"
                    val t = (r[field] as? JsonValue.Str)?.v
                    if (t != null) r[field] = JsonValue.Str(ConflictSuffix.apply(t, ConflictSuffix.LIMIT))
                    var stored = Wrapper.make(ns, JsonValue.Obj(r))
                    // A document's copy keeps its file reference (same attachment, same file).
                    val att = (s.item as? JsonValue.Obj)?.fields?.get("attachment")
                    if (att != null) stored = JsonValue.Obj((stored as JsonValue.Obj).fields + ("attachment" to att))
                    recs[s.itemId] = stored
                    applied++
                    metaOut[s.itemId] = live(stored, s.vv)
                }
            }
            for (s in heirCopies) {
                blame(s.itemId) {
                    val (_, record) = Wrapper.unwrap(s, true, licenseKeys, documents)
                    val local = recs[Heir.STATE_ID]
                    val localRecord = recordOf(local)
                    val samePlan = (localRecord as? JsonValue.Obj)?.fields?.get("plan_id") == (record as JsonValue.Obj).fields["plan_id"]
                    if (local != null && nsName(local) == Namespace.HEIR.wire && samePlan) {
                        try {
                            // The next local view publishes the union as an edit.
                            recs[Heir.STATE_ID] = Wrapper.make(Namespace.HEIR, Heir.mergeSynced(localRecord, record))
                        } catch (e: HeirException) {
                            // a copy that re-keys the plan is ignored: the local plan stays as it is
                        }
                    }
                }
            }
            if (collections) {
                for ((s, at) in colDeletes) {
                    if (s.itemId in colSkipped) continue
                    if (s.itemId.startsWith(CollectionStates.MEMBERSHIP_PREFIX)) {
                        if (blame(s.itemId) { col.membershipDelete(s, at) }) applied++
                    } else if (s.itemId.startsWith(CollectionStates.LINK_PREFIX)) {
                        if (blame(s.itemId) { col.linkDelete(s, at) }) applied++
                    }
                }
                for (s in colUpserts) {
                    if (!CollectionStates.isStateId(s.itemId) || isCatalog(s) || s.itemId in colSkipped) continue
                    val changed = blame(s.itemId) {
                        val record = CollectionStates.unwrap(s, isCopy = false)
                        if (record["kind"] == JsonValue.Str("membership")) col.membershipUpsert(s, record) else col.linkUpsert(s, record)
                    }
                    if (changed) applied++
                }
                for (s in colCopies) {
                    // Two devices changed one membership at once: this device keeps both (a union), never a copy. A losing
                    // catalog row or link is dropped (the winner was applied).
                    val changed = blame(s.itemId) {
                        val record = CollectionStates.unwrap(s, isCopy = true)
                        record["kind"] == JsonValue.Str("membership") && col.membershipUpsert(s, record, union = true)
                    }
                    if (changed) applied++
                }
            }
            if (icons) {
                // After the items: an icon waits (no meta) while its item is not live here.
                for ((s, at) in iconDeletes) {
                    if (s.itemId in iconSkipped) continue
                    if (blame(s.itemId) { ico.delete(s, at) }) applied++
                }
                for (s in iconUpserts) {
                    if (!IconStates.isStateId(s.itemId) || s.itemId in iconSkipped) continue
                    val changed = blame(s.itemId) {
                        IconStates.unwrap(s, isCopy = false)
                        ico.upsert(s)
                    }
                    if (changed) applied++
                }
            }
            // The cap counts items and entries; collection states never push past it (they wait, `Applier.room`).
            if (recs.count { !CollectionStates.isReserved(it.key, it.value) } > MAX_RECORDS) {
                throw RecordException(null, null, "The vault would hold more records than sync supports")
            }
            return ApplyResult(recs, metaOut, applied, deleted, conflicts, received)
        }
    }
}
