package app.localgatekeys.android.backup

import app.localgatekeys.android.pro.ItemLimit
import app.localgatekeys.android.pro.LicenseKeys
import app.localgatekeys.android.pro.WaitingItems
import app.localgatekeys.android.pro.WaitingList
import app.localgatekeys.android.sync.SyncActionException
import app.localgatekeys.android.vault.LocalStoreException
import app.localgatekeys.core.backup.PhoneBackup
import app.localgatekeys.core.backup.blobSubset
import app.localgatekeys.core.engine.ConflictCopy
import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.engine.PeerView
import app.localgatekeys.core.engine.VersionVector
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.UnixClock
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.Plausibility
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.sync.SyncRunner
import app.localgatekeys.core.sync.AttachmentVault
import app.localgatekeys.core.sync.CollectionStates
import app.localgatekeys.core.sync.IconStates
import app.localgatekeys.core.sync.itemRecords
import app.localgatekeys.core.sync.Documents

/** The backup cannot be restored here. [reason] is [UNREADABLE] or [LOCKED]. */
class PhoneRestoreException(val reason: String) : Exception(messageFor(reason)) {
    companion object {
        const val UNREADABLE = "unreadable"
        const val LOCKED = "locked"

        private fun messageFor(reason: String): String = when (reason) {
            UNREADABLE -> "The vault could not be read for the restore."
            else -> "The vault is locked."
        }
    }
}

/** A backup this phone made, restored into a vault that has data (add-only, iPhone `OwnBackupCounts`): what it leaves alone. */
data class OwnBackupCounts(
    /** Live in the backup and live here with the same content. */
    val alreadyHere: Int = 0,
    /** Live in the backup and live here with different content: this phone's copy is kept, never overwritten. */
    val keptLocal: Int = 0,
)

/**
 * What a restore would do (desktop `RestorePlan`). The counts come from merging the final view (after the free-plan
 * cap), so they match what [PhoneRestore.restore] writes. Holds the backup's states: dropped with the screen on lock.
 */
class RestorePlan internal constructor(
    val new: Int,
    val updated: Int,
    val unchanged: Int,
    val heldBack: Int,
    val skipped: Int,
    val deleted: Int,
    internal val view: PeerView,
    /** Blob id -> sealed blob of the document files this restore takes from the backup (opened only on restore). */
    internal val files: Map<String, ByteArray> = emptyMap(),
    /** Live documents left out: their file is neither in the backup nor on this phone. */
    val filesMissing: Int = 0,
    /** Not null for this phone's own backup restored into a vault that has data (only missing items are added). */
    val own: OwnBackupCounts? = null,
    /** New items (and conflict copies) past the free places that arrive waiting for Pro (contract 2026-12-01 L7). */
    val waiting: Int = 0,
    /** The new ids planned to take free places, in rank order (the rest of what arrives waits). */
    internal val usableNew: List<String> = emptyList(),
) {
    /** How many document files come from the backup. */
    val filesFromBackup: Int get() = files.size

    /** Counts only: the states hold plaintext secrets. */
    override fun toString(): String =
        "RestorePlan(new=$new, updated=$updated, unchanged=$unchanged, heldBack=$heldBack, skipped=$skipped, deleted=$deleted, " +
            "files=${files.size}, filesMissing=$filesMissing, own=$own, waiting=$waiting)"
}

/**
 * What a restore did (desktop `RestoreReport`). [failure]: a sync issue kind that stopped the whole restore (nothing
 * was written: `busy` when the vault changed meanwhile, `apply-failed` / `local-data` otherwise), or null.
 * [licenseRestored]: a valid licence arrived that this phone did not hold before.
 */
data class RestoreReport(
    val new: Int = 0,
    val updated: Int = 0,
    val heldBack: Int = 0,
    val skipped: Int = 0,
    val deleted: Int = 0,
    val failure: String? = null,
    val licenseRestored: Boolean = false,
    /** Document files stored from the backup. */
    val files: Int = 0,
    /** Document files the backup carried that failed their checks (their documents were not restored). */
    val filesRefused: Int = 0,
    /** Documents not restored because their file is neither in the backup nor on this phone. */
    val filesMissing: Int = 0,
    /** This phone's own backup restored into a vault that has data ([RestorePlan.own]). */
    val own: OwnBackupCounts? = null,
    /** New items that arrived waiting for Pro (counted in [new] too). */
    val waiting: Int = 0,
)

/**
 * Restores a phone backup into this phone's vault through the sync merge (a port of the desktop's
 * `sync/phone_restore.py`, the rules the spec's section 6 names):
 *
 * - The backup's states enter as ONE remote view, so a backup never overwrites a newer (or equal) version, a tombstone
 *   deletes only what it dominates, and a failed apply writes nothing.
 * - A backup made under this phone's own device id ([BackupDevice]) is restored under a stable id derived from it
 *   ([BackupDevice.restoredId]), so it reads as another device (iPhone and Mac `OwnBackupRestore`): into an empty vault
 *   all of it; into a vault that has data only what is missing here (add-only): its live items that are not live here,
 *   each with a vector that wins over this phone's deletion of it. Its deletions never come back, and an item live
 *   here is never touched, even when the backup's copy differs ([RestorePlan.own] counts both).
 * - States the merge would refuse (`SyncRunner.check`: malformed, or a newer wrapper schema) are left out first and
 *   counted as skipped, so they never take a free slot; so are states whose version vector is implausible next to this
 *   phone's ([Plausibility.implausibleVv], audit M-6: a crafted backup must not make the next local edit overflow).
 * - Free plan: new live items take the free places newest `updated_at` first (ties by id); a state whose merge makes a
 *   conflict copy counts as a new item, ranked after the plain new ones. With a [waitingList] (contract 2026-12-01 L7)
 *   the rest are restored too and wait for Pro: their ids are stored before the merge is committed, and only ids new in
 *   that same commit (I1). Without one they are held back as before (this phone keeps its own version). Updates of
 *   items already here are never capped, and an item already here never becomes waiting.
 * - Ruling B: two-factor keys are restored as they are (restoring your own data is not adding a code).
 * - Documents (format 2, desktop `_document_files`): with [attachments], a live document is restored only with its
 *   file, from the backup or already stored here (same attachment id and blob); otherwise it is left out and counted
 *   ([RestorePlan.filesMissing]). The preview stores nothing; [restore] verifies and stores the needed files first
 *   (`Documents.importMissing`, the sync import path), and a refused file's document is not restored. Without
 *   [attachments] documents are refused like any kind this build does not sync (skipped).
 *
 * [store] is the sync coordinator's gated store: after a lock nothing is read or committed ([PhoneRestoreException.LOCKED]).
 * Blocking: call off the main thread.
 */
class PhoneRestore(
    private val store: ItemStore,
    private val isPro: () -> Boolean,
    private val clock: UnixClock,
    private val installId: () -> String,
    private val licenseKeys: Map<String, ByteArray> = LicenseKeys.production,
    /** The Wi-Fi-paired peer's device id, or null (desktop `_known_devices` adds its LAN peers). */
    private val pairedPeerId: () -> String? = { null },
    /** The attachment store document files are restored into, or null (documents then are skipped). */
    private val attachments: AttachmentVault? = null,
    /**
     * Runs after a restore that merged (even with nothing new): the removal watch file is forgotten, so an old removal
     * notice can never erase the restored vault. The next folder run writes a fresh watch.
     */
    private val onRestored: () -> Unit = {},
    /** Where new items past the free places wait for Pro; null: they are held back. */
    private val waitingList: WaitingList? = null,
) {
    private val present: ((app.localgatekeys.core.sync.AttachmentRef) -> Boolean)? =
        attachments?.let { v -> { ref -> v.has(ref) } }

    fun plan(original: PhoneBackup): RestorePlan {
        val snap = load()
        val now = clock.now
        val device = BackupDevice.id(snap, installId)
        val local = localStates(snap, device, now)
        val (backup, own) = restorable(original, snap, local, device)
        val byId = LinkedHashMap<String, ItemState>()
        for (s in backup.states) byId[s.itemId] = s
        // Records the merge would refuse never reach it, so they take no free slot; nor do states with an implausible
        // version vector (the run would quarantine them anyway). Desktop plan_restore.
        val known = knownDevices(snap, device, backup.deviceId)
        // Documents are checked with their reference; whether their file is here is decided just below.
        val anyFile: ((app.localgatekeys.core.sync.AttachmentRef) -> Boolean)? = present?.let { { _ -> true } }
        val unreadable = byId.values.filter {
            SyncRunner.check(it, licenseKeys, anyFile) != null || Plausibility.implausibleVv(it.vv, local[it.itemId]?.vv, known) != null
        }.map { it.itemId }.toSet()
        byId.keys.removeAll(unreadable)
        // Blob ids only: a streamed backup's blobs stay on disk until the restore stores them, one at a time.
        val needed = HashSet<String>()
        val noFile = HashSet<String>()
        val vault = attachments
        if (vault != null) {
            for ((id, s) in byId) {
                if (!Documents.isDocumentState(s)) continue
                val ref = Documents.refOf(s.item) ?: continue
                if (vault.has(ref)) continue
                if (!backup.files.containsKey(ref.blob)) noFile.add(id) else needed.add(ref.blob)
            }
            byId.keys.removeAll(noFile)
        }

        val held = HashSet<String>()
        val slots = if (isPro()) null else maxOf(0, ItemLimit.FREE_ITEMS - ItemLimit.usableCount(snap, waitingList?.ids ?: WaitingItems.stored))
        if (slots != null) {
            val t = tally(snap, device, local, byId.values.toList())
            val order = compareBy<String>({ -rank(byId.getValue(it)) }, { it })
            val rankedNew = t.new.sortedWith(order)
            held.addAll(rankedNew.drop(slots))
            var remaining = maxOf(0, slots - rankedNew.size)
            for (id in t.copies.keys.sortedWith(order)) {
                val n = t.copies.getValue(id)
                if (n <= remaining) remaining -= n else held.add(id)
            }
        }
        // With a waiting list what does not fit arrives waiting for Pro, except documents: no waiting document may
        // exist, so a document past the free places stays held back (desktop plan_restore, Apple PhoneBackup).
        val waits = if (waitingList != null) {
            held.filter { id -> byId[id]?.let { Documents.isDocumentState(it) } != true }.toHashSet().also { held.removeAll(it) }
        } else emptySet<String>()
        val final = byId.values.filter { it.itemId !in held }
        val t = tally(snap, device, local, final)
        val touched = t.new + t.updated + t.copies.keys
        val content = final.count { isContent(it) }
        val order = compareBy<String>({ byId[it]?.let { s -> -rank(s) } ?: 0L }, { it })
        val usableNew = t.new.filter { it !in waits }.sortedWith(order) +
            t.copyIds.keys.filter { it !in waits }.sortedWith(order).flatMap { t.copyIds.getValue(it) }
        return RestorePlan(
            new = t.new.size + t.copies.values.sum(),
            updated = t.updated.size,
            unchanged = content - touched.size,
            heldBack = held.size,
            waiting = t.new.count { it in waits } + t.copies.filterKeys { it in waits }.values.sum(),
            usableNew = usableNew,
            skipped = unreadable.size,
            deleted = t.deleted.size,
            view = PeerView(backup.deviceId, final),
            files = backup.files.blobSubset(
                needed.filter { b -> final.any { s -> Documents.isDocumentState(s) && Documents.refOf(s.item)?.blob == b } }.toSet(),
            ),
            filesMissing = noFile.size,
            own = own,
        )
    }

    /**
     * The backup as it is merged here (iPhone and Mac `OwnBackupRestore.restorable`). Another device's backup is
     * merged as it is. This phone's own backup gets the derived device id; into a vault with data it keeps only the
     * live items not live here, a tombstoned one with one edit by the derived id over both vectors (so it wins
     * instead of becoming a conflict copy or losing to the deletion).
     */
    private fun restorable(
        backup: PhoneBackup, snap: StoreSnapshot, local: Map<String, ItemState>, device: String,
    ): Pair<PhoneBackup, OwnBackupCounts?> {
        if (backup.deviceId != device) return backup to null
        val restoredId = BackupDevice.restoredId(backup.deviceId)
        // Empty: no item and no licence (collection states alone don't count).
        if (snap.itemRecords.isEmpty()) return backup.copy(deviceId = restoredId) to null
        var alreadyHere = 0
        var keptLocal = 0
        val states = ArrayList<ItemState>()
        for (s in backup.states) {
            if (s.deleted || CollectionStates.isStateId(s.itemId) || IconStates.isStateId(s.itemId)) continue
            val item = s.item ?: continue
            val here = local[s.itemId]
            val current = here?.item
            if (here != null && !here.deleted && current != null) {
                if (sameContent(current, item)) alreadyHere++ else keptLocal++
                continue
            }
            if (here == null) {
                states.add(s)
                continue
            }
            val vv = try {
                VersionVector.bump(VersionVector.max(here.vv, s.vv), restoredId)
            } catch (e: Exception) {
                continue
            }
            states.add(ItemState(s.itemId, vv, false, null, item))
        }
        return backup.copy(deviceId = restoredId, states = states) to OwnBackupCounts(alreadyHere, keptLocal)
    }

    /** Merges the planned view in one run and commits it; the counts are what was applied. */
    fun restore(plan: RestorePlan): RestoreReport {
        val snap = load()
        val now = clock.now
        val device = BackupDevice.id(snap, installId)
        val before = contentIds(snap)
        val hadLicense = ItemLimit.validLicense(snap, licenseKeys) != null
        // Files first (verified against their references), so their documents apply; a refused one stores nothing
        // and its document waits (`attachment-missing`), the rest of the backup is still applied.
        val vault = attachments
        val fileIssues = if (vault != null && plan.files.isNotEmpty()) {
            Documents.importMissing(vault, plan.view.states) { plan.files[it.blob] }
        } else {
            emptyList()
        }
        val refused = fileIssues.count { it.kind == "attachment-refused" || it.kind == "write-failed" }
        val report = SyncRunner.run(
            snap, listOf(plan.view), device, now, licenseKeys, knownDevices(snap, device, plan.view.deviceId), present,
        )
        val issues = fileIssues + report.issues
        val fatal = issues.map { it.kind }.firstOrNull { it !in QUARANTINE_KINDS && it !in FILE_KINDS }
        val records = report.records
        val meta = report.meta
        if (fatal != null || records == null || meta == null) {
            return RestoreReport(
                heldBack = plan.heldBack, skipped = plan.skipped, failure = fatal ?: "apply-failed", filesMissing = plan.filesMissing,
            )
        }
        val after = StoreSnapshot(records, meta, snap.sync, snap.revision)
        // Contract 2026-12-01 L7: the new items that do not take a free place wait for Pro; the list is written before
        // the merge, and holds only ids this merge creates.
        val arriving = waitingArrivals(plan, snap, contentIds(after) - before)
        if (arriving.isNotEmpty()) {
            try {
                waitingList?.arrive(arriving, ItemLimit.liveIds(snap)) ?: throw IllegalStateException("no waiting list")
            } catch (e: Exception) {
                return RestoreReport(heldBack = plan.heldBack, skipped = plan.skipped, failure = "local-data", filesMissing = plan.filesMissing)
            }
        }
        if (records != snap.records || meta != snap.meta) {
            // A failed commit created none of [arriving]: they leave the waiting list again, so an item that later
            // arrives under one of those ids is not taken for one waiting for Pro.
            val unlist = {
                try {
                    if (arriving.isNotEmpty()) waitingList?.remove(arriving)
                } catch (e: Exception) {
                    // best effort: strays are pruned by the next arrival
                }
            }
            try {
                store.commit(StoreChange(snap.revision, records, meta, snap.sync, bases = report.bases, siblings = report.siblings))
            } catch (e: SyncActionException) {
                unlist()
                throw PhoneRestoreException(PhoneRestoreException.LOCKED)
            } catch (e: LocalStoreException) {
                unlist()
                val kind = if (e.kind == LocalStoreException.Kind.STALE) "busy" else "apply-failed"
                return RestoreReport(heldBack = plan.heldBack, skipped = plan.skipped, failure = kind, filesMissing = plan.filesMissing)
            }
        }
        try {
            onRestored()
        } catch (e: Exception) {
            // best effort: the watch file is rewritten by the next run
        }
        val new = (contentIds(after) - before).size
        return RestoreReport(
            new = new,
            updated = maxOf(0, report.applied - new),
            heldBack = plan.heldBack,
            skipped = plan.skipped + report.issues.count { it.kind in QUARANTINE_KINDS },
            deleted = report.deleted,
            licenseRestored = !hadLicense && ItemLimit.validLicense(after, licenseKeys) != null,
            files = maxOf(0, plan.files.size - refused),
            filesRefused = refused,
            filesMissing = plan.filesMissing,
            own = plan.own,
            waiting = arriving.size,
        )
    }

    /**
     * The ids of [created] that wait for Pro: everything the plan did not give a free place, plus (when the vault took
     * places since the plan) the planned ones that no longer fit, last-ranked first to wait. None on Pro, and none without
     * a [waitingList] (the plan then held the overflow back instead).
     */
    private fun waitingArrivals(plan: RestorePlan, snap: StoreSnapshot, created: Set<String>): List<String> {
        val list = waitingList ?: return emptyList()
        if (created.isEmpty() || isPro()) return emptyList()
        var remaining = maxOf(0, ItemLimit.FREE_ITEMS - ItemLimit.usableCount(snap, list.ids))
        val planned = plan.usableNew.toHashSet()
        val out = ArrayList<String>()
        for (id in plan.usableNew) {
            if (id !in created) continue
            if (remaining > 0) remaining-- else out.add(id)
        }
        for (id in created.sorted()) if (id !in planned) out.add(id)
        return out
    }

    /**
     * Desktop `runner._known_devices`: this phone, the backup's device, every device the stored group state knows and
     * the Wi-Fi-paired peer (an unreadable pairing adds nothing).
     */
    private fun knownDevices(snap: StoreSnapshot, device: String, backupDevice: String): Set<String> {
        val out = hashSetOf(device, backupDevice)
        val st = snap.sync ?: return out
        out.addAll(st.members); out.addAll(st.lastSeen.keys); out.add(st.deviceId)
        try {
            pairedPeerId()?.let { out.add(it) }
        } catch (e: Exception) {
            // unreadable: the pairing's counters get the unknown-device bound
        }
        return out
    }

    private fun load(): StoreSnapshot = try {
        store.load()
    } catch (e: SyncActionException) {
        throw PhoneRestoreException(PhoneRestoreException.LOCKED)
    } catch (e: Exception) {
        throw PhoneRestoreException(PhoneRestoreException.UNREADABLE)
    }

    private fun localStates(snap: StoreSnapshot, device: String, now: Long): Map<String, ItemState> = try {
        SyncMeta.localView(snap.records, snap.meta, device, now).states
    } catch (e: Exception) {
        throw PhoneRestoreException(PhoneRestoreException.UNREADABLE)
    }

    private class Tally(
        val new: Set<String>,
        val updated: Set<String>,
        val copies: Map<String, Int>,
        val deleted: Set<String>,
        /** The conflict copies' ids per backup state id that causes them. */
        val copyIds: Map<String, List<String>> = emptyMap(),
    )

    /**
     * (new ids, updated ids, conflict copies per backup state id, deleted ids) of merging [states] into [local], the way
     * the restore's run merges them (field merge with this store's bases, desktop `_tally`).
     */
    private fun tally(snap: StoreSnapshot, device: String, local: Map<String, ItemState>, states: List<ItemState>): Tally {
        val out = SyncRunner.previewMerge(snap, local, states, device, licenseKeys, present)
        val upserts = out.upserts.filter { isContent(it) }.map { it.itemId }
        val new = upserts.filter { local[it] == null || local.getValue(it).deleted }.toSet()
        val deleted = out.deletes.filter { s -> local[s.itemId]?.let { isContent(it) } == true }.map { it.itemId }.toSet()
        val cause = HashMap<String, String>()
        for ((loc, remote) in out.conflicts) {
            for (side in listOf(loc, remote)) {
                val item = side.item ?: continue
                cause[ConflictCopy.id(remote.itemId, ConflictCopy.contentDigest(item))] = remote.itemId
            }
        }
        val copies = HashMap<String, Int>()
        val copyIds = HashMap<String, MutableList<String>>()
        for (s in out.copies) {
            if (ns(s) !in CONTENT_NS) continue
            val origin = cause[s.itemId] ?: continue
            copies[origin] = (copies[origin] ?: 0) + 1
            copyIds.getOrPut(origin) { ArrayList() }.add(s.itemId)
        }
        return Tally(new, upserts.toSet() - new, copies, deleted, copyIds)
    }

    override fun toString(): String = "PhoneRestore"

    private companion object {
        /** Run issue kinds that skip one record while the rest is applied (desktop `QUARANTINE_KINDS`). */
        val QUARANTINE_KINDS = setOf("bad-peer-record", "update-needed", "implausible-vv")
        val CONTENT_NS = setOf("entry", "item")

        /** A document whose file is missing or refused is left out; everything else is still applied (desktop QUARANTINE). */
        val FILE_KINDS = setOf("attachment-missing", "attachment-refused", "write-failed")

        /** The same item, compared as stored (canonical digest; plain equality when it cannot be encoded). */
        fun sameContent(a: JsonValue, b: JsonValue): Boolean = try {
            SyncMeta.digest(a) == SyncMeta.digest(b)
        } catch (e: Exception) {
            a == b
        }

        fun ns(s: ItemState): String? = ((s.item as? JsonValue.Obj)?.fields?.get("ns") as? JsonValue.Str)?.v

        fun isContent(s: ItemState): Boolean = !s.deleted && ns(s) in CONTENT_NS

        /** The wrapper's int `updated_at` (desktop `_updated_at`), else 0. */
        fun rank(s: ItemState): Long = ((s.item as? JsonValue.Obj)?.fields?.get("updated_at") as? JsonValue.Int)?.v ?: 0L

        fun contentIds(snap: StoreSnapshot): Set<String> = snap.records.filter { (_, w) ->
            ((w as? JsonValue.Obj)?.fields?.get("ns") as? JsonValue.Str)?.v in CONTENT_NS
        }.keys
    }
}
