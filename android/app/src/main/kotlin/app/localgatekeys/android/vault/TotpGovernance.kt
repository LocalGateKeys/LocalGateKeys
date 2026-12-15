package app.localgatekeys.android.vault

import app.localgatekeys.android.collections.CollectionsModel
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.sync.CollectionCatalog
import app.localgatekeys.core.sync.CollectionStates
import app.localgatekeys.core.sync.ShareGroups
import app.localgatekeys.core.sync.ShareRecord
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.totp.TotpLock
import app.localgatekeys.core.totp.TotpLockRecord

/** Which lock a record is under (spec 2026-12-02 section 8): the personal lock or one shared collection's share lock. */
sealed class TotpScope {
    /** The [TotpLockState] scope its keys are kept under. */
    abstract val stateKey: String

    object Personal : TotpScope() {
        override val stateKey: String get() = TotpLockState.PERSONAL
        override fun toString(): String = "Personal"
    }

    data class Share(val collectionId: String) : TotpScope() {
        override val stateKey: String get() = collectionId
    }
}

/**
 * Section 8 over one snapshot. A **shared record** is what the share sync sends to other people: a live typed item
 * (namespace `item`, not a document) in a shared collection (Android's `ShareItemStore` / `ShareView.isShared`: web
 * logins never travel, so they are always personal). A shared record is governed by the lowest of its shared
 * collections that has a current share lock, or by none (it stays plain: `shared_plain`); every other record by the
 * personal lock. A collection's current share lock is read only from typed items whose shared collections are exactly
 * that one (round 4, [of]); the governing lock is the lowest of an item's own shared collections that has one.
 */
class TotpGovernance private constructor(
    val sharedIds: Set<String>,
    /** Shared record id -> governing collection id, or null (no share lock: plain). A record not here is personal. */
    private val sharedRecords: Map<String, String?>,
    /** Every live record's `totp` dict by id (records without one are absent). */
    private val dictsById: Map<String, Map<String, JsonValue>>,
    /** The current personal lock (the pref when nothing personal is sealed), or null. */
    val personalLock: TotpLockRecord?,
    /** Whether the personal lock is on (section 2): a personal dict is sealed, or no personal secret at all and a pref. */
    val personalOn: Boolean,
    /** The current share lock of each locked shared collection. */
    val shareLocks: Map<String, TotpLockRecord>,
    /** Each shared record's shared collections (as this device sees them). */
    private val sharedSets: Map<String, Set<String>>,
    /** Collections whose owner pref no longer makes them locked (turned off elsewhere): the pref is to be dropped. */
    val staleSharePrefs: Set<String>,
) {
    /** The shared collections live record [id] is in (empty for a personal record). */
    fun sharedSetOf(id: String): Set<String> = sharedSets[id].orEmpty()

    /** Whether live record [id] has a 2FA setup (plain or sealed). */
    fun hasTotp(id: String): Boolean = TotpLock.hasTotp(dictsById[id])

    /** Live record [id]'s `totp` dict, or null. */
    fun dictOf(id: String): Map<String, JsonValue>? = dictsById[id]

    /** The scope of live record [id]: Personal, Share(C), or null (a shared record with no share lock). */
    fun scopeOf(id: String): TotpScope? =
        if (id in sharedRecords) sharedRecords[id]?.let { TotpScope.Share(it) } else TotpScope.Personal

    /** A Recently deleted / history copy, by its own `collection_ids` (round 2): the scope it would have live. */
    fun scopeOfCopy(record: Map<String, JsonValue>?): TotpScope? {
        if (record == null || !isTypedCopy(record)) return TotpScope.Personal
        val ids = strings(record["collection_ids"]).filter { it in sharedIds }
        if (ids.isEmpty()) return TotpScope.Personal
        return ids.sortedWith(CollectionOrder).firstOrNull { it in shareLocks }?.let { TotpScope.Share(it) }
    }

    /** The lock new secrets of [scope] are sealed with: the personal one only while it is on. */
    fun lockOf(scope: TotpScope?): TotpLockRecord? = when (scope) {
        null -> null
        TotpScope.Personal -> if (personalOn) personalLock else null
        is TotpScope.Share -> shareLocks[scope.collectionId]
    }

    /** Whether [scope]'s lock is on. */
    fun isOn(scope: TotpScope): Boolean = when (scope) {
        TotpScope.Personal -> personalOn
        is TotpScope.Share -> scope.collectionId in shareLocks
    }

    /** The live `totp` dicts governed by [scope]. */
    fun dicts(scope: TotpScope?): List<Map<String, JsonValue>> = dictsById.filterKeys { scopeOf(it) == scope }.values.toList()

    /** The `lock` of every live sealed dict governed by [scope]. */
    fun sealedLocks(scope: TotpScope): List<TotpLockRecord> =
        dicts(scope).filter { TotpLock.isSealed(it) }.mapNotNull { TotpLock.lockOf(it) }

    /** The current lock of [scope] first, then every other distinct live lock of its key id (a password changed elsewhere). */
    fun candidates(scope: TotpScope): List<TotpLockRecord> {
        val current = when (scope) {
            TotpScope.Personal -> personalLock
            is TotpScope.Share -> shareLocks[scope.collectionId]
        } ?: return emptyList()
        return (listOf(current) + sealedLocks(scope).filter { it.keyId == current.keyId }).distinct()
    }

    /** `shared_plain`: live shared records with a plain TOTP whose governing share has no lock. */
    fun sharedPlain(): Int = sharedRecords.count { (id, cid) -> cid == null && isPlain(dictsById[id]) }

    /** `shared_locked`: live shared records sealed under their share lock. */
    fun sharedLocked(): Int = sharedRecords.count { (id, cid) -> cid != null && TotpLock.isSealed(dictsById[id]) }

    /** Plain TOTP items in collection [cid] (the share screen's `plain`): tagged with it, governed by it or by none. */
    fun plainIn(cid: String, snap: StoreSnapshot): Int = sharedRecords.count { (id, gov) ->
        (gov == cid || gov == null) && cid in CollectionCatalog.memberships(id, snap) && isPlain(dictsById[id])
    }

    /** The scope whose key opens sealed dict [t]: the share whose current key id it carries, else personal. */
    fun scopeOfDict(t: Map<String, JsonValue>?): TotpScope {
        val keyId = TotpLock.lockOf(t)?.keyId ?: return TotpScope.Personal
        if (personalLock?.keyId == keyId) return TotpScope.Personal
        val cid = shareLocks.entries.filter { it.value.keyId == keyId }.map { it.key }.sortedWith(CollectionOrder).firstOrNull()
        return cid?.let { TotpScope.Share(it) } ?: TotpScope.Personal
    }

    companion object {
        /** The local pref's key in the vault's local data (the desktop's `preferences.totp_lock`). */
        const val PREF = "totp_lock"

        /** The owner's share-lock prefs in local data (desktop `preferences.totp_share_locks`): collection id -> lock. */
        const val SHARE_PREFS = "totp_share_locks"

        private val CollectionOrder: Comparator<String> = naturalOrder()

        private fun strings(v: JsonValue?): List<String> =
            (v as? JsonValue.Arr)?.items?.mapNotNull { (it as? JsonValue.Str)?.v }.orEmpty()

        private fun isPlain(t: Map<String, JsonValue>?): Boolean =
            t != null && !TotpLock.isSealed(t) && ((t["secret"] as? JsonValue.Str)?.v ?: "").isNotEmpty()

        private fun isTypedKind(record: Map<String, JsonValue>): Boolean {
            val kind = (record["kind"] as? JsonValue.Str)?.v
            return !kind.isNullOrEmpty() && kind != "document"
        }

        /** A live typed item the share sync sends (namespace `item`, a kind, not a document; round 4 L11). */
        fun isShareable(ns: Namespace?, record: Map<String, JsonValue>): Boolean = ns == Namespace.ITEM && isTypedKind(record)

        /** A local copy of a typed item (copies carry no namespace: typed items keep their fields under `payload`). */
        fun isTypedCopy(record: Map<String, JsonValue>): Boolean = record["payload"] is JsonValue.Obj && isTypedKind(record)

        /**
         * The `lock` of sealed dict [t] when its `key_id` is the sealed string's key id (round 5 N12), else null: a dict
         * whose lock names another key never votes.
         */
        fun matchingLock(t: Map<String, JsonValue>?): TotpLockRecord? {
            if (!TotpLock.isSealed(t)) return null
            val lock = TotpLock.lockOf(t) ?: return null
            val sealedKey = TotpLock.sealedKeyId((t!!["sealed"] as? JsonValue.Str)?.v.orEmpty())
            return lock.takeIf { it.keyId == sealedKey }
        }

        private fun wrappedText(l: TotpLockRecord): String = (l.toJson().fields["wrapped"] as? JsonValue.Str)?.v.orEmpty()

        /**
         * Section 2 "Exact shared rules" (round 2): the key id the pref names if any lock holds it, else the most common
         * key id (tie: the lower one); for that key id the most common `lock` (tie: the pref's, then the smallest
         * `wrapped` text). With no locks: the pref.
         */
        fun pickLock(locks: List<TotpLockRecord>, pref: TotpLockRecord?, prefChoosesKey: Boolean = true): TotpLockRecord? {
            if (locks.isEmpty()) return pref
            val byKeyId = locks.groupingBy { it.keyId }.eachCount()
            val keyId = if (prefChoosesKey && pref != null && pref.keyId in byKeyId) {
                pref.keyId
            } else {
                byKeyId.entries.sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenBy { it.key }).first().key
            }
            val byLock = locks.filter { it.keyId == keyId }.groupingBy { it }.eachCount()
            val most = byLock.values.max()
            val top = byLock.filterValues { it == most }.keys
            return if (pref != null && pref in top) pref else top.minBy { wrappedText(it) }
        }

        fun prefOf(data: app.localgatekeys.android.trash.LocalData?): TotpLockRecord? = try {
            data?.extra?.get(PREF)?.let { TotpLockRecord.parse(it) }
        } catch (e: Exception) {
            null
        }

        /** The owner's share-lock prefs (a damaged one is left out). */
        fun sharePrefsOf(data: app.localgatekeys.android.trash.LocalData?): Map<String, TotpLockRecord> {
            val o = (data?.extra?.get(SHARE_PREFS) as? JsonValue.Obj)?.fields ?: return emptyMap()
            val out = LinkedHashMap<String, TotpLockRecord>()
            for ((cid, v) in o) {
                try {
                    out[cid] = TotpLockRecord.parse(v)
                } catch (e: Exception) {
                    // a damaged pref is ignored
                }
            }
            return out
        }

        /** Whether this vault owns shared collection [cid] (its share group's owner, or an owner link). */
        fun isOwner(cid: String, snap: StoreSnapshot): Boolean {
            val viaGroup = try {
                ShareGroups.records(snap).values.any { it.collectionId == cid && it.role == ShareRecord.Role.OWNER }
            } catch (e: Exception) {
                false
            }
            if (viaGroup) return true
            val link = ((snap.records[CollectionStates.LINK_PREFIX + cid] as? JsonValue.Obj)?.fields?.get("record") as? JsonValue.Obj)?.fields
            return (link?.get("role") as? JsonValue.Str)?.v == "owner"
        }

        /** The name of collection [cid], or null. */
        fun collectionName(cid: String, snap: StoreSnapshot): String? =
            try {
                CollectionCatalog.collections(snap).firstOrNull { it.id == cid }?.name
            } catch (e: Exception) {
                null
            }

        /** Section 8 for [snap] with this device's personal pref and the owner's share-lock prefs. */
        fun of(
            snap: StoreSnapshot,
            personalPref: TotpLockRecord?,
            sharePrefs: Map<String, TotpLockRecord>,
            /** Collections whose share lock is being turned off: they govern nothing. */
            noLock: Set<String> = emptySet(),
            /** Collections whose share lock is being turned on with this lock. */
            withLock: Map<String, TotpLockRecord> = emptyMap(),
            /**
             * The dicts that vote for current share locks in place of the live ones (null: no vote): a record being saved
             * or moved still carries its old lock, so it never chooses the lock it is to be stored under.
             */
            voteDicts: Map<String, Map<String, JsonValue>?> = emptyMap(),
        ): TotpGovernance {
            val sharedIds = CollectionsModel.sharedCollectionIds(snap)
            val dicts = LinkedHashMap<String, Map<String, JsonValue>>()
            val shared = LinkedHashMap<String, String?>()
            val tags = HashMap<String, List<String>>()
            for ((id, wrapper) in snap.records) {
                val w = (wrapper as? JsonValue.Obj)?.fields ?: continue
                val ns = (w["ns"] as? JsonValue.Str)?.v?.let { Namespace.fromWire(it) }
                val record = (w["record"] as? JsonValue.Obj)?.fields ?: continue
                TotpLock.totpOf(record)?.let { dicts[id] = it }
                if (sharedIds.isEmpty() || !isShareable(ns, record)) continue
                val mine = CollectionCatalog.memberships(id, snap).filter { it in sharedIds }
                if (mine.isEmpty()) continue
                shared[id] = null
                tags[id] = mine.distinct()
            }
            // Personal: every dict that is not a shared record's.
            val personalDicts = dicts.filterKeys { it !in shared }.values
            var anySecret = false
            var anySealed = false
            val personalLocks = ArrayList<TotpLockRecord>()
            for (t in personalDicts) {
                if (TotpLock.isSealed(t)) {
                    anySealed = true
                    TotpLock.lockOf(t)?.let { personalLocks.add(it) }
                } else if (TotpLock.hasTotp(t)) {
                    anySecret = true
                }
            }
            val personalLock = pickLock(personalLocks, personalPref)
            val personalOn = anySealed || (!anySecret && personalPref != null)
            // Round 4 "Current share lock": read only from typed items whose shared collections are exactly {C}, never
            // a dict of this device's personal key id; the pref only breaks ties, or says "on" while C has no 2FA yet.
            val personalKeyId = personalLock?.keyId
            val shareLocks = LinkedHashMap<String, TotpLockRecord>()
            val stale = LinkedHashSet<String>()
            for (cid in sharedIds.sortedWith(CollectionOrder)) {
                if (cid in noLock) continue
                withLock[cid]?.let { shareLocks[cid] = it; continue }
                val exact = shared.keys.filter { tags.getValue(it) == listOf(cid) }
                fun vote(id: String) = if (id in voteDicts) voteDicts[id] else dicts[id]
                val locks = exact.mapNotNull { id -> matchingLock(vote(id)) }.filter { it.keyId != personalKeyId }
                val pref = sharePrefs[cid]
                val lock = when {
                    locks.isNotEmpty() -> pickLock(locks, pref, prefChoosesKey = false)
                    pref != null && exact.none { TotpLock.hasTotp(vote(it)) } -> pref
                    else -> null
                }
                if (lock == null) {
                    if (pref != null) stale.add(cid)
                    continue
                }
                shareLocks[cid] = lock
            }
            // Governing: the lowest of the record's own shared collections with a current lock.
            for (id in shared.keys.toList()) shared[id] = tags.getValue(id).sortedWith(CollectionOrder).firstOrNull { it in shareLocks }
            val sets = tags.mapValues { it.value.toSet() }
            return TotpGovernance(sharedIds, shared, dicts, personalLock, personalOn, shareLocks, sets, stale)
        }
    }
}
