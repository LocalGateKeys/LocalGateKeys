package app.localgatekeys.android.pro

import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Scalars
import app.localgatekeys.core.pro.LockedItems
import app.localgatekeys.core.records.License
import app.localgatekeys.core.records.LicenseException
import app.localgatekeys.core.records.LicenseInfo
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.sync.itemRecords

/** The free plan's item limit. */
object ItemLimit {
    const val FREE_ITEMS = app.localgatekeys.core.pro.LockedItems.FREE_LIMIT

    enum class Action { CREATE, RESTORE, EDIT, DELETE, AUTOFILL }

    /**
     * Live synced items: logins and typed items; tombstones, licence states, the emergency access plan, kinds that never
     * sync and collection states (sub-plan 07: collections are free) excluded.
     */
    fun liveCount(s: StoreSnapshot): Int = liveIds(s).size

    /** The ids [liveCount] counts (contract 2026-12-01 L2 `live`). */
    fun liveIds(s: StoreSnapshot): List<String> = s.itemRecords.entries.mapNotNull { (id, wrapper) ->
        if (s.meta[id]?.deleted == true) return@mapNotNull null
        val w = (wrapper as? JsonValue.Obj)?.fields ?: return@mapNotNull null
        val ns = (w["ns"] as? JsonValue.Str)?.v ?: return@mapNotNull null
        val r = (w["record"] as? JsonValue.Obj)?.fields ?: return@mapNotNull null
        id.takeIf { ns != Namespace.LICENSE.wire && ns != Namespace.HEIR.wire && r["kind"] != JsonValue.Str("document") }
    }

    /**
     * Items that use free places: live items not waiting for Pro (contract 2026-12-01 L2 `usable`). With no waiting
     * items this is exactly [liveCount].
     */
    fun usableCount(s: StoreSnapshot, locked: Collection<String> = WaitingItems.stored): Int =
        LockedItems.usableCount(liveIds(s), locked.toHashSet())

    /**
     * Only creating or restoring needs a free place or Pro; nothing that exists is ever blocked. Items waiting for Pro
     * do not count toward the limit (contract 2026-12-01 rule 2, `mayAdd`); with none waiting this is today's rule.
     */
    fun allows(a: Action, s: StoreSnapshot, isPro: Boolean, locked: Collection<String> = WaitingItems.stored): Boolean = when (a) {
        Action.CREATE, Action.RESTORE -> LockedItems.mayAdd(1, liveIds(s), locked.toHashSet(), isPro)
        Action.EDIT, Action.DELETE, Action.AUTOFILL -> true
    }

    /**
     * Whether item [id] may come back from Recently deleted: a waiting item always (it takes no free place and comes back
     * waiting); any other keeps [allows] RESTORE.
     */
    fun allowsRestore(id: String, s: StoreSnapshot, isPro: Boolean, locked: Collection<String> = WaitingItems.stored): Boolean =
        LockedItems.mayRestore(id, liveIds(s), locked.toHashSet(), isPro)

    /** The first stored licence state (in code point order of its id) that verifies under [keys]. */
    fun validLicense(s: StoreSnapshot, keys: Map<String, ByteArray>): LicenseInfo? {
        if (keys.isEmpty()) return null
        for ((id, wrapper) in s.records.entries.sortedWith { a, b -> Scalars.compare(a.key, b.key) }) {
            if (!Scalars.hasPrefix(id, License.ID_PREFIX)) continue
            val w = (wrapper as? JsonValue.Obj)?.fields ?: continue
            if (w["ns"] != JsonValue.Str(Namespace.LICENSE.wire)) continue
            val bundle = w["record"] ?: continue
            val info = try {
                License.verify(bundle, keys)
            } catch (e: LicenseException) {
                continue
            }
            if (License.stateId(info.licenseId) != id) continue
            return info
        }
        return null
    }
}
