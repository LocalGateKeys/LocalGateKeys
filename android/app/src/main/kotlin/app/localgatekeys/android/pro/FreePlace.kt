package app.localgatekeys.android.pro

import app.localgatekeys.android.importing.ImportReview
import app.localgatekeys.core.importing.CxfImport
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.UnixClock
import app.localgatekeys.core.pro.LockedItems
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.Normalise
import app.localgatekeys.core.records.Wrapper
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot

/**
 * "Use this item" (contract 2026-12-01, free places): a waiting item takes a free place and leaves the waiting list.
 * It does exactly what importing it into a free place does on the free plan: its 2FA key becomes the hidden custom field
 * "Two-factor key (needs Pro)" ([ImportReview.TOTP_FIELD]); a login that already has the most custom fields, or whose
 * key link is longer than a field holds, keeps its key (Ruling B, as import does). Pro: the action does not exist.
 *
 * Write order: the record first (the item still waits while its key moves, so an interruption releases nothing), then
 * the list. Both run under the store's own lock, so the free-place check and the writes see the same vault.
 */
object FreePlace {
    enum class Outcome { USED, NO_PLACE, NOT_WAITING, FAILED }

    /** What "Use this item" did: [name] for "<name> is ready to use", [converted] when a 2FA key became a field. */
    data class Result(val outcome: Outcome, val name: String = "", val converted: Boolean = false)

    /** Free places left on the free plan (null on Pro): FREE minus the usable items. */
    fun left(snap: StoreSnapshot, isPro: Boolean, locked: Collection<String> = WaitingItems.stored): Int? =
        if (isPro) null else maxOf(0, ItemLimit.FREE_ITEMS - ItemLimit.usableCount(snap, locked))

    /** Contract rule 3, `mayUnlockIntoFreePlace`, over the vault as stored. */
    fun mayUse(id: String, snap: StoreSnapshot, isPro: Boolean, locked: Collection<String> = WaitingItems.stored): Boolean =
        LockedItems.mayUnlockIntoFreePlace(id, ItemLimit.liveIds(snap), locked, isPro)

    fun use(id: String, store: ItemStore, list: WaitingList, isPro: Boolean, clock: UnixClock): Result = try {
        synchronized(store) {
            val snap = store.load()
            val locked = list.ids
            if (isPro || id !in locked) return Result(Outcome.NOT_WAITING)
            if (LockedItems.unlockIntoFreePlace(id, ItemLimit.liveIds(snap), locked, isPro) == null) return Result(Outcome.NO_PLACE)
            val name = nameOf(snap, id)
            val change = withTotpAsField(snap, id, clock.now)
            if (change != null) store.commit(change)
            list.remove(listOf(id))
            Result(Outcome.USED, name, converted = change != null)
        }
    } catch (e: Exception) {
        Result(Outcome.FAILED)
    }

    private fun recordOf(snap: StoreSnapshot, id: String): Pair<Namespace, Map<String, JsonValue>>? {
        val wrapper = (snap.records[id] as? JsonValue.Obj)?.fields ?: return null
        val ns = (wrapper["ns"] as? JsonValue.Str)?.v?.let { Namespace.fromWire(it) } ?: return null
        val record = (wrapper["record"] as? JsonValue.Obj)?.fields ?: return null
        return ns to record
    }

    private fun nameOf(snap: StoreSnapshot, id: String): String {
        val record = recordOf(snap, id)?.second ?: return ""
        fun s(k: String, from: Map<String, JsonValue> = record) = (from[k] as? JsonValue.Str)?.v.orEmpty()
        val payload = (record["payload"] as? JsonValue.Obj)?.fields ?: emptyMap()
        return s("label").ifEmpty { s("title") }.ifEmpty { s("username") }.ifEmpty { s("username", payload) }
    }

    /**
     * The change that moves [id]'s 2FA key into the hidden field, or null when there is no key or it stays (Ruling B).
     * A web login keeps its fields in `custom_fields`; an app login (desktop) in `payload.fields`.
     */
    internal fun withTotpAsField(snap: StoreSnapshot, id: String, now: Long): StoreChange? {
        val (ns, record) = recordOf(snap, id) ?: return null
        val appLogin = (record["kind"] as? JsonValue.Str)?.v == "app_login"
        val holder: Map<String, JsonValue> = if (appLogin) (record["payload"] as? JsonValue.Obj)?.fields ?: return null else record
        if (!appLogin && ns != Namespace.ENTRY) return null
        val totp = (holder["totp"] as? JsonValue.Obj)?.fields ?: return null
        val secret = (totp["secret"] as? JsonValue.Str)?.v.orEmpty()
        if (secret.isEmpty()) return null
        val fieldsKey = if (appLogin) "fields" else "custom_fields"
        val fields = (holder[fieldsKey] as? JsonValue.Arr)?.items ?: emptyList()
        val label = (holder["username"] as? JsonValue.Str)?.v.orEmpty().ifEmpty { (record["title"] as? JsonValue.Str)?.v.orEmpty() }
        val uri = CxfImport.totpUri(
            secret, label,
            digits = ((totp["digits"] as? JsonValue.Int)?.v ?: 6L).toInt(),
            period = ((totp["period"] as? JsonValue.Int)?.v ?: 30L).toInt(),
            algorithm = (totp["algorithm"] as? JsonValue.Str)?.v ?: "SHA1",
        )
        if (uri.isEmpty() || fields.size >= ImportReview.MAX_FIELDS || uri.codePointCount(0, uri.length) > ImportReview.MAX_FIELD_VALUE) return null
        val field = JsonValue.Obj(
            linkedMapOf("name" to JsonValue.Str(ImportReview.TOTP_FIELD), "value" to JsonValue.Str(uri), "hidden" to JsonValue.Bool(true)),
        )
        val changed = LinkedHashMap(holder)
        changed.remove("totp")
        changed[fieldsKey] = JsonValue.Arr(fields + field)
        val stamped = if (appLogin) LinkedHashMap(record).also { it["payload"] = JsonValue.Obj(changed) } else changed
        stamped["updated_at"] = JsonValue.Int(now)
        val records = LinkedHashMap(snap.records)
        records[id] = Wrapper.make(ns, Normalise.normalForm(ns, JsonValue.Obj(stamped)))
        return StoreChange(snap.revision, records, snap.meta, snap.sync)
    }
}
