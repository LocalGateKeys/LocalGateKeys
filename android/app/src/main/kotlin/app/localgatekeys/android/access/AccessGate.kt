package app.localgatekeys.android.access

import app.localgatekeys.android.pro.WaitingItems
import app.localgatekeys.core.access.AccessRules
import app.localgatekeys.core.json.JsonValue
import java.time.LocalDate

/**
 * This phone's reading of a login's access rules (feature pack 2026-11-15, contract section 4): the synced
 * `policy.require_master_password` / `policy.fill` plus `scope.access`, unknown = strictest. Enforcement never depends
 * on the plan.
 *
 * Items waiting for Pro (contract 2026-12-01 "free-import-locked-items" L4): [effective] marks a waiting record
 * ([AccessRules.Effective.waiting], read from [WaitingItems] by the record's own `id`), and every decision here then
 * REFUSES it, for logins and typed items alike: no reveal, copy, fill, edit or quick copy. A caller that forgets to ask
 * about waiting items still gets the refusal, because the default list is the open vault's.
 */
object AccessGate {
    fun today(): String = LocalDate.now().toString()

    /** The rules of [record] on this phone; [waiting] marks an item waiting for Pro (default: the open vault's list). */
    fun effective(record: Map<String, JsonValue>, today: String = today(), waiting: (String) -> Boolean = WaitingItems::isWaiting): AccessRules.Effective {
        val e = AccessRules.effective(record, AccessRules.DeviceClass.PHONE, today)
        return if (isWaiting(record, waiting)) e.copy(waiting = true) else e
    }

    /** A typed item (no access rules on phones): [AccessRules.NONE], marked when it waits for Pro. */
    fun typed(record: Map<String, JsonValue>, waiting: (String) -> Boolean = WaitingItems::isWaiting): AccessRules.Effective =
        if (isWaiting(record, waiting)) AccessRules.NONE.copy(waiting = true) else AccessRules.NONE

    /** Whether [record] (by its `id`) waits for Pro. */
    fun isWaiting(record: Map<String, JsonValue>, waiting: (String) -> Boolean = WaitingItems::isWaiting): Boolean =
        (record["id"] as? JsonValue.Str)?.v?.let(waiting) == true

    /** Whether autofill (the service, the keyboard chips, the credential provider) may offer and fill [record]. */
    fun mayFill(record: Map<String, JsonValue>, today: String = today()): Boolean = effective(record, today).let { it.autofill && !it.waiting }

    /** What a reveal, a copy or a fill of [record] needs on this phone. */
    enum class Need { NOTHING, OWNER, REFUSED }

    /** A reveal: view-only on phones still reveals (with the owner's check); re-authenticate asks every time. */
    fun reveal(e: AccessRules.Effective): Need = when {
        e.waiting -> Need.REFUSED
        e.reauth || e.phoneView -> Need.OWNER
        else -> Need.NOTHING
    }

    /**
     * A copy of one of the item's secrets: refused when view-only on phones; the owner's check when re-authenticate is on
     * or when copy-once was already used in this unlock ([copiedBefore]).
     */
    fun copy(e: AccessRules.Effective, copiedBefore: Boolean): Need = when {
        e.waiting || e.phoneView -> Need.REFUSED
        e.reauth || (e.copyOnce && copiedBefore) -> Need.OWNER
        else -> Need.NOTHING
    }

    /** A fill chosen in the fill sheet or the credential provider: refused unless [mayFill]; the owner's check when [AccessRules.Effective.reauth]. */
    fun fill(e: AccessRules.Effective, unlockedJustNow: Boolean): Need = when {
        e.waiting || !e.autofill -> Need.REFUSED
        e.reauth && !unlockedJustNow -> Need.OWNER
        else -> Need.NOTHING
    }

    /** Opening the editor, which can show the secrets: the owner's check under the same rules as a reveal (scan A-H3). */
    fun edit(e: AccessRules.Effective): Need = when {
        e.waiting -> Need.REFUSED
        e.reauth || e.phoneView || e.expired || e.unknownRule -> Need.OWNER
        else -> Need.NOTHING
    }

    /**
     * Whether a secret of [record] (password, two-factor code) may be shown or copied from a surface outside the item's
     * detail screen: the long-press menu, the Codes row, the codes widget and the quick settings tile. Those surfaces
     * have no owner check and no copy-once ledger, so any rule that asks for one (re-authenticate, copy once, view
     * only on phones, expired, an unknown rule) keeps the secret in the detail screen only.
     */
    fun mayQuickCopy(record: Map<String, JsonValue>, today: String = today()): Boolean {
        val e = effective(record, today)
        return !(e.waiting || e.reauth || e.copyOnce || e.phoneView || e.expired || e.unknownRule)
    }

    /** Seconds the clipboard keeps a copy-once item's first copy (or the person's shorter setting). */
    const val COPY_ONCE_SECONDS = 10L
}

/** The items copied once in this unlock (copy-once rule). Memory only; cleared at lock. */
class CopyOnceLedger {
    private val copied = HashSet<String>()

    @Synchronized
    fun copiedBefore(id: String): Boolean = id in copied

    @Synchronized
    fun note(id: String) {
        copied.add(id)
    }

    @Synchronized
    fun clear() = copied.clear()
}
