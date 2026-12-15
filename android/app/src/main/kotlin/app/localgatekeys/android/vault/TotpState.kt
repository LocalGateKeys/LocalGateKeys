package app.localgatekeys.android.vault

import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.totp.Totp
import app.localgatekeys.core.totp.TotpLock
import app.localgatekeys.core.totp.TotpSecret

/** The current two-factor code of an item and how long it lasts. */
data class TotpState(val code: String, val period: Int, val secondsRemaining: Int) {
    val fractionRemaining: Double get() = secondsRemaining.toDouble() / period

    /** Never shows the code. */
    override fun toString(): String = "TotpState(period=$period, secondsRemaining=$secondsRemaining)"

    companion object {
        /** The plain secret of [t]: as stored, or unsealed with the unlocked key of its key id (personal or a share lock: section 8); null when none or locked. */
        fun secretOf(t: Map<String, JsonValue>, lock: TotpLockState = TotpLockState.shared): String? =
            when (val s = TotpLock.secretOf(t, if (TotpLock.isSealed(t)) lock.keysFor(t) else null)) {
                is TotpSecret.Plain -> s.secret
                else -> null
            }

        /** The record has a 2FA secret behind the 2FA lock that [lock] cannot open now ("2FA locked", Unlock). */
        fun isLocked(record: Map<String, JsonValue>, lock: TotpLockState = TotpLockState.shared): Boolean {
            val t = setupOf(record) ?: return false
            return TotpLock.isSealed(t) && secretOf(t, lock) == null
        }

        /**
         * A record's 2FA setup: a login's record-level `totp`, an `app_login` item's `payload.totp`. The one place
         * that knows where each kind keeps it.
         */
        fun setupOf(record: Map<String, JsonValue>): Map<String, JsonValue>? {
            if ((record["kind"] as? JsonValue.Str)?.v == "app_login") {
                return ((record["payload"] as? JsonValue.Obj)?.fields?.get("totp") as? JsonValue.Obj)?.fields
            }
            return (record["totp"] as? JsonValue.Obj)?.fields
        }

        /**
         * From `record.totp` {secret, algorithm (SHA1), digits (6), period (30)} at [now] (Unix seconds); null when the
         * item has none or the secret or settings do not give a code.
         */
        fun of(item: VaultItem, now: Long, lock: TotpLockState = TotpLockState.shared): TotpState? = of(item.record, now, lock)

        /** [of] for a bare record. A 2FA-locked secret gives a code only while [lock] is unlocked. */
        fun of(record: Map<String, JsonValue>, now: Long, lock: TotpLockState = TotpLockState.shared): TotpState? {
            val t = setupOf(record) ?: return null
            val secret = secretOf(t, lock) ?: return null
            val algorithm = t["algorithm"].stringOrNull() ?: "SHA1"
            val digits = (t["digits"] as? JsonValue.Int)?.v ?: 6L
            val period = (t["period"] as? JsonValue.Int)?.v ?: 30L
            if (digits !in 1..64 || period !in 1..86_400) return null
            return try {
                val code = Totp.code(secret, algorithm, digits.toInt(), period.toInt(), now)
                TotpState(code, period.toInt(), (period - now % period).toInt())
            } catch (_: Exception) {
                null
            }
        }
    }
}
