package app.localgatekeys.android.vault

import app.localgatekeys.android.settings.TotpUnlockTime
import app.localgatekeys.core.crypto.Argon2
import app.localgatekeys.core.crypto.Argon2id
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.totp.RecoveryCode
import app.localgatekeys.core.totp.TotpKeys
import app.localgatekeys.core.totp.TotpLock
import app.localgatekeys.core.totp.TotpLockException
import app.localgatekeys.core.totp.TotpLockRecord
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * The recovery code being shown, per scope, until the user dismisses it (process memory only, round 4 L8): a rotation
 * keeps it; "Lock 2FA now" and the vault locking clear it (round 5 N13).
 */
object ShownRecoveryCodes {
    val codes = androidx.compose.runtime.mutableStateMapOf<String, String>()

    fun clear() {
        try {
            codes.clear()
        } catch (e: Exception) {
            // never blocks a lock
        }
    }
}

/** Why an unlock with the 2FA password (or recovery code) did not open the codes. */
class TotpUnlockException(val kind: Kind, val waitSeconds: Long = 0) : Exception(kind.name) {
    enum class Kind { WRONG_PASSWORD, THROTTLED, NOT_ON, RECOVERY_FORMAT, NO_RECOVERY }
}

/**
 * The 2FA lock's unlocked state on this phone (spec 2026-12-02 sections 3 and 8): the unlocked 2FA keys per scope (the
 * personal lock, and each shared collection's share lock by collection id), each with its own unlock moment and the
 * same unlock time. Held in memory only; every lock path wipes the key bytes: a timer running out ([keys] notices it),
 * [lock] ("Lock 2FA now", the app locking: every scope) and [backgrounded] with a timer under one hour.
 *
 * Failed 2FA password and recovery code tries are counted per target key id (round 4): after 5 wrong tries a 30 s
 * wait, doubling, at most 15 min. Only a success on that same key id resets its counter (never enable or rekey). Time is monotonic ([elapsedMillis]), so a wall-clock change never extends an unlock.
 *
 * The throttle survives a restart (D7, the same rule on every platform): each key id's failure count and a wall-clock
 * `lockedUntil` are kept in [store]. Within one process the monotonic clock decides, as before. A key id's record is
 * read once per process, before its first check: the wait left is `lockedUntil - now`, never more than the full wait
 * for that count (a clock set back cannot lengthen it); nothing left means no wait, but the count stays, so the next
 * wrong try waits the next doubled step. No record: a fresh throttle. A record that cannot be read or fails its
 * integrity check counts as [MAX_TRIES] failures with no wait now, and is written again. A success deletes it.
 */
class TotpLockState(
    store: TotpThrottleStore? = null,
    private val wallMillis: () -> Long = { System.currentTimeMillis() },
    /** Last, so `TotpLockState { elapsed }` keeps passing the monotonic clock. */
    private val elapsedMillis: () -> Long = { android.os.SystemClock.elapsedRealtime() },
) {
    private class Entry(val keys: TotpKeys, val unlockedAt: Long, var deadline: Long?)

    private val entries = LinkedHashMap<String, Entry>()
    private class Throttle(var failures: Int = 0, var blockedUntil: Long = 0L)

    /** Guarded by itself (not the state's own lock), so code readers never wait for a throttle record's write. */
    private val throttles = HashMap<String, Throttle>()

    /** Key ids whose stored record was read in this process (or that have none). Guarded by [throttles]. */
    private val loaded = HashSet<String>()

    @Volatile
    private var store: TotpThrottleStore? = store

    /** Keeps the throttle in [store] from now on (the app calls this once at start, before any try). */
    fun persistTo(store: TotpThrottleStore) {
        synchronized(throttles) {
            this.store = store
            loaded.clear()
            loaded.addAll(throttles.keys) // a count already in memory is newer than anything stored
        }
    }

    // The "same as the app password" check (round 2): its own counter, which no success resets.
    private var masterChecks = 0
    private var masterBlockedUntil = 0L

    private val _unlocked = MutableStateFlow(false)
    private val _availabilityVersion = MutableStateFlow(0L)

    /** True while any 2FA key is unlocked (refreshed whenever keys are read, so an expiry shows on the next tick). */
    val unlocked: StateFlow<Boolean> = _unlocked.asStateFlow()

    /** Changes whenever an unlock, lock, retime, or expiry can change which 2FA codes are available. */
    val availabilityVersion: StateFlow<Long> = _availabilityVersion.asStateFlow()

    /** Drops expired or wiped entries (wiping them). */
    private fun prune() {
        val now = elapsedMillis()
        val gone = entries.filterValues { e -> e.keys.wiped || e.deadline?.let { now >= it } == true }.keys.toList()
        for (k in gone) entries.remove(k)?.keys?.wipe()
        if (gone.isNotEmpty()) _availabilityVersion.value++
        _unlocked.value = entries.isNotEmpty()
    }

    /** The unlocked keys of [scope] (personal by default), or null when locked (an expired unlock is wiped here). */
    @Synchronized
    fun keys(scope: String = PERSONAL): TotpKeys? {
        prune()
        return entries[scope]?.keys
    }

    /** The unlocked keys that hold the key id of [t]'s `lock` (any scope), or null: what every reader opens with. */
    @Synchronized
    fun keysFor(t: Map<String, JsonValue>?): TotpKeys? {
        val lock = TotpLock.lockOf(t) ?: return null
        prune()
        return entries.values.firstOrNull { it.keys.holds(lock.keyId) }?.keys
    }

    /** A copy of the TK for [lock]'s key id from any unlocked scope (caller zeroes it), or null. Never derives. */
    @Synchronized
    fun keyFor(lock: TotpLockRecord): ByteArray? {
        prune()
        for (e in entries.values) e.keys.keyFor(lock)?.let { return it }
        return null
    }

    /** Whether the personal lock's codes are unlocked. */
    val isUnlocked: Boolean get() = keys() != null

    fun isUnlocked(scope: String): Boolean = keys(scope) != null

    /** Seconds until [scope]'s codes lock again; null while locked or when they stay open until the app locks. */
    @Synchronized
    fun remainingSeconds(scope: String = PERSONAL): Long? {
        prune()
        val d = entries[scope]?.deadline ?: return null
        return ((d - elapsedMillis()) + 999) / 1000
    }

    /** Milliseconds until the next unlocked scope expires, or null when every scope stays open until app lock. */
    @Synchronized
    fun nextExpiryDelayMillis(): Long? {
        prune()
        val next = entries.values.mapNotNull { it.deadline }.minOrNull() ?: return null
        return (next - elapsedMillis()).coerceAtLeast(1L)
    }

    /** Makes [keys] [scope]'s keys for [time] (the old ones are wiped). The state owns [keys] from here. */
    @Synchronized
    fun unlock(keys: TotpKeys, time: TotpUnlockTime, scope: String = PERSONAL) {
        val old = entries[scope]
        if (old != null && old.keys !== keys) old.keys.wipe()
        val at = elapsedMillis()
        entries[scope] = Entry(keys, at, if (time == TotpUnlockTime.UNTIL_APP_LOCKS) null else at + time.seconds * 1000)
        _unlocked.value = true
        _availabilityVersion.value++
    }

    /**
     * Unwraps [lock] with [password] (UTF-8 NFC bytes; not kept beyond the keys) and unlocks for [time]. Blocking
     * (Argon2id): call off the main thread. Throws [TotpUnlockException].
     */
    fun unlockWith(lock: TotpLockRecord, password: ByteArray, time: TotpUnlockTime, argon: Argon2id = Argon2.default) {
        val tk = unwrapCounted(lock, password, argon)
        try {
            unlock(TotpKeys(lock.keyId, tk, password), time)
        } finally {
            tk.fill(0)
        }
    }

    /**
     * The TK [lock] wraps (caller zeroes it), with the throttle applied and a wrong password counted. Blocking.
     * Throws [TotpUnlockException]; does not change the unlocked state.
     */
    fun unwrapCounted(lock: TotpLockRecord, password: ByteArray, argon: Argon2id = Argon2.default): ByteArray =
        unwrapAnyCounted(listOf(lock), password, argon).first

    /**
     * Spec section 2: one 2FA password try against each of [locks] (distinct locks of one key id: the password may have
     * been changed on another device) in order. The TK (caller zeroes it) and the lock that opened; one counted failure
     * when none opens. Blocking. Throws [TotpUnlockException].
     */
    fun unwrapAnyCounted(locks: List<TotpLockRecord>, password: ByteArray, argon: Argon2id = Argon2.default): Pair<ByteArray, TotpLockRecord> =
        synchronized(tries) { unwrapAnyCountedLocked(locks, password, argon) }

    /**
     * Counted tries run one at a time: the throttle check, the try and its count are one step, so tries made at the
     * same time never get past the limit together. A separate lock from the state's own, so code readers never wait
     * for a try's Argon2id.
     */
    private val tries = Any()

    private fun unwrapAnyCountedLocked(locks: List<TotpLockRecord>, password: ByteArray, argon: Argon2id): Pair<ByteArray, TotpLockRecord> {
        val keyId = locks.firstOrNull()?.keyId ?: throw TotpUnlockException(TotpUnlockException.Kind.NOT_ON)
        checkThrottle(keyId)
        for (lock in locks.distinct()) {
            val tk = try {
                TotpLock.unwrap(lock, password, argon)
            } catch (e: TotpLockException) {
                continue
            }
            succeeded(lock.keyId)
            return tk to lock
        }
        failed(keyId)
        throw TotpUnlockException(TotpUnlockException.Kind.WRONG_PASSWORD, waitSeconds(keyId))
    }

    /**
     * Section 7: one recovery code try against each of [locks] that has the recovery pair. A malformed code is refused
     * first (RECOVERY_FORMAT: no Argon2, not counted); none with a pair: NO_RECOVERY; a wrong code counts in the one
     * throttle. The TK (caller zeroes it) and the lock that opened. Blocking.
     */
    fun unwrapRecoveryCounted(locks: List<TotpLockRecord>, code: String, argon: Argon2id = Argon2.default): Pair<ByteArray, TotpLockRecord> =
        synchronized(tries) { unwrapRecoveryCountedLocked(locks, code, argon) }

    private fun unwrapRecoveryCountedLocked(locks: List<TotpLockRecord>, code: String, argon: Argon2id): Pair<ByteArray, TotpLockRecord> {
        RecoveryCode.normalize(code) ?: throw TotpUnlockException(TotpUnlockException.Kind.RECOVERY_FORMAT)
        val withPair = locks.distinct().filter { it.hasRecovery }
        if (withPair.isEmpty()) throw TotpUnlockException(TotpUnlockException.Kind.NO_RECOVERY)
        // A recovery code counts for the key id it is tried against.
        val keyId = withPair.first().keyId
        checkThrottle(keyId)
        for (lock in withPair) {
            val tk = try {
                TotpLock.unwrapRecovery(lock, code, argon)
            } catch (e: TotpLockException) {
                continue
            }
            succeeded(lock.keyId)
            return tk to lock
        }
        failed(keyId)
        throw TotpUnlockException(TotpUnlockException.Kind.WRONG_PASSWORD, waitSeconds(keyId))
    }

    /** Throws [TotpUnlockException] THROTTLED while wrong tries against [keyId] must wait. */
    fun checkThrottle(keyId: String) {
        val wait = waitSeconds(keyId)
        if (wait > 0) throw TotpUnlockException(TotpUnlockException.Kind.THROTTLED, wait)
    }

    /**
     * Spec section 2 (round 2): every "same as the app password" check counts here, match or not, and nothing resets
     * it (5 free, then 30 s doubling, at most 15 min). Throws [TotpUnlockException] THROTTLED while it must wait;
     * otherwise counts this check.
     */
    @Synchronized
    fun countMasterCheck() {
        val wait = masterWaitSeconds()
        if (wait > 0) throw TotpUnlockException(TotpUnlockException.Kind.THROTTLED, wait)
        masterChecks++
        val w = fullWaitSeconds(masterChecks)
        if (w > 0) masterBlockedUntil = elapsedMillis() + w * 1000
    }

    /** Seconds before another "same as the app password" check is allowed (0: now). */
    @Synchronized
    fun masterWaitSeconds(): Long {
        val left = masterBlockedUntil - elapsedMillis()
        return if (left <= 0) 0 else (left + 999) / 1000
    }

    private fun succeeded(keyId: String) = synchronized(throttles) {
        throttles.remove(keyId)
        loaded.add(keyId)
        val s = store ?: return@synchronized
        try {
            s.delete(keyId)
        } catch (e: Exception) {
            // Best effort: the stored count only delays a later try; it never opens anything.
        }
    }

    /** Seconds before another try against [keyId] is allowed (0: now); null: the longest wait of any key id seen in this process. */
    fun waitSeconds(keyId: String? = null): Long = synchronized(throttles) {
        val until = if (keyId == null) {
            throttles.values.maxOfOrNull { it.blockedUntil } ?: 0L
        } else {
            load(keyId)
            throttles[keyId]?.blockedUntil ?: 0L
        }
        val left = until - elapsedMillis()
        if (left <= 0) 0 else (left + 999) / 1000
    }

    /** Wrong tries recorded against [keyId] since its last success (for tests and the status line). */
    fun failures(keyId: String): Int = synchronized(throttles) {
        load(keyId)
        throttles[keyId]?.failures ?: 0
    }

    /** Reads [keyId]'s stored record once per process (the rule in the class comment). Holds [throttles]. */
    private fun load(keyId: String) {
        if (!loaded.add(keyId)) return
        val s = store ?: return
        val read = try { s.read(keyId) } catch (e: Exception) { TotpThrottleRead.Damaged }
        when (read) {
            TotpThrottleRead.Missing -> Unit
            TotpThrottleRead.Damaged -> {
                throttles[keyId] = Throttle(MAX_TRIES, 0L)
                persist(keyId, MAX_TRIES, 0L)
            }
            is TotpThrottleRead.Found -> {
                val r = read.record
                val full = fullWaitSeconds(r.failures) * 1000
                val remaining = (r.lockedUntilWallMillis - wallMillis()).coerceAtMost(full)
                throttles[keyId] = Throttle(r.failures, if (remaining > 0) elapsedMillis() + remaining else 0L)
            }
        }
    }

    private fun persist(keyId: String, failures: Int, lockedUntilWall: Long) {
        val s = store ?: return
        try {
            s.write(keyId, TotpThrottleRecord(failures, lockedUntilWall))
        } catch (e: Exception) {
            // Best effort: the throttle in memory still applies to this process.
        }
    }

    private fun failed(keyId: String) = synchronized(throttles) {
        load(keyId)
        val t = throttles.getOrPut(keyId) { Throttle() }
        t.failures++
        val wait = fullWaitSeconds(t.failures)
        if (wait > 0) t.blockedUntil = elapsedMillis() + wait * 1000
        persist(keyId, t.failures, if (wait > 0) wallMillis() + wait * 1000 else 0L)
    }

    /**
     * Re-times every open unlock after the setting changed, each counted from when it was unlocked (as Python): a
     * shorter time that has already run out locks now.
     */
    @Synchronized
    fun retime(time: TotpUnlockTime) {
        prune()
        for (e in entries.values) e.deadline = if (time == TotpUnlockTime.UNTIL_APP_LOCKS) null else e.unlockedAt + time.seconds * 1000
        prune()
        if (entries.isNotEmpty()) _availabilityVersion.value++
    }

    /** "Lock 2FA now", the app locking or another vault opening: wipes every key and any recovery code on screen. */
    @Synchronized
    fun lock() {
        for (e in entries.values) e.keys.wipe()
        entries.clear()
        _unlocked.value = false
        _availabilityVersion.value++
        ShownRecoveryCodes.clear()
    }

    /** Locks one scope (a share's "Lock" on this device). */
    @Synchronized
    fun lock(scope: String) {
        val removed = entries.remove(scope)
        removed?.keys?.wipe()
        _unlocked.value = entries.isNotEmpty()
        if (removed != null) _availabilityVersion.value++
    }

    /** The app went to the background: codes lock again when the timer is under one hour. */
    fun backgrounded(time: TotpUnlockTime) {
        if (time.locksOnBackground) lock()
    }

    override fun toString(): String = "TotpLockState(unlocked=${entries.size})"

    companion object {
        /** The personal lock's scope; a share lock's scope is its collection id. */
        const val PERSONAL = ""
        const val MAX_TRIES = 5
        const val FIRST_WAIT_SECONDS = 30L
        const val MAX_WAIT_SECONDS = 15 * 60L

        /** The full wait after [failures] wrong tries: none before [MAX_TRIES], then 30 s doubling, at most 15 min. */
        fun fullWaitSeconds(failures: Int): Long {
            if (failures < MAX_TRIES) return 0L
            val step = failures - MAX_TRIES
            return (FIRST_WAIT_SECONDS shl step.coerceAtMost(10)).coerceAtMost(MAX_WAIT_SECONDS)
        }

        /** The process-wide state every code reader uses ([TotpState.of], autofill, the widget). */
        @Volatile
        var shared: TotpLockState = TotpLockState()
    }
}
