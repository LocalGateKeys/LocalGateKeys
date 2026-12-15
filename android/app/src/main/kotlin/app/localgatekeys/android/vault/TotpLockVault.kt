package app.localgatekeys.android.vault

import app.localgatekeys.android.collections.CollectionsModel
import app.localgatekeys.android.settings.TotpUnlockTime
import app.localgatekeys.android.trash.LocalData
import app.localgatekeys.android.trash.LocalDataHosting
import app.localgatekeys.core.crypto.AppPasswordRecord
import app.localgatekeys.core.crypto.Argon2
import app.localgatekeys.core.crypto.Argon2id
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.RandomSource
import app.localgatekeys.core.primitives.UnixClock
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.Normalise
import app.localgatekeys.core.records.Wrapper
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.totp.RecoveryCode
import app.localgatekeys.core.totp.TotpKeys
import app.localgatekeys.core.totp.TotpLock
import app.localgatekeys.core.totp.TotpLockException
import app.localgatekeys.core.totp.TotpLockRecord

/** Why a 2FA lock change was refused. Never carries a password, a recovery code or a secret. */
class TotpLockVaultException(
    val kind: Kind,
    val waitSeconds: Long = 0,
    /** LOCKED: every lock whose key is needed and not unlocked, in the order to ask for them (never a secret). */
    val needs: List<TotpScope> = emptyList(),
) : Exception(kind.name) {
    enum class Kind {
        TOO_SHORT, MISMATCH, SAME_AS_MASTER, ALREADY_ON, NOT_ON, WRONG_PASSWORD, THROTTLED, LOCKED, SAVE_FAILED,
        /** A typed recovery code that is not 25 letters of the code alphabet (not counted as a try). */
        RECOVERY_FORMAT,
        /** The lock has no recovery code (an older lock): create one while unlocked. */
        NO_RECOVERY,
        /** Only the owner of a shared collection manages its share lock. */
        NOT_OWNER,
        /**
         * Round 4: a TOTP item under a share lock may be in only one shared collection (`totp_share_multi`); nothing
         * changed.
         */
        SHARE_MULTI,
    }
}

/** A per-record rewrite: (live record id, or null for a trash/history copy; the record) -> the rewrite of its dict. */
private typealias RewriteFor = (String?, Map<String, JsonValue>) -> ((Map<String, JsonValue>) -> Map<String, JsonValue>?)

/** The 2FA lock as Settings shows it (spec section 5 `totp_lock_status`). */
data class TotpLockStatus(
    val enabled: Boolean,
    val unlocked: Boolean,
    val time: TotpUnlockTime,
    /** Seconds until codes lock again; null while locked or "until the app locks". */
    val remaining: Long?,
    /** Sealed secrets with more than one key id (a concurrent turn-on on two devices). */
    val mixed: Boolean,
    /** Personal logins whose 2FA secret is sealed. */
    val sealed: Int,
    /** Shared items with a plain 2FA secret whose collection has no share lock (spec section 8 `shared_plain`). */
    val sharedPlain: Int = 0,
    /** Shared items sealed under their collection's share lock. */
    val sharedLocked: Int = 0,
    /** Whether the current lock carries a recovery code (section 7). */
    val recovery: Boolean = false,
)

/** One shared collection's share lock as its share screen shows it (spec section 8). */
data class TotpShareLockStatus(
    val collectionId: String,
    val name: String?,
    val owner: Boolean,
    val enabled: Boolean,
    val unlocked: Boolean,
    val remaining: Long?,
    /** Items of this collection sealed under its share lock. */
    val sealed: Int,
    /** Items of this collection with a plain 2FA secret (no share lock yet, or saved plain elsewhere). */
    val plain: Int,
    val recovery: Boolean,
)

/** Turn-on's result: the recovery code to show once, and `left_plain`. */
data class TotpEnableResult(val recoveryCode: String, val leftPlain: Int) {
    override fun toString(): String = "TotpEnableResult(leftPlain=$leftPlain)"
}

/**
 * The 2FA lock over one open vault (spec 2026-12-02): on/off derived from the data (section 2), turning it on and off,
 * changing and forgetting the 2FA password, the recovery code (section 7), unlocking, and the shared collections'
 * share locks (section 8). Every rewrite goes through the store in ONE commit with the records re-stamped and
 * normalised (the editor's path, so the change syncs to the other devices); Recently deleted rows and item history
 * (never synced, local data) follow in one local-data save right after, so they never keep a secret in the old form.
 * Blocking (Argon2id, store): call off the main thread.
 *
 * Every action works in one scope ([TotpScope]): personal actions never touch share-governed records and share actions
 * never touch personal ones ([TotpGovernance]). The local prefs (`totp_lock`, and the owner's `totp_share_locks` in
 * the vault's never-synced local data) are the `lock` of a scope with the lock on and no 2FA secret yet.
 * [isMasterPassword] tells whether a typed password opens the vault (a 2FA password must differ).
 */
class TotpLockVault(
    private val store: ItemStore,
    private val local: LocalDataHosting?,
    private val state: TotpLockState,
    private val time: () -> TotpUnlockTime,
    private val clock: UnixClock,
    private val random: RandomSource,
    private val argon: Argon2id = Argon2.default,
    private val isMasterPassword: (ByteArray) -> Boolean = { false },
    private val onLocalEdit: () -> Unit = {},
    /** Runs Argon2 for other key ids after an unlock: never the UI thread (spec section 2, round 2). */
    private val background: (() -> Unit) -> Unit = { work -> Thread(work, "totp-open-other").apply { isDaemon = true }.start() },
) {
    /** The vault's local data (trash, history, prefs) for [regoverning]. */
    internal val localHost: LocalDataHosting? get() = local

    // MARK: status

    /** The local pref, or null. */
    fun pref(): TotpLockRecord? = prefOf(local?.localData)

    /** The owner's share-lock prefs by collection id. */
    fun sharePrefs(): Map<String, TotpLockRecord> = TotpGovernance.sharePrefsOf(local?.localData)

    /** Section 8 over [snap] with this device's prefs. */
    fun governance(snap: StoreSnapshot = store.load()): TotpGovernance = TotpGovernance.of(snap, pref(), sharePrefs())

    fun status(): TotpLockStatus {
        val g = governance()
        val locks = g.sealedLocks(TotpScope.Personal)
        val enabled = g.personalOn
        return TotpLockStatus(
            enabled = enabled, unlocked = enabled && state.isUnlocked, time = time(), remaining = state.remainingSeconds(),
            mixed = locks.map { it.keyId }.toSet().size > 1, sealed = locks.size,
            sharedPlain = g.sharedPlain(), sharedLocked = g.sharedLocked(),
            recovery = enabled && g.personalLock?.hasRecovery == true,
        )
    }

    /** Spec section 2: on when a personal dict is sealed, or there is no personal secret at all and the pref is set. */
    fun isOn(): Boolean = governance().personalOn

    /** The `lock` new personal secrets are sealed with ("Which lock is current", section 2). */
    fun currentLock(snap: StoreSnapshot = store.load()): TotpLockRecord? = governance(snap).personalLock

    /** Shared collection [cid]'s share lock as its share screen shows it. */
    fun shareStatus(cid: String): TotpShareLockStatus {
        val snap = store.load()
        val g = governance(snap)
        val scope = TotpScope.Share(cid)
        val on = g.isOn(scope)
        // Round 4: a pref of a lock turned off elsewhere is dropped (best effort).
        if (cid in g.staleSharePrefs) forgetSharePref(cid)
        return TotpShareLockStatus(
            collectionId = cid, name = TotpGovernance.collectionName(cid, snap), owner = TotpGovernance.isOwner(cid, snap),
            enabled = on, unlocked = on && state.isUnlocked(cid), remaining = state.remainingSeconds(cid),
            sealed = g.sealedLocks(scope).size, plain = g.plainIn(cid, snap), recovery = on && g.lockOf(scope)?.hasRecovery == true,
        )
    }

    fun isOwner(cid: String): Boolean = TotpGovernance.isOwner(cid, store.load())

    /** The scope whose password opens sealed dict [t] (the unlock prompt names its collection). */
    fun unlockScopeFor(t: Map<String, JsonValue>?): TotpScope = governance().scopeOfDict(t)

    fun collectionName(cid: String): String? = TotpGovernance.collectionName(cid, store.load())

    // MARK: unlock / lock

    /**
     * Unlocks personal 2FA codes with [password] for this phone's unlock time. Every distinct lock of the current key
     * id is tried (the password may have been changed on another device); a pref of that key id is replaced by the lock
     * that opened. Blocking (Argon2id).
     */
    fun unlock(password: CharSequence) = unlock(TotpScope.Personal, password)

    /** A member or the owner unlocks shared collection [cid]'s codes (its share lock's password). */
    fun shareUnlock(cid: String, password: CharSequence) = unlock(TotpScope.Share(cid), password)

    /** Unlocks [scope]. */
    fun unlock(scope: TotpScope, password: CharSequence) {
        val snap = store.load()
        val g = governance(snap)
        val (keys, _) = keysFor(g, scope, password)
        state.unlock(keys, time(), scope.stateKey)
        if (scope == TotpScope.Personal) openOthersLater(keys, snap, g)
        val pref = prefFor(scope)
        val current = g.lockOf(scope) ?: g.candidates(scope).firstOrNull()
        if (pref != null && current != null && current != pref) {
            // Round 2: the most common live lock replaces a stale pref, even one that still opens. Best effort: the
            // codes are open either way, and the next unlock does this again.
            try {
                savePref(scope, current)
            } catch (e: TotpLockVaultException) {
                // kept as it was
            }
        }
    }

    /** "Lock 2FA now": every scope. */
    fun lockNow() = state.lock()

    fun shareLockNow(cid: String) = state.lock(cid)

    /**
     * Section 8 (round 5): the live items of shared collection [cid] sealed under its share lock whose key is not
     * unlocked here: what a member's leave removes from this copy (the leave confirmation counts them).
     */
    fun lockedOnLeave(cid: String): Int {
        val snap = store.load()
        val g = governance(snap)
        val scope = TotpScope.Share(cid)
        return snap.records.keys.count { id -> g.scopeOf(id) == scope && TotpLock.isSealed(g.dictOf(id)) && state.keysFor(g.dictOf(id)) == null }
    }

    // MARK: turn on / off / change / forget / recover (personal)

    /**
     * Turn on: a new 2FA key, `lock` and recovery code; every plain personal secret is sealed (a non-Base32 legacy
     * secret as its compact text) and the local pref saved. Codes stay unlocked. Returns the recovery code (shown once)
     * and `left_plain`: personal logins whose secret could not be sealed (not ASCII, too long) and stays plain.
     */
    fun enable(password: CharSequence, confirm: CharSequence): TotpEnableResult = enable(TotpScope.Personal, password, confirm)

    /**
     * Turn off: every sealed personal secret this password opens is stored plain again and the pref dropped. A dict it
     * cannot open (another key id, damaged) is kept as it is. Returns how many were kept.
     */
    fun disable(password: CharSequence): Int = disable(TotpScope.Personal, password)

    /**
     * Change the 2FA password: TK and the recovery pair stay, every `lock` of this key id is rewritten (sealed strings
     * stay); a dict of another key id the old password opens is brought under this key; one it cannot open (or a
     * damaged one) is kept as it is. Returns how many sealed dicts were kept as they were.
     */
    fun change(old: CharSequence, new: CharSequence, confirm: CharSequence): Int = change(TotpScope.Personal, old, new, confirm)

    /** Section 7: forgot the 2FA password, the recovery code sets a new one (the recovery pair is kept). */
    fun recover(code: String, new: CharSequence, confirm: CharSequence): Int = recover(TotpScope.Personal, code, new, confirm)

    /** Section 7: a new recovery code (or a first one for an older lock) while codes are unlocked. Returns it formatted. */
    fun newRecoveryCode(): String = newRecoveryCode(TotpScope.Personal)

    /**
     * "Remove 2FA secrets" (last resort): every secret sealed under the personal key id is dropped and the pref with it.
     * A dict sealed under any other key id (a share key, another device's concurrent enable) is never dropped (round 5
     * N3).
     */
    fun forget() {
        val snap = store.load()
        val g = governance(snap)
        val keyId = g.personalLock?.keyId
        apply(plan(snap, g, TotpScope.Personal, PrefChange(TotpScope.Personal, null)) { t -> if (keyId != null && sealedUnder(t, keyId)) null else t })
        state.lock(TotpLockState.PERSONAL)
    }

    // MARK: share locks (section 8; the owner manages them)

    fun shareEnable(cid: String, password: CharSequence, confirm: CharSequence): TotpEnableResult =
        enable(TotpScope.Share(cid), password, confirm)

    fun shareDisable(cid: String, password: CharSequence): Int = disable(TotpScope.Share(cid), password)

    fun shareChange(cid: String, old: CharSequence, new: CharSequence, confirm: CharSequence): Int =
        change(TotpScope.Share(cid), old, new, confirm)

    fun shareRecover(cid: String, code: String, new: CharSequence, confirm: CharSequence): Int =
        recover(TotpScope.Share(cid), code, new, confirm)

    fun shareNewRecoveryCode(cid: String): String = newRecoveryCode(TotpScope.Share(cid))

    /**
     * Seals the plain secrets left in a locked shared collection (an item saved plain on an older app) under its share
     * lock: the share must be unlocked. Returns how many stay plain.
     */
    fun shareSealPlain(cid: String): Int {
        val scope = TotpScope.Share(cid)
        val snap = store.load()
        val g = governance(snap)
        requireOwner(scope, snap)
        val lock = g.lockOf(scope) ?: throw TotpLockVaultException(TotpLockVaultException.Kind.NOT_ON)
        val tk = state.keyFor(lock) ?: throw TotpLockVaultException(TotpLockVaultException.Kind.LOCKED)
        try {
            val p = plan(snap, g, scope, null) { t -> TotpLock.sealDict(t, tk, lock, random, strict = false) }
            apply(p)
            return p.plainLeft
        } finally {
            tk.fill(0)
        }
    }

    // MARK: editor

    /**
     * A new or changed personal 2FA setup [t] as it must be stored: sealed with the current lock while the personal
     * lock is on (needs codes unlocked: [TotpLockVaultException] LOCKED otherwise), as it is when off or already sealed.
     * Shared records are sealed by [regovern] after the save.
     */
    fun sealForSave(t: Map<String, JsonValue>, previous: Map<String, JsonValue>? = null): Map<String, JsonValue> =
        sealForSave(t, store.load(), pref(), state, previous, random)

    /** [TotpLockVault.regovern] with this vault's prefs. */
    fun regovern(change: StoreChange, snap: StoreSnapshot, itemIds: Collection<String>, now: Long): StoreChange =
        regovern(change, snap, itemIds, now, state, pref(), sharePrefs(), random)

    // MARK: scoped actions

    private fun prefFor(scope: TotpScope): TotpLockRecord? = when (scope) {
        TotpScope.Personal -> pref()
        is TotpScope.Share -> sharePrefs()[scope.collectionId]
    }

    private fun requireOwner(scope: TotpScope, snap: StoreSnapshot) {
        if (scope !is TotpScope.Share) return
        val cid = scope.collectionId
        if (cid !in CollectionsModel.sharedCollectionIds(snap) || !TotpGovernance.isOwner(cid, snap)) {
            throw TotpLockVaultException(TotpLockVaultException.Kind.NOT_OWNER)
        }
    }

    private fun enable(scope: TotpScope, password: CharSequence, confirm: CharSequence): TotpEnableResult {
        checkNew(password, confirm)
        val snap = store.load()
        val prefs = sharePrefs()
        val g = TotpGovernance.of(snap, pref(), prefs)
        requireOwner(scope, snap)
        if (g.isOn(scope)) throw TotpLockVaultException(TotpLockVaultException.Kind.ALREADY_ON)
        if (scope is TotpScope.Share) {
            // Round 4: a TOTP item in this collection and another shared one could not be opened by the other's members.
            val multi = snap.records.keys.any { id -> g.hasTotp(id) && scope.collectionId in g.sharedSetOf(id) && g.sharedSetOf(id).size > 1 }
            if (multi) throw TotpLockVaultException(TotpLockVaultException.Kind.SHARE_MULTI)
        }
        val pw = AppPasswordRecord.passwordBytes(password)
        try {
            notMaster(pw)
            val created = TotpLock.create(pw, random, argon)
            val keys = created.keys
            val lock = created.lock
            val tk = keys.primary()!!
            try {
                // The governance once this lock is on: which records it takes over.
                val after = when (scope) {
                    TotpScope.Personal -> g
                    is TotpScope.Share -> TotpGovernance.of(snap, pref(), prefs + (scope.collectionId to lock), withLock = mapOf(scope.collectionId to lock))
                }
                // A record sealed under another lock (personal, moved in earlier) must be opened first.
                for (t in after.dicts(scope)) {
                    if (TotpLock.isSealed(t) && state.keysFor(t) == null) throw TotpLockVaultException(TotpLockVaultException.Kind.LOCKED)
                }
                val p = plan(snap, after, scope, PrefChange(scope, lock)) { t ->
                    val open = if (TotpLock.isSealed(t)) {
                        val k = state.keysFor(t) ?: return@plan t
                        try {
                            TotpLock.unsealDict(t, k)
                        } catch (e: TotpLockException) {
                            return@plan t
                        }
                    } else {
                        t
                    }
                    TotpLock.sealDict(open, tk, lock, random, strict = false)
                }
                apply(p)
                state.unlock(keys, time(), scope.stateKey)
                return TotpEnableResult(created.recoveryCode, p.plainLeft)
            } catch (e: Exception) {
                keys.wipe()
                throw e
            } finally {
                tk.fill(0)
            }
        } finally {
            pw.fill(0)
        }
    }

    private fun disable(scope: TotpScope, password: CharSequence): Int {
        val snap = store.load()
        val g = governance(snap)
        requireOwner(scope, snap)
        if (!g.isOn(scope)) throw TotpLockVaultException(TotpLockVaultException.Kind.NOT_ON)
        val (keys, _) = keysFor(g, scope, password)
        try {
            if (scope == TotpScope.Personal) openOthersNow(keys, snap, g)
            // Section 8: a share lock turned off re-stores each item under the lock that governs it afterwards (a
            // higher-id collection with a current share lock) when that key is unlocked, else plain; live records,
            // trash and history copies alike.
            val after = (scope as? TotpScope.Share)?.let {
                TotpGovernance.of(snap, pref(), sharePrefs() - it.collectionId, noLock = setOf(it.collectionId))
            }
            val targetKeys = HashSet<String>()
            fun restore(target: TotpLockRecord?): (Map<String, JsonValue>) -> Map<String, JsonValue>? = { t ->
                val open = openOrKeep(t, keys)
                if (target == null || (open === t && TotpLock.isSealed(t))) {
                    open
                } else {
                    val tk = state.keyFor(target)
                    if (tk == null) {
                        open
                    } else {
                        try {
                            targetKeys.add(target.keyId)
                            TotpLock.sealDict(open, tk, target, random, strict = false)
                        } finally {
                            tk.fill(0)
                        }
                    }
                }
            }
            val fFor: RewriteFor? = after?.let { a ->
                { id, record -> restore(a.lockOf(if (id != null) a.scopeOf(id) else a.scopeOfCopy(record))) }
            }
            val p = plan(snap, g, scope, PrefChange(scope, null), fFor) { t -> openOrKeep(t, keys) }
            apply(p)
            // L6: only a successful turn off locks the scope.
            state.lock(scope.stateKey)
            // `left_sealed`: the scope's items still sealed under a key other than the lock that now governs them.
            return p.sealedNotUnder(targetKeys)
        } finally {
            keys.wipe()
        }
    }

    private fun change(scope: TotpScope, old: CharSequence, new: CharSequence, confirm: CharSequence): Int {
        checkNew(new, confirm)
        val snap = store.load()
        val g = governance(snap)
        requireOwner(scope, snap)
        if (!g.isOn(scope)) throw TotpLockVaultException(TotpLockVaultException.Kind.NOT_ON)
        // Round 2: the old 2FA password is verified first, then the "same as the app password" check runs.
        val (keys, lock) = keysFor(g, scope, old)
        val tk = keys.primary()!!
        try {
            return rekey(scope, snap, g, keys, tk, lock, new)
        } finally {
            tk.fill(0)
            keys.wipe()
        }
    }

    private fun recover(scope: TotpScope, code: String, new: CharSequence, confirm: CharSequence): Int {
        checkNew(new, confirm)
        val snap = store.load()
        val g = governance(snap)
        requireOwner(scope, snap)
        if (!g.isOn(scope)) throw TotpLockVaultException(TotpLockVaultException.Kind.NOT_ON)
        val candidates = g.candidates(scope)
        if (candidates.isEmpty()) throw TotpLockVaultException(TotpLockVaultException.Kind.NOT_ON)
        val (tk, opened) = try {
            state.unwrapRecoveryCounted(candidates, code, argon)
        } catch (e: TotpUnlockException) {
            throw mapped(e)
        }
        val keys = TotpKeys(opened.keyId, tk, null)
        try {
            return rekey(scope, snap, g, keys, tk, opened, new)
        } finally {
            tk.fill(0)
            keys.wipe()
        }
    }

    /**
     * Change and recover: a new password `lock` for [tk] (keeping [lock]'s recovery pair); every dict of [scope] that
     * opens under [tk] gets it, one of another key id [keys] opens is brought under this key, others are kept. Codes
     * of [scope] end unlocked with the new password. Returns how many sealed dicts were kept as they were.
     */
    private fun rekey(scope: TotpScope, snap: StoreSnapshot, g: TotpGovernance, keys: TotpKeys, tk: ByteArray, lock: TotpLockRecord, new: CharSequence): Int {
        val pw = AppPasswordRecord.passwordBytes(new)
        try {
            notMaster(pw)
            val newLock = TotpLock.lockFor(tk, lock.keyId, pw, random, argon, keep = lock)
            // Round 4 L4: only dicts of this key id that really open under the TK get the new lock; other key ids (a
            // concurrent enable) are kept separate, never merged into this key.
            val p = plan(snap, g, scope, PrefChange(scope, newLock)) { t ->
                if (TotpLock.isSealed(t) && TotpLock.lockOf(t)?.keyId == lock.keyId && opens(t, tk)) TotpLock.relockDict(t, newLock) else t
            }
            apply(p)
            val fresh = TotpKeys(lock.keyId, tk, pw)
            state.unlock(fresh, time(), scope.stateKey)
            if (scope == TotpScope.Personal) openOthersLater(fresh, store.load(), g)
            return p.sealedOtherThan(newLock)
        } finally {
            pw.fill(0)
        }
    }

    private fun newRecoveryCode(scope: TotpScope): String {
        val snap = store.load()
        val g = governance(snap)
        requireOwner(scope, snap)
        val lock = g.lockOf(scope) ?: throw TotpLockVaultException(TotpLockVaultException.Kind.NOT_ON)
        if (!state.isUnlocked(scope.stateKey)) throw TotpLockVaultException(TotpLockVaultException.Kind.LOCKED)
        val tk = state.keyFor(lock) ?: throw TotpLockVaultException(TotpLockVaultException.Kind.LOCKED)
        try {
            val code = RecoveryCode.generate(random)
            val newLock = TotpLock.withNewRecovery(lock, tk, code, random, argon)
            // Every lock of this key id is rewritten, so the old code opens none of them.
            val p = plan(snap, g, scope, PrefChange(scope, newLock)) { t ->
                if (TotpLock.isSealed(t) && TotpLock.lockOf(t)?.keyId == lock.keyId && opens(t, tk)) TotpLock.relockDict(t, newLock) else t
            }
            apply(p)
            return code
        } finally {
            tk.fill(0)
        }
    }

    // MARK: internals

    private fun checkNew(password: CharSequence, confirm: CharSequence) {
        // Unicode scalar values after NFC (round 4 L10), never UTF-16 units or grapheme clusters.
        val nfc = java.text.Normalizer.normalize(password, java.text.Normalizer.Form.NFC)
        if (nfc.codePointCount(0, nfc.length) < TotpLock.MIN_PASSWORD) throw TotpLockVaultException(TotpLockVaultException.Kind.TOO_SHORT)
        if (password.toString() != confirm.toString()) throw TotpLockVaultException(TotpLockVaultException.Kind.MISMATCH)
    }

    /**
     * Section 2 (round 2): the "same as the app password" check always counts in its own throttle, which no success
     * resets; THROTTLED while it must wait.
     */
    private fun notMaster(pw: ByteArray) {
        try {
            state.countMasterCheck()
        } catch (e: TotpUnlockException) {
            throw mapped(e)
        }
        if (isMasterPassword(pw)) {
            throw TotpLockVaultException(TotpLockVaultException.Kind.SAME_AS_MASTER, state.masterWaitSeconds())
        }
    }

    /**
     * Every distinct personal `lock` in live records, Recently deleted and item history whose key id [keys] could still
     * open (share locks' key ids are never tried with the personal password).
     */
    private fun otherLocks(keys: TotpKeys, snap: StoreSnapshot, g: TotpGovernance): List<TotpLockRecord> {
        val shareKeyIds = g.shareLocks.values.map { it.keyId }.toSet()
        val found = LinkedHashSet<TotpLockRecord>()
        val collect: (Map<String, JsonValue>) -> Map<String, JsonValue>? = { t ->
            TotpLock.lockOf(t)?.let { if (TotpLock.isSealed(t) && it.keyId !in shareKeyIds && keys.needsOpen(it)) found.add(it) }
            t
        }
        for (w in snap.records.values) {
            val r = ((w as? JsonValue.Obj)?.fields?.get("record") as? JsonValue.Obj)?.fields ?: continue
            TotpLock.mapRecord(r, collect)
        }
        local?.localData?.let { data ->
            for (row in data.trash) {
                try {
                    TotpLock.mapAny(row.record(), collect)
                } catch (e: Exception) {
                    // an unreadable row is skipped
                }
            }
            for (row in data.itemHistory) {
                ((row as? JsonValue.Obj)?.fields?.get("record") as? JsonValue.Obj)?.let { TotpLock.mapRecord(it.fields, collect) }
            }
        }
        return found.toList()
    }

    /** Opens other key ids now (turn off, change: already off the UI thread). */
    private fun openOthersNow(keys: TotpKeys, snap: StoreSnapshot, g: TotpGovernance) {
        for (l in otherLocks(keys, snap, g)) keys.openOther(l, argon)
    }

    /** Opens other key ids in a background task after an unlock; a wipe meanwhile drops the results. */
    private fun openOthersLater(keys: TotpKeys, snap: StoreSnapshot, g: TotpGovernance) {
        val locks = otherLocks(keys, snap, g)
        if (locks.isEmpty()) return
        background {
            for (l in locks) keys.openOther(l, argon)
        }
    }

    /**
     * Unlocked keys of [scope] (the caller wipes them) and the lock that opened, trying every distinct lock of the
     * current key id with [password]; wrong password: WRONG_PASSWORD (one counted, throttled try).
     */
    private fun keysFor(g: TotpGovernance, scope: TotpScope, password: CharSequence): Pair<TotpKeys, TotpLockRecord> {
        val candidates = g.candidates(scope)
        if (candidates.isEmpty()) throw TotpLockVaultException(TotpLockVaultException.Kind.NOT_ON)
        val pw = AppPasswordRecord.passwordBytes(password)
        try {
            val (tk, opened) = state.unwrapAnyCounted(candidates, pw, argon)
            try {
                return TotpKeys(opened.keyId, tk, pw) to opened
            } finally {
                tk.fill(0)
            }
        } catch (e: TotpUnlockException) {
            throw mapped(e)
        } finally {
            pw.fill(0)
        }
    }

    private fun mapped(e: TotpUnlockException): TotpLockVaultException = when (e.kind) {
        TotpUnlockException.Kind.THROTTLED -> TotpLockVaultException(TotpLockVaultException.Kind.THROTTLED, e.waitSeconds)
        TotpUnlockException.Kind.RECOVERY_FORMAT -> TotpLockVaultException(TotpLockVaultException.Kind.RECOVERY_FORMAT)
        TotpUnlockException.Kind.NO_RECOVERY -> TotpLockVaultException(TotpLockVaultException.Kind.NO_RECOVERY)
        TotpUnlockException.Kind.NOT_ON -> TotpLockVaultException(TotpLockVaultException.Kind.NOT_ON)
        TotpUnlockException.Kind.WRONG_PASSWORD -> TotpLockVaultException(TotpLockVaultException.Kind.WRONG_PASSWORD, e.waitSeconds)
    }

    /** [t] unsealed with [keys], or [t] itself when it cannot be opened (another key id, damaged). */
    private fun openOrKeep(t: Map<String, JsonValue>, keys: TotpKeys): Map<String, JsonValue> {
        if (!TotpLock.isSealed(t)) return t
        return try {
            TotpLock.unsealDict(t, keys)
        } catch (e: Exception) {
            t
        }
    }

    private fun opens(t: Map<String, JsonValue>, tk: ByteArray): Boolean = try {
        TotpLock.unseal((t["sealed"] as? JsonValue.Str)?.v.orEmpty(), tk)
        true
    } catch (e: Exception) {
        false
    }

    /** Sets ([lock]) or clears (null) [scope]'s local pref. */
    private class PrefChange(val scope: TotpScope, val lock: TotpLockRecord?)

    /** A computed rewrite: nothing is written until [apply]. */
    private class Plan(
        val change: StoreChange?,
        val localData: LocalData?,
        val f: (Map<String, JsonValue>) -> Map<String, JsonValue>?,
        val fFor: RewriteFor?,
        val g: TotpGovernance,
        val scope: TotpScope,
        /** The live records of the scope. */
        private val ids: List<String>,
        private val after: StoreSnapshot,
    ) {
        private fun dicts(): List<Map<String, JsonValue>> = ids.mapNotNull { id ->
            ((after.records[id] as? JsonValue.Obj)?.fields?.get("record") as? JsonValue.Obj)?.fields?.let { TotpLock.totpOf(it) }
        }

        /** `left_plain`: the scope's live dicts that still hold a plain secret. */
        val plainLeft: Int get() = dicts().count { !TotpLock.isSealed(it) && ((it["secret"] as? JsonValue.Str)?.v ?: "").isNotEmpty() }

        /** `left_sealed`: the scope's live dicts still sealed. */
        val sealedLeft: Int get() = dicts().count { TotpLock.isSealed(it) }

        fun sealedOtherThan(lock: TotpLockRecord): Int = dicts().count { TotpLock.isSealed(it) && TotpLock.lockOf(it) != lock }

        fun sealedNotUnder(keyIds: Set<String>): Int = dicts().count { TotpLock.isSealed(it) && TotpLock.lockOf(it)?.keyId !in keyIds }
    }

    /**
     * Section 2 "Robust rewrites": applies [f] to every `totp` dict governed by [scope] ([g]) in live records
     * (re-stamped `max(now, old + 1)` and normalised, view-only shared items left alone), Recently deleted rows and item
     * history (by their own `collection_ids`), and sets or clears the scope's pref. Everything is computed here, before
     * anything is written, so a failure changes nothing.
     */
    private fun plan(
        snap: StoreSnapshot,
        g: TotpGovernance,
        scope: TotpScope,
        pref: PrefChange?,
        /** Per record (live: its id; a copy: null) the rewrite to use instead of [f]. */
        fFor: RewriteFor? = null,
        f: (Map<String, JsonValue>) -> Map<String, JsonValue>?,
    ): Plan {
        try {
            val now = clock.now
            val records = LinkedHashMap(snap.records)
            val ids = ArrayList<String>()
            var changed = false
            for ((id, wrapper) in snap.records) {
                val w = (wrapper as? JsonValue.Obj)?.fields ?: continue
                val ns = (w["ns"] as? JsonValue.Str)?.v?.let { Namespace.fromWire(it) } ?: continue
                if (ns != Namespace.ENTRY && ns != Namespace.ITEM) continue
                val record = (w["record"] as? JsonValue.Obj)?.fields ?: continue
                if (g.scopeOf(id) != scope) continue
                ids.add(id)
                val mapped = TotpLock.mapRecord(record, fFor?.invoke(id, record) ?: f)
                if (mapped === record) continue
                if (CollectionsModel.itemIsReadOnly(id, snap)) continue
                val stamped = LinkedHashMap(mapped)
                stamped["updated_at"] = JsonValue.Int(bumped(record, now))
                records[id] = Wrapper.make(ns, Normalise.normalForm(ns, JsonValue.Obj(stamped)))
                changed = true
            }
            val change = if (changed) StoreChange(snap.revision, records, snap.meta, snap.sync) else null
            val data = local?.localData
            val newData = data?.let { mappedLocal(it, f, g, scope, pref, fFor) }?.takeIf { it != data }
            return Plan(change, newData, f, fFor, g, scope, ids, if (change != null) snap.copy(records = records) else snap)
        } catch (e: TotpLockVaultException) {
            throw e
        } catch (e: Exception) {
            throw TotpLockVaultException(TotpLockVaultException.Kind.SAVE_FAILED)
        }
    }

    /** [data] with the trash rows and item history copies of [scope] mapped by [f] and the pref set or cleared. */
    private fun mappedLocal(
        data: LocalData,
        f: (Map<String, JsonValue>) -> Map<String, JsonValue>?,
        g: TotpGovernance,
        scope: TotpScope,
        pref: PrefChange?,
        fFor: RewriteFor? = null,
    ): LocalData {
        val keep: (Map<String, JsonValue>) -> Map<String, JsonValue>? = { it }
        fun pick(record: Map<String, JsonValue>?) =
            if (g.scopeOfCopy(record) != scope) keep else record?.let { fFor?.invoke(null, it) } ?: f
        val trash = data.trash.map { row ->
            val v = try { row.record() } catch (e: Exception) { return@map row }
            val m = TotpLock.mapAny(v, pick((v as? JsonValue.Obj)?.fields))
            if (m === v) row else LocalData.TrashRow.of(m, row.deletedAt)
        }
        val history = data.itemHistory.map { row ->
            val o = (row as? JsonValue.Obj)?.fields ?: return@map row
            val rec = o["record"] as? JsonValue.Obj ?: return@map row
            val m = TotpLock.mapRecord(rec.fields, pick(rec.fields))
            if (m === rec.fields) row else JsonValue.Obj(LinkedHashMap(o).apply { put("record", JsonValue.Obj(m)) })
        }
        val extra = if (pref == null) data.extra else withPref(data.extra, pref.scope, pref.lock)
        if (trash == data.trash && history == data.itemHistory && extra == data.extra) return data
        return data.copy(trash = trash, extra = extra).withItemHistory(history)
    }

    private fun withPref(extra: Map<String, JsonValue>, scope: TotpScope, lock: TotpLockRecord?): Map<String, JsonValue> = when (scope) {
        TotpScope.Personal -> if (lock == null) extra - PREF else extra + (PREF to lock.toJson())
        is TotpScope.Share -> {
            val old = (extra[TotpGovernance.SHARE_PREFS] as? JsonValue.Obj)?.fields.orEmpty()
            val next = if (lock == null) old - scope.collectionId else old + (scope.collectionId to lock.toJson())
            if (next.isEmpty()) extra - TotpGovernance.SHARE_PREFS else extra + (TotpGovernance.SHARE_PREFS to JsonValue.Obj(LinkedHashMap(next)))
        }
    }

    /**
     * Writes a computed [plan]: local data (pref, trash, history) first, then the records in one store commit. The
     * commit's own history rows (the replaced versions) are mapped once more afterwards, best effort.
     */
    private fun apply(plan: Plan) {
        val host = local
        val before = host?.localData
        plan.localData?.let { d ->
            try {
                host?.commitLocalData(d)
            } catch (e: Exception) {
                throw TotpLockVaultException(TotpLockVaultException.Kind.SAVE_FAILED)
            }
        }
        val change = plan.change ?: return
        try {
            store.commit(change)
        } catch (e: Exception) {
            // Nothing changed: the local data goes back as it was.
            if (plan.localData != null && before != null) {
                try {
                    host.commitLocalData(before)
                } catch (e2: Exception) {
                    // best effort
                }
            }
            throw TotpLockVaultException(TotpLockVaultException.Kind.SAVE_FAILED)
        }
        onLocalEdit()
        val data = host?.localData ?: return
        try {
            val again = mappedLocal(data, plan.f, plan.g, plan.scope, null, plan.fFor)
            if (again != data) host.commitLocalData(again)
        } catch (e: Exception) {
            // The records are written; a later rewrite maps the rest.
        }
    }

    /** Drops the owner's share-lock pref of [cid] (the collection is no longer shared). Best effort. */
    fun forgetSharePref(cid: String) {
        try {
            savePref(TotpScope.Share(cid), null)
        } catch (e: TotpLockVaultException) {
            // kept; a pref of a collection that is not shared governs nothing
        }
    }

    private fun savePref(scope: TotpScope, lock: TotpLockRecord?) {
        val host = local ?: return
        val data = host.localData ?: return
        val extra = withPref(data.extra, scope, lock)
        if (extra == data.extra) return
        try {
            host.commitLocalData(data.copy(extra = extra))
        } catch (e: Exception) {
            throw TotpLockVaultException(TotpLockVaultException.Kind.SAVE_FAILED)
        }
    }

    override fun toString(): String = "TotpLockVault"

    companion object {
        /**
         * The open vault's 2FA lock (set by the shell while a vault is open, null while locked): what the code readers'
         * Unlock buttons, the editor and received items use. Process-wide like [TotpLockState.shared].
         */
        @Volatile
        var current: TotpLockVault? = null

        /** The local pref's key in the vault's local data (the desktop's `preferences.totp_lock`). */
        const val PREF = TotpGovernance.PREF

        fun prefOf(data: LocalData?): TotpLockRecord? = TotpGovernance.prefOf(data)

        /** `updated_at` for a rewrite: `max(now, old + 1)` so it wins over older copies (section 2). */
        internal fun bumped(record: Map<String, JsonValue>, now: Long): Long =
            maxOf(now, ((record["updated_at"] as? JsonValue.Int)?.v ?: 0L) + 1)

        /**
         * Section 8 "Sharing a collection" and "Stop sharing (owner) / a collection stops being shared": [store] with
         * every commit that changes which collections are shared re-storing, in the same save, each record (live, trash
         * and history copies) whose governing lock changes: a personal-sealed item of a collection that becomes shared
         * is stored plain, one sealed under a share that ends goes under the personal lock when on, else plain. Only
         * those records are touched (round 4 M5). A key that is not unlocked fails the commit with LOCKED naming its
         * scope, and a TOTP item a new share would put under a share lock in two shared collections fails it with
         * SHARE_MULTI; nothing changes either way. Only the owner's actions go through here (a member leaving touches no
         * 2FA data).
         */
        fun regoverning(
            store: ItemStore,
            now: () -> Long = { System.currentTimeMillis() / 1000 },
            state: TotpLockState = TotpLockState.shared,
            random: RandomSource = app.localgatekeys.core.primitives.SystemRandomSource(),
            /**
             * A member leaving or forgetting a link (round 5 N5): never refused for 2FA reasons. A record whose keys are
             * not all unlocked loses its sealed 2FA setup on this copy instead (live, trash and history alike).
             */
            dropLocked: Boolean = false,
        ): ItemStore = object : ItemStore {
            override fun load(): StoreSnapshot = store.load()

            override fun commit(change: StoreChange) {
                val vault = current
                val snap = store.load()
                val pref = vault?.pref()
                val prefs = vault?.sharePrefs().orEmpty()
                val before = TotpGovernance.of(snap, pref, prefs)
                val after = TotpGovernance.of(snapAfter(change, snap), pref, prefs)
                for (id in change.records.keys) {
                    if (!snap.records.containsKey(id)) continue
                    checkMulti(id, before, after, grewOnly = true)
                }
                var ids = change.records.keys.filter { id ->
                    snap.records.containsKey(id) && after.hasTotp(id) && governingChanged(before, before.scopeOf(id), after, after.scopeOf(id))
                }
                var base = change
                if (dropLocked) {
                    // A record whose share key is locked loses the sealed setup here; one whose share key is unlocked
                    // but whose new lock's key is not (the personal lock on and locked) is stored plain, and the next
                    // save while unlocked seals it. The rest are re-stored as usual.
                    val lost = ids.filter { id -> !opensHere(id, before, state) }
                    val plain = ids.filter { id -> id !in lost && !targetKeyHere(id, before, after, state) }
                    if (lost.isNotEmpty() || plain.isNotEmpty()) base = withoutTotp(change, lost, now(), opened = plain, state = state)
                    ids = ids - lost.toSet() - plain.toSet()
                }
                val missing = LinkedHashSet<TotpScope>()
                val host = vault?.localHost
                val data = host?.localData
                val newData = data?.let { regovernCopies(it, before, after, state, random, dropLocked) { s -> missing.add(s) } }
                val regoverned = try {
                    if (ids.isEmpty()) base else regovern(base, snap, ids, now(), state, pref, prefs, random)
                } catch (e: TotpLockVaultException) {
                    if (e.kind != TotpLockVaultException.Kind.LOCKED) throw e
                    missing.addAll(e.needs)
                    throw TotpLockVaultException(TotpLockVaultException.Kind.LOCKED, needs = missing.toList())
                }
                if (missing.isNotEmpty()) throw TotpLockVaultException(TotpLockVaultException.Kind.LOCKED, needs = missing.toList())
                // Local copies first, then the records; a failed commit puts the copies back.
                val wroteLocal = newData != null && newData != data
                if (wroteLocal) host!!.commitLocalData(newData!!)
                try {
                    store.commit(regoverned)
                } catch (e: Exception) {
                    if (wroteLocal && data != null) {
                        try {
                            host!!.commitLocalData(data)
                        } catch (e2: Exception) {
                            // best effort
                        }
                    }
                    throw e
                }
                // The commit's own history rows (the replaced versions), best effort.
                try {
                    val d = host?.localData ?: return
                    val again = regovernCopies(d, before, after, state, random, dropLocked) {}
                    if (again != d) host.commitLocalData(again)
                } catch (e: Exception) {
                    // a later rewrite maps the rest
                }
            }
        }

        /** Whether live record [id]'s dict is plain or its key is unlocked here. */
        private fun opensHere(id: String, before: TotpGovernance, state: TotpLockState): Boolean {
            val t = before.dictOf(id) ?: return true
            return !TotpLock.isSealed(t) || state.keysFor(t) != null
        }

        /** Whether the key of the lock that governs live record [id] after the change is unlocked (or none is needed). */
        private fun targetKeyHere(id: String, before: TotpGovernance, after: TotpGovernance, state: TotpLockState): Boolean {
            val t = before.dictOf(id) ?: return true
            val a = after.scopeOf(id)
            val target = if (a == TotpScope.Personal && before.scopeOf(id) is TotpScope.Share) before.lockOf(TotpScope.Personal) else after.lockOf(a)
            if (target == null || TotpLock.lockOf(t)?.keyId == target.keyId) return true
            val tk = state.keyFor(target) ?: return false
            tk.fill(0)
            return true
        }

        /**
         * [change] with the sealed `totp` of each of [ids] removed and each of [opened] stored plain (opened with the
         * keys unlocked in [state]), re-stamped like a local edit.
         */
        private fun withoutTotp(
            change: StoreChange,
            ids: Collection<String>,
            now: Long,
            opened: Collection<String> = emptyList(),
            state: TotpLockState? = null,
        ): StoreChange {
            val records = LinkedHashMap(change.records)
            for (id in ids + opened) {
                val open = id in opened
                val w = (records[id] as? JsonValue.Obj)?.fields ?: continue
                val ns = (w["ns"] as? JsonValue.Str)?.v?.let { Namespace.fromWire(it) } ?: continue
                val record = (w["record"] as? JsonValue.Obj)?.fields ?: continue
                val mapped = TotpLock.mapRecord(record) { t ->
                    when {
                        !TotpLock.isSealed(t) -> t
                        open -> {
                            val keys = state?.keysFor(t)
                            if (keys == null) null else try {
                                TotpLock.unsealDict(t, keys)
                            } catch (e: Exception) {
                                null
                            }
                        }
                        else -> null
                    }
                }
                if (mapped === record) continue
                val stamped = LinkedHashMap(mapped)
                stamped["updated_at"] = JsonValue.Int(bumped(record, now))
                records[id] = Wrapper.make(ns, Normalise.normalForm(ns, JsonValue.Obj(stamped)))
            }
            return change.copy(records = records)
        }

        /** Whether [t] is sealed under key id [keyId] (its sealed string's own key id). */
        internal fun sealedUnder(t: Map<String, JsonValue>, keyId: String): Boolean =
            TotpLock.isSealed(t) && TotpLock.sealedKeyId((t["sealed"] as? JsonValue.Str)?.v.orEmpty()) == keyId

        /** [snap] as [change] leaves it (records and, when replaced, the share groups). */
        private fun snapAfter(change: StoreChange, snap: StoreSnapshot): StoreSnapshot {
            val shares = when (val sh = change.shares) {
                StoreChange.Shares.Keep -> snap.shares
                is StoreChange.Shares.Replace -> sh.value
            }
            return snap.copy(records = change.records, shares = shares)
        }

        private fun governingChanged(before: TotpGovernance, bs: TotpScope?, after: TotpGovernance, a: TotpScope?): Boolean =
            bs != a || before.lockOf(bs)?.keyId != after.lockOf(a)?.keyId

        /**
         * Round 4 "One shared collection per locked code": refuses (SHARE_MULTI) live record [id] when it has a TOTP and
         * is, after the change, in two or more shared collections one of which has a share lock, and the change put it
         * there (its shared collections grew) or, unless [grewOnly], wrote a different TOTP into it.
         */
        private fun checkMulti(id: String, before: TotpGovernance, after: TotpGovernance, grewOnly: Boolean, dict: Map<String, JsonValue>? = null) {
            val set = after.sharedSetOf(id)
            if (set.size < 2 || !TotpLock.hasTotp(dict ?: after.dictOf(id))) return
            if (set.none { it in before.shareLocks || it in after.shareLocks }) return
            val grew = !before.sharedSetOf(id).containsAll(set)
            val wrote = !grewOnly && before.dictOf(id) != (dict ?: after.dictOf(id))
            if (grew || wrote) throw TotpLockVaultException(TotpLockVaultException.Kind.SHARE_MULTI)
        }

        /**
         * Trash and history copies of [data] sealed under a share lock whose governing lock changes from [before] to
         * [after] (by their own `collection_ids`), re-stored under the new one (a copy leaving a share: the personal
         * lock when on, else plain). A key that is not unlocked is reported to [missing] and the copy kept.
         */
        private fun regovernCopies(
            data: LocalData,
            before: TotpGovernance,
            after: TotpGovernance,
            state: TotpLockState,
            random: RandomSource,
            dropLocked: Boolean,
            missing: (TotpScope) -> Unit,
        ): LocalData {
            fun rewrite(record: Map<String, JsonValue>?): ((Map<String, JsonValue>) -> Map<String, JsonValue>?)? {
                val bs = before.scopeOfCopy(record)
                if (bs !is TotpScope.Share) return null
                val a = after.scopeOfCopy(record)
                if (!governingChanged(before, bs, after, a)) return null
                val target = if (a == TotpScope.Personal) before.lockOf(TotpScope.Personal) else after.lockOf(a)
                return rewrite@{ t ->
                    if (!TotpLock.isSealed(t)) {
                        t
                    } else {
                        try {
                            if (dropLocked && state.keysFor(t) == null) return@rewrite null
                            // A member's leave: the new lock's key locked here stores the copy plain (round 5).
                            val tk = if (dropLocked && target != null) state.keyFor(target) else null
                            val reachable = if (dropLocked && target != null && tk == null) null else target
                            tk?.fill(0)
                            var lacking = false
                            val out = governed(t, reachable, true, state, random) { opening ->
                                lacking = true
                                if (!dropLocked) missing(if (opening) bs else (a ?: bs))
                            }
                            if (lacking && dropLocked) null else out
                        } catch (e: Exception) {
                            if (dropLocked) null else t
                        }
                    }
                }
            }
            val trash = data.trash.map { row ->
                val v = try { row.record() } catch (e: Exception) { return@map row }
                val f = rewrite((v as? JsonValue.Obj)?.fields) ?: return@map row
                val m = TotpLock.mapAny(v, f)
                if (m === v) row else LocalData.TrashRow.of(m, row.deletedAt)
            }
            val history = data.itemHistory.map { row ->
                val o = (row as? JsonValue.Obj)?.fields ?: return@map row
                val rec = o["record"] as? JsonValue.Obj ?: return@map row
                val f = rewrite(rec.fields) ?: return@map row
                val m = TotpLock.mapRecord(rec.fields, f)
                if (m === rec.fields) row else JsonValue.Obj(LinkedHashMap(o).apply { put("record", JsonValue.Obj(m)) })
            }
            if (trash == data.trash && history == data.itemHistory) return data
            return data.copy(trash = trash).withItemHistory(history)
        }

        /** Whether live record [itemId] is a shared record (section 8: a typed item in a shared collection). */
        fun isSharedRecord(itemId: String, snap: StoreSnapshot): Boolean =
            TotpGovernance.of(snap, null, emptyMap()).scopeOf(itemId) != TotpScope.Personal

        /** Shared items with a plain 2FA secret whose collection has no share lock (the settings line). */
        fun sharedPlain(snap: StoreSnapshot): Int = TotpGovernance.of(snap, null, emptyMap()).sharedPlain()

        /**
         * Spec sections 2 and 8: after [change] (a collection move or a save over [snap]), every item of [itemIds] is
         * brought under the lock that now governs it, re-stamped like a local edit: a dict sealed under another key is
         * opened and sealed again under its governing lock, a plain one sealed (a personal record that was personal
         * before is left to the editor, which seals before it saves), and one governed by no lock (a shared collection
         * without a share lock, or the personal lock off) is stored plain. Throws [TotpLockVaultException] LOCKED when a
         * key it needs is not unlocked (the move then asks to unlock first).
         */
        fun regovern(
            change: StoreChange,
            snap: StoreSnapshot,
            itemIds: Collection<String>,
            now: Long,
            state: TotpLockState = TotpLockState.shared,
            pref: TotpLockRecord? = current?.pref(),
            sharePrefs: Map<String, TotpLockRecord> = current?.sharePrefs().orEmpty(),
            random: RandomSource = app.localgatekeys.core.primitives.SystemRandomSource(),
        ): StoreChange {
            val before = TotpGovernance.of(snap, pref, sharePrefs)
            // A commit that changes the share groups (stop sharing, leave) changes which collections are shared.
            val shares = (change.shares as? StoreChange.Shares.Replace)?.let { it.value } ?: if (change.shares is StoreChange.Shares.Replace) null else snap.shares
            val afterSnap = snap.copy(records = change.records, shares = shares)
            val pre = TotpGovernance.of(afterSnap, pref, sharePrefs)
            // The saved or moved records vote with what they held before, and only where their shared collections stay
            // the same: their new dicts still carry the old lock (or a new plain secret).
            val votes = HashMap<String, Map<String, JsonValue>?>()
            for (id in itemIds) {
                votes[id] = if (snap.records.containsKey(id) && before.sharedSetOf(id) == pre.sharedSetOf(id)) before.dictOf(id) else null
            }
            val after = TotpGovernance.of(afterSnap, pref, sharePrefs, voteDicts = votes)
            for (id in itemIds) {
                val r = ((change.records[id] as? JsonValue.Obj)?.fields?.get("record") as? JsonValue.Obj)?.fields ?: continue
                checkMulti(id, before, after, grewOnly = false, dict = TotpLock.totpOf(r))
            }
            var records: LinkedHashMap<String, JsonValue>? = null
            val missing = LinkedHashSet<TotpScope>()
            for (id in itemIds) {
                val w = (change.records[id] as? JsonValue.Obj)?.fields ?: continue
                val ns = (w["ns"] as? JsonValue.Str)?.v?.let { Namespace.fromWire(it) } ?: continue
                val record = (w["record"] as? JsonValue.Obj)?.fields ?: continue
                if (!TotpLock.hasTotp(TotpLock.totpOf(record))) continue
                if (CollectionsModel.itemIsReadOnly(id, snap)) continue
                val scope = after.scopeOf(id)
                // Round 4 L3: an edit that keeps the secret and the governing lock keeps the dict as it is (plain or
                // sealed) and asks for no key.
                if (snap.records.containsKey(id) && before.dictOf(id) == TotpLock.totpOf(record) &&
                    !governingChanged(before, before.scopeOf(id), after, scope)
                ) {
                    continue
                }
                // A record leaving a share-locked collection still carries the share key, so the personal lock is the
                // one before the change (the record did not count for it then), never a lock read from its own dict.
                val leftShare = scope == TotpScope.Personal && snap.records.containsKey(id) && before.scopeOf(id) is TotpScope.Share
                val target = if (leftShare) before.lockOf(TotpScope.Personal) else after.lockOf(scope)
                val wasPersonal = snap.records.containsKey(id) && before.scopeOf(id) == TotpScope.Personal || !snap.records.containsKey(id)
                val mapped = try {
                    TotpLock.mapRecord(record) { t ->
                        // A missing key: the lock that opens [t], or the one it must be sealed under.
                        governed(t, target, scope == TotpScope.Personal && wasPersonal, state, random) { opening ->
                            if (opening) missing.add(before.scopeOfDict(t)) else scope?.let { missing.add(it) }
                        }
                    }
                } catch (e: TotpLockException) {
                    // A sealed string its key cannot open (damaged): the save cannot go on without it.
                    throw TotpLockVaultException(TotpLockVaultException.Kind.LOCKED, needs = missing.toList())
                }
                if (mapped === record) continue
                val stamped = LinkedHashMap(mapped)
                stamped["updated_at"] = JsonValue.Int(bumped(record, now))
                val out = records ?: LinkedHashMap(change.records).also { records = it }
                out[id] = Wrapper.make(ns, Normalise.normalForm(ns, JsonValue.Obj(stamped)))
            }
            if (missing.isNotEmpty()) throw TotpLockVaultException(TotpLockVaultException.Kind.LOCKED, needs = missing.toList())
            return records?.let { change.copy(records = it) } ?: change
        }

        /**
         * One dict under [target] (null: plain); see [regovern]. Every key that is not unlocked is reported to [missing]
         * (true: the key that opens [t]; false: [target]'s) and [t] is kept as it is, so a save
         * learns every lock it needs at once.
         */
        private fun governed(
            t: Map<String, JsonValue>,
            target: TotpLockRecord?,
            leavePlain: Boolean,
            state: TotpLockState,
            random: RandomSource,
            missing: (opening: Boolean) -> Unit,
        ): Map<String, JsonValue> {
            val sealed = TotpLock.isSealed(t)
            if (sealed && target != null && TotpLock.lockOf(t)?.keyId == target.keyId) return t
            if (!sealed && (target == null || leavePlain)) return t
            val keys = if (sealed) state.keysFor(t) else null
            val tk = target?.let { state.keyFor(it) }
            if ((sealed && keys == null) || (target != null && tk == null)) {
                if (sealed && keys == null) missing(true)
                if (target != null && tk == null) missing(false)
                tk?.fill(0)
                return t
            }
            val open = if (sealed) TotpLock.unsealDict(t, keys!!) else t
            if (target == null || tk == null) return open
            try {
                return TotpLock.sealDict(open, tk, target, random, strict = false)
            } finally {
                tk.fill(0)
            }
        }

        private fun normal(secret: String): String? = try {
            app.localgatekeys.core.totp.Totp.normalizeSecret(secret).trimEnd('=')
        } catch (e: Exception) {
            null
        }

        /** The `lock` of every live sealed personal dict. */
        fun sealedLocks(snap: StoreSnapshot): List<TotpLockRecord> =
            TotpGovernance.of(snap, null, emptyMap()).sealedLocks(TotpScope.Personal)

        fun isOn(snap: StoreSnapshot, pref: TotpLockRecord?): Boolean = TotpGovernance.of(snap, pref, emptyMap()).personalOn

        /** Status `sealed`: live personal dicts that are sealed. */
        fun sealedCount(snap: StoreSnapshot): Int = sealedLocks(snap).size

        /**
         * Section 2 "Exact shared rules" (round 2) over live personal sealed dicts: see [TotpGovernance.pickLock]. With
         * no live sealed dict: the pref.
         */
        fun currentLock(snap: StoreSnapshot, pref: TotpLockRecord?): TotpLockRecord? = TotpGovernance.of(snap, pref, emptyMap()).personalLock

        /** [TotpLockVault.sealForSave] over a snapshot (the editor's seam): the personal lock only. */
        fun sealForSave(
            t: Map<String, JsonValue>,
            snap: StoreSnapshot,
            pref: TotpLockRecord?,
            state: TotpLockState,
            /** The stored dict this one replaces: an unchanged secret keeps its exact sealed string (section 1). */
            previous: Map<String, JsonValue>? = null,
            random: RandomSource = app.localgatekeys.core.primitives.SystemRandomSource(),
        ): Map<String, JsonValue> {
            if (TotpLock.isSealed(t) || !TotpLock.hasTotp(t)) return t
            val g = TotpGovernance.of(snap, pref, emptyMap())
            if (!g.personalOn) return t
            if (previous != null && TotpLock.isSealed(previous) && (previous - setOf("sealed", "lock")) == (t - "secret")) {
                val old = TotpState.secretOf(previous, state)
                val new = (t["secret"] as? JsonValue.Str)?.v
                if (old != null && new != null && normal(old) == normal(new)) return previous
            }
            val lock = g.personalLock ?: return t
            // A copy: a wipe on another thread (lock, expiry) never turns it into zeros under us. Never derives.
            val tk = state.keyFor(lock) ?: throw TotpLockVaultException(TotpLockVaultException.Kind.LOCKED, needs = listOf(TotpScope.Personal))
            try {
                return TotpLock.sealDict(t, tk, lock, random)
            } finally {
                tk.fill(0)
            }
        }
    }
}
