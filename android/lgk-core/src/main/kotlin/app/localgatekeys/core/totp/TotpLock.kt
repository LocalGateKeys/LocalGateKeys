package app.localgatekeys.core.totp

import app.localgatekeys.core.crypto.Argon2
import app.localgatekeys.core.crypto.Argon2id
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Base64Exception
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.primitives.CryptoBox
import app.localgatekeys.core.primitives.CryptoBoxException
import app.localgatekeys.core.primitives.Hex
import app.localgatekeys.core.primitives.RandomSource

/** Why a 2FA lock operation failed. Never carries a secret. */
class TotpLockException(val kind: Kind) : Exception(kind.name) {
    enum class Kind {
        /** 2FA codes are locked: no unlocked 2FA key for this secret. */
        LOCKED,

        /** The 2FA password does not open this `lock`. */
        WRONG_PASSWORD,

        /** A `lock` or `sealed` value that does not have the stored shape. */
        MALFORMED,

        /** A typed recovery code that is not 25 characters of the code alphabet (no Argon2, not a counted try). */
        RECOVERY_FORMAT,

        /** The `lock` has no recovery pair (made before round 3): it cannot be recovered. */
        NO_RECOVERY,
    }
}

/**
 * The `lock` record (docs/superpowers/specs/2026-12-02-totp-lock.md section 1): the 2FA key (TK) wrapped with
 * AES-256-GCM under Argon2id(2FA password). Nothing in it is secret.
 */
class TotpLockRecord(
    val keyId: String,
    salt: ByteArray,
    val t: Int,
    val m: Int,
    val p: Int,
    wrapped: ByteArray,
    /** The recovery pair (section 7): both or neither. */
    rsalt: ByteArray? = null,
    rwrapped: ByteArray? = null,
) {
    init {
        require((rsalt == null) == (rwrapped == null)) { "rsalt and rwrapped come together" }
    }

    private val saltBytes = salt.copyOf()
    private val wrappedBytes = wrapped.copyOf()
    private val rsaltBytes = rsalt?.copyOf()
    private val rwrappedBytes = rwrapped?.copyOf()
    val salt: ByteArray get() = saltBytes.copyOf()
    val wrapped: ByteArray get() = wrappedBytes.copyOf()
    val rsalt: ByteArray? get() = rsaltBytes?.copyOf()
    val rwrapped: ByteArray? get() = rwrappedBytes?.copyOf()

    /** Whether a recovery code can open this lock (section 7). */
    val hasRecovery: Boolean get() = rsaltBytes != null

    /** This lock with [salt] / [wrapped] replaced (a new password) and the recovery pair kept. */
    fun withPassword(salt: ByteArray, wrapped: ByteArray): TotpLockRecord = TotpLockRecord(keyId, salt, t, m, p, wrapped, rsaltBytes, rwrappedBytes)

    /** This lock with a new recovery pair (a new recovery code). */
    fun withRecovery(rsalt: ByteArray, rwrapped: ByteArray): TotpLockRecord = TotpLockRecord(keyId, saltBytes, t, m, p, wrappedBytes, rsalt, rwrapped)

    /** The stored dict, keys in the contract's order. */
    fun toJson(): JsonValue.Obj = JsonValue.Obj(
        linkedMapOf<String, JsonValue>(
            "v" to JsonValue.Int(1),
            "key_id" to JsonValue.Str(keyId),
            "salt" to JsonValue.Str(Base64Std.encode(saltBytes)),
            "t" to JsonValue.Int(t.toLong()),
            "m" to JsonValue.Int(m.toLong()),
            "p" to JsonValue.Int(p.toLong()),
            "wrapped" to JsonValue.Str(Base64Std.encode(wrappedBytes)),
        ).apply {
            if (rsaltBytes != null && rwrappedBytes != null) {
                put("rsalt", JsonValue.Str(Base64Std.encode(rsaltBytes)))
                put("rwrapped", JsonValue.Str(Base64Std.encode(rwrappedBytes)))
            }
        },
    )

    override fun equals(other: Any?): Boolean = other is TotpLockRecord && toJson() == other.toJson()
    override fun hashCode(): Int = toJson().hashCode()
    override fun toString(): String = "TotpLockRecord(keyId=$keyId, t=$t, m=$m, p=$p)"

    companion object {
        private val KEY_ID = Regex("^[0-9a-f]{16}$")
        private val KEYS = setOf("v", "key_id", "salt", "t", "m", "p", "wrapped")
        private val KEYS_WITH_RECOVERY = KEYS + setOf("rsalt", "rwrapped")

        /** Validates a stored `lock` dict as section 1 allows on read; throws [TotpLockException] MALFORMED. */
        fun parse(v: JsonValue?): TotpLockRecord {
            val o = (v as? JsonValue.Obj)?.fields ?: throw malformed()
            fun int(k: String): Long = (o[k] as? JsonValue.Int)?.v ?: throw malformed()
            fun text(k: String): String = (o[k] as? JsonValue.Str)?.v ?: throw malformed()
            // Exactly the contract's keys (Python `validate_lock`), with the recovery pair both present or both absent.
            if (o.keys != KEYS && o.keys != KEYS_WITH_RECOVERY) throw malformed()
            if (int("v") != 1L) throw malformed()
            val keyId = text("key_id")
            if (!KEY_ID.matches(keyId)) throw malformed()
            val t = int("t")
            val m = int("m")
            val p = int("p")
            if (t !in 1L..6L || m !in 8192L..65536L || p !in 1L..8L) throw malformed()
            val salt = b64(text("salt"))
            if (salt.size !in 16..64) throw malformed()
            val wrapped = b64(text("wrapped"))
            if (wrapped.size != TotpLock.NONCE + 32 + TotpLock.TAG) throw malformed()
            if (o.keys == KEYS) return TotpLockRecord(keyId, salt, t.toInt(), m.toInt(), p.toInt(), wrapped)
            val rsalt = b64(text("rsalt"))
            if (rsalt.size !in 16..64) throw malformed()
            val rwrapped = b64(text("rwrapped"))
            if (rwrapped.size != TotpLock.NONCE + 32 + TotpLock.TAG) throw malformed()
            return TotpLockRecord(keyId, salt, t.toInt(), m.toInt(), p.toInt(), wrapped, rsalt, rwrapped)
        }

        internal fun malformed() = TotpLockException(TotpLockException.Kind.MALFORMED)

        internal fun b64(s: String): ByteArray = try {
            Base64Std.decodeStrict(s)
        } catch (e: Base64Exception) {
            throw malformed()
        } catch (e: IllegalArgumentException) {
            throw malformed()
        }
    }
}

/**
 * Unlocked 2FA keys: the TK of the vault's `key_id` plus, for a sealed dict with another `key_id` (a concurrent
 * enable on two devices), the TK its own `lock` gives with the same password. The password bytes are kept only as
 * long as the keys (section 1). [wipe] zeroes everything; a wiped instance unlocks nothing.
 */
class TotpKeys(val keyId: String, tk: ByteArray, password: ByteArray?) {
    private val keys = LinkedHashMap<String, ByteArray>().apply { put(keyId, tk.copyOf()) }
    private var password: ByteArray? = password?.copyOf()
    private val refused = HashSet<String>()

    @Volatile
    var wiped: Boolean = false
        private set

    /**
     * A copy of the TK for [lock]'s key id, or null when it is not open (yet). Never derives: another key id is opened
     * only by [openOther] in a background task. The caller zeroes the copy: [wipe] may zero the held keys at any time
     * on another thread, so the live array is never handed out.
     */
    @Synchronized
    fun keyFor(lock: TotpLockRecord): ByteArray? = if (wiped) null else keys[lock.keyId]?.copyOf()

    /** Whether the TK of [keyId] is open here. */
    @Synchronized
    fun holds(keyId: String): Boolean = !wiped && keyId in keys

    /** Whether [lock]'s key id is neither open nor refused, so [openOther] would try it. */
    @Synchronized
    fun needsOpen(lock: TotpLockRecord): Boolean = !wiped && password != null && lock.keyId !in keys && lock.keyId !in refused

    /**
     * Spec section 2 (round 2): opens another key id's [lock] with the kept password. Argon2 runs outside this object's
     * monitor, so [wipe] and [keyFor] never wait for it; a result that comes back after a wipe is zeroed and dropped. A
     * key id the password does not open is remembered as refused until the wipe. Blocking: never on a UI thread.
     * True when the key id is open afterwards.
     */
    fun openOther(lock: TotpLockRecord, argon: Argon2id = Argon2.default): Boolean {
        val pw = synchronized(this) {
            if (wiped) return false
            if (lock.keyId in keys) return true
            if (lock.keyId in refused) return false
            password?.copyOf() ?: return false
        }
        val tk = try {
            TotpLock.unwrap(lock, pw, argon)
        } catch (e: TotpLockException) {
            null
        } finally {
            pw.fill(0)
        }
        synchronized(this) {
            if (wiped) {
                tk?.fill(0)
                return false
            }
            if (tk == null) {
                refused.add(lock.keyId)
                return false
            }
            if (lock.keyId in keys) {
                tk.fill(0)
                return true
            }
            keys[lock.keyId] = tk
            return true
        }
    }

    /** The vault's TK (a copy the caller zeroes), or null once wiped. */
    @Synchronized
    fun primary(): ByteArray? = if (wiped) null else keys[keyId]?.copyOf()

    @Synchronized
    fun wipe() {
        for (k in keys.values) k.fill(0)
        keys.clear()
        password?.fill(0)
        password = null
        wiped = true
    }

    override fun toString(): String = "TotpKeys(keyId=$keyId, wiped=$wiped)"
}

/** What [TotpLock.secretOf] gives: the plain Base32 secret, or locked, or nothing set up. */
sealed class TotpSecret {
    class Plain(val secret: String) : TotpSecret() {
        override fun toString(): String = "TotpSecret.Plain"
    }

    object Locked : TotpSecret()
    object None : TotpSecret()
}

/**
 * The 2FA lock (docs/superpowers/specs/2026-12-02-totp-lock.md): a stored `totp` dict either holds a plain `secret`
 * or a `sealed` string plus its `lock`. Passwords are UTF-8 NFC bytes ([app.localgatekeys.core.crypto.AppPasswordRecord.passwordBytes]).
 */
object TotpLock {
    const val NONCE = 12
    const val TAG = 16
    const val TK_SIZE = 32
    const val SALT = 16
    const val NEW_T = 3
    const val NEW_M = 65536
    const val NEW_P = 4
    const val MAX_SEALED = 4096

    /** The decoded blob after `v1.<key_id>.`: nonce, at least one byte, tag; at most 4108 bytes (spec section 2). */
    const val MIN_BLOB = NONCE + 1 + TAG
    const val MAX_BLOB = 4108

    /** Lenient sealing (round 2): the compact text of a non-Base32 legacy secret is sealed up to this length. */
    const val MAX_LENIENT = 3000
    const val MIN_PASSWORD = 8

    private fun wrapAad(keyId: String) = "lgk-totp-lock-v1:$keyId".toByteArray(Charsets.US_ASCII)
    private fun recoveryAad(keyId: String) = "lgk-totp-recovery-v1:$keyId".toByteArray(Charsets.US_ASCII)
    private fun sealAad(keyId: String) = "lgk-totp-v1:$keyId".toByteArray(Charsets.US_ASCII)

    private fun text(v: JsonValue?): String = (v as? JsonValue.Str)?.v.orEmpty()

    /** `has_totp`: a non-empty `secret` or `sealed`. */
    fun hasTotp(t: Map<String, JsonValue>?): Boolean = t != null && (text(t["secret"]).isNotEmpty() || text(t["sealed"]).isNotEmpty())

    fun hasTotp(t: JsonValue?): Boolean = hasTotp((t as? JsonValue.Obj)?.fields)

    /** `is_sealed`: a non-empty `sealed` string. */
    fun isSealed(t: Map<String, JsonValue>?): Boolean = t != null && text(t["sealed"]).isNotEmpty()

    fun isSealed(t: JsonValue?): Boolean = isSealed((t as? JsonValue.Obj)?.fields)

    /** The `lock` of a sealed dict, or null when absent or malformed. */
    fun lockOf(t: Map<String, JsonValue>?): TotpLockRecord? = try {
        t?.get("lock")?.let { TotpLockRecord.parse(it) }
    } catch (e: TotpLockException) {
        null
    }

    /** KEK = Argon2id(password, salt, t, m KiB, p, 32). Caller zeroes it. */
    fun deriveKek(password: ByteArray, salt: ByteArray, t: Int, m: Int, p: Int, argon: Argon2id = Argon2.default): ByteArray =
        argon.derive(password, salt, m, t, p, 32)

    /** `wrapped` = nonce || AES-GCM(TK) under [kek]. */
    fun wrap(tk: ByteArray, kek: ByteArray, keyId: String, nonce: ByteArray): ByteArray {
        require(tk.size == TK_SIZE && nonce.size == NONCE) { "bad TK or nonce" }
        return nonce + CryptoBox.sealGcm(kek, nonce, tk, wrapAad(keyId))
    }

    /** The TK [lock] wraps (caller zeroes it); [TotpLockException] WRONG_PASSWORD when [password] does not open it. */
    fun unwrap(lock: TotpLockRecord, password: ByteArray, argon: Argon2id = Argon2.default): ByteArray {
        val kek = deriveKek(password, lock.salt, lock.t, lock.m, lock.p, argon)
        try {
            val w = lock.wrapped
            val tk = CryptoBox.openGcm(kek, w.copyOfRange(0, NONCE), w.copyOfRange(NONCE, w.size), wrapAad(lock.keyId))
            if (tk.size != TK_SIZE) {
                tk.fill(0)
                throw TotpLockException(TotpLockException.Kind.MALFORMED)
            }
            return tk
        } catch (e: CryptoBoxException) {
            throw TotpLockException(TotpLockException.Kind.WRONG_PASSWORD)
        } finally {
            kek.fill(0)
        }
    }

    /**
     * A `lock` for [tk] under [password] with fresh salt and nonce (new records use t=3, m=65536, p=4). [keep]: the lock
     * whose recovery pair the new one keeps (change password, recover: section 7); a kept pair also keeps that lock's
     * t/m/p, because its RKEK was derived with them.
     */
    fun lockFor(
        tk: ByteArray,
        keyId: String,
        password: ByteArray,
        random: RandomSource,
        argon: Argon2id = Argon2.default,
        keep: TotpLockRecord? = null,
    ): TotpLockRecord {
        val pair = keep?.takeIf { it.hasRecovery }
        val t = pair?.t ?: NEW_T
        val m = pair?.m ?: NEW_M
        val p = pair?.p ?: NEW_P
        val salt = random.bytes(SALT)
        val kek = deriveKek(password, salt, t, m, p, argon)
        try {
            val wrapped = wrap(tk, kek, keyId, random.bytes(NONCE))
            return TotpLockRecord(keyId, salt, t, m, p, wrapped, pair?.rsalt, pair?.rwrapped)
        } finally {
            kek.fill(0)
        }
    }

    /** What turning a lock on gives: the unlocked keys (the caller wipes them), the `lock`, the recovery code to show once. */
    data class Created(val keys: TotpKeys, val lock: TotpLockRecord, val recoveryCode: String) {
        override fun toString(): String = "Created(lock=$lock)"
    }

    /** Turn on: a new random TK and key id, its `lock` with a new recovery code's pair (section 7). */
    fun create(password: ByteArray, random: RandomSource, argon: Argon2id = Argon2.default): Created {
        val tk = random.bytes(TK_SIZE)
        val keyId = Hex.lower(random.bytes(8))
        try {
            val code = RecoveryCode.generate(random)
            val lock = withNewRecovery(lockFor(tk, keyId, password, random, argon), tk, code, random, argon)
            return Created(TotpKeys(keyId, tk, password), lock, code)
        } finally {
            tk.fill(0)
        }
    }

    /** `RKEK = Argon2id(normalized code ASCII, rsalt, t, m, p, 32)` (section 7). */
    fun deriveRkek(normalizedCode: String, rsalt: ByteArray, t: Int, m: Int, p: Int, argon: Argon2id = Argon2.default): ByteArray {
        val code = normalizedCode.toByteArray(Charsets.US_ASCII)
        try {
            return argon.derive(code, rsalt, m, t, p, 32)
        } finally {
            code.fill(0)
        }
    }

    /** `rwrapped` = nonce || AES-GCM(TK) under [rkek], AAD "lgk-totp-recovery-v1:<key_id>". */
    fun wrapRecovery(tk: ByteArray, rkek: ByteArray, keyId: String, nonce: ByteArray): ByteArray {
        require(tk.size == TK_SIZE && nonce.size == NONCE) { "bad TK or nonce" }
        return nonce + CryptoBox.sealGcm(rkek, nonce, tk, recoveryAad(keyId))
    }

    /** [lock] with a new recovery pair for [code] (a formatted or normalized code) over [tk]. */
    fun withNewRecovery(lock: TotpLockRecord, tk: ByteArray, code: String, random: RandomSource, argon: Argon2id = Argon2.default): TotpLockRecord {
        val normal = RecoveryCode.normalize(code) ?: throw TotpLockException(TotpLockException.Kind.RECOVERY_FORMAT)
        val rsalt = random.bytes(SALT)
        val rkek = deriveRkek(normal, rsalt, lock.t, lock.m, lock.p, argon)
        try {
            return lock.withRecovery(rsalt, wrapRecovery(tk, rkek, lock.keyId, random.bytes(NONCE)))
        } finally {
            rkek.fill(0)
        }
    }

    /**
     * The TK [lock]'s recovery pair wraps (caller zeroes it). [code] as typed: RECOVERY_FORMAT when malformed (checked
     * before any Argon2), NO_RECOVERY without a pair, WRONG_PASSWORD when the code does not open it.
     */
    fun unwrapRecovery(lock: TotpLockRecord, code: String, argon: Argon2id = Argon2.default): ByteArray {
        val normal = RecoveryCode.normalize(code) ?: throw TotpLockException(TotpLockException.Kind.RECOVERY_FORMAT)
        val rsalt = lock.rsalt ?: throw TotpLockException(TotpLockException.Kind.NO_RECOVERY)
        val rw = lock.rwrapped!!
        val rkek = deriveRkek(normal, rsalt, lock.t, lock.m, lock.p, argon)
        try {
            val tk = CryptoBox.openGcm(rkek, rw.copyOfRange(0, NONCE), rw.copyOfRange(NONCE, rw.size), recoveryAad(lock.keyId))
            if (tk.size != TK_SIZE) {
                tk.fill(0)
                throw TotpLockException(TotpLockException.Kind.MALFORMED)
            }
            return tk
        } catch (e: CryptoBoxException) {
            throw TotpLockException(TotpLockException.Kind.WRONG_PASSWORD)
        } finally {
            rkek.fill(0)
        }
    }

    /**
     * `sealed` = "v1.<key_id>.<base64(nonce || ct+tag)>" of the normalized Base32 [secret]. [strict] false (turning the
     * lock on, Python `strict=False`): a stored secret that is not valid Base32 is sealed as its compact upper-case
     * text instead of failing, so one broken old record does not block the switch.
     */
    fun seal(secret: String, tk: ByteArray, keyId: String, nonce: ByteArray, strict: Boolean = true): String {
        val normal = try {
            Totp.normalizeSecret(secret).trimEnd('=')
        } catch (e: TotpException) {
            if (strict) throw e
            lenientText(secret) ?: throw e
        }
        val pt = normal.toByteArray(Charsets.UTF_8)
        val ct = CryptoBox.sealGcm(tk, nonce, pt, sealAad(keyId))
        pt.fill(0)
        return "v1.$keyId.${Base64Std.encode(nonce + ct)}"
    }

    fun seal(secret: String, tk: ByteArray, keyId: String, random: RandomSource, strict: Boolean = true): String =
        seal(secret, tk, keyId, random.bytes(NONCE), strict)

    /**
     * Round 2 lenient sealing of a stored secret that is not valid Base32: spaces, `-` and `=` removed, upper case; the
     * text when it is non-empty ASCII of at most [MAX_LENIENT] chars, else null (the dict then stays plain).
     */
    fun lenientText(secret: String): String? {
        val compact = secret.filterNot { it.isWhitespace() || it == '-' || it == '=' }.uppercase()
        if (compact.isEmpty() || compact.length > MAX_LENIENT || compact.any { it.code > 0x7f }) return null
        return compact
    }

    /**
     * Python `check_totp_dict`: `secret` with `sealed` is rejected, `lock` needs `sealed` and `sealed` needs a valid
     * `lock` with the same key id, `sealed` must have the stored shape. Throws [TotpLockException] MALFORMED.
     */
    fun checkDict(t: Map<String, JsonValue>) {
        val sealedPresent = t.containsKey("sealed")
        if (sealedPresent && t.containsKey("secret")) throw TotpLockRecord.malformed()
        if (t.containsKey("lock") && !sealedPresent) throw TotpLockRecord.malformed()
        if (!sealedPresent) return
        val sealed = (t["sealed"] as? JsonValue.Str)?.v ?: throw TotpLockRecord.malformed()
        val keyId = parseSealed(sealed)
        val lock = TotpLockRecord.parse(t["lock"])
        if (lock.keyId != keyId) throw TotpLockRecord.malformed()
    }

    /** Python `parse_sealed`: the key id of a well-formed sealed string, else [TotpLockException] MALFORMED. */
    fun parseSealed(sealed: String): String {
        if (sealed.isEmpty() || sealed.length > MAX_SEALED) throw TotpLockRecord.malformed()
        val keyId = sealedKeyId(sealed) ?: throw TotpLockRecord.malformed()
        val raw = TotpLockRecord.b64(sealed.substring(sealed.lastIndexOf('.') + 1))
        if (raw.size !in MIN_BLOB..MAX_BLOB) throw TotpLockRecord.malformed()
        return keyId
    }

    /** The key id a sealed string names, or null when it does not have the shape. */
    fun sealedKeyId(sealed: String): String? {
        val parts = sealed.split('.')
        if (parts.size != 3 || parts[0] != "v1" || !Regex("^[0-9a-f]{16}$").matches(parts[1])) return null
        return parts[1]
    }

    /** The plain Base32 secret in [sealed]; [TotpLockException] MALFORMED when it does not open under [tk]. */
    fun unseal(sealed: String, tk: ByteArray): String {
        if (sealed.length > MAX_SEALED) throw TotpLockRecord.malformed()
        val keyId = sealedKeyId(sealed) ?: throw TotpLockRecord.malformed()
        val raw = TotpLockRecord.b64(sealed.substring(sealed.lastIndexOf('.') + 1))
        if (raw.size !in MIN_BLOB..MAX_BLOB) throw TotpLockRecord.malformed()
        val pt = try {
            CryptoBox.openGcm(tk, raw.copyOfRange(0, NONCE), raw.copyOfRange(NONCE, raw.size), sealAad(keyId))
        } catch (e: CryptoBoxException) {
            throw TotpLockRecord.malformed()
        }
        try {
            return String(pt, Charsets.UTF_8)
        } finally {
            pt.fill(0)
        }
    }

    /**
     * `secret_of`: the plain secret of [t] (a `totp` dict), [TotpSecret.Locked] when it is sealed and [keys] cannot
     * open it, [TotpSecret.None] when there is nothing set up (or the sealed value is damaged).
     */
    fun secretOf(t: Map<String, JsonValue>?, keys: TotpKeys?): TotpSecret {
        if (t == null) return TotpSecret.None
        val plain = text(t["secret"])
        if (plain.isNotEmpty()) return TotpSecret.Plain(plain)
        val sealed = text(t["sealed"])
        if (sealed.isEmpty()) return TotpSecret.None
        if (keys == null || keys.wiped) return TotpSecret.Locked
        val lock = lockOf(t) ?: return TotpSecret.Locked
        val tk = keys.keyFor(lock) ?: return TotpSecret.Locked
        return try {
            TotpSecret.Plain(unseal(sealed, tk))
        } catch (e: TotpLockException) {
            TotpSecret.Locked
        } finally {
            tk.fill(0)
        }
    }

    /** [secretOf] as a plain string; [TotpLockException] LOCKED when locked, null when nothing is set up. */
    fun requireSecret(t: Map<String, JsonValue>?, keys: TotpKeys?): String? =
        when (val s = secretOf(t, keys)) {
            is TotpSecret.Plain -> s.secret
            TotpSecret.Locked -> throw TotpLockException(TotpLockException.Kind.LOCKED)
            TotpSecret.None -> null
        }

    /** [t] with its plain `secret` replaced by `sealed` + `lock` (other keys kept in place); a sealed dict as it is. */
    fun sealDict(
        t: Map<String, JsonValue>,
        tk: ByteArray,
        lock: TotpLockRecord,
        random: RandomSource,
        strict: Boolean = true,
    ): Map<String, JsonValue> {
        val plain = text(t["secret"])
        if (plain.isEmpty()) return t
        val sealed = try {
            seal(plain, tk, lock.keyId, random, strict)
        } catch (e: TotpException) {
            // Lenient (turn on, change): a secret that cannot be sealed stays plain and is counted as left_plain.
            if (strict) throw e
            return t
        }
        val out = LinkedHashMap<String, JsonValue>()
        for ((k, v) in t) {
            when (k) {
                "secret" -> out["sealed"] = JsonValue.Str(sealed)
                "sealed", "lock" -> {}
                else -> out[k] = v
            }
        }
        out["lock"] = lock.toJson()
        return out
    }

    /** [t] with `sealed` + `lock` replaced by the plain `secret`; [TotpLockException] LOCKED when [keys] cannot open it. */
    fun unsealDict(t: Map<String, JsonValue>, keys: TotpKeys): Map<String, JsonValue> {
        if (!isSealed(t)) return t
        val secret = requireSecret(t, keys) ?: return t
        val out = LinkedHashMap<String, JsonValue>()
        for ((k, v) in t) {
            when (k) {
                "sealed" -> out["secret"] = JsonValue.Str(secret)
                "lock" -> {}
                else -> out[k] = v
            }
        }
        return out
    }

    /** A sealed dict with only its `lock` swapped (change password: the sealed strings stay). */
    fun relockDict(t: Map<String, JsonValue>, lock: TotpLockRecord): Map<String, JsonValue> {
        if (!isSealed(t)) return t
        val old = lockOf(t)
        if (old != null && old.keyId != lock.keyId) return t
        val out = LinkedHashMap(t)
        out["lock"] = lock.toJson()
        return out
    }

    // MARK: where records keep the dict

    /** A record's `totp` dict: an `app_login` item's `payload.totp`, every other kind's record-level `totp`. */
    fun totpOf(record: Map<String, JsonValue>): Map<String, JsonValue>? {
        if ((record["kind"] as? JsonValue.Str)?.v == "app_login") {
            return ((record["payload"] as? JsonValue.Obj)?.fields?.get("totp") as? JsonValue.Obj)?.fields
        }
        return (record["totp"] as? JsonValue.Obj)?.fields
    }

    /** [record] with its `totp` dict replaced by [t] (null removes it), in the place [totpOf] reads. */
    fun withTotp(record: Map<String, JsonValue>, t: Map<String, JsonValue>?): Map<String, JsonValue> {
        val out = LinkedHashMap(record)
        if ((record["kind"] as? JsonValue.Str)?.v == "app_login") {
            val payload = LinkedHashMap((record["payload"] as? JsonValue.Obj)?.fields ?: emptyMap())
            if (t == null) payload.remove("totp") else payload["totp"] = JsonValue.Obj(t)
            out["payload"] = JsonValue.Obj(payload)
        } else if (t == null) {
            out.remove("totp")
        } else {
            out["totp"] = JsonValue.Obj(t)
        }
        return out
    }

    /**
     * [record] with [f] applied to its `totp` dict ([f] returns the new dict, null to remove it); the same instance
     * when there is no dict or [f] gives it back unchanged.
     */
    fun mapRecord(record: Map<String, JsonValue>, f: (Map<String, JsonValue>) -> Map<String, JsonValue>?): Map<String, JsonValue> {
        val t = totpOf(record) ?: return record
        val n = f(t)
        if (n == t) return record
        return withTotp(record, n)
    }

    /** [mapRecord] on a bare record or a sync wrapper (`{"ns", "record", ...}`); the same instance when unchanged. */
    fun mapAny(v: JsonValue, f: (Map<String, JsonValue>) -> Map<String, JsonValue>?): JsonValue {
        val o = (v as? JsonValue.Obj)?.fields ?: return v
        val inner = o["record"] as? JsonValue.Obj
        if (inner != null && o["ns"] is JsonValue.Str) {
            val mapped = mapRecord(inner.fields, f)
            return if (mapped === inner.fields) v else JsonValue.Obj(LinkedHashMap(o).apply { put("record", JsonValue.Obj(mapped)) })
        }
        val mapped = mapRecord(o, f)
        return if (mapped === o) v else JsonValue.Obj(mapped)
    }

    /** Whether two `totp` dicts may be the same secret while locked: plain secrets compare as text, sealed only by identical `sealed`. */
    fun sameWhileLocked(a: Map<String, JsonValue>?, b: Map<String, JsonValue>?): Boolean {
        val sa = text(a?.get("sealed"))
        val sb = text(b?.get("sealed"))
        if (sa.isNotEmpty() || sb.isNotEmpty()) return sa.isNotEmpty() && sa == sb
        val pa = text(a?.get("secret"))
        return pa.isNotEmpty() && pa == text(b?.get("secret"))
    }
}

/**
 * The recovery code (spec section 7): 25 characters of [ALPHABET] (no I, O, 0, 1: 125 bits), shown as five groups of
 * five joined by `-`. Never stored in plain.
 */
object RecoveryCode {
    const val ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    const val LENGTH = 25

    /** A new code, formatted. 32 letters: a random byte's low 5 bits pick one without bias. */
    fun generate(random: RandomSource): String {
        val bytes = random.bytes(LENGTH)
        try {
            return format(String(CharArray(LENGTH) { ALPHABET[bytes[it].toInt() and 31] }))
        } finally {
            bytes.fill(0)
        }
    }

    private val TAB = Char(9)
    private val NBSP = Char(0xA0)

    /**
     * A typed code as every platform normalizes it (spec section 7, round 4): ASCII space, tab, no-break space and `-`
     * removed, ASCII `a`-`z` upper-cased (no Unicode case mapping: `ß` stays and is malformed); null unless exactly 25
     * characters of the alphabet.
     */
    fun normalize(typed: String): String? {
        val sb = StringBuilder()
        for (c in typed) {
            when {
                c == ' ' || c == TAB || c == NBSP || c == '-' -> {}
                c in 'a'..'z' -> sb.append(c - 32)
                else -> sb.append(c)
            }
        }
        val n = sb.toString()
        if (n.length != LENGTH || n.any { it !in ALPHABET }) return null
        return n
    }

    /** "ABCDE-FGHJK-..." from a normalized code. */
    fun format(normalized: String): String = normalized.chunked(5).joinToString("-")
}
