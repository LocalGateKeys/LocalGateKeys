package app.localgatekeys.core.totp

import app.localgatekeys.core.crypto.AppPasswordRecord
import app.localgatekeys.core.crypto.BouncyCastleArgon2id
import app.localgatekeys.core.exporting.CxfDiagnostic
import app.localgatekeys.core.exporting.CxfExport
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.primitives.RandomSource
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.Normalise
import app.localgatekeys.core.records.NormaliseException
import app.localgatekeys.core.records.Wrapper
import app.localgatekeys.core.support.Vectors
import app.localgatekeys.core.sync.StoreSnapshot
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** The 2FA lock (docs/superpowers/specs/2026-12-02-totp-lock.md) against tests/vectors/totp_lock/vectors.json. */
class TotpLockTest {
    private val doc = Vectors.json(Vectors.file("totp_lock/vectors.json")).obj().fields
    private val argon = BouncyCastleArgon2id()
    private val password = AppPasswordRecord.passwordBytes(doc.getValue("password").str())
    private val totp = doc.getValue("totp").obj().fields
    private val lock = TotpLockRecord.parse(totp["lock"])
    private val tkHex = doc.getValue("tk_hex").str()

    private fun s(v: String) = JsonValue.Str(v)

    /** Counting bytes so each call differs (tests only). */
    private class Counter : RandomSource {
        private var n = 0
        override fun bytes(count: Int): ByteArray = ByteArray(count) { (n++ and 0xFF).toByte() }
    }

    // MARK: shared vectors

    private val recovery = doc.getValue("recovery").obj().fields

    @Test
    fun recovery_vector_normalizes_derives_and_opens() {
        val code = recovery.getValue("recovery_code").str()
        val normal = recovery.getValue("normalized").str()
        assertEquals(normal, RecoveryCode.normalize(code))
        assertEquals(normal, RecoveryCode.normalize(recovery.getValue("recovery_code_typed").str()))
        // Round 4: tab and no-break space are dropped, ASCII only (ß, ſ and an em space are malformed).
        assertEquals(normal, RecoveryCode.normalize(recovery.getValue("recovery_code_tab").str()))
        assertEquals(code, RecoveryCode.format(normal))
        for (bad in (recovery.getValue("malformed_codes") as JsonValue.Arr).items) {
            assertNull(RecoveryCode.normalize((bad as JsonValue.Str).v), bad.v)
        }
        val rlock = TotpLockRecord.parse(recovery.getValue("lock"))
        assertTrue(rlock.hasRecovery)
        assertEquals(recovery.getValue("lock"), rlock.toJson())
        val rkek = TotpLock.deriveRkek(normal, rlock.rsalt!!, rlock.t, rlock.m, rlock.p, argon)
        assertEquals(recovery.getValue("rkek_hex").str(), Vectors.hexString(rkek))
        val tk = TotpLock.unwrapRecovery(rlock, recovery.getValue("recovery_code_typed").str(), argon)
        assertEquals(tkHex, Vectors.hexString(tk))
        val rewrapped = TotpLock.wrapRecovery(tk, rkek, rlock.keyId, Vectors.hex(recovery.getValue("rwrap_nonce_hex").str()))
        assertContentEquals(rlock.rwrapped!!, rewrapped)
        // The same lock still opens with the password.
        assertEquals(tkHex, Vectors.hexString(TotpLock.unwrap(rlock, password, argon)))
        // The sealed vector secret opens with the TK the code gives.
        assertEquals(doc.getValue("secret").str(), TotpLock.unseal(totp.getValue("sealed").str(), tk))
        val wrong = assertFailsWith<TotpLockException> { TotpLock.unwrapRecovery(rlock, recovery.getValue("wrong_code").str(), argon) }
        assertEquals(TotpLockException.Kind.WRONG_PASSWORD, wrong.kind)
        // Malformed: refused before any Argon2.
        val failing = object : app.localgatekeys.core.crypto.Argon2id {
            override fun derive(password: ByteArray, salt: ByteArray, memoryKiB: Int, iterations: Int, parallelism: Int, length: Int): ByteArray =
                throw AssertionError("Argon2 ran for a malformed code")
        }
        for (bad in (recovery.getValue("malformed_codes") as JsonValue.Arr).items) {
            val e = assertFailsWith<TotpLockException> { TotpLock.unwrapRecovery(rlock, (bad as JsonValue.Str).v, failing) }
            assertEquals(TotpLockException.Kind.RECOVERY_FORMAT, e.kind)
        }
        // A lock without the pair cannot be recovered.
        val none = assertFailsWith<TotpLockException> { TotpLock.unwrapRecovery(lock, code, failing) }
        assertEquals(TotpLockException.Kind.NO_RECOVERY, none.kind)
    }

    @Test
    fun recovery_pair_is_both_or_neither_and_exact() {
        val good = recovery.getValue("lock").obj().fields
        fun bad(why: String, v: Map<String, JsonValue>) = assertFailsWith<TotpLockException>(why) { TotpLockRecord.parse(JsonValue.Obj(v)) }
        bad("rsalt without rwrapped", good - "rwrapped")
        bad("rwrapped without rsalt", good - "rsalt")
        bad("rwrapped of 59 bytes", good + ("rwrapped" to s(Base64Std.encode(ByteArray(59)))))
        bad("rsalt of 15 bytes", good + ("rsalt" to s(Base64Std.encode(ByteArray(15)))))
        bad("rsalt not canonical", good + ("rsalt" to s(good.getValue("rsalt").str().trimEnd('='))))
        assertEquals(3, (recovery.getValue("rejected_locks") as JsonValue.Arr).items.size)
        // The dict check takes a lock with the pair too.
        TotpLock.checkDict(totp + ("lock" to recovery.getValue("lock")))
    }

    @Test
    fun create_carries_a_recovery_pair_and_change_keeps_it() {
        val random = Counter()
        val created = TotpLock.create(password, random, argon)
        assertTrue(created.lock.hasRecovery)
        assertEquals(created.recoveryCode, RecoveryCode.format(RecoveryCode.normalize(created.recoveryCode)!!))
        val tk = TotpLock.unwrapRecovery(created.lock, created.recoveryCode.lowercase().replace("-", " "), argon)
        assertContentEquals(created.keys.primary()!!, tk)
        val changed = TotpLock.lockFor(tk, created.lock.keyId, AppPasswordRecord.passwordBytes("another 2fa pw"), random, argon, keep = created.lock)
        assertContentEquals(created.lock.rwrapped!!, changed.rwrapped!!)
        assertContentEquals(tk, TotpLock.unwrapRecovery(changed, created.recoveryCode, argon))
        // A kept pair keeps the old lock's t/m/p (its RKEK was derived with them), not the defaults.
        val odd = TotpLock.withNewRecovery(
            TotpLock.lockFor(tk, created.lock.keyId, AppPasswordRecord.passwordBytes("odd-params-pw"), random, argon)
                .let { TotpLockRecord(it.keyId, it.salt, 2, 4096, 1, it.wrapped) },
            tk, created.recoveryCode, random, argon,
        )
        val kept = TotpLock.lockFor(tk, odd.keyId, AppPasswordRecord.passwordBytes("yet-another-pw"), random, argon, keep = odd)
        assertEquals(listOf(2, 4096, 1), listOf(kept.t, kept.m, kept.p))
        assertContentEquals(tk, TotpLock.unwrapRecovery(kept, created.recoveryCode, argon))
        assertContentEquals(tk, TotpLock.unwrap(kept, AppPasswordRecord.passwordBytes("yet-another-pw"), argon))
        // A new code: the old one no longer opens the new lock.
        val renewed = TotpLock.withNewRecovery(changed, tk, RecoveryCode.generate(random), random, argon)
        assertFailsWith<TotpLockException> { TotpLock.unwrapRecovery(renewed, created.recoveryCode, argon) }
        // The alphabet has 32 letters, none of I, O, 0, 1.
        assertEquals(32, RecoveryCode.ALPHABET.toSet().size)
        assertTrue(RecoveryCode.ALPHABET.none { it in "IO01" })
    }

    @Test
    fun kek_and_unwrap_match_the_vector() {
        val kek = TotpLock.deriveKek(password, lock.salt, lock.t, lock.m, lock.p, argon)
        assertEquals(doc.getValue("kek_hex").str(), Vectors.hexString(kek))
        assertEquals(tkHex, Vectors.hexString(TotpLock.unwrap(lock, password, argon)))
    }

    @Test
    fun unseal_and_code_match_the_vector() {
        val keys = TotpKeys(lock.keyId, TotpLock.unwrap(lock, password, argon), null)
        val secret = TotpLock.requireSecret(totp, keys)!!
        assertEquals(doc.getValue("secret").str(), secret)
        val code = Totp.code(secret, totp.getValue("algorithm").str(), 6, 30, 59)
        assertEquals(doc.getValue("code_at_59").str(), code)
    }

    @Test
    fun wrong_password_fails() {
        val wrong = AppPasswordRecord.passwordBytes(doc.getValue("wrong_password").str())
        val e = assertFailsWith<TotpLockException> { TotpLock.unwrap(lock, wrong, argon) }
        assertEquals(TotpLockException.Kind.WRONG_PASSWORD, e.kind)
    }

    @Test
    fun sealing_with_the_fixed_nonces_gives_the_vector_strings() {
        val tk = Vectors.hex(tkHex)
        val kek = Vectors.hex(doc.getValue("kek_hex").str())
        val wrapped = TotpLock.wrap(tk, kek, lock.keyId, Vectors.hex(doc.getValue("wrap_nonce_hex").str()))
        assertContentEquals(lock.wrapped, wrapped)
        val sealed = TotpLock.seal(doc.getValue("secret").str(), tk, lock.keyId, Vectors.hex(doc.getValue("seal_nonce_hex").str()))
        assertEquals(totp.getValue("sealed").str(), sealed)
        // The lock dict round-trips byte for byte.
        assertEquals(totp.getValue("lock"), lock.toJson())
        // Normalisation: lower-case and spaces seal to the same string.
        assertEquals(sealed, TotpLock.seal("jbsw y3dp ehpk 3pxp", tk, lock.keyId, Vectors.hex(doc.getValue("seal_nonce_hex").str())))
    }

    // MARK: helpers

    @Test
    fun has_totp_and_is_sealed() {
        assertTrue(TotpLock.hasTotp(totp))
        assertTrue(TotpLock.isSealed(totp))
        assertTrue(TotpLock.hasTotp(mapOf("secret" to s("ABC"))))
        assertFalse(TotpLock.isSealed(mapOf("secret" to s("ABC"))))
        assertFalse(TotpLock.hasTotp(mapOf("secret" to s(""), "digits" to JsonValue.Int(6))))
        assertFalse(TotpLock.hasTotp(null as Map<String, JsonValue>?))
    }

    @Test
    fun secret_of_plain_locked_none() {
        val plain = TotpLock.secretOf(mapOf("secret" to s("JBSWY3DPEHPK3PXP")), null)
        assertEquals("JBSWY3DPEHPK3PXP", assertIs<TotpSecret.Plain>(plain).secret)
        assertSame(TotpSecret.Locked, TotpLock.secretOf(totp, null))
        assertSame(TotpSecret.None, TotpLock.secretOf(emptyMap(), null))
        val keys = TotpKeys(lock.keyId, Vectors.hex(tkHex), null)
        keys.wipe()
        assertSame(TotpSecret.Locked, TotpLock.secretOf(totp, keys))
        assertFailsWith<TotpLockException> { TotpLock.requireSecret(totp, null) }
    }

    @Test
    fun another_key_id_opens_with_the_kept_password() {
        val random = Counter()
        val (other, otherLock) = TotpLock.create(password, random, argon)
        // Keys of another vault key id, holding the password: the vector's own lock opens with it.
        assertTrue(otherLock.keyId != lock.keyId)
        // Reading never derives: locked until the background open ran (round 2: no Argon2 on a UI thread).
        assertSame(TotpSecret.Locked, TotpLock.secretOf(totp, other))
        assertTrue(other.needsOpen(lock))
        assertTrue(other.openOther(lock, argon))
        assertFalse(other.needsOpen(lock))
        assertEquals("JBSWY3DPEHPK3PXP", TotpLock.requireSecret(totp, other))
        // Without the password it stays locked.
        val bare = TotpKeys(otherLock.keyId, other.primary()!!, null)
        assertFalse(bare.openOther(lock, argon))
        assertSame(TotpSecret.Locked, TotpLock.secretOf(totp, bare))
        other.wipe()
        assertNull(other.primary())
    }

    @Test
    fun seal_unseal_and_relock_round_trip() {
        val random = Counter()
        val (keys, newLock) = TotpLock.create(password, random, argon)
        val plain = linkedMapOf<String, JsonValue>("secret" to s("JBSWY3DPEHPK3PXP"), "algorithm" to s("SHA1"), "digits" to JsonValue.Int(6), "period" to JsonValue.Int(30))
        val tk = keys.primary()!!
        val sealed = TotpLock.sealDict(plain, tk, newLock, random)
        assertEquals(listOf("sealed", "algorithm", "digits", "period", "lock"), sealed.keys.toList())
        assertSame(sealed, TotpLock.sealDict(sealed, tk, newLock, random))
        assertEquals(plain, TotpLock.unsealDict(sealed, keys))
        // Change password: TK and sealed strings stay, only the lock changes.
        val newPassword = AppPasswordRecord.passwordBytes("another 2fa password")
        val changed = TotpLock.lockFor(tk, newLock.keyId, newPassword, random, argon)
        val relocked = TotpLock.relockDict(sealed, changed)
        assertEquals(sealed["sealed"], relocked["sealed"])
        assertEquals(changed.toJson(), relocked["lock"])
        assertContentEquals(tk, TotpLock.unwrap(TotpLockRecord.parse(relocked["lock"]), newPassword, argon))
        assertFailsWith<TotpLockException> { TotpLock.unwrap(TotpLockRecord.parse(relocked["lock"]), password, argon) }
        // Sealed strings never repeat (fresh nonce), so a re-seal would show as a change; same-while-locked uses them.
        assertTrue(TotpLock.sameWhileLocked(sealed, relocked))
        assertFalse(TotpLock.sameWhileLocked(sealed, TotpLock.sealDict(plain, tk, newLock, random)))
        assertTrue(TotpLock.sameWhileLocked(plain, LinkedHashMap(plain)))
        assertFalse(TotpLock.sameWhileLocked(plain, sealed))
        tk.fill(0)
        keys.wipe()
    }

    @Test
    fun lock_parse_rejects_out_of_range_values() {
        val good = totp.getValue("lock").obj().fields
        fun bad(k: String, v: JsonValue) = assertFailsWith<TotpLockException>(k) { TotpLockRecord.parse(JsonValue.Obj(good + (k to v))) }
        bad("v", JsonValue.Int(2))
        bad("t", JsonValue.Int(7))
        bad("m", JsonValue.Int(4096))
        bad("m", JsonValue.Int(65537))
        bad("p", JsonValue.Int(9))
        bad("key_id", s("0123456789ABCDEF"))
        bad("salt", s("AAEC"))
        bad("wrapped", s("not base64!"))
        bad("extra", JsonValue.Obj(emptyMap()))
        assertFailsWith<TotpLockException> { TotpLockRecord.parse(JsonValue.Obj(good - "salt")) }
        // Exactly the contract's keys (Python validate_lock): an extra scalar is rejected too.
        bad("hint", s("x"))
        TotpLockRecord.parse(JsonValue.Obj(good + ("t" to JsonValue.Int(6)) + ("m" to JsonValue.Int(8192))))
    }

    @Test
    fun check_dict_matches_python_check_totp_dict() {
        TotpLock.checkDict(totp)
        TotpLock.checkDict(mapOf("secret" to s("JBSWY3DPEHPK3PXP")))
        fun bad(t: Map<String, JsonValue>) = assertFailsWith<TotpLockException>(t.keys.toString()) { TotpLock.checkDict(t) }
        bad(totp - "lock")
        bad(totp - "sealed")
        bad(totp + ("secret" to s("JBSWY3DPEHPK3PXP")))
        val sealed = totp.getValue("sealed").str()
        bad(totp + ("sealed" to s(sealed.replace(lock.keyId, "fedcba9876543210"))))
        bad(totp + ("sealed" to s("v2" + sealed.substring(2))))
        bad(totp + ("sealed" to s("v1.${lock.keyId}.AAAA")))
        bad(totp + ("sealed" to s("")))
        bad(totp + ("lock" to JsonValue.Obj(totp.getValue("lock").obj().fields + ("extra" to s("x")))))
    }

    @Test
    fun key_for_hands_out_a_copy_that_wipe_does_not_touch() {
        val keys = TotpKeys(lock.keyId, Vectors.hex(tkHex), password)
        val a = keys.keyFor(lock)!!
        keys.wipe()
        assertEquals(tkHex, app.localgatekeys.core.primitives.Hex.lower(a))
        assertNull(keys.keyFor(lock))
    }

    @Test
    fun open_other_remembers_a_refusal_and_drops_a_result_after_a_wipe() {
        val random = Counter()
        val (wrong, _) = TotpLock.create(AppPasswordRecord.passwordBytes("not the right one"), random, argon)
        assertFalse(wrong.openOther(lock, argon))
        assertFalse(wrong.needsOpen(lock))
        // A wipe while Argon2 runs (outside the monitor): the result is zeroed and dropped.
        val (keys, _) = TotpLock.create(password, random, argon)
        val wipeDuring = object : app.localgatekeys.core.crypto.Argon2id {
            override fun derive(password: ByteArray, salt: ByteArray, memoryKiB: Int, iterations: Int, parallelism: Int, length: Int): ByteArray {
                keys.wipe()
                return argon.derive(password, salt, memoryKiB, iterations, parallelism, length)
            }
        }
        assertFalse(keys.openOther(lock, wipeDuring))
        assertNull(keys.keyFor(lock))
    }

    @Test
    fun sealed_blob_length_and_canonical_base64() {
        val head = "v1.${lock.keyId}."
        fun bad(text: String) = assertFailsWith<TotpLockException>(text.take(40)) { TotpLock.parseSealed(text) }
        bad(head + Base64Std.encode(ByteArray(28)))
        TotpLock.parseSealed(head + Base64Std.encode(ByteArray(29)))
        // Non-canonical: spare bits set in the last data character, or the padding left out.
        val enc = Base64Std.encode(ByteArray(31))
        TotpLock.parseSealed(head + enc)
        bad(head + enc.dropLast(3) + "B==")
        bad(head + enc.trimEnd('='))
        bad(head + Base64Std.encode(ByteArray(3060)))
    }

    @Test
    fun lenient_seal_compacts_or_leaves_plain() {
        assertEquals("ABC123", TotpLock.lenientText("abc-12 3=="))
        assertNull(TotpLock.lenientText("  - = "))
        assertNull(TotpLock.lenientText("é not ascii"))
        assertNull(TotpLock.lenientText("x".repeat(3001)))
        assertEquals("X".repeat(3000), TotpLock.lenientText("x".repeat(3000)))
        val random = Counter()
        val (keys, newLock) = TotpLock.create(password, random, argon)
        val tk = keys.primary()!!
        val plain = mapOf<String, JsonValue>("secret" to s("é not ascii"), "digits" to JsonValue.Int(6))
        assertSame(plain, TotpLock.sealDict(plain, tk, newLock, random, strict = false))
        assertFailsWith<TotpException> { TotpLock.sealDict(plain, tk, newLock, random) }
    }

    @Test
    fun lenient_seal_takes_a_legacy_non_base32_secret() {
        val tk = Vectors.hex(tkHex)
        val nonce = ByteArray(12) { 7 }
        assertFailsWith<TotpException> { TotpLock.seal("not base32 1!", tk, lock.keyId, nonce) }
        val sealed = TotpLock.seal("not base32 1!", tk, lock.keyId, nonce, strict = false)
        assertEquals("NOTBASE321!", TotpLock.unseal(sealed, tk))
        assertFailsWith<TotpException> { TotpLock.seal("   ", tk, lock.keyId, nonce, strict = false) }
    }

    @Test
    fun keys_and_secrets_never_print() {
        val keys = TotpKeys(lock.keyId, Vectors.hex(tkHex), password)
        assertFalse(tkHex in keys.toString())
        assertFalse("JBSWY3DPEHPK3PXP" in TotpSecret.Plain("JBSWY3DPEHPK3PXP").toString())
    }

    // MARK: normaliser (spec section 6)

    private fun appLogin(t: JsonValue) = JsonValue.Obj(
        linkedMapOf(
            "id" to s("88888888-aaaa-4000-8000-000000000011"), "kind" to s("app_login"), "title" to s("Bank app"),
            "created_at" to JsonValue.Int(1_789_999_900), "updated_at" to JsonValue.Int(1_789_999_950),
            "payload" to JsonValue.Obj(linkedMapOf("app" to s("Bank"), "totp" to t)),
        ),
    )

    private fun web(t: JsonValue) = JsonValue.Obj(
        linkedMapOf(
            "id" to s("11111111-1111-4111-8111-111111111111"), "kind" to s("web"), "label" to s("A"), "username" to s("u"),
            "password" to s("p"), "created_at" to JsonValue.Int(1_700_000_000), "updated_at" to JsonValue.Int(1_700_000_100),
            "scope" to JsonValue.Obj(linkedMapOf("origin" to s("https://a.test"))), "totp" to t,
        ),
    )

    @Test
    fun normaliser_accepts_a_sealed_dict() {
        val t = doc.getValue("totp")
        val item = Normalise.normalForm(Namespace.ITEM, appLogin(t)) as JsonValue.Obj
        assertEquals(t, (item.fields.getValue("payload") as JsonValue.Obj).fields["totp"])
        val entry = Normalise.normalForm(Namespace.ENTRY, web(t)) as JsonValue.Obj
        assertEquals(t, entry.fields["totp"])
    }

    @Test
    fun normaliser_rejects_secret_and_sealed_together_and_bad_locks() {
        val both = JsonValue.Obj(totp + ("secret" to s("JBSWY3DPEHPK3PXP")))
        val badLock = JsonValue.Obj(totp + ("lock" to JsonValue.Obj(totp.getValue("lock").obj().fields + ("t" to JsonValue.Int(0)))))
        val lockNotDict = JsonValue.Obj(totp + ("lock" to s("x")))
        val sealedNotText = JsonValue.Obj(totp + ("sealed" to JsonValue.Int(1)))
        val tooLong = JsonValue.Obj(totp + ("sealed" to s("v1." + "a".repeat(5000))))
        val noLock = JsonValue.Obj(totp - "lock")
        val lockOnly = JsonValue.Obj((totp - "sealed") + ("secret" to s("JBSWY3DPEHPK3PXP")))
        val otherKeyId = JsonValue.Obj(totp + ("sealed" to s(totp.getValue("sealed").str().replace(lock.keyId, "fedcba9876543210"))))
        for (bad in listOf(both, badLock, lockNotDict, sealedNotText, tooLong, noLock, lockOnly, otherKeyId)) {
            assertFailsWith<NormaliseException>(bad.toString()) { Normalise.normalForm(Namespace.ITEM, appLogin(bad)) }
            assertFailsWith<NormaliseException>(bad.toString()) { Normalise.normalForm(Namespace.ENTRY, web(bad)) }
        }
    }

    // MARK: CXF export (section 4)

    @Test
    fun cxf_leaves_a_locked_secret_out_and_says_so() {
        val id = "11111111-1111-4111-8111-111111111111"
        val snap = StoreSnapshot(records = mapOf(id to Wrapper.make(Namespace.ENTRY, web(doc.getValue("totp")))))
        val random = Counter()
        val locked = CxfExport.export(snap, listOf(id), { emptyMap() }, 1_800_000_000, random)
        assertEquals(listOf(CxfDiagnostic(CxfDiagnostic.Kind.TOTP_LEFT_OUT, "A")), locked.diagnostics)
        assertFalse("JBSWY3DPEHPK3PXP" in String(locked.bytes, Charsets.UTF_8))
        val keys = TotpKeys(lock.keyId, Vectors.hex(tkHex), null)
        val open = CxfExport.export(snap, listOf(id), { emptyMap() }, 1_800_000_000, random, unseal = { TotpLock.requireSecret(it, keys) })
        assertEquals(emptyList(), open.diagnostics)
        assertTrue("JBSWY3DPEHPK3PXP" in String(open.bytes, Charsets.UTF_8))
    }
}
