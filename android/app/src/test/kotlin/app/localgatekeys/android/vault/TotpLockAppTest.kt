package app.localgatekeys.android.vault

import app.localgatekeys.android.editor.CountingStore
import app.localgatekeys.android.editor.EditorKind
import app.localgatekeys.android.editor.EditorModel
import app.localgatekeys.android.editor.SaveResult
import app.localgatekeys.android.editor.storedRecord
import app.localgatekeys.android.i18n.EnglishTxt
import app.localgatekeys.android.settings.TotpUnlockTime
import app.localgatekeys.android.share.ItemSharing
import app.localgatekeys.android.trash.LocalData
import app.localgatekeys.android.trash.LocalDataHosting
import app.localgatekeys.android.unlock.CountingRandom
import app.localgatekeys.android.unlock.TestClock
import app.localgatekeys.core.crypto.Argon2id
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.json.JsonValue.Obj
import app.localgatekeys.core.totp.TotpLock
import app.localgatekeys.core.totp.TotpLockRecord
import app.localgatekeys.core.totp.TotpSecret
import app.localgatekeys.core.sync.CollectionStates
import app.localgatekeys.android.collections.CollectionsModel
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.totp.TotpKeys
import org.junit.Before
import org.junit.Test
import java.security.MessageDigest

/** A fast stand-in for Argon2id (the real one is covered by the core vector tests): SHA-256 counter blocks. */
private class FastArgon : Argon2id {
    override fun derive(password: ByteArray, salt: ByteArray, memoryKiB: Int, iterations: Int, parallelism: Int, length: Int): ByteArray {
        val out = ByteArray(length)
        var block = 0
        var off = 0
        while (off < length) {
            val md = MessageDigest.getInstance("SHA-256")
            md.update(password); md.update(salt); md.update(block++.toByte())
            val d = md.digest()
            val n = minOf(d.size, length - off)
            System.arraycopy(d, 0, out, off, n)
            off += n
        }
        return out
    }
}

private class MemLocal(var data: LocalData = LocalData.EMPTY) : LocalDataHosting {
    override val localData: LocalData get() = data
    override fun commitLocalData(data: LocalData) {
        this.data = data
    }
}

class TotpLockAppTest {
    private var elapsed = 0L
    private val state = TotpLockState { elapsed }
    private val argon = FastArgon()
    private val clock = TestClock(1_800_000_000L)
    private var time = TotpUnlockTime.FIVE_MINUTES

    private val secretLogin = rec(
        "id" to s("w2"), "kind" to s("web"), "label" to s("Second"), "username" to s("u2"), "password" to s("p2"),
        "scope" to rec("origin" to s("https://second.example")), "tags" to strs(), "favorite" to JsonValue.Bool(false),
        "updated_at" to i(1_790_000_000),
        "totp" to rec("algorithm" to s("SHA1"), "digits" to i(6), "period" to i(30), "secret" to s("GEZDGNBVGY3TQOJQ")),
    )

    private fun vault(
        store: CountingStore,
        local: MemLocal = MemLocal(),
        master: String? = null,
        background: (() -> Unit) -> Unit = { it() },
        random: CountingRandom = CountingRandom(),
    ) = TotpLockVault(
        store, local, state, { time }, clock, random, argon,
        isMasterPassword = { pw -> master != null && String(pw, Charsets.UTF_8) == master },
        background = background,
    )

    private fun totpOf(store: CountingStore, id: String): Map<String, JsonValue>? {
        val w = store.snapshot.records[id] as Obj
        return TotpLock.totpOf((w.fields["record"] as Obj).fields)
    }

    @Before fun setUp() {
        TotpLockState.shared = state
    }

    @After fun tearDown() {
        TotpLockState.shared = TotpLockState()
        TotpLockVault.current = null
    }

    // MARK: TotpLockState

    @Test fun state_expires_and_wipes_the_keys() {
        val (keys, _) = TotpLock.create("long-enough".toByteArray(), CountingRandom(), argon)
        val initialVersion = state.availabilityVersion.value
        state.unlock(keys, TotpUnlockTime.THIRTY_SECONDS)
        assertEquals(initialVersion + 1, state.availabilityVersion.value)
        assertTrue(state.isUnlocked)
        assertEquals(30L, state.remainingSeconds())
        assertEquals(30_000L, state.nextExpiryDelayMillis())
        elapsed += 29_000
        assertTrue(state.isUnlocked)
        assertEquals(1_000L, state.nextExpiryDelayMillis())
        elapsed += 1_000
        assertFalse(state.isUnlocked)
        assertTrue(keys.wiped)
        assertFalse(state.unlocked.value)
        assertEquals(initialVersion + 2, state.availabilityVersion.value)
        assertNull(state.nextExpiryDelayMillis())
    }

    @Test fun locking_one_scope_changes_availability_and_wipes_its_keys() {
        val (keys, _) = TotpLock.create("long-enough".toByteArray(), CountingRandom(), argon)
        val (otherKeys, _) = TotpLock.create("long-enough".toByteArray(), CountingRandom(), argon)
        val initialVersion = state.availabilityVersion.value
        state.unlock(keys, TotpUnlockTime.THIRTY_SECONDS, scope = "share")
        state.unlock(otherKeys, TotpUnlockTime.THIRTY_SECONDS, scope = "other-share")
        assertEquals(30_000L, state.nextExpiryDelayMillis())
        state.lock("share")
        assertTrue(keys.wiped)
        assertFalse(otherKeys.wiped)
        assertTrue(state.unlocked.value)
        assertEquals(30_000L, state.nextExpiryDelayMillis())
        assertEquals(initialVersion + 3, state.availabilityVersion.value)
        state.lock()
        assertTrue(otherKeys.wiped)
    }

    @Test fun background_locks_only_under_one_hour() {
        val (k1, _) = TotpLock.create("long-enough".toByteArray(), CountingRandom(), argon)
        state.unlock(k1, TotpUnlockTime.ONE_HOUR)
        state.backgrounded(TotpUnlockTime.ONE_HOUR)
        assertTrue(state.isUnlocked)
        state.backgrounded(TotpUnlockTime.FIVE_MINUTES)
        assertFalse(state.isUnlocked)
        assertTrue(k1.wiped)
        val (k2, _) = TotpLock.create("long-enough".toByteArray(), CountingRandom(), argon)
        state.unlock(k2, TotpUnlockTime.UNTIL_APP_LOCKS)
        elapsed += 10L * 24 * 3600 * 1000
        assertTrue(state.isUnlocked)
        assertNull(state.remainingSeconds())
        state.lock()
        assertTrue(k2.wiped)
    }

    @Test fun wrong_passwords_are_throttled() {
        val (keys, lock) = TotpLock.create("right-password".toByteArray(), CountingRandom(), argon)
        keys.wipe()
        repeat(TotpLockState.MAX_TRIES) {
            try {
                state.unlockWith(lock, "wrong-password".toByteArray(), time, argon)
                fail()
            } catch (e: TotpUnlockException) {
                assertEquals(TotpUnlockException.Kind.WRONG_PASSWORD, e.kind)
            }
        }
        assertEquals(30L, state.waitSeconds())
        try {
            state.unlockWith(lock, "right-password".toByteArray(), time, argon)
            fail()
        } catch (e: TotpUnlockException) {
            assertEquals(TotpUnlockException.Kind.THROTTLED, e.kind)
        }
        elapsed += 30_000
        state.unlockWith(lock, "right-password".toByteArray(), time, argon)
        assertTrue(state.isUnlocked)
    }

    // MARK: TotpLockVault

    @Test fun enable_seals_every_secret_and_codes_still_work_while_unlocked() {
        val store = CountingStore(snapshot(listOf(webLogin, secretLogin)))
        val local = MemLocal()
        val v = vault(store, local)
        assertFalse(v.isOn())
        val before = TotpState.of(VaultItem.items(store.snapshot).first { it.id == "w1" }, clock.now)?.code
        v.enable("two-factor-pw", "two-factor-pw")
        assertTrue(v.isOn())
        assertNotNull(TotpLockVault.prefOf(local.data))
        for (id in listOf("w1", "w2")) {
            val t = totpOf(store, id)!!
            assertTrue(TotpLock.isSealed(t))
            assertNull(t["secret"])
        }
        assertTrue(state.isUnlocked)
        val item = VaultItem.items(store.snapshot).first { it.id == "w1" }
        assertEquals(before, TotpState.of(item, clock.now)?.code)
        v.lockNow()
        assertNull(TotpState.of(item, clock.now))
        assertTrue(TotpState.isLocked(item.record))
        v.unlock("two-factor-pw")
        assertEquals(before, TotpState.of(item, clock.now)?.code)
    }

    @Test fun enable_checks_the_passwords() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val v = vault(store, master = "the-app-password")
        fun kind(a: String, b: String) = try {
            v.enable(a, b); null
        } catch (e: TotpLockVaultException) {
            e.kind
        }
        assertEquals(TotpLockVaultException.Kind.TOO_SHORT, kind("short", "short"))
        assertEquals(TotpLockVaultException.Kind.MISMATCH, kind("long-enough-1", "long-enough-2"))
        assertEquals(TotpLockVaultException.Kind.SAME_AS_MASTER, kind("the-app-password", "the-app-password"))
        assertEquals(0, store.commits)
    }

    @Test fun disable_restores_plain_secrets() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val local = MemLocal()
        val v = vault(store, local)
        val plain = totpOf(store, "w1")
        v.enable("two-factor-pw", "two-factor-pw")
        v.lockNow()
        try {
            v.disable("not-the-password")
            fail()
        } catch (e: TotpLockVaultException) {
            assertEquals(TotpLockVaultException.Kind.WRONG_PASSWORD, e.kind)
        }
        v.disable("two-factor-pw")
        assertFalse(v.isOn())
        assertEquals(plain!!["secret"], totpOf(store, "w1")!!["secret"])
        assertFalse(TotpLock.isSealed(totpOf(store, "w1")))
        assertNull(TotpLockVault.prefOf(local.data))
        assertFalse(state.isUnlocked)
    }

    @Test fun change_keeps_the_sealed_secrets_and_takes_the_new_password() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val v = vault(store)
        v.enable("two-factor-pw", "two-factor-pw")
        val sealedBefore = totpOf(store, "w1")!!["sealed"]
        v.change("two-factor-pw", "another-pw-2", "another-pw-2")
        assertEquals(sealedBefore, totpOf(store, "w1")!!["sealed"])
        v.lockNow()
        try {
            v.unlock("two-factor-pw")
            fail()
        } catch (e: TotpLockVaultException) {
            assertEquals(TotpLockVaultException.Kind.WRONG_PASSWORD, e.kind)
        }
        v.unlock("another-pw-2")
        assertTrue(state.isUnlocked)
    }

    @Test fun forget_removes_sealed_secrets_and_keeps_the_logins() {
        val store = CountingStore(snapshot(listOf(webLogin, secretLogin)))
        val v = vault(store)
        v.enable("two-factor-pw", "two-factor-pw")
        v.lockNow()
        v.forget()
        assertNull(totpOf(store, "w1"))
        assertNull(totpOf(store, "w2"))
        assertEquals(2, VaultItem.items(store.snapshot).size)
    }

    // MARK: Editor

    private fun editorFor(store: CountingStore, id: String, v: TotpLockVault): EditorModel {
        TotpLockVault.current = v
        val item = VaultItem.items(store.snapshot).first { it.id == id }
        return EditorModel(store, item, EditorKind.WEB, { true }, clock, CountingRandom(), EnglishTxt())
    }

    @Test fun editor_keeps_a_sealed_secret_through_other_edits_while_locked() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val v = vault(store)
        v.enable("two-factor-pw", "two-factor-pw")
        v.lockNow()
        val sealed = totpOf(store, "w1")
        val e = editorFor(store, "w1", v)
        assertTrue(e.totpSealedKept)
        assertEquals("", e.value("totp"))
        e.set("label", "Renamed")
        assertEquals(e.error, SaveResult.SAVED, e.save())
        assertEquals(sealed, totpOf(store, "w1"))
        assertEquals("Renamed", (storedRecord(store)["label"] as JsonValue.Str).v)
    }

    @Test fun editor_needs_unlock_to_store_a_new_secret_and_seals_it_after() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val v = vault(store)
        v.enable("two-factor-pw", "two-factor-pw")
        v.lockNow()
        val commits = store.commits
        val e = editorFor(store, "w1", v)
        e.set("totp", "GEZDGNBVGY3TQOJQ")
        assertEquals(SaveResult.INVALID, e.save())
        assertTrue(e.state.value.totpNeedsUnlock)
        assertEquals(commits, store.commits)
        v.unlock("two-factor-pw")
        assertEquals(e.error, SaveResult.SAVED, e.save())
        val t = totpOf(store, "w1")!!
        assertTrue(TotpLock.isSealed(t))
        assertNull(t["secret"])
        assertEquals("GEZDGNBVGY3TQOJQ", TotpState.secretOf(t))
    }

    @Test fun editor_removes_a_sealed_secret_without_the_password() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val v = vault(store)
        v.enable("two-factor-pw", "two-factor-pw")
        v.lockNow()
        val e = editorFor(store, "w1", v)
        e.removeSealedTotp()
        assertEquals(e.error, SaveResult.SAVED, e.save())
        assertNull(totpOf(store, "w1"))
    }

    // MARK: Sharing

    @Test fun sharing_leaves_a_locked_secret_out_and_unseals_an_unlocked_one() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val v = vault(store)
        v.enable("two-factor-pw", "two-factor-pw")
        val record = (store.snapshot.records["w1"] as Obj).fields["record"].let { (it as Obj).fields }
        val (open, leftOut) = ItemSharing.forShare(record, state)
        assertFalse(leftOut)
        assertEquals("JBSWY3DPEHPK3PXP", (TotpLock.totpOf(open)!!["secret"] as JsonValue.Str).v)
        v.lockNow()
        val (closed, out) = ItemSharing.forShare(record, state)
        assertTrue(out)
        assertNull(TotpLock.totpOf(closed))
    }

    @Test fun throttle_state_is_shared_between_unlocks() {
        val pw = "x".repeat(8).toByteArray()
        val (keys, lock) = TotpLock.create(pw, CountingRandom(), argon)
        val tk = keys.primary()!!
        val again = state.unwrapCounted(lock, pw, argon)
        assertArrayEquals(tk, again)
        // Wrong tries count in the one state: after the free ones, every try waits, the right password and the other
        // entry (several locks of the key id) too, until the wait has passed.
        val wrong = "y".repeat(8).toByteArray()
        var tries = 0
        while (state.waitSeconds(lock.keyId) == 0L) {
            val e = runCatching { state.unwrapCounted(lock, wrong, argon) }.exceptionOrNull() as TotpUnlockException
            assertEquals(TotpUnlockException.Kind.WRONG_PASSWORD, e.kind)
            tries++
            assertTrue("never throttled after $tries wrong tries", tries <= 10)
        }
        val wait = state.waitSeconds(lock.keyId)
        for (attempt in listOf({ state.unwrapCounted(lock, pw, argon) }, { state.unwrapAnyCounted(listOf(lock), pw, argon).first })) {
            val e = runCatching(attempt).exceptionOrNull() as TotpUnlockException
            assertEquals(TotpUnlockException.Kind.THROTTLED, e.kind)
        }
        elapsed += wait * 1000
        assertArrayEquals(tk, state.unwrapCounted(lock, pw, argon))
        assertEquals("a success clears the count", 0L, state.waitSeconds(lock.keyId))
    }

    // MARK: Shared collections (spec section 8): typed items follow the share lock, web logins are personal

    private val family = "c0000000-0000-4000-8000-0000000000f1"
    private val A1 = "00000000-0000-4000-8000-0000000000a1"
    private val A2 = "00000000-0000-4000-8000-0000000000a2"

    private fun withId(r: Obj, id: String) = Obj(LinkedHashMap(r.fields).apply { put("id", s(id)) })

    private val A3 = "00000000-0000-4000-8000-0000000000a3"
    private val A4 = "00000000-0000-4000-8000-0000000000a4"

    /** A typed app login (namespace `item`): what the share sync sends to members. */
    private fun typed(id: String, secret: String, title: String = "Bank") = rec(
        "id" to s(id), "kind" to s("app_login"), "title" to s(title), "created_at" to i(1_790_000_000), "updated_at" to i(1_790_000_000),
        "favorite" to JsonValue.Bool(false), "tags" to strs(),
        "payload" to rec(
            "app" to s(title), "username" to s("u-$id"), "password" to s("p-$id"), "android_package" to s(""), "notes" to s(""),
            "template_id" to JsonValue.Null,
            "totp" to rec("algorithm" to s("SHA1"), "digits" to i(6), "period" to i(30), "secret" to s(secret)),
        ),
    )

    /**
     * A1 a personal web login; A2 a typed app login in "Family" (a shared record); A3 a web login in "Family" (never sent:
     * personal); A4 a personal typed app login. "Family" is shared by this person ([role] of the `csl:` link).
     */
    private fun sharedStore(role: String = "owner"): CountingStore {
        val base = snapshot(listOf(withId(webLogin, A1), typed(A2, "GEZDGNBVGY3TQOJQ"), withId(secretLogin, A3), typed(A4, "MFRGGZDFMZTWQ2LK", "Shop")))
        val records = LinkedHashMap(base.records)
        records[CollectionStates.CATALOG_PREFIX + family] =
            CollectionStates.wrapper(CollectionStates.catalog(family, "Family", "", 1_790_000_000L, 1_790_000_000L))
        for (id in listOf(A2, A3)) records[CollectionStates.MEMBERSHIP_PREFIX + id] = CollectionStates.wrapper(CollectionStates.membership(id, listOf(family)))
        records[CollectionStates.LINK_PREFIX + family] = CollectionStates.wrapper(CollectionStates.link(family, "edit", role))
        return CountingStore(base.copy(records = records))
    }

    private fun item(store: CountingStore, id: String) = VaultItem.items(store.snapshot).first { it.id == id }

    @Test fun personal_turn_on_and_change_leave_shared_records_plain_and_seal_web_logins_in_shared_collections() {
        val store = sharedStore()
        val v = vault(store)
        val plain = totpOf(store, A2)
        v.enable("two-factor-pw", "two-factor-pw")
        assertTrue(TotpLock.isSealed(totpOf(store, A1)))
        // A web login in a shared collection is never sent to members: personal, so sealed.
        assertTrue(TotpLock.isSealed(totpOf(store, A3)))
        assertTrue(TotpLock.isSealed(totpOf(store, A4)))
        assertEquals(plain, totpOf(store, A2))
        assertEquals(1, v.status().sharedPlain)
        assertEquals(3, v.status().sealed)
        v.change("two-factor-pw", "another-pw-2", "another-pw-2")
        assertEquals(plain, totpOf(store, A2))
        v.disable("another-pw-2")
        assertEquals(plain, totpOf(store, A2))
    }

    @Test fun the_editor_leaves_a_shared_record_plain_while_its_collection_has_no_share_lock() {
        val store = sharedStore()
        val v = vault(store)
        v.enable("two-factor-pw", "two-factor-pw")
        v.lockNow()
        val e = editorFor(store, A2, v)
        e.set("totp", "JBSWY3DPEHPK3PXP")
        assertEquals(e.error, SaveResult.SAVED, e.save())
        val t = totpOf(store, A2)!!
        assertFalse(TotpLock.isSealed(t))
        assertEquals("JBSWY3DPEHPK3PXP", (t["secret"] as JsonValue.Str).v)
    }

    @Test fun moving_a_sealed_typed_item_into_an_unlocked_shared_collection_unseals_it_or_asks_to_unlock() {
        val store = sharedStore()
        val v = vault(store)
        v.enable("two-factor-pw", "two-factor-pw")
        v.lockNow()
        val m = CollectionsModel(store, null, clock, EnglishTxt())
        val commits = store.commits
        assertFalse(m.setMemberships(A4, "app_login", setOf(family)))
        assertEquals(EnglishTxt().s(app.localgatekeys.android.R.string.totp_lock_move_needs_unlock), m.state.value.message)
        assertEquals(commits, store.commits)
        assertTrue(TotpLock.isSealed(totpOf(store, A4)))
        v.unlock("two-factor-pw")
        val before = ((store.snapshot.records[A4] as Obj).fields["record"] as Obj).fields["updated_at"] as JsonValue.Int
        assertTrue(m.setMemberships(A4, "app_login", setOf(family)))
        val t = totpOf(store, A4)!!
        assertFalse(TotpLock.isSealed(t))
        assertEquals("MFRGGZDFMZTWQ2LK", (t["secret"] as JsonValue.Str).v)
        val after = ((store.snapshot.records[A4] as Obj).fields["record"] as Obj).fields["updated_at"] as JsonValue.Int
        assertTrue(after.v > before.v)
        // A web login moved into the shared collection stays personal: sealed as it was.
        val w = totpOf(store, A1)
        assertTrue(m.setMemberships(A1, "web", setOf(family)))
        assertEquals(w, totpOf(store, A1))
    }

    // MARK: Recovery code (spec section 7)

    @Test fun turn_on_gives_a_recovery_code_that_sets_a_new_password_and_keeps_the_pair() {
        val store = CountingStore(snapshot(listOf(webLogin, secretLogin)))
        val local = MemLocal()
        val v = vault(store, local)
        val r = v.enable("two-factor-pw", "two-factor-pw")
        assertEquals(29, r.recoveryCode.length)
        assertFalse(r.toString().contains(r.recoveryCode))
        assertTrue(v.status().recovery)
        val before = TotpState.of(item(store, "w1"), clock.now)?.code
        v.lockNow()
        // Typed in lower case with spaces: normalised.
        val typedCode = r.recoveryCode.lowercase().replace("-", " ")
        v.recover(typedCode, "brand-new-pw-1", "brand-new-pw-1")
        assertEquals(before, TotpState.of(item(store, "w1"), clock.now)?.code)
        val lock = TotpLock.lockOf(totpOf(store, "w1"))!!
        assertTrue(lock.hasRecovery)
        assertEquals(lock, TotpLockVault.prefOf(local.data))
        v.lockNow()
        assertEquals(TotpLockVaultException.Kind.WRONG_PASSWORD, kindOf { v.unlock("two-factor-pw") })
        v.unlock("brand-new-pw-1")
        v.lockNow()
        // The same code still works (the pair is kept).
        v.recover(r.recoveryCode, "brand-new-pw-2", "brand-new-pw-2")
        assertTrue(v.status().unlocked)
    }

    @Test fun wrong_recovery_codes_count_in_the_throttle_and_malformed_ones_do_not() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val v = vault(store)
        val code = v.enable("two-factor-pw", "two-factor-pw").recoveryCode
        v.lockNow()
        repeat(10) { assertEquals(TotpLockVaultException.Kind.RECOVERY_FORMAT, kindOf { v.recover("ABCD-1234", "brand-new-pw-1", "brand-new-pw-1") }) }
        assertEquals(0, state.waitSeconds())
        val wrong = (if (code[0] == 'A') "B" else "A") + code.substring(1)
        repeat(4) { assertEquals(TotpLockVaultException.Kind.WRONG_PASSWORD, kindOf { v.recover(wrong, "brand-new-pw-1", "brand-new-pw-1") }) }
        assertEquals(TotpLockVaultException.Kind.WRONG_PASSWORD, kindOf { v.recover(wrong, "brand-new-pw-1", "brand-new-pw-1") })
        assertTrue(state.waitSeconds() > 0)
        // One throttle for passwords and codes.
        assertEquals(TotpLockVaultException.Kind.THROTTLED, kindOf { v.unlock("two-factor-pw") })
        assertEquals(TotpLockVaultException.Kind.THROTTLED, kindOf { v.recover(code, "brand-new-pw-1", "brand-new-pw-1") })
        elapsed += 31_000
        v.recover(code, "brand-new-pw-1", "brand-new-pw-1")
        assertTrue(v.status().unlocked)
    }

    @Test fun a_new_recovery_code_needs_unlock_and_retires_the_old_one() {
        val store = CountingStore(snapshot(listOf(webLogin, secretLogin)))
        val v = vault(store)
        val old = v.enable("two-factor-pw", "two-factor-pw").recoveryCode
        v.lockNow()
        assertEquals(TotpLockVaultException.Kind.LOCKED, kindOf { v.newRecoveryCode() })
        v.unlock("two-factor-pw")
        val fresh = v.newRecoveryCode()
        assertTrue(fresh != old)
        for (id in listOf("w1", "w2")) assertTrue(TotpLock.lockOf(totpOf(store, id))!!.hasRecovery)
        v.lockNow()
        assertEquals(TotpLockVaultException.Kind.WRONG_PASSWORD, kindOf { v.recover(old, "brand-new-pw-1", "brand-new-pw-1") })
        v.recover(fresh, "brand-new-pw-1", "brand-new-pw-1")
        // The password still opens too.
        v.lockNow()
        v.unlock("brand-new-pw-1")
    }

    @Test fun an_older_lock_without_a_recovery_pair_gets_one_while_unlocked() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val (keys, created) = TotpLock.create("two-factor-pw".toByteArray(), otherRandom(3), argon)
        val bare = TotpLockRecord(created.keyId, created.salt, created.t, created.m, created.p, created.wrapped)
        putTotp(store, "w1", TotpLock.sealDict(totpOf(store, "w1")!!, keys.primary()!!, bare, CountingRandom()))
        val v = vault(store)
        assertFalse(v.status().recovery)
        assertEquals(TotpLockVaultException.Kind.NO_RECOVERY, kindOf { v.recover("AAAAA-AAAAA-AAAAA-AAAAA-AAAAA", "brand-new-pw-1", "brand-new-pw-1") })
        assertEquals(0, state.waitSeconds())
        v.unlock("two-factor-pw")
        val code = v.newRecoveryCode()
        assertTrue(v.status().recovery)
        v.lockNow()
        v.recover(code, "brand-new-pw-1", "brand-new-pw-1")
    }

    // MARK: Share locks (spec section 8)

    @Test fun the_owner_locks_a_shared_collection_and_personal_actions_never_touch_it() {
        val store = sharedStore()
        val local = MemLocal()
        val v = vault(store, local)
        v.enable("two-factor-pw", "two-factor-pw")
        val personalA1 = totpOf(store, A1)
        val code = TotpState.of(item(store, A2), clock.now)?.code
        val r = v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        assertEquals(0, r.leftPlain)
        val t = totpOf(store, A2)!!
        assertTrue(TotpLock.isSealed(t))
        val shareLock = TotpLock.lockOf(t)!!
        assertTrue(shareLock.hasRecovery)
        assertTrue(shareLock.keyId != TotpLock.lockOf(personalA1)!!.keyId)
        // Personal records stay as they were; the owner's pref is kept apart from the personal one.
        assertEquals(personalA1, totpOf(store, A1))
        assertEquals(shareLock, TotpLockVault(store, local, state, { time }, clock, CountingRandom(), argon).sharePrefs()[family])
        val st = v.shareStatus(family)
        assertTrue(st.enabled && st.owner && st.unlocked)
        assertEquals("Family", st.name)
        assertEquals(1, st.sealed)
        assertEquals(0, v.status().sharedPlain)
        assertEquals(1, v.status().sharedLocked)
        // Readers open the share-sealed secret with the share's key.
        assertEquals(code, TotpState.of(item(store, A2), clock.now)?.code)
        v.shareLockNow(family)
        assertNull(TotpState.of(item(store, A2), clock.now))
        assertTrue(v.status().unlocked)
        assertEquals(TotpScope.Share(family), v.unlockScopeFor(totpOf(store, A2)))
        // The personal password never opens it; the share password does.
        assertEquals(TotpLockVaultException.Kind.WRONG_PASSWORD, kindOf { v.shareUnlock(family, "two-factor-pw") })
        v.shareUnlock(family, "family-2fa-pw")
        assertEquals(code, TotpState.of(item(store, A2), clock.now)?.code)
        // Personal change and off leave the share-sealed record alone.
        v.change("two-factor-pw", "another-pw-2", "another-pw-2")
        assertEquals(t, totpOf(store, A2))
        v.disable("another-pw-2")
        assertEquals(t, totpOf(store, A2))
        assertFalse(TotpLock.isSealed(totpOf(store, A1)))
        // Share change keeps the sealed string and the pair; share off restores the plain secret.
        v.shareChange(family, "family-2fa-pw", "family-2fa-pw-2", "family-2fa-pw-2")
        assertEquals(t["sealed"], totpOf(store, A2)!!["sealed"])
        assertEquals(shareLock.rwrapped!!.toList(), TotpLock.lockOf(totpOf(store, A2))!!.rwrapped!!.toList())
        v.shareLockNow(family)
        v.shareRecover(family, r.recoveryCode, "family-2fa-pw-3", "family-2fa-pw-3")
        assertEquals(code, TotpState.of(item(store, A2), clock.now)?.code)
        v.shareDisable(family, "family-2fa-pw-3")
        assertFalse(TotpLock.isSealed(totpOf(store, A2)))
        assertEquals("GEZDGNBVGY3TQOJQ", (totpOf(store, A2)!!["secret"] as JsonValue.Str).v)
        assertNull(TotpGovernance.sharePrefsOf(local.data)[family])
    }

    @Test fun a_member_cannot_manage_the_share_lock_but_unlocks_it() {
        val ownerStore = sharedStore()
        val owner = vault(ownerStore)
        owner.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        val sealed = totpOf(ownerStore, A2)!!
        state.lock()
        val store = sharedStore(role = "member")
        putTotp(store, A2, sealed)
        val v = vault(store)
        assertEquals(TotpLockVaultException.Kind.NOT_OWNER, kindOf { v.shareEnable(family, "x-password-1", "x-password-1") })
        assertEquals(TotpLockVaultException.Kind.NOT_OWNER, kindOf { v.shareDisable(family, "family-2fa-pw") })
        val st = v.shareStatus(family)
        assertTrue(st.enabled)
        assertFalse(st.owner)
        assertNull(TotpState.of(item(store, A2), clock.now))
        v.shareUnlock(family, "family-2fa-pw")
        assertNotNull(TotpState.of(item(store, A2), clock.now))
        // The personal lock stays off: a share lock is not personal.
        assertFalse(v.isOn())
    }

    @Test fun saves_and_moves_seal_under_the_governing_share_lock() {
        val store = sharedStore()
        val v = vault(store)
        v.enable("two-factor-pw", "two-factor-pw")
        v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        val shareKey = TotpLock.lockOf(totpOf(store, A2))!!.keyId
        // A personal typed item moved in: opened with the personal key, sealed under the share lock.
        val m = CollectionsModel(store, null, clock, EnglishTxt())
        assertTrue(m.setMemberships(A4, "app_login", setOf(family)))
        assertEquals(shareKey, TotpLock.lockOf(totpOf(store, A4))!!.keyId)
        // Moved out again: back under the personal lock.
        assertTrue(m.setMemberships(A4, "app_login", emptySet()))
        val personalKey = TotpLock.lockOf(totpOf(store, A1))!!.keyId
        assertEquals(personalKey, TotpLock.lockOf(totpOf(store, A4))!!.keyId)
        // The editor: a new secret on a shared record needs the share unlocked, then is sealed under it.
        v.shareLockNow(family)
        val e = editorFor(store, A2, v)
        e.set("totp", "JBSWY3DPEHPK3PXP")
        assertEquals(SaveResult.INVALID, e.save())
        assertTrue(e.state.value.totpNeedsUnlock)
        v.shareUnlock(family, "family-2fa-pw")
        assertEquals(e.error, SaveResult.SAVED, e.save())
        val t = totpOf(store, A2)!!
        assertEquals(shareKey, TotpLock.lockOf(t)!!.keyId)
        assertEquals("JBSWY3DPEHPK3PXP", TotpState.secretOf(t, state))
    }

    @Test fun the_editor_asks_for_each_locked_collection_in_turn_when_an_item_moves_between_them() {
        val store = sharedStore()
        val other = "c0000000-0000-4000-8000-0000000000f0" // sorts before family
        val records = LinkedHashMap(store.snapshot.records)
        records[CollectionStates.CATALOG_PREFIX + other] =
            CollectionStates.wrapper(CollectionStates.catalog(other, "Work", "", 1_790_000_000L, 1_790_000_000L))
        records[CollectionStates.LINK_PREFIX + other] = CollectionStates.wrapper(CollectionStates.link(other, "edit", "owner"))
        store.snapshot = store.snapshot.copy(records = records)
        val v = vault(store)
        v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        v.shareEnable(other, "work-2fa-pw-1", "work-2fa-pw-1")
        state.lock()
        // A2 (sealed under Family's lock) moves to Work: Family's key opens it, Work's seals it.
        val e = editorFor(store, A2, v)
        e.loadCollections()
        e.setPicked(setOf(other))
        val commits = store.commits
        assertEquals(SaveResult.INVALID, e.save())
        assertEquals(commits, store.commits)
        assertTrue(e.state.value.totpNeedsUnlock)
        assertEquals(listOf(TotpScope.Share(family), TotpScope.Share(other)), e.state.value.totpUnlockScopes)
        // The prompt the editor shows is the collection's own (as the code tile's), one lock at a time.
        v.unlock(e.state.value.totpUnlockScopes.first(), "family-2fa-pw")
        e.totpUnlocked()
        assertEquals(listOf(TotpScope.Share(other)), e.state.value.totpUnlockScopes)
        assertTrue(e.state.value.totpNeedsUnlock)
        v.unlock(e.state.value.totpUnlockScopes.first(), "work-2fa-pw-1")
        e.totpUnlocked()
        assertFalse(e.state.value.totpNeedsUnlock)
        assertEquals(emptyList<TotpScope>(), e.state.value.totpUnlockScopes)
        assertEquals(e.error, SaveResult.SAVED, e.save())
        assertEquals(TotpScope.Share(other), v.governance().scopeOf(A2))
        assertEquals("GEZDGNBVGY3TQOJQ", TotpState.secretOf(totpOf(store, A2)!!, state))
        // Moving out to personal (lock off): only Work's key is needed; a locked personal scope is never asked for.
        state.lock()
        e.setPicked(emptySet())
        assertEquals(SaveResult.INVALID, e.save())
        assertEquals(listOf(TotpScope.Share(other)), e.state.value.totpUnlockScopes)
    }

    private val other = "c0000000-0000-4000-8000-0000000000f0" // sorts before family

    /** [sharedStore] plus a second shared collection "Work" ([other]) this person owns. */
    private fun twoSharedStore(): CountingStore {
        val store = sharedStore()
        val records = LinkedHashMap(store.snapshot.records)
        records[CollectionStates.CATALOG_PREFIX + other] =
            CollectionStates.wrapper(CollectionStates.catalog(other, "Work", "", 1_790_000_000L, 1_790_000_000L))
        records[CollectionStates.LINK_PREFIX + other] = CollectionStates.wrapper(CollectionStates.link(other, "edit", "owner"))
        store.snapshot = store.snapshot.copy(records = records)
        return store
    }

    /** Writes [id]'s memberships straight into the store (old or concurrent data no check saw). */
    private fun putMemberships(store: CountingStore, id: String, cids: List<String>) {
        val records = LinkedHashMap(store.snapshot.records)
        records[CollectionStates.MEMBERSHIP_PREFIX + id] = CollectionStates.wrapper(CollectionStates.membership(id, cids))
        store.snapshot = store.snapshot.copy(records = records)
    }

    @Test fun a_locked_code_stays_in_one_shared_collection() {
        val store = twoSharedStore()
        val v = vault(store)
        v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        TotpLockVault.current = v
        val before = store.snapshot
        // Adding A2 (under Family's lock) to Work is refused, nothing changed.
        val m = CollectionsModel(store, null, clock, EnglishTxt())
        assertFalse(m.setMemberships(A2, "app_login", setOf(family, other)))
        assertSame(before, store.snapshot)
        val e = try {
            v.regovern(
                StoreChange(before.revision, LinkedHashMap(before.records).apply {
                    put(CollectionStates.MEMBERSHIP_PREFIX + A2, CollectionStates.wrapper(CollectionStates.membership(A2, listOf(family, other))))
                }, before.meta, before.sync),
                before, listOf(A2), 1_800_000_000L,
            ); null
        } catch (x: TotpLockVaultException) {
            x
        }
        assertEquals(TotpLockVaultException.Kind.SHARE_MULTI, e?.kind)
        // Turning a share lock on while a TOTP item of the collection is in another shared one is refused.
        putMemberships(store, A4, listOf(family, other))
        val snap = store.snapshot
        assertEquals(TotpLockVaultException.Kind.SHARE_MULTI, kindOf { v.shareEnable(other, "work-2fa-pw-1", "work-2fa-pw-1") })
        assertSame(snap, store.snapshot)
        assertFalse(v.governance().isOn(TotpScope.Share(other)))
    }

    @Test fun the_current_share_lock_counts_only_items_in_exactly_that_collection() {
        val store = twoSharedStore()
        val v = vault(store)
        v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        val familyKey = TotpLock.lockOf(totpOf(store, A2))!!.keyId
        // Old data: A2 (sealed under Family's key) also in Work. Without the owner's prefs (a member, a second device)
        // Work never takes Family's key, and Family has no item of its own left to read it from.
        putMemberships(store, A2, listOf(family, other))
        val g = TotpGovernance.of(store.snapshot, null, emptyMap())
        assertFalse(g.isOn(TotpScope.Share(other)))
        assertFalse(g.isOn(TotpScope.Share(family)))
        assertNull(g.scopeOf(A2))
        // The owner's device: Work, the lower id, governs A2, but only Family was turned on here, so Work has no lock
        // at all; above all it never takes Family's key.
        val o = v.governance()
        val workLock = o.lockOf(TotpScope.Share(other))
        assertNull("Work was never turned on, so it has no lock (got ${workLock?.keyId}, Family's is $familyKey)", workLock)
    }

    @Test fun a_pref_with_only_plain_codes_is_off_and_dropped() {
        val store = sharedStore()
        val local = MemLocal()
        val v = vault(store, local)
        v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        assertTrue(v.sharePrefs().containsKey(family))
        // Turned off on another device: the items come back plain, the pref here is stale.
        putTotp(store, A2, rec("algorithm" to s("SHA1"), "digits" to i(6), "period" to i(30), "secret" to s("GEZDGNBVGY3TQOJQ")).fields)
        val g = v.governance()
        assertFalse(g.isOn(TotpScope.Share(family)))
        assertTrue(family in g.staleSharePrefs)
        assertFalse(v.shareStatus(family).enabled)
        assertFalse(v.sharePrefs().containsKey(family))
    }

    @Test fun sharing_a_collection_stores_personal_sealed_items_plain_in_the_same_save() {
        val store = sharedStore()
        val work = "c0000000-0000-4000-8000-0000000000f2"
        val records = LinkedHashMap(store.snapshot.records)
        records[CollectionStates.CATALOG_PREFIX + work] =
            CollectionStates.wrapper(CollectionStates.catalog(work, "Work", "", 1_790_000_000L, 1_790_000_000L))
        records[CollectionStates.MEMBERSHIP_PREFIX + A4] = CollectionStates.wrapper(CollectionStates.membership(A4, listOf(work)))
        store.snapshot = store.snapshot.copy(records = records)
        val v = vault(store)
        v.enable("personal-pw-1", "personal-pw-1")
        TotpLockVault.current = v
        assertTrue(TotpLock.isSealed(totpOf(store, A4)))
        fun share() {
            val snap = store.snapshot
            val next = LinkedHashMap(snap.records)
            next[CollectionStates.LINK_PREFIX + work] = CollectionStates.wrapper(CollectionStates.link(work, "edit", "owner"))
            TotpLockVault.regoverning(store, { 1_800_000_000L }, state).commit(StoreChange(snap.revision, next, snap.meta, snap.sync))
        }
        // Personal codes locked: the share start fails, nothing changes.
        state.lock()
        val before = store.snapshot
        val e = try {
            share(); null
        } catch (x: TotpLockVaultException) {
            x
        }
        assertEquals(TotpLockVaultException.Kind.LOCKED, e?.kind)
        assertEquals(listOf<TotpScope>(TotpScope.Personal), e!!.needs)
        assertSame(before, store.snapshot)
        // Unlocked: one save shares it and stores A4 plain; A1 (personal, in no collection) stays sealed.
        v.unlock("personal-pw-1")
        val commits = store.commits
        share()
        assertEquals(commits + 1, store.commits)
        assertFalse(TotpLock.isSealed(totpOf(store, A4)))
        assertEquals("MFRGGZDFMZTWQ2LK", TotpState.secretOf(totpOf(store, A4)!!, state))
        assertTrue(TotpLock.isSealed(totpOf(store, A1)))
    }

    @Test fun sharing_a_collection_refuses_an_item_already_under_another_share_lock() {
        val store = sharedStore()
        val work = "c0000000-0000-4000-8000-0000000000f2"
        val records = LinkedHashMap(store.snapshot.records)
        records[CollectionStates.CATALOG_PREFIX + work] =
            CollectionStates.wrapper(CollectionStates.catalog(work, "Work", "", 1_790_000_000L, 1_790_000_000L))
        store.snapshot = store.snapshot.copy(records = records)
        val v = vault(store)
        v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        TotpLockVault.current = v
        putMemberships(store, A2, listOf(family, work))
        val snap = store.snapshot
        val next = LinkedHashMap(snap.records)
        next[CollectionStates.LINK_PREFIX + work] = CollectionStates.wrapper(CollectionStates.link(work, "edit", "owner"))
        assertEquals(
            TotpLockVaultException.Kind.SHARE_MULTI,
            kindOf { TotpLockVault.regoverning(store, { 1_800_000_000L }, state).commit(StoreChange(snap.revision, next, snap.meta, snap.sync)) },
        )
        assertSame(snap, store.snapshot)
    }

    // MARK: Section 8, stop sharing and share lock off

    @Test fun a_collection_that_stops_being_shared_re_stores_its_items_under_the_personal_lock_in_the_same_save() {
        val store = sharedStore()
        val v = vault(store)
        v.enable("personal-pw-1", "personal-pw-1")
        val personalKey = v.currentLock()!!.keyId
        v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        TotpLockVault.current = v
        assertTrue(TotpLock.lockOf(totpOf(store, A2))!!.keyId != personalKey)
        // Locked: the stop fails naming the collection, and nothing changes.
        state.lock(family)
        val commits = store.commits
        val before = store.snapshot
        val e = try {
            app.localgatekeys.android.sync.ShareRuns.forgetLink(store, family); null
        } catch (x: TotpLockVaultException) {
            x
        }
        assertEquals(TotpLockVaultException.Kind.LOCKED, e?.kind)
        assertEquals(listOf(TotpScope.Share(family)), e!!.needs)
        assertEquals("totp-locked", app.localgatekeys.android.sync.ShareRuns.reason(e))
        assertEquals(commits, store.commits)
        assertSame(before, store.snapshot)
        // Unlocked: one commit drops the link and re-seals A2 under the personal lock.
        v.unlock(TotpScope.Share(family), "family-2fa-pw")
        app.localgatekeys.android.sync.ShareRuns.forgetLink(store, family)
        assertEquals(commits + 1, store.commits)
        assertNull(store.snapshot.records[CollectionStates.LINK_PREFIX + family])
        assertEquals(personalKey, TotpLock.lockOf(totpOf(store, A2))!!.keyId)
        assertEquals("GEZDGNBVGY3TQOJQ", TotpState.secretOf(totpOf(store, A2)!!, state))
    }

    @Test fun a_collection_that_stops_being_shared_stores_its_items_plain_when_the_personal_lock_is_off() {
        val store = sharedStore()
        val v = vault(store)
        v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        TotpLockVault.current = v
        assertTrue(TotpLock.isSealed(totpOf(store, A2)))
        app.localgatekeys.android.sync.ShareRuns.forgetLink(store, family)
        assertFalse(TotpLock.isSealed(totpOf(store, A2)))
        assertEquals("GEZDGNBVGY3TQOJQ", TotpState.secretOf(totpOf(store, A2)!!, state))
    }

    /**
     * Old data: Family and Work locked, A2 sealed under Work's key and in both (Work, the lower id, governs it). Returns
     * the vault and Family's key id.
     */
    private fun inBothUnderWork(store: CountingStore): Pair<TotpLockVault, String> {
        val v = vault(store)
        v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        val familyKey = TotpLock.lockOf(totpOf(store, A2))!!.keyId
        v.shareEnable(other, "work-2fa-pw-1", "work-2fa-pw-1")
        TotpLockVault.current = v
        assertTrue(CollectionsModel(store, null, clock, EnglishTxt()).setMemberships(A2, "app_login", setOf(other)))
        putMemberships(store, A2, listOf(family, other))
        assertEquals(TotpScope.Share(other), v.governance().scopeOf(A2))
        assertTrue(TotpLock.lockOf(totpOf(store, A2))!!.keyId != familyKey)
        return v to familyKey
    }

    @Test fun turning_a_share_lock_off_re_seals_under_a_higher_locked_collection_when_its_key_is_unlocked() {
        val store = twoSharedStore()
        val (v, familyKey) = inBothUnderWork(store)
        assertEquals(0, v.shareDisable(other, "work-2fa-pw-1"))
        assertEquals(TotpScope.Share(family), v.governance().scopeOf(A2))
        assertEquals(familyKey, TotpLock.lockOf(totpOf(store, A2))!!.keyId)
        assertEquals("GEZDGNBVGY3TQOJQ", TotpState.secretOf(totpOf(store, A2)!!, state))
        // Work cannot be locked again while A2 is in both.
        assertEquals(TotpLockVaultException.Kind.SHARE_MULTI, kindOf { v.shareEnable(other, "work-2fa-pw-2", "work-2fa-pw-2") })
    }

    @Test fun turning_a_share_lock_off_stores_plain_when_the_next_key_is_locked() {
        val store = twoSharedStore()
        val (v, _) = inBothUnderWork(store)
        state.lock(family)
        assertEquals(0, v.shareDisable(other, "work-2fa-pw-1"))
        assertFalse(TotpLock.isSealed(totpOf(store, A2)))
        assertEquals("GEZDGNBVGY3TQOJQ", TotpState.secretOf(totpOf(store, A2)!!, state))
    }

    @Test fun a_wrong_password_on_turn_off_keeps_the_codes_unlocked() {
        val store = sharedStore()
        val v = vault(store)
        v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        assertTrue(state.isUnlocked(family))
        assertEquals(TotpLockVaultException.Kind.WRONG_PASSWORD, kindOf { v.shareDisable(family, "not-the-password") })
        assertTrue(state.isUnlocked(family))
        v.shareDisable(family, "family-2fa-pw")
        assertFalse(state.isUnlocked(family))
    }

    @Test fun stopping_a_share_re_stores_trash_and_history_copies_too() {
        val store = sharedStore()
        val typedCopy = typed("00000000-0000-4000-8000-0000000000b1", "GEZDGNBVGY3TQOJQ").fields + ("collection_ids" to JsonValue.Arr(listOf(s(family))))
        val local = MemLocal(LocalData.EMPTY.copy(trash = listOf(LocalData.TrashRow.of(Obj(typedCopy), 1L))))
        val v = vault(store, local)
        v.enable("personal-pw-1", "personal-pw-1")
        val personalKey = v.currentLock()!!.keyId
        v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        TotpLockVault.current = v
        fun copy() = TotpLock.totpOf((local.data.trash[0].record() as Obj).fields)
        val shareKey = TotpLock.lockOf(copy())!!.keyId
        assertTrue(shareKey != personalKey)
        app.localgatekeys.android.sync.ShareRuns.forgetLink(store, family)
        assertEquals(personalKey, TotpLock.lockOf(copy())!!.keyId)
        assertEquals("GEZDGNBVGY3TQOJQ", TotpState.secretOf(copy()!!, state))
    }

    @Test fun a_locked_unrelated_share_never_blocks_the_stop() {
        val store = twoSharedStore()
        putMemberships(store, A4, listOf(other))
        val v = vault(store)
        v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        v.shareEnable(other, "work-2fa-pw-1", "work-2fa-pw-1")
        TotpLockVault.current = v
        assertTrue(TotpLock.isSealed(totpOf(store, A4)))
        state.lock(other)
        app.localgatekeys.android.sync.ShareRuns.forgetLink(store, family)
        assertFalse(TotpLock.isSealed(totpOf(store, A2)))
        assertTrue(TotpLock.isSealed(totpOf(store, A4)))
    }

    /** A member's vault: A2 arrived sealed under the owner's Family lock; a trash copy too. Returns the member's store. */
    private fun memberWithSealed(local: MemLocal): CountingStore {
        val store = sharedStore(role = "member")
        val ownerStore = sharedStore()
        vault(ownerStore).shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        putTotp(store, A2, totpOf(ownerStore, A2)!!)
        val copy = (store.snapshot.records[A2] as Obj).fields["record"] as Obj
        local.data = LocalData.EMPTY.copy(
            trash = listOf(LocalData.TrashRow.of(Obj(withId(copy, "00000000-0000-4000-8000-0000000000b1").fields + ("collection_ids" to JsonValue.Arr(listOf(s(family))))), 1L)),
        )
        return store
    }

    @Test fun a_member_leaving_with_the_share_locked_removes_the_sealed_codes_and_is_never_refused() {
        val local = MemLocal()
        val store = memberWithSealed(local)
        val v = vault(store, local)
        state.lock()
        TotpLockVault.current = v
        assertEquals(1, v.lockedOnLeave(family))
        app.localgatekeys.android.sync.ShareRuns.forgetLink(store, family)
        assertNull(store.snapshot.records[CollectionStates.LINK_PREFIX + family])
        assertNull(totpOf(store, A2))
        assertNull(TotpLock.totpOf((local.data.trash[0].record() as Obj).fields))
        assertEquals("p-$A2", ((((store.snapshot.records[A2] as Obj).fields["record"] as Obj).fields["payload"] as Obj).fields["password"] as JsonValue.Str).v)
    }

    @Test fun a_member_leaving_with_the_share_unlocked_keeps_the_codes_plain() {
        val local = MemLocal()
        val store = memberWithSealed(local)
        val v = vault(store, local)
        state.lock()
        v.shareUnlock(family, "family-2fa-pw")
        TotpLockVault.current = v
        assertEquals(0, v.lockedOnLeave(family))
        app.localgatekeys.android.sync.ShareRuns.forgetLink(store, family)
        assertFalse(TotpLock.isSealed(totpOf(store, A2)))
        assertEquals("GEZDGNBVGY3TQOJQ", TotpState.secretOf(totpOf(store, A2)!!, state))
        val copy = TotpLock.totpOf((local.data.trash[0].record() as Obj).fields)!!
        assertFalse(TotpLock.isSealed(copy))
    }

    @Test fun a_member_leaving_with_the_personal_lock_locked_stores_the_codes_plain() {
        val local = MemLocal()
        val store = memberWithSealed(local)
        val v = vault(store, local, random = otherRandom(91))
        v.enable("personal-pw-1", "personal-pw-1")
        state.lock()
        v.shareUnlock(family, "family-2fa-pw")
        assertFalse(state.isUnlocked)
        TotpLockVault.current = v
        assertEquals(0, v.lockedOnLeave(family))
        app.localgatekeys.android.sync.ShareRuns.forgetLink(store, family)
        assertNull(store.snapshot.records[CollectionStates.LINK_PREFIX + family])
        // Not removed and not sealed under the locked personal key: stored plain until the next unlocked save.
        val after = totpOf(store, A2)!!
        assertFalse(TotpLock.isSealed(after))
        assertEquals("GEZDGNBVGY3TQOJQ", TotpState.secretOf(after, state))
        val copy = TotpLock.totpOf((local.data.trash[0].record() as Obj).fields)!!
        assertFalse(TotpLock.isSealed(copy))
    }

    @Test fun remove_2fa_secrets_drops_only_the_personal_key_id() {
        val store = sharedStore()
        val v = vault(store)
        v.enable("personal-pw-1", "personal-pw-1")
        // A personal record sealed under another key (a share left behind, another device's concurrent enable).
        val (k, otherLock) = TotpLock.create("other-password".toByteArray(), otherRandom(77), argon)
        val tk = k.primary()!!
        putTotp(store, A4, TotpLock.sealDict(totpOf(store, A4)!!.let { LinkedHashMap(it).apply { remove("sealed"); remove("lock"); put("secret", s("MFRGGZDFMZTWQ2LK")) } }, tk, otherLock, otherRandom(5)))
        tk.fill(0)
        k.wipe()
        assertTrue(TotpLock.lockOf(totpOf(store, A4))!!.keyId != v.currentLock()!!.keyId)
        val foreign = totpOf(store, A4)
        v.forget()
        assertNull(totpOf(store, A1))
        assertEquals(foreign, totpOf(store, A4))
    }

    @Test fun a_dict_whose_lock_names_another_key_never_votes() {
        val store = sharedStore(role = "member")
        val ownerStore = sharedStore()
        vault(ownerStore).shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        val good = totpOf(ownerStore, A2)!!
        putTotp(store, A2, good)
        assertTrue(TotpGovernance.of(store.snapshot, null, emptyMap()).isOn(TotpScope.Share(family)))
        // The same sealed string with a lock of another key id: no current lock.
        val (k, otherLock) = TotpLock.create("other-password".toByteArray(), otherRandom(51), argon)
        k.wipe()
        putTotp(store, A2, LinkedHashMap(good).apply { put("lock", otherLock.toJson()) })
        assertFalse(TotpGovernance.of(store.snapshot, null, emptyMap()).isOn(TotpScope.Share(family)))
    }

    @Test fun lock_2fa_now_clears_a_shown_recovery_code() {
        ShownRecoveryCodes.codes[""] = "ABCDE-FGHJK-LMNPQ-RSTUV-WXYZ2"
        state.lock()
        assertTrue(ShownRecoveryCodes.codes.isEmpty())
    }

    @Test fun an_unrelated_edit_keeps_a_plain_secret_in_a_locked_share_without_a_key() {
        val store = sharedStore()
        val v = vault(store)
        v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        TotpLockVault.current = v
        // A plain secret saved by an older app into the locked share, then an edit of the title while locked.
        putMemberships(store, A4, listOf(family))
        putTotp(store, A4, rec("algorithm" to s("SHA1"), "digits" to i(6), "period" to i(30), "secret" to s("MFRGGZDFMZTWQ2LK")).fields)
        state.lock()
        val snap = store.snapshot
        val w = LinkedHashMap((snap.records[A4] as Obj).fields)
        w["record"] = Obj(LinkedHashMap((w["record"] as Obj).fields).apply { put("title", s("Shop 2")) })
        val change = StoreChange(snap.revision, LinkedHashMap(snap.records).apply { put(A4, Obj(w)) }, snap.meta, snap.sync)
        val out = v.regovern(change, snap, listOf(A4), 1_800_000_000L)
        assertSame(change, out)
    }

    @Test fun failed_tries_are_counted_per_key_id_and_enable_never_resets_them() {
        val (k1, lock1) = TotpLock.create("first-password".toByteArray(), CountingRandom(), argon)
        val (k2, lock2) = TotpLock.create("second-password".toByteArray(), otherRandom(97), argon)
        k1.wipe()
        k2.wipe()
        assertTrue(lock1.keyId != lock2.keyId)
        repeat(TotpLockState.MAX_TRIES) {
            try {
                state.unwrapAnyCounted(listOf(lock1), "wrong-password".toByteArray(), argon)
                fail()
            } catch (e: TotpUnlockException) {
                assertEquals(TotpUnlockException.Kind.WRONG_PASSWORD, e.kind)
            }
        }
        assertEquals(30L, state.waitSeconds(lock1.keyId))
        // Another key id is not held back, and its success resets nothing of the first.
        state.unwrapAnyCounted(listOf(lock2), "second-password".toByteArray(), argon).first.fill(0)
        state.unlock(TotpKeys(lock2.keyId, ByteArray(32), null), time, "x")
        assertEquals(30L, state.waitSeconds(lock1.keyId))
        assertEquals(0L, state.waitSeconds(lock2.keyId))
    }

    @Test fun password_length_counts_scalars_after_nfc() {
        val store = sharedStore()
        val v = vault(store)
        // Four e + combining acute: 8 code points, 4 after NFC.
        val pw = "e\u0301".repeat(4)
        assertEquals(TotpLockVaultException.Kind.TOO_SHORT, kindOf { v.enable(pw, pw) })
        // Eight scalars outside the BMP count as eight (16 UTF-16 units).
        val wide = "\uD83D\uDD11".repeat(8)
        v.enable(wide, wide)
        assertTrue(v.isOn())
    }

    @Test fun an_item_without_a_kind_is_never_a_shared_record() {
        val store = sharedStore()
        val w = LinkedHashMap((store.snapshot.records[A2] as Obj).fields)
        w["record"] = Obj(LinkedHashMap((w["record"] as Obj).fields).apply { remove("kind") })
        store.snapshot = store.snapshot.copy(records = LinkedHashMap(store.snapshot.records).apply { put(A2, Obj(w)) })
        assertEquals(TotpScope.Personal, TotpGovernance.of(store.snapshot, null, emptyMap()).scopeOf(A2))
    }

    // MARK: Review fixes (spec section 2: current lock, validation, robust rewrites, throttle)

    private fun putTotp(store: CountingStore, id: String, t: Map<String, JsonValue>) {
        val w = LinkedHashMap((store.snapshot.records[id] as Obj).fields)
        w["record"] = Obj(TotpLock.withTotp((w["record"] as Obj).fields, t))
        store.snapshot = store.snapshot.copy(records = LinkedHashMap(store.snapshot.records).apply { put(id, Obj(w)) })
    }

    /** A random source whose bytes differ from a fresh [CountingRandom] (so each create gets its own key id). */
    private fun otherRandom(skip: Int) = CountingRandom().also { it.bytes(skip) }

    private fun kindOf(f: () -> Unit): TotpLockVaultException.Kind? = try {
        f(); null
    } catch (e: TotpLockVaultException) {
        e.kind
    }

    @Test fun retime_counts_from_the_unlock_time() {
        val (k1, _) = TotpLock.create("long-enough".toByteArray(), CountingRandom(), argon)
        state.unlock(k1, TotpUnlockTime.FIVE_MINUTES)
        elapsed += 10_000
        state.retime(TotpUnlockTime.THIRTY_SECONDS)
        assertEquals(20L, state.remainingSeconds())
        elapsed += 25_000
        state.retime(TotpUnlockTime.THIRTY_SECONDS)
        assertFalse(state.isUnlocked)
        assertTrue(k1.wiped)
    }

    @Test fun the_same_as_app_password_check_counts_as_a_try() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val v = vault(store, master = "the-app-password")
        repeat(TotpLockState.MAX_TRIES) {
            assertEquals(TotpLockVaultException.Kind.SAME_AS_MASTER, kindOf { v.enable("the-app-password", "the-app-password") })
        }
        assertEquals(TotpLockVaultException.Kind.THROTTLED, kindOf { v.enable("long-enough-1", "long-enough-1") })
        assertEquals(0, store.commits)
    }

    @Test fun a_password_changed_on_another_device_unlocks_and_replaces_a_stale_pref() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val local = MemLocal()
        val v = vault(store, local)
        v.enable("two-factor-pw", "two-factor-pw")
        val old = TotpLockVault.prefOf(local.data)!!
        val tk = state.keys()!!.primary()!!
        val newer = TotpLock.lockFor(tk, old.keyId, "changed-elsewhere".toByteArray(), CountingRandom(), argon)
        putTotp(store, "w1", TotpLock.relockDict(totpOf(store, "w1")!!, newer))
        v.lockNow()
        v.unlock("changed-elsewhere")
        assertTrue(state.isUnlocked)
        assertEquals(newer, TotpLockVault.prefOf(local.data))
        assertEquals(newer, v.currentLock())
    }

    @Test fun current_lock_ignores_shared_records_and_takes_the_most_common_key_id() {
        val store = sharedStore()
        val v = vault(store)
        val (k2, l2) = TotpLock.create("other-device-pw".toByteArray(), otherRandom(7), argon)
        val tk2 = k2.primary()!!
        // Only the shared item sealed: the lock is not on and nothing counts.
        putTotp(store, A2, TotpLock.sealDict(totpOf(store, A2)!!, tk2, l2, CountingRandom()))
        assertFalse(v.isOn())
        assertNull(v.currentLock())
        assertEquals(0, v.status().sealed)
        // Two other key ids: A1 under l1; w3/w4 under l3 (the most common) win over a pref of a gone key id.
        val (k1, l1) = TotpLock.create("first-device-pw".toByteArray(), otherRandom(13), argon)
        val (k3, l3) = TotpLock.create("third-device-pw".toByteArray(), otherRandom(29), argon)
        putTotp(store, A1, TotpLock.sealDict(totpOf(store, A1)!!, k1.primary()!!, l1, CountingRandom()))
        assertEquals(l1, v.currentLock())
        putTotp(store, A3, TotpLock.sealDict(totpOf(store, A3)!!, k1.primary()!!, l1, CountingRandom()))
        putTotp(store, A4, TotpLock.sealDict(totpOf(store, A4)!!, k1.primary()!!, l1, CountingRandom()))
        val w3 = "00000000-0000-4000-8000-0000000000b3"
        val w4 = "00000000-0000-4000-8000-0000000000b4"
        val l3extra = listOf("00000000-0000-4000-8000-0000000000b5", "00000000-0000-4000-8000-0000000000b6")
        val more = snapshot(listOf(withId(webLogin, w3), withId(webLogin, w4)) + l3extra.map { withId(webLogin, it) })
        store.snapshot = store.snapshot.copy(records = LinkedHashMap(store.snapshot.records).apply {
            for (id in listOf(w3, w4) + l3extra) put(id, more.records.getValue(id))
        })
        for (id in listOf(w3, w4) + l3extra) putTotp(store, id, TotpLock.sealDict(totpOf(store, id)!!, k3.primary()!!, l3, CountingRandom()))
        assertEquals(l3, TotpLockVault.currentLock(store.snapshot, null))
        assertEquals(l3, TotpLockVault.currentLock(store.snapshot, l2))
        assertEquals(l1, TotpLockVault.currentLock(store.snapshot, l1))
        assertTrue(v.status().mixed)
    }

    @Test fun turn_on_seals_a_legacy_non_base32_secret() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        putTotp(store, "w1", totpOf(store, "w1")!! + ("secret" to s("not base32 1!")))
        val v = vault(store)
        v.enable("two-factor-pw", "two-factor-pw")
        assertTrue(TotpLock.isSealed(totpOf(store, "w1")))
        v.disable("two-factor-pw")
        assertEquals("NOTBASE321!", (totpOf(store, "w1")!!["secret"] as JsonValue.Str).v)
    }

    @Test fun off_and_change_keep_what_they_cannot_open_and_count_it() {
        val store = CountingStore(snapshot(listOf(webLogin, secretLogin)))
        val v = vault(store)
        v.enable("two-factor-pw", "two-factor-pw")
        val (k2, l2) = TotpLock.create("someone-elses-pw".toByteArray(), otherRandom(41), argon)
        val plain2 = secretLogin.fields.getValue("totp").let { (it as Obj).fields }
        val foreign = TotpLock.sealDict(plain2, k2.primary()!!, l2, CountingRandom())
        putTotp(store, "w2", foreign)
        assertEquals(1, v.change("two-factor-pw", "another-pw-2", "another-pw-2"))
        assertEquals(foreign, totpOf(store, "w2"))
        assertEquals(1, v.disable("another-pw-2"))
        assertFalse(TotpLock.isSealed(totpOf(store, "w1")))
        assertEquals(foreign, totpOf(store, "w2"))
    }

    @Test fun a_failing_local_save_changes_nothing() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val plain = totpOf(store, "w1")
        val failing = object : LocalDataHosting {
            override val localData: LocalData get() = LocalData.EMPTY
            override fun commitLocalData(data: LocalData) = throw IllegalStateException("disk full")
        }
        val v = TotpLockVault(store, failing, state, { time }, clock, CountingRandom(), argon)
        assertEquals(TotpLockVaultException.Kind.SAVE_FAILED, kindOf { v.enable("two-factor-pw", "two-factor-pw") })
        assertEquals(0, store.commits)
        assertEquals(plain, totpOf(store, "w1"))
        assertFalse(state.isUnlocked)
    }

    @Test fun save_time_sealing_survives_a_wipe_after_it() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val local = MemLocal()
        val v = vault(store, local)
        v.enable("two-factor-pw", "two-factor-pw")
        val keys = state.keys()!!
        val t = mapOf("algorithm" to s("SHA1"), "digits" to i(6), "period" to i(30), "secret" to s("JBSWY3DPEHPK3PXP"))
        val sealed = v.sealForSave(t)
        keys.wipe()
        v.unlock("two-factor-pw")
        assertEquals("JBSWY3DPEHPK3PXP", TotpLock.unsealDict(sealed, state.keys()!!)["secret"].let { (it as JsonValue.Str).v })
    }

    // MARK: Round 2 (spec section 2 "Exact shared rules")

    @Test fun another_key_id_opens_only_in_the_background_after_unlock() {
        val store = CountingStore(snapshot(listOf(webLogin, secretLogin)))
        val queued = ArrayList<() -> Unit>()
        val v = vault(store, background = { queued.add(it) })
        v.enable("two-factor-pw", "two-factor-pw")
        // w2 sealed by a concurrent turn-on elsewhere with the same password (another key id).
        val (k2, l2) = TotpLock.create("two-factor-pw".toByteArray(), otherRandom(53), argon)
        val plain2 = (secretLogin.fields.getValue("totp") as Obj).fields
        putTotp(store, "w2", TotpLock.sealDict(plain2, k2.primary()!!, l2, CountingRandom()))
        v.lockNow()
        v.unlock("two-factor-pw")
        // Reading (what a code tile does while composing) never derives.
        assertSame(TotpSecret.Locked, TotpLock.secretOf(totpOf(store, "w2"), state.keys()))
        assertEquals(1, queued.size)
        queued.removeAt(0)()
        assertEquals("GEZDGNBVGY3TQOJQ", TotpLock.requireSecret(totpOf(store, "w2"), state.keys()))
        // A wipe before the background task runs: its result is dropped.
        v.lockNow()
        v.unlock("two-factor-pw")
        val keys = state.keys()!!
        v.lockNow()
        queued.removeAt(0)()
        assertTrue(keys.wiped)
        assertNull(keys.keyFor(l2))
    }

    @Test fun the_master_check_has_its_own_counter_that_success_does_not_reset() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val v = vault(store, master = "the-app-password")
        repeat(4) {
            assertEquals(TotpLockVaultException.Kind.SAME_AS_MASTER, kindOf { v.enable("the-app-password", "the-app-password") })
        }
        // The fifth check passes (and counts); the turn-on and the unlock it gives reset nothing here.
        v.enable("good-password-1", "good-password-1")
        v.lockNow()
        v.unlock("good-password-1")
        // Change: the old 2FA password is verified first ...
        assertEquals(TotpLockVaultException.Kind.WRONG_PASSWORD, kindOf { v.change("wrong-old-pw", "new-password-2", "new-password-2") })
        // ... then the master check is throttled.
        assertEquals(TotpLockVaultException.Kind.THROTTLED, kindOf { v.change("good-password-1", "new-password-2", "new-password-2") })
        elapsed += 30_000
        v.change("good-password-1", "new-password-2", "new-password-2")
    }

    @Test fun the_most_common_live_lock_replaces_the_pref_and_the_old_password_stops_working() {
        val store = CountingStore(snapshot(listOf(webLogin, secretLogin)))
        val local = MemLocal()
        val v = vault(store, local)
        v.enable("two-factor-pw", "two-factor-pw")
        val old = TotpLockVault.prefOf(local.data)!!
        val tk = state.keys()!!.primary()!!
        val newer = TotpLock.lockFor(tk, old.keyId, "changed-elsewhere".toByteArray(), CountingRandom(), argon)
        // A tie (one dict each): the pref's lock stays current.
        putTotp(store, "w1", TotpLock.relockDict(totpOf(store, "w1")!!, newer))
        assertEquals(old, v.currentLock())
        // Both rewritten elsewhere: the newer lock is current, the old password no longer opens.
        putTotp(store, "w2", TotpLock.relockDict(totpOf(store, "w2")!!, newer))
        assertEquals(newer, v.currentLock())
        v.lockNow()
        assertEquals(TotpLockVaultException.Kind.WRONG_PASSWORD, kindOf { v.unlock("two-factor-pw") })
        v.unlock("changed-elsewhere")
        assertEquals(newer, TotpLockVault.prefOf(local.data))
        // Tie between two other locks with no pref among them: the smallest `wrapped` text wins.
        val third = TotpLock.lockFor(tk, old.keyId, "third-password".toByteArray(), otherRandom(61), argon)
        putTotp(store, "w2", TotpLock.relockDict(totpOf(store, "w2")!!, third))
        val pick = listOf(newer, third).minBy { (it.toJson().fields["wrapped"] as JsonValue.Str).v }
        assertEquals(pick, TotpLockVault.currentLock(store.snapshot, old))
    }

    @Test fun lenient_turn_on_leaves_an_unsealable_secret_plain_and_counts_it() {
        val store = CountingStore(snapshot(listOf(webLogin, secretLogin)))
        putTotp(store, "w1", totpOf(store, "w1")!! + ("secret" to s("é not ascii")))
        val v = vault(store)
        assertEquals(1, v.enable("two-factor-pw", "two-factor-pw").leftPlain)
        assertEquals("é not ascii", (totpOf(store, "w1")!!["secret"] as JsonValue.Str).v)
        assertTrue(TotpLock.isSealed(totpOf(store, "w2")))
        assertEquals(1, v.status().sealed)
    }

    @Test fun recently_deleted_copies_follow_their_own_collections() {
        val store = sharedStore()
        val typedCopy = typed("00000000-0000-4000-8000-0000000000b1", "GEZDGNBVGY3TQOJQ").fields + ("collection_ids" to JsonValue.Arr(listOf(s(family))))
        val webCopy = (secretLogin.fields + ("id" to s("00000000-0000-4000-8000-0000000000b2"))) + ("collection_ids" to JsonValue.Arr(listOf(s(family))))
        val local = MemLocal(LocalData.EMPTY.copy(trash = listOf(LocalData.TrashRow.of(Obj(typedCopy), 1L), LocalData.TrashRow.of(Obj(webCopy), 2L))))
        val v = vault(store, local)
        v.enable("two-factor-pw", "two-factor-pw")
        var rows = local.data.trash.map { (it.record() as Obj).fields }
        assertFalse(TotpLock.isSealed(TotpLock.totpOf(rows[0])))
        assertTrue(TotpLock.isSealed(TotpLock.totpOf(rows[1])))
        val personalKey = TotpLock.lockOf(TotpLock.totpOf(rows[1]))!!.keyId
        // The share lock takes the typed copy and leaves the web copy personal.
        v.shareEnable(family, "family-2fa-pw", "family-2fa-pw")
        rows = local.data.trash.map { (it.record() as Obj).fields }
        assertEquals(TotpLock.lockOf(totpOf(store, A2))!!.keyId, TotpLock.lockOf(TotpLock.totpOf(rows[0]))!!.keyId)
        assertEquals(personalKey, TotpLock.lockOf(TotpLock.totpOf(rows[1]))!!.keyId)
    }

}
