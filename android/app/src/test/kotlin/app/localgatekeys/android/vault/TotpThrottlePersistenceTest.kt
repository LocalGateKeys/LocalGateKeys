package app.localgatekeys.android.vault

import app.localgatekeys.android.settings.MemoryStore
import app.localgatekeys.android.unlock.CountingRandom
import app.localgatekeys.core.crypto.Argon2id
import app.localgatekeys.core.totp.TotpLock
import app.localgatekeys.core.totp.TotpLockRecord
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** SHA-256 counter blocks: a fast stand-in for Argon2id (the real one is covered by the core vector tests). */
private class ThrottleTestArgon : Argon2id {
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

/** HMAC-SHA256 under a fixed test key, standing in for the Android Keystore key. */
private class TestMac(private val key: ByteArray = ByteArray(32) { it.toByte() }) : RecordMac {
    override fun mac(data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(data)
}

/** D7: the 2FA wrong-try throttle survives a process restart under the shared rule. */
class TotpThrottlePersistenceTest {
    private val argon = ThrottleTestArgon()
    private val disk = MemoryStore()
    private var wall = 1_800_000_000_000L
    private var elapsed = 5_000L
    private val lock: TotpLockRecord = TotpLock.create("right-password".toByteArray(), CountingRandom(), argon).let { (keys, lock) ->
        keys.wipe()
        lock
    }
    private val keyId get() = lock.keyId

    /** A new process: fresh memory, the same disk, a monotonic clock that started again. */
    private fun process(store: TotpThrottleStore = SealedTotpThrottleStore(disk, TestMac())): TotpLockState {
        elapsed = 1_000L
        return TotpLockState(store, { wall }) { elapsed }
    }

    private fun wrong(state: TotpLockState) {
        try {
            state.unwrapCounted(lock, "wrong-password".toByteArray(), argon).fill(0)
            fail("a wrong password opened the lock")
        } catch (e: TotpUnlockException) {
            assertEquals(TotpUnlockException.Kind.WRONG_PASSWORD, e.kind)
        }
    }

    private fun right(state: TotpLockState) = state.unwrapCounted(lock, "right-password".toByteArray(), argon).fill(0)

    private fun throttled(state: TotpLockState): Long = try {
        right(state)
        fail("not throttled")
        0
    } catch (e: TotpUnlockException) {
        assertEquals(TotpUnlockException.Kind.THROTTLED, e.kind)
        e.waitSeconds
    }

    private fun storedRaw(): Map<String, String> {
        val f = MemoryStore::class.java.getDeclaredField("values").apply { isAccessible = true }
        @Suppress("UNCHECKED_CAST")
        return (f.get(disk) as Map<String, Any>).mapValues { it.value.toString() }
    }

    @Test fun the_wait_and_the_count_survive_a_restart() {
        val first = process()
        repeat(TotpLockState.MAX_TRIES) { wrong(first) }
        assertEquals(30L, first.waitSeconds(keyId))

        wall += 10_000 // the process dies 10 s later
        val second = process()
        assertEquals(20L, second.waitSeconds(keyId))
        assertEquals(20L, throttled(second))
        assertEquals(TotpLockState.MAX_TRIES, second.failures(keyId))

        // Within the new process the monotonic clock decides.
        elapsed += 20_000
        wrong(second) // the 6th wrong try waits the next doubled step
        assertEquals(60L, second.waitSeconds(keyId))
    }

    @Test fun four_wrong_tries_still_count_after_a_restart() {
        val first = process()
        repeat(TotpLockState.MAX_TRIES - 1) { wrong(first) }
        assertEquals(0L, first.waitSeconds(keyId))
        val second = process()
        assertEquals(0L, second.waitSeconds(keyId))
        wrong(second)
        assertEquals(30L, second.waitSeconds(keyId))
    }

    @Test fun a_clock_set_back_never_lengthens_the_wait() {
        val first = process()
        repeat(TotpLockState.MAX_TRIES) { wrong(first) }
        wall -= 3_600_000 // set back one hour, then restart
        val second = process()
        assertEquals(30L, second.waitSeconds(keyId))
        elapsed += 30_000
        right(second)
    }

    @Test fun a_clock_set_forward_ends_the_wait_but_keeps_the_count() {
        val first = process()
        repeat(TotpLockState.MAX_TRIES + 1) {
            if (it == TotpLockState.MAX_TRIES) elapsed += 30_000
            wrong(first)
        }
        assertEquals(60L, first.waitSeconds(keyId))
        wall += 86_400_000 // a day forward, then restart
        val second = process()
        assertEquals(0L, second.waitSeconds(keyId))
        assertEquals(TotpLockState.MAX_TRIES + 1, second.failures(keyId))
        wrong(second)
        assertEquals(120L, second.waitSeconds(keyId))
    }

    @Test fun a_missing_record_is_a_fresh_throttle() {
        val state = process()
        assertEquals(0, state.failures(keyId))
        repeat(TotpLockState.MAX_TRIES - 1) { wrong(state) }
        assertEquals(0L, state.waitSeconds(keyId))
        wrong(state)
        assertEquals(30L, state.waitSeconds(keyId))
    }

    @Test fun a_damaged_record_counts_as_five_failures_without_a_wait_and_is_rewritten() {
        val first = process()
        wrong(first)
        val (name, value) = storedRaw().entries.single().toPair()
        val parts = value.split(':')
        disk.putString(name, "v1:0:${parts[2]}:${parts[3]}") // the count edited: the MAC no longer matches

        val second = process()
        assertEquals(0L, second.waitSeconds(keyId))
        assertEquals(TotpLockState.MAX_TRIES, second.failures(keyId))
        val rewritten = SealedTotpThrottleStore(disk, TestMac()).read(keyId)
        assertEquals(TotpThrottleRead.Found(TotpThrottleRecord(TotpLockState.MAX_TRIES, 0L)), rewritten)
        wrong(second)
        assertEquals(60L, second.waitSeconds(keyId))

        disk.putString(name, "not a record")
        assertEquals(TotpThrottleRead.Damaged, SealedTotpThrottleStore(disk, TestMac()).read(keyId))
    }

    @Test fun a_record_checked_under_another_key_is_damaged() {
        val first = process()
        wrong(first)
        // The same name under another MAC key does not exist; the same record read with another key fails its check.
        val other = SealedTotpThrottleStore(disk, TestMac(ByteArray(32) { 7 }))
        assertEquals(TotpThrottleRead.Missing, other.read(keyId))
        val (name, value) = storedRaw().entries.single().toPair()
        val parts = value.split(':')
        val forged = "v1:0:0:" + parts[3].reversed()
        disk.putString(name, forged)
        assertEquals(TotpThrottleRead.Damaged, SealedTotpThrottleStore(disk, TestMac()).read(keyId))
    }

    @Test fun a_success_on_the_key_deletes_its_record() {
        val first = process()
        repeat(TotpLockState.MAX_TRIES) { wrong(first) }
        elapsed += 30_000
        right(first)
        assertTrue(storedRaw().isEmpty())
        assertEquals(TotpThrottleRead.Missing, SealedTotpThrottleStore(disk, TestMac()).read(keyId))
        val second = process()
        assertEquals(0, second.failures(keyId))
    }

    @Test fun the_stored_record_names_neither_the_key_id_nor_anything_tried() {
        val first = process()
        wrong(first)
        val raw = storedRaw()
        assertEquals(1, raw.size)
        for ((name, value) in raw) {
            assertFalse(name.contains(keyId))
            assertFalse(value.contains(keyId))
            assertFalse(value.contains("wrong-password"))
        }
    }

    @Test fun a_store_that_fails_leaves_the_throttle_in_memory() {
        val broken = object : TotpThrottleStore {
            override fun read(keyId: String): TotpThrottleRead = TotpThrottleRead.Missing
            override fun write(keyId: String, record: TotpThrottleRecord) = throw IllegalStateException("disk full")
            override fun delete(keyId: String) = throw IllegalStateException("disk full")
        }
        val state = process(broken)
        repeat(TotpLockState.MAX_TRIES) { wrong(state) }
        assertEquals(30L, throttled(state))
        elapsed += 30_000
        right(state)
    }

    @Test fun a_record_mac_that_cannot_be_used_counts_as_damaged_not_as_absent() {
        val first = process()
        repeat(TotpLockState.MAX_TRIES) { wrong(first) }

        val noMac = SealedTotpThrottleStore(disk, RecordMac { null })
        assertEquals(TotpThrottleRead.Damaged, noMac.read(keyId))
        val second = process(noMac)
        assertEquals(TotpLockState.MAX_TRIES, second.failures(keyId))
        wrong(second)
        assertEquals(60L, second.waitSeconds(keyId))
    }
}
