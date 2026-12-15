package app.localgatekeys.core.crypto

import app.localgatekeys.core.primitives.SystemRandomSource
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

class RecoveryWordsTest {
    private val random = SystemRandomSource()
    private val cheap = AppPasswordParams(memoryKiB = 8192, iterations = 1, parallelism = 1)

    @Test fun seal_and_open_round_trip_only_with_the_same_key() {
        val key = random.bytes(32)
        val phrase = Bip39.phrase(random.bytes(32))
        val sealed = RecoveryWords.seal(key, phrase, random)
        assertEquals(phrase, RecoveryWords.open(key, sealed))
        assertNull(RecoveryWords.open(random.bytes(32), sealed))
        val tampered = sealed.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        assertNull(RecoveryWords.open(key, tampered))
        assertNull(RecoveryWords.open(key, sealed.copyOf(20)))
        assertNotEquals(sealed.toList(), RecoveryWords.seal(key, phrase, random).toList())
    }

    @Test fun a_new_phrase_keeps_the_password_and_retires_the_old_phrase() {
        val key = random.bytes(32)
        val pw = AppPasswordRecord.passwordBytes("river otter lantern 42")
        val created = AppPasswordRecord.create(key, pw, random, cheap)
        val next = AppPasswordRecord.decode(created.record.withNewPhrase(key, random).let { n ->
            assertNotEquals(created.phrase, n.phrase)
            assertContentEquals(key, n.record.unwrapWithPhrase(n.phrase))
            n.record.encode()
        })
        assertContentEquals(key, next.unwrapWithPassword(pw))
        try { next.unwrapWithPhrase(created.phrase); fail("old phrase still opens") } catch (e: AppPasswordException) {
            assertTrue(e.kind == AppPasswordException.Kind.WRONG_PHRASE)
        }
    }
}
