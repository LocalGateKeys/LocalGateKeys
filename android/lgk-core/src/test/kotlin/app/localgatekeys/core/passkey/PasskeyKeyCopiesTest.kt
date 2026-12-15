package app.localgatekeys.core.passkey

import app.localgatekeys.core.primitives.Base64Exception
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.primitives.Base64Url
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** and-a-18: fewer copies of the passkey scalar, with byte-for-byte the same keys and the same accept/refuse verdicts. */
class PasskeyKeyCopiesTest {
    private fun jcaKey(): ECPrivateKey {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"))
        return gen.generateKeyPair().private as ECPrivateKey
    }

    private fun scalar32(d: BigInteger): ByteArray {
        val raw = d.toByteArray()
        val out = ByteArray(32)
        val len = minOf(raw.size, 32)
        System.arraycopy(raw, raw.size - len, out, 32 - len, len)
        return out
    }

    @Test
    fun keys_written_by_the_jca_and_by_this_class_read_back_alike() {
        repeat(20) {
            val jca = jcaKey()
            val viaJca = assertNotNull(PasskeyKey.fromPkcs8B64Url(Base64Url.encodeNoPad(jca.encoded)))
            // The JCA writes the same layout (or one without the public point): both read to the same scalar.
            val again = assertNotNull(PasskeyKey.fromPkcs8B64Url(viaJca.pkcs8B64Url))
            assertEquals(viaJca, again)
            assertEquals(viaJca.pkcs8B64Url, again.pkcs8B64Url)
            val parsed = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(Base64Url.decodeNoPadStrict(again.pkcs8B64Url))) as ECPrivateKey
            assertEquals(jca.s, parsed.s)
        }
    }

    @Test
    fun a_key_without_the_public_point_still_reads() {
        val g = PasskeyKey.generate()
        val full = Base64Url.decodeNoPadStrict(g.pkcs8B64Url)
        val scalar = full.copyOfRange(36, 68)
        val prefix = byteArrayOf(
            0x30, 0x41, 0x02, 0x01, 0x00,
            0x30, 0x13, 0x06, 0x07, 0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x02, 0x01,
            0x06, 0x08, 0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x03, 0x01, 0x07,
            0x04, 0x27, 0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20,
        )
        val back = assertNotNull(PasskeyKey.fromPkcs8B64Url(Base64Url.encodeNoPad(prefix + scalar)))
        assertEquals(g, back)
        assertEquals(g.pkcs8B64Url, back.pkcs8B64Url)
    }

    @Test
    fun a_stored_point_that_is_not_the_scalars_gets_the_jca_verdict() {
        val a = Base64Url.decodeNoPadStrict(PasskeyKey.generate().pkcs8B64Url)
        val b = Base64Url.decodeNoPadStrict(PasskeyKey.generate().pkcs8B64Url)
        val mixed = a.copyOfRange(0, 73) + b.copyOfRange(73, b.size)
        val jca = try {
            KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(mixed)) as ECPrivateKey
        } catch (e: Exception) {
            null
        }
        val read = PasskeyKey.fromPkcs8B64Url(Base64Url.encodeNoPad(mixed))
        if (jca == null) {
            assertNull(read)
        } else {
            val k = assertNotNull(read)
            assertContentEquals(scalar32(jca.s), Base64Url.decodeNoPadStrict(k.pkcs8B64Url).copyOfRange(36, 68))
        }
    }

    @Test
    fun out_of_range_scalars_are_refused_in_the_own_layout() {
        val good = Base64Url.decodeNoPadStrict(PasskeyKey.generate().pkcs8B64Url)
        val zero = good.copyOf().also { java.util.Arrays.fill(it, 36, 68, 0) }
        assertNull(PasskeyKey.fromPkcs8B64Url(Base64Url.encodeNoPad(zero)))
        val big = good.copyOf().also { java.util.Arrays.fill(it, 36, 68, 0xFF.toByte()) }
        assertNull(PasskeyKey.fromPkcs8B64Url(Base64Url.encodeNoPad(big)))
    }

    @Test
    fun generated_keys_are_distinct_valid_and_round_trip() {
        val seen = HashSet<String>()
        repeat(30) {
            val g = PasskeyKey.generate()
            val enc = g.pkcs8B64Url
            assertTrue(enc.startsWith("MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg"))
            assertTrue(seen.add(enc))
            val back = assertNotNull(PasskeyKey.fromPkcs8B64Url(enc))
            assertEquals(g.publicKey.w, back.publicKey.w)
            val sig = g.sign(byteArrayOf(1, 2, 3), ByteArray(32))
            val v = java.security.Signature.getInstance("SHA256withECDSA")
            v.initVerify(back.publicKey)
            v.update(byteArrayOf(1, 2, 3) + ByteArray(32))
            assertTrue(v.verify(sig))
        }
    }

    @Test
    fun generate_skips_scalars_outside_the_group() {
        // A source that first yields all-zero and all-0xFF blocks (both outside [1, n-1]), then a valid one.
        val blocks = ArrayDeque(listOf(ByteArray(32), ByteArray(32) { 0xFF.toByte() }, ByteArray(32) { 7 }))
        val random = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) {
                blocks.removeFirst().copyInto(bytes)
            }
        }
        val g = PasskeyKey.generate(random)
        assertContentEquals(ByteArray(32) { 7 }, Base64Url.decodeNoPadStrict(g.pkcs8B64Url).copyOfRange(36, 68))
        assertTrue(blocks.isEmpty())
    }

    @Test
    fun equality_is_by_scalar() {
        val g = PasskeyKey.generate()
        assertEquals(g, PasskeyKey.fromPkcs8B64Url(g.pkcs8B64Url))
        assertNotEquals(g, PasskeyKey.generate())
    }

    @Test
    fun base64_matches_the_jdk_for_every_length() {
        val rnd = Random(42)
        for (n in 0..100) {
            val b = rnd.nextBytes(n)
            val url = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(b)
            val std = java.util.Base64.getEncoder().encodeToString(b)
            assertEquals(url, Base64Url.encodeNoPad(b))
            assertEquals(std, Base64Std.encode(b))
            assertContentEquals(b, Base64Url.decodeNoPadStrict(url))
            assertContentEquals(b, Base64Std.decodeStrict(std))
            assertContentEquals(b, assertNotNull(Base64Url.decodeLenient(url, 4096)))
        }
    }

    @Test
    fun lenient_decode_keeps_its_rules() {
        assertContentEquals(byteArrayOf(0xFB.toByte()), Base64Url.decodeLenient("-_", 10)) // spare bits allowed
        assertFailsWith<Base64Exception> { Base64Url.decodeNoPadStrict("-_") }
        assertNull(Base64Url.decodeLenient("ab=c", 10))
        assertNull(Base64Url.decodeLenient("abcd+", 10))
        assertNull(Base64Url.decodeLenient("abcdé", 10))
        assertNull(Base64Url.decodeLenient("a", 10))
        assertContentEquals(ByteArray(3), Base64Url.decodeLenient("AAAA", 3))
        assertNull(Base64Url.decodeLenient("AAAAAA", 3)) // 4 bytes > 3
        assertContentEquals(ByteArray(0), Base64Url.decodeLenient("", 0))
    }
}
