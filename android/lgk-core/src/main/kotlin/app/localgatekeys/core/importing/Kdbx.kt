package app.localgatekeys.core.importing

import app.localgatekeys.core.crypto.KeyFile
import app.localgatekeys.core.crypto.KeyFileException
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.ChaCha7539Engine
import org.bouncycastle.crypto.engines.Salsa20Engine
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV

/**
 * Argon2d / Argon2id for KeePass databases (version 0x10 or 0x13). The core uses Bouncy Castle; the Android app swaps
 * in its native Argon2 ([Kdbx.argon2]).
 */
fun interface KdbxArgon2 {
    fun derive(argon2d: Boolean, version: Int, password: ByteArray, salt: ByteArray, memoryKiB: Int, iterations: Int, parallelism: Int, length: Int): ByteArray
}

/** The pure-Java Argon2 from Bouncy Castle. */
object BouncyCastleKdbxArgon2 : KdbxArgon2 {
    override fun derive(argon2d: Boolean, version: Int, password: ByteArray, salt: ByteArray, memoryKiB: Int, iterations: Int, parallelism: Int, length: Int): ByteArray {
        require(memoryKiB >= 8 * parallelism) { "invalid Argon2 parameters" }
        val params = Argon2Parameters.Builder(if (argon2d) Argon2Parameters.ARGON2_d else Argon2Parameters.ARGON2_id)
            .withVersion(if (version == 0x10) Argon2Parameters.ARGON2_VERSION_10 else Argon2Parameters.ARGON2_VERSION_13)
            .withSalt(salt)
            .withIterations(iterations)
            .withMemoryAsKB(memoryKiB)
            .withParallelism(parallelism)
            .build()
        val gen = Argon2BytesGenerator()
        gen.init(params)
        val out = ByteArray(length)
        gen.generateBytes(password, out)
        return out
    }
}

/**
 * KeePass 2 databases, KDBX 3.1 and 4.x (Windows `kdbx.read_kdbx` + `records_from_database`; port of the iPhone's
 * `KDBX`): AES-256 or ChaCha20, AES-KDF or Argon2d/id within Windows' bounds, a password and/or a key file (as on
 * Windows). Twofish is refused with a clear message.
 */
object Kdbx {
    const val MAX_BYTES = 64 * 1024 * 1024
    const val MAX_XML_BYTES = 128 * 1024 * 1024
    const val MAX_SLOW_STREAM_TOTAL_BYTES = 4 * 1024 * 1024
    const val MAX_ARGON2_MEMORY = 1024L * 1024 * 1024
    const val MAX_ARGON2_ITERATIONS = 1_000L
    const val MAX_ARGON2_WORK = 32L * 1024 * 1024 * 1024
    const val MAX_ARGON2_PARALLELISM = 64L
    const val MAX_AES_KDF_ROUNDS = 50_000_000L

    const val TWOFISH_MESSAGE = "Twofish-encrypted databases are not supported; change the cipher to AES or ChaCha20 in KeePass"

    /** The Argon2 used for Argon2d/id databases (the app sets a native one). */
    @Volatile
    var argon2: KdbxArgon2 = BouncyCastleKdbxArgon2

    private fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private val CIPHER_AES = hex("31c1f2e6bf714350be5805216afc5aff")
    private val CIPHER_CHACHA20 = hex("d6038a2b8b6f4cb5a524339a31dbb59a")
    private val CIPHER_TWOFISH = hex("ad68f29f576f4bb9a36ad47af965346c")
    private val KDF_AES = hex("c9d9f39a628a4460bf740d08c18a4fea")
    private val KDF_ARGON2D = hex("ef636ddf8c29444b91f7a9a403e30a0c")
    private val KDF_ARGON2ID = hex("9e298b1956db4773b23dfc3ec6f0a1e6")
    internal val SALSA_NONCE = hex("e830094b97205d2a")

    private fun fail(m: String) = ImportException.malformed(m)
    private fun wrong(m: String) = ImportException(ImportException.Kind.WRONG_PASSWORD, m)

    fun candidates(data: ByteArray, options: ImportOptions): ImportResult {
        // Windows `load_records` asks for the password (or a key file) before reading a password format.
        val password = options.password ?: ""
        val keyFile = options.keyFile
        if (password.isEmpty() && keyFile == null) throw ImportException(ImportException.Kind.NEEDS_PASSWORD)
        val root = read(ImportText.bounded(data, MAX_BYTES), password, keyFile)
        return KeePassTree.records(root)
    }

    // Header

    sealed class KdfValue {
        class IntV(val u: Long, val signed: Boolean) : KdfValue()
        class BoolV(val v: Boolean) : KdfValue()
        class StrV(val v: String) : KdfValue()
        class BytesV(val v: ByteArray) : KdfValue()
    }

    class Header(val major: Int, val raw: ByteArray, val end: Int) {
        var cipher = ByteArray(0)
        var compress = false
        var masterSeed = ByteArray(0)
        var iv = ByteArray(0)
        var kdf: Map<String, KdfValue> = emptyMap()
        var streamId = 0L
        var streamKey = ByteArray(0)
        var streamStart = ByteArray(0)
        override fun toString(): String = "Kdbx.Header(major=$major)"
    }

    private fun u16(b: ByteArray, i: Int): Int = (b[i].toInt() and 0xFF) or ((b[i + 1].toInt() and 0xFF) shl 8)
    private fun u32(b: ByteArray, i: Int): Long = u16(b, i).toLong() or (u16(b, i + 2).toLong() shl 16)
    private fun i32(b: ByteArray, i: Int): Int = u32(b, i).toInt()
    private fun u64(b: ByteArray, i: Int): Long = u32(b, i) or (u32(b, i + 4) shl 32)
    private fun le64(v: Long): ByteArray = ByteArray(8) { ((v ushr (8 * it)) and 0xFF).toByte() }
    private fun le32(v: Int): ByteArray = ByteArray(4) { ((v ushr (8 * it)) and 0xFF).toByte() }

    internal fun parseHeader(data: ByteArray): Header {
        if (data.size < 12) throw fail("File is too short to be a KDBX database")
        val sig1 = u32(data, 0)
        val sig2 = u32(data, 4)
        val minor = u16(data, 8)
        val major = u16(data, 10)
        if (sig1 != 0x9AA2D903L || sig2 !in setOf(0xB54BFB67L, 0xB54BFB65L, 0xB54BFB66L)) throw fail("Not a KeePass KDBX database")
        if (sig2 == 0xB54BFB65L) throw fail("KeePass 1.x (.kdb) databases are not supported; export from KeePass 2 as .kdbx")
        if (major != 3 && major != 4) throw fail("Unsupported KDBX version $major.$minor")
        val fields = HashMap<Int, ByteArray>()
        var pos = 12
        val sizeLen = if (major == 4) 4 else 2
        while (true) {
            if (pos + 1 + sizeLen > data.size) throw fail("KDBX header is truncated")
            val id = data[pos].toInt() and 0xFF
            val size: Long = if (major == 4) u32(data, pos + 1) else u16(data, pos + 1).toLong()
            pos += 1 + sizeLen
            if (size > data.size - pos) throw fail("KDBX header is truncated")
            val value = data.copyOfRange(pos, pos + size.toInt())
            pos += size.toInt()
            if (id == 0) break
            fields[id] = value
        }
        val h = Header(major, data.copyOfRange(0, pos), pos)
        h.cipher = fields[2] ?: ByteArray(0)
        if (listOf(CIPHER_AES, CIPHER_CHACHA20, CIPHER_TWOFISH).none { it.contentEquals(h.cipher) }) throw fail("Unsupported outer cipher")
        if (h.cipher.contentEquals(CIPHER_TWOFISH)) throw fail(TWOFISH_MESSAGE)
        val compression = fields[3]
        if (compression == null || compression.size != 4) throw fail("KDBX header is missing the compression flag")
        val flag = u32(compression, 0)
        if (flag > 1) throw fail("Unsupported compression algorithm")
        h.compress = flag == 1L
        h.masterSeed = fields[4] ?: ByteArray(0)
        if (h.masterSeed.size != 32) throw fail("KDBX master seed must be 32 bytes")
        h.iv = fields[7] ?: ByteArray(0)
        if (h.iv.size != (if (h.cipher.contentEquals(CIPHER_AES)) 16 else 12)) throw fail("KDBX encryption IV has an unexpected length")
        if (major == 4) {
            val dict = fields[11] ?: throw fail("KDBX 4 header is missing KDF parameters")
            h.kdf = variantDictionary(dict)
            checkKdf(h.kdf)
        } else {
            if (!h.cipher.contentEquals(CIPHER_AES)) throw fail("KDBX 3 databases must use AES-256")
            val rounds = fields[6]
            if (rounds == null || rounds.size != 8) throw fail("KDBX 3 header is missing the transform rounds")
            h.kdf = mapOf(
                "\$UUID" to KdfValue.BytesV(KDF_AES), "S" to KdfValue.BytesV(fields[5] ?: ByteArray(0)),
                "R" to KdfValue.IntV(u64(rounds, 0), false),
            )
            checkKdf(h.kdf)
            h.streamKey = fields[8] ?: ByteArray(0)
            h.streamStart = fields[9] ?: ByteArray(0)
            if (h.streamStart.size != 32) throw fail("KDBX 3 header is missing the stream start bytes")
            val stream = fields[10]
            if (stream == null || stream.size != 4) throw fail("KDBX 3 header is missing the inner stream id")
            h.streamId = u32(stream, 0)
        }
        return h
    }

    /** Windows `_parse_variant_dict`. */
    internal fun variantDictionary(d: ByteArray): Map<String, KdfValue> {
        if (d.size < 3) throw fail("KDF parameters are truncated")
        if ((u16(d, 0) and 0xFF00) != 0x0100) throw fail("Unsupported KDF parameter dictionary version")
        val out = HashMap<String, KdfValue>()
        var pos = 2
        while (true) {
            if (pos >= d.size) throw fail("KDF parameters are truncated")
            val kind = d[pos].toInt() and 0xFF
            pos += 1
            if (kind == 0) break
            if (pos + 4 > d.size) throw fail("KDF parameters are truncated")
            val nameLen = i32(d, pos)
            pos += 4
            if (nameLen < 0 || nameLen > d.size - pos) throw fail("KDF parameters are truncated")
            val name = String(d, pos, nameLen, Charsets.UTF_8)
            pos += nameLen
            if (pos + 4 > d.size) throw fail("KDF parameters are truncated")
            val valueLen = i32(d, pos)
            pos += 4
            if (valueLen < 0 || valueLen > d.size - pos) throw fail("KDF parameters are truncated")
            val raw = d.copyOfRange(pos, pos + valueLen)
            pos += valueLen
            val malformed = fail("KDF parameters are malformed")
            out[name] = when (kind) {
                0x04 -> { if (raw.size != 4) throw malformed; KdfValue.IntV(u32(raw, 0), false) }
                0x05 -> { if (raw.size != 8) throw malformed; KdfValue.IntV(u64(raw, 0), false) }
                0x08 -> KdfValue.BoolV(!(raw.size == 1 && raw[0] == 0.toByte()))
                0x0C -> { if (raw.size != 4) throw malformed; KdfValue.IntV(i32(raw, 0).toLong(), true) }
                0x0D -> { if (raw.size != 8) throw malformed; KdfValue.IntV(u64(raw, 0), true) }
                0x18 -> {
                    val s = try {
                        Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(raw)).toString()
                    } catch (e: java.nio.charset.CharacterCodingException) {
                        throw malformed
                    }
                    KdfValue.StrV(s)
                }
                0x42 -> KdfValue.BytesV(raw)
                else -> throw fail("Unsupported KDF parameter type 0x%x".format(kind))
            }
        }
        return out
    }

    /** Python's view of a KDF integer: null when not an int (bools count as 0/1). Unsigned values past Long.MAX clamp. */
    private fun int(v: KdfValue?): Long? = when (v) {
        is KdfValue.IntV -> if (v.signed) v.u else if (v.u < 0) Long.MAX_VALUE else v.u
        is KdfValue.BoolV -> if (v.v) 1 else 0
        else -> null
    }

    private fun bytes(v: KdfValue?): ByteArray? = (v as? KdfValue.BytesV)?.v

    private fun truthy(v: KdfValue?): Boolean = when (v) {
        null -> false
        is KdfValue.IntV -> v.u != 0L
        is KdfValue.BoolV -> v.v
        is KdfValue.StrV -> v.v.isNotEmpty()
        is KdfValue.BytesV -> v.v.isNotEmpty()
    }

    /** Windows `_check_kdf_limits`. */
    internal fun checkKdf(kdf: Map<String, KdfValue>) {
        val id = bytes(kdf["\$UUID"])
        if (id != null && id.contentEquals(KDF_AES)) {
            val rounds = int(kdf["R"])
            if (rounds == null || rounds < 1 || rounds > MAX_AES_KDF_ROUNDS) throw fail("AES-KDF round count is outside the supported range")
            if (bytes(kdf["S"])?.size != 32) throw fail("AES-KDF seed must be 32 bytes")
        } else if (id != null && (id.contentEquals(KDF_ARGON2D) || id.contentEquals(KDF_ARGON2ID))) {
            val m = int(kdf["M"])
            if (m == null || m < 8 * 1024 || m > MAX_ARGON2_MEMORY) throw fail("Argon2 memory parameter is outside the supported range")
            val i = int(kdf["I"])
            if (i == null || i < 1 || i > MAX_ARGON2_ITERATIONS) throw fail("Argon2 iteration count is outside the supported range")
            val p = int(kdf["P"])
            if (p == null || p < 1 || p > MAX_ARGON2_PARALLELISM) throw fail("Argon2 parallelism is outside the supported range")
            if (m * i > MAX_ARGON2_WORK) throw fail("Argon2 memory x iterations exceeds the supported import budget")
            val salt = bytes(kdf["S"])
            if (salt == null || salt.size !in 8..64) throw fail("Argon2 salt length is unsupported")
            val version = if (kdf["V"] == null) 0x13L else int(kdf["V"])
            if (version != 0x10L && version != 0x13L) throw fail("Unsupported Argon2 version")
            for (key in listOf("K", "A")) if (truthy(kdf[key])) throw fail("Argon2 secret key / associated data are unsupported")
        } else {
            throw fail("Unsupported key derivation function")
        }
    }

    // Keys

    private fun sha256(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        for (p in parts) md.update(p)
        return md.digest()
    }

    private fun sha512(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-512")
        for (p in parts) md.update(p)
        return md.digest()
    }

    /** Windows `_composite_key`: SHA-256 of the password's SHA-256 (unless empty with a key file) and the key file's key. */
    internal fun compositeKey(password: String, keyFile: ByteArray?): ByteArray {
        val material = keyFile?.let {
            try {
                KeyFile.keyMaterial(it)
            } catch (e: KeyFileException) {
                throw fail(e.message ?: "Key file is malformed")
            }
        }
        try {
            val parts = java.io.ByteArrayOutputStream()
            if (password.isNotEmpty() || material == null) {
                val pw = password.toByteArray(Charsets.UTF_8)
                val h = sha256(pw)
                parts.write(h)
                pw.fill(0); h.fill(0)
            }
            if (material != null) parts.write(material)
            val all = parts.toByteArray()
            if (all.isEmpty()) throw ImportException(ImportException.Kind.NEEDS_PASSWORD)
            return sha256(all).also { all.fill(0) }
        } finally {
            material?.fill(0)
        }
    }

    private fun transform(composite: ByteArray, kdf: Map<String, KdfValue>): ByteArray {
        val id = bytes(kdf["\$UUID"])!!
        if (id.contentEquals(KDF_AES)) {
            val key = composite.copyOf()
            val aes = AESEngine.newInstance()
            aes.init(true, KeyParameter(bytes(kdf["S"])!!))
            val rounds = int(kdf["R"])!!
            var r = 0L
            while (r < rounds) {
                aes.processBlock(key, 0, key, 0)
                aes.processBlock(key, 16, key, 16)
                r++
            }
            return sha256(key).also { key.fill(0) }
        }
        val memory = int(kdf["M"])!! / 1024
        try {
            return argon2.derive(
                id.contentEquals(KDF_ARGON2D), (kdf["V"]?.let { int(it) } ?: 0x13L).toInt(), composite, bytes(kdf["S"])!!,
                memory.toInt(), int(kdf["I"])!!.toInt(), int(kdf["P"])!!.toInt(), 32,
            )
        } catch (e: OutOfMemoryError) {
            throw fail("This database's key settings need more memory than this phone can give")
        } catch (e: Exception) {
            // e.g. too little memory for the lane count: within Windows' bounds but refused by Argon2 itself
            throw fail("Argon2 parameters are invalid")
        }
    }

    private fun blockKey(base: ByteArray, index: Long): ByteArray = sha512(le64(index), base)

    private fun blockHmac(base: ByteArray, index: Long, data: ByteArray, off: Int, len: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(blockKey(base, index), "HmacSHA256"))
        mac.update(le64(index))
        mac.update(le32(len))
        mac.update(data, off, len)
        return mac.doFinal()
    }

    private fun equal(a: ByteArray, b: ByteArray, bOff: Int, len: Int): Boolean {
        if (a.size != len || bOff + len > b.size) return false
        var diff = 0
        for (i in 0 until len) diff = diff or (a[i].toInt() xor b[bOff + i].toInt())
        return diff == 0
    }

    // Reading

    /** Windows `read_kdbx` up to the parsed, unprotected XML tree. */
    internal fun read(b: ByteArray, password: String, keyFile: ByteArray?): XmlNode {
        val h = parseHeader(b)
        val composite = compositeKey(password, keyFile)
        val master: ByteArray
        val hmacBase: ByteArray
        try {
            val transformed = transform(composite, h.kdf)
            master = sha256(h.masterSeed, transformed)
            hmacBase = sha512(h.masterSeed, transformed, byteArrayOf(1))
            transformed.fill(0)
        } finally {
            composite.fill(0)
        }
        try {
            val xml: ByteArray
            var streamId = h.streamId
            var streamKey = h.streamKey
            if (h.major == 4) {
                val pos = h.end
                if (pos + 64 > b.size) throw fail("KDBX 4 header hash is truncated")
                if (!equal(sha256(h.raw), b, pos, 32)) throw fail("KDBX header hash mismatch: the file is corrupted")
                val mac = Mac.getInstance("HmacSHA256")
                mac.init(SecretKeySpec(blockKey(hmacBase, -1L), "HmacSHA256"))
                if (!equal(mac.doFinal(h.raw), b, pos + 32, 32)) throw wrong("Wrong password or key file (header HMAC mismatch)")
                val ciphertext = hmacBlocks(b, pos + 64, hmacBase)
                var plain = decrypt(h, master, ciphertext)
                if (h.compress) plain = gunzip(plain)
                val inner = innerHeader(plain)
                streamId = inner.first
                streamKey = inner.second
                xml = plain.copyOfRange(inner.third, plain.size)
            } else {
                val plain = decrypt(h, master, b.copyOfRange(h.end, b.size))
                if (plain.size < 32 || !equal(h.streamStart, plain, 0, 32)) throw wrong("Wrong password or key file (stream start mismatch)")
                var body = hashedBlocks(plain, 32)
                if (h.compress) body = gunzip(body)
                xml = body
            }
            if (xml.size > MAX_XML_BYTES) throw fail("Database XML is too large")
            val root = KeePassTree.parse(xml)
            if (h.major == 3) {
                val expected = root.find("Meta")?.findText("HeaderHash")
                if (!expected.isNullOrEmpty()) {
                    if (java.util.Base64.getEncoder().encodeToString(sha256(h.raw)) != Py.strip(expected)) {
                        throw fail("KDBX header hash mismatch: the file is corrupted")
                    }
                }
            }
            val stream = if (streamId == 0L) null else InnerStream.of(streamId, streamKey)
            KeePassTree.unprotect(root, stream)
            return root
        } finally {
            master.fill(0)
            hmacBase.fill(0)
        }
    }

    private fun decrypt(h: Header, key: ByteArray, data: ByteArray): ByteArray {
        if (h.cipher.contentEquals(CIPHER_AES)) {
            if (data.isEmpty() || data.size % 16 != 0) throw fail("Encrypted payload is truncated")
            return try {
                val c = Cipher.getInstance("AES/CBC/PKCS5Padding")
                c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(h.iv))
                c.doFinal(data)
            } catch (e: BadPaddingException) {
                throw wrong("Wrong password or corrupted database")
            } catch (e: javax.crypto.IllegalBlockSizeException) {
                throw wrong("Wrong password or corrupted database")
            }
        }
        val out = ByteArray(data.size)
        val c = ChaCha7539Engine()
        c.init(false, ParametersWithIV(KeyParameter(key), h.iv))
        c.processBytes(data, 0, data.size, out, 0)
        return out
    }

    private fun hmacBlocks(d: ByteArray, start: Int, base: ByteArray): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        var pos = start
        var index = 0L
        while (true) {
            if (pos + 36 > d.size) throw fail("HMAC block stream is truncated")
            val expectedAt = pos
            val size = i32(d, pos + 32)
            pos += 36
            if (size < 0 || size > d.size - pos) throw fail("HMAC block stream is truncated")
            val blockAt = pos
            pos += size
            if (!equal(blockHmac(base, index, d, blockAt, size), d, expectedAt, 32)) {
                throw fail("HMAC verification failed: wrong password or corrupted data")
            }
            if (size == 0) break
            out.write(d, blockAt, size)
            if (out.size() > MAX_BYTES) throw fail("Database payload is too large")
            index++
        }
        return out.toByteArray()
    }

    private fun hashedBlocks(d: ByteArray, start: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        var pos = start
        var expectedIndex = 0L
        while (true) {
            if (pos + 40 > d.size) throw fail("Hashed block stream is truncated")
            val index = u32(d, pos)
            val digestAt = pos + 4
            val size = u32(d, pos + 36)
            pos += 40
            if (index != expectedIndex) throw fail("Hashed block stream index mismatch")
            if (size == 0L) {
                for (i in 0 until 32) if (d[digestAt + i] != 0.toByte()) throw fail("Hashed block stream terminator is corrupted")
                break
            }
            if (size > MAX_BYTES || size > d.size - pos) throw fail("Hashed block stream is truncated")
            val md = MessageDigest.getInstance("SHA-256")
            md.update(d, pos, size.toInt())
            if (!equal(md.digest(), d, digestAt, 32)) throw fail("Hashed block verification failed: corrupted data")
            out.write(d, pos, size.toInt())
            pos += size.toInt()
            expectedIndex = (expectedIndex + 1) and 0xFFFFFFFFL
        }
        return out.toByteArray()
    }

    private fun gunzip(data: ByteArray): ByteArray {
        try {
            GZIPInputStream(ByteArrayInputStream(data)).use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (out.size().toLong() + n > MAX_XML_BYTES) throw fail("Decompressed database is too large")
                    out.write(buf, 0, n)
                }
                return out.toByteArray()
            }
        } catch (e: ImportException) {
            throw e
        } catch (e: Exception) {
            throw fail("Compressed payload is corrupted")
        }
    }

    /** The KDBX 4 inner header: (stream id, stream key, end offset). */
    private fun innerHeader(d: ByteArray): Triple<Long, ByteArray, Int> {
        var pos = 0
        var id = 0L
        var key = ByteArray(0)
        while (true) {
            if (pos + 5 > d.size) throw fail("Inner header is truncated")
            val field = d[pos].toInt() and 0xFF
            val size = i32(d, pos + 1)
            pos += 5
            if (size < 0 || size > d.size - pos) throw fail("Inner header is truncated")
            val valueAt = pos
            pos += size
            when (field) {
                0 -> return Triple(id, key, pos)
                1 -> {
                    if (size != 4) throw fail("Inner header stream id is malformed")
                    id = u32(d, valueAt)
                }
                2 -> key = d.copyOfRange(valueAt, valueAt + size)
                3 -> if (size == 0) throw fail("Inner header binary is malformed")
                else -> throw fail("Unsupported inner header field $field")
            }
        }
    }
}

/** The KDBX protected-value keystream (Windows `_KeyStream`): ARC4 (legacy), Salsa20 (KDBX 3) or ChaCha20 (KDBX 4). */
internal class InnerStream private constructor(private val cipher: org.bouncycastle.crypto.StreamCipher?, private val arc4: Arc4?) {
    /** Salsa20 and ARC4 are held to the smaller budget, as on Windows (where they are pure Python). */
    val isSlow: Boolean get() = cipher !is ChaCha7539Engine

    fun process(data: ByteArray) {
        if (arc4 != null) arc4.process(data) else cipher!!.processBytes(data, 0, data.size, data, 0)
    }

    override fun toString(): String = "InnerStream(slow=$isSlow)"

    companion object {
        fun of(id: Long, key: ByteArray): InnerStream = when (id) {
            1L -> {
                if (key.isEmpty()) throw ImportException.malformed("Empty ARC4 inner stream key")
                InnerStream(null, Arc4(key))
            }
            2L -> {
                val c = Salsa20Engine()
                c.init(true, ParametersWithIV(KeyParameter(MessageDigest.getInstance("SHA-256").digest(key)), Kdbx.SALSA_NONCE))
                InnerStream(c, null)
            }
            3L -> {
                val digest = MessageDigest.getInstance("SHA-512").digest(key)
                val c = ChaCha7539Engine()
                c.init(true, ParametersWithIV(KeyParameter(digest.copyOfRange(0, 32)), digest.copyOfRange(32, 44)))
                digest.fill(0)
                InnerStream(c, null)
            }
            else -> throw ImportException.malformed("Unsupported inner random stream $id")
        }
    }
}

internal class Arc4(key: ByteArray) {
    private val s = IntArray(256) { it }
    private var i = 0
    private var j = 0

    init {
        var jj = 0
        for (k in 0 until 256) {
            jj = (jj + s[k] + (key[k % key.size].toInt() and 0xFF)) and 0xFF
            val t = s[k]; s[k] = s[jj]; s[jj] = t
        }
        process(ByteArray(512)) // KeePass drops the first 512 keystream bytes
    }

    fun process(data: ByteArray) {
        for (k in data.indices) {
            i = (i + 1) and 0xFF
            j = (j + s[i]) and 0xFF
            val t = s[i]; s[i] = s[j]; s[j] = t
            data[k] = (data[k].toInt() xor s[(s[i] + s[j]) and 0xFF]).toByte()
        }
    }

    override fun toString(): String = "Arc4"
}
