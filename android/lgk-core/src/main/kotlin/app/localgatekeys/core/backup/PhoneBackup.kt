package app.localgatekeys.core.backup

import app.localgatekeys.core.crypto.Argon2
import app.localgatekeys.core.engine.EngineException
import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.engine.VersionVector
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonException
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Base64Exception
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.primitives.CryptoBox
import app.localgatekeys.core.primitives.CryptoBoxException
import app.localgatekeys.core.primitives.Identifier
import app.localgatekeys.core.primitives.RandomSource
import app.localgatekeys.core.sync.AttachmentRef
import app.localgatekeys.core.sync.AttachmentSync
import app.localgatekeys.core.sync.AttachmentSyncException
import app.localgatekeys.core.sync.Documents

/** A failed phone backup read or write. [reason] is one of the format's reason strings. */
class PhoneBackupException(val reason: String) : Exception(messageFor(reason)) {
    private companion object {
        fun messageFor(reason: String): String = when (reason) {
            "not-a-backup" -> "This is not a LocalGateKeys phone backup."
            "unsupported-version" -> "This backup was made by a newer version of LocalGateKeys. Update the app and try again."
            "bad-kdf" -> "This backup uses unsupported password-protection settings."
            "wrong-password-or-damaged" -> "Wrong password, or the file is damaged."
            "bad-payload" -> "The backup was opened but its contents are not valid."
            "too-large" -> "This file is too large to be a phone backup."
            else -> reason
        }
    }
}

/**
 * The plain header of a backup. [kdf] holds `name` (String) and the three integer costs (Long).
 * [salt] and [nonce] are copied in and handed out as copies; [copy], [equals] and [hashCode] work by content.
 */
class BackupHeader(
    val createdAt: Long,
    val platform: String,
    val kdf: Map<String, Any>,
    salt: ByteArray,
    nonce: ByteArray,
    /** 1, or 2 when the backup carries document files. */
    val version: Int = PhoneBackupFormat.VERSION,
) {
    private val saltBytes: ByteArray = salt.copyOf()
    private val nonceBytes: ByteArray = nonce.copyOf()

    /** A copy of the 16-byte Argon2id salt. */
    val salt: ByteArray get() = saltBytes.copyOf()

    /** A copy of the 12-byte AES-GCM nonce. */
    val nonce: ByteArray get() = nonceBytes.copyOf()

    fun copy(
        createdAt: Long = this.createdAt,
        platform: String = this.platform,
        kdf: Map<String, Any> = this.kdf,
        salt: ByteArray = this.saltBytes,
        nonce: ByteArray = this.nonceBytes,
        version: Int = this.version,
    ): BackupHeader = BackupHeader(createdAt, platform, kdf, salt, nonce, version)

    override fun equals(other: Any?): Boolean =
        other is BackupHeader && createdAt == other.createdAt && platform == other.platform && kdf == other.kdf && version == other.version &&
            saltBytes.contentEquals(other.saltBytes) && nonceBytes.contentEquals(other.nonceBytes)

    override fun hashCode(): Int {
        var h = createdAt.hashCode()
        h = 31 * h + platform.hashCode()
        h = 31 * h + kdf.hashCode()
        h = 31 * h + saltBytes.contentHashCode()
        h = 31 * h + nonceBytes.contentHashCode()
        h = 31 * h + version
        return h
    }

    override fun toString(): String = "BackupHeader(createdAt=$createdAt, platform=$platform, kdf=$kdf, version=$version)"
}

data class PhoneBackup(
    val header: BackupHeader,
    val deviceId: String,
    val appVersion: String,
    val proHint: Boolean,
    val states: List<ItemState>,
    /** Format 2: blob id -> sealed sync blob of a live document's file (shape-checked against [states], not opened). */
    val files: Map<String, ByteArray> = emptyMap(),
) {
    /** Counts only: the states hold plaintext secrets. */
    override fun toString(): String =
        "PhoneBackup(header=$header, deviceId=$deviceId, appVersion=$appVersion, proHint=$proHint, states=${states.size}, files=${files.size})"
}

/** The files a writer includes (blob id -> blob) and the attachment ids of documents left without their file. */
class SelectedFiles(val files: Map<String, ByteArray>, val leftOut: List<String>)

/**
 * The `LGKMBAK1` phone backup file (tests/vectors/backup/README.md; Python reference `phone_backup.py`).
 * Every check before the AES-GCM step runs without any Argon2 work.
 */
object PhoneBackupFormat {
    const val FORMAT = "LGKMBAK1"
    const val VERSION = 1
    const val FILES_VERSION = 2
    const val MAX_FILE_BYTES = 256 shl 20
    const val MAX_STATES = 20000
    const val MAX_FILES = 500

    /**
     * Writers include document files until their sealed blobs add up to this; the rest are left out. The blobs are
     * base64 in the payload and the ciphertext is base64 again in the file (x16/9), so 128 MiB of blobs is about
     * 228 MiB on disk and still fits under [MAX_FILE_BYTES] with room for the states.
     */
    const val MAX_BACKUP_FILES_BYTES: Long = 128L * 1024 * 1024

    /** The largest file [write] produces: [MAX_FILE_BYTES], the read limit (tests lower it). */
    @Volatile internal var maxWriteBytes: Int = MAX_FILE_BYTES

    private const val MAX_INT = (1L shl 53) - 1
    private const val SALT_LEN = 16
    private const val NONCE_LEN = 12
    private const val KEY_LEN = 32
    private val PLATFORMS = setOf("android", "ios")
    private val ENVELOPE_KEYS = setOf("ciphertext", "header")
    private val HEADER_KEYS = setOf("created_at", "format", "kdf", "nonce", "platform", "salt", "version")
    private val KDF_KEYS = setOf("name", "time_cost", "memory_cost_kib", "parallelism")
    private val PAYLOAD_KEYS = setOf("app_version", "device_id", "pro_hint", "states", "version")
    private val PAYLOAD_KEYS_V2 = PAYLOAD_KEYS + "files"
    private val FILE_KEYS = setOf("blob", "data")
    private val STATE_KEYS = setOf("deleted", "deleted_at", "id", "item", "vv")

    private val PRODUCTION_KDF: Map<String, Long> =
        mapOf("time_cost" to 4L, "memory_cost_kib" to 131072L, "parallelism" to 4L)

    private class Envelope(val rawHeader: JsonValue.Obj, val header: BackupHeader, val ciphertext: ByteArray)

    private fun fail(reason: String): Nothing = throw PhoneBackupException(reason)

    fun inspect(data: ByteArray): BackupHeader = parseEnvelope(data).header

    fun read(data: ByteArray, password: String): PhoneBackup {
        val env = parseEnvelope(data)
        val kdf = env.header.kdf
        val key = derive(password, env.header.salt, kdf["time_cost"] as Long, kdf["memory_cost_kib"] as Long, kdf["parallelism"] as Long)
        val plain = try {
            CryptoBox.openGcm(key, env.header.nonce, env.ciphertext, CanonicalJson.encode(env.rawHeader, Dialect.UTF8))
        } catch (e: CryptoBoxException) {
            fail("wrong-password-or-damaged")
        } finally {
            key.fill(0)
        }
        val p = parsePayload(plain, env.header.version)
        return PhoneBackup(env.header, p.deviceId, p.appVersion, p.proHint, p.states, p.files)
    }

    /** Files up to this size are read in memory ([read]); larger ones stream ([readFrom]). Tests lower it. */
    @Volatile internal var streamAbove: Long = 16L shl 20

    /** [inspect] of a file of [size] bytes that [open] reads from the start (each call a new stream). */
    fun inspectFrom(open: () -> java.io.InputStream, size: Long): BackupHeader =
        if (size <= streamAbove) inspect(open().use { it.readBytes() }) else streamEnvelope(open, size).header

    /**
     * [read] of a file of [size] bytes without holding it: the ciphertext is checked in a first pass (streaming
     * AES-GCM, nothing kept), then decrypted again, and each document blob goes to [blobDir] (named by blob id; sealed
     * blobs, already encrypted) as it comes; the result's [PhoneBackup.files] reads them back one at a time. A file of
     * at most [streamAbove] bytes is read as [read] does (its blobs still go to [blobDir]).
     *
     * A streamed file must be laid out as every writer lays it out (canonical JSON: `{"ciphertext":"…","header":{…}}`
     * with the payload's keys sorted); anything else is `not-a-backup`.
     */
    fun readFrom(open: () -> java.io.InputStream, size: Long, password: String, blobDir: java.io.File): PhoneBackup {
        if (size > MAX_FILE_BYTES) fail("too-large")
        if (size <= streamAbove) {
            val b = read(open().use { it.readBytes() }, password)
            if (b.files.isEmpty()) return b
            blobDir.mkdirs()
            val sizes = LinkedHashMap<String, Long>()
            for ((id, data) in b.files) {
                java.io.File(blobDir, id).writeBytes(data)
                sizes[id] = data.size.toLong()
            }
            return b.copy(files = LazyBlobMap.inDir(blobDir, sizes))
        }
        val env = streamEnvelope(open, size)
        val kdf = env.header.kdf
        val key = derive(password, env.header.salt, kdf["time_cost"] as Long, kdf["memory_cost_kib"] as Long, kdf["parallelism"] as Long)
        // Pass 2 writes its blobs into a fresh folder next to [blobDir]; they move into [blobDir] only once pass 2's own
        // tag verified (the file may change between the passes), and the folder goes in every case.
        val stage = java.io.File(blobDir.absoluteFile.parentFile, blobDir.name + ".pass2")
        try {
            // Pass 1: the tag, before any decrypted byte is used.
            try {
                decrypt(open, env, key) { _, _ -> }
            } catch (e: org.bouncycastle.crypto.InvalidCipherTextException) {
                fail("wrong-password-or-damaged")
            }
            // Pass 2: the payload, its blobs to disk.
            stage.deleteRecursively()
            if (!stage.mkdirs()) fail("write-failed")
            val splitter = PayloadSplitter(stage)
            try {
                decrypt(open, env, key) { b, n -> splitter.feed(b, n) }
            } catch (e: org.bouncycastle.crypto.InvalidCipherTextException) {
                fail("wrong-password-or-damaged") // the file changed between the passes
            }
            val sizes = splitter.finish()
            blobDir.mkdirs()
            for (id in sizes.keys) {
                try {
                    java.nio.file.Files.move(
                        java.io.File(stage, id).toPath(), java.io.File(blobDir, id).toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                    )
                } catch (e: java.io.IOException) {
                    fail("write-failed")
                }
            }
            val p = parsePayload(splitter.skeleton(), env.header.version, LazyBlobMap.inDir(blobDir, sizes))
            return PhoneBackup(env.header, p.deviceId, p.appVersion, p.proHint, p.states, p.files)
        } finally {
            key.fill(0)
            stage.deleteRecursively()
        }
    }

    /** Up to [n] bytes (fewer only at the end of the stream); Android before 13 has no readNBytes. */
    private fun readExactly(input: java.io.InputStream, n: Int): ByteArray {
        val out = ByteArray(n)
        var got = 0
        while (got < n) {
            val r = input.read(out, got, n - got)
            if (r < 0) break
            got += r
        }
        return if (got == n) out else out.copyOf(got)
    }

    private class StreamEnvelope(val rawHeader: ByteArray, val header: BackupHeader, val ciphertextChars: Long)

    private val ENVELOPE_HEAD = "{\"ciphertext\":\"".toByteArray(Charsets.US_ASCII)
    private val ENVELOPE_HEADER_KEY = "\",\"header\":".toByteArray(Charsets.US_ASCII)

    /** The canonical envelope read through once: the ciphertext's length and the header (from the file's end). */
    private fun streamEnvelope(open: () -> java.io.InputStream, size: Long): StreamEnvelope {
        if (size > MAX_FILE_BYTES) fail("too-large")
        open().use { input ->
            val head = readExactly(input, ENVELOPE_HEAD.size)
            if (!head.contentEquals(ENVELOPE_HEAD)) fail("not-a-backup")
            var chars = 0L
            val tail = java.io.ByteArrayOutputStream()
            var inTail = false
            input.eachChunk { b, n ->
                var i = 0
                if (!inTail) {
                    while (i < n && b[i] != '"'.code.toByte()) i++
                    chars += i
                    if (i < n) inTail = true
                }
                if (inTail) {
                    tail.write(b, i, n - i)
                    if (tail.size() > 64 * 1024) fail("not-a-backup")
                }
            }
            val t = tail.toByteArray()
            if (t.size < ENVELOPE_HEADER_KEY.size + 2 || !t.copyOf(ENVELOPE_HEADER_KEY.size).contentEquals(ENVELOPE_HEADER_KEY) ||
                t.last() != '}'.code.toByte()
            ) {
                fail("not-a-backup")
            }
            val raw = t.copyOfRange(ENVELOPE_HEADER_KEY.size, t.size - 1)
            val header = try {
                CanonicalJson.parse(raw)
            } catch (e: JsonException) {
                fail("not-a-backup")
            }
            // The header as written: canonical bytes are the AES-GCM associated data.
            if (header !is JsonValue.Obj || !CanonicalJson.encode(header, Dialect.UTF8).contentEquals(raw)) fail("not-a-backup")
            if (chars % 4 != 0L || chars < 4) fail("not-a-backup")
            val parsed = parseHeader(header) {}
            return StreamEnvelope(raw, parsed, chars)
        }
    }

    /** Streams the ciphertext's base64 through AES-GCM; [plain] gets the decrypted bytes (unverified until the end). */
    private fun decrypt(open: () -> java.io.InputStream, env: StreamEnvelope, key: ByteArray, plain: (ByteArray, Int) -> Unit) {
        val gcm = StreamingGcm(key, env.header.nonce, env.rawHeader, encrypt = false)
        val b64 = Base64In { ct -> gcm.update(ct, 0, ct.size, plain) }
        open().use { input ->
            if (readExactly(input, ENVELOPE_HEAD.size).size != ENVELOPE_HEAD.size) fail("not-a-backup")
            var left = env.ciphertextChars
            val buf = ByteArray(64 * 1024)
            while (left > 0) {
                val n = input.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
                if (n < 0) fail("not-a-backup")
                try {
                    b64.feed(buf, 0, n)
                } catch (e: Base64Exception) {
                    fail("not-a-backup")
                }
                left -= n
            }
        }
        try {
            b64.finish()
        } catch (e: Base64Exception) {
            fail("not-a-backup")
        }
        gcm.finish(plain)
    }

    /**
     * The decrypted payload, fed in pieces: each `"data":"…"` of the files list (before `"pro_hint":`) is decoded to
     * its blob file and replaced by `""`; the rest (the states) is kept as the skeleton to parse.
     */
    private class PayloadSplitter(private val dir: java.io.File) {
        private val skel = java.io.ByteArrayOutputStream()
        private val sizes = LinkedHashMap<String, Long>()
        private val tail = ByteArray(32) // the skeleton's last bytes (a ring)
        private var written = 0L
        private var inData = false
        private var filesDone = false
        private var idBuilder: StringBuilder? = null
        private var lastId: String? = null
        private var blob: java.io.ByteArrayOutputStream? = null
        private var decoder: Base64In? = null

        fun feed(b: ByteArray, n: Int) {
            var i = 0
            while (i < n) {
                if (inData) {
                    var j = i
                    while (j < n && b[j] != QUOTE) j++
                    try {
                        decoder!!.feed(b, i, j - i)
                    } catch (e: Base64Exception) {
                        fail("bad-payload")
                    }
                    if (j < n) {
                        endBlob()
                        put(QUOTE)
                        i = j + 1
                    } else {
                        i = n
                    }
                    continue
                }
                val c = b[i++]
                put(c)
                if (filesDone) continue
                val id = idBuilder
                if (id != null) {
                    if (c == QUOTE) { lastId = id.toString(); idBuilder = null } else id.append((c.toInt() and 0xFF).toChar())
                    if (id.length > 256) fail("bad-payload")
                    continue
                }
                if (endsWith(PRO_HINT_KEY)) filesDone = true
                else if (endsWith(BLOB_KEY)) idBuilder = StringBuilder()
                else if (endsWith(DATA_KEY)) startBlob()
            }
        }

        private fun put(c: Byte) {
            skel.write(c.toInt())
            tail[(written % tail.size).toInt()] = c
            written++
        }

        private fun endsWith(p: ByteArray): Boolean {
            if (written < p.size) return false
            for (k in p.indices) {
                val pos = ((written - p.size + k) % tail.size).toInt()
                if (tail[pos] != p[k]) return false
            }
            return true
        }

        private fun startBlob() {
            inData = true
            val out = java.io.ByteArrayOutputStream()
            blob = out
            decoder = Base64In { bytes -> out.write(bytes) }
        }

        private fun endBlob() {
            try {
                decoder!!.finish()
            } catch (e: Base64Exception) {
                fail("bad-payload")
            }
            val data = blob!!.toByteArray()
            val id = lastId ?: fail("bad-payload")
            lastId = null
            // Blob ids are hex digests (checked again with the files list); never a path.
            if (!AttachmentSync.isBlobId(id) || id in sizes) fail("bad-payload")
            java.io.File(dir, id).writeBytes(data)
            sizes[id] = data.size.toLong()
            inData = false; blob = null; decoder = null
        }

        fun finish(): LinkedHashMap<String, Long> {
            if (inData || idBuilder != null) fail("bad-payload")
            return sizes
        }

        fun skeleton(): ByteArray = skel.toByteArray()

        private companion object {
            const val QUOTE = '"'.code.toByte()
            val DATA_KEY = "\"data\":\"".toByteArray(Charsets.US_ASCII)
            val BLOB_KEY = "\"blob\":\"".toByteArray(Charsets.US_ASCII)
            val PRO_HINT_KEY = "\"pro_hint\":".toByteArray(Charsets.US_ASCII)
        }
    }

    fun write(
        states: List<ItemState>,
        password: String,
        deviceId: String,
        platform: String,
        appVersion: String,
        createdAt: Long,
        proHint: Boolean,
        random: RandomSource,
        kdf: Map<String, Int>? = null,
        files: Map<String, ByteArray> = emptyMap(),
    ): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        writeTo(out, states, password, deviceId, platform, appVersion, createdAt, proHint, random, kdf, files)
        return out.toByteArray()
    }

    /**
     * [write] to [out] as it is made: the payload is encrypted (streaming AES-GCM) and base64-encoded as it goes, and
     * each document blob is read from [files] once, when its turn comes, so a backup with 128 MiB of files never
     * sits in memory (pass a [LazyBlobMap]). The bytes are exactly [write]'s. Refusals are thrown before anything is
     * written (the output's length is known up front, so `too-large` too).
     */
    fun writeTo(
        out: java.io.OutputStream,
        states: List<ItemState>,
        password: String,
        deviceId: String,
        platform: String,
        appVersion: String,
        createdAt: Long,
        proHint: Boolean,
        random: RandomSource,
        kdf: Map<String, Int>? = null,
        files: Map<String, ByteArray> = emptyMap(),
    ) {
        val costs: Map<String, Long> = if (kdf == null) {
            PRODUCTION_KDF
        } else {
            if (kdf.keys != setOf("time_cost", "memory_cost_kib", "parallelism")) fail("bad-kdf")
            kdf.mapValues { it.value.toLong() }
        }
        if (!kdfInBounds(costs["time_cost"]!!, costs["memory_cost_kib"]!!, costs["parallelism"]!!)) fail("bad-kdf")
        val ordered = states.sortedBy { it.itemId }
        if (ordered.map { it.itemId }.toSet().size != ordered.size || ordered.size > MAX_STATES ||
            !Identifier.isValid(deviceId) || !validAppVersion(appVersion) || platform !in PLATFORMS ||
            createdAt !in 0..MAX_INT
        ) {
            fail("bad-payload")
        }
        val version = if (files.isEmpty()) VERSION else FILES_VERSION
        if (files.isNotEmpty()) checkFiles(files, ordered)
        val salt = random.bytes(SALT_LEN)
        val nonce = random.bytes(NONCE_LEN)
        require(salt.size == SALT_LEN && nonce.size == NONCE_LEN) { "salt must be 16 bytes and nonce 12 bytes" }
        val header = JsonValue.Obj(
            mapOf(
                "created_at" to JsonValue.Int(createdAt),
                "format" to JsonValue.Str(FORMAT),
                "kdf" to JsonValue.Obj(
                    mapOf(
                        "name" to JsonValue.Str("argon2id"),
                        "time_cost" to JsonValue.Int(costs["time_cost"]!!),
                        "memory_cost_kib" to JsonValue.Int(costs["memory_cost_kib"]!!),
                        "parallelism" to JsonValue.Int(costs["parallelism"]!!),
                    ),
                ),
                "nonce" to JsonValue.Str(Base64Std.encode(nonce)),
                "platform" to JsonValue.Str(platform),
                "salt" to JsonValue.Str(Base64Std.encode(salt)),
                "version" to JsonValue.Int(version.toLong()),
            ),
        )
        val fields = linkedMapOf(
            "app_version" to JsonValue.Str(appVersion),
            "device_id" to JsonValue.Str(deviceId),
            "pro_hint" to JsonValue.Bool(proHint),
            "states" to JsonValue.Arr(ordered.map(::stateJson)),
            "version" to JsonValue.Int(version.toLong()),
        )
        // The blobs' base64 goes where each placeholder is; everything else is the canonical encoding as before.
        val blobs = files.keys.sorted()
        val sizes = blobs.map { b -> (files as? LazyBlobMap)?.sizeOf(b) ?: files.getValue(b).size.toLong() }
        if (files.isNotEmpty()) {
            fields["files"] = JsonValue.Arr(
                blobs.map { b -> JsonValue.Obj(mapOf("blob" to JsonValue.Str(b), "data" to JsonValue.Str(""))) },
            )
        }
        val skeleton = CanonicalJson.encode(JsonValue.Obj(fields), Dialect.UTF8)
        val pieces = splitAt(skeleton, DATA_HOLE, blobs.size)
        val payloadLength = skeleton.size + sizes.sumOf { Base64Out.length(it) }
        val rawHeader = CanonicalJson.encode(header, Dialect.UTF8)
        val envelope = CanonicalJson.encode(JsonValue.Obj(mapOf("ciphertext" to JsonValue.Str(""), "header" to header)), Dialect.UTF8)
        val (envHead, envTail) = splitAt(envelope, CIPHERTEXT_HOLE, 1).let { it[0] to it[1] }
        val total = envHead.size + Base64Out.length(payloadLength + TAG_LEN) + envTail.size
        if (total > maxWriteBytes) fail("too-large") // never hand out a file that read() refuses
        val key = derive(password, salt, costs["time_cost"]!!, costs["memory_cost_kib"]!!, costs["parallelism"]!!, forWrite = true)
        try {
            writeSealed(out, key, nonce, rawHeader, envHead, envTail, pieces, blobs, sizes, files)
        } finally {
            key.fill(0)
        }
    }

    private fun writeSealed(
        out: java.io.OutputStream,
        key: ByteArray,
        nonce: ByteArray,
        rawHeader: ByteArray,
        envHead: ByteArray,
        envTail: ByteArray,
        pieces: List<ByteArray>,
        blobs: List<String>,
        sizes: List<Long>,
        files: Map<String, ByteArray>,
    ) {
        val gcm = StreamingGcm(key, nonce, rawHeader, encrypt = true)
        out.write(envHead)
        val ctOut = Base64Out(out)
        val sink: (ByteArray, Int) -> Unit = { b, n -> ctOut.write(b, 0, n) }
        val plain = object : java.io.OutputStream() {
            override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
            override fun write(b: ByteArray, off: Int, len: Int) = gcm.update(b, off, len, sink)
        }
        plain.write(pieces[0])
        for ((i, b) in blobs.withIndex()) {
            val data = files[b] ?: fail("bad-payload")
            if (data.size.toLong() != sizes[i]) fail("bad-payload")
            val enc = Base64Out(plain)
            enc.write(data, 0, data.size)
            enc.finish()
            plain.write(pieces[i + 1])
        }
        gcm.finish(sink)
        ctOut.finish()
        out.write(envTail)
    }

    private val DATA_HOLE = "\"data\":\"\"".toByteArray(Charsets.US_ASCII)
    private val CIPHERTEXT_HOLE = "\"ciphertext\":\"\"".toByteArray(Charsets.US_ASCII)
    private const val TAG_LEN = 16

    /**
     * [data] cut inside the first [count] occurrences of the empty-string placeholder [hole] (`"key":""`): each piece
     * but the last ends with the opening quote, the next starts with the closing one. A key never occurs inside a
     * canonical string (quotes there are escaped), and the files come before the states in key order.
     */
    private fun splitAt(data: ByteArray, hole: ByteArray, count: Int): List<ByteArray> {
        val out = ArrayList<ByteArray>()
        var from = 0
        var i = 0
        while (out.size < count) {
            while (i <= data.size - hole.size && !(0 until hole.size).all { data[i + it] == hole[it] }) i++
            if (i > data.size - hole.size) throw IllegalStateException("placeholder missing")
            val cut = i + hole.size - 1 // between the two quotes
            out.add(data.copyOfRange(from, cut))
            from = cut
            i = cut
        }
        out.add(data.copyOfRange(from, data.size))
        return out
    }

    // ---- envelope ---------------------------------------------------------------------------

    private fun parseEnvelope(data: ByteArray): Envelope {
        if (data.size > MAX_FILE_BYTES) fail("too-large")
        val env = try {
            CanonicalJson.parse(data)
        } catch (e: JsonException) {
            fail("not-a-backup")
        }
        if (env !is JsonValue.Obj || env.fields.keys != ENVELOPE_KEYS) fail("not-a-backup")
        val header = env.fields["header"]
        var ct = ByteArray(0)
        val parsed = parseHeader(header) { ct = b64(env.fields["ciphertext"], null) }
        return Envelope(header as JsonValue.Obj, parsed, ct)
    }

    /** The header's checks in the reader's order; [ciphertext] runs where the ciphertext's own check belongs. */
    private fun parseHeader(header: JsonValue?, ciphertext: () -> Unit): BackupHeader {
        if (header !is JsonValue.Obj || header.fields.keys != HEADER_KEYS || header.fields["format"] != JsonValue.Str(FORMAT)) {
            fail("not-a-backup")
        }
        val h = header.fields
        val salt = b64(h["salt"], SALT_LEN)
        val nonce = b64(h["nonce"], NONCE_LEN)
        ciphertext()
        val created = h["created_at"]
        val platform = h["platform"]
        if (platform !is JsonValue.Str || platform.v !in PLATFORMS || created !is JsonValue.Int || created.v !in 0..MAX_INT) {
            fail("not-a-backup")
        }
        val version = h["version"]
        if (version !is JsonValue.Int) fail("not-a-backup")
        if (version.v > FILES_VERSION) fail("unsupported-version")
        if (version.v != VERSION.toLong() && version.v != FILES_VERSION.toLong()) fail("not-a-backup")
        val costs = kdfCosts(h["kdf"]) ?: fail("bad-kdf")
        val kdf = mapOf<String, Any>(
            "name" to "argon2id",
            "time_cost" to costs[0],
            "memory_cost_kib" to costs[1],
            "parallelism" to costs[2],
        )
        return BackupHeader(created.v, platform.v, kdf, salt, nonce, version.v.toInt())
    }

    private fun b64(v: JsonValue?, length: Int?): ByteArray {
        if (v !is JsonValue.Str) fail("not-a-backup")
        val raw = try {
            Base64Std.decodeStrict(v.v)
        } catch (e: Base64Exception) {
            fail("not-a-backup")
        }
        if (length != null && raw.size != length) fail("not-a-backup")
        return raw
    }

    /** [time, memory, parallelism] when the kdf object is exactly well formed and in bounds. */
    private fun kdfCosts(v: JsonValue?): List<Long>? {
        if (v !is JsonValue.Obj || v.fields.keys != KDF_KEYS || v.fields["name"] != JsonValue.Str("argon2id")) return null
        val t = v.fields["time_cost"]
        val m = v.fields["memory_cost_kib"]
        val p = v.fields["parallelism"]
        if (t !is JsonValue.Int || m !is JsonValue.Int || p !is JsonValue.Int) return null
        return if (kdfInBounds(t.v, m.v, p.v)) listOf(t.v, m.v, p.v) else null
    }

    private fun kdfInBounds(t: Long, m: Long, p: Long): Boolean =
        t in 1..10 && m in 8192..524288 && p in 1..16

    private fun derive(password: String, salt: ByteArray, t: Long, m: Long, p: Long, forWrite: Boolean = false): ByteArray {
        // A password with a lone surrogate has no UTF-8 form (Python raises); it cannot match any key.
        val hasLoneSurrogate = try {
            Charsets.UTF_8.newEncoder().encode(java.nio.CharBuffer.wrap(password))
            false
        } catch (e: java.nio.charset.CharacterCodingException) {
            true
        }
        if (hasLoneSurrogate) {
            if (forWrite) throw IllegalArgumentException("password is not valid text")
            fail("wrong-password-or-damaged")
        }
        return try {
            Argon2.default.derive(password.toByteArray(Charsets.UTF_8), salt, m.toInt(), t.toInt(), p.toInt(), KEY_LEN)
        } catch (e: OutOfMemoryError) {
            // The memory cost comes from the file's (unauthenticated) header: one this device cannot afford is a clean
            // refusal, never a crash.
            if (forWrite) throw e
            fail("bad-kdf")
        }
    }

    private fun validAppVersion(s: String): Boolean = s.length in 1..32 && s.all { it.code in 0x20..0x7E }

    // ---- payload ----------------------------------------------------------------------------

    private class Payload(
        val deviceId: String,
        val appVersion: String,
        val proHint: Boolean,
        val states: List<ItemState>,
        val files: Map<String, ByteArray>,
    )

    /** The format-2 rules for [files] against [states] (`bad-payload` on any failure). */
    fun checkFiles(files: Map<String, ByteArray>, states: Iterable<ItemState>) {
        if (files.isEmpty() || files.size > MAX_FILES) fail("bad-payload")
        val sizes = HashMap<String, Long>()
        for (ref in Documents.refs(states)) sizes[ref.blob] = ref.blobSize
        for ((blob, data) in files) {
            try {
                AttachmentSync.checkBlobShape(data, blob)
            } catch (e: AttachmentSyncException) {
                fail("bad-payload")
            }
            if (sizes[blob] != data.size.toLong()) fail("bad-payload") // not named by a live document, or another size
        }
    }

    /**
     * The files a writer includes: live documents in state-id order, each blob ([fetch] returns it or null) while
     * the total stays within [budget] and [MAX_FILES]. A missing blob, or one that does not fit, is left out and its
     * document stays in the backup without its file.
     */
    fun selectFiles(
        states: Iterable<ItemState>,
        fetch: (AttachmentRef) -> ByteArray?,
        budget: Long = MAX_BACKUP_FILES_BYTES,
    ): SelectedFiles {
        // Only sizes are kept: each blob is read again when the writer gets to it (one in memory at a time).
        val sizes = LinkedHashMap<String, Long>()
        val chosen = HashMap<String, AttachmentRef>()
        val leftOut = ArrayList<String>()
        var total = 0L
        for (ref in Documents.refs(states.sortedBy { it.itemId })) {
            if (ref.blob in sizes) continue
            val size = fetch(ref)?.size?.toLong()
            if (size == null || size != ref.blobSize || sizes.size >= MAX_FILES || total + size > budget) {
                leftOut.add(ref.attachmentId)
                continue
            }
            sizes[ref.blob] = size
            chosen[ref.blob] = ref
            total += size
        }
        return SelectedFiles(LazyBlobMap(sizes) { id -> chosen[id]?.let(fetch) }, leftOut)
    }

    private fun parseFiles(raw: JsonValue?, external: LazyBlobMap? = null): Map<String, ByteArray> {
        if (raw !is JsonValue.Arr || raw.items.isEmpty() || raw.items.size > MAX_FILES) fail("bad-payload") // count first
        val out = LinkedHashMap<String, ByteArray>()
        var previous: String? = null
        for (entry in raw.items) {
            if (entry !is JsonValue.Obj || entry.fields.keys != FILE_KEYS) fail("bad-payload")
            val blob = entry.fields["blob"]
            val data = entry.fields["data"]
            if (blob !is JsonValue.Str || data !is JsonValue.Str) fail("bad-payload")
            if (previous != null && blob.v <= previous) fail("bad-payload") // unsorted or duplicate
            previous = blob.v
            if (external != null) {
                // Streamed: the data was decoded to the blob's file; the skeleton holds "" in its place.
                if (data.v.isNotEmpty() || !external.containsKey(blob.v)) fail("bad-payload")
                continue
            }
            out[blob.v] = try {
                Base64Std.decodeStrict(data.v)
            } catch (e: Base64Exception) {
                fail("bad-payload")
            }
        }
        if (external != null) {
            if (external.size != raw.items.size) fail("bad-payload")
            return external
        }
        return out
    }

    private fun parsePayload(plain: ByteArray, version: Int, external: LazyBlobMap? = null): Payload {
        val payload = try {
            CanonicalJson.parse(plain)
        } catch (e: JsonException) {
            fail("bad-payload")
        }
        val keys = if (version == FILES_VERSION) PAYLOAD_KEYS_V2 else PAYLOAD_KEYS
        if (payload !is JsonValue.Obj || payload.fields.keys != keys) fail("bad-payload")
        val f = payload.fields
        val appVersion = f["app_version"]
        val deviceId = f["device_id"]
        val proHint = f["pro_hint"]
        val list = f["states"]
        if (f["version"] != JsonValue.Int(version.toLong()) ||
            appVersion !is JsonValue.Str || !validAppVersion(appVersion.v) ||
            deviceId !is JsonValue.Str || !Identifier.isValid(deviceId.v) ||
            proHint !is JsonValue.Bool || list !is JsonValue.Arr || list.items.size > MAX_STATES
        ) {
            fail("bad-payload")
        }
        val states = ArrayList<ItemState>(list.items.size)
        var previous: String? = null
        for (raw in list.items) {
            val state = parseState(raw)
            if (previous != null && state.itemId <= previous) fail("bad-payload")
            previous = state.itemId
            states.add(state)
        }
        var files: Map<String, ByteArray> = emptyMap()
        if (version == FILES_VERSION) {
            files = parseFiles(f["files"], external)
            checkFiles(files, states)
        }
        return Payload(deviceId.v, appVersion.v, proHint.v, states, files)
    }

    private fun parseState(raw: JsonValue): ItemState {
        if (raw !is JsonValue.Obj || raw.fields.keys != STATE_KEYS) fail("bad-payload")
        val f = raw.fields
        val id = f["id"]
        val deleted = f["deleted"]
        val deletedAt = f["deleted_at"]
        val item = f["item"]
        val vvJson = f["vv"]
        if (id !is JsonValue.Str || deleted !is JsonValue.Bool || vvJson !is JsonValue.Obj) fail("bad-payload")
        val deletedAtValue: Long? = when (deletedAt) {
            JsonValue.Null -> null
            is JsonValue.Int -> deletedAt.v
            else -> fail("bad-payload")
        }
        val itemValue: JsonValue? = when (item) {
            JsonValue.Null -> null
            is JsonValue.Obj -> item
            else -> fail("bad-payload")
        }
        val vv = HashMap<String, Long>()
        for ((device, counter) in vvJson.fields) {
            if (counter !is JsonValue.Int || counter.v < 1 || counter.v > VersionVector.MAX_COUNTER) fail("bad-payload")
            vv[device] = counter.v
        }
        return try {
            ItemState(id.v, vv, deleted.v, deletedAtValue, itemValue)
        } catch (e: EngineException) {
            fail("bad-payload")
        }
    }

    private fun stateJson(s: ItemState): JsonValue = JsonValue.Obj(
        mapOf(
            "deleted" to JsonValue.Bool(s.deleted),
            "deleted_at" to (s.deletedAt?.let { JsonValue.Int(it) } ?: JsonValue.Null),
            "id" to JsonValue.Str(s.itemId),
            "item" to (s.item ?: JsonValue.Null),
            "vv" to JsonValue.Obj(s.vv.mapValues { JsonValue.Int(it.value) }),
        ),
    )
}
