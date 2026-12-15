package app.localgatekeys.core.backup

import app.localgatekeys.core.primitives.Base64Exception
import app.localgatekeys.core.primitives.Base64Std
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.modes.GCMModeCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import java.io.File
import java.io.InputStream
import java.io.OutputStream

/**
 * Document blobs by id, read one at a time when asked ([get] or an entry's value), never all at once: a phone backup
 * carries up to 128 MiB of them, more than an app's heap. Keys keep their insertion order.
 */
class LazyBlobMap(private val sizes: LinkedHashMap<String, Long>, private val load: (String) -> ByteArray?) :
    AbstractMap<String, ByteArray>() {

    override val entries: Set<Map.Entry<String, ByteArray>> = object : AbstractSet<Map.Entry<String, ByteArray>>() {
        override val size: Int get() = sizes.size
        override fun iterator(): Iterator<Map.Entry<String, ByteArray>> = sizes.keys.iterator().let { keys ->
            object : Iterator<Map.Entry<String, ByteArray>> {
                override fun hasNext() = keys.hasNext()
                override fun next(): Map.Entry<String, ByteArray> {
                    val k = keys.next()
                    return object : Map.Entry<String, ByteArray> {
                        override val key: String = k
                        override val value: ByteArray get() = load(k) ?: throw IllegalStateException("blob gone")
                    }
                }
            }
        }
    }

    override val keys: Set<String> get() = sizes.keys
    override val size: Int get() = sizes.size
    override fun containsKey(key: String): Boolean = key in sizes
    override fun get(key: String): ByteArray? = if (key in sizes) load(key) else null

    /** The blob's size without reading it. */
    fun sizeOf(key: String): Long? = sizes[key]

    /** The same lazy view of only [keep]. */
    fun subset(keep: Set<String>): LazyBlobMap = LazyBlobMap(LinkedHashMap(sizes.filterKeys { it in keep }), load)

    // Never compares or prints blob contents.
    override fun equals(other: Any?): Boolean = this === other
    override fun hashCode(): Int = System.identityHashCode(this)
    override fun toString(): String = "LazyBlobMap(size=${sizes.size})"

    companion object {
        /** Blobs stored as files named by blob id in [dir] (sealed sync blobs: already encrypted). */
        fun inDir(dir: File, sizes: LinkedHashMap<String, Long>): LazyBlobMap =
            LazyBlobMap(sizes) { id -> File(dir, id).takeIf { it.isFile }?.readBytes() }
    }
}

/** [keep] of [this] without reading a [LazyBlobMap]'s blobs. */
fun Map<String, ByteArray>.blobSubset(keep: Set<String>): Map<String, ByteArray> =
    if (this is LazyBlobMap) subset(keep) else filterKeys { it in keep }

/** Standard padded base64 written as it comes (the same text as [Base64Std.encode] of everything written). */
internal class Base64Out(private val out: OutputStream) : OutputStream() {
    private val pending = ByteArray(CHUNK)
    private var n = 0

    override fun write(b: Int) {
        pending[n++] = b.toByte()
        if (n == CHUNK) drain()
    }

    override fun write(b: ByteArray, off: Int, len: Int) {
        var i = off
        val end = off + len
        while (i < end) {
            val take = minOf(CHUNK - n, end - i)
            System.arraycopy(b, i, pending, n, take)
            n += take; i += take
            if (n == CHUNK) drain()
        }
    }

    private fun drain() {
        out.write(Base64Std.encode(pending.copyOf(n)).toByteArray(Charsets.US_ASCII))
        n = 0
    }

    /** Writes the tail with its padding; [out] stays open. */
    fun finish() {
        if (n > 0) drain()
    }

    companion object {
        const val CHUNK = 3 * 21_846 // a multiple of 3: chunks encode without padding
        fun length(bytes: Long): Long = (bytes + 2) / 3 * 4
    }
}

/**
 * Strict standard base64 (as [Base64Std.decodeStrict] of the whole text) fed in pieces; [onBytes] gets the decoded
 * bytes as they come. Padding may only end the text.
 */
internal class Base64In(private val onBytes: (ByteArray) -> Unit) {
    private val pending = StringBuilder()
    private var ended = false

    fun feed(b: ByteArray, off: Int, len: Int) {
        for (i in off until off + len) pending.append((b[i].toInt() and 0xFF).toChar())
        if (pending.length >= CHUNK) {
            val take = pending.length / 4 * 4
            emit(pending.substring(0, take), last = false)
            pending.delete(0, take)
        }
    }

    fun finish() {
        emit(pending.toString(), last = true)
        pending.setLength(0)
    }

    private fun emit(s: String, last: Boolean) {
        if (s.isEmpty()) return
        if (ended) throw Base64Exception() // text after the padding
        if (!last && s.endsWith("=")) {
            ended = true // padding inside the text: only allowed at its very end
        }
        onBytes(Base64Std.decodeStrict(s))
    }

    private companion object {
        const val CHUNK = 64 * 1024
    }
}

/** AES-256-GCM (128-bit tag) that streams in both directions (the platform cipher buffers a whole decryption). */
internal class StreamingGcm(key: ByteArray, nonce: ByteArray, aad: ByteArray, private val encrypt: Boolean) {
    private val gcm: GCMModeCipher = GCMBlockCipher.newInstance(AESEngine.newInstance()).also {
        it.init(encrypt, AEADParameters(KeyParameter(key), 128, nonce, aad))
    }
    private var buf = ByteArray(0)

    fun update(input: ByteArray, off: Int, len: Int, out: (ByteArray, Int) -> Unit) {
        val need = gcm.getUpdateOutputSize(len)
        if (buf.size < need) buf = ByteArray(need)
        val n = gcm.processBytes(input, off, len, buf, 0)
        if (n > 0) out(buf, n)
    }

    /** The last bytes (and the tag when encrypting); throws [InvalidCipherTextException] on a bad tag. */
    fun finish(out: (ByteArray, Int) -> Unit) {
        val last = ByteArray(gcm.getOutputSize(0))
        val n = gcm.doFinal(last, 0)
        if (n > 0) out(last, n)
    }
}

/** Reads [input] to the end in pieces. */
internal inline fun InputStream.eachChunk(size: Int = 64 * 1024, block: (ByteArray, Int) -> Unit) {
    val b = ByteArray(size)
    while (true) {
        val n = read(b)
        if (n < 0) break
        if (n > 0) block(b, n)
    }
}
