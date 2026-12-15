package app.localgatekeys.android.vault

import android.content.ContentResolver
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.util.Base64
import app.localgatekeys.core.sync.IconStates
import java.io.ByteArrayOutputStream
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * The size rules for a chosen picture (contract 2026-11-30 I5), pure so unit tests can check them without a Bitmap: the
 * picture is fitted inside a square of [SIDES] (96, then 64 when the PNG is still over [IconStates.MAX_PNG_BYTES]),
 * keeping its aspect ratio, never enlarged (the Windows `thumbnail` rule).
 */
object IconPictureSize {
    /** Pictures larger than this are refused before they are decoded. */
    const val MAX_INPUT_BYTES = 5 * 1024 * 1024

    /** The square sides tried in order. */
    val SIDES: List<Int> = listOf(96, 64)

    /** Width and height of a [w] x [h] picture fitted inside [side] x [side] (aspect kept, at least 1, never enlarged). */
    fun fit(w: Int, h: Int, side: Int): Pair<Int, Int> {
        require(w > 0 && h > 0 && side > 0)
        if (w <= side && h <= side) return w to h
        val scale = side.toDouble() / max(w, h)
        return (w * scale).roundToInt().coerceIn(1, side) to (h * scale).roundToInt().coerceIn(1, side)
    }

    /**
     * The `inSampleSize` for decoding a [w] x [h] picture that is then scaled to fit [side]: the largest power of two
     * that keeps the decoded long side at or above [side] (1 for a picture already that small).
     */
    fun sampleSize(w: Int, h: Int, side: Int): Int {
        val longSide = max(w, h)
        var s = 1
        while (longSide / (s * 2) >= side) s *= 2
        return s
    }

    /** Whether encoded output may be stored: within the byte limit and passing the I1 header checks. */
    fun accepts(png: ByteArray): Boolean = png.size <= IconStates.MAX_PNG_BYTES && IconStates.pngBytesOk(png)
}

/** Turns a picture the person chose into an icon picture (I5): a small RGBA PNG as canonical base64. */
object IconPicture {
    /**
     * Reads [uri] (at most [IconPictureSize.MAX_INPUT_BYTES]), decodes it at a reduced size and encodes it as a PNG of
     * 96 x 96 at most, or 64 x 64 when that is still too big. Null when the picture is too large, cannot be decoded or
     * does not fit. Blocking: call off the main thread.
     */
    fun fromUri(resolver: ContentResolver, uri: Uri): String? {
        val data = try {
            resolver.openInputStream(uri)?.use { readAtMost(it, IconPictureSize.MAX_INPUT_BYTES) }
        } catch (e: Exception) {
            null
        } ?: return null
        return fromBytes(data)
    }

    /** As [fromUri] for bytes already read (null over [IconPictureSize.MAX_INPUT_BYTES]). */
    fun fromBytes(data: ByteArray): String? {
        if (data.isEmpty() || data.size > IconPictureSize.MAX_INPUT_BYTES) return null
        return try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(data, 0, data.size, bounds)
            val w = bounds.outWidth
            val h = bounds.outHeight
            if (w <= 0 || h <= 0) return null
            for (side in IconPictureSize.SIDES) {
                val png = encode(data, w, h, side) ?: return null
                if (IconPictureSize.accepts(png)) return Base64.encodeToString(png, Base64.NO_WRAP)
            }
            null
        } catch (e: Exception) {
            null
        } catch (e: OutOfMemoryError) {
            null
        }
    }

    private fun encode(data: ByteArray, w: Int, h: Int, side: Int): ByteArray? {
        val opts = BitmapFactory.Options().apply {
            inSampleSize = IconPictureSize.sampleSize(w, h, side)
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        val decoded = BitmapFactory.decodeByteArray(data, 0, data.size, opts) ?: return null
        val (tw, th) = IconPictureSize.fit(decoded.width, decoded.height, side)
        val scaled = if (tw == decoded.width && th == decoded.height && decoded.config == Bitmap.Config.ARGB_8888) {
            decoded
        } else {
            Bitmap.createScaledBitmap(decoded, tw, th, true).let { s ->
                if (s.config == Bitmap.Config.ARGB_8888) s else s.copy(Bitmap.Config.ARGB_8888, false)
            }
        }
        // RGBA output with a transparent background, also for a JPEG.
        val out = if (scaled.isMutable) scaled else scaled.copy(Bitmap.Config.ARGB_8888, true)
        out.setHasAlpha(true)
        val bytes = ByteArrayOutputStream().use { buf ->
            if (!out.compress(Bitmap.CompressFormat.PNG, 100, buf)) return null
            buf.toByteArray()
        }
        if (out !== decoded) out.recycle()
        if (scaled !== decoded && scaled !== out) scaled.recycle()
        decoded.recycle()
        return bytes
    }

    private fun readAtMost(input: java.io.InputStream, limit: Int): ByteArray? {
        val buf = ByteArrayOutputStream()
        val chunk = ByteArray(64 * 1024)
        var total = 0
        while (true) {
            val n = input.read(chunk)
            if (n < 0) break
            total += n
            if (total > limit) return null
            buf.write(chunk, 0, n)
        }
        return buf.toByteArray()
    }
}
