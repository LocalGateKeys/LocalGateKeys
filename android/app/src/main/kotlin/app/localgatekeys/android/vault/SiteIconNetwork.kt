package app.localgatekeys.android.vault

import android.graphics.Bitmap
import app.localgatekeys.android.BuildConfig
import android.graphics.ImageDecoder
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.URL
import java.nio.ByteBuffer
import javax.net.ssl.HttpsURLConnection
import kotlin.math.max
import kotlin.math.roundToInt
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * One icon download: HTTPS on port 443 only, no cookies, credentials or cache, 5 s timeouts, at most 256 KB, and at
 * most three redirects, each followed only to another HTTPS URL on an eligible host. Every host (first and redirected)
 * must resolve to public addresses only ([SiteIconAddress]): a public name pointing at the LAN, loopback or link-local
 * is refused before any request. The connection resolves again when it connects, so a DNS answer that changes in
 * between (rebinding) is not covered; the request carries no cookie or credential, as on the iPhone.
 */
object SiteIconFetcher {
    const val MAX_BYTES = 256 * 1024
    private const val TIMEOUT_MS = 5_000
    private const val MAX_REDIRECTS = 3
    private val redirects = setOf(301, 302, 303, 307, 308)
    val USER_AGENT = "LocalGateKeys/${BuildConfig.VERSION_NAME}"

    class Refused(why: String) : IOException(why)

    suspend fun fetch(url: String): ByteArray = withContext(Dispatchers.IO) {
        var target = URL(url)
        repeat(MAX_REDIRECTS + 1) {
            check(target)
            val conn = target.openConnection() as? HttpsURLConnection ?: throw Refused("not https")
            try {
                conn.instanceFollowRedirects = false
                conn.connectTimeout = TIMEOUT_MS
                conn.readTimeout = TIMEOUT_MS
                conn.useCaches = false
                conn.requestMethod = "GET"
                conn.setRequestProperty("Accept", "image/*")
                // The platform default names the phone model; send only the app and its version, as on the iPhone.
                conn.setRequestProperty("User-Agent", USER_AGENT)
                val code = conn.responseCode
                if (code in redirects) {
                    val location = conn.getHeaderField("Location") ?: throw Refused("redirect without location")
                    target = URL(target, location)
                    return@repeat
                }
                if (code != 200) throw Refused("status $code")
                if (conn.contentLengthLong > MAX_BYTES) throw Refused("too large")
                return@withContext conn.inputStream.use { input ->
                    val out = ByteArrayOutputStream()
                    val buf = ByteArray(16_384)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        out.write(buf, 0, n)
                        if (out.size() > MAX_BYTES) throw Refused("too large")
                    }
                    out.toByteArray()
                }
            } finally {
                conn.disconnect()
            }
        }
        throw Refused("too many redirects")
    }

    /** HTTPS, default port, no user info, an eligible host that resolves to public addresses only. Blocking (DNS). */
    private fun check(url: URL) {
        if (url.protocol != "https" || (url.port != -1 && url.port != 443) || url.userInfo != null) throw Refused("url")
        val host = url.host ?: throw Refused("host")
        if (SiteIconHosts.eligible(host) != host.lowercase().trimEnd('.')) throw Refused("host")
        val addresses = try { InetAddress.getAllByName(host) } catch (e: Exception) { throw Refused("dns") }
        if (addresses.isEmpty() || !addresses.all { SiteIconAddress.isPublic(it.address) }) throw Refused("address")
    }
}

/** Decodes a downloaded icon within fixed limits and re-encodes it as a small PNG. */
object SiteIconImages {
    const val MAX_SOURCE_PIXELS = 1024
    const val PIXEL_SIZE = 96
    private const val MIN_PIXELS = 16

    /** The bytes as a PNG at most [PIXEL_SIZE] wide and high, or null when they are not an image within the limits. */
    fun normalized(data: ByteArray): ByteArray? {
        if (data.isEmpty() || data.size > SiteIconFetcher.MAX_BYTES) return null
        var bitmap: Bitmap? = null
        return try {
            bitmap = ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(data))) { decoder, info, _ ->
                val w = info.size.width
                val h = info.size.height
                // Checked before any pixel is decoded: no huge allocation from a small file.
                if (w !in 1..MAX_SOURCE_PIXELS || h !in 1..MAX_SOURCE_PIXELS) throw IOException("size")
                decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                val scale = minOf(1.0, PIXEL_SIZE.toDouble() / max(w, h))
                decoder.setTargetSize(max(1, (w * scale).roundToInt()), max(1, (h * scale).roundToInt()))
            }
            val b = bitmap
            if (b.width < MIN_PIXELS || b.height < MIN_PIXELS) return null // 1×1 tracking pixels, tiny defaults
            ByteArrayOutputStream().use { out ->
                if (!b.compress(Bitmap.CompressFormat.PNG, 100, out)) return null
                out.toByteArray()
            }
        } catch (e: Exception) {
            null
        } finally {
            bitmap?.recycle()
        }
    }
}
