package app.localgatekeys.android.vault

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import app.localgatekeys.android.settings.AppSettings
import app.localgatekeys.core.primitives.CryptoBox
import app.localgatekeys.core.primitives.Hex
import java.io.File
import java.io.IOException
import java.net.URI
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.SecureRandom
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Where the open vault keeps its website icons and a copy of its local key. [close] zeroes the copy. Each vault (the
 * duress vault too) has its own folder and key, so one vault never shows or reveals the other's sites.
 */
class IconVault(val dir: File, val key: ByteArray) {
    fun close() = key.fill(0)
}

/**
 * Website icons (the iPhone's `SiteIconStore`, desktop `item_icons` limits). Off by default (Settings › Privacy › Show
 * website icons): each download asks only `https://<host>/…` for the site's icon and sends nothing else, but it tells
 * that site, and the network, that this phone has an account there. So: public HTTPS hosts only, at most two downloads
 * at a time, 5 s and 256 KB each, decoded within fixed limits and re-encoded as a small PNG ([SiteIconFetcher]).
 * Strict offline mode blocks new downloads; icons already saved still show.
 *
 * Icons are kept in the open vault's folder, each file sealed with a key derived from the vault's local key
 * ([SiteIconCache]): while the app is locked nobody can read which sites the vault holds. One download per site per
 * month; a failure is retried after a day. Only vault screens ask for icons, and only while the vault is open.
 */
class SiteIconStore(
    private val settings: AppSettings,
    private val strictOffline: () -> Boolean,
    /** The open vault's icon folder and key, or null while locked. */
    private val vault: () -> IconVault?,
    /** Every vault's icon folder (this vault and the duress vault), deleted when icons are turned off. */
    private val allDirs: () -> List<File>,
    private val scope: CoroutineScope,
    private val fetch: suspend (String) -> ByteArray = SiteIconFetcher::fetch,
    private val normalize: (ByteArray) -> ByteArray? = SiteIconImages::normalized,
    private val now: () -> Long = System::currentTimeMillis,
    private val io: CoroutineContext = Dispatchers.IO,
) {
    /** The setting, as Compose state (the avatars redraw when it changes). */
    var enabled: Boolean by mutableStateOf(settings.showWebsiteIcons)
        private set

    private val icons = mutableStateMapOf<String, ByteArray>()
    private val lock = Any()
    private val failed = HashMap<String, Long>()
    private val inFlight = HashSet<String>()
    private val queue = ArrayDeque<String>()
    /** Bumped by [forget]: a download started before then is dropped when it finishes. */
    private var generation = 0L

    /** The host's icon as PNG bytes, if it is loaded. Safe to call while composing (changes nothing). */
    fun icon(host: String): ByteArray? {
        if (!enabled) return null
        return icons[SiteIconHosts.eligible(host) ?: return null]
    }

    /** Loads a host's icon: from the sealed cache, else (queued) from the site. Call from a row's effect. */
    fun request(host: String) {
        if (!enabled) return
        val h = SiteIconHosts.eligible(host) ?: return
        synchronized(lock) {
            if (icons.containsKey(h) || h in inFlight || h in queue) return
            failed[h]?.let { if (now() - it in 0 until RETRY_FAILURE_AFTER_MS) return }
            queue.addLast(h)
            pumpLocked()
        }
    }

    /** Settings › Show website icons. Off deletes every saved icon, in every vault. */
    fun switchTo(on: Boolean) {
        settings.showWebsiteIcons = on
        enabled = on
        if (!on) {
            forget()
            scope.launch(io) { for (d in allDirs()) d.deleteRecursively() }
        }
    }

    /** The vault locked or changed: drop what is in memory and the downloads not started (the files stay sealed). */
    fun forget() = synchronized(lock) {
        generation++
        icons.clear()
        failed.clear()
        queue.clear()
    }

    /** Lets tests wait for the downloads in progress. */
    val isIdle: Boolean get() = synchronized(lock) { inFlight.isEmpty() && queue.isEmpty() }

    private fun pumpLocked() {
        while (inFlight.size < MAX_IN_FLIGHT && queue.isNotEmpty()) {
            val h = queue.removeFirst()
            inFlight += h
            val gen = generation
            scope.launch(io) {
                try {
                    load(h, gen)
                } finally {
                    synchronized(lock) {
                        inFlight -= h
                        pumpLocked()
                    }
                }
            }
        }
    }

    private fun current(gen: Long) = enabled && synchronized(lock) { gen == generation }

    private suspend fun load(h: String, gen: Long) {
        val v = vault() ?: return
        try {
            val cache = SiteIconCache(v.dir, v.key)
            try {
                cache.read(h, now())?.let { publish(h, it, gen); return }
                var png: ByteArray? = null
                for (path in PATHS) {
                    // Strict offline mode blocks new downloads (as on Windows and the iPhone).
                    if (!current(gen) || strictOffline()) return
                    val data = try {
                        fetch("https://$h$path")
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        null
                    } ?: continue
                    png = normalize(data) ?: continue
                    break
                }
                if (png == null) {
                    synchronized(lock) { if (gen == generation) failed[h] = now() }
                    return
                }
                if (!current(gen)) return
                try { cache.write(h, png, now()) } catch (e: IOException) { /* shown now, downloaded again next time */ }
                publish(h, png, gen)
            } finally {
                cache.close()
            }
        } finally {
            v.close()
        }
    }

    private fun publish(h: String, png: ByteArray, gen: Long) = synchronized(lock) {
        if (enabled && gen == generation) icons[h] = png
    }

    companion object {
        /** The icon folder inside each vault folder. */
        const val DIR = "site-icons"
        const val MAX_IN_FLIGHT = 2
        const val FRESH_FOR_MS = 30L * 86_400_000
        const val RETRY_FAILURE_AFTER_MS = 86_400_000L
        val PATHS = listOf("/apple-touch-icon.png", "/favicon.ico")
    }
}

/**
 * The open vault's saved icons: one file per site in [dir], named by an HMAC of the host and sealed with AES-256-GCM
 * (`nonce(12) || ciphertext+tag`, AAD `localgatekeys|android-site-icon|v1|<host>`); the plaintext is the download
 * time (8 bytes, big-endian milliseconds) then the PNG. Both keys are derived from the vault's local key with HKDF, so
 * neither the names nor the contents say which sites the vault holds. [close] zeroes the derived keys.
 */
class SiteIconCache(private val dir: File, localKey: ByteArray) {
    private val nameKey = CryptoBox.hkdf(localKey, ByteArray(0), "localgatekeys|android-site-icons|names".toByteArray(), 32)
    private val sealKey = CryptoBox.hkdf(localKey, ByteArray(0), "localgatekeys|android-site-icons|seal".toByteArray(), 32)

    fun file(host: String): File {
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        mac.init(javax.crypto.spec.SecretKeySpec(nameKey, "HmacSHA256"))
        return File(dir, Hex.lower(mac.doFinal(host.toByteArray())) + ".bin")
    }

    /** The saved PNG when it is there, opens, and is younger than a month; else null. */
    fun read(host: String, nowMs: Long): ByteArray? {
        val f = file(host)
        if (!f.isFile || f.length() > MAX_FILE_BYTES) return null
        return try {
            val bytes = f.readBytes()
            if (bytes.size < NONCE + 16 + 8) return null
            val plain = CryptoBox.openGcm(sealKey, bytes.copyOfRange(0, NONCE), bytes.copyOfRange(NONCE, bytes.size), aad(host))
            val at = ByteBuffer.wrap(plain, 0, 8).long
            if (nowMs - at !in 0 until SiteIconStore.FRESH_FOR_MS) return null
            plain.copyOfRange(8, plain.size)
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Replaces the host's file through a temp file and an atomic rename. Creates only the icon folder itself, never the
     * vault folder: a download that finishes after an erase does not bring the vault folder back.
     */
    fun write(host: String, png: ByteArray, nowMs: Long) {
        if (!dir.isDirectory && (dir.parentFile?.isDirectory != true || (!dir.mkdir() && !dir.isDirectory))) {
            throw IOException("site icons folder")
        }
        val nonce = ByteArray(NONCE).also { random.nextBytes(it) }
        val plain = ByteBuffer.allocate(8 + png.size).putLong(nowMs).put(png).array()
        val sealed = nonce + CryptoBox.sealGcm(sealKey, nonce, plain, aad(host))
        val target = file(host)
        val tmp = File(dir, ".${target.name}.${Hex.lower(ByteArray(8).also { random.nextBytes(it) })}.tmp")
        try {
            tmp.writeBytes(sealed)
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (e: Exception) {
            tmp.delete()
            throw e as? IOException ?: IOException("site icon write")
        }
    }

    fun close() {
        nameKey.fill(0)
        sealKey.fill(0)
    }

    private fun aad(host: String) = "localgatekeys|android-site-icon|v1|$host".toByteArray()

    private companion object {
        const val NONCE = 12
        const val MAX_FILE_BYTES = 1L shl 20
        val random = SecureRandom()
    }
}

/** Which hosts may be asked for an icon. */
object SiteIconHosts {
    private val localSuffixes = listOf(
        "localhost", "local", "lan", "home", "internal", "intranet", "corp", "home.arpa", "localdomain", "test",
        "invalid", "example",
    )

    /** A lower-case DNS name with a dot, not an IP literal, not `localhost` or a local-network name; else null. */
    fun eligible(raw: String): String? {
        var host = raw.lowercase()
        while (host.endsWith(".")) host = host.dropLast(1)
        if (host.length !in 3..253 || '.' !in host) return null
        if (!host.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '.' }) return null
        val labels = host.split('.')
        if (!labels.all { it.isNotEmpty() && it.length <= 63 && !it.startsWith('-') && !it.endsWith('-') }) return null
        if (labels.last().all { it.isDigit() }) return null // 192.168.1.1 and any numeric top-level label
        if (localSuffixes.any { host == it || host.endsWith(".$it") }) return null
        return host
    }
}

/**
 * Whether an address is public unicast. Refused: unspecified, loopback, private (RFC 1918, unique local), carrier-grade
 * NAT, link-local, multicast, benchmarking and reserved, including those inside IPv4-mapped and NAT64 IPv6 addresses.
 */
object SiteIconAddress {
    fun isPublic(b: ByteArray): Boolean = when (b.size) {
        4 -> isPublicV4(b.map { it.toInt() and 0xFF })
        16 -> isPublicV6(b.map { it.toInt() and 0xFF })
        else -> false
    }

    private fun isPublicV4(b: List<Int>): Boolean {
        val (a, c) = b[0] to b[1]
        return when {
            a == 0 || a == 10 || a == 127 -> false              // this network, private, loopback
            a == 100 && c in 64..127 -> false                   // carrier-grade NAT
            a == 169 && c == 254 -> false                       // link-local
            a == 172 && c in 16..31 -> false                    // private
            a == 192 && c == 168 -> false                       // private
            a == 198 && c in 18..19 -> false                    // benchmarking
            a == 192 && c == 0 && b[2] == 0 -> false            // IETF protocol assignments
            a >= 224 -> false                                   // multicast, reserved, broadcast
            else -> true
        }
    }

    private fun isPublicV6(b: List<Int>): Boolean {
        if (b.subList(0, 15).all { it == 0 }) return false                          // :: and ::1
        if (b[0] == 0xfe && b[1] and 0xc0 == 0x80) return false                     // fe80::/10 link-local
        if (b[0] and 0xfe == 0xfc) return false                                     // fc00::/7 unique local
        if (b[0] == 0xff) return false                                              // multicast
        if (b.subList(0, 10).all { it == 0 } && b[10] == 0xff && b[11] == 0xff) {  // ::ffff:a.b.c.d
            return isPublicV4(b.subList(12, 16))
        }
        if (b.subList(0, 12) == listOf(0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0)) { // 64:ff9b::/96 NAT64
            return isPublicV4(b.subList(12, 16))
        }
        return true
    }
}

/** The host whose icon a row shows: web logins, bookmarks and passkeys. */
fun VaultItem.iconHost(): String? {
    val host = when (kind) {
        "web" -> record["scope"].objectOrNull()?.get("origin").stringOrNull()?.let(::hostOf)
        "bookmark" -> record["payload"].objectOrNull()?.get("url").stringOrNull()?.let(::hostOf)
        "passkey" -> record["payload"].objectOrNull()?.get("relying_party_id").stringOrNull()
        else -> null
    }
    return host?.lowercase()?.takeIf { it.isNotEmpty() }
}

private fun hostOf(url: String): String? = try { URI(url).host } catch (e: Exception) { null }
