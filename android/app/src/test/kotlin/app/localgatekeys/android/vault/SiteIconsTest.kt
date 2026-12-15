package app.localgatekeys.android.vault

import app.localgatekeys.android.settings.AppSettings
import app.localgatekeys.android.settings.MemoryStore
import app.localgatekeys.core.json.JsonValue
import java.io.File
import java.net.InetAddress
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Website icons (the iPhone's SiteIconTests): which hosts, which addresses, the sealed cache and the store's rules. */
class SiteIconsTest {
    // ---- hosts

    @Test fun icon_requests_name_only_the_app_and_its_version() {
        assertTrue(SiteIconFetcher.USER_AGENT, Regex("LocalGateKeys/[0-9][0-9A-Za-z.+-]*").matches(SiteIconFetcher.USER_AGENT))
    }

    @Test fun public_dns_names_are_eligible_in_lower_case() {
        assertEquals("github.com", SiteIconHosts.eligible("GitHub.com."))
        assertEquals("accounts.google.co.uk", SiteIconHosts.eligible("accounts.google.co.uk"))
        assertEquals("xn--bcher-kva.example.org", SiteIconHosts.eligible("xn--bcher-kva.example.org"))
    }

    @Test fun ip_literals_local_names_and_malformed_hosts_are_refused() {
        for (h in listOf(
            "192.168.1.1", "10.0.0.1", "1.2.3.4", "localhost", "router.local", "nas.lan", "printer.home", "x.internal",
            "a.home.arpa", "foo.test", "example", "intranet", "github", "-a.com", "a-.com", "a..com", "a.com:443",
            "[::1]", "bücher.de", "a b.com", "",
        )) assertNull(h, SiteIconHosts.eligible(h))
    }

    // ---- addresses

    private fun ip(s: String) = InetAddress.getByName(s).address

    @Test fun public_addresses_pass() {
        for (a in listOf("1.1.1.1", "8.8.8.8", "100.63.255.255", "172.32.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"))
            assertTrue(a, SiteIconAddress.isPublic(ip(a)))
    }

    @Test fun private_loopback_link_local_and_reserved_addresses_fail() {
        for (a in listOf(
            "0.0.0.0", "10.1.2.3", "127.0.0.1", "100.64.0.1", "169.254.1.1", "172.16.0.1", "172.31.255.255", "192.168.0.1",
            "198.18.0.1", "192.0.0.8", "224.0.0.1", "255.255.255.255", "::", "::1", "fe80::1", "fc00::1", "fd12::1",
            "ff02::1", "::ffff:192.168.1.1", "64:ff9b::a00:1",
        )) assertFalse(a, SiteIconAddress.isPublic(ip(a)))
        assertFalse(SiteIconAddress.isPublic(ByteArray(5)))
    }

    // ---- the item's host

    private fun item(kind: String, record: Map<String, JsonValue>) =
        VaultItem("id", kind, "t", "", "", null, emptyList(), false, 0L, record = record)

    @Test fun web_logins_bookmarks_and_passkeys_have_a_host() {
        assertEquals("github.com", item("web", mapOf("scope" to JsonValue.Obj(mapOf("origin" to JsonValue.Str("https://GitHub.com"))))).iconHost())
        assertEquals("news.ycombinator.com", item("bookmark", mapOf("payload" to JsonValue.Obj(mapOf("url" to JsonValue.Str("https://news.ycombinator.com/item?id=1"))))).iconHost())
        assertEquals("example.org", item("passkey", mapOf("payload" to JsonValue.Obj(mapOf("relying_party_id" to JsonValue.Str("example.org"))))).iconHost())
        assertNull(item("note", emptyMap()).iconHost())
        assertNull(item("web", mapOf("scope" to JsonValue.Obj(mapOf("origin" to JsonValue.Str("not a url"))))).iconHost())
    }

    // ---- the sealed cache

    private fun tempDir(): File = app.localgatekeys.android.unlock.tempDir("site-icons")
    private val key = ByteArray(32) { (it + 1).toByte() }
    private val png = byteArrayOf(1, 2, 3, 4, 5)

    @Test fun a_saved_icon_reads_back_and_its_file_names_no_site() {
        val dir = tempDir()
        val cache = SiteIconCache(dir, key)
        cache.write("github.com", png, 1_000L)
        assertArrayEquals(png, cache.read("github.com", 2_000L))
        val names = dir.list()!!.toList()
        assertEquals(1, names.size)
        assertFalse(names[0].contains("github"))
        assertFalse(String(dir.listFiles()!![0].readBytes(), Charsets.ISO_8859_1).contains("github"))
    }

    @Test fun another_key_or_host_cannot_read_it() {
        val dir = tempDir()
        SiteIconCache(dir, key).write("github.com", png, 1_000L)
        assertNull(SiteIconCache(dir, ByteArray(32) { 9 }).read("github.com", 2_000L))
        // The same file under another host's name does not open (the host is in the AAD).
        val c = SiteIconCache(dir, key)
        c.file("github.com").copyTo(c.file("gitlab.com"))
        assertNull(c.read("gitlab.com", 2_000L))
    }

    @Test fun an_icon_older_than_a_month_or_from_the_future_is_stale() {
        val dir = tempDir()
        val c = SiteIconCache(dir, key)
        c.write("github.com", png, 1_000L)
        assertNull(c.read("github.com", 1_000L + SiteIconStore.FRESH_FOR_MS))
        assertNull(c.read("github.com", 999L))
    }

    @Test fun a_damaged_file_reads_as_missing() {
        val dir = tempDir()
        val c = SiteIconCache(dir, key)
        c.write("github.com", png, 1_000L)
        val f = c.file("github.com")
        val b = f.readBytes(); b[b.size - 1] = (b[b.size - 1].toInt() xor 1).toByte(); f.writeBytes(b)
        assertNull(c.read("github.com", 2_000L))
        f.writeBytes(ByteArray(3))
        assertNull(c.read("github.com", 2_000L))
    }

    @Test fun a_write_never_recreates_an_erased_vault_folder() {
        val vault = File(tempDir(), "Vault")
        val c = SiteIconCache(File(vault, SiteIconStore.DIR), key)
        try {
            c.write("github.com", png, 1_000L)
            throw AssertionError("wrote without a vault folder")
        } catch (e: java.io.IOException) {
            assertFalse(vault.exists())
        }
    }

    // ---- the store

    private class Harness(enabled: Boolean = true, var strict: Boolean = false, var locked: Boolean = false) {
        val settings = AppSettings(MemoryStore()).also { it.showWebsiteIcons = enabled }
        val dir: File = app.localgatekeys.android.unlock.tempDir("site-icons")
        val other: File = app.localgatekeys.android.unlock.tempDir("site-icons-duress")
        val fetched = mutableListOf<String>()
        var answers: (String) -> ByteArray = { byteArrayOf(7, 7) }
        var now = 10_000L
        val store = SiteIconStore(
            settings = settings,
            strictOffline = { strict },
            vault = { if (locked) null else IconVault(dir, ByteArray(32) { 3 }) },
            allDirs = { listOf(dir, other) },
            scope = CoroutineScope(Dispatchers.Unconfined),
            fetch = { url -> fetched += url; answers(url) },
            normalize = { if (it.isEmpty()) null else it + 1 },
            now = { now },
            io = Dispatchers.Unconfined,
        )
    }

    @Test fun off_by_default_and_nothing_is_asked() {
        assertFalse(AppSettings(MemoryStore()).showWebsiteIcons)
        val h = Harness(enabled = false)
        h.store.request("github.com")
        assertTrue(h.fetched.isEmpty())
        assertNull(h.store.icon("github.com"))
    }

    @Test fun an_icon_is_downloaded_once_normalized_and_saved_sealed() {
        val h = Harness()
        h.store.request("GitHub.com")
        assertEquals(listOf("https://github.com/apple-touch-icon.png"), h.fetched)
        assertArrayEquals(byteArrayOf(7, 7, 1), h.store.icon("github.com"))
        assertTrue(h.store.isIdle)
        h.store.request("github.com")
        assertEquals(1, h.fetched.size)
        // A new session (after a lock) reads the saved file, with no download.
        h.store.forget()
        assertNull(h.store.icon("github.com"))
        h.store.request("github.com")
        assertEquals(1, h.fetched.size)
        assertArrayEquals(byteArrayOf(7, 7, 1), h.store.icon("github.com"))
    }

    @Test fun the_favicon_is_tried_when_the_touch_icon_fails() {
        val h = Harness()
        h.answers = { if (it.endsWith(".png")) throw java.io.IOException("404") else byteArrayOf(5) }
        h.store.request("github.com")
        assertEquals(listOf("https://github.com/apple-touch-icon.png", "https://github.com/favicon.ico"), h.fetched)
        assertArrayEquals(byteArrayOf(5, 1), h.store.icon("github.com"))
    }

    @Test fun a_failure_is_retried_after_a_day_not_before() {
        val h = Harness()
        h.answers = { ByteArray(0) } // not an image
        h.store.request("github.com")
        assertEquals(2, h.fetched.size)
        h.now += SiteIconStore.RETRY_FAILURE_AFTER_MS - 1
        h.store.request("github.com")
        assertEquals(2, h.fetched.size)
        h.now += 1
        h.store.request("github.com")
        assertEquals(4, h.fetched.size)
    }

    @Test fun ineligible_hosts_are_never_asked() {
        val h = Harness()
        for (host in listOf("192.168.1.1", "nas.local", "localhost")) h.store.request(host)
        assertTrue(h.fetched.isEmpty())
    }

    @Test fun strict_offline_blocks_downloads_but_saved_icons_still_show() {
        val h = Harness()
        h.store.request("github.com")
        h.store.forget()
        h.strict = true
        h.store.request("github.com")
        h.store.request("gitlab.com")
        assertEquals(1, h.fetched.size)
        assertArrayEquals(byteArrayOf(7, 7, 1), h.store.icon("github.com"))
        assertNull(h.store.icon("gitlab.com"))
    }

    @Test fun nothing_loads_while_locked() {
        val h = Harness(locked = true)
        h.store.request("github.com")
        assertTrue(h.fetched.isEmpty())
        assertNull(h.store.icon("github.com"))
    }

    @Test fun turning_it_off_forgets_and_deletes_every_vaults_icons() {
        val h = Harness()
        h.store.request("github.com")
        File(h.other, "x.bin").writeBytes(byteArrayOf(1))
        h.store.switchTo(false)
        assertFalse(h.settings.showWebsiteIcons)
        assertNull(h.store.icon("github.com"))
        assertFalse(h.dir.exists())
        assertFalse(h.other.exists())
        h.store.request("github.com")
        assertEquals(1, h.fetched.size)
    }

    @Test fun a_download_finishing_after_a_lock_is_dropped() {
        val h = Harness()
        h.answers = { h.store.forget(); byteArrayOf(7) }
        h.store.request("github.com")
        assertNull(h.store.icon("github.com"))
        assertTrue(h.dir.list().isNullOrEmpty())
    }
}
