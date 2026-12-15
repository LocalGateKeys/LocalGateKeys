package app.localgatekeys.android.vault

import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.CryptoBox
import app.localgatekeys.core.primitives.RandomSource
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.SyncBases
import java.io.File
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * The sync base store in the sealed store state (contract 2026-12-01, F3): captured at every commit (R1/R2), kept across
 * a reopen, dropped when the group is left or reset, absent from stores that have none, and a store written by this
 * build opens on a build that does not know the key (the state reader ignores keys it does not read).
 */
class LocalStoreBasesTest {
    @get:Rule val tmp = TemporaryFolder()

    private class CountingRandom : RandomSource {
        private var n = 0L

        @Synchronized override fun bytes(count: Int): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            while (out.size() < count) {
                n++
                out.write(MessageDigest.getInstance("SHA-256").digest(java.nio.ByteBuffer.allocate(8).putLong(n).array()))
            }
            return out.toByteArray().copyOf(count)
        }
    }

    private lateinit var dir: File
    private val key = ByteArray(32) { 9 }
    private val phone = "d4444444-0000-4000-8000-00000000000d"
    private val id = "11111111-aaaa-4000-8000-000000000001"
    private val t0 = 1_800_000_000L

    @Before fun setUp() {
        dir = File(tmp.root, "Vault")
    }

    private fun open(): LocalStore = LocalStore.openForTest(dir, key, CountingRandom(), null, {}).also { it.clock = { t0 } }

    private fun s(v: String) = JsonValue.Str(v)

    private fun login(notes: String, updatedAt: Long = 100): JsonValue = JsonValue.Obj(
        mapOf(
            "ns" to s("entry"), "schema" to JsonValue.Int(1), "updated_at" to JsonValue.Int(updatedAt),
            "record" to JsonValue.Obj(
                mapOf(
                    "id" to s(id), "kind" to s("web"), "created_at" to JsonValue.Int(10), "updated_at" to JsonValue.Int(updatedAt),
                    "label" to s("Bank"), "notes" to s(notes),
                ),
            ),
        ),
    )

    /** Publishes [login] at {phone: 1}, then edits it (R1 remembers the published version). */
    private fun publishedThenEdited(store: LocalStore): JsonValue {
        val w = login("")
        val meta = mapOf(id to SyncMeta.live(w, mapOf(phone to 1L)))
        store.commit(StoreChange(0, mapOf(id to w), meta, null))
        assertNull(store.load().bases) // nothing replaced yet
        store.commit(StoreChange(1, mapOf(id to login("edited", 101)), meta, null))
        return w
    }

    @Test fun r1_capture_is_stored_and_survives_a_reopen() {
        val store = open()
        val published = publishedThenEdited(store)
        val raw = store.load().bases
        assertNotNull(raw)
        val e = SyncBases.load(raw).entries(id).single()
        assertEquals(published, e.wrapper)
        assertEquals(listOf(mapOf(phone to 1L)), e.vvs)
        assertEquals(t0, e.at)
        assertEquals(raw, open().load().bases)
        // An ordinary commit keeps it.
        val snap = store.load()
        store.commit(StoreChange(snap.revision, snap.records, snap.meta, snap.sync))
        assertEquals(raw, open().load().bases)
    }

    @Test fun a_store_without_bases_loads_and_writes_no_key() {
        val store = open()
        store.commit(StoreChange(0, mapOf(id to login("")), emptyMap(), null))
        assertNull(open().load().bases)
        assertFalse("sync_bases" in stateFields(1))
    }

    @Test fun leaving_or_resetting_the_group_drops_the_bases() {
        val store = open()
        publishedThenEdited(store)
        val snap = store.load()
        // Reset sync: the meta goes, and the coordinator passes Replace(null).
        store.commit(StoreChange(snap.revision, snap.records, emptyMap(), null, bases = StoreChange.Bases.Replace(null)))
        assertNull(open().load().bases)
        assertFalse("sync_bases" in stateFields(3))
    }

    @Test fun a_sync_run_replaces_the_bases_with_its_own() {
        val store = open()
        publishedThenEdited(store)
        val snap = store.load()
        val replaced = SyncBases.rememberPairs(null, emptyList(), t0) // nothing: the run kept no base
        store.commit(StoreChange(snap.revision, snap.records, snap.meta, snap.sync, bases = StoreChange.Bases.Replace(replaced)))
        assertNull(store.load().bases)
    }

    @Test fun a_damaged_base_store_never_fails_a_load_or_a_commit() {
        val store = open()
        publishedThenEdited(store)
        rewriteState(2) { it + ("sync_bases" to JsonValue.Obj(mapOf("version" to JsonValue.Int(99)))) }
        val snap = open().load()
        assertTrue(SyncBases.load(snap.bases).isEmpty())
        val again = open()
        again.clock = { t0 }
        again.commit(StoreChange(snap.revision, snap.records, snap.meta, snap.sync))
        assertNull(again.load().bases) // the damaged store is dropped at the next capture
    }

    /**
     * F3.4: an older build opens a store this build wrote. The state reader of every build reads only the keys it
     * knows (`read` has no allowlist), so a key it does not know (here `sync_bases` plus one from a later build) only
     * stays unread; a commit by that build writes the state without it.
     */
    @Test fun a_state_with_keys_this_build_does_not_know_opens() {
        val store = open()
        publishedThenEdited(store)
        assertTrue("sync_bases" in stateFields(2))
        rewriteState(2) { it + ("from_a_later_build" to JsonValue.Obj(mapOf("x" to JsonValue.Int(1)))) }
        val snap = open().load()
        assertEquals(2L, snap.revision)
        assertEquals(1, snap.records.size)
        // What an older build's commit leaves: the state without the base store. This build reads it as no bases.
        rewriteState(2) { it - "sync_bases" - "from_a_later_build" }
        assertNull(open().load().bases)
    }

    private fun stateAad(rev: Long) = ("localgatekeys|local-state|v1|$rev").toByteArray(Charsets.UTF_8)

    private fun stateFields(rev: Long): Map<String, JsonValue> {
        val blob = File(dir, "g$rev/state.blob").readBytes()
        val plain = CryptoBox.openGcm(key, blob.copyOfRange(0, 12), blob.copyOfRange(12, blob.size), stateAad(rev))
        return (CanonicalJson.parse(plain) as JsonValue.Obj).fields
    }

    private fun rewriteState(rev: Long, edit: (Map<String, JsonValue>) -> Map<String, JsonValue>) {
        val fields = edit(stateFields(rev))
        val nonce = ByteArray(12) { (it + 40).toByte() }
        val sealed = CryptoBox.sealGcm(key, nonce, CanonicalJson.encode(JsonValue.Obj(fields), Dialect.UTF8), stateAad(rev))
        File(dir, "g$rev/state.blob").writeBytes(nonce + sealed)
    }
}
