package app.localgatekeys.android.vault

import app.localgatekeys.android.settings.AppSettings
import app.localgatekeys.android.settings.KeyValueStore
import app.localgatekeys.android.settings.MemoryStore
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.lan.DeviceIdentity
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.primitives.RandomSource
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.sync.SyncGroupState
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Ports of ios/AppSharedTests/LocalStoreTests.swift, plus the Android crash, stale, order and locking cases. */
class LocalStoreTest {
    @get:Rule val tmp = TemporaryFolder()

    /** Deterministic, non-repeating: SHA-256 of a running counter. */
    private class FixedRandom : RandomSource {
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
    private val noSync: (File) -> Unit = {}

    @Before fun setUp() {
        dir = File(tmp.root, "Vault")
    }

    private fun open(settings: AppSettings? = null, k: ByteArray = key, d: File = dir, dirSync: (File) -> Unit = noSync) =
        LocalStore.openForTest(d, k, FixedRandom(), settings, dirSync)

    private fun obj(vararg p: Pair<String, JsonValue>) = JsonValue.Obj(mapOf(*p))
    private fun s(v: String) = JsonValue.Str(v)

    private val secretPassword = "hunter2-very-secret"

    private fun sampleChange(base: Long): StoreChange {
        val w1 = CanonicalJson.parse(
            ("""{"ns":"login","record":{"id":"a1","password":"$secretPassword","price":100.0,"big":1e+16,"n":3,"updated_at":7}}""")
                .toByteArray(),
        )
        val w2 = CanonicalJson.parse("""{"ns":"note","record":{"id":"b2","text":"héllo ☃","updated_at":9}}""".toByteArray())
        val identity = DeviceIdentity.generate("phone-1", FixedRandom())
        val sync = SyncGroupState(
            "grp", 2, ByteArray(32) { 7 }, identity, "inst", true, mapOf("desk" to 4L), mapOf("desk" to "ab"),
            1, listOf("desk", "phone-1"), byteArrayOf(1, 2, 3), 5,
        )
        return StoreChange(
            base, mapOf("a1" to w1, "b2" to w2),
            mapOf("a1" to SyncMeta.live(w1, mapOf("phone-1" to 1L)), "gone" to SyncMeta.tomb(mapOf("desk" to 2L), 50)),
            sync,
        )
    }

    private fun empty(base: Long) = StoreChange(base, emptyMap(), emptyMap(), null)

    private fun note(i: Int): JsonValue = obj("ns" to s("item"), "record" to obj("id" to s("n$i"), "kind" to s("note")))

    private fun gens(): List<String> = dir.list()!!.filter { it.startsWith("g") }.sorted()

    private fun thrown(block: () -> Unit): LocalStoreException {
        try {
            block()
        } catch (e: LocalStoreException) {
            return e
        }
        fail("expected LocalStoreException")
        throw AssertionError()
    }

    private fun kind(block: () -> Unit): LocalStoreException.Kind = thrown(block).kind

    // test_commit_publishes_plan_full_hint
    @Test fun commit_publishes_plan_full_hint() {
        val hints = AppSettings(MemoryStore())
        val store = open(hints)
        val records = LinkedHashMap<String, JsonValue>()
        val last = app.localgatekeys.android.pro.ItemLimit.FREE_ITEMS - 1
        for (i in 0 until last) records["n$i"] = note(i)
        store.commit(StoreChange(0, HashMap(records), emptyMap(), null))
        assertNull("room left", hints.planFullRevision)
        records["n$last"] = note(last)
        store.commit(StoreChange(1, HashMap(records), emptyMap(), null))
        assertEquals(2L, hints.planFullRevision)
        assertEquals("readable before unlock (plain CURRENT)", 2L, LocalStore.committedRevision(dir))
        records.remove("n$last")
        store.commit(StoreChange(2, HashMap(records), emptyMap(), null))
        assertNull(hints.planFullRevision)
        assertNull(LocalStore.committedRevision(File(dir, "missing")))
    }

    @Test fun commit_without_settings_publishes_nothing_and_works() {
        val store = open(null)
        store.commit(StoreChange(0, mapOf("n0" to note(0)), emptyMap(), null))
        assertEquals(1L, store.load().revision)
    }

    // test_store_round_trip
    @Test fun store_round_trip() {
        val store = open()
        assertEquals(StoreSnapshot(), store.load())
        val change = sampleChange(0)
        store.commit(change)

        val snap = open().load()
        assertEquals(1L, snap.revision)
        assertEquals(change.records, snap.records)
        assertEquals(change.meta, snap.meta)
        assertEquals(change.sync, snap.sync)
        // Byte-identical republish: floats stay floats.
        assertArrayEquals(
            CanonicalJson.encode(change.records.getValue("a1"), Dialect.UTF8),
            CanonicalJson.encode(snap.records.getValue("a1"), Dialect.UTF8),
        )

        // Stale base is refused and leaves the store untouched.
        assertEquals(LocalStoreException.Kind.STALE, kind { store.commit(empty(0)) })
        assertEquals(snap, store.load())

        // Next commit replaces everything; only two generations remain on disk.
        store.commit(empty(1))
        store.commit(StoreChange(2, mapOf("b2" to change.records.getValue("b2")), emptyMap(), null))
        val last = store.load()
        assertEquals(3L, last.revision)
        assertEquals(listOf("b2"), last.records.keys.toList())
        assertNull(last.sync)
        assertEquals(listOf("g2", "g3"), gens())
    }

    // M-7: the pinned view signing keys (Swift LocalStore `view_signers`, main)
    /** A refused commit keeps nothing of the vault it read (20,000-item heap check, 2026-11-21). */
    @Test fun a_refused_commit_keeps_no_copy_of_the_records() {
        val store = open()
        store.onHistory = { _, _ -> }
        store.commit(sampleChange(0))
        assertEquals(LocalStoreException.Kind.STALE, kind { store.commit(empty(0)) })
        val field = LocalStore::class.java.getDeclaredField("replacedRecords").also { it.isAccessible = true }
        assertEquals(emptyMap<String, Any>(), field.get(store))
    }

    /** Readers share one snapshot per revision (a 20,000-item vault parsed once, not per reader); a commit drops it. */
    @Test fun loads_share_one_snapshot_until_the_next_commit() {
        val store = open()
        store.commit(sampleChange(0))
        val a = store.load()
        assertSame(a, store.load())
        store.commit(empty(1))
        val b = store.load()
        assertNotSame(a, b)
        assertEquals(2L, b.revision)
        assertSame(b, store.load())
    }

    @Test fun view_signers_round_trip() {
        val store = open()
        val base = sampleChange(0)
        val signers = mapOf("desk" to Base64Std.encode(ByteArray(32) { 4 }), "phone-1" to Base64Std.encode(ByteArray(32) { 5 }))
        val change = StoreChange(0, base.records, base.meta, base.sync!!.copy(viewSigners = signers))
        store.commit(change)
        val back = open().load().sync!!
        assertEquals(signers, back.viewSigners)
        assertEquals(change.sync, back)
        // Same JSON as the iPhone: an object of strings under "view_signers".
        val json = (LocalStore.encodeSync(change.sync!!) as JsonValue.Obj).fields
        assertEquals(obj("desk" to s(signers.getValue("desk")), "phone-1" to s(signers.getValue("phone-1"))), json["view_signers"])
        assertEquals(change.sync, LocalStore.decodeSync(LocalStore.encodeSync(change.sync!!)))
    }

    @Test fun a_state_stored_before_the_pins_reads_with_none_and_a_bad_pin_is_corrupt() {
        val state = sampleChange(0).sync!!.copy(viewSigners = mapOf("desk" to "a2V5"))
        val fields = (LocalStore.encodeSync(state) as JsonValue.Obj).fields
        val old = JsonValue.Obj(fields - "view_signers")
        assertEquals(emptyMap<String, String>(), LocalStore.decodeSync(old).viewSigners)
        assertEquals(state.copy(viewSigners = emptyMap()), LocalStore.decodeSync(old))
        for (bad in listOf(obj("desk" to JsonValue.Int(1)), JsonValue.Str("x"), JsonValue.Null)) {
            assertEquals(LocalStoreException.Kind.CORRUPT, kind { LocalStore.decodeSync(JsonValue.Obj(fields + ("view_signers" to bad))) })
        }
    }

    // Rollback witnesses (2026-10-29): stored only when not default, validated on read.
    @Test fun witness_fields_round_trip_and_are_omitted_when_default() {
        val plain = sampleChange(0).sync!!
        val fields = (LocalStore.encodeSync(plain) as JsonValue.Obj).fields
        for (k in listOf("peer_generations", "rollback_suspected", "witness_peers", "witness_counters", "generation_offset")) {
            assertFalse(k, k in fields)
        }
        val desk = "d1111111-0000-4000-8000-00000000000d"
        val state = plain.copy(
            peerGenerations = mapOf(desk to 40L), rollbackSuspected = 12, witnessPeers = listOf(desk),
            witnessCounters = mapOf(desk to 7L), generationOffset = 3,
        )
        val store = open()
        val base = sampleChange(0)
        store.commit(StoreChange(0, base.records, base.meta, state))
        assertEquals(state, open().load().sync)
        val json = (LocalStore.encodeSync(state) as JsonValue.Obj).fields
        assertEquals(JsonValue.Int(12), json["rollback_suspected"])
        assertEquals(JsonValue.Arr(listOf(s(desk))), json["witness_peers"])
        for ((k, bad) in listOf(
            "peer_generations" to obj("not an id!" to JsonValue.Int(1)),
            "peer_generations" to obj(desk to JsonValue.Int(-1)),
            "witness_counters" to obj(desk to JsonValue.Int(1L shl 53)),
            "witness_peers" to JsonValue.Arr(listOf(s(desk), s(desk))),
            "rollback_suspected" to JsonValue.Str("x"),
            "generation_offset" to JsonValue.Int(-1),
        )) {
            assertEquals(k, LocalStoreException.Kind.CORRUPT, kind { LocalStore.decodeSync(JsonValue.Obj(json + (k to bad))) })
        }
    }

    // Phone Wi-Fi host mode (2026-11-13): the devices paired with this phone, stored only when there are some.
    @Test fun lan_peers_round_trip_and_are_omitted_when_none() {
        val plain = sampleChange(0).sync!!
        assertFalse("lan_peers" in (LocalStore.encodeSync(plain) as JsonValue.Obj).fields)
        val peer = app.localgatekeys.core.lan.LanPeer(
            "d2222222-0000-4000-8000-00000000000e", plain.groupId, "Desk", null, ByteArray(32) { 5 }, ByteArray(32) { 6 },
            pairedAt = 1_700_000_000, hello = 3,
        )
        val gone = app.localgatekeys.core.lan.LanPeer(
            "d3333333-0000-4000-8000-00000000000f", plain.groupId, null, null, ByteArray(32) { 7 }, ByteArray(32) { 8 }, revoked = true,
        )
        val state = plain.copy(lanPeers = listOf(peer, gone))
        val store = open()
        val base = sampleChange(0)
        store.commit(StoreChange(0, base.records, base.meta, state))
        val read = open().load().sync!!
        assertEquals(state, read)
        assertEquals(listOf(false, true), read.lanPeers.map { it.revoked })
        assertTrue(read.lanPeers[0].sealed)
        assertEquals(null, read.lanPeers[0].endpoint)
        val json = (LocalStore.encodeSync(state) as JsonValue.Obj).fields
        for (bad in listOf(JsonValue.Str("x"), JsonValue.Arr(listOf(JsonValue.Int(1))), JsonValue.Arr(listOf(peer.json, peer.json)))) {
            assertEquals(LocalStoreException.Kind.CORRUPT, kind { LocalStore.decodeSync(JsonValue.Obj(json + ("lan_peers" to bad))) })
        }
    }

    // Removal v2 (2026-11-26): kept removal records, removal-v2 peers, the paired host's seen epoch and the Wi-Fi
    // peers' `seen_epoch` extra survive a reopen; a state stored before them reads with none.
    @Test fun removal_v2_fields_round_trip_and_older_states_read_empty() {
        val plain = sampleChange(0).sync!!
        val fields = (LocalStore.encodeSync(plain) as JsonValue.Obj).fields
        for (k in listOf("removals", "rekey_peers", "paired_seen_epochs")) assertFalse(k, k in fields)
        val read0 = LocalStore.decodeSync(JsonValue.Obj(fields))
        assertEquals(emptyList<String>(), read0.removals)
        assertEquals(emptyList<String>(), read0.rekeyPeers)
        assertEquals(emptyMap<String, Long>(), read0.pairedSeenEpochs)

        val host = "d4444444-0000-4000-8000-00000000000a"
        val peer = app.localgatekeys.core.lan.LanPeer(
            "d2222222-0000-4000-8000-00000000000e", plain.groupId, "Desk", null, ByteArray(32) { 5 }, ByteArray(32) { 6 },
            pairedAt = 1_700_000_000, hello = 3,
        ).withSeenEpoch(4)
        val state = plain.copy(
            lanPeers = listOf(peer), removals = listOf(Base64Std.encode(ByteArray(40) { 1 }), Base64Std.encode(ByteArray(41) { 2 })),
            rekeyPeers = listOf(host, peer.deviceId).sorted(), pairedSeenEpochs = mapOf(host to 3L),
        )
        val store = open()
        val base = sampleChange(0)
        store.commit(StoreChange(0, base.records, base.meta, state))
        val read = open().load().sync!!
        assertEquals(state, read)
        assertEquals(4L, read.lanPeers.single().seenEpoch)
        assertEquals(state.removals, read.removals)
        assertEquals(state.rekeyPeers, read.rekeyPeers)
        assertEquals(mapOf(host to 3L), read.pairedSeenEpochs)
        // A later commit (an edit) carries them on.
        val snap = store.load()
        store.commit(StoreChange(snap.revision, snap.records + ("n9" to note(9)), snap.meta, snap.sync))
        assertEquals(state.removals, open().load().sync!!.removals)

        val json = (LocalStore.encodeSync(state) as JsonValue.Obj).fields
        val bad = listOf(
            "removals" to JsonValue.Str("x"), "removals" to JsonValue.Arr(listOf(JsonValue.Int(1))),
            "removals" to JsonValue.Arr(List(app.localgatekeys.core.sync.RemovalRecords.MAX_RECORDS + 1) { JsonValue.Str("AA==") }),
            "rekey_peers" to JsonValue.Arr(listOf(JsonValue.Str("not an id"))),
            "paired_seen_epochs" to JsonValue.Obj(mapOf(host to JsonValue.Str("1"))),
            "paired_seen_epochs" to JsonValue.Obj(mapOf(host to JsonValue.Int(0))),
        )
        for ((k, v) in bad) assertEquals(k, LocalStoreException.Kind.CORRUPT, kind { LocalStore.decodeSync(JsonValue.Obj(json + (k to v))) })
    }

    // Custom item icons (contract 2026-11-30 I4): the Wi-Fi icon peers are stored as `icon_peers`, only when not empty;
    // an older state reads with none, and a damaged list reads as none (the peers are asked again), never corrupt.
    @Test fun icon_peers_round_trip_and_read_tolerantly() {
        val plain = sampleChange(0).sync!!
        val fields = (LocalStore.encodeSync(plain) as JsonValue.Obj).fields
        assertFalse("icon_peers" in fields)
        assertEquals(emptyList<String>(), LocalStore.decodeSync(JsonValue.Obj(fields)).iconPeers)
        val peer = "d2222222-0000-4000-8000-00000000000e"
        val state = plain.copy(iconPeers = listOf(peer))
        val json = (LocalStore.encodeSync(state) as JsonValue.Obj).fields
        assertEquals(JsonValue.Arr(listOf(JsonValue.Str(peer))), json["icon_peers"])
        val store = open()
        val base = sampleChange(0)
        store.commit(StoreChange(0, base.records, base.meta, state))
        assertEquals(listOf(peer), open().load().sync!!.iconPeers)
        for (bad in listOf(JsonValue.Str("x"), JsonValue.Arr(listOf(JsonValue.Int(1))))) {
            assertEquals(emptyList<String>(), LocalStore.decodeSync(JsonValue.Obj(json + ("icon_peers" to bad))).iconPeers)
        }
    }

    // Removal fix wave (2026-11-26): pinned record signers, the held rotation note, its binding and the cloud-lag time
    // survive a reopen and a later commit; a state stored before them reads with none; bad values are corrupt.
    @Test fun removal_fix_wave_fields_round_trip_and_older_states_read_empty() {
        val plain = sampleChange(0).sync!!
        val fields = (LocalStore.encodeSync(plain) as JsonValue.Obj).fields
        for (k in listOf("record_signers", "rotation_note", "note_bound", "cloud_lag_since")) assertFalse(k, k in fields)
        val read0 = LocalStore.decodeSync(JsonValue.Obj(fields))
        assertEquals(emptyMap<String, String>(), read0.recordSigners)
        assertEquals(null, read0.rotationNote)
        assertFalse(read0.noteBound)
        assertEquals(0L, read0.cloudLagSince)

        val host = "d4444444-0000-4000-8000-00000000000a"
        val other = "d2222222-0000-4000-8000-00000000000e"
        val state = plain.copy(
            recordSigners = mapOf(other to Base64Std.encode(ByteArray(32) { 7 }), host to Base64Std.encode(ByteArray(32) { 8 })),
            rotationNote = "{\"format\":2}".toByteArray(), noteBound = true, cloudLagSince = 1_700_000_000,
        )
        val store = open()
        val base = sampleChange(0)
        store.commit(StoreChange(0, base.records, base.meta, state))
        val read = open().load().sync!!
        assertEquals(state, read)
        assertEquals(listOf(other, host), read.recordSigners.keys.toList()) // kept sorted
        assertTrue(read.noteBound)
        assertEquals(1_700_000_000L, read.cloudLagSince)
        val snap = store.load()
        store.commit(StoreChange(snap.revision, snap.records + ("n9" to note(9)), snap.meta, snap.sync))
        assertEquals(state, open().load().sync!!)
        // An unbound note is stored without `note_bound`.
        val unbound = (LocalStore.encodeSync(state.copy(noteBound = false)) as JsonValue.Obj).fields
        assertFalse("note_bound" in unbound)
        assertTrue("rotation_note" in unbound)
        assertFalse(LocalStore.decodeSync(JsonValue.Obj(unbound)).noteBound)

        val json = (LocalStore.encodeSync(state) as JsonValue.Obj).fields
        val key = JsonValue.Str(Base64Std.encode(ByteArray(32)))
        val bad = listOf(
            "record_signers" to JsonValue.Arr(emptyList()),
            "record_signers" to JsonValue.Obj(mapOf(host to JsonValue.Int(1))),
            "record_signers" to JsonValue.Obj(mapOf("not an id" to key)),
            "record_signers" to JsonValue.Obj(mapOf(host to JsonValue.Str(Base64Std.encode(ByteArray(31))))),
            "record_signers" to JsonValue.Obj(mapOf(host to JsonValue.Str("not base64!"))),
            "record_signers" to JsonValue.Obj(
                (0..app.localgatekeys.core.sync.RemovalRecords.MAX_RECORD_SIGNERS).associate { "d%07d-0000-4000-8000-00000000000a".format(it) to key },
            ),
            "rotation_note" to JsonValue.Int(1), "rotation_note" to JsonValue.Str(""), "rotation_note" to JsonValue.Str("@@"),
            "rotation_note" to JsonValue.Str(Base64Std.encode(ByteArray(app.localgatekeys.core.sync.RotationNote.MAX_NOTE_BYTES + 1))),
            "note_bound" to JsonValue.Str("true"), "note_bound" to JsonValue.Int(1),
            "cloud_lag_since" to JsonValue.Int(-1), "cloud_lag_since" to JsonValue.Str("1"),
            "cloud_lag_since" to JsonValue.Int((1L shl 53)),
        )
        for ((k, v) in bad) assertEquals("$k $v", LocalStoreException.Kind.CORRUPT, kind { LocalStore.decodeSync(JsonValue.Obj(json + (k to v))) })
        // A null note reads as none.
        assertEquals(null, LocalStore.decodeSync(JsonValue.Obj(json + ("rotation_note" to JsonValue.Null))).rotationNote)
    }

    @Test fun a_commit_keeps_the_signers() {
        val store = open()
        val base = sampleChange(0)
        val signers = mapOf("desk" to Base64Std.encode(ByteArray(32) { 4 }))
        store.commit(StoreChange(0, base.records, base.meta, base.sync!!.copy(viewSigners = signers)))
        // A later commit (an edit) carries the loaded state on: the pins stay.
        val snap = store.load()
        store.commit(StoreChange(snap.revision, snap.records + ("n9" to note(9)), snap.meta, snap.sync))
        val again = open().load()
        assertEquals(2L, again.revision)
        assertEquals(signers, again.sync!!.viewSigners)
        assertTrue(again.records.containsKey("n9"))
    }

    // Share groups (sub-plan 07): sealed in the state blob, kept by other commits, replaced only on purpose.
    @Test fun share_groups_are_kept_by_other_commits_survive_a_reopen_and_stay_sealed() {
        val store = open()
        val shareSecret = "share-group-key-c2VjcmV0"
        val shares = obj("5b0c7d3e-9a41-4f6b-8c2d-3e1a7f905b64" to obj("state" to obj("key" to s(shareSecret))))
        val base = sampleChange(0)
        store.commit(StoreChange(0, base.records, base.meta, base.sync, StoreChange.Shares.Replace(shares)))
        assertEquals(shares, open().load().shares)
        // An ordinary commit (an edit) keeps them.
        val snap = store.load()
        store.commit(StoreChange(snap.revision, snap.records + ("n9" to note(9)), snap.meta, snap.sync))
        assertEquals(shares, open().load().shares)
        for (gen in gens()) {
            for (name in File(dir, gen).list()!!) {
                assertFalse(name, String(File(File(dir, gen), name).readBytes(), Charsets.ISO_8859_1).contains(shareSecret))
            }
        }
        // Replacing with none removes them; a store without shares reads as before.
        store.commit(StoreChange(2, snap.records, snap.meta, snap.sync, StoreChange.Shares.Replace(null)))
        assertNull(open().load().shares)
        store.commit(StoreChange(3, snap.records, snap.meta, snap.sync))
        assertNull(open().load().shares)
    }

    // Collections migration marker (sub-plan 07): set once by the migration commit, kept by every other commit.
    @Test fun the_collections_migrated_marker_is_set_once_and_kept_by_later_commits() {
        val store = open()
        store.commit(sampleChange(0))
        assertFalse(open().load().collectionsMigrated)
        val s1 = store.load()
        store.commit(StoreChange(s1.revision, s1.records, s1.meta, s1.sync, collectionsMigrated = true))
        assertTrue(open().load().collectionsMigrated)
        // An ordinary commit (null) keeps it, also after a reopen.
        val s2 = store.load()
        store.commit(StoreChange(s2.revision, s2.records + ("n9" to note(9)), s2.meta, s2.sync))
        assertTrue(open().load().collectionsMigrated)
        assertTrue(store.load().collectionsMigrated)
        // A store that never migrated writes no marker at all.
        val other = open(d = File(tmp.root, "Other"))
        other.commit(sampleChange(0))
        assertFalse(other.load().collectionsMigrated)
    }

    // test_files_are_encrypted_and_tamper_detected
    @Test fun files_are_encrypted_and_tamper_detected() {
        val store = open()
        store.commit(sampleChange(0))
        val gen = File(dir, "g1")
        for (name in gen.list()!!) {
            val d = String(File(gen, name).readBytes(), Charsets.ISO_8859_1)
            assertFalse(name, d.contains(secretPassword))
            assertFalse(name, d.contains("login"))
        }
        // Swapping item blobs between ids fails authentication.
        val a = File(gen, "i0.blob").readBytes()
        val b = File(gen, "i1.blob").readBytes()
        File(gen, "i0.blob").writeBytes(b)
        File(gen, "i1.blob").writeBytes(a)
        assertEquals(LocalStoreException.Kind.CORRUPT, kind { store.load() })
        // A different local key cannot open the store.
        val e = thrown { open(k = ByteArray(32) { 8 }).load() }
        assertEquals(LocalStoreException.Kind.CORRUPT, e.kind)
        assertEquals("authentication", e.detail)
    }

    @Test fun a_key_that_is_not_32_bytes_is_refused() {
        assertEquals(LocalStoreException.Kind.BAD_LOCAL_KEY, kind { open(k = ByteArray(31)) })
        assertEquals(LocalStoreException.Kind.BAD_LOCAL_KEY, kind { open(k = ByteArray(33)) })
        assertFalse("no directory is made for a bad key", dir.exists())
    }

    @Test fun public_open_uses_the_real_directory_sync() {
        val store = LocalStore.open(dir, key, FixedRandom(), null)
        store.commit(sampleChange(0))
        assertEquals(1L, store.load().revision)
    }

    // test_uncommitted_generation_is_invisible
    @Test fun uncommitted_generation_is_invisible() {
        val store = open()
        store.commit(sampleChange(0))
        val before = store.load()
        File(dir, "g1").copyRecursively(File(dir, "g2"))
        assertTrue(File(dir, "tmp-x").mkdir())
        assertEquals(before, store.load())
        store.commit(empty(1))
        assertEquals(emptyMap<String, JsonValue>(), store.load().records)
        assertFalse(File(dir, "tmp-x").exists())
    }

    // test_current_pointing_at_missing_generation_falls_back
    @Test fun current_pointing_at_missing_generation_falls_back() {
        val store = open()
        store.commit(sampleChange(0))
        store.commit(empty(1))
        val g1 = store.load()
        assertEquals(2L, g1.revision)
        File(dir, "CURRENT").writeBytes("3\n".toByteArray())
        assertTrue(File(dir, "g3").mkdir())
        val snap = store.load()
        assertEquals(g1, snap)
        store.commit(empty(snap.revision))
        assertEquals(4L, store.load().revision)
        // Nothing readable at all: corrupt, never an empty vault.
        for (g in listOf("g3", "g4")) File(dir, g).deleteRecursively()
        assertEquals(LocalStoreException.Kind.CORRUPT, kind { store.load() })
    }

    // test_tampered_current_generation_throws_without_rollback
    @Test fun tampered_current_generation_throws_without_rollback() {
        val store = open()
        store.commit(sampleChange(0))
        store.commit(StoreChange(1, mapOf("b2" to sampleChange(0).records.getValue("b2")), emptyMap(), null))
        val blob = File(dir, "g2/i0.blob")
        val d = blob.readBytes()
        d[d.size - 1] = (d[d.size - 1].toInt() xor 1).toByte()
        blob.writeBytes(d)
        assertEquals(LocalStoreException.Kind.CORRUPT, kind { store.load() })
        assertEquals(LocalStoreException.Kind.CORRUPT, kind { store.commit(empty(1)) })
        assertEquals(LocalStoreException.Kind.CORRUPT, kind { store.commit(empty(2)) })
        assertEquals(listOf("g1", "g2"), gens())
        assertEquals("2\n", File(dir, "CURRENT").readText(Charsets.US_ASCII))
    }

    // test_read_racing_a_prune_retries_from_current
    @Test fun read_racing_a_prune_retries_from_current() {
        val store = open()
        store.commit(sampleChange(0))
        var fired = false
        store.afterStateRead = { rev ->
            if (!fired) {
                fired = true
                // Two commits land mid-read: CURRENT moves to rev + 2 and generation `rev` is pruned.
                store.commit(sampleChange(rev))
                store.commit(sampleChange(rev + 1))
            }
        }
        val snap = store.load()
        assertTrue(fired)
        assertEquals(3L, snap.revision)
        assertEquals(2, snap.records.size)

        // CURRENT did not move: a missing item blob is damage and still throws.
        store.afterStateRead = null
        assertTrue(File(dir, "g3/i0.blob").delete())
        val e = thrown { store.load() }
        assertEquals(LocalStoreException.Kind.IO, e.kind)
        assertEquals("missing i0.blob", e.detail)
    }

    // test_missing_current_with_generations_is_corrupt
    @Test fun missing_current_with_generations_is_corrupt() {
        val store = open()
        store.commit(sampleChange(0))
        assertTrue(File(dir, "CURRENT").delete())
        val e = thrown { store.load() }
        assertEquals(LocalStoreException.Kind.CORRUPT, e.kind)
        assertEquals("CURRENT missing but generations exist", e.detail)
        assertEquals(LocalStoreException.Kind.CORRUPT, kind { store.commit(empty(0)) })
        assertTrue(File(dir, "g1/state.blob").exists())
    }

    @Test fun unparsable_current_is_corrupt() {
        val store = open()
        store.commit(sampleChange(0))
        for (bad in listOf("", "abc\n", "0\n", "-3\n")) {
            File(dir, "CURRENT").writeBytes(bad.toByteArray())
            val e = thrown { store.load() }
            assertEquals(bad, LocalStoreException.Kind.CORRUPT, e.kind)
            assertEquals("CURRENT", e.detail)
        }
    }

    @Test fun short_blob_is_corrupt() {
        val store = open()
        store.commit(sampleChange(0))
        File(dir, "g1/i0.blob").writeBytes(ByteArray(27))
        val e = thrown { store.load() }
        assertEquals(LocalStoreException.Kind.CORRUPT, e.kind)
        assertEquals("blob", e.detail)
    }

    // File-level part of test_store_files_without_their_key... and test_empty_or_missing_directory...
    @Test fun has_store_files_sees_current_or_a_generation_only() {
        assertFalse("missing directory", LocalStore.hasStoreFiles(dir))
        assertTrue(dir.mkdirs())
        File(dir, ".lock").writeBytes(ByteArray(0)) // a lock file alone holds no vault
        assertFalse(LocalStore.hasStoreFiles(dir))
        File(dir, "gx").mkdir()
        File(dir, "g").mkdir()
        File(dir, "tmp-1").mkdir()
        assertFalse(LocalStore.hasStoreFiles(dir))
        File(dir, "g12").mkdir()
        assertTrue(LocalStore.hasStoreFiles(dir))
        File(dir, "g12").delete()
        File(dir, "CURRENT").writeBytes("1\n".toByteArray())
        assertTrue(LocalStore.hasStoreFiles(dir))
    }

    @Test fun open_creates_only_the_directory() {
        open()
        assertTrue(dir.isDirectory)
        assertFalse(LocalStore.hasStoreFiles(dir))
        assertEquals(0L, open().load().revision)
    }

    @Test fun set_aside_renames_and_remove_set_aside_deletes() {
        open().commit(sampleChange(0))
        LocalStore.setAside(dir, 1_700_000_000)
        assertFalse(dir.exists())
        val first = File(tmp.root, "Vault-unreadable-1700000000")
        assertTrue(first.isDirectory)
        assertTrue(File(first, "CURRENT").exists())
        // A second set-aside in the same second gets a suffix.
        open().commit(sampleChange(0))
        LocalStore.setAside(dir, 1_700_000_000)
        assertTrue(File(tmp.root, "Vault-unreadable-1700000000-1").isDirectory)
        File(tmp.root, "Vaultx").mkdir()
        LocalStore.removeSetAside(dir)
        assertEquals(listOf("Vaultx"), tmp.root.list()!!.toList())
        LocalStore.removeSetAside(File(tmp.root, "nothing-here/Vault")) // best effort, never throws
    }

    // --- Android: crash, stale, durability order, locking -------------------------------------

    @Test fun crash_between_tmp_and_current_keeps_previous_revision() {
        val store = open()
        store.commit(sampleChange(0))
        val before = store.load()
        // The new generation is renamed into place, then the process dies before CURRENT moves. A thrown exception
        // cleans the generation up, which a dead process cannot: keep a copy at the seam and put it back after.
        val crashCopy = File(dir.parentFile, "g2-crash-copy")
        store.beforeCurrentWrite = {
            File(dir, "g2").copyRecursively(crashCopy)
            throw IOException("simulated process death")
        }
        assertEquals(LocalStoreException.Kind.IO, kind { store.commit(StoreChange(1, mapOf("n0" to note(0)), emptyMap(), null)) })
        assertFalse("an exception removes the unpublished generation", File(dir, "g2").exists())
        assertTrue(crashCopy.renameTo(File(dir, "g2"))) // what a real crash leaves behind
        assertEquals("1\n", File(dir, "CURRENT").readText(Charsets.US_ASCII))

        // The next unlock (a new instance) opens the last committed revision.
        val reopened = open()
        assertEquals(before, reopened.load())
        assertEquals(1L, LocalStore.committedRevision(dir))
        // A new commit based on it succeeds and replaces the leftover generation.
        reopened.commit(StoreChange(1, mapOf("n1" to note(1)), emptyMap(), null))
        val after = reopened.load()
        assertEquals(2L, after.revision)
        assertEquals(setOf("n1"), after.records.keys)
        assertEquals(listOf("g1", "g2"), gens())
    }

    /** A lock (beginClose) during the first ever commit must not leave g1 without CURRENT (that reads as damage). */
    @Test fun lock_during_the_first_commit_leaves_an_empty_store() {
        val store = open()
        store.beforeCurrentWrite = { store.beginClose() }
        assertEquals(LocalStoreException.Kind.BAD_LOCAL_KEY, kind { store.commit(sampleChange(0)) })
        assertEquals(emptyList<String>(), gens())
        assertFalse(File(dir, "CURRENT").exists())
        val fresh = open()
        assertEquals(0L, fresh.load().revision)
        assertTrue(fresh.load().records.isEmpty())
        fresh.commit(sampleChange(0))
        assertEquals(1L, open().load().revision)
    }

    @Test fun lock_after_the_generation_rename_removes_the_stray_generation() {
        val store = open()
        store.commit(sampleChange(0))
        store.beforeCurrentWrite = { store.beginClose() }
        assertEquals(LocalStoreException.Kind.BAD_LOCAL_KEY, kind { store.commit(empty(1)) })
        assertEquals("the stray g2 is gone", listOf("g1"), gens())
        val fresh = open()
        assertEquals(1L, fresh.load().revision)
        fresh.commit(empty(1))
        assertEquals(2L, open().load().revision)
    }

    /** A lock while the CURRENT temp file is being synced never publishes it (checked just before the rename). */
    @Test fun lock_during_the_current_temp_sync_never_publishes() {
        for (startRev in listOf(0L, 1L)) {
            dir = File(tmp.root, "Vault$startRev")
            val store = open()
            if (startRev == 1L) store.commit(sampleChange(0))
            store.beforeCurrentRename = { store.beginClose() }
            assertEquals(LocalStoreException.Kind.BAD_LOCAL_KEY, kind { store.commit(if (startRev == 0L) sampleChange(0) else empty(1)) })
            assertEquals(if (startRev == 0L) null else 1L, LocalStore.committedRevision(dir))
            assertEquals(if (startRev == 0L) emptyList() else listOf("g1"), gens())
            assertEquals(emptyList<String>(), dir.list()!!.filter { it.endsWith(".tmp") })
            assertEquals(startRev, open().load().revision)
        }
    }

    @Test fun crash_before_the_rename_leaves_only_ignorable_tmp_files() {
        val store = open()
        store.commit(sampleChange(0))
        val before = store.load()
        // Process death while writing the new generation: a half-written tmp dir and a stray CURRENT temp file.
        val half = File(dir, "tmp-dead").also { it.mkdir() }
        File(half, "state.blob").writeBytes(ByteArray(5))
        File(dir, ".CURRENT.dead.tmp").writeBytes("2\n".toByteArray())
        assertEquals(before, open().load())
        open().commit(empty(1))
        assertFalse(half.exists())
        assertEquals(2L, open().load().revision)
    }

    @Test fun failed_commit_cleans_its_tmp_directory() {
        val store = open(dirSync = { d -> if (d.name.startsWith("tmp-")) throw IOException("disk full") })
        assertEquals(LocalStoreException.Kind.IO, kind { store.commit(sampleChange(0)) })
        assertEquals(emptyList<String>(), dir.list()!!.filter { it.startsWith("tmp-") })
        assertEquals(StoreSnapshot(), store.load())
    }

    @Test fun failed_current_rename_removes_its_temp_file_and_keeps_the_old_revision() {
        val store = open()
        store.commit(sampleChange(0))
        var sawTemp = false
        store.beforeCurrentRename = { tmpFile ->
            sawTemp = tmpFile.isFile && tmpFile.name.startsWith(".CURRENT.") && tmpFile.name.endsWith(".tmp")
            throw IOException("rename refused")
        }
        assertEquals(LocalStoreException.Kind.IO, kind { store.commit(empty(1)) })
        assertTrue("the temp file existed when the rename failed", sawTemp)
        assertEquals(emptyList<String>(), dir.list()!!.filter { it.endsWith(".tmp") })
        assertEquals("1\n", File(dir, "CURRENT").readText(Charsets.US_ASCII))
        store.beforeCurrentRename = null
        assertEquals(1L, open().load().revision)
    }

    // A failure of the directory sync after the CURRENT rename is not a failed commit: CURRENT already names the new
    // revision, so the commit landed, is reported as done, and a fresh instance reads it.
    @Test fun failed_directory_sync_after_the_current_rename_still_commits() {
        val store = open(dirSync = { d -> if (d == dir && File(dir, "CURRENT").exists()) throw IOException("x") })
        store.commit(sampleChange(0))
        assertEquals("1\n", File(dir, "CURRENT").readText(Charsets.US_ASCII))
        assertEquals(emptyList<String>(), dir.list()!!.filter { it.endsWith(".tmp") })
        assertEquals(1L, open().load().revision)
    }

    private class FailingFs(val failOn: (java.nio.file.Path) -> Boolean, val statSaysAbsent: Boolean = false) : StoreFs {
        override fun notExists(p: java.nio.file.Path) = if (failOn(p)) statSaysAbsent else NioStoreFs.notExists(p)
        override fun readAllBytes(p: java.nio.file.Path): ByteArray =
            if (failOn(p)) throw java.nio.file.AccessDeniedException(p.toString()) else NioStoreFs.readAllBytes(p)
        override fun newInputStream(p: java.nio.file.Path): java.io.InputStream =
            if (failOn(p)) throw java.nio.file.AccessDeniedException(p.toString()) else NioStoreFs.newInputStream(p)
    }

    // A stat/read that fails for a reason other than "absent" (EACCES, EIO) must surface, never roll back.
    @Test fun an_unreadable_state_blob_is_an_io_error_never_a_rollback() {
        val store = open()
        store.commit(sampleChange(0))
        store.commit(empty(1))
        store.fs = FailingFs({ it.parent.fileName.toString() == "g2" && it.fileName.toString() == "state.blob" })
        val e = thrown { store.load() }
        assertEquals(LocalStoreException.Kind.IO, e.kind)
        assertEquals("read state.blob", e.detail)
        assertEquals(LocalStoreException.Kind.IO, kind { store.commit(empty(2)) })
        assertEquals("2\n", File(dir, "CURRENT").readText(Charsets.US_ASCII))
    }

    @Test fun an_unreadable_current_is_an_io_error_never_an_empty_vault() {
        val store = open()
        store.commit(sampleChange(0))
        store.fs = FailingFs({ it.fileName.toString() == "CURRENT" })
        val e = thrown { store.load() }
        assertEquals(LocalStoreException.Kind.IO, e.kind)
        assertEquals("CURRENT", e.detail)
        assertEquals(LocalStoreException.Kind.IO, kind { store.commit(empty(1)) })
        store.fs = NioStoreFs
        assertEquals(1L, store.load().revision)
    }

    @Test fun a_directory_where_current_should_be_is_an_io_error() {
        val store = open()
        store.commit(sampleChange(0))
        assertTrue(File(dir, "CURRENT").delete())
        assertTrue(File(dir, "g1").deleteRecursively())
        assertEquals(0L, store.load().revision) // genuinely empty
        assertTrue(File(dir, "CURRENT").mkdir())
        assertEquals(LocalStoreException.Kind.IO, kind { store.load() })
    }

    @Test fun a_reentrant_close_inside_a_commit_is_refused_and_the_key_survives() {
        val store = open()
        var refused: Throwable? = null
        store.beforeCurrentWrite = {
            try { store.close() } catch (e: IllegalStateException) { refused = e }
        }
        store.commit(sampleChange(0))
        assertNotNull("close() inside the commit was refused", refused)
        store.beforeCurrentWrite = null
        assertEquals(1L, store.load().revision)
        store.commit(empty(1))
        assertEquals(2L, open().load().revision)
    }

    @Test fun a_plan_hint_failure_does_not_fail_a_durable_commit() {
        val kv = object : KeyValueStore by MemoryStore() {
            override fun remove(key: String, durable: Boolean) = throw IllegalStateException("prefs gone")
        }
        val store = open(AppSettings(kv))
        store.commit(StoreChange(0, mapOf("n0" to note(0)), emptyMap(), null)) // not full: remove() throws
        assertEquals(1L, store.load().revision)
    }

    @Test fun close_waits_for_a_commit_in_flight_and_nothing_is_sealed_with_a_zeroed_key() {
        val store = open()
        store.commit(sampleChange(0))
        val atSeam = CountDownLatch(1)
        val release = CountDownLatch(1)
        store.beforeCurrentWrite = {
            atSeam.countDown()
            release.await(20, TimeUnit.SECONDS)
        }
        val pool = Executors.newFixedThreadPool(2)
        try {
            val commit = pool.submit<String> {
                try { store.commit(StoreChange(1, mapOf("n0" to note(0)), emptyMap(), null)); "ok" } catch (e: LocalStoreException) { e.kind.name }
            }
            assertTrue(atSeam.await(20, TimeUnit.SECONDS))
            val close = pool.submit { store.close() }
            Thread.sleep(300)
            assertFalse("close waits for the commit", close.isDone)
            release.countDown()
            assertEquals("ok", commit.get(20, TimeUnit.SECONDS))
            close.get(20, TimeUnit.SECONDS)
        } finally {
            pool.shutdownNow()
        }
        assertEquals(LocalStoreException.Kind.BAD_LOCAL_KEY, kind { store.commit(empty(2)) })
        val fresh = open().load() // every blob opens with the real key
        assertEquals(2L, fresh.revision)
        assertEquals(setOf("n0"), fresh.records.keys)
    }

    // --- bootstrap (Ruling 9) ------------------------------------------------------------------

    @Test fun store_files_without_their_key_are_reported_not_overwritten() {
        open().commit(sampleChange(0))
        val before = dir.walkTopDown().filter { it.isFile }.associate { it.relativeTo(dir).path to it.readBytes().toList() }
        assertEquals(LocalStore.Companion.BootstrapAction.VAULT_WITHOUT_KEY, LocalStore.bootstrap(dir, false))
        val after = dir.walkTopDown().filter { it.isFile }.associate { it.relativeTo(dir).path to it.readBytes().toList() }
        assertEquals("nothing is created or changed", before, after)
        assertNotNull(LocalStore.committedRevision(dir))
        assertEquals(LocalStore.Companion.BootstrapAction.OPEN, LocalStore.bootstrap(dir, true))
    }

    @Test fun empty_or_missing_directory_without_a_key_is_a_first_run() {
        assertEquals(LocalStore.Companion.BootstrapAction.FIRST_RUN, LocalStore.bootstrap(dir, false))
        assertFalse("bootstrap creates nothing", dir.exists())
        assertTrue(dir.mkdirs())
        File(dir, ".lock").writeBytes(ByteArray(0)) // a lock file alone holds no vault
        assertEquals(LocalStore.Companion.BootstrapAction.FIRST_RUN, LocalStore.bootstrap(dir, false))
    }

    @Test fun bootstrap_removes_set_aside_copies() {
        open().commit(sampleChange(0))
        LocalStore.setAside(dir, 5)
        assertTrue(File(tmp.root, "Vault-unreadable-5").isDirectory)
        assertEquals(LocalStore.Companion.BootstrapAction.FIRST_RUN, LocalStore.bootstrap(dir, false))
        assertFalse(File(tmp.root, "Vault-unreadable-5").exists())
    }

    // test_extension_store_opens_without_kdf: opening needs only the key; without one it fails and creates nothing.
    @Test fun open_without_a_key_is_no_local_key_and_creates_nothing() {
        open().commit(sampleChange(0))
        val start = System.nanoTime()
        val snap = open().load()
        assertEquals(2, snap.records.size)
        assertTrue("no KDF on the open path", System.nanoTime() - start < 2_000_000_000L)
        val fresh = File(tmp.root, "Fresh")
        val e = thrown { LocalStore.open(fresh, null, FixedRandom(), null) }
        assertEquals(LocalStoreException.Kind.NO_LOCAL_KEY, e.kind)
        assertFalse(fresh.exists())
    }

    @Test fun commit_renames_then_syncs_directories_in_order() {
        val events = mutableListOf<String>()
        val store = open(dirSync = { d ->
            events += "dirsync:" + (if (d == dir) "vault" else "tmp") +
                ":g1=" + File(dir, "g1").exists() + ":current=" + File(dir, "CURRENT").exists()
        })
        store.beforeCurrentWrite = { events += "before-current:g1=" + File(dir, "g1").exists() }
        store.commit(sampleChange(0))
        assertEquals(
            listOf(
                "dirsync:tmp:g1=false:current=false",
                "dirsync:vault:g1=true:current=false",
                "before-current:g1=true",
                "dirsync:vault:g1=true:current=true",
            ),
            events,
        )
    }

    @Test fun stale_commit_reports_expected_and_actual_and_writes_nothing() {
        val store = open()
        store.commit(sampleChange(0))
        val other = open() // a second instance over the same directory
        other.commit(empty(1))
        val e = thrown { store.commit(empty(1)) }
        assertEquals(LocalStoreException.Kind.STALE, e.kind)
        assertEquals("expected 1, actual 2", e.detail)
        assertEquals(2L, store.load().revision)
        assertEquals(listOf("g1", "g2"), gens())
    }

    @Test fun two_instances_committing_at_once_serialise_so_exactly_one_wins() {
        open().commit(empty(0))
        val pool = Executors.newFixedThreadPool(2)
        try {
            val start = CountDownLatch(1)
            val results = (0 until 2).map { i ->
                pool.submit<String> {
                    val store = open()
                    start.await()
                    try {
                        store.commit(StoreChange(1, mapOf("n$i" to note(i)), emptyMap(), null))
                        "ok"
                    } catch (e: LocalStoreException) {
                        e.kind.name
                    }
                }
            }
            start.countDown()
            val got = results.map { it.get(20, TimeUnit.SECONDS) }.sorted()
            assertEquals(listOf("STALE", "ok"), got)
            assertEquals(2L, open().load().revision)
        } finally {
            pool.shutdownNow()
        }
    }

    @Test fun no_lock_is_held_while_the_settings_hint_runs() {
        val other = open()
        var inner: Throwable? = null
        val kv = object : KeyValueStore by MemoryStore() {
            override fun putLong(key: String, value: Long, durable: Boolean) {
                // User code: commits through another instance of the same directory.
                try {
                    other.commit(empty(other.load().revision))
                } catch (t: Throwable) {
                    inner = t
                }
            }
        }
        val store = open(AppSettings(kv))
        store.commit(StoreChange(0, (0 until app.localgatekeys.android.pro.ItemLimit.FREE_ITEMS).associate { "n$it" to note(it) }, emptyMap(), null)) // full: hint written
        assertNull(inner?.toString(), inner)
        assertEquals(2L, other.load().revision)
    }

    @Test fun a_failing_settings_write_does_not_fail_a_committed_commit() {
        val kv = object : KeyValueStore by MemoryStore() {
            override fun putLong(key: String, value: Long, durable: Boolean) = throw IllegalStateException("prefs gone")
        }
        val store = open(AppSettings(kv))
        store.commit(StoreChange(0, (0 until 4).associate { "n$it" to note(it) }, emptyMap(), null))
        assertEquals(1L, store.load().revision)
    }

    // Adapts test_nothing_secret_in_user_defaults: only the plan hint reaches settings; no secret is plaintext on disk.
    @Test fun nothing_but_the_plan_hint_reaches_settings_and_no_secret_is_plain_on_disk() {
        val written = mutableListOf<String>()
        val kv = object : KeyValueStore by MemoryStore() {
            override fun putLong(key: String, value: Long, durable: Boolean) { written += key }
            override fun remove(key: String, durable: Boolean) { written += key }
            override fun putString(key: String, value: String, durable: Boolean) { written += key }
            override fun putBoolean(key: String, value: Boolean, durable: Boolean) { written += key }
        }
        val store = open(AppSettings(kv))
        val change = sampleChange(0)
        store.commit(change)
        store.commit(StoreChange(1, (0 until 4).associate { "n$it" to note(it) }, emptyMap(), change.sync))
        assertEquals(setOf(AppSettings.Key.PLAN_FULL_REVISION), written.toSet())
        val signing = change.sync!!.identity.signingPrivateKey
        val needles = listOf(key, signing, change.sync!!.key, Base64Std.encode(signing).toByteArray(), Base64Std.encode(key).toByteArray())
        for (f in dir.walkTopDown().filter { it.isFile }) {
            val bytes = String(f.readBytes(), Charsets.ISO_8859_1)
            for (n in needles) assertFalse(f.name, bytes.contains(String(n, Charsets.ISO_8859_1)))
        }
    }

    @Test fun the_instance_zeroes_its_key_copy_and_refuses_use_after_close() {
        val k = ByteArray(32) { 9 }
        val store = open(k = k)
        k.fill(0) // the caller's array is its own: the store kept a copy
        store.commit(sampleChange(0))
        assertEquals(1L, store.load().revision)
        store.close()
        assertEquals(LocalStoreException.Kind.BAD_LOCAL_KEY, kind { store.load() })
        assertEquals(LocalStoreException.Kind.BAD_LOCAL_KEY, kind { store.commit(empty(1)) })
    }

    @Test fun exception_text_never_carries_item_text() {
        val store = open()
        store.commit(sampleChange(0))
        File(dir, "g1/i0.blob").writeBytes(ByteArray(40))
        val e = thrown { store.load() }
        assertNotNull(e.message)
        assertFalse(e.message!!.contains(secretPassword))
    }
}
