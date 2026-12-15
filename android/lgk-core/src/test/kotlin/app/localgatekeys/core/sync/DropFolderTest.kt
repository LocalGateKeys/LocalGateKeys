package app.localgatekeys.core.sync

import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.keyring.Keyring
import app.localgatekeys.core.keyring.KeyringRotate
import app.localgatekeys.core.lan.DeviceIdentity
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.support.DetRand
import app.localgatekeys.core.support.FixedClock
import app.localgatekeys.core.support.MemoryFolder
import app.localgatekeys.core.support.MemoryStore
import app.localgatekeys.core.support.SyncFixtures
import app.localgatekeys.core.support.SyncFixtures.GROUP_ID
import app.localgatekeys.core.support.SyncFixtures.KEYRING_PATH
import app.localgatekeys.core.support.SyncFixtures.T0
import app.localgatekeys.core.support.Vectors
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Plain removal of a folder member: no key change, a removal record, no false warnings (desktop
 * `tests/test_sync_drop_folder.py`; `docs/formats/REMOVAL_RECORDS_V2.md`).
 */
class DropFolderTest {
    private val pw2 = "violet tram sundial 1987 pebble"
    private val cheap = KeyringRotate.KeyDerivation { pw, salt ->
        MessageDigest.getInstance("SHA-256").digest(pw.toByteArray(Charsets.UTF_8) + salt)
    }
    private val removedDir = "LocalGateKeys Sync/removed"

    private inner class Dev(val name: String, val folder: MemoryFolder) {
        val identity: DeviceIdentity = SyncFixtures.identity(name)
        val install = "install-$name"
        val fs = FolderSync(folder, install)
        val store = MemoryStore(
            StoreSnapshot(
                sync = SyncGroupState(
                    groupId = GROUP_ID, epoch = 1, key = SyncFixtures.epochKey("1").key, identity = identity, installId = install,
                    membersEpoch = 1, members = listOf("A", "B", "C").map { SyncFixtures.identity(it).deviceId }.sorted(),
                    keyring = Vectors.sync("keyring_epoch1.json").readBytes(),
                ),
            ),
        )
        private var runs = 0
        val id: String get() = state.deviceId
        val state: SyncGroupState get() = store.snapshot.sync!!
        fun sync(): RunReport = fs.runOnce(store, DetRand("run|$name|${runs++}"), FixedClock(T0 + 1000 + runs))
        fun drop(vararg ids: String, run: Boolean = true): RunReport =
            fs.dropMembers(store, ids.toList(), DetRand("drop|$name|${runs++}"), FixedClock(T0 + 2000), run)
        fun record(deviceId: String, kind: String = "drop", now: Long = T0 + 2000): ByteArray =
            RemovalRecords.make(identity, kind, GROUP_ID, deviceId, state.epoch, now)
        val ownFile: String get() = SyncFixtures.devPath(id)
    }

    private fun kinds(r: RunReport) = r.issues.map { it.kind }
    private fun pairs(r: RunReport) = r.issues.map { it.kind to it.detail }
    private fun recordPath(id: String) = "$removedDir/$id${RemovalRecords.SUFFIX}"
    private fun ringMembers(folder: MemoryFolder) = FolderSync.memberIds(Keyring.parse(folder.files[KEYRING_PATH]!!))

    private fun group(): Triple<Dev, Dev, Dev> {
        val folder = MemoryFolder()
        folder.files[KEYRING_PATH] = Vectors.sync("keyring_epoch1.json").readBytes()
        val devs = Triple(Dev("A", folder), Dev("B", folder), Dev("C", folder))
        for (d in devs.toList()) assertEquals(emptyList(), kinds(d.sync()), d.name)
        for (d in devs.toList()) assertEquals(emptyList(), kinds(d.sync()), d.name)
        return devs
    }

    private fun stored(raw: ByteArray) = Base64Std.encode(raw)

    @Test fun drop_keeps_the_password_and_the_epoch() {
        val (a, _, c) = group()
        val key = a.state.key
        val cId = c.id
        a.drop(cId)
        assertEquals(1, a.state.epoch)
        assertContentEquals(key, a.state.key)
        assertEquals(1L, Keyring.int(Keyring.obj(Keyring.parse(a.folder.files[KEYRING_PATH]!!))["epoch"]))
        assertFalse(cId in ringMembers(a.folder))
        assertFalse(c.ownFile in a.folder.files)
        assertFalse(cId in a.state.members)
        // A new device still joins with the old sync password.
        val fresh = MemoryStore()
        val joinFs = FolderSync(a.folder, "install-D")
        joinFs.join(fresh, "PC D", DetRand("join-d"), FixedClock(T0 + 3000)) { SyncFixtures.pwKey("1") }
        val joined = fresh.snapshot.sync!!
        assertEquals(1, joined.epoch)
        assertTrue(joined.deviceId in ringMembers(a.folder))
    }

    @Test fun other_devices_see_no_member_dropped() {
        val (a, b, c) = group()
        val cId = c.id
        a.drop(cId)
        val report = b.sync()
        assertFalse("member-dropped" in kinds(report), report.issues.toString())
        assertFalse(cId in b.state.members)
        assertEquals(cId, RemovalRecords.parse(Base64Std.decodeStrict(b.state.removals[0])).deviceId)
        assertFalse("member-dropped" in kinds(b.sync()))
        assertFalse("member-dropped" in kinds(a.sync()))
    }

    @Test fun a_drop_without_its_record_still_warns() {
        val (a, b, c) = group()
        val ring = Keyring.parse(a.folder.files[KEYRING_PATH]!!)
        val dropped = Keyring.dropMembers(ring, SyncFixtures.epochKey("1"), a.identity, listOf(c.id))
        a.folder.files[KEYRING_PATH] = CanonicalJson.encode(dropped, Dialect.UTF8)
        assertTrue(("member-dropped" to c.id) in pairs(b.sync()))
        assertTrue(("member-dropped" to c.id) in pairs(b.sync()))
    }

    @Test fun the_dropped_device_reports_removed_by_device_and_is_not_erased() {
        val (a, _, c) = group()
        val before = c.store.snapshot
        a.drop(c.id)
        assertFalse(c.ownFile in c.folder.files)
        val image = c.folder.image()
        val report = c.sync()
        assertTrue(("removed-by-device" to a.id) in pairs(report), report.issues.toString())
        assertFalse("member-dropped" in kinds(report))
        assertFalse(c.ownFile in c.folder.files) // wrote no device file
        assertEquals(image, c.folder.image()) // wrote nothing at all
        assertTrue(c.folder.files.keys.none { it.endsWith(Removal.NOTICE_SUFFIX) })
        assertEquals(before.records, c.store.snapshot.records) // its vault is kept
        assertEquals(c.id, c.state.deviceId)
        assertTrue(("removed-by-device" to a.id) in pairs(c.sync())) // stays stopped
    }

    @Test fun several_members_get_one_record_each() {
        val (a, b, c) = group()
        val ids = listOf(b.id, c.id).sorted()
        a.drop(*ids.toTypedArray())
        assertEquals(ids.map { recordPath(it) }, a.folder.files.keys.filter { it.startsWith("$removedDir/") }.sorted())
        for (id in ids) {
            val r = RemovalRecords.verify(a.folder.files[recordPath(id)]!!, GROUP_ID, RemovalRecords.trustedSigners(a.state))
            assertEquals(listOf("drop", id, a.id, "1"), listOf(r.kind, r.deviceId, r.signer, r.epoch.toString()))
        }
        assertEquals(setOf(a.id), ringMembers(a.folder))
        assertEquals(2, a.state.removals.size)
        assertEquals(listOf(a.id), a.state.members)
    }

    @Test fun drop_refuses_self_and_unknown_before_any_write() {
        val (a, _, _) = group()
        val writes = a.folder.writes.size
        assertEquals("cannot-remove-self", assertFailsWith<FolderSyncException> { a.drop(a.id) }.reason)
        assertEquals("not-member", assertFailsWith<FolderSyncException> { a.drop("nobody-here") }.reason)
        assertEquals("not-member", assertFailsWith<FolderSyncException> { a.drop("bad/id") }.reason)
        assertEquals(writes, a.folder.writes.size)
        assertTrue(a.folder.files.keys.none { it.startsWith("$removedDir/") })
    }

    @Test fun a_lost_rotation_writes_the_v1_notice_and_a_lost_record() {
        val (a, b, c) = group()
        val cId = c.id
        a.fs.rotate(a.store, pw2, listOf(cId), null, DetRand("rot"), FixedClock(T0 + 2000), { true }, cheap)
        assertTrue("$removedDir/$cId${Removal.NOTICE_SUFFIX}" in a.folder.files)
        val raw = a.folder.files[recordPath(cId)]!!
        val r = RemovalRecords.verify(raw, GROUP_ID, RemovalRecords.trustedSigners(a.state))
        assertEquals(Triple("lost", 2L, a.id), Triple(r.kind, r.epoch, r.signer))
        assertEquals(listOf(stored(raw)), a.state.removals)
        // Written after the notice.
        assertTrue(a.folder.writes.indexOf("$removedDir/$cId${Removal.NOTICE_SUFFIX}") < a.folder.writes.indexOf(recordPath(cId)))
        assertTrue("rejoin-required" in kinds(c.sync())) // today's notice path still works
        val report = b.sync()
        assertFalse("member-dropped" in kinds(report), report.issues.toString())
        assertEquals(2, b.state.epoch)
        assertEquals(1, b.state.removals.size)
    }

    @Test fun a_kept_id_with_a_record_in_the_folder_is_not_reused() {
        val (a, _, c) = group()
        val kept = KeptIdentity(GROUP_ID, c.identity, 9, 0)
        val ring = Keyring.parse(a.folder.files[KEYRING_PATH]!!)
        assertEquals(FolderSync.KeptUse.REPLACE, c.fs.keptUse(ring, kept))
        a.folder.files[recordPath(c.id)] = a.record(c.id)
        assertTrue(c.id in ringMembers(a.folder))
        assertEquals(FolderSync.KeptUse.NONE, c.fs.keptUse(ring, kept))
    }

    @Test fun join_after_a_drop_keeps_the_records() {
        val (a, _, c) = group()
        a.drop(c.id)
        c.sync()
        val records = c.state.removals
        assertEquals(1, records.size)
        c.fs.join(c.store, "PC C again", DetRand("rejoin-c"), FixedClock(T0 + 4000)) { SyncFixtures.pwKey("1") }
        assertNotEquals(SyncFixtures.identity("C").deviceId, c.state.deviceId)
        assertEquals(records, c.state.removals)
        assertFalse("removed-by-device" in kinds(c.sync()))
    }

    @Test fun a_rejoin_keeps_the_pinned_record_signers_and_a_swapped_key_stays_refused() {
        // Review I1 (desktop `join` keeps `record_signers`): C has pinned B's record key; someone holding G swaps B's key in
        // the key file; C re-joins. The pin survives, so records signed with the swapped key are still refused.
        val (a, b, c) = group()
        a.drop(c.id)
        c.sync()
        val pins = c.state.recordSigners
        assertTrue(a.id in pins && b.id in pins, pins.toString())
        val gk = SyncFixtures.epochKey("1")
        val forger = DeviceIdentity.generate(random = DetRand("forger"))
        val forgedKey = Base64Std.encode(forger.signingPublicKey)
        val ring = Keyring.parse(a.folder.files[KEYRING_PATH]!!)
        val body = LinkedHashMap((ring as JsonValue.Obj).fields)
        body["members"] = JsonValue.Arr(
            (body["members"] as JsonValue.Arr).items.map { m ->
                val f = LinkedHashMap((m as JsonValue.Obj).fields)
                if (f["device_id"] == JsonValue.Str(b.id)) {
                    val proof = Keyring.proofMessage(gk.groupId, b.id, (f["exchange_public"] as JsonValue.Str).v, forgedKey)
                    f["signing_public"] = JsonValue.Str(forgedKey)
                    f["signing_proof"] = JsonValue.Str(Base64Std.encode(forger.sign(proof)))
                }
                JsonValue.Obj(f)
            },
        )
        a.folder.files[KEYRING_PATH] = CanonicalJson.encode(Keyring.finish(body, gk), Dialect.UTF8)
        c.fs.join(c.store, "PC C again", DetRand("rejoin-c"), FixedClock(T0 + 4000)) { SyncFixtures.pwKey("1") }
        assertEquals(pins, c.state.recordSigners)
        c.sync()
        assertEquals(pins[b.id], c.state.recordSigners[b.id])
        assertFalse(b.id in RemovalRecords.trustedSigners(c.state))
        val asB = DeviceIdentity(b.id, forger.signingPrivateKey, forger.exchangePrivateKey)
        a.folder.files[recordPath(a.id)] = RemovalRecords.make(asB, RemovalRecords.DROP, GROUP_ID, a.id, 1, T0 + 5000)
        c.sync()
        assertFalse(a.id in RemovalRecords.removedDeviceIds(c.state))
        assertTrue(a.id in c.state.members)
    }

    @Test fun a_record_learned_before_the_keyring_is_neither_added_nor_dropped() {
        val (a, b, c) = group()
        val cId = c.id
        val (st, new) = RemovalRecords.apply(b.state, listOf(a.record(cId)))
        assertEquals(1, new.size)
        b.store.snapshot = b.store.snapshot.copy(sync = st)
        assertTrue(cId in ringMembers(a.folder)) // keyring not rewritten yet
        val report = b.sync()
        assertFalse("member-added" in kinds(report) || "member-dropped" in kinds(report), report.issues.toString())
        assertFalse(cId in b.state.members)
        assertFalse(cId in b.state.unackedMembers)
        val ring = Keyring.parse(a.folder.files[KEYRING_PATH]!!)
        a.folder.files[KEYRING_PATH] = CanonicalJson.encode(Keyring.dropMembers(ring, SyncFixtures.epochKey("1"), a.identity, listOf(cId)), Dialect.UTF8)
        assertFalse("member-dropped" in kinds(b.sync()))
    }

    @Test fun unacked_members_skip_removed_ids() {
        val (a, b, c) = group()
        val st0 = b.state.copy(members = b.state.members.filter { it != c.id })
        val st = RemovalRecords.apply(st0, listOf(a.record(c.id))).state
        assertEquals(emptyList(), FolderSync.unackedMembers(st, setOf(a.id, b.id, c.id)))
    }

    @Test fun mutual_folder_records_remove_both_whatever_the_order() {
        // Fix wave R4: no sort on issued_at; a mirror pair is a conflict and both devices are out, on every device.
        val (a, b, c) = group()
        a.folder.files[recordPath(a.id)] = b.record(a.id, now = T0 + 2005)
        a.folder.files[recordPath(b.id)] = a.record(b.id, now = T0 + 2000)
        val report = c.sync()
        assertEquals(setOf(a.id, b.id), RemovalRecords.removedDeviceIds(c.state))
        assertTrue(("removal-conflict" to listOf(a.id, b.id).sorted().joinToString(": ")) in pairs(report), report.issues.toString())
        assertFalse("removal-conflict" in kinds(c.sync())) // reported in the run where it is new
    }

    @Test fun folder_reads_take_only_named_bounded_records_and_report_the_rest() {
        // Fix wave R3: only `<valid id>.lgkrec` naming that device, at most MAX_RECORD_FILES, MAX_RECORD_BYTES each.
        val (a, b, c) = group()
        b.folder.files[recordPath("dev-big")] = ByteArray(RemovalRecords.MAX_RECORD_BYTES + 1) { 'x'.code.toByte() }
        b.folder.files[recordPath("dev-garbage")] = "{}".toByteArray()
        b.folder.files[recordPath("dev-other")] = a.record(c.id) // names another device than its file
        b.folder.files["$removedDir/bad name${RemovalRecords.SUFFIX}"] = a.record("dev-x")
        assertEquals(0 to 4, b.fs.readRemovalRecords().let { it.first.size to it.second })
        val report = b.sync()
        assertTrue(("removal-records-unreadable" to "4 file(s)") in pairs(report), report.issues.toString())
        assertFalse(c.id in RemovalRecords.removedDeviceIds(b.state))
        for (k in b.folder.files.keys.filter { it.startsWith(removedDir) }) b.folder.files.remove(k)
        for (i in 0 until FolderSync.MAX_RECORD_FILES + 3) {
            val dev = "dev-%04d".format(i)
            b.folder.files[recordPath(dev)] = a.record(dev)
        }
        val (records, unreadable) = b.fs.readRemovalRecords()
        assertEquals(FolderSync.MAX_RECORD_FILES, records.size)
        assertEquals(3, unreadable)
    }

    @Test fun a_drop_over_the_per_signer_quota_stops_before_any_write() {
        val (a, _, c) = group()
        val mine = (0 until RemovalRecords.MAX_PER_SIGNER).map { a.record("dev-%03d".format(it)) }
        a.store.snapshot = a.store.snapshot.copy(sync = a.state.copy(removals = mine.map { stored(it) }))
        val before = a.folder.image()
        assertEquals("removal-records-full", assertFailsWith<FolderSyncException> { a.drop(c.id, run = false) }.reason)
        assertFalse(recordPath(c.id) in a.folder.files)
        assertContentEquals(before[KEYRING_PATH]!!.toByteArray(), a.folder.files[KEYRING_PATH])
        assertTrue(c.id in a.state.members)
    }

    @Test fun a_drop_skips_a_device_a_record_already_removed() {
        val (a, b, c) = group()
        // A learned B's removal of C (over Wi-Fi, say) before the keyring changed.
        a.store.snapshot = a.store.snapshot.copy(sync = a.state.copy(removals = listOf(stored(b.record(c.id)))))
        a.drop(c.id, run = false)
        assertFalse(recordPath(c.id) in a.folder.files) // no second record for C
        assertFalse(c.id in ringMembers(a.folder))
        assertEquals(b.id, RemovalRecords.records(a.state).single { it.deviceId == c.id }.signer)
    }

    @Test fun a_keyring_changed_after_the_records_still_applies_the_removal() {
        // Security review M4: the records are out, so the removal took effect everywhere; no "failed" here.
        val (a, b, c) = group()
        val other = b.folder.files[KEYRING_PATH]!!
        a.folder.afterWrite = { path ->
            if (path.endsWith(RemovalRecords.SUFFIX)) {
                a.folder.afterWrite = null
                // Another device rewrote the keyring meanwhile (same content in another byte form is enough).
                a.folder.files[KEYRING_PATH] = other + " ".toByteArray()
            }
        }
        a.drop(c.id, run = false)
        assertTrue(recordPath(c.id) in a.folder.files)
        assertEquals(setOf(c.id), RemovalRecords.removedDeviceIds(a.state))
        assertFalse(c.id in a.state.members)
        assertTrue(c.id in ringMembers(a.folder)) // the keyring was not rewritten
    }

    @Test fun republish_rewrites_an_overwritten_own_record() {
        // Fix wave R3: the remover compares bytes, so a file overwritten with anything else is written back.
        val (a, b, c) = group()
        a.drop(c.id)
        val expected = a.folder.files[recordPath(c.id)]!!
        a.folder.files[recordPath(c.id)] = "garbage".toByteArray()
        a.sync()
        assertContentEquals(expected, a.folder.files[recordPath(c.id)])
        // A record of the same device by another trusted, not removed device is left alone.
        val byB = b.record(c.id, now = T0 + 3000)
        a.folder.files[recordPath(c.id)] = byB
        a.sync()
        assertContentEquals(byB, a.folder.files[recordPath(c.id)])
    }

    @Test fun a_keyring_rewritten_without_its_record_is_repaired_by_the_remover() {
        val (a, b, c) = group()
        val cId = c.id
        a.drop(cId, run = false)
        val expected = a.folder.files.remove(recordPath(cId))!!
        assertTrue(("member-dropped" to cId) in pairs(b.sync()))
        a.sync()
        assertContentEquals(expected, a.folder.files[recordPath(cId)])
        assertFalse("member-dropped" in kinds(b.sync()))
        assertFalse(cId in b.state.members)
    }

    @Test fun a_record_write_failure_leaves_the_keyring_alone() {
        val (a, _, c) = group()
        val before = a.folder.files[KEYRING_PATH]!!
        a.folder.failWritesContaining = RemovalRecords.SUFFIX
        assertEquals("write-failed", assertFailsWith<FolderSyncException> { a.drop(c.id) }.reason)
        assertContentEquals(before, a.folder.files[KEYRING_PATH])
        assertEquals(emptyList(), a.state.removals)
        assertTrue(c.id in a.state.members)
        assertTrue(c.ownFile in a.folder.files)
    }

    @Test fun a_wifi_only_peer_gets_only_its_record() {
        val (a, b, _) = group()
        val e = DeviceIdentity("e5555555-0000-4000-8000-00000000000e", ByteArray(32) { 5 }, ByteArray(32) { 6 })
        val peer = app.localgatekeys.core.lan.LanPeer(e.deviceId, GROUP_ID, signingPublic = e.signingPublicKey, exchangePublic = e.exchangePublicKey)
        a.store.snapshot = a.store.snapshot.copy(sync = a.state.copy(lanPeers = listOf(peer)))
        val ring = a.folder.files[KEYRING_PATH]!!
        a.drop(e.deviceId)
        assertContentEquals(ring, a.folder.files[KEYRING_PATH])
        assertTrue(recordPath(e.deviceId) in a.folder.files)
        assertTrue(a.state.lanPeers.single().revoked)
        assertNull(RemovalRecords.removedBy(a.state))
        b.sync()
        assertEquals(setOf(e.deviceId), RemovalRecords.removedDeviceIds(b.state))
    }
}
