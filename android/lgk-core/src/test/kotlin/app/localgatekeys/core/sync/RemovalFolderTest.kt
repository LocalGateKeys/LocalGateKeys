package app.localgatekeys.core.sync

import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.keyring.Keyring
import app.localgatekeys.core.keyring.KeyringRotate
import app.localgatekeys.core.lan.DeviceIdentity
import app.localgatekeys.core.lan.LanPeer
import app.localgatekeys.core.lan.PinnedPeer
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.primitives.Ed25519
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
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Removing a device from a cloud-folder group, as the desktop tests it (`tests/test_sync_removal.py` and the removal
 * cases of `tests/test_sync_folder_transport.py`): rotation, the signed notice, the watch file, competing rotations.
 */
class RemovalFolderTest {
    private val pw2 = "violet tram sundial 1987 pebble"
    private val pw3 = "third long sync phrase 99#"

    /** A cheap stand-in for Argon2id (the rotation writes the production parameters, only the key differs). */
    private val cheap = KeyringRotate.KeyDerivation { pw, salt ->
        MessageDigest.getInstance("SHA-256").digest(pw.toByteArray(Charsets.UTF_8) + salt)
    }

    private class MemoryWatch(override val folder: String) : RemovalWatchStore {
        var data: ByteArray? = null
        override fun read(): ByteArray? = data
        override fun write(data: ByteArray) {
            this.data = data.copyOf()
        }
        override fun delete() {
            data = null
        }
        fun watch(): RemovalWatch? = Removal.parseWatch(data)
    }

    private inner class Dev(val name: String, val folder: MemoryFolder, paired: PinnedPeer? = null) {
        val identity: DeviceIdentity = SyncFixtures.identity(name)
        val id: String get() = identity.deviceId
        val install = "install-$name"
        val watch = MemoryWatch("content://tree/$name")
        val fs = FolderSync(folder, install, removalWatch = watch, pairedPeer = paired)
        val store = MemoryStore(
            StoreSnapshot(
                sync = SyncGroupState(
                    groupId = GROUP_ID, epoch = 1, key = SyncFixtures.epochKey("1").key, identity = identity, installId = install,
                    membersEpoch = 1, members = listOf(SyncFixtures.identity("A"), SyncFixtures.identity("B"), SyncFixtures.identity("C"))
                        .map { it.deviceId }.sorted(),
                    keyring = Vectors.sync("keyring_epoch1.json").readBytes(),
                ),
            ),
        )
        private var runs = 0
        val state: SyncGroupState get() = store.snapshot.sync!!
        fun sync(): RunReport = fs.runOnce(store, DetRand("run|$name|${runs++}"), FixedClock(T0 + 1000 + runs))
        fun rotate(newPassword: String, remove: List<String> = emptyList(), keep: List<String>? = null): RunReport =
            fs.rotate(store, newPassword, remove, keep, DetRand("rotate|$name|${runs++}"), FixedClock(T0 + 2000), { true }, cheap)
    }

    private fun kinds(r: RunReport) = r.issues.map { it.kind }

    private fun noticePath(id: String) = "LocalGateKeys Sync/removed/$id.lgkremoved"

    private fun ringMembers(folder: MemoryFolder): Set<String> =
        FolderSync.memberIds(Keyring.parse(folder.files[KEYRING_PATH]!!))

    private fun group(): Triple<Dev, Dev, Dev> {
        val folder = MemoryFolder()
        folder.files[KEYRING_PATH] = Vectors.sync("keyring_epoch1.json").readBytes()
        val devs = Triple(Dev("A", folder), Dev("B", folder), Dev("C", folder))
        for (d in devs.toList()) assertEquals(emptyList(), kinds(d.sync()), d.name)
        for (d in devs.toList()) assertEquals(emptyList(), kinds(d.sync()), d.name)
        return devs
    }

    @Test fun every_run_keeps_a_watch_of_the_trusted_signers() {
        val (a, b, c) = group()
        val w = c.watch.watch()!!
        assertEquals(c.id, w.deviceId)
        assertEquals(1, w.epoch)
        assertEquals(c.install, w.installId)
        assertEquals("content://tree/C", w.folder)
        assertEquals(setOf(a.id, b.id), w.signers.keys)
        assertEquals(Base64Std.encode(a.identity.signingPublicKey), w.signers[a.id])
    }

    @Test fun rotation_writes_a_notice_signed_by_the_remover() {
        val (a, b, c) = group()
        val report = a.rotate(pw2, remove = listOf(c.id))
        assertEquals(2, a.state.epoch)
        assertFalse(c.id in ringMembers(a.folder))
        assertFalse(SyncFixtures.devPath(c.id) in a.folder.files)
        val raw = a.folder.files[noticePath(c.id)]!!
        val (notice, message, sig) = Removal.parseNotice(raw)
        assertEquals(RemovalNotice(GROUP_ID, c.id, 2, a.id, T0 + 2000), notice)
        assertTrue(Ed25519.verify(sig, message, a.identity.signingPublicKey))
        assertTrue(message.toString(Charsets.UTF_8).startsWith("localgatekeys|sync|removal-notice|v1|"))
        assertFalse(noticePath(b.id) in a.folder.files) // kept members get no notice
        assertFalse("removal-notice" in kinds(report))
        // The keyring is written before the notice.
        val writes = a.folder.writes
        assertTrue(writes.lastIndexOf(KEYRING_PATH) < writes.indexOf(noticePath(c.id)))
    }

    @Test fun removed_device_reports_the_verified_notice() {
        val (a, b, c) = group()
        a.rotate(pw2, remove = listOf(c.id))
        val stored = c.store.snapshot
        val report = c.sync()
        assertEquals(listOf("rejoin-required", "removal-notice"), kinds(report))
        assertEquals(a.id, report.issues.last().detail)
        assertEquals(stored, c.store.snapshot) // nothing committed
        // The app's locked check reads the watch file and finds the same notice.
        val w = c.watch.watch()!!
        assertEquals(c.id, assertNotNull(Removal.check(w, c.install, c.folder)).deviceId)
        assertNull(Removal.check(w, "another-phone", c.folder))
    }

    @Test fun kept_member_never_sees_a_notice() {
        val (a, b, c) = group()
        a.rotate(pw2, remove = listOf(c.id))
        val report = b.sync()
        assertFalse("removal-notice" in kinds(report))
        assertEquals(2, b.state.epoch)
        assertNull(Removal.check(b.watch.watch()!!, b.install, b.folder))
        assertEquals(2, b.watch.watch()!!.epoch)
        assertEquals(setOf(a.id), b.watch.watch()!!.signers.keys)
    }

    @Test fun a_member_removed_by_another_devices_rotation_leaves_the_wifi_peer_list() {
        val (a, b, c) = group()
        // B paired C (and another device) over Wi-Fi.
        val wifiC = LanPeer(c.id, GROUP_ID, signingPublic = c.identity.signingPublicKey, exchangePublic = ByteArray(32) { 2 })
        val other = LanPeer("wifi-1", GROUP_ID, signingPublic = ByteArray(32) { 3 }, exchangePublic = ByteArray(32) { 4 })
        val snap = b.store.load()
        b.store.commit(StoreChange(snap.revision, snap.records, snap.meta, b.state.copy(lanPeers = listOf(wifiC, other))))
        a.rotate(pw2, remove = listOf(c.id))
        assertFalse("removal-notice" in kinds(b.sync()))
        assertEquals(2, b.state.epoch)
        // Desktop `run_once`: the removed member is no longer a trusted Wi-Fi peer; the Wi-Fi-only one stays. Removal v2:
        // the rotation's `lost` record reaches B first, so C's entry stays listed as revoked (its id never comes back).
        assertEquals(listOf(c.id to true, "wifi-1" to false), b.state.lanPeers.map { it.deviceId to it.revoked })
        assertTrue(c.id in RemovalRecords.removedDeviceIds(b.state))
    }

    @Test fun unconfirmed_members_lose_the_key_but_get_no_notice() {
        val (a, b, c) = group()
        a.rotate(pw2, keep = listOf(b.id))
        assertFalse(c.id in ringMembers(a.folder))
        assertFalse(noticePath(c.id) in a.folder.files)
        assertFalse("removal-notice" in kinds(c.sync()))
    }

    @Test fun existing_issue_kinds_alone_never_report_a_notice() {
        val (a, b, c) = group()
        a.rotate(pw2, remove = listOf(c.id))
        a.folder.files.remove(noticePath(c.id))
        assertEquals(listOf("rejoin-required"), kinds(c.sync()))
    }

    private fun forge(folder: MemoryFolder, c: Dev, seed: ByteArray, signer: String, epoch: Long = 2) {
        folder.files[noticePath(c.id)] = Removal.makeNotice(GROUP_ID, c.id, epoch, signer, T0) { Ed25519.sign(seed, it) }
    }

    @Test fun notice_signed_by_an_unknown_key_is_ignored() {
        val (a, b, c) = group()
        a.rotate(pw2, remove = listOf(c.id))
        forge(a.folder, c, ByteArray(32) { 7 }, a.id) // right signer id, wrong key
        assertEquals(listOf("rejoin-required"), kinds(c.sync()))
        forge(a.folder, c, ByteArray(32) { 7 }, "stranger")
        assertEquals(listOf("rejoin-required"), kinds(c.sync()))
    }

    @Test fun notice_without_a_keyring_that_drops_the_device_is_ignored() {
        val (a, b, c) = group()
        val seedA = Base64Std.decodeStrict(signingSeed("A"))
        forge(a.folder, c, seedA, a.id)
        assertFalse("removal-notice" in kinds(c.sync()))
        assertNull(Removal.check(c.watch.watch()!!, c.install, c.folder))
    }

    @Test fun leaving_forgets_the_watch_file() {
        val (a, b, c) = group()
        assertNotNull(c.watch.data)
        val snap = c.store.snapshot
        c.store.commit(StoreChange(snap.revision, snap.records, snap.meta, null))
        assertEquals(listOf("not-joined"), kinds(c.sync()))
        assertNull(c.watch.data)
    }

    @Test fun removed_device_cannot_read_after_rotation() {
        val (a, b, c) = group()
        val oldKey = SyncFixtures.epochKey("1")
        a.rotate(pw2, remove = listOf(c.id))
        a.sync()
        val raw = a.folder.files[SyncFixtures.devPath(a.id)]!!
        // The new view opens with the new key ...
        val newKey = app.localgatekeys.core.group.GroupKey(GROUP_ID, 2, a.state.key)
        app.localgatekeys.core.group.ViewFile.decode(raw, newKey, a.id)
        // ... and the removed device's old key, even claiming the new epoch, cannot decrypt it.
        val forged = app.localgatekeys.core.group.GroupKey(GROUP_ID, 2, oldKey.key)
        val e = runCatching { app.localgatekeys.core.group.ViewFile.decode(raw, forged, a.id) }.exceptionOrNull()
        assertEquals("auth-failed", (e as? app.localgatekeys.core.group.SyncFormatException)?.reason)
        // And under its own epoch the header check refuses it.
        val e1 = runCatching { app.localgatekeys.core.group.ViewFile.decode(raw, oldKey, a.id) }.exceptionOrNull()
        assertEquals("epoch-mismatch", (e1 as? app.localgatekeys.core.group.SyncFormatException)?.reason)
    }

    @Test fun missed_rotations_require_rejoin() {
        val (a, b, c) = group()
        a.rotate(pw2)
        a.rotate(pw3)
        assertEquals(3, a.state.epoch)
        val before = b.store.snapshot
        assertEquals(listOf("rejoin-required"), kinds(b.sync()))
        assertEquals(before, b.store.snapshot)
    }

    @Test fun password_change_writes_no_notice_and_keeps_everyone() {
        val (a, b, c) = group()
        a.rotate(pw2)
        assertEquals(setOf(a.id, b.id, c.id), ringMembers(a.folder))
        // Only the rotation note of the new epoch (no removal record).
        assertEquals(listOf("LocalGateKeys Sync/removed/epoch-2.lgkrot"),
            a.folder.files.keys.filter { it.startsWith("LocalGateKeys Sync/removed/") })
        assertEquals(emptyList(), kinds(b.sync()).filter { it != "epoch-mismatch" })
        assertEquals(2, b.state.epoch)
    }

    @Test fun competing_rotations_stop_with_rotation_conflict() {
        val (a, b, c) = group()
        val epoch1 = a.folder.files[KEYRING_PATH]!!
        a.rotate(pw2)
        val ringA = a.folder.files[KEYRING_PATH]!!
        a.folder.files[KEYRING_PATH] = epoch1 // B works from a stale copy of epoch 1 and rotates too
        b.rotate(pw3)
        val ringB = a.folder.files[KEYRING_PATH]!!
        val report = a.sync()
        assertEquals(listOf("rotation-conflict"), kinds(report))
        assertFalse(report.wrote)
        assertContentEquals(ringB, a.folder.files[KEYRING_PATH])
        a.folder.files[KEYRING_PATH] = ringA
        assertEquals(listOf("rotation-conflict"), kinds(b.sync()))
        assertContentEquals(ringA, a.folder.files[KEYRING_PATH])
    }

    @Test fun device_removed_in_overlapping_rotation_does_not_restore_itself() {
        val (a, b, c) = group()
        val epoch1 = a.folder.files[KEYRING_PATH]!!
        a.rotate(pw2)
        c.sync()
        assertEquals(2, c.state.epoch) // C adopts A's keyring (C still a member)
        a.folder.files[KEYRING_PATH] = epoch1 // B works from a stale copy of epoch 1 and removes C
        b.rotate(pw3, remove = listOf(c.id))
        val ringB = a.folder.files[KEYRING_PATH]!!
        assertFalse(c.id in ringMembers(a.folder))
        val report = c.sync()
        // B's notice is at epoch 2, which C already trusts: not a proof (stale), so no removal-notice.
        assertEquals(listOf("removed-or-conflict"), kinds(report))
        assertFalse(report.wrote)
        assertContentEquals(ringB, a.folder.files[KEYRING_PATH])
        assertEquals(listOf("rotation-conflict"), kinds(a.sync()))
        assertContentEquals(ringB, a.folder.files[KEYRING_PATH])
    }

    @Test fun winner_rotating_again_after_conflict_does_not_ping_pong() {
        val (a, b, c) = group()
        val epoch1 = a.folder.files[KEYRING_PATH]!!
        a.rotate(pw2)
        a.folder.files[KEYRING_PATH] = epoch1
        b.rotate(pw3)
        assertEquals(listOf("rotation-conflict"), kinds(a.sync()))
        b.rotate(pw2)
        val ringB3 = a.folder.files[KEYRING_PATH]!!
        assertEquals(3L, (Keyring.obj(Keyring.parse(ringB3))["epoch"] as JsonValue.Int).v)
        repeat(3) {
            val r = a.sync()
            assertEquals(listOf("rotation-conflict"), kinds(r))
            assertFalse(r.wrote)
            assertContentEquals(ringB3, a.folder.files[KEYRING_PATH])
            assertFalse("keyring-restored" in kinds(b.sync()))
        }
        assertEquals(2, a.state.epoch)
    }

    @Test fun rotating_from_a_stale_epoch_is_refused_and_untouched() {
        val (a, b, c) = group()
        val epoch1 = a.folder.files[KEYRING_PATH]!!
        b.rotate(pw2) // B rotated after A last read: A's state is epoch 1, folder at 2
        val ringB = a.folder.files[KEYRING_PATH]!!
        val r = runCatching { a.rotate(pw3, remove = listOf(c.id)) }.exceptionOrNull()
        assertEquals("stale-trust", (r as FolderSyncException).reason)
        // The run before the rotation adopted B's rotation (a normal sync); nothing was rotated or dropped.
        assertEquals(2, a.state.epoch)
        assertContentEquals(ringB, a.folder.files[KEYRING_PATH])
        assertFalse(noticePath(c.id) in a.folder.files)
        assertTrue(SyncFixtures.devPath(c.id) in a.folder.files)
        assertFalse(epoch1.contentEquals(a.folder.files[KEYRING_PATH]))
    }

    private fun addNote(d: Dev, id: String, title: String) {
        val snap = d.store.load()
        d.store.commit(StoreChange(snap.revision, snap.records + (id to CollectionCatalogTest.item(id, title = title)), snap.meta, snap.sync))
    }

    /** Desktop `test_removed_device_edits_written_before_removal_reach_the_group`. */
    @Test fun removed_devices_last_edits_are_merged_before_their_files_go() {
        val (a, b, c) = group()
        val note = "0b0b0b0b-0000-4000-8000-000000000001"
        addNote(b, note, "only on B")
        b.sync() // B's file is the only copy of the new item; A has not run since
        assertNull(a.store.snapshot.records[note])
        a.rotate(pw2, remove = listOf(b.id))
        assertFalse(SyncFixtures.devPath(b.id) in a.folder.files) // the removed device's file is still deleted
        assertNotNull(a.store.snapshot.records[note])
        val report = c.sync()
        assertFalse("rejoin-required" in kinds(report), report.issues.toString())
        assertEquals(2, c.state.epoch)
        assertNotNull(c.store.snapshot.records[note])
    }

    /** Desktop `test_unconfirmed_device_dropped_by_a_password_change_is_merged_first`. */
    @Test fun a_member_dropped_by_keep_is_merged_before_its_file_goes() {
        val (a, b, c) = group()
        val note = "0c0c0c0c-0000-4000-8000-000000000001"
        addNote(c, note, "only on C")
        c.sync()
        // The user confirmed only B: C loses the key.
        a.rotate(pw2, keep = listOf(b.id))
        assertFalse(c.id in a.state.members)
        assertNotNull(a.store.snapshot.records[note])
        b.sync()
        assertNotNull(b.store.snapshot.records[note])
    }

    /** Desktop `test_removing_a_member_deletes_its_second_kind_files`: the first-kind files stay, as before. */
    @Test fun removing_a_device_deletes_its_second_kind_capability_files() {
        val (a, b, c) = group()
        val gk = SyncFixtures.epochKey("1")
        val features = listOf(FeatureCapability.Feature.DOCUMENTS, FeatureCapability.Feature.COLLECTIONS, FeatureCapability.Feature.ICONS)
        for (d in listOf(b, c)) {
            for (f in features) {
                val (raw, sig) = FeatureCapability.encodeV2(gk, d.identity, f, FixedClock(T0), DetRand("v2|${d.name}|$f"))
                a.folder.files[FolderLayout.capabilityV2File(d.id, f)!!] = raw
                a.folder.files[FolderLayout.capabilityV2SignatureFile(d.id, f)!!] = sig
                val (raw1, sig1) = FeatureCapability.encode(gk, d.identity, f, FixedClock(T0), DetRand("v1|${d.name}|$f"))
                a.folder.files[FolderLayout.capabilityFile(d.id, f)!!] = raw1
                a.folder.files[FolderLayout.capabilitySignatureFile(d.id, f)!!] = sig1
            }
        }
        a.rotate(pw2, remove = listOf(b.id))
        for (f in features) {
            assertNull(a.folder.files[FolderLayout.capabilityV2File(b.id, f)!!], "$f")
            assertNull(a.folder.files[FolderLayout.capabilityV2SignatureFile(b.id, f)!!], "$f")
            assertNotNull(a.folder.files[FolderLayout.capabilityFile(b.id, f)!!], "$f first kind left as before")
            assertNotNull(a.folder.files[FolderLayout.capabilityV2File(c.id, f)!!], "$f kept member")
        }
    }

    @Test fun rotation_refusals_leave_store_and_folder_untouched() {
        val (a, b, c) = group()
        val image = a.folder.image()
        val before = a.store.snapshot
        fun reason(f: () -> Any?) = (runCatching { f() }.exceptionOrNull() as? FolderSyncException)?.reason
        assertEquals("cannot-remove-self", reason { a.rotate(pw2, remove = listOf(a.id)) })
        assertEquals("not-member", reason { a.rotate(pw2, remove = listOf("bad/id")) })
        assertEquals("weak-password", reason { a.fs.rotate(a.store, "short", emptyList(), null, DetRand("w"), FixedClock(T0), { false }) })
        assertEquals(image, a.folder.image())
        assertEquals(before, a.store.snapshot)
    }

    /** A well-formed id that is not in the group is only known after the run, so the run's own changes stay. */
    @Test fun removing_an_unknown_device_is_refused_after_the_run_and_rotates_nothing() {
        val (a, b, c) = group()
        val ring = a.folder.files[KEYRING_PATH]!!.copyOf()
        val error = runCatching { a.rotate(pw2, remove = listOf("d4444444-0000-4000-8000-00000000000d")) }.exceptionOrNull()
        assertEquals("not-member", (error as? FolderSyncException)?.reason)
        assertEquals(1, a.state.epoch)
        assertTrue(ring.contentEquals(a.folder.files[KEYRING_PATH]!!))
        assertEquals(setOf(a.id, b.id, c.id), ringMembers(a.folder).toSet())
    }

    @Test fun members_added_elsewhere_stay_unconfirmed_until_acknowledged() {
        val (a, b, c) = group()
        // D joins with the sync password (someone holding it).
        val d = DeviceIdentity.generate(SyncFixtures.PHONE, DetRand("identity|D"))
        val ring = Keyring.parse(a.folder.files[KEYRING_PATH]!!)
        val (joined, _) = Keyring.join(ring, SyncFixtures.pwKey("1"), d, "Stranger", DetRand("join|D"), FixedClock(T0 + 1500))
        a.folder.files[KEYRING_PATH] = CanonicalJson.encode(joined, Dialect.UTF8)
        a.sync()
        assertEquals(listOf(d.deviceId), a.state.unackedMembers)
        assertFalse(d.deviceId in a.watch.watch()!!.signers) // an unconfirmed member cannot sign a notice
        // A rotation without a keep list drops D, with no notice.
        a.rotate(pw2)
        assertFalse(d.deviceId in ringMembers(a.folder))
        assertFalse(noticePath(d.deviceId) in a.folder.files)
        assertEquals(emptyList(), a.state.unackedMembers)
    }

    @Test fun acknowledged_members_keep_the_key() {
        val (a, b, c) = group()
        val d = DeviceIdentity.generate(SyncFixtures.PHONE, DetRand("identity|D"))
        val ring = Keyring.parse(a.folder.files[KEYRING_PATH]!!)
        val (joined, _) = Keyring.join(ring, SyncFixtures.pwKey("1"), d, "My tablet", DetRand("join|D"), FixedClock(T0 + 1500))
        a.folder.files[KEYRING_PATH] = CanonicalJson.encode(joined, Dialect.UTF8)
        a.sync()
        assertEquals(0, a.fs.acknowledgeMembers(a.store, listOf("someone-else")))
        assertEquals(1, a.fs.acknowledgeMembers(a.store, listOf(d.deviceId)))
        assertEquals(emptyList(), a.state.unackedMembers)
        a.sync()
        assertEquals(emptyList(), a.state.unackedMembers)
        assertTrue(d.deviceId in a.watch.watch()!!.signers)
        a.rotate(pw2)
        assertTrue(d.deviceId in ringMembers(a.folder))
    }

    @Test fun stored_signer_keys_stay_pinned() {
        val (a, b, c) = group()
        val stored = c.watch.watch()!!
        val other = Base64Std.encode(Ed25519.publicKey(ByteArray(32) { 9 }))
        val swapped = stored.copy(signers = stored.signers + (a.id to other))
        assertEquals(stored.signers[a.id], Removal.pinned(swapped, stored).signers[a.id])
        val dropped = stored.copy(signers = mapOf(b.id to stored.signers[b.id]!!))
        assertEquals(setOf(b.id), Removal.pinned(dropped, stored).signers.keys)
        // Through the store, as a folder run refreshes it: the swapped key never replaces the pinned one.
        Removal.refresh(c.watch, swapped)
        assertEquals(stored.signers[a.id], c.watch.watch()!!.signers[a.id])
        // A later normal run keeps it too.
        c.sync()
        assertEquals(stored.signers[a.id], c.watch.watch()!!.signers[a.id])
    }

    // ---- fix wave: rotation note, Wi-Fi-only peers, cloud lag (R1, R3 round 3/4, R5, R7 I1) ----

    private fun notePath(epoch: Long) = RotationNote.path(epoch)
    private fun recordPath(id: String) = "LocalGateKeys Sync/removed/$id${RemovalRecords.SUFFIX}"
    private fun setState(d: Dev, s: SyncGroupState) {
        val snap = d.store.load()
        d.store.commit(StoreChange(snap.revision, snap.records, snap.meta, s))
    }

    @Test fun rotation_writes_the_note_before_the_keyring_and_binds_it() {
        val (a, b, c) = group()
        a.rotate(pw2, remove = listOf(c.id))
        val writes = a.folder.writes
        assertTrue(writes.indexOf(notePath(2)) in 0 until writes.lastIndexOf(KEYRING_PATH), writes.toString())
        val note = RotationNote.verify(a.folder.files[notePath(2)]!!, a.state.groupKey())
        assertEquals(listOf(c.id), note.removed)
        assertContentEquals(note.raw, a.state.rotationNote)
        assertTrue(a.state.noteBound)
        b.sync()
        assertEquals(2, b.state.epoch)
        assertContentEquals(note.raw, b.state.rotationNote)
        assertTrue(b.state.noteBound) // taken in the run that adopted epoch 2
        b.sync()
        assertTrue(b.state.noteBound) // the same note at the same epoch stays bound
    }

    @Test fun a_wifi_only_peer_in_a_rotation_is_dropped_from_the_wifi_list_only() {
        // Final review I1: a Wi-Fi-only id must not reach the keyring rotation (it would refuse with not-member).
        val (a, b, c) = group()
        val wifi = LanPeer("wifi-1", GROUP_ID, signingPublic = ByteArray(32) { 3 }, exchangePublic = ByteArray(32) { 4 })
        setState(a, a.state.copy(lanPeers = listOf(wifi)))
        a.rotate(pw2, remove = listOf(c.id, "wifi-1"))
        assertEquals(2, a.state.epoch)
        assertEquals(setOf(a.id, b.id), ringMembers(a.folder))
        assertTrue(a.state.lanPeers.none { it.deviceId == "wifi-1" })
        assertEquals(setOf(c.id, "wifi-1"), RemovalRecords.removedDeviceIds(a.state))
        assertTrue(recordPath("wifi-1") in a.folder.files && recordPath(c.id) in a.folder.files)
        assertEquals(listOf(c.id, "wifi-1").sorted(), RotationNote.verify(a.folder.files[notePath(2)]!!, a.state.groupKey()).removed)
    }

    @Test fun a_lost_rotation_after_the_retaliation_leaves_both_out() {
        // Round 5 consequence (desktop test of the same name): C accepted the lost B's "B removes A" before A's rotation,
        // so A is removed on C and A's note has no authority there: the round 2 result, both out (fail closed).
        val (a, b, c) = group()
        val retaliation = RemovalRecords.make(b.identity, RemovalRecords.DROP, GROUP_ID, a.id, 1, T0 + 1500)
        setState(c, RemovalRecords.apply(c.state, listOf(retaliation)).state)
        assertEquals(setOf(a.id), RemovalRecords.removedDeviceIds(c.state))
        a.rotate(pw2, remove = listOf(b.id))
        c.folder.files[recordPath(a.id)] = retaliation // B's, still in the folder
        val report = c.sync()
        assertEquals(2, c.state.epoch)
        assertFalse("removal-voided" in kinds(report), report.issues.toString())
        assertFalse(c.state.noteBound)
        assertTrue(setOf(a.id, b.id).all { it in RemovalRecords.removedDeviceIds(c.state) })
        // On A (its own note is bound), B's mirror of A's record is refused; A keeps syncing.
        val onA = a.sync()
        assertTrue(("removal-refused" to b.id) in onA.issues.map { it.kind to it.detail }, onA.issues.toString())
        assertFalse("removed-by-device" in kinds(onA))
        assertEquals(setOf(b.id), RemovalRecords.removedDeviceIds(a.state))
        assertEquals(2, a.state.epoch)
        assertTrue(a.state.noteBound)
    }

    @Test fun a_lost_rotation_overrides_the_lost_devices_removal_of_a_third_device() {
        // Re-review rounds 3 and 5: the lost B removed C and only C got it; A's lost rotation (its note, signed by A,
        // lists B; its key file keeps A and C) is authoritative on C: A is a trusted signer there that no record removes.
        val (a, b, c) = group()
        val lost = RemovalRecords.make(b.identity, RemovalRecords.DROP, GROUP_ID, c.id, 1, T0 + 1500)
        setState(c, RemovalRecords.apply(c.state, listOf(lost)).state)
        assertTrue(("removed-by-device" to b.id) in c.sync().issues.map { it.kind to it.detail })
        a.rotate(pw2, remove = listOf(b.id))
        c.folder.files[recordPath(c.id)] = lost // B's, also in the folder
        val report = c.sync()
        assertEquals(2, c.state.epoch)
        assertFalse("removed-by-device" in kinds(report), report.issues.toString())
        assertEquals(setOf(b.id), RemovalRecords.removedDeviceIds(c.state))
        assertTrue(c.id in c.state.members)
        assertTrue(("removal-voided" to "${b.id}: ${c.id}") in report.issues.map { it.kind to it.detail }, report.issues.toString())
        assertTrue(a.state.noteBound && c.state.noteBound) // own rotation; adopted with the key, signer trusted
        assertFalse("removed-by-device" in kinds(c.sync()))
        assertEquals(setOf(b.id), RemovalRecords.removedDeviceIds(c.state))
    }

    @Test fun a_note_planted_at_the_current_epoch_changes_nothing() {
        // Re-review R3-C1: A removed B without a key change; B still holds the key and plants a note at epoch 1 naming A.
        val (a, b, c) = group()
        a.fs.dropMembers(a.store, listOf(b.id), DetRand("drop"), FixedClock(T0 + 2000))
        c.sync()
        assertEquals(setOf(b.id), RemovalRecords.removedDeviceIds(c.state))
        a.folder.files[notePath(1)] = RotationNote.make(SyncFixtures.epochKey("1"), listOf(a.id), b.identity)
        for (d in listOf(a, c)) {
            val report = d.sync()
            assertFalse("removed-by-device" in kinds(report) || "removal-voided" in kinds(report), report.issues.toString())
            assertFalse(d.state.noteBound)
            assertEquals(setOf(b.id), RemovalRecords.removedDeviceIds(d.state))
        }
        // A's next record is still accepted on C: the planted note refuses nothing.
        a.folder.files[recordPath("dev-x")] = RemovalRecords.make(a.identity, RemovalRecords.DROP, GROUP_ID, "dev-x", 1, T0 + 3000)
        c.sync()
        assertTrue("dev-x" in RemovalRecords.removedDeviceIds(c.state))
    }

    @Test fun a_forged_key_change_listing_a_member_it_keeps_has_no_authority() {
        // Re-review R5-M1 and R6-M1 rule 2: A removes B without a new password; B deletes A's record before C reads it,
        // mints the next key file (keeping A in, to stay unnoticed) and writes its own signed note listing A. A genuine
        // rotation never lists a device its key file keeps: no authority on C, A's records count, B ends out.
        val (a, b, c) = group()
        a.fs.dropMembers(a.store, listOf(b.id), DetRand("drop"), FixedClock(T0 + 2000), run = false)
        assertNotNull(a.folder.files.remove(recordPath(b.id))) // B suppresses A's record
        val ring = Keyring.parse(Vectors.sync("keyring_epoch1.json").readBytes()) // B kept the key file from before the drop
        val (newRing, gk) = KeyringRotate.rotate(ring, b.state.groupKey(), b.identity, pw2, emptyList(), DetRand("forge"), { true }, cheap)
        assertTrue(a.id in FolderSync.memberIds(newRing))
        a.folder.files[notePath(gk.epoch)] = RotationNote.make(gk, listOf(a.id), b.identity)
        a.folder.files[KEYRING_PATH] = CanonicalJson.encode(newRing, Dialect.UTF8)
        c.sync()
        assertEquals(gk.epoch, c.state.epoch)
        assertFalse(c.state.noteBound)
        assertNotNull(c.state.rotationNote) // kept: it still gates the Wi-Fi handover
        assertFalse(b.id in RemovalRecords.removedDeviceIds(c.state))
        a.folder.files[recordPath("dev-x")] = RemovalRecords.make(a.identity, RemovalRecords.DROP, GROUP_ID, "dev-x", 2, T0 + 3000)
        val report = c.sync()
        assertTrue("dev-x" in RemovalRecords.removedDeviceIds(c.state))
        assertFalse("removal-refused-note" in kinds(report), report.issues.toString())
        a.sync() // A writes its record back
        assertTrue(recordPath(b.id) in a.folder.files)
        c.sync()
        assertTrue(b.id in RemovalRecords.removedDeviceIds(c.state))
        assertFalse(a.id in RemovalRecords.removedDeviceIds(c.state))
    }

    @Test fun a_lost_wifi_only_device_cannot_end_its_removers_binding() {
        // Re-review R6-M1: A's lost rotation removes the Wi-Fi-only phone L (A's note lists L). L deletes A's record
        // before C reads it, so L is still a trusted Wi-Fi peer on C, and posts "L removes A". L is no member of the key
        // file of the note's epoch: C keeps A's binding and refuses L's record; once A writes its record back L is out.
        val (a, _, c) = group()
        val lost = DeviceIdentity.generate(random = DetRand("lost"))
        val entry = LanPeer(lost.deviceId, GROUP_ID, signingPublic = lost.signingPublicKey, exchangePublic = lost.exchangePublicKey)
        for (d in listOf(a, c)) setState(d, d.state.copy(lanPeers = d.state.lanPeers + entry))
        a.rotate(pw2, remove = listOf(lost.deviceId))
        assertTrue(lost.deviceId in RotationNote.verify(a.folder.files[notePath(2)]!!, a.state.groupKey()).removed)
        assertNotNull(a.folder.files.remove(recordPath(lost.deviceId))) // L suppresses A's record
        c.sync()
        assertEquals(2, c.state.epoch)
        assertTrue(c.state.noteBound)
        assertTrue(lost.deviceId in RemovalRecords.trustedSigners(c.state))
        a.folder.files[recordPath(a.id)] = RemovalRecords.make(lost, RemovalRecords.DROP, GROUP_ID, a.id, 2, T0 + 3000)
        val report = c.sync()
        assertTrue(c.state.noteBound)
        assertFalse(a.id in RemovalRecords.removedDeviceIds(c.state))
        assertTrue(("removal-refused-note" to lost.deviceId) in report.issues.map { it.kind to it.detail }, report.issues.toString())
        a.sync() // A writes its record for L back
        c.sync()
        assertTrue(lost.deviceId in RemovalRecords.removedDeviceIds(c.state))
        assertFalse(a.id in RemovalRecords.removedDeviceIds(c.state))
        assertTrue(c.state.noteBound)
    }

    @Test fun every_honest_rotation_writes_a_note_with_authority() {
        // R6-M1 rule 2 regression: Change sync password (also with a folder member revoked only over Wi-Fi, which the new
        // key file keeps) and a lost removal write notes listing no kept member: bound on the rotator and on the adopter.
        val (a, b, c) = group()
        val entry = LanPeer(b.id, GROUP_ID, signingPublic = b.identity.signingPublicKey, exchangePublic = b.identity.exchangePublicKey, revoked = true)
        setState(a, a.state.copy(lanPeers = listOf(entry))) // revoked over Wi-Fi only
        a.rotate(pw2)
        assertTrue(b.id in ringMembers(a.folder))
        assertFalse(b.id in RotationNote.verify(a.folder.files[notePath(2)]!!, a.state.groupKey()).removed)
        assertTrue(a.state.noteBound)
        c.sync()
        assertEquals(2, c.state.epoch)
        assertTrue(c.state.noteBound)
        a.rotate(pw3, remove = listOf(b.id)) // lost removal
        assertEquals(listOf(b.id), RotationNote.verify(a.folder.files[notePath(3)]!!, a.state.groupKey()).removed)
        assertTrue(a.state.noteBound)
        c.sync()
        assertEquals(3, c.state.epoch)
        assertTrue(c.state.noteBound)
        assertEquals(setOf(b.id), RemovalRecords.removedDeviceIds(c.state))
    }

    @Test fun the_paired_host_signs_a_note_that_binds_from_the_folder_as_over_wifi() {
        // Review M1: the QR-paired host A is not yet confirmed in C's key file. Its rotation note binds on C over Wi-Fi
        // (noteAuthority with paired) and now from the folder too; a folder run without the paired host does not bind.
        val (a, b, c) = group()
        val host = PinnedPeer(a.id, GROUP_ID, a.identity.signingPublicKey, a.identity.exchangePublicKey, null)
        val unconfirmed = c.state.copy(unackedMembers = listOf(a.id))
        val withHost = Dev("C", a.folder, host)
        setState(withHost, unconfirmed)
        setState(c, unconfirmed)
        assertFalse(a.id in RemovalRecords.trustedSigners(unconfirmed))
        assertTrue(a.id in RemovalRecords.trustedSigners(unconfirmed, host))
        a.rotate(pw2, remove = listOf(b.id))
        val note = RotationNote.verify(a.folder.files[notePath(2)]!!, a.state.groupKey())
        val members = ringMembers(a.folder)
        assertTrue(RemovalRecords.noteAuthority(unconfirmed, note, paired = host, members = members)) // as over Wi-Fi
        withHost.sync()
        assertEquals(2, withHost.state.epoch)
        assertTrue(withHost.state.noteBound)
        c.sync()
        assertEquals(2, c.state.epoch)
        assertFalse(c.state.noteBound)
    }

    @Test fun cloud_lag_writes_nothing_until_the_grace_period_ends() {
        // R5: B holds epoch 2 while the folder still shows epoch 1 (its cloud client lags): no write back, no merge.
        val (a, b, _) = group()
        val old = a.folder.files[KEYRING_PATH]!!
        a.rotate(pw2)
        b.sync()
        assertEquals(2, b.state.epoch)
        a.folder.files[KEYRING_PATH] = old
        val writes = a.folder.writes.size
        assertEquals(emptyList(), kinds(b.fs.runOnce(b.store, DetRand("lag1"), FixedClock(T0 + 5000))))
        assertEquals(writes, a.folder.writes.size)
        assertContentEquals(old, a.folder.files[KEYRING_PATH])
        assertEquals(T0 + 5000, b.state.cloudLagSince)
        b.fs.runOnce(b.store, DetRand("lag2"), FixedClock(T0 + 6000))
        assertEquals(T0 + 5000, b.state.cloudLagSince) // the first lagging run counts
        val late = b.fs.runOnce(b.store, DetRand("lag3"), FixedClock(T0 + 5000 + FolderSync.CLOUD_LAG_GRACE_SECONDS))
        assertTrue("keyring-restored" in kinds(late), late.issues.toString())
        assertContentEquals(b.state.keyring, a.folder.files[KEYRING_PATH])
        assertEquals(0, b.state.cloudLagSince)
    }

    @Test fun confirming_a_member_repins_its_record_key() {
        val (a, b, _) = group()
        val other = Base64Std.encode(Ed25519.publicKey(ByteArray(32) { 9 }))
        setState(a, a.state.copy(recordSigners = a.state.recordSigners + (b.id to other), unackedMembers = listOf(b.id)))
        assertFalse(b.id in RemovalRecords.trustedSigners(a.state))
        assertEquals(1, FolderSync.acknowledgeMembers(a.store, a.install, listOf(b.id)))
        assertEquals(Base64Std.encode(b.identity.signingPublicKey), a.state.recordSigners[b.id])
        assertTrue(b.id in RemovalRecords.trustedSigners(a.state))
    }

    private fun signingSeed(who: String): String {
        val ids = Vectors.json(Vectors.sync("identities.json")).obj().fields["devices"] as JsonValue.Obj
        val p = ((ids.fields[who] as JsonValue.Obj).fields["private"] as JsonValue.Obj).fields
        return (p["signing_private"] as JsonValue.Str).v
    }
}
