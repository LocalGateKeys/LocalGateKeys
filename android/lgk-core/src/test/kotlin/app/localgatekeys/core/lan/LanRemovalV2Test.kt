package app.localgatekeys.core.lan

import app.localgatekeys.core.engine.PeerView
import app.localgatekeys.core.group.GroupKey
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.primitives.SystemClock
import app.localgatekeys.core.primitives.SystemRandomSource
import app.localgatekeys.core.primitives.UnixClock
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.support.MemoryCounterStore
import app.localgatekeys.core.support.MemoryStore
import app.localgatekeys.core.support.SyncFixtures
import app.localgatekeys.core.support.Vectors
import app.localgatekeys.core.sync.RemovalRecords
import app.localgatekeys.core.sync.RotationNote
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.sync.SyncGroupState
import app.localgatekeys.core.sync.SyncRunner
import java.io.DataInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Removal v2 over Wi-Fi (`docs/formats/LAN_SYNC_V3.md` section 7): the `removals` exchange, the key handover
 * (`key-update` / `key-ok`) and [LanPeers.dropLanPeers]; mirrors the desktop `tests/test_lan_removal_v2.py`.
 *
 * Each device has a store, a [LanHostService] (responder) and a [LanClient] with a [LanRemovalSession] (initiator, what
 * the app's coordinator does: precheck, exchange, merge). Requests go straight to the peer's service through its
 * handshake (so a test can see and change what the responder gets), or over the loopback socket of a [LanHostServer]
 * ([Dev.socket]). A key change on one device alone is simulated by moving its stored state to the next epoch.
 */
class LanRemovalV2Test {
    private val install = "install-removal-v2"
    private val servers = ArrayList<LanHostServer>()
    private val random = SystemRandomSource()
    private val clock = SystemClock()
    private val gk1: GroupKey = SyncFixtures.epochKey("1")

    @AfterTest
    fun stopServers() {
        servers.forEach { it.stop() }
    }

    inner class Dev(val identity: DeviceIdentity, groupId: String, key: ByteArray, collections: Boolean = true) {
        val store = MemoryStore(StoreSnapshot(sync = SyncGroupState(groupId, 1, key, identity, install, hasFolder = false)))
        val counters = HelloCounterSource(MemoryCounterStore(), SystemClock())
        var licenceOnly = false

        /** Answers like a build without removal v2 (features `collections` only, the new messages `bad-message`). */
        var old = false

        /** Answers every request `busy` (its own exchange with the requester is in flight). */
        var busy = false
        val types = ArrayList<String>()
        val service = LanHostService(store, install, counters, random, clock, licenceOnly = { licenceOnly }, collections = collections)
        var socket: Int = 0
        val id: String get() = identity.deviceId
        val state: SyncGroupState get() = store.load().sync!!
        val pinned: PinnedPeer get() = PinnedPeer(id, state.groupId, identity.signingPublicKey, identity.exchangePublicKey, null)

        fun save(change: (SyncGroupState) -> SyncGroupState) {
            val snap = store.load()
            store.commit(StoreChange(snap.revision, snap.records, snap.meta, change(snap.sync!!)))
        }

        fun entryOf(other: Dev): LanPeer = LanPeers.entry(state, other.id)!!

        /** Listens on a loopback socket ([LanHostServer]); requests to it then go over the socket. */
        fun listen() {
            val server = LanHostServer(service).also { servers.add(it) }
            socket = server.start(InetAddress.getLoopbackAddress())
        }
    }

    private fun lanPeer(of: Dev): LanPeer =
        LanPeer(of.id, of.state.groupId, null, null, of.identity.signingPublicKey, of.identity.exchangePublicKey, 1)

    /** [x] lists [y] in its Wi-Fi peers. */
    private fun link(x: Dev, y: Dev) = x.save { LanPeers.adding(lanPeer(y), it) }

    private fun group(vararg who: String, listed: Boolean = true): List<Dev> {
        val devs = who.map { Dev(if (it in SyncFixtures.devices.map { d -> d.name }) SyncFixtures.identity(it) else DeviceIdentity.generate(random = random), gk1.groupId, gk1.key) }
        for (x in devs) for (y in devs) if (x !== y && (listed || x === devs[0])) link(x, y)
        return devs
    }

    private fun secondPair(): Pair<Dev, Dev> {
        val g = LanPeers.createWifiGroup(install, random)
        val a = Dev(g.identity, g.groupId, g.key)
        val b = Dev(DeviceIdentity.generate(random = random), g.groupId, g.key)
        link(a, b)
        link(b, a)
        return a to b
    }

    /** A rotation note of [dev]'s group at [epoch] under [key] listing [removed], signed by [by]. */
    private fun note(dev: Dev, epoch: Long, key: ByteArray, removed: List<String> = emptyList(), by: DeviceIdentity = dev.identity): ByteArray =
        RotationNote.make(GroupKey(dev.state.groupId, epoch, key), removed, by)

    /** [dev] moves [by] epochs to [key], holding the bound rotation note of the new epoch (listing [removed]), as its own rotation. */
    private fun rotate(
        dev: Dev,
        by: Long = 1,
        key: ByteArray = random.bytes(32),
        removed: List<String> = emptyList(),
        change: (SyncGroupState) -> SyncGroupState = { it },
    ) = dev.save {
        val epoch = it.epoch + by
        change(
            it.copy(
                epoch = epoch, key = key, lastSeen = emptyMap(), peerDigests = emptyMap(),
                rotationNote = note(dev, epoch, key, removed), noteBound = true,
            ),
        )
    }

    /** [dev] holds the items of the fixture device C (merged earlier). */
    private fun seed(dev: Dev) {
        val c = SyncFixtures.views().first { it.deviceId == SyncFixtures.devices[2].id }
        val snap = dev.store.load()
        val run = SyncRunner.run(snap, listOf(PeerView(c.deviceId, c.states)), dev.id, clock.now)
        dev.store.commit(StoreChange(snap.revision, run.records!!, run.meta!!, snap.sync))
    }

    private fun record(signer: Dev, deviceId: String, kind: String = RemovalRecords.DROP, epoch: Long? = null): ByteArray {
        val st = signer.state
        return RemovalRecords.make(st.identity, kind, st.groupId, deviceId, epoch ?: st.epoch, NOW)
    }

    private fun b64(raw: ByteArray) = Base64Std.encode(raw)

    private fun keyUpdate(
        sender: Dev,
        epoch: Long? = null,
        key: ByteArray? = null,
        keyring: String? = null,
        records: List<ByteArray> = emptyList(),
        note: ByteArray? = null,
    ): LanMessage.KeyUpdate {
        val st = sender.state
        val e = epoch ?: st.epoch
        val k = key ?: st.key
        return LanMessage.KeyUpdate(st.groupId, e, b64(k), keyring, records.map { b64(it) }, b64(note ?: note(sender, e, k)))
    }

    /** What [to]'s responder answers [from]'s request [m] (authenticated as [from]'s entry in [to]). */
    private fun serve(to: Dev, from: Dev, m: LanMessage): LanMessage =
        LanMessages.parse(to.service.serve(to.entryOf(from), LanMessages.encode(m)))

    private fun typeOf(plain: ByteArray): String =
        Regex("\"type\":\"([a-z-]+)\"").findAll(String(plain, Charsets.UTF_8)).last().groupValues[1]

    /** Requests straight to [target]'s service through its handshake ([Dev.old] and [Dev.types] apply). */
    private inner class Direct(private val target: Dev) : LanConnector {
        override fun connect(peer: PinnedPeer): LanConnection = object : LanConnection {
            private var conn: LanHostService.Connection? = null

            override fun exchange(frame: ByteArray): ByteArray {
                val c = conn
                if (c == null) {
                    val opening = try {
                        target.service.accept(LanTransport.decodeFrame(frame))
                    } catch (e: LanTransportException) {
                        throw LanPeerNotAnswering("closed", closedByPeer = true)
                    }
                    return when (opening) {
                        is LanHostService.Opening.Accepted -> {
                            conn = opening.connection
                            LanTransport.encodeFrame(opening.connection.helloPayload)
                        }
                        is LanHostService.Opening.Refuse -> LanTransport.encodeFrame(opening.payload)
                    }
                }
                val plain = c.channel.open(frame)
                val type = typeOf(plain)
                target.types.add(type)
                val answer = when {
                    target.busy -> LanMessages.encode(LanMessage.Error(LanExchanges.BUSY_REASON))
                    target.old && type == "features" -> LanMessages.encode(LanMessage.Features(listOf(LanFeatures.COLLECTIONS)))
                    target.old && type in setOf("removals", "key-update", "key-ok") -> LanMessages.encode(LanMessage.Error("bad-message"))
                    else -> target.service.serve(c.peer, plain)
                }
                return c.channel.seal(answer)
            }
        }
    }

    private fun readFrame(input: DataInputStream): ByteArray {
        val head = ByteArray(4)
        input.readFully(head)
        val n = ((head[0].toInt() and 0xFF) shl 24) or ((head[1].toInt() and 0xFF) shl 16) or
            ((head[2].toInt() and 0xFF) shl 8) or (head[3].toInt() and 0xFF)
        val body = ByteArray(n)
        input.readFully(body)
        return head + body
    }

    /** One request per connection to a loopback [LanHostServer] (as `LanHostServerTest`). */
    private inner class Loopback(private val port: Int) : LanConnector {
        override fun connect(peer: PinnedPeer): LanConnection = object : LanConnection {
            private var socket: Socket? = null

            override fun exchange(frame: ByteArray): ByteArray {
                val open = socket
                if (open == null) {
                    val s = try {
                        Socket(InetAddress.getLoopbackAddress(), port)
                    } catch (e: IOException) {
                        throw LanPeerNotAnswering(e.message ?: "connect")
                    }
                    try {
                        s.soTimeout = 5_000
                        s.getOutputStream().write(frame)
                        val reply = readFrame(DataInputStream(s.getInputStream()))
                        socket = s
                        return reply
                    } catch (e: IOException) {
                        s.close()
                        throw LanPeerNotAnswering(e.message ?: "closed", closedByPeer = true)
                    }
                }
                try {
                    open.getOutputStream().write(frame)
                    return readFrame(DataInputStream(open.getInputStream()))
                } finally {
                    open.close()
                    socket = null
                }
            }
        }
    }

    /**
     * [x] syncs with [y] as the app's coordinator does; the issue kinds. [paired]: [y] is [x]'s QR-paired host (kept
     * outside `lanPeers`); [legacy]: [x] talks like a build without removal v2 (no session, no `features` unless
     * [askFeatures]).
     */
    private fun syncWith(x: Dev, y: Dev, paired: Boolean = false, legacy: Boolean = false, askFeatures: Boolean = !legacy): List<String> {
        val snap = x.store.load()
        val st = snap.sync!!
        if (!legacy) LanRemoval.precheck(st, y.id)?.let { return listOf(it.kind) }
        val local = SyncMeta.localView(snap.records, snap.meta, st.deviceId, clock.now).states.values.sortedBy { it.itemId }
        val client = LanClient(x.identity, st.groupKey(), x.counters, random, clock)
        val connector: LanConnector = if (y.socket > 0) Loopback(y.socket) else Direct(y)
        val session = if (legacy) null else LanRemovalSession(x.store, if (paired) y.pinned else null)
        val ex = try {
            client.exchange(y.pinned, local, st.ownCounter, connector, null, askFeatures = askFeatures && y.id !in st.collectionPeers, removal = session)
        } catch (e: LanSyncException) {
            return pre(session) + e.reason
        } catch (e: LanPeerNotAnswering) {
            return pre(session) + (if (e.closedByPeer) "not-accepted" else "unreachable")
        }
        ex.ended?.let { return it.issues.map { i -> i.kind } }
        ex.collections?.let { LanFeatures.setPeer(y.id, it, x.store) }
        val now = x.store.load()
        val run = SyncRunner.run(now, listOf(PeerView(y.id, ex.states)), st.deviceId, clock.now)
        if (run.records != null && (run.records != now.records || run.meta != now.meta)) {
            x.store.commit(StoreChange(now.revision, run.records!!, run.meta!!, now.sync))
        }
        return pre(session) + run.issues.map { it.kind }
    }

    private fun pre(session: LanRemovalSession?) = session?.preIssues?.map { it.kind } ?: emptyList()

    private fun removed(d: Dev) = RemovalRecords.removedDeviceIds(d.state)

    private fun kinds(report: app.localgatekeys.core.sync.RunReport?) = report?.issues?.map { it.kind } ?: emptyList()

    // ---- features and the removals exchange ----

    @Test
    fun features_name_removal_v2_and_both_sides_record_it() {
        val (a, b) = group("A", "B")
        assertTrue(LanFeatures.REMOVAL_V2 in LanFeatures.OURS && RemovalRecords.FEATURE == LanFeatures.REMOVAL_V2)
        assertEquals(emptyList(), syncWith(b, a))
        assertTrue(a.id in b.state.rekeyPeers && b.id in a.state.rekeyPeers)
        assertEquals(listOf("features", "removals", "view"), a.types)
    }

    @Test
    fun removals_exchanged_and_peer_revoked_everywhere() {
        val (a, b, c) = group("A", "B", "C")
        for ((x, y) in listOf(b to a, c to a, b to c)) assertEquals(emptyList(), syncWith(x, y))
        val report = LanPeers.dropLanPeers(a.store, listOf(c.id), install, clock)
        assertTrue(report.issues.isEmpty() && report.wrote)
        assertTrue(c.id in removed(a))
        assertEquals(emptyList(), syncWith(b, a)) // B learns the record from A (removals exchange)
        assertTrue(c.id in removed(b))
        assertTrue(b.entryOf(c).revoked)
        assertFalse(c.id in b.state.rekeyPeers)
        assertEquals(listOf("peer-revoked"), syncWith(b, c))
        // A plain removal: B's responder still opens C's session, only to hand over the records.
        assertEquals(listOf("removed-by-device"), syncWith(c, b))
    }

    @Test
    fun a_plainly_removed_peer_learns_its_removal_over_wifi() {
        // Live check 2026-11-26 (F2): a phone removed with "Yes" showed only "closed the connection".
        val (a, b) = group("A", "B")
        assertEquals(emptyList(), syncWith(b, a))
        LanPeers.dropLanPeers(a.store, listOf(b.id), install, clock)
        val before = a.state.removals
        assertEquals(LanMessage.Removals(before), serve(a, b, LanMessage.Removals(listOf(b64(record(b, a.id))))))
        assertEquals(before, a.state.removals) // the removed peer's records are not merged
        assertNull(LanRemoval.removedBy(a.state))
        assertEquals(LanMessage.Error("revoked"), serve(a, b, LanMessage.Name(b.id, "x")))
        assertTrue(serve(a, b, LanMessage.Features(emptyList())) is LanMessage.Features)
        assertEquals(listOf("removed-by-device"), syncWith(b, a))
        assertEquals(a.id, LanRemoval.removedBy(b.state))
    }

    @Test
    fun a_plain_removal_from_an_earlier_key_is_refused_at_the_hello() {
        // Security re-review LIVE-M2: a password change after the plain removal cut the device off.
        val (a, b) = group("A", "B")
        assertEquals(emptyList(), syncWith(b, a))
        LanPeers.dropLanPeers(a.store, listOf(b.id), install, clock)
        assertTrue(RemovalRecords.plainlyRemoved(a.state, b.id))
        rotate(a)
        assertFalse(RemovalRecords.plainlyRemoved(a.state, b.id))
        assertEquals(listOf("not-accepted"), syncWith(b, a))
        assertNull(LanRemoval.removedBy(b.state))
    }

    @Test
    fun a_lost_device_is_still_refused_at_the_hello() {
        val (a, b) = group("A", "B")
        assertEquals(emptyList(), syncWith(b, a))
        a.save { RemovalRecords.apply(it, listOf(record(a, b.id, RemovalRecords.LOST))).state }
        assertEquals(listOf("not-accepted"), syncWith(b, a))
        assertNull(LanRemoval.removedBy(b.state))
    }

    @Test
    fun a_responder_learns_records_from_the_initiator() {
        val (a, b, c) = group("A", "B", "C")
        for ((x, y) in listOf(b to a, c to a, b to c)) assertEquals(emptyList(), syncWith(x, y))
        LanPeers.dropLanPeers(a.store, listOf(c.id), install, clock)
        assertEquals(emptyList(), syncWith(a, b))
        assertTrue(c.id in removed(b))
        assertTrue(b.entryOf(c).revoked)
    }

    @Test
    fun a_record_naming_this_device_stops_wifi_sync_both_ways() {
        val (a, b, c) = group("A", "B", "C")
        for ((x, y) in listOf(b to a, c to a, b to c)) assertEquals(emptyList(), syncWith(x, y))
        // A record of A (whom C trusts) naming C reaches C, here relayed by B in a removals exchange.
        assertEquals(LanMessage.Error("revoked"), serve(c, b, LanMessage.Removals(listOf(b64(record(a, c.id))))))
        assertTrue(c.id in removed(c))
        assertTrue(c.state.lanPeers.none { it.revoked }) // nothing about C's peers changes
        assertEquals(listOf("removed-by-device"), syncWith(c, a))
        assertEquals(listOf("removed-by-device"), syncWith(c, b))
        assertTrue("peer-refused" in syncWith(b, c))
        assertEquals(listOf("removed-by-device"), kinds(c.service.lastReport))
        assertNotNull(c.store.load().sync) // never erased
    }

    @Test
    fun a_trusted_record_naming_the_notes_signer_ends_the_binding_over_wifi() {
        val (a, b, c) = group("A", "B", "C")
        for ((x, y) in listOf(b to a, c to a, b to c)) assertEquals(emptyList(), syncWith(x, y))
        // B holds a bound note signed by C that lists dev-x (a listed device ends a binding only as a key-file member,
        // re-review R6-M1; this group has no key file); A's record removing C arrives in a removals exchange.
        val held = note(b, 1, gk1.key, listOf("dev-x"), by = c.identity)
        b.save { it.copy(rotationNote = held, noteBound = true) }
        val answer = serve(b, a, LanMessage.Removals(listOf(b64(record(a, c.id)))))
        assertTrue(answer is LanMessage.Removals)
        assertFalse(b.state.noteBound) // saved
        assertContentEquals(held, b.state.rotationNote)
        assertTrue(c.id in removed(b))
        assertEquals(listOf("removal-note-dropped"), kinds(b.service.lastReport))
        assertTrue(LanRemoval.applyIncoming(b.store, listOf(b64(record(a, c.id)))).issues.isEmpty()) // reported once
        // Saved even when the record is already known.
        val known = b.state
        b.save { known.copy(noteBound = true) }
        val again = LanRemoval.applyIncoming(b.store, listOf(b64(record(a, c.id))))
        assertTrue(again.new.isEmpty())
        assertEquals(listOf("removal-note-dropped"), again.issues.map { it.kind })
        assertFalse(b.state.noteBound)
    }

    // ---- key handover ----

    @Test
    fun qr_phone_follows_rotation_responder_ahead() {
        // B is a phone paired by QR with host A: A lists B, B keeps A outside its Wi-Fi peers (the paired seam).
        val (a, b) = group("A", "B", listed = false)
        assertNull(LanPeers.entry(b.state, a.id))
        a.listen() // over the loopback socket
        assertEquals(emptyList(), syncWith(b, a, paired = true))
        assertTrue(b.id in a.state.rekeyPeers)
        rotate(a)
        seed(a)
        assertEquals(emptyList(), syncWith(b, a, paired = true)) // A answers B's old-epoch view with key-update
        assertEquals(2L, b.state.epoch)
        assertContentEquals(a.state.key, b.state.key)
        assertEquals(emptyList(), syncWith(b, a, paired = true))
        assertTrue(b.store.load().records.keys.containsAll(a.store.load().records.keys))
        assertTrue(a.store.load().records.isNotEmpty())
    }

    @Test
    fun qr_phone_follows_rotation_initiator_ahead() {
        val (a, b) = group("A", "B")
        assertEquals(emptyList(), syncWith(b, a))
        rotate(a)
        seed(a)
        assertEquals(emptyList(), syncWith(a, b)) // B answers peer-epoch-behind; A hands over the key
        assertEquals(listOf("view", "key-update"), b.types.takeLast(2))
        assertEquals(b.state.epoch, a.state.epoch)
        assertContentEquals(a.state.key, b.state.key)
        assertEquals(emptyList(), kinds(b.service.lastReport))
        assertEquals(emptyList(), syncWith(a, b))
        assertTrue(b.store.load().records.keys.containsAll(a.store.load().records.keys))
    }

    @Test
    fun a_phone_ahead_hands_the_key_to_its_paired_host() {
        // A is the phone (keeps host B outside its Wi-Fi peers); its seen epoch of B is in pairedSeenEpochs.
        val (b, a) = group("B", "A", listed = false)
        assertEquals(emptyList(), syncWith(a, b, paired = true))
        assertEquals(1L, LanRemoval.peerEpoch(a.state, b.id))
        rotate(a)
        assertEquals(emptyList(), syncWith(a, b, paired = true))
        assertEquals(2L, b.state.epoch)
        assertContentEquals(a.state.key, b.state.key)
        assertEquals(2L, LanRemoval.peerEpoch(a.state, b.id))
        assertEquals(emptyList(), syncWith(a, b, paired = true))
    }

    @Test
    fun the_paired_hosts_seen_epoch_survives_a_store_reload() {
        val (b, a) = group("B", "A", listed = false)
        assertEquals(emptyList(), syncWith(a, b, paired = true))
        assertEquals(mapOf(b.id to 1L), a.state.pairedSeenEpochs)
        val reloaded = MemoryStore(a.store.load()) // what the app's store reads back
        assertEquals(1L, LanRemoval.peerEpoch(reloaded.load().sync!!, b.id))
        // A device that is not paired notes nothing.
        assertFalse(LanRemoval.notePeerEpoch(a.store, "unknown-device", 1))
        assertEquals(setOf(b.id), a.state.pairedSeenEpochs.keys)
    }

    @Test
    fun without_a_removal_session_the_client_never_offers_removal_v2() {
        val (a, b) = group("A", "B")
        assertEquals(emptyList(), syncWith(b, a, legacy = true, askFeatures = true))
        assertTrue("features" in a.types)
        assertFalse(b.id in a.state.rekeyPeers) // A never hands B a key
        assertTrue(b.id in a.state.collectionPeers)
    }

    @Test
    fun a_key_update_to_a_client_without_a_session_is_epoch_behind() {
        val (a, b) = group("A", "B")
        assertEquals(emptyList(), syncWith(b, a))
        assertTrue(b.id in a.state.rekeyPeers)
        rotate(a)
        assertEquals(listOf("epoch-behind"), syncWith(b, a, legacy = true))
        assertEquals(1L, b.state.epoch)
    }

    @Test
    fun key_material_never_reaches_text_or_issues() {
        val (a) = group("A")
        val keyring = "KEYRING-SECRET-" + b64(random.bytes(16))
        val m = keyUpdate(a, epoch = 2, keyring = keyring)
        for (text in listOf(m.toString(), LanClient.replyIssue(m).message ?: "")) {
            assertFalse(m.key in text, text)
            assertFalse(keyring in text, text)
        }
        assertEquals("epoch-behind", LanClient.replyIssue(m).reason)
        assertEquals("KeyOk", LanClient.replyIssue(LanMessage.KeyOk(2)).detail)
    }

    @Test
    fun a_host_without_collections_still_names_removal_v2() {
        val a = Dev(SyncFixtures.identity("A"), gk1.groupId, gk1.key, collections = false)
        val b = Dev(SyncFixtures.identity("B"), gk1.groupId, gk1.key)
        link(a, b)
        link(b, a)
        assertEquals(LanMessage.Features(listOf(LanFeatures.REMOVAL_V2)), serve(a, b, LanMessage.Features(LanFeatures.OURS)))
        assertEquals(emptyList(), syncWith(b, a))
        assertTrue(a.id in b.state.rekeyPeers && b.id in a.state.rekeyPeers)
        assertFalse(a.id in b.state.collectionPeers)
    }

    @Test
    fun key_update_only_for_one_epoch_behind() {
        val (a, b) = group("A", "B")
        assertEquals(emptyList(), syncWith(b, a))
        rotate(a, by = 2)
        assertEquals(listOf("epoch-behind"), syncWith(b, a))
        assertEquals(listOf("peer-epoch-behind"), syncWith(a, b))
        assertEquals(1L, b.state.epoch)
        // The receiver refuses a key two epochs ahead (or the same epoch) whoever sends it.
        for (epoch in listOf(3L, 1L)) assertEquals(LanMessage.Error("peer-epoch-behind"), serve(b, a, keyUpdate(a, epoch = epoch)))
        assertEquals(1L, b.state.epoch)
    }

    @Test
    fun key_update_refused_from_peer_named_in_record() {
        val (a, b, c) = group("A", "B", "C")
        for ((x, y) in listOf(b to a, c to a, b to c)) assertEquals(emptyList(), syncWith(x, y))
        // C sends a next key with a record (signed by A, trusted by B) that names C: the record is kept, the key not.
        val named = record(a, c.id)
        assertTrue(serve(b, c, keyUpdate(c, epoch = 2, key = random.bytes(32), records = listOf(named))) is LanMessage.Error)
        assertEquals(1L, b.state.epoch)
        assertTrue(c.id in removed(b))
        // A record naming the sender refuses the key even when B does not accept it (unknown signer).
        val (a2, b2) = secondPair()
        val stranger = DeviceIdentity.generate(random = random)
        val forged = RemovalRecords.make(stranger, RemovalRecords.LOST, b2.state.groupId, a2.id, 2, NOW)
        assertEquals(
            LanMessage.Error("peer-epoch-behind"),
            serve(b2, a2, keyUpdate(a2, epoch = 2, key = random.bytes(32), records = listOf(forged))),
        )
        assertEquals(1L, b2.state.epoch)
        assertTrue(b2.state.removals.isEmpty())
    }

    @Test
    fun key_update_refused_from_revoked_peer() {
        val (a, b) = group("A", "B")
        b.save { LanPeers.revoking(a.id, it).first }
        assertEquals(LanMessage.Error("revoked"), serve(b, a, keyUpdate(a, epoch = 2, key = random.bytes(32))))
        assertEquals(1L, b.state.epoch)
    }

    /** A and B in a keyring group (both members, both holding the epoch-1 keyring of the vectors). */
    private fun keyringGroup(): Pair<Dev, Dev> {
        val (a, b) = group("A", "B")
        val ring1 = Vectors.sync("keyring_epoch1.json").readBytes()
        for (d in listOf(a, b)) d.save { it.copy(keyring = ring1, membersEpoch = 1, members = listOf(a.id, b.id).sorted()) }
        assertEquals(emptyList(), syncWith(b, a))
        return a to b
    }

    private val ring2: ByteArray get() = Vectors.sync("keyring_epoch2.json").readBytes()
    private val gk2: GroupKey get() = SyncFixtures.epochKey("2")

    @Test
    fun key_update_with_keyring_accepted_when_it_chains() {
        val (a, b) = keyringGroup()
        rotate(a, key = gk2.key) { it.copy(keyring = ring2, membersEpoch = 2) }
        assertEquals(emptyList(), syncWith(b, a))
        val st = b.state
        assertEquals(2L, st.epoch)
        assertContentEquals(gk2.key, st.key)
        assertContentEquals(ring2, st.keyring)
        assertEquals(2L, st.membersEpoch)
        assertEquals(listOf(a.id, b.id).sorted(), st.members)
        assertEquals(emptyList(), syncWith(b, a))
    }

    @Test
    fun key_update_refused_keyring_mismatch() {
        val (a, b) = keyringGroup()
        val ringB64 = b64(ring2)
        for (m in listOf(
            keyUpdate(a, epoch = 2, key = gk2.key, keyring = null), // B holds a keyring: one is required
            keyUpdate(a, epoch = 2, key = random.bytes(32), keyring = ringB64), // the key is not the keyring's
            keyUpdate(a, epoch = 2, key = gk2.key, keyring = b64("not a key file".toByteArray())),
            keyUpdate(a, epoch = 2, key = gk2.key, keyring = b64(b.state.keyring!!)), // the epoch-1 keyring
        )) {
            assertEquals(LanMessage.Error("peer-epoch-behind"), serve(b, a, m))
            assertEquals(1L, b.state.epoch)
        }
        assertEquals(LanMessage.KeyOk(2), serve(b, a, keyUpdate(a, epoch = 2, key = gk2.key, keyring = ringB64)))
        assertEquals(2L, b.state.epoch)
    }

    // ---- older builds ----

    @Test
    fun old_peer_without_feature_gets_todays_behaviour() {
        val (a, b) = group("A", "B")
        a.old = true
        assertEquals(emptyList(), syncWith(b, a))
        assertEquals(emptyList(), syncWith(b, a))
        assertFalse(a.id in b.state.rekeyPeers)
        rotate(b)
        assertEquals(listOf("peer-epoch-behind"), syncWith(b, a)) // B is ahead: no key-update to an older build
        assertEquals(listOf("peer-epoch-behind"), syncWith(b, a))
        assertTrue(a.types.none { it in setOf("removals", "key-update", "key-ok") })
        assertEquals(1, a.types.count { it == "features" }) // asked once, not on every exchange
    }

    @Test
    fun old_initiator_gets_epoch_behind() {
        val (a, b) = group("A", "B")
        assertEquals(emptyList(), syncWith(b, a, legacy = true))
        assertFalse(b.id in a.state.rekeyPeers)
        rotate(a)
        assertEquals(listOf("epoch-behind"), syncWith(b, a, legacy = true))
        assertEquals(listOf("peer-epoch-behind"), kinds(a.service.lastReport))
        assertEquals(1L, b.state.epoch)
    }

    @Test
    fun licence_only_host_answers_the_new_messages_bad_message() {
        val (a, b) = group("A", "B")
        assertEquals(emptyList(), syncWith(b, a))
        rotate(b)
        a.licenceOnly = true
        for (m in listOf(LanMessage.Removals(emptyList()), keyUpdate(b, epoch = 2, key = random.bytes(32)))) {
            assertEquals(LanMessage.Error("bad-message"), serve(a, b, m))
        }
        assertEquals(1L, a.state.epoch)
    }

    // ---- plain removal and refusals ----

    @Test
    fun drop_lan_peers_wifi_only_group_writes_record() {
        val (a, b, c) = group("A", "B", "C")
        val report = LanPeers.dropLanPeers(a.store, listOf(b.id), install, FixedClock(NOW))
        assertTrue(report.issues.isEmpty() && report.wrote)
        val st = a.state
        val only = RemovalRecords.records(st).single()
        assertEquals(listOf(RemovalRecords.DROP, b.id, a.id), listOf(only.kind, only.deviceId, only.signer))
        assertEquals(st.epoch to NOW, only.epoch to only.issuedAt)
        assertTrue(a.entryOf(b).revoked)
        // Again, or with another device: the first record per device stays.
        LanPeers.dropLanPeers(a.store, listOf(b.id, c.id), install, FixedClock(NOW + 5))
        assertEquals(listOf(b.id to NOW, c.id to NOW + 5), RemovalRecords.records(a.state).map { it.deviceId to it.issuedAt })
        assertEquals("cannot-remove-self", assertFailsWith<LanSyncException> { LanPeers.dropLanPeers(a.store, listOf(a.id), install, clock) }.reason)
        assertEquals("not-member", assertFailsWith<LanSyncException> { LanPeers.dropLanPeers(a.store, listOf("not-a-peer"), install, clock) }.reason)
    }

    @Test
    fun no_key_update_to_a_removed_peer() {
        val (a, b) = group("A", "B")
        assertEquals(emptyList(), syncWith(b, a))
        LanPeers.dropLanPeers(a.store, listOf(b.id), install, clock)
        rotate(a)
        val st = a.state
        assertNull(LanRemoval.keyUpdateMessage(st, b.id, 1))
        val unrevoked = st.lanPeers.map { if (it.deviceId == b.id) it.copy(revoked = false) else it }
        val withRecord = st.copy(lanPeers = unrevoked, rekeyPeers = listOf(b.id))
        assertNull(LanRemoval.keyUpdateMessage(withRecord, b.id, 1)) // the record alone refuses it
        val revoked = st.copy(removals = emptyList(), rekeyPeers = listOf(b.id))
        assertNull(LanRemoval.keyUpdateMessage(revoked, b.id, 1)) // the revoked entry alone refuses it
        val ok = withRecord.copy(removals = emptyList())
        assertEquals(2L, LanRemoval.keyUpdateMessage(ok, b.id, 1)?.epoch)
        assertNull(LanRemoval.keyUpdateMessage(ok, b.id, 0))
        assertNull(LanRemoval.keyUpdateMessage(ok, b.id, null))
    }

    @Test
    fun enrollment_and_hello_refuse_an_id_with_a_record() {
        val (a, b) = group("A", "B")
        val kept = DeviceIdentity.generate(random = random)
        val (state, new) = RemovalRecords.apply(a.state, listOf(record(a, kept.deviceId)))
        assertTrue(new.isNotEmpty() && LanPeers.entry(state, kept.deviceId) == null)
        a.save { state }
        assertTrue(kept.deviceId in LanPeers.reservedIds(a.state))
        // A listed peer named by a lost record (its entry not revoked) is refused at the hello.
        a.save { RemovalRecords.apply(it, listOf(record(a, b.id, RemovalRecords.LOST))).state.copy(lanPeers = it.lanPeers) }
        assertFalse(a.entryOf(b).revoked)
        assertEquals(listOf("not-accepted"), syncWith(b, a))
    }

    @Test
    fun the_peer_view_after_the_chunks_notes_its_epoch() {
        // The view of several chunks (desktop: CHUNK_BYTES patched to 256) cannot be made here (512 KiB chunks): the
        // session's after-the-chunks step is checked directly.
        val (a, b) = group("A", "B")
        val session = LanRemovalSession(a.store)
        session.peerView(b.id, LanMessage.View(a.state.groupId, 1, "a".repeat(32), 1, 2, 10, "AA=="))
        assertEquals(1L, a.entryOf(b).seenEpoch)
        session.peerView(b.id, LanMessage.View("other-group", 3, "a".repeat(32), 1, 2, 10, "AA=="))
        assertEquals(1L, a.entryOf(b).seenEpoch)
    }

    // ---- fix wave (rounds 1-4): rotation note, records before the view, key-mismatch, quotas ----

    @Test
    fun a_key_update_needs_the_held_note_of_its_epoch() {
        val (a, b) = group("A", "B")
        assertEquals(emptyList(), syncWith(b, a))
        val key = random.bytes(32)
        rotate(a, key = key) { it.copy(rotationNote = null, noteBound = false) } // no note held: no key handover
        assertEquals(listOf("epoch-behind"), syncWith(b, a))
        a.save { it.copy(rotationNote = note(a, 2, random.bytes(32))) } // a note under another key is not held
        assertEquals(listOf("epoch-behind"), syncWith(b, a))
        a.save { it.copy(rotationNote = note(a, 2, key, listOf(b.id))) } // the note lists the peer
        assertNull(LanRemoval.keyUpdateMessage(a.state, b.id, 1))
        assertEquals(listOf("epoch-behind"), syncWith(b, a))
        val good = note(a, 2, key)
        a.save { it.copy(rotationNote = good) }
        assertEquals(emptyList(), syncWith(b, a))
        assertEquals(2L, b.state.epoch)
        assertContentEquals(good, b.state.rotationNote)
        assertTrue(b.state.noteBound)
        assertEquals(0L, b.state.cloudLagSince)
    }

    @Test
    fun a_key_update_with_a_bad_note_is_refused() {
        val (a, b, c) = group("A", "B", "C")
        assertEquals(emptyList(), syncWith(b, a))
        val key = random.bytes(32)
        for (bad in listOf(
            note(a, 2, random.bytes(32)), // not under the sent key
            note(a, 3, key), // another epoch
            note(a, 2, key, listOf(b.id)), // lists the receiver
            note(a, 2, key, listOf(a.id), by = c.identity), // lists the sender
            "not a note".toByteArray(),
        )) {
            assertEquals(LanMessage.Error("peer-epoch-behind"), serve(b, a, keyUpdate(a, epoch = 2, key = key, note = bad)))
            assertEquals(1L, b.state.epoch)
        }
        val good = note(a, 2, key, listOf(c.id))
        assertEquals(LanMessage.KeyOk(2), serve(b, a, keyUpdate(a, epoch = 2, key = key, note = good)))
        assertContentEquals(good, b.state.rotationNote)
        assertTrue(b.state.noteBound)
        assertNotNull(RemovalRecords.boundNote(b.state))
    }

    @Test
    fun a_key_update_with_a_note_without_authority_takes_the_key_unbound() {
        val (a, b, c) = group("A", "B", "C")
        for ((x, y) in listOf(b to a, c to a, b to c)) assertEquals(emptyList(), syncWith(x, y))
        LanPeers.dropLanPeers(a.store, listOf(c.id), install, clock)
        assertEquals(emptyList(), syncWith(b, a))
        assertTrue(c.id in removed(b))
        // A relays a key change whose note the removed C (or a stranger) signed: the key is taken (the sender is a usable
        // peer and the note is valid under the key), but the note gets no say and is not bound.
        val key = random.bytes(32)
        for (signer in listOf(c.identity, DeviceIdentity.generate(random = random))) {
            b.save { it.copy(epoch = 1, key = gk1.key, rotationNote = null, noteBound = false) }
            assertEquals(LanMessage.KeyOk(2), serve(b, a, keyUpdate(a, epoch = 2, key = key, note = note(a, 2, key, by = signer))))
            assertEquals(2L, b.state.epoch)
            assertFalse(b.state.noteBound)
            assertNotNull(RemovalRecords.heldNote(b.state)) // it still gates the Wi-Fi handover
            assertTrue(c.id in removed(b))
        }
        b.save { it.copy(epoch = 1, key = gk1.key, rotationNote = null, noteBound = false) }
        assertEquals(LanMessage.KeyOk(2), serve(b, a, keyUpdate(a, epoch = 2, key = key)))
        assertTrue(b.state.noteBound) // signed by the sender, a trusted peer
    }

    @Test
    fun a_key_update_message_without_a_note_is_bad() {
        val (a, _) = group("A", "B")
        val m = keyUpdate(a, epoch = 2, key = random.bytes(32))
        val plain = String(LanMessages.encode(m), Charsets.UTF_8)
        val without = plain.replace(Regex(",\"note\":\"[^\"]*\""), "")
        assertEquals("bad-message", assertFailsWith<LanSyncException> { LanMessages.parse(without.toByteArray()) }.reason)
        val empty = plain.replace(Regex("\"note\":\"[^\"]*\""), "\"note\":\"\"")
        assertEquals("bad-message", assertFailsWith<LanSyncException> { LanMessages.parse(empty.toByteArray()) }.reason)
        assertEquals(m, LanMessages.parse(plain.toByteArray()))
    }

    @Test
    fun records_go_before_the_view_and_another_key_is_key_mismatch() {
        val (a, b, c) = group("A", "B", "C")
        for ((x, y) in listOf(b to a, c to a, b to c)) assertEquals(emptyList(), syncWith(x, y))
        LanPeers.dropLanPeers(a.store, listOf(c.id), install, clock)
        // A and B both reached epoch 2, under different keys: the view cannot be read, the records still arrive.
        rotate(a)
        rotate(b)
        assertEquals(listOf("key-mismatch"), syncWith(b, a))
        assertTrue(c.id in removed(b))
        assertEquals(listOf("key-mismatch"), kinds(a.service.lastReport))
        assertEquals(listOf("removals", "view"), a.types.takeLast(2))
    }

    @Test
    fun merge_reports_before_the_view_are_carried() {
        val (a, b, c, d) = group("A", "B", "C", "D")
        for ((x, y) in listOf(b to a, c to a, d to a)) assertEquals(emptyList(), syncWith(x, y))
        // C and D removed each other: A takes both records (relayed here by C), then B learns them before the view.
        serve(a, c, LanMessage.Removals(listOf(b64(record(c, d.id)), b64(record(d, c.id)))))
        assertTrue(c.id in removed(a) && d.id in removed(a))
        assertEquals(listOf("removal-conflict"), syncWith(b, a))
        assertTrue(c.id in removed(b) && d.id in removed(b))
    }

    @Test
    fun busy_on_the_first_request_before_the_view_ends_the_run() {
        val (a, b) = group("A", "B")
        assertEquals(emptyList(), syncWith(b, a))
        a.busy = true
        val before = a.types.size
        assertEquals(listOf("peer-refused"), syncWith(b, a)) // the app reports nothing for peer-refused busy
        assertEquals(listOf("removals"), a.types.drop(before)) // sent once, nothing after it
    }

    @Test
    fun drop_lan_peers_over_the_quota_writes_nothing() {
        val (a, b) = group("A", "B")
        val many = (1..RemovalRecords.MAX_PER_SIGNER).map { b64(record(a, java.util.UUID.randomUUID().toString())) }
        a.save { it.copy(removals = many) }
        val before = a.store.load()
        assertEquals("removal-records-full", assertFailsWith<LanSyncException> {
            LanPeers.dropLanPeers(a.store, listOf(b.id), install, clock)
        }.reason)
        assertEquals(before.sync, a.store.load().sync)
        assertFalse(a.entryOf(b).revoked)
    }

    private class FixedClock(override val now: Long) : UnixClock

    companion object {
        const val NOW = 1_790_000_000L
    }
}
