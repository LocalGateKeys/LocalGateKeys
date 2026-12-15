package app.localgatekeys.core.lan

import app.localgatekeys.core.engine.PeerView
import app.localgatekeys.core.primitives.SystemClock
import app.localgatekeys.core.primitives.SystemRandomSource
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.support.MemoryCounterStore
import app.localgatekeys.core.support.MemoryStore
import app.localgatekeys.core.support.SyncFixtures
import app.localgatekeys.core.sync.CollectionCatalogTest
import app.localgatekeys.core.sync.IconStates
import app.localgatekeys.core.sync.ItemIcons
import app.localgatekeys.core.sync.RunReport
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.sync.SyncGroupState
import app.localgatekeys.core.sync.SyncRunner
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Custom icons over Wi-Fi (contract 2026-11-30 I4): `icons` in the `features` list, the peer recorded in `iconPeers`
 * (initiator and responder), icon states sent only to a listed peer and dropped without a word in a run with a peer that
 * is not, and `featuresDue` asking a peer paired before this release once per process.
 */
class IconLanTest {
    private val install = "install-icons"
    private val random = SystemRandomSource()
    private val clock = SystemClock()
    private val gk1 = SyncFixtures.epochKey("1")

    private companion object {
        const val N1 = "11111111-1111-4111-8111-111111111111"
        const val IC1 = IconStates.PREFIX + N1
    }

    /** One device: its store and its responder; [icons] off plays a build without custom icons. */
    inner class Dev(val identity: DeviceIdentity, val icons: Boolean) {
        val store = MemoryStore(StoreSnapshot(sync = SyncGroupState(gk1.groupId, 1, gk1.key, identity, install, hasFolder = false)))
        val counters = HelloCounterSource(MemoryCounterStore(), SystemClock())
        val service = LanHostService(store, install, counters, random, clock, collections = true, icons = icons)
        val requests = ArrayList<String>()
        val id: String get() = identity.deviceId
        val state: SyncGroupState get() = store.load().sync!!
        val pinned: PinnedPeer get() = PinnedPeer(id, state.groupId, identity.signingPublicKey, identity.exchangePublicKey, null)

        fun edit(change: (StoreSnapshot) -> StoreSnapshot) {
            val snap = store.load()
            val next = change(snap)
            store.commit(StoreChange(snap.revision, next.records, next.meta, next.sync))
        }
    }

    private fun lanPeer(of: Dev): LanPeer =
        LanPeer(of.id, of.state.groupId, null, null, of.identity.signingPublicKey, of.identity.exchangePublicKey, 1)

    private fun pair(aIcons: Boolean = true, bIcons: Boolean = true): Pair<Dev, Dev> {
        val a = Dev(SyncFixtures.identity("A"), aIcons)
        val b = Dev(SyncFixtures.identity("B"), bIcons)
        a.edit { it.copy(sync = LanPeers.adding(lanPeer(b), it.sync!!)) }
        b.edit { it.copy(sync = LanPeers.adding(lanPeer(a), it.sync!!)) }
        return a to b
    }

    private fun typeOf(plain: ByteArray): String =
        Regex("\"type\":\"([a-z-]+)\"").findAll(String(plain, Charsets.UTF_8)).last().groupValues[1]

    /** Requests straight to [target]'s service through its handshake. */
    private inner class Direct(private val target: Dev) : LanConnector {
        override fun connect(peer: PinnedPeer): LanConnection = object : LanConnection {
            private var conn: LanHostService.Connection? = null

            override fun exchange(frame: ByteArray): ByteArray {
                val c = conn
                if (c == null) {
                    return when (val opening = target.service.accept(LanTransport.decodeFrame(frame))) {
                        is LanHostService.Opening.Accepted -> {
                            conn = opening.connection
                            LanTransport.encodeFrame(opening.connection.helloPayload)
                        }
                        is LanHostService.Opening.Refuse -> LanTransport.encodeFrame(opening.payload)
                    }
                }
                val plain = c.channel.open(frame)
                target.requests.add(typeOf(plain))
                return c.channel.seal(target.service.serve(c.peer, plain))
            }
        }
    }

    /**
     * [x] syncs with [y] as the app's coordinator does: icon states in its view and run only for a peer in its
     * `iconPeers`; what the peer's `features` answer says is recorded afterwards (as `SyncCoordinator`).
     */
    private fun syncWith(x: Dev, y: Dev): RunReport {
        val snap = x.store.load()
        val st = snap.sync!!
        val collections = y.id in st.collectionPeers
        val icons = x.icons && y.id in st.iconPeers
        val local = SyncMeta.localView(snap.records, snap.meta, st.deviceId, clock.now, collections, icons = icons)
        val client = LanClient(x.identity, gk1, x.counters, random, clock)
        val ex = client.exchange(
            y.pinned, local.states.values.sortedBy { it.itemId }, st.ownCounter, Direct(y), null,
            askFeatures = LanRemoval.featuresDue(st, y.id),
        )
        ex.collections?.let { LanFeatures.setPeer(y.id, it, x.store) }
        if (x.icons) ex.icons?.let { LanFeatures.setIconPeer(y.id, it, x.store) }
        val now = x.store.load()
        val run = SyncRunner.run(now, listOf(PeerView(y.id, ex.states)), st.deviceId, clock.now, collections = collections, icons = icons)
        x.store.commit(StoreChange(now.revision, run.records ?: now.records, run.meta ?: now.meta, now.sync))
        return run
    }

    private fun seed(dev: Dev) = dev.edit { s ->
        val withItem = s.copy(records = s.records + (N1 to CollectionCatalogTest.item(N1)))
        withItem.copy(records = ItemIcons.set(N1, ItemIcons.Choice.Glyph("key"), withItem, 1_800_000_000L)!!.records)
    }

    @Test fun both_sides_learn_icons_then_the_icon_travels() {
        val (a, b) = pair()
        seed(a)
        assertEquals(emptyList(), syncWith(a, b).issues)
        // First exchange: features learnt both ways; the view went before them, so no icon yet.
        assertEquals(listOf(b.id), a.state.iconPeers)
        assertEquals(listOf(a.id), b.state.iconPeers)
        assertNotNull(b.store.load().records[N1])
        assertNull(b.store.load().records[IC1])
        assertEquals(emptyList(), syncWith(a, b).issues)
        assertEquals(ItemIcons.Choice.Glyph("key"), ItemIcons.choice(N1, b.store.load()))
        // B changes it; A gets it back on the next exchange.
        b.edit { s -> s.copy(records = ItemIcons.set(N1, ItemIcons.Choice.Logo("github"), s, 1_800_000_100L)!!.records) }
        assertEquals(emptyList(), syncWith(a, b).issues)
        assertEquals(ItemIcons.Choice.Logo("github"), ItemIcons.choice(N1, a.store.load()))
    }

    @Test fun an_older_responder_never_gets_an_icon_state() {
        val (a, b) = pair(bIcons = false)
        seed(a)
        repeat(3) { assertEquals(emptyList(), syncWith(a, b).issues) }
        assertEquals(emptyList(), a.state.iconPeers, "its features answer does not name icons")
        assertEquals(emptyList(), b.state.iconPeers)
        assertNotNull(b.store.load().records[N1], "items still sync")
        assertNull(b.store.load().records[IC1])
    }

    @Test fun an_older_initiator_never_gets_an_icon_state() {
        val (a, b) = pair(aIcons = false)
        seed(b)
        repeat(3) { assertEquals(emptyList(), syncWith(a, b).issues) }
        // A runs every exchange without icons: it publishes none and strips what B sends.
        assertNotNull(a.store.load().records[N1])
        assertNull(a.store.load().records[IC1], "a run without icons strips them")
    }

    @Test fun a_responder_drops_icons_from_a_peer_it_does_not_list() {
        val (a, b) = pair()
        seed(a)
        // A wrongly lists B already (B never heard A's features): B's run with A has icons off.
        a.edit { s -> s.copy(sync = s.sync!!.copy(iconPeers = listOf(b.id), collectionPeers = listOf(b.id), rekeyPeers = listOf(b.id))) }
        b.edit { s -> s.copy(sync = s.sync!!.copy(collectionPeers = listOf(a.id))) }
        assertTrue(IC1 in SyncMeta.localView(a.store.load().records, a.store.load().meta, a.id, clock.now, icons = true).states.keys)
        assertEquals(emptyList(), syncWith(a, b).issues)
        assertNull(b.store.load().records[IC1], "dropped without a word")
        assertNotNull(b.store.load().records[N1])
    }

    @Test fun features_due_asks_a_peer_paired_before_icons_once_per_process() {
        val identity = SyncFixtures.identity("A")
        val group = "icon-features-due-" + System.nanoTime()
        val base = SyncGroupState(group, 1, ByteArray(32), identity, install, hasFolder = false)
        val peer = "peer-before-icons"
        val listed = base.copy(collectionPeers = listOf(peer), rekeyPeers = listOf(peer))
        assertTrue(LanRemoval.featuresDue(listed, peer))
        LanRemoval.noteFeaturesAsked(listed, peer)
        assertFalse(LanRemoval.featuresDue(listed, peer), "once per process")
        assertFalse(LanRemoval.featuresDue(listed.copy(iconPeers = listOf(peer)), peer))
        assertTrue(LanRemoval.featuresDue(base, peer), "a peer not in collectionPeers is always asked")
    }

    @Test fun features_answer_and_icon_peers_store() {
        val (a, b) = pair()
        // The host answers icons only when it reads them.
        val hostOn = LanMessages.parse(b.service.serve(LanPeers.entry(b.state, a.id)!!, LanMessages.encode(LanMessage.Features(LanFeatures.OURS))))
        assertEquals(LanMessage.Features(LanFeatures.OURS), hostOn)
        assertEquals(listOf(a.id), b.state.iconPeers)
        val (c, d) = pair(bIcons = false)
        val hostOff = LanMessages.parse(d.service.serve(LanPeers.entry(d.state, c.id)!!, LanMessages.encode(LanMessage.Features(LanFeatures.OURS))))
        assertEquals(LanMessage.Features(LanFeatures.OURS - LanFeatures.ICONS), hostOff)
        assertEquals(emptyList(), d.state.iconPeers)
        // A peer whose new list leaves icons out is taken off.
        LanMessages.parse(b.service.serve(LanPeers.entry(b.state, a.id)!!, LanMessages.encode(LanMessage.Features(listOf(LanFeatures.COLLECTIONS)))))
        assertEquals(emptyList(), b.state.iconPeers)
        // setIconPeer: true saved, false nothing to change.
        assertEquals(true, LanFeatures.setIconPeer("dev-x", true, a.store))
        assertEquals(false, LanFeatures.setIconPeer("dev-x", true, a.store))
        assertEquals(listOf("dev-x"), a.state.iconPeers)
        assertEquals(emptyList(), a.state.collectionPeers, "a separate list")
        assertTrue(LanFeatures.readsIcons(listOf("later", "icons")))
        assertFalse(LanFeatures.readsIcons(listOf("ICONS", "icons2")))
    }
}
