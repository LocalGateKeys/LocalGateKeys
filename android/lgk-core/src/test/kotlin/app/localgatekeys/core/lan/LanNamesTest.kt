package app.localgatekeys.core.lan

import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.SystemClock
import app.localgatekeys.core.primitives.SystemRandomSource
import app.localgatekeys.core.support.MemoryCounterStore
import app.localgatekeys.core.support.MemoryStore
import app.localgatekeys.core.support.SyncFixtures
import app.localgatekeys.core.support.Vectors
import app.localgatekeys.core.sync.StoreSnapshot
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Device names over Wi-Fi sync ([LanMessage.Name], docs/formats/LAN_SYNC_V3.md section 5; desktop tests/test_lan_names.py). */
class LanNamesTest {
    private val install = "android-install-0001"

    private fun peer(who: String, name: String? = null): LanPeer {
        val i = SyncFixtures.identity(who)
        return LanPeer(i.deviceId, "g", name, null, i.signingPublicKey, i.exchangePublicKey)
    }

    private fun host(peers: List<LanPeer>, own: String? = "Pixel", licenceOnly: Boolean = false): Pair<MemoryStore, LanHostService> {
        val base = LanPeers.createWifiGroup(install, SystemRandomSource())
        val state = base.copy(lanPeers = peers.map { LanPeer(it.deviceId, base.groupId, it.name, null, it.signingPublic, it.exchangePublic) })
        val store = MemoryStore(StoreSnapshot(sync = state))
        val svc = LanHostService(
            store, install, HelloCounterSource(MemoryCounterStore(), SystemClock()), SystemRandomSource(), SystemClock(),
            licenceOnly = { licenceOnly }, ownName = { own },
        )
        return store to svc
    }

    private fun listed(store: MemoryStore, id: String) = LanPeers.entry(store.load().sync!!, id)!!

    @Test
    fun message_round_trips_and_bad_names_are_bad_messages() {
        val m = LanMessage.Name("dev-1", "Office PC")
        assertEquals(m, LanMessages.parse(LanMessages.encode(m)))
        assertEquals("""{"device_id":"dev-1","name":"Office PC","type":"name"}""", String(LanMessages.encode(m)))
        for (bad in listOf(
            """{"device_id":"d","name":"","type":"name"}""", """{"device_id":"d","name":"a\nb","type":"name"}""",
            """{"device_id":"d","name":5,"type":"name"}""", """{"name":"x","type":"name"}""",
            """{"device_id":"d","extra":1,"name":"x","type":"name"}""",
        )) {
            val e = assertFailsWith<LanSyncException>(bad) { LanMessages.parse(bad.toByteArray()) }
            assertEquals("bad-message", e.reason)
        }
    }

    @Test
    fun an_old_pairing_gets_the_name_and_a_rename_arrives() {
        val (store, svc) = host(listOf(peer("A")))
        val a = listed(store, SyncFixtures.identity("A").deviceId)
        val reply = LanMessages.parse(svc.serve(a, LanMessages.encode(LanMessage.Name(a.deviceId, "Office PC"))))
        assertEquals(LanMessage.Name(store.load().sync!!.deviceId, "Pixel"), reply)
        assertEquals("Office PC", listed(store, a.deviceId).name)
        svc.serve(a, LanMessages.encode(LanMessage.Name(a.deviceId, "Study PC")))
        assertEquals("Study PC", listed(store, a.deviceId).name)
    }

    @Test
    fun a_name_claimed_for_another_device_is_ignored() {
        val (store, svc) = host(listOf(peer("A"), peer("C")))
        val a = listed(store, SyncFixtures.identity("A").deviceId)
        val c = SyncFixtures.identity("C").deviceId
        val reply = LanMessages.parse(svc.serve(a, LanMessages.encode(LanMessage.Name(c, "Forged"))))
        assertTrue(reply is LanMessage.Name)
        assertNull(listed(store, c).name)
        assertNull(listed(store, a.deviceId).name)
    }

    @Test
    fun without_an_own_name_or_licence_only_it_answers_like_an_older_app() {
        for ((store, svc) in listOf(host(listOf(peer("A")), own = null), host(listOf(peer("A")), licenceOnly = true))) {
            val a = listed(store, SyncFixtures.identity("A").deviceId)
            assertEquals(LanMessage.Error("bad-message"), LanMessages.parse(svc.serve(a, LanMessages.encode(LanMessage.Name(a.deviceId, "X")))))
            assertNull(listed(store, a.deviceId).name)
        }
    }

    @Test
    fun shared_vectors() {
        val doc = (CanonicalJson.parse(Vectors.sync("lan/v3/names.json").readBytes()) as JsonValue.Obj).fields
        for (c in (doc["messages"] as JsonValue.Arr).items) {
            val o = (c as JsonValue.Obj).fields
            val text = (o["text"] as JsonValue.Str).v
            val ok = runCatching { LanMessages.parse(text.toByteArray()) }.isSuccess
            assertEquals((o["verdict"] as JsonValue.Str).v == "ok", ok, text)
        }
        val who = listOf("A", "C").associateBy { SyncFixtures.identity(it).deviceId }
        for (s in (doc["scenarios"] as JsonValue.Arr).items) {
            val o = (s as JsonValue.Obj).fields
            if (o["older"] == JsonValue.Bool(true)) continue
            val before = (o["stored_before"] as JsonValue.Obj).fields
            val (store, svc) = host(before.map { (id, n) -> peer(who.getValue(id), (n as? JsonValue.Str)?.v) },
                own = (((o["reply"] as JsonValue.Obj).fields["name"]) as JsonValue.Str).v)
            val p = listed(store, (o["peer"] as JsonValue.Str).v)
            svc.serve(p, CanonicalJson.encode(o["message"]!!, Dialect.ASCII))
            for ((id, n) in (o["stored_after"] as JsonValue.Obj).fields) {
                assertEquals((n as? JsonValue.Str)?.v, listed(store, id).name, (o["case"] as JsonValue.Str).v)
            }
        }
    }
}
