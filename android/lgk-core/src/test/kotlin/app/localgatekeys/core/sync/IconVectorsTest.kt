package app.localgatekeys.core.sync

import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.engine.MergeOutcome
import app.localgatekeys.core.engine.PeerView
import app.localgatekeys.core.group.GroupKey
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.lan.LanFeatures
import app.localgatekeys.core.lan.LanMessages
import app.localgatekeys.core.lan.LanSyncException
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.records.RecordException
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.records.Wrapper
import app.localgatekeys.core.support.DetRand
import app.localgatekeys.core.support.FixedClock
import app.localgatekeys.core.support.MergeVectors.arr
import app.localgatekeys.core.support.MergeVectors.obj
import app.localgatekeys.core.support.MergeVectors.str
import app.localgatekeys.core.support.SyncFixtures
import app.localgatekeys.core.support.Vectors
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Custom item icons against `tests/vectors/item_icons/` (contract 2026-11-30 I7), written by
 * `scripts/make_item_icon_vectors.py` from the desktop code: the icon states, the folder capability file and `features`
 * messages, and the picture header cases.
 */
class IconVectorsTest {
    private val now = 1_800_000_000L

    private fun doc(name: String): Map<String, JsonValue> = Vectors.json(Vectors.file("item_icons/$name")).let { obj(it) }

    private fun int(v: JsonValue?): Long = (v as JsonValue.Int).v

    private fun state(id: String, wrapper: JsonValue?) = ItemState(id, mapOf("dev-x" to 1L), false, null, wrapper)

    private fun reason(block: () -> Unit): String? = try {
        block()
        null
    } catch (e: RecordException) {
        e.reason
    } catch (e: LanSyncException) {
        e.reason
    }

    @Test fun constants_match_the_vectors() {
        val d = doc("states.json")
        assertEquals(str(d["ns"]), IconStates.NAMESPACE)
        assertEquals(str(d["prefix"]), IconStates.PREFIX)
        assertEquals(int(d["schema"]), Wrapper.SCHEMA)
        assertEquals(int(d["max_picture_icons"]), IconStates.MAX_PICTURES.toLong())
        assertEquals(arr(d["glyphs"]).map { str(it) }, IconStates.GLYPHS.sorted())
        val p = doc("picture.json")
        assertEquals(int(p["max_bytes"]), IconStates.MAX_PNG_BYTES.toLong())
        assertEquals(int(p["max_side"]), IconStates.MAX_SIDE.toLong())
    }

    @Test fun valid_states_are_accepted_as_they_are_with_the_engine_digest() {
        val valid = arr(doc("states.json")["valid"]).map { obj(it) }
        assertTrue(valid.size >= 5)
        for (v in valid) {
            val name = str(v["name"])
            val id = str(v["id"])!!
            val wrapper = v["wrapper"]!!
            val record = IconStates.unwrap(state(id, wrapper), isCopy = false)
            assertEquals(obj(obj(wrapper)["record"]), record, name)
            assertNotNull(IconStates.checked(id, wrapper), name)
            assertEquals(str(v["digest"]), SyncMeta.digest(wrapper), name)
            // The same wrapper written by this build is byte for byte the vector's.
            assertEquals(wrapper, IconStates.wrapper(obj(wrapper)["record"]!!), name)
        }
    }

    @Test fun malformed_states_give_the_expected_reason() {
        val malformed = arr(doc("states.json")["malformed"]).map { obj(it) }
        assertTrue(malformed.size >= 40)
        for (m in malformed) {
            val id = str(m["id"])!!
            val name = str(m["name"])
            assertEquals(str(m["reason"]), reason { IconStates.unwrap(state(id, m["wrapper"]), isCopy = false) }, name)
            assertNull(IconStates.checked(id, m["wrapper"]), name)
            // The runner's check of a remote upsert with icons on gives the same answer.
            assertEquals(
                str(m["reason"]),
                SyncRunner.check(state(id, m["wrapper"]), emptyMap(), null, collections = false, heirLocal = null, icons = true),
                name,
            )
        }
    }

    @Test fun ids_say_which_are_icon_states_and_which_are_reserved() {
        for (c in arr(doc("states.json")["ids"]).map { obj(it) }) {
            val id = str(c["id"])!!
            assertEquals((c["icon_state_id"] as JsonValue.Bool).v, IconStates.isStateId(id), id)
            val reserved = IconStates.isStateId(id) || CollectionStates.isStateId(id) || Wrapper.isLicenseId(id) || Wrapper.isHeirId(id)
            assertEquals((c["reserved"] as JsonValue.Bool).v, reserved, id)
        }
    }

    @Test fun a_conflict_copy_of_an_icon_state_is_dropped_without_a_word() {
        val cc = obj(doc("states.json")["conflict_copy"])
        assertEquals("dropped", str(cc["expected"]))
        val id = str(cc["id"])!!
        val copy = ItemState(id, mapOf("dev-b" to 1L), false, null, cc["wrapper"])
        val item = str(obj(obj(cc["wrapper"])["record"])["item_id"])!!
        val records = mapOf(item to CollectionCatalogTest.item(item))
        val outcome = MergeOutcome(emptyList(), emptyList(), emptyList(), listOf(copy))
        val r = SyncMeta.applyRemote(outcome, records, emptyMap(), "dev-a", now, emptyMap(), icons = true)
        assertEquals(records, r.records)
        assertEquals(emptyMap(), r.meta)
        assertEquals(0, r.applied)
        // The runner: no issue, nothing stored, whether icons are on or off.
        for (icons in listOf(true, false)) {
            val report = SyncRunner.run(StoreSnapshot(records = records), listOf(PeerView("dev-b", listOf(copy))), "dev-a", now, icons = icons)
            assertEquals(emptyList(), report.issues, "icons=$icons")
            assertNull(report.records?.get(id), "icons=$icons")
        }
    }

    @Test fun the_tombstone_is_a_deleted_state_without_an_item() {
        val t = obj(doc("states.json")["tombstone"])
        assertEquals(JsonValue.Bool(true), t["deleted"])
        assertEquals(JsonValue.Null, t["item"])
        assertTrue(IconStates.isStateId(str(t["id"])!!))
    }

    @Test fun lgkicon_capability_file_and_features_messages() {
        val d = doc("capability.json")
        val gk = GroupKey(str(d["group_id"])!!, int(d["epoch"]), Vectors.hex(str(d["group_key_hex"])!!))
        val a = SyncFixtures.identity(str(d["device"])!!)
        val signer = str(d["signer_b64"])!!
        assertEquals(Base64Std.encode(a.signingPublicKey), signer)
        val f = FeatureCapability.Feature.ICONS
        assertEquals(str(d["feature"]), LanFeatures.ICONS)
        assertEquals(str(obj(d["suffixes"])["icons"]), f.suffix)
        assertEquals(str(obj(d["suffixes"])["icons_sig"]), f.signatureSuffix)
        val icon = obj(d["lgkicon"])
        assertEquals(int(icon["counter"]), f.counter.toLong())
        fun file(o: Map<String, JsonValue>) = Base64Std.decodeStrict(str(o["file_b64"])!!) to Base64Std.decodeStrict(str(o["sig_b64"])!!)
        val (raw, sig) = file(icon)
        assertTrue(FeatureCapability.verify(raw, sig, gk, a.deviceId, signer, f))
        assertFalse(FeatureCapability.verify(raw, sig, gk, a.deviceId, signer, FeatureCapability.Feature.COLLECTIONS))
        assertFalse(FeatureCapability.verify(raw, sig, gk, SyncFixtures.identity("B").deviceId, signer, f))
        assertFalse(FeatureCapability.verify(raw, sig, gk, a.deviceId, null, f))
        val copied = obj(d["lgkcol_copied_as_lgkicon"])
        val (colRaw, colSig) = file(copied)
        assertEquals((copied["capable"] as JsonValue.Bool).v, FeatureCapability.verify(colRaw, colSig, gk, a.deviceId, signer, f))
        assertFalse(FeatureCapability.verify(colRaw, colSig, gk, a.deviceId, signer, f))
        val (mine, mineSig) = FeatureCapability.encode(gk, a, f, FixedClock(now), DetRand("icons"))
        assertTrue(FeatureCapability.verify(mine, mineSig, gk, a.deviceId, signer, f))

        assertEquals(arr(d["features"]).map { str(it) }, LanFeatures.OURS)
        assertContentEquals(str(d["features_message"])!!.toByteArray(Charsets.US_ASCII), LanFeatures.encode(LanFeatures.OURS))
        for (m in arr(d["messages"]).map { obj(it) }) {
            val raw2 = str(m["raw"])!!.toByteArray(Charsets.UTF_8)
            val name = str(m["name"])
            var parsed: List<String>? = null
            assertEquals(str(m["verdict"]), reason { parsed = LanFeatures.parse(raw2) } ?: "ok", name)
            assertEquals((m["icon_peer"] as JsonValue.Bool).v, parsed?.let { LanFeatures.readsIcons(it) } ?: false, name)
            // The live parser agrees.
            val live = reason { LanMessages.parse(raw2) }
            if (str(m["verdict"]) == "ok") assertNull(live, name) else assertEquals(str(m["verdict"]), live, name)
        }
    }

    @Test fun picture_header_cases() {
        for (c in arr(doc("picture.json")["cases"]).map { obj(it) }) {
            val name = str(c["name"])
            val b64 = str(c["b64"])!!
            val raw = Base64Std.decodeStrict(b64)
            assertEquals(int(c["bytes"]), raw.size.toLong(), name)
            val accept = (c["accept"] as JsonValue.Bool).v
            assertEquals(accept, IconStates.pngBytesOk(raw), name)
            assertEquals(accept, IconStates.pngTextOk(b64), name)
            assertEquals(accept, IconStates.choiceOk("png", JsonValue.Str(b64)), name)
        }
    }
}
