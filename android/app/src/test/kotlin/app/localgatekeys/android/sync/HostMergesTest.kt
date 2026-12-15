package app.localgatekeys.android.sync

import app.localgatekeys.core.engine.ConflictCopy
import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.records.SyncMeta
import org.junit.Assert.assertEquals
import org.junit.Test

/** The counts a Wi-Fi host's merge leaves for the phone's Sync screen (the host answers with the merged view). */
class HostMergesTest {
    private val phone = "B"
    private val id = noteRecord(1, "Phone").first
    private val phoneEdit = noteRecord(1, "Phone").second
    private val merged = noteRecord(1, "Merged").second
    private val pcEdit = noteRecord(1, "PC").second

    private fun meta(vv: Map<String, Long>) = SyncMeta("d", "b", null, vv, false, null)
    private fun state(vv: Map<String, Long>, item: JsonValue?, itemId: String = id) =
        ItemState(itemId, vv, item == null, if (item == null) 1L else null, item)

    private fun copyOf(item: JsonValue): ItemState {
        val cid = ConflictCopy.id(id, ConflictCopy.contentDigest(item))
        return ItemState(cid, mapOf("A" to 2L), false, null, JsonValue.Obj((item as JsonValue.Obj).fields + ("id" to JsonValue.Str(cid))))
    }

    // The phone's edit was first published in this run ({B:1} -> {B:2}); the host's answer knows a PC edit too.
    private val before = mapOf(id to meta(mapOf("A" to 1L, "B" to 1L)))
    private val sent = listOf(state(mapOf("A" to 1L, "B" to 2L), phoneEdit))

    @Test fun a_field_merge_on_the_host_counts_as_combined() {
        val answer = listOf(state(mapOf("A" to 2L, "B" to 2L), merged))
        assertEquals(HostMerges.Counts(merged = 1), HostMerges.infer(phone, before, sent, answer))
    }

    @Test fun a_conflict_copy_from_the_host_counts_as_a_conflict() {
        val answer = listOf(state(mapOf("A" to 2L, "B" to 2L), merged), copyOf(pcEdit))
        assertEquals(HostMerges.Counts(conflicts = 1), HostMerges.infer(phone, before, sent, answer))
    }

    @Test fun a_live_edit_against_a_delete_counts_as_a_conflict() {
        val answer = listOf(state(mapOf("A" to 2L, "B" to 2L), null))
        assertEquals(HostMerges.Counts(conflicts = 1), HostMerges.infer(phone, before, sent, answer))
    }

    @Test fun a_later_pc_edit_of_a_version_the_host_already_had_is_not_counted() {
        // The phone's version was published by an earlier run: the PC edited it afterwards, nothing was combined.
        val published = mapOf(id to meta(mapOf("A" to 1L, "B" to 2L)))
        val answer = listOf(state(mapOf("A" to 2L, "B" to 2L), pcEdit))
        assertEquals(HostMerges.Counts(), HostMerges.infer(phone, published, sent, answer))
    }

    @Test fun the_host_taking_the_phone_edit_as_it_is_is_not_counted() {
        val answer = listOf(state(mapOf("A" to 1L, "B" to 2L), phoneEdit))
        assertEquals(HostMerges.Counts(), HostMerges.infer(phone, before, sent, answer))
    }

    @Test fun a_concurrent_answer_is_left_to_the_phone_own_merge() {
        val answer = listOf(state(mapOf("A" to 2L, "B" to 1L), pcEdit))
        assertEquals(HostMerges.Counts(), HostMerges.infer(phone, before, sent, answer))
    }

    @Test fun versions_that_differ_only_in_timestamps_are_not_counted() {
        val w = phoneEdit as JsonValue.Obj
        val stamped = JsonValue.Obj(w.fields + ("updated_at" to JsonValue.Int(1_800_000_000)))
        val answer = listOf(state(mapOf("A" to 2L, "B" to 2L), stamped))
        assertEquals(HostMerges.Counts(), HostMerges.infer(phone, before, sent, answer))
    }

    // ---- shapes a desktop host really answers with (its vault stores the copy under its own id, label suffixed) ----

    private val pc = "pc-host"
    private val me = "phone-dev"

    private fun wire(itemId: String, vv: Map<String, Long>, json: String) =
        ItemState(itemId, vv, false, null, CanonicalJson.parse(json.toByteArray(Charsets.UTF_8)))

    private fun entry(id: String, label: String, at: Long, extra: String = "", password: String = "Maple-Orbit-7731") =
        """{"ns":"entry","record":{"created_at":1796164603,"id":"$id","kind":"web","label":"$label",$extra""" +
            """"password":"$password","policy":{"fill":"click","require_master_password":false,"save_prompts":true},""" +
            """"scope":{"origin":"https://shop.example.com"},"updated_at":$at,"username":"sam"},"schema":1,"updated_at":$at}"""

    private val shop = "146cc4f5-6a5d-4268-a195-3580745bb62a"
    private val shopBefore = mapOf(shop to meta(mapOf(pc to 1L)))

    // Phone's later label edit wins on the host: the copy holds the PC's label (the host's own previous version).
    private val phoneWinsSent = listOf(wire(shop, mapOf(pc to 1L, me to 1L), entry(shop, "ShopPhone", 1796164605)))
    private val phoneWinsAnswer = listOf(
        wire(shop, mapOf(pc to 2L, me to 1L), entry(shop, "ShopPhone", 1796164605)),
        wire("97e25833-5de6-59a1-935f-8d8ba4aad28e", mapOf(pc to 2L),
            entry("97e25833-5de6-59a1-935f-8d8ba4aad28e", "ShopPC (sync conflict)", 1796164604)),
    )

    @Test fun a_label_conflict_the_phone_won_on_the_host_counts_once() {
        assertEquals(HostMerges.Counts(conflicts = 1), HostMerges.infer(me, shopBefore, phoneWinsSent, phoneWinsAnswer))
    }

    // PC's later label edit wins on the host: the copy holds the phone's own sent label.
    private val pcWins = "49644f62-14eb-4796-b744-70da1275e72e"
    private val pcWinsCopy = "0ce9c711-fc82-5c31-9dad-165db8bb101b"
    private fun pcWinsEntry(id: String, label: String, at: Long) =
        entry(id, label, at).replace("\"created_at\":1796164603", "\"created_at\":1796164605")
    private val pcWinsSent = listOf(wire(pcWins, mapOf(pc to 1L, me to 1L), pcWinsEntry(pcWins, "ShopPhone", 1796164605)))
    private val pcWinsCopyState =
        wire(pcWinsCopy, mapOf(pc to 1L, me to 1L), pcWinsEntry(pcWinsCopy, "ShopPhone (sync conflict)", 1796164605))

    @Test fun a_label_conflict_the_pc_won_on_the_host_counts_once() {
        val answer = listOf(wire(pcWins, mapOf(pc to 2L, me to 1L), pcWinsEntry(pcWins, "ShopPC", 1796164606)), pcWinsCopyState)
        assertEquals(HostMerges.Counts(conflicts = 1),
            HostMerges.infer(me, mapOf(pcWins to meta(mapOf(pc to 1L))), pcWinsSent, answer))
    }

    // Phone's notes and PC's password combined on the host, no copy.
    private val fm = "d389b5c0-cc71-40a9-8703-55b1f573481e"
    private val fmBefore = mapOf(fm to meta(mapOf(pc to 1L)))
    private val notes = """"notes":"Security questions are in the safe.","""
    private val fmSent = listOf(wire(fm, mapOf(pc to 1L, me to 1L), entry(fm, "Shop", 1796164608, notes)))
    private val fmAnswer = wire(fm, mapOf(pc to 3L, me to 1L), entry(fm, "Shop", 1796164608, notes, "Cedar-Lamp-0912")
        .replace("\"policy\"", "\"password_history\":[{\"changed_at\":1796164606,\"password\":\"Maple-Orbit-7731\"}],\"policy\""))

    @Test fun a_field_merge_on_a_real_host_counts_as_combined() {
        assertEquals(HostMerges.Counts(merged = 1), HostMerges.infer(me, fmBefore, fmSent, listOf(fmAnswer)))
    }

    @Test fun a_new_copy_of_another_item_does_not_turn_a_merge_into_a_conflict() {
        val answer = listOf(fmAnswer, pcWinsCopyState)
        assertEquals(HostMerges.Counts(merged = 1), HostMerges.infer(me, fmBefore, fmSent, answer))
    }

    @Test fun a_copy_the_phone_already_knew_is_not_counted() {
        val known = shopBefore + ("97e25833-5de6-59a1-935f-8d8ba4aad28e" to meta(mapOf(pc to 2L)))
        assertEquals(HostMerges.Counts(), HostMerges.infer(me, known, phoneWinsSent, phoneWinsAnswer))
    }

    @Test fun a_copy_of_an_item_the_phone_did_not_publish_in_this_run_is_not_counted() {
        // The phone's version was already published: the host's copy was made elsewhere, earlier.
        val published = mapOf(shop to meta(mapOf(pc to 1L, me to 1L)))
        assertEquals(HostMerges.Counts(), HostMerges.infer(me, published, phoneWinsSent, phoneWinsAnswer))
    }
}
