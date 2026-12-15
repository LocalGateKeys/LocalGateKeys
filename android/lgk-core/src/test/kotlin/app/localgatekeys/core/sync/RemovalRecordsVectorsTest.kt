package app.localgatekeys.core.sync

import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.keyring.Keyring
import app.localgatekeys.core.keyring.KeyringException
import app.localgatekeys.core.lan.LanPeer
import app.localgatekeys.core.group.GroupKey
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.support.MergeVectors.arr
import app.localgatekeys.core.support.MergeVectors.obj
import app.localgatekeys.core.support.MergeVectors.str
import app.localgatekeys.core.support.SyncFixtures
import app.localgatekeys.core.support.Vectors
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Removal records v2 (`tests/vectors/sync/removal/records.json`) and the same-epoch keyring drop
 * (`tests/vectors/sync/keyring_drop.json`); desktop `tests/test_removal_records.py` and `test_removal_records_state.py`.
 */
class RemovalRecordsVectorsTest {
    private val doc = Vectors.json(Vectors.sync("removal/records.json")).obj().fields
    private val group = str(doc["group_id"])!!
    private fun long(v: JsonValue?): Long = (v as JsonValue.Int).v
    private fun b64(v: JsonValue?): ByteArray = Base64Std.decodeStrict(str(v)!!)
    private fun signers(v: JsonValue?): Map<String, ByteArray> = obj(v).mapValues { b64(it.value) }
    private fun b64List(v: JsonValue?): List<ByteArray> = arr(v).map { b64(it) }
    private fun hex(b: ByteArray) = Vectors.hexString(b)

    private val a = SyncFixtures.identity("A")
    private val b = SyncFixtures.identity("B")
    private val c = SyncFixtures.identity("C")
    private val t = 1790000600L

    private fun record(signer: String, device: String, kind: String = "drop", epoch: Long = 1, g: String = group): ByteArray {
        val ids = mapOf("A" to a, "B" to b, "C" to c)
        return RemovalRecords.make(ids.getValue(signer), kind, g, ids[device]?.deviceId ?: device, epoch, t)
    }

    @Test fun constants_match() {
        val k = obj(doc["constants"])
        assertEquals(str(k["label"]), RemovalRecords.LABEL.toString(Charsets.UTF_8))
        assertEquals(long(k["format"]), RemovalRecords.FORMAT)
        assertEquals(long(k["max_record_bytes"]), RemovalRecords.MAX_RECORD_BYTES.toLong())
        assertEquals(long(k["max_records"]), RemovalRecords.MAX_RECORDS.toLong())
        assertEquals(long(k["max_per_signer"]), RemovalRecords.MAX_PER_SIGNER.toLong())
        assertEquals(str(k["suffix"]), RemovalRecords.SUFFIX)
        assertEquals(str(k["feature"]), RemovalRecords.FEATURE)
        assertEquals(arr(k["kinds"]).map { str(it) }, RemovalRecords.KINDS)
        val devices = obj(doc["devices"])
        for ((name, id) in listOf("A" to a, "B" to b, "C" to c)) {
            val d = obj(devices[name])
            assertEquals(str(d["device_id"]), id.deviceId)
            assertEquals(str(d["signing_public_b64"]), Base64Std.encode(id.signingPublicKey))
        }
    }

    @Test fun writer_is_byte_identical() {
        val cases = arr(doc["writer"]).map { obj(it) }
        assertEquals(2, cases.size)
        for (w in cases) {
            val body = obj(w["body"])
            val id = SyncFixtures.identity(str(w["signer"])!!)
            assertEquals(str(body["signer"]), id.deviceId)
            var signed: ByteArray? = null
            val raw = RemovalRecords.make(
                str(body["kind"])!!, str(body["group_id"])!!, str(body["device_id"])!!, long(body["epoch"]),
                str(body["signer"])!!, long(body["issued_at"]),
            ) { m -> signed = m; id.sign(m) }
            assertEquals(str(w["record_text"]), raw.toString(Charsets.UTF_8), str(w["name"]))
            assertEquals(str(w["signed_message_hex"]), hex(signed!!), str(w["name"]))
            assertContentEquals(raw, RemovalRecords.make(id, str(body["kind"])!!, str(body["group_id"])!!, str(body["device_id"])!!, long(body["epoch"]), long(body["issued_at"])))
        }
    }

    @Test fun every_verify_case_as_python() {
        val cases = arr(doc["verify"]).map { obj(it) }
        assertEquals(15, cases.size)
        val wrong = ArrayList<String>()
        for (v in cases) {
            val name = str(v["name"])!!
            val raw = b64(v["record_b64"])
            str(v["record_text"])?.let { assertEquals(it, raw.toString(Charsets.UTF_8), name) }
            val exp = obj(v["expected"])
            val got: Any = try {
                RemovalRecords.verify(raw, group, signers(v["signers"]))
            } catch (e: RecordException) {
                e.code
            }
            if ((exp["accept"] as JsonValue.Bool).v) {
                val r = obj(exp["record"])
                if (got !is RemovalRecord || got.kind != str(r["kind"]) || got.groupId != str(r["group_id"]) ||
                    got.deviceId != str(r["device_id"]) || got.epoch != long(r["epoch"]) || got.signer != str(r["signer"]) ||
                    got.issuedAt != long(r["issued_at"]) || !got.raw.contentEquals(raw)
                ) {
                    wrong.add("$name: $got")
                }
            } else if (got != str(exp["code"])) {
                wrong.add("$name: got $got, want ${str(exp["code"])}")
            }
        }
        assertTrue(wrong.isEmpty(), wrong.joinToString("\n"))
    }

    private fun check(m: Map<String, JsonValue>, got: Merged, name: String) {
        assertEquals(arr(m["kept_b64"]).map { str(it) }, got.kept.map { Base64Std.encode(it) }, name)
        assertEquals(arr(m["new_b64"]).map { str(it) }, got.new.map { Base64Std.encode(it.raw) }, name)
        assertEquals(arr(m["refused_b64"]).map { str(it) }, got.refused.map { Base64Std.encode(it.raw) }, name)
        assertEquals(arr(m["full_b64"]).map { str(it) }, got.full.map { Base64Std.encode(it.raw) }, name)
        assertEquals(arr(m["conflicts"]).map { p -> arr(p).map { str(it) } }, got.conflicts.map { listOf(it.first, it.second) }, name)
    }

    @Test fun every_merge_case_as_python() {
        val cases = arr(doc["merge"]).map { obj(it) }
        assertEquals(20, cases.size)
        for (m in cases) {
            val name = str(m["name"])!!
            val incoming = b64List(m["incoming_b64"])
            for (order in listOf(incoming, incoming.reversed())) { // the result does not depend on the incoming order
                check(m, RemovalRecords.merge(b64List(m["known_b64"]), order, group, signers(m["signers"])), name)
            }
        }
        val names = cases.map { str(it["name"]) }.toSet()
        assertTrue(names.containsAll(listOf("removed-signer", "backdated-retaliation", "mirror-of-known", "mutual-removal", "per-signer-quota", "cap")))
        val cap = cases.first { str(it["name"]) == "cap" }
        assertEquals(RemovalRecords.MAX_RECORDS, arr(cap["kept_b64"]).size)
        assertEquals(RemovalRecords.MAX_PER_SIGNER, arr(cap["full_b64"]).size)
    }

    @Test fun every_note_case_as_python() {
        val cases = arr(doc["note"]).map { obj(it) }
        assertEquals(6, cases.size)
        for (m in cases) {
            val name = str(m["name"])!!
            val noteRemoved = arr(m["note_removed"]).map { str(it)!! }
            val (rest, voided) = RemovalRecords.voidByNote(b64List(m["known_b64"]), group, noteRemoved, arr(m["members"]).map { str(it)!! })
            assertEquals(arr(m["voided_b64"]).map { str(it) }, voided.map { Base64Std.encode(it.raw) }, name)
            val incoming = b64List(m["incoming_b64"])
            for (order in listOf(incoming, incoming.reversed())) {
                check(m, RemovalRecords.merge(rest, order, group, signers(m["signers"]), noteRemoved), name)
            }
        }
        assertTrue(cases.map { str(it["name"]) }.containsAll(listOf("note-refuses-the-mirror", "note-voids-the-retaliation")))
    }

    @Test fun make_refuses_self_and_bad_fields() {
        assertEquals("self-signed", assertFailsWith<RecordException> { record("A", "A") }.code)
        assertEquals("malformed", assertFailsWith<RecordException> { record("A", "C", kind = "gone") }.code)
        assertEquals("malformed", assertFailsWith<RecordException> { record("A", "C", epoch = 0) }.code)
        assertEquals("malformed", assertFailsWith<RecordException> { record("A", "bad id/") }.code)
    }

    @Test fun parse_rejects_floats_bools_and_reencoded_bytes() {
        val raw = record("A", "C").toString(Charsets.UTF_8)
        for (bad in listOf(raw.replace("\"format\":2", "\"format\":2.0"), raw.replace("\"format\":2", "\"format\":true"),
            raw.replace("\"epoch\":1", "\"epoch\":9007199254740992"), raw.replace(",", ", "), " $raw")) {
            assertEquals("malformed", assertFailsWith<RecordException> { RemovalRecords.parse(bad.toByteArray()) }.code, bad)
        }
    }

    // ---- state ------------------------------------------------------------------------------------

    private fun state(
        who: String = "A",
        keyring: ByteArray? = null,
        unacked: List<String> = emptyList(),
        lanPeers: List<LanPeer> = emptyList(),
        pin: Boolean = true,
        membersEpoch: Long = 1,
        recordSigners: Map<String, String> = emptyMap(),
    ): SyncGroupState {
        val gk = SyncFixtures.epochKey("1")
        val id = SyncFixtures.identity(who)
        val s = SyncGroupState(
            gk.groupId, 1, gk.key, id, SyncFixtures.INSTALL, keyring = keyring, unackedMembers = unacked,
            members = listOf(a, b, c).map { it.deviceId }, lanPeers = lanPeers, membersEpoch = membersEpoch,
            collectionPeers = listOf(c.deviceId), witnessPeers = listOf(c.deviceId), attachmentPeers = listOf(c.deviceId),
            heirPeers = listOf(c.deviceId), rekeyPeers = listOf(b.deviceId, c.deviceId), recordSigners = recordSigners,
        )
        return if (pin) RemovalRecords.pinSigners(s) else s // a folder run pinned the members' keys
    }

    private fun peer(id: app.localgatekeys.core.lan.DeviceIdentity, revoked: Boolean = false) =
        LanPeer(id.deviceId, group, signingPublic = id.signingPublicKey, exchangePublic = id.exchangePublicKey, revoked = revoked)

    private val ring1 = Vectors.sync("keyring_epoch1.json").readBytes()

    @Test fun apply_revokes_and_drops_the_removed_device_everywhere() {
        val s = state(lanPeers = listOf(peer(b), peer(c)))
        val (u, new) = RemovalRecords.apply(s, listOf(record("B", "C")))
        assertEquals(1, new.size)
        assertEquals(listOf(Base64Std.encode(record("B", "C"))), u.removals)
        assertTrue(u.lanPeers.first { it.deviceId == c.deviceId }.revoked)
        assertEquals(listOf(a.deviceId, b.deviceId), u.members)
        assertEquals(listOf(b.deviceId), u.rekeyPeers)
        assertTrue(u.collectionPeers.isEmpty() && u.witnessPeers.isEmpty() && u.attachmentPeers.isEmpty() && u.heirPeers.isEmpty())
        assertEquals(setOf(c.deviceId), RemovalRecords.removedDeviceIds(u))
        // Idempotent: the same record again changes nothing.
        val (again, none) = RemovalRecords.apply(u, listOf(record("B", "C")))
        assertTrue(none.isEmpty())
        assertEquals(u, again)
    }

    @Test fun apply_keeps_a_record_naming_this_device_and_changes_nothing_else() {
        val s = state(who = "C", lanPeers = listOf(peer(b)))
        val (u, new) = RemovalRecords.apply(s, listOf(record("B", "C")))
        assertEquals(1, new.size)
        assertEquals(b.deviceId, RemovalRecords.removedBy(u))
        assertEquals(s.members, u.members)
        assertEquals(s.rekeyPeers, u.rekeyPeers)
    }

    @Test fun apply_refuses_unverified_incoming() {
        val s = state() // no keyring, no Wi-Fi peers: only A's own key
        val (u, new) = RemovalRecords.apply(s, listOf(record("B", "C")))
        assertTrue(new.isEmpty())
        assertEquals(s, u)
    }

    @Test fun trusted_signers_exclude_unacked_removed_revoked_and_conflicting() {
        val withRing = state(keyring = ring1, unacked = listOf(c.deviceId))
        assertEquals(setOf(a.deviceId, b.deviceId), RemovalRecords.trustedSigners(withRing).keys)
        val removed = RemovalRecords.apply(state(keyring = ring1), listOf(record("A", "C"))).state
        assertEquals(setOf(a.deviceId, b.deviceId), RemovalRecords.trustedSigners(removed).keys)
        val wifi = state(lanPeers = listOf(peer(b), peer(c, revoked = true)))
        assertEquals(setOf(a.deviceId, b.deviceId), RemovalRecords.trustedSigners(wifi).keys)
        val conflict = state(keyring = ring1, lanPeers = listOf(LanPeer(b.deviceId, group, signingPublic = c.signingPublicKey, exchangePublic = b.exchangePublicKey)))
        assertEquals(setOf(a.deviceId, c.deviceId), RemovalRecords.trustedSigners(conflict).keys)
        // No source replaces this device's own key.
        val own = state(lanPeers = listOf(LanPeer(a.deviceId, group, signingPublic = b.signingPublicKey, exchangePublic = b.exchangePublicKey)))
        assertContentEquals(a.signingPublicKey, RemovalRecords.trustedSigners(own)[a.deviceId])
        // The QR-paired host the app keeps outside lanPeers counts as a Wi-Fi peer.
        val paired = peer(b).pinned
        assertEquals(setOf(a.deviceId, b.deviceId), RemovalRecords.trustedSigners(state(), paired).keys)
    }

    // ---- pins, reports and the rotation note (fix wave R2, R4, rounds 3 and 4) -----------------------

    private val other = app.localgatekeys.core.lan.DeviceIdentity.generate(random = app.localgatekeys.core.support.DetRand("other"))
    private fun k64(id: app.localgatekeys.core.lan.DeviceIdentity) = Base64Std.encode(id.signingPublicKey)
    private fun ringState(
        who: String = "A",
        lanPeers: List<LanPeer> = emptyList(),
        pin: Boolean = true,
        membersEpoch: Long = 1,
        recordSigners: Map<String, String> = emptyMap(),
    ) = state(who, keyring = ring1, lanPeers = lanPeers, pin = pin, membersEpoch = membersEpoch, recordSigners = recordSigners)

    private fun noteOf(s: SyncGroupState, removed: List<String>, signer: app.localgatekeys.core.lan.DeviceIdentity = s.identity): Note {
        val gk = GroupKey(s.groupId, s.epoch, s.key)
        return RotationNote.verify(RotationNote.make(gk, removed, signer), gk)
    }

    private fun pair(x: String, y: String) = listOf(x, y).sorted().joinToString(": ")

    @Test fun member_is_trusted_only_with_a_matching_pin() {
        assertEquals(setOf(a.deviceId), RemovalRecords.trustedSigners(ringState(pin = false)).keys)
        val swapped = ringState(pin = false, recordSigners = mapOf(b.deviceId to k64(other), c.deviceId to k64(c)))
        assertEquals(setOf(a.deviceId, c.deviceId), RemovalRecords.trustedSigners(swapped).keys)
        assertEquals(setOf(b.deviceId), RemovalRecords.changedSigners(swapped, mapOf(b.deviceId to k64(b))))
        val r = RemovalRecords.apply(swapped, listOf(record("B", "C")))
        assertTrue(r.new.isEmpty())
        assertEquals(swapped, r.state)
    }

    @Test fun pins_keep_the_first_key_and_confirming_repins() {
        val pinned = RemovalRecords.pinSigners(ringState(pin = false, recordSigners = mapOf(b.deviceId to k64(other))))
        assertEquals(k64(other), pinned.recordSigners[b.deviceId]) // never replaced
        assertEquals(k64(c), pinned.recordSigners[c.deviceId]) // the missing one added
        val repinned = RemovalRecords.repinSigners(pinned, listOf(b.deviceId))
        assertEquals(k64(b), repinned.recordSigners[b.deviceId])
        assertTrue(b.deviceId in RemovalRecords.trustedSigners(repinned))
    }

    @Test fun pins_are_capped_and_drop_dead_ids_first() {
        val dead = (0 until RemovalRecords.MAX_RECORD_SIGNERS).associate { "dead-%03d".format(it) to k64(other) }
        val pinned = RemovalRecords.pinSigners(ringState(pin = false, recordSigners = dead))
        assertEquals(setOf(b.deviceId, c.deviceId), pinned.recordSigners.keys)
    }

    @Test fun legacy_state_members_are_not_record_signers() {
        val wifi = app.localgatekeys.core.lan.DeviceIdentity.generate(random = app.localgatekeys.core.support.DetRand("wifi-only"))
        val s = ringState(membersEpoch = 0, lanPeers = listOf(peer(wifi)))
        assertEquals(setOf(a.deviceId, wifi.deviceId), RemovalRecords.trustedSigners(s).keys)
    }

    @Test fun apply_reports_a_refused_record_naming_this_device() {
        val removedC = RemovalRecords.apply(ringState(), listOf(record("B", "C"))).state
        val r = RemovalRecords.apply(removedC, listOf(record("C", "A")))
        assertTrue(r.new.isEmpty())
        assertEquals(removedC, r.state)
        assertEquals(listOf("removal-refused" to c.deviceId), r.issues)
    }

    @Test fun apply_with_a_bound_note_refuses_the_lost_devices_mirror() {
        var s = RemovalRecords.apply(ringState(), listOf(record("A", "B"))).state
        s = s.copy(rotationNote = noteOf(s, listOf(b.deviceId)).raw, noteBound = true)
        val r = RemovalRecords.apply(s, listOf(record("B", "A")))
        assertTrue(r.new.isEmpty())
        assertEquals(setOf(b.deviceId), RemovalRecords.removedDeviceIds(r.state))
        assertEquals(listOf("removal-refused" to b.deviceId), r.issues)
    }

    @Test fun apply_ignores_a_note_not_bound_to_its_epoch() {
        var s = RemovalRecords.apply(ringState(), listOf(record("A", "B"))).state
        s = s.copy(rotationNote = noteOf(s, listOf(b.deviceId)).raw)
        val r = RemovalRecords.apply(s, listOf(record("B", "A")))
        assertEquals(listOf(a.deviceId), r.new.map { it.deviceId })
        assertEquals(listOf("removal-conflict" to pair(a.deviceId, b.deviceId)), r.issues)
    }

    @Test fun apply_ignores_a_note_that_lists_this_device() {
        val s = RemovalRecords.apply(ringState(), listOf(record("B", "C"))).state
        val note = noteOf(s, listOf(a.deviceId, b.deviceId), signer = c)
        val r = RemovalRecords.apply(s, listOf(record("B", "dev-y")), note = note, members = setOf(c.deviceId))
        assertTrue(r.voided.isEmpty())
        assertEquals(setOf(c.deviceId, "dev-y"), RemovalRecords.removedDeviceIds(r.state))
        val bound = s.copy(rotationNote = note.raw, noteBound = true)
        assertTrue(RemovalRecords.apply(bound, listOf(record("C", "dev-y"))).issues.isEmpty())
        assertEquals(bound, RemovalRecords.apply(bound, emptyList()).state)
    }

    @Test fun apply_voids_only_with_the_note_of_the_epoch_being_adopted() {
        val early = RemovalRecords.apply(ringState(lanPeers = listOf(peer(c))), listOf(record("B", "C"), record("A", "dev-x"))).state
        assertEquals(setOf(c.deviceId, "dev-x"), RemovalRecords.removedDeviceIds(early))
        assertEquals(listOf(true), early.lanPeers.map { it.revoked })
        val note = noteOf(early, listOf(b.deviceId))
        val r = RemovalRecords.apply(early, emptyList(), note = note, members = setOf(a.deviceId, c.deviceId))
        assertEquals(setOf("dev-x"), RemovalRecords.removedDeviceIds(r.state))
        assertEquals(listOf(c.deviceId), r.voided.map { it.deviceId })
        assertEquals(listOf("removal-voided" to "${b.deviceId}: ${c.deviceId}"), r.issues)
        assertEquals(listOf(false), r.state.lanPeers.map { it.revoked })
        val bound = r.state.copy(rotationNote = note.raw, noteBound = true)
        assertTrue(RemovalRecords.apply(bound, listOf(record("B", "C"))).new.isEmpty())
        assertTrue(RemovalRecords.apply(early, emptyList(), note = note, members = setOf(a.deviceId)).voided.isEmpty())
        for (held in listOf(early.copy(rotationNote = note.raw), early.copy(rotationNote = note.raw, noteBound = true))) {
            assertTrue(RemovalRecords.apply(held, emptyList()).voided.isEmpty())
        }
    }

    @Test fun note_authority_needs_a_trusted_signer_whose_key_signed_it() {
        val s = ringState()
        assertTrue(RemovalRecords.noteAuthority(s, noteOf(s, listOf(b.deviceId)))) // this device
        assertTrue(RemovalRecords.noteAuthority(s, noteOf(s, listOf(b.deviceId), signer = c))) // a confirmed member
        assertFalse(RemovalRecords.noteAuthority(s, noteOf(s, listOf(b.deviceId), signer = other))) // unknown signer
        val forged = app.localgatekeys.core.lan.DeviceIdentity(c.deviceId, other.signingPrivateKey, other.exchangePrivateKey)
        assertFalse(RemovalRecords.noteAuthority(s, noteOf(s, listOf(b.deviceId), signer = forged))) // bad signature
        val byC = noteOf(s, listOf(b.deviceId), signer = c)
        assertFalse(RemovalRecords.noteAuthority(s.copy(unackedMembers = listOf(c.deviceId)), byC)) // unconfirmed member
        assertFalse(RemovalRecords.noteAuthority(ringState(membersEpoch = 0), byC)) // no members recorded
        val removedC = RemovalRecords.apply(s, listOf(record("A", "C"))).state
        assertFalse(RemovalRecords.noteAuthority(removedC, byC)) // a removed signer
        assertFalse(RemovalRecords.noteAuthority(s, byC, listOf(record("B", "C")))) // a same-call record removes it
        assertTrue(RemovalRecords.noteAuthority(s, byC, listOf(record("B", "dev-y"))))
        assertFalse(RemovalRecords.noteAuthority(s, noteOf(s, listOf(a.deviceId), signer = c))) // lists this device
    }

    @Test fun apply_with_a_note_without_authority_refuses_and_voids_nothing() {
        val early = RemovalRecords.apply(ringState(lanPeers = listOf(peer(c))), listOf(record("B", "C"))).state
        val forged = noteOf(early, listOf(b.deviceId), signer = other)
        val r = RemovalRecords.apply(early, listOf(record("B", "dev-y")), note = forged, members = setOf(a.deviceId, c.deviceId))
        assertFalse(r.bound)
        assertTrue(r.voided.isEmpty())
        assertEquals(setOf(c.deviceId, "dev-y"), RemovalRecords.removedDeviceIds(r.state))
        val byA = noteOf(early, listOf(b.deviceId))
        val ok = RemovalRecords.apply(early, emptyList(), note = byA, members = setOf(a.deviceId, c.deviceId))
        assertTrue(ok.bound)
        assertEquals(listOf(c.deviceId), ok.voided.map { it.deviceId })
        // A record in the same call removing the signer takes its authority away.
        val byC = noteOf(early, listOf(b.deviceId), signer = c)
        val same = RemovalRecords.apply(early, listOf(record("A", "C")), note = byC, members = setOf(a.deviceId, c.deviceId))
        assertFalse(same.bound)
    }

    @Test fun apply_reports_a_refused_record_naming_a_current_member_once_per_signer() {
        val removedC = RemovalRecords.apply(ringState(lanPeers = listOf(peer(c))), listOf(record("A", "C"))).state
        val r = RemovalRecords.apply(removedC, listOf(record("C", "B"), record("C", "dev-y")))
        assertTrue(r.new.isEmpty())
        assertEquals(listOf("removal-refused-member" to c.deviceId), r.issues)
    }

    @Test fun apply_mirror_of_a_known_record_removes_both() {
        val early = RemovalRecords.apply(ringState(who = "C", lanPeers = listOf(peer(b))), listOf(record("B", "A"))).state
        assertEquals(setOf(a.deviceId), RemovalRecords.removedDeviceIds(early))
        val r = RemovalRecords.apply(early, listOf(record("A", "B")))
        assertEquals(setOf(a.deviceId, b.deviceId), RemovalRecords.removedDeviceIds(r.state))
        assertEquals(listOf(true), r.state.lanPeers.map { it.revoked })
        assertEquals(listOf("removal-conflict" to pair(a.deviceId, b.deviceId)), r.issues)
    }

    @Test fun apply_reports_mutual_removal_once() {
        val r = RemovalRecords.apply(ringState(lanPeers = listOf(peer(b))), listOf(record("B", "C"), record("C", "B")))
        assertEquals(setOf(b.deviceId, c.deviceId), r.new.map { it.deviceId }.toSet())
        assertEquals(listOf("removal-conflict" to pair(b.deviceId, c.deviceId)), r.issues)
        val again = RemovalRecords.apply(r.state, listOf(record("B", "C"), record("C", "B")))
        assertTrue(again.issues.isEmpty() && again.new.isEmpty())
    }

    @Test fun apply_reports_records_over_quota() {
        val raws = (0 until RemovalRecords.MAX_PER_SIGNER + 2).map { record("B", "dev-%03d".format(it)) }
        val r = RemovalRecords.apply(ringState(), raws)
        assertEquals(RemovalRecords.MAX_PER_SIGNER, r.new.size)
        assertEquals(listOf("removal-records-full", "removal-records-full"), r.issues.map { it.first })
        assertTrue(r.issues.all { it.second.startsWith(b.deviceId + ": ") })
    }

    // ---- a bound note losing its authority (round 6, re-review R5-M1 and R5-M2) ---------------------

    private fun boundBy(signer: app.localgatekeys.core.lan.DeviceIdentity, removed: List<String>, s: SyncGroupState = ringState()) =
        s.copy(rotationNote = noteOf(s, removed, signer = signer).raw, noteBound = true)

    @Test fun every_note_drop_case_as_python() {
        val cases = arr(doc["note_drop"]).map { obj(it) }
        assertEquals(4, cases.size)
        for (m in cases) {
            val name = str(m["name"])!!
            val expected = (m["expected"] as JsonValue.Bool).v
            val incoming = b64List(m["incoming_b64"])
            for (order in listOf(incoming, incoming.reversed())) {
                assertEquals(expected, RemovalRecords.namesSigner(order, group, signers(m["signers"]), str(m["note_signer"])!!), name)
            }
        }
        assertEquals(listOf(false, false, true, true), cases.map { (it["expected"] as JsonValue.Bool).v }.sorted())
    }

    @Test fun a_bound_note_loses_its_authority_when_a_trusted_record_names_its_signer() {
        val s = boundBy(b, listOf(c.deviceId))
        val refused = RemovalRecords.apply(s, listOf(record("C", "dev-v")))
        assertTrue(refused.new.isEmpty() && !refused.dropped)
        assertEquals(s, refused.state)
        val r = RemovalRecords.apply(s, listOf(record("C", "B")))
        assertTrue(r.dropped)
        assertFalse(r.state.noteBound)
        assertContentEquals(s.rotationNote, r.state.rotationNote) // kept: it still gates the handover
        assertEquals(listOf(b.deviceId), r.new.map { it.deviceId })
        assertEquals(listOf("removal-note-dropped" to b.deviceId), r.issues)
        // For good: the records it refused count when they arrive again, and the drop is not reported again.
        val again = RemovalRecords.apply(r.state, listOf(record("C", "B"), record("C", "dev-v")))
        assertEquals(listOf("dev-v"), again.new.map { it.deviceId })
        assertFalse(again.dropped)
        assertTrue(again.issues.isEmpty())
    }

    @Test fun a_dropped_binding_is_saved_even_when_nothing_is_accepted() {
        val full = (0 until RemovalRecords.MAX_PER_SIGNER).map { record("C", "old-%02d".format(it)) }
        val s = boundBy(b, listOf(c.deviceId), RemovalRecords.apply(ringState(), full).state)
        val r = RemovalRecords.apply(s, listOf(record("C", "B")))
        assertTrue(r.new.isEmpty())
        assertTrue(r.dropped)
        assertFalse(r.state.noteBound)
        assertEquals(s.copy(noteBound = false), r.state)
        assertEquals(listOf("removal-records-full", "removal-note-dropped"), r.issues.map { it.first })
    }

    @Test fun only_a_trusted_record_naming_the_signer_drops_the_binding() {
        val s = boundBy(b, listOf(c.deviceId))
        val forged = app.localgatekeys.core.lan.DeviceIdentity(c.deviceId, other.signingPrivateKey, other.exchangePrivateKey)
        for (raw in listOf(
            RemovalRecords.make(other, "drop", group, b.deviceId, 1, t), // an unknown signer
            RemovalRecords.make(forged, "drop", group, b.deviceId, 1, t), // a bad signature
            record("A", "dev-z"), // names another device
        )) {
            val r = RemovalRecords.apply(s, listOf(raw))
            assertFalse(r.dropped)
            assertTrue(r.state.noteBound)
            assertTrue(r.issues.none { it.first == "removal-note-dropped" })
        }
        // The lost device's mirror on the rotator: B is removed here, so its record is not trusted.
        val rotator = RemovalRecords.apply(ringState(), listOf(record("A", "B"))).state
        val held = boundBy(a, listOf(b.deviceId), rotator)
        val mirror = RemovalRecords.apply(held, listOf(record("B", "A")))
        assertFalse(mirror.dropped)
        assertTrue(mirror.state.noteBound)
        assertEquals(listOf("removal-refused" to b.deviceId), mirror.issues)
    }

    @Test fun a_signer_left_out_only_by_the_bound_note_gets_the_note_text() {
        val s = boundBy(a, listOf(b.deviceId), ringState(lanPeers = listOf(peer(other))))
        val r = RemovalRecords.apply(s, listOf(record("B", "C"), RemovalRecords.make(b, "drop", group, other.deviceId, 1, t), record("B", "dev-nobody")))
        assertTrue(r.new.isEmpty())
        assertEquals(listOf("removal-refused-note" to b.deviceId), r.issues)
        val byC = boundBy(c, listOf(b.deviceId), ringState(lanPeers = listOf(peer(other))))
        assertEquals(listOf("removal-refused-note" to b.deviceId), RemovalRecords.apply(byC, listOf(record("B", "A"))).issues)
        // B is still a trusted member here, so its record naming the note's signer ends the binding (R5-M1).
        val named = RemovalRecords.apply(s, listOf(record("B", "A")))
        assertEquals(listOf("removal-note-dropped" to a.deviceId), named.issues)
        assertEquals(listOf(a.deviceId), named.new.map { it.deviceId })
        // A signer a kept record removes gets the old texts, with or without the note.
        val gone = RemovalRecords.apply(ringState(lanPeers = listOf(peer(other))), listOf(record("C", "B"))).state
        val incoming = listOf(RemovalRecords.make(b, "drop", group, other.deviceId, 1, t), record("B", "A"))
        for (st in listOf(gone, boundBy(a, listOf(b.deviceId), gone))) {
            assertEquals(listOf("removal-refused" to b.deviceId, "removal-refused-member" to b.deviceId), RemovalRecords.apply(st, incoming).issues)
        }
    }

    @Test fun a_listed_device_outside_the_key_file_cannot_end_a_binding() {
        // Re-review R6-M1 rule 1: a lost Wi-Fi-only device (still a trusted Wi-Fi peer here, its removal record
        // suppressed) cannot end the binding of C's genuine note listing it; a listed member of the key file still can.
        val base = ringState(lanPeers = listOf(peer(other)))
        val s = boundBy(c, listOf(other.deviceId), base)
        assertTrue(other.deviceId in RemovalRecords.trustedSigners(s))
        assertEquals(setOf(a.deviceId, b.deviceId, c.deviceId), RemovalRecords.ringMembers(s, 1))
        assertTrue(RemovalRecords.ringMembers(s, 2).isEmpty() && RemovalRecords.ringMembers(state(), 1).isEmpty())
        val retaliation = RemovalRecords.make(other, "drop", group, c.deviceId, 1, t)
        val r = RemovalRecords.apply(s, listOf(retaliation))
        assertTrue(r.state.noteBound && r.new.isEmpty() && !r.dropped)
        assertEquals(listOf("removal-refused-note" to other.deviceId), r.issues)
        val listed = boundBy(c, listOf(b.deviceId), base) // B is in the key file of epoch 1
        val ended = RemovalRecords.apply(listed, listOf(record("B", "C")))
        assertFalse(ended.state.noteBound)
        assertTrue(("removal-note-dropped" to c.deviceId) in ended.issues)
    }

    @Test fun a_note_listing_a_member_of_its_key_file_has_no_authority() {
        // Rule 2: a genuine rotation never lists a device its new key file keeps.
        val s = RemovalRecords.apply(ringState(), listOf(record("B", "dev-v"))).state
        val note = noteOf(s, listOf(b.deviceId), signer = c)
        assertFalse(RemovalRecords.noteAuthority(s, note, members = setOf(a.deviceId, b.deviceId, c.deviceId)))
        assertTrue(RemovalRecords.noteAuthority(s, note, members = setOf(a.deviceId, c.deviceId)))
        assertTrue(RemovalRecords.noteAuthority(s, note)) // no key file (a Wi-Fi-only group): nothing to compare
        val r = RemovalRecords.apply(s, listOf(record("B", "dev-y")), note = note, members = setOf(a.deviceId, b.deviceId, c.deviceId, "dev-v"))
        assertFalse(r.bound)
        assertTrue(r.voided.isEmpty())
        assertEquals(setOf("dev-v", "dev-y"), RemovalRecords.removedDeviceIds(r.state)) // B's record not refused
    }

    // ---- keyring drop -----------------------------------------------------------------------------

    private val drop = Vectors.json(Vectors.sync("keyring_drop.json")).obj().fields

    @Test fun keyring_drop_is_byte_identical() {
        val input = Vectors.sync(str(drop["input"])!!).readBytes()
        assertEquals(str(drop["input_sha256"]), hex(MessageDigest.getInstance("SHA-256").digest(input)))
        val gk = GroupKey(group, 1, Vectors.hex(str(drop["group_key_hex"])!!))
        val out = Keyring.dropMembers(Keyring.parse(input), gk, SyncFixtures.identity(str(drop["device"])!!), arr(drop["remove"]).map { str(it)!! })
        val bytes = CanonicalJson.encode(out, Dialect.UTF8)
        assertEquals(str(drop["output_text"]), bytes.toString(Charsets.UTF_8))
        assertEquals(str(drop["output_sha256"]), hex(MessageDigest.getInstance("SHA-256").digest(bytes)))
        // Same epoch, same key: the result authenticates under the trusted key.
        assertEquals(gk, Keyring.accept(Keyring.parse(bytes), gk, a))
    }

    @Test fun keyring_drop_refusals() {
        val input = Keyring.parse(Vectors.sync(str(drop["input"])!!).readBytes())
        val refusals = arr(drop["refusals"]).map { obj(it) }
        // The file has one refusal per reason: removing oneself, a non-member, a stale trusted key, a tampered ring.
        assertEquals(
            setOf("cannot-remove-self", "not-member", "stale-trust", "tampered"),
            refusals.map { str(it["reason"]) }.toSet(),
        )
        for (r in refusals) {
            val gk = GroupKey(group, long(r["trusted_epoch"]), Vectors.hex(str(r["trusted_key_hex"])!!))
            val e = assertFailsWith<KeyringException> { Keyring.dropMembers(input, gk, a, arr(r["remove"]).map { str(it)!! }) }
            assertEquals(str(r["reason"]), e.reason)
        }
    }
}
