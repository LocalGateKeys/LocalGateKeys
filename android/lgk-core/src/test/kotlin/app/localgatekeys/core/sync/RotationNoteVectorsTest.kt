package app.localgatekeys.core.sync

import app.localgatekeys.core.group.GroupKey
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.primitives.CryptoBox
import app.localgatekeys.core.support.MergeVectors.arr
import app.localgatekeys.core.support.MergeVectors.obj
import app.localgatekeys.core.support.MergeVectors.str
import app.localgatekeys.core.support.SyncFixtures
import app.localgatekeys.core.support.Vectors
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Rotation notes (`tests/vectors/sync/removal/rotation_notes.json`); desktop `tests/test_rotation_note.py` and `test_sync_vectors.py`. */
class RotationNoteVectorsTest {
    private val doc = Vectors.json(Vectors.sync("removal/rotation_notes.json")).obj().fields
    private fun long(v: JsonValue?): Long = (v as JsonValue.Int).v
    private val gk: GroupKey = SyncFixtures.epochKey("2")

    @Test fun constants_and_key_match() {
        val c = obj(doc["constants"])
        assertEquals(long(c["format"]), RotationNote.FORMAT)
        assertEquals(str(c["label"]), RotationNote.LABEL.toString(Charsets.US_ASCII))
        assertEquals(str(c["sign_label"]), RotationNote.SIGN_LABEL.toString(Charsets.US_ASCII))
        assertEquals(str(c["suffix"]), RotationNote.SUFFIX)
        assertEquals(str(c["file_name_epoch_2"]), RotationNote.name(2))
        assertEquals(long(c["max_removed"]), RotationNote.MAX_NOTE_REMOVED.toLong())
        assertEquals(long(c["max_note_bytes"]), RotationNote.MAX_NOTE_BYTES.toLong())
        assertEquals(185688, RotationNote.MAX_NOTE_CHARS)
        assertEquals(str(doc["group_id"]), gk.groupId)
        assertEquals(long(doc["epoch"]), gk.epoch)
        assertEquals(str(doc["key_hex"]), Vectors.hexString(gk.key))
    }

    @Test fun make_is_byte_identical() {
        for (m in arr(doc["make"]).map { obj(it) }) {
            val name = str(m["name"])!!
            val removed = arr(m["removed_input"]).map { str(it)!! }
            val signer = SyncFixtures.identity(str(m["signer"])!!)
            assertEquals(str(m["note_text"]), RotationNote.make(gk, removed, signer).toString(Charsets.US_ASCII), name)
            val key = CryptoBox.hkdf(gk.key, gk.groupId.toByteArray(), RotationNote.LABEL + "2".toByteArray(), 32)
            assertEquals(str(m["mac_key_hex"]), Vectors.hexString(key), name)
            val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }
                .doFinal(str(m["body_text"])!!.toByteArray(Charsets.US_ASCII))
            assertTrue(str(m["note_text"])!!.contains("\"mac\":\"${Base64Std.encode(mac)}\""), name)
        }
    }

    @Test fun every_verify_case_as_python() {
        val codes = HashSet<String>()
        val cases = arr(doc["verify"]).map { obj(it) }
        assertEquals(23, cases.size)
        for (v in cases) {
            val name = str(v["name"])!!
            val raw = Base64Std.decodeStrict(str(v["note_b64"])!!)
            val exp = obj(v["expected"])
            if ((exp["accept"] as JsonValue.Bool).v) {
                val note = RotationNote.verify(raw, gk)
                assertEquals(arr(exp["removed"]).map { str(it) }, note.removed, name)
                assertEquals(str(exp["signer"]), note.signer, name)
            } else {
                val code = assertFailsWith<NoteException>(name) { RotationNote.verify(raw, gk) }.code
                assertEquals(str(exp["code"]), code, name)
                codes.add(code)
            }
        }
        assertEquals(arr(obj(doc["constants"])["codes"]).map { str(it)!! }.toSet(), codes)
    }

    @Test fun every_signed_by_case_as_python() {
        val byName = arr(doc["verify"]).map { obj(it) }.associateBy { str(it["name"])!! }
        val cases = arr(doc["signed_by"]).map { obj(it) }
        assertEquals(3, cases.size)
        for (c in cases) {
            val raw = Base64Std.decodeStrict(str(byName.getValue(str(c["note_case"])!!)["note_b64"])!!)
            val key = SyncFixtures.identity(str(c["key_of"])!!).signingPublicKey
            assertEquals((c["expected"] as JsonValue.Bool).v, RotationNote.signedBy(RotationNote.verify(raw, gk), key), str(c["name"]))
        }
        val note = RotationNote.verify(RotationNote.make(gk, emptyList(), SyncFixtures.identity("A")), gk)
        assertFalse(RotationNote.signedBy(note, ByteArray(31)))
    }

    @Test fun make_refusals() {
        val signer = SyncFixtures.identity("A")
        for (r in arr(doc["make_refusals"]).map { obj(it) }) {
            val count = long(r["removed_count"]).toInt()
            val removed = if (count == 1) listOf(str(r["removed_first"])!!) else (0 until count).map { "device-%04d".format(it) }
            assertEquals(str(r["code"]), assertFailsWith<NoteException> { RotationNote.make(gk, removed, signer) }.code, str(r["name"]))
        }
    }

    @Test fun the_bound_fits_1024_ids_and_a_signer_of_128_characters() {
        val a = SyncFixtures.identity("A")
        val signer = app.localgatekeys.core.lan.DeviceIdentity("s".repeat(128), a.signingPrivateKey, a.exchangePrivateKey)
        val ids = (0 until RotationNote.MAX_NOTE_REMOVED).map { "%04d".format(it) + "x".repeat(124) }
        val top = GroupKey(gk.groupId, (1L shl 53) - 1, gk.key)
        val raw = RotationNote.make(top, ids, signer)
        assertTrue(raw.size <= RotationNote.MAX_NOTE_BYTES, "${raw.size}")
        val note = RotationNote.verify(raw, top)
        assertEquals(ids.size, note.removed.size)
        assertTrue(RotationNote.signedBy(note, a.signingPublicKey))
        val two = RotationNote.make(gk, ids.take(3), a)
        assertEquals("wrong-epoch", assertFailsWith<NoteException> { RotationNote.verify(two, SyncFixtures.epochKey("1")) }.code)
    }
}
