package app.localgatekeys.core.sync

import app.localgatekeys.core.group.GroupKey
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.lan.DeviceIdentity
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.primitives.CryptoBox
import app.localgatekeys.core.primitives.Ed25519
import app.localgatekeys.core.primitives.Identifier
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** A rotation note that is not accepted; [code] is one of `malformed`, `too-many`, `wrong-group`, `wrong-epoch`, `bad-mac`. */
class NoteException(val code: String) : Exception(code)

/**
 * A rotation note whose shape and MAC were verified: the rotation of [groupId] to [epoch] was made by [signer] against
 * [removed]; [raw] is its exact bytes. Its signature is checked by [RotationNote.signedBy] against a key the caller
 * trusts for [signer].
 */
class Note internal constructor(
    val groupId: String,
    val epoch: Long,
    val removed: List<String>,
    val signer: String,
    raw: ByteArray,
    message: ByteArray,
    sig: ByteArray,
) {
    private val bytes = raw.copyOf()
    val raw: ByteArray get() = bytes.copyOf()

    /** [RotationNote.SIGN_LABEL] + canonical body, and the raw 64-byte signature. */
    internal val message: ByteArray = message.copyOf()
    internal val sig: ByteArray = sig.copyOf()

    override fun equals(other: Any?): Boolean = other is Note && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toString(): String = "Note(group=$groupId, epoch=$epoch, removed=${removed.size}, signer=$signer)"
}

/**
 * Rotation note (desktop `localvault.sync.rotation_note`, `docs/formats/REMOVAL_RECORDS_V2.md` section 6, vectors
 * `tests/vectors/sync/removal/rotation_notes.json`): the device ids a key rotation to epoch N was made against. A device
 * that rotates writes `removed/epoch-<N>.lgkrot` BEFORE the key file; every device that adopts N keeps the note and hands
 * the key for N on over Wi-Fi only with it, and never to a device the note names.
 *
 * Note (canonical JSON, at most [MAX_NOTE_BYTES]):
 * `{"epoch":N,"format":2,"group_id","mac","removed":[sorted unique ids],"sig","signer"}`. The body is the note without
 * `mac` and `sig`. `mac` is standard base64 of HMAC-SHA256 over the canonical body, keyed with HKDF-SHA256(G(N),
 * salt = group_id UTF-8, info = [LABEL] + decimal N ASCII, 32 bytes): only a holder of the key for N can make one.
 * `sig` is standard base64 of the Ed25519 signature of [SIGN_LABEL] + canonical body by `signer`'s record-signing key
 * (security re-review R4-I1: a key change is not signed, so the MAC alone does not say who made it). [verify] checks the
 * shape and the MAC; [signedBy] the signature. A note never lists its own signer.
 */
object RotationNote {
    const val FORMAT: Long = 2
    val LABEL: ByteArray = "localgatekeys|sync|rotation-note|v1|".toByteArray(Charsets.US_ASCII)
    val SIGN_LABEL: ByteArray = "localgatekeys|sync|rotation-note|v2|".toByteArray(Charsets.US_ASCII)
    const val SUFFIX = ".lgkrot"

    /** At most this many removed ids per note (every kept record and every Wi-Fi peer and member fit: never blocks a rotation). */
    const val MAX_NOTE_REMOVED = 1024

    /** At most this many bytes per note (1024 ids of 128 characters fit: 1024 * 131 + the other fields, signer and signature included). */
    const val MAX_NOTE_BYTES = 136 * 1024

    /** Longest base64 text of a note in a Wi-Fi `key-update` (4 * ceil(MAX_NOTE_BYTES / 3) = 185688). */
    const val MAX_NOTE_CHARS = 4 * ((MAX_NOTE_BYTES + 2) / 3)

    private const val MAX_INT: Long = (1L shl 53) - 1
    private val FIELDS = setOf("format", "group_id", "epoch", "removed", "signer", "mac", "sig")

    /** The file name of the note for [epoch] (in the folder's `removed/` directory). */
    fun name(epoch: Long): String = "epoch-$epoch$SUFFIX"

    /** Folder path of the note for [epoch]. */
    fun path(epoch: Long): String = "${Removal.REMOVED_DIR}/${name(epoch)}"

    private fun canonical(v: Map<String, JsonValue>): ByteArray = CanonicalJson.encode(JsonValue.Obj(v), Dialect.ASCII)

    private fun macKey(gk: GroupKey): ByteArray =
        CryptoBox.hkdf(gk.key, gk.groupId.toByteArray(Charsets.UTF_8), LABEL + gk.epoch.toString().toByteArray(Charsets.US_ASCII), 32)

    private fun mac(gk: GroupKey, body: Map<String, JsonValue>): ByteArray {
        val m = Mac.getInstance("HmacSHA256")
        m.init(SecretKeySpec(macKey(gk), "HmacSHA256"))
        return m.doFinal(canonical(body))
    }

    /**
     * The note bytes for the rotation to [gk] made by [signer] against [removed] (sorted, duplicates dropped); `too-many`
     * over [MAX_NOTE_REMOVED] ids, `malformed` for an invalid id or a list naming the signer (checked first).
     */
    fun make(gk: GroupKey, removed: Collection<String>, signer: DeviceIdentity): ByteArray {
        val ids = removed.toSortedSet().toList()
        if (!ids.all { Identifier.isValid(it) } || !Identifier.isValid(signer.deviceId) || signer.deviceId in ids) {
            throw NoteException("malformed")
        }
        if (ids.size > MAX_NOTE_REMOVED) throw NoteException("too-many")
        val body = LinkedHashMap<String, JsonValue>()
        body["format"] = JsonValue.Int(FORMAT)
        body["group_id"] = JsonValue.Str(gk.groupId)
        body["epoch"] = JsonValue.Int(gk.epoch)
        body["removed"] = JsonValue.Arr(ids.map { JsonValue.Str(it) })
        body["signer"] = JsonValue.Str(signer.deviceId)
        val sig = signer.sign(SIGN_LABEL + canonical(body))
        val full = LinkedHashMap(body)
        full["mac"] = JsonValue.Str(Base64Std.encode(mac(gk, body)))
        full["sig"] = JsonValue.Str(Base64Std.encode(sig))
        return canonical(full)
    }

    private fun b64Field(value: String?, length: Int): ByteArray {
        if (value == null) throw NoteException("malformed")
        val raw = try {
            Base64Std.decodeStrict(value)
        } catch (e: Exception) {
            throw NoteException("malformed")
        }
        if (raw.size != length || Base64Std.encode(raw) != value) throw NoteException("malformed")
        return raw
    }

    /**
     * The note [raw] if it is a valid note for [gk] (its shape, its group, its epoch, MAC under its key); else
     * [NoteException]. The signature is NOT checked here ([signedBy]).
     */
    fun verify(raw: ByteArray, gk: GroupKey): Note {
        if (raw.size > MAX_NOTE_BYTES) throw NoteException("malformed")
        val doc = try {
            CanonicalJson.parse(raw)
        } catch (e: Exception) {
            throw NoteException("malformed")
        }
        val f = (doc as? JsonValue.Obj)?.fields ?: throw NoteException("malformed")
        if (f.keys != FIELDS) throw NoteException("malformed")
        val format = (f["format"] as? JsonValue.Int)?.v
        val group = (f["group_id"] as? JsonValue.Str)?.v
        val epoch = (f["epoch"] as? JsonValue.Int)?.v
        val signer = (f["signer"] as? JsonValue.Str)?.v
        val list = (f["removed"] as? JsonValue.Arr)?.items
        if (format != FORMAT || group == null || !Identifier.isValid(group) || epoch == null || epoch !in 1..MAX_INT ||
            signer == null || !Identifier.isValid(signer) || list == null || list.size > MAX_NOTE_REMOVED
        ) {
            throw NoteException("malformed")
        }
        val removed = list.map { (it as? JsonValue.Str)?.v ?: throw NoteException("malformed") }
        if (!removed.all { Identifier.isValid(it) } || removed != removed.toSortedSet().toList() || signer in removed) {
            throw NoteException("malformed")
        }
        if (!canonical(f).contentEquals(raw)) throw NoteException("malformed")
        val got = b64Field((f["mac"] as? JsonValue.Str)?.v, 32)
        val sig = b64Field((f["sig"] as? JsonValue.Str)?.v, 64)
        if (group != gk.groupId) throw NoteException("wrong-group")
        if (epoch != gk.epoch) throw NoteException("wrong-epoch")
        val body = f.filterKeys { it != "mac" && it != "sig" }
        if (!MessageDigest.isEqual(got, mac(gk, body))) throw NoteException("bad-mac")
        return Note(group, epoch, removed, signer, raw, SIGN_LABEL + canonical(body), sig)
    }

    /**
     * True when [note] (from [verify]) carries a valid signature by [publicKey] (raw 32-byte Ed25519), the key the caller
     * trusts for [Note.signer] (desktop `signed_by`).
     */
    fun signedBy(note: Note, publicKey: ByteArray): Boolean =
        publicKey.size == 32 && note.message.isNotEmpty() && try {
            Ed25519.verify(note.sig, note.message, publicKey)
        } catch (e: Exception) {
            false
        }

    /** [verify] as a value: the note, or null for any refusal (never throws). */
    fun verifiedOrNull(raw: ByteArray?, gk: GroupKey): Note? = if (raw == null) {
        null
    } else {
        try {
            verify(raw, gk)
        } catch (e: NoteException) {
            null
        }
    }
}
