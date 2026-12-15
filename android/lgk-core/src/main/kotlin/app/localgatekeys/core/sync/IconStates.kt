package app.localgatekeys.core.sync

import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.engine.VersionVector
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.keyring.ShareKeyring
import app.localgatekeys.core.primitives.Base64Exception
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.records.RecordException
import app.localgatekeys.core.records.Wrapper

/**
 * Custom item icon states (contract 2026-11-30 "custom item icons", I1; desktop `vault_bridge_icons`), byte for byte
 * with `tests/vectors/item_icons/states.json`. One state per item with a custom icon:
 *
 * - id `ic:<item id>`; wrapper `{"ns":"icon","schema":1,"updated_at":<record.updated_at>,"record":<record>}`;
 * - record exactly `kind` ("icon"), `item_id`, `updated_at` and one of `png` (canonical base64 of a small PNG), `logo`
 *   (`[a-z0-9]{1,64}`) or `glyph` (`[a-z_]{1,32}`). A well-formed logo or glyph this build does not know is valid.
 *
 * "Automatic icon" is the absence of a state (a tombstone). The store holds them as records under their reserved id
 * ([ItemIcons]); icon sync ([IconSync], `SyncRunner.run(icons =)`) publishes and accepts them only with peers that
 * claimed the `icons` feature. In a run without it they are stripped both ways.
 */
object IconStates {
    const val NAMESPACE = "icon"
    const val PREFIX = "ic:"
    const val KIND = "icon"
    const val MAX_PNG_BYTES = 32768

    /** The IHDR width and height are read at byte offsets 16 and 20, so a shorter file is refused (desktop `png_bytes_ok`). */
    const val MIN_PNG_BYTES = 24
    const val MAX_SIDE = 256

    /** Picture icons per vault, checked on the device only (never on apply). */
    const val MAX_PICTURES = 300

    /** The built-in symbols, in picker order. */
    val GLYPHS: List<String> = listOf(
        "globe", "desktop", "note", "card", "person", "bookmark", "wifi", "key", "bank", "passkey", "receipt", "shield",
        "repeat", "doc",
    )
    val CHOICE_KEYS: List<String> = listOf("png", "logo", "glyph")

    private val PNG_SIGNATURE = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
    private const val MAX_PNG_TEXT = 4 * ((MAX_PNG_BYTES + 2) / 3)
    private val logoRe = Regex("[a-z0-9]{1,64}")
    private val glyphRe = Regex("[a-z_]{1,32}")

    /** Whether [id] is in the icon state id space (reserved: never an entry or item). */
    fun isStateId(id: String): Boolean = id.startsWith(PREFIX)

    /** An icon state as stored: a reserved id, or a wrapper of namespace `icon`. */
    fun isReserved(id: String, wrapper: JsonValue?): Boolean =
        isStateId(id) || (wrapper as? JsonValue.Obj)?.fields?.get("ns") == JsonValue.Str(NAMESPACE)

    /** The raw-byte checks of a picture (I1): 24..32768 bytes, the PNG signature, IHDR width and height 1..256. */
    fun pngBytesOk(raw: ByteArray): Boolean {
        if (raw.size !in MIN_PNG_BYTES..MAX_PNG_BYTES) return false
        for (i in PNG_SIGNATURE.indices) if (raw[i] != PNG_SIGNATURE[i]) return false
        val w = be32(raw, 16)
        val h = be32(raw, 20)
        return w in 1..MAX_SIDE && h in 1..MAX_SIDE
    }

    private fun be32(b: ByteArray, at: Int): Long =
        ((b[at].toLong() and 0xff) shl 24) or ((b[at + 1].toLong() and 0xff) shl 16) or
            ((b[at + 2].toLong() and 0xff) shl 8) or (b[at + 3].toLong() and 0xff)

    /** The picture bytes of canonical base64 [text] when they pass [pngBytesOk], else null. */
    fun pngBytes(text: String): ByteArray? {
        if (text.isEmpty() || text.length > MAX_PNG_TEXT || text.any { it.code > 0x7f }) return null
        val raw = try {
            Base64Std.decodeStrict(text)
        } catch (e: Base64Exception) {
            return null
        }
        return raw.takeIf { pngBytesOk(it) }
    }

    fun pngTextOk(text: String): Boolean = pngBytes(text) != null

    /** Whether `{key: value}` is a well-formed choice (unknown but well-formed logos and glyphs pass). */
    fun choiceOk(key: String, value: JsonValue?): Boolean {
        val v = (value as? JsonValue.Str)?.v ?: return false
        return when (key) {
            "png" -> pngTextOk(v)
            "logo" -> logoRe.matches(v)
            "glyph" -> glyphRe.matches(v)
            else -> false
        }
    }

    /** The record of [choice] for [itemId] (not checked: see [checkRecord]). */
    fun record(itemId: String, key: String, value: String, updatedAt: Long): JsonValue = JsonValue.Obj(
        mapOf(
            "kind" to JsonValue.Str(KIND), "item_id" to JsonValue.Str(itemId), "updated_at" to JsonValue.Int(updatedAt),
            key to JsonValue.Str(value),
        ),
    )

    /** `{"ns":"icon","schema":1,"updated_at":record.updated_at,"record"}` (desktop `icon_wrapper`). */
    fun wrapper(record: JsonValue): JsonValue = JsonValue.Obj(
        mapOf(
            "ns" to JsonValue.Str(NAMESPACE), "schema" to JsonValue.Int(Wrapper.SCHEMA),
            "updated_at" to JsonValue.Int(Wrapper.rank(record)), "record" to record,
        ),
    )

    /** The record of an icon state if it is exactly well formed for [stateId] (desktop `check_icon_record`), else `bad-remote`. */
    fun checkRecord(stateId: String, record: JsonValue?): Map<String, JsonValue> {
        fun bad(): Nothing = throw RecordException("bad-remote", stateId, "malformed icon state")
        val r = (record as? JsonValue.Obj)?.fields ?: bad()
        val choice = CHOICE_KEYS.filter { r.containsKey(it) }
        if (choice.size != 1 || r.keys != setOf("kind", "item_id", "updated_at", choice[0])) bad()
        if (r["kind"] != JsonValue.Str(KIND)) bad()
        val item = (r["item_id"] as? JsonValue.Str)?.v
        if (!ShareKeyring.isCanonicalUuid(item) || stateId != PREFIX + item) bad()
        val u = (r["updated_at"] as? JsonValue.Int)?.v ?: bad()
        if (u !in 0..VersionVector.MAX_COUNTER) bad()
        if (!choiceOk(choice[0], r[choice[0]])) bad()
        return r
    }

    /** The checked record of the icon state [id] stored as [wrapper] (exactly an icon wrapper of it), or null. */
    fun checked(id: String, wrapper: JsonValue?): Map<String, JsonValue>? {
        val w = (wrapper as? JsonValue.Obj)?.fields ?: return null
        if (w.keys != setOf("ns", "schema", "updated_at", "record") || w["ns"] != JsonValue.Str(NAMESPACE)) return null
        if (w["schema"] != JsonValue.Int(Wrapper.SCHEMA)) return null
        val r = try {
            checkRecord(id, w["record"])
        } catch (e: RecordException) {
            return null
        }
        return if (w["updated_at"] == r["updated_at"]) r else null
    }

    /**
     * The checked record of an icon state (desktop `_unwrap` + `_unwrap_icon`); a conflict copy ([isCopy]) is checked
     * against the state id its record names. `update-needed` for a newer schema, else `bad-remote`.
     */
    fun unwrap(state: ItemState, isCopy: Boolean): Map<String, JsonValue> {
        val id = state.itemId
        val item = (state.item as? JsonValue.Obj)?.fields
        val schema = (item?.get("schema") as? JsonValue.Int)?.v
        if (schema != null && schema > Wrapper.SCHEMA) throw RecordException("update-needed", id, "written by a newer LocalGateKeys")
        val required = setOf("ns", "schema", "updated_at", "record")
        val allowed = if (isCopy) required + "id" else required
        if (item == null || !item.keys.containsAll(required) || !allowed.containsAll(item.keys)) {
            throw RecordException("bad-remote", id, "malformed wrapper")
        }
        if (schema == null || schema < 1 || item["ns"] != JsonValue.Str(NAMESPACE)) throw RecordException("bad-remote", id, "malformed wrapper")
        val record = item["record"]
        val stateId = if (isCopy) {
            val itemId = ((record as? JsonValue.Obj)?.fields?.get("item_id") as? JsonValue.Str)?.v
            if (item["id"] != JsonValue.Str(id) || isStateId(id) || itemId == null) {
                throw RecordException("bad-remote", id, "malformed conflict copy")
            }
            PREFIX + itemId
        } else {
            if (!isStateId(id)) throw RecordException("bad-remote", id, "not an icon state id")
            id
        }
        val checked = checkRecord(stateId, record)
        if (item["updated_at"] !is JsonValue.Int || item["updated_at"] != checked["updated_at"]) {
            throw RecordException("bad-remote", id, "rank does not match its record")
        }
        return checked
    }
}
