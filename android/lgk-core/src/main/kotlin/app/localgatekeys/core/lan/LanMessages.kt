package app.localgatekeys.core.lan

import app.localgatekeys.core.group.ViewFile
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonException
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Scalars

/** One message inside the authenticated channel (desktop `lan_sync` "Messages"). */
sealed interface LanMessage {
    data class View(
        val groupId: String,
        val epoch: Long,
        val transfer: String,
        val seq: Long,
        val total: Long,
        val size: Long,
        val view: String,
    ) : LanMessage

    data class Next(val transfer: String, val seq: Long) : LanMessage

    data class Ack(val transfer: String, val seq: Long) : LanMessage

    data class Error(val reason: String) : LanMessage

    /**
     * `{"type":"witness","group_id","epoch","view"}` (2026-10-29): [view] is standard base64 of a witness file (view
     * format 2, zero records, at most [app.localgatekeys.core.sync.Witness.MAX_WITNESS_BYTES]).
     */
    data class Witness(val groupId: String, val epoch: Long, val view: String) : LanMessage

    /** Personal collections (sub-plan 07): what the sender reads ([LanFeatures]), after a view exchange. */
    data class Features(val features: List<String>) : LanMessage

    /**
     * Device names (docs/formats/LAN_SYNC_V3.md section 5): the sender's own id and name ([Enrollment.checkDeviceName]
     * rules), sent by the initiator after a view exchange and answered with the responder's. An older app answers
     * `bad-message`.
     */
    data class Name(val deviceId: String, val name: String) : LanMessage

    /**
     * Removal v2 (docs/formats/LAN_SYNC_V3.md section 7): the sender's kept removal records, standard base64 of each
     * record's bytes ([app.localgatekeys.core.sync.RemovalRecords]); only with a peer that listed `removal-v2`.
     */
    data class Removals(val records: List<String>) : LanMessage

    /**
     * Removal v2 key handover: the group key of [epoch] (standard base64 of 32 bytes), the sender's keyring of that epoch
     * when it holds one (standard base64, else null), its kept removal [records] and the rotation [note] of [epoch]
     * (standard base64; [app.localgatekeys.core.sync.RotationNote]).
     */
    data class KeyUpdate(
        val groupId: String,
        val epoch: Long,
        val key: String,
        val keyring: String?,
        val records: List<String>,
        val note: String,
    ) : LanMessage {
        /** Never shows the group key or the keyring. */
        override fun toString(): String =
            "KeyUpdate(groupId=$groupId, epoch=$epoch, key=<redacted>, keyring=${if (keyring == null) "null" else "<redacted>"}, records=${records.size}, note=${note.length})"
    }

    /** The answer to a [KeyUpdate] that was taken. */
    data class KeyOk(val epoch: Long) : LanMessage
}

object LanMessages {
    /** Raw view bytes per chunk when sending. */
    const val CHUNK_BYTES: Int = 512 * 1024

    /** Largest chunk accepted. */
    const val CHUNK_LIMIT: Int = 560 * 1024
    const val MAX_VIEW_BYTES: Int = ViewFile.MAX_BYTES
    const val MAX_CHUNKS: Long = 65536
    private const val MAX_INT53: Long = (1L shl 53) - 1

    /** Every reason a responder can send in an `error` message. */
    val errorReasons: List<String> = listOf(
        "bad-chunk", "bad-message", "bad-view", "device-mismatch", "epoch-behind", "group-mismatch",
        "key-mismatch", "local-data", "not-joined", "peer-epoch-behind", "rejoin-required", "revoked", "too-large",
        "unknown-peer",
    )

    private val fields: Map<String, Set<String>> = mapOf(
        "view" to setOf("type", "group_id", "epoch", "transfer", "seq", "total", "size", "view"),
        "next" to setOf("type", "transfer", "seq"),
        "ack" to setOf("type", "transfer", "seq"),
        "error" to setOf("type", "reason"),
        "witness" to setOf("type", "group_id", "epoch", "view"),
        "features" to setOf("type", "features"),
        "name" to setOf("type", "device_id", "name"),
        "removals" to setOf("type", "records"),
        "key-update" to setOf("type", "group_id", "epoch", "key", "keyring", "records", "note"),
        "key-ok" to setOf("type", "epoch"),
    )

    /** Longest base64 text of one removal record, and of a keyring, in a removal v2 message. */
    private val MAX_RECORD_CHARS: Int = 4 * ((app.localgatekeys.core.sync.RemovalRecords.MAX_RECORD_BYTES + 2) / 3)
    private val MAX_KEYRING_CHARS: Int = 4 * ((app.localgatekeys.core.keyring.Keyring.MAX_KEYRING_BYTES + 2) / 3)

    /** Longest `view` text of a `witness` message (base64 of [app.localgatekeys.core.sync.Witness.MAX_WITNESS_BYTES]). */
    val MAX_WITNESS_CHARS: Int = 4 * ((app.localgatekeys.core.sync.Witness.MAX_WITNESS_BYTES + 2) / 3)

    /** Canonical ASCII JSON of the message. */
    fun encode(m: LanMessage): ByteArray {
        val o: Map<String, JsonValue> = when (m) {
            is LanMessage.View -> mapOf(
                "type" to JsonValue.Str("view"), "group_id" to JsonValue.Str(m.groupId), "epoch" to JsonValue.Int(m.epoch),
                "transfer" to JsonValue.Str(m.transfer), "seq" to JsonValue.Int(m.seq), "total" to JsonValue.Int(m.total),
                "size" to JsonValue.Int(m.size), "view" to JsonValue.Str(m.view),
            )
            is LanMessage.Next -> mapOf("type" to JsonValue.Str("next"), "transfer" to JsonValue.Str(m.transfer), "seq" to JsonValue.Int(m.seq))
            is LanMessage.Ack -> mapOf("type" to JsonValue.Str("ack"), "transfer" to JsonValue.Str(m.transfer), "seq" to JsonValue.Int(m.seq))
            is LanMessage.Error -> mapOf("type" to JsonValue.Str("error"), "reason" to JsonValue.Str(m.reason))
            is LanMessage.Witness -> mapOf(
                "type" to JsonValue.Str("witness"), "group_id" to JsonValue.Str(m.groupId), "epoch" to JsonValue.Int(m.epoch),
                "view" to JsonValue.Str(m.view),
            )
            is LanMessage.Features -> mapOf(
                "type" to JsonValue.Str("features"), "features" to JsonValue.Arr(m.features.map { JsonValue.Str(it) }),
            )
            is LanMessage.Name -> mapOf(
                "type" to JsonValue.Str("name"), "device_id" to JsonValue.Str(m.deviceId), "name" to JsonValue.Str(m.name),
            )
            is LanMessage.Removals -> mapOf(
                "type" to JsonValue.Str("removals"), "records" to JsonValue.Arr(m.records.map { JsonValue.Str(it) }),
            )
            is LanMessage.KeyUpdate -> mapOf(
                "type" to JsonValue.Str("key-update"), "group_id" to JsonValue.Str(m.groupId), "epoch" to JsonValue.Int(m.epoch),
                "key" to JsonValue.Str(m.key), "keyring" to (m.keyring?.let { JsonValue.Str(it) } ?: JsonValue.Null),
                "records" to JsonValue.Arr(m.records.map { JsonValue.Str(it) }), "note" to JsonValue.Str(m.note),
            )
            is LanMessage.KeyOk -> mapOf("type" to JsonValue.Str("key-ok"), "epoch" to JsonValue.Int(m.epoch))
        }
        return CanonicalJson.encode(JsonValue.Obj(o), Dialect.ASCII)
    }

    private fun int(v: JsonValue?, low: Long, high: Long = MAX_INT53): Long? {
        val i = (v as? JsonValue.Int)?.v ?: return null
        return if (i in low..high) i else null
    }

    private fun bad() = LanSyncException("bad-message")

    /** Strict standard base64 (desktop `_b64d`): `bad-message` otherwise. */
    private fun b64d(value: String): ByteArray = try {
        app.localgatekeys.core.primitives.Base64Std.decodeStrict(value)
    } catch (e: Exception) {
        throw bad()
    }

    /** 0..[app.localgatekeys.core.sync.RemovalRecords.MAX_RECORDS] removal records, each strict base64 of 1..4096 bytes (desktop `_check_records`). */
    private fun records(value: JsonValue?): List<String> {
        val list = (value as? JsonValue.Arr)?.items ?: throw bad()
        if (list.size > app.localgatekeys.core.sync.RemovalRecords.MAX_RECORDS) throw bad()
        return list.map { v ->
            val s = (v as? JsonValue.Str)?.v ?: throw bad()
            if (s.length > MAX_RECORD_CHARS) throw bad()
            if (b64d(s).size !in 1..app.localgatekeys.core.sync.RemovalRecords.MAX_RECORD_BYTES) throw bad()
            s
        }
    }

    /** `parse_message`: shape checks; throws `too-large` or `bad-message`. */
    fun parse(raw: ByteArray): LanMessage {
        if (raw.size > LanTransport.MAX_MESSAGE_BYTES) throw LanSyncException("too-large")
        val o = try {
            (CanonicalJson.parse(raw) as? JsonValue.Obj)?.fields
        } catch (e: JsonException) {
            null
        } ?: throw bad()
        val type = (o["type"] as? JsonValue.Str)?.v ?: throw bad()
        val want = fields[type] ?: throw bad()
        if (o.keys != want) throw bad()
        if (type == "error") {
            val r = (o["reason"] as? JsonValue.Str)?.v
            if (r == null || Scalars.count(r) !in 1..64) throw bad()
            return LanMessage.Error(r)
        }
        if (type == "witness") {
            val group = (o["group_id"] as? JsonValue.Str)?.v
            val epoch = int(o["epoch"], 1)
            val view = (o["view"] as? JsonValue.Str)?.v
            if (group == null || epoch == null || view == null) throw bad()
            if (view.length > MAX_WITNESS_CHARS) throw LanSyncException("too-large")
            return LanMessage.Witness(group, epoch, view)
        }
        if (type == "features") return LanMessage.Features(LanFeatures.names(o["features"]))
        if (type == "removals") return LanMessage.Removals(records(o["records"]))
        if (type == "key-update") {
            val recs = records(o["records"])
            val group = (o["group_id"] as? JsonValue.Str)?.v
            val epoch = int(o["epoch"], 1)
            val key = (o["key"] as? JsonValue.Str)?.v
            if (group == null || !app.localgatekeys.core.primitives.Identifier.isValid(group) || epoch == null || key == null) throw bad()
            if (b64d(key).size != 32) throw bad()
            val ring = when (val r = o["keyring"]) {
                JsonValue.Null -> null
                is JsonValue.Str -> {
                    if (r.v.length > MAX_KEYRING_CHARS || b64d(r.v).isEmpty()) throw bad()
                    r.v
                }
                else -> throw bad()
            }
            val note = (o["note"] as? JsonValue.Str)?.v ?: throw bad()
            if (note.length > app.localgatekeys.core.sync.RotationNote.MAX_NOTE_CHARS || b64d(note).isEmpty()) throw bad()
            return LanMessage.KeyUpdate(group, epoch, key, ring, recs, note)
        }
        if (type == "key-ok") return LanMessage.KeyOk(int(o["epoch"], 1) ?: throw bad())
        if (type == "name") {
            val id = (o["device_id"] as? JsonValue.Str)?.v ?: throw bad()
            if (id.toByteArray(Charsets.UTF_8).size !in 1..64) throw bad()
            val raw = (o["name"] as? JsonValue.Str)?.v ?: throw bad()
            val name = try {
                Enrollment.checkDeviceName(raw)
            } catch (e: Exception) {
                throw bad()
            }
            return LanMessage.Name(id, name)
        }
        val transfer = (o["transfer"] as? JsonValue.Str)?.v ?: throw bad()
        val tb = transfer.toByteArray(Charsets.UTF_8)
        if (tb.size != 32 || !tb.all { (it >= 0x30 && it <= 0x39) || (it >= 0x61 && it <= 0x66) }) throw bad()
        val seq = int(o["seq"], 0, MAX_CHUNKS - 1) ?: throw bad()
        if (type == "next") return LanMessage.Next(transfer, seq)
        if (type == "ack") return LanMessage.Ack(transfer, seq)
        val group = (o["group_id"] as? JsonValue.Str)?.v ?: throw bad()
        val epoch = int(o["epoch"], 1) ?: throw bad()
        val total = int(o["total"], 1)
        val size = int(o["size"], 1)
        val view = (o["view"] as? JsonValue.Str)?.v
        if (total == null || size == null || view == null) throw bad()
        if (size > MAX_VIEW_BYTES.toLong() || total > MAX_CHUNKS) throw LanSyncException("too-large")
        if (seq >= total || total > size) throw bad()
        if (view.toByteArray(Charsets.UTF_8).size > 4 * ((CHUNK_LIMIT + 2) / 3)) throw LanSyncException("too-large")
        return LanMessage.View(group, epoch, transfer, seq, total, size, view)
    }

    /** Chunks of [CHUNK_BYTES] (the last is what is left). */
    fun splitView(raw: ByteArray): List<ByteArray> =
        (0 until raw.size step CHUNK_BYTES).map { raw.copyOfRange(it, minOf(it + CHUNK_BYTES, raw.size)) }
}
