package app.localgatekeys.core.records

import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.engine.VersionVector
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.recovery.Heir
import app.localgatekeys.core.recovery.HeirException
import app.localgatekeys.core.sync.AttachmentRef
import app.localgatekeys.core.sync.AttachmentSyncException

/** The item wrapper `{"ns", "schema", "updated_at", "record"}` (vectors README "Item wrapper"). */
object Wrapper {
    /** The schema of every wrapper but a typed item with custom fields; the only one `entry`, licence and plan states take. */
    const val SCHEMA = 1L

    /**
     * The schema of a typed item (not a note) whose payload carries a non-empty `fields` list (custom fields on every
     * kind, contract 2026-11-18 F2): older builds answer `update-needed` for that item alone instead of `bad-remote`.
     */
    const val FIELDS_SCHEMA = 2L

    /** The newest schema an `item` state may carry; anything above is `update-needed`. */
    const val ITEM_SCHEMA_MAX = FIELDS_SCHEMA
    private val entryKinds = setOf("web", "desktop")
    private val unsyncedItemKinds = setOf("document")

    /** The engine's newest-edit rank: the record's int `updated_at` in 0..2^53-1, else 0. */
    fun rank(record: JsonValue): Long {
        val n = ((record as? JsonValue.Obj)?.fields?.get("updated_at") as? JsonValue.Int)?.v ?: return 0L
        return if (n in 0..VersionVector.MAX_COUNTER) n else 0L
    }

    /**
     * The wrapper schema of [record] under [ns] (F2): [FIELDS_SCHEMA] for an `item` whose kind is not `note` and whose
     * `payload.fields` is a non-empty list, else [SCHEMA]. It depends only on the record, so every device writes the
     * same wrapper for the same record.
     */
    fun schemaOf(ns: Namespace, record: JsonValue): Long {
        if (ns != Namespace.ITEM) return SCHEMA
        val r = (record as? JsonValue.Obj)?.fields ?: return SCHEMA
        if ((r["kind"] as? JsonValue.Str)?.v == "note") return SCHEMA
        val rows = ((r["payload"] as? JsonValue.Obj)?.fields?.get("fields") as? JsonValue.Arr)?.items
        return if (rows.isNullOrEmpty()) SCHEMA else FIELDS_SCHEMA
    }

    /** Wraps a record; a licence always ranks 0, the emergency access plan by its `created`. The schema is [schemaOf]. */
    fun make(ns: Namespace, record: JsonValue): JsonValue = JsonValue.Obj(
        mapOf(
            "ns" to JsonValue.Str(ns.wire),
            "schema" to JsonValue.Int(schemaOf(ns, record)),
            "updated_at" to JsonValue.Int(
                when (ns) {
                    Namespace.LICENSE -> 0L
                    Namespace.HEIR -> ((record as? JsonValue.Obj)?.fields?.get("created") as? JsonValue.Int)?.v ?: 0L
                    else -> rank(record)
                },
            ),
            "record" to record,
        ),
    )

    internal fun isHeirId(id: String): Boolean = id == Heir.STATE_ID

    /**
     * The checked synced plan record of a `heir` state (desktop `_unwrap_heir`): the live state is `heir:plan` with no
     * `id`; a conflict copy keeps its own id. The record must pass the desktop's `merge_synced(None, record)` rules and
     * the wrapper's `updated_at` must be the record's `created`.
     */
    private fun unwrapHeir(state: ItemState, item: Map<String, JsonValue>, isCopy: Boolean): JsonValue {
        val id = state.itemId
        fun bad(d: String) = RecordException("bad-remote", id, d)
        if (!isCopy && (item["id"] != null || !isHeirId(id))) throw bad("malformed emergency access state")
        if (isCopy && (isHeirId(id) || item["id"] != JsonValue.Str(id))) throw bad("malformed emergency access state")
        val record = item.getValue("record")
        try {
            Heir.mergeSynced(null, record)
        } catch (e: HeirException) {
            throw bad("malformed emergency access plan")
        }
        val created = ((record as JsonValue.Obj).fields["created"] as? JsonValue.Int)?.v
        if (item["updated_at"] != JsonValue.Int(created ?: -1)) throw bad("rank does not match its record")
        return record
    }

    internal fun nsOf(record: Map<String, JsonValue>): Namespace {
        val k = (record["kind"] as? JsonValue.Str)?.v
        return if (k != null && k in entryKinds) Namespace.ENTRY else Namespace.ITEM
    }

    internal fun isLicenseId(id: String): Boolean = id.startsWith(License.ID_PREFIX)

    /**
     * Namespace and record of a live remote state (desktop `_unwrap`). A conflict copy ([isCopy]) gets the
     * copy id as its record id. Licences are verified against [licenseKeys].
     *
     * Documents (attachment sync, 2026-10-29): with [documents] null a `document` is refused as a kind that does not
     * sync, as before. Otherwise its wrapper must carry a valid `attachment` reference naming its record's
     * `payload.attachment_id`, and [documents] must say its file is stored here (else `attachment-missing`).
     */
    fun unwrap(
        state: ItemState,
        isCopy: Boolean,
        licenseKeys: Map<String, ByteArray> = emptyMap(),
        documents: ((AttachmentRef) -> Boolean)? = null,
    ): Pair<Namespace, JsonValue> {
        val id = state.itemId
        fun bad(d: String) = RecordException("bad-remote", id, d)
        val item = (state.item as? JsonValue.Obj)?.fields
        // The schema comes first: a newer schema may add wrapper fields. Only `item` states take schema 2 (custom fields
        // on every kind); a schema-2 item is accepted whatever its record holds and is stored as received.
        val s0 = (item?.get("schema") as? JsonValue.Int)?.v
        val newest = if (item?.get("ns") == JsonValue.Str(Namespace.ITEM.wire)) ITEM_SCHEMA_MAX else SCHEMA
        if (s0 != null && s0 > newest) throw RecordException("update-needed", id, "written by a newer LocalGateKeys")
        val required = setOf("ns", "schema", "updated_at", "record")
        val isDocument = documents != null && item?.get("ns") == JsonValue.Str(Namespace.ITEM.wire) &&
            ((item["record"] as? JsonValue.Obj)?.fields?.get("kind") as? JsonValue.Str)?.v in unsyncedItemKinds
        val allowed = (if (isCopy) required + "id" else required) + (if (isDocument) setOf("attachment") else emptySet())
        if (item == null || !item.keys.containsAll(required) || !allowed.containsAll(item.keys)) throw bad("malformed wrapper")
        val schema = (item["schema"] as? JsonValue.Int)?.v
        if (schema == null || schema < 1) throw bad("malformed schema")
        if (item["ns"] == JsonValue.Str(Namespace.LICENSE.wire)) {
            return Namespace.LICENSE to unwrapLicense(state, item, isCopy, licenseKeys)
        }
        if (item["ns"] == JsonValue.Str(Namespace.HEIR.wire)) {
            return Namespace.HEIR to unwrapHeir(state, item, isCopy)
        }
        val ns = (item["ns"] as? JsonValue.Str)?.v?.let { Namespace.fromWire(it) }
        val recordObj = item["record"] as? JsonValue.Obj
        if (ns == null || ns == Namespace.LICENSE || ns == Namespace.HEIR || recordObj == null || isLicenseId(id) || isHeirId(id)) {
            throw bad("malformed wrapper")
        }
        // Personal collection states (`col:`, `cm:`, `csl:`) are reserved ids: no entry or item may use one.
        if (app.localgatekeys.core.sync.CollectionStates.isStateId(id)) throw bad("reserved id")
        // Custom icon states (`ic:`) likewise.
        if (app.localgatekeys.core.sync.IconStates.isStateId(id)) throw bad("reserved id")
        val record = LinkedHashMap(recordObj.fields)
        val u = (item["updated_at"] as? JsonValue.Int)?.v
        if (u == null || u != rank(JsonValue.Obj(record))) throw bad("rank does not match its record")
        if (isCopy) {
            if (item["id"] != JsonValue.Str(id)) throw bad("malformed conflict copy")
            record["id"] = JsonValue.Str(id)
        } else if (record["id"] != JsonValue.Str(id)) {
            throw bad("state does not match its record")
        }
        if (nsOf(record) != ns) throw bad("wrong namespace")
        if (ns == Namespace.ITEM) {
            val k = (record["kind"] as? JsonValue.Str)?.v
            if (k != null && k in unsyncedItemKinds) {
                if (documents == null || !isDocument) throw bad("a kind that does not sync")
                val ref = try {
                    AttachmentRef.fromJson(item["attachment"])
                } catch (e: AttachmentSyncException) {
                    throw bad("malformed attachment (${e.reason})")
                }
                val payload = (record["payload"] as? JsonValue.Obj)?.fields
                if (payload?.get("attachment_id") != JsonValue.Str(ref.attachmentId)) throw bad("names another attachment")
                if (!documents(ref)) throw RecordException("attachment-missing", id, "waits for its file")
            }
        }
        return ns to JsonValue.Obj(record)
    }

    private fun unwrapLicense(
        state: ItemState,
        item: Map<String, JsonValue>,
        isCopy: Boolean,
        keys: Map<String, ByteArray>,
    ): JsonValue {
        val id = state.itemId
        if (isCopy || item["id"] != null || !isLicenseId(id)) throw RecordException("bad-remote", id, "malformed licence state")
        if (item["updated_at"] != JsonValue.Int(0)) throw RecordException("bad-remote", id, "malformed licence state")
        val bundle = item.getValue("record")
        val info = try {
            License.verify(bundle, keys)
        } catch (e: LicenseException) {
            if (e.reason == "unknown-key" || e.reason == "bad-alg" || License.newerFormat(bundle, keys)) {
                throw RecordException("update-needed", id, "licence needs a newer LocalGateKeys")
            }
            throw RecordException("bad-remote", id, "licence does not verify (${e.reason})")
        }
        if (License.stateId(info.licenseId) != id) throw RecordException("bad-remote", id, "licence id mismatch")
        return bundle
    }
}
