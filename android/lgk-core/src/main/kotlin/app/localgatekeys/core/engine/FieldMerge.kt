package app.localgatekeys.core.engine

import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Scalars

/**
 * Field-level three-way merge of two concurrent live states (contract 2026-12-01, sections F4.3-F4.7); a line-by-line
 * port of desktop `localvault.sync.field_merge`. `tests/vectors/sync/field_merge.json` is the referee.
 *
 * Pure: no I/O, no clocks. [Engine.merge] calls it only for two live states of namespace `entry` or `item`.
 *
 * A key that is missing (desktop `ABSENT`) is Kotlin `null` here, distinct from [JsonValue.Null]. Two values are equal
 * when their canonical JSON is. Any failure means "not mergeable" (null): today's rule applies then.
 */
object FieldMerge {
    /** Field merge of concurrent edits for every run; false is the kill switch (exactly today's merge, no bases kept). */
    const val ENABLED: Boolean = true

    /** Rows a merged `password_history` keeps (desktop `HISTORY_ROWS_KEPT`). */
    const val HISTORY_ROWS_KEPT = 10

    private const val MAX_INT53: Long = (1L shl 53) - 1
    private const val DOCUMENT_KIND = "document"

    private val WRAPPER_KEYS = setOf("ns", "schema", "updated_at", "record")
    private val COMMON_KEYS = setOf("id", "kind", "created_at", "updated_at", "tags", "favorite")
    private val ENTRY_SCALARS = listOf("label", "username", "password", "notes", "totp", "recovery_codes")
    private val ENTRY_KEYS = COMMON_KEYS + ENTRY_SCALARS + setOf("custom_fields", "password_history", "policy", "scope")
    private val ITEM_KEYS = COMMON_KEYS + setOf("title", "collection_ids", "payload")
    private val SCOPE_OWN_UNITS = listOf("ai_agents", "access")
    private val GROUPS: Map<String, List<String>> = mapOf(
        "card" to listOf("number", "brand", "last4"),
        "bank_account" to listOf("account_number", "number_format"),
        "ssh_key" to listOf("private_key", "public_key", "passphrase", "fingerprint", "key_format"),
    )
    private val PASSKEY_OUTSIDE_GROUP = setOf("notes", "template_id", "fields")

    /** A field merge result: the merged wrapper and whether any unit clashed (a conflict copy is due). */
    class Result(val wrapper: JsonValue.Obj, val clash: Boolean)

    private class NotMergeable : Exception()

    // Canonical bytes as a string of chars 0..255: equality is byte equality, compareTo is unsigned byte order.
    private fun canon(v: JsonValue): String = String(CanonicalJson.encode(v, Dialect.UTF8), Charsets.ISO_8859_1)

    private fun eq(a: JsonValue?, b: JsonValue?): Boolean {
        if (a == null || b == null) return a == null && b == null
        return canon(a) == canon(b)
    }

    private fun intOf(v: JsonValue?): Long? = (v as? JsonValue.Int)?.v

    /** The engine's rank value of an `updated_at`: an int in 0..2^53-1, else 0. */
    fun rankValue(v: JsonValue?): Long {
        val n = intOf(v) ?: return 0L
        return if (n in 0..MAX_INT53) n else 0L
    }

    /** [vv] with zero entries dropped. */
    fun canonicalVv(vv: Map<String, Long>): Map<String, Long> = vv.filterValues { it != 0L }

    /** Per device the smaller counter of [a] and [b] (missing is 0), zero entries dropped. */
    fun meet(a: Map<String, Long>, b: Map<String, Long>): Map<String, Long> {
        val out = HashMap<String, Long>()
        for (d in a.keys + b.keys) {
            val n = minOf(a[d] ?: 0L, b[d] ?: 0L)
            if (n != 0L) out[d] = n
        }
        return out
    }

    /**
     * The one live wrapper among [candidates] held at exactly `meet(va, vb)`, else null (F4.3). A wrapper that is not
     * an object (a tombstone) is ignored. No candidate at the meet, an empty meet, or two different contents at the
     * meet: no base.
     */
    fun findBase(candidates: List<Pair<Map<String, Long>, JsonValue?>>?, va: Map<String, Long>, vb: Map<String, Long>): JsonValue.Obj? {
        val m = meet(va, vb)
        if (m.isEmpty()) return null
        val found = LinkedHashMap<String, JsonValue.Obj>()
        for ((vv, wrapper) in candidates ?: emptyList()) {
            if (wrapper !is JsonValue.Obj) continue
            try {
                if (canonicalVv(vv) != m) continue
                found[canon(wrapper)] = wrapper
            } catch (e: Exception) {
                continue
            }
            if (found.size > 1) return null
        }
        if (found.size != 1) return null
        return found.values.first()
    }

    // --- units ---------------------------------------------------------------------------------------------------

    private enum class MergeKind { SCALAR, SET, ROWS, HISTORY }

    /** [where]: how the value goes back (see the rebuild in [merge]). [values]: base, local, remote. */
    private class Unit(val name: String, val kind: MergeKind, val where: List<String>, val values: List<JsonValue?>)

    private fun get(container: JsonValue?, key: String): JsonValue? = (container as? JsonValue.Obj)?.fields?.get(key)

    private fun sub(values: List<JsonValue?>, key: String): List<JsonValue?> = values.map { get(it, key) }

    private fun group(container: JsonValue?, keys: Iterable<String>): JsonValue? {
        val f = (container as? JsonValue.Obj)?.fields ?: return null
        val out = LinkedHashMap<String, JsonValue>()
        for (k in keys) f[k]?.let { out[k] = it }
        return if (out.isEmpty()) null else JsonValue.Obj(out)
    }

    /** Whether a container key is cut into units: no one of the three holds a non-object there. */
    private fun objectMode(values: List<JsonValue?>): Boolean = values.all { it == null || it is JsonValue.Obj }

    private fun sortedKeys(keys: Collection<String>): List<String> = keys.sortedWith { a, b -> Scalars.compare(a, b) }

    private fun units(wrappers: List<JsonValue.Obj>, ns: String, kind: String): List<Unit> {
        val records: List<JsonValue.Obj> = wrappers.map { it.fields.getValue("record") as JsonValue.Obj }
        val allowed = if (ns == "entry") ENTRY_KEYS else ITEM_KEYS
        for (record in records) {
            if (!allowed.containsAll(record.fields.keys)) throw NotMergeable()
        }
        val units = ArrayList<Unit>()
        fun add(name: String, k: MergeKind, where: List<String>, values: List<JsonValue?>) {
            units.add(Unit(name, k, where, values))
        }
        val rec: List<JsonValue?> = records
        add("tags", MergeKind.SET, listOf("record", "tags"), sub(rec, "tags"))
        add("favorite", MergeKind.SCALAR, listOf("record", "favorite"), sub(rec, "favorite"))
        if (ns == "entry") {
            for (key in ENTRY_SCALARS) add(key, MergeKind.SCALAR, listOf("record", key), sub(rec, key))
            add("custom_fields", MergeKind.ROWS, listOf("record", "custom_fields"), sub(rec, "custom_fields"))
            add("password_history", MergeKind.HISTORY, listOf("record", "password_history"), sub(rec, "password_history"))
            val policy = sub(rec, "policy")
            if (objectMode(policy)) {
                val keys = HashSet<String>()
                for (v in policy) (v as? JsonValue.Obj)?.let { keys.addAll(it.fields.keys) }
                for (key in sortedKeys(keys)) add("policy.$key", MergeKind.SCALAR, listOf("policy", key), sub(policy, key))
            } else {
                add("policy", MergeKind.SCALAR, listOf("record", "policy"), policy)
            }
            val scope = sub(rec, "scope")
            if (objectMode(scope)) {
                for (key in SCOPE_OWN_UNITS) add("scope.$key", MergeKind.SCALAR, listOf("scope", key), sub(scope, key))
                val rest = scope.map { v ->
                    if (v is JsonValue.Obj) group(v, v.fields.keys.filter { it !in SCOPE_OWN_UNITS }) else null
                }
                add("scope.binding", MergeKind.SCALAR, listOf("scope-group"), rest)
            } else {
                add("scope", MergeKind.SCALAR, listOf("record", "scope"), scope)
            }
            return units
        }
        add("title", MergeKind.SCALAR, listOf("record", "title"), sub(rec, "title"))
        add("collection_ids", MergeKind.SCALAR, listOf("record", "collection_ids"), sub(rec, "collection_ids"))
        val payload = sub(rec, "payload")
        if (!payload.all { it is JsonValue.Obj }) throw NotMergeable()
        val payloads = payload.map { it as JsonValue.Obj }
        val keySet = HashSet<String>()
        for (p in payloads) keySet.addAll(p.fields.keys)
        val keys = sortedKeys(keySet)
        val grouped: List<String> = when {
            kind in GROUPS -> GROUPS.getValue(kind)
            kind == "passkey" -> keys.filter { it !in PASSKEY_OUTSIDE_GROUP }
            else -> emptyList()
        }
        if (grouped.isNotEmpty()) {
            add("payload-group", MergeKind.SCALAR, listOf("payload-group"), payloads.map { group(it, grouped) })
        }
        if (kind == DOCUMENT_KIND) {
            val files = wrappers.indices.map { i ->
                val f = LinkedHashMap<String, JsonValue>()
                wrappers[i].fields["attachment"]?.let { f["attachment"] = it }
                payloads[i].fields["attachment_id"]?.let { f["attachment_id"] = it }
                if (f.isEmpty()) null else JsonValue.Obj(f)
            }
            add("file", MergeKind.SCALAR, listOf("file"), files)
        }
        for (key in keys) {
            if (key in grouped || (kind == DOCUMENT_KIND && key == "attachment_id")) continue
            add("payload.$key", if (key == "fields") MergeKind.ROWS else MergeKind.SCALAR, listOf("payload", key), sub(payload, key))
        }
        return units
    }

    // --- merging one unit ----------------------------------------------------------------------------------------

    /** [winner]: 1 = local, 2 = remote (index into the values list). */
    private class Ctx(val winner: Int) {
        var clash = false
        var historyDropped = false
        val loser: Int get() = if (winner == 1) 2 else 1
    }

    private fun scalar(values: List<JsonValue?>, ctx: Ctx): JsonValue? {
        val (base, loc, rem) = values
        if (eq(loc, rem)) return loc
        if (eq(loc, base)) return rem
        if (eq(rem, base)) return loc
        ctx.clash = true
        return values[ctx.winner]
    }

    private fun stringSet(v: JsonValue?): Boolean {
        if (v == null) return true
        val items = (v as? JsonValue.Arr)?.items ?: return false
        if (!items.all { it is JsonValue.Str }) return false
        return items.toSet().size == items.size
    }

    private fun strings(v: JsonValue?): List<String> = (v as? JsonValue.Arr)?.items?.map { (it as JsonValue.Str).v } ?: emptyList()

    private fun set(values: List<JsonValue?>, ctx: Ctx): JsonValue? {
        if (!values.all { stringSet(it) }) return scalar(values, ctx)
        val base = strings(values[0]).toSet()
        val loc = strings(values[1]).toSet()
        val rem = strings(values[2]).toSet()
        val kept = (loc + rem).filter { (it in loc && it in rem) || it !in base }.toSet()
        val win = values[ctx.winner]
        val winList = strings(win)
        val loseList = strings(values[ctx.loser])
        val out = ArrayList<String>()
        for (e in winList) if (e in kept) out.add(e)
        for (e in loseList) if (e in kept && e !in winList) out.add(e)
        if (out.isEmpty() && win == null) return null
        return JsonValue.Arr(out.map { JsonValue.Str(it) })
    }

    private fun namedRows(v: JsonValue?): Boolean {
        if (v == null) return true
        val items = (v as? JsonValue.Arr)?.items ?: return false
        val names = ArrayList<String>()
        for (row in items) {
            val name = ((row as? JsonValue.Obj)?.fields?.get("name") as? JsonValue.Str)?.v ?: return false
            names.add(name)
        }
        return names.toSet().size == names.size
    }

    private fun rowName(row: JsonValue): String = ((row as JsonValue.Obj).fields.getValue("name") as JsonValue.Str).v

    private fun rows(values: List<JsonValue?>, ctx: Ctx): JsonValue? {
        if (!values.all { namedRows(it) }) return scalar(values, ctx)
        val byName = values.map { v ->
            val m = LinkedHashMap<String, JsonValue>()
            for (row in (v as? JsonValue.Arr)?.items ?: emptyList()) m[rowName(row)] = row
            m
        }
        val names = HashSet<String>()
        for (m in byName) names.addAll(m.keys)
        val merged = HashMap<String, JsonValue?>()
        for (n in sortedKeys(names)) merged[n] = scalar(byName.map { it[n] }, ctx)
        val win = values[ctx.winner]
        val order = ArrayList<String>()
        for (row in (win as? JsonValue.Arr)?.items ?: emptyList()) order.add(rowName(row))
        val winNames = order.toSet()
        for (row in (values[ctx.loser] as? JsonValue.Arr)?.items ?: emptyList()) {
            val n = rowName(row)
            if (n !in winNames) order.add(n)
        }
        val out = order.mapNotNull { merged[it] }
        if (out.isEmpty() && win == null) return null
        return JsonValue.Arr(out)
    }

    private fun distinctRows(v: JsonValue?): Boolean {
        if (v == null) return true
        val items = (v as? JsonValue.Arr)?.items ?: return false
        if (!items.all { it is JsonValue.Obj }) return false
        val keys = try {
            items.map { canon(it) }
        } catch (e: Exception) {
            return false
        }
        return keys.toSet().size == keys.size
    }

    private fun history(values: List<JsonValue?>, ctx: Ctx): JsonValue? {
        if (!values.all { distinctRows(it) }) return scalar(values, ctx)
        val maps = values.map { v ->
            val m = LinkedHashMap<String, JsonValue>()
            for (row in (v as? JsonValue.Arr)?.items ?: emptyList()) m[canon(row)] = row
            m
        }
        val (base, loc, rem) = maps
        val union = LinkedHashMap<String, JsonValue>(loc)
        union.putAll(rem)
        val kept = ArrayList<Pair<String, JsonValue>>()
        for ((key, row) in union) if ((key in loc && key in rem) || key !in base) kept.add(key to row)
        // changed_at descending (a non-int counts as 0), then canonical bytes ascending.
        kept.sortWith { a, b ->
            val ca = intOf((a.second as JsonValue.Obj).fields["changed_at"]) ?: 0L
            val cb = intOf((b.second as JsonValue.Obj).fields["changed_at"]) ?: 0L
            if (ca != cb) cb.compareTo(ca) else a.first.compareTo(b.first)
        }
        var out: List<Pair<String, JsonValue>> = kept
        if (out.size > HISTORY_ROWS_KEPT) {
            ctx.historyDropped = true
            out = out.subList(0, HISTORY_ROWS_KEPT)
        }
        if (out.isEmpty() && values[ctx.winner] == null) return null
        return JsonValue.Arr(out.map { it.second })
    }

    private fun mergeUnit(u: Unit, ctx: Ctx): JsonValue? = when (u.kind) {
        MergeKind.SCALAR -> scalar(u.values, ctx)
        MergeKind.SET -> set(u.values, ctx)
        MergeKind.ROWS -> rows(u.values, ctx)
        MergeKind.HISTORY -> history(u.values, ctx)
    }

    // --- the merge -----------------------------------------------------------------------------------------------

    private fun sideOk(w: JsonValue?, ns: String): Boolean {
        val f = (w as? JsonValue.Obj)?.fields ?: return false
        return f["ns"] == JsonValue.Str(ns) && f["record"] is JsonValue.Obj
    }

    private fun keysOk(w: JsonValue.Obj, ns: String, kind: String): Boolean {
        val allowed = if (ns == "item" && kind == DOCUMENT_KIND) WRAPPER_KEYS + "attachment" else WRAPPER_KEYS
        return w.fields.keys.containsAll(WRAPPER_KEYS) && allowed.containsAll(w.fields.keys)
    }

    private fun schemaOk(w: JsonValue.Obj): Boolean {
        val s = intOf(w.fields["schema"]) ?: return false
        return s == 1L || s == 2L
    }

    private fun metadata(l: Map<String, JsonValue>, r: Map<String, JsonValue>, w: Map<String, JsonValue>, key: String, min: Boolean): JsonValue? {
        val lv = intOf(l[key])
        val rv = intOf(r[key])
        if (lv != null && rv != null) return JsonValue.Int(if (min) minOf(lv, rv) else maxOf(lv, rv))
        return w[key]
    }

    /**
     * Three-way merge of [local] and [remote] over [base] (F4.4-F4.6); null when not mergeable. [winner] is the rank
     * winner's wrapper and must be [local] or [remote] (the same object or equal).
     */
    fun merge(base: JsonValue?, local: JsonValue?, remote: JsonValue?, winner: JsonValue?): Result? = try {
        mergeOrThrow(base, local, remote, winner)
    } catch (e: NotMergeable) {
        null
    } catch (e: Exception) {
        null
    } catch (e: StackOverflowError) {
        null
    }

    private fun mergeOrThrow(base: JsonValue?, local: JsonValue?, remote: JsonValue?, winner: JsonValue?): Result? {
        if (local !is JsonValue.Obj) return null
        val ns = (local.fields["ns"] as? JsonValue.Str)?.v
        if (ns != "entry" && ns != "item") return null
        if (!(sideOk(base, ns) && sideOk(local, ns) && sideOk(remote, ns))) return null
        val wrappers = listOf(base as JsonValue.Obj, local, remote as JsonValue.Obj)
        val records = wrappers.map { (it.fields.getValue("record") as JsonValue.Obj).fields }
        val idValue = records[1]["id"]
        val kindValue = records[1]["kind"]
        val itemId = (idValue as? JsonValue.Str)?.v ?: return null
        val kind = (kindValue as? JsonValue.Str)?.v ?: return null
        if (records.any { it["id"] != idValue || it["kind"] != kindValue }) return null
        if (!wrappers.all { keysOk(it, ns, kind) }) return null
        if (!(schemaOk(local) && schemaOk(remote))) return null
        val winIndex = when {
            winner === local || eq(winner, local) -> 1
            winner === remote || eq(winner, remote) -> 2
            else -> return null
        }
        val ctx = Ctx(winIndex)
        val merged = units(wrappers, ns, kind).map { it to mergeUnit(it, ctx) }
        if (ctx.historyDropped && !ctx.clash) return null
        val wRec = records[winIndex]
        val record = LinkedHashMap<String, JsonValue>()
        record["id"] = JsonValue.Str(itemId)
        record["kind"] = JsonValue.Str(kind)
        metadata(records[1], records[2], wRec, "created_at", min = true)?.let { record["created_at"] = it }
        metadata(records[1], records[2], wRec, "updated_at", min = false)?.let { record["updated_at"] = it }
        val containers = LinkedHashMap<String, LinkedHashMap<String, JsonValue>>()
        for (name in listOf("policy", "scope", "payload")) {
            if (wRec[name] is JsonValue.Obj && merged.none { it.first.name == name }) containers[name] = LinkedHashMap()
        }
        var attachment: JsonValue? = null
        for ((unit, value) in merged) {
            if (value == null) continue
            val where = unit.where
            when (where[0]) {
                "record" -> record[where[1]] = value
                "policy", "scope", "payload" -> containers.getOrPut(where[0]) { LinkedHashMap() }[where[1]] = value
                "scope-group" -> containers.getOrPut("scope") { LinkedHashMap() }.putAll((value as JsonValue.Obj).fields)
                "payload-group" -> containers.getOrPut("payload") { LinkedHashMap() }.putAll((value as JsonValue.Obj).fields)
                "file" -> {
                    val f = (value as JsonValue.Obj).fields
                    f["attachment_id"]?.let { containers.getOrPut("payload") { LinkedHashMap() }["attachment_id"] = it }
                    f["attachment"]?.let { attachment = it }
                }
            }
        }
        for ((name, container) in containers) record[name] = JsonValue.Obj(container)
        val fields = ((record["payload"] as? JsonValue.Obj)?.fields?.get("fields") as? JsonValue.Arr)?.items
        val schema = if (ns == "item" && kind != "note" && !fields.isNullOrEmpty()) 2L else 1L
        val wrapper = LinkedHashMap<String, JsonValue>()
        wrapper["ns"] = JsonValue.Str(ns)
        wrapper["schema"] = JsonValue.Int(schema)
        wrapper["updated_at"] = JsonValue.Int(rankValue(record["updated_at"] ?: JsonValue.Int(0)))
        wrapper["record"] = JsonValue.Obj(record)
        attachment?.let { wrapper["attachment"] = it }
        return Result(JsonValue.Obj(wrapper), ctx.clash)
    }

    private fun stripped(w: JsonValue.Obj): JsonValue {
        val out = LinkedHashMap(w.fields)
        out.remove("updated_at")
        val record = w.fields["record"]
        if (record is JsonValue.Obj) out["record"] = JsonValue.Obj(record.fields - "updated_at" - "created_at")
        return JsonValue.Obj(out)
    }

    /**
     * F4.7: two versions that differ only in timestamps; the winner's wrapper with the earlier created_at. Null when
     * anything else differs. [winner] is the rank winner's wrapper ([local] or [remote]).
     */
    fun metadataMerge(local: JsonValue?, remote: JsonValue?, winner: JsonValue?): JsonValue.Obj? {
        if (local !is JsonValue.Obj || remote !is JsonValue.Obj || winner !is JsonValue.Obj) return null
        try {
            if (canon(stripped(local)) != canon(stripped(remote))) return null
        } catch (e: Exception) {
            return null
        }
        val out = LinkedHashMap(winner.fields)
        val lRec = local.fields["record"]
        val rRec = remote.fields["record"]
        val wRec = out["record"]
        if (lRec is JsonValue.Obj && rRec is JsonValue.Obj && wRec is JsonValue.Obj) {
            val lv = intOf(lRec.fields["created_at"])
            val rv = intOf(rRec.fields["created_at"])
            if (lv != null && rv != null) out["record"] = JsonValue.Obj(wRec.fields + ("created_at" to JsonValue.Int(minOf(lv, rv))))
        }
        return JsonValue.Obj(out)
    }
}
