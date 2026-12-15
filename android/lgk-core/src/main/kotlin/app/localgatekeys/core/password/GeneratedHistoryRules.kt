package app.localgatekeys.core.password

import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.records.Origin
import java.text.Normalizer

/**
 * Recently generated passwords (contract 2026-12-01, sections G1 and G2): the pure rules shared with the desktop's
 * `generated_history.py` and LGKCore's `GeneratedHistory.swift`, checked against `tests/vectors/generated_history/`.
 *
 * The list lives in the vault's never-synced local data only. Nothing here logs or prints a value.
 */
object GeneratedHistoryRules {
    const val MAX_ENTRIES = 20
    const val KEEP_SECONDS = 30L * 86_400
    const val FUTURE_SECONDS = 86_400L
    const val MAX_VALUE = 4096
    const val MAX_LABEL = 200
    const val MAX_CREATED_AT = (1L shl 53) - 1
    const val SCHEMA = 1L

    private val KEYS = setOf("id", "value", "created_at", "origin", "label")

    /** One taken password. [toString] never shows [value]. */
    class Entry(val id: String, val value: String, val createdAt: Long, val origin: String? = null, val label: String? = null) {
        override fun equals(other: Any?): Boolean = other is Entry && other.id == id && other.value == value &&
            other.createdAt == createdAt && other.origin == origin && other.label == label

        override fun hashCode(): Int = id.hashCode() * 31 + createdAt.hashCode()
        override fun toString(): String = "Entry(id=$id, createdAt=$createdAt, origin=$origin, label=${label != null})"

        /** The site the row names: the origin's host, else the label, else null. */
        val site: String?
            get() = origin?.substringAfter("://") ?: label
    }

    fun isValidId(id: String): Boolean = id.length == 16 && id.all { it in '0'..'9' || it in 'a'..'f' }

    fun isValidValue(v: String): Boolean = v.length in 1..MAX_VALUE && !v.contains('\u0000')

    /** The canonical http(s) origin of [raw] (a URL or an origin), or null when unknown or not http(s). */
    fun canonicalOrigin(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        return try {
            val o = Origin.originOf(raw)
            if (!o.startsWith("https://") && !o.startsWith("http://")) null else Origin.canonicalize(o)
        } catch (e: Exception) {
            null
        }
    }

    /** A label as stored: trimmed, at most [MAX_LABEL] characters (code points), null when empty. */
    fun cleanLabel(raw: String?): String? {
        val t = raw?.trim()?.replace("\u0000", "") ?: return null
        if (t.isEmpty()) return null
        val cut = if (t.codePointCount(0, t.length) <= MAX_LABEL) t else t.substring(0, t.offsetByCodePoints(0, MAX_LABEL))
        return cut.trim().ifEmpty { null }
    }

    /**
     * A new entry, or null when [value] is out of range. The origin is canonicalised; the label is left out when an
     * origin is known (G1).
     */
    fun entry(id: String, value: String, createdAt: Long, origin: String? = null, label: String? = null): Entry? {
        if (!isValidId(id) || !isValidValue(value) || createdAt !in 0..MAX_CREATED_AT) return null
        val o = canonicalOrigin(origin)
        return Entry(id, value, createdAt, o, if (o != null) null else cleanLabel(label))
    }

    private fun nfc(s: String): String = Normalizer.normalize(s, Normalizer.Form.NFC)

    /** G2: [value] equals one of [savedPasswords] after NFC on both sides (no trimming, no case folding). */
    fun matchesSaved(value: String, savedPasswords: Collection<String>): Boolean {
        if (savedPasswords.isEmpty()) return false
        val v = nfc(value)
        return savedPasswords.any { it.isNotEmpty() && nfc(it) == v }
    }

    private val ORDER = compareByDescending<Entry> { it.createdAt }.thenBy { it.id }

    /** G1 limits and pruning, in the contract's order. Returns the list newest first. */
    fun prune(entries: List<Entry>, now: Long, savedPasswords: Collection<String>): List<Entry> {
        val saved = savedPasswords.filter { it.isNotEmpty() }.mapTo(HashSet()) { nfc(it) }
        val seen = HashSet<String>()
        return entries
            .filter { it.createdAt >= now - KEEP_SECONDS }
            .filter { it.createdAt <= now + FUTURE_SECONDS }
            .filter { nfc(it.value) !in saved }
            .sortedWith(ORDER)
            // One entry per exact value (the contract's rule on every platform); only the saved-password check uses NFC.
            .filter { seen.add(it.value) }
            .take(MAX_ENTRIES)
    }

    /** Adds [entry] then prunes (taking the same password again moves it to the top). */
    fun add(entries: List<Entry>, entry: Entry, now: Long, savedPasswords: Collection<String>): List<Entry> =
        prune(entries.filter { it.id != entry.id } + entry, now, savedPasswords)

    /** One stored entry, or null when malformed (wrong keys, wrong types, bad id, value out of range). */
    fun parseEntry(v: JsonValue): Entry? {
        val f = (v as? JsonValue.Obj)?.fields ?: return null
        if (!KEYS.containsAll(f.keys)) return null
        val id = (f["id"] as? JsonValue.Str)?.v ?: return null
        val value = (f["value"] as? JsonValue.Str)?.v ?: return null
        val at = (f["created_at"] as? JsonValue.Int)?.v ?: return null
        if (!isValidId(id) || !isValidValue(value) || at !in 0..MAX_CREATED_AT) return null
        val origin = when (val o = f["origin"]) {
            null -> null
            is JsonValue.Str -> o.v.takeIf { canonicalOrigin(it) == it } ?: return null
            else -> return null
        }
        val label = when (val l = f["label"]) {
            null -> null
            is JsonValue.Str -> l.v.takeIf { cleanLabel(it) == it } ?: return null
            else -> return null
        }
        return Entry(id, value, at, origin, label)
    }

    /**
     * The stored list (`{"schema": 1, "entries": [...]}`, or a bare array): malformed entries dropped, anything else
     * (wrong type, other schema) an empty list. Not pruned: callers prune with the clock and the saved passwords.
     */
    fun parse(v: JsonValue?): List<Entry> {
        val rows = when (v) {
            is JsonValue.Arr -> v.items
            is JsonValue.Obj -> {
                if ((v.fields["schema"] as? JsonValue.Int)?.v != SCHEMA) return emptyList()
                (v.fields["entries"] as? JsonValue.Arr)?.items ?: return emptyList()
            }
            else -> return emptyList()
        }
        return rows.mapNotNull { parseEntry(it) }
    }

    fun entryJson(e: Entry): JsonValue {
        val m = LinkedHashMap<String, JsonValue>()
        m["id"] = JsonValue.Str(e.id)
        m["value"] = JsonValue.Str(e.value)
        m["created_at"] = JsonValue.Int(e.createdAt)
        e.origin?.let { m["origin"] = JsonValue.Str(it) }
        e.label?.let { m["label"] = JsonValue.Str(it) }
        return JsonValue.Obj(m)
    }

    fun json(entries: List<Entry>): JsonValue =
        JsonValue.Obj(mapOf("schema" to JsonValue.Int(SCHEMA), "entries" to JsonValue.Arr(entries.map { entryJson(it) })))
}
