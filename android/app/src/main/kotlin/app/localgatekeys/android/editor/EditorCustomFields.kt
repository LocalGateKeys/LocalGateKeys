package app.localgatekeys.android.editor

import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Scalars
import app.localgatekeys.core.records.PyStrip

/**
 * One row of the editor's Custom fields section (contract 2026-11-18 F4). [key] only tells rows apart on screen and is
 * never saved. [toString] leaves the name and value out (they can be secrets).
 */
data class CustomFieldRow(val key: Long, val name: String = "", val value: String = "", val hidden: Boolean = true) {
    override fun toString(): String = "CustomFieldRow(key=$key, hidden=$hidden)"
}

/** What is wrong with one custom field row (shown under it). */
enum class CustomFieldProblem { NAME_REQUIRED, NAME_TOO_LONG, VALUE_TOO_LONG }

/**
 * Custom fields in the editor and on the detail screen. A web login keeps them in its record's `custom_fields`, every
 * other kind in `payload.fields`; both are rows `{name, value, hidden}` with the limits of a note's fields (at most 50
 * rows, a name of 1 to 100 characters, a value of at most 4096). A login row without `hidden` is hidden (Windows and
 * Mac read it so); a typed row without it is not (the normal form writes `false`).
 */
object CustomFields {
    const val MAX_ROWS = 50
    const val MAX_NAME = 100
    const val MAX_VALUE = 4096

    /** The stored rows of [record] as `(name, value, hidden)`; rows that are not objects are skipped. */
    fun stored(record: Map<String, JsonValue>?, login: Boolean): List<Triple<String, String, Boolean>> {
        val raw = if (login) {
            record?.get("custom_fields")
        } else {
            ((record?.get("payload") as? JsonValue.Obj)?.fields)?.get("fields")
        }
        return (raw as? JsonValue.Arr)?.items.orEmpty().mapNotNull { row ->
            val o = (row as? JsonValue.Obj)?.fields ?: return@mapNotNull null
            val hidden = if (login) o["hidden"] == null || o["hidden"] == JsonValue.Bool(true) else o["hidden"] == JsonValue.Bool(true)
            Triple(text(o["name"]), text(o["value"]), hidden)
        }
    }

    private fun text(v: JsonValue?): String = when (v) {
        is JsonValue.Str -> v.v
        is JsonValue.Int -> v.v.toString()
        else -> ""
    }

    /** The rows that are saved: names stripped, rows with neither a name nor a value left out. */
    fun filled(rows: List<CustomFieldRow>): List<CustomFieldRow> =
        rows.map { it.copy(name = PyStrip.strip(it.name)) }.filter { it.name.isNotEmpty() || it.value.isNotEmpty() }

    /** The saved form of [rows]: `[{name, value, hidden}]` of the [filled] rows. */
    fun json(rows: List<CustomFieldRow>): JsonValue.Arr = JsonValue.Arr(
        filled(rows).map {
            JsonValue.Obj(linkedMapOf("name" to JsonValue.Str(it.name), "value" to JsonValue.Str(it.value), "hidden" to JsonValue.Bool(it.hidden)))
        },
    )

    /** What is wrong with [row]; a missing name only when [requireName] (a save), never while typing. */
    fun problem(row: CustomFieldRow, requireName: Boolean = true): CustomFieldProblem? {
        val name = PyStrip.strip(row.name)
        return when {
            requireName && name.isEmpty() && row.value.isNotEmpty() -> CustomFieldProblem.NAME_REQUIRED
            Scalars.count(name) > MAX_NAME -> CustomFieldProblem.NAME_TOO_LONG
            Scalars.count(row.value) > MAX_VALUE -> CustomFieldProblem.VALUE_TOO_LONG
            else -> null
        }
    }

    /** Every row's problem, by row key (empty when all rows can be saved). */
    fun problems(rows: List<CustomFieldRow>): Map<Long, CustomFieldProblem> =
        rows.mapNotNull { r -> problem(r)?.let { r.key to it } }.toMap()

    /** More rows would be saved than a record holds. */
    fun tooMany(rows: List<CustomFieldRow>): Boolean = filled(rows).size > MAX_ROWS
}
