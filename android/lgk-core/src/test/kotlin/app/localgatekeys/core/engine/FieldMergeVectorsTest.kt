package app.localgatekeys.core.engine

import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.support.MergeVectors
import app.localgatekeys.core.support.Vectors
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * tests/vectors/sync/field_merge.json (contract 2026-12-01 F8) run through [Engine.merge] the way the desktop's
 * `tests/test_field_merge_vectors.py` does: every case as device A, the same pair merged on B with the sides swapped
 * (same content, same copies), and every case with no bases is today's rule.
 */
class FieldMergeVectorsTest {
    private val doc = Vectors.json(Vectors.sync("field_merge.json")).obj().fields
    private val cases = doc.getValue("cases").arr().map { it.obj().fields }
    private val deviceA = doc.getValue("device_id").str()

    private fun canon(v: JsonValue): String = String(CanonicalJson.encode(v, Dialect.UTF8), Charsets.UTF_8)

    private fun asJson(s: ItemState): JsonValue = JsonValue.Obj(
        mapOf(
            "id" to JsonValue.Str(s.itemId),
            "vv" to JsonValue.Obj(s.vv.mapValues { JsonValue.Int(it.value) }),
            "deleted" to JsonValue.Bool(s.deleted),
            "deleted_at" to (s.deletedAt?.let { JsonValue.Int(it) } ?: JsonValue.Null),
            "item" to (s.item ?: JsonValue.Null),
        ),
    )

    private fun name(case: Map<String, JsonValue>): String = case.getValue("name").str()

    private fun run(case: Map<String, JsonValue>, device: String, swap: Boolean = false): MergeOutcome {
        var local = MergeVectors.state(case.getValue("local"))
        var remote = MergeVectors.state(case.getValue("remote"))
        if (swap) local = remote.also { remote = local }
        val rawBase = case.getValue("base")
        val bases = if (rawBase == JsonValue.Null) {
            null
        } else {
            mapOf(
                local.itemId to rawBase.arr().map { b ->
                    val o = b.obj().fields
                    o.getValue("vv").obj().fields.mapValues { it.value.long() } to o["item"]
                },
            )
        }
        val accept = (case["accept"] as? JsonValue.Bool)?.v ?: true
        return Engine.merge(mapOf(local.itemId to local), listOf(remote), bases, device) { accept }
    }

    @Test
    fun fileShape() {
        assertEquals(29, cases.size)
        assertEquals(29, cases.map { name(it) }.toSet().size)
        assertEquals(MergeVectors.A, deviceA)
    }

    @Test
    fun everyCaseAsDeviceA() {
        for (case in cases) {
            val out = run(case, deviceA)
            val exp = case.getValue("expected").obj().fields
            for ((key, got) in listOf("upserts" to out.upserts, "deletes" to out.deletes, "copies" to out.copies)) {
                assertEquals(canon(exp.getValue(key)), canon(JsonValue.Arr(got.map { asJson(it) })), "${name(case)} $key")
            }
            assertEquals(exp.getValue("conflicts").long().toInt(), out.conflicts.size, "${name(case)} conflicts")
            assertEquals(exp.getValue("merged").long().toInt(), out.merged.size, "${name(case)} merged")
            assertFalse(out.conflicts.isNotEmpty() && out.merged.isNotEmpty(), "${name(case)} both")
        }
    }

    @Test
    fun symmetricOnTheOtherDevice() {
        var checked = 0
        for (case in cases) {
            val l = case.getValue("local").obj().fields
            val r = case.getValue("remote").obj().fields
            // Equal vectors and tombstones are not symmetric by design (nothing to write on one side).
            if (canon(l.getValue("vv")) == canon(r.getValue("vv")) || l["deleted"] == JsonValue.Bool(true) ||
                r["deleted"] == JsonValue.Bool(true)
            ) {
                continue
            }
            val mine = run(case, deviceA)
            val theirs = run(case, MergeVectors.B, swap = true)
            val finalA = mine.upserts.firstOrNull()?.item ?: l.getValue("item")
            val finalB = theirs.upserts.firstOrNull()?.item ?: r.getValue("item")
            assertEquals(canon(finalA), canon(finalB), "${name(case)} content")
            assertEquals(
                mine.copies.associate { it.itemId to canon(it.item!!) },
                theirs.copies.associate { it.itemId to canon(it.item!!) },
                "${name(case)} copies",
            )
            assertEquals(mine.merged.size, theirs.merged.size, "${name(case)} merged")
            assertEquals(mine.conflicts.size, theirs.conflicts.size, "${name(case)} conflicts")
            checked++
        }
        assertTrue(checked > 20, "symmetric cases checked: $checked")
    }

    @Test
    fun withNoBasesEveryCaseIsTodaysRule() {
        for (case in cases) {
            val local = MergeVectors.state(case.getValue("local"))
            val remote = MergeVectors.state(case.getValue("remote"))
            val off = Engine.merge(mapOf(local.itemId to local), listOf(remote))
            val alsoOff = Engine.merge(mapOf(local.itemId to local), listOf(remote), mapOf(local.itemId to emptyList()), null)
            val noDevice = Engine.merge(mapOf(local.itemId to local), listOf(remote), null, deviceA) { true }
            assertEquals(off, alsoOff, name(case))
            assertEquals(off, noDevice, name(case))
            assertTrue(off.merged.isEmpty(), name(case))
        }
    }
}
