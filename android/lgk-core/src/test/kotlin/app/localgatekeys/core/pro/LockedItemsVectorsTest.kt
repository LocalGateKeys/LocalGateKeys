package app.localgatekeys.core.pro

import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.pro.LockedItems.Placement
import app.localgatekeys.core.support.Vectors
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Items waiting for Pro (contract 2026-12-01 L1, L2, L5): every case in `tests/vectors/locked_items/gate.json`. */
class LockedItemsVectorsTest {
    private val doc = obj(Vectors.json(Vectors.file("locked_items/gate.json")))

    private fun obj(v: JsonValue?): Map<String, JsonValue> = (v as JsonValue.Obj).fields
    private fun arr(v: JsonValue?): List<JsonValue> = (v as JsonValue.Arr).items
    private fun str(v: JsonValue?): String = (v as JsonValue.Str).v
    private fun int(v: JsonValue?): Int = (v as JsonValue.Int).v.toInt()
    private fun bool(v: JsonValue?): Boolean = (v as JsonValue.Bool).v
    private fun strs(v: JsonValue?): List<String> = arr(v).map { str(it) }
    private fun wire(p: Placement) = if (p == Placement.USABLE) "usable" else "locked"
    private fun encoded(v: JsonValue) = String(CanonicalJson.encode(v, Dialect.UTF8), Charsets.UTF_8)

    @Test fun constantsMatchTheFile() {
        assertEquals(LockedItems.FREE_LIMIT.toLong(), (doc["free_limit"] as JsonValue.Int).v, "free_limit")
        assertEquals(LockedItems.SCHEMA, (doc["schema"] as JsonValue.Int).v)
        assertEquals(LockedItems.MAX_ID_LENGTH, int(doc["max_id_length"]))
        assertEquals(LockedItems.MAX_IDS, int(doc["max_ids"]))
    }

    @Test fun parseVectors() {
        val cases = arr(doc["parse"])
        assertTrue(cases.size >= 8)
        for (c0 in cases) {
            val c = obj(c0)
            val raw = c["raw"].takeIf { it != JsonValue.Null }
            assertEquals(strs(c["ids"]), LockedItems.parse(raw), str(c["name"]))
        }
    }

    @Test fun parseSizedVectors() {
        for (c0 in arr(doc["parse_sized"])) {
            val c = obj(c0)
            val n = int(c["count"])
            val ids = MutableList(n) { "id-$it" }
            if (bool(c["last_repeats_first"])) ids[n - 1] = "id-0"
            val raw = JsonValue.Obj(mapOf("schema" to JsonValue.Int(1), "ids" to JsonValue.Arr(ids.map { JsonValue.Str(it) })))
            val out = LockedItems.parse(raw)
            val name = str(c["name"])
            assertEquals(int(c["ids_count"]), out.size, name)
            assertEquals((c["first"] as? JsonValue.Str)?.v, out.firstOrNull(), name)
            assertEquals((c["last"] as? JsonValue.Str)?.v, out.lastOrNull(), name)
        }
    }

    @Test fun dumpVectors() {
        for (c0 in arr(doc["dump"])) {
            val c = obj(c0)
            val name = str(c["name"])
            val ids = strs(c["ids"])
            if (bool(c["error"])) {
                assertFailsWith<IllegalArgumentException>(name) { LockedItems.json(ids) }
            } else {
                val written = LockedItems.json(ids)
                assertEquals(encoded(c["raw"]!!), encoded(written), name)
                assertEquals(strs(obj(c["raw"])["ids"]), LockedItems.parse(written), name)
            }
        }
    }

    @Test fun writerRefusesTooManyIds() {
        assertFailsWith<IllegalArgumentException> { LockedItems.json(List(LockedItems.MAX_IDS + 1) { "id-$it" }) }
        assertEquals(LockedItems.MAX_IDS, LockedItems.parse(LockedItems.json(List(LockedItems.MAX_IDS) { "id-$it" })).size)
    }

    @Test fun pruneVectors() {
        for (c0 in arr(doc["prune"])) {
            val c = obj(c0)
            assertEquals(strs(c["expect"]), LockedItems.prune(strs(c["locked"]), strs(c["known"])), str(c["name"]))
        }
    }

    @Test fun caseVectors() {
        val cases = arr(doc["cases"])
        assertTrue(cases.size >= 7)
        for (c0 in cases) {
            val c = obj(c0)
            val name = str(c["name"])
            val isPro = bool(c["is_pro"])
            val offset = int(c["offset"])
            val live = strs(c["live"])
            val locked = strs(c["locked"])
            assertEquals(int(c["usable"]), LockedItems.usableCount(live, locked, offset), "$name: usable")
            for ((n, v) in obj(c["may_add"])) {
                assertEquals(bool(v), LockedItems.mayAdd(n.toInt(), live, locked, isPro, offset), "$name: may_add $n")
            }
            for ((id, v) in obj(c["may_use"])) {
                assertEquals(bool(v), LockedItems.mayUse(id, locked, isPro), "$name: may_use $id")
            }
            for ((id, v) in obj(c["may_unlock"])) {
                assertEquals(bool(v), LockedItems.mayUnlockIntoFreePlace(id, live, locked, isPro, offset), "$name: may_unlock $id")
                val after = LockedItems.unlockIntoFreePlace(id, live, locked, isPro, offset)
                if (bool(v)) assertEquals(locked.distinct().filter { it != id }, after, "$name: unlock $id") else assertNull(after, "$name: unlock $id")
            }
            c["may_restore"]?.let { m ->
                for ((id, v) in obj(m)) {
                    assertEquals(bool(v), LockedItems.mayRestore(id, live, locked, isPro, offset), "$name: may_restore $id")
                }
            }
        }
    }

    @Test fun unlockSequence() {
        val s = obj(doc["unlock_sequence"])
        val isPro = bool(s["is_pro"])
        val live = strs(s["live"])
        var locked = strs(s["locked"])
        for (step0 in arr(s["steps"])) {
            val step = obj(step0)
            val id = str(step["unlock"])
            val after = LockedItems.unlockIntoFreePlace(id, live, locked, isPro)
            assertEquals(bool(step["ok"]), after != null, "unlock $id")
            locked = after ?: locked
            assertEquals(strs(step["locked_after"]), locked, "unlock $id")
            assertEquals(int(step["usable_after"]), LockedItems.usableCount(live, locked), "unlock $id")
        }
    }

    @Test fun arrivalVectors() {
        val cases = arr(doc["arrivals"])
        assertTrue(cases.size >= 6)
        for (c0 in cases) {
            val c = obj(c0)
            val out = LockedItems.placeArrivals(arr(c["costs"]).map { int(it) }, int(c["usable"]), bool(c["is_pro"]))
            assertEquals(strs(c["expect"]), out.map { wire(it) }, str(c["name"]))
        }
    }

    /** The lifecycle sequences, replayed with the same rules the app's call sites use. Checks I1 on every step. */
    @Test fun sequenceVectors() {
        for (q0 in arr(doc["sequences"])) {
            val q = obj(q0)
            val name = str(q["name"])
            val start = obj(q["start"])
            var isPro = bool(start["is_pro"])
            val offset = int(start["offset"])
            val live = strs(start["live"]).toMutableList()
            val trash = strs(start["trash"]).toMutableList()
            var locked = strs(start["locked"])
            for ((i, step0) in arr(q["steps"]).withIndex()) {
                val step = obj(step0)
                val op = str(step["op"])
                val where = "$name, step $i ($op)"
                val before = locked.toSet()
                var ok: Boolean? = null
                var placements: List<String>? = null
                val created = HashSet<String>()
                when (op) {
                    "import" -> {
                        val rows = arr(step["rows"]).map { strs(obj(it)["new"]) }
                        val placed = LockedItems.placeArrivals(rows.map { it.size }, LockedItems.usableCount(live, locked, offset), isPro)
                        placements = placed.map { wire(it) }
                        val waiting = rows.zip(placed).filter { it.second == Placement.LOCKED }.flatMap { it.first }
                        locked = LockedItems.addArrivals(locked, waiting)
                        rows.flatten().forEach { live.add(it); created.add(it) }
                    }
                    "add" -> {
                        ok = LockedItems.mayAdd(1, live, locked, isPro, offset)
                        if (ok) live.add(str(step["id"]))
                    }
                    "delete" -> {
                        val id = str(step["id"])
                        live.remove(id)
                        trash.add(id)
                    }
                    "restore" -> {
                        val id = str(step["id"])
                        ok = LockedItems.mayRestore(id, live, locked, isPro, offset)
                        if (ok) {
                            trash.remove(id)
                            live.add(id)
                        }
                    }
                    "purge" -> {
                        trash.remove(str(step["id"]))
                        locked = LockedItems.prune(locked, live + trash)
                    }
                    "unlock" -> {
                        val after = LockedItems.unlockIntoFreePlace(str(step["id"]), live, locked, isPro, offset)
                        ok = after != null
                        if (after != null) locked = after
                    }
                    "undo_import" -> {
                        val ids = strs(step["ids"])
                        live.removeAll(ids)
                        trash.removeAll(ids)
                        locked = LockedItems.removeIds(locked, ids)
                    }
                    "pro_seen" -> {
                        isPro = true
                        locked = LockedItems.clearOnPro(locked, true)
                    }
                    "pro_lost" -> isPro = false
                    else -> error("unknown op $op in $where")
                }
                // I1: the list only gains ids of items created in this same step.
                assertTrue((locked.toSet() - before).all { it in created }, "$where: I1")
                val e = obj(step["expect"])
                assertEquals(strs(e["locked_after"]), locked, "$where: locked_after")
                assertEquals(int(e["usable_after"]), LockedItems.usableCount(live, locked, offset), "$where: usable_after")
                e["ok"]?.let { assertEquals(bool(it), ok, "$where: ok") }
                e["placements"]?.let { assertEquals(strs(it), placements, "$where: placements") }
                e["may_use"]?.let { m ->
                    for ((id, v) in obj(m)) assertEquals(bool(v), LockedItems.mayUse(id, locked, isPro), "$where: may_use $id")
                }
            }
        }
    }

    @Test fun allSectionsCount() {
        val counted = arr(doc["parse"]).size + arr(doc["parse_sized"]).size + arr(doc["dump"]).size + arr(doc["prune"]).size +
            arr(doc["cases"]).size + arr(doc["arrivals"]).size + arr(doc["sequences"]).size
        // The rules report (2026-12-01) lists 147 cases: 42 + 4 + 6 + 6 + 29 + 19 + 9 sequences + 4 unlock steps (+ 28).
        assertTrue(counted >= 115, "cases: $counted")
        // JUnit runs each test on a new instance, so a counter across tests cannot work: check that no section is empty.
        for (s in listOf("parse", "parse_sized", "dump", "prune", "cases", "arrivals", "sequences")) {
            assertTrue(arr(doc[s]).isNotEmpty(), "section $s has no cases")
        }
        assertTrue(arr(obj(doc["unlock_sequence"])["steps"]).isNotEmpty(), "unlock_sequence has no steps")
        println("locked_items vectors: $counted cases plus ${arr(obj(doc["unlock_sequence"])["steps"]).size} unlock steps")
    }

    @Test fun callerErrorsThrow() {
        assertFailsWith<IllegalArgumentException> { LockedItems.mayAdd(-1, emptyList(), emptyList(), false) }
        assertFailsWith<IllegalArgumentException> { LockedItems.usableCount(emptyList(), emptyList(), -1) }
        assertFailsWith<IllegalArgumentException> { LockedItems.placeArrivals(listOf(-1), 0, false) }
    }
}
