package app.localgatekeys.core.password

import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.password.GeneratedHistoryRules.Entry
import app.localgatekeys.core.support.Vectors
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Recently generated (contract 2026-12-01 G1, G2) against `tests/vectors/generated_history/`. */
class GeneratedHistoryRulesTest {
    private fun obj(v: JsonValue?): Map<String, JsonValue> = (v as JsonValue.Obj).fields
    private fun arr(v: JsonValue?): List<JsonValue> = (v as JsonValue.Arr).items
    private fun str(v: JsonValue?): String = (v as JsonValue.Str).v
    private fun long(v: JsonValue?): Long = (v as JsonValue.Int).v
    private fun strs(v: JsonValue?): List<String> = arr(v).map { str(it) }
    private fun doc(name: String) = obj(Vectors.json(Vectors.file("generated_history/$name")))
    private fun encoded(v: JsonValue) = String(CanonicalJson.encode(v, Dialect.UTF8), Charsets.UTF_8)

    @Test
    fun pruneVectors() {
        val cases = arr(doc("prune.json")["cases"])
        assertTrue(cases.size >= 10)
        for (c0 in cases) {
            val c = obj(c0)
            val name = str(c["name"])
            val entries = GeneratedHistoryRules.parse(c["entries"])
            val out = GeneratedHistoryRules.prune(entries, long(c["now"]), strs(c["saved_passwords"]))
            assertEquals(strs(c["expected_ids"]), out.map { it.id }, name)
        }
    }

    @Test
    fun addVectors() {
        val d = doc("add.json")
        for (c0 in Vectors.nonEmpty("add.json cases", arr(d["cases"]))) {
            val c = obj(c0)
            val name = str(c["name"])
            val now = long(c["now"])
            val saved = strs(c["saved_passwords"])
            val entries = GeneratedHistoryRules.parse(c["entries"])
            val a = obj(c["add"])
            fun opt(k: String) = (a[k] as? JsonValue.Str)?.v
            val e = GeneratedHistoryRules.entry(str(a["id"]), str(a["value"]), now, opt("origin_input"), opt("label_input"))
            val out = if (e == null) GeneratedHistoryRules.prune(entries, now, saved) else GeneratedHistoryRules.add(entries, e, now, saved)
            assertEquals(encoded(c["expected"]!!), encoded(JsonValue.Arr(out.map { GeneratedHistoryRules.entryJson(it) })), name)
        }
    }

    @Test
    fun originVectors() {
        for (o0 in Vectors.nonEmpty("add.json origins", arr(doc("add.json")["origins"]))) {
            val o = obj(o0)
            val input = str(o["input"])
            val expected = (o["expected"] as? JsonValue.Str)?.v
            assertEquals(expected, GeneratedHistoryRules.canonicalOrigin(input), input)
        }
    }

    @Test
    fun wrongTypeReadsEmpty() {
        assertEquals(emptyList(), GeneratedHistoryRules.parse(JsonValue.Str("x")))
        assertEquals(emptyList(), GeneratedHistoryRules.parse(null))
        assertEquals(emptyList(), GeneratedHistoryRules.parse(JsonValue.Obj(mapOf("schema" to JsonValue.Int(2), "entries" to JsonValue.Arr(emptyList())))))
    }

    @Test
    fun storedShapeRoundTrips() {
        val list = listOf(Entry("00000000000000aa", "pé w", 10, "https://example.com"), Entry("00000000000000ab", "q", 9, label = "Mail"))
        assertEquals(list, GeneratedHistoryRules.parse(GeneratedHistoryRules.json(list)))
    }

    @Test
    fun toStringNeverShowsValue() {
        val e = Entry("00000000000000aa", "s3cretValue", 10)
        assertTrue("s3cretValue" !in e.toString())
    }

    @Test
    fun labelLeftOutWhenOriginKnown() {
        val e = GeneratedHistoryRules.entry("00000000000000aa", "v", 1, "https://example.com/login", "Example")!!
        assertEquals("https://example.com", e.origin)
        assertNull(e.label)
    }
}
