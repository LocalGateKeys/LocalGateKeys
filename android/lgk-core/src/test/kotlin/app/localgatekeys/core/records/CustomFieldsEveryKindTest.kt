package app.localgatekeys.core.records

import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.engine.PeerView
import app.localgatekeys.core.history.ItemHistory
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.support.MergeVectors
import app.localgatekeys.core.support.MergeVectors.obj
import app.localgatekeys.core.support.MergeVectors.str
import app.localgatekeys.core.support.Vectors
import app.localgatekeys.core.sync.ShareView
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.sync.SyncRunner
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Contract 2026-11-18 (custom fields on every kind): F1 normal form, F2 wrapper schema, F3 history. */
class CustomFieldsEveryKindTest {
    private fun s(v: String) = JsonValue.Str(v)

    private fun row(name: String, value: String, hidden: Boolean? = null): JsonValue {
        val m = linkedMapOf<String, JsonValue>("name" to s(name), "value" to s(value))
        if (hidden != null) m["hidden"] = JsonValue.Bool(hidden)
        return JsonValue.Obj(m)
    }

    private val rows = JsonValue.Arr(listOf(row("PIN hint", "blue", hidden = true), row("Branch", "Main street")))
    private val normalRows = JsonValue.Arr(listOf(row("PIN hint", "blue", true), row("Branch", "Main street", false)))

    /** One normalisable input record per kind, from the shared normalise/items.json table (input, output). */
    private val samples: Map<String, Pair<JsonValue, JsonValue>> by lazy {
        val out = LinkedHashMap<String, Pair<JsonValue, JsonValue>>()
        for (c in Vectors.json(Vectors.sync("normalise/items.json")).obj().fields["cases"]!!.arr()) {
            val o = obj(c)
            val output = o["output"] as? JsonValue.Obj ?: continue
            val kind = str(obj(o["input"])["kind"]) ?: continue
            out.putIfAbsent(kind, o["input"]!! to output)
        }
        out
    }

    private fun withPayload(record: JsonValue, change: (MutableMap<String, JsonValue>) -> Unit): JsonValue {
        val r = LinkedHashMap(obj(record))
        val p = LinkedHashMap((r["payload"] as? JsonValue.Obj)?.fields ?: emptyMap())
        change(p)
        r["payload"] = JsonValue.Obj(p)
        return JsonValue.Obj(r)
    }

    private fun payload(record: JsonValue): Map<String, JsonValue> = obj(obj(record)["payload"])

    private fun normal(record: JsonValue): JsonValue = Normalise.normalForm(Namespace.ITEM, record)

    private fun canon(v: JsonValue) = CanonicalJson.encode(v, Dialect.UTF8)

    private fun reason(body: () -> Any?): String? = try {
        body()
        "accepted"
    } catch (e: RecordException) {
        e.reason
    }

    @Test
    fun every_field_kind_takes_fields_and_drops_an_empty_list() {
        assertEquals(
            setOf("card", "identity", "bookmark", "license", "purchase", "warranty", "subscription", "bank_account", "ssh_key", "api_key", "app_login", "wifi"),
            Normalise.fieldKinds,
        )
        for (kind in Normalise.fieldKinds) {
            // app_login's shared vector is added by the Python side; until then AppLoginTest covers its fields.
            if (kind == "app_login" && kind !in samples) continue
            val (input, output) = samples[kind] ?: error("no items.json sample for $kind")
            val with = normal(withPayload(input) { it["fields"] = rows })
            assertEquals(payload(output) + ("fields" to normalRows), payload(with), kind)
            // The rest of the record is the same normal form as without fields.
            assertEquals(obj(output) - "payload", obj(with) - "payload", kind)
            // Normal form is a fixed point.
            assertContentEquals(canon(with), canon(normal(with)), kind)
            // No rows (empty list, null or absent): no "fields" key, so the record is byte for byte as before.
            for (empty in listOf(JsonValue.Arr(emptyList()), JsonValue.Null)) {
                val without = normal(withPayload(input) { it["fields"] = empty })
                assertFalse("fields" in payload(without), kind)
                assertContentEquals(canon(normal(input)), canon(without), kind)
            }
        }
    }

    @Test
    fun a_note_keeps_its_empty_list_and_schema_1() {
        val (input, _) = samples.getValue("note")
        val n = normal(withPayload(input) { it["fields"] = JsonValue.Arr(emptyList()) })
        assertEquals(JsonValue.Arr(emptyList()), payload(n)["fields"])
        val withRows = normal(withPayload(input) { it["fields"] = rows })
        assertEquals(1L, Wrapper.schemaOf(Namespace.ITEM, withRows))
        assertEquals(JsonValue.Int(1), obj(Wrapper.make(Namespace.ITEM, withRows))["schema"])
    }

    @Test
    fun limits_follow_the_note_path() {
        val (input, _) = samples.getValue("card")
        fun bad(fields: JsonValue) {
            assertFailsWith<NormaliseException> { normal(withPayload(input) { it["fields"] = fields }) }
        }
        fun ok(fields: JsonValue) = normal(withPayload(input) { it["fields"] = fields })
        ok(JsonValue.Arr(List(50) { row("n$it", "v") }))
        bad(JsonValue.Arr(List(51) { row("n$it", "v") }))
        ok(JsonValue.Arr(listOf(row("x".repeat(100), "v"))))
        bad(JsonValue.Arr(listOf(row("x".repeat(101), "v"))))
        bad(JsonValue.Arr(listOf(row("", "v"))))
        ok(JsonValue.Arr(listOf(row("n", "x".repeat(4096)))))
        bad(JsonValue.Arr(listOf(row("n", "x".repeat(4097)))))
        bad(JsonValue.Arr(listOf(JsonValue.Obj(mapOf("name" to s("n"), "value" to s("v"), "colour" to s("red"))))))
        bad(s("not a list"))
        // Emoji count as one character each (code points), like the note path.
        ok(JsonValue.Arr(listOf(row("🔑".repeat(100), "v"))))
    }

    @Test
    fun schema_follows_the_record_both_ways() {
        val (input, _) = samples.getValue("card")
        val with = normal(withPayload(input) { it["fields"] = rows })
        assertEquals(2L, Wrapper.schemaOf(Namespace.ITEM, with))
        val w = Wrapper.make(Namespace.ITEM, with)
        assertEquals(JsonValue.Int(2), obj(w)["schema"])
        // All rows removed: back to schema 1, byte for byte the wrapper of the record without fields.
        val without = normal(withPayload(with) { it.remove("fields") })
        val w1 = Wrapper.make(Namespace.ITEM, without)
        assertEquals(JsonValue.Int(1), obj(w1)["schema"])
        assertContentEquals(canon(Wrapper.make(Namespace.ITEM, normal(input))), canon(w1))
        // Entries never move: a web login with custom fields stays schema 1.
        assertEquals(1L, Wrapper.schemaOf(Namespace.ENTRY, JsonValue.Obj(mapOf("kind" to s("web"), "custom_fields" to rows))))
    }

    @Test
    fun unwrap_takes_items_at_2_and_nothing_newer() {
        val (input, _) = samples.getValue("card")
        val rec = normal(withPayload(input) { it["fields"] = rows })
        val id = str(obj(rec)["id"])!!
        fun state(schema: Long, ns: String = "item"): ItemState {
            val w = LinkedHashMap(obj(Wrapper.make(Namespace.ITEM, rec)))
            w["schema"] = JsonValue.Int(schema)
            w["ns"] = s(ns)
            return ItemState(id, mapOf("a" to 1L), false, null, JsonValue.Obj(w))
        }
        assertEquals("accepted", reason { Wrapper.unwrap(state(2), false) })
        assertEquals("accepted", reason { Wrapper.unwrap(state(1), false) })
        assertEquals("update-needed", reason { Wrapper.unwrap(state(3), false) })
        assertEquals("update-needed", reason { Wrapper.unwrap(state(2, "entry"), false) })
        assertEquals("update-needed", reason { Wrapper.unwrap(state(2, "collection"), false) })
        assertEquals("update-needed", reason { Wrapper.unwrap(state(2, "license"), false) })
    }

    /** Shared vector wrapper_schema.json: every device writes the same wrapper (bytes and digest) for each record. */
    @Test
    fun wrapper_schema_vectors() {
        val cases = Vectors.json(Vectors.sync("wrapper_schema.json")).obj().fields["cases"]!!.arr()
        assertTrue(cases.isNotEmpty())
        for (c in cases) {
            val o = obj(c)
            val name = str(o["name"])!!
            val ns = Namespace.fromWire(str(o["ns"])!!)!!
            val w = Wrapper.make(ns, Normalise.normalForm(ns, o["record"]!!))
            assertEquals(String(canon(o["wrapper"]!!), Charsets.UTF_8), String(canon(w), Charsets.UTF_8), name)
            val digest = java.security.MessageDigest.getInstance("SHA-256").digest(canon(w)).joinToString("") { "%02x".format(it) }
            assertEquals(str(o["digest"]), digest, name)
        }
    }

    @Test
    fun history_treats_payload_fields_as_secret_like_a_note() {
        for (kind in Normalise.fieldKinds + "note") {
            assertTrue(ItemHistory.isSecret(kind, "payload.fields"), kind)
            assertTrue(ItemHistory.isSecret(kind, "payload.fields.0.value"), kind)
        }
        assertFalse(ItemHistory.isSecret("card", "payload.cardholder"))
    }

    @Test
    fun a_card_with_fields_syncs_between_two_stores_byte_for_byte() {
        val (input, _) = samples.getValue("card")
        val rec = normal(withPayload(input) { it["fields"] = rows })
        val id = str(obj(rec)["id"])!!
        val now = MergeVectors.T0 + 1000
        val a = SyncRunner.run(StoreSnapshot(records = mapOf(id to Wrapper.make(Namespace.ITEM, rec))), emptyList(), MergeVectors.A, now)
        assertTrue(a.issues.isEmpty(), "${a.issues}")
        val published = assertNotNull(a.ownStates).single { it.itemId == id }
        assertEquals(JsonValue.Int(2), obj(published.item!!)["schema"])
        val b = SyncRunner.run(StoreSnapshot(), listOf(PeerView(MergeVectors.A, a.ownStates!!)), MergeVectors.B, now)
        assertTrue(b.issues.isEmpty(), "${b.issues}")
        assertContentEquals(canon(published.item!!), canon(assertNotNull(b.records)[id]!!))
        val republished = assertNotNull(b.ownStates).single { it.itemId == id }
        assertContentEquals(canon(published.item!!), canon(republished.item!!))
    }

    @Test
    fun a_shared_collection_item_carries_its_fields() {
        val (input, _) = samples.getValue("card")
        val col = "c0000000-0000-4000-8000-000000000001"
        val rec = withPayload(
            JsonValue.Obj(obj(input) + ("collection_ids" to JsonValue.Arr(listOf(s(col))))),
        ) { it["fields"] = rows }
        val w = ShareView.wrapper(rec, col)
        assertEquals(JsonValue.Int(2), obj(w)["schema"])
        val id = str(obj(rec)["id"])!!
        val back = ShareView.checkIncoming(ItemState(id, mapOf("a" to 1L), false, null, w), col)
        assertEquals(normalRows, payload(back)["fields"])
    }
}
