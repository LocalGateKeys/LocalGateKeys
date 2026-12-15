package app.localgatekeys.core.engine

import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Field merge (contract 2026-12-01, F4): every unit kind, every fallback, the vector rule, idempotence and symmetry.
 * Port of the desktop's `tests/test_sync_field_merge_units.py` (the base store part is in `SyncBasesTest`).
 */
class FieldMergeTest {
    companion object {
        const val A = "a1111111-0000-4000-8000-00000000000a"
        const val B = "b2222222-0000-4000-8000-00000000000b"
        const val C = "c3333333-0000-4000-8000-00000000000c"
        const val ID = "11111111-aaaa-4000-8000-000000000001"

        /** Removes a key (desktop `ABSENT`). */
        val ABSENT = Any()

        fun j(v: Any?): JsonValue = when (v) {
            null -> JsonValue.Null
            is JsonValue -> v
            is String -> JsonValue.Str(v)
            is Int -> JsonValue.Int(v.toLong())
            is Long -> JsonValue.Int(v)
            is Boolean -> JsonValue.Bool(v)
            is Map<*, *> -> JsonValue.Obj(LinkedHashMap<String, JsonValue>().also { m -> v.forEach { (k, x) -> m[k as String] = j(x) } })
            is List<*> -> JsonValue.Arr(v.map { j(it) })
            else -> error("not json: $v")
        }

        fun canon(v: JsonValue?): String =
            if (v == null) "<absent>" else String(CanonicalJson.encode(v, Dialect.UTF8), Charsets.ISO_8859_1)

        private fun apply(record: MutableMap<String, JsonValue>, fields: Array<out Pair<String, Any?>>) {
            for ((k, v) in fields) if (v === ABSENT) record.remove(k) else record[k] = j(v)
        }

        fun entry(updatedAt: Int = 100, vararg fields: Pair<String, Any?>): JsonValue.Obj {
            val record = LinkedHashMap<String, JsonValue>()
            apply(
                record,
                arrayOf(
                    "id" to ID, "kind" to "web", "created_at" to 10, "updated_at" to updatedAt, "label" to "Bank",
                    "username" to "sam", "password" to "p0", "notes" to "", "tags" to listOf("home"), "favorite" to false,
                    "password_history" to emptyList<Any>(), "policy" to mapOf("fill" to "click", "save_prompts" to true),
                    "scope" to mapOf("origin" to "https://bank.example"),
                ),
            )
            apply(record, fields)
            return j(mapOf("ns" to "entry", "schema" to 1, "updated_at" to updatedAt, "record" to JsonValue.Obj(record))) as JsonValue.Obj
        }

        fun item(kind: String = "note", updatedAt: Int = 100, payload: Map<String, Any?>? = null, vararg fields: Pair<String, Any?>): JsonValue.Obj {
            val record = LinkedHashMap<String, JsonValue>()
            apply(
                record,
                arrayOf(
                    "id" to ID, "kind" to kind, "created_at" to 10, "updated_at" to updatedAt, "title" to "Thing",
                    "tags" to emptyList<Any>(), "favorite" to false, "payload" to (payload ?: mapOf("body" to "x")),
                ),
            )
            apply(record, fields)
            val p = record["payload"] as? JsonValue.Obj
            val rows = p?.fields?.get("fields") as? JsonValue.Arr
            val schema = if (kind != "note" && rows != null && rows.items.isNotEmpty()) 2 else 1
            return j(mapOf("ns" to "item", "schema" to schema, "updated_at" to updatedAt, "record" to JsonValue.Obj(record))) as JsonValue.Obj
        }

        fun st(w: JsonValue?, vv: Map<String, Long>, deleted: Boolean = false): ItemState =
            ItemState(ID, vv, deleted, if (deleted) 50L else null, if (deleted) null else w)
    }

    private fun fm(base: JsonValue?, local: JsonValue?, remote: JsonValue?, winnerRemote: Boolean = true): FieldMerge.Result? =
        FieldMerge.merge(base, local, remote, if (winnerRemote) remote else local)

    private fun rec(result: FieldMerge.Result?): Map<String, JsonValue> {
        assertNotNull(result)
        return (result.wrapper.fields.getValue("record") as JsonValue.Obj).fields
    }

    private fun with(w: JsonValue.Obj, vararg top: Pair<String, Any?>) = JsonValue.Obj(w.fields + top.map { it.first to j(it.second) })

    private fun withRecord(w: JsonValue.Obj, vararg fields: Pair<String, Any?>): JsonValue.Obj {
        val r = (w.fields.getValue("record") as JsonValue.Obj).fields + fields.map { it.first to j(it.second) }
        return JsonValue.Obj(w.fields + ("record" to JsonValue.Obj(r)))
    }

    private fun assertJson(expected: Any?, got: JsonValue?, msg: String? = null) = assertEquals(canon(j(expected)), canon(got), msg)

    // --- meet and findBase (F4.3) ---

    @Test fun meetIsTheComponentwiseMinimumWithoutZeros() {
        assertEquals(mapOf(A to 2L, B to 2L), FieldMerge.meet(mapOf(A to 3L, B to 2L), mapOf(A to 2L, B to 5L, C to 1L)))
        assertEquals(emptyMap(), FieldMerge.meet(mapOf(A to 3L), mapOf(B to 3L)))
    }

    @Test fun findBaseNeedsExactlyOneContentAtTheMeet() {
        val w1 = entry(100, "label" to "one")
        val w2 = entry(100, "label" to "two")
        val va = mapOf(A to 4L, B to 2L)
        val vb = mapOf(A to 3L, B to 3L)
        val at = mapOf(A to 3L, B to 2L)
        assertEquals(w1, FieldMerge.findBase(listOf(at to w1), va, vb))
        assertEquals(w1, FieldMerge.findBase(listOf(mapOf(B to 2L, A to 3L, C to 0L) to w1), va, vb)) // canonical form
        assertNull(FieldMerge.findBase(listOf(mapOf(A to 3L, B to 1L) to w1), va, vb)) // not at the meet
        assertEquals(w1, FieldMerge.findBase(listOf(at to w1, at to entry(100, "label" to "one")), va, vb)) // same content
        assertNull(FieldMerge.findBase(listOf(at to w1, at to w2), va, vb)) // two wrappers at the meet: ambiguous
        assertEquals(w1, FieldMerge.findBase(listOf(at to null, at to w1), va, vb)) // tombstone ignored
        assertNull(FieldMerge.findBase(listOf(mapOf(A to 3L) to w1), mapOf(A to 3L), mapOf(B to 1L))) // empty meet
        assertNull(FieldMerge.findBase(null, va, vb))
    }

    // --- one unit at a time (F4.4, F4.5) ---

    @Test fun scalarUnitRules() {
        val base = entry(100, "label" to "Bank")
        assertJson("X", rec(fm(base, entry(100, "label" to "X"), entry(100, "label" to "X")))["label"])
        assertJson("R", rec(fm(base, entry(100, "label" to "Bank"), entry(101, "label" to "R")))["label"])
        assertJson("L", rec(fm(base, entry(100, "label" to "L"), entry(101, "label" to "Bank")))["label"])
        val clash = fm(base, entry(100, "label" to "L"), entry(101, "label" to "R"))
        assertTrue(clash!!.clash)
        assertJson("R", rec(clash)["label"]) // the rank winner's value
        val clash2 = fm(base, entry(100, "label" to "L"), entry(101, "label" to "R"), winnerRemote = false)
        assertTrue(clash2!!.clash)
        assertJson("L", rec(clash2)["label"])
    }

    @Test fun absentDiffersFromNull() {
        val result = fm(entry(100, "totp" to null), entry(100, "totp" to ABSENT), entry(101, "totp" to null))
        assertFalse("totp" in rec(result))
        assertFalse(result!!.clash)
        val second = fm(entry(), entry(100, "totp" to null), entry(101))
        assertEquals(JsonValue.Null, rec(second)["totp"])
    }

    @Test fun setUnitAddsAndRemovesAndOrdersWinnerFirst() {
        val base = entry(100, "tags" to listOf("x", "y"))
        val result = fm(base, entry(100, "tags" to listOf("x", "y", "z")), entry(101, "tags" to listOf("y", "w")))
        assertFalse(result!!.clash)
        assertJson(listOf("y", "w", "z"), rec(result)["tags"])
        val gone = fm(base, entry(100, "tags" to listOf("x")), entry(101, "tags" to listOf("y")))
        assertJson(emptyList<String>(), rec(gone)["tags"])
        val absent = fm(entry(100, "tags" to listOf("x")), entry(100, "tags" to ABSENT), entry(101, "tags" to ABSENT))
        assertFalse("tags" in rec(absent))
    }

    @Test fun setUnitThatIsNotAStringSetIsAScalar() {
        val base = entry(100, "tags" to listOf("x", "x"))
        val result = fm(base, entry(100, "tags" to listOf("x", "x", "l")), entry(101, "tags" to listOf("x", "x", "r")))
        assertTrue(result!!.clash)
        assertJson(listOf("x", "x", "r"), rec(result)["tags"])
    }

    @Test fun rowsByName() {
        val pin = mapOf("name" to "PIN", "value" to "1")
        val door = mapOf("name" to "Door", "value" to "9")
        val pin2 = mapOf("name" to "PIN", "value" to "2")
        val pin3 = mapOf("name" to "PIN", "value" to "3")
        val base = entry(100, "custom_fields" to listOf(pin))
        val editVsAdd = fm(base, entry(100, "custom_fields" to listOf(pin2)), entry(101, "custom_fields" to listOf(pin, door)))
        assertFalse(editVsAdd!!.clash)
        assertJson(listOf(pin2, door), rec(editVsAdd)["custom_fields"])
        val deleteVsSame = fm(base, entry(100, "custom_fields" to emptyList<Any>()), entry(101, "custom_fields" to listOf(pin, door)))
        assertJson(listOf(door), rec(deleteVsSame)["custom_fields"])
        val deleteVsEdit = fm(base, entry(100, "custom_fields" to emptyList<Any>()), entry(101, "custom_fields" to listOf(pin3)))
        assertTrue(deleteVsEdit!!.clash)
        assertJson(listOf(pin3), rec(deleteVsEdit)["custom_fields"])
    }

    @Test fun rowsWithDuplicateNamesAreAScalar() {
        val dup = listOf(mapOf("name" to "PIN", "value" to "1"), mapOf("name" to "PIN", "value" to "2"))
        val result = fm(
            entry(100, "custom_fields" to dup),
            entry(100, "custom_fields" to dup + listOf(mapOf("name" to "A", "value" to "a"))),
            entry(101, "custom_fields" to dup + listOf(mapOf("name" to "B", "value" to "b"))),
        )
        assertTrue(result!!.clash)
    }

    private fun row(n: Int) = mapOf("changed_at" to 1000 + n, "password" to "old-$n")

    @Test fun historyRowsUnionAndRemoval() {
        val base = entry(100, "password_history" to listOf(row(1), row(2)))
        val result = fm(
            base,
            entry(100, "password_history" to listOf(row(3), row(1), row(2))),
            entry(101, "password_history" to listOf(row(4), row(1))),
        )
        assertFalse(result!!.clash)
        assertJson(listOf(row(4), row(3), row(1)), rec(result)["password_history"]) // newest first, row 2 removed
    }

    @Test fun historyOverflowWithoutClashFallsBackAndWithClashTrims() {
        val baseRows = (0 until 6).map { row(it) }
        val base = entry(100, "password_history" to baseRows)
        val left = (10 until 15).map { row(it) } + baseRows
        val right = (20 until 25).map { row(it) } + baseRows
        assertNull(fm(base, entry(100, "password_history" to left), entry(101, "password_history" to right))) // F4.5
        val clash = fm(base, entry(100, "password_history" to left, "label" to "L"), entry(101, "password_history" to right, "label" to "R"))
        assertTrue(clash!!.clash)
        assertEquals(FieldMerge.HISTORY_ROWS_KEPT, (rec(clash)["password_history"] as JsonValue.Arr).items.size)
    }

    @Test fun historyWithDuplicateRowsIsAScalar() {
        val dup = listOf(row(1), row(1))
        val result = fm(entry(100, "password_history" to dup), entry(100, "password_history" to dup + listOf(row(2))), entry(101, "password_history" to dup + listOf(row(3))))
        assertTrue(result!!.clash)
        assertJson(dup + listOf(row(3)), rec(result)["password_history"])
    }

    @Test fun policyKeysMergeOneByOne() {
        val base = entry(100, "policy" to mapOf("fill" to "click", "save_prompts" to true))
        val result = fm(
            base,
            entry(100, "policy" to mapOf("fill" to "auto", "save_prompts" to true)),
            entry(101, "policy" to mapOf("fill" to "click", "save_prompts" to false, "require_master_password" to true)),
        )
        assertFalse(result!!.clash)
        assertJson(mapOf("fill" to "auto", "require_master_password" to true, "save_prompts" to false), rec(result)["policy"])
    }

    @Test fun policyThatIsNotAnObjectIsOneScalar() {
        val result = fm(entry(100, "policy" to "weird"), entry(100, "policy" to mapOf("fill" to "auto")), entry(101, "policy" to mapOf("fill" to "click")))
        assertTrue(result!!.clash)
        assertJson(mapOf("fill" to "click"), rec(result)["policy"])
    }

    @Test fun scopeUnitsAiFlagAccessAndBinding() {
        val base = entry(100, "scope" to mapOf("origin" to "https://bank.example"))
        val result = fm(
            base,
            entry(100, "scope" to mapOf("origin" to "https://bank.example", "ai_agents" to true)),
            entry(101, "scope" to mapOf("origin" to "https://login.bank.example")),
        )
        assertFalse(result!!.clash)
        assertJson(mapOf("ai_agents" to true, "origin" to "https://login.bank.example"), rec(result)["scope"])
        val clash = fm(base, entry(100, "scope" to mapOf("origin" to "https://a.example")), entry(101, "scope" to mapOf("origin" to "https://b.example")))
        assertTrue(clash!!.clash)
        assertJson(mapOf("origin" to "https://b.example"), rec(clash)["scope"])
    }

    @Test fun itemTitlePayloadKeysAndCollectionIds() {
        val base = item(payload = mapOf("body" to "x", "extra" to 1))
        val result = fm(
            base,
            item(payload = mapOf("body" to "x", "extra" to 1), fields = arrayOf("title" to "New")),
            item(updatedAt = 101, payload = mapOf("body" to "y", "extra" to 1), fields = arrayOf("collection_ids" to listOf("c1"))),
        )
        assertFalse(result!!.clash)
        assertJson("New", rec(result)["title"])
        assertJson(mapOf("body" to "y", "extra" to 1), rec(result)["payload"])
        assertJson(listOf("c1"), rec(result)["collection_ids"])
    }

    @Test fun groupUnitsMergeAsOneValue() {
        val cases = listOf(
            listOf("card", "number", "last4", "holder"), listOf("bank_account", "account_number", "number_format", "holder"),
            listOf("ssh_key", "private_key", "public_key", "holder"), listOf("passkey", "credential_id", "private_key", "notes"),
        )
        for ((kind, first, second, outside) in cases) {
            val bp = mapOf(first to "1", second to "2", outside to "Sam")
            val base = item(kind, payload = bp)
            val io = fm(base, item(kind, payload = bp + (first to "L")), item(kind, 101, payload = bp + (outside to "Alex")))
            assertFalse(io!!.clash, kind)
            assertJson(mapOf(first to "L", second to "2", outside to "Alex"), rec(io)["payload"], kind)
            val both = fm(base, item(kind, payload = bp + (first to "L")), item(kind, 101, payload = bp + (second to "R")))
            assertTrue(both!!.clash, kind) // two different keys of one group: one unit changed on both sides
            assertJson(mapOf(first to "1", second to "R", outside to "Sam"), rec(both)["payload"], kind)
        }
    }

    @Test fun passkeyNotesAreOutsideTheGroup() {
        val bp = mapOf("credential_id" to "c", "rp_id" to "example.com", "notes" to "")
        val result = fm(item("passkey", payload = bp), item("passkey", payload = bp + ("notes" to "n")), item("passkey", 101, payload = bp + ("rp_id" to "login.example.com")))
        assertFalse(result!!.clash)
        assertJson("n", (rec(result)["payload"] as JsonValue.Obj).fields["notes"])
    }

    @Test fun fieldsRowsInATypedItemAndTheSchemaFollows() {
        val base = item("login", payload = mapOf("url" to "u"))
        val result = fm(base, item("login", payload = mapOf("url" to "v")), item("login", 101, payload = mapOf("url" to "u", "fields" to listOf(mapOf("name" to "PIN", "value" to "1")))))
        assertFalse(result!!.clash)
        assertJson(2, result.wrapper.fields["schema"])
        val note = fm(item(), item(payload = mapOf("body" to "x", "fields" to listOf(mapOf("name" to "a", "value" to "1")))), item(updatedAt = 101, fields = arrayOf("title" to "T")))
        assertJson(1, note!!.wrapper.fields["schema"]) // a note stays schema 1
    }

    private fun doc(updatedAt: Int = 100, att: String = "att-1", ref: String = "ref-1", title: String = "Lease"): JsonValue.Obj =
        with(item("document", updatedAt, mapOf("attachment_id" to att, "pages" to 1), "title" to title), "attachment" to mapOf("ref" to ref))

    @Test fun documentFileUnitIsAttachmentAndItsId() {
        val result = fm(doc(), doc(title = "Lease 2026"), doc(101, att = "att-2", ref = "ref-2"))
        assertFalse(result!!.clash)
        assertJson(mapOf("ref" to "ref-2"), result.wrapper.fields["attachment"])
        assertJson("att-2", (rec(result)["payload"] as JsonValue.Obj).fields["attachment_id"])
        assertJson("Lease 2026", rec(result)["title"])
        val clash = fm(doc(), doc(att = "att-3", ref = "ref-3"), doc(101, att = "att-2", ref = "ref-2"))
        assertTrue(clash!!.clash)
        assertJson(mapOf("ref" to "ref-2"), clash.wrapper.fields["attachment"])
    }

    // --- fallbacks: merge says null (F4.2, F4.4) ---

    @Test fun notMergeableGivesNull() {
        val cases = listOf(
            "local-not-object", "ns-differs", "ns-not-syncable", "id-differs", "kind-differs", "unknown-record-key",
            "unknown-wrapper-key", "attachment-on-a-note", "bad-schema", "payload-not-object", "winner-neither", "base-other-ns",
        )
        for (case in cases) {
            var base: JsonValue.Obj = entry()
            var local: JsonValue? = entry(100, "label" to "L")
            var remote: JsonValue.Obj = entry(101, "password" to "R")
            var winner: JsonValue? = null
            when (case) {
                "local-not-object" -> local = null
                "ns-differs" -> remote = item()
                "ns-not-syncable" -> {
                    base = with(base, "ns" to "collection")
                    local = with(local as JsonValue.Obj, "ns" to "collection")
                    remote = with(remote, "ns" to "collection")
                }
                "id-differs" -> remote = withRecord(remote, "id" to "other")
                "kind-differs" -> remote = withRecord(remote, "kind" to "app")
                "unknown-record-key" -> remote = withRecord(remote, "color" to "red")
                "unknown-wrapper-key" -> remote = with(remote, "extra" to 1)
                "attachment-on-a-note" -> {
                    base = item()
                    local = item(fields = arrayOf("title" to "L"))
                    remote = with(item(updatedAt = 101), "attachment" to mapOf("ref" to "r"))
                }
                "bad-schema" -> remote = with(remote, "schema" to 3)
                "payload-not-object" -> {
                    base = item()
                    local = item(fields = arrayOf("title" to "L"))
                    remote = withRecord(item(updatedAt = 101), "payload" to "text")
                }
                "winner-neither" -> winner = entry(100, "label" to "Z")
                "base-other-ns" -> base = item()
            }
            assertNull(FieldMerge.merge(base, local, remote, winner ?: remote), case)
        }
    }

    // --- metadata merge (F4.7) ---

    @Test fun metadataMergeOnlyForTimestampDifferences() {
        val local = withRecord(entry(100), "created_at" to 5)
        val remote = entry(105)
        val out = FieldMerge.metadataMerge(local, remote, remote)
        assertNotNull(out)
        assertJson(105, out.fields["updated_at"])
        val r = (out.fields.getValue("record") as JsonValue.Obj).fields
        assertJson(5, r["created_at"])
        assertJson(105, r["updated_at"])
        assertNull(FieldMerge.metadataMerge(entry(100, "label" to "a"), entry(105, "label" to "b"), entry(105, "label" to "b")))
    }

    // --- through Engine.merge: vectors, counts, fallbacks ---

    private val lv = mapOf(A to 4L, B to 2L)
    private val rv = mapOf(A to 3L, B to 3L)

    private class Run(val out: MergeOutcome, val loc: ItemState, val rem: ItemState)

    private fun run(
        localW: JsonValue,
        localVv: Map<String, Long>,
        remoteW: JsonValue,
        remoteVv: Map<String, Long>,
        baseW: JsonValue,
        baseVv: Map<String, Long>? = null,
        device: String? = A,
        accept: ((JsonValue) -> Boolean)? = null,
        bases: Boolean = true,
    ): Run {
        val loc = st(localW, localVv)
        val rem = st(remoteW, remoteVv)
        val at = baseVv ?: FieldMerge.meet(localVv, remoteVv)
        val b = if (bases) mapOf(ID to listOf(at to baseW)) else null
        return Run(Engine.merge(mapOf(ID to loc), listOf(rem), b, device, accept), loc, rem)
    }

    private fun recOf(s: ItemState) = ((s.item as JsonValue.Obj).fields.getValue("record") as JsonValue.Obj).fields

    @Test fun cleanMergeBumpsTheJoinedVectorAndCountsMerged() {
        val r = run(entry(100, "notes" to "n"), lv, entry(101, "password" to "R"), rv, entry())
        assertTrue(r.out.copies.isEmpty() && r.out.conflicts.isEmpty())
        assertEquals(listOf(r.loc to r.rem), r.out.merged)
        val up = r.out.upserts.single()
        assertEquals(VersionVector.bump(mapOf(A to 4L, B to 3L), A), up.vv)
        assertJson("n", recOf(up)["notes"])
        assertJson("R", recOf(up)["password"])
    }

    @Test fun mergeEqualToTheWinnerTakesTheJoinWithoutABump() {
        val winner = entry(101, "password" to "R", "notes" to "n")
        val r = run(entry(100, "notes" to "n"), lv, winner, rv, entry())
        val up = r.out.upserts.single()
        assertEquals(mapOf(A to 4L, B to 3L), up.vv)
        assertEquals(canon(winner), canon(up.item))
    }

    @Test fun clashMakesACopyOfTheLoserAndKeepsMergedUnits() {
        val loser = entry(100, "label" to "L", "notes" to "n")
        val r = run(loser, lv, entry(101, "label" to "R"), rv, entry())
        assertEquals(listOf(r.loc to r.rem), r.out.conflicts)
        assertTrue(r.out.merged.isEmpty())
        val up = r.out.upserts.single()
        assertJson("R", recOf(up)["label"])
        assertJson("n", recOf(up)["notes"])
        val cp = r.out.copies.single()
        assertEquals(lv, cp.vv)
        assertJson("L", recOf(cp)["label"])
        assertEquals(ConflictCopy.id(ID, Engine.sha256Hex(JsonValue.Obj(loser.fields - "id"))), cp.itemId)
    }

    private fun today(localW: JsonValue, remoteW: JsonValue) = Engine.merge(mapOf(ID to st(localW, lv)), listOf(st(remoteW, rv)))

    @Test fun engineFallbacksAreTodaysRule() {
        for (why in listOf("no-bases", "no-device", "base-not-at-meet", "accept-false", "accept-raises", "unmergeable")) {
            val localW = entry(100, "notes" to "n")
            var remoteW = entry(101, "password" to "R")
            var baseVv: Map<String, Long>? = null
            var bases = true
            var device: String? = A
            var accept: ((JsonValue) -> Boolean)? = null
            when (why) {
                "no-bases" -> bases = false
                "no-device" -> device = null
                "base-not-at-meet" -> baseVv = mapOf(A to 2L, B to 2L)
                "accept-false" -> accept = { false }
                "accept-raises" -> accept = { throw IllegalStateException("boom") }
                "unmergeable" -> remoteW = withRecord(remoteW, "color" to "red")
            }
            val out = run(localW, lv, remoteW, rv, entry(), baseVv, device, accept, bases).out
            val t = today(localW, remoteW)
            assertEquals(t.upserts, out.upserts, why)
            assertEquals(t.copies, out.copies, why)
            assertEquals(t.conflicts, out.conflicts, why)
            assertTrue(out.merged.isEmpty(), why)
            assertEquals(1, out.copies.size, why)
        }
    }

    @Test fun bumpOverflowFallsBackToTodaysRule() {
        val big = (1L shl 53) - 1
        val out = run(entry(100, "notes" to "n"), mapOf(A to big, B to 2L), entry(101, "password" to "R"), mapOf(A to 3L, B to 3L), entry(), mapOf(A to 3L, B to 2L)).out
        assertTrue(out.merged.isEmpty())
        assertEquals(1, out.copies.size)
        assertEquals(
            Engine.merge(mapOf(ID to st(entry(100, "notes" to "n"), mapOf(A to big, B to 2L))), listOf(st(entry(101, "password" to "R"), mapOf(A to 3L, B to 3L)))),
            out,
        )
    }

    @Test fun editVersusDeleteAndOtherNamespacesKeepTodaysRule() {
        val loc = st(entry(100, "notes" to "n"), lv)
        val gone = st(null, rv, deleted = true)
        assertEquals(Engine.merge(mapOf(ID to loc), listOf(gone)), Engine.merge(mapOf(ID to loc), listOf(gone), mapOf(ID to listOf(mapOf(A to 3L, B to 2L) to entry())), A))
        fun coll(at: Int, name: String) = j(mapOf("ns" to "collection", "schema" to 1, "updated_at" to at, "record" to mapOf("id" to ID, "name" to name)))
        val out = Engine.merge(mapOf(ID to st(coll(100, "a"), lv)), listOf(st(coll(101, "b"), rv)), mapOf(ID to listOf(mapOf(A to 3L, B to 2L) to coll(90, "z"))), A)
        assertEquals(today(coll(100, "a"), coll(101, "b")), out)
    }

    @Test fun equalVectorsWithOnlyTimestampsDifferingMergeMetadataWithoutACopy() {
        val localW = entry(100)
        val remoteW = withRecord(entry(105), "created_at" to 20)
        val out = Engine.merge(mapOf(ID to st(localW, lv)), listOf(st(remoteW, lv)), emptyMap(), A)
        assertTrue(out.copies.isEmpty() && out.conflicts.isEmpty() && out.merged.isEmpty()) // F4.7 is not counted
        val up = out.upserts.single()
        assertJson(105, (up.item as JsonValue.Obj).fields["updated_at"])
        assertJson(10, recOf(up)["created_at"])
        assertEquals(VersionVector.bump(lv, A), up.vv)
    }

    @Test fun mergingAgainChangesNothing() {
        val r = run(entry(100, "notes" to "n"), lv, entry(101, "password" to "R"), rv, entry())
        val up = r.out.upserts.single()
        val bases = mapOf(ID to listOf(mapOf(A to 3L, B to 2L) to entry(), lv to r.loc.item, rv to r.rem.item))
        val again = Engine.merge(mapOf(ID to up), listOf(r.rem), bases, A)
        assertTrue(again.upserts.isEmpty() && again.copies.isEmpty() && again.conflicts.isEmpty())
        assertEquals(Engine.merge(mapOf(ID to up), listOf(up)), Engine.merge(mapOf(ID to up), listOf(up), bases, A))
    }

    @Test fun bothDevicesReachTheSameRecordAndThenStop() {
        val left = entry(100, "notes" to "n", "tags" to listOf("home", "a"))
        val right = entry(101, "password" to "R", "tags" to listOf("b"))
        val bases = mapOf(ID to listOf(mapOf(A to 3L, B to 2L) to (entry() as JsonValue?)))
        val atA = Engine.merge(mapOf(ID to st(left, lv)), listOf(st(right, rv)), bases, A).upserts[0]
        val atB = Engine.merge(mapOf(ID to st(right, rv)), listOf(st(left, lv)), bases, B).upserts[0]
        assertEquals(canon(atA.item), canon(atB.item))
        val final = Engine.merge(mapOf(ID to atA), listOf(atB), bases, A)
        assertTrue(final.copies.isEmpty() && final.conflicts.isEmpty() && final.merged.isEmpty())
        assertEquals(mapOf(A to 5L, B to 4L), final.upserts[0].vv)
        assertTrue(Engine.merge(mapOf(ID to final.upserts[0]), listOf(atB), bases, A).upserts.isEmpty())
    }

    @Test fun aPeerHoldingALaterChangeOfThisDeviceTurnsFieldMergeOffForThePair() {
        // The remote knows A:5 while this device (A) holds A:4: this vault was rolled back; no bump, today's rule.
        val out = run(entry(100, "notes" to "n"), mapOf(A to 4L, B to 2L), entry(101, "password" to "R"), mapOf(A to 5L, B to 1L), entry(), mapOf(A to 4L, B to 1L)).out
        assertTrue(out.merged.isEmpty())
        assertEquals(1, out.copies.size)
        assertEquals(mapOf(A to 5L, B to 2L), out.upserts[0].vv)
    }

    // --- idempotence and symmetry on random pairs ---

    private val unitEdits: Map<String, (MutableMap<String, JsonValue>, String) -> Unit> = sortedMapOf(
        "label" to { r, v -> r["label"] = j(v) },
        "password" to { r, v -> r["password"] = j(v) },
        "notes" to { r, v -> r["notes"] = j(v) },
        "tags" to { r, v -> r["tags"] = j(((r["tags"] as JsonValue.Arr).items.map { (it as JsonValue.Str).v } + v).toSortedSet().toList()) },
        "untag" to { r, _ -> r["tags"] = JsonValue.Arr((r["tags"] as JsonValue.Arr).items.drop(1)) },
        "field" to { r, v -> r["custom_fields"] = JsonValue.Arr(((r["custom_fields"] as? JsonValue.Arr)?.items ?: emptyList()) + j(mapOf("name" to v, "value" to v))) },
        "fill" to { r, v -> r["policy"] = JsonValue.Obj((r["policy"] as JsonValue.Obj).fields + ("fill" to j(v))) },
        "ai" to { r, v -> r["scope"] = JsonValue.Obj((r["scope"] as JsonValue.Obj).fields + ("ai_agents" to j(v == "x"))) },
        "origin" to { r, v -> r["scope"] = JsonValue.Obj((r["scope"] as JsonValue.Obj).fields + ("origin" to j("https://$v.example"))) },
        "history" to { r, v -> r["password_history"] = JsonValue.Arr(listOf(j(mapOf("changed_at" to v.length, "password" to v))) + (r["password_history"] as JsonValue.Arr).items) },
    )

    private fun edited(rng: Random, base: JsonValue.Obj, stamp: Int): JsonValue.Obj {
        val record = LinkedHashMap((base.fields.getValue("record") as JsonValue.Obj).fields)
        val keys = unitEdits.keys.toMutableList().also { it.shuffle(rng) }.take(rng.nextInt(1, 4))
        for (k in keys) unitEdits.getValue(k)(record, listOf("x", "y", "zz", "w$stamp")[rng.nextInt(4)])
        record["updated_at"] = j(stamp)
        return JsonValue.Obj(base.fields + ("record" to JsonValue.Obj(record)) + ("updated_at" to j(stamp)))
    }

    @Test fun randomPairsAreSymmetricAndIdempotent() {
        val rng = Random(20261201)
        var merged = 0
        repeat(300) {
            val base = entry(100, "tags" to listOf("home", "a"), "custom_fields" to listOf(mapOf("name" to "PIN", "value" to "1")))
            val left = edited(rng, base, rng.nextInt(100, 104))
            val right = edited(rng, base, rng.nextInt(100, 104))
            if (canon(left) == canon(right)) return@repeat
            val lu = (left.fields["updated_at"] as JsonValue.Int).v
            val ru = (right.fields["updated_at"] as JsonValue.Int).v
            val win = if (ru > lu || (ru == lu && canon(right) > canon(left))) right else left
            val one = FieldMerge.merge(base, left, right, win)
            val two = FieldMerge.merge(base, right, left, win)
            assertEquals(one == null, two == null)
            if (one == null) return@repeat
            merged++
            assertEquals(canon(one.wrapper), canon(two!!.wrapper))
            assertEquals(one.clash, two.clash)
            val same = FieldMerge.merge(base, one.wrapper, one.wrapper, one.wrapper)
            assertEquals(canon(one.wrapper), canon(same!!.wrapper))
            if (!one.clash) {
                val baseRec = (base.fields.getValue("record") as JsonValue.Obj).fields
                val out = (one.wrapper.fields.getValue("record") as JsonValue.Obj).fields
                for (side in listOf(left, right)) {
                    for ((key, value) in (side.fields.getValue("record") as JsonValue.Obj).fields) {
                        if (key in setOf("updated_at", "created_at", "tags", "custom_fields", "password_history")) continue
                        if (canon(value) != canon(baseRec[key])) {
                            assertTrue(canon(out[key]) == canon(value) || value is JsonValue.Obj, key)
                        }
                    }
                }
            }
        }
        assertTrue(merged > 100, "merged pairs: $merged")
    }
}
