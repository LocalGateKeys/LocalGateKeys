package app.localgatekeys.core.sync

import app.localgatekeys.core.engine.FieldMergeTest.Companion.A
import app.localgatekeys.core.engine.FieldMergeTest.Companion.B
import app.localgatekeys.core.engine.FieldMergeTest.Companion.ID
import app.localgatekeys.core.engine.FieldMergeTest.Companion.canon
import app.localgatekeys.core.engine.FieldMergeTest.Companion.entry
import app.localgatekeys.core.engine.FieldMergeTest.Companion.j
import app.localgatekeys.core.engine.FieldMergeTest.Companion.st
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.records.SyncMeta
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The base store (contract 2026-12-01, F3): remember, bounds, pruning, size limit, fail-soft load, R1/R2/R3. */
class SyncBasesTest {
    private val other = "22222222-bbbb-4000-8000-000000000002"
    private val day = 86400L
    private val lv = mapOf(A to 4L, B to 2L)
    private val rv = mapOf(A to 3L, B to 3L)

    private fun items() = SyncBases.load(null)

    private fun label(e: SyncBases.Entry): JsonValue? = (e.wrapper.fields.getValue("record") as JsonValue.Obj).fields["label"]

    @Test fun rememberKeepsNewestFirstAndBounds() {
        val items = items()
        assertTrue(SyncBases.remember(items, ID, entry(), mapOf(A to 1L), 10))
        assertFalse(SyncBases.remember(items, ID, entry(), mapOf(A to 1L), 11)) // same wrapper and vector: nothing new
        assertTrue(SyncBases.remember(items, ID, entry(), mapOf(A to 1L, B to 1L), 12))
        assertEquals(listOf(mapOf(A to 1L, B to 1L), mapOf(A to 1L)), items.entries(ID)[0].vvs)
        assertEquals(12L, items.entries(ID)[0].at)
        for (n in 2 until 2 + SyncBases.MAX_VVS + 2) SyncBases.remember(items, ID, entry(), mapOf(A to n.toLong()), 20L + n)
        assertEquals(SyncBases.MAX_VVS, items.entries(ID)[0].vvs.size)
        for (n in 0 until SyncBases.MAX_ENTRIES + 2) SyncBases.remember(items, ID, entry(100, "label" to "v$n"), mapOf(A to 100L + n), 100L + n)
        assertEquals(SyncBases.MAX_ENTRIES, items.entries(ID).size)
        assertEquals(j("v${SyncBases.MAX_ENTRIES + 1}"), label(items.entries(ID)[0]))
        assertFalse(SyncBases.remember(items, ID, j(mapOf("ns" to "collection")), mapOf(A to 1L), 1))
        assertFalse(SyncBases.remember(items, ID, entry(), emptyMap(), 1))
        assertFalse(SyncBases.remember(items, ID, entry(), mapOf(A to 0L), 1)) // only zeros: no vector
        assertFalse(SyncBases.remember(items, "bad id!", entry(), mapOf(A to 1L), 1))
    }

    @Test fun pruneByAgeAndLiveness() {
        val items = items()
        SyncBases.remember(items, ID, entry(), mapOf(A to 1L), 0)
        SyncBases.remember(items, other, entry(), mapOf(A to 1L), 1_000_000_000)
        SyncBases.prune(items, 1_000_000_000) { true }
        assertEquals(setOf(other), items.ids) // the first is older than MAX_AGE_DAYS
        SyncBases.prune(items, 1_000_000_000) { it != other }
        assertTrue(items.isEmpty())
        // Exactly at the age limit is kept, one second past is not.
        val edge = items()
        SyncBases.remember(edge, ID, entry(), mapOf(A to 1L), 1000)
        SyncBases.prune(edge, 1000 + SyncBases.MAX_AGE_DAYS * day) { true }
        assertEquals(setOf(ID), edge.ids)
        SyncBases.prune(edge, 1001 + SyncBases.MAX_AGE_DAYS * day) { true }
        assertTrue(edge.isEmpty())
    }

    @Test fun enforceBytesDropsTheOldestFirst() {
        val items = items()
        SyncBases.remember(items, ID, entry(100, "notes" to "x".repeat(500)), mapOf(A to 1L), 1)
        SyncBases.remember(items, other, entry(100, "notes" to "z".repeat(500)), mapOf(A to 1L), 3)
        val size = items.ids.sumOf { id -> items.entries(id).sumOf { SyncBases.entrySize(it) } }
        SyncBases.enforceBytes(items, size)
        assertEquals(setOf(ID, other), items.ids) // at the limit: nothing dropped
        SyncBases.enforceBytes(items, size - 1)
        assertEquals(setOf(other), items.ids)
        SyncBases.enforceBytes(items, 0)
        assertTrue(items.isEmpty())
    }

    private fun obj(v: JsonValue?) = (v as JsonValue.Obj).fields

    private fun storeWith(vararg extra: Pair<String, JsonValue>): JsonValue {
        val good = items()
        SyncBases.remember(good, ID, entry(), mapOf(A to 1L), 5)
        val raw = SyncBases.encode(good)!!
        return JsonValue.Obj(obj(raw) + extra)
    }

    @Test fun aCorruptedStoreReadsAsNoBases() {
        val raw = storeWith()
        val good = SyncBases.load(raw)
        assertEquals(setOf(ID), good.ids)
        assertEquals(canon(raw), canon(SyncBases.encode(good)))
        assertEquals(mapOf(ID to listOf(mapOf(A to 1L) to (entry() as JsonValue?))), SyncBases.candidates(good))

        // A tampered wrapper no longer matches its digest: the entry is left out.
        val e = obj(JsonValue.Arr((obj(obj(raw)["items"])[ID] as JsonValue.Arr).items).items[0])
        val tampered = JsonValue.Obj(e + ("wrapper" to entry(100, "label" to "tampered")))
        val bad = JsonValue.Obj(obj(raw) + ("items" to JsonValue.Obj(mapOf(ID to JsonValue.Arr(listOf(tampered))))))
        assertTrue(SyncBases.load(bad).isEmpty())

        for (broken in listOf(
            j(emptyList<Any>()),
            j(mapOf("version" to 2, "items" to emptyMap<String, Any>())),
            j(mapOf("version" to 1, "items" to emptyList<Any>())),
            j(mapOf("version" to 1, "items" to mapOf(ID to 3))),
            j(mapOf("version" to 1, "items" to mapOf("bad id!" to emptyList<Any>()))),
            j(mapOf("version" to 1, "items" to emptyMap<String, Any>(), "x" to 1)),
            JsonValue.Null,
        )) {
            assertTrue(SyncBases.load(broken).isEmpty(), canon(broken))
        }

        // A bad entry is left out, the rest is kept.
        val withOdd = JsonValue.Obj(
            obj(raw) + ("items" to JsonValue.Obj(mapOf(ID to JsonValue.Arr(listOf(JsonValue.Obj(e), j(mapOf("digest" to "short"))))))),
        )
        assertEquals(1, SyncBases.load(withOdd).entries(ID).size)
        // A zero or negative counter, an empty vector or too many vectors make the entry bad.
        for (vvs in listOf(listOf(mapOf(A to 0)), listOf(emptyMap<String, Int>()), List(SyncBases.MAX_VVS + 1) { mapOf(A to it + 1) })) {
            val odd = JsonValue.Obj(e + ("vvs" to j(vvs)))
            val store = JsonValue.Obj(obj(raw) + ("items" to JsonValue.Obj(mapOf(ID to JsonValue.Arr(listOf(odd))))))
            assertTrue(SyncBases.load(store).isEmpty(), canon(odd))
        }
    }

    @Test fun encodeOfNothingIsNull() {
        assertNull(SyncBases.encode(items()))
    }

    @Test fun rememberPairsRemembersBothLiveSidesAndNeverThrows() {
        val loc = st(entry(100, "notes" to "n"), lv)
        val rem = st(entry(101), rv)
        val raw = SyncBases.rememberPairs(null, listOf(loc to rem), 7)
        assertEquals(listOf(listOf(rv), listOf(lv)), SyncBases.load(raw).entries(ID).map { it.vvs })
        // A tombstone side is not remembered; a malformed store is replaced by a fresh one.
        val gone = st(null, rv, deleted = true)
        val again = SyncBases.rememberPairs(j(mapOf("version" to 9)), listOf(loc to gone), 8)
        assertEquals(listOf(listOf(lv)), SyncBases.load(again).entries(ID).map { it.vvs })
        assertNull(SyncBases.rememberPairs(null, listOf(gone to gone), 9))
    }

    // --- capture: R1 and R2 at every commit, pruning ---

    private val now = 1_800_000_000L

    @Test fun r1RemembersThePublishedVersionAnEditReplaces() {
        val published = entry()
        val meta = mapOf(ID to SyncMeta.live(published, lv))
        val raw = SyncBases.capture(mapOf(ID to published), meta, mapOf(ID to entry(100, "label" to "edited")), meta, null, now)
        val e = SyncBases.load(raw).entries(ID).single()
        assertEquals(canon(published), canon(e.wrapper))
        assertEquals(listOf(lv), e.vvs)
        assertEquals(now, e.at)
    }

    @Test fun r1SkipsASecondEditSinceTheLastSync() {
        val meta = mapOf(ID to SyncMeta.live(entry(), lv))
        val firstEdit = entry(100, "label" to "one")
        assertNull(SyncBases.capture(mapOf(ID to firstEdit), meta, mapOf(ID to entry(100, "label" to "two")), meta, null, now))
    }

    @Test fun r2RemembersTheVersionAtTheOldVectorWhenOnlyTheVectorChanges() {
        val published = entry()
        val raw = SyncBases.capture(
            mapOf(ID to published), mapOf(ID to SyncMeta.live(published, lv)),
            mapOf(ID to published), mapOf(ID to SyncMeta.live(published, mapOf(A to 4L, B to 3L))), null, now,
        )
        assertEquals(listOf(lv), SyncBases.load(raw).entries(ID).single().vvs)
    }

    @Test fun anUnchangedRecordAddsNothingAndKeepsTheStore() {
        val published = entry()
        val meta = mapOf(ID to SyncMeta.live(published, lv))
        assertNull(SyncBases.capture(mapOf(ID to published), meta, mapOf(ID to published), meta, null, now))
        val start = SyncBases.rememberPairs(null, listOf(st(entry(100, "label" to "a"), rv) to st(published, lv)), now - day)
        val kept = SyncBases.capture(mapOf(ID to published), meta, mapOf(ID to published), meta, start, now)
        assertEquals(canon(start), canon(kept))
    }

    @Test fun captureDropsEverythingWhenTheGroupIsLeftOrReset() {
        val published = entry()
        val meta = mapOf(ID to SyncMeta.live(published, lv))
        val start = SyncBases.rememberPairs(null, listOf(st(published, lv) to st(entry(101), rv)), now)
        assertNotNull(start)
        assertNull(SyncBases.capture(mapOf(ID to published), meta, mapOf(ID to published), emptyMap(), start, now))
    }

    @Test fun capturePrunesDeletedRecordsTombstonesAndOldEntries() {
        val published = entry()
        val meta = mapOf(ID to SyncMeta.live(published, lv))
        val start = SyncBases.rememberPairs(null, listOf(st(published, lv) to st(entry(101), rv)), now)
        // Record removed from the store (trash purge): its bases go.
        assertNull(SyncBases.capture(mapOf(ID to published), meta, emptyMap(), mapOf(other to SyncMeta.live(entry(), lv)), start, now))
        // Record deleted (tombstone meta): its bases go.
        assertNull(SyncBases.capture(mapOf(ID to published), meta, mapOf(ID to published), mapOf(ID to SyncMeta.tomb(rv, now)), start, now))
        // Older than the age limit: gone at the next capture.
        assertNull(SyncBases.capture(mapOf(ID to published), meta, mapOf(ID to published), meta, start, now + (SyncBases.MAX_AGE_DAYS + 1) * day))
    }

    @Test fun captureIgnoresOtherNamespacesAndTombstones() {
        val coll = j(mapOf("ns" to "collection", "schema" to 1, "updated_at" to 1, "record" to mapOf("id" to ID, "name" to "a")))
        val meta = mapOf(ID to SyncMeta.live(coll, lv))
        assertNull(SyncBases.capture(mapOf(ID to coll), meta, mapOf(ID to entry()), meta, null, now))
        val tomb = mapOf(ID to SyncMeta.tomb(lv, 5))
        assertNull(SyncBases.capture(emptyMap(), tomb, mapOf(ID to entry()), mapOf(ID to SyncMeta.live(entry(), rv)), null, now))
    }

    @Test fun captureEnforcesTheSizeLimitOnlyWhenTheStoreGrows() {
        val big = "q".repeat(400_000)
        val records = LinkedHashMap<String, JsonValue>()
        val meta = LinkedHashMap<String, SyncMeta>()
        val edited = LinkedHashMap<String, JsonValue>()
        for (n in 0 until 12) {
            val id = "11111111-aaaa-4000-8000-0000000000%02d".format(n)
            val w = j(mapOf("ns" to "entry", "schema" to 1, "updated_at" to 100, "record" to mapOf("id" to id, "kind" to "web", "notes" to big)))
            records[id] = w
            meta[id] = SyncMeta.live(w, mapOf(A to n + 1L))
            edited[id] = j(mapOf("ns" to "entry", "schema" to 1, "updated_at" to 101, "record" to mapOf("id" to id, "kind" to "web", "notes" to "short")))
        }
        val raw = SyncBases.capture(records, meta, edited, meta, null, now)
        val items = SyncBases.load(raw)
        val size = items.ids.sumOf { id -> items.entries(id).sumOf { SyncBases.entrySize(it) } }
        assertTrue(size <= SyncBases.MAX_BYTES, "size $size")
        assertTrue(items.ids.size in 1 until 12, "ids ${items.ids.size}")
    }
}
