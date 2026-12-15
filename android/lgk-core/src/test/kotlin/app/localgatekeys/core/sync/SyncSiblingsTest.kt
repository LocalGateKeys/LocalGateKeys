package app.localgatekeys.core.sync

import app.localgatekeys.core.engine.FieldMergeTest.Companion.A
import app.localgatekeys.core.engine.FieldMergeTest.Companion.B
import app.localgatekeys.core.engine.FieldMergeTest.Companion.C
import app.localgatekeys.core.engine.FieldMergeTest.Companion.ID
import app.localgatekeys.core.engine.FieldMergeTest.Companion.entry
import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.engine.ConflictCopy
import app.localgatekeys.core.engine.Engine
import app.localgatekeys.core.engine.PeerView
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.Normalise
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.records.Wrapper
import app.localgatekeys.core.support.SyncFixtures.PHONE
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class SyncSiblingsTest {
    private val now = 1_800_000_000L
    private fun wrapper(time: Int, password: String): JsonValue {
        val raw = entry(time, "password" to password)
        val record = raw.fields.getValue("record")
        return Wrapper.make(Namespace.ENTRY, Normalise.normalForm(Namespace.ENTRY, record))
    }

    private val a = ItemState(ID, mapOf(A to 1L, C to 1L), false, null, wrapper(100, "A"))
    private val c = ItemState(ID, mapOf(A to 1L, B to 1L), false, null, wrapper(101, "C"))
    private val b = ItemState(ID, mapOf(A to 1L, B to 2L), true, now, null)
    private val views get() = listOf(PeerView(A, listOf(a)), PeerView(B, listOf(b)), PeerView(C, listOf(c)))

    private fun runOne(store: StoreSnapshot, view: PeerView): StoreSnapshot {
        val run = SyncRunner.run(store, listOf(view), PHONE, now, fieldMerge = false)
        assertEquals(emptyList(), run.issues)
        val raw = when (val s = run.siblings) {
            StoreChange.Siblings.Keep -> store.siblings
            is StoreChange.Siblings.Replace -> s.value
        }
        val records = run.records!!
        val meta = run.meta!!
        // Simulate closing and reopening the encrypted vault, including canonical sidecar serialization.
        val captured = SyncSiblings.capture(raw, records, meta, now)
        val reopened = captured?.let { CanonicalJson.parse(CanonicalJson.encode(it, Dialect.UTF8)) }
        return StoreSnapshot(records, meta, siblings = reopened)
    }

    @Test fun allArrivalOrdersRetainTheSurvivingBranch() {
        val v = views
        for (order in listOf(listOf(0,1,2), listOf(0,2,1), listOf(1,0,2), listOf(1,2,0), listOf(2,0,1), listOf(2,1,0))) {
            val result = order.fold(StoreSnapshot()) { store, i -> runOne(store, v[i]) }
            assertEquals(a.item, result.records[ID], "order $order")
            assertEquals(mapOf(A to 1L, B to 2L, C to 1L), result.meta[ID]?.vv, "order $order")
            for ((id, copy) in result.records.filterKeys { it != ID }) {
                val source = (a.item as JsonValue.Obj).fields.getValue("record") as JsonValue.Obj
                val expected = Wrapper.make(Namespace.ENTRY, JsonValue.Obj(source.fields +
                    ("id" to JsonValue.Str(id)) +
                    ("label" to JsonValue.Str(app.localgatekeys.core.records.ConflictSuffix.apply(
                        (source.fields.getValue("label") as JsonValue.Str).v,
                    )))))
                assertEquals(expected, copy, "retained copy for order $order")
            }
        }
    }

    @Test fun editedOrDeletedCopyCannotPromote() {
        val live = runOne(runOne(StoreSnapshot(), views[0]), views[2])
        val witness = SyncSiblings.load(live.siblings, now)[ID]
        assertNotNull(witness)
        val cid = witness.copyId
        val old = live.records.getValue(cid)
        val edited = JsonValue.Obj((old as JsonValue.Obj).fields + ("unexpected" to JsonValue.Str("edit")))
        for (records in listOf(live.records + (cid to edited), live.records - cid)) {
            val raw = SyncSiblings.capture(live.siblings, records, live.meta, now)
            assertTrue(SyncSiblings.load(raw, now).isEmpty())
            val observer = SyncSiblings.Fold(raw, now)
            observer.reset()
            val current = ItemState(ID, witness.joinedVv, false, null, live.records[ID])
            val trial = mutableMapOf(ID to current)
            observer.beforeMerge(trial, views[1])
            assertEquals(current, trial[ID])
        }
    }

    @Test fun sameRunDoesNotPublishRedundantPendingCopy() {
        val run = SyncRunner.run(StoreSnapshot(), listOf(
            PeerView("A", listOf(a)), PeerView("B", listOf(c)), PeerView("C", listOf(b)),
        ), PHONE, now, fieldMerge = false)
        assertEquals(emptyList(), run.issues)
        assertEquals<Map<String, JsonValue>?>(mapOf(ID to a.item!!), run.records)
        assertEquals(mapOf(A to 1L, B to 2L, C to 1L), run.meta?.get(ID)?.vv)
    }

    @Test fun strictListsTimestampsAndAggregateStorageBound() {
        val live = runOne(runOne(StoreSnapshot(), views[0]), views[2])
        val raw = live.siblings!!
        val fields = (raw as JsonValue.Obj).fields
        val entries = (fields.getValue("items") as JsonValue.Obj).fields
        val entry = entries.getValue(ID) as JsonValue.Arr
        val malformed = JsonValue.Obj(fields + ("items" to JsonValue.Obj(entries +
            (ID to JsonValue.Arr(entry.items + entry.items)))))
        assertTrue(SyncSiblings.load(malformed, now).isEmpty())
        assertTrue(SyncSiblings.load(raw, now - 1).isEmpty())

        val witness = SyncSiblings.load(raw, now).getValue(ID)
        val body = JsonValue.Obj(mapOf("payload" to JsonValue.Str("x".repeat(1_500_000))))
        val cid = ConflictCopy.id(ID, ConflictCopy.contentDigest(body))
        val copyBody = JsonValue.Obj(body.fields + ("id" to JsonValue.Str(cid)))
        val digest = Engine.sha256Hex(copyBody)
        val large = witness.copy(loserItem = body, loserDigest = Engine.sha256Hex(body), copyId = cid,
            copyItemDigest = digest, physicalCopy = SyncSiblings.PhysicalCopy(witness.copyVv, digest))
        val sidecar = SyncSiblings.update(null, listOf(large), emptySet(), now).value!!
        assertTrue(SyncSiblings.load(sidecar, now).isNotEmpty())
        val (own, shares) = SyncSiblings.boundedStores(sidecar,
            mapOf("group-a" to sidecar, "group-b" to sidecar, "group-c" to sidecar), now)
        assertEquals(sidecar, own)
        assertEquals(setOf("group-a"), shares.keys)
    }
}
