package app.localgatekeys.core.engine

import app.localgatekeys.core.json.JsonValue
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ClashEvidenceTest {
    private fun item(time: Long, value: Long) = JsonValue.Obj(
        mapOf("updated_at" to JsonValue.Int(time), "v" to JsonValue.Int(value)),
    )

    private val a = ItemState("item-1", mapOf("A" to 1L, "dev-4" to 1L), false, null, item(1, 0))
    private val b = ItemState("item-1", mapOf("A" to 1L, "B" to 2L), true, null, null)
    private val c = ItemState("item-1", mapOf("A" to 1L, "B" to 1L), false, null, item(2, 1))
    private val joined = mapOf("A" to 1L, "B" to 2L, "dev-4" to 1L)

    private fun apply(local: Map<String, ItemState>, out: MergeOutcome): Map<String, ItemState> {
        val result = local.toMutableMap()
        for (copy in out.retiredCopies) if (result[copy.itemId] === copy) result.remove(copy.itemId)
        for (s in out.upserts + out.deletes + out.copies) result[s.itemId] = s
        return result
    }

    @Test fun exactBranchesResolveAllOrdersAndRepeatedExchange() {
        val states = listOf(a, b, c)
        for (order in listOf(listOf(0, 1, 2), listOf(0, 2, 1), listOf(1, 0, 2),
            listOf(1, 2, 0), listOf(2, 0, 1), listOf(2, 1, 0))) {
            var local = mapOf("item-1" to states[order.first()])
            for (i in order.drop(1) + listOf(0, 1, 2)) {
                local = apply(local, Engine.merge(local, listOf(states[i])))
            }
            assertEquals(a.item, local["item-1"]?.item, "$order")
            assertEquals(joined, local["item-1"]?.vv, "$order")
            assertEquals(setOf("item-1"), local.keys, "$order")
        }
    }

    @Test fun foldRetiresOnlyPendingUnmodifiedCopies() {
        val start = mapOf("item-1" to a)
        val clash = Engine.merge(start, listOf(c))
        val copy = clash.copies.single()
        val projection = clash.upserts.single()
        val copyId = copy.itemId
        val pending = Engine.fold(start, listOf(PeerView("A", listOf(c)), PeerView("B", listOf(b))))
        assertTrue(pending.outcome.copies.isEmpty())
        assertEquals(a.item, pending.outcome.upserts.single().item)

        // A copy received from a peer or already present in the vault is never removed by a fold.
        val supplied = Engine.fold(start, listOf(PeerView("A", listOf(c)), PeerView("B", listOf(b, copy))))
        assertEquals(copyId, supplied.outcome.upserts.single { it.itemId != "item-1" }.itemId)
        val physical = Engine.fold(mapOf("item-1" to projection, copyId to copy), listOf(PeerView("B", listOf(b))))
        assertTrue(physical.outcome.deletes.none { it.itemId == copyId })
        assertEquals(a.item, physical.outcome.upserts.single().item)

        val edited = ItemState(copyId, copy.vv, false, null, item(9, 9))
        val deleted = ItemState(copyId, copy.vv, true, null, null)
        val unmarked = ItemState(copyId, copy.vv, false, null, copy.item)
        for (replacement in listOf(edited, deleted, unmarked)) {
            val out = Engine.merge(mapOf("item-1" to projection, copyId to replacement), listOf(b))
            assertTrue(out.retiredCopies.isEmpty())
            assertEquals(c.item, out.upserts.single().item)
            val reverse = Engine.merge(mapOf("item-1" to b, copyId to replacement), listOf(projection))
            assertTrue(reverse.retiredCopies.isEmpty())
        }
        assertEquals(c.item, Engine.merge(mapOf("item-1" to projection), listOf(b)).upserts.single().item)
        val suppliedUnmarked = Engine.merge(mapOf("item-1" to projection, copyId to copy), listOf(b, unmarked))
        assertTrue(suppliedUnmarked.retiredCopies.isEmpty())
        assertEquals(c.item, suppliedUnmarked.upserts.single().item)
        val reverse = Engine.merge(mapOf("item-1" to b, copyId to copy), listOf(projection))
        assertEquals(a.item, reverse.upserts.single().item)
        assertEquals(copyId, reverse.retiredCopies.single().itemId)
    }

    @Test fun wireRoundTripCannotInventBranchEvidence() {
        val clash = Engine.merge(mapOf("item-1" to a), listOf(c))
        val projected = clash.upserts.single()
        val wire = ItemState(projected.itemId, projected.vv, false, null, projected.item)
        val result = Engine.merge(mapOf("item-1" to wire), listOf(b))
        assertTrue(result.retiredCopies.isEmpty())
        assertEquals(c.item, result.upserts.single().item)
        assertNull(wire.clashEvidence)
    }
}
