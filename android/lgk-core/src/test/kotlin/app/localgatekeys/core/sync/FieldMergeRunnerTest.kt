package app.localgatekeys.core.sync

import app.localgatekeys.core.engine.FieldMergeTest.Companion.B
import app.localgatekeys.core.engine.FieldMergeTest.Companion.C
import app.localgatekeys.core.engine.FieldMergeTest.Companion.ID
import app.localgatekeys.core.engine.FieldMergeTest.Companion.canon
import app.localgatekeys.core.engine.FieldMerge
import app.localgatekeys.core.engine.FieldMergeTest
import app.localgatekeys.core.engine.FieldMergeTest.Companion.j
import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.engine.PeerView
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.Normalise
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.records.Wrapper
import app.localgatekeys.core.support.MergeVectors
import app.localgatekeys.core.support.SyncFixtures
import app.localgatekeys.core.support.SyncFixtures.PHONE
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Field merge through [SyncRunner.run] (contract 2026-12-01, F4.1, F9, F10, F11): the merged count, R3, the kill
 * switch, the rollback gate, `accept`, the restore preview, and F11 R1 (no publisher seals two contents under one
 * vector) for folder and Wi-Fi style runs, including an edit between two runs and a run whose commit fails.
 */
class FieldMergeRunnerTest {
    private val now = MergeVectors.T0 + 1000

    private fun rec(w: JsonValue?) = ((w as JsonValue.Obj).fields.getValue("record") as JsonValue.Obj).fields

    /** [w] as every device publishes it: its record in normal form (what `accept` requires of a merged record). */
    private fun normal(w: JsonValue.Obj): JsonValue.Obj {
        val ns = Namespace.fromWire((w.fields.getValue("ns") as JsonValue.Str).v)!!
        return Wrapper.make(ns, Normalise.normalForm(ns, JsonValue.Obj(rec(w)))) as JsonValue.Obj
    }

    private fun entry(updatedAt: Int = 100, vararg fields: Pair<String, Any?>) = normal(FieldMergeTest.entry(updatedAt, *fields))

    private fun note(updatedAt: Int = 100, vararg fields: Pair<String, Any?>) = normal(FieldMergeTest.item("note", updatedAt, null, *fields))

    /** One store commit the way `LocalStore.write` does it: the run's bases (or the stored ones), then R1/R2 capture. */
    private fun commit(old: StoreSnapshot, records: Map<String, JsonValue>, meta: Map<String, SyncMeta>, bases: StoreChange.Bases = StoreChange.Bases.Keep, at: Long = now): StoreSnapshot {
        val start = when (bases) {
            is StoreChange.Bases.Keep -> old.bases
            is StoreChange.Bases.Replace -> bases.value
        }
        return StoreSnapshot(records, meta, old.sync, old.revision + 1, bases = SyncBases.capture(old.records, old.meta, records, meta, start, at))
    }

    private fun published(): StoreSnapshot {
        val w = entry()
        return StoreSnapshot(mapOf(ID to w), mapOf(ID to SyncMeta.live(w, mapOf(PHONE to 1L))))
    }

    /** The phone published entry() at {P:1}, then edited notes; B edited the password from the same version. */
    private fun concurrent(): Pair<StoreSnapshot, PeerView> {
        val start = published()
        val edited = commit(start, mapOf(ID to entry(101, "notes" to "n")), start.meta)
        val remote = ItemState(ID, mapOf(PHONE to 1L, B to 1L), false, null, entry(102, "password" to "R"))
        return edited to PeerView(B, listOf(remote))
    }

    @Test fun theTestEntryIsAcceptedByTheApplyCheck() {
        assertEquals(null, SyncRunner.check(ItemState(ID, mapOf(B to 1L), false, null, entry()), emptyMap()))
    }

    @Test fun aConcurrentEditOfAnotherFieldMergesWithoutACopy() {
        val (store, view) = concurrent()
        assertEquals(1, SyncBases.load(store.bases).entries(ID).size) // R1 at the edit's commit
        val r = SyncRunner.run(store, listOf(view), PHONE, now)
        assertEquals(emptyList(), r.issues)
        assertEquals(1, r.merged)
        assertEquals(0, r.conflicts)
        assertEquals(setOf(ID), r.records!!.keys) // no conflict copy
        assertEquals(j("n"), rec(r.records!![ID])["notes"])
        assertEquals(j("R"), rec(r.records!![ID])["password"])
        assertEquals(mapOf(PHONE to 3L, B to 1L), r.ownStates!!.single().vv) // bump(join, this device)
        val bases = assertIs<StoreChange.Bases.Replace>(r.bases)
        val entries = SyncBases.load(bases.value).entries(ID)
        assertEquals(setOf(mapOf(B to 1L, PHONE to 1L), mapOf(PHONE to 2L), mapOf(PHONE to 1L)), entries.flatMap { it.vvs }.toSet()) // R3 + R1
        // Running again with the same view changes nothing.
        val after = commit(store, r.records!!, r.meta!!, r.bases)
        val again = SyncRunner.run(after, listOf(view), PHONE, now)
        assertEquals(0, again.applied)
        assertEquals(0, again.merged)
        assertEquals(r.ownStates, again.ownStates)
    }

    @Test fun withFieldMergeOffTheRunIsTodaysRule() {
        val (store, view) = concurrent()
        val r = SyncRunner.run(store, listOf(view), PHONE, now, fieldMerge = false)
        assertEquals(0, r.merged)
        assertEquals(1, r.conflicts)
        assertEquals(2, r.records!!.size) // the item and one conflict copy
        assertEquals(StoreChange.Bases.Keep, r.bases)
        val noBases = SyncRunner.run(store.copy(bases = null), listOf(view), PHONE, now)
        assertEquals(r.records, noBases.records)
        assertEquals(r.ownStates, noBases.ownStates)
        assertEquals(0, noBases.merged)
    }

    @Test fun aSuspectedRollbackTurnsFieldMergeOff() {
        val (store, view) = concurrent()
        val sync = SyncGroupState("g1", 1, ByteArray(32), SyncFixtures.identity("A"), "install-1", hasFolder = false, rollbackSuspected = 1)
        val r = SyncRunner.run(store.copy(sync = sync), listOf(view), PHONE, now)
        val off = SyncRunner.run(store, listOf(view), PHONE, now, fieldMerge = false)
        assertEquals(0, r.merged)
        assertEquals(off.records, r.records)
        assertEquals(off.ownStates, r.ownStates)
        assertIs<StoreChange.Bases.Replace>(r.bases) // R3 still remembers both sides of the conflict
    }

    @Test fun acceptIsTrueOnlyForWhatApplyStoresAsItIs() {
        val store = published()
        fun accept(w: JsonValue) = SyncRunner.accept(w, store, emptyMap(), null, false, CollectionShares.NONE, null, false)
        assertTrue(accept(entry(101, "notes" to "n")))
        assertFalse(accept(j(mapOf("ns" to "entry"))))
        assertFalse(accept(j(mapOf("record" to "x"))))
        assertFalse(accept(JsonValue.Obj(entry().fields + ("extra" to j(1))))) // unknown wrapper key
        assertFalse(accept(JsonValue.Obj(entry().fields + ("schema" to j(9))))) // a newer schema
        val badId = JsonValue.Obj(entry().fields + ("record" to JsonValue.Obj(rec(entry()) + ("id" to j("bad id!")))))
        assertFalse(accept(badId))
        assertFalse(accept(JsonValue.Null))
    }

    // --- F4.1: a merged record must be a fixed point of the normaliser (desktop `accept_merged`, Swift `acceptMerged`) ---

    private fun acceptOn(store: StoreSnapshot, w: JsonValue) =
        SyncRunner.accept(w, store, emptyMap(), null, false, CollectionShares.NONE, null, false)

    /** The phone published [base] at {P:1} and saved [local]; B saved [remote] from the same version. */
    private fun concurrentOf(base: JsonValue.Obj, local: JsonValue.Obj, remote: JsonValue.Obj): Pair<StoreSnapshot, PeerView> {
        val start = StoreSnapshot(mapOf(ID to base), mapOf(ID to SyncMeta.live(base, mapOf(PHONE to 1L))))
        val edited = commit(start, mapOf(ID to local), start.meta)
        return edited to PeerView(B, listOf(ItemState(ID, mapOf(PHONE to 1L, B to 1L), false, null, remote)))
    }

    private fun isNormal(w: JsonValue?): Boolean = try {
        canon(normal(w as JsonValue.Obj)) == canon(w)
    } catch (e: Exception) {
        false
    }

    /** The merge is refused: the run is exactly today's rule (winner plus a conflict copy), every record publishable. */
    private fun assertRefusedLikeTodaysRule(store: StoreSnapshot, view: PeerView) {
        val r = SyncRunner.run(store, listOf(view), PHONE, now)
        val off = SyncRunner.run(store, listOf(view), PHONE, now, fieldMerge = false)
        assertEquals(emptyList(), r.issues)
        assertEquals(0, r.merged)
        assertEquals(1, r.conflicts)
        assertEquals(2, r.records!!.size) // the item and one conflict copy
        assertEquals(off.records, r.records)
        assertEquals(off.ownStates, r.ownStates)
        for (s in r.ownStates!!) assertTrue(isNormal(s.item), "published a record the desktop refuses or rewrites: ${s.itemId}")
        assertIs<StoreChange.Bases.Replace>(r.bases) // R3 still remembers both sides of the conflict
    }

    @Test fun aUnionOver20TagsIsRefusedAndTodaysRuleApplies() {
        val tags18 = (0 until 18).map { "t%02d".format(it) }
        val base = entry(100, "tags" to tags18)
        val local = entry(101, "tags" to tags18 + listOf("la", "lb"))
        val remote = entry(102, "tags" to tags18 + listOf("ra", "rb"))
        val merged = FieldMerge.merge(base, local, remote, remote)!!
        assertEquals(22, (rec(merged.wrapper)["tags"] as JsonValue.Arr).items.size) // the set unit's union
        val (store, view) = concurrentOf(base, local, remote)
        assertTrue(acceptOn(store, local))
        assertFalse(acceptOn(store, merged.wrapper))
        assertRefusedLikeTodaysRule(store, view)
        val r = SyncRunner.run(store, listOf(view), PHONE, now)
        for (s in r.ownStates!!) assertTrue((rec(s.item)["tags"] as JsonValue.Arr).items.size <= 20)
    }

    @Test fun aUnionOver50CustomFieldsIsRefusedAndTodaysRuleApplies() {
        fun rows(n: Int, p: String) = (0 until n).map { mapOf("name" to "$p$it", "value" to "v") }
        val base = entry(100, "custom_fields" to rows(48, "f"))
        val local = entry(101, "custom_fields" to rows(48, "f") + rows(2, "l"))
        val remote = entry(102, "custom_fields" to rows(48, "f") + rows(2, "r"))
        val merged = FieldMerge.merge(base, local, remote, remote)!!
        assertEquals(52, (rec(merged.wrapper)["custom_fields"] as JsonValue.Arr).items.size)
        val (store, view) = concurrentOf(base, local, remote)
        assertFalse(acceptOn(store, merged.wrapper))
        assertRefusedLikeTodaysRule(store, view)
    }

    @Test fun anItemsTagsThatDifferOnlyInCaseAreRefused() {
        // The item normaliser keeps one of `Work`/`work` (desktop `accept_merged` refuses the union too).
        val base = note(100, "tags" to listOf("home"))
        val local = note(101, "tags" to listOf("home", "Work"))
        val remote = note(102, "tags" to listOf("home", "work"))
        val merged = FieldMerge.merge(base, local, remote, remote)!!
        assertEquals(3, (rec(merged.wrapper)["tags"] as JsonValue.Arr).items.size)
        val (store, view) = concurrentOf(base, local, remote)
        assertTrue(acceptOn(store, local))
        assertFalse(acceptOn(store, merged.wrapper))
        assertRefusedLikeTodaysRule(store, view)
    }

    @Test fun aLoginsTagsThatDifferOnlyInCaseMerge() {
        // Login tags are not folded by the normaliser, so the desktop accepts this union (`accept_merged` is True).
        val (store, view) = concurrentOf(entry(100), entry(101, "tags" to listOf("home", "Work")), entry(102, "tags" to listOf("home", "work")))
        val r = SyncRunner.run(store, listOf(view), PHONE, now)
        assertEquals(1, r.merged)
        assertEquals(0, r.conflicts)
        assertEquals(setOf(ID), r.records!!.keys)
        assertEquals(setOf(j("home"), j("Work"), j("work")), (rec(r.records!![ID])["tags"] as JsonValue.Arr).items.toSet())
        assertTrue(isNormal(r.records!![ID]))
    }

    @Test fun aNormalItemMergeIsStillAccepted() {
        val (store, view) = concurrentOf(note(100), note(101, "title" to "New"), note(102, "favorite" to true))
        val r = SyncRunner.run(store, listOf(view), PHONE, now)
        assertEquals(emptyList(), r.issues)
        assertEquals(1, r.merged)
        assertEquals(0, r.conflicts)
        assertEquals(setOf(ID), r.records!!.keys)
        assertEquals(j("New"), rec(r.records!![ID])["title"])
        assertEquals(j(true), rec(r.records!![ID])["favorite"])
        assertTrue(isNormal(r.records!![ID]))
    }

    @Test fun aMergedWrapperMustBeWhatThisDeviceWouldPublish() {
        val store = published()
        assertTrue(acceptOn(store, entry(101, "notes" to "n")))
        // A record not in normal form (the normaliser adds the policy's default) is refused.
        assertFalse(acceptOn(store, FieldMergeTest.entry(101, "notes" to "n")))
        // A wrapper whose schema is not the one its record takes is refused (unwrap takes schema 1 or 2 for any item).
        val n = note(101)
        assertTrue(acceptOn(store, n))
        assertFalse(acceptOn(store, JsonValue.Obj(n.fields + ("schema" to j(2)))))
        // A local-only field (an item's revision) is refused.
        assertFalse(acceptOn(store, JsonValue.Obj(n.fields + ("record" to JsonValue.Obj(rec(n) + ("revision" to j(3)))))))
    }

    @Test fun restorePreviewMatchesTheRun() {
        val (store, view) = concurrent()
        val local = SyncMeta.localView(store.records, store.meta, PHONE, now).states
        val preview = SyncRunner.previewMerge(store, local, view.states, PHONE)
        assertEquals(1, SyncRunner.mergedCount(preview))
        assertTrue(preview.copies.isEmpty())
        val r = SyncRunner.run(store, listOf(view), PHONE, now)
        assertEquals(canon(r.records!![ID]), canon(preview.upserts.single().item))
        assertEquals(1, SyncRunner.previewMerge(store, local, view.states, PHONE, fieldMerge = false).copies.size)
    }

    // --- F11 R1: no publisher seals two contents under one vector ---

    /** Every state a device publishes, keyed by (device, id, vector): one content per key. */
    private class Published {
        val seen = HashMap<Triple<String, String, Map<String, Long>>, String>()

        fun record(device: String, states: List<ItemState>): List<ItemState> {
            for (s in states) {
                val body = if (s.deleted) "deleted" else canon(s.item)
                val prior = seen.getOrPut(Triple(device, s.itemId, s.vv)) { body }
                assertEquals(prior, body, "two contents under one vector: $device ${s.itemId} ${s.vv}")
            }
            return states
        }
    }

    private class Dev(val id: String, var store: StoreSnapshot = StoreSnapshot())

    private inner class Net {
        val rec = Published()
        val files = HashMap<String, List<ItemState>>()
        var clock = now
        var failNext = false

        fun run(d: Dev, views: List<PeerView>): List<ItemState> {
            clock += 60
            val r = SyncRunner.run(d.store, views, d.id, clock)
            assertEquals(emptyList(), r.issues, "${d.id} issues")
            if (failNext) {
                // The run merged, then its commit failed: the device publishes what it held before.
                failNext = false
                return rec.record(d.id, SyncMeta.localView(d.store.records, d.store.meta, d.id, clock).states.values.sortedBy { it.itemId })
            }
            d.store = commit(d.store, r.records!!, r.meta!!, r.bases, clock)
            return rec.record(d.id, r.ownStates!!)
        }

        fun folder(devs: List<Dev>) {
            for (d in devs) {
                val views = files.keys.sorted().filter { it != d.id }.map { PeerView(it, files.getValue(it)) }
                files[d.id] = run(d, views)
            }
        }

        /** Wi-Fi: the responder publishes its view, the initiator merges it and answers with its own, the responder merges. */
        fun wifi(a: Dev, b: Dev) {
            val vb = run(b, emptyList())
            val va = run(a, listOf(PeerView(b.id, vb)))
            run(b, listOf(PeerView(a.id, va)))
        }

        fun edit(d: Dev, id: String, vararg fields: Pair<String, Any?>) {
            clock += 60
            val w = d.store.records.getValue(id) as JsonValue.Obj
            val stamp = j(clock)
            val r = JsonValue.Obj(rec(w) + fields.map { it.first to j(it.second) } + ("updated_at" to stamp))
            val records = d.store.records + (id to JsonValue.Obj(w.fields + ("record" to r) + ("updated_at" to stamp)))
            d.store = commit(d.store, records, d.store.meta, at = clock)
        }
    }

    private fun login(id: String, label: String) = j(
        mapOf(
            "ns" to "entry", "schema" to 1, "updated_at" to now,
            "record" to mapOf(
                "id" to id, "kind" to "web", "created_at" to now, "updated_at" to now, "label" to label, "username" to "sam",
                "password" to "p0", "notes" to "", "tags" to emptyList<String>(), "favorite" to false, "password_history" to emptyList<Any>(),
                "policy" to mapOf("fill" to "click", "require_master_password" to false, "save_prompts" to true), "scope" to mapOf("origin" to "https://$label.example"),
            ),
        ),
    )

    private fun labels(d: Dev): Map<String, String> = d.store.records.mapValues { canon(it.value) }

    @Test fun folderPublishersNeverSealTwoContentsUnderOneVector() {
        val net = Net()
        val a = Dev(PHONE)
        val b = Dev(B)
        val c = Dev(C)
        val bank = "11111111-aaaa-4000-8000-0000000000b1"
        val shop = "11111111-aaaa-4000-8000-0000000000b2"
        a.store = StoreSnapshot(mapOf(bank to login(bank, "bank"), shop to login(shop, "shop")))
        val all = listOf(a, b, c)
        repeat(2) { net.folder(all) }
        for (n in 0 until 3) {
            net.edit(a, bank, "password" to "a-pass-$n-1234")
            net.edit(b, bank, "notes" to "b note $n")
            net.edit(c, shop, "label" to "Shop $n")
            net.edit(b, shop, "label" to "Shop b $n") // a clash
            if (n == 1) net.failNext = true // one run fails after its merge and publishes its old view
            net.folder(all)
            net.edit(a, bank, "password" to "a-pass-$n-5678") // an edit between two runs
            net.folder(listOf(c, b, a))
        }
        repeat(3) { net.folder(all) }
        assertEquals(labels(a), labels(b))
        assertEquals(labels(a), labels(c))
        assertEquals(j("a-pass-2-5678"), rec(a.store.records[bank])["password"])
        assertEquals(j("b note 2"), rec(a.store.records[bank])["notes"])
        assertTrue(net.rec.seen.isNotEmpty())
    }

    @Test fun wifiInitiatorAndResponderNeverSealTwoContentsUnderOneVector() {
        val net = Net()
        val a = Dev(PHONE)
        val b = Dev(B)
        val eid = "11111111-aaaa-4000-8000-0000000000c1"
        a.store = StoreSnapshot(mapOf(eid to login(eid, "bank")))
        net.wifi(a, b)
        net.wifi(b, a)
        for (n in 0 until 3) {
            net.edit(a, eid, "password" to "a-pass-$n-1234")
            net.edit(b, eid, "notes" to "b note $n")
            if (n == 1) net.edit(b, eid, "password" to "b-pass-$n-9999") // a clash
            net.wifi(a, b)
            net.edit(b, eid, "tags" to listOf("t$n")) // an edit between the two directions
            net.wifi(b, a)
        }
        net.wifi(a, b)
        net.wifi(b, a)
        assertEquals(labels(a), labels(b))
        val passwords = a.store.records.values.map { rec(it)["password"] }.toSet()
        assertTrue(j("a-pass-2-1234") in passwords)
        assertTrue(net.rec.seen.isNotEmpty())
    }
}
