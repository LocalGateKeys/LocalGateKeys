package app.localgatekeys.core.engine

import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.sync.SyncBases
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * Seeded random convergence of field merge (contract 2026-12-01, F6 and F10); port of the desktop's
 * `tests/test_sync_field_merge_convergence.py`.
 *
 * 2 to 4 simulated devices hold engine states, a base store each ([SyncBases]) and a published folder file each. In
 * random order they edit units of the same logins, delete, create, sync over Wi-Fi (both sides merge the other's view)
 * and through the folder (fold every other file, then publish), lose bases, restore an old backup (states and bases roll
 * back), and one device may join late with no bases. Some devices run the old rule: a kept copy of the pre-2026-12
 * merge and fold, no bases. After the random steps, quiet rounds run until nothing changes. Asserted: convergence, no
 * ping-pong, and no silent loss (every value an edit wrote, unless a causally later edit of the same unit or a delete
 * replaced it, is in the final item or in a conflict copy of it).
 *
 * The normal suite runs [FAST_RUNS] seeds of [FAST_STEPS] steps. A longer hand run: set the environment variable
 * `LGK_FIELD_MERGE_FUZZ_SEEDS` (for example 500) to run that many seeds of [FUZZ_STEPS] steps.
 */
class FieldMergeConvergenceTest {
    companion object {
        const val FAST_RUNS = 40
        const val FAST_STEPS = 45
        const val FUZZ_STEPS = 90
        const val MAX_QUIET_ROUNDS = 4
        private val REMOVED = Any()
        private val TWO_VALUED = setOf(listOf("favorite"), listOf("ai"))
        private val DELETE = listOf("DELETE")

        private fun canon(v: JsonValue): String = String(CanonicalJson.encode(v, Dialect.UTF8), Charsets.ISO_8859_1)

        // --- the old rule: a kept copy of today's (pre-2026-12) merge and fold ---

        private fun updatedAt(item: JsonValue): Long {
            val n = (item as? JsonValue.Obj)?.fields?.get("updated_at") as? JsonValue.Int ?: return 0L
            return if (n.v in 0..VersionVector.MAX_COUNTER) n.v else 0L
        }

        private fun outranks(r: ItemState, l: ItemState): Boolean {
            val ur = updatedAt(r.item!!)
            val ul = updatedAt(l.item!!)
            if (ur != ul) return ur > ul
            return Engine.sha256Hex(r.item) > Engine.sha256Hex(l.item)
        }

        private fun identical(a: ItemState, b: ItemState): Boolean {
            if (a.deleted || b.deleted) return a.deleted && b.deleted
            return canon(a.item!!) == canon(b.item!!)
        }

        fun oldMerge(local: Map<String, ItemState>, remote: List<ItemState>): MergeOutcome {
            val seen = remote.map { it.itemId }.toSet()
            val upserts = ArrayList<ItemState>()
            val deletes = ArrayList<ItemState>()
            val conflicts = ArrayList<Pair<ItemState, ItemState>>()
            val copies = ArrayList<ItemState>()
            for (r in remote.sortedBy { it.itemId }) {
                val loc = local[r.itemId]
                if (loc == null) {
                    if (r.deleted) deletes.add(r) else upserts.add(r)
                    continue
                }
                val rel = VersionVector.compare(loc.vv, r.vv)
                if (rel == VersionVector.Relation.A) continue
                if (rel == VersionVector.Relation.B) {
                    if (r.deleted) deletes.add(r) else upserts.add(r)
                    continue
                }
                val merged = VersionVector.max(loc.vv, r.vv)
                if (loc.deleted && r.deleted) {
                    val at = listOfNotNull(loc.deletedAt, r.deletedAt).maxOrNull()
                    if (rel != VersionVector.Relation.EQUAL || at != loc.deletedAt) deletes.add(ItemState(r.itemId, merged, true, at, null))
                    continue
                }
                val same = identical(loc, r)
                if (rel == VersionVector.Relation.EQUAL && same) continue
                if (same) {
                    upserts.add(ItemState(r.itemId, merged, r.deleted, null, r.item))
                } else if (loc.deleted || r.deleted) {
                    val live = if (!r.deleted) r else loc
                    if (live === r || rel != VersionVector.Relation.EQUAL) {
                        upserts.add(ItemState(live.itemId, merged, false, null, live.item))
                        conflicts.add(loc to r)
                    }
                } else {
                    val (win, lose) = if (outranks(r, loc)) r to loc else loc to r
                    var changed = win === r || rel != VersionVector.Relation.EQUAL
                    if (changed) upserts.add(ItemState(win.itemId, merged, false, null, win.item))
                    val body = (lose.item as JsonValue.Obj).fields - "id"
                    val cid = ConflictCopy.id(r.itemId, Engine.sha256Hex(JsonValue.Obj(body)))
                    if (cid !in local && cid !in seen) {
                        copies.add(ItemState(cid, lose.vv, false, null, JsonValue.Obj(body + ("id" to JsonValue.Str(cid)))))
                        changed = true
                    }
                    if (changed) conflicts.add(loc to r)
                }
            }
            return MergeOutcome(upserts, deletes, conflicts, copies)
        }

        fun oldFold(local: Map<String, ItemState>, views: List<PeerView>): MergeOutcome {
            var working: Map<String, ItemState> = local
            var pending: Set<String> = emptySet()
            val conflicts = ArrayList<Pair<ItemState, ItemState>>()
            for (view in views) {
                val trial = HashMap(working)
                val trialPending = HashSet(pending)
                for (id in view.states.map { it.itemId }.toSet().intersect(trialPending)) {
                    trial.remove(id)
                    trialPending.remove(id)
                }
                val out = try {
                    oldMerge(trial, view.states)
                } catch (e: EngineException) {
                    continue
                }
                for (s in out.upserts + out.deletes) {
                    trial[s.itemId] = s
                    trialPending.remove(s.itemId)
                }
                for (s in out.copies) {
                    trial[s.itemId] = s
                    trialPending.add(s.itemId)
                }
                working = trial
                pending = trialPending
                conflicts.addAll(out.conflicts)
            }
            val changed = working.keys.sorted().map { working.getValue(it) }.filter { local[it.itemId] != it }
            return MergeOutcome(
                changed.filter { !it.deleted && it.itemId !in pending },
                changed.filter { it.deleted },
                conflicts,
                changed.filter { it.itemId in pending },
            )
        }

        fun seedItem(itemId: String, n: Int, stamp: Long): JsonValue.Obj {
            val record = linkedMapOf<String, JsonValue>(
                "id" to JsonValue.Str(itemId), "kind" to JsonValue.Str("web"), "created_at" to JsonValue.Int(1000),
                "updated_at" to JsonValue.Int(stamp), "label" to JsonValue.Str("Site $n"), "username" to JsonValue.Str("u-$itemId"),
                "password" to JsonValue.Str("p0"), "notes" to JsonValue.Str(""), "tags" to JsonValue.Arr(emptyList()),
                "favorite" to JsonValue.Bool(false), "password_history" to JsonValue.Arr(emptyList()),
                "custom_fields" to JsonValue.Arr(emptyList()), "policy" to JsonValue.Obj(mapOf("fill" to JsonValue.Str("click"))),
                "scope" to JsonValue.Obj(mapOf("origin" to JsonValue.Str("https://s$n.example"))),
            )
            return JsonValue.Obj(
                mapOf("ns" to JsonValue.Str("entry"), "schema" to JsonValue.Int(1), "updated_at" to JsonValue.Int(stamp), "record" to JsonValue.Obj(record)),
            )
        }
    }

    private class Device(val dev: String, var newRule: Boolean, var skew: Int) {
        var states: Map<String, ItemState> = emptyMap()
        var store: SyncBases.Items = SyncBases.load(null)
        var active = true
        var snapshot: Pair<Map<String, ItemState>, SyncBases.Items>? = null
        var suspect = false
    }

    private class Event(val itemId: String, val unit: List<String>, val value: Any?, val author: String, val vv: Map<String, Long>)

    private fun copyOf(items: SyncBases.Items): SyncBases.Items = SyncBases.load(SyncBases.encode(items), checkDigests = false)

    private inner class Sim(val seed: Int, val steps: Int) {
        val rng = Random(seed)
        var clock = 2000L
        var counter = 0
        var events = ArrayList<Event>()
        val files = HashMap<String, List<ItemState>>()
        val devices: List<Device>
        val late: Device?
        val ids = ArrayList<String>()
        var merged = 0
        var copies = 0

        init {
            val n = rng.nextInt(2, 5)
            devices = (0 until n).map { Device("dev$it", rng.nextDouble() < 0.7, rng.nextInt(-3, 4)) }
            if (devices.none { it.newRule }) devices[0].newRule = true
            late = if (n >= 3 && rng.nextDouble() < 0.5) devices.last() else null
            late?.active = false
            repeat(rng.nextInt(1, 4)) { ids.add("item-$it") }
            val first = devices[0]
            first.states = ids.withIndex().associate { (k, id) -> id to ItemState(id, mapOf(first.dev to 1L), false, null, seedItem(id, k, 1500)) }
        }

        fun tick(d: Device): Long {
            clock += 1
            return maxOf(1L, clock + d.skew)
        }

        fun now(): Long = clock * 60

        fun active(): List<Device> = devices.filter { it.active }

        fun change(d: Device, state: ItemState) {
            val old = d.states[state.itemId]
            if (d.newRule && old != null && !old.deleted && old != state) {
                SyncBases.remember(d.store, old.itemId, old.item, old.vv, now()) // R1 / R2
            }
            d.states = d.states + (state.itemId to state)
        }

        fun prune(d: Device) {
            SyncBases.prune(d.store, now()) { i -> d.states[i]?.deleted == false }
        }

        fun <T> choice(list: List<T>): T = list[rng.nextInt(list.size)]

        fun edit(d: Device) {
            val live = ids.filter { d.states[it]?.deleted == false }
            if (live.isEmpty()) return
            val itemId = choice(live)
            val old = d.states.getValue(itemId)
            val wrapper = LinkedHashMap((old.item as JsonValue.Obj).fields)
            val rec = LinkedHashMap((wrapper.getValue("record") as JsonValue.Obj).fields)
            val stamp = tick(d)
            val vv = VersionVector.bump(old.vv, d.dev)
            val written = LinkedHashMap<List<String>, Any?>()
            fun strs(key: String) = (rec.getValue(key) as JsonValue.Arr).items
            fun obj(key: String) = (rec.getValue(key) as JsonValue.Obj).fields
            val kinds = listOf("label", "password", "notes", "tag", "untag", "field", "unfield", "fill", "ai", "origin", "favorite")
            for (kind in kinds.shuffled(rng).take(rng.nextInt(1, 3))) {
                counter += 1
                val n = counter
                when {
                    kind == "label" -> {
                        rec["label"] = JsonValue.Str("label-$n")
                        written[listOf("label")] = "label-$n"
                    }
                    kind == "password" -> {
                        val row = JsonValue.Obj(mapOf("changed_at" to JsonValue.Int(stamp), "password" to rec.getValue("password")))
                        rec["password_history"] = JsonValue.Arr((listOf(row) + strs("password_history")).take(10))
                        rec["password"] = JsonValue.Str("pw-$n")
                        written[listOf("password")] = "pw-$n"
                    }
                    kind == "notes" -> {
                        rec["notes"] = JsonValue.Str("note-$n")
                        written[listOf("notes")] = "note-$n"
                    }
                    kind == "tag" -> {
                        rec["tags"] = JsonValue.Arr(strs("tags") + JsonValue.Str("t$n"))
                        written[listOf("tag", "t$n")] = true
                    }
                    kind == "untag" && strs("tags").isNotEmpty() -> {
                        val gone = choice(strs("tags"))
                        rec["tags"] = JsonValue.Arr(strs("tags").filter { it != gone })
                        written[listOf("tag", (gone as JsonValue.Str).v)] = REMOVED
                    }
                    kind == "field" -> {
                        val name = choice(listOf("PIN", "Door", "Code"))
                        val rows = strs("custom_fields").filter { (it as JsonValue.Obj).fields["name"] != JsonValue.Str(name) }
                        rec["custom_fields"] = JsonValue.Arr(rows + JsonValue.Obj(mapOf("name" to JsonValue.Str(name), "value" to JsonValue.Str("v$n"))))
                        written[listOf("field", name)] = "v$n"
                    }
                    kind == "unfield" && strs("custom_fields").isNotEmpty() -> {
                        val name = ((choice(strs("custom_fields")) as JsonValue.Obj).fields.getValue("name") as JsonValue.Str).v
                        rec["custom_fields"] = JsonValue.Arr(strs("custom_fields").filter { (it as JsonValue.Obj).fields["name"] != JsonValue.Str(name) })
                        written[listOf("field", name)] = REMOVED
                    }
                    kind == "fill" -> {
                        rec["policy"] = JsonValue.Obj(obj("policy") + ("fill" to JsonValue.Str("f$n")))
                        written[listOf("fill")] = "f$n"
                    }
                    kind == "ai" -> {
                        val now = (obj("scope")["ai_agents"] as? JsonValue.Bool)?.v ?: false
                        rec["scope"] = JsonValue.Obj(obj("scope") + ("ai_agents" to JsonValue.Bool(!now)))
                        written[listOf("ai")] = !now
                    }
                    kind == "origin" -> {
                        rec["scope"] = JsonValue.Obj(obj("scope") + ("origin" to JsonValue.Str("https://o$n.example")))
                        written[listOf("origin")] = "https://o$n.example"
                    }
                    kind == "favorite" -> {
                        val now = (rec.getValue("favorite") as JsonValue.Bool).v
                        rec["favorite"] = JsonValue.Bool(!now)
                        written[listOf("favorite")] = !now
                    }
                }
            }
            if (written.isEmpty()) return
            rec["updated_at"] = JsonValue.Int(stamp)
            wrapper["updated_at"] = JsonValue.Int(stamp)
            wrapper["record"] = JsonValue.Obj(rec)
            change(d, ItemState(itemId, vv, false, null, JsonValue.Obj(wrapper)))
            for ((unit, value) in written) events.add(Event(itemId, unit, value, d.dev, vv))
        }

        fun delete(d: Device) {
            val live = ids.filter { d.states[it]?.deleted == false }
            if (live.isEmpty() || rng.nextDouble() < 0.6) return
            val itemId = choice(live)
            val vv = VersionVector.bump(d.states.getValue(itemId).vv, d.dev)
            change(d, ItemState(itemId, vv, true, tick(d), null))
            prune(d)
            events.add(Event(itemId, DELETE, REMOVED, d.dev, vv))
        }

        fun create(d: Device) {
            val itemId = "item-${ids.size}"
            ids.add(itemId)
            d.states = d.states + (itemId to ItemState(itemId, mapOf(d.dev to 1L), false, null, seedItem(itemId, ids.size, tick(d))))
        }

        fun fold(d: Device, views: List<PeerView>) {
            if (views.isEmpty()) return
            val fieldOn = d.newRule && !d.suspect
            val outcome = if (fieldOn) {
                Engine.fold(d.states, views, null, FieldMergeInputs(SyncBases.candidates(d.store), d.dev)).outcome
            } else {
                oldFold(d.states, views)
            }
            for (s in outcome.upserts + outcome.deletes + outcome.copies) change(d, s)
            merged += outcome.merged.size
            copies += outcome.copies.size
            if (fieldOn) {
                for ((loc, remote) in outcome.conflicts + outcome.merged) { // R3
                    for (side in listOf(loc, remote)) if (!side.deleted) SyncBases.remember(d.store, side.itemId, side.item, side.vv, now())
                }
                prune(d)
            }
        }

        fun view(d: Device): PeerView = PeerView(d.dev, d.states.keys.sorted().map { d.states.getValue(it) })

        fun wifi(a: Device, b: Device) {
            val va = view(a)
            val vb = view(b)
            fold(a, listOf(vb))
            fold(b, listOf(va))
        }

        fun folder(d: Device) {
            val views = files.keys.sorted().filter { it != d.dev }.map { PeerView(it, files.getValue(it)) }
            fold(d, views)
            files[d.dev] = view(d).states
        }

        fun loseBases(d: Device) {
            for (id in d.store.ids.toList()) if (rng.nextDouble() < 0.5) d.store.map.remove(id)
        }

        fun restore(d: Device) {
            val snap = d.snapshot ?: return
            d.states = snap.first
            d.store = copyOf(snap.second)
            // Edits nobody holds any more were undone by the restore itself, not by sync.
            events = ArrayList(
                events.filter { e ->
                    active().any { o -> val s = o.states[e.itemId]; s != null && (s.vv[e.author] ?: 0L) >= e.vv.getValue(e.author) }
                },
            )
            files[d.dev] = view(d).states
            if (rng.nextDouble() < 0.5) {
                d.suspect = true
            } else {
                fold(d, active().filter { it !== d }.map { view(it) })
                files[d.dev] = view(d).states
            }
        }

        fun acknowledge(d: Device) {
            fold(d, active().filter { it !== d }.map { view(it) })
            d.suspect = false
            files[d.dev] = view(d).states
        }

        fun joinLate() {
            val d = late!!
            d.active = true
            for ((k, id) in ids.take(2).withIndex()) {
                if (rng.nextDouble() < 0.5) {
                    d.states = d.states + (id to ItemState(id, mapOf(d.dev to 1L), false, null, seedItem(id, k, 1500L + rng.nextInt(0, 10))))
                }
            }
        }

        fun step() {
            if (late != null && !late.active && rng.nextDouble() < 0.08) joinLate()
            val devs = active()
            val d = choice(devs)
            val roll = rng.nextDouble()
            when {
                d.suspect && roll < 0.46 -> if (rng.nextDouble() < 0.3) acknowledge(d)
                roll < 0.38 -> edit(d)
                roll < 0.43 -> delete(d)
                roll < 0.46 -> create(d)
                roll < 0.66 && devs.size > 1 -> wifi(d, choice(devs.filter { it !== d }))
                roll < 0.86 -> folder(d)
                roll < 0.91 -> loseBases(d)
                roll < 0.95 -> d.snapshot = d.states to copyOf(d.store)
                else -> restore(d)
            }
        }

        fun fullRound() {
            val devs = active()
            for (d in devs) folder(d)
            for (i in devs.indices) for (b in devs.drop(i + 1)) wifi(devs[i], b)
        }

        fun run(): Int {
            repeat(steps) { step() }
            if (late != null && !late.active) joinLate()
            for (d in devices) {
                d.skew = 0
                if (d.suspect) acknowledge(d)
            }
            for (rounds in 1..MAX_QUIET_ROUNDS) {
                fullRound()
                val prints = devices.map { it.states }
                if (prints.all { it == prints[0] }) {
                    fullRound() // no ping-pong: nothing moves any more
                    assertEquals(prints, devices.map { it.states }, "seed $seed: ping-pong")
                    return rounds
                }
            }
            fail("seed $seed: no convergence in $MAX_QUIET_ROUNDS quiet rounds")
        }

        fun checkNoSilentLoss() {
            val final = devices[0].states
            for (e in events) {
                if (e.value === REMOVED || e.unit in TWO_VALUED) continue
                val replaced = events.any { o ->
                    o.itemId == e.itemId && (o.unit == e.unit || o.unit == DELETE) && VersionVector.compare(o.vv, e.vv) == VersionVector.Relation.A
                }
                if (replaced) continue
                val holders = final.values.filter { !it.deleted }.map { ((it.item as JsonValue.Obj).fields.getValue("record") as JsonValue.Obj).fields }
                    .filter { it["username"] == JsonValue.Str("u-${e.itemId}") }
                assertTrue(holders.any { holds(it, e) }, "seed $seed: ${e.unit}=${e.value} by ${e.author} at ${e.vv} on ${e.itemId} lost")
            }
        }
    }

    private fun holds(record: Map<String, JsonValue>, e: Event): Boolean {
        fun sub(key: String) = (record[key] as? JsonValue.Obj)?.fields ?: emptyMap()
        val want: JsonValue = when (val v = e.value) {
            is String -> JsonValue.Str(v)
            is Boolean -> JsonValue.Bool(v)
            else -> error("value $v")
        }
        return when (e.unit[0]) {
            "tag" -> ((record["tags"] as? JsonValue.Arr)?.items ?: emptyList()).contains(JsonValue.Str(e.unit[1]))
            "field" -> ((record["custom_fields"] as? JsonValue.Arr)?.items ?: emptyList())
                .contains(JsonValue.Obj(mapOf("name" to JsonValue.Str(e.unit[1]), "value" to want)))
            "fill" -> sub("policy")["fill"] == want
            "ai" -> (sub("scope")["ai_agents"] ?: JsonValue.Bool(false)) == want
            "origin" -> sub("scope")["origin"] == want
            else -> record[e.unit[0]] == want
        }
    }

    private class Totals(val merged: Int, val copies: Int, val seeds: Int, val maxRounds: Int)

    private fun runSeeds(seeds: IntRange, steps: Int): Totals {
        var merged = 0
        var copies = 0
        var maxRounds = 0
        for (seed in seeds) {
            val sim = Sim(seed, steps)
            maxRounds = maxOf(maxRounds, sim.run())
            sim.checkNoSilentLoss()
            merged += sim.merged
            copies += sim.copies
        }
        return Totals(merged, copies, seeds.count(), maxRounds)
    }

    @Test fun randomDevicesConvergeWithoutSilentLoss() {
        val t = runSeeds(0 until FAST_RUNS, FAST_STEPS)
        assertTrue(t.merged > 0, "the runs do exercise field merge")
    }

    @Test fun randomDevicesConvergeWithoutSilentLossLongRun() {
        val seeds = System.getenv("LGK_FIELD_MERGE_FUZZ_SEEDS")?.toIntOrNull() ?: return
        val t = runSeeds(1000 until 1000 + seeds, FUZZ_STEPS)
        println("field merge fuzz: ${t.seeds} seeds x $FUZZ_STEPS steps: converged, no silent loss; merged=${t.merged} copies=${t.copies} max quiet rounds=${t.maxRounds}")
    }

    @Test fun theKeptOldRuleIsTodaysMergeWithoutBases() {
        for (seed in 0 until 30) {
            val sim = Sim(seed, 25)
            repeat(25) { sim.step() }
            val a = sim.devices[0]
            val b = sim.devices[1]
            assertEquals(Engine.merge(a.states, b.states.values.toList()), oldMerge(a.states, b.states.values.toList()), "seed $seed")
            val views = listOf(PeerView(b.dev, b.states.values.toList()))
            assertEquals(Engine.fold(a.states, views).outcome, oldFold(a.states, views), "seed $seed")
        }
    }

    @Test fun twoContentsUnderOneVectorMakeNoBase() {
        val baseA = seedItem("item-0", 0, 1500)
        val baseB = JsonValue.Obj(
            seedItem("item-0", 0, 1501).fields + (
                "record" to JsonValue.Obj(
                    (seedItem("item-0", 0, 1501).fields.getValue("record") as JsonValue.Obj).fields + ("notes" to JsonValue.Str("other content at the same vector")),
                )
                ),
        )
        fun withRec(w: JsonValue.Obj, vararg f: Pair<String, JsonValue>) =
            JsonValue.Obj(w.fields + ("record" to JsonValue.Obj((w.fields.getValue("record") as JsonValue.Obj).fields + f)))
        val loc = withRec(baseA, "label" to JsonValue.Str("L"))
        val rem = JsonValue.Obj(withRec(baseA, "password" to JsonValue.Str("R"), "updated_at" to JsonValue.Int(1600)).fields + ("updated_at" to JsonValue.Int(1600)))
        val meetVv = mapOf("dev0" to 1L, "dev1" to 1L)
        val out = Engine.merge(
            mapOf("item-0" to ItemState("item-0", mapOf("dev0" to 2L, "dev1" to 1L), false, null, loc)),
            listOf(ItemState("item-0", mapOf("dev0" to 1L, "dev1" to 2L), false, null, rem)),
            mapOf("item-0" to listOf(meetVv to baseA, meetVv to baseB)), "dev0",
        )
        assertTrue(out.merged.isEmpty())
        assertEquals(1, out.copies.size) // today's rule
    }

    private fun login(label: String, tags: List<String> = emptyList(), password: String = "p0", stamp: Long = 1500): JsonValue.Obj {
        val w = seedItem("item-0", 0, stamp)
        val r = (w.fields.getValue("record") as JsonValue.Obj).fields + mapOf(
            "label" to JsonValue.Str(label), "tags" to JsonValue.Arr(tags.map { JsonValue.Str(it) }), "password" to JsonValue.Str(password),
        )
        return JsonValue.Obj(w.fields + ("record" to JsonValue.Obj(r)))
    }

    private fun tags(s: ItemState): List<JsonValue> =
        (((s.item as JsonValue.Obj).fields.getValue("record") as JsonValue.Obj).fields["tags"] as JsonValue.Arr).items

    /**
     * Restored dev0 folds dev1 (no trace of its lost edit) then dev2 (holds it): the lost edit survives. Without the
     * fold's rolled-back guard the first merge bumps dev0 to 2, the counter of the lost edit dev2 holds, and dev2's
     * version then looks dominated and is dropped (the second half shows exactly that).
     */
    @Test fun aRolledBackDeviceNeverReusesAPublishedCounter() {
        val base = login("Site 0")
        val restored = ItemState("item-0", mapOf("dev0" to 1L, "dev1" to 4L, "dev2" to 1L), false, null, login("Mine", stamp = 1600))
        val fromDev1 = ItemState("item-0", mapOf("dev1" to 5L, "dev2" to 2L), false, null, login("Site 0", password = "new", stamp = 1700))
        val fromDev2 = ItemState("item-0", mapOf("dev0" to 2L, "dev1" to 4L, "dev2" to 2L), false, null, login("Mine", listOf("lost-edit"), stamp = 1800))
        val views = listOf(PeerView("dev1", listOf(fromDev1)), PeerView("dev2", listOf(fromDev2)))
        val bases = mapOf("item-0" to listOf(mapOf("dev1" to 4L, "dev2" to 1L) to (base as JsonValue?)))
        val outcome = Engine.fold(mapOf("item-0" to restored), views, null, FieldMergeInputs(bases, "dev0")).outcome
        val held = (outcome.upserts + outcome.copies).filter { !it.deleted }
        assertTrue(held.any { JsonValue.Str("lost-edit") in tags(it) })
        assertTrue(outcome.merged.isEmpty()) // today's rule for this id in this run
        assertEquals(emptySet(), Engine.rolledBackIds(mapOf("item-0" to fromDev2), views, "dev0"))
        assertEquals(setOf("item-0"), Engine.rolledBackIds(mapOf("item-0" to restored), views, "dev0"))

        // Negative control: the same two merges without the guard lose the edit.
        val first = Engine.merge(mapOf("item-0" to restored), listOf(fromDev1), bases, "dev0")
        val afterFirst = first.upserts.single()
        assertEquals(2L, afterFirst.vv["dev0"]) // the counter the lost edit already used
        val second = Engine.merge(mapOf("item-0" to afterFirst), listOf(fromDev2), bases, "dev0")
        val all = listOf(afterFirst) + second.upserts + second.copies
        assertTrue(all.none { JsonValue.Str("lost-edit") in tags(it) })
    }
}
