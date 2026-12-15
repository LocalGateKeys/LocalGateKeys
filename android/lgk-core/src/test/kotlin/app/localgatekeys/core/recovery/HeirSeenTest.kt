package app.localgatekeys.core.recovery

import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Ed25519
import app.localgatekeys.core.primitives.SystemRandomSource
import app.localgatekeys.core.support.MemoryFolder
import app.localgatekeys.core.support.Vectors
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The waiting period counts from the owner's first sight of a request (seen files, desktop `tests/test_heir_seen.py`),
 * and the shared vectors in tests/vectors/heir/seen_v1.json.
 */
class HeirSeenTest {
    private val v = HeirVectors.data
    private val sv: Map<String, JsonValue> =
        Vectors.json(File(Vectors.root, "heir/seen_v1.json").also { check(it.isFile) { "vector missing: $it" } }).obj().fields
    private val packages = v.getValue("packages").arr().map { it.str().toByteArray(Charsets.UTF_8) }
    private val planId = v.getValue("plan_id").str()
    private val seed = Vectors.hex(v.getValue("signing_seed").str())
    private val random = SystemRandomSource()
    private val requester = v.getValue("requester").obj().fields
    private val identity = RequesterIdentity(Vectors.hex(requester.getValue("signing_seed").str()), Vectors.hex(requester.getValue("box_key").str()))
    private val dir = "LocalGateKeys Emergency/$planId"
    private val day = HeirFlow.DAY
    private val now0 = v.getValue("created").long() + 100
    private val plan: HeirPlan = run {
        val r = LinkedHashMap((v.getValue("synced") as JsonValue.Obj).fields)
        r["denied"] = JsonValue.Arr(emptyList())
        Heir.parsePlan(JsonValue.Obj(r))
    }
    private val signer = plan.signer

    private fun request(f: HeirFolder, created: Long): String =
        HeirFlow.requestAccess(f, packages[0], identity, created, random).substringAfterLast("/request-").removeSuffix(HeirFlow.REQUEST_SUFFIX)

    private fun status(f: HeirFolder, now: Long) = HeirFlow.requestStatus(f, packages.take(2), identity, now)

    private fun seenPath(rid: String) = "$dir/seen-$rid${HeirFlow.SEEN_SUFFIX}"

    private var counter = 0

    private fun signedSeen(change: Map<String, JsonValue>, drop: String? = null, key: ByteArray = seed): ByteArray {
        val payload = LinkedHashMap<String, JsonValue>(
            mapOf(
                "kind" to JsonValue.Str(HeirFlow.SEEN_KIND), "plan_id" to JsonValue.Str(planId),
                "request_id" to JsonValue.Str(""), "first_seen" to JsonValue.Int(now0),
            ),
        )
        payload.putAll(change)
        if (drop != null) payload.remove(drop)
        counter++
        return Envelope.seal(Heir.FORMAT, Heir.VERSION, "00000000-0000-4000-8000-%012x".format(counter), "", payload, key)
    }

    // ---- the requester --------------------------------------------------------------------

    @Test fun a_backdated_request_waits_from_the_owners_first_sight() {
        val folder = MemoryFolder()
        val f = HeirFolder(folder)
        val rid = request(f, now0)
        assertEquals("no-backup", status(f, now0 + 8 * day).state) // today's rule without a seen file
        val pending = HeirFlow.pendingFor(plan, f, now0 + 5 * day, random)
        assertEquals(7, pending.requests.single().daysLeft)
        assertTrue(pending.seenChanged)
        assertEquals(mapOf(rid to now0 + 5 * day), pending.seen)
        assertEquals(rid to now0 + 5 * day, HeirFlow.readSeen(folder.files[seenPath(rid)], signer, planId))
        val s = status(f, now0 + 8 * day)
        assertEquals("waiting" to 4, s.state to s.daysLeft)
        assertEquals("waiting", refusal { HeirFlow.recoverEntropy(f, packages.take(2), identity, now0 + 8 * day) })
        assertEquals("no-backup", status(f, now0 + 12 * day).state)
    }

    private fun refusal(block: () -> Unit): String {
        try {
            block()
        } catch (e: HeirFlowException) {
            return e.reason
        }
        throw AssertionError("expected a refusal")
    }

    @Test fun a_folder_without_seen_files_behaves_as_before() {
        val folder = MemoryFolder()
        val f = HeirFolder(folder)
        request(f, now0 + day)
        assertEquals(6, status(f, now0 + 2 * day).daysLeft)
        assertEquals("no-backup", status(f, now0 + 8 * day).state)
        assertTrue(folder.files.keys.none { it.contains("/seen-") })
    }

    @Test fun the_earliest_valid_seen_file_wins_on_the_requester_side() {
        val folder = MemoryFolder()
        val f = HeirFolder(folder)
        val rid = request(f, now0)
        val first = HeirFlow.pendingFor(plan, f, now0 + 5 * day, random)
        val copy = "$dir/seen-$rid (1)${HeirFlow.SEEN_SUFFIX}"
        folder.files[copy] = signedSeen(mapOf("request_id" to JsonValue.Str(rid), "first_seen" to JsonValue.Int(now0 + 2 * day)))
        assertEquals(1, status(f, now0 + 8 * day).daysLeft)
        // The owner adopts the earlier sight (another of its devices) and writes it under the request's own name.
        val again = HeirFlow.pendingFor(plan, f, now0 + 8 * day, random, first.seen)
        assertEquals(1, again.requests.single().daysLeft)
        assertEquals(now0 + 2 * day, again.seen[rid])
        folder.files.remove(copy)
        assertEquals(1, status(f, now0 + 8 * day).daysLeft)
    }

    @Test fun invalid_seen_files_are_ignored() {
        val early = JsonValue.Int(now0 + day)
        val cases = mapOf<String, (String) -> ByteArray>(
            "other-key" to { rid -> signedSeen(mapOf("request_id" to JsonValue.Str(rid), "first_seen" to early), key = ByteArray(32) { 7 }) },
            "other-plan" to { rid -> signedSeen(mapOf("request_id" to JsonValue.Str(rid), "first_seen" to early, "plan_id" to JsonValue.Str("00000000-0000-4000-8000-000000000001"))) },
            "other-request" to { _ -> signedSeen(mapOf("request_id" to JsonValue.Str("00000000-0000-4000-8000-000000000002"), "first_seen" to early)) },
            "extra-field" to { rid -> signedSeen(mapOf("request_id" to JsonValue.Str(rid), "first_seen" to early, "created" to early)) },
            "missing-field" to { rid -> signedSeen(mapOf("request_id" to JsonValue.Str(rid)), drop = "first_seen") },
            "oversized" to { rid ->
                val good = signedSeen(mapOf("request_id" to JsonValue.Str(rid), "first_seen" to early))
                good.copyOf(good.size - 1) + ByteArray(HeirFlow.MAX_FILE + 1) { ' '.code.toByte() } + good.copyOfRange(good.size - 1, good.size)
            },
            "string-time" to { rid -> signedSeen(mapOf("request_id" to JsonValue.Str(rid), "first_seen" to JsonValue.Str("${now0 + day}"))) },
            "float-time" to { rid -> signedSeen(mapOf("request_id" to JsonValue.Str(rid), "first_seen" to JsonValue.Float((now0 + day).toDouble() + 0.5))) },
            "bool-time" to { rid -> signedSeen(mapOf("request_id" to JsonValue.Str(rid), "first_seen" to JsonValue.Bool(true))) },
            "negative-time" to { rid -> signedSeen(mapOf("request_id" to JsonValue.Str(rid), "first_seen" to JsonValue.Int(-1))) },
            "deny-kind" to { rid -> signedSeen(mapOf("request_id" to JsonValue.Str(rid), "first_seen" to early, "kind" to JsonValue.Str(HeirFlow.DENY_KIND))) },
        )
        for ((name, make) in cases) {
            val folder = MemoryFolder()
            val f = HeirFolder(folder)
            val rid = request(f, now0)
            val first = HeirFlow.pendingFor(plan, f, now0 + 5 * day, random)
            folder.files["$dir/seen-$rid (1)${HeirFlow.SEEN_SUFFIX}"] = make(rid)
            assertEquals(4, status(f, now0 + 8 * day).daysLeft, name)
            val again = HeirFlow.pendingFor(plan, f, now0 + 8 * day, random, first.seen)
            assertEquals(4, again.requests.single().daysLeft, name)
            assertEquals(now0 + 5 * day, again.seen[rid], name)
        }
    }

    // ---- the owner ------------------------------------------------------------------------

    @Test fun the_remembered_sight_never_moves_and_the_list_uses_it() {
        val folder = MemoryFolder()
        val f = HeirFolder(folder)
        val rid = request(f, now0)
        val first = HeirFlow.pendingFor(plan, f, now0 + 5 * day, random)
        // Kept as the app keeps it (a slot), read back as after a restart.
        val stored = Heir.parseSeen(Heir.seenRecord(planId, Heir.mergeSeen(emptyMap(), first.seen)), planId)
        assertEquals(mapOf(rid to now0 + 5 * day), stored)
        val again = HeirFlow.pendingFor(plan, f, now0 + 6 * day, random, stored)
        assertEquals(6, again.requests.single().daysLeft)
        assertEquals(false, again.seenChanged)
        // A later seen file in the folder does not move it.
        folder.files[seenPath(rid)] = signedSeen(mapOf("request_id" to JsonValue.Str(rid), "first_seen" to JsonValue.Int(now0 + 6 * day)))
        val third = HeirFlow.pendingFor(plan, f, now0 + 7 * day, random, stored)
        assertEquals(5, third.requests.single().daysLeft)
        assertEquals(now0 + 5 * day, third.seen[rid])
        // A later time handed in never replaces an earlier stored one.
        assertEquals(mapOf(rid to now0 + 5 * day), Heir.mergeSeen(stored, mapOf(rid to now0 + 9 * day)))
    }

    @Test fun a_deleted_seen_file_is_written_again_with_the_same_time() {
        val folder = MemoryFolder()
        val f = HeirFolder(folder)
        val rid = request(f, now0)
        val first = HeirFlow.pendingFor(plan, f, now0 + 5 * day, random)
        folder.files.remove(seenPath(rid))
        assertEquals("no-backup", status(f, now0 + 8 * day).state) // gone: its own time again
        HeirFlow.pendingFor(plan, f, now0 + 7 * day, random, first.seen)
        assertEquals(rid to now0 + 5 * day, HeirFlow.readSeen(folder.files[seenPath(rid)], signer, planId))
        assertEquals(4, status(f, now0 + 8 * day).daysLeft)
    }

    @Test fun deny_still_wins_and_grant_now_still_skips_the_wait() {
        val folder = MemoryFolder()
        val f = HeirFolder(folder)
        val rid = request(f, now0)
        HeirFlow.pendingFor(plan, f, now0 + 5 * day, random)
        HeirFlow.grantNow(plan, f, rid, v.getValue("phrase").str(), now0 + 5 * day, random)
        val granted = status(f, now0 + 5 * day)
        assertTrue(granted.granted)
        assertEquals("no-backup", granted.state) // no wait; the backup rule is unchanged
        HeirFlow.deny(plan, f, rid, now0 + 5 * day, random)
        assertEquals("denied", status(f, now0 + 30 * day).state)
        assertTrue(HeirFlow.pendingFor(plan, f, now0 + 30 * day, random).requests.isEmpty())
        assertTrue(folder.files.containsKey(seenPath(rid)))
    }

    @Test fun entries_go_once_the_request_is_gone_and_the_list_is_bounded() {
        val folder = MemoryFolder()
        val f = HeirFolder(folder)
        val rid = request(f, now0)
        val first = HeirFlow.pendingFor(plan, f, now0 + day, random)
        folder.files.remove("$dir/request-$rid${HeirFlow.REQUEST_SUFFIX}")
        val after = HeirFlow.pendingFor(plan, f, now0 + 2 * day, random, first.seen)
        assertTrue(after.seenChanged)
        assertTrue(after.seen.isEmpty())
        val many = (0 until Heir.SEEN_LIMIT + 3).associate { "00000000-0000-4000-8000-%012x".format(it) to now0 + it }
        val merged = Heir.mergeSeen(emptyMap(), many)
        assertEquals(Heir.SEEN_LIMIT, merged.size)
        assertEquals(many.keys.toList().takeLast(Heir.SEEN_LIMIT), merged.keys.toList())
    }

    @Test fun a_damaged_or_other_plans_record_reads_as_empty() {
        val rid = "00000000-0000-4000-8000-000000000003"
        val good = Heir.seenRecord(planId, mapOf(rid to now0))
        assertEquals(mapOf(rid to now0), Heir.parseSeen(good, planId))
        assertTrue(Heir.parseSeen(good, "00000000-0000-4000-8000-000000000004").isEmpty())
        fun edit(f: (MutableMap<String, JsonValue>) -> Unit) = JsonValue.Obj(LinkedHashMap(good.fields).also(f))
        val bad = listOf(
            edit { it["extra"] = JsonValue.Int(1) },
            edit { it["version"] = JsonValue.Int(2) },
            edit { it["seen"] = JsonValue.Arr(listOf(JsonValue.Obj(mapOf("request_id" to JsonValue.Str("x"), "first_seen" to JsonValue.Int(1))))) },
            edit { it["seen"] = JsonValue.Arr(listOf(JsonValue.Obj(mapOf("request_id" to JsonValue.Str(rid), "first_seen" to JsonValue.Bool(true))))) },
            edit { it["seen"] = JsonValue.Arr(listOf(JsonValue.Obj(mapOf("request_id" to JsonValue.Str(rid))))) },
            JsonValue.Arr(emptyList()),
            null,
        )
        for (b in bad) assertTrue(Heir.parseSeen(b, planId).isEmpty(), "$b")
    }

    @Test fun seen_files_are_heir_files() {
        assertTrue(HeirFlow.isHeirFile("seen-6e2f0b4d-8c3a-4d91-be52-3b7f9a1c0d48.lgkheirseen"))
    }

    // ---- the shared vectors ---------------------------------------------------------------

    @Test fun the_seen_file_is_remade_byte_for_byte() {
        val seen = sv.getValue("seen").obj().fields
        val data = HeirFlow.seenBytes(plan, sv.getValue("request").obj().fields.getValue("id").str(),
            seen.getValue("first_seen").long(), seen.getValue("id").str())
        assertContentEquals(seen.getValue("data").str().toByteArray(Charsets.UTF_8), data)
        assertEquals(sv.getValue("signer").str(), Envelope.b64e(Ed25519.publicKey(seed)))
    }

    @Test fun the_seen_vectors_read_as_the_desktop_reads_them() {
        val vectorSigner = Envelope.b64d(sv.getValue("signer"), 32)
        val vectorPlan = sv.getValue("plan_id").str()
        for (case in sv.getValue("cases").arr().map { it.obj().fields }) {
            val name = case.getValue("name").str()
            val found = HeirFlow.readSeen(case.getValue("data").str().toByteArray(Charsets.UTF_8), vectorSigner, vectorPlan)
            if (case.getValue("valid") == JsonValue.Bool(true)) {
                assertEquals(case.getValue("request_id").str() to case.getValue("first_seen").long(), assertNotNull(found, name), name)
            } else {
                assertNull(found, name)
            }
        }
        val r = sv.getValue("request").obj().fields
        assertEquals(sv.getValue("effective_start").long(), HeirFlow.waitStart(r.getValue("created").long(), sv.getValue("earliest_first_seen").long()))
        for (expected in sv.getValue("status").arr().map { it.obj().fields }) {
            val folder = MemoryFolder()
            folder.files["$dir/${r.getValue("file").str()}"] = v.getValue("request").obj().fields.getValue("data").str().toByteArray(Charsets.UTF_8)
            if (expected.getValue("with_seen") == JsonValue.Bool(true)) {
                for (case in sv.getValue("cases").arr().map { it.obj().fields }) {
                    folder.files["$dir/${case.getValue("file").str()}"] = case.getValue("data").str().toByteArray(Charsets.UTF_8)
                }
            }
            val s = HeirFlow.requestStatus(HeirFolder(folder), packages.take(2), identity, expected.getValue("now").long())
            assertEquals(expected.getValue("state").str() to expected.getValue("days_left").long().toInt(), s.state to s.daysLeft, "$expected")
        }
    }
}
