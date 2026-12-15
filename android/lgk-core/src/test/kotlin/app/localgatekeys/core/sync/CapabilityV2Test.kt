package app.localgatekeys.core.sync

import app.localgatekeys.core.group.GroupKey
import app.localgatekeys.core.group.ViewFile
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.support.DetRand
import app.localgatekeys.core.support.FixedClock
import app.localgatekeys.core.support.MemoryFolder
import app.localgatekeys.core.support.MemoryStore
import app.localgatekeys.core.support.MergeVectors.arr
import app.localgatekeys.core.support.MergeVectors.obj
import app.localgatekeys.core.support.MergeVectors.str
import app.localgatekeys.core.support.SyncFixtures
import app.localgatekeys.core.support.SyncFixtures.INSTALL
import app.localgatekeys.core.support.SyncFixtures.T0
import app.localgatekeys.core.support.SyncFixtures.devPath
import app.localgatekeys.core.support.Vectors
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Second-kind capability files and the per-group pin (desktop `tests/test_capability_v2.py`), against
 * `tests/vectors/sync/attachments/capability_v2.json` from `scripts/make_sync_vectors.py`.
 */
class CapabilityV2Test {
    private val tmp: File = Files.createTempDirectory("lgk-cap2").toFile()

    // Pins are switched off in the shipped code for now ([CapabilityPins.enabled]); these tests run them on.
    @BeforeTest fun pinsOn() {
        CapabilityPins.enabled = true
    }

    @AfterTest fun cleanup() {
        CapabilityPins.enabled = false
        tmp.deleteRecursively()
    }

    @Test fun pins_are_off_in_the_shipped_code() {
        CapabilityPins.enabled = false
        var stored: ByteArray? = null
        val store = object : CapabilityPinStore {
            override fun read(): ByteArray? = stored
            override fun write(data: ByteArray) {
                stored = data
            }
        }
        assertFalse(CapabilityPins.add(store, SyncFixtures.GROUP_ID, "dev-1", setOf("documents")))
        assertNull(stored, "nothing is stored while pins are off")
        CapabilityPins.enabled = true
        assertTrue(CapabilityPins.add(store, SyncFixtures.GROUP_ID, "dev-1", setOf("documents")))
        CapabilityPins.enabled = false
        assertEquals(emptySet(), CapabilityPins.load(store, SyncFixtures.GROUP_ID, "dev-1"), "a stored pin is not read while off")
    }

    private val gk1: GroupKey = SyncFixtures.epochKey("1")
    private val doc = obj(Vectors.json(Vectors.sync("attachments/capability_v2.json")))

    private fun int(v: JsonValue?): Long = (v as JsonValue.Int).v

    private fun bool(v: JsonValue?): Boolean = (v as JsonValue.Bool).v

    private fun feature(name: String): FeatureCapability.Feature =
        FeatureCapability.Feature.values().single { (it.pinName ?: "heir") == name }

    // ---- the shared vector ----

    @Test fun constants_match_the_vector() {
        assertEquals(int(doc["reserved_counter_min"]), FeatureCapability.RESERVED_COUNTER_MIN)
        val features = obj(doc["features"])
        assertEquals(FeatureCapability.Feature.values().map { it.pinName ?: "heir" }.toSet(), features.keys)
        for ((name, spec) in features) {
            val f = feature(name)
            val s = obj(spec)
            assertEquals(str(s["v1_suffix"]), f.suffix, name)
            assertEquals(str(s["v1_sig_suffix"]), f.signatureSuffix, name)
            assertEquals(int(s["v1_counter"]), f.counter, name)
            assertEquals(str(s["v2_suffix"]), f.v2Suffix, name)
            assertEquals(str(s["v2_sig_suffix"]), f.v2SignatureSuffix, name)
            assertEquals((s["v2_counter"] as? JsonValue.Int)?.v, f.v2Counter, name)
            f.v2Counter?.let { assertTrue(it >= FeatureCapability.RESERVED_COUNTER_MIN, name) }
        }
        assertEquals(CapabilityPins.FEATURES, setOf("documents", "collections", "icons"))
    }

    @Test fun every_vector_case_verifies_as_expected() {
        val gk = GroupKey(str(doc["group_id"])!!, int(doc["epoch"]), Vectors.hex(str(doc["group_key_hex"])!!))
        val devices = obj(doc["devices"])
        val files = obj(doc["files"])
        val cases = Vectors.nonEmpty("capability_v2 cases", arr(doc["cases"]))
        for (c in cases.map { obj(it) }) {
            val name = str(c["name"])!!
            val file = obj(files[str(c["file"])!!])
            val raw = Base64Std.decodeStrict(str(file["file_b64"])!!)
            val sig = Base64Std.decodeStrict(str(file["sig_b64"])!!)
            val deviceId = str(obj(devices[str(c["device"])!!])["device_id"])!!
            val signer = str(obj(devices[str(c["signer"])!!])["signer_b64"])!!
            val f = feature(str(c["feature"])!!)
            val got = when (str(c["kind"])) {
                "v1" -> FeatureCapability.verify(raw, sig, gk, deviceId, signer, f)
                "v2" -> FeatureCapability.verifyV2(raw, sig, gk, deviceId, signer, f)
                else -> error("kind")
            }
            assertEquals(bool(c["valid"]), got, name)
        }
        // The same bytes through the folder reader, under the file names the case names.
        for (c in cases.map { obj(it) }) {
            val file = obj(files[str(c["file"])!!])
            val deviceId = str(obj(devices[str(c["device"])!!])["device_id"])!!
            val signer = str(obj(devices[str(c["signer"])!!])["signer_b64"])!!
            val f = feature(str(c["feature"])!!)
            val v2 = str(c["kind"]) == "v2"
            val folder = MemoryFolder()
            val path = if (v2) FolderLayout.capabilityV2File(deviceId, f) else FolderLayout.capabilityFile(deviceId, f)
            val sigPath = if (v2) FolderLayout.capabilityV2SignatureFile(deviceId, f) else FolderLayout.capabilitySignatureFile(deviceId, f)
            if (path == null || sigPath == null) {
                assertFalse(bool(c["valid"]), str(c["name"]))
                continue
            }
            folder.files[path] = Base64Std.decodeStrict(str(file["file_b64"])!!)
            folder.files[sigPath] = Base64Std.decodeStrict(str(file["sig_b64"])!!)
            val fs = FolderSync(folder, INSTALL)
            val got = if (v2) fs.folderCapableV2(gk, deviceId, signer, f) else fs.folderCapable(gk, deviceId, signer, f)
            assertEquals(bool(c["valid"]), got, str(c["name"]))
        }
    }

    // ---- folder files ----

    private fun write(folder: MemoryFolder, who: String, f: FeatureCapability.Feature, v2: Boolean) {
        val identity = SyncFixtures.identity(who)
        val id = identity.deviceId
        val (raw, sig) = if (v2) {
            FeatureCapability.encodeV2(gk1, identity, f, FixedClock(T0), DetRand("v2|$who|$f"))
        } else {
            FeatureCapability.encode(gk1, identity, f, FixedClock(T0), DetRand("v1|$who|$f"))
        }
        folder.files[(if (v2) FolderLayout.capabilityV2File(id, f) else FolderLayout.capabilityFile(id, f))!!] = raw
        folder.files[(if (v2) FolderLayout.capabilityV2SignatureFile(id, f) else FolderLayout.capabilitySignatureFile(id, f))!!] = sig
    }

    private fun removeV2(folder: MemoryFolder, who: String, f: FeatureCapability.Feature) {
        val id = SyncFixtures.identity(who).deviceId
        folder.files.remove(FolderLayout.capabilityV2File(id, f)!!)
        folder.files.remove(FolderLayout.capabilityV2SignatureFile(id, f)!!)
    }

    private fun signerOf(who: String): String = Base64Std.encode(SyncFixtures.identity(who).signingPublicKey)

    @Test fun the_window_and_pin_tables() {
        val a = SyncFixtures.identity("A").deviceId
        val docs = FeatureCapability.Feature.DOCUMENTS
        for (row in Vectors.nonEmpty("window", arr(doc["window"])).map { obj(it) }) {
            val folder = MemoryFolder()
            if (bool(row["v1"])) write(folder, "A", docs, v2 = false)
            if (bool(row["v2"])) write(folder, "A", docs, v2 = true)
            val pinned = if (bool(row["pinned"])) setOf("documents") else emptySet()
            val (capable, allV2) = FolderSync(folder, INSTALL).groupCapable(gk1, listOf(a), mapOf(a to signerOf("A")), docs, pinned)
            assertEquals(bool(row["capable"]), capable, row.toString())
            assertEquals(bool(row["v2"]), allV2, row.toString())
        }
        for (row in Vectors.nonEmpty("pin", arr(doc["pin"])).map { obj(it) }) {
            val folder = MemoryFolder()
            val others = arr(row["others"]).map { str(it)!! }
            val names = listOf("A", "B", "C").take(others.size)
            for ((who, kind) in names.zip(others)) {
                if (kind == "v1") write(folder, who, docs, v2 = false)
                if (kind == "v2") write(folder, who, docs, v2 = true)
            }
            val ids = names.map { SyncFixtures.identity(it).deviceId }
            val signers = names.associate { SyncFixtures.identity(it).deviceId to signerOf(it) }
            val allV2 = FolderSync(folder, INSTALL).groupCapable(gk1, ids, signers, docs, emptySet()).second
            assertEquals(bool(row["pin"]), ids.isNotEmpty() && allV2, row.toString())
        }
    }

    @Test fun files_copied_in_the_folder_never_count_as_another_kind_feature_or_device() {
        val folder = MemoryFolder()
        val a = SyncFixtures.identity("A").deviceId
        val b = SyncFixtures.identity("B").deviceId
        val fs = FolderSync(folder, INSTALL)
        val docs = FeatureCapability.Feature.DOCUMENTS
        val cols = FeatureCapability.Feature.COLLECTIONS
        fun copy(from: String, fromSig: String, to: String, toSig: String) {
            folder.files[to] = folder.files.getValue(from)
            folder.files[toSig] = folder.files.getValue(fromSig)
        }
        // Documents second kind under the collections second-kind name, and under the first-kind name.
        write(folder, "A", docs, v2 = true)
        assertTrue(fs.folderCapableV2(gk1, a, signerOf("A"), docs))
        copy(FolderLayout.capabilityV2File(a, docs)!!, FolderLayout.capabilityV2SignatureFile(a, docs)!!,
            FolderLayout.capabilityV2File(a, cols)!!, FolderLayout.capabilityV2SignatureFile(a, cols)!!)
        assertFalse(fs.folderCapableV2(gk1, a, signerOf("A"), cols))
        copy(FolderLayout.capabilityV2File(a, docs)!!, FolderLayout.capabilityV2SignatureFile(a, docs)!!,
            FolderLayout.capabilityFile(a, docs)!!, FolderLayout.capabilitySignatureFile(a, docs)!!)
        assertFalse(fs.folderCapable(gk1, a, signerOf("A"), docs))
        assertFalse(fs.folderCapable(gk1, a, signerOf("A"), heir = true))
        // A's file under B's name, with either key.
        copy(FolderLayout.capabilityV2File(a, docs)!!, FolderLayout.capabilityV2SignatureFile(a, docs)!!,
            FolderLayout.capabilityV2File(b, docs)!!, FolderLayout.capabilityV2SignatureFile(b, docs)!!)
        assertFalse(fs.folderCapableV2(gk1, b, signerOf("B"), docs))
        assertFalse(fs.folderCapableV2(gk1, b, signerOf("A"), docs))
        // A first-kind file, a heartbeat and a zero-record view under the second-kind name.
        val hb = ViewFile.encode(gk1, a, 0, emptyList(), FixedClock(T0), DetRand("hb"))
        for (raw in listOf(hb, ViewFile.encode(gk1, a, 7, emptyList(), FixedClock(T0), DetRand("v7")))) {
            folder.files[FolderLayout.capabilityV2File(a, docs)!!] = raw
            folder.files[FolderLayout.capabilityV2SignatureFile(a, docs)!!] =
                app.localgatekeys.core.group.ViewSignature.sign(raw, ViewFile.decodeHeader(raw), SyncFixtures.identity("A"))
            assertFalse(fs.folderCapableV2(gk1, a, signerOf("A"), docs))
        }
        write(folder, "A", docs, v2 = false)
        copy(FolderLayout.capabilityFile(a, docs)!!, FolderLayout.capabilitySignatureFile(a, docs)!!,
            FolderLayout.capabilityV2File(a, docs)!!, FolderLayout.capabilityV2SignatureFile(a, docs)!!)
        assertFalse(fs.folderCapableV2(gk1, a, signerOf("A"), docs))
        // Heir has no second kind.
        assertNull(FolderLayout.capabilityV2File(a, FeatureCapability.Feature.HEIR))
        assertFalse(fs.folderCapableV2(gk1, a, signerOf("A"), FeatureCapability.Feature.HEIR))
    }

    @Test fun writers_refuse_the_reserved_counters() {
        FeatureCapability.requireUnreserved(FeatureCapability.RESERVED_COUNTER_MIN - 1)
        for (c in listOf(FeatureCapability.RESERVED_COUNTER_MIN, (1L shl 53) - 4, (1L shl 53) - 2, (1L shl 53) - 1)) {
            assertFailsWith<IllegalStateException> { FeatureCapability.requireUnreserved(c) }
        }
    }

    // ---- a phone in a group ----

    private class Pins : CapabilityPinStore {
        var data: ByteArray? = null
        override fun read(): ByteArray? = data
        override fun write(data: ByteArray) {
            this.data = data.copyOf()
        }
    }

    private val docId = "7a1c2d3e-4b5a-4c6d-8e7f-90a1b2c3d4e5"
    private val attId = "6f1c2d3e-4b5a-4c6d-8e7f-90a1b2c3d4e5"
    private val sealed = AttachmentRef.seal(attId, "scan.pdf", "application/pdf", ByteArray(32) { it.toByte() }, "synthetic scan\n".toByteArray())

    private fun documentWrapper(): JsonValue {
        val r = sealed.first
        val record = JsonValue.Obj(
            mapOf(
                "id" to JsonValue.Str(docId), "kind" to JsonValue.Str("document"), "title" to JsonValue.Str("Scan"),
                "created_at" to JsonValue.Int(T0), "updated_at" to JsonValue.Int(T0), "favorite" to JsonValue.Bool(false),
                "tags" to JsonValue.Arr(emptyList()),
                "payload" to JsonValue.Obj(
                    mapOf(
                        "attachment_id" to JsonValue.Str(r.attachmentId), "description" to JsonValue.Str(""),
                        "template_id" to JsonValue.Null,
                    ),
                ),
            ),
        )
        return JsonValue.Obj(
            mapOf(
                "ns" to JsonValue.Str("item"), "schema" to JsonValue.Int(1), "updated_at" to JsonValue.Int(T0),
                "record" to record, "attachment" to r.toJson(),
            ),
        )
    }

    private inner class Phone {
        val folder: MemoryFolder = SyncFixtures.seededFolder(signed = true)
        val store = MemoryStore()
        val vault = DirectoryAttachmentVault(File(tmp, "phone"))
        val pins = Pins()
        private var runs = 0
        val id: String get() = store.snapshot.sync!!.deviceId

        /** A new instance each time, as after an app restart: only [pins] carries the pin over. */
        fun fs() = FolderSync(folder, INSTALL, attachments = vault, collections = true, capabilityPins = pins)

        fun run(): RunReport = fs().runOnce(store, DetRand("cap2|run|$runs"), FixedClock(T0 + 1100 + 10L * runs++))

        fun pinned(): Set<String> = CapabilityPins.load(pins, SyncFixtures.GROUP_ID, id)

        fun published(): List<String> = ViewFile.decode(folder.files.getValue(devPath(id)), gk1, id).second.map { it.itemId }

        fun addDocument() {
            vault.store(sealed.first, sealed.second)
            val snap = store.snapshot
            store.snapshot = snap.copy(records = snap.records + (docId to documentWrapper()))
        }

        init {
            FolderSync(folder, INSTALL, attachments = vault, collections = true, capabilityPins = pins)
                .join(store, "Pixel", DetRand("cap2|join"), FixedClock(T0 + 1000)) { SyncFixtures.pwKey("1") }
            assertNotNull(store.snapshot.sync)
        }
    }

    private val seeded = listOf("A", "B", "C")

    @Test fun the_phone_writes_both_kinds_and_pins_once_every_other_member_has_the_second() {
        val p = Phone()
        p.run()
        val own = Base64Std.encode(p.store.snapshot.sync!!.identity.signingPublicKey)
        for (f in listOf(FeatureCapability.Feature.DOCUMENTS, FeatureCapability.Feature.COLLECTIONS)) {
            assertTrue(p.fs().folderCapable(gk1, p.id, own, f), "$f first kind")
            assertTrue(p.fs().folderCapableV2(gk1, p.id, own, f), "$f second kind")
        }
        assertNull(FolderLayout.capabilityV2File(p.id, FeatureCapability.Feature.ICONS)?.let { p.folder.files[it] }, "icons off")
        p.addDocument()
        for (who in seeded) {
            write(p.folder, who, FeatureCapability.Feature.DOCUMENTS, v2 = false)
            write(p.folder, who, FeatureCapability.Feature.COLLECTIONS, v2 = false)
        }
        p.run()
        assertTrue(docId in p.published(), "first-kind files count while the window is open")
        assertEquals(emptySet(), p.pinned())
        write(p.folder, "A", FeatureCapability.Feature.DOCUMENTS, v2 = true)
        write(p.folder, "B", FeatureCapability.Feature.DOCUMENTS, v2 = true)
        p.run()
        assertEquals(emptySet(), p.pinned(), "C has only the first kind")
        assertNull(p.pins.data)
        write(p.folder, "C", FeatureCapability.Feature.DOCUMENTS, v2 = true)
        p.run()
        assertEquals(setOf("documents"), p.pinned(), "every other member has the second kind; collections stay open")
        assertTrue(docId in p.published())

        // The pin survives a restart (a new instance each run): C going back to the first kind only drops documents.
        removeV2(p.folder, "C", FeatureCapability.Feature.DOCUMENTS)
        p.run()
        assertEquals(setOf("documents"), p.pinned())
        assertFalse(docId in p.published(), "a member with only a first-kind file no longer counts")
        val state = p.store.snapshot.sync!!
        val others = seeded.map { SyncFixtures.identity(it).deviceId }
        assertTrue(p.fs().groupCapable(gk1, others, state.viewSigners, FeatureCapability.Feature.COLLECTIONS, p.pinned()).first,
            "the other features keep their window")
        assertNotNull(p.store.snapshot.records[docId], "the item is kept on the phone")

        // A damaged pin reopens the window; nothing is pinned again until every other member has the second kind.
        p.pins.data = "{\"version\":1,\"pins\":".toByteArray()
        p.run()
        assertTrue(docId in p.published())
        assertEquals(emptySet(), p.pinned())
        p.pins.data = null
        p.run()
        assertNull(p.pins.data, "a lost pin is not set again while C has only the first kind")
        write(p.folder, "C", FeatureCapability.Feature.DOCUMENTS, v2 = true)
        p.run()
        assertEquals(setOf("documents"), p.pinned())
    }

    @Test fun a_group_with_one_older_member_never_pins() {
        val p = Phone()
        p.addDocument()
        for (who in seeded) {
            write(p.folder, who, FeatureCapability.Feature.DOCUMENTS, v2 = false)
            write(p.folder, who, FeatureCapability.Feature.COLLECTIONS, v2 = false)
        }
        for (who in listOf("A", "B")) {
            write(p.folder, who, FeatureCapability.Feature.DOCUMENTS, v2 = true)
            write(p.folder, who, FeatureCapability.Feature.COLLECTIONS, v2 = true)
        }
        repeat(3) { p.run() }
        assertNull(p.pins.data, "nothing pinned while C writes only the first kind")
        assertTrue(docId in p.published(), "today's behaviour: the first-kind file counts")
    }

    @Test fun without_a_pin_store_first_kind_files_always_count() {
        val p = Phone()
        p.addDocument()
        for (who in seeded) {
            write(p.folder, who, FeatureCapability.Feature.DOCUMENTS, v2 = false)
            write(p.folder, who, FeatureCapability.Feature.DOCUMENTS, v2 = true)
        }
        val fs = FolderSync(p.folder, INSTALL, attachments = p.vault, collections = true)
        fs.runOnce(p.store, DetRand("nopin|1"), FixedClock(T0 + 1500))
        removeV2(p.folder, "C", FeatureCapability.Feature.DOCUMENTS)
        fs.runOnce(p.store, DetRand("nopin|2"), FixedClock(T0 + 1600))
        assertTrue(docId in p.published())
    }

    @Test fun a_run_never_reserves_a_counter_in_the_reserved_range() {
        val p = Phone()
        p.run()
        fun bump(id: String) {
            val snap = p.store.snapshot
            p.store.snapshot = snap.copy(records = snap.records + (id to CollectionCatalogTest.item(id)))
        }
        val s = p.store.snapshot
        p.store.snapshot = s.copy(sync = s.sync!!.copy(ownCounter = FeatureCapability.RESERVED_COUNTER_MIN - 2))
        bump("0d0d0d0d-0000-4000-8000-000000000001")
        var r = p.run()
        assertFalse(r.issues.any { it.kind == "counter-exhausted" }, r.issues.toString())
        val last = FeatureCapability.RESERVED_COUNTER_MIN - 1
        assertEquals(last, ViewFile.decodeHeader(p.folder.files.getValue(devPath(p.id))).counter)
        bump("0d0d0d0d-0000-4000-8000-000000000002")
        r = p.run()
        assertTrue(r.issues.any { it.kind == "counter-exhausted" }, r.issues.toString())
        assertEquals(last, ViewFile.decodeHeader(p.folder.files.getValue(devPath(p.id))).counter, "no view at a reserved counter")
        assertTrue(p.store.snapshot.sync!!.ownCounter < FeatureCapability.RESERVED_COUNTER_MIN)
    }
}
