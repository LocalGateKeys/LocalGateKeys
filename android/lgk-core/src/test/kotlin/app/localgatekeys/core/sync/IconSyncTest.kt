package app.localgatekeys.core.sync

import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.engine.PeerView
import app.localgatekeys.core.group.GroupKey
import app.localgatekeys.core.group.ViewFile
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.support.DetRand
import app.localgatekeys.core.support.FixedClock
import app.localgatekeys.core.support.MemoryFolder
import app.localgatekeys.core.support.MemoryStore
import app.localgatekeys.core.support.MergeVectors.obj
import app.localgatekeys.core.support.MergeVectors.str
import app.localgatekeys.core.support.SyncFixtures
import app.localgatekeys.core.support.SyncFixtures.T0
import app.localgatekeys.core.support.SyncFixtures.devPath
import app.localgatekeys.core.support.Vectors
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Custom item icon sync (contract 2026-11-30 I2-I4): `ic:<item id>` states travel between two of a person's devices
 * that both read them, newest `updated_at` wins, an icon waits for its item, an item delete takes its icon with it, an
 * unknown logo or symbol is kept as it is, and a run without icons strips them both ways (Wi-Fi in `IconLanTest`).
 */
class IconSyncTest {
    companion object {
        const val NOW = 1_800_000_000L
        const val N1 = "11111111-1111-4111-8111-111111111111"
        const val N2 = "55555555-5555-4555-8555-555555555555"
        const val IC1 = IconStates.PREFIX + N1
        const val IC2 = IconStates.PREFIX + N2
    }

    private class Dev(val id: String) {
        var snap = StoreSnapshot()
    }

    private fun note(dev: Dev, id: String, title: String = "Cabin", at: Long = 1) {
        dev.snap = dev.snap.copy(
            records = dev.snap.records + (id to CollectionCatalogTest.item(id, title = title, extra = mapOf("updated_at" to JsonValue.Int(at)))),
        )
    }

    private fun setIcon(dev: Dev, id: String, choice: ItemIcons.Choice?, now: Long = NOW) {
        val change = ItemIcons.set(id, choice, dev.snap, now) ?: return
        dev.snap = dev.snap.copy(records = change.records, meta = change.meta)
    }

    private fun icon(dev: Dev, id: String): ItemIcons.Choice? = ItemIcons.choice(id, dev.snap)

    private fun view(dev: Dev, icons: Boolean = true): Map<String, ItemState> {
        val v = SyncMeta.localView(dev.snap.records, dev.snap.meta, dev.id, NOW, icons = icons)
        dev.snap = dev.snap.copy(meta = v.meta)
        return v.states
    }

    private fun run(dst: Dev, peer: PeerView, icons: Boolean = true): RunReport {
        val report = SyncRunner.run(dst.snap, listOf(peer), dst.id, NOW, icons = icons)
        report.records?.let { dst.snap = dst.snap.copy(records = it) }
        report.meta?.let { dst.snap = dst.snap.copy(meta = it) }
        return report
    }

    /** [dst] merges [src]'s view (each side with icons on or off). */
    private fun pull(dst: Dev, src: Dev, icons: Boolean = true, srcIcons: Boolean = icons, only: ((String) -> Boolean)? = null): RunReport {
        val theirs = view(src, srcIcons).values.filter { only?.invoke(it.itemId) ?: true }.sortedBy { it.itemId }
        return run(dst, PeerView(src.id, theirs), icons)
    }

    private fun sync(a: Dev, b: Dev, icons: Boolean = true) {
        repeat(2) {
            assertEquals(emptyList(), pull(b, a, icons).issues)
            assertEquals(emptyList(), pull(a, b, icons).issues)
        }
    }

    private fun iconIds(ids: Iterable<String>): Set<String> = ids.filter { IconStates.isStateId(it) }.toSet()

    private fun pngOf(name: String): String {
        val cases = (obj(Vectors.json(Vectors.file("item_icons/picture.json")))["cases"] as JsonValue.Arr).items.map { obj(it) }
        return str(cases.first { str(it["name"]) == name }["b64"])!!
    }

    // ---- two devices of this version ----

    @Test fun set_change_and_clear_travel_and_settle() {
        val a = Dev("dev-a")
        val b = Dev("dev-b")
        note(a, N1)
        setIcon(a, N1, ItemIcons.Choice.Glyph("key"))
        assertEquals(setOf(IC1), iconIds(view(a).keys))
        sync(a, b)
        assertEquals(ItemIcons.Choice.Glyph("key"), icon(b, N1))
        assertEquals(a.snap.records[IC1], b.snap.records[IC1], "stored exactly as received")

        // B picks a picture; A follows.
        val png = pngOf("real_2x2")
        setIcon(b, N1, ItemIcons.Choice.Png(png), NOW + 10)
        sync(a, b)
        assertEquals(ItemIcons.Choice.Png(png), icon(a, N1))

        // A goes back to the automatic icon: a tombstone, and B drops its record.
        setIcon(a, N1, null)
        assertNull(a.snap.records[IC1])
        val tomb = view(a)[IC1]
        assertNotNull(tomb)
        assertTrue(tomb.deleted)
        assertNull(tomb.item)
        sync(a, b)
        assertNull(icon(b, N1))
        assertNull(b.snap.records[IC1])
        assertNotNull(b.snap.records[N1], "the item itself stays")

        // Settled: another round changes nothing.
        val before = view(a) to view(b)
        sync(a, b)
        assertEquals(before.first, view(a))
        assertEquals(before.second, view(b))
    }

    @Test fun the_newest_change_wins_on_both_devices() {
        val a = Dev("dev-a")
        val b = Dev("dev-b")
        note(a, N1)
        sync(a, b)
        // Both change the icon before they sync again; B's change is newer.
        setIcon(a, N1, ItemIcons.Choice.Glyph("bank"), NOW + 100)
        setIcon(b, N1, ItemIcons.Choice.Logo("github"), NOW + 200)
        sync(a, b)
        assertEquals(ItemIcons.Choice.Logo("github"), icon(a, N1))
        assertEquals(ItemIcons.Choice.Logo("github"), icon(b, N1))
        assertEquals(emptyList(), a.snap.itemRecords.keys.filter { it != N1 }, "no conflict copy is ever stored")
        assertEquals(emptyList(), b.snap.itemRecords.keys.filter { it != N1 })
        assertEquals(setOf(N1, IC1), a.snap.records.keys)
    }

    @Test fun an_icon_that_arrives_before_its_item_waits() {
        val a = Dev("dev-a")
        val b = Dev("dev-b")
        note(a, N1)
        setIcon(a, N1, ItemIcons.Choice.Glyph("wifi"))
        // Only the icon state reaches B: it waits, nothing stored, no meta written.
        assertEquals(emptyList(), pull(b, a, only = { IconStates.isStateId(it) }).issues)
        assertNull(b.snap.records[IC1])
        assertNull(b.snap.meta[IC1])
        assertFalse(IC1 in view(b).keys)
        // The next round brings the item, and the icon follows.
        assertEquals(emptyList(), pull(b, a).issues)
        assertEquals(ItemIcons.Choice.Glyph("wifi"), icon(b, N1))
    }

    @Test fun an_icon_for_an_item_in_the_trash_waits_and_counts_as_absent() {
        val a = Dev("dev-a")
        val b = Dev("dev-b")
        note(a, N1)
        sync(a, b)
        // B deleted the item (a tombstone kept in its meta) before A's icon arrives.
        b.snap = b.snap.copy(records = b.snap.records - N1)
        view(b)
        setIcon(a, N1, ItemIcons.Choice.Glyph("note"), NOW + 5)
        pull(b, a, only = { IconStates.isStateId(it) })
        assertNull(b.snap.records[IC1])
        assertNull(icon(b, N1))
    }

    @Test fun deleting_the_item_deletes_its_icon_everywhere() {
        val a = Dev("dev-a")
        val b = Dev("dev-b")
        note(a, N1)
        note(a, N2, "Boat")
        setIcon(a, N1, ItemIcons.Choice.Glyph("shield"))
        setIcon(a, N2, ItemIcons.Choice.Glyph("doc"))
        sync(a, b)
        assertEquals(setOf(IC1, IC2), iconIds(b.snap.records.keys))
        // N1 deleted the way the apps delete (the item with its `cm:`/`ic:` records).
        a.snap = a.snap.copy(records = CollectionCatalog.withoutMembership(N1, a.snap.records - N1))
        assertNull(a.snap.records[IC1])
        val v = view(a)
        assertTrue(v.getValue(N1).deleted)
        assertTrue(v.getValue(IC1).deleted, "the icon goes as a tombstone")
        sync(a, b)
        assertNull(b.snap.records[N1])
        assertNull(b.snap.records[IC1])
        assertEquals(ItemIcons.Choice.Glyph("doc"), icon(b, N2))

        // An `ic:` record left behind by an item removed alone is not published; its state goes as a tombstone.
        b.snap = b.snap.copy(records = b.snap.records - N2)
        assertNotNull(b.snap.records[IC2])
        assertTrue(view(b).getValue(IC2).deleted)
        assertNull(icon(b, N2))
    }

    @Test fun an_unknown_logo_or_symbol_is_kept_as_it_is() {
        val a = Dev("dev-a")
        val b = Dev("dev-b")
        note(a, N1)
        note(a, N2, "Boat")
        setIcon(a, N1, ItemIcons.Choice.Logo("zzfuturelogo"))
        setIcon(a, N2, ItemIcons.Choice.Glyph("future_symbol"))
        sync(a, b)
        assertEquals(ItemIcons.Choice.Logo("zzfuturelogo"), icon(b, N1))
        assertEquals(ItemIcons.Choice.Glyph("future_symbol"), icon(b, N2))
        val va = view(a)
        val vb = view(b)
        for (id in listOf(IC1, IC2)) assertEquals(va.getValue(id).item, vb.getValue(id).item, id)
    }

    @Test fun the_vector_wrappers_apply_and_republish_unchanged() {
        val doc = obj(Vectors.json(Vectors.file("item_icons/states.json")))
        for (v in (doc["valid"] as JsonValue.Arr).items.map { obj(it) }) {
            val id = str(v["id"])!!
            val item = id.removePrefix(IconStates.PREFIX)
            val b = Dev("dev-b")
            note(b, item)
            val report = run(b, PeerView("dev-a", listOf(ItemState(id, mapOf("dev-a" to 1L), false, null, v["wrapper"]))))
            assertEquals(emptyList(), report.issues, str(v["name"]))
            assertEquals(v["wrapper"], b.snap.records[id], str(v["name"]))
            assertEquals(v["wrapper"], view(b).getValue(id).item, str(v["name"]))
        }
    }

    // ---- reserved ids and a run without icons ----

    @Test fun e2_an_icon_record_is_reserved_and_never_published_without_icons() {
        val a = Dev("dev-a")
        note(a, N1)
        setIcon(a, N1, ItemIcons.Choice.Glyph("key"))
        // A stray icon wrapper under an item-like id: reserved by its namespace.
        val stray = "22222222-2222-4222-8222-222222222222"
        a.snap = a.snap.copy(records = a.snap.records + (stray to a.snap.records.getValue(IC1)))
        assertTrue(CollectionStates.isReserved(IC1, a.snap.records[IC1]))
        assertTrue(CollectionStates.isReserved(stray, a.snap.records[stray]))
        assertEquals(setOf(N1), a.snap.itemRecords.keys, "never listed as an item")
        val off = SyncMeta.localView(a.snap.records, a.snap.meta, a.id, NOW).states
        assertEquals(setOf(N1), off.keys, "nothing published for the icon with icons off")
        val on = SyncMeta.localView(a.snap.records, a.snap.meta, a.id, NOW, icons = true).states
        assertEquals(setOf(N1, IC1), on.keys, "the stray wrapper is never published")
        // Item ids may not use the reserved prefix.
        assertFailsWith<ItemIcons.IconException> { ItemIcons.set(IC1, ItemIcons.Choice.Glyph("key"), a.snap, NOW) }
    }

    @Test fun a_run_without_icons_strips_them_both_ways() {
        val a = Dev("dev-a")
        val b = Dev("dev-b")
        note(a, N1)
        sync(a, b)
        setIcon(a, N1, ItemIcons.Choice.Glyph("card"))
        setIcon(b, N1, ItemIcons.Choice.Glyph("bank"), NOW + 50)
        // A publishes its icon, but B runs without icons: dropped without a word, B's own untouched.
        val report = pull(b, a, icons = false, srcIcons = true)
        assertEquals(emptyList(), report.issues)
        assertEquals(ItemIcons.Choice.Glyph("bank"), icon(b, N1))
        // B's view without icons carries none: A keeps its own.
        assertEquals(emptySet(), iconIds(view(b, icons = false).keys))
        assertEquals(emptyList(), pull(a, b, icons = true, srcIcons = false).issues)
        assertEquals(ItemIcons.Choice.Glyph("card"), icon(a, N1))
        // A tombstone of an icon state is also stripped by a run without icons.
        setIcon(a, N1, null)
        assertEquals(emptyList(), pull(b, a, icons = false, srcIcons = true).issues)
        assertEquals(ItemIcons.Choice.Glyph("bank"), icon(b, N1))
    }

    // ---- the device-side rules ----

    @Test fun set_stamps_newer_than_before_and_reports_unchanged() {
        val a = Dev("dev-a")
        note(a, N1)
        setIcon(a, N1, ItemIcons.Choice.Glyph("key"), NOW)
        assertNull(ItemIcons.set(N1, ItemIcons.Choice.Glyph("key"), a.snap, NOW + 1), "unchanged")
        assertNull(ItemIcons.set(N2, null, a.snap.copy(records = a.snap.records + (N2 to CollectionCatalogTest.item(N2))), NOW), "nothing to clear")
        // A clock behind the stored stamp still writes a newer one.
        setIcon(a, N1, ItemIcons.Choice.Glyph("bank"), NOW - 500)
        val r = IconStates.checked(IC1, a.snap.records[IC1])!!
        assertEquals(JsonValue.Int(NOW + 1), r["updated_at"])
        val missing = assertFailsWith<ItemIcons.IconException> { ItemIcons.set(N2, ItemIcons.Choice.Glyph("key"), a.snap, NOW) }
        assertEquals(ItemIcons.Failure.NOT_FOUND, missing.failure)
        val bad = assertFailsWith<ItemIcons.IconException> { ItemIcons.set(N1, ItemIcons.Choice.Logo("Not A Slug"), a.snap, NOW) }
        assertEquals(ItemIcons.Failure.INVALID, bad.failure)
        val badPng = assertFailsWith<ItemIcons.IconException> { ItemIcons.set(N1, ItemIcons.Choice.Png(pngOf("width_257_height_16")), a.snap, NOW) }
        assertEquals(ItemIcons.Failure.INVALID, badPng.failure)
    }

    @Test fun at_most_300_picture_icons_per_vault_on_the_device_only() {
        val a = Dev("dev-a")
        val png = pngOf("real_2x2")
        val ids = (0 until IconStates.MAX_PICTURES + 1).map { "%08x-0000-4000-8000-000000000000".format(it + 1) }
        val records = LinkedHashMap(a.snap.records)
        for (id in ids.take(IconStates.MAX_PICTURES)) {
            records[id] = CollectionCatalogTest.item(id)
            records[IconStates.PREFIX + id] = IconStates.wrapper(IconStates.record(id, "png", png, NOW))
        }
        records[ids.last()] = CollectionCatalogTest.item(ids.last())
        a.snap = a.snap.copy(records = records)
        assertEquals(IconStates.MAX_PICTURES, ItemIcons.pictureCount(a.snap))
        val full = assertFailsWith<ItemIcons.IconException> { ItemIcons.set(ids.last(), ItemIcons.Choice.Png(png), a.snap, NOW) }
        assertEquals(ItemIcons.Failure.TOO_MANY_PICTURES, full.failure)
        // Logos and symbols are not capped; replacing an existing picture is not a new one.
        assertNotNull(ItemIcons.set(ids.last(), ItemIcons.Choice.Glyph("key"), a.snap, NOW))
        assertNotNull(ItemIcons.set(ids.first(), ItemIcons.Choice.Png(pngOf("width_1_height_1")), a.snap, NOW + 1))
        // Apply does not enforce the cap: a 301st picture from another device is stored.
        val b = Dev("dev-b")
        b.snap = a.snap
        val state = ItemState(
            IconStates.PREFIX + ids.last(), mapOf("dev-c" to 1L), false, null,
            IconStates.wrapper(IconStates.record(ids.last(), "png", png, NOW)),
        )
        assertEquals(emptyList(), run(b, PeerView("dev-c", listOf(state))).issues)
        assertEquals(IconStates.MAX_PICTURES + 1, ItemIcons.pictureCount(b.snap))
    }

    // ---- cloud folder gating ----

    private val gk1: GroupKey = SyncFixtures.epochKey("1")
    private var clock = T0 + 2000

    /** The seeded epoch-1 folder; members A, B and C also read collections, and icons when [iconReaders]. */
    private fun folder(iconReaders: Boolean): MemoryFolder {
        val folder = SyncFixtures.seededFolder(signed = true)
        val features = listOfNotNull(FeatureCapability.Feature.COLLECTIONS, FeatureCapability.Feature.ICONS.takeIf { iconReaders })
        for (who in listOf("A", "B", "C")) {
            val identity = SyncFixtures.identity(who)
            for (f in features) {
                val (raw, sig) = FeatureCapability.encode(gk1, identity, f, FixedClock(T0), DetRand("${f.name}|$who"))
                folder.files[FolderLayout.capabilityFile(identity.deviceId, f)!!] = raw
                folder.files[FolderLayout.capabilitySignatureFile(identity.deviceId, f)!!] = sig
            }
        }
        return folder
    }

    private class Phone(val store: MemoryStore, val label: String) {
        val id: String get() = store.snapshot.sync!!.deviceId
    }

    private fun phone(folder: MemoryFolder, label: String, icons: Boolean): Phone {
        val store = MemoryStore()
        FolderSync(folder, "android-$label", collections = true, icons = icons)
            .join(store, label, DetRand("ic|$label"), FixedClock(T0 + 1000)) { SyncFixtures.pwKey("1") }
        assertNotNull(store.snapshot.sync)
        return Phone(store, label)
    }

    private fun runPhone(folder: MemoryFolder, p: Phone, icons: Boolean): RunReport {
        clock += 10
        val report = FolderSync(folder, "android-${p.label}", collections = true, icons = icons)
            .runOnce(p.store, DetRand("run|${p.label}|$clock"), FixedClock(clock))
        val bad = setOf("bad-peer-record", "apply-failed", "local-data", "write-failed", "busy", "bad-peer-data")
        assertEquals(emptyList(), report.issues.filter { it.kind in bad })
        assertEquals(emptyList(), report.issues.filter { IconStates.PREFIX in it.detail }, "no icon state is ever reported")
        return report
    }

    private fun published(folder: MemoryFolder, id: String): List<String> =
        ViewFile.decode(folder.files.getValue(devPath(id)), gk1, id).second.map { it.itemId }

    private fun capable(folder: MemoryFolder, p: Phone): Boolean {
        val signer = Base64Std.encode(p.store.snapshot.sync!!.identity.signingPublicKey)
        return FolderSync(folder, "android-check").folderCapable(gk1, p.id, signer, FeatureCapability.Feature.ICONS)
    }

    private fun withIcon(p: Phone, choice: ItemIcons.Choice, now: Long) {
        val snap = p.store.snapshot
        val withItem = if (snap.records[N1] == null) snap.copy(records = snap.records + (N1 to CollectionCatalogTest.item(N1))) else snap
        p.store.snapshot = withItem.copy(records = ItemIcons.set(N1, choice, withItem, now)!!.records)
    }

    @Test fun folder_icons_sync_when_every_member_reads_them() {
        val folder = folder(iconReaders = true)
        val p1 = phone(folder, "p1", icons = true)
        val p2 = phone(folder, "p2", icons = true)
        runPhone(folder, p1, true)
        runPhone(folder, p2, true)
        assertTrue(capable(folder, p1) && capable(folder, p2), "each phone wrote its signed .lgkicon")
        withIcon(p1, ItemIcons.Choice.Glyph("key"), NOW)
        repeat(2) {
            runPhone(folder, p1, true)
            runPhone(folder, p2, true)
        }
        assertTrue(IC1 in published(folder, p1.id))
        assertEquals(ItemIcons.Choice.Glyph("key"), ItemIcons.choice(N1, p2.store.snapshot))
    }

    @Test fun folder_icons_wait_for_every_member_and_an_older_member_never_gets_one() {
        // The seeded members do not read icons: nothing is published, an incoming icon is ignored untouched.
        val folder = folder(iconReaders = false)
        val p1 = phone(folder, "p1", icons = true)
        val p2 = phone(folder, "p2", icons = false)
        withIcon(p1, ItemIcons.Choice.Glyph("key"), NOW)
        repeat(2) {
            runPhone(folder, p1, true)
            runPhone(folder, p2, false)
        }
        assertTrue(capable(folder, p1))
        assertFalse(capable(folder, p2), "an older app writes no icons file")
        assertEquals(emptySet(), iconIds(published(folder, p1.id)), "never published while a member does not read icons")
        assertNotNull(p2.store.snapshot.records[N1], "the item still syncs")
        assertNull(p2.store.snapshot.records[IC1])
        assertEquals(ItemIcons.Choice.Glyph("key"), ItemIcons.choice(N1, p1.store.snapshot), "kept on the phone that chose it")
    }
}
