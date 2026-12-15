package app.localgatekeys.android.importing

import app.localgatekeys.android.i18n.EnglishTxt
import app.localgatekeys.android.editor.CountingStore
import app.localgatekeys.android.unlock.CountingRandom
import app.localgatekeys.android.unlock.TestClock
import app.localgatekeys.android.vault.VaultItem
import app.localgatekeys.core.importing.ImportFormat
import app.localgatekeys.core.importing.ImportSource
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.sync.CollectionCatalog
import app.localgatekeys.core.sync.CollectionStates
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The review and commit of an import (port of the iPhone `ImportReviewModel` rules) over the shared fixtures. */
class ImportReviewTest {
    private val now = 1_800_000_000L
    private val repo = File(System.getProperty("lgk.repoRoot") ?: error("lgk.repoRoot is not set"))
    private fun fixture(name: String) = File(repo, "tests/fixtures/imports/$name").readBytes()

    private fun review(store: CountingStore, name: String, format: ImportFormat, pro: Boolean = true, password: String? = null) =
        ImportReview(
            ImportSource.candidates(fixture(name), format, app.localgatekeys.core.importing.ImportOptions(password)),
            store.load(), pro, TestClock(now), CountingRandom(),
            EnglishTxt(),
        )

    private fun records(store: CountingStore): List<Map<String, JsonValue>> =
        store.snapshot.records.values.map { ((it as JsonValue.Obj).fields["record"] as JsonValue.Obj).fields }

    private fun str(r: Map<String, JsonValue>, k: String) = (r[k] as? JsonValue.Str)?.v

    @Test fun chrome_rows_become_web_logins_in_one_commit() {
        val store = CountingStore()
        val r = review(store, "chrome.csv", ImportFormat.CHROME)
        val logins = r.rows.filter { it.kind == ImportDraft.Kind.LOGIN }
        assertTrue(logins.isNotEmpty())
        // shop.example.com twice with another password: a conflict; by default one login keeps the newest (here the
        // first, the file has no dates) and the other password goes to its history (spec 2026-11-21).
        val repeat = r.rows.single { it.inImportDuplicate }
        val g = r.conflicts.single()
        assertEquals(g.id, repeat.conflict)
        assertEquals(ImportDecision.SKIP, repeat.decision)
        assertEquals(g.rowIds.first(), repeat.mergedInto)
        val out = r.commit(store)
        assertEquals(1, store.commits)
        assertEquals(0, out.updated)
        assertEquals(1, out.keptOne)
        assertTrue(out.created >= 3)
        val web = records(store).filter { it["kind"] == JsonValue.Str("web") }
        val accounts = web.single { str(it, "password") == "chrome-pass-1" }
        assertEquals("https://accounts.example.com", str((accounts["scope"] as JsonValue.Obj).fields, "origin"))
        assertEquals("alex@example.com", str(accounts, "username"))
        assertEquals("Main account", str(accounts, "notes"))
        // The list model reads every imported record.
        assertEquals(store.snapshot.records.size, VaultItem.items(store.snapshot).size)
    }

    /** Owner decisions B: one import takes up to the vault limit; 20,000 CSV rows plan and save in one commit (time printed). */
    @Test fun twenty_thousand_csv_rows_plan_and_save_in_one_commit() {
        val csv = StringBuilder("name,url,username,password\n")
        for (i in 0 until ImportSource.MAX_RECORDS) csv.append("Site $i,https://site$i.example.com,user$i@example.com,pw-$i\n")
        val store = CountingStore()
        val started = System.nanoTime()
        // CountingRandom repeats every 256 bytes (16 ids); 20,000 new ids need a random that does not.
        val seeded = java.util.Random(20_000)
        val random = object : app.localgatekeys.core.primitives.RandomSource {
            override fun bytes(count: Int): ByteArray = ByteArray(count).also { seeded.nextBytes(it) }
        }
        val r = ImportReview(ImportSource.candidates(csv.toString().toByteArray(), ImportFormat.CHROME), store.load(), true, TestClock(now), random, EnglishTxt())
        val planned = System.nanoTime()
        assertEquals(20_000, r.rows.size)
        assertEquals(20_000, r.willImport)
        val out = r.commit(store)
        val saved = System.nanoTime()
        println("IMPORT-20000: plan ${(planned - started) / 1_000_000} ms, save ${(saved - planned) / 1_000_000} ms")
        assertEquals(20_000, out.created)
        // The duplicate re-check once rescanned the whole store per row (about 4 minutes here); now it is one index.
        assertTrue("save took ${(saved - planned) / 1_000_000} ms", (saved - planned) / 1_000_000 < 30_000)
        assertEquals(1, store.commits)
        assertEquals(20_000, records(store).count { it["kind"] == JsonValue.Str("web") })
    }

    /** A login with the same site and username saved after the review stops the commit (the re-check works off its index). */
    @Test fun a_login_saved_since_the_review_stops_the_commit() {
        val csv = "name,url,username,password\nSite,https://site.example.com,user@example.com,pw\n".toByteArray()
        val store = CountingStore()
        fun plan() = ImportReview(ImportSource.candidates(csv, ImportFormat.CHROME), store.load(), true, TestClock(now), CountingRandom(), EnglishTxt())
        val first = plan()
        val second = plan()
        assertEquals(1, first.commit(store).created)
        val e = runCatching { second.commit(store) }.exceptionOrNull()
        assertEquals(ImportReviewException.Kind.TARGET_CHANGED, (e as? ImportReviewException)?.kind)
        assertEquals(1, store.commits)
    }

    /** The record-cap message carries the cap from the code (grouped in the person's language), never a number in the strings. */
    @Test fun too_many_rows_names_the_record_cap() {
        val saved = java.util.Locale.getDefault()
        try {
            java.util.Locale.setDefault(java.util.Locale.US)
            val e = app.localgatekeys.core.importing.ImportException(app.localgatekeys.core.importing.ImportException.Kind.TOO_MANY_ROWS)
            assertEquals("This file has more than 20,000 items, the most one import can take.", ImportText.failure(e, EnglishTxt()))
        } finally {
            java.util.Locale.setDefault(saved)
        }
    }

    /** Pending check (CSV import B): 20,001 rows are refused with the record cap, not "not a password export". */
    @Test fun choosing_a_csv_one_row_over_the_cap_names_the_cap() = kotlinx.coroutines.runBlocking {
        val saved = java.util.Locale.getDefault()
        try {
            java.util.Locale.setDefault(java.util.Locale.US)
            val store = CountingStore(app.localgatekeys.core.sync.StoreSnapshot(emptyMap()))
            val flow = ImportFlow({ store }, { true }, TestClock(now), CountingRandom(), kotlinx.coroutines.Dispatchers.Unconfined, EnglishTxt())
            val csv = StringBuilder("name,url,username,password\n")
            for (i in 0 until 20_001) csv.append("Row$i,https://r$i.example,user$i,pw$i\n")
            flow.chose(csv.toString().toByteArray(), "too_many.csv")
            assertEquals("This file has more than 20,000 items, the most one import can take.", flow.state.value.error)
            assertEquals(0, store.commits)
        } finally {
            java.util.Locale.setDefault(saved)
        }
    }

    /** A Bitwarden CSV export is read by the Bitwarden reader but is not called "Bitwarden JSON". */
    @Test fun a_bitwarden_csv_is_labelled_csv() {
        val csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n".toByteArray()
        assertEquals("Bitwarden CSV", ImportText.label(ImportFormat.BITWARDEN, csv))
        assertEquals("Bitwarden JSON", ImportText.label(ImportFormat.BITWARDEN, "  {\"items\":[]}".toByteArray()))
        assertEquals(ImportFormat.CHROME.label, ImportText.label(ImportFormat.CHROME, csv))
    }

    @Test fun importing_the_same_file_twice_changes_nothing() {
        val store = CountingStore()
        review(store, "chrome.csv", ImportFormat.CHROME).commit(store)
        val before = store.snapshot.records
        val again = review(store, "chrome.csv", ImportFormat.CHROME)
        assertTrue(again.rows.all { it.decision == ImportDecision.SKIP })
        assertEquals(0, again.willImport)
        val out = again.commit(store)
        assertEquals(0, out.created + out.updated)
        assertEquals(1, store.commits)
        assertEquals(before, store.snapshot.records)
    }

    @Test fun replace_updates_the_existing_login_and_keeps_the_old_password_in_history() {
        val store = CountingStore()
        review(store, "chrome.csv", ImportFormat.CHROME).commit(store)
        val changed = "name,url,username,password\naccounts,https://accounts.example.com/x,alex@example.com,new-pass\n".toByteArray()
        val r = ImportReview(ImportSource.candidates(changed, ImportFormat.CHROME), store.load(), true, TestClock(now + 10), CountingRandom(), EnglishTxt())
        val row = r.rows.single()
        assertEquals(ImportRowStatus.CONFLICT, row.base)
        // Another password for a saved login is a conflict (spec 2026-11-21): decided per group, not per row.
        val g = r.conflicts.single()
        assertEquals(g.id, row.conflict)
        r.set(ImportDecision.ADD, row.id)
        assertEquals(ImportDecision.REPLACE, r.rows.single().decision)
        r.pick(g.id, g.options.indexOfFirst { !it.vault })
        val count = store.snapshot.records.size
        val out = r.commit(store)
        assertEquals(1, out.updated)
        assertEquals(count, store.snapshot.records.size)
        val rec = records(store).single { str(it, "username") == "alex@example.com" && str(it, "password") == "new-pass" }
        val history = (rec["password_history"] as JsonValue.Arr).items
        assertEquals("chrome-pass-1", str((history[0] as JsonValue.Obj).fields, "password"))
        assertEquals(now + 10, (rec["updated_at"] as JsonValue.Int).v)
    }

    @Test fun skip_duplicates_and_replace_all_apply_to_existing_rows_only() {
        val store = CountingStore()
        review(store, "chrome.csv", ImportFormat.CHROME).commit(store)
        val r = review(store, "chrome.csv", ImportFormat.CHROME)
        r.setAllExisting(ImportDecision.REPLACE)
        assertTrue(r.rows.filter { it.targetId != null }.all { it.decision == ImportDecision.REPLACE })
        r.setAllExisting(ImportDecision.SKIP)
        assertTrue(r.rows.all { it.decision == ImportDecision.SKIP })
    }

    @Test fun the_free_plan_limit_is_respected() {
        // Four free slots left: the seven-item fixture does not fit.
        val store = CountingStore(app.localgatekeys.android.vault.snapshot(
            app.localgatekeys.android.editor.numberedNotes(app.localgatekeys.android.pro.ItemLimit.FREE_ITEMS - 4)))
        val r = review(store, "bitwarden.json", ImportFormat.BITWARDEN, pro = false)
        assertEquals(4, r.freeSlots)
        assertTrue(r.rows.count { it.limited } > 0)
        assertTrue(r.limitNote.contains("need Pro"))
        val out = r.commit(store)
        assertTrue(out.limited > 0)
        assertEquals(app.localgatekeys.android.pro.ItemLimit.FREE_ITEMS, store.snapshot.records.size)
        // Full now: a further import adds nothing.
        val more = review(store, "firefox.csv", ImportFormat.FIREFOX, pro = false)
        assertEquals(0, more.freeSlots)
        assertEquals(0, more.willImport)
    }

    @Test fun free_plan_keeps_two_factor_keys_as_hidden_fields() {
        val store = CountingStore()
        val r = review(store, "safari.csv", ImportFormat.APPLE_CSV, pro = false)
        // The review counts the key; the row is converted when it is written (only a row taking a free place is).
        assertTrue(r.issues.any { it.contains("kept as a hidden custom field") })
        r.commit(store)
        val rec = records(store).single()
        assertNull(rec["totp"])
        val fields = (rec["custom_fields"] as JsonValue.Arr).items.map { (it as JsonValue.Obj).fields }
        assertTrue(fields.any { it["hidden"] == JsonValue.Bool(true) && it["name"] == JsonValue.Str("Two-factor key (needs Pro)") })
        // On Pro the key becomes the item's 2FA.
        val pro = CountingStore()
        review(pro, "safari.csv", ImportFormat.APPLE_CSV, pro = true).commit(pro)
        assertEquals("JBSWY3DPEHPK3PXP", str((records(pro).single()["totp"] as JsonValue.Obj).fields, "secret"))
    }

    /** Free plan, 50 custom fields already: the hidden field cannot be added, so the key stays on the login (never dropped). */
    @Test fun free_plan_never_drops_a_two_factor_key_it_cannot_keep_as_a_field() {
        val full = (0 until ImportReview.MAX_FIELDS).map { app.localgatekeys.core.importing.ImportCustomField("Field $it", "v", false) }
        val draft = ImportDraft(ImportDraft.Kind.LOGIN, title = "Bank", totp = "otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP", customFields = full)
        val rows = mutableListOf(ImportRow(0, 1, draft))
        assertEquals(emptyList<String>(), ImportReview.keepTotpAsFields(rows, EnglishTxt()))
        assertEquals(draft.totp, rows.single().draft.totp)
        assertEquals(ImportReview.MAX_FIELDS, rows.single().draft.customFields.size)
    }

    /**
     * Ruling B: a key longer than a custom field holds (a 700-letter non-ASCII label percent-encodes past 4,096) cannot be
     * kept whole as a field either: the row stays exactly as it came in, key included, and is not counted as kept hidden.
     */
    @Test fun free_plan_keeps_a_two_factor_key_too_long_for_a_field_as_the_logins_key() {
        val label = "é".repeat(700)
        val link = "otpauth://totp/" + java.net.URLEncoder.encode(label, "UTF-8").replace("+", "%20") + "?secret=JBSWY3DPEHPK3PXP"
        assertTrue(link.length > ImportReview.MAX_FIELD_VALUE)
        val draft = ImportDraft(ImportDraft.Kind.LOGIN, title = "Bank", totp = link)
        val rows = mutableListOf(ImportRow(0, 1, draft))
        assertEquals(emptyList<String>(), ImportReview.keepTotpAsFields(rows, EnglishTxt()))
        assertEquals(draft, rows.single().draft)
        // A key that just fits is still kept as a hidden field.
        val fits = ImportDraft(ImportDraft.Kind.LOGIN, title = "Bank", totp = "x".repeat(ImportReview.MAX_FIELD_VALUE))
        val fitting = mutableListOf(ImportRow(0, 1, fits))
        assertEquals(1, ImportReview.keepTotpAsFields(fitting, EnglishTxt()).size)
        assertEquals("", fitting.single().draft.totp)
        assertEquals(fits.totp, fitting.single().draft.customFields.single().value)
    }

    @Test fun bitwarden_cards_identities_and_notes_are_saved_as_phone_items() {
        val store = CountingStore()
        val r = review(store, "bitwarden.json", ImportFormat.BITWARDEN)
        r.commit(store)
        val kinds = records(store).mapNotNull { str(it, "kind") }.toSet()
        assertTrue("web" in kinds)
        assertTrue("note" in kinds)
        assertTrue(kinds.any { it == "card" || it == "identity" })
    }

    @Test fun onepassword_bare_export_data_imports() {
        val store = CountingStore()
        val r = review(store, "onepassword/export.data", ImportFormat.ONE_PASSWORD_1PUX)
        val out = r.commit(store)
        assertTrue(out.created > 0)
        assertEquals(1, store.commits)
    }

    @Test fun stale_target_is_refused() {
        val store = CountingStore()
        review(store, "chrome.csv", ImportFormat.CHROME).commit(store)
        val changed = "name,url,username,password\naccounts,https://accounts.example.com/,alex@example.com,new-pass\n".toByteArray()
        val r = ImportReview(ImportSource.candidates(changed, ImportFormat.CHROME), store.load(), true, TestClock(now), CountingRandom(), EnglishTxt())
        r.conflicts.single().let { g -> r.pick(g.id, g.options.indexOfFirst { !it.vault }) }
        // Someone edits the login after the review.
        ImportReview(
            ImportSource.candidates("name,url,username,password\nx,https://accounts.example.com/,alex@example.com,third\n".toByteArray(), ImportFormat.CHROME),
            store.load(), true, TestClock(now + 1), CountingRandom(),
            EnglishTxt(),
        ).also { o -> o.conflicts.single().let { g -> o.pick(g.id, g.options.indexOfFirst { !it.vault }) } }.commit(store)
        val e = runCatching { r.commit(store) }.exceptionOrNull()
        assertTrue(e is ImportReviewException)
        assertEquals(ImportReviewException.Kind.TARGET_REVISION_CHANGED, (e as ImportReviewException).kind)
    }

    @Test fun a_view_only_item_is_never_replaced() {
        // Sub-plan 07 (5l review): as Windows `check_writable`, an item in a collection shared as view only is not
        // changed by an import, also when it became view-only after the review.
        fun note(body: String) = """{"encrypted":false,"folders":[],"items":[{"type":2,"name":"Alarm code","notes":"$body","secureNote":{"type":0},"favorite":false}]}""".toByteArray()
        fun reviewNote(store: CountingStore, body: String) =
            ImportReview(ImportSource.candidates(note(body), ImportFormat.BITWARDEN), store.load(), true, TestClock(now), CountingRandom(), EnglishTxt())
        val store = CountingStore()
        reviewNote(store, "4321").commit(store)
        val noteId = store.snapshot.records.entries.single { (_, w) ->
            str(((w as JsonValue.Obj).fields["record"] as JsonValue.Obj).fields, "title") == "Alarm code"
        }.key
        val (made, cid) = CollectionCatalog.create("Family", snapshot = store.snapshot, now = now)
        var snap = store.snapshot.copy(records = made.records)
        snap = snap.copy(records = checkNotNull(CollectionCatalog.setMemberships(noteId, "note", listOf(cid), snap)).records)
        store.snapshot = snap
        val reviewed = reviewNote(store, "9999")
        assertEquals(ImportRowStatus.CONFLICT, reviewed.rows.single().base)
        assertFalse(reviewed.rows.single().readOnly)
        reviewed.set(ImportDecision.REPLACE, reviewed.rows.single().id)
        assertEquals(ImportDecision.REPLACE, reviewed.rows.single().decision)
        // Another of this person's devices is a member of a view-only share of that collection (a share link).
        val link = CollectionStates.wrapper(CollectionStates.link(cid, "read", "member"))
        store.snapshot = store.snapshot.copy(records = store.snapshot.records + (CollectionStates.LINK_PREFIX + cid to link))
        val commits = store.commits
        val e = runCatching { reviewed.commit(store) }.exceptionOrNull()
        assertTrue(e.toString(), e is ImportReviewException)
        assertEquals(ImportReviewException.Kind.READ_ONLY, (e as ImportReviewException).kind)
        assertEquals("This item is in a collection shared with you as view only, so it can't be changed on this device.", e.text(EnglishTxt()))
        assertEquals(commits, store.commits)
        // Reviewed now: Skip and Keep both only.
        val again = reviewNote(store, "9999")
        val row = again.rows.single()
        assertTrue(row.readOnly)
        assertFalse(ImportDecision.REPLACE in row.choices)
        again.set(ImportDecision.REPLACE, row.id)
        again.setAllExisting(ImportDecision.REPLACE)
        assertEquals(ImportDecision.SKIP, again.rows.single().decision)
    }

    private fun flow(store: CountingStore, changed: () -> Unit = {}) =
        ImportFlow({ store }, { true }, TestClock(now), CountingRandom(), Dispatchers.Unconfined, EnglishTxt(), onChanged = changed)

    @Test fun flow_wrong_bitwarden_password_asks_again_then_opens() = runBlocking {
        val store = CountingStore()
        var changed = 0
        val f = flow(store) { changed++ }
        f.chose(fixture("bitwarden_protected.json"), "bitwarden_protected.json")
        assertEquals(ImportFlow.Step.PASSWORD, f.state.value.step)
        assertEquals(ImportFormat.BITWARDEN_ENCRYPTED, f.state.value.format)
        f.updatePassword("not the password")
        f.open()
        assertEquals(ImportFlow.Step.PASSWORD, f.state.value.step)
        assertEquals("Wrong password, or the file is damaged.", f.state.value.error) // audit M7
        assertEquals("", f.password.value)
        f.updatePassword("fixture export password")
        f.open()
        assertEquals(ImportFlow.Step.REVIEW, f.state.value.step)
        assertTrue(f.commit())
        assertEquals(ImportFlow.Step.DONE, f.state.value.step)
        assertEquals(1, changed)
        assertEquals(1, store.commits)
        assertFalse(f.toString().contains("fixture export password"))
    }

    @Test fun undo_stays_reachable_after_leaving_done_for_seven_days() = runBlocking {
        val store = CountingStore()
        val local = app.localgatekeys.android.trash.InMemoryLocalData()
        val clock = TestClock(now)
        fun open() = ImportFlow({ store }, { true }, clock, CountingRandom(), Dispatchers.Unconfined, EnglishTxt(), local = local)
        val first = open()
        assertFalse("nothing imported yet", first.state.value.canUndo)
        first.chose(fixture("bitwarden.csv"), "bitwarden.csv")
        assertTrue(first.commit())
        assertTrue(first.state.value.canUndo)
        first.reset()
        assertEquals(ImportFlow.Step.CHOOSE, first.state.value.step)
        assertTrue("leaving Done keeps the undo", first.state.value.canUndo)
        // The page opened again later (a new flow): still offered within 7 days.
        clock.now = now + app.localgatekeys.core.importing.ImportUndo.MAX_AGE_SECONDS
        val later = open()
        assertTrue(later.state.value.canUndo)
        // Past 7 days: gone after a refresh, and an undo then does nothing.
        clock.now = now + app.localgatekeys.core.importing.ImportUndo.MAX_AGE_SECONDS + 1
        later.refreshUndo()
        assertFalse(later.state.value.canUndo)
        val commits = store.commits
        later.undo()
        assertEquals(commits, store.commits)
        // Within the window an undo from the start page works and is then gone (one level).
        clock.now = now + 60
        val again = open()
        assertTrue(again.state.value.canUndo)
        again.undo()
        assertFalse(again.state.value.canUndo)
        assertNotNull(again.state.value.undone)
        assertNull(local.localData?.lastImport)
        assertFalse(open().state.value.canUndo)
    }

    @Test fun flow_refuses_oversize_and_unknown_files() = runBlocking {
        val f = flow(CountingStore())
        f.chose(ByteArray(ImportSource.MAX_ARCHIVE_BYTES + 1), "big.csv")
        assertEquals(EnglishTxt().s(ImportText.TOO_LARGE), f.state.value.error)
        assertEquals(ImportFlow.Step.CHOOSE, f.state.value.step)
        f.chose(byteArrayOf(0, 1, 2, 3), "x.bin")
        assertEquals(EnglishTxt().s(ImportText.NOT_RECOGNISED), f.state.value.error)
        f.chose(null, "")
        assertEquals(EnglishTxt().s(ImportText.READ_FAILED), f.state.value.error)
    }

    /** The formats once left to the PC now go straight to the review on this phone. */
    @Test fun flow_reads_every_desktop_format() = runBlocking {
        for ((name, format) in listOf(
            "lastpass.csv" to ImportFormat.LAST_PASS, "onepassword.csv" to ImportFormat.ONE_PASSWORD_CSV,
            "keepass2.csv" to ImportFormat.KEEPASS_CSV, "keepassxc.csv" to ImportFormat.KEEPASS_CSV, "keepass.xml" to ImportFormat.KEEPASS_XML,
            "protonpass.csv" to ImportFormat.PROTON_PASS,
        )) {
            val f = flow(CountingStore())
            f.chose(fixture(name), name)
            assertEquals(name, format, f.state.value.format)
            assertEquals(name, ImportFlow.Step.REVIEW, f.state.value.step)
            assertNull(name, f.state.value.error)
            assertTrue(name, f.state.value.rows.isNotEmpty())
        }
    }

    private fun vectorInput(name: String) = File(repo, "tests/vectors/import/_inputs/$name").readBytes()

    @Test fun flow_kdbx_asks_for_password_and_key_file() = runBlocking {
        val f = flow(CountingStore())
        f.chose(vectorInput("kdbx4_chacha_argon2id.kdbx"), "db.kdbx")
        assertEquals(ImportFormat.KEEPASS_KDBX, f.state.value.format)
        assertEquals(ImportFlow.Step.PASSWORD, f.state.value.step)
        assertEquals(EnglishTxt().s(app.localgatekeys.android.R.string.import_database_password), EnglishTxt().s(ImportText.passwordLabel(f.state.value.format)))
        // Nothing typed and no key file: asks for it.
        f.open()
        assertEquals(EnglishTxt().s(ImportText.ENTER_PASSWORD), f.state.value.error)
        f.updatePassword("wrong kdbx password")
        f.open()
        assertEquals(ImportFlow.Step.PASSWORD, f.state.value.step)
        assertEquals(EnglishTxt().s(app.localgatekeys.android.R.string.import_failure_kdbx_wrong), f.state.value.error)
        assertEquals("", f.password.value)
        f.updatePassword("kdbx fixture password")
        f.open()
        assertEquals(ImportFlow.Step.REVIEW, f.state.value.step)
        assertTrue(f.state.value.rows.isNotEmpty())

        // A database with a key file: the password alone is refused, then the key file opens it; it is dropped after.
        val k = flow(CountingStore())
        k.chose(vectorInput("kdbx4_keyfile.kdbx"), "keyed.kdbx")
        k.updatePassword("kdbx fixture password")
        k.open()
        assertEquals(EnglishTxt().s(app.localgatekeys.android.R.string.import_failure_kdbx_wrong), k.state.value.error)
        k.choseKeyFile("arbitrary key material".toByteArray(), "db.keyx")
        assertEquals("db.keyx", k.state.value.keyFileName)
        k.updatePassword("kdbx fixture password")
        k.open()
        assertEquals(ImportFlow.Step.REVIEW, k.state.value.step)
        assertNull(k.state.value.keyFileName)

        // Twofish is named, not just "damaged".
        val tf = flow(CountingStore())
        tf.chose(vectorInput("kdbx4_twofish.kdbx"), "tf.kdbx")
        tf.updatePassword("kdbx fixture password")
        tf.open()
        assertEquals(EnglishTxt().s(app.localgatekeys.android.R.string.import_failure_kdbx_twofish), tf.state.value.error)
    }

    @Test fun flow_generic_csv_asks_for_columns() = runBlocking {
        val store = CountingStore()
        val f = flow(store)
        f.chose("Site,Who,Secret\nhttps://a.example,alex,pw-a\n".toByteArray(), "other.csv")
        val s = f.state.value
        assertEquals(ImportFlow.Step.MAPPING, s.step)
        assertEquals(listOf("Site", "Who", "Secret"), s.header)
        // The Windows guess: "site" and "secret" are aliases, "who" is not.
        assertEquals(0, s.mapping.url)
        assertEquals(2, s.mapping.password)
        assertNull(s.mapping.username)
        f.choose(s.mapping.copy(username = 1))
        f.applyMapping()
        assertEquals(ImportFlow.Step.REVIEW, f.state.value.step)
        assertTrue(f.commit())
        val rec = records(store).single()
        assertEquals("pw-a", str(rec, "password"))
        assertNotNull(rec["scope"])
    }
}
