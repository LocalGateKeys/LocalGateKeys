package app.localgatekeys.android.importing

import app.localgatekeys.android.editor.CountingStore
import app.localgatekeys.android.i18n.EnglishTxt
import app.localgatekeys.android.unlock.TestClock
import app.localgatekeys.core.importing.ImportCandidate
import app.localgatekeys.core.importing.ImportFormat
import app.localgatekeys.core.importing.ImportResult
import app.localgatekeys.core.importing.ImportUndo
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.RandomSource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Import conflicts (spec 2026-11-21): one login, different passwords, "Which password is current?". */
class ImportConflictsTest {
    private val now = 1_800_000_000L
    private val seeded = java.util.Random(2026_11_21)
    private val random = object : RandomSource {
        override fun bytes(count: Int): ByteArray = ByteArray(count).also { seeded.nextBytes(it) }
    }
    private val site = "https://shop.example.com"

    private fun login(password: String, modified: Long? = null, user: String = "alex", url: String = site, tags: List<String> = emptyList(), notes: String = "") =
        ImportCandidate(ImportCandidate.Kind.LOGIN, "Shop", username = user, password = password, urls = listOf(url), modified = modified, tags = tags, notes = notes)

    private fun review(store: CountingStore, vararg c: ImportCandidate, at: Long = now, format: ImportFormat? = null, pro: Boolean = true) =
        ImportReview(ImportResult(c.toList()), store.load(), pro, TestClock(at), random, EnglishTxt(), format)

    private fun records(store: CountingStore): Map<String, Map<String, JsonValue>> = recordsOf(store.snapshot)

    private fun webs(store: CountingStore) = records(store).values.filter { it["kind"] == JsonValue.Str("web") }
    private fun notes(store: CountingStore) = records(store).values.filter { it["kind"] == JsonValue.Str("note") }
    private fun str(r: Map<String, JsonValue>, k: String) = (r[k] as? JsonValue.Str)?.v
    private fun history(r: Map<String, JsonValue>) =
        ((r["password_history"] as? JsonValue.Arr)?.items ?: emptyList()).map { ((it as JsonValue.Obj).fields["password"] as JsonValue.Str).v }
    private fun tags(r: Map<String, JsonValue>) = ((r["tags"] as? JsonValue.Arr)?.items ?: emptyList()).map { (it as JsonValue.Str).v }

    /** A vault with one Shop login whose password is [password] (saved at [at]). */
    private fun vaultWith(password: String, at: Long = now - 1000): CountingStore {
        val store = CountingStore()
        review(store, login(password), at = at).commit(store)
        return store
    }

    @Test fun two_rows_in_one_file_make_one_group_and_the_newest_is_picked() {
        val store = CountingStore()
        val r = review(store, login("old", modified = 100), login("new", modified = 200))
        assertEquals(1, r.conflicts.size)
        val g = r.conflicts.single()
        assertEquals(2, g.options.size)
        assertFalse(g.hasVault)
        assertEquals("new", g.options[g.picked].password)
        assertEquals(ConflictDecision.PICK, g.decision)
        // One login will be added; the other row is merged into it (not added, not counted as skipped).
        assertEquals(1, r.willImport)
        assertEquals(listOf(g.rowIds[1]), r.rows.filter { it.decision == ImportDecision.ADD }.map { it.id })
    }

    @Test fun undated_rows_pick_the_first_in_file_order() {
        val r = review(CountingStore(), login("first"), login("second"), login("third"))
        val g = r.conflicts.single()
        assertEquals(3, g.options.size)
        assertEquals("first", g.options[g.picked].password)
        // A dated row beats undated ones (undated sorts oldest).
        val dated = review(CountingStore(), login("first"), login("second", modified = 5))
        assertEquals("second", dated.conflicts.single().let { it.options[it.picked].password })
    }

    @Test fun vault_wins_a_tie_and_an_undated_import() {
        val store = vaultWith("vault-pw", at = now - 1000)
        val tie = review(store, login("file-pw", modified = now - 1000))
        val g = tie.conflicts.single()
        assertTrue(g.hasVault)
        assertTrue(g.options[g.picked].vault)
        assertEquals(ConflictDecision.entries, g.choices)
        val undated = review(store, login("file-pw"))
        assertTrue(undated.conflicts.single().let { it.options[it.picked].vault })
        val newer = review(store, login("file-pw", modified = now))
        assertEquals("file-pw", newer.conflicts.single().let { it.options[it.picked].password })
    }

    @Test fun pick_updates_the_vault_entry_and_keeps_the_others_in_history_up_to_five() {
        val store = vaultWith("pw0", at = now - 1000)
        val id = records(store).keys.single()
        val before = webs(store).single()
        val rows = (1..6).map { login("pw$it", modified = now - 1000 + it) }.toTypedArray()
        val r = review(store, *rows, at = now)
        val g = r.conflicts.single()
        assertEquals(7, g.options.size)
        assertEquals("pw6", g.options[g.picked].password)
        val out = r.commit(store)
        assertEquals(1, out.updated)
        assertEquals(0, out.created)
        assertEquals(1, out.keptOne)
        assertEquals(5, out.savedInHistory)
        val after = records(store).getValue(id)
        assertEquals(1, webs(store).size)
        assertEquals("pw6", str(after, "password"))
        // Newest-dated first, at most five: the oldest (the vault's pw0) dropped.
        assertEquals(listOf("pw5", "pw4", "pw3", "pw2", "pw1"), history(after))
        assertEquals(str(before, "username"), str(after, "username"))
        assertEquals(before["scope"], after["scope"])
    }

    @Test fun picking_the_vault_password_keeps_it_and_saves_the_import_one_in_history() {
        val store = vaultWith("vault-pw")
        val r = review(store, login("file-pw"))
        val out = r.commit(store)
        assertEquals(1, out.updated)
        val after = webs(store).single()
        assertEquals("vault-pw", str(after, "password"))
        assertEquals(listOf("file-pw"), history(after))
        // Importing the same file again asks nothing: the password is in the history already.
        val again = review(store, login("file-pw"))
        assertTrue(again.conflicts.isEmpty())
        assertEquals(0, again.willImport)
        assertEquals(ImportRowStatus.DUPLICATE, again.rows.single().base)
    }

    @Test fun pick_without_a_vault_entry_creates_one_login_and_consumes_the_others() {
        val store = CountingStore()
        val r = review(store, login("a", modified = 1), login("b", modified = 3), login("c", modified = 2), login("b", modified = 1))
        val g = r.conflicts.single()
        assertEquals(3, g.options.size)
        val out = r.commit(store)
        assertEquals(1, out.created)
        assertEquals(1, out.keptOne)
        assertEquals(2, out.savedInHistory)
        val web = webs(store).single()
        assertEquals("b", str(web, "password"))
        assertEquals(listOf("c", "a"), history(web))
        assertTrue(notes(store).isEmpty())
    }

    @Test fun pick_of_another_option_creates_the_login_from_that_row() {
        val store = CountingStore()
        val r = review(store, login("a", notes = "first row"), login("b", notes = "second row"))
        r.pick(r.conflicts.single().id, 1)
        assertTrue(r.conflicts.single().decided)
        r.commit(store)
        val web = webs(store).single()
        assertEquals("b", str(web, "password"))
        assertEquals("second row", str(web, "notes"))
        assertEquals(listOf("a"), history(web))
    }

    @Test fun keep_both_keeps_todays_note_copies() {
        val store = CountingStore()
        val r = review(store, login("a"), login("b"), login("b"))
        r.setConflict(r.conflicts.single().id, ConflictDecision.KEEP_BOTH)
        assertEquals(listOf(ImportDecision.ADD, ImportDecision.KEEP_BOTH, ImportDecision.SKIP), r.rows.map { it.decision })
        val out = r.commit(store)
        assertEquals(2, out.created)
        assertEquals("a", str(webs(store).single(), "password"))
        assertTrue(str(notes(store).single(), "title")!!.endsWith("(imported copy)"))
        // With a vault entry: the entry is untouched, each other password becomes a copy.
        val vault = vaultWith("v")
        val entry = webs(vault).single()
        val withVault = review(vault, login("v"), login("x"))
        withVault.setConflict(withVault.conflicts.single().id, ConflictDecision.KEEP_BOTH)
        withVault.commit(vault)
        assertEquals(entry, webs(vault).single())
        assertEquals(1, notes(vault).size)
    }

    @Test fun skip_leaves_the_vault_untouched_and_is_offered_only_with_a_vault_entry() {
        val store = vaultWith("v")
        val before = store.snapshot.records
        val r = review(store, login("x"), login("y"))
        r.setConflict(r.conflicts.single().id, ConflictDecision.SKIP)
        assertEquals(0, r.willImport)
        val out = r.commit(store)
        assertEquals(0, out.created + out.updated)
        assertEquals(before, store.snapshot.records)
        // No vault entry: Skip is not a choice.
        val fresh = review(CountingStore(), login("x"), login("y"))
        fresh.setConflict(fresh.conflicts.single().id, ConflictDecision.SKIP)
        assertEquals(ConflictDecision.PICK, fresh.conflicts.single().decision)
    }

    @Test fun identical_duplicates_keep_todays_behaviour() {
        val store = CountingStore()
        val r = review(store, login("same"), login("same"), login("other", user = "sam"))
        assertTrue(r.conflicts.isEmpty())
        assertEquals(ImportRowStatus.DUPLICATE, r.rows[1].base)
        assertEquals(ImportDecision.SKIP, r.rows[1].decision)
        r.commit(store)
        val again = review(store, login("same"))
        assertTrue(again.conflicts.isEmpty())
        assertEquals(ImportRowStatus.DUPLICATE, again.rows.single().base)
        assertEquals(0, again.willImport)
    }

    @Test fun use_newest_for_all_reapplies_the_default_pick() {
        val r = review(CountingStore(), login("a", modified = 1), login("b", modified = 2), login("c", user = "x"), login("d", user = "x", modified = 9))
        assertEquals(2, r.conflicts.size)
        r.pick(0, 0)
        r.setConflict(1, ConflictDecision.KEEP_BOTH)
        r.useNewestForAll()
        assertTrue(r.conflicts.all { it.decision == ConflictDecision.PICK && it.picked == it.defaultPick })
        assertEquals(listOf("b", "d"), r.conflicts.map { it.options[it.picked].password })
        // The old per-row "change all" buttons leave conflict rows alone.
        r.setAllExisting(ImportDecision.SKIP)
        assertEquals(2, r.willImport)
    }

    @Test fun from_slug_tag_is_added_and_capped_safely() {
        val store = CountingStore()
        review(store, login("a"), ImportCandidate(ImportCandidate.Kind.NOTE, "Memo", notes = "n"), format = ImportFormat.BITWARDEN).commit(store)
        assertTrue(records(store).values.all { "from-bitwarden" in tags(it) })
        // Twenty tags already: the tag is left out, nothing fails.
        val full = (1..20).map { "t$it" }
        val capped = CountingStore()
        review(capped, login("a", user = "full", tags = full), format = ImportFormat.KEEPASS_KDBX).commit(capped)
        assertEquals(full, tags(webs(capped).single()))
        // A pick update tags the vault entry too; no format (own restore paths): no tag.
        val vault = vaultWith("v")
        assertFalse(tags(webs(vault).single()).any { it.startsWith("from-") })
        review(vault, login("x", modified = now), format = ImportFormat.ONE_PASSWORD_1PUX).commit(vault)
        assertTrue("from-1password" in tags(webs(vault).single()))
        assertEquals("from-chrome", ImportProvenance.tag(ImportFormat.CHROME))
        assertEquals("from-apple-passwords", ImportProvenance.tag(ImportFormat.CXF))
        assertNull(ImportProvenance.tag(null))
    }

    private fun createdAt(r: Map<String, JsonValue>) = (r["created_at"] as JsonValue.Int).v
    private val day = 86_400L

    @Test fun a_second_import_with_a_newer_password_beats_the_first_import() {
        // Rule 10: the login imported from A keeps A's date, not the import time, so B's newer password wins.
        val store = CountingStore()
        review(store, login("a-pw", modified = now - 30 * day), format = ImportFormat.BITWARDEN).commit(store)
        assertEquals(now - 30 * day, createdAt(webs(store).single()))
        val r = review(store, login("b-pw", modified = now - 5 * day), format = ImportFormat.ONE_PASSWORD_1PUX)
        val g = r.conflicts.single()
        assertTrue(g.hasVault)
        assertEquals("b-pw", g.options[g.picked].password)
        r.commit(store)
        val after = webs(store).single()
        assertEquals("b-pw", str(after, "password"))
        assertEquals(listOf("a-pw"), history(after))
        assertEquals(now - 5 * day, createdAt(after))
    }

    @Test fun a_second_import_with_an_older_password_keeps_the_first_import() {
        val store = CountingStore()
        review(store, login("a-pw", modified = now - 5 * day), format = ImportFormat.BITWARDEN).commit(store)
        val r = review(store, login("b-pw", modified = now - 30 * day), format = ImportFormat.ONE_PASSWORD_1PUX)
        val g = r.conflicts.single()
        assertTrue(g.options[g.picked].vault)
        r.commit(store)
        val after = webs(store).single()
        assertEquals("a-pw", str(after, "password"))
        assertEquals(listOf("b-pw"), history(after))
        // Keeping the vault's password leaves created_at alone.
        assertEquals(now - 5 * day, createdAt(after))
    }

    @Test fun a_picked_new_login_gets_its_option_date_and_never_a_future_one() {
        val store = CountingStore()
        review(store, login("old", modified = now - 9 * day), login("new", modified = now - day)).commit(store)
        assertEquals(now - day, createdAt(webs(store).single()))
        val future = CountingStore()
        review(future, login("x", modified = now + 10 * day)).commit(future)
        assertEquals(now, createdAt(webs(future).single()))
    }

    @Test fun undo_restores_a_pick_update_with_its_history() {
        val store = vaultWith("v")
        val id = records(store).keys.single()
        val before = records(store)
        val written = CapturingStore(store)
        review(store, login("x", modified = now)).commit(written)
        assertEquals("x", str(records(store).getValue(id), "password"))
        val j = ImportUndo.journal("i", now, "chrome", recordsOf(written.base!!), recordsOf(written.after!!))
        assertTrue(id in j.replaced)
        val plan = ImportUndo.plan(j, records(store), now)
        // The earlier record comes back (password, empty history); the restore is a new edit, so updated_at moves on.
        assertEquals(before.getValue(id) - "updated_at", plan.restore.getValue(id) - "updated_at")
        assertTrue(history(plan.restore.getValue(id)).isEmpty())
    }

    @Test fun nothing_is_written_before_apply() {
        val store = vaultWith("v")
        val commits = store.commits
        val snap = store.snapshot
        val r = review(store, login("x"), login("y"))
        r.pick(0, 2)
        r.setConflict(0, ConflictDecision.KEEP_BOTH)
        r.useNewestForAll()
        assertEquals(commits, store.commits)
        assertEquals(snap, store.snapshot)
    }

    @Test fun a_vault_entry_changed_since_the_review_stops_the_pick() {
        val store = vaultWith("v")
        val r = review(store, login("x", modified = now))
        review(store, login("y", modified = now + 5)).commit(store)
        val e = runCatching { r.commit(store) }.exceptionOrNull()
        assertEquals(ImportReviewException.Kind.TARGET_REVISION_CHANGED, (e as? ImportReviewException)?.kind)
    }

    @Test fun options_hide_the_password_and_the_report_has_its_line() {
        val o = ConflictOption("correct horse", false, listOf(0), null)
        assertEquals(ConflictOption.MASK + "orse", o.masked)
        assertEquals(ConflictOption.MASK, ConflictOption("abc", false, listOf(0), null).masked)
        assertFalse(o.toString().contains("horse"))
        val g = review(CountingStore(), login("secret-one"), login("secret-two")).conflicts.single()
        assertFalse(g.toString().contains("secret"))
        val report = SwitchReport.build(emptyList(), emptyMap(), emptyMap())
        assertNull(report.conflictLine(EnglishTxt()))
        assertEquals(
            "2 logins: kept the password you chose, 1 other password saved in history",
            report.copy(keptOne = 2, savedInHistory = 1).conflictLine(EnglishTxt()),
        )
    }

    @Test fun the_switch_report_counts_a_merged_login_once() {
        val store = CountingStore()
        val r = review(store, login("a"), login("b"), login("c"))
        val written = CapturingStore(store)
        r.commit(written)
        val report = SwitchReport.build(r.rows, recordsOf(written.base!!), recordsOf(written.after!!))
        assertEquals(1, report.added)
        assertEquals(0, report.updated)
        assertEquals(0, report.skipped)
        assertEquals(3, report.written)
    }
}
