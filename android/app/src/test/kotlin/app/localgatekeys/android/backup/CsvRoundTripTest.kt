package app.localgatekeys.android.backup

import app.localgatekeys.core.importing.ImportCandidate
import app.localgatekeys.core.importing.ImportFormat
import app.localgatekeys.core.importing.ImportSource
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.json.JsonValue.Obj
import app.localgatekeys.core.json.JsonValue.Str
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.sync.StoreSnapshot
import org.junit.Assert.assertEquals
import org.junit.Test

/** This app's CSV export read back by its own importer: the formula guard comes off, nothing else changes. */
class CsvRoundTripTest {
    private fun obj(vararg p: Pair<String, JsonValue>) = Obj(mapOf(*p))

    private fun web(title: String, url: String, user: String, pw: String, notes: String) = obj(
        "ns" to Str("entry"),
        "record" to obj(
            "kind" to Str("web"), "label" to Str(title), "scope" to obj("origin" to Str(url)),
            "username" to Str(user), "password" to Str(pw), "notes" to Str(notes),
        ),
    )

    private fun meta() = SyncMeta(digest = "d", body = "b", updatedAt = 1, vv = emptyMap(), deleted = false, deletedAt = null)

    private fun roundTrip(vararg logins: JsonValue): List<ImportCandidate> {
        val ids = logins.indices.map { "id$it" }
        val snap = StoreSnapshot(records = ids.zip(logins).toMap(), meta = ids.associateWith { meta() })
        val text = CsvExport.build(snap, hidden = emptySet(), unseal = { null }).text
        return ImportSource.candidates(text.toByteArray(Charsets.UTF_8), ImportFormat.APPLE_CSV).candidates
    }

    @Test fun guarded_cells_come_back_exactly() {
        val titles = listOf("=SUM(A1)", "+1 shop", "-minus", "@home", "\tTabbed")
        val back = roundTrip(
            *titles.mapIndexed { i, t -> web(t, "https://s$i.test", "+44 user$i", "=pw$i", "-note $i\n@line two") }.toTypedArray(),
        )
        assertEquals(titles.size, back.size)
        for (c in back) {
            val i = titles.indexOf(c.title)
            assertEquals("title $i", true, i >= 0)
            assertEquals(listOf("https://s$i.test"), c.urls)
            assertEquals("-note $i\n@line two", c.notes)
            // Sign-in cells were never guarded: they come back as they were, symbol first.
            assertEquals("+44 user$i", c.username)
            assertEquals("=pw$i", c.password)
        }
    }

    @Test fun values_that_really_start_with_a_quote_are_kept() {
        val back = roundTrip(
            web("'quoted title", "https://q.test", "u", "p", "'note"),
            web("''=double", "https://r.test", "'=user", "'+pw", "'"),
        ).sortedBy { it.urls.first() }
        assertEquals("'quoted title", back[0].title)
        assertEquals("'note", back[0].notes)
        // The export guards "''=double" not at all (it starts with '), so the importer leaves it alone too.
        assertEquals("''=double", back[1].title)
        assertEquals("'", back[1].notes)
        // Username and password are never guarded or unguarded.
        assertEquals("'=user", back[1].username)
        assertEquals("'+pw", back[1].password)
    }

    @Test fun a_quote_before_a_guarded_character_written_by_the_person_is_the_one_case_that_changes() {
        // "'=x" is exported as is (it starts with '), and reads back as "=x": the one value the reverse rule cannot tell
        // from a guarded cell. Documented, not hidden.
        val back = roundTrip(web("'=x", "https://z.test", "u", "p", ""))
        assertEquals("=x", back.single().title)
    }
}
