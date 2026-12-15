package app.localgatekeys.android.backup

import app.localgatekeys.android.i18n.EnglishTxt
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.json.JsonValue.Obj
import app.localgatekeys.core.json.JsonValue.Str
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreSnapshot
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Import & Export › Export as CSV (ios VaultExporter.csvText / LGKCore CSVExport). */
class CsvExportTest {
    private fun obj(vararg p: Pair<String, JsonValue>) = Obj(mapOf(*p))

    private fun web(title: String, url: String, user: String, pw: String, notes: String = "", totp: JsonValue? = null, kind: String = "web") = obj(
        "ns" to Str("entry"),
        "record" to Obj(
            listOfNotNull(
                "kind" to Str(kind), "label" to Str(title), "scope" to obj("origin" to Str(url)),
                "username" to Str(user), "password" to Str(pw), "notes" to Str(notes), totp?.let { "totp" to it },
            ).toMap(),
        ),
    )

    private fun meta(deleted: Boolean = false) = SyncMeta(
        digest = if (deleted) null else "d", body = if (deleted) null else "b", updatedAt = 1,
        vv = emptyMap(), deleted = deleted, deletedAt = if (deleted) 2 else null,
    )

    private fun snap(vararg rows: Triple<String, JsonValue, Boolean>) = StoreSnapshot(
        records = rows.filter { !it.third }.associate { it.first to it.second },
        meta = rows.associate { it.first to meta(it.third) },
    )

    private val note = obj("ns" to Str("item"), "record" to obj("kind" to Str("note"), "title" to Str("Secret note")))

    @Test fun writes_the_apple_layout_sorted_and_quoted() {
        val s = snap(
            Triple("b", web("beta", "https://b.test", "bob", "p,w\"1", notes = "line1\nline2"), false),
            Triple("a", web("Alpha", "https://a.test", "al", "pw"), false),
            Triple("n", note, false),
            Triple("d", web("Desk", "", "u", "p", kind = "desktop"), false),
            Triple("x", web("Gone", "https://x.test", "x", "x"), true),
            Triple("h", web("Hidden", "https://h.test", "h", "h"), false),
        )
        val rows = CsvExport.build(s, hidden = setOf("h"), unseal = { null })
        assertEquals(2, rows.count)
        assertFalse(rows.totpLeftOut)
        assertEquals(
            "Title,URL,Username,Password,Notes,OTPAuth\r\n" +
                "Alpha,https://a.test,al,pw,,\r\n" +
                "beta,https://b.test,bob,\"p,w\"\"1\",\"line1\nline2\",\r\n",
            rows.text,
        )
    }

    @Test fun formula_looking_free_text_is_quoted_and_sign_in_fields_stay_exact() {
        val s = snap(Triple("a", web("=title", "https://example.test", "+user", "-value", notes = "@note"), false))
        val rows = CsvExport.build(s, emptySet())
        assertEquals(
            "Title,URL,Username,Password,Notes,OTPAuth\r\n" +
                "'=title,https://example.test,+user,-value,'@note,\r\n",
            rows.text,
        )
    }

    @Test fun a_2fa_secret_goes_out_as_otpauth_unless_it_is_locked() {
        val plain = obj("secret" to Str("JBSWY3DPEHPK3PXP"), "algorithm" to Str("SHA1"), "digits" to JsonValue.Int(6), "period" to JsonValue.Int(30))
        val sealed = obj("sealed" to Str("opaque"))
        val s = snap(
            Triple("a", web("My Bank", "https://a.test", "al", "pw", totp = plain), false),
            Triple("b", web("Locked", "https://b.test", "bo", "pw", totp = sealed), false),
        )
        val rows = CsvExport.build(s, emptySet()) { t -> (t["secret"] as? Str)?.v }
        assertTrue(rows.totpLeftOut)
        val lines = rows.text.split("\r\n")
        assertEquals("Locked,https://b.test,bo,pw,,", lines[1])
        assertEquals("My Bank,https://a.test,al,pw,,otpauth://totp/My%20Bank?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30", lines[2])
    }

    @Test fun the_file_name_is_the_iphones() {
        assertEquals("LocalGateKeys-Export-2027-01-15.csv", CsvExport.fileName(1_800_000_000L, java.time.ZoneOffset.UTC))
    }

    @Test fun nothing_is_read_or_made_when_the_owner_check_is_declined() = runBlocking {
        var loads = 0
        val s = snap(Triple("a", web("Alpha", "https://a.test", "al", "pw"), false))
        val counting = app.localgatekeys.android.editor.CountingStore(s)
        val store = { loads++; counting as ItemStore }
        val declined = CsvExportFlow(store, { false }, Dispatchers.Unconfined, EnglishTxt())
        assertNull(declined.make())
        assertEquals(0, loads)
        assertEquals(EnglishTxt().s(app.localgatekeys.android.R.string.cxf_export_declined), declined.state.value.message)

        val ok = CsvExportFlow(store, { true }, Dispatchers.Unconfined, EnglishTxt())
        val bytes = ok.make()!!
        assertTrue(String(bytes, Charsets.UTF_8).startsWith("Title,URL,Username,Password,Notes,OTPAuth\r\nAlpha,"))
        ok.written(true)
        // The bytes handed to the picker are zeroed once written.
        assertTrue(bytes.all { it == 0.toByte() })
        assertEquals(EnglishTxt().s(app.localgatekeys.android.R.string.csv_export_saved), ok.state.value.message)
    }
}
