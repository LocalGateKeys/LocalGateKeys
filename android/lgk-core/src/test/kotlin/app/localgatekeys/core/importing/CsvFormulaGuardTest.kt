package app.localgatekeys.core.importing

import kotlin.test.Test
import kotlin.test.assertEquals

/** The Safari-layout importer undoes exactly the export's formula guard (one `'` before `= + - @`, tab or CR). */
class CsvFormulaGuardTest {
    @Test
    fun one_quote_before_a_guarded_character_comes_off() {
        for (s in listOf("=SUM(A1)", "+1", "-2", "@cmd", "\tx", "\rx", "=")) assertEquals(s, BrowserCsv.uninert("'$s"))
    }

    @Test
    fun anything_else_is_kept() {
        for (s in listOf("", "'", "''", "'a", "' =x", "=x", "a'=b", "\"'=x", "''=x")) assertEquals(s, BrowserCsv.uninert(s))
    }

    @Test
    fun only_the_safari_layout_title_url_and_notes_are_unguarded() {
        val safari = "Title,URL,Username,Password,Notes,OTPAuth\r\n'=t,https://a.test,'=u,'+p,'-n,\r\n"
        val s = BrowserCsv.load(safari.toByteArray()).candidates.single()
        assertEquals("=t", s.title)
        assertEquals("-n", s.notes)
        assertEquals("'=u", s.username)
        assertEquals("'+p", s.password)
        val chrome = "name,url,username,password,note\r\n'=t,https://a.test,u,p,'-n\r\n"
        val c = BrowserCsv.load(chrome.toByteArray()).candidates.single()
        assertEquals("'=t", c.title)
        assertEquals("'-n", c.notes)
    }
}
