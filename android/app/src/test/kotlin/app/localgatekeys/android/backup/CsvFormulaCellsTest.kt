package app.localgatekeys.android.backup

import org.junit.Assert.assertEquals
import org.junit.Test

/** CSV export: a free-text cell a spreadsheet would run as a formula starts with `'`; sign-in fields stay exact. */
class CsvFormulaCellsTest {
    @Test fun formula_starts_get_a_quote() {
        for (s in listOf("=SUM(A1)", "+1", "-2", "@cmd", "\tx", "\rx")) assertEquals("'$s", CsvExport.inert(s))
        for (s in listOf("", "plain", "a=b", "'already", " =x")) assertEquals(s, CsvExport.inert(s))
    }
}
