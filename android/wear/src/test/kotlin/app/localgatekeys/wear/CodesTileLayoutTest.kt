package app.localgatekeys.wear

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CodesTileLayoutTest {
    /** The English strings, read from the module's own res/values/strings.xml. */
    private val texts = object : TileTexts {
        private val strings: Map<String, String> =
            Regex("<string name=\"([a-z_]+)\"[^>]*>([^<]*)</string>").findAll(stringsFile().readText())
                .associate { it.groupValues[1] to it.groupValues[2].replace("\'", "'") }

        private fun s(key: String, n: Long? = null) = strings.getValue(key).let { if (n == null) it else it.replace("%1\$d", n.toString()) }
        override fun noData() = s("tile_no_data")
        override fun locked() = s("tile_locked")
        override fun lockedImmediately() = s("tile_locked_immediately")
        override fun empty() = s("tile_empty")
        override fun watchLocked() = s("tile_watch_locked")
        override fun updatedNow() = s("tile_updated_now")
        override fun updatedMinutes(n: Long) = s("tile_updated_minutes", n)
        override fun updatedHours(n: Long) = s("tile_updated_hours", n)
        override fun updatedDays(n: Long) = s("tile_updated_days", n)
    }

    private fun footer(m: TileModel) = CodesTileLayout.footerText(m.footer, texts)

    /**
     * The wear module's strings.xml, found from the test classes' folder or the working folder (Gradle runs in the module,
     * an IDE may run in the repository), never another module's file of the same name.
     */
    private fun stringsFile(): File {
        val rel = "src/main/res/values/strings.xml"
        val starts = listOfNotNull(
            runCatching { File(CodesTileLayoutTest::class.java.protectionDomain.codeSource.location.toURI()) }.getOrNull(),
            File(System.getProperty("user.dir") ?: "."),
        )
        for (start in starts) {
            var d: File? = start.absoluteFile
            while (d != null) {
                val dir: File = d
                val here = listOfNotNull(File(dir, rel).takeIf { dir.name == "wear" }, File(dir, "wear/$rel"), File(dir, "android/wear/$rel"))
                here.firstOrNull { it.isFile }?.let { return it }
                d = dir.parentFile
            }
        }
        throw AssertionError("wear strings.xml not found from $starts")
    }

    @Test fun two_codes_give_two_rows() {
        val m = CodesTileLayout.model(listOf(PinnedCode("GitHub", "123456", 20_000), PinnedCode("Bank", "12345678", 20_000)), ageSeconds = 3)
        assertEquals(2, m.rows.size)
        assertEquals(listOf("123 456", "1234 5678"), m.rows.map { it.digits })
        assertEquals(listOf("GitHub", "Bank"), m.rows.map { it.title })
        assertEquals("Updated just now", footer(m))
        // The protolayout tree builds (Column of rows and spacers plus the footer).
        CodesTileLayout.layout(m, texts)
    }

    @Test fun an_old_state_shows_its_age() {
        val m = CodesTileLayout.model(listOf(PinnedCode("GitHub", null)), ageSeconds = 150)
        assertEquals("Updated 2 min ago", footer(m))
        assertEquals("Updated 3 h ago", footer(CodesTileLayout.model(listOf(PinnedCode("a", null)), ageSeconds = 3 * 3_600 + 5)))
        assertEquals("Updated 4 d ago", footer(CodesTileLayout.model(listOf(PinnedCode("a", null)), ageSeconds = 4 * 86_400)))
        // The titles stay, the expired digits do not.
        assertEquals(CodesTileLayout.HIDDEN, m.rows.single().digits)
        assertFalse(m.rows.single().shown)
    }

    @Test fun no_data_asks_to_open_the_phone_app() {
        val m = CodesTileLayout.model(null, ageSeconds = 0)
        assertTrue(m.rows.isEmpty())
        assertEquals("Open LocalGateKeys on your phone", footer(m))
        CodesTileLayout.layout(m, texts)
    }

    @Test fun locked_phone_shows_no_titles() {
        val m = CodesTileLayout.model(TileInput.Locked(immediately = false))
        assertTrue(m.rows.isEmpty())
        assertEquals("Unlock LocalGateKeys on your phone to see codes", footer(m))
        assertTrue(footer(CodesTileLayout.model(TileInput.Locked(immediately = true))).startsWith("Set Auto-lock"))
        assertEquals("Pin a code in LocalGateKeys", footer(CodesTileLayout.model(emptyList(), 0)))
    }

    @Test fun a_locked_watch_hides_the_digits() {
        val m = CodesTileLayout.model(listOf(PinnedCode("GitHub", "123456", 20_000), PinnedCode("Odd", "")), 0, watchLocked = true)
        assertTrue(m.rows.none { it.shown || "123" in it.digits })
        assertEquals("Unlock your watch to see codes", footer(m))
        // No code at all: a dash, not hidden dots.
        assertEquals(CodesTileLayout.NO_CODE, CodesTileLayout.model(listOf(PinnedCode("Odd", "")), 0).rows.single().digits)
    }

    @Test fun to_string_never_shows_a_code() {
        assertFalse("123456" in PinnedCode("GitHub", "123456").toString())
        assertFalse("123" in CodesTileLayout.model(listOf(PinnedCode("GitHub", "123456", 1)), 0).toString())
    }
    // MARK: timeline (each code until its own expiry, digits re-checked against the watch's lock)

    private val now = 1_800_000_000_000L
    private val visible = CodesTileService.VISIBLE_MILLIS

    private fun digits(span: CodesTileLayout.Span) = span.model.rows.map { it.digits }

    @Test fun digits_stay_for_the_visible_window_and_the_tile_is_asked_for_again_then() {
        val input = TileInput.Known(listOf(PinnedCode("GitHub", "123456", 25_000)), 2)
        val spans = CodesTileLayout.timeline(input, watchLocked = false, nowMillis = now, visibleMillis = visible)
        assertEquals(2, spans.size)
        assertEquals(listOf("123 456"), digits(spans[0]))
        assertEquals(now, spans[0].startMillis)
        assertEquals(now + visible, spans[0].endMillis)
        assertEquals(listOf(CodesTileLayout.HIDDEN), digits(spans[1]))
        assertEquals(now + visible, spans[1].startMillis)
        assertEquals(null, spans[1].endMillis)
        // Asked for again when the digits go: the next tile shows the same, still valid code for the rest of its time.
        assertEquals(visible, CodesTileLayout.freshnessMillis(spans, now, CodesTileService.FRESHNESS_MILLIS))
        val later = CodesTileLayout.timeline(
            TileInput.Known(listOf(PinnedCode("GitHub", "123456", 10_000)), 17), watchLocked = false, nowMillis = now + visible, visibleMillis = visible,
        )
        assertEquals(listOf("123 456"), digits(later[0]))
        assertEquals(now + visible + 10_000, later[0].endMillis)
    }

    @Test fun no_code_stays_past_its_own_validity_and_the_others_stay() {
        val input = TileInput.Known(
            listOf(PinnedCode("Short", "111111", 4_000), PinnedCode("Long", "22223333", 12_000), PinnedCode("None", "")),
            0,
        )
        val spans = CodesTileLayout.timeline(input, watchLocked = false, nowMillis = now, visibleMillis = visible)
        assertEquals(3, spans.size)
        assertEquals(listOf("111 111", "2222 3333", CodesTileLayout.NO_CODE), digits(spans[0]))
        assertEquals(now to now + 4_000, spans[0].startMillis to spans[0].endMillis)
        assertEquals(listOf(CodesTileLayout.HIDDEN, "2222 3333", CodesTileLayout.NO_CODE), digits(spans[1]))
        assertEquals(now + 4_000 to now + 12_000, spans[1].startMillis to spans[1].endMillis)
        assertEquals(listOf(CodesTileLayout.HIDDEN, CodesTileLayout.HIDDEN, CodesTileLayout.NO_CODE), digits(spans[2]))
        assertEquals(now + 12_000, spans[2].startMillis)
        for (span in spans) {
            for ((row, code) in span.model.rows.zip(input.codes)) {
                if (row.shown) assertTrue(span.endMillis!! <= now + code.validForMillis)
            }
        }
    }

    @Test fun a_locked_watch_or_no_valid_code_gives_one_entry_without_digits() {
        val codes = TileInput.Known(listOf(PinnedCode("GitHub", "123456", 25_000)), 0)
        val locked = CodesTileLayout.timeline(codes, watchLocked = true, nowMillis = now, visibleMillis = visible)
        assertEquals(1, locked.size)
        assertFalse(locked[0].model.rows.any { it.shown })
        assertEquals(CodesTileService.FRESHNESS_MILLIS, CodesTileLayout.freshnessMillis(locked, now, CodesTileService.FRESHNESS_MILLIS))
        val expired = CodesTileLayout.timeline(TileInput.Known(listOf(PinnedCode("GitHub", null)), 0), false, now, visible)
        assertEquals(1, expired.size)
        assertEquals(null, expired[0].startMillis)
        assertEquals(1, CodesTileLayout.timeline(TileInput.NoData, false, now, visible).size)
    }

    @Test fun a_code_with_no_time_left_is_never_shown() {
        val spans = CodesTileLayout.timeline(TileInput.Known(listOf(PinnedCode("GitHub", "123456", 0)), 0), false, now, visible)
        assertFalse(spans.any { s -> s.model.rows.any { it.shown } })
    }
}
