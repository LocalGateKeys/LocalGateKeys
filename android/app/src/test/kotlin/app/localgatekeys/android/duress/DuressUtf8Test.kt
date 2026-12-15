package app.localgatekeys.android.duress

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** The wipeable UTF-8 writer gives exactly the bytes the String route gave, so stored duress hashes still match. */
class DuressUtf8Test {
    private fun viaString(points: IntArray): ByteArray {
        val sb = StringBuilder()
        for (p in points) sb.appendCodePoint(p)
        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    @Test fun matches_the_string_route() {
        val samples = listOf(
            intArrayOf(),
            "plain ascii 123".codePoints().toArray(),
            "Grüße, café, ñ".codePoints().toArray(),
            "日本語パスワード".codePoints().toArray(),
            "emoji \uD83D\uDE00 and \uD834\uDD1E".codePoints().toArray(),
            intArrayOf(0x7F, 0x80, 0x7FF, 0x800, 0xFFFF, 0x10000, 0x10FFFF, 0),
            // Lone surrogates become '?'; a high one then a low one join into one character, as in a String.
            intArrayOf(0xD800, 0x41, 0xDC00),
            intArrayOf(0xDBFF, 0xDFFF),
            intArrayOf(0xDC00, 0xD800),
            intArrayOf(0xD83D, 0xD83D, 0xDE00),
        )
        for (s in samples) assertArrayEquals(s.joinToString(), viaString(s), DuressVault.utf8(s))
    }

    @Test fun a_value_past_the_last_code_point_throws_like_the_string_route() {
        assertThrows(IllegalArgumentException::class.java) { viaString(intArrayOf(0x110000)) }
        assertThrows(IllegalArgumentException::class.java) { DuressVault.utf8(intArrayOf(0x110000)) }
        assertThrows(IllegalArgumentException::class.java) { DuressVault.utf8(intArrayOf(-1)) }
    }
}
