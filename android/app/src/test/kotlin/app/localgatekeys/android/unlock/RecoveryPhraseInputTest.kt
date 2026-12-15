package app.localgatekeys.android.unlock

import app.localgatekeys.core.crypto.Bip39
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** Commas, numbering and line breaks separate recovery words like spaces (as iOS `PhraseProgress.cleaned`). */
class RecoveryPhraseInputTest {
    private fun words(text: String) = RecoveryPhraseInput.cleaned(text).split(Regex("\\s+")).filter { it.isNotEmpty() }

    @Test fun separators_become_spaces() {
        assertEquals(listOf("abandon", "ability", "able"), words("abandon, ability, able"))
        assertEquals(listOf("abandon", "ability", "able"), words("1. abandon 2. ability\n3. able"))
        assertEquals(listOf("abandon", "ability", "able", "about"), words("abandon,ability;able-about"))
        assertEquals(listOf("Abandon"), words("  Abandon  "))
    }

    @Test fun a_real_phrase_written_each_way_gives_the_same_entropy() {
        val entropy = ByteArray(32) { (it * 7 + 3).toByte() }
        val list = Bip39.phrase(entropy).split(" ")
        val written = listOf(
            list.joinToString(", "),
            list.joinToString(","),
            list.withIndex().joinToString("\n") { (i, w) -> "${i + 1}. $w" },
            list.withIndex().joinToString("  ") { (i, w) -> "${i + 1}) ${w.uppercase()}" },
        )
        for (text in written) {
            assertArrayEquals(text.take(30), entropy, Bip39.entropy(RecoveryPhraseInput.cleaned(text)))
            assertThrows("without the clean-up: ${text.take(30)}", Exception::class.java) { Bip39.entropy(text) }
        }
    }
}
