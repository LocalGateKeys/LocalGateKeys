package app.localgatekeys.android.unlock

/**
 * 2026-11-28 (as iOS `PhraseProgress.cleaned`): people write the recovery words with commas, one per line, or numbered
 * as the setup screen shows them ("1. abandon, 2. ability"). Every word in the list is plain a-z, so anything that is
 * not a letter separates words: commas, full stops, numbers, dashes and line breaks all become spaces. Applied just
 * before the phrase is checked ([Unlocker]); the shared phrase check (`Bip39.normalise`) is unchanged.
 */
object RecoveryPhraseInput {
    fun cleaned(text: String): String = buildString(text.length) {
        for (ch in text) append(if (ch.isLetter()) ch else ' ')
    }
}
