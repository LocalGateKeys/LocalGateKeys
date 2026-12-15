package app.localgatekeys.android.ui.vault

/**
 * The 2FA codes strip in the two-pane layout: exactly [VISIBLE] equal cards fill the strip's width (no cut-off fourth).
 * When a card is too narrow for "123 456", the inner padding shrinks first, then the code's font, never below [MIN_CODE_SP].
 */
object CodeStrip {
    const val VISIBLE = 3
    const val GAP_DP = 12f
    const val EDGE_DP = 14f
    const val PADDING_DP = 14f
    const val MIN_PADDING_DP = 6f
    const val CODE_SP = 22f
    /** The app's smallest text size. */
    const val MIN_CODE_SP = 12f
    /** "123 456": seven monospace characters, each about 0.6 em wide. */
    private const val CODE_EM = 7 * 0.6f

    /** [width] and [padding] in dp, [codeSp] in sp (before the font scale). */
    data class Tile(val width: Float, val padding: Float, val codeSp: Float)

    fun cardWidth(stripWidthDp: Float): Float =
        ((stripWidthDp - 2 * EDGE_DP - (VISIBLE - 1) * GAP_DP) / VISIBLE).coerceAtLeast(1f)

    fun twoPaneTile(stripWidthDp: Float, fontScale: Float = 1f): Tile {
        val width = cardWidth(stripWidthDp)
        val scale = fontScale.coerceAtLeast(0.5f)
        val need = CODE_EM * CODE_SP * scale
        val padding = ((width - need) / 2).coerceIn(MIN_PADDING_DP, PADDING_DP)
        val room = width - 2 * padding
        val codeSp = if (room >= need) CODE_SP else (room / (CODE_EM * scale)).coerceIn(MIN_CODE_SP, CODE_SP)
        return Tile(width, padding, codeSp)
    }
}
