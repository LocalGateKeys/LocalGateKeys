package app.localgatekeys.android.ui.vault

import android.os.Build

/**
 * How a list row of an item waiting for Pro hides its content under the "Pro required" pill.
 * [Modifier.blur] needs Android 12 (API 31); older systems get placeholder bars instead, so the text is never readable.
 */
object WaitingRowStyle {
    enum class Mode { BLUR, PLACEHOLDER }

    const val MIN_BLUR_SDK = 31

    /** The "Pro required" pill spans this share of the row's content, up to [PILL_MAX_DP]. */
    const val PILL_FRACTION = 0.6f
    const val PILL_MAX_DP = 320f

    fun pillWidth(rowWidthDp: Float): Float = (rowWidthDp * PILL_FRACTION).coerceIn(0f, PILL_MAX_DP)

    fun modeFor(sdk: Int): Mode = if (sdk >= MIN_BLUR_SDK) Mode.BLUR else Mode.PLACEHOLDER

    fun current(): Mode = modeFor(Build.VERSION.SDK_INT)
}
