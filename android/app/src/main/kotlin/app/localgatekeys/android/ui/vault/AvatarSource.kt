package app.localgatekeys.android.ui.vault

import app.localgatekeys.android.vault.SiteLogo
import app.localgatekeys.core.sync.IconStates
import app.localgatekeys.core.sync.ItemIcons

/**
 * What an item's avatar draws for its custom icon (contract 2026-11-30 I6): the custom picture, the chosen logo, the
 * chosen symbol, else [Automatic] (today's order: website icon, bundled logo, kind symbol). A logo this build does not
 * bundle, an unknown symbol or picture bytes that fail the I1 header checks fall through to [Automatic].
 */
sealed interface AvatarSource {
    /** A checked picture; [key] is its base64 text (the decoded-bitmap cache key). */
    class Picture(val key: String, val bytes: ByteArray) : AvatarSource

    data class Logo(val logo: SiteLogo, val drawable: Int) : AvatarSource

    data class Glyph(val name: String) : AvatarSource

    data object Automatic : AvatarSource

    companion object {
        /** The source for [icon], given the bundled logos and their drawables (slug -> resource id). */
        fun of(icon: ItemIcons.Choice?, logos: Map<String, SiteLogo>, drawables: Map<String, Int>): AvatarSource = when (icon) {
            null -> Automatic
            is ItemIcons.Choice.Png -> icon.bytes()?.let { Picture(icon.value, it) } ?: Automatic
            is ItemIcons.Choice.Logo -> {
                val logo = logos[icon.value]
                val drawable = drawables[icon.value]
                if (logo != null && drawable != null) Logo(logo, drawable) else Automatic
            }
            is ItemIcons.Choice.Glyph -> if (icon.value in IconStates.GLYPHS) Glyph(icon.value) else Automatic
        }
    }
}
