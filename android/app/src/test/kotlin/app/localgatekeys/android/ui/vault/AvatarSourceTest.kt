package app.localgatekeys.android.ui.vault

import app.localgatekeys.android.ui.detail.pickerLogos
import app.localgatekeys.android.vault.IconPictureSize
import app.localgatekeys.android.vault.SiteLogo
import app.localgatekeys.android.vault.VaultItem
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.Wrapper
import app.localgatekeys.core.sync.IconStates
import app.localgatekeys.core.sync.ItemIcons
import app.localgatekeys.core.sync.StoreSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The custom icon's drawing order (contract 2026-11-30 I6) and the picture size rules (I5), without a Bitmap. */
class AvatarSourceTest {
    private val github = SiteLogo("github", "GitHub", 0x181717)
    private val logos = mapOf("github" to github, "nodrawable" to SiteLogo("nodrawable", "No drawable", 0xFFFFFF))
    private val drawables = mapOf("github" to 42)

    /** A 24-byte PNG header of [w] x [h] (enough for the I1 checks). */
    private fun png(w: Int, h: Int): String {
        val b = ByteArray(24)
        byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A).copyInto(b)
        b[11] = 13
        "IHDR".toByteArray().copyInto(b, 12)
        for (i in 0 until 4) {
            b[16 + i] = (w shr (24 - 8 * i)).toByte()
            b[20 + i] = (h shr (24 - 8 * i)).toByte()
        }
        return Base64Std.encode(b)
    }

    @Test fun automatic_without_a_custom_icon() {
        assertEquals(AvatarSource.Automatic, AvatarSource.of(null, logos, drawables))
    }

    @Test fun a_checked_picture_comes_first() {
        val text = png(2, 2)
        val s = AvatarSource.of(ItemIcons.Choice.Png(text), logos, drawables)
        assertTrue(s is AvatarSource.Picture)
        assertEquals(text, (s as AvatarSource.Picture).key)
        assertEquals(24, s.bytes.size)
    }

    @Test fun a_picture_failing_the_header_checks_is_never_decoded() {
        for (bad in listOf(png(0, 4), png(257, 4), "not base64", png(4, 4).dropLast(4))) {
            assertEquals(bad, AvatarSource.Automatic, AvatarSource.of(ItemIcons.Choice.Png(bad), logos, drawables))
        }
    }

    @Test fun a_chosen_logo_with_its_drawable() {
        assertEquals(AvatarSource.Logo(github, 42), AvatarSource.of(ItemIcons.Choice.Logo("github"), logos, drawables))
        // Unknown here, or listed without a bundled drawable: automatic.
        assertEquals(AvatarSource.Automatic, AvatarSource.of(ItemIcons.Choice.Logo("zzfuture"), logos, drawables))
        assertEquals(AvatarSource.Automatic, AvatarSource.of(ItemIcons.Choice.Logo("nodrawable"), logos, drawables))
    }

    @Test fun a_chosen_symbol_and_every_symbol_has_a_material_icon() {
        for (g in IconStates.GLYPHS) {
            assertEquals(AvatarSource.Glyph(g), AvatarSource.of(ItemIcons.Choice.Glyph(g), logos, drawables))
            assertNotNull(g, KindStyle.glyph(g))
        }
        assertEquals(14, IconStates.GLYPHS.size)
        assertEquals(AvatarSource.Automatic, AvatarSource.of(ItemIcons.Choice.Glyph("future_symbol"), logos, drawables))
        assertNull(KindStyle.glyph("future_symbol"))
    }

    @Test fun items_carry_their_custom_icon_from_the_store() {
        val id = "11111111-1111-4111-8111-111111111111"
        val other = "55555555-5555-4555-8555-555555555555"
        fun note(i: String) = Wrapper.make(
            Namespace.ITEM,
            JsonValue.Obj(linkedMapOf("id" to JsonValue.Str(i), "kind" to JsonValue.Str("note"), "title" to JsonValue.Str("N"), "created_at" to JsonValue.Int(1), "updated_at" to JsonValue.Int(1))),
        )
        val base = StoreSnapshot(records = mapOf(id to note(id), other to note(other)))
        val snap = base.copy(records = ItemIcons.set(id, ItemIcons.Choice.Glyph("key"), base, 1_800_000_000L)!!.records)
        val items = VaultItem.items(snap).associateBy { it.id }
        assertEquals(setOf(id, other), items.keys)
        assertEquals(ItemIcons.Choice.Glyph("key"), items.getValue(id).icon)
        assertNull(items.getValue(other).icon)
    }

    @Test fun pictures_fit_inside_96_then_64_keeping_the_aspect_and_never_grow() {
        assertEquals(listOf(96, 64), IconPictureSize.SIDES)
        assertEquals(96 to 96, IconPictureSize.fit(1000, 1000, 96))
        assertEquals(96 to 48, IconPictureSize.fit(400, 200, 96))
        assertEquals(32 to 64, IconPictureSize.fit(100, 200, 64))
        assertEquals(96 to 1, IconPictureSize.fit(5000, 10, 96))
        assertEquals(2 to 2, IconPictureSize.fit(2, 2, 96))
        assertEquals(96 to 50, IconPictureSize.fit(96, 50, 96))
    }

    @Test fun sample_size_keeps_the_decoded_picture_at_least_the_target() {
        assertEquals(1, IconPictureSize.sampleSize(100, 100, 96))
        assertEquals(1, IconPictureSize.sampleSize(191, 50, 96))
        assertEquals(2, IconPictureSize.sampleSize(192, 50, 96))
        assertEquals(32, IconPictureSize.sampleSize(4000, 3000, 96))
        for ((w, h) in listOf(4000 to 3000, 97 to 97, 30000 to 20)) {
            val s = IconPictureSize.sampleSize(w, h, 96)
            assertTrue(maxOf(w, h) / s >= 96)
            assertTrue(maxOf(w, h) / (s * 2) < 96)
        }
    }

    @Test fun encoded_output_is_kept_only_within_the_limits() {
        assertEquals(5 * 1024 * 1024, IconPictureSize.MAX_INPUT_BYTES)
        assertTrue(IconPictureSize.accepts(Base64Std.decodeStrict(png(96, 96))))
        assertFalse(IconPictureSize.accepts(Base64Std.decodeStrict(png(300, 96))))
        assertFalse(IconPictureSize.accepts(ByteArray(IconStates.MAX_PNG_BYTES + 1)))
    }

    @Test fun picker_logos_search_by_name_or_slug_and_only_with_a_drawable() {
        val all = listOf(github, SiteLogo("gitlab", "GitLab", 0xFC6D26), SiteLogo("nodrawable", "No drawable", 0))
        val d = mapOf("github" to 1, "gitlab" to 2)
        assertEquals(listOf("github", "gitlab"), pickerLogos(all, d, "").map { it.slug })
        assertEquals(listOf("gitlab"), pickerLogos(all, d, " GitL ").map { it.slug })
        assertEquals(emptyList<String>(), pickerLogos(all, d, "drawable").map { it.slug })
    }
}
