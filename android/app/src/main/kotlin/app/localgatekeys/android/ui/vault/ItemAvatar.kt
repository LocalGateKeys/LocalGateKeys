package app.localgatekeys.android.ui.vault

import android.graphics.BitmapFactory
import android.util.LruCache
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.vault.SiteIconStore
import app.localgatekeys.android.vault.SiteLogo
import app.localgatekeys.android.vault.SiteLogoImages
import app.localgatekeys.android.vault.SiteLogos
import app.localgatekeys.android.vault.VaultItem
import app.localgatekeys.android.vault.iconHost
import app.localgatekeys.android.vault.siteLogo

/** The app's website icons (provided by the activity; null in tests and previews: no downloaded icons). */
val LocalSiteIcons = staticCompositionLocalOf<SiteIconStore?> { null }

/** Decoded custom pictures, keyed by their base64 text (about 4 MB of bitmaps at most). */
private object IconBitmaps {
    private val cache = object : LruCache<String, ImageBitmap>(4 * 1024 * 1024) {
        override fun sizeOf(key: String, value: ImageBitmap): Int = value.width * value.height * 4
    }

    /** The bitmap of checked picture bytes (null when they do not decode). */
    fun get(source: AvatarSource.Picture): ImageBitmap? {
        cache.get(source.key)?.let { return it }
        val bitmap = try {
            BitmapFactory.decodeByteArray(source.bytes, 0, source.bytes.size)?.asImageBitmap()
        } catch (e: Exception) {
            null
        } ?: return null
        cache.put(source.key, bitmap)
        return bitmap
    }
}

/**
 * The row icon. A custom icon comes first (contract 2026-11-30 I6): the item's picture, its chosen logo, its chosen
 * symbol in the kind's tint ([AvatarSource]). Otherwise, as before: the site's own icon on white when "Show website
 * icons" is on and it is loaded; else a bundled brand logo on its brand colour for a web login whose site is listed;
 * else the kind symbol on its tint at 14%. Corner radius is 0.29 of the size.
 */
@Composable
fun ItemAvatar(item: VaultItem, size: Dp = 42.dp, logos: SiteLogos = SiteLogos.shared(LocalContext.current)) {
    val c = LgkTheme.colors
    val shape = RoundedCornerShape(size * 0.29f)
    val source = remember(item.icon, logos) { AvatarSource.of(item.icon, logos.logos, SiteLogoImages.ids) }
    val picture = remember(source) { (source as? AvatarSource.Picture)?.let { IconBitmaps.get(it) } }
    val tint = KindStyle.tint(item.kind, c)
    when {
        picture != null -> {
            Box(Modifier.size(size).clip(shape).background(tint.copy(alpha = 0.14f), shape), contentAlignment = Alignment.Center) {
                Image(picture, null, Modifier.size(size).padding(size * 0.08f), contentScale = ContentScale.Fit)
            }
            return
        }
        source is AvatarSource.Logo -> {
            LogoAvatar(source.logo, source.drawable, size, shape)
            return
        }
        source is AvatarSource.Glyph -> {
            val icon = KindStyle.glyph(source.name)
            if (icon != null) {
                Box(Modifier.size(size).background(tint.copy(alpha = 0.14f), shape), contentAlignment = Alignment.Center) {
                    Icon(icon, null, Modifier.size(size * 0.5f), tint = tint)
                }
                return
            }
        }
        else -> Unit
    }
    AutomaticAvatar(item, size, logos, shape)
}

@Composable
private fun LogoAvatar(logo: SiteLogo, drawable: Int, size: Dp, shape: RoundedCornerShape) {
    Box(Modifier.size(size).background(Color(0xFF000000 or logo.rgb.toLong()), shape), contentAlignment = Alignment.Center) {
        Icon(
            painterResource(drawable), null,
            Modifier.size(size).padding(size * 0.24f),
            tint = if (logo.isLight) Color.Black else Color.White,
        )
    }
}

/** Today's order: the downloaded website icon, the bundled logo of the login's site, the kind symbol. */
@Composable
private fun AutomaticAvatar(item: VaultItem, size: Dp, logos: SiteLogos, shape: RoundedCornerShape) {
    val c = LgkTheme.colors
    val icons = LocalSiteIcons.current
    val host = remember(item.id, item.record) { item.iconHost() }
    if (icons != null && host != null) LaunchedEffect(host, icons.enabled) { icons.request(host) }
    val png = if (icons != null && host != null) icons.icon(host) else null
    val bitmap = remember(png) { png?.let { BitmapFactory.decodeByteArray(it, 0, it.size)?.asImageBitmap() } }
    val logo = remember(item.id, item.record, logos) { item.siteLogo(logos) }
    val drawable = logo?.let { SiteLogoImages.ids[it.slug] }
    if (bitmap != null) {
        Box(Modifier.size(size).clip(shape).background(Color.White, shape), contentAlignment = Alignment.Center) {
            Image(bitmap, null, Modifier.size(size).padding(size * 0.14f))
        }
    } else if (logo != null && drawable != null) {
        // Not downloaded (switch off, offline, no icon yet): the bundled logo (SiteLogos.kt).
        LogoAvatar(logo, drawable, size, shape)
    } else {
        val tint = KindStyle.tint(item.kind, c)
        Box(Modifier.size(size).background(tint.copy(alpha = 0.14f), shape), contentAlignment = Alignment.Center) {
            Icon(KindStyle.icon(item.kind), null, Modifier.size(size * 0.5f), tint = tint)
        }
    }
}
