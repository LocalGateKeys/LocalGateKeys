package app.localgatekeys.android.ui.detail

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import app.localgatekeys.android.R
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.ui.vault.ItemAvatar
import app.localgatekeys.android.ui.vault.KindStyle
import app.localgatekeys.android.vault.IconPicture
import app.localgatekeys.android.vault.SiteLogo
import app.localgatekeys.android.vault.SiteLogoImages
import app.localgatekeys.android.vault.SiteLogos
import app.localgatekeys.android.vault.VaultItem
import app.localgatekeys.core.sync.IconStates
import app.localgatekeys.core.sync.ItemIcons
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** How saving an icon went. */
enum class IconSaveResult { SAVED, UNCHANGED, TOO_MANY, FAILED }

/**
 * The custom icon picker's seams (contract 2026-11-30 I6). [save] writes the choice (null: the automatic icon) in one
 * store change off the main thread and reloads the list. The photo picker stops this app: [willOpenSystemScreen] /
 * [systemScreenClosed] are the lock's one-trip allowance; a picture that returns after a lock is dropped.
 */
class IconSeams(
    val save: suspend (VaultItem, ItemIcons.Choice?) -> IconSaveResult,
    val willOpenSystemScreen: () -> Unit = {},
    val systemScreenClosed: () -> Boolean = { true },
)

/** The 14 symbols in picker order with their names (I6). */
internal object IconGlyphNames {
    @StringRes
    fun of(name: String): Int? = when (name) {
        "globe" -> R.string.item_icon_glyph_globe
        "desktop" -> R.string.item_icon_glyph_desktop
        "note" -> R.string.item_icon_glyph_note
        "card" -> R.string.item_icon_glyph_card
        "person" -> R.string.item_icon_glyph_person
        "bookmark" -> R.string.item_icon_glyph_bookmark
        "wifi" -> R.string.item_icon_glyph_wifi
        "key" -> R.string.item_icon_glyph_key
        "bank" -> R.string.item_icon_glyph_bank
        "passkey" -> R.string.item_icon_glyph_passkey
        "receipt" -> R.string.item_icon_glyph_receipt
        "shield" -> R.string.item_icon_glyph_shield
        "repeat" -> R.string.item_icon_glyph_repeat
        "doc" -> R.string.item_icon_glyph_doc
        else -> null
    }
}

/** The bundled logos the picker offers (those with a drawable), filtered by [query] on name or slug, by name. */
internal fun pickerLogos(all: Collection<SiteLogo>, drawables: Map<String, Int>, query: String): List<SiteLogo> {
    val q = query.trim().lowercase()
    return all.filter { it.slug in drawables && (q.isEmpty() || it.title.lowercase().contains(q) || it.slug.contains(q)) }
        .sortedBy { it.title.lowercase() }
}

/**
 * The picker, top to bottom: a preview; "Choose picture…" (the system photo picker, images only); "Use automatic icon";
 * the 14 symbols in the kind's tint; a search field and grid of the bundled logos. Save writes the choice once.
 */
@Composable
fun ItemIconPicker(item: VaultItem, seams: IconSeams, toast: CopyToast, onClose: () -> Unit) {
    val c = LgkTheme.colors
    val context = LocalContext.current
    val logos = remember { SiteLogos.shared(context) }
    var pending by remember(item.id) { mutableStateOf(item.icon) }
    var query by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<Int?>(null) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val savedText = stringResource(R.string.item_icon_saved)
    val photos = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        val ok = seams.systemScreenClosed()
        if (uri == null || !ok) return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            val b64 = withContext(Dispatchers.IO) { IconPicture.fromUri(context.contentResolver, uri) }
            busy = false
            if (b64 == null) {
                error = R.string.item_icon_err_image
            } else {
                error = null
                pending = ItemIcons.Choice.Png(b64)
            }
        }
    }
    val shown = remember(pending) { item.copy(icon = pending) }
    val tint = KindStyle.tint(item.kind, c)
    val logoList = remember(query, logos) { pickerLogos(logos.logos.values, SiteLogoImages.ids, query) }
    AlertDialog(
        onDismissRequest = { if (!busy) onClose() },
        confirmButton = {
            TextButton(
                {
                    busy = true
                    scope.launch {
                        val r = seams.save(item, pending)
                        busy = false
                        when (r) {
                            IconSaveResult.SAVED -> { toast.show(savedText); onClose() }
                            IconSaveResult.UNCHANGED -> onClose()
                            IconSaveResult.TOO_MANY -> error = R.string.item_icon_err_cap
                            IconSaveResult.FAILED -> error = R.string.item_icon_err_failed
                        }
                    }
                },
                Modifier.testTag("icon-picker-save"), enabled = !busy,
            ) { Text(stringResource(R.string.common_save)) }
        },
        dismissButton = { TextButton(onClose, enabled = !busy) { Text(stringResource(R.string.common_cancel)) } },
        title = { Text(stringResource(R.string.item_icon_change)) },
        text = {
            LazyVerticalGrid(
                GridCells.Adaptive(52.dp),
                Modifier.fillMaxWidth().testTag("icon-picker"),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                item(span = { GridItemSpan(maxLineSpan) }, key = "preview") {
                    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                        ItemAvatar(shown, 72.dp, logos)
                    }
                }
                item(span = { GridItemSpan(maxLineSpan) }, key = "picture") {
                    Column(Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            {
                                error = null
                                seams.willOpenSystemScreen()
                                try {
                                    photos.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
                                } catch (e: Exception) {
                                    seams.systemScreenClosed()
                                    error = R.string.item_icon_err_image
                                }
                            },
                            Modifier.fillMaxWidth().testTag("icon-picker-picture")
                                .semantics { selected = pending is ItemIcons.Choice.Png },
                            enabled = !busy,
                        ) { Text(stringResource(R.string.item_icon_choose_picture), color = c.accentText) }
                        Text(
                            stringResource(R.string.item_icon_picture_note), color = c.secondaryText,
                            style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 4.dp),
                        )
                        error?.let { e ->
                            Text(
                                stringResource(e), color = c.danger, style = MaterialTheme.typography.bodyMedium,
                                modifier = Modifier.padding(top = 6.dp).semantics { liveRegion = LiveRegionMode.Polite }
                                    .testTag("icon-picker-error"),
                            )
                        }
                    }
                }
                item(span = { GridItemSpan(maxLineSpan) }, key = "automatic") {
                    ChoiceRow(
                        stringResource(R.string.item_icon_automatic), pending == null, enabled = !busy,
                        Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("icon-picker-automatic"),
                    ) { pending = null; error = null }
                }
                item(span = { GridItemSpan(maxLineSpan) }, key = "symbols-title") { SectionHeading(stringResource(R.string.item_icon_symbols)) }
                items(IconStates.GLYPHS, key = { "glyph-$it" }) { name ->
                    val vector = KindStyle.glyph(name)
                    val label = IconGlyphNames.of(name)?.let { stringResource(it) } ?: name
                    val on = (pending as? ItemIcons.Choice.Glyph)?.value == name
                    Tile(label, on, enabled = !busy, tag = "icon-picker-glyph-$name", onClick = { pending = ItemIcons.Choice.Glyph(name); error = null }) {
                        if (vector != null) Icon(vector, null, Modifier.size(24.dp), tint = tint)
                    }
                }
                item(span = { GridItemSpan(maxLineSpan) }, key = "logos-title") { SectionHeading(stringResource(R.string.item_icon_logos)) }
                item(span = { GridItemSpan(maxLineSpan) }, key = "search") {
                    OutlinedTextField(
                        query, { query = it }, Modifier.fillMaxWidth().testTag("icon-picker-search"),
                        label = { Text(stringResource(R.string.item_icon_search)) }, singleLine = true,
                    )
                }
                if (logoList.isEmpty()) {
                    item(span = { GridItemSpan(maxLineSpan) }, key = "no-logos") {
                        Text(stringResource(R.string.item_icon_no_logos), color = c.secondaryText, style = MaterialTheme.typography.bodyMedium)
                    }
                }
                items(logoList, key = { "logo-${it.slug}" }) { logo ->
                    val on = (pending as? ItemIcons.Choice.Logo)?.value == logo.slug
                    val drawable = SiteLogoImages.ids[logo.slug]
                    Tile(logo.title, on, enabled = !busy, tag = "icon-picker-logo-${logo.slug}", background = Color(0xFF000000 or logo.rgb.toLong()), onClick = {
                        pending = ItemIcons.Choice.Logo(logo.slug); error = null
                    }) {
                        if (drawable != null) {
                            Icon(painterResource(drawable), null, Modifier.size(24.dp), tint = if (logo.isLight) Color.Black else Color.White)
                        }
                    }
                }
            }
        },
    )
}

@Composable
private fun SectionHeading(text: String) {
    Text(
        text, color = LgkTheme.colors.text, style = MaterialTheme.typography.titleSmall,
        modifier = Modifier.padding(top = 8.dp).semantics { heading() },
    )
}

/** A full-width choice row ("Use automatic icon"), announced as a selectable radio item. */
@Composable
private fun ChoiceRow(label: String, on: Boolean, enabled: Boolean, modifier: Modifier, onClick: () -> Unit) {
    val c = LgkTheme.colors
    val shape = RoundedCornerShape(12.dp)
    Box(
        modifier.clip(shape).background(if (on) c.accent.copy(alpha = 0.16f) else Color.Transparent, shape)
            .border(if (on) 2.dp else 1.dp, if (on) c.accent else c.separator, shape)
            .selectable(on, enabled = enabled, role = Role.RadioButton, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        contentAlignment = Alignment.CenterStart,
    ) { Text(label, color = c.text, style = MaterialTheme.typography.bodyLarge) }
}

/** A symbol or logo tile: its name is the content description; selection is announced. */
@Composable
private fun Tile(
    label: String,
    on: Boolean,
    enabled: Boolean,
    tag: String,
    background: Color? = null,
    onClick: () -> Unit,
    content: @Composable () -> Unit,
) {
    val c = LgkTheme.colors
    val shape = RoundedCornerShape(12.dp)
    Box(
        Modifier.size(52.dp).clip(shape).background(background ?: c.groupSurface, shape)
            .border(if (on) 3.dp else 1.dp, if (on) c.accent else c.separator, shape)
            .selectable(on, enabled = enabled, role = Role.RadioButton, onClick = onClick)
            .semantics { contentDescription = label }
            .testTag(tag),
        contentAlignment = Alignment.Center,
    ) { content() }
}
