package app.localgatekeys.android.ui.vault
import app.localgatekeys.android.R
import androidx.compose.ui.res.stringResource
import androidx.annotation.StringRes

import app.localgatekeys.android.i18n.rememberTxt
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.StarBorder
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.toggleableState
import androidx.compose.ui.state.ToggleableState
import androidx.compose.material3.Checkbox
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.vault.Copier
import app.localgatekeys.android.vault.CodeTileModel
import app.localgatekeys.android.vault.QuickAction
import app.localgatekeys.android.vault.QuickActions
import app.localgatekeys.android.vault.VaultItem
import app.localgatekeys.core.primitives.UnixClock

/** A section title above a group of rows. */
@Composable
fun SectionHeader(title: String) {
    Text(
        title,
        // On the aurora, not a solid group: full text colour keeps 4.5:1 where the light aurora is bluest (WS13 audit).
        color = LgkTheme.colors.text,
        style = MaterialTheme.typography.titleSmall,
        modifier = Modifier.padding(start = 12.dp, end = 12.dp, top = 14.dp, bottom = 4.dp).semantics { heading() },
    )
}

/**
 * One row of a solid grouped section. [first] and [last] round the section's corners and drop the separator.
 * Tapping opens the item; a long press shows the quick actions and, with [onToggleFavorite], Add to / Remove from Favorites.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun VaultRow(
    item: VaultItem,
    first: Boolean,
    last: Boolean,
    onOpen: (String) -> Unit,
    clipboard: Copier,
    clock: UnixClock,
    onToggleFavorite: ((VaultItem) -> Unit)? = null,
    /** Selection mode: true or false while selecting (a tap toggles), null when not selecting. */
    selected: Boolean? = null,
    /** Toggles this row in the selection (TalkBack's \"Select items\" also starts selecting). Null: no selection mode here. */
    onSelect: ((String) -> Unit)? = null,
    /** The item shown in the detail pane beside the list: tinted and announced as selected. */
    current: Boolean = false,
) {
    val txt = rememberTxt()
    val c = LgkTheme.colors
    val radius = 22.dp
    val shape = RoundedCornerShape(
        topStart = if (first) radius else 0.dp, topEnd = if (first) radius else 0.dp,
        bottomStart = if (last) radius else 0.dp, bottomEnd = if (last) radius else 0.dp,
    )
    var menuOpen by remember { mutableStateOf(false) }
    val actions = remember(item) { QuickActions.forItem(item) }
    val haptic = LocalHapticFeedback.current
    val uriHandler = LocalUriHandler.current
    val context = androidx.compose.ui.platform.LocalContext.current
    val favoriteLabel = txt.s(if (item.favorite) REMOVE_FAVORITE else ADD_FAVORITE)
    val selectLabel = stringResource(R.string.vault_select_items)
    val selectedLabel = stringResource(if (selected == true) R.string.vault_selection_selected else R.string.vault_selection_not_selected)
    val waitingLabel = "${item.title.ifEmpty { item.kindLabel(txt) }}, ${stringResource(R.string.locked_badge)}"
    val toggleFavorite: () -> Unit = { menuOpen = false; onToggleFavorite?.invoke(item) }
    val run: (QuickAction) -> Unit = { a ->
        menuOpen = false
        when (a.kind) {
            QuickAction.Kind.COPY_USERNAME -> clipboard.copy(item.username, a.confirmation?.let { txt.s(it) } ?: "")
            QuickAction.Kind.COPY_PASSWORD -> item.copyablePassword?.let { clipboard.copy(it, a.confirmation?.let { txt.s(it) } ?: "") }
            QuickAction.Kind.COPY_CODE -> if (app.localgatekeys.android.vault.TotpState.isLocked(item.record)) {
                // 2FA lock: no code to copy; say why (spec 2026-12-02 section 4).
                android.widget.Toast.makeText(context, txt.s(R.string.totp_locked_message), android.widget.Toast.LENGTH_SHORT).show()
            } else {
                CodeTileModel(item, clock).copy { clipboard.copy(it, a.confirmation?.let { txt.s(it) } ?: "") }
            }
            QuickAction.Kind.OPEN_WEBSITE -> item.openableUrl?.let {
                // No browser (or none that takes the link): nothing happens.
                try { uriHandler.openUri(it) } catch (_: Exception) {}
            }
        }
    }
    Box(Modifier.fillMaxWidth()) {
        Column(Modifier.fillMaxWidth().clip(shape).background(c.groupSurface).then(if (current) Modifier.background(c.accent.copy(alpha = 0.16f)) else Modifier)) {
            Row(
                Modifier
                    .fillMaxWidth()
                    .combinedClickable(
                        onClick = { if (selected != null && onSelect != null) onSelect(item.id) else onOpen(item.id) },
                        onLongClick = {
                            if (actions.isNotEmpty() || onToggleFavorite != null) {
                                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                menuOpen = true
                            }
                        },
                    )
                    .semantics {
                        if (selected != null) {
                            role = Role.Checkbox
                            toggleableState = ToggleableState(selected)
                            stateDescription = selectedLabel
                        }
                        if (current) this.selected = true
                        if (item.locked) contentDescription = waitingLabel
                        customActions = (if (onSelect != null && selected == null) listOf(CustomAccessibilityAction(selectLabel) { onSelect(item.id); true }) else emptyList()) +
                            actions.map { a -> CustomAccessibilityAction(txt.s(a.label)) { run(a); true } } +
                            listOfNotNull(onToggleFavorite?.let { CustomAccessibilityAction(favoriteLabel) { toggleFavorite(); true } })
                    }
                    .testTag("vault-row")
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (selected != null) {
                    Checkbox(selected, null, Modifier.testTag("vault-row-checkbox"))
                    Spacer(Modifier.width(4.dp))
                }
                if (item.locked) {
                    // Waiting for Pro: the content is blurred (or replaced by placeholder bars before Android 12) under one
                    // unblurred "Pro required" pill. TalkBack reads the row's label once; the hidden content is silent.
                    val mode = remember { WaitingRowStyle.current() }
                    Box(Modifier.weight(1f).clearAndSetSemantics {}, contentAlignment = Alignment.Center) {
                        Row(
                            Modifier.fillMaxWidth().testTag("vault-row-hidden-content")
                                .then(if (mode == WaitingRowStyle.Mode.BLUR) Modifier.blur(10.dp) else Modifier),
                            verticalAlignment = Alignment.CenterVertically,
                        ) { RowContent(item, selected, placeholder = mode == WaitingRowStyle.Mode.PLACEHOLDER) }
                        ProRequiredPill()
                    }
                } else {
                    // Same as iPhone: a login with a password shows a copy button in place of the chevron, so the
                    // password is copied without opening the item (same clipboard path as the long-press menu, which stays).
                    val copyPassword = actions.firstOrNull { it.kind == QuickAction.Kind.COPY_PASSWORD }
                        ?.takeIf { item.isLogin && item.copyablePassword != null }
                    val copyUsername = actions.firstOrNull { it.kind == QuickAction.Kind.COPY_USERNAME }
                    RowContent(
                        item, selected, placeholder = false,
                        onCopyPassword = copyPassword?.let { a -> { run(a) } },
                        // With a username, the button asks which to copy (like iPhone).
                        onCopyUsername = if (copyPassword != null) copyUsername?.let { a -> { run(a) } } else null,
                    )
                }
            }
            if (!last) Box(Modifier.padding(start = 70.dp).fillMaxWidth().height(1.dp).background(c.separator))
        }
        DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
            for (a in actions) DropdownMenuItem(text = { Text(txt.s(a.label)) }, onClick = { run(a) })
            if (onToggleFavorite != null) {
                DropdownMenuItem(
                    text = { Text(favoriteLabel) },
                    leadingIcon = { Icon(if (item.favorite) Icons.Filled.StarBorder else Icons.Filled.Star, null) },
                    onClick = toggleFavorite,
                    modifier = Modifier.testTag("row-favorite"),
                )
            }
        }
    }
}

/** Avatar, title, subtitle and trailing icons of a row. [placeholder]: rounded bars instead of anything readable. */
@Composable
private fun RowScope.RowContent(item: VaultItem, selected: Boolean?, placeholder: Boolean, onCopyPassword: (() -> Unit)? = null, onCopyUsername: (() -> Unit)? = null) {
    val txt = rememberTxt()
    val c = LgkTheme.colors
    if (placeholder) {
        Box(Modifier.size(42.dp).clip(RoundedCornerShape(12.dp)).background(c.secondaryText.copy(alpha = 0.18f)))
    } else {
        ItemAvatar(item)
    }
    Spacer(Modifier.width(14.dp))
    Column(Modifier.weight(1f)) {
        PlaceholderOr(placeholder, 0.6f) {
            Text(
                item.title.ifEmpty { item.kindLabel(txt) }, color = c.text, style = MaterialTheme.typography.titleMedium,
                maxLines = 1, overflow = TextOverflow.Ellipsis,
            )
        }
        PlaceholderOr(placeholder, 0.4f) {
            Text(
                item.listSubtitle(txt), color = c.secondaryText, style = MaterialTheme.typography.bodyMedium,
                maxLines = 1, overflow = TextOverflow.Ellipsis,
            )
        }
    }
    if (item.favorite && !placeholder) {
        Icon(Icons.Filled.Star, stringResource(R.string.vault_favorite), Modifier.size(16.dp), tint = c.warning)
        Spacer(Modifier.width(6.dp))
    }
    if (selected == null && onCopyPassword != null) {
        var chooser by remember { mutableStateOf(false) }
        Box {
            IconButton(
                onClick = { if (onCopyUsername != null) chooser = true else onCopyPassword() },
                modifier = Modifier.size(44.dp).testTag("row-copy-password"),
            ) {
                Icon(Icons.Filled.ContentCopy, stringResource(if (onCopyUsername != null) R.string.vault_row_copy else R.string.detail_pane_copy_password), Modifier.size(20.dp), tint = c.accent)
            }
            DropdownMenu(expanded = chooser, onDismissRequest = { chooser = false }) {
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.detail_pane_copy_username)) },
                    onClick = { chooser = false; onCopyUsername?.invoke() },
                    modifier = Modifier.testTag("row-copy-choice-username"),
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.detail_pane_copy_password)) },
                    onClick = { chooser = false; onCopyPassword() },
                    modifier = Modifier.testTag("row-copy-choice-password"),
                )
            }
        }
    } else if (selected == null) {
        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null, Modifier.size(20.dp), tint = c.secondaryText)
    }
}

/** The text keeps its line height but is not drawn; a rounded bar of [fraction] of the width stands in its place. */
@Composable
private fun PlaceholderOr(placeholder: Boolean, fraction: Float, text: @Composable () -> Unit) {
    if (!placeholder) return text()
    Box(contentAlignment = Alignment.CenterStart) {
        Box(Modifier.alpha(0f)) { text() }
        Box(
            Modifier.fillMaxWidth(fraction).height(10.dp).clip(RoundedCornerShape(5.dp))
                .background(LgkTheme.colors.secondaryText.copy(alpha = 0.22f)).testTag("vault-row-placeholder"),
        )
    }
}

/** The one unblurred pill over a waiting row: lock icon and "Pro required". */
@Composable
private fun ProRequiredPill() {
    val c = LgkTheme.colors
    val shape = RoundedCornerShape(50)
    Row(
        // 60% of the row's content, at most PILL_MAX_DP: the cap is on the available width, before the fraction.
        Modifier.widthIn(max = (WaitingRowStyle.PILL_MAX_DP / WaitingRowStyle.PILL_FRACTION).dp)
            .fillMaxWidth(WaitingRowStyle.PILL_FRACTION)
            .shadow(6.dp, shape).background(c.glassFill, shape).border(1.dp, c.glassBorder, shape)
            .padding(horizontal = 12.dp, vertical = 5.dp)
            .testTag("vault-row-waiting"),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        // The lock on an accent disc, as on the other platforms.
        Box(Modifier.size(22.dp).background(c.accent, CircleShape), contentAlignment = Alignment.Center) {
            Icon(Icons.Filled.Lock, null, Modifier.size(13.dp), tint = MaterialTheme.colorScheme.onPrimary)
        }
        Spacer(Modifier.width(8.dp))
        Text(
            stringResource(R.string.locked_badge), color = c.text, style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f, fill = false),
        )
    }
}

@StringRes val ADD_FAVORITE = R.string.detail_favorite_add
@StringRes val REMOVE_FAVORITE = R.string.detail_favorite_remove
