package app.localgatekeys.android.ui.shell

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Inbox
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.Tag
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.isTraversalGroup
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import app.localgatekeys.android.R
import app.localgatekeys.android.collections.collectionDisplayName
import app.localgatekeys.android.i18n.rememberTxt
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.ui.vault.KindStyle
import app.localgatekeys.android.vault.SidebarEntry
import app.localgatekeys.android.vault.VaultFilter
import app.localgatekeys.core.sync.CollectionCatalog

/**
 * The tablet sidebar (expanded windows), as on the iPad (`IPadRoot.sidebar`): Vault (All items, Favourites, 2FA codes),
 * Types (the kinds in the vault), Collections (each collection, then Manage collections), then Sync, Security and
 * Settings. [selected] is the highlighted row; [onSelect] chooses one; [onManageCollections] is null when that page is
 * not available here. A solid surface (rows carry text, so never glass) with the tab bar's accent pill on the chosen row.
 */
@Composable
internal fun Sidebar(
    width: Dp,
    selected: SidebarEntry,
    kinds: List<String>,
    collections: List<CollectionCatalog.Collection>,
    onSelect: (SidebarEntry) -> Unit,
    onManageCollections: (() -> Unit)?,
) {
    val c = LgkTheme.colors
    val txt = rememberTxt()
    val vaultTitle = stringResource(R.string.tab_vault)
    Column(
        Modifier.width(width).fillMaxHeight().background(c.groupSurface).testTag("sidebar")
            .semantics { paneTitle = vaultTitle; isTraversalGroup = true }
            .statusBarsPadding().verticalScroll(rememberScrollState()).navigationBarsPadding()
            .padding(horizontal = 10.dp),
    ) {
        Row(Modifier.fillMaxWidth().height(64.dp).padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(
                vaultTitle, color = c.text, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold,
                maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.semantics { heading() },
            )
        }
        Section(vaultTitle) {
            Entry(SidebarEntry.All, stringResource(R.string.collections_all_items), Icons.Filled.Inbox, selected, onSelect, "sidebar-all")
            Entry(SidebarEntry.Favorites, stringResource(R.string.nav_vault_favorites), Icons.Filled.Star, selected, onSelect, "sidebar-favorites")
            Entry(SidebarEntry.Codes, stringResource(R.string.vault_codes), Icons.Filled.Tag, selected, onSelect, "sidebar-codes")
        }
        if (kinds.isNotEmpty()) {
            Section(stringResource(R.string.sidebar_types)) {
                for (kind in kinds) {
                    Entry(
                        SidebarEntry.Kind(kind), VaultFilter.Kind(kind).label(txt), KindStyle.icon(kind), selected, onSelect,
                        "sidebar-kind-$kind", iconTint = KindStyle.tint(kind, c),
                    )
                }
            }
        }
        if (collections.isNotEmpty() || onManageCollections != null) {
            Section(stringResource(R.string.collections_title)) {
                for (collection in collections) {
                    Entry(
                        SidebarEntry.Collection(collection.id), collectionDisplayName(collection.name), Icons.Outlined.Folder,
                        selected, onSelect, "sidebar-collection-${collection.id}",
                    )
                }
                onManageCollections?.let { manage ->
                    Row(
                        Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(RowShape)
                            .clickable(role = Role.Button, onClick = manage).testTag("sidebar-manage-collections")
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Outlined.FolderOpen, null, Modifier.size(22.dp), tint = c.accentText)
                        Spacer(Modifier.width(12.dp))
                        Text(
                            stringResource(R.string.collections_manage), color = c.accentText, style = MaterialTheme.typography.bodyLarge,
                            maxLines = 2, overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }
        Section(null) {
            Entry(SidebarEntry.Sync, stringResource(R.string.tab_sync), Icons.Filled.Sync, selected, onSelect, "sidebar-sync")
            Entry(SidebarEntry.Security, stringResource(R.string.security_title), Icons.Filled.VerifiedUser, selected, onSelect, "sidebar-security")
            Entry(SidebarEntry.Settings, stringResource(R.string.settings_title), Icons.Filled.Settings, selected, onSelect, "sidebar-settings")
        }
        Spacer(Modifier.height(16.dp))
    }
}

/** The list's title under the sidebar, as on the iPad: the chosen row's name (a collection's display name). */
@Composable
internal fun sidebarTitle(entry: SidebarEntry, collections: List<CollectionCatalog.Collection>): String = when (entry) {
    SidebarEntry.Favorites -> stringResource(R.string.nav_vault_favorites)
    SidebarEntry.Codes -> stringResource(R.string.vault_codes)
    is SidebarEntry.Kind -> VaultFilter.Kind(entry.kind).label(rememberTxt())
    is SidebarEntry.Collection ->
        collections.firstOrNull { it.id == entry.id }?.let { collectionDisplayName(it.name) } ?: stringResource(R.string.collections_title)
    else -> stringResource(R.string.collections_all_items)
}

private val RowShape = RoundedCornerShape(12.dp)

/** A group of rows under an optional heading; its choosable rows form one selectable group. */
@Composable
private fun Section(title: String?, content: @Composable () -> Unit) {
    val c = LgkTheme.colors
    if (title != null) {
        Text(
            title, color = c.secondaryText, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold,
            maxLines = 1, overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(start = 12.dp, end = 12.dp, top = 12.dp, bottom = 4.dp).semantics { heading() },
        )
    } else {
        Spacer(Modifier.height(12.dp))
    }
    Column(Modifier.fillMaxWidth().selectableGroup()) { content() }
}

@Composable
private fun Entry(
    entry: SidebarEntry,
    label: String,
    icon: ImageVector,
    selected: SidebarEntry,
    onSelect: (SidebarEntry) -> Unit,
    tag: String,
    iconTint: Color? = null,
) {
    val c = LgkTheme.colors
    val isSelected = entry == selected
    Row(
        Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(RowShape)
            .background(if (isSelected) c.accent.copy(alpha = 0.18f) else Color.Transparent)
            .selectable(selected = isSelected, role = Role.Tab, onClick = { onSelect(entry) })
            .testTag(tag).padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, null, Modifier.size(22.dp), tint = if (isSelected) c.accentText else iconTint ?: c.accentText)
        Spacer(Modifier.width(12.dp))
        Text(
            label, color = if (isSelected) c.accentText else c.text, style = MaterialTheme.typography.bodyLarge,
            fontWeight = if (isSelected) FontWeight.SemiBold else null, maxLines = 2, overflow = TextOverflow.Ellipsis,
        )
    }
}
