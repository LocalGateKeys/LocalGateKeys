package app.localgatekeys.android.ui.shell

import androidx.compose.foundation.background
import androidx.compose.foundation.focusable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.isTraversalGroup
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.traversalIndex
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import app.localgatekeys.android.ui.theme.LgkTheme
import app.localgatekeys.android.vault.VaultItem

/**
 * Which vault layout a window gets (UX audit 2026-11-18, Android M13; tablet three columns 2026-12-01). The Material window
 * size classes: compact below 600 dp, medium 600-839 dp, expanded from 840 dp. Only an expanded window gets the iPad's
 * regular-width layout: a sidebar, then the list and the open item's detail side by side (or the Sync, Security or
 * Settings screen in their place), and no tab bar. Compact and medium keep the phone layout, where the detail replaces
 * the list.
 */
internal object PaneLayout {
    enum class Width { COMPACT, MEDIUM, EXPANDED }

    const val MEDIUM_DP = 600
    const val EXPANDED_DP = 840

    /** Below this width the three columns are cramped: the sidebar narrows to [NARROW_SIDEBAR_DP]. */
    const val WIDE_DP = 1000
    const val SIDEBAR_DP = 300
    const val NARROW_SIDEBAR_DP = 200

    fun widthClass(widthDp: Int): Width = when {
        widthDp >= EXPANDED_DP -> Width.EXPANDED
        widthDp >= MEDIUM_DP -> Width.MEDIUM
        else -> Width.COMPACT
    }

    /** The sidebar in place of the tab bar: an expanded window outside search (search keeps its own page). */
    fun sidebar(widthDp: Int, searching: Boolean): Boolean = widthClass(widthDp) == Width.EXPANDED && !searching

    /** List and detail side by side (right of the sidebar): the sidebar layout on the Vault tab. */
    fun twoPane(widthDp: Int, vaultTab: Boolean, searching: Boolean): Boolean = sidebar(widthDp, searching) && vaultTab

    /**
     * System Back on the sidebar layout's Vault tab with another row than All items chosen (a type, a collection) and no
     * item open: back to All items first, as Back on Settings returns to the vault list, instead of leaving the app.
     */
    fun backToAllItems(twoPane: Boolean, itemOpen: Boolean, allItems: Boolean): Boolean = twoPane && !itemOpen && !allItems

    /** The sidebar's width: [SIDEBAR_DP], or [NARROW_SIDEBAR_DP] below [WIDE_DP] so the list and detail stay readable. */
    fun sidebarWidthDp(widthDp: Int): Int = if (widthDp >= WIDE_DP) SIDEBAR_DP else NARROW_SIDEBAR_DP

    /** What is right of the sidebar and its 1 dp separator: the list and detail, or a screen. */
    fun contentWidthDp(widthDp: Int): Int = widthDp - sidebarWidthDp(widthDp) - 1

    /**
     * The list pane's width: half of [contentDp] (rounded down). The detail pane takes the other half less the 1 dp
     * separator, so the two panes differ by at most 2 dp (319 and 319 dp on an 840 dp window).
     */
    fun listWidthDp(contentDp: Int): Int = contentDp / 2
}

/**
 * The vault right of the sidebar ([widthDp] wide): [list] on the left, the open item's [detail] on the right, or
 * [emptyText] when nothing is open (the iPad's "Select an item"). Each pane is a TalkBack traversal group with its own
 * pane title, list first. An item opened from a hardware keyboard moves input focus into the detail pane.
 */
@Composable
internal fun ListDetailPanes(
    widthDp: Int,
    list: @Composable () -> Unit,
    open: VaultItem?,
    listTitle: String,
    detailTitle: String,
    emptyText: String,
    detail: @Composable (VaultItem) -> Unit,
) {
    val c = LgkTheme.colors
    val focus = remember { FocusRequester() }
    val inputMode = LocalInputModeManager.current
    Row(Modifier.fillMaxSize().testTag("list-detail-panes")) {
        Box(
            Modifier.width(PaneLayout.listWidthDp(widthDp).dp).fillMaxHeight().testTag("list-pane")
                .semantics { paneTitle = listTitle; isTraversalGroup = true; traversalIndex = 0f },
        ) { list() }
        Box(Modifier.width(1.dp).fillMaxHeight().background(c.separator))
        Box(
            Modifier.weight(1f).fillMaxHeight().background(c.background).testTag("detail-pane")
                .semantics { paneTitle = detailTitle; isTraversalGroup = true; traversalIndex = 1f }
                .focusRequester(focus).focusable(),
        ) {
            if (open != null) {
                detail(open)
            } else {
                Text(
                    emptyText, color = c.secondaryText, style = MaterialTheme.typography.titleMedium,
                    textAlign = TextAlign.Center, modifier = Modifier.align(Alignment.Center).padding(24.dp).testTag("detail-empty"),
                )
            }
        }
    }
    LaunchedEffect(open?.id) {
        if (open != null && inputMode.inputMode == InputMode.Keyboard) focus.requestFocus()
    }
}
