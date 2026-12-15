package app.localgatekeys.android.vault

import app.localgatekeys.android.i18n.Txt

/**
 * A row of the tablet sidebar (expanded windows, the iPad's `SidebarEntry` in `ios/App/IPadRoot.swift`): the vault views
 * (All items, Favourites, 2FA codes), the item types, the collections, then the Sync, Security and Settings screens.
 * [key] is what the scaffold saves across rotation and resizing.
 */
sealed interface SidebarEntry {
    val key: String

    data object All : SidebarEntry { override val key = "all" }
    data object Favorites : SidebarEntry { override val key = "favorites" }
    data object Codes : SidebarEntry { override val key = "codes" }
    data class Kind(val kind: String) : SidebarEntry { override val key = "kind:$kind" }
    data class Collection(val id: String) : SidebarEntry { override val key = "collection:$id" }
    data object Sync : SidebarEntry { override val key = "sync" }
    data object Security : SidebarEntry { override val key = "security" }
    data object Settings : SidebarEntry { override val key = "settings" }

    /** Sync, Security and Settings show their screen in place of the list and the detail. */
    val isScreen: Boolean get() = this == Sync || this == Security || this == Settings

    companion object {
        fun parse(key: String?): SidebarEntry = when {
            key == null -> All
            key == Favorites.key -> Favorites
            key == Codes.key -> Codes
            key == Sync.key -> Sync
            key == Security.key -> Security
            key == Settings.key -> Settings
            key.startsWith("kind:") && key.length > 5 -> Kind(key.substring(5))
            key.startsWith("collection:") && key.length > 11 -> Collection(key.substring(11))
            else -> All
        }

        /** The type rows, in the order of the search's type filters (web, desktop, then the other kinds by label). */
        fun kinds(items: List<VaultItem>, t: Txt): List<String> =
            VaultSearch.filterOptions(items, t).mapNotNull { (it as? VaultFilter.Kind)?.kind }

        /**
         * The vault row shown as chosen. The list's Collections filter is the collection row (the iPad sets one from the
         * other), so a chosen collection always wins and a saved collection row without the filter is All items. A type
         * no longer in the vault falls back to All items too (as the search's type filter does).
         */
        fun current(saved: SidebarEntry, collectionFilter: String?, kinds: List<String>): SidebarEntry = when {
            collectionFilter != null -> Collection(collectionFilter)
            saved is Collection || saved.isScreen -> All
            saved is Kind && saved.kind !in kinds -> All
            else -> saved
        }

        /**
         * The items a vault row lists, as on the iPad: [items] in the chosen collection ([collectionIds]) for All items,
         * Favourites and the types; every item with a 2FA code for 2FA codes, never one waiting for Pro.
         */
        fun items(entry: SidebarEntry, items: List<VaultItem>, collectionIds: Set<String>?): List<VaultItem> {
            val listed = VaultListModel.inCollection(items, collectionIds)
            return when (entry) {
                Favorites -> listed.filter { it.favorite }
                Codes -> items.filter { it.hasTotp && !it.locked }
                is Kind -> listed.filter { it.kind == entry.kind }
                else -> listed
            }
        }

        /** The 2FA codes strip shows above All items and Favourites only (2FA codes lists them itself). */
        fun showsCodesStrip(entry: SidebarEntry): Boolean = entry == All || entry == Favorites
    }
}
