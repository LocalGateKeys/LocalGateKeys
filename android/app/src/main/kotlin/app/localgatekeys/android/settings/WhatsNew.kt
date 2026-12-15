package app.localgatekeys.android.settings

import app.localgatekeys.android.R

/**
 * "What's new" after an update (ios AppShared/Settings/WhatsNew.swift): one page per version, shown once after unlock
 * on a phone that already had items, and from Settings › About › What's new. A new vault (no items yet) skips it, since
 * the setup pages introduce the app instead. The seen version is [AppSettings.whatsNewSeen].
 */
object WhatsNew {
    /** What the page lists; the icon is chosen by the page from [icon]. */
    enum class Icon { SHIELD, SELECT, HISTORY, RULES, TRAVEL, CLEANUP, CODES, IMPORT, SYNC }

    class Item(val icon: Icon, val title: Int, val detail: Int)

    /** The version these notes describe. Bump it (and [items]) with each release that has something to show. */
    const val VERSION = "1.3"

    val items: List<Item> = listOf(
        Item(Icon.SHIELD, R.string.whats_new_master_password_title, R.string.whats_new_master_password_detail),
        Item(Icon.SELECT, R.string.whats_new_select_title, R.string.whats_new_select_detail),
        Item(Icon.HISTORY, R.string.whats_new_history_title, R.string.whats_new_history_detail),
        Item(Icon.RULES, R.string.whats_new_rules_title, R.string.whats_new_rules_detail),
        Item(Icon.TRAVEL, R.string.whats_new_travel_title, R.string.whats_new_travel_detail),
        Item(Icon.CLEANUP, R.string.whats_new_cleanup_title, R.string.whats_new_cleanup_detail),
        Item(Icon.CODES, R.string.whats_new_codes_title, R.string.whats_new_codes_detail),
        Item(Icon.IMPORT, R.string.whats_new_import_title, R.string.whats_new_import_detail),
        Item(Icon.SYNC, R.string.whats_new_sync_title, R.string.whats_new_sync_detail),
    )

    /** Show the page now? Not twice for one version, not over the setup pages, not on a vault with no items. */
    fun shouldShow(seen: String, itemCount: Int, setupPagesOpen: Boolean): Boolean =
        seen != VERSION && itemCount > 0 && !setupPagesOpen

    /** A new vault never sees this version's page later (it learns the app from the setup pages). */
    fun skipsForever(seen: String, itemCount: Int): Boolean = seen != VERSION && itemCount == 0

    /**
     * The check after unlock, once the vault is loaded: marks this version seen on an empty vault, and returns whether
     * to show the page.
     */
    fun check(settings: AppSettings, itemCount: Int, setupPagesOpen: Boolean): Boolean {
        val seen = settings.whatsNewSeen
        if (skipsForever(seen, itemCount)) {
            settings.whatsNewSeen = VERSION
            return false
        }
        return shouldShow(seen, itemCount, setupPagesOpen)
    }
}

/** The release app's Play Store listing (Settings › About › Rate LocalGateKeys). Debug builds open the same listing. */
object StoreListing {
    /** The release applicationId (debug builds add ".debug", which has no listing). */
    const val PACKAGE = "app.localgatekeys.android"
    const val MARKET_URL = "market://details?id=$PACKAGE"
    const val WEB_URL = "https://play.google.com/store/apps/details?id=$PACKAGE"
}
