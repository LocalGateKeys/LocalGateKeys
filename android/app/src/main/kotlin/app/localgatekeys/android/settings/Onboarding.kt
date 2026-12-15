package app.localgatekeys.android.settings

import androidx.annotation.StringRes
import app.localgatekeys.android.R
import app.localgatekeys.android.i18n.Txt
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * The phone's setup steps (UX plan 2026-10-27 workstream 4, Android's version of the shared list). Creating the vault
 * and its master password happens before the app opens, so it is always done; the others can each be skipped.
 * [CONNECT] comes first: "I already use LocalGateKeys on my PC" leads into Sync (and makes Import unnecessary).
 */
enum class SetupStep(
    val raw: String,
    @StringRes private val titleRes: Int,
    @StringRes private val textRes: Int,
    @StringRes private val actionRes: Int,
) {
    CREATE("create", R.string.setup_create_title, R.string.setup_create_text, R.string.common_continue),
    CONNECT("connect", R.string.setup_connect_title, R.string.setup_connect_text, R.string.setup_connect_action),
    IMPORT("import", R.string.setup_import_title, R.string.setup_import_text, R.string.security_moving_import_action),
    AUTOFILL("autofill", R.string.setup_autofill_title, R.string.setup_autofill_text, R.string.setup_autofill_action),
    ;

    fun title(t: Txt): String = t.s(titleRes)
    fun text(t: Txt): String = t.s(textRes)
    fun action(t: Txt): String = t.s(actionRes)

    companion object {
        fun of(raw: String): SetupStep? = entries.firstOrNull { it.raw == raw }
    }
}

/**
 * Onboarding progress on this phone ([AppSettings], not synced): the pages run once (the Connect page offers its three
 * ways to start, the others have Skip); skipped steps stay on the vault's "Finish setting up · n of 4" card until done
 * or hidden; Settings › Show setup again opens the pages and the card again. Main thread only.
 */
class Onboarding(private val settings: AppSettings, private val t: Txt) {
    private val _done = MutableStateFlow(settings.setupDone.let(::withLegacyCompletion).mapNotNull(SetupStep::of).toSet() + SetupStep.CREATE)
    val done: StateFlow<Set<SetupStep>> = _done.asStateFlow()

    private val _pagesOpen = MutableStateFlow(!settings.setupSeen)
    /** The full-screen setup pages are showing. */
    val pagesOpen: StateFlow<Boolean> = _pagesOpen.asStateFlow()

    private val _cardHidden = MutableStateFlow(settings.setupCardHidden)
    val cardHidden: StateFlow<Boolean> = _cardHidden.asStateFlow()

    /**
     * Gap fix 2026-11-18: before the master password, the steps were Create, Unlock, Import, App password and Autofill.
     * Whoever had finished all of them had no setup card; the new Connect step must not bring it back. Their saved
     * progress counts Connect as done (saved once, so later step changes keep it). A hidden card stays hidden
     * through [AppSettings.setupCardHidden], which is unchanged.
     */
    private fun withLegacyCompletion(saved: Set<String>): Set<String> {
        if (SetupStep.CONNECT.raw in saved || !saved.containsAll(LEGACY_STEPS)) return saved
        val migrated = saved + SetupStep.CONNECT.raw
        try {
            settings.setupDone = migrated
        } catch (e: Exception) {
            // Not saved: worked out again at the next start, with the same result.
        }
        return migrated
    }

    val remaining: List<SetupStep> get() = SetupStep.entries.filter { it !in _done.value }

    /** "Finish setting up · 2 of 4" while steps remain, the pages are closed and the card is not hidden; else null. */
    fun cardText(): String? {
        if (_pagesOpen.value || _cardHidden.value || remaining.isEmpty()) return null
        return cardText(_done.value.size, SetupStep.entries.size)
    }

    fun complete(step: SetupStep) {
        if (step in _done.value) return
        _done.value = _done.value + step
        settings.setupDone = _done.value.filter { it != SetupStep.CREATE }.map { it.raw }.toSet()
    }

    /**
     * Whether a step's action button counts it as done. Autofill does not: it is done once the system reports
     * LocalGateKeys as the autofill service ([autofillStatus]), so coming back without choosing it leaves the step open.
     */
    fun completesOnAction(step: SetupStep): Boolean = step != SetupStep.AUTOFILL

    /**
     * "I already use LocalGateKeys on my PC": the items come by sync, so Connect and Import are both done (no CSV export
     * from the PC). The caller opens the Sync tab.
     */
    fun chooseConnect() {
        complete(SetupStep.CONNECT)
        complete(SetupStep.IMPORT)
    }

    /** "Start a new vault" on the Connect page: that choice is made; Import comes next. */
    fun chooseNewVault() = complete(SetupStep.CONNECT)

    /** This phone is in a sync group (paired with the PC, or a sync folder): the Connect step is done. */
    fun syncJoined(joined: Boolean) {
        if (joined) complete(SetupStep.CONNECT)
    }

    /** The autofill service status after a check (review 2026-11-15 UX 3): on completes the Autofill step. */
    fun autofillStatus(enabled: Boolean?) {
        if (enabled == true) complete(SetupStep.AUTOFILL)
    }

    /** The pages were finished or skipped: they do not open again by themselves. */
    fun closePages() {
        _pagesOpen.value = false
        settings.setupSeen = true
    }

    fun hideCard() {
        _cardHidden.value = true
        settings.setupCardHidden = true
    }

    /** Settings › Show setup again: the pages open at the first open step and the card can show again. */
    fun showAgain() {
        _cardHidden.value = false
        settings.setupCardHidden = false
        _pagesOpen.value = true
    }

    /** The page to show first: the first step not done (the Create page when everything is done). */
    fun firstPage(): SetupStep = remaining.firstOrNull() ?: SetupStep.CREATE

    /** The step after [step] that is not done; null at the end. */
    fun next(step: SetupStep): SetupStep? = SetupStep.entries.drop(step.ordinal + 1).firstOrNull { it !in _done.value }

    override fun toString(): String = "Onboarding(done=${_done.value.size}, open=${_pagesOpen.value}, hidden=${_cardHidden.value})"

    val skip: String get() = t.s(R.string.onboarding_page_skip)
    val skipSetup: String get() = t.s(R.string.onboarding_page_skip_setup)
    val hide: String get() = t.s(R.string.home_hide)
    val showAgain: String get() = t.s(R.string.onboarding_show_again)

    fun cardText(done: Int, total: Int): String = t.s(R.string.onboarding_card_text, done, total)

    fun pageCount(step: SetupStep): String = t.s(R.string.onboarding_page_count, step.ordinal + 1, SetupStep.entries.size)

    companion object {
        /** The step names of the setup before the master password (all four done: setup was finished). */
        val LEGACY_STEPS: Set<String> = setOf("unlock", "import", "app-password", "autofill")
    }
}

/**
 * The Vault list's "Autofill is off" banner (review 2026-11-15 UX 3): only once the system said autofill is off (not
 * while unknown), not after its Not now, and not under the setup pages.
 */
object AutofillBanner {
    fun shows(enabled: Boolean?, dismissed: Boolean, setupPagesOpen: Boolean): Boolean =
        enabled == false && !dismissed && !setupPagesOpen
}
