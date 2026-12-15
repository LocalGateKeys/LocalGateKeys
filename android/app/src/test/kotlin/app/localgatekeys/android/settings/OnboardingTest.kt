package app.localgatekeys.android.settings

import app.localgatekeys.android.i18n.EnglishTxt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Workstream 4 on Android: skip all → card; finish all → no card; Hide stays hidden; Settings reopens; Connect first. */
class OnboardingTest {
    private val store = MemoryStore()
    private val settings = AppSettings(store)

    @Test fun first_run_opens_the_pages_at_the_first_open_step() {
        val o = Onboarding(settings, EnglishTxt())
        assertTrue(o.pagesOpen.value)
        assertEquals("audit H3: \"I already use LocalGateKeys on my PC\" comes first", SetupStep.CONNECT, o.firstPage())
        assertNull("no card while the pages show", o.cardText())
        assertEquals(listOf(SetupStep.CREATE, SetupStep.CONNECT, SetupStep.IMPORT, SetupStep.AUTOFILL), SetupStep.entries)
        val t = EnglishTxt()
        assertEquals("I already use LocalGateKeys on my PC", SetupStep.CONNECT.action(t))
    }

    @Test fun skip_setup_leaves_the_card_with_the_steps_left() {
        val o = Onboarding(settings, EnglishTxt())
        o.closePages()
        assertFalse(o.pagesOpen.value)
        assertEquals("Finish setting up · 1 of 4", o.cardText())
        assertFalse("not shown again by itself", Onboarding(settings, EnglishTxt()).pagesOpen.value)
    }

    @Test fun finishing_every_step_removes_the_card() {
        val o = Onboarding(settings, EnglishTxt())
        o.complete(SetupStep.CONNECT)
        assertEquals(SetupStep.IMPORT, o.next(SetupStep.CONNECT))
        for (s in listOf(SetupStep.IMPORT, SetupStep.AUTOFILL)) o.complete(s)
        assertNull(o.next(SetupStep.CONNECT))
        o.closePages()
        assertNull(o.cardText())
        val again = Onboarding(settings, EnglishTxt())
        assertTrue(again.remaining.isEmpty())
        assertEquals(setOf("connect", "import", "autofill"), settings.setupDone)
    }

    @Test fun connecting_to_the_pc_makes_import_unnecessary() {
        val o = Onboarding(settings, EnglishTxt())
        o.chooseConnect()
        assertEquals(listOf(SetupStep.AUTOFILL), o.remaining)
        val fresh = Onboarding(AppSettings(MemoryStore()), EnglishTxt())
        fresh.chooseNewVault()
        assertEquals("a new vault still offers Import", listOf(SetupStep.IMPORT, SetupStep.AUTOFILL), fresh.remaining)
    }

    @Test fun joining_sync_completes_the_connect_step() {
        val o = Onboarding(settings, EnglishTxt())
        o.syncJoined(false)
        assertTrue(SetupStep.CONNECT in o.remaining)
        o.syncJoined(true)
        assertFalse(SetupStep.CONNECT in o.remaining)
        assertTrue("import is still offered", SetupStep.IMPORT in o.remaining)
    }

    @Test fun progress_from_the_old_steps_is_ignored() {
        settings.setupDone = setOf("unlock", "app-password", "import")
        val o = Onboarding(settings, EnglishTxt())
        assertEquals(listOf(SetupStep.CONNECT, SetupStep.AUTOFILL), o.remaining)
    }

    /** Gap fix 2026-11-18: whoever finished the old five-step setup does not get the card back for the new Connect step. */
    @Test fun a_finished_old_setup_stays_finished() {
        settings.setupDone = setOf("unlock", "import", "app-password", "autofill")
        settings.setupSeen = true
        val o = Onboarding(settings, EnglishTxt())
        assertEquals(emptyList<SetupStep>(), o.remaining)
        assertNull("no card", o.cardText())
        assertFalse(o.pagesOpen.value)
        assertTrue("saved once", "connect" in settings.setupDone)
        // A later step change keeps it.
        o.complete(SetupStep.IMPORT)
        assertNull(Onboarding(settings, EnglishTxt()).cardText())
    }

    @Test fun a_hidden_old_card_stays_hidden() {
        settings.setupDone = setOf("unlock", "import")
        settings.setupSeen = true
        settings.setupCardHidden = true
        val o = Onboarding(settings, EnglishTxt())
        assertNull(o.cardText())
        assertFalse("not finished: Connect is still a step", "connect" in settings.setupDone)
    }

    @Test fun hide_stays_hidden_until_show_setup_again() {
        val o = Onboarding(settings, EnglishTxt())
        o.complete(SetupStep.IMPORT)
        o.closePages()
        assertEquals("Finish setting up · 2 of 4", o.cardText())
        o.hideCard()
        assertNull(o.cardText())
        assertNull(Onboarding(settings, EnglishTxt()).cardText())
        val reopened = Onboarding(settings, EnglishTxt())
        reopened.showAgain()
        assertTrue(reopened.pagesOpen.value)
        assertEquals("the pages skip what is done", SetupStep.CONNECT, reopened.firstPage())
        assertEquals(SetupStep.AUTOFILL, reopened.next(SetupStep.CONNECT))
        reopened.closePages()
        assertEquals("Finish setting up · 2 of 4", reopened.cardText())
    }

    @Test fun the_autofill_step_is_done_only_once_autofill_is_on() {
        val o = Onboarding(settings, EnglishTxt())
        assertFalse("opening Autofill settings is not enough", o.completesOnAction(SetupStep.AUTOFILL))
        assertTrue(o.completesOnAction(SetupStep.IMPORT))
        o.autofillStatus(null); o.autofillStatus(false)
        assertTrue(SetupStep.AUTOFILL in o.remaining)
        o.autofillStatus(true)
        assertFalse(SetupStep.AUTOFILL in o.remaining)
        assertTrue("autofill" in settings.setupDone)
    }

    @Test fun the_autofill_banner_shows_only_when_known_off_and_not_dismissed() {
        assertTrue(AutofillBanner.shows(enabled = false, dismissed = false, setupPagesOpen = false))
        assertFalse("unknown yet", AutofillBanner.shows(null, false, false))
        assertFalse(AutofillBanner.shows(true, false, false))
        assertFalse("Not now", AutofillBanner.shows(false, true, false))
        assertFalse("under the setup pages", AutofillBanner.shows(false, false, true))
        assertFalse(settings.autofillBannerDismissed)
        settings.autofillBannerDismissed = true
        assertTrue(AppSettings(store).autofillBannerDismissed)
        assertTrue("keyboard suggestions are on by default", settings.autofillInline)
    }

    @Test fun progress_is_local_settings_only() {
        assertTrue(AppSettings.Key.SETUP_DONE in AppSettings.Key.all)
        assertTrue(AppSettings.Key.SETUP_SEEN in AppSettings.Key.all)
        assertTrue(AppSettings.Key.SETUP_CARD_HIDDEN in AppSettings.Key.all)
    }
}
