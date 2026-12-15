package app.localgatekeys.android.autofill

import app.localgatekeys.android.editor.CountingStore
import app.localgatekeys.android.unlock.CountingRandom
import app.localgatekeys.android.vault.i
import app.localgatekeys.android.vault.rec
import app.localgatekeys.android.vault.s
import app.localgatekeys.android.vault.snapshot
import app.localgatekeys.android.vault.webLogin
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.records.UrlMatcher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

internal fun appLogin(id: String, pkg: String, user: String = "alex", password: String = "pw-$id", updated: Long = 1) = rec(
    "id" to s(id), "kind" to s("app_login"), "title" to s("App $id"), "updated_at" to i(updated),
    "payload" to rec("app" to s("Bank"), "username" to s(user), "password" to s(password), "android_package" to s(pkg)),
)

/** Autofill offers an `app_login` only to the app whose package name is exactly its `android_package`. */
class AppLoginFillTest {
    private val matcher = FillMatcher(UrlMatcher(testRules))
    private val bank = appLogin("a1", "com.example.bank")
    private val snap = snapshot(listOf(webLogin, bank, appLogin("a2", ""), appLogin("a3", "com.example.bank.beta", updated = 5)))

    @Test fun indexed_without_secrets_and_round_trips() {
        val index = FillIndex.build(snap)
        assertEquals(setOf("w1", "a1", "a3"), index.entries.map { it.id }.toSet()) // no package: never offered
        assertEquals("com.example.bank", index.entry("a1")!!.androidPackage)
        val text = index.encode().toString(Charsets.UTF_8)
        assertFalse(text.contains("pw-a1"))
        assertEquals(index.entries, FillIndex.decode(index.encode())!!.entries)
    }

    private val bankApp = FillTarget.App("com.example.bank", "aa")
    private fun bound(vararg pairs: Pair<FillTarget.App, String>) =
        FillIndex.build(snap, pairs.groupBy({ it.first.pairKey }, { it.second }))

    @Test fun first_fill_is_unverified_and_asks() {
        val index = FillIndex.build(snap)
        // Not offered by itself, but listed first in the fill sheet, and picking it asks the unverified-app question.
        assertTrue(matcher.match(index, bankApp).isEmpty())
        assertEquals(listOf("a1"), matcher.listed(index, bankApp).map { it.id })
        assertEquals(SitePrompt.UnverifiedApp("com.example.bank", null), SiteCheck.pickedApp(bankApp, "a1", index, emptyList(), "com.example.bank"))
        assertFalse(matcher.recordMatches(bank.fields, "a1", bankApp, index))
    }

    @Test fun bound_app_login_matches_only_its_package_and_signer() {
        val index = FillIndex.build(snap).paired(bankApp.pairKey, "a1")
        val rebuilt = FillIndex.build(snap, index.apps)
        assertEquals(listOf("a1"), matcher.match(rebuilt, bankApp).map { it.id })
        assertTrue(matcher.recordMatches(bank.fields, "a1", bankApp, rebuilt))
        assertNull(SiteCheck.pickedApp(bankApp, "a1", rebuilt, emptyList(), "com.example.bank"))
        for (other in listOf("com.example", "com.example.ban", "COM.EXAMPLE.BANK", "com.example.bank2", "com.example.bank.beta")) {
            assertTrue(other, matcher.match(rebuilt, FillTarget.App(other, "aa")).isEmpty())
        }
    }

    @Test fun signer_mismatch_is_refused() {
        // The bank app is reinstalled signed by someone else (or its signer rotated): no suggestion, refused by hand.
        val index = bound(bankApp to "a1")
        val evil = FillTarget.App("com.example.bank", "bb")
        assertTrue(matcher.match(index, evil).isEmpty())
        assertTrue(matcher.listed(index, evil).isEmpty())
        assertFalse(matcher.recordMatches(bank.fields, "a1", evil, index))
        assertEquals(SitePrompt.AppSignerChanged("com.example.bank"), SiteCheck.pickedApp(evil, "a1", index, emptyList(), "com.example.bank"))
        assertEquals(SitePrompt.AppSignerChanged("com.example.bank"), SiteCheck.pickedApp(FillTarget.App("com.example.bank", ""), "a1", index, emptyList(), "com.example.bank"))
    }

    @Test fun changing_the_package_or_deleting_drops_the_binding() {
        val index = bound(bankApp to "a1")
        val moved = snapshot(listOf(webLogin, appLogin("a1", "com.example.newbank")))
        assertTrue(FillIndex.build(moved, index.apps).apps.isEmpty())
        val gone = snapshot(listOf(webLogin, bank), deleted = setOf("a1"))
        assertTrue(FillIndex.build(gone, index.apps).apps.isEmpty())
        // A web login paired to the app keeps its pairing.
        assertEquals(mapOf(bankApp.pairKey to listOf("w1")), FillIndex.build(moved, mapOf(bankApp.pairKey to listOf("a1", "w1"))).apps)
    }

    @Test fun never_offered_to_web_pages() {
        val index = bound(bankApp to "a1")
        for (origin in listOf("https://accounts.example.com", "https://bank.example.com", "https://com.example.bank")) {
            assertTrue(matcher.match(index, FillTarget.Web(origin, "com.android.chrome")).none { it.isAppLogin })
            assertFalse(matcher.recordMatches(bank.fields, "a1", FillTarget.Web(origin, "com.android.chrome"), index))
        }
    }

    @Test fun app_logins_come_before_paired_web_logins() {
        val index = bound(bankApp to "w1", bankApp to "a1")
        assertEquals(listOf("a1", "w1"), matcher.match(index, bankApp).map { it.id })
    }

    @Test fun credentials_come_from_the_payload() {
        assertEquals("alex" to "pw-a1", SaveDecision.credentials(bank.fields))
        assertEquals("App a1", SaveDecision.titleOf(bank.fields))
        assertEquals(bank.fields, SaveDecision.fillRecordOf(snap, "a1"))
        assertNull(SaveDecision.recordOf(snap, "a1"))
    }

    @Test fun save_in_an_app_updates_its_app_login() {
        val app = FillTarget.App("com.example.bank")
        // Unbound here: a new login (a fake app cannot overwrite the password); bound: updated.
        assertEquals(SaveDecision.New, SaveDecision.decide(snap, app, "alex", "new", true, matcher, FillIndex.build(snap)))
        val index = bound(app to "a1")
        assertEquals(SaveDecision.Unchanged("a1"), SaveDecision.decide(snap, app, "Alex", "pw-a1", true, matcher, index))
        assertEquals(SaveDecision.Update("a1"), SaveDecision.decide(snap, app, "alex", "new", true, matcher, index))
        assertEquals(SaveDecision.New, SaveDecision.decide(snap, FillTarget.Web("https://accounts.example.com", "c"), "alex", "x", true, matcher, index))
    }

    @Test fun save_creates_an_app_login_with_the_package() {
        val r = SaveDecision.newAppRecord("com.example.notes", "Notes", "me", "Secret-1", 1_800_000_000, CountingRandom()) as JsonValue.Obj
        assertEquals(s("app_login"), r.fields["kind"])
        val p = (r.fields["payload"] as JsonValue.Obj).fields
        assertEquals(s("com.example.notes"), p["android_package"])
        assertEquals(s("Secret-1"), p["password"])
        val store = CountingStore(snapshot(emptyList()))
        store.commit(SaveDecision.change(store.load(), r))
        val id = (r.fields["id"] as JsonValue.Str).v
        val back = SaveDecision.fillRecordOf(store.load(), id)!!
        // The save sheet binds it to the app it was saved from (SaveLoginActivity pairs by pairKey).
        val notes = FillTarget.App("com.example.notes", "cc")
        val idx = FillIndex.build(store.load()).paired(notes.pairKey, id)
        assertEquals(listOf(id), matcher.match(FillIndex.build(store.load(), idx.apps), notes).map { it.id })
        val updated = SaveDecision.updatedRecord(back, "Secret-2", 1_800_000_100) as JsonValue.Obj
        assertEquals(s("Secret-2"), (updated.fields["payload"] as JsonValue.Obj).fields["password"])
    }
}
