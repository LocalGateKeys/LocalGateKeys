package app.localgatekeys.android.ui.sync

import app.localgatekeys.android.i18n.EnglishTxt
import app.localgatekeys.android.sync.SyncCoordinator
import app.localgatekeys.android.sync.SyncWording
import org.junit.Test
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue

class RemovalTextTest {
    private val t = EnglishTxt()
    private val name: (String) -> String = { it.uppercase() }
    private val members = listOf("a", "b", "c", "d")

    @Test fun keepersExcludeRemovedAndUnconfirmedAndEndWithThisPhone() {
        assertEquals(listOf("B", "This phone"), RemovalText.keepers(members, setOf("a", "c"), setOf("d"), "This phone", name))
    }

    @Test fun keepersOfEveryoneRemovedIsOnlyThisPhone() {
        assertEquals(listOf("This phone"), RemovalText.keepers(members, members.toSet(), emptySet(), "This phone", name))
    }

    @Test fun losingAccessSkipsUnconfirmedMembersThatAreBeingRemoved() {
        assertEquals(listOf("D"), RemovalText.losingAccess(members, setOf("a", "c"), setOf("c", "d"), name))
    }

    @Test fun keepTextWithoutUnconfirmedHasNoWarning() {
        val text = RemovalText.keepText(members, setOf("a"), emptySet(), "This phone", t, name)
        assertEquals("The new sync key goes only to: B, C, D, This phone.", text)
    }

    @Test fun keepTextWarnsAboutUnconfirmedMembersThatStay() {
        val text = RemovalText.keepText(members, setOf("a"), setOf("d"), "This phone", t, name)
        assertTrue(text.startsWith("The new sync key goes only to: B, C, This phone."))
        assertTrue(text.contains("Not confirmed, so they lose access: D."))
        val removed = RemovalText.keepText(members, setOf("a", "d"), setOf("d"), "This phone", t, name)
        assertFalse(removed.contains("Not confirmed"))
    }

    @Test fun displayNameSanitizesTheKeyringNameAndFallsBackToTheShortId() {
        val words = SyncWording(t)
        val membership = SyncCoordinator.Membership(names = mapOf("a" to "Ali\u0007ce\n phone", "b" to null))
        assertEquals("Alice phone · Device a", RemovalText.displayName("a", membership, words))
        assertEquals("Device b", RemovalText.displayName("b", membership, words))
        assertEquals("Device c", RemovalText.displayName("c", membership, words))
    }

    // Spec 2026-11-26: one Remove… per device, "Do you still have it?" first.

    @Test fun stillHaveQuestionShownFirst() {
        assertEquals(RemoveStep.STILL, RemovalText.FIRST_STEP)
        assertEquals("Do you still have Desk?", RemovalText.title(RemoveStep.STILL, "Desk", folder = true, t = t))
        assertEquals("Yes, I still have it", t.s(app.localgatekeys.android.R.string.sync_still_have_yes))
        assertEquals("No, it's lost or stolen", t.s(app.localgatekeys.android.R.string.sync_still_have_no_lost))

        // Yes: plain removal, never a password.
        val plain = RemovalText.afterAnswer(stillHave = true)
        assertEquals(RemoveStep.PLAIN, plain)
        for (folder in listOf(true, false)) assertFalse(RemovalText.needsPassword(plain, folder))
        assertEquals("Remove Desk from sync?", RemovalText.title(plain, "Desk", folder = true, t = t))
        assertEquals(
            "Desk stops syncing with your devices. It keeps what it already has. Your sync password stays the same.",
            RemovalText.text(plain, "Desk", folder = true, t = t),
        )
        assertEquals(
            "If Desk can still open your cloud folder, it could read new changes there. Lost or stolen? Choose that instead.",
            RemovalText.hint(plain, "Desk", folder = true, t = t),
        )
        // A Wi-Fi-only group has no sync password and no folder: neither sentence.
        assertEquals("Desk stops syncing with your devices. It keeps what it already has.", RemovalText.text(plain, "Desk", folder = false, t = t))
        assertEquals(null, RemovalText.hint(plain, "Desk", folder = false, t = t))
        assertEquals("Remove", RemovalText.submitLabel(plain, folder = true, t = t))
        assertEquals(null, RemovalText.afterRemove(plain))

        // No: a new sync password in a cloud-folder group, none in a Wi-Fi-only group; the checklist follows either way.
        val lost = RemovalText.afterAnswer(stillHave = false)
        assertEquals(RemoveStep.LOST, lost)
        assertTrue(RemovalText.needsPassword(lost, folder = true))
        assertFalse(RemovalText.needsPassword(lost, folder = false))
        assertEquals("Remove and change password", RemovalText.submitLabel(lost, folder = true, t = t))
        assertEquals("Remove", RemovalText.submitLabel(lost, folder = false, t = t))
        assertEquals("Remove Desk from sync?", RemovalText.title(lost, "Desk", folder = false, t = t))
        assertEquals("Desk stops syncing with your devices. It keeps what it already has.", RemovalText.text(lost, "Desk", folder = false, t = t))
        assertEquals(RemoveStep.CHECKLIST, RemovalText.afterRemove(lost))
        assertEquals("What to do now", RemovalText.title(RemoveStep.CHECKLIST, "Desk", folder = true, t = t))
        val folderList = RemovalText.checklist(folder = true).map { t.s(it) }
        val wifiList = RemovalText.checklist(folder = false).map { t.s(it) }
        assertEquals(5, folderList.size)
        assertTrue(folderList.first().startsWith("Change the passwords"))
        assertTrue(folderList.any { it.startsWith("Sign the lost device out") })
        assertEquals(4, wifiList.size)
        assertTrue(wifiList.any { it.startsWith("A device synced only over Wi-Fi") })
        assertTrue(wifiList.none { it.startsWith("Sign the lost device out") })
    }

    @Test fun rotationTextHasNoRepairSentence() {
        val qr = "Devices paired by QR code get the new key over Wi-Fi the next time they sync with one of your devices."
        val text = RemovalText.keepText(members, setOf("a"), emptySet(), "This phone", t, name, wifi = listOf("Tablet"))
        assertEquals("The new sync key goes only to: B, C, D, Tablet, This phone. $qr", text)
        // Without Wi-Fi-only devices nothing is added.
        assertEquals("The new sync key goes only to: B, C, D, This phone.", RemovalText.keepText(members, setOf("a"), emptySet(), "This phone", t, name))
        val folder = SyncWording(t).newKeyFolderText(listOf("Tablet"))
        assertTrue(folder, folder.contains(qr))
        for (s in listOf(text, folder)) {
            assertFalse(s, s.contains("pair again", ignoreCase = true))
            assertFalse(s, s.contains("pair each", ignoreCase = true))
            assertFalse(s, s.contains("can't receive", ignoreCase = true))
        }
        assertFalse(SyncWording(t).newKeyFolderText(emptyList()).contains(qr))
    }

    @Test fun removedByDeviceIsAnErrorWithoutErase() {
        val words = SyncWording(t)
        val v = words.views(listOf(app.localgatekeys.core.sync.SyncIssue("removed-by-device", "x"))).single()
        assertEquals(SyncWording.REMOVED_BY_DEVICE_KIND, v.kind)
        assertEquals(SyncWording.Severity.ERROR, v.severity)
        assertEquals(
            "Another of your devices removed this device from sync. It keeps what it already has. To sync again, pair or join this device again.",
            v.text,
        )
    }
}
