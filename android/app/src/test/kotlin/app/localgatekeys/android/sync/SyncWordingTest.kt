package app.localgatekeys.android.sync

import app.localgatekeys.android.R
import app.localgatekeys.android.i18n.EnglishTxt
import app.localgatekeys.android.sync.SyncCoordinator.Phase
import app.localgatekeys.core.lan.LanEndpoint
import app.localgatekeys.core.sync.SyncIssue
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The desktop copy as the iPhone shows it (`ios/App/Sync/SyncWording.swift`), with "phone" for "PC": the table checks of
 * the Swift `test_issues_map_to_the_desktop_wording`, the rendering rules, and a verbatim comparison with the Swift tables.
 */
class SyncWordingTest {
    private val en = EnglishTxt()
    private val words = SyncWording(en)

    /** The desktop word "PC" (or the iPhone's own "iPhone") read as "phone" (what the Swift copy says once adapted for this app). */
    private fun phone(text: String): String =
        Regex("\\biPhone\\b").replace(Regex("\\bPC\\b").replace(text.replace("another PC", "another device"), "phone"), "phone")

    private val swift: String = File(checkNotNull(System.getProperty("lgk.repoRoot")), "ios/App/Sync/SyncWording.swift").readText()

    /**
     * The first catalog text in [code]: its `defaultValue`, or the key when the entry has none, with `\(s)` read as
     * `{subject}`. In `pc(here, desktop, phone:, mac:)` that is the desktop text; in `onDevice(phone:, mac:)` the iPhone's.
     */
    private fun firstText(code: String): String {
        // The iPad-only variants (`ipad.` keys, picked by DeviceText.isPad) are skipped: this app compares with the iPhone's.
        val m = Regex("""String\(localized: "((?:[^"\\]|\\.)*)"(?:, defaultValue: "((?:[^"\\]|\\.)*)")?""").findAll(code)
            .firstOrNull { !it.groupValues[1].startsWith("ipad.") }
            ?: error("no catalog text in $code")
        return unescape((m.groups[2]?.value ?: m.groupValues[1]).replace("\\(s)", "{subject}"))
    }

    /** `case "kind", ...: <copy>` lines of the Swift `switch` in the function named [name]. */
    private fun swiftTable(name: String): Map<String, String> {
        val start = swift.indexOf("static func $name(")
        check(start >= 0) { "$name not found" }
        val body = swift.substring(start, swift.indexOf("default: nil", start))
        return Regex("""^\s*case ((?:"[^"]+"(?:, )?)+):(.*)$""", RegexOption.MULTILINE).findAll(body)
            .flatMap { m -> Regex(""""([^"]+)"""").findAll(m.groupValues[1]).map { it.groupValues[1] to firstText(m.groupValues[2]) } }
            .toMap()
    }

    /** A Swift `static let` string literal, or the copy of a `static var` / `static func` of that name. */
    private fun swiftConstant(name: String): String {
        Regex("""static let $name = "((?:[^"\\]|\\.)*)"""").find(swift)?.let { return unescape(it.groupValues[1]) }
        val m = Regex("""static (?:var|func) $name\b[^\n]*(?:\n[^\n]*)?""").find(swift) ?: error("$name not found")
        return firstText(m.value)
    }

    private fun unescape(s: String) = s.replace("\\n", "\n").replace("\\\"", "\"").replace("\\\\", "\\")

    private fun swiftSet(name: String): Set<String> {
        val start = swift.indexOf("static let $name")
        val end = swift.indexOf(']', start)
        return Regex(""""([^"]+)"""").findAll(swift.substring(start, end)).map { it.groupValues[1] }.toSet()
    }

    /** The raw Swift code after each `case "kind":` of the function named [name]. */
    private fun swiftCases(name: String): Map<String, String> {
        val start = swift.indexOf("static func $name(")
        val body = swift.substring(start, swift.indexOf("default: nil", start))
        return Regex("""^\s*case ((?:"[^"]+"(?:, )?)+):(.*)$""", RegexOption.MULTILINE).findAll(body)
            .flatMap { m -> Regex(""""([^"]+)"""").findAll(m.groupValues[1]).map { it.groupValues[1] to m.groupValues[2] } }
            .toMap()
    }

    /**
     * The desktop copy with "phone" for "PC", or the Apple apps' own plain phone text (a `sync.apple.` key, finding #29 /
     * #6 of the 2026-11 UX audit) where this app already shows that one.
     */
    private fun assertCopy(key: String, desktop: String, code: String?, actual: String) {
        val apple = code?.let { Regex("""String\(localized: "sync\.apple\.[^"]*", defaultValue: "((?:[^"\\]|\\.)*)"""").find(it) }
            ?.let { unescape(it.groupValues[1].replace("\\(s)", "{subject}")) }
        if (apple != null && actual == phone(apple)) return
        assertEquals(key, phone(desktop), actual)
    }

    @Test fun tables_are_the_desktop_copy_verbatim() {
        val issues = swiftTable("issueCopy")
        val errors = swiftTable("errorCopy")
        assertTrue(issues.size >= 60)
        assertTrue(errors.size >= 27)
        // Same keys as the Swift tables; each text is the desktop copy with "phone" for "PC" ({subject} kept as the format argument).
        assertEquals(issues.keys, SyncWording.ISSUE_COPY.keys)
        assertEquals(errors.keys, SyncWording.ERROR_COPY.keys)
        val issueCode = swiftCases("issueCopy")
        val errorCode = swiftCases("errorCopy")
        for ((k, v) in issues) assertCopy(k, v, issueCode[k], en.s(SyncWording.ISSUE_COPY.getValue(k), "{subject}"))
        for ((k, v) in errors) assertCopy(k, v, errorCode[k], en.s(SyncWording.ERROR_COPY.getValue(k), "{subject}"))
        val constants = mapOf(
            "epochBehindFolderCopy" to R.string.sync_issue_epoch_behind_folder,
            "installMismatchCopy" to R.string.sync_issue_install_mismatch,
            "selfDroppedCopy" to R.string.sync_issue_self_dropped,
            "genericCopy" to R.string.sync_sync_reported_aproblem_details,
            "stepFailedCopy" to R.string.sync_sync_could_not_finish_that,
            "leaveText" to SyncWording.LEAVE_TEXT,
            "leaveWifiText" to SyncWording.LEAVE_WIFI_TEXT,
            "resetText1" to SyncWording.RESET_TEXT_1,
            "resetText2" to SyncWording.RESET_TEXT_2,
            "leftText" to R.string.sync_left_text,
            "passwordBackoffText" to R.string.sync_password_backoff,
            "unnamedDevice" to R.string.sync_unnamed_device,
            "verificationCodeHint" to SyncWording.VERIFICATION_CODE_HINT,
            "rollbackTitle" to SyncWording.ROLLBACK_TITLE,
            "rollbackAction" to SyncWording.ROLLBACK_ACTION,
            "rollbackConfirmTitle" to SyncWording.ROLLBACK_CONFIRM_TITLE,
            "rollbackConfirmText" to SyncWording.ROLLBACK_CONFIRM_TEXT,
            "peerRollbackDismiss" to SyncWording.PEER_ROLLBACK_DISMISS,
        )
        assertEquals(swiftSet("rollbackKinds"), SyncWording.ROLLBACK_KINDS)
        for ((k, id) in constants) {
            val code = Regex("""static (?:var|func) $k\b[^\n]*(?:\n[^\n]*)?""").find(swift)?.value
            assertCopy(k, swiftConstant(k), code, en.s(id, "{subject}"))
        }
        assertEquals(swiftSet("fileKinds"), SyncWording.FILE_KINDS)
        assertEquals(swiftSet("deviceKinds"), SyncWording.DEVICE_KINDS)
        assertEquals(swiftSet("resetKinds"), SyncWording.RESET_KINDS)
        assertEquals(swiftSet("noticeKinds"), SyncWording.NOTICE_KINDS)
        assertEquals(swiftSet("resetKinds") + swiftSet("errorKinds"), SyncWording.ERROR_KINDS)
        val priority = Regex(""""([^"]+)"""").findAll(swift.substring(swift.indexOf("static let priority"), swift.indexOf("]", swift.indexOf("static let priority"))))
            .map { it.groupValues[1] }.toList()
        assertEquals(priority, SyncWording.PRIORITY)
        assertEquals("Android phone", SyncWording.DEVICE_NAME)
    }

    @Test fun device_name_in_the_keyring_is_data_and_is_never_translated() {
        // The name written to the sync keyring is a constant: the language of the screen never reaches it.
        assertEquals("Android phone", SyncWording.DEVICE_NAME)
        assertEquals(".lgksync", SyncWording.DEVICE_SUFFIX)
    }

    @Test fun issue_texts_say_phone_for_pc() {
        assertEquals(
            "The key file in the sync folder is missing. Check the folder, or reset sync on this PC.",
            swiftTable("issueCopy").getValue("keyring-missing"),
        )
        assertEquals(
            "The key file in the sync folder is missing. Check the folder, or reset sync on this phone.",
            words.text(SyncIssue("keyring-missing")),
        )
        assertEquals("The file x.lgksync could not be read and was skipped.", words.text(SyncIssue("unreadable", "x.lgksync: io")))
        assertEquals(
            "The key file in the sync folder was replaced by an older copy and could not be put back. Sync stopped. Check the folder, or reset sync on this phone and join again.",
            words.text(SyncIssue("rollback", "keyring.lgkkeys: x")),
        )
        assertEquals(
            "This vault was set up for sync on another device. Join the folder again on this phone, or reset sync.",
            words.text(SyncIssue("rejoin-required", "install-mismatch")),
        )
        assertEquals(
            "This vault was set up for sync on another device. Join the folder again on this phone.",
            words.errorText("rejoin-required"),
        )
        assertEquals(
            "Unknown files in the sync folder were ignored (2 files: a (1).lgksync, b). Cloud apps sometimes make copies like these; you can delete them.",
            words.text(SyncIssue("ignored-file", "2 files: a (1).lgksync, b")),
        )
        assertEquals("Sync didn't finish. Check that your other device is on and LocalGateKeys is unlocked there, then try Sync now again.", words.text(SyncIssue("something-new")))
        val views = words.views(listOf(SyncIssue("busy"), SyncIssue("tampered"), SyncIssue("tampered"), SyncIssue("corrupt", "f.lgksync: x")))
        assertEquals(listOf("tampered", "corrupt", "busy"), views.map { it.kind })
        assertEquals(listOf(true, false, false), views.map { it.resetOffered })
        assertEquals(
            listOf(SyncWording.Severity.ERROR, SyncWording.Severity.WARNING, SyncWording.Severity.NOTICE),
            views.map { it.severity },
        )
    }

    @Test fun subjects_name_devices_and_files() {
        val own = "d4444444-0000-4000-8000-00000000000d"
        assertEquals(
            "This phone has an older sync key than Device a1111111. Choose Stop syncing this phone, then pair it again.",
            words.text(SyncIssue("epoch-behind", "a1111111-0000-4000-8000-00000000000a")),
        )
        assertEquals(
            "This phone has an older sync key than Desk computer. Let the cloud folder finish syncing, or join the folder again with the newest sync password.",
            words.text(SyncIssue("epoch-behind", "a1"), names = mapOf("a1" to "Desk computer"), folder = true),
        )
        assertEquals("This phone was dropped from the member list. Join the folder again.", words.text(SyncIssue("member-dropped", own), ownID = own))
        assertEquals(
            "This phone disappeared from the member list without a password change. If you did not remove it, change the sync password.",
            words.text(SyncIssue("member-dropped", "$own: gone"), ownID = own),
        )
        assertEquals("Another device has no network address; it connects to this phone instead.", words.text(SyncIssue("no-endpoint")))
        assertEquals("A sync file is damaged or could not be verified and was skipped. Nothing was changed.", words.text(SyncIssue("corrupt")))
        assertEquals(
            "Device b2222222 sent data signed for a different device; it was skipped.",
            words.text(SyncIssue("device-mismatch", "b2222222-0000: x")),
        )
        assertEquals(
            "The file b.lgksync holds data of a different device and was skipped.",
            words.text(SyncIssue("device-mismatch", "b.lgksync: x")),
        )
        assertEquals(
            "One item from Device c3333333 could not be read on this phone and was skipped; everything else synced. Updating LocalGateKeys on this phone usually fixes this.",
            words.text(SyncIssue("bad-peer-record", "c3333333-0000:item-1")),
        )
        // bad-name never shows the unreadable name.
        assertEquals(
            "The name of Device a1 in the key file could not be read; it is shown as Unnamed device. Sync continues.",
            words.text(SyncIssue("bad-name", "a1"), names = mapOf("a1" to "Ignored")),
        )
    }

    @Test fun sanitize_matches_desktop_sanitize_name() {
        assertEquals("Unnamed device", words.sanitize(""))
        assertEquals("Unnamed device", words.sanitize("​\u0007"))
        assertEquals("a b c", words.sanitize("  a\tb\n c  "))
        assertEquals("ab", words.sanitize("a‍b"))
        val long = "x".repeat(39) + " y"
        assertEquals("x".repeat(39) + "…", words.sanitize(long))
        assertEquals("abcdefgh…", words.sanitize("abcdefgh ijkl", limit = 10))
        assertEquals("Device abcdefgh", words.shortID("abcdefghijkl"))
        assertEquals("Device 😀😀😀😀😀😀😀😀", words.shortID("😀".repeat(12)))
        assertEquals("a1111111", SyncWording.head("  a1111111 : rest: more"))
    }

    @Test fun error_text_falls_back_to_issue_copy_then_step_failed() {
        assertEquals("That sync password is not right for this folder.", words.errorText("password"))
        assertEquals("This phone cannot remove itself. Use Stop syncing this phone instead.", words.errorText("cannot-remove-self"))
        assertEquals("The key file in the sync folder is damaged. Reset sync on this phone, or restore the folder.", words.errorText("keyring-corrupt"))
        assertEquals("Items changed while syncing; sync tries again shortly.", words.errorText("busy"))
        assertEquals(
            "Another device changed the sync password or the device list just now, and this phone has taken that change. Check the device list, then try again.",
            words.errorText("stale-trust"),
        )
        assertEquals(en.s(R.string.sync_sync_could_not_finish_that), words.errorText("locked"))
        assertEquals("This phone left sync. Remove it on one of your other devices.", words.leftText)
        assertEquals("Sync was reset on this phone.", words.resetResultText(true))
        assertEquals("There was nothing to reset.", words.resetResultText(false))
        // "PCs" or "PCB" are not the word PC.
        assertEquals("phone, PCs, PCB, on another device", phone("PC, PCs, PCB, on another PC"))
    }

    @Test fun sync_v2_kinds_and_refusals_read_as_on_the_iphone() {
        // Swift SyncWording on main: signer-changed and peer-update-needed name the device, lan-update-needed does not.
        val dev = "a1111111-0000-4000-8000-00000000000a"
        assertTrue("signer-changed" in SyncWording.DEVICE_KINDS)
        assertTrue("peer-update-needed" in SyncWording.DEVICE_KINDS)
        assertFalse("lan-update-needed" in SyncWording.DEVICE_KINDS)
        assertEquals(
            "Work laptop has a different signing key in the sync folder's member list than before. If you did not set that device up again, remove devices you do not trust.",
            words.text(SyncIssue("signer-changed", "$dev: the keyring lists another signing key"), names = mapOf(dev to "Work laptop")),
        )
        assertEquals(
            "Device a1111111 runs an older LocalGateKeys and cannot sync over Wi-Fi with this phone. Update LocalGateKeys on that device.",
            words.text(SyncIssue("peer-update-needed", dev)),
        )
        assertEquals(
            "Another device runs a newer Wi-Fi sync. Update LocalGateKeys on this phone.",
            words.text(SyncIssue("lan-update-needed")),
        )
        assertEquals(SyncWording.Severity.WARNING, SyncWording.severity("signer-changed"))
        // QR join refusals (Enrollment v2).
        assertEquals(
            "The other device declined, or nobody chose Accept there in time. Show a new code there and choose Accept when both screens show the same code.",
            words.errorText("declined"),
        )
        assertEquals("Update LocalGateKeys on this phone to pair with that device.", words.errorText("update-needed"))
    }

    @Test fun verification_code_shows_in_two_groups_of_three() {
        assertEquals("123 456", SyncWording.verificationCodeText("123456"))
        assertEquals("012 345", SyncWording.verificationCodeText("012345"))
        assertEquals("12345", SyncWording.verificationCodeText("12345")) // anything else as it is
        assertEquals("Check that the other device shows this code, then choose Accept there.", EnglishTxt().s(SyncWording.VERIFICATION_CODE_HINT))
    }

    @Test fun enroll_failures_keep_the_pc_as_the_inviter() {
        val ep = LanEndpoint("192.168.1.20", 48201)
        fun t(kind: LanFailure, sub: IPv4Subnet? = null) = words.enrollFailureText(EnrollConnectException(kind, ep, sub))
        assertEquals("Pairing was cancelled.", t(LanFailure.CANCELLED))
        assertEquals("Could not connect to your PC. Check that it is on the same Wi-Fi as this phone and still shows its code.", t(LanFailure.OTHER))
        // Audit H7: no addresses, ipconfig or firewall settings in what the user reads.
        for (kind in LanFailure.entries) for (text in listOf(t(kind), t(kind, IPv4Subnet.of("10.0.0.7", "255.255.0.0")))) {
            for (word in listOf("ipconfig", "IPv4", "Firewall", "192.168", "port")) assertFalse(text, text.contains(word))
        }
        val sub = IPv4Subnet.of("10.0.0.7", "255.255.0.0")!!
        assertEquals("10.0.0.0/16", sub.toString())
        assertEquals(
            "Your phone and PC seem to be on different networks. Connect both to the same Wi-Fi (not a guest Wi-Fi), then show a new code on the PC and scan it.",
            t(LanFailure.TIMED_OUT, sub),
        )
        assertEquals("Pairing was cancelled.", t(LanFailure.CANCELLED, sub))
        assertEquals("[fe80::1]:5", SyncWording.hostPort(LanEndpoint("fe80::1", 5)))
    }

    @Test fun ipv4_subnet_rules() {
        assertNull(IPv4Subnet.of("192.168.1.2", "255.0.255.0")) // not contiguous
        assertNull(IPv4Subnet.of("nope", "255.255.255.0"))
        val s = IPv4Subnet.of("192.168.1.77", "255.255.255.0")!!
        assertEquals(true, s.contains("192.168.1.20"))
        assertEquals(false, s.contains("192.168.2.20"))
        assertNull(s.contains("fe80::1"))
        assertNull(IPv4Subnet.mismatch("192.168.1.20", s))
        assertEquals(s, IPv4Subnet.mismatch("192.168.2.20", s))
        assertNull(IPv4Subnet.mismatch("fe80::1", s))
        assertNull(IPv4Subnet.mismatch("192.168.2.20", null))
        assertEquals("0.0.0.0/0", IPv4Subnet.of("1.2.3.4", "0.0.0.0").toString())
    }

    @Test fun status_text_follows_the_phase() {
        fun t(phase: Phase, joined: Boolean = true, at: Long? = null, connecting: LanEndpoint? = null, code: String? = null) =
            SyncStatus(en).text(phase, connecting, joined, at, verificationCode = code) { "10:42" }
        assertEquals("Syncing…", t(Phase.SYNCING))
        assertEquals("Joining…", t(Phase.JOINING))
        assertEquals("Connecting to 192.168.1.20:48201…", t(Phase.JOINING, connecting = LanEndpoint("192.168.1.20", 48201)))
        // Connected, the code shown: the inviting device waits for its user's Accept (Swift statusText on main).
        assertEquals("Waiting for Accept on the other device…", t(Phase.JOINING, code = "123456"))
        assertEquals(
            "Connecting to 192.168.1.20:48201…",
            t(Phase.JOINING, connecting = LanEndpoint("192.168.1.20", 48201), code = "123456"),
        )
        assertEquals("Sync is not set up on this phone.", t(Phase.IDLE, joined = false))
        assertEquals("Waiting to sync.", t(Phase.IDLE)) // audit L7
        assertEquals("Last synced 10:42.", t(Phase.IDLE, at = 1_790_000_000))
        assertNull(SyncStatus(en).conflictText(0))
        assertEquals(
            "1 conflict copy made since unlock: the same detail was changed on two devices. Look for items marked as conflict copies.",
            SyncStatus(en).conflictText(1),
        )
        assertEquals(
            "3 conflict copies made since unlock: the same detail was changed on two devices. Look for items marked as conflict copies.",
            SyncStatus(en).conflictText(3),
        )
        assertNull(SyncStatus(en).mergedText(0))
        assertEquals("Changes from two devices were combined in 1 item since you unlocked.", SyncStatus(en).mergedText(1))
        assertEquals("Changes from two devices were combined in 3 items since you unlocked.", SyncStatus(en).mergedText(3))
        assertFalse(words.text(SyncIssue("not-joined")).contains("PC"))
    }

    // ---- shared collection statuses (sub-plan 07 Task 5m; the iPhone's SyncStatusSummaryTests share cases) ----

    @Test fun share_statuses_have_their_own_copy_and_severity() {
        val merged = words.shareStatus(SyncIssue("keyring-merged", "keyring.lgkkeys"))
        assertEquals(SyncWording.Severity.NOTICE, merged.severity)
        assertEquals("Someone joined while you were letting others in. They are waiting for your approval below.", merged.text)
        val pending = words.shareStatus(SyncIssue("awaiting-approval", "g"))
        assertEquals(SyncWording.Severity.NOTICE, pending.severity)
        assertEquals("Waiting for the person who shared this collection to let you in. Nothing syncs until then.", pending.text)
        // Final review A1: another share's keyring the owner replaced is a warning of its own.
        val replaced = words.shareStatus(SyncIssue("other-group-replaced", "keyring.lgkkeys"))
        assertEquals(SyncWording.Severity.WARNING, replaced.severity)
        assertEquals("This folder held another share's key file; it was replaced.", replaced.text)
        val superseded = words.shareStatus(SyncIssue("superseded", "g"))
        assertEquals(SyncWording.Severity.WARNING, superseded.severity)
        assertTrue(superseded.joinAgain)
        assertEquals("Join again", words.joinAgainAction)
        val tampered = words.shareStatus(SyncIssue("tampered", "x"))
        assertEquals(SyncWording.Severity.ERROR, tampered.severity)
        assertFalse(tampered.joinAgain)
        assertEquals(
            "The shared folder's key file was changed in a way LocalGateKeys does not accept. Syncing this collection stopped.",
            tampered.text,
        )
        assertEquals(
            "Shared collections need LocalGateKeys Pro. Items already shared with you stay on this phone and keep working.",
            words.shareStatus(SyncIssue("pro-required", "g")).text,
        )
        assertEquals(
            "The shared folder is not available. Check that it still exists and is synced to this phone.",
            words.shareStatus(SyncIssue("folder-missing", "g")).text,
        )
        assertEquals(
            "This phone can no longer open the shared collection. Ask the person who shared it whether you were removed, then join again.",
            words.shareStatus(SyncIssue("rejoin-required", "not-member")).text,
        )
        for (kind in listOf("pro-required", "folder-missing", "trash-full", "item-error", "share-removed", "rejoin-required")) {
            assertEquals(kind, SyncWording.Severity.WARNING, words.shareStatus(SyncIssue(kind)).severity)
        }
        // Share v2: a keyring from a newer app stops this share until the app is updated (desktop `_ERROR_ISSUES`).
        val update = words.shareStatus(SyncIssue("update-required", "keyring.lgkkeys"))
        assertEquals(SyncWording.Severity.ERROR, update.severity)
        assertEquals("This shared collection needs a newer version of LocalGateKeys. Update the app to keep syncing it.", update.text)
        for (kind in listOf("bad-owner", "bad-owner-sig", "state-corrupt", "keyring-corrupt", "update-required")) {
            assertEquals(kind, SyncWording.Severity.ERROR, words.shareStatus(SyncIssue(kind)).severity)
        }
        // Any other kind: the sync screen's copy.
        assertEquals(words.text(SyncIssue("write-failed"), folder = true), words.shareStatus(SyncIssue("write-failed")).text)
    }

    @Test fun share_status_kinds_and_copy_match_the_iphone() {
        // The kind sets are the iPhone's (desktop `NOTICE_KINDS` / `_ERROR_ISSUES`), and the English copy is the iPhone's
        // with "phone" for "iPhone".
        assertEquals(swiftSet("shareNoticeKinds"), SyncWording.SHARE_NOTICE_KINDS)
        assertEquals(swiftSet("shareErrorKinds"), SyncWording.SHARE_ERROR_KINDS)
        val start = swift.indexOf("static func shareCopy(")
        val body = swift.substring(start, swift.indexOf("default: nil", start))
        val kinds = Regex("""^\s*case ((?:"[^"]+"(?:, )?)+)(?: where [^:]+)?:(.*)$""", RegexOption.MULTILINE).findAll(body)
            .filter { !it.value.contains(" where ") }
            .flatMap { m -> Regex(""""([^"]+)"""").findAll(m.groupValues[1]).map { it.groupValues[1] to m.groupValues[2] } }
            .toList()
        assertTrue(kinds.size >= 10)
        for ((kind, code) in kinds) {
            if (!code.contains("String(localized:")) continue
            assertEquals(kind, phone(firstText(code)), words.shareCopy(SyncIssue(kind, "x")))
        }
    }

    @Test fun share_trash_problems_are_never_busy() {
        // A removal that Recently deleted cannot take says so for the removal.
        assertEquals(
            "You were removed from this shared collection, but Recently deleted is full. Empty Recently deleted so its items can be moved there.",
            words.shareStatus(SyncIssue("trash-full", "the trash cannot hold this collection's items")).text,
        )
        assertEquals(
            "You were removed from this shared collection, but some of its items could not be moved to Recently deleted. LocalGateKeys tries again at the next sync.",
            words.shareStatus(SyncIssue("item-error", "Recently deleted is not available")).text,
        )
        // A normal share run's commit that Recently deleted refused is that refusal, worded as the sync trash message.
        val full = ShareRuns.runIssue(SyncIssue("busy", ShareTrashRefusal(ShareTrashRefusal.FULL).message!!))
        assertEquals(SyncIssue("trash-full", ShareRuns.RUN_DETAIL), full)
        assertEquals(words.text(SyncIssue("trash-full")), words.shareStatus(full).text)
        val closed = ShareRuns.runIssue(SyncIssue("busy", ShareTrashRefusal(ShareTrashRefusal.UNAVAILABLE).message!!))
        assertEquals(SyncIssue("item-error", ShareRuns.RUN_DETAIL), closed)
        assertEquals(words.text(SyncIssue("apply-failed")), words.shareStatus(closed).text)
        // A store that changed meanwhile stays `busy` (information: the next run tries again).
        val busy = ShareRuns.runIssue(SyncIssue("busy", "store-changed: the vault changed"))
        assertEquals("busy", busy.kind)
        assertEquals(SyncWording.Severity.NOTICE, words.shareStatus(busy).severity)
    }

    @Test fun a_share_status_is_its_most_important_issue() {
        assertNull(words.shareStatus(emptyList<SyncIssue>()))
        val shown = words.shareStatus(listOf(SyncIssue("keyring-merged"), SyncIssue("folder-missing"), SyncIssue("tampered"), SyncIssue("superseded")))
        assertEquals("tampered", shown?.kind)
        assertEquals("superseded", words.shareStatus(listOf(SyncIssue("keyring-merged"), SyncIssue("superseded"), SyncIssue("folder-missing")))?.kind)
        assertEquals(SyncWording.Severity.NOTICE, words.shareStatus(listOf(SyncIssue("keyring-merged")))?.severity)
    }
    // Removal fix wave (2026-11-26): the desktop's removal kinds (`sync_view.py`), the Windows catalog texts with "phone"
    // for "PC", kept out of the iPhone-compared tables.
    @Test fun removal_kinds_are_the_windows_copy_with_their_severity_and_rank() {
        val catalog = File(checkNotNull(System.getProperty("lgk.repoRoot")), "src/localvault/assets/i18n/en.json").readText()
        fun win(key: String): String {
            val m = Regex(""""${Regex.escape(key)}"\s*:\s*"((?:[^"\\]|\\.)*)"""").find(catalog) ?: error("$key not in en.json")
            return unescape(m.groupValues[1])
        }
        val keys = mapOf(
            "removal-conflict" to "sync.twoOfYourDevicesRemoved",
            "removal-records-full" to "sync.removedTooManyDevices",
            "removal-refused" to "sync.wasRemovedButTriedTo",
            "removal-voided" to "sync.removalWasUndone",
            "removal-refused-member" to "sync.removedDeviceTriedToRemoveAnother",
            "removal-refused-note" to "sync.leftOutDeviceRemovalsIgnored",
            "removal-note-dropped" to "sync.keyChangeNoLongerApplies",
            "removal-records-unreadable" to "sync.someRemovalFilesInThe",
            "key-mismatch" to "sync.usesADifferentSyncKey",
        )
        assertEquals(keys.keys, SyncWording.REMOVAL_COPY.keys)
        for ((k, key) in keys) assertEquals(k, phone(win(key)), en.s(SyncWording.REMOVAL_COPY.getValue(k), "{subject}"))
        assertEquals(phone(win("sync.thisPcCannotRemoveMore")), words.errorText("removal-records-full"))
        assertTrue(SyncWording.REMOVAL_COPY.keys.none { it in SyncWording.ISSUE_COPY || it in SyncWording.PRIORITY })

        val names = mapOf("signer-1" to "Old laptop")
        assertEquals(
            "Old laptop was removed from sync, so its attempt to remove another device was ignored.",
            words.text(SyncIssue("removal-refused-member", "signer-1"), names),
        )
        assertEquals(
            "Old laptop had removed a device that the new sync password kept. That removal was undone.",
            words.text(SyncIssue("removal-voided", "signer-1: dev-2"), names),
        )
        assertTrue(words.text(SyncIssue("removal-conflict", "a: b")).startsWith("Two of your devices removed each other"))
        assertEquals(SyncWording.Severity.ERROR, SyncWording.severity("key-mismatch"))
        assertEquals(SyncWording.Severity.NOTICE, SyncWording.severity("removal-records-unreadable"))
        assertEquals(
            "Old laptop was removed by the new sync password, so its removals of other devices were ignored.",
            words.text(SyncIssue("removal-refused-note", "signer-1"), names),
        )
        assertEquals(
            "Old laptop was removed after it changed the sync password. Removals by the devices that change left out count again.",
            words.text(SyncIssue("removal-note-dropped", "signer-1"), names),
        )
        val warnings = listOf(
            "removal-conflict", "removal-records-full", "removal-refused", "removal-voided", "removal-refused-member",
            "removal-refused-note", "removal-note-dropped",
        )
        for (k in warnings) {
            assertEquals(k, SyncWording.Severity.WARNING, SyncWording.severity(k))
        }
        // Desktop `_PRIORITY`: the removal reports after the history quota in its order, all before member-dropped;
        // key-mismatch right after epoch-behind.
        val order = listOf(
            "removal-conflict", "removal-refused", "removal-voided", "removal-note-dropped", "removal-refused-member",
            "removal-refused-note", "removal-records-full", "member-dropped",
        )
        val shown = words.views(order.reversed().mapIndexed { i, k -> SyncIssue(k, "dev-$i") }).map { it.kind }
        assertEquals(order, shown)
        val r = SyncWording.RANKED
        assertEquals(r.indexOf("epoch-behind") + 1, r.indexOf("key-mismatch"))
    }
}
