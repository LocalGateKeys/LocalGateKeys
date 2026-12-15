import AppKit
import XCTest

/// docs/PENDING.md: Mac hand checks of local nicknames and Remove without password, with scratch peers from
/// `scripts/android_live_peer.py` that join this Mac when a pairing code is on the pasteboard
/// (`scripts/mac_removal_watcher.sh`). Run: `scripts/mac_ui_checks.sh MacDeviceRemovalUITests`.
final class MacDeviceRemovalUITests: MacPendingUITestCase {
    /// Shows a pairing code, copies it, accepts the joiner, waits until it is listed (by its sent name).
    @MainActor
    private func pairJoiner(_ app: XCUIApplication, name: String) {
        let qr = app.buttons["Show QR code…"].firstMatch
        XCTAssertTrue(qr.waitForExistence(timeout: 10), "Show QR code")
        qr.click(); sleep(3)
        answerPasswordPrompt(app, timeout: 2)
        let copy = app.buttons["Copy code text"].firstMatch
        if !copy.waitForExistence(timeout: 10) { dumpAll(app, "no-copy"); shot("no-copy") }
        copy.click(); sleep(1)
        let accept = app.buttons["Accept"].firstMatch
        XCTAssertTrue(accept.waitForExistence(timeout: 90), "\(name)'s request")
        accept.click()
        let keep = app.buttons["Keep"].firstMatch
        for _ in 0..<60 where !keep.exists { sleep(2) }
        if keep.exists { keep.click(); sleep(1) }
        let close = app.buttons["Close"].firstMatch
        if close.exists { close.click(); sleep(1) }
        dumpAll(app, "paired-\(name)")
        XCTAssertTrue(app.buttons["Rename…"].firstMatch.waitForExistence(timeout: 10), "\(name) listed with Rename…")
    }

    @MainActor
    private func shot(_ name: String) {
        let s = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        s.name = name
        s.lifetime = .keepAlways
        add(s)
    }

    @MainActor
    func testRenameAndRemoveWifiPeers() throws {
        let app = launch(["LGK_DEBUG_PRO": "1"])
        createVault(app)
        app.buttons["Sync & devices"].firstMatch.click(); sleep(2)
        let on = app.buttons["Turn on Wi-Fi sync"].firstMatch
        if on.waitForExistence(timeout: 5) { on.click(); sleep(3) }
        answerPasswordPrompt(app, timeout: 2)

        // 1. Kitchen PC joins; Rename… "Office" (65 characters refused first); Remove…, "Yes, I still have it".
        pairJoiner(app, name: "Kitchen PC")
        app.buttons["Rename…"].firstMatch.click(); sleep(1)
        let field = app.textFields["sync.renameDevice.field"].firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 5), "rename field")
        field.click(); field.typeText(String(repeating: "A", count: 65))
        app.buttons["Save"].firstMatch.click(); sleep(1)
        print("MAC-RM long-refused=\(any(app, containing: "64").exists)")
        XCTAssertTrue(any(app, containing: "64").exists, "65 characters refused")
        field.click(); field.typeKey("a", modifierFlags: .command); field.typeText("Office")
        app.buttons["Save"].firstMatch.click(); sleep(2)
        print("MAC-RM nickname-listed=\(any(app, containing: "Office").exists)")
        XCTAssertTrue(any(app, containing: "Office").exists, "nickname listed")
        shot("renamed")
        app.buttons["Remove…"].firstMatch.click(); sleep(2)
        let q = any(app, containing: "Do you still have Office")
        print("MAC-RM question=\(q.exists ? q.label : "missing")")
        XCTAssertTrue(q.exists, "question names the nickname")
        shot("question")
        app.buttons["Yes, I still have it"].firstMatch.click(); sleep(2)
        dumpAll(app, "keep-confirm")
        shot("keep-confirm")
        app.buttons["Remove"].firstMatch.click(); sleep(3)
        dumpAll(app, "after-keep")
        XCTAssertFalse(app.buttons["Rename…"].firstMatch.exists, "no paired device left")
        XCTAssertTrue(any(app, containing: "Office · Device").exists, "the removal message names the nickname")

        // 2. Hall PC joins; Remove…, "No, it's lost or stolen": no password in a Wi-Fi-only group, then the checklist.
        pairJoiner(app, name: "Hall PC")
        app.buttons["Remove…"].firstMatch.click(); sleep(2)
        app.buttons["No, it's lost or stolen"].firstMatch.click(); sleep(2)
        shot("lost-confirm")
        app.buttons["Remove"].firstMatch.click(); sleep(3)
        let checklist = any(app, containing: "I lost a device")
        print("MAC-RM checklist=\(checklist.exists)")
        dumpAll(app, "lost-checklist")
        shot("lost-checklist")
        XCTAssertTrue(checklist.exists, "lost checklist")
        print("MAC-RM done")
        sleep(25)   // the watcher syncs both peers and records what they see
    }
}
