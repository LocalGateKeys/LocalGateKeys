import XCTest

/// docs/PENDING.md: iPad checks of local nicknames and Remove without password. This iPad hosts Wi-Fi sync; scratch
/// peers from `scripts/android_live_peer.py` join it with the code text this test copies (a watcher on the Mac reads
/// the simulator pasteboard). Needs the Face ID loop: `TEST_RUNNER_LGK_FACEID_LOOP=1 TEST_RUNNER_LGK_SHOTS=<dir>`.
final class PadDeviceRemovalUITests: XCTestCase {
    private var shots: String { ProcessInfo.processInfo.environment["LGK_SHOTS"] ?? NSTemporaryDirectory() }

    override func setUpWithError() throws {
        continueAfterFailure = true
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LGK_FACEID_LOOP"] == "1", "needs the Face ID loop")
        try XCTSkipUnless(UIDevice.current.userInterfaceIdiom == .pad, "iPad only")
    }

    @MainActor private func shot(_ name: String) {
        let a = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        a.name = name; a.lifetime = .keepAlways
        add(a)
        try? XCUIScreen.main.screenshot().pngRepresentation.write(to: URL(fileURLWithPath: "\(shots)/pad-rm-\(name).png"))
    }

    @MainActor private func dump(_ app: XCUIApplication, _ tag: String) {
        try? app.debugDescription.write(toFile: "\(shots)/pad-rm-\(tag).txt", atomically: true, encoding: .utf8)
    }

    @MainActor private func any(_ app: XCUIApplication, containing part: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", part)).firstMatch
    }

    @MainActor private func launch() -> XCUIApplication {
        XCUIDevice.shared.orientation = .landscapeLeft
        let app = XCUIApplication()
        app.launchArguments += ["-LGKSkipMasterPassword", "YES"]
        app.launchEnvironment["LGK_DEBUG_PRO"] = "1"
        app.launch()
        let newVault = app.buttons.matching(NSPredicate(format: "label CONTAINS 'Start a new vault'")).firstMatch
        if newVault.waitForExistence(timeout: 20) { newVault.tap(); sleep(2) }
        for _ in 0..<6 {
            if app.buttons["Skip setup"].exists { app.buttons["Skip setup"].tap(); sleep(1) }
            if app.buttons["Skip"].exists { app.buttons["Skip"].tap(); sleep(1) }
            if app.buttons["Continue"].exists { app.buttons["Continue"].tap(); sleep(1) }
            if app.buttons["Unlock with Face ID"].exists { app.buttons["Unlock with Face ID"].tap(); sleep(2) }
            sleep(1)
        }
        let unlock = app.buttons["Unlock"].firstMatch
        for _ in 0..<30 where unlock.exists {
            if unlock.isEnabled { unlock.tap() }
            sleep(2)
        }
        for _ in 0..<4 {
            if app.buttons["Skip setup"].exists { app.buttons["Skip setup"].tap(); sleep(1) }
            if app.buttons["Skip"].exists { app.buttons["Skip"].tap(); sleep(1) }
            if app.buttons["Continue"].exists { app.buttons["Continue"].tap(); sleep(1) }
            sleep(1)
        }
        return app
    }

    @MainActor private func openSync(_ app: XCUIApplication) {
        shot("before-sync"); dump(app, "before-sync")
        let row = app.staticTexts.matching(NSPredicate(format: "label == 'Sync'")).firstMatch
        if !row.waitForExistence(timeout: 3), app.buttons["Show Sidebar"].exists { app.buttons["Show Sidebar"].firstMatch.tap(); sleep(2) }
        if row.waitForExistence(timeout: 5) { row.tap() } else { app.buttons["Sync"].firstMatch.tap() }
        sleep(2)
    }

    @MainActor private func scrollTo(_ app: XCUIApplication, _ el: XCUIElement) {
        for _ in 0..<8 where !(el.exists && el.isHittable) { app.swipeUp(); sleep(1) }
    }

    /// Show QR code… › Copy code text, then Accept the joiner's request and Keep it.
    @MainActor private func pairJoiner(_ app: XCUIApplication, _ tag: String) {
        let qr = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Show QR code'")).firstMatch
        scrollTo(app, qr)
        XCTAssertTrue(qr.exists, "Show QR code")
        qr.tap(); sleep(2)
        let copy = app.buttons["Copy code text"].firstMatch
        XCTAssertTrue(copy.waitForExistence(timeout: 10), "Copy code text")
        copy.tap(); sleep(1)
        let accept = app.buttons["Accept"].firstMatch
        XCTAssertTrue(accept.waitForExistence(timeout: 90), "\(tag): request")
        accept.tap()
        let keep = app.buttons["Keep"].firstMatch
        if keep.waitForExistence(timeout: 30) { keep.tap(); sleep(1) }
        dump(app, "paired-\(tag)")
    }

    @MainActor
    func testRenameAndRemoveWifiPeersOnIPad() throws {
        let app = launch()
        openSync(app)
        let host = app.switches.matching(NSPredicate(format: "label BEGINSWITH 'Host Wi-Fi sync'")).firstMatch
        scrollTo(app, host)
        if host.exists, host.value as? String != "1" { host.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap(); sleep(3) }
        dump(app, "hosting")

        // 1. Kitchen PC: Rename… "Office" (65 characters refused first), Remove…, "Yes, I still have it".
        pairJoiner(app, "kitchen")
        let rename = app.buttons["Rename…"].firstMatch
        scrollTo(app, rename)
        XCTAssertTrue(rename.exists, "Rename…")
        rename.tap(); sleep(1)
        let field = app.textFields.firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 5), "rename field")
        field.typeText(String(repeating: "A", count: 65))
        app.buttons["Save"].firstMatch.tap(); sleep(1)
        let refused = any(app, containing: "64")
        print("PAD-RM long-refused=\(refused.exists)")
        XCTAssertTrue(refused.exists, "65 characters refused")
        shot("long-refused")
        field.tap(); field.press(forDuration: 1.2)
        if app.menuItems["Select All"].waitForExistence(timeout: 2) { app.menuItems["Select All"].tap() }
        field.typeText("Office")
        app.buttons["Save"].firstMatch.tap(); sleep(2)
        print("PAD-RM nickname-listed=\(any(app, containing: "Office").exists)")
        XCTAssertTrue(any(app, containing: "Office").exists, "nickname listed")
        shot("renamed")
        let remove = app.buttons["Remove…"].firstMatch
        scrollTo(app, remove)
        remove.tap(); sleep(2)
        let q = any(app, containing: "Do you still have Office")
        print("PAD-RM question=\(q.exists)")
        XCTAssertTrue(q.exists, "question names the nickname")
        shot("question")
        app.buttons["Yes, I still have it"].firstMatch.tap(); sleep(2)
        shot("keep-confirm")
        app.buttons["Remove"].firstMatch.tap(); sleep(3)
        dump(app, "after-keep")
        XCTAssertFalse(app.buttons["Rename…"].firstMatch.exists, "no paired device left")
        sleep(20)   // the watcher syncs Kitchen PC

        // 2. Hall PC: Remove…, "No, it's lost or stolen": no password in a Wi-Fi-only group, then the checklist.
        pairJoiner(app, "hall")
        scrollTo(app, remove)
        remove.tap(); sleep(2)
        app.buttons["No, it's lost or stolen"].firstMatch.tap(); sleep(2)
        shot("lost-confirm")
        app.buttons["Remove"].firstMatch.tap(); sleep(3)
        let checklist = any(app, containing: "I lost a device")
        print("PAD-RM checklist=\(checklist.exists)")
        dump(app, "lost-checklist")
        shot("lost-checklist")
        XCTAssertTrue(checklist.exists, "lost checklist")
        sleep(25)
    }
}
