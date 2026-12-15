import XCTest

// PENDING.md checks, 2026-11-20 run (see the class below).

/// PENDING iPad checks on the simulator (iPad Pro 13-inch), with demo data and Pro. Needs the Face ID loop (a match
/// every 2 s, a no-match while `$LGK_SHOTS/nomatch.flag` exists, the pasteboard mirrored to `$LGK_SHOTS/pb.txt`).
/// Run with `TEST_RUNNER_LGK_FACEID_LOOP=1 TEST_RUNNER_LGK_SHOTS=<dir>`.
final class PendingPadUITests: XCTestCase {
    private var shots: String { ProcessInfo.processInfo.environment["LGK_SHOTS"] ?? NSTemporaryDirectory() }

    override func setUpWithError() throws {
        continueAfterFailure = true
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LGK_FACEID_LOOP"] == "1", "needs the Face ID loop")
        try XCTSkipUnless(UIDevice.current.userInterfaceIdiom == .pad, "iPad only")
        faceID(match: true)
    }

    override func tearDown() { faceID(match: true) }

    // MARK: - Helpers

    @MainActor private func shot(_ name: String) {
        let a = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        a.name = name; a.lifetime = .keepAlways
        add(a)
        try? XCUIScreen.main.screenshot().pngRepresentation.write(to: URL(fileURLWithPath: "\(shots)/\(name).png"))
    }

    @MainActor private func dump(_ app: XCUIApplication, _ tag: String) {
        try? app.debugDescription.write(toFile: "\(shots)/\(tag).txt", atomically: true, encoding: .utf8)
    }

    private func faceID(match: Bool) {
        let flag = URL(fileURLWithPath: shots).appendingPathComponent("nomatch.flag")
        if match { try? FileManager.default.removeItem(at: flag) } else { try? Data().write(to: flag) }
    }

    /// Launches and waits for the vault ("All items" in the sidebar or list title).
    @MainActor private func launch(_ args: [String] = ["-LGKDemoData", "YES"], orientation: UIDeviceOrientation = .landscapeLeft) -> XCUIApplication {
        XCUIDevice.shared.orientation = orientation
        let app = XCUIApplication()
        app.launchArguments += args
        app.launchEnvironment["LGK_DEBUG_PRO"] = "1"
        app.launch()
        if app.buttons["Skip setup"].waitForExistence(timeout: 30) { app.buttons["Skip setup"].tap(); sleep(1) }
        if app.buttons["Continue"].waitForExistence(timeout: 3) { app.buttons["Continue"].tap(); sleep(1) }
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let allItems = app.staticTexts.matching(NSPredicate(format: "label IN {'All items', 'Alle Einträge'}")).firstMatch
        for _ in 0..<12 where !allItems.waitForExistence(timeout: 10) {
            let alert = springboard.alerts.firstMatch
            if alert.exists, alert.label.contains("Apple Account") || alert.staticTexts["Sign in to Apple Account"].exists {
                alert.buttons["Cancel"].tap(); sleep(2)
            }
            if app.buttons["Unlock with Face ID"].exists { app.buttons["Unlock with Face ID"].tap() }
            else if app.buttons["Unlock"].exists && !app.secureTextFields["Master password"].exists { app.buttons["Unlock"].tap() }
        }
        XCTAssertTrue(allItems.waitForExistence(timeout: 60), "vault open")
        sleep(2)
        fillScreen(app)
        return app
    }

    @MainActor private func any(_ app: XCUIApplication, _ label: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", label)).firstMatch
    }

    @MainActor private func toggle(_ app: XCUIApplication, _ label: String, on: Bool) {
        let s = app.switches.matching(NSPredicate(format: "label BEGINSWITH %@", label)).firstMatch
        guard s.waitForExistence(timeout: 5) else { XCTFail("no switch \(label)"); return }
        for attempt in 0..<4 where (s.value as? String == "1") != on {
            let inner = s.switches.firstMatch
            if attempt % 2 == 1, inner.exists { inner.tap() } else {
                s.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
            }
            for _ in 0..<8 where (s.value as? String == "1") != on { sleep(1) }
        }
        XCTAssertEqual(s.value as? String == "1", on, "switch \(label)")
    }

    @MainActor private func sidebar(_ app: XCUIApplication, _ name: String) {
        let row = app.staticTexts.matching(NSPredicate(format: "label == %@", name)).firstMatch
        if !row.waitForExistence(timeout: 3), app.buttons["Show Sidebar"].exists { app.buttons["Show Sidebar"].firstMatch.tap(); sleep(2) }
        XCTAssertTrue(row.waitForExistence(timeout: 5), "sidebar \(name)")
        row.tap(); sleep(2)
    }

    /// Opens a login through the list's search.
    @MainActor private func openLogin(_ app: XCUIApplication, _ site: String, _ user: String) {
        let search = app.searchFields.firstMatch
        XCTAssertTrue(search.waitForExistence(timeout: 5), "search field")
        search.tap(); search.typeText(site); sleep(2)
        let row = app.descendants(matching: .any)
            .matching(NSPredicate(format: "label CONTAINS %@ AND label CONTAINS %@", site, user)).firstMatch
        XCTAssertTrue(row.waitForExistence(timeout: 5), "row \(site)")
        row.tap(); sleep(2)
        hideKeyboard(app)
    }

    @MainActor private func hideKeyboard(_ app: XCUIApplication) {
        // iPadOS's one-time "Quickly Change Keyboards" tip covers the lower half of the window.
        if app.staticTexts["Quickly Change Keyboards"].exists { app.buttons["Continue"].firstMatch.tap(); sleep(1) }
        if app.keyboards.firstMatch.exists { app.typeKey(XCUIKeyboardKey.escape, modifierFlags: []); sleep(1) }
        if app.keyboards.firstMatch.exists {
            let hide = app.keyboards.buttons["Hide keyboard"].firstMatch
            if hide.exists { hide.tap(); sleep(1) }
        }
    }

    /// Scrolls the detail column (the right part of the window) up.
    @MainActor private func scrollDetail(_ app: XCUIApplication) {
        hideKeyboard(app)
        let w = app.windows.firstMatch
        w.coordinate(withNormalizedOffset: CGVector(dx: 0.75, dy: 0.8))
            .press(forDuration: 0.05, thenDragTo: w.coordinate(withNormalizedOffset: CGVector(dx: 0.75, dy: 0.35)))
        sleep(1)
    }

    @MainActor private func clearSearch(_ app: XCUIApplication) {
        let cancel = app.buttons["Cancel"].firstMatch
        if cancel.exists { cancel.tap(); sleep(1) }
        let clear = app.searchFields.firstMatch.buttons["Clear text"]
        if clear.exists { clear.tap(); sleep(1) }
    }

    @MainActor private func awaitFaceID(timeout: TimeInterval = 40) {
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        sleep(2)
        let start = Date()
        while Date().timeIntervalSince(start) < timeout,
              springboard.staticTexts["Face ID"].exists || springboard.otherElements["Face ID"].exists { sleep(1) }
        sleep(1)
    }

    @MainActor private func cancelSystemSheet(_ app: XCUIApplication) {
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        for host in [springboard, app] where host.buttons["Cancel"].firstMatch.exists {
            host.buttons["Cancel"].firstMatch.tap(); sleep(2); return
        }
    }

    /// Item › Access rules (pushed in the detail column): sets or clears "Confirm it's me", then Save.
    @MainActor private func setConfirm(_ app: XCUIApplication, on: Bool) {
        let link = app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH 'Access rules'")).firstMatch
        shot("pad-detail-before-rules"); dump(app, "pad-detail-before-rules")
        for _ in 0..<8 where !(link.exists && link.isHittable) { scrollDetail(app) }
        shot("pad-detail-scrolled"); dump(app, "pad-detail-scrolled")
        XCTAssertTrue(link.exists, "Access rules link"); link.tap(); sleep(2)
        XCTAssertTrue(app.navigationBars["Access rules"].waitForExistence(timeout: 5), "Access rules screen")
        toggle(app, "Confirm it's me", on: on)
        shot("pad-rules-\(on)")
        app.navigationBars["Access rules"].buttons["Save"].tap()
        awaitFaceID()
        if app.navigationBars["Access rules"].exists { cancelSystemSheet(app) }
    }

    private func pasteboardText() -> String? { try? String(contentsOfFile: "\(shots)/pb.txt", encoding: .utf8) }

    // MARK: - Check 1: the Codes row asks before copying a masked code

    @MainActor
    func testPadCodesRowTapAsksBeforeCopy() throws {
        let app = launch()
        openLogin(app, "proton.me", "alex.demo")
        setConfirm(app, on: true)
        clearSearch(app)
        sidebar(app, "All items")
        let tile = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'proton.me' AND label CONTAINS '••'")).firstMatch
        XCTAssertTrue(tile.waitForExistence(timeout: 8), "masked proton tile")
        shot("pad-codes-row"); dump(app, "pad-codes-row")
        let first = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'github.com, '")).firstMatch
        for _ in 0..<3 where !tile.isHittable { first.swipeLeft(); sleep(1) }
        try? "before".write(toFile: "\(shots)/pb-marker.txt", atomically: true, encoding: .utf8)
        // Seed the pasteboard with a marker that is not a code, so a code left by an earlier run cannot pass below.
        let marker = "lgk-pb-marker-\(Int(Date().timeIntervalSince1970))"
        UIPasteboard.general.string = marker
        let seeded = Date()
        while pasteboardText()?.trimmingCharacters(in: .whitespacesAndNewlines) != marker && Date().timeIntervalSince(seeded) < 10 {
            usleep(500_000)
        }
        let before = pasteboardText()
        XCTAssertEqual(before?.trimmingCharacters(in: .whitespacesAndNewlines), marker, "the pb.txt mirror shows the seeded marker")
        faceID(match: false); sleep(3)
        tile.tap(); sleep(8); shot("pad-tile-nomatch"); cancelSystemSheet(app); sleep(4)
        let afterDecline = pasteboardText()
        print("PB-before=\(before ?? "nil") PB-afterDecline=\(afterDecline ?? "nil")")
        XCTAssertEqual(afterDecline, before, "a declined check copies nothing")
        XCTAssertFalse((afterDecline ?? "").range(of: "^[0-9]{6}$", options: .regularExpression) != nil && afterDecline != before)
        faceID(match: true); sleep(2)
        tile.tap(); awaitFaceID(); sleep(3); shot("pad-tile-match")
        let start = Date(); var copied = ""
        while Date().timeIntervalSince(start) < 15 {
            copied = pasteboardText() ?? ""
            if copied.range(of: "^[0-9]{6}$", options: .regularExpression) != nil && copied != before { break }
            usleep(500_000)
        }
        print("PB-afterMatch=\(copied)")
        XCTAssertNotNil(copied.range(of: "^[0-9]{6}$", options: .regularExpression), "a match copies a 6-digit code")
        XCTAssertNotEqual(copied, before, "the code replaced the seeded marker")
        // Put the rule back.
        openLogin(app, "proton.me", "alex.demo")
        setConfirm(app, on: false)
    }

    // MARK: - Checks 2 and 3: portrait sheets, the detail's widget/Watch line

    @MainActor private func frames(_ app: XCUIApplication, _ tag: String) {
        let win = app.windows.firstMatch.frame
        let sheets = app.otherElements.matching(NSPredicate(format: "identifier CONTAINS[c] 'sheet' OR identifier CONTAINS[c] 'PopoverDismissRegion'"))
        print("FRAMES-\(tag) window=\(win) navbars=\(app.navigationBars.allElementsBoundByIndex.map { "\($0.identifier):\($0.frame)" }) sheets=\(sheets.allElementsBoundByIndex.map { "\($0.identifier):\($0.frame)" })")
    }

    @MainActor
    func testPadPortraitSheetsAndWidgetLine() throws {
        let app = launch(orientation: .portrait)
        shot("pad-portrait-start"); dump(app, "pad-portrait-start")
        // Check 3: the detail screen's pin line.
        openLogin(app, "github.com", "alex@example.com")
        let pin = app.buttons.matching(NSPredicate(format: "label CONTAINS 'widgets'")).firstMatch
        for _ in 0..<5 where !pin.isHittable { scrollDetail(app) }
        print("PINLINE=\(pin.exists ? pin.label : "missing")")
        shot("pad-detail-pinline"); dump(app, "pad-detail")
        // Access rules (pushed page).
        let link = app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH 'Access rules'")).firstMatch
        for _ in 0..<8 where !(link.exists && link.isHittable) { scrollDetail(app) }
        if link.exists {
            link.tap(); sleep(2); shot("pad-portrait-access-rules"); dump(app, "pad-portrait-access-rules"); frames(app, "rules")
            let back = app.navigationBars["Access rules"].buttons.element(boundBy: 0)
            if back.exists { back.tap(); sleep(1) }
        } else { XCTFail("Access rules link") }
        // New login editor.
        let newItem = app.navigationBars.buttons["New item"].firstMatch
        shot("pad-portrait-before-new"); dump(app, "pad-portrait-before-new")
        XCTAssertTrue(newItem.waitForExistence(timeout: 5), "New item button")
        newItem.tap(); sleep(1)
        shot("pad-portrait-new-menu"); dump(app, "pad-portrait-new-menu")
        let login = app.buttons.matching(NSPredicate(format: "label IN %@", ["Browser", "Login", "Website login"])).firstMatch
        XCTAssertTrue(login.waitForExistence(timeout: 3), "Login in the menu")
        login.tap(); sleep(2)
        shot("pad-portrait-new-login"); dump(app, "pad-portrait-new-login"); frames(app, "editor")
        let gen = app.buttons["Generate password"].firstMatch
        XCTAssertTrue(gen.waitForExistence(timeout: 3), "Generate password")
        gen.tap(); sleep(2)
        shot("pad-portrait-generator"); dump(app, "pad-portrait-generator"); frames(app, "generator")
    }

    /// The simulator runs apps in windows (iPadOS windowing): try the window's ••• controls to fill the screen.
    @MainActor private func fillScreen(_ app: XCUIApplication) {
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let win = app.windows.firstMatch.frame
        if app.windows.firstMatch.frame.height >= springboard.frame.height - 1 { return }
        print("WINDOW-before=\(win) screen=\(springboard.frame)")
        app.coordinate(withNormalizedOffset: .zero).withOffset(CGVector(dx: win.minX + 30, dy: win.minY + 20)).tap()
        sleep(2); shot("pad-window-controls")
        try? springboard.debugDescription.write(toFile: "\(shots)/pad-window-controls-sb.txt", atomically: true, encoding: .utf8)
        dump(app, "pad-window-controls-app")
        for host in [springboard, app] {
            let b = host.buttons.matching(NSPredicate(format: "label IN %@", ["Zoom", "Full Screen", "Fill"])).firstMatch
            if b.exists { print("WINDOW-tap \(b.label)"); b.tap(); sleep(3); break }
        }
        print("WINDOW-after=\(app.windows.firstMatch.frame)")
        shot("pad-window-after")
    }

    // MARK: - Check 5: Sync screen

    @MainActor
    func testPadSyncScreen() throws {
        let app = launch()
        sidebar(app, "Sync")
        shot("pad-sync"); dump(app, "pad-sync")
        let stop = app.buttons["sync-stop-syncing"]
        print("SYNC joined-stop=\(stop.exists) paired=\(any(app, "Paired with").exists) details=\(app.buttons["Details"].exists)")
        if !stop.exists {
            // Host Wi-Fi sync makes this iPad a sync group of its own.
            let host = app.switches.matching(NSPredicate(format: "label BEGINSWITH 'Host Wi-Fi sync'")).firstMatch
            if host.waitForExistence(timeout: 3) {
                toggle(app, "Host Wi-Fi sync", on: true); sleep(3)
                shot("pad-sync-host"); dump(app, "pad-sync-host")
                let qr = app.buttons["Show QR code…"].firstMatch
                if qr.exists { qr.tap(); sleep(4); shot("pad-sync-qr"); dump(app, "pad-sync-qr")
                    let done = app.buttons.matching(NSPredicate(format: "label IN %@", ["Done", "Close", "Cancel"])).firstMatch
                    if done.exists { done.tap() } else { app.swipeDown() }
                    sleep(2) }
                shot("pad-sync-after-qr"); dump(app, "pad-sync-after-qr")
            }
        }
        guard stop.waitForExistence(timeout: 3) else {
            throw XCTSkip("no Stop syncing button: the iPad is not joined, so Stop syncing and Reset were not checked")
        }
        for _ in 0..<5 where !stop.isHittable { app.swipeUp(velocity: .slow) }
        print("SYNC stop label=\(stop.label)")
        stop.tap(); sleep(2); shot("pad-sync-stop-ask"); dump(app, "pad-sync-stop-ask")
        let alert = app.alerts.firstMatch
        XCTAssertTrue(alert.waitForExistence(timeout: 3), "Stop syncing asks")
        print("SYNC stop alert=\(alert.label) buttons=\(alert.buttons.allElementsBoundByIndex.map(\.label))")
        alert.buttons["Cancel"].tap(); sleep(2)
        XCTAssertFalse(app.alerts.firstMatch.exists, "one question, Cancel closes it")
        let adv = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Advanced'")).firstMatch
        for _ in 0..<5 where !adv.isHittable { app.swipeUp(velocity: .slow) }
        XCTAssertTrue(adv.exists, "Advanced"); adv.tap(); sleep(1)
        let reset = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Reset sync on this'")).firstMatch
        XCTAssertTrue(reset.waitForExistence(timeout: 3), "Reset under Advanced")
        print("SYNC reset label=\(reset.label)")
        reset.tap(); sleep(2); shot("pad-sync-reset1")
        let a1 = app.alerts.firstMatch
        XCTAssertTrue(a1.waitForExistence(timeout: 3), "first reset question")
        print("SYNC reset1 alert=\(a1.label) buttons=\(a1.buttons.allElementsBoundByIndex.map(\.label))")
        a1.buttons["Continue"].tap(); sleep(2); shot("pad-sync-reset2")
        let a2 = app.alerts.firstMatch
        XCTAssertTrue(a2.waitForExistence(timeout: 5), "second reset question")
        shot("pad-sync-reset2b")
        print("SYNC reset2 alert=\(a2.label) buttons=\(a2.buttons.allElementsBoundByIndex.map(\.label))")
        a2.buttons["Cancel"].tap(); sleep(2)
        XCTAssertTrue(stop.exists, "still joined after Cancel")
        // Turn hosting back off.
        let host = app.switches.matching(NSPredicate(format: "label BEGINSWITH 'Host Wi-Fi sync'")).firstMatch
        if host.exists { for _ in 0..<5 where !host.isHittable { app.swipeDown(velocity: .slow) }; toggle(app, "Host Wi-Fi sync", on: false) }
        shot("pad-sync-end"); dump(app, "pad-sync-end")
    }

    // MARK: - Check 4: an empty vault (run after uninstalling the app and installing the build again)

    @MainActor
    func testPadEmptyVaultPCCard() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LGK_EMPTY"] == "1", "needs a fresh install")
        XCUIDevice.shared.orientation = .landscapeLeft
        let app = XCUIApplication()
        app.launchArguments += ["-LGKSkipMasterPassword", "YES"]
        app.launchEnvironment["LGK_DEBUG_PRO"] = "1"
        app.launch()
        for _ in 0..<8 {
            if app.buttons["onboarding-skip"].waitForExistence(timeout: 5) { shot("pad-empty-setup"); app.buttons["onboarding-skip"].tap(); sleep(1) }
            else if app.buttons["Skip setup"].exists { app.buttons["Skip setup"].tap(); sleep(1) }
            else if app.buttons["Continue"].exists { app.buttons["Continue"].tap(); sleep(1) }
            else if app.buttons["Unlock with Face ID"].exists { app.buttons["Unlock with Face ID"].tap(); sleep(3) }
            else { break }
        }
        sleep(3); fillScreen(app); shot("pad-empty-start"); dump(app, "pad-empty-start")
        let card = app.staticTexts["Already use LocalGateKeys on your PC?"].firstMatch
        XCTAssertTrue(card.waitForExistence(timeout: 30), "PC card")
        let connect = app.buttons["Connect to my PC"].firstMatch
        XCTAssertTrue(connect.exists, "Connect to my PC")
        connect.tap(); sleep(3)
        shot("pad-empty-after-connect"); dump(app, "pad-empty-after-connect")
        let selectedSync = app.descendants(matching: .any).matching(NSPredicate(format: "label == 'Sync' AND selected == true")).firstMatch
        print("EMPTY sync selected=\(selectedSync.exists) scanQR=\(app.buttons["Scan QR code"].exists)")
        XCTAssertTrue(selectedSync.exists, "sidebar on Sync")
        XCTAssertTrue(app.buttons["Scan QR code"].exists, "Sync screen in the detail column")
    }

    // MARK: - Check 7: a Touch ID iPad (run on an iPad mini simulator with a Touch ID match loop, `LGK_TOUCHID=1`)

    @MainActor
    func testPadTouchIDWording() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LGK_TOUCHID"] == "1", "Touch ID iPad only")
        let app = XCUIApplication()
        app.launchArguments += ["-LGKDemoData", "YES", "-LGKScreen", "settings"]
        app.launchEnvironment["LGK_DEBUG_PRO"] = "1"
        app.launch()
        sleep(4); shot("touch-lock"); dump(app, "touch-lock")
        let unlock = app.buttons["Unlock"].firstMatch
        print("TOUCH lock labels=\(app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'Touch ID' OR label CONTAINS 'Face ID'")).allElementsBoundByIndex.map(\.label))")
        for _ in 0..<6 where unlock.exists && !app.staticTexts["Settings"].exists { unlock.tap(); sleep(6) }
        sleep(3); fillScreen(app); shot("touch-settings"); dump(app, "touch-settings")
        let lock = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Lock & security'")).firstMatch
        if lock.waitForExistence(timeout: 5) { lock.tap(); sleep(3) }
        shot("touch-lock-security"); dump(app, "touch-lock-security")
        let touch = app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'Touch ID'")).allElementsBoundByIndex.map(\.label)
        let face = app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'Face ID'")).allElementsBoundByIndex.map(\.label)
        print("TOUCH settings touch=\(touch) face=\(face)")
        XCTAssertFalse(touch.isEmpty, "Settings names Touch ID")
        XCTAssertTrue(face.isEmpty, "Settings names no Face ID")
    }

    // MARK: - Touch ID iPad, continued: lockout and the AutoFill texts (iPad mini, `LGK_TOUCHID=1`, master password set)

    /// The Touch ID loop reads `$LGK_SHOTS/nomatch.flag` like the Face ID one. Five no-matches lock Touch ID out.
    @MainActor
    func testPadTouchIDLockoutAndAutoFill() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LGK_TOUCHID"] == "1", "Touch ID iPad only")
        let app = XCUIApplication()
        app.launchArguments += ["-LGKScreen", "settings"]
        app.launchEnvironment["LGK_DEBUG_PRO"] = "1"
        app.launch()
        sleep(4); shot("touch-mp-lock"); dump(app, "touch-mp-lock")
        // AutoFill page first, while Touch ID still works.
        if let pw = ProcessInfo.processInfo.environment["LGK_MP"] {
            let field = app.secureTextFields.firstMatch
            if field.waitForExistence(timeout: 5) { field.tap(); field.typeText(pw); app.buttons["Unlock"].firstMatch.tap(); sleep(6) }
        }
        fillScreen(app); shot("touch-mp-settings"); dump(app, "touch-mp-settings")
        let af = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'AutoFill'")).firstMatch
        for _ in 0..<6 where !(af.exists && af.isHittable) { app.swipeUp(velocity: .slow) }
        if af.exists { af.tap(); sleep(3) }
        for i in 0..<4 { shot("touch-autofill-\(i)"); dump(app, "touch-autofill-\(i)"); app.swipeUp(velocity: .slow) }
        let labels = app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'Touch ID' OR label CONTAINS 'Face ID'")).allElementsBoundByIndex.map(\.label)
        print("TOUCH autofill=\(labels)")
        // Lockout: lock, then five no-matches.
        app.terminate()
        faceID(match: false); sleep(2)
        app.launchArguments = []
        app.launch(); sleep(4)
        let sb = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let locked = app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'locked after too many'")).firstMatch
        for round in 0..<14 where !locked.exists {
            let b = app.buttons.matching(NSPredicate(format: "label CONTAINS 'Touch ID' OR label == 'Unlock'")).firstMatch
            if b.exists { b.tap() }
            sleep(5)
            // Each prompt takes several tries: Try Again until Touch ID gives up.
            for _ in 0..<4 {
                let again = sb.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Try' AND label CONTAINS 'Again'")).firstMatch
                if again.exists { again.tap(); sleep(4) } else { break }
            }
            shot("touch-lockout-\(round)")
            let cancel = sb.buttons["Cancel"].firstMatch
            if cancel.exists { cancel.tap(); sleep(2) }
        }
        shot("touch-lockout"); dump(app, "touch-lockout")
        print("TOUCH lockout=\(locked.exists ? locked.label : "missing")")
        faceID(match: true)
        XCTAssertTrue(locked.exists, "five no-matches lock Touch ID out")
    }

    // MARK: - Sync with a paired peer (`scripts/android_live_peer.py` on 127.0.0.1; its pairing code in `$LGK_SHOTS/pair.txt`)

    @MainActor
    func testPadSyncPairedPeer() throws {
        let codeFile = "\(shots)/pair.txt"
        // The helper on the Mac writes a fresh code (valid 120 s) when asked and accepts the request.
        try? FileManager.default.removeItem(atPath: codeFile)
        try? Data().write(to: URL(fileURLWithPath: "\(shots)/need-pair.flag"))
        let app = launch()
        sidebar(app, "Sync")
        if !any(app, "Paired with").exists {
            var code: String?
            for _ in 0..<60 where code == nil { sleep(1); code = try? String(contentsOfFile: codeFile, encoding: .utf8) }
            let paste = app.buttons["Paste code text"].firstMatch
            XCTAssertTrue(paste.waitForExistence(timeout: 5), "Paste code text")
            paste.tap(); sleep(2)
            // Pasted, not typed: typing ~900 characters takes minutes and the code expires.
            UIPasteboard.general.string = try XCTUnwrap(code, "pair.txt").trimmingCharacters(in: .whitespacesAndNewlines)
            let field = app.textFields.firstMatch
            field.tap(); sleep(1); field.tap(); sleep(1)
            let pasteItem = app.menuItems["Paste"].firstMatch
            if pasteItem.waitForExistence(timeout: 3) { pasteItem.tap() } else { field.typeText(UIPasteboard.general.string ?? "") }
            sleep(2)
            let allow = XCUIApplication(bundleIdentifier: "com.apple.springboard").buttons["Allow Paste"]
            if allow.waitForExistence(timeout: 2) { allow.tap(); sleep(1) }
            shot("pad-peer-paste")
            app.buttons["Join"].firstMatch.tap()
            for _ in 0..<40 where !any(app, "Paired with").exists {
                sleep(3); shot("pad-peer-joining"); dump(app, "pad-peer-joining")
                // The idle lock may close the vault while the peer answers: Face ID opens it again.
                if app.buttons["Unlock"].exists && !app.secureTextFields.firstMatch.exists { app.buttons["Unlock"].tap(); sleep(4); sidebar(app, "Sync") }
            }
        }
        shot("pad-peer-sync"); dump(app, "pad-peer-sync")
        let paired = any(app, "Paired with")
        print("PEER paired=\(paired.exists ? paired.label : "missing")")
        XCTAssertTrue(paired.exists, "peer shown by name")
        // Device names (LAN_SYNC_V3.md section 5): the host's own name arrives with the first sync after pairing, so
        // the screen names it, not "Device 26bb8b7d". `LGK_PEER_NAME` is the name the helper peer answers with; with
        // `LGK_PEER_NAME_ABSENT` (an older peer) the short id stays.
        let env = ProcessInfo.processInfo.environment
        if let want = env["LGK_PEER_NAME"], !want.isEmpty {
            var named = any(app, "Paired with \(want)")
            for _ in 0..<20 where !named.exists { sleep(3); named = any(app, "Paired with \(want)") }
            shot("pad-peer-named")
            XCTAssertTrue(named.exists, "peer shown as \(want), got \(paired.label)")
        } else if env["LGK_PEER_NAME_ABSENT"] != nil {
            XCTAssertTrue(any(app, "Paired with Device ").exists, "older peer: the short id, got \(paired.label)")
        }
        let details = app.descendants(matching: .any).matching(NSPredicate(format: "label == 'Details'")).firstMatch
        let ipBefore = app.staticTexts.matching(NSPredicate(format: "label CONTAINS '127.0.0.1'")).firstMatch.exists
        print("PEER ip-before-details=\(ipBefore)")
        XCTAssertFalse(ipBefore, "IP:port hidden until Details")
        if details.exists { details.tap(); sleep(2) }
        let ip = app.staticTexts.matching(NSPredicate(format: "label CONTAINS '127.0.0.1'")).firstMatch
        print("PEER ip-after=\(ip.exists ? ip.label : "missing")")
        XCTAssertTrue(ip.exists, "IP:port under Details")
        shot("pad-peer-details"); dump(app, "pad-peer-details")
    }

    // MARK: - Reduce Transparency / Increase Contrast screenshots (`LGK_TAG` names the shots; settings set outside)

    @MainActor
    func testPadContrastShots() throws {
        let tag = ProcessInfo.processInfo.environment["LGK_TAG"] ?? "contrast"
        for screen in ["vault", "item", "codes", "sync", "settings", "security"] {
            let app = launch(["-LGKDemoData", "YES", "-LGKScreen", screen])
            shot("\(tag)-\(screen)")
            if screen == "vault" {
                let s = app.searchFields.firstMatch
                if s.exists { s.tap(); s.typeText("git"); sleep(2); shot("\(tag)-search"); hideKeyboard(app) }
            }
            app.terminate()
        }
    }

    // MARK: - Languages (`LGK_LANG` = de, ja or pl; `LGK_MP` unlocks a master-password vault, where duress can be set up)

    @MainActor
    func testPadLanguageScreens() throws {
        let lang = try XCTUnwrap(ProcessInfo.processInfo.environment["LGK_LANG"], "LGK_LANG")
        let mp = ProcessInfo.processInfo.environment["LGK_MP"]
        let setUp = ["de": "Einrichten", "ja": "セットアップ", "pl": "Skonfiguruj"][lang] ?? "Set up"
        let lockRow = ["de": "Sperre & Sicherheit", "ja": "ロックとセキュリティ", "pl": "Blokada i bezpieczeństwo"][lang] ?? "Lock & security"
        let duress = ["de": "Zwangspasswort", "ja": "強要時パスワード", "pl": "Hasło przymusu"][lang] ?? "Duress password"
        var leaks: [String] = []
        func scan(_ app: XCUIApplication, _ tag: String) {
            let all = app.descendants(matching: .any).allElementsBoundByIndex.map(\.label)
            leaks += all.filter { $0.contains("%@") || $0.contains("%lld") || $0.contains("%d") || $0.contains("ipad.") }.map { "\(tag): \($0)" }
        }
        func pages(_ app: XCUIApplication, _ tag: String, _ n: Int) {
            for i in 0..<n { shot("lang-\(lang)-\(tag)-\(i)"); dump(app, "lang-\(lang)-\(tag)-\(i)"); scan(app, tag); app.swipeUp(velocity: .slow); sleep(1) }
        }
        for screen in ["sync", "settings"] {
            let app = XCUIApplication()
            app.launchArguments += ["-LGKScreen", screen, "-AppleLanguages", "(\(lang))", "-AppleLocale", lang]
            if mp == nil { app.launchArguments += ["-LGKDemoData", "YES"] }
            app.launchEnvironment["LGK_DEBUG_PRO"] = "1"
            app.launch()
            sleep(6)
            if let mp, app.secureTextFields.firstMatch.waitForExistence(timeout: 5) {
                app.secureTextFields.firstMatch.tap(); app.secureTextFields.firstMatch.typeText(mp + "\n"); sleep(6)
            }
            fillScreen(app)
            pages(app, screen, screen == "sync" ? 3 : 5)
            if screen == "settings" {
                for _ in 0..<6 { app.swipeDown(velocity: .fast) }
                let row = app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", lockRow)).firstMatch
                for _ in 0..<6 where !(row.exists && row.isHittable) { app.swipeUp(velocity: .slow) }
                XCTAssertTrue(row.exists, "Lock & security row"); row.tap(); sleep(3)
                pages(app, "lock", 5)
                let head = app.staticTexts[duress]
                print("LANG \(lang) duress-section=\(head.exists)")
                let b = app.buttons.matching(NSPredicate(format: "label == %@", setUp)).allElementsBoundByIndex.last
                // Scrolled until the duress Set up sits inside the window (it reports hittable while still below it).
                let h = app.windows.firstMatch.frame.maxY
                for _ in 0..<6 where (b?.frame.maxY ?? 0) > h - 60 { app.swipeUp(velocity: .slow); sleep(1) }
                if let b, b.isEnabled, b.isHittable {
                    // A plain tap on the Form row's button did not open the sheet on the mini: tap its centre, retried.
                    for _ in 0..<3 where app.secureTextFields.count == 0 {
                        b.coordinate(withNormalizedOffset: CGVector(dx: 0.2, dy: 0.5)).tap(); sleep(3)
                    }
                    shot("lang-\(lang)-duress"); dump(app, "lang-\(lang)-duress"); scan(app, "duress")
                    // The set-up sheet's own confirmation (its Set up) shows the second step: the hours and the warning.
                    for i in 1...2 { app.swipeUp(velocity: .slow); sleep(1); shot("lang-\(lang)-duress-\(i)"); dump(app, "lang-\(lang)-duress-\(i)"); scan(app, "duress") }
                    let fields = app.secureTextFields.allElementsBoundByIndex.map(\.placeholderValue)
                    print("LANG \(lang) duress-sheet fields=\(fields) navbars=\(app.navigationBars.allElementsBoundByIndex.map(\.identifier))")
                }
                else { print("LANG \(lang) duress Set up not available (enabled=\(b?.isEnabled ?? false))") }
            }
            app.terminate()
        }
        print("LANG \(lang) leaks=\(leaks)")
        XCTAssertTrue(leaks.isEmpty, "format leaks: \(leaks)")
    }

    // MARK: - Widgets on iPad (the iPad's widget gallery lists apps in a sidebar, unlike the iPhone's)

    @MainActor
    func testPadWidgetGallery() throws {
        let sb = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let app = launch(["-LGKDemoData", "YES", "-LGKScreen", "item"])
        let pin = app.buttons["Show in widgets and on Apple Watch"], unpin = app.buttons["Remove from widgets and Apple Watch"]
        for _ in 0..<5 where !(pin.exists || unpin.exists) { scrollDetail(app) }
        if pin.exists { pin.tap(); sleep(1) }
        XCTAssertTrue(unpin.waitForExistence(timeout: 5), "github.com pinned")
        XCUIDevice.shared.press(.home); sleep(2)
        if !sb.staticTexts["github.com"].waitForExistence(timeout: 3) {
            sb.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.6)).press(forDuration: 1.5)
            XCTAssertTrue(sb.buttons["Edit"].waitForExistence(timeout: 5), "edit mode")
            sb.buttons["Edit"].tap(); sleep(1)
            sb.buttons.matching(NSPredicate(format: "label CONTAINS[c] 'Widget'")).firstMatch.tap(); sleep(2)
            let search = sb.searchFields.firstMatch
            XCTAssertTrue(search.waitForExistence(timeout: 5), "gallery")
            search.tap(); search.typeText("LocalGateKeys"); sleep(2)
            shot("pad-widget-gallery"); try? sb.debugDescription.write(toFile: "\(shots)/pad-widget-gallery.txt", atomically: true, encoding: .utf8)
            let entries = sb.descendants(matching: .any).matching(NSPredicate(format: "label == 'LocalGateKeys' AND elementType != %d", XCUIElement.ElementType.searchField.rawValue)).allElementsBoundByIndex.filter(\.isHittable)
            print("WIDGET entries=\(entries.map { "\($0.elementType.rawValue):\($0.frame)" })")
            entries.last?.tap(); sleep(2)
            shot("pad-widget-app"); try? sb.debugDescription.write(toFile: "\(shots)/pad-widget-app.txt", atomically: true, encoding: .utf8)
            XCTAssertTrue(sb.staticTexts["Pinned codes"].waitForExistence(timeout: 5), "Pinned codes offered")
            let desc = sb.staticTexts.matching(NSPredicate(format: "label CONTAINS 'pinned 2FA'")).firstMatch
            print("WIDGET desc=\(desc.exists ? desc.label : "missing")")
            let add = sb.buttons.matching(NSPredicate(format: "label CONTAINS 'Add Widget'")).firstMatch
            XCTAssertTrue(add.waitForExistence(timeout: 3)); add.tap()
            if sb.buttons["Done"].waitForExistence(timeout: 3) { sb.buttons["Done"].tap() }
        }
        XCTAssertTrue(sb.staticTexts["github.com"].waitForExistence(timeout: 10), "widget on the home screen")
        shot("pad-widget-home")
        app.activate(); sleep(3)
        let inApp = app.staticTexts.allElementsBoundByIndex.map(\.label).first { (6...8).contains($0.filter(\.isNumber).count) && $0.allSatisfy { $0.isNumber || $0 == " " } }
        XCUIDevice.shared.press(.home); sleep(1)
        let all = sb.staticTexts.allElementsBoundByIndex.map(\.label)
        let w = all.firstIndex(of: "github.com").flatMap { i in all[(i + 1)...].prefix(4).first { (6...8).contains($0.filter(\.isNumber).count) } }
        print("WIDGET app=\(inApp ?? "nil") widget=\(w ?? "nil")")
        shot("pad-widget-compare")
        let digits = { (s: String?) in s?.filter(\.isNumber) }
        XCTAssertNotNil(digits(inApp), "the app shows the github.com code")
        XCTAssertEqual(digits(w), digits(inApp), "the widget shows the same code as the app")
    }

    /// Touch ID iPad, step 0 on a fresh install: the real first run sets the master password `LGK_MP`.
    @MainActor
    func testPadTouchIDSetMasterPassword() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LGK_TOUCHID"] == "1", "Touch ID iPad only")
        let pw = try XCTUnwrap(ProcessInfo.processInfo.environment["LGK_MP"], "LGK_MP")
        let app = XCUIApplication()
        app.launchEnvironment["LGK_DEBUG_PRO"] = "1"
        app.launch()
        let title = app.navigationBars["Create your master password"]
        for _ in 0..<14 where !title.waitForExistence(timeout: 5) {
            if app.buttons["Skip setup"].exists { app.buttons["Skip setup"].tap() }
            else if app.buttons["onboarding-skip"].exists { app.buttons["onboarding-skip"].tap() }
            else if app.buttons["Continue"].exists { app.buttons["Continue"].tap() }
            else if app.buttons["Use Touch ID"].exists { app.buttons["Use Touch ID"].tap() }
            else if app.buttons["Unlock"].exists { app.buttons["Unlock"].tap() }
            shot("touch-setup-walk"); dump(app, "touch-setup-walk")
        }
        XCTAssertTrue(title.exists, "master password screen")
        let f = app.secureTextFields["Master password"]; f.tap(); f.typeText(pw)
        let c = app.secureTextFields["Confirm master password"]; c.tap(); c.typeText(pw)
        app.buttons["Continue"].tap()
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH '1. '")).firstMatch.waitForExistence(timeout: 90))
        var words: [Int: String] = [:]
        for _ in 0..<12 {
            for t in app.staticTexts.allElementsBoundByIndex {
                let parts = t.label.split(separator: " ")
                if parts.count == 2, parts[0].hasSuffix("."), let n = Int(parts[0].dropLast()) { words[n] = String(parts[1]) }
            }
            if app.buttons["I wrote them down"].exists && app.buttons["I wrote them down"].isHittable { break }
            app.swipeUp(velocity: .slow)
        }
        XCTAssertEqual(words.count, 24)
        app.buttons["I wrote them down"].tap(); sleep(1)
        for t in app.textFields.allElementsBoundByIndex {
            let name = t.placeholderValue?.hasPrefix("Word ") == true ? t.placeholderValue! : t.label
            guard name.hasPrefix("Word "), let n = Int(name.dropFirst(5)), let w = words[n] else { continue }
            t.tap(); t.typeText(w)
        }
        XCTAssertTrue(app.secureTextFields["Master password"].waitForExistence(timeout: 60), "locked with the master password")
        shot("touch-setup-done"); dump(app, "touch-setup-done")
    }

    // MARK: - Wi-Fi hosting wording on iPad (`LGK_LANG` optional)

    @MainActor
    func testPadHostWording() throws {
        let lang = ProcessInfo.processInfo.environment["LGK_LANG"] ?? "en"
        let toggleLabel = ["de": "WLAN-Synchronisierung auf diesem iPad hosten"][lang] ?? "Host Wi-Fi sync on this iPad"
        let listens = ["de": "Dieses iPad lauscht auf"][lang] ?? "This iPad listens on"
        var args = ["-LGKDemoData", "YES", "-LGKScreen", "sync"]
        if lang != "en" { args += ["-AppleLanguages", "(\(lang))", "-AppleLocale", lang] }
        let app = launch(args)
        let host = app.switches.matching(NSPredicate(format: "label BEGINSWITH %@", toggleLabel)).firstMatch
        if !host.waitForExistence(timeout: 5) { sidebar(app, "Sync") }
        fillScreen(app)
        shot("host-\(lang)-off"); dump(app, "host-\(lang)-off")
        toggle(app, toggleLabel, on: true); sleep(4)
        shot("host-\(lang)-on"); dump(app, "host-\(lang)-on")
        let all = app.descendants(matching: .any).allElementsBoundByIndex.map(\.label)
        let phone = all.filter { $0.range(of: "this phone|diesem Telefon|dieses Telefon", options: [.regularExpression, .caseInsensitive]) != nil }
        let line = all.first { $0.contains(listens) }
        print("HOST \(lang) listens=\(line ?? "missing") phone=\(phone)")
        XCTAssertNotNil(line, "iPad listens wording")
        XCTAssertTrue(phone.isEmpty, "no phone wording: \(phone)")
        toggle(app, toggleLabel, on: false)
    }

    // MARK: - Safari on iPad: where the extension's button lives (`LGK_SAFARI_URL`, any page the extension can see)

    @MainActor
    func testPadSafariExtensionEntryDump() throws {
        let url = try XCTUnwrap(ProcessInfo.processInfo.environment["LGK_SAFARI_URL"], "LGK_SAFARI_URL")
        let safari = XCUIApplication(bundleIdentifier: "com.apple.mobilesafari")
        XCUIDevice.shared.system.open(URL(string: url)!)
        XCTAssertTrue(safari.wait(for: .runningForeground, timeout: 10)); sleep(5)
        func save(_ tag: String) { shot("safari-\(tag)"); try? safari.debugDescription.write(toFile: "\(shots)/safari-\(tag).txt", atomically: true, encoding: .utf8) }
        save("page")
        // The puzzle button, then LocalGateKeys in it: what Safari shows for an extension without site access.
        let puzzle = safari.buttons.matching(NSPredicate(format: "label == 'Manage Extensions' OR label == 'Puzzle piece extension'")).firstMatch
        if puzzle.waitForExistence(timeout: 5) {
            puzzle.tap(); sleep(2); save("puzzle")
            let item = safari.descendants(matching: .any).matching(NSPredicate(format: "label == 'LocalGateKeys'")).allElementsBoundByIndex.last
            if let item { item.tap(); sleep(3); save("puzzle-lgk") }
            print("SAFARI after LGK tap: \(safari.descendants(matching: .any).allElementsBoundByIndex.map { "\($0.elementType.rawValue):\($0.label)" }.filter { !$0.hasSuffix(":") }.prefix(60))")
            try? XCUIApplication(bundleIdentifier: "com.apple.springboard").debugDescription.write(toFile: "\(shots)/safari-puzzle-lgk-sb.txt", atomically: true, encoding: .utf8)
            return
        }
        let buttons = safari.buttons.allElementsBoundByIndex.filter(\.isHittable).map { "\($0.identifier)|\($0.label)" }
        print("SAFARI buttons=\(buttons)")
        // Every address-bar button other than reload: open it, dump, close.
        for b in safari.buttons.allElementsBoundByIndex where b.isHittable && b.frame.minY < 120 {
            let tag = (b.identifier.isEmpty ? b.label : b.identifier).replacingOccurrences(of: " ", with: "_")
            if ["ReloadButton", "NewTabButton", "TabOverviewButton", "ShareButton", "BackButton", "SidebarButton"].contains(b.identifier) { continue }
            b.tap(); sleep(2); save("btn-\(tag)")
            let ext = safari.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'LocalGateKeys'")).allElementsBoundByIndex.map(\.label)
            print("SAFARI after \(tag): LocalGateKeys entries=\(ext)")
            safari.coordinate(withNormalizedOffset: CGVector(dx: 0.9, dy: 0.9)).tap(); sleep(1)
        }
    }
}
