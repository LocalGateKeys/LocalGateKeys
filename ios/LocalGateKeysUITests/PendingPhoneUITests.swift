import XCTest

// PENDING.md checks, 2026-11-20 run (see the class below).

/// PENDING iPhone checks (sections 3, 9a and "iPhone and iPad by hand") on the iPhone 18 Pro simulator. Needs the Face
/// ID loop from the Mac (a match every 2 s, a no-match while `$LGK_SHOTS/nomatch.flag` exists, the pasteboard in
/// `$LGK_SHOTS/pb.txt`). Run with `TEST_RUNNER_LGK_FACEID_LOOP=1 TEST_RUNNER_LGK_SHOTS=<dir>`. Most tests also leave
/// screenshots and accessibility dumps in `$LGK_SHOTS` for a look by eye.
final class PendingPhoneUITests: XCTestCase {
    private var shots: String { ProcessInfo.processInfo.environment["LGK_SHOTS"] ?? NSTemporaryDirectory() }
    private var env: [String: String] { ProcessInfo.processInfo.environment }

    static let masterPassword = "Test-Orbit-Lantern-4821"   // made up for the simulator
    static let newMasterPassword = "Test-Cedar-Harbour-7305"
    static let duressPassword = "Duress-Maple-Quartz-93"

    override func setUpWithError() throws {
        continueAfterFailure = true
        try XCTSkipUnless(env["LGK_FACEID_LOOP"] == "1", "needs the Face ID loop")
        try XCTSkipUnless(UIDevice.current.userInterfaceIdiom == .phone, "iPhone only")
        faceID(match: true)
    }

    override func tearDown() {
        faceID(match: true)
        // The test vault's recovery words must not outlive the run in the screenshots folder.
        try? FileManager.default.removeItem(atPath: "\(shots)/words.txt")
    }

    // MARK: - Helpers (from FeaturePackChecksUITests)

    @MainActor private func shot(_ name: String) {
        let a = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        a.name = name; a.lifetime = .keepAlways
        add(a)
        try? XCUIScreen.main.screenshot().pngRepresentation.write(to: URL(fileURLWithPath: "\(shots)/\(name).png"))
    }

    @MainActor private func dump(_ app: XCUIApplication, _ tag: String) {
        try? app.debugDescription.write(toFile: "\(shots)/\(tag).txt", atomically: true, encoding: .utf8)
    }

    @MainActor private func both(_ app: XCUIApplication, _ tag: String) { shot(tag); dump(app, tag) }

    private func faceID(match: Bool) {
        let flag = URL(fileURLWithPath: shots).appendingPathComponent("nomatch.flag")
        if match { try? FileManager.default.removeItem(at: flag) } else { try? Data().write(to: flag) }
    }

    /// `demo`: the demo vault; `pro`: LGK_DEBUG_PRO=1. Waits for the Vault tab unless `waitVault` is false.
    @MainActor private func launch(_ extra: [String] = [], demo: Bool = true, pro: Bool = true,
                                   waitVault: Bool = true) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments += (demo ? ["-LGKDemoData", "YES"] : ["-LGKSkipMasterPassword", "YES"]) + extra
        app.launchEnvironment["LGK_DEBUG_PRO"] = pro ? "1" : "0"
        app.launch()
        guard waitVault else { return app }
        if app.buttons["Skip setup"].waitForExistence(timeout: 30) { app.buttons["Skip setup"].tap(); sleep(1) }
        if app.buttons["Continue"].waitForExistence(timeout: 3) { app.buttons["Continue"].tap(); sleep(1) }
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        for _ in 0..<12 where !app.tabBars.buttons.element(boundBy: 0).waitForExistence(timeout: 10) {
            let alert = springboard.alerts.firstMatch
            if alert.exists, alert.staticTexts["Sign in to Apple Account"].exists || alert.label.contains("Apple Account") {
                alert.buttons["Cancel"].tap(); sleep(2)
            }
            if app.buttons["Unlock with Face ID"].exists { app.buttons["Unlock with Face ID"].tap() }
            else if app.secureTextFields.firstMatch.exists {
                let f = app.secureTextFields.firstMatch
                f.tap(); f.typeText(Self.masterPassword + "\n"); sleep(8)
            }
        }
        XCTAssertTrue(app.tabBars.buttons.element(boundBy: 0).waitForExistence(timeout: 60), "vault open")
        return app
    }

    @MainActor private func any(_ app: XCUIApplication, _ label: String, exact: Bool = false) -> XCUIElement {
        app.descendants(matching: .any)
            .matching(NSPredicate(format: exact ? "label == %@" : "label BEGINSWITH %@", label)).firstMatch
    }

    @MainActor private func contains(_ app: XCUIApplication, _ text: String, _ t: TimeInterval = 3) -> Bool {
        app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", text)).firstMatch
            .waitForExistence(timeout: t)
    }

    @MainActor @discardableResult
    private func tap(_ app: XCUIApplication, _ label: String, in type: XCUIElement.ElementType? = nil,
                     scrolls: Int = 6, wait: UInt32 = 1, fail: Bool = true) -> Bool {
        func find() -> XCUIElement {
            let q = type.map { app.descendants(matching: $0) } ?? app.descendants(matching: .any)
            let exact = q.matching(NSPredicate(format: "label == %@", label)).firstMatch
            return exact.exists ? exact : q.matching(NSPredicate(format: "label BEGINSWITH %@", label)).firstMatch
        }
        var e = find()
        if !e.waitForExistence(timeout: 3) { e = find() }
        var n = 0
        while (!e.exists || !e.isHittable) && n < scrolls { app.swipeUp(velocity: .slow); n += 1; e = find() }
        guard e.exists else { if fail { XCTFail("no \(label)") }; return false }
        e.tap(); sleep(wait)
        return true
    }

    @MainActor private func toggle(_ app: XCUIApplication, _ label: String, on: Bool, retry: Bool = true) {
        let s = app.switches.matching(NSPredicate(format: "label BEGINSWITH %@", label)).firstMatch
        var n = 0
        while (!s.exists || !s.isHittable) && n < 4 { app.swipeUp(velocity: .slow); n += 1 }
        guard s.exists else { XCTFail("no switch \(label)"); return }
        for attempt in 0..<(retry ? 4 : 1) where (s.value as? String == "1") != on {
            let inner = s.switches.firstMatch
            if attempt % 2 == 1, inner.exists { inner.tap() } else {
                s.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
            }
            for _ in 0..<8 where (s.value as? String == "1") != on { sleep(1) }
        }
        if retry { XCTAssertEqual(s.value as? String == "1", on, "switch \(label)") }
    }

    @MainActor private func openLogin(_ app: XCUIApplication, _ site: String, _ user: String) {
        vaultRoot(app)
        let search = app.searchFields.firstMatch
        if !search.waitForExistence(timeout: 3) { any(app, "Search").tap() }
        search.tap(); search.typeText(site)
        sleep(2)
        let row = app.descendants(matching: .any)
            .matching(NSPredicate(format: "label CONTAINS %@ AND label CONTAINS %@", site, user)).firstMatch
        if row.waitForExistence(timeout: 4) { row.tap() } else {
            app.staticTexts.matching(NSPredicate(format: "label == %@", user)).firstMatch.tap()
        }
        sleep(2)
    }

    @MainActor private func awaitFaceID(timeout: TimeInterval = 40) {
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        sleep(2)
        let start = Date()
        while Date().timeIntervalSince(start) < timeout,
              springboard.staticTexts["Face ID"].exists || springboard.otherElements["Face ID"].exists {
            sleep(1)
        }
        sleep(1)
    }

    @MainActor private func cancelSystemSheet(_ app: XCUIApplication) {
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        for host in [springboard, app] where host.buttons["Cancel"].firstMatch.exists {
            host.buttons["Cancel"].firstMatch.tap(); sleep(2); return
        }
    }

    @MainActor private func vaultRoot(_ app: XCUIApplication) {
        if app.keyboards.firstMatch.exists, app.buttons["Cancel"].exists { app.buttons["Cancel"].tap(); sleep(1) }
        // A page pushed over the tabs (Lock & security from the setup pages) hides the tab bar: go back first.
        for _ in 0..<4 where !app.tabBars.buttons.firstMatch.exists && app.navigationBars.buttons["BackButton"].exists {
            app.navigationBars.buttons["BackButton"].tap(); sleep(1)
        }
        let vaultTab = app.tabBars.buttons.element(boundBy: 0)
        vaultTab.tap(); sleep(1)
        for _ in 0..<3 where vaultTab.exists && !vaultTab.isSelected { vaultTab.tap(); sleep(1) }   // a tap during the back animation is lost
        if app.navigationBars["Search"].buttons["Close"].exists { app.navigationBars["Search"].buttons["Close"].tap(); sleep(1) }
        for _ in 0..<4 where app.navigationBars.buttons["BackButton"].exists {
            app.navigationBars.buttons["BackButton"].tap(); sleep(1)
        }
        if app.buttons["Cancel"].exists { app.buttons["Cancel"].tap(); sleep(1) }
        if app.navigationBars["Search"].buttons["Close"].exists { app.navigationBars["Search"].buttons["Close"].tap(); sleep(1) }
    }

    @MainActor private func settingsTab(_ app: XCUIApplication) {
        app.tabBars.buttons.element(boundBy: app.tabBars.buttons.count - 1).tap(); sleep(1)
        for _ in 0..<4 where app.navigationBars.buttons["BackButton"].exists {
            app.navigationBars.buttons["BackButton"].tap(); sleep(1)
        }
        for _ in 0..<3 { app.swipeDown(velocity: .fast) }
    }

    @MainActor private func settingsPage(_ app: XCUIApplication, _ category: String) {
        settingsTab(app)
        tap(app, category, in: .button)
    }

    /// Screenshots and dumps a scrolling page from top to bottom.
    @MainActor private func scrollShots(_ app: XCUIApplication, _ tag: String, pages: Int = 4) {
        dump(app, "\(tag)-0"); shot("\(tag)-0")
        for i in 1...pages { app.swipeUp(velocity: .slow); sleep(1); shot("\(tag)-\(i)") }
        dump(app, "\(tag)-end")
        for _ in 0...pages { app.swipeDown(velocity: .fast) }
    }

    @MainActor private func allText(_ app: XCUIApplication) -> String {
        app.descendants(matching: .any).allElementsBoundByIndex.map(\.label).joined(separator: "\n")
    }

    // MARK: - Exploration (dumps only)

    @MainActor
    func testA_Explore() throws {
        try XCTSkipUnless(env["LGK_EXPLORE"] == "1")
        let app = launch()
        both(app, "x-vault")
        settingsTab(app); scrollShots(app, "x-settings", pages: 6)
        settingsPage(app, "Lock & security"); scrollShots(app, "x-lock")
        settingsPage(app, "AutoFill"); scrollShots(app, "x-autofill")
        if tap(app, "Set up AutoFill", in: .button, fail: false) {
            shot("x-afsetup-quick"); scrollShots(app, "x-afsetup")
            app.navigationBars.buttons["BackButton"].firstMatch.tap(); sleep(1)
        }
        if tap(app, "Passkey check", in: .button, wait: 3, fail: false) { both(app, "x-passkey") }
        settingsPage(app, "Sync & data"); scrollShots(app, "x-data")
        if tap(app, "Import & Export", in: .button, fail: false) { scrollShots(app, "x-impexp") }
        app.tabBars.buttons["Sync"].tap(); sleep(2); scrollShots(app, "x-sync")
        app.tabBars.buttons["Security"].tap(); sleep(2); scrollShots(app, "x-security")
        openLogin(app, "netflix.com", "family@example.com"); scrollShots(app, "x-detail")
        vaultRoot(app)
        let more = app.buttons["More"].firstMatch
        if more.waitForExistence(timeout: 3) { more.tap(); sleep(1); both(app, "x-more"); app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.15)).tap() }
    }

    @MainActor
    func testB_ExploreEmpty() throws {
        try XCTSkipUnless(env["LGK_EXPLORE"] == "1")
        let app = launch(demo: false, pro: false, waitVault: false)
        sleep(15)
        both(app, "e-start")
        for i in 1...6 { app.swipeUp(velocity: .slow); sleep(1); both(app, "e-start-\(i)") }
    }

    // MARK: - Empty vault, free plan, onboarding, editor errors (run on a fresh install: the runner uninstalls first)

    @MainActor private func newNote(_ app: XCUIApplication, _ title: String) {
        vaultRoot(app)
        app.buttons["New item"].firstMatch.tap(); sleep(2)
        let note = app.buttons.matching(NSPredicate(format: "label == 'Note'")).firstMatch
        guard note.waitForExistence(timeout: 4) else { both(app, "c-newitem-missing"); XCTFail("New item › Note"); return }
        note.tap(); sleep(2)
        let t = app.textFields["Title"].firstMatch
        XCTAssertTrue(t.waitForExistence(timeout: 5), "Title field")
        t.tap(); t.typeText(title)
        app.navigationBars.buttons["Save"].firstMatch.tap(); sleep(3)
        if app.navigationBars.buttons["BackButton"].exists { app.navigationBars.buttons["BackButton"].tap(); sleep(1) }
    }

    @MainActor
    func testC_EmptyVaultFreePlanOnboarding() throws {
        let app = launch(demo: false, pro: false, waitVault: false)
        XCTAssertTrue(app.staticTexts["How do you want to start?"].waitForExistence(timeout: 40), "start page")
        both(app, "c-start")
        let pc = any(app, "I already use LocalGateKeys on my PC")
        XCTAssertTrue(pc.exists, "PC choice")
        XCTAssertTrue(any(app, "Start a new vault").exists, "new vault choice")
        XCTAssertTrue(any(app, "Import from another password manager").exists, "import choice")
        pc.tap(); sleep(3)
        both(app, "c-pc-sync")
        XCTAssertTrue(app.buttons["Scan QR code"].waitForExistence(timeout: 5), "the PC choice opens Sync")
        XCTAssertTrue(app.tabBars.buttons["Sync"].isSelected, "Sync tab selected")
        // The empty vault: the PC card above Import.
        vaultRoot(app); sleep(1)
        both(app, "c-empty-vault")
        let connect = app.buttons["vault-connect-pc"]
        XCTAssertTrue(connect.exists, "PC card on the empty vault")
        let imports = app.buttons.matching(NSPredicate(format: "label CONTAINS 'Import'")).allElementsBoundByIndex
        print("LGK-EMPTY connect.y=\(connect.frame.minY) imports=\(imports.map { "\($0.label)@\($0.frame.minY)" })")
        if let imp = imports.first { XCTAssertLessThan(connect.frame.minY, imp.frame.minY, "PC card above Import") }
        // Free plan in Settings.
        settingsTab(app); both(app, "c-settings-0")
        XCTAssertTrue(contains(app, "Free · 0 of 7 items used"), "Free · 0 of 7 items used")
        // The setup pages from the card: find the master password step and its action.
        vaultRoot(app)
        // The vault's "Finish setting up · n of 5" chip (the old card's `setup-card-open` id is gone).
        let card = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Finish setting up'")).firstMatch
        if card.waitForExistence(timeout: 5) {
            card.tap(); sleep(2); passStartPage(app)
            for i in 0..<6 {
                both(app, "c-onb-\(i)")
                if contains(app, "master password", 1) && app.buttons["onboarding-action"].exists
                    && app.buttons["onboarding-action"].label != "Got it" {
                    print("LGK-ONB step \(i) action=\(app.buttons["onboarding-action"].label)")
                    app.buttons["onboarding-action"].tap(); sleep(3)
                    both(app, "c-onb-action")
                    XCTAssertTrue(app.navigationBars["Lock & security"].waitForExistence(timeout: 5), "opens Lock & security")
                    // The step's action also opens the master password form as a sheet: close it before going back.
                    if app.navigationBars["Master password"].waitForExistence(timeout: 3) {
                        app.navigationBars["Master password"].buttons["Cancel"].tap(); sleep(1)
                    }
                    break
                }
                guard app.buttons["onboarding-skip"].exists else { break }
                app.buttons["onboarding-skip"].tap(); sleep(2)
            }
        } else { both(app, "c-no-card"); XCTFail("no setup card") }
        // Six items: "1 free item left".
        for n in 1...6 { newNote(app, "Note \(n)") }
        vaultRoot(app); for _ in 0..<3 { app.swipeDown(velocity: .fast) }
        both(app, "c-six")
        XCTAssertTrue(app.descendants(matching: .any)["vault-one-free-left"].exists || contains(app, "1 free item left"), "1 free item left")
        print("LGK-ONELEFT \(app.descendants(matching: .any)["vault-one-free-left"].firstMatch.label)")
        settingsTab(app); both(app, "c-settings-6")
        XCTAssertTrue(contains(app, "Free · 6 of 7 items used"), "Free · 6 of 7 items used")
        // Editor: an empty required field and a bad 2FA secret name the field.
        vaultRoot(app)
        app.buttons["New item"].firstMatch.tap(); sleep(2)
        dump(app, "c-newitem")
        let login = app.buttons.matching(NSPredicate(format: "label CONTAINS 'login' OR label CONTAINS 'Login'")).firstMatch
        login.tap(); sleep(2)
        app.navigationBars.buttons["Save"].firstMatch.tap(); sleep(2)
        both(app, "c-editor-empty")
        let user = app.textFields["Website"].firstMatch
        if user.exists { user.tap(); user.typeText("https://example.org") }
        let totp = app.secureTextFields.matching(NSPredicate(format: "label BEGINSWITH '2FA'")).firstMatch.exists
            ? app.secureTextFields.matching(NSPredicate(format: "label BEGINSWITH '2FA'")).firstMatch
            : app.textFields.matching(NSPredicate(format: "label BEGINSWITH '2FA'")).firstMatch
        var n = 0
        while !totp.isHittable && n < 5 { app.swipeUp(velocity: .slow); n += 1 }
        if totp.exists { totp.tap(); totp.typeText("not-a-secret-!!1") } else { XCTFail("2FA field") }
        app.navigationBars.buttons["Save"].firstMatch.tap(); sleep(2)
        both(app, "c-editor-totp")
        for _ in 0..<4 { app.swipeUp(velocity: .slow) }
        both(app, "c-editor-totp2")
    }

    // MARK: - Lock & security, forgot master password (demo vault, Pro; fresh install)

    /// Sets the master password (saving the 24 words to `$LGK_SHOTS/words.txt`), unlocks with it.
    @MainActor private func setUpMasterPassword(_ app: XCUIApplication) {
        settingsPage(app, "Lock & security")
        if app.buttons["Change master password"].waitForExistence(timeout: 5) { return }
        let setUp = app.buttons["Set up master password"]
        XCTAssertTrue(setUp.waitForExistence(timeout: 5), "master password setup button")
        setUp.tap()
        let field = app.secureTextFields["Master password"]
        XCTAssertTrue(field.waitForExistence(timeout: 5), "setup sheet")
        field.tap(); field.typeText(Self.masterPassword)
        app.secureTextFields["Confirm master password"].tap(); app.secureTextFields["Confirm master password"].typeText(Self.masterPassword)
        app.buttons["Continue"].tap()
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH '1. '")).firstMatch
                        .waitForExistence(timeout: 90), "phrase shown")
        var words: [Int: String] = [:]
        for _ in 0..<10 {
            for t in app.staticTexts.allElementsBoundByIndex {
                let parts = t.label.split(separator: " ")
                if parts.count == 2, parts[0].hasSuffix("."), let n = Int(parts[0].dropLast()) { words[n] = String(parts[1]) }
            }
            if app.buttons["I wrote them down"].exists && app.buttons["I wrote them down"].isHittable { break }
            app.swipeUp(velocity: .slow)
        }
        XCTAssertEqual(words.count, 24, "24 words read")
        try? (1...24).compactMap { words[$0] }.joined(separator: " ")
            .write(toFile: "\(shots)/words.txt", atomically: true, encoding: .utf8)
        app.buttons["I wrote them down"].tap(); sleep(1)
        for f in app.textFields.allElementsBoundByIndex where f.placeholderValue?.hasPrefix("Word ") == true || f.label.hasPrefix("Word ") {
            let name = f.placeholderValue?.hasPrefix("Word ") == true ? f.placeholderValue! : f.label
            guard let n = Int(name.dropFirst(5)), let w = words[n] else { XCTFail("word \(name)"); continue }
            f.tap(); f.typeText(w)
        }
        sleep(15); both(app, "d-mp-on")
        let unlockField = app.secureTextFields["Master password"]
        if unlockField.waitForExistence(timeout: 20) {
            unlockField.tap(); unlockField.typeText(Self.masterPassword); app.buttons["Unlock"].tap(); sleep(12)
        }
        settingsPage(app, "Lock & security")
        XCTAssertTrue(app.buttons["Change master password"].waitForExistence(timeout: 10), "master password set")
    }

    @MainActor private func changePassword(_ app: XCUIApplication, from old: String, to new: String) {
        let a = app.alerts.firstMatch
        // Under load the first tap after a refused change can land before the button reacts: tap again.
        for _ in 0..<3 where !a.exists {
            tap(app, "Change master password", in: .button, wait: 2)
            _ = a.waitForExistence(timeout: 5)
        }
        XCTAssertTrue(a.exists, "change alert")
        for (label, text) in [("Current master password", old), ("New master password", new), ("Confirm new master password", new)] {
            let f = a.secureTextFields[label]; f.tap(); sleep(1)
            if !f.hasFocus { f.tap(); sleep(1) }   // a field can miss the first tap while the keyboard comes up
            f.typeText(text)
        }
        a.buttons["Change"].tap(); sleep(15)
    }

    @MainActor private func lockNow(_ app: XCUIApplication) {
        faceID(match: false); sleep(3)
        settingsPage(app, "Lock & security")
        tap(app, "Lock now", in: .button, wait: 3)
        sleep(6); cancelSystemSheet(app)
        if !app.secureTextFields["Master password"].waitForExistence(timeout: 5), app.buttons["Unlock"].exists {
            app.buttons["Unlock"].tap(); sleep(8); cancelSystemSheet(app); sleep(2)
        }
    }

    @MainActor
    func testD_LockSecurityAndForgot() throws {
        let app = launch()
        settingsPage(app, "Lock & security")
        XCTAssertFalse(app.switches.matching(NSPredicate(format: "label CONTAINS[c] 'master password' OR label CONTAINS[c] 'app password'")).firstMatch.exists, "no on/off switch (before)")
        setUpMasterPassword(app)
        both(app, "d-lock-on")
        let sw = app.switches.matching(NSPredicate(format: "label CONTAINS[c] 'password'")).allElementsBoundByIndex.map(\.label)
        print("LGK-LOCK switches with 'password': \(sw)")
        XCTAssertTrue(sw.isEmpty, "no master password on/off switch")
        // The unlock toggle.
        toggle(app, "Unlock with Face ID", on: false)
        both(app, "d-faceid-off")
        XCTAssertTrue(app.descendants(matching: .any)["autofill-needs-biometry"].exists, "the AutoFill note while Face ID is off")
        toggle(app, "Unlock with Face ID", on: true)
        both(app, "d-faceid-on")
        // Change master password, then back.
        changePassword(app, from: Self.masterPassword, to: Self.newMasterPassword)
        both(app, "d-changed")
        XCTAssertTrue(contains(app, "Master password changed."), "changed (footer)")
        changePassword(app, from: "wrong-password-1", to: Self.masterPassword)
        both(app, "d-change-wrong")
        // The refusal replaces the success footer, so the change back below is proven by its own footer.
        XCTAssertTrue(contains(app, "That master password is not right.") || contains(app, "Try again in"),
                      "a wrong current password is refused")
        XCTAssertFalse(contains(app, "Master password changed.", 1), "no success footer after the refused change")
        changePassword(app, from: Self.newMasterPassword, to: Self.masterPassword)
        XCTAssertTrue(contains(app, "Master password changed."), "changed back")
        // Emergency kit print from Settings.
        tap(app, "Print emergency kit", in: .button, wait: 6)
        both(app, "d-kit-print")
        print("LGK-KIT texts: \(app.staticTexts.allElementsBoundByIndex.prefix(40).map(\.label))")
        for name in ["Close", "Cancel", "Dismiss"] where app.buttons[name].firstMatch.exists { app.buttons[name].firstMatch.tap(); sleep(2); break }
        if app.staticTexts["No Printer Selected"].exists { app.swipeDown(velocity: .fast); sleep(2) }
        // Lock: the unlock screen and Forgot master password. Face ID must not match meanwhile, or the loop opens the
        // vault again before the unlock screen is checked.
        faceID(match: false)
        lockNow(app)
        let field = app.secureTextFields["Master password"]
        XCTAssertTrue(field.waitForExistence(timeout: 20), "unlock screen")
        both(app, "d-locked")
        // The system "Face Not Recognized" sheet (Face ID is set to no-match here) covers the unlock screen: cancel it.
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        for _ in 0..<3 where springboard.buttons["Cancel"].waitForExistence(timeout: 3) {
            springboard.buttons["Cancel"].firstMatch.tap(); sleep(1)
        }
        tap(app, "Forgot master password?", in: .button, wait: 2)
        both(app, "d-forgot")
        let words = (try? String(contentsOfFile: "\(shots)/words.txt", encoding: .utf8))?.split(separator: " ").map(String.init) ?? []
        XCTAssertEqual(words.count, 24, "saved words")
        let phraseField = app.textViews.firstMatch.exists ? app.textViews.firstMatch : app.textFields.firstMatch
        phraseField.tap()
        var typed = Array(words.prefix(5)); typed[2] = "zzqx" + typed[2]
        phraseField.typeText(typed.joined(separator: " ") + " ")
        sleep(1); both(app, "d-forgot-typed")
        XCTAssertTrue(contains(app, "6 of 24 words") || contains(app, "5 of 24 words"), "N of 24 words")
        XCTAssertTrue(contains(app, "Not in the word list: zzqx"), "the misspelt word is named")
        print("LGK-FORGOT \(allText(app).components(separatedBy: "\n").filter { $0.contains("24 words") || $0.contains("word list") })")
        // The recovery page's way out reads Back (was Cancel). XCUITest gets no hit point for it on this page, so
        // leaving it is not driven here: checked by hand 2026-11-23 (Return closes the keyboard, then Back works).
        XCTAssertTrue(app.buttons["Back"].exists, "Back on the recovery page")
    }

    // MARK: - Bulk delete alert, travel mode, passkey check, sync host (demo vault, Pro)

    @MainActor
    func testE_BulkDeleteTravelPasskeySync() throws {
        let app = launch()
        // A copy of dropbox.com so Clean-up has something to select.
        vaultRoot(app)
        app.buttons["New item"].firstMatch.tap(); sleep(2)
        app.buttons.matching(NSPredicate(format: "label CONTAINS 'login' OR label CONTAINS 'Login'")).firstMatch.tap(); sleep(2)
        for (label, text, secure) in [("Title", "dropbox copy", false), ("Website", "https://dropbox.com", false),
                                      ("Username", "alex@example.com", false), ("Password", "demo-Shared-orbit-77", true)] {
            let f = secure ? app.secureTextFields[label].firstMatch : app.textFields[label].firstMatch
            if f.waitForExistence(timeout: 5) { f.tap(); f.typeText(text) } else { XCTFail("field \(label)") }
        }
        app.navigationBars.buttons["Save"].firstMatch.tap(); sleep(3)
        app.tabBars.buttons["Security"].tap(); sleep(2)
        tap(app, "Clean-up"); sleep(2)
        tap(app, "Select", in: .button); sleep(1)
        let row = app.buttons.matching(NSPredicate(format: "label CONTAINS 'dropbox copy'")).firstMatch
        if row.waitForExistence(timeout: 4) { row.tap(); sleep(1) } else { both(app, "e-select"); XCTFail("dropbox copy row") }
        tap(app, "Delete 1 item", in: .button, scrolls: 0, wait: 2)
        both(app, "e-bulk-alert")
        XCTAssertTrue(contains(app, "Recently deleted") && contains(app, "30 days"), "bulk alert: Recently deleted, 30 days")
        print("LGK-BULK \(app.alerts.firstMatch.staticTexts.allElementsBoundByIndex.map(\.label))")
        if app.alerts.buttons["Cancel"].exists { app.alerts.buttons["Cancel"].tap(); sleep(1) }
        if app.buttons["Done"].exists { app.buttons["Done"].firstMatch.tap(); sleep(1) }

        // Travel mode: a Family collection with a note, hidden.
        vaultRoot(app)
        app.buttons["More"].firstMatch.tap(); sleep(1)
        tap(app, "Collections", in: .button, scrolls: 0); tap(app, "Manage collections", in: .button, scrolls: 0)
        app.buttons["New collection"].tap(); sleep(2)
        app.alerts.textFields.firstMatch.typeText("Family"); app.alerts.buttons["Create"].tap(); sleep(2)
        both(app, "e-coll-made")
        vaultRoot(app)
        let search = app.searchFields.firstMatch
        if !search.waitForExistence(timeout: 3) { any(app, "Search").tap() }
        search.tap(); search.typeText("Door code"); sleep(2)
        app.staticTexts.matching(NSPredicate(format: "label == 'Door code'")).firstMatch.tap(); sleep(2)
        app.navigationBars.buttons["Edit"].tap(); sleep(2)
        tap(app, "Collections", in: .button)
        tap(app, "Family", in: .button, scrolls: 2)
        app.navigationBars.buttons.element(boundBy: 0).tap(); sleep(1)
        app.navigationBars.buttons["Save"].tap(); sleep(2)
        settingsPage(app, "Sync & data")
        tap(app, "Travel mode", in: .button)
        toggle(app, "Family", on: true)
        toggle(app, "Travel mode", on: true)
        if app.buttons["Save"].exists { app.buttons["Save"].tap(); sleep(2) }
        sleep(2); both(app, "e-travel-on")
        XCTAssertTrue(contains(app, "hidden on this device"), "travel on")   // "1 item is hidden" with one item in Family
        // Passkey check with travel mode on.
        settingsPage(app, "AutoFill")
        tap(app, "Passkey check", in: .button, wait: 3)
        both(app, "e-passkey-travel")
        XCTAssertTrue(contains(app, "No passkeys saved"), "no passkeys saved")
        // The editor's Collections picker with Family hidden.
        vaultRoot(app)
        search.tap(); search.typeText("Wi-Fi at home"); sleep(2)
        app.staticTexts.matching(NSPredicate(format: "label == 'Wi-Fi at home'")).firstMatch.tap(); sleep(2)
        app.navigationBars.buttons["Edit"].tap(); sleep(2)
        tap(app, "Collections", in: .button)
        both(app, "e-picker-travel")
        print("LGK-PICKER family listed=\(app.buttons["Family"].exists || app.staticTexts["Family"].exists)")
        app.navigationBars.buttons.element(boundBy: 0).tap(); sleep(1)
        app.navigationBars.buttons["Cancel"].firstMatch.tap(); sleep(1)
        if app.buttons["Discard changes"].exists { app.buttons["Discard changes"].tap(); sleep(1) }
        vaultRoot(app)
        app.buttons["More"].firstMatch.tap(); sleep(1)
        tap(app, "Collections", in: .button, scrolls: 0); tap(app, "Manage collections", in: .button, scrolls: 0)
        both(app, "e-manage-travel")
        app.buttons["New collection"].tap(); sleep(2)
        app.alerts.textFields.firstMatch.typeText("Family"); app.alerts.buttons["Create"].tap(); sleep(2)
        both(app, "e-dup-travel")
        print("LGK-DUP \(allText(app).components(separatedBy: "\n").filter { $0.contains("already") || $0.contains("Family") })")
        if app.alerts.buttons["OK"].exists { app.alerts.buttons["OK"].tap() }
        // Travel off (Face ID matches).
        settingsPage(app, "Sync & data")
        tap(app, "Travel mode", in: .button)
        toggle(app, "Travel mode", on: false, retry: false); awaitFaceID(); sleep(3)
        both(app, "e-travel-off")

        // Sync: host Wi-Fi on this phone, to reach the joined screens.
        app.tabBars.buttons["Sync"].tap(); sleep(2)
        toggle(app, "Host Wi-Fi sync", on: true, retry: false); sleep(6)
        for _ in 0..<3 { app.swipeDown(velocity: .fast) }
        both(app, "e-sync-host"); app.swipeUp(velocity: .slow); both(app, "e-sync-host2")
        app.swipeUp(velocity: .slow); both(app, "e-sync-host3")
        let stop = app.buttons["sync-stop-syncing"]
        if stop.exists || (app.swipeUp(velocity: .slow), stop.exists).1 {
            print("LGK-STOP label=\(stop.label)")
            stop.tap(); sleep(2); both(app, "e-stop-alert")
            if app.alerts.buttons["Cancel"].exists { app.alerts.buttons["Cancel"].tap(); sleep(1) }
            tap(app, "Advanced", scrolls: 2, fail: false); sleep(1)
            if tap(app, "Reset sync on this iPhone", in: .button, scrolls: 2, fail: false) {
                both(app, "e-reset-1")
                if app.alerts.buttons["Continue"].exists { app.alerts.buttons["Continue"].tap(); sleep(2); both(app, "e-reset-2") }
                if app.alerts.buttons["Cancel"].exists { app.alerts.buttons["Cancel"].tap(); sleep(1) }
            }
        } else { print("LGK-STOP none (hosting does not join)") }
        toggle(app, "Host Wi-Fi sync", on: false, retry: false)
    }

    // MARK: - Duress (run last: the real vault stays closed for an hour)

    /// Swipes the first row of a Security check list and taps Dismiss; returns the row's label.
    @MainActor private func dismissFirst(_ app: XCUIApplication, in category: String) -> String? {
        app.tabBars.buttons["Security"].tap(); sleep(2)
        for _ in 0..<3 { app.swipeDown(velocity: .fast) }
        guard tap(app, category, scrolls: 4, fail: false) else { return nil }
        sleep(2)
        let row = app.cells.firstMatch.exists ? app.cells.firstMatch : app.buttons.matching(NSPredicate(format: "label CONTAINS ','")).firstMatch
        guard row.waitForExistence(timeout: 3), !contains(app, "Nothing to fix here.", 1) else { return nil }
        let label = row.label
        row.swipeLeft(); sleep(1)
        app.buttons["Dismiss"].firstMatch.tap(); sleep(2)
        app.navigationBars.buttons["BackButton"].firstMatch.tap(); sleep(1)
        return label
    }

    @MainActor
    func testZ_Duress() throws {
        let app = launch()
        setUpMasterPassword(app)
        let real = dismissFirst(app, in: "Reused")
        print("LGK-DISMISS-REAL \(real ?? "none")")
        app.tabBars.buttons["Security"].tap(); sleep(2); for _ in 0..<4 { app.swipeUp(velocity: .slow) }
        both(app, "f-real-security")
        XCTAssertTrue(app.buttons["Show dismissed items again"].exists, "real vault has a dismissal")
        // Set-up.
        settingsPage(app, "Lock & security")
        let setUp = app.buttons.matching(NSPredicate(format: "label == 'Set up'")).firstMatch
        for _ in 0..<6 where !setUp.isHittable { app.swipeUp(velocity: .slow) }
        both(app, "f-lock-real")
        for _ in 0..<3 where !app.secureTextFields["Current master password"].waitForExistence(timeout: 3) { setUp.tap(); sleep(2) }
        both(app, "f-form")
        let hours = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Keep the vault closed for' OR label BEGINSWITH 'Hours to refuse'")).firstMatch
        print("LGK-DURESS picker default: \(hours.label)")
        XCTAssertTrue(hours.label.contains("1 day"), "default reads 1 day")
        app.secureTextFields["Current master password"].tap(); app.secureTextFields["Current master password"].typeText(Self.masterPassword)
        app.secureTextFields["Duress password"].tap(); app.secureTextFields["Duress password"].typeText(Self.duressPassword)
        app.secureTextFields["Repeat duress password"].tap(); app.secureTextFields["Repeat duress password"].typeText(Self.duressPassword)
        hours.tap(); sleep(2)
        both(app, "f-hours")
        let choices = app.buttons.allElementsBoundByIndex.map(\.label).filter { !$0.hasPrefix("Keep the vault closed for") }.filter { $0.hasSuffix("hour") || $0.hasSuffix("hours") || $0.hasSuffix("day") || $0.hasSuffix("days") || $0.hasSuffix("week") }
        print("LGK-DURESS choices: \(choices)")
        XCTAssertEqual(choices.first, "1 hour"); XCTAssertEqual(choices.last, "1 week")
        // The confirmation with the default (1 day) first, then Cancel and choose 1 hour.
        app.buttons.matching(NSPredicate(format: "label == '1 day'")).firstMatch.tap(); sleep(1)
        let sets = app.buttons.matching(NSPredicate(format: "label == 'Set up'"))
        sets.element(boundBy: sets.count - 1).tap(); sleep(2)
        both(app, "f-confirm-day")
        XCTAssertTrue(contains(app, "stays closed for 1 day"), "the confirmation names 1 day")
        app.alerts.buttons["Cancel"].tap(); sleep(1)
        hours.tap(); sleep(1)
        app.buttons.matching(NSPredicate(format: "label == '1 hour'")).firstMatch.tap(); sleep(1)
        sets.element(boundBy: sets.count - 1).tap(); sleep(2)
        XCTAssertTrue(contains(app, "stays closed for 1 hour"), "the confirmation names 1 hour")
        app.alerts.buttons["Set up"].tap()
        sleep(20); both(app, "f-set-up")
        XCTAssertTrue(contains(app, "Remove duress password", 5), "duress on")
        // The duress password opens the sample vault.
        lockNow(app)
        let field = app.secureTextFields["Master password"]
        XCTAssertTrue(field.waitForExistence(timeout: 20), "unlock screen")
        field.tap(); field.typeText(Self.duressPassword); app.buttons["Unlock"].tap()
        sleep(12)
        app.tabBars.buttons["Vault"].tap(); sleep(2)
        both(app, "f-duress-vault")
        XCTAssertTrue(app.tabBars.buttons["Vault"].exists, "duress password opens a vault")
        XCTAssertFalse(app.staticTexts["netflix.com"].exists, "not the real vault")
        // Security tab in the duress session.
        app.tabBars.buttons["Security"].tap(); sleep(3)
        for _ in 0..<4 { app.swipeUp(velocity: .slow) }
        both(app, "f-duress-security")
        XCTAssertFalse(app.buttons["Show dismissed items again"].exists, "none of the real vault's dismissals")
        for _ in 0..<4 { app.swipeDown(velocity: .fast) }
        both(app, "f-duress-security-top")
        var dismissed: String?
        for cat in ["Reused", "Weak", "No 2FA", "Old"] where dismissed == nil { dismissed = dismissFirst(app, in: cat) }
        print("LGK-DISMISS-DURESS \(dismissed ?? "none")")
        app.tabBars.buttons["Security"].tap(); sleep(2); for _ in 0..<4 { app.swipeUp(velocity: .slow) }
        both(app, "f-duress-security-after")
        try? Data().write(to: URL(fileURLWithPath: "\(shots)/duress-dismissed.flag"))
        settingsPage(app, "Lock & security"); scrollShots(app, "f-duress-lock", pages: 3)
    }

    // MARK: - Languages and contrast (screens for a look by eye)

    /// `LGK_LANG=de|ja|pl`: Settings, Lock & security, the duress form, Sync & data and Sync, with no `%@` or `%lld`.
    @MainActor
    func testG_Language() throws {
        let lang = env["LGK_LANG"] ?? "de"
        let app = XCUIApplication()
        // `-LGKScreen vault`: no setup pages (their buttons are translated, so the run stayed on onboarding).
        app.launchArguments += ["-LGKDemoData", "YES", "-LGKScreen", "vault", "-AppleLanguages", "(\(lang))", "-AppleLocale", lang]
        app.launchEnvironment["LGK_DEBUG_PRO"] = "1"
        app.launch()
        XCTAssertTrue(app.tabBars.buttons.firstMatch.waitForExistence(timeout: 60), "open")
        for _ in 0..<10 where app.tabBars.buttons.count < 4 { sleep(3) }
        sleep(3)
        var texts = ""
        func grab(_ tag: String) { both(app, "\(lang)-\(tag)"); texts += allText(app) + "\n" }
        let tabs = app.tabBars.buttons
        tabs.element(boundBy: 3).tap(); sleep(2); grab("settings")
        let cells = app.buttons.allElementsBoundByIndex.filter { $0.isHittable }
        print("LGK-\(lang) settings buttons: \(cells.map(\.label))")
        // Lock & security is the first category row after Pro's buttons: tap by position (labels are translated).
        // Not the tab bar's Security tab ("Sicherheit", "セキュリティ"): only rows above it.
        let tabTop = app.tabBars.firstMatch.frame.minY
        let rows = app.buttons.allElementsBoundByIndex.filter { $0.isHittable && $0.frame.minY > 250 && $0.frame.maxY < tabTop && !$0.label.isEmpty }
        if let lock = rows.first(where: { $0.label.contains("Sperr") || $0.label.contains("ロック") || $0.label.contains("Blokada") || $0.label.contains("Zabezp") || $0.label.contains("セキュリティ") || $0.label.contains("Sicherheit") }) {
            lock.tap(); sleep(2); grab("lock")
            for n in 1...3 { app.swipeUp(velocity: .slow); sleep(1); grab("lock-\(n)") }
            // The duress Set up (its form opens even before a master password? if not, the footer explains).
            let last = app.buttons.allElementsBoundByIndex.filter { $0.isHittable }.last
            print("LGK-\(lang) last lock button: \(last?.label ?? "-")")
            // The duress form (Set up is the last button; it opens only with a master password set).
            last?.coordinate(withNormalizedOffset: CGVector(dx: 0.2, dy: 0.5)).tap(); sleep(6)
            grab("duress-form")
            if app.navigationBars.buttons.firstMatch.exists, app.secureTextFields.count > 0 {
                app.navigationBars.buttons.firstMatch.tap(); sleep(2)
            }
            if app.navigationBars.buttons.firstMatch.exists { app.navigationBars.buttons.firstMatch.tap(); sleep(1) }
        } else { XCTFail("lock row not found") }
        if let data = app.buttons.allElementsBoundByIndex.filter({ $0.isHittable }).first(where: { $0.label.contains("Sync") }) {
            data.tap(); sleep(2); grab("data"); if app.navigationBars.buttons.firstMatch.exists { app.navigationBars.buttons.firstMatch.tap(); sleep(1) }
        }
        tabs.element(boundBy: 1).tap(); sleep(2); grab("sync"); app.swipeUp(velocity: .slow); grab("sync-2")
        let leaks = texts.components(separatedBy: "\n").filter { $0.contains("%@") || $0.contains("%lld") || $0.contains("%d") }
        print("LGK-\(lang) leaks: \(leaks)")
        XCTAssertTrue(leaks.isEmpty, "no format leaks in \(lang)")
        try? texts.write(toFile: "\(shots)/\(lang)-all.txt", atomically: true, encoding: .utf8)
    }

    /// Screens for Reduce Transparency / Increase Contrast (set from the Mac): vault, an item, Settings, Security,
    /// AutoFill (a notice) and Sync. `LGK_TAG` names the shots.
    @MainActor
    func testH_ContrastShots() throws {
        let tag = env["LGK_TAG"] ?? "c"
        let app = launch()
        vaultRoot(app); shot("\(tag)-vault")
        openLogin(app, "github.com", "alex@example.com"); shot("\(tag)-item")
        settingsTab(app); shot("\(tag)-settings")
        app.tabBars.buttons["Security"].tap(); sleep(2); shot("\(tag)-security")
        settingsPage(app, "AutoFill"); shot("\(tag)-autofill")
        app.tabBars.buttons["Sync"].tap(); sleep(2); shot("\(tag)-sync")
    }

    /// The setup pages reopen on "How do you want to start?": "Start a new vault" goes on to the steps.
    @MainActor private func passStartPage(_ app: XCUIApplication) {
        let new = app.buttons["onboarding-start-new"]
        if new.waitForExistence(timeout: 3) { new.tap(); sleep(2) }
    }

    /// The setup pages from the "Finish setting up" card: the master password step opens Lock & security.
    @MainActor
    func testC2_OnboardingMasterPasswordStep() throws {
        let app = launch(demo: false, pro: false)
        vaultRoot(app)
        let card = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Finish setting up'")).firstMatch
        XCTAssertTrue(card.waitForExistence(timeout: 5), "setup card")
        card.tap(); sleep(2); passStartPage(app)
        var opened = false
        for i in 0..<6 {
            both(app, "c2-onb-\(i)")
            let action = app.buttons["onboarding-action"]
            print("LGK-ONB page \(i): \(app.staticTexts.allElementsBoundByIndex.prefix(6).map(\.label)) action=\(action.exists ? action.label : "-")")
            if contains(app, "master password", 1), action.exists, action.label != "Got it" {
                action.tap(); sleep(3); both(app, "c2-onb-action")
                opened = app.navigationBars["Lock & security"].waitForExistence(timeout: 5)
                break
            }
            guard app.buttons["onboarding-skip"].exists else { break }
            app.buttons["onboarding-skip"].tap(); sleep(2)
        }
        XCTAssertTrue(opened, "the master password step opens Lock & security")
    }
}
