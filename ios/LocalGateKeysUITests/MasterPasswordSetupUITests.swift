import XCTest

/// The real first run (2026-11-20 flow), without `-LGKDemoData` or `-LGKSkipMasterPassword` (those DEBUG-only flags
/// skip the one-time screen for every other suite). A new install goes from the onboarding pages straight to "Create
/// your master password" with no Face ID or passcode sheet, with an "Unlock with Face ID" switch (on by default) under
/// the confirm field; then the 24-word phrase and three words typed back. Each test needs its own state, so run them
/// with `scripts/ios_setup_checks.sh`, which erases a dedicated simulator before each one (and, for the reinstall
/// test, sets a password first, then deletes and reinstalls the app). Opt-in: `TEST_RUNNER_LGK_FACEID_LOOP=1
/// TEST_RUNNER_LGK_FIRST_RUN=1`. iPhone only.
final class MasterPasswordSetupUITests: XCTestCase {
    static let password = "Test-Harbour-Quill-7305"   // made up for the simulator
    static let second = "Test-Lantern-Moss-4418"      // made up: the password after a reinstall

    override func setUpWithError() throws {
        continueAfterFailure = false
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LGK_FACEID_LOOP"] == "1", "needs the Face ID loop")
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LGK_FIRST_RUN"] == "1",
                          "needs a fresh install: run through scripts/ios_setup_checks.sh (LGK_FIRST_RUN=1)")
        try XCTSkipUnless(UIDevice.current.userInterfaceIdiom == .phone, "iPhone only")
    }

    @MainActor private func shot(_ name: String) {
        let a = XCTAttachment(screenshot: XCUIScreen.main.screenshot()); a.name = name; a.lifetime = .keepAlways; add(a)
    }

    private var title: XCUIElement { XCUIApplication().navigationBars["Create your master password"] }
    private var unlockField: XCUIElement { XCUIApplication().secureTextFields["Master password"] }

    /// Onboarding pages up to the master password screen. Fails if the old Face ID sheet ("Use Face ID") or an unlock
    /// screen comes first.
    @MainActor private func reachSetup(_ app: XCUIApplication) {
        for _ in 0..<12 where !title.waitForExistence(timeout: 5) {
            XCTAssertFalse(app.buttons["Use Face ID"].exists, "no Face ID sheet before the master password screen")
            XCTAssertFalse(app.buttons["Unlock"].exists && !title.exists, "no unlock screen on a new install")
            if app.buttons["Skip setup"].exists { app.buttons["Skip setup"].tap() }
            else if app.buttons["Continue"].exists { app.buttons["Continue"].tap() }
        }
        XCTAssertTrue(title.exists, "the one-time master password screen")
        XCTAssertFalse(app.buttons["Cancel"].exists, "the required screen cannot be skipped")
    }

    /// Password twice and the switch; returns the 24 words after Continue.
    @MainActor private func enterPassword(_ app: XCUIApplication, _ password: String, faceID: Bool) -> [Int: String] {
        let field = app.secureTextFields["Master password"]
        field.tap(); field.typeText(password)
        let confirm = app.secureTextFields["Confirm master password"]
        confirm.tap(); confirm.typeText(password)
        let toggle = app.switches["setup-biometric-toggle"]
        XCTAssertTrue(toggle.exists, "Unlock with Face ID switch under the confirm field")
        XCTAssertEqual(toggle.value as? String, "1", "the switch is on by default")
        if !faceID { toggle.switches.firstMatch.exists ? toggle.switches.firstMatch.tap() : toggle.tap() }
        if !faceID { XCTAssertEqual(toggle.value as? String, "0", "switch turned off") }
        shot("setup-\(faceID ? "faceid-on" : "faceid-off")")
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
        return words
    }

    /// Since 2026-11-27 "I wrote them down" sets the password: no words are typed back.
    @MainActor private func confirmWords(_ app: XCUIApplication, _ words: [Int: String]) {
        app.buttons["I wrote them down"].tap()
        let wordFields = app.textFields.allElementsBoundByIndex.filter {
            $0.placeholderValue?.hasPrefix("Word ") == true || $0.label.hasPrefix("Word ")
        }
        XCTAssertEqual(wordFields.count, 0, "no words asked back")
        sleep(3)
    }

    /// After setting: past any lock screen (typing the password if it asks) into the vault.
    @MainActor private func intoVault(_ app: XCUIApplication, _ password: String) {
        let vault = app.tabBars.buttons["Vault"]
        for _ in 0..<12 where !vault.waitForExistence(timeout: 5) {
            if unlockField.exists { unlockField.tap(); unlockField.typeText(password); app.buttons["Unlock"].tap() }
            else if app.buttons["Skip setup"].exists { app.buttons["Skip setup"].tap() }
            else if app.buttons["Continue"].exists { app.buttons["Continue"].tap() }
            else if app.buttons["Done"].exists { app.buttons["Done"].tap() }
        }
        XCTAssertTrue(vault.exists, "the vault opens")
    }

    @MainActor private func faceIDSettingValue(_ app: XCUIApplication) -> String? {
        app.tabBars.buttons["Settings"].tap()
        let row = app.buttons["Lock & security"].exists ? app.buttons["Lock & security"] : app.staticTexts["Lock & security"]
        XCTAssertTrue(row.waitForExistence(timeout: 10), "Lock & security row")
        row.tap()
        let toggle = app.switches["Unlock with Face ID"]
        guard toggle.waitForExistence(timeout: 10) else { return nil }
        shot("settings-lock-security")
        return toggle.value as? String
    }

    /// Switch on: set, relaunch, and Face ID (the matching loop) opens the vault with nothing typed.
    @MainActor
    func testA_NewInstallWithFaceIDOn() throws {
        let app = XCUIApplication()
        app.launch()
        reachSetup(app)
        confirmWords(app, enterPassword(app, Self.password, faceID: true))
        intoVault(app, Self.password)
        app.terminate(); app.launch()
        XCTAssertTrue(app.tabBars.buttons["Vault"].waitForExistence(timeout: 60), "Face ID opens it on the next launch")
        XCTAssertEqual(faceIDSettingValue(app), "1", "Settings shows Face ID unlock on")
    }

    /// Switch off: the next launch waits for the password (Face ID matches are ignored), and Settings shows it off.
    @MainActor
    func testB_NewInstallWithFaceIDOff() throws {
        let app = XCUIApplication()
        app.launch()
        reachSetup(app)
        confirmWords(app, enterPassword(app, Self.password, faceID: false))
        intoVault(app, Self.password)
        app.terminate(); app.launch()
        XCTAssertTrue(unlockField.waitForExistence(timeout: 30), "the password is asked")
        sleep(8)   // the Face ID loop keeps matching: the vault must stay locked
        XCTAssertFalse(app.tabBars.buttons["Vault"].exists, "Face ID does not open it")
        shot("relaunch-password-only")
        unlockField.tap(); unlockField.typeText(Self.password); app.buttons["Unlock"].tap()
        XCTAssertTrue(app.tabBars.buttons["Vault"].waitForExistence(timeout: 30), "the password opens it")
        XCTAssertEqual(faceIDSettingValue(app), "0", "Settings shows Face ID unlock off")
    }

    /// Run after testA's install was deleted and installed again (the script does that): setup starts at once with
    /// no Face ID sheet and no unlock screen for the old password, and the new vault is empty.
    @MainActor
    func testC_ReinstallStartsFresh() throws {
        let app = XCUIApplication()
        app.launch()
        reachSetup(app)
        confirmWords(app, enterPassword(app, Self.second, faceID: true))
        intoVault(app, Self.second)
        XCTAssertFalse(app.staticTexts["alex@example.com"].exists, "no items from before")
        shot("reinstall-empty-vault")
        app.tabBars.buttons["Sync"].tap()
        XCTAssertTrue(app.staticTexts["Sync is not set up on this iPhone."].waitForExistence(timeout: 10), "no pairing kept")
    }

    /// Quitting on the phrase page (before the words are confirmed) starts setup again with nothing set.
    @MainActor
    func testD_QuitBeforeWordsConfirmedStartsAgain() throws {
        let app = XCUIApplication()
        app.launch()
        reachSetup(app)
        _ = enterPassword(app, Self.password, faceID: true)
        app.terminate(); app.launch()
        reachSetup(app)
        shot("setup-again")
    }
}
