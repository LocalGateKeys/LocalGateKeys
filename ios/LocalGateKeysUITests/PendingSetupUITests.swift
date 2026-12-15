import XCTest

/// PENDING "master password on phones" checks that need a fresh install, an update over an older build or a killed
/// setup. Each step is one launch, chosen with `LGK_STEP` (the runner installs, kills and checks files between them):
/// `fresh`, `nobio`, `kill-phrase`, `kill-three`, `finish`, `update`, `update-ap`. Needs the Face ID loop
/// (`TEST_RUNNER_LGK_FACEID_LOOP=1 TEST_RUNNER_LGK_SHOTS=<dir>`). Never run with the other classes.
final class PendingSetupUITests: XCTestCase {
    private var env: [String: String] { ProcessInfo.processInfo.environment }
    private var shots: String { env["LGK_SHOTS"] ?? NSTemporaryDirectory() }
    static let password = "Test-Orbit-Lantern-4821"   // made up for the simulator
    static let oldAppPassword = "Test-Orbit-Lantern-4821"

    override func setUpWithError() throws {
        continueAfterFailure = true
        try XCTSkipUnless(env["LGK_STEP"] != nil, "run one step at a time with LGK_STEP")
    }

    @MainActor private func both(_ app: XCUIApplication, _ tag: String) {
        try? XCUIScreen.main.screenshot().pngRepresentation.write(to: URL(fileURLWithPath: "\(shots)/\(tag).png"))
        try? app.debugDescription.write(toFile: "\(shots)/\(tag).txt", atomically: true, encoding: .utf8)
    }

    private var title: String { "Create your master password" }

    private func faceIDNoMatch(_ on: Bool) {
        let flag = URL(fileURLWithPath: shots).appendingPathComponent("nomatch.flag")
        if on { try? Data().write(to: flag) } else { try? FileManager.default.removeItem(at: flag) }
    }

    /// Taps through onboarding and the old unlock until the one-time screen or the vault shows.
    @MainActor private func reachSetupOrVault(_ app: XCUIApplication) -> Bool {
        let t = app.navigationBars[title]
        let unlockField = app.secureTextFields["Master password"]
        for _ in 0..<15 {
            if t.waitForExistence(timeout: 4) { return true }
            if app.tabBars.buttons["Vault"].exists { return false }
            if app.buttons["Skip setup"].exists { app.buttons["Skip setup"].tap() }
            else if app.buttons["Continue"].exists && !unlockField.exists { app.buttons["Continue"].tap() }
            else if app.buttons["Unlock with Face ID"].exists { app.buttons["Unlock with Face ID"].tap(); sleep(6) }
            else if env["LGK_STEP"] == "update-ap", unlockField.exists, !app.buttons["Unlock with Face ID"].exists {
                // Updated from a build with an app password and the Face ID shortcut off: that password opens it.
                sleep(2); unlockField.tap(); sleep(1); unlockField.typeText(Self.oldAppPassword)
                app.buttons["Unlock"].firstMatch.tap(); sleep(10)
            }
            else if app.secureTextFields["App password"].exists {
                let f = app.secureTextFields["App password"]; f.tap(); f.typeText(Self.oldAppPassword)
                app.buttons["Unlock"].firstMatch.tap(); sleep(8)
            }
            else if app.buttons["Unlock"].exists && !unlockField.exists { app.buttons["Unlock"].tap(); sleep(6) }
        }
        return t.exists
    }

    /// The phrase step: reads the 24 words (they load as they scroll in).
    @MainActor private func startAndReadPhrase(_ app: XCUIApplication) -> [Int: String] {
        let field = app.secureTextFields["Master password"]
        XCTAssertTrue(field.waitForExistence(timeout: 10), "password field")
        sleep(2); field.tap(); sleep(1)
        if !(field.value(forKey: "hasKeyboardFocus") as? Bool ?? false) { field.tap(); sleep(1) }
        field.typeText(Self.password)
        let confirm = app.secureTextFields["Confirm master password"]
        confirm.tap(); sleep(1); confirm.typeText(Self.password)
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

    private func saveWords(_ w: [Int: String], _ name: String) {
        let text = (1...24).map { w[$0] ?? "?" }.joined(separator: " ")
        try? text.write(toFile: "\(shots)/\(name)", atomically: true, encoding: .utf8)
    }

    @MainActor private func confirmWords(_ app: XCUIApplication, _ words: [Int: String]) {
        app.buttons["I wrote them down"].tap(); sleep(1)
        for f in app.textFields.allElementsBoundByIndex where f.placeholderValue?.hasPrefix("Word ") == true || f.label.hasPrefix("Word ") {
            let name = f.placeholderValue?.hasPrefix("Word ") == true ? f.placeholderValue! : f.label
            guard let n = Int(name.dropFirst(5)), let w = words[n] else { XCTFail("word \(name)"); continue }
            f.tap(); f.typeText(w)
        }
    }

    /// Finishes the setup and records the screens after it (the lock notice), then opens with the password.
    @MainActor private func finish(_ app: XCUIApplication, _ words: [Int: String]) {
        confirmWords(app, words)
        sleep(3); both(app, "setup-after-set")
        let unlockField = app.secureTextFields["Master password"]
        for i in 0..<6 where !unlockField.waitForExistence(timeout: 5) {
            both(app, "setup-notice-\(i)")
            print("SETUP notice \(i): \(app.staticTexts.allElementsBoundByIndex.map(\.label).prefix(8))")
            for b in ["OK", "Continue", "Got it", "Lock now"] where app.buttons[b].exists { app.buttons[b].tap(); sleep(2); break }
            if app.buttons["Unlock"].exists { break }
        }
        both(app, "setup-locked")
        if !unlockField.exists, app.buttons["Unlock"].exists { app.buttons["Unlock"].tap(); sleep(6) }
        if unlockField.waitForExistence(timeout: 10) {
            unlockField.tap(); unlockField.typeText(Self.password); app.buttons["Unlock"].firstMatch.tap()
        }
        XCTAssertTrue(app.tabBars.buttons["Vault"].waitForExistence(timeout: 60), "the vault opens after the setup")
        sleep(3); both(app, "setup-first-unlock")
        print("SETUP first-unlock alerts=\(app.alerts.count): \(app.alerts.firstMatch.exists ? app.alerts.firstMatch.staticTexts.allElementsBoundByIndex.map(\.label) : [])")
        if app.alerts.buttons["OK"].exists { app.alerts.buttons["OK"].tap(); sleep(1) }
    }

    @MainActor private func lockSecurity(_ app: XCUIApplication, _ tag: String) {
        app.tabBars.buttons["Settings"].tap(); sleep(2)
        both(app, "\(tag)-settings-root")
        let row = app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH 'Lock & security'")).firstMatch
        for _ in 0..<4 where !row.exists { app.swipeUp(velocity: .slow) }
        row.tap(); sleep(2)
        both(app, tag)
        for s in app.switches.allElementsBoundByIndex { print("SETUP \(tag) switch '\(s.label)'=\(s.value ?? "-")") }
    }

    @MainActor
    func testSetupStep() throws {
        let step = env["LGK_STEP"]!
        // `forgot`: Face ID must not open the vault at launch.
        faceIDNoMatch(step == "forgot")
        let app = XCUIApplication()
        app.launch()
        switch step {
        case "fresh", "nobio":
            XCTAssertTrue(reachSetupOrVault(app), "the one-time screen on a fresh install")
            both(app, "\(step)-screen")
            let words = startAndReadPhrase(app)
            saveWords(words, "words-\(step).txt")
            // The emergency kit printed from the setup says "master password" (the print preview's text).
            let kit = app.buttons["Print emergency kit with this phrase"]
            if step == "fresh", kit.exists {
                kit.tap(); sleep(6)
                both(app, "kit-print")
                let texts = app.descendants(matching: .any).allElementsBoundByIndex.map(\.label).joined(separator: " | ")
                print("SETUP kit-print: \(texts.prefix(1500))")
                for b in ["Cancel", "Close"] where app.buttons[b].exists { app.buttons[b].firstMatch.tap(); sleep(2); break }
            }
            finish(app, words)
            lockSecurity(app, "\(step)-lock-security")
            let hasBio = app.switches.matching(NSPredicate(format: "label CONTAINS 'Face ID' OR label CONTAINS 'Touch ID'")).count > 0
            print("SETUP \(step) biometric-toggle=\(hasBio)")
            if step == "nobio" { XCTAssertFalse(hasBio, "no biometric toggle without enrolled biometrics") }
            app.tabBars.buttons["Settings"].tap(); sleep(1)
            if app.navigationBars.buttons["BackButton"].exists { app.navigationBars.buttons["BackButton"].tap(); sleep(1) }
            app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH 'AutoFill'")).firstMatch.tap(); sleep(3); both(app, "\(step)-autofill")
            print("SETUP \(step) autofill: \(app.staticTexts.allElementsBoundByIndex.map(\.label))")
        case "faceid-unlock":
            // Second launch after `fresh`: the lock screen unlocks with Face ID (the loop matches).
            sleep(4); both(app, "faceid-lock-screen")
            for _ in 0..<6 where !app.tabBars.buttons["Vault"].waitForExistence(timeout: 5) {
                if app.buttons["Unlock with Face ID"].exists { app.buttons["Unlock with Face ID"].tap(); sleep(6) }
                else if app.buttons["Unlock"].exists && !app.secureTextFields["Master password"].exists { app.buttons["Unlock"].tap(); sleep(6) }
            }
            both(app, "faceid-after")
            XCTAssertTrue(app.tabBars.buttons["Vault"].waitForExistence(timeout: 20), "Face ID unlocks")
        case "forgot":
            // After `fresh`: lock screen › Forgot master password? › the 24 words and a new password recover.
            let words = (try? String(contentsOfFile: "\(shots)/words-fresh.txt", encoding: .utf8)) ?? ""
            XCTAssertEqual(words.split(separator: " ").count, 24, "the saved phrase")
            sleep(8)
            let sb0 = XCUIApplication(bundleIdentifier: "com.apple.springboard")
            if sb0.buttons["Cancel"].exists { sb0.buttons["Cancel"].firstMatch.tap(); sleep(2) }
            both(app, "forgot-lock")
            let unlock = app.buttons["Unlock"].firstMatch
            XCTAssertTrue(unlock.waitForExistence(timeout: 20), "lock screen")
            if !app.buttons["Forgot master password?"].exists {
                unlock.tap(); sleep(8)
                let sb = XCUIApplication(bundleIdentifier: "com.apple.springboard")
                if sb.buttons["Cancel"].exists { sb.buttons["Cancel"].firstMatch.tap(); sleep(2) }
            }
            faceIDNoMatch(false)
            app.buttons["Forgot master password?"].tap(); sleep(2)
            let phrase = app.textFields["Recovery phrase"].exists ? app.textFields["Recovery phrase"] : app.textViews["Recovery phrase"]
            phrase.tap(); phrase.typeText(words)
            sleep(1); both(app, "forgot-typed")
            // The phrase field keeps the keyboard: each password field is tapped and given time to take focus.
            for name in ["New master password", "Confirm new master password"] {
                let f = app.secureTextFields[name]
                f.tap(); sleep(1); f.tap(); sleep(1)
                f.typeText("Test-Cedar-Harbour-7305"); sleep(1)
            }
            if app.keyboards.firstMatch.exists { app.swipeDown(velocity: .fast); sleep(1) }
            both(app, "forgot-before-tap")
            app.buttons["Unlock and set password"].tap()
            sleep(10); both(app, "forgot-after-tap")
            XCTAssertTrue(app.tabBars.buttons["Vault"].waitForExistence(timeout: 90), "a correct phrase recovers")
            both(app, "forgot-recovered")
        case "kill-phrase":
            XCTAssertTrue(reachSetupOrVault(app), "the one-time screen")
            saveWords(startAndReadPhrase(app), "words-phrase.txt")
            both(app, "kill-phrase-before")
        case "kill-three":
            XCTAssertTrue(reachSetupOrVault(app), "the one-time screen offered again after the kill")
            both(app, "kill-three-screen")
            let w = startAndReadPhrase(app)
            saveWords(w, "words-three.txt")
            app.buttons["I wrote them down"].tap(); sleep(2)
            both(app, "kill-three-before")
        case "finish":
            XCTAssertTrue(reachSetupOrVault(app), "the one-time screen offered again after the kill")
            both(app, "finish-screen")
            let w = startAndReadPhrase(app)
            saveWords(w, "words-finish.txt")
            finish(app, w)
        case "update", "update-ap":
            let setup = reachSetupOrVault(app)
            both(app, "\(step)-first")
            print("SETUP \(step) one-time-screen=\(setup)")
            if step == "update" {
                XCTAssertTrue(setup, "an update without an app password shows the one-time screen")
                if setup { finish(app, startAndReadPhrase(app)) }
            } else {
                XCTAssertFalse(setup, "an update with an app password shows no screen")
            }
            XCTAssertTrue(app.tabBars.buttons["Vault"].waitForExistence(timeout: 60), "vault")
            app.tabBars.buttons["Vault"].tap(); sleep(2); both(app, "\(step)-vault")
            XCTAssertTrue(app.staticTexts["github.com"].waitForExistence(timeout: 10), "items intact")
            lockSecurity(app, "\(step)-lock-security")
        default:
            XCTFail("unknown step \(step)")
        }
    }
}
