import XCTest

/// PENDING "Import conflicts 2026-11-21" on the Mac: a Bitwarden CSV with two passwords for one login (Shop) and a
/// different password for a demo vault login (github.com) goes through the real import (`LGK_MAC_IMPORT_FILE`) on the
/// demo preview: the conflict card, Review, the chooser (Keep this one, Skip, Keep both), Use newest for all, Import
/// and Undo this import. Run: `scripts/mac_ui_checks.sh MacImportConflictUITests`.
final class MacImportConflictUITests: XCTestCase {
    static let csv = """
    folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
    ,,login,Shop,,,0,https://shop.example.net/,ada,demo-Shop-old-1,
    ,,login,Shop,,,0,https://shop.example.net/,ada,demo-Shop-new-2,
    ,,login,github.com,,,0,https://github.com/,alex@example.com,demo-Github-new-9,
    ,,login,Example Mail,,,0,https://mail.example.com/,ada@example.com,demo-Mail-3,

    """

    override func setUpWithError() throws {
        continueAfterFailure = false
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LGK_MAC_UI_CHECKS"] == "1", "run through scripts/mac_ui_checks.sh")
    }

    @MainActor private func shot(_ app: XCUIApplication, _ name: String) {
        let a = XCTAttachment(screenshot: app.windows.firstMatch.screenshot()); a.name = name; a.lifetime = .keepAlways; add(a)
    }

    @MainActor private func launch() -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments += ["-AppleLanguages", "(en)", "-AppleLocale", "en_US", "-ApplePersistenceIgnoreState", "YES"]
        app.launchEnvironment["LGK_MAC_ALLOW_CAPTURE"] = "1"
        app.launchEnvironment["LGK_MAC_SHELL_PREVIEW"] = "1"
        app.launchEnvironment["LGK_MAC_HIDE_SETUP"] = "1"
        app.launchEnvironment["LGK_DEBUG_PRO"] = "1"
        app.launchEnvironment["LGK_MAC_IMPORT_FILE"] = "base64:conflict.csv:" + Data(Self.csv.utf8).base64EncodedString()
        app.launch()
        XCTAssertTrue(app.windows.firstMatch.waitForExistence(timeout: 20))
        return app
    }

    @MainActor private func text(_ app: XCUIApplication, _ prefix: String) -> XCUIElement {
        app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@ OR value BEGINSWITH %@", prefix, prefix)).firstMatch
    }

    @MainActor
    func testChooseSkipKeepBothImportAndUndo() throws {
        let app = launch()
        XCTAssertTrue(text(app, "2 logins have different passwords").waitForExistence(timeout: 20), "conflict card")
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label CONTAINS 'Bitwarden CSV' OR value CONTAINS 'Bitwarden CSV'")).firstMatch.exists,
                      "a Bitwarden CSV is called Bitwarden CSV")
        shot(app, "1-review")
        app.buttons["import-conflicts-review"].click()
        XCTAssertTrue(app.buttons["import-conflict-keep"].waitForExistence(timeout: 5), "chooser")
        XCTAssertTrue(text(app, "Which password is current?").exists)
        shot(app, "2-chooser")
        // Each decision moves to the next group: Shop first (file only), then github.com (also in the vault: Skip).
        for _ in 0..<2 {
            if app.buttons["Skip"].exists { app.buttons["Skip"].click() } else { app.buttons["import-conflict-keep"].click() }
            sleep(1)
        }
        shot(app, "3-decided")
        // Change github.com to Keep both.
        let github = app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'github.com' OR value CONTAINS 'github.com'")).firstMatch
        if github.exists { github.click(); sleep(1) }
        if app.buttons["Keep both"].exists { app.buttons["Keep both"].click(); sleep(1) }
        shot(app, "4-changed")
        for b in ["Done", "Close", "Back"] where app.buttons[b].exists { app.buttons[b].firstMatch.click(); sleep(1); break }
        app.buttons["Import"].firstMatch.click()
        XCTAssertTrue(app.buttons["Undo this import"].waitForExistence(timeout: 20), "import report with Undo")
        shot(app, "5-report")
        app.buttons["Undo this import"].firstMatch.click(); sleep(1)
        let confirm = [app.sheets, app.dialogs].lazy.map { $0.buttons["Undo this import"].firstMatch }.first { $0.exists }
        XCTAssertNotNil(confirm, "Undo asks first"); confirm?.click()
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH 'Import undone' OR value BEGINSWITH 'Import undone'"))
                        .firstMatch.waitForExistence(timeout: 10), "Import undone")
        shot(app, "6-after-undo")
        app.terminate()
    }

    @MainActor
    func testUseNewestForAll() throws {
        let app = launch()
        XCTAssertTrue(text(app, "2 logins have different passwords").waitForExistence(timeout: 20), "conflict card")
        app.buttons["Use newest for all"].firstMatch.click(); sleep(1)
        shot(app, "newest")
        app.buttons["Import"].firstMatch.click()
        XCTAssertTrue(app.buttons["Undo this import"].waitForExistence(timeout: 20), "import report")
        shot(app, "newest-report")
        app.terminate()
    }
}
