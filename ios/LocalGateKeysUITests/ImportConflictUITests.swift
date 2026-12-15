import XCTest

/// PENDING "Import conflicts 2026-11-21": a Bitwarden CSV with two passwords for one login (Shop) and a different
/// password for a demo vault login (github.com) goes through the real import flow on iPhone and iPad: the conflict
/// card, "Needs your choice", the chooser (Keep this one, Skip, Keep both, changing a decision), Use newest for all,
/// Import and Undo this import. Run: `scripts/ios_simulator_checks.sh <udid> ImportConflictUITests`.
final class ImportConflictUITests: XCTestCase {
    /// Shop and Mail get a new host on every run, so logins left by an earlier run never change the conflicts.
    static let run = String(UUID().uuidString.prefix(6)).lowercased()
    static let csv = """
    folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
    ,,login,Shop,,,0,https://shop-\(run).example.net/,ada,demo-Shop-old-1,
    ,,login,Shop,,,0,https://shop-\(run).example.net/,ada,demo-Shop-new-2,
    ,,login,github.com,,,0,https://github.com/,alex@example.com,demo-Github-\(run),
    ,,login,Example Mail,,,0,https://mail-\(run).example.com/,ada@example.com,demo-Mail-3,

    """

    override func setUpWithError() throws {
        continueAfterFailure = false
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LGK_FACEID_LOOP"] == "1", "run through scripts/ios_simulator_checks.sh")
    }

    @MainActor private func shot(_ name: String) {
        let a = XCTAttachment(screenshot: XCUIScreen.main.screenshot()); a.name = name; a.lifetime = .keepAlways; add(a)
    }

    @MainActor private func launch() -> XCUIApplication {
        let app = XCUIApplication()
        let file = "base64:conflict-\(UUID().uuidString.prefix(8)).csv:" + Data(Self.csv.utf8).base64EncodedString()
        app.launchArguments += ["-LGKDemoData", "YES", "-LGKScreen", "import", "-LGKImportFile", file,
                                "-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launchEnvironment["LGK_DEBUG_PRO"] = "1"
        app.launch()
        XCTAssertTrue(app.staticTexts["Review import"].waitForExistence(timeout: 60), "review sheet")
        return app
    }

    @MainActor private func text(_ app: XCUIApplication, _ prefix: String) -> XCUIElement {
        app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", prefix)).firstMatch
    }

    @MainActor private func back(_ app: XCUIApplication) {
        app.navigationBars.buttons.element(boundBy: 0).tap(); sleep(1)
    }

    @MainActor
    func testChooseSkipChangeImportAndUndo() throws {
        let app = launch()
        let card = text(app, "2 logins have different passwords")
        XCTAssertTrue(card.waitForExistence(timeout: 5), "conflict card for Shop and github.com")
        shot("1-review")
        card.tap()
        XCTAssertTrue(app.navigationBars["Needs your choice"].waitForExistence(timeout: 5), "Needs your choice list")
        XCTAssertTrue(app.buttons["Use newest for all"].exists)
        shot("2-list")

        text(app, "shop-\(Self.run).example.net").tap()
        XCTAssertTrue(text(app, "Which password is current?").waitForExistence(timeout: 5), "chooser")
        XCTAssertTrue(text(app, "1 of 2").exists || text(app, "2 of 2").exists, "position")
        shot("3-chooser-shop")
        app.buttons["import-conflict-keep"].tap()
        sleep(1)
        // The chooser moves on to github.com, which has a vault copy: Skip is offered there.
        if app.buttons["Skip"].waitForExistence(timeout: 3) {
            shot("4-chooser-github")
            app.buttons["Skip"].tap(); sleep(1)
        } else {
            back(app)
            text(app, "github.com").tap()
            XCTAssertTrue(app.buttons["Skip"].waitForExistence(timeout: 5), "Skip for a login already in the vault")
            shot("4-chooser-github")
            app.buttons["Skip"].tap(); sleep(1)
        }
        if !app.navigationBars["Needs your choice"].buttons["Use newest for all"].exists, !app.buttons["Use newest for all"].exists { back(app) }
        XCTAssertTrue(app.buttons["Use newest for all"].waitForExistence(timeout: 5), "back on the list after the last group")
        shot("5-list-decided")

        // Change a decision: github.com from Skip to Keep both.
        text(app, "github.com").tap()
        XCTAssertTrue(app.buttons["Keep both"].waitForExistence(timeout: 5))
        app.buttons["Keep both"].tap(); sleep(1)
        if !app.buttons["Use newest for all"].exists { back(app) }
        back(app)
        XCTAssertTrue(app.staticTexts["Review import"].waitForExistence(timeout: 5), "review sheet again")
        shot("6-review-decided")

        app.buttons["Import"].tap()
        XCTAssertTrue(app.buttons["Undo this import"].waitForExistence(timeout: 20), "import report with Undo")
        shot("7-report")
        app.buttons["Undo this import"].firstMatch.tap()
        let confirm = app.sheets.buttons["Undo this import"].firstMatch
        if confirm.waitForExistence(timeout: 3) { confirm.tap() } else { app.buttons.matching(identifier: "Undo this import").element(boundBy: 1).tap() }
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH 'Import undone'")).firstMatch
                        .waitForExistence(timeout: 10), "Import undone")
        shot("8-after-undo")
    }

    @MainActor
    func testUseNewestForAll() throws {
        let app = launch()
        let card = app.staticTexts.matching(NSPredicate(format: "label CONTAINS 'different passwords'")).firstMatch
        XCTAssertTrue(card.waitForExistence(timeout: 5))
        card.tap()
        XCTAssertTrue(app.buttons["Use newest for all"].waitForExistence(timeout: 5))
        app.buttons["Use newest for all"].tap(); sleep(1)
        shot("newest-list")
        back(app)
        app.buttons["Import"].tap()
        XCTAssertTrue(app.buttons["Undo this import"].waitForExistence(timeout: 20), "import report")
        shot("newest-report")
    }
}
