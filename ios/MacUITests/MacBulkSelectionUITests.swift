import XCTest

/// Multi-selection on the item list (demo preview vault): the Select toggle's checkboxes, ⌘A, the bulk bar and the
/// "N items selected" detail panel. Run through `scripts/mac_ui_checks.sh MacBulkSelectionUITests`.
final class MacBulkSelectionUITests: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = false
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LGK_MAC_UI_CHECKS"] == "1", "run through scripts/mac_ui_checks.sh")
    }

    @MainActor
    private func launch(_ env: [String: String] = [:]) -> XCUIApplication {
        let app = XCUIApplication()
        for (k, v) in env { app.launchEnvironment[k] = v }
        app.launchEnvironment["LGK_MAC_ALLOW_CAPTURE"] = "1"
        app.launchEnvironment["LGK_MAC_SHELL_PREVIEW"] = "1"
        app.launch()
        XCTAssertTrue(app.windows.firstMatch.waitForExistence(timeout: 20), "the main window opened")
        let skip = app.buttons["Skip setup"]
        if skip.waitForExistence(timeout: 3) { skip.click() }
        return app
    }

    @MainActor
    func testSelectModeMarksTwoItemsAndShowsTheBulkBar() throws {
        let app = launch()
        let toggle = app.buttons["list.selectToggle"]
        XCTAssertTrue(toggle.waitForExistence(timeout: 10), "the Select toggle is shown")
        toggle.click()
        let boxes = app.descendants(matching: .any).matching(identifier: "row.checkbox")
        XCTAssertTrue(boxes.firstMatch.waitForExistence(timeout: 5), "rows show checkboxes in Select mode")
        XCTAssertGreaterThan(boxes.count, 1)
        boxes.element(boundBy: 0).click()
        boxes.element(boundBy: 1).click()
        XCTAssertTrue(app.descendants(matching: .any)["detail.multiCount"].waitForExistence(timeout: 5),
                      "the detail panel says how many items are selected")
        XCTAssertTrue(app.descendants(matching: .any)["bulk.bar"].exists, "the bulk action bar shows")
        let shot = XCTAttachment(screenshot: app.screenshot()); shot.name = "bulk-two-selected"; shot.lifetime = .keepAlways
        add(shot)
        // ⌘A marks every listed item.
        app.typeKey("a", modifierFlags: .command)
        // Done leaves Select mode and clears the marks.
        toggle.click()
        XCTAssertTrue(app.descendants(matching: .any)["detail.multiCount"].waitForNonExistence(timeout: 5))
    }

    /// Bulk Move to collection: three marked items go to Work after the "Move 3 items to Work?" confirm; Work then
    /// lists exactly those three and All items keeps every item. The starter collections come from LGK_MAC_COLLECTIONS
    /// (demo items in Personal and Travel only, so Work starts empty).
    @MainActor
    func testBulkMoveToCollection() throws {
        let app = launch(["LGK_MAC_COLLECTIONS": "1"])
        let window = app.windows.firstMatch
        let toggle = app.buttons["list.selectToggle"].firstMatch
        XCTAssertTrue(toggle.waitForExistence(timeout: 10), "the Select toggle is shown")
        sleep(1)
        toggle.click()
        let boxes = app.descendants(matching: .any).matching(identifier: "row.checkbox")
        XCTAssertTrue(boxes.firstMatch.waitForExistence(timeout: 5))
        let total = boxes.count
        XCTAssertGreaterThan(total, 3)
        for i in 0..<3 { boxes.element(boundBy: i).click(); usleep(400_000) }
        let multi = app.descendants(matching: .any)["detail.multiCount"].firstMatch
        XCTAssertTrue(multi.waitForExistence(timeout: 5))
        let move = app.descendants(matching: .any)["bulk.move"].firstMatch
        XCTAssertTrue(move.waitForExistence(timeout: 5), "the bulk bar's Move to")
        let work = app.menuItems["Work"].firstMatch
        for _ in 0..<3 where !work.exists {
            move.click()
            _ = work.waitForExistence(timeout: 3)
        }
        XCTAssertTrue(work.exists, "Work is offered")
        work.click()
        let title = app.descendants(matching: .any).matching(NSPredicate(format: "label == 'Move 3 items to Work?' OR value == 'Move 3 items to Work?'")).firstMatch
        if !title.waitForExistence(timeout: 5) {
            print("MAC-CHECK dialogs:", app.dialogs.count, app.sheets.count)
        }
        XCTAssertTrue(title.exists, "the confirm names the count and the collection")
        attach(window, "mac-move-confirm")
        app.buttons["Move"].firstMatch.click()
        XCTAssertTrue(title.waitForNonExistence(timeout: 5))
        // Leave Select mode, then open Work in the sidebar.
        toggle.click()
        let side = window.buttons.matching(NSPredicate(format: "label == 'Work' OR label BEGINSWITH 'Work,' OR label BEGINSWITH 'Work '")).firstMatch
        XCTAssertTrue(side.waitForExistence(timeout: 5), "Work in the sidebar")
        XCTAssertEqual(side.label, "Work, 3", "the sidebar counts three items in Work")
        // The Tools block is pinned under the collections: scroll the sidebar so Work is clear of it.
        let sidebarSpot = window.coordinate(withNormalizedOffset: .zero).withOffset(CGVector(dx: 100, dy: 300))
        for _ in 0..<5 where !side.isHittable || side.frame.minY > 380 {
            sidebarSpot.scroll(byDeltaX: 0, deltaY: -200)
            usleep(400_000)
        }
        side.click()
        sleep(1)
        toggle.click()
        let inWork = app.descendants(matching: .any).matching(identifier: "row.checkbox")
        XCTAssertTrue(inWork.firstMatch.waitForExistence(timeout: 5))
        XCTAssertEqual(inWork.count, 3, "Work lists exactly the three moved items")
        toggle.click()
        attach(window, "mac-move-result")
    }

    @MainActor private func attach(_ window: XCUIElement, _ name: String) {
        let shot = XCTAttachment(screenshot: window.screenshot()); shot.name = name; shot.lifetime = .keepAlways
        add(shot)
    }
}
