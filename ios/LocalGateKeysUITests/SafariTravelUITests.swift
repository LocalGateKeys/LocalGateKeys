import XCTest

/// PENDING code-scan iPhone checks: travel mode and the Safari extension. The demo vault's local-site login
/// (`loginlab.localhost`, tagged `travel-test` by `LGK_DEMO_LOCAL_TAG=1`) is hidden by travel mode; then in Safari
/// the saved login typed by hand gets the save prompt (no "already saved" answer: the extension's index no longer
/// has it) and the lookalike `1oginlab.localhost` gets no guard naming the hidden site. Travel mode off: the same
/// sign-in gets no prompt again (the index caught up). Run through `scripts/ios_simulator_checks.sh <udid>
/// SafariTravelUITests` (the HTTPS test page and the Face ID loop).
final class SafariTravelUITests: SafariExtensionUITestCase {
    /// Screenshots also go to `$LGK_SHOTS` when set (the xcresult is not always readable afterwards).
    @MainActor private func pshot(_ name: String) {
        shot(name)
        if let dir = ProcessInfo.processInfo.environment["LGK_SHOTS"] {
            try? XCUIScreen.main.screenshot().pngRepresentation.write(to: URL(fileURLWithPath: "\(dir)/\(name).png"))
        }
    }

    /// Back in the app after Safari: it may have locked (Face ID through the loop).
    @MainActor private func reopen(_ app: XCUIApplication) {
        app.activate()
        for _ in 0..<6 where !app.tabBars.buttons["Vault"].waitForExistence(timeout: 5) {
            if app.buttons["Unlock with Face ID"].exists { app.buttons["Unlock with Face ID"].tap() }
            else if app.buttons["Unlock"].exists { app.buttons["Unlock"].tap() }
            sleep(5)
        }
    }

    @MainActor private func travel(_ app: XCUIApplication, on: Bool) {
        reopen(app)
        app.tabBars.buttons["Settings"].tap(); sleep(1)
        for _ in 0..<3 where app.navigationBars.buttons["BackButton"].exists { app.navigationBars.buttons["BackButton"].tap(); sleep(1) }
        element(app, "label == 'Sync & data'").tap(); sleep(2)
        let row = element(app, "label == 'Travel mode' AND elementType == %d", XCUIElement.ElementType.button.rawValue)
        for _ in 0..<4 where !row.isHittable { app.swipeUp(velocity: .slow) }
        row.tap(); sleep(2)
        func sw(_ label: String) -> XCUIElement { app.switches.matching(NSPredicate(format: "label == %@", label)).firstMatch }
        if on {
            if (sw("travel-test").value as? String) != "1" { sw("travel-test").coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap(); sleep(1) }
            if (sw("Travel mode").value as? String) != "1" { sw("Travel mode").coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap(); sleep(2) }
            if app.buttons["Save"].exists { app.buttons["Save"].tap(); sleep(2) }
        } else {
            sw("Travel mode").coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
            sleep(10)   // the owner check (the Face ID loop matches)
        }
        pshot("travel-\(on)")
        print("SFTRAVEL travel=\(sw("Travel mode").value ?? "-") tag=\(sw("travel-test").value ?? "-") \(labels(app).filter { $0.contains("hidden") })")
    }

    @MainActor
    func testTravelModeHidesTheSiteFromTheExtension() throws {
        let app = XCUIApplication()
        app.launchArguments += ["-LGKDemoData", "YES"]
        app.launchEnvironment["LGK_DEBUG_PRO"] = "1"
        app.launchEnvironment["LGK_DEMO_LOCAL_SITE"] = "1"
        app.launchEnvironment["LGK_DEMO_LOCAL_PORT"] = String(port)
        app.launchEnvironment["LGK_DEMO_LOCAL_TAG"] = "1"
        app.launch()
        if app.buttons["Skip setup"].waitForExistence(timeout: 20) { app.buttons["Skip setup"].tap() }
        XCTAssertTrue(app.tabBars.buttons["Vault"].waitForExistence(timeout: 60), "unlocked")
        allowExtension()
        travel(app, on: true)

        open(page())
        signIn("tester@example.com", "demo-Local-orbit-21")
        let prompted = savePrompt.waitForExistence(timeout: 12)
        pshot("travel-saved-site")
        print("SFTRAVEL hidden-site prompt=\(prompted) labels=\(labels(safari).filter { $0.contains("Save") || $0.contains("saved") })")
        XCTAssertTrue(prompted, "travel mode: the hidden login is not 'already saved' (the save prompt shows)")
        if prompted, element(safari, "label == 'Not now' OR label == 'Not Now'").exists {
            element(safari, "label == 'Not now' OR label == 'Not Now'").tap(); sleep(1)
        }

        open(page("1oginlab.localhost"))
        signIn("tester@example.com", "demo-Lab-orbit-2")
        let guardTitle = element(safari, "label CONTAINS 'Is this the right site?'")
        let guarded = guardTitle.waitForExistence(timeout: 10)
        pshot("travel-lookalike")
        print("SFTRAVEL lookalike guard=\(guarded) names=\(element(safari, "label CONTAINS 'loginlab.localhost'").exists)")
        XCTAssertFalse(guarded && element(safari, "label CONTAINS 'loginlab.localhost'").exists,
                       "travel mode: no lookalike warning naming the hidden site")

        travel(app, on: false)
        open(page())
        signIn("tester@example.com", "demo-Local-orbit-21")
        let promptedAfter = savePrompt.waitForExistence(timeout: 12)
        pshot("travel-off-saved-site")
        print("SFTRAVEL after-off prompt=\(promptedAfter)")
        XCTAssertFalse(promptedAfter, "travel mode off: the saved login is known again (no save prompt)")
    }
}
