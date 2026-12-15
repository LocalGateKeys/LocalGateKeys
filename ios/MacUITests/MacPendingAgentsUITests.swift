import AppKit
import XCTest

/// docs/PENDING.md section 4, AI agents: the switch, the copied `claude mcp add` command, and the approval panel for
/// `lgk mcp` requests (Deny, Approve once, the 2-minute timeout, "Require Touch ID for each approval"). The MCP client
/// is a driver outside the runner (it follows the test log for "MAC-CHECK flag mcp-…" lines and runs `lgk mcp` from
/// the built app over stdio); it also checks that another program on `fill.sock` gets nothing. Without the driver
/// (`TEST_RUNNER_LGK_MCP_DRIVER=1`) the test is skipped.
final class MacPendingAgentsUITests: MacPendingUITestCase {
    private func flag(_ name: String) {
        print("MAC-CHECK flag \(name)")
        fflush(stdout)
    }

    /// The switch on the same row as `title` (the settings rows' switches have no label of their own).
    @MainActor
    func switchBeside(_ app: XCUIElement, _ title: String) -> XCUIElement? {
        let text = app.staticTexts[title].firstMatch
        guard text.waitForExistence(timeout: 5) else { return nil }
        // The switch is centred on the row (title and its detail): the first switch to the right, from the title's
        // top to a little below.
        let top = text.frame.minY
        let all = app.checkBoxes.allElementsBoundByIndex
        print("MAC-CHECK switches near '\(title)' at \(text.frame): \(all.map { "\($0.frame)" })")
        return all
            .filter { $0.frame.minX > text.frame.minX && $0.frame.midY > top - 12 && $0.frame.midY < top + 160 }
            .min { $0.frame.midY < $1.frame.midY }
    }

    @MainActor
    func panelButton(_ app: XCUIApplication, _ name: String, timeout: TimeInterval = 30) -> XCUIElement? {
        let b = app.buttons[name].firstMatch
        return b.waitForExistence(timeout: timeout) ? b : nil
    }

    @MainActor
    func testAIAgentsApprovalPanel() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LGK_MCP_DRIVER"] == "1", "no MCP driver running: run scripts/mac_agents_checks.sh (starts scripts/mac_mcp_driver.py)")
        let app = launch(["LGK_DEBUG_PRO": "1"])
        createVault(app)
        importCSV(app, try writeCSV())
        if app.buttons["Done"].firstMatch.waitForExistence(timeout: 10) { app.buttons["Done"].firstMatch.click() }
        // "AI agents may use this login" on Example.
        selectItem(app, "Example")
        app.windows.firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.6)).scroll(byDeltaX: 0, deltaY: -1500)
        sleep(1)
        let mayUse = switchBeside(app, "AI agents may use this login")
        XCTAssertNotNil(mayUse, "the login's AI agents switch")
        mayUse?.click()
        sleep(1)
        answerPasswordPrompt(app, timeout: 2)
        shot(app, "login-ai-agents-on")
        // Settings › Developer › Allow AI agents.
        openSettings(app, search: "Developer")
        let allow = switchBeside(app, "Allow AI agents to use LocalGateKeys")
        XCTAssertNotNil(allow, "Allow AI agents switch")
        allow?.click()
        sleep(2)
        if !app.staticTexts["Add LocalGateKeys to Claude Code (Terminal)"].firstMatch.exists {
            switchBeside(app, "Allow AI agents to use LocalGateKeys")?.click(); sleep(2)
        }
        dumpAll(app, "developer-agents-on")
        shot(app, "developer-agents-on")
        // The command: the Copy button under its title.
        let title = app.staticTexts["Add LocalGateKeys to Claude Code (Terminal)"].firstMatch
        XCTAssertTrue(title.waitForExistence(timeout: 5), "the command row")
        let copy = app.buttons.matching(NSPredicate(format: "label == 'Copy'")).allElementsBoundByIndex
            .filter { $0.frame.minY >= title.frame.minY }.min { $0.frame.minY < $1.frame.minY }
        clearClipboard()
        copy?.click()
        sleep(1)
        let command = clipboard() ?? ""
        print("MAC-CHECK copied command: \(command)")
        XCTAssertTrue(command.hasPrefix("claude mcp add localgatekeys -- \""), "claude mcp add command")
        XCTAssertTrue(command.hasSuffix("/Contents/MacOS/lgk\" mcp"), "points at the bundled lgk")

        // 1. list_sites, Deny.
        flag("mcp-deny")
        let deny = panelButton(app, "Deny")
        XCTAssertNotNil(deny, "list_sites shows the approval panel")
        sleep(1)
        shot(app, "panel-list-sites")
        if let w = app.windows.allElementsBoundByIndex.first(where: { $0.buttons["Deny"].exists }) { dumpAll(app, "panel", window: w) }
        deny?.click()
        // The next panel only after this one closed (else its own buttons are found while it goes away).
        _ = app.buttons["Deny"].firstMatch.waitForNonExistence(timeout: 10)
        let denied = driverReply("mcp-deny", timeout: 30)
        XCTAssertTrue(Self.refused(denied), "Deny refuses list_sites: \(denied.prefix(300))")
        XCTAssertFalse(denied.contains("\"sites\""), "a denied list_sites carries no sites")
        sleep(3)
        // 2. list_sites, Approve once.
        flag("mcp-approve")
        let approve = panelButton(app, "Approve once")
        XCTAssertNotNil(approve, "the second list_sites shows the panel")
        approve?.click()
        let approved = driverReply("mcp-approve", timeout: 30)
        print("MAC-CHECK approve once reply: \(approved.prefix(300))")
        XCTAssertTrue(approved.contains("sites"), "Approve once answers list_sites")
        sleep(3)
        // 3. request_login, no answer: refused after 120 s.
        flag("mcp-timeout")
        let pending = panelButton(app, "Approve once")
        XCTAssertNotNil(pending, "request_login shows the panel")
        shot(app, "panel-request-login")
        if let w = app.windows.allElementsBoundByIndex.first(where: { $0.buttons["Deny"].exists }) { dumpAll(app, "panel-login", window: w) }
        let gone = app.buttons["Approve once"].firstMatch.waitForNonExistence(timeout: 135)
        print("MAC-CHECK panel closed by the timeout: \(gone)")
        XCTAssertTrue(gone, "the panel closes after 2 minutes without an answer")
        let timedOut = driverReply("mcp-timeout", timeout: 30)
        XCTAssertTrue(Self.refused(timedOut), "request_login is refused after the timeout: \(timedOut.prefix(300))")
        XCTAssertFalse(timedOut.contains("\"grant\""), "no grant after the timeout")
        sleep(3)
        // 4. Require Touch ID for each approval: Approve once asks for Touch ID, or the master password when Touch ID
        // is not set up (as in this test vault).
        openSettings(app, search: "Developer")
        let touch = switchBeside(app, "Require Touch ID for each approval")
        XCTAssertNotNil(touch, "Require Touch ID switch")
        touch?.click()
        sleep(1)
        print("MAC-CHECK require Touch ID switch: \(touch?.value ?? "<none>")")
        flag("mcp-touchid")
        let approve2 = panelButton(app, "Approve once")
        XCTAssertNotNil(approve2)
        approve2?.click()
        sleep(2)
        shot(app, "panel-verify")
        if let w = app.windows.allElementsBoundByIndex.first(where: { $0.buttons["Deny"].exists }) { dumpAll(app, "panel-verify", window: w) }
        let pw = app.secureTextFields["Master password"].firstMatch
        let asked = pw.waitForExistence(timeout: 10)
        print("MAC-CHECK approval asked for verification (master password field): \(asked)")
        XCTAssertTrue(asked, "with Require Touch ID on, Approve once asks again (master password: no Touch ID here)")
        if asked {
            // A wrong password first.
            pw.click(); pw.typeText("not the password 1\r")
            sleep(3)
            shot(app, "panel-wrong-password")
            if let w = app.windows.allElementsBoundByIndex.first(where: { $0.buttons["Deny"].exists }) { dumpAll(app, "panel-wrong", window: w) }
            pw.click(); pw.typeKey("a", modifierFlags: .command); pw.typeText(Self.master + "\r")
            sleep(3)
            // The wrong password released nothing; the right one released the answer.
            let verified = driverReply("mcp-touchid", timeout: 30)
            XCTAssertFalse(Self.refused(verified), "the right password releases request_login: \(verified.prefix(300))")
            XCTAssertTrue(verified.contains("\"grant\""), "the released answer carries the grant")
        }
        // 5. fill.sock from another program, then the end (fill_login waits up to 60 s for Safari).
        flag("mcp-fill")
        sleep(70)
        flag("mcp-end")
        sleep(5)
    }

    /// A tool result marked `"isError": true` (a success carries `"isError": false`, so the key alone says nothing).
    static func refused(_ reply: String) -> Bool {
        reply.range(of: #""isError"\s*:\s*true"#, options: .regularExpression) != nil
    }

    /// The driver's reply to the tool call it ran for `flag` (it writes `<LGK_MCP_OUT>/<flag>.json`).
    func driverReply(_ flag: String, timeout: TimeInterval = 180) -> String {
        let out = ProcessInfo.processInfo.environment["LGK_MCP_OUT"] ?? ""
        let file = URL(fileURLWithPath: out).appendingPathComponent(flag + ".json")
        let end = Date().addingTimeInterval(timeout)
        while Date() < end {
            if let text = try? String(contentsOf: file, encoding: .utf8), !text.isEmpty { return text }
            usleep(500_000)
        }
        return ""
    }

    /// The "AI agents may use this login" switch on `title`'s detail, turned on.
    @MainActor
    func allowAgents(_ app: XCUIApplication, on title: String) {
        selectItem(app, title)
        app.windows.firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.6)).scroll(byDeltaX: 0, deltaY: -1500)
        sleep(1)
        let mayUse = switchBeside(app, "AI agents may use this login")
        XCTAssertNotNil(mayUse, "\(title): the login's AI agents switch")
        mayUse?.click(); sleep(1)
        answerPasswordPrompt(app, timeout: 2)
    }

    /// mac-5: travel mode on: an AI agent's list_sites leaves out the hidden login and request_login for it is refused.
    @MainActor
    func testMac5TravelModeHidesLoginsFromAgents() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LGK_MCP_DRIVER"] == "1", "no MCP driver running: run scripts/mac_agents_checks.sh (starts scripts/mac_mcp_driver.py)")
        let app = launch(["LGK_DEBUG_PRO": "1"])
        createVault(app)
        let manage = app.windows.firstMatch.buttons["Manage collections"].firstMatch
        if manage.waitForExistence(timeout: 5) {
            manage.click(); sleep(1)
            let starters = app.buttons["Add starter collections"].firstMatch
            if starters.waitForExistence(timeout: 5) { starters.click(); sleep(1) }
            let done = app.sheets.buttons["Done"].firstMatch
            if done.exists { done.click() } else { app.typeKey(.escape, modifierFlags: []) }
            sleep(1)
        }
        importCSV(app, try writeCSV())
        if app.buttons["Done"].firstMatch.waitForExistence(timeout: 10) { app.buttons["Done"].firstMatch.click() }
        sleep(1)
        allowAgents(app, on: "Shop")
        allowAgents(app, on: "Bank")
        openSettings(app, search: "Developer")
        // The setting stays on this Mac between tests: turn it on only when its command row is not shown.
        if !app.staticTexts["Add LocalGateKeys to Claude Code (Terminal)"].firstMatch.waitForExistence(timeout: 2) {
            let allow = switchBeside(app, "Allow AI agents to use LocalGateKeys")
            XCTAssertNotNil(allow, "Allow AI agents switch")
            allow?.click(); sleep(2)
        }
        // Before travel mode: both listed.
        flag("mcp-list-before")
        panelButton(app, "Approve once")?.click()
        let before = driverReply("mcp-list-before")
        print("MAC-CHECK mac5 list before: \(before)")
        XCTAssertTrue(before.contains("bank.example.io") || before.contains("example.io"), "Bank listed before travel mode")
        // Hide Bank with travel mode (the Travel starter collection, added at the start).
        selectItem(app, "Bank")
        app.typeKey("e", modifierFlags: .command); sleep(2)
        answerPasswordPrompt(app, timeout: 2)
        let box = app.windows.firstMatch.checkBoxes["Travel"].firstMatch
        _ = box.waitForExistence(timeout: 25)   // the edit asks for the master password first (an agent login); flip checks it
        flip(box)
        app.buttons["Save"].firstMatch.click(); sleep(2)
        answerPasswordPrompt(app, timeout: 2)
        openSettings(app, search: "Travel")
        let toggle = app.checkBoxes["Travel mode"].firstMatch
        XCTAssertTrue(toggle.waitForExistence(timeout: 5), "Travel mode switch")
        flip(toggle)
        let travelBox = app.windows.firstMatch.checkBoxes["Travel"].firstMatch
        XCTAssertTrue(travelBox.waitForExistence(timeout: 5)); flip(travelBox)
        app.windows.firstMatch.buttons["Save"].firstMatch.click(); sleep(2)
        XCTAssertTrue(any(app, containing: "hidden on this device").exists, "travel mode saved")
        // A new agent session: list_sites asks again; Bank is gone, Shop stays.
        flag("mcp-list-travel")
        panelButton(app, "Approve once")?.click()
        let after = driverReply("mcp-list-travel")
        print("MAC-CHECK mac5 list in travel mode: \(after)")
        XCTAssertFalse(after.isEmpty, "list_sites answered")
        XCTAssertFalse(after.contains("example.io"), "the travel-hidden Bank is not listed")
        XCTAssertTrue(after.contains("example.org"), "Shop still listed")
        // request_login for the hidden login: refused without a panel.
        flag("mcp-request:bank.example.io")
        let panel = app.buttons["Approve once"].firstMatch.waitForExistence(timeout: 8)
        if panel { app.buttons["Deny"].firstMatch.click() }
        let refused = driverReply("mcp-request:bank.example.io")
        print("MAC-CHECK mac5 request hidden login: panel=\(panel) reply=\(refused)")
        XCTAssertFalse(panel, "no approval is offered for a travel-hidden login")
        XCTAssertTrue(Self.refused(refused), "request_login for the hidden login is refused")
        flag("mcp-end")
    }
}
