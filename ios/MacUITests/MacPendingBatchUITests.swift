import AppKit
import CoreImage
import XCTest

// PENDING.md checks, 2026-11-20 run (see the class below).

/// docs/PENDING.md section 4, 9a and section 10 "Mac app by hand" (mac-2, mac-3 export checklist, mac-6, mac-9,
/// mac-10), on a real vault in the uitest container. Run through
/// `scripts/mac_ui_checks.sh MacPendingBatchUITests/<test>`.
final class MacPendingBatchUITests: MacPendingUITestCase {

    // MARK: helpers

    /// A QR code image of `text` on the general pasteboard (for Scan QR code › Paste image).
    func pasteQRImage(_ text: String) {
        let f = CIFilter(name: "CIQRCodeGenerator")!
        f.setValue(text.data(using: .utf8), forKey: "inputMessage")
        let img = f.outputImage!.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        let pad = CIImage(color: .white).cropped(to: img.extent.insetBy(dx: -50, dy: -50))
        let rep = NSBitmapImageRep(ciImage: img.composited(over: pad))
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setData(rep.representation(using: .png, properties: [:])!, forType: .png)
    }

    /// A Google Authenticator export (`otpauth-migration://offline?data=…`, protobuf MigrationPayload) of TOTP accounts.
    func migrationURI(_ accounts: [(issuer: String, name: String, secret: [UInt8])], googleLayout: Bool = false) -> String {
        func varint(_ v: Int) -> [UInt8] {
            var v = UInt64(v); var out: [UInt8] = []
            repeat { var b = UInt8(v & 0x7F); v >>= 7; if v != 0 { b |= 0x80 }; out.append(b) } while v != 0
            return out
        }
        func bytes(_ field: Int, _ data: [UInt8]) -> [UInt8] { varint(field << 3 | 2) + varint(data.count) + data }
        func number(_ field: Int, _ v: Int) -> [UInt8] { varint(field << 3) + varint(v) }
        var payload: [UInt8] = []
        for a in accounts {
            let otp = bytes(1, a.secret) + bytes(2, Array(a.name.utf8)) + bytes(3, Array(a.issuer.utf8))
                + number(4, 1) + number(5, 1) + number(6, 2)   // SHA1, six digits, TOTP
            payload += bytes(1, otp)
        }
        // Google's MigrationPayload: version 2, batch_size 3, batch_index 4, batch_id 5 (the app reads this layout since
        // the 2026-11-20 fix; `googleLayout` is kept for the probe call).
        _ = googleLayout
        payload += number(2, 1) + number(3, 1) + number(4, 0) + number(5, 7)
        let b64 = Data(payload).base64EncodedString()
        let escaped = b64.addingPercentEncoding(withAllowedCharacters: CharacterSet.alphanumerics)!
        return "otpauth-migration://offline?data=\(escaped)"
    }

    @MainActor
    func importDone(_ app: XCUIApplication) throws {
        importCSV(app, try writeCSV())
        if app.buttons["Done"].firstMatch.waitForExistence(timeout: 10) { app.buttons["Done"].firstMatch.click() }
        sleep(1)
    }

    /// Sidebar › Manage collections › Add starter collections (Personal, Work, Travel, Emergency).
    @MainActor
    func addStarterCollections(_ app: XCUIApplication) {
        let manage = app.windows.firstMatch.buttons["Manage collections"].firstMatch
        XCTAssertTrue(manage.waitForExistence(timeout: 5), "Manage collections")
        manage.click(); sleep(1)
        let starters = app.buttons["Add starter collections"].firstMatch
        if starters.waitForExistence(timeout: 5) { starters.click(); sleep(1) } else { dumpAll(app, "no-starters") }
        let done = app.sheets.buttons["Done"].firstMatch
        if done.exists { done.click() } else { app.typeKey(.escape, modifierFlags: []) }
        sleep(1)
    }

    /// Ticks `collection` in the open editor's Collections picker and saves.
    @MainActor
    func tickCollectionAndSave(_ app: XCUIApplication, _ collection: String) {
        sleep(2)
        let box = app.windows.firstMatch.checkBoxes[collection].firstMatch
        // The editor is long and built lazily: the Collections picker exists only once scrolled into view.
        var scrolls = 0
        while !box.waitForExistence(timeout: 2) && scrolls < 12 {
            app.windows.firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.5)).scroll(byDeltaX: 0, deltaY: -250)
            scrolls += 1
        }
        if !box.waitForExistence(timeout: 5) { dumpAll(app, "no-\(collection)-checkbox"); shot(app, "no-\(collection)-checkbox") }
        XCTAssertTrue(box.exists, "the editor's \(collection) checkbox")
        flip(box)
        XCTAssertEqual("\(box.value ?? "")", "1", "\(collection) ticked")
        app.buttons["Save"].firstMatch.click()
        sleep(2)
        answerPasswordPrompt(app, timeout: 2)
        if app.windows.firstMatch.buttons["Save"].exists {
            dumpAll(app, "save-still-open"); shot(app, "save-still-open")
            app.typeKey("s", modifierFlags: .command); sleep(2)
        }
    }

    @MainActor
    func putInCollection(_ app: XCUIApplication, _ title: String, _ collection: String) {
        selectItem(app, title)
        app.typeKey("e", modifierFlags: .command); sleep(1)
        answerPasswordPrompt(app, timeout: 2)
        tickCollectionAndSave(app, collection)
    }

    /// Settings › Travel mode on, hiding `collection`.
    @MainActor
    func travelOn(_ app: XCUIApplication, hiding collection: String) {
        openSettings(app, search: "Travel")
        let toggle = app.checkBoxes["Travel mode"].firstMatch
        XCTAssertTrue(toggle.waitForExistence(timeout: 5), "Travel mode switch")
        flip(toggle)
        let box = app.windows.firstMatch.checkBoxes[collection].firstMatch
        XCTAssertTrue(box.waitForExistence(timeout: 5), "travel mode's \(collection) checkbox")
        flip(box)
        let save = app.windows.firstMatch.buttons["Save"].firstMatch
        XCTAssertTrue(save.waitForExistence(timeout: 3), "travel mode Save")
        save.click(); sleep(2)
        dumpAll(app, "travel-saved")
        XCTAssertTrue(any(app, containing: "hidden on this device").exists, "travel mode saved")
    }

    func row(_ app: XCUIApplication, _ title: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", title + ",")).firstMatch
    }

    @MainActor
    func openScanSheet(_ app: XCUIApplication) {
        allItems(app).click(); sleep(1)
        app.buttons["New item"].firstMatch.click(); sleep(1)
        let scanButton = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Scan QR code'")).firstMatch
        XCTAssertTrue(scanButton.waitForExistence(timeout: 5), "New item › Scan QR code…")
        scanButton.click(); sleep(2)
        let paste = app.buttons["Paste image"].firstMatch
        if paste.waitForExistence(timeout: 3) { paste.click() } else { app.typeKey("v", modifierFlags: .command) }
        sleep(3)
    }

    @MainActor
    func dumpSheets(_ app: XCUIApplication, _ tag: String) {
        dumpAll(app, tag)
        for (i, s) in app.sheets.allElementsBoundByIndex.enumerated() { dumpAll(app, "\(tag)-sheet\(i)", window: s) }
        shot(app, tag)
    }

    // MARK: mac-6

    /// mac-6: a reminder on a note; travel mode hides the note; the window is closed and opened again.
    @MainActor
    func testMac6ReminderSurvivesTravelMode() throws {
        let app = launch(["LGK_DEBUG_PRO": "1", "LGK_MAC_OWNER_CHECK": "pass"])
        createVault(app)
        addStarterCollections(app)
        app.buttons["New item"].firstMatch.click()
        let kind = app.buttons.matching(NSPredicate(format: "label CONTAINS 'Secure note'")).firstMatch
        XCTAssertTrue(kind.waitForExistence(timeout: 5)); kind.click()
        let title = app.textFields["Title"].firstMatch
        XCTAssertTrue(title.waitForExistence(timeout: 5)); title.click(); title.typeText("Trip note")
        let note = app.windows.firstMatch.textViews["Note"].firstMatch
        if note.exists { note.click(); note.typeText("Passport renewal") }
        tickCollectionAndSave(app, "Travel")
        selectItem(app, "Trip note")
        dumpAll(app, "mac6-detail"); shot(app, "mac6-detail")
        let add = app.buttons["Add reminder"].firstMatch
        XCTAssertTrue(add.waitForExistence(timeout: 5), "Add reminder")
        add.click(); sleep(1)
        app.buttons["Add"].firstMatch.click(); sleep(2)
        dumpAll(app, "mac6-reminder")
        let due = any(app, containing: "Due ")
        XCTAssertTrue(due.exists, "the reminder is set")
        print("MAC-CHECK mac6 reminder: \(due.label)")
        travelOn(app, hiding: "Travel")
        allItems(app).click(); sleep(1)
        XCTAssertFalse(row(app, "Trip note").exists, "the note is hidden")
        // Close the window and open it again.
        app.typeKey("w", modifierFlags: .command); sleep(2)
        print("MAC-CHECK mac6 windows after close: \(app.windows.count)")
        // The menu bar panel's "Open LocalGateKeys".
        let status = app.statusItems.firstMatch
        if status.exists { status.click(); sleep(2) }
        let open = app.buttons["Open LocalGateKeys"].firstMatch
        if open.waitForExistence(timeout: 3) { open.click() } else { app.activate() }
        sleep(3)
        print("MAC-CHECK mac6 windows after reopen: \(app.windows.count) viaPanel=\(open.exists)")
        if app.buttons["Unlock"].firstMatch.exists { type(app, secure: "Master password", Self.master); app.buttons["Unlock"].click(); sleep(3) }
        dumpAll(app, "mac6-reopened"); shot(app, "mac6-reopened")
        XCTAssertTrue(app.windows.firstMatch.exists, "the window is back")
        // Travel mode off: the owner check (Touch ID or the Mac password) is answered by the debug hook
        // `LGK_MAC_OWNER_CHECK=pass`, since nobody is at the keyboard.
        openSettings(app, search: "Travel")
        let toggle = app.checkBoxes["Travel mode"].firstMatch
        XCTAssertTrue(toggle.waitForExistence(timeout: 5))
        toggle.click(); sleep(3)
        for b in ["Save", "Turn off"] where app.windows.firstMatch.buttons[b].firstMatch.exists {
            app.windows.firstMatch.buttons[b].firstMatch.click(); sleep(2)
        }
        shot(app, "mac6-travel-off")
        print("MAC-CHECK mac6 travel off: switch=\(toggle.value ?? "")")
        allItems(app).click(); sleep(1)
        XCTAssertTrue(row(app, "Trip note").waitForExistence(timeout: 5), "the note is back")
        selectItem(app, "Trip note"); sleep(1)
        dumpAll(app, "mac6-after-off"); shot(app, "mac6-after-off")
        let dueAfter = any(app, containing: "Due ")
        print("MAC-CHECK mac6 reminder after travel off: \(dueAfter.exists ? dueAfter.label : "<none>")")
        XCTAssertTrue(dueAfter.exists, "the reminder is still there after travel mode is off")
    }

    // MARK: mac-9 and mac-3

    /// mac-9: travel mode hides Shop; scanning Shop's QR code goes straight to a new login; the export checklist never
    /// offers Shop.
    @MainActor
    func testMac9TravelHiddenLoginNotOfferedByScan() throws {
        let app = launch(["LGK_DEBUG_PRO": "1"])
        createVault(app)
        try importDone(app)
        addStarterCollections(app)
        putInCollection(app, "Shop", "Travel")
        travelOn(app, hiding: "Travel")
        allItems(app).click(); sleep(1)
        XCTAssertFalse(row(app, "Shop").exists, "Shop hidden")
        // One code: issuer Shop, account bob (Shop's exact match).
        pasteQRImage("otpauth://totp/Shop:bob?secret=KRSXG5CTMVRXEZLU&issuer=Shop")
        openScanSheet(app)
        dumpSheets(app, "mac9-single")
        XCTAssertFalse(any(app, containing: "Add this 2FA key to one of these logins").exists, "no chooser")
        XCTAssertFalse(app.buttons.matching(NSPredicate(format: "label CONTAINS 'Shop' AND label CONTAINS 'bob'")).firstMatch.exists
                       && any(app, "Add key").exists, "Shop not listed")
        XCTAssertTrue(any(app, containing: "New website login").exists || app.textFields["Title"].firstMatch.exists,
                      "straight to a new login")
        // Leave the new login.
        for b in ["Cancel", "Discard"] where app.buttons[b].firstMatch.exists { app.buttons[b].firstMatch.click(); sleep(1) }
        if app.buttons["Discard"].firstMatch.exists { app.buttons["Discard"].firstMatch.click(); sleep(1) }
        // An export with Shop:bob and Mail:carol.
        pasteQRImage(migrationURI([("Shop", "bob", Array("shop-secret-12345678".utf8)), ("Mail", "carol", Array("mail-secret-12345678".utf8))]))
        openScanSheet(app)
        dumpSheets(app, "mac9-checklist")
        XCTAssertTrue(any(app, containing: "accounts in this export").exists, "the export checklist")
        let pops = app.popUpButtons.allElementsBoundByIndex
        print("MAC-CHECK mac9 pickers: \(pops.map { "\($0.value ?? "")" })")
        var offered: [String] = []
        for p in pops {
            p.click(); sleep(1)
            offered += p.menuItems.allElementsBoundByIndex.map(\.title)
            app.typeKey(.escape, modifierFlags: [])
            sleep(1)
        }
        print("MAC-CHECK mac9 checklist targets: \(offered)")
        XCTAssertTrue(offered.contains("Add to Mail"), "visible Mail offered")
        XCTAssertFalse(offered.contains { $0.contains("Shop") }, "hidden Shop never offered")
        app.sheets.buttons["Cancel"].firstMatch.click(); sleep(1)
    }

    /// mac-3: the export checklist with a strict target (Shop, "Always ask for the master password") asks once.
    @MainActor
    func testMac3ExportChecklistStrictTargetAsksOnce() throws {
        let app = launch(["LGK_DEBUG_PRO": "1"])
        createVault(app)
        try importDone(app)
        selectItem(app, "Shop")
        let strict = app.checkBoxes["Always ask for the master password"].firstMatch
        if !strict.waitForExistence(timeout: 3) {
            app.windows.firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.6)).scroll(byDeltaX: 0, deltaY: -800)
        }
        XCTAssertTrue(strict.waitForExistence(timeout: 3))
        flip(strict); answerPasswordPrompt(app, timeout: 3)
        XCTAssertEqual("\(strict.value ?? "")", "1", "Shop is strict")
        // Probe: an export laid out as Google's MigrationPayload (version 1, batch_size 1, batch_index 0).
        pasteQRImage(migrationURI([("Shop", "bob", Array("shop-secret-12345678".utf8))], googleLayout: true))
        openScanSheet(app)
        dumpSheets(app, "mac3-google-layout")
        print("MAC-CHECK google layout malformed: \(any(app, containing: "Malformed migration data").exists)")
        app.sheets.buttons["Cancel"].firstMatch.click(); sleep(1)
        pasteQRImage(migrationURI([("Shop", "bob", Array("shop-secret-12345678".utf8)), ("Mail", "carol", Array("mail-secret-12345678".utf8))]))
        openScanSheet(app)
        dumpSheets(app, "mac3-checklist")
        let pops = app.popUpButtons.allElementsBoundByIndex.map { "\($0.value ?? "")" }
        print("MAC-CHECK mac3 targets: \(pops)")
        XCTAssertTrue(pops.contains("Add to Shop"), "Shop is the target")
        let addAll = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Add 2 accounts'")).firstMatch
        XCTAssertTrue(addAll.waitForExistence(timeout: 3), "Add 2 accounts")
        addAll.click(); sleep(2)
        dumpSheets(app, "mac3-ask")
        XCTAssertEqual(passwordPrompts(app), 1, "one master-password prompt")
        XCTAssertTrue(answerPasswordPrompt(app), "answered"); sleep(3)
        dumpSheets(app, "mac3-after")
        XCTAssertEqual(passwordPrompts(app), 0, "no second prompt")
        for b in ["Done", "OK"] where app.buttons[b].firstMatch.exists { app.buttons[b].firstMatch.click(); sleep(1) }
        selectItem(app, "Shop")
        XCTAssertTrue(any(app, "2FA code").waitForExistence(timeout: 5), "Shop got its key")
        selectItem(app, "Mail")
        XCTAssertTrue(any(app, "2FA code").waitForExistence(timeout: 5), "Mail got its key")
    }

    func passwordPrompts(_ app: XCUIApplication) -> Int {
        app.secureTextFields.matching(NSPredicate(format: "label CONTAINS 'assword' OR placeholderValue CONTAINS 'assword'")).count
    }

    // MARK: section 4: menu bar and CXF

    @MainActor
    func testMenuBarTravelAndCXFAsksFirst() throws {
        let app = launch(["LGK_DEBUG_PRO": "1"])
        createVault(app)
        try importDone(app)
        addStarterCollections(app)
        putInCollection(app, "Bank", "Travel")
        travelOn(app, hiding: "Travel")
        let status = app.statusItems.firstMatch.exists ? app.statusItems.firstMatch : app.menuBars.statusItems.firstMatch
        print("MAC-CHECK status item exists: \(status.exists)")
        if status.exists {
            status.click(); sleep(2)
            dumpAll(app, "menubar-app", window: app)
            let field = app.textFields.matching(NSPredicate(format: "placeholderValue == 'Search your vault' OR label == 'Search your vault'"))
                .allElementsBoundByIndex.first { !$0.frame.isEmpty && $0.frame.minY < 60 } ?? app.textFields["Search your vault"].firstMatch
            print("MAC-CHECK menubar field frame \(field.frame)")
            field.click(); field.typeText("Bank"); sleep(1)
            dumpAll(app, "menubar-bank", window: app); shot(app, "menubar-bank")
            let nothing = any(app, "Nothing matches.").exists
            field.typeKey("a", modifierFlags: .command); field.typeText("Shop"); sleep(1)
            dumpAll(app, "menubar-shop", window: app); shot(app, "menubar-shop")
            print("MAC-CHECK menubar Bank -> Nothing matches: \(nothing); Shop row: \(row(app, "Shop").exists)")
            XCTAssertTrue(nothing, "the panel finds no hidden Bank")
            app.typeKey(.escape, modifierFlags: [])
            sleep(1)
        }
        // CXF export asks for the master password before anything else.
        app.windows.firstMatch.buttons["Import & export"].firstMatch.click(); sleep(1)
        let exports = app.buttons.matching(NSPredicate(format: "label == 'Export…'")).allElementsBoundByIndex
        XCTAssertEqual(exports.count, 3, "three Export… buttons")
        if exports.count == 3 {
            exports[2].click(); sleep(2)
            dumpSheets(app, "cxf-first")
            // The sheet's Export… (after choosing items): the master password before the save panel.
            app.sheets.buttons["Select all"].firstMatch.click(); sleep(1)
            app.sheets.buttons["Export…"].firstMatch.click(); sleep(2)
            dumpSheets(app, "cxf-export-clicked")
            let savePanel = app.sheets.buttons["Save"].firstMatch.exists || app.dialogs.firstMatch.exists
            print("MAC-CHECK cxf prompts=\(passwordPrompts(app)) savePanel=\(savePanel)")
            XCTAssertEqual(passwordPrompts(app), 1, "CXF export asks for the master password before the file is written")
            XCTAssertTrue(answerPasswordPrompt(app)); sleep(3)
            dumpSheets(app, "cxf-after-password")
            for (i, w) in app.windows.allElementsBoundByIndex.enumerated() { dumpAll(app, "cxf-win-\(i)", window: w) }
            app.typeKey(.escape, modifierFlags: []); sleep(1)
            let cancel = app.sheets.buttons["Cancel"].firstMatch
            if cancel.exists { cancel.click() }
        }
    }

    // MARK: mac-10

    @MainActor
    func testMac10TravelHidesSSHKeyInDeveloper() throws {
        // Two real ed25519 keys (the runner makes them), so the agent can list them.
        let keyDir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("lgk-mac10-\(UUID().uuidString.prefix(6))")
        try FileManager.default.createDirectory(at: keyDir, withIntermediateDirectories: true)
        func run(_ tool: String, _ args: [String], env: [String: String] = [:]) -> String {
            let p = Process(); p.executableURL = URL(fileURLWithPath: tool); p.arguments = args
            if !env.isEmpty { p.environment = ProcessInfo.processInfo.environment.merging(env) { $1 } }
            let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
            try? p.run(); p.waitUntilExit()
            return String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        }
        var fingerprints: [String: String] = [:]
        for name in ["deploy", "visible"] {
            let file = keyDir.appendingPathComponent(name).path
            _ = run("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "\(name)@lgk-test", "-f", file])
            fingerprints[name] = run("/usr/bin/ssh-keygen", ["-lf", file + ".pub"]).split(separator: " ").dropFirst().first.map(String.init)
        }
        print("MAC-CHECK mac10 fingerprints: \(fingerprints)")
        let app = launch(["LGK_DEBUG_PRO": "1"])
        createVault(app)
        addStarterCollections(app)
        for (name, file) in [("Deploy key", "deploy"), ("Visible key", "visible")] {
            allItems(app).click(); sleep(1)
            app.buttons["New item"].firstMatch.click()
            let kind = app.buttons.matching(NSPredicate(format: "label == '7, SSH key'")).firstMatch
            XCTAssertTrue(kind.waitForExistence(timeout: 5)); kind.click()
            let title = app.textFields["Title"].firstMatch
            if !title.waitForExistence(timeout: 5) { dumpAll(app, "mac10-no-title-\(name)"); shot(app, "mac10-no-title") }
            title.click(); title.typeText(name)
            let pem = (try? String(contentsOfFile: keyDir.appendingPathComponent(file).path, encoding: .utf8)) ?? ""
            let field = [app.textViews["Private key"].firstMatch, app.secureTextFields["Private key"].firstMatch,
                         app.textFields["Private key"].firstMatch].first { $0.exists }
            XCTAssertNotNil(field, "the Private key field")
            if let field {
                NSPasteboard.general.clearContents(); NSPasteboard.general.setString(pem, forType: .string)
                field.click(); app.typeKey("v", modifierFlags: .command); sleep(1)
                NSPasteboard.general.clearContents()
            }
            // The long pasted key pushes the Collections picker out of the (lazy) editor: scroll down to it first.
            if name == "Deploy key" {
                for _ in 0..<6 where !app.windows.firstMatch.checkBoxes["Travel"].firstMatch.exists {
                    app.windows.firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.75, dy: 0.6)).scroll(byDeltaX: 0, deltaY: -400)
                    usleep(300_000)
                }
                tickCollectionAndSave(app, "Travel")
            } else { app.buttons["Save"].firstMatch.click(); sleep(2) }
            dumpAll(app, "mac10-saved-\(name)")
        }
        openDeveloper(app)
        // The SSH agent on (the row's switch).
        let header = any(app, "SSH agent")
        if header.exists {
            let sw = app.checkBoxes.allElementsBoundByIndex
                .filter { $0.frame.minX > header.frame.minX && abs($0.frame.midY - header.frame.midY) < 60 }.first
            if let sw, "\(sw.value ?? "")" != "1" { sw.click(); sleep(2) }
        }
        dumpAll(app, "mac10-dev-before"); shot(app, "mac10-dev-before")
        XCTAssertTrue(any(app, "Deploy key").exists, "listed before travel mode")
        let home = String(cString: getpwuid(getuid())!.pointee.pw_dir)
        let sock = home + "/Library/Group Containers/D8636PBGZ6.app.localgatekeys.uitest.localgatekeys/agent.sock"
        let before = run("/usr/bin/ssh-add", ["-l"], env: ["SSH_AUTH_SOCK": sock])
        print("MAC-CHECK mac10 ssh-add -l before travel mode: \(before)")
        travelOn(app, hiding: "Travel")
        openDeveloper(app)
        dumpAll(app, "mac10-dev-after"); shot(app, "mac10-dev-after")
        XCTAssertTrue(any(app, "Visible key").exists, "the other key still listed")
        XCTAssertFalse(any(app, "Deploy key").exists, "the hidden key is not listed")
        let after = run("/usr/bin/ssh-add", ["-l"], env: ["SSH_AUTH_SOCK": sock])
        print("MAC-CHECK mac10 ssh-add -l in travel mode: \(after)")
        // The runner may not reach the socket in another app's group container (macOS privacy: "Operation not
        // permitted"); then only the Developer list is checked here.
        if !before.contains("Operation not permitted"), let deploy = fingerprints["deploy"], let visible = fingerprints["visible"] {
            XCTAssertTrue(before.contains(deploy), "the agent listed the deploy key before travel mode")
            XCTAssertFalse(after.contains(deploy), "ssh-add -l does not list the travel-hidden key")
            XCTAssertTrue(after.contains(visible), "ssh-add -l still lists the other key")
        } else {
            // Say so instead of passing: the agent socket itself was not checked on this run.
            throw XCTSkip(fingerprints["deploy"] == nil || fingerprints["visible"] == nil
                          ? "ssh-keygen made no fingerprints: only the Developer list was checked"
                          : "the agent socket is not reachable from the runner: only the Developer list was checked")
        }
    }

    /// Settings › Advanced, scrolled to "SSH keys in your vault".
    @MainActor
    func openDeveloper(_ app: XCUIApplication) {
        openSettings(app, search: "")
        let clear = app.windows.firstMatch.buttons["Clear search"].firstMatch; if clear.exists { clear.click(); sleep(1) }
        let adv = app.windows.firstMatch.descendants(matching: .any).matching(NSPredicate(format: "label == 'Advanced'")).firstMatch
        if adv.exists { adv.click(); sleep(2) }
        let header = any(app, "SSH keys in your vault")
        for _ in 0..<12 where !(header.exists && header.isHittable) {
            app.windows.firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.6)).scroll(byDeltaX: 0, deltaY: -300)
            usleep(300_000)
        }
        sleep(1)
    }

    // MARK: mac-2

    @MainActor
    func testMac2QuickLookThenLock() throws {
        let app = launch(["LGK_DEBUG_PRO": "1", "LGK_MAC_SEED_DOCUMENT": "Scan copy.pdf"])
        createVault(app)
        // The seed runs when the window appears unlocked: relaunch once so it is added.
        app.terminate()
        let app2 = launch(["LGK_DEBUG_PRO": "1", "LGK_MAC_SEED_DOCUMENT": "Scan copy.pdf", "LGK_MAC_OPEN_COPIES_PROBE": "1"])
        if app2.buttons["Unlock"].waitForExistence(timeout: 10) {
            type(app2, secure: "Master password", Self.master); app2.buttons["Unlock"].click(); sleep(4)
        }
        selectItem(app2, "Scan copy")
        let ql = app2.buttons["Quick Look"].firstMatch
        XCTAssertTrue(ql.waitForExistence(timeout: 5), "Quick Look")
        ql.click(); sleep(1)
        answerPasswordPrompt(app2, timeout: 2)
        for b in ["Confirm"] where app2.buttons[b].firstMatch.exists { app2.buttons[b].firstMatch.click(); sleep(1) }
        sleep(3)
        shot(app2, "mac2-preview")
        let copies = URL(fileURLWithPath: String(cString: getpwuid(getuid())!.pointee.pw_dir))
            .appendingPathComponent("Library/Containers/app.localgatekeys.uitest.app/Data/tmp/LocalGateKeys open copies")
        func list() -> String {
            guard let e = FileManager.default.enumerator(atPath: copies.path) else { return "<unreadable>" }
            return "\((e.allObjects as? [String]) ?? [])"
        }
        print("MAC-CHECK mac2 open copies while previewing: \(list())")
        app2.typeKey("l", modifierFlags: .command)
        XCTAssertTrue(app2.buttons["Unlock"].waitForExistence(timeout: 10), "locked with the preview open")
        sleep(2)
        shot(app2, "mac2-locked")
        print("MAC-CHECK mac2 open copies after Cmd-L: \(list())")
        // The app's own view of the folder (the runner cannot read it once locked): the debug probe.
        let board = NSPasteboard(name: NSPasteboard.Name("lgk-debug-copies"))
        sleep(2)
        let afterLock = board.string(forType: .string) ?? "<no probe>"
        print("MAC-CHECK mac2 probe after Cmd-L: \(afterLock)")
        XCTAssertTrue(afterLock.hasPrefix("open-copies=0"), "the open-copies folder is empty after Cmd-L: \(afterLock)")
    }

    // MARK: Safari index after an unlock with no edit

    /// PENDING section 10: unlock and make no edit; the Safari extension's index still holds the saved logins. The
    /// debug hook `LGK_MAC_SAFARI_INDEX_PROBE` reports the index's entry count on the "lgk-debug" pasteboard.
    @MainActor
    func testUnlockWithNoEditKeepsTheSafariIndex() throws {
        let board = NSPasteboard(name: NSPasteboard.Name("lgk-debug"))
        let app = launch(["LGK_DEBUG_PRO": "1"])
        createVault(app)
        try importDone(app)
        app.terminate()
        board.clearContents()
        let app2 = launch(["LGK_DEBUG_PRO": "1", "LGK_MAC_SAFARI_INDEX_PROBE": "1"])
        XCTAssertTrue(app2.buttons["Unlock"].waitForExistence(timeout: 10), "locked at launch")
        type(app2, secure: "Master password", Self.master); app2.buttons["Unlock"].click()
        var report = ""
        for _ in 0..<30 where report.isEmpty { sleep(1); report = board.string(forType: .string) ?? "" }
        print("MAC-CHECK safari index after unlock with no edit: \(report)")
        XCTAssertTrue(report.hasPrefix("safari-index entries="), report)
        let count = Int(report.split(separator: " ")[1].dropFirst("entries=".count)) ?? 0
        XCTAssertGreaterThanOrEqual(count, 4, "the index holds the saved logins")
    }

    // MARK: Reduce Transparency and Increase Contrast

    /// PENDING section 10: Reduce Transparency, then Increase Contrast, light and dark: the Cmd+K palette, notices and
    /// chips are solid. The debug switch `LGK_MAC_ACCESSIBILITY` acts as the system setting (the Mac's own settings
    /// stay as they are); the screenshots are read by eye.
    @MainActor
    func testSolidFillsWithReduceTransparencyAndIncreaseContrast() throws {
        for setting in ["reduceTransparency", "increaseContrast"] {
            for look in ["light", "dark"] {
                vaultName = "lgk-uitest-\(UUID().uuidString)"
                let app = launch(["LGK_DEBUG_PRO": "1", "LGK_MAC_ACCESSIBILITY": setting, "LGK_MAC_APPEARANCE": look,
                                  "LGK_MAC_ALLOW_CAPTURE": "1"])
                createVault(app)
                importCSV(app, try writeCSV())
                sleep(2)
                shot(app, "a11y-\(setting)-\(look)-import-notice")
                if app.buttons["Done"].firstMatch.exists { app.buttons["Done"].firstMatch.click(); sleep(1) }
                allItems(app).click(); sleep(1)
                selectItem(app, "Shop"); sleep(1)
                shot(app, "a11y-\(setting)-\(look)-list-chips")
                app.typeKey("k", modifierFlags: .command); sleep(1)
                app.typeText("Sh"); sleep(1)
                shot(app, "a11y-\(setting)-\(look)-palette")
                app.typeKey(.escape, modifierFlags: []); sleep(1)
                app.terminate()
            }
        }
    }

    // MARK: App login kind

    /// PENDING section 11: on the Mac, create an App login from New item and copy its password.
    @MainActor
    func testAppLoginFromNewItemCopiesItsPassword() throws {
        let app = launch(["LGK_DEBUG_PRO": "1"])
        createVault(app)
        app.buttons["New item"].firstMatch.click(); sleep(1)
        let kind = app.buttons.matching(NSPredicate(format: "label CONTAINS 'App login'")).firstMatch
        XCTAssertTrue(kind.waitForExistence(timeout: 5), "New item › App login"); kind.click(); sleep(1)
        dumpAll(app, "applogin-editor"); shot(app, "applogin-editor")
        let title = app.textFields["Title"].firstMatch
        XCTAssertTrue(title.waitForExistence(timeout: 5)); title.click(); title.typeText("Banking app")
        let user = app.textFields["Username"].firstMatch
        if user.exists { user.click(); user.typeText("erin") }
        let pw = app.secureTextFields["Password"].firstMatch.exists ? app.secureTextFields["Password"].firstMatch
            : app.textFields["Password"].firstMatch
        XCTAssertTrue(pw.exists, "the Password field")
        pw.click(); pw.typeKey("a", modifierFlags: .command); pw.typeKey(.delete, modifierFlags: []); pw.typeText("App-Pass-5555")
        app.buttons["Save"].firstMatch.click(); sleep(2)
        dumpAll(app, "applogin-saved"); shot(app, "applogin-saved")
        selectItem(app, "Banking app")
        clearClipboard()
        let copy = app.buttons["Copy password"].firstMatch
        XCTAssertTrue(copy.waitForExistence(timeout: 5), "Copy password on the App login")
        copy.click(); sleep(1)
        answerPasswordPrompt(app, timeout: 2)
        XCTAssertEqual(clipboard(), "App-Pass-5555", "the App login's password is copied")
        clearClipboard()
    }

    // MARK: API key website

    /// An API key created from New item keeps its website, shows it in the details, and a bad address is refused.
    @MainActor
    func testAPIKeyWebsiteIsSavedAndShown() throws {
        let app = launch(["LGK_DEBUG_PRO": "1"])
        createVault(app)
        app.buttons["New item"].firstMatch.click(); sleep(1)
        let kind = app.buttons.matching(NSPredicate(format: "label CONTAINS 'API key'")).firstMatch
        XCTAssertTrue(kind.waitForExistence(timeout: 5), "New item › API key"); kind.click(); sleep(1)
        let title = app.textFields["Title"].firstMatch
        XCTAssertTrue(title.waitForExistence(timeout: 5)); title.click(); title.typeText("Cloud token")
        let site = app.textFields["Website"].firstMatch
        XCTAssertTrue(site.waitForExistence(timeout: 5), "the Website field")
        site.click(); site.typeText("console.example.com")
        app.buttons["Save"].firstMatch.click(); sleep(2)
        dumpAll(app, "apikey-bad-website")
        XCTAssertTrue(app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'must use http' OR value CONTAINS 'must use http'")).firstMatch.exists,
                      "an address without http(s) is refused")
        site.click(); site.typeKey("a", modifierFlags: .command); site.typeText("https://console.example.com/keys")
        app.buttons["Save"].firstMatch.click(); sleep(2)
        selectItem(app, "Cloud token"); sleep(1)
        dumpAll(app, "apikey-saved"); shot(app, "apikey-saved")
        XCTAssertTrue(app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'console.example.com/keys' OR value CONTAINS 'console.example.com/keys'")).firstMatch.waitForExistence(timeout: 5),
                      "the website shows in the details")
    }

    // MARK: 9a

    @MainActor
    func test9aCreateScreenHintAndStrength() throws {
        let app = launch()
        let field = app.secureTextFields["Master password"]
        XCTAssertTrue(field.waitForExistence(timeout: 10))
        dumpAll(app, "9a-create-empty")
        field.click(); field.typeText("abc"); sleep(1)
        dumpAll(app, "9a-create-abc"); shot(app, "9a-create-abc")
        let weak = texts(app).filter { $0.hasPrefix("Strength") }
        field.typeText("Def-ghi-9876-long-pass"); sleep(1)
        dumpAll(app, "9a-create-long"); shot(app, "9a-create-long")
        let strong = texts(app).filter { $0.hasPrefix("Strength") }
        print("MAC-CHECK 9a strength: \(weak) -> \(strong)")
        XCTAssertTrue(texts(app).contains { $0.contains("at least 8 characters") }, "the 8-character hint")
        XCTAssertFalse(weak.isEmpty)
        XCTAssertNotEqual(weak, strong, "the strength label changes as you type")
    }

    @MainActor
    func test9aSmallWindow() throws {
        let app = launch(["LGK_DEBUG_PRO": "1", "LGK_MAC_WINDOW_SIZE": "760x520"], arguments: ["-ApplePersistenceIgnoreState", "YES", "-NSWindow Frame main-AppWindow-1", "130 150 760 520 0 0 1280 800"])
        createVault(app)
        try importDone(app)
        // A frame kept from an earlier run wins over the default size: drag the bottom-right corner to 760 x 520.
        let w = app.windows.firstMatch
        if w.frame.width > 770 || w.frame.height > 530 {
            let corner = w.coordinate(withNormalizedOffset: CGVector(dx: 1, dy: 1)).withOffset(CGVector(dx: -2, dy: -2))
            corner.click(forDuration: 0.3, thenDragTo: corner.withOffset(CGVector(dx: 760 - w.frame.width, dy: 520 - w.frame.height)))
            sleep(1)
        }
        print("MAC-CHECK 9a window frame: \(app.windows.firstMatch.frame)")
        allItems(app).click(); sleep(1)
        dumpAll(app, "9a-small-list"); shot(app, "9a-small-list")
        // Only the rows in view exist at this height, and their order varies: use the first one shown.
        let shown = ["Shop", "Bank", "Example", "Mail"].first { row(app, $0).waitForExistence(timeout: 2) } ?? "Shop"
        XCTAssertTrue(row(app, shown).exists, "the list shows")
        row(app, shown).click(); sleep(1)
        dumpAll(app, "9a-small-detail"); shot(app, "9a-small-detail")
        let back = app.buttons["Back to list"].firstMatch
        XCTAssertTrue(back.waitForExistence(timeout: 3), "Back to list")
        back.click(); sleep(1)
        XCTAssertTrue(row(app, shown).exists, "Back to list shows the list")
        // Edit, change, Back: asks.
        row(app, shown).click(); sleep(1)
        app.typeKey("e", modifierFlags: .command); sleep(1)
        let title = app.textFields["Title"].firstMatch
        XCTAssertTrue(title.waitForExistence(timeout: 5)); title.click(); title.typeText(" x")
        app.buttons["Back to list"].firstMatch.click(); sleep(1)
        dumpSheets(app, "9a-small-edit-back")
        XCTAssertTrue(any(app, "Discard changes?").exists, "Edit then Back asks")
        app.buttons["Keep editing"].firstMatch.click(); sleep(1)
        // New item while editing: asks.
        app.typeKey("n", modifierFlags: .command); sleep(1)
        dumpSheets(app, "9a-small-edit-new")
        XCTAssertTrue(any(app, "Discard changes?").exists, "New while editing asks")
        app.buttons["Discard"].firstMatch.click(); sleep(1)
        dumpSheets(app, "9a-small-after-discard")
        // Discard opens the New item chooser (a sheet with no Cancel button): Escape closes it. (Earlier runs left it
        // open, and the sidebar clicks landed on its "5, Identity" row, which opened an Identity editor.)
        if app.sheets.firstMatch.exists { app.typeKey(.escape, modifierFlags: []); sleep(1) }
        XCTAssertFalse(app.sheets.firstMatch.exists, "the New item chooser closed")
        // An untouched new item closes from Back to list without asking.
        app.typeKey("n", modifierFlags: .command); sleep(1)
        let web = app.buttons.matching(NSPredicate(format: "label == '1, Website login'")).firstMatch
        XCTAssertTrue(web.waitForExistence(timeout: 5), "New item chooser")
        web.click(); sleep(1)
        app.buttons["Back to list"].firstMatch.click(); sleep(1)
        XCTAssertFalse(any(app, "Discard changes?").exists, "an untouched new item does not ask")
        XCTAssertFalse(app.textFields["Title"].firstMatch.exists, "the untouched new item closed")
        // A touched new item asks.
        app.typeKey("n", modifierFlags: .command); sleep(1)
        web.click(); sleep(1)
        let title2 = app.textFields["Title"].firstMatch
        XCTAssertTrue(title2.waitForExistence(timeout: 5)); title2.click(); title2.typeText("Draft")
        app.buttons["Back to list"].firstMatch.click(); sleep(1)
        XCTAssertTrue(any(app, "Discard changes?").exists, "a touched new item asks")
        app.buttons["Discard"].firstMatch.click(); sleep(1)
        print("MAC-CHECK 9a editor left: \(!app.textFields["Title"].firstMatch.exists)")
        // Each sidebar page at this size.
        for page in ["Security centre", "Generator", "Sync", "Backup & recovery", "Import & export", "Recently deleted", "Settings"] {
            let b = app.windows.firstMatch.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", page)).firstMatch
            if b.exists { b.click(); sleep(2); shot(app, "9a-small-\(page)"); dumpAll(app, "9a-small-\(page)") }
            if page == "Security centre" {
                XCTAssertTrue(any(app, containing: "Password health").exists || any(app, containing: "Security").exists, "Security centre shows")
                XCTAssertFalse(app.textFields["Title"].firstMatch.exists, "no editor in the way")
            }
        }
    }

    @MainActor
    func test9aRecoveryCentreAndKit() throws {
        let app = launch(["LGK_DEBUG_PRO": "1", "LGK_MAC_TOOL": "recovery"])
        createVault(app)
        let rc = app.windows.firstMatch.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Recovery centre' OR label BEGINSWITH 'Backup & recovery'")).firstMatch
        if rc.exists { rc.click() }
        sleep(2)
        dumpAll(app, "9a-rc"); shot(app, "9a-rc")
        app.windows.firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.6)).scroll(byDeltaX: 0, deltaY: -3000)
        sleep(1)
        dumpAll(app, "9a-rc-bottom"); shot(app, "9a-rc-bottom")
        let kit = app.buttons["Print emergency kit…"].firstMatch
        if kit.waitForExistence(timeout: 3) {
            kit.click(); sleep(4)
            for (i, w) in app.windows.allElementsBoundByIndex.enumerated() { dumpAll(app, "9a-print-\(i)", window: w) }
            for (i, s) in app.sheets.allElementsBoundByIndex.enumerated() { dumpAll(app, "9a-print-sheet-\(i)", window: s) }
            shot(app, "9a-print")
            let cancel = app.buttons["Cancel"].firstMatch
            if cancel.exists { cancel.click() } else { app.typeKey(.escape, modifierFlags: []) }
            sleep(1)
        } else { Swift.print("MAC-CHECK no Print emergency kit… button") }
    }

    @MainActor
    func test9aSyncPage() throws {
        let app = launch(["LGK_DEBUG_PRO": "1"])
        createVault(app)
        let sync = app.windows.firstMatch.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Sync'")).firstMatch
        XCTAssertTrue(sync.waitForExistence(timeout: 5)); sync.click(); sleep(2)
        dumpAll(app, "9a-sync"); shot(app, "9a-sync")
        app.windows.firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.6)).scroll(byDeltaX: 0, deltaY: -3000)
        sleep(1)
        dumpAll(app, "9a-sync-bottom"); shot(app, "9a-sync-bottom")
        XCTAssertFalse(texts(app).contains { $0.localizedCaseInsensitiveContains("error log") }, "no error log")
    }

    @MainActor
    func test9aWrongPasswordsThrottle() throws {
        let app = launch()
        createVault(app)
        lock(app)
        for i in 1...6 {
            type(app, secure: "Master password", "wrong password \(i)")
            app.buttons["Unlock"].click(); sleep(3)
        }
        dumpAll(app, "9a-wrong-6"); shot(app, "9a-wrong-6")
        XCTAssertTrue(texts(app).contains { $0.contains("Too many wrong tries. Try again in") }, "the throttle text")
    }

    @MainActor
    func test9aLanguages() throws {
        for lang in ["de", "ja", "pl"] {
            vaultName = "lgk-uitest-\(UUID().uuidString)"
            let app = launch(["LGK_DEBUG_PRO": "1"], arguments: ["-AppleLanguages", "(\(lang))"])
            createVaultAnyLanguage(app)
            var all: [String] = []
            // Settings, Sync, Recovery centre: the sidebar's tool buttons in their order.
            let tools = app.windows.firstMatch.buttons.allElementsBoundByIndex
            print("MAC-CHECK \(lang) sidebar: \(tools.map(\.label).filter { !$0.isEmpty })")
            for env in ["sync", "recovery", "settings"] {
                _ = env
            }
            for b in tools where !b.label.isEmpty && b.frame.minX < 260 {
                b.click(); sleep(2)
                all += texts(app)
            }
            let leaks = all.filter { $0.contains("%@") || $0.contains("%lld") || $0.contains("%d") }
            print("MAC-CHECK \(lang) leaks: \(Set(leaks))")
            print("MAC-CHECK \(lang) texts: \(Array(Set(all)).sorted().prefix(400).joined(separator: " | "))")
            shot(app, "lang-\(lang)")
            XCTAssertTrue(leaks.isEmpty, "\(lang): no format leaks")
            app.terminate()
        }
    }

    /// The create screen in any language: the two secure fields and the default button.
    @MainActor
    func createVaultAnyLanguage(_ app: XCUIApplication) {
        let fields = app.secureTextFields
        XCTAssertTrue(fields.firstMatch.waitForExistence(timeout: 10))
        let all = fields.allElementsBoundByIndex
        for f in all.prefix(2) { f.click(); f.typeText(Self.master) }
        all.last?.typeKey(.return, modifierFlags: [])
        sleep(6)
        for _ in 0..<4 { app.typeKey(.escape, modifierFlags: []); sleep(1) }
        dumpAll(app, "lang-created")
    }
}
