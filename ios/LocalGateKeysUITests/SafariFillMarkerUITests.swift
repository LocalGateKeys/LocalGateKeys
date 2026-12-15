import CryptoKit
import XCTest

/// The Safari "just filled" marker (`SafariFillMarker`) end to end on the iPhone simulator, against the local page
/// `scripts/ios_simulator_checks.sh` serves. The demo vault saves `tester@example.com` for
/// `https://loginlab.localhost:<port>` (`LGK_DEMO_LOCAL_SITE`).
/// - A saved login typed by hand gets the "Save / update?" prompt (the extension works, and nothing was filled).
/// - The same login filled by LocalGateKeys AutoFill and signed in gets no prompt.
/// - After the marker's 20 seconds, the login typed by hand gets the prompt again.
final class SafariFillMarkerUITests: SafariExtensionUITestCase {
    static let user = "tester@example.com"

    @MainActor
    func testALoginFilledByAutoFillIsNotOfferedAndATypedOneIs() throws {
        unlockAppRetrying()
        // AutoFill first: Settings may reopen on that page, whose "LocalGateKeys" row `allowExtension` would take for
        // the extension's; it walks back to the top from there.
        allowAutoFill()
        allowExtension()

        // Typed by hand: the vault has this site and username, so the extension asks.
        dismissSafariFirstRun()
        open(page())
        typeAndSignIn(Self.user, "typed-by-hand-1")
        XCTAssertTrue(promptAppears(), "a saved login typed by hand gets the prompt")
        shot("typed-prompt")
        dismissPrompt()

        // Filled by AutoFill: no prompt.
        open(page())
        fillWithAutoFill()
        shot("filled-before-sign-in")
        element(safari, "label == 'Sign in' AND elementType == %d", XCUIElement.ElementType.button.rawValue).tap()
        XCTAssertTrue(element(safari, "label == 'Signed in'").waitForExistence(timeout: 10), "signed in")
        let asked = promptAppears(timeout: 8)
        shot("filled-after-sign-in")
        if asked { print("SF-LABELS", labels(safari)) }
        XCTAssertFalse(asked, "a login AutoFill just filled gets no prompt")

        // The marker is used up 20 seconds after its first match: typed by hand again, the prompt is back.
        sleep(25)
        open(page())
        typeAndSignIn(Self.user, "typed-by-hand-2")
        XCTAssertTrue(promptAppears(), "after the marker's time a typed login gets the prompt again")
        shot("typed-prompt-again")
        dismissPrompt()
    }

    /// PENDING "fill, let the site refuse it, wait 20 seconds, type another password and sign in: the prompt appears":
    /// `login-refuse.html` refuses the first sign-in (the form stays, the password is cleared) and accepts the next.
    @MainActor
    func testAFilledLoginTheSiteRefusedIsOfferedAfterTheMarkerTime() throws {
        unlockAppRetrying()
        allowAutoFill()
        allowExtension()
        dismissSafariFirstRun()
        open(page())                                     // the site is allowed and saving is on
        let url = "https://loginlab.localhost:\(port)/login-refuse.html"
        XCUIDevice.shared.system.open(URL(string: url)!)
        XCTAssertTrue(safari.textFields["Email"].firstMatch.waitForExistence(timeout: 20), "the refusing page's form")
        sleep(2)
        fillWithAutoFill()
        shot("refuse-filled")
        let signInButton = element(safari, "label == 'Sign in' AND elementType == %d", XCUIElement.ElementType.button.rawValue)
        signInButton.tap()
        XCTAssertTrue(element(safari, "label == 'Wrong password'").waitForExistence(timeout: 10), "the site refused the filled login")
        let askedAtRefusal = promptAppears(timeout: 6)
        shot("refuse-refused")
        print("SF-REFUSE askedAtRefusal=\(askedAtRefusal)")
        XCTAssertFalse(askedAtRefusal, "a refused, just filled login gets no prompt")
        sleep(22)                                        // the marker's 20 seconds
        typeChecked(safari.secureTextFields["Password"].firstMatch, "typed-after-refusal-3", secure: true)
        signInButton.tap()
        XCTAssertTrue(element(safari, "label == 'Signed in'").waitForExistence(timeout: 10), "signed in with the typed password")
        let asked = promptAppears()
        shot("refuse-typed-prompt")
        if !asked { print("SF-LABELS", labels(safari)) }
        XCTAssertTrue(asked, "after the marker's time the typed password gets the prompt")
        dismissPrompt()
    }

    // MARK: - PENDING "Set Up Codes In": the 2FA code fills from the QuickType suggestion and from the key icon

    /// RFC 6238 code (SHA-1, 6 digits, 30 s) for `secret` (Base32) at `date`, to check what was filled.
    static func totp(_ secret: String, at date: Date) -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var bits = 0, value = 0
        var key: [UInt8] = []
        for c in secret.uppercased() where c != "=" {
            guard let i = alphabet.firstIndex(of: c) else { continue }
            value = (value << 5) | i; bits += 5
            if bits >= 8 { key.append(UInt8((value >> (bits - 8)) & 0xFF)); bits -= 8 }
        }
        var counter = UInt64(date.timeIntervalSince1970 / 30).bigEndian
        let msg = Data(bytes: &counter, count: 8)
        let mac = Array(HMAC<Insecure.SHA1>.authenticationCode(for: msg, using: SymmetricKey(data: Data(key))))
        let o = Int(mac[19] & 0x0F)
        let bin = (Int(mac[o] & 0x7F) << 24) | (Int(mac[o + 1]) << 16) | (Int(mac[o + 2]) << 8) | Int(mac[o + 3])
        return String(format: "%06d", bin % 1_000_000)
    }

    /// The codes `secret` gives around now (one step either side: the fill and this check may straddle a step).
    static func codesNow(_ secret: String) -> Set<String> {
        Set([-30.0, 0, 30].map { totp(secret, at: Date().addingTimeInterval($0)) })
    }

    /// A new website login with a 2FA key, made the way "Set Up Codes In" makes one: an `otpauth://` link opened
    /// from outside gives the new login's editor with the title, username and key filled; the website is typed.
    @MainActor
    func addCodeLogin(_ app: XCUIApplication, issuer: String, account: String, secret: String, website: String) {
        let link = "otpauth://totp/\(issuer):\(account)?secret=\(secret)&issuer=\(issuer)"
        XCUIDevice.shared.system.open(URL(string: link)!)
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10), "the app opened the otpauth link")
        let editor = app.navigationBars["New website login"]
        if !editor.waitForExistence(timeout: 15) { shot("otp-link-no-editor"); print("OTP-APP-LABELS", labels(app)) }
        XCTAssertTrue(editor.exists, "the otpauth link opened the new login's editor")
        let site = app.textFields["Website"].firstMatch
        XCTAssertTrue(site.waitForExistence(timeout: 5), "the Website field")
        site.tap()
        var rest = Substring(website)
        while !rest.isEmpty { site.typeText(String(rest.prefix(3))); rest = rest.dropFirst(3) }
        let pw = app.secureTextFields["Password"].firstMatch
        if pw.exists { pw.tap(); pw.typeText("demo-Otp-orbit-1") }
        shot("otp-editor-\(issuer)")
        print("OTP-EDITOR", labels(app))
        editor.buttons["Save"].tap()
        if !editor.waitForNonExistence(timeout: 10) { shot("otp-editor-not-saved"); print("OTP-EDITOR-STUCK", labels(app)) }
        XCTAssertFalse(editor.exists, "the login saved")
    }

    /// Settings › AutoFill › "Include exact-site logins" in the app, turned off and on again so the AutoFill
    /// identities are published afresh with the new logins.
    @MainActor
    func republishWithExactSites(_ app: XCUIApplication) {
        let tab = app.buttons["Settings"].firstMatch
        XCTAssertTrue(tab.waitForExistence(timeout: 10), "the Settings tab")
        tab.tap()
        // Settings › AutoFill is a page of its own.
        let page = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'AutoFill'")).firstMatch
        XCTAssertTrue(page.waitForExistence(timeout: 5), "Settings › AutoFill")
        page.tap()
        sleep(1)
        let toggle = app.switches.matching(NSPredicate(format: "label BEGINSWITH 'Include exact-site logins'")).firstMatch
        for _ in 0..<12 where !(toggle.exists && toggle.isHittable) { app.swipeUp(velocity: .slow) }
        XCTAssertTrue(toggle.exists, "Include exact-site logins")
        func on() -> Bool { (toggle.value as? String) == "1" }
        for target in (on() ? [false, true] : [true]) {
            for _ in 0..<3 where on() != target {
                toggle.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
                for _ in 0..<6 where on() != target { usleep(500_000) }
            }
            XCTAssertEqual(on(), target, "Include exact-site logins \(target ? "on" : "off")")
            sleep(2)                                        // the identity store is replaced in the background
        }
        shot("otp-exact-sites-on")
    }

    /// The code field of `otp.html`, focused afresh on a newly loaded page.
    @MainActor
    func openCodePage(_ page: String = "otp.html") -> XCUIElement {
        let url = "https://loginlab.localhost:\(port)/\(page)"
        XCUIDevice.shared.system.open(URL(string: url)!)
        XCTAssertTrue(safari.wait(for: .runningForeground, timeout: 10))
        let field = safari.textFields["Verification code"].firstMatch
        if !field.waitForExistence(timeout: 20) { XCUIDevice.shared.system.open(URL(string: url)!) }
        XCTAssertTrue(field.waitForExistence(timeout: 20), "the 2FA page's code field")
        sleep(1)
        field.tap()
        return field
    }

    @MainActor
    func codeIn(_ field: XCUIElement) -> String {
        let v = (field.value as? String) ?? ""
        return v == field.placeholderValue ? "" : v
    }

    /// Deletes the logins this test made (username otp.a@ or otp.b@example.com) through each one's Edit › Delete
    /// item, so the next Safari test's vault stays under the free limit the extension applies.
    @MainActor
    func removeCodeLogins(_ app: XCUIApplication) {
        let mine = NSPredicate(format: "label == 'otp.a@example.com' OR label == 'otp.b@example.com'")
        let rows = app.descendants(matching: .any).matching(NSPredicate(
            format: "(label CONTAINS 'otp.a@example.com' OR label CONTAINS 'otp.b@example.com') AND (elementType == %d OR elementType == %d)",
            XCUIElement.ElementType.cell.rawValue, XCUIElement.ElementType.button.rawValue))
        var removed = 0
        for _ in 0..<16 {
            let onDetail = app.staticTexts.matching(mine).firstMatch.exists && app.buttons["Edit"].exists
            if onDetail {
                app.buttons["Edit"].tap()
                let delete = app.buttons["Delete item"].firstMatch
                for _ in 0..<6 where !delete.exists { app.swipeUp(velocity: .fast) }
                guard delete.waitForExistence(timeout: 3) else { print("OTP-CLEANUP-NO-DELETE", labels(app)); break }
                delete.tap()
                let confirm = app.buttons.matching(NSPredicate(format: "label == 'Delete'")).firstMatch
                if confirm.waitForExistence(timeout: 3) { confirm.tap() }
                removed += 1
                sleep(2)
                continue
            }
            // The list: the Vault tab at its root, then the next of these logins.
            let tab = app.tabBars.buttons["Vault"].firstMatch
            if tab.exists { tab.tap(); usleep(500_000); tab.tap(); sleep(1) }
            let row = rows.firstMatch
            guard row.waitForExistence(timeout: 3) else { break }
            row.tap()
            sleep(2)
        }
        print("OTP-CLEANUP removed=\(removed) left=\(rows.count)")
    }

    /// Only the clean-up of `testOneTimeCodeFillsFromQuickTypeAndTheKeyIcon`, for a run that stopped before its end.
    @MainActor
    func testRemoveOneTimeCodeTestLogins() throws {
        let app = XCUIApplication()
        app.launchArguments += ["-LGKDemoData", "YES", "-LGKScreen", "vault"]
        app.launchEnvironment["LGK_DEBUG_PRO"] = "1"
        app.launchEnvironment["LGK_DEMO_SLIM"] = "1"
        app.launch()
        let unlocked = app.buttons["Settings"].firstMatch
        let retry = app.buttons["Unlock"]
        for _ in 0..<12 where !unlocked.waitForExistence(timeout: 5) { if retry.exists, retry.isHittable { retry.tap() } }
        XCTAssertTrue(unlocked.exists, "unlocked (Face ID from the Mac)")
        removeCodeLogins(app)
        let left = app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'otp.a@example.com' OR label CONTAINS 'otp.b@example.com'"))
        shot("otp-cleanup-done")
        XCTAssertEqual(left.count, 0, "no test login left")
    }

    @MainActor
    func testOneTimeCodeFillsFromQuickTypeAndTheKeyIcon() throws {
        continueAfterFailure = true                         // both fill paths are reported
        dumpAutoFillPage = true
        let stamp = Int(Date().timeIntervalSince1970) % 1_000_000
        // A: website without a port (an https exact-site row on the default port, the only kind QuickType gets);
        // B: the page's own origin with its port (what the list behind the key icon matches).
        let issuerA = "OTPA\(stamp)", secretA = "JBSWY3DPEHPK3PXP"
        let issuerB = "OTPB\(stamp)", secretB = "GEZDGNBVGY3TQOJQ"
        let app = XCUIApplication()
        app.launchArguments += ["-LGKDemoData", "YES", "-LGKScreen", "vault"]
        app.launchEnvironment["LGK_DEBUG_PRO"] = "1"        // 2FA keys are Pro
        app.launchEnvironment["LGK_DEMO_SLIM"] = "1"
        app.launch()
        let unlocked = app.buttons["Settings"].firstMatch
        let retry = app.buttons["Unlock"]
        for _ in 0..<12 where !unlocked.waitForExistence(timeout: 5) { if retry.exists, retry.isHittable { retry.tap() } }
        if !unlocked.exists { print("APP-LABELS", labels(app)) }
        XCTAssertTrue(unlocked.exists, "unlocked (Face ID from the Mac)")
        removeCodeLogins(app)                               // what earlier runs left
        addCodeLogin(app, issuer: issuerA, account: "otp.a@example.com", secret: secretA, website: "loginlab.localhost")
        addCodeLogin(app, issuer: issuerB, account: "otp.b@example.com", secret: secretB, website: "loginlab.localhost:\(port)")
        // AutoFill on first: the app publishes its identities only while it is the AutoFill provider.
        allowAutoFill()
        app.activate()
        for _ in 0..<12 where !unlocked.waitForExistence(timeout: 5) { if retry.exists, retry.isHittable { retry.tap() } }
        republishWithExactSites(app)
        dismissSafariFirstRun()

        // Both pages: otp.html (inputmode numeric: the number pad) and otp-text.html (a text keyboard, which has
        // the QuickType bar and its key).
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        for page in ["otp.html", "otp-text.html"] {
            let tag = page == "otp.html" ? "numeric" : "text"
            // 1. QuickType: the suggestion for login A (its title) over the keyboard.
            var field = openCodePage(page)
            sleep(2)
            shot("otp-\(tag)-1-focused")
            print("OTP-QT-SAFARI", tag, labels(safari))
            print("OTP-QT-SPRINGBOARD", tag, labels(springboard))
            var picked = false
            for host in [safari, springboard] where !picked {
                let s = host.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@ OR label CONTAINS %@", issuerA, issuerB)).firstMatch
                if s.waitForExistence(timeout: 4) { print("OTP-QT-SUGGESTION", tag, s.elementType.rawValue, s.label); s.tap(); picked = true }
            }
            XCTAssertTrue(picked, "\(tag): a QuickType suggestion for \(issuerA)")
            if picked {
                for _ in 0..<40 where codeIn(field).isEmpty { usleep(500_000) }   // Face ID from the Mac, then the fill
                let got = codeIn(field)
                shot("otp-\(tag)-2-quicktype-filled")
                print("OTP-QT-FILLED", tag, got, Self.codesNow(secretA).sorted())
                XCTAssertTrue(Self.codesNow(secretA).union(Self.codesNow(secretB)).contains(got), "\(tag): QuickType filled a current code (got '\(got)')")
            }

            // 2. The key icon: the keyboard's Passwords key, LocalGateKeys, then login B in the extension's list.
            field = openCodePage(page)
            sleep(2)
            let key = element(safari, "label == 'Passwords' OR label == 'AutoFill Password' OR label == 'Passwords…'")
            let keySB = element(springboard, "label == 'Passwords' OR label == 'AutoFill Password' OR label == 'Passwords…'")
            shot("otp-\(tag)-3-focused-again")
            var keyed = true
            if key.waitForExistence(timeout: 4) { print("OTP-KEY", tag, key.elementType.rawValue, key.label); key.tap() }
            else if keySB.exists { print("OTP-KEY-SB", tag, keySB.label); keySB.tap() }
            else { keyed = false; print("OTP-NO-KEY", tag); XCTFail("\(tag): the key icon") }
            guard keyed else { continue }
            sleep(2)
            shot("otp-\(tag)-4-after-key")
            print("OTP-AFTER-KEY-SAFARI", tag, labels(safari))
            print("OTP-AFTER-KEY-SPRINGBOARD", tag, labels(springboard))
            let provider = element(safari, "label BEGINSWITH 'LocalGateKeys'")
            let providerSB = element(springboard, "label BEGINSWITH 'LocalGateKeys'")
            if provider.waitForExistence(timeout: 3) { provider.tap() } else if providerSB.exists { providerSB.tap() }
            sleep(4)                                            // Face ID from the Mac, then the list
            shot("otp-\(tag)-5-list")
            print("OTP-LIST-SAFARI", tag, labels(safari))
            let row = element(safari, "label CONTAINS %@", issuerB)
            for i in 0..<30 where codeIn(field).isEmpty {
                if row.exists, row.isHittable { row.tap() }
                else if i % 6 == 2 { safari.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.197)).tap() }
                usleep(500_000)
            }
            let got = codeIn(field)
            shot("otp-\(tag)-6-list-filled")
            print("OTP-LIST-FILLED", tag, got, "A", Self.codesNow(secretA).sorted(), "B", Self.codesNow(secretB).sorted())
            XCTAssertTrue(Self.codesNow(secretB).contains(got), "\(tag): the key icon's list filled login B's current code (got '\(got)')")
        }

        // Leave the vault as it was.
        app.activate()
        for _ in 0..<12 where !unlocked.waitForExistence(timeout: 5) { if retry.exists, retry.isHittable { retry.tap() } }
        removeCodeLogins(app)
    }

    /// `unlockApp`, tapping Unlock again when a Face ID match from the Mac landed badly ("Could not unlock", seen on
    /// a simulator whose enrolment had just been set).
    @MainActor
    func unlockAppRetrying() {
        let app = XCUIApplication()
        app.launchArguments += ["-LGKDemoData", "YES", "-LGKScreen", "item"]
        app.launchEnvironment["LGK_DEBUG_PRO"] = "1"
        app.launchEnvironment["LGK_DEMO_LOCAL_SITE"] = "1"
        app.launchEnvironment["LGK_DEMO_LOCAL_PORT"] = String(port)
        app.launch()
        let unlocked = element(app, "label == 'Username' OR (elementType == %d AND identifier == 'Save from Safari?')",
                               XCUIElement.ElementType.navigationBar.rawValue)
        let retry = app.buttons["Unlock"]
        for _ in 0..<12 where !unlocked.waitForExistence(timeout: 5) {
            if retry.exists, retry.isHittable { retry.tap() }
        }
        if !unlocked.exists { print("APP-LABELS", labels(app)) }
        XCTAssertTrue(unlocked.exists, "unlocked (Face ID from the Mac)")
    }

    /// Types one key at a time and checks the field after each: with AutoFill on, the simulator's keyboard drops keys
    /// while the QuickType bar changes (seen on iOS 27). `count` reads how many characters the field holds.
    @MainActor
    func typeChecked(_ field: XCUIElement, _ text: String, secure: Bool = false) {
        field.tap()
        let chars = Array(text)
        func current() -> String { let v = (field.value as? String) ?? ""; return v == field.placeholderValue ? "" : v }
        for _ in 0..<(chars.count * 4) {
            let now = current()
            let good = secure ? now.count <= chars.count : text.hasPrefix(now)
            if good, now.count == chars.count { break }
            if good { field.typeText(String(chars[now.count])) } else { field.typeText(XCUIKeyboardKey.delete.rawValue) }
        }
        if secure { XCTAssertEqual(current().count, chars.count, "the password typed in full") }
        else { XCTAssertEqual(current(), text, "typed in full") }
    }

    @MainActor
    func typeAndSignIn(_ user: String, _ password: String) {
        let email = safari.textFields["Email"].firstMatch
        XCTAssertTrue(email.waitForExistence(timeout: 5))
        typeChecked(email, user)
        typeChecked(safari.secureTextFields["Password"].firstMatch, password, secure: true)
        element(safari, "label == 'Sign in' AND elementType == %d", XCUIElement.ElementType.button.rawValue).tap()
    }

    /// A simulator whose Safari never ran shows a first-run sheet over the start page ("Include topics from other
    /// devices": Not Now / Turn On), and a link opened meanwhile does not load.
    @MainActor
    func dismissSafariFirstRun() {
        safari.launch()
        let notNow = safari.buttons["Not Now"]
        for _ in 0..<3 where notNow.waitForExistence(timeout: 3) { notNow.tap() }
    }

    /// Waits for the extension's prompt. Safari's own "Save Password?" sheet (the Passwords app is an AutoFill
    /// source too, and offers to keep a typed password) covers the page: it is answered Not Now on the way.
    @MainActor
    func promptAppears(timeout: Int = 12) -> Bool {
        for _ in 0..<timeout {
            if savePrompt.exists { return true }
            if element(safari, "label == 'Save Password?'").exists, safari.buttons["Not Now"].exists { safari.buttons["Not Now"].tap() }
            sleep(1)
        }
        return savePrompt.exists
    }

    @MainActor
    func dismissPrompt() {
        let later = element(safari, "label == 'Not now'")
        if later.waitForExistence(timeout: 3) { later.tap() }
    }

    /// Settings › General › AutoFill & Passwords › LocalGateKeys on.
    @MainActor
    func allowAutoFill() {
        // Set by hand on a device whose Settings layout the walk below does not know (the iPad's split view).
        if ProcessInfo.processInfo.environment["LGK_SETTINGS_DONE"] == "1" { return }
        let settings = XCUIApplication(bundleIdentifier: "com.apple.Preferences")
        settings.terminate()
        settings.launch()
        // The row reads "LocalGateKeys, Off" (a cell on iOS 27) or is a switch named LocalGateKeys; it only counts on
        // the AutoFill & Passwords page.
        let onPage = settings.navigationBars["AutoFill & Passwords"]
        let toggle = element(settings, "label BEGINSWITH 'LocalGateKeys' AND (elementType == %d OR elementType == %d)",
                             XCUIElement.ElementType.switch.rawValue, XCUIElement.ElementType.cell.rawValue)
        func isOn() -> Bool { (toggle.value as? String) == "1" || toggle.label.hasSuffix(", On") }
        for name in ["General", "AutoFill & Passwords"] where !onPage.waitForExistence(timeout: 1) {
            let row = element(settings, "label == %@ AND (elementType == %d OR elementType == %d)", name,
                              XCUIElement.ElementType.cell.rawValue, XCUIElement.ElementType.button.rawValue)
            if !row.exists, name == "General" {
                for _ in 0..<5 where settings.navigationBars.buttons.firstMatch.exists { settings.navigationBars.buttons.firstMatch.tap() }
            }
            func reachable() -> Bool { row.exists && row.isHittable && row.frame.maxY < settings.frame.height * 0.78 }
            for _ in 0..<8 where !reachable() {
                let from = settings.coordinate(withNormalizedOffset: CGVector(dx: 0.02, dy: 0.8))
                from.press(forDuration: 0.05, thenDragTo: settings.coordinate(withNormalizedOffset: CGVector(dx: 0.02, dy: 0.35)))
            }
            XCTAssertTrue(row.exists, "Settings row \(name)")
            let before = settings.navigationBars.firstMatch.exists ? settings.navigationBars.firstMatch.identifier : ""
            func title() -> String { settings.navigationBars.firstMatch.exists ? settings.navigationBars.firstMatch.identifier : "" }
            for _ in 0..<3 where title() == before {
                row.tap()
                for _ in 0..<6 where title() == before { usleep(500_000) }
            }
        }
        if !(onPage.waitForExistence(timeout: 5) && toggle.waitForExistence(timeout: 5)) { print("SETTINGS-LABELS", labels(settings)) }
        XCTAssertTrue(onPage.exists && toggle.exists, "the LocalGateKeys AutoFill switch")
        for attempt in 0..<3 where !isOn() {
            // A bare switch is tapped in its middle; a whole row at its right end, where the switch sits.
            let wide = toggle.frame.width > 140
            toggle.coordinate(withNormalizedOffset: CGVector(dx: wide ? (attempt == 0 ? 0.9 : 0.86) : 0.5, dy: 0.5)).tap()
            // iOS may ask to confirm.
            let confirm = element(settings, "elementType == %d AND (label == 'Turn On' OR label == 'Continue' OR label == 'OK')",
                                  XCUIElement.ElementType.button.rawValue)
            if confirm.waitForExistence(timeout: 2) { confirm.tap() }
            for _ in 0..<4 where !isOn() { usleep(500_000) }
        }
        if !isOn() { print("SETTINGS-TOGGLE", toggle.elementType.rawValue, toggle.frame, String(describing: toggle.value)); print("SETTINGS-LABELS", labels(settings)) }
        XCTAssertTrue(isOn(), "LocalGateKeys AutoFill is on")
        if dumpAutoFillPage { shot("settings-autofill-page"); print("SETTINGS-AUTOFILL-PAGE", labels(settings)) }
    }

    /// `testOneTimeCodeFillsFromQuickTypeAndTheKeyIcon` records the AutoFill & Passwords page (its "Set Up Codes In"
    /// row and the providers as iOS 27 lists them).
    var dumpAutoFillPage = false

    /// Taps the email field and picks the LocalGateKeys suggestion (the QuickType bar, else the list behind the
    /// keyboard's Passwords key). Face ID is matched from the Mac. Returns once the password field is filled.
    @MainActor
    func fillWithAutoFill() {
        let email = safari.textFields["Email"].firstMatch
        XCTAssertTrue(email.waitForExistence(timeout: 5))
        email.tap()
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let pw = safari.secureTextFields["Password"].firstMatch
        func filled() -> Bool { ((pw.value as? String) ?? "").contains("•") }
        var picked = false
        for app in [safari, springboard] where !picked {
            let suggestion = app.descendants(matching: .any)
                .matching(NSPredicate(format: "label CONTAINS %@ AND (elementType == %d OR elementType == %d OR elementType == %d)",
                                      Self.user, XCUIElement.ElementType.button.rawValue,
                                      XCUIElement.ElementType.key.rawValue, XCUIElement.ElementType.other.rawValue)).firstMatch
            if suggestion.waitForExistence(timeout: 5) { suggestion.tap(); picked = true; print("FILL-PATH quicktype") }
        }
        if !picked {
            // The list: the keyboard's Passwords key, then LocalGateKeys, then the row.
            let key = element(safari, "label == 'Passwords' OR label == 'AutoFill Password' OR label == 'Passwords…'")
            if !key.waitForExistence(timeout: 3) { print("SF-LABELS", labels(safari)); print("SB-LABELS", labels(springboard)) }
            XCTAssertTrue(key.exists, "an AutoFill suggestion or the Passwords key")
            key.tap()
            let provider = element(safari, "label BEGINSWITH 'LocalGateKeys'")
            if provider.waitForExistence(timeout: 3) { provider.tap() }
            print("FILL-PATH list")
        }
        // The extension's own list (several matches, or the list path): pick the row.
        let row = element(safari, "label CONTAINS %@ AND elementType == %d", Self.user, XCUIElement.ElementType.cell.rawValue)
        // The list is drawn by the extension's own process: Safari's hierarchy does not hold its rows (seen on iOS 27),
        // so the only row (the one saved login for this page) is tapped by position, at most every 3 seconds.
        for i in 0..<40 where !filled() {
            if row.exists, row.isHittable { row.tap() }
            else if !picked, i % 6 == 4, !email.isHittable || !safari.keyboards.firstMatch.exists {
                safari.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.197)).tap()
            }
            usleep(500_000)
        }
        if !filled() { shot("not-filled"); print("SF-LABELS", labels(safari)); print("SB-LABELS", labels(springboard)) }
        XCTAssertTrue(filled(), "AutoFill filled the password")
    }
}
