import XCTest

/// The Safari extension's toolbar button and popup on the iPhone (manifest `action`, `popup-safari.html`), end to
/// end on the local test page (`SafariExtensionUITestCase`). After a login is saved from Safari, the popup shows the
/// site, the "Fill this sign-in" hint, "1 login waiting to review" and the per-site switch "Offer to save logins on
/// this site" (on), and no "Open LocalGateKeys" button (Mac only). Off, a sign-in gets no save prompt; on again, it
/// does. The app's unlock then asks "Save from Safari?"; "Decide later" keeps the login waiting, so the popup
/// still counts it.
final class SafariToolbarUITests: SafariExtensionUITestCase {
    private let popupHint = "Fill this sign-in"
    private let switchLabel = "Offer to save logins on this site"

    /// Opens the popup from the Page Menu (Safari on iPhone has no toolbar of extension buttons), granting the
    /// site when Safari asks first, and waits for its content.
    @MainActor
    private func openPopup(_ step: String) {
        openPageMenu()
        let ext = extensionItem()
        XCTAssertTrue(ext.waitForExistence(timeout: 5), "LocalGateKeys in the Page Menu")
        ext.tap()
        let always = element(safari, "label BEGINSWITH 'Always Allow'")
        if always.waitForExistence(timeout: 2) {
            always.tap()
            let site = element(safari, "label CONTAINS[c] 'This Website'")
            if site.waitForExistence(timeout: 3) { site.tap() }
        }
        // The hint, or the switch once the background page answers (the popup may show a loading state first).
        let hint = element(safari, "label == %@ OR label CONTAINS %@", popupHint, switchLabel)
        if !hint.waitForExistence(timeout: 10) {
            shot("\(step)-no-popup")
            print("SF-LABELS", labels(safari))
            XCTFail("the toolbar popup opened (\(step))")
        }
        sleep(1)                                        // the count and the switch come from the background page
    }

    /// The popup's `<input role="switch">`: a switch (or checkbox) named by its row's label, else the only switch on
    /// screen (the page itself has none).
    @MainActor private var offerSwitch: XCUIElement {
        let named = element(safari, "label CONTAINS %@ AND (elementType == %d OR elementType == %d)", switchLabel,
                            XCUIElement.ElementType.switch.rawValue, XCUIElement.ElementType.checkBox.rawValue)
        return named.exists ? named : safari.switches.firstMatch
    }

    private func isOn(_ value: Any?) -> Bool {
        if let n = value as? NSNumber { return n.boolValue }
        return ["1", "on", "true", "checked"].contains(((value as? String) ?? "").lowercased())
    }

    @MainActor
    private func switchIsOn() -> Bool? {
        let s = offerSwitch
        guard s.waitForExistence(timeout: 30) else { print("SF-NO-SWITCH", labels(safari)); return nil }
        return isOn(s.value)
    }

    /// The popup as it shows now: the site, the hint, the count, the switch, and no Mac-only button.
    @MainActor
    private func checkPopup(waiting: Int, switchOn: Bool, _ step: String) {
        shot(step)
        print("SF-POPUP", step, labels(safari))
        XCTAssertTrue(element(safari, "label == 'loginlab.localhost'").exists, "the popup names the tab's site")
        XCTAssertTrue(element(safari, "label == %@", popupHint).exists, "the fill hint")
        // "1 login waiting to review", "N logins waiting to review": matched by its words and its leading number,
        // so wording around it (a loading state) may change.
        let row = element(safari, "label CONTAINS[c] 'waiting to review'")
        if waiting == 0 {
            XCTAssertFalse(row.waitForExistence(timeout: 3), "no waiting row with an empty inbox")
        } else {
            var shown: Int?
            for _ in 0..<10 {
                if row.exists, let n = Int(row.label.prefix(while: \.isNumber)) { shown = n; if n == waiting { break } }
                usleep(500_000)
            }
            XCTAssertEqual(shown, waiting, "the waiting row counts \(waiting)")
        }
        XCTAssertFalse(element(safari, "label == 'Open LocalGateKeys'").exists, "no Open LocalGateKeys button on iPhone")
        XCTAssertEqual(switchIsOn(), switchOn, "the per-site switch")
    }

    @MainActor
    private func setSwitch(_ on: Bool) {
        let s = offerSwitch
        XCTAssertTrue(s.waitForExistence(timeout: 5))
        // By coordinate once its frame has settled (`tapPopupSwitch`): XCUITest calls the switch not hittable while
        // the sheet settles, and on iOS 27 a reopened sheet first reports the switch near the top of the screen,
        // where a tap closes the sheet (the step 4 failure at this line). If the sheet closed all the same, it is
        // opened again and the switch tapped once more.
        func done() -> Bool { offerSwitch.exists && isOn(offerSwitch.value) == on }
        for _ in 0..<3 where !done() {
            if !offerSwitch.exists {
                print("SF-SWITCH-SHEET-CLOSED", labels(safari))
                shot("switch-sheet-closed")
                openPopup("switch-retry")
                XCTAssertTrue(offerSwitch.waitForExistence(timeout: 30), "the switch after reopening")
                if done() { break }
            }
            tapPopupSwitch { offerSwitch }
            for _ in 0..<10 where !done() {
                if !offerSwitch.exists && !safari.buttons["Done"].exists { break }   // the sheet closed
                usleep(500_000)
            }
        }
        XCTAssertTrue(offerSwitch.waitForExistence(timeout: 5), "the popup stayed open")
        XCTAssertEqual(isOn(offerSwitch.value), on, "the switch turned \(on ? "on" : "off")")
    }

    /// The app's "Save from Safari?" sheet, answered: `later` keeps the logins waiting, otherwise all are
    /// deselected and deleted (a clean inbox before the test). False when the sheet did not show.
    @MainActor @discardableResult
    private func answerReview(_ app: XCUIApplication, later: Bool, timeout: TimeInterval) -> Bool {
        let title = app.navigationBars["Save from Safari?"]
        guard title.waitForExistence(timeout: timeout) else { return false }
        shot(later ? "app-review-sheet" : "app-review-sheet-before-test")
        if later {
            title.buttons["Decide later"].tap()
        } else {
            // Every row starts selected and the confirm button reads "Save N"; with none selected it reads
            // "Delete all". Each row is one button whose label joins site, username and "New login · <origin>"
            // (the selection shows only as a "Selected" child, not as the button's selected state): tap each row
            // once (the list scrolls to it), then check the button reads "Delete all".
            let confirm = title.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Save ' OR label == 'Delete all'")).firstMatch
            XCTAssertTrue(confirm.waitForExistence(timeout: 3), "the review sheet's confirm button")
            let rows = app.buttons.matching(NSPredicate(format: "label CONTAINS ' · '"))
            let total = Int(confirm.label.dropFirst("Save ".count)) ?? 0
            for i in 0..<min(total, 60) where confirm.label != "Delete all" {
                let row = rows.element(boundBy: i)
                guard row.exists else { break }
                row.tap()
            }
            print("SF-REVIEW-CLEANUP", confirm.label)
            if confirm.label == "Delete all" {
                confirm.tap()
            } else {
                print("SF-REVIEW-LABELS", labels(app))
                XCTFail("could not deselect every login in Save from Safari? (\(confirm.label))")
                title.buttons["Decide later"].tap()
            }
        }
        XCTAssertTrue(title.waitForNonExistence(timeout: 5), "the review sheet closed")
        return true
    }

    @MainActor
    func testToolbarPopupCountsWaitingLoginsAndTurnsSavingOffPerSite() throws {
        let stamp = Int(Date().timeIntervalSince1970) % 1_000_000
        // A clean inbox: what earlier runs left is deleted at this unlock.
        let app = unlockApp(slim: true)
        answerReview(app, later: false, timeout: 5)
        allowExtension()

        // 1. A new login, saved from the prompt.
        open(page())
        signIn("tb\(stamp)@example.com", "demo-Toolbar-orbit-1")
        XCTAssertTrue(savePrompt.waitForExistence(timeout: 20), "the save prompt for a new login")
        shot("1-save-prompt")
        // The in-page prompt's buttons: "Save login", "Not now", "Never on this site".
        // Only "Save login": Safari's own "Save Password?" sheet can show at the same time and has a plain "Save"
        // button that saves to Passwords instead (seen on iOS 27). That sheet is answered "Not Now" first.
        dismissSafariSavePassword()
        let save = element(safari, "label == 'Save login' AND elementType == %d", XCUIElement.ElementType.button.rawValue)
        XCTAssertTrue(save.waitForExistence(timeout: 5), "the prompt's Save login button")
        tapNow(save)
        XCTAssertTrue(element(safari, "label BEGINSWITH 'Saved' OR label CONTAINS 'next time you open it'").waitForExistence(timeout: 10),
                      "the saved notice")
        shot("1-saved-notice")

        // 2. The popup: site, hint, 1 waiting, switch on, no Open button.
        openPopup("2-popup")
        checkPopup(waiting: 1, switchOn: true, "2-popup-one-waiting")

        // 3. Off for this site: a sign-in gets no prompt.
        setSwitch(false)
        shot("3-popup-switch-off")
        closePopup()
        open(page(), grant: false)
        signIn("tb.off\(stamp)@example.com", "demo-Toolbar-orbit-2")
        XCTAssertTrue(element(safari, "label == 'Signed in'").waitForExistence(timeout: 5), "the page signed in")
        XCTAssertFalse(savePrompt.waitForExistence(timeout: 15), "no save prompt while saving is off for the site")
        shot("3-no-prompt-when-off")
        // With LocalGateKeys silent, Safari's own "Save Password?" sheet is left on screen; while it shows, Safari
        // never reports its animations complete and every later step waits 60 s (seen on iOS 27).
        dismissSafariSavePassword()

        // 4. On again: still on after reopening, and the prompt is back ("Not now", so 1 stays waiting).
        openPopup("4-popup")
        XCTAssertEqual(switchIsOn(), false, "the switch stayed off")
        setSwitch(true)
        closePopup()
        openPopup("4-popup-reopened")
        checkPopup(waiting: 1, switchOn: true, "4-popup-switch-on-again")
        closePopup()
        open(page(), grant: false)
        signIn("tb.on\(stamp)@example.com", "demo-Toolbar-orbit-3")
        XCTAssertTrue(savePrompt.waitForExistence(timeout: 20), "the save prompt is back")
        shot("4-prompt-back")
        dismissSafariSavePassword()                     // its "Not Now" differs from the prompt's "Not now" by case only
        let notNow = element(safari, "label == 'Not now' AND elementType == %d", XCUIElement.ElementType.button.rawValue)
        if notNow.waitForExistence(timeout: 3) { tapNow(notNow) } else { print("SF-NO-NOTNOW", labels(safari)) }

        // 5. The app asks at its unlock; "Decide later" keeps the login waiting.
        let again = unlockApp(slim: true)
        XCTAssertTrue(answerReview(again, later: true, timeout: 15), "the app asks Save from Safari?")
        XCUIDevice.shared.system.open(URL(string: page())!)
        XCTAssertTrue(safari.wait(for: .runningForeground, timeout: 10))
        XCTAssertTrue(element(safari, "label == 'Login lab'").waitForExistence(timeout: 15))
        openPopup("5-popup")
        checkPopup(waiting: 1, switchOn: true, "5-popup-after-decide-later")
        closePopup()
    }

    // MARK: - PENDING checks of 2026-11-18 (framed save prompt, strict CSP, full vault, subdomain)

    private var appearanceTag: String { ProcessInfo.processInfo.environment["LGK_APPEARANCE"] ?? "light" }

    @MainActor private func promptButton(_ label: String) -> XCUIElement {
        element(safari, "label == %@ AND elementType == %d", label, XCUIElement.ElementType.button.rawValue)
    }

    /// The framed prompt's editable username: a text field holding `user` (the page's own Email field is gone once
    /// the test page has signed in).
    @MainActor private func promptUsernameField(_ user: String) -> XCUIElement {
        safari.textFields.matching(NSPredicate(format: "value == %@", user)).firstMatch
    }

    /// PENDING "Safari save prompt in the panel frame": it shows, the username edits and saves under the new name,
    /// Not now and Never on this site work. Screenshots are named by `TEST_RUNNER_LGK_APPEARANCE` (light, dark), set
    /// with `simctl ui <udid> appearance` before the run.
    @MainActor
    func testFramedSavePromptEditsTheUsernameAndNotNowAndNeverWork() throws {
        let stamp = Int(Date().timeIntervalSince1970) % 1_000_000
        let tag = appearanceTag
        let app = unlockApp(slim: true)
        answerReview(app, later: false, timeout: 5)
        allowExtension()

        // 1. The prompt shows; the username is an editable field; saved under the new name.
        open(page())
        let typed = "fr\(stamp)@example.com", renamed = "renamed\(stamp)@example.com"
        signIn(typed, "demo-Frame-orbit-1")
        XCTAssertTrue(savePrompt.waitForExistence(timeout: 20), "the save prompt for a new login")
        dismissSafariSavePassword()
        shot("frame-\(tag)-1-prompt")
        print("SF-FRAME-PROMPT", labels(safari))
        let field = promptUsernameField(typed)
        // The frame's content reaches the accessibility tree a while after the prompt's title (slow under load).
        XCTAssertTrue(field.waitForExistence(timeout: 20), "the framed prompt has an editable username field")
        if field.exists {
            // Found by its value, which changes while it is edited: tapped once, then the keys go to the focused
            // field through the app (a query by value or by "Username" no longer resolves mid-edit).
            // Tapped at its right end: a tap in the middle put the caret before the text (seen on iOS 27), so the
            // deletes did nothing and the new name went in front of the old one. Safari also zooms to the field on
            // focus, so the field is found again before each tap.
            field.coordinate(withNormalizedOffset: CGVector(dx: 0.97, dy: 0.5)).tap()
            sleep(2)
            safari.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: typed.count + 2))
            var rest = Substring(renamed)
            while !rest.isEmpty { safari.typeText(String(rest.prefix(3))); rest = rest.dropFirst(3) }
            let edited = promptUsernameField(renamed)
            for _ in 0..<2 where !edited.waitForExistence(timeout: 2) {
                // Keys dropped or the caret moved: clear what the field holds and type the name again.
                let now = safari.textFields.matching(NSPredicate(format: "value CONTAINS 'renamed' OR value CONTAINS %@", "fr\(stamp)")).firstMatch
                print("SF-FRAME-FIELD-NOW", String(describing: now.value))
                let len = ((now.value as? String) ?? "").count
                if now.exists { now.coordinate(withNormalizedOffset: CGVector(dx: 0.97, dy: 0.5)).tap(); sleep(1) }
                safari.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: len + 2))
                safari.typeText(renamed)
            }
            shot("frame-\(tag)-2-username-edited")
            print("SF-FRAME-EDITED", String(describing: edited.exists))
            XCTAssertTrue(edited.exists, "the username field reads the new name")
            // While the keyboard is up the prompt's buttons sit under it (and under Safari's address pill), so a
            // tap on "Save login" lands on the keyboard: closed first with the bar's ✓, as a person would.
            let keyboardDone = safari.buttons.matching(NSPredicate(format: "label == 'Done' OR identifier == 'Done'")).firstMatch
            if safari.keyboards.firstMatch.exists, keyboardDone.exists { keyboardDone.tap() }
            _ = safari.keyboards.firstMatch.waitForNonExistence(timeout: 5)
            sleep(1)
            shot("frame-\(tag)-2b-keyboard-closed")
            XCTAssertTrue(promptUsernameField(renamed).exists, "the new name stays after the keyboard closes")
        }
        let save = promptButton("Save login")
        XCTAssertTrue(save.waitForExistence(timeout: 5), "Save login")
        tapNow(save)
        XCTAssertTrue(element(safari, "label BEGINSWITH 'Saved' OR label CONTAINS 'next time you open it'").waitForExistence(timeout: 10),
                      "the saved notice")
        shot("frame-\(tag)-3-saved")
        let review = unlockApp(slim: true)
        let title = review.navigationBars["Save from Safari?"]
        XCTAssertTrue(title.waitForExistence(timeout: 15), "the app asks Save from Safari?")
        shot("frame-\(tag)-4-app-review")
        print("SF-FRAME-REVIEW", labels(review))
        XCTAssertTrue(element(review, "label CONTAINS %@", renamed).exists, "saved under the edited username")
        XCTAssertFalse(element(review, "label CONTAINS %@", typed).exists, "not under the typed username")
        answerReview(review, later: false, timeout: 5)

        // 2. Not now: the prompt closes, nothing waits, and the next sign-in is asked again.
        open(page())
        signIn("fr.later\(stamp)@example.com", "demo-Frame-orbit-2")
        XCTAssertTrue(savePrompt.waitForExistence(timeout: 20), "the save prompt (Not now)")
        dismissSafariSavePassword()
        let notNow = promptButton("Not now")
        XCTAssertTrue(notNow.waitForExistence(timeout: 5), "Not now")
        tapNow(notNow)
        XCTAssertTrue(savePrompt.waitForNonExistence(timeout: 5), "Not now closes the prompt")
        shot("frame-\(tag)-5-after-not-now")
        openPopup("not-now-popup")
        XCTAssertFalse(element(safari, "label CONTAINS[c] 'waiting to review'").waitForExistence(timeout: 3), "Not now keeps nothing waiting")
        XCTAssertEqual(switchIsOn(), true, "Not now leaves saving on for the site")
        closePopup()

        // 3. Never on this site: the prompt closes, the next sign-in gets none, and the popup's switch is off.
        open(page(), grant: false)
        signIn("fr.never\(stamp)@example.com", "demo-Frame-orbit-3")
        XCTAssertTrue(savePrompt.waitForExistence(timeout: 20), "the save prompt is asked again after Not now")
        dismissSafariSavePassword()
        shot("frame-\(tag)-6-prompt-again")
        let never = promptButton("Never on this site")
        XCTAssertTrue(never.waitForExistence(timeout: 5), "Never on this site")
        tapNow(never)
        XCTAssertTrue(savePrompt.waitForNonExistence(timeout: 5), "Never closes the prompt")
        open(page(), grant: false)
        signIn("fr.never2\(stamp)@example.com", "demo-Frame-orbit-4")
        XCTAssertTrue(element(safari, "label == 'Signed in'").waitForExistence(timeout: 5), "the page signed in")
        XCTAssertFalse(savePrompt.waitForExistence(timeout: 15), "no prompt after Never on this site")
        dismissSafariSavePassword()
        shot("frame-\(tag)-7-no-prompt-after-never")
        openPopup("never-popup")
        XCTAssertEqual(switchIsOn(), false, "Never on this site turned the site's switch off")
        shot("frame-\(tag)-8-popup-switch-off")
        setSwitch(true)                                  // leave saving on for later runs
        closePopup()
    }

    /// PENDING "iPad: sheets": the app's sheets on the iPad show as sheets (narrower than the window, not full
    /// screen) and whole (their title bar and buttons inside the window): "Save from Safari?" (when Safari left a
    /// login waiting), the new login's editor, the generator over it, and the editor an `otpauth://` link opens.
    /// Screenshots are the evidence; the frames are printed (`SHEET-FRAME`).
    @MainActor
    func testIPadSheetsShowAsSheetsAndWhole() throws {
        try XCTSkipUnless(UIDevice.current.userInterfaceIdiom == .pad, "iPad only")
        let app = unlockApp(slim: true)
        let window = app.windows.firstMatch.frame
        func check(_ bar: XCUIElement, _ name: String) {
            XCTAssertTrue(bar.waitForExistence(timeout: 10), "\(name) shows")
            sleep(1)
            shot("ipad-sheet-\(name)")
            let f = bar.frame
            print("SHEET-FRAME \(name) bar=\(f) window=\(window)")
            XCTAssertLessThan(f.width, window.width - 40, "\(name) is a sheet, narrower than the window")
            XCTAssertTrue(window.contains(f), "\(name)'s title bar is inside the window")
            for b in bar.buttons.allElementsBoundByIndex where b.exists {
                print("SHEET-BUTTON \(name) \(b.label) \(b.frame)")
                XCTAssertTrue(window.contains(b.frame), "\(name)'s \(b.label) button is inside the window")
            }
        }
        // 1. "Save from Safari?" when a login waits (the Safari steps of this run leave one).
        let review = app.navigationBars["Save from Safari?"]
        if review.waitForExistence(timeout: 5) {
            check(review, "save-from-safari")
            review.buttons["Decide later"].tap()
            XCTAssertTrue(review.waitForNonExistence(timeout: 5))
        } else {
            print("SHEET-NO-REVIEW: nothing waited from Safari")
        }
        // 2. New item › Website login: the editor.
        // The iPad keeps a second, hidden "New item" (frame at infinity): the one on screen.
        XCTAssertTrue(app.buttons["New item"].firstMatch.waitForExistence(timeout: 10), "New item")
        let plus = app.buttons.matching(NSPredicate(format: "label == 'New item'")).allElementsBoundByIndex
            .first { $0.isHittable } ?? app.buttons["New item"].firstMatch
        plus.tap()
        let web = app.buttons["Website login"].firstMatch
        XCTAssertTrue(web.waitForExistence(timeout: 5), "Website login in the New item menu")
        web.tap()
        let editor = app.navigationBars["New website login"]
        check(editor, "editor")
        // 3. The generator over it.
        let gen = app.buttons["Generate password"].firstMatch
        if gen.waitForExistence(timeout: 5) {
            gen.tap()
            check(app.navigationBars["Generator"], "generator")
            let close = app.navigationBars["Generator"].buttons.firstMatch
            if close.exists { close.tap() }
            _ = app.navigationBars["Generator"].waitForNonExistence(timeout: 5)
        }
        if editor.exists { editor.buttons["Cancel"].tap() }
        let discard = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Discard' OR label == 'Delete Draft'")).firstMatch
        if discard.waitForExistence(timeout: 2) { discard.tap() }
        XCTAssertTrue(editor.waitForNonExistence(timeout: 5), "the editor closed")
        // 4. An otpauth link: the new login's editor with the key filled.
        let stamp = Int(Date().timeIntervalSince1970) % 1_000_000
        XCUIDevice.shared.system.open(URL(string: "otpauth://totp/IPAD\(stamp):ipad@example.com?secret=JBSWY3DPEHPK3PXP&issuer=IPAD\(stamp)")!)
        // The app may lock on the way (the link is held until it is unlocked): Face ID from the Mac.
        let unlock = app.buttons["Unlock"]
        for _ in 0..<8 where !app.navigationBars["New website login"].waitForExistence(timeout: 5) {
            if unlock.exists, unlock.isHittable { unlock.tap() }
        }
        check(app.navigationBars["New website login"], "otpauth-editor")
        app.navigationBars["New website login"].buttons["Cancel"].tap()
        if discard.waitForExistence(timeout: 2) { discard.tap() }
        // 5. The same in portrait.
        XCUIDevice.shared.orientation = .portrait
        sleep(2)
        plus.tap()
        if web.waitForExistence(timeout: 5) { web.tap() }
        let portraitWindow = app.windows.firstMatch.frame
        XCTAssertTrue(editor.waitForExistence(timeout: 10))
        sleep(1)
        shot("ipad-sheet-editor-portrait")
        print("SHEET-FRAME editor-portrait bar=\(editor.frame) window=\(portraitWindow)")
        XCTAssertTrue(portraitWindow.contains(editor.frame), "the editor's title bar is inside the portrait window")
        editor.buttons["Cancel"].tap()
        if discard.waitForExistence(timeout: 2) { discard.tap() }
    }

    /// PENDING "on a page with a strict CSP (`frame-src 'none'`) the in-page prompt appears after about 3 s instead":
    /// `login-csp.html` carries that policy. The in-page prompt has no editable username.
    @MainActor
    func testStrictCSPPageGetsTheInPagePromptAfterTheFrameTimeout() throws {
        let stamp = Int(Date().timeIntervalSince1970) % 1_000_000
        let app = unlockApp(slim: true)
        answerReview(app, later: false, timeout: 5)
        allowExtension()
        open(page())                                     // the site is allowed and saving is on
        // The framed prompt's time on the plain page, for comparison.
        let plainUser = "csp.plain\(stamp)@example.com"
        signIn(plainUser, "demo-Csp-orbit-1")
        var start = Date()
        XCTAssertTrue(savePrompt.waitForExistence(timeout: 20), "the framed prompt on the plain page")
        let framedAfter = Date().timeIntervalSince(start)
        let framedEditable = promptUsernameField(plainUser).waitForExistence(timeout: 3)
        dismissSafariSavePassword()
        if promptButton("Not now").waitForExistence(timeout: 3) { tapNow(promptButton("Not now")) }
        // The strict page.
        let url = "https://loginlab.localhost:\(port)/login-csp.html"
        XCUIDevice.shared.system.open(URL(string: url)!)
        XCTAssertTrue(safari.textFields["Email"].firstMatch.waitForExistence(timeout: 20), "the strict page's form")
        sleep(2)
        let user = "csp\(stamp)@example.com"
        signIn(user, "demo-Csp-orbit-2")
        start = Date()
        let shown = savePrompt.waitForExistence(timeout: 25)
        let after = Date().timeIntervalSince(start)
        dismissSafariSavePassword()
        shot("csp-prompt")
        print("SF-CSP shown=\(shown) after=\(after) framedAfter=\(framedAfter) framedEditable=\(framedEditable)")
        print("SF-CSP-LABELS", labels(safari))
        XCTAssertTrue(shown, "the prompt appears on the strict CSP page")
        XCTAssertFalse(promptUsernameField(user).exists, "the in-page prompt has no editable username")
        XCTAssertTrue(promptButton("Save login").exists, "the in-page prompt offers Save login")
        // Timings are logged above; the bounds are wide because both waits poll on a slow simulator. The order
        // (the in-page prompt only after the frame's ~3 s timeout) is what is checked.
        XCTAssertGreaterThan(after, framedAfter + 1.0, "the in-page prompt comes after the frame's timeout")
        XCTAssertLessThan(after, 20, "after the frame's timeout, not stuck")
        if promptButton("Not now").exists { tapNow(promptButton("Not now")) }
    }

    /// PENDING "Safari: a full free vault refuses": the full demo vault (the extension never sees `LGK_DEBUG_PRO`, so
    /// to it this is a free vault over the limit) gets the prompt with the notice and no Save button.
    @MainActor
    func testFullFreeVaultGetsNoSaveButton() throws {
        let stamp = Int(Date().timeIntervalSince1970) % 1_000_000
        let app = unlockApp()
        answerReview(app, later: false, timeout: 5)
        allowExtension()
        open(page())
        signIn("full\(stamp)@example.com", "demo-Full-orbit-1")
        let shown = savePrompt.waitForExistence(timeout: 20)
        dismissSafariSavePassword()
        shot("full-vault-prompt")
        print("SF-FULL shown=\(shown)", labels(safari))
        XCTAssertTrue(shown, "the prompt shows with the notice")
        XCTAssertFalse(promptButton("Save login").exists, "no Save login button for a full free vault")
        XCTAssertTrue(element(safari, "label CONTAINS[c] 'full' OR label CONTAINS[c] 'Pro'").exists, "the notice says why")
        if promptButton("Not now").exists { tapNow(promptButton("Not now")) }
        // Nothing reached the inbox.
        let again = unlockApp()
        XCTAssertFalse(again.navigationBars["Save from Safari?"].waitForExistence(timeout: 8), "nothing was saved from Safari")
    }

    /// PENDING "A subdomain of a saved domain shows no Related site badge": `sub.loginlab.localhost` while
    /// `loginlab.localhost` is saved.
    @MainActor
    func testSubdomainOfASavedSiteShowsNoRelatedSiteBadge() throws {
        let stamp = Int(Date().timeIntervalSince1970) % 1_000_000
        let app = unlockApp(slim: true)
        answerReview(app, later: false, timeout: 5)
        allowExtension()
        open(page("sub.loginlab.localhost"))
        let email = safari.textFields["Email"].firstMatch
        email.tap(); sleep(3)                            // the verdict is asked on focus
        shot("subdomain-focus")
        XCTAssertFalse(element(safari, "label CONTAINS[c] 'Related site'").exists, "no Related site badge on focus")
        signIn("sub\(stamp)@example.com", "demo-Sub-orbit-1")
        let shown = savePrompt.waitForExistence(timeout: 20)
        dismissSafariSavePassword()
        shot("subdomain-prompt")
        print("SF-SUB shown=\(shown)", labels(safari))
        XCTAssertFalse(element(safari, "label CONTAINS[c] 'Related site'").exists, "no Related site badge in the prompt")
        XCTAssertFalse(element(safari, "label CONTAINS 'Is this the right site?'").exists, "no lookalike guard on a subdomain")
        XCTAssertTrue(shown, "a new login on the subdomain gets the save prompt")
        if promptButton("Not now").exists { tapNow(promptButton("Not now")) }
        openPageMenu()
        let ext = extensionItem()
        XCTAssertTrue(ext.waitForExistence(timeout: 5)); ext.tap()
        sleep(4)
        shot("subdomain-popup")
        print("SF-SUB-POPUP", labels(safari))
        XCTAssertFalse(element(safari, "label CONTAINS[c] 'Related site'").exists, "no Related site badge in the popup")
        closePopup()
    }
}
