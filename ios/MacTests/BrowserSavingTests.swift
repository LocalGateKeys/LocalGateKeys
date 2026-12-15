import XCTest
import LGKCore
@testable import AppSharedMac

/// Browser saves and captures (Windows `_capture_browser`, `_pending_browser`, `_save_pending_browser`, `_save_browser`,
/// `_check_browser`): a submitted login waits in RAM, the page's Save needs a gesture nonce, the app confirms, and the
/// write goes through the vault's store.
@MainActor
final class BrowserSavingTests: XCTestCase {
    private var vault: FakeBrowserVault!
    private var prompt: FakeBrowserPrompt!
    private var now: TimeInterval = 1000

    override func setUp() async throws {
        vault = FakeBrowserVault()
        prompt = FakeBrowserPrompt()
        now = 1000
    }

    private func broker() -> MacBrowserBroker {
        MacBrowserBroker(vault: vault, ui: prompt, settings: { true }, version: "1", clock: { [unowned self] in now })
    }

    private func send(_ b: MacBrowserBroker, _ action: String, _ extra: [String: Any] = [:],
                      origin: String = BrokerTest.origin, context: String? = nil) async -> [String: Any] {
        var request = BrokerTest.request(action, extra)
        request["origin"] = origin
        request["context"] = context ?? BrokerTest.pageContext(origin: origin)
        return await b.dispatch(request, peer: BrokerTest.verified)
    }

    private func nonce(_ b: MacBrowserBroker, origin: String = BrokerTest.origin) async -> String {
        await send(b, "begin_gesture_browser", ["user_gesture": true], origin: origin)["gesture_nonce"] as? String ?? ""
    }

    func testCapturePendingSaveRoundTrip() async {
        let b = broker()
        let captured = await send(b, "capture_browser", ["username": "alice", "password": "new-pw"])
        XCTAssertEqual(captured["ok"] as? Bool, true)
        XCTAssertEqual(captured["stored"] as? Bool, true)
        XCTAssertEqual(captured["status"] as? String, "new")
        let token = captured["pending_token"] as? String ?? ""
        XCTAssertFalse(token.isEmpty)
        XCTAssertEqual(captured["token"] as? String, token)

        let pending = await send(b, "pending_browser")
        XCTAssertEqual(pending["pending"] as? Bool, true)
        XCTAssertEqual(pending["username"] as? String, "alice")
        XCTAssertEqual(pending["status"] as? String, "new")
        XCTAssertNotNil(pending["age_ms"] as? Int)
        XCTAssertNil(pending["password"], "the password never goes back to the page")

        let saved = await send(b, "save_pending_browser", ["pending_token": token, "gesture_nonce": await nonce(b)])
        XCTAssertEqual(saved["ok"] as? Bool, true, "\(saved)")
        XCTAssertEqual(saved["status"] as? String, "created")
        XCTAssertEqual(prompt.saveConfirms.count, 1)
        XCTAssertEqual(prompt.saveConfirms.first?.title, "Save new login?")
        XCTAssertTrue(prompt.saveConfirms.first?.message.contains("https://example.com") == true)
        XCTAssertEqual(vault.commits.count, 1)
        XCTAssertEqual(vault.commits.first?.created, true)
        let item = vault.items.first
        XCTAssertEqual(item?.username, "alice")
        XCTAssertEqual(item?.record["password"]?.stringValue, "new-pw")
        XCTAssertEqual(item?.record["scope"]?.objectValue?["origin"]?.stringValue, BrokerTest.origin)

        let after = await send(b, "pending_browser")
        XCTAssertEqual(after["pending"] as? Bool, false, "a saved capture is gone")
    }

    func testCaptureExpiresAndOtherDocumentLosesIt() async {
        let b = broker()
        _ = await send(b, "capture_browser", ["username": "alice", "password": "pw"])
        // Another document of the tab after the redirect grace: the capture is erased.
        now += 13
        let other = await send(b, "pending_browser", context: BrokerTest.pageContext(document: "document-2"))
        XCTAssertEqual(other["pending"] as? Bool, false)
        _ = await send(b, "capture_browser", ["username": "alice", "password": "pw"])
        now += 91
        let late = await send(b, "pending_browser")
        XCTAssertEqual(late["pending"] as? Bool, false)
    }

    func testSameSiteHandoffHidesTheUsername() async {
        let b = broker()
        _ = await send(b, "capture_browser", ["username": "alice", "password": "pw"], origin: "https://login.example.com")
        let pending = await send(b, "pending_browser", origin: "https://www.example.com",
                                 context: BrokerTest.pageContext(document: "document-2", origin: "https://www.example.com"))
        XCTAssertEqual(pending["pending"] as? Bool, true)
        XCTAssertEqual(pending["handoff"] as? Bool, true)
        XCTAssertEqual(pending["origin"] as? String, "https://login.example.com")
        XCTAssertNil(pending["username"])
    }

    func testDiscardAndClear() async {
        let b = broker()
        let token = await send(b, "capture_browser", ["username": "alice", "password": "pw"])["pending_token"] as? String ?? ""
        _ = await send(b, "discard_pending_browser", ["pending_token": "wrong"])
        var pending = await send(b, "pending_browser")
        XCTAssertEqual(pending["pending"] as? Bool, true, "a wrong token discards nothing")
        _ = await send(b, "discard_pending_browser", ["pending_token": token])
        pending = await send(b, "pending_browser")
        XCTAssertEqual(pending["pending"] as? Bool, false)
        _ = await send(b, "capture_browser", ["username": "alice", "password": "pw"])
        do { let value = await send(b, "clear_pending_browser")["ok"] as? Bool; XCTAssertEqual(value, true) }
        pending = await send(b, "pending_browser")
        XCTAssertEqual(pending["pending"] as? Bool, false)
    }

    func testCaptureWhileLockedIsDeferred() async {
        vault.unlocked = false
        let reply = await send(broker(), "capture_browser", ["username": "alice", "password": "pw"])
        XCTAssertEqual(reply["status"] as? String, "deferred")
        XCTAssertEqual(reply["stored"] as? Bool, true)
        XCTAssertEqual(prompt.unlockCalls, 0)
        XCTAssertEqual(vault.loads, 0)
    }

    func testCaptureHonoursSavePromptsOff() async {
        vault.items = [FakeBrowserVault.login("a", url: "https://example.com", policy: ["save_prompts": .bool(false)])]
        let reply = await send(broker(), "capture_browser", ["username": "alice", "password": "other"])
        XCTAssertEqual(reply["stored"] as? Bool, false)
        XCTAssertEqual(reply["status"] as? String, "exists")
    }

    func testSaveNeedsGestureNonce() async {
        let b = broker()
        var reply = await send(b, "save_browser", ["username": "alice", "password": "pw"])
        XCTAssertEqual(reply["error"] as? String, "user_gesture_required")
        reply = await send(b, "save_browser", ["username": "alice", "password": "pw", "user_gesture": true])
        XCTAssertEqual(reply["error"] as? String, "gesture_nonce_required")
        reply = await send(b, "save_browser", ["username": "alice", "password": "pw", "gesture_nonce": "0011"])
        XCTAssertEqual(reply["error"] as? String, "gesture_nonce_invalid")
        let token = await send(b, "capture_browser", ["username": "alice", "password": "pw"])["pending_token"] ?? ""
        reply = await send(b, "save_pending_browser", ["pending_token": token])
        XCTAssertEqual(reply["error"] as? String, "user_gesture_required")
        XCTAssertTrue(prompt.saveConfirms.isEmpty)
        XCTAssertTrue(vault.commits.isEmpty)
    }

    func testSaveBrowserCreatesUpdatesAndSeesExact() async {
        let b = broker()
        var reply = await send(b, "save_browser", ["username": "alice", "password": "one", "gesture_nonce": await nonce(b)])
        XCTAssertEqual(reply["status"] as? String, "created")
        reply = await send(b, "save_browser", ["username": "alice", "password": "two", "gesture_nonce": await nonce(b)])
        XCTAssertEqual(reply["status"] as? String, "updated")
        XCTAssertEqual(prompt.saveConfirms.last?.title, "Update password?")
        XCTAssertEqual(vault.items.count, 1)
        let record = vault.items[0].record
        XCTAssertEqual(record["password"]?.stringValue, "two")
        XCTAssertEqual(record["password_history"]?.arrayValue?.first?.objectValue?["password"]?.stringValue, "one")
        let confirms = prompt.saveConfirms.count
        reply = await send(b, "save_browser", ["username": "alice", "password": "two", "gesture_nonce": await nonce(b)])
        XCTAssertEqual(reply["status"] as? String, "existing")
        XCTAssertEqual(prompt.saveConfirms.count, confirms, "nothing to confirm")
        XCTAssertEqual(vault.commits.count, 2)
    }

    func testSaveCancelledWritesNothing() async {
        prompt.saveAnswer = false
        let b = broker()
        let reply = await send(b, "save_browser", ["username": "alice", "password": "pw", "gesture_nonce": await nonce(b)])
        XCTAssertEqual(reply["error"] as? String, "user_cancelled")
        XCTAssertTrue(vault.commits.isEmpty)
    }

    func testSaveWhileLockedNeverWrites() async {
        vault.unlocked = false
        let b = broker()
        let reply = await send(b, "save_browser", ["username": "alice", "password": "pw", "gesture_nonce": await nonce(b)])
        XCTAssertEqual(reply["error"] as? String, "user_cancelled")
        XCTAssertEqual(prompt.unlockCalls, 1)
        XCTAssertTrue(vault.commits.isEmpty)
    }

    func testLockDuringConfirmationIsSessionChanged() async {
        let b = broker()
        prompt.onConfirmSave = { [unowned self] in vault.generation += 1 }
        let reply = await send(b, "save_browser", ["username": "alice", "password": "pw", "gesture_nonce": await nonce(b)])
        XCTAssertEqual(reply["error"] as? String, "session_changed")
        XCTAssertTrue(vault.commits.isEmpty)
    }

    func testStaleSessionIDIsRefused() async {
        let b = broker()
        let reply = await send(b, "save_browser", ["username": "alice", "password": "pw", "session_id": "old",
                                                   "gesture_nonce": await nonce(b)])
        XCTAssertEqual(reply["error"] as? String, "session_changed")
    }

    func testSavePendingWrongSiteIsEntryNotForSite() async {
        vault.items = [FakeBrowserVault.login("x", url: "https://other.com"),
                       FakeBrowserVault.login("y", url: "https://example.com", username: "bob", password: "old")]
        let b = broker()
        let token = await send(b, "capture_browser", ["username": "alice", "password": "pw"])["pending_token"] ?? ""
        var reply = await send(b, "save_pending_browser", ["pending_token": token, "entry_id": "x",
                                                           "gesture_nonce": await nonce(b)])
        XCTAssertEqual(reply["error"] as? String, "entry_not_for_site")
        XCTAssertTrue(prompt.saveConfirms.isEmpty)
        do { let value = await send(b, "pending_browser")["pending"] as? Bool; XCTAssertEqual(value, true, "the capture stays pending") }
        // The login of this site, picked in the save panel, is updated (username and password).
        reply = await send(b, "save_pending_browser", ["pending_token": token, "entry_id": "y",
                                                       "gesture_nonce": await nonce(b)])
        XCTAssertEqual(reply["status"] as? String, "updated")
        XCTAssertEqual(reply["entry_id"] as? String, "y")
        XCTAssertTrue(prompt.saveConfirms.last?.message.contains("bob") == true, "the dialog names the login it replaces")
        XCTAssertEqual(vault.item("y")?.username, "alice")
        XCTAssertEqual(vault.item("y")?.record["password"]?.stringValue, "pw")
    }

    func testPasswordOnlyCaptureUpdatesAChosenLogin() async {
        vault.items = [FakeBrowserVault.login("y", url: "https://example.com", username: "bob", password: "old")]
        let b = broker()
        let captured = await send(b, "capture_browser", ["username": "", "password": "fresh"])
        XCTAssertEqual(captured["status"] as? String, "update_only")
        let token = captured["pending_token"] ?? ""
        var reply = await send(b, "save_pending_browser", ["pending_token": token, "gesture_nonce": await nonce(b)])
        XCTAssertEqual(reply["error"] as? String, "entry_required")
        reply = await send(b, "save_pending_browser", ["pending_token": token, "entry_id": "y", "username": "mallory",
                                                       "gesture_nonce": await nonce(b)])
        XCTAssertEqual(reply["status"] as? String, "updated")
        XCTAssertEqual(vault.item("y")?.username, "bob", "a password-only capture keeps the login's username")
        XCTAssertEqual(vault.item("y")?.record["password"]?.stringValue, "fresh")
    }

    func testSavePendingWrongTokenIsSessionChanged() async {
        let b = broker()
        _ = await send(b, "capture_browser", ["username": "alice", "password": "pw"])
        let reply = await send(b, "save_pending_browser", ["pending_token": "nope", "gesture_nonce": await nonce(b)])
        XCTAssertEqual(reply["error"] as? String, "session_changed")
    }

    func testLookalikeNeedsConfirmation() async {
        vault.items = [FakeBrowserVault.login("a", url: "https://example.com")]
        let b = broker()
        let fake = "https://xn--xample-2of.com"
        var reply = await send(b, "save_browser", ["username": "carol", "password": "pw",
                                                   "gesture_nonce": await nonce(b, origin: fake)], origin: fake)
        XCTAssertEqual(reply["ok"] as? Bool, false)
        XCTAssertEqual(reply["error"] as? String, "lookalike_site")
        XCTAssertEqual(reply["kind"] as? String, "lookalike")
        XCTAssertEqual(reply["reason"] as? String, "homoglyph")
        XCTAssertEqual(reply["matched"] as? String, "example.com")
        XCTAssertTrue(prompt.saveConfirms.isEmpty)
        reply = await send(b, "save_browser", ["username": "carol", "password": "pw", "lookalike_confirmed": true,
                                               "gesture_nonce": await nonce(b, origin: fake)], origin: fake)
        XCTAssertEqual(reply["status"] as? String, "created")
        XCTAssertEqual(prompt.saveConfirms.last?.title, "Save login on a lookalike site?")
        XCTAssertTrue(prompt.saveConfirms.last?.message.contains("example.com") == true)
    }

    func testItemLimitOnFreeTier() async {
        vault.items = (0..<ItemLimit.freeItems).map { FakeBrowserVault.login("i\($0)", url: "https://site\($0).test") }
        let b = broker()
        let reply = await send(b, "save_browser", ["username": "alice", "password": "pw", "gesture_nonce": await nonce(b)])
        XCTAssertEqual(reply["ok"] as? Bool, false)
        XCTAssertEqual(reply["error"] as? String, "item_limit")
        XCTAssertEqual(reply["limit"] as? Int, ItemLimit.freeItems)
        XCTAssertEqual(reply["message"] as? String,
                       "Your free LocalGateKeys holds \(ItemLimit.freeItems) items. Upgrade to Pro for unlimited.")
        XCTAssertTrue(prompt.saveConfirms.isEmpty, "refused before the confirmation")
        XCTAssertTrue(vault.commits.isEmpty)
        // An update is never blocked, and Pro removes the limit.
        vault.items.append(FakeBrowserVault.login("e", url: "https://example.com", password: "old"))
        let update = await send(b, "save_browser", ["username": "alice", "password": "pw", "gesture_nonce": await nonce(b)])
        XCTAssertEqual(update["status"] as? String, "updated")
        vault.isPro = true
        let pro = await send(b, "save_browser", ["username": "zed", "password": "pw", "gesture_nonce": await nonce(b)])
        XCTAssertEqual(pro["status"] as? String, "created")
    }

    func testCheckWhileLockedReportsLocked() async {
        vault.unlocked = false
        let reply = await send(broker(), "check_browser", ["username": "alice", "password": "pw"])
        XCTAssertEqual(reply["ok"] as? Bool, true)
        XCTAssertEqual(reply["locked"] as? Bool, true)
        XCTAssertEqual(reply["status"] as? String, "locked")
        XCTAssertEqual(reply["match"] as? Bool, false)
        XCTAssertEqual(prompt.unlockCalls, 0)
        XCTAssertEqual(vault.loads, 0)
    }

    func testCheckAnswersExistsNeverThePasswordAndIsRateLimited() async {
        vault.items = [FakeBrowserVault.login("a", url: "https://example.com")]
        let b = broker()
        let right = await send(b, "check_browser", ["username": "alice", "password": "pw-secret"])
        let wrong = await send(b, "check_browser", ["username": "alice", "password": "guess"])
        XCTAssertEqual(right["status"] as? String, "exists")
        XCTAssertEqual(NSDictionary(dictionary: right), NSDictionary(dictionary: wrong), "the same reply for a right and a wrong guess")
        XCTAssertEqual(right["prompt"] as? Bool, true)
        do { let value = await send(b, "check_browser", ["username": "carol", "password": "x"])["status"] as? String; XCTAssertEqual(value, "new") }
        var last: [String: Any] = [:]
        for _ in 0..<8 { last = await send(b, "check_browser", ["username": "alice", "password": "x"]) }
        XCTAssertEqual(last["error"] as? String, "rate_limited")
        now += 61
        do { let value = await send(b, "check_browser", ["username": "alice", "password": "x"])["ok"] as? Bool; XCTAssertEqual(value, true) }
    }

    func testLockAnsweredAfterConfirmationNeverWrites() async {
        let b = broker()
        prompt.onConfirmSave = { [unowned self] in vault.unlocked = false }
        let reply = await send(b, "save_browser", ["username": "alice", "password": "pw", "gesture_nonce": await nonce(b)])
        XCTAssertEqual(reply["error"] as? String, "session_changed")
        XCTAssertTrue(vault.commits.isEmpty)
    }

    func testPendingCapturesCappedAt64() {
        let book = PendingSaveBook(clock: { [unowned self] in now })
        for tab in 0..<70 {
            now += 0.01
            book.put(.init(token: "t\(tab)", username: "u", password: "p", status: "new", created: now, documentID: "d"),
                     tab: tab, origin: BrokerTest.origin)
        }
        XCTAssertEqual(book.count, 64)
        XCTAssertNil(book.find(tab: 0, document: "d", origin: BrokerTest.origin) { _, _ in false }, "the oldest went first")
        XCTAssertNotNil(book.find(tab: 69, document: "d", origin: BrokerTest.origin) { _, _ in false })
    }
}

/// The panel's save confirmation: one prompt at a time, a timeout and a lock are a no.
@MainActor
final class BrowserSavePanelTests: XCTestCase {
    private var unlocked = true
    private var generation = 1

    private func panel(timeout: TimeInterval = 100) -> BrowserPickerPanel {
        BrowserPickerPanel(lock: { nil }, session: { [unowned self] in (unlocked, generation) }, saveTimeout: timeout,
                           showsWindow: false)
    }

    func testSecondPromptWhileAConfirmationIsOpenIsRefusedAtOnce() async {
        let p = panel()
        let first = Task { @MainActor in await p.confirmSave(title: "Save new login?", message: "m") }
        while p.prompt == nil { await Task.yield() }
        let second = await p.confirmSave(title: "Save new login?", message: "other")
        XCTAssertFalse(second)
        let picked = await p.pick([BrowserChoice(kind: .login, entryID: "a", label: "A")], origin: "https://a.test", kind: .login)
        XCTAssertNil(picked)
        p.answerSave(true)
        let answer = await first.value
        XCTAssertTrue(answer)
    }

    func testCancelledRequestClosesThePanelPrompt() async {
        let p = panel()
        let prompts = BrowserPromptDeadline(p, clock: { ProcessInfo.processInfo.systemUptime })
        let first = Task { @MainActor in await prompts.confirmSave(title: "Save new login?", message: "m") }
        while p.prompt == nil { await Task.yield() }
        first.cancel()
        let answer = await first.value
        XCTAssertFalse(answer)
        XCTAssertNil(p.prompt, "the slot is free again")
    }

    func testAnswerAfterTimeoutIsNo() async {
        let p = panel(timeout: 0.05)
        let answer = await p.confirmSave(title: "t", message: "m")
        XCTAssertFalse(answer)
        XCTAssertNil(p.prompt)
        p.answerSave(true)  // a late click does nothing
        XCTAssertNil(p.prompt)
    }

    func testLockWhileOpenIsNo() async {
        let p = panel()
        let first = Task { @MainActor in await p.confirmSave(title: "t", message: "m") }
        while p.prompt == nil { await Task.yield() }
        generation += 1
        p.answerSave(true)
        let answer = await first.value
        XCTAssertFalse(answer)
    }
}
