import XCTest
import LGKCore
@testable import AppSharedMac

/// The browser broker's dispatch (Windows `BrowserBroker.dispatch_remote`): order of checks, gestures, grants, busy.
@MainActor
final class MacBrowserBrokerTests: XCTestCase {
    private var vault: FakeBrowserVault!
    private var prompt: FakeBrowserPrompt!
    private var enabled = true
    private var now: TimeInterval = 1000

    override func setUp() async throws {
        vault = FakeBrowserVault()
        vault.items = [FakeBrowserVault.login("l1", url: "https://example.com")]
        prompt = FakeBrowserPrompt()
        enabled = true
        now = 1000
    }

    private func broker() -> MacBrowserBroker {
        MacBrowserBroker(vault: vault, ui: prompt, settings: { [unowned self] in enabled }, version: "9.9",
                         clock: { [unowned self] in now })
    }

    private func send(_ broker: MacBrowserBroker, _ action: String, _ extra: [String: Any] = [:],
                      peer: BrowserPeer = BrokerTest.verified) async -> [String: Any] {
        await broker.dispatch(BrokerTest.request(action, extra), peer: peer)
    }

    func testPingReportsLocked() async {
        let b = broker()
        var reply = await send(b, "ping")
        XCTAssertEqual(reply["ok"] as? Bool, true)
        XCTAssertEqual(reply["version"] as? String, "9.9")
        XCTAssertEqual(reply["locked"] as? Bool, false)
        vault.unlocked = false
        enabled = false
        reply = await b.dispatch(["action": "ping"], peer: BrowserPeer(isOwnHost: true, browser: nil, browserVerified: false))
        XCTAssertEqual(reply["locked"] as? Bool, true, "ping answers whatever the setting, protocol and peer")
    }

    func testWrongProtocolIsVersionMismatch() async {
        let b = broker()
        for value: Any in [Int64(1), "2", true, NSNull()] {
            let reply = await b.dispatch(BrokerTest.request("begin_browser", ["protocol": value, "user_gesture": true]),
                                         peer: BrokerTest.verified)
            XCTAssertEqual(reply["error"] as? String, "version_mismatch", "\(value)")
        }
        var missing = BrokerTest.request("begin_browser")
        missing["protocol"] = nil
        let reply = await b.dispatch(missing, peer: BrokerTest.verified)
        XCTAssertEqual(reply["error"] as? String, "version_mismatch")
    }

    func testDisabledSettingAnswersIntegrationDisabled() async {
        enabled = false
        let reply = await send(broker(), "begin_browser", ["user_gesture": true])
        XCTAssertEqual(reply["error"] as? String, "integration_disabled")
        XCTAssertTrue(prompt.picks.isEmpty)
    }

    func testUnverifiedPeerGetsOnlyPing() async {
        let b = broker()
        let peer = BrowserPeer(isOwnHost: true, browser: nil, browserVerified: false)
        let reply = await send(b, "begin_browser", ["user_gesture": true], peer: peer)
        XCTAssertEqual(reply["error"] as? String, "caller_not_browser")
        XCTAssertEqual(reply["stage"] as? String, "peer")
    }

    func testFamilyProtocolChecks() async {
        let b = broker()
        b.register("begin_identity_browser") { _, _, _, _ in ["ok": true] }
        b.register("cancel_card_browser") { _, _, _, _ in ["ok": true] }
        var reply = await send(b, "begin_identity_browser")
        XCTAssertEqual(reply["error"] as? String, "version_mismatch")
        reply = await send(b, "begin_identity_browser", ["identity_protocol": Int64(1)])
        XCTAssertEqual(reply["error"] as? String, "invalid_request", "identity needs the structured page context")
        reply = await send(b, "begin_identity_browser", ["identity_protocol": Int64(1), "context": BrokerTest.pageContext()])
        XCTAssertEqual(reply["ok"] as? Bool, true)
        reply = await send(b, "cancel_card_browser")
        XCTAssertEqual(reply["ok"] as? Bool, true, "a timeout cancel carries no card_protocol")
        reply = await send(b, "passkey_get_browser")
        XCTAssertEqual(reply["error"] as? String, "version_mismatch")
    }

    func testBadOriginOrContextIsInvalidRequest() async {
        let b = broker()
        var reply = await send(b, "begin_browser", ["origin": "notaurl", "user_gesture": true])
        XCTAssertEqual(reply["error"] as? String, "invalid_request")
        reply = await send(b, "begin_browser", ["context": "short", "user_gesture": true])
        XCTAssertEqual(reply["error"] as? String, "invalid_request")
        reply = await send(b, "begin_browser", ["url": "https://other.com/login", "user_gesture": true])
        XCTAssertEqual(reply["error"] as? String, "invalid_request", "a url outside the origin")
    }

    func testUnknownActionUnsupported() async {
        let reply = await send(broker(), "format_disk")
        XCTAssertEqual(reply["error"] as? String, "unsupported_action")
    }

    func testGestureNonceSingleUseBoundAndExpiring() async throws {
        let b = broker()
        let begin = await send(b, "begin_browser", ["user_gesture": true])
        let nonce = try XCTUnwrap(begin["gesture_nonce"] as? String)
        XCTAssertEqual(nonce.count, 32)
        XCTAssertEqual(begin["gesture_expires_in"] as? Int, 30)
        let grant = begin["grant"] as? String ?? ""
        // No nonce: refused.
        var reply = await send(b, "get_browser", ["grant": grant, "entry_id": "l1"])
        XCTAssertEqual(reply["error"] as? String, "gesture_nonce_required")
        // Another tab's context: refused, and the nonce survives.
        reply = await send(b, "get_browser", ["grant": grant, "entry_id": "l1", "gesture_nonce": nonce,
                                              "context": "[2,0,\"doc-other-tab\"]"])
        XCTAssertEqual(reply["error"] as? String, "gesture_nonce_invalid")
        reply = await send(b, "get_browser", ["grant": grant, "entry_id": "l1", "gesture_nonce": nonce])
        XCTAssertEqual(reply["ok"] as? Bool, true)
        reply = await send(b, "get_browser", ["grant": grant, "entry_id": "l1", "gesture_nonce": nonce])
        XCTAssertEqual(reply["error"] as? String, "gesture_nonce_invalid", "single use")
        // Expiry.
        let again = await send(b, "begin_browser", ["user_gesture": true])
        now += 31
        reply = await send(b, "get_browser", ["grant": again["grant"] ?? "", "entry_id": "l1",
                                              "gesture_nonce": again["gesture_nonce"] ?? ""])
        XCTAssertEqual(reply["error"] as? String, "gesture_nonce_invalid")
    }

    func testGestureNonceValidAt29ExpiredAt31() {
        var clock: TimeInterval = 0
        let book = GestureBook(clock: { clock })
        let one = book.issue(origin: "o", context: "c"), two = book.issue(origin: "o", context: "c")
        clock = 29
        XCTAssertNil(book.check(["gesture_nonce": one], origin: "o", context: "c", grantBound: true))
        clock = 31
        XCTAssertEqual(book.check(["gesture_nonce": two], origin: "o", context: "c", grantBound: true)?["error"] as? String,
                       "gesture_nonce_invalid")
    }

    func testContextLengthCountsScalars() async {
        let b = broker()
        let reply = await send(b, "begin_browser", ["user_gesture": true, "context": String(repeating: "\u{1F600}", count: 15)])
        XCTAssertEqual(reply["error"] as? String, "invalid_request", "15 scalars is too short")
    }

    func testStandAloneGestureNeedsUserGesture() async {
        let b = broker()
        b.register("save_browser") { _, _, _, _ in ["ok": true] }
        var reply = await send(b, "save_browser")
        XCTAssertEqual(reply["error"] as? String, "user_gesture_required")
        reply = await send(b, "begin_gesture_browser")
        XCTAssertEqual(reply["error"] as? String, "user_gesture_required")
        let minted = await send(b, "begin_gesture_browser", ["user_gesture": true])
        reply = await send(b, "save_browser", ["gesture_nonce": minted["gesture_nonce"] ?? ""])
        XCTAssertEqual(reply["ok"] as? Bool, true)
    }

    func testGetWithoutGrantRejected() async {
        let b = broker()
        let begin = await send(b, "begin_browser", ["user_gesture": true])
        let reply = await send(b, "get_browser", ["grant": "made-up", "entry_id": "l1",
                                                  "gesture_nonce": begin["gesture_nonce"] ?? ""])
        XCTAssertEqual(reply["error"] as? String, "session_changed")
        XCTAssertNil(reply["credential"])
    }

    func testGrantBoundToContext() async {
        let b = broker()
        let begin = await send(b, "begin_browser", ["user_gesture": true])
        let grant = begin["grant"] as? String ?? ""
        // A nonce minted for the other tab, so only the grant's binding refuses.
        let other = "[2,0,\"doc-other-tab\"]"
        let minted = await send(b, "begin_gesture_browser", ["user_gesture": true, "context": other])
        var reply = await send(b, "get_browser", ["grant": grant, "entry_id": "l1", "context": other,
                                                  "gesture_nonce": minted["gesture_nonce"] ?? ""])
        XCTAssertEqual(reply["error"] as? String, "session_changed")
        // Nor a lock and unlock in between.
        vault.generation += 1
        reply = await send(b, "get_browser", ["grant": grant, "entry_id": "l1", "gesture_nonce": begin["gesture_nonce"] ?? ""])
        XCTAssertEqual(reply["error"] as? String, "session_changed")
    }

    func testBusySecondRequest() async {
        vault.unlocked = false
        prompt.holdPick = true
        prompt.unlockResult = false
        let b = broker()
        let first = Task { @MainActor in _ = await self.send(b, "begin_browser", ["user_gesture": true]) }
        while prompt.hold == nil { await Task.yield() }
        let second = await send(b, "begin_browser", ["user_gesture": true])
        XCTAssertEqual(second["error"] as? String, "busy")
        let ping = await send(b, "ping")
        XCTAssertEqual(ping["ok"] as? Bool, true, "ping is never busy")
        prompt.hold?.resume()
        await first.value
        XCTAssertFalse(b.busy)
    }

    func testCancelledRequestClosesItsPromptAndFreesTheSlot() async {
        vault.unlocked = false
        prompt.holdPick = true
        prompt.unlockResult = false
        let b = broker()
        let first = Task { @MainActor in (await self.send(b, "begin_browser", ["user_gesture": true]))["error"] as? String }
        while prompt.hold == nil { await Task.yield() }
        first.cancel()
        let error = await first.value
        XCTAssertEqual(error, "user_cancelled")
        XCTAssertEqual(prompt.cancelCalls, 1)
        XCTAssertFalse(b.busy)
        prompt.holdPick = false
        let next = await send(b, "begin_browser", ["user_gesture": true])
        XCTAssertNotEqual(next["error"] as? String, "busy")
    }

    func testChainedPromptsStayWithinOneDeadline() async {
        var now: TimeInterval = 1_000
        let deadlines = BrowserPromptDeadline(prompt, clock: { now })
        deadlines.deadline = now + BrowserPromptDeadline.requestBudget
        prompt.onConfirmSave = { now += 60 }
        let one = await deadlines.confirmSave(title: "t", message: "1")
        let two = await deadlines.confirmSave(title: "t", message: "2")
        let three = await deadlines.confirmSave(title: "t", message: "3")
        XCTAssertTrue(one)
        XCTAssertTrue(two, "50 s were still left")
        XCTAssertFalse(three, "past the deadline: refused without asking")
        XCTAssertEqual(prompt.saveConfirms.count, 2)
    }

    func testSessionIDStableUntilRelock() async {
        let b = broker()
        let one = b.sessionID
        XCTAssertEqual(b.sessionID, one)
        vault.generation += 1
        XCTAssertNotEqual(b.sessionID, one)
    }

    // MARK: - unlock_browser (the extension popup's Unlock button)

    private func unlock(_ b: MacBrowserBroker, _ extra: [String: Any] = ["user_gesture": true]) async -> [String: Any] {
        await send(b, "unlock_browser", extra)
    }

    func testUnlockWhenAlreadyUnlockedAsksNothing() async {
        let reply = await unlock(broker())
        XCTAssertEqual(reply["ok"] as? Bool, true)
        XCTAssertEqual(reply["unlocked"] as? Bool, true)
        XCTAssertEqual(Set(reply.keys), Set(["ok", "unlocked"]))
        XCTAssertEqual(prompt.unlockCalls, 0)
    }

    func testUnlockShowsTheFillPromptOnceAndReadsNoItem() async {
        vault.unlocked = false
        prompt.unlockResult = true
        prompt.onUnlock = { [unowned self] in vault.unlocked = true }
        let b = broker()
        let reply = await unlock(b)
        XCTAssertEqual(reply["ok"] as? Bool, true)
        XCTAssertEqual(reply["unlocked"] as? Bool, true)
        XCTAssertEqual(Set(reply.keys), Set(["ok", "unlocked"]), "a status only: no item, count, name or session id")
        XCTAssertEqual(prompt.unlockCalls, 1)
        XCTAssertEqual(vault.loads, 0)
        XCTAssertFalse(b.busy)
        let again = await unlock(b)
        XCTAssertEqual(again["unlocked"] as? Bool, true)
        XCTAssertEqual(prompt.unlockCalls, 1)
    }

    func testUnlockNeedsTheClickFlag() async {
        vault.unlocked = false
        let b = broker()
        for extra: [String: Any] in [[:], ["user_gesture": false], ["user_gesture": "true"]] {
            let reply = await unlock(b, extra)
            XCTAssertEqual(reply["error"] as? String, "user_gesture_required")
            XCTAssertEqual(reply["unlocked"] as? Bool, false)
        }
        XCTAssertEqual(prompt.unlockCalls, 0)
    }

    func testUnlockCancelIsQuietThenCoolsDown() async {
        vault.unlocked = false
        prompt.unlockResult = false
        let b = broker()
        var reply = await unlock(b)
        XCTAssertEqual(reply["error"] as? String, "cancelled")
        XCTAssertEqual(reply["ok"] as? Bool, false)
        XCTAssertEqual(Set(reply.keys), Set(["ok", "unlocked", "error"]))
        XCTAssertFalse(b.busy)
        now += UnlockPromptBook.cooldown - 0.5
        reply = await unlock(b)
        XCTAssertEqual(reply["error"] as? String, "rate_limited")
        XCTAssertEqual(prompt.unlockCalls, 1, "no prompt during the cool-down")
        now += 1
        reply = await unlock(b)
        XCTAssertEqual(reply["error"] as? String, "cancelled")
        XCTAssertEqual(prompt.unlockCalls, 2)
    }

    func testUnlockAtMostAFewPromptsAMinute() async {
        vault.unlocked = false
        prompt.unlockResult = false
        let b = broker()
        for _ in 0..<UnlockPromptBook.limit {
            let reply = await unlock(b)
            XCTAssertEqual(reply["error"] as? String, "cancelled")
            now += UnlockPromptBook.cooldown + 0.1
        }
        var reply = await unlock(b)
        XCTAssertEqual(reply["error"] as? String, "rate_limited")
        XCTAssertEqual(prompt.unlockCalls, UnlockPromptBook.limit)
        now += UnlockPromptBook.window
        reply = await unlock(b)
        XCTAssertEqual(reply["error"] as? String, "cancelled")
        XCTAssertEqual(prompt.unlockCalls, UnlockPromptBook.limit + 1)
    }

    func testUnlockWhileAPromptIsOpenIsBusyAndAFillWaits() async {
        vault.unlocked = false
        prompt.holdPick = true
        prompt.unlockResult = false
        let b = broker()
        let first = Task { @MainActor in (await self.unlock(b))["error"] as? String }
        while prompt.hold == nil { await Task.yield() }
        XCTAssertTrue(b.busy)
        let second = await unlock(b)
        XCTAssertEqual(second["error"] as? String, "busy")
        let fill = await send(b, "begin_browser", ["user_gesture": true])
        XCTAssertEqual(fill["error"] as? String, "busy")
        prompt.hold?.resume()
        let error = await first.value
        XCTAssertEqual(error, "cancelled")
        XCTAssertFalse(b.busy)
        XCTAssertEqual(prompt.unlockCalls, 1, "one prompt on screen")
    }

    func testUnlockAnsweredWithoutAServedSessionIsNotAvailable() async {
        vault.unlocked = false
        prompt.unlockResult = true  // the app is open, but not on a session the browser is served from
        let reply = await unlock(broker())
        XCTAssertEqual(reply["error"] as? String, "not_available")
        XCTAssertEqual(reply["unlocked"] as? Bool, false)
    }

    func testUnlockGetsTheSameGatesAsEveryAction() async {
        vault.unlocked = false
        let b = broker()
        var reply = await send(b, "unlock_browser", ["user_gesture": true],
                               peer: BrowserPeer(isOwnHost: true, browser: nil, browserVerified: false))
        XCTAssertEqual(reply["error"] as? String, "caller_not_browser")
        reply = await send(b, "unlock_browser", ["user_gesture": true, "protocol": Int64(1)])
        XCTAssertEqual(reply["error"] as? String, "version_mismatch")
        reply = await send(b, "unlock_browser", ["user_gesture": true, "origin": "notaurl"])
        XCTAssertEqual(reply["error"] as? String, "invalid_request")
        reply = await send(b, "unlock_browser", ["user_gesture": true, "context": "short"])
        XCTAssertEqual(reply["error"] as? String, "invalid_request")
        enabled = false
        reply = await send(b, "unlock_browser", ["user_gesture": true])
        XCTAssertEqual(reply["error"] as? String, "integration_disabled")
        XCTAssertEqual(prompt.unlockCalls, 0)
    }

    func testUnlockPromptBookWindowAndCoolDown() {
        var clock: TimeInterval = 0
        let book = UnlockPromptBook(clock: { clock })
        for _ in 0..<UnlockPromptBook.limit { XCTAssertTrue(book.allowed()) }
        XCTAssertFalse(book.allowed())
        clock = UnlockPromptBook.window
        XCTAssertTrue(book.allowed())
        book.cancelled()
        clock += UnlockPromptBook.cooldown - 0.1
        XCTAssertFalse(book.allowed())
        clock += 0.2
        XCTAssertTrue(book.allowed())
    }
}
