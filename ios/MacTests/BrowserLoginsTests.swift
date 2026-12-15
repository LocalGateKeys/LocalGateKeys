import XCTest
import LGKCore
@testable import AppSharedMac

/// Login fills through the browser broker (Windows `_begin_browser`, `_release_browser`, `_fill_grant_browser`,
/// validate / submit / cancel).
@MainActor
final class BrowserLoginsTests: XCTestCase {
    private var vault: FakeBrowserVault!
    private var prompt: FakeBrowserPrompt!

    override func setUp() async throws {
        vault = FakeBrowserVault()
        prompt = FakeBrowserPrompt()
    }

    private func broker() -> MacBrowserBroker { MacBrowserBroker(vault: vault, ui: prompt, settings: { true }, version: "1") }

    private func send(_ b: MacBrowserBroker, _ action: String, _ extra: [String: Any] = [:]) async -> [String: Any] {
        await b.dispatch(BrokerTest.request(action, extra), peer: BrokerTest.verified)
    }

    private func ids(_ reply: [String: Any]) -> [String] {
        (reply["choices"] as? [[String: Any]] ?? []).compactMap { $0["entry_id"] as? String }
    }

    func testBeginReturnsOnlySiteMatches() async {
        vault.items = [FakeBrowserVault.login("a", url: "https://example.com", title: "B site"),
                       FakeBrowserVault.login("b", url: "https://evil-example.com"),
                       FakeBrowserVault.login("c", url: "https://login.example.com"),
                       FakeBrowserVault.login("d", url: "https://example.com", title: "A site", favorite: true)]
        let reply = await send(broker(), "begin_browser", ["user_gesture": true, "url": "https://example.com/login"])
        XCTAssertEqual(reply["ok"] as? Bool, true)
        XCTAssertEqual(ids(reply), ["d", "a"], "exact origin only, favourite first")
        let first = (reply["choices"] as? [[String: Any]])?.first ?? [:]
        XCTAssertEqual(Set(first.keys), ["entry_id", "username", "label", "favorite", "require_master_password", "match"])
        XCTAssertEqual(first["match"] as? String, "exact_origin")
        XCTAssertEqual(reply["origin"] as? String, BrokerTest.origin)
        XCTAssertNotNil(reply["session_id"] as? String)
        XCTAssertEqual((reply["profile"] as? [String: Any])?["name"] as? String, "Personal")
        XCTAssertFalse(String(describing: reply).contains("pw-secret"), "no password in the offer")
    }

    func testBeginWithoutMatchIsNotFound() async {
        vault.items = [FakeBrowserVault.login("b", url: "https://other.com")]
        let reply = await send(broker(), "begin_browser", ["user_gesture": true])
        XCTAssertEqual(reply["error"] as? String, "not_found")
        let noGesture = await send(broker(), "begin_browser")
        XCTAssertEqual(noGesture["error"] as? String, "user_gesture_required")
    }

    func testBeginWhileLockedRequestsUnlock() async {
        vault.unlocked = false
        vault.items = [FakeBrowserVault.login("a", url: "https://example.com")]
        var reply = await send(broker(), "begin_browser", ["user_gesture": true])
        XCTAssertEqual(prompt.unlockCalls, 1)
        XCTAssertEqual(reply["error"] as? String, "user_cancelled")
        prompt.unlockResult = true
        prompt.onUnlock = { [unowned self] in vault.unlocked = true }
        reply = await send(broker(), "begin_browser", ["user_gesture": true])
        XCTAssertEqual(prompt.unlockCalls, 2)
        XCTAssertEqual(ids(reply), ["a"])
    }

    func testFillNeverItemOmitted() async {
        vault.items = [FakeBrowserVault.login("a", url: "https://example.com", policy: ["fill": .string("never")]),
                       FakeBrowserVault.login("b", url: "https://example.com")]
        let reply = await send(broker(), "begin_browser", ["user_gesture": true])
        XCTAssertEqual(ids(reply), ["b"])
    }

    func testTravelHiddenItemOmitted() async {
        vault.items = [FakeBrowserVault.login("a", url: "https://example.com"), FakeBrowserVault.login("b", url: "https://example.com")]
        vault.hidden = ["a"]
        let b = broker()
        let reply = await send(b, "begin_browser", ["user_gesture": true])
        XCTAssertEqual(ids(reply), ["b"])
        // Hidden after the offer: the release fails too.
        vault.hidden = ["a", "b"]
        let get = await send(b, "get_browser", ["grant": reply["grant"] ?? "", "entry_id": "b",
                                                "gesture_nonce": reply["gesture_nonce"] ?? ""])
        XCTAssertEqual(get["error"] as? String, "session_changed")
    }

    func testGetReleasesOnceThenValidateAndSubmit() async {
        vault.items = [FakeBrowserVault.login("a", url: "https://example.com", policy: ["sign_in": .string("enabled")])]
        let b = broker()
        let begin = await send(b, "begin_browser", ["user_gesture": true])
        let grant = begin["grant"] ?? ""
        var reply = await send(b, "get_browser", ["grant": grant, "entry_id": "a", "gesture_nonce": begin["gesture_nonce"] ?? ""])
        let credential = reply["credential"] as? [String: Any]
        XCTAssertEqual(credential?["password"] as? String, "pw-secret")
        XCTAssertEqual(credential?["username"] as? String, "alice")
        XCTAssertEqual(reply["sign_in"] as? Bool, true)
        XCTAssertTrue(prompt.picks.isEmpty, "an ordinary login needs no app prompt")
        reply = await send(b, "validate_browser", ["grant": grant, "entry_id": "a"])
        XCTAssertEqual(reply["ok"] as? Bool, true)
        reply = await send(b, "submit_browser", ["grant": grant, "entry_id": "a"])
        XCTAssertEqual(reply["submit"] as? Bool, true)
        reply = await send(b, "submit_browser", ["grant": grant, "entry_id": "a"])
        XCTAssertEqual(reply["error"] as? String, "session_changed", "one submit")
        reply = await send(b, "cancel_browser", ["grant": grant])
        XCTAssertEqual(reply["ok"] as? Bool, true)
        reply = await send(b, "validate_browser", ["grant": grant, "entry_id": "a"])
        XCTAssertEqual(reply["error"] as? String, "session_changed", "cancel revokes")
    }

    func testUsernameOnlyAndSignInOffByDefault() async {
        vault.items = [FakeBrowserVault.login("a", url: "https://example.com")]
        let b = broker()
        let begin = await send(b, "begin_browser", ["user_gesture": true])
        let reply = await send(b, "get_browser", ["grant": begin["grant"] ?? "", "entry_id": "a", "username_only": true,
                                                  "gesture_nonce": begin["gesture_nonce"] ?? ""])
        XCTAssertNil((reply["credential"] as? [String: Any])?["password"])
        XCTAssertEqual(reply["sign_in"] as? Bool, false)
    }

    func testCancelledPickerIsUserCancelled() async {
        vault.items = [FakeBrowserVault.login("a", url: "https://example.com",
                                              policy: ["require_master_password": .bool(true)])]
        let b = broker()
        let begin = await send(b, "begin_browser", ["user_gesture": true])
        XCTAssertEqual((begin["choices"] as? [[String: Any]])?.first?["require_master_password"] as? Bool, true)
        prompt.confirmAnswer = false
        var reply = await send(b, "get_browser", ["grant": begin["grant"] ?? "", "entry_id": "a",
                                                  "gesture_nonce": begin["gesture_nonce"] ?? ""])
        XCTAssertEqual(reply["error"] as? String, "user_cancelled")
        XCTAssertNil(reply["credential"])
        XCTAssertEqual(prompt.confirms.map(\.entryID), ["a"], "straight to the master password, no picker")
        XCTAssertTrue(prompt.picks.isEmpty)
        prompt.confirmAnswer = true
        let again = await send(b, "begin_browser", ["user_gesture": true])
        reply = await send(b, "get_browser", ["grant": again["grant"] ?? "", "entry_id": "a",
                                              "gesture_nonce": again["gesture_nonce"] ?? ""])
        XCTAssertEqual((reply["credential"] as? [String: Any])?["password"] as? String, "pw-secret")
    }

    func testFillNeverAfterOfferIsFillDisabled() async {
        vault.items = [FakeBrowserVault.login("a", url: "https://example.com")]
        let b = broker()
        let begin = await send(b, "begin_browser", ["user_gesture": true])
        vault.items = [FakeBrowserVault.login("a", url: "https://example.com", policy: ["fill": .string("never")])]
        vault.hidden = ["a"]
        let reply = await send(b, "get_browser", ["grant": begin["grant"] ?? "", "entry_id": "a",
                                                  "gesture_nonce": begin["gesture_nonce"] ?? ""])
        XCTAssertEqual(reply["error"] as? String, "fill_disabled")
    }

    func testExpiredRuleLoginOfferedAsStrict() async {
        var record = FakeBrowserVault.login("a", url: "https://example.com").record
        record["scope"] = .object(["urls": .array([.object(["url": .string("https://example.com")])]),
                                   "access": .object(["expires": .string("2000-01-01")])])
        vault.items = [VaultItem(id: "a", record: record)!]
        let reply = await send(broker(), "begin_browser", ["user_gesture": true])
        XCTAssertEqual(ids(reply), ["a"])
        XCTAssertEqual((reply["choices"] as? [[String: Any]])?.first?["require_master_password"] as? Bool, true)
    }

    func testPingNeverLoadsTheVault() async {
        let b = broker()
        _ = await send(b, "ping")
        XCTAssertEqual(vault.loads, 0)
        _ = await send(b, "begin_browser", ["user_gesture": true, "url": "https://example.com/"])
        XCTAssertLessThanOrEqual(vault.loads, 1, "one snapshot per begin")
    }

    func testAgentGrantOffersOnlyApprovedNonStrictLogins() async {
        vault.items = [FakeBrowserVault.login("a", url: "https://example.com"),
                       FakeBrowserVault.login("b", url: "https://example.com"),
                       FakeBrowserVault.login("s", url: "https://example.com", policy: ["require_master_password": .bool(true)])]
        let b = broker()
        var reply = await send(b, "fill_grant_browser")
        XCTAssertEqual(reply["error"] as? String, "not_found", "nothing armed")
        var outcomes: [String] = []
        b.agentOffer = { _, _ in .logins(["a", "s"], outcome: { outcomes.append($0) }) }
        reply = await send(b, "fill_grant_browser")
        XCTAssertEqual(reply["agent"] as? Bool, true)
        XCTAssertEqual(ids(reply), ["a"])
        b.agentOffer = { _, _ in .logins(["s"], outcome: { outcomes.append($0) }) }
        reply = await send(b, "fill_grant_browser")
        XCTAssertEqual(reply["error"] as? String, "not_found", "only a strict login left")
        XCTAssertEqual(outcomes, ["picker", "none"])
        b.agentOffer = { _, _ in .passkey("Use the passkey.") }
        reply = await send(b, "fill_grant_browser")
        XCTAssertEqual(reply["error"] as? String, "agent_passkey")
    }
}
