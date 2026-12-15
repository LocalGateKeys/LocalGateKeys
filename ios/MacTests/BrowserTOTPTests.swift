import XCTest
import LGKCore
@testable import AppSharedMac

/// 2FA codes through the browser broker (Windows `_begin_totp_browser`, `_release_totp_browser`).
@MainActor
final class BrowserTOTPTests: XCTestCase {
    private var vault: FakeBrowserVault!
    private var prompt: FakeBrowserPrompt!
    private let secret = "JBSWY3DPEHPK3PXP"

    override func setUp() async throws {
        vault = FakeBrowserVault()
        prompt = FakeBrowserPrompt()
    }

    private func broker(at seconds: TimeInterval = 1_700_000_005) -> MacBrowserBroker {
        let b = MacBrowserBroker(vault: vault, ui: prompt, settings: { true }, version: "1")
        b.now = { Date(timeIntervalSince1970: seconds) }
        b.totpConfirm = { false }
        return b
    }

    private func send(_ b: MacBrowserBroker, _ action: String, _ extra: [String: Any] = [:]) async -> [String: Any] {
        await b.dispatch(BrokerTest.request(action, extra), peer: BrokerTest.verified)
    }

    private func login(_ id: String, url: String = "https://example.com", totp: Bool = true,
                       policy: [String: JSONValue] = [:]) -> VaultItem {
        var record = FakeBrowserVault.login(id, url: url, policy: policy).record
        if totp { record["totp"] = .object(["secret": .string(secret), "algorithm": .string("SHA1"), "digits": .int(6), "period": .int(30)]) }
        return VaultItem(id: id, record: record)!
    }

    private func get(_ b: MacBrowserBroker, _ begin: [String: Any], entry: String) async -> [String: Any] {
        await send(b, "get_totp_browser", ["grant": begin["grant"] ?? "", "entry_id": entry,
                                           "gesture_nonce": begin["gesture_nonce"] ?? ""])
    }

    func testTotpCodeMatchesLGKCoreAtFixedTime() async throws {
        vault.items = [login("a"), login("b", url: "https://other.com"), login("c", totp: false)]
        let b = broker()
        let begin = await send(b, "begin_totp_browser", ["user_gesture": true])
        XCTAssertEqual(begin["ok"] as? Bool, true)
        let choices = begin["choices"] as? [[String: Any]] ?? []
        XCTAssertEqual(choices.compactMap { $0["entry_id"] as? String }, ["a"])
        XCTAssertEqual(Set(choices[0].keys), ["entry_id", "username", "label", "favorite"])
        XCTAssertFalse(String(describing: begin).contains(secret))
        let reply = await get(b, begin, entry: "a")
        XCTAssertEqual(reply["ok"] as? Bool, true)
        let expected = try TOTP.code(secret: secret, algorithm: "SHA1", digits: 6, period: 30, at: 1_700_000_005)
        let next = try TOTP.code(secret: secret, algorithm: "SHA1", digits: 6, period: 30, at: 1_700_000_010)
        XCTAssertEqual(reply["code"] as? String, expected)
        XCTAssertEqual(reply["next_code"] as? String, next)
        XCTAssertEqual(reply["remaining"] as? Int, 5)
        XCTAssertEqual(reply["session_id"] as? String, begin["session_id"] as? String)
        XCTAssertFalse(String(describing: reply).contains(secret))
        // The grant releases once.
        let gesture = await send(b, "begin_gesture_browser", ["user_gesture": true])
        let again = await send(b, "get_totp_browser", ["grant": begin["grant"] ?? "", "entry_id": "a",
                                                       "gesture_nonce": gesture["gesture_nonce"] ?? ""])
        XCTAssertEqual(again["error"] as? String, "session_changed")
    }

    func testTotpNotFound() async {
        vault.items = [login("a", totp: false), login("b", url: "https://other.com"),
                       login("c", policy: ["fill": .string("never")])]
        let reply = await send(broker(), "begin_totp_browser", ["user_gesture": true])
        XCTAssertEqual(reply["error"] as? String, "totp_not_found")
        let noGesture = await send(broker(), "begin_totp_browser")
        XCTAssertEqual(noGesture["error"] as? String, "user_gesture_required")
    }

    func testTotpNeedsGestureNonce() async {
        vault.items = [login("a")]
        let b = broker()
        let begin = await send(b, "begin_totp_browser", ["user_gesture": true])
        let reply = await send(b, "get_totp_browser", ["grant": begin["grant"] ?? "", "entry_id": "a"])
        XCTAssertEqual(reply["error"] as? String, "gesture_nonce_required")
    }

    func testStrictLoginConfirmsAndConfirmSettingAsks() async {
        vault.items = [login("a", policy: ["require_master_password": .bool(true)])]
        let b = broker()
        b.totpConfirm = { true }
        var begin = await send(b, "begin_totp_browser", ["user_gesture": true])
        prompt.confirmAnswer = false
        var reply = await get(b, begin, entry: "a")
        XCTAssertEqual(reply["error"] as? String, "user_cancelled")
        XCTAssertEqual(prompt.confirms.map(\.entryID), ["a"])
        prompt.confirmAnswer = true
        prompt.approveAnswer = false
        begin = await send(b, "begin_totp_browser", ["user_gesture": true])
        reply = await get(b, begin, entry: "a")
        XCTAssertEqual(reply["error"] as? String, "user_cancelled")
        XCTAssertEqual(prompt.approvals.count, 1)
        XCTAssertFalse(prompt.approvals[0].message.contains(secret))
        prompt.approveAnswer = true
        begin = await send(b, "begin_totp_browser", ["user_gesture": true])
        reply = await get(b, begin, entry: "a")
        XCTAssertNotNil(reply["code"] as? String)
    }

    func testSecondPromptPastTheRequestDeadlineIsRefused() async {
        vault.items = [login("a", policy: ["require_master_password": .bool(true)])]
        var clock: TimeInterval = 500
        let b = MacBrowserBroker(vault: vault, ui: prompt, settings: { true }, version: "1", clock: { clock })
        b.now = { Date(timeIntervalSince1970: 1_700_000_005) }
        b.totpConfirm = { true }
        let begin = await send(b, "begin_totp_browser", ["user_gesture": true])
        prompt.onConfirm = { clock += BrowserPromptDeadline.requestBudget + 1 }
        let reply = await get(b, begin, entry: "a")
        XCTAssertEqual(reply["error"] as? String, "user_cancelled")
        XCTAssertEqual(prompt.confirms.count, 1)
        XCTAssertTrue(prompt.approvals.isEmpty, "no time left: the approval is never shown")
    }

    func testTravelHiddenAfterOfferIsSessionChanged() async {
        vault.items = [login("a")]
        let b = broker()
        let begin = await send(b, "begin_totp_browser", ["user_gesture": true])
        vault.hidden = ["a"]
        let reply = await get(b, begin, entry: "a")
        XCTAssertEqual(reply["error"] as? String, "session_changed")
    }

    // MARK: 2FA lock (spec 2026-12-02 section 4)

    private func sealedLogin(_ id: String, keys: TOTPLockKeys) throws -> VaultItem {
        let lock = TOTPLockRecord(keyID: keys.keyID, salt: [UInt8](repeating: 1, count: 16), iterations: 1, memoryKiB: 8192,
                                  parallelism: 1, wrapped: [UInt8](repeating: 2, count: 60))
        var record = FakeBrowserVault.login(id, url: "https://example.com").record
        let plain: [String: JSONValue] = ["secret": .string(secret), "algorithm": .string("SHA1"), "digits": .int(6), "period": .int(30)]
        record["totp"] = .object(try TOTPLock.sealing(plain, keys: keys, lock: lock))
        return VaultItem(id: id, record: record)!
    }

    func testLockedCodeAnswersTotpLockedAndKeepsTheGrant() async throws {
        let keys = TOTPLockKeys(tk: [UInt8](repeating: 7, count: 32), keyID: "0123456789abcdef", password: [])
        vault.items = [try sealedLogin("a", keys: keys)]
        let b = broker()
        b.totpKeys = { nil }
        let begin = await send(b, "begin_totp_browser", ["user_gesture": true])
        XCTAssertEqual((begin["choices"] as? [[String: Any]] ?? []).compactMap { $0["entry_id"] as? String }, ["a"])
        let locked = await get(b, begin, entry: "a")
        XCTAssertEqual(locked["ok"] as? Bool, false)
        XCTAssertEqual(locked["error"] as? String, "totp_locked")
        XCTAssertNil(locked["code"])
        // Unlocked in the app: the same grant still releases one code.
        b.totpKeys = { keys }
        let gesture = await send(b, "begin_gesture_browser", ["user_gesture": true])
        let reply = await send(b, "get_totp_browser", ["grant": begin["grant"] ?? "", "entry_id": "a",
                                                       "gesture_nonce": gesture["gesture_nonce"] ?? ""])
        XCTAssertEqual(reply["ok"] as? Bool, true, String(describing: reply["error"]))
        XCTAssertEqual(reply["code"] as? String, try TOTP.code(secret: secret, algorithm: "SHA1", digits: 6, period: 30, at: 1_700_000_005))
    }
}
