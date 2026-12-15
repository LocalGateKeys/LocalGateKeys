import XCTest
import CryptoKit
import LGKCore
@testable import AppSharedMac

/// `classify_site_browser`, `new_site_username_browser` and `site_logins_browser` (ported from the Windows
/// `tests/test_browser_broker_classify.py`): the saved origins never leave the app; the reply is a verdict, and only
/// for a lookalike the imitated host and an opaque pair id.
@MainActor
final class BrowserSiteChecksTests: XCTestCase {
    private var vault: FakeBrowserVault!
    private var prompt: FakeBrowserPrompt!
    private var now: TimeInterval = 1000

    override func setUp() async throws {
        vault = FakeBrowserVault()
        prompt = FakeBrowserPrompt()
        now = 1000
        var wide = FakeBrowserVault.login("c", url: "https://portal.example.net", username: "bob", password: "pw-3").record
        wide["scope"] = .object(["origin": .string("https://portal.example.net"), "urls": .array([
            .object(["url": .string("https://portal.example.net"), "match": .string("exact_origin")]),
            .object(["url": .string("https://paypal.com/signin"), "match": .string("starts_with")]),
        ])])
        vault.items = [FakeBrowserVault.login("a", url: "https://example.com", password: "pw-1"),
                       FakeBrowserVault.login("b", url: "https://www.amazon.com", password: "pw-2"),
                       VaultItem(id: "c", record: wide)!]
    }

    private func broker() -> MacBrowserBroker {
        MacBrowserBroker(vault: vault, ui: prompt, settings: { true }, version: "1", clock: { [unowned self] in now })
    }

    private func send(_ b: MacBrowserBroker, _ action: String, origin: String, _ extra: [String: Any] = [:]) async -> [String: Any] {
        var request = BrokerTest.request(action, extra)
        request["origin"] = origin
        request["context"] = BrokerTest.pageContext(origin: origin)
        return await b.dispatch(request, peer: BrokerTest.verified)
    }

    private func classify(_ b: MacBrowserBroker, _ origin: String) async -> [String: Any] {
        await send(b, "classify_site_browser", origin: origin)
    }

    private func assertReply(_ reply: [String: Any], _ expected: [String: Any], file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(NSDictionary(dictionary: reply), NSDictionary(dictionary: expected), file: file, line: line)
    }

    func testExactRelatedAndNewSites() async {
        let b = broker()
        assertReply(await classify(b, "https://example.com"), ["ok": true, "kind": "exact", "reason": "same-origin"])
        assertReply(await classify(b, "https://www.example.com"), ["ok": true, "kind": "related", "reason": "www-host"])
        assertReply(await classify(b, "https://example.com:8443"), ["ok": true, "kind": "related", "reason": "same-host"])
        // Another host on the saved site's domain gets no badge, and the reply names no saved origin.
        assertReply(await classify(b, "https://accounts.example.com"), ["ok": true, "kind": "unknown", "reason": "same-site"])
        assertReply(await classify(b, "https://unrelated.test"), ["ok": true, "kind": "unknown", "reason": "no-match"])
    }

    func testURLRowsCountAsSavedOrigins() async {
        let b = broker()
        do { let value = await classify(b, "https://paypal.com")["kind"] as? String; XCTAssertEqual(value, "exact") }
        let reply = await classify(b, "https://paypa1.com")
        XCTAssertEqual(reply["kind"] as? String, "lookalike")
        XCTAssertEqual(reply["reason"] as? String, "edit-distance")
        XCTAssertEqual(reply["matched"] as? String, "paypal.com")
    }

    func testLookalikeReplyNamesOnlyTheImitatedHost() async {
        let reply = await classify(broker(), "https://xn--xample-2of.com")
        XCTAssertEqual(reply["kind"] as? String, "lookalike")
        XCTAssertEqual(reply["reason"] as? String, "homoglyph")
        XCTAssertEqual(reply["matched"] as? String, "example.com")
        let text = String(describing: reply)
        for secret in ["amazon", "portal.example.net", "paypal", "alice", "bob", "pw-"] {
            XCTAssertFalse(text.contains(secret), secret)
        }
        XCTAssertEqual(Set(reply.keys), ["ok", "kind", "reason", "matched"])
    }

    func testOtherSuffixCarriesAnOpaquePairID() async {
        let b = broker()
        let reply = await classify(b, "https://www.amazon.de")
        XCTAssertEqual(reply["kind"] as? String, "lookalike")
        XCTAssertEqual(reply["reason"] as? String, "other-suffix")
        XCTAssertEqual(reply["matched"] as? String, "www.amazon.com")
        let pair = reply["pair"] as? String ?? ""
        XCTAssertEqual(pair.count, 32)
        XCTAssertNotNil(UInt64(pair.prefix(16), radix: 16))
        let plain = SHA256Hex.of("https://www.amazon.de\nhttps://www.amazon.com").prefix(32)
        XCTAssertNotEqual(pair, String(plain), "keyed, not the plain hash of the pair")
        do { let value = await classify(b, "https://www.amazon.de")["pair"] as? String; XCTAssertEqual(value, pair) }
        do { let value = await classify(b, "https://amazon.co.uk")["pair"] as? String; XCTAssertNotEqual(value, pair) }
    }

    func testPairIDDiffersBetweenVaults() async {
        let one = await classify(broker(), "https://www.amazon.de")["pair"] as? String
        vault.pairKey = [UInt8](repeating: 9, count: 32)
        let two = await classify(broker(), "https://www.amazon.de")["pair"] as? String
        XCTAssertNotNil(one)
        XCTAssertNotEqual(one, two)
    }

    func testMixedScriptHasNoMatch() async {
        assertReply(await classify(broker(), "https://xn--bnk-6cd.test"),
                    ["ok": true, "kind": "lookalike", "reason": "mixed-script", "matched": NSNull()])
    }

    func testLockedVaultAnswersLockedWithoutPrompting() async {
        vault.unlocked = false
        assertReply(await classify(broker(), "https://example.com"), ["ok": true, "locked": true])
        XCTAssertEqual(prompt.unlockCalls, 0)
    }

    func testNoGestureNeededAndNotInteractive() async {
        let b = broker()
        prompt.holdPick = true
        vault.unlocked = false
        let held = Task { @MainActor in _ = await self.send(b, "begin_browser", origin: BrokerTest.origin, ["user_gesture": true]) }
        while prompt.hold == nil { await Task.yield() }
        vault.unlocked = true
        // An open prompt does not block a verdict.
        do { let value = await classify(b, "https://example.com")["kind"] as? String; XCTAssertEqual(value, "exact") }
        prompt.hold?.resume()
        await held.value
    }

    func testMalformedOriginIsRefused() async {
        let b = broker()
        for bad in ["", "not a url", "https://user:pw@example.com", "javascript:alert(1)", "https://example.com/path"] {
            let reply = await classify(b, bad)
            XCTAssertEqual(reply["ok"] as? Bool, false, bad)
            XCTAssertEqual(reply["error"] as? String, "invalid_request", bad)
        }
    }

    // MARK: new_site_username_browser (Ruling T4b)

    private func newSite(_ b: MacBrowserBroker, _ origin: String, _ username: String) async -> [String: Any] {
        await send(b, "new_site_username_browser", origin: origin, ["username": username, "user_gesture": true])
    }

    func testNewSiteUsernameSavedElsewhere() async {
        let b = broker()
        assertReply(await newSite(b, "https://secure-login-verify.test", "alice"), ["ok": true, "elsewhere": true])
        assertReply(await newSite(b, "https://secure-login-verify.test", " Alice "), ["ok": true, "elsewhere": true])
        assertReply(await newSite(b, "https://secure-login-verify.test", "carol"), ["ok": true, "elsewhere": false])
    }

    func testNewSiteUsernameOnlyForUnknownSites() async {
        let b = broker()
        for origin in ["https://example.com", "https://www.example.com", "https://xn--xample-2of.com"] {
            assertReply(await newSite(b, origin, "alice"), ["ok": true, "elsewhere": false])
        }
        assertReply(await newSite(b, "https://accounts.example.com", "alice"), ["ok": true, "elsewhere": true])
    }

    func testNewSiteUsernameNeedsTheGestureFlagAndAUsername() async {
        let b = broker()
        let reply = await send(b, "new_site_username_browser", origin: "https://new.test", ["username": "alice"])
        assertReply(reply, ["ok": false, "error": "user_gesture_required"])
        do { let value = await newSite(b, "https://new.test", "")["error"] as? String; XCTAssertEqual(value, "invalid_request") }
    }

    func testNewSiteUsernameLockedNeverPrompts() async {
        vault.unlocked = false
        assertReply(await newSite(broker(), "https://new.test", "alice"), ["ok": true, "elsewhere": false])
        XCTAssertEqual(prompt.unlockCalls, 0)
    }

    func testNewSiteUsernameIsRateLimited() async {
        let b = broker()
        var last: [String: Any] = [:]
        for i in 0..<12 { last = await newSite(b, "https://new.test", "user\(i)") }
        XCTAssertEqual(last["error"] as? String, "rate_limited")
    }

    // MARK: site_logins_browser

    func testSiteLoginsCappedAt20() async {
        vault.items = (0..<25).map { FakeBrowserVault.login(String(format: "id%02d", $0), url: "https://example.com",
                                                             title: String(format: "Site %02d", $0), username: "user\($0)") }
        vault.items.append(FakeBrowserVault.login("never", url: "https://example.com", policy: ["fill": .string("never")]))
        let reply = await send(broker(), "site_logins_browser", origin: BrokerTest.origin)
        let rows = reply["logins"] as? [[String: Any]] ?? []
        XCTAssertEqual(rows.count, 20)
        XCTAssertEqual(Set(rows[0].keys), ["entry_id", "title", "username"])
        XCTAssertEqual(rows.first?["title"] as? String, "Site 00")
        XCTAssertFalse(rows.contains { $0["entry_id"] as? String == "never" })
        XCTAssertFalse(String(describing: reply).contains("pw-secret"))
    }

    func testSiteLoginsLockedAndRateLimited() async {
        vault.unlocked = false
        let b = broker()
        assertReply(await send(b, "site_logins_browser", origin: BrokerTest.origin), ["ok": false, "error": "locked"])
        vault.unlocked = true
        var last: [String: Any] = [:]
        for _ in 0..<11 { last = await send(b, "site_logins_browser", origin: BrokerTest.origin) }
        XCTAssertEqual(last["error"] as? String, "rate_limited")
    }
}

private enum SHA256Hex {
    static func of(_ text: String) -> String {
        CryptoKit.SHA256.hash(data: Array(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}
