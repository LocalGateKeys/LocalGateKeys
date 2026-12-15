import XCTest
import AppShared
@testable import LocalGateKeys

/// Counts requests; never answers with a match.
final class CountingBreachTransport: BreachTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var n = 0
    var requests: Int { lock.withLock { n } }
    func get(_ url: URL, headers: [String: String]) async throws -> Data {
        lock.withLock { n += 1 }
        return Data("0123456789012345678901234567890ABCD:3\n".utf8)
    }
}

/// UX plan workstream 2: the iPhone Security check uses the shared VaultHealth; breach checks off by default.
@MainActor
final class SecurityCheckModelTests: XCTestCase {
    private func login(_ id: String, _ password: String, totp: Bool = false, updated: Int64 = 1_790_000_000) -> JSONValue {
        var o: [String: JSONValue] = ["id": .string(id), "kind": .string("web"), "label": .string("Site \(id)"),
                                      "username": .string("u"), "password": .string(password),
                                      "scope": rec(["origin": .string("https://\(id).example.com")]),
                                      "updated_at": .int(updated)]
        if totp { o["totp"] = rec(["algorithm": .string("SHA1"), "digits": .int(6), "period": .int(30), "secret": .string("JBSWY3DPEHPK3PXP")]) }
        return .object(o)
    }

    private func settings() -> AppSettings { AppSettings(defaults: UserDefaults(suiteName: "security-\(UUID().uuidString)")!) }

    /// Every test login lives on <id>.example.com, a site that offers 2FA codes (a one-rule suffix list: ".com").
    private let exampleOffersTotp = SiteFeatures(
        sites: ["example.com": ["totp"], "other.test": ["passkey"]],
        matcher: URLMatcher(rules: PublicSuffixRules.parse(lines: ["com", "test"])))

    private func model(_ records: [JSONValue], settings: AppSettings) -> SecurityCheckModel {
        let features = exampleOffersTotp
        let m = SecurityCheckModel(store: MemoryStore(snapshot(records)), settings: settings,
                                   clock: { Date(timeIntervalSince1970: 1_800_000_000) }, features: { features })
        m.refresh()
        return m
    }

    func testCategoriesMatchTheSharedHealth() {
        let m = model([login("a", "password"), login("b", "Tr1cky-Orbit-Maple-7731", totp: true),
                       login("c", "Tr1cky-Orbit-Maple-7731"), login("d", "Unique-Lantern-Quartz-9921", updated: 1_700_000_000)],
                      settings: settings())
        XCTAssertEqual(m.ids(.weak), ["a"])
        XCTAssertEqual(m.ids(.reused), ["b", "c"])
        XCTAssertEqual(m.ids(.old), ["d"])
        XCTAssertEqual(m.ids(.noTwoFactor), ["a", "c", "d"])
        XCTAssertEqual(m.ids(.breached), [])
        // The same score as the Mac (VaultHealth): 4 logins, a, b and c need attention.
        XCTAssertEqual(m.score, 25)
    }

    func testHttpAndPasskeyRowsReadUrlsAndPasskeyItems() {
        func at(_ id: String, _ origin: String) -> JSONValue {
            guard case .object(var o) = login(id, "Unique-Lantern-Quartz-9921") else { return .null }
            o["scope"] = rec(["origin": .string(origin)])
            return .object(o)
        }
        let passkey: JSONValue = .object(["id": .string("p"), "kind": .string("passkey"), "label": .string("Key"),
                                          "payload": rec(["relying_party_id": .string("accounts.other.test")])])
        let m = model([at("a", "http://a.example.com"), at("b", "https://www.other.test"),
                       at("c", "http://localhost:3000"), at("d", "https://d.example.com"), passkey], settings: settings())
        XCTAssertEqual(m.ids(.http), ["a"])
        // other.test already has a passkey (saved for a subdomain of the same registrable domain); example.com offers none.
        XCTAssertEqual(m.ids(.passkey), [])
        // Without the passkey item, other.test offers one.
        let without = model([at("b", "https://www.other.test"), at("d", "https://d.example.com")], settings: settings())
        XCTAssertEqual(without.ids(.passkey), ["b"])
    }

    func testDismissHidesOneItemFromOneRowAndPersists() {
        let s = settings()
        let records = [login("a", "password"), login("b", "Unique-Lantern-Quartz-9921")]
        let m = model(records, settings: s)
        m.dismiss(.noTwoFactor, id: "a")
        XCTAssertEqual(m.ids(.noTwoFactor), ["b"])
        XCTAssertEqual(m.ids(.weak), ["a"])
        XCTAssertEqual(model(records, settings: s).ids(.noTwoFactor), ["b"])
        m.restoreDismissed()
        XCTAssertEqual(m.ids(.noTwoFactor), ["a", "b"])
    }

    /// Scan 2026-11-19 ios-app-7: a duress session neither shows nor overwrites the real vault's dismissals.
    func testADuressSessionLeavesTheStoredDismissalsAlone() {
        let s = settings()
        let real = model([login("a", "password"), login("b", "Unique-Lantern-Quartz-9921")], settings: s)
        real.dismiss(.noTwoFactor, id: "a")
        let stored = s.defaults.stringArray(forKey: SecurityCheckModel.dismissedKey)
        XCTAssertEqual(stored, [SecurityCheckModel.dismissKey(.noTwoFactor, "a")])

        let features = exampleOffersTotp
        let decoy = SecurityCheckModel(store: MemoryStore(snapshot([login("x", "password")])), settings: s,
                                       clock: { Date(timeIntervalSince1970: 1_800_000_000) }, features: { features },
                                       persistsDismissals: false)
        decoy.refresh()
        XCTAssertTrue(decoy.dismissed.isEmpty, "nothing of the real vault's shows")
        decoy.dismiss(.noTwoFactor, id: "x")
        XCTAssertEqual(decoy.ids(.noTwoFactor), [], "dismissed for this session")
        decoy.restoreDismissed()
        XCTAssertEqual(s.defaults.stringArray(forKey: SecurityCheckModel.dismissedKey), stored, "the real vault's stay")
    }

    func testBreachChecksAreOffOnANewInstallAndSendNothing() async {
        let s = settings()
        XCTAssertFalse(s.breachCheckEnabled)
        XCTAssertTrue(s.strictOfflineMode)
        let transport = CountingBreachTransport()
        let m = model([login("a", "password")], settings: s)
        XCTAssertEqual(m.breachBlockedText, SecurityCheckModel.offlineText)
        m.checkBreaches(transport: transport, pause: .zero)
        await m.settle()
        s.strictOfflineMode = false
        XCTAssertEqual(m.breachBlockedText, SecurityCheckModel.disabledText)
        m.checkBreaches(transport: transport, pause: .zero)
        await m.settle()
        XCTAssertEqual(transport.requests, 0)
    }

    func testBreachCheckRunsOnceAllowed() async {
        let s = settings()
        s.strictOfflineMode = false
        s.breachCheckEnabled = true
        let transport = CountingBreachTransport()
        let m = model([login("a", "password"), login("b", "password")], settings: s)
        m.checkBreaches(transport: transport, pause: .zero)
        await m.settle()
        XCTAssertEqual(transport.requests, 1)   // identical passwords are requested once
        XCTAssertFalse(m.running)
    }
}
