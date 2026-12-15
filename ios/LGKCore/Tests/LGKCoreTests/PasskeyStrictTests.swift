import XCTest
@testable import LGKCore

/// Strict passkey sign-in from a strict website login for the same site (owner decision D17), as the Windows build
/// decides it (`tests/test_passkey_strict_login.py`).
final class PasskeyStrictTests: XCTestCase {
    let matcher = URLMatcher(rules: URLMatchTests.rules)
    let strict: JSONValue = .object(["require_master_password": .bool(true)])

    func login(_ url: String, match: String = "host", policy: JSONValue? = nil, kind: String = "web") -> [String: JSONValue] {
        var r: [String: JSONValue] = ["kind": .string(kind), "username": .string("alice"),
                                      "scope": .object(["urls": .array([.object(["url": .string(url), "match": .string(match)])])])]
        if let policy { r["policy"] = policy }
        return r
    }

    func passkey(_ rp: JSONValue?, policy: JSONValue? = nil) -> [String: JSONValue] {
        var payload: [String: JSONValue] = ["user_name": .string("alice")]
        if let rp { payload["relying_party_id"] = rp }
        var r: [String: JSONValue] = ["kind": .string("passkey"), "payload": .object(payload)]
        if let policy { r["policy"] = policy }
        return r
    }

    func isStrict(_ rp: String, _ logins: [[String: JSONValue]]) -> Bool {
        PasskeyStrict.isStrict(passkey: passkey(.string(rp)), logins: { logins }, matcher: matcher)
    }

    func test_strict_login_for_the_same_site_makes_the_passkey_strict() {
        XCTAssertTrue(isStrict("example.test", [login("https://example.test", policy: strict)]))
        // The relying party is trimmed, lower-cased and loses trailing dots before matching.
        XCTAssertTrue(isStrict("  Example.TEST.  ", [login("https://example.test", policy: strict)]))
    }

    func test_non_strict_or_missing_login_is_not_strict() {
        XCTAssertFalse(isStrict("example.test", []))
        XCTAssertFalse(isStrict("example.test", [login("https://example.test")]))
        XCTAssertFalse(isStrict("example.test", [login("https://example.test",
                                                       policy: .object(["require_master_password": .bool(false)]))]))
        // Only web logins count.
        XCTAssertFalse(isStrict("example.test", [login("https://example.test", policy: strict, kind: "note")]))
    }

    func test_any_policy_value_but_false_is_strict() {
        for value: JSONValue in [.bool(true), .string("false"), .int(0), .null, .array([])] {
            let p: JSONValue = .object(["require_master_password": value])
            XCTAssertTrue(isStrict("example.test", [login("https://example.test", policy: p)]), "\(value)")
            XCTAssertTrue(PasskeyStrict.isStrict(passkey: passkey(.string("example.test"), policy: p), logins: { [] },
                                                 matcher: matcher), "own policy \(value)")
        }
        XCTAssertFalse(PasskeyStrict.isStrict(passkey: passkey(.string("example.test"), policy: .object([:])),
                                              logins: { [] }, matcher: matcher), "missing policy value is the default")
    }

    func test_strict_passkey_needs_no_login_lookup() {
        var asked = false
        XCTAssertTrue(PasskeyStrict.isStrict(passkey: passkey(.string("example.test"), policy: strict),
                                             logins: { asked = true; return [] }, matcher: matcher))
        XCTAssertFalse(asked)
    }

    func test_strict_login_for_another_site_does_not_count() {
        XCTAssertFalse(isStrict("example.test", [
            login("https://other.test", policy: strict),
            login("https://example.other.test", policy: strict),   // a different registrable domain
            login("https://other.test", match: "base_domain", policy: strict),
            login("https://notexample.test", policy: strict),
        ]))
    }

    func test_subdomains_follow_the_existing_matchers() {
        let cases: [(rp: String, url: String, match: String, strict: Bool)] = [
            // The passkey to login rule (WebAuthn scope): a login on the relying party or one of its subdomains.
            ("example.test", "https://www.example.test", "exact_origin", true),
            ("example.test", "https://login.example.test/signin", "starts_with", true),
            ("example.test", "https://a.b.example.test", "host", true),
            // The fill rule: a login whose row fills on https://<rp>.
            ("login.example.test", "https://example.test", "base_domain", true),
            ("login.example.test", "https://login.example.test", "host", true),
            // Neither rule: a parent host saved for itself only, or a sibling host.
            ("login.example.test", "https://example.test", "exact_origin", false),
            ("login.example.test", "https://www.example.test", "host", false),
            ("login.example.test", "https://other.example.test", "exact_origin", false),
            // A relying party that is a public suffix covers no login under it.
            ("co.uk", "https://bank.co.uk", "host", false),
        ]
        for c in cases {
            XCTAssertEqual(isStrict(c.rp, [login(c.url, match: c.match, policy: strict)]), c.strict, "\(c)")
        }
    }

    func test_a_failed_login_lookup_counts_as_strict() {
        struct Broken: Error {}
        XCTAssertTrue(PasskeyStrict.isStrict(passkey: passkey(.string("example.test")), logins: { throw Broken() },
                                             matcher: matcher))
    }

    func test_a_passkey_without_relying_party_counts_as_strict() {
        for rp: JSONValue? in [nil, .string(""), .string("   "), .string("."), .string(" .. "), .int(1), .null] {
            XCTAssertTrue(PasskeyStrict.isStrict(passkey: passkey(rp), logins: { [] }, matcher: matcher), "\(String(describing: rp))")
        }
        XCTAssertThrowsError(try PasskeyStrict.strictLogin(forRP: nil, logins: [], matcher: matcher))
        XCTAssertThrowsError(try PasskeyStrict.strictLogin(forRP: " ", logins: [], matcher: matcher))
        XCTAssertFalse(isStrict("example.test", []))
    }

    func test_unparsable_rows_match_nothing() {
        XCTAssertFalse(isStrict("example.test", [login("not a url", policy: strict)]))
        // The other rows of the same login still count.
        var both = login("not a url", policy: strict)
        both["scope"] = .object(["urls": .array([
            .object(["url": .string("not a url"), "match": .string("host")]),
            .object(["url": .string("https://example.test"), "match": .string("host")]),
        ])])
        XCTAssertTrue(isStrict("example.test", [both]))
    }

    func test_a_legacy_origin_only_login_counts() {
        let legacy: [String: JSONValue] = ["kind": .string("web"), "policy": strict,
                                           "scope": .object(["origin": .string("https://example.test")])]
        XCTAssertTrue(isStrict("example.test", [legacy]))
    }
}
