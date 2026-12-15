#if DEBUG
import Foundation
#if os(macOS)
import AppSharedMac
#else
import AppShared
#endif

/// DEBUG builds only: fake items for looking at the UI with a full vault. Launch with `-LGKDemoData YES`
/// or use Settings › Developer › Load demo data. Records go through `Normalise` and `Wrapper` like the
/// editor's, are never marked as synced, and skip the free-plan limit. Seeding twice adds nothing.
enum DemoData {
    static let launchArgument = "LGKDemoData"
    static var requestedAtLaunch: Bool { UserDefaults.standard.bool(forKey: launchArgument) }

    private static func id(_ n: Int) -> String { String(format: "de000000-0000-4000-8000-%012d", n) }

    private static func web(_ n: Int, _ origin: String, _ user: String, totp: String? = nil, favorite: Bool = false,
                            password: String? = nil, scheme: String = "https") -> (Namespace, JSONValue) {
        var r: [String: JSONValue] = ["id": .string(id(n)), "kind": .string("web"), "label": .string(origin),
                                      "username": .string(user), "password": .string(password ?? "demo-Pass-\(n)-orbit"),
                                      "scope": .object(["origin": .string("\(scheme)://\(origin)")]),
                                      "favorite": .bool(favorite), "tags": .array([])]
        if let totp {
            r["totp"] = .object(["secret": .string(totp), "algorithm": .string("SHA1"), "digits": .int(6), "period": .int(30)])
        }
        return (.entry, .object(r))
    }

    private static func item(_ n: Int, _ kind: String, _ title: String, tags: [String] = [],
                             _ payload: [String: JSONValue]) -> (Namespace, JSONValue) {
        (.item, .object(["id": .string(id(n)), "kind": .string(kind), "title": .string(title), "favorite": .bool(false),
                         "tags": .array(tags.map { .string($0) }), "payload": .object(payload)]))
    }

    static let records: [(Namespace, JSONValue)] = [
        web(1, "github.com", "alex@example.com", totp: "JBSWY3DPEHPK3PXP", favorite: true),
        web(2, "proton.me", "alex.demo", totp: "GEZDGNBVGY3TQOJQ"),
        web(3, "bank.example", "alex.p"),
        web(4, "google.com", "alex.demo@example.com", totp: "MFRGGZDFMZTWQ2LK"),
        web(5, "amazon.com", "alex@example.com", password: "demo-Shared-orbit-77"),
        web(6, "netflix.com", "family@example.com", password: "netflix1"),
        web(7, "dropbox.com", "alex@example.com", password: "demo-Shared-orbit-77"),
        web(8, "github.com", "alex-work@example.com"),
        item(9, "card", "Visa", ["brand": .string("visa"), "cardholder": .string("Alex Example"),
                                 "number": .string("4000000000026411"), "expiry": .string("08/29"), "cvv": .string("123")]),
        item(10, "card", "Mastercard", ["brand": .string("mastercard"), "cardholder": .string("Alex Example"),
                                        "number": .string("5555555555542290"), "expiry": .string("03/28"), "cvv": .string("456")]),
        item(11, "note", "Wi-Fi at home", ["body": .string("Network: DemoNet\nPassword: correct-horse-demo")]),
        item(12, "note", "Door code", ["body": .string("Front door 0000 (demo)")]),
        item(13, "identity", "Passport", ["name": .string("Alex Example"), "country": .string("Exampleland")]),
        item(14, "identity", "Driving licence", ["name": .string("Alex Example"), "city": .string("Sample City")]),
        item(15, "bank_account", "Everyday account", ["bank": .string("Demo Bank"), "account_holder": .string("Alex Example"),
                                                      "account_number": .string("CH93 0076 2011 6238 5295 7")]),
        item(16, "subscription", "Music", ["vendor": .string("Streamly"), "amount_minor": .int(1099), "currency": .string("EUR"),
                                           "renewal_date": .string("2026-11-01")]),
        item(17, "wifi", "Home Wi-Fi", ["ssid": .string("DemoNet"), "password": .string("correct-horse-demo"),
                                        "security": .string("wpa3")]),
        item(18, "license", "Photo editor", ["vendor": .string("Pixel Co"), "license_value": .string("DEMO-1234-5678")]),
        item(19, "api_key", "Weather API", ["service": .string("Weather"), "key": .string("demo-key-0000")]),
        item(20, "bookmark", "Docs", ["url": .string("https://example.com/docs")]),
        item(21, "app_login", "Chat app", ["app": .string("Chatter"), "username": .string("alex.example"),
                                           "password": .string("demo-app-pass-0000")]),
    ]

    /// The Safari UI test's local page (`scripts/safari_test_page/`), saved only when the test asks for it
    /// (`LGK_DEMO_LOCAL_SITE=1`), so screenshots never show it. Its port is `LGK_DEMO_LOCAL_PORT` (default 8765, the
    /// port `scripts/ios_simulator_checks.sh` serves on unless `LGK_SAFARI_PORT` says otherwise); another port gets
    /// its own record id, since seeding never changes a record that is already there.
    static var localTestSite: (Namespace, JSONValue) {
        let port = Int(ProcessInfo.processInfo.environment["LGK_DEMO_LOCAL_PORT"] ?? "").flatMap { (1...65535).contains($0) ? $0 : nil } ?? 8765
        let site = web(port == 8765 ? 22 : 100_000 + port, "loginlab.localhost:\(port)", "tester@example.com", password: "demo-Local-orbit-21")
        // `LGK_DEMO_LOCAL_TAG=1`: tagged "travel-test", so travel mode can hide it (Safari travel-mode UI test).
        guard ProcessInfo.processInfo.environment["LGK_DEMO_LOCAL_TAG"] == "1", case .object(var r) = site.1 else { return site }
        r["tags"] = .array([.string("travel-test")])
        return (site.0, .object(r))
    }
    /// A made-up passkey record (no real key), seeded only when a UI test asks (`LGK_DEMO_PASSKEY=1`): the passkey
    /// delete alert and the Passkey check with travel mode need one, and the simulator cannot make a real one.
    static var demoPasskey: (Namespace, JSONValue) {
        item(23, "passkey", "example.org", tags: ["demo-passkey"], ["relying_party_id": .string("example.org"), "user_handle": .string("ZGVtby11c2Vy"),
                                            "credential_id": .string("ZGVtby1jcmVkZW50aWFs"), "private_key": .string("demo-not-a-key"),
                                            "algorithm": .string("ES256"), "user_name": .string("alex@example.com")])
    }

    /// A login with the most custom fields (50) and a 2FA key, seeded only when a UI test asks (`LGK_DEMO_FIFTY=1`):
    /// the free-plan restore check (PENDING section 11, Ruling B) backs it up and restores it.
    static var fiftyFields: (Namespace, JSONValue) {
        guard case .object(var r) = web(24, "fifty.example", "alex@example.com", totp: "KRSXG5CTMVRXEZLU").1 else { return web(24, "fifty.example", "alex") }
        r["custom_fields"] = .array((1...50).map { .object(["name": .string("Field \($0)"), "value": .string("value \($0)")]) })
        return (.entry, .object(r))
    }

    /// `LGK_DEMO_SLIM=1` (the Safari toolbar UI test): a vault under the free limit, since the Safari extension never
    /// sees `LGK_DEBUG_PRO` and answers "full" (a prompt without Save) for a new login in a full free vault. Only the
    /// first demo login (the favourite `-LGKScreen item` opens) and, when asked, the local test site are seeded, and
    /// the other demo records an earlier launch left are removed. Records that are not demo records are kept.
    private static var slim: Bool { ProcessInfo.processInfo.environment["LGK_DEMO_SLIM"] == "1" }
    private static var seeded: [(Namespace, JSONValue)] {
        let base = slim ? [records[0]] : records
        let withSite = ProcessInfo.processInfo.environment["LGK_DEMO_LOCAL_SITE"] == "1" ? base + [localTestSite] : base
        let withPasskey = ProcessInfo.processInfo.environment["LGK_DEMO_PASSKEY"] == "1" ? withSite + [demoPasskey] : withSite
        let withFifty = ProcessInfo.processInfo.environment["LGK_DEMO_FIFTY"] == "1" ? withPasskey + [fiftyFields] : withPasskey
        return withFifty + bulk
    }

    /// `LGK_DEMO_BULK=<n>` (performance checks of a large vault, at most 2,000): n more web logins on made-up sites,
    /// every fourth with a 2FA key and every third on a site with a bundled logo.
    static var bulk: [(Namespace, JSONValue)] {
        let n = min(max(Int(ProcessInfo.processInfo.environment["LGK_DEMO_BULK"] ?? "") ?? 0, 0), 2_000)
        let logos = ["google.com", "amazon.com", "github.com", "netflix.com", "dropbox.com", "proton.me"]
        return (0..<n).map { i in
            let origin = i % 3 == 0 ? "\(i).\(logos[i / 3 % logos.count])" : "site\(i).example.org"
            return web(1_000 + i, origin, "user\(i)@example.com", totp: i % 4 == 0 ? "JBSWY3DPEHPK3PXP" : nil)
        }
    }

    /// Adds every demo record that is not already there, in one commit (in slim mode it also drops the others).
    static func seed(into store: any ItemStore, now: Int64) throws {
        var snap = try store.load()
        var added = false
        if slim {
            let keep = Set(seeded.compactMap { entry -> String? in
                guard case .object(let r) = entry.1, case .string(let rid)? = r["id"] else { return nil }
                return rid
            })
            for rid in snap.records.keys where rid.hasPrefix("de000000-0000-4000-8000-") && !keep.contains(rid) {
                snap.records[rid] = nil; snap.meta[rid] = nil; added = true
            }
        }
        for (i, (ns, raw)) in seeded.enumerated() {
            guard case .object(var r) = raw, case .string(let rid)? = r["id"], snap.records[rid] == nil else { continue }
            r["created_at"] = .int(now - Int64(86_400 * (i + 1))); r["updated_at"] = .int(now - Int64(3_600 * (i + 1)))
            snap.records[rid] = Wrapper.make(ns: ns, record: try Normalise.normalForm(ns: ns, record: .object(r)))
            added = true
        }
        guard added else { return }
        try store.commit(StoreChange(baseRevision: snap.revision, records: snap.records, meta: snap.meta, sync: snap.sync))
    }
}
#endif
