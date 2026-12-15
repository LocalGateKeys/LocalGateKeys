import XCTest
import LGKCore
@testable import AppShared
@testable import LocalGateKeys

@MainActor
private final class GatePurchases: ProPurchasing {
    func isEntitled() async -> Bool { false }
    func offer() async -> ProOffer { .unavailable }
    func purchase() async throws -> PurchaseOutcome { .cancelled }
    func restore() async throws -> Bool { false }
    func entitlementChanges() -> AsyncStream<Void> { AsyncStream { $0.finish() } }
}

@MainActor
private final class GateLog {
    var asked: [String] = []
}

/// The export checklist's "Add to <login>" runs the same access check as the single-key path before it writes.
@MainActor
final class TwoFactorScanImportGateTests: XCTestCase {
    private var dir: URL!
    private var store: LocalStore!
    private var savedPrefs: (any TwoFactorLockPrefs)?
    private let alpha = Array("0123456789".utf8)            // GAYTEMZUGU3DOOBZ
    private let beta = Array("abcdefghijklmnopqrst".utf8)

    override func setUp() async throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("lgk-scan-gate-\(UUID().uuidString)", isDirectory: true)
        store = try LocalStore.bootstrap(directory: dir, vault: InMemoryKeychainVault())
        store.limitHints = nil
        savedPrefs = TwoFactorLock.shared.prefs
        TwoFactorLock.shared.prefs = DefaultsTwoFactorPrefs(defaults: UserDefaults(suiteName: "lgk-scan-gate-\(UUID().uuidString)")!)
    }

    override func tearDown() async throws {
        if let savedPrefs { TwoFactorLock.shared.prefs = savedPrefs }
        try? FileManager.default.removeItem(at: dir)
    }

    private func pro() -> ProModel { ProModel(purchases: GatePurchases(), purchased: true) }

    private func addLogin(_ title: String, _ origin: String, _ user: String) throws -> String {
        let m = EditorModel(store: store, pro: pro(), editing: nil, kind: .web, clock: SystemClock(),
                            random: SystemRandomSource(), background: NoBackgroundTasks())
        m.set("label", title); m.set("origin", origin); m.set("username", user); m.set("password", "pw-1")
        XCTAssertEqual(m.save(), .saved)
        return try XCTUnwrap(m.savedID)
    }

    private func totp(_ id: String) throws -> String? {
        VaultItem.items(from: try store.load()).first { $0.id == id }?.record["totp"]?.objectValue?["secret"]?.stringValue
    }

    private func scanned() -> TwoFactorScanModel {
        let m = TwoFactorScanModel(store: store, pro: pro(), background: NoBackgroundTasks())
        m.scanned([OTPMigration.encode([OTPMigration.Entry(secret: alpha, name: "octo@example.com", issuer: "GitHub"),
                                        OTPMigration.Entry(secret: beta, name: "bob", issuer: "Beta")])])
        return m
    }

    func testRefusedLoginStopsTheWholeImport() async throws {
        let gh = try addLogin("GitHub", "github.com", "octo@example.com")
        let m = scanned()
        m.rows[1].website = "beta.example"
        XCTAssertEqual(m.rows[0].target, .existing(gh))
        let log = GateLog()
        let result = await m.importSelected(ifAllowed: { log.asked.append($0.id); return false })
        XCTAssertNil(result)
        XCTAssertEqual(log.asked, [gh])
        XCTAssertNil(try totp(gh))
        XCTAssertFalse(VaultItem.items(from: try store.load()).contains { $0.title == "Beta" }, "nothing is written")
        XCTAssertEqual(m.step, .checklist)
    }

    func testAllowedLoginIsAskedOnceAndImported() async throws {
        let gh = try addLogin("GitHub", "github.com", "octo@example.com")
        let m = scanned()
        m.rows[1].website = "beta.example"
        let log = GateLog()
        let result = await m.importSelected(ifAllowed: { log.asked.append($0.id); return true })
        XCTAssertNotNil(result, m.error ?? "")
        XCTAssertEqual(log.asked, [gh], "only existing logins are checked")
        XCTAssertEqual(try totp(gh), "GAYTEMZUGU3DOOBZ")
    }

    func testPasswordChangedDuringThePromptIsKept() async throws {
        let gh = try addLogin("GitHub", "github.com", "octo@example.com")
        let m = scanned()
        m.rows[1].website = "beta.example"
        // A sync (here an edit) lands while the owner prompt is open.
        let result = await m.importSelected(ifAllowed: { login in
            let e = EditorModel(store: self.store, pro: self.pro(), editing: login, kind: .web, clock: SystemClock(),
                                random: SystemRandomSource(), background: NoBackgroundTasks())
            e.set("password", "pw-2")
            return e.save() == .saved
        })
        XCTAssertNotNil(result, m.error ?? "")
        let saved = try XCTUnwrap(VaultItem.items(from: try store.load()).first { $0.id == gh })
        XCTAssertEqual(saved.record["password"]?.stringValue, "pw-2", "the password from before the prompt is not written back")
        XCTAssertEqual(try totp(gh), "GAYTEMZUGU3DOOBZ")
    }
}
