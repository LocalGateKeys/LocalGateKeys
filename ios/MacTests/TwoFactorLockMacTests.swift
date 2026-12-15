import XCTest
import LGKCore
@testable import AppSharedMac

/// The Mac's 2FA lock pieces (spec 2026-12-02): the codes strip while locked, and the local record kept in the
/// desktop profile's `payload["preferences"]["totp_lock"]`.
@MainActor
final class TwoFactorLockMacTests: XCTestCase {
    private let keyID = "0123456789abcdef"

    private var lock: TOTPLockRecord {
        TOTPLockRecord(keyID: keyID, salt: [UInt8](repeating: 1, count: 16), iterations: 1, memoryKiB: 8192,
                       parallelism: 1, wrapped: [UInt8](repeating: 2, count: 60))
    }

    private var keys: TOTPLockKeys { TOTPLockKeys(tk: [UInt8](repeating: 7, count: 32), keyID: keyID, password: []) }

    private func login(_ id: String, totp: [String: JSONValue]) -> VaultItem {
        VaultItem(id: id, record: ["kind": .string("web"), "title": .string(id), "username": .string(""),
                                   "password": .string(""), "updated_at": .int(1_700_000_000),
                                   "scope": .object(["origin": .string("https://\(id).example.com")]), "totp": .object(totp)])!
    }

    func testCodesStripShowsLockedForASealedSecretAndLiveWhenUnlocked() throws {
        let plain: [String: JSONValue] = ["secret": .string("JBSWY3DPEHPK3PXP"), "algorithm": .string("SHA1"),
                                          "digits": .int(6), "period": .int(30)]
        let sealed = try TOTPLock.sealing(plain, keys: keys, lock: lock)
        let items = [login("a", totp: sealed), login("b", totp: plain)]
        let locked = OverviewModel.codeEntries(items, waiting: [])
        XCTAssertEqual(locked.map(\.id), ["a", "b"])
        XCTAssertEqual(locked[0].setup, .locked)
        XCTAssertNil(locked[0].code(at: 1_000))
        XCTAssertNotNil(locked[1].code(at: 1_000))
        let open = OverviewModel.codeEntries(items, waiting: [], totpKeys: keys)
        XCTAssertEqual(open[0].setup, .live(secret: "JBSWY3DPEHPK3PXP", algorithm: "SHA1", digits: 6, period: 30))
        XCTAssertEqual(open[0].code(at: 1_000)?.code, open[1].code(at: 1_000)?.code)
    }

    func testPrefsLiveInPreferencesAndKeepOtherPreferences() {
        let payload: [String: JSONValue] = ["trash": .array([]), "preferences": .object(["theme": .string("dark")])]
        XCTAssertNil(DesktopProfileTwoFactorPrefs.lock(in: payload))
        let on = DesktopProfileTwoFactorPrefs.payload(payload, with: lock)
        XCTAssertEqual(on["trash"], .array([]))
        XCTAssertEqual(on["preferences"], .object(["theme": .string("dark"), "totp_lock": lock.json]))
        XCTAssertEqual(DesktopProfileTwoFactorPrefs.lock(in: on), lock)
        let off = DesktopProfileTwoFactorPrefs.payload(on, with: nil)
        XCTAssertEqual(off["preferences"], .object(["theme": .string("dark")]))
        XCTAssertNil(DesktopProfileTwoFactorPrefs.lock(in: off))
        // A malformed record reads as none.
        XCTAssertNil(DesktopProfileTwoFactorPrefs.lock(in: ["preferences": .object(["totp_lock": .string("x")])]))
    }

    func testPrefsRoundTripThroughTheDesktopProfile() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("lgk-2fa-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let profile = DesktopProfileStore(directory: dir, localKey: [UInt8](repeating: 9, count: 32))
        let prefs = DesktopProfileTwoFactorPrefs(profile: profile)
        XCTAssertNil(prefs.loadLock())
        try prefs.saveLock(lock)
        XCTAssertEqual(DesktopProfileTwoFactorPrefs(profile: profile).loadLock(), lock)
        try prefs.saveLock(nil)
        XCTAssertNil(prefs.loadLock())
        // Share locks (contract 8): `preferences.totp_share_locks`, by collection, apart from the personal record.
        try prefs.saveLock(lock)
        try prefs.saveShareLock(lock, for: "c1")
        XCTAssertEqual(DesktopProfileTwoFactorPrefs(profile: profile).loadShareLocks(), ["c1": lock])
        XCTAssertEqual(prefs.loadLock(), lock)
        try prefs.saveShareLock(nil, for: "c1")
        XCTAssertTrue(prefs.loadShareLocks().isEmpty)
        XCTAssertEqual(prefs.loadLock(), lock)
    }

    func testShareLocksLiveInPreferencesAndKeepOtherPreferences() {
        let payload: [String: JSONValue] = ["preferences": .object(["theme": .string("dark")])]
        XCTAssertTrue(DesktopProfileTwoFactorPrefs.shareLocks(in: payload).isEmpty)
        let on = DesktopProfileTwoFactorPrefs.payload(payload, shareLock: lock, for: "c1")
        XCTAssertEqual(on["preferences"], .object(["theme": .string("dark"), "totp_share_locks": .object(["c1": lock.json])]))
        XCTAssertEqual(DesktopProfileTwoFactorPrefs.shareLocks(in: on), ["c1": lock])
        // The personal record is untouched by a share lock write, and the empty map goes.
        let both = DesktopProfileTwoFactorPrefs.payload(on, with: lock)
        XCTAssertEqual(DesktopProfileTwoFactorPrefs.lock(in: both), lock)
        let off = DesktopProfileTwoFactorPrefs.payload(both, shareLock: nil, for: "c1")
        XCTAssertEqual(off["preferences"], .object(["theme": .string("dark"), "totp_lock": lock.json]))
        // A malformed entry is left out.
        let bad: [String: JSONValue] = ["preferences": .object(["totp_share_locks": .object(["c2": .string("x")])])]
        XCTAssertTrue(DesktopProfileTwoFactorPrefs.shareLocks(in: bad).isEmpty)
    }
}
