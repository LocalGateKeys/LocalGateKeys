import XCTest
import AppShared

/// 2FA lock (spec 2026-12-02): AutoFill never holds the unlocked 2FA key, so a login with a sealed 2FA secret has no
/// code there and says the codes are locked.
final class TOTPLockAutoFillTests: XCTestCase {
    func test_a_sealed_secret_gives_no_code_and_the_locked_flag() throws {
        let lock = TOTPLockRecord(keyID: "0123456789abcdef", salt: [UInt8](repeating: 1, count: 16), iterations: 1,
                                  memoryKiB: 8192, parallelism: 1, wrapped: [UInt8](repeating: 2, count: 60))
        let sealed = try TOTPLock.seal(secret: "JBSWY3DPEHPK3PXP", tk: [UInt8](repeating: 7, count: 32),
                                       keyID: "0123456789abcdef", nonce: [UInt8](repeating: 3, count: 12))
        let record: [String: JSONValue] = [
            "kind": .string("web"), "title": .string("Shop"), "username": .string("alice"), "password": .string("pw"),
            "totp": .object(["sealed": .string(sealed), "lock": lock.json, "algorithm": .string("SHA1"),
                             "digits": .int(6), "period": .int(30)]),
        ]
        let locked = AutoFillMatcher.login(id: "w1", record: record)
        XCTAssertTrue(locked.totpLocked)
        XCTAssertNil(locked.totp)
        XCTAssertEqual(locked.password, "pw")

        var plainRecord = record
        plainRecord["totp"] = .object(["secret": .string("JBSWY3DPEHPK3PXP")])
        let plain = AutoFillMatcher.login(id: "w1", record: plainRecord)
        XCTAssertFalse(plain.totpLocked)
        XCTAssertEqual(plain.totp?.secret, "JBSWY3DPEHPK3PXP")
        XCTAssertFalse(AutoFillLogin.totpLockedMessage.isEmpty)
    }
}
