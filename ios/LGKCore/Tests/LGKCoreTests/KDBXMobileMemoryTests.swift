import XCTest
@testable import LGKCore

/// On iPhone, iPad and Watch a KeePass database whose Argon2 needs more than the mobile ceiling is refused with a
/// clear message before any memory is allocated; the Mac keeps the desktop bounds.
final class KDBXMobileMemoryTests: XCTestCase {
    private func kdf(memory: UInt64) -> [String: KDBX.KDFValue] {
        ["$UUID": .bytes(KDBX.kdfArgon2id), "M": .int(memory, signed: false), "I": .int(1, signed: false),
         "P": .int(1, signed: false), "S": .bytes([UInt8](repeating: 1, count: 32))]
    }

    func testMobileCeilingIsBelowTheDesktopOne() {
        XCTAssertLessThan(KDBX.maxArgon2MemoryMobile, KDBX.maxArgon2Memory)
    }

    func testOverTheMobileCeiling() {
        let heavy = kdf(memory: KDBX.maxArgon2MemoryMobile + 1024)
        #if os(iOS) || os(watchOS) || os(visionOS)
        XCTAssertThrowsError(try KDBX.checkKDF(heavy)) {
            XCTAssertEqual($0 as? ImportError, .malformed(KDBX.tooHeavyMessage))
        }
        #else
        XCTAssertNoThrow(try KDBX.checkKDF(heavy))
        #endif
        XCTAssertNoThrow(try KDBX.checkKDF(kdf(memory: 64 * 1024 * 1024)))
    }
}
