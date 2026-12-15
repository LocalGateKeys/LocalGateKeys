import Foundation
import XCTest
@testable import LGKCore

/// `recovery-words.bin` and a new phrase for the master password file (owner decision 2026-11-27; mirrors android
/// `RecoveryWordsTest`).
final class RecoveryWordsTests: XCTestCase {
    struct Fixed: RandomSource {
        func bytes(count: Int) -> [UInt8] { [UInt8](repeating: 9, count: count) }
    }
    let random = SystemRandomSource()
    let cheap = MasterKeyFile.KDFParams(timeCost: 1, memoryKiB: 8192, parallelism: 1)

    func testSealAndOpenRoundTripOnlyWithTheSameKey() throws {
        let key = random.bytes(count: 32)
        let phrase = try BIP39.phrase(entropy: Data(random.bytes(count: 32)))
        let sealed = try RecoveryWords.seal(localKey: key, phrase: phrase, random: random)
        XCTAssertEqual(RecoveryWords.open(localKey: key, bytes: sealed), phrase)
        XCTAssertNil(RecoveryWords.open(localKey: random.bytes(count: 32), bytes: sealed))
        var tampered = sealed
        tampered[tampered.count - 1] ^= 1
        XCTAssertNil(RecoveryWords.open(localKey: key, bytes: tampered))
        XCTAssertNil(RecoveryWords.open(localKey: key, bytes: Array(sealed.prefix(20))))
        XCTAssertNotEqual(sealed, try RecoveryWords.seal(localKey: key, phrase: phrase, random: random))
        XCTAssertThrowsError(try RecoveryWords.seal(localKey: [1, 2, 3], phrase: phrase, random: random))
    }

    /// The byte format is Android's (`LGKRW` 0x01 | salt | nonce | AES-256-GCM, header as AAD, HKDF-SHA256 key):
    /// pinned to bytes computed independently with Python `cryptography`.
    func testFormatMatchesAndroid() throws {
        let key = (0..<32).map { UInt8($0) }
        let phrase = String(repeating: "abandon ", count: 23) + "art"
        let expected = Vectors.hex("4c474b5257010909090909090909090909090909090909090909090909090909090998ba9b21f1adaeedf95d2418a1e4914cc3bfd66ba4bcd454c11f7cd6da90d224948a802280864ac00891e856235c7b89f32a2504ccfae2fd080977d9c49bddcc7318e316624f3f72d0d6e96873c1f7aa5f23e721b149b1889f2f4bd242e09dca24ca00e98aa3c61a1f5194aefaa943786b03fe8939522d1d86cc2b96d3229888b2073e23d6275a904be0acbd6fadd734b536c7dfc3d1c8577967aeb0ade0fd94110aa026d02f124ec6188e60b82884a117887eb0f0775424cb6ea447eec2e1c3144e215321037bffd15439")
        XCTAssertEqual(try RecoveryWords.seal(localKey: key, phrase: phrase, random: Fixed()), expected)
        XCTAssertEqual(RecoveryWords.open(localKey: key, bytes: expected), phrase)
    }

    func testANewPhraseKeepsThePasswordAndRetiresTheOldPhrase() throws {
        let key = random.bytes(count: 32)
        var file = try MasterKeyFile.seal(localKey: key, password: "river otter lantern 42", params: cheap, random: random)
        var oldEntropy = Data(random.bytes(count: 32))
        file.recovery = try RecoveryWrapper.seal(localKey: key, entropy: oldEntropy, random: random)
        let oldPhrase = try BIP39.phrase(entropy: oldEntropy)
        let created = try file.withNewPhrase(localKey: key, random: random)
        XCTAssertNotEqual(created.phrase, oldPhrase)
        XCTAssertEqual(created.phrase.split(separator: " ").count, 24)
        XCTAssertTrue(created.file.samePasswordWrapper(as: file), "the password wrapper and factors are unchanged")
        let next = try JSONDecoder().decode(MasterKeyFile.self, from: JSONEncoder().encode(created.file))
        XCTAssertEqual(try next.open(password: "river otter lantern 42"), key)
        let wrapper = try XCTUnwrap(next.recovery)
        XCTAssertEqual(try RecoveryWrapper.open(wrapper, entropy: BIP39.entropy(from: created.phrase)), key)
        XCTAssertThrowsError(try RecoveryWrapper.open(wrapper, entropy: oldEntropy)) {
            XCTAssertEqual($0 as? RecoveryPhraseError, .notThisVault)
        }
        oldEntropy.resetBytes(in: 0..<oldEntropy.count)
        XCTAssertThrowsError(try file.withNewPhrase(localKey: [1, 2, 3], random: random))
    }
}
