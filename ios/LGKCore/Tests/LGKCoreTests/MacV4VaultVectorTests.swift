import Foundation
import XCTest
@testable import LGKCore

/// The Mac format-4 `vault.json` a full backup carries when the vault has a key file / YubiKey
/// (`tests/vectors/backup/mac_v4`, written by `scripts/make_mac_v4_vault_vectors.py` with the Windows vault code;
/// `tests/test_mac_v4_vault_vectors.py` opens the same files on Windows). `DesktopVaultFile.seal` with the same inputs
/// and random stream must give both files byte for byte: with the factors format 4, without them format 3 exactly as
/// before. TEST ONLY: every password and secret in the vectors is public.
final class MacV4VaultVectorTests: XCTestCase {
    private static let dir = Vectors.shared("backup/mac_v4")
    private static let cheap = DesktopVaultFile.KDF(timeCost: 1, memoryKiB: 8192, parallelism: 1)

    private var root: [String: JSONValue] = [:]

    override func setUpWithError() throws {
        root = obj(try CanonicalJSON.parse(Array(Self.file("expected.json"))))
    }

    private static func file(_ name: String) throws -> Data { try Data(contentsOf: dir.appendingPathComponent(name)) }

    private func obj(_ v: JSONValue?) -> [String: JSONValue] {
        guard case .object(let o)? = v else { XCTFail("not an object"); return [:] }
        return o
    }
    private func arr(_ v: JSONValue?) -> [JSONValue] {
        guard case .array(let a)? = v else { XCTFail("not an array"); return [] }
        return a
    }
    private func str(_ v: JSONValue?) -> String {
        guard case .string(let s)? = v else { XCTFail("not a string"); return "" }
        return s
    }
    private func int(_ v: JSONValue?) -> Int64 {
        guard case .int(let n)? = v else { XCTFail("not an integer"); return 0 }
        return n
    }

    private var password: String { str(root["password"]) }
    private var specs: [FactorSpec] { get throws { try arr(root["factors"]).map { try FactorSpec(json: $0) } } }
    private var keyFileBytes: Data { get throws { try Data(contentsOf: Vectors.shared(str(obj(obj(root["factor_secrets"])["keyfile"])["file"]))) } }
    private var yubiKey: [String: JSONValue] { obj(obj(root["factor_secrets"])["yubikey"]) }
    private var secrets: [[UInt8]] {
        get throws { [try KeyFile.key(from: try keyFileBytes), try CompositeKey.yubiKeySecret(Vectors.hex(str(yubiKey["response_hex"])))] }
    }
    private var recoveryEntropy: Data { Data(Vectors.hex(str(obj(root["recovery"])["entropy_hex"]))) }
    private var recovery: RecoveryWrapper.VaultKey {
        get throws {
            let salt = Vectors.hex(str(obj(root["recovery"])["salt_hex"]))
            return RecoveryWrapper.VaultKey(salt: salt, key: try RecoveryWrapper.derive(recoveryEntropy, salt: salt))
        }
    }
    /// A YubiKey that checks it gets the padded challenge and answers with the vector response.
    private var yubiKeyResponder: @Sendable (Data) async throws -> Data {
        let expected = Data(Vectors.hex(str(yubiKey["padded_challenge_hex"])))
        let response = Data(Vectors.hex(str(yubiKey["response_hex"])))
        return { challenge in
            guard challenge == expected else { throw CompositeKeyError("wrong challenge") }
            return response
        }
    }

    private func seal(factors: [FactorSpec], secrets: [[UInt8]]) throws -> Data {
        try DesktopVaultFile.seal(items: arr(root["items"]), settings: root["settings"] ?? .object([:]), password: password,
                                  random: FullBackupV2Tests.Replay(Vectors.hex(str(root["random_hex"]))),
                                  now: int(root["now"]), kdf: Self.cheap, recovery: try recovery,
                                  factors: factors, factorSecrets: secrets)
    }

    private func records(_ payload: [String: JSONValue]) -> [JSONValue] { arr(payload["entries"]) + arr(payload["items"]) }

    // MARK: - Tests

    func testSealWithFactorsMatchesPythonBytes() throws {
        let sealed = try seal(factors: try specs, secrets: try secrets)
        XCTAssertEqual(sealed, try Self.file(str(obj(root["files"])["v4"])), "format 4 differs from the Python vector")
        XCTAssertEqual(try DesktopVaultFile.factors(in: sealed), try specs)
    }

    func testSealWithoutFactorsIsFormat3ByteForByte() throws {
        let v3 = try Self.file(str(obj(root["files"])["v3"]))
        XCTAssertEqual(try seal(factors: [], secrets: []), v3, "an empty factor list must write format 3 as before")
        // The call without the factor arguments (every caller before format 4) gives the same bytes.
        let plain = try DesktopVaultFile.seal(items: arr(root["items"]), settings: root["settings"] ?? .object([:]),
                                              password: password,
                                              random: FullBackupV2Tests.Replay(Vectors.hex(str(root["random_hex"]))),
                                              now: int(root["now"]), kdf: Self.cheap, recovery: try recovery)
        XCTAssertEqual(plain, v3)
        XCTAssertEqual(try DesktopVaultFile.factors(in: v3), [])
    }

    func testOpenV4NeedsThePasswordAndBothFactors() async throws {
        let data = try Self.file(str(obj(root["files"])["v4"]))
        let expected = obj(root["payload"])
        // Both factors (asked through `FactorSecrets`, as a restore does): the generator's catalog.
        let (payload, enrolled) = try await DesktopVaultFile.openPayload(
            data, password: password, factors: FactorSecrets(keyFile: try keyFileBytes, yubiKey: yubiKeyResponder))
        XCTAssertEqual(JSONValue.object(payload), JSONValue.object(expected))
        XCTAssertTrue(enrolled)
        // The same with the secrets already known (the self-check after a backup is sealed).
        let (again, _) = try DesktopVaultFile.openPayload(data, password: password, factorSecrets: try secrets)
        XCTAssertEqual(records(again), records(expected))

        // Missing factors: "factor required", never a wrong password and never opened.
        XCTAssertThrowsError(try DesktopVaultFile.openPayload(data, password: password)) {
            XCTAssertEqual($0 as? FactorError, .required([.keyFile, .yubiKeyHMAC]))
        }
        XCTAssertThrowsError(try DesktopVaultFile.openPayload(data, password: password, factorSecrets: [])) {
            XCTAssertEqual($0 as? FactorError, .required([.keyFile, .yubiKeyHMAC]))
        }
        XCTAssertThrowsError(try DesktopVaultFile.openPayload(data, password: password, factorSecrets: [try secrets[0]])) {
            XCTAssertEqual($0 as? FactorError, .required([.keyFile, .yubiKeyHMAC]))
        }
        do {
            _ = try await DesktopVaultFile.openPayload(data, password: password, factors: FactorSecrets(keyFile: try keyFileBytes))
            XCTFail("opened without the YubiKey")
        } catch { XCTAssertEqual(error as? FactorError, .required([.yubiKeyHMAC])) }
        // A wrong factor: a mismatch before Argon2id.
        let otherKeyFile = try KeyFile.key(from: try Data(contentsOf: Vectors.shared("composite_key/keyfiles/xml_v1.key")))
        XCTAssertThrowsError(try DesktopVaultFile.openPayload(data, password: password,
                                                              factorSecrets: [otherKeyFile, try secrets[1]])) {
            XCTAssertEqual($0 as? FactorError, .mismatch(.keyFile))
        }
        XCTAssertThrowsError(try DesktopVaultFile.openPayload(data, password: password,
                                                              factorSecrets: [try secrets[0], [UInt8](repeating: 7, count: 32)])) {
            XCTAssertEqual($0 as? FactorError, .mismatch(.yubiKeyHMAC))
        }
        // The right factors and another password: a wrong password.
        XCTAssertThrowsError(try DesktopVaultFile.openPayload(data, password: "not the synthetic master password",
                                                              factorSecrets: try secrets)) {
            XCTAssertEqual($0 as? DesktopVaultError, .wrongPassword)
        }
        // A stored password key (scheduled backups) never opens a format-4 vault.
        let (params, salt) = try DesktopVaultFile.kdfParameters(obj(obj(try CanonicalJSON.parse(Array(data)))["kdf"]))
        let key = DesktopVaultFile.PasswordKey(kdf: params, salt: salt, key: try DesktopVaultFile.derive(password, kdf: params, salt: salt))
        XCTAssertThrowsError(try DesktopVaultFile.openPayload(data, passwordKey: key)) {
            XCTAssertEqual($0 as? FactorError, .required([.keyFile, .yubiKeyHMAC]))
        }
    }

    func testRecoveryPhraseOpensV4WithoutFactors() throws {
        let data = try Self.file(str(obj(root["files"])["v4"]))
        XCTAssertEqual(try BIP39.entropy(from: str(obj(root["recovery"])["phrase"])), recoveryEntropy)
        let opened = try DesktopVaultFile.open(data, recoveryEntropy: recoveryEntropy)
        XCTAssertEqual(opened.items, records(obj(root["payload"])))
        XCTAssertTrue(opened.recoveryEnrolled)
    }

    func testV3TwinOpensWithThePasswordAlone() throws {
        let data = try Self.file(str(obj(root["files"])["v3"]))
        XCTAssertEqual(try DesktopVaultFile.open(data, password: password).items, records(obj(root["payload"])))
        XCTAssertEqual(try DesktopVaultFile.openPayload(data, password: password, factorSecrets: []).payload, obj(root["payload"]))
        // Secrets for a vault that has no factors are refused, not ignored.
        XCTAssertThrowsError(try DesktopVaultFile.openPayload(data, password: password, factorSecrets: try secrets)) {
            XCTAssertEqual($0 as? FactorError, .required([]))
        }
    }

    func testSealRefusesMissingOrWrongSecrets() throws {
        let list = try specs, good = try secrets
        XCTAssertThrowsError(try seal(factors: list, secrets: [good[0]])) {
            XCTAssertEqual($0 as? FactorError, .required([.keyFile, .yubiKeyHMAC]))
        }
        XCTAssertThrowsError(try seal(factors: list, secrets: [[UInt8](repeating: 1, count: 32), good[1]])) {
            XCTAssertEqual($0 as? FactorError, .mismatch(.keyFile))
        }
        XCTAssertThrowsError(try seal(factors: [], secrets: good)) { XCTAssertTrue($0 is CompositeKeyError) }
        XCTAssertThrowsError(try seal(factors: [list[1], list[0]], secrets: [good[1], good[0]])) {
            XCTAssertTrue($0 is CompositeKeyError, "a YubiKey before the key file is refused")
        }
    }
}
