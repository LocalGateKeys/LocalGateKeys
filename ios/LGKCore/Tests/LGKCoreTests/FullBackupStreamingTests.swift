import Foundation
import XCTest
@testable import LGKCore

/// Full backups are opened one member at a time (`FullBackupMembers`): `verify` keeps no attachment sidecar and
/// refuses exactly what `open` refuses, a damaged last member stops a restore test before anything is written, and the
/// plaintext kept while opening is capped.
final class FullBackupStreamingTests: XCTestCase {
    private static let cheap = FullBackupV2.KDF(timeCost: 1, memoryKiB: 8192, parallelism: 1)
    private static let password = "a long enough backup password"
    private var root: URL!

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("full-backup-stream-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: root) }

    private static func input(_ name: String) throws -> Data {
        try Data(contentsOf: FullBackupV3Tests.v2.appendingPathComponent("inputs/\(name)"))
    }

    private static func fixtureAttachments() throws -> [(id: String, data: Data)] {
        try BackupKeyTests.arr(FullBackupV3Tests.v2Expected()["attachment_ids"]).map { v in
            let id = try BackupKeyTests.str(v)
            return (id: id, data: try input("\(id).blob"))
        }
    }

    /// A well-framed version 2 sidecar (`LGKATT1\0`, header length, header, nonce, `bytes` of ciphertext and a tag).
    private static func sidecar(id: String, bytes: Int) throws -> Data {
        let header = try CanonicalJSON.encode(.object([
            "format": .string("localgatekeys-attachment"), "version": .int(2), "id": .string(id),
            "store_id": .string("fixture-store"),
        ]), dialect: .utf8)
        let n = UInt32(header.count)
        var out = Data(FullBackupManifest.attachmentMagic)
        out.append(contentsOf: [UInt8(n >> 24), UInt8((n >> 16) & 0xFF), UInt8((n >> 8) & 0xFF), UInt8(n & 0xFF)])
        out.append(contentsOf: header)
        out.append(Data(repeating: 0x5A, count: 12 + bytes + 16))
        return out
    }

    /// The fixture profile with its two sidecars and `extra` synthetic ones (sorted by the writer).
    private static func attachments(extra: Int) throws -> [(id: String, data: Data)] {
        var list = try fixtureAttachments()
        for i in 0..<extra {
            let id = UUID().uuidString.lowercased()
            list.append((id: id, data: try sidecar(id: id, bytes: 1024 * (i + 1))))
        }
        return list
    }

    private static func writeV2(extra: Int) throws -> (data: Data, attachments: [(id: String, data: Data)]) {
        let list = try Self.attachments(extra: extra)
        let data = try FullBackupV2.write(
            vault: Self.input("vault.json"), settings: Self.input("settings.json"), attachments: list, password: Self.password,
            random: FullBackupV2Tests.Replay(Array("streaming-v2".utf8)), progress: { _, _, _ in }, cancel: { false },
            generation: Self.input("generation.json"), profileName: "Fixture profile", createdAt: 1_793_200_000, kdf: Self.cheap)
        return (data, list)
    }

    /// The same zip with the last byte (inside the GCM tag) of the last data member flipped; sizes are unchanged.
    private static func damagingLastMember(_ data: Data) throws -> Data {
        let reader = try ZipReader(data: data, maxBytes: FullBackupV2.maxBackupBytes, maxEntries: FullBackupV2.maxEntries + 2)
        let last = try XCTUnwrap(reader.entries().map(\.name).filter { $0.hasPrefix("data/") }.max())
        var zip = ZipWriter()
        for e in reader.entries() {
            var bytes = try reader.read(e, limit: FullBackupV2.maxBackupBytes)
            if e.name == last { bytes[bytes.index(before: bytes.endIndex)] ^= 0x01 }
            try zip.addStored(name: e.name, data: bytes)
        }
        return try zip.finish()
    }

    // MARK: round trip

    func testMultiMemberRoundTripOpenAndVerify() throws {
        let (data, attachments) = try Self.writeV2(extra: 8)
        var opened: [(String, Int, Int)] = []
        let contents = try FullBackupV2.open(data, password: Self.password, progress: { opened.append(($0, $1, $2)) })
        XCTAssertEqual(contents.entries.count, 3 + 10)
        XCTAssertEqual(contents.vault, try Self.input("vault.json"))
        XCTAssertEqual(contents.settings, try Self.input("settings.json"))
        XCTAssertEqual(contents.generation, try Self.input("generation.json"))
        let sorted = attachments.sorted { $0.id < $1.id }
        XCTAssertEqual(contents.attachments.map(\.id), sorted.map(\.id))
        XCTAssertEqual(contents.attachments.map(\.data), sorted.map(\.data))
        XCTAssertEqual(opened.count, contents.entries.count)
        XCTAssertEqual(opened.last?.0, "import")
        XCTAssertEqual(opened.last?.1, contents.entries.count)

        var verified: [(String, Int, Int)] = []
        let summary = try FullBackup.verify(data, password: Self.password, progress: { verified.append(($0, $1, $2)) })
        XCTAssertEqual(summary, FullBackupSummary(contents))
        XCTAssertEqual(summary.attachmentCount, 10)
        XCTAssertEqual(verified.map { $0.1 }, opened.map { $0.1 })
        XCTAssertThrowsError(try FullBackup.verify(data, password: Self.password, cancel: { true })) {
            XCTAssertEqual($0 as? FullBackupError, .cancelled)
        }
        XCTAssertThrowsError(try FullBackup.verify(data, password: "not the backup password")) {
            XCTAssertEqual($0 as? FullBackupError, .wrongPasswordOrModified)
        }
    }

    func testV3VerifyMatchesOpen() throws {
        let records = try BackupKeyTests.obj(BackupKeyTests.load("record.json")["records"])
        let entry = try BackupKeyTests.obj(records["set"])
        let record = try BackupKeyTests.record(entry["record"])
        let password = try BackupKeyTests.str(BackupKeyTests.obj(entry["inputs"])["password"])
        var written = try FullBackupV3.write(
            vault: Self.input("vault.json"), settings: Self.input("settings.json"), attachments: Self.attachments(extra: 4),
            record: record, random: FullBackupV2Tests.Replay(Array("streaming-v3".utf8)), progress: { _, _, _ in },
            cancel: { false }, generation: Self.input("generation.json"), profileName: "Fixture profile")
        defer { written.wipe() }
        let contents = try FullBackup.open(written.data, password: password)
        let summary = try FullBackup.verify(written.data, password: password)
        XCTAssertEqual(summary, FullBackupSummary(contents))
        XCTAssertEqual(summary.attachmentCount, 6)
        XCTAssertEqual(contents.attachments.count, 6)
        XCTAssertThrowsError(try FullBackup.verify(try Self.damagingLastMember(written.data), password: password)) {
            XCTAssertEqual($0 as? FullBackupError, .wrongPasswordOrModified)
        }
    }

    // MARK: the same refusals

    private func assertSameRefusal(_ name: String, open: () throws -> Any, verify: () throws -> Any) {
        var openMessage: String?, verifyMessage: String?
        XCTAssertThrowsError(try open(), name) { openMessage = BackupKeyTests.message($0) }
        XCTAssertThrowsError(try verify(), name) { verifyMessage = BackupKeyTests.message($0) }
        XCTAssertNotNil(openMessage, name)
        XCTAssertEqual(openMessage, verifyMessage, name)
    }

    func testVerifyRefusesEveryRejectedVectorLikeOpen() throws {
        // Version 2 (`tests/vectors/backup/v2/rejected`), through the v2 reader as `FullBackupV2Tests` does.
        let v2 = try FullBackupV3Tests.v2Expected()
        let v2Password = try BackupKeyTests.str(v2["backup_password"])
        var checked = 0
        for (name, _) in try BackupKeyTests.obj(v2["rejected"]) where name.hasSuffix(".lgkfull") {
            let data = try Data(contentsOf: FullBackupV3Tests.v2.appendingPathComponent("rejected/\(name)"))
            assertSameRefusal(name, open: { try FullBackupV2.open(data, password: v2Password) },
                              verify: { try FullBackupV2.verify(data, password: v2Password) })
            checked += 1
        }
        let good = try Data(contentsOf: FullBackupV3Tests.v2.appendingPathComponent("full.lgkfull"))
        assertSameRefusal("v2 wrong password", open: { try FullBackupV2.open(good, password: "not the backup password") },
                          verify: { try FullBackupV2.verify(good, password: "not the backup password") })
        XCTAssertGreaterThanOrEqual(checked, 12)
        XCTAssertEqual(try FullBackupV2.verify(good, password: v2Password),
                       FullBackupSummary(try FullBackupV2.open(good, password: v2Password)))

        // Version 3 (`tests/vectors/backup/v3/rejected`), through the dispatcher as `FullBackupV3Tests` does.
        let v3 = try BackupKeyTests.load("expected.json")
        let v3Password = try BackupKeyTests.str(v3["backup_password"])
        let full = try Data(contentsOf: BackupKeyTests.dir.appendingPathComponent("full.lgkfull"))
        let relocked = try Data(contentsOf: BackupKeyTests.dir.appendingPathComponent("relocked.lgkfull"))
        checked = 0
        for (name, _) in try BackupKeyTests.obj(v3["rejected"]) {
            let file: Data, pw: String
            switch name {
            case "full.lgkfull with a wrong password": (file, pw) = (full, "not the backup password")
            case "relocked.lgkfull with the first password": (file, pw) = (relocked, v3Password)
            default: (file, pw) = (try Data(contentsOf: BackupKeyTests.dir.appendingPathComponent("rejected/\(name).lgkfull")), v3Password)
            }
            assertSameRefusal(name, open: { try FullBackup.open(file, password: pw) },
                              verify: { try FullBackup.verify(file, password: pw) })
            checked += 1
        }
        XCTAssertGreaterThanOrEqual(checked, 16)
    }

    // MARK: damaged last member

    func testDamagedLastMemberIsRefusedAfterTheOthers() throws {
        let (data, _) = try Self.writeV2(extra: 3)
        let damaged = try Self.damagingLastMember(data)
        let entries = try FullBackupV2.open(data, password: Self.password).entries.count
        for keep in [true, false] {
            var events: [Int] = []
            XCTAssertThrowsError(try FullBackupV2.openContents(damaged, password: Self.password, keepAttachments: keep,
                                                               progress: { _, done, _ in events.append(done) },
                                                               cancel: { false })) {
                XCTAssertEqual($0 as? FullBackupError, .wrongPasswordOrModified)
            }
            // Every member before the last was authenticated, one at a time; nothing was returned.
            XCTAssertEqual(events, Array(1..<entries))
        }
    }

    /// A restore test of a backup whose last member is damaged writes nothing into its scratch folder (the whole
    /// backup is authenticated before `vault.json` is written) and leaves no scratch folder behind.
    func testDamagedLastMemberLeavesScratchEmpty() throws {
        let (data, _) = try Self.writeV2(extra: 2)
        let scratchRoot = root.appendingPathComponent(RestoreTest.scratchName, isDirectory: true)
        let key = DesktopVaultFile.PasswordKey(kdf: .init(timeCost: 1, memoryKiB: 8192, parallelism: 1),
                                               salt: [UInt8](repeating: 2, count: 16), key: [UInt8](repeating: 1, count: 32))
        func run(_ backup: Data, _ name: String) throws -> (RestoreTest.Result, [String]) {
            let file = root.appendingPathComponent(name)
            try backup.write(to: file)
            var written: [String] = []
            let restorer = RestoreTest.fullBackup(password: Self.password, passwordKey: key)
            let result = RestoreTest.run(backup: file, scratchRoot: scratchRoot, now: 1_793_300_000) { backup, scratch in
                defer { written = (try? FileManager.default.contentsOfDirectory(atPath: scratch.path)) ?? [] }
                return try restorer(backup, scratch)
            }
            return (result, written)
        }
        // Control: an intact backup gets as far as writing vault.json (then the made-up stored key does not open it).
        let (intact, intactWritten) = try run(data, "intact.lgkfull")
        XCTAssertFalse(intact.ok)
        XCTAssertEqual(intactWritten, ["vault.json"])
        let (damaged, damagedWritten) = try run(try Self.damagingLastMember(data), "damaged.lgkfull")
        XCTAssertEqual(damaged.failure, .oldPassword)   // a modified file reads as a wrong password, as before
        XCTAssertEqual(damagedWritten, [])
        let computer = RestoreTest.run(backup: root.appendingPathComponent("damaged.lgkfull"), scratchRoot: scratchRoot,
                                       now: 1_793_300_000,
                                       restore: RestoreTest.computerBackup(password: Self.password, masterPassword: "unused here"))
        XCTAssertEqual(computer.failure, .oldPassword)
        XCTAssertEqual((try? FileManager.default.contentsOfDirectory(atPath: scratchRoot.path)) ?? [], [])
    }

    // MARK: the cap on kept plaintext

    func testRetainedPlaintextIsCapped() throws {
        XCTAssertEqual(FullBackupMembers.maxRetainedBytes, FullBackupV2.maxBackupBytes)
        let (data, _) = try Self.writeV2(extra: 4)
        let entries = try FullBackupV2.open(data, password: Self.password).entries
        let profileBytes = entries.filter { $0.kind != .attachment }.reduce(0) { $0 + $1.size }
        let allBytes = entries.reduce(0) { $0 + $1.size }
        XCTAssertGreaterThan(allBytes, profileBytes)
        func open(keep: Bool, limit: Int) throws -> FullBackupContents {
            try FullBackupV2.openContents(data, password: Self.password, keepAttachments: keep, retainLimit: limit,
                                          progress: { _, _, _ in }, cancel: { false })
        }
        // A full open keeps every member: one byte under their total is refused with a clear error.
        XCTAssertNoThrow(try open(keep: true, limit: allBytes))
        XCTAssertThrowsError(try open(keep: true, limit: allBytes - 1)) {
            XCTAssertEqual(($0 as? FullBackupError)?.message, "Full backup is too large")
        }
        // A verify keeps only the vault, settings and generation, whatever the sidecars weigh.
        let verified = try open(keep: false, limit: profileBytes)
        XCTAssertEqual(verified.attachments.count, 0)
        XCTAssertThrowsError(try open(keep: false, limit: profileBytes - 1)) {
            XCTAssertEqual($0 as? FullBackupError, .tooLarge)
        }
    }
}
