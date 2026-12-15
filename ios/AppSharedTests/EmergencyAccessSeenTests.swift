#if os(iOS)
import XCTest
import LGKCore
@testable import AppShared

/// The owner's device keeps its first sight of each request in the vault's sealed local state, so the waiting period
/// keeps counting from it after a restart (Android `EmergencyAccessTest`, desktop `tests/test_heir_seen.py`).
final class EmergencyAccessSeenTests: XCTestCase {
    /// In-memory folder: path -> bytes; directories exist when a file lies under them.
    private final class Folder: FolderAccess, @unchecked Sendable {
        var files: [String: [UInt8]] = [:]
        func list(_ dir: String) throws -> [String] {
            let prefix = dir + "/"
            let names = files.keys.filter { $0.hasPrefix(prefix) }.map { String($0.dropFirst(prefix.count)) }
                .filter { !$0.contains("/") }
            if names.isEmpty && !exists(dir) { throw FolderAccessError.notFound(dir) }
            return names
        }
        func read(_ path: String, limit: Int) throws -> [UInt8] {
            guard let d = files[path] else { throw FolderAccessError.notFound(path) }
            return Array(d.prefix(limit))
        }
        func writeAtomic(_ path: String, _ data: [UInt8]) throws { files[path] = data }
        func remove(_ path: String) throws {
            guard files.removeValue(forKey: path) != nil else { throw FolderAccessError.notFound(path) }
        }
        func exists(_ path: String) -> Bool { files[path] != nil || files.keys.contains { $0.hasPrefix(path + "/") } }
    }

    /// A vault holding only the synced plan (nothing here commits).
    private final class Store: ItemStore, @unchecked Sendable {
        let snapshot: StoreSnapshot
        init(_ snapshot: StoreSnapshot) { self.snapshot = snapshot }
        func load() throws -> StoreSnapshot { snapshot }
        func commit(_ change: StoreChange) throws {}
    }

    private final class Clock: @unchecked Sendable { var now: Int64 = 0 }

    private static func obj(_ v: JSONValue?) -> [String: JSONValue] { if case .object(let o)? = v { return o }; return [:] }
    private static func str(_ v: JSONValue?) -> String { if case .string(let s)? = v { return s }; return "" }
    private static func int(_ v: JSONValue?) -> Int64 { if case .int(let i)? = v { return i }; return -1 }

    private static func vectors() throws -> [String: JSONValue] {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("tests/vectors/heir/v1.json")
        return obj(try CanonicalJSON.parse([UInt8](try Data(contentsOf: url))))
    }

    func test_the_owner_device_remembers_its_first_sight_across_a_restart() throws {
        let v = try Self.vectors()
        XCTAssertFalse(v.isEmpty, "tests/vectors/heir/v1.json is missing or unreadable")
        let planID = Self.str(v["plan_id"])
        let dir = "\(HeirFlow.folderName)/\(planID)"
        var synced = Self.obj(v["synced"])
        synced["denied"] = .array([])
        let store = Store(StoreSnapshot(records: [Heir.stateID: Wrapper.make(ns: .heir, record: .object(synced))]))
        let folder = Folder(), clock = Clock()
        let stateDir = FileManager.default.temporaryDirectory.appendingPathComponent("heir-seen-\(UUID().uuidString)")
        addTeardownBlock { try? FileManager.default.removeItem(at: stateDir) }
        func state() -> HeirLocalState { HeirLocalState(directory: stateDir, key: Array(repeating: 4, count: 32)) }
        func access() -> EmergencyAccess {
            EmergencyAccess(store: store, local: state(), openFolder: { _ in (folder: HeirFolder(access: folder), refreshed: nil) },
                            now: { clock.now })
        }

        let a = access()
        try a.setFolder(bookmark: [1, 2, 3])
        let r = Self.obj(v["request"])
        let request = "\(dir)/\(Self.str(r["file"]))"
        folder.files[request] = Array(Self.str(r["data"]).utf8)
        let first = Self.int(r["created"]) + 3 * HeirFlow.day // a request dated three days before the owner's first look
        clock.now = first
        XCTAssertEqual(try a.pending().requests.map(\.daysLeft), [7])
        let seen = "\(dir)/seen-\(Self.str(r["id"]))\(HeirFlow.seenSuffix)"
        XCTAssertNotNil(folder.files[seen])
        folder.files.removeValue(forKey: seen)

        clock.now = first + HeirFlow.day
        let b = access() // a restart: the remembered time is read back from the sealed local state
        XCTAssertEqual(try b.pending().requests.map(\.daysLeft), [6])
        let signer = try Heir.parsePlan(.object(synced)).signer
        XCTAssertEqual(HeirFlow.readSeen(folder.files[seen], signer: signer, planID: planID)?.firstSeen, first,
                       "written again, with the remembered time")

        folder.files.removeValue(forKey: request)
        XCTAssertTrue(try b.pending().requests.isEmpty)
        // The request is gone: so is its entry.
        XCTAssertEqual(state().read()[EmergencyAccess.seenKey], Heir.seenRecord(planID: planID, seen: []))
    }
}
#endif
