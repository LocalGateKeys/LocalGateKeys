import XCTest
import AppShared
@testable import LocalGateKeys

/// A large vault on the real encrypted store (2026-11-25: "adding many items to a collection takes more than a
/// minute"). Each store commit rewrites the whole vault; it used to flush the drive cache once per item blob, so one
/// commit of 500 items took 2.7 s on the simulator and Select › Move to collection of 500 items 5.7 s (the Mac, which
/// committed once per item, about 6 s per item).
@MainActor
final class VaultScaleTests: XCTestCase {
    var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("lgk-scale-\(UUID().uuidString)", isDirectory: true)
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: dir) }

    static func id(_ n: Int) -> String { String(format: "bbbbbbbb-0000-4000-8000-%012d", n) }

    /// `n` web logins, every fourth with a 2FA key.
    static func logins(_ n: Int) -> [JSONValue] {
        (0..<n).map { i in
            var o: [String: JSONValue] = ["id": .string(id(i)), "kind": .string("web"), "label": .string("Site \(i)"),
                                          "username": .string("user\(i)@example.com"), "password": .string("pw-\(i)-orbit"),
                                          "scope": rec(["origin": .string("https://site\(i).example.org")]),
                                          "updated_at": .int(1_790_000_000 + Int64(i)), "created_at": .int(1_790_000_000)]
            if i % 4 == 0 {
                o["totp"] = rec(["algorithm": .string("SHA1"), "digits": .int(6), "period": .int(30),
                                 "secret": .string("JBSWY3DPEHPK3PXP")])
            }
            return .object(o)
        }
    }

    func testMovingFiveHundredItemsToACollectionIsOneQuickCommit() throws {
        let store = try LocalStore.bootstrap(directory: dir, vault: InMemoryKeychainVault())
        store.limitHints = nil
        let seed = snapshot(Self.logins(500))
        try store.commit(StoreChange(baseRevision: 0, records: seed.records, meta: seed.meta, sync: nil))
        let (create, work) = try CollectionCatalog.create(name: "Work", in: try store.load(), now: 1,
                                                          newID: { "aaaaaaaa-0000-4000-8000-000000000001" })
        try store.commit(create)
        let before = try store.load().revision
        let items = VaultItem.items(from: try store.load()).map { (id: $0.id, kind: $0.kind) }
        XCTAssertEqual(items.count, 500)

        let r = VaultListModel.moveToCollection(items, collection: work, store: store, background: FakeBackgroundTasks())

        XCTAssertEqual(r.moved, 500)
        XCTAssertEqual(r.refused, 0)
        XCTAssertFalse(r.failed)
        let after = try store.load()
        XCTAssertEqual(after.revision, before + 1, "one commit for all of them")
        XCTAssertEqual(CollectionCatalog.items(in: work, snapshot: after).count, 500)
    }
}
