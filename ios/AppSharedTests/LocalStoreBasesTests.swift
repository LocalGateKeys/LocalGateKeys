import XCTest
import LGKCore
@testable import AppShared

/// Field merge base stores in the local store (contract 2026-12-01 F3): the commit hook writes them, a reopen keeps
/// them, a state without them (written before field merge, or by an older build) loads with none, the only new state
/// keys are the two an older build ignores, and Reset sync drops them.
final class LocalStoreBasesTests: XCTestCase {
    var dir: URL!
    let key = [UInt8](repeating: 9, count: 32)
    static let id = "11111111-aaaa-4000-8000-000000000001"
    static let now: Int64 = 1_790_000_000

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("lgk-\(UUID().uuidString)", isDirectory: true)
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: dir) }

    func wrapper(_ notes: String, at stamp: Int64) -> JSONValue {
        .object(["ns": .string("entry"), "schema": .int(1), "updated_at": .int(stamp),
                 "record": .object(["id": .string(Self.id), "kind": .string("web"), "notes": .string(notes),
                                    "updated_at": .int(stamp)])])
    }

    func makeStore() throws -> LocalStore {
        let store = try LocalStore(directory: dir, key: key, random: FixedRandom())
        store.limitHints = nil
        store.baseClock = { Self.now }
        return store
    }

    /// The state keys every build before field merge writes and reads (an older build has no allowlist: it reads
    /// these and ignores any other key).
    static let olderKeys: Set<String> = ["v", "revision", "items", "meta", "sync", "shares", "collections_migrated",
                                         "kept_identity"]

    func test_an_edit_of_a_published_record_stores_a_base_that_survives_a_reopen() throws {
        let store = try makeStore()
        let published = wrapper("", at: 100)
        let meta = [Self.id: try SyncMeta.live(published, vv: ["phone-1": 1])]
        try store.commit(StoreChange(baseRevision: 0, records: [Self.id: published], meta: meta, sync: nil))
        // Nothing published was replaced yet: no base, and the state has no base keys (as before field merge).
        XCTAssertTrue(try store.load().bases.isEmpty)
        XCTAssertTrue(Set(try store.stateObject(revision: 1).keys).isSubset(of: Self.olderKeys))
        try store.commit(StoreChange(baseRevision: 1, records: [Self.id: wrapper("edited", at: 101)], meta: meta, sync: nil))
        let reopened = try makeStore()
        let snap = try reopened.load()
        let candidates = SyncBases.candidates(snap.bases.own)
        XCTAssertEqual(candidates[Self.id]?.count, 1)
        XCTAssertEqual(candidates[Self.id]?.first?.0, ["phone-1": 1])
        XCTAssertEqual(candidates[Self.id]?.first?.1, published)
        XCTAssertEqual(snap.records, [Self.id: wrapper("edited", at: 101)])
        XCTAssertEqual(snap.meta, meta)
        // An older build opens this store: the only new keys are the two it ignores (and drops at its next commit).
        let state = try reopened.stateObject(revision: 2)
        XCTAssertEqual(Set(state.keys).subtracting(Self.olderKeys), ["sync_bases"])
        XCTAssertNotNil(state["revision"])
        XCTAssertNotNil(state["items"])
        XCTAssertNotNil(state["meta"])
        XCTAssertNotNil(state["sync"])
        var older = state
        older["sync_bases"] = nil
        XCTAssertEqual(LocalStore.decodeBases(older), SyncBaseStores())
        XCTAssertEqual(LocalStore.decodeBases(state).own, snap.bases.own)
    }

    func test_a_state_without_bases_loads_with_none() {
        XCTAssertEqual(LocalStore.decodeBases([:]), SyncBaseStores())
        XCTAssertEqual(LocalStore.decodeBases(["sync_bases": .null, "share_sync_bases": .null]), SyncBaseStores())
        XCTAssertEqual(LocalStore.decodeBases(["share_sync_bases": .object(["g": .null])]), SyncBaseStores())
        // A damaged store is kept raw (the vault still loads) and reads as no bases.
        let damaged = LocalStore.decodeBases(["sync_bases": .string("garbage")])
        XCTAssertEqual(damaged.own, .string("garbage"))
        XCTAssertTrue(SyncBases.candidates(damaged.own).isEmpty)
    }

    func test_reset_sync_drops_the_bases() throws {
        let store = try makeStore()
        let published = wrapper("", at: 100)
        let meta = [Self.id: try SyncMeta.live(published, vv: ["phone-1": 1])]
        try store.commit(StoreChange(baseRevision: 0, records: [Self.id: published], meta: meta, sync: nil))
        try store.commit(StoreChange(baseRevision: 1, records: [Self.id: wrapper("edited", at: 101)], meta: meta, sync: nil))
        XCTAssertFalse(try store.load().bases.isEmpty)
        let records = try store.load().records
        try store.commit(StoreChange(baseRevision: 2, records: records, meta: [:], sync: nil, bases: .set(SyncBaseStores())))
        XCTAssertTrue(try store.load().bases.isEmpty)
        XCTAssertNil(try store.stateObject(revision: 3)["sync_bases"])
    }
}
