import XCTest
import LGKCore
@testable import AppSharedMac

/// Applies changes like LocalStore (a stale base is refused) and logs each commit.
private final class WaitingMemoryStore: ItemStore, @unchecked Sendable {
    var snapshot = StoreSnapshot()
    private(set) var commits = 0
    var onCommit: (() -> Void)?
    func load() throws -> StoreSnapshot { snapshot }
    func commit(_ change: StoreChange) throws {
        guard change.baseRevision == snapshot.revision else {
            throw LocalStoreError.stale(expected: change.baseRevision, actual: snapshot.revision)
        }
        snapshot = StoreSnapshot(records: change.records, meta: change.meta, sync: change.sync, revision: snapshot.revision + 1)
        commits += 1
        onCommit?()
    }
}

/// What happened, in order.
@MainActor
private final class WaitingLog {
    var events: [String] = []
    var written: [[String]] = []
    /// The device's local data, as the app keeps it.
    var local = LocalData()
}

private struct WriteRefused: Error {}

/// Items waiting for Pro on the screens shared by the Mac, iPhone and iPad (contract 2026-12-01
/// "free-import-locked-items"): the import review, "Use this item", collections and the Mac full backup.
@MainActor
final class LockedItemsMacTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let otp = "otpauth://totp/Example:ada?secret=JBSWY3DPEHPK3PXP&issuer=Example"

    override func tearDown() {
        LockedItemsBox.shared.ids = []
        LockedItemsBox.shared.isPro = false
        super.tearDown()
    }

    private func login(_ host: String) -> ImportCandidate {
        ImportCandidate(title: host, kind: .login(LoginFields(url: "https://\(host)/login", username: "ada",
                                                              password: "pw", notes: "", otpauth: otp)))
    }

    private func review(_ count: Int, store: WaitingMemoryStore) throws -> ImportReviewModel {
        var candidates: [ImportCandidate] = []
        for i in 1...count { candidates.append(login("site\(i).com")) }
        let snap = try store.load()
        return ImportReviewModel(result: LGKCore.ImportResult(candidates: candidates, skipped: []), snapshot: snap,
                                 freeSlots: ImportReviewModel.freeSlots(snapshot: snap, isPro: false, locked: []),
                                 now: { [now] in now }, random: SystemRandomSource())
    }

    private func entry(_ store: WaitingMemoryStore, _ id: String) -> [String: JSONValue] {
        guard case .object(let w)? = store.snapshot.records[id], case .object(let r)? = w["record"] else { return [:] }
        return r
    }

    // MARK: import review

    /// A free vault imports every row: the rows past the free places arrive waiting, their ids are written before
    /// the records, and they keep their two-factor key (only usable rows move it into a hidden field).
    func testFreeImportKeepsEverythingAndWritesTheListFirst() async throws {
        let store = WaitingMemoryStore()
        let log = WaitingLog()
        store.onCommit = { MainActor.assumeIsolated { log.events.append("store") } }
        let m = try review(ItemLimit.freeItems + 3, store: store)
        m.writeWaiting = { ids in
            log.events.append("list")
            log.written.append(ids)
        }
        XCTAssertTrue(m.importsWaiting)
        XCTAssertEqual(m.rows.filter(\.limited).count, 3)
        XCTAssertEqual(m.stateText(m.rows[ItemLimit.freeItems]), "Waits for Pro")
        XCTAssertEqual(m.limitNote, "\(ItemLimit.freeItems) will be ready to use on the free plan; 3 will be imported and wait for Pro")
        XCTAssertNotNil(m.freePlanHeader)
        XCTAssertTrue(m.writesAnything)

        let outcome = try await m.commit(to: store)
        XCTAssertEqual(outcome.created, ItemLimit.freeItems + 3)
        XCTAssertEqual(outcome.limited, 3)
        XCTAssertEqual(outcome.waiting, 3)
        XCTAssertEqual(log.events.first, "list", "the waiting list is written before the records")
        XCTAssertEqual(log.written.count, 1)
        let waiting = try XCTUnwrap(log.written.first)
        XCTAssertEqual(waiting.count, 3)
        XCTAssertEqual(m.waitingIDs, waiting)
        XCTAssertEqual(ItemLimit.liveCount(store.snapshot), ItemLimit.freeItems + 3)
        XCTAssertEqual(ItemLimit.usableCount(store.snapshot, locked: Set(waiting)), ItemLimit.freeItems)
        for id in waiting {
            XCTAssertEqual(entry(store, id)["totp"]?.objectValue?["secret"], .string("JBSWY3DPEHPK3PXP"), id)
        }
        let usable = ItemLimit.liveIDs(store.snapshot).subtracting(waiting)
        XCTAssertEqual(usable.count, ItemLimit.freeItems)
        for id in usable {
            let r = entry(store, id)
            XCTAssertTrue(r["totp"] == nil || r["totp"] == .null, id)
        }
    }

    /// A list that cannot be written stops the import before any record is written.
    func testFailedListWriteWritesNothing() async throws {
        let store = WaitingMemoryStore()
        let m = try review(ItemLimit.freeItems + 1, store: store)
        m.writeWaiting = { _ in throw WriteRefused() }
        do {
            _ = try await m.commit(to: store)
            XCTFail("the import must stop")
        } catch {}
        XCTAssertEqual(store.commits, 0)
        XCTAssertEqual(ItemLimit.liveCount(store.snapshot), 0)
    }

    // MARK: Use this item

    func testUseThisItemTakesAFreePlace() async throws {
        let store = WaitingMemoryStore()
        let m = try review(ItemLimit.freeItems + 1, store: store)
        let log = WaitingLog()
        m.writeWaiting = { ids in log.local.lockedItems = log.local.lockedItems.adding(ids) }
        _ = try await m.commit(to: store)
        let waitingID = try XCTUnwrap(log.local.lockedItems.ids.first)
        XCTAssertEqual(log.local.lockedItems.count, 1)

        store.onCommit = { MainActor.assumeIsolated { log.events.append("store") } }
        // Full: nothing changes.
        XCTAssertEqual(useItem(waitingID, store: store, log: log, isPro: false), .noFreePlace)
        XCTAssertEqual(useItem(waitingID, store: store, log: log, isPro: true), .noFreePlace, "on Pro nothing waits")
        XCTAssertEqual(log.local.lockedItems.ids, [waitingID])
        XCTAssertEqual(log.events, [])

        // Delete one usable item, then use the waiting one.
        let usable = try XCTUnwrap(ItemLimit.liveIDs(store.snapshot).subtracting([waitingID]).sorted().first)
        store.snapshot.records[usable] = nil
        XCTAssertEqual(useItem(waitingID, store: store, log: log, isPro: false), .used)
        XCTAssertEqual(log.local.lockedItems.ids, [])
        XCTAssertEqual(log.events, ["store", "local"], "the key moves first, then the id leaves the list")
        let r = entry(store, waitingID)
        XCTAssertTrue(r["totp"] == nil || r["totp"] == .null)
        guard case .array(let fields)? = r["custom_fields"], case .object(let last)? = fields.last else {
            return XCTFail("the key became a hidden field")
        }
        XCTAssertEqual(last["name"], .string("Two-factor key (needs Pro)"))
        XCTAssertEqual(last["hidden"], .bool(true))
    }

    func testUseThisItemKeepsTheItemWaitingWhenTheListCannotBeSaved() async throws {
        let store = WaitingMemoryStore()
        let m = try review(ItemLimit.freeItems + 1, store: store)
        let log = WaitingLog()
        m.writeWaiting = { ids in log.local.lockedItems = log.local.lockedItems.adding(ids) }
        _ = try await m.commit(to: store)
        let waitingID = try XCTUnwrap(log.local.lockedItems.ids.first)
        let usable = try XCTUnwrap(ItemLimit.liveIDs(store.snapshot).subtracting([waitingID]).sorted().first)
        store.snapshot.records[usable] = nil
        let before = log.local
        let result = WaitingItems.use(waitingID, store: store, isPro: false, localData: { before },
                                      commitLocal: { _ in throw WriteRefused() }, now: 1_800_000_100)
        XCTAssertEqual(result, .failed)
        XCTAssertEqual(log.local.lockedItems.ids, [waitingID])
    }

    /// "Use this item" with the local data kept in `log`.
    private func useItem(_ id: String, store: WaitingMemoryStore, log: WaitingLog, isPro: Bool) -> WaitingItems.UseResult {
        WaitingItems.use(id, store: store, isPro: isPro, localData: { log.local },
                         commitLocal: { data in
                             log.events.append("local")
                             log.local = data
                         }, now: 1_800_000_100)
    }

    // MARK: collections

    func testWaitingItemNeverEntersASharedCollection() {
        var snap = StoreSnapshot()
        snap.records[CollectionStates.linkPrefix + "linked"] = .object(["ns": .string("collection")])
        let waiting: Set<String> = ["w1"]
        XCTAssertFalse(CollectionsModel.waitingEntersShared("u1", to: ["linked"], in: snap, waiting: waiting),
                       "a usable item may join")
        XCTAssertFalse(CollectionsModel.waitingEntersShared("w1", to: ["personal"], in: snap, waiting: waiting),
                       "a personal collection is fine")
        XCTAssertTrue(CollectionsModel.waitingEntersShared("w1", to: ["personal", "linked"], in: snap, waiting: waiting))
        XCTAssertFalse(CollectionsModel.waitingEntersShared("w1", to: [], in: snap, waiting: waiting))
    }

    // MARK: Mac full backup

    func testFullBackupCarriesTheList() {
        let payload: [String: JSONValue] = ["preferences": .object(["theme": .string("dark")]), "items": .array([])]
        XCTAssertNil(MacFullBackup.lockedItemsValue(payload))
        let with = MacFullBackup.withLockedItems(payload, list: LockedItemsList(ids: ["w1", "w2"]))
        let stored = MacFullBackup.lockedItemsValue(with)
        XCTAssertEqual(LockedItemsList.parse(stored), ["w1", "w2"])
        guard case .object(let prefs)? = with["preferences"] else { return XCTFail("preferences") }
        XCTAssertEqual(prefs["theme"], .string("dark"), "other preferences stay")
        XCTAssertEqual(with["items"], .array([]))
        let cleared = MacFullBackup.withLockedItems(with, list: LockedItemsList())
        XCTAssertNil(MacFullBackup.lockedItemsValue(cleared))
        XCTAssertEqual(MacFullBackup.withLockedItems(payload, list: LockedItemsList()), payload, "no list, no change")
    }

    // MARK: export

    /// Export is never Pro-gated: a waiting login still leaves in the CSV and CXF files (only travel mode is left out).
    func testExportIncludesWaitingItems() throws {
        let id = "22222222-2222-4222-8222-222222222222"
        let record: JSONValue = .object(["id": .string(id), "kind": .string("web"), "label": .string("Bank"),
                                         "username": .string("sam"), "password": .string("hunter2"),
                                         "scope": .object(["origin": .string("https://bank.example")]),
                                         "updated_at": .int(1_790_000_000)])
        let store = WaitingMemoryStore()
        store.snapshot = StoreSnapshot(records: [id: Wrapper.make(ns: .entry, record: record)], meta: [:], sync: nil, revision: 1)
        LockedItemsBox.shared.ids = [id]
        LockedItemsBox.shared.isPro = false
        var exporter = VaultExporter(store: store, isPro: { false }, appVersion: "1.5.0",
                                     fallbackDeviceID: { "0123456789abcdef0123456789abcdef" },
                                     now: { [now] in now }, random: SystemRandomSource())
        exporter.leftOut = { MacAccess.exportLeftOut($0) }
        XCTAssertTrue(MacAccess.leftOutOfUse(try store.load()).contains(id), "waiting: not filled or offered")
        XCTAssertFalse(MacAccess.exportLeftOut(try store.load()).contains(id))
        XCTAssertTrue(try exporter.csvText().contains("hunter2"))
        XCTAssertEqual(try exporter.cxfChoices().map(\.id), [id])
        XCTAssertEqual(try exporter.cxfData(ids: [id]).count, 1)
    }
}
