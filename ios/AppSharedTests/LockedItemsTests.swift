import XCTest
import LGKCore
@testable import AppShared

/// Items waiting for Pro on real store snapshots (contract 2026-12-01 "free-import-locked-items"): the count the free
/// plan uses, the shared box the gates read, the Safari index filter and pruning the stored list.
final class LockedItemsTests: XCTestCase {
    /// Two tests check that the gates' default list is `LockedItemsBox.shared`; reset it on both sides so they do not
    /// depend on what ran before.
    override func setUp() {
        super.setUp()
        LockedItemsBox.shared.ids = []
        LockedItemsBox.shared.isPro = false
    }

    override func tearDown() {
        LockedItemsBox.shared.ids = []
        LockedItemsBox.shared.isPro = false
        super.tearDown()
    }

    private func login(_ id: String) -> JSONValue {
        Wrapper.make(ns: .entry, record: .object([
            "id": .string(id), "kind": .string("web"), "label": .string(id), "username": .string("ada"),
            "password": .string("pw"), "scope": .object(["origin": .string("https://\(id).example")]),
            "updated_at": .int(1),
        ]))
    }

    private func vault(_ ids: [String]) -> StoreSnapshot {
        var records: [String: JSONValue] = [:]
        for id in ids { records[id] = login(id) }
        return StoreSnapshot(records: records, revision: 1)
    }

    private func numbered(_ count: Int, prefix: String = "u") -> [String] {
        var out: [String] = []
        for i in 0..<count { out.append("\(prefix)\(i)") }
        return out
    }

    /// The emergency access plan (`heir:plan`) is not an item: it never took a free place.
    func test_heir_plan_is_not_counted() {
        var snap = vault(["a"])
        snap.records["heir:plan"] = Wrapper.make(ns: .heir, record: .object([
            "id": .string("heir:plan"), "updated_at": .int(1),
        ]))
        XCTAssertEqual(ItemLimit.liveCount(snap), 1)
        XCTAssertEqual(ItemLimit.usableCount(snap, locked: []), 1)
        XCTAssertEqual(ItemLimit.freePlaces(snap, isPro: false, locked: []), ItemLimit.freeItems - 1)
    }

    /// Waiting items do not count toward the free plan; a waiting item restored from Recently deleted always comes
    /// back (waiting), any other needs a free place.
    func test_usable_count_and_restore() {
        let usable = numbered(ItemLimit.freeItems - 1)
        let snap = vault(usable + ["w1", "w2"])
        let locked: Set<String> = ["w1", "w2", "gone"]
        XCTAssertEqual(ItemLimit.liveCount(snap), ItemLimit.freeItems + 1)
        XCTAssertEqual(ItemLimit.usableCount(snap, locked: locked), ItemLimit.freeItems - 1)
        XCTAssertEqual(ItemLimit.freePlaces(snap, isPro: false, locked: locked), 1)
        XCTAssertNil(ItemLimit.freePlaces(snap, isPro: true, locked: locked))
        XCTAssertTrue(ItemLimit.allows(.create, snapshot: snap, isPro: false, locked: locked))
        XCTAssertFalse(ItemLimit.allows(.create, snapshot: snap, isPro: false, locked: []))

        let full = vault(numbered(ItemLimit.freeItems) + ["w1"])
        XCTAssertFalse(ItemLimit.allowsRestore(of: "t1", snapshot: full, isPro: false, locked: ["w1"]))
        XCTAssertTrue(ItemLimit.allowsRestore(of: "w9", snapshot: full, isPro: false, locked: ["w1", "w9"]))
        XCTAssertTrue(ItemLimit.allowsRestore(of: "t1", snapshot: full, isPro: true, locked: []))
        XCTAssertEqual(LockedItems.waitingLive(full, locked: ["w1", "w9"]), ["w1"])
    }

    /// A free vault already over the limit with no list (made before this change, or Pro lost): nothing waits,
    /// every item stays usable; only adding is refused.
    func test_existing_over_limit_vault_is_untouched() {
        let ids = numbered(ItemLimit.freeItems + 5)
        let snap = vault(ids)
        XCTAssertEqual(LockedItems.waitingLive(snap, locked: []), [])
        for id in ids { XCTAssertTrue(LockedItems.mayUse(id, locked: [], isPro: false), id) }
        XCTAssertEqual(ItemLimit.usableCount(snap, locked: []), ids.count)
        XCTAssertEqual(ItemLimit.freePlaces(snap, isPro: false, locked: []), 0)
        XCTAssertFalse(ItemLimit.allows(.create, snapshot: snap, isPro: false, locked: []))
        XCTAssertTrue(ItemLimit.allows(.edit, snapshot: snap, isPro: false, locked: []))
        XCTAssertTrue(ItemLimit.allows(.autofill, snapshot: snap, isPro: false, locked: []))
        XCTAssertEqual(LockedItemsBox.shared.current, [], "the box starts empty")
    }

    /// The box the gates read: the list while Pro is unknown or off, nothing once Pro is known (L3).
    func test_box_is_empty_on_pro() {
        let box = LockedItemsBox.shared
        box.ids = ["w1"]
        XCTAssertEqual(box.current, ["w1"])
        XCTAssertTrue(box.isWaiting("w1"))
        XCTAssertFalse(box.isWaiting("u1"))
        box.isPro = true
        XCTAssertEqual(box.current, [])
        XCTAssertFalse(box.isWaiting("w1"))
        XCTAssertEqual(ItemLimit.usableCount(vault(["w1", "u1"])), 2, "the default list is the box's")
        box.isPro = false
        XCTAssertEqual(ItemLimit.usableCount(vault(["w1", "u1"])), 1)
    }

    /// Safari never offers or classifies a waiting login (the index is published without it).
    func test_safari_index_leaves_waiting_items_out() {
        let snap = vault(["u1", "w1"])
        let out = TravelSafariIndex.withoutWaiting(snap, locked: ["w1", "not-here"])
        XCTAssertEqual(Set(out.records.keys), ["u1"])
        XCTAssertEqual(TravelSafariIndex.withoutWaiting(snap, locked: []), snap)
    }

    /// Unlock prunes ids whose item is neither live nor in Recently deleted (I2); deleted waiting items stay listed,
    /// so restoring one brings it back waiting.
    func test_prune_keeps_live_and_recently_deleted() throws {
        var data = LocalData(lockedItems: LockedItemsList(ids: ["w1", "w2", "w3"]))
        let deleted = try LocalData.TrashRow(record: .object(["id": .string("w2"), "kind": .string("web")]), deletedAt: 1)
        data.trash = [deleted]
        XCTAssertTrue(data.pruneLockedItems(vault(["u1", "w1"])))
        XCTAssertEqual(data.lockedItems.ids, ["w1", "w2"])
        XCTAssertFalse(data.pruneLockedItems(vault(["u1", "w1"])), "nothing left to prune")
    }

    // MARK: AutoFill gate

    /// AutoFill passwords, one-time codes, passkeys and the identity publishers never offer a waiting item. The
    /// extensions pass the file's list explicitly (no Pro check: fail closed); the app reads the box, which is empty
    /// on Pro.
    func test_autofill_gate_omits_waiting_items() {
        let snap = vault(["u1", "w1", "w2"])
        let today = "2026-12-01"
        XCTAssertEqual(AutoFillGate.omitted(snap, travel: .off, today: today, locked: ["w1", "w2"]), ["w1", "w2"])
        XCTAssertEqual(AutoFillGate.omitted(snap, travel: .off, today: today, device: .computer, locked: ["w1", "w2"]),
                       ["w1", "w2"])
        XCTAssertEqual(AutoFillGate.codesOmitted(snap, travel: .off, today: today, locked: ["w1", "w2"]), ["w1", "w2"])

        let box = LockedItemsBox.shared
        box.ids = ["w1", "w2"]
        XCTAssertEqual(AutoFillGate.omitted(snap, travel: .off, today: today), ["w1", "w2"])
        XCTAssertEqual(AutoFillGate.omitted(snap, travel: .off, today: today, device: .computer), ["w1", "w2"])
        XCTAssertEqual(AutoFillGate.codesOmitted(snap, travel: .off, today: today), ["w1", "w2"])

        box.isPro = true
        XCTAssertEqual(AutoFillGate.omitted(snap, travel: .off, today: today), [])
        XCTAssertEqual(AutoFillGate.omitted(snap, travel: .off, today: today, device: .computer), [])
        XCTAssertEqual(AutoFillGate.codesOmitted(snap, travel: .off, today: today), [])
        XCTAssertEqual(AutoFillGate.omitted(snap, travel: .off, today: today, locked: box.current), [])
    }

    // MARK: settling the list (unlock and first-seen Pro, L3)

    /// A device's local data whose save can be made to fail.
    private final class LocalHost {
        var data: LocalData?
        var saves = 0
        var refuses = false
        init(_ data: LocalData?) { self.data = data }
        func commit(_ next: LocalData) throws {
            if refuses { throw LocalDataError.invalid("refused") }
            saves += 1
            data = next
        }
    }

    private func settle(_ host: LocalHost, isPro: Bool, snapshot: StoreSnapshot?, prune: Bool = true,
                        box: LockedItemsBox) -> WaitingListSettle.Change {
        WaitingListSettle.settle(isPro: isPro, prune: prune, box: box, load: { host.data }, snapshot: { snapshot },
                                 commit: { try host.commit($0) })
    }

    /// Unlock on the free plan prunes ids that are neither live nor in Recently deleted, and saves once.
    func test_settle_prunes_at_unlock_and_keeps_live_and_recently_deleted() throws {
        var data = LocalData(lockedItems: LockedItemsList(ids: ["w1", "w2", "gone"]))
        data.trash = [try LocalData.TrashRow(record: .object(["id": .string("w2"), "kind": .string("web")]), deletedAt: 1)]
        let host = LocalHost(data)
        let box = LockedItemsBox()
        XCTAssertEqual(settle(host, isPro: false, snapshot: vault(["u1", "w1"]), box: box), .pruned)
        XCTAssertEqual(host.data?.lockedItems.ids, ["w1", "w2"])
        XCTAssertEqual(host.saves, 1)
        XCTAssertFalse(box.isPro)
        XCTAssertEqual(settle(host, isPro: false, snapshot: vault(["u1", "w1"]), box: box), .unchanged, "nothing left to prune")
        XCTAssertEqual(host.saves, 1)
        // Without a snapshot, or when only clearing on Pro (the Mac window), nothing is pruned.
        let other = LocalHost(LocalData(lockedItems: LockedItemsList(ids: ["gone"])))
        XCTAssertEqual(settle(other, isPro: false, snapshot: nil, box: box), .unchanged)
        XCTAssertEqual(settle(other, isPro: false, snapshot: vault(["u1"]), prune: false, box: box), .unchanged)
        XCTAssertEqual(other.data?.lockedItems.ids, ["gone"])
        XCTAssertEqual(other.saves, 0)
        // The Mac unlock uses the pure step (Pro is not known there yet).
        var mac = LocalData(lockedItems: LockedItemsList(ids: ["w1", "gone"]))
        XCTAssertEqual(WaitingListSettle.change(&mac, isPro: false, snapshot: { self.vault(["w1"]) }), .pruned)
        XCTAssertEqual(mac.lockedItems.ids, ["w1"])
    }

    /// The first time Pro is seen the list is deleted and saved; Pro lost afterwards locks nothing again.
    func test_settle_clears_on_first_seen_pro_and_nothing_locks_after_pro_is_lost() {
        let host = LocalHost(LocalData(lockedItems: LockedItemsList(ids: ["w1", "w2"])))
        let box = LockedItemsBox()
        box.ids = ["w1", "w2"]
        XCTAssertEqual(settle(host, isPro: true, snapshot: vault(["u1", "w1", "w2"]), prune: false, box: box), .cleared)
        XCTAssertTrue(box.isPro)
        XCTAssertEqual(box.current, [])
        XCTAssertEqual(host.data?.lockedItems, LockedItemsList())
        XCTAssertEqual(host.saves, 1)
        // The app's commit hook sets the box from the saved data (PhoneLocalData, MacLockModel).
        box.ids = host.data?.lockedItems.idSet ?? []

        // Refund, expiry or a removed licence: the list stays empty, every item stays usable.
        XCTAssertEqual(settle(host, isPro: false, snapshot: vault(["u1", "w1", "w2"]), box: box), .unchanged)
        XCTAssertFalse(box.isPro)
        XCTAssertEqual(box.current, [])
        XCTAssertEqual(host.data?.lockedItems, LockedItemsList())
        XCTAssertEqual(host.saves, 1)
        XCTAssertTrue(LockedItems.mayUse("w1", locked: box.current, isPro: false))
    }

    /// A save that fails keeps the stored list as it was (the gates still unlock through the box on Pro); the next
    /// unlock tries again and deletes it.
    func test_settle_save_failure_keeps_the_list_and_retries_at_next_unlock() {
        let host = LocalHost(LocalData(lockedItems: LockedItemsList(ids: ["w1"])))
        host.refuses = true
        let box = LockedItemsBox()
        box.ids = ["w1"]
        XCTAssertEqual(settle(host, isPro: true, snapshot: vault(["u1", "w1"]), box: box), .unchanged)
        XCTAssertEqual(host.data?.lockedItems.ids, ["w1"])
        XCTAssertEqual(box.current, [], "Pro is known: nothing waits even before the list is deleted")

        host.refuses = false
        XCTAssertEqual(settle(host, isPro: true, snapshot: vault(["u1", "w1"]), box: box), .cleared)
        XCTAssertEqual(host.data?.lockedItems, LockedItemsList())
        XCTAssertEqual(host.saves, 1)
    }

    /// A locked vault (no local data) settles nothing.
    func test_settle_without_local_data_does_nothing() {
        let host = LocalHost(nil)
        let box = LockedItemsBox()
        XCTAssertEqual(settle(host, isPro: true, snapshot: vault(["u1"]), box: box), .unchanged)
        XCTAssertTrue(box.isPro)
        XCTAssertEqual(host.saves, 0)
    }
}
