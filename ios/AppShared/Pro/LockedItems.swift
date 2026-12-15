import Foundation
@_exported import LGKCore

/// Items waiting for Pro (contract 2026-12-01 "free-import-locked-items", L2): the pure rules, ported from the
/// contract's pseudocode and pinned by `tests/vectors/locked_items/gate.json` (Python `locked_items.py`, Kotlin
/// `LockedItems.kt`). An item is waiting only when its id is in this device's list (`LocalData.lockedItems`); the
/// state is never derived from a count, so an item the user already has is never made waiting.
///
/// `live`: the ids `ItemLimit.liveIDs` counts. `locked`: the list (only its ids in `live` count). `offset`: items in
/// the user's other vaults (Windows only; 0 here).
public enum LockedItems {
    /// Where an arriving row goes (`placeArrivals`).
    public enum Place: String, Sendable, Equatable { case usable, locked }

    /// `|live \ locked| + offset`.
    public static func usable(live: Set<String>, locked: Set<String>, offset: Int = 0) -> Int {
        live.subtracting(locked).count + offset
    }

    /// May this item's secrets be shown, copied, filled or edited?
    public static func mayUse(_ id: String, locked: Set<String>, isPro: Bool) -> Bool {
        isPro || !locked.contains(id)
    }

    /// May `n` new usable items be added (the create and restore gates)? Waiting items do not count toward the limit.
    public static func mayAdd(_ n: Int, live: Set<String>, locked: Set<String>, isPro: Bool, offset: Int = 0) -> Bool {
        isPro || usable(live: live, locked: locked, offset: offset) + n <= ItemLimit.freeItems
    }

    /// May the waiting item `id` take a free place ("Use this item")? Never on Pro (everything is usable there).
    public static func mayUnlockIntoFreePlace(_ id: String, live: Set<String>, locked: Set<String>, isPro: Bool,
                                              offset: Int = 0) -> Bool {
        !isPro && locked.contains(id) && live.contains(id) && usable(live: live, locked: locked, offset: offset) < ItemLimit.freeItems
    }

    /// Walks the arriving rows in order: a row whose cost fits the free places left is usable and takes them,
    /// otherwise the whole row is waiting. Greedy: it does not stop at the first row that does not fit.
    public static func placeArrivals(costs: [Int], usable: Int, isPro: Bool) -> [Place] {
        if isPro { return costs.map { _ in Place.usable } }
        var remaining = max(0, ItemLimit.freeItems - usable)
        var out: [Place] = []
        out.reserveCapacity(costs.count)
        for cost in costs {
            if cost <= remaining {
                remaining -= cost
                out.append(.usable)
            } else {
                out.append(.locked)
            }
        }
        return out
    }

    // MARK: on a store snapshot

    /// The usable count of `snapshot` (live items not in `locked`).
    public static func usable(_ snapshot: StoreSnapshot, locked: Set<String>) -> Int {
        usable(live: ItemLimit.liveIDs(snapshot), locked: locked)
    }

    /// The waiting ids that are live in `snapshot` (the count the vault list and the security page show).
    public static func waitingLive(_ snapshot: StoreSnapshot, locked: Set<String>) -> Set<String> {
        guard !locked.isEmpty else { return [] }
        return ItemLimit.liveIDs(snapshot).intersection(locked)
    }
}

/// The ids waiting for Pro in the vault open now, readable from any thread (the AutoFill identity publisher, the
/// Mac's broker and agents run off the main actor). The app sets `ids` whenever its local data opens or is saved,
/// and `isPro` whenever Pro changes; `current` is empty once the app knows Pro (L3), so every gate unlocks at once
/// even before the list is deleted. Extensions never set `isPro` (they do not decide Pro): they read the list from
/// the local data file and treat every listed id as waiting.
public final class LockedItemsBox: @unchecked Sendable {
    public static let shared = LockedItemsBox()
    private let lock = NSLock()
    private var storedIDs: Set<String> = []
    private var storedPro = false
    public init() {}

    /// The list as last read or written (whatever Pro says).
    public var ids: Set<String> {
        get { lock.withLock { storedIDs } }
        set { lock.withLock { storedIDs = newValue } }
    }

    /// Whether the app knows Pro now.
    public var isPro: Bool {
        get { lock.withLock { storedPro } }
        set { lock.withLock { storedPro = newValue } }
    }

    /// The ids every gate treats as waiting: the list, or none on Pro.
    public var current: Set<String> {
        lock.withLock { storedPro ? Set<String>() : storedIDs }
    }

    /// Whether `id` is waiting now.
    public func isWaiting(_ id: String) -> Bool {
        lock.withLock { !storedPro && storedIDs.contains(id) }
    }
}

/// The waiting list at unlock and whenever Pro changes (contract 2026-12-01 L3 and I2), shared by the iPhone and iPad
/// (`RootTabs`), the Mac window (`MainWindow`) and the Mac unlock (`MacLockModel`):
/// - once Pro is seen the list is deleted (one write) and never rebuilt, so a refund, an expired licence or Pro lost
///   later locks nothing again;
/// - without Pro, ids whose item is neither live nor in Recently deleted are pruned (I2);
/// - a failed save changes nothing: the stored list stays as it was and the next unlock or Pro change tries again.
public enum WaitingListSettle {
    public enum Change: Equatable, Sendable { case unchanged, pruned, cleared }

    /// The pure step on `data`: `.cleared` on Pro, `.pruned` when `snapshot` (asked only then) drops ids, else `.unchanged`
    /// with `data` untouched. A `snapshot` of nil prunes nothing.
    public static func change(_ data: inout LocalData, isPro: Bool, snapshot: () -> StoreSnapshot?) -> Change {
        guard !data.lockedItems.isEmpty else { return .unchanged }
        if isPro {
            data.lockedItems = LockedItemsList()
            return .cleared
        }
        guard let snap = snapshot(), data.pruneLockedItems(snap) else { return .unchanged }
        return .pruned
    }

    /// Tells `box` whether Pro is known, then settles the open vault's list and saves it through `commit`. `prune`
    /// false only clears on Pro (the Mac window: the Mac prunes at unlock). Returns what was saved; `.unchanged` when
    /// nothing needed saving, the vault is locked (`load` gives nil) or the save failed.
    @discardableResult
    public static func settle(isPro: Bool, prune: Bool = true, box: LockedItemsBox = .shared,
                              load: () -> LocalData?, snapshot: () -> StoreSnapshot?,
                              commit: (LocalData) throws -> Void) -> Change {
        box.isPro = isPro
        guard var data = load() else { return .unchanged }
        let made = change(&data, isPro: isPro, snapshot: { prune ? snapshot() : nil })
        guard made != .unchanged else { return .unchanged }
        do {
            try commit(data)
        } catch {
            return .unchanged
        }
        return made
    }
}
