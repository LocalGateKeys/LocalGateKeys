import Foundation
#if os(macOS)
import AppSharedMac
#else
import AppShared
#endif

/// Items waiting for Pro (contract 2026-12-01 "free-import-locked-items"), shared by the iPhone, iPad and Mac: the
/// wording (L8) and "Use this item" (L2). The rules are `LockedItems`; which ids wait is `LockedItemsBox`.
enum WaitingItems {
    // MARK: wording (L8)

    /// The badge and the accessibility label of the lock icon.
    static var badge: String { String(localized: "locked.badge", defaultValue: "Pro required") }

    /// A waiting row's one VoiceOver element: "<title>, Pro required" (the title is not a secret).
    static func rowAccessibilityLabel(title: String, badge: String = WaitingItems.badge) -> String {
        title.isEmpty ? badge : "\(title), \(badge)"
    }

    /// The line at the top of the vault list.
    static func waitingLine(_ count: Int) -> String {
        if count == 1 {
            return String(localized: "locked.waitingLine.one", defaultValue: "1 item is waiting. Get Pro to use it.")
        }
        return String(localized: "locked.waitingLine.other", defaultValue: "\(count) items are waiting. Get Pro to use them.")
    }

    static var detailBanner: String {
        String(localized: "locked.detailBanner",
               defaultValue: "This item is in your vault and waits for Pro. With Pro you can see, copy and fill it. You can delete or export it at any time.")
    }

    static var useThisItem: String { String(localized: "locked.useThisItem", defaultValue: "Use this item") }

    static func useThisItemDone(_ name: String) -> String {
        String(localized: "locked.useThisItemDone", defaultValue: "\(name) is ready to use.")
    }

    static var noFreePlace: String {
        let limit = ItemLimit.freeItems
        return String(localized: "locked.noFreePlace",
                      defaultValue: "All \(limit) free places are in use. Delete an item you use to free a place, or get Pro to use everything.")
    }

    static var itemWaits: String { String(localized: "locked.itemWaits", defaultValue: "This item waits for LocalGateKeys Pro.") }

    /// The security check's line.
    static func notChecked(_ count: Int) -> String {
        if count == 1 {
            return String(localized: "locked.notChecked.one", defaultValue: "1 item waiting for Pro is not checked.")
        }
        return String(localized: "locked.notChecked.other", defaultValue: "\(count) items waiting for Pro are not checked.")
    }

    /// The free places line under "Use this item" (the review's existing wording).
    static func freePlacesLine(_ count: Int) -> String {
        String(localized: "\(count) free slots left on the free plan")
    }

    /// The upgrade action (the existing wording).
    static var getPro: String { String(localized: "Upgrade to Pro") }

    // MARK: state

    /// The ids waiting now that are live in `snapshot` (none on Pro).
    static func waiting(in snapshot: StoreSnapshot, locked: Set<String> = LockedItemsBox.shared.current) -> Set<String> {
        LockedItems.waitingLive(snapshot, locked: locked)
    }

    /// Whether the detail of a waiting item offers "Export" (L4 "Export this item"): the kinds a CXF file holds
    /// (`VaultExporter.cxfChoices`: logins, notes, passkeys). Every other kind leaves in the encrypted backup.
    static func exportsAsCXF(kind: String) -> Bool {
        ["web", "desktop", "note", "passkey"].contains(kind)
    }

    /// Whether the waiting item `id` may take a free place now.
    static func mayUse(_ id: String, snapshot: StoreSnapshot, isPro: Bool,
                       locked: Set<String> = LockedItemsBox.shared.ids) -> Bool {
        LockedItems.mayUnlockIntoFreePlace(id, live: ItemLimit.liveIDs(snapshot), locked: locked, isPro: isPro)
    }

    /// Free places left on the free plan (waiting items do not count); nil on Pro.
    static func freePlaces(_ snapshot: StoreSnapshot, isPro: Bool) -> Int? {
        ItemLimit.freePlaces(snapshot, isPro: isPro)
    }

    // MARK: Use this item (L2)

    enum UseResult: Equatable, Sendable {
        case used
        /// No free place (or Pro, where nothing waits): nothing changed.
        case noFreePlace
        /// The vault or the local data could not be saved: the item still waits.
        case failed
    }

    /// Makes the waiting item `id` usable when a free place exists, exactly as importing it into that place would:
    /// a login's two-factor key becomes the hidden field "Two-factor key (needs Pro)" in a store commit first, and
    /// only then the id leaves the list. A crash between the two leaves the item waiting (never usable by mistake).
    @MainActor
    static func use(_ id: String, store: any ItemStore, isPro: Bool, localData: () -> LocalData?,
                    commitLocal: (LocalData) throws -> Void, now: Int64) -> UseResult {
        guard let before = localData(), let snap = try? store.load() else { return .failed }
        guard LockedItems.mayUnlockIntoFreePlace(id, live: ItemLimit.liveIDs(snap), locked: before.lockedItems.idSet,
                                                 isPro: isPro) else { return .noFreePlace }
        if case .object(let w)? = snap.records[id], w["ns"] == .string(Namespace.entry.rawValue),
           case .object(let record)? = w["record"], let moved = PhoneBackup.movingTOTPToField(record) {
            var next = moved
            next["updated_at"] = .int(now)
            var planned = snap
            guard ImportReviewModel.put(next, ns: .entry, into: &planned) != nil else { return .failed }
            do {
                try store.commit(StoreChange(baseRevision: planned.revision, records: planned.records, meta: planned.meta,
                                             sync: planned.sync))
            } catch {
                return .failed
            }
        }
        guard var data = localData() else { return .failed }
        data.lockedItems = data.lockedItems.removing([id])
        do { try commitLocal(data) } catch { return .failed }
        return .used
    }
}
