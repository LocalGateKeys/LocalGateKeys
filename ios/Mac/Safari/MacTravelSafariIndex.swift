import Foundation
import LGKCore
import AppSharedMac

/// The Safari index of this Mac without the items travel mode hides (feature pack §2.3, `SafariIndex.fingerprints`):
/// the records `TravelModeBox.shared.current` hides are left out before `base` writes `index.json` and the site
/// list, so the Safari extension never sees them. The base publisher is unchanged; `MacLockModel` republishes
/// when travel mode changes.
final class MacTravelSafariIndex: SafariIndexPublishing, @unchecked Sendable {
    let base: any SafariIndexPublishing
    let travel: @Sendable () -> TravelMode
    /// Items waiting for Pro (contract 2026-12-01 L4): left out too.
    let locked: @Sendable () -> Set<String>

    init(base: any SafariIndexPublishing, travel: @escaping @Sendable () -> TravelMode = { TravelModeBox.shared.current },
         locked: @escaping @Sendable () -> Set<String> = { LockedItemsBox.shared.current }) {
        self.base = base
        self.travel = travel
        self.locked = locked
    }

    func publish(_ snapshot: StoreSnapshot) {
        publish(snapshot, whole: snapshot)
    }

    /// The free-plan marker still counts the hidden items (`whole`, scan 2026-11-19 L1).
    func publish(_ visible: StoreSnapshot, whole: StoreSnapshot) {
        base.publish(TravelSafariIndex.withoutWaiting(Self.filtered(visible, travel: travel()), locked: locked()), whole: whole)
    }

    /// `snapshot` without the live records `travel` hides (unchanged when travel mode is off).
    static func filtered(_ snapshot: StoreSnapshot, travel: TravelMode) -> StoreSnapshot {
        let hidden = travel.hiddenIDs(in: snapshot)
        guard !hidden.isEmpty else { return snapshot }
        var out = snapshot
        for id in hidden { out.records[id] = nil }
        return out
    }
}
