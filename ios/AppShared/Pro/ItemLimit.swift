import Foundation
@_exported import LGKCore

/// Desktop licence public keys (`licensing.LICENSE_KEYS`, key id -> raw Ed25519 key). The desktop ships this
/// keys; keep both in step (checked by `test_license_keys_match_desktop`).
public enum LicenseKeys {
    public static let production: [String: [UInt8]] = [
        "9f76e21ed03c0482": [0xF8, 0x7E, 0x9C, 0xEA, 0x9C, 0x40, 0xFD, 0x00, 0x13, 0x5D, 0x76, 0x35, 0x44, 0xF1, 0x84, 0x71,
                             0x7F, 0x39, 0x1E, 0x94, 0x57, 0x5C, 0xA6, 0x0B, 0xFD, 0x7A, 0xF3, 0x93, 0x06, 0xB6, 0x3A, 0x06],
    ]
}

/// The free plan's item limit (spec "Item limit and in-app purchase"). Shared with the AutoFill extension,
/// which checks it before creating a passkey.
public enum ItemLimit {
    public static let freeItems = 7

    public enum Action: Sendable { case create, restore, edit, delete, autofill }

    /// Live synced items: logins and typed items; tombstones, licence states, the emergency access plan
    /// (`heir:plan`, no `kind`: it was counted before contract 2026-12-01), collection states (`itemRecords`) and
    /// kinds that never sync excluded.
    public static func liveIDs(_ snapshot: StoreSnapshot) -> Set<String> {
        var out = Set<String>()
        for (id, wrapper) in snapshot.itemRecords where snapshot.meta[id]?.deleted != true {
            guard case .object(let w) = wrapper, case .string(let ns)? = w["ns"], ns != Namespace.license.rawValue,
                  ns != Namespace.heir.rawValue,
                  case .object(let r)? = w["record"], r["kind"] != .string("document") else { continue }
            out.insert(id)
        }
        return out
    }

    public static func liveCount(_ snapshot: StoreSnapshot) -> Int { liveIDs(snapshot).count }

    /// Live items that are not waiting for Pro (contract 2026-12-01 L2: waiting items do not count toward the limit).
    public static func usableCount(_ snapshot: StoreSnapshot, locked: Set<String> = LockedItemsBox.shared.current) -> Int {
        LockedItems.usable(live: liveIDs(snapshot), locked: locked)
    }

    /// Only creating or restoring needs a free slot or Pro; nothing that exists is ever blocked. `locked`: the ids
    /// waiting for Pro (`LockedItems.mayAdd`); by default the vault open now.
    public static func allows(_ action: Action, snapshot: StoreSnapshot, isPro: Bool,
                              locked: Set<String> = LockedItemsBox.shared.current) -> Bool {
        switch action {
        case .create, .restore: isPro || usableCount(snapshot, locked: locked) < freeItems
        case .edit, .delete, .autofill: true
        }
    }

    /// Restoring `id` from Recently deleted: a waiting item always comes back (it takes no free place and comes back
    /// waiting); any other item needs a free place or Pro, as before.
    public static func allowsRestore(of id: String, snapshot: StoreSnapshot, isPro: Bool,
                                     locked: Set<String> = LockedItemsBox.shared.current) -> Bool {
        locked.contains(id) || allows(.restore, snapshot: snapshot, isPro: isPro, locked: locked)
    }

    /// Free places left on the free plan (contract 2026-12-01: usable items only); nil on Pro.
    public static func freePlaces(_ snapshot: StoreSnapshot, isPro: Bool,
                                  locked: Set<String> = LockedItemsBox.shared.current) -> Int? {
        isPro ? nil : max(0, freeItems - usableCount(snapshot, locked: locked))
    }

    /// The stored licence state that verifies with LGKCore `License` under `keys` and was issued last (ties: the
    /// greater licence id), so a licence just installed over an older one is the one shown.
    public static func validLicense(in snapshot: StoreSnapshot, keys: [String: [UInt8]]) -> LicenseInfo? {
        guard !keys.isEmpty else { return nil }
        var best: LicenseInfo?
        for (id, wrapper) in snapshot.records where id.hasPrefix(License.idPrefix) {
            guard case .object(let w) = wrapper, w["ns"] == .string(Namespace.license.rawValue), let bundle = w["record"],
                  let info = try? License.verify(bundle: bundle, keys: keys),
                  Scalars.equal(License.stateID(licenseID: info.licenseID), id) else { continue }
            if let b = best, (b.issuedAt, b.licenseID) >= (info.issuedAt, info.licenseID) { continue }
            best = info
        }
        return best
    }

    /// UX audit 2026-11-18 #22: Settings › Pro status and the vault's notice when one free item is left.
    public static func freeUsedText(_ used: Int) -> String {
        let shown = min(used, freeItems), limit = freeItems
        return String(localized: "itemLimit.freeUsed", defaultValue: "Free · \(shown) of \(limit) items used")
    }
    public static let oneLeftText = String(localized: "itemLimit.oneLeft", defaultValue: "1 free item left. Pro removes the limit.")
}

/// Pro-only features (desktop `licensing.Feature`). On the phone only two-factor codes need a check here:
/// attachments are not created on the phone, and sync needs Pro on the PC (a free PC never syncs), which is
/// also how the phone receives a desktop licence.
public enum ProFeatures {
    public static let totpMessage = String(localized: "Adding or changing 2FA codes needs LocalGateKeys Pro. Codes you already saved keep working.")

    /// Whether saving `new` over `old` needs Pro: adding or changing a code does; keeping or removing one never does.
    public static func totpChangeNeedsPro(new: JSONValue?, old: JSONValue?) -> Bool {
        guard let new, new != .null else { return false }
        return new != old
    }
}
