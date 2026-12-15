import Foundation

/// The lock that governs a record's 2FA secret (contract `docs/superpowers/specs/2026-12-02-totp-lock.md` section 8).
public enum TOTPGovernor: Hashable, Sendable {
    /// Not a shared record: the personal lock (when on), else plain.
    case personal
    /// A shared record whose shared collections have no share lock: stays plain (`shared_plain`).
    case sharedPlain
    /// The share lock of this collection.
    case share(String)
}

/// Who governs what in a snapshot (contract 8), computed once per read.
///
/// - A **shared record** is what the share sync sends to other people: a live typed item (namespace `item`, not a
///   web login, not a document) whose collections include a shared one (`ShareView.isShared`, Python
///   `vault_bridge_view._shared_records`). Web logins are always personal.
/// - The current share lock of a shared collection C (identical on every device, `TOTPShareLocks.currentLock`) comes
///   only from the live typed items whose shared collections are exactly {C}, never from this device's pref when they
///   hold a sealed dict; a dict sealed under the current personal key_id does not count.
/// - A shared record is governed by the lowest id (Unicode scalar order) among its own shared collections that has a
///   current share lock; none: it stays plain.
public struct TOTPGovernance: Equatable, Sendable {
    /// Collections that sync to other people (`TOTPLock.sharedCollectionIDs`).
    public var shared: Set<String> = []
    /// The personal lock's status over every live personal record (`sharedPlain` filled in).
    public var personal = TOTPLockStatus(enabled: false, lock: nil, mixed: false, sealedCount: 0, plainCount: 0)
    /// Live shared records (never touched by the personal lock).
    public var sharedRecords: Set<String> = []
    /// Item id -> the shared collection whose share lock governs it.
    public var governing: [String: String] = [:]
    /// Shared collection -> its share lock status (from the records it would govern, or the owner's pref).
    public var shares: [String: TOTPLockStatus] = [:]
    /// Live shared records with a plain 2FA secret that no share lock governs (desktop `shared_plain`).
    public var sharedPlain = 0
    /// Live shared records whose 2FA secret is sealed under a share lock (desktop `shared_locked`).
    public var sharedLocked = 0

    public init() {}

    /// The current share lock of `collectionID`, nil when it has none.
    public func lock(of collectionID: String) -> TOTPLockRecord? {
        guard let state = shares[collectionID], state.enabled else { return nil }
        return state.lock
    }

    /// The lock a governor stores new secrets under; nil means plain.
    public func lock(for governor: TOTPGovernor) -> TOTPLockRecord? {
        switch governor {
        case .personal: return personal.enabled ? personal.lock : nil
        case .sharedPlain: return nil
        case .share(let c): return lock(of: c)
        }
    }

    /// The governor of a live store record.
    public func governor(ofItem itemID: String) -> TOTPGovernor {
        guard sharedRecords.contains(itemID) else { return .personal }
        return governing[itemID].map { .share($0) } ?? .sharedPlain
    }

    /// The governor of a record of `ns` / `kind` in `collections` (a save or a move, before it is stored).
    /// `ignoringLockOf`: that collection still counts as shared but its share lock as off (turning it off).
    public func governor(ns: String?, kind: String?, collections: [String], ignoringLockOf ignored: String? = nil) -> TOTPGovernor {
        guard ns == nil || ns == Namespace.item.rawValue, TOTPShareLocks.isShareableKind(kind) else { return .personal }
        let cids = collections.filter { shared.contains($0) }
        guard !cids.isEmpty else { return .personal }
        let locked = cids.filter { $0 != ignored && lock(of: $0) != nil }.sorted(by: scalarOrder)
        return locked.first.map { .share($0) } ?? .sharedPlain
    }

    /// The governor of the record `itemID` as stored in `records` (a change before it is committed: a save or a
    /// move), with the share locks of this governance.
    public func governor(of itemID: String, in records: [String: JSONValue]) -> TOTPGovernor {
        guard case .object(let w)? = records[itemID], case .object(let r)? = w["record"] else { return .personal }
        return governor(ns: TOTPShareLocks.text(w["ns"]), kind: TOTPShareLocks.text(r["kind"]),
                        collections: CollectionCatalog.memberships(of: itemID, records: records))
    }

    /// The governor of a local copy (Recently deleted, item history, the Mac's desktop profile) by its own `kind`
    /// and `collection_ids`.
    public func governor(ofCopy record: [String: JSONValue]) -> TOTPGovernor {
        governor(ns: nil, kind: TOTPShareLocks.text(record["kind"]), collections: TOTPShareLocks.collectionIDs(of: record))
    }

    /// Whether a record of `kind` in `collections` would be governed by `collectionID` once that collection's share
    /// lock is on (share turn on): it is a shared record in `collectionID` and no lower collection of it has a lock.
    public func wouldGovern(_ collectionID: String, ns: String?, kind: String?, collections: [String]) -> Bool {
        guard ns == nil || ns == Namespace.item.rawValue, TOTPShareLocks.isShareableKind(kind),
              shared.contains(collectionID), collections.contains(collectionID) else { return false }
        return !collections.contains { $0 != collectionID && shared.contains($0) && lock(of: $0) != nil
                                       && scalarOrder($0, collectionID) }
    }

    /// `wouldGovern` for the live record `itemID` of `records`.
    public func wouldGovern(_ collectionID: String, itemID: String, in records: [String: JSONValue]) -> Bool {
        guard case .object(let w)? = records[itemID], case .object(let r)? = w["record"] else { return false }
        return wouldGovern(collectionID, ns: TOTPShareLocks.text(w["ns"]), kind: TOTPShareLocks.text(r["kind"]),
                           collections: CollectionCatalog.memberships(of: itemID, records: records))
    }

    /// Contract 8 "One shared collection per locked code": a typed item (`ns` / `kind`) in `collections` is in two or
    /// more shared collections, one of which has a current share lock.
    public func isMultiLocked(ns: String?, kind: String?, collections: [String]) -> Bool {
        guard ns == nil || ns == Namespace.item.rawValue, TOTPShareLocks.isShareableKind(kind) else { return false }
        let cids = Set(collections).intersection(shared)
        return cids.count > 1 && cids.contains { lock(of: $0) != nil }
    }

    /// `isMultiLocked` for the record `itemID` as stored in `records`.
    public func isMultiLocked(_ itemID: String, in records: [String: JSONValue]) -> Bool {
        guard case .object(let w)? = records[itemID], case .object(let r)? = w["record"] else { return false }
        return isMultiLocked(ns: TOTPShareLocks.text(w["ns"]), kind: TOTPShareLocks.text(r["kind"]),
                             collections: CollectionCatalog.memberships(of: itemID, records: records))
    }

    /// Turning the share lock of `collectionID` on is refused (contract 8, `shareMulti`): a live typed item with a 2FA
    /// secret in it is also in another shared collection.
    public func blocksTurningOn(_ collectionID: String, in snapshot: StoreSnapshot) -> Bool {
        for id in sharedRecords {
            guard let wrapper = snapshot.records[id], TOTPLock.allTOTP(in: wrapper).contains(where: { TOTPLock.hasTOTP($0) })
            else { continue }
            let cids = Set(CollectionCatalog.memberships(of: id, records: snapshot.records)).intersection(shared)
            if cids.contains(collectionID) && cids.count > 1 { return true }
        }
        return false
    }

    /// The shared collection whose current share lock has `keyID` (the lowest id), nil for none.
    public func collection(forKeyID keyID: String) -> String? {
        shares.keys.sorted(by: scalarOrder).first { lock(of: $0)?.keyID == keyID }
    }

    /// Local copies a personal rewrite touches: every record-like object governed by the personal lock.
    public func personalScope() -> TOTPMapScope {
        let me = self
        return TOTPMapScope(mapsUndecided: true) { o in
            guard TOTPShareLocks.isRecordLike(o) else { return .look }
            return me.governor(ofCopy: o) == .personal ? .map : .keep
        }
    }

    /// Local copies a share rewrite of `collectionID` touches: those it governs now, or (`turningOn`) would govern.
    public func shareScope(_ collectionID: String, turningOn: Bool = false) -> TOTPMapScope {
        let me = self
        return TOTPMapScope(mapsUndecided: false) { o in
            guard TOTPShareLocks.isRecordLike(o) else { return .look }
            if turningOn {
                return me.wouldGovern(collectionID, ns: nil, kind: TOTPShareLocks.text(o["kind"]),
                                      collections: TOTPShareLocks.collectionIDs(of: o)) ? .map : .keep
            }
            return me.governor(ofCopy: o) == .share(collectionID) ? .map : .keep
        }
    }
}

public enum TOTPShareLocks {
    /// Kinds the share sync never sends (`ShareView.entryKinds` and `unsharedKinds`).
    static let unsharedKinds: Set<String> = ShareView.entryKinds.union(ShareView.unsharedKinds)

    /// A typed item that a share can carry (not a web or desktop login, not a document). No kind: not shareable.
    public static func isShareableKind(_ kind: String?) -> Bool {
        guard let kind else { return false }
        return !unsharedKinds.contains(kind)
    }

    static func text(_ v: JSONValue?) -> String? {
        if case .string(let s)? = v { return s }
        return nil
    }

    /// A record (or a copy of one): an object with a `kind` text or `collection_ids`.
    public static func isRecordLike(_ o: [String: JSONValue]) -> Bool {
        if case .string? = o["kind"] { return true }
        return o["collection_ids"] != nil
    }

    /// The `collection_ids` texts of a record.
    static func collectionIDs(of record: [String: JSONValue]) -> [String] {
        guard case .array(let ids)? = record["collection_ids"] else { return [] }
        return ids.compactMap { if case .string(let s) = $0 { return s }; return nil }
    }

    /// The governance of `snapshot` (contract 8). `personalPref`: this device's personal lock pref; `sharePrefs`: this
    /// device's share lock prefs by collection (the owner's; members have none). `notShared`: collections read as no
    /// longer shared (a stop being prepared); `ignoringKeyID`: dicts sealed under it count for no lock (that stopped
    /// share's own key).
    public static func governance(_ snapshot: StoreSnapshot, personalPref: TOTPLockRecord?,
                                  sharePrefs: [String: TOTPLockRecord], notShared: Set<String> = [],
                                  ignoringKeyID: String? = nil) -> TOTPGovernance {
        var g = TOTPGovernance()
        g.shared = TOTPLock.sharedCollectionIDs(in: snapshot).subtracting(notShared)
        func ignored(_ t: [String: JSONValue]) -> Bool {
            guard let ignoringKeyID, case .string(let s)? = t["sealed"] else { return false }
            return TOTPLock.keyID(ofSealed: s) == ignoringKeyID
        }
        var personalDicts: [[String: JSONValue]] = []
        var dicts: [String: [[String: JSONValue]]] = [:]
        // Item id -> its shared collections (ascending), and collection -> the dicts of its exclusive items.
        var sharedOf: [String: [String]] = [:]
        var exclusive: [String: [[String: JSONValue]]] = [:]
        for (id, wrapper) in snapshot.itemRecords where snapshot.meta[id]?.deleted != true {
            guard case .object(let w) = wrapper, case .object(let r)? = w["record"] else { continue }
            let found = TOTPLock.allTOTP(in: .object(r))
            var cids: [String] = []
            if !g.shared.isEmpty, w["ns"] == .string(Namespace.item.rawValue), isShareableKind(text(r["kind"])) {
                cids = Set(CollectionCatalog.memberships(of: id, records: snapshot.records).filter { g.shared.contains($0) })
                    .sorted(by: scalarOrder)
            }
            if cids.isEmpty {
                personalDicts.append(contentsOf: found.filter { !ignored($0) })
                continue
            }
            g.sharedRecords.insert(id)
            dicts[id] = found
            sharedOf[id] = cids
            if cids.count == 1 { exclusive[cids[0], default: []].append(contentsOf: found) }
        }
        g.personal = TOTPLock.status(live: personalDicts, pref: personalPref)
        var ignoring = Set<String>()
        // This device's current personal key_id (contract 8): from live sealed dicts or the personal pref, whether the
        // personal lock is on or off, unlocked or not.
        if let k = g.personal.lock?.keyID ?? personalPref?.keyID { ignoring.insert(k) }
        if let ignoringKeyID { ignoring.insert(ignoringKeyID) }
        var current: [String: TOTPLockRecord] = [:]
        for c in g.shared {
            if let lock = currentLock(exclusive: exclusive[c] ?? [], pref: sharePrefs[c], ignoring: ignoring) { current[c] = lock }
        }
        for (id, cids) in sharedOf {
            if let c = cids.first(where: { current[$0] != nil }) { g.governing[id] = c }
        }
        // Each shared collection's status: its current lock, counting the secrets of its items no other one governs.
        var counted: [String: [[String: JSONValue]]] = [:]
        for (id, cids) in sharedOf {
            for c in cids where g.governing[id] == nil || g.governing[id] == c {
                counted[c, default: []].append(contentsOf: dicts[id] ?? [])
            }
        }
        for c in g.shared {
            let lock = current[c]
            let found = counted[c] ?? []
            var sealed = 0, plain = 0
            var keyIDs = Set<String>()
            for t in found {
                if TOTPLock.isSealed(t) {
                    sealed += 1
                    if case .string(let s)? = t["sealed"], let k = TOTPLock.keyID(ofSealed: s) { keyIDs.insert(k) }
                } else if TOTPLock.hasTOTP(t) {
                    plain += 1
                }
            }
            var state = TOTPLockStatus(enabled: lock != nil, lock: lock, mixed: (sealed > 0 && plain > 0) || keyIDs.count > 1,
                                       sealedCount: sealed, plainCount: plain)
            state.candidates = lock.map { [$0] } ?? []
            // A pref that is not the current lock is replaced by it, or dropped when there is none.
            state.prefIsStale = sharePrefs[c] != nil && sharePrefs[c] != lock
            g.shares[c] = state
        }
        for (id, found) in dicts {
            if g.governing[id] == nil {
                g.sharedPlain += found.filter { TOTPLock.hasTOTP($0) && !TOTPLock.isSealed($0) }.count
            } else {
                g.sharedLocked += found.filter { TOTPLock.isSealed($0) }.count
            }
        }
        g.personal.sharedPlain = g.sharedPlain
        return g
    }

    /// Contract 8 "Current share lock of a shared collection C": `exclusive` holds the `totp` dicts of the live typed
    /// items whose shared collections are exactly {C}; a dict sealed under a key_id in `ignoring` (this device's
    /// current personal key_id) does not count. The most common key_id (tie: the smaller), then its most common `lock`
    /// (tie: the one equal to `pref`, then the smallest `wrapped`); the pref never chooses the key_id. With none of
    /// them sealed: `pref` only while none of those items has any 2FA secret, else nil (turned off elsewhere).
    public static func currentLock(exclusive: [[String: JSONValue]], pref: TOTPLockRecord?,
                                   ignoring: Set<String>) -> TOTPLockRecord? {
        var perKey: [String: Int] = [:]
        var locks: [String: [(lock: TOTPLockRecord, count: Int)]] = [:]
        var anySealed = false, anySecret = false
        for t in exclusive {
            if TOTPLock.hasTOTP(t) { anySecret = true }
            guard TOTPLock.isSealed(t), case .string(let s)? = t["sealed"], let k = TOTPLock.keyID(ofSealed: s),
                  !ignoring.contains(k) else { continue }
            anySealed = true
            guard let l = TOTPLock.lockOf(t), l.keyID == k else { continue }
            perKey[k, default: 0] += 1
            if let i = locks[k]?.firstIndex(where: { $0.lock == l }) { locks[k]?[i].count += 1 }
            else { locks[k, default: []].append((lock: l, count: 1)) }
        }
        guard anySealed else { return anySecret ? nil : pref }
        guard let chosen = perKey.min(by: { $0.value != $1.value ? $0.value > $1.value : scalarOrder($0.key, $1.key) })?.key,
              let rows = locks[chosen] else { return nil }
        func wrappedText(_ l: TOTPLockRecord) -> String { Base64.encode(l.wrapped) }
        // a before b: more dicts; then the pref; then the smaller `wrapped` text.
        return rows.min(by: { a, b in
            if a.count != b.count { return a.count > b.count }
            if (a.lock == pref) != (b.lock == pref) { return a.lock == pref }
            return wrappedText(a.lock) < wrappedText(b.lock)
        })?.lock
    }

    /// Whether this device's person owns the share of `collectionID` (contract 8 "Only the owner"): a share group here
    /// with role owner, or the share link of another of this person's devices that owns it.
    public static func isOwner(_ collectionID: String, in snapshot: StoreSnapshot) -> Bool {
        if let all = try? ShareGroups.records(in: snapshot),
           all.values.contains(where: { ShareGroups.same($0.collectionID, collectionID) && $0.role == .owner }) {
            return true
        }
        guard let link = ShareGroups.storedLink(snapshot, collectionID) else { return false }
        return ShareGroups.same(link.role, "owner")
    }
}

extension TOTPLock {
    /// Contract 8 "Stop sharing (owner) / a collection stops being shared": the records of `after` (the snapshot once
    /// the share of `collectionID` ended, before it is committed) with every item sealed under that collection's
    /// share lock (as `before` had it) re-stored under the lock that governs it in `after`: another share lock, the
    /// personal lock when on, else plain. Each changed record is re-stamped. Throws `locked` when `keys` lacks the
    /// share key or the target's key (nothing is changed then). No share lock: `after.records` unchanged.
    /// `member`: a member leaving or forgetting a link, never refused for 2FA reasons. With the share key in `keys`
    /// each such secret is re-stored under its governing lock (plain when that lock's key is locked); without it the
    /// sealed `totp` dict is removed from this device's copy (the member could never read it without the password).
    public static func restoringAfterStop(before: StoreSnapshot, after: StoreSnapshot, collectionID: String,
                                          personalPref: TOTPLockRecord?, sharePrefs: [String: TOTPLockRecord],
                                          keys: TOTPLockKeys?, now: Int64,
                                          random: any RandomSource = SystemRandomSource(),
                                          member: Bool = false) throws -> [String: JSONValue] {
        let gb = TOTPShareLocks.governance(before, personalPref: personalPref, sharePrefs: sharePrefs)
        guard let shareKeyID = gb.lock(of: collectionID)?.keyID else { return after.records }
        func underShare(_ t: [String: JSONValue]) -> Bool {
            guard case .string(let s)? = t["sealed"] else { return false }
            return keyID(ofSealed: s) == shareKeyID
        }
        // The governance afterwards, without the ended lock's dicts (they would teach it to another collection).
        var affected: [String] = []
        var stripped = after
        for (id, wrapper) in after.itemRecords where after.meta[id]?.deleted != true {
            guard allTOTP(in: wrapper).contains(where: underShare) else { continue }
            affected.append(id)
            stripped.records[id] = try mapAll(wrapper) { underShare($0) ? nil : $0 }
        }
        guard !affected.isEmpty else { return after.records }
        var prefsAfter = sharePrefs
        prefsAfter[collectionID] = nil
        let ga = TOTPShareLocks.governance(stripped, personalPref: personalPref, sharePrefs: prefsAfter)
        var records = after.records
        for id in affected.sorted(by: scalarOrder) {
            guard let wrapper = after.records[id] else { continue }
            let target = ga.lock(for: ga.governor(ofItem: id))
            if let next = try rewrittenWrapper(wrapper, now: now, { t in
                guard underShare(t) else { return t }
                guard member else { return try resealing(t, to: target, keys: keys, random: random) }
                return leftBehind(t, shareKeyID: shareKeyID, target: target, keys: keys, random: random)
            }) { records[id] = next }
        }
        return records
    }

    /// Contract 8, a member leaving: `t` (sealed under the left share's `shareKeyID`) re-stored under `target` when
    /// `keys` opens the share key (plain when `target`'s key is locked), else nil (removed from this copy). Never
    /// throws: a secret that cannot be opened is removed too.
    public static func leftBehind(_ t: [String: JSONValue], shareKeyID: String, target: TOTPLockRecord?,
                                  keys: TOTPLockKeys?, random: any RandomSource) -> [String: JSONValue]? {
        guard let keys, keys.canOpen(shareKeyID) else { return nil }
        if let kept = try? resealing(t, to: target, keys: keys, random: random) { return kept }
        return try? resealing(t, to: nil, keys: keys, random: random)
    }

    /// The number of live 2FA secrets sealed under `collectionID`'s current share lock that a member leaving now would
    /// remove (contract 8: the leave confirmation says so first): 0 when that key is unlocked or there is no lock.
    public static func lockedOnLeave(_ snapshot: StoreSnapshot, collectionID: String, personalPref: TOTPLockRecord?,
                                     sharePrefs: [String: TOTPLockRecord], keys: TOTPLockKeys?) -> Int {
        let g = TOTPShareLocks.governance(snapshot, personalPref: personalPref, sharePrefs: sharePrefs)
        guard let shareKeyID = g.lock(of: collectionID)?.keyID, !(keys?.canOpen(shareKeyID) ?? false) else { return 0 }
        var count = 0
        for (id, wrapper) in snapshot.itemRecords where snapshot.meta[id]?.deleted != true {
            count += allTOTP(in: wrapper).filter { t in
                guard case .string(let s)? = t["sealed"] else { return false }
                return keyID(ofSealed: s) == shareKeyID
            }.count
        }
        return count
    }

    /// Contract 8 "Sharing a collection": the records of `after` (the snapshot once `collectionID` is shared, before it
    /// is committed) with every typed item in that collection that was personal in `before` (in no shared collection)
    /// and holds a sealed 2FA secret re-stored plain, so no personal-sealed secret is ever published. Each changed
    /// record is re-stamped. Throws `shareMulti` when a typed item with a 2FA secret in the collection is also in a
    /// share-locked collection, and `locked` when `keys` cannot open a secret it must re-store (nothing is changed).
    public static func restoringForShareStart(before: StoreSnapshot, after: StoreSnapshot, collectionID: String,
                                              personalPref: TOTPLockRecord?, sharePrefs: [String: TOTPLockRecord],
                                              keys: TOTPLockKeys?, now: Int64) throws -> [String: JSONValue] {
        var prefs = sharePrefs
        prefs[collectionID] = nil
        let gb = TOTPShareLocks.governance(before, personalPref: personalPref, sharePrefs: prefs)
        let ga = TOTPShareLocks.governance(after, personalPref: personalPref, sharePrefs: prefs)
        var records = after.records
        for id in ga.sharedRecords.sorted(by: scalarOrder) {
            guard let wrapper = after.records[id] else { continue }
            let memberships = CollectionCatalog.memberships(of: id, records: after.records)
            guard memberships.contains(collectionID) else { continue }
            let found = allTOTP(in: wrapper)
            guard found.contains(where: { hasTOTP($0) }) else { continue }
            // H1, checked against the vault before the share (contract 8): an item already in a share-locked
            // collection may not join a second shared one. After the start that lock may no longer be current.
            if memberships.contains(where: { $0 != collectionID && gb.lock(of: $0) != nil }) {
                throw TOTPLockError.shareMulti
            }
            if ga.isMultiLocked(id, in: after.records) { throw TOTPLockError.shareMulti }
            guard !gb.sharedRecords.contains(id), found.contains(where: { isSealed($0) }) else { continue }
            if let next = try rewrittenWrapper(wrapper, now: now, { t in
                try isSealed(t) ? resealing(t, to: nil, keys: keys) : t
            }) { records[id] = next }
        }
        return records
    }

    /// A copy of the TK of `keyID` held by `keys` (a ring or one key; the caller zeroes it). Throws `locked` when it
    /// is not held. Never derives.
    public static func keyOf(_ keys: TOTPLockKeys, keyID: String) throws -> [UInt8] {
        try keys.key(for: keyID)
    }

    /// `totp` stored under `target` (nil: plain), contract 8 "Saving and moving": a dict sealed under another key_id
    /// is opened with `keys` and sealed again under `target`; a plain one is sealed (a secret that cannot be sealed
    /// stays plain). A dict already under `target`'s key_id is unchanged. Throws `locked` when a key it needs is not
    /// held.
    public static func resealing(_ totp: [String: JSONValue], to target: TOTPLockRecord?, keys: TOTPLockKeys?,
                                 random: any RandomSource = SystemRandomSource()) throws -> [String: JSONValue] {
        if isSealed(totp) {
            if let target, case .string(let s)? = totp["sealed"], keyID(ofSealed: s) == target.keyID { return totp }
            guard let keys else { throw TOTPLockError.locked }
            let plain = try unsealing(totp, keys: keys)
            guard let target else { return plain }
            return try sealing(plain, keys: keys, lock: target, random: random)
        }
        guard let target, hasTOTP(totp) else { return totp }
        guard let keys else { throw TOTPLockError.locked }
        return try sealing(totp, keys: keys, lock: target, random: random)
    }
}
