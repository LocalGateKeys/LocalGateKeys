/// This device's sync base stores (contract 2026-12-01 F3, desktop `vault_bridge_bases`), kept raw like `shares` so a
/// damaged store never stops the store from loading: `SyncBases` reads it fail-soft. Device-local: never a record, so
/// never synced, in a view, a backup or an export.
public struct SyncBaseStores: Equatable, Sendable {
    /// The personal group's store (`{"version": 1, "items": {...}}`); nil: none.
    public var own: JSONValue?
    /// Share group id -> that share group's store.
    public var shares: [String: JSONValue]

    public init(own: JSONValue? = nil, shares: [String: JSONValue] = [:]) {
        self.own = own; self.shares = shares
    }

    public var isEmpty: Bool { own == nil && shares.isEmpty }
}

/// The sync base stores for field merge (contract 2026-12-01, section F3; desktop `vault_bridge_bases`).
///
/// A base store remembers, per synced id, the synced wrappers this device held together with the exact version vectors
/// it held them at. `Engine.merge` looks up the one wrapper held at `meet(local.vv, remote.vv)` and merges two
/// concurrent edits unit by unit over it. Every rule here fails soft: a store or entry that is malformed, missing or
/// pruned only means "no base", which is today's merge (winner plus conflict copy), never a wrong merge.
///
/// Format (one per scope: `StoreSnapshot.bases.own` for the personal group, `.shares[groupID]` per share group):
///
///     {"version": 1, "items": {<id>: [<entry>, ...]}}       // at most `maxEntries` per id, newest first
///     <entry> = {"digest": sha256 hex of the canonical wrapper, "wrapper": <synced wrapper>,
///                "vvs": [<vector>, ...],                     // 1...`maxVVs`, newest first, no zero entries
///                "at": <int seconds, local clock, when last touched>}
///
/// Feeding (F3.2): `capture` runs at every store commit (R1: a published version a commit replaces; R2: a vector-only
/// change) and `SyncRunner` remembers both live sides of every merged or conflicting pair (R3). Pruning (F3.3) runs at
/// every capture: entries older than `maxAgeDays`, ids that are not live records or whose meta is missing or a
/// tombstone, then the oldest entries while all stores together exceed `maxBytes`. A scope with no sync meta (Reset
/// sync, a share group left) keeps no store.
public enum SyncBases {
    public static let version: Int64 = 1
    public static let maxEntries = 4
    public static let maxVVs = 4
    public static let maxAgeDays: Int64 = 90
    public static let maxBytes = 4 * 1024 * 1024

    struct Entry: Equatable {
        var digest: String
        var wrapper: JSONValue
        var vvs: [[String: Int64]]
        var at: Int64
    }

    typealias Items = [String: [Entry]]

    // MARK: format

    static func validVV(_ v: JSONValue) -> [String: Int64]? {
        guard case .object(let o) = v, !o.isEmpty else { return nil }
        var out: [String: Int64] = [:]
        for (dev, n) in o {
            guard Identifier.isValid(dev), case .int(let c) = n, (1...VersionVector.maxCounter).contains(c) else { return nil }
            out[dev] = c
        }
        return out
    }

    static func isContentNS(_ wrapper: JSONValue) -> Bool {
        guard case .object(let w) = wrapper else { return false }
        return w["ns"] == .string("entry") || w["ns"] == .string("item")
    }

    static func entry(_ v: JSONValue) -> Entry? {
        guard case .object(let o) = v, Set(o.keys) == ["digest", "wrapper", "vvs", "at"],
              let wrapper = o["wrapper"], isContentNS(wrapper),
              case .string(let digest)? = o["digest"], digest.unicodeScalars.count == 64,
              case .array(let rawVVs)? = o["vvs"], (1...maxVVs).contains(rawVVs.count),
              case .int(let at)? = o["at"], (0...VersionVector.maxCounter).contains(at) else { return nil }
        var vvs: [[String: Int64]] = []
        for raw in rawVVs {
            guard let vv = validVV(raw) else { return nil }
            vvs.append(vv)
        }
        return Entry(digest: digest, wrapper: wrapper, vvs: vvs, at: at)
    }

    /// The entries of a raw store: a malformed store gives `[:]` (dropped), a bad entry is left out.
    static func items(_ raw: JSONValue?, checkDigests: Bool) -> Items {
        guard case .object(let o)? = raw, Set(o.keys) == ["version", "items"], o["version"] == .int(version),
              case .object(let ids)? = o["items"], ids.count <= SyncMeta.maxRecords else { return [:] }
        var out: Items = [:]
        for (id, rawEntries) in ids {
            guard Identifier.isValid(id), case .array(let list) = rawEntries else { return [:] }
            var kept: [Entry] = []
            for raw in list.prefix(maxEntries) {
                guard let e = entry(raw) else { continue }
                if checkDigests && (try? SyncMeta.digest(e.wrapper)) != e.digest { continue }
                kept.append(e)
            }
            if !kept.isEmpty { out[id] = kept }
        }
        return out
    }

    static func encode(_ e: Entry) -> JSONValue {
        .object(["digest": .string(e.digest), "wrapper": e.wrapper,
                 "vvs": .array(e.vvs.map { JSONValue.object($0.mapValues { JSONValue.int($0) }) }), "at": .int(e.at)])
    }

    /// The raw store of `items`; nil when it holds nothing.
    static func encode(_ items: Items) -> JSONValue? {
        if items.isEmpty { return nil }
        return .object(["version": .int(version), "items": .object(items.mapValues { JSONValue.array($0.map(encode)) })])
    }

    /// `[id: [(vector, wrapper)]]`, one candidate per vector of every entry whose digest checks (`Engine.merge` bases).
    public static func candidates(_ raw: JSONValue?) -> Engine.BaseCandidates {
        items(raw, checkDigests: true).mapValues { entries in entries.flatMap { e in e.vvs.map { ($0, e.wrapper) } } }
    }

    /// F3.2 `remember`: `wrapper` held at `vv`; whether the store gained an entry or a vector.
    @discardableResult
    static func remember(_ items: inout Items, _ id: String, _ wrapper: JSONValue, _ vv: [String: Int64],
                         now: Int64) -> Bool {
        let vector = vv.filter { $0.value != 0 }
        guard !vector.isEmpty, vector.allSatisfy({ Identifier.isValid($0.key) && (1...VersionVector.maxCounter).contains($0.value) }),
              Identifier.isValid(id), isContentNS(wrapper), let digest = try? SyncMeta.digest(wrapper) else { return false }
        var entries = items[id] ?? []
        var found: Entry
        let grew: Bool
        if let i = entries.firstIndex(where: { $0.digest == digest }) {
            found = entries.remove(at: i)
            grew = !found.vvs.contains(vector)
        } else {
            found = Entry(digest: digest, wrapper: wrapper, vvs: [], at: now)
            grew = true
        }
        found.vvs = Array(([vector] + found.vvs.filter { $0 != vector }).prefix(maxVVs))
        found.at = now
        entries.insert(found, at: 0)
        items[id] = Array(entries.prefix(maxEntries))
        return grew
    }

    /// F3.3 age and liveness pruning: entries older than the age limit; ids `keep` refuses.
    static func prune(_ items: inout Items, now: Int64, keep: (String) -> Bool) {
        let cutoff = now - maxAgeDays * 86400
        for id in Array(items.keys) {
            guard keep(id) else { items[id] = nil; continue }
            let kept = (items[id] ?? []).filter { $0.at >= cutoff }
            items[id] = kept.isEmpty ? nil : kept
        }
    }

    /// While all `stores` together exceed `limit` bytes, drop the entry with the smallest (at, id, digest, scope).
    /// The personal store's scope key is "" (desktop: `None`, sorted as "").
    static func enforceBytes(_ stores: inout [String: Items], limit: Int = maxBytes) {
        struct Row { let at: Int64; let id: [UInt8]; let digest: [UInt8]; let scope: [UInt8]; let size: Int
            let idText: String; let scopeText: String; let digestText: String }
        var rows: [Row] = []
        var total = 0
        for (scope, items) in stores {
            for (id, entries) in items {
                for e in entries {
                    let size = ((try? CanonicalJSON.encode(encode(e), dialect: .utf8)) ?? []).count
                    total += size
                    rows.append(Row(at: e.at, id: Array(id.utf8), digest: Array(e.digest.utf8), scope: Array(scope.utf8),
                                    size: size, idText: id, scopeText: scope, digestText: e.digest))
                }
            }
        }
        if total <= limit { return }
        rows.sort { a, b in
            if a.at != b.at { return a.at < b.at }
            if a.id != b.id { return a.id.lexicographicallyPrecedes(b.id) }
            if a.digest != b.digest { return a.digest.lexicographicallyPrecedes(b.digest) }
            return a.scope.lexicographicallyPrecedes(b.scope)
        }
        for row in rows {
            if total <= limit { break }
            var items = stores[row.scopeText] ?? [:]
            let kept = (items[row.idText] ?? []).filter { !($0.digest == row.digestText && $0.at == row.at) }
            items[row.idText] = kept.isEmpty ? nil : kept
            stores[row.scopeText] = items
            total -= row.size
        }
    }

    // MARK: R1 / R2 (the store commit hook)

    static let ownScope = ""

    /// A published live meta (desktop `_published_meta`): not a tombstone and with a digest.
    static func published(_ m: SyncMeta) -> Bool { !m.deleted && m.digest != nil }

    /// The record of `id` with its memberships as `collection_ids`, when it is an item of the share of `collectionID`
    /// (tagged with it and shareable, as `ShareProjection` decides); else nil.
    static func sharedRecord(_ snapshot: StoreSnapshot, _ id: String, collectionID: String) -> JSONValue? {
        guard let w = snapshot.records[id], !CollectionStates.isReserved(id, w),
              SyncMeta.nsName(w) == Namespace.item.rawValue, case .object(let wo) = w, case .object(var r)? = wo["record"]
        else { return nil }
        let ids = CollectionCatalog.memberships(of: id, records: snapshot.records)
        guard ids.contains(where: { ShareProjection.same($0, collectionID) }) else { return nil }
        r["collection_ids"] = .array(ids.map { JSONValue.string($0) })
        return ShareView.isShared(.object(r), collectionID: collectionID) ? .object(r) : nil
    }

    /// The share wrapper this device published for `id` with meta `m` in the share of `collectionID` (as
    /// `ShareProjection` builds it), or nil when it is not in that share view.
    static func shareWrapper(_ snapshot: StoreSnapshot, _ id: String, collectionID: String, meta: SyncMeta) -> JSONValue? {
        guard let record = sharedRecord(snapshot, id, collectionID: collectionID),
              let shared = try? ShareView.wrapper(record, collectionID: collectionID) else { return nil }
        return try? ShareProjection.keepingSyncedTime(shared, meta)
    }

    /// R1 and R2 for one commit from `before` (the committed snapshot; nil for the first commit) to `after` (what is
    /// being committed, its `bases` the stores the commit asks for), then pruning; returns the stores to write. For
    /// every scope whose pre-commit meta lists an id as live, when the record or its meta changes in this commit and
    /// the pre-commit wrapper is exactly the one the meta says was published, that wrapper is remembered at the
    /// pre-commit vector. `grewOutside`: the commit itself changed the stores (R3), so the size limit is checked.
    /// Never throws: a share list that cannot be read drops the share stores (no base, never a wrong merge).
    public static func capture(before: StoreSnapshot?, after: StoreSnapshot, grewOutside: Bool, now: Int64) -> SyncBaseStores {
        var stores: [String: Items] = [:]
        var grew = grewOutside
        // The personal group.
        if !after.meta.isEmpty {
            var items = self.items(after.bases.own, checkDigests: false)
            if let before {
                for (id, m) in before.meta where published(m) {
                    guard let w = before.records[id], !CollectionStates.isReserved(id, w), !IconStates.isStateID(id) else { continue }
                    if after.records[id] == w && after.meta[id] == m { continue }   // neither the record nor its meta changed
                    guard (try? SyncMeta.digest(w)) == m.digest else { continue }   // a second edit since the last sync
                    if remember(&items, id, w, m.vv, now: now) { grew = true }
                }
            }
            prune(&items, now: now) { id in after.records[id] != nil && after.meta[id].map(published) == true }
            stores[ownScope] = items
        }
        // Share groups (keyed by group id).
        let afterGroups = (try? ShareGroups.records(in: after)) ?? [:]
        let beforeGroups = before.flatMap { try? ShareGroups.records(in: $0) } ?? [:]
        for (gid, rec) in afterGroups where !rec.meta.isEmpty {
            var items = self.items(after.bases.shares[gid], checkDigests: false)
            let cid = rec.collectionID
            if let before, let old = beforeGroups[gid], ShareProjection.same(old.collectionID, cid) {
                let prefix = CollectionStates.membershipPrefix
                for (id, m) in old.meta where published(m) {
                    guard let w = before.records[id] else { continue }
                    if after.records[id] == w && after.records[prefix + id] == before.records[prefix + id] && rec.meta[id] == m {
                        continue
                    }
                    guard let shared = shareWrapper(before, id, collectionID: cid, meta: m),
                          (try? SyncMeta.digest(shared)) == m.digest else { continue }
                    if remember(&items, id, shared, m.vv, now: now) { grew = true }
                }
            }
            prune(&items, now: now) { id in
                guard let m = rec.meta[id], published(m) else { return false }
                return sharedRecord(after, id, collectionID: cid) != nil
            }
            stores[gid] = items
        }
        if grew { enforceBytes(&stores) }
        var out = SyncBaseStores()
        out.own = stores[ownScope].flatMap(encode)
        for (gid, items) in stores where gid != ownScope {
            if let raw = encode(items) { out.shares[gid] = raw }
        }
        return out
    }

    // MARK: R3 (a sync run)

    /// R3: both live sides of every merged or conflicting entry/item pair, each at its own vector, into `raw`. Returns
    /// the new raw store, or nil when it did not grow (desktop `remember_pairs` writes only then).
    static func rememberPairs(_ raw: JSONValue?, _ pairs: [(ItemState, ItemState)], now: Int64) -> JSONValue?? {
        var items = self.items(raw, checkDigests: false)
        var grew = false
        for (loc, remote) in pairs {
            for side in [loc, remote] where !side.deleted {
                if let item = side.item, remember(&items, side.itemID, item, side.vv, now: now) { grew = true }
            }
        }
        return grew ? .some(encode(items)) : nil
    }
}
