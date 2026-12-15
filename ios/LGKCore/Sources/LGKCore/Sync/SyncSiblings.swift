/// Device-local evidence for a live/live clash. Stored inside the sealed vault state and never published.
public struct SyncSiblingStores: Equatable, Sendable {
    public var own: JSONValue?
    public var shares: [String: JSONValue]

    public init(own: JSONValue? = nil, shares: [String: JSONValue] = [:]) {
        self.own = own; self.shares = shares
    }
}

struct SyncSiblingWitness: Equatable, Sendable {
    let id: String
    let joinedVV: [String: Int64]
    let joinedDigest: String
    let winnerVV: [String: Int64]
    let loserVV: [String: Int64]
    let loserItem: JSONValue
    let copyID: String
    let copyVV: [String: Int64]
    let copyDigest: String
    var physicalVV: [String: Int64]?
    var physicalDigest: String?
    var at: Int64 = 0

    static func vector(_ raw: JSONValue?) -> [String: Int64]? {
        guard case .object(let o)? = raw, !o.isEmpty else { return nil }
        var result: [String: Int64] = [:]
        for (key, value) in o {
            guard Identifier.isValid(key), case .int(let n) = value, n > 0, n <= VersionVector.maxCounter else { return nil }
            result[key] = n
        }
        return result
    }

    static func json(_ vv: [String: Int64]) -> JSONValue { .object(vv.mapValues { .int($0) }) }
    static func string(_ v: JSONValue?) -> String? { if case .string(let s)? = v { return s }; return nil }
    static func digest(_ v: JSONValue?) -> String? { v.flatMap { try? SyncMeta.digest($0) } }
    static func validDigest(_ s: String?) -> Bool {
        guard let s, s.utf8.count == 64 else { return false }
        return s.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    init?(raw: JSONValue) {
        guard case .object(let o) = raw,
              Set(o.keys) == Set(["id", "joined_vv", "joined_digest", "winner_vv", "winner_digest", "loser_vv",
                                   "loser_digest", "loser_item", "copy_id", "copy_vv", "copy_item_digest", "physical_copy", "at"]),
              let id = Self.string(o["id"]), Identifier.isValid(id), let cid = Self.string(o["copy_id"]),
              Identifier.isValid(cid), id != cid, let joined = Self.vector(o["joined_vv"]),
              let winner = Self.vector(o["winner_vv"]), let loser = Self.vector(o["loser_vv"]),
              let copyVV = Self.vector(o["copy_vv"]), joined == VersionVector.max(winner, loser), copyVV == loser,
              let relation = try? VersionVector.compare(winner, loser), relation == .equal || relation == .concurrent,
              let item = o["loser_item"], case .object(var copy) = item,
              let jd = Self.string(o["joined_digest"]), Self.validDigest(jd), Self.string(o["winner_digest"]) == jd,
              let ld = Self.digest(item), Self.string(o["loser_digest"]) == ld,
              let cd = Self.string(o["copy_item_digest"]), Self.validDigest(cd),
              let content = try? ConflictCopy.contentDigest(item),
              (try? ConflictCopy.id(itemID: id, contentDigest: content)) == cid,
              case .int(let at)? = o["at"], (0...VersionVector.maxCounter).contains(at)
        else { return nil }
        copy["id"] = .string(cid)
        guard Self.digest(.object(copy)) == cd else { return nil }
        self.id = id; joinedVV = joined; joinedDigest = jd; winnerVV = winner; loserVV = loser
        loserItem = item; copyID = cid; self.copyVV = copyVV; copyDigest = cd; self.at = at
        if case .object(let p)? = o["physical_copy"], Set(p.keys) == Set(["vv", "digest"]),
           let vv = Self.vector(p["vv"]), let digest = Self.string(p["digest"]), Self.validDigest(digest) {
            physicalVV = vv; physicalDigest = digest
        } else if o["physical_copy"] != .null { return nil }
    }

    init?(id: String, joined: ItemState, winner: ItemState, loser: ItemState, copy: ItemState) {
        guard let item = loser.item else { return nil }
        self.id = id; joinedVV = joined.vv; joinedDigest = Self.digest(joined.item) ?? ""
        winnerVV = winner.vv; loserVV = loser.vv; loserItem = item; copyID = copy.itemID
        copyVV = copy.vv; copyDigest = Self.digest(copy.item) ?? ""
    }

    var raw: JSONValue {
        let physical: JSONValue = if let physicalVV, let physicalDigest {
            .object(["vv": Self.json(physicalVV), "digest": .string(physicalDigest)])
        } else { .null }
        return .object(["id": .string(id), "joined_vv": Self.json(joinedVV), "joined_digest": .string(joinedDigest),
                        "winner_vv": Self.json(winnerVV), "winner_digest": .string(joinedDigest),
                        "loser_vv": Self.json(loserVV), "loser_digest": .string(Self.digest(loserItem) ?? ""),
                        "loser_item": loserItem, "copy_id": .string(copyID), "copy_vv": Self.json(copyVV),
                        "copy_item_digest": .string(copyDigest), "physical_copy": physical, "at": .int(at)])
    }

    static func candidate(_ loc: ItemState, _ remote: ItemState, working: [String: ItemState],
                          copies: [ItemState]) -> Self? {
        guard !loc.deleted, !remote.deleted, let li = loc.item, let ri = remote.item,
              case .object(let lo) = li, case .object(let ro) = ri, let ns = string(lo["ns"]),
              ["entry", "item"].contains(ns), string(ro["ns"]) == ns,
              let joined = working[loc.itemID], !joined.deleted, let ji = joined.item else { return nil }
        let winner: ItemState, loser: ItemState
        if digest(ji) == digest(li) { winner = loc; loser = remote }
        else if digest(ji) == digest(ri) { winner = remote; loser = loc }
        else { return nil }
        guard let item = loser.item, let content = try? ConflictCopy.contentDigest(item),
              let id = try? ConflictCopy.id(itemID: loc.itemID, contentDigest: content),
              let copy = copies.first(where: { $0.itemID == id && !$0.deleted && $0.item != nil }) else { return nil }
        guard let candidate = Self(id: loc.itemID, joined: joined, winner: winner, loser: loser, copy: copy) else { return nil }
        return Self(raw: candidate.raw)
    }

    /// Reproduce the physical copy created by apply, including its id and conflict suffix.
    func expectedCopy(shareCollection: String?) -> JSONValue? {
        guard case .object(var item) = loserItem else { return nil }
        item["id"] = .string(copyID)
        guard let state = try? ItemState(itemID: copyID, vv: copyVV, deleted: false, deletedAt: nil, item: .object(item)),
              let (ns, record) = try? Wrapper.unwrap(state, isCopy: true),
              case .object(var fields) = record else { return nil }
        let label = ns == .entry ? "label" : "title"
        if case .string(let value)? = fields[label] {
            fields[label] = .string(ConflictSuffix.apply(value, limit: ConflictSuffix.limit))
        }
        if let shareCollection { return try? ShareView.wrapper(.object(fields), collectionID: shareCollection) }
        var stored = Wrapper.make(ns: ns, record: .object(fields))
        if let attachment = item["attachment"], case .object(var w) = stored {
            w["attachment"] = attachment; stored = .object(w)
        }
        return stored
    }

    func promoted(current: ItemState?, copy: ItemState?, tomb: ItemState, peerCopy: ItemState?) -> ItemState? {
        guard tomb.deleted, tomb.itemID == id, let current, !current.deleted, current.itemID == id, current.vv == joinedVV,
              Self.digest(current.item) == joinedDigest, let copy, !copy.deleted, copy.itemID == copyID,
              copy.vv == (physicalVV ?? copyVV), Self.digest(copy.item) == (physicalDigest ?? copyDigest),
              let item = copy.item, Self.digest(item) != nil,
              peerCopy == nil || (peerCopy?.deleted == false && peerCopy?.vv == copy.vv
                  && Self.digest(peerCopy?.item) == Self.digest(copy.item)),
              (try? VersionVector.compare(tomb.vv, winnerVV)) == .a,
              (try? VersionVector.compare(tomb.vv, loserVV)) == .concurrent else { return nil }
        return try? ItemState(itemID: id, vv: loserVV, deleted: false, deletedAt: nil, item: loserItem)
    }
}

public enum SyncSiblings {
    static let maxBytes = 4 * 1024 * 1024
    static let maxAge: Int64 = 90 * 86400

    static func load(_ raw: JSONValue?, now: Int64) -> [String: SyncSiblingWitness] {
        guard (0...VersionVector.maxCounter).contains(now),
              case .object(let o)? = raw, Set(o.keys) == Set(["version", "items"]), o["version"] == .int(1),
              case .object(let items)? = o["items"], items.count <= SyncMeta.maxRecords,
              ((try? CanonicalJSON.encode(.object(o), dialect: .utf8))?.count ?? Int.max) <= maxBytes else { return [:] }
        var out: [String: SyncSiblingWitness] = [:]
        for (id, value) in items {
            guard Identifier.isValid(id), case .array(let rows) = value else { return [:] }
            if rows.count == 1, let w = SyncSiblingWitness(raw: rows[0]), w.id == id,
               w.physicalVV != nil, w.at <= now, w.at >= now - maxAge { out[id] = w }
        }
        return out
    }

    static func encode(_ items: [String: SyncSiblingWitness]) -> JSONValue? {
        guard !items.isEmpty else { return nil }
        return .object(["version": .int(1), "items": .object(items.mapValues { .array([$0.raw]) })])
    }

    private static func entrySize(_ id: String, _ witness: SyncSiblingWitness) -> Int? {
        guard let key = try? CanonicalJSON.encode(.string(id), dialect: .utf8),
              let value = try? CanonicalJSON.encode(.array([witness.raw]), dialect: .utf8) else { return nil }
        return key.count + 1 + value.count
    }

    /// Bind newly observed clashes to the wrappers actually stored after apply. Existing entries are pruned on edits.
    static func update(_ raw: JSONValue?, candidates: [String: SyncSiblingWitness], states: [String: ItemState],
                       now: Int64, shareCollection: String? = nil) -> JSONValue? {
        var items = load(raw, now: now)
        items = items.filter { _, w in
            guard let s = states[w.id], !s.deleted, s.vv == w.joinedVV, SyncSiblingWitness.digest(s.item) == w.joinedDigest,
                  let c = states[w.copyID], !c.deleted, c.vv == w.physicalVV,
                  SyncSiblingWitness.digest(c.item) == w.physicalDigest else { return false }
            return true
        }
        // Account for encoded entries individually so a large batch does not repeatedly encode the whole cache.
        guard let empty = try? CanonicalJSON.encode(.object(["version": .int(1), "items": .object([:])]), dialect: .utf8)
        else { return nil }
        var sizes: [String: Int] = [:]
        for (id, w) in items {
            guard let size = entrySize(id, w) else { return nil }
            sizes[id] = size
        }
        var size = empty.count + sizes.values.reduce(0, +) + max(0, sizes.count - 1)
        for id in candidates.keys.sorted() {
            guard var w = candidates[id], let s = states[id], !s.deleted, s.vv == w.joinedVV,
                  SyncSiblingWitness.digest(s.item) == w.joinedDigest, let c = states[w.copyID], !c.deleted,
                  let digest = SyncSiblingWitness.digest(c.item),
                  SyncSiblingWitness.digest(w.expectedCopy(shareCollection: shareCollection)) == digest else { continue }
            w.physicalVV = c.vv; w.physicalDigest = digest; w.at = now
            guard SyncSiblingWitness(raw: w.raw) != nil, let rowSize = entrySize(id, w),
                  sizes[id] != nil || items.count < SyncMeta.maxRecords else { continue }
            let nextSize = size - (sizes[id] ?? 0) + rowSize + (sizes[id] == nil && !items.isEmpty ? 1 : 0)
            guard nextSize <= maxBytes else { continue }
            items[id] = w; sizes[id] = rowSize; size = nextSize
        }
        return encode(items)
    }

    /// Remove evidence when a local edit, deletion, reset or share removal makes it unusable.
    public static func capture(after: StoreSnapshot, now: Int64) -> SyncSiblingStores {
        guard after.siblings.own != nil || !after.siblings.shares.isEmpty else { return SyncSiblingStores() }
        func prune(_ raw: JSONValue?, meta: [String: SyncMeta], wrapper: (String, SyncMeta) -> JSONValue?) -> JSONValue? {
            let items = load(raw, now: now).filter { _, w in
                guard let m = meta[w.id], !m.deleted, m.vv == w.joinedVV, m.digest == w.joinedDigest,
                      let c = meta[w.copyID], !c.deleted, c.vv == w.physicalVV, c.digest == w.physicalDigest,
                      digestMatches(wrapper(w.id, m), w.joinedDigest),
                      digestMatches(wrapper(w.copyID, c), w.physicalDigest) else { return false }
                return true
            }
            return encode(items)
        }
        var result = SyncSiblingStores()
        result.own = prune(after.siblings.own, meta: after.meta) { id, _ in after.records[id] }
        let groups = (try? ShareGroups.records(in: after)) ?? [:]
        for (gid, raw) in after.siblings.shares {
            guard let group = groups[gid], let kept = prune(raw, meta: group.meta, wrapper: { id, m in
                SyncBases.shareWrapper(after, id, collectionID: group.collectionID, meta: m)
            }) else { continue }
            result.shares[gid] = kept
        }
        // Bound the combined sealed metadata across the personal vault and its shares.
        func fits(_ stores: SyncSiblingStores) -> Bool {
            var fields: [String: JSONValue] = [:]
            fields["own"] = stores.own
            fields["shares"] = .object(stores.shares)
            return ((try? CanonicalJSON.encode(.object(fields), dialect: .utf8))?.count ?? Int.max) <= maxBytes
        }
        for gid in result.shares.keys.sorted().reversed() {
            if fits(result) { break }
            result.shares[gid] = nil
        }
        if !fits(result) { result.own = nil }
        return result
    }

    private static func digestMatches(_ value: JSONValue?, _ digest: String?) -> Bool {
        guard let digest else { return false }
        return SyncSiblingWitness.digest(value) == digest
    }
}
