import Crypto

public struct MergeOutcome: Equatable, Sendable {
    public let upserts: [ItemState]
    public let deletes: [ItemState]
    /// (local, remote) pairs.
    public let conflicts: [(ItemState, ItemState)]
    /// Conflict copies not already held locally or in the remote batch.
    public let copies: [ItemState]
    /// (local, remote) pairs field-merged with no conflict copy (contract 2026-12-01; empty without field merge).
    public let merged: [(ItemState, ItemState)]
    /// Exact generated in-memory copies superseded by a witnessed promotion.
    public let retiredCopies: [ItemState]

    public init(upserts: [ItemState], deletes: [ItemState], conflicts: [(ItemState, ItemState)], copies: [ItemState],
                merged: [(ItemState, ItemState)] = [], retiredCopies: [ItemState] = []) {
        self.upserts = upserts; self.deletes = deletes; self.conflicts = conflicts; self.copies = copies
        self.merged = merged
        self.retiredCopies = retiredCopies
    }

    public static func == (l: MergeOutcome, r: MergeOutcome) -> Bool {
        l.upserts == r.upserts && l.deletes == r.deletes && l.copies == r.copies && l.retiredCopies == r.retiredCopies
            && l.conflicts.count == r.conflicts.count
            && zip(l.conflicts, r.conflicts).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
            && l.merged.count == r.merged.count
            && zip(l.merged, r.merged).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
    }
}

/// What a fold needs for field merge (contract 2026-12-01): the base store's candidates per id and the bridge's
/// `accept` (true only when apply would store the merged wrapper exactly as it is).
public struct FieldMergeInputs {
    public var bases: Engine.BaseCandidates
    public var accept: (JSONValue) -> Bool
    public init(bases: Engine.BaseCandidates, accept: @escaping (JSONValue) -> Bool) {
        self.bases = bases; self.accept = accept
    }
}

/// A peer's states, as decoded from its view.
public struct PeerView: Equatable, Sendable {
    public let deviceID: String
    public let states: [ItemState]
    public init(deviceID: String, states: [ItemState]) { self.deviceID = deviceID; self.states = states }
}

/// A peer record left out of a fold: `reason` is what the record check returned.
public struct FoldQuarantine: Equatable, Sendable {
    public let device: String
    public let item: String
    public let reason: String
    public init(device: String, item: String, reason: String) { self.device = device; self.item = item; self.reason = reason }
}

public struct FoldResult: Equatable, Sendable {
    /// Combined outcome against the original local map (sorted by id within each list).
    public let outcome: MergeOutcome
    /// Peer records removed and reported once each.
    public let quarantined: [FoldQuarantine]
    /// Device ids of views dropped as a whole (`bad-peer-data`; `"?"` for an invalid device id).
    public let badViews: [String]
    var siblingWitnesses: [String: SyncSiblingWitness] = [:]
}

/// Pure version-vector merge engine; mirrors `localvault.sync.engine` and `runner.run_merge`.
public enum Engine {
    static func sha256Hex(_ v: JSONValue) throws -> String {
        lowerHex(SHA256.hash(data: try CanonicalJSON.encode(v, dialect: .utf8)))
    }

    private static func canonical(_ v: JSONValue) -> [UInt8] {
        // ItemState validated that its item encodes.
        (try? CanonicalJSON.encode(v, dialect: .utf8)) ?? []
    }

    private static func identical(_ a: ItemState, _ b: ItemState) -> Bool {
        if a.deleted || b.deleted { return a.deleted && b.deleted }
        return canonical(a.item!) == canonical(b.item!)
    }

    private static func updatedAt(_ item: JSONValue) -> Int64 {
        if case .object(let o) = item, case .int(let n)? = o["updated_at"], (0...VersionVector.maxCounter).contains(n) {
            return n
        }
        return 0
    }

    /// True when `r` outranks `l`: larger updated_at, then larger sha256 hex of the canonical item.
    private static func outranks(_ r: ItemState, _ l: ItemState) throws -> Bool {
        let (ur, ul) = (updatedAt(r.item!), updatedAt(l.item!))
        if ur != ul { return ur > ul }
        return try sha256Hex(r.item!) > sha256Hex(l.item!)
    }

    private static func promotion(_ projection: ItemState, tomb: ItemState, local: [String: ItemState],
                                  remote: [String: ItemState]) throws -> (ItemState, String)? {
        guard let proof = projection.projection, !projection.deleted, tomb.deleted, projection.itemID == tomb.itemID,
              proof.winner.itemID == projection.itemID, proof.loser.itemID == projection.itemID,
              !proof.winner.deleted, !proof.loser.deleted,
              projection.vv == proof.vv, ItemState.sameItem(projection.item, proof.item),
              let loser = proof.loser.item, proof.winner.item != nil, identical(projection, proof.winner),
              projection.vv == VersionVector.max(proof.winner.vv, proof.loser.vv),
              try VersionVector.compare(proof.winner.vv, proof.loser.vv) == .concurrent,
              try VersionVector.compare(tomb.vv, proof.winner.vv) == .a,
              try VersionVector.compare(tomb.vv, proof.loser.vv) == .concurrent else { return nil }
        let cid = try ConflictCopy.id(itemID: projection.itemID, contentDigest: ConflictCopy.contentDigest(loser))
        guard case .object(var body) = loser else { return nil }
        body["id"] = .string(cid)
        let expected = try ItemState(itemID: cid, vv: proof.loser.vv, deleted: false, deletedAt: nil, item: .object(body))
        let held = local[cid], incoming = remote[cid]
        // A pre-existing unmarked copy is user data, even when its content happens to match.
        if let held, held != expected || held.generatedFor != projection.itemID { return nil }
        if let incoming, incoming != expected || incoming.generatedFor != projection.itemID { return nil }
        if held == nil && incoming?.generatedFor != projection.itemID { return nil }
        let state = try ItemState(itemID: projection.itemID, vv: VersionVector.max(projection.vv, tomb.vv),
                                  deleted: false, deletedAt: nil, item: loser)
        return (state, cid)
    }

    /// Candidate bases per item id: (vector, wrapper) pairs (see `FieldMerge.findBase`).
    public typealias BaseCandidates = [String: [([String: Int64], JSONValue)]]

    /// Decide what to apply locally given remote states. Pure; the order of `remote` does not matter.
    ///
    /// States of one id that arrive over separate calls can keep other content in another arrival order (the
    /// desktop engine's module docstring, "Known v1 limitations"); the merged vector is the same in every order.
    ///
    /// Field merge (contract 2026-12-01): with `bases` and `deviceID` given, two concurrent live states of namespace
    /// `entry`/`item` are merged unit by unit over the base held at exactly `meet(local.vv, remote.vv)`; a copy is
    /// made only when a unit clashed. `accept` (default: always true) may refuse a merged wrapper, which falls back to
    /// today's rule. With `bases` or `deviceID` nil the result is exactly today's.
    public static func merge(local: [String: ItemState], remote: [ItemState], bases: BaseCandidates? = nil,
                             deviceID: String? = nil, accept: ((JSONValue) -> Bool)? = nil) throws -> MergeOutcome {
        for (key, st) in local where st.itemID != key {
            throw EngineError("local state keyed \(key) is inconsistent")
        }
        var seen = Set<String>()
        for r in remote {
            guard seen.insert(r.itemID).inserted else { throw EngineError("duplicate remote item id: \(r.itemID)") }
        }
        var upserts: [ItemState] = [], deletes: [ItemState] = [], copies: [ItemState] = []
        var conflicts: [(ItemState, ItemState)] = []
        var mergedPairs: [(ItemState, ItemState)] = []
        var retired: [ItemState] = []
        let remoteByID = Dictionary(uniqueKeysWithValues: remote.map { ($0.itemID, $0) })
        var promotions: [String: ItemState] = [:], skippedCopies = Set<String>()
        for r in remote {
            guard let loc = local[r.itemID] else { continue }
            let (projection, tomb) = loc.deleted ? (r, loc) : (loc, r)
            if let (state, cid) = try promotion(projection, tomb: tomb, local: local, remote: remoteByID) {
                promotions[r.itemID] = state
                skippedCopies.insert(cid)
                if let held = local[cid] { retired.append(held) }
            }
        }
        let fieldOn = bases != nil && deviceID != nil
        let check: (JSONValue) -> Bool = accept ?? { _ in true }

        // Ids are ASCII, so String ordering equals Python's code point ordering.
        for r in remote.sorted(by: { $0.itemID < $1.itemID }) {
            if skippedCopies.contains(r.itemID) { continue }
            if let state = promotions[r.itemID] { upserts.append(state); continue }
            guard let loc = local[r.itemID] else {
                if r.deleted { deletes.append(r) } else { upserts.append(r) }
                continue
            }
            let rel = try VersionVector.compare(loc.vv, r.vv)
            if rel == .a { continue }
            if rel == .b {
                if r.deleted { deletes.append(r) } else { upserts.append(r) }
                continue
            }
            let merged = VersionVector.max(loc.vv, r.vv)
            if loc.deleted && r.deleted {
                let stamps = [loc.deletedAt, r.deletedAt].compactMap { $0 }
                let at = stamps.max()
                if rel != .equal || at != loc.deletedAt { deletes.append(r.with(vv: merged, deletedAt: at)) }
                continue
            }
            let same = identical(loc, r)
            if rel == .equal && same { continue }
            if same {
                upserts.append(r.with(vv: merged, deletedAt: nil))
            } else if loc.deleted || r.deleted {
                let remoteLive = !r.deleted
                let live = remoteLive ? r : loc
                // Equal vectors and the local live state wins: the upsert would be a no-op that
                // repeats on every round, so nothing is reported (merge stays idempotent).
                if remoteLive || rel != .equal {
                    upserts.append(live.with(vv: merged, deletedAt: nil))
                    conflicts.append((loc, r))
                }
            } else {
                let remoteWins = try outranks(r, loc)
                let (win, lose) = remoteWins ? (r, loc) : (loc, r)
                if fieldOn, let bases, let deviceID,
                   let done = try fieldMergePair(loc: loc, r: r, rel: rel, winIsLocal: !remoteWins, win: win, lose: lose,
                                                 joined: merged, bases: bases, deviceID: deviceID, accept: check,
                                                 local: local, seen: seen) {
                    upserts.append(contentsOf: done.upserts)
                    copies.append(contentsOf: done.copies)
                    if done.clash {
                        conflicts.append((loc, r))
                    } else if done.counted {
                        mergedPairs.append((loc, r))
                    }
                    continue
                }
                var changed = remoteWins || rel != .equal
                if changed { upserts.append(win.with(vv: merged, deletedAt: nil)) }
                let cid = try ConflictCopy.id(itemID: r.itemID, contentDigest: ConflictCopy.contentDigest(lose.item!))
                if local[cid] == nil && !seen.contains(cid) {
                    guard case .object(var body) = lose.item! else { throw EngineError("item must be a dict") }
                    body["id"] = .string(cid)
                    var copy = try ItemState(itemID: cid, vv: lose.vv, deleted: false, deletedAt: nil, item: .object(body))
                    copy.generatedFor = r.itemID
                    copies.append(copy)
                    if rel == .concurrent && changed && win.projection == nil && lose.projection == nil, let last = upserts.last {
                        var projected = last
                        projected.projection = SyncProjection(projected, winner: win, loser: lose)
                        upserts[upserts.count - 1] = projected
                    }
                    changed = true
                }
                if changed { conflicts.append((loc, r)) }
            }
        }
        return MergeOutcome(upserts: upserts, deletes: deletes, conflicts: conflicts, copies: copies, merged: mergedPairs,
                            retiredCopies: retired)
    }

    private struct PairResult {
        let upserts: [ItemState]
        let copies: [ItemState]
        let clash: Bool
        /// A field merge without a clash (counted in `merged`); false for F4.7.
        let counted: Bool
    }

    /// The conflict copy of the losing side, or nil when this device or the remote batch already holds it.
    private static func loserCopy(_ r: ItemState, _ lose: ItemState, _ local: [String: ItemState],
                                  _ seen: Set<String>) throws -> ItemState? {
        let cid = try ConflictCopy.id(itemID: r.itemID, contentDigest: ConflictCopy.contentDigest(lose.item!))
        if local[cid] != nil || seen.contains(cid) { return nil }
        guard case .object(var body) = lose.item! else { throw EngineError("item must be a dict") }
        body["id"] = .string(cid)
        return try ItemState(itemID: cid, vv: lose.vv, deleted: false, deletedAt: nil, item: .object(body))
    }

    /// F4.2 for two live, differing states (desktop `_field_merge_pair`); nil means today's rule applies.
    private static func fieldMergePair(loc: ItemState, r: ItemState, rel: VersionVector.Relation, winIsLocal: Bool,
                                       win: ItemState, lose: ItemState, joined: [String: Int64], bases: BaseCandidates,
                                       deviceID: String, accept: (JSONValue) -> Bool, local: [String: ItemState],
                                       seen: Set<String>) throws -> PairResult? {
        // The peer knows a later change by this device than this device holds: this vault was rolled back (a
        // restored backup, a lost save). A bump now could reuse a counter already published with other content, so
        // this pair merges by today's rule, which never bumps.
        if (r.vv[deviceID] ?? 0) > (loc.vv[deviceID] ?? 0) { return nil }
        guard let lItem = loc.item, let rItem = r.item, let wItem = win.item,
              case .object(let lo) = lItem, case .object(let ro) = rItem,
              case .string(let ns)? = lo["ns"], ns == "entry" || ns == "item", ro["ns"] == .string(ns) else { return nil }
        var result: (wrapper: JSONValue, clash: Bool, metadataOnly: Bool)?
        if rel == .concurrent, let base = FieldMerge.findBase(bases[r.itemID], loc.vv, r.vv),
           let fm = FieldMerge.fieldMerge(base: base, local: lItem, remote: rItem, winner: wItem), accept(fm.wrapper) {
            result = (fm.wrapper, fm.clash, false)
        }
        if result == nil, let mm = FieldMerge.metadataMerge(local: lItem, remote: rItem, winner: wItem), accept(mm) {
            result = (mm, false, true)
        }
        guard let found = result, let mBytes = try? CanonicalJSON.encode(found.wrapper, dialect: .utf8) else { return nil }
        let vv: [String: Int64]
        if mBytes == canonical(wItem) {
            vv = joined
        } else {
            // A counter overflow: today's rule for this item.
            guard let bumped = try? VersionVector.bump(joined, device: deviceID) else { return nil }
            vv = bumped
        }
        guard let state = try? ItemState(itemID: r.itemID, vv: vv, deleted: false, deletedAt: nil, item: found.wrapper)
        else { return nil }
        var upserts: [ItemState] = []
        if !(rel == .equal && winIsLocal && mBytes == canonical(lItem)) { upserts = [state] }
        var copies: [ItemState] = []
        if found.clash, let copy = try loserCopy(r, lose, local, seen) { copies = [copy] }
        return PairResult(upserts: upserts, copies: copies, clash: found.clash, counted: !found.clash && !found.metadataOnly)
    }

    /// Merge peer views one after another into `local`, mirroring desktop `runner.run_merge`.
    ///
    /// Views are merged in device-id order (stable). A conflict copy made earlier in the fold that a
    /// later view carries is replaced by that view's version before it merges. A view the engine
    /// rejects is dropped (`badViews`). `check` plays the vault bridge's role: a non-nil reason for a
    /// changed state quarantines the peer record that caused it (or drops the view when the same
    /// record fails again) and the fold restarts without it. Views from `ownDeviceID` are ignored.
    ///
    /// With `fieldMerge` and `ownDeviceID` (field merge on, desktop `_combine` with bases), each merge gets as base
    /// candidates of an id: `fieldMerge.bases` (the store), the state of `local` and every live state the fold held for
    /// the id before that view; and every merged record of an id for which some view holds a later counter of this
    /// device than `local` does is refused (a rolled-back vault never bumps one of its published counters again).
    public static func fold(local: [String: ItemState], views: [PeerView], ownDeviceID: String? = nil,
                            fieldMerge: FieldMergeInputs? = nil, siblingStore: JSONValue? = nil, now: Int64 = 0,
                            check: (ItemState) -> String? = { _ in nil }) -> FoldResult {
        var bad: [String] = []
        var peers: [PeerView] = []
        for v in views {
            if !Identifier.isValid(v.deviceID) { bad.append("?") }
            else if v.deviceID != ownDeviceID { peers.append(v) }
        }
        peers = peers.enumerated().sorted { ($0.element.deviceID, $0.offset) < ($1.element.deviceID, $1.offset) }.map(\.element)

        var quarantined: [FoldQuarantine] = []
        var seenQuarantine = Set<[String]>()
        while true {
            let (outcome, origin, used, witnesses) = combine(local, peers, &bad, fieldMerge: fieldMerge,
                                                              device: ownDeviceID, siblingStore: siblingStore, now: now)
            peers = used
            var failing: (ItemState, String)?
            for s in outcome.upserts + outcome.deletes + outcome.copies {
                if let r = check(s) { failing = (s, r); break }
            }
            guard let (state, reason) = failing, let (dev, recordID) = origin[state.itemID] else {
                return FoldResult(outcome: outcome, quarantined: quarantined, badViews: bad, siblingWitnesses: witnesses)
            }
            var removed = false
            peers = peers.map { v in
                guard v.deviceID == dev else { return v }
                let kept = v.states.filter { $0.itemID != recordID }
                if kept.count != v.states.count { removed = true }
                return PeerView(deviceID: v.deviceID, states: kept)
            }
            if removed && seenQuarantine.insert([dev, recordID]).inserted {
                quarantined.append(FoldQuarantine(device: dev, item: recordID, reason: reason))
            } else {
                bad.append(dev)
                peers.removeAll { $0.deviceID == dev }
            }
        }
    }

    private static func combine(_ local: [String: ItemState], _ views: [PeerView], _ bad: inout [String],
                                fieldMerge: FieldMergeInputs? = nil, device: String? = nil,
                                siblingStore: JSONValue?, now: Int64)
        -> (MergeOutcome, [String: (String, String)], [PeerView], [String: SyncSiblingWitness]) {
        var working = local
        var pending = Set<String>()
        var origin: [String: (String, String)] = [:]
        var conflicts: [(ItemState, ItemState)] = []
        var merged: [(ItemState, ItemState)] = []
        var used: [PeerView] = []
        var held: BaseCandidates = [:]   // live states the fold produced, per id
        var witnessed = SyncSiblings.load(siblingStore, now: now)
        var newWitnesses: [String: SyncSiblingWitness] = [:]
        var accept: ((JSONValue) -> Bool)?
        if let fieldMerge, let device {
            accept = refuseRolledBack(rolledBackIDs(local, views, device), fieldMerge.accept)
        }
        for view in views {
            let dev = view.deviceID
            // Wire states cannot carry local merge evidence. Treat directly constructed
            // peer views the same way, including copies supplied by another device.
            let peerStates = view.states.map { state -> ItemState in
                guard state.projection != nil || state.generatedFor != nil else { return state }
                var clean = state
                clean.projection = nil; clean.generatedFor = nil
                return clean
            }
            var trial = working, trialPending = pending
            for id in Set(peerStates.map(\.itemID)).intersection(trialPending) {
                trial.removeValue(forKey: id)
                trialPending.remove(id)
            }
            var promoted = Set<String>()
            for tomb in peerStates where tomb.deleted {
                guard let witness = witnessed[tomb.itemID] else { continue }
                let peerCopy = peerStates.first { $0.itemID == witness.copyID }
                if let loser = witness.promoted(current: trial[tomb.itemID], copy: trial[witness.copyID] ?? peerCopy,
                                                tomb: tomb, peerCopy: peerCopy) {
                    trial[tomb.itemID] = loser
                    promoted.insert(tomb.itemID)
                    // A copy produced in this fold has never been stored. Retire only that exact
                    // pending copy; a copy supplied by a peer or already on disk is user data.
                    if newWitnesses[tomb.itemID] != nil && peerCopy == nil && trialPending.contains(witness.copyID) {
                        trial.removeValue(forKey: witness.copyID)
                        trialPending.remove(witness.copyID)
                    }
                }
            }
            let out: MergeOutcome
            var copyCause: [String: String] = [:]
            do {
                if let fieldMerge, let device {
                    out = try merge(local: trial, remote: peerStates,
                                    bases: candidates(fieldMerge.bases, local, held, peerStates), deviceID: device,
                                    accept: accept)
                } else {
                    out = try merge(local: trial, remote: peerStates)
                }
                for (loc, remote) in out.conflicts {
                    for side in [loc, remote] {
                        if let item = side.item {
                            copyCause[try ConflictCopy.id(itemID: remote.itemID,
                                                          contentDigest: ConflictCopy.contentDigest(item))] = remote.itemID
                        }
                    }
                }
            } catch {
                bad.append(dev)
                continue
            }
            for copy in out.retiredCopies where trialPending.contains(copy.itemID) && trial[copy.itemID] == copy {
                trial.removeValue(forKey: copy.itemID)
                trialPending.remove(copy.itemID)
            }
            for s in out.upserts + out.deletes {
                trial[s.itemID] = s
                trialPending.remove(s.itemID)
                origin[s.itemID] = (dev, s.itemID)
            }
            for s in out.copies {
                trial[s.itemID] = s
                trialPending.insert(s.itemID)
                origin[s.itemID] = (dev, copyCause[s.itemID] ?? s.itemID)
            }
            for (loc, remote) in out.conflicts {
                if let witness = SyncSiblingWitness.candidate(loc, remote, working: trial, copies: out.copies) {
                    witnessed[loc.itemID] = witness
                    newWitnesses[loc.itemID] = witness
                }
            }
            for id in promoted { witnessed[id] = nil; newWitnesses[id] = nil }
            working = trial; pending = trialPending
            conflicts.append(contentsOf: out.conflicts)
            merged.append(contentsOf: out.merged)
            if fieldMerge != nil && device != nil {
                for s in out.upserts where !s.deleted {
                    if let item = s.item { held[s.itemID, default: []].append((s.vv, item)) }
                }
            }
            used.append(view)
        }
        var upserts: [ItemState] = [], deletes: [ItemState] = [], copies: [ItemState] = []
        for id in working.keys.sorted() {
            let s = working[id]!
            if local[id] == s { continue }
            if pending.contains(id) { copies.append(s) } else if s.deleted { deletes.append(s) } else { upserts.append(s) }
        }
        return (MergeOutcome(upserts: upserts, deletes: deletes, conflicts: conflicts, copies: copies, merged: merged),
                origin, used, newWitnesses.filter { id, w in
                    guard let joined = working[id], let copy = working[w.copyID], !joined.deleted, !copy.deleted else { return false }
                    return joined.vv == w.joinedVV && SyncSiblingWitness.digest(joined.item) == w.joinedDigest
                        && copy.vv == w.copyVV && SyncSiblingWitness.digest(copy.item) == w.copyDigest
                })
    }

    /// Ids for which some view holds a later change by `device` than `local` does (a rolled-back vault).
    static func rolledBackIDs(_ local: [String: ItemState], _ views: [PeerView], _ device: String) -> Set<String> {
        var out = Set<String>()
        for view in views {
            for s in view.states where (s.vv[device] ?? 0) > (local[s.itemID]?.vv[device] ?? 0) { out.insert(s.itemID) }
        }
        return out
    }

    /// `accept`, refusing every merged record of `ids`: those merge by today's rule, which never bumps (desktop
    /// `_refuse_rolled_back`). After a rollback this device's counters for those ids are behind what it already
    /// published; a field merge bump could reuse one with other content, and a later view of the same fold would
    /// then look dominated and be dropped.
    static func refuseRolledBack(_ ids: Set<String>, _ accept: @escaping (JSONValue) -> Bool) -> (JSONValue) -> Bool {
        if ids.isEmpty { return accept }
        return { wrapper in
            guard case .object(let w) = wrapper, case .object(let record)? = w["record"] else { return false }
            if case .string(let id)? = record["id"], ids.contains(id) { return false }
            return accept(wrapper)
        }
    }

    /// Base candidates of the ids of one view (desktop `_candidates`): the store, the run's start state and the
    /// live states the fold held for the id before this view.
    static func candidates(_ store: BaseCandidates, _ local: [String: ItemState], _ held: BaseCandidates,
                           _ states: [ItemState]) -> BaseCandidates {
        var out: BaseCandidates = [:]
        for s in states {
            var found = store[s.itemID] ?? []
            if let start = local[s.itemID], !start.deleted, let item = start.item { found.append((start.vv, item)) }
            found.append(contentsOf: held[s.itemID] ?? [])
            if !found.isEmpty { out[s.itemID] = found }
        }
        return out
    }
}
