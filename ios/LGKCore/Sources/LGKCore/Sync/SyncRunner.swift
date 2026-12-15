/// One sync run shared by every transport: local view -> fold peer views -> one apply (desktop `runner.run_merge`).
///
/// Pure: it never touches the store. The returned report carries the new `records` and `meta`, which the
/// transport commits only once every read and check has succeeded.
public enum SyncRunner {
    /// Field merge (contract 2026-12-01, desktop `runner.FIELD_MERGE`): false gives exactly the merge of before it (no
    /// base candidates, nothing remembered: the store's base stores are neither read nor fed).
    public static let fieldMergeEnabled = true

    /// Folds `views` into the local view of `store` and applies the outcome.
    ///
    /// * A peer state whose version vector is implausible next to the local state of that id
    ///   (`Plausibility.implausibleVV`; audit M-6) is quarantined before the fold (`implausible-vv`, detail
    ///   `<device>:<item>`). Known devices: `device`, the views' devices and `known`.
    /// * A view the engine rejects as a whole is dropped (`bad-peer-data`).
    /// * A single peer record that cannot be stored is quarantined (`bad-peer-record`, or `update-needed`
    ///   for a newer wrapper schema; detail `<device>:<item>`); the rest of that view merges.
    /// * An apply that still fails gives `apply-failed`; nothing is applied but `ownStates` carries the local view.
    /// * A store that cannot be read for sync gives `local-data` and no `ownStates` (publish nothing).
    /// * A received document (attachment sync) whose blob is not in `blobs` yet is quarantined as
    ///   `attachment-missing`: it is never applied without its file, and the next run retries.
    /// * Personal collections (sub-plan 07 Task 5d, desktop `run_merge(collections=)`): with `collections` (every peer
    ///   of the run reads them: a folder member's signed `.lgkcol`, a Wi-Fi peer's `features`) the collection states
    ///   are merged and published too (`CollectionSync`); without, the peers' collection states are dropped before the
    ///   merge and none of this device's are built or tombstoned. `shares` (this device's share records) applies in
    ///   both: read-only share items are never changed here by another of this person's devices.
    /// * Field merge (contract 2026-12-01, desktop `run_merge(field_merge=)`): two concurrent edits of different
    ///   fields of one entry or item become one item (`merged` counts them), over the base that the store's base store
    ///   (`store.bases.own`) holds at the meet of the two vectors. Off with `fieldMerge` false, when the store's group
    ///   state says the vault was rolled back (`rollbackSuspected`), or with `fieldMergeEnabled` false.
    ///   `shareCollection`: the run is a share group's (`ShareProjection`), whose merged wrapper must be its share
    ///   wrapper. Both sides of every merged or conflicting pair are remembered (R3) in `bases`.
    public static func run(store: StoreSnapshot, views: [PeerView], device: String, now: Int64,
                           licenseKeys: [String: [UInt8]] = [:], known: Set<String> = [],
                           blobs: (any AttachmentBlobStore)? = nil, collections: Bool = false,
                           shares: CollectionShares = .none, icons: Bool = false, fieldMerge: Bool = true,
                           shareCollection: String? = nil) -> RunReport {
        var report = RunReport()
        let local: (states: [String: ItemState], meta: [String: SyncMeta], skipped: [String: String])
        do {
            local = try SyncMeta.localView(records: store.records, meta: store.meta, device: device, now: now,
                                           collections: collections, shares: shares, icons: icons)
        } catch {
            report.issues.append(SyncIssue("local-data", "\(error)"))
            return report
        }
        let localSkipped = local.skipped.sorted { scalarOrder($0.key, $1.key) }.map { ($0.key, $0.value) }
        report.skipped = localSkipped
        let knownAll = known.union([device]).union(views.map(\.deviceID))
        let plausible = views.map { view -> PeerView in
            // A run without collections strips the peers' collection states (live or tombstone) before the merge,
            // so they never touch the stored ones (desktop `run_merge(collections=False)`).
            let kept = view.states.filter { s in
                if !collections && CollectionStates.isStateID(s.itemID) { return false }
                // Likewise custom icons (contract 2026-11-30 I4): without `icons`, every icon state (and copy) goes.
                if !icons && IconSync.isIconState(s) { return false }
                let why = Plausibility.implausibleVV(s.vv, local: local.states[s.itemID]?.vv, known: knownAll)
                if why != nil { report.issues.append(SyncIssue("implausible-vv", "\(view.deviceID):\(s.itemID)")) }
                return why == nil
            }
            return kept.count == view.states.count ? view : PeerView(deviceID: view.deviceID, states: kept)
        }
        // This device's stored emergency access plan: a remote plan that re-keys it is quarantined.
        let heirLocal: JSONValue? = store.meta[Heir.stateID]?.deleted == true ? nil : SyncMeta.recordOf(store.records[Heir.stateID])
        let inputs = fieldMergeInputs(store: store, licenseKeys: licenseKeys, blobs: blobs, collections: collections,
                                      shares: shares, icons: icons, fieldMerge: fieldMerge, shareCollection: shareCollection)
        let fold = Engine.fold(local: local.states, views: plausible, ownDeviceID: device, fieldMerge: inputs,
                               siblingStore: store.siblings.own, now: now) { state in
            check(state, licenseKeys: licenseKeys, blobs: blobs, collections: collections, heirLocal: heirLocal,
                  icons: icons)
        }
        for dev in fold.badViews { report.issues.append(SyncIssue("bad-peer-data", dev)) }
        for q in fold.quarantined {
            let kind = ["update-needed", "attachment-missing"].contains(q.reason) ? q.reason : "bad-peer-record"
            report.issues.append(SyncIssue(kind, "\(q.device):\(q.item)"))
        }
        let applied: SyncMeta.ApplyResult
        do {
            applied = try SyncMeta.applyRemote(fold.outcome, records: store.records, meta: local.meta, device: device,
                                               now: now, licenseKeys: licenseKeys, collections: collections, shares: shares,
                                               icons: icons)
        } catch {
            report.issues.append(SyncIssue("apply-failed", "\(error)"))
            report.ownStates = sorted(local.states)
            report.records = store.records
            report.meta = local.meta
            return report
        }
        let final: (states: [String: ItemState], meta: [String: SyncMeta], skipped: [String: String])
        do {
            final = try SyncMeta.localView(records: applied.records, meta: applied.meta, device: device, now: now,
                                           collections: collections, shares: shares, icons: icons)
        } catch {
            report.issues.append(SyncIssue("local-data", "\(error)"))
            return report
        }
        report.applied = applied.applied
        report.deleted = applied.deleted
        report.conflicts = applied.conflicts
        report.merged = mergedCount(fold.outcome)
        if fieldMergeEnabled {
            // R3: both sides of every merged or conflicting entry/item pair are remembered as bases.
            let pairs = (fold.outcome.merged + fold.outcome.conflicts).filter {
                !CollectionSync.isCollectionState($0.1) && !IconSync.isIconState($0.1)
            }
            if let raw = SyncBases.rememberPairs(store.bases.own, pairs, now: now) {
                var bases = store.bases
                bases.own = raw
                if bases != store.bases { report.bases = bases }
            }
        }
        report.licenses = applied.licenses
        let skipped = Set(localSkipped.map { [$0.0, $0.1] }).union(final.skipped.map { [$0.key, $0.value] })
        report.skipped = skipped.sorted { $0.lexicographicallyPrecedes($1) }.map { ($0[0], $0[1]) }
        report.ownStates = sorted(final.states)
        report.records = applied.records
        report.meta = final.meta
        let siblings = SyncSiblings.update(store.siblings.own, candidates: fold.siblingWitnesses, states: final.states,
                                           now: now, shareCollection: shareCollection)
        if siblings != store.siblings.own {
            var stores = store.siblings
            stores.own = siblings
            report.siblings = stores
        }
        return report
    }

    /// Distinct entries and items of `outcome` merged from two versions without a conflict copy (desktop
    /// `_merged_count`): an id that also clashed in another view of the fold is not counted.
    static func mergedCount(_ outcome: MergeOutcome) -> Int {
        let clashed = Set(outcome.conflicts.map { $0.1.itemID })
        var ids = Set<String>()
        for (_, r) in outcome.merged where !clashed.contains(r.itemID) {
            if !CollectionSync.isCollectionState(r) && !IconSync.isIconState(r) { ids.insert(r.itemID) }
        }
        return ids.count
    }

    /// The field-merge inputs of a run on `store` (nil: today's rule; see `run`). Guard 3: none while the store's
    /// group state says the vault was rolled back.
    static func fieldMergeInputs(store: StoreSnapshot, licenseKeys: [String: [UInt8]], blobs: (any AttachmentBlobStore)?,
                                 collections: Bool, shares: CollectionShares, icons: Bool, fieldMerge: Bool,
                                 shareCollection: String?) -> FieldMergeInputs? {
        guard fieldMergeEnabled, fieldMerge, (store.sync?.rollbackSuspected ?? 0) == 0 else { return nil }
        let records = store.records
        let accept: (JSONValue) -> Bool = { wrapper in
            acceptMerged(wrapper, records: records, licenseKeys: licenseKeys, blobs: blobs, collections: collections,
                         shares: shares, icons: icons, shareCollection: shareCollection)
        }
        return FieldMergeInputs(bases: SyncBases.candidates(store.bases.own), accept: accept)
    }

    private static func sameBytes(_ a: JSONValue, _ b: JSONValue) -> Bool {
        guard let x = try? CanonicalJSON.encode(a, dialect: .utf8), let y = try? CanonicalJSON.encode(b, dialect: .utf8)
        else { return false }
        return x == y
    }

    /// F4.1 `accept` (desktop `vault_bridge_bases.accept_merged`): whether apply stores the merged `wrapper` exactly
    /// as it is and this device would publish the same wrapper for its record. It must pass apply's own check
    /// (`check`; a document also needs its file), be what `Wrapper.make` builds for its record (schema and rank),
    /// and its record must be a fixed point of the record normaliser (`Normalise.normalForm`; in a share run,
    /// `ShareView.wrapper` must give the wrapper back). A record the phone cannot normalise (a desktop login, a
    /// document), one in a collection this device holds read-only, or anything that fails is refused: today's rule
    /// applies then.
    static func acceptMerged(_ wrapper: JSONValue, records: [String: JSONValue], licenseKeys: [String: [UInt8]],
                             blobs: (any AttachmentBlobStore)?, collections: Bool, shares: CollectionShares, icons: Bool,
                             shareCollection: String?) -> Bool {
        guard case .object(let w) = wrapper, case .object(let rec)? = w["record"], case .string(let id)? = rec["id"]
        else { return false }
        guard let state = try? ItemState(itemID: id, vv: [:], deleted: false, deletedAt: nil, item: wrapper) else {
            return false
        }
        if check(state, licenseKeys: licenseKeys, blobs: blobs, collections: collections, icons: icons) != nil { return false }
        guard let unwrapped = try? Wrapper.unwrap(state, isCopy: false, licenseKeys: licenseKeys) else { return false }
        let ns = unwrapped.0, record = unwrapped.1
        guard ns == .entry || ns == .item else { return false }
        var rebuilt = Wrapper.make(ns: ns, record: record)
        if let attachment = w["attachment"], case .object(var o) = rebuilt {
            o["attachment"] = attachment
            rebuilt = .object(o)
        }
        guard sameBytes(rebuilt, wrapper) else { return false }
        if let cid = shareCollection {
            guard (try? ShareView.checkIncoming(state, collectionID: cid)) != nil,
                  let mine = try? ShareView.wrapper(record, collectionID: cid) else { return false }
            return sameBytes(mine, wrapper)
        }
        guard let normal = try? Normalise.normalForm(ns: ns, record: record), sameBytes(normal, record) else { return false }
        let readOnly = shares.readOnly
        if !readOnly.isEmpty
            && CollectionCatalog.memberships(of: id, records: records).contains(where: { readOnly.contains($0) }) {
            return false
        }
        return true
    }

    static func sorted(_ states: [String: ItemState]) -> [ItemState] {
        states.values.sorted { $0.itemID < $1.itemID }
    }

    /// The bridge's refusal for a state the fold wants to store, or nil (plays desktop `apply`'s per-record check).
    /// With `collections`, a collection state (or the engine's conflict copy of one) is checked as one
    /// (`CollectionStates.unwrap`); without, it is refused like any record under a reserved id. `heirLocal` is this
    /// device's stored emergency access plan record: a remote plan that re-keys it is quarantined.
    static func check(_ state: ItemState, licenseKeys: [String: [UInt8]], blobs: (any AttachmentBlobStore)? = nil,
                      collections: Bool = false, heirLocal: JSONValue? = nil, icons: Bool = false) -> String? {
        guard !state.deleted, let item = state.item else { return nil }
        if icons && IconSync.isIconState(state) {
            // Like a collection state: an `ic:` id is never a copy; a copy (plain id) is checked, then dropped on apply.
            var isCopy = false
            if case .object(let o) = item { isCopy = o["id"] != nil && !IconStates.isStateID(state.itemID) }
            do {
                _ = try IconStates.unwrap(state, isCopy: isCopy)
                return nil
            } catch let e as RecordError {
                return e.reason ?? "bad-remote"
            } catch {
                return "bad-remote"
            }
        }
        if collections && CollectionSync.isCollectionState(state) {
            // A state under a `col:`/`cm:`/`csl:` id is never a copy: a stray `id` is checked (and refused) as what
            // the apply unwraps, so it is quarantined alone (desktop `check_remote_state`, `is_copy=False`).
            var isCopy = false
            if case .object(let o) = item { isCopy = o["id"] != nil && !CollectionStates.isStateID(state.itemID) }
            do {
                _ = try CollectionStates.unwrap(state, isCopy: isCopy)
                return nil
            } catch let e as RecordError {
                return e.reason ?? "bad-remote"
            } catch {
                return "bad-remote"
            }
        }
        let isCopy: Bool
        if case .object(let o) = item {
            // applyRemote drops these without a word: a licence this build cannot verify, or a licence conflict copy.
            // (a copy never carries a `lic:` id; a `lic:` state with a top-level id is refused below).
            isCopy = o["id"] != nil && !Wrapper.isLicenseID(state.itemID)
            if o["ns"] == .string(Namespace.license.rawValue) && (licenseKeys.isEmpty || isCopy) { return nil }
        } else {
            isCopy = false
        }
        do {
            let (ns, record) = try Wrapper.unwrap(state, isCopy: isCopy, licenseKeys: licenseKeys)
            if ns == .heir && !isCopy {
                // Another device cannot silently re-key the plan.
                if (try? Heir.mergeSynced(local: heirLocal, remote: record)) == nil { return "bad-remote" }
            }
            if let ref = AttachmentDocuments.ref(of: item), blobs?.has(ref.blob) != true { return "attachment-missing" }
            return nil
        } catch let e as RecordError {
            return e.reason ?? "bad-remote"
        } catch {
            return "bad-remote"
        }
    }
}
