import Foundation

/// The initiator's exchange ended at the reply to its first view chunk (removal v2 key handover): `report` is the
/// whole run's result (desktop `initiator_handover` returning a report).
public struct LanHandoverStop: Error, Equatable, Sendable {
    public let report: RunReport
    public init(report: RunReport) { self.report = report }
    public static func == (a: LanHandoverStop, b: LanHandoverStop) -> Bool { a.report == b.report }
}

/// Removal v2 over Wi-Fi (desktop `lan_sync_removal`; docs/formats/LAN_SYNC_V3.md section 7): removal records and the
/// key handover, only with a peer in `SyncGroupState.rekeyPeers` (its `features` named `removal-v2`).
///
/// * `removals`: after the features step the initiator sends its kept records; the responder merges them
///   (`RemovalRecords.apply`, every record verified against `trustedSigners`) and answers with its own, which the
///   initiator merges.
/// * `key-update` / `key-ok`: a device one epoch ahead of the peer hands it the group key. As responder it answers a
///   `view` of epoch `state.epoch - 1` with `key-update` instead of `epoch-behind`; as initiator, when its `view` gets
///   `peer-epoch-behind` and the last view it received from that peer (`seen_epoch` of the peer's entry) was of
///   `state.epoch - 1`, it sends `key-update` and the peer answers `key-ok`.
///
/// Receiver rule (`acceptKeyUpdate`): same group, exactly `state.epoch + 1`, the sender an unrevoked paired peer
/// without a kept record; the message's records are merged first and none may name the sender; a device that holds a
/// key file needs one that `Keyring.accept` accepts from the held key, giving exactly the sent key.
///
/// A kept record naming this device stops Wi-Fi sync (`removed-by-device`; never an erase), and every id a kept record
/// names is refused as a peer, never gets a key and cannot enrol again (`LanPeers.reservedIDs`).
///
/// The desktop also revokes a newly removed peer on its running transport (`_revoke_on`); here the responder reads the
/// stored state on every hello and request (`LanResponder.accept` / `serve` check `isGone`), so nothing more is needed.
///
/// `host` (initiator side only): the phone's QR-paired host, pinned in the Keychain and not listed in `lanPeers`.
/// Without a `lanPeers` entry it counts as a listed, unrevoked peer, and its `seen_epoch` is kept in
/// `SyncGroupState.hostSeenEpoch` (persisted like `lanPeers`). A listed entry (revoked or not) always wins over `host`.
/// Its pinned key (`paired`, the `PinnedPeer` of the exchange when it is `host`) makes it a trusted record signer
/// (`RemovalRecords.trustedSigners`), as a listed Wi-Fi peer is on the desktop and Android.
public enum LanRemoval {
    /// `lanPeers` entry field (kept in `LanPeer.extras`): the epoch of the last view received from that peer.
    public static let seenEpochField = "seen_epoch"

    // MARK: state rules

    /// `peerID` is named by a kept record: refused as a peer, never given a key (desktop `is_gone`).
    public static func isGone(_ state: SyncGroupState, _ peerID: String) -> Bool {
        RemovalRecords.removedDeviceIDs(state).contains(peerID)
    }

    /// Listed (or the unlisted `host`), unrevoked, not this device and not gone (desktop `_usable_peer`).
    static func usablePeer(_ state: SyncGroupState, _ peerID: String, host: String? = nil) -> Bool {
        if let entry = LanPeers.entry(state, peerID) {
            if entry.revoked { return false }
        } else if peerID != host {
            return false
        }
        return peerID != state.deviceID && !isGone(state, peerID)
    }

    /// Why Wi-Fi sync with `peerID` must not start (desktop `sync_with`): `removed-by-device` (a kept record names
    /// this device; detail: the signer) or `peer-revoked` (a kept record names the peer). nil: go ahead.
    public static func initiatorStop(_ state: SyncGroupState, peerID: String) -> SyncIssue? {
        if let remover = RemovalRecords.removedBy(state) { return SyncIssue(RemovalRecords.issueKind, remover) }
        if isGone(state, peerID) { return SyncIssue("peer-revoked", peerID) }
        return nil
    }

    /// The epoch of the last view this device received from `peerID` (`seen_epoch`, at least 1), else nil. An unlisted
    /// peer (the phone's paired host) has it in `hostSeenEpoch`.
    public static func peerEpoch(_ state: SyncGroupState, _ peerID: String) -> Int64? {
        let value: Int64
        if let entry = LanPeers.entry(state, peerID) {
            guard case .int(let v)? = entry.extras[seenEpochField] else { return nil }
            value = v
        } else {
            guard let v = state.hostSeenEpoch[peerID] else { return nil }
            value = v
        }
        return value >= 1 ? value : nil
    }

    /// `state` with `epoch` stored as `seen_epoch` of `peerID`'s entry (for the unlisted `host`: as the only
    /// `hostSeenEpoch` entry); nil when unlisted (and not `host`), revoked or unchanged.
    public static func notingPeerEpoch(_ peerID: String, epoch: Int64, in state: SyncGroupState,
                                       host: String? = nil) -> SyncGroupState? {
        guard let i = state.lanPeers.firstIndex(where: { $0.deviceID == peerID }) else {
            guard peerID == host, peerID != state.deviceID, state.hostSeenEpoch != [peerID: epoch] else { return nil }
            var s = state
            s.hostSeenEpoch = [peerID: epoch]
            return s
        }
        guard !state.lanPeers[i].revoked, state.lanPeers[i].extras[seenEpochField] != .int(epoch) else { return nil }
        var s = state
        s.lanPeers[i].extras[seenEpochField] = .int(epoch)
        return s
    }

    /// Saves `notingPeerEpoch` in one commit (desktop `note_peer_epoch`); whether it saved.
    @discardableResult
    public static func notePeerEpoch(_ peerID: String, epoch: Int64, store: any ItemStore, host: String? = nil) -> Bool {
        guard let snap = try? store.load(), let state = snap.sync,
              let next = notingPeerEpoch(peerID, epoch: epoch, in: state, host: host) else {
            return false
        }
        return commit(store, snap, next)
    }

    /// `rekeyPeers` with `peerID` added (only a usable peer, at most `LanPeers.maxPeers`) or removed, sorted; nil when
    /// nothing changes (desktop `set_rekey_peer`).
    public static func settingRekeyPeer(_ peerID: String, capable: Bool, in state: SyncGroupState,
                                        host: String? = nil) -> SyncGroupState? {
        var peers = Set(state.rekeyPeers)
        if capable {
            guard usablePeer(state, peerID, host: host) else { return nil }
            peers.insert(peerID)
        } else {
            peers.remove(peerID)
        }
        if peers == Set(state.rekeyPeers) || (capable && peers.count > LanPeers.maxPeers) { return nil }
        var s = state
        s.rekeyPeers = peers.sorted()
        return s
    }

    /// Records whether `peerID` reads removal v2 (one commit, only on a change). True: saved; false: nothing to change;
    /// nil: the store could not be read or written.
    @discardableResult
    public static func setRekeyPeer(_ peerID: String, capable: Bool, store: any ItemStore, host: String? = nil) -> Bool? {
        guard let snap = try? store.load(), let state = snap.sync else { return nil }
        guard let next = settingRekeyPeer(peerID, capable: capable, in: state, host: host) else { return false }
        return commit(store, snap, next) ? true : nil
    }

    /// (group, own id, peer) triples asked for their features in this process although already in `collectionPeers`
    /// (desktop `_asked`): a peer of an older build is asked once per run of the app, not on every exchange.
    public final class FeaturesAsked: @unchecked Sendable {
        public static let shared = FeaturesAsked()
        static let maxAsked = 4 * LanPeers.maxPeers
        private let lock = NSLock()
        private var asked: Set<[String]> = []
        public init() {}

        func contains(_ state: SyncGroupState, _ peerID: String) -> Bool {
            lock.lock(); defer { lock.unlock() }
            return asked.contains([state.groupID, state.deviceID, peerID])
        }

        public func note(_ state: SyncGroupState, _ peerID: String) {
            lock.lock(); defer { lock.unlock() }
            if asked.count >= Self.maxAsked { asked.removeAll() }
            asked.insert([state.groupID, state.deviceID, peerID])
        }
    }

    /// Whether the initiator asks `peerID` for its features on this exchange (desktop `features_due`).
    public static func featuresDue(_ state: SyncGroupState, _ peerID: String, asked: FeaturesAsked = .shared) -> Bool {
        if !state.collectionPeers.contains(peerID) { return true }
        // Asked again once per process until it also reads custom item icons (contract 2026-11-30 I4).
        if state.rekeyPeers.contains(peerID) && state.iconPeers.contains(peerID) { return false }
        return !asked.contains(state, peerID)
    }

    /// Records a peer's answer to `features` (desktop `_exchange_features`): `list` is what it reads (empty for an
    /// older app's `bad-message`), kept in `collectionPeers` and `rekeyPeers`. The peer is noted as asked only when both
    /// saves went through ("nothing to change" counts): the desktop raises on a failed save before
    /// `note_features_asked`, so an answer that could not be saved is asked for again on the next exchange. Returns
    /// whether both were recorded.
    @discardableResult
    public static func recordFeatures(_ list: [String], peerID: String, store: any ItemStore, asked: FeaturesAsked = .shared,
                                      host: String? = nil) -> Bool {
        guard let state = try? store.load().sync else { return false }
        guard LanFeatures.setPeer(peerID, capable: LanFeatures.readsCollections(list), store: store) != nil,
              setRekeyPeer(peerID, capable: LanFeatures.readsRemovalV2(list), store: store, host: host) != nil,
              LanFeatures.setIconPeer(peerID, capable: LanFeatures.readsIcons(list), store: store) != nil else {
            return false
        }
        asked.note(state, peerID)
        return true
    }

    // MARK: records

    /// The result of `applyIncoming` (desktop `Incoming`): the saved state (nil: not joined), the records newly
    /// accepted, and the merge reports (`removal-conflict`, `removal-records-full`, `removal-refused`).
    public struct Incoming: Equatable, Sendable {
        public var state: SyncGroupState?
        public var new: [RemovalRecord] = []
        public var issues: [SyncIssue] = []
    }

    /// Merges the base64 `records` a peer sent (always verified, `RemovalRecords.apply`) and saves (desktop
    /// `apply_incoming`). State nil when there is no group. An entry that is not strict base64 is skipped; a failed
    /// save keeps nothing (the next exchange tries again). `paired`: the phone's QR-paired host (a trusted signer).
    public static func applyIncoming(_ records: [String], store: any ItemStore, paired: PinnedPeer? = nil) -> Incoming {
        guard let snap = try? store.load(), let state = snap.sync else { return Incoming(state: nil) }
        do { return try applyIncomingSaving(records, store: store, paired: paired) } catch { return Incoming(state: state) }
    }

    /// `applyIncoming` that throws when the store cannot be read or the merged records cannot be saved (desktop
    /// `apply_incoming` raises there); state nil when there is no group.
    static func applyIncomingSaving(_ records: [String], store: any ItemStore, paired: PinnedPeer? = nil) throws -> Incoming {
        let snap = try store.load()
        guard let state = snap.sync else { return Incoming(state: nil) }
        let raws = records.compactMap { try? Base64.decodeStrict($0) }
        let result = RemovalRecords.apply(state, incoming: raws, selfID: state.deviceID, paired: paired)
        // dropped: the held note lost its binding for good (re-review R5-M1), saved like a new record.
        guard !result.new.isEmpty || result.dropped else { return Incoming(state: result.state, issues: result.issues) }
        try store.commit(StoreChange(baseRevision: snap.revision, records: snap.records, meta: snap.meta,
                                     sync: result.state))
        return Incoming(state: result.state, new: result.new, issues: result.issues)
    }

    /// The `removals` message of `state`: every kept record.
    public static func removalsMessage(_ state: SyncGroupState) -> LanMessage { .removals(state.removals) }

    /// Why the exchange with `peerID` stops after records were merged (desktop `_stop_issue`), else nil.
    static func stopIssue(_ state: SyncGroupState?, _ peerID: String, host: String? = nil) -> SyncIssue? {
        guard let state else { return SyncIssue("not-joined") }
        if let remover = RemovalRecords.removedBy(state) { return SyncIssue(RemovalRecords.issueKind, remover) }
        if !usablePeer(state, peerID, host: host) { return SyncIssue("peer-revoked", peerID) }
        return nil
    }

    /// Responder: merges the initiator's records and answers with this device's kept records (desktop
    /// `serve_removals`); `revoked` when this device or the peer is now removed. The merge reports come in the report.
    public static func serveRemovals(store: any ItemStore, peerID: String, records: [String]) -> (LanMessage, RunReport?) {
        let got = applyIncoming(records, store: store)
        let stop = got.new.isEmpty ? nil : stopIssue(got.state, peerID)
        guard stop == nil, let updated = got.state else {
            var r = RunReport()
            r.issues = got.issues + (stop.map { [$0] } ?? [])
            return (.error(reason: "revoked"), r)
        }
        guard !got.issues.isEmpty else { return (removalsMessage(updated), nil) }
        var r = RunReport()
        r.issues = got.issues
        return (removalsMessage(updated), r)
    }

    // MARK: key handover

    /// The `key-update` for `peerID` at epoch `peerAt`, or nil when the sender rule forbids it (desktop
    /// `key_update_message`): a peer in `rekeyPeers`, listed and unrevoked, without a kept record, exactly one epoch
    /// behind, and only with a held rotation note of this epoch and key (`RemovalRecords.heldNote`) that does not name
    /// the peer (fix wave R1). Carries this device's key file when it holds one of the current epoch, every kept
    /// record, and the note.
    public static func keyUpdateMessage(_ state: SyncGroupState, peerID: String, peerAt: Int64?,
                                        host: String? = nil) -> LanMessage? {
        guard let peerAt, peerAt == state.epoch - 1, state.rekeyPeers.contains(peerID),
              usablePeer(state, peerID, host: host) else {
            return nil
        }
        guard let note = RemovalRecords.heldNote(state), !note.removed.contains(peerID) else { return nil }
        var ring: String?
        if let bytes = state.keyring, let parsed = try? FolderSync.parseKeyringJSON(bytes) {
            let o = Keyring.obj(parsed)
            if Keyring.str(o["group_id"]) == state.groupID && Keyring.int(o["epoch"]) == state.epoch { ring = Base64.encode(bytes) }
        }
        return .keyUpdate(groupID: state.groupID, epoch: state.epoch, key: Base64.encode(state.key), keyring: ring,
                          records: state.removals, note: Base64.encode(note.raw))
    }

    /// Any record of the message (verified or not) names the sender (desktop `_names_sender`).
    static func namesSender(_ records: [String], _ peerID: String) -> Bool {
        records.contains { text in
            guard let raw = try? Base64.decodeStrict(text), let record = try? RemovalRecords.parse(raw) else { return false }
            return record.deviceID == peerID
        }
    }

    /// Receiver rule of a `key-update` from the authenticated `peerID` (desktop `accept_key_update`): (accepted,
    /// issues). A refusal reports today's `epoch-behind`; a record naming this device `removed-by-device`. The merge
    /// reports of the message's records come with either answer. The key is taken only with a rotation note of the new
    /// epoch, valid under the sent key, that lists neither this device nor the sender (fix wave R1); it is held, and
    /// bound only when it has authority here (`RemovalRecords.noteAuthority`, decided after the message's records are
    /// merged; re-review R4-I1). With a key file and such a note: the known records the note overrides are voided
    /// (`removal-voided`). With a key file, a member whose signing key differs from the one pinned for it adds
    /// `signer-changed` (that member is unconfirmed). With a key file, a note listing a member of it has no authority
    /// (security re-review R6-M1, rule 2; not in a Wi-Fi-only group). `paired`: the phone's QR-paired host (`host`'s
    /// pinned key), a trusted signer.
    public static func acceptKeyUpdate(store: any ItemStore, peerID: String, groupID: String, epoch: Int64, key: String,
                                       keyring: String?, records: [String], note: String,
                                       host: String? = nil, paired: PinnedPeer? = nil) -> (Bool, [SyncIssue]) {
        guard let first = try? store.load().sync else { return (false, [SyncIssue("not-joined")]) }
        guard usablePeer(first, peerID, host: host), RemovalRecords.same(groupID, first.groupID), epoch == first.epoch + 1 else {
            return (false, [SyncIssue("epoch-behind", peerID)])
        }
        let named = namesSender(records, peerID)
        // The records are merged and saved first; one that cannot be saved stops here (desktop: raises), no key taken.
        let got: Incoming
        do { got = try applyIncomingSaving(records, store: store, paired: paired) } catch {
            // Fixed text: the error's own description could carry local paths (review M6).
            return (false, [SyncIssue("local-data", "the removal records could not be saved")])
        }
        guard var state = got.state else { return (false, [SyncIssue("not-joined")]) }
        if let remover = RemovalRecords.removedBy(state) {
            return (false, got.issues + [SyncIssue(RemovalRecords.issueKind, remover)])
        }
        let refused = (false, got.issues + [SyncIssue("epoch-behind", peerID)])
        if named || !usablePeer(state, peerID, host: host) || epoch != state.epoch + 1 { return refused }
        guard let keyBytes = try? Base64.decodeStrict(key), keyBytes.count == 32,
              let noteRaw = try? Base64.decodeStrict(note),
              let noteKey = try? GroupKey(groupID: state.groupID, epoch: epoch, key: keyBytes),
              let rotation = try? RotationNote.verify(noteRaw, noteKey)
        else { return refused }
        if rotation.removed.contains(state.deviceID) || rotation.removed.contains(peerID) { return refused }
        let saved = state
        var issues = got.issues
        // Only a note with authority (a trusted signer that no record here removes, the message's records included:
        // they were merged above) refuses and voids (re-review R4-I1); a Wi-Fi-only device: refusal only.
        var bound = RemovalRecords.noteAuthority(state, rotation, paired: paired)
        var ringKeys: [String: String]?
        var changes: ((inout SyncGroupState) -> Void)?
        if state.keyring != nil {
            guard let keyring, let raw = try? Base64.decodeStrict(keyring),
                  let ring = try? FolderSync.parseKeyringJSON(raw),
                  let trusted = try? state.groupKey(),
                  let gk = try? Keyring.accept(ring, trusted: trusted, identity: state.identity) else { return refused }
            guard gk.groupID == state.groupID, gk.epoch == epoch, Keyring.constantTimeEqual(gk.key, keyBytes) else {
                return refused
            }
            // The note and the key file of the new epoch are authoritative (re-review round 3): the known records of
            // a device the note lists that name a device the key file keeps in are voided.
            let members = FolderSync.memberIDs(ring)
            let voided = RemovalRecords.apply(state, incoming: [], selfID: state.deviceID, note: rotation,
                                              members: members, paired: paired)
            bound = voided.bound
            state = voided.state
            issues += voided.issues.filter { $0.kind == "removal-voided" }
            // As the folder's epoch change: members of the new key file (minus removed ones), new arrivals reported,
            // Wi-Fi entries of members the key change removed dropped.
            let removed = RemovalRecords.removedDeviceIDs(state)
            let current = members.subtracting(removed)
            var unacked = Set(state.unackedMembers).intersection(current)
            if state.membersEpoch != 0 { unacked.formUnion(current.subtracting(state.members).subtracting([state.deviceID])) }
            unacked.subtract(removed)
            let dropped = Set(state.members).subtracting(current).subtracting([peerID])
            // As the folder: a member whose signing key differs from its pin is reported and unconfirmed.
            var withRing = state
            withRing.keyring = raw
            let keys = RemovalRecords.ringKeys(withRing)
            let rekeyed = RemovalRecords.changedSigners(state, keys).intersection(current)
            unacked.formUnion(rekeyed)
            issues += rekeyed.sorted().map { SyncIssue("signer-changed", $0) }
            ringKeys = keys
            let base = state
            changes = { next in
                next.keyring = raw
                next.membersEpoch = gk.epoch
                next.members = current.sorted()
                next.unackedMembers = Array(unacked.sorted().prefix(FolderSync.maxMembersSeen))
                next.lanPeers = base.lanPeers.filter { !dropped.contains($0.deviceID) }
            }
        }
        var next = FolderSync.epochReset(state)
        changes?(&next)
        next.epoch = epoch
        next.key = keyBytes
        next.lanRemoved = false
        next.rotationNote = noteRaw
        next.noteBound = bound
        next.cloudLagSince = 0
        if let ringKeys { next = RemovalRecords.pinSigners(next, ringKeys) }
        guard let snap = try? store.load(), snap.sync == saved, commit(store, snap, next) else {
            return (false, [SyncIssue("local-data", "the new key could not be saved")])
        }
        notePeerEpoch(peerID, epoch: epoch, store: store, host: host)
        return (true, issues)
    }

    /// `acceptKeyUpdate` for a parsed `.keyUpdate` message; (false, `bad-message`) for any other message.
    static func acceptKeyUpdate(store: any ItemStore, peerID: String, message: LanMessage,
                                host: String? = nil, paired: PinnedPeer? = nil) -> (Bool, [SyncIssue]) {
        guard case let .keyUpdate(groupID, epoch, key, keyring, records, note) = message else {
            return (false, [SyncIssue("bad-message")])
        }
        return acceptKeyUpdate(store: store, peerID: peerID, groupID: groupID, epoch: epoch, key: key, keyring: keyring,
                               records: records, note: note, host: host, paired: paired)
    }

    /// Responder: takes the initiator's key (`key-ok`) or refuses it as today (`peer-epoch-behind`; `revoked` when a
    /// record removed this device), desktop `serve_key_update`.
    public static func serveKeyUpdate(store: any ItemStore, peerID: String, message: LanMessage) -> (LanMessage, RunReport?) {
        guard case let .keyUpdate(_, epoch, _, _, _, _) = message else { return (.error(reason: "bad-message"), nil) }
        let (accepted, issues) = acceptKeyUpdate(store: store, peerID: peerID, message: message)
        var r = RunReport()
        r.issues = issues
        if accepted {
            r.wrote = true
            return (.keyOK(epoch: epoch), r)
        }
        if issues.contains(where: { $0.kind == RemovalRecords.issueKind }) { return (.error(reason: "revoked"), r) }
        // Nothing could be saved (the desktop raises out of its serve): no key-ok, and no "behind" claim either.
        if issues.first?.kind == "local-data" { return (.error(reason: "local-data"), r) }
        return (.error(reason: "peer-epoch-behind"), r)
    }

    /// `peer` when it is the unlisted `host` (its key pinned in the Keychain), else nil: the `paired` signer.
    static func pairedHost(_ peer: PinnedPeer, _ host: String?) -> PinnedPeer? {
        host == peer.deviceID ? peer : nil
    }

    /// Initiator, after the reply to its first `view` chunk: the report that ends the exchange, else nil (desktop
    /// `initiator_handover`). A `view` notes the peer's epoch; a `key-update` (the peer is one epoch ahead) is checked
    /// and taken; `peer-epoch-behind` from a peer the sender rule allows gets this device's `key-update` (no retry) and
    /// must be answered with exactly `key-ok` of this device's epoch.
    public static func initiatorHandover(client: LanClient, peer: PinnedPeer, connector: any LanConnector,
                                         store: any ItemStore, state: SyncGroupState, reply: LanMessage,
                                         host: String? = nil) async -> RunReport? {
        switch reply {
        case let .view(groupID, epoch, _, _, _, _, _):
            if RemovalRecords.same(groupID, state.groupID) {
                notePeerEpoch(peer.deviceID, epoch: epoch, store: store, host: host)
            }
            return nil
        case .keyUpdate:
            let (accepted, issues) = acceptKeyUpdate(store: store, peerID: peer.deviceID, message: reply, host: host,
                                                     paired: pairedHost(peer, host))
            var r = RunReport()
            r.issues = issues
            r.wrote = accepted
            return r
        case .error("peer-epoch-behind"):
            guard let message = keyUpdateMessage(state, peerID: peer.deviceID, peerAt: peerEpoch(state, peer.deviceID),
                                                 host: host),
                  let answer = try? await client.removalCall(message, peer: peer, connector: connector, retry: false),
                  answer == .keyOK(epoch: state.epoch) else { return nil }
            notePeerEpoch(peer.deviceID, epoch: state.epoch, store: store, host: host)
            return RunReport()
        default:
            return nil
        }
    }

    /// What `exchangeRemovals` found: the report that ends the exchange, or the merge reports to carry.
    public enum RemovalsOutcome: Equatable, Sendable {
        /// The exchange ends with this report (this device or the peer is now removed; `busy` on the first request).
        case stop(RunReport)
        /// The exchange goes on; these merge reports come with its report.
        case proceed([SyncIssue])
    }

    /// Initiator, before the view: sends this device's kept records to a peer in `rekeyPeers` and merges its answer
    /// (desktop `exchange_removals`). As the `first` request of the exchange it is sent once (no retry) and a peer that
    /// cannot be reached throws (the caller reports it as for the view), and a `busy` answer ends the exchange with an
    /// empty report (the peer's own exchange with this device is in flight). Otherwise a lost connection or another
    /// answer says nothing (the next exchange tries again).
    public static func exchangeRemovals(client: LanClient, peer: PinnedPeer, connector: any LanConnector,
                                        store: any ItemStore, first: Bool = false,
                                        host: String? = nil) async throws -> RemovalsOutcome {
        guard let state = try? store.load().sync, state.rekeyPeers.contains(peer.deviceID) else { return .proceed([]) }
        let reply: LanMessage
        do {
            reply = try await client.removalCall(removalsMessage(state), peer: peer, connector: connector, retry: !first)
        } catch {
            if first { throw error }
            return .proceed([])
        }
        if first && reply == .error(reason: LanExchanges.busyReason) { return .stop(RunReport()) }
        guard case .removals(let records) = reply else { return .proceed([]) }
        let got = applyIncoming(records, store: store, paired: pairedHost(peer, host))
        if !got.new.isEmpty, let stop = stopIssue(got.state, peer.deviceID, host: host) {
            var r = RunReport()
            r.issues = got.issues + [stop]
            r.wrote = true
            return .stop(r)
        }
        return .proceed(got.issues)
    }

    // MARK: plain removal of Wi-Fi peers

    /// `state` after a plain removal of Wi-Fi peers (desktop `drop_lan_peers`, no key change): a signed `drop` record
    /// for each id that has none yet (this epoch, signed by this device), applied (`RemovalRecords.apply`), then each
    /// id revoked and dropped from `heirPeers`. `lanRemoved` is set only with `keyKnown` (a lost device in a
    /// Wi-Fi-only group) when an id was a listed, unrevoked peer (audit M9). Refuses `cannot-remove-self`, `not-member`
    /// (an id neither listed in `lanPeers` nor named by a record) and `removal-records-full` (a record this device
    /// would not keep itself: `RemovalRecords.maxPerSigner` or `maxRecords` reached, review M1) before anything
    /// changes.
    public static func droppingPeers(_ remove: [String], in state: SyncGroupState, now: Int64,
                                     keyKnown: Bool = false) throws -> SyncGroupState {
        var ids: [String] = []
        for dev in remove where !ids.contains(dev) { ids.append(dev) }
        let have = RemovalRecords.removedDeviceIDs(state)
        let listed = Set(state.lanPeers.map(\.deviceID))
        for dev in ids {
            if dev == state.deviceID { throw LanSyncError("cannot-remove-self", "this device cannot remove itself") }
            if !Identifier.isValid(dev) || (!listed.contains(dev) && !have.contains(dev)) { throw LanSyncError("not-member", dev) }
        }
        var records: [[UInt8]] = []
        for dev in ids where !have.contains(dev) {
            do {
                records.append(try RemovalRecords.make(identity: state.identity, kind: "drop", groupID: state.groupID,
                                                       deviceID: dev, epoch: state.epoch, issuedAt: now))
            } catch let e as RemovalRecordError { throw LanSyncError("not-member", "\(dev): \(e.code)") }
        }
        var s = state
        if !records.isEmpty { s = RemovalRecords.apply(s, incoming: records, selfID: state.deviceID).state }
        guard Set(ids.filter { !have.contains($0) }).isSubset(of: RemovalRecords.removedDeviceIDs(s)) else {
            throw LanSyncError("removal-records-full", "this device cannot remove more devices")
        }
        // Lost or stolen in a Wi-Fi-only group (desktop `drop_lan_peers(key_known=True)`): the device keeps the key, so
        // a cloud folder added later gets a fresh one (`FolderSync.needsFreshKey`). Checked on the state before the
        // records (which already revoke the peers they name).
        let live = Set(state.lanPeers.filter { !$0.revoked }.map(\.deviceID))
        if keyKnown && !s.hasFolder && !live.isDisjoint(with: ids) { s.lanRemoved = true }
        for dev in ids {
            guard let i = s.lanPeers.firstIndex(where: { $0.deviceID == dev }) else { continue }
            s.lanPeers[i].revoked = true
            s.heirPeers.removeAll { $0 == dev }
            s.iconPeers.removeAll { $0 == dev }
        }
        return s
    }

    /// Saves `droppingPeers` in one commit; whether anything changed. `not-joined`, `rejoin-required` (another
    /// installation), the `droppingPeers` refusals, or the commit's error.
    @discardableResult
    public static func dropPeers(_ remove: [String], store: any ItemStore, installID: String, now: Int64,
                                 keyKnown: Bool = false) throws -> Bool {
        let snap = try store.load()
        guard let state = snap.sync else { throw LanSyncError("not-joined") }
        guard state.installID == installID else { throw LanSyncError("rejoin-required", "install-mismatch") }
        let next = try droppingPeers(remove, in: state, now: now, keyKnown: keyKnown)
        guard next != state else { return false }
        try store.commit(StoreChange(baseRevision: snap.revision, records: snap.records, meta: snap.meta, sync: next))
        return true
    }

    static func commit(_ store: any ItemStore, _ snap: StoreSnapshot, _ state: SyncGroupState) -> Bool {
        (try? store.commit(StoreChange(baseRevision: snap.revision, records: snap.records, meta: snap.meta, sync: state))) != nil
    }
}
