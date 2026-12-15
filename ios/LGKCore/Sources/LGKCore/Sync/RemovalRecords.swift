import Foundation

/// A removal record that is not accepted (desktop `removal_records.RecordError`); `code` is one of `malformed`,
/// `wrong-group`, `self-signed`, `unknown-signer`, `removed-signer`, `bad-signature`.
public struct RemovalRecordError: Error, Equatable, Sendable, CustomStringConvertible {
    public let code: String
    public init(_ code: String) { self.code = code }
    public var description: String { code }
}

/// One parsed removal record; `raw` is its exact bytes (stored and relayed as received).
public struct RemovalRecord: Equatable, Sendable {
    public let kind: String
    public let groupID: String
    public let deviceID: String
    public let epoch: Int64
    public let signer: String
    public let issuedAt: Int64
    public let raw: [UInt8]
}

/// Removal records v2 (desktop `localvault.sync.removal_records`; format `docs/formats/REMOVAL_RECORDS_V2.md`):
/// "device X was removed from this group", signed by the device that removed it.
///
/// A record reaches every device of the group through the folder (`LocalGateKeys Sync/removed/<id>.lgkrec`) and over
/// Wi-Fi (`removals` message); a device that accepts one stops syncing with the removed device. Unlike a removal
/// notice (format 1) a record never leads to an erase and has no epoch replay guard: removed ids never come back.
///
///     {"format":2,"kind":"drop"|"lost","group_id","device_id","epoch","signer","issued_at","sig"}
///
/// Canonical JSON, at most 4096 bytes; `sig` is standard base64 of the Ed25519 signature over `label +
/// canonical_json(body)`. `drop`: a plain removal at `epoch` (no key change); `lost`: one that came with the
/// rotation to `epoch`.
public enum RemovalRecords {
    public static let format: Int64 = 2
    public static let label = Array("localgatekeys|sync|removal-record|v2|".utf8)
    public static let suffix = ".lgkrec"
    public static let maxRecordBytes = 4096
    /// At most this many kept records per group (desktop `MAX_RECORDS`).
    public static let maxRecords = 512
    /// At most this many kept records per signer (desktop `MAX_PER_SIGNER`).
    public static let maxPerSigner = 64
    /// At most this many pinned record-signing keys (`SyncGroupState.recordSigners`, desktop `MAX_RECORD_SIGNERS`).
    public static let maxRecordSigners = 128
    /// At most this many `removed/*.lgkrec` files read per run (desktop `MAX_RECORD_FILES`).
    public static let maxRecordFiles = 1024
    /// The `features` entry of a build that reads removal records and the key handover over Wi-Fi.
    public static let feature = "removal-v2"
    /// The issue a run reports when a kept record names this device (detail: the signer). Never an erase.
    public static let issueKind = "removed-by-device"
    public static let kinds = ["drop", "lost"]
    static let fields: Set<String> = ["format", "kind", "group_id", "device_id", "epoch", "signer", "issued_at", "sig"]

    /// Folder path of the record for `deviceID`; nil unless the id is a safe file name.
    public static func path(_ deviceID: String) -> String? {
        Identifier.isSafeDeviceFile(deviceID) ? "\(RemovalNotice.removedDir)/\(deviceID)\(suffix)" : nil
    }

    static func same(_ a: String, _ b: String) -> Bool { RemovalNotice.same(a, b) }

    static func bodyOK(kind: String, groupID: String, deviceID: String, epoch: Int64, signer: String, issuedAt: Int64) -> Bool {
        kinds.contains { same($0, kind) } && Identifier.isValid(groupID) && Identifier.isValid(deviceID)
            && Identifier.isValid(signer) && RemovalNotice.isInt(epoch) && epoch != 0 && RemovalNotice.isInt(issuedAt)
    }

    static func body(kind: String, groupID: String, deviceID: String, epoch: Int64, signer: String,
                     issuedAt: Int64) -> [String: JSONValue] {
        ["format": .int(format), "kind": .string(kind), "group_id": .string(groupID), "device_id": .string(deviceID),
         "epoch": .int(epoch), "signer": .string(signer), "issued_at": .int(issuedAt)]
    }

    /// The record bytes that `identity` removed `deviceID` from `groupID` (`kind`, at `epoch`), desktop `make_record`.
    /// `malformed` for a bad field, `self-signed` when `deviceID` is the signer.
    public static func make(identity: DeviceIdentity, kind: String, groupID: String, deviceID: String, epoch: Int64,
                            issuedAt: Int64) throws -> [UInt8] {
        let signer = identity.deviceID
        guard bodyOK(kind: kind, groupID: groupID, deviceID: deviceID, epoch: epoch, signer: signer, issuedAt: issuedAt) else {
            throw RemovalRecordError("malformed")
        }
        guard !same(signer, deviceID) else { throw RemovalRecordError("self-signed") }
        var o = body(kind: kind, groupID: groupID, deviceID: deviceID, epoch: epoch, signer: signer, issuedAt: issuedAt)
        let sig: [UInt8]
        do { sig = try identity.sign(label + (try CanonicalJSON.encode(.object(o), dialect: .utf8))) } catch {
            throw RemovalRecordError("malformed")
        }
        guard sig.count == 64 else { throw RemovalRecordError("malformed") }
        o["sig"] = .string(Base64.encode(sig))
        return try CanonicalJSON.encode(.object(o), dialect: .utf8)
    }

    static func parseFull(_ raw: [UInt8]) throws -> (record: RemovalRecord, message: [UInt8], signature: [UInt8]) {
        guard raw.count <= maxRecordBytes, case .object(let o)? = try? CanonicalJSON.parse(raw), Set(o.keys) == fields,
              o["format"] == .int(format), case .string(let sigText)? = o["sig"],
              case .string(let kind)? = o["kind"],
              case .string(let group)? = o["group_id"], case .string(let device)? = o["device_id"],
              case .string(let signer)? = o["signer"],
              case .int(let epoch)? = o["epoch"], case .int(let issued)? = o["issued_at"],
              bodyOK(kind: kind, groupID: group, deviceID: device, epoch: epoch, signer: signer, issuedAt: issued),
              // One byte form per record: stored and relayed as received.
              (try? CanonicalJSON.encode(.object(o), dialect: .utf8)) == raw,
              let sig = try? Base64.decodeStrict(sigText), sig.count == 64 else { throw RemovalRecordError("malformed") }
        var b = o; b["sig"] = nil
        guard let signed = try? CanonicalJSON.encode(.object(b), dialect: .utf8) else { throw RemovalRecordError("malformed") }
        let record = RemovalRecord(kind: kind, groupID: group, deviceID: device, epoch: epoch, signer: signer,
                                   issuedAt: issued, raw: raw)
        return (record, label + signed, sig)
    }

    /// The record `raw` if its shape is valid (signature NOT checked); else `malformed` (desktop `parse_record`).
    public static func parse(_ raw: [UInt8]) throws -> RemovalRecord { try parseFull(raw).record }

    /// The record `raw` if it is of `groupID` and signed by one of `signers` (device id -> raw 32-byte Ed25519 key),
    /// naming another device (desktop `verify_record`); checks in the order `malformed`, `wrong-group`, `self-signed`,
    /// `unknown-signer`, `bad-signature`.
    public static func verify(_ raw: [UInt8], groupID: String, signers: [String: [UInt8]]) throws -> RemovalRecord {
        let (record, message, sig) = try parseFull(raw)
        guard same(record.groupID, groupID) else { throw RemovalRecordError("wrong-group") }
        guard !same(record.signer, record.deviceID) else { throw RemovalRecordError("self-signed") }
        guard let key = signers.first(where: { same($0.key, record.signer) })?.value, key.count == 32 else {
            throw RemovalRecordError("unknown-signer")
        }
        guard DeviceIdentity.verify(signature: sig, message: message, publicKey: key) else {
            throw RemovalRecordError("bad-signature")
        }
        return record
    }

    /// `removed-signer` if a record in `kept` removed `record`'s signer (desktop `check_signer_not_removed`).
    public static func checkSignerNotRemoved(_ record: RemovalRecord, kept: [RemovalRecord]) throws {
        if kept.contains(where: { same($0.deviceID, record.signer) }) { throw RemovalRecordError("removed-signer") }
    }

    /// The result of `merge` (desktop `removal_records.Merged`).
    ///
    /// `kept`: every kept record (the known ones first, in their order, then the new ones); `new`: the records of
    /// `incoming` newly accepted; `conflicts`: (a, b) pairs of devices that removed each other, both kept, where at
    /// least one of the two records is new (`removal-conflict`); `refused`: verified incoming records refused because
    /// another record (or the rotation note) names their signer (`removed-signer`); `full`: verified incoming records
    /// not kept because their signer or the group is over its quota (`removal-records-full`).
    public struct Merged: Equatable, Sendable {
        public var kept: [[UInt8]]
        public var new: [RemovalRecord]
        public var conflicts: [(String, String)] = []
        public var refused: [RemovalRecord] = []
        public var full: [RemovalRecord] = []

        public static func == (a: Merged, b: Merged) -> Bool {
            a.kept == b.kept && a.new == b.new && a.refused == b.refused && a.full == b.full
                && a.conflicts.map { [$0.0, $0.1] } == b.conflicts.map { [$0.0, $0.1] }
        }
    }

    static func less(_ a: String, _ b: String) -> Bool { Array(a.utf8).lexicographicallyPrecedes(Array(b.utf8)) }

    /// Desktop `_order`: (device_id, signer, raw bytes), compared as bytes.
    static func ordered(_ a: RemovalRecord, _ b: RemovalRecord) -> Bool {
        if !same(a.deviceID, b.deviceID) { return less(a.deviceID, b.deviceID) }
        if !same(a.signer, b.signer) { return less(a.signer, b.signer) }
        return a.raw.lexicographicallyPrecedes(b.raw)
    }

    /// Merge `incoming` records into the `known` ones (desktop `merge`); the result does not depend on the order of
    /// either.
    ///
    /// `known` holds records this device accepted earlier: each one whose shape is valid and whose group is `groupID`
    /// is kept as is (no signer lookup, no `removed-signer` check; the first per device, at most `maxRecords`), so an
    /// accepted removal is permanent whatever happens to its signer later.
    ///
    /// `incoming`: every record is verified against `signers` first (failures are skipped silently). A verified record
    /// naming a device a known record names is a replay or a duplicate (not new). A record whose signer is in
    /// `noteRemoved` (the ids of the bound rotation note) is refused. The rest are refused when a known record names
    /// their signer and is not their mirror image, or when another of them names their signer, unless every such
    /// record is the mirror image (mutual removal: both kept, reported as a conflict, both devices out). Of the records
    /// left, one per device is kept, taken in (device_id, signer, raw bytes) order, while its signer has fewer than
    /// `maxPerSigner` kept records and the group fewer than `maxRecords`; a record over a quota is reported in `full`.
    /// Nothing depends on `issued_at`.
    public static func merge(known: [[UInt8]], incoming: [[UInt8]], groupID: String, signers: [String: [UInt8]],
                             noteRemoved: Set<String> = []) -> Merged {
        var kept: [RemovalRecord] = []
        for raw in known {
            if kept.count >= maxRecords { break }
            guard let record = try? parse(raw) else { continue }
            if same(record.groupID, groupID) && !kept.contains(where: { same($0.deviceID, record.deviceID) }) {
                kept.append(record)
            }
        }
        let knownIDs = Set(kept.map(\.deviceID))
        var knownByDevice: [String: RemovalRecord] = [:]
        for r in kept { knownByDevice[r.deviceID] = r }
        var verified: [RemovalRecord] = []
        var seen: Set<[UInt8]> = []
        for raw in incoming {
            guard let record = try? verify(raw, groupID: groupID, signers: signers) else { continue }
            if !knownIDs.contains(record.deviceID) && seen.insert(record.raw).inserted { verified.append(record) }
        }
        var refused: [RemovalRecord] = []
        var live: [RemovalRecord] = []
        for record in verified {
            if noteRemoved.contains(record.signer) {
                refused.append(record)  // the rotation note removed its signer: no mirror
            } else if let namer = knownByDevice[record.signer], !same(namer.signer, record.deviceID) {
                refused.append(record)  // a known record removed its signer
            } else {
                live.append(record)  // its signer is not removed, or only by this record's mirror
            }
        }
        var candidates: [RemovalRecord] = []
        for record in live {
            let namers = live.filter { same($0.deviceID, record.signer) }
            if !namers.isEmpty && !namers.allSatisfy({ same($0.signer, record.deviceID) }) {
                refused.append(record)
            } else {
                candidates.append(record)
            }
        }
        var perSigner: [String: Int] = [:]
        for r in kept { perSigner[r.signer, default: 0] += 1 }
        var new: [RemovalRecord] = []
        var full: [RemovalRecord] = []
        var taken: Set<String> = []
        for record in candidates.sorted(by: ordered) {
            if taken.contains(record.deviceID) { continue }  // another signer's record for this device was kept
            if perSigner[record.signer, default: 0] >= maxPerSigner || kept.count >= maxRecords {
                full.append(record)
                continue
            }
            kept.append(record)
            new.append(record)
            taken.insert(record.deviceID)
            perSigner[record.signer, default: 0] += 1
        }
        var byDevice: [String: RemovalRecord] = [:]
        for r in kept { byDevice[r.deviceID] = r }
        let fresh = Set(new.map(\.raw))
        var pairs: Set<[String]> = []
        for r in kept {
            guard let other = byDevice[r.signer], same(other.signer, r.deviceID),
                  fresh.contains(r.raw) || fresh.contains(other.raw) else { continue }
            pairs.insert([r.deviceID, r.signer].sorted(by: less))
        }
        let conflicts = pairs.sorted { less($0[0], $1[0]) || (same($0[0], $1[0]) && less($0[1], $1[1])) }
            .map { ($0[0], $0[1]) }
        return Merged(kept: kept.map(\.raw), new: new, conflicts: conflicts, refused: refused.sorted(by: ordered),
                      full: full)
    }

    /// (`known` without the records a rotation overrode, those records), in `known`'s order (desktop `void_by_note`).
    ///
    /// A known record of `groupID` is voided when its signer is in `noteRemoved` (the ids of a verified rotation note)
    /// and the device it names is in `members` (the key file of the note's epoch) and not in `noteRemoved`. Every other
    /// record is kept as it is (one that does not parse, or of another group, too: `merge` drops it).
    public static func voidByNote(_ known: [[UInt8]], groupID: String, noteRemoved: Set<String>,
                                  members: Set<String>) -> (kept: [[UInt8]], voided: [RemovalRecord]) {
        guard !noteRemoved.isEmpty else { return (known, []) }
        var kept: [[UInt8]] = []
        var voided: [RemovalRecord] = []
        for raw in known {
            guard let record = try? parse(raw) else { kept.append(raw); continue }
            if same(record.groupID, groupID) && noteRemoved.contains(record.signer) && members.contains(record.deviceID)
                && !noteRemoved.contains(record.deviceID) {
                voided.append(record)
            } else {
                kept.append(raw)
            }
        }
        return (kept, voided)
    }

    // MARK: sync group state

    /// The raw 32-byte key of canonical standard base64 `value`, else nil (desktop `_b64_key`).
    static func b64Key(_ value: String?) -> [UInt8]? {
        guard let value, let raw = try? Base64.decodeStrict(value), raw.count == 32 else { return nil }
        return raw
    }

    /// The record bytes of `state.removals` (desktop `_stored`); an entry that is not base64 is skipped.
    static func stored(_ state: SyncGroupState) -> [[UInt8]] {
        state.removals.compactMap { try? Base64.decodeStrict($0) }
    }

    /// The records `state` keeps for its own group, in stored order.
    static func kept(_ state: SyncGroupState) -> [RemovalRecord] {
        stored(state).compactMap { try? parse($0) }.filter { same($0.groupID, state.groupID) }
    }

    /// The device ids named by the records `state` keeps (removed devices: never synced with again).
    public static func removedDeviceIDs(_ state: SyncGroupState) -> Set<String> {
        Set(kept(state).map(\.deviceID))
    }

    /// The signer of a kept record naming this device, else nil (`removed-by-device`).
    public static func removedBy(_ state: SyncGroupState) -> String? {
        kept(state).first { same($0.deviceID, state.deviceID) }?.signer
    }

    /// `deviceID` is named by kept records of kind `drop` only (a plain removal, never `lost`; desktop
    /// `removal_records.plainly_removed`). Its Wi-Fi hello is still accepted, only so that it can fetch the records and
    /// learn that it was removed (`docs/formats/LAN_SYNC_V3.md` section 7); a `lost` record refuses it at the hello.
    /// Also refused (security re-review 2026-11-27, desktop `plainly_removed`): while `lanRemoved` is set (a lost
    /// removal without a cloud folder also writes `drop`, and the flag does not say which device), and a record older
    /// than the key's epoch (a password change since cut the device off).
    public static func plainlyRemoved(_ state: SyncGroupState, _ deviceID: String) -> Bool {
        guard !same(deviceID, state.deviceID), !state.lanRemoved else { return false }
        let named = kept(state).filter { same($0.deviceID, deviceID) }
        return !named.isEmpty && named.allSatisfy { $0.kind == "drop" && $0.epoch >= state.epoch }
    }

    /// Device id -> base64 signing key of each member of `state`'s stored keyring of this group (desktop `_ring_keys`):
    /// valid ids with a valid 32-byte key only.
    public static func ringKeys(_ state: SyncGroupState) -> [String: String] {
        // Desktop `parse_keyring`: JSON only (the stored keyring was accepted when it was saved).
        guard let bytes = state.keyring, bytes.count <= Keyring.maxKeyringBytes,
              let ring = try? CanonicalJSON.parse(bytes), case .object(let o) = ring,
              let group = Keyring.str(o["group_id"]), same(group, state.groupID) else { return [:] }
        return Keyring.memberSigningKeys(ring).filter { Identifier.isValid($0.key) && b64Key($0.value) != nil }
    }

    /// The ids of `keys` (device id -> base64 signing key, from a keyring) whose key differs from the one pinned in
    /// `state.recordSigners` (desktop `changed_signers`).
    public static func changedSigners(_ state: SyncGroupState, _ keys: [String: String]) -> Set<String> {
        var out: Set<String> = []
        for (dev, key) in keys where dev != state.deviceID {
            if let pin = state.recordSigners[dev], pin != key { out.insert(dev) }
        }
        return out
    }

    /// `state` with a pin in `recordSigners` for each member of `keys` (default: the stored keyring) that has none
    /// yet: the first signing key seen per member (desktop `pin_signers`). A pin is never replaced here (only
    /// `repinSigners`, when the user confirms the member). When the map would exceed `maxRecordSigners`, pins of ids
    /// that are neither a member of the stored keyring or `keys` nor a Wi-Fi peer are dropped first; a pin that still
    /// does not fit is not added (that member stays an untrusted signer).
    public static func pinSigners(_ state: SyncGroupState, _ keys: [String: String]? = nil) -> SyncGroupState {
        let keys = keys ?? ringKeys(state)
        let missing = keys.filter {
            $0.key != state.deviceID && state.recordSigners[$0.key] == nil && Identifier.isValid($0.key)
                && b64Key($0.value) != nil
        }
        guard !missing.isEmpty else { return state }
        var pins = state.recordSigners
        if pins.count + missing.count > maxRecordSigners {
            let live = Set(ringKeys(state).keys).union(keys.keys).union(state.lanPeers.map(\.deviceID))
            pins = pins.filter { live.contains($0.key) }
        }
        for (dev, key) in missing.sorted(by: { less($0.key, $1.key) }) {
            if pins.count >= maxRecordSigners { break }
            pins[dev] = key
        }
        var s = state
        s.recordSigners = pins
        return s
    }

    /// `state` with the pins of `deviceIDs` set to their key in the stored keyring (the user confirmed them with
    /// **These are my devices**; desktop `repin_signers`).
    public static func repinSigners(_ state: SyncGroupState, _ deviceIDs: some Sequence<String>) -> SyncGroupState {
        let keys = ringKeys(state)
        var pins = state.recordSigners
        for dev in deviceIDs where dev != state.deviceID {
            if let key = keys[dev] { pins[dev] = key }
        }
        guard pins != state.recordSigners, pins.count <= maxRecordSigners else { return state }
        var s = state
        s.recordSigners = pins
        return s
    }

    /// Desktop `_signer_keys`. `withRemoved`: also the pinned keys of removed devices (only to see their records and
    /// refuse them as `removed-signer`, never to accept them). `paired`: the phone's QR-paired host, pinned in the
    /// Keychain outside `lanPeers`; it counts as an unrevoked Wi-Fi peer with its pinned key (as Android's `paired`).
    static func signerKeys(_ state: SyncGroupState, paired: PinnedPeer? = nil, withRemoved: Bool) -> [String: [UInt8]] {
        let ownID = state.deviceID
        var candidates: [String: Set<[UInt8]>] = [:]
        var revoked: Set<String> = []
        let removed = removedDeviceIDs(state)
        // A state from before member tracking (`membersEpoch` 0, desktop None): nobody confirmed its members.
        if state.membersEpoch != 0 {
            let unconfirmed = Set(state.unackedMembers)
            for (dev, key) in ringKeys(state) {
                if let raw = b64Key(key), !unconfirmed.contains(dev), state.recordSigners[dev] == key {
                    candidates[dev, default: []].insert(raw)
                }
            }
        }
        if withRemoved {
            for dev in removed {
                if let raw = b64Key(state.recordSigners[dev]) { candidates[dev, default: []].insert(raw) }
            }
        }
        for peer in state.lanPeers where Identifier.isValid(peer.deviceID) {
            if peer.revoked && !(withRemoved && removed.contains(peer.deviceID)) {
                revoked.insert(peer.deviceID)
                continue
            }
            if peer.signingPublic.count == 32 { candidates[peer.deviceID, default: []].insert(peer.signingPublic) }
        }
        if let paired, Identifier.isValid(paired.deviceID), same(paired.groupID, state.groupID),
           paired.signingPublic.count == 32 {
            candidates[paired.deviceID, default: []].insert(paired.signingPublic)
        }
        var out: [String: [UInt8]] = [:]
        for (dev, keys) in candidates where keys.count == 1 && dev != ownID && !revoked.contains(dev)
            && (withRemoved || !removed.contains(dev)) {
            out[dev] = keys.first
        }
        out[ownID] = state.identity.signingPublicKey
        return out
    }

    /// Device id -> raw Ed25519 key of every device whose removal records `state`'s device accepts (desktop
    /// `trusted_signers`): this device's own key; the members of the stored keyring of this group whose signing key
    /// equals the one pinned for them in `recordSigners`, except `unackedMembers`, and none while the state has not
    /// recorded its members (`membersEpoch` 0); the unrevoked `lanPeers` (the key pinned at pairing); and `paired`, the
    /// phone's QR-paired host (its key pinned at pairing, kept in the Keychain). An id with a kept record, a revoked
    /// `lanPeers` entry, or two different keys from these sources is left out; no source can replace this device's own
    /// key.
    public static func trustedSigners(_ state: SyncGroupState, paired: PinnedPeer? = nil) -> [String: [UInt8]] {
        signerKeys(state, paired: paired, withRemoved: false)
    }

    /// The rotation note `state` holds for its own group, epoch and key, verified; else nil (desktop `held_note`: the
    /// Wi-Fi handover gate, any note of this epoch, bound or not).
    public static func heldNote(_ state: SyncGroupState) -> RotationNote? {
        guard let raw = state.rotationNote, let gk = try? state.groupKey() else { return nil }
        return try? RotationNote.verify(raw, gk)
    }

    /// The held note when it came together with this epoch's key (`noteBound`) and does not list this device, else
    /// nil (desktop `bound_note`): the only held note that refuses records (security re-review R3-C1).
    public static func boundNote(_ state: SyncGroupState) -> RotationNote? {
        guard state.noteBound, let note = heldNote(state), !note.removed.contains(state.deviceID) else { return nil }
        return note
    }

    /// The member ids of `state`'s stored key file when it is of this group and of `epoch`, else none (desktop
    /// `ring_members`: the ids `member_signing_keys` lists).
    public static func ringMembers(_ state: SyncGroupState, epoch: Int64) -> Set<String> {
        guard let bytes = state.keyring, bytes.count <= Keyring.maxKeyringBytes,
              let ring = try? CanonicalJSON.parse(bytes), case .object(let o) = ring,
              Keyring.str(o["group_id"]) == state.groupID, Keyring.int(o["epoch"]) == epoch else { return [] }
        return Set(Keyring.memberSigningKeys(ring).keys)
    }

    /// True when `note` (verified under its epoch's key by the caller) may refuse and void records on `state`'s
    /// device, decided when the device takes the note's key (desktop `note_authority`, security re-review R4-I1).
    ///
    /// A key change is not signed, so any holder of the previous key (a device removed without a new sync password
    /// included) can make one and write its note. The note counts only when its `signer` is a trusted record signer
    /// here (`trustedSigners`: this device itself, a pinned and confirmed member of the accepted key file, an
    /// unrevoked Wi-Fi peer; never a removed device) whose key signed it, when it lists neither this device nor its
    /// signer, and when no record of `incoming` verified against the trusted signers names its signer (records
    /// arriving in the same run or message: which came first is unknown, so the note gets no say). With `members` (the
    /// key file of the note's epoch) a note that lists one of them has none either: a genuine rotation never lists a
    /// device its key file keeps (security re-review R6-M1, rule 2).
    public static func noteAuthority(_ state: SyncGroupState, _ note: RotationNote, incoming: [[UInt8]] = [],
                                     members: Set<String>? = nil, paired: PinnedPeer? = nil) -> Bool {
        if note.removed.contains(state.deviceID) || note.removed.contains(note.signer) { return false }
        if let members, !members.isDisjoint(with: note.removed) { return false }
        let signers = trustedSigners(state, paired: paired)
        guard let key = signers.first(where: { same($0.key, note.signer) })?.value, note.signedBy(key) else {
            return false
        }
        for raw in incoming {
            if let record = try? verify(raw, groupID: state.groupID, signers: signers), same(record.deviceID, note.signer) {
                return false
            }
        }
        return true
    }

    /// True when a record of `incoming` that verifies against `signers` names `noteSigner` (desktop `names_signer`):
    /// a bound note signed by that device loses its authority for good (security re-review R5-M1).
    public static func namesSigner(_ incoming: [[UInt8]], groupID: String, signers: [String: [UInt8]],
                                   noteSigner: String) -> Bool {
        incoming.contains { raw in
            guard let record = try? verify(raw, groupID: groupID, signers: signers) else { return false }
            return same(record.deviceID, noteSigner)
        }
    }

    /// The result of `apply` (desktop `Applied`): the new state, the records newly accepted, and the reports:
    /// `removal-conflict` "<a>: <b>" (two devices removed each other, both are out), `removal-records-full`
    /// "<signer>: <device>" (a record not kept: over quota), `removal-refused` "<signer>" (a record naming this device
    /// refused because its signer was removed), `removal-refused-member` "<signer>" (once per signer: a refused record
    /// naming another current member), `removal-refused-note` "<signer>" (once per signer, instead of the two before:
    /// its records naming this device or a current member were refused only because the bound note lists it),
    /// `removal-voided` "<signer>: <device>" (a known record a rotation note overrode: that device is back),
    /// `removal-note-dropped` "<note signer>" (once: the bound note lost its authority). `voided`: those records
    /// (`voidByNote`). `bound`: the caller's `note` had authority (`noteAuthority`) and was used; the caller keeps it
    /// as `noteBound`. `dropped`: the held bound note lost its authority in this call (`noteBound` is false in
    /// `state`): the caller saves `state` even when nothing is new.
    public struct Applied: Equatable, Sendable {
        public var state: SyncGroupState
        public var new: [RemovalRecord]
        public var issues: [SyncIssue] = []
        public var voided: [RemovalRecord] = []
        public var bound = false
        public var dropped = false
    }

    /// `state` with `incoming` merged into `removals` (`merge`), with the reports (desktop `apply`).
    ///
    /// Only `state.removals` are known; every record of `incoming` is verified against `trustedSigners(state)` plus the
    /// pinned keys of removed devices (seen and refused as `removed-signer`, never accepted). For each new record
    /// naming another device, its `lanPeers` entry is marked revoked and it is dropped from `members`,
    /// `unackedMembers`, `rekeyPeers`, `collectionPeers`, `heirPeers`, `iconPeers`, `attachmentPeers` and `witnessPeers`. A record
    /// naming `selfID` is kept and returned (the caller reports `removed-by-device`); nothing about this device
    /// changes.
    ///
    /// Rotation note (re-review rounds 3 to 5): records signed by an id the note lists are refused. The note is
    /// `note` when the caller takes a new epoch's key together with it (its own rotation, the folder run that adopts a
    /// newer key file, a Wi-Fi `key-update`) and it has authority here (`noteAuthority` with `incoming`: a trusted
    /// signer that no record removes signed it), else the held note only when it is bound (`boundNote`); a note
    /// listing this device is ignored. Voiding happens only in that adopting call, with `members` (the member ids of the new
    /// epoch's key file): the known records the note overrides are dropped and reported `removal-voided`; each device
    /// they named is no longer removed (its `lanPeers` entry is un-revoked unless another kept record still names it).
    /// Without `members` (a Wi-Fi-only group) nothing is voided.
    ///
    /// A held bound note loses its authority for good (`noteBound` false in the returned state, reported
    /// `removal-note-dropped` once, `dropped`) as soon as a record of `incoming` that verifies against the trusted
    /// signers names the note's signer, even one signed by a device the note lists (security re-review R5-M1: the
    /// signer may have suppressed that record before minting the key change). This merge already runs without the
    /// note, so the records it refused are accepted when they arrive again. A device the note lists counts here only as
    /// a member of the note epoch's stored key file (`ringMembers`, security re-review R6-M1, rule 1): a lost
    /// Wi-Fi-only device, still a trusted Wi-Fi peer while its record is suppressed, cannot end its remover's binding.
    /// With `members` an adopted note that lists one of them has no authority (rule 2, `noteAuthority`).
    ///
    /// `paired`: the phone's QR-paired host, a trusted signer as an unrevoked Wi-Fi peer (`trustedSigners`).
    public static func apply(_ state: SyncGroupState, incoming: [[UInt8]], selfID: String, note: RotationNote? = nil,
                             members: Set<String>? = nil, paired: PinnedPeer? = nil) -> Applied {
        var state = state  // the binding may be dropped below (re-review R5-M1)
        var note = note, members = members
        if let n = note, n.removed.contains(selfID)
            || !noteAuthority(state, n, incoming: incoming, members: members, paired: paired) {
            note = nil  // a genuine note never lists a holder; one without authority only gates the handover
            members = nil
        }
        let bound = note != nil
        var dropped: String?
        if note == nil {
            note = boundNote(state)
            members = nil
            if let held = note {
                // Re-review R6-M1, rule 1: a device the note lists may end it only as a member of its epoch's key file.
                let keptIn = ringMembers(state, epoch: held.epoch)
                let enders = trustedSigners(state, paired: paired).filter {
                    !held.removed.contains($0.key) || keptIn.contains($0.key)
                }
                if namesSigner(incoming, groupID: state.groupID, signers: enders, noteSigner: held.signer) {
                    dropped = held.signer  // re-review R5-M1: for good, saved by the caller
                    note = nil
                    state.noteBound = false
                }
            }
        }
        let noteRemoved = Set(note?.removed ?? [])
        let (known, voided) = voidByNote(stored(state), groupID: state.groupID, noteRemoved: noteRemoved,
                                         members: members ?? [])
        let merged = merge(known: known, incoming: incoming, groupID: state.groupID,
                           signers: signerKeys(state, paired: paired, withRemoved: true), noteRemoved: noteRemoved)
        var issues = merged.conflicts.map { SyncIssue("removal-conflict", "\($0.0): \($0.1)") }
        issues += merged.full.map { SyncIssue("removal-records-full", "\($0.signer): \($0.deviceID)") }
        // Re-review R4-M2: a refused record naming another current member (key-file members and unrevoked Wi-Fi
        // peers, not this device and not a removed one), once per signer.
        var current = Set(state.members).union(state.lanPeers.filter { !$0.revoked }.map(\.deviceID))
        // The phone's QR-paired host counts as an unrevoked Wi-Fi peer (a listed entry wins).
        if let paired, Identifier.isValid(paired.deviceID), same(paired.groupID, state.groupID),
           !state.lanPeers.contains(where: { $0.deviceID == paired.deviceID }) {
            current.insert(paired.deviceID)
        }
        current.subtract(removedDeviceIDs(state))
        current.remove(selfID)
        let out = Set(merged.kept.compactMap { try? parse($0).deviceID })
        // Re-review R5-M2: a signer refused only because the bound note lists it was left out by a key change; it is
        // no removed device.
        let listed = Set(merged.refused.filter {
            noteRemoved.contains($0.signer) && !out.contains($0.signer)
                && (same($0.deviceID, selfID) || current.contains($0.deviceID))
        }.map(\.signer))
        issues += merged.refused.filter { same($0.deviceID, selfID) && !listed.contains($0.signer) }
            .map { SyncIssue("removal-refused", $0.signer) }
        let others = Set(merged.refused.filter { current.contains($0.deviceID) && !listed.contains($0.signer) }
            .map(\.signer)).sorted(by: less)
        issues += others.map { SyncIssue("removal-refused-member", $0) }
        issues += listed.sorted(by: less).map { SyncIssue("removal-refused-note", $0) }
        issues += voided.map { SyncIssue("removal-voided", "\($0.signer): \($0.deviceID)") }
        if let dropped { issues.append(SyncIssue("removal-note-dropped", dropped)) }
        guard !merged.new.isEmpty || !voided.isEmpty else {
            return Applied(state: state, new: [], issues: issues, bound: bound, dropped: dropped != nil)
        }
        let gone = Set(merged.new.map(\.deviceID).filter { !same($0, selfID) })
        let back = Set(voided.map(\.deviceID)).subtracting(out)
        func keep(_ ids: [String]) -> [String] { ids.filter { !gone.contains($0) } }
        var s = state
        s.removals = merged.kept.map { Base64.encode($0) }
        for i in s.lanPeers.indices {
            if gone.contains(s.lanPeers[i].deviceID) {
                s.lanPeers[i].revoked = true
            } else if back.contains(s.lanPeers[i].deviceID) {
                s.lanPeers[i].revoked = false
            }
        }
        s.members = keep(s.members)
        s.unackedMembers = keep(s.unackedMembers)
        s.rekeyPeers = keep(s.rekeyPeers)
        s.collectionPeers = keep(s.collectionPeers)
        s.heirPeers = keep(s.heirPeers)
        s.iconPeers = keep(s.iconPeers)
        s.attachmentPeers = keep(s.attachmentPeers)
        s.witnessPeers = keep(s.witnessPeers)
        return Applied(state: s, new: merged.new, issues: issues, voided: voided, bound: bound, dropped: dropped != nil)
    }
}
