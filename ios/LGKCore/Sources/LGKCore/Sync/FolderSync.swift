import Crypto

/// A folder group operation (join/attach) was refused; `reason` is a stable code (desktop `FolderSyncError`).
public struct FolderSyncError: Error, Equatable, Sendable, CustomStringConvertible {
    public let reason: String
    public let detail: String
    public init(_ reason: String, _ detail: String = "") { self.reason = reason; self.detail = detail }
    public var description: String { detail.isEmpty ? reason : "\(reason): \(detail)" }
}

/// Peer views accepted in one read, plus the counters and sha256 of every file accepted (or recognised as stale).
struct PeerRead {
    var views: [PeerView] = []
    var issues: [SyncIssue] = []
    var seen: [String: Int64] = [:]
    var digests: [String: String] = [:]
    /// Device id -> base64 signing key of every accepted view that carried a valid signature.
    var signers: [String: String] = [:]
    /// Generations and witnesses published with the accepted views (`Witness.observation`).
    var observations: [WitnessObservation] = []
    /// Device id -> view counter of every accepted view that published a generation (format 2 or witness file).
    var witnessed: [String: Int64] = [:]
    /// Device id -> view counter of every accepted signed format-1 view without a matching witness file.
    var unwitnessed: [String: Int64] = [:]
}

/// The cloud-folder transport (desktop `folder_transport.FolderSync`); see that module's docstring for every rule.
///
/// View signatures (audit M-7, R-4): the key a peer's view must be signed with is, in this order, the
/// `signing_public` of its entry in the accepted keyring (`Keyring.memberSigningKeys`), else its LAN-paired
/// key, else the key pinned on first use. A peer with a keyring key or a pin needs a valid signature by that
/// key (`view-unsigned` / `view-forged`). Every keyring key is pinned at once and a pin changes only through
/// the keyring (`signer-changed` when it replaces a different pin); first-use pinning remains only for members
/// whose keyring entry lists no key (format 1, or carried over from it).
///
/// Review rule: the store is committed only after every read and check of a run has succeeded, in ONE
/// `ItemStore.commit`, and only when something changed. A wrong sync password, a keyring that is not
/// trusted or a corrupt peer file therefore never modifies the store. The reserved own-file counter is part
/// of that commit, which happens before the own file is written, so a counter is never reused.
public struct FolderSync {
    public static let staleAfterSeconds: Int64 = SyncMeta.tombstoneMaxAgeDays * 86400
    public static let ownRefreshSeconds: Int64 = 30 * 86400
    public static let maxIgnoredNames = 20
    public static let maxPeersSeen = 64
    public static let maxMembersSeen = 64
    public static let maxInstallID = 128
    /// Highest counter accepted from a device's file without a last-seen counter (desktop `MAX_FILE_COUNTER`).
    public static let maxFileCounter: Int64 = 1 << 40
    /// Largest step above the last accepted counter of a device (desktop `MAX_COUNTER_JUMP`).
    public static let maxCounterJump: Int64 = 1 << 24

    /// `rollback` or `implausible-counter` for a peer file's `counter`, nil to accept it (desktop
    /// `counter_verdict`); `last` is the last counter accepted from that device (nil: none at this epoch).
    public static func counterVerdict(_ counter: Int64, last: Int64?) -> String? {
        guard let last else { return counter > maxFileCounter ? "implausible-counter" : nil }
        if counter < last { return "rollback" }
        return counter - last > maxCounterJump ? "implausible-counter" : nil
    }

    /// Fields cleared on moving to a new epoch: peer counters, digests and signing keys (own key kept), and
    /// `lanRemoved` (a new key: a Wi-Fi peer removed earlier no longer holds it).
    static func epochReset(_ state: SyncGroupState) -> SyncGroupState {
        var out = state
        out.lastSeen = [:]; out.peerDigests = [:]; out.lanRemoved = false
        out.viewSigners = state.viewSigners.filter { $0.key == state.deviceID }
        out.witnessCounters = [:]   // generations themselves survive (they are not tied to the group key)
        return out
    }

    static let restoreKinds: Set<String> = ["tampered", "rollback"]
    static let nextEpochStopReasons: Set<String> = ["tampered", "device-wrap", "key-mismatch"]
    static let rejoinReasons: Set<String> = ["missed-rotation", "not-member"]
    static let tamperReasons: Set<String> = ["device-wrap", "key-mismatch"]
    static let removedOrConflict = SyncIssue(
        "removed-or-conflict", "This device may have been removed from sync. Re-join if that isn't expected.")
    static let rotationConflict = SyncIssue(
        "rotation-conflict", "another device rotated at the same time; re-join with the newest sync password")

    public let access: any FolderAccess
    public let installID: String
    /// Licence keys this build knows (key id -> raw Ed25519 public key).
    public let licenseKeys: [String: [UInt8]]
    /// Device id -> base64 signing key of every LAN-paired peer (desktop `_paired_keys`): the only key that
    /// peer's view signature may carry when the keyring lists none for it, ahead of the signer pinned on first use.
    public let pairedKeys: [String: String]
    /// The phone's QR-paired host (pinned in the Keychain, not in `lanPeers`): a trusted removal-record signer on the
    /// folder run too (`RemovalRecords.trustedSigners`'s `paired`), as an unrevoked Wi-Fi peer is on the desktop.
    public let pairedHost: PinnedPeer?
    /// The unlock session's in-memory peer generations (shared with LAN sync, which saves them throttled):
    /// the check starts from them and a run's commit catches the stored values up.
    public let witnessMemory: WitnessMemory
    /// This device's own attachment files (attachment sync). nil: no capability file is written, received
    /// documents wait (`attachment-missing`) and documents are never published.
    public let attachmentBlobs: (any AttachmentBlobStore)?
    /// The removal watch file next to the vault (desktop `_watch_path`): refreshed from the trusted state on every
    /// run, deleted when the store has no group. nil: no file (a stopped run still checks for a notice).
    public let removalWatch: (any RemovalWatchStore)?
    /// Personal collections (sub-plan 07 Task 5d; desktop `folder_transport` gate): this device writes its signed
    /// `.lgkcol` capability file, and collection states are merged and published only when every other member of the
    /// accepted keyring wrote a valid one (`FeatureCapability`, counter 1). false: the v1 behaviour (no file, no
    /// collection states), what an older app does.
    public let collections: Bool
    /// This device's share records (`CollectionShares`): links it speaks for and read-only collections, applied in
    /// every run.
    public let collectionShares: CollectionShares
    /// Shared collections (sub-plan 07; desktop `FolderSync(share=)`): this folder holds that share group, not the
    /// personal one, and `runOnce` runs it (`runShare`). nil: the personal group (the default; nothing changes for it).
    public let share: Share?
    /// Custom item icons (contract 2026-11-30 I4): this device writes its signed `.lgkicon` capability file, and icon
    /// states are merged and published only when every other member of the accepted keyring wrote a valid one
    /// (`FeatureCapability.Feature.icons`, counter 2). false: no file, no icon states (what an older app does).
    public let icons: Bool
    /// This device's capability pins (`CapabilityPins`; the apps: a file in Application Support). nil: no pin is kept, so
    /// first-kind capability files always count (the behaviour before second-kind files).
    public let capabilityPins: (any CapabilityPinStore)?

    public init(access: any FolderAccess, installID: String, licenseKeys: [String: [UInt8]] = [:],
                pairedKeys: [String: String] = [:], pairedHost: PinnedPeer? = nil,
                witnessMemory: WitnessMemory = WitnessMemory(),
                attachmentBlobs: (any AttachmentBlobStore)? = nil, removalWatch: (any RemovalWatchStore)? = nil,
                collections: Bool = false, collectionShares: CollectionShares = .none, share: Share? = nil,
                icons: Bool = false, capabilityPins: (any CapabilityPinStore)? = nil) throws {
        guard !installID.isEmpty, installID.unicodeScalars.count <= Self.maxInstallID, !installID.contains("\u{0}") else {
            throw FolderSyncError("bad-install-id", "install id must be a non-empty bounded string")
        }
        if let share, !Identifier.isValid(share.groupID) {
            throw FolderSyncError("bad-share", "share group id is malformed")
        }
        self.access = access; self.installID = installID; self.licenseKeys = licenseKeys; self.pairedKeys = pairedKeys
        self.pairedHost = pairedHost
        self.witnessMemory = witnessMemory
        self.attachmentBlobs = attachmentBlobs
        self.removalWatch = removalWatch
        self.collections = collections
        self.collectionShares = collectionShares
        self.share = share
        self.icons = icons
        self.capabilityPins = capabilityPins
    }

    // MARK: keyring

    func readKeyringBytes() throws -> [UInt8] {
        try access.read(FolderLayout.keyringPath, limit: Keyring.maxKeyringBytes + 1)
    }

    /// Writes `data` if the folder still holds `expected` (nil: no keyring), else `keyring-changed`.
    func writeKeyring(_ data: [UInt8], expected: [UInt8]?) throws {
        let current: [UInt8]?
        do { current = try readKeyringBytes() } catch FolderAccessError.notFound { current = nil }
        guard current == expected else { throw FolderSyncError("keyring-changed", "another device changed the keyring; try again") }
        try access.writeAtomic(FolderLayout.keyringPath, data)
    }

    static func keyringKind(_ reason: String) -> String {
        if reason == "group-mismatch" { return "folder-has-other-group" }
        if restoreKinds.contains(reason) { return reason }
        if rejoinReasons.contains(reason) { return "rejoin-required" }
        if tamperReasons.contains(reason) { return "tampered" }
        return "keyring-corrupt"
    }

    /// How long a folder key file one epoch behind the held one counts as cloud lag (desktop
    /// `CLOUD_LAG_GRACE_SECONDS`, fix wave R5); after that the held key file is restored (`keyring-restored`).
    public static let cloudLagGraceSeconds: Int64 = 24 * 3600
    /// The single issue `trustedKeyring` returns for cloud lag (desktop `_CLOUD_LAG`): the run writes and merges
    /// nothing.
    static let cloudLagIssue = SyncIssue("cloud-lag")

    /// (issues, key, ring, ring bytes); key nil means the run must stop. Cloud lag (`cloudLag`) within
    /// `cloudLagGraceSeconds` of `state.cloudLagSince` (0: from `now`) stops with the single issue `cloudLagIssue` and
    /// writes nothing (desktop `_trusted_keyring`); without `now` there is no cloud-lag wait.
    func trustedKeyring(_ state: SyncGroupState, now: Int64? = nil) -> ([SyncIssue], GroupKey?, JSONValue?, [UInt8]?) {
        let raw: [UInt8]
        do { raw = try readKeyringBytes() } catch FolderAccessError.notFound {
            return ([SyncIssue("keyring-missing", FolderLayout.keyringName)], nil, nil, nil)
        } catch {
            return ([SyncIssue("keyring-unreadable", "\(error)")], nil, nil, nil)
        }
        let trusted: GroupKey
        do { trusted = try state.groupKey() } catch { return ([SyncIssue("local-data", "\(error)")], nil, nil, nil) }
        let ring: JSONValue
        do { ring = try Keyring.parse(raw) } catch {
            return ([SyncIssue("keyring-corrupt", "\(error)")], nil, nil, nil)
        }
        do {
            let gk = try Keyring.accept(ring, trusted: trusted, identity: state.identity)
            return ([], gk, ring, raw)
        } catch {
            let reason = (error as? KeyringError)?.reason ?? "keyring-corrupt"
            let kind = Self.keyringKind(reason)
            let detail = reason == kind ? "\(error)" : "\(kind): \(error)"
            let o = Keyring.obj(ring)
            let sameGroup = Keyring.str(o["group_id"]) == trusted.groupID
            let epoch = Keyring.int(o["epoch"])
            if sameGroup && epoch == trusted.epoch + 1 && Self.nextEpochStopReasons.contains(reason) {
                return ([Self.unlisted(ring, state) ? Self.removedOrConflict : Self.rotationConflict], nil, nil, nil)
            }
            if sameGroup && epoch == trusted.epoch && reason == "tampered" && Self.unlisted(ring, state) {
                return ([Self.removedOrConflict], nil, nil, nil)
            }
            if reason == "tampered" && Self.competingRotation(ring, trusted: trusted, state: state) {
                return ([Self.rotationConflict], nil, nil, nil)
            }
            if Self.restoreKinds.contains(kind) && !(epoch.map { $0 > trusted.epoch } ?? false) {
                // The key came over Wi-Fi before the cloud client downloaded the rotator's key file: wait for the
                // folder, never publish the held file (it may have come from a device that made it up).
                if let now, cloudLag(ring, state, trusted: trusted),
                   state.cloudLagSince == 0 || now - state.cloudLagSince < Self.cloudLagGraceSeconds {
                    return ([Self.cloudLagIssue], nil, nil, nil)
                }
                if let (gk, restored) = restoreKeyring(state, trusted: trusted) {
                    return ([SyncIssue("keyring-restored", detail)], gk, restored, state.keyring)
                }
            }
            return ([SyncIssue(kind, detail)], nil, nil, nil)
        }
    }

    /// Re-verify the stored keyring and write it back; nil if that is impossible.
    func restoreKeyring(_ state: SyncGroupState, trusted: GroupKey) -> (GroupKey, JSONValue)? {
        guard let bytes = state.keyring,
              let ring = try? Keyring.parse(bytes),
              let gk = try? Keyring.accept(ring, trusted: trusted, identity: state.identity),
              gk.epoch == trusted.epoch,
              (try? access.writeAtomic(FolderLayout.keyringPath, bytes)) != nil else { return nil }
        return (gk, ring)
    }

    /// True if `ring` does not list this device or lacks its wrap.
    static func unlisted(_ ring: JSONValue, _ state: SyncGroupState) -> Bool {
        let o = Keyring.obj(ring)
        var listed = false, wrapped = false
        if case .array(let members)? = o["members"] {
            listed = members.contains { Keyring.str(Keyring.obj($0)["device_id"]) == state.deviceID }
        }
        if case .object(let wraps)? = o["device_wraps"] { wrapped = wraps[state.deviceID] != nil }
        return !(listed && wrapped)
    }

    /// True if `ring` is at the trusted epoch and our own wrap opens a different key (two rotations from one epoch).
    static func competingRotation(_ ring: JSONValue, trusted: GroupKey, state: SyncGroupState) -> Bool {
        let o = Keyring.obj(ring)
        guard Keyring.str(o["group_id"]) == trusted.groupID, Keyring.int(o["epoch"]) == trusted.epoch,
              (try? Keyring.verifyStructure(ring)) != nil,
              let other = try? Keyring.unwrapDevice(ring, identity: state.identity),
              Keyring.macOK(ring, key: other) else { return false }
        return other.key != trusted.key
    }

    /// `removal-notice` (detail: the signer) when a member this device trusted signed that it was removed (desktop
    /// `_removal_issues`; never throws). Checked only when a run stops without a trusted keyring; the watch file is
    /// refreshed from the trusted state first, so the app's locked check sees the same thing.
    func removalIssues(_ state: SyncGroupState) -> [SyncIssue] {
        guard let fresh = RemovalWatch.derive(state, folder: removalWatch?.folder ?? "") else { return [] }
        let watch = RemovalWatch.refresh(removalWatch, fresh)
        guard let notice = RemovalNotice.check(watch, access: access, installID: installID) else { return [] }
        return [SyncIssue(RemovalNotice.issueKind, notice.signer)]
    }

    /// Writes the signed notice that `deviceID` was removed at `epoch` (desktop `write_removal_notice`); false when
    /// it could not be written. Best effort: the rotation already happened; without the notice the removed device
    /// only stops syncing (it is never erased).
    @discardableResult
    func writeRemovalNotice(_ identity: DeviceIdentity, groupID: String, deviceID: String, epoch: Int64, now: Int64) -> Bool {
        guard let path = RemovalNotice.path(deviceID),
              let data = try? RemovalNotice.make(identity: identity, groupID: groupID, deviceID: deviceID, epoch: epoch,
                                                 issuedAt: now),
              (try? access.writeAtomic(path, data)) != nil else { return false }
        return true
    }

    static func memberIDs(_ ring: JSONValue) -> Set<String> {
        guard case .array(let members)? = Keyring.obj(ring)["members"] else { return [] }
        return Set(members.compactMap { Keyring.str(Keyring.obj($0)["device_id"]) })
    }

    // MARK: device files

    static func ignoredIssue(_ names: [String]) -> SyncIssue {
        let shown = names.prefix(maxIgnoredNames).joined(separator: ", ")
        let more = names.count > maxIgnoredNames ? ", +\(names.count - maxIgnoredNames) more" : ""
        return SyncIssue("ignored-file", "\(names.count) \(names.count == 1 ? "file" : "files"): \(shown)\(more)")
    }

    static func sha256Hex(_ data: [UInt8]) -> String {
        lowerHex(SHA256.hash(data: data))
    }

    /// Reads every peer file; never throws for a single bad file.
    ///
    /// `keyringKeys`: each member's key from the accepted keyring (its views must be signed by it);
    /// `pairedKeys`: the key a LAN-paired device's signature must carry when the keyring lists none;
    /// `signers`: keys pinned on first use (views must be signed by them). Precedence in that order.
    func readPeers(_ gk: GroupKey, ownID: String, members: Set<String>, lastSeen: [String: Int64],
                   digests: [String: String], now: Int64, signers: [String: String] = [:],
                   pairedKeys: [String: String] = [:], keyringKeys: [String: String] = [:]) -> PeerRead {
        // Keyring keys win, and a device with one must be signed (as if pinned).
        let signers = signers.merging(keyringKeys) { $1 }
        let pairedKeys = pairedKeys.merging(keyringKeys) { $1 }
        var out = PeerRead()
        var allowed = Set<String>()
        for m in members.subtracting([ownID]).sorted() {
            if Identifier.isSafeDeviceFile(m) { allowed.insert(m) } else { out.issues.append(SyncIssue("unsafe-member", m)) }
        }
        let names: [String]
        do { names = try access.list(FolderLayout.devicesDir).sorted() } catch FolderAccessError.notFound {
            return out
        } catch {
            out.issues.append(SyncIssue("folder-unreadable", "\(error)"))
            return out
        }
        var ignored: [String] = []
        let suffix = FolderLayout.deviceSuffix
        for name in names {
            if name.hasPrefix(".") && name.hasSuffix(".tmp") { continue }  // an in-flight atomic write
            let dev = name.hasSuffix(suffix) ? String(name.dropLast(suffix.count)) : ""
            if dev == ownID { continue }
            guard allowed.contains(dev), let path = FolderLayout.deviceFile(dev) else { ignored.append(name); continue }
            let raw: [UInt8]
            do { raw = try access.read(path, limit: ViewFile.maxBytes + 1) } catch {
                out.issues.append(SyncIssue("unreadable", "\(name): \(error)"))
                continue
            }
            let view: (header: ViewHeader, states: [ItemState])
            do { view = try ViewFile.decode(raw, key: gk, expectedDeviceID: dev) } catch {
                let reason = (error as? SyncFormatError)?.reason ?? "corrupt"
                let kind = ["epoch-mismatch", "device-mismatch"].contains(reason) ? reason : "corrupt"
                out.issues.append(SyncIssue(kind, "\(name): \(reason)"))
                continue
            }
            let counter = view.header.counter
            let digest = Self.sha256Hex(raw)
            let last = lastSeen[dev]
            if let last, counter < last {
                out.issues.append(SyncIssue("rollback", "\(name): counter \(counter) < \(last)"))
                continue
            }
            if last == counter && (digests[dev] ?? digest) != digest {
                out.issues.append(SyncIssue("suspicious-rewrite", "\(name): counter \(counter) reused"))
                continue
            }
            let signer: String?
            switch checkSignature(dev, name: name, raw: raw, header: view.header, signers: signers, pairedKeys: pairedKeys) {
            case .refused(let issue): out.issues.append(issue); continue
            case .signed(let key): signer = key
            case .unsigned: signer = nil
            }
            if Self.counterVerdict(counter, last: last) != nil {
                out.issues.append(SyncIssue("implausible-counter", "\(name): counter \(counter)"))
                continue
            }
            out.seen[dev] = counter; out.digests[dev] = digest
            if let signer { out.signers[dev] = signer }
            if view.header.writtenAt < now - Self.staleAfterSeconds {
                out.issues.append(SyncIssue("stale-device", name))
                continue
            }
            out.views.append(PeerView(deviceID: dev, states: view.states))
            // Rollback witnesses: a format-2 header, else a matching witness file signed by the view's signer.
            var obs = Witness.observation(view.header)
            if obs == nil, let signer { obs = readWitness(gk, header: view.header, signer: signer) }
            if let obs {
                out.observations.append(obs)
                out.witnessed[dev] = counter
            } else if signer != nil {
                out.unwitnessed[dev] = counter
            }
        }
        if !ignored.isEmpty { out.issues.append(Self.ignoredIssue(ignored)) }
        return out
    }

    /// The observation of a format-1 view from its witness file (desktop `_read_witness`), or nil when the file
    /// is missing, stale, bad, or not signed by `signer` (the base64 key that signed the view). Silent: a cloud
    /// client may upload the witness after the view.
    func readWitness(_ gk: GroupKey, header: ViewHeader, signer: String) -> WitnessObservation? {
        let dev = header.deviceID
        guard let path = FolderLayout.witnessFile(dev), let sigPath = FolderLayout.witnessSignatureFile(dev),
              let raw = try? access.read(path, limit: Witness.maxWitnessBytes + 1),
              let sig = try? access.read(sigPath, limit: ViewSignature.maxBytes + 1),
              let file = try? ViewFile.decode(raw, key: gk, expectedDeviceID: dev, maxBytes: Witness.maxWitnessBytes,
                                              maxRecords: 0),
              let key = try? ViewSignature.verify(sig, raw: raw, header: file.header),
              Base64.encode(key) == signer else { return nil }
        return Witness.observation(header, witnessFile: (header: file.header, records: file.states.count))
    }

    /// Writes the own witness file, then its signature (desktop `_write_witness_pair`).
    func writeWitnessPair(_ deviceID: String, raw: [UInt8], sig: [UInt8]) throws {
        guard let path = FolderLayout.witnessFile(deviceID), let sigPath = FolderLayout.witnessSignatureFile(deviceID) else {
            throw FolderSyncError("write-failed", "device id is not a safe file name")
        }
        try access.writeAtomic(path, raw)
        try access.writeAtomic(sigPath, sig)
    }

    /// The own witness file for the view at `counter` (zero records, format 2) and its signature.
    func encodeWitness(_ gk: GroupKey, _ state: SyncGroupState, counter: Int64, generation: Int64,
                       witness: [String: Int64], clock: some UnixClock,
                       random: some RandomSource) throws -> (raw: [UInt8], sig: [UInt8]) {
        try FeatureCapability.requireUnreserved(counter)
        let raw = try ViewFile.encode(key: gk, deviceID: state.deviceID, counter: counter, states: [], now: clock,
                                      random: random, vaultGeneration: generation, witness: witness)
        return (raw, try ViewSignature.sign(raw, header: try ViewFile.decodeHeader(raw), identity: state.identity))
    }

    enum SignatureCheck { case signed(String), unsigned, refused(SyncIssue) }

    func readSignature(_ deviceID: String) -> [UInt8]? {
        guard let path = FolderLayout.signatureFile(deviceID) else { return nil }
        return try? access.read(path, limit: ViewSignature.maxBytes + 1)
    }

    /// A validly signed view (its base64 key), an accepted unsigned one, or a refusal with its issue.
    /// `pairedKeys` already holds the keyring keys (which win), `signers` the pins and keyring keys.
    func checkSignature(_ dev: String, name: String, raw: [UInt8], header: ViewHeader,
                        signers: [String: String], pairedKeys: [String: String] = [:]) -> SignatureCheck {
        let expected = pairedKeys[dev] ?? signers[dev]
        var why = "no signature file"
        if let sig = readSignature(dev) {
            do {
                let key = Base64.encode(try ViewSignature.verify(sig, raw: raw, header: header))
                if let expected, key != expected {
                    return .refused(SyncIssue("view-forged", "\(name): signed by another key"))
                }
                return .signed(key)
            } catch {
                why = (error as? SyncFormatError)?.reason ?? "sig-malformed"
            }
        }
        guard signers[dev] != nil else { return .unsigned }  // a device that never signed (older app): accepted as before
        return .refused(SyncIssue(why == "sig-mismatch" ? "view-forged" : "view-unsigned", "\(name): \(why)"))
    }

    /// Deletes this device's leftover temp files (a crash between write and replace).
    func sweepOwnTempFiles(_ deviceID: String) {
        let prefix = ".\(deviceID)\(FolderLayout.deviceSuffix)."
        guard let names = try? access.list(FolderLayout.devicesDir) else { return }
        for name in names where name.hasPrefix(prefix) && name.hasSuffix(".tmp") {
            try? access.remove("\(FolderLayout.devicesDir)/\(name)")
        }
    }

    struct OwnStatus {
        var needsWrite: Bool
        var counter: Int64 = 0
        var stale = false
        var present = false
        /// The file carries a valid signature by this device's own key.
        var selfSigned = false
        /// View format of the file (1 or 2), 0 when absent or unreadable.
        var format: Int64 = 0
        /// A format-1 file has a valid own-signed witness file for the same counter.
        var witnessed = false
    }

    /// What the own file holds; a file without a valid own signature always needs a write.
    func ownFileStatus(_ gk: GroupKey, _ state: SyncGroupState, ownStates: [ItemState]?, now: Int64) -> OwnStatus {
        guard let path = FolderLayout.deviceFile(state.deviceID),
              let raw = try? access.read(path, limit: ViewFile.maxBytes + 1),
              let view = try? ViewFile.decode(raw, key: gk, expectedDeviceID: state.deviceID) else {
            return OwnStatus(needsWrite: ownStates != nil)
        }
        let (counter, writtenAt) = (view.header.counter, view.header.writtenAt)
        let stale = writtenAt < now - Self.staleAfterSeconds
        var selfSigned = false
        if let sig = readSignature(state.deviceID),
           let key = try? ViewSignature.verify(sig, raw: raw, header: view.header) {
            selfSigned = key == state.identity.signingPublicKey
        }
        let format = view.header.format
        var witnessed = false
        if format == ViewFile.format && selfSigned {
            witnessed = readWitness(gk, header: view.header, signer: Base64.encode(state.identity.signingPublicKey)) != nil
        }
        guard let ownStates else {
            return OwnStatus(needsWrite: false, counter: counter, stale: stale, present: true, selfSigned: selfSigned,
                             format: format, witnessed: witnessed)
        }
        let needs = view.states != ownStates || counter != state.ownCounter || !selfSigned
            || writtenAt < now - Self.ownRefreshSeconds
        return OwnStatus(needsWrite: needs, counter: counter, stale: stale, present: true, selfSigned: selfSigned,
                         format: format, witnessed: witnessed)
    }

    // MARK: one run

    /// One full folder sync (desktop `run_once`). Never throws: every problem is an issue in the report.
    /// A device rewrites its heartbeat at most this often (desktop seen.HEARTBEAT_SECONDS).
    public static let heartbeatSeconds: Int64 = 15 * 60
    static let heartbeatMaxBytes = 64 * 1024

    /// The time in deviceID's heartbeat, or nil (missing, bad, or not signed by signer).
    public func readHeartbeat(_ gk: GroupKey, deviceID: String, signer: String?) -> Int64? {
        guard let signer, let path = FolderLayout.heartbeatFile(deviceID),
              let sigPath = FolderLayout.heartbeatSignatureFile(deviceID),
              let raw = try? access.read(path, limit: Self.heartbeatMaxBytes + 1), raw.count <= Self.heartbeatMaxBytes,
              let sig = try? access.read(sigPath, limit: ViewSignature.maxBytes + 1), sig.count <= ViewSignature.maxBytes,
              let view = try? ViewFile.decode(raw, key: gk, expectedDeviceID: deviceID, maxBytes: Self.heartbeatMaxBytes,
                                              maxRecords: 0),
              let key = try? ViewSignature.verify(sig, raw: raw, header: view.header),
              Base64.encode(key) == signer else { return nil }
        return view.header.writtenAt
    }

    /// Writes this device's heartbeat unless its own valid one is younger than heartbeatSeconds.
    func writeHeartbeat(_ gk: GroupKey, identity: DeviceIdentity, clock: some UnixClock, random: some RandomSource) throws {
        let own = Base64.encode(identity.signingPublicKey)
        if let last = readHeartbeat(gk, deviceID: identity.deviceID, signer: own),
           (0..<Self.heartbeatSeconds).contains(clock.now - last) { return }
        guard let path = FolderLayout.heartbeatFile(identity.deviceID),
              let sigPath = FolderLayout.heartbeatSignatureFile(identity.deviceID) else { return }
        let raw = try ViewFile.encode(key: gk, deviceID: identity.deviceID, counter: 0, states: [], now: clock, random: random)
        let sig = try ViewSignature.sign(raw, header: try ViewFile.decodeHeader(raw), identity: identity)
        try access.writeAtomic(path, raw)
        try access.writeAtomic(sigPath, sig)
    }

    public func runOnce(store: any ItemStore, random: some RandomSource, clock: some UnixClock) -> RunReport {
        if let share { return runShare(store: store, share: share, random: random, clock: clock) }
        let now = clock.now
        var fail = RunReport()
        let snapshot: StoreSnapshot
        do { snapshot = try store.load() } catch {
            fail.issues = [SyncIssue("local-data", "\(error)")]
            return fail
        }
        guard var state = snapshot.sync else {
            removalWatch?.forget()   // left or reset: a later notice must not erase this vault
            fail.issues = [SyncIssue("not-joined")]
            return fail
        }
        guard state.installID == installID else { fail.issues = [SyncIssue("rejoin-required", "install-mismatch")]; return fail }
        guard state.hasFolder, access.exists(FolderLayout.syncDir) else {
            fail.issues = [SyncIssue("folder-missing", FolderLayout.syncDir)]
            return fail
        }
        var (issues, gkOpt, ringOpt, ringBytesOpt) = trustedKeyring(state, now: now)
        if issues == [Self.cloudLagIssue] {
            // The folder's key file is one epoch behind the held one: write nothing, merge nothing, until the cloud
            // client catches up (or the grace period ends: keyring-restored). Fix wave R5.
            if state.cloudLagSince == 0 {
                state.cloudLagSince = max(1, now)
                do {
                    try store.commit(StoreChange(baseRevision: snapshot.revision, records: snapshot.records,
                                                 meta: snapshot.meta, sync: state))
                } catch {
                    fail.issues = [SyncIssue("busy", "\(error)")]
                }
            }
            return fail
        }
        guard let gk = gkOpt, let ring = ringOpt, let ringBytes = ringBytesOpt else {
            fail.issues = (issues.isEmpty ? [SyncIssue("keyring-corrupt")] : issues) + removalIssues(state)
            return fail
        }
        let original = state
        // The first record-signing key seen per member, from the keyring this device accepted before (fix wave R2).
        state = RemovalRecords.pinSigners(state)
        // The rotation note of the trusted key file's epoch. It has a say over records only when it comes in the run
        // that moves this device to that epoch (re-review R3-C1: anyone holding the current key can write a note of
        // the current epoch) and a trusted signer that no record removes signed it (R4-I1: anyone holding the previous
        // key can mint the key change itself): records signed by a device it lists are refused from then on, and the
        // known ones naming a device the new key file keeps in are voided now. A note listing this device is ignored.
        // Any other verified note (found later at the epoch already held, or without authority) only gates the Wi-Fi
        // handover.
        var noteRaw = syncRotationNote(state, gk)
        var note: RotationNote?
        if let raw = noteRaw {
            note = try? RotationNote.verify(raw, gk)
            if note.map({ $0.removed.contains(state.deviceID) }) ?? true { noteRaw = nil; note = nil }
        }
        let adopting = gk.epoch != state.epoch
        let bind = adopting && note != nil
        // Removal records (`removed/*.lgkrec`, desktop run_once): a removed device is no member any more, even while
        // the key file that still lists it has not been downloaded; one naming this device stops the run (never an erase).
        let folderRecords = applyRemovalRecords(state, note: bind ? note : nil, members: bind ? Self.memberIDs(ring) : nil)
        // After the records: a trusted record naming the note's signer ends the binding (re-review R5-M1).
        let keptBinding = !adopting && folderRecords.state.noteBound && noteRaw != nil
            && noteRaw == folderRecords.state.rotationNote
        let noteBound = folderRecords.bound || keptBinding
        state = folderRecords.state
        issues += folderRecords.issues
        if let remover = folderRecords.remover {
            if folderRecords.changed {  // the records just accepted are kept (desktop: saved before the stop)
                do {
                    try store.commit(StoreChange(baseRevision: snapshot.revision, records: snapshot.records,
                                                 meta: snapshot.meta, sync: state))
                } catch {
                    issues.append(SyncIssue("busy", "\(error)"))
                }
            }
            fail.issues = issues + [SyncIssue(RemovalRecords.issueKind, remover)]
            return fail
        }
        let current = Self.memberIDs(ring).subtracting(RemovalRecords.removedDeviceIDs(state))
        let ringKeys = Keyring.memberSigningKeys(ring).filter { $0.key != state.deviceID }
        // A member whose key differs from its pin signs no record until the user confirms it again (fix wave R2).
        let rekeyed = RemovalRecords.changedSigners(state, ringKeys).intersection(current)
        let unacked = Set(Self.unackedMembers(state, current: current)).union(rekeyed).sorted()
        let unackedBefore = Set(state.unackedMembers)
        state = RemovalRecords.pinSigners(state, ringKeys)
        // What the app checks for a removal notice, also while locked (desktop run_once).
        if let store = removalWatch,
           let trusted = RemovalWatch.derive(groupID: state.groupID, deviceID: state.deviceID, epoch: gk.epoch,
                                             installID: state.installID, keyring: ringBytes, unacked: unacked,
                                             folder: store.folder) {
            RemovalWatch.refresh(store, trusted)
        }
        if gk.epoch != state.epoch {
            // Members a rotation removed are dropped from the LAN peer list as well (desktop run_once).
            let removed = Set(state.members).subtracting(current)
            state = Self.epochReset(state)
            state.epoch = gk.epoch; state.key = gk.key; state.membersEpoch = gk.epoch
            state.members = current.sorted(); state.keyring = ringBytes
            state.lanPeers = state.lanPeers.filter { !removed.contains($0.deviceID) }
        }
        let known: Set<String> = state.membersEpoch == gk.epoch ? Set(state.members) : []
        for dropped in known.subtracting(current).sorted() { issues.append(SyncIssue("member-dropped", dropped)) }
        if !current.contains(state.deviceID) && !known.contains(state.deviceID) {
            issues.append(SyncIssue("member-dropped", state.deviceID))
        }
        for (device, name) in Keyring.memberNames(ring, key: gk).sorted(by: { $0.key < $1.key }) where name == nil {
            issues.append(SyncIssue("bad-name", device))
        }
        var members = known.union(current)
        if members.count > Self.maxMembersSeen { members = current }

        if Identifier.isSafeDeviceFile(state.deviceID) { sweepOwnTempFiles(state.deviceID) }
        // Each member's signing key from the accepted keyring (format 2); a different view pin is replaced and reported,
        // and so is a key that differs from its record-signing pin (until the user confirms the member).
        for (device, key) in ringKeys.sorted(by: { $0.key < $1.key }) {
            if (state.viewSigners[device].map { $0 != key } ?? false)
                || (rekeyed.contains(device) && !unackedBefore.contains(device)) {
                issues.append(SyncIssue("signer-changed", "\(device): the keyring lists another signing key"))
            }
        }
        let peers = readPeers(gk, ownID: state.deviceID, members: members, lastSeen: state.lastSeen,
                              digests: state.peerDigests, now: now,
                              signers: state.viewSigners.filter { $0.key != state.deviceID },
                              pairedKeys: pairedKeys.filter { $0.key != state.deviceID }, keyringKeys: ringKeys)
        issues += peers.issues
        let folderBlobs = FolderBlobs(access: access)
        // Document files first: a document is applied only once its file was imported.
        if let local = attachmentBlobs {
            issues += folderBlobs.importMissing(peers.views.flatMap(\.states), into: local)
        }
        let knownDevices = members.union(state.lastSeen.keys).union([state.deviceID])
        // Personal collections sync only when every other member wrote a valid signed collections capability file:
        // the view file is read by all of them (an older app would refuse the states). Desktop `col_signers`.
        let capabilitySigners = state.viewSigners.merging(peers.signers) { $1 }.merging(ringKeys) { $1 }
        // Capability files of either kind count until this device pinned the feature for the group (`groupCapable`).
        let capPins = CapabilityPins.load(capabilityPins, groupID: state.groupID, deviceID: state.deviceID)
        let collectionsCap: (capable: Bool, allV2: Bool) = collections
            ? folderBlobs.groupCapable(gk, members: current.subtracting([state.deviceID]), signers: capabilitySigners,
                                       feature: .collections, pinned: capPins)
            : (capable: false, allV2: false)
        let withCollections = collectionsCap.capable
        // Custom item icons the same way, with their own signed `.lgkicon` file.
        let iconsCap: (capable: Bool, allV2: Bool) = icons
            ? folderBlobs.groupCapable(gk, members: current.subtracting([state.deviceID]), signers: capabilitySigners,
                                       feature: .icons, pinned: capPins)
            : (capable: false, allV2: false)
        let withIcons = iconsCap.capable
        var report = SyncRunner.run(store: snapshot, views: peers.views, device: state.deviceID, now: now,
                                    licenseKeys: licenseKeys, known: knownDevices, blobs: attachmentBlobs,
                                    collections: withCollections, shares: collectionShares, icons: withIcons)
        issues += report.issues

        // Rollback witnesses (desktop run_once step 9): check every accepted peer generation against this vault's.
        let ownGeneration = Witness.generation(snapshot)
        let checked = Witness.check(
            ownID: state.deviceID, ownGeneration: ownGeneration ?? 0,
            observations: ownGeneration != nil ? peers.observations : [],
            peerGenerations: witnessMemory.merged(state.peerGenerations, groupID: state.groupID, deviceID: state.deviceID),
            rollbackSuspected: state.rollbackSuspected)
        issues += checked.issues
        let witnessKeep = members.union(state.lanPeers.map(\.deviceID)).union(pairedKeys.keys).subtracting([state.deviceID])
        let peerGenerations = Witness.prune(checked.peerGenerations, keep: witnessKeep)
        witnessMemory.setGenerations(peerGenerations, groupID: state.groupID, deviceID: state.deviceID)
        let witnessPeers = Witness.prune(ids: state.witnessPeers + Array(checked.capable), keep: witnessKeep)
        // A peer known to publish its generation whose newer signed view comes without one: the witness file was
        // deleted, damaged or withheld. One run of grace (the view was already there last run) covers a cloud
        // client that uploads the witness file after the view.
        let knownWitnessing = Set(witnessPeers).union(state.witnessCounters.keys)
        for (dev, ctr) in peers.unwitnessed.sorted(by: { $0.key < $1.key })
        where knownWitnessing.contains(dev) && ctr > (state.witnessCounters[dev] ?? -1) && state.lastSeen[dev] == ctr {
            issues.append(SyncIssue("witness-missing", dev))
        }
        var witnessCounters = state.witnessCounters.merging(peers.witnessed) { $1 }.filter { witnessKeep.contains($0.key) }
        if witnessCounters.count > Self.maxPeersSeen {
            witnessCounters = Dictionary(uniqueKeysWithValues: witnessCounters.sorted { $0.key < $1.key }
                .prefix(Self.maxPeersSeen).map { ($0.key, $0.value) })
        }
        // Gating: format 2 only when every other member of the accepted keyring showed support.
        let others = current.subtracting([state.deviceID])
        let inline = ownGeneration != nil && !others.isEmpty && others.isSubset(of: Set(witnessPeers))

        let ownKey = Base64.encode(state.identity.signingPublicKey)
        var lastSeen = state.lastSeen.merging(peers.seen) { $1 }
        var digests = state.peerDigests.merging(peers.digests) { $1 }
        // Keyring keys are pinned at once (re-pinning happens only here, from the accepted keyring).
        var signers = state.viewSigners.merging(peers.signers) { $1 }.merging(ringKeys) { $1 }
        if lastSeen.count > Self.maxPeersSeen || digests.count > Self.maxPeersSeen || signers.count > Self.maxPeersSeen {
            lastSeen = lastSeen.filter { members.contains($0.key) }
            digests = digests.filter { members.contains($0.key) }
            signers = signers.filter { members.contains($0.key) }
        }
        // Documents are published only when every other member wrote a valid signed capability file.
        let documentsCap: (capable: Bool, allV2: Bool) = attachmentBlobs != nil
            ? folderBlobs.groupCapable(gk, members: others, signers: signers, feature: .documents, pinned: capPins)
            : (capable: false, allV2: false)
        let documents = documentsCap.capable
        // The emergency access plan only when every other member advertised the heir feature (sub-plan 08).
        let heirCapable = others.allSatisfy { folderBlobs.capable(gk, deviceID: $0, signer: signers[$0], heir: true) }
        // Every other member wrote a second-kind file for a feature: from now on only that kind counts for it here.
        var proven = Set<String>()
        if collectionsCap.allV2, let name = FeatureCapability.Feature.collections.pinName { proven.insert(name) }
        if iconsCap.allV2, let name = FeatureCapability.Feature.icons.pinName { proven.insert(name) }
        if documentsCap.allV2, let name = FeatureCapability.Feature.documents.pinName { proven.insert(name) }
        proven.subtract(capPins)
        if !others.isEmpty && !proven.isEmpty {
            CapabilityPins.add(capabilityPins, groupID: state.groupID, deviceID: state.deviceID, features: proven)
        }
        report.ownStates = report.ownStates.map {
            Heir.publishable(AttachmentDocuments.publishable($0, documents: documents), heir: heirCapable)
        }
        var newState = state
        newState.lastSeen = lastSeen; newState.peerDigests = digests; newState.viewSigners = signers
        newState.membersEpoch = gk.epoch; newState.members = members.sorted(); newState.keyring = ringBytes
        newState.unackedMembers = unacked
        newState.peerGenerations = peerGenerations; newState.rollbackSuspected = checked.rollbackSuspected
        newState.witnessPeers = witnessPeers; newState.witnessCounters = witnessCounters
        newState.rotationNote = noteRaw; newState.noteBound = noteBound; newState.cloudLagSince = 0
        // Workstream 6: a peer whose newer view was accepted this run was synced with now (local only).
        let accepted = peers.seen.filter { $0.key != state.deviceID && $0.value > (state.lastSeen[$0.key] ?? -1) }.keys
        newState = newState.synced(with: accepted.sorted(), now: now)
        let status = ownFileStatus(gk, state, ownStates: report.ownStates, now: now)
        if status.stale { issues.append(SyncIssue("stale-self", "this device had not synced for over a year")) }
        var fileCounter = status.counter
        let signedBefore = state.viewSigners[state.deviceID] == ownKey
        if status.present && !status.selfSigned
            && (fileCounter > state.ownCounter || (signedBefore && fileCounter == state.ownCounter)) {
            // Not written by this device: someone holding the group key wrote our file.
            issues.append(SyncIssue("own-file-rewritten", "\(state.deviceID)\(FolderLayout.deviceSuffix): counter "
                                    + "\(fileCounter), reserved \(state.ownCounter)"))
            if fileCounter - state.ownCounter > Self.maxCounterJump { fileCounter = state.ownCounter }
        } else if fileCounter > state.ownCounter {
            issues.append(SyncIssue("counter-resynced", "own file counter \(fileCounter) > reserved \(state.ownCounter)"))
        }
        let base = max(state.ownCounter, fileCounter)
        var needsWrite = status.needsWrite
        // The own file is rewritten once when its format disagrees with the gate, or when a format-1 file has no
        // matching own witness; a change of generation alone never rewrites it. When the view is current and only
        // its witness file is missing or bad, just the witness file is written again (same counter, no commit).
        var witnessOnly = false
        if report.ownStates != nil && status.present
            && ((status.format == ViewFile.format && ownGeneration != nil && (inline || !status.witnessed))
                || (status.format == ViewFile.formatWitness && !inline)) {
            if status.format == ViewFile.format && !inline && status.selfSigned && status.counter == state.ownCounter {
                witnessOnly = !needsWrite
            } else {
                needsWrite = true
            }
        }
        if base >= FeatureCapability.reservedCounterMin - 1 {
            // Only a counter stored before the bounds existed can get here; never fail the whole run. The top of the
            // range is reserved for capability files (`FeatureCapability.reservedCounterMin`).
            issues.append(SyncIssue("counter-exhausted", "own counter \(base)"))
            needsWrite = false
        }
        let counter = base + 1
        if needsWrite { newState.ownCounter = counter; newState.viewSigners[state.deviceID] = ownKey }

        // Every read and check is done: commit once (records, meta, group state, reserved counter).
        let records = report.records ?? snapshot.records
        let meta = report.meta ?? snapshot.meta
        if records != snapshot.records || meta != snapshot.meta || newState != original || report.bases != nil || report.siblings != nil {
            do {
                try store.commit(StoreChange(baseRevision: snapshot.revision, records: records, meta: meta, sync: newState,
                                             bases: report.bases.map(StoreChange.Bases.set) ?? .keep,
                                             siblings: report.siblings.map(StoreChange.Siblings.set) ?? .keep))
            } catch {
                issues.append(SyncIssue("busy", "\(error)"))
                report.issues = issues
                report.wrote = false
                return report
            }
        }

        // Attachment sync: own capability file, own blobs before the view, then the sweep.
        if attachmentBlobs != nil {
            do {
                try folderBlobs.writeCapability(gk, identity: state.identity, clock: clock, random: random)
                try folderBlobs.writeCapabilityV2(gk, identity: state.identity, clock: clock, feature: .documents)
            } catch {
                issues.append(SyncIssue("write-failed", "capability: \(error)"))
            }
        }
        if collections {
            do {
                try folderBlobs.writeCapability(gk, identity: state.identity, clock: clock, random: random, feature: .collections)
                try folderBlobs.writeCapabilityV2(gk, identity: state.identity, clock: clock, feature: .collections)
            } catch {
                issues.append(SyncIssue("write-failed", "capability: \(error)"))
            }
        }
        if icons {
            do {
                try folderBlobs.writeCapability(gk, identity: state.identity, clock: clock, random: random, feature: .icons)
                try folderBlobs.writeCapabilityV2(gk, identity: state.identity, clock: clock, feature: .icons)
            } catch {
                issues.append(SyncIssue("write-failed", "capability: \(error)"))
            }
        }
        // Emergency access (sub-plan 08): this device reads the `heir` namespace (`.lgkheircap`).
        do { try folderBlobs.writeCapability(gk, identity: state.identity, clock: clock, random: random, feature: .heir) } catch {
            issues.append(SyncIssue("write-failed", "capability: \(error)"))
        }
        // Heartbeats: when each device last ran here, even with no changes (sync status only, kept in memory).
        do { try writeHeartbeat(gk, identity: state.identity, clock: clock, random: random) } catch {
            issues.append(SyncIssue("write-failed", "heartbeat: \(error)"))
        }
        let trusted = signers.merging(pairedKeys.filter { $0.key != state.deviceID }) { $1 }.merging(ringKeys) { $1 }
        for peer in others.sorted() {
            guard let at = readHeartbeat(gk, deviceID: peer, signer: trusted[peer]) else { continue }
            PeerSeenAt.note(groupID: state.groupID, peer: peer, now: min(at, now))
        }
        if needsWrite, documents, let own = report.ownStates, let local = attachmentBlobs {
            issues += folderBlobs.publishOwn(own, from: local, now: now)
        }
        if let own = report.ownStates, others.isSubset(of: Set(peers.views.map(\.deviceID))) {
            // Every member's view was read: a blob none of them references can go (after 7 days).
            let referenced = Set(AttachmentDocuments.refs(own + peers.views.flatMap(\.states)).map(\.blob))
            folderBlobs.sweep(referenced: referenced, now: now)
        }

        if needsWrite, let own = report.ownStates, let path = FolderLayout.deviceFile(state.deviceID),
           let sigPath = FolderLayout.signatureFile(state.deviceID) {
            do {
                let witness = Witness.ownWitness(newState.peerGenerations, members: witnessKeep, ownID: state.deviceID)
                try FeatureCapability.requireUnreserved(counter)
                let raw = try ViewFile.encode(key: gk, deviceID: state.deviceID, counter: counter, states: own,
                                              now: clock, random: random, vaultGeneration: inline ? ownGeneration : nil,
                                              witness: inline ? witness : nil)
                let sig = try ViewSignature.sign(raw, header: try ViewFile.decodeHeader(raw), identity: state.identity)
                var side: (raw: [UInt8], sig: [UInt8])?
                if !inline, let ownGeneration {
                    side = try encodeWitness(gk, state, counter: counter, generation: ownGeneration, witness: witness,
                                             clock: clock, random: random)
                }
                // Order: view, signature, witness file, witness signature.
                try access.writeAtomic(path, raw)
                try access.writeAtomic(sigPath, sig)
                if let side { try writeWitnessPair(state.deviceID, raw: side.raw, sig: side.sig) }
                report.wrote = true
            } catch let e as SyncFormatError {
                issues.append(SyncIssue("too-large", "\(e)"))
            } catch {
                issues.append(SyncIssue("write-failed", "\(error)"))
            }
        } else if witnessOnly, let ownGeneration {
            // The view itself is current: write only its witness file (same counter), so a deleted witness costs
            // one small write per run and never a counter bump or a store commit.
            do {
                let witness = Witness.ownWitness(newState.peerGenerations, members: witnessKeep, ownID: state.deviceID)
                let side = try encodeWitness(gk, state, counter: fileCounter, generation: ownGeneration, witness: witness,
                                             clock: clock, random: random)
                try writeWitnessPair(state.deviceID, raw: side.raw, sig: side.sig)
            } catch {
                issues.append(SyncIssue("write-failed", "\(error)"))
            }
        } else if needsWrite, report.ownStates != nil {
            issues.append(SyncIssue("write-failed", "device id is not a safe file name"))
        }
        report.issues = issues
        return report
    }

    // MARK: join and attach

    static func translate<T>(_ body: () throws -> T) throws -> T {
        do { return try body() } catch let e as FolderSyncError { throw e } catch let e as KeyringError {
            throw FolderSyncError(e.reason, e.detail)
        } catch let e as FolderAccessError {
            throw FolderSyncError("folder-error", "\(e)")
        } catch {
            throw FolderSyncError("folder-error", "\(error)")
        }
    }

    /// Join the group in the folder with the sync password and a fresh device identity, then run once.
    ///
    /// Refuses another group than the one this store is in (`different-group`) and a healthy membership of the
    /// same group (`already-joined`). A wrong password (`password`) or any refusal leaves store and folder untouched.
    public func join(store: any ItemStore, password: String, deviceName: String, random: some RandomSource,
                     clock: some UnixClock) throws -> RunReport {
        try join(store: store, deviceName: deviceName, random: random, clock: clock) {
            try Keyring.passwordKey($0, password: password)
        }
    }

    /// `join` with the Argon2id step injectable (tests pass a known key).
    func join(store: any ItemStore, deviceName: String, random: some RandomSource, clock: some UnixClock,
              passwordKey: (JSONValue) throws -> [UInt8]) throws -> RunReport {
        try Self.translate {
            let snapshot = try store.load()
            let raw: [UInt8]
            do { raw = try readKeyringBytes() } catch FolderAccessError.notFound {
                throw FolderSyncError("no-group", "no sync group in this folder")
            }
            let ring = try Keyring.parse(raw)
            if let state = snapshot.sync {
                if state.groupID != Keyring.str(Keyring.obj(ring)["group_id"]) {
                    throw FolderSyncError("different-group", "this vault already syncs with another group")
                }
                if state.installID == installID, state.hasFolder, healthyMember(ring, state) {
                    throw FolderSyncError("already-joined", "this vault is already a member")
                }
            }
            // The identity this device kept when it left this group (rule 3) is reused when the folder still allows
            // it (rule 6); otherwise it is dropped and the join makes a new one, as for any other group. An identity
            // kept for another group is left alone.
            var dropKept = false
            var reuse: KeptIdentity?
            if snapshot.sync == nil, let kept = snapshot.keptIdentity,
               let group = Keyring.str(Keyring.obj(ring)["group_id"]), kept.fits(groupID: group) {
                dropKept = true
                if keptUsable(kept, ring: ring) { reuse = kept }
            }
            let identity = try reuse?.identity ?? DeviceIdentity.generate(random: random)
            let (newRing, gk) = try Keyring.join(ring, identity: identity, name: deviceName, random: random, now: clock,
                                                 rejoin: reuse != nil) {
                try passwordKey(ring)
            }
            let written = try CanonicalJSON.encode(newRing, dialect: .utf8)
            try writeKeyring(written, expected: raw)
            let old = snapshot.sync
            // Counters seen at another epoch are dropped (see `epochReset`); the new identity signs afresh.
            let same = old != nil && old!.epoch == gk.epoch
            // The generation offset belongs to the vault, not the identity: a re-join never lowers the generation.
            var newState = SyncGroupState(
                groupID: gk.groupID, epoch: gk.epoch, key: gk.key, identity: identity, installID: installID,
                hasFolder: true, lastSeen: same ? old!.lastSeen : [:], peerDigests: same ? old!.peerDigests : [:],
                membersEpoch: gk.epoch, members: Self.memberIDs(newRing).sorted(), keyring: written, ownCounter: 0,
                generationOffset: old?.generationOffset ?? 0)
            // A re-join of the group this vault is in keeps its Wi-Fi peers (desktop `lan_peers=state.lan_peers if same`).
            if let old { newState.lanPeers = old.lanPeers }
            // Removal records are of the group, not of this device's id: a re-join keeps them, and the record-signing
            // keys pinned for the members (fix wave R2).
            if let old { newState.removals = old.removals; newState.recordSigners = old.recordSigners }
            // A removed Wi-Fi peer still holds the key only while the key is the same (desktop join).
            if let old, old.key == gk.key { newState.lanRemoved = old.lanRemoved }
            if let reuse {
                // The kept counters continue: peers refuse a lower view counter or generation from this device id.
                newState.ownCounter = reuse.ownCounter
                newState.generationOffset = reuse.generationOffset
            }
            do {
                try store.commit(StoreChange(baseRevision: snapshot.revision, records: snapshot.records,
                                             meta: snapshot.meta, sync: newState, keptIdentity: dropKept ? .set(nil) : .keep))
            } catch {
                undoKeyringWrite(written: written, previous: raw)
                throw error
            }
            if let old, old.installID == installID, let path = FolderLayout.deviceFile(old.deviceID) {
                try? access.remove(path)  // our previous identity's file is obsolete
                if let sigPath = FolderLayout.signatureFile(old.deviceID) { try? access.remove(sigPath) }
                if let w = FolderLayout.witnessFile(old.deviceID) { try? access.remove(w) }
                if let w = FolderLayout.witnessSignatureFile(old.deviceID) { try? access.remove(w) }
            }
        }
        return runOnce(store: store, random: random, clock: clock)
    }

    /// Use the folder another device added to this store's Wi-Fi-only group (desktop `attach_folder`), then run once.
    public func attach(store: any ItemStore, password: String, deviceName: String, random: some RandomSource,
                       clock: some UnixClock) throws -> RunReport {
        try attach(store: store, deviceName: deviceName, random: random, clock: clock) {
            try Keyring.passwordKey($0, password: password)
        }
    }

    func attach(store: any ItemStore, deviceName: String, random: some RandomSource, clock: some UnixClock,
                passwordKey: (JSONValue) throws -> [UInt8]) throws -> RunReport {
        try Self.translate {
            let snapshot = try store.load()
            guard let state = snapshot.sync else { throw FolderSyncError("not-joined") }
            guard state.installID == installID else {
                throw FolderSyncError("rejoin-required", "this vault was joined on another installation")
            }
            guard !state.hasFolder else { throw FolderSyncError("already-has-folder", "this sync group already uses a cloud folder") }
            let raw: [UInt8]
            do { raw = try readKeyringBytes() } catch FolderAccessError.notFound {
                throw FolderSyncError("no-group", "no sync group in this folder")
            }
            let ring = try Keyring.parse(raw)
            guard Keyring.str(Keyring.obj(ring)["group_id"]) == state.groupID else {
                throw FolderSyncError("folder-has-other-group", "this folder holds another sync group")
            }
            let newRing = try Keyring.attach(ring, passwordKey: try passwordKey(ring), identity: state.identity,
                                             name: deviceName, stored: try state.groupKey(), random: random, now: clock)
            let written: [UInt8]
            if newRing == ring { written = raw } else {
                written = try CanonicalJSON.encode(newRing, dialect: .utf8)
                try writeKeyring(written, expected: raw)
            }
            var newState = state
            newState.hasFolder = true; newState.membersEpoch = state.epoch
            newState.members = Self.memberIDs(newRing).sorted(); newState.keyring = written
            do {
                try store.commit(StoreChange(baseRevision: snapshot.revision, records: snapshot.records,
                                             meta: snapshot.meta, sync: newState))
            } catch {
                if written != raw { undoKeyringWrite(written: written, previous: raw) }
                throw error
            }
        }
        return runOnce(store: store, random: random, clock: clock)
    }

    /// Puts `deviceName` in this device's keyring entry when the folder's keyring (at this device's epoch, under its
    /// stored key) still holds another name: a rename in Settings reaches the other members on their next run.
    /// Returns whether the keyring was rewritten; any doubt (other epoch, MAC, a concurrent write) leaves it alone.
    @discardableResult
    public func renameSelf(store: any ItemStore, deviceName: String, random: some RandomSource) -> Bool {
        guard let snapshot = try? store.load(), let state = snapshot.sync, state.hasFolder,
              state.installID == installID, let gk = try? state.groupKey(),
              let raw = try? readKeyringBytes(), let ring = try? Keyring.parse(raw),
              Keyring.str(Keyring.obj(ring)["group_id"]) == gk.groupID, Keyring.int(Keyring.obj(ring)["epoch"]) == gk.epoch,
              let newRing = try? Keyring.renamed(ring, gk: gk, deviceID: state.deviceID, name: deviceName, random: random),
              let written = try? CanonicalJSON.encode(newRing, dialect: .utf8)
        else { return false }
        do { try writeKeyring(written, expected: raw) } catch { return false }
        var newState = state
        newState.keyring = written
        do {
            try store.commit(StoreChange(baseRevision: snapshot.revision, records: snapshot.records,
                                         meta: snapshot.meta, sync: newState))
        } catch {
            undoKeyringWrite(written: written, previous: raw)
            return false
        }
        return true
    }

    /// Whether a join of `ring`'s group may reuse `kept` (rule 6): the keyring is not at an older epoch than the one
    /// it last held, the folder holds no removal notice or removal record for its id (any such file: who wrote it cannot be checked
    /// after a Leave, and refusing only makes a new id) and the keyring lists the id, if at all, with its exchange key.
    func keptUsable(_ kept: KeptIdentity, ring: JSONValue) -> Bool {
        guard let epoch = Keyring.int(Keyring.obj(ring)["epoch"]), epoch >= kept.epoch,
              let notice = RemovalNotice.path(kept.deviceID), !access.exists(notice),
              let record = RemovalRecords.path(kept.deviceID), !access.exists(record) else { return false }
        let listed = Self.memberIDs(ring).contains(kept.deviceID)
        return !listed || Keyring.listsSameExchangeKey(ring, kept.identity)
    }

    func healthyMember(_ ring: JSONValue, _ state: SyncGroupState) -> Bool {
        guard let trusted = try? state.groupKey(),
              (try? Keyring.accept(ring, trusted: trusted, identity: state.identity)) != nil else { return false }
        return Self.memberIDs(ring).contains(state.deviceID)
    }

    /// Best effort: put `previous` back if the folder still holds exactly `written`.
    func undoKeyringWrite(written: [UInt8], previous: [UInt8]) {
        guard (try? readKeyringBytes()) == written else { return }
        try? access.writeAtomic(FolderLayout.keyringPath, previous)
    }
}
