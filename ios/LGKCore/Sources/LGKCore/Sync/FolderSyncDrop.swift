/// Removal v2 on the folder (desktop `folder_transport.drop_folder_members` and the record helpers of
/// `folder_transport_sync`): removal records in `removed/<id>.lgkrec`, the plain removal (no key change) and the
/// quiet restore when the folder's key file lags behind a key received over Wi-Fi.
extension FolderSync {
    // MARK: records in the folder

    /// Writes record `record` to `removed/<deviceID>.lgkrec` (desktop `write_removal_record`); false when it could not
    /// be written or the id is not a safe file name.
    @discardableResult
    func writeRemovalRecord(_ deviceID: String, _ record: [UInt8]) -> Bool {
        guard let path = RemovalRecords.path(deviceID), (try? access.writeAtomic(path, record)) != nil else { return false }
        return true
    }

    /// (the parsable records of `removed/*.lgkrec`, how many such files are unreadable); desktop
    /// `read_removal_records`, never throws. Every `.lgkrec` name is listed. Only a file named
    /// `<safe device id>.lgkrec` is read, at most `RemovalRecords.maxRecordFiles` of them (in file-name order) and
    /// `maxRecordBytes` each, and it is kept only when it parses and names the device of its file name (signatures are
    /// not checked here). A file that is not kept counts as unreadable (`removal-records-unreadable`).
    func readRemovalRecords() -> (records: [[UInt8]], unreadable: Int) {
        guard let all = try? access.list(RemovalNotice.removedDir) else { return ([], 0) }
        let names = all.filter { $0.hasSuffix(RemovalRecords.suffix) }
            .sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }
        var out: [[UInt8]] = []
        var unreadable = 0
        var read = 0
        for name in names {
            let dev = String(name.dropLast(RemovalRecords.suffix.count))
            if !Identifier.isSafeDeviceFile(dev) || read >= RemovalRecords.maxRecordFiles {
                unreadable += 1
                continue
            }
            read += 1
            guard let raw = try? access.read("\(RemovalNotice.removedDir)/\(name)", limit: RemovalRecords.maxRecordBytes + 1),
                  raw.count <= RemovalRecords.maxRecordBytes, let rec = try? RemovalRecords.parse(raw),
                  RemovalRecords.same(rec.deviceID, dev) else {
                unreadable += 1
                continue
            }
            out.append(raw)
        }
        return (out, unreadable)
    }

    /// Writes rotation note `note` to `removed/epoch-<epoch>.lgkrot` (desktop `write_rotation_note`); false when it
    /// could not be written.
    @discardableResult
    func writeRotationNote(_ epoch: Int64, _ note: [UInt8]) -> Bool {
        (try? access.writeAtomic(RotationNote.path(epoch), note)) != nil
    }

    /// The bytes of `removed/epoch-<epoch>.lgkrot`; nil if missing, unreadable or too big (desktop `read_rotation_note`).
    func readRotationNote(_ epoch: Int64) -> [UInt8]? {
        guard let raw = try? access.read(RotationNote.path(epoch), limit: RotationNote.maxBytes + 1),
              raw.count <= RotationNote.maxBytes else { return nil }
        return raw
    }

    /// The verified note for `gk` this device keeps: the held one, else the folder's (desktop `_sync_rotation_note`,
    /// never throws). The first valid note is kept. A held note the folder lacks (missing or not valid under `gk`: a
    /// concurrent rotation's note may have overwritten it) is written back, best effort.
    func syncRotationNote(_ state: SyncGroupState, _ gk: GroupKey) -> [UInt8]? {
        let folder = readRotationNote(gk.epoch)
        if let held = state.rotationNote, (try? RotationNote.verify(held, gk)) != nil {
            if folder != held, (try? RotationNote.verify(folder ?? [], gk)) == nil { writeRotationNote(gk.epoch, held) }
            return held
        }
        guard let folder else { return nil }
        return (try? RotationNote.verify(folder, gk))?.raw
    }

    /// Makes the rotation note of `gk`, signed by `identity`, and writes it before its key file (desktop
    /// `_write_note`): `write-failed` when it cannot be written.
    func writeNote(_ gk: GroupKey, removed: [String], identity: DeviceIdentity) throws -> [UInt8] {
        let note: [UInt8]
        do { note = try RotationNote.make(gk, removed: removed, signer: identity) } catch {
            throw FolderSyncError("removal-records-full", "too many removed devices for one key change")
        }
        guard writeRotationNote(gk.epoch, note) else { throw FolderSyncError("write-failed", "rotation note") }
        return note
    }

    /// The `removed` list of the rotation note of a key change from `state` that drops `dropped` (desktop
    /// `_note_removed`): every id this device knows as removed (kept records, revoked Wi-Fi peers) and `dropped`,
    /// without this device and without the members of the new key file `kept` (a note listing one has no authority,
    /// security re-review R6-M1: e.g. a folder member revoked only over Wi-Fi, which the key change keeps).
    /// `removal-records-full` over `RotationNote.maxRemoved` (a state no build writes).
    static func noteRemoved(_ state: SyncGroupState, dropped: some Sequence<String>,
                            kept: some Sequence<String>) throws -> [String] {
        var ids = RemovalRecords.removedDeviceIDs(state).union(dropped)
        ids.formUnion(state.lanPeers.filter { $0.revoked && Identifier.isValid($0.deviceID) }.map(\.deviceID))
        ids.remove(state.deviceID)
        ids.subtract(kept)
        guard ids.count <= RotationNote.maxRemoved else {
            throw FolderSyncError("removal-records-full", "too many removed devices for one key change")
        }
        return ids.sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }
    }

    /// The result of `applyRemovalRecords`.
    struct FolderRecords {
        var state: SyncGroupState
        /// The signer of a kept record naming this device, else nil.
        var remover: String?
        var issues: [SyncIssue]
        /// True when records were accepted or voided, or the held note lost its binding (the desktop saves the state
        /// at once then).
        var changed: Bool
        /// True when the given `note` had authority and was used (the caller keeps it as `noteBound`).
        var bound = false
    }

    /// `state` with the folder's removal records applied (desktop `_apply_removal_records`). Every folder record is
    /// verified (`RemovalRecords.apply`); the result does not depend on the order of the files or on `issued_at`.
    /// `note` and `members`: the verified rotation note and the key file's members, given only by the run that adopts
    /// that key file's epoch (if the note has authority, `RemovalRecords.noteAuthority`, it refuses the records of the
    /// devices it lists and voids the known ones it overrides; `bound` says so); otherwise only a bound held note
    /// refuses. This device's own kept records whose file is gone or replaced are
    /// written back. The caller commits the returned state (the desktop saves it at once; here it joins the run's
    /// single commit).
    func applyRemovalRecords(_ state: SyncGroupState, note: RotationNote? = nil,
                             members: Set<String>? = nil) -> FolderRecords {
        var state = state
        let (incoming, unreadable) = readRemovalRecords()
        var issues: [SyncIssue] = []
        var changed = false
        var bound = false
        if unreadable > 0 { issues.append(SyncIssue("removal-records-unreadable", "\(unreadable) file(s)")) }
        if !incoming.isEmpty || note != nil {
            let result = RemovalRecords.apply(state, incoming: incoming, selfID: state.deviceID, note: note,
                                              members: members, paired: pairedHost)
            issues += result.issues
            bound = result.bound
            // dropped: the binding of the held note goes for good (re-review R5-M1), saved like a new record.
            if !result.new.isEmpty || !result.voided.isEmpty || result.dropped { state = result.state; changed = true }
        }
        var mine: [RemovalRecord] = []
        for rec in RemovalRecords.kept(state) {
            if RemovalRecords.same(rec.deviceID, state.deviceID) {
                return FolderRecords(state: state, remover: rec.signer, issues: issues, changed: changed,
                                     bound: bound)
            }
            if RemovalRecords.same(rec.signer, state.deviceID) { mine.append(rec) }
        }
        republishOwnRecords(state, mine)
        return FolderRecords(state: state, remover: nil, issues: issues, changed: changed, bound: bound)
    }

    /// Writes back each of this device's own `records` whose `removed/` file does not hold a record for that device by
    /// a trusted, not removed signer (desktop `_republish_own_records`, best effort). A removal that stopped between
    /// its record and its keyring write, a record deleted from the folder, or a file overwritten with anything else
    /// would otherwise leave every other device with a false `member-dropped` for good. A file holding another trusted
    /// device's record for the same device is left alone (two removers would otherwise overwrite each other's file on
    /// every run).
    func republishOwnRecords(_ state: SyncGroupState, _ records: [RemovalRecord]) {
        let signers = RemovalRecords.trustedSigners(state, paired: pairedHost)
        for rec in records {
            guard let path = RemovalRecords.path(rec.deviceID) else { continue }
            let current = (try? access.read(path, limit: RemovalRecords.maxRecordBytes + 1)) ?? []
            if current == rec.raw { continue }
            if let other = try? RemovalRecords.verify(current, groupID: state.groupID, signers: signers),
               RemovalRecords.same(other.deviceID, rec.deviceID) { continue }
            try? access.writeAtomic(path, rec.raw)
        }
    }

    /// The folder's key file is the direct predecessor of the held one: cloud lag, not a rollback (desktop
    /// `_cloud_lag`). True only when `ring` is of epoch `trusted.epoch - 1`, opens with this device's own wrap with
    /// `mac` under that key, and the held keyring's `prev_mac` chains from that key to the trusted one. The held file
    /// is never published from here: `runOnce` writes nothing until the folder catches up or
    /// `cloudLagGraceSeconds` passed (then `keyring-restored`, as for any rollback).
    func cloudLag(_ ring: JSONValue, _ state: SyncGroupState, trusted: GroupKey) -> Bool {
        let o = Keyring.obj(ring)
        guard let heldBytes = state.keyring, Keyring.str(o["group_id"]) == trusted.groupID,
              Keyring.int(o["epoch"]) == trusted.epoch - 1,
              (try? Keyring.verifyStructure(ring)) != nil,
              let old = try? Keyring.unwrapDevice(ring, identity: state.identity), Keyring.macOK(ring, key: old),
              heldBytes.count <= Keyring.maxKeyringBytes,
              case .object(let held)? = try? CanonicalJSON.parse(heldBytes) else { return false }
        return old.groupID == trusted.groupID && old.epoch == trusted.epoch - 1
            && Keyring.chainOK(held["prev_mac"], old: old, new: trusted)
    }

    // MARK: plain removal

    /// Remove `remove` without a key change (plain removal: same epoch, same sync password; desktop
    /// `drop_folder_members`).
    ///
    /// Runs once first under the current key (as `rotate` does, so the removed devices' last files are merged;
    /// `stale-trust` if that run adopted another device's rotation), writes one signed `drop` record per device to
    /// `removed/<id>.lgkrec`, rewrites the keyring without them (`Keyring.dropMembers`), deletes their device,
    /// signature and witness files and runs once more. The records are applied to this device's state: the devices
    /// leave its members and their Wi-Fi entries are revoked. No removal notice: a plain removal never erases the
    /// removed device. A Wi-Fi-only peer (in no keyring) only gets its record. Refuses `not-joined`,
    /// `rejoin-required`, `not-member` (an invalid id, or one in neither the keyring nor the Wi-Fi peers) and
    /// `cannot-remove-self` before any folder I/O, and `keyring-changed` if the keyring changed meanwhile. The records
    /// are written BEFORE the keyring: one that cannot be written stops with `write-failed` and the keyring is not
    /// touched (`runOnce` writes back any own record missing from the folder).
    public func dropMembers(store: any ItemStore, remove: [String], random: some RandomSource,
                            clock: some UnixClock) throws -> RunReport {
        let drop = Set(remove).sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }
        // Before any folder I/O, so a refusal the user can fix changes nothing.
        let before: Int64 = try Self.translate {
            guard let state = try store.load().sync else { throw FolderSyncError("not-joined") }
            guard state.installID == installID else {
                throw FolderSyncError("rejoin-required", "this vault was joined on another installation")
            }
            guard !drop.isEmpty, drop.allSatisfy(Identifier.isValid) else { throw FolderSyncError("not-member", "invalid device id") }
            if drop.contains(state.deviceID) { throw FolderSyncError("cannot-remove-self", "a device cannot remove itself") }
            var known = Set(state.lanPeers.map(\.deviceID))
            if let bytes = state.keyring, let ring = try? Self.parseKeyringJSON(bytes) { known.formUnion(Self.memberIDs(ring)) }
            guard Set(drop).isSubset(of: known) else { throw FolderSyncError("not-member", "device to remove is not in this group") }
            return state.epoch
        }
        // The removed devices' last files are merged before they go.
        _ = runOnce(store: store, random: random, clock: clock)
        try Self.translate {
            let snapshot = try store.load()
            guard let state = snapshot.sync else { throw FolderSyncError("not-joined") }
            guard state.epoch == before else {  // another device rotated meanwhile
                throw FolderSyncError("stale-trust", "adopt the current keyring before removing a device")
            }
            let now = clock.now
            // A device a kept record already removed gets no new record.
            let already = RemovalRecords.removedDeviceIDs(state)
            var records: [(String, [UInt8])] = []
            for dev in drop where !already.contains(dev) {
                records.append((dev, try RemovalRecords.make(identity: state.identity, kind: "drop", groupID: state.groupID,
                                                             deviceID: dev, epoch: state.epoch, issuedAt: now)))
            }
            // A record this device would not keep itself (over a quota) stops before any write (review M1).
            let trial = RemovalRecords.apply(state, incoming: records.map(\.1), selfID: state.deviceID,
                                             paired: pairedHost).state
            guard Set(records.map(\.0)).isSubset(of: RemovalRecords.removedDeviceIDs(trial)) else {
                throw FolderSyncError("removal-records-full", "this device cannot remove more devices")
            }
            let raw = try readKeyringBytes()
            let ring = try Self.parseKeyringJSON(raw)
            let ringIDs = Self.memberIDs(ring)
            let ringDrop = drop.filter { ringIDs.contains($0) }
            var newRing = ring
            if !ringDrop.isEmpty {  // every refusal of dropMembers comes before any write
                newRing = try Keyring.dropMembers(ring, trusted: try state.groupKey(), identity: state.identity, remove: ringDrop)
            }
            // Records first: a record that arrives before the keyring change is harmless (a removed id is no member
            // any more), a keyring change without its record is a false member-dropped.
            for (dev, record) in records where Identifier.isSafeDeviceFile(dev) {
                guard writeRemovalRecord(dev, record) else { throw FolderSyncError("write-failed", "removal record: \(dev)") }
            }
            var written = raw
            var ringWritten = !ringDrop.isEmpty
            if ringWritten {
                written = try CanonicalJSON.encode(newRing, dialect: .utf8)
                do {
                    try writeKeyring(written, expected: raw)
                } catch let e as FolderSyncError where e.reason == "keyring-changed" && !records.isEmpty {
                    // The records are out: the removal took effect on every device (review M4). The key file still
                    // lists the device until the next removal or key change; nothing failed.
                    ringWritten = false
                    written = raw
                }
            }
            let gone = Set(drop)
            var newState = RemovalRecords.apply(state, incoming: records.map(\.1), selfID: state.deviceID,
                                                paired: pairedHost).state
            if ringWritten || ringDrop.isEmpty {
                newState.keyring = written
                newState.membersEpoch = state.epoch
                newState.members = Self.memberIDs(newRing).subtracting(gone).sorted()
                newState.unackedMembers = newState.unackedMembers.filter { !gone.contains($0) }
            }
            if !ringWritten {
                try store.commit(StoreChange(baseRevision: snapshot.revision, records: snapshot.records, meta: snapshot.meta,
                                             sync: newState))
            } else {
                try commitOrUndo(store, snapshot, newState, written: written, previous: raw)
            }
            for dev in drop {
                if let path = FolderLayout.deviceFile(dev) { try? access.remove(path) }
                if let path = FolderLayout.signatureFile(dev) { try? access.remove(path) }
                if let path = FolderLayout.witnessFile(dev) { try? access.remove(path) }
                if let path = FolderLayout.witnessSignatureFile(dev) { try? access.remove(path) }
                FolderBlobs(access: access).removeV2Capabilities(dev)
            }
        }
        return runOnce(store: store, random: random, clock: clock)
    }

    /// Desktop `parse_keyring`: size bound, strict JSON, an object; no structure check (`Keyring.dropMembers` does it).
    static func parseKeyringJSON(_ data: [UInt8]) throws -> JSONValue {
        guard data.count <= Keyring.maxKeyringBytes else { throw KeyringError("too-large", "\(data.count) > \(Keyring.maxKeyringBytes)") }
        let value: JSONValue
        do { value = try CanonicalJSON.parse(data) } catch { throw KeyringError("bad-json", "keyring is not valid JSON") }
        guard case .object = value else { throw KeyringError("bad-keyring", "keyring must be an object") }
        return value
    }
}
