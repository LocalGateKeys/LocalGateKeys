/// This device's membership of a sync group (desktop `vault_bridge.SyncGroupState`).
public struct SyncGroupState: Equatable, Sendable {
    public var groupID: String
    public var epoch: Int64
    public var key: [UInt8]
    public var identity: DeviceIdentity
    public var installID: String
    /// True once the group uses the cloud folder (joined or attached there).
    public var hasFolder: Bool
    /// Last counter and sha256 hex of the last file accepted per peer.
    public var lastSeen: [String: Int64]
    public var peerDigests: [String: String]
    public var membersEpoch: Int64
    public var members: [String]
    /// Bytes of the last accepted keyring (restored over a rolled-back or tampered one).
    public var keyring: [UInt8]?
    /// The last own-file counter reserved; saved before the file carrying it is written.
    public var ownCounter: Int64
    /// Device id -> base64 Ed25519 key its view files are signed with (desktop `view_signers`, audit M-7): this
    /// device's own key once it wrote a signed view, and each peer's once a signed view of it verified. A pinned
    /// peer's views must carry a valid signature by that key. Adopting a new epoch keeps only the own entry.
    /// The app's store must persist it (an empty map just means no peer is pinned yet).
    public var viewSigners: [String: String]
    /// The LAN peers this device pinned (at most `LanPeers.maxPeers`, revoked ones included); empty in
    /// states stored before the field existed.
    public var lanPeers: [LanPeer]
    /// Keyring members added by another device since the user last confirmed the member list (desktop
    /// `unacked_members`, audit M10). A rotation with no explicit `keep` never wraps the new key to them;
    /// the Sync page asks the user to confirm them (`FolderSync.acknowledgeMembers`). Empty in older states.
    public var unackedMembers: [String]
    /// Rollback witnesses (desktop `peer_generations`, 2026-10-29): the highest vault generation each peer
    /// published; never lowered. Survives an epoch change.
    public var peerGenerations: [String: Int64]
    /// The highest generation of THIS vault a peer has seen above our own (0 = none). Sticky: only the user's
    /// "This was me" (`Witness.acknowledgeRollback`) clears it.
    public var rollbackSuspected: Int64
    /// Peer ids that showed view-format-2 support (desktop `witness_peers`), sorted.
    public var witnessPeers: [String]
    /// Folder: the view counter of each peer's last view that published a generation (desktop
    /// `witness_counters`); cleared on an epoch change.
    public var witnessCounters: [String: Int64]
    /// Added to the store's committed revision to give this vault's generation (plan B5): raised only by the
    /// acknowledgement, so a restored store publishes a lower generation than before.
    public var generationOffset: Int64
    /// Wi-Fi peers that showed they read documents (desktop `attachment_peers`, attachment sync 2026-10-29), sorted.
    /// They get document items in LAN views. Stored only when not empty.
    public var attachmentPeers: [String]
    /// Peer device id -> wall-clock time (Unix seconds) this device last accepted that peer's changes (UX plan
    /// workstream 6, desktop `peer_synced_at`, Android `peerSyncedAt`). Local only: never written to the folder or
    /// sent over Wi-Fi. Stored only when not empty.
    public var peerSyncedAt: [String: Int64]
    /// Wi-Fi peers that answered a `features` message listing `collections` (desktop `collection_peers`, sub-plan 07
    /// Task 4), sorted: personal collection states go into views (and are merged) only with them. Stored only when not
    /// empty.
    public var collectionPeers: [String]
    /// Wi-Fi peers that answered `heir-hello` (sub-plan 08, desktop `heir_peers`), sorted: only they receive the
    /// emergency access plan over Wi-Fi. Stored only when not empty.
    public var heirPeers: [String]
    /// Removal records v2 this device accepted (desktop `removals`, `RemovalRecords`): canonical base64 of each record's
    /// bytes, at most `RemovalRecords.maxRecords`, in the order kept (first per device wins). A removed device id never
    /// syncs again. Stored only when not empty.
    public var removals: [String]
    /// Wi-Fi peers that answered a `features` message listing `removal-v2` (desktop `rekey_peers`), sorted: only they
    /// get the `removals` exchange and the key handover. Stored only when not empty.
    public var rekeyPeers: [String]
    /// `seen_epoch` of a Wi-Fi peer that is not listed in `lanPeers` (the phone's QR-paired host, kept in the Keychain):
    /// host device id -> the epoch of the last view received from it (removal v2 key handover). At most one entry (the
    /// current host). Stored only when not empty.
    public var hostSeenEpoch: [String: Int64]
    /// A Wi-Fi peer removed as lost or stolen (or unpaired) since the group key last changed still holds `key`
    /// (desktop `lan_removed`, audit M9): a cloud folder added later gets a fresh key. Cleared on every key change
    /// (`FolderSync.epochReset`). Stored only when true.
    public var lanRemoved: Bool
    /// Device id -> base64 Ed25519 record-signing key pinned per keyring member (desktop `record_signers`, fix wave
    /// R2): the first key seen. A member whose keyring key differs from its pin signs no removal record until the
    /// user confirms it again (`RemovalRecords.repinSigners`). At most `RemovalRecords.maxRecordSigners`. Stored
    /// only when not empty.
    public var recordSigners: [String: String]
    /// The verified rotation note (`RotationNote`) of the epoch this device holds: the key is handed on over Wi-Fi
    /// only with it (desktop `rotation_note`). May be stale (another epoch); checked when used. Stored when set.
    public var rotationNote: [UInt8]?
    /// True when `rotationNote` came together with its epoch's key (own rotation, a folder added with a fresh key,
    /// the folder run that moved this device to that epoch, an accepted Wi-Fi `key-update`); desktop `note_bound`
    /// (re-review R3-C1). Only such a note refuses records (`RemovalRecords.boundNote`). Stored only when true.
    public var noteBound: Bool
    /// Unix seconds since the folder key file has been one epoch behind the held one (cloud lag), 0 when not
    /// (desktop `cloud_lag_since`, fix wave R5). Stored only when not 0.
    public var cloudLagSince: Int64
    /// Wi-Fi peers that answered a `features` message listing `icons` (desktop `icon_peers`, contract 2026-11-30 I4),
    /// sorted: custom item icon states go into views (and are merged) only with them. Stored only when not empty.
    public var iconPeers: [String]

    public init(groupID: String, epoch: Int64, key: [UInt8], identity: DeviceIdentity, installID: String,
                hasFolder: Bool = true, lastSeen: [String: Int64] = [:], peerDigests: [String: String] = [:],
                membersEpoch: Int64 = 0, members: [String] = [], keyring: [UInt8]? = nil, ownCounter: Int64 = 0,
                viewSigners: [String: String] = [:], lanPeers: [LanPeer] = [], unackedMembers: [String] = [],
                peerGenerations: [String: Int64] = [:], rollbackSuspected: Int64 = 0, witnessPeers: [String] = [],
                witnessCounters: [String: Int64] = [:], generationOffset: Int64 = 0,
                attachmentPeers: [String] = [], peerSyncedAt: [String: Int64] = [:], collectionPeers: [String] = [],
                heirPeers: [String] = [], removals: [String] = [], rekeyPeers: [String] = [],
                hostSeenEpoch: [String: Int64] = [:], lanRemoved: Bool = false, recordSigners: [String: String] = [:],
                rotationNote: [UInt8]? = nil, noteBound: Bool = false, cloudLagSince: Int64 = 0,
                iconPeers: [String] = []) {
        self.groupID = groupID; self.epoch = epoch; self.key = key; self.identity = identity
        self.installID = installID; self.hasFolder = hasFolder; self.lastSeen = lastSeen
        self.peerDigests = peerDigests; self.membersEpoch = membersEpoch; self.members = members
        self.keyring = keyring; self.ownCounter = ownCounter; self.viewSigners = viewSigners
        self.lanPeers = lanPeers
        self.unackedMembers = unackedMembers
        self.peerGenerations = peerGenerations; self.rollbackSuspected = rollbackSuspected
        self.witnessPeers = witnessPeers; self.witnessCounters = witnessCounters
        self.generationOffset = generationOffset
        self.attachmentPeers = attachmentPeers
        self.peerSyncedAt = peerSyncedAt
        self.collectionPeers = collectionPeers
        self.heirPeers = heirPeers
        self.removals = removals; self.rekeyPeers = rekeyPeers
        self.hostSeenEpoch = hostSeenEpoch
        self.lanRemoved = lanRemoved
        self.recordSigners = recordSigners; self.rotationNote = rotationNote; self.noteBound = noteBound
        self.cloudLagSince = cloudLagSince
        self.iconPeers = iconPeers
    }

    /// Most peers kept in `peerSyncedAt` (desktop `MAX_PEERS_SEEN`).
    public static let maxPeerSyncedAt = 64
    /// Largest stored time (desktop `_MAX_INT53`).
    public static let maxSyncedAtValue: Int64 = 9_007_199_254_740_991

    /// This state with `peers` accepted at `now` (desktop `synced_with`): own id ignored, the `limit` most recent
    /// peers kept. Unchanged when no other peer is given.
    public func synced(with peers: some Collection<String>, now: Int64, limit: Int = maxPeerSyncedAt) -> SyncGroupState {
        let others = peers.filter { $0 != deviceID }
        guard !others.isEmpty else { return self }
        let at = min(max(0, now), Self.maxSyncedAtValue)
        var times = peerSyncedAt
        for p in others { times[p] = at }
        if times.count > limit {
            // Most recent first; equal times by id so the kept set does not depend on dictionary order.
            let kept = times.sorted { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key }.prefix(limit)
            times = Dictionary(uniqueKeysWithValues: kept.map { ($0.key, $0.value) })
        }
        var next = self
        next.peerSyncedAt = times
        return next
    }

    public var deviceID: String { identity.deviceID }
    func groupKey() throws -> GroupKey { try GroupKey(groupID: groupID, epoch: epoch, key: key) }
}

/// What the store holds for sync: every record as its synced wrapper, the per-id sync meta and the group state.
public struct StoreSnapshot: Equatable, Sendable {
    public var records: [String: JSONValue]
    public var meta: [String: SyncMeta]
    public var sync: SyncGroupState?
    /// Changes on every commit; a commit against an older revision is refused.
    public var revision: Int64
    /// The share groups of this vault (sub-plan 07, `ShareRecord.encode`), exactly as stored: nil when there is none.
    /// Kept raw so a damaged entry never stops the store from loading (`ShareGroups.records` decodes it strictly and
    /// the share readers fail closed). Device-only secrets: never a record, so never in a view, a backup or an export.
    public var shares: JSONValue?
    /// The Mac's old local collections were moved into this store (`CollectionMigration`, sub-plan 07): the migration
    /// never runs again, even from a local data file that still holds them. Device-only, like `shares`: never a
    /// record, so never synced, in a view, a backup or an export.
    public var collectionsMigrated: Bool
    /// This device's identity in the sync group it last left (`KeptIdentity`), reused when it joins that group again.
    /// Device-only, like `shares`: never a record, so never synced, in a view, a backup or an export.
    public var keptIdentity: KeptIdentity?
    /// The sync base stores for field merge (`SyncBases`, contract 2026-12-01 F3), exactly as stored. Device-only,
    /// like `shares`: never a record, so never synced, in a view, a backup or an export.
    public var bases: SyncBaseStores
    /// Device-local evidence for live clashes, kept in the sealed store state.
    public var siblings: SyncSiblingStores

    public init(records: [String: JSONValue] = [:], meta: [String: SyncMeta] = [:], sync: SyncGroupState? = nil,
                revision: Int64 = 0, shares: JSONValue? = nil, collectionsMigrated: Bool = false,
                keptIdentity: KeptIdentity? = nil, bases: SyncBaseStores = SyncBaseStores(),
                siblings: SyncSiblingStores = SyncSiblingStores()) {
        self.records = records; self.meta = meta; self.sync = sync; self.revision = revision; self.shares = shares
        self.collectionsMigrated = collectionsMigrated
        self.keptIdentity = keptIdentity
        self.bases = bases
        self.siblings = siblings
    }
}

/// One atomic store write: the full new records, meta and group state, based on `baseRevision`.
public struct StoreChange: Equatable, Sendable {
    /// What a commit does with the stored share groups: `keep` them as they are (every write that is not about a
    /// share), or `set` them (nil: none left).
    public enum Shares: Equatable, Sendable {
        case keep
        case set(JSONValue?)
    }

    /// What a commit does with the kept identity: `keep` it (every write but Leave, Reset and a join that uses or
    /// drops it), or `set` it (nil: none).
    public enum Kept: Equatable, Sendable {
        case keep
        case set(KeptIdentity?)
    }

    public var baseRevision: Int64
    public var records: [String: JSONValue]
    public var meta: [String: SyncMeta]
    public var sync: SyncGroupState?
    public var shares: Shares
    /// Sets `StoreSnapshot.collectionsMigrated`; nil keeps it as stored (every write but the migration's).
    public var collectionsMigrated: Bool?
    public var keptIdentity: Kept
    /// What a commit does with the sync base stores: `keep` them (every write but a sync run that remembered a merged
    /// pair, and Reset sync), or `set` them. Either way the store's commit hook (`SyncBases.capture`) then remembers the
    /// versions this commit replaces and prunes.
    public var bases: Bases
    public var siblings: Siblings

    public enum Siblings: Equatable, Sendable {
        case keep
        case set(SyncSiblingStores)
    }

    /// See `bases`.
    public enum Bases: Equatable, Sendable {
        case keep
        case set(SyncBaseStores)
    }

    public init(baseRevision: Int64, records: [String: JSONValue], meta: [String: SyncMeta], sync: SyncGroupState?,
                shares: Shares = .keep, collectionsMigrated: Bool? = nil, keptIdentity: Kept = .keep,
                bases: Bases = .keep, siblings: Siblings = .keep) {
        self.baseRevision = baseRevision; self.records = records; self.meta = meta; self.sync = sync
        self.shares = shares; self.collectionsMigrated = collectionsMigrated; self.keptIdentity = keptIdentity
        self.bases = bases
        self.siblings = siblings
    }

    public func siblings(after stored: SyncSiblingStores) -> SyncSiblingStores {
        if case .set(let value) = siblings { return value }
        return stored
    }

    /// The base stores after this commit (before the commit hook), given the ones stored before it.
    public func bases(after stored: SyncBaseStores) -> SyncBaseStores {
        if case .set(let value) = bases { return value }
        return stored
    }

    /// The kept identity after this commit, given the one stored before it.
    public func keptIdentity(after stored: KeptIdentity?) -> KeptIdentity? {
        if case .set(let value) = keptIdentity { return value }
        return stored
    }
}

/// The local vault as sync sees it. `commit` is atomic and durable before it returns, and throws when the
/// store changed since `baseRevision` (the caller syncs again).
public protocol ItemStore: AnyObject, Sendable {
    func load() throws -> StoreSnapshot
    func commit(_ change: StoreChange) throws
}

/// Never the group key, keyring or private keys in text (removal v2 review): an interpolated state shows only who and
/// where it is.
extension SyncGroupState: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "SyncGroupState(group: \(groupID), epoch: \(epoch), device: \(deviceID), key: <redacted>, "
            + "members: \(members.count), lanPeers: \(lanPeers.count), removals: \(removals.count))"
    }
    public var debugDescription: String { description }
}
