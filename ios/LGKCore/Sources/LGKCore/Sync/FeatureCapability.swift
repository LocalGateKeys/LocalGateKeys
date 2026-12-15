/// Folder capability files (desktop `attachment_flow`; Kotlin `FeatureCapability`): a signed, zero-record, format-1
/// view of the current epoch in `LocalGateKeys Sync/attachments/`, one per feature, telling the other members what this
/// device reads. The view counter tells the features apart, so a file copied under the other name never counts:
///
/// - documents: `<device>.lgkcap` (+ `.lgkcap.lgksig`), counter 0;
/// - personal collections (sub-plan 07 Task 4): `<device>.lgkcol` (+ `.lgkcol.lgksig`), counter 1;
/// - the emergency access plan (sub-plan 08): `<device>.lgkheircap` (+ `.lgkheircap.lgksig`), counter
///   `FolderBlobs.heirCapCounter`;
/// - custom item icons (contract 2026-11-30 I4): `<device>.lgkicon` (+ `.lgkicon.lgksig`), counter 2.
///
/// Second kind (documents, collections, icons; desktop `CAP_V2_FEATURES`, Kotlin `FeatureCapability`):
/// `<device>.lgkcap2` / `.lgkcol2` / `.lgkicon2` (+ `.lgksig`), the same zero-record signed format-1 view with a counter
/// reserved at the top of the range (`Feature.v2Counter`, at or above `reservedCounterMin`, which no view, witness or
/// heartbeat is written with), so a copy of any other signed file never counts as one. Both kinds are written. A member
/// counts as capable with a valid second-kind file, or with a valid first-kind one until this device pinned the
/// feature for the group (`CapabilityPins`: every other member had a valid second-kind file). Vectors:
/// `tests/vectors/sync/attachments/capability_v2.json`.
///
/// Vectors: `tests/vectors/share/collections/capability.json`. `FolderSync` with `collections` writes this device's
/// `.lgkcol` file (`FolderBlobs.writeCapability(feature:)`) and checks every other member's.
public enum FeatureCapability {
    /// View counters at or above this are reserved for capability files (desktop `RESERVED_COUNTER_MIN`): 2^53 - 16.
    public static let reservedCounterMin: Int64 = 9_007_199_254_740_976

    /// Throws when `counter` is in the range reserved for capability files: no view or witness file is written with one.
    public static func requireUnreserved(_ counter: Int64) throws {
        if counter >= reservedCounterMin {
            throw FolderSyncError("write-failed", "view counter is in the range reserved for capability files")
        }
    }

    public enum Feature: Sendable, CaseIterable {
        case documents, collections, heir, icons

        public var suffix: String {
            switch self {
            case .documents: FolderBlobs.capSuffix
            case .collections: ".lgkcol"
            case .heir: FolderBlobs.heirCapSuffix
            case .icons: ".lgkicon"
            }
        }

        public var signatureSuffix: String {
            switch self {
            case .documents: FolderBlobs.capSigSuffix
            case .collections: ".lgkcol.lgksig"
            case .heir: FolderBlobs.heirCapSigSuffix
            case .icons: ".lgkicon.lgksig"
            }
        }

        public var counter: Int64 {
            switch self {
            case .documents: 0
            case .collections: 1
            case .heir: FolderBlobs.heirCapCounter
            case .icons: 2
            }
        }

        /// The second-kind file; nil for heir (its counter is already reserved).
        public var v2Suffix: String? {
            switch self {
            case .documents: return ".lgkcap2"
            case .collections: return ".lgkcol2"
            case .heir: return nil
            case .icons: return ".lgkicon2"
            }
        }

        /// The signature of the second-kind file; nil for heir.
        public var v2SignatureSuffix: String? {
            switch self {
            case .documents: return ".lgkcap2.lgksig"
            case .collections: return ".lgkcol2.lgksig"
            case .heir: return nil
            case .icons: return ".lgkicon2.lgksig"
            }
        }

        /// The counter of the second-kind file (2^53 - 2, 2^53 - 3, 2^53 - 4); nil for heir.
        public var v2Counter: Int64? {
            switch self {
            case .documents: return 9_007_199_254_740_990
            case .collections: return 9_007_199_254_740_989
            case .heir: return nil
            case .icons: return 9_007_199_254_740_988
            }
        }

        /// The key in `CapabilityPins` (desktop feature name); nil for heir.
        public var pinName: String? {
            switch self {
            case .documents: return "documents"
            case .collections: return "collections"
            case .heir: return nil
            case .icons: return "icons"
            }
        }
    }

    /// Whether `raw` (with signature `sig`) is `deviceID`'s capability file for `feature` under `gk`, signed by
    /// `signer` (base64 Ed25519; nil never counts). Anything malformed is simply "not capable".
    public static func verify(_ raw: [UInt8]?, sig: [UInt8]?, key gk: GroupKey, deviceID: String, signer: String?,
                              feature: Feature) -> Bool {
        guard let raw, let sig, let signer, raw.count <= FolderBlobs.maxCapBytes, sig.count <= ViewSignature.maxBytes,
              let view = try? ViewFile.decode(raw, key: gk, expectedDeviceID: deviceID, maxBytes: FolderBlobs.maxCapBytes,
                                              maxRecords: 0),
              view.header.counter == feature.counter,
              let key = try? ViewSignature.verify(sig, raw: raw, header: view.header) else { return false }
        return Array(Base64.encode(key).utf8) == Array(signer.utf8)
    }

    /// Whether `raw` (with signature `sig`) is `deviceID`'s second-kind capability file for `feature` under `gk`, signed
    /// by `signer`: like `verify`, with the feature's reserved counter, and a format-1 view only. False for heir.
    public static func verifyV2(_ raw: [UInt8]?, sig: [UInt8]?, key gk: GroupKey, deviceID: String, signer: String?,
                                feature: Feature) -> Bool {
        guard let counter = feature.v2Counter, let raw, let sig, let signer, raw.count <= FolderBlobs.maxCapBytes,
              sig.count <= ViewSignature.maxBytes,
              let view = try? ViewFile.decode(raw, key: gk, expectedDeviceID: deviceID, maxBytes: FolderBlobs.maxCapBytes,
                                              maxRecords: 0),
              view.header.format == ViewFile.format, view.header.counter == counter,
              let key = try? ViewSignature.verify(sig, raw: raw, header: view.header) else { return false }
        return Array(Base64.encode(key).utf8) == Array(signer.utf8)
    }

    /// The capability file and its signature for `identity` under `gk`.
    public static func encode(key gk: GroupKey, identity: DeviceIdentity, feature: Feature, clock: some UnixClock,
                              random: some RandomSource) throws -> (file: [UInt8], sig: [UInt8]) {
        let raw = try ViewFile.encode(key: gk, deviceID: identity.deviceID, counter: feature.counter, states: [],
                                      now: clock, random: random)
        return (raw, try ViewSignature.sign(raw, header: try ViewFile.decodeHeader(raw), identity: identity))
    }

    /// The second-kind capability file and its signature for `identity` under `gk` (`feature` must have one).
    public static func encodeV2(key gk: GroupKey, identity: DeviceIdentity, feature: Feature, clock: some UnixClock,
                                random: some RandomSource) throws -> (file: [UInt8], sig: [UInt8]) {
        guard let counter = feature.v2Counter else {
            throw FolderSyncError("write-failed", "no second-kind capability file for this feature")
        }
        let raw = try ViewFile.encode(key: gk, deviceID: identity.deviceID, counter: counter, states: [],
                                      now: clock, random: random)
        return (raw, try ViewSignature.sign(raw, header: try ViewFile.decodeHeader(raw), identity: identity))
    }
}
