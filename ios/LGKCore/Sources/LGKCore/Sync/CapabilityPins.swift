import Foundation

/// Where this device keeps its capability pins (desktop `sync/capability_pins.py`, Kotlin `CapabilityPinStore`):
/// device-local, never in the vault, a sync folder, the App Group container or a backup (the apps: a
/// `FileCapabilityPinStore` in their own Application Support folder, excluded from backup).
public protocol CapabilityPinStore: Sendable {
    /// The stored bytes (at most `CapabilityPins.maxBytes` + 1), or nil when there are none or they cannot be read.
    func read() -> [UInt8]?
    /// Replaces the stored bytes atomically; when it throws, the old bytes stay.
    func write(_ data: [UInt8]) throws
}

/// Which features this device no longer accepts first-kind capability files for, per sync group (`FeatureCapability`).
/// Once every other current member of a folder group has a valid second-kind file for a feature (`.lgkcap2` /
/// `.lgkcol2` / `.lgkicon2`), the feature is pinned for (group, this device): from then on only the second kind counts
/// there, so a copied heartbeat or early view under a first-kind name no longer makes a member look capable.
///
/// Format (the same as the desktop and Android file): `{"version":1,"pins":{<group_id>:{<device_id>:[<feature>,...]}}}`.
/// Everything fails soft: a missing, unreadable, oversized or damaged store, or a wrong-typed entry, reads as "no pin",
/// which is the behaviour before pins existed (first-kind files count). A failed write keeps the old bytes.
///
/// `enabled` is false for now (desktop `capability_pins.ENABLED`, Kotlin `CapabilityPins.enabled`): every app writes
/// and accepts second-kind files, but nothing is pinned or read as pinned, so first-kind files keep counting
/// everywhere. A pinned group counts a member whose app writes only first-kind files as not capable, and every app
/// released before second-kind files existed is such a member: turn this on (here and in the desktop and Kotlin
/// `CapabilityPins`) only once every platform's released app has written second-kind files for a while
/// (`docs/PENDING.md`).
public enum CapabilityPins {
    public static let version: Int64 = 1
    public static let maxBytes = 64 * 1024
    /// At most this many (group, device) entries; past it no new pin is stored (the window stays open there).
    public static let maxEntries = 256
    /// The file name the apps use (desktop `FILENAME`).
    public static let fileName = "sync-capability-pins.json"
    /// Features that have second-kind capability files (desktop `FEATURES`).
    public static let features: Set<String> = Set(FeatureCapability.Feature.allCases.compactMap { $0.pinName })

    private static let flagLock = NSLock()
    private static let writeLock = NSLock()
    nonisolated(unsafe) private static var isEnabled = false

    /// Whether pins are stored and honoured (see above). Off: `load` is empty and `add` stores nothing. Tests turn it on.
    static var enabled: Bool {
        get { flagLock.lock(); defer { flagLock.unlock() }; return isEnabled }
        set { flagLock.lock(); defer { flagLock.unlock() }; isEnabled = newValue }
    }

    /// Group id -> device id -> pinned features; anything malformed is left out (desktop `_read_all`).
    static func parse(_ raw: [UInt8]?) -> [String: [String: Set<String>]] {
        guard let raw, raw.count <= maxBytes, case .object(let doc)? = try? CanonicalJSON.parse(raw),
              case .int(let v)? = doc["version"], v == version, case .object(let pins)? = doc["pins"] else { return [:] }
        var out: [String: [String: Set<String>]] = [:]
        for (groupID, devices) in pins {
            guard Identifier.isValid(groupID), case .object(let byDevice) = devices else { continue }
            var kept: [String: Set<String>] = [:]
            for (deviceID, list) in byDevice {
                guard Identifier.isValid(deviceID), case .array(let items) = list else { continue }
                var set = Set<String>()
                for item in items {
                    if case .string(let name) = item, features.contains(name) { set.insert(name) }
                }
                if !set.isEmpty { kept[deviceID] = set }
            }
            if !kept.isEmpty { out[groupID] = kept }
        }
        return out
    }

    /// The features `deviceID` pinned in `groupID` (empty when none, when the store cannot be read, or when off).
    public static func load(_ store: (any CapabilityPinStore)?, groupID: String, deviceID: String) -> Set<String> {
        guard let store, enabled else { return [] }
        return parse(store.read())[groupID]?[deviceID] ?? []
    }

    /// Pins `requested` for (`groupID`, `deviceID`); whether the store now holds them. Never throws.
    @discardableResult
    public static func add(_ store: (any CapabilityPinStore)?, groupID: String, deviceID: String,
                           features requested: Set<String>) -> Bool {
        let wanted = requested.intersection(Self.features)
        guard let store, enabled, !wanted.isEmpty, Identifier.isValid(groupID), Identifier.isValid(deviceID) else {
            return false
        }
        writeLock.lock(); defer { writeLock.unlock() }
        var pins = parse(store.read())
        let have = pins[groupID]?[deviceID] ?? []
        if wanted.isSubset(of: have) { return true }
        if have.isEmpty && pins.values.reduce(0, { $0 + $1.count }) >= maxEntries { return false }
        pins[groupID, default: [:]][deviceID] = have.union(wanted)
        var encodedPins: [String: JSONValue] = [:]
        for (group, devices) in pins {
            var encodedDevices: [String: JSONValue] = [:]
            for (device, names) in devices {
                encodedDevices[device] = JSONValue.array(names.sorted().map { JSONValue.string($0) })
            }
            encodedPins[group] = JSONValue.object(encodedDevices)
        }
        let doc = JSONValue.object(["version": JSONValue.int(version), "pins": JSONValue.object(encodedPins)])
        do {
            try store.write(try CanonicalJSON.encode(doc, dialect: .utf8))
        } catch {
            return false
        }
        return true
    }
}

/// The pin file at `url` (desktop `_read_all` / `atomic_write_json`): a link, a missing, oversized or unreadable file
/// reads as nil; a write is atomic (a failed one keeps the old file) and the file is excluded from backup.
public struct FileCapabilityPinStore: CapabilityPinStore {
    public let url: URL

    public init(url: URL) { self.url = url }

    public func read() -> [UInt8]? {
        // Not a link and a plain file (`attributesOfItem` does not follow a final link).
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: url.path),
              (attributes[.type] as? FileAttributeType) == .typeRegular,
              let h = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? h.close() }
        guard let data = try? h.read(upToCount: CapabilityPins.maxBytes + 1), data.count <= CapabilityPins.maxBytes else {
            return nil
        }
        return Array(data)
    }

    public func write(_ data: [UInt8]) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(data).write(to: url, options: .atomic)
        #if canImport(Darwin)
        // Device-local: never in an iCloud or computer backup (the atomic write replaced the file, so set it each time).
        var target = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? target.setResourceValues(values)
        #endif
    }
}
