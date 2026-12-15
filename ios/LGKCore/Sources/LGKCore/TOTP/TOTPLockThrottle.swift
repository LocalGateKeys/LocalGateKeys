import Foundation
#if canImport(Security)
import Security
#endif

/// One 2FA lock's saved wrong-try count (owner decision D7: kept across restarts, the same rule on every platform).
/// It holds a count and a date only: nothing derived from a tried password or recovery code.
public struct TOTPThrottleRecord: Equatable, Sendable {
    public var failures: Int
    /// Wall-clock end of the wait; nil when there is none.
    public var lockedUntil: Date?

    public init(failures: Int, lockedUntil: Date?) {
        self.failures = failures
        self.lockedUntil = lockedUntil
    }
}

/// What reading one saved count found.
public enum TOTPThrottleLoad: Equatable, Sendable {
    /// No saved count: a fresh start.
    case missing
    /// A saved count that cannot be read or fails its checks, or a store that cannot be reached.
    case damaged
    case found(TOTPThrottleRecord)
}

/// The Keychain surface the saved counts need: one item per account. Tests inject an in-memory one.
public protocol TOTPThrottleKeychain: Sendable {
    /// The item's data, or nil when there is no item; throws when the Keychain cannot be read.
    func read(_ account: String) throws -> Data?
    func write(_ account: String, _ data: Data) throws
    /// Removes the item; no item is not an error.
    func delete(_ account: String) throws
}

/// The saved counts, one Keychain item per lock key id (the stored lock's own random id, never anything derived
/// from a tried secret). Each item is JSON `{"v":1,"id":<key id>,"failures":n,"locked_until_ms":t}` (`t` in
/// milliseconds since 1970, 0 for no wait); an item whose id is not the one asked for counts as damaged.
public struct TOTPThrottleStore: Sendable {
    public static let accountPrefix = "totp-lock-throttle/"
    static let version = 1

    public let keychain: any TOTPThrottleKeychain

    public init(keychain: any TOTPThrottleKeychain) {
        self.keychain = keychain
    }

    private struct Stored: Codable {
        var v: Int
        var id: String
        var failures: Int
        var lockedUntil: Int64

        enum CodingKeys: String, CodingKey {
            case v, id, failures
            case lockedUntil = "locked_until_ms"
        }
    }

    public static func account(_ keyID: String) -> String { accountPrefix + keyID }

    /// Never throws: a Keychain that cannot be read is `.damaged`, never `.missing`.
    public func load(keyID: String) -> TOTPThrottleLoad {
        let data: Data?
        do { data = try keychain.read(Self.account(keyID)) } catch { return .damaged }
        guard let data else { return .missing }
        guard let s = try? JSONDecoder().decode(Stored.self, from: data), s.v == Self.version, s.id == keyID,
              (0...TOTPLockThrottle.maxFailures).contains(s.failures), s.lockedUntil >= 0 else { return .damaged }
        let until = s.lockedUntil > 0 ? Date(timeIntervalSince1970: TimeInterval(s.lockedUntil) / 1000) : nil
        return .found(TOTPThrottleRecord(failures: s.failures, lockedUntil: until))
    }

    public func save(keyID: String, _ record: TOTPThrottleRecord) throws {
        var ms: Int64 = 0
        if let until = record.lockedUntil {
            let value = (until.timeIntervalSince1970 * 1000).rounded(.up)
            ms = value.isFinite ? Int64(max(1, min(value, 9_000_000_000_000_000))) : 0
        }
        let failures = min(max(record.failures, 0), TOTPLockThrottle.maxFailures)
        let enc = JSONEncoder()
        enc.outputFormatting = .sortedKeys
        let data = try enc.encode(Stored(v: Self.version, id: keyID, failures: failures, lockedUntil: ms))
        try keychain.write(Self.account(keyID), data)
    }

    public func delete(keyID: String) throws {
        try keychain.delete(Self.account(keyID))
    }
}

/// Wrong 2FA password and recovery code tries per lock key id (contract 8 "Throttle", owner decision D7): the first
/// 5 wrong tries are free, then 30 s, doubling with each further one, at most 15 min. Only a successful try of the
/// same key id starts its count again.
///
/// Within a process the wait follows the monotonic clock, so changing the wall clock cannot shorten or lengthen it.
/// Each count is also saved in `store` (when set) with a wall-clock end, and read back once per process, the first
/// time its key id is used: the wait left is the saved end minus now, never more than the full wait for the count
/// (a clock set back cannot lengthen it), none once the end has passed (the count stays). A damaged saved count, or
/// a store that cannot be read, counts as 5 wrong tries with no wait and is saved again. Saving is best effort: when
/// it fails the count in this process still applies.
public struct TOTPLockThrottle {
    public static let freeFailures = 5
    public static let firstWait: Int64 = 30
    public static let maxWait: Int64 = 900
    public static let maxFailures = 1_000_000

    /// Where counts are kept between launches; nil keeps them in this process only.
    public var store: TOTPThrottleStore?

    private struct Count {
        var failures = 0
        var waitUntil: ContinuousClock.Instant?
    }

    /// Every key id used in this process (a key id with a count read or a success has an entry).
    private var counts: [String: Count] = [:]

    public init(store: TOTPThrottleStore? = nil) {
        self.store = store
    }

    /// The full wait in seconds after `failures` wrong tries (0 while tries are still free).
    public static func fullWait(failures: Int) -> Int64 {
        guard failures >= freeFailures else { return 0 }
        let doublings = min(failures - freeFailures, 5)
        return min(firstWait << Int64(doublings), maxWait)
    }

    /// The count of wrong tries for `keyID` (reads the saved count first, once per process).
    public mutating func failures(keyID: String, instant: ContinuousClock.Instant, wall: Date) -> Int {
        loaded(keyID, instant: instant, wall: wall).failures
    }

    /// Seconds left before another try at `keyID`, nil when a try is allowed.
    public mutating func remaining(keyID: String, instant: ContinuousClock.Instant, wall: Date) -> Int64? {
        Self.seconds(loaded(keyID, instant: instant, wall: wall).waitUntil, at: instant)
    }

    /// The longest wait of any key id used in this process, nil when there is none.
    public func longestRemaining(instant: ContinuousClock.Instant) -> Int64? {
        counts.values.compactMap { Self.seconds($0.waitUntil, at: instant) }.max()
    }

    /// One try that opened none of `keyIDs`: counted once for each of them, and saved.
    public mutating func noteFailure(keyIDs: Set<String>, instant: ContinuousClock.Instant, wall: Date) {
        for keyID in keyIDs {
            var c = loaded(keyID, instant: instant, wall: wall)
            c.failures = min(c.failures + 1, Self.maxFailures)
            let wait = Self.fullWait(failures: c.failures)
            if wait > 0 { c.waitUntil = instant + .seconds(wait) }
            counts[keyID] = c
            let until = wait > 0 ? wall.addingTimeInterval(TimeInterval(wait)) : nil
            try? store?.save(keyID: keyID, TOTPThrottleRecord(failures: c.failures, lockedUntil: until))
        }
    }

    /// A successful try of `keyID`: its count starts again here and its saved count is deleted.
    public mutating func noteSuccess(keyID: String) {
        counts[keyID] = Count()
        try? store?.delete(keyID: keyID)
    }

    private mutating func loaded(_ keyID: String, instant: ContinuousClock.Instant, wall: Date) -> Count {
        if let c = counts[keyID] { return c }
        var c = Count()
        if let store {
            switch store.load(keyID: keyID) {
            case .missing:
                break
            case .damaged:
                c.failures = Self.freeFailures
                try? store.save(keyID: keyID, TOTPThrottleRecord(failures: c.failures, lockedUntil: nil))
            case .found(let r):
                c.failures = r.failures
                let full = Self.fullWait(failures: r.failures)
                if let until = r.lockedUntil, full > 0 {
                    let left = min(until.timeIntervalSince(wall), TimeInterval(full))
                    if left > 0 { c.waitUntil = instant + .milliseconds(Int64((left * 1000).rounded(.up))) }
                }
            }
        }
        counts[keyID] = c
        return c
    }

    private static func seconds(_ until: ContinuousClock.Instant?, at instant: ContinuousClock.Instant) -> Int64? {
        guard let until else { return nil }
        let left = until - instant
        guard left > .zero else { return nil }
        let (seconds, atto) = left.components
        return seconds + (atto > 0 ? 1 : 0)
    }
}

#if canImport(Security)
/// The system Keychain for the saved counts: generic passwords in `accessGroup` (nil: the app's default group),
/// readable after the first unlock of this device without user presence (they hold a count and a date, never a
/// secret), never synchronised, data protection Keychain on the Mac.
public struct SystemTOTPThrottleKeychain: TOTPThrottleKeychain {
    public static let service = "app.localgatekeys.totp-lock-throttle"
    public let accessGroup: String?

    public init(accessGroup: String?) {
        self.accessGroup = accessGroup
    }

    private func query(_ account: String) -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: Self.service,
                                kSecAttrAccount as String: account,
                                kSecAttrSynchronizable as String: false,
                                kSecUseDataProtectionKeychain as String: true]
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        return q
    }

    public func read(_ account: String) throws -> Data? {
        var q = query(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = out as? Data else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
        return data
    }

    public func write(_ account: String, _ data: Data) throws {
        let updated = SecItemUpdate(query(account) as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if updated == errSecSuccess { return }
        guard updated == errSecItemNotFound else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(updated)) }
        var q = query(account)
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let added = SecItemAdd(q as CFDictionary, nil)
        guard added == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(added)) }
    }

    public func delete(_ account: String) throws {
        let status = SecItemDelete(query(account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
    }
}
#endif
