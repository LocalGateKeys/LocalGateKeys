import Foundation

/// Recently generated passwords (contract 2026-12-01, G1 and G2): the passwords the user took from the generator in
/// the last 30 days, newest first, at most 20. Kept only in this device's `LocalData.generatedHistory` (key
/// `generated_history`): never synced, never exported, never in a phone backup. Shared vectors:
/// `tests/vectors/generated_history`.
public enum GeneratedHistory {
    /// Entries kept at most.
    public static let maxEntries = 20
    /// An entry exactly 30 days old stays; one second older goes.
    public static let retentionSeconds: Int64 = 30 * 86_400
    /// A future entry beyond a day is treated as bad (the clock moved back).
    public static let futureSlackSeconds: Int64 = 86_400
    /// The browser offer ("Save the password you generated here") looks at entries newer than this.
    public static let offerWindowSeconds: Int64 = 86_400
    /// The value's length in UTF-16 code units.
    public static let maxValueUnits = 4096
    /// The label's length in characters (Unicode scalars).
    public static let maxLabelLength = 200
    public static let maxOriginLength = 2048
    public static let maxCreatedAt: Int64 = 9_007_199_254_740_991

    /// One taken password: `{id, value, created_at, origin?, label?}`, no other key.
    public struct Entry: Codable, Sendable, Equatable, Identifiable {
        /// 16 lowercase hex characters, random (for delete; never derived from the password).
        public var id: String
        /// The password exactly as taken.
        public var value: String
        /// Unix seconds.
        public var createdAt: Int64
        /// The canonical web origin it was made for, when known.
        public var origin: String?
        /// The item title it was made in (editor), only when no origin is known.
        public var label: String?

        public init(id: String, value: String, createdAt: Int64, origin: String? = nil, label: String? = nil) {
            self.id = id; self.value = value; self.createdAt = createdAt; self.origin = origin; self.label = label
        }

        enum CodingKeys: String, CodingKey {
            case id, value, createdAt = "created_at", origin, label
        }

        /// Strict: an extra key, a wrong type or a value out of range throws (the list reader drops the entry).
        public init(from decoder: Decoder) throws {
            let any = try decoder.container(keyedBy: AnyKey.self)
            for key in any.allKeys where CodingKeys(stringValue: key.stringValue) == nil {
                throw GeneratedHistoryError.malformed
            }
            let c = try decoder.container(keyedBy: CodingKeys.self)
            id = try c.decode(String.self, forKey: .id)
            value = try c.decode(String.self, forKey: .value)
            createdAt = try c.decode(Int64.self, forKey: .createdAt)
            origin = try c.decodeIfPresent(String.self, forKey: .origin)
            label = try c.decodeIfPresent(String.self, forKey: .label)
            guard isValid else { throw GeneratedHistoryError.malformed }
        }

        public func encode(to encoder: Encoder) throws {
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encode(id, forKey: .id)
            try c.encode(value, forKey: .value)
            try c.encode(createdAt, forKey: .createdAt)
            try c.encodeIfPresent(origin, forKey: .origin)
            try c.encodeIfPresent(label, forKey: .label)
        }

        /// Every rule of G1 on one entry.
        public var isValid: Bool {
            guard GeneratedHistory.isValidID(id), GeneratedHistory.isValidValue(value),
                  createdAt >= 0, createdAt <= GeneratedHistory.maxCreatedAt else { return false }
            if let origin, origin.isEmpty || origin.unicodeScalars.count > GeneratedHistory.maxOriginLength { return false }
            if let label, label.isEmpty || label.unicodeScalars.count > GeneratedHistory.maxLabelLength { return false }
            return true
        }
    }

    /// Any key, to see the whole key set of an entry.
    struct AnyKey: CodingKey {
        var stringValue: String
        var intValue: Int? { nil }
        init?(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { return nil }
    }

    /// One row of a stored list: the entry, or nil when it is malformed (dropped silently, never an error).
    struct LossyEntry: Decodable {
        let entry: Entry?
        init(from decoder: Decoder) throws {
            entry = try? Entry(from: decoder)
        }
    }

    /// A stored list as JSON: the well-formed entries; anything that is not a list reads as an empty list.
    public static func decodeList(_ data: Data) -> [Entry] {
        guard let rows = try? JSONDecoder().decode([LossyEntry].self, from: data) else { return [] }
        return rows.compactMap { $0.entry }
    }

    // MARK: - Field rules

    /// 16 lowercase hex characters.
    public static func isValidID(_ id: String) -> Bool {
        let bytes = Array(id.utf8)
        guard bytes.count == 16 else { return false }
        return bytes.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
    }

    /// 1..4096 UTF-16 code units, no NUL.
    public static func isValidValue(_ value: String) -> Bool {
        let units = value.utf16.count
        guard units >= 1, units <= maxValueUnits else { return false }
        return !value.utf8.contains(0)
    }

    /// A new random id (8 random bytes as hex).
    public static func newID(_ random: any RandomSource) -> String {
        random.bytes(count: 8).map { String(format: "%02x", $0) }.joined()
    }

    /// The canonical http(s) origin of a page URL or origin (`Origin.originOf`, then `Origin.canonicalize`, like
    /// Windows `canonical_origin_for(origin_of(...))`); nil when unknown, not http(s), plain http on a host that is not
    /// loopback, or invalid.
    public static func canonicalOrigin(_ raw: String?) -> String? {
        guard let raw, !raw.isEmpty else { return nil }
        guard let origin = try? Origin.originOf(raw) else { return nil }
        guard let canonical = try? Origin.canonicalize(origin) else { return nil }
        guard canonical.hasPrefix("https://") || canonical.hasPrefix("http://") else { return nil }
        return canonical
    }

    /// The label as stored: trimmed, at most 200 characters, nil when empty.
    public static func cleanLabel(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = Normalise.pyStrip(raw)
        guard !trimmed.isEmpty else { return nil }
        var scalars = String.UnicodeScalarView()
        scalars.append(contentsOf: trimmed.unicodeScalars.prefix(maxLabelLength))
        return String(scalars)
    }

    // MARK: - The list

    /// Newest first; ties by id ascending.
    public static func sorted(_ entries: [Entry]) -> [Entry] {
        entries.sorted { a, b in
            if a.createdAt != b.createdAt { return a.createdAt > b.createdAt }
            return Array(a.id.utf8).lexicographicallyPrecedes(Array(b.id.utf8))
        }
    }

    /// The exact comparison key of G2: NFC, then bytes (no trimming, no case folding).
    static func matchKey(_ value: String) -> [UInt8] {
        Array(value.precomposedStringWithCanonicalMapping.utf8)
    }

    /// G1's pruning, in order: malformed rows, older than 30 days, more than a day in the future, the current
    /// password of a saved login (`savedPasswords`, G2), duplicates (the newest copy stays), then the first 20.
    public static func prune(_ entries: [Entry], now: Int64, savedPasswords: [String]) -> [Entry] {
        let saved = Set(savedPasswords.map { matchKey($0) })
        let oldest = now - retentionSeconds
        let newest = now + futureSlackSeconds
        let live = entries.filter { entry in
            entry.isValid && entry.createdAt >= oldest && entry.createdAt <= newest && !saved.contains(matchKey(entry.value))
        }
        var seen = Set<[UInt8]>()
        var out: [Entry] = []
        for entry in sorted(live) {
            guard out.count < maxEntries else { break }
            if seen.insert(Array(entry.value.utf8)).inserted { out.append(entry) }
        }
        return out
    }

    /// The list with a newly taken `value` added (created now, under `id`), then pruned. An invalid value adds
    /// nothing; a value a saved login already has is not kept; taking a value again moves it to the top.
    public static func adding(value: String, origin: String?, label: String?, id: String, now: Int64,
                              to entries: [Entry], savedPasswords: [String]) -> [Entry] {
        var all = entries
        let canonical = canonicalOrigin(origin)
        let entry = Entry(id: id, value: value, createdAt: now, origin: canonical,
                          label: canonical == nil ? cleanLabel(label) : nil)
        if entry.isValid { all.append(entry) }
        return prune(all, now: now, savedPasswords: savedPasswords)
    }

    /// The current password of every live login (`entry` namespace) in `snapshot`, travel-hidden ones included.
    public static func savedPasswords(in snapshot: StoreSnapshot) -> [String] {
        var out: [String] = []
        for (id, wrapper) in snapshot.itemRecords {
            guard snapshot.meta[id]?.deleted != true, case .object(let w) = wrapper,
                  w["ns"] == .string(Namespace.entry.rawValue), case .object(let record)? = w["record"],
                  case .string(let password)? = record["password"], !password.isEmpty else { continue }
            out.append(password)
        }
        return out
    }

    /// The newest entry made for exactly `origin` within the offer window, if any (the browser offer, G6).
    public static func offerEntry(_ entries: [Entry], origin: String, now: Int64) -> Entry? {
        let since = now - offerWindowSeconds
        return sorted(entries).first { entry in
            guard let o = entry.origin else { return false }
            return entry.createdAt >= since && o.utf8.elementsEqual(origin.utf8)
        }
    }
}

public enum GeneratedHistoryError: Error, Equatable, Sendable { case malformed }
