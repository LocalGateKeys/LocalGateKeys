import Foundation

/// The items waiting for Pro on this device (contract 2026-12-01 "free-import-locked-items", L1): the ids of items
/// that arrived through an import or a phone backup restore while no free place was left. Stored as `locked_items`
/// in `LocalData` (`{"schema": 1, "ids": [...]}`), never synced and never in phone backups.
///
/// Protection level: the list is inside the user's own encrypted local data, so it cannot be edited without the
/// master password; but anyone who can decrypt their own vault, or who runs an older build, gets every item usable,
/// and an export always includes waiting items. The gate protects convenience (fill, copy, codes, agents), not
/// secrecy.
///
/// Any shape other than the one above reads as the empty list (fail open: what an older build gives, and never
/// takes a usable item away) and is replaced on the next write.
public struct LockedItemsList: Codable, Sendable, Equatable {
    public static let schema = 1
    /// Windows allows 20,000 logins plus 20,000 typed items.
    public static let maxIDs = 40_000
    public static let maxIDLength = 128

    /// The ids, unique, in the order they were added.
    public private(set) var ids: [String]

    /// A list of `ids`, cleaned for writing: ids that are empty or longer than `maxIDLength` are left out, repeats
    /// collapse (the first is kept) and at most `maxIDs` are kept.
    public init(ids: [String] = []) {
        self.ids = Self.cleaned(ids)
    }

    public var isEmpty: Bool { ids.isEmpty }
    public var count: Int { ids.count }
    /// The ids as a set (what the gates test).
    public var idSet: Set<String> { Set(ids) }
    public func contains(_ id: String) -> Bool { ids.contains(id) }

    /// One id as the list accepts it: 1..128 characters (code points), compared exactly as stored on the item.
    public static func isValidID(_ id: String) -> Bool {
        let n = id.unicodeScalars.count
        return n >= 1 && n <= maxIDLength
    }

    /// The rule for a stored list (and the shared vectors' `parse` cases): `ids` with repeats collapsed, or nil when
    /// the list is void (a bad id, or too many ids).
    public static func validated(_ raw: [String]) -> [String]? {
        guard raw.count <= maxIDs else { return nil }
        var seen = Set<String>()
        var out: [String] = []
        for id in raw {
            guard isValidID(id) else { return nil }
            if seen.insert(id).inserted { out.append(id) }
        }
        return out
    }

    /// Reads a stored value (nil when the key is missing): the ids, or [] for any other shape (fail open).
    public static func parse(_ raw: JSONValue?) -> [String] {
        guard case .object(let o)? = raw, o.count == 2, case .int(let schema)? = o["schema"],
              schema == Int64(Self.schema), case .array(let items)? = o["ids"] else { return [] }
        var strings: [String] = []
        for item in items {
            guard case .string(let s) = item else { return [] }
            strings.append(s)
        }
        return validated(strings) ?? []
    }

    /// For writing: invalid ids left out (never an error that blocks the rest of the local data).
    static func cleaned(_ raw: [String]) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for id in raw where isValidID(id) && out.count < maxIDs {
            if seen.insert(id).inserted { out.append(id) }
        }
        return out
    }

    /// The stored form, `{"schema": 1, "ids": [...]}` (also Windows' `preferences.locked_items`).
    public var jsonValue: JSONValue {
        .object(["schema": .int(Int64(Self.schema)), "ids": .array(ids.map { JSONValue.string($0) })])
    }

    /// This list with `added` at the end (ids already listed stay where they are).
    public func adding(_ added: [String]) -> LockedItemsList { LockedItemsList(ids: ids + added) }

    /// This list without `removed`.
    public func removing(_ removed: Set<String>) -> LockedItemsList {
        LockedItemsList(ids: ids.filter { !removed.contains($0) })
    }

    /// This list with only the ids in `kept` (pruning ids that are neither live nor in Recently deleted).
    public func keeping(_ kept: Set<String>) -> LockedItemsList {
        LockedItemsList(ids: ids.filter { kept.contains($0) })
    }

    enum CodingKeys: String, CodingKey { case schema, ids }

    /// Any key, to see keys `CodingKeys` does not list (an extra key voids the list).
    struct AnyKey: CodingKey {
        var stringValue: String
        var intValue: Int? { nil }
        init?(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { return nil }
    }

    /// Lossy: a wrong type, another schema, an extra key, a non-string, empty or too long id, or too many ids read
    /// as []. (`JSONDecoder` reads a schema written as `1.0` as 1; only `parse` can tell them apart.)
    public init(from decoder: Decoder) throws {
        var read: [String] = []
        var keys: [String] = []
        if let all = try? decoder.container(keyedBy: AnyKey.self) {
            keys = all.allKeys.map { $0.stringValue }
        }
        if keys.count == 2, Set(keys) == Set(["schema", "ids"]),
           let c = try? decoder.container(keyedBy: CodingKeys.self),
           let schema = try? c.decode(Int.self, forKey: .schema), schema == Self.schema,
           let raw = try? c.decode([String].self, forKey: .ids),
           let valid = Self.validated(raw) {
            read = valid
        }
        ids = read
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(Self.schema, forKey: .schema)
        try c.encode(ids, forKey: .ids)
    }
}
