/// Reading and choosing an item's custom icon (contract 2026-11-30 I1-I3, I6). The icon is the `ic:<item id>` record
/// (`IconStates`); the automatic icon is no record. One choice is one store change; sync (`IconSync`) follows.
public enum ItemIcons {
    public enum Failure: Error, Equatable, Sendable, CustomStringConvertible {
        /// No such live item (trashed, gone, or a reserved id).
        case notFound
        /// The picture, logo or symbol is not well formed (a picture over 32 KB or 256 x 256, a bad name).
        case invalid
        /// `IconStates.maxPictures` picture icons already.
        case tooManyPictures

        public var description: String {
            switch self {
            case .notFound: "not-found"
            case .invalid: "invalid-icon"
            case .tooManyPictures: "too-many-pictures"
            }
        }
    }

    /// One item's custom icon as stored.
    public struct Icon: Equatable, Sendable {
        public let choice: IconStates.Choice
        public let updatedAt: Int64

        public init(choice: IconStates.Choice, updatedAt: Int64) {
            self.choice = choice
            self.updatedAt = updatedAt
        }
    }

    /// Whether `itemID` is a live item of `snapshot` (an entry or typed item, not in the trash).
    static func isLive(_ itemID: String, in snapshot: StoreSnapshot) -> Bool {
        if CollectionStates.isReserved(itemID, nil) { return false }
        return CollectionSync.isLiveItem(itemID, snapshot.records) && snapshot.meta[itemID]?.deleted != true
    }

    /// The custom icon of the live item `itemID`, nil for the automatic icon (none stored, a stored one that does not
    /// check, or the item is not live). A picture's bytes have passed the header checks (`IconStates.pngBytesOK`).
    public static func icon(of itemID: String, in snapshot: StoreSnapshot) -> Icon? {
        guard isLive(itemID, in: snapshot), let wrapper = snapshot.records[IconStates.prefix + itemID] else { return nil }
        return icon(IconStates.prefix + itemID, wrapper)
    }

    /// The custom icons of every live item (item id -> icon).
    public static func icons(in snapshot: StoreSnapshot) -> [String: Icon] {
        var out: [String: Icon] = [:]
        for (id, wrapper) in snapshot.records where IconStates.isStateID(id) {
            let item = IconSync.itemID(id)
            guard isLive(item, in: snapshot), let found = icon(id, wrapper) else { continue }
            out[item] = found
        }
        return out
    }

    static func icon(_ id: String, _ wrapper: JSONValue) -> Icon? {
        guard let r = IconSync.checked(id, wrapper), let choice = IconStates.choice(r),
              case .int(let updated)? = r["updated_at"] else { return nil }
        return Icon(choice: choice, updatedAt: updated)
    }

    /// How many picture icons the live items of `snapshot` have.
    public static func pictureCount(in snapshot: StoreSnapshot) -> Int {
        var count = 0
        for (id, wrapper) in snapshot.records where IconStates.isStateID(id) {
            guard case .object(let w) = wrapper, case .object(let r)? = w["record"], r["png"] != nil,
                  isLive(IconSync.itemID(id), in: snapshot) else { continue }
            count += 1
        }
        return count
    }

    /// Whether `choice` may be stored (a header-checked picture, a well-formed logo or symbol name).
    public static func isWellFormed(_ choice: IconStates.Choice) -> Bool {
        switch choice {
        case .png(let bytes): return IconStates.pngBytesOK(bytes)
        case .logo(let name): return IconStates.isLogoName(name)
        case .glyph(let name): return IconStates.isGlyphName(name)
        }
    }

    /// Sets the icon of the live item `itemID` (nil: back to the automatic icon) in one store change; nil when nothing
    /// changes. The record's `updated_at` is `max(now, previous + 1)`. A new picture past `IconStates.maxPictures`
    /// is refused (`tooManyPictures`); logos and symbols are not capped.
    public static func set(itemID: String, to choice: IconStates.Choice?, in snapshot: StoreSnapshot,
                           now: Int64) throws -> StoreChange? {
        guard isLive(itemID, in: snapshot) else { throw Failure.notFound }
        let sid = IconStates.prefix + itemID
        var records = snapshot.records
        guard let choice else {
            if records[sid] == nil { return nil }
            records[sid] = nil
            return change(snapshot, records)
        }
        guard isWellFormed(choice), ShareKeyring.isCanonicalUUID(itemID) else { throw Failure.invalid }
        let previous = icon(of: itemID, in: snapshot)
        if previous?.choice == choice { return nil }
        if case .png = choice {
            var hadPicture = false
            if case .png? = previous?.choice { hadPicture = true }
            if !hadPicture && pictureCount(in: snapshot) >= IconStates.maxPictures { throw Failure.tooManyPictures }
        }
        // The previous rank, also of a stored record this build cannot read (so the new one still wins on time).
        var before: Int64 = -1
        if case .object(let w)? = records[sid], case .int(let u)? = w["updated_at"] { before = u }
        let base = max(0, min(now, VersionVector.maxCounter))
        let updated = before >= base ? (before >= VersionVector.maxCounter ? VersionVector.maxCounter : before + 1) : base
        records[sid] = IconStates.wrapper(IconStates.record(itemID: itemID, choice: choice, updatedAt: updated))
        return change(snapshot, records)
    }

    static func change(_ snapshot: StoreSnapshot, _ records: [String: JSONValue]) -> StoreChange {
        StoreChange(baseRevision: snapshot.revision, records: records, meta: snapshot.meta, sync: snapshot.sync)
    }
}
