/// Custom item icon states (contract 2026-11-30 "custom item icons" I1; desktop `vault_bridge_icons`), byte for byte
/// with `tests/vectors/item_icons/states.json`. One state per item with a custom icon:
///
/// - `ic:<item id>`: `{"kind":"icon","item_id","updated_at"}` plus exactly one of `png` (canonical base64 of a small
///   PNG), `logo` (a bundled logo slug) or `glyph` (a symbol name). The automatic icon is the absence of a state.
///
/// They travel in the personal group as namespace `icon`, only between devices that all read them (a folder member's
/// signed `.lgkicon` file, `FeatureCapability.Feature.icons`; a Wi-Fi peer's `features` answer, `LanFeatures.icons`).
/// `ic:` ids are reserved (`CollectionStates.isReserved`): never an entry or item, never in a list or export.
public enum IconStates {
    public static let namespace = "icon"
    public static let prefix = "ic:"
    /// At most this many picture icons per vault (checked on the device when a picture is chosen, never on apply).
    public static let maxPictures = 300
    public static let maxPNGBytes = 32_768
    public static let maxSide: UInt32 = 256
    /// The 14 built-in symbols, in picker order.
    public static let glyphs: [String] = ["globe", "desktop", "note", "card", "person", "bookmark", "wifi", "key",
                                          "bank", "passkey", "receipt", "shield", "repeat", "doc"]
    static let choiceKeys: [String] = ["png", "logo", "glyph"]
    static let wrapperFields: Set<String> = ["ns", "schema", "updated_at", "record"]
    /// The longest base64 text of `maxPNGBytes` bytes (checked before decoding).
    static let maxPNGText = 4 * ((maxPNGBytes + 2) / 3)
    static let pngSignature: [UInt8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]

    /// One item's custom icon.
    public enum Choice: Equatable, Sendable {
        /// The raw PNG bytes (already header-checked when read from a record).
        case png([UInt8])
        case logo(String)
        case glyph(String)
    }

    /// Whether `id` is in the icon state id space (`ic:` prefix).
    public static func isStateID(_ id: String) -> Bool { id.utf8.starts(with: prefix.utf8) }

    /// Whether `wrapper` is an icon state's wrapper (`ns == "icon"`), whatever its id.
    public static func isIconWrapper(_ wrapper: JSONValue?) -> Bool {
        if case .object(let w)? = wrapper, w["ns"] == .string(namespace) { return true }
        return false
    }

    /// The raw-byte checks of a picture icon (I1): 24..32768 bytes, the PNG signature, IHDR width and height (big-endian
    /// at offsets 16 and 20) each 1..256. Made before any image decoder sees the bytes.
    public static func pngBytesOK(_ raw: [UInt8]) -> Bool {
        guard raw.count >= 24, raw.count <= maxPNGBytes, Array(raw[0..<8]) == pngSignature else { return false }
        let width = bigEndian(raw, 16)
        let height = bigEndian(raw, 20)
        return width >= 1 && width <= maxSide && height >= 1 && height <= maxSide
    }

    static func bigEndian(_ raw: [UInt8], _ at: Int) -> UInt32 {
        (UInt32(raw[at]) << 24) | (UInt32(raw[at + 1]) << 16) | (UInt32(raw[at + 2]) << 8) | UInt32(raw[at + 3])
    }

    /// The bytes of a `png` value if it is canonical standard base64 of bytes that pass `pngBytesOK`, else nil.
    public static func pngBytes(_ text: String) -> [UInt8]? {
        let count = text.utf8.count
        guard count > 0, count <= maxPNGText, let raw = try? Base64.decodeStrict(text), pngBytesOK(raw),
              Array(Base64.encode(raw).utf8) == Array(text.utf8) else { return nil }   // canonical: unused bits zero
        return raw
    }

    /// Whether `name` is a well-formed logo slug (`^[a-z0-9]{1,64}$`, ASCII only). Unknown slugs are valid.
    public static func isLogoName(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        guard bytes.count >= 1, bytes.count <= 64 else { return false }
        return bytes.allSatisfy { ($0 >= 0x61 && $0 <= 0x7A) || ($0 >= 0x30 && $0 <= 0x39) }
    }

    /// Whether `name` is a well-formed symbol name (`^[a-z_]{1,32}$`, ASCII only). Unknown names are valid.
    public static func isGlyphName(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        guard bytes.count >= 1, bytes.count <= 32 else { return false }
        return bytes.allSatisfy { ($0 >= 0x61 && $0 <= 0x7A) || $0 == 0x5F }
    }

    /// The record of one choice for `itemID` (`updatedAt` in 0...2^53-1).
    public static func record(itemID: String, choice: Choice, updatedAt: Int64) -> JSONValue {
        var r: [String: JSONValue] = ["kind": .string("icon"), "item_id": .string(itemID), "updated_at": .int(updatedAt)]
        switch choice {
        case .png(let bytes): r["png"] = .string(Base64.encode(bytes))
        case .logo(let name): r["logo"] = .string(name)
        case .glyph(let name): r["glyph"] = .string(name)
        }
        return .object(r)
    }

    /// `{"ns":"icon","schema":1,"updated_at":<record.updated_at>,"record"}` (desktop `icon_wrapper`).
    public static func wrapper(_ record: JSONValue) -> JSONValue {
        .object(["ns": .string(namespace), "schema": .int(Wrapper.schema), "updated_at": .int(Wrapper.rank(record)),
                 "record": record])
    }

    /// The state id a record belongs to (nil unless it names an item id string).
    public static func stateID(_ record: JSONValue) -> String? {
        guard case .object(let r) = record, case .string(let item)? = r["item_id"] else { return nil }
        return prefix + item
    }

    /// The record of an icon state if it is exactly well formed for `stateID` (desktop `check_icon_record`), else
    /// `bad-remote`.
    @discardableResult
    public static func checkRecord(_ stateID: String, _ record: JSONValue?) throws -> [String: JSONValue] {
        let bad = RecordError("bad-remote", stateID, "malformed icon state")
        guard case .object(let r)? = record else { throw bad }
        let present = choiceKeys.filter { r[$0] != nil }
        guard present.count == 1 else { throw bad }
        let key = present[0]
        guard Set(r.keys) == Set(["kind", "item_id", "updated_at", key]),
              r["kind"] == .string("icon"),
              case .string(let item)? = r["item_id"], ShareKeyring.isCanonicalUUID(item),
              CollectionStates.same(stateID, prefix + item),
              case .int(let updated)? = r["updated_at"], updated >= 0, updated <= VersionVector.maxCounter,
              case .string(let value)? = r[key] else { throw bad }
        switch key {
        case "png": guard pngBytes(value) != nil else { throw bad }
        case "logo": guard isLogoName(value) else { throw bad }
        default: guard isGlyphName(value) else { throw bad }
        }
        return r
    }

    /// The choice a checked record holds (nil for anything `checkRecord` would refuse).
    public static func choice(_ record: [String: JSONValue]) -> Choice? {
        if case .string(let text)? = record["png"] {
            guard let raw = pngBytes(text) else { return nil }
            return .png(raw)
        }
        if case .string(let name)? = record["logo"] { return isLogoName(name) ? .logo(name) : nil }
        if case .string(let name)? = record["glyph"] { return isGlyphName(name) ? .glyph(name) : nil }
        return nil
    }

    /// The checked record of a live icon state (desktop `_unwrap_icon`); a conflict copy (`isCopy`) is checked against
    /// the state id its record names. `update-needed` for a newer schema, else `bad-remote`.
    public static func unwrap(_ state: ItemState, isCopy: Bool) throws -> [String: JSONValue] {
        let id = state.itemID
        let wrapperObject: [String: JSONValue]?
        if case .object(let o)? = state.item { wrapperObject = o } else { wrapperObject = nil }
        var schemaValue: Int64?
        if case .int(let s)? = wrapperObject?["schema"] { schemaValue = s }
        if let s = schemaValue, s > Wrapper.schema { throw RecordError("update-needed", id, "written by a newer LocalGateKeys") }
        let allowed = isCopy ? wrapperFields.union(["id"]) : wrapperFields
        guard let item = wrapperObject, wrapperFields.isSubset(of: item.keys), Set(item.keys).isSubset(of: allowed) else {
            throw RecordError("bad-remote", id, "malformed wrapper")
        }
        guard let schema = schemaValue, schema >= 1, item["ns"] == .string(namespace) else {
            throw RecordError("bad-remote", id, "malformed wrapper")
        }
        let record = item["record"]
        let target: String
        if isCopy {
            guard case .string(let copyID)? = item["id"], CollectionStates.same(copyID, id), !isStateID(id) else {
                throw RecordError("bad-remote", id, "malformed conflict copy")
            }
            guard let named = stateID(record ?? .null) else { throw RecordError("bad-remote", id, "malformed conflict copy") }
            target = named
        } else {
            guard isStateID(id) else { throw RecordError("bad-remote", id, "not an icon state id") }
            target = id
        }
        let checked = try checkRecord(target, record)
        guard case .int(let u)? = item["updated_at"], case .int(let r)? = checked["updated_at"], u == r else {
            throw RecordError("bad-remote", id, "rank does not match its record")
        }
        return checked
    }
}
